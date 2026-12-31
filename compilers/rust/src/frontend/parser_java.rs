//! Java contract parser for Rúnar contracts (.runar.java).
//!
//! Parses the Rúnar subset of Java using a hand-written tokenizer and
//! recursive-descent parser. Produces the same AST as the TypeScript
//! parser.
//!
//! This is a faithful port of the Java-side reference parser
//! (`compilers/java/src/main/java/runar/compiler/frontend/JavaParser.java`).
//! It accepts only the Rúnar subset of Java syntax. Non-contract Java
//! constructs (inner classes, lambdas, switch expressions, generics beyond
//! `FixedArray`, try/catch, annotations other than `@Readonly` / `@Public`
//! / `@Stateful`) are rejected at parse time — loud failure is preferred
//! over silent divergence from the other compilers.
//!
//! ## Expected shape
//!
//! ```java
//! package runar.examples.p2pkh;
//!
//! import runar.lang.SmartContract;
//! import runar.lang.annotations.Readonly;
//! import runar.lang.annotations.Public;
//! import runar.lang.types.Addr;
//! import runar.lang.types.PubKey;
//! import runar.lang.types.Sig;
//! import static runar.lang.Builtins.*;
//!
//! class P2PKH extends SmartContract {
//!     @Readonly Addr pubKeyHash;
//!
//!     P2PKH(Addr pubKeyHash) {
//!         super(pubKeyHash);
//!         this.pubKeyHash = pubKeyHash;
//!     }
//!
//!     @Public
//!     void unlock(Sig sig, PubKey pubKey) {
//!         assertThat(hash160(pubKey).equals(pubKeyHash));
//!         assertThat(checkSig(sig, pubKey));
//!     }
//! }
//! ```

use num_bigint::BigInt;
use super::ast::{
    BinaryOp, ContractNode, Expression, MethodNode, ParamNode, PrimitiveTypeName, PropertyNode,
    SourceLocation, Statement, TypeNode, UnaryOp, Visibility,
};
use super::diagnostic::{
    bare_java_property_assignment_message, lex_error, static_field_message, JAVA_METHOD_NAMED_CONSTRUCTOR, JAVA_EXTRA_TOP_LEVEL_DECLARATION, JAVA_ASSERT_STATEMENT, java_method_without_body_message, JAVA_BARE_STRING, JAVA_FROM_HEX_RECEIVER, JAVA_GENERIC_NEW, static_method_message, declared_return_type, unknown_return_type_message,
    Diagnostic, JAVA_CHAR_LITERAL,
    UNTERMINATED_BLOCK_COMMENT,
    UNTERMINATED_STRING_LITERAL,
};
use super::int_literal::{invalid_integer_literal, parse_int_literal, scan_number_end};
use super::input_limits::{enforce_ast_nesting, nesting_refusal, DepthTracker, NestingCounter};
use super::parser::ParseResult;
use super::sighash_directive::{lost_directive_message, resolve_native_sighash};

// F-205: the annotation names Rúnar recognizes at member position, matching
// the TS reference (01-parse-java.ts, parseMember). Anything else is a loud
// "unsupported annotation" diagnostic rather than a silent visibility
// downgrade. N-093 adds `@EmbedAlways` / `@Sighash("FLAGS")`, the native
// spellings of the `@embedAlways` / `@sighash` directives.
const F205_KNOWN_ANNOTATIONS: [&str; 7] =
    ["Readonly", "Public", "Stateful", "Override", "SuppressWarnings", "EmbedAlways", "Sighash"];

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Parse a Java-format Rúnar contract source.
pub fn parse_java(source: &str, file_name: Option<&str>) -> ParseResult {
    // DoS-bound size guard, enforced at every exported parser entry, not
    // just parse_source. N-136.
    if let Some(sse) = super::input_limits::assert_source_bytes_under_limit(source) {
        return ParseResult {
            contract: None,
            errors: vec![Diagnostic::error(sse.to_string(), None)],
            source_size_err: Some(sse),
        };
    }
    // X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
    if let Some(r) = super::parser::lone_cr_guard_result(source) {
        return r;
    }
    if let Some(msg) = unicode_escape_message(source) {
        return ParseResult { contract: None, errors: vec![Diagnostic::error(msg, None)], source_size_err: None };
    }
    // F-213: the parse runs on its own stack segment, so its bounded
    // recursion fits whatever stack the caller runs on (a 2 MiB thread,
    // a debug build).
    super::input_limits::run_on_parse_stack(|| parse_java_on_parse_stack(source, file_name))
}

/// javac turns `\uXXXX` into its character before it looks for comments, strings
/// or tokens, and no hand-written `.runar.java` lexer does. An escaped line feed
/// after `//` was code in the Java tier and a comment in the other six. Every tier
/// refuses such an escape anywhere in the source, on the raw text. A backslash
/// starts one only if an even number of backslashes stands directly before it.
/// Line is 1 + the number of `\n` before it; column is 1 + the UTF-8 bytes between
/// the last `\n` and it.
fn unicode_escape_message(source: &str) -> Option<String> {
    let b = source.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        match (b[i], b[i + 1]) {
            (b'\\', b'\\') => i += 1,
            (b'\\', b'u') => {
                let line = 1 + b[..i].iter().filter(|&&c| c == b'\n').count();
                let col = i - b[..i].iter().rposition(|&c| c == b'\n').map_or(0, |p| p + 1) + 1;
                return Some(format!(
                    "unicode escape (\\u) at line {line}, column {col} is not allowed in a .runar.java source file; write the character itself"
                ));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The body of [`parse_java`], on the parse stack segment.
fn parse_java_on_parse_stack(source: &str, file_name: Option<&str>) -> ParseResult {
    let file = file_name.unwrap_or("contract.runar.java");
    let mut errors: Vec<Diagnostic> = Vec::new();

    let tokens = tokenize(source, file, &mut errors);
    let mut parser = JavaParser::new(tokens, file, &mut errors);
    let contract = parser.parse();
    // F-213 measure (A), then measure (B) on the finished tree.
    if parser.nest.exceeded() {
        return nesting_refusal(None);
    }

    enforce_ast_nesting(ParseResult { contract, errors, source_size_err: None })
}

// ---------------------------------------------------------------------------
// Type mapping
// ---------------------------------------------------------------------------

/// Map a Java type name (identifier) to a Rúnar AST type. Mirrors
/// `resolveNamedType` in the reference Java parser.
fn resolve_named_type(name: &str) -> TypeNode {
    if let Some(p) = PrimitiveTypeName::from_str(name) {
        return TypeNode::Primitive(p);
    }
    match name {
        "Bigint" | "BigInteger" => TypeNode::Primitive(PrimitiveTypeName::Bigint),
        "Boolean" => TypeNode::Primitive(PrimitiveTypeName::Boolean),
        "Ripemd160" | "Hash160" => TypeNode::Primitive(PrimitiveTypeName::Ripemd160),
        "Sha256Digest" => TypeNode::Primitive(PrimitiveTypeName::Sha256),
        _ => TypeNode::Custom(name.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Token types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum TokenType {
    // Keywords
    Package,
    Import,
    Class,
    Extends,
    Implements,
    Static,
    Public,
    Private,
    Protected,
    Final,
    Abstract,
    If,
    Else,
    For,
    While,
    Return,
    True,
    False,
    This,
    Super,
    New,
    Void,
    Null,
    Instanceof,
    // Punctuation
    At,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Semi,
    Comma,
    Dot,
    Colon,
    Question, // ? in ternary
    Star,
    // Operators
    Plus,
    Minus,
    Slash,
    Percent,
    EqEq,   // ==
    BangEq, // !=
    Lt,
    LtEq,
    Gt,
    GtEq,
    Shl,      // <<
    Shr,      // >>
    AmpAmp,   // &&
    PipePipe, // ||
    Amp,
    Pipe,
    Caret,
    Tilde,
    Bang,
    Eq,       // =
    PlusEq,   // +=
    MinusEq,  // -=
    StarEq,   // *=
    SlashEq,  // /=
    PercentEq, // %=
    ShlEq,    // <<=
    ShrEq,    // >>=
    AmpEq,    // &=
    PipeEq,   // |=
    CaretEq,  // ^=
    PlusPlus, // ++
    MinusMinus, // --
    // Literals
    Ident(String),
    Number(i128),
    /// F-026: `2147483648` / `9223372036854775808L` (value, text as written):
    /// legal only as the direct operand of a unary minus.
    NegOnlyNumber(i128, String),
    StringLit(String),
    // End
    Eof,
}

/// N-134: the binary operator of a compound assignment token -- exactly TS's
/// ten (01-parse-java.ts finishExpressionStatement). `t op= e` lowers to
/// `t = t op e`.
fn compound_op(t: &TokenType) -> Option<BinaryOp> {
    match t {
        TokenType::PlusEq => Some(BinaryOp::Add),
        TokenType::MinusEq => Some(BinaryOp::Sub),
        TokenType::StarEq => Some(BinaryOp::Mul),
        TokenType::SlashEq => Some(BinaryOp::Div),
        TokenType::PercentEq => Some(BinaryOp::Mod),
        TokenType::AmpEq => Some(BinaryOp::BitAnd),
        TokenType::PipeEq => Some(BinaryOp::BitOr),
        TokenType::CaretEq => Some(BinaryOp::BitXor),
        TokenType::ShlEq => Some(BinaryOp::Shl),
        TokenType::ShrEq => Some(BinaryOp::Shr),
        _ => None,
    }
}

#[derive(Debug, Clone)]
struct Token {
    typ: TokenType,
    line: usize,
    col: usize,
}

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

fn tokenize(source: &str, file: &str, errors: &mut Vec<Diagnostic>) -> Vec<Token> {
    let chars: Vec<char> = source.chars().collect();
    let mut tokens: Vec<Token> = Vec::new();
    let mut pos = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;

    while pos < chars.len() {
        let ch = chars[pos];
        let l = line;
        let c = col;

        // Whitespace
        // N-407: exactly the TS reference's whitespace (' ', '\t', '\r', '\n'); a
        // non-ASCII space such as U+00A0 is refused as an unexpected character.
        if matches!(ch, ' ' | '\t' | '\r' | '\n') {
            if ch == '\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
            pos += 1;
            continue;
        }

        // Line comment
        if ch == '/' && pos + 1 < chars.len() && chars[pos + 1] == '/' {
            while pos < chars.len() && chars[pos] != '\n' {
                pos += 1;
            }
            continue;
        }

        // Block comment (also handles /** ... */ javadoc)
        if ch == '/' && pos + 1 < chars.len() && chars[pos + 1] == '*' {
            let (l, c) = (line, col);
            let mut closed = false;
            pos += 2;
            col += 2;
            while pos + 1 < chars.len() {
                if chars[pos] == '\n' {
                    line += 1;
                    col = 1;
                }
                if chars[pos] == '*' && chars[pos + 1] == '/' {
                    pos += 2;
                    col += 2;
                    closed = true;
                    break;
                }
                pos += 1;
                col += 1;
            }
            if !closed {
                // F-0016: a `/*` that reaches end of input is refused. It used
                // to be skipped silently, taking every statement after it.
                errors.push(lex_error(UNTERMINATED_BLOCK_COMMENT, file, l, c - 1));
                pos = chars.len();
            }
            continue;
        }

        // Double-quoted string. Java does not support backticks or single-quoted strings
        // here (char literals are rejected below).
        if ch == '"' {
            let mut val = String::new();
            pos += 1;
            col += 1;
            // F-011: a Java string literal cannot span lines; one that
            // reaches a line break (escaped or not) or end of file is
            // unterminated and must never run on into the following lines.
            while pos < chars.len() && chars[pos] != '"' && chars[pos] != '\n' && chars[pos] != '\r' {
                if chars[pos] == '\\' && (pos + 1 >= chars.len() || chars[pos + 1] == '\n' || chars[pos + 1] == '\r') {
                    break;
                }
                if chars[pos] == '\\' && pos + 1 < chars.len() {
                    pos += 1;
                    col += 1;
                    match chars[pos] {
                        'n' => val.push('\n'),
                        't' => val.push('\t'),
                        'r' => val.push('\r'),
                        '0' => val.push('\0'),
                        '\\' => val.push('\\'),
                        '"' => val.push('"'),
                        '\'' => val.push('\''),
                        other => {
                            val.push('\\');
                            val.push(other);
                        }
                    }
                } else {
                    val.push(chars[pos]);
                }
                pos += 1;
                col += 1;
            }
            if pos < chars.len() && chars[pos] == '"' {
                pos += 1;
                col += 1;
            } else {
                errors.push(lex_error(UNTERMINATED_STRING_LITERAL, file, l, c - 1));
            }
            tokens.push(Token { typ: TokenType::StringLit(val), line: l, col: c });
            continue;
        }

        // Single-quoted char literal — tokenize as string so the parser can
        // reject it uniformly as "bare String / char literals not allowed".
        if ch == '\'' {
            // F-011: refused exactly as the TS reference refuses it. As a
            // bare string it used to reach `ByteString.fromHex('cafe')`.
            errors.push(lex_error(JAVA_CHAR_LITERAL, file, l, c - 1));
            let mut val = String::new();
            pos += 1;
            col += 1;
            while pos < chars.len() && chars[pos] != '\'' {
                if chars[pos] == '\\' && pos + 1 < chars.len() {
                    pos += 1;
                    col += 1;
                }
                val.push(chars[pos]);
                pos += 1;
                col += 1;
            }
            if pos < chars.len() {
                pos += 1;
                col += 1;
            }
            // Represent as string — parse_primary rejects StringLit by design.
            tokens.push(Token { typ: TokenType::StringLit(val), line: l, col: c });
            continue;
        }

        // Three-char operators: <<= and >>= (N-134). `>>>` / `>>>=` are not
        // supported and fall through to two-char tokens, as before.
        if pos + 2 < chars.len() && chars[pos + 2] == '=' && chars[pos + 1] == ch && (ch == '<' || ch == '>') {
            let typ = if ch == '<' { TokenType::ShlEq } else { TokenType::ShrEq };
            tokens.push(Token { typ, line: l, col: c });
            pos += 3;
            col += 3;
            continue;
        }

        // Two-char operators
        if pos + 1 < chars.len() {
            let two = (ch, chars[pos + 1]);
            let tok = match two {
                ('=', '=') => Some(TokenType::EqEq),
                ('!', '=') => Some(TokenType::BangEq),
                ('<', '=') => Some(TokenType::LtEq),
                ('>', '=') => Some(TokenType::GtEq),
                ('&', '&') => Some(TokenType::AmpAmp),
                ('|', '|') => Some(TokenType::PipePipe),
                ('+', '=') => Some(TokenType::PlusEq),
                ('-', '=') => Some(TokenType::MinusEq),
                ('*', '=') => Some(TokenType::StarEq),
                ('/', '=') => Some(TokenType::SlashEq),
                ('%', '=') => Some(TokenType::PercentEq),
                ('&', '=') => Some(TokenType::AmpEq),
                ('|', '=') => Some(TokenType::PipeEq),
                ('^', '=') => Some(TokenType::CaretEq),
                ('+', '+') => Some(TokenType::PlusPlus),
                ('-', '-') => Some(TokenType::MinusMinus),
                ('<', '<') => Some(TokenType::Shl),
                ('>', '>') => Some(TokenType::Shr),
                _ => None,
            };
            if let Some(t) = tok {
                tokens.push(Token { typ: t, line: l, col: c });
                pos += 2;
                col += 2;
                continue;
            }
        }

        // Single-char tokens
        let single = match ch {
            '@' => Some(TokenType::At),
            '(' => Some(TokenType::LParen),
            ')' => Some(TokenType::RParen),
            '{' => Some(TokenType::LBrace),
            '}' => Some(TokenType::RBrace),
            '[' => Some(TokenType::LBracket),
            ']' => Some(TokenType::RBracket),
            ';' => Some(TokenType::Semi),
            ',' => Some(TokenType::Comma),
            '.' => Some(TokenType::Dot),
            ':' => Some(TokenType::Colon),
            '?' => Some(TokenType::Question),
            '*' => Some(TokenType::Star),
            '+' => Some(TokenType::Plus),
            '-' => Some(TokenType::Minus),
            '/' => Some(TokenType::Slash),
            '%' => Some(TokenType::Percent),
            '<' => Some(TokenType::Lt),
            '>' => Some(TokenType::Gt),
            '&' => Some(TokenType::Amp),
            '|' => Some(TokenType::Pipe),
            '^' => Some(TokenType::Caret),
            '~' => Some(TokenType::Tilde),
            '!' => Some(TokenType::Bang),
            '=' => Some(TokenType::Eq),
            _ => None,
        };
        if let Some(t) = single {
            tokens.push(Token { typ: t, line: l, col: c });
            pos += 1;
            col += 1;
            continue;
        }

        // Number literal (F-026): the whole glued [0-9A-Za-z_] run is one
        // Java integer literal (JLS 3.10.1), with Java's value: hex / octal /
        // binary int and long literals wrap to two's complement.
        if ch.is_ascii_digit() {
            let end = scan_number_end(&chars, pos);
            let text: String = chars[pos..end].iter().collect();
            col += end - pos;
            pos = end;
            let typ = match parse_int_literal("java", &text) {
                Some(lit) => {
                    let n: i128 = lit.value.to_string().parse().unwrap_or(0);
                    if lit.neg_only { TokenType::NegOnlyNumber(n, text) } else { TokenType::Number(n) }
                }
                None => {
                    errors.push(lex_error(&invalid_integer_literal("java", &text), file, l, c - 1));
                    TokenType::Number(0)
                }
            };
            tokens.push(Token { typ, line: l, col: c });
            continue;
        }

        // Identifier / keyword
        // N-407: ASCII only, as the TS reference; a non-ASCII letter is refused
        // as an unexpected character.
        if ch.is_ascii_alphabetic() || ch == '_' || ch == '$' {
            let mut val = String::new();
            while pos < chars.len()
                && (chars[pos].is_ascii_alphanumeric() || chars[pos] == '_' || chars[pos] == '$')
            {
                val.push(chars[pos]);
                pos += 1;
                col += 1;
            }
            let tok = match val.as_str() {
                "package" => TokenType::Package,
                "import" => TokenType::Import,
                "class" => TokenType::Class,
                "extends" => TokenType::Extends,
                "implements" => TokenType::Implements,
                "static" => TokenType::Static,
                "public" => TokenType::Public,
                "private" => TokenType::Private,
                "protected" => TokenType::Protected,
                "final" => TokenType::Final,
                "abstract" => TokenType::Abstract,
                "if" => TokenType::If,
                "else" => TokenType::Else,
                "for" => TokenType::For,
                "while" => TokenType::While,
                "return" => TokenType::Return,
                "true" => TokenType::True,
                "false" => TokenType::False,
                "this" => TokenType::This,
                "super" => TokenType::Super,
                "new" => TokenType::New,
                "void" => TokenType::Void,
                "null" => TokenType::Null,
                "instanceof" => TokenType::Instanceof,
                _ => TokenType::Ident(val),
            };
            tokens.push(Token { typ: tok, line: l, col: c });
            continue;
        }

        // N-214: an unrecognised character is refused, as the TS reference
        // does, rather than skipped: skipping compiled `a + § b` as `a + b`.
        errors.push(lex_error(&format!("Unexpected character '{}'", ch), file, l, c - 1));
        pos += 1;
        col += 1;
    }

    tokens.push(Token { typ: TokenType::Eof, line, col });
    tokens
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

struct JavaParser<'a> {
    tokens: Vec<Token>,
    pos: usize,
    file: String,
    errors: &'a mut Vec<Diagnostic>,
    /// Set while parsing a type argument list (`FixedArray<T, N>`). When true,
    /// `>` and `>>` are treated as type-list closers rather than binary
    /// operators. The counter allows nested generics (`FixedArray<FixedArray<...>>`).
    type_args_depth: usize,
    /// Name of the enclosing contract class (used to distinguish the
    /// constructor from a method with the same name).
    contract_name: String,
    /// F-213 measure (A): parse nesting.
    nest: NestingCounter,
    /// F-0426: position of the string token the current call reads as hex.
    hex_string_pos: Option<usize>,
    /// F-0360 round 2: `>` tokens still owed by a `>>` that closed two
    /// header type-argument lists.
    pending_type_arg_closers: usize,
}

impl<'a> JavaParser<'a> {
    fn new(tokens: Vec<Token>, file: &str, errors: &'a mut Vec<Diagnostic>) -> Self {
        Self {
            tokens,
            pos: 0,
            file: file.to_string(),
            errors,
            type_args_depth: 0,
            contract_name: String::new(),
            nest: NestingCounter::new(),
            pending_type_arg_closers: 0,
            hex_string_pos: None,
        }
    }

    /// F-213: the source is too deep. Latch the refusal and treat the rest
    /// of the input as ended, so every loop above unwinds without building
    /// anything deeper.
    fn bail(&mut self) {
        self.nest.refuse();
        self.pos = self.tokens.len();
    }

    /// Run `f` one counted nesting level deeper (measure A), or return
    /// `fallback` once the limit is reached.
    fn nested<T>(&mut self, fallback: T, f: impl FnOnce(&mut Self) -> T) -> T {
        if !self.nest.enter() {
            self.bail();
            return fallback;
        }
        let out = f(self);
        self.nest.exit();
        out
    }

    /// May a loop wrap `acc` (and `others`) in one more node? Refuses once
    /// that node would be deeper than MAX_SOURCE_NESTING (F-213).
    fn grow(&mut self, dt: &mut DepthTracker, acc: &Expression, others: &[&Expression]) -> bool {
        if dt.wrap(acc, others) {
            return true;
        }
        self.bail();
        false
    }

    fn current(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or(self.tokens.last().unwrap())
    }

    fn peek_at(&self, offset: usize) -> &Token {
        self.tokens
            .get(self.pos + offset)
            .unwrap_or(self.tokens.last().unwrap())
    }

    fn advance(&mut self) -> Token {
        let t = self.current().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        t
    }

    fn skip_semis(&mut self) {
        while matches!(self.current().typ, TokenType::Semi) {
            self.advance();
        }
    }

    fn loc(&self) -> SourceLocation {
        SourceLocation {
            file: self.file.clone(),
            line: self.current().line,
            column: self.current().col,
        }
    }

    fn loc_at(file: &str, line: usize, col: usize) -> SourceLocation {
        SourceLocation { file: file.to_string(), line, column: col }
    }

    fn error(&mut self, message: impl Into<String>) {
        let loc = SourceLocation {
            file: self.file.clone(),
            line: self.current().line,
            column: self.current().col,
        };
        self.errors.push(Diagnostic::error(message, Some(loc)));
    }

    /// F-0426: note the string after the current `(` as hex when the call
    /// consumes it: the first argument of a bare `asm(`, or the only argument of
    /// `X.fromHex(`, which `promote_checked` folds or refuses. Decided on the
    /// parsed callee: `this.asm` and `(this).fromHex` are the contract's own
    /// methods.
    fn mark_intrinsic_string(&mut self, is_asm: bool, is_from_hex: bool) {
        let ok = match self.tokens.get(self.pos + 2).map(|t| &t.typ) {
            Some(TokenType::RParen) => is_asm || is_from_hex,
            Some(TokenType::Comma) => is_asm,
            _ => false,
        };
        self.hex_string_pos = ok.then_some(self.pos + 1);
    }

    /// F-0363: `promote_literal_calls`, reporting a `fromHex("...")` whose
    /// receiver is not a Rúnar byte-string type (the fold used to erase any
    /// receiver; it now leaves such a call unfolded). Round 3: `name_chain`
    /// says whether the callee was written with identifiers and dots alone;
    /// a receiver with a parenthesis anywhere in it does not fold.
    fn promote_checked(&mut self, expr: Expression, name_chain: bool) -> Expression {
        if let Expression::CallExpr { callee, args, .. } = &expr {
            if args.len() == 1
                && matches!(&args[0], Expression::ByteStringLiteral { .. })
                && matches!(callee.as_ref(), Expression::MemberExpr { property, .. } if property == "fromHex")
                && !(name_chain && is_from_hex_callee_with_factory_receiver(callee))
            {
                self.error(JAVA_FROM_HEX_RECEIVER);
            }
        }
        promote_literal_calls(expr, name_chain)
    }

    /// F-0361: require the `;` that terminates a statement or declaration.
    /// It used to be an optional match, so a missing terminator before the
    /// next statement or a closing brace was accepted silently. The token is
    /// not consumed on error, so parsing resumes at the next statement.
    fn expect_semi(&mut self, after: &str) {
        if self.match_tok(&TokenType::Semi) {
            return;
        }
        let got = self.current().typ.clone();
        self.error(format!("expected ';' after {}, got {:?}", after, got));
    }

    /// F-0360: consume a declaration-header type list (`implements` /
    /// `throws`): one or more comma-separated, optionally dot-qualified type
    /// names, with a type-argument list when `generics` is set.
    fn skip_type_name_list(&mut self, generics: bool) {
        self.pending_type_arg_closers = 0;
        loop {
            if !self.skip_header_type(generics, false) {
                return;
            }
            if self.pending_type_arg_closers > 0 {
                // `Foo<Bar>>`: a closer with no type-argument list left to close.
                self.pending_type_arg_closers = 0;
                self.error("unexpected '>' after a type-argument list");
                return;
            }
            if !self.match_tok(&TokenType::Comma) {
                return;
            }
        }
    }

    /// F-0360 round 2: one header type, `Name(.Name)*` with an optional
    /// type-argument list and, inside type arguments, `[]` suffixes. Reports
    /// and returns false when the type is malformed.
    fn skip_header_type(&mut self, generics: bool, in_args: bool) -> bool {
        if !matches!(self.current().typ, TokenType::Ident(_)) {
            let got = self.current().typ.clone();
            self.error(format!("expected a type name, got {:?}", got));
            return false;
        }
        self.advance();
        while matches!(self.current().typ, TokenType::Dot)
            && matches!(self.peek_at(1).typ, TokenType::Ident(_))
        {
            self.advance();
            self.advance();
        }
        // F-213: one counted nesting level per type-argument list (security
        // review: `implements A<A<A<...` used to recurse unbounded).
        if generics
            && matches!(self.current().typ, TokenType::Lt)
            && !self.nested(false, |p| p.skip_type_args())
        {
            return false;
        }
        while in_args
            && self.pending_type_arg_closers == 0
            && matches!(self.current().typ, TokenType::LBracket)
            && matches!(self.peek_at(1).typ, TokenType::RBracket)
        {
            self.advance();
            self.advance();
        }
        true
    }

    /// F-0360 round 2: a type-argument list `<A, ? extends B, C<D>[]>`. The
    /// first-round version counted angle brackets and stepped over every
    /// other token, braces included; now each argument must be a type or a
    /// wildcard. `>>` closes two lists (the second is owed).
    fn skip_type_args(&mut self) -> bool {
        self.advance(); // '<'
        loop {
            if matches!(self.current().typ, TokenType::Question) {
                self.advance();
                if matches!(self.current().typ, TokenType::Extends | TokenType::Super) {
                    self.advance();
                    if !self.skip_header_type(true, true) {
                        return false;
                    }
                }
            } else if !self.skip_header_type(true, true) {
                return false;
            }
            if self.pending_type_arg_closers > 0 || !self.match_tok(&TokenType::Comma) {
                break;
            }
        }
        if self.pending_type_arg_closers > 0 {
            self.pending_type_arg_closers -= 1;
            return true;
        }
        match self.current().typ {
            TokenType::Gt => {
                self.advance();
                true
            }
            TokenType::Shr => {
                self.advance();
                self.pending_type_arg_closers = 1;
                true
            }
            _ => {
                let got = self.current().typ.clone();
                self.error(format!("expected '>' to close a type-argument list, got {:?}", got));
                false
            }
        }
    }

    /// F-0360: an optional `throws X, Y` clause.
    fn parse_throws_clause(&mut self) {
        if matches!(&self.current().typ, TokenType::Ident(s) if s == "throws") {
            self.advance();
            self.skip_type_name_list(false);
        }
    }

    /// F-0360: any token between a declaration header and its `{` is
    /// reported (it used to be skipped silently), then skipped to recover.
    fn expect_body_open(&mut self, what: &str) {
        if matches!(self.current().typ, TokenType::LBrace) {
            return;
        }
        let got = self.current().typ.clone();
        self.error(format!("unexpected token {:?} in the {} header; expected 'throws' or '{{'", got, what));
        while !matches!(self.current().typ, TokenType::LBrace | TokenType::Eof) {
            self.advance();
        }
    }

    fn expect_ident(&mut self) -> String {
        if let TokenType::Ident(name) = self.current().typ.clone() {
            self.advance();
            name
        } else {
            self.error(format!(
                "expected identifier, got {:?}",
                self.current().typ
            ));
            String::new()
        }
    }

    fn expect_tok(&mut self, expected: &TokenType) {
        if std::mem::discriminant(&self.current().typ) != std::mem::discriminant(expected) {
            self.error(format!(
                "expected {:?}, got {:?}",
                expected,
                self.current().typ
            ));
            return;
        }
        self.advance();
    }

    fn match_tok(&mut self, expected: &TokenType) -> bool {
        if std::mem::discriminant(&self.current().typ) == std::mem::discriminant(expected) {
            self.advance();
            true
        } else {
            false
        }
    }

    // -----------------------------------------------------------------------
    // Top-level parse
    // -----------------------------------------------------------------------

    fn parse(&mut self) -> Option<ContractNode> {
        // Optional `package <qualified.name>;`
        if matches!(self.current().typ, TokenType::Package) {
            self.advance();
            self.skip_qualified_name();
            self.match_tok(&TokenType::Semi);
        }

        // Zero or more `import [static] <qualified.name>[.*];`
        while matches!(self.current().typ, TokenType::Import) {
            self.advance();
            self.match_tok(&TokenType::Static);
            self.skip_qualified_name();
            // Handle trailing `.*`
            if matches!(self.current().typ, TokenType::Dot) {
                self.advance();
                if matches!(self.current().typ, TokenType::Star) {
                    self.advance();
                }
            }
            self.match_tok(&TokenType::Semi);
        }

        // Skip class-level annotations (@Stateful, etc.). They're informational.
        while matches!(self.current().typ, TokenType::At) {
            self.skip_annotation();
        }

        // Eat class modifiers: public/private/protected/static/final/abstract
        while matches!(
            self.current().typ,
            TokenType::Public
                | TokenType::Private
                | TokenType::Protected
                | TokenType::Static
                | TokenType::Final
                | TokenType::Abstract
        ) {
            self.advance();
        }

        // `class <Name>` ...
        if !matches!(self.current().typ, TokenType::Class) {
            self.error("expected 'class' declaration");
            return None;
        }
        self.advance();

        let class_name = self.expect_ident();
        self.contract_name = class_name.clone();

        // extends <Parent>
        let parent_class = if matches!(self.current().typ, TokenType::Extends) {
            self.advance();
            let name = self.expect_ident();
            match name.as_str() {
                "SmartContract" => "SmartContract".to_string(),
                "StatefulSmartContract" => "StatefulSmartContract".to_string(),
                "UnsafeSmartContract" => "UnsafeSmartContract".to_string(),
                other => {
                    self.error(format!(
                        "unknown parent class: '{}', expected SmartContract, StatefulSmartContract, or UnsafeSmartContract",
                        other
                    ));
                    return None;
                }
            }
        } else {
            self.error(format!(
                "contract class in {} must extend SmartContract, StatefulSmartContract, or UnsafeSmartContract",
                self.file
            ));
            return None;
        };

        // Optional `implements T, U` — ignored. F-0360: the list is parsed,
        // not skipped to the next `{`, so stray tokens are refused.
        if matches!(self.current().typ, TokenType::Implements) {
            self.advance();
            self.skip_type_name_list(true);
        }

        // Class body
        self.expect_tok(&TokenType::LBrace);

        let mut properties: Vec<PropertyNode> = Vec::new();
        let mut constructor: Option<MethodNode> = None;
        let mut methods: Vec<MethodNode> = Vec::new();

        while !matches!(self.current().typ, TokenType::RBrace | TokenType::Eof) {
            self.skip_semis();
            if matches!(self.current().typ, TokenType::RBrace | TokenType::Eof) {
                break;
            }
            self.parse_member(&class_name, &mut properties, &mut constructor, &mut methods);
        }

        // F-0016: `}` is required; end of input does not close the body.
        self.expect_tok(&TokenType::RBrace);

        // F-0758: one class per file. A stray `;` declares nothing (as in javac).
        while matches!(self.current().typ, TokenType::Semi) {
            self.advance();
        }
        if !matches!(self.current().typ, TokenType::Eof) {
            self.error(JAVA_EXTRA_TOP_LEVEL_DECLARATION);
        }

        let ctor = constructor.unwrap_or_else(|| synthesize_constructor(&properties, &self.file));

        let contract = ContractNode {
            name: class_name,
            parent_class,
            properties,
            constructor: ctor,
            methods,
            source_file: self.file.clone(),
        };
        check_bare_property_assignments(&contract, self.errors);
        Some(contract)
    }

    fn skip_qualified_name(&mut self) {
        loop {
            if let TokenType::Ident(_) = self.current().typ.clone() {
                self.advance();
            } else {
                break;
            }
            if matches!(self.current().typ, TokenType::Dot) {
                // Only consume `.` if followed by another identifier. A
                // `.*` import is handled by the caller after we return.
                if matches!(self.peek_at(1).typ, TokenType::Ident(_)) {
                    self.advance();
                    continue;
                }
            }
            break;
        }
    }

    /// Skip an annotation (`@Name` or `@Name(args)`) at the current position.
    fn skip_annotation(&mut self) {
        let at_loc = self.loc();
        self.expect_tok(&TokenType::At);
        // `@Ident` or `@pkg.Ident` — identifier chain.
        let name_start = self.pos;
        self.skip_qualified_name();
        // F-0763: this skips class-level and parameter annotations, which
        // carry no sighash metadata; a `@Sighash` there annotates no method.
        let simple = self.tokens[name_start..self.pos].iter().rev().find_map(|t| match &t.typ {
            TokenType::Ident(n) => Some(n.clone()),
            _ => None,
        });
        if simple.as_deref() == Some("Sighash") {
            self.errors.push(Diagnostic::error(lost_directive_message("@sighash"), Some(at_loc)));
        }
        if matches!(self.current().typ, TokenType::LParen) {
            // Balanced skip of the annotation argument list.
            self.advance();
            let mut depth = 1usize;
            while !matches!(self.current().typ, TokenType::Eof) {
                match self.current().typ {
                    TokenType::LParen => {
                        depth += 1;
                        self.advance();
                    }
                    TokenType::RParen => {
                        depth -= 1;
                        self.advance();
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {
                        self.advance();
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Class members: fields, constructor, methods
    // -----------------------------------------------------------------------

    fn parse_member(
        &mut self,
        class_name: &str,
        properties: &mut Vec<PropertyNode>,
        constructor: &mut Option<MethodNode>,
        methods: &mut Vec<MethodNode>,
    ) {
        // Collect annotations. F-205: a qualified name
        // (@runar.lang.annotations.Public) is read in full — the rightmost
        // segment is the simple name — and a simple name Rúnar does not
        // recognize is a loud "unsupported annotation" diagnostic (matching
        // the TS reference's parseMember), never a silent visibility
        // downgrade.
        let start_loc = self.loc();
        let mut annotations: Vec<String> = Vec::new();
        // N-093: `@EmbedAlways` / `@Sighash("FLAGS")` locations and specs.
        let mut embed_always: Option<SourceLocation> = None;
        let mut sighash_specs: Vec<Option<String>> = Vec::new();
        let mut sighash_loc: Option<SourceLocation> = None;
        while matches!(self.current().typ, TokenType::At) {
            let at_loc = self.loc();
            self.advance();
            let mut name = self.expect_ident();
            while matches!(self.current().typ, TokenType::Dot)
                && matches!(self.peek_at(1).typ, TokenType::Ident(_))
            {
                self.advance(); // .
                name = self.expect_ident();
            }
            // Annotations may carry arguments (e.g. `@Foo("bar")`).
            let arg_start = self.pos;
            if matches!(self.current().typ, TokenType::LParen) {
                self.advance();
                let mut depth = 1usize;
                while !matches!(self.current().typ, TokenType::Eof) {
                    match self.current().typ {
                        TokenType::LParen => {
                            depth += 1;
                            self.advance();
                        }
                        TokenType::RParen => {
                            depth -= 1;
                            self.advance();
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {
                            self.advance();
                        }
                    }
                }
            }
            // `(` ... `)`, or empty.
            let args: Vec<TokenType> = self.tokens[arg_start..self.pos].iter().map(|t| t.typ.clone()).collect();
            if name == "EmbedAlways" {
                embed_always = Some(at_loc.clone());
            } else if name == "Sighash" {
                sighash_loc.get_or_insert_with(|| at_loc.clone());
                sighash_specs.push(match args.as_slice() {
                    // An escape, decoded or not, and a tab are refused: the tiers decode different ones.
                    [TokenType::LParen, TokenType::StringLit(v), TokenType::RParen] if !v.contains(['\\', '\t', '\n', '\r']) => Some(v.clone()),
                    _ => None,
                });
            }
            if !F205_KNOWN_ANNOTATIONS.contains(&name.as_str()) {
                self.errors.push(Diagnostic::error(
                    format!("unsupported annotation @{name}"),
                    Some(at_loc),
                ));
            }
            annotations.push(name);
        }

        // Visibility / modifier keywords. We tolerate them but don't rely on
        // them, except `static` (N-050).
        let mut is_static = false;
        while matches!(
            self.current().typ,
            TokenType::Public
                | TokenType::Private
                | TokenType::Protected
                | TokenType::Static
                | TokenType::Final
                | TokenType::Abstract
        ) {
            if matches!(self.current().typ, TokenType::Static) {
                is_static = true;
            }
            self.advance();
        }

        let member_loc = self.loc();

        // Disambiguate constructor vs field vs method.
        //
        // Constructor: `ClassName(...)` — an identifier matching the class,
        // followed immediately by `(`.
        if let TokenType::Ident(name) = self.current().typ.clone() {
            if name == class_name && matches!(self.peek_at(1).typ, TokenType::LParen) {
                // Constructor
                self.advance(); // consume class name
                let params = self.parse_param_list();
                // Optional `throws X, Y` (F-0360: parsed, not skipped).
                self.parse_throws_clause();
                self.expect_body_open("constructor");
                let body = self.parse_block();
                if constructor.is_some() {
                    self.error(format!("{} has more than one constructor", class_name));
                }
                // N-093: the constructor is neither a spending entry point nor a field.
                if let Some(loc) = sighash_loc {
                    self.errors.push(Diagnostic::error(lost_directive_message("@sighash"), Some(loc)));
                }
                if let Some(loc) = embed_always {
                    self.errors.push(Diagnostic::error(lost_directive_message("@embedAlways"), Some(loc)));
                }
                *constructor = Some(MethodNode {
                    return_type: None,
                    name: "constructor".to_string(),
                    params,
                    body,
                    visibility: Visibility::Public,
                    source_location: start_loc,
                    sighash_type: None,
                    binding_variant: None,
                });
                return;
            }
        }

        // Otherwise: a typed member (field or method). Parse the type first.
        let member_type = self.parse_type();

        // Members must be followed by an identifier.
        let member_name = match self.current().typ.clone() {
            TokenType::Ident(n) => {
                self.advance();
                n
            }
            _ => {
                self.error(format!(
                    "expected member name, got {:?}",
                    self.current().typ
                ));
                // Skip to next `;` or `}` to recover.
                while !matches!(
                    self.current().typ,
                    TokenType::Semi | TokenType::RBrace | TokenType::Eof
                ) {
                    self.advance();
                }
                self.match_tok(&TokenType::Semi);
                return;
            }
        };

        if matches!(self.current().typ, TokenType::LParen) {
            // Method declaration.
            // N-050: a static method is not a contract method (`@Public static`
            // used to become a spending entry point).
            if is_static {
                self.errors.push(Diagnostic::error(static_method_message(&member_name), Some(member_loc.clone())));
            }
            // F-0358: `constructor` is the AST name of the real constructor.
            if member_name == "constructor" {
                self.errors.push(Diagnostic::error(JAVA_METHOD_NAMED_CONSTRUCTOR.to_string(), Some(member_loc.clone())));
            }
            let params = self.parse_param_list();
            // Optional `throws X, Y` (F-0360: parsed, not skipped).
            self.parse_throws_clause();
            // F-0760: a method must have a body; report the shared sentence
            // at the `;` instead of a header error.
            let bodyless = matches!(self.current().typ, TokenType::Semi);
            if bodyless {
                self.error(java_method_without_body_message(&member_name));
                self.advance();
            } else {
                self.expect_body_open(&format!("method '{}'", member_name));
            }
            let body = if bodyless {
                Vec::new()
            } else if matches!(self.current().typ, TokenType::LBrace) {
                self.parse_block()
            } else {
                // Abstract-ish / missing body: record empty.
                self.error(format!("method {} has no body", member_name));
                Vec::new()
            };

            let visibility = if annotations.iter().any(|a| a == "Public") {
                Visibility::Public
            } else {
                Visibility::Private
            };

            if let Some(loc) = embed_always {
                self.errors.push(Diagnostic::error(lost_directive_message("@embedAlways"), Some(loc)));
            }
            let sighash_type =
                match resolve_native_sighash(&member_name, visibility == Visibility::Public, &sighash_specs) {
                    Some(Ok(v)) => Some(v),
                    Some(Err(msg)) => {
                        self.errors.push(Diagnostic::error(msg, Some(member_loc.clone())));
                        None
                    }
                    None => None,
                };

            // N-331 refuses an unknown name; D12 FE-F4 keeps the declared type.
            if let Some(msg) = unknown_return_type_message(&member_type, &member_name, visibility == Visibility::Public) {
                self.errors.push(Diagnostic::error(msg, Some(member_loc.clone())));
            }
            methods.push(MethodNode {
                return_type: declared_return_type(&member_type),
                name: member_name,
                params,
                body,
                visibility,
                source_location: start_loc,
                sighash_type,
                binding_variant: None,
            });
            return;
        }
        if let Some(loc) = sighash_loc {
            self.errors.push(Diagnostic::error(lost_directive_message("@sighash"), Some(loc)));
        }

        // F-0359: a static field is not a contract property.
        if is_static {
            self.errors.push(Diagnostic::error(static_field_message(&member_name), Some(member_loc.clone())));
        }

        // Field declaration: optional `= initializer`, then `;`.
        let initializer = if matches!(self.current().typ, TokenType::Eq) {
            self.advance();
            self.parse_expr()
        } else {
            None
        };
        self.expect_semi("field declaration"); // F-0361: required, as in javac

        let readonly = annotations.iter().any(|a| a == "Readonly");

        properties.push(PropertyNode {
            name: member_name,
            prop_type: member_type,
            readonly,
            initializer,
            source_location: member_loc,
            synthetic_array_chain: None,
            embed_always: embed_always.is_some(),
        });
    }

    /// Parse `(param1 Type1, param2 Type2, ...)`.
    fn parse_param_list(&mut self) -> Vec<ParamNode> {
        self.expect_tok(&TokenType::LParen);
        let mut params: Vec<ParamNode> = Vec::new();

        while !matches!(self.current().typ, TokenType::RParen | TokenType::Eof) {
            // Skip optional `final` modifier on params.
            if matches!(self.current().typ, TokenType::Final) {
                self.advance();
            }
            // Skip parameter-level annotations (rare but legal).
            while matches!(self.current().typ, TokenType::At) {
                self.skip_annotation();
            }
            let param_type = self.parse_type();
            let param_name = self.expect_ident();
            params.push(ParamNode { name: param_name, param_type });
            if !self.match_tok(&TokenType::Comma) {
                break;
            }
        }

        self.expect_tok(&TokenType::RParen);
        params
    }

    // -----------------------------------------------------------------------
    // Type parsing
    // -----------------------------------------------------------------------

    fn parse_type(&mut self) -> TypeNode {
        // `void` keyword is a valid return type token; surface it for method
        // returns but we don't use it structurally. Represent as Void primitive.
        if matches!(self.current().typ, TokenType::Void) {
            self.advance();
            return TypeNode::Primitive(PrimitiveTypeName::Void);
        }

        // Identifier-based type. May be qualified (`java.math.BigInteger`),
        // parameterised (`FixedArray<T, N>`), or plain (`Addr`).
        let mut name = match self.current().typ.clone() {
            TokenType::Ident(n) => {
                self.advance();
                n
            }
            _ => {
                self.error(format!(
                    "expected type, got {:?}",
                    self.current().typ
                ));
                return TypeNode::Custom("unknown".to_string());
            }
        };

        // Consume qualified-name segments (`a.b.c`). Only the rightmost
        // segment participates in type resolution, mirroring javac's
        // `typeSimpleName` helper.
        while matches!(self.current().typ, TokenType::Dot) {
            // Only if followed by an identifier (otherwise leave the `.`
            // for a different consumer — unlikely here but defensive).
            if matches!(self.peek_at(1).typ, TokenType::Ident(_)) {
                self.advance(); // '.'
                if let TokenType::Ident(n) = self.current().typ.clone() {
                    self.advance();
                    name = n;
                }
            } else {
                break;
            }
        }

        // Generic arguments: `FixedArray<T, N>`.
        if matches!(self.current().typ, TokenType::Lt) {
            self.advance();
            self.type_args_depth += 1;
            let mut args: Vec<TypeNode> = Vec::new();
            let mut length_arg: Option<usize> = None;

            loop {
                // A type argument is either a type or, for the length slot, a
                // Number literal. Try number first — if we're in FixedArray<T, N>
                // the second arg is always an int literal.
                if let TokenType::Number(n) = self.current().typ.clone() {
                    self.advance();
                    length_arg = Some(n as usize);
                } else {
                    // F-213: a nested type argument is one level deeper (+1).
                    let inner = self.nested(TypeNode::Custom("_error".to_string()), |p| p.parse_type());
                    args.push(inner);
                }
                if !self.match_tok(&TokenType::Comma) {
                    break;
                }
            }

            self.type_args_depth -= 1;
            // Consume closing `>` or `>>` (nested generic).
            match self.current().typ.clone() {
                TokenType::Gt => {
                    self.advance();
                }
                TokenType::Shr => {
                    // `>>` at end of nested generic — consume one `>`, re-emit the other.
                    // Rewrite the current token to a single Gt by advancing over one and
                    // synthesising: since we cannot easily split a token in place, we fall
                    // back to advancing over `>>` altogether.  FixedArray nesting of depth
                    // two is rare; if the outer consumer expected another `>` after this,
                    // it will error out cleanly.
                    self.advance();
                }
                _ => {
                    self.error(format!(
                        "expected '>' to close type-argument list, got {:?}",
                        self.current().typ
                    ));
                }
            }

            if name == "FixedArray" {
                if args.len() != 1 || length_arg.is_none() {
                    self.error(format!(
                        "FixedArray requires 2 type arguments (element, length) in {}",
                        self.file
                    ));
                    return TypeNode::Custom("FixedArray".to_string());
                }
                let element = args.into_iter().next().unwrap();
                return TypeNode::FixedArray {
                    element: Box::new(element),
                    length: length_arg.unwrap(),
                };
            }

            // F-0723: no other type takes arguments.
            self.error(format!("unsupported generic type {} in {}", name, self.file));
            return TypeNode::Custom(name);
        }

        resolve_named_type(&name)
    }

    // -----------------------------------------------------------------------
    // Block / statement parsing
    // -----------------------------------------------------------------------

    fn parse_block(&mut self) -> Vec<Statement> {
        self.expect_tok(&TokenType::LBrace);
        let mut stmts: Vec<Statement> = Vec::new();
        while !matches!(self.current().typ, TokenType::RBrace | TokenType::Eof) {
            self.skip_semis();
            if matches!(self.current().typ, TokenType::RBrace | TokenType::Eof) {
                break;
            }
            if let Some(s) = self.parse_statement() {
                stmts.push(s);
            } else {
                // Defensive — advance to avoid an infinite loop on malformed input.
                self.advance();
            }
            self.skip_semis();
        }
        // F-0016: `}` is required; end of input does not close the body.
        self.expect_tok(&TokenType::RBrace);
        stmts
    }

    fn parse_statement(&mut self) -> Option<Statement> {
        self.nested(None, |p| p.parse_statement_inner())
    }

    fn parse_statement_inner(&mut self) -> Option<Statement> {
        let loc = self.loc();

        match self.current().typ.clone() {
            TokenType::If => {
                self.advance();
                self.expect_tok(&TokenType::LParen);
                let cond = self.parse_expr()?;
                self.expect_tok(&TokenType::RParen);
                let then_branch = self.parse_block_or_stmt();
                let else_branch = if matches!(self.current().typ, TokenType::Else) {
                    self.advance();
                    if matches!(self.current().typ, TokenType::If) {
                        // `else if` — wrap in a single-element branch.
                        let nested = self.parse_statement()?;
                        Some(vec![nested])
                    } else {
                        Some(self.parse_block_or_stmt())
                    }
                } else {
                    None
                };
                Some(Statement::IfStatement {
                    condition: cond,
                    then_branch,
                    else_branch,
                    source_location: loc,
                })
            }

            TokenType::For => {
                self.advance();
                self.parse_for_statement(loc)
            }

            // F-0789: the Java `assert` keyword statement is not Rúnar's
            // assertion (it used to parse as a call to the builtin `assert`).
            // Refuse it and skip to the `;`, which the block loop consumes.
            TokenType::Ident(ref n) if n == "assert" => {
                self.error(JAVA_ASSERT_STATEMENT);
                while !matches!(self.current().typ, TokenType::Semi | TokenType::RBrace | TokenType::Eof) {
                    self.advance();
                }
                None
            }

            TokenType::Return => {
                self.advance();
                let value = if matches!(
                    self.current().typ,
                    TokenType::Semi | TokenType::RBrace | TokenType::Eof
                ) {
                    None
                } else {
                    self.parse_expr()
                };
                self.expect_semi("return"); // F-0361: required, as in javac
                Some(Statement::ReturnStatement {
                    value,
                    source_location: loc,
                })
            }

            _ => {
                // Could be:
                //   <Type> <ident> (= <expr>)? ;   (local var decl)
                //   <lhs> = <expr> ;               (assignment)
                //   <expr> ;                       (expression statement)
                //
                // We distinguish a variable declaration from an assignment/
                // expression by looking ahead for the classic `Type name =`
                // or `Type name ;` shape. If the first two tokens are
                // `Ident Ident` that's a decl with no initializer or with
                // a following `=`. Qualified / generic types (`FixedArray<T,N> foo`)
                // are also declarations.
                if self.looks_like_var_decl() {
                    self.parse_var_decl(loc)
                } else {
                    let lhs = self.parse_expr()?;
                    self.parse_expr_statement_tail(lhs, loc)
                }
            }
        }
    }

    fn parse_block_or_stmt(&mut self) -> Vec<Statement> {
        if matches!(self.current().typ, TokenType::LBrace) {
            self.parse_block()
        } else if let Some(s) = self.parse_statement() {
            vec![s]
        } else {
            Vec::new()
        }
    }

    /// Heuristic: does the current position begin a local-variable decl?
    ///
    /// A declaration starts with a type. In the Rúnar subset, a type is one
    /// of:
    ///   - a bare identifier that is a known primitive / custom type name,
    ///     followed by another identifier (the variable name)
    ///   - `FixedArray<...>` followed by an identifier
    ///   - a qualified name `a.b.c` followed by an identifier
    ///   - a built-in Java keyword type like `boolean`
    fn looks_like_var_decl(&self) -> bool {
        // Scan tokens from self.pos without side effects.
        // We accept: (Ident | boolean-keyword) (. Ident)* (<...>)? Ident (= | ;)
        let mut i = self.pos;

        // `boolean` is lexed as Ident in our tokenizer since we don't
        // special-case it. For resilience we check both.
        match self.tokens.get(i).map(|t| &t.typ) {
            Some(TokenType::Ident(_)) => {}
            _ => return false,
        }
        i += 1;

        // Qualified-name segments (unlikely in Rúnar Java but tolerated).
        while matches!(self.tokens.get(i).map(|t| &t.typ), Some(TokenType::Dot)) {
            match self.tokens.get(i + 1).map(|t| &t.typ) {
                Some(TokenType::Ident(_)) => {
                    i += 2;
                }
                _ => return false,
            }
        }

        // Optional generic type arguments: skip balanced `<...>`.
        if matches!(self.tokens.get(i).map(|t| &t.typ), Some(TokenType::Lt)) {
            let mut depth = 1usize;
            i += 1;
            while let Some(tok) = self.tokens.get(i) {
                match &tok.typ {
                    TokenType::Lt => {
                        depth += 1;
                        i += 1;
                    }
                    TokenType::Gt => {
                        depth -= 1;
                        i += 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    TokenType::Shr => {
                        // closes two levels
                        if depth >= 2 {
                            depth -= 2;
                        } else {
                            depth = 0;
                        }
                        i += 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    TokenType::Eof
                    | TokenType::LBrace
                    | TokenType::RBrace
                    | TokenType::Semi => return false,
                    _ => {
                        i += 1;
                    }
                }
            }
        }

        // After the type, we need: <Ident> (= | ;) to be a var decl.
        let after_type = self.tokens.get(i).map(|t| &t.typ);
        if !matches!(after_type, Some(TokenType::Ident(_))) {
            return false;
        }
        let after_ident = self.tokens.get(i + 1).map(|t| &t.typ);
        matches!(after_ident, Some(TokenType::Eq) | Some(TokenType::Semi))
    }

    fn parse_var_decl(&mut self, loc: SourceLocation) -> Option<Statement> {
        let var_type = self.parse_type();
        let name = self.expect_ident();
        if !matches!(self.current().typ, TokenType::Eq) {
            self.error(format!(
                "local variable {} must have an initializer in {}",
                name, self.file
            ));
            self.match_tok(&TokenType::Semi);
            return None;
        }
        self.advance(); // consume '='
        let init = self.parse_expr()?;
        self.expect_semi("variable declaration"); // F-0361: required, as in javac
        Some(Statement::VariableDecl {
            name,
            var_type: Some(var_type),
            mutable: true,
            init,
            source_location: loc,
        })
    }

    /// Given an already-parsed LHS expression, recognise the rest of an
    /// expression-statement or assignment.
    fn parse_expr_statement_tail(
        &mut self,
        lhs: Expression,
        loc: SourceLocation,
    ) -> Option<Statement> {
        match self.current().typ.clone() {
            TokenType::Eq => {
                self.advance();
                let rhs = self.parse_expr()?;
                self.expect_semi("assignment"); // F-0361: required, as in javac
                Some(Statement::Assignment {
                    target: lhs,
                    value: rhs,
                    source_location: loc,
                })
            }
            ref t if compound_op(t).is_some() => {
                let op = compound_op(t).unwrap();
                self.advance();
                let rhs = self.parse_expr()?;
                self.expect_semi("compound assignment"); // F-0361: required, as in javac
                let new_val = Expression::BinaryExpr {
                    operand_type: Default::default(),
                    op,
                    left: Box::new(lhs.clone()),
                    right: Box::new(rhs),
                    source_location: None,
                };
                Some(Statement::Assignment {
                    target: lhs,
                    value: new_val,
                    source_location: loc,
                })
            }
            TokenType::PlusPlus => {
                self.advance();
                self.expect_semi("expression statement"); // F-0361: required, as in javac
                Some(Statement::ExpressionStatement {
                    expression: Expression::IncrementExpr {
                        operand: Box::new(lhs),
                        prefix: false,
                    },
                    source_location: loc,
                })
            }
            TokenType::MinusMinus => {
                self.advance();
                self.expect_semi("expression statement"); // F-0361: required, as in javac
                Some(Statement::ExpressionStatement {
                    expression: Expression::DecrementExpr {
                        operand: Box::new(lhs),
                        prefix: false,
                    },
                    source_location: loc,
                })
            }
            _ => {
                self.expect_semi("expression statement"); // F-0361: required, as in javac
                Some(Statement::ExpressionStatement {
                    expression: lhs,
                    source_location: loc,
                })
            }
        }
    }

    fn parse_for_statement(&mut self, loc: SourceLocation) -> Option<Statement> {
        // `for (<init> ; <cond> ; <update>) <body>`.
        self.expect_tok(&TokenType::LParen);

        // Init: must be a single variable declaration.
        let init_loc = self.loc();
        let init = if self.looks_like_var_decl() {
            self.parse_var_decl(init_loc)?
        } else {
            self.error(format!(
                "for-loop must declare a single loop variable in {}",
                self.file
            ));
            return None;
        };

        // Condition
        let cond = self.parse_expr()?;
        self.expect_semi("for-loop condition"); // F-0361: required, as in javac

        // Update: assignment-like expression statement, no trailing `;`.
        let update_loc = self.loc();
        let update = {
            let lhs = self.parse_expr()?;
            self.parse_for_update_tail(lhs, update_loc)?
        };

        self.expect_tok(&TokenType::RParen);
        let body = self.parse_block_or_stmt();
        Some(Statement::ForStatement {
            init: Box::new(init),
            condition: cond,
            update: Box::new(update),
            body,
            source_location: loc,
        })
    }

    fn parse_for_update_tail(
        &mut self,
        lhs: Expression,
        loc: SourceLocation,
    ) -> Option<Statement> {
        match self.current().typ.clone() {
            TokenType::Eq => {
                self.advance();
                let rhs = self.parse_expr()?;
                Some(Statement::Assignment {
                    target: lhs,
                    value: rhs,
                    source_location: loc,
                })
            }
            ref t if compound_op(t).is_some() => {
                let op = compound_op(t).unwrap();
                self.advance();
                let rhs = self.parse_expr()?;
                let new_val = Expression::BinaryExpr {
                    operand_type: Default::default(),
                    op,
                    left: Box::new(lhs.clone()),
                    right: Box::new(rhs),
                    source_location: None,
                };
                Some(Statement::Assignment {
                    target: lhs,
                    value: new_val,
                    source_location: loc,
                })
            }
            TokenType::PlusPlus => {
                self.advance();
                Some(Statement::ExpressionStatement {
                    expression: Expression::IncrementExpr {
                        operand: Box::new(lhs),
                        prefix: false,
                    },
                    source_location: loc,
                })
            }
            TokenType::MinusMinus => {
                self.advance();
                Some(Statement::ExpressionStatement {
                    expression: Expression::DecrementExpr {
                        operand: Box::new(lhs),
                        prefix: false,
                    },
                    source_location: loc,
                })
            }
            _ => Some(Statement::ExpressionStatement {
                expression: lhs,
                source_location: loc,
            }),
        }
    }

    // -----------------------------------------------------------------------
    // Expression parsing (precedence climbing)
    // -----------------------------------------------------------------------

    fn parse_expr(&mut self) -> Option<Expression> {
        self.nested(None, |p| p.parse_ternary())
    }

    fn parse_ternary(&mut self) -> Option<Expression> {
        let cond = self.parse_or()?;
        if matches!(self.current().typ, TokenType::Question) {
            self.advance();
            let consequent = self.parse_expr()?;
            self.expect_tok(&TokenType::Colon);
            let alternate = self.parse_expr()?;
            return Some(Expression::TernaryExpr {
                condition: Box::new(cond),
                consequent: Box::new(consequent),
                alternate: Box::new(alternate),
            });
        }
        Some(cond)
    }

    fn parse_or(&mut self) -> Option<Expression> {
        let start = self.loc();
        let mut left = self.parse_and()?;
        let mut dt = DepthTracker::new();
        while matches!(self.current().typ, TokenType::PipePipe) {
            self.advance();
            let right = self.parse_and()?;
            if !self.grow(&mut dt, &left, &[&right]) { break; }
            left = Expression::BinaryExpr {
                operand_type: Default::default(),
                op: BinaryOp::Or,
                left: Box::new(left),
                right: Box::new(right),
                source_location: Some(start.clone()),
            };
        }
        Some(left)
    }

    fn parse_and(&mut self) -> Option<Expression> {
        let start = self.loc();
        let mut left = self.parse_bitor()?;
        let mut dt = DepthTracker::new();
        while matches!(self.current().typ, TokenType::AmpAmp) {
            self.advance();
            let right = self.parse_bitor()?;
            if !self.grow(&mut dt, &left, &[&right]) { break; }
            left = Expression::BinaryExpr {
                operand_type: Default::default(),
                op: BinaryOp::And,
                left: Box::new(left),
                right: Box::new(right),
                source_location: Some(start.clone()),
            };
        }
        Some(left)
    }

    fn parse_bitor(&mut self) -> Option<Expression> {
        let start = self.loc();
        let mut left = self.parse_bitxor()?;
        let mut dt = DepthTracker::new();
        while matches!(self.current().typ, TokenType::Pipe) {
            self.advance();
            let right = self.parse_bitxor()?;
            if !self.grow(&mut dt, &left, &[&right]) { break; }
            left = Expression::BinaryExpr {
                operand_type: Default::default(),
                op: BinaryOp::BitOr,
                left: Box::new(left),
                right: Box::new(right),
                source_location: Some(start.clone()),
            };
        }
        Some(left)
    }

    fn parse_bitxor(&mut self) -> Option<Expression> {
        let start = self.loc();
        let mut left = self.parse_bitand()?;
        let mut dt = DepthTracker::new();
        while matches!(self.current().typ, TokenType::Caret) {
            self.advance();
            let right = self.parse_bitand()?;
            if !self.grow(&mut dt, &left, &[&right]) { break; }
            left = Expression::BinaryExpr {
                operand_type: Default::default(),
                op: BinaryOp::BitXor,
                left: Box::new(left),
                right: Box::new(right),
                source_location: Some(start.clone()),
            };
        }
        Some(left)
    }

    fn parse_bitand(&mut self) -> Option<Expression> {
        let start = self.loc();
        let mut left = self.parse_equality()?;
        let mut dt = DepthTracker::new();
        while matches!(self.current().typ, TokenType::Amp) {
            self.advance();
            let right = self.parse_equality()?;
            if !self.grow(&mut dt, &left, &[&right]) { break; }
            left = Expression::BinaryExpr {
                operand_type: Default::default(),
                op: BinaryOp::BitAnd,
                left: Box::new(left),
                right: Box::new(right),
                source_location: Some(start.clone()),
            };
        }
        Some(left)
    }

    fn parse_equality(&mut self) -> Option<Expression> {
        // N-505: a comparison node is located at its first token, as the TS
        // reference's Java parser locates it (folded `compareTo` included).
        let start = self.loc();
        let mut left = self.parse_relational()?;
        let mut dt = DepthTracker::new();
        loop {
            let op = match self.current().typ {
                TokenType::EqEq => BinaryOp::StrictEq,
                TokenType::BangEq => BinaryOp::StrictNe,
                _ => break,
            };
            self.advance();
            let right = self.parse_relational()?;
            if !self.grow(&mut dt, &left, &[&right]) { break; }
            // compareTo folding can make the node shallower; re-measure then.
            let refolds = compare_to_receiver_arg(&left).is_some() || compare_to_receiver_arg(&right).is_some();
            left = fold_compare_to_zero(op, left, right, start.clone());
            if refolds {
                dt = DepthTracker::new();
            }
        }
        Some(left)
    }

    fn parse_relational(&mut self) -> Option<Expression> {
        // N-505: a comparison node is located at its first token, as the TS
        // reference's Java parser locates it (folded `compareTo` included).
        let start = self.loc();
        let mut left = self.parse_shift()?;
        let mut dt = DepthTracker::new();
        loop {
            // Inside a generic type-argument list, `>` is a closer, not an operator.
            if self.type_args_depth > 0
                && matches!(self.current().typ, TokenType::Gt | TokenType::Shr | TokenType::GtEq)
            {
                break;
            }
            let op = match self.current().typ {
                TokenType::Lt => BinaryOp::Lt,
                TokenType::LtEq => BinaryOp::Le,
                TokenType::Gt => BinaryOp::Gt,
                TokenType::GtEq => BinaryOp::Ge,
                _ => break,
            };
            self.advance();
            let right = self.parse_shift()?;
            if !self.grow(&mut dt, &left, &[&right]) { break; }
            // compareTo folding can make the node shallower; re-measure then.
            let refolds = compare_to_receiver_arg(&left).is_some() || compare_to_receiver_arg(&right).is_some();
            left = fold_compare_to_zero(op, left, right, start.clone());
            if refolds {
                dt = DepthTracker::new();
            }
        }
        Some(left)
    }

    fn parse_shift(&mut self) -> Option<Expression> {
        let start = self.loc();
        let mut left = self.parse_additive()?;
        let mut dt = DepthTracker::new();
        loop {
            if self.type_args_depth > 0 && matches!(self.current().typ, TokenType::Shr) {
                break;
            }
            let op = match self.current().typ {
                TokenType::Shl => BinaryOp::Shl,
                TokenType::Shr => BinaryOp::Shr,
                _ => break,
            };
            self.advance();
            let right = self.parse_additive()?;
            if !self.grow(&mut dt, &left, &[&right]) { break; }
            left = Expression::BinaryExpr {
                operand_type: Default::default(),
                op,
                left: Box::new(left),
                right: Box::new(right),
                source_location: Some(start.clone()),
            };
        }
        Some(left)
    }

    fn parse_additive(&mut self) -> Option<Expression> {
        let start = self.loc();
        let mut left = self.parse_multiplicative()?;
        let mut dt = DepthTracker::new();
        loop {
            let op = match self.current().typ {
                TokenType::Plus => BinaryOp::Add,
                TokenType::Minus => BinaryOp::Sub,
                _ => break,
            };
            self.advance();
            let right = self.parse_multiplicative()?;
            if !self.grow(&mut dt, &left, &[&right]) { break; }
            left = Expression::BinaryExpr {
                operand_type: Default::default(),
                op,
                left: Box::new(left),
                right: Box::new(right),
                source_location: Some(start.clone()),
            };
        }
        Some(left)
    }

    fn parse_multiplicative(&mut self) -> Option<Expression> {
        let start = self.loc();
        let mut left = self.parse_unary()?;
        let mut dt = DepthTracker::new();
        loop {
            let op = match self.current().typ {
                TokenType::Star => BinaryOp::Mul,
                TokenType::Slash => BinaryOp::Div,
                TokenType::Percent => BinaryOp::Mod,
                _ => break,
            };
            self.advance();
            let right = self.parse_unary()?;
            if !self.grow(&mut dt, &left, &[&right]) { break; }
            left = Expression::BinaryExpr {
                operand_type: Default::default(),
                op,
                left: Box::new(left),
                right: Box::new(right),
                source_location: Some(start.clone()),
            };
        }
        Some(left)
    }

    fn parse_unary(&mut self) -> Option<Expression> {
        let op_loc = self.loc();
        match self.current().typ.clone() {
            TokenType::Bang => {
                self.advance();
                let operand = self.nested(None, |p| p.parse_unary())?;
                Some(Expression::UnaryExpr {
                    operand_type: Default::default(),
                    op: UnaryOp::Not,
                    operand: Box::new(operand),
                    source_location: Some(op_loc.clone()),
                })
            }
            TokenType::Minus => {
                self.advance();
                // F-026 / JLS 3.10.1: `2147483648` and `9223372036854775808L`
                // are legal only as the direct operand of this minus.
                if let TokenType::NegOnlyNumber(n, _) = self.current().typ.clone() {
                    self.tokens[self.pos].typ = TokenType::Number(n);
                }
                let operand = self.nested(None, |p| p.parse_unary())?;
                Some(Expression::UnaryExpr {
                    operand_type: Default::default(),
                    op: UnaryOp::Neg,
                    operand: Box::new(operand),
                    source_location: Some(op_loc.clone()),
                })
            }
            TokenType::Plus => {
                // Unary `+` is identity. F-213: it still recurses (+1).
                self.advance();
                self.nested(None, |p| p.parse_unary())
            }
            TokenType::Tilde => {
                self.advance();
                let operand = self.nested(None, |p| p.parse_unary())?;
                Some(Expression::UnaryExpr {
                    operand_type: Default::default(),
                    op: UnaryOp::BitNot,
                    operand: Box::new(operand),
                    source_location: Some(op_loc.clone()),
                })
            }
            TokenType::PlusPlus => {
                self.advance();
                let operand = self.nested(None, |p| p.parse_unary())?;
                Some(Expression::IncrementExpr {
                    operand: Box::new(operand),
                    prefix: true,
                })
            }
            TokenType::MinusMinus => {
                self.advance();
                let operand = self.nested(None, |p| p.parse_unary())?;
                Some(Expression::DecrementExpr {
                    operand: Box::new(operand),
                    prefix: true,
                })
            }
            _ => self.parse_postfix(),
        }
    }

    fn parse_postfix(&mut self) -> Option<Expression> {
        // F-0363 (round 3): true while the expression so far is written with
        // identifiers and dots alone (no parentheses, call or index anywhere).
        let mut name_chain = matches!(self.current().typ, TokenType::Ident(_));
        // Whether this loop built (and so already checked) a call.
        let mut built_call = false;
        let mut expr = self.parse_primary()?;
        let mut dt = DepthTracker::new();

        loop {
            match self.current().typ.clone() {
                TokenType::Dot => {
                    self.advance();
                    let prop = self.expect_ident();
                    if !self.grow(&mut dt, &expr, &[]) { break; }

                    if matches!(self.current().typ, TokenType::LParen) {
                        self.mark_intrinsic_string(false, prop == "fromHex");
                        let args = self.parse_call_args();
                        // The member node above is accounted; now the call.
                        let arg_refs: Vec<&Expression> = args.iter().collect();
                        if !self.grow(&mut dt, &expr, &arg_refs) { break; }
                        // A promoted literal is a leaf: re-measure from it.
                        dt = DepthTracker::new();
                        let chain = name_chain;
                        name_chain = false;
                        built_call = true;
                        expr = self.promote_checked(
                            Expression::CallExpr {
                                callee: Box::new(Expression::MemberExpr {
                                    object: Box::new(expr),
                                    property: prop,
                                }),
                                args,
                                asm_return_type: None,
                            },
                            chain,
                        );
                    } else if matches!(&expr, Expression::Identifier { name, .. } if name == "this") {
                        // F-0039: `(this).foo`. A parenthesised `this` reaches
                        // the postfix loop as Identifier("this"); it is the
                        // same property access `this.foo` is (see the `This`
                        // arm of parse_primary).
                        expr = Expression::PropertyAccess { property: prop, source_location: None };
                    } else {
                        expr = Expression::MemberExpr {
                            object: Box::new(expr),
                            property: prop,
                        };
                    }
                }
                TokenType::LBracket => {
                    name_chain = false;
                    self.advance();
                    let index = self.parse_expr()?;
                    self.expect_tok(&TokenType::RBracket);
                    if !self.grow(&mut dt, &expr, &[&index]) { break; }
                    expr = Expression::IndexAccess {
                        object: Box::new(expr),
                        index: Box::new(index),
                    };
                }
                TokenType::LParen => {
                    let is_asm = name_chain && matches!(&expr, Expression::Identifier { name, .. } if name == "asm");
                    self.mark_intrinsic_string(is_asm, false);
                    let args = self.parse_call_args();
                    let arg_refs: Vec<&Expression> = args.iter().collect();
                    if !self.grow(&mut dt, &expr, &arg_refs) { break; }
                    // A promoted literal is a leaf: re-measure from it.
                    dt = DepthTracker::new();
                    name_chain = false;
                    built_call = true;
                    expr = self.promote_checked(
                        Expression::CallExpr {
                            callee: Box::new(expr),
                            args,
                            asm_return_type: None,
                        },
                        false,
                    );
                }
                TokenType::PlusPlus => {
                    name_chain = false;
                    self.advance();
                    if !self.grow(&mut dt, &expr, &[]) { break; }
                    expr = Expression::IncrementExpr {
                        operand: Box::new(expr),
                        prefix: false,
                    };
                }
                TokenType::MinusMinus => {
                    name_chain = false;
                    self.advance();
                    if !self.grow(&mut dt, &expr, &[]) { break; }
                    expr = Expression::DecrementExpr {
                        operand: Box::new(expr),
                        prefix: false,
                    };
                }
                _ => break,
            }
        }

        // Special-case recognition now that we've built the call expression:
        // promote `<Type>.fromHex("hex")` and `BigInteger.valueOf(<int>)` to
        // literal AST nodes — mirroring the Java reference parser's
        // `convertCall` helper. A call the loop built already went through
        // `promote_checked`, which reported any `fromHex` receiver; this pass
        // must neither report it again nor fold it (F-0363 round 3). A call
        // the primary built (`this.m(...)`) is checked here, never folded.
        expr = if built_call {
            promote_literal_calls(expr, false)
        } else {
            self.promote_checked(expr, false)
        };
        Some(expr)
    }

    fn parse_call_args(&mut self) -> Vec<Expression> {
        self.expect_tok(&TokenType::LParen);
        let mut args: Vec<Expression> = Vec::new();
        while !matches!(self.current().typ, TokenType::RParen | TokenType::Eof) {
            if let Some(arg) = self.parse_expr() {
                args.push(arg);
            } else {
                break;
            }
            if !self.match_tok(&TokenType::Comma) {
                break;
            }
        }
        self.expect_tok(&TokenType::RParen);
        args
    }

    fn parse_primary(&mut self) -> Option<Expression> {
        match self.current().typ.clone() {
            TokenType::Number(n) => {
                self.advance();
                Some(Expression::BigIntLiteral { value: BigInt::from(n) })
            }
            TokenType::NegOnlyNumber(n, text) => {
                self.error(invalid_integer_literal("java", &text));
                self.advance();
                Some(Expression::BigIntLiteral { value: BigInt::from(n) })
            }
            TokenType::True => {
                self.advance();
                Some(Expression::BoolLiteral { value: true })
            }
            TokenType::False => {
                self.advance();
                Some(Expression::BoolLiteral { value: false })
            }
            TokenType::StringLit(s) => {
                // A string literal is the argument of `<X>.fromHex("hex")`
                // (`promote_literal_calls` unwraps it after the postfix parse)
                // or the body of `asm("hex", ...)`. F-0426: Java reads any
                // other as text, never as hex bytes, so it is refused.
                if self.hex_string_pos != Some(self.pos) {
                    self.error(JAVA_BARE_STRING);
                }
                let lit_loc = self.loc();
                self.advance();
                Some(Expression::ByteStringLiteral { value: s, source_location: Some(lit_loc) })
            }
            TokenType::Null => {
                self.error(format!("null literals are unsupported in {}", self.file));
                self.advance();
                Some(Expression::BoolLiteral { value: false })
            }
            TokenType::LParen => {
                self.advance();
                let expr = self.parse_expr()?;
                self.expect_tok(&TokenType::RParen);
                Some(expr)
            }
            TokenType::This => {
                self.advance();
                // `this.foo` is a PropertyAccess. Any use of `this` not
                // followed by a member select stays as Identifier("this").
                if matches!(self.current().typ, TokenType::Dot) {
                    self.advance();
                    let prop = self.expect_ident();
                    if matches!(self.current().typ, TokenType::LParen) {
                        // `this.method(args)` → CallExpr(MemberExpr(this, method), args).
                        let args = self.parse_call_args();
                        return Some(Expression::CallExpr {
                            callee: Box::new(Expression::MemberExpr {
                                object: Box::new(Expression::Identifier {
                                    name: "this".to_string(),
                                    source_location: None,
                                }),
                                property: prop,
                            }),
                            args,
                            asm_return_type: None,
                        });
                    }
                    return Some(Expression::PropertyAccess { property: prop, source_location: None });
                }
                Some(Expression::Identifier {
                    name: "this".to_string(),
                    source_location: None,
                })
            }
            TokenType::Super => {
                self.advance();
                // `super(args)` inside a constructor body.
                if matches!(self.current().typ, TokenType::LParen) {
                    let args = self.parse_call_args();
                    return Some(Expression::CallExpr {
                        callee: Box::new(Expression::Identifier {
                            name: "super".to_string(),
                            source_location: None,
                        }),
                        args,
                        asm_return_type: None,
                    });
                }
                // `super.method(args)` — fall back to an identifier followed
                // by postfix handling.
                Some(Expression::Identifier {
                    name: "super".to_string(),
                    source_location: None,
                })
            }
            TokenType::New => {
                self.advance();
                // Support `new T[]{...}` / `new T[N]{...}` array literals AND
                // `new BigInteger("decimal" [, radix])` (oversize-bigint
                // escape hatch — see parser_java.go for the rationale).
                // F-0362 (round 2): `new T<...>` is generic array creation,
                // which javac refuses; parse_type used to accept the
                // arguments, so the verdict depended on the `>>` spelling.
                {
                    let mut k = 1;
                    while matches!(self.peek_at(k).typ, TokenType::Dot)
                        && matches!(self.peek_at(k + 1).typ, TokenType::Ident(_))
                    {
                        k += 2;
                    }
                    if matches!(self.current().typ, TokenType::Ident(_))
                        && matches!(self.peek_at(k).typ, TokenType::Lt)
                    {
                        self.error(JAVA_GENERIC_NEW);
                    }
                }
                let elem_type = self.parse_type();
                // Detect `new BigInteger("...")`.
                if matches!(elem_type, TypeNode::Primitive(PrimitiveTypeName::Bigint))
                    && matches!(self.current().typ, TokenType::LParen)
                {
                    self.advance(); // '('
                    if let TokenType::StringLit(raw) = self.current().typ.clone() {
                        self.advance();
                        let mut radix: u32 = 10;
                        if matches!(self.current().typ, TokenType::Comma) {
                            self.advance();
                            if let TokenType::Number(n) = self.current().typ.clone() {
                                self.advance();
                                // An out-of-u32 radix must not wrap into range
                                // (2^32 + 16 is not 16); 0 is refused below.
                                radix = u32::try_from(n).unwrap_or(0);
                            } else {
                                // F-0757: a bare comma or a non-literal radix
                                // used to keep radix 10.
                                self.error(format!(
                                    "cannot parse 'new BigInteger({:?}, ...)': the radix must be an integer literal from 2 to 36",
                                    raw
                                ));
                                radix = 0;
                            }
                        }
                        // F-0757: the argument list must close here.
                        self.expect_tok(&TokenType::RParen);
                        // Parse the decimal/hex string into a full-precision
                        // BigInt. With the AST widened to `num_bigint::BigInt`,
                        // 256-bit constants (e.g. the secp256k1 group order
                        // used in schnorr-zkp's s-bound assert) round-trip
                        // losslessly through ANF / Stack IR.
                        // An unparseable string is a diagnostic, never a
                        // silent 0 (F-0135), matching the Go tier's message.
                        let value = match parse_radix_to_bigint(&raw, radix) {
                            Some(v) => v,
                            None => {
                                self.error(format!(
                                    "cannot parse 'new BigInteger({:?}, {})'",
                                    raw, radix
                                ));
                                BigInt::from(0)
                            }
                        };
                        return Some(Expression::BigIntLiteral { value });
                    }
                    // Unknown shape: consume balanced parens, emit zero.
                    let mut depth = 1i32;
                    while depth > 0 && !matches!(self.current().typ, TokenType::Eof) {
                        match self.current().typ {
                            TokenType::LParen => depth += 1,
                            TokenType::RParen => depth -= 1,
                            _ => {}
                        }
                        self.advance();
                    }
                    self.error(
                        "`new BigInteger(...)` only supports string-literal forms".to_string(),
                    );
                    return Some(Expression::BigIntLiteral { value: BigInt::from(0) });
                }
                self.expect_tok(&TokenType::LBracket);
                // Optional length expression is allowed but ignored; the
                // initializer list is authoritative.
                if !matches!(self.current().typ, TokenType::RBracket) {
                    let _ = self.parse_expr();
                }
                self.expect_tok(&TokenType::RBracket);
                // Trailing empty bracket pairs (for multi-dim arrays) get
                // consumed gracefully.
                while matches!(self.current().typ, TokenType::LBracket) {
                    self.advance();
                    if !matches!(self.current().typ, TokenType::RBracket) {
                        let _ = self.parse_expr();
                    }
                    self.match_tok(&TokenType::RBracket);
                }

                if !matches!(self.current().typ, TokenType::LBrace) {
                    self.error(format!(
                        "new-array expressions must have an initializer list in {}",
                        self.file
                    ));
                    return Some(Expression::ArrayLiteral { elements: Vec::new() });
                }
                self.advance(); // '{'
                let mut elements: Vec<Expression> = Vec::new();
                while !matches!(self.current().typ, TokenType::RBrace | TokenType::Eof) {
                    if let Some(e) = self.parse_expr() {
                        elements.push(e);
                    } else {
                        break;
                    }
                    if !self.match_tok(&TokenType::Comma) {
                        break;
                    }
                }
                self.expect_tok(&TokenType::RBrace);
                Some(Expression::ArrayLiteral { elements })
            }
            TokenType::Ident(name) => {
                let ident_loc = self.loc();
                self.advance();
                // `BigInteger.ZERO/ONE/TWO/TEN` or `Bigint.ZERO/ONE/TWO/TEN`
                // → BigIntLiteral. The Bigint wrapper re-exports the same
                // constants so both spellings are accepted. Match eagerly
                // before falling through to generic member-access parsing.
                if (name == "BigInteger" || name == "Bigint")
                    && matches!(self.current().typ, TokenType::Dot)
                {
                    let next_name = match self.peek_at(1).typ.clone() {
                        TokenType::Ident(n) => n,
                        _ => String::new(),
                    };
                    // Peek one further to distinguish constants from `valueOf(...)`.
                    let two_ahead = self.peek_at(2).typ.clone();
                    if matches!(two_ahead, TokenType::LParen) {
                        // Constructor call `BigInteger.valueOf(N)` — handled by
                        // the normal call path; promote_literal_calls lifts it.
                        // fall through
                    } else {
                        match next_name.as_str() {
                            "ZERO" => {
                                self.advance(); // '.'
                                self.advance(); // ZERO
                                return Some(Expression::BigIntLiteral { value: BigInt::from(0) });
                            }
                            "ONE" => {
                                self.advance();
                                self.advance();
                                return Some(Expression::BigIntLiteral { value: BigInt::from(1) });
                            }
                            "TWO" => {
                                self.advance();
                                self.advance();
                                return Some(Expression::BigIntLiteral { value: BigInt::from(2) });
                            }
                            "TEN" => {
                                self.advance();
                                self.advance();
                                return Some(Expression::BigIntLiteral { value: BigInt::from(10) });
                            }
                            _ => {}
                        }
                    }
                }
                Some(Expression::Identifier { name, source_location: Some(ident_loc) })
            }
            _ => {
                self.error(format!(
                    "unsupported expression token {:?}",
                    self.current().typ
                ));
                None
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Literal-call promotion
// ---------------------------------------------------------------------------

/// Recognise the literal-as-call and Bigint-wrapper identity shapes:
///   - `<X>.fromHex("hex")`               → `ByteStringLiteral`
///   - `BigInteger.valueOf(<int literal>)` → `BigIntLiteral`
///   - `Bigint.of(<int literal>)`          → `BigIntLiteral`
///   - `Bigint.of(<expr>)`                 → `<expr>` (identity wrap)
///   - `BigInteger.valueOf(<expr>)`        → `<expr>` (identity wrap)
///   - `<expr>.value()`                    → `<expr>` (identity unwrap)
///   - `a.plus(b)` / `a.minus(b)` / ...    → `BinaryExpr` (Bigint arith)
///   - `a.neg()`                           → `UnaryExpr(-)`
///   - `a.abs()`                           → `CallExpr(abs, a)` (builtin)
///   - `assertThat(c)`                     → `CallExpr(assert, c)`
/// Parse a digit string in the given radix into an arbitrary-precision
/// `BigInt`; `None` on invalid digits. Used to capture 256-bit constants (e.g. the secp256k1 group
/// order in schnorr-zkp's s-bound assert) without truncation.
///
/// Accepts what `java.math.BigInteger(String, int)` accepts: one optional
/// leading `+` or `-`, then at least one digit of `radix` (2..=36). Anything
/// else (empty, sign only, embedded sign, whitespace, `_`) is `None` (F-0135,
/// F-0458).
fn parse_radix_to_bigint(s: &str, radix: u32) -> Option<BigInt> {
    if !(2..=36).contains(&radix) {
        return None;
    }
    let (negative, s) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if s.is_empty() {
        return None;
    }
    let mut value = BigInt::from(0);
    let radix_bi = BigInt::from(radix);
    for ch in s.chars() {
        let d = ch.to_digit(radix)?;
        value = value * &radix_bi + BigInt::from(d);
    }
    Some(if negative { -value } else { value })
}

///
/// This is the Rust analogue of the Java parser's `convertCall` helper.
fn promote_literal_calls(expr: Expression, fold_from_hex: bool) -> Expression {
    if let Expression::CallExpr { callee, args, .. } = &expr {
        // X.fromHex("hex") → ByteStringLiteral(hex)
        if args.len() == 1 {
            if let Expression::MemberExpr { property, .. } = callee.as_ref() {
                if property == "fromHex" {
                    if let Expression::ByteStringLiteral { value, source_location } = &args[0] {
                        // F-0363: only a byte-string type receiver folds; any
                        // other receiver is reported by `promote_checked`.
                        if !fold_from_hex || !is_from_hex_callee_with_factory_receiver(callee) {
                            return expr;
                        }
                        return Expression::ByteStringLiteral { value: value.clone(), source_location: source_location.clone() };
                    }
                    // Support the Java literal being a string literal converted
                    // to ByteStringLiteral above or arriving as BigIntLiteral-
                    // wrapped (unlikely). Fall through if neither shape matches.
                }
            }
        }
        // BigInteger.valueOf(<int literal>) / Bigint.of(<int literal>) → BigIntLiteral.
        // Both the bare `BigInteger.valueOf` and the fully-qualified
        // `java.math.BigInteger.valueOf` spellings are accepted.
        if args.len() == 1 {
            if let Expression::MemberExpr { .. } = callee.as_ref() {
                if is_biginteger_value_of_callee(callee) || is_bigint_of_callee(callee) {
                    if let Expression::BigIntLiteral { value } = &args[0] {
                        return Expression::BigIntLiteral { value: value.clone() };
                    }
                }
            }
        }
        // Bigint.of(<arbitrary expression>) / BigInteger.valueOf(<arbitrary expression>)
        // — identity at the Rúnar AST level. Bigint and BigInteger collapse to the
        // same BIGINT primitive, so the wrap is a no-op: lower to the inner
        // expression. Mirrors JavaParser.java's identity branch. Both bare and
        // `java.math.BigInteger.valueOf` are accepted.
        if args.len() == 1 {
            if let Expression::MemberExpr { .. } = callee.as_ref() {
                if is_biginteger_value_of_callee(callee) || is_bigint_of_callee(callee) {
                    return args[0].clone();
                }
            }
        }
        // <expr>.value() — unwrapping a Bigint back to its underlying BigInteger.
        // Symmetric no-op to Bigint.of(...) above.
        if args.is_empty() {
            if let Expression::MemberExpr { object, property } = callee.as_ref() {
                if property == "value" {
                    return (**object).clone();
                }
            }
        }
        // <expr>.toByteString() — Java-side coercion of Point / Bigint / Sig /
        // PubKey wrappers to their raw byte form. Rúnar Point is structurally a
        // ByteString so the TS canonical sources pass Points directly to
        // builtins like `cat`. Lower to a no-op (drop the call, keep the
        // receiver) so the Java IR matches the canonical IR byte-for-byte.
        if args.is_empty() {
            if let Expression::MemberExpr { object, property } = callee.as_ref() {
                if property == "toByteString" {
                    return (**object).clone();
                }
            }
        }
        // Bigint-wrapper arithmetic methods: `a.plus(b)` → BinaryExpr(+, a, b),
        // `a.neg()` → UnaryExpr(-, a), `a.abs()` → CallExpr(abs, a). Matched by
        // method name + arity; receiver type is not consulted (parser has no
        // type info at this stage); the typechecker rejects misuse. Mirrors
        // JavaParser.tryLowerBigintMethod. The same table also accepts the JDK
        // `BigInteger` spellings (`add`, `subtract`, `multiply`, `divide`,
        // `shiftLeft`, `shiftRight`).
        if let Expression::MemberExpr { object, property } = callee.as_ref() {
            if args.len() == 1 {
                if let Some(op) = bigint_binary_method_op(property) {
                    return Expression::BinaryExpr {
                        operand_type: Default::default(),
                        op,
                        left: object.clone(),
                        right: Box::new(args[0].clone()),
                        source_location: None,
                    };
                }
            }
            if args.is_empty() && (property == "neg" || property == "negate") {
                return Expression::UnaryExpr {
                    operand_type: Default::default(),
                    op: UnaryOp::Neg,
                    operand: object.clone(),
                    source_location: None,
                };
            }
            // `a.not()` -> UnaryExpr(~, a). Mirrors java.math.BigInteger#not();
            // the Bigint wrapper exposes the same method so Rúnar Java sources
            // can use it natively.
            if args.is_empty() && property == "not" {
                return Expression::UnaryExpr {
                    operand_type: Default::default(),
                    op: UnaryOp::BitNot,
                    operand: object.clone(),
                    source_location: None,
                };
            }
            if args.is_empty() && property == "abs" {
                return Expression::CallExpr {
                    callee: Box::new(Expression::Identifier { name: "abs".to_string(), source_location: None }),
                    args: vec![(**object).clone()],
                    asm_return_type: None,
                };
            }
            // <expr>.equals(<expr>) — Java's value-equality method. Lower to
            // the canonical BinaryExpr(===, a, b). Receiver type is not
            // consulted; the typechecker rejects misuse.
            if args.len() == 1 && property == "equals" {
                return Expression::BinaryExpr {
                    operand_type: Default::default(),
                    op: BinaryOp::StrictEq,
                    left: object.clone(),
                    right: Box::new(args[0].clone()),
                    source_location: None,
                };
            }
        }
        // Static-imported `assertThat(cond)` is a builtin alias for `assert`
        // in the canonical Java BuiltinRegistry. Peer typecheckers only know
        // `assert`, so rewrite the callee here.
        if let Expression::Identifier { name, .. } = callee.as_ref() {
            if name == "assertThat" {
                return Expression::CallExpr {
                    callee: Box::new(Expression::Identifier { name: "assert".to_string(), source_location: None }),
                    args: args.clone(),
                    asm_return_type: None,
                };
            }
        }
    }
    expr
}

/// Map a Bigint-wrapper method name to its canonical BinaryOp, mirroring
/// JavaParser.BIGINT_BINARY_METHODS. Unary `neg`/`abs` are handled separately.
///
/// The map covers two spellings:
///   - Bigint wrapper (`plus`, `minus`, `times`, `div`, `mod`, `shl`, `shr`, …)
///   - JDK BigInteger (`add`, `subtract`, `multiply`, `divide`, `shiftLeft`,
///     `shiftRight`)
///
/// Both lower to the same canonical BinaryExpr.
fn bigint_binary_method_op(method: &str) -> Option<BinaryOp> {
    match method {
        // Bigint wrapper spellings.
        "plus"  => Some(BinaryOp::Add),
        "minus" => Some(BinaryOp::Sub),
        "times" => Some(BinaryOp::Mul),
        "div"   => Some(BinaryOp::Div),
        "mod"   => Some(BinaryOp::Mod),
        "shl"   => Some(BinaryOp::Shl),
        "shr"   => Some(BinaryOp::Shr),
        "and"   => Some(BinaryOp::BitAnd),
        "or"    => Some(BinaryOp::BitOr),
        "xor"   => Some(BinaryOp::BitXor),
        "gt"    => Some(BinaryOp::Gt),
        "lt"    => Some(BinaryOp::Lt),
        "ge"    => Some(BinaryOp::Ge),
        "le"    => Some(BinaryOp::Le),
        "eq"    => Some(BinaryOp::StrictEq),
        "neq"   => Some(BinaryOp::StrictNe),
        // JDK BigInteger spellings.
        "add"        => Some(BinaryOp::Add),
        "subtract"   => Some(BinaryOp::Sub),
        "multiply"   => Some(BinaryOp::Mul),
        "divide"     => Some(BinaryOp::Div),
        "shiftLeft"  => Some(BinaryOp::Shl),
        "shiftRight" => Some(BinaryOp::Shr),
        _ => None,
    }
}

/// True if `callee` names `BigInteger.valueOf` or the fully-qualified
/// `java.math.BigInteger.valueOf`.
/// F-0363: the Rúnar byte-string types that carry a static `fromHex` in the
/// Java surface (runar.lang.types.*).
const JAVA_BYTESTRING_FACTORY_TYPES: &[&str] = &[
    "ByteString", "PubKey", "Sig", "Addr", "Sha256", "Sha256Digest", "Ripemd160",
    "Point", "P256Point", "P384Point", "SigHashPreimage", "RabinSig", "RabinPubKey", "OpCodeType",
];

/// F-0363: `callee` is `T.fromHex` or `runar.lang.types.T.fromHex` with `T`
/// a byte-string type.
fn is_from_hex_callee_with_factory_receiver(callee: &Expression) -> bool {
    let Expression::MemberExpr { object, .. } = callee else { return false; };
    let is_type = |n: &str| JAVA_BYTESTRING_FACTORY_TYPES.contains(&n);
    match object.as_ref() {
        Expression::Identifier { name, .. } => is_type(name),
        Expression::MemberExpr { object: types, property: t } if is_type(t) => {
            let Expression::MemberExpr { object: lang, property: tp } = types.as_ref() else { return false; };
            if tp != "types" {
                return false;
            }
            let Expression::MemberExpr { object: base, property: lp } = lang.as_ref() else { return false; };
            lp == "lang" && matches!(base.as_ref(), Expression::Identifier { name, .. } if name == "runar")
        }
        _ => false,
    }
}

fn is_biginteger_value_of_callee(callee: &Expression) -> bool {
    let Expression::MemberExpr { object, property } = callee else { return false; };
    if property != "valueOf" {
        return false;
    }
    if let Expression::Identifier { name, .. } = object.as_ref() {
        if name == "BigInteger" {
            return true;
        }
    }
    // java.math.BigInteger
    if let Expression::MemberExpr { object: outer, property: outer_prop } = object.as_ref() {
        if outer_prop == "BigInteger" {
            if let Expression::MemberExpr { object: base, property: mid_prop } = outer.as_ref() {
                if mid_prop == "math" {
                    if let Expression::Identifier { name, .. } = base.as_ref() {
                        if name == "java" {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

/// True if `callee` is `Bigint.of`.
fn is_bigint_of_callee(callee: &Expression) -> bool {
    if let Expression::MemberExpr { object, property } = callee {
        if property == "of" {
            if let Expression::Identifier { name, .. } = object.as_ref() {
                return name == "Bigint";
            }
        }
    }
    false
}

/// Fold `<a>.compareTo(<b>) <cmp> 0` to `<a> <cmp> <b>` (and the symmetric
/// `0 <cmp> <a>.compareTo(<b>)` to `<b> <cmp> <a>`). Java's BigInteger.compareTo
/// returns -1/0/1, so the comparison-against-zero idiom is the standard JDK
/// spelling for ordered comparison on BigInteger; we collapse to a single
/// BinaryExpr so the canonical Rúnar AST matches the IR produced by
/// `<a> <cmp> <b>` in other formats. Any other shape leaves compareTo as an
/// unknown call (which the typechecker rejects loudly).
fn fold_compare_to_zero(op: BinaryOp, left: Expression, right: Expression, start: SourceLocation) -> Expression {
    use num_traits::Zero;
    if !is_comparison_op(op.clone()) {
        return Expression::BinaryExpr { operand_type: Default::default(), op, left: Box::new(left), right: Box::new(right), source_location: Some(start) };
    }
    if let Some((a, b)) = compare_to_receiver_arg(&left) {
        if matches!(&right, Expression::BigIntLiteral { value } if value.is_zero()) {
            return Expression::BinaryExpr {
                operand_type: Default::default(),
                op,
                left: Box::new(a),
                right: Box::new(b),
                source_location: Some(start),
            };
        }
    }
    if let Some((a, b)) = compare_to_receiver_arg(&right) {
        if matches!(&left, Expression::BigIntLiteral { value } if value.is_zero()) {
            return Expression::BinaryExpr {
                operand_type: Default::default(),
                op,
                left: Box::new(b),
                right: Box::new(a),
                source_location: Some(start),
            };
        }
    }
    Expression::BinaryExpr { operand_type: Default::default(), op, left: Box::new(left), right: Box::new(right), source_location: Some(start) }
}

fn compare_to_receiver_arg(e: &Expression) -> Option<(Expression, Expression)> {
    let Expression::CallExpr { callee, args, .. } = e else { return None; };
    let Expression::MemberExpr { object, property } = callee.as_ref() else { return None; };
    if property != "compareTo" || args.len() != 1 {
        return None;
    }
    Some(((**object).clone(), args[0].clone()))
}

fn is_comparison_op(op: BinaryOp) -> bool {
    matches!(
        op,
        BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge
            | BinaryOp::StrictEq | BinaryOp::StrictNe
    )
}

// ---------------------------------------------------------------------------
// Synthetic constructor (same shape as the other parsers)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// N-023 (R49): bare property assignment
// ---------------------------------------------------------------------------

/// In Java a bare name inside a method that no local or parameter shadows IS
/// the field, so `count = ...`, `count += ...`, `count++` and `--count` write
/// contract state. Lowering them as a local rebind dropped the state write
/// silently, so the bare form is refused (mirrors the TS reference's
/// `checkBarePropertyAssignments`). Shadowing follows Java block scope:
/// parameters, a local from its declaration to the end of its block, a
/// for-loop variable inside the loop. Bare reads are not touched.
fn check_bare_property_assignments(contract: &ContractNode, errors: &mut Vec<Diagnostic>) {
    use std::collections::HashSet;
    let props: HashSet<&str> = contract.properties.iter().map(|p| p.name.as_str()).collect();
    if props.is_empty() {
        return;
    }

    struct Walker<'c> {
        props: HashSet<&'c str>,
        errors: Vec<Diagnostic>,
    }

    impl<'c> Walker<'c> {
        fn check_target(&mut self, e: &Expression, scope: &[HashSet<String>], loc: &SourceLocation) {
            // F-1388: `count[0] = ...` writes through its root, so follow the
            // index chain.
            let mut e = e;
            while let Expression::IndexAccess { object, .. } = e {
                e = object;
            }
            if let Expression::Identifier { name, .. } = e {
                if self.props.contains(name.as_str()) && !scope.iter().any(|s| s.contains(name)) {
                    self.errors.push(Diagnostic::error(
                        bare_java_property_assignment_message(name),
                        Some(loc.clone()),
                    ));
                }
            }
        }

        fn expr(&mut self, e: &Expression, scope: &[HashSet<String>], loc: &SourceLocation) {
            match e {
                Expression::IncrementExpr { operand, .. } | Expression::DecrementExpr { operand, .. } => {
                    self.check_target(operand, scope, loc);
                    self.expr(operand, scope, loc);
                }
                Expression::BinaryExpr { left, right, .. } => {
                    self.expr(left, scope, loc);
                    self.expr(right, scope, loc);
                }
                Expression::UnaryExpr { operand, .. } => self.expr(operand, scope, loc),
                Expression::CallExpr { callee, args, .. } => {
                    self.expr(callee, scope, loc);
                    for a in args {
                        self.expr(a, scope, loc);
                    }
                }
                Expression::MemberExpr { object, .. } => self.expr(object, scope, loc),
                Expression::TernaryExpr { condition, consequent, alternate } => {
                    self.expr(condition, scope, loc);
                    self.expr(consequent, scope, loc);
                    self.expr(alternate, scope, loc);
                }
                Expression::IndexAccess { object, index } => {
                    self.expr(object, scope, loc);
                    self.expr(index, scope, loc);
                }
                Expression::ArrayLiteral { elements } => {
                    for el in elements {
                        self.expr(el, scope, loc);
                    }
                }
                _ => {}
            }
        }

        fn stmt(&mut self, s: &Statement, scope: &mut Vec<HashSet<String>>) {
            match s {
                Statement::VariableDecl { name, init, source_location, .. } => {
                    self.expr(init, scope, source_location);
                    scope.last_mut().expect("scope").insert(name.clone());
                }
                Statement::Assignment { target, value, source_location } => {
                    self.check_target(target, scope, source_location);
                    self.expr(target, scope, source_location);
                    self.expr(value, scope, source_location);
                }
                Statement::IfStatement { condition, then_branch, else_branch, source_location } => {
                    self.expr(condition, scope, source_location);
                    self.block(then_branch, scope);
                    if let Some(e) = else_branch {
                        self.block(e, scope);
                    }
                }
                Statement::ForStatement { init, condition, update, body, source_location } => {
                    let mut loop_scope = scope.clone();
                    loop_scope.push(HashSet::new());
                    self.stmt(init, &mut loop_scope);
                    self.expr(condition, &loop_scope, source_location);
                    self.stmt(update, &mut loop_scope);
                    self.block(body, &loop_scope);
                }
                Statement::ReturnStatement { value, source_location } => {
                    if let Some(v) = value {
                        self.expr(v, scope, source_location);
                    }
                }
                Statement::ExpressionStatement { expression, source_location } => {
                    self.expr(expression, scope, source_location);
                }
            }
        }

        fn block(&mut self, body: &[Statement], outer: &[HashSet<String>]) {
            let mut scope = outer.to_vec();
            scope.push(HashSet::new());
            for s in body {
                self.stmt(s, &mut scope);
            }
        }
    }

    let mut w = Walker { props, errors: Vec::new() };
    for m in std::iter::once(&contract.constructor).chain(contract.methods.iter()) {
        let params: HashSet<String> = m.params.iter().map(|p| p.name.clone()).collect();
        w.block(&m.body, &[params]);
    }
    errors.extend(w.errors);
}

fn synthesize_constructor(properties: &[PropertyNode], file: &str) -> MethodNode {
    let loc = JavaParser::loc_at(file, 0, 0);
    let mut params: Vec<ParamNode> = Vec::new();
    let mut body: Vec<Statement> = Vec::new();
    let mut super_args: Vec<Expression> = Vec::new();

    for prop in properties {
        if prop.initializer.is_some() {
            continue;
        }
        params.push(ParamNode {
            name: prop.name.clone(),
            param_type: prop.prop_type.clone(),
        });
        super_args.push(Expression::Identifier {
            name: prop.name.clone(),
            source_location: None,
        });
    }

    body.push(Statement::ExpressionStatement {
        expression: Expression::CallExpr {
            callee: Box::new(Expression::Identifier {
                name: "super".to_string(),
                source_location: None,
            }),
            args: super_args,
            asm_return_type: None,
        },
        source_location: loc.clone(),
    });

    for prop in properties {
        if prop.initializer.is_some() {
            continue;
        }
        body.push(Statement::Assignment {
            target: Expression::PropertyAccess {
                property: prop.name.clone(),
                source_location: None,
            },
            value: Expression::Identifier {
                name: prop.name.clone(),
                source_location: None,
            },
            source_location: loc.clone(),
        });
    }

    MethodNode {
        return_type: None,
        name: "constructor".to_string(),
        params,
        body,
        visibility: Visibility::Public,
        source_location: loc,
        sighash_type: None,
        binding_variant: None,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const P2PKH_SOURCE: &str = r#"
        package runar.examples.p2pkh;

        import runar.lang.SmartContract;
        import runar.lang.annotations.Public;
        import runar.lang.annotations.Readonly;
        import runar.lang.types.Addr;
        import runar.lang.types.PubKey;
        import runar.lang.types.Sig;
        import static runar.lang.Builtins.assertThat;
        import static runar.lang.Builtins.checkSig;
        import static runar.lang.Builtins.hash160;

        class P2PKH extends SmartContract {
            @Readonly Addr pubKeyHash;

            P2PKH(Addr pubKeyHash) {
                super(pubKeyHash);
                this.pubKeyHash = pubKeyHash;
            }

            @Public
            void unlock(Sig sig, PubKey pubKey) {
                assertThat(hash160(pubKey).equals(pubKeyHash));
                assertThat(checkSig(sig, pubKey));
            }
        }
    "#;

    #[test]
    fn parses_p2pkh_into_expected_contract_shape() {
        let result = parse_java(P2PKH_SOURCE, Some("P2PKH.runar.java"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let c = result.contract.expect("should produce a contract");
        assert_eq!(c.name, "P2PKH");
        assert_eq!(c.parent_class, "SmartContract");
        assert_eq!(c.source_file, "P2PKH.runar.java");

        assert_eq!(c.properties.len(), 1);
        let pkh = &c.properties[0];
        assert_eq!(pkh.name, "pubKeyHash");
        assert!(pkh.readonly);
        match &pkh.prop_type {
            TypeNode::Primitive(PrimitiveTypeName::Addr) => {}
            other => panic!("expected Addr, got {:?}", other),
        }
        assert!(pkh.initializer.is_none());
    }

    #[test]
    fn parses_constructor_with_super_and_this_assignment() {
        let result = parse_java(P2PKH_SOURCE, Some("P2PKH.runar.java"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let c = result.contract.unwrap();
        let ctor = &c.constructor;
        assert_eq!(ctor.name, "constructor");
        assert_eq!(ctor.params.len(), 1);
        assert_eq!(ctor.params[0].name, "pubKeyHash");

        assert_eq!(ctor.body.len(), 2);

        match &ctor.body[0] {
            Statement::ExpressionStatement { expression, .. } => match expression {
                Expression::CallExpr { callee, args, .. } => {
                    match callee.as_ref() {
                        Expression::Identifier { name, .. } => assert_eq!(name, "super"),
                        other => panic!("expected super identifier, got {:?}", other),
                    }
                    assert_eq!(args.len(), 1);
                    match &args[0] {
                        Expression::Identifier { name, .. } => assert_eq!(name, "pubKeyHash"),
                        other => panic!("expected identifier, got {:?}", other),
                    }
                }
                other => panic!("expected super(...) call, got {:?}", other),
            },
            other => panic!("expected ExpressionStatement, got {:?}", other),
        }

        match &ctor.body[1] {
            Statement::Assignment { target, value, .. } => {
                match target {
                    Expression::PropertyAccess { property, .. } => {
                        assert_eq!(property, "pubKeyHash")
                    }
                    other => panic!("expected PropertyAccess, got {:?}", other),
                }
                match value {
                    Expression::Identifier { name, .. } => assert_eq!(name, "pubKeyHash"),
                    other => panic!("expected Identifier, got {:?}", other),
                }
            }
            other => panic!("expected Assignment, got {:?}", other),
        }
    }

    #[test]
    fn parses_unlock_method_with_static_imported_calls() {
        let result = parse_java(P2PKH_SOURCE, Some("P2PKH.runar.java"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let c = result.contract.unwrap();
        assert_eq!(c.methods.len(), 1);
        let unlock = &c.methods[0];
        assert_eq!(unlock.name, "unlock");
        assert_eq!(unlock.visibility, Visibility::Public);
        assert_eq!(unlock.params.len(), 2);
        match &unlock.params[0].param_type {
            TypeNode::Primitive(PrimitiveTypeName::Sig) => {}
            other => panic!("expected Sig, got {:?}", other),
        }
        match &unlock.params[1].param_type {
            TypeNode::Primitive(PrimitiveTypeName::PubKey) => {}
            other => panic!("expected PubKey, got {:?}", other),
        }

        assert_eq!(unlock.body.len(), 2);

        // First stmt: assertThat(hash160(pubKey).equals(pubKeyHash)). The
        // peer parser rewrites the static-imported `assertThat` to `assert`
        // so the shared typechecker (which only knows `assert`) accepts the
        // call.
        let first = match &unlock.body[0] {
            Statement::ExpressionStatement { expression, .. } => expression,
            other => panic!("expected ExpressionStatement, got {:?}", other),
        };
        let first_call = match first {
            Expression::CallExpr { callee, args, .. } => {
                match callee.as_ref() {
                    Expression::Identifier { name, .. } => assert_eq!(name, "assert"),
                    other => panic!("expected assert callee, got {:?}", other),
                }
                assert_eq!(args.len(), 1);
                &args[0]
            }
            other => panic!("expected CallExpr, got {:?}", other),
        };
        // The native-Java `.equals(...)` value-equality method is lowered
        // to a canonical BinaryExpr(StrictEq, ...) so cross-format
        // compilation produces identical IR and script.
        match first_call {
            Expression::BinaryExpr { op, left, right, .. } => {
                assert_eq!(*op, BinaryOp::StrictEq);
                match left.as_ref() {
                    Expression::CallExpr { callee: inner, .. } => match inner.as_ref() {
                        Expression::Identifier { name, .. } => assert_eq!(name, "hash160"),
                        other => panic!("expected hash160 callee, got {:?}", other),
                    },
                    other => panic!("expected hash160 call on LHS, got {:?}", other),
                }
                match right.as_ref() {
                    Expression::Identifier { name, .. } => assert_eq!(name, "pubKeyHash"),
                    other => panic!("expected pubKeyHash identifier, got {:?}", other),
                }
            }
            other => panic!("expected equals BinaryExpr, got {:?}", other),
        }
    }

    #[test]
    fn accepts_stateful_smart_contract() {
        let src = r#"
            class Counter extends StatefulSmartContract {
                Bigint count;
                Counter(Bigint count) {
                    super(count);
                    this.count = count;
                }
            }
        "#;
        let result = parse_java(src, Some("Counter.runar.java"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let c = result.contract.unwrap();
        assert_eq!(c.parent_class, "StatefulSmartContract");
        assert_eq!(c.properties.len(), 1);
        match &c.properties[0].prop_type {
            TypeNode::Primitive(PrimitiveTypeName::Bigint) => {}
            other => panic!("expected Bigint, got {:?}", other),
        }
        assert!(!c.properties[0].readonly);
    }

    #[test]
    fn parses_property_initializer() {
        let src = r#"
            class Counter extends StatefulSmartContract {
                Bigint count = BigInteger.ZERO;
                @Readonly PubKey owner;
                Counter(PubKey owner) { super(owner); this.owner = owner; }
            }
        "#;
        let result = parse_java(src, Some("Counter.runar.java"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let c = result.contract.unwrap();
        assert_eq!(c.properties.len(), 2);
        let count = c
            .properties
            .iter()
            .find(|p| p.name == "count")
            .expect("count property");
        match &count.initializer {
            Some(Expression::BigIntLiteral { value }) => assert_eq!(value, &BigInt::from(0)),
            other => panic!("expected BigIntLiteral(0), got {:?}", other),
        }
    }

    #[test]
    fn parses_byte_string_from_hex_as_literal() {
        let src = r#"
            class C extends SmartContract {
                @Readonly ByteString magic;
                @Public void check() {
                    assertThat(magic.equals(ByteString.fromHex("deadbeef")));
                }
            }
        "#;
        let result = parse_java(src, Some("C.runar.java"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let c = result.contract.unwrap();
        let stmt = &c.methods[0].body[0];
        let assert_call = match stmt {
            Statement::ExpressionStatement { expression, .. } => expression,
            other => panic!("expected ExpressionStatement, got {:?}", other),
        };
        let equals_args = match assert_call {
            Expression::CallExpr { args, .. } => args,
            other => panic!("expected CallExpr, got {:?}", other),
        };
        // `.equals(...)` lowers to BinaryExpr(StrictEq, magic, fromHex(..)).
        match &equals_args[0] {
            Expression::BinaryExpr { op, right, .. } => {
                assert_eq!(*op, BinaryOp::StrictEq);
                match right.as_ref() {
                    Expression::ByteStringLiteral { value, .. } => assert_eq!(value, "deadbeef"),
                    other => panic!("expected ByteStringLiteral on RHS, got {:?}", other),
                }
            }
            other => panic!("expected equals BinaryExpr, got {:?}", other),
        }
    }

    #[test]
    fn parses_big_integer_value_of_as_literal() {
        let src = r#"
            class C extends SmartContract {
                @Readonly Bigint threshold;
                @Public void check(Bigint x) {
                    assertThat(x == BigInteger.valueOf(7));
                }
            }
        "#;
        let result = parse_java(src, Some("C.runar.java"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let c = result.contract.unwrap();
        let check = &c.methods[0];
        let stmt = match &check.body[0] {
            Statement::ExpressionStatement { expression, .. } => expression,
            other => panic!("expected ExpressionStatement, got {:?}", other),
        };
        let assert_args = match stmt {
            Expression::CallExpr { args, .. } => args,
            other => panic!("expected assertThat call, got {:?}", other),
        };
        match &assert_args[0] {
            Expression::BinaryExpr { op, left, right, .. } => {
                assert_eq!(*op, BinaryOp::StrictEq);
                match left.as_ref() {
                    Expression::Identifier { name, .. } => assert_eq!(name, "x"),
                    other => panic!("expected identifier x, got {:?}", other),
                }
                match right.as_ref() {
                    Expression::BigIntLiteral { value } => assert_eq!(value, &BigInt::from(7)),
                    other => panic!("expected BigIntLiteral(7), got {:?}", other),
                }
            }
            other => panic!("expected BinaryExpr, got {:?}", other),
        }
    }

    #[test]
    fn maps_binary_operators() {
        let src = r#"
            class C extends SmartContract {
                @Readonly Bigint a;
                @Public void run(Bigint x, Bigint y) {
                    assertThat((x + y) * (x - y) == x * x - y * y);
                    assertThat(x / y + x % y > x << 1);
                    assertThat((x & y) | (x ^ y) != x >> 1);
                    assertThat(x <= y && !(x >= y));
                    assertThat(x < y || x != y);
                }
            }
        "#;
        let result = parse_java(src, Some("C.runar.java"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let c = result.contract.unwrap();
        assert_eq!(c.methods.len(), 1);
        assert_eq!(c.methods[0].body.len(), 5);
    }

    #[test]
    fn rejects_contract_without_extends_clause() {
        let src = "class Bad { @Readonly Addr pkh; }";
        let result = parse_java(src, Some("Bad.runar.java"));
        assert!(result.contract.is_none());
        let msg = result
            .errors
            .iter()
            .map(|d| d.message.clone())
            .collect::<Vec<_>>()
            .join(";");
        assert!(
            msg.contains("must extend"),
            "errors did not mention 'must extend': {}",
            msg
        );
    }

    #[test]
    fn rejects_contract_extending_unknown_base_class() {
        let src = "class Bad extends Frobulator { }";
        let result = parse_java(src, Some("Bad.runar.java"));
        assert!(result.contract.is_none());
        let msg = result
            .errors
            .iter()
            .map(|d| d.message.clone())
            .collect::<Vec<_>>()
            .join(";");
        assert!(
            msg.contains("Frobulator"),
            "errors did not mention 'Frobulator': {}",
            msg
        );
    }

    #[test]
    fn parses_fixed_array_type() {
        let src = r#"
            class C extends SmartContract {
                @Readonly FixedArray<Bigint, 3> xs;
                C(FixedArray<Bigint, 3> xs) { super(xs); this.xs = xs; }
            }
        "#;
        let result = parse_java(src, Some("C.runar.java"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let c = result.contract.unwrap();
        match &c.properties[0].prop_type {
            TypeNode::FixedArray { element, length } => {
                assert_eq!(*length, 3);
                match element.as_ref() {
                    TypeNode::Primitive(PrimitiveTypeName::Bigint) => {}
                    other => panic!("expected Bigint element, got {:?}", other),
                }
            }
            other => panic!("expected FixedArray, got {:?}", other),
        }
    }

    #[test]
    fn parses_ternary_expression() {
        let src = r#"
            class C extends SmartContract {
                @Readonly Bigint a;
                @Public void run(Bigint x) {
                    Bigint r = x > BigInteger.ZERO ? x : BigInteger.ONE;
                    assertThat(r > BigInteger.ZERO);
                }
            }
        "#;
        let result = parse_java(src, Some("C.runar.java"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let c = result.contract.unwrap();
        match &c.methods[0].body[0] {
            Statement::VariableDecl { init, .. } => match init {
                Expression::TernaryExpr { .. } => {}
                other => panic!("expected TernaryExpr, got {:?}", other),
            },
            other => panic!("expected VariableDecl, got {:?}", other),
        }
    }

    #[test]
    fn parses_for_loop() {
        let src = r#"
            class C extends SmartContract {
                @Readonly Bigint a;
                @Public void run() {
                    Bigint acc = BigInteger.ZERO;
                    for (Bigint i = BigInteger.ZERO; i < BigInteger.TEN; i = i + BigInteger.ONE) {
                        acc = acc + i;
                    }
                    assertThat(acc > BigInteger.ZERO);
                }
            }
        "#;
        let result = parse_java(src, Some("C.runar.java"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let c = result.contract.unwrap();
        match &c.methods[0].body[1] {
            Statement::ForStatement { body, .. } => assert_eq!(body.len(), 1),
            other => panic!("expected ForStatement, got {:?}", other),
        }
    }

    #[test]
    fn dispatches_on_runar_java_extension() {
        use super::super::parser::parse_source;
        let result = parse_source(P2PKH_SOURCE, Some("P2PKH.runar.java"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let c = result.contract.unwrap();
        assert_eq!(c.name, "P2PKH");
        assert_eq!(c.parent_class, "SmartContract");
    }
    // N-023 (R49): on the .runar.java surface a bare name that no local or
    // parameter shadows IS the field, so `count = ...` writes state in Java.
    // The parser used to lower it as a local rebind: a stateful contract
    // compiled with no update_prop and its state never changed. Every tier
    // refuses the bare form with the TS reference's diagnostic.
    //
    // Proves: the Rust Java parser refuses each assignment spelling (=, op=,
    // ++/--, statement or nested, any method incl. the constructor) on an
    // unshadowed property, and accepts this.x writes plus local / parameter /
    // for-variable shadowing, honouring Java block scope.
    // Does not prove: other tiers (conformance/negatives N166 covers them), or
    // anything about bare reads, which R49 leaves alone.
    const BARE_JAVA_MSG: &str =
        "bare assignment to property 'count' is not allowed; write `this.count = ...`";
    const BARE_DEFAULT_CTOR: &str = "super(count);\n        this.count = count;";

    fn bare_counter(body: &str, params: &str, ctor_param: &str, ctor_body: &str) -> String {
        format!(
            "package p;\nimport runar.lang.StatefulSmartContract;\nimport runar.lang.annotations.Public;\n\
             import runar.lang.types.Bigint;\nimport static runar.lang.Builtins.assertThat;\n\n\
             class BareCounter extends StatefulSmartContract {{\n    Bigint count;\n\n\
             \x20   BareCounter(Bigint {ctor_param}) {{\n        {ctor_body}\n    }}\n\n\
             \x20   @Public\n    void increment({params}) {{\n        {body}\n    }}\n}}\n"
        )
    }

    fn bare_errors(src: &str) -> Vec<String> {
        parse_java(src, Some("BareCounter.runar.java"))
            .errors
            .iter()
            .filter(|d| matches!(d.severity, super::super::diagnostic::Severity::Error))
            .map(|d| d.message.clone())
            .collect()
    }

    #[test]
    fn n023_refuses_bare_property_assignment() {
        let cases: &[(&str, &str)] = &[
            ("plain =", "count = count.plus(Bigint.ONE);"),
            ("compound +=", "count += Bigint.ONE;"),
            ("postfix ++", "count++;"),
            ("prefix --", "--count;"),
            ("inside an if arm", "if (this.count.gt(Bigint.ZERO)) { count = Bigint.ONE; }"),
            ("in a for update", "for (Bigint i = Bigint.ZERO; i.lt(Bigint.TWO); count++) { assertThat(true); }"),
            ("nested in an expression", "assertThat((count++).gt(Bigint.ZERO));"),
            ("after an if-scoped local",
             "if (this.count.gt(Bigint.ZERO)) { Bigint count = Bigint.ONE; this.count = count; }\n        count = Bigint.TWO;"),
            ("before the shadowing local",
             "count = Bigint.ONE;\n        Bigint count = Bigint.TWO;\n        this.count = count;"),
        ];
        for (label, body) in cases {
            let errs = bare_errors(&bare_counter(body, "", "count", BARE_DEFAULT_CTOR));
            assert!(errs.iter().any(|e| e == BARE_JAVA_MSG), "{label}: expected {BARE_JAVA_MSG:?}, got {errs:?}");
        }
        let errs = bare_errors(&bare_counter(
            "this.count = this.count.plus(Bigint.ONE);", "", "c", "super(c);\n        count = c;",
        ));
        assert!(errs.iter().any(|e| e == BARE_JAVA_MSG), "constructor: got {errs:?}");
    }

    #[test]
    fn n023_accepts_shadowed_or_explicit_property_assignment() {
        let cases: &[(&str, &str, &str)] = &[
            ("this.count = ...", "this.count = this.count.plus(Bigint.ONE);", ""),
            ("local shadow",
             "Bigint count = this.count;\n        count = count.plus(Bigint.ONE);\n        this.count = count;", ""),
            ("parameter shadow", "count = count.plus(Bigint.ONE);\n        this.count = count;", "Bigint count"),
            ("for-variable shadow",
             "for (Bigint count = Bigint.ZERO; count.lt(Bigint.TWO); count++) { assertThat(true); }\n        this.count = this.count.plus(Bigint.ONE);", ""),
            ("bare read", "this.count = count.plus(Bigint.ONE);", ""),
        ];
        for (label, body, params) in cases {
            let errs = bare_errors(&bare_counter(body, params, "count", BARE_DEFAULT_CTOR));
            assert!(errs.is_empty(), "{label}: expected no errors, got {errs:?}");
        }
    }

    // F-1388: the bare-property rule (N-023) looked only at an identifier target,
    // so a write through an index (`count[0] = ...`, `count[0]++`) rooted in an
    // unshadowed property parsed without the diagnostic. Proves: the write target
    // is followed through its index chain, with the N-023 shadowing rules, and
    // bare indexed reads stay accepted. Does not prove: anything past the parser
    // (validation or stack lowering refused these writes before this rule did).
    #[test]
    fn f1388_refuses_indexed_write_through_bare_property() {
        for body in [
            "count[0] = Bigint.ONE;",
            "count[0][1] = Bigint.ONE;",
            "count[0] += Bigint.ONE;",
            "count[0]++;",
            "--count[0];",
            "if (this.count.gt(Bigint.ZERO)) { count[0] = Bigint.ONE; }",
            "assertThat((count[0]++).gt(Bigint.ZERO));",
        ] {
            let errs = bare_errors(&bare_counter(body, "", "count", BARE_DEFAULT_CTOR));
            assert_eq!(errs, [BARE_JAVA_MSG], "{body}");
        }
        for (body, params) in [
            ("this.count[0] = Bigint.ONE;", ""),
            ("this.count[0]++;", ""),
            ("Bigint count = this.count;\n        count[0] = Bigint.ONE;", ""),
            ("count[0] = Bigint.ONE;", "Bigint count"),
            ("for (Bigint count = Bigint.ZERO; count.lt(Bigint.TWO); count++) { count[0] = Bigint.ONE; }", ""),
            ("this.count = count[0];", ""),
            ("this.count[count] = Bigint.ONE;", ""),
        ] {
            let errs = bare_errors(&bare_counter(body, params, "count", BARE_DEFAULT_CTOR));
            assert!(errs.is_empty(), "{body}: expected no errors, got {errs:?}");
        }
    }

    // N-134: TS's ten compound assignment operators (+ - * / % & | ^ << >>)
    // lower `t op= e` to `t = t op e`, as a statement and in a for-header
    // update slot (where the loop rule, not the parser, refuses a non-unit
    // step). Before N-134 Rust refused `<<= >>= &= |= ^=` everywhere
    // ("unsupported expression token Eq") and `*= /= %=` in a for update.
    // Proves: the parsed shape for all ten operators on a local, a bigint
    // property and a ByteString property, and in a for update. Does not prove:
    // byte parity with the other tiers (conformance/negatives/
    // java-compound-assign-parity.test.ts pins that).
    const N134_OPS: &[(&str, &str)] = &[
        ("+=", "+"), ("-=", "-"), ("*=", "*"), ("/=", "/"), ("%=", "%"),
        ("<<=", "<<"), (">>=", ">>"), ("&=", "&"), ("|=", "|"), ("^=", "^"),
    ];

    fn n134_target_name(e: &Expression) -> String {
        match e {
            Expression::Identifier { name, .. } => name.clone(),
            Expression::PropertyAccess { property, .. } => property.clone(),
            other => panic!("unexpected compound target {:?}", other),
        }
    }

    fn n134_assert_compound(stmt: &Statement, target: &str, op: &str) {
        match stmt {
            Statement::Assignment { target: t, value, .. } => {
                assert_eq!(n134_target_name(t), target);
                match value {
                    Expression::BinaryExpr { op: o, left, .. } => {
                        assert_eq!(o.as_str(), op);
                        assert_eq!(n134_target_name(left), target);
                    }
                    other => panic!("expected BinaryExpr {op}, got {:?}", other),
                }
            }
            other => panic!("expected Assignment, got {:?}", other),
        }
    }

    #[test]
    fn n134_compound_assignment_all_ten_operators() {
        let mut body = String::from("Bigint t = d;\n");
        let mut want: Vec<(&str, &str)> = Vec::new();
        for (tok, op) in N134_OPS {
            body.push_str(&format!("        t {tok} 3;\n        this.count {tok} t;\n"));
            want.push(("t", op));
            want.push(("count", op));
        }
        for (tok, op) in &N134_OPS[7..] {
            body.push_str(&format!("        this.tag {tok} m;\n"));
            want.push(("tag", op));
        }
        let src = format!(
            "package p;\nimport runar.lang.StatefulSmartContract;\nimport runar.lang.annotations.Public;\n\
             import runar.lang.types.Bigint;\nimport runar.lang.types.ByteString;\n\n\
             class C extends StatefulSmartContract {{\n    Bigint count;\n    ByteString tag;\n\n\
             \x20   C(Bigint count, ByteString tag) {{\n        super(count, tag);\n        this.count = count;\n        this.tag = tag;\n    }}\n\n\
             \x20   @Public\n    void step(Bigint d, ByteString m) {{\n        {body}    }}\n}}\n"
        );
        let r = parse_java(&src, Some("C.runar.java"));
        assert!(r.errors.is_empty(), "errors: {:?}", r.errors);
        let c = r.contract.unwrap();
        let stmts = &c.methods[0].body;
        assert_eq!(stmts.len(), want.len() + 1);
        for (i, (target, op)) in want.iter().enumerate() {
            n134_assert_compound(&stmts[i + 1], target, op);
        }
    }

    #[test]
    fn n134_compound_assignment_in_for_update() {
        for (tok, op) in N134_OPS {
            let body = format!("for (Bigint i = Bigint.ZERO; i < 2; i {tok} 2) {{ assertThat(true); }}");
            let r = parse_java(&bare_counter(&body, "", "count", BARE_DEFAULT_CTOR), Some("BareCounter.runar.java"));
            assert!(r.errors.is_empty(), "{tok}: errors: {:?}", r.errors);
            let c = r.contract.unwrap();
            match &c.methods[0].body[0] {
                Statement::ForStatement { update, .. } => n134_assert_compound(update, "i", op),
                other => panic!("{tok}: expected ForStatement, got {:?}", other),
            }
        }
    }

    // -----------------------------------------------------------------------
    // F-205 — annotation names: a qualified `@pkg.Public` must be read, and
    // an unrecognized annotation must be a loud diagnostic (never a silent
    // visibility downgrade), matching the TS reference
    // (packages/runar-compiler/src/passes/01-parse-java.ts, parseMember).
    // -----------------------------------------------------------------------

    #[test]
    fn f205_qualified_public_annotation_is_recognized() {
        // Claim (1): a qualified annotation name must be read, not rejected
        // with an unrelated "expected type, got Dot" parse error.
        let src = r#"
            import runar.lang.SmartContract;
            class C extends SmartContract {
                C() { super(); }
                @runar.lang.annotations.Public
                void check() { assertThat(true); }
            }
        "#;
        let r = parse_java(src, Some("C.runar.java"));
        assert!(r.errors.is_empty(), "errors: {:?}", r.errors);
        let c = r.contract.expect("should produce a contract");
        assert_eq!(c.methods[0].visibility, Visibility::Public);
    }

    #[test]
    fn f205_misspelled_annotation_is_a_loud_error_not_a_silent_downgrade() {
        // Claim (2): a misspelled annotation (@Publlic) must be refused
        // with a diagnostic, exactly as the TS reference refuses it
        // ("unsupported annotation @Publlic"). Before the fix this parsed
        // with zero errors and the method silently stayed private.
        let src = r#"
            import runar.lang.SmartContract;
            class C extends SmartContract {
                C() { super(); }
                @Publlic
                void check() { assertThat(true); }
            }
        "#;
        let r = parse_java(src, Some("C.runar.java"));
        let messages: Vec<&str> = r.errors.iter().map(|d| d.message.as_str()).collect();
        assert_eq!(messages, vec!["unsupported annotation @Publlic"]);
    }

    // -----------------------------------------------------------------------
    // F-0135 (AG-BUG-039 defect 5): `new BigInteger("<string>" [, radix])`
    // with a sign. java.math.BigInteger accepts one leading '+' or '-'; this
    // parser read the string digit-by-digit, met the sign, and silently
    // folded the whole literal to 0 (`new BigInteger("-100")` compiled as
    // `x == 0`). Every other unparseable string ("", "12a", "-", " 5") and
    // an out-of-range radix also became 0 with no diagnostic. The Go, Python,
    // Ruby and Java tiers fold the signed forms to their value; the Java tier
    // refuses every malformed string java.math.BigInteger refuses, and this
    // parser now does too, with Go's "cannot parse 'new BigInteger(...)'".
    //
    // Proves: the AST literal the Rust parser produces for each string, and
    // that the bad strings are diagnostics, not a 0 literal. Does not prove
    // the emitted script (the cross-tier test
    // conformance/runner/__tests__/f0135-java-biginteger-signed-string.test.ts
    // compiles with the real CLIs and runs the bytes on ScriptVM).
    // -----------------------------------------------------------------------

    fn f0135_parse(arg: &str) -> ParseResult {
        let src = format!(
            r#"
            import java.math.BigInteger;
            import runar.lang.SmartContract;
            class C extends SmartContract {{
                C() {{ super(); }}
                @Public void check(BigInteger x) {{
                    assertThat(x == new BigInteger({}));
                }}
            }}
        "#,
            arg
        );
        parse_java(&src, Some("C.runar.java"))
    }

    fn f0135_literal(arg: &str) -> BigInt {
        let r = f0135_parse(arg);
        assert!(r.errors.is_empty(), "{}: errors: {:?}", arg, r.errors);
        let c = r.contract.expect("should produce a contract");
        let call = match &c.methods[0].body[0] {
            Statement::ExpressionStatement { expression, .. } => expression.clone(),
            other => panic!("expected ExpressionStatement, got {:?}", other),
        };
        let args = match call {
            Expression::CallExpr { args, .. } => args,
            other => panic!("expected assertThat call, got {:?}", other),
        };
        match &args[0] {
            Expression::BinaryExpr { right, .. } => match right.as_ref() {
                Expression::BigIntLiteral { value } => value.clone(),
                other => panic!("{}: expected BigIntLiteral, got {:?}", arg, other),
            },
            other => panic!("expected BinaryExpr, got {:?}", other),
        }
    }

    #[test]
    fn f0135_new_big_integer_signed_strings_keep_their_sign() {
        let big = "10000000000000000000000000000000000000000000000000000000000000000000000012345";
        let big_v: BigInt = big.parse().unwrap();
        let cases: Vec<(String, BigInt)> = vec![
            (r#""-100""#.into(), BigInt::from(-100)),
            (r#""+7""#.into(), BigInt::from(7)),
            (r#""-0""#.into(), BigInt::from(0)),
            (r#""100""#.into(), BigInt::from(100)),
            (format!(r#""-{}""#, big), -big_v.clone()),
            (format!(r#""+{}""#, big), big_v.clone()),
            (r#""-ff", 16"#.into(), BigInt::from(-255)),
            (r#""-FF", 16"#.into(), BigInt::from(-255)),
            (r#""+ff", 16"#.into(), BigInt::from(255)),
            (r#""100", 16"#.into(), BigInt::from(256)),
            (r#""-101", 2"#.into(), BigInt::from(-5)),
            (r#""-z", 36"#.into(), BigInt::from(-35)),
        ];
        for (arg, want) in cases {
            assert_eq!(f0135_literal(&arg), want, "new BigInteger({})", arg);
        }
    }

    #[test]
    fn f0135_unparseable_big_integer_strings_are_refused_not_zero() {
        for arg in [
            r#""""#, r#""12a""#, r#""-""#, r#""+""#, r#""+-5""#, r#""--5""#, r#""5-""#,
            r#"" 5""#, r#""ff", 10"#, r#""ff", 0"#, r#""ff", 1"#, r#""ff", 37"#,
            r#""ff", 99"#, r#""10", 4294967312"#,
        ] {
            let r = f0135_parse(arg);
            assert!(
                r.errors.iter().any(|d| d.message.contains("cannot parse 'new BigInteger(")),
                "new BigInteger({}) must be refused, got errors {:?}",
                arg,
                r.errors
            );
        }
    }

    /// javac decodes a unicode escape before it reads comments; this lexer does
    /// not. An escape is refused at its position in the raw text; an even run of
    /// backslashes and a capital U are left alone. The other tiers:
    /// conformance/negatives/java-unicode-escape-parity.test.ts.
    #[test]
    fn unicode_escape_is_refused() {
        for (src, line, col) in [
            (r"\u0041", 1, 1),
            ("a\n// é\\u000a", 2, 6),
            (r"// \\\u000a", 1, 6),
            (r#""\uu0022""#, 1, 2),
            (r"// c:\users", 1, 6),
        ] {
            let r = parse_java(src, Some("P.runar.java"));
            let got: Vec<&str> = r.errors.iter().map(|d| d.message.as_str()).collect();
            assert_eq!(
                got,
                [format!("unicode escape (\\u) at line {line}, column {col} is not allowed in a .runar.java source file; write the character itself")],
                "{src}"
            );
            assert!(r.contract.is_none());
        }
        for src in [r"// \\u000a", r"// \\\\u000a", r"// \U000a", r"/* \*/", r"\"] {
            let r = parse_java(src, Some("P.runar.java"));
            assert!(!r.errors.iter().any(|d| d.message.contains("unicode escape")), "{src}: {:?}", r.errors);
        }
    }

    /// F-0458: the string is one optional sign and ASCII digits of the radix.
    /// This tier dropped every `_` before it read the digits.
    #[test]
    fn f0458_big_integer_string_is_sign_and_digits() {
        for arg in [
            r#""0x10""#,
            r#""0b11""#,
            r#""0o17""#,
            r#""12L""#,
            r#""""#,
            r#"" 16 ""#,
            r#""1_6""#,
            r#""_5""#,
            r#""5_""#,
            r#""0x1f", 16"#,
            r#""0b101", 2"#,
            r#""0o17", 8"#,
            r#""f_f", 16"#,
            r#""١٢""#,
            r#""１２", 16"#,
            r#""\b1", 16"#,
        ] {
            let r = f0135_parse(arg);
            assert!(
                r.errors.iter().any(|d| d.message.contains("cannot parse 'new BigInteger(")),
                "new BigInteger({}) must be refused, got errors {:?}",
                arg,
                r.errors
            );
        }
        for (arg, want) in [
            (r#""16""#, "16"),
            (r#""012""#, "12"),
            (r#""+5""#, "5"),
            (r#""-5""#, "-5"),
            (r#""FF", 16"#, "255"),
            (r#""0b1", 16"#, "177"),
            (r#""-ff", 16"#, "-255"),
            (r#""-101", 2"#, "-5"),
            (r#""-z", 36"#, "-35"),
            (r#""-123456789012345678901234567890""#, "-123456789012345678901234567890"),
        ] {
            assert_eq!(f0135_literal(arg).to_string(), want, "new BigInteger({})", arg);
        }
    }

    /// F-0789: the refused `assert` statement is the only error, also as the
    /// last statement of a block. `parse_block` advances one token after a
    /// statement that yields `None`, so consuming the `;` too would swallow
    /// the closing `}` and report the rest of the file as errors.
    #[test]
    fn f0789_assert_statement_is_one_error_and_does_not_swallow_the_block_end() {
        for stmt in [
            "assert(sig == sig);",
            "if (true) { assert(sig == sig); }",
            "assert sig == sig : \"m\";",
        ] {
            let src = P2PKH_SOURCE.replace(
                "void unlock(Sig sig, PubKey pubKey) {",
                &format!("void other(Sig sig) {{ {} }}\n@Public void unlock(Sig sig, PubKey pubKey) {{", stmt),
            );
            let r = parse_java(&src, Some("P2PKH.runar.java"));
            let msgs: Vec<&str> = r.errors.iter().map(|d| d.message.as_str()).collect();
            assert_eq!(msgs, [JAVA_ASSERT_STATEMENT], "{}", stmt);
        }
    }
}
