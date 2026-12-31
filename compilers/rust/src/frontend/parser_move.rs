//! Move-style parser for Rúnar contracts.
//!
//! Parses a Move-inspired syntax into the same AST as the TypeScript parser.
//! Hand-written tokenizer + recursive descent parser.
//!
//! ## Expected format
//!
//! ```move
//! module p2pkh {
//!     struct P2PKH {
//!         pub_key_hash: Addr,  // readonly by default in SmartContract
//!     }
//!
//!     public fun unlock(self: &P2PKH, sig: Sig, pub_key: PubKey) {
//!         assert!(hash160(pub_key) == self.pub_key_hash);
//!         assert!(check_sig(sig, pub_key));
//!     }
//! }
//! ```
//!
//! Key mappings:
//! - `module` wraps the contract
//! - `struct Name` defines the contract; after `has`, `StatefulSmartContract`
//!   names the base class and abilities are skipped
//! - `public fun` / `fun` for method visibility
//! - `assert!(x)` -> assert(x)
//! - `assert_eq!(a, b)` -> assert(a === b)
//! - snake_case identifiers -> camelCase in AST
//! - Move builtins mapped: `check_sig` -> `checkSig`, `hash160` -> `hash160`, etc.

use num_bigint::BigInt;
use num_traits::ToPrimitive;
use super::ast::{
    BinaryOp, ContractNode, Expression, MethodNode, ParamNode, PrimitiveTypeName, PropertyNode,
    SourceLocation, Statement, TypeNode, UnaryOp, Visibility,
};
use super::diagnostic::{char_index_positions, lex_error_at_index, declared_return_type, unknown_return_type_message, Diagnostic, MOVE_ASSERT_CODE, MOVE_ASSERT_EQ_CODE, MOVE_MUT_PARAM, MOVE_NO_VECTOR, MOVE_SECOND_STRUCT, MOVE_UNKNOWN_ITEM, OUTSIDE_CONTRACT, UNTERMINATED_BLOCK_COMMENT, UNTERMINATED_STRING_LITERAL};
use super::sighash_directive::{lost_directive_message, resolve_native_sighash, unknown_move_attribute_message};
use super::int_literal::{invalid_integer_literal, parse_int_literal, scan_number_end};
use super::input_limits::{enforce_ast_nesting, nesting_refusal, DepthTracker, NestingCounter};
use super::parser::ParseResult;

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Parse a Move-format Rúnar contract source.
pub fn parse_move(source: &str, file_name: Option<&str>) -> ParseResult {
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
    // F-213: the parse runs on its own stack segment, so its bounded
    // recursion fits whatever stack the caller runs on (a 2 MiB thread,
    // a debug build).
    super::input_limits::run_on_parse_stack(|| parse_move_on_parse_stack(source, file_name))
}

/// The body of [`parse_move`], on the parse stack segment.
fn parse_move_on_parse_stack(source: &str, file_name: Option<&str>) -> ParseResult {
    let file = file_name.unwrap_or("contract.runar.move");
    let mut errors: Vec<Diagnostic> = Vec::new();

    let (tokens, positions) = tokenize(source, file, &mut errors);
    let mut parser = MoveParser::new(tokens, positions, file, &mut errors);

    let contract = parser.parse_module();
    // F-213 measure (A), then measure (B) on the finished tree.
    if parser.nest.exceeded() {
        return nesting_refusal(None);
    }
    let collision = parser.idents.collision_diagnostic();
    if contract.is_some() {
        errors.extend(collision);
    }

    enforce_ast_nesting(ParseResult {
        contract,
        errors,
        source_size_err: None,
    })
}

// ---------------------------------------------------------------------------
// Name conversion helpers
// ---------------------------------------------------------------------------

/// Convert snake_case to camelCase.
fn snake_to_camel(s: &str) -> String {
    let mut result = String::new();
    let mut capitalize_next = false;

    for ch in s.chars() {
        if ch == '_' {
            capitalize_next = true;
        } else if capitalize_next {
            result.push(ch.to_ascii_uppercase());
            capitalize_next = false;
        } else {
            result.push(ch);
        }
    }

    result
}

/// Map Move builtin names to Rúnar builtin names.
fn map_builtin_name(name: &str) -> String {
    match name {
        "check_sig" => "checkSig".to_string(),
        "check_multi_sig" => "checkMultiSig".to_string(),
        "check_preimage" => "checkPreimage".to_string(),
        "extract_locktime" => "extractLocktime".to_string(),
        "hash160" => "hash160".to_string(),
        "hash256" => "hash256".to_string(),
        "sha256" => "sha256".to_string(),
        "ripemd160" => "ripemd160".to_string(),
        "num2bin" => "num2bin".to_string(),
        "bin2num" => "bin2num".to_string(),
        "add_output" => "addOutput".to_string(),
        "add_raw_output" => "addRawOutput".to_string(),
        "add_data_output" => "addDataOutput".to_string(),
        "tx_preimage" => "txPreimage".to_string(),
        "bool_cast" => "bool".to_string(),
        "verify_wots" => "verifyWOTS".to_string(),
        "verify_wots_plus" | "verifyWotsPlus" => "verifyWOTSPlus".to_string(),
        "verify_slh_dsa_sha2_128s" | "verifySlhdsaSha2128s" | "verifySlhDsaSha2128s" => "verifySLHDSA_SHA2_128s".to_string(),
        "verify_slh_dsa_sha2_128f" | "verifySlhdsaSha2128f" | "verifySlhDsaSha2128f" => "verifySLHDSA_SHA2_128f".to_string(),
        "verify_slh_dsa_sha2_192s" | "verifySlhdsaSha2192s" | "verifySlhDsaSha2192s" => "verifySLHDSA_SHA2_192s".to_string(),
        "verify_slh_dsa_sha2_192f" | "verifySlhdsaSha2192f" | "verifySlhDsaSha2192f" => "verifySLHDSA_SHA2_192f".to_string(),
        "verify_slh_dsa_sha2_256s" | "verifySlhdsaSha2256s" | "verifySlhDsaSha2256s" => "verifySLHDSA_SHA2_256s".to_string(),
        "verify_slh_dsa_sha2_256f" | "verifySlhdsaSha2256f" | "verifySlhDsaSha2256f" => "verifySLHDSA_SHA2_256f".to_string(),
        "sha256_compress" => "sha256Compress".to_string(),
        "sha256_finalize" => "sha256Finalize".to_string(),
        "to_byte_string" => "toByteString".to_string(),
        "int_2_str" | "int2str" => "int2str".to_string(),
        "reverse_bytes" => "reverseBytes".to_string(),
        "p256_add" => "p256Add".to_string(),
        "p256_mul" => "p256Mul".to_string(),
        "p256_mul_gen" => "p256MulGen".to_string(),
        "p256_negate" => "p256Negate".to_string(),
        "p256_on_curve" => "p256OnCurve".to_string(),
        "p256_encode_compressed" => "p256EncodeCompressed".to_string(),
        "verify_ecdsa_p256" => "verifyECDSA_P256".to_string(),
        "p384_add" => "p384Add".to_string(),
        "p384_mul" => "p384Mul".to_string(),
        "p384_mul_gen" => "p384MulGen".to_string(),
        "p384_negate" => "p384Negate".to_string(),
        "p384_on_curve" => "p384OnCurve".to_string(),
        "p384_encode_compressed" => "p384EncodeCompressed".to_string(),
        "verify_ecdsa_p384" => "verifyECDSA_P384".to_string(),
        // Pre-camelCased forms also accepted (matches the canonical TS Move
        // parser, whose regex preserves the literal `_P` boundary).
        "verifyECDSA_P256" => "verifyECDSA_P256".to_string(),
        "verifyECDSA_P384" => "verifyECDSA_P384".to_string(),
        _ => snake_to_camel(name),
    }
}

/// Map Move type names to Rúnar type names.
fn map_type_name(name: &str) -> &str {
    // R-183: the seven tiers' Move type tables must agree. `vector<T>` is
    // refused before this table is read (F-0723).
    match name {
        "Int" | "Bigint" | "u64" | "u128" | "u256" => "bigint",
        "Bool" | "bool" => "boolean",
        "vector" | "Bytes" => "ByteString",
        "address" => "Addr",
        _ => name,
    }
}

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Token {
    // Keywords
    Module,
    Use,
    Resource,
    Struct,
    Has,
    Public,
    Fun,
    Let,
    Mut,
    If,
    Else,
    While,
    Loop,
    Return,
    True,
    False,
    Assert,     // assert!
    AssertEq,   // assert_eq!

    // Identifiers and literals
    Ident(String),
    NumberLit(BigInt),
    StringLit(String),

    // Operators
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    EqEq,       // ==
    NotEq,      // !=
    Lt,
    Le,
    Gt,
    Ge,
    Shl,        // <<
    Shr,        // >>
    And,        // &&
    Or,         // ||
    Amp,        // &
    Pipe,       // |
    Caret,      // ^
    Bang,       // !
    Tilde,      // ~
    Eq,         // =
    PlusEq,
    MinusEq,
    StarEq,
    SlashEq,
    PercentEq,
    PlusPlus,
    MinusMinus,

    // Delimiters
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Semicolon,
    Comma,
    Dot,
    Colon,
    ColonColon, // ::
    Question,
    /// N-093: `#` directly before `[`, opening an attribute (`#[embed_always]`,
    /// `#[sighash(...)]`).
    Hash,

    // Special
    Eof,
}

/// Returns the tokens and, index for index, the (1-based line, 1-based
/// column — the AST convention; codegen/emit.rs converts) where each one
/// starts (F-337).
fn tokenize(
    source: &str,
    file: &str,
    errors: &mut Vec<Diagnostic>,
) -> (Vec<Token>, Vec<(usize, usize)>) {
    let mut tokens = Vec::new();
    // F-337: char index where each token starts.
    let mut starts: Vec<usize> = Vec::new();
    let mut at = 0usize;
    let chars: Vec<char> = source.chars().collect();
    let len = chars.len();
    let mut i = 0;

    while i < len {
        // Tokens pushed by the previous iteration started at `at`.
        starts.resize(tokens.len(), at);
        at = i;
        let ch = chars[i];

        // N-424: exactly the TS reference's whitespace (' ', '\t', '\r', '\n'); a
        // non-ASCII space such as U+00A0 is refused as an unexpected character.
        if matches!(ch, ' ' | '\t' | '\r' | '\n') {
            i += 1;
            continue;
        }

        // Line comments
        if ch == '/' && i + 1 < len && chars[i + 1] == '/' {
            while i < len && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }

        // Block comments. F-0183: they nest, as in the Move compiler: each
        // `/*` opens a level and each `*/` closes one, so a function commented
        // out around an inner comment stays commented out. A comment still
        // open at end of file is refused.
        if ch == '/' && i + 1 < len && chars[i + 1] == '*' {
            let open = i;
            i += 2;
            let mut depth = 1usize;
            while depth > 0 && i < len {
                if i + 1 < len && chars[i] == '/' && chars[i + 1] == '*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < len && chars[i] == '*' && chars[i + 1] == '/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                errors.push(lex_error_at_index(UNTERMINATED_BLOCK_COMMENT, file, &chars, open));
            }
            continue;
        }

        // Multi-char operators
        if ch == '=' && i + 1 < len && chars[i + 1] == '=' {
            tokens.push(Token::EqEq);
            i += 2;
            continue;
        }
        if ch == '!' && i + 1 < len && chars[i + 1] == '=' {
            tokens.push(Token::NotEq);
            i += 2;
            continue;
        }
        if ch == '<' && i + 1 < len && chars[i + 1] == '=' {
            tokens.push(Token::Le);
            i += 2;
            continue;
        }
        if ch == '>' && i + 1 < len && chars[i + 1] == '=' {
            tokens.push(Token::Ge);
            i += 2;
            continue;
        }
        if ch == '<' && i + 1 < len && chars[i + 1] == '<' {
            tokens.push(Token::Shl);
            i += 2;
            continue;
        }
        if ch == '>' && i + 1 < len && chars[i + 1] == '>' {
            tokens.push(Token::Shr);
            i += 2;
            continue;
        }
        if ch == '&' && i + 1 < len && chars[i + 1] == '&' {
            tokens.push(Token::And);
            i += 2;
            continue;
        }
        if ch == '|' && i + 1 < len && chars[i + 1] == '|' {
            tokens.push(Token::Or);
            i += 2;
            continue;
        }
        if ch == '+' && i + 1 < len && chars[i + 1] == '+' {
            tokens.push(Token::PlusPlus);
            i += 2;
            continue;
        }
        if ch == '-' && i + 1 < len && chars[i + 1] == '-' {
            tokens.push(Token::MinusMinus);
            i += 2;
            continue;
        }
        if ch == '+' && i + 1 < len && chars[i + 1] == '=' {
            tokens.push(Token::PlusEq);
            i += 2;
            continue;
        }
        if ch == '-' && i + 1 < len && chars[i + 1] == '=' {
            tokens.push(Token::MinusEq);
            i += 2;
            continue;
        }
        if ch == '*' && i + 1 < len && chars[i + 1] == '=' {
            tokens.push(Token::StarEq);
            i += 2;
            continue;
        }
        if ch == '/' && i + 1 < len && chars[i + 1] == '=' {
            tokens.push(Token::SlashEq);
            i += 2;
            continue;
        }
        if ch == '%' && i + 1 < len && chars[i + 1] == '=' {
            tokens.push(Token::PercentEq);
            i += 2;
            continue;
        }
        if ch == ':' && i + 1 < len && chars[i + 1] == ':' {
            tokens.push(Token::ColonColon);
            i += 2;
            continue;
        }

        // Single-char tokens
        match ch {
            '+' => { tokens.push(Token::Plus); i += 1; continue; }
            '-' => { tokens.push(Token::Minus); i += 1; continue; }
            '*' => { tokens.push(Token::Star); i += 1; continue; }
            '/' => { tokens.push(Token::Slash); i += 1; continue; }
            '%' => { tokens.push(Token::Percent); i += 1; continue; }
            '<' => { tokens.push(Token::Lt); i += 1; continue; }
            '>' => { tokens.push(Token::Gt); i += 1; continue; }
            '!' => { tokens.push(Token::Bang); i += 1; continue; }
            '~' => { tokens.push(Token::Tilde); i += 1; continue; }
            '#' if i + 1 < len && chars[i + 1] == '[' => { tokens.push(Token::Hash); i += 1; continue; }
            '&' => { tokens.push(Token::Amp); i += 1; continue; }
            '|' => { tokens.push(Token::Pipe); i += 1; continue; }
            '^' => { tokens.push(Token::Caret); i += 1; continue; }
            '=' => { tokens.push(Token::Eq); i += 1; continue; }
            '(' => { tokens.push(Token::LParen); i += 1; continue; }
            ')' => { tokens.push(Token::RParen); i += 1; continue; }
            '{' => { tokens.push(Token::LBrace); i += 1; continue; }
            '}' => { tokens.push(Token::RBrace); i += 1; continue; }
            '[' => { tokens.push(Token::LBracket); i += 1; continue; }
            ']' => { tokens.push(Token::RBracket); i += 1; continue; }
            ';' => { tokens.push(Token::Semicolon); i += 1; continue; }
            ',' => { tokens.push(Token::Comma); i += 1; continue; }
            '.' => { tokens.push(Token::Dot); i += 1; continue; }
            ':' => { tokens.push(Token::Colon); i += 1; continue; }
            '?' => { tokens.push(Token::Question); i += 1; continue; }
            _ => {}
        }

        // String literals
        if ch == '\'' || ch == '"' || ch == 'b' && i + 1 < len && (chars[i + 1] == '\'' || chars[i + 1] == '"') {
            // Skip optional 'b' prefix for byte strings
            if ch == 'b' {
                i += 1;
            }
            let quote = chars[i];
            let open = i;
            i += 1;
            let start = i;
            // F-011: a literal that reaches a line break (escaped or not) or
            // end of file is unterminated; it must never run on into the
            // following lines.
            while i < len && chars[i] != quote && chars[i] != '\n' && chars[i] != '\r' {
                if chars[i] == '\\' {
                    if i + 1 >= len || chars[i + 1] == '\n' || chars[i + 1] == '\r' {
                        break;
                    }
                    i += 1;
                }
                i += 1;
            }
            let val: String = chars[start..i].iter().collect();
            tokens.push(Token::StringLit(val));
            if i < len && chars[i] == quote {
                i += 1;
                // N-019: this surface has no quoted literal; a terminated one
                // is refused as an unexpected character (as the TS reference).
                errors.push(lex_error_at_index(&format!("Unexpected character '{}'", quote), file, &chars, open));
            } else {
                errors.push(lex_error_at_index(UNTERMINATED_STRING_LITERAL, file, &chars, open));
            }
            continue;
        }

        // Hex literals: 0x...
        if ch == '0' && i + 1 < len && chars[i + 1] == 'x' {
            i += 2; // skip '0x'
            let start = i;
            while i < len && chars[i].is_ascii_hexdigit() {
                i += 1;
            }
            let hex_val: String = chars[start..i].iter().collect();
            tokens.push(Token::StringLit(hex_val));
            continue;
        }

        // Numbers (F-026): the whole glued [0-9A-Za-z_] run is one Move literal.
        if ch.is_ascii_digit() {
            let start = i;
            i = scan_number_end(&chars, i);
            let text: String = chars[start..i].iter().collect();
            let val = match parse_int_literal("move", &text) {
                Some(lit) => lit.value,
                None => {
                    errors.push(lex_error_at_index(&invalid_integer_literal("move", &text), file, &chars, start));
                    BigInt::from(0)
                }
            };
            tokens.push(Token::NumberLit(val));
            continue;
        }

        // Identifiers and keywords
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < len && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();

            // Check for assert! and assert_eq! (macros)
            if (word == "assert" || word == "assert_eq") && i < len && chars[i] == '!' {
                i += 1; // consume '!'
                if word == "assert" {
                    tokens.push(Token::Assert);
                } else {
                    tokens.push(Token::AssertEq);
                }
                continue;
            }

            let tok = match word.as_str() {
                "module" => Token::Module,
                "use" => Token::Use,
                "resource" => Token::Resource,
                "struct" => Token::Struct,
                "has" => Token::Has,
                "public" => Token::Public,
                "fun" => Token::Fun,
                "let" => Token::Let,
                "mut" => Token::Mut,
                "if" => Token::If,
                "else" => Token::Else,
                "while" => Token::While,
                "loop" => Token::Loop,
                "return" => Token::Return,
                "true" => Token::True,
                "false" => Token::False,
                _ => Token::Ident(word),
            };
            tokens.push(tok);
            continue;
        }

        // N-214: an unrecognised character is refused, as the TS reference
        // does, rather than skipped: skipping compiled `a + § b` as `a + b`.
        errors.push(lex_error_at_index(&format!("Unexpected character '{}'", ch), file, &chars, i));
        i += 1;
    }

    tokens.push(Token::Eof);
    starts.resize(tokens.len(), at);
    let positions = char_index_positions(&chars, &starts);
    (tokens, positions)
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

/// N-093: one parsed `#[...]` attribute (see `parse_attributes`).
#[derive(Clone)]
enum MoveAttrKind {
    EmbedAlways,
    Sighash,
}

#[derive(Clone)]
struct MoveAttr {
    kind: MoveAttrKind,
    flags: Option<String>,
    loc: SourceLocation,
}

struct MoveParser<'a> {
    tokens: Vec<Token>,
    /// F-337: start (line, column) of each token in `tokens`.
    positions: Vec<(usize, usize)>,
    pos: usize,
    file: &'a str,
    errors: &'a mut Vec<Diagnostic>,
    struct_name: String,
    /// F-0455: a function takes the contract receiver by `&mut`.
    has_mut_receiver: bool,
    /// `struct C has StatefulSmartContract` (F-0455).
    names_stateful: bool,
    /// F-017: declared (spelling, Rúnar name) pairs.
    idents: super::identifier_collision::DeclaredIdents,
    /// F-213 measure (A): parse nesting.
    nest: NestingCounter,
}

impl<'a> MoveParser<'a> {
    fn new(
        tokens: Vec<Token>,
        positions: Vec<(usize, usize)>,
        file: &'a str,
        errors: &'a mut Vec<Diagnostic>,
    ) -> Self {
        Self {
            tokens,
            positions,
            pos: 0,
            file,
            errors,
            struct_name: String::new(),
            has_mut_receiver: false,
            names_stateful: false,
            idents: Default::default(),
            nest: NestingCounter::new(),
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

    fn peek(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or(&Token::Eof)
    }

    fn advance(&mut self) -> Token {
        let t = self.tokens.get(self.pos).cloned().unwrap_or(Token::Eof);
        self.pos += 1;
        t
    }

    /// Close a generic-argument list. Accepts either a plain `>` or splits
    /// a `>>` shift token in place into two `>` so an enclosing close can
    /// consume the remaining half.
    fn consume_generic_close(&mut self) {
        match self.peek() {
            Token::Gt => {
                self.advance();
            }
            Token::Shr => {
                // Replace the current `>>` with a single `>` without
                // advancing — the outer close will then consume it.
                if let Some(slot) = self.tokens.get_mut(self.pos) {
                    *slot = Token::Gt;
                }
            }
            _ => {
                self.expect(&Token::Gt);
            }
        }
    }

    fn expect(&mut self, expected: &Token) -> bool {
        if self.peek() == expected {
            self.advance();
            true
        } else {
            self.errors.push(Diagnostic::error(format!(
                "Expected {:?}, got {:?}",
                expected,
                self.peek()
            ), None));
            false
        }
    }

    fn expect_ident(&mut self) -> String {
        match self.advance() {
            Token::Ident(name) => name,
            other => {
                self.errors
                    .push(Diagnostic::error(format!("Expected identifier, got {:?}", other), None));
                "_error".to_string()
            }
        }
    }

    /// Where the current token starts (F-337).
    fn loc(&self) -> SourceLocation {
        let (line, column) = self
            .positions
            .get(self.pos)
            .or_else(|| self.positions.last())
            .copied()
            .unwrap_or((1, 0));
        SourceLocation {
            file: self.file.to_string(),
            line,
            column,
        }
    }

    // -----------------------------------------------------------------------
    // Module (top level)
    // -----------------------------------------------------------------------

    fn parse_module(&mut self) -> Option<ContractNode> {
        // `unsafe module Name { ... }` marks an UnsafeSmartContract — the
        // asm-escape-hatch base class. Plain `module Name { ... }` infers
        // SmartContract / StatefulSmartContract structurally as before.
        let mut is_unsafe = false;

        // Skip until 'module'. F-0424: only `unsafe` may stand there.
        let mut outside: Option<SourceLocation> = None;
        while *self.peek() != Token::Module && *self.peek() != Token::Eof {
            // `unsafe` immediately before `module` marks an UnsafeSmartContract.
            if matches!(self.peek(), Token::Ident(n) if n == "unsafe") {
                is_unsafe = true;
            } else if outside.is_none() {
                outside = Some(self.loc());
            }
            self.advance();
        }

        if *self.peek() == Token::Eof {
            self.errors.push(Diagnostic::error("No 'module' declaration found", None));
            return None;
        }

        if outside.is_some() {
            self.errors.push(Diagnostic::error(OUTSIDE_CONTRACT, outside));
        }
        let module_loc = self.loc();
        self.advance(); // consume 'module'
        let module_name = self.expect_ident();

        // Optional :: address
        if *self.peek() == Token::ColonColon {
            self.advance();
            self.expect_ident();
        }

        self.expect(&Token::LBrace);

        let result = self.parse_module_body(is_unsafe, Some(module_name), module_loc);

        self.expect(&Token::RBrace);
        if *self.peek() != Token::Eof {
            let loc = self.loc();
            self.errors.push(Diagnostic::error(OUTSIDE_CONTRACT, Some(loc)));
        }

        result
    }

    /// `module_loc` is the `module` keyword; N-490 anchors the synthesized
    /// constructor there unless a struct is declared, in which case it is
    /// the first struct's `struct` keyword (`resource` when it stands alone).
    fn parse_module_body(&mut self, is_unsafe: bool, module_name: Option<String>, module_loc: SourceLocation) -> Option<ContractNode> {
        let mut ctor_loc: Option<SourceLocation> = None;
        let mut contract_name: Option<String> = None;
        let mut parent_class = if is_unsafe {
            "UnsafeSmartContract".to_string()
        } else {
            "SmartContract".to_string()
        };
        let mut properties: Vec<PropertyNode> = Vec::new();
        let mut methods: Vec<MethodNode> = Vec::new();
        let mut is_resource = false;
        let mut saw_struct = false;
        let mut unknown_end = usize::MAX; // where the last run of unknown tokens ended

        // Skip use declarations first
        while *self.peek() == Token::Use {
            while *self.peek() != Token::Semicolon && *self.peek() != Token::Eof {
                self.advance();
            }
            if *self.peek() == Token::Semicolon {
                self.advance();
            }
        }

        while *self.peek() != Token::RBrace && *self.peek() != Token::Eof {
            // N-093: attributes before a function (`#[sighash(...)]`). Anything
            // else they precede reads neither directive, so each one is refused.
            let attrs = self.parse_attributes();
            let item_loc = self.loc();
            if !attrs.is_empty() && !matches!(self.peek(), Token::Public | Token::Fun) {
                self.report_lost_attributes(&attrs);
            }
            if matches!(self.peek(), Token::Resource | Token::Struct) {
                if saw_struct {
                    self.errors.push(Diagnostic::error(MOVE_SECOND_STRUCT, Some(item_loc.clone())));
                }
                saw_struct = true;
            }
            match self.peek().clone() {
                Token::Use => {
                    // Skip use declarations that appear after other items
                    while *self.peek() != Token::Semicolon && *self.peek() != Token::Eof {
                        self.advance();
                    }
                    if *self.peek() == Token::Semicolon {
                        self.advance();
                    }
                }
                Token::Resource => {
                    // "resource struct Name { ... }"
                    is_resource = true;
                    let resource_loc = self.loc();
                    self.advance(); // consume 'resource'
                    if ctor_loc.is_none() {
                        ctor_loc = Some(if *self.peek() == Token::Struct { self.loc() } else { resource_loc });
                    }
                    if *self.peek() == Token::Struct {
                        let (name, props) = self.parse_struct();
                        contract_name = Some(name.clone());
                        self.struct_name = name;
                        properties = props;
                    } else {
                        self.errors.push(Diagnostic::error(format!(
                            "Expected 'struct' after 'resource', got {:?}",
                            self.peek()
                        ), None));
                    }
                }
                Token::Struct => {
                    if ctor_loc.is_none() {
                        ctor_loc = Some(self.loc());
                    }
                    let (name, props) = self.parse_struct();
                    contract_name = Some(name.clone());
                    self.struct_name = name;
                    properties = props;
                }
                Token::Public => {
                    // public fun name(...)
                    self.advance(); // consume 'public'
                    if *self.peek() == Token::Fun {
                        methods.push(self.parse_fun(Visibility::Public, &attrs, item_loc));
                    } else {
                        self.errors.push(Diagnostic::error(format!(
                            "Expected 'fun' after 'public', got {:?}",
                            self.peek()
                        ), None));
                        self.advance();
                    }
                }
                Token::Fun => {
                    methods.push(self.parse_fun(Visibility::Private, &attrs, item_loc));
                }
                _ => {
                    // F-0424: one error for a run of unknown tokens.
                    if self.pos != unknown_end {
                        self.errors.push(Diagnostic::error(MOVE_UNKNOWN_ITEM, Some(item_loc)));
                    }
                    self.advance();
                    unknown_end = self.pos;
                }
            }
        }

        let contract_name = match contract_name {
            Some(n) => n,
            None => {
                // `unsafe module Name { ... }` legitimately has no `struct`
                // (no state). Fall back to the module name as the contract name.
                if is_unsafe {
                    if let Some(n) = module_name {
                        self.struct_name = n.clone();
                        n
                    } else {
                        self.errors
                            .push(Diagnostic::error("No 'struct' declaration found in module", None));
                        return None;
                    }
                } else {
                    self.errors
                        .push(Diagnostic::error("No 'struct' declaration found in module", None));
                    return None;
                }
            }
        };

        // If struct was marked as "resource", has mutable fields or is taken
        // by a function as `contract: &mut Name`, it's stateful — UNLESS the module is marked `unsafe`, in which case it
        // stays an UnsafeSmartContract regardless of structural shape.
        if !is_unsafe {
            if is_resource || self.has_mut_receiver || self.names_stateful {
                parent_class = "StatefulSmartContract".to_string();
            } else {
                let has_mutable = properties.iter().any(|p| !p.readonly);
                if has_mutable {
                    parent_class = "StatefulSmartContract".to_string();
                }
            }
        }

        // Determine readonly based on parent class. SmartContract and the
        // asm-escape-hatch UnsafeSmartContract both make every property
        // readonly.
        let is_stateless =
            parent_class == "SmartContract" || parent_class == "UnsafeSmartContract";
        if is_stateless {
            for prop in &mut properties {
                prop.readonly = true;
            }
        }

        // Build constructor from properties
        let constructor = build_constructor(&properties, ctor_loc.unwrap_or(module_loc));

        Some(ContractNode {
            name: contract_name,
            parent_class,
            properties,
            constructor,
            methods,
            source_file: self.file.to_string(),
        })
    }

    // -----------------------------------------------------------------------
    // Struct
    // -----------------------------------------------------------------------

    fn parse_struct(&mut self) -> (String, Vec<PropertyNode>) {
        self.advance(); // consume 'struct'
        let name = self.expect_ident();

        // `has key, store`: the abilities are skipped. `StatefulSmartContract`
        // among them names the base class (F-0455).
        if *self.peek() == Token::Has {
            self.advance();
            while !matches!(self.peek(), Token::LBrace | Token::Eof) {
                if matches!(self.peek(), Token::Ident(n) if n == "StatefulSmartContract") {
                    self.names_stateful = true;
                }
                self.advance();
            }
        }

        self.expect(&Token::LBrace);

        let mut properties = Vec::new();
        while *self.peek() != Token::RBrace && *self.peek() != Token::Eof {
            let prop = self.parse_struct_field();
            properties.push(prop);
            // Optional comma between fields
            if *self.peek() == Token::Comma {
                self.advance();
            }
        }
        self.expect(&Token::RBrace);

        (name, properties)
    }

    fn parse_struct_field(&mut self) -> PropertyNode {
        // N-093: `#[embed_always]` before a field is the native spelling of
        // `@embedAlways`; `#[sighash(...)]` here annotates nothing.
        let mut embed_always = false;
        for attr in self.parse_attributes() {
            if matches!(attr.kind, MoveAttrKind::EmbedAlways) {
                embed_always = true;
            } else {
                self.report_lost_attributes(std::slice::from_ref(&attr));
            }
        }
        let field_name = self.expect_ident();
        self.expect(&Token::Colon);

        // Check for &mut (mutable reference) before parsing type
        // Default: readonly = true (matching TS parser behavior)
        // Only &mut explicitly makes a property mutable
        let mut readonly = true;
        if *self.peek() == Token::Amp {
            self.advance(); // consume '&'
            if *self.peek() == Token::Mut {
                self.advance(); // consume 'mut'
                readonly = false;
            }
        }

        let type_node = self.parse_type();

        // Parse optional initializer: = value
        let initializer = if *self.peek() == Token::Eq {
            self.advance(); // consume '='
            Some(self.parse_expression())
        } else {
            None
        };

        PropertyNode {
            name: self.idents.declare(&field_name, map_builtin_name(&field_name)),
            prop_type: type_node,
            readonly,
            initializer,
            source_location: self.loc(),
            synthetic_array_chain: None,
            embed_always,
        }
    }

    // -----------------------------------------------------------------------
    // Types
    // -----------------------------------------------------------------------

    fn parse_type(&mut self) -> TypeNode {
        // Handle &/&mut reference prefix (Move style) - just skip it
        if *self.peek() == Token::Amp {
            self.advance();
            if *self.peek() == Token::Mut {
                self.advance();
            }
        }

        let name_loc = self.loc();
        let name = self.expect_ident();
        let mapped = map_type_name(&name);

        if name == "vector" && *self.peek() == Token::Lt {
            self.errors.push(Diagnostic::error(MOVE_NO_VECTOR, Some(name_loc)));
            self.advance();
            self.nested(TypeNode::Custom("_error".to_string()), |p| p.parse_type());
            self.consume_generic_close();
            return TypeNode::Primitive(PrimitiveTypeName::ByteString);
        }

        // Check for FixedArray<T, N>. The lexer eagerly forms `>>` as a
        // shift token, so we split it back into two `>` when closing a
        // nested generic argument list (see consume_generic_close).
        if mapped == "FixedArray" || name == "FixedArray" {
            if *self.peek() == Token::Lt {
                self.advance();
                let element = self.nested(TypeNode::Custom("_error".to_string()), |p| p.parse_type());
                self.expect(&Token::Comma);
                let length = match self.advance() {
                    Token::NumberLit(n) => n.to_usize().unwrap_or(0),
                    _ => {
                        self.errors
                            .push(Diagnostic::error("FixedArray requires numeric length", None));
                        0
                    }
                };
                self.consume_generic_close();
                return TypeNode::FixedArray {
                    element: Box::new(element),
                    length,
                };
            }
        }

        if let Some(prim) = PrimitiveTypeName::from_str(mapped) {
            TypeNode::Primitive(prim)
        } else {
            TypeNode::Custom(mapped.to_string())
        }
    }

    // -----------------------------------------------------------------------
    // Functions
    // -----------------------------------------------------------------------

    /// N-093: parse `#[...]` attributes. Only `#[embed_always]` and
    /// `#[sighash(FLAGS)]` exist; any other attribute is refused (it would
    /// otherwise be ignored). For `sighash`, `flags` is the `|`-joined
    /// identifier list, or `None` when the parentheses hold anything else or
    /// are missing. Mirrors `parseAttributes` (01-parse-move.ts).
    fn parse_attributes(&mut self) -> Vec<MoveAttr> {
        let mut attrs = Vec::new();
        while *self.peek() == Token::Hash {
            let loc = self.loc();
            self.advance();
            self.expect(&Token::LBracket);
            let name = match self.peek().clone() {
                Token::Ident(n) => {
                    self.advance();
                    n
                }
                _ => String::new(),
            };
            let mut flags: Option<String> = None;
            let mut has_args = false;
            if *self.peek() == Token::LParen {
                has_args = true;
                self.advance();
                let mut text = String::new();
                let mut ok = true;
                let mut depth = 1;
                while *self.peek() != Token::Eof {
                    match self.peek().clone() {
                        Token::LParen => {
                            depth += 1;
                            ok = false;
                        }
                        Token::RParen => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                            ok = false;
                        }
                        Token::Ident(n) => text.push_str(&n),
                        Token::Pipe => text.push('|'),
                        _ => ok = false,
                    }
                    self.advance();
                }
                self.expect(&Token::RParen);
                flags = if ok { Some(text) } else { None };
            }
            while *self.peek() != Token::RBracket && *self.peek() != Token::Eof {
                self.advance();
            }
            self.expect(&Token::RBracket);
            if name == "embed_always" && !has_args {
                attrs.push(MoveAttr { kind: MoveAttrKind::EmbedAlways, flags: None, loc });
            } else if name == "sighash" {
                attrs.push(MoveAttr { kind: MoveAttrKind::Sighash, flags, loc });
            } else {
                let shown = if has_args { format!("{name}(...)") } else { name };
                self.errors.push(Diagnostic::error(unknown_move_attribute_message(&shown), Some(loc)));
            }
        }
        attrs
    }

    fn report_lost_attributes(&mut self, attrs: &[MoveAttr]) {
        for attr in attrs {
            let directive = if matches!(attr.kind, MoveAttrKind::Sighash) { "@sighash" } else { "@embedAlways" };
            self.errors.push(Diagnostic::error(lost_directive_message(directive), Some(attr.loc.clone())));
        }
    }

    fn parse_fun(&mut self, visibility: Visibility, attrs: &[MoveAttr], location: SourceLocation) -> MethodNode {
        self.advance(); // consume 'fun'
        let raw_name = self.expect_ident();
        let name = self.idents.declare(&raw_name, map_builtin_name(&raw_name));

        self.expect(&Token::LParen);
        let params = self.parse_param_list();
        self.expect(&Token::RParen);

        // Optional return type
        let mut has_return_type = false;
        let mut return_type = None;
        if *self.peek() == Token::Colon {
            self.advance();
            // N-331 refuses an unknown name; D12 FE-F4 keeps the declared type.
            let ret_type = self.parse_type();
            if let Some(msg) = unknown_return_type_message(&ret_type, &name, visibility == Visibility::Public) {
                self.errors.push(Diagnostic::error(msg, Some(location.clone())));
            }
            return_type = declared_return_type(&ret_type);
            has_return_type = true;
        }

        let mut body = self.parse_block();
        // Every nested block folded itself on the way up, so a stub that
        // survives to here — at ANY depth — is a `while` the bounded-loop
        // model cannot represent. Refuse it rather than lower a dummy
        // iterator.
        let mut unfolded: Vec<SourceLocation> = Vec::new();
        collect_unfolded_move_whiles(&body, &mut unfolded);
        for loc in unfolded {
            self.errors.push(Diagnostic::error(
                MOVE_WHILE_SHAPE_DIAGNOSTIC.to_string(),
                Some(loc),
            ));
        }

        // Move allows an implicit return of the final expression when the
        // function declares a return type. Convert the trailing expression
        // statement into an explicit return statement so the type checker
        // can infer the method's return type.
        if has_return_type {
            if let Some(last) = body.pop() {
                match last {
                    Statement::ExpressionStatement { expression, source_location } => {
                        body.push(Statement::ReturnStatement {
                            value: Some(expression),
                            source_location,
                        });
                    }
                    other => body.push(other),
                }
            }
        }

        // N-093: `#[sighash(FLAGS)]` on the function; `#[embed_always]` here
        // annotates nothing.
        let lost: Vec<MoveAttr> = attrs.iter().filter(|a| !matches!(a.kind, MoveAttrKind::Sighash)).cloned().collect();
        self.report_lost_attributes(&lost);
        let specs: Vec<Option<String>> = attrs
            .iter()
            .filter(|a| matches!(a.kind, MoveAttrKind::Sighash))
            .map(|a| a.flags.clone())
            .collect();
        let sighash_type = match resolve_native_sighash(&name, visibility == Visibility::Public, &specs) {
            Some(Ok(v)) => Some(v),
            Some(Err(msg)) => {
                self.errors.push(Diagnostic::error(msg, Some(location.clone())));
                None
            }
            None => None,
        };

        MethodNode {
            return_type,
            name,
            params,
            body,
            visibility,
            source_location: location,
            sighash_type,
            binding_variant: None,
        }
    }

    fn parse_param_list(&mut self) -> Vec<ParamNode> {
        let mut params = Vec::new();
        if *self.peek() == Token::RParen {
            return params;
        }

        // First param might be `self: &StructName` or `contract: &mut StructName` -- skip it
        let first = self.parse_one_param();
        if first.name == "self" || first.name == "contract" {
            // Skip self/contract param -- it's implicit in Rúnar
        } else {
            params.push(first);
        }

        while *self.peek() == Token::Comma {
            self.advance();
            if *self.peek() == Token::RParen {
                break;
            }
            // F-0176: a later `self` / `contract` parameter is the receiver
            // spelling too, and is dropped like the first one, as the six
            // other tiers' Move parsers do. Keeping it made it a real
            // parameter here only (`7c009c77` against `009c`).
            let p = self.parse_one_param();
            if p.name != "self" && p.name != "contract" {
                params.push(p);
            }
        }
        params
    }

    fn parse_one_param(&mut self) -> ParamNode {
        // Move style: name: Type
        let loc = self.loc();
        let raw_name = self.expect_ident();
        self.expect(&Token::Colon);
        let is_mut = *self.peek() == Token::Amp && self.tokens.get(self.pos + 1) == Some(&Token::Mut);
        let param_type = self.parse_type();
        if is_mut {
            if raw_name == "self" || raw_name == "contract" {
                self.has_mut_receiver = true;
            } else {
                self.errors.push(Diagnostic::error(MOVE_MUT_PARAM, Some(loc)));
            }
        }
        let name = map_builtin_name(&raw_name);
        // The receiver (`self` / `contract`) is not a parameter (F-017).
        if raw_name != "self" && raw_name != "contract" {
            self.idents.declare(&raw_name, name.clone());
        }
        ParamNode { name, param_type }
    }

    // -----------------------------------------------------------------------
    // Blocks and statements
    // -----------------------------------------------------------------------

    fn parse_block(&mut self) -> Vec<Statement> {
        self.expect(&Token::LBrace);
        let mut stmts = Vec::new();
        while *self.peek() != Token::RBrace && *self.peek() != Token::Eof {
            // N-153: a stray `;` (an empty statement, or `};` after an
            // if/while block) is a no-op, as in the TS reference.
            if *self.peek() == Token::Semicolon {
                self.advance();
                continue;
            }
            if let Some(stmt) = self.parse_statement() {
                stmts.push(stmt);
            }
        }
        self.expect(&Token::RBrace);
        fold_move_while_as_for(stmts)
    }

    fn parse_statement(&mut self) -> Option<Statement> {
        // F-337: a statement is located at its first token; the inner
        // parsers build it only after consuming it.
        let start = self.loc();
        let mut stmt = self.nested(None, |p| p.parse_statement_inner());
        if let Some(s) = stmt.as_mut() {
            *s.source_location_mut() = start;
        }
        stmt
    }

    fn parse_statement_inner(&mut self) -> Option<Statement> {
        match self.peek().clone() {
            Token::Let => Some(self.parse_let()),
            Token::If => {
                let stmt = self.parse_if();
                // Optional trailing semicolon after if/else block
                if *self.peek() == Token::Semicolon {
                    self.advance();
                }
                Some(stmt)
            }
            Token::Return => Some(self.parse_return()),
            Token::Assert => Some(self.parse_assert()),
            Token::AssertEq => Some(self.parse_assert_eq()),
            Token::While => {
                let stmt = self.parse_while_as_for();
                // Optional trailing semicolon after while block
                if *self.peek() == Token::Semicolon {
                    self.advance();
                }
                Some(stmt)
            }
            Token::Loop => {
                let stmt = self.parse_loop_as_for();
                // Optional trailing semicolon after loop block
                if *self.peek() == Token::Semicolon {
                    self.advance();
                }
                Some(stmt)
            }
            _ => {
                // Expression statement or assignment
                let expr = self.parse_expression();

                match self.peek() {
                    Token::Eq => {
                        self.advance();
                        let value = self.parse_expression();
                        self.expect(&Token::Semicolon);
                        Some(Statement::Assignment {
                            target: self.convert_self_to_this(expr),
                            value: self.convert_self_to_this(value),
                            source_location: self.loc(),
                        })
                    }
                    Token::PlusEq => {
                        self.advance();
                        let rhs = self.parse_expression();
                        let target = self.convert_self_to_this(expr);
                        let value = Expression::BinaryExpr {
                            operand_type: Default::default(),
                            op: BinaryOp::Add,
                            left: Box::new(target.clone()),
                            right: Box::new(self.convert_self_to_this(rhs)),
                            source_location: None,
                        };
                        self.expect(&Token::Semicolon);
                        Some(Statement::Assignment {
                            target,
                            value,
                            source_location: self.loc(),
                        })
                    }
                    Token::MinusEq => {
                        self.advance();
                        let rhs = self.parse_expression();
                        let target = self.convert_self_to_this(expr);
                        let value = Expression::BinaryExpr {
                            operand_type: Default::default(),
                            op: BinaryOp::Sub,
                            left: Box::new(target.clone()),
                            right: Box::new(self.convert_self_to_this(rhs)),
                            source_location: None,
                        };
                        self.expect(&Token::Semicolon);
                        Some(Statement::Assignment {
                            target,
                            value,
                            source_location: self.loc(),
                        })
                    }
                    Token::StarEq => {
                        self.advance();
                        let rhs = self.parse_expression();
                        let target = self.convert_self_to_this(expr);
                        let value = Expression::BinaryExpr {
                            operand_type: Default::default(),
                            op: BinaryOp::Mul,
                            left: Box::new(target.clone()),
                            right: Box::new(self.convert_self_to_this(rhs)),
                            source_location: None,
                        };
                        self.expect(&Token::Semicolon);
                        Some(Statement::Assignment {
                            target,
                            value,
                            source_location: self.loc(),
                        })
                    }
                    _ => {
                        let had_semi = *self.peek() == Token::Semicolon;
                        if had_semi {
                            self.advance(); // consume optional semicolon
                        }
                        let expr = self.convert_self_to_this(expr);
                        // If no semicolon and next token is `}`, treat as implicit return
                        if !had_semi && *self.peek() == Token::RBrace {
                            Some(Statement::ReturnStatement {
                                value: Some(expr),
                                source_location: self.loc(),
                            })
                        } else {
                            Some(Statement::ExpressionStatement {
                                expression: expr,
                                source_location: self.loc(),
                            })
                        }
                    }
                }
            }
        }
    }

    /// Recursively convert `self.x` to `this.x` (PropertyAccess) in expressions.
    fn convert_self_to_this(&self, expr: Expression) -> Expression {
        match expr {
            Expression::MemberExpr { object, property } => {
                if matches!(object.as_ref(), Expression::Identifier { name, .. } if name == "self" || name == "contract") {
                    // self.x or contract.x -> PropertyAccess { property: camelCase(x) }
                    Expression::PropertyAccess {
                        property: map_builtin_name(&property),
                        source_location: None,
                    }
                } else {
                    Expression::MemberExpr {
                        object: Box::new(self.convert_self_to_this(*object)),
                        property,
                    }
                }
            }
            Expression::BinaryExpr { op, left, right, source_location, ..  } => Expression::BinaryExpr {
                operand_type: Default::default(),
                op,
                left: Box::new(self.convert_self_to_this(*left)),
                right: Box::new(self.convert_self_to_this(*right)),
                source_location: source_location,
            },
            Expression::UnaryExpr { op, operand, source_location, ..  } => Expression::UnaryExpr {
                operand_type: Default::default(),
                op,
                operand: Box::new(self.convert_self_to_this(*operand)),
                source_location: source_location,
            },
            Expression::CallExpr { callee, args, .. } => {
                let new_callee = self.convert_self_to_this(*callee);
                let new_args: Vec<Expression> =
                    args.into_iter().map(|a| self.convert_self_to_this(a)).collect();
                Expression::CallExpr {
                    callee: Box::new(new_callee),
                    args: new_args,
                    asm_return_type: None,
                }
            }
            Expression::TernaryExpr {
                condition,
                consequent,
                alternate,
            } => Expression::TernaryExpr {
                condition: Box::new(self.convert_self_to_this(*condition)),
                consequent: Box::new(self.convert_self_to_this(*consequent)),
                alternate: Box::new(self.convert_self_to_this(*alternate)),
            },
            Expression::IndexAccess { object, index } => Expression::IndexAccess {
                object: Box::new(self.convert_self_to_this(*object)),
                index: Box::new(self.convert_self_to_this(*index)),
            },
            Expression::ArrayLiteral { elements } => Expression::ArrayLiteral {
                elements: elements
                    .into_iter()
                    .map(|e| self.convert_self_to_this(e))
                    .collect(),
            },
            Expression::IncrementExpr { operand, prefix } => Expression::IncrementExpr {
                operand: Box::new(self.convert_self_to_this(*operand)),
                prefix,
            },
            Expression::DecrementExpr { operand, prefix } => Expression::DecrementExpr {
                operand: Box::new(self.convert_self_to_this(*operand)),
                prefix,
            },
            // F-0466: a bare `self` is not a value; it stays an undefined name.
            other => other,
        }
    }

    fn parse_let(&mut self) -> Statement {
        self.advance(); // consume 'let'
        let mutable = if *self.peek() == Token::Mut {
            self.advance();
            true
        } else {
            false
        };

        let raw_name = self.expect_ident();
        let name = self.idents.declare(&raw_name, map_builtin_name(&raw_name));

        // Optional type annotation: ": Type"
        let var_type = if *self.peek() == Token::Colon {
            self.advance();
            Some(self.parse_type())
        } else {
            None
        };

        self.expect(&Token::Eq);
        let init = self.parse_expression();
        let init = self.convert_self_to_this(init);
        self.expect(&Token::Semicolon);

        Statement::VariableDecl {
            name,
            var_type,
            mutable,
            init,
            source_location: self.loc(),
        }
    }

    fn parse_assert(&mut self) -> Statement {
        self.advance(); // consume Assert token (assert!)
        self.expect(&Token::LParen);
        let expr = self.parse_expression();
        let expr = self.convert_self_to_this(expr);
        // Skip optional error code: assert!(expr, error_code)
        if *self.peek() == Token::Comma {
            self.advance();
            let loc = self.loc();
            if !matches!(self.parse_expression(), Expression::BigIntLiteral { .. }) {
                self.errors.push(Diagnostic::error(MOVE_ASSERT_CODE, Some(loc)));
            }
        }
        self.expect(&Token::RParen);
        self.expect(&Token::Semicolon);

        Statement::ExpressionStatement {
            expression: Expression::CallExpr {
                callee: Box::new(Expression::Identifier {
                    name: "assert".to_string(),
                    source_location: None,
                }),
                args: vec![expr],
                asm_return_type: None,
            },
            source_location: self.loc(),
        }
    }

    fn parse_assert_eq(&mut self) -> Statement {
        self.advance(); // consume AssertEq token (assert_eq!)
        self.expect(&Token::LParen);
        let left = self.parse_expression();
        let left = self.convert_self_to_this(left);
        self.expect(&Token::Comma);
        let right = self.parse_expression();
        let right = self.convert_self_to_this(right);
        if *self.peek() == Token::Comma {
            self.advance();
            let loc = self.loc();
            self.errors.push(Diagnostic::error(MOVE_ASSERT_EQ_CODE, Some(loc)));
            self.parse_expression();
        }
        self.expect(&Token::RParen);
        self.expect(&Token::Semicolon);

        // assert_eq!(a, b) -> assert(a === b)
        Statement::ExpressionStatement {
            expression: Expression::CallExpr {
                callee: Box::new(Expression::Identifier {
                    name: "assert".to_string(),
                    source_location: None,
                }),
                args: vec![Expression::BinaryExpr {
                    operand_type: Default::default(),
                    op: BinaryOp::StrictEq,
                    left: Box::new(left),
                    right: Box::new(right),
                    source_location: None,
                }],
                asm_return_type: None,
            },
            source_location: self.loc(),
        }
    }

    fn parse_if(&mut self) -> Statement {
        // F-337: located at the `if` token (an `else if` never passes
        // through parse_statement).
        let loc = self.loc();
        self.advance(); // consume 'if'

        // Move uses `if (cond) { ... }` or `if cond { ... }`
        let has_parens = *self.peek() == Token::LParen;
        if has_parens {
            self.advance();
        }
        let condition = self.parse_expression();
        let condition = self.convert_self_to_this(condition);
        if has_parens {
            self.expect(&Token::RParen);
        }

        let then_branch = self.parse_block_converting_self();

        let else_branch = if *self.peek() == Token::Else {
            self.advance();
            if *self.peek() == Token::If {
                // F-213: the nested `if` is a statement of the else branch (+1).
                self.nested(Some(Vec::new()), |p| Some(vec![p.parse_if()]))
            } else {
                Some(self.parse_block_converting_self())
            }
        } else {
            None
        };

        Statement::IfStatement {
            condition,
            then_branch,
            else_branch,
            source_location: loc,
        }
    }

    fn parse_block_converting_self(&mut self) -> Vec<Statement> {
        self.parse_block()
    }

    /// Parse `while` loop as a for loop (for compatibility with Rúnar AST which only has ForStatement).
    fn parse_while_as_for(&mut self) -> Statement {
        self.advance(); // consume 'while'

        let has_parens = *self.peek() == Token::LParen;
        if has_parens {
            self.advance();
        }
        let condition = self.parse_expression();
        let condition = self.convert_self_to_this(condition);
        if has_parens {
            self.expect(&Token::RParen);
        }

        let body = self.parse_block_converting_self();

        // Represent while as: for (let _w = 0; condition; _w = 0)
        Statement::ForStatement {
            init: Box::new(Statement::VariableDecl {
                name: MOVE_WHILE_STUB_ITER.to_string(),
                var_type: None,
                mutable: true,
                init: Expression::BigIntLiteral { value: BigInt::from(0) },
                source_location: self.loc(),
            }),
            condition,
            update: Box::new(Statement::ExpressionStatement {
                expression: Expression::BigIntLiteral { value: BigInt::from(0) },
                source_location: self.loc(),
            }),
            body,
            source_location: self.loc(),
        }
    }

    /// N-026: `loop { ... }` has no bound the unrolled loop model can
    /// represent. It is lowered exactly as the reference tier lowers it -- a
    /// `for` whose condition is the literal `true` -- so the validator refuses
    /// it with the reference's sentence ("For loop condition must compare the
    /// loop variable '_l' ...") instead of the parser dying on the `loop`
    /// keyword.
    fn parse_loop_as_for(&mut self) -> Statement {
        self.advance(); // consume 'loop'
        let body = self.parse_block_converting_self();
        Statement::ForStatement {
            init: Box::new(Statement::VariableDecl {
                name: "_l".to_string(),
                var_type: None,
                mutable: true,
                init: Expression::BigIntLiteral { value: BigInt::from(0) },
                source_location: self.loc(),
            }),
            condition: Expression::BoolLiteral { value: true },
            update: Box::new(Statement::ExpressionStatement {
                expression: Expression::BigIntLiteral { value: BigInt::from(0) },
                source_location: self.loc(),
            }),
            body,
            source_location: self.loc(),
        }
    }

    fn parse_return(&mut self) -> Statement {
        self.advance(); // consume 'return'
        if *self.peek() == Token::Semicolon {
            self.advance();
            return Statement::ReturnStatement {
                value: None,
                source_location: self.loc(),
            };
        }
        let value = self.parse_expression();
        let value = self.convert_self_to_this(value);
        self.expect(&Token::Semicolon);
        Statement::ReturnStatement {
            value: Some(value),
            source_location: self.loc(),
        }
    }

    // -----------------------------------------------------------------------
    // Expressions (precedence climbing)
    // -----------------------------------------------------------------------

    fn parse_expression(&mut self) -> Expression {
        self.nested(zero(), |p| p.parse_ternary())
    }

    fn parse_ternary(&mut self) -> Expression {
        let cond = self.parse_or();
        if *self.peek() == Token::Question {
            // F-0717: Move has no `?:`.
            self.errors.push(Diagnostic::error("Unexpected token '?'", Some(self.loc())));
            self.advance();
            // F-213: the arms recurse into the ternary parser directly (+1 each).
            let cons = self.nested(zero(), |p| p.parse_ternary());
            self.expect(&Token::Colon);
            let alt = self.nested(zero(), |p| p.parse_ternary());
            Expression::TernaryExpr {
                condition: Box::new(cond),
                consequent: Box::new(cons),
                alternate: Box::new(alt),
            }
        } else {
            cond
        }
    }

    fn parse_or(&mut self) -> Expression {
        let start = self.loc();
        let mut left = self.parse_and();
        let mut dt = DepthTracker::new();
        while *self.peek() == Token::Or {
            self.advance();
            let right = self.parse_and();
            if !self.grow(&mut dt, &left, &[&right]) { break; }
            left = Expression::BinaryExpr {
                operand_type: Default::default(),
                op: BinaryOp::Or,
                left: Box::new(left),
                right: Box::new(right),
                source_location: Some(start.clone()),
            };
        }
        left
    }

    fn parse_and(&mut self) -> Expression {
        let start = self.loc();
        let mut left = self.parse_bit_or();
        let mut dt = DepthTracker::new();
        while *self.peek() == Token::And {
            self.advance();
            let right = self.parse_bit_or();
            if !self.grow(&mut dt, &left, &[&right]) { break; }
            left = Expression::BinaryExpr {
                operand_type: Default::default(),
                op: BinaryOp::And,
                left: Box::new(left),
                right: Box::new(right),
                source_location: Some(start.clone()),
            };
        }
        left
    }

    fn parse_bit_or(&mut self) -> Expression {
        let start = self.loc();
        let mut left = self.parse_bit_xor();
        let mut dt = DepthTracker::new();
        while *self.peek() == Token::Pipe {
            self.advance();
            let right = self.parse_bit_xor();
            if !self.grow(&mut dt, &left, &[&right]) { break; }
            left = Expression::BinaryExpr {
                operand_type: Default::default(),
                op: BinaryOp::BitOr,
                left: Box::new(left),
                right: Box::new(right),
                source_location: Some(start.clone()),
            };
        }
        left
    }

    fn parse_bit_xor(&mut self) -> Expression {
        let start = self.loc();
        let mut left = self.parse_bit_and();
        let mut dt = DepthTracker::new();
        while *self.peek() == Token::Caret {
            self.advance();
            let right = self.parse_bit_and();
            if !self.grow(&mut dt, &left, &[&right]) { break; }
            left = Expression::BinaryExpr {
                operand_type: Default::default(),
                op: BinaryOp::BitXor,
                left: Box::new(left),
                right: Box::new(right),
                source_location: Some(start.clone()),
            };
        }
        left
    }

    fn parse_bit_and(&mut self) -> Expression {
        let start = self.loc();
        let mut left = self.parse_equality();
        let mut dt = DepthTracker::new();
        while *self.peek() == Token::Amp {
            self.advance();
            let right = self.parse_equality();
            if !self.grow(&mut dt, &left, &[&right]) { break; }
            left = Expression::BinaryExpr {
                operand_type: Default::default(),
                op: BinaryOp::BitAnd,
                left: Box::new(left),
                right: Box::new(right),
                source_location: Some(start.clone()),
            };
        }
        left
    }

    fn parse_equality(&mut self) -> Expression {
        let start = self.loc();
        let mut left = self.parse_comparison();
        let mut dt = DepthTracker::new();
        loop {
            match self.peek() {
                Token::EqEq => {
                    self.advance();
                    let right = self.parse_comparison();
                    if !self.grow(&mut dt, &left, &[&right]) { break; }
                    // == maps to ===
                    left = Expression::BinaryExpr {
                        operand_type: Default::default(),
                        op: BinaryOp::StrictEq,
                        left: Box::new(left),
                        right: Box::new(right),
                        source_location: Some(start.clone()),
                    };
                }
                Token::NotEq => {
                    self.advance();
                    let right = self.parse_comparison();
                    if !self.grow(&mut dt, &left, &[&right]) { break; }
                    // != maps to !==
                    left = Expression::BinaryExpr {
                        operand_type: Default::default(),
                        op: BinaryOp::StrictNe,
                        left: Box::new(left),
                        right: Box::new(right),
                        source_location: Some(start.clone()),
                    };
                }
                _ => break,
            }
        }
        left
    }

    fn parse_comparison(&mut self) -> Expression {
        let start = self.loc();
        let mut left = self.parse_shift();
        let mut dt = DepthTracker::new();
        loop {
            match self.peek() {
                Token::Lt => {
                    self.advance();
                    let right = self.parse_shift();
                    if !self.grow(&mut dt, &left, &[&right]) { break; }
                    left = Expression::BinaryExpr {
                        operand_type: Default::default(),
                        op: BinaryOp::Lt,
                        left: Box::new(left),
                        right: Box::new(right),
                        source_location: Some(start.clone()),
                    };
                }
                Token::Le => {
                    self.advance();
                    let right = self.parse_shift();
                    if !self.grow(&mut dt, &left, &[&right]) { break; }
                    left = Expression::BinaryExpr {
                        operand_type: Default::default(),
                        op: BinaryOp::Le,
                        left: Box::new(left),
                        right: Box::new(right),
                        source_location: Some(start.clone()),
                    };
                }
                Token::Gt => {
                    self.advance();
                    let right = self.parse_shift();
                    if !self.grow(&mut dt, &left, &[&right]) { break; }
                    left = Expression::BinaryExpr {
                        operand_type: Default::default(),
                        op: BinaryOp::Gt,
                        left: Box::new(left),
                        right: Box::new(right),
                        source_location: Some(start.clone()),
                    };
                }
                Token::Ge => {
                    self.advance();
                    let right = self.parse_shift();
                    if !self.grow(&mut dt, &left, &[&right]) { break; }
                    left = Expression::BinaryExpr {
                        operand_type: Default::default(),
                        op: BinaryOp::Ge,
                        left: Box::new(left),
                        right: Box::new(right),
                        source_location: Some(start.clone()),
                    };
                }
                _ => break,
            }
        }
        left
    }

    fn parse_shift(&mut self) -> Expression {
        let start = self.loc();
        let mut left = self.parse_additive();
        let mut dt = DepthTracker::new();
        loop {
            match self.peek() {
                Token::Shl => {
                    self.advance();
                    let right = self.parse_additive();
                    if !self.grow(&mut dt, &left, &[&right]) { break; }
                    left = Expression::BinaryExpr {
                        operand_type: Default::default(),
                        op: BinaryOp::Shl,
                        left: Box::new(left),
                        right: Box::new(right),
                        source_location: Some(start.clone()),
                    };
                }
                Token::Shr => {
                    self.advance();
                    let right = self.parse_additive();
                    if !self.grow(&mut dt, &left, &[&right]) { break; }
                    left = Expression::BinaryExpr {
                        operand_type: Default::default(),
                        op: BinaryOp::Shr,
                        left: Box::new(left),
                        right: Box::new(right),
                        source_location: Some(start.clone()),
                    };
                }
                _ => break,
            }
        }
        left
    }

    fn parse_additive(&mut self) -> Expression {
        let start = self.loc();
        let mut left = self.parse_multiplicative();
        let mut dt = DepthTracker::new();
        loop {
            match self.peek() {
                Token::Plus => {
                    self.advance();
                    let right = self.parse_multiplicative();
                    if !self.grow(&mut dt, &left, &[&right]) { break; }
                    left = Expression::BinaryExpr {
                        operand_type: Default::default(),
                        op: BinaryOp::Add,
                        left: Box::new(left),
                        right: Box::new(right),
                        source_location: Some(start.clone()),
                    };
                }
                Token::Minus => {
                    self.advance();
                    let right = self.parse_multiplicative();
                    if !self.grow(&mut dt, &left, &[&right]) { break; }
                    left = Expression::BinaryExpr {
                        operand_type: Default::default(),
                        op: BinaryOp::Sub,
                        left: Box::new(left),
                        right: Box::new(right),
                        source_location: Some(start.clone()),
                    };
                }
                _ => break,
            }
        }
        left
    }

    fn parse_multiplicative(&mut self) -> Expression {
        let start = self.loc();
        let mut left = self.parse_unary();
        let mut dt = DepthTracker::new();
        loop {
            match self.peek() {
                Token::Star => {
                    self.advance();
                    let right = self.parse_unary();
                    if !self.grow(&mut dt, &left, &[&right]) { break; }
                    left = Expression::BinaryExpr {
                        operand_type: Default::default(),
                        op: BinaryOp::Mul,
                        left: Box::new(left),
                        right: Box::new(right),
                        source_location: Some(start.clone()),
                    };
                }
                Token::Slash => {
                    self.advance();
                    let right = self.parse_unary();
                    if !self.grow(&mut dt, &left, &[&right]) { break; }
                    left = Expression::BinaryExpr {
                        operand_type: Default::default(),
                        op: BinaryOp::Div,
                        left: Box::new(left),
                        right: Box::new(right),
                        source_location: Some(start.clone()),
                    };
                }
                Token::Percent => {
                    self.advance();
                    let right = self.parse_unary();
                    if !self.grow(&mut dt, &left, &[&right]) { break; }
                    left = Expression::BinaryExpr {
                        operand_type: Default::default(),
                        op: BinaryOp::Mod,
                        left: Box::new(left),
                        right: Box::new(right),
                        source_location: Some(start.clone()),
                    };
                }
                _ => break,
            }
        }
        left
    }

    fn parse_unary(&mut self) -> Expression {
        let op_loc = self.loc();
        match self.peek() {
            Token::Bang => {
                self.advance();
                let operand = self.nested(zero(), |p| p.parse_unary());
                Expression::UnaryExpr {
                    operand_type: Default::default(),
                    op: UnaryOp::Not,
                    operand: Box::new(operand),
                    source_location: Some(op_loc.clone()),
                }
            }
            Token::Minus => {
                self.advance();
                let operand = self.nested(zero(), |p| p.parse_unary());
                Expression::UnaryExpr {
                    operand_type: Default::default(),
                    op: UnaryOp::Neg,
                    operand: Box::new(operand),
                    source_location: Some(op_loc.clone()),
                }
            }
            Token::Tilde => {
                self.advance();
                let operand = self.nested(zero(), |p| p.parse_unary());
                Expression::UnaryExpr {
                    operand_type: Default::default(),
                    op: UnaryOp::BitNot,
                    operand: Box::new(operand),
                    source_location: Some(op_loc.clone()),
                }
            }
            Token::PlusPlus => {
                self.advance();
                let operand = self.parse_postfix();
                Expression::IncrementExpr {
                    operand: Box::new(operand),
                    prefix: true,
                }
            }
            Token::MinusMinus => {
                self.advance();
                let operand = self.parse_postfix();
                Expression::DecrementExpr {
                    operand: Box::new(operand),
                    prefix: true,
                }
            }
            _ => self.parse_postfix(),
        }
    }

    fn parse_postfix(&mut self) -> Expression {
        let mut expr = self.parse_primary();
        let mut dt = DepthTracker::new();

        loop {
            match self.peek().clone() {
                Token::Dot => {
                    self.advance();
                    let raw_prop = self.expect_ident();
                    let prop = map_builtin_name(&raw_prop);
                    // Note: self.x conversion happens in convert_self_to_this
                    if !self.grow(&mut dt, &expr, &[]) { break; }
                    expr = Expression::MemberExpr {
                        object: Box::new(expr),
                        property: prop,
                    };
                }
                Token::ColonColon => {
                    // Module::function -- treat as just the function name
                    self.advance();
                    let raw_name = self.expect_ident();
                    let name = map_builtin_name(&raw_name);
                    expr = Expression::Identifier { name, source_location: None };
                    dt = DepthTracker::new();
                }
                Token::LParen => {
                    self.advance();
                    let mut args = Vec::new();
                    if *self.peek() != Token::RParen {
                        args.push(self.parse_expression());
                        while *self.peek() == Token::Comma {
                            self.advance();
                            args.push(self.parse_expression());
                        }
                    }
                    self.expect(&Token::RParen);

                    // Free helper functions in Move take `contract: &Self` as
                    // the first argument. The parser drops `contract` from
                    // parameter lists on the definition side, so strip a
                    // matching `contract`/`self` identifier as the first
                    // argument at call sites too.
                    if let Expression::Identifier { .. } = &expr {
                        if let Some(Expression::Identifier { name, .. }) = args.first() {
                            if name == "contract" || name == "self" {
                                args.remove(0);
                            }
                        }
                    }

                    let arg_refs: Vec<&Expression> = args.iter().collect();
                    if !self.grow(&mut dt, &expr, &arg_refs) { break; }
                    expr = Expression::CallExpr {
                        callee: Box::new(expr),
                        args,
                        asm_return_type: None,
                    };
                }
                Token::LBracket => {
                    self.advance();
                    let index = self.parse_expression();
                    self.expect(&Token::RBracket);
                    if !self.grow(&mut dt, &expr, &[&index]) { break; }
                    expr = Expression::IndexAccess {
                        object: Box::new(expr),
                        index: Box::new(index),
                    };
                }
                Token::PlusPlus => {
                    self.advance();
                    if !self.grow(&mut dt, &expr, &[]) { break; }
                    expr = Expression::IncrementExpr {
                        operand: Box::new(expr),
                        prefix: false,
                    };
                }
                Token::MinusMinus => {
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

        expr
    }

    fn parse_primary(&mut self) -> Expression {
        let lit_loc = self.loc(); // N-449: the literal's position, before it is consumed
        match self.advance() {
            Token::NumberLit(v) => Expression::BigIntLiteral { value: v },
            Token::True => Expression::BoolLiteral { value: true },
            Token::False => Expression::BoolLiteral { value: false },
            Token::StringLit(v) => Expression::ByteStringLiteral { value: v, source_location: Some(lit_loc) },
            Token::Ident(name) => Expression::Identifier { name: map_builtin_name(&name), source_location: Some(lit_loc) },
            Token::LParen => {
                let expr = self.parse_expression();
                self.expect(&Token::RParen);
                expr
            }
            Token::LBracket => {
                // Array literal: [a, b, c]
                let mut elements: Vec<Expression> = Vec::new();
                while !matches!(self.peek(), Token::RBracket | Token::Eof) {
                    elements.push(self.parse_expression());
                    if !matches!(self.peek(), Token::Comma) {
                        break;
                    }
                    self.advance();
                }
                self.expect(&Token::RBracket);
                Expression::ArrayLiteral { elements }
            }
            other => {
                self.errors
                    .push(Diagnostic::error(format!("Unexpected token in expression: {:?}", other), None));
                Expression::BigIntLiteral { value: BigInt::from(0) }
            }
        }
    }
}

/// Placeholder expression returned by a parse cut short by the F-213 limit.
fn zero() -> Expression {
    Expression::BigIntLiteral { value: BigInt::from(0) }
}

// ---------------------------------------------------------------------------
// Constructor builder
// ---------------------------------------------------------------------------

fn build_constructor(properties: &[PropertyNode], loc: SourceLocation) -> MethodNode {
    // Only include properties without initializers as constructor params
    let uninit_props: Vec<&PropertyNode> = properties
        .iter()
        .filter(|p| p.initializer.is_none())
        .collect();

    let params: Vec<ParamNode> = uninit_props
        .iter()
        .map(|p| ParamNode {
            name: p.name.clone(),
            param_type: p.prop_type.clone(),
        })
        .collect();

    let mut body: Vec<Statement> = Vec::new();

    // super(...) call — only non-initialized property names as args
    let super_args: Vec<Expression> = uninit_props
        .iter()
        .map(|p| Expression::Identifier {
            name: p.name.clone(),
            source_location: None,
        })
        .collect();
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

    // this.x = x for each non-initialized property
    for p in &uninit_props {
        body.push(Statement::Assignment {
            target: Expression::PropertyAccess {
                property: p.name.clone(),
                source_location: None,
            },
            value: Expression::Identifier {
                name: p.name.clone(),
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
// Pattern folding: `let i = K; while (i < N) { ...; i = i + S; }` → ForStatement
// ---------------------------------------------------------------------------

/// Iterator name of the synthetic `ForStatement` `parse_while_as_for` emits
/// for a `while` that has not yet been folded into a counting loop. It is a
/// placeholder, never a real induction variable — `report_unfolded_move_whiles`
/// refuses any that survives the fold.
const MOVE_WHILE_STUB_ITER: &str = "_w";

/// Emitted for a `while` that is not a representable bounded counting loop.
const MOVE_WHILE_SHAPE_DIAGNOSTIC: &str = concat!(
    "Move `while` must be a bounded counting loop: ",
    "`let i = K; while (i < N) { ...; i = i + 1; }`, or the counting-down form ",
    "`let i = K; while (i > N) { ...; i = i - 1; }`. The iterator declaration, ",
    "the comparison direction and a unit step must all agree."
);

/// Fold the canonical Move bounded-loop patterns
/// ```ignore
/// let i: Int = K;          let i: Int = K;
/// while (i < N) {          while (i > N) {
///   ...                      ...
///   i = i + 1;               i = i - 1;
/// }                        }
/// ```
/// into a single ForStatement whose init/condition/update match TypeScript's
/// native `for (let i = 0n; i < N; i++)`, so downstream ANF lowering produces
/// identical bounded-loop IR across all formats.
///
/// The COUNTING-DOWN column used to be missing: the fold matched
/// `BinaryOp::Add` only, so `i = i - 1` fell through to the unfolded stub — a
/// ForStatement over the dummy iterator `_w = 0` — and ANF lowering read start
/// 0 off the dummy, inferred step -1 from the `>`, and computed a trip count of
/// 0. The loop body, and every assertion in it, was dropped with no diagnostic.
///
/// The step must be a literal 1 whose SIGN agrees with the comparison
/// direction. `i = i + 2` used to fold to `i++` and silently run the wrong
/// iterator values; `i = i - 1` under `i < N` never terminates.
fn fold_move_while_as_for(stmts: Vec<Statement>) -> Vec<Statement> {
    let mut out: Vec<Statement> = Vec::with_capacity(stmts.len());
    let mut i = 0;
    while i < stmts.len() {
        if i + 1 < stmts.len() && is_move_while_stub(&stmts[i + 1]) {
            if let Some(folded) = fold_move_counting_while(&stmts[i], &stmts[i + 1]) {
                out.push(folded);
                i += 2;
                continue;
            }
        }
        out.push(stmts[i].clone());
        i += 1;
    }
    out
}

/// Whether `stmt` is the synthetic shape `parse_while_as_for` emits for an
/// unfolded `while`.
fn is_move_while_stub(stmt: &Statement) -> bool {
    match stmt {
        Statement::ForStatement { init, .. } => matches!(
            init.as_ref(),
            Statement::VariableDecl { name, .. } if name == MOVE_WHILE_STUB_ITER
        ),
        _ => false,
    }
}

/// Fold `decl` + a `while` stub into a real counting ForStatement, or return
/// `None` when the pair is not a representable counting loop.
fn fold_move_counting_while(decl: &Statement, stub: &Statement) -> Option<Statement> {
    let (iter_name, var_type, decl_init, decl_loc) = match decl {
        Statement::VariableDecl { name, var_type, init, source_location, .. } => {
            (name, var_type, init, source_location)
        }
        _ => return None,
    };
    let (condition, body, for_loc) = match stub {
        Statement::ForStatement { condition, body, source_location, .. } => {
            (condition, body, source_location)
        }
        _ => return None,
    };

    // N-115: `while (5 > i)` folds exactly like `while (i < 5)`.
    let condition = &super::loop_condition::normalize_loop_condition(condition, iter_name);
    let (cond_left, cond_op) = match condition {
        Expression::BinaryExpr { left, op, .. } => (left.as_ref(), op),
        _ => return None,
    };
    match cond_left {
        Expression::Identifier { name, .. } if name == iter_name => {}
        _ => return None,
    }

    // `<`/`<=` counts up, `>`/`>=` counts down. Any other comparison is not a
    // loop bound the unrolled model can represent.
    let ascending = match cond_op {
        BinaryOp::Lt | BinaryOp::Le => true,
        BinaryOp::Gt | BinaryOp::Ge => false,
        _ => return None,
    };

    // The step is the last statement of the while body.
    let last = body.last()?;
    let (target, value) = match last {
        Statement::Assignment { target, value, .. } => (target, value),
        _ => return None,
    };
    match target {
        Expression::Identifier { name, .. } if name == iter_name => {}
        _ => return None,
    }
    let (step_op, step_left, step_right) = match value {
        Expression::BinaryExpr { op, left, right, .. } => (op, left.as_ref(), right.as_ref()),
        _ => return None,
    };
    let step_is_add = match step_op {
        BinaryOp::Add => true,
        BinaryOp::Sub => false,
        _ => return None,
    };

    let is_iter = |e: &Expression| matches!(e, Expression::Identifier { name, .. } if name == iter_name);
    let is_one = |e: &Expression| matches!(e, Expression::BigIntLiteral { value } if *value == BigInt::from(1));
    // Accept `i + 1`, `1 + i` (addition only) and `i - 1`.
    let unit_step = if step_is_add {
        (is_iter(step_left) && is_one(step_right)) || (is_one(step_left) && is_iter(step_right))
    } else {
        is_iter(step_left) && is_one(step_right)
    };
    if !unit_step {
        return None;
    }
    // The step's sign must agree with the comparison direction.
    if ascending != step_is_add {
        return None;
    }

    let operand = Box::new(Expression::Identifier { name: iter_name.clone(), source_location: None });
    let update_expr = if ascending {
        Expression::IncrementExpr { operand, prefix: false }
    } else {
        Expression::DecrementExpr { operand, prefix: false }
    };

    Some(Statement::ForStatement {
        init: Box::new(Statement::VariableDecl {
            name: iter_name.clone(),
            var_type: var_type.clone(),
            mutable: true,
            init: decl_init.clone(),
            source_location: decl_loc.clone(),
        }),
        condition: condition.clone(),
        update: Box::new(Statement::ExpressionStatement {
            expression: update_expr,
            source_location: for_loc.clone(),
        }),
        body: body[..body.len() - 1].to_vec(),
        source_location: for_loc.clone(),
    })
}

/// Collect every `while` stub that survived the fold, at any nesting depth.
///
/// A surviving stub is not a loop — it is a ForStatement over a dummy
/// iterator, and every downstream pass reads a trip count off it as if it were
/// real. Refusing is the only honest outcome.
fn collect_unfolded_move_whiles(stmts: &[Statement], out: &mut Vec<SourceLocation>) {
    for stmt in stmts {
        match stmt {
            Statement::ForStatement { body, source_location, .. } => {
                if is_move_while_stub(stmt) {
                    out.push(source_location.clone());
                }
                collect_unfolded_move_whiles(body, out);
            }
            Statement::IfStatement { then_branch, else_branch, .. } => {
                collect_unfolded_move_whiles(then_branch, out);
                if let Some(eb) = else_branch {
                    collect_unfolded_move_whiles(eb, out);
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_snake_to_camel() {
        assert_eq!(snake_to_camel("hello_world"), "helloWorld");
        assert_eq!(snake_to_camel("check_sig"), "checkSig");
        assert_eq!(snake_to_camel("already"), "already");
        assert_eq!(snake_to_camel("a_b_c"), "aBC");
    }

    #[test]
    fn test_parse_simple_move_contract() {
        let source = r#"
module p2pkh {
    struct P2PKH has SmartContract {
        pub_key_hash: Addr,
    }

    public fun unlock(self: &P2PKH, sig: Sig, pub_key: PubKey) {
        assert!(hash160(pub_key) == self.pub_key_hash);
        assert!(check_sig(sig, pub_key));
    }
}
"#;

        let result = parse_move(source, Some("P2PKH.runar.move"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        assert_eq!(contract.name, "P2PKH");
        assert_eq!(contract.parent_class, "SmartContract");
        assert_eq!(contract.properties.len(), 1);
        assert_eq!(contract.properties[0].name, "pubKeyHash"); // snake_case -> camelCase
        assert!(contract.properties[0].readonly); // SmartContract -> all readonly
        assert_eq!(contract.methods.len(), 1);
        assert_eq!(contract.methods[0].name, "unlock");
        assert_eq!(contract.methods[0].visibility, Visibility::Public);
        // self param should be excluded
        assert_eq!(contract.methods[0].params.len(), 2);
        assert_eq!(contract.methods[0].params[0].name, "sig");
        assert_eq!(contract.methods[0].params[1].name, "pubKey"); // snake_case -> camelCase
    }

    #[test]
    fn test_parse_stateful_move_contract() {
        let source = r#"
module counter {
    struct Counter has StatefulSmartContract {
        count: &mut bigint,
    }

    public fun increment(self: &Counter) {
        self.count++;
    }

    public fun decrement(self: &Counter) {
        assert!(self.count > 0);
        self.count--;
    }
}
"#;

        let result = parse_move(source, Some("Counter.runar.move"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        assert_eq!(contract.name, "Counter");
        assert_eq!(contract.parent_class, "StatefulSmartContract");
        assert!(!contract.properties[0].readonly); // &mut marks property as mutable
        assert_eq!(contract.methods.len(), 2);
    }

    #[test]
    fn test_assert_eq_mapping() {
        let source = r#"
module test {
    struct Test has SmartContract {
        x: bigint,
    }

    public fun check(self: &Test, y: bigint) {
        assert_eq!(self.x, y);
    }
}
"#;

        let result = parse_move(source, Some("Test.runar.move"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        let body = &contract.methods[0].body;
        assert_eq!(body.len(), 1);

        // Should be assert(self.x === y)
        if let Statement::ExpressionStatement { expression, .. } = &body[0] {
            if let Expression::CallExpr { callee, args, .. } = expression {
                if let Expression::Identifier { name, .. } = callee.as_ref() {
                    assert_eq!(name, "assert");
                } else {
                    panic!("unexpected node: {:?}", callee.as_ref());
                }
                if let Expression::BinaryExpr { op, .. } = &args[0] {
                    assert_eq!(*op, BinaryOp::StrictEq);
                } else {
                    panic!("Expected BinaryExpr, got {:?}", args[0]);
                }
            } else {
                panic!("unexpected node: {:?}", expression);
            }
        } else {
            panic!("unexpected node: {:?}", &body[0]);
        }
    }

    /// F-0466: a bare `self` is not a value. This tier renamed it to `this`,
    /// so `let y = self;` type-checked; the other tiers refuse it.
    #[test]
    fn f0466_bare_self_is_not_the_contract() {
        let source = r#"
module P {
    use runar::types::{Int};
    resource struct P { count: &mut bigint, }
    public fun go(contract: &mut P, x: bigint) { let y = self; contract.count = x; }
}
"#;
        let result = parse_move(source, Some("P.runar.move"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let checked = crate::frontend::typecheck::typecheck(&result.contract.unwrap());
        assert!(
            checked.errors.iter().any(|e| e.message.contains("'self'")),
            "errors: {:?}",
            checked.errors
        );
    }

    #[test]
    fn test_self_to_this_conversion() {
        let source = r#"
module example {
    struct Example has StatefulSmartContract {
        value: bigint,
    }

    public fun set_value(self: &Example, new_value: bigint) {
        self.value = new_value;
    }
}
"#;

        let result = parse_move(source, Some("Example.runar.move"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        let body = &contract.methods[0].body;
        assert_eq!(body.len(), 1);

        // Should be this.value = newValue (with PropertyAccess)
        if let Statement::Assignment { target, .. } = &body[0] {
            match target {
                Expression::PropertyAccess { property, .. } => {
                    assert_eq!(property, "value");
                }
                _ => panic!("Expected PropertyAccess, got {:?}", target),
            }
        } else {
            panic!("unexpected node: {:?}", &body[0]);
        }
        // Param name should be camelCase
        assert_eq!(contract.methods[0].params[0].name, "newValue");
    }

    #[test]
    fn test_constructor_auto_generated() {
        let source = r#"
module test {
    struct Test has SmartContract {
        a: bigint,
        b: PubKey,
    }

    public fun check(self: &Test) {
        assert!(self.a > 0);
    }
}
"#;

        let result = parse_move(source, None);
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        assert_eq!(contract.constructor.params.len(), 2);
        // Constructor body: super(a, b) + this.a = a + this.b = b
        assert_eq!(contract.constructor.body.len(), 3);
    }

    // -----------------------------------------------------------------------
    // Test: malformed Move produces an error
    // -----------------------------------------------------------------------

    #[test]
    fn test_invalid_syntax_error() {
        // Missing module name
        let source = r#"
module {
    // missing name
}
"#;

        let result = parse_move(source, Some("bad.runar.move"));
        // Should either produce errors or fail to produce a valid contract
        let is_bad = !result.errors.is_empty() || result.contract.is_none();
        assert!(
            is_bad,
            "expected errors or no contract for invalid Move syntax"
        );
    }

    // -----------------------------------------------------------------------
    // Test: contract with multiple public functions all parsed
    // -----------------------------------------------------------------------

    #[test]
    fn test_multiple_methods() {
        let source = r#"
module multi {
    struct Multi has SmartContract {
        x: bigint,
    }

    public fun method1(self: &Multi, a: bigint) {
        assert!(a == self.x);
    }

    public fun method2(self: &Multi, b: bigint) {
        assert!(b == self.x);
    }
}
"#;

        let result = parse_move(source, Some("Multi.runar.move"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        assert_eq!(
            contract.methods.len(),
            2,
            "expected 2 methods, got {}",
            contract.methods.len()
        );
    }

    // -----------------------------------------------------------------------
    // Test: property types and method visibility are parsed correctly
    // -----------------------------------------------------------------------

    #[test]
    fn test_properties_and_methods() {
        let source = r#"
module adder {
    struct Adder has SmartContract {
        target: bigint,
    }

    public fun verify(self: &Adder, a: bigint, b: bigint) {
        assert!(a + b == self.target);
    }
}
"#;

        let result = parse_move(source, Some("Adder.runar.move"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let contract = result.contract.unwrap();

        assert!(contract.properties.len() >= 1, "expected at least 1 property");
        assert_eq!(contract.properties[0].name, "target");

        assert_eq!(contract.methods.len(), 1, "expected 1 method");
        assert_eq!(contract.methods[0].name, "verify");
        assert_eq!(
            contract.methods[0].visibility,
            Visibility::Public,
            "expected method to be public"
        );
    }
}
