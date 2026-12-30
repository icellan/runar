//! Ruby parser for Rúnar contracts (.runar.rb).
//!
//! Parses Ruby-style contract definitions using a hand-written tokenizer
//! and recursive descent parser. Produces the same AST as the TypeScript
//! and Python parsers.
//!
//! ## Expected format
//!
//! ```ruby
//! require 'runar'
//!
//! class P2PKH < Runar::SmartContract
//!   prop :pub_key_hash, Addr
//!
//!   def initialize(pub_key_hash)
//!     super(pub_key_hash)
//!     @pub_key_hash = pub_key_hash
//!   end
//!
//!   runar_public sig: Sig, pub_key: PubKey
//!   def unlock(sig, pub_key)
//!     assert hash160(pub_key) == @pub_key_hash
//!     assert check_sig(sig, pub_key)
//!   end
//! end
//! ```
//!
//! Key mappings:
//! - `class Foo < Runar::SmartContract` -> contract
//! - `runar_public` -> Visibility::Public for the next method
//! - `params` -> pending param types for a private method
//! - `prop :name, Type` -> PropertyNode
//! - `@ivar` -> PropertyAccess (like `this.prop`)
//! - `assert expr` -> assert(expr)
//! - `**` -> pow() call
//! - `and`/`or`/`not` -> And/Or/Not operators
//! - `==`/`!=` -> StrictEq/StrictNe
//! - `for i in start...end` -> ForStatement (exclusive)
//! - `for i in start..end` -> ForStatement (inclusive)
//! - `unless` -> if with negated condition
//! - snake_case identifiers -> camelCase in AST

use num_bigint::BigInt;
use num_traits::ToPrimitive;
use super::ast::{
    BinaryOp, ContractNode, Expression, MethodNode, ParamNode, PrimitiveTypeName, PropertyNode,
    SourceLocation, Statement, TypeNode, UnaryOp, Visibility,
};
use super::diagnostic::{
    dangling_ruby_method_directive_message, lex_error, loop_variable_rebind_message, parameter_rebind_in_block_message, static_method_message, unexpected_class_body_token_message,
    host_precedence_message, unexpected_token_after_class_message, unsupported_statement_message,
    METHOD_NAMED_CONSTRUCTOR, UNTERMINATED_STRING_LITERAL,
};
use super::int_literal::{invalid_integer_literal, parse_int_literal, scan_number_end};
use super::input_limits::{enforce_ast_nesting, nesting_refusal, DepthTracker, NestingCounter};
use super::parser::ParseResult;
use super::sighash_directive::{lost_directive_message, resolve_native_sighash};
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Parse a Ruby-format Rúnar contract source.
pub fn parse_ruby(source: &str, file_name: Option<&str>) -> ParseResult {
    use super::diagnostic::Diagnostic;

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
    super::input_limits::run_on_parse_stack(|| parse_ruby_on_parse_stack(source, file_name))
}

/// The body of [`parse_ruby`], on the parse stack segment.
fn parse_ruby_on_parse_stack(source: &str, file_name: Option<&str>) -> ParseResult {
    use super::diagnostic::Diagnostic;
    let file = file_name.unwrap_or("contract.runar.rb");
    let mut str_errors: Vec<String> = Vec::new();

    let mut lex_errors: Vec<Diagnostic> = Vec::new();
    let (tokens, positions) = tokenize(source, file, &mut lex_errors);
    let mut parser = RbParser::new(tokens, positions, file, &mut str_errors);

    let contract = parser.parse_contract();
    // F-213 measure (A), then measure (B) on the finished tree.
    if parser.nest.exceeded() {
        return nesting_refusal(None);
    }
    // N-004: nothing may follow the class's `end`.
    if contract.is_some() {
        parser.skip_newlines();
        if *parser.peek() != Token::Eof {
            let trailing = rb_token_text(parser.peek());
            parser.errors.push(unexpected_token_after_class_message(&trailing));
        }
    }
    let collision = parser.idents.collision_diagnostic();

    let mut errors: Vec<Diagnostic> = lex_errors;
    errors.extend(str_errors.into_iter().map(|msg| Diagnostic::error(msg, None)));
    if contract.is_some() {
        errors.extend(collision);
    }

    enforce_ast_nesting(ParseResult { contract, errors, source_size_err: None })
}

// ---------------------------------------------------------------------------
// Name conversion helpers
// ---------------------------------------------------------------------------

/// Convert snake_case to camelCase. Single words pass through unchanged.
/// Destructure `<receiver>.downto(<bound>)` — the Ruby countdown header.
///
/// Returns `None` for every other expression, including `downto` with the
/// wrong arity, so a malformed header falls through to the range-operator
/// branch and gets that branch's diagnostic rather than silently becoming a
/// loop.
fn match_downto_call(expr: &Expression) -> Option<(Expression, Expression)> {
    let Expression::CallExpr { callee, args, .. } = expr else { return None };
    if args.len() != 1 {
        return None;
    }
    let Expression::MemberExpr { object, property } = callee.as_ref() else { return None };
    if property != "downto" {
        return None;
    }
    Some((object.as_ref().clone(), args[0].clone()))
}

fn snake_to_camel(name: &str) -> String {
    // Strip leading underscores so `_require_owner` becomes `requireOwner` not `RequireOwner`.
    let stripped = name.trim_start_matches('_');
    if stripped.is_empty() {
        return name.to_string();
    }
    let mut result = String::new();
    let mut capitalize_next = false;

    for ch in stripped.chars() {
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

/// Map Ruby builtin function names to Rúnar AST callee names.
fn map_builtin_name(name: &str) -> String {
    // Exact-match special cases (names that don't follow simple snake_case -> camelCase)
    match name {
        "verify_wots" => return "verifyWOTS".to_string(),
        "verify_wots_plus" => return "verifyWOTSPlus".to_string(),
        "verify_slh_dsa_sha2_128s" => return "verifySLHDSA_SHA2_128s".to_string(),
        "verify_slh_dsa_sha2_128f" => return "verifySLHDSA_SHA2_128f".to_string(),
        "verify_slh_dsa_sha2_192s" => return "verifySLHDSA_SHA2_192s".to_string(),
        "verify_slh_dsa_sha2_192f" => return "verifySLHDSA_SHA2_192f".to_string(),
        "verify_slh_dsa_sha2_256s" => return "verifySLHDSA_SHA2_256s".to_string(),
        "verify_slh_dsa_sha2_256f" => return "verifySLHDSA_SHA2_256f".to_string(),
        "verify_rabin_sig" => return "verifyRabinSig".to_string(),
        "check_sig" => return "checkSig".to_string(),
        "check_multi_sig" => return "checkMultiSig".to_string(),
        "check_preimage" => return "checkPreimage".to_string(),
        "hash160" => return "hash160".to_string(),
        "hash256" => return "hash256".to_string(),
        "sha256" => return "sha256".to_string(),
        "ripemd160" => return "ripemd160".to_string(),
        "num2bin" => return "num2bin".to_string(),
        "reverse_bytes" => return "reverseBytes".to_string(),
        "extract_locktime" => return "extractLocktime".to_string(),
        "extract_output_hash" => return "extractOutputHash".to_string(),
        "extract_amount" => return "extractAmount".to_string(),
        "extract_version" => return "extractVersion".to_string(),
        "extract_sequence" => return "extractSequence".to_string(),
        "ec_add" => return "ecAdd".to_string(),
        "ec_mul" => return "ecMul".to_string(),
        "ec_mul_gen" => return "ecMulGen".to_string(),
        "ec_negate" => return "ecNegate".to_string(),
        "ec_on_curve" => return "ecOnCurve".to_string(),
        "ec_mod_reduce" => return "ecModReduce".to_string(),
        "ec_encode_compressed" => return "ecEncodeCompressed".to_string(),
        "ec_make_point" => return "ecMakePoint".to_string(),
        "ec_point_x" => return "ecPointX".to_string(),
        "ec_point_y" => return "ecPointY".to_string(),
        "mul_div" => return "mulDiv".to_string(),
        "percent_of" => return "percentOf".to_string(),
        "safe_div" => return "safediv".to_string(),
        "safe_mod" => return "safemod".to_string(),
        "div_mod" => return "divmod".to_string(),
        "bin2num" => return "bin2num".to_string(),
        "add_output" => return "addOutput".to_string(),
        "add_raw_output" => return "addRawOutput".to_string(),
        "add_data_output" => return "addDataOutput".to_string(),
        "get_state_script" => return "getStateScript".to_string(),
        // SHA-256 partial verification
        "sha256_compress" => return "sha256Compress".to_string(),
        "sha256_finalize" => return "sha256Finalize".to_string(),
        // Transaction intrinsics
        "extract_nsequence" => return "extractNSequence".to_string(),
        "extract_hash_prevouts" => return "extractHashPrevouts".to_string(),
        "extract_hash_sequence" => return "extractHashSequence".to_string(),
        "extract_outpoint" => return "extractOutpoint".to_string(),
        "extract_script_code" => return "extractScriptCode".to_string(),
        "extract_input_index" => return "extractInputIndex".to_string(),
        "extract_sig_hash_type" => return "extractSigHashType".to_string(),
        "extract_outputs" => return "extractOutputs".to_string(),
        // EC constants
        "EC_P" => return "EC_P".to_string(),
        "EC_N" => return "EC_N".to_string(),
        "EC_G" => return "EC_G".to_string(),
        "p256_add" => return "p256Add".to_string(),
        "p256_mul" => return "p256Mul".to_string(),
        "p256_mul_gen" => return "p256MulGen".to_string(),
        "p256_negate" => return "p256Negate".to_string(),
        "p256_on_curve" => return "p256OnCurve".to_string(),
        "p256_encode_compressed" => return "p256EncodeCompressed".to_string(),
        "verify_ecdsa_p256" => return "verifyECDSA_P256".to_string(),
        "p384_add" => return "p384Add".to_string(),
        "p384_mul" => return "p384Mul".to_string(),
        "p384_mul_gen" => return "p384MulGen".to_string(),
        "p384_negate" => return "p384Negate".to_string(),
        "p384_on_curve" => return "p384OnCurve".to_string(),
        "p384_encode_compressed" => return "p384EncodeCompressed".to_string(),
        "verify_ecdsa_p384" => return "verifyECDSA_P384".to_string(),
        _ => {}
    }

    // Names that pass through unchanged
    match name {
        "bool" | "abs" | "min" | "max" | "len" | "pow" | "cat" | "within" | "safediv"
        | "safemod" | "clamp" | "sign" | "sqrt" | "gcd" | "divmod" | "log2" | "substr" => {
            return name.to_string();
        }
        _ => {}
    }

    // Default: snake_case -> camelCase
    snake_to_camel(name)
}

/// Map Ruby type names to Rúnar AST types.
fn map_rb_type(name: &str) -> &str {
    match name {
        "Bigint" | "Integer" | "Int" => "bigint",
        "Boolean" | "Bool" => "boolean",
        "ByteString" => "ByteString",
        "PubKey" => "PubKey",
        "Sig" => "Sig",
        "Addr" => "Addr",
        "Sha256" => "Sha256",
        "Sha256Digest" => "Sha256",
        "Ripemd160" => "Ripemd160",
        "SigHashPreimage" => "SigHashPreimage",
        "RabinSig" => "RabinSig",
        "RabinPubKey" => "RabinPubKey",
        "Point" => "Point",
        "P256Point" => "P256Point",
        "P384Point" => "P384Point",
        _ => name,
    }
}

// ---------------------------------------------------------------------------
// Tokeniser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Token {
    // Keywords
    Class,
    Def,
    If,
    Elsif,
    Else,
    Unless,
    For,
    In,
    End,
    Return,
    TrueLit,
    FalseLit,
    NilLit,
    And,
    Or,
    Not,
    Super,
    Require,
    Assert,
    Do,

    // Identifiers and literals
    Ident(String),
    NumberLit(BigInt),
    HexStringLit(String),  // single-quoted strings
    StringLit(String),      // double-quoted strings
    Symbol(String),         // :name
    Ivar(String),           // @name

    // Operators
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    DoubleStar,   // **
    EqEq,         // ==
    NotEq,        // !=
    Lt,
    Le,
    Gt,
    Ge,
    LShift,       // <<
    RShift,       // >>
    AndAnd,       // &&
    OrOr,         // ||
    BitAnd,       // &
    BitOr,        // |
    BitXor,       // ^
    Tilde,        // ~
    Bang,         // !
    Eq,           // =
    PlusEq,       // +=
    MinusEq,      // -=
    StarEq,       // *=
    SlashEq,      // /=
    PercentEq,    // %=
    DotDotDot,    // ... (exclusive range)
    DotDot,       // ..  (inclusive range)
    Question,     // ?
    ColonColon,   // ::

    // Delimiters
    LParen,
    RParen,
    LBracket,
    RBracket,
    Colon,
    Comma,
    Dot,

    // Line separator
    Newline,

    // Special
    Eof,
}

/// A token's source text, for a diagnostic (N-053).
fn rb_token_text(tok: &Token) -> String {
    match tok {
        Token::Class => "class".into(),
        Token::Def => "def".into(),
        Token::If => "if".into(),
        Token::Elsif => "elsif".into(),
        Token::Else => "else".into(),
        Token::Unless => "unless".into(),
        Token::For => "for".into(),
        Token::In => "in".into(),
        Token::End => "end".into(),
        Token::Return => "return".into(),
        Token::And => "and".into(),
        Token::Or => "or".into(),
        Token::Require => "require".into(),
        Token::Do => "do".into(),
        Token::Symbol(name) => name.clone(),
        Token::Ident(name) => name.clone(),
        Token::NumberLit(n) => n.to_string(),
        Token::TrueLit => "true".into(),
        Token::FalseLit => "false".into(),
        Token::Plus => "+".into(),
        Token::Star => "*".into(),
        Token::Slash => "/".into(),
        Token::Percent => "%".into(),
        Token::DoubleStar => "**".into(),
        Token::EqEq => "==".into(),
        Token::NotEq => "!=".into(),
        Token::Lt => "<".into(),
        Token::Le => "<=".into(),
        Token::Gt => ">".into(),
        Token::Ge => ">=".into(),
        Token::LShift => "<<".into(),
        Token::RShift => ">>".into(),
        Token::AndAnd => "&&".into(),
        Token::OrOr => "||".into(),
        Token::BitAnd => "&".into(),
        Token::BitOr => "|".into(),
        Token::BitXor => "^".into(),
        Token::Eq => "=".into(),
        Token::PlusEq => "+=".into(),
        Token::MinusEq => "-=".into(),
        Token::StarEq => "*=".into(),
        Token::SlashEq => "/=".into(),
        Token::PercentEq => "%=".into(),
        Token::DotDotDot => "...".into(),
        Token::DotDot => "..".into(),
        Token::Question => "?".into(),
        Token::ColonColon => "::".into(),
        Token::RParen => ")".into(),
        Token::RBracket => "]".into(),
        Token::Colon => ":".into(),
        Token::Comma => ",".into(),
        Token::Dot => ".".into(),
        // F-0186: tokens that can begin an expression reach here too, when
        // they trail an assert's argument on the same line.
        Token::Minus => "-".into(),
        Token::Bang => "!".into(),
        Token::Tilde => "~".into(),
        Token::Not => "not".into(),
        Token::NilLit => "nil".into(),
        Token::Assert => "assert".into(),
        Token::Super => "super".into(),
        Token::LParen => "(".into(),
        Token::LBracket => "[".into(),
        // An instance variable without its `@`, a string literal without
        // its quotes: the text the other six tiers print.
        Token::Ivar(name) => name.clone(),
        Token::StringLit(v) => v.clone(),
        Token::HexStringLit(v) => v.clone(),
        other => format!("{:?}", other),
    }
}

/// Returns the tokens and, index for index, the (1-based line, 1-based
/// column — the AST convention; codegen/emit.rs converts) where each one
/// starts (F-337).
/// F-0217: Ruby keywords that this parser has no token for. None of them can
/// start a statement as a name; a property of that name made `begin` or
/// `break` a statement without effect.
const RB_RESERVED_STATEMENT_WORDS: [&str; 16] = [
    "alias", "begin", "break", "case", "ensure", "module", "next", "redo", "rescue",
    "retry", "then", "undef", "until", "when", "while", "yield",
];

fn tokenize(
    source: &str,
    file: &str,
    errors: &mut Vec<super::diagnostic::Diagnostic>,
) -> (Vec<Token>, Vec<(usize, usize)>) {
    let mut tokens = Vec::new();
    let mut positions: Vec<(usize, usize)> = Vec::new();
    let mut at: (usize, usize) = (1, 0);
    let lines: Vec<&str> = source.split('\n').collect();
    let mut paren_depth: usize = 0;
    // Line number of an open `=begin` embedded document, or 0.
    let mut block_comment_start: usize = 0;

    for (line_idx, raw_line) in lines.iter().enumerate() {
        let line_num = line_idx + 1;
        // Strip trailing \r
        let line = if raw_line.ends_with('\r') {
            &raw_line[..raw_line.len() - 1]
        } else {
            raw_line
        };

        // N-021: Ruby embedded documents, the Ruby tier's F-018 rule (Ruby's
        // own). `=begin` / `=end` open and close a block comment only at
        // column 0 and only as a whole word (followed by whitespace or end of
        // line). Every line from `=begin` through `=end` is a comment. Before
        // this, a method "commented out" this way compiled as a live spend
        // path and the `end` of `=end` closed the class early.
        if block_comment_start != 0 {
            if is_embedded_doc_marker(line, "=end") {
                block_comment_start = 0;
            }
            continue;
        }
        if is_embedded_doc_marker(line, "=begin") {
            block_comment_start = line_num;
            continue;
        }

        // Skip blank lines and comment-only lines
        let stripped = line.trim_start();
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }

        let chars: Vec<char> = line.chars().collect();
        // F-0023: both sides in chars. `stripped.len()` is a UTF-8 byte count;
        // subtracting it from a char count underflowed on multi-byte lines
        // and the wrapped offset skipped the whole statement.
        let start_offset = chars.len() - stripped.chars().count();
        let mut pos = start_offset;

        while pos < chars.len() {
            // Tokens pushed by the previous iteration started at `at`.
            positions.resize(tokens.len(), at);
            at = (line_num, pos + 1);
            let ch = chars[pos];

            // Whitespace within line
            if ch == ' ' || ch == '\t' {
                pos += 1;
                continue;
            }

            // Comment
            if ch == '#' {
                break; // rest of line is comment
            }

            // Instance variable: @name
            if ch == '@' {
                pos += 1;
                let start = pos;
                while pos < chars.len()
                    && (chars[pos].is_ascii_alphanumeric() || chars[pos] == '_')
                {
                    pos += 1;
                }
                if pos > start {
                    let name: String = chars[start..pos].iter().collect();
                    tokens.push(Token::Ivar(name));
                } else {
                    // N-214: a bare `@` became an identifier named `@`, refused
                    // only by the type checker, at the wrong place. The TS
                    // reference lexes it as its own token and refuses it in the
                    // expression; refuse it here with TS's diagnostic.
                    errors.push(lex_error("Unexpected token in expression: '@'", file, line_num, start - 1));
                    tokens.push(Token::Ident("@".to_string()));
                }
                continue;
            }

            // Three-dot range operator: ...
            if ch == '.'
                && pos + 2 < chars.len()
                && chars[pos + 1] == '.'
                && chars[pos + 2] == '.'
            {
                tokens.push(Token::DotDotDot);
                pos += 3;
                continue;
            }

            // Two-dot range operator: ..
            if ch == '.' && pos + 1 < chars.len() && chars[pos + 1] == '.' {
                tokens.push(Token::DotDot);
                pos += 2;
                continue;
            }

            // Two-char operators: ** :: == != <= >= << >> && || += -= *= /= %=
            if ch == '*' && pos + 1 < chars.len() && chars[pos + 1] == '*' {
                tokens.push(Token::DoubleStar);
                pos += 2;
                continue;
            }
            if ch == ':' && pos + 1 < chars.len() && chars[pos + 1] == ':' {
                tokens.push(Token::ColonColon);
                pos += 2;
                continue;
            }
            if ch == '=' && pos + 1 < chars.len() && chars[pos + 1] == '=' {
                tokens.push(Token::EqEq);
                pos += 2;
                continue;
            }
            if ch == '!' && pos + 1 < chars.len() && chars[pos + 1] == '=' {
                tokens.push(Token::NotEq);
                pos += 2;
                continue;
            }
            if ch == '<' && pos + 1 < chars.len() && chars[pos + 1] == '=' {
                tokens.push(Token::Le);
                pos += 2;
                continue;
            }
            if ch == '>' && pos + 1 < chars.len() && chars[pos + 1] == '=' {
                tokens.push(Token::Ge);
                pos += 2;
                continue;
            }
            if ch == '<' && pos + 1 < chars.len() && chars[pos + 1] == '<' {
                tokens.push(Token::LShift);
                pos += 2;
                continue;
            }
            if ch == '>' && pos + 1 < chars.len() && chars[pos + 1] == '>' {
                tokens.push(Token::RShift);
                pos += 2;
                continue;
            }
            if ch == '&' && pos + 1 < chars.len() && chars[pos + 1] == '&' {
                tokens.push(Token::AndAnd);
                pos += 2;
                continue;
            }
            if ch == '|' && pos + 1 < chars.len() && chars[pos + 1] == '|' {
                tokens.push(Token::OrOr);
                pos += 2;
                continue;
            }
            if ch == '+' && pos + 1 < chars.len() && chars[pos + 1] == '=' {
                tokens.push(Token::PlusEq);
                pos += 2;
                continue;
            }
            if ch == '-' && pos + 1 < chars.len() && chars[pos + 1] == '=' {
                tokens.push(Token::MinusEq);
                pos += 2;
                continue;
            }
            if ch == '*' && pos + 1 < chars.len() && chars[pos + 1] == '=' {
                tokens.push(Token::StarEq);
                pos += 2;
                continue;
            }
            if ch == '/' && pos + 1 < chars.len() && chars[pos + 1] == '=' {
                tokens.push(Token::SlashEq);
                pos += 2;
                continue;
            }
            if ch == '%' && pos + 1 < chars.len() && chars[pos + 1] == '=' {
                tokens.push(Token::PercentEq);
                pos += 2;
                continue;
            }

            // Parentheses (track depth for multi-line expressions)
            if ch == '(' {
                paren_depth += 1;
                tokens.push(Token::LParen);
                pos += 1;
                continue;
            }
            if ch == ')' {
                if paren_depth > 0 {
                    paren_depth -= 1;
                }
                tokens.push(Token::RParen);
                pos += 1;
                continue;
            }
            if ch == '[' {
                paren_depth += 1;
                tokens.push(Token::LBracket);
                pos += 1;
                continue;
            }
            if ch == ']' {
                if paren_depth > 0 {
                    paren_depth -= 1;
                }
                tokens.push(Token::RBracket);
                pos += 1;
                continue;
            }

            // Symbol literal: :name (but not ::)
            if ch == ':'
                && pos + 1 < chars.len()
                && (chars[pos + 1].is_ascii_alphabetic() || chars[pos + 1] == '_')
            {
                pos += 1; // skip ':'
                let start = pos;
                while pos < chars.len()
                    && (chars[pos].is_ascii_alphanumeric() || chars[pos] == '_')
                {
                    pos += 1;
                }
                let name: String = chars[start..pos].iter().collect();
                tokens.push(Token::Symbol(name));
                continue;
            }

            // Single-char operators & delimiters
            match ch {
                '+' => {
                    tokens.push(Token::Plus);
                    pos += 1;
                    continue;
                }
                '-' => {
                    tokens.push(Token::Minus);
                    pos += 1;
                    continue;
                }
                '*' => {
                    tokens.push(Token::Star);
                    pos += 1;
                    continue;
                }
                '/' => {
                    tokens.push(Token::Slash);
                    pos += 1;
                    continue;
                }
                '%' => {
                    tokens.push(Token::Percent);
                    pos += 1;
                    continue;
                }
                '<' => {
                    tokens.push(Token::Lt);
                    pos += 1;
                    continue;
                }
                '>' => {
                    tokens.push(Token::Gt);
                    pos += 1;
                    continue;
                }
                '!' => {
                    tokens.push(Token::Bang);
                    pos += 1;
                    continue;
                }
                '~' => {
                    tokens.push(Token::Tilde);
                    pos += 1;
                    continue;
                }
                '&' => {
                    tokens.push(Token::BitAnd);
                    pos += 1;
                    continue;
                }
                '|' => {
                    tokens.push(Token::BitOr);
                    pos += 1;
                    continue;
                }
                '^' => {
                    tokens.push(Token::BitXor);
                    pos += 1;
                    continue;
                }
                '=' => {
                    tokens.push(Token::Eq);
                    pos += 1;
                    continue;
                }
                ':' => {
                    tokens.push(Token::Colon);
                    pos += 1;
                    continue;
                }
                ',' => {
                    tokens.push(Token::Comma);
                    pos += 1;
                    continue;
                }
                '.' => {
                    tokens.push(Token::Dot);
                    pos += 1;
                    continue;
                }
                '?' => {
                    tokens.push(Token::Question);
                    pos += 1;
                    continue;
                }
                _ => {}
            }

            // Single-quoted string literals: hex ByteStrings
            if ch == '\'' {
                let open_col = pos;
                pos += 1;
                let mut val = String::new();
                while pos < chars.len() && chars[pos] != '\'' {
                    if chars[pos] == '\\' && pos + 1 < chars.len() {
                        val.push(chars[pos]); // F-0426: an escape keeps its backslash (never read as a hex digit)
                        pos += 1;
                        val.push(chars[pos]);
                        pos += 1;
                    } else {
                        val.push(chars[pos]);
                        pos += 1;
                    }
                }
                if pos < chars.len() {
                    pos += 1; // skip closing quote
                } else {
                    // F-011: line-based, so reaching the line break means the
                    // literal is unterminated; refuse it, never end it silently.
                    errors.push(lex_error(UNTERMINATED_STRING_LITERAL, file, line_num, open_col));
                }
                tokens.push(Token::HexStringLit(val));
                continue;
            }

            // Double-quoted string literals
            if ch == '"' {
                let open_col = pos;
                pos += 1;
                let mut val = String::new();
                while pos < chars.len() && chars[pos] != '"' {
                    if chars[pos] == '\\' && pos + 1 < chars.len() {
                        val.push(chars[pos]); // F-0426: an escape keeps its backslash (never read as a hex digit)
                        pos += 1;
                        val.push(chars[pos]);
                        pos += 1;
                    } else {
                        val.push(chars[pos]);
                        pos += 1;
                    }
                }
                if pos < chars.len() {
                    pos += 1; // skip closing quote
                } else {
                    // F-011: line-based, so reaching the line break means the
                    // literal is unterminated; refuse it, never end it silently.
                    errors.push(lex_error(UNTERMINATED_STRING_LITERAL, file, line_num, open_col));
                }
                tokens.push(Token::StringLit(val));
                continue;
            }

            // Numbers (F-026): the whole glued [0-9A-Za-z_] run is one literal.
            if ch.is_ascii_digit() {
                let end = scan_number_end(&chars, pos);
                let text: String = chars[pos..end].iter().collect();
                let val = match parse_int_literal("rb", &text) {
                    Some(lit) => lit.value,
                    None => {
                        errors.push(lex_error(&invalid_integer_literal("rb", &text), file, line_num, pos));
                        BigInt::from(0)
                    }
                };
                pos = end;
                tokens.push(Token::NumberLit(val));
                continue;
            }

            // Identifiers and keywords
            if ch.is_ascii_alphabetic() || ch == '_' {
                let start = pos;
                while pos < chars.len()
                    && (chars[pos].is_ascii_alphanumeric() || chars[pos] == '_')
                {
                    pos += 1;
                }
                // Check for trailing ? or ! (Ruby method convention). F-0133:
                // a `!` followed by `=` is the `!=` operator, not part of the
                // name (`x!=y` is `x != y` in Ruby).
                if pos < chars.len()
                    && (chars[pos] == '?'
                        || (chars[pos] == '!' && chars.get(pos + 1) != Some(&'=')))
                {
                    pos += 1;
                }
                let word: String = chars[start..pos].iter().collect();
                let tok = match word.as_str() {
                    "class" => Token::Class,
                    "def" => Token::Def,
                    "if" => Token::If,
                    "elsif" => Token::Elsif,
                    "else" => Token::Else,
                    "unless" => Token::Unless,
                    "for" => Token::For,
                    "in" => Token::In,
                    "end" => Token::End,
                    "return" => Token::Return,
                    "true" => Token::TrueLit,
                    "false" => Token::FalseLit,
                    "nil" => Token::NilLit,
                    "and" => Token::And,
                    "or" => Token::Or,
                    "not" => Token::Not,
                    "super" => Token::Super,
                    "require" => Token::Require,
                    "assert" => Token::Assert,
                    "do" => Token::Do,
                    _ => Token::Ident(word),
                };
                tokens.push(tok);
                continue;
            }

            // N-214: an unrecognised character is refused, as the TS reference
            // does, rather than skipped: skipping compiled `a + § b` as `a + b`.
            errors.push(lex_error(&format!("Unexpected character '{}'", ch), file, line_num, pos));
            pos += 1;
        }
        positions.resize(tokens.len(), at);

        // Emit NEWLINE at end of significant line (only if not inside parens)
        if paren_depth == 0 {
            tokens.push(Token::Newline);
        }
    }

    if block_comment_start != 0 {
        errors.push(lex_error(
            &format!(
                "unterminated '=begin' block comment starting at line {}: missing '=end'",
                block_comment_start
            ),
            file,
            block_comment_start,
            0,
        ));
    }

    tokens.push(Token::Eof);
    positions.resize(tokens.len(), at);
    (tokens, positions)
}

/// Whether `line` starts at column 0 with `marker` (`=begin` or `=end`) as a
/// whole word: followed by ASCII whitespace (Ruby's `\s`) or end of line.
fn is_embedded_doc_marker(line: &str, marker: &str) -> bool {
    match line.strip_prefix(marker) {
        None => false,
        Some(rest) => matches!(rest.bytes().next(), None | Some(b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')),
    }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

struct RbParser<'a> {
    tokens: Vec<Token>,
    /// F-337: start (line, column) of each token in `tokens`.
    positions: Vec<(usize, usize)>,
    pos: usize,
    file: &'a str,
    errors: &'a mut Vec<String>,
    /// Track locally declared variables per method scope to distinguish decl from assignment.
    declared_locals: std::collections::HashSet<String>,
    /// F-0035: the current method's parameters (AST names).
    method_params: std::collections::HashSet<String>,
    /// F-0428 (round 2): every `for` loop variable of the class (AST name,
    /// source spelling), checked against the property names once the whole
    /// class is parsed.
    loop_vars: Vec<(String, String)>,
    /// F-0035: statement-list nesting; 1 is the method body itself.
    block_depth: usize,
    /// F-017: declared (spelling, Rúnar name) pairs.
    idents: super::identifier_collision::DeclaredIdents,
    /// F-213 measure (A): parse nesting.
    nest: NestingCounter,
    /// X-0029: while a command-form assert argument is parsed, the index of
    /// its first token, and the index of the first keyword `or` / `and` met
    /// at parenthesis/bracket depth 0 of it. Ruby binds those looser than a
    /// command call (`assert x or y` is `(assert x) or y`), so they never
    /// belong to the argument; the keyword is refused after the argument.
    cmd_assert_arg_start: Option<usize>,
    cmd_assert_keyword: Option<usize>,
    /// Bracket depth of tokens [cmd_assert_arg_start, cmd_assert_scanned):
    /// each token is scanned once, so the check stays linear.
    cmd_assert_scanned: usize,
    cmd_assert_depth: i64,
    /// X-0030: true while a statement-level expression is parsed (nested
    /// parse_expression calls are part of it), and whether the next
    /// statement-level expression is an assignment right-hand side.
    kw_scan_active: bool,
    kw_strict_next: bool,
}

/// X-0030: one parenthesis/bracket group of `check_keyword_mix`.
#[derive(Clone, Copy)]
struct RbKwGroup {
    /// An `or` / `and` directly in this group is refused.
    strict: bool,
    saw_eq: bool,
    first_kw: Option<usize>,
    saw_or: bool,
    and_after_or: Option<usize>,
    saw_sym: bool,
    pending_not: Option<usize>,
    not_hit: Option<usize>,
    /// The `not` whose `(` opened this group and touches it.
    not_at: Option<usize>,
}

impl RbKwGroup {
    fn new(strict: bool) -> Self {
        RbKwGroup { strict, saw_eq: false, first_kw: None, saw_or: false, and_after_or: None, saw_sym: false, pending_not: None, not_hit: None, not_at: None }
    }
}

impl<'a> RbParser<'a> {
    fn new(
        tokens: Vec<Token>,
        positions: Vec<(usize, usize)>,
        file: &'a str,
        errors: &'a mut Vec<String>,
    ) -> Self {
        Self {
            tokens,
            positions,
            pos: 0,
            file,
            errors,
            declared_locals: std::collections::HashSet::new(),
            method_params: std::collections::HashSet::new(),
            loop_vars: Vec::new(),
            block_depth: 0,
            idents: Default::default(),
            nest: NestingCounter::new(),
            cmd_assert_arg_start: None,
            cmd_assert_keyword: None,
            cmd_assert_scanned: 0,
            cmd_assert_depth: 0,
            kw_scan_active: false,
            kw_strict_next: false,
        }
    }

    /// X-0029: record the keyword `or` / `and` at the current token when it
    /// sits at depth 0 of a command-form assert argument.
    fn note_cmd_assert_keyword(&mut self) {
        if self.cmd_assert_arg_start.is_none() || self.cmd_assert_keyword.is_some() {
            return;
        }
        while self.cmd_assert_scanned < self.pos && self.cmd_assert_scanned < self.tokens.len() {
            match self.tokens[self.cmd_assert_scanned] {
                Token::LParen | Token::LBracket => self.cmd_assert_depth += 1,
                Token::RParen | Token::RBracket => self.cmd_assert_depth -= 1,
                _ => {}
            }
            self.cmd_assert_scanned += 1;
        }
        if self.cmd_assert_depth == 0 {
            self.cmd_assert_keyword = Some(self.pos);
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

    fn expect(&mut self, expected: &Token) -> bool {
        if std::mem::discriminant(self.peek()) == std::mem::discriminant(expected) {
            self.advance();
            true
        } else {
            self.errors.push(format!(
                "Expected {:?}, got {:?}",
                expected,
                self.peek()
            ));
            false
        }
    }

    fn match_tok(&mut self, expected: &Token) -> bool {
        if std::mem::discriminant(self.peek()) == std::mem::discriminant(expected) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect_ident(&mut self) -> String {
        match self.advance() {
            Token::Ident(name) => name,
            other => {
                self.errors
                    .push(format!("Expected identifier, got {:?}", other));
                "_error".to_string()
            }
        }
    }

    /// Check if the current token is an identifier with a specific name.
    fn check_ident(&self, name: &str) -> bool {
        matches!(self.peek(), Token::Ident(ref n) if n == name)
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

    /// Skip NEWLINE tokens.
    fn skip_newlines(&mut self) {
        while *self.peek() == Token::Newline {
            self.advance();
        }
    }

    // -----------------------------------------------------------------------
    // Top-level parsing
    // -----------------------------------------------------------------------

    fn parse_contract(&mut self) -> Option<ContractNode> {
        self.skip_newlines();

        // Skip `require 'runar'` lines
        while *self.peek() == Token::Require {
            self.parse_require_line();
            self.skip_newlines();
        }

        self.skip_newlines();

        if *self.peek() != Token::Class {
            self.errors
                .push("Expected 'class' declaration".to_string());
            return None;
        }

        self.advance(); // consume 'class'
        let contract_name = self.expect_ident();

        // Expect `< Runar::SmartContract` or `< SmartContract`
        self.expect(&Token::Lt);

        // Parse parent class: could be `Runar::SmartContract` or just `SmartContract`
        let first_part = self.expect_ident();
        let parent_class = if *self.peek() == Token::ColonColon {
            self.advance(); // '::'
            self.expect_ident()
        } else {
            first_part
        };

        self.skip_newlines();

        if parent_class != "SmartContract"
            && parent_class != "StatefulSmartContract"
            && parent_class != "UnsafeSmartContract"
        {
            self.errors.push(format!(
                "unknown parent class: '{}', expected SmartContract, StatefulSmartContract, or UnsafeSmartContract",
                parent_class
            ));
            return None;
        }

        let mut properties = Vec::new();
        let mut methods = Vec::new();
        let mut constructor: Option<MethodNode> = None;

        // Pending visibility/param types for the next method
        let mut pending_visibility: Option<Visibility> = None;
        let mut pending_param_types: Option<HashMap<String, TypeNode>> = None;
        let mut pending_sighash: Vec<Option<String>> = Vec::new();
        // F-0429: the pending `runar_public` / `params` directive. Only a
        // `def` (or another directive) may follow it; anything else refuses it.
        let mut pending_directive: Option<&'static str> = None;
        macro_rules! refuse_dangling_directive {
            () => {
                if let Some(d) = pending_directive.take() {
                    self.errors.push(dangling_ruby_method_directive_message(d));
                }
                pending_visibility = None;
                pending_param_types = None;
            };
        }

        while *self.peek() != Token::End && *self.peek() != Token::Eof {
            self.skip_newlines();
            if *self.peek() == Token::End || *self.peek() == Token::Eof {
                break;
            }

            // `prop :name, Type [, readonly: true]`
            if self.check_ident("prop") {
                refuse_dangling_directive!();
                if let Some(prop) = self.parse_prop(&parent_class) {
                    properties.push(prop);
                }
                self.skip_newlines();
                continue;
            }

            // N-093: `runar_sighash 'FLAGS'` is the native spelling of the
            // `@sighash` directive; it applies to the next `def`.
            if self.check_ident("runar_sighash") {
                self.advance(); // 'runar_sighash'
                let arg = self.peek().clone();
                let mut count = 0;
                while *self.peek() != Token::Newline && *self.peek() != Token::Eof {
                    self.advance();
                    count += 1;
                }
                pending_sighash.push(match arg {
                    Token::StringLit(v) | Token::HexStringLit(v) if count == 1 => Some(v),
                    _ => None,
                });
                self.skip_newlines();
                continue;
            }

            // `runar_public [key: Type, ...]`
            if self.check_ident("runar_public") {
                pending_directive.get_or_insert("runar_public");
                self.advance(); // 'runar_public'
                pending_visibility = Some(Visibility::Public);
                pending_param_types = self.parse_optional_param_types();
                self.skip_newlines();
                continue;
            }

            // `params key: Type, ...`
            if self.check_ident("params") {
                pending_directive.get_or_insert("params");
                self.advance(); // 'params'
                pending_param_types = self.parse_optional_param_types();
                self.skip_newlines();
                continue;
            }

            // Method definition
            if *self.peek() == Token::Def {
                let method = self.parse_method_def(
                    &pending_visibility,
                    &pending_param_types,
                );
                let mut method = method;
                if method.name == "constructor" {
                    // N-093: the constructor is not a spending entry point.
                    for _ in &pending_sighash {
                        self.errors.push(lost_directive_message("@sighash"));
                    }
                    if constructor.is_some() {
                        self.errors.push("duplicate constructor".to_string());
                    }
                    constructor = Some(method);
                } else {
                    match resolve_native_sighash(&method.name, method.visibility == Visibility::Public, &pending_sighash) {
                        Some(Ok(v)) => method.sighash_type = Some(v),
                        Some(Err(msg)) => self.errors.push(msg),
                        None => {}
                    }
                    methods.push(method);
                }
                pending_visibility = None;
                pending_param_types = None;
                pending_directive = None;
                pending_sighash.clear();
                self.skip_newlines();
                continue;
            }

            // Ruby's bare visibility markers are no-ops here (visibility
            // comes from `runar_public`); examples/ruby uses them.
            if self.check_ident("private") || self.check_ident("public") {
                refuse_dangling_directive!();
                self.advance();
                continue;
            }

            // N-004: refuse anything else (an indented `=begin` lexes as `=`).
            let stray = self.advance();
            self.errors.push(unexpected_class_body_token_message(&rb_token_text(&stray)));
        }

        // F-0429: a `runar_public` / `params` with no `def` after it.
        if let Some(d) = pending_directive {
            self.errors.push(dangling_ruby_method_directive_message(d));
        }

        // N-093: a `runar_sighash` with no `def` after it annotates nothing.
        for _ in &pending_sighash {
            self.errors.push(lost_directive_message("@sighash"));
        }

        // N-319: the class `end` is required; EOF here means it is missing.
        if !self.match_tok(&Token::End) {
            self.errors
                .push("unterminated class: missing closing 'end'".to_string());
        }

        // Auto-generate constructor if not provided
        let mut constructor =
            constructor.unwrap_or_else(|| build_constructor(&properties, self.file));

        // Back-fill constructor param types from prop declarations.
        // In Ruby, `def initialize(pub_key_hash)` has no type annotations —
        // we infer them from the matching `prop :pub_key_hash, Addr` declarations.
        for param in &mut constructor.params {
            if matches!(&param.param_type, TypeNode::Custom(n) if n == "unknown") {
                if let Some(prop) = properties.iter().find(|p| p.name == param.name) {
                    param.param_type = prop.prop_type.clone();
                }
            }
        }

        // Convert bare calls to declared methods and intrinsics into this.method() calls.
        // In Ruby, bare calls like `add_output(...)` are equivalent to
        // `self.add_output(...)` / `this.addOutput(...)`.
        let mut method_names: std::collections::HashSet<String> =
            methods.iter().map(|m| m.name.clone()).collect();
        // Intrinsic methods that must also be rewritten to property_access style.
        method_names.insert("addOutput".to_string());
        method_names.insert("addRawOutput".to_string());
        method_names.insert("addDataOutput".to_string());
        method_names.insert("getStateScript".to_string());
        for method in &mut methods {
            rewrite_bare_method_calls(&mut method.body, &method_names);
        }

        // Implicit return conversion for private methods.
        //
        // Ruby methods implicitly return the value of their last expression.
        // Private helper methods that return computed values (e.g. a fee
        // calculation) rely on this — without conversion, the calling method
        // would receive no return value and the type checker would reject
        // the call.  We detect ExpressionStatement as the final statement
        // and promote it to a ReturnStatement so the AST has an explicit
        // return node for ANF lowering and type checking to consume.
        for method in &mut methods {
            // N-511: through the arms of a trailing if/else too, but only in a
            // helper that already returns a value explicitly somewhere, so a
            // void helper ending in an if/else of asserts is left as it was.
            if method.visibility == Visibility::Private {
                let into_arms = has_value_return(&method.body);
                promote_tail_returns(&mut method.body, into_arms);
            }
        }

        // F-0428 (round 2): a loop variable named like a property (a bare
        // name that is not a local reads the property on this surface).
        for (name, raw) in &self.loop_vars {
            if properties.iter().any(|p| &p.name == name) {
                self.errors.push(loop_variable_rebind_message(raw));
            }
        }

        Some(ContractNode {
            name: contract_name,
            parent_class,
            properties,
            constructor,
            methods,
            source_file: self.file.to_string(),
        })
    }

    fn parse_require_line(&mut self) {
        self.advance(); // 'require'
        // consume the rest of the line
        while *self.peek() != Token::Newline && *self.peek() != Token::Eof {
            self.advance();
        }
        self.skip_newlines();
    }

    /// Parse optional key: Type pairs after `runar_public` or `params`.
    /// Returns None if there are no pairs (just a bare keyword).
    fn parse_optional_param_types(&mut self) -> Option<HashMap<String, TypeNode>> {
        // If the next token is NEWLINE or eof or def, there are no param types
        if *self.peek() == Token::Newline
            || *self.peek() == Token::Eof
            || *self.peek() == Token::Def
        {
            return None;
        }

        let mut param_types = HashMap::new();

        // Parse key: Type pairs
        while *self.peek() != Token::Newline && *self.peek() != Token::Eof {
            // Expect ident (param name)
            let raw_name = match self.advance() {
                Token::Ident(name) => name,
                _ => break,
            };

            // Expect ':'
            if !self.expect(&Token::Colon) {
                break;
            }

            // Parse type
            let type_node = self.parse_type();

            param_types.insert(raw_name, type_node);

            // Optional comma
            if !self.match_tok(&Token::Comma) {
                break;
            }
        }

        if param_types.is_empty() {
            None
        } else {
            Some(param_types)
        }
    }

    // -----------------------------------------------------------------------
    // Properties
    // -----------------------------------------------------------------------

    fn parse_prop(&mut self, parent_class: &str) -> Option<PropertyNode> {
        self.advance(); // 'prop'

        // Expect symbol :name
        let raw_name = match self.peek().clone() {
            Token::Symbol(name) => {
                self.advance();
                name
            }
            _ => {
                self.errors.push(format!(
                    "Expected symbol after 'prop', got {:?}",
                    self.peek()
                ));
                // Skip to end of line
                while *self.peek() != Token::Newline && *self.peek() != Token::Eof {
                    self.advance();
                }
                return None;
            }
        };

        self.expect(&Token::Comma);

        // Parse type
        let type_node = self.parse_type();

        // Check for optional trailing options: readonly: true/false, default: <literal>
        // Multiple options are comma-separated and may appear in any order.
        let mut is_readonly = false;
        let mut embed_always = false;
        let mut initializer: Option<Expression> = None;
        let mut option_error = false;
        while *self.peek() == Token::Comma {
            self.advance(); // ','
            if self.check_ident("embed_always") {
                // N-093: the native spelling of the `@embedAlways` directive.
                self.advance(); // 'embed_always'
                self.expect(&Token::Colon);
                if *self.peek() == Token::TrueLit {
                    self.advance();
                    embed_always = true;
                } else if *self.peek() == Token::FalseLit {
                    self.advance();
                    embed_always = false;
                } else {
                    self.bad_boolean_prop_option("embed_always");
                    option_error = true;
                    break;
                }
            } else if self.check_ident("readonly") {
                self.advance(); // 'readonly'
                self.expect(&Token::Colon);
                if *self.peek() == Token::TrueLit {
                    self.advance();
                    is_readonly = true;
                } else if *self.peek() == Token::FalseLit {
                    self.advance();
                    is_readonly = false;
                } else {
                    self.bad_boolean_prop_option("readonly");
                    option_error = true;
                    break;
                }
            } else if self.check_ident("default") {
                self.advance(); // 'default'
                self.expect(&Token::Colon);
                if *self.peek() == Token::NilLit {
                    // N-414: `nil` is not a Rúnar literal; refused, never read as 0.
                    self.errors.push("prop default 'nil' is not a literal (expected a number, true, false or a hex string)".to_string());
                    self.advance(); // 'nil'
                } else {
                    initializer = Some(self.parse_unary());
                }
            } else {
                // N-301: an unknown option (e.g. a typo of `embed_always`) is
                // refused, never silently dropped. Same text in all seven tiers.
                let tok_text = rb_token_text(self.peek());
                self.errors.push(format!(
                    "unknown prop option '{}' (expected readonly, embed_always or default)",
                    tok_text
                ));
                option_error = true;
                break;
            }
        }

        // N-413: nothing may follow the type or an option value except `,`
        // (the next option) or end of line, so `default: 1 + 2` is refused
        // rather than silently truncated to its first operand. Same text in
        // all seven tiers.
        if !option_error && *self.peek() != Token::Newline && *self.peek() != Token::Eof {
            self.errors.push(format!(
                "unexpected '{}' in prop declaration (expected ',' or end of line)",
                rb_token_text(self.peek())
            ));
        }

        // In stateless contracts (SmartContract and UnsafeSmartContract), all
        // properties are readonly.
        if parent_class == "SmartContract" || parent_class == "UnsafeSmartContract" {
            is_readonly = true;
        }

        // Skip rest of line
        while *self.peek() != Token::Newline
            && *self.peek() != Token::Eof
            && *self.peek() != Token::End
        {
            self.advance();
        }

        Some(PropertyNode {
            name: self.idents.declare(&raw_name, snake_to_camel(&raw_name)),
            prop_type: type_node,
            readonly: is_readonly,
            initializer,
            source_location: self.loc(),
            synthetic_array_chain: None,
            embed_always,
        })
    }

    // -----------------------------------------------------------------------
    // Types
    // -----------------------------------------------------------------------

    /// N-313: `readonly:` and `embed_always:` take a literal `true` or `false`.
    /// Any other value is refused, never silently dropped. Same text in all
    /// seven tiers.
    fn bad_boolean_prop_option(&mut self, option: &str) {
        let got = if *self.peek() == Token::Newline || *self.peek() == Token::Eof {
            "<end of line>".to_string()
        } else {
            rb_token_text(self.peek())
        };
        self.errors.push(format!(
            "invalid value '{}' for prop option '{}' (expected true or false)",
            got, option
        ));
    }

    fn parse_type(&mut self) -> TypeNode {
        let raw_name = self.expect_ident();

        // Check for FixedArray[T, N]
        if raw_name == "FixedArray" && *self.peek() == Token::LBracket {
            self.advance(); // '['
            let element = self.nested(TypeNode::Custom("_error".to_string()), |p| p.parse_type());
            self.expect(&Token::Comma);
            let length = match self.advance() {
                Token::NumberLit(n) => n.to_usize().unwrap_or(0),
                _ => {
                    self.errors
                        .push("FixedArray requires numeric length".to_string());
                    0
                }
            };
            self.expect(&Token::RBracket);
            return TypeNode::FixedArray {
                element: Box::new(element),
                length,
            };
        }

        let mapped = map_rb_type(&raw_name);
        if let Some(prim) = PrimitiveTypeName::from_str(mapped) {
            TypeNode::Primitive(prim)
        } else {
            TypeNode::Custom(mapped.to_string())
        }
    }

    // -----------------------------------------------------------------------
    // Method definitions
    // -----------------------------------------------------------------------

    fn parse_method_def(
        &mut self,
        pending_visibility: &Option<Visibility>,
        pending_param_types: &Option<HashMap<String, TypeNode>>,
    ) -> MethodNode {
        let def_loc = self.loc();
        self.expect(&Token::Def);

        let mut raw_name = match self.advance() {
            Token::Ident(name) => name,
            other => {
                self.errors
                    .push(format!("Expected method name, got {:?}", other));
                "_error".to_string()
            }
        };

        // N-050: `def self.m` / `def Vault.m` declares a singleton (class-level)
        // method, not a contract method.
        if *self.peek() == Token::Dot {
            self.advance(); // '.'
            if let Token::Ident(name) = self.advance() {
                raw_name = name;
            }
            self.errors.push(static_method_message(&raw_name));
        }

        // Reset local variable tracking for this method scope
        self.declared_locals.clear();

        // Parse parameters (optional parentheses for no-arg methods)
        let params = if *self.peek() == Token::LParen {
            self.advance(); // '('
            let p = self.parse_params(pending_param_types);
            self.expect(&Token::RParen);
            p
        } else {
            Vec::new()
        };
        self.method_params = params.iter().map(|p| p.name.clone()).collect();

        self.skip_newlines();

        // Parse body until 'end'
        let body = self.parse_statements();

        self.expect(&Token::End);

        // Determine if this is the constructor
        if raw_name == "initialize" {
            return MethodNode {
                return_type: None,
                name: "constructor".to_string(),
                params,
                body,
                visibility: Visibility::Public,
                source_location: def_loc,
                sighash_type: None,
                binding_variant: None,
            };
        }

        let is_public = pending_visibility.as_ref() == Some(&Visibility::Public);
        let method_name = self.idents.declare(&raw_name, snake_to_camel(&raw_name));
        // F-0284: the class loop finds the constructor by this name.
        if method_name == "constructor" {
            self.errors.push(format!("{}:{}:{}: {}", def_loc.file, def_loc.line, def_loc.column, METHOD_NAMED_CONSTRUCTOR));
        }

        MethodNode {
            return_type: None,
            name: method_name,
            params,
            body,
            visibility: if is_public {
                Visibility::Public
            } else {
                Visibility::Private
            },
            source_location: def_loc,
            sighash_type: None,
            binding_variant: None,
        }
    }

    fn parse_params(
        &mut self,
        param_types: &Option<HashMap<String, TypeNode>>,
    ) -> Vec<ParamNode> {
        let mut params = Vec::new();

        while *self.peek() != Token::RParen && *self.peek() != Token::Eof {
            let raw_name = self.expect_ident();
            let camel_name = self.idents.declare(&raw_name, snake_to_camel(&raw_name));

            // Look up the type from the preceding runar_public/params declaration
            let param_type = if let Some(ref types) = param_types {
                types
                    .get(&raw_name)
                    .cloned()
                    .unwrap_or_else(|| TypeNode::Custom("unknown".to_string()))
            } else {
                TypeNode::Custom("unknown".to_string())
            };

            params.push(ParamNode {
                name: camel_name,
                param_type,
            });

            if !self.match_tok(&Token::Comma) {
                break;
            }
        }

        params
    }

    // -----------------------------------------------------------------------
    // Statements
    // -----------------------------------------------------------------------

    fn parse_statements(&mut self) -> Vec<Statement> {
        let mut stmts = Vec::new();

        self.block_depth += 1;
        while *self.peek() != Token::End
            && *self.peek() != Token::Elsif
            && *self.peek() != Token::Else
            && *self.peek() != Token::Eof
        {
            self.skip_newlines();
            if *self.peek() == Token::End
                || *self.peek() == Token::Elsif
                || *self.peek() == Token::Else
                || *self.peek() == Token::Eof
            {
                break;
            }

            let reported = self.errors.len();
            if let Some(stmt) = self.parse_statement() {
                stmts.push(stmt);
            }
            // F-0217: a statement ends at its line break or at a block closer. Without
            // this, `x = 0 if false` left the modifier `if` to open a block that a later
            // `end` closed, with the statements between them as its body. Not reported
            // when the statement already was.
            if self.errors.len() == reported
                && !matches!(self.peek(), Token::Newline | Token::Eof | Token::End | Token::Else | Token::Elsif)
            {
                let (line, col) = self.pos_at(self.pos);
                let text = rb_token_text(self.peek());
                self.errors.push(format!(
                    "{}:{}:{}: {}",
                    self.file,
                    line,
                    col - 1,
                    unsupported_statement_message(&text)
                ));
                while *self.peek() != Token::Newline && *self.peek() != Token::Eof {
                    self.advance();
                }
            }
            self.skip_newlines();
        }
        self.block_depth -= 1;

        stmts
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
            // assert statement: assert expr
            Token::Assert => Some(self.parse_assert_statement()),

            // if statement
            Token::If => Some(self.parse_if_statement()),

            // unless statement (maps to if with negated condition)
            Token::Unless => Some(self.parse_unless_statement()),

            // for statement
            Token::For => Some(self.parse_for_statement()),

            // return statement
            Token::Return => Some(self.parse_return_statement()),

            // super(args...) — constructor super call
            Token::Super => Some(self.parse_super_call()),

            // Instance variable: @var = expr, @var += expr
            Token::Ivar(_) => Some(self.parse_ivar_statement()),

            // Variable declaration or expression statement
            Token::Ident(ref name) if !RB_RESERVED_STATEMENT_WORDS.contains(&name.as_str()) => {
                Some(self.parse_ident_statement())
            }
            Token::Ident(name) => {
                let (line, col) = self.pos_at(self.pos);
                self.advance();
                self.errors.push(format!("{}:{}:{}: {}", self.file, line, col - 1, unsupported_statement_message(&name)));
                None
            }

            // N-053: a token that can begin an expression begins an
            // expression statement (a private helper's last one is its
            // implicit return value). Skipping it dropped `!` / `(` / literals.
            Token::NumberLit(_)
            | Token::StringLit(_)
            | Token::HexStringLit(_)
            | Token::TrueLit
            | Token::FalseLit
            | Token::NilLit
            | Token::LParen
            | Token::LBracket
            | Token::Minus
            | Token::Tilde
            | Token::Bang
            | Token::Not => Some(Statement::ExpressionStatement {
                expression: self.parse_expression(),
                source_location: self.loc(),
            }),

            // N-053: any other token is refused.
            tok => {
                self.advance();
                self.errors.push(unsupported_statement_message(&rb_token_text(&tok)));
                None
            }
        }
    }

    /// Where token `idx` starts: (1-based line, 1-based column).
    fn pos_at(&self, idx: usize) -> (usize, usize) {
        self.positions.get(idx).or_else(|| self.positions.last()).copied().unwrap_or((1, 1))
    }

    fn parse_assert_statement(&mut self) -> Statement {
        let kw = self.pos_at(self.pos);
        self.advance(); // consume 'assert'
        // F-0186: `assert(` with no space is a call — its argument is the
        // parenthesised expression alone, as in Ruby, where `assert(x) || y`
        // asserts only x. `assert (x) || y` and `assert x || y` are command
        // calls whose argument is the whole expression.
        let open = self.pos_at(self.pos);
        let expr = if *self.peek() == Token::LParen && open.0 == kw.0 && open.1 == kw.1 + "assert".len() {
            self.advance();
            let e = self.parse_strict_expression();
            self.expect(&Token::RParen);
            e
        } else {
            // X-0029: a command call. A keyword `or` / `and` at depth 0 of
            // its argument is noted while parsing (note_cmd_assert_keyword)
            // and refused below at that keyword.
            self.cmd_assert_arg_start = Some(self.pos);
            self.cmd_assert_scanned = self.pos;
            self.cmd_assert_depth = 0;
            self.cmd_assert_keyword = None;
            let e = self.parse_expression();
            self.cmd_assert_arg_start = None;
            e
        };
        let keyword = self.cmd_assert_keyword.take();
        // Nothing may follow the argument on the same line except a block
        // closer (`end` / `else` / `elsif`): a trailing operator, modifier or
        // statement would otherwise apply to assert's result (or be
        // mis-parsed as a block `if`), never to the condition.
        if keyword.is_some()
            || !matches!(self.peek(), Token::Newline | Token::Eof | Token::End | Token::Else | Token::Elsif)
        {
            let at = keyword.unwrap_or(self.pos);
            let (line, col) = self.pos_at(at);
            let text = rb_token_text(self.tokens.get(at).unwrap_or(&Token::Eof));
            self.errors.push(format!(
                "{}:{}:{}: {}",
                self.file,
                line,
                col - 1,
                unsupported_statement_message(&text)
            ));
            while *self.peek() != Token::Newline && *self.peek() != Token::Eof {
                self.advance();
            }
        }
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

    fn parse_if_statement(&mut self) -> Statement {
        self.advance(); // consume 'if'
        let condition = self.parse_expression();
        // Optional newline after condition
        self.match_tok(&Token::Newline);
        self.skip_newlines();

        // Variables declared inside an if/elsif/else branch are scoped to
        // that branch. Snapshot+restore declared_locals so a sibling
        // branch (or sibling top-level if-without-else block) can
        // re-declare the same local without it being treated as an
        // assignment to an out-of-scope variable. Mirrors the canonical
        // TS / Python lexical-scope semantics.
        let locals_before_then = self.declared_locals.clone();
        let then_branch = self.parse_statements();
        self.declared_locals = locals_before_then.clone();

        let else_branch = if *self.peek() == Token::Elsif {
            // elsif -> else { if ... }
            // F-213: elsif is an `if` statement of the else branch (+1).
            let res = self.nested(Some(Vec::new()), |p| Some(vec![p.parse_elsif_statement()]));
            self.declared_locals = locals_before_then.clone();
            res
        } else if *self.peek() == Token::Else {
            self.advance(); // 'else'
            self.skip_newlines();
            let stmts = self.parse_statements();
            self.declared_locals = locals_before_then.clone();
            Some(stmts)
        } else {
            None
        };

        self.expect(&Token::End);

        Statement::IfStatement {
            condition,
            then_branch,
            else_branch,
            source_location: self.loc(),
        }
    }

    fn parse_elsif_statement(&mut self) -> Statement {
        // F-337: located at the `elsif` token (parse_statement never sees it).
        let loc = self.loc();
        self.advance(); // consume 'elsif'
        let condition = self.parse_expression();
        self.skip_newlines();

        // Same scope discipline as parse_if_statement.
        let locals_before_then = self.declared_locals.clone();
        let then_branch = self.parse_statements();
        self.declared_locals = locals_before_then.clone();

        let else_branch = if *self.peek() == Token::Elsif {
            // F-213: elsif is an `if` statement of the else branch (+1).
            let res = self.nested(Some(Vec::new()), |p| Some(vec![p.parse_elsif_statement()]));
            self.declared_locals = locals_before_then.clone();
            res
        } else if *self.peek() == Token::Else {
            self.advance(); // 'else'
            self.skip_newlines();
            let stmts = self.parse_statements();
            self.declared_locals = locals_before_then.clone();
            Some(stmts)
        } else {
            None
        };

        // Note: the outer `end` is consumed by the parent parse_if_statement.
        // elsif branches do not consume their own `end`.

        Statement::IfStatement {
            condition,
            then_branch,
            else_branch,
            source_location: loc,
        }
    }

    fn parse_unless_statement(&mut self) -> Statement {
        self.advance(); // consume 'unless'
        let raw_condition = self.parse_expression();
        self.skip_newlines();

        let body = self.parse_statements();

        self.expect(&Token::End);

        // Unless is if with negated condition
        let condition = Expression::UnaryExpr {
            operand_type: Default::default(),
            op: UnaryOp::Not,
            operand: Box::new(raw_condition),
            source_location: None,
        };

        Statement::IfStatement {
            condition,
            then_branch: body,
            else_branch: None,
            source_location: self.loc(),
        }
    }

    fn parse_for_statement(&mut self) -> Statement {
        self.advance(); // consume 'for'

        let raw_var = self.expect_ident();
        let var_name = self.idents.declare(&raw_var, snake_to_camel(&raw_var));
        // F-0428: Ruby keeps the `for` variable bound after the loop; Rúnar
        // scopes it to the body. A loop variable that names an existing local
        // or parameter would leave reads after the loop on the old value.
        if self.declared_locals.contains(&var_name) || self.method_params.contains(&var_name) {
            self.errors.push(loop_variable_rebind_message(&raw_var));
        } else {
            self.loop_vars.push((var_name.clone(), raw_var.clone()));
        }

        self.expect(&Token::In);

        // Parse start expression
        let start_expr = self.parse_expression();

        // Three loop headers, all of them real Ruby that iterates exactly
        // these values:
        //
        //   for i in 0...n       -> 0, 1, … n-1  (exclusive, ascending)
        //   for i in 0..n        -> 0, 1, … n    (inclusive, ascending)
        //   for i in n.downto(m) -> n, n-1, … m  (inclusive, DESCENDING)
        //
        // `downto` is what lets the Ruby surface spell a countdown. Ruby's
        // range operators only ever ascend — `(5..2)` is empty — so
        // `step = -1` was unreachable from this surface, and no fixture could
        // exercise it across all nine. `Integer#downto` is the language's own
        // countdown verb, it returns an Enumerator, and `for x in enum` is
        // valid Ruby over one.
        //
        // `5.downto(2)` is a postfix method call, so the start-expression
        // parser has already consumed the whole header by the time we get
        // here. Match on the shape it produced rather than on the tokens.
        let mut descending = false;
        let (start_expr, end_expr, is_exclusive) = match match_downto_call(&start_expr) {
            Some((receiver, bound)) => {
                descending = true;
                // downto's bound is inclusive.
                (receiver, bound, false)
            }
            None => {
                // Expect range operator: .. (inclusive) or ... (exclusive)
                let is_exclusive = if *self.peek() == Token::DotDotDot {
                    self.advance();
                    true
                } else if *self.peek() == Token::DotDot {
                    self.advance();
                    false
                } else {
                    self.errors.push(
                        "Expected range operator '..' or '...', or '.downto(n)', in for loop"
                            .to_string(),
                    );
                    true // default to exclusive
                };
                let end_expr = self.parse_expression();
                (start_expr, end_expr, is_exclusive)
            }
        };

        // Optional 'do' keyword
        self.match_tok(&Token::Do);
        self.skip_newlines();

        // Snapshot/restore declared_locals around the loop body so locals declared inside
        // the loop do not leak into the surrounding scope, and pre-declare the
        // loop variable so the body parser sees `i = e` as an ASSIGNMENT to it
        // rather than a shadowing declaration (F-0028: the loop variable is
        // read-only, and a shadow here hid the write from that rule). Mirrors
        // 01-parse-ruby.ts.
        let locals_before_body = self.declared_locals.clone();
        self.declared_locals.insert(var_name.clone());
        let body = self.parse_statements();
        self.declared_locals = locals_before_body;
        self.expect(&Token::End);

        // Construct a C-style for loop AST node
        let init = Statement::VariableDecl {
            name: var_name.clone(),
            var_type: Some(TypeNode::Primitive(PrimitiveTypeName::Bigint)),
            mutable: true,
            init: start_expr,
            source_location: self.loc(),
        };

        let cmp_op = if descending {
            BinaryOp::Ge
        } else if is_exclusive {
            BinaryOp::Lt
        } else {
            BinaryOp::Le
        };

        let condition = Expression::BinaryExpr {
            operand_type: Default::default(),
            op: cmp_op,
            left: Box::new(Expression::Identifier {
                name: var_name.clone(),
                source_location: None,
            }),
            right: Box::new(end_expr),
            source_location: None,
        };

        let update_operand = Box::new(Expression::Identifier { name: var_name, source_location: None });
        let update = Statement::ExpressionStatement {
            expression: if descending {
                Expression::DecrementExpr { operand: update_operand, prefix: false }
            } else {
                Expression::IncrementExpr { operand: update_operand, prefix: false }
            },
            source_location: self.loc(),
        };

        Statement::ForStatement {
            init: Box::new(init),
            condition,
            update: Box::new(update),
            body,
            source_location: self.loc(),
        }
    }

    fn parse_return_statement(&mut self) -> Statement {
        self.advance(); // consume 'return'
        let value = if *self.peek() != Token::Newline
            && *self.peek() != Token::End
            && *self.peek() != Token::Eof
        {
            Some(self.parse_strict_expression())
        } else {
            None
        };
        Statement::ReturnStatement {
            value,
            source_location: self.loc(),
        }
    }

    fn parse_super_call(&mut self) -> Statement {
        // super(args...) in Ruby constructor
        self.advance(); // 'super'
        self.expect(&Token::LParen);
        let mut args = Vec::new();
        while *self.peek() != Token::RParen && *self.peek() != Token::Eof {
            args.push(self.parse_strict_expression());
            if !self.match_tok(&Token::Comma) {
                break;
            }
        }
        self.expect(&Token::RParen);

        Statement::ExpressionStatement {
            expression: Expression::CallExpr {
                callee: Box::new(Expression::Identifier {
                    name: "super".to_string(),
                    source_location: None,
                }),
                args,
                asm_return_type: None,
            },
            source_location: self.loc(),
        }
    }

    fn parse_ivar_statement(&mut self) -> Statement {
        // @var = expr | @var[i] = expr | @var += expr | @var as expression
        let start = self.pos;
        let raw_name = match self.advance() {
            Token::Ivar(name) => name,
            _ => "_error".to_string(),
        };
        let prop_name = snake_to_camel(&raw_name);
        let mut target = Expression::PropertyAccess {
            property: prop_name,
            source_location: None,
        };

        // Consume index-access postfixes on the LHS so `@var[i] = expr`
        // is recognised as an assignment statement.
        let mut dt = DepthTracker::new();
        while *self.peek() == Token::LBracket {
            self.advance();
            let index = self.parse_strict_expression();
            self.expect(&Token::RBracket);
            if !self.grow(&mut dt, &target, &[&index]) { break; }
            target = Expression::IndexAccess {
                object: Box::new(target),
                index: Box::new(index),
            };
        }

        // Simple assignment: @var = expr  |  @var[i] = expr
        if self.match_tok(&Token::Eq) {
            let value = self.parse_strict_expression();
            return Statement::Assignment {
                target,
                value,
                source_location: self.loc(),
            };
        }

        // Compound assignments
        let compound_op = match self.peek() {
            Token::PlusEq => Some(BinaryOp::Add),
            Token::MinusEq => Some(BinaryOp::Sub),
            Token::StarEq => Some(BinaryOp::Mul),
            Token::SlashEq => Some(BinaryOp::Div),
            Token::PercentEq => Some(BinaryOp::Mod),
            _ => None,
        };

        if let Some(bin_op) = compound_op {
            self.advance();
            let rhs = self.parse_strict_expression();
            let value = Expression::BinaryExpr {
                operand_type: Default::default(),
                op: bin_op,
                left: Box::new(target.clone()),
                right: Box::new(rhs),
                source_location: None,
            };
            return Statement::Assignment {
                target,
                value,
                source_location: self.loc(),
            };
        }

        // Expression statement (@var on its own line, @var.method(...), or a
        // private helper's implicit return such as `@x + 1`). N-053: re-parse
        // from the ivar as a whole expression; continuing only the postfix
        // chain left `+ 1` behind, and the statement dispatcher skipped it.
        drop(target);
        self.pos = start;
        Statement::ExpressionStatement {
            expression: self.parse_expression(),
            source_location: self.loc(),
        }
    }

    fn parse_ident_statement(&mut self) -> Statement {
        let raw_name = match self.peek().clone() {
            Token::Ident(ref name) => name.clone(),
            _ => "_error".to_string(),
        };

        // Check for simple name = expr pattern (variable declaration or assignment)
        if self
            .tokens
            .get(self.pos + 1)
            .map_or(false, |t| *t == Token::Eq)
        {
            self.advance(); // consume ident
            self.advance(); // consume '='
            let value = self.parse_strict_expression();
            let camel_name = self.idents.declare(&raw_name, snake_to_camel(&raw_name));

            if self.declared_locals.contains(&camel_name) {
                // Already declared: this is an assignment
                return Statement::Assignment {
                    target: Expression::Identifier { name: camel_name, source_location: None },
                    value,
                    source_location: self.loc(),
                };
            } else {
                // First assignment: variable declaration
                // F-0035: a block-local declaration that shadows a parameter is refused.
                if self.block_depth > 1 && self.method_params.contains(&camel_name) {
                    self.errors.push(parameter_rebind_in_block_message(&raw_name));
                }
                self.declared_locals.insert(camel_name.clone());
                return Statement::VariableDecl {
                    name: camel_name,
                    var_type: None,
                    mutable: true,
                    init: value,
                    source_location: self.loc(),
                };
            }
        }

        // Parse as expression first
        let expr = self.parse_expression();

        // Simple assignment (e.g. a.b = expr)
        if self.match_tok(&Token::Eq) {
            let value = self.parse_strict_expression();
            return Statement::Assignment {
                target: expr,
                value,
                source_location: self.loc(),
            };
        }

        // Compound assignments
        let compound_op = match self.peek() {
            Token::PlusEq => Some(BinaryOp::Add),
            Token::MinusEq => Some(BinaryOp::Sub),
            Token::StarEq => Some(BinaryOp::Mul),
            Token::SlashEq => Some(BinaryOp::Div),
            Token::PercentEq => Some(BinaryOp::Mod),
            _ => None,
        };

        if let Some(bin_op) = compound_op {
            self.advance();
            let rhs = self.parse_strict_expression();
            let value = Expression::BinaryExpr {
                operand_type: Default::default(),
                op: bin_op,
                left: Box::new(expr.clone()),
                right: Box::new(rhs),
                source_location: None,
            };
            return Statement::Assignment {
                target: expr,
                value,
                source_location: self.loc(),
            };
        }

        // Expression statement
        Statement::ExpressionStatement {
            expression: expr,
            source_location: self.loc(),
        }
    }

    // -----------------------------------------------------------------------
    // Expressions (precedence climbing)
    // -----------------------------------------------------------------------

    fn parse_expression(&mut self) -> Expression {
        if self.kw_scan_active {
            return self.nested(zero(), |p| p.parse_ternary());
        }
        // X-0030: a statement-level expression; scanned once it is parsed. A
        // command-form assert argument whose depth-0 keyword X-0029 already
        // refuses is left to that one diagnostic.
        let start = self.pos;
        let strict = self.kw_strict_next;
        self.kw_strict_next = false;
        let armed = self.cmd_assert_arg_start == Some(start);
        self.kw_scan_active = true;
        let expr = self.nested(zero(), |p| p.parse_ternary());
        self.kw_scan_active = false;
        // After a nesting refusal the input is treated as ended; the other
        // tiers abort the parse there, so nothing more is scanned.
        if !(armed && self.cmd_assert_keyword.is_some()) && !self.nest.exceeded() {
            self.check_keyword_mix(start, self.pos, strict);
        }
        expr
    }

    /// X-0030: parse an expression that may not hold an `or` / `and` at its
    /// depth 0: an assignment right-hand side (rule R1 of
    /// `check_keyword_mix`), a `return` value, or an argument or index parsed
    /// on its own (rule R5).
    fn parse_strict_expression(&mut self) -> Expression {
        self.kw_strict_next = true;
        self.parse_expression()
    }

    /// Whether token `i` is a `(` right after token `i - 1` (of `len`
    /// characters) on the same line, as in `f(` and `not(`.
    fn paren_touches(&self, i: usize, len: usize) -> bool {
        if i < 1 || self.tokens.get(i) != Some(&Token::LParen) {
            return false;
        }
        let word = self.pos_at(i - 1);
        self.pos_at(i) == (word.0, word.1 + len)
    }

    /// Whether Ruby refuses the `not` at token `i` unless a `(` touches it
    /// (rule R6 of `check_keyword_mix`).
    fn not_needs_parens(&self, i: usize) -> bool {
        match self.tokens[i - 1] {
            Token::OrOr | Token::AndAnd | Token::Question | Token::Colon | Token::Comma => true,
            // After a value the `[` is an index, not an array literal.
            Token::LBracket => !matches!(
                self.tokens[i - 2],
                Token::Ident(_) | Token::Ivar(_) | Token::NumberLit(_) | Token::StringLit(_) | Token::HexStringLit(_)
                    | Token::TrueLit | Token::FalseLit | Token::NilLit | Token::RParen | Token::RBracket
            ),
            _ => false,
        }
    }

    /// X-0030: refuse a keyword `or` / `and` / `not` wherever this parser's
    /// reading can differ from Ruby's. Ruby gives `or` / `and` equal
    /// precedence (left-associative) below `=`, `?:`, `||` and `&&`, and
    /// `not` an operand that runs up to the next `or` / `and`; this parser
    /// reads them as `||` / `&&` / `!` at their levels. Scanned over the
    /// tokens [start, end) of one statement-level expression, per
    /// parenthesis/bracket group, a `,` starting a new group:
    ///   - R1 (strict, an assignment right-hand side): an `or` / `and` at
    ///     depth 0 (`x = a or b` is `(x = a) or b` in Ruby);
    ///   - R2: an `and` to the right of an `or` (`b or d and e` is
    ///     `(b or d) and e`);
    ///   - R3: an `or` / `and` beside `||`, `&&` or `?`, reported at the
    ///     group's first keyword (`b || d and e`, `b or d ? e : f`);
    ///   - R4: a `not` followed in its group by `||`, `&&` or `?` before the
    ///     next `or` / `and` (`not b || d` is `not (b || d)`).
    /// And, because Ruby itself gives a SyntaxError:
    ///   - R5: an `or` / `and` directly in call parentheses (`f(b or d)`; not
    ///     `f (b or d)`), in `[...]`, or in a `return` value;
    ///   - R6: a `not` right after `||`, `&&`, `?`, `:`, `,` or the `[` of an
    ///     array literal, unless `(` touches it (`b || not(d)` is Ruby);
    ///   - R7: a second `==` / `!=` in one comparison (`b == d == e`).
    /// And, because Ruby reads `not(x) == y` as `(!x) == y`:
    ///   - R8: a `not` whose `(` touches it, when an operator follows the
    ///     matching `)`.
    /// The earliest offending token is reported with the X-0029 sentence.
    fn check_keyword_mix(&mut self, start: usize, end: usize, strict: bool) {
        let mut best: Option<usize> = None;
        let take = |best: &mut Option<usize>, i: Option<usize>| {
            if let Some(i) = i {
                if best.map_or(true, |b| i < b) {
                    *best = Some(i);
                }
            }
        };
        let judge = |best: &mut Option<usize>, g: &RbKwGroup| {
            if g.strict || g.saw_sym {
                take(best, g.first_kw);
            }
            take(best, g.and_after_or);
            take(best, g.not_hit);
        };
        let mut stack = vec![RbKwGroup::new(strict)];
        let mut i = start;
        while i < end && i < self.tokens.len() {
            match self.tokens[i] {
                Token::LParen => {
                    let before = i.checked_sub(1).map(|p| &self.tokens[p]);
                    let mut g = RbKwGroup::new(
                        matches!(before, Some(Token::Ident(name)) if self.paren_touches(i, name.len())),
                    );
                    if before == Some(&Token::Not) && self.paren_touches(i, "not".len()) {
                        g.not_at = Some(i - 1);
                    }
                    stack.push(g);
                }
                Token::LBracket => stack.push(RbKwGroup::new(true)),
                Token::RParen | Token::RBracket => {
                    if stack.len() > 1 {
                        let g = stack.pop().unwrap();
                        judge(&mut best, &g);
                        let ends_operand = matches!(
                            self.tokens.get(i + 1),
                            Some(
                                Token::RParen | Token::RBracket | Token::Comma | Token::Or | Token::And
                                    | Token::OrOr | Token::AndAnd | Token::Question | Token::Colon
                            )
                        );
                        if i + 1 < end && !ends_operand {
                            take(&mut best, g.not_at);
                        }
                    }
                }
                Token::Comma => {
                    let g = *stack.last().unwrap();
                    judge(&mut best, &g);
                    *stack.last_mut().unwrap() = RbKwGroup::new(g.strict);
                }
                Token::EqEq | Token::NotEq => {
                    let g = stack.last_mut().unwrap();
                    if g.saw_eq {
                        take(&mut best, Some(i));
                    }
                    g.saw_eq = true;
                }
                Token::Colon => stack.last_mut().unwrap().saw_eq = false,
                Token::Or | Token::And => {
                    let g = stack.last_mut().unwrap();
                    if g.first_kw.is_none() {
                        g.first_kw = Some(i);
                    }
                    if self.tokens[i] == Token::Or {
                        g.saw_or = true;
                    } else if g.saw_or && g.and_after_or.is_none() {
                        g.and_after_or = Some(i);
                    }
                    g.pending_not = None;
                    g.saw_eq = false;
                }
                Token::Not => {
                    let g = stack.last_mut().unwrap();
                    if g.pending_not.is_none() {
                        g.pending_not = Some(i);
                    }
                    if self.not_needs_parens(i) && !self.paren_touches(i + 1, "not".len()) {
                        take(&mut best, Some(i));
                    }
                }
                Token::OrOr | Token::AndAnd | Token::Question => {
                    let g = stack.last_mut().unwrap();
                    g.saw_sym = true;
                    g.saw_eq = false;
                    if g.pending_not.is_some() && g.not_hit.is_none() {
                        g.not_hit = g.pending_not;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        while let Some(g) = stack.pop() {
            judge(&mut best, &g);
        }
        if let Some(at) = best {
            let (line, col) = self.pos_at(at);
            let text = rb_token_text(self.tokens.get(at).unwrap_or(&Token::Eof));
            self.errors.push(format!(
                "{}:{}:{}: {}",
                self.file,
                line,
                col - 1,
                unsupported_statement_message(&text)
            ));
        }
    }

    /// Ruby ternary: `condition ? consequent : alternate`
    fn parse_ternary(&mut self) -> Expression {
        let expr = self.parse_or();

        if *self.peek() == Token::Question {
            self.advance(); // '?'
            let consequent = self.parse_expression();
            self.expect(&Token::Colon);
            let alternate = self.parse_expression();
            Expression::TernaryExpr {
                condition: Box::new(expr),
                consequent: Box::new(consequent),
                alternate: Box::new(alternate),
            }
        } else {
            expr
        }
    }

    fn parse_or(&mut self) -> Expression {
        let start = self.loc();
        let mut left = self.parse_and();
        let mut dt = DepthTracker::new();
        while *self.peek() == Token::Or || *self.peek() == Token::OrOr {
            if *self.peek() == Token::Or {
                self.note_cmd_assert_keyword();
            }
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
        let mut left = self.parse_not();
        let mut dt = DepthTracker::new();
        while *self.peek() == Token::And || *self.peek() == Token::AndAnd {
            if *self.peek() == Token::And {
                self.note_cmd_assert_keyword();
            }
            self.advance();
            let right = self.parse_not();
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

    fn parse_not(&mut self) -> Expression {
        let op_loc = self.loc();
        // F-0133: only the keyword `not` binds below `==`/`<`. `!` binds
        // tighter than every binary operator (`!a == b` is `(!a) == b` in
        // Ruby), so it is parsed in parse_unary.
        if *self.peek() == Token::Not {
            self.advance();
            let operand = self.nested(zero(), |p| p.parse_not());
            Expression::UnaryExpr {
                operand_type: Default::default(),
                op: UnaryOp::Not,
                operand: Box::new(operand),
                source_location: Some(op_loc.clone()),
            }
        } else {
            self.parse_bit_or()
        }
    }

    /// F-0296: refuse `expr` at the operator the parser is on.
    fn refuse_precedence(&mut self, expr: &str) {
        let (line, col) = self.pos_at(self.pos);
        self.errors.push(format!(
            "{}:{}:{}: {}",
            self.file,
            line,
            col - 1,
            host_precedence_message(".runar.rb", "Ruby", expr)
        ));
    }

    fn parse_bit_or(&mut self) -> Expression {
        let start = self.loc();
        let mut left = self.parse_bit_xor();
        let mut dt = DepthTracker::new();
        while *self.peek() == Token::BitOr {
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
        let at = self.pos;
        let mut left = self.parse_bit_and();
        // F-0296: Ruby gives `|` and `^` one level, so `a | b ^ c` is `(a | b) ^ c`
        // there and `a | (b ^ c)` here. Refused; `a ^ b | c` reads the same in both.
        if *self.peek() == Token::BitXor && self.tokens.get(at.wrapping_sub(1)) == Some(&Token::BitOr) {
            self.refuse_precedence("a | b ^ c");
        }
        let mut dt = DepthTracker::new();
        while *self.peek() == Token::BitXor {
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
        while *self.peek() == Token::BitAnd {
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
                Token::LShift => {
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
                Token::RShift => {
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
            _ => self.parse_power(),
        }
    }

    /// `**` is right-associative and maps to pow() call.
    fn parse_power(&mut self) -> Expression {
        let at = self.pos;
        let base = self.parse_postfix();
        // F-0296: Ruby binds `~` tighter than `**`; this parser does not.
        if *self.peek() == Token::DoubleStar && self.tokens.get(at.wrapping_sub(1)) == Some(&Token::Tilde) {
            self.refuse_precedence("~a ** b");
        }

        if *self.peek() == Token::DoubleStar {
            self.advance();
            // right-recursive for right-associativity; F-213: +1.
            let exp = self.nested(zero(), |p| p.parse_power());
            Expression::CallExpr {
                callee: Box::new(Expression::Identifier {
                    name: "pow".to_string(),
                    source_location: None,
                }),
                args: vec![base, exp],
                asm_return_type: None,
            }
        } else {
            base
        }
    }

    fn parse_postfix(&mut self) -> Expression {
        let expr = self.parse_primary();
        self.parse_postfix_from(expr)
    }

    /// Parse postfix operations (method calls, property access, indexing) from a given expression.
    fn parse_postfix_from(&mut self, mut expr: Expression) -> Expression {
        let mut dt = DepthTracker::new();
        loop {
            match self.peek().clone() {
                Token::Dot => {
                    self.advance(); // '.'
                    let raw_prop = self.expect_ident();
                    let prop = map_builtin_name(&raw_prop);

                    // Check if it's a method call
                    if *self.peek() == Token::LParen {
                        let args = self.parse_call_args();
                        // F-213: the member node, then the call around it.
                        let arg_refs: Vec<&Expression> = args.iter().collect();
                        if !self.grow(&mut dt, &expr, &[]) || !self.grow(&mut dt, &expr, &arg_refs) { break; }
                        // Handle property_access.method(...)
                        if matches!(&expr, Expression::Identifier { name, .. } if name == "this") {
                            expr = Expression::CallExpr {
                                callee: Box::new(Expression::MemberExpr {
                                    object: Box::new(Expression::Identifier {
                                        name: "this".to_string(),
                                        source_location: None,
                                    }),
                                    property: prop,
                                }),
                                args,
                                asm_return_type: None,
                            };
                        } else {
                            expr = Expression::CallExpr {
                                callee: Box::new(Expression::MemberExpr {
                                    object: Box::new(expr),
                                    property: prop,
                                }),
                                args,
                                asm_return_type: None,
                            };
                        }
                    } else {
                        // Property access
                        // F-0254: `@x` is the contract property; `this` is an ordinary
                        // name in Ruby and is never folded into the receiver.
                        if !self.grow(&mut dt, &expr, &[]) { break; }
                        expr = Expression::MemberExpr {
                            object: Box::new(expr),
                            property: prop,
                        };
                    }
                }
                Token::LParen => {
                    let args = self.parse_call_args();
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
                _ => break,
            }
        }

        expr
    }

    fn parse_primary(&mut self) -> Expression {
        let lit_loc = self.loc(); // N-449: the literal's position, before it is consumed
        match self.advance() {
            Token::NumberLit(v) => Expression::BigIntLiteral { value: v },
            Token::TrueLit => Expression::BoolLiteral { value: true },
            Token::FalseLit => Expression::BoolLiteral { value: false },
            Token::NilLit => {
                // N-416: `nil` is not a Rúnar value; refused, never read as 0.
                self.errors.push("'nil' is not a Rúnar value (use a number, true, false or a hex string)".to_string());
                Expression::BigIntLiteral { value: BigInt::from(0) }
            }
            Token::HexStringLit(v) => Expression::ByteStringLiteral { value: v, source_location: Some(lit_loc) },
            Token::StringLit(v) => Expression::ByteStringLiteral { value: v, source_location: Some(lit_loc) },
            Token::Ivar(name) => {
                // @var -> property access
                let prop_name = snake_to_camel(&name);
                Expression::PropertyAccess {
                    property: prop_name,
                    source_location: None,
                }
            }
            Token::Ident(name) => {
                let mapped = map_builtin_name(&name);
                Expression::Identifier { name: mapped, source_location: Some(lit_loc) }
            }
            Token::Assert => {
                // assert used as expression (unusual but handle it)
                Expression::Identifier {
                    name: "assert".to_string(),
                    source_location: None,
                }
            }
            Token::Super => {
                Expression::Identifier {
                    name: "super".to_string(),
                    source_location: None,
                }
            }
            Token::LParen => {
                let expr = self.parse_expression();
                self.expect(&Token::RParen);
                expr
            }
            Token::LBracket => {
                // Array literal: [elem, ...]
                let mut elements = Vec::new();
                while *self.peek() != Token::RBracket && *self.peek() != Token::Eof {
                    elements.push(self.parse_expression());
                    if !self.match_tok(&Token::Comma) {
                        break;
                    }
                }
                self.expect(&Token::RBracket);
                Expression::ArrayLiteral { elements }
            }
            other => {
                self.errors
                    .push(format!("Unexpected token in expression: {:?}", other));
                Expression::BigIntLiteral { value: BigInt::from(0) }
            }
        }
    }

    fn parse_call_args(&mut self) -> Vec<Expression> {
        self.expect(&Token::LParen);
        let mut args = Vec::new();
        while *self.peek() != Token::RParen && *self.peek() != Token::Eof {
            args.push(self.parse_expression());
            if !self.match_tok(&Token::Comma) {
                break;
            }
        }
        self.expect(&Token::RParen);
        args
    }
}

// ---------------------------------------------------------------------------
// Constructor builder
// ---------------------------------------------------------------------------

fn build_constructor(properties: &[PropertyNode], file: &str) -> MethodNode {
    // Properties with initializers do not need constructor parameters.
    let required_props: Vec<&PropertyNode> =
        properties.iter().filter(|p| p.initializer.is_none()).collect();

    let params: Vec<ParamNode> = required_props
        .iter()
        .map(|p| ParamNode {
            name: p.name.clone(),
            param_type: p.prop_type.clone(),
        })
        .collect();

    let mut body: Vec<Statement> = Vec::new();

    // super(...) call
    let super_args: Vec<Expression> = required_props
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
        source_location: SourceLocation {
            file: file.to_string(),
            line: 1,
            column: 0,
        },
    });

    // this.x = x for each required property
    for p in &required_props {
        body.push(Statement::Assignment {
            target: Expression::PropertyAccess {
                property: p.name.clone(),
                source_location: None,
            },
            value: Expression::Identifier {
                name: p.name.clone(),
                source_location: None,
            },
            source_location: SourceLocation {
                file: file.to_string(),
                line: 1,
                column: 0,
            },
        });
    }

    MethodNode {
        return_type: None,
        name: "constructor".to_string(),
        params,
        body,
        visibility: Visibility::Public,
        source_location: SourceLocation {
            file: file.to_string(),
            line: 1,
            column: 0,
        },
        sighash_type: None,
        binding_variant: None,
    }
}

/// Placeholder expression returned by a parse cut short by the F-213 limit.
fn zero() -> Expression {
    Expression::BigIntLiteral { value: BigInt::from(0) }
}

// ---------------------------------------------------------------------------
// Bare method call rewriter
// ---------------------------------------------------------------------------

/// Rewrite bare function calls to declared contract methods as `this.method()` calls.
/// In Ruby, `compute_threshold(a, b)` is equivalent to `self.compute_threshold(a, b)`.
fn rewrite_bare_method_calls(stmts: &mut [Statement], method_names: &std::collections::HashSet<String>) {
    for stmt in stmts.iter_mut() {
        rewrite_stmt(stmt, method_names);
    }
}

fn rewrite_expr(expr: &mut Expression, method_names: &std::collections::HashSet<String>) {
    match expr {
        Expression::CallExpr { callee, args, .. } => {
            for arg in args.iter_mut() {
                rewrite_expr(arg, method_names);
            }
            if let Expression::Identifier { name, .. } = callee.as_ref() {
                if method_names.contains(name) {
                    *callee = Box::new(Expression::PropertyAccess { property: name.clone(), source_location: None });
                }
            } else {
                rewrite_expr(callee.as_mut(), method_names);
            }
        }
        Expression::BinaryExpr { left, right, .. } => {
            rewrite_expr(left.as_mut(), method_names);
            rewrite_expr(right.as_mut(), method_names);
        }
        Expression::UnaryExpr { operand, .. } => {
            rewrite_expr(operand.as_mut(), method_names);
        }
        Expression::TernaryExpr { condition, consequent, alternate } => {
            rewrite_expr(condition.as_mut(), method_names);
            rewrite_expr(consequent.as_mut(), method_names);
            rewrite_expr(alternate.as_mut(), method_names);
        }
        _ => {}
    }
}

fn rewrite_stmt(stmt: &mut Statement, method_names: &std::collections::HashSet<String>) {
    match stmt {
        Statement::ExpressionStatement { expression, .. } => {
            rewrite_expr(expression, method_names);
        }
        Statement::VariableDecl { init, .. } => {
            rewrite_expr(init, method_names);
        }
        Statement::Assignment { value, .. } => {
            rewrite_expr(value, method_names);
        }
        Statement::ReturnStatement { value, .. } => {
            if let Some(v) = value {
                rewrite_expr(v, method_names);
            }
        }
        Statement::IfStatement { condition, then_branch, else_branch, .. } => {
            rewrite_expr(condition, method_names);
            rewrite_bare_method_calls(then_branch, method_names);
            if let Some(else_stmts) = else_branch {
                rewrite_bare_method_calls(else_stmts, method_names);
            }
        }
        Statement::ForStatement { body, .. } => {
            rewrite_bare_method_calls(body, method_names);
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
        assert_eq!(snake_to_camel("pub_key_hash"), "pubKeyHash");
    }

    #[test]
    fn test_builtin_name_mapping() {
        assert_eq!(map_builtin_name("check_sig"), "checkSig");
        assert_eq!(map_builtin_name("hash160"), "hash160");
        assert_eq!(map_builtin_name("verify_wots"), "verifyWOTS");
        assert_eq!(
            map_builtin_name("verify_slh_dsa_sha2_128s"),
            "verifySLHDSA_SHA2_128s"
        );
        assert_eq!(map_builtin_name("ec_add"), "ecAdd");
        assert_eq!(map_builtin_name("add_output"), "addOutput");
        assert_eq!(map_builtin_name("abs"), "abs");
        assert_eq!(map_builtin_name("some_func"), "someFunc");
    }

    #[test]
    fn test_parse_simple_ruby_contract() {
        let source = r#"
require 'runar'

class P2PKH < Runar::SmartContract
  prop :pub_key_hash, Addr

  def initialize(pub_key_hash)
    super(pub_key_hash)
    @pub_key_hash = pub_key_hash
  end

  runar_public sig: Sig, pub_key: PubKey
  def unlock(sig, pub_key)
    assert hash160(pub_key) == @pub_key_hash
    assert check_sig(sig, pub_key)
  end
end
"#;

        let result = parse_ruby(source, Some("P2PKH.runar.rb"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        assert_eq!(contract.name, "P2PKH");
        assert_eq!(contract.parent_class, "SmartContract");
        assert_eq!(contract.properties.len(), 1);
        assert_eq!(contract.properties[0].name, "pubKeyHash");
        assert!(contract.properties[0].readonly);
        assert_eq!(contract.methods.len(), 1);
        assert_eq!(contract.methods[0].name, "unlock");
        assert_eq!(contract.methods[0].visibility, Visibility::Public);
        assert_eq!(contract.methods[0].params.len(), 2);
        assert_eq!(contract.methods[0].params[0].name, "sig");
        assert_eq!(contract.methods[0].params[1].name, "pubKey");
    }

    #[test]
    fn test_parse_stateful_ruby_contract() {
        let source = r#"
require 'runar'

class Counter < Runar::StatefulSmartContract
  prop :count, Bigint

  def initialize(count)
    super(count)
    @count = count
  end

  runar_public
  def increment
    @count += 1
  end

  runar_public
  def decrement
    assert @count > 0
    @count -= 1
  end
end
"#;

        let result = parse_ruby(source, Some("Counter.runar.rb"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        assert_eq!(contract.name, "Counter");
        assert_eq!(contract.parent_class, "StatefulSmartContract");
        assert_eq!(contract.properties.len(), 1);
        assert_eq!(contract.properties[0].name, "count");
        assert!(!contract.properties[0].readonly);
        assert_eq!(contract.methods.len(), 2);
        assert_eq!(contract.methods[0].name, "increment");
        assert_eq!(contract.methods[0].visibility, Visibility::Public);
        assert_eq!(contract.methods[1].name, "decrement");
        assert_eq!(contract.methods[1].visibility, Visibility::Public);
    }

    #[test]
    fn test_parse_readonly_property() {
        let source = r#"
require 'runar'

class Token < Runar::StatefulSmartContract
  prop :owner, PubKey
  prop :balance, Bigint
  prop :token_id, ByteString, readonly: true

  def initialize(owner, balance, token_id)
    super(owner, balance, token_id)
    @owner = owner
    @balance = balance
    @token_id = token_id
  end

  runar_public sig: Sig, to: PubKey, amount: Bigint, output_satoshis: Bigint
  def transfer(sig, to, amount, output_satoshis)
    assert check_sig(sig, @owner)
    assert amount > 0
    assert amount <= @balance
    add_output(output_satoshis, to, amount)
    add_output(output_satoshis, @owner, @balance - amount)
  end
end
"#;

        let result = parse_ruby(source, Some("Token.runar.rb"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        assert_eq!(contract.name, "Token");
        assert_eq!(contract.properties.len(), 3);
        assert!(!contract.properties[0].readonly); // owner
        assert!(!contract.properties[1].readonly); // balance
        assert!(contract.properties[2].readonly);  // token_id
        assert_eq!(contract.methods.len(), 1);
        assert_eq!(contract.methods[0].name, "transfer");
        assert_eq!(contract.methods[0].params.len(), 4);
    }

    // F-206: 'Bool' must alias to boolean exactly like 'Boolean' does. The
    // native Ruby tier's own reference parser (parser_ruby.rb) already maps
    // both spellings; this tier's map_rb_type only had 'Boolean'.
    #[test]
    fn test_parse_bool_type_alias() {
        let source = r#"
require 'runar'

class Flag < Runar::SmartContract
  prop :flag, Bool

  runar_public
  def check
    assert @flag
  end
end
"#;

        let result = parse_ruby(source, Some("Flag.runar.rb"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        assert_eq!(contract.properties.len(), 1);
        match &contract.properties[0].prop_type {
            TypeNode::Primitive(PrimitiveTypeName::Boolean) => {}
            other => panic!("expected 'Bool' to map to Primitive(Boolean), got {:?}", other),
        }
    }

    #[test]
    fn test_parse_for_loop_exclusive() {
        let source = r#"
require 'runar'

class BoundedLoop < Runar::SmartContract
  prop :expected_sum, Bigint

  runar_public n: Bigint
  def verify(n)
    total = 0
    for i in 0...n do
      total += i
    end
    assert total == @expected_sum
  end
end
"#;

        let result = parse_ruby(source, Some("BoundedLoop.runar.rb"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        assert_eq!(contract.methods.len(), 1);
        // The for loop should be present in the body
        let body = &contract.methods[0].body;
        assert!(body.len() >= 3); // total = 0, for loop, assert
    }

    #[test]
    fn test_parse_for_loop_inclusive() {
        let source = r#"
require 'runar'

class InclusiveLoop < Runar::SmartContract
  prop :expected_sum, Bigint

  runar_public n: Bigint
  def verify(n)
    total = 0
    for i in 0..n
      total += i
    end
    assert total == @expected_sum
  end
end
"#;

        let result = parse_ruby(source, Some("InclusiveLoop.runar.rb"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        assert_eq!(contract.methods.len(), 1);
    }

    #[test]
    fn test_parse_if_elsif_else() {
        let source = r#"
require 'runar'

class Branching < Runar::SmartContract
  prop :value, Bigint

  runar_public x: Bigint
  def check(x)
    if x > 10
      assert @value == 1
    elsif x > 5
      assert @value == 2
    else
      assert @value == 3
    end
  end
end
"#;

        let result = parse_ruby(source, Some("Branching.runar.rb"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        assert_eq!(contract.methods.len(), 1);
    }

    #[test]
    fn test_parse_unless_statement() {
        let source = r#"
require 'runar'

class Checker < Runar::SmartContract
  prop :value, Bigint

  runar_public
  def check
    unless @value == 0
      assert @value > 0
    end
  end
end
"#;

        let result = parse_ruby(source, Some("Checker.runar.rb"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        assert_eq!(contract.methods.len(), 1);
    }

    #[test]
    fn test_parse_power_operator() {
        let source = r#"
require 'runar'

class Power < Runar::SmartContract
  prop :expected, Bigint

  runar_public x: Bigint, y: Bigint
  def verify(x, y)
    assert x ** y == @expected
  end
end
"#;

        let result = parse_ruby(source, Some("Power.runar.rb"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
    }

    #[test]
    fn test_parse_auto_generated_constructor() {
        let source = r#"
require 'runar'

class Simple < Runar::SmartContract
  prop :value, Bigint

  runar_public x: Bigint
  def verify(x)
    assert x == @value
  end
end
"#;

        let result = parse_ruby(source, Some("Simple.runar.rb"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        // Constructor should be auto-generated
        assert_eq!(contract.constructor.name, "constructor");
        assert_eq!(contract.constructor.params.len(), 1);
        assert_eq!(contract.constructor.params[0].name, "value");
    }

    #[test]
    fn test_parse_parent_class_without_runar_prefix() {
        let source = r#"
require 'runar'

class Simple < SmartContract
  prop :value, Bigint

  runar_public x: Bigint
  def verify(x)
    assert x == @value
  end
end
"#;

        let result = parse_ruby(source, Some("Simple.runar.rb"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        assert_eq!(contract.parent_class, "SmartContract");
    }

    #[test]
    fn test_parse_hex_string_literal() {
        let source = r#"
require 'runar'

class HexTest < Runar::SmartContract
  prop :data, ByteString

  runar_public
  def verify
    assert @data == 'deadbeef'
  end
end
"#;

        let result = parse_ruby(source, Some("HexTest.runar.rb"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
    }

    #[test]
    fn test_parse_private_method_with_params() {
        let source = r#"
require 'runar'

class WithHelper < Runar::SmartContract
  prop :value, Bigint

  params x: Bigint
  def helper(x)
    return x + 1
  end

  runar_public n: Bigint
  def verify(n)
    result = helper(n)
    assert result == @value
  end
end
"#;

        let result = parse_ruby(source, Some("WithHelper.runar.rb"));
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        let contract = result.contract.unwrap();
        assert_eq!(contract.methods.len(), 2);
        assert_eq!(contract.methods[0].name, "helper");
        assert_eq!(contract.methods[0].visibility, Visibility::Private);
        assert_eq!(contract.methods[1].name, "verify");
        assert_eq!(contract.methods[1].visibility, Visibility::Public);
    }

    // F-0133: Ruby binds `!` tighter than `==` (`!a == b` is `(!a) == b`), only
    // the keyword `not` sits below `==`, and `x!=y` lexes as `x != y`. The
    // parser used to read `!a == b` as `!(a == b)` and lex `x!=y` as `x!` `=`
    // `y`. Cross-tier bytes are checked in
    // conformance/runner/__tests__/f0133-ruby-bang-precedence.test.ts.
    fn f0133_assert_arg(body: &str) -> Expression {
        let source = format!(
            "class Bang < Runar::SmartContract\n  prop :k, Bigint\n  def initialize(k)\n    super(k)\n    @k = k\n  end\n  runar_public a: Boolean, b: Boolean, x: Bigint, y: Bigint\n  def check(a, b, x, y)\n{}\n  end\nend\n",
            body
        );
        let result = parse_ruby(&source, Some("Bang.runar.rb"));
        assert!(result.errors.is_empty(), "{:?}: errors: {:?}", body, result.errors);
        let contract = result.contract.unwrap();
        let check = contract.methods.iter().find(|m| m.name == "check").unwrap();
        match &check.body[0] {
            Statement::ExpressionStatement { expression: Expression::CallExpr { args, .. }, .. } => args[0].clone(),
            other => panic!("{:?}: unexpected statement {:?}", body, other),
        }
    }

    fn f0133_ident(e: &Expression) -> &str {
        match e {
            Expression::Identifier { name, .. } => name,
            other => panic!("want identifier, got {:?}", other),
        }
    }

    #[test]
    fn test_bang_binds_tighter_than_eq_f0133() {
        match f0133_assert_arg("    assert !a == b") {
            Expression::BinaryExpr { op: BinaryOp::StrictEq, left, right, .. } => {
                match *left {
                    Expression::UnaryExpr { op: UnaryOp::Not, ref operand, .. } => assert_eq!(f0133_ident(operand), "a"),
                    ref other => panic!("want left (!a), got {:?}", other),
                }
                assert_eq!(f0133_ident(&right), "b");
            }
            other => panic!("`!a == b`: want (!a) === b, got {:?}", other),
        }
    }

    #[test]
    fn test_tight_not_equal_lexes_f0133() {
        match f0133_assert_arg("    assert x!=y") {
            Expression::BinaryExpr { op: BinaryOp::StrictNe, left, right, .. } => {
                assert_eq!(f0133_ident(&left), "x");
                assert_eq!(f0133_ident(&right), "y");
            }
            other => panic!("`x!=y`: want x !== y, got {:?}", other),
        }
    }

    #[test]
    fn test_not_keyword_stays_low_f0133() {
        match f0133_assert_arg("    assert not a == b") {
            Expression::UnaryExpr { op: UnaryOp::Not, operand, .. } => {
                assert!(matches!(*operand, Expression::BinaryExpr { op: BinaryOp::StrictEq, .. }), "got {:?}", operand);
            }
            other => panic!("`not a == b`: want !(a === b), got {:?}", other),
        }
    }
}

/// N-511: the trailing expression statement of a Ruby private helper becomes
/// an explicit return, recursively through the arms of a trailing if/else
/// when `into_arms`. The return keeps the expression statement's own source
/// location, so the lowered ANF is unchanged.
fn promote_tail_returns(stmts: &mut [Statement], into_arms: bool) {
    let Some(last) = stmts.last_mut() else { return };
    match last {
        Statement::ExpressionStatement { expression, source_location } => {
            *last = Statement::ReturnStatement {
                value: Some(expression.clone()),
                source_location: source_location.clone(),
            };
        }
        Statement::IfStatement { then_branch, else_branch: Some(else_branch), .. } if into_arms => {
            promote_tail_returns(then_branch, true);
            promote_tail_returns(else_branch, true);
        }
        _ => {}
    }
}

/// N-511: whether a `return <value>` appears anywhere in the list.
fn has_value_return(stmts: &[Statement]) -> bool {
    stmts.iter().any(|s| match s {
        Statement::ReturnStatement { value, .. } => value.is_some(),
        Statement::IfStatement { then_branch, else_branch, .. } => {
            has_value_return(then_branch) || else_branch.as_deref().is_some_and(has_value_return)
        }
        Statement::ForStatement { body, .. } => has_value_return(body),
        _ => false,
    })
}
