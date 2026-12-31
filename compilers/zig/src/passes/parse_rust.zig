//! Pass 1 (Rust DSL frontend): Hand-written tokenizer + recursive descent parser for .runar.rs files.
//!
//! Parses Rust macro-style contract syntax into the Runar IR ContractNode.
//!
//! Syntax conventions:
//!   - `use runar::prelude::*;` at top (skipped)
//!   - `#[runar::contract]` or `#[runar::stateful_contract]` attribute on struct
//!   - `struct Name { field: Type, ... }` declares properties
//!   - `#[readonly]` attribute makes fields readonly
//!   - plain `impl Name { ... }` block contains methods (no attribute required)
//!   - `pub fn method(&self, params) { ... }` for public spending entry points
//!   - `fn method(&self, params) { ... }` for private helpers
//!   - `self.field` maps to `this.camelCaseField` (snake_case → camelCase)
//!   - `assert!(expr)` maps to assert statement
//!   - `assert_eq!(a, b)` maps to `assert(a === b)`
//!   - `==` maps to `===`, `!=` maps to `!==`
//!   - `let [mut] name: Type = expr;` for variable declarations
//!   - `if cond { ... } else { ... }` (no parens)
//!   - `for i in 0..n { ... }` for range loops
//!   - `fn init(&mut self) { ... }` method is extracted as property initializers
//!   - `fn new(params) -> Self { Self { field: value, ... } }` for constructor
//!   - Type mappings: i128/Bigint/Int → bigint, bool/Bool → boolean, ByteString → ByteString (`Vec<u8>` is refused)

const std = @import("std");
const lex_diag = @import("lex_diag.zig");
const int_literal = @import("int_literal.zig");
const const_reassign = @import("const_reassign.zig");
const types = @import("../ir/types.zig");
const loop_condition = @import("loop_condition.zig");
const constructor_writes = @import("constructor_writes.zig");
const operand_loc = @import("operand_loc.zig");
const tail_return = @import("tail_return.zig");
const identifier_collision = @import("identifier_collision.zig");

const Allocator = std.mem.Allocator;
const input_limits = @import("../frontend/input_limits.zig");
const sighash_directive = @import("../frontend/sighash_directive.zig");

/// D10 — the diagnostic every tier shares. A `tx_preimage` field is the
/// implicit preimage of a stateful contract; in a contract that resolves to
/// stateless nothing checks it against the spending transaction.
pub const STATELESS_TX_PREIMAGE_MESSAGE = "a stateless contract cannot declare tx_preimage: nothing checks it against the spending transaction, so every field read from it is unverified; use #[runar::stateful_contract], or take the preimage as a method parameter and assert!(check_preimage(&preimage))";
const Expression = types.Expression;
const Statement = types.Statement;
const ContractNode = types.ContractNode;
const ConstructorNode = types.ConstructorNode;
const PropertyNode = types.PropertyNode;
const MethodNode = types.MethodNode;
const ParamNode = types.ParamNode;
const TypeNode = types.TypeNode;
const RunarType = types.RunarType;
const PrimitiveTypeName = types.PrimitiveTypeName;
const ParentClass = types.ParentClass;
const BinaryOp = types.BinaryOp;
const UnaryOp = types.UnaryOp;
const BinOperator = types.BinOperator;
const UnaryOperator = types.UnaryOperator;
const CallExpr = types.CallExpr;
const MethodCall = types.MethodCall;
const PropertyAccess = types.PropertyAccess;
const IndexAccess = types.IndexAccess;
const ConstDecl = types.ConstDecl;
const LetDecl = types.LetDecl;
const Assign = types.Assign;
const IfStmt = types.IfStmt;
const ForStmt = types.ForStmt;
const AssertStmt = types.AssertStmt;
const AssignmentNode = types.AssignmentNode;
const Ternary = types.Ternary;
const IncrementExpr = types.IncrementExpr;
const DecrementExpr = types.DecrementExpr;

// ============================================================================
// Public API
// ============================================================================

pub const ParseResult = struct {
    contract: ?ContractNode,
    errors: [][]const u8,
};

pub fn parseRust(allocator: Allocator, source: []const u8, file_name: []const u8) ParseResult {
    // DoS-bound size guard, enforced at every exported parser entry,
    // not just runPipeline's Pass 0. N-136.
    if (input_limits.sourceSizeGuardErrors(allocator, source)) |errs| {
        return .{ .contract = null, .errors = errs };
    }
    // X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
    if (input_limits.loneCrGuardErrors(allocator, source)) |errs| {
        return .{ .contract = null, .errors = errs };
    }
    var parser = Parser.init(allocator, source, file_name);
    const r = parser.parse();
    // F-213: an over-nested source is refused with the one shared diagnostic,
    // before anything here or downstream recurses over the tree.
    if (input_limits.nestingGuardErrors(allocator, parser.nest_error, r.contract, file_name)) |errs| {
        return .{ .contract = null, .errors = errs };
    }
    // F-011: tokenize the whole source once more so an unterminated literal
    // is reported even where the parser stopped before reaching it.
    var t = Tokenizer.init(source);
    var guard: usize = 0;
    while (guard <= source.len) : (guard += 1) {
        if (t.next().kind == .eof) break;
    }
    const raw_errs = lex_diag.prepend(allocator, lex_diag.prepend(allocator, lex_diag.prepend(allocator, lex_diag.prependUnexpected(allocator, r.errors, file_name, t.unexpected), file_name, lex_diag.UNTERMINATED_STRING_LITERAL, t.unterminated), file_name, lex_diag.UNTERMINATED_BLOCK_COMMENT, t.unterminated_comment), file_name, RAW_STRING_MESSAGE, t.raw_string);
    const lex_errs = lex_diag.prepend(allocator, lex_diag.prepend(allocator, raw_errs, file_name, DECREMENT_MESSAGE, t.decrement), file_name, INCREMENT_MESSAGE, t.increment);
    // N-344: a `let` without `mut` cannot be reassigned.
    const errs = if (r.contract) |c| const_reassign.check(allocator, file_name, c, lex_errs) else lex_errs;
    return .{ .contract = r.contract, .errors = errs };
}

// ============================================================================
// Token Types
// ============================================================================

const TokenKind = enum {
    eof,
    ident,
    number,
    hex_string, // 0x... hex literal or double-quoted string
    lparen,
    rparen,
    lbrace,
    rbrace,
    lbracket,
    rbracket,
    semicolon,
    comma,
    dot,
    dot_dot, // ..
    colon,
    colon_colon, // ::
    hash_bracket, // #[
    arrow, // ->
    assign, // =
    eqeq, // ==
    bang_eq, // !=
    lt,
    lt_eq,
    gt,
    gt_eq,
    plus,
    minus,
    star,
    slash,
    percent,
    bang,
    tilde,
    ampersand,
    pipe,
    caret,
    amp_amp,
    pipe_pipe,
    lshift,
    rshift,
    plus_eq,
    minus_eq,
    star_eq,
    slash_eq,
    percent_eq,
    plus_plus,
    minus_minus,
};

const Token = struct {
    kind: TokenKind,
    text: []const u8,
    line: u32,
    col: u32,
    /// F-026: a number token's literal as written (`text` holds its value).
    raw: []const u8 = "",
    /// F-026: valid only as the operand of a unary minus.
    neg_only: bool = false,
};

// ============================================================================
// Tokenizer
// ============================================================================

/// F-0215 -- every tier's .runar.rs parser emits these verbatim.
const INCREMENT_MESSAGE = "'++' is not supported in .runar.rs source; write x += 1 to increment";
const DECREMENT_MESSAGE = "'--' is not supported in .runar.rs source; write x -= 1 to decrement, or -(-x) to negate twice";
const RAW_STRING_MESSAGE = "raw string literals (r\"...\", br\"...\", cr\"...) are not supported: write an ordinary string";

const Tokenizer = struct {
    source: []const u8,
    /// F-011: the first unterminated quoted literal, if any.
    unterminated: ?lex_diag.Pos = null,
    /// F-0183: the first block comment still open at end of file, if any.
    unterminated_comment: ?lex_diag.Pos = null,
    /// N-214: the first unrecognised character, if any.
    unexpected: ?lex_diag.Unexpected = null,
    /// X-0052: the first raw string literal, if any.
    raw_string: ?lex_diag.Pos = null,
    /// F-0215: the first `++` and the first `--`, refused wherever they stand.
    increment: ?lex_diag.Pos = null,
    decrement: ?lex_diag.Pos = null,
    pos: usize,
    line: u32,
    col: u32,

    fn init(source: []const u8) Tokenizer {
        return .{ .source = source, .pos = 0, .line = 1, .col = 1 };
    }

    fn peek(self: *const Tokenizer) u8 {
        if (self.pos >= self.source.len) return 0;
        return self.source[self.pos];
    }

    fn peekAt(self: *const Tokenizer, offset: usize) u8 {
        const i = self.pos + offset;
        if (i >= self.source.len) return 0;
        return self.source[i];
    }

    fn advance(self: *Tokenizer) u8 {
        if (self.pos >= self.source.len) return 0;
        const c = self.source[self.pos];
        self.pos += 1;
        if (c == '\n') {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        return c;
    }

    fn skipWhitespaceAndComments(self: *Tokenizer) void {
        while (self.pos < self.source.len) {
            const c = self.source[self.pos];
            if (c == ' ' or c == '\t' or c == '\n' or c == '\r') {
                _ = self.advance();
            } else if (c == '/' and self.peekAt(1) == '/') {
                // Line comment (including /// doc comments)
                while (self.pos < self.source.len and self.source[self.pos] != '\n') _ = self.advance();
            } else if (c == '/' and self.peekAt(1) == '*') {
                // F-0183: block comments nest, as in rustc: each `/*` opens a
                // level and each `*/` closes one, so code commented out around an
                // inner comment stays commented out. A comment still open at end
                // of file is recorded and refused, never ended silently.
                const open_line = self.line;
                const open_col = self.col;
                _ = self.advance();
                _ = self.advance();
                var depth: usize = 1;
                while (depth > 0 and self.pos < self.source.len) {
                    if (self.source[self.pos] == '/' and self.peekAt(1) == '*') {
                        _ = self.advance();
                        _ = self.advance();
                        depth += 1;
                    } else if (self.source[self.pos] == '*' and self.peekAt(1) == '/') {
                        _ = self.advance();
                        _ = self.advance();
                        depth -= 1;
                    } else {
                        _ = self.advance();
                    }
                }
                if (depth > 0 and self.unterminated_comment == null) {
                    self.unterminated_comment = .{ .line = open_line, .col = open_col };
                }
            } else break;
        }
    }

    /// N-214: record the first character this surface does not recognise
    /// (its whole UTF-8 sequence, one column; `advance` took its first byte)
    /// and hand it on as a one-character token.
    fn unexpectedChar(self: *Tokenizer, start: usize, sl: u32, sc: u32) Token {
        self.pos = start + lex_diag.charLen(self.source, start);
        const text = self.source[start..self.pos];
        if (self.unexpected == null) self.unexpected = .{ .at = .{ .line = sl, .col = sc }, .text = text };
        return .{ .kind = .ident, .text = text, .line = sl, .col = sc };
    }

    fn next(self: *Tokenizer) Token {
        self.skipWhitespaceAndComments();
        if (self.pos >= self.source.len) return .{ .kind = .eof, .text = "", .line = self.line, .col = self.col };

        const sl = self.line;
        const sc = self.col;
        const start = self.pos;
        const c = self.source[self.pos];

        // Double-quoted string — treated as ByteString literal
        if (c == '"') {
            _ = self.advance();
            // F-011: this literal may span lines, so only end of file leaves
            // it unterminated.
            while (self.pos < self.source.len and self.source[self.pos] != '"') {
                if (self.source[self.pos] == '\\') _ = self.advance();
                _ = self.advance();
            }
            const content_end = self.pos;
            if (self.pos < self.source.len) {
                _ = self.advance();
            } else if (self.unterminated == null) {
                self.unterminated = .{ .line = sl, .col = sc };
            }
            return .{ .kind = .hex_string, .text = self.source[start + 1 .. content_end], .line = sl, .col = sc };
        }

        // Numbers: decimal, hex (0x...)
        if (c >= '0' and c <= '9') {
            if (c == '0' and self.peekAt(1) == 'x') {
                // Hex literal: 0x... (lowercase only, as the TS reference: `0X`
                // is refused as an integer literal)
                _ = self.advance(); // '0'
                _ = self.advance(); // 'x'
                const hex_start = self.pos;
                while (self.pos < self.source.len and isHexDigit(self.source[self.pos])) _ = self.advance();
                // Return just the hex digits (without 0x prefix) as hex_string
                return .{ .kind = .hex_string, .text = self.source[hex_start..self.pos], .line = sl, .col = sc };
            }
            // F-026: the whole glued [0-9A-Za-z_] run is one Rust integer
            // literal (digits, separators and any type suffix), validated whole.
            while (self.pos < self.source.len and int_literal.isNumberContinue(self.source[self.pos])) _ = self.advance();
            const lit_text = self.source[start..self.pos];
            return .{ .kind = .number, .text = lit_text, .raw = lit_text, .line = sl, .col = sc };
        }

        // Identifiers and keywords
        if (isIdentStart(c)) {
            while (self.pos < self.source.len and isIdentChar(self.source[self.pos])) _ = self.advance();
            const text = self.source[start..self.pos];
            // X-0052: a raw string has no escapes, so read as an ordinary string
            // `r"\"` ran on and the text of the next string became code.
            if (std.mem.eql(u8, text, "r") or std.mem.eql(u8, text, "br") or std.mem.eql(u8, text, "cr")) {
                var q = self.pos;
                while (q < self.source.len and self.source[q] == '#') q += 1;
                if (q < self.source.len and self.source[q] == '"' and self.raw_string == null) {
                    self.raw_string = .{ .line = sl, .col = sc };
                }
            }
            // Check for assert! and assert_eq! macro syntax
            if (self.pos < self.source.len and self.source[self.pos] == '!') {
                if (std.mem.eql(u8, text, "assert") or std.mem.eql(u8, text, "assert_eq")) {
                    _ = self.advance(); // consume '!'
                    return .{ .kind = .ident, .text = self.source[start..self.pos], .line = sl, .col = sc };
                }
            }
            return .{ .kind = .ident, .text = text, .line = sl, .col = sc };
        }

        // Operators and punctuation
        _ = self.advance();
        const c2 = self.peek();

        // #[ attribute opener
        if (c == '#' and c2 == '[') {
            _ = self.advance();
            return .{ .kind = .hash_bracket, .text = self.source[start..self.pos], .line = sl, .col = sc };
        }

        // Two-character operators
        const t = self.source[start..self.pos];
        return switch (c) {
            '(' => .{ .kind = .lparen, .text = t, .line = sl, .col = sc },
            ')' => .{ .kind = .rparen, .text = t, .line = sl, .col = sc },
            '{' => .{ .kind = .lbrace, .text = t, .line = sl, .col = sc },
            '}' => .{ .kind = .rbrace, .text = t, .line = sl, .col = sc },
            '[' => .{ .kind = .lbracket, .text = t, .line = sl, .col = sc },
            ']' => .{ .kind = .rbracket, .text = t, .line = sl, .col = sc },
            ';' => .{ .kind = .semicolon, .text = t, .line = sl, .col = sc },
            ',' => .{ .kind = .comma, .text = t, .line = sl, .col = sc },
            '~' => .{ .kind = .tilde, .text = t, .line = sl, .col = sc },
            '^' => .{ .kind = .caret, .text = t, .line = sl, .col = sc },
            '.' => if (c2 == '.') blk: {
                _ = self.advance();
                break :blk .{ .kind = .dot_dot, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .dot, .text = t, .line = sl, .col = sc },
            ':' => if (c2 == ':') blk: {
                _ = self.advance();
                break :blk .{ .kind = .colon_colon, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .colon, .text = t, .line = sl, .col = sc },
            '=' => if (c2 == '=') blk: {
                _ = self.advance();
                break :blk .{ .kind = .eqeq, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .assign, .text = t, .line = sl, .col = sc },
            '!' => if (c2 == '=') blk: {
                _ = self.advance();
                break :blk .{ .kind = .bang_eq, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .bang, .text = t, .line = sl, .col = sc },
            '<' => if (c2 == '=') blk: {
                _ = self.advance();
                break :blk .{ .kind = .lt_eq, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else if (c2 == '<') blk2: {
                _ = self.advance();
                break :blk2 .{ .kind = .lshift, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .lt, .text = t, .line = sl, .col = sc },
            '>' => if (c2 == '=') blk: {
                _ = self.advance();
                break :blk .{ .kind = .gt_eq, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else if (c2 == '>') blk2: {
                _ = self.advance();
                break :blk2 .{ .kind = .rshift, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .gt, .text = t, .line = sl, .col = sc },
            '+' => if (c2 == '=') blk: {
                _ = self.advance();
                break :blk .{ .kind = .plus_eq, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else if (c2 == '+') blk2: {
                _ = self.advance();
                if (self.increment == null) self.increment = .{ .line = sl, .col = sc };
                break :blk2 .{ .kind = .plus_plus, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .plus, .text = t, .line = sl, .col = sc },
            '-' => if (c2 == '=') blk: {
                _ = self.advance();
                break :blk .{ .kind = .minus_eq, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else if (c2 == '-') blk2: {
                _ = self.advance();
                if (self.decrement == null) self.decrement = .{ .line = sl, .col = sc };
                break :blk2 .{ .kind = .minus_minus, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else if (c2 == '>') blk3: {
                _ = self.advance();
                break :blk3 .{ .kind = .arrow, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .minus, .text = t, .line = sl, .col = sc },
            '*' => if (c2 == '=') blk: {
                _ = self.advance();
                break :blk .{ .kind = .star_eq, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .star, .text = t, .line = sl, .col = sc },
            '/' => if (c2 == '=') blk: {
                _ = self.advance();
                break :blk .{ .kind = .slash_eq, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .slash, .text = t, .line = sl, .col = sc },
            '%' => if (c2 == '=') blk: {
                _ = self.advance();
                break :blk .{ .kind = .percent_eq, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .percent, .text = t, .line = sl, .col = sc },
            '&' => if (c2 == '&') blk: {
                _ = self.advance();
                break :blk .{ .kind = .amp_amp, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .ampersand, .text = t, .line = sl, .col = sc },
            '|' => if (c2 == '|') blk: {
                _ = self.advance();
                break :blk .{ .kind = .pipe_pipe, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .pipe, .text = t, .line = sl, .col = sc },
            else => self.unexpectedChar(start, sl, sc),
        };
    }

    fn isIdentStart(c: u8) bool {
        return (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or c == '_';
    }

    fn isIdentChar(c: u8) bool {
        return isIdentStart(c) or (c >= '0' and c <= '9');
    }

    fn isHexDigit(c: u8) bool {
        return (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f') or (c >= 'A' and c <= 'F');
    }
};

// ============================================================================
// Snake-case to camelCase conversion
// ============================================================================

fn snakeToCamel(allocator: Allocator, name: []const u8) []const u8 {
    // If no underscore, return as-is
    if (std.mem.indexOfScalar(u8, name, '_') == null) return name;

    var buf: std.ArrayListUnmanaged(u8) = .empty;
    var capitalize_next = false;
    var first_segment = true;
    for (name) |ch| {
        if (ch == '_') {
            if (!first_segment) {
                capitalize_next = true;
            } else {
                // Leading underscore or empty first segment
                capitalize_next = true;
                first_segment = false;
            }
        } else {
            if (capitalize_next and !first_segment) {
                buf.append(allocator, std.ascii.toUpper(ch)) catch {};
                capitalize_next = false;
            } else {
                buf.append(allocator, ch) catch {};
                capitalize_next = false;
                first_segment = false;
            }
        }
    }
    return buf.items;
}

/// Map Rust-style builtin names to canonical Runar names.
/// Handles special cases that snake_to_camel cannot produce correctly.
fn mapBuiltin(allocator: Allocator, name: []const u8) []const u8 {
    const map = std.StaticStringMap([]const u8).initComptime(.{
        .{ "bool_cast", "bool" },
        .{ "verify_wots", "verifyWOTS" },
        .{ "verify_wots_plus", "verifyWOTSPlus" },
        .{ "verify_slh_dsa_sha2_128s", "verifySLHDSA_SHA2_128s" },
        .{ "verify_slh_dsa_sha2_128f", "verifySLHDSA_SHA2_128f" },
        .{ "verify_slh_dsa_sha2_192s", "verifySLHDSA_SHA2_192s" },
        .{ "verify_slh_dsa_sha2_192f", "verifySLHDSA_SHA2_192f" },
        .{ "verify_slh_dsa_sha2_256s", "verifySLHDSA_SHA2_256s" },
        .{ "verify_slh_dsa_sha2_256f", "verifySLHDSA_SHA2_256f" },
        .{ "bin_2_num", "bin2num" },
        .{ "num_2_bin", "num2bin" },
        // The arbitrary-precision encoder spellings from packages/runar-rs.
        // Mapped here, BEFORE camelisation, so the answer does not depend on
        // this tier's snakeToCamel. Without them the typechecker answers
        // "unknown function" -- a TYPECHECK diagnostic, which --parse-only
        // cannot see. R-RustBigint.
        .{ "bin2num_big", "bin2num" },
        .{ "num2bin_big", "num2bin" },
        .{ "to_byte_string", "toByteString" },
        .{ "verify_ecdsa_p256", "verifyECDSA_P256" },
        .{ "p256_add", "p256Add" },
        .{ "p256_mul", "p256Mul" },
        .{ "p256_mul_gen", "p256MulGen" },
        .{ "p256_negate", "p256Negate" },
        .{ "p256_on_curve", "p256OnCurve" },
        .{ "p256_encode_compressed", "p256EncodeCompressed" },
        .{ "verify_ecdsa_p384", "verifyECDSA_P384" },
        .{ "p384_add", "p384Add" },
        .{ "p384_mul", "p384Mul" },
        .{ "p384_mul_gen", "p384MulGen" },
        .{ "p384_negate", "p384Negate" },
        .{ "p384_on_curve", "p384OnCurve" },
        .{ "p384_encode_compressed", "p384EncodeCompressed" },
    });
    if (map.get(name)) |mapped| return mapped;
    return snakeToCamel(allocator, name);
}

/// Map Rust type names to Runar type names.
fn mapRustType(name: []const u8) []const u8 {
    const tmap = std.StaticStringMap([]const u8).initComptime(.{
        .{ "Bigint", "bigint" },
        // `BigintBig` is packages/runar-rs's num_bigint::BigInt, the wide half
        // of a pair whose narrow half (`Bigint` = i64) REFUSES what it cannot
        // represent. A different Rust runtime type, the same Script primitive:
        // reaching for it must not change one emitted byte. R-RustBigint.
        .{ "BigintBig", "bigint" },
        .{ "Int", "bigint" },
        .{ "i64", "bigint" },
        .{ "i128", "bigint" },
        .{ "Bool", "boolean" },
        .{ "bool", "boolean" },
        .{ "ByteString", "ByteString" },
        .{ "Vec", "ByteString" },
        .{ "String", "ByteString" },
        // N-108: `Sha256Digest` is runar-lang's cross-language spelling of
        // `Sha256` and the Rust DSL surface uses it (`current_hash:
        // Sha256Digest`). The reference tier resolves it here
        // (`01-parse-rust.ts`), as do Python, Ruby and Java; Go, Rust and Zig
        // did not, so the name fell through as a custom type. In Zig that was
        // the loudest failure of the three: there is no validator arm for an
        // unknown property type, so it survived validation and surfaced as
        // `stack lowering error: UnsupportedOperation` — an internal error, not
        // a diagnostic. Gate: conformance/subtype-parity/Sha256DigestAliasRust.
        .{ "Sha256Digest", "Sha256" },
    });
    if (tmap.get(name)) |mapped| return mapped;
    // Pass through Runar primitives: PubKey, Sig, Addr, Sha256, Ripemd160, etc.
    return name;
}

/// Resolve a mapped type name string to a TypeNode.
fn resolveRustTypeName(name: []const u8) TypeNode {
    const mapped = mapRustType(name);
    if (std.mem.eql(u8, mapped, "bigint") or std.mem.eql(u8, mapped, "number")) return .{ .primitive_type = .bigint };
    if (std.mem.eql(u8, mapped, "boolean")) return .{ .primitive_type = .boolean };
    if (std.mem.eql(u8, mapped, "void")) return .{ .primitive_type = .void };
    if (PrimitiveTypeName.fromTsString(mapped)) |ptn| return .{ .primitive_type = ptn };
    return .{ .custom_type = mapped };
}

// ============================================================================
// Parser
// ============================================================================

const Parser = struct {
    allocator: Allocator,
    tokenizer: Tokenizer,
    current: Token,
    /// N-464: the argument locations of the list `parseArgList` returned
    /// last; the caller copies them onto the call node it builds, as
    /// parse_ts.zig does (N-463).
    last_arg_locs: []const ?types.SourceLocation = &.{},
    file_name: []const u8,
    /// N-492: parenthesised-primary positions, for operand locations.
    operand_locs: operand_loc.OperandLocs(Token) = .{},
    errors: std.ArrayListUnmanaged([]const u8),
    nest: input_limits.NestingCounter = .{},
    nest_error: ?[]const u8 = null,
    /// The text of the attribute parsed last, for the exact comparison with a
    /// known attribute and for messages: names, `::` and parentheses, cut off
    /// with ` ...` at anything else. The compact text skips the rest, so
    /// `#[readonly = false]` read as `#[readonly]` (F-0425).
    attr_text: std.ArrayListUnmanaged(u8) = .empty,
    /// Whether `attr_text` is cut off, and whether it ends in a name.
    attr_cut: bool = false,
    attr_after_name: bool = false,
    /// F-026: the text of the one number token a unary minus has just
    /// licensed to be its negation-only minimum (`2147483648`, `128i8`).
    neg_allowed: ?[]const u8 = null,
    /// F-017: declared (spelling, Rúnar name) pairs.
    idents: identifier_collision.DeclaredIdents = .{},

    /// Convert a DECLARED identifier and record it for the F-017 collision
    /// rule (see identifier_collision.zig).
    fn declare(self: *Parser, raw: []const u8) []const u8 {
        return self.idents.declare(self.allocator, raw, snakeToCamel(self.allocator, raw));
    }

    fn init(allocator: Allocator, source: []const u8, file_name: []const u8) Parser {
        var tokenizer = Tokenizer.init(source);
        const first = tokenizer.next();
        var p: Parser = .{ .allocator = allocator, .tokenizer = tokenizer, .current = first, .file_name = file_name, .errors = .empty };
        p.current = p.normalizeNumber(p.current);
        return p;
    }

    /// F-213 measure (A): enter one counted nesting level — a statement, a
    /// full-expression parse, a prefix-unary operand, another self-recursion
    /// or a nested type (see frontend/input_limits.zig). False once the source
    /// is over-nested: the caller then returns without parsing, and must not
    /// call `self.nest.exit()`.
    fn enterNest(self: *Parser) bool {
        if (self.nest.enter()) return true;
        self.refuseNesting();
        return false;
    }

    /// Record the shared F-213 diagnostic (once) and jump to end of input, so
    /// every parse loop winds down; the parse entry then returns that
    /// diagnostic alone. Called again on every later refused `enterNest`, so a
    /// parse that rewinds the token stream after a refusal still ends.
    fn refuseNesting(self: *Parser) void {
        self.nest.exceeded = true;
        if (self.nest_error == null) self.nest_error = input_limits.nestingErrorAt(self.allocator, self.file_name, self.current.line, self.current.col);
        self.tokenizer.pos = self.tokenizer.source.len;
        self.current = self.fetch();
    }

    /// F-213 measure (A): run `f` one counted nesting level deeper — the
    /// prefix-unary operand, ternary-arm, else-if and nested-type recursions.
    fn nestedParse(self: *Parser, comptime T: type, comptime f: fn (*Parser) ?T) ?T {
        if (!self.enterNest()) return null;
        defer self.nest.exit();
        return f(self);
    }

    /// F-213 measure (A) for the nested-type recursions, whose parse functions
    /// return a value rather than an optional: `fallback` stands in for the
    /// refused parse (the whole source is refused anyway).
    fn nestedValue(self: *Parser, comptime T: type, fallback: T, comptime f: anytype, args: anytype) T {
        if (!self.enterNest()) return fallback;
        defer self.nest.exit();
        return @call(.auto, f, .{self} ++ args);
    }

    fn addError(self: *Parser, msg: []const u8) void {
        const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, self.current.line, lex_diag.diagCol(self.current.col), msg }) catch return;
        self.errors.append(self.allocator, f) catch {};
    }

    fn addErrorFmt(self: *Parser, comptime fmt: []const u8, args: anytype) void {
        const msg = std.fmt.allocPrint(self.allocator, fmt, args) catch return;
        const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, self.current.line, lex_diag.diagCol(self.current.col), msg }) catch return;
        self.allocator.free(msg);
        self.errors.append(self.allocator, f) catch {};
    }

    /// Source location of the current token, in the AST's **1-based line /
    /// 1-based column** convention (the same convention `file:line:col`
    /// diagnostics use). `codegen/emit.zig#recordSourceMapping` performs the
    /// single 1-based → 0-based column conversion when it materialises
    /// SourceMapping entries, so do NOT subtract here.
    ///
    /// This tokenizer is 1-based: `Tokenizer.init` starts at `col = 1` and
    /// resets to 1 after each newline.
    fn currentSourceLoc(self: *const Parser) types.SourceLocation {
        return self.tokenSourceLoc(self.current);
    }

    fn tokenSourceLoc(self: *const Parser, tok: Token) types.SourceLocation {
        return .{ .file = self.file_name, .line = tok.line, .column = tok.col };
    }

    fn bump(self: *Parser) Token {
        const prev = self.current;
        self.operand_locs.consumed(prev);
        self.current = self.fetch();
        return prev;
    }

    fn expect(self: *Parser, kind: TokenKind) ?Token {
        if (self.current.kind == kind) return self.bump();
        self.addErrorFmt("expected {s}, got '{s}'", .{ @tagName(kind), self.current.text });
        return null;
    }

    fn checkIdent(self: *const Parser, text: []const u8) bool {
        return self.current.kind == .ident and std.mem.eql(u8, self.current.text, text);
    }

    /// The current token is one of the words the other six tiers' lexers read as
    /// a keyword, `self` included. This lexer has no keywords, so a declared name
    /// has to be checked.
    fn atKeyword(self: *const Parser) bool {
        const words = [_][]const u8{ "use", "pub", "struct", "impl", "fn", "let", "mut", "if", "else", "for", "in", "return", "true", "false", "self" };
        for (words) |w| if (self.checkIdent(w)) return true;
        return false;
    }

    fn matchIdent(self: *Parser, text: []const u8) bool {
        if (self.checkIdent(text)) {
            _ = self.bump();
            return true;
        }
        return false;
    }

    fn match(self: *Parser, kind: TokenKind) bool {
        if (self.current.kind == kind) {
            _ = self.bump();
            return true;
        }
        return false;
    }

    // ==================================================================
    // Top-level parse
    // ==================================================================

    fn parse(self: *Parser) ParseResult {
        // Skip `use` declarations
        self.skipUseDeclarations();

        var contract_name: []const u8 = "";
        var parent_class: ?ParentClass = null;
        var properties: std.ArrayListUnmanaged(PropertyNode) = .empty;
        var methods: std.ArrayListUnmanaged(MethodNode) = .empty;
        // N-490: the synthesized constructor is anchored at the contract's
        // `struct` keyword, not a fake 1:0.
        var ctor_loc: types.SourceLocation = .{ .file = self.file_name, .line = 1, .column = 1 };
        // D10: where a `tx_preimage` field was declared, if one was.
        var tx_preimage_loc: ?types.SourceLocation = null;
        // X-0052: the type each impl block names, checked once the contract is known.
        var impl_types: std.ArrayListUnmanaged(ImplType) = .empty;
        var depth: i64 = 0; // open brackets of the items being skipped
        var outside_function = false;

        while (self.current.kind != .eof) {
            if (self.current.kind == .hash_bracket) {
                const attr = self.parseAttribute();

                const text = self.attr_text.items;
                if (std.mem.eql(u8, text, "runar::contract") or std.mem.eql(u8, text, "runar::stateful_contract") or std.mem.eql(u8, text, "runar::unsafe_contract")) {
                    // X-0052: exactly one contract struct, at the top level.
                    if (contract_name.len != 0) self.addError(SECOND_CONTRACT_MESSAGE);
                    if (depth != 0) self.addError(NESTED_CONTRACT_MESSAGE);
                    if (std.mem.eql(u8, attr, "runar::stateful_contract")) {
                        parent_class = .stateful_smart_contract;
                    } else if (std.mem.eql(u8, attr, "runar::unsafe_contract")) {
                        parent_class = .unsafe_smart_contract;
                    }
                    // Parse: [pub] struct Name { fields... }
                    _ = self.matchIdent("pub");
                    if (!self.checkIdent("struct")) {
                        self.addError("expected 'struct' after #[runar::contract]");
                        _ = self.bump();
                        continue;
                    }
                    ctor_loc = self.tokenSourceLoc(self.bump()); // consume 'struct'
                    if (self.current.kind == .ident) {
                        contract_name = self.bump().text;
                    } else {
                        self.addError("expected struct name");
                    }
                    if (self.expect(.lbrace) == null) continue;

                    while (self.current.kind != .rbrace and self.current.kind != .eof) {
                        // Field attributes, any number and order:
                        // #[readonly], and N-093's #[embed_always] (the
                        // native spelling of `@embedAlways`). A
                        // #[sighash(...)] here annotates nothing and is
                        // refused.
                        var readonly = false;
                        var embed_always = false;
                        while (self.current.kind == .hash_bracket) {
                            const field_attr = self.parseDirectiveAttribute();
                            switch (field_attr.kind) {
                                .embed_always => embed_always = true,
                                .sighash => self.addErrorAtLoc(field_attr.loc, sighash_directive.LOST_SIGHASH_ERROR),
                                .other => if (std.mem.eql(u8, self.attr_text.items, "readonly")) {
                                    readonly = true;
                                } else if (isCfgAttr(field_attr.content)) {
                                    self.addError(UNSUPPORTED_CFG_MESSAGE);
                                } else self.addErrorFmt(UNSUPPORTED_FIELD_ATTR_FMT, .{self.attr_text.items}),
                            }
                        }

                        // Skip optional `pub` visibility on fields
                        _ = self.matchIdent("pub");

                        if (self.atKeyword()) self.addError("expected field name, got a keyword");
                        if (self.current.kind == .ident) {
                            const field_name_tok = self.bump();
                            if (self.expect(.colon) == null) continue;
                            const field_type = self.parseRustType();
                            _ = self.match(.comma);

                            // Skip txPreimage — implicit stateful param. D10:
                            // remember where it was declared; a contract that
                            // resolves to stateless is refused below.
                            const camel_name = self.declare(field_name_tok.text);
                            if (std.mem.eql(u8, camel_name, "txPreimage")) {
                                tx_preimage_loc = self.tokenSourceLoc(field_name_tok);
                            }
                            if (!std.mem.eql(u8, camel_name, "txPreimage")) {
                                const type_info = types.typeNodeToRunarType(field_type);
                                // Capture FixedArray shape so expand_fixed_arrays.zig
                                // can see the length + element type after typecheck.
                                // PropertyNode flattens TypeNode to a RunarType, so
                                // without these three fields a parsed `[T; N]` would
                                // reach the pass as a shapeless `.fixed_array`.
                                var fa_len: u32 = 0;
                                var fa_elem: types.RunarType = .unknown;
                                var fa_nested_len: u32 = 0;
                                var fa_leaf: types.RunarType = .unknown;
                                if (field_type == .fixed_array_type) {
                                    fa_len = field_type.fixed_array_type.length;
                                    const inner = field_type.fixed_array_type.element.*;
                                    fa_elem = types.typeNodeToRunarType(inner);
                                    if (inner == .fixed_array_type) {
                                        fa_nested_len = inner.fixed_array_type.length;
                                        fa_leaf = types.fixedArrayLeaf(inner);
                                    }
                                }
                                properties.append(self.allocator, .{
                                    .name = camel_name,
                                    .type_info = type_info,
                                    .readonly = readonly,
                                    .embed_always = embed_always,
                                    // N-109: spelled type name + field-name
                                    // token, for the validator's
                                    // unsupported-type diagnostic.
                                    .type_name = types.typeNodeName(field_type),
                                    .source_loc = self.tokenSourceLoc(field_name_tok),
                                    .fixed_array_length = fa_len,
                                    .fixed_array_element = fa_elem,
                                    .fixed_array_nested_length = fa_nested_len,
                                    .fixed_array_leaf = fa_leaf,
                                    .fixed_array_deeper_lengths = types.fixedArrayDeeperLengths(self.allocator, field_type),
                                    .fixed_array_depth = types.fixedArrayDepth(field_type),
                                }) catch {};
                            }
                        } else {
                            _ = self.bump(); // skip unexpected token
                        }
                    }
                    _ = self.expect(.rbrace);
                } else if (std.mem.startsWith(u8, attr, "runar::methods")) {
                    // #[runar::methods] is no longer supported — bare `impl`
                    // blocks are discovered directly. Emit a migration
                    // diagnostic; the `impl` branch below still parses the block.
                    self.addError("#[runar::methods] is no longer supported — write a bare 'impl ContractName { ... }' block instead");
                } else if (std.mem.eql(u8, attr, "cfg(test)")) {
                    // X-0052: conditional compilation decides what is in the contract.
                    self.skipTestOnlyItem();
                } else if (isCfgAttr(attr) and depth == 0) {
                    self.addError(UNSUPPORTED_CFG_MESSAGE);
                }
                // Unknown attribute — skip
            } else if (self.checkIdent("impl")) {
                if (depth != 0) {
                    self.addError(NESTED_IMPL_MESSAGE);
                    _ = self.bump();
                    continue;
                }
                self.parseImplBlock(&methods, &impl_types);
            } else {
                switch (self.current.kind) {
                    .lparen, .lbracket, .lbrace => depth += 1,
                    .rparen, .rbracket, .rbrace => {
                        if (depth == 0) self.addError(lex_diag.OUTSIDE_CONTRACT) else depth -= 1;
                    },
                    else => if (self.checkIdent("fn") or (self.checkIdent("self") and !outside_function)) {
                        // F-0424: a method here is lost. `self` catches one whose `fn` is misspelled.
                        outside_function = true;
                        self.addError(lex_diag.RUST_OUTSIDE_FUNCTION);
                    },
                }
                _ = self.bump();
            }
        }

        if (contract_name.len == 0) {
            self.addError("no Rúnar contract struct found in Rust source");
            return .{ .contract = null, .errors = self.errors.items };
        }

        for (impl_types.items) |t| {
            if (std.mem.eql(u8, t.name, contract_name)) continue;
            const msg = std.fmt.allocPrint(self.allocator, "impl block for '{s}' is not allowed in a contract file: only the contract struct '{s}' may have impl blocks; move it to another file", .{ t.name, contract_name }) catch continue;
            self.addErrorAtLoc(t.loc, msg);
        }

        // Derive parent class from property mutability if not explicitly set
        if (parent_class == null) {
            var all_readonly = true;
            for (properties.items) |prop| {
                if (!prop.readonly) {
                    all_readonly = false;
                    break;
                }
            }
            parent_class = if (all_readonly) .smart_contract else .stateful_smart_contract;
        }

        // D10: tx_preimage is the implicit preimage of a STATEFUL contract,
        // checked at every public method's entry. A contract that resolves to
        // stateless never checks it.
        if (tx_preimage_loc) |loc| {
            if (parent_class.? != .stateful_smart_contract) self.addErrorAtLoc(loc, STATELESS_TX_PREIMAGE_MESSAGE);
        }

        // Extract init() method as property initializers
        var final_methods: std.ArrayListUnmanaged(MethodNode) = .empty;
        for (methods.items) |m| {
            if (std.mem.eql(u8, m.name, "init") and m.params.len == 0) {
                // N-093: init() is not a spending entry point, so a
                // #[sighash] on it would be dropped with the method.
                if (m.sighash_type != null) {
                    self.addErrorAtLoc(m.source_loc orelse self.currentSourceLoc(), sighash_directive.LOST_SIGHASH_ERROR);
                }
                // Extract assignments as property initializers
                for (m.body) |stmt| {
                    const applied = switch (stmt) {
                        .assign => |assign| assign.target_is_property and assign.index_target == null and
                            for (properties.items) |*prop| {
                                if (std.mem.eql(u8, prop.name, assign.target)) {
                                    prop.initializer = assign.value;
                                    break true;
                                }
                            } else false,
                        else => false,
                    };
                    if (!applied) self.addErrorAtLoc(input_limits.stmtLoc(stmt) orelse self.currentSourceLoc(), constructor_writes.INIT_STATEMENT_MESSAGE);
                }
            } else {
                final_methods.append(self.allocator, m) catch {};
            }
        }

        // Build constructor from non-initialized properties
        var uninit_props: std.ArrayListUnmanaged(PropertyNode) = .empty;
        for (properties.items) |prop| {
            if (prop.initializer == null) {
                uninit_props.append(self.allocator, prop) catch {};
            }
        }

        var ctor_params = self.allocator.alloc(ParamNode, uninit_props.items.len) catch return .{ .contract = null, .errors = self.errors.items };
        for (uninit_props.items, 0..) |prop, i| {
            ctor_params[i] = .{
                .name = prop.name,
                .type_info = prop.type_info,
                .type_name = runarTypeToTypeName(prop.type_info),
            };
        }

        var super_args = self.allocator.alloc(Expression, uninit_props.items.len) catch return .{ .contract = null, .errors = self.errors.items };
        for (uninit_props.items, 0..) |prop, i| {
            super_args[i] = .{ .identifier = prop.name };
        }

        var ctor_assignments = self.allocator.alloc(AssignmentNode, uninit_props.items.len) catch return .{ .contract = null, .errors = self.errors.items };
        for (uninit_props.items, 0..) |prop, i| {
            ctor_assignments[i] = .{
                .target = prop.name,
                .value = .{ .identifier = prop.name },
            };
        }

        const constructor = ConstructorNode{
            .params = ctor_params,
            .super_args = super_args,
            .assignments = ctor_assignments,
            .super_loc = ctor_loc,
        };

        if (self.idents.message(self.allocator)) |m| self.errors.append(self.allocator, m) catch {};
        return .{
            .contract = ContractNode{
                .name = contract_name,
                .parent_class = parent_class.?,
                .properties = properties.items,
                .constructor = constructor,
                .methods = final_methods.items,
            },
            .errors = self.errors.items,
        };
    }

    fn skipUseDeclarations(self: *Parser) void {
        while (self.checkIdent("use")) {
            while (self.current.kind != .semicolon and self.current.kind != .eof) _ = self.bump();
            _ = self.match(.semicolon);
        }
    }

    // ==================================================================
    // Attribute parsing
    // ==================================================================

    const DirectiveAttribute = struct {
        kind: enum { embed_always, sighash, other },
        /// `sighash` only: the `|`-joined flag identifiers, or null when the
        /// parentheses are missing or hold any other token.
        flags: ?[]const u8 = null,
        /// `other` only: the compact attribute text `parseAttribute` returns.
        content: []const u8 = "",
        loc: types.SourceLocation,
    };

    /// N-093: classify a field/method attribute as one of the two directives.
    /// `#[embed_always]` and `#[sighash(FLAGS)]` (optionally
    /// `runar::`-qualified) are the native spellings of `@embedAlways` /
    /// `@sighash`. Every other attribute is returned as `other` with the same
    /// compact text `parseAttribute` produces.
    fn parseDirectiveAttribute(self: *Parser) DirectiveAttribute {
        const loc = self.currentSourceLoc();
        self.beginAttrText();
        _ = self.bump(); // consume #[
        var toks: std.ArrayListUnmanaged(Token) = .empty;
        var buf: std.ArrayListUnmanaged(u8) = .empty;
        var depth: i32 = 1;
        while (self.current.kind != .eof) {
            const t = self.current;
            if (t.kind == .lbracket) depth += 1;
            if (t.kind == .rbracket) {
                depth -= 1;
                if (depth == 0) {
                    _ = self.bump();
                    break;
                }
            }
            self.addAttrToken(t);
            toks.append(self.allocator, t) catch {};
            switch (t.kind) {
                .ident => buf.appendSlice(self.allocator, t.text) catch {},
                .colon_colon => buf.appendSlice(self.allocator, "::") catch {},
                .lparen => buf.append(self.allocator, '(') catch {},
                .rparen => buf.append(self.allocator, ')') catch {},
                else => {},
            }
            _ = self.bump();
        }
        var items = toks.items;
        if (items.len >= 2 and items[0].kind == .ident and std.mem.eql(u8, items[0].text, "runar") and items[1].kind == .colon_colon) items = items[2..];
        const name: []const u8 = if (items.len > 0 and items[0].kind == .ident) items[0].text else "";
        const rest = if (items.len > 0) items[1..] else items;
        if (std.mem.eql(u8, name, "embed_always") and rest.len == 0) return .{ .kind = .embed_always, .loc = loc };
        if (std.mem.eql(u8, name, "sighash")) {
            var ok = rest.len >= 2 and rest[0].kind == .lparen and rest[rest.len - 1].kind == .rparen;
            var text: std.ArrayListUnmanaged(u8) = .empty;
            if (ok) {
                for (rest[1 .. rest.len - 1]) |t| {
                    if (t.kind == .ident or t.kind == .pipe) {
                        text.appendSlice(self.allocator, t.text) catch {};
                    } else ok = false;
                }
            }
            return .{ .kind = .sighash, .flags = if (ok) text.items else null, .loc = loc };
        }
        return .{ .kind = .other, .content = buf.items, .loc = loc };
    }

    /// Start `attr_text` for the attribute whose `#[` is the current token.
    fn beginAttrText(self: *Parser) void {
        self.attr_text = .empty;
        self.attr_cut = false;
        self.attr_after_name = false;
    }

    /// Add one token between the brackets of the attribute to `attr_text`.
    fn addAttrToken(self: *Parser, t: Token) void {
        if (self.attr_cut) return;
        const name = t.kind == .ident;
        const text: []const u8 = switch (t.kind) {
            .colon_colon => "::",
            .lparen => "(",
            .rparen => ")",
            else => if (name and !self.attr_after_name) t.text else blk: {
                self.attr_cut = true;
                break :blk if (self.attr_text.items.len == 0) "..." else " ...";
            },
        };
        self.attr_after_name = name;
        self.attr_text.appendSlice(self.allocator, text) catch @panic("out of memory");
    }

    fn addErrorAtLoc(self: *Parser, loc: types.SourceLocation, msg: []const u8) void {
        const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, loc.line, lex_diag.diagCol(loc.column), msg }) catch return;
        self.errors.append(self.allocator, f) catch {};
    }

    /// Consume an already-peeked #[ and collect the attribute text up to the matching ].
    fn parseAttribute(self: *Parser) []const u8 {
        self.beginAttrText();
        _ = self.bump(); // consume #[
        var buf: std.ArrayListUnmanaged(u8) = .empty;
        var depth: i32 = 1;
        while (depth > 0 and self.current.kind != .eof) {
            if (self.current.kind != .rbracket or depth > 1) self.addAttrToken(self.current);
            switch (self.current.kind) {
                .lbracket => {
                    depth += 1;
                    _ = self.bump();
                },
                .rbracket => {
                    depth -= 1;
                    _ = self.bump();
                },
                .ident => {
                    buf.appendSlice(self.allocator, self.current.text) catch {};
                    _ = self.bump();
                },
                .colon_colon => {
                    buf.appendSlice(self.allocator, "::") catch {};
                    _ = self.bump();
                },
                .lparen => {
                    buf.append(self.allocator, '(') catch {};
                    _ = self.bump();
                },
                .rparen => {
                    buf.append(self.allocator, ')') catch {};
                    _ = self.bump();
                },
                else => {
                    _ = self.bump();
                },
            }
        }
        return buf.items;
    }

    // ==================================================================
    // Type parsing
    // ==================================================================

    fn parseRustType(self: *Parser) TypeNode {
        // Skip optional & and mut (reference types)
        _ = self.match(.ampersand);
        _ = self.matchIdent("mut");

        // Fixed-size array: `[T; N]`. Recurses on the element, so the nested
        // `[[Bigint; 2]; 2]` surface produces the same
        // `.fixed_array_type{ .element = .fixed_array_type{...} }` shape the
        // TS / Rust / Ruby tiers build.
        if (self.current.kind == .lbracket) {
            _ = self.bump();
            const element = self.nestedValue(TypeNode, .{ .primitive_type = .void }, Parser.parseRustType, .{});
            _ = self.expect(.semicolon);
            const length_tok = self.expect(.number) orelse return .{ .custom_type = "unknown" };
            const length = std.fmt.parseInt(u32, length_tok.text, 10) catch 0;
            _ = self.expect(.rbracket);
            const elem_ptr = self.allocator.create(TypeNode) catch return .{ .custom_type = "unknown" };
            elem_ptr.* = element;
            return .{ .fixed_array_type = .{ .element = elem_ptr, .length = length } };
        }

        if (self.current.kind == .ident) {
            if (lex_diag.isUnsignedType(self.current.text)) {
                self.addErrorFmt(lex_diag.UNSIGNED_TYPE_FMT, .{self.current.text});
                _ = self.bump();
                return .{ .primitive_type = .bigint };
            }
            const name = self.bump().text;
            // F-0723: no type takes arguments here. Skip them after the error.
            if (self.current.kind == .lt) {
                self.addErrorFmt("type '{s}' takes no type arguments", .{name});
                self.skipTypeArgs();
            }
            return resolveRustTypeName(name);
        }
        _ = self.bump();
        return .{ .custom_type = "unknown" };
    }

    fn skipTypeArgs(self: *Parser) void {
        if (self.current.kind != .lt) return;
        _ = self.bump();
        var depth_counter: i32 = 1;
        while (depth_counter > 0 and self.current.kind != .eof) {
            if (self.current.kind == .lt) depth_counter += 1;
            if (self.current.kind == .gt) depth_counter -= 1;
            _ = self.bump();
        }
    }

    /// Delegates to the canonical implementation in types.zig.
    const typeNodeToRunarType = types.typeNodeToRunarType;

    fn runarTypeToTypeName(t: RunarType) []const u8 {
        return types.runarTypeToString(t);
    }

    // ==================================================================
    // Impl block parsing
    // ==================================================================

    const ImplType = struct { name: []const u8, loc: types.SourceLocation };

    // X-0052: which impl blocks may hold contract methods. Same sentences in
    // all seven tiers.
    const NESTED_IMPL_MESSAGE = "impl block inside another item (module, function or macro): a contract's impl blocks must be at the top level of the file";
    const SECOND_CONTRACT_MESSAGE = "more than one contract struct in the file: a contract file holds exactly one contract struct";
    const NESTED_CONTRACT_MESSAGE = "contract struct inside another item (module, function or macro): the contract struct must be at the top level of the file";
    /// F-0425: an attribute the parser does not know is refused, not dropped. A
    /// misspelled #[readonly] made the field mutable state, and with it the
    /// contract a stateful one; a misspelled #[sighash(...)] lost the sighash
    /// type.
    const UNSUPPORTED_FIELD_ATTR_FMT = "unsupported attribute #[{s}] on a contract field (expected readonly or embed_always)";
    const UNSUPPORTED_METHOD_ATTR_FMT = "unsupported attribute #[{s}] on a contract method (expected sighash)";
    const UNSUPPORTED_CFG_MESSAGE = "conditional compilation (cfg, cfg_attr) is not supported here: only #[cfg(test)] is, and the item under it is not part of the contract";

    /// Whether the attribute compiles its item conditionally.
    fn isCfgAttr(attr: []const u8) bool {
        return std.mem.startsWith(u8, attr, "cfg(") or std.mem.startsWith(u8, attr, "cfg_attr(");
    }

    /// X-0052: skip the item under `#[cfg(test)]`. rustc leaves it out of the
    /// contract, so its impl blocks and functions are not contract methods.
    /// `const`, `static`, `use` and `type` items end at their `;`: a `}` at
    /// depth 0 can close a block operand (`{1} + {2}`). Any other item also
    /// ends at the `}` of its body.
    fn skipTestOnlyItem(self: *Parser) void {
        const loc = self.currentSourceLoc();
        var depth: usize = 0;
        var item: enum { unknown, constant, semi, block } = .unknown;
        while (self.current.kind != .eof) {
            const kind = self.current.kind;
            if (depth == 0 and item == .constant) {
                const is_fn = self.checkIdent("fn") or self.checkIdent("unsafe") or self.checkIdent("async") or self.checkIdent("extern");
                item = if (is_fn) .block else .semi;
            } else if (depth == 0 and item == .unknown and kind != .hash_bracket and kind != .lparen and !self.checkIdent("pub")) {
                if (self.checkIdent("const")) {
                    item = .constant;
                } else if (self.checkIdent("static") or self.checkIdent("use") or self.checkIdent("type")) {
                    item = .semi;
                } else {
                    item = .block;
                }
            }
            switch (kind) {
                .lparen, .lbracket, .hash_bracket, .lbrace => depth += 1,
                .rparen, .rbracket, .rbrace => {
                    if (depth == 0) return; // the enclosing block ends
                    depth -= 1;
                },
                else => {},
            }
            _ = self.bump();
            if (depth == 0 and (kind == .semicolon or (kind == .rbrace and item != .semi))) return;
        }
        self.addErrorAtLoc(loc, "unterminated #[cfg(test)] item");
    }

    /// Parse a bare `impl ContractName { ... }` block, appending its methods to
    /// `methods` and its type name to `impl_types` (checked by the caller,
    /// X-0052). `pub fn` marks a public spending entry point; bare `fn` is a
    /// private helper.
    fn parseImplBlock(self: *Parser, methods: *std.ArrayListUnmanaged(MethodNode), impl_types: *std.ArrayListUnmanaged(ImplType)) void {
        const impl_loc = self.currentSourceLoc();
        _ = self.matchIdent("impl");
        if (self.current.kind == .ident) impl_types.append(self.allocator, .{ .name = self.bump().text, .loc = impl_loc }) catch {};
        if (self.expect(.lbrace) == null) return;

        while (self.current.kind != .rbrace and self.current.kind != .eof) {
            // #[public] is no longer supported — `pub fn` marks public methods.
            // N-093: #[sighash(FLAGS)] is the native spelling of `@sighash`;
            // #[embed_always] on a method annotates nothing and is refused.
            var sighash_specs: std.ArrayListUnmanaged(?[]const u8) = .empty;
            var unknown: std.ArrayListUnmanaged([]const u8) = .empty;
            var test_only = false;
            while (self.current.kind == .hash_bracket) {
                const method_attr = self.parseDirectiveAttribute();
                switch (method_attr.kind) {
                    .sighash => sighash_specs.append(self.allocator, method_attr.flags) catch {},
                    .embed_always => self.addErrorAtLoc(method_attr.loc, sighash_directive.LOST_EMBED_ALWAYS_ERROR),
                    .other => if (std.mem.eql(u8, self.attr_text.items, "public")) {
                        self.addError("#[public] is no longer supported — use 'pub fn' for public methods");
                    } else if (std.mem.eql(u8, method_attr.content, "cfg(test)")) {
                        test_only = true;
                    } else if (isCfgAttr(method_attr.content)) {
                        self.addError(UNSUPPORTED_CFG_MESSAGE);
                    } else unknown.append(self.allocator, self.attr_text.items) catch @panic("out of memory"),
                }
            }
            if (test_only) {
                self.skipTestOnlyItem();
                continue;
            }
            for (unknown.items) |attr| self.addErrorFmt(UNSUPPORTED_METHOD_ATTR_FMT, .{attr});

            var visibility_public = false;
            if (self.checkIdent("pub")) {
                _ = self.bump();
                visibility_public = true;
            }
            if (!self.checkIdent("fn")) {
                for (sighash_specs.items) |_| self.addErrorAtLoc(self.currentSourceLoc(), sighash_directive.LOST_SIGHASH_ERROR);
                sighash_specs.clearRetainingCapacity();
            }
            var m = self.parseFunction(visibility_public);
            if (sighash_directive.resolveNativeSighash(self.allocator, m.name, visibility_public, sighash_specs.items)) |r| switch (r) {
                .value => |v| m.sighash_type = v,
                .err => |e| self.addErrorAtLoc(m.source_loc orelse self.currentSourceLoc(), e),
            };
            methods.append(self.allocator, m) catch {};
        }
        _ = self.expect(.rbrace);
    }

    // ==================================================================
    // Function parsing
    // ==================================================================

    fn parseFunction(self: *Parser, is_public: bool) MethodNode {
        if (!self.checkIdent("fn")) {
            self.addError("expected 'fn' keyword");
            self.skipToNextMember();
            return .{ .name = "unknown", .is_public = is_public, .params = &.{}, .body = &.{} };
        }
        _ = self.bump(); // consume 'fn'

        var raw_name: []const u8 = "unknown";
        var method_loc = self.currentSourceLoc();
        if (self.atKeyword()) self.addError("expected function name, got a keyword");
        if (self.current.kind == .ident) {
            const name_tok = self.bump();
            raw_name = name_tok.text;
            method_loc = self.tokenSourceLoc(name_tok);
        } else {
            self.addError("expected function name");
        }
        const name = self.declare(raw_name);

        if (self.expect(.lparen) == null) {
            return .{ .name = name, .is_public = is_public, .params = &.{}, .body = &.{}, .source_loc = method_loc };
        }

        var params: std.ArrayListUnmanaged(ParamNode) = .empty;
        var has_self = false;

        while (self.current.kind != .rparen and self.current.kind != .eof) {
            // Skip &self, &mut self, self
            if (self.current.kind == .ampersand) {
                _ = self.bump();
                _ = self.matchIdent("mut");
                if (self.checkIdent("self")) {
                    has_self = true;
                    _ = self.bump();
                    _ = self.match(.comma);
                    continue;
                }
            }
            if (self.checkIdent("self")) {
                has_self = true;
                _ = self.bump();
                _ = self.match(.comma);
                continue;
            }

            if (self.atKeyword()) self.addError("expected parameter name, got a keyword");
            if (self.current.kind == .ident) {
                const param_name_tok = self.bump();
                if (self.expect(.colon) == null) break;
                const param_type = self.parseRustType();
                const param_type_info = types.typeNodeToRunarType(param_type);
                params.append(self.allocator, .{
                    .name = self.declare(param_name_tok.text),
                    .type_info = param_type_info,
                    .type_name = runarTypeToTypeName(param_type_info),
                    .spelled_type = types.spelledIfUnknown(param_type_info, types.typeNodeName(param_type)),
                }) catch {};
            } else {
                _ = self.bump();
            }
            if (self.current.kind != .rparen) _ = self.expect(.comma);
        }
        _ = self.expect(.rparen);

        // N-050: a `pub fn` without a self receiver is an associated (static)
        // function, not a contract method. A private one stays a helper (R9).
        if (is_public and !has_self) self.addErrorFmt(lex_diag.STATIC_METHOD_FMT, .{raw_name});

        // Optional return type: -> Type
        var declared_return: ?types.RunarType = null;
        var declared_return_name: []const u8 = "";
        const has_return_type = self.current.kind == .arrow;
        if (has_return_type) {
            _ = self.bump();
            // N-331 refuses an unknown name; D12 FE-F4 keeps the declared type.
            const rt = self.parseRustType();
            const rt_ti = types.typeNodeToRunarType(rt);
            declared_return = types.declaredReturnTypeNode(rt);
            declared_return_name = types.declaredReturnTypeName(self.allocator, rt);
            const rt_unknown = types.spelledIfUnknown(rt_ti, types.typeNodeName(rt));
            if (rt_unknown.len > 0) {
                self.addErrorFmt(lex_diag.UNKNOWN_RETURN_TYPE_FMT, .{ rt_unknown, name });
            } else if (is_public and rt_ti != .void) {
                // N-332: public methods return nothing.
                self.addErrorFmt(lex_diag.PUBLIC_RETURN_TYPE_FMT, .{name});
            }
        }

        // Parse body
        if (self.expect(.lbrace) == null) {
            return .{ .name = name, .is_public = is_public, .params = params.items, .body = &.{} };
        }
        var body: std.ArrayListUnmanaged(Statement) = .empty;
        while (self.current.kind != .rbrace and self.current.kind != .eof) {
            if (self.parseStatement()) |s| body.append(self.allocator, s) catch {};
        }
        _ = self.expect(.rbrace);
        // N-511: as on .runar.move, only a declared return type makes the last
        // expression the return value.
        if (has_return_type) tail_return.promoteTailReturns(body.items, true);

        return .{ .name = name, .is_public = is_public, .params = params.items, .body = body.items, .source_loc = method_loc, .return_type = declared_return, .return_type_name = declared_return_name };
    }

    fn skipToNextMember(self: *Parser) void {
        var depth_val: i32 = 0;
        while (self.current.kind != .eof) {
            if (self.current.kind == .lbrace) {
                depth_val += 1;
                _ = self.bump();
            } else if (self.current.kind == .rbrace) {
                if (depth_val <= 0) return;
                depth_val -= 1;
                _ = self.bump();
                if (depth_val == 0) return;
            } else if (self.current.kind == .semicolon and depth_val == 0) {
                _ = self.bump();
                return;
            } else {
                _ = self.bump();
            }
        }
    }

    // ==================================================================
    // Statement parsing
    // ==================================================================

    fn parseStatement(self: *Parser) ?Statement {
        if (!self.enterNest()) return null;
        defer self.nest.exit();
        return self.parseStatementInner();
    }

    fn parseStatementInner(self: *Parser) ?Statement {
        // N-153: an empty statement `;` is refused, as in the TS reference (a
        // statement's own trailing `;` is consumed by its handler).
        if (self.current.kind == .semicolon) {
            self.addError("Unexpected token in expression: ';'");
            _ = self.bump();
            return null;
        }
        if (self.current.kind == .rbrace or self.current.kind == .eof) return null;

        // assert!(expr)
        if (std.mem.eql(u8, self.current.text, "assert!") and self.current.kind == .ident) {
            return self.parseAssertMacro();
        }

        // assert_eq!(a, b)
        if (std.mem.eql(u8, self.current.text, "assert_eq!") and self.current.kind == .ident) {
            return self.parseAssertEqMacro();
        }

        // let [mut] name [: Type] = expr;
        if (self.checkIdent("let")) return self.parseLetDecl();

        // if expr { ... } [else { ... }]
        if (self.checkIdent("if")) return self.parseIfStmt();

        // for var in start..end { ... }
        if (self.checkIdent("for")) return self.parseForStmt();

        // return [expr];
        if (self.checkIdent("return")) return self.parseReturnStmt();

        // Expression statement (including assignments and compound assignments)
        return self.parseExpressionStatement();
    }

    fn parseAssertMacro(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        _ = self.bump(); // consume 'assert!'
        if (self.expect(.lparen) == null) return null;
        const expr = self.parseExpression() orelse return null;
        _ = self.expect(.rparen);
        _ = self.match(.semicolon);
        return .{ .assert_stmt = .{ .condition = expr, .source_loc = loc } };
    }

    fn parseAssertEqMacro(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        _ = self.bump(); // consume 'assert_eq!'
        if (self.expect(.lparen) == null) return null;
        const left = self.parseExpression() orelse return null;
        if (self.expect(.comma) == null) return null;
        const right = self.parseExpression() orelse return null;
        _ = self.expect(.rparen);
        _ = self.match(.semicolon);
        // assert_eq!(a, b) -> assert(a === b)
        const bop = self.allocator.create(BinaryOp) catch return null;
        bop.* = .{ .op = .eq, .left = left, .right = right };
        return .{ .assert_stmt = .{ .condition = .{ .binary_op = bop }, .source_loc = loc } };
    }

    fn parseLetDecl(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        _ = self.bump(); // consume 'let'
        const mutable = self.matchIdent("mut");

        // F-0466: a keyword, `self` included, is never a declared name.
        if (self.current.kind != .ident or self.atKeyword()) {
            self.addError("expected variable name");
            return null;
        }
        const name_tok = self.bump();
        const var_name = self.declare(name_tok.text);

        // Optional type annotation
        var ti: ?RunarType = null;
        var spelled: []const u8 = "";
        if (self.current.kind == .colon) {
            _ = self.bump();
            const tn = self.parseRustType();
            ti = types.typeNodeToRunarType(tn);
            spelled = types.typeNodeName(tn);
        }

        // Initializer
        if (self.expect(.assign) == null) return null;
        const val = self.parseExpression() orelse return null;
        _ = self.match(.semicolon);

        if (mutable) {
            return .{ .let_decl = .{ .name = var_name, .type_info = ti, .value = val, .source_loc = loc, .type_name = spelled } };
        } else {
            return .{ .const_decl = .{ .name = var_name, .type_info = ti, .value = val, .source_loc = loc, .type_name = spelled } };
        }
    }

    fn parseIfStmt(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        _ = self.bump(); // consume 'if'
        // Rust-style: no parens around condition
        const cond = self.parseExpression() orelse return null;

        // Then block: { ... }
        if (self.expect(.lbrace) == null) return null;
        var then_stmts: std.ArrayListUnmanaged(Statement) = .empty;
        while (self.current.kind != .rbrace and self.current.kind != .eof) {
            if (self.parseStatement()) |s| then_stmts.append(self.allocator, s) catch {};
        }
        _ = self.expect(.rbrace);

        // Optional else
        var else_body: ?[]Statement = null;
        if (self.checkIdent("else")) {
            _ = self.bump();
            if (self.checkIdent("if")) {
                // else if ...
                const nested = self.nestedParse(Statement, Parser.parseIfStmt) orelse return null;
                const a = self.allocator.alloc(Statement, 1) catch return null;
                a[0] = nested;
                else_body = a;
            } else {
                if (self.expect(.lbrace) == null) return null;
                var else_stmts: std.ArrayListUnmanaged(Statement) = .empty;
                while (self.current.kind != .rbrace and self.current.kind != .eof) {
                    if (self.parseStatement()) |s| else_stmts.append(self.allocator, s) catch {};
                }
                _ = self.expect(.rbrace);
                else_body = else_stmts.items;
            }
        }

        return .{ .if_stmt = .{ .condition = cond, .then_body = then_stmts.items, .else_body = else_body, .source_loc = loc } };
    }

    fn parseForStmt(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        _ = self.bump(); // consume 'for'

        var var_name: []const u8 = "_i";
        if (self.atKeyword()) self.addError("expected variable name, got a keyword");
        if (self.current.kind == .ident and !self.checkIdent("in")) {
            var_name = self.declare(self.bump().text);
        }

        // Consume 'in'
        if (!self.matchIdent("in")) {
            self.addError("expected 'in' in for loop");
        }

        // Two loop headers, both of them real Rust that iterates exactly these
        // values:
        //
        //   for i in a..b         -> a, a+1, … b-1  (ascending)
        //   for i in (a..b).rev() -> b-1, b-2, … a  (DESCENDING)
        //
        // `.rev()` is what lets the Rust surface spell a countdown. A Rust
        // range only ever ascends — `(5..2)` is empty — so `step = -1` was
        // unreachable from this surface and no fixture could exercise it
        // across all nine. `Iterator::rev` reverses the half-open range: the
        // descending loop starts at `b - 1` and ends at `a` INCLUSIVE.
        var init_value: i64 = 0;
        // N-137: a start that is not a compile-time literal cannot be unrolled.
        var init_is_const: bool = true;
        var bound: i64 = 0;
        // F-025: see `ForStmt.bound_is_const`. The endpoint that becomes the
        // bound decides, exactly as `init_is_const` follows the other one.
        var bound_is_const: bool = false;
        var bound_ident: ?[]const u8 = null;
        var descending = false;

        const has_paren = self.current.kind == .lparen;
        if (has_paren) _ = self.bump();

        // Parse range start
        var range_start: i64 = 0;
        var range_start_is_const = true;
        // F-025: the identifier's name, when a non-literal endpoint was one.
        var range_start_ident: ?[]const u8 = null;
        // F-0189: the literal endpoints, for the oversize refusal below.
        // `parseNumberLiteral` reads a literal that does not fit in an i64 as
        // 0, so `0..10000000000000000000u64` used to unroll zero times.
        var start_ep: ?loop_condition.Endpoint = null;
        var end_ep: ?loop_condition.Endpoint = null;
        if (self.current.kind == .number) {
            const start_tok = self.bump();
            const ep = loop_condition.readEndpoint(stripLoopLiteral(self.allocator, start_tok.text), 0, false);
            start_ep = ep;
            range_start = ep.value orelse 0;
        } else if (self.parseExpression()) |e| {
            // N-138: keep a negated literal instead of discarding it.
            if (loopStartLiteral(e)) |v| {
                range_start = v;
                start_ep = loop_condition.Endpoint.of(v);
            } else {
                range_start_is_const = false;
                if (e == .identifier) range_start_ident = e.identifier;
            }
        } else {
            range_start_is_const = false;
        }

        // Consume '..'
        if (self.current.kind == .dot_dot) {
            _ = self.bump();
        } else {
            self.addError("expected '..' in range expression");
        }

        // Parse range end
        var range_end: i64 = 0;
        var range_end_is_const = true;
        var range_end_ident: ?[]const u8 = null;
        // N-026: a number is the whole bound only when the token after it ends
        // the range (`{`, or `)` of `(a..b).rev()`). `0..3 + 1` continues the
        // expression, so it takes the expression path and is refused as a
        // non-literal bound like every other tier does, instead of dying on a
        // stray `+` while looking for the loop body.
        const number_ends_range = blk: {
            if (self.current.kind != .number) break :blk false;
            var ahead = self.tokenizer;
            const after = ahead.next();
            break :blk after.kind == .lbrace or after.kind == .rparen;
        };
        if (number_ends_range) {
            const end_tok = self.bump();
            const ep = loop_condition.readEndpoint(stripLoopLiteral(self.allocator, end_tok.text), 0, false);
            end_ep = ep;
            range_end = ep.value orelse 0;
        } else {
            // Non-literal bound — parse as expression
            const bound_expr = self.parseExpression();
            if (bound_expr) |expr| {
                if (loopStartLiteral(expr)) |v| {
                    range_end = v;
                    end_ep = loop_condition.Endpoint.of(v);
                } else {
                    range_end_is_const = false;
                    if (expr == .identifier) range_end_ident = expr.identifier;
                }
            } else {
                range_end_is_const = false;
            }
        }

        if (has_paren) {
            _ = self.expect(.rparen);
            _ = self.expect(.dot);
            const method_tok = self.bump();
            if (!std.mem.eql(u8, method_tok.text, "rev")) {
                self.addErrorFmt(
                    "unsupported range method '.{s}()' in for loop — only '.rev()' is supported",
                    .{method_tok.text},
                );
            }
            _ = self.expect(.lparen);
            _ = self.expect(.rparen);
            descending = true;
        }

        // `a..b` and `(a..b).rev()` both run `b - a` times.
        if (loop_condition.oversizeRefusal(self.allocator, start_ep, end_ep, false, false)) |m| {
            self.addErrorAtLoc(loc, m);
        }

        if (descending) {
            // `(a..b).rev()` starts at `b - 1` and ends at `a` inclusive.
            init_value = range_end - 1;
            init_is_const = range_end_is_const;
            bound = range_start;
            bound_is_const = range_start_is_const;
            bound_ident = range_start_ident;
        } else {
            init_value = range_start;
            init_is_const = range_start_is_const;
            bound = range_end;
            bound_is_const = range_end_is_const;
            bound_ident = range_end_ident;
        }

        // Body
        if (self.expect(.lbrace) == null) {
            return .{ .for_stmt = .{ .var_name = var_name, .init_value = init_value, .init_is_const = init_is_const, .bound = bound, .bound_is_const = bound_is_const, .bound_ident = bound_ident, .descending = descending, .inclusive = descending, .body = &.{}, .source_loc = loc } };
        }
        var body: std.ArrayListUnmanaged(Statement) = .empty;
        while (self.current.kind != .rbrace and self.current.kind != .eof) {
            if (self.parseStatement()) |s| body.append(self.allocator, s) catch {};
        }
        _ = self.expect(.rbrace);

        return .{ .for_stmt = .{ .var_name = var_name, .init_value = init_value, .init_is_const = init_is_const, .bound = bound, .bound_is_const = bound_is_const, .bound_ident = bound_ident, .descending = descending, .inclusive = descending, .body = body.items, .source_loc = loc } };
    }

    fn parseReturnStmt(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        _ = self.bump(); // consume 'return'

        if (self.current.kind == .semicolon) {
            _ = self.bump();
            return .{ .return_stmt = .{ .value = null, .source_loc = loc } };
        }
        if (self.current.kind == .rbrace or self.current.kind == .eof) {
            return .{ .return_stmt = .{ .value = null, .source_loc = loc } };
        }

        const expr = self.parseExpression();
        _ = self.match(.semicolon);
        return .{ .return_stmt = .{ .value = expr, .source_loc = loc } };
    }

    fn parseExpressionStatement(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        const expr = self.parseExpression() orelse {
            _ = self.bump();
            return null;
        };

        // Simple assignment: lhs = rhs
        if (self.current.kind == .assign) {
            _ = self.bump();
            const rhs = self.parseExpression() orelse return null;
            _ = self.match(.semicolon);
            return self.buildAssignment(expr, rhs, loc);
        }

        // Compound assignments: +=, -=, *=, /=, %=
        if (isCompoundAssignOp(self.current.kind)) {
            const op_kind = self.current.kind;
            _ = self.bump();
            const rhs = self.parseExpression() orelse return null;
            _ = self.match(.semicolon);
            const bin_op = binOpFromCompoundAssign(op_kind);
            const compound_rhs = self.makeBinaryExpr(bin_op, expr, rhs) orelse return null;
            return self.buildAssignment(expr, compound_rhs, loc);
        }

        _ = self.match(.semicolon);
        return .{ .expr_stmt = .{ .expr = expr, .source_loc = loc } };
    }

    /// F-0254: a source-level `this` is not the receiver on this surface (`self` is).
    /// A scalar read of it is the contract property in all seven tiers, but the
    /// six peers refuse it as an assignment target and as the base of an index.
    /// Called after the member name; the current token decides.
    fn refuseBareThisTarget(self: *Parser, target: Expression, loc: types.SourceLocation) void {
        const next = self.current.kind;
        if (next == .lbracket) {
            types.appendBareThisIndex(self.allocator, &self.errors, self.file_name, loc);
        } else if (next == .assign or isCompoundAssignOp(next)) {
            types.appendUnwritableTarget(self.allocator, &self.errors, self.file_name, loc, target);
        }
    }

    fn buildAssignment(self: *Parser, target: Expression, value: Expression, loc: types.SourceLocation) ?Statement {
        // `self` is the receiver keyword on this surface, not a local.
        if (((target == .identifier or target == .property_access) and !types.isWritableTarget(target)) or (target == .identifier and std.mem.eql(u8, target.identifier, "self"))) {
            types.appendUnwritableTarget(self.allocator, &self.errors, self.file_name, loc, target);
            return null;
        }
        const is_prop = types.targetIsProperty(target);
        switch (target) {
            .property_access => |pa| {
                return .{ .assign = .{ .target = pa.property, .value = value, .source_loc = loc, .target_is_property = is_prop } };
            },
            .identifier => |id| {
                return .{ .assign = .{ .target = id, .value = value, .source_loc = loc, .target_is_property = is_prop } };
            },
            .index_access => |ia| {
                // `self.arr[idx] = value` — carry the full index-access target
                // on the Assign so expand_fixed_arrays can rewrite it into
                // direct-access / dispatch form. Without this arm the target
                // collapsed to the literal name "unknown" below and the `.rs`
                // surface silently diverged from every other surface of the
                // same contract. Mirrors parse_ts.zig#buildAssignment.
                const base_name: []const u8 = switch (ia.object) {
                    .property_access => |pa| pa.property,
                    .identifier => |id| id,
                    else => "unknown",
                };
                return .{ .assign = .{
                    .target = base_name,
                    .value = value,
                    .index_target = ia,
                    .source_loc = loc,
                    .target_is_property = is_prop,
                } };
            },
            else => {
                // F-0034: not a writable target (see types.appendUnwritableTarget).
                types.appendUnwritableTarget(self.allocator, &self.errors, self.file_name, loc, target);
                return null;
            },
        }
    }

    fn makeBinaryExpr(self: *Parser, op: BinOperator, left: Expression, right: Expression) ?Expression {
        const bop = self.allocator.create(BinaryOp) catch return null;
        bop.* = .{ .op = op, .left = left, .right = right };
        return .{ .binary_op = bop };
    }

    fn makeLocatedBinaryExpr(self: *Parser, op: BinOperator, left: Expression, left_loc: ?types.SourceLocation, right: Expression, right_loc: ?types.SourceLocation) ?Expression {
        const bop = self.allocator.create(BinaryOp) catch return null;
        bop.* = .{ .op = op, .left = left, .right = right, .left_loc = left_loc, .right_loc = right_loc };
        return .{ .binary_op = bop };
    }

    /// N-492: where the TS reference locates the operand that began at token
    /// `start` and ends at the token just consumed. See `operand_loc.zig`.
    fn operandLocFrom(self: *const Parser, start: Token) ?types.SourceLocation {
        return self.tokenSourceLoc(self.operand_locs.startOf(start));
    }

    // ==================================================================
    // Expression parsing — precedence climbing
    // ==================================================================
    // Operator precedence (lowest to highest):
    //   ternary (? :)            — not in Rust, but supported for compatibility
    //   logical or (||)
    //   logical and (&&)
    //   bitwise or (|)
    //   bitwise xor (^)
    //   bitwise and (&)
    //   equality (== !=)         — maps to === !==
    //   comparison (< <= > >=)
    //   shift (<< >>)
    //   additive (+ -)
    //   multiplicative (* / %)
    //   unary (! - ~ & &mut)
    //   postfix (. [] () ::)
    //   primary

    fn parseExpression(self: *Parser) ?Expression {
        if (!self.enterNest()) return null;
        defer self.nest.exit();
        return self.parseTernary();
    }

    fn parseTernary(self: *Parser) ?Expression {
        // Rust doesn't have ternary, but keep the level for consistency
        return self.parseLogicalOr();
    }

    fn parseLogicalOr(self: *Parser) ?Expression {
        const left_start = self.current;
        var left = self.parseLogicalAnd() orelse return null;
        var left_loc = self.operandLocFrom(left_start);
        while (self.current.kind == .pipe_pipe) {
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseLogicalAnd() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.makeLocatedBinaryExpr(.or_op, left, left_loc, right, right_loc) orelse return null;
            left_loc = self.operandLocFrom(left_start);
        }
        return left;
    }

    fn parseLogicalAnd(self: *Parser) ?Expression {
        const left_start = self.current;
        var left = self.parseBitwiseOr() orelse return null;
        var left_loc = self.operandLocFrom(left_start);
        while (self.current.kind == .amp_amp) {
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseBitwiseOr() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.makeLocatedBinaryExpr(.and_op, left, left_loc, right, right_loc) orelse return null;
            left_loc = self.operandLocFrom(left_start);
        }
        return left;
    }

    fn parseBitwiseOr(self: *Parser) ?Expression {
        const left_start = self.current;
        var left = self.parseBitwiseXor() orelse return null;
        var left_loc = self.operandLocFrom(left_start);
        while (self.current.kind == .pipe) {
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseBitwiseXor() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.makeLocatedBinaryExpr(.bitor, left, left_loc, right, right_loc) orelse return null;
            left_loc = self.operandLocFrom(left_start);
        }
        return left;
    }

    fn parseBitwiseXor(self: *Parser) ?Expression {
        const left_start = self.current;
        var left = self.parseBitwiseAnd() orelse return null;
        var left_loc = self.operandLocFrom(left_start);
        while (self.current.kind == .caret) {
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseBitwiseAnd() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.makeLocatedBinaryExpr(.bitxor, left, left_loc, right, right_loc) orelse return null;
            left_loc = self.operandLocFrom(left_start);
        }
        return left;
    }

    fn parseBitwiseAnd(self: *Parser) ?Expression {
        const left_start = self.current;
        var left = self.parseEquality() orelse return null;
        var left_loc = self.operandLocFrom(left_start);
        while (self.current.kind == .ampersand) {
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseEquality() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.makeLocatedBinaryExpr(.bitand, left, left_loc, right, right_loc) orelse return null;
            left_loc = self.operandLocFrom(left_start);
        }
        return left;
    }

    fn parseEquality(self: *Parser) ?Expression {
        const left_start = self.current;
        var left = self.parseComparison() orelse return null;
        var left_loc = self.operandLocFrom(left_start);
        while (self.current.kind == .eqeq or self.current.kind == .bang_eq) {
            // Rust == maps to ===, != maps to !==
            const op: BinOperator = if (self.current.kind == .eqeq) .eq else .neq;
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseComparison() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.makeLocatedBinaryExpr(op, left, left_loc, right, right_loc) orelse return null;
            left_loc = self.operandLocFrom(left_start);
            // N-505: the comparison node is located at its first token (a leading
            // `(` included), as the TS reference locates it; `===` / `!==` type
            // errors anchor here.
            left.binary_op.loc = left_loc;
        }
        return left;
    }

    fn parseComparison(self: *Parser) ?Expression {
        const left_start = self.current;
        var left = self.parseShift() orelse return null;
        var left_loc = self.operandLocFrom(left_start);
        while (self.current.kind == .lt or self.current.kind == .lt_eq or
            self.current.kind == .gt or self.current.kind == .gt_eq)
        {
            const op: BinOperator = switch (self.current.kind) {
                .lt => .lt,
                .lt_eq => .lte,
                .gt => .gt,
                .gt_eq => .gte,
                else => unreachable,
            };
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseShift() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.makeLocatedBinaryExpr(op, left, left_loc, right, right_loc) orelse return null;
            left_loc = self.operandLocFrom(left_start);
        }
        return left;
    }

    fn parseShift(self: *Parser) ?Expression {
        const left_start = self.current;
        var left = self.parseAdditive() orelse return null;
        var left_loc = self.operandLocFrom(left_start);
        while (self.current.kind == .lshift or self.current.kind == .rshift) {
            const op: BinOperator = if (self.current.kind == .lshift) .lshift else .rshift;
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseAdditive() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.makeLocatedBinaryExpr(op, left, left_loc, right, right_loc) orelse return null;
            left_loc = self.operandLocFrom(left_start);
        }
        return left;
    }

    fn parseAdditive(self: *Parser) ?Expression {
        const left_start = self.current;
        var left = self.parseMultiplicative() orelse return null;
        var left_loc = self.operandLocFrom(left_start);
        while (self.current.kind == .plus or self.current.kind == .minus) {
            const op: BinOperator = if (self.current.kind == .plus) .add else .sub;
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseMultiplicative() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.makeLocatedBinaryExpr(op, left, left_loc, right, right_loc) orelse return null;
            left_loc = self.operandLocFrom(left_start);
        }
        return left;
    }

    fn parseMultiplicative(self: *Parser) ?Expression {
        const left_start = self.current;
        var left = self.parseUnary() orelse return null;
        var left_loc = self.operandLocFrom(left_start);
        while (self.current.kind == .star or self.current.kind == .slash or self.current.kind == .percent) {
            const op: BinOperator = switch (self.current.kind) {
                .star => .mul,
                .slash => .div,
                .percent => .mod,
                else => unreachable,
            };
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseUnary() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.makeLocatedBinaryExpr(op, left, left_loc, right, right_loc) orelse return null;
            left_loc = self.operandLocFrom(left_start);
        }
        return left;
    }

    fn parseUnary(self: *Parser) ?Expression {
        if (self.current.kind == .minus) {
            const op_loc = self.tokenSourceLoc(self.bump());
            // F-026: a signed-suffix minimum (`128i8`) is legal under this
            // minus, through parentheses, as rustc's overflowing_literals lint.
            // The tokenizer is a plain value, so a copy is a free lookahead.
            var look = self.tokenizer;
            var t = self.current;
            var opens: usize = 0;
            while (t.kind == .lparen) : (opens += 1) t = look.next();
            if (t.kind == .number) {
                var closed = true;
                var j: usize = 0;
                while (j < opens) : (j += 1) {
                    if (look.next().kind != .rparen) {
                        closed = false;
                        break;
                    }
                }
                if (closed) self.neg_allowed = t.raw;
            }
            const o = self.nestedParse(Expression, Parser.parseUnary) orelse return null;
            const uop = self.allocator.create(UnaryOp) catch return null;
            uop.* = .{ .op = .negate, .operand = o, .location = op_loc };
            return .{ .unary_op = uop };
        }
        if (self.current.kind == .bang) {
            const op_loc = self.tokenSourceLoc(self.bump());
            const o = self.nestedParse(Expression, Parser.parseUnary) orelse return null;
            const uop = self.allocator.create(UnaryOp) catch return null;
            uop.* = .{ .op = .not, .operand = o, .location = op_loc };
            return .{ .unary_op = uop };
        }
        if (self.current.kind == .tilde) {
            const op_loc = self.tokenSourceLoc(self.bump());
            const o = self.nestedParse(Expression, Parser.parseUnary) orelse return null;
            const uop = self.allocator.create(UnaryOp) catch return null;
            uop.* = .{ .op = .bitnot, .operand = o, .location = op_loc };
            return .{ .unary_op = uop };
        }
        // Skip & and &mut reference-taking operators
        if (self.current.kind == .ampersand) {
            _ = self.bump();
            _ = self.matchIdent("mut");
            return self.parsePostfix();
        }
        return self.parsePostfix();
    }

    fn parsePostfix(self: *Parser) ?Expression {
        const start_loc = self.currentSourceLoc();
        var expr = self.parsePrimary() orelse return null;
        while (true) {
            if (self.current.kind == .dot) {
                // Member access or method call
                _ = self.bump();
                if (self.current.kind != .ident) {
                    self.addError("expected identifier after '.'");
                    return expr;
                }
                const member_raw = self.bump().text;
                const member = snakeToCamel(self.allocator, member_raw);

                if (self.current.kind == .lparen) {
                    // Method call: expr.method(args)
                    _ = self.bump();
                    const args = self.parseArgList();
                    const arg_locs = self.last_arg_locs;
                    // `.clone()` is a Rust borrow-checker artifact — in Runar
                    // values are copied by default, so strip it and keep the
                    // receiver expression unchanged.
                    if (args.len == 0 and std.mem.eql(u8, member, "clone")) {
                        continue;
                    }
                    switch (expr) {
                        .identifier => |id| {
                            if (std.mem.eql(u8, id, "self")) {
                                // self.method(args) -> MethodCall{object="this", method=member}
                                const mc = self.allocator.create(MethodCall) catch return null;
                                mc.* = .{ .object = "this", .method = member, .args = args, .arg_locs = arg_locs };
                                expr = .{ .method_call = mc };
                            } else {
                                const mc = self.allocator.create(MethodCall) catch return null;
                                mc.* = .{ .object = id, .method = member, .args = args, .arg_locs = arg_locs };
                                expr = .{ .method_call = mc };
                            }
                        },
                        else => {
                            const mc = self.allocator.create(MethodCall) catch return null;
                            mc.* = .{ .object = "unknown", .method = member, .args = args, .arg_locs = arg_locs };
                            expr = .{ .method_call = mc };
                        },
                    }
                } else {
                    // Property access: expr.property
                    switch (expr) {
                        .identifier => |id| {
                            if (std.mem.eql(u8, id, "self")) {
                                // self.property -> PropertyAccess{object="this", property=member}
                                expr = .{ .property_access = .{ .object = "this", .property = member } };
                            } else {
                                expr = .{ .property_access = .{ .object = id, .property = member } };
                                if (std.mem.eql(u8, id, "this")) self.refuseBareThisTarget(expr, start_loc);
                            }
                        },
                        else => {
                            expr = .{ .property_access = .{ .object = "unknown", .property = member } };
                        },
                    }
                }
            } else if (self.current.kind == .colon_colon) {
                // Path separator: Type::method — take the last segment
                _ = self.bump();
                if (self.current.kind == .ident) {
                    const path_name = snakeToCamel(self.allocator, self.bump().text);
                    expr = .{ .identifier = path_name };
                }
            } else if (self.current.kind == .lbracket) {
                // Index access: expr[index]
                _ = self.bump();
                const idx = self.parseExpression() orelse return null;
                _ = self.expect(.rbracket);
                const ia = self.allocator.create(IndexAccess) catch return null;
                ia.* = .{ .object = expr, .index = idx };
                expr = .{ .index_access = ia };
            } else if (self.current.kind == .lparen) {
                // Direct call: expr(...)
                switch (expr) {
                    .identifier => |id| {
                        _ = self.bump();
                        const args = self.parseArgList();
                        const arg_locs = self.last_arg_locs;
                        const call = self.allocator.create(CallExpr) catch return null;
                        call.* = .{ .callee = id, .args = args, .arg_locs = arg_locs };
                        expr = .{ .call = call };
                    },
                    else => break,
                }
            } else break;
        }
        return expr;
    }

    fn parsePrimary(self: *Parser) ?Expression {
        return switch (self.current.kind) {
            .number => blk: {
                const tok = self.bump();
                break :blk self.numberLiteral(tok);
            },
            .hex_string => blk: {
                const tok = self.bump();
                break :blk Expression{ .literal_bytes = .{ .value = tok.text, .location = self.tokenSourceLoc(tok) } };
            },
            .lparen => blk: {
                const open = self.bump();
                const inner_first = self.current;
                const inner = self.parseExpression() orelse break :blk null;
                if (self.expect(.rparen)) |close| self.operand_locs.recordParen(self.allocator, open, inner_first, close);
                break :blk inner;
            },
            .lbracket => blk: {
                // Array literal: [a, b, c]
                break :blk self.parseArrayLiteral();
            },
            .ident => blk: {
                const tok = self.bump();
                const name = tok.text;

                if (std.mem.eql(u8, name, "true")) break :blk Expression{ .literal_bool = true };
                if (std.mem.eql(u8, name, "false")) break :blk Expression{ .literal_bool = false };
                if (std.mem.eql(u8, name, "self")) break :blk Expression{ .identifier = "self" };
                if (std.mem.eql(u8, name, "Self")) break :blk Expression{ .identifier = "Self" };

                // Map builtin names
                const mapped = mapBuiltin(self.allocator, name);
                break :blk Expression{ .identifier = mapped };
            },
            else => blk: {
                self.addErrorFmt("unexpected token: '{s}'", .{self.current.text});
                break :blk null;
            },
        };
    }

    /// N-464: the first token of the argument about to be parsed, as
    /// parse_ts.zig's `operandLoc` (null on `(`, whose inner expression
    /// this one-token view cannot see). A leading `&` / `&mut` is skipped:
    /// `parseUnary` drops it, so the argument node starts after it, which
    /// is where the other tiers' Rust-DSL parsers locate it.
    fn argLoc(self: *const Parser) ?types.SourceLocation {
        if (self.current.kind != .ampersand) {
            if (self.current.kind == .lparen) return null;
            return self.tokenSourceLoc(self.current);
        }
        // The tokenizer is a plain value, so a copy is a free lookahead.
        var look = self.tokenizer;
        var tok = look.next();
        if (tok.kind == .ident and std.mem.eql(u8, tok.text, "mut")) tok = look.next();
        if (tok.kind == .lparen) return null;
        return self.tokenSourceLoc(tok);
    }

    fn parseArgList(self: *Parser) []Expression {
        var args: std.ArrayListUnmanaged(Expression) = .empty;
        // N-464: published only once the whole list is parsed, so a call
        // nested inside an argument cannot clobber it.
        var locs: std.ArrayListUnmanaged(?types.SourceLocation) = .empty;
        defer self.last_arg_locs = if (locs.items.len == args.items.len) locs.items else &.{};
        while (self.current.kind != .rparen and self.current.kind != .eof) {
            const arg_loc = self.argLoc();
            const arg = self.parseExpression() orelse break;
            args.append(self.allocator, arg) catch {};
            locs.append(self.allocator, arg_loc) catch {};
            if (self.current.kind == .comma) {
                _ = self.bump();
            } else break;
        }
        _ = self.expect(.rparen);
        return args.items;
    }

    fn parseArrayLiteral(self: *Parser) ?Expression {
        _ = self.expect(.lbracket);
        var elements: std.ArrayListUnmanaged(Expression) = .empty;
        while (self.current.kind != .rbracket and self.current.kind != .eof) {
            const elem = self.parseExpression() orelse break;
            elements.append(self.allocator, elem) catch {};
            if (self.current.kind == .comma) {
                _ = self.bump();
            } else break;
        }
        _ = self.expect(.rbracket);
        return .{ .array_literal = elements.items };
    }

    // ---- Helpers ----

    fn isCompoundAssignOp(k: TokenKind) bool {
        return k == .plus_eq or k == .minus_eq or k == .star_eq or k == .slash_eq or k == .percent_eq;
    }

    fn binOpFromCompoundAssign(k: TokenKind) BinOperator {
        return switch (k) {
            .plus_eq => .add,
            .minus_eq => .sub,
            .star_eq => .mul,
            .slash_eq => .div,
            .percent_eq => .mod,
            else => unreachable, // N-057: guarded by isCompoundAssignOp above; no fallback to add
        };
    }

    test "N-057: binOpFromCompoundAssign has no silent fallback to add (Rust)" {
        // Proves: this file's source for binOpFromCompoundAssign's switch no longer
        // contains a default arm that maps every otherwise-unmapped compound
        // assignment token to the add operator. The needle is built by
        // concatenation so this assertion's own text cannot satisfy itself.
        // Does not prove runtime behavior of the removed default arm: every call
        // site already narrows to compound-assignment tokens via
        // isCompoundAssignOp (over the identical set the switch maps) before
        // calling binOpFromCompoundAssign, so that arm was unreachable before this
        // change and is `unreachable` now (a checked panic under Debug/ReleaseSafe,
        // undefined behavior under ReleaseFast/ReleaseSmall) — this test cannot and
        // does not exercise that code path directly.
        const bad_arm = "else " ++ "=> ." ++ "add";
        const src = @embedFile("parse_rust.zig");
        try std.testing.expect(std.mem.indexOf(u8, src, bad_arm) == null);
    }

    /// F-026: a number token's `text` becomes the canonical decimal value of
    /// its literal (`raw` keeps the literal as written), validated against
    /// this surface's host-language rules
    /// (packages/runar-compiler/src/passes/int-literal.ts). A malformed
    /// literal is refused with the shared `invalid <Language> integer literal`.
    fn normalizeNumber(self: *Parser, tok: Token) Token {
        if (tok.kind != .number) return tok;
        var t = tok;
        const lit = int_literal.parse(self.allocator, "rs", tok.raw) orelse {
            const msg = int_literal.invalidIntegerLiteral(self.allocator, "rs", tok.raw);
            const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, tok.line, lex_diag.diagCol(tok.col), msg }) catch msg;
            self.errors.append(self.allocator, f) catch {};
            t.text = "0";
            return t;
        };
        t.text = if (lit.small) |v| (std.fmt.allocPrint(self.allocator, "{d}", .{v}) catch "0") else lit.big.?;
        t.neg_only = lit.neg_only;
        return t;
    }

    fn fetch(self: *Parser) Token {
        return self.normalizeNumber(self.tokenizer.next());
    }

    /// F-026: the AST value of a (normalized) number token.
    fn numberLiteral(self: *Parser, tok: Token) ?Expression {
        if (tok.neg_only) {
            const ok = if (self.neg_allowed) |p| p.ptr == tok.raw.ptr else false;
            if (!ok) {
                const msg = int_literal.invalidIntegerLiteral(self.allocator, "rs", tok.raw);
                const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, tok.line, lex_diag.diagCol(tok.col), msg }) catch msg;
                self.errors.append(self.allocator, f) catch {};
                return null;
            }
        }
        if (std.fmt.parseInt(i64, tok.text, 10)) |v| return Expression{ .literal_int = v } else |_| {}
        return Expression{ .literal_bigint = tok.text };
    }

};


/// F-0189: the digits of a loop-endpoint literal, with underscores and the
/// type suffix removed exactly as `parseNumberLiteral` removes them, but with
/// nothing cut at a fixed buffer, so a long literal reaches
/// `loop_condition.readEndpoint` whole and is refused there rather than read
/// as a shorter number. On allocation failure the text is returned as
/// written, which `readEndpoint` refuses.
fn stripLoopLiteral(allocator: std.mem.Allocator, text: []const u8) []const u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    for (text) |ch| {
        if ((ch == 'i' or ch == 'u') and out.items.len > 0) break;
        if (ch != '_') out.append(allocator, ch) catch return text;
    }
    return out.items;
}

/// Parse a number literal, stripping underscores and type suffixes.
fn parseNumberLiteral(text: []const u8) i64 {
    var stripped_buf: [64]u8 = undefined;
    var stripped_len: usize = 0;
    for (text) |ch| {
        // Stop at type suffix (i128, u64, etc.)
        if ((ch == 'i' or ch == 'u') and stripped_len > 0) break;
        if (ch != '_' and stripped_len < stripped_buf.len) {
            stripped_buf[stripped_len] = ch;
            stripped_len += 1;
        }
    }
    const stripped = stripped_buf[0..stripped_len];
    return std.fmt.parseInt(i64, stripped, 0) catch 0;
}

// ============================================================================
// Tests
// ============================================================================

test "rust tokenizer basics" {
    var t = Tokenizer.init("#[runar::contract] struct P2PKH { }");
    try std.testing.expectEqual(TokenKind.hash_bracket, t.next().kind);
    const id1 = t.next();
    try std.testing.expectEqualStrings("runar", id1.text);
    try std.testing.expectEqual(TokenKind.colon_colon, t.next().kind);
    const id2 = t.next();
    try std.testing.expectEqualStrings("contract", id2.text);
    try std.testing.expectEqual(TokenKind.rbracket, t.next().kind);
    const id3 = t.next();
    try std.testing.expectEqualStrings("struct", id3.text);
    const id4 = t.next();
    try std.testing.expectEqualStrings("P2PKH", id4.text);
    try std.testing.expectEqual(TokenKind.lbrace, t.next().kind);
    try std.testing.expectEqual(TokenKind.rbrace, t.next().kind);
    try std.testing.expectEqual(TokenKind.eof, t.next().kind);
}

test "rust tokenizer operators" {
    var t = Tokenizer.init("== != <= >= << >> && || += -= -> :: ..");
    const expected = [_]TokenKind{
        .eqeq,     .bang_eq,    .lt_eq,     .gt_eq,
        .lshift,   .rshift,     .amp_amp,   .pipe_pipe,
        .plus_eq,  .minus_eq,   .arrow,     .colon_colon,
        .dot_dot,  .eof,
    };
    for (expected) |e| try std.testing.expectEqual(e, t.next().kind);
}

test "rust tokenizer assert macro" {
    var t = Tokenizer.init("assert!(x) assert_eq!(a, b)");
    const tok1 = t.next();
    try std.testing.expectEqual(TokenKind.ident, tok1.kind);
    try std.testing.expectEqualStrings("assert!", tok1.text);
    try std.testing.expectEqual(TokenKind.lparen, t.next().kind);
    try std.testing.expectEqual(TokenKind.ident, t.next().kind); // x
    try std.testing.expectEqual(TokenKind.rparen, t.next().kind);
    const tok2 = t.next();
    try std.testing.expectEqual(TokenKind.ident, tok2.kind);
    try std.testing.expectEqualStrings("assert_eq!", tok2.text);
}

test "rust tokenizer hex literal" {
    var t = Tokenizer.init("0xff 0xDEAD");
    const n1 = t.next();
    try std.testing.expectEqual(TokenKind.hex_string, n1.kind);
    try std.testing.expectEqualStrings("ff", n1.text);
    const n2 = t.next();
    try std.testing.expectEqual(TokenKind.hex_string, n2.kind);
    try std.testing.expectEqualStrings("DEAD", n2.text);
}

test "rust tokenizer double-quoted string" {
    var t = Tokenizer.init("\"hello\"");
    const tok = t.next();
    try std.testing.expectEqual(TokenKind.hex_string, tok.kind);
    try std.testing.expectEqualStrings("hello", tok.text);
}

test "rust tokenizer comments" {
    var t = Tokenizer.init("// line comment\nstruct /* block\n comment */ X { }");
    try std.testing.expectEqualStrings("struct", t.next().text);
    try std.testing.expectEqualStrings("X", t.next().text);
    try std.testing.expectEqual(TokenKind.lbrace, t.next().kind);
    try std.testing.expectEqual(TokenKind.rbrace, t.next().kind);
    try std.testing.expectEqual(TokenKind.eof, t.next().kind);
}

test "snake_to_camel conversion" {
    const alloc = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectEqualStrings("pubKeyHash", snakeToCamel(a, "pub_key_hash"));
    try std.testing.expectEqualStrings("checkSig", snakeToCamel(a, "check_sig"));
    try std.testing.expectEqualStrings("count", snakeToCamel(a, "count"));
    try std.testing.expectEqualStrings("txPreimage", snakeToCamel(a, "tx_preimage"));
}

test "parse P2PKH contract (Rust DSL)" {
    const source =
        \\use runar::prelude::*;
        \\
        \\#[runar::contract]
        \\struct P2PKH {
        \\    #[readonly]
        \\    pub_key_hash: Addr,
        \\}
        \\
        \\impl P2PKH {
        \\    pub fn unlock(&self, sig: Sig, pub_key: PubKey) {
        \\        assert!(hash160(pub_key) == self.pub_key_hash);
        \\        assert!(check_sig(sig, pub_key));
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseRust(arena.allocator(), source, "P2PKH.runar.rs");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    try std.testing.expect(r.contract != null);
    const c = r.contract.?;
    try std.testing.expectEqualStrings("P2PKH", c.name);
    try std.testing.expectEqual(ParentClass.smart_contract, c.parent_class);
    try std.testing.expectEqual(@as(usize, 1), c.properties.len);
    try std.testing.expectEqualStrings("pubKeyHash", c.properties[0].name);
    try std.testing.expectEqual(RunarType.addr, c.properties[0].type_info);
    try std.testing.expect(c.properties[0].readonly);
    try std.testing.expectEqual(@as(usize, 1), c.constructor.params.len);
    try std.testing.expectEqual(@as(usize, 1), c.methods.len);
    try std.testing.expectEqualStrings("unlock", c.methods[0].name);
    try std.testing.expect(c.methods[0].is_public);
    try std.testing.expectEqual(@as(usize, 2), c.methods[0].params.len);
    try std.testing.expectEqual(@as(usize, 2), c.methods[0].body.len);
}

test "parse Counter contract (stateful, Rust DSL)" {
    const source =
        \\use runar::prelude::*;
        \\
        \\#[runar::contract]
        \\pub struct Counter {
        \\    pub count: Bigint,
        \\}
        \\
        \\impl Counter {
        \\    pub fn increment(&mut self) {
        \\        self.count += 1;
        \\    }
        \\
        \\    pub fn decrement(&mut self) {
        \\        assert!(self.count > 0);
        \\        self.count -= 1;
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseRust(arena.allocator(), source, "Counter.runar.rs");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract.?;
    try std.testing.expectEqualStrings("Counter", c.name);
    try std.testing.expectEqual(ParentClass.stateful_smart_contract, c.parent_class);
    try std.testing.expectEqual(@as(usize, 1), c.properties.len);
    try std.testing.expectEqualStrings("count", c.properties[0].name);
    try std.testing.expect(!c.properties[0].readonly);
    try std.testing.expectEqual(@as(usize, 2), c.methods.len);
    try std.testing.expectEqualStrings("increment", c.methods[0].name);
    try std.testing.expect(c.methods[0].is_public);
    try std.testing.expectEqualStrings("decrement", c.methods[1].name);
}

test "parse Auction contract (Rust DSL)" {
    const source =
        \\use runar::prelude::*;
        \\
        \\#[runar::contract]
        \\struct Auction {
        \\    #[readonly]
        \\    auctioneer: PubKey,
        \\    highest_bidder: PubKey,
        \\    highest_bid: Bigint,
        \\    #[readonly]
        \\    deadline: Bigint,
        \\}
        \\
        \\impl Auction {
        \\    pub fn bid(&mut self, sig: Sig, bidder: PubKey, bid_amount: Bigint) {
        \\        assert!(check_sig(sig, bidder));
        \\        assert!(bid_amount > self.highest_bid);
        \\        self.highest_bidder = bidder;
        \\        self.highest_bid = bid_amount;
        \\    }
        \\
        \\    pub fn close(&mut self, sig: Sig) {
        \\        assert!(check_sig(sig, self.auctioneer));
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseRust(arena.allocator(), source, "Auction.runar.rs");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract.?;
    try std.testing.expectEqualStrings("Auction", c.name);
    try std.testing.expectEqual(@as(usize, 4), c.properties.len);
    try std.testing.expect(c.properties[0].readonly); // auctioneer
    try std.testing.expect(!c.properties[1].readonly); // highest_bidder
    try std.testing.expect(!c.properties[2].readonly); // highest_bid
    try std.testing.expect(c.properties[3].readonly); // deadline
    try std.testing.expectEqual(@as(usize, 2), c.methods.len);
}

test "parse BoundedLoop contract with for..in range (Rust DSL)" {
    const source =
        \\use runar::prelude::*;
        \\
        \\#[runar::contract]
        \\struct BoundedLoop {
        \\    #[readonly]
        \\    expected_sum: Int,
        \\}
        \\
        \\impl BoundedLoop {
        \\    pub fn verify(&self, start: Int) {
        \\        let mut sum: Int = 0;
        \\        for i in 0..5 {
        \\            sum = sum + start + i;
        \\        }
        \\        assert!(sum == self.expected_sum);
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseRust(arena.allocator(), source, "BoundedLoop.runar.rs");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract.?;
    try std.testing.expectEqualStrings("BoundedLoop", c.name);
    try std.testing.expectEqual(@as(usize, 1), c.methods.len);
    // Method body: let, for, assert
    try std.testing.expectEqual(@as(usize, 3), c.methods[0].body.len);
    // Check the for loop
    const for_stmt = c.methods[0].body[1].for_stmt;
    try std.testing.expectEqualStrings("i", for_stmt.var_name);
    try std.testing.expectEqual(@as(i64, 0), for_stmt.init_value);
    try std.testing.expectEqual(@as(i64, 5), for_stmt.bound);
}

test "parse PropertyInitializers with init method (Rust DSL)" {
    const source =
        \\use runar::prelude::*;
        \\
        \\#[runar::contract]
        \\struct PropertyInitializers {
        \\    count: Int,
        \\    #[readonly]
        \\    max_count: Int,
        \\    #[readonly]
        \\    active: Bool,
        \\}
        \\
        \\impl PropertyInitializers {
        \\    fn init(&mut self) {
        \\        self.count = 0;
        \\        self.active = true;
        \\    }
        \\
        \\    pub fn increment(&mut self, amount: Int) {
        \\        assert!(self.active);
        \\        self.count = self.count + amount;
        \\        assert!(self.count <= self.max_count);
        \\    }
        \\
        \\    pub fn reset(&mut self) {
        \\        self.count = 0;
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseRust(arena.allocator(), source, "PropertyInitializers.runar.rs");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract.?;
    try std.testing.expectEqualStrings("PropertyInitializers", c.name);

    // count should have initializer (0), active should have initializer (true)
    try std.testing.expect(c.properties[0].initializer != null); // count = 0
    try std.testing.expect(c.properties[2].initializer != null); // active = true

    // Only maxCount should be in the constructor params (uninitialised + readonly)
    try std.testing.expectEqual(@as(usize, 1), c.constructor.params.len);
    try std.testing.expectEqualStrings("maxCount", c.constructor.params[0].name);

    // init() should NOT appear in methods
    try std.testing.expectEqual(@as(usize, 2), c.methods.len);
    try std.testing.expectEqualStrings("increment", c.methods[0].name);
    try std.testing.expectEqualStrings("reset", c.methods[1].name);
}

test "parse number literal with underscores and suffix" {
    try std.testing.expectEqual(@as(i64, 1000000), parseNumberLiteral("1_000_000"));
    try std.testing.expectEqual(@as(i64, 42), parseNumberLiteral("42i128"));
    try std.testing.expectEqual(@as(i64, 100), parseNumberLiteral("100u64"));
    try std.testing.expectEqual(@as(i64, 0), parseNumberLiteral("0"));
}

test "parse bare impl without #[runar::methods] (Rust DSL)" {
    const source =
        \\use runar::prelude::*;
        \\
        \\#[runar::contract]
        \\pub struct Counter {
        \\    count: Bigint,
        \\}
        \\
        \\impl Counter {
        \\    pub fn increment(&mut self) {
        \\        self.count += 1;
        \\    }
        \\
        \\    fn helper(&self) {
        \\        assert!(self.count > 0);
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseRust(arena.allocator(), source, "Counter.runar.rs");
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract.?;
    try std.testing.expectEqual(@as(usize, 2), c.methods.len);
    try std.testing.expectEqualStrings("increment", c.methods[0].name);
    try std.testing.expect(c.methods[0].is_public);
    try std.testing.expectEqualStrings("helper", c.methods[1].name);
    try std.testing.expect(!c.methods[1].is_public);
}

test "parse multiple impl blocks merge in order (Rust DSL)" {
    const source =
        \\use runar::prelude::*;
        \\
        \\#[runar::contract]
        \\struct Multi {
        \\    #[readonly]
        \\    x: Bigint,
        \\}
        \\
        \\impl Multi {
        \\    pub fn first(&self) {
        \\        assert!(self.x > 0);
        \\    }
        \\}
        \\
        \\impl Multi {
        \\    pub fn second(&self) {
        \\        assert!(self.x < 100);
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseRust(arena.allocator(), source, "Multi.runar.rs");
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract.?;
    try std.testing.expectEqual(@as(usize, 2), c.methods.len);
    try std.testing.expectEqualStrings("first", c.methods[0].name);
    try std.testing.expectEqualStrings("second", c.methods[1].name);
}

test "parse impl before struct (Rust DSL)" {
    const source =
        \\use runar::prelude::*;
        \\
        \\impl Early {
        \\    pub fn check(&self) {
        \\        assert!(self.x > 0);
        \\    }
        \\}
        \\
        \\#[runar::contract]
        \\struct Early {
        \\    #[readonly]
        \\    x: Bigint,
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseRust(arena.allocator(), source, "Early.runar.rs");
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract.?;
    try std.testing.expectEqualStrings("Early", c.name);
    try std.testing.expectEqual(@as(usize, 1), c.methods.len);
    try std.testing.expectEqualStrings("check", c.methods[0].name);
}

test "reject #[runar::methods] attribute (Rust DSL)" {
    const source =
        \\use runar::prelude::*;
        \\
        \\#[runar::contract]
        \\struct Old {
        \\    #[readonly]
        \\    x: Bigint,
        \\}
        \\
        \\#[runar::methods(Old)]
        \\impl Old {
        \\    pub fn check(&self) {
        \\        assert!(self.x > 0);
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseRust(arena.allocator(), source, "Old.runar.rs");
    var found = false;
    for (r.errors) |err| {
        if (std.mem.indexOf(u8, err, "#[runar::methods]") != null) found = true;
    }
    try std.testing.expect(found);
}

test "reject #[public] attribute (Rust DSL)" {
    const source =
        \\use runar::prelude::*;
        \\
        \\#[runar::contract]
        \\struct Old {
        \\    #[readonly]
        \\    x: Bigint,
        \\}
        \\
        \\impl Old {
        \\    #[public]
        \\    pub fn check(&self) {
        \\        assert!(self.x > 0);
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseRust(arena.allocator(), source, "Old.runar.rs");
    var found = false;
    for (r.errors) |err| {
        if (std.mem.indexOf(u8, err, "#[public]") != null) found = true;
    }
    try std.testing.expect(found);
}

/// N-138: the compile-time integer value of a loop-start expression, or null.
///
/// Accepts a literal and a NEGATED literal. The negated form is the gap this
/// helper exists for: every surface parser in this tier recognised a bare
/// `.number` (or a folded `.literal_int`) and let `-1` fall through to the
/// discard path, so a loop written with a negative start unrolled from 0 — a
/// different program from the one the source describes, and byte-divergent
/// from the other six tiers with no size difference to notice it by.
fn loopStartLiteral(expr: types.Expression) ?i64 {
    return switch (expr) {
        .literal_int => |v| v,
        .unary_op => |u| switch (u.op) {
            .negate => switch (u.operand) {
                .literal_int => |v| -v,
                else => null,
            },
            else => null,
        },
        else => null,
    };
}
