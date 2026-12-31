//! Pass 1 (Java frontend): Hand-written tokenizer + recursive descent parser for .runar.java files.
//!
//! Parses Java contract syntax into the Runar IR ContractNode. This mirrors the
//! authoritative surface spec in `compilers/java/src/main/java/runar/compiler/frontend/JavaParser.java`.
//!
//! Syntax conventions:
//!   - `package runar.examples.name;` at top (ignored)
//!   - `import ...;` declarations (ignored — no type resolution in this subset)
//!   - Package-private class extending `SmartContract` or `StatefulSmartContract`
//!   - `@Readonly` annotation on fields marks them readonly; otherwise mutable (stateful only)
//!   - `@Public` annotation on methods marks them as spending entry points
//!   - `@Stateful` annotation at class level (optional; derived from the base class)
//!   - Field initializers accept literal values only: `BigInteger.ZERO/ONE/TWO/TEN`,
//!     `BigInteger.valueOf(n)`, `true`/`false`, `ByteString.fromHex("...")`.
//!   - Constructor must call `super(...)` as first statement; `this.x = x` assignments follow.
//!   - Statements: variable decl (`Type name = expr;`), assignment, `if`/`else`, `for`, `return`, expression.
//!   - Expressions: identifier, int/bool literal, `X.fromHex("hex")` → ByteStringLiteral,
//!     `BigInteger.valueOf(N)` and `BigInteger.{ZERO,ONE,TWO,TEN}` → BigIntLiteral,
//!     binary ops, unary ops, method calls, member access, `this.foo`, ternary, array access,
//!     array literal (`new T[]{…}`).
//!   - Types: `boolean`/`Boolean`, `BigInteger`/`Bigint`, Rúnar domain types, `FixedArray<T, N>`.

const std = @import("std");

/// F-0363: the Rúnar byte-string types that carry a static `fromHex` in the
/// Java surface (runar.lang.types.*).
const JAVA_BYTESTRING_FACTORY_TYPES = [_][]const u8{
    "ByteString", "PubKey",      "Sig",       "Addr",            "Sha256",   "Sha256Digest", "Ripemd160",
    "Point",      "P256Point",   "P384Point", "SigHashPreimage", "RabinSig", "RabinPubKey",  "OpCodeType",
};

/// F-0363: marker identifier for the collapsed `runar.lang.types` package
/// prefix (not a valid Java identifier, so it cannot collide with a name).
const RUNAR_LANG_TYPES = "runar.lang.types";

fn isByteStringFactoryType(name: []const u8) bool {
    for (JAVA_BYTESTRING_FACTORY_TYPES) |t| {
        if (std.mem.eql(u8, t, name)) return true;
    }
    return false;
}
const lex_diag = @import("lex_diag.zig");
const int_literal = @import("int_literal.zig");
const types = @import("../ir/types.zig");
const operand_loc = @import("operand_loc.zig");
const loop_condition = @import("loop_condition.zig");

const Allocator = std.mem.Allocator;
const input_limits = @import("../frontend/input_limits.zig");
const sighash_directive = @import("../frontend/sighash_directive.zig");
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

/// Used only when the positioned message runs out of memory.
var unicode_escape_fallback = [_][]const u8{"unicode escape (\\u) is not allowed in a .runar.java source file; write the character itself"};

/// javac turns `\uXXXX` into its character before it looks for comments, strings
/// or tokens, and no hand-written `.runar.java` lexer does. An escaped line feed
/// after `//` was code in the Java tier and a comment in the other six. Every tier
/// refuses such an escape anywhere in the source, on the raw text. A backslash
/// starts one only if an even number of backslashes stands directly before it.
/// Line is 1 + the number of `\n` before it; column is 1 + the UTF-8 bytes between
/// the last `\n` and it.
/// Returns the offset of the first one, or null.
fn unicodeEscape(source: []const u8) ?usize {
    var i: usize = 0;
    while (i + 1 < source.len) : (i += 1) {
        if (source[i] != '\\') continue;
        if (source[i + 1] == '\\') {
            i += 1;
        } else if (source[i + 1] == 'u') return i;
    }
    return null;
}

pub fn parseJava(allocator: Allocator, source: []const u8, file_name: []const u8) ParseResult {
    // DoS-bound size guard, enforced at every exported parser entry,
    // not just runPipeline's Pass 0. N-136.
    if (input_limits.sourceSizeGuardErrors(allocator, source)) |errs| {
        return .{ .contract = null, .errors = errs };
    }
    // X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
    if (input_limits.loneCrGuardErrors(allocator, source)) |errs| {
        return .{ .contract = null, .errors = errs };
    }
    if (unicodeEscape(source)) |i| {
        const line = 1 + std.mem.count(u8, source[0..i], "\n");
        const line_start = if (std.mem.lastIndexOfScalar(u8, source[0..i], '\n')) |p| p + 1 else 0;
        const text = std.fmt.allocPrint(allocator, "unicode escape (\\u) at line {d}, column {d} is not allowed in a .runar.java source file; write the character itself", .{ line, i - line_start + 1 }) catch return .{ .contract = null, .errors = unicode_escape_fallback[0..] };
        const errs = allocator.alloc([]const u8, 1) catch return .{ .contract = null, .errors = unicode_escape_fallback[0..] };
        errs[0] = text;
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
    const errs = lex_diag.prepend(allocator, lex_diag.prependUnexpected(allocator, r.errors, file_name, t.unexpected), file_name, lex_diag.UNTERMINATED_STRING_LITERAL, t.unterminated);
    const errs2 = lex_diag.prepend(allocator, errs, file_name, lex_diag.JAVA_CHAR_LITERAL, t.char_literal);
    // F-0386: an unclosed block comment used to end the file silently.
    return .{ .contract = r.contract, .errors = lex_diag.prepend(allocator, errs2, file_name, lex_diag.UNTERMINATED_BLOCK_COMMENT, t.unterminated_comment) };
}

// ============================================================================
// Token Types
// ============================================================================

const TokenKind = enum {
    eof,
    ident,
    number,
    string_literal,
    lparen,
    rparen,
    lbrace,
    rbrace,
    lbracket,
    rbracket,
    semicolon,
    comma,
    dot,
    colon,
    question,
    at, // @ annotation marker
    assign,
    eqeq,
    bang_eq,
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
    lshift_eq,
    rshift_eq,
    amp_eq,
    pipe_eq,
    caret_eq,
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

const Tokenizer = struct {
    source: []const u8,
    /// F-011: the first unterminated quoted literal, if any.
    unterminated: ?lex_diag.Pos = null,
    /// N-214: the first unrecognised character, if any.
    unexpected: ?lex_diag.Unexpected = null,
    /// F-011: the first Java char literal, if any (refused like the TS reference).
    char_literal: ?lex_diag.Pos = null,
    /// F-0386: the opening `/*` of the first unclosed block comment, if any.
    unterminated_comment: ?lex_diag.Pos = null,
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
                // Line comment
                while (self.pos < self.source.len and self.source[self.pos] != '\n') _ = self.advance();
            } else if (c == '/' and self.peekAt(1) == '*') {
                // Block comment (includes /** ... */ Javadoc)
                const cl = self.line;
                const cc = self.col;
                _ = self.advance();
                _ = self.advance();
                var closed = false;
                while (self.pos < self.source.len) {
                    if (self.source[self.pos] == '*' and self.peekAt(1) == '/') {
                        _ = self.advance();
                        _ = self.advance();
                        closed = true;
                        break;
                    }
                    _ = self.advance();
                }
                // F-0386: an unclosed comment is reported at its opening `/*`.
                if (!closed and self.unterminated_comment == null) {
                    self.unterminated_comment = .{ .line = cl, .col = cc };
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

        // Double-quoted string literal
        if (c == '"') {
            _ = self.advance();
            // F-011: a literal that reaches a line break (escaped or not) or
            // end of file is unterminated; it must never run on into the
            // following lines.
            while (self.pos < self.source.len and self.source[self.pos] != '"' and self.source[self.pos] != '\n' and self.source[self.pos] != '\r') {
                if (self.source[self.pos] == '\\') {
                    const nx = self.peekAt(1);
                    if (self.pos + 1 >= self.source.len or nx == '\n' or nx == '\r') break;
                    _ = self.advance();
                }
                _ = self.advance();
            }
            const content_end = self.pos;
            if (self.pos < self.source.len and self.source[self.pos] == '"') {
                _ = self.advance();
            } else if (self.unterminated == null) {
                self.unterminated = .{ .line = sl, .col = sc };
            }
            return .{ .kind = .string_literal, .text = self.source[start + 1 .. content_end], .line = sl, .col = sc };
        }

        // F-011: a char literal is refused (the TS reference's diagnostic);
        // record it and let the character be tokenized as before.
        if (c == '\'' and self.char_literal == null) {
            self.char_literal = .{ .line = sl, .col = sc };
        }

        // Numbers: decimal, hex (0x...), long suffix (L)
        if (c >= '0' and c <= '9') {
            // F-026: the whole glued [0-9A-Za-z_] run is one Java integer
            // literal (JLS 3.10.1), with Java's value.
            while (self.pos < self.source.len and int_literal.isNumberContinue(self.source[self.pos])) _ = self.advance();
            const lit_text = self.source[start..self.pos];
            return .{ .kind = .number, .text = lit_text, .raw = lit_text, .line = sl, .col = sc };
        }

        // Identifiers and keywords
        if (isIdentStart(c)) {
            while (self.pos < self.source.len and isIdentChar(self.source[self.pos])) _ = self.advance();
            const text = self.source[start..self.pos];
            return .{ .kind = .ident, .text = text, .line = sl, .col = sc };
        }

        // Operators / punctuation — advance one char, then peek
        _ = self.advance();
        const c2 = self.peek();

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
            '.' => .{ .kind = .dot, .text = t, .line = sl, .col = sc },
            ':' => .{ .kind = .colon, .text = t, .line = sl, .col = sc },
            '?' => .{ .kind = .question, .text = t, .line = sl, .col = sc },
            '@' => .{ .kind = .at, .text = t, .line = sl, .col = sc },
            '~' => .{ .kind = .tilde, .text = t, .line = sl, .col = sc },
            '^' => if (c2 == '=') blk: {
                _ = self.advance();
                break :blk .{ .kind = .caret_eq, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .caret, .text = t, .line = sl, .col = sc },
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
                if (self.peek() == '=') {
                    _ = self.advance();
                    break :blk2 .{ .kind = .lshift_eq, .text = self.source[start..self.pos], .line = sl, .col = sc };
                }
                break :blk2 .{ .kind = .lshift, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .lt, .text = t, .line = sl, .col = sc },
            '>' => if (c2 == '=') blk: {
                _ = self.advance();
                break :blk .{ .kind = .gt_eq, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else if (c2 == '>') blk2: {
                _ = self.advance();
                if (self.peek() == '=') {
                    _ = self.advance();
                    break :blk2 .{ .kind = .rshift_eq, .text = self.source[start..self.pos], .line = sl, .col = sc };
                }
                break :blk2 .{ .kind = .rshift, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .gt, .text = t, .line = sl, .col = sc },
            '+' => if (c2 == '=') blk: {
                _ = self.advance();
                break :blk .{ .kind = .plus_eq, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else if (c2 == '+') blk2: {
                _ = self.advance();
                break :blk2 .{ .kind = .plus_plus, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .plus, .text = t, .line = sl, .col = sc },
            '-' => if (c2 == '=') blk: {
                _ = self.advance();
                break :blk .{ .kind = .minus_eq, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else if (c2 == '-') blk2: {
                _ = self.advance();
                break :blk2 .{ .kind = .minus_minus, .text = self.source[start..self.pos], .line = sl, .col = sc };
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
            } else if (c2 == '=') blk2: {
                _ = self.advance();
                break :blk2 .{ .kind = .amp_eq, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .ampersand, .text = t, .line = sl, .col = sc },
            '|' => if (c2 == '|') blk: {
                _ = self.advance();
                break :blk .{ .kind = .pipe_pipe, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else if (c2 == '=') blk2: {
                _ = self.advance();
                break :blk2 .{ .kind = .pipe_eq, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .pipe, .text = t, .line = sl, .col = sc },
            // A char literal's quote was recorded above (F-011); it keeps its
            // own diagnostic.
            '\'' => .{ .kind = .ident, .text = t, .line = sl, .col = sc },
            else => self.unexpectedChar(start, sl, sc),
        };
    }

    fn isIdentStart(c: u8) bool {
        return (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or c == '_' or c == '$';
    }

    fn isIdentChar(c: u8) bool {
        return isIdentStart(c) or (c >= '0' and c <= '9');
    }

};

// ============================================================================
// Type resolution
// ============================================================================

/// Map a Java type simple-name to a Runar TypeNode. Mirrors
/// JavaParser.resolveNamedType + the primitive-type switch.
fn resolveJavaType(name: []const u8) TypeNode {
    if (std.mem.eql(u8, name, "boolean") or std.mem.eql(u8, name, "Boolean")) {
        return .{ .primitive_type = .boolean };
    }
    if (std.mem.eql(u8, name, "Bigint") or std.mem.eql(u8, name, "BigInteger")) {
        return .{ .primitive_type = .bigint };
    }
    if (std.mem.eql(u8, name, "Ripemd160") or std.mem.eql(u8, name, "Hash160")) {
        return .{ .primitive_type = .ripemd160 };
    }
    // N-108: `docs/formats/java.md` publishes `Sha256Digest -> Sha256` in the
    // Java surface type table, and `runar.lang.types.Sha256Digest` is a real
    // importable type, so contracts spell it. Five tiers resolved it; Zig and
    // the Java tier itself did not, which made the Java compiler refuse the
    // exact name its own format guide documents.
    if (std.mem.eql(u8, name, "Sha256Digest")) {
        return .{ .primitive_type = .sha256 };
    }
    if (PrimitiveTypeName.fromTsString(name)) |ptn| return .{ .primitive_type = ptn };
    return .{ .custom_type = name };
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
    /// F-0360 round 2: `>` tokens still owed by a `>>` that closed two
    /// header type-argument lists.
    pending_type_arg_closers: u32 = 0,
    /// F-026: the text of the one number token a unary minus has just
    /// licensed to be its negation-only minimum (`2147483648`, `128i8`).
    neg_allowed: ?[]const u8 = null,
    /// F-0426: the text of the one string token that may be read as hex, the
    /// first argument of `X.fromHex(` or `asm(`.
    hex_allowed: ?[]const u8 = null,

    fn init(allocator: Allocator, source: []const u8, file_name: []const u8) Parser {
        var tokenizer = Tokenizer.init(source);
        const first = tokenizer.next();
        var p: Parser = .{
            .allocator = allocator,
            .tokenizer = tokenizer,
            .current = first,
            .file_name = file_name,
            .errors = .empty,
        };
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

    fn addErrorAtLoc(self: *Parser, loc: types.SourceLocation, msg: []const u8) void {
        const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, loc.line, lex_diag.diagCol(loc.column), msg }) catch return;
        self.errors.append(self.allocator, f) catch {};
    }

    /// Like `addErrorFmt`, but positioned at an explicit token rather than
    /// `self.current` (which has already moved past it by the time some
    /// errors are discovered to apply, e.g. an annotation's `@`).
    fn addErrorFmtAt(self: *Parser, tok: Token, comptime fmt: []const u8, args: anytype) void {
        const msg = std.fmt.allocPrint(self.allocator, fmt, args) catch return;
        const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, tok.line, lex_diag.diagCol(tok.col), msg }) catch return;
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

    /// F-0360: consume a declaration-header type list (`implements` /
    /// `throws`): one or more comma-separated, optionally dot-qualified type
    /// names, with a type-argument list when `generics` is set.
    fn skipTypeNameList(self: *Parser, generics: bool) void {
        self.pending_type_arg_closers = 0;
        while (true) {
            if (!self.skipHeaderType(generics, false)) return;
            if (self.pending_type_arg_closers > 0) {
                // `Foo<Bar>>`: a closer with no type-argument list to close.
                self.pending_type_arg_closers = 0;
                self.addErrorFmt("unexpected '>' after a type-argument list", .{});
                return;
            }
            if (!self.match(.comma)) return;
        }
    }

    /// F-0360 round 2: one header type, `Name(.Name)*` with an optional
    /// type-argument list and, inside type arguments, `[]` suffixes.
    fn skipHeaderType(self: *Parser, generics: bool, in_args: bool) bool {
        if (self.current.kind != .ident) {
            self.addErrorFmt("expected a type name, got '{s}'", .{self.current.text});
            return false;
        }
        _ = self.bump();
        while (self.current.kind == .dot) {
            _ = self.bump();
            if (self.current.kind != .ident) {
                self.addErrorFmt("expected a type name, got '{s}'", .{self.current.text});
                return false;
            }
            _ = self.bump();
        }
        if (generics and self.current.kind == .lt) {
            // F-213: one counted nesting level per type-argument list
            // (security review: `implements A<A<A<...` recursed unbounded).
            if (!self.enterNest()) return false;
            defer self.nest.exit();
            if (!self.skipHeaderTypeArgs()) return false;
        }
        while (in_args and self.pending_type_arg_closers == 0 and self.current.kind == .lbracket) {
            _ = self.bump();
            if (self.expect(.rbracket) == null) return false;
        }
        return true;
    }

    /// F-0360 round 2: a type-argument list `<A, ? extends B, C<D>[]>`. The
    /// first-round version counted angle brackets and stepped over every
    /// other token, braces included. `>>` closes two lists (one is owed).
    fn skipHeaderTypeArgs(self: *Parser) bool {
        _ = self.bump(); // '<'
        while (true) {
            if (self.current.kind == .question) {
                _ = self.bump();
                if (self.checkIdent("extends") or self.checkIdent("super")) {
                    _ = self.bump();
                    if (!self.skipHeaderType(true, true)) return false;
                }
            } else if (!self.skipHeaderType(true, true)) {
                return false;
            }
            if (self.pending_type_arg_closers > 0 or !self.match(.comma)) break;
        }
        if (self.pending_type_arg_closers > 0) {
            self.pending_type_arg_closers -= 1;
            return true;
        }
        switch (self.current.kind) {
            .gt => {
                _ = self.bump();
                return true;
            },
            .rshift => {
                _ = self.bump();
                self.pending_type_arg_closers = 1;
                return true;
            },
            else => {
                self.addErrorFmt("expected '>' to close a type-argument list, got '{s}'", .{self.current.text});
                return false;
            },
        }
    }

    /// F-0363: `T` or `runar.lang.types.T` with `T` a byte-string type.
    fn isByteStringFactoryReceiver(expr: Expression) bool {
        switch (expr) {
            .identifier => |id| return isByteStringFactoryType(id),
            .property_access => |pa| return std.mem.eql(u8, pa.object, RUNAR_LANG_TYPES) and isByteStringFactoryType(pa.property),
            else => return false,
        }
    }

    fn checkIdent(self: *const Parser, text: []const u8) bool {
        return self.current.kind == .ident and std.mem.eql(u8, self.current.text, text);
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
        self.skipPackageDecl();
        self.skipImportDecls();

        // Find the first class declaration (may be preceded by annotations / modifiers).
        var parent_class: ParentClass = .smart_contract;
        var contract_name: []const u8 = "";
        var properties: std.ArrayListUnmanaged(PropertyNode) = .empty;
        var constructor_method: ?MethodNode = null;
        var methods: std.ArrayListUnmanaged(MethodNode) = .empty;

        var found_class = false;
        while (self.current.kind != .eof) {
            // Skip annotations and modifiers before `class`
            self.skipClassHeaderCruft();
            if (self.checkIdent("class")) {
                _ = self.bump();
                if (self.current.kind != .ident) {
                    self.addError("expected class name");
                    return .{ .contract = null, .errors = self.errors.items };
                }
                contract_name = self.bump().text;

                // Require `extends SmartContract` or `extends StatefulSmartContract`
                if (!self.checkIdent("extends")) {
                    self.addErrorFmt("contract class '{s}' must extend SmartContract or StatefulSmartContract", .{contract_name});
                    return .{ .contract = null, .errors = self.errors.items };
                }
                _ = self.bump(); // consume 'extends'

                if (self.current.kind != .ident) {
                    self.addError("expected parent class name after 'extends'");
                    return .{ .contract = null, .errors = self.errors.items };
                }
                const parent_name_tok = self.bump();
                const parent_name = parent_name_tok.text;
                if (std.mem.eql(u8, parent_name, "SmartContract")) {
                    parent_class = .smart_contract;
                } else if (std.mem.eql(u8, parent_name, "StatefulSmartContract")) {
                    parent_class = .stateful_smart_contract;
                } else if (std.mem.eql(u8, parent_name, "UnsafeSmartContract")) {
                    parent_class = .unsafe_smart_contract;
                } else {
                    self.addErrorFmt(
                        "unknown parent class: '{s}', expected SmartContract, StatefulSmartContract, or UnsafeSmartContract",
                        .{parent_name},
                    );
                    return .{ .contract = null, .errors = self.errors.items };
                }

                // Optional `implements T, U` — ignored. F-0360: the list is
                // parsed, not skipped to the next `{`, so stray tokens are
                // refused.
                if (self.checkIdent("implements")) {
                    _ = self.bump();
                    self.skipTypeNameList(true);
                }

                if (self.expect(.lbrace) == null) return .{ .contract = null, .errors = self.errors.items };

                // Parse class members until matching `}`
                while (self.current.kind != .rbrace and self.current.kind != .eof) {
                    self.parseMember(contract_name, &properties, &constructor_method, &methods) catch break;
                }
                _ = self.expect(.rbrace);
                // F-0758: one class per file. A stray `;` declares nothing (as in javac).
                while (self.current.kind == .semicolon) _ = self.bump();
                if (self.current.kind != .eof) self.addError(lex_diag.JAVA_EXTRA_TOP_LEVEL_DECLARATION);
                found_class = true;
                break;
            } else if (self.current.kind == .eof) {
                break;
            } else {
                // F-0758 (review fixes): anything else ahead of the contract
                // class (`interface H {}`, `enum M { A }`, a stray token) used
                // to be skipped token by token and silently discarded.
                self.addErrorFmt("expected class declaration, got '{s}'", .{self.current.text});
                return .{ .contract = null, .errors = self.errors.items };
            }
        }

        if (!found_class) {
            self.addError("no class declaration found in Java source");
            return .{ .contract = null, .errors = self.errors.items };
        }

        // F-213 measure (B), before the recursive bare-assignment walk below.
        const ctor_too_deep = if (constructor_method) |cm| input_limits.stmtsTooDeep(cm.body, 1) != null else false;
        if (self.nest_error == null and !self.nest.exceeded) self.nest_error = input_limits.membersNestingError(self.allocator, self.file_name, properties.items, methods.items);
        if (self.nest.exceeded or ctor_too_deep or input_limits.membersTooDeep(properties.items, methods.items)) {
            self.refuseNesting();
            return .{ .contract = null, .errors = self.errors.items };
        }

        // N-023 (R49): refuse a bare property write before the user
        // constructor is folded into a ConstructorNode.
        self.checkBarePropertyAssignments(properties.items, constructor_method, methods.items);

        // Build ConstructorNode from a user-supplied constructor if present,
        // otherwise auto-generate from non-initialized properties.
        const constructor: ConstructorNode = if (constructor_method) |cm|
            self.methodToConstructor(cm)
        else
            self.autoGenerateConstructor(properties.items);

        return .{
            .contract = ContractNode{
                .name = contract_name,
                .parent_class = parent_class,
                .properties = properties.items,
                .constructor = constructor,
                .methods = methods.items,
            },
            .errors = self.errors.items,
        };
    }

    // ==================================================================
    // N-023 (R49): bare property assignment
    // ==================================================================

    /// In Java a bare name inside a method that no local or parameter shadows
    /// IS the field, so `count = ...`, `count += ...`, `count++` and `--count`
    /// write contract state. Lowering them as a local rebind dropped the state
    /// write silently, so the bare form is refused (mirrors the TS reference's
    /// checkBarePropertyAssignments). Shadowing follows Java block scope:
    /// parameters, a local from its declaration to the end of its block, a
    /// for-loop variable inside the loop. Bare reads are not touched.
    ///
    /// Limit: this AST keeps neither a for-loop's init expression nor its
    /// condition, so a `++`/`--` nested inside those is not seen here. Such a
    /// header is already refused by validate.zig (non-literal start, or a
    /// condition that does not test the iterator).
    fn checkBarePropertyAssignments(self: *Parser, properties: []const PropertyNode, ctor: ?MethodNode, methods: []const MethodNode) void {
        if (properties.len == 0) return;
        var w: BareWalker = .{ .parser = self, .properties = properties, .scope = .empty };
        if (ctor) |c| w.method(c);
        for (methods) |m| w.method(m);
    }

    const BareWalker = struct {
        parser: *Parser,
        properties: []const PropertyNode,
        /// Every name currently in scope; a block truncates back to its mark.
        scope: std.ArrayListUnmanaged([]const u8),

        fn isProperty(w: *const BareWalker, name: []const u8) bool {
            for (w.properties) |p| {
                if (std.mem.eql(u8, p.name, name)) return true;
            }
            return false;
        }

        fn shadowed(w: *const BareWalker, name: []const u8) bool {
            for (w.scope.items) |n| {
                if (std.mem.eql(u8, n, name)) return true;
            }
            return false;
        }

        fn declare(w: *BareWalker, name: []const u8) void {
            w.scope.append(w.parser.allocator, name) catch {};
        }

        /// F-1388: `count[0] = ...` writes through its root, so follow the
        /// index chain.
        fn checkTarget(w: *BareWalker, target: Expression, loc: ?types.SourceLocation) void {
            var e = target;
            while (e == .index_access) e = e.index_access.object;
            if (e == .identifier) w.checkName(e.identifier, loc);
        }

        fn checkName(w: *BareWalker, name: []const u8, loc: ?types.SourceLocation) void {
            if (!w.isProperty(name) or w.shadowed(name)) return;
            const p = w.parser;
            const msg = std.fmt.allocPrint(p.allocator, lex_diag.BARE_JAVA_PROPERTY_ASSIGNMENT_FMT, .{ name, name }) catch return;
            const line = if (loc) |l| l.line else p.current.line;
            const col = if (loc) |l| l.column else p.current.col;
            const f = std.fmt.allocPrint(p.allocator, "{s}:{d}:{d}: {s}", .{ p.file_name, line, lex_diag.diagCol(col), msg }) catch return;
            p.errors.append(p.allocator, f) catch {};
        }

        fn method(w: *BareWalker, m: MethodNode) void {
            w.scope.clearRetainingCapacity();
            for (m.params) |param| w.declare(param.name);
            w.block(m.body, m.source_loc);
        }

        fn block(w: *BareWalker, body: []const Statement, loc: ?types.SourceLocation) void {
            const mark = w.scope.items.len;
            defer w.scope.shrinkRetainingCapacity(mark);
            for (body) |s| w.stmt(s, loc);
        }

        fn stmt(w: *BareWalker, s: Statement, outer_loc: ?types.SourceLocation) void {
            switch (s) {
                .const_decl => |d| {
                    w.expr(d.value, d.source_loc orelse outer_loc);
                    w.declare(d.name);
                },
                .let_decl => |d| {
                    if (d.value) |v| w.expr(v, d.source_loc orelse outer_loc);
                    w.declare(d.name);
                },
                .assign => |a| {
                    const loc = a.source_loc orelse outer_loc;
                    if (!a.target_is_property and a.index_target == null) w.checkName(a.target, loc);
                    if (a.index_target) |ia| {
                        w.checkTarget(.{ .index_access = ia }, loc);
                        w.expr(.{ .index_access = ia }, loc);
                    }
                    w.expr(a.value, loc);
                },
                .if_stmt => |i| {
                    const loc = i.source_loc orelse outer_loc;
                    w.expr(i.condition, loc);
                    w.block(i.then_body, loc);
                    if (i.else_body) |e| w.block(e, loc);
                },
                .for_stmt => |f| {
                    const loc = f.source_loc orelse outer_loc;
                    const mark = w.scope.items.len;
                    defer w.scope.shrinkRetainingCapacity(mark);
                    w.declare(f.var_name);
                    if (f.update) |u| w.stmt(u.*, loc);
                    w.block(f.body, loc);
                },
                .expr_stmt => |e| w.expr(e.expr, e.source_loc orelse outer_loc),
                .assert_stmt => |a| w.expr(a.condition, a.source_loc orelse outer_loc),
                .return_stmt => |r| if (r.value) |v| w.expr(v, outer_loc),
            }
        }

        fn expr(w: *BareWalker, e: Expression, loc: ?types.SourceLocation) void {
            switch (e) {
                .increment => |x| {
                    w.checkTarget(x.operand, loc);
                    w.expr(x.operand, loc);
                },
                .decrement => |x| {
                    w.checkTarget(x.operand, loc);
                    w.expr(x.operand, loc);
                },
                .binary_op => |x| {
                    w.expr(x.left, loc);
                    w.expr(x.right, loc);
                },
                .unary_op => |x| w.expr(x.operand, loc),
                .call => |x| for (x.args) |a| w.expr(a, loc),
                .method_call => |x| for (x.args) |a| w.expr(a, loc),
                .ternary => |x| {
                    w.expr(x.condition, loc);
                    w.expr(x.then_expr, loc);
                    w.expr(x.else_expr, loc);
                },
                .index_access => |x| {
                    w.expr(x.object, loc);
                    w.expr(x.index, loc);
                },
                .array_literal => |xs| for (xs) |x| w.expr(x, loc),
                else => {},
            }
        }
    };

    fn skipPackageDecl(self: *Parser) void {
        if (!self.checkIdent("package")) return;
        _ = self.bump(); // consume 'package'
        // Consume until `;`
        while (self.current.kind != .semicolon and self.current.kind != .eof) _ = self.bump();
        _ = self.match(.semicolon);
    }

    fn skipImportDecls(self: *Parser) void {
        while (self.checkIdent("import")) {
            _ = self.bump(); // consume 'import'
            // Consume `static` if present
            _ = self.matchIdent("static");
            // Consume until `;`
            while (self.current.kind != .semicolon and self.current.kind != .eof) _ = self.bump();
            _ = self.match(.semicolon);
        }
    }

    /// Skip `@Annotation` (optionally with `(args)`) and class modifiers that
    /// may appear before the `class` keyword: `public`, `final`, `abstract`.
    fn skipClassHeaderCruft(self: *Parser) void {
        while (true) {
            if (self.current.kind == .at) {
                const at_tok = self.bump();
                // Annotation name (may be qualified: A.B.C)
                var ann_name: []const u8 = "";
                while (self.current.kind == .ident) {
                    ann_name = self.bump().text;
                    if (self.current.kind == .dot) _ = self.bump() else break;
                }
                // F-0763: the class carries no sighash metadata; a `@Sighash`
                // here annotates no method.
                if (std.mem.eql(u8, ann_name, "Sighash")) self.addErrorAtLoc(self.tokenSourceLoc(at_tok), sighash_directive.LOST_SIGHASH_ERROR);
                // Optional (args)
                if (self.current.kind == .lparen) self.skipBalancedParens();
                continue;
            }
            if (self.checkIdent("public") or self.checkIdent("final") or
                self.checkIdent("abstract") or self.checkIdent("static") or
                self.checkIdent("strictfp"))
            {
                _ = self.bump();
                continue;
            }
            break;
        }
    }

    fn skipBalancedParens(self: *Parser) void {
        if (self.current.kind != .lparen) return;
        var depth: i32 = 0;
        while (self.current.kind != .eof) {
            if (self.current.kind == .lparen) {
                depth += 1;
                _ = self.bump();
            } else if (self.current.kind == .rparen) {
                depth -= 1;
                _ = self.bump();
                if (depth <= 0) return;
            } else {
                _ = self.bump();
            }
        }
    }

    fn skipBalancedBraces(self: *Parser) void {
        if (self.current.kind != .lbrace) return;
        var depth: i32 = 0;
        while (self.current.kind != .eof) {
            if (self.current.kind == .lbrace) {
                depth += 1;
                _ = self.bump();
            } else if (self.current.kind == .rbrace) {
                depth -= 1;
                _ = self.bump();
                if (depth <= 0) return;
            } else {
                _ = self.bump();
            }
        }
    }

    // ==================================================================
    // Class member parsing
    // ==================================================================

    /// Parse a single class member: annotated field, constructor, or method.
    /// Dispatches by the shape of the head. Returns an error sentinel only on
    /// unrecoverable tokenizer exhaustion; soft errors are appended to
    /// `self.errors` so the parser keeps making progress.
    fn parseMember(
        self: *Parser,
        contract_name: []const u8,
        properties: *std.ArrayListUnmanaged(PropertyNode),
        constructor_method: *?MethodNode,
        methods: *std.ArrayListUnmanaged(MethodNode),
    ) !void {
        // Collect leading annotations and modifiers. Annotations relevant to
        // Runar are @Readonly (field) and @Public (method).
        var is_readonly = false;
        var is_public_annotation = false;
        var is_static = false;
        // N-093: `@EmbedAlways` / `@Sighash("FLAGS")`, the native spellings of
        // the `@embedAlways` / `@sighash` directives.
        var embed_always: ?types.SourceLocation = null;
        var sighash_specs: std.ArrayListUnmanaged(?[]const u8) = .empty;
        var sighash_loc: ?types.SourceLocation = null;

        while (true) {
            if (self.current.kind == .at) {
                const at_tok = self.bump();
                if (self.current.kind != .ident) {
                    self.addError("expected annotation name after '@'");
                    _ = self.bump();
                    continue;
                }
                const annot_name = self.bump().text;
                // Qualified annotation: skip the trailing `.Name` parts but take
                // the last segment as the annotation's simple name.
                var simple_name = annot_name;
                while (self.current.kind == .dot) {
                    _ = self.bump();
                    if (self.current.kind == .ident) {
                        simple_name = self.bump().text;
                    }
                }
                // Optional annotation argument list: @Foo(x = 1). N-093: for
                // @Sighash it must be exactly one string literal.
                var arg_count: usize = 0;
                var first_arg: ?Token = null;
                if (self.current.kind == .lparen) {
                    _ = self.bump(); // '('
                    var depth: i32 = 1;
                    while (self.current.kind != .eof) {
                        if (self.current.kind == .lparen) depth += 1;
                        if (self.current.kind == .rparen) {
                            depth -= 1;
                            if (depth == 0) {
                                _ = self.bump();
                                break;
                            }
                        }
                        if (first_arg == null) first_arg = self.current;
                        arg_count += 1;
                        _ = self.bump();
                    }
                }
                const ann_loc = self.tokenSourceLoc(at_tok);
                if (std.mem.eql(u8, simple_name, "Readonly")) is_readonly = true;
                if (std.mem.eql(u8, simple_name, "Public")) is_public_annotation = true;
                if (std.mem.eql(u8, simple_name, "EmbedAlways")) embed_always = ann_loc;
                if (std.mem.eql(u8, simple_name, "Sighash")) {
                    if (sighash_loc == null) sighash_loc = ann_loc;
                    // An escape, decoded or not, and a tab are refused: the tiers decode different ones.
                    const ok = arg_count == 1 and first_arg.?.kind == .string_literal and std.mem.indexOfAny(u8, first_arg.?.text, "\\\t\n\r") == null;
                    sighash_specs.append(self.allocator, if (ok) first_arg.?.text else null) catch {};
                }
                // F-205: anything other than the names Rúnar recognizes at
                // member position is a loud diagnostic, matching the TS
                // reference — never a silent visibility downgrade.
                if (!(std.mem.eql(u8, simple_name, "Readonly") or
                    std.mem.eql(u8, simple_name, "Public") or
                    std.mem.eql(u8, simple_name, "EmbedAlways") or
                    std.mem.eql(u8, simple_name, "Sighash") or
                    std.mem.eql(u8, simple_name, "Stateful") or
                    std.mem.eql(u8, simple_name, "Override") or
                    std.mem.eql(u8, simple_name, "SuppressWarnings")))
                {
                    self.addErrorFmtAt(at_tok, lex_diag.UNSUPPORTED_ANNOTATION_FMT, .{simple_name});
                }
                continue;
            }
            if (self.checkIdent("public") or self.checkIdent("private") or
                self.checkIdent("protected") or self.checkIdent("final") or
                self.checkIdent("static") or self.checkIdent("abstract") or
                self.checkIdent("synchronized") or self.checkIdent("native") or
                self.checkIdent("strictfp") or self.checkIdent("transient") or
                self.checkIdent("volatile"))
            {
                if (self.checkIdent("static")) is_static = true;
                _ = self.bump();
                continue;
            }
            break;
        }

        // Save position for potential rollback when distinguishing field vs. method.
        if (self.current.kind == .eof or self.current.kind == .rbrace) return;

        // Is this a constructor? A constructor begins with `<ClassName>(`.
        if (self.current.kind == .ident and std.mem.eql(u8, self.current.text, contract_name)) {
            const save_pos = self.tokenizer.pos;
            const save_line = self.tokenizer.line;
            const save_col = self.tokenizer.col;
            const save_current = self.current;
            _ = self.bump(); // consume class name
            if (self.current.kind == .lparen) {
                // Constructor
                const method = self.parseMethodAfterName("constructor", true, self.tokenSourceLoc(save_current));
                // N-093: the constructor is neither a spending entry point nor a field.
                if (sighash_loc) |l| self.addErrorAtLoc(l, sighash_directive.LOST_SIGHASH_ERROR);
                if (embed_always) |l| self.addErrorAtLoc(l, sighash_directive.LOST_EMBED_ALWAYS_ERROR);
                if (constructor_method.* != null) {
                    self.addErrorFmt("{s} has more than one constructor", .{contract_name});
                } else {
                    constructor_method.* = method;
                }
                return;
            }
            // Not a constructor: roll back and parse as a typed member
            self.tokenizer.pos = save_pos;
            self.tokenizer.line = save_line;
            self.tokenizer.col = save_col;
            self.current = save_current;
        }

        // Field or method: parse the type, then the name.
        const type_node = self.parseType();

        if (self.current.kind != .ident) {
            self.addErrorFmt("expected field/method name, got '{s}'", .{self.current.text});
            // Skip to next `;` or `}` to recover.
            self.recoverToMemberEnd();
            return;
        }
        const name_tok = self.bump();
        const member_name = name_tok.text;

        if (self.current.kind == .lparen) {
            // Method declaration
            // N-050: a static method is not a contract method (`@Public static`
            // used to become a spending entry point).
            if (is_static) self.addErrorFmt(lex_diag.STATIC_METHOD_FMT, .{member_name});
            // F-0358: `constructor` is the AST name of the real constructor.
            if (std.mem.eql(u8, member_name, "constructor")) self.addErrorFmtAt(name_tok, "{s}", .{lex_diag.JAVA_METHOD_NAMED_CONSTRUCTOR});
            // N-331 refuses an unknown name; D12 FE-F4 keeps the declared type.
            const ret_ti = types.typeNodeToRunarType(type_node);
            const ret_unknown = types.spelledIfUnknown(ret_ti, types.typeNodeName(type_node));
            if (ret_unknown.len > 0) {
                self.addErrorFmt(lex_diag.UNKNOWN_RETURN_TYPE_FMT, .{ ret_unknown, member_name });
            } else if (is_public_annotation and ret_ti != .void) {
                // N-332: public methods return nothing.
                self.addErrorFmt(lex_diag.PUBLIC_RETURN_TYPE_FMT, .{member_name});
            }
            var method = self.parseMethodAfterName(member_name, is_public_annotation, self.tokenSourceLoc(name_tok));
            method.return_type = types.declaredReturnTypeNode(type_node);
            method.return_type_name = types.declaredReturnTypeName(self.allocator, type_node);
            if (embed_always) |l| self.addErrorAtLoc(l, sighash_directive.LOST_EMBED_ALWAYS_ERROR);
            if (sighash_directive.resolveNativeSighash(self.allocator, member_name, is_public_annotation, sighash_specs.items)) |r| switch (r) {
                .value => |v| method.sighash_type = v,
                .err => |e| self.addErrorAtLoc(self.tokenSourceLoc(name_tok), e),
            };
            methods.append(self.allocator, method) catch {};
            return;
        }
        if (sighash_loc) |l| self.addErrorAtLoc(l, sighash_directive.LOST_SIGHASH_ERROR);

        // F-0359: a static field is not a contract property.
        if (is_static) self.addErrorFmtAt(name_tok, lex_diag.STATIC_FIELD_FMT, .{member_name});

        // Field: `Type name [= init] ;`  (support `=` initializer and comma-separated declarators, though the latter is rare)
        var initializer: ?Expression = null;
        if (self.current.kind == .assign) {
            _ = self.bump();
            initializer = self.parseExpression();
        }
        _ = self.expect(.semicolon); // F-0361: required, as in javac

        const type_info = types.typeNodeToRunarType(type_node);
        var fixed_length: u32 = 0;
        var fixed_element: RunarType = .unknown;
        var fixed_nested_length: u32 = 0;
        var fixed_leaf: RunarType = .unknown;
        if (type_node == .fixed_array_type) {
            fixed_length = type_node.fixed_array_type.length;
            const inner = type_node.fixed_array_type.element.*;
            fixed_element = types.typeNodeToRunarType(inner);
            if (inner == .fixed_array_type) {
                fixed_nested_length = inner.fixed_array_type.length;
                fixed_leaf = types.fixedArrayLeaf(inner);
            }
        }

        properties.append(self.allocator, .{
            .name = member_name,
            .type_info = type_info,
            .readonly = is_readonly,
            .initializer = initializer,
            .embed_always = embed_always != null,
            // N-109: spelled type name + field-name token, for the validator's
            // unsupported-type diagnostic. Diagnostics only.
            .type_name = types.typeNodeName(type_node),
            .source_loc = self.tokenSourceLoc(name_tok),
            .fixed_array_length = fixed_length,
            .fixed_array_element = fixed_element,
            .fixed_array_nested_length = fixed_nested_length,
            .fixed_array_leaf = fixed_leaf,
            .fixed_array_deeper_lengths = types.fixedArrayDeeperLengths(self.allocator, type_node),
            .fixed_array_depth = types.fixedArrayDepth(type_node),
        }) catch {};
    }

    /// Recover from a malformed member by skipping to the next `;` or the
    /// matching `}`, whichever comes first.
    fn recoverToMemberEnd(self: *Parser) void {
        var depth: i32 = 0;
        while (self.current.kind != .eof) {
            if (self.current.kind == .lbrace) {
                depth += 1;
                _ = self.bump();
            } else if (self.current.kind == .rbrace) {
                if (depth == 0) return;
                depth -= 1;
                _ = self.bump();
            } else if (self.current.kind == .semicolon and depth == 0) {
                _ = self.bump();
                return;
            } else {
                _ = self.bump();
            }
        }
    }

    /// Parse parameters + body for a method whose name has already been
    /// consumed. `name` is the method name ("constructor" for the ctor), and
    /// `is_public` reflects the presence of an `@Public` annotation (always
    /// true for constructors).
    fn parseMethodAfterName(self: *Parser, name: []const u8, is_public: bool, loc: types.SourceLocation) MethodNode {
        if (self.expect(.lparen) == null) {
            return .{ .name = name, .is_public = is_public, .params = &.{}, .body = &.{}, .source_loc = loc };
        }

        var params: std.ArrayListUnmanaged(ParamNode) = .empty;
        while (self.current.kind != .rparen and self.current.kind != .eof) {
            // Skip param annotations / `final`
            while (true) {
                if (self.current.kind == .at) {
                    const at_tok = self.bump();
                    var ann_name: []const u8 = "";
                    while (self.current.kind == .ident) {
                        ann_name = self.bump().text;
                        if (self.current.kind == .dot) _ = self.bump() else break;
                    }
                    // F-0763: a parameter carries no sighash metadata; a
                    // `@Sighash` here annotates no method.
                    if (std.mem.eql(u8, ann_name, "Sighash")) self.addErrorAtLoc(self.tokenSourceLoc(at_tok), sighash_directive.LOST_SIGHASH_ERROR);
                    if (self.current.kind == .lparen) self.skipBalancedParens();
                    continue;
                }
                if (self.checkIdent("final")) {
                    _ = self.bump();
                    continue;
                }
                break;
            }

            const param_type = self.parseType();
            if (self.current.kind != .ident) {
                self.addError("expected parameter name");
                break;
            }
            const pname = self.bump().text;
            const ti = types.typeNodeToRunarType(param_type);
            params.append(self.allocator, .{
                .name = pname,
                .type_info = ti,
                .type_name = types.runarTypeToString(ti),
                .spelled_type = types.spelledIfUnknown(ti, types.typeNodeName(param_type)),
            }) catch {};
            if (!self.match(.comma)) break;
        }
        _ = self.expect(.rparen);

        // Optional `throws X, Y` — not used in the Runar subset, but
        // tolerated. F-0360: parsed as a type-name list, not skipped.
        if (self.checkIdent("throws")) {
            _ = self.bump();
            self.skipTypeNameList(false);
        }

        // F-0760: a method must have a body (`Type name(params);` used to
        // compile as an empty implementation).
        if (self.current.kind == .semicolon) {
            self.addErrorFmt(lex_diag.JAVA_METHOD_WITHOUT_BODY_FMT, .{name});
            _ = self.bump();
            return .{ .name = name, .is_public = is_public, .params = params.items, .body = &.{}, .source_loc = loc };
        }

        const body = self.parseBlock();
        return .{ .name = name, .is_public = is_public, .params = params.items, .body = body, .source_loc = loc };
    }

    // ==================================================================
    // Type parsing
    // ==================================================================

    /// Parse a Java type declaration. Handles primitives, simple names,
    /// qualified names, and `FixedArray<T, N>` generics. Java arrays (`int[]`)
    /// are not part of the Rúnar subset (FixedArray is used instead), but
    /// bracket pairs are tolerated and folded into the base type as custom.
    fn parseType(self: *Parser) TypeNode {
        if (self.current.kind != .ident) {
            return .{ .custom_type = "unknown" };
        }
        const first = self.bump();
        var name_text = first.text;

        // Qualified: pkg.Name — take last segment.
        while (self.current.kind == .dot) {
            _ = self.bump();
            if (self.current.kind == .ident) {
                name_text = self.bump().text;
            } else break;
        }

        // Generic: Name<...>
        if (self.current.kind == .lt) {
            if (std.mem.eql(u8, name_text, "FixedArray")) {
                _ = self.bump(); // consume '<'
                // First type arg
                const elem_node = self.nestedValue(TypeNode, .{ .primitive_type = .void }, Parser.parseType, .{});
                // Expect ','
                if (!self.match(.comma)) {
                    self.addError("FixedArray requires 2 type arguments (element, length)");
                    self.skipTypeArgs();
                    return .{ .custom_type = "FixedArray" };
                }
                // Second arg: integer literal
                var length: u32 = 0;
                if (self.current.kind == .number) {
                    const size_tok = self.bump();
                    length = parseFixedArrayLen(size_tok.text);
                } else {
                    self.addError("FixedArray length must be an integer literal");
                }
                _ = self.expect(.gt);
                const elem_ptr = self.allocator.create(TypeNode) catch return .{ .custom_type = "FixedArray" };
                elem_ptr.* = elem_node;
                return .{ .fixed_array_type = .{ .element = elem_ptr, .length = length } };
            }
            // F-0723: `Bigint<Bigint>` used to be read as Bigint.
            self.addErrorFmt("unsupported generic type {s}", .{name_text});
            self.skipTypeArgs();
        }

        // F-0723: `T[]` used to be read as T.
        while (self.current.kind == .lbracket) {
            self.addError("bare array types (T[]) are not supported; use FixedArray<T, N>");
            _ = self.bump();
            _ = self.expect(.rbracket);
        }

        return resolveJavaType(name_text);
    }

    fn skipTypeArgs(self: *Parser) void {
        if (self.current.kind != .lt) return;
        _ = self.bump();
        var depth: i32 = 1;
        while (depth > 0 and self.current.kind != .eof) {
            switch (self.current.kind) {
                .lt => depth += 1,
                .gt => depth -= 1,
                .rshift => depth -= 2, // `>>` closes two levels (raw Java generics)
                else => {},
            }
            _ = self.bump();
        }
    }

    // ==================================================================
    // Statement parsing
    // ==================================================================

    fn parseBlock(self: *Parser) []Statement {
        if (self.expect(.lbrace) == null) return &.{};
        var stmts: std.ArrayListUnmanaged(Statement) = .empty;
        while (self.current.kind != .rbrace and self.current.kind != .eof) {
            if (self.parseStatement()) |s| stmts.append(self.allocator, s) catch {};
        }
        _ = self.expect(.rbrace);
        return stmts.items;
    }

    fn parseStatement(self: *Parser) ?Statement {
        if (!self.enterNest()) return null;
        defer self.nest.exit();
        return self.parseStatementInner();
    }

    fn parseStatementInner(self: *Parser) ?Statement {
        // N-053: an empty statement `;` is a no-op, as in the TS reference.
        if (self.current.kind == .semicolon) {
            _ = self.bump();
            return null;
        }
        // F-0789: the Java `assert` keyword statement is not Rúnar's assertion
        // (it used to parse as a call to the builtin `assert`). Refuse it and
        // skip to the `;`.
        if (self.checkIdent("assert")) {
            self.addError(lex_diag.JAVA_ASSERT_STATEMENT);
            while (self.current.kind != .semicolon and self.current.kind != .rbrace and self.current.kind != .eof) _ = self.bump();
            if (self.current.kind == .semicolon) _ = self.bump();
            return null;
        }
        // if (cond) { ... } else { ... }
        if (self.checkIdent("if")) return self.parseIfStmt();
        // for (init; cond; update) { ... }
        if (self.checkIdent("for")) return self.parseForStmt();
        // return [expr];
        if (self.checkIdent("return")) return self.parseReturnStmt();
        // while / do / switch are not in the subset — reject loudly.
        if (self.checkIdent("while") or self.checkIdent("do") or self.checkIdent("switch") or
            self.checkIdent("try") or self.checkIdent("throw") or self.checkIdent("break") or
            self.checkIdent("continue"))
        {
            self.addErrorFmt("unsupported statement: '{s}'", .{self.current.text});
            // Skip the problematic statement
            while (self.current.kind != .semicolon and self.current.kind != .rbrace and self.current.kind != .eof) {
                if (self.current.kind == .lbrace) {
                    self.skipBalancedBraces();
                } else {
                    _ = self.bump();
                }
            }
            _ = self.match(.semicolon);
            return null;
        }

        // Block statement inside block is unsupported in the subset; but flatten
        // if seen by recursing.
        if (self.current.kind == .lbrace) {
            self.addError("nested blocks are unsupported");
            self.skipBalancedBraces();
            return null;
        }

        // Typed variable declaration vs. expression statement.
        // Heuristic: an identifier followed by another identifier signals a declaration.
        if (self.current.kind == .ident) {
            // Save state to decide which branch to take.
            const save_pos = self.tokenizer.pos;
            const save_line = self.tokenizer.line;
            const save_col = self.tokenizer.col;
            const save_current = self.current;

            if (self.looksLikeVariableDecl()) {
                // Restore and parse as decl
                self.tokenizer.pos = save_pos;
                self.tokenizer.line = save_line;
                self.tokenizer.col = save_col;
                self.current = save_current;
                return self.parseVariableDecl();
            }
            // Restore and fall through to expression
            self.tokenizer.pos = save_pos;
            self.tokenizer.line = save_line;
            self.tokenizer.col = save_col;
            self.current = save_current;
        }

        return self.parseExpressionStatement(true);
    }

    /// Peek ahead to decide if the upcoming tokens form a variable declaration
    /// (`Type name [= expr];`). Leaves `self.current` at the starting token if
    /// the caller saved state; otherwise the parser has consumed tokens.
    fn looksLikeVariableDecl(self: *Parser) bool {
        // Must start with an identifier (type name).
        if (self.current.kind != .ident) return false;
        // Reserved control-flow identifiers can never start a declaration.
        const kw_guard = [_][]const u8{ "if", "for", "while", "do", "return", "switch", "try", "throw", "break", "continue", "else", "super", "this", "new" };
        for (kw_guard) |kw| {
            if (std.mem.eql(u8, self.current.text, kw)) return false;
        }
        _ = self.bump(); // consume first ident (type)
        // Optional qualified type: `pkg.Name`
        while (self.current.kind == .dot) {
            _ = self.bump();
            if (self.current.kind == .ident) _ = self.bump() else return false;
        }
        // Optional generic args
        if (self.current.kind == .lt) {
            self.skipTypeArgs();
        }
        // Optional array brackets
        while (self.current.kind == .lbracket) {
            _ = self.bump();
            if (self.current.kind != .rbracket) return false;
            _ = self.bump();
        }
        // Now we need an identifier (variable name), then `=` or `;`.
        if (self.current.kind != .ident) return false;
        _ = self.bump();
        return self.current.kind == .assign or self.current.kind == .semicolon;
    }

    fn parseVariableDecl(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        const type_node = self.parseType();
        const ti = types.typeNodeToRunarType(type_node);
        const spelled = types.typeNodeName(type_node);
        if (self.current.kind != .ident) {
            self.addError("expected variable name");
            return null;
        }
        const name_tok = self.bump();
        const var_name = name_tok.text;

        var value: ?Expression = null;
        if (self.match(.assign)) {
            value = self.parseExpression();
        }
        _ = self.expect(.semicolon); // F-0361: required, as in javac

        if (value) |v| {
            return .{ .const_decl = .{ .name = var_name, .type_info = ti, .value = v, .source_loc = loc, .type_name = spelled } };
        }
        // Uninitialised declaration — Java allows it but the Rúnar subset
        // requires an initialiser. Emit a soft error and fall back to a
        // let_decl so we keep parsing.
        self.addErrorFmt("local variable '{s}' must have an initializer", .{var_name});
        return .{ .let_decl = .{ .name = var_name, .type_info = ti, .value = null, .source_loc = loc, .type_name = spelled } };
    }

    fn parseIfStmt(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        _ = self.bump(); // consume 'if'
        if (self.expect(.lparen) == null) return null;
        const cond = self.parseExpression() orelse return null;
        _ = self.expect(.rparen);

        const then_body = self.parseStmtOrBlock();

        var else_body: ?[]Statement = null;
        if (self.checkIdent("else")) {
            _ = self.bump();
            if (self.checkIdent("if")) {
                const nested = self.nestedParse(Statement, Parser.parseIfStmt) orelse return null;
                const a = self.allocator.alloc(Statement, 1) catch return null;
                a[0] = nested;
                else_body = a;
            } else {
                else_body = self.parseStmtOrBlock();
            }
        }

        return .{ .if_stmt = .{ .condition = cond, .then_body = then_body, .else_body = else_body, .source_loc = loc } };
    }

    /// Parse either `{ stmts }` or a single statement (Java allows both).
    fn parseStmtOrBlock(self: *Parser) []Statement {
        if (self.current.kind == .lbrace) return self.parseBlock();
        if (self.parseStatement()) |s| {
            const a = self.allocator.alloc(Statement, 1) catch return &.{};
            a[0] = s;
            return a;
        }
        return &.{};
    }

    /// Heap-copy a for-loop update statement so `ForStmt.update` can point at
    /// it (N-061). Returns null if the allocation fails — the update is then
    /// treated as absent, exactly as before this field existed.
    fn storeUpdateStmt(self: *Parser, stmt: Statement) ?*const Statement {
        const ptr = self.allocator.create(Statement) catch return null;
        ptr.* = stmt;
        return ptr;
    }

    fn parseForStmt(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        _ = self.bump(); // consume 'for'
        if (self.expect(.lparen) == null) return null;

        var var_name: []const u8 = "_i";
        var var_type: ?RunarType = null;
        var var_type_name: []const u8 = "";
        var init_value: i64 = 0;
        // N-137: a start that is not a compile-time literal cannot be unrolled.
        var init_is_const: bool = true;
        var bound: i64 = 0;
        var cond_op: ?types.BinOperator = null;
        var descending: bool = false;
        var inclusive: bool = false;
        // W4: whether the condition's left-hand side is the iterator itself.
        // It used to be thrown away, so `i + 1n < 2n` unrolled twice for a loop
        // the source runs once. Rejected by passes/validate.zig.
        var cond_tests_iter: bool = true;
        // F-025: see `ForStmt.bound_is_const`.
        var bound_is_const: bool = false;
        var bound_ident: ?[]const u8 = null;

        // Init: `Type name = expr;` or plain expression
        if (self.current.kind == .ident) {
            const save_pos = self.tokenizer.pos;
            const save_line = self.tokenizer.line;
            const save_col = self.tokenizer.col;
            const save_current = self.current;

            if (self.looksLikeVariableDecl()) {
                // Restore and parse as variable decl
                self.tokenizer.pos = save_pos;
                self.tokenizer.line = save_line;
                self.tokenizer.col = save_col;
                self.current = save_current;
                const type_node = self.parseType();
                var_type = types.typeNodeToRunarType(type_node);
                var_type_name = types.typeNodeName(type_node);
                if (self.current.kind == .ident) {
                    var_name = self.bump().text;
                }
                // F-0260: `for (Bigint i; ...)` is refused with this surface's
                // statement-position text; it used to unroll from 0 silently.
                if (self.current.kind != .assign) {
                    self.addErrorFmt("local variable '{s}' must have an initializer", .{var_name});
                }
                if (self.match(.assign)) {
                    // N-129: the non-`number` arm used to DISCARD the parsed
                    // expression, so `for (Bigint i = Bigint.of(3); ...)` — the
                    // only way to write a non-zero start on this surface, since
                    // the loop variable is a Bigint — started at 0 and unrolled
                    // the wrong iterations. `parseExpression` already folds
                    // `Bigint.of(<literal>)` to a literal; use what it returns.
                    if (self.current.kind == .number) {
                        // F-0189: through `numberLiteral`, as every other
                        // integer literal on this surface. `parseNumberLiteral`
                        // ends in `catch 0`, and the negative-only literal
                        // `9223372036854775808L` reached it without its minus,
                        // so the loop started at 0, unrolled zero times and
                        // lost its asserts. `numberLiteral` refuses that
                        // literal with the six tiers' sentence ("invalid Java
                        // integer literal '...'") and keeps every other value.
                        if (self.numberLiteral(self.bump())) |e| {
                            if (loopStartLiteral(e)) |v| init_value = v else {
                                init_is_const = false;
                            }
                        } else {
                            init_is_const = false;
                        }
                    } else {
                        const init_expr = self.parseExpression();
                        if (init_expr) |e| {
                            // N-138: `.literal_int` alone missed a negated literal.
                            if (loopStartLiteral(e)) |v| init_value = v else {
                                init_is_const = false;
                            }
                        } else {
                            init_is_const = false;
                        }
                    }
                }
            } else {
                self.tokenizer.pos = save_pos;
                self.tokenizer.line = save_line;
                self.tokenizer.col = save_col;
                self.current = save_current;
                _ = self.parseExpression();
            }
        }
        _ = self.expect(.semicolon);

        // Condition: extract right-hand constant if it's `name < N`
        if (self.current.kind != .semicolon) {
            const cond_expr = self.parseExpression();
            if (cond_expr) |expr| {
                // N-115: `N > i` is `i < N`.
                loop_condition.normalize(expr, var_name);
                switch (expr) {
                    .binary_op => |bop| {
                        // F-0257: the operator itself, for the validator.
                        cond_op = bop.op;
                        descending = bop.op == .gt or bop.op == .gte;
                        // Issue #121: record inclusivity (`<=`/`>=`).
                        inclusive = bop.op == .lte or bop.op == .gte;
                        cond_tests_iter = switch (bop.left) {
                            .identifier => |n| std.mem.eql(u8, n, var_name),
                            else => false,
                        };
                        // F-025: only a (possibly negated) integer literal is
                        // unrollable; anything else used to leave `bound` at 0
                        // and compile a loop that runs zero times.
                        if (loopStartLiteral(bop.right)) |v| {
                            bound = v;
                            bound_is_const = true;
                        } else if (bop.right == .identifier) {
                            bound_ident = bop.right.identifier;
                        }
                    },
                    else => cond_tests_iter = false,
                }
            }
        }
        _ = self.expect(.semicolon);

        // Update: `i = i.plus(Bigint.ONE)`, `i++`, … N-061: this clause was
        // consumed as raw tokens and discarded, so `i = i.plus(Bigint.of(2))`
        // compiled to bytes identical to the unit step. Try to parse the two
        // shapes Java actually writes here and record the result for
        // validate.zig; anything else falls through to the original
        // token-skip, so no source that parsed before stops parsing now.
        var update: ?*const Statement = null;
        if (self.current.kind == .ident) {
            const save2_pos = self.tokenizer.pos;
            const save2_line = self.tokenizer.line;
            const save2_col = self.tokenizer.col;
            const save2_current = self.current;
            const target_tok = self.bump();
            if (self.current.kind == .assign) {
                _ = self.bump();
                if (self.parseExpression()) |v| {
                    update = self.storeUpdateStmt(.{ .assign = .{ .target = target_tok.text, .value = v } });
                }
            } else if (self.current.kind == .plus_plus or self.current.kind == .minus_minus) {
                const is_inc = self.current.kind == .plus_plus;
                _ = self.bump();
                if (is_inc) {
                    const inc = self.allocator.create(types.IncrementExpr) catch null;
                    if (inc) |ptr| {
                        ptr.* = .{ .operand = .{ .identifier = target_tok.text }, .prefix = false };
                        update = self.storeUpdateStmt(.{ .expr_stmt = .{ .expr = .{ .increment = ptr } } });
                    }
                } else {
                    const dec = self.allocator.create(types.DecrementExpr) catch null;
                    if (dec) |ptr| {
                        ptr.* = .{ .operand = .{ .identifier = target_tok.text }, .prefix = false };
                        update = self.storeUpdateStmt(.{ .expr_stmt = .{ .expr = .{ .decrement = ptr } } });
                    }
                }
            }
            if (update == null) {
                self.tokenizer.pos = save2_pos;
                self.tokenizer.line = save2_line;
                self.tokenizer.col = save2_col;
                self.current = save2_current;
            }
        }
        // N-128: any other update (`count += ONE`, `this.count += ONE`,
        // `i += Bigint.TWO`, `++i`, a bare call) used to be skipped as raw
        // tokens below, leaving `update == null` — which validate.zig reads as
        // an implied-step surface and accepts. Parse it as the statement it is,
        // as the TS reference does, so the validator can judge it. An empty
        // slot stays null and is refused via `header_requires_update`.
        if (update == null and self.current.kind != .rparen) {
            if (self.parseExpressionStatement(false)) |s| update = self.storeUpdateStmt(s);
        }
        // N-128: the update slot holds exactly one statement. Trailing tokens
        // (`i++, j++`) used to be swallowed by the recovery loop below.
        if (self.current.kind != .rparen and self.current.kind != .eof) {
            self.addErrorFmt("expected ')', got '{s}'", .{self.current.text});
        }

        // Consume whatever is left until the matching `)` for the for-loop.
        // Track nested parentheses so that `i = i.plus(Bigint.ONE)` does not
        // terminate at the inner `)`.
        var paren_depth: usize = 0;
        while (self.current.kind != .eof) {
            if (self.current.kind == .lparen) {
                paren_depth += 1;
            } else if (self.current.kind == .rparen) {
                if (paren_depth == 0) break;
                paren_depth -= 1;
            }
            _ = self.bump();
        }
        _ = self.expect(.rparen);

        const body = self.parseStmtOrBlock();
        return .{ .for_stmt = .{ .var_name = var_name, .var_type = var_type, .var_type_name = var_type_name, .init_value = init_value, .init_is_const = init_is_const, .bound = bound, .bound_is_const = bound_is_const, .bound_ident = bound_ident, .descending = descending, .inclusive = inclusive, .cond_tests_iter = cond_tests_iter, .update = update, .header_requires_update = true, .body = body, .source_loc = loc, .cond_op = cond_op } };
    }

    fn parseReturnStmt(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        _ = self.bump(); // 'return'
        if (self.current.kind == .semicolon) {
            _ = self.bump();
            return .{ .return_stmt = .{ .value = null, .source_loc = loc } };
        }
        const expr = self.parseExpression();
        _ = self.expect(.semicolon); // F-0361: required, as in javac
        return .{ .return_stmt = .{ .value = expr, .source_loc = loc } };
    }

    /// `terminated` is false only for a for-loop update slot, which ends at
    /// the header's `)` rather than at a `;` (F-0361 must not reach it).
    fn parseExpressionStatement(self: *Parser, terminated: bool) ?Statement {
        const loc = self.currentSourceLoc();
        const expr = self.parseExpression() orelse {
            _ = self.bump();
            return null;
        };

        // Assignment: lhs = rhs
        if (self.current.kind == .assign) {
            _ = self.bump();
            const rhs = self.parseExpression() orelse return null;
            if (terminated) _ = self.expect(.semicolon); // F-0361: required, as in javac
            return self.buildAssignment(expr, rhs, loc);
        }

        // Compound assignments
        if (isCompoundAssignOp(self.current.kind)) {
            const op_kind = self.current.kind;
            _ = self.bump();
            const rhs = self.parseExpression() orelse return null;
            if (terminated) _ = self.expect(.semicolon); // F-0361: required, as in javac
            const bin_op = binOpFromCompoundAssign(op_kind);
            const compound_rhs = self.makeBinaryExpr(bin_op, expr, rhs) orelse return null;
            return self.buildAssignment(expr, compound_rhs, loc);
        }

        // Postfix ++/-- as a statement
        if (self.current.kind == .plus_plus) {
            _ = self.bump();
            if (terminated) _ = self.expect(.semicolon); // F-0361: required, as in javac
            const inc = self.allocator.create(IncrementExpr) catch return null;
            inc.* = .{ .operand = expr, .prefix = false };
            return .{ .expr_stmt = .{ .expr = .{ .increment = inc }, .source_loc = loc } };
        }
        if (self.current.kind == .minus_minus) {
            _ = self.bump();
            if (terminated) _ = self.expect(.semicolon); // F-0361: required, as in javac
            const dec = self.allocator.create(DecrementExpr) catch return null;
            dec.* = .{ .operand = expr, .prefix = false };
            return .{ .expr_stmt = .{ .expr = .{ .decrement = dec }, .source_loc = loc } };
        }

        if (terminated) _ = self.expect(.semicolon); // F-0361: required, as in javac
        return .{ .expr_stmt = .{ .expr = expr, .source_loc = loc } };
    }

    fn buildAssignment(self: *Parser, target: Expression, value: Expression, loc: types.SourceLocation) ?Statement {
        if ((target == .identifier or target == .property_access) and !types.isWritableTarget(target)) {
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
                const base = switch (ia.object) {
                    .property_access => |pa| pa.property,
                    .identifier => |id| id,
                    else => "unknown",
                };
                return .{ .assign = .{ .target = base, .value = value, .index_target = ia, .source_loc = loc, .target_is_property = is_prop } };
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

    /// Fold `<a>.compareTo(<b>) <cmp> 0` to `<a> <cmp> <b>` (and the symmetric
    /// `0 <cmp> <a>.compareTo(<b>)` to `<b> <cmp> <a>`). Java's BigInteger
    /// .compareTo returns -1/0/1, so the comparison-against-zero idiom is the
    /// standard JDK spelling for ordered comparison on BigInteger; we collapse
    /// to a single BinaryExpr so the canonical Rúnar AST matches the IR
    /// produced by `<a> <cmp> <b>` in other formats. Any other shape leaves
    /// compareTo as an unknown call (which the typechecker rejects loudly).
    fn makeComparisonBinaryExpr(self: *Parser, op: BinOperator, left: Expression, left_loc: ?types.SourceLocation, right: Expression, right_loc: ?types.SourceLocation) ?Expression {
        if (compareToReceiverArg(left)) |pair| {
            if (isLiteralZero(right)) {
                return self.makeBinaryExpr(op, pair.receiver, pair.arg);
            }
        }
        if (compareToReceiverArg(right)) |pair| {
            if (isLiteralZero(left)) {
                return self.makeBinaryExpr(op, pair.arg, pair.receiver);
            }
        }
        return self.makeLocatedBinaryExpr(op, left, left_loc, right, right_loc);
    }

    // ==================================================================
    // Expression parsing — precedence climbing
    // ==================================================================

    fn parseExpression(self: *Parser) ?Expression {
        if (!self.enterNest()) return null;
        defer self.nest.exit();
        return self.parseTernary();
    }

    fn parseTernary(self: *Parser) ?Expression {
        const cond = self.parseLogicalOr() orelse return null;
        if (self.current.kind != .question) return cond;
        _ = self.bump(); // '?'
        const then_expr = self.parseExpression() orelse return null;
        if (self.expect(.colon) == null) return null;
        const else_expr = self.parseExpression() orelse return null;
        const tern = self.allocator.create(Ternary) catch return null;
        tern.* = .{ .condition = cond, .then_expr = then_expr, .else_expr = else_expr };
        return .{ .ternary = tern };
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
            const op: BinOperator = if (self.current.kind == .eqeq) .eq else .neq;
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseComparison() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.makeComparisonBinaryExpr(op, left, left_loc, right, right_loc) orelse return null;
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
            left = self.makeComparisonBinaryExpr(op, left, left_loc, right, right_loc) orelse return null;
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
        if (self.current.kind == .plus) {
            // `+x` is the identity operator
            _ = self.bump();
            return self.nestedParse(Expression, Parser.parseUnary);
        }
        if (self.current.kind == .minus) {
            const op_loc = self.tokenSourceLoc(self.bump());
            // F-026 / JLS 3.10.1: `2147483648` and `9223372036854775808L` are
            // legal only as the direct operand of this minus.
            if (self.current.kind == .number) self.neg_allowed = self.current.raw;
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
        if (self.current.kind == .plus_plus) {
            _ = self.bump();
            const o = self.nestedParse(Expression, Parser.parseUnary) orelse return null;
            const inc = self.allocator.create(IncrementExpr) catch return null;
            inc.* = .{ .operand = o, .prefix = true };
            return .{ .increment = inc };
        }
        if (self.current.kind == .minus_minus) {
            _ = self.bump();
            const o = self.nestedParse(Expression, Parser.parseUnary) orelse return null;
            const dec = self.allocator.create(DecrementExpr) catch return null;
            dec.* = .{ .operand = o, .prefix = true };
            return .{ .decrement = dec };
        }
        return self.parsePostfix();
    }

    /// F-0426: `tok`, the first token of an argument list, was allowed as a hex
    /// string. Refuse it when the call does not consume it: it is only a part of
    /// the first argument (`"00" + b`), or there are more than `max` arguments.
    fn refuseUnconsumedString(self: *Parser, tok: Token, args: []const Expression, max: usize) void {
        if (tok.kind != .string_literal) return;
        if (args.len >= 1 and args.len <= max and args[0] == .literal_bytes) return;
        self.addErrorFmtAt(tok, "{s}", .{lex_diag.JAVA_BARE_STRING});
    }

    fn parsePostfix(self: *Parser) ?Expression {
        // F-0363 (round 3): true while the expression so far is written with
        // identifiers and dots alone (no parentheses, call or index anywhere).
        var name_chain = self.current.kind == .ident;
        var expr = self.parsePrimary() orelse return null;
        while (true) {
            if (self.current.kind == .dot) {
                _ = self.bump();
                if (self.current.kind != .ident) {
                    self.addError("expected identifier after '.'");
                    return expr;
                }
                const member_tok = self.bump();
                const member = member_tok.text;

                if (self.current.kind == .lparen) {
                    const callee_is_name_chain = name_chain;
                    name_chain = false;
                    _ = self.bump();
                    const hex_tok = self.current;
                    const is_from_hex = std.mem.eql(u8, member, "fromHex");
                    self.hex_allowed = if (is_from_hex) hex_tok.text else null;
                    const args = self.parseArgList();
                    if (is_from_hex) self.refuseUnconsumedString(hex_tok, args, 1);
                    const arg_locs = self.last_arg_locs;

                    // xxx.fromHex("hex") → ByteStringLiteral
                    if (std.mem.eql(u8, member, "fromHex") and args.len == 1) {
                        switch (args[0]) {
                            .literal_bytes => |raw| {
                                // F-0363: only a Rúnar byte-string type may be
                                // the receiver; the fold used to erase any
                                // receiver (`pk.fromHex`, `Foo.fromHex`).
                                // Round 3: the receiver must also be written
                                // with identifiers and dots alone, so a
                                // parenthesis anywhere in it is not dropped.
                                if (!callee_is_name_chain or !isByteStringFactoryReceiver(expr)) {
                                    self.addErrorFmtAt(member_tok, "{s}", .{lex_diag.JAVA_FROM_HEX_RECEIVER});
                                }
                                expr = .{ .literal_bytes = raw };
                                continue;
                            },
                            else => {},
                        }
                    }
                    // BigInteger.valueOf(<int literal>) / Bigint.of(<int literal>) → BigIntLiteral
                    if (args.len == 1) {
                        switch (expr) {
                            .identifier => |id| {
                                const is_bigint_lit_call =
                                    (std.mem.eql(u8, id, "BigInteger") and std.mem.eql(u8, member, "valueOf")) or
                                    (std.mem.eql(u8, id, "Bigint") and std.mem.eql(u8, member, "of"));
                                if (is_bigint_lit_call) {
                                    switch (args[0]) {
                                        .literal_int => |v| {
                                            expr = .{ .literal_int = v };
                                            continue;
                                        },
                                        else => {},
                                    }
                                }
                            },
                            else => {},
                        }
                    }
                    // Bigint.of(<arbitrary expression>) / BigInteger.valueOf(<arbitrary expression>)
                    // — identity at the Rúnar AST level. Bigint and BigInteger
                    // collapse to the same BIGINT primitive, so the wrap is a
                    // no-op: lower to the inner expression. Mirrors
                    // JavaParser.java's identity branch.
                    if (args.len == 1) {
                        switch (expr) {
                            .identifier => |id| {
                                const is_bigint_identity =
                                    (std.mem.eql(u8, id, "Bigint") and std.mem.eql(u8, member, "of")) or
                                    (std.mem.eql(u8, id, "BigInteger") and std.mem.eql(u8, member, "valueOf"));
                                if (is_bigint_identity) {
                                    expr = args[0];
                                    continue;
                                }
                            },
                            else => {},
                        }
                    }
                    // <expr>.value() — unwrapping a Bigint back to its
                    // underlying BigInteger. Symmetric no-op to Bigint.of(...)
                    // above; we keep `expr` as the receiver and skip the
                    // method-call construction.
                    if (std.mem.eql(u8, member, "value") and args.len == 0) {
                        continue;
                    }
                    // <expr>.toByteString() — Java-side coercion of Point /
                    // Bigint / Sig / PubKey wrappers to their raw byte form.
                    // Rúnar Point is structurally a ByteString so the TS
                    // canonical sources pass Points directly to builtins
                    // like `cat`. Lower to a no-op (drop the call, keep the
                    // receiver) so the Java IR matches the canonical IR
                    // byte-for-byte.
                    if (std.mem.eql(u8, member, "toByteString") and args.len == 0) {
                        continue;
                    }

                    // Bigint-wrapper arithmetic methods: `a.plus(b)` →
                    // BinaryExpr(+, a, b), `a.neg()` → UnaryExpr(-, a),
                    // `a.abs()` → CallExpr(abs, a). Matched by method name +
                    // arity; receiver type is not consulted (parser has no
                    // type info at this stage); the typechecker rejects
                    // misuse. Mirrors JavaParser.tryLowerBigintMethod.
                    if (args.len == 1) {
                        if (bigintBinaryMethodOp(member)) |bin_op| {
                            const bop = self.allocator.create(BinaryOp) catch return null;
                            bop.* = .{ .op = bin_op, .left = expr, .right = args[0] };
                            expr = .{ .binary_op = bop };
                            continue;
                        }
                    }
                    if (args.len == 0 and (std.mem.eql(u8, member, "neg") or std.mem.eql(u8, member, "negate"))) {
                        const uop = self.allocator.create(UnaryOp) catch return null;
                        uop.* = .{ .op = .negate, .operand = expr };
                        expr = .{ .unary_op = uop };
                        continue;
                    }
                    // `a.not()` -> UnaryExpr(~, a). Mirrors java.math.BigInteger#not();
                    // the Bigint wrapper exposes the same method so Rúnar Java
                    // sources can use it natively.
                    if (args.len == 0 and std.mem.eql(u8, member, "not")) {
                        const uop = self.allocator.create(UnaryOp) catch return null;
                        uop.* = .{ .op = .bitnot, .operand = expr };
                        expr = .{ .unary_op = uop };
                        continue;
                    }
                    if (args.len == 0 and std.mem.eql(u8, member, "abs")) {
                        var abs_args = self.allocator.alloc(Expression, 1) catch return null;
                        abs_args[0] = expr;
                        const call = self.allocator.create(CallExpr) catch return null;
                        call.* = .{ .callee = "abs", .args = abs_args };
                        expr = .{ .call = call };
                        continue;
                    }
                    // <expr>.equals(<expr>) — Java's value-equality method.
                    // Lower to the canonical BinaryExpr(eq, a, b). Receiver
                    // type is not consulted; the typechecker rejects misuse.
                    if (args.len == 1 and std.mem.eql(u8, member, "equals")) {
                        const bop = self.allocator.create(BinaryOp) catch return null;
                        bop.* = .{ .op = .eq, .left = expr, .right = args[0] };
                        expr = .{ .binary_op = bop };
                        continue;
                    }

                    switch (expr) {
                        .identifier => |id| {
                            if (std.mem.eql(u8, id, "this")) {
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
                    // Property access
                    // BigInteger.{ZERO,ONE,TWO,TEN} or Bigint.{ZERO,ONE,TWO,TEN}
                    // → literal. The Bigint wrapper re-exports the same
                    // constants so both spellings are accepted (matches
                    // JavaParser.convertExpression).
                    switch (expr) {
                        .identifier => |id| {
                            if (std.mem.eql(u8, id, "BigInteger") or std.mem.eql(u8, id, "Bigint")) {
                                if (std.mem.eql(u8, member, "ZERO")) {
                                    expr = .{ .literal_int = 0 };
                                    continue;
                                }
                                if (std.mem.eql(u8, member, "ONE")) {
                                    expr = .{ .literal_int = 1 };
                                    continue;
                                }
                                if (std.mem.eql(u8, member, "TWO")) {
                                    expr = .{ .literal_int = 2 };
                                    continue;
                                }
                                if (std.mem.eql(u8, member, "TEN")) {
                                    expr = .{ .literal_int = 10 };
                                    continue;
                                }
                            }
                            if (std.mem.eql(u8, id, "this")) {
                                expr = .{ .property_access = .{ .object = "this", .property = member } };
                            } else {
                                expr = .{ .property_access = .{ .object = id, .property = member } };
                            }
                        },
                        .property_access => |pa| {
                            // Collapse `java.math.BigInteger` to a bare identifier
                            // so the downstream `valueOf(...)` handler still
                            // matches. Other chained property accesses are not
                            // supported in the Rúnar Java subset.
                            if (std.mem.eql(u8, pa.object, "java")
                                and std.mem.eql(u8, pa.property, "math")
                                and std.mem.eql(u8, member, "BigInteger"))
                            {
                                expr = .{ .identifier = "BigInteger" };
                                continue;
                            }
                            // F-0363: keep `runar.lang.types` recognisable so
                            // `runar.lang.types.T.fromHex(...)` still folds.
                            if (std.mem.eql(u8, pa.object, "runar")
                                and std.mem.eql(u8, pa.property, "lang")
                                and std.mem.eql(u8, member, "types"))
                            {
                                expr = .{ .identifier = RUNAR_LANG_TYPES };
                                continue;
                            }
                            expr = .{ .property_access = .{ .object = "unknown", .property = member } };
                        },
                        else => {
                            expr = .{ .property_access = .{ .object = "unknown", .property = member } };
                        },
                    }
                }
            } else if (self.current.kind == .lbracket) {
                name_chain = false;
                _ = self.bump();
                const idx = self.parseExpression() orelse return null;
                _ = self.expect(.rbracket);
                const ia = self.allocator.create(IndexAccess) catch return null;
                ia.* = .{ .object = expr, .index = idx };
                expr = .{ .index_access = ia };
            } else if (self.current.kind == .lparen) {
                const bare_callee = name_chain;
                name_chain = false;
                // Direct call: f(args)
                switch (expr) {
                    .identifier => |id| {
                        _ = self.bump();
                        const hex_tok = self.current;
                        const is_asm = bare_callee and std.mem.eql(u8, id, "asm");
                        self.hex_allowed = if (is_asm) hex_tok.text else null;
                        const args = self.parseArgList();
                        if (is_asm) self.refuseUnconsumedString(hex_tok, args, std.math.maxInt(usize));
                        const arg_locs = self.last_arg_locs;
                        // Java static-imported `assertThat(expr)` maps to assert.
                        if (std.mem.eql(u8, id, "assertThat") and args.len == 1) {
                            // Emit as a call so callers can consume it as an expression
                            // statement; the validator / typechecker treats this as an
                            // assertion, matching the Java parser's behaviour.
                            const call = self.allocator.create(CallExpr) catch return null;
                            call.* = .{ .callee = "assert", .args = args, .arg_locs = arg_locs };
                            expr = .{ .call = call };
                            continue;
                        }
                        const call = self.allocator.create(CallExpr) catch return null;
                        call.* = .{ .callee = id, .args = args, .arg_locs = arg_locs };
                        expr = .{ .call = call };
                    },
                    else => break,
                }
            } else if (self.current.kind == .plus_plus) {
                name_chain = false;
                _ = self.bump();
                const inc = self.allocator.create(IncrementExpr) catch return null;
                inc.* = .{ .operand = expr, .prefix = false };
                expr = .{ .increment = inc };
            } else if (self.current.kind == .minus_minus) {
                name_chain = false;
                _ = self.bump();
                const dec = self.allocator.create(DecrementExpr) catch return null;
                dec.* = .{ .operand = expr, .prefix = false };
                expr = .{ .decrement = dec };
            } else break;
        }
        return expr;
    }

    fn parsePrimary(self: *Parser) ?Expression {
        return switch (self.current.kind) {
            .number => blk: {
                const tok = self.bump();
                if (self.numberLiteral(tok)) |expr| break :blk expr;
                break :blk null;
            },
            .string_literal => blk: {
                const tok = self.bump();
                // A string literal is the argument of ByteString.fromHex("hex"),
                // which parsePostfix rewrites, or the body of asm("hex", ...).
                // F-0426: Java reads any other as text, never as hex bytes, so
                // it is refused.
                const ok = if (self.hex_allowed) |p| p.ptr == tok.text.ptr else false;
                if (!ok) self.addErrorFmtAt(tok, "{s}", .{lex_diag.JAVA_BARE_STRING});
                break :blk Expression{ .literal_bytes = .{ .value = tok.text, .location = self.tokenSourceLoc(tok) } };
            },
            .lparen => blk: {
                const open = self.bump();
                const inner_first = self.current;
                // A parenthesised expression, never a cast: Rúnar Java has no
                // casts, as in the TS reference and the Go tier. This arm used
                // to read every `(ident)` as a cast `(Type) operand`, which
                // refused `(((value)))` and compiled `(a) - b` as `-b`.
                const inner = self.parseExpression() orelse break :blk null;
                if (self.expect(.rparen)) |close| self.operand_locs.recordParen(self.allocator, open, inner_first, close);
                break :blk inner;
            },
            .ident => blk: {
                const tok = self.bump();
                const name = tok.text;
                if (std.mem.eql(u8, name, "true")) break :blk Expression{ .literal_bool = true };
                if (std.mem.eql(u8, name, "false")) break :blk Expression{ .literal_bool = false };
                if (std.mem.eql(u8, name, "null")) {
                    self.addError("null literals are unsupported");
                    break :blk Expression{ .literal_bool = false };
                }
                if (std.mem.eql(u8, name, "new")) {
                    break :blk self.parseNewExpr();
                }
                if (std.mem.eql(u8, name, "super")) {
                    break :blk Expression{ .identifier = "super" };
                }
                if (std.mem.eql(u8, name, "this")) {
                    break :blk Expression{ .identifier = "this" };
                }
                break :blk Expression{ .identifier = name };
            },
            else => blk: {
                self.addErrorFmt("unexpected token: '{s}'", .{self.current.text});
                break :blk null;
            },
        };
    }

    /// Parse `new T[]{a, b, c}` (array literals) or
    /// `new BigInteger("decimal" [, radix])` (oversize-bigint escape hatch).
    /// Returns an `array_literal` or `literal_int` expression.
    fn parseNewExpr(self: *Parser) ?Expression {
        // We've already consumed `new`. Parse `Type[] { e1, e2, ... }` or
        // `BigInteger("decimal" [, radix])`. Consume the element type
        // ident-by-ident (and any optional generic args) by hand rather
        // than via parseType(), because parseType() greedily consumes a
        // trailing `[]` and would leave us facing `{` here.
        if (self.current.kind != .ident) {
            self.addError("expected type after 'new'");
            return null;
        }
        var final_name = self.current.text;
        _ = self.bump(); // element type ident
        // Qualified type segments: `pkg.Name`
        while (self.current.kind == .dot) {
            _ = self.bump();
            if (self.current.kind == .ident) {
                final_name = self.current.text;
                _ = self.bump();
            } else break;
        }
        // F-0362 (round 2): `new T<...>` is generic array creation, which
        // javac refuses; the arguments used to be skipped, so the verdict
        // depended on the spelling of a nested `>>` closer. Refused here (the
        // skip is recovery only).
        if (self.current.kind == .lt) {
            self.addErrorFmt("{s}", .{lex_diag.JAVA_GENERIC_NEW});
            self.skipTypeArgs();
        }

        // `new BigInteger("decimal" [, radix])` — fold to a literal whose
        // precision matches the source text. Small values keep `literal_int`
        // for codegen-fast-path parity; oversize values (e.g. the 256-bit
        // secp256k1 group order in schnorr-zkp) flow through `literal_bigint`
        // so codegen emits the correct 32-byte push.
        if (std.mem.eql(u8, final_name, "BigInteger") and self.current.kind == .lparen) {
            _ = self.bump();
            if (self.current.kind == .string_literal) {
                const str_tok = self.bump();
                // F-0190: the radix argument used to be consumed and
                // ignored, so `new BigInteger("10", 16)` folded to 10 where
                // Java (and the other six tiers) read 16.
                var radix: ?u8 = 10;
                var radix_text: []const u8 = "10";
                if (self.current.kind == .comma) {
                    _ = self.bump();
                    // F-0757: the radix is an integer literal from 2 to 36. A
                    // number token's text is already its canonical decimal
                    // value (normalizeNumber), so `16L` and `0x10` arrive as
                    // "16". A bare comma or a non-literal radix used to keep
                    // radix 10; it is refused now.
                    radix_text = self.current.text;
                    radix = null;
                    if (self.current.kind == .number) {
                        _ = self.bump();
                        if (std.fmt.parseInt(u64, radix_text, 10)) |v| {
                            if (v >= 2 and v <= 36) radix = @intCast(v);
                        } else |_| {}
                    }
                }
                _ = self.expect(.rparen);
                if (radix) |r| {
                    if (self.radixStringLiteral(str_tok.text, r)) |expr| return expr;
                }
                self.addErrorFmt("cannot parse 'new BigInteger(\"{s}\", {s})'", .{ str_tok.text, radix_text });
                return Expression{ .literal_int = 0 };
            }
            // Unknown shape — consume balanced parens for tolerance.
            var depth: i32 = 1;
            while (depth > 0 and self.current.kind != .eof) {
                switch (self.current.kind) {
                    .lparen => depth += 1,
                    .rparen => depth -= 1,
                    else => {},
                }
                _ = self.bump();
            }
            self.addError("`new BigInteger(...)` only supports string-literal forms");
            return Expression{ .literal_int = 0 };
        }

        if (self.current.kind != .lbracket) {
            self.addError("expected '[' after 'new Type'");
            return null;
        }
        _ = self.bump();
        _ = self.expect(.rbracket);
        // Multi-dim arrays — consume any additional empty `[]` pairs.
        while (self.current.kind == .lbracket) {
            _ = self.bump();
            _ = self.expect(.rbracket);
        }
        if (self.expect(.lbrace) == null) return null;

        var elements: std.ArrayListUnmanaged(Expression) = .empty;
        while (self.current.kind != .rbrace and self.current.kind != .eof) {
            const elem = self.parseExpression() orelse break;
            elements.append(self.allocator, elem) catch {};
            if (!self.match(.comma)) break;
        }
        _ = self.expect(.rbrace);
        return .{ .array_literal = elements.items };
    }

    /// N-464: the first token of the argument about to be parsed, as
    /// parse_ts.zig's `operandLoc` (null on `(`, whose inner expression
    /// this one-token view cannot see).
    fn argLoc(self: *const Parser) ?types.SourceLocation {
        if (self.current.kind == .lparen) return null;
        return self.tokenSourceLoc(self.current);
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

    // ==================================================================
    // Constructor lowering helpers
    // ==================================================================

    /// Convert a parsed constructor MethodNode into a ConstructorNode.
    /// Extracts `super(...)` args and `this.x = value` assignments from the
    /// body. Mirrors parse_ruby.methodToConstructor.
    fn methodToConstructor(self: *Parser, m: MethodNode) ConstructorNode {
        var super_args: std.ArrayListUnmanaged(Expression) = .empty;
        var assignments: std.ArrayListUnmanaged(AssignmentNode) = .empty;
        // R-040: see parse_ts.methodToConstructor — the full body minus the
        // `super(...)` call, so nothing is silently discarded.
        var body: std.ArrayListUnmanaged(Statement) = .empty;
        var super_loc: ?types.SourceLocation = null;
        var super_first = false; // F-0776

        for (m.body) |stmt| {
            switch (stmt) {
                .expr_stmt => |expr| {
                    switch (expr.expr) {
                        .call => |call| {
                            if (std.mem.eql(u8, call.callee, "super")) {
                                super_loc = expr.source_loc;
                                if (body.items.len == 0) super_first = true;
                                for (call.args) |arg| super_args.append(self.allocator, arg) catch {};
                                continue;
                            }
                        },
                        else => {},
                    }
                    body.append(self.allocator, stmt) catch {};
                },
                .assign => |assign| {
                    assignments.append(self.allocator, .{ .target = assign.target, .value = assign.value }) catch {};
                    body.append(self.allocator, stmt) catch {};
                },
                else => body.append(self.allocator, stmt) catch {},
            }
        }

        return .{
            .params = m.params,
            .super_args = super_args.items,
            .assignments = assignments.items,
            .super_loc = super_loc,
            .super_not_first = !super_first,
            .body = body.items,
        };
    }

    /// Auto-generate a constructor from non-initialised properties. Mirrors
    /// JavaParser.syntheticConstructor: every property without an initializer
    /// becomes a ctor param, a super-arg, and a `this.x = x` assignment.
    fn autoGenerateConstructor(self: *Parser, properties: []PropertyNode) ConstructorNode {
        var required: std.ArrayListUnmanaged(PropertyNode) = .empty;
        for (properties) |prop| {
            if (prop.initializer == null) required.append(self.allocator, prop) catch {};
        }

        const params = self.allocator.alloc(ParamNode, required.items.len) catch return .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} };
        const super_args = self.allocator.alloc(Expression, required.items.len) catch return .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} };
        const assignments = self.allocator.alloc(AssignmentNode, required.items.len) catch return .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} };

        for (required.items, 0..) |prop, i| {
            params[i] = .{
                .name = prop.name,
                .type_info = prop.type_info,
                .type_name = types.runarTypeToString(prop.type_info),
            };
            super_args[i] = .{ .identifier = prop.name };
            assignments[i] = .{ .target = prop.name, .value = .{ .identifier = prop.name } };
        }

        return .{
            .params = params,
            .super_args = super_args,
            .assignments = assignments,
        };
    }

    /// F-0190, F-0458: the value of `new BigInteger(digits, radix)`, as
    /// `java.math.BigInteger` reads it: an optional `+` or `-`, then one or
    /// more ASCII digits of `radix` (2..36, either case). Null (the caller
    /// refuses) for any other string or radix, `_` and a `0x` prefix included. A value that fits an i64 is a
    /// `literal_int`; a larger one the canonical decimal `literal_bigint`.
    fn radixStringLiteral(self: *Parser, text: []const u8, radix: u8) ?Expression {
        if (radix < 2 or radix > 36) return null;
        var digits = text;
        var negative = false;
        if (digits.len > 0 and (digits[0] == '+' or digits[0] == '-')) {
            negative = digits[0] == '-';
            digits = digits[1..];
        }
        if (digits.len == 0) return null;
        for (digits) |ch| _ = std.fmt.charToDigit(ch, radix) catch return null;
        var v = std.math.big.int.Managed.init(self.allocator) catch return null;
        defer v.deinit();
        v.setString(radix, digits) catch return null;
        if (negative) v.negate();
        if (v.toConst().toInt(i64)) |small| {
            return Expression{ .literal_int = small };
        } else |_| {}
        const decimal = v.toString(self.allocator, 10, .lower) catch return null;
        return Expression{ .literal_bigint = decimal };
    }

    /// F-026: a number token's `text` becomes the canonical decimal value of
    /// its literal (`raw` keeps the literal as written), validated against
    /// this surface's host-language rules
    /// (packages/runar-compiler/src/passes/int-literal.ts). A malformed
    /// literal is refused with the shared `invalid <Language> integer literal`.
    fn normalizeNumber(self: *Parser, tok: Token) Token {
        if (tok.kind != .number) return tok;
        var t = tok;
        const lit = int_literal.parse(self.allocator, "java", tok.raw) orelse {
            const msg = int_literal.invalidIntegerLiteral(self.allocator, "java", tok.raw);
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
                const msg = int_literal.invalidIntegerLiteral(self.allocator, "java", tok.raw);
                const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, tok.line, lex_diag.diagCol(tok.col), msg }) catch msg;
                self.errors.append(self.allocator, f) catch {};
                return null;
            }
        }
        if (std.fmt.parseInt(i64, tok.text, 10)) |v| return Expression{ .literal_int = v } else |_| {}
        return Expression{ .literal_bigint = tok.text };
    }

};

// ============================================================================
// Helpers
// ============================================================================


fn parseFixedArrayLen(text: []const u8) u32 {
    var buf: [64]u8 = undefined;
    var len: usize = 0;
    for (text) |ch| {
        if (ch == 'L' or ch == 'l') break;
        if (ch != '_' and len < buf.len) {
            buf[len] = ch;
            len += 1;
        }
    }
    return std.fmt.parseInt(u32, buf[0..len], 0) catch 0;
}

// N-134: exactly TS's ten compound assignment operators
// (01-parse-java.ts finishExpressionStatement); `t op= e` lowers to
// `t = t op e`.
fn isCompoundAssignOp(k: TokenKind) bool {
    return switch (k) {
        .plus_eq, .minus_eq, .star_eq, .slash_eq, .percent_eq, .amp_eq, .pipe_eq, .caret_eq, .lshift_eq, .rshift_eq => true,
        else => false,
    };
}

fn binOpFromCompoundAssign(k: TokenKind) BinOperator {
    return switch (k) {
        .plus_eq => .add,
        .minus_eq => .sub,
        .star_eq => .mul,
        .slash_eq => .div,
        .percent_eq => .mod,
        .amp_eq => .bitand,
        .pipe_eq => .bitor,
        .caret_eq => .bitxor,
        .lshift_eq => .lshift,
        .rshift_eq => .rshift,
        else => unreachable, // N-057: guarded by isCompoundAssignOp above; no fallback to add
    };
}

test "N-057: binOpFromCompoundAssign has no silent fallback to add (Java)" {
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
    const src = @embedFile("parse_java.zig");
    try std.testing.expect(std.mem.indexOf(u8, src, bad_arm) == null);
}

const CompareToPair = struct { receiver: Expression, arg: Expression };

/// Recognise `<receiver>.compareTo(<arg>)` shapes left in the AST after parse.
/// Matches both `MethodCall` (where the receiver collapsed to an identifier
/// string) and any call-shaped node that survived the call-site rewrites
/// without a special case. Returns `null` for any other shape.
fn compareToReceiverArg(e: Expression) ?CompareToPair {
    return switch (e) {
        .method_call => |mc| blk: {
            if (!std.mem.eql(u8, mc.method, "compareTo") or mc.args.len != 1) break :blk null;
            const receiver: Expression = .{ .identifier = mc.object };
            break :blk .{ .receiver = receiver, .arg = mc.args[0] };
        },
        else => null,
    };
}

/// True if `e` is an integer literal whose value is exactly 0.
fn isLiteralZero(e: Expression) bool {
    return switch (e) {
        .literal_int => |v| v == 0,
        else => false,
    };
}

/// Map a Bigint-wrapper method name to its canonical BinOperator. Mirrors
/// JavaParser.BIGINT_BINARY_METHODS; unary `neg`/`abs` are handled at the
/// call site. Receiver type is not consulted; the typechecker rejects misuse.
///
/// The map covers two spellings:
///   - Bigint wrapper (plus, minus, times, div, mod, shl, shr, ...)
///   - JDK BigInteger (add, subtract, multiply, divide, shiftLeft, shiftRight)
/// Both lower to the same canonical BinaryExpr.
fn bigintBinaryMethodOp(method: []const u8) ?BinOperator {
    // Bigint wrapper spellings.
    if (std.mem.eql(u8, method, "plus"))  return .add;
    if (std.mem.eql(u8, method, "minus")) return .sub;
    if (std.mem.eql(u8, method, "times")) return .mul;
    if (std.mem.eql(u8, method, "div"))   return .div;
    if (std.mem.eql(u8, method, "mod"))   return .mod;
    if (std.mem.eql(u8, method, "shl"))   return .lshift;
    if (std.mem.eql(u8, method, "shr"))   return .rshift;
    if (std.mem.eql(u8, method, "and"))   return .bitand;
    if (std.mem.eql(u8, method, "or"))    return .bitor;
    if (std.mem.eql(u8, method, "xor"))   return .bitxor;
    if (std.mem.eql(u8, method, "gt"))    return .gt;
    if (std.mem.eql(u8, method, "lt"))    return .lt;
    if (std.mem.eql(u8, method, "ge"))    return .gte;
    if (std.mem.eql(u8, method, "le"))    return .lte;
    if (std.mem.eql(u8, method, "eq"))    return .eq;
    if (std.mem.eql(u8, method, "neq"))   return .neq;
    // JDK BigInteger spellings.
    if (std.mem.eql(u8, method, "add"))         return .add;
    if (std.mem.eql(u8, method, "subtract"))    return .sub;
    if (std.mem.eql(u8, method, "multiply"))    return .mul;
    if (std.mem.eql(u8, method, "divide"))      return .div;
    if (std.mem.eql(u8, method, "shiftLeft"))   return .lshift;
    if (std.mem.eql(u8, method, "shiftRight"))  return .rshift;
    return null;
}

// ============================================================================
// Tests
// ============================================================================

test "java tokenizer basics" {
    var t = Tokenizer.init("class P2PKH extends SmartContract { }");
    const c1 = t.next();
    try std.testing.expectEqual(TokenKind.ident, c1.kind);
    try std.testing.expectEqualStrings("class", c1.text);
    try std.testing.expectEqualStrings("P2PKH", t.next().text);
    try std.testing.expectEqualStrings("extends", t.next().text);
    try std.testing.expectEqualStrings("SmartContract", t.next().text);
    try std.testing.expectEqual(TokenKind.lbrace, t.next().kind);
    try std.testing.expectEqual(TokenKind.rbrace, t.next().kind);
    try std.testing.expectEqual(TokenKind.eof, t.next().kind);
}

test "java tokenizer operators" {
    var t = Tokenizer.init("== != <= >= << >> && || += -= @");
    const expected = [_]TokenKind{
        .eqeq,    .bang_eq,    .lt_eq,    .gt_eq,
        .lshift,  .rshift,     .amp_amp,  .pipe_pipe,
        .plus_eq, .minus_eq,   .at,       .eof,
    };
    for (expected) |e| try std.testing.expectEqual(e, t.next().kind);
}

test "java tokenizer string literal" {
    var t = Tokenizer.init("\"deadbeef\"");
    const tok = t.next();
    try std.testing.expectEqual(TokenKind.string_literal, tok.kind);
    try std.testing.expectEqualStrings("deadbeef", tok.text);
}

test "java tokenizer number with long suffix" {
    var t = Tokenizer.init("42L 100 0xff");
    const a = t.next();
    try std.testing.expectEqual(TokenKind.number, a.kind);
    try std.testing.expectEqualStrings("42L", a.text);
    const b = t.next();
    try std.testing.expectEqual(TokenKind.number, b.kind);
    try std.testing.expectEqualStrings("100", b.text);
    const c = t.next();
    try std.testing.expectEqual(TokenKind.number, c.kind);
    try std.testing.expectEqualStrings("0xff", c.text);
}

test "java tokenizer comments" {
    var t = Tokenizer.init("// line comment\nclass /* block\n comment */ X { }");
    try std.testing.expectEqualStrings("class", t.next().text);
    try std.testing.expectEqualStrings("X", t.next().text);
    try std.testing.expectEqual(TokenKind.lbrace, t.next().kind);
    try std.testing.expectEqual(TokenKind.rbrace, t.next().kind);
    try std.testing.expectEqual(TokenKind.eof, t.next().kind);
}

test "parse P2PKH contract (Java)" {
    const source =
        \\package runar.examples.p2pkh;
        \\
        \\import runar.lang.SmartContract;
        \\import runar.lang.annotations.Public;
        \\import runar.lang.annotations.Readonly;
        \\import runar.lang.types.Addr;
        \\import runar.lang.types.PubKey;
        \\import runar.lang.types.Sig;
        \\import static runar.lang.Builtins.assertThat;
        \\import static runar.lang.Builtins.checkSig;
        \\import static runar.lang.Builtins.hash160;
        \\
        \\class P2PKH extends SmartContract {
        \\    @Readonly Addr pubKeyHash;
        \\
        \\    P2PKH(Addr pubKeyHash) {
        \\        super(pubKeyHash);
        \\        this.pubKeyHash = pubKeyHash;
        \\    }
        \\
        \\    @Public
        \\    void unlock(Sig sig, PubKey pubKey) {
        \\        assertThat(hash160(pubKey).equals(pubKeyHash));
        \\        assertThat(checkSig(sig, pubKey));
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseJava(arena.allocator(), source, "P2PKH.runar.java");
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

test "parse stateful Counter (Java)" {
    const source =
        \\class Counter extends StatefulSmartContract {
        \\    Bigint count;
        \\    Counter(Bigint count) {
        \\        super(count);
        \\        this.count = count;
        \\    }
        \\
        \\    @Public
        \\    void increment() {
        \\        this.count = this.count + BigInteger.ONE;
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseJava(arena.allocator(), source, "Counter.runar.java");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract.?;
    try std.testing.expectEqualStrings("Counter", c.name);
    try std.testing.expectEqual(ParentClass.stateful_smart_contract, c.parent_class);
    try std.testing.expectEqual(@as(usize, 1), c.properties.len);
    try std.testing.expectEqualStrings("count", c.properties[0].name);
    try std.testing.expectEqual(RunarType.bigint, c.properties[0].type_info);
    try std.testing.expect(!c.properties[0].readonly);
    try std.testing.expectEqual(@as(usize, 1), c.methods.len);
    try std.testing.expectEqualStrings("increment", c.methods[0].name);
    try std.testing.expect(c.methods[0].is_public);
}

test "parse property initializer (Java)" {
    const source =
        \\class Box extends StatefulSmartContract {
        \\    Bigint count = BigInteger.ZERO;
        \\    @Readonly PubKey owner;
        \\    Box(PubKey owner) { super(owner); this.owner = owner; }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseJava(arena.allocator(), source, "Box.runar.java");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract.?;
    try std.testing.expectEqual(@as(usize, 2), c.properties.len);
    // count carries the BigInteger.ZERO initializer → literal_int(0)
    const count_prop = c.properties[0];
    try std.testing.expectEqualStrings("count", count_prop.name);
    try std.testing.expect(count_prop.initializer != null);
    switch (count_prop.initializer.?) {
        .literal_int => |v| try std.testing.expectEqual(@as(i64, 0), v),
        else => return error.ExpectedLiteralInt,
    }
    // Synthetic ctor should only carry `owner` (count has an initializer).
    try std.testing.expectEqual(@as(usize, 1), c.constructor.params.len);
    try std.testing.expectEqualStrings("owner", c.constructor.params[0].name);
}

test "rejects class without extends (Java)" {
    const source = "class Bad { @Readonly Addr pkh; }";
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseJava(arena.allocator(), source, "Bad.runar.java");
    try std.testing.expect(r.errors.len > 0);
    try std.testing.expect(r.contract == null);
}

test "rejects unknown base class (Java)" {
    const source = "class Bad extends Frobulator { }";
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseJava(arena.allocator(), source, "Bad.runar.java");
    try std.testing.expect(r.errors.len > 0);
    try std.testing.expect(r.contract == null);
}

test "ByteString.fromHex literal (Java)" {
    const source =
        \\class C extends SmartContract {
        \\    @Readonly ByteString magic;
        \\    C(ByteString magic) { super(magic); this.magic = magic; }
        \\    @Public
        \\    void check() {
        \\        assertThat(magic.equals(ByteString.fromHex("deadbeef")));
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseJava(arena.allocator(), source, "C.runar.java");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract.?;
    try std.testing.expectEqual(@as(usize, 1), c.methods.len);
    const body = c.methods[0].body;
    try std.testing.expectEqual(@as(usize, 1), body.len);
    // assertThat(magic.equals(ByteString.fromHex("deadbeef"))) — the parser
    // lowers `<a>.equals(<b>)` to BinaryExpr(eq, <a>, <b>) and rewrites
    // `ByteString.fromHex("...")` into a bytes literal.
    const outer = body[0].expr_stmt.expr;
    const outer_call = outer.call.*; // assertThat(...) → call("assert", [arg])
    try std.testing.expectEqualStrings("assert", outer_call.callee);
    const eq_op = outer_call.args[0].binary_op.*;
    try std.testing.expectEqual(BinOperator.eq, eq_op.op);
    // Right operand must be a bytes literal with the hex payload.
    switch (eq_op.right) {
        .literal_bytes => |raw| try std.testing.expectEqualStrings("deadbeef", raw.value),
        else => return error.ExpectedByteStringLiteral,
    }
}

test "F-0426: a string literal is hex only for the asm and fromHex intrinsics (Java)" {
    const head =
        \\class C extends SmartContract {
        \\    private boolean asm(ByteString x) { return x.equals(x); }
        \\    private ByteString fromHex(ByteString x) { return x; }
        \\    @Public
        \\    void check(ByteString b) {
        \\
    ;
    const cases = [_]struct { stmt: []const u8, want: ?[]const u8 }{
        .{ .stmt = "assertThat(b.equals(ByteString.fromHex(\"0000\")));", .want = null },
        .{ .stmt = "asm(\"51\", 0, 1);", .want = null },
        .{ .stmt = "assertThat(b.equals(\"0000\"));", .want = lex_diag.JAVA_BARE_STRING },
        .{ .stmt = "assertThat(this.asm(\"0000\"));", .want = lex_diag.JAVA_BARE_STRING },
        .{ .stmt = "assertThat(b.equals(this.fromHex(\"0000\")));", .want = lex_diag.JAVA_FROM_HEX_RECEIVER },
        .{ .stmt = "assertThat(b.equals((this).fromHex(\"0000\")));", .want = lex_diag.JAVA_FROM_HEX_RECEIVER },
        .{ .stmt = "assertThat(b.equals(b.fromHex(\"0000\", b)));", .want = lex_diag.JAVA_BARE_STRING },
        .{ .stmt = "assertThat(b.equals(b.fromHex(\"0000\" + b)));", .want = lex_diag.JAVA_BARE_STRING },
    };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    for (cases) |case| {
        const source = try std.mem.concat(arena.allocator(), u8, &.{ head, case.stmt, "\n    }\n}\n" });
        const r = parseJava(arena.allocator(), source, "C.runar.java");
        if (case.want) |want| {
            try std.testing.expectEqual(@as(usize, 1), r.errors.len);
            try std.testing.expect(std.mem.indexOf(u8, r.errors[0], want) != null);
        } else {
            try std.testing.expectEqual(@as(usize, 0), r.errors.len);
        }
    }
}

test "BigInteger.valueOf literal (Java)" {
    const source =
        \\class C extends SmartContract {
        \\    @Readonly Bigint threshold;
        \\    C(Bigint threshold) { super(threshold); this.threshold = threshold; }
        \\    @Public
        \\    void check(Bigint x) {
        \\        assertThat(x == BigInteger.valueOf(7));
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseJava(arena.allocator(), source, "C.runar.java");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract.?;
    const body = c.methods[0].body;
    const outer = body[0].expr_stmt.expr;
    // assertThat(x == BigInteger.valueOf(7)) → call("assert", [x == 7])
    const outer_call = outer.call.*;
    try std.testing.expectEqualStrings("assert", outer_call.callee);
    const eq = outer_call.args[0].binary_op;
    try std.testing.expectEqual(BinOperator.eq, eq.op);
    switch (eq.left) {
        .identifier => |id| try std.testing.expectEqualStrings("x", id),
        else => return error.ExpectedIdent,
    }
    switch (eq.right) {
        .literal_int => |v| try std.testing.expectEqual(@as(i64, 7), v),
        else => return error.ExpectedInt,
    }
}

test "binary ops parse correctly (Java)" {
    const source =
        \\class C extends SmartContract {
        \\    @Readonly Bigint a;
        \\    C(Bigint a) { super(a); this.a = a; }
        \\    @Public
        \\    void m(Bigint x, Bigint y) {
        \\        Bigint r = x + y * BigInteger.TWO - (x / y) % a;
        \\        assertThat((x & y) == (x | y));
        \\        assertThat((x << BigInteger.ONE) >= y);
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseJava(arena.allocator(), source, "C.runar.java");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract.?;
    const body = c.methods[0].body;
    try std.testing.expectEqual(@as(usize, 3), body.len);
    // First statement is a variable declaration
    switch (body[0]) {
        .const_decl => |cd| try std.testing.expectEqualStrings("r", cd.name),
        else => return error.ExpectedVarDecl,
    }
}

/// N-138: the compile-time integer value of a loop-start expression, or null.
///
/// Accepts a literal and a NEGATED literal. The negated form is the gap this
/// helper exists for: every surface parser recognised a bare `.number` (or a
/// folded `.literal_int`) and let `-1` fall through to the discard path, so a
/// loop written `for (… i = -1; …)` unrolled from 0 — a different program from
/// the one the source describes, and byte-divergent from the other six tiers
/// with no size difference to notice it by.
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

// N-023 (R49): on the .runar.java surface a bare name that no local or
// parameter shadows IS the field, so `count = ...` writes state in Java. The
// parser used to lower it as a local rebind: a stateful contract compiled with
// no update_prop and its state never changed. Every tier refuses the bare form
// with the TS reference's diagnostic.
//
// Proves: the Zig Java parser refuses each assignment spelling (=, op=, ++/--,
// statement or nested, any method incl. the constructor) on an unshadowed
// property, and accepts this.x writes plus local / parameter / for-variable
// shadowing, honouring Java block scope.
// Does not prove: other tiers (conformance/negatives N166 covers them), or
// anything about bare reads, which R49 leaves alone.
const n023_bare_msg = "bare assignment to property 'count' is not allowed; write `this.count = ...`";

fn n023Source(allocator: Allocator, body: []const u8, params: []const u8, ctor_param: []const u8, ctor_body: []const u8) ![]const u8 {
    return std.fmt.allocPrint(allocator,
        \\package p;
        \\import runar.lang.StatefulSmartContract;
        \\import runar.lang.annotations.Public;
        \\import runar.lang.types.Bigint;
        \\import static runar.lang.Builtins.assertThat;
        \\
        \\class BareCounter extends StatefulSmartContract {{
        \\    Bigint count;
        \\
        \\    BareCounter(Bigint {s}) {{
        \\        {s}
        \\    }}
        \\
        \\    @Public
        \\    void increment({s}) {{
        \\        {s}
        \\    }}
        \\}}
        \\
    , .{ ctor_param, ctor_body, params, body });
}

fn n023HasBareError(errors: [][]const u8) bool {
    for (errors) |e| {
        if (std.mem.indexOf(u8, e, n023_bare_msg) != null) return true;
    }
    return false;
}

const n023_default_ctor = "super(count);\n        this.count = count;";

test "N-023: bare property assignment is refused (Java)" {
    const bodies = [_][]const u8{
        "count = count.plus(Bigint.ONE);",
        "count += Bigint.ONE;",
        "count++;",
        "--count;",
        "if (this.count.gt(Bigint.ZERO)) { count = Bigint.ONE; }",
        "for (Bigint i = Bigint.ZERO; i.lt(Bigint.TWO); count++) { assertThat(true); }",
        "assertThat((count++).gt(Bigint.ZERO));",
        "if (this.count.gt(Bigint.ZERO)) { Bigint count = Bigint.ONE; this.count = count; }\n        count = Bigint.TWO;",
        "count = Bigint.ONE;\n        Bigint count = Bigint.TWO;\n        this.count = count;",
    };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for (bodies) |body| {
        const r = parseJava(a, try n023Source(a, body, "", "count", n023_default_ctor), "BareCounter.runar.java");
        if (!n023HasBareError(r.errors)) {
            std.debug.print("N-023: not refused: {s}\n", .{body});
            return error.BareAssignmentNotRefused;
        }
    }
    const ctor = parseJava(a, try n023Source(a, "this.count = this.count.plus(Bigint.ONE);", "", "c", "super(c);\n        count = c;"), "BareCounter.runar.java");
    try std.testing.expect(n023HasBareError(ctor.errors));
}

test "N-023: shadowed or explicit property assignment is accepted (Java)" {
    const Case = struct { body: []const u8, params: []const u8 };
    const cases = [_]Case{
        .{ .body = "this.count = this.count.plus(Bigint.ONE);", .params = "" },
        .{ .body = "Bigint count = this.count;\n        count = count.plus(Bigint.ONE);\n        this.count = count;", .params = "" },
        .{ .body = "count = count.plus(Bigint.ONE);\n        this.count = count;", .params = "Bigint count" },
        .{ .body = "for (Bigint count = Bigint.ZERO; count.lt(Bigint.TWO); count++) { assertThat(true); }\n        this.count = this.count.plus(Bigint.ONE);", .params = "" },
        .{ .body = "this.count = count.plus(Bigint.ONE);", .params = "" },
    };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for (cases) |c| {
        const r = parseJava(a, try n023Source(a, c.body, c.params, "count", n023_default_ctor), "BareCounter.runar.java");
        for (r.errors) |err| std.debug.print("N-023 control '{s}': {s}\n", .{ c.body, err });
        try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    }
}

// F-1388: the bare-property rule (N-023) looked only at an identifier target,
// so a write through an index (`count[0] = ...`, `count[0]++`) rooted in an
// unshadowed property parsed without the diagnostic. Proves: the write target
// is followed through its index chain, with the N-023 shadowing rules, and
// bare indexed reads stay accepted. Does not prove: anything past the parser
// (validation or stack lowering refused these writes before this rule did).
test "F-1388: an indexed write through a bare property is refused (Java)" {
    const refused = [_][]const u8{
        "count[0] = Bigint.ONE;",
        "count[0][1] = Bigint.ONE;",
        "count[0] += Bigint.ONE;",
        "count[0]++;",
        "--count[0];",
        "if (this.count.gt(Bigint.ZERO)) { count[0] = Bigint.ONE; }",
        "assertThat((count[0]++).gt(Bigint.ZERO));",
    };
    const Case = struct { body: []const u8, params: []const u8 };
    const accepted = [_]Case{
        .{ .body = "this.count[0] = Bigint.ONE;", .params = "" },
        .{ .body = "this.count[0]++;", .params = "" },
        .{ .body = "Bigint count = this.count;\n        count[0] = Bigint.ONE;", .params = "" },
        .{ .body = "count[0] = Bigint.ONE;", .params = "Bigint count" },
        .{ .body = "for (Bigint count = Bigint.ZERO; count.lt(Bigint.TWO); count++) { count[0] = Bigint.ONE; }", .params = "" },
        .{ .body = "this.count = count[0];", .params = "" },
        .{ .body = "this.count[count] = Bigint.ONE;", .params = "" },
    };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for (refused) |body| {
        const r = parseJava(a, try n023Source(a, body, "", "count", n023_default_ctor), "BareCounter.runar.java");
        if (r.errors.len != 1 or !n023HasBareError(r.errors)) {
            std.debug.print("F-1388: not refused once: {s}\n", .{body});
            return error.BareIndexedWriteNotRefused;
        }
    }
    for (accepted) |c| {
        const r = parseJava(a, try n023Source(a, c.body, c.params, "count", n023_default_ctor), "BareCounter.runar.java");
        for (r.errors) |err| std.debug.print("F-1388 control '{s}': {s}\n", .{ c.body, err });
        try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    }
}

// N-134: TS's ten compound assignment operators (+ - * / % & | ^ << >>) lower
// `t op= e` to `t = t op e`, as a statement and in a for-header update slot
// (where the loop rule, not the parser, refuses a non-unit step). Before N-134
// Zig refused `<<= >>= &= |= ^=` ("unexpected token: '='").
//
// Proves: the parsed shape for all ten operators on a local, a bigint
// property and a ByteString property, and in a for update.
// Does not prove: byte parity with the other tiers
// (conformance/negatives/java-compound-assign-parity.test.ts pins that).
const N134Op = struct { tok: []const u8, op: BinOperator };
const n134_ops = [_]N134Op{
    .{ .tok = "+=", .op = .add },     .{ .tok = "-=", .op = .sub },
    .{ .tok = "*=", .op = .mul },     .{ .tok = "/=", .op = .div },
    .{ .tok = "%=", .op = .mod },     .{ .tok = "<<=", .op = .lshift },
    .{ .tok = ">>=", .op = .rshift }, .{ .tok = "&=", .op = .bitand },
    .{ .tok = "|=", .op = .bitor },   .{ .tok = "^=", .op = .bitxor },
};

fn n134ExpectCompound(stmt: Statement, target: []const u8, op: BinOperator) !void {
    const as = switch (stmt) {
        .assign => |a| a,
        else => return error.NotAnAssignment,
    };
    try std.testing.expectEqualStrings(target, as.target);
    const b = switch (as.value) {
        .binary_op => |b| b,
        else => return error.NotABinaryOp,
    };
    try std.testing.expectEqual(op, b.op);
    const left = switch (b.left) {
        .identifier => |id| id,
        .property_access => |pa| pa.property,
        else => return error.UnexpectedLeftOperand,
    };
    try std.testing.expectEqualStrings(target, left);
}

test "N-134: all ten compound assignment operators lower to t = t op e (Java)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var body: std.ArrayListUnmanaged(u8) = .empty;
    try body.appendSlice(a, "Bigint t = d;\n");
    for (n134_ops) |o| try body.print(a, "        t {s} 3;\n        this.count {s} t;\n", .{ o.tok, o.tok });
    for (n134_ops[7..]) |o| try body.print(a, "        this.tag {s} m;\n", .{o.tok});
    const src = try std.fmt.allocPrint(a,
        \\package p;
        \\import runar.lang.StatefulSmartContract;
        \\import runar.lang.annotations.Public;
        \\import runar.lang.types.Bigint;
        \\import runar.lang.types.ByteString;
        \\
        \\class C extends StatefulSmartContract {{
        \\    Bigint count;
        \\    ByteString tag;
        \\
        \\    C(Bigint count, ByteString tag) {{
        \\        super(count, tag);
        \\        this.count = count;
        \\        this.tag = tag;
        \\    }}
        \\
        \\    @Public
        \\    void step(Bigint d, ByteString m) {{
        \\        {s}
        \\    }}
        \\}}
        \\
    , .{body.items});
    const r = parseJava(a, src, "C.runar.java");
    for (r.errors) |err| std.debug.print("N-134: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const stmts = r.contract.?.methods[0].body;
    try std.testing.expectEqual(@as(usize, 1 + 2 * n134_ops.len + 3), stmts.len);
    for (n134_ops, 0..) |o, i| {
        try n134ExpectCompound(stmts[1 + 2 * i], "t", o.op);
        try n134ExpectCompound(stmts[2 + 2 * i], "count", o.op);
    }
    for (n134_ops[7..], 0..) |o, i| try n134ExpectCompound(stmts[1 + 2 * n134_ops.len + i], "tag", o.op);
}

test "N-134: compound assignment in a for update parses (Java)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for (n134_ops) |o| {
        const body = try std.fmt.allocPrint(a, "for (Bigint i = Bigint.ZERO; i < 2; i {s} 2) {{ assertThat(true); }}", .{o.tok});
        const r = parseJava(a, try n023Source(a, body, "", "count", n023_default_ctor), "BareCounter.runar.java");
        for (r.errors) |err| std.debug.print("N-134 for '{s}': {s}\n", .{ o.tok, err });
        try std.testing.expectEqual(@as(usize, 0), r.errors.len);
        const f = switch (r.contract.?.methods[0].body[0]) {
            .for_stmt => |f| f,
            else => return error.NotAForStmt,
        };
        try n134ExpectCompound(f.update.?.*, "i", o.op);
    }
}

// ---------------------------------------------------------------------------
// F-205: annotation names — a qualified `@pkg.Public` must be read, and an
// unrecognized annotation must be a loud diagnostic (never a silent
// visibility downgrade), matching the TS reference
// (packages/runar-compiler/src/passes/01-parse-java.ts, parseMember).
// ---------------------------------------------------------------------------

test "qualified @Public annotation is recognized (Java)" {
    const source =
        \\class C extends SmartContract {
        \\    C() { super(); }
        \\    @runar.lang.annotations.Public
        \\    void check() { assertThat(true); }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseJava(arena.allocator(), source, "C.runar.java");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract.?;
    try std.testing.expectEqual(@as(usize, 1), c.methods.len);
    try std.testing.expect(c.methods[0].is_public);
}

test "misspelled annotation is a loud error, not a silent downgrade (Java)" {
    // Claim (2): a misspelled annotation (@Publlic) must be refused with a
    // diagnostic, exactly as the TS reference refuses it ("unsupported
    // annotation @Publlic"). Before the fix this parsed with zero errors
    // and the method silently stayed private.
    const source =
        \\class C extends SmartContract {
        \\    C() { super(); }
        \\    @Publlic
        \\    void check() { assertThat(true); }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseJava(arena.allocator(), source, "C.runar.java");
    try std.testing.expectEqual(@as(usize, 1), r.errors.len);
    try std.testing.expect(std.mem.indexOf(u8, r.errors[0], "unsupported annotation @Publlic") != null);
}
