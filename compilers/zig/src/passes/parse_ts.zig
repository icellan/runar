//! Pass 1 (TypeScript frontend): Hand-written tokenizer + recursive descent parser for .runar.ts files.
//!
//! Parses TypeScript-style class syntax into the Runar IR ContractNode.
//!
//! Syntax conventions:
//!   - `import { SmartContract, ... } from 'runar-lang';` at top (skipped)
//!   - `class Name extends SmartContract { ... }` declares the contract
//!   - `readonly prop: Type;` for immutable properties
//!   - `prop: Type;` for mutable properties (StatefulSmartContract only)
//!   - `constructor(params) { super(...); this.x = x; }` is the constructor
//!   - `public methodName(params) { ... }` are public methods
//!   - `methodName(params) { ... }` are private methods (no `public` keyword)
//!   - `this.property` for property access
//!   - `===` / `!==` for equality (also accepts `==` / `!=`)
//!   - BigInt literals with `n` suffix: `42n`, `0n` (suffix stripped)
//!   - Types after colon: `param: Type`
//!   - Builtins: `assert(...)`, `hash160(...)`, `checkSig(...)`, etc.
//!   - Types: `PubKey`, `Sig`, `Addr`, `ByteString`, `bigint`, `boolean`, `void`

const std = @import("std");
const lex_diag = @import("lex_diag.zig");
const int_literal = @import("int_literal.zig");
const types = @import("../ir/types.zig");
const loop_condition = @import("loop_condition.zig");
const const_reassign = @import("const_reassign.zig");
const opcodes = @import("../codegen/opcodes.zig");
const sighash_directive = @import("../frontend/sighash_directive.zig");
const bindingvariant_directive = @import("../frontend/bindingvariant_directive.zig");
const input_limits = @import("../frontend/input_limits.zig");
const containsDirectiveToken = input_limits.containsDirectiveToken;

const Allocator = std.mem.Allocator;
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

/// F-025: an integer literal, or a negated one, as a loop bound. Same shape as
/// the other surface parsers' `loopStartLiteral`.
fn loopBoundLiteral(expr: types.Expression) ?i64 {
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

pub fn parseTs(allocator: Allocator, source: []const u8, file_name: []const u8) ParseResult {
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
    // N-121: likewise the first `?.`.
    const oc_errs = lex_diag.prepend(allocator, lex_diag.prependUnexpected(allocator, lex_diag.prepend(allocator, r.errors, file_name, lex_diag.UNTERMINATED_BLOCK_COMMENT, t.unterminated_comment), file_name, t.unexpected), file_name, lex_diag.OPTIONAL_CHAINING, t.optional_chain);
    const lex_errs = lex_diag.prepend(allocator, oc_errs, file_name, lex_diag.UNTERMINATED_STRING_LITERAL, t.unterminated);
    // N-342: `const` locals cannot be reassigned.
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
    assign,
    eqeq,
    eqeqeq,
    bang_eq,
    bang_eqeq,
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
    arrow,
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
    /// Byte offset into the source where this token's lexeme starts (after any
    /// leading whitespace/comment trivia). Issue #109/#123: lets the parser
    /// recover the leading comment trivia of a class member — the source region
    /// between the previous token's `end` and this token's `start` — to detect
    /// `@embedAlways` / `@sighash` directives that the tokenizer discards.
    start: usize = 0,
    /// Byte offset one past this token's lexeme (self.pos after scanning it).
    end: usize = 0,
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
    /// F-0717: the first `/*` with no `*/`.
    unterminated_comment: ?lex_diag.Pos = null,
    /// N-121: the first `?.` (optional chaining), if any.
    optional_chain: ?lex_diag.Pos = null,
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
                // Single-line comment
                while (self.pos < self.source.len and self.source[self.pos] != '\n') _ = self.advance();
            } else if (c == '/' and self.peekAt(1) == '*') {
                const open_line = self.line;
                const open_col = self.col;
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
                if (!closed and self.unterminated_comment == null) {
                    self.unterminated_comment = .{ .line = open_line, .col = open_col };
                }
            } else break;
        }
    }

    /// Public entry: skip leading trivia, scan one token, and stamp its byte
    /// span (`start`..`end`) so the parser can recover leading comment trivia.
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
        const start_off = self.pos;
        var tok = self.scanToken();
        tok.start = start_off;
        tok.end = self.pos;
        return tok;
    }

    fn scanToken(self: *Tokenizer) Token {
        if (self.pos >= self.source.len) return .{ .kind = .eof, .text = "", .line = self.line, .col = self.col };

        const sl = self.line;
        const sc = self.col;
        const start = self.pos;
        const c = self.source[self.pos];

        // String literals: single quotes, double quotes, backticks
        if (c == '"' or c == '\'' or c == '`') {
            const quote = c;
            _ = self.advance();
            // F-011: a '..' / ".." literal that reaches an unescaped line
            // break or end of file is unterminated (a backslash before the
            // break continues it, as in TS); a template literal may span
            // lines, so only end of file ends it.
            while (self.pos < self.source.len and self.source[self.pos] != quote and (quote == '`' or (self.source[self.pos] != '\n' and self.source[self.pos] != '\r'))) {
                if (self.source[self.pos] == '\\') _ = self.advance();
                _ = self.advance();
            }
            const content_end = self.pos;
            if (self.pos < self.source.len and self.source[self.pos] == quote) {
                _ = self.advance();
            } else if (self.unterminated == null) {
                self.unterminated = .{ .line = sl, .col = sc };
            }
            return .{ .kind = .string_literal, .text = self.source[start + 1 .. content_end], .line = sl, .col = sc };
        }

        // Numbers (decimal, hex, octal, binary; strip trailing 'n' for BigInt)
        if (c >= '0' and c <= '9') {
            // F-026: the whole glued [0-9A-Za-z_] run is one integer literal
            // (prefix, digits, separators and any suffix), validated whole.
            while (self.pos < self.source.len and int_literal.isNumberContinue(self.source[self.pos])) _ = self.advance();
            const lit_text = self.source[start..self.pos];
            return .{ .kind = .number, .text = if (lit_text[lit_text.len - 1] == 'n') lit_text[0 .. lit_text.len - 1] else lit_text, .raw = lit_text, .line = sl, .col = sc };
        }

        // Identifiers and keywords
        if (isIdentStart(c)) {
            while (self.pos < self.source.len and isIdentChar(self.source[self.pos])) _ = self.advance();
            const text = self.source[start..self.pos];
            return .{ .kind = identToKind(text), .text = text, .line = sl, .col = sc };
        }

        // Operators: try 3-char, then 2-char, then 1-char
        _ = self.advance();
        const c2 = self.peek();
        const c3 = self.peekAt(1);

        // Three-character operators
        if (c == '=' and c2 == '=' and c3 == '=') {
            _ = self.advance();
            _ = self.advance();
            return .{ .kind = .eqeqeq, .text = self.source[start..self.pos], .line = sl, .col = sc };
        }
        if (c == '!' and c2 == '=' and c3 == '=') {
            _ = self.advance();
            _ = self.advance();
            return .{ .kind = .bang_eqeq, .text = self.source[start..self.pos], .line = sl, .col = sc };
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
            '.' => .{ .kind = .dot, .text = t, .line = sl, .col = sc },
            ':' => .{ .kind = .colon, .text = t, .line = sl, .col = sc },
            '?' => blk: {
                // N-121: `?.` not followed by a decimal digit is optional
                // chaining, which is disallowed. `?` is still lexed as before.
                if (c2 == '.' and !(c3 >= '0' and c3 <= '9') and self.optional_chain == null) {
                    self.optional_chain = .{ .line = sl, .col = sc };
                }
                break :blk .{ .kind = .question, .text = t, .line = sl, .col = sc };
            },
            '~' => .{ .kind = .tilde, .text = t, .line = sl, .col = sc },
            '^' => .{ .kind = .caret, .text = t, .line = sl, .col = sc },
            '=' => if (c2 == '=') blk: {
                _ = self.advance();
                break :blk .{ .kind = .eqeq, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else if (c2 == '>') blk2: {
                _ = self.advance();
                break :blk2 .{ .kind = .arrow, .text = self.source[start..self.pos], .line = sl, .col = sc };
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
            } else .{ .kind = .ampersand, .text = t, .line = sl, .col = sc },
            '|' => if (c2 == '|') blk: {
                _ = self.advance();
                break :blk .{ .kind = .pipe_pipe, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .pipe, .text = t, .line = sl, .col = sc },
            else => self.unexpectedChar(start, sl, sc),
        };
    }

    fn isIdentStart(c: u8) bool {
        return (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or c == '_' or c == '$';
    }

    fn isIdentChar(c: u8) bool {
        return isIdentStart(c) or (c >= '0' and c <= '9');
    }

    fn identToKind(text: []const u8) TokenKind {
        // TS keywords are identifiers in our tokenizer; we resolve them in the parser.
        // Only true/false need special handling at token level for literal parsing.
        // Everything else (class, extends, import, export, public, private, readonly,
        // constructor, if, else, for, while, return, const, let, this, super, new)
        // stays as .ident and is resolved by the parser via checkIdent().
        const map = std.StaticStringMap(TokenKind).initComptime(.{
            .{ "true", .ident },
            .{ "false", .ident },
        });
        return map.get(text) orelse .ident;
    }
};

// ============================================================================
// Parser
// ============================================================================

const Parser = struct {
    allocator: Allocator,
    tokenizer: Tokenizer,
    current: Token,
    file_name: []const u8,
    errors: std.ArrayListUnmanaged([]const u8),
    nest: input_limits.NestingCounter = .{},
    nest_error: ?[]const u8 = null,
    /// Byte offset one past the token most recently consumed by `bump()`. The
    /// leading comment trivia of `self.current` is `source[prev_token_end ..
    /// current.start]`. Used to detect `@embedAlways` / `@sighash` directives.
    prev_token_end: usize = 0,
    /// N-199: byte spans of the leading trivia `leadingTrivia()` handed to a
    /// method (for `@sighash`) / a property (for `@embedAlways`).
    method_spans: std.ArrayListUnmanaged([2]usize) = .empty,
    prop_spans: std.ArrayListUnmanaged([2]usize) = .empty,
    /// N-463: the argument locations of the list `parseArgList` returned
    /// last; the caller copies them onto the call node it builds.
    last_arg_locs: []const ?types.SourceLocation = &.{},

    fn init(allocator: Allocator, source: []const u8, file_name: []const u8) Parser {
        var tokenizer = Tokenizer.init(source);
        const first = tokenizer.next();
        var p: Parser = .{ .allocator = allocator, .tokenizer = tokenizer, .current = first, .file_name = file_name, .errors = .empty, .prev_token_end = 0 };
        p.current = p.normalizeNumber(p.current);
        return p;
    }

    /// The leading comment/whitespace trivia immediately preceding `self.current`
    /// — the raw source between the previous consumed token and this one. A
    /// `/** @embedAlways */` or `/** @sighash ... */` directive that annotates a
    /// class member lives here (the tokenizer discards comments, so this is how
    /// the parser recovers directives). Empty when `current` is the first token.
    ///
    /// F-282: the raw gap alone is not enough — ts-morph's leading-comment
    /// scan only starts collecting once a line break has been crossed since
    /// the previous token (verified directly against ts-morph). A comment
    /// sharing a line with the PRECEDING token is that token's own trailing
    /// trivia, never the next node's leading trivia, whether that's a
    /// directive sharing a line with the previous member's last token, or a
    /// trailing `// @sighash` comment on a one-line member's own line that
    /// would otherwise leak into the NEXT member's gap. Drop everything up
    /// to and including the gap's first line break; a gap with no line break
    /// at all (member shares a line with the preceding token) drops to
    /// nothing, mirroring ts-morph dropping that directive entirely.
    fn leadingTrivia(self: *const Parser) []const u8 {
        const src = self.tokenizer.source;
        const start = self.prev_token_end;
        const end = self.current.start;
        if (start >= end or end > src.len) return "";
        const gap = src[start..end];
        if (std.mem.indexOfAny(u8, gap, "\n\r")) |nl| {
            return gap[nl + 1 ..];
        }
        return "";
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

    /// True when the token after `current` is an identifier (one-token
    /// lookahead on a copy of the tokenizer).
    fn nextIsIdent(self: *Parser) bool {
        var probe = self.tokenizer;
        return probe.next().kind == .ident;
    }

    /// Whether a line break separates `current` from the last consumed token.
    /// F-0218: TypeScript allows none before a postfix `++` / `--` or between
    /// `return` and its value; there it ends the statement.
    fn onNewLine(self: *const Parser) bool {
        const start = self.prev_token_end;
        const end = self.current.start;
        if (start >= end or end > self.tokenizer.source.len) return false;
        return std.mem.indexOfAny(u8, self.tokenizer.source[start..end], "\n\r") != null;
    }

    fn bump(self: *Parser) Token {
        const prev = self.current;
        self.prev_token_end = prev.end;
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

    // ---- Top-level ----

    /// N-011: mirror the TS reference (01-parse.ts). Scan EVERY top-level
    /// class; only one whose `extends` names a valid base is the contract.
    /// Other classes (no `extends`, or a foreign base) are ignored wherever
    /// they sit. Each valid class after the first is an error, and the LAST
    /// valid class is the one parsed.
    fn parse(self: *Parser) ParseResult {
        var contract: ?ContractNode = null;
        var found = false;
        while (true) {
            // Leaves `current` at the next `class` keyword and returns the
            // declaration's first token (`export` included), where the TS
            // reference locates it.
            const start_tok = self.skipImportsAndPreamble();
            if (self.current.kind == .eof) break;

            // Probe the header on a snapshot, then rewind to `class`.
            const saved_tokenizer = self.tokenizer;
            const saved_current = self.current;
            const saved_prev_end = self.prev_token_end;
            const saved_errors = self.errors.items.len;
            _ = self.bump(); // 'class'
            _ = self.match(.ident); // class name
            var valid = false;
            if (self.matchIdent("extends") and self.current.kind == .ident) {
                valid = ParentClass.fromTsString(self.current.text) != null;
            }
            if (!valid) {
                // Skip the rest of the header and the balanced class body.
                self.skipStatement();
                continue;
            }
            self.tokenizer = saved_tokenizer;
            self.current = saved_current;
            self.prev_token_end = saved_prev_end;
            self.errors.shrinkRetainingCapacity(saved_errors);

            if (found) self.addErrorAt(start_tok, "Only one SmartContract subclass is allowed per file");
            found = true;
            contract = self.parseClassDecl();
            if (contract == null) break; // parseClassDecl reported why
        }
        if (!found) {
            const f = std.fmt.allocPrint(self.allocator, "{s}:1:0: No class extending SmartContract, StatefulSmartContract, or UnsafeSmartContract found", .{self.file_name}) catch
                return .{ .contract = null, .errors = self.errors.items };
            self.errors.append(self.allocator, f) catch {};
        }
        return .{ .contract = contract, .errors = self.errors.items };
    }

    fn addErrorAt(self: *Parser, tok: Token, msg: []const u8) void {
        const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, tok.line, lex_diag.diagCol(tok.col), msg }) catch return;
        self.errors.append(self.allocator, f) catch {};
    }

    /// Skip import statements and any top-level noise until we find a class
    /// declaration. Returns the declaration's first token (`export` included).
    fn skipImportsAndPreamble(self: *Parser) Token {
        while (self.current.kind != .eof) {
            // import ...
            if (self.checkIdent("import")) {
                self.skipImport();
                continue;
            }
            const start = self.current;
            // export class ... or export default class ...
            if (self.checkIdent("export")) {
                _ = self.bump();
                if (self.checkIdent("default")) _ = self.bump();
                if (self.checkIdent("class")) return start; // leave 'class' for parseClassDecl
                // Other export — skip to semicolon
                self.skipStatement();
                continue;
            }
            // class ...
            if (self.checkIdent("class")) return start;
            // Unknown top-level statement
            self.skipStatement();
        }
        return self.current;
    }

    fn skipImport(self: *Parser) void {
        // Consume 'import'
        _ = self.bump();
        while (self.current.kind != .eof) {
            if (self.current.kind == .semicolon) {
                _ = self.bump();
                return;
            }
            // End-of-import heuristic: next top-level keyword without semicolon
            if (self.current.kind == .ident) {
                const val = self.current.text;
                if (std.mem.eql(u8, val, "import") or std.mem.eql(u8, val, "export") or std.mem.eql(u8, val, "class")) return;
            }
            _ = self.bump();
        }
    }

    fn skipStatement(self: *Parser) void {
        var depth: i32 = 0;
        while (self.current.kind != .eof) {
            if (self.current.kind == .lbrace) {
                depth += 1;
                _ = self.bump();
            } else if (self.current.kind == .rbrace) {
                if (depth <= 0) {
                    // F-0037: a `}` that closes nothing. Every caller is a
                    // top-level loop that calls again until the end of the
                    // file, so returning here without consuming it looped
                    // forever. Refuse it, as the TS tier does, and move on.
                    self.addError("Declaration or statement expected, got '}'");
                    _ = self.bump();
                    return;
                }
                depth -= 1;
                _ = self.bump();
                if (depth == 0) return;
            } else if (self.current.kind == .semicolon and depth == 0) {
                _ = self.bump();
                return;
            } else {
                _ = self.bump();
            }
        }
    }

    // ---- Class declaration ----

    fn parseClassDecl(self: *Parser) ?ContractNode {
        if (!self.checkIdent("class")) {
            self.addError("expected 'class' declaration");
            return null;
        }
        _ = self.bump(); // consume 'class'

        // Contract name
        if (self.current.kind != .ident) {
            self.addError("expected class name");
            return null;
        }
        const name_tok = self.bump();

        // extends clause
        var parent_class: ParentClass = .smart_contract;
        if (self.matchIdent("extends")) {
            if (self.current.kind != .ident) {
                self.addError("expected parent class name after 'extends'");
                return null;
            }
            const parent_tok = self.bump();
            if (ParentClass.fromTsString(parent_tok.text)) |pc| {
                parent_class = pc;
            } else {
                self.addErrorFmt("unknown parent class: '{s}', expected SmartContract, StatefulSmartContract, or UnsafeSmartContract", .{parent_tok.text});
                return null;
            }
        }

        if (self.expect(.lbrace) == null) return null;
        const body_start = self.prev_token_end;

        var properties: std.ArrayListUnmanaged(PropertyNode) = .empty;
        var constructor: ?ConstructorNode = null;
        var methods: std.ArrayListUnmanaged(MethodNode) = .empty;

        while (self.current.kind != .rbrace and self.current.kind != .eof) {
            self.skipSemicolons();
            if (self.current.kind == .rbrace or self.current.kind == .eof) break;

            const member = self.parseClassMember();
            switch (member) {
                .property => |prop| properties.append(self.allocator, prop) catch {},
                .constructor_method => |m| {
                    if (constructor != null) self.addError("duplicate constructor");
                    constructor = self.methodToConstructor(m);
                },
                .method => |m| methods.append(self.allocator, m) catch {},
                .none => {},
            }
        }
        // N-199 (R75): a directive in the class body that no member reads.
        if (self.current.kind == .rbrace) self.reportLostDirectives(body_start, self.current.start);
        _ = self.expect(.rbrace);

        if (constructor == null) {
            self.addError("contract must have a constructor");
            constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} };
        }

        return ContractNode{
            .name = name_tok.text,
            .parent_class = parent_class,
            .properties = properties.items,
            .constructor = constructor.?,
            .methods = methods.items,
        };
    }

    fn skipSemicolons(self: *Parser) void {
        while (self.current.kind == .semicolon) _ = self.bump();
    }

    // ---- Class members ----

    const ClassMember = union(enum) {
        property: PropertyNode,
        constructor_method: MethodNode,
        method: MethodNode,
        none,
    };

    fn parseClassMember(self: *Parser) ClassMember {
        // Capture the leading comment trivia BEFORE consuming any tokens, so a
        // `/** @embedAlways */` (issue #109) or `/** @sighash <FLAGS> */`
        // (issue #123) directive that annotates this member is available. The
        // tokenizer discards comments; leadingTrivia() recovers the raw source
        // between the previous token and this member's first token.
        const member_trivia = self.leadingTrivia();
        // N-039 (R88a): the member's first token, where a @sighash diagnostic
        // is located (the TS reference reports the method declaration's start).
        const member_first_tok = self.current;

        // Collect modifiers: public, private, protected, readonly
        var is_public = false;
        var is_readonly = false;
        var is_static = false;

        while (true) {
            if (!is_static and self.checkIdent("static") and self.nextIsIdent()) {
                // N-050: `static` used to be read as the member NAME, which
                // skipped the member and refused the contract by accident.
                is_static = true;
                _ = self.bump();
            } else if (self.checkIdent("public")) {
                is_public = true;
                _ = self.bump();
            } else if (self.checkIdent("private") or self.checkIdent("protected")) {
                is_public = false;
                _ = self.bump();
            } else if (self.checkIdent("readonly")) {
                is_readonly = true;
                _ = self.bump();
            } else if ((self.checkIdent("async") or self.checkIdent("override")) and
                (self.nextKind() == .ident or self.nextKind() == .star) and self.nextLine() == self.current.line)
            {
                // F-0193: `async` / `override` do not change a method (the TS
                // reference keeps it; on a line of their own TS reads them as
                // a property name). Read as the member NAME, they sent the
                // member to the skipper, which swallowed every later member.
                _ = self.bump();
            } else if (self.current.kind == .star and self.nextKind() == .ident and self.nextLine() == self.current.line) {
                // F-0193: the generator `*` does not change a method either.
                _ = self.bump();
            } else break;
        }

        // constructor(...)
        if (self.checkIdent("constructor")) {
            return .{ .constructor_method = self.parseConstructorMethod() };
        }

        // F-0193 / F-0255: a get/set accessor is not a contract method (the TS
        // reference's getMethods() returns none). It is skipped exactly, so it
        // never ends the parse of the members after it. A `public` one is
        // refused: its author means a spending path, which would silently not
        // exist.
        if ((self.checkIdent("get") or self.checkIdent("set")) and self.nextIsIdent()) {
            _ = self.bump();
            const accessor_name = self.bump().text;
            if (is_public) self.addErrorFmt(lex_diag.PUBLIC_ACCESSOR_FMT, .{accessor_name});
            const start = self.current.start;
            self.skipAccessorRest(accessor_name);
            if (!is_public and self.mayHoldCheck(start)) self.addErrorFmt(lex_diag.CALL_IN_IGNORED_MEMBER_FMT, .{ "accessor", accessor_name });
            return .none;
        }

        // Must be an identifier at this point. F-0193: a member that does not
        // start with a name (a string, number or computed name, a stray token)
        // is refused, never skipped silently.
        if (self.current.kind != .ident) {
            // F-0176: a quoted, numeric or computed name gets the shared
            // sentence (the TS and Go tiers used to accept such a property).
            switch (self.current.kind) {
                .string_literal, .number, .lbracket => self.addError(lex_diag.NON_IDENTIFIER_MEMBER_NAME),
                else => self.addErrorFmt(lex_diag.UNSUPPORTED_MEMBER_FMT, .{self.current.text}),
            }
            _ = self.bump();
            return .none;
        }

        const name_tok = self.bump();
        const member_name = name_tok.text;

        // Method: name(...)
        if (self.current.kind == .lparen) {
            // N-050: a static method is not a contract method.
            if (is_static) self.addErrorFmt(lex_diag.STATIC_METHOD_FMT, .{member_name});
            var m = self.parseMethod(member_name, is_public, self.tokenSourceLoc(member_first_tok));
            // Issue #123: honour a `/** @sighash <FLAGS> */` directive in the
            // method's leading comment trivia. Only public methods are spending
            // entry points, so a directive on a private helper is meaningless.
            m.sighash_type = self.parseSighashDirective(member_trivia, member_name, is_public, member_first_tok);
            // `/** @bindingVariant <lowS|all> */` -> per-method binding construction (ports #170).
            m.binding_variant_all = self.parseBindingVariantDirective(member_trivia, member_name, is_public, member_first_tok);
            self.recordTriviaSpan(&self.method_spans, member_trivia);
            return .{ .method = m };
        }

        // F-0193: `x?: T` and `x!: T` are the property `x: T`, as in TS.
        if ((self.current.kind == .question or self.current.kind == .bang) and self.nextKind() == .colon) {
            _ = self.bump();
        }

        // Property: name: Type
        if (self.current.kind == .colon) {
            _ = self.bump(); // consume ':'
            const type_node = self.parseTypeAnnotation();
            const type_info = typeNodeToRunarType(type_node);

            // Optional initializer: = value
            var initializer: ?Expression = null;
            const start = self.current.start;
            if (self.current.kind == .assign) {
                _ = self.bump();
                initializer = self.parseExpression();
            }
            if (is_static and self.mayHoldCheck(start)) self.addErrorFmt(lex_diag.CALL_IN_IGNORED_MEMBER_FMT, .{ "static property", member_name });
            self.skipSemicolons();

            // Not a method: keep the pre-N-050 handling of a static member
            // (dropped), but parsed exactly (F-0193).
            if (is_static) return .none;

            // F-0629: readonly is the keyword, verbatim, for every base class.
            // A SmartContract property without `readonly` is refused by
            // validate.zig ("property in SmartContract must be declared
            // readonly"), as in the six other tiers; forcing it to readonly
            // here made that rule unreachable on this surface.
            const readonly = is_readonly;

            // Issue #109: `/** @embedAlways */` (or `// @embedAlways`) directive
            // in the field's leading comment trivia opts it out of DCE. Matches
            // the TS `/@embedAlways\b/` scan: the marker must be at a word
            // boundary so `embedAlwaysX` does not trip.
            const embed_always = containsDirectiveToken(member_trivia, "@embedAlways");
            self.recordTriviaSpan(&self.prop_spans, member_trivia);

            // Capture FixedArray length + element type so expand_fixed_arrays
            // can see the shape after typecheck.
            var fa_len: u32 = 0;
            var fa_elem: types.RunarType = .unknown;
            var fa_nested_len: u32 = 0;
            var fa_leaf: types.RunarType = .unknown;
            if (type_node == .fixed_array_type) {
                fa_len = type_node.fixed_array_type.length;
                const inner = type_node.fixed_array_type.element.*;
                fa_elem = typeNodeToRunarType(inner);
                if (inner == .fixed_array_type) {
                    fa_nested_len = inner.fixed_array_type.length;
                    fa_leaf = types.fixedArrayLeaf(inner);
                }
            }

            return .{ .property = .{
                .name = member_name,
                .type_info = type_info,
                .readonly = readonly,
                .initializer = initializer,
                .fixed_array_length = fa_len,
                .fixed_array_element = fa_elem,
                .fixed_array_nested_length = fa_nested_len,
                .fixed_array_leaf = fa_leaf,
                .fixed_array_deeper_lengths = types.fixedArrayDeeperLengths(self.allocator, type_node),
                .fixed_array_depth = types.fixedArrayDepth(type_node),
                .embed_always = embed_always,
                // N-109: the spelled type name + the field-name token, for the
                // validator's unsupported-type diagnostic. Diagnostics only.
                .type_name = types.typeNodeName(type_node),
                .source_loc = self.tokenSourceLoc(name_tok),
            } };
        }

        // Property with no type annotation
        if (self.current.kind == .semicolon) {
            _ = self.bump();
            self.addErrorFmt("property '{s}' must have an explicit type annotation", .{member_name});
            return .{ .property = .{
                .name = member_name,
                .type_info = .unknown,
                .readonly = is_readonly,
            } };
        }

        // F-0193: property with no type annotation and an initializer
        // (`x = 1n`, with or without `;`). Refused, as in TS; parsed exactly so
        // a missing `;` does not take the next member with it.
        if (self.current.kind == .assign) {
            _ = self.bump();
            const initializer = self.parseExpression();
            self.skipSemicolons();
            self.addErrorFmt("property '{s}' must have an explicit type annotation", .{member_name});
            return .{ .property = .{
                .name = member_name,
                .type_info = .unknown,
                .readonly = is_readonly,
                .initializer = initializer,
            } };
        }

        // F-0193: any other member shape is refused, and the skip after it
        // stops at the end of that one member.
        self.addErrorFmt(lex_diag.UNSUPPORTED_MEMBER_FMT, .{member_name});
        self.skipToNextMember();
        return .none;
    }

    /// Line of the token after `current` (one-token lookahead).
    fn nextLine(self: *Parser) u32 {
        var probe = self.tokenizer;
        return probe.next().line;
    }

    /// Kind of the token after `current` (one-token lookahead on a copy of
    /// the tokenizer).
    fn nextKind(self: *Parser) TokenKind {
        var probe = self.tokenizer;
        return probe.next().kind;
    }

    /// F-0193: can `tok` be the last token of a TypeScript type? Words that
    /// can stand before a type (so a `{` after them opens an object type) do
    /// not end one.
    fn endsType(tok: Token) bool {
        return switch (tok.kind) {
            .ident => blk: {
                const prefix_words = [_][]const u8{ "keyof", "typeof", "readonly", "unique", "infer", "asserts", "is", "extends", "new", "abstract" };
                for (prefix_words) |w| {
                    if (std.mem.eql(u8, tok.text, w)) break :blk false;
                }
                break :blk true;
            },
            .rparen, .rbracket, .gt, .rshift, .rbrace, .string_literal, .number => true,
            else => false,
        };
    }

    /// Whether the source from `start` to the end of the previous token is not
    /// provably free of a call, `new` and `throw`: only a `(` after a token no
    /// callee ends with passes. A template or a regular expression (any `/`) can
    /// hide a call.
    fn mayHoldCheck(self: *const Parser, start: usize) bool {
        if (start >= self.prev_token_end) return false;
        var tokens = Tokenizer.init(self.tokenizer.source[start..self.prev_token_end]);
        var grouping = true;
        var type_args = false;
        var after_dot = false;
        while (true) {
            const tok = tokens.next();
            const word = if (tok.kind == .ident and !after_dot) tok.text else "";
            switch (tok.kind) {
                .eof => return false,
                .lparen => if (!grouping) return true,
                .slash, .slash_eq => return true,
                .string_literal => if (tokens.source[tok.start] == '`') return true,
                else => if (std.mem.eql(u8, word, "new") or std.mem.eql(u8, word, "throw")) return true,
            }
            grouping = switch (tok.kind) {
                .bang => grouping, // `f!(` calls, `= !(` does not
                .gt, .rshift => !type_args, // `f<T>(`
                // zig fmt: off
                .lparen, .lbrace, .lbracket, .semicolon, .comma, .colon, .question, .arrow,
                .assign, .plus_eq, .minus_eq, .star_eq, .percent_eq,
                .eqeq, .bang_eq, .eqeqeq, .bang_eqeq, .lt, .lt_eq, .gt_eq, .lshift,
                .plus, .minus, .star, .percent, .tilde, .ampersand, .pipe, .caret, .amp_amp, .pipe_pipe => true,
                // zig fmt: on
                else => for ([_][]const u8{ "if", "for", "while", "switch", "catch", "return", "typeof", "void" }) |w| {
                    if (std.mem.eql(u8, word, w)) break true;
                } else false,
            };
            type_args = type_args or tok.kind == .lt or tok.kind == .lshift;
            after_dot = tok.kind == .dot;
        }
    }

    /// Skip one bracket group of a get/set accessor; the current token is its
    /// opener. Returns its closing token. F-0193: `public` / `private` /
    /// `protected` followed by a name or `*` inside it starts a class member
    /// (class bodies are strict code, where those words are reserved), so the
    /// accessor was not closed before it. That is refused: skipping it would
    /// drop the member.
    fn skipBalancedLast(self: *Parser) Token {
        var depth: i32 = 0;
        var last = self.current;
        while (self.current.kind != .eof) {
            if ((self.checkIdent("public") or self.checkIdent("private") or self.checkIdent("protected")) and
                (self.nextKind() == .ident or self.nextKind() == .star))
            {
                self.addErrorFmt(lex_diag.MEMBER_IN_ACCESSOR_FMT, .{self.current.text});
            }
            switch (self.current.kind) {
                .lparen, .lbracket, .lbrace => depth += 1,
                .rparen, .rbracket, .rbrace => {
                    depth -= 1;
                    if (depth <= 0) return self.bump();
                },
                else => {},
            }
            last = self.bump();
        }
        return last;
    }

    /// F-0193: skip a get/set accessor after its name: the parameter list, an
    /// optional return type, and one body, a `;`, or nothing at a line break
    /// (ASI) or before the class's `}`.
    ///
    /// The return-type scan stops at the first token no type can take after
    /// the one before it: a `{` after a token that can end a type is the body;
    /// a token on a later line, or an identifier right after a type, starts
    /// the next member. A `{` after anything else (`:`, `|`, `&`, `=>`, `<`,
    /// `,`, `?`, `(`, `keyof`, `is`, `readonly`, ...) opens an object type.
    /// Whatever it cannot place is refused, never skipped silently.
    fn skipAccessorRest(self: *Parser, name: []const u8) void {
        if (self.current.kind != .lparen) {
            self.addErrorFmt(lex_diag.UNSUPPORTED_MEMBER_FMT, .{name});
            self.skipToNextMember();
            return;
        }
        var prev = self.skipBalancedLast();
        if (self.current.kind == .colon) {
            prev = self.bump();
            while (self.current.kind != .eof) {
                const tok = self.current;
                if (endsType(prev) and
                    ((tok.line > prev.line and tok.kind != .pipe and tok.kind != .ampersand) or
                        (tok.kind == .ident and !std.mem.eql(u8, tok.text, "is") and !std.mem.eql(u8, tok.text, "extends"))))
                {
                    break;
                }
                switch (tok.kind) {
                    .lparen, .lbracket => prev = self.skipBalancedLast(),
                    .lbrace => {
                        if (endsType(prev)) break;
                        prev = self.skipBalancedLast();
                    },
                    .semicolon, .rbrace => break,
                    else => prev = self.bump(),
                }
            }
        }
        const tok = self.current;
        if (tok.kind == .lbrace and endsType(prev)) {
            _ = self.skipBalancedLast();
            if (self.current.kind == .lbrace) self.addErrorFmt(lex_diag.UNSUPPORTED_MEMBER_FMT, .{name});
        } else if (tok.kind == .semicolon) {
            _ = self.bump();
        } else if (endsType(prev) and (tok.line > prev.line or tok.kind == .rbrace)) {
            // A body-less accessor ended by a line break or the class's `}`.
            return;
        } else {
            self.addErrorFmt(lex_diag.UNSUPPORTED_MEMBER_FMT, .{name});
            self.skipToNextMember();
        }
    }

    fn skipToNextMember(self: *Parser) void {
        var depth: i32 = 0;
        while (self.current.kind != .eof) {
            if (self.current.kind == .lbrace) {
                depth += 1;
                _ = self.bump();
            } else if (self.current.kind == .rbrace) {
                if (depth <= 0) return;
                depth -= 1;
                _ = self.bump();
                // F-0193: the `}` that ends this member's body ends the
                // member. Running on to the next depth-0 `;` swallowed every
                // later member.
                if (depth == 0) return;
            } else if (self.current.kind == .semicolon and depth == 0) {
                _ = self.bump();
                return;
            } else {
                _ = self.bump();
            }
        }
    }

    // ---- Constructor ----

    fn parseConstructorMethod(self: *Parser) MethodNode {
        const loc = self.currentSourceLoc();
        _ = self.bump(); // consume 'constructor'
        const params = self.parseParams();

        // Skip optional return type
        if (self.current.kind == .colon) {
            _ = self.bump();
            _ = self.parseTypeAnnotation();
        }

        const body = self.parseBlock();
        return .{ .name = "constructor", .is_public = true, .params = params, .body = body, .source_loc = loc };
    }

    /// Convert a constructor MethodNode into a ConstructorNode.
    /// Extracts super(...) args and this.x = x assignments from body.
    fn methodToConstructor(self: *Parser, m: MethodNode) ConstructorNode {
        var super_args: std.ArrayListUnmanaged(Expression) = .empty;
        var assignments: std.ArrayListUnmanaged(AssignmentNode) = .empty;
        // R-040: every statement that is not the `super(...)` call, in source
        // order. ANF lowering emits super from `super_args` and then lowers
        // this list, so a statement the two summary fields cannot express
        // (an `assert` on an argument, a local declaration) is no longer
        // dropped on the floor.
        var body: std.ArrayListUnmanaged(Statement) = .empty;
        var super_loc: ?types.SourceLocation = null;
        var super_first = false; // F-0776

        for (m.body) |stmt| {
            switch (stmt) {
                .expr_stmt => |stmt_expr| {
                    // super(...) call
                    const expr = stmt_expr.expr;
                    if (self.isSuperCall(expr)) {
                        super_loc = stmt_expr.source_loc;
                        if (body.items.len == 0) super_first = true;
                        if (self.extractSuperArgs(expr)) |args| {
                            for (args) |arg| super_args.append(self.allocator, arg) catch {};
                        }
                        continue;
                    }
                    body.append(self.allocator, stmt) catch {};
                },
                .assign => |assign| {
                    // this.x = value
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

    fn isSuperCall(self: *const Parser, expr: Expression) bool {
        _ = self;
        switch (expr) {
            .call => |call| {
                return std.mem.eql(u8, call.callee, "super");
            },
            .method_call => |mc| {
                return std.mem.eql(u8, mc.object, "super");
            },
            else => return false,
        }
    }

    fn extractSuperArgs(self: *const Parser, expr: Expression) ?[]const Expression {
        _ = self;
        switch (expr) {
            .call => |call| return call.args,
            .method_call => |mc| return mc.args,
            else => return null,
        }
    }

    // ---- Methods ----

    fn parseMethod(self: *Parser, name: []const u8, is_public: bool, loc: types.SourceLocation) MethodNode {
        const params = self.parseParams();

        // Optional return type. N-331 refuses an unknown name; D12 FE-F4 keeps
        // the declared type on the method for the type checker.
        var declared_return: ?types.RunarType = null;
        var declared_return_name: []const u8 = "";
        if (self.current.kind == .colon) {
            _ = self.bump();
            const rt = self.parseTypeAnnotation();
            const rt_ti = typeNodeToRunarType(rt);
            declared_return = types.declaredReturnTypeNode(rt);
            declared_return_name = types.declaredReturnTypeName(self.allocator, rt);
            if (rt_ti == .unknown) {
                const spelled = types.typeNodeName(rt);
                if (!std.mem.eql(u8, spelled, "unknown")) self.addErrorFmt(lex_diag.UNKNOWN_RETURN_TYPE_FMT, .{ spelled, name });
            } else if (is_public and rt_ti != .void) {
                // N-332: public methods return nothing.
                self.addErrorFmt(lex_diag.PUBLIC_RETURN_TYPE_FMT, .{name});
            }
        }

        const body = self.parseBlock();
        return .{ .name = name, .is_public = is_public, .params = params, .body = body, .source_loc = loc, .return_type = declared_return, .return_type_name = declared_return_name };
    }

    /// N-199: remember the byte span of a member's leading trivia (a slice of
    /// the source, or "" when there is none).
    fn recordTriviaSpan(self: *Parser, spans: *std.ArrayListUnmanaged([2]usize), trivia: []const u8) void {
        if (trivia.len == 0) return;
        const start = @intFromPtr(trivia.ptr) - @intFromPtr(self.tokenizer.source.ptr);
        spans.append(self.allocator, .{ start, start + trivia.len }) catch {};
    }

    /// N-199 (user decision R75): refuse a `@sighash` / `@embedAlways` marker
    /// inside the contract class body (`source[body_start..body_end]`) that is
    /// not in the leading trivia of a member of the kind that reads it —
    /// `@sighash` of a method, `@embedAlways` of a property. A comment sharing
    /// a line with the preceding token never attaches (F-282), so such a
    /// directive used to be dropped silently. Markers are matched with the
    /// non-TS guard's rules (`@sighash` anywhere, `@embedAlways` word-bounded);
    /// text outside the class braces is prose. Located at the marker's `@`
    /// (1-based line, 0-based byte column), all of them in source order.
    /// Mirrors reportLostDirectives in the TS reference (01-parse.ts).
    fn reportLostDirectives(self: *Parser, body_start: usize, body_end: usize) void {
        const src = self.tokenizer.source;
        if (body_end <= body_start or body_end > src.len) return;
        var i = body_start;
        while (i < body_end) : (i += 1) {
            if (src[i] != '@') continue;
            const rest = src[i..body_end];
            var msg: ?[]const u8 = null;
            if (std.mem.startsWith(u8, rest, "@sighash")) {
                if (!inSpans(self.method_spans.items, i)) msg = sighash_directive.LOST_SIGHASH_ERROR;
            } else if (std.mem.startsWith(u8, rest, bindingvariant_directive.MARKER)) {
                if (!inSpans(self.method_spans.items, i)) msg = bindingvariant_directive.LOST_ERROR;
            } else if (std.mem.startsWith(u8, rest, "@embedAlways") and containsDirectiveToken(rest[0..@min(rest.len, "@embedAlways".len + 1)], "@embedAlways")) {
                if (!inSpans(self.prop_spans.items, i)) msg = sighash_directive.LOST_EMBED_ALWAYS_ERROR;
            }
            if (msg) |m| {
                const line = std.mem.count(u8, src[0..i], "\n") + 1;
                const line_start = if (std.mem.lastIndexOfScalar(u8, src[0..i], '\n')) |nl| nl + 1 else 0;
                const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, line, i - line_start, m }) catch return;
                self.errors.append(self.allocator, f) catch {};
            }
        }
    }

    fn inSpans(spans: []const [2]usize, pos: usize) bool {
        for (spans) |s| {
            if (s[0] <= pos and pos < s[1]) return true;
        }
        return false;
    }

    /// Detect + parse a `@bindingVariant` directive on a method, with the same
    /// fail-closed rules as `parseSighashDirective`. False when no directive is
    /// present (default lowS). Mirrors the TS parseBindingVariantOnMethod.
    fn parseBindingVariantDirective(self: *Parser, trivia: []const u8, name: []const u8, is_public: bool, at: Token) bool {
        const result = bindingvariant_directive.extractDirective(self.allocator, trivia) orelse return false;
        if (!is_public) {
            const msg = std.fmt.allocPrint(self.allocator, "@bindingVariant directive on non-public method '{s}' has no effect — only public methods are spending entry points", .{name}) catch return false;
            self.addErrorAt(at, msg);
            return false;
        }
        switch (result) {
            .all => |all| return all,
            .err => |err_msg| {
                const msg = std.fmt.allocPrint(self.allocator, "Method '{s}': {s}", .{ name, err_msg }) catch return false;
                self.addErrorAt(at, msg);
                return false;
            },
        }
    }

    /// Detect + parse a `/** @sighash <FLAGS> */` (or `// @sighash ...`)
    /// directive on a method from its leading comment trivia (issue #123).
    /// Returns the numeric sighash type, or null when no directive is present.
    /// Pushes an error for a malformed flag list, or a directive on a
    /// non-public method (only public methods are spending entry points, so a
    /// `@sighash` on a private helper is meaningless). Mirrors the Go
    /// parseSighashOnMethod / TS parseSighashOnMethod.
    fn parseSighashDirective(self: *Parser, trivia: []const u8, name: []const u8, is_public: bool, at: Token) ?i32 {
        // Fast reject: no `@sighash` present. N-039 (R85): no word boundary, so
        // `@sighashSINGLE|FORKID` / `@sighashType` reach the extractor and are
        // refused as malformed rather than ignored as prose.
        if (std.mem.indexOf(u8, trivia, "@sighash") == null) return null;

        // N-039 (R88a): located at the method declaration, like the TS reference.
        if (!is_public) {
            const msg = std.fmt.allocPrint(self.allocator, "@sighash directive on non-public method '{s}' has no effect — only public methods are spending entry points", .{name}) catch return null;
            self.addErrorAt(at, msg);
            return null;
        }

        const result = sighash_directive.extractDirective(self.allocator, trivia) orelse return null;
        switch (result) {
            .value => |v| return v,
            .err => |err_msg| {
                const msg = std.fmt.allocPrint(self.allocator, "Method '{s}': {s}", .{ name, err_msg }) catch return null;
                self.addErrorAt(at, msg);
                return null;
            },
        }
    }

    // ---- Parameters ----

    fn parseParams(self: *Parser) []ParamNode {
        _ = self.expect(.lparen);
        var params: std.ArrayListUnmanaged(ParamNode) = .empty;

        while (self.current.kind != .rparen and self.current.kind != .eof) {
            // F-0108: constructor parameter properties (`public x: T`,
            // `readonly x: T`, ...) and optional `x?: T` used to be accepted
            // with the modifier / `?` silently dropped. spec/grammar.md §7
            // allows only `Identifier ':' Type`, so refuse them.
            var first_modifier: ?[]const u8 = null;
            while (self.current.kind == .ident and
                (std.mem.eql(u8, self.current.text, "public") or
                std.mem.eql(u8, self.current.text, "private") or
                std.mem.eql(u8, self.current.text, "protected") or
                std.mem.eql(u8, self.current.text, "readonly")))
            {
                const mod_tok = self.bump();
                if (first_modifier == null) first_modifier = mod_tok.text;
            }

            if (self.current.kind != .ident) {
                // F-0108: `unlock(a: bigint, readonly)` used to consume the
                // modifier, break here, and drop the parameter from the ABI.
                if (first_modifier) |m| {
                    self.addErrorFmt("parameter '{s}' must have an explicit type annotation (a bare modifier is not a parameter)", .{m});
                }
                break;
            }
            const name_tok = self.bump();
            const param_name = name_tok.text;

            if (std.mem.eql(u8, param_name, "this")) {
                // F-0108: a TS `this: T` parameter is not a real argument; it
                // used to become an ABI parameter named `this`.
                self.addError("'this' parameter is not supported in Rúnar contracts");
            }

            if (first_modifier) |m| {
                self.addErrorFmt("parameter '{s}': parameter modifiers ({s}) are not supported in Rúnar contracts; declare the property and assign it in the constructor", .{ param_name, m });
            }

            if (self.current.kind == .question) {
                self.addErrorFmt("parameter '{s}': optional parameters ('?') are not supported in Rúnar contracts", .{param_name});
                _ = self.bump();
            }

            // Type annotation: : Type
            var type_name: []const u8 = "";
            var type_info: RunarType = .unknown;
            var spelled_type: []const u8 = "";
            if (self.current.kind == .colon) {
                _ = self.bump();
                const tn = self.parseTypeAnnotation();
                type_info = typeNodeToRunarType(tn);
                type_name = runarTypeToTypeName(type_info);
                spelled_type = types.spelledIfUnknown(type_info, types.typeNodeName(tn));
            } else {
                self.addErrorFmt("parameter '{s}' must have an explicit type annotation", .{param_name});
            }

            params.append(self.allocator, .{
                .name = param_name,
                .type_info = type_info,
                .type_name = type_name,
                .spelled_type = spelled_type,
            }) catch {};

            if (self.current.kind == .comma) {
                _ = self.bump();
            } else break;
        }
        _ = self.expect(.rparen);
        return params.items;
    }

    // ---- Type parsing ----

    fn parseTypeAnnotation(self: *Parser) TypeNode {
        if (self.current.kind != .ident) {
            self.addError("expected type name");
            _ = self.bump();
            return .{ .custom_type = "unknown" };
        }

        const name = self.current.text;
        const name_line = self.current.line;
        _ = self.bump();

        // FixedArray<T, N>
        if (std.mem.eql(u8, name, "FixedArray")) {
            if (self.current.kind == .lt) {
                _ = self.bump(); // '<'
                const elem_type = self.nestedValue(TypeNode, .{ .primitive_type = .void }, Parser.parseTypeAnnotation, .{});
                _ = self.expect(.comma);
                const size_tok = self.expect(.number) orelse return .{ .custom_type = "FixedArray" };
                // N-120: the TS reference reads the size with
                // parseInt(text, 10), which refuses a 0x/0o/0b spelling.
                const raw = size_tok.raw;
                // N-307: so is a bigint suffix (`2n`) or a separator (`1_0`).
                if ((raw.len > 1 and raw[0] == '0' and std.mem.indexOfScalar(u8, "xXoObB", raw[1]) != null) or
                    std.mem.indexOfScalar(u8, raw, '_') != null or std.mem.endsWith(u8, raw, "n"))
                {
                    self.addErrorFmt("FixedArray size must be a positive integer literal, got '{s}'", .{raw});
                    _ = self.expect(.gt);
                    return .{ .custom_type = "FixedArray" };
                }
                const size = std.fmt.parseInt(u32, size_tok.text, 10) catch 0;
                _ = self.expect(.gt);
                const elem_ptr = self.allocator.create(TypeNode) catch return .{ .custom_type = "FixedArray" };
                elem_ptr.* = elem_type;
                return .{ .fixed_array_type = .{ .element = elem_ptr, .length = size } };
            }
            return .{ .custom_type = name };
        }

        // Skip generic type args: Type<...>. F-0037: a TypeScript keyword
        // type takes no type arguments, so the `<` after one is the less-than
        // operator (`a as bigint < b` is `(a as bigint) < b`).
        // Nor does a `<` on a later line open type arguments (TypeScript's rule).
        if (self.current.kind == .lt and !inList(&ts_keyword_types, name) and self.current.line == name_line) {
            self.skipTypeArgs();
        }

        // Array type: Type[] — not supported, use FixedArray
        if (self.current.kind == .lbracket and self.tokenizer.peek() == ']') {
            // Peek ahead is tricky with our tokenizer, just check next token
            const saved_pos = self.tokenizer.pos;
            const saved_line = self.tokenizer.line;
            const saved_col = self.tokenizer.col;
            const saved_current = self.current;
            _ = self.bump(); // consume '['
            if (self.current.kind == .rbracket) {
                _ = self.bump(); // consume ']'
                self.addErrorFmt("use FixedArray<T, N> instead of {s}[]", .{name});
            } else {
                // Not [] — restore
                self.tokenizer.pos = saved_pos;
                self.tokenizer.line = saved_line;
                self.tokenizer.col = saved_col;
                self.current = saved_current;
            }
        }

        // `number` is not a Runar type (R-301). resolveTsTypeName maps it onto
        // bigint, which is the right lowering but the wrong silence: a contract
        // declaring `x: number` compiled to the same script as `x: bigint` with
        // nothing said. The go and rust tiers have always refused it here. The
        // mapping stays so the rest of the parse continues on a sane node.
        if (std.mem.eql(u8, name, "number")) {
            self.addError("'number' type is not allowed in Runar contracts; use 'bigint' instead");
        }

        return resolveTsTypeName(name);
    }

    /// F-0037: TypeScript keyword and literal types. None takes type
    /// arguments, so a `<` after one is the less-than operator. Measured
    /// against the TS tier: `a as K < b` compiles to `a < b` for each (and
    /// `number` is refused, N-359).
    const ts_keyword_types = [_][]const u8{
        "bigint", "boolean", "number",    "string", "any",  "unknown", "never", "void",
        "object", "symbol",  "undefined", "null",   "this", "true",    "false",
    };

    /// F-0037: type operators that precede a type inside a type argument list.
    const ts_type_prefix_operators = [_][]const u8{ "typeof", "keyof", "readonly", "unique", "infer" };

    fn inList(list: []const []const u8, name: []const u8) bool {
        for (list) |item| {
            if (std.mem.eql(u8, item, name)) return true;
        }
        return false;
    }

    /// Skip a `<...>` type argument list.
    ///
    /// F-0037: the skip is bounded by the shape of a type list. It used to
    /// count only `<` and `>`, so `a as Foo < b; assert(...); c > d` deleted
    /// every token up to the next `>`, statements included. Now a token that
    /// cannot continue a type list is an error:
    ///   - outside brackets, two operands may not be adjacent, and `(` or `{`
    ///     may not follow an operand (no call, no next statement);
    ///   - `(...)` holds no nested `(`, and no bracket group holds a `(`;
    ///   - `;` is legal only directly inside `{...}`; brackets must balance;
    ///   - no operator, `=`, `>>` or `>=` anywhere.
    /// After the error the rest of the list is skipped for recovery only, and
    /// only as far as it stays balanced: never past a `;` outside brackets, a
    /// closing bracket it did not open, or the end of the file.
    fn skipTypeArgs(self: *Parser) void {
        if (self.current.kind != .lt) return;
        _ = self.bump();
        var angle: i32 = 1;
        // Open `(`, `[` and `{` groups. No depth cap: the Python, Ruby and
        // Java tiers have none, and a 65-deep tuple type compiled before.
        var groups: std.ArrayListUnmanaged(TokenKind) = .empty;
        defer groups.deinit(self.allocator);
        var operand = false;
        var failed = false;
        while (angle > 0) {
            const k = self.current.kind;
            if (failed) {
                switch (k) {
                    .eof => return,
                    .lparen, .lbracket, .lbrace => groups.append(self.allocator, k) catch return,
                    .rparen, .rbracket, .rbrace => {
                        const n = groups.items.len;
                        if (n == 0 or !closes(groups.items[n - 1], k)) return;
                        groups.items.len = n - 1;
                    },
                    .semicolon => if (groups.items.len == 0) return,
                    .lt => if (groups.items.len == 0) {
                        angle += 1;
                    },
                    .gt => if (groups.items.len == 0) {
                        angle -= 1;
                    },
                    else => {},
                }
                _ = self.bump();
                continue;
            }
            const n = groups.items.len;
            const saved_angle = angle;
            // The token is consumed only when `ok`; the group change is
            // applied then too, so a refused token leaves `groups` as it was.
            var push = false;
            var pop = false;
            var ok = true;
            if (n > 0) {
                switch (k) {
                    .lbracket, .lbrace => push = true,
                    .rparen, .rbracket, .rbrace => {
                        ok = closes(groups.items[n - 1], k);
                        pop = true;
                        operand = true;
                    },
                    .semicolon => ok = groups.items[n - 1] == .lbrace,
                    .ident, .number, .string_literal, .comma, .dot, .pipe, .ampersand, .colon, .question, .arrow, .lt, .gt => {},
                    else => ok = false,
                }
            } else switch (k) {
                .ident, .number, .string_literal => {
                    ok = !operand;
                    operand = !(k == .ident and inList(&ts_type_prefix_operators, self.current.text));
                },
                .lparen, .lbrace, .lbracket => {
                    ok = k == .lbracket or !operand;
                    push = true;
                },
                .lt => {
                    ok = operand;
                    angle += 1;
                    operand = false;
                },
                .gt => {
                    ok = operand;
                    angle -= 1;
                },
                .comma, .pipe, .ampersand, .dot, .arrow => {
                    ok = operand;
                    operand = false;
                },
                else => ok = false,
            }
            if (!ok) {
                self.addErrorFmt("'>' expected to close the type argument list, got '{s}'", .{self.current.text});
                failed = true;
                angle = saved_angle;
                continue;
            }
            if (pop) groups.items.len = n - 1;
            if (push) groups.append(self.allocator, k) catch {
                self.addError("out of memory in a type argument list");
                return;
            };
            _ = self.bump();
        }
    }

    fn closes(open: TokenKind, close: TokenKind) bool {
        return (open == .lparen and close == .rparen) or
            (open == .lbracket and close == .rbracket) or
            (open == .lbrace and close == .rbrace);
    }

    pub fn resolveTsTypeName(name: []const u8) TypeNode {
        // Direct primitive type names from TypeScript
        if (std.mem.eql(u8, name, "bigint") or std.mem.eql(u8, name, "number")) return .{ .primitive_type = .bigint };
        if (std.mem.eql(u8, name, "boolean")) return .{ .primitive_type = .boolean };
        if (std.mem.eql(u8, name, "void")) return .{ .primitive_type = .void };
        // Runar-specific types
        if (std.mem.eql(u8, name, "PubKey")) return .{ .primitive_type = .pub_key };
        if (std.mem.eql(u8, name, "Sig")) return .{ .primitive_type = .sig };
        if (std.mem.eql(u8, name, "Addr")) return .{ .primitive_type = .addr };
        if (std.mem.eql(u8, name, "Ripemd160")) return .{ .primitive_type = .ripemd160 };
        if (std.mem.eql(u8, name, "ByteString")) return .{ .primitive_type = .byte_string };
        if (std.mem.eql(u8, name, "Sha256") or std.mem.eql(u8, name, "Sha256Digest")) return .{ .primitive_type = .sha256 };
        if (std.mem.eql(u8, name, "SigHashPreimage")) return .{ .primitive_type = .sig_hash_preimage };
        if (std.mem.eql(u8, name, "RabinSig")) return .{ .primitive_type = .rabin_sig };
        if (std.mem.eql(u8, name, "RabinPubKey")) return .{ .primitive_type = .rabin_pub_key };
        if (std.mem.eql(u8, name, "Point")) return .{ .primitive_type = .point };
        if (std.mem.eql(u8, name, "P256Point")) return .{ .primitive_type = .p256_point };
        if (std.mem.eql(u8, name, "P384Point")) return .{ .primitive_type = .p384_point };
        // Also check via PrimitiveTypeName
        if (PrimitiveTypeName.fromTsString(name)) |ptn| return .{ .primitive_type = ptn };
        return .{ .custom_type = name };
    }

    /// Delegates to the canonical implementation in types.zig.
    const typeNodeToRunarType = types.typeNodeToRunarType;

    fn runarTypeToTypeName(t: RunarType) []const u8 {
        return types.runarTypeToString(t);
    }

    // ---- Block parsing ----

    fn parseBlock(self: *Parser) []Statement {
        if (self.expect(.lbrace) == null) return &.{};
        var stmts: std.ArrayListUnmanaged(Statement) = .empty;
        while (self.current.kind != .rbrace and self.current.kind != .eof) {
            // F-064: a stray `;` is an EmptyStatement, refused by
            // parseStatement -- no longer swallowed here.
            if (self.parseStatement()) |s| stmts.append(self.allocator, s) catch {};
        }
        _ = self.expect(.rbrace);
        return stmts.items;
    }

    // ---- Statements ----

    fn parseStatement(self: *Parser) ?Statement {
        if (!self.enterNest()) return null;
        defer self.nest.exit();
        return self.parseStatementInner();
    }

    fn parseStatementInner(self: *Parser) ?Statement {
        // F-064: refuse every statement kind outside spec/grammar.md §9 with
        // the TS reference's diagnostic instead of falling through to the
        // expression parser (or silently skipping a `;`).
        if (self.unsupportedStatementKind()) |kind| {
            self.addErrorFmt("Unsupported statement kind: {s}", .{kind});
            self.skipUnsupportedStatement();
            return null;
        }

        // Variable declarations: const, let, var (N-054: `var` is a mutable `let`)
        if (self.checkIdent("const")) return self.parseVarDecl(false);
        if (self.checkIdent("let") or self.checkIdent("var")) return self.parseVarDecl(true);

        // If statement
        if (self.checkIdent("if")) return self.parseIfStmt();

        // For statement
        if (self.checkIdent("for")) return self.parseForStmt();

        // Return statement
        if (self.checkIdent("return")) return self.parseReturnStmt();

        // Expression statement (including assignments and calls)
        return self.parseExpressionStatement();
    }

    /// F-064: statement keywords the TS reference refuses, mapped to the
    /// ts.SyntaxKind name its "Unsupported statement kind" diagnostic reports.
    const unsupported_statement_keywords = std.StaticStringMap([]const u8).initComptime(.{
        .{ "while", "WhileStatement" },
        .{ "do", "DoStatement" },
        .{ "switch", "SwitchStatement" },
        .{ "try", "TryStatement" },
        .{ "throw", "ThrowStatement" },
        .{ "debugger", "DebuggerStatement" },
        .{ "with", "WithStatement" },
        .{ "class", "ClassDeclaration" },
        .{ "function", "FunctionDeclaration" },
        .{ "break", "BreakStatement" },
        .{ "continue", "ContinueStatement" },
    });

    /// The ts.SyntaxKind name of an unsupported statement starting at
    /// `current`, or null. Looks ahead on a COPY of the tokenizer.
    fn unsupportedStatementKind(self: *const Parser) ?[]const u8 {
        switch (self.current.kind) {
            .semicolon => return "EmptyStatement",
            .lbrace => return "Block",
            .ident => {},
            else => return null,
        }
        if (unsupported_statement_keywords.get(self.current.text)) |kind| return kind;
        var ahead = self.tokenizer;
        const n1 = ahead.next();
        if (n1.kind == .colon) return "LabeledStatement";
        if (std.mem.eql(u8, self.current.text, "for") and n1.kind == .lparen) {
            // for (const|let <name> in|of ...)
            const n2 = ahead.next();
            const n3 = ahead.next();
            const n4 = ahead.next();
            const is_decl = n2.kind == .ident and (std.mem.eql(u8, n2.text, "const") or
                std.mem.eql(u8, n2.text, "let") or std.mem.eql(u8, n2.text, "var"));
            if (is_decl and n3.kind == .ident and n4.kind == .ident) {
                if (std.mem.eql(u8, n4.text, "in")) return "ForInStatement";
                if (std.mem.eql(u8, n4.text, "of")) return "ForOfStatement";
            }
        }
        return null;
    }

    /// Consume a refused statement: tokens up to a `;` or a closing brace at
    /// nesting depth 0, stopping before a `}` that closes the enclosing block.
    fn skipUnsupportedStatement(self: *Parser) void {
        var depth: usize = 0;
        while (self.current.kind != .eof) {
            switch (self.current.kind) {
                .lbrace, .lparen, .lbracket => depth += 1,
                .rbrace, .rparen, .rbracket => {
                    if (depth == 0) return;
                    depth -= 1;
                    const closed = self.bump();
                    if (depth == 0 and closed.kind == .rbrace) return;
                    continue;
                },
                .semicolon => if (depth == 0) {
                    _ = self.bump();
                    return;
                },
                else => {},
            }
            _ = self.bump();
        }
    }

    fn parseVarDecl(self: *Parser, mutable: bool) ?Statement {
        const loc = self.currentSourceLoc();
        _ = self.bump(); // consume 'const', 'let' or 'var'

        if (self.current.kind != .ident) {
            self.addError("expected variable name");
            return null;
        }
        const name_tok = self.bump();

        // F-0260 round 2: `let fee!: bigint;` (definite-assignment marker) is
        // an uninitialised declaration too. Only that spelling is taken here;
        // `!` with an initializer keeps the refusal it always had.
        var bang_tok: ?Token = null;
        if (self.current.kind == .bang and self.nextKind() == .colon) bang_tok = self.bump();

        // Optional type annotation
        var ti: ?RunarType = null;
        var spelled: []const u8 = "";
        if (self.current.kind == .colon) {
            _ = self.bump();
            const tn = self.parseTypeAnnotation();
            ti = typeNodeToRunarType(tn);
            spelled = types.typeNodeName(tn);
        }

        if (bang_tok != null and self.current.kind == .assign) {
            self.addErrorAt(bang_tok.?, "expected assign, got '!'");
            return null;
        }

        // Initializer. F-0260: a declaration without one is refused with the
        // TS reference's text, whatever follows it (`;`, or a new line with no
        // `;`, which is legal TypeScript); the zero placeholder only keeps the
        // AST well-formed after the error.
        if (self.current.kind != .assign) {
            types.refuseMissingInitializer(self.allocator, &self.errors, self.file_name, loc, name_tok.text);
            if (self.current.kind == .semicolon) _ = self.bump();
            const zero: Expression = .{ .literal_int = 0 };
            if (mutable) return .{ .let_decl = .{ .name = name_tok.text, .type_info = ti, .value = zero, .source_loc = loc, .type_name = spelled } };
            return .{ .const_decl = .{ .name = name_tok.text, .type_info = ti, .value = zero, .source_loc = loc, .type_name = spelled } };
        }
        if (self.expect(.assign) == null) return null;
        const val = self.parseExpression() orelse return null;
        if (self.current.kind == .semicolon) _ = self.bump(); // F-064: one terminator; a second `;` is an EmptyStatement

        if (mutable) {
            return .{ .let_decl = .{ .name = name_tok.text, .type_info = ti, .value = val, .source_loc = loc, .type_name = spelled } };
        } else {
            return .{ .const_decl = .{ .name = name_tok.text, .type_info = ti, .value = val, .source_loc = loc, .type_name = spelled } };
        }
    }

    fn parseIfStmt(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        _ = self.bump(); // consume 'if'
        if (self.expect(.lparen) == null) return null;
        const cond = self.parseExpression() orelse return null;
        if (self.expect(.rparen) == null) return null;

        const then_body = self.parseBlockOrStatement();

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
                else_body = self.parseBlockOrStatement();
            }
        }

        return .{ .if_stmt = .{ .condition = cond, .then_body = then_body, .else_body = else_body, .source_loc = loc } };
    }

    fn parseBlockOrStatement(self: *Parser) []Statement {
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
        const for_tok = self.bump(); // consume 'for'
        if (self.expect(.lparen) == null) return null;

        // For now, parse C-style for loops: for (let i = 0; i < N; i++)
        // Extract: var_name, init_value, bound
        var var_name: []const u8 = "_i";
        var var_type: ?RunarType = null;
        var var_type_name: []const u8 = "";
        var init_value: i64 = 0;
        // N-137: the START's counterpart to `bound_is_const` below.
        var init_is_const: bool = true;
        var bound: i64 = 0;
        var cond_op: ?types.BinOperator = null;
        var descending: bool = false;
        var inclusive: bool = false;
        // Only a genuine integer-literal bound is unrollable. A runtime bound
        // (`i < this.x`) or an identifier bound (`i < N`) must be rejected by
        // the validator rather than silently collapsing to a 0-iteration loop.
        var bound_is_const: bool = false;
        var bound_ident: ?[]const u8 = null;
        // W4: whether the condition's left-hand side is the iterator itself.
        // A header with no condition at all keeps the `true` default; a
        // condition that is not a comparison sets it false below.
        var cond_tests_iter: bool = true;
        // N-342: a `const` initializer cannot be advanced by the loop's `i++`.
        var init_is_const_decl: bool = false;
        // F-0189: the literal endpoints, for the oversize refusal.
        var start_ep: ?loop_condition.Endpoint = null;
        var bound_ep: ?loop_condition.Endpoint = null;
        // F-0638: a literal bound too wide for an i64 (see `ForStmt.bound_oversize`).
        var big_bound_ep: ?loop_condition.Endpoint = null;
        var bound_oversize: ?[]const u8 = null;

        // Initializer: let/const varname = expr
        if (self.checkIdent("let") or self.checkIdent("const") or self.checkIdent("var")) {
            init_is_const_decl = self.checkIdent("const");
            _ = self.bump();
            if (self.current.kind == .ident) {
                const decl_loc = self.currentSourceLoc();
                var_name = self.bump().text;
                if (self.current.kind == .colon) {
                    _ = self.bump();
                    const tn = self.parseTypeAnnotation();
                    var_type = typeNodeToRunarType(tn);
                    var_type_name = types.typeNodeName(tn);
                }
                // F-0260: a for-initializer without `= start` is refused with
                // the TS reference's text; it used to unroll from 0 silently.
                if (self.current.kind != .assign) {
                    types.refuseMissingInitializer(self.allocator, &self.errors, self.file_name, decl_loc, var_name);
                }
                if (self.current.kind == .assign) {
                    _ = self.bump();
                    // N-138: a NEGATIVE literal start is a literal. This branch
                    // used to recognise `.number` only, so `for (let i = -1n; …)`
                    // fell through to "parse the expression and throw it away"
                    // and unrolled from 0 — byte-divergent from the other six
                    // tiers on the same source, with no size difference to
                    // notice. `extractBigIntValue` in the reference tier walks
                    // a unary minus for exactly this reason.
                    if (self.current.kind == .minus) {
                        _ = self.bump();
                        if (self.current.kind == .number) {
                            // F-0189: a start that does not fit in an i64 is
                            // refused below; it used to be read as 0.
                            const ep = loop_condition.readEndpoint(self.bump().text, 10, true);
                            start_ep = ep;
                            init_value = ep.value orelse 0;
                        } else {
                            _ = self.parseExpression();
                            init_is_const = false;
                        }
                    } else if (self.current.kind == .number) {
                        const ep = loop_condition.readEndpoint(self.bump().text, 10, false);
                        start_ep = ep;
                        init_value = ep.value orelse 0;
                    } else {
                        _ = self.parseExpression();
                        init_is_const = false;
                    }
                }
            }
        } else {
            // N-306: the TS reference's parseForStatement refuses a
            // non-declaration for-initializer with this diagnostic. This
            // branch used to just skip tokens, leaving `var_name` at its
            // synthetic default `_i` with no diagnostic at all.
            self.addErrorAt(for_tok, "For loop must have a variable declaration initializer");
            // Skip non-standard initializer
            while (self.current.kind != .semicolon and self.current.kind != .eof) _ = self.bump();
        }
        // N-135: exactly ONE `;` ends the initializer. `skipSemicolons()` here
        // also ate an empty condition slot's `;`, so `for (let i = 0n;; i < 3n;
        // i++)` compiled like `for (let i = 0n; i < 3n; i++)`.
        if (self.expect(.semicolon) == null) return null;
        if (self.current.kind == .semicolon) {
            // N-135: the TS reference refuses an empty condition slot in its parser.
            self.addErrorAt(for_tok, "For loop must have a condition");
        }

        // Condition: i < N
        if (self.current.kind != .semicolon) {
            // Try to extract bound from simple comparison: var < N
            const cond_expr = self.parseExpression();
            if (cond_expr) |expr| {
                // N-115: `N > i` is `i < N`.
                loop_condition.normalize(expr, var_name);
                switch (expr) {
                    .binary_op => |bop| {
                        // F-0257: the operator itself, for the validator.
                        cond_op = bop.op;
                        descending = bop.op == .gt or bop.op == .gte;
                        // Issue #121: record inclusivity (`<=`/`>=`) so anf-lower
                        // adds one to the iteration count.
                        inclusive = bop.op == .lte or bop.op == .gte;
                        // W4: the LEFT-hand side has to be the iterator. It was
                        // thrown away here, so `i + 1n < 2n` unrolled twice for a
                        // loop the source runs once.
                        cond_tests_iter = switch (bop.left) {
                            .identifier => |n| std.mem.eql(u8, n, var_name),
                            else => false,
                        };
                        // F-025: a negated literal (`i > -2n`) is a literal
                        // too, as the reference's `extractBigIntValue` has it;
                        // an identifier bound gets the reference's ANF-lowering
                        // sentence rather than the runtime-bound one.
                        if (loopBoundLiteral(bop.right)) |v| {
                            bound = v;
                            bound_ep = loop_condition.Endpoint.of(v);
                            bound_is_const = true;
                        } else if (loop_condition.oversizeLiteralEndpoint(bop.right)) |ep| {
                            big_bound_ep = ep;
                        } else if (bop.right == .identifier) {
                            bound_ident = bop.right.identifier;
                        }
                    },
                    else => cond_tests_iter = false,
                }
            }
        }
        if (self.expect(.semicolon) == null) return null;

        // Update: `i++`, `i--`, … N-061: the clause used to be parsed and
        // discarded, so a non-unit step, a call to an undefined function and a
        // write to contract state all compiled to the same bytes as `i++`.
        // Record it so validate.zig can reject what the unrolled loop model
        // cannot represent.
        var update: ?*const Statement = null;
        if (self.current.kind != .rparen) {
            if (self.parseExpression()) |e| {
                update = self.storeUpdateStmt(.{ .expr_stmt = .{ .expr = e } });
                if (init_is_const_decl) {
                    const operand: ?Expression = switch (e) {
                        .increment => |x| x.operand,
                        .decrement => |x| x.operand,
                        else => null,
                    };
                    if (operand) |o| switch (o) {
                        .identifier => |n| if (std.mem.eql(u8, n, var_name)) {
                            self.addErrorFmt(const_reassign.MESSAGE_FMT, .{var_name});
                        },
                        else => {},
                    };
                }
            }
        } else {
            // N-132: the TS reference refuses an empty update slot in its parser.
            self.addErrorAt(for_tok, "For loop must have an update expression");
        }
        if (self.expect(.rparen) == null) return null;
        if (loop_condition.oversizeRefusal(self.allocator, start_ep, bound_ep, descending, inclusive)) |m| {
            self.addErrorAt(for_tok, m);
        }
        if (big_bound_ep) |bep| {
            bound_oversize = loop_condition.oversizeRefusal(self.allocator, start_ep, bep, descending, inclusive);
        }

        const body = self.parseBlockOrStatement();

        return .{ .for_stmt = .{ .var_name = var_name, .var_type = var_type, .var_type_name = var_type_name, .init_value = init_value, .bound = bound, .descending = descending, .inclusive = inclusive, .bound_is_const = bound_is_const, .bound_oversize = bound_oversize, .bound_ident = bound_ident, .init_is_const = init_is_const, .cond_tests_iter = cond_tests_iter, .update = update, .body = body, .source_loc = loc, .cond_op = cond_op, .var_declared_const = init_is_const_decl } };
    }

    fn parseReturnStmt(self: *Parser) ?Statement {
        const loc = self.tokenSourceLoc(self.bump()); // consume 'return'

        if (self.current.kind == .semicolon) {
            _ = self.bump();
            return .{ .return_stmt = .{ .value = null, .source_loc = loc } };
        }
        if (self.current.kind == .rbrace or self.current.kind == .eof or self.onNewLine()) {
            return .{ .return_stmt = .{ .value = null, .source_loc = loc } };
        }

        const expr = self.parseExpression();
        if (self.current.kind == .semicolon) _ = self.bump(); // F-064: one terminator; a second `;` is an EmptyStatement
        return .{ .return_stmt = .{ .value = expr, .source_loc = loc } };
    }

    fn parseExpressionStatement(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        const expr = self.parseExpression() orelse {
            _ = self.bump();
            return null;
        };

        // Check for assignment: expr = value
        if (self.current.kind == .assign) {
            _ = self.bump();
            const rhs = self.parseExpression() orelse return null;
            if (self.current.kind == .semicolon) _ = self.bump(); // F-064: one terminator; a second `;` is an EmptyStatement
            // Extract assignment target name
            return self.buildAssignment(expr, rhs, loc);
        }

        // Compound assignments: +=, -=, *=, /=, %=
        if (isCompoundAssignOp(self.current.kind)) {
            const op_kind = self.current.kind;
            _ = self.bump();
            const rhs = self.parseExpression() orelse return null;
            if (self.current.kind == .semicolon) _ = self.bump(); // F-064: one terminator; a second `;` is an EmptyStatement
            const bin_op = binOpFromCompoundAssign(op_kind);
            const compound_rhs = self.makeBinaryExpr(bin_op, expr, rhs) orelse return null;
            return self.buildAssignment(expr, compound_rhs, loc);
        }

        if (self.current.kind == .semicolon) _ = self.bump(); // F-064: one terminator; a second `;` is an EmptyStatement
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
                // this.arr[idx] = value — carry the full index-access target on
                // the Assign so expand_fixed_arrays can rewrite it into
                // dispatch form. The `target` field stores the base property
                // name (when the object is `this.<name>`) so downstream
                // pretty-printing and debug output remains meaningful.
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
            .call => |c| {
                // F-024 (R14): continuationAmount() is a read-only view of the
                // injected `_newAmount`; the `else` arm below would turn the
                // write into an assignment to a local named "unknown".
                if (std.mem.eql(u8, c.callee, "continuationAmount")) {
                    self.addError("continuationAmount() is read-only and cannot be assigned");
                    return null;
                }
                // F-0034: not a writable target (see types.appendUnwritableTarget).
                types.appendUnwritableTarget(self.allocator, &self.errors, self.file_name, loc, target);
                return null;
            },
            else => {
                // For more complex targets, use identifier name if possible
                // F-0034: not a writable target (see types.appendUnwritableTarget).
                types.appendUnwritableTarget(self.allocator, &self.errors, self.file_name, loc, target);
                return null;
            },
        }
    }

    fn makeBinaryExpr(self: *Parser, op: BinOperator, left: Expression, right: Expression) ?Expression {
        return self.makeLocatedBinaryExpr(op, left, null, right, null);
    }

    fn makeLocatedBinaryExpr(self: *Parser, op: BinOperator, left: Expression, left_loc: ?types.SourceLocation, right: Expression, right_loc: ?types.SourceLocation) ?Expression {
        const bop = self.allocator.create(BinaryOp) catch return null;
        bop.* = .{ .op = op, .left = left, .right = right, .left_loc = left_loc, .right_loc = right_loc };
        return .{ .binary_op = bop };
    }

    /// N-463 / N-472: where the TS reference locates the operand, argument or
    /// ternary that began at token `start` and whose last token is the one just
    /// consumed: the start of its node. A node that begins with `(` starts at
    /// that `(` (`(a + b) + c` is a binary node starting at the paren), except
    /// when the parentheses wrap the WHOLE operand, which TS unwraps to the
    /// inner expression (so `(a + b)` starts at `a`). Peels every wrapping
    /// pair; the matching `)` is found by re-lexing from the `(`.
    fn operandLocFrom(self: *const Parser, start: Token) ?types.SourceLocation {
        var tok = start;
        while (tok.kind == .lparen) {
            var probe = self.tokenizer;
            probe.pos = tok.end;
            probe.line = tok.line;
            probe.col = tok.col + 1;
            const first = probe.next();
            var depth: usize = 1;
            var close_end: usize = 0;
            var t = first;
            while (true) {
                switch (t.kind) {
                    .lparen => depth += 1,
                    .rparen => {
                        depth -= 1;
                        if (depth == 0) {
                            close_end = t.end;
                            break;
                        }
                    },
                    .eof => break,
                    else => {},
                }
                t = probe.next();
            }
            if (close_end == 0 or close_end != self.prev_token_end) break;
            tok = first;
        }
        return self.tokenSourceLoc(tok);
    }

    // ---- Expressions ----
    // Operator precedence (lowest to highest):
    //   ternary (? :)
    //   logical or (||)
    //   logical and (&&)
    //   bitwise or (|)
    //   bitwise xor (^)
    //   bitwise and (&)
    //   equality (=== !==)
    //   comparison (< <= > >=)
    //   shift (<< >>)
    //   additive (+ -)
    //   multiplicative (* / %)
    //   unary (! - ~ ++ --)
    //   postfix (. [] () ++ --)
    //   primary

    fn parseExpression(self: *Parser) ?Expression {
        if (!self.enterNest()) return null;
        defer self.nest.exit();
        return self.parseTernary();
    }

    fn parseTernary(self: *Parser) ?Expression {
        const start_tok = self.current;
        var expr = self.parseLogicalOr() orelse return null;
        if (self.current.kind == .question) {
            const start_loc = self.operandLocFrom(start_tok);
            _ = self.bump();
            const consequent = self.nestedParse(Expression, Parser.parseTernary) orelse return null;
            if (self.expect(.colon) == null) return null;
            const alternate = self.nestedParse(Expression, Parser.parseTernary) orelse return null;
            const tern = self.allocator.create(Ternary) catch return null;
            tern.* = .{ .condition = expr, .then_expr = consequent, .else_expr = alternate, .location = start_loc };
            expr = .{ .ternary = tern };
        }
        return expr;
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
        while (self.current.kind == .eqeqeq or self.current.kind == .bang_eqeq or
            self.current.kind == .eqeq or self.current.kind == .bang_eq)
        {
            const op: BinOperator = if (self.current.kind == .eqeqeq or self.current.kind == .eqeq) .eq else .neq;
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
            self.current.kind == .gt or self.current.kind == .gt_eq or self.checkIdent("as"))
        {
            // N-346: `expr as T` is a type assertion. It binds at the
            // relational level (left-associative with `<`/`>`), and the TS
            // reference parses it as its operand and drops the type.
            if (self.checkIdent("as")) {
                _ = self.bump();
                _ = self.parseTypeAnnotation();
                continue;
            }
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
            const op_loc = self.tokenSourceLoc(self.current);
            _ = self.bump();
            const o = self.nestedParse(Expression, Parser.parseUnary) orelse return null;
            const uop = self.allocator.create(UnaryOp) catch return null;
            uop.* = .{ .op = .negate, .operand = o, .location = op_loc };
            return .{ .unary_op = uop };
        }
        if (self.current.kind == .bang) {
            const op_loc = self.tokenSourceLoc(self.current);
            _ = self.bump();
            const o = self.nestedParse(Expression, Parser.parseUnary) orelse return null;
            const uop = self.allocator.create(UnaryOp) catch return null;
            uop.* = .{ .op = .not, .operand = o, .location = op_loc };
            return .{ .unary_op = uop };
        }
        if (self.current.kind == .tilde) {
            const op_loc = self.tokenSourceLoc(self.current);
            _ = self.bump();
            const o = self.nestedParse(Expression, Parser.parseUnary) orelse return null;
            const uop = self.allocator.create(UnaryOp) catch return null;
            uop.* = .{ .op = .bitnot, .operand = o, .location = op_loc };
            return .{ .unary_op = uop };
        }
        // Prefix ++
        if (self.current.kind == .plus_plus) {
            _ = self.bump();
            const o = self.nestedParse(Expression, Parser.parseUnary) orelse return null;
            const inc = self.allocator.create(IncrementExpr) catch return null;
            inc.* = .{ .operand = o, .prefix = true };
            return .{ .increment = inc };
        }
        // Prefix --
        if (self.current.kind == .minus_minus) {
            _ = self.bump();
            const o = self.nestedParse(Expression, Parser.parseUnary) orelse return null;
            const dec = self.allocator.create(DecrementExpr) catch return null;
            dec.* = .{ .operand = o, .prefix = true };
            return .{ .decrement = dec };
        }
        return self.parsePostfix();
    }

    fn parsePostfix(self: *Parser) ?Expression {
        var expr = self.parsePrimary() orelse return null;
        while (true) {
            if (self.current.kind == .dot) {
                _ = self.bump();
                if (self.current.kind != .ident) {
                    self.addError("expected identifier after '.'");
                    return null;
                }
                const member = self.bump().text;

                if (self.current.kind == .lparen) {
                    // Method call: expr.method(args)
                    _ = self.bump();
                    const args = self.parseArgList();
                    switch (expr) {
                        .identifier => |id| {
                            if (std.mem.eql(u8, id, "this")) {
                                // this.method(args) -> MethodCall{object="this", method=member}
                                const mc = self.allocator.create(MethodCall) catch return null;
                                mc.* = .{ .object = "this", .method = member, .args = args, .arg_locs = self.last_arg_locs };
                                expr = .{ .method_call = mc };
                            } else {
                                // obj.method(args) -> MethodCall
                                const mc = self.allocator.create(MethodCall) catch return null;
                                mc.* = .{ .object = id, .method = member, .args = args, .arg_locs = self.last_arg_locs };
                                expr = .{ .method_call = mc };
                            }
                        },
                        else => {
                            // Complex expr.method(args) -> CallExpr with callee=method_call-ish
                            // Flatten to MethodCall if we can extract the object name
                            const mc = self.allocator.create(MethodCall) catch return null;
                            mc.* = .{ .object = "unknown", .method = member, .args = args };
                            expr = .{ .method_call = mc };
                        },
                    }
                } else {
                    // Property access: expr.property
                    switch (expr) {
                        .identifier => |id| {
                            if (std.mem.eql(u8, id, "this")) {
                                // this.property -> PropertyAccess
                                expr = .{ .property_access = .{ .object = "this", .property = member } };
                            } else {
                                expr = .{ .property_access = .{ .object = id, .property = member } };
                            }
                        },
                        else => {
                            expr = .{ .property_access = .{ .object = "unknown", .property = member } };
                        },
                    }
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
                // Direct call: expr(...) — only for identifiers
                switch (expr) {
                    .identifier => |id| {
                        _ = self.bump();
                        const args = self.parseArgList();
                        const call = self.allocator.create(CallExpr) catch return null;
                        call.* = .{ .callee = id, .args = args, .arg_locs = self.last_arg_locs };
                        expr = .{ .call = call };
                    },
                    else => break,
                }
            } else if (self.current.kind == .plus_plus and !self.onNewLine()) {
                // Postfix ++
                _ = self.bump();
                const inc = self.allocator.create(IncrementExpr) catch return null;
                inc.* = .{ .operand = expr, .prefix = false };
                expr = .{ .increment = inc };
            } else if (self.current.kind == .minus_minus and !self.onNewLine()) {
                // Postfix --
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
                break :blk self.numberLiteral(tok);
            },
            .string_literal => blk: {
                const tok = self.bump();
                break :blk Expression{ .literal_bytes = .{ .value = tok.text, .location = self.tokenSourceLoc(tok) } };
            },
            .lparen => blk: {
                _ = self.bump();
                const inner = self.parseExpression() orelse break :blk null;
                _ = self.expect(.rparen);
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
                if (std.mem.eql(u8, name, "this")) break :blk Expression{ .identifier = "this" };
                if (std.mem.eql(u8, name, "super")) break :blk Expression{ .identifier = "super" };

                // asm<T>({...}) — TS expression-form generic type argument.
                // The captured T flags the expression form and is stashed
                // on CallExpr.asm_return_type. T must be one of bigint,
                // boolean, or ByteString.
                var asm_return_type: []const u8 = "";
                if (std.mem.eql(u8, name, "asm") and self.current.kind == .lt) {
                    asm_return_type = self.parseAsmGenericTypeArg();
                }

                // asm({...}) — special-case so the parser doesn't have to
                // grow general object-literal support. The object literal is
                // decoded inline into three positional args
                // (body, in_arity, out_arity) so downstream passes treat
                // asm() like any other normalised CallExpr.
                if (std.mem.eql(u8, name, "asm") and self.current.kind == .lparen) {
                    _ = self.bump(); // consume '('
                    const args = self.parseAsmArgs();
                    _ = self.expect(.rparen);
                    const call = self.allocator.create(CallExpr) catch break :blk null;
                    call.* = .{ .callee = "asm", .args = args, .asm_return_type = asm_return_type };
                    break :blk Expression{ .call = call };
                }

                // Function call: name(...)
                if (self.current.kind == .lparen) {
                    _ = self.bump();
                    const args = self.parseArgList();
                    const call = self.allocator.create(CallExpr) catch break :blk null;
                    call.* = .{ .callee = name, .args = args, .arg_locs = self.last_arg_locs };
                    break :blk Expression{ .call = call };
                }

                break :blk Expression{ .identifier = name };
            },
            else => blk: {
                self.addErrorFmt("unexpected token: '{s}'", .{self.current.text});
                break :blk null;
            },
        };
    }

    fn parseArgList(self: *Parser) []Expression {
        var args: std.ArrayListUnmanaged(Expression) = .empty;
        // N-463: built locally and published only once the whole list is
        // parsed, so a call nested inside an argument cannot clobber it.
        var locs: std.ArrayListUnmanaged(?types.SourceLocation) = .empty;
        defer self.last_arg_locs = if (locs.items.len == args.items.len) locs.items else &.{};
        while (self.current.kind != .rparen and self.current.kind != .eof) {
            const arg_start = self.current;
            const arg = self.parseExpression() orelse break;
            const arg_loc = self.operandLocFrom(arg_start);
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

    // ---- asm({...}) parsing ------------------------------------------------

    /// Parse the optional asm<T>(...) generic type argument. The parser
    /// reaches this function only when `current.kind == .lt`, immediately
    /// after the `asm` identifier. Returns the captured primitive type name
    /// when present and valid ("bigint", "boolean", or "ByteString"); empty
    /// string when missing. Pushes a diagnostic for any other type.
    fn parseAsmGenericTypeArg(self: *Parser) []const u8 {
        if (self.current.kind != .lt) return "";
        _ = self.bump(); // '<'
        var captured: []const u8 = "";
        if (self.current.kind == .ident) {
            const tok = self.bump();
            if (std.mem.eql(u8, tok.text, "bigint") or
                std.mem.eql(u8, tok.text, "boolean") or
                std.mem.eql(u8, tok.text, "ByteString"))
            {
                captured = tok.text;
            } else {
                self.addErrorFmt("asm<T>() return type must be 'bigint', 'boolean', or 'ByteString'; got '{s}'", .{tok.text});
            }
        }
        // Consume the rest of the type argument list permissively until '>'.
        var depth: u32 = 1;
        while (depth > 0 and self.current.kind != .eof) {
            switch (self.current.kind) {
                .lt => depth += 1,
                .gt => {
                    depth -= 1;
                    _ = self.bump();
                    if (depth == 0) break;
                    continue;
                },
                else => {},
            }
            _ = self.bump();
        }
        return captured;
    }

    /// Decode an asm({ body, in_arity?, out_arity? }) argument into the
    /// three positional CallExpr args [ByteString(body), bigint(in_arity),
    /// bigint(out_arity)]. The body can be a hex string literal or an array
    /// of opcode-name / push() elements (encoded to hex at parse time).
    /// Defaults are in_arity = 0, out_arity = 1 — the latter reflects the
    /// public-method-must-leave-truthy invariant.
    fn parseAsmArgs(self: *Parser) []Expression {
        var args: std.ArrayListUnmanaged(Expression) = .empty;

        if (self.current.kind != .lbrace) {
            self.addError("asm() argument must be an object literal { body: '<hex>', in_arity?: <int>, out_arity?: <int> }");
            return args.items;
        }
        _ = self.bump(); // '{'

        var body_expr: ?Expression = null;
        var in_arity_expr: ?Expression = null;
        var out_arity_expr: ?Expression = null;

        while (self.current.kind != .rbrace and self.current.kind != .eof) {
            const key_tok = self.current;
            if (key_tok.kind == .ident) _ = self.bump();
            if (key_tok.kind != .ident or self.current.kind != .colon) {
                // F-0264: any entry but a plain `name: value` is refused. A
                // quoted or computed key used to be skipped, so its arity
                // fell back to the default.
                self.addErrorFmt("asm() object-literal entries must be plain property assignments (got '{s}'). Shorthand, spread, and method shorthand are not supported.", .{key_tok.text});
                self.skipAsmEntry();
                if (self.current.kind == .comma) _ = self.bump();
                continue;
            }
            _ = self.bump(); // ':'
            const key = key_tok.text;

            if (std.mem.eql(u8, key, "body")) {
                if (self.current.kind == .string_literal) {
                    const tok = self.bump();
                    body_expr = Expression{ .literal_bytes = .{ .value = tok.text } };
                } else if (self.current.kind == .lbracket) {
                    const encoded = self.encodeAsmArrayBody();
                    body_expr = Expression{ .literal_bytes = .{ .value = encoded } };
                } else {
                    self.addError("asm() body must be a hex string literal or an array of opcode names / push() calls");
                    // Best-effort skip past the value
                    _ = self.parseExpression();
                }
            } else if (std.mem.eql(u8, key, "in_arity")) {
                in_arity_expr = self.parseAsmArityLiteral("in_arity");
            } else if (std.mem.eql(u8, key, "out_arity")) {
                out_arity_expr = self.parseAsmArityLiteral("out_arity");
            } else {
                self.addErrorFmt("asm() does not accept the '{s}' field; valid fields are 'body', 'in_arity', 'out_arity'", .{key});
                _ = self.parseExpression();
            }

            if (self.current.kind == .comma) _ = self.bump();
        }
        _ = self.expect(.rbrace);

        if (body_expr == null) {
            self.addError("asm() requires a 'body' field with a hex string literal value");
            body_expr = Expression{ .literal_bytes = .{ .value = "" } };
        }
        // Defaults: in_arity = 0, out_arity = 1.
        const in_a = in_arity_expr orelse Expression{ .literal_int = 0 };
        const out_a = out_arity_expr orelse Expression{ .literal_int = 1 };

        args.append(self.allocator, body_expr.?) catch {};
        args.append(self.allocator, in_a) catch {};
        args.append(self.allocator, out_a) catch {};
        return args.items;
    }

    /// Parse a non-negative integer literal for an asm() arity field. Allows
    /// either a bare number or a unary `-` followed by a number (which is
    /// flagged as a diagnostic — arity must be non-negative).
    fn parseAsmArityLiteral(self: *Parser, field_name: []const u8) Expression {
        if (self.current.kind == .number) {
            const tok = self.bump();
            // Strip underscores from number text
            var stripped_buf: [64]u8 = undefined;
            var stripped_len: usize = 0;
            for (tok.text) |ch| {
                if (ch != '_' and stripped_len < stripped_buf.len) {
                    stripped_buf[stripped_len] = ch;
                    stripped_len += 1;
                }
            }
            const stripped = stripped_buf[0..stripped_len];
            const val = std.fmt.parseInt(i64, stripped, 0) catch {
                self.addErrorFmt("asm() {s} must be a non-negative integer literal, got '{s}'", .{ field_name, tok.text });
                return Expression{ .literal_int = 0 };
            };
            return Expression{ .literal_int = val };
        }
        self.addErrorFmt("asm() {s} must be a non-negative integer literal", .{field_name});
        // Best-effort skip past the value
        _ = self.parseExpression();
        return Expression{ .literal_int = 0 };
    }

    /// Encode an asm({ body: [OP_DUP, push(0x42), ...] }) array literal to
    /// its hex byte representation, byte-identical to the equivalent hex
    /// body. Pushed at parse-time so every downstream pass sees the same
    /// normalised raw_script binding regardless of which body shape the
    /// developer used.
    fn encodeAsmArrayBody(self: *Parser) []const u8 {
        _ = self.expect(.lbracket);
        var buf: std.ArrayListUnmanaged(u8) = .empty;
        const w = opcodes.ArrayListWriter{ .list = &buf, .allocator = self.allocator };

        while (self.current.kind != .rbracket and self.current.kind != .eof) {
            if (self.current.kind == .ident) {
                const tok = self.bump();
                // push(<literal>) is a function call — handled below if `(` follows.
                if (std.mem.eql(u8, tok.text, "push") and self.current.kind == .lparen) {
                    _ = self.bump(); // '('
                    self.encodeAsmPushLiteral(w) catch {};
                    _ = self.expect(.rparen);
                } else if (opcodes.byName(tok.text)) |op| {
                    buf.append(self.allocator, op.toByte()) catch {};
                } else {
                    self.addErrorFmt("Unknown opcode '{s}' in asm() body array. Expected an OP_* identifier or a push(...) call.", .{tok.text});
                }
            } else {
                // F-0430: an element that is neither an opcode identifier nor
                // push(...) is refused, with the six other tiers' sentence. It
                // used to be skipped silently, so the emitted script was
                // shorter than the body as written.
                self.addErrorFmt("asm() body array element must be an opcode identifier (e.g. OP_DUP) or a push(<literal>) call; got '{s}'", .{self.current.text});
                self.skipAsmArrayElement();
            }

            if (self.current.kind == .comma) {
                _ = self.bump();
            } else if (self.current.kind != .rbracket and self.current.kind != .eof) {
                // F-0430: two elements without a `,` between them
                // (`[OP_1 OP_VERIFY]`) are refused; the next one used to be
                // read as if the comma were there.
                self.addErrorFmt("expected ',' or ']' in asm() body array, got '{s}'", .{self.current.text});
                self.skipAsmArrayElement();
                if (self.current.kind == .comma) _ = self.bump();
            }
        }
        _ = self.expect(.rbracket);

        // Convert raw bytes to hex string; arena-style ownership via allocator.
        const hex = opcodes.bytesToHex(self.allocator, buf.items) catch return "";
        buf.deinit(self.allocator);
        return hex;
    }

    /// F-0430: skip the rest of a refused asm() body array element, up to
    /// (not including) the `,` or `]` that ends it, so one bad element
    /// reports once. Brackets nested inside the element are balanced; a stray
    /// `)` or `}` is consumed as part of the element, so the scan always
    /// makes progress; EOF stops it.
    fn skipAsmArrayElement(self: *Parser) void {
        var depth: usize = 0;
        while (self.current.kind != .eof) {
            switch (self.current.kind) {
                .lparen, .lbracket, .lbrace => depth += 1,
                .rparen, .rbrace => {
                    if (depth > 0) depth -= 1;
                },
                .rbracket => {
                    if (depth == 0) return;
                    depth -= 1;
                },
                .comma => if (depth == 0) return,
                else => {},
            }
            _ = self.bump();
        }
    }

    /// F-0264: skip the rest of a refused asm() object-literal entry, up to
    /// (not including) the `,` or `}` that ends it, balancing the brackets
    /// inside it. Every other token is consumed, so the scan always ends.
    fn skipAsmEntry(self: *Parser) void {
        var depth: usize = 0;
        while (self.current.kind != .eof) {
            switch (self.current.kind) {
                .lparen, .lbracket, .lbrace => depth += 1,
                .rbrace => {
                    if (depth == 0) return;
                    depth -= 1;
                },
                .rparen, .rbracket => {
                    if (depth > 0) depth -= 1;
                },
                .comma => if (depth == 0) return,
                else => {},
            }
            _ = self.bump();
        }
    }

    /// Copy of a number token's text without `_` digit separators, as long
    /// as the text itself. Caller owns the result.
    fn stripDigitSeparators(allocator: std.mem.Allocator, text: []const u8) ![]u8 {
        const out = try allocator.alloc(u8, text.len - std.mem.count(u8, text, "_"));
        var len: usize = 0;
        for (text) |ch| {
            if (ch != '_') {
                out[len] = ch;
                len += 1;
            }
        }
        return out;
    }

    /// Encode a single literal argument of push(...) inside an asm() body
    /// array. Writes the encoded bytes to `writer`. Returns false (with a
    /// diagnostic pushed) if the literal is unrecognised.
    fn encodeAsmPushLiteral(self: *Parser, writer: anytype) !void {
        if (self.current.kind == .number) {
            const tok = self.bump();
            // F-0134: sized from the literal, never a fixed buffer. A
            // `[64]u8` copy here dropped every digit past the 64th, and the
            // truncated text then went to the oversize fallback below as a
            // different number (secp256k1 n, 2^256 - 1, ...).
            const stripped = try stripDigitSeparators(self.allocator, tok.text);
            defer self.allocator.free(stripped);
            const val = std.fmt.parseInt(i64, stripped, 0) catch |err| {
                // A decimal literal whose magnitude overflows `i64` is still
                // a valid Bitcoin Script number (e.g. the 256-bit secp256k1
                // constants the schnorr-zkp fixture pushes) — defer to the
                // arbitrary-precision decimal push encoder instead of
                // refusing it outright. Anything else (malformed text, or a
                // non-decimal radix prefix the decimal encoder can't read)
                // still refuses below.
                if (err == error.Overflow) {
                    if (opcodes.encodeScriptNumberFromDecimal(self.allocator, writer, stripped)) |_| {
                        return;
                    } else |_| {}
                }
                self.addErrorFmt("push() argument is not a valid integer literal: '{s}'", .{tok.text});
                return;
            };
            try opcodes.encodeScriptNumber(writer, val);
            return;
        }
        if (self.current.kind == .minus) {
            _ = self.bump();
            if (self.current.kind != .number) {
                self.addError("push() argument must be a literal value (bigint, number, boolean, or hex string)");
                return;
            }
            const tok = self.bump();
            // F-0134: sized from the literal (see the positive branch).
            const stripped = try stripDigitSeparators(self.allocator, tok.text);
            defer self.allocator.free(stripped);
            const val_abs = std.fmt.parseInt(i64, stripped, 0) catch |err| {
                // Same oversize-magnitude fallback as the positive branch
                // above, with a '-' prefixed onto the digits before handing
                // them to the arbitrary-precision decimal push encoder.
                if (err == error.Overflow) {
                    const neg_decimal = try std.fmt.allocPrint(self.allocator, "-{s}", .{stripped});
                    defer self.allocator.free(neg_decimal);
                    if (opcodes.encodeScriptNumberFromDecimal(self.allocator, writer, neg_decimal)) |_| {
                        return;
                    } else |_| {}
                }
                self.addErrorFmt("push() argument is not a valid integer literal: '{s}'", .{tok.text});
                return;
            };
            try opcodes.encodeScriptNumber(writer, -val_abs);
            return;
        }
        if (self.current.kind == .ident) {
            const tok = self.bump();
            if (std.mem.eql(u8, tok.text, "true")) {
                try writer.writeByte(0x51); // OP_TRUE
                return;
            }
            if (std.mem.eql(u8, tok.text, "false")) {
                try writer.writeByte(0x00); // OP_FALSE (alias of OP_0)
                return;
            }
            self.addErrorFmt("push() argument must be a literal value (bigint, number, boolean, or hex string), got identifier '{s}'", .{tok.text});
            return;
        }
        if (self.current.kind == .string_literal) {
            const tok = self.bump();
            // Decode the hex string to bytes
            if (tok.text.len % 2 != 0) {
                self.addError("push() ByteString argument must be even-length hex");
                return;
            }
            const decoded = self.allocator.alloc(u8, tok.text.len / 2) catch return;
            _ = std.fmt.hexToBytes(decoded, tok.text) catch {
                self.allocator.free(decoded);
                self.addError("push() ByteString argument is not valid hex");
                return;
            };
            try opcodes.encodePushData(writer, decoded);
            self.allocator.free(decoded);
            return;
        }
        self.addError("push() argument must be a literal value (bigint, number, boolean, or hex string)");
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

    /// F-026: a number token's `text` becomes the canonical decimal value of
    /// its literal (`raw` keeps the literal as written), validated against
    /// this surface's host-language rules
    /// (packages/runar-compiler/src/passes/int-literal.ts). A malformed
    /// literal is refused with the shared `invalid <Language> integer literal`.
    fn normalizeNumber(self: *Parser, tok: Token) Token {
        if (tok.kind != .number) return tok;
        var t = tok;
        const lit = int_literal.parse(self.allocator, "ts", tok.raw) orelse {
            const msg = int_literal.invalidIntegerLiteral(self.allocator, "ts", tok.raw);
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
        _ = self;
        if (std.fmt.parseInt(i64, tok.text, 10)) |v| return Expression{ .literal_int = v } else |_| {}
        return Expression{ .literal_bigint = tok.text };
    }

};

// ============================================================================
// Tests
// ============================================================================

test "ts tokenizer basics" {
    var t = Tokenizer.init("class P2PKH extends SmartContract { }");
    try std.testing.expectEqual(TokenKind.ident, t.next().kind);
    const id = t.next();
    try std.testing.expectEqualStrings("P2PKH", id.text);
    try std.testing.expectEqual(TokenKind.ident, t.next().kind); // extends
    try std.testing.expectEqual(TokenKind.ident, t.next().kind); // SmartContract
    try std.testing.expectEqual(TokenKind.lbrace, t.next().kind);
    try std.testing.expectEqual(TokenKind.rbrace, t.next().kind);
    try std.testing.expectEqual(TokenKind.eof, t.next().kind);
}

test "ts tokenizer operators" {
    var t = Tokenizer.init("=== !== == != <= >= << >> && || += -= *= /= %= ++ --");
    const expected = [_]TokenKind{
        .eqeqeq, .bang_eqeq, .eqeq, .bang_eq, .lt_eq, .gt_eq,
        .lshift,  .rshift,    .amp_amp, .pipe_pipe, .plus_eq, .minus_eq,
        .star_eq, .slash_eq,  .percent_eq, .plus_plus, .minus_minus, .eof,
    };
    for (expected) |e| try std.testing.expectEqual(e, t.next().kind);
}

test "ts tokenizer strings" {
    var t = Tokenizer.init("'hello' \"world\" `template`");
    const s1 = t.next();
    try std.testing.expectEqual(TokenKind.string_literal, s1.kind);
    try std.testing.expectEqualStrings("hello", s1.text);
    const s2 = t.next();
    try std.testing.expectEqual(TokenKind.string_literal, s2.kind);
    try std.testing.expectEqualStrings("world", s2.text);
    const s3 = t.next();
    try std.testing.expectEqual(TokenKind.string_literal, s3.kind);
    try std.testing.expectEqualStrings("template", s3.text);
}

test "ts tokenizer bigint suffix" {
    var t = Tokenizer.init("42n 0n 100n");
    const n1 = t.next();
    try std.testing.expectEqual(TokenKind.number, n1.kind);
    try std.testing.expectEqualStrings("42", n1.text);
    const n2 = t.next();
    try std.testing.expectEqual(TokenKind.number, n2.kind);
    try std.testing.expectEqualStrings("0", n2.text);
    const n3 = t.next();
    try std.testing.expectEqual(TokenKind.number, n3.kind);
    try std.testing.expectEqualStrings("100", n3.text);
}

test "ts tokenizer hex literal" {
    var t = Tokenizer.init("0xff 0xFF");
    const n1 = t.next();
    try std.testing.expectEqual(TokenKind.number, n1.kind);
    try std.testing.expectEqualStrings("0xff", n1.text);
    const n2 = t.next();
    try std.testing.expectEqual(TokenKind.number, n2.kind);
    try std.testing.expectEqualStrings("0xFF", n2.text);
}

test "ts tokenizer comments" {
    var t = Tokenizer.init("// line comment\nclass /* block\n comment */ X { }");
    try std.testing.expectEqualStrings("class", t.next().text);
    try std.testing.expectEqualStrings("X", t.next().text);
    try std.testing.expectEqual(TokenKind.lbrace, t.next().kind);
    try std.testing.expectEqual(TokenKind.rbrace, t.next().kind);
    try std.testing.expectEqual(TokenKind.eof, t.next().kind);
}

test "parse P2PKH contract (TS)" {
    const source =
        \\import { SmartContract, assert, PubKey, Sig, hash160, checkSig } from 'runar-lang';
        \\class P2PKH extends SmartContract {
        \\  readonly pubKeyHash: Addr;
        \\  constructor(pubKeyHash: Addr) {
        \\    super(pubKeyHash);
        \\    this.pubKeyHash = pubKeyHash;
        \\  }
        \\  public unlock(sig: Sig, pubKey: PubKey) {
        \\    assert(hash160(pubKey) === this.pubKeyHash);
        \\    assert(checkSig(sig, pubKey));
        \\  }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseTs(arena.allocator(), source, "P2PKH.runar.ts");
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

test "parse Counter contract (stateful, TS)" {
    const source =
        \\import { StatefulSmartContract, assert, PubKey, Sig, checkSig } from 'runar-lang';
        \\class Counter extends StatefulSmartContract {
        \\  readonly owner: PubKey;
        \\  count: bigint;
        \\  constructor(owner: PubKey, count: bigint) {
        \\    super(owner, count);
        \\    this.owner = owner;
        \\    this.count = count;
        \\  }
        \\  public increment(sig: Sig) {
        \\    assert(checkSig(sig, this.owner));
        \\    this.count += 1n;
        \\    this.addOutput(1n, this.count);
        \\  }
        \\  public decrement(sig: Sig) {
        \\    assert(checkSig(sig, this.owner));
        \\    assert(this.count > 0n);
        \\    this.count -= 1n;
        \\    this.addOutput(1n, this.count);
        \\  }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseTs(arena.allocator(), source, "Counter.runar.ts");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract.?;
    try std.testing.expectEqualStrings("Counter", c.name);
    try std.testing.expectEqual(ParentClass.stateful_smart_contract, c.parent_class);
    try std.testing.expectEqual(@as(usize, 2), c.properties.len);
    try std.testing.expect(c.properties[0].readonly); // owner: readonly keyword
    try std.testing.expect(!c.properties[1].readonly); // count: no readonly keyword
    try std.testing.expectEqual(@as(usize, 2), c.methods.len);
    try std.testing.expectEqualStrings("increment", c.methods[0].name);
    try std.testing.expectEqualStrings("decrement", c.methods[1].name);
    // increment body: assert, this.count += 1n, this.addOutput(...)
    try std.testing.expectEqual(@as(usize, 3), c.methods[0].body.len);
}

test "parse Escrow contract (multi-method, TS)" {
    const source =
        \\import { SmartContract, assert, PubKey, Sig, checkSig } from 'runar-lang';
        \\class Escrow extends SmartContract {
        \\  readonly buyer: PubKey;
        \\  readonly seller: PubKey;
        \\  readonly arbiter: PubKey;
        \\  constructor(buyer: PubKey, seller: PubKey, arbiter: PubKey) {
        \\    super(buyer, seller, arbiter);
        \\    this.buyer = buyer;
        \\    this.seller = seller;
        \\    this.arbiter = arbiter;
        \\  }
        \\  public release(buyerSig: Sig, sellerSig: Sig) {
        \\    assert(checkSig(buyerSig, this.buyer));
        \\    assert(checkSig(sellerSig, this.seller));
        \\  }
        \\  public arbitrate(arbiterSig: Sig, winnerSig: Sig, winnerPubKey: PubKey) {
        \\    assert(checkSig(arbiterSig, this.arbiter));
        \\    assert(winnerPubKey === this.buyer || winnerPubKey === this.seller);
        \\    assert(checkSig(winnerSig, winnerPubKey));
        \\  }
        \\  verifyParticipant(pubKey: PubKey): boolean {
        \\    return pubKey === this.buyer || pubKey === this.seller || pubKey === this.arbiter;
        \\  }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseTs(arena.allocator(), source, "Escrow.runar.ts");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract.?;
    try std.testing.expectEqualStrings("Escrow", c.name);
    try std.testing.expectEqual(@as(usize, 3), c.properties.len);
    try std.testing.expectEqual(@as(usize, 3), c.methods.len);
    try std.testing.expect(c.methods[0].is_public); // release
    try std.testing.expect(c.methods[1].is_public); // arbitrate
    try std.testing.expect(!c.methods[2].is_public); // verifyParticipant (no 'public')
    try std.testing.expectEqual(@as(usize, 2), c.methods[0].body.len);
    try std.testing.expectEqual(@as(usize, 3), c.methods[1].body.len);
    // verifyParticipant has a return statement
    try std.testing.expectEqual(std.meta.Tag(Statement).return_stmt, std.meta.activeTag(c.methods[2].body[0]));
}

test "parse error: no class found" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseTs(arena.allocator(), "const x = 5;", "bad.runar.ts");
    try std.testing.expect(r.errors.len > 0);
    try std.testing.expect(r.contract == null);
}

test "parse error: wrong parent class" {
    const source =
        \\class Bad extends Object {
        \\  constructor() { super(); }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseTs(arena.allocator(), source, "bad.runar.ts");
    try std.testing.expect(r.errors.len > 0);
    try std.testing.expect(r.contract == null);
}

test "binary operators and precedence (TS)" {
    const source =
        \\class A extends SmartContract {
        \\  readonly val: bigint;
        \\  constructor(val: bigint) { super(val); this.val = val; }
        \\  public check(x: bigint) {
        \\    const a = x + 1n;
        \\    const r = x + 2n * 3n;
        \\  }
        \\}
    ;
    var arena2 = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena2.deinit();
    const res = parseTs(arena2.allocator(), source, "A.runar.ts");
    for (res.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), res.errors.len);
    const body = res.contract.?.methods[0].body;
    // a = x + 1
    switch (body[0]) {
        .const_decl => |cd| {
            switch (cd.value) {
                .binary_op => |b| {
                    try std.testing.expectEqual(BinOperator.add, b.op);
                    try std.testing.expectEqual(@as(i64, 1), b.right.literal_int);
                },
                else => return error.UnexpectedVariant,
            }
        },
        else => return error.UnexpectedVariant,
    }
    // r = x + (2 * 3)  -- mul binds tighter than add
    switch (body[1]) {
        .const_decl => |cd| {
            switch (cd.value) {
                .binary_op => |top| {
                    try std.testing.expectEqual(BinOperator.add, top.op);
                    switch (top.right) {
                        .binary_op => |r2| {
                            try std.testing.expectEqual(BinOperator.mul, r2.op);
                        },
                        else => return error.UnexpectedVariant,
                    }
                },
                else => return error.UnexpectedVariant,
            }
        },
        else => return error.UnexpectedVariant,
    }
}

test "unary operators (TS)" {
    const source =
        \\class U extends SmartContract {
        \\  readonly val: bigint;
        \\  constructor(val: bigint) { super(val); this.val = val; }
        \\  public check(x: bigint) {
        \\    const a = -x;
        \\    const b = !true;
        \\    const c = ~x;
        \\  }
        \\}
    ;
    var arena2 = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena2.deinit();
    const res = parseTs(arena2.allocator(), source, "U.runar.ts");
    for (res.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), res.errors.len);
    const body = res.contract.?.methods[0].body;
    switch (body[0].const_decl.value) {
        .unary_op => |u| try std.testing.expectEqual(UnaryOperator.negate, u.op),
        else => return error.UnexpectedVariant,
    }
    switch (body[1].const_decl.value) {
        .unary_op => |u| try std.testing.expectEqual(UnaryOperator.not, u.op),
        else => return error.UnexpectedVariant,
    }
    switch (body[2].const_decl.value) {
        .unary_op => |u| try std.testing.expectEqual(UnaryOperator.bitnot, u.op),
        else => return error.UnexpectedVariant,
    }
}

test "method calls and property access (TS)" {
    const source =
        \\import { SmartContract, assert, PubKey, Sig, checkSig } from 'runar-lang';
        \\class MC extends SmartContract {
        \\  readonly owner: PubKey;
        \\  constructor(owner: PubKey) { super(owner); this.owner = owner; }
        \\  public check(sig: Sig) {
        \\    assert(checkSig(sig, this.owner));
        \\  }
        \\}
    ;
    var arena2 = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena2.deinit();
    const res = parseTs(arena2.allocator(), source, "MC.runar.ts");
    for (res.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), res.errors.len);
    const stmt = res.contract.?.methods[0].body[0];
    // assert(checkSig(sig, this.owner)) is an expression statement
    switch (stmt) {
        .expr_stmt => |expr| {
            switch (expr.expr) {
                .call => |call| {
                    try std.testing.expectEqualStrings("assert", call.callee);
                    try std.testing.expectEqual(@as(usize, 1), call.args.len);
                    // Inner call: checkSig(sig, this.owner)
                    switch (call.args[0]) {
                        .call => |inner| {
                            try std.testing.expectEqualStrings("checkSig", inner.callee);
                            try std.testing.expectEqual(@as(usize, 2), inner.args.len);
                        },
                        else => return error.UnexpectedVariant,
                    }
                },
                else => return error.UnexpectedVariant,
            }
        },
        else => return error.UnexpectedVariant,
    }
}

test "type resolution (TS)" {
    try std.testing.expectEqual(TypeNode{ .primitive_type = .pub_key }, Parser.resolveTsTypeName("PubKey"));
    try std.testing.expectEqual(TypeNode{ .primitive_type = .sig }, Parser.resolveTsTypeName("Sig"));
    try std.testing.expectEqual(TypeNode{ .primitive_type = .addr }, Parser.resolveTsTypeName("Addr"));
    try std.testing.expectEqual(TypeNode{ .primitive_type = .byte_string }, Parser.resolveTsTypeName("ByteString"));
    try std.testing.expectEqual(TypeNode{ .primitive_type = .sha256 }, Parser.resolveTsTypeName("Sha256"));
    try std.testing.expectEqual(TypeNode{ .primitive_type = .ripemd160 }, Parser.resolveTsTypeName("Ripemd160"));
    try std.testing.expectEqual(TypeNode{ .primitive_type = .rabin_sig }, Parser.resolveTsTypeName("RabinSig"));
    try std.testing.expectEqual(TypeNode{ .primitive_type = .rabin_pub_key }, Parser.resolveTsTypeName("RabinPubKey"));
    try std.testing.expectEqual(TypeNode{ .primitive_type = .point }, Parser.resolveTsTypeName("Point"));
    try std.testing.expectEqual(TypeNode{ .primitive_type = .bigint }, Parser.resolveTsTypeName("bigint"));
    try std.testing.expectEqual(TypeNode{ .primitive_type = .bigint }, Parser.resolveTsTypeName("number"));
    try std.testing.expectEqual(TypeNode{ .primitive_type = .boolean }, Parser.resolveTsTypeName("boolean"));
    try std.testing.expectEqual(TypeNode{ .primitive_type = .void }, Parser.resolveTsTypeName("void"));
}

test "if statement (TS)" {
    const source =
        \\class I extends SmartContract {
        \\  readonly val: bigint;
        \\  constructor(val: bigint) { super(val); this.val = val; }
        \\  public check(x: bigint) {
        \\    if (x > 0n) { assert(this.val > 0n); } else { assert(this.val === 0n); }
        \\  }
        \\}
    ;
    var arena2 = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena2.deinit();
    const res = parseTs(arena2.allocator(), source, "I.runar.ts");
    for (res.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), res.errors.len);
    const body = res.contract.?.methods[0].body;
    try std.testing.expectEqual(std.meta.Tag(Statement).if_stmt, std.meta.activeTag(body[0]));
    try std.testing.expectEqual(@as(usize, 1), body[0].if_stmt.then_body.len);
    try std.testing.expect(body[0].if_stmt.else_body != null);
}

test "let decl and compound assignment (TS)" {
    const source =
        \\class V extends SmartContract {
        \\  readonly val: bigint;
        \\  constructor(val: bigint) { super(val); this.val = val; }
        \\  public mutate(x: bigint) {
        \\    let y = x;
        \\    y += 10n;
        \\    assert(y > this.val);
        \\  }
        \\}
    ;
    var arena2 = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena2.deinit();
    const res = parseTs(arena2.allocator(), source, "V.runar.ts");
    for (res.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), res.errors.len);
    const body = res.contract.?.methods[0].body;
    try std.testing.expectEqual(std.meta.Tag(Statement).let_decl, std.meta.activeTag(body[0]));
    try std.testing.expectEqual(std.meta.Tag(Statement).assign, std.meta.activeTag(body[1]));
}

test "this field compound assignment (TS)" {
    const source =
        \\class S extends StatefulSmartContract {
        \\  readonly owner: PubKey;
        \\  count: bigint;
        \\  constructor(owner: PubKey, count: bigint) { super(owner, count); this.owner = owner; this.count = count; }
        \\  public inc(sig: Sig) {
        \\    this.count += 1n;
        \\  }
        \\}
    ;
    var arena2 = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena2.deinit();
    const res = parseTs(arena2.allocator(), source, "S.runar.ts");
    for (res.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), res.errors.len);
    const body = res.contract.?.methods[0].body;
    switch (body[0]) {
        .assign => |a| try std.testing.expectEqualStrings("count", a.target),
        else => return error.UnexpectedVariant,
    }
}

test "N-057: binOpFromCompoundAssign has no silent fallback to add (TS)" {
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
    const src = @embedFile("parse_ts.zig");
    try std.testing.expect(std.mem.indexOf(u8, src, bad_arm) == null);
}

test "return statement with expression (TS)" {
    const source =
        \\class R extends SmartContract {
        \\  readonly val: bigint;
        \\  constructor(val: bigint) { super(val); this.val = val; }
        \\  helper(x: bigint): boolean { return x > this.val; }
        \\}
    ;
    var arena2 = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena2.deinit();
    const res = parseTs(arena2.allocator(), source, "R.runar.ts");
    for (res.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), res.errors.len);
    const body = res.contract.?.methods[0].body;
    try std.testing.expectEqual(std.meta.Tag(Statement).return_stmt, std.meta.activeTag(body[0]));
    try std.testing.expect(body[0].return_stmt.value != null);
    switch (body[0].return_stmt.value.?) {
        .binary_op => |b| try std.testing.expectEqual(BinOperator.gt, b.op),
        else => return error.UnexpectedVariant,
    }
}

test "logical or operator (TS)" {
    const source =
        \\class L extends SmartContract {
        \\  readonly a: PubKey;
        \\  readonly b: PubKey;
        \\  constructor(a: PubKey, b: PubKey) { super(a, b); this.a = a; this.b = b; }
        \\  public check(pk: PubKey) { assert(pk === this.a || pk === this.b); }
        \\}
    ;
    var arena2 = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena2.deinit();
    const res = parseTs(arena2.allocator(), source, "L.runar.ts");
    for (res.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), res.errors.len);
    const stmt = res.contract.?.methods[0].body[0];
    switch (stmt) {
        .expr_stmt => |expr| {
            switch (expr.expr) {
                .call => |call| {
                    switch (call.args[0]) {
                        .binary_op => |b| try std.testing.expectEqual(BinOperator.or_op, b.op),
                        else => return error.UnexpectedVariant,
                    }
                },
                else => return error.UnexpectedVariant,
            }
        },
        else => return error.UnexpectedVariant,
    }
}

test "triple equals parsed as equality (TS)" {
    const source =
        \\class E extends SmartContract {
        \\  readonly val: bigint;
        \\  constructor(val: bigint) { super(val); this.val = val; }
        \\  public check(x: bigint) { assert(x === this.val); assert(x !== 0n); }
        \\}
    ;
    var arena2 = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena2.deinit();
    const res = parseTs(arena2.allocator(), source, "E.runar.ts");
    for (res.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), res.errors.len);
    const body = res.contract.?.methods[0].body;
    try std.testing.expectEqual(@as(usize, 2), body.len);
    // First assert: x === this.val -> eq
    switch (body[0].expr_stmt.expr) {
        .call => |call| {
            switch (call.args[0]) {
                .binary_op => |b| try std.testing.expectEqual(BinOperator.eq, b.op),
                else => return error.UnexpectedVariant,
            }
        },
        else => return error.UnexpectedVariant,
    }
    // Second assert: x !== 0n -> neq
    switch (body[1].expr_stmt.expr) {
        .call => |call| {
            switch (call.args[0]) {
                .binary_op => |b| try std.testing.expectEqual(BinOperator.neq, b.op),
                else => return error.UnexpectedVariant,
            }
        },
        else => return error.UnexpectedVariant,
    }
}

test "export class prefix (TS)" {
    const source =
        \\import { SmartContract, assert, PubKey } from 'runar-lang';
        \\export class Simple extends SmartContract {
        \\  readonly key: PubKey;
        \\  constructor(key: PubKey) { super(key); this.key = key; }
        \\  public check() { assert(true); }
        \\}
    ;
    var arena2 = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena2.deinit();
    const res = parseTs(arena2.allocator(), source, "Simple.runar.ts");
    for (res.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), res.errors.len);
    try std.testing.expect(res.contract != null);
    try std.testing.expectEqualStrings("Simple", res.contract.?.name);
}

test "constructor extracts super args" {
    const source =
        \\class C extends SmartContract {
        \\  readonly a: PubKey;
        \\  readonly b: Addr;
        \\  constructor(a: PubKey, b: Addr) {
        \\    super(a, b);
        \\    this.a = a;
        \\    this.b = b;
        \\  }
        \\  public check() { assert(true); }
        \\}
    ;
    var arena2 = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena2.deinit();
    const res = parseTs(arena2.allocator(), source, "C.runar.ts");
    for (res.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), res.errors.len);
    const ctor = res.contract.?.constructor;
    try std.testing.expectEqual(@as(usize, 2), ctor.params.len);
    try std.testing.expectEqual(@as(usize, 2), ctor.super_args.len);
    try std.testing.expectEqual(@as(usize, 2), ctor.assignments.len);
    try std.testing.expectEqualStrings("a", ctor.assignments[0].target);
    try std.testing.expectEqualStrings("b", ctor.assignments[1].target);
}

test "ternary expression (TS)" {
    const source =
        \\class T extends SmartContract {
        \\  readonly val: bigint;
        \\  constructor(val: bigint) { super(val); this.val = val; }
        \\  public check(x: bigint) {
        \\    const r = x > 0n ? x : 0n;
        \\  }
        \\}
    ;
    var arena2 = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena2.deinit();
    const res = parseTs(arena2.allocator(), source, "T.runar.ts");
    for (res.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), res.errors.len);
    const body = res.contract.?.methods[0].body;
    switch (body[0].const_decl.value) {
        .ternary => |t| {
            switch (t.condition) {
                .binary_op => |b| try std.testing.expectEqual(BinOperator.gt, b.op),
                else => return error.UnexpectedVariant,
            }
        },
        else => return error.UnexpectedVariant,
    }
}

test "this.method() call (TS)" {
    const source =
        \\class M extends StatefulSmartContract {
        \\  count: bigint;
        \\  constructor(count: bigint) { super(count); this.count = count; }
        \\  public inc(sig: Sig) {
        \\    this.count += 1n;
        \\    this.addOutput(1n, this.count);
        \\  }
        \\}
    ;
    var arena2 = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena2.deinit();
    const res = parseTs(arena2.allocator(), source, "M.runar.ts");
    for (res.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), res.errors.len);
    const body = res.contract.?.methods[0].body;
    // Second statement: this.addOutput(1n, this.count)
    switch (body[1].expr_stmt.expr) {
        .method_call => |mc| {
            try std.testing.expectEqualStrings("this", mc.object);
            try std.testing.expectEqualStrings("addOutput", mc.method);
            try std.testing.expectEqual(@as(usize, 2), mc.args.len);
        },
        else => return error.UnexpectedVariant,
    }
}

test "array literal (TS)" {
    const source =
        \\class AL extends SmartContract {
        \\  readonly val: bigint;
        \\  constructor(val: bigint) { super(val); this.val = val; }
        \\  public check() {
        \\    const arr = [1n, 2n, 3n];
        \\  }
        \\}
    ;
    var arena2 = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena2.deinit();
    const res = parseTs(arena2.allocator(), source, "AL.runar.ts");
    for (res.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), res.errors.len);
    const body = res.contract.?.methods[0].body;
    switch (body[0].const_decl.value) {
        .array_literal => |elems| {
            try std.testing.expectEqual(@as(usize, 3), elems.len);
        },
        else => return error.UnexpectedVariant,
    }
}

test "parameter type resolution (TS)" {
    const source =
        \\class PT extends SmartContract {
        \\  readonly owner: PubKey;
        \\  constructor(owner: PubKey) { super(owner); this.owner = owner; }
        \\  public check(sig: Sig, pk: PubKey, addr: Addr, val: bigint, flag: boolean) {
        \\    assert(true);
        \\  }
        \\}
    ;
    var arena2 = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena2.deinit();
    const res = parseTs(arena2.allocator(), source, "PT.runar.ts");
    for (res.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), res.errors.len);
    const params = res.contract.?.methods[0].params;
    try std.testing.expectEqual(@as(usize, 5), params.len);
    try std.testing.expectEqual(RunarType.sig, params[0].type_info);
    try std.testing.expectEqual(RunarType.pub_key, params[1].type_info);
    try std.testing.expectEqual(RunarType.addr, params[2].type_info);
    try std.testing.expectEqual(RunarType.bigint, params[3].type_info);
    try std.testing.expectEqual(RunarType.boolean, params[4].type_info);
}

test "multiple imports skipped (TS)" {
    const source =
        \\import { SmartContract } from 'runar-lang';
        \\import type { PubKey, Sig } from 'runar-lang';
        \\class MI extends SmartContract {
        \\  readonly val: bigint;
        \\  constructor(val: bigint) { super(val); this.val = val; }
        \\  public check() { assert(true); }
        \\}
    ;
    var arena2 = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena2.deinit();
    const res = parseTs(arena2.allocator(), source, "MI.runar.ts");
    for (res.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), res.errors.len);
    try std.testing.expect(res.contract != null);
    try std.testing.expectEqualStrings("MI", res.contract.?.name);
}

const UnexpectedVariant = error{UnexpectedVariant};

// ---------------------------------------------------------------------------
// #109 / #123 — author-facing comment directive parsing (.runar.ts surface)
// ---------------------------------------------------------------------------

test "parse @embedAlways directive sets PropertyNode.embed_always" {
    const source =
        \\import { SmartContract, Addr, ByteString } from 'runar-lang';
        \\class Meta extends SmartContract {
        \\  readonly pubKeyHash: Addr;
        \\  /** @embedAlways */
        \\  readonly metadataId: ByteString;
        \\  constructor(pubKeyHash: Addr, metadataId: ByteString) {
        \\    super(pubKeyHash, metadataId);
        \\    this.pubKeyHash = pubKeyHash;
        \\    this.metadataId = metadataId;
        \\  }
        \\  public unlock() { assert(true); }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseTs(arena.allocator(), source, "Meta.runar.ts");
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract.?;
    // metadataId annotated; pubKeyHash sibling stays unset.
    try std.testing.expect(!c.properties[0].embed_always); // pubKeyHash
    try std.testing.expect(c.properties[1].embed_always); // metadataId
}

test "parse // @embedAlways line-comment sets embed_always" {
    const source =
        \\import { SmartContract, ByteString } from 'runar-lang';
        \\class Meta extends SmartContract {
        \\  // @embedAlways
        \\  readonly metadataId: ByteString;
        \\  constructor(metadataId: ByteString) { super(metadataId); this.metadataId = metadataId; }
        \\  public unlock() { assert(true); }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseTs(arena.allocator(), source, "Meta.runar.ts");
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    try std.testing.expect(r.contract.?.properties[0].embed_always);
}

test "no directive leaves embed_always unset and sighash_type null" {
    const source =
        \\import { SmartContract, ByteString } from 'runar-lang';
        \\class Meta extends SmartContract {
        \\  readonly metadataId: ByteString;
        \\  constructor(metadataId: ByteString) { super(metadataId); this.metadataId = metadataId; }
        \\  public unlock() { assert(true); }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseTs(arena.allocator(), source, "Meta.runar.ts");
    try std.testing.expect(!r.contract.?.properties[0].embed_always);
    try std.testing.expect(r.contract.?.methods[0].sighash_type == null);
}

test "parse @sighash directive sets MethodNode.sighash_type" {
    const source =
        \\import { StatefulSmartContract } from 'runar-lang';
        \\class C extends StatefulSmartContract {
        \\  n: bigint;
        \\  constructor(n: bigint) { super(n); this.n = n; }
        \\  /** @sighash SINGLE|FORKID */
        \\  public bump() { this.addOutput(1000n, this.n); }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseTs(arena.allocator(), source, "C.runar.ts");
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const m = r.contract.?.methods[0];
    try std.testing.expect(m.sighash_type != null);
    try std.testing.expectEqual(@as(i32, 0x43), m.sighash_type.?);
}

test "parse @sighash line-comment NONE|FORKID -> 0x42" {
    const source =
        \\import { StatefulSmartContract } from 'runar-lang';
        \\class C extends StatefulSmartContract {
        \\  n: bigint;
        \\  constructor(n: bigint) { super(n); this.n = n; }
        \\  // @sighash NONE|FORKID
        \\  public wipe() { this.n = 0n; }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseTs(arena.allocator(), source, "C.runar.ts");
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    try std.testing.expectEqual(@as(i32, 0x42), r.contract.?.methods[0].sighash_type.?);
}

test "parse @sighash bad combo pushes an error" {
    const source =
        \\import { StatefulSmartContract } from 'runar-lang';
        \\class C extends StatefulSmartContract {
        \\  n: bigint;
        \\  constructor(n: bigint) { super(n); this.n = n; }
        \\  /** @sighash ALL|NONE|FORKID */
        \\  public bump() { this.n = this.n + 1n; }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseTs(arena.allocator(), source, "C.runar.ts");
    var found = false;
    for (r.errors) |e| {
        if (std.mem.indexOf(u8, e, "cannot combine base types") != null) found = true;
    }
    try std.testing.expect(found);
}

test "parse @sighash on private method pushes an error" {
    const source =
        \\import { StatefulSmartContract } from 'runar-lang';
        \\class C extends StatefulSmartContract {
        \\  n: bigint;
        \\  constructor(n: bigint) { super(n); this.n = n; }
        \\  /** @sighash SINGLE|FORKID */
        \\  helper() { assert(true); }
        \\  public bump() { this.n = this.n + 1n; }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseTs(arena.allocator(), source, "C.runar.ts");
    var found = false;
    for (r.errors) |e| {
        if (std.mem.indexOf(u8, e, "non-public method") != null) found = true;
    }
    try std.testing.expect(found);
}

test "parse @sighash missing FORKID pushes an error" {
    const source =
        \\import { StatefulSmartContract } from 'runar-lang';
        \\class C extends StatefulSmartContract {
        \\  n: bigint;
        \\  constructor(n: bigint) { super(n); this.n = n; }
        \\  /** @sighash SINGLE */
        \\  public bump() { this.n = this.n + 1n; }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseTs(arena.allocator(), source, "C.runar.ts");
    var found = false;
    for (r.errors) |e| {
        if (std.mem.indexOf(u8, e, "FORKID is mandatory on BSV") != null) found = true;
    }
    try std.testing.expect(found);
}

// F-282: `leadingTrivia()` returns the raw byte gap between the previous
// consumed token's end and the current token's start, with no line-break
// awareness — any comment sitting in that gap scans in, even one that shares
// a line with the PRECEDING token (that token's own trailing trivia, never
// this member's leading trivia under ts-morph, verified directly against
// ts-morph) or one that trails a PRIOR member's own closing brace on that
// member's own line (also that member's trailing trivia, not the NEXT
// member's leading trivia). Both wrongly flip the sighash flag relative to
// the TS reference.
test "F-282: @sighash sharing a line with the preceding member is not honoured" {
    const source =
        \\import { StatefulSmartContract } from 'runar-lang';
        \\class C extends StatefulSmartContract {
        \\  n: bigint;
        \\  constructor(n: bigint) { super(n); this.n = n; } /** @sighash SINGLE|FORKID */ public bump() { this.n = this.n + 1n; }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseTs(arena.allocator(), source, "C.runar.ts");
    // N-199 (R75): still not honoured, and now refused as a lost directive.
    try std.testing.expectEqual(@as(usize, 1), r.errors.len);
    try std.testing.expect(std.mem.endsWith(u8, r.errors[0], sighash_directive.LOST_SIGHASH_ERROR));
    try std.testing.expect(r.contract.?.methods[0].sighash_type == null);
}

test "F-282: a trailing same-line @sighash comment does not leak to the next method" {
    const source =
        \\import { SmartContract } from 'runar-lang';
        \\class C extends SmartContract {
        \\  readonly x: bigint;
        \\  constructor(x: bigint) { super(x); this.x = x; }
        \\  public bump() {} // @sighash SINGLE|FORKID
        \\  public other() {}
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseTs(arena.allocator(), source, "C.runar.ts");
    // N-199 (R75): still not honoured, and now refused as a lost directive.
    try std.testing.expectEqual(@as(usize, 1), r.errors.len);
    try std.testing.expect(std.mem.endsWith(u8, r.errors[0], sighash_directive.LOST_SIGHASH_ERROR));
    try std.testing.expect(r.contract.?.methods[0].sighash_type == null); // bump
    try std.testing.expect(r.contract.?.methods[1].sighash_type == null); // other
}

test "sighashType identifier does not trip the @sighash directive scan" {
    const source =
        \\import { SmartContract } from 'runar-lang';
        \\class C extends SmartContract {
        \\  readonly sighashType: bigint;
        \\  constructor(sighashType: bigint) { super(sighashType); this.sighashType = sighashType; }
        \\  public unlock() { assert(true); }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseTs(arena.allocator(), source, "C.runar.ts");
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    try std.testing.expect(r.contract.?.methods[0].sighash_type == null);
}
