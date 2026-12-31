//! Pass 1 (Solidity frontend): Hand-written tokenizer + recursive descent parser for .runar.sol files.
//!
//! Parses Solidity-like syntax into the Runar IR ContractNode.
//!
//! Syntax conventions:
//!   - `pragma runar ^0.1.0;` at top (skipped)
//!   - `contract Name is SmartContract { ... }` declares the contract
//!   - `Type immutable name;` for immutable (readonly) properties
//!   - `Type name;` for mutable properties
//!   - `Type name = value;` for properties with initializers
//!   - `constructor(Type _name, ...) { name = _name; }` is the constructor
//!   - `function name(Type name, ...) public { ... }` are public methods
//!   - `function name(Type name, ...) [private] { ... }` are private methods
//!   - `require(cond)` maps to `assert(cond)`
//!   - `==` maps to `===`, `!=` maps to `!==`
//!   - Types before names: `int`/`uint`/`int256`/`uint256` -> bigint, `bool` -> boolean,
//!     `bytes`/`bytes32` -> ByteString, `address` -> Addr
//!   - `immutable` keyword instead of `readonly`
//!   - Integer division with `/` (no `//`)
//!   - `&&`, `||` for logical operators
//!   - Supports `if`, `else`, `for` loops, variable declarations with `Type name = expr;`

const std = @import("std");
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

pub fn parseSol(allocator: Allocator, source: []const u8, file_name: []const u8) ParseResult {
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
    // N-019: a terminated quoted literal is refused as an unexpected character
    // (as the TS reference); the earlier of the two diagnostics comes first.
    const quoted_msg: []const u8 = if (t.quoted_char == '"') "Unexpected character '\"'" else "Unexpected character '''";
    const quoted_first = if (t.quoted) |q| (if (t.unterminated) |u| (q.line < u.line or (q.line == u.line and q.col < u.col)) else true) else false;
    const errs = if (quoted_first) blk: {
        const e1 = lex_diag.prepend(allocator, r.errors, file_name, lex_diag.UNTERMINATED_STRING_LITERAL, t.unterminated);
        break :blk lex_diag.prepend(allocator, e1, file_name, quoted_msg, t.quoted);
    } else blk: {
        const e1 = lex_diag.prepend(allocator, r.errors, file_name, quoted_msg, t.quoted);
        break :blk lex_diag.prepend(allocator, e1, file_name, lex_diag.UNTERMINATED_STRING_LITERAL, t.unterminated);
    };
    return .{ .contract = r.contract, .errors = lex_diag.prependUnexpected(allocator, lex_diag.prepend(allocator, errs, file_name, lex_diag.UNTERMINATED_BLOCK_COMMENT, t.unterminated_comment), file_name, t.unexpected) };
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
    /// F-0717: the first `/*` with no `*/`.
    unterminated_comment: ?lex_diag.Pos = null,
    /// N-019: the first TERMINATED quoted literal (this surface has none) and
    /// the quote character that opened it.
    quoted: ?lex_diag.Pos = null,
    quoted_char: u8 = '"',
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

        // String literals: single quotes, double quotes
        if (c == '"' or c == '\'') {
            const quote = c;
            _ = self.advance();
            // F-011: a literal that reaches a line break (escaped or not) or
            // end of file is unterminated; it must never run on into the
            // following lines.
            while (self.pos < self.source.len and self.source[self.pos] != quote and self.source[self.pos] != '\n' and self.source[self.pos] != '\r') {
                if (self.source[self.pos] == '\\') {
                    const nx = self.peekAt(1);
                    if (self.pos + 1 >= self.source.len or nx == '\n' or nx == '\r') break;
                    _ = self.advance();
                }
                _ = self.advance();
            }
            const content_end = self.pos;
            if (self.pos < self.source.len and self.source[self.pos] == quote) {
                _ = self.advance();
                if (self.quoted == null) {
                    self.quoted = .{ .line = sl, .col = sc };
                    self.quoted_char = quote;
                }
            } else if (self.unterminated == null) {
                self.unterminated = .{ .line = sl, .col = sc };
            }
            // Return text without quotes
            return .{ .kind = .string_literal, .text = self.source[start + 1 .. content_end], .line = sl, .col = sc };
        }

        // Numbers (decimal, hex; strip trailing 'n' for BigInt)
        if (c >= '0' and c <= '9') {
            if (c == '0' and self.peekAt(1) == 'x') {
                // A lowercase `0x` spells a ByteString on this surface (F-026:
                // `0X` is not, and is refused as an integer literal).
                _ = self.advance(); // '0'
                _ = self.advance(); // 'x'
                while (self.pos < self.source.len and isHexDigit(self.source[self.pos])) _ = self.advance();
                return .{ .kind = .number, .text = self.source[start..self.pos], .raw = self.source[start..self.pos], .line = sl, .col = sc };
            }
            // F-026: the whole glued [0-9A-Za-z_] run is one integer literal.
            while (self.pos < self.source.len and int_literal.isNumberContinue(self.source[self.pos])) _ = self.advance();
            const lit_text = self.source[start..self.pos];
            return .{ .kind = .number, .text = if (lit_text[lit_text.len - 1] == 'n') lit_text[0 .. lit_text.len - 1] else lit_text, .raw = lit_text, .line = sl, .col = sc };
        }

        // Identifiers and keywords
        if (isIdentStart(c)) {
            while (self.pos < self.source.len and isIdentChar(self.source[self.pos])) _ = self.advance();
            const text = self.source[start..self.pos];
            return .{ .kind = .ident, .text = text, .line = sl, .col = sc };
        }

        // Operators: advance first char, then check multi-char
        _ = self.advance();
        const c2 = self.peek();

        // Two-character operators first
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
            '~' => .{ .kind = .tilde, .text = t, .line = sl, .col = sc },
            '^' => .{ .kind = .caret, .text = t, .line = sl, .col = sc },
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

    fn isHexDigit(c: u8) bool {
        return (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f') or (c >= 'A' and c <= 'F');
    }
};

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

    fn addError(self: *Parser, msg: []const u8) void {
        const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, self.current.line, lex_diag.diagCol(self.current.col), msg }) catch return;
        self.errors.append(self.allocator, f) catch {};
    }

    fn addErrorAtLoc(self: *Parser, loc: types.SourceLocation, msg: []const u8) void {
        const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, loc.line, lex_diag.diagCol(loc.column), msg }) catch return;
        self.errors.append(self.allocator, f) catch {};
    }

    /// Kind of the token after `current`, without consuming anything.
    fn peekNextKind(self: *Parser) TokenKind {
        const saved_pos = self.tokenizer.pos;
        const saved_line = self.tokenizer.line;
        const saved_col = self.tokenizer.col;
        const next_tok = self.tokenizer.next();
        self.tokenizer.pos = saved_pos;
        self.tokenizer.line = saved_line;
        self.tokenizer.col = saved_col;
        return next_tok.kind;
    }

    /// N-093: `( IDENT ( '|' IDENT )* )` after `sighash` -> the flag text, or
    /// null when anything else appears inside the parentheses. Always
    /// consumes through the matching `)` so a malformed spelling does not
    /// derail parsing.
    fn parseSighashFlagTokens(self: *Parser) ?[]const u8 {
        _ = self.expect(.lparen);
        var text: std.ArrayListUnmanaged(u8) = .empty;
        var ok = true;
        var depth: usize = 1;
        while (self.current.kind != .eof) {
            const t = self.current;
            if (t.kind == .lparen) depth += 1;
            if (t.kind == .rparen) {
                depth -= 1;
                if (depth == 0) break;
            }
            if (t.kind == .ident or t.kind == .pipe) {
                text.appendSlice(self.allocator, t.text) catch {};
            } else ok = false;
            _ = self.bump();
        }
        _ = self.expect(.rparen);
        return if (ok) text.items else null;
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

    fn parse(self: *Parser) ParseResult {
        self.skipPragmaAndImports();
        const contract = self.parseContractDecl();
        return .{ .contract = contract, .errors = self.errors.items };
    }

    /// Skip `pragma runar ^0.1.0;` and refuse any `import` statements.
    fn skipPragmaAndImports(self: *Parser) void {
        // Skip pragma
        if (self.checkIdent("pragma")) {
            while (self.current.kind != .semicolon and self.current.kind != .eof) _ = self.bump();
            _ = self.match(.semicolon);
        }
        // F-0424: an import is refused. The compilers do not read the file it names.
        while (self.checkIdent("import")) {
            self.addError(lex_diag.OUTSIDE_CONTRACT);
            while (self.current.kind != .semicolon and self.current.kind != .eof) _ = self.bump();
            _ = self.match(.semicolon);
        }
    }

    // ---- Contract declaration ----

    fn parseContractDecl(self: *Parser) ?ContractNode {
        // N-490: a synthesized constructor is anchored at the `contract` keyword.
        const contract_loc = self.currentSourceLoc();
        if (!self.matchIdent("contract")) {
            self.addError("expected 'contract' keyword");
            return null;
        }

        // Contract name
        if (self.current.kind != .ident) {
            self.addError("expected contract name");
            return null;
        }
        const name_tok = self.bump();

        // is ParentClass
        var parent_class: ParentClass = .smart_contract;
        if (self.matchIdent("is")) {
            if (self.current.kind != .ident) {
                self.addError("expected parent class name after 'is'");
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

        var properties: std.ArrayListUnmanaged(PropertyNode) = .empty;
        var constructor: ?ConstructorNode = null;
        var methods: std.ArrayListUnmanaged(MethodNode) = .empty;

        while (self.current.kind != .rbrace and self.current.kind != .eof) {
            self.skipSemicolons();
            if (self.current.kind == .rbrace or self.current.kind == .eof) break;

            if (self.checkIdent("function")) {
                const m = self.parseFunction();
                methods.append(self.allocator, m) catch {};
            } else if (self.checkIdent("constructor")) {
                if (constructor != null) self.addError("duplicate constructor");
                constructor = self.parseSolConstructor(properties.items);
            } else {
                // Try to parse as property: Type [immutable] name [= value];
                if (self.parseSolProperty()) |prop| {
                    properties.append(self.allocator, prop) catch {};
                }
            }
        }
        _ = self.expect(.rbrace);
        if (self.current.kind != .eof) self.addError(lex_diag.OUTSIDE_CONTRACT);

        // Auto-generate constructor if none was provided
        if (constructor == null) {
            constructor = self.autoGenerateConstructor(properties.items, contract_loc);
        }

        // Solidity names state variables WITHOUT a `this.` prefix, so every
        // reference above is still a bare `.identifier`. Resolve them now that
        // the whole contract — and therefore the complete property list — has
        // been parsed. See `solResolveBarePropsStmts`.
        // F-213 measure (B), before that recursive pass walks the bodies.
        if (self.nest_error == null and !self.nest.exceeded) self.nest_error = input_limits.membersNestingError(self.allocator, self.file_name, properties.items, methods.items);
        if (self.nest.exceeded or input_limits.membersTooDeep(properties.items, methods.items)) {
            self.refuseNesting();
            return null;
        }
        self.solResolveBareProps(properties.items, methods.items);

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

    // ---- Property parsing: Type [immutable] name [= value]; ----

    fn parseSolProperty(self: *Parser) ?PropertyNode {
        // The current token should be a type identifier
        if (self.current.kind != .ident) {
            // Skip unknown token
            _ = self.bump();
            return null;
        }

        const type_tok = self.bump();
        const type_name = type_tok.text;
        // Wrap with any trailing `[N]` bracket suffixes — Solidity native
        // outer-to-inner declaration order, so `T[A][B]` lowers to
        // FixedArray<FixedArray<T, A>, B>.
        const type_node = self.parseSolFixedArraySuffix(.{ .primitive_type = .void }, type_name);

        // Modifiers, any order: `immutable` (readonly) and N-093's
        // `embedAlways` (the native spelling of the `@embedAlways` directive).
        // An `embedAlways` directly followed by `;` or `=` is the property
        // NAME, not a modifier.
        var is_readonly = false;
        var embed_always = false;
        while (true) {
            if (self.checkIdent("immutable")) {
                _ = self.bump();
                is_readonly = true;
                continue;
            }
            if (self.checkIdent("embedAlways")) {
                const next = self.peekNextKind();
                if (next != .semicolon and next != .assign) {
                    _ = self.bump();
                    embed_always = true;
                    continue;
                }
            }
            break;
        }

        // Property name
        if (self.current.kind != .ident) {
            self.addErrorFmt("expected property name after type '{s}'", .{type_name});
            self.skipToSemicolon();
            return null;
        }
        const name_tok = self.bump();

        // Optional initializer: = value
        var initializer: ?Expression = null;
        if (self.current.kind == .assign) {
            _ = self.bump();
            initializer = self.parseExpression();
        }

        _ = self.expect(.semicolon);

        // F-0629: readonly is the `immutable` keyword, verbatim, for every base
        // class. A SmartContract property without `immutable` is refused by
        // validate.zig, as in the six other tiers; forcing it to readonly here
        // made that rule unreachable on this surface.
        const readonly = is_readonly;

        // Capture FixedArray shape (outer + nested) so expand_fixed_arrays
        // can see the property after typecheck.
        var fa_len: u32 = 0;
        var fa_elem: RunarType = .unknown;
        var fa_nested_len: u32 = 0;
        var fa_leaf: types.RunarType = .unknown;
        if (type_node == .fixed_array_type) {
            fa_len = type_node.fixed_array_type.length;
            const inner = type_node.fixed_array_type.element.*;
            fa_elem = types.typeNodeToRunarType(inner);
            if (inner == .fixed_array_type) {
                fa_nested_len = inner.fixed_array_type.length;
                fa_leaf = types.fixedArrayLeaf(inner);
            }
        }

        return .{
            .name = name_tok.text,
            .type_info = types.typeNodeToRunarType(type_node),
            .readonly = readonly,
            .initializer = initializer,
            .embed_always = embed_always,
            // N-109: spelled type name + field-name token, for the validator's
            // unsupported-type diagnostic. Diagnostics only.
            .type_name = types.typeNodeName(type_node),
            .source_loc = self.tokenSourceLoc(name_tok),
            .fixed_array_length = fa_len,
            .fixed_array_element = fa_elem,
            .fixed_array_nested_length = fa_nested_len,
            .fixed_array_leaf = fa_leaf,
            .fixed_array_deeper_lengths = types.fixedArrayDeeperLengths(self.allocator, type_node),
            .fixed_array_depth = types.fixedArrayDepth(type_node),
        };
    }

    /// Wrap the base type (named by `type_name`) with any trailing `[N]`
    /// bracket suffixes, producing a `TypeNode` that may be a nested
    /// `FixedArrayType`. The first call passes a dummy base; the real
    /// base is computed from `type_name` so we can resolve the inner
    /// primitive lazily and avoid heap-allocating when no brackets follow.
    fn parseSolFixedArraySuffix(self: *Parser, _: TypeNode, type_name: []const u8) TypeNode {
        const base_runar = resolveSolType(type_name);
        var base: TypeNode = if (base_runar == .unknown)
            .{ .custom_type = type_name }
        else
            runarTypeToTypeNode(base_runar);
        var type_depth: u32 = 1;
        while (self.current.kind == .lbracket) {
            // F-213 measure (B) on types: this loop, not recursion, nests
            // `T[A][B]...`, so bound it here (each suffix is one level).
            type_depth += 1;
            if (type_depth > input_limits.MAX_SOURCE_NESTING) {
                self.refuseNesting();
                return base;
            }
            _ = self.bump();
            if (self.current.kind != .number) {
                self.addError("FixedArray length must be a non-negative integer literal");
                while (self.current.kind != .rbracket and self.current.kind != .eof) _ = self.bump();
                _ = self.match(.rbracket);
                return base;
            }
            const size_tok = self.bump();
            const size = std.fmt.parseInt(u32, size_tok.text, 10) catch 0;
            _ = self.expect(.rbracket);
            const elem_ptr = self.allocator.create(TypeNode) catch return base;
            elem_ptr.* = base;
            base = .{ .fixed_array_type = .{ .element = elem_ptr, .length = size } };
        }
        return base;
    }

    /// Inverse of typeNodeToRunarType for the primitive subset — we need
    /// this so the FixedArray suffix wrapper can lift a primitive RunarType
    /// back into a TypeNode for `element` storage.
    fn runarTypeToTypeNode(rt: RunarType) TypeNode {
        return switch (rt) {
            .bigint => .{ .primitive_type = .bigint },
            .boolean => .{ .primitive_type = .boolean },
            .byte_string => .{ .primitive_type = .byte_string },
            .pub_key => .{ .primitive_type = .pub_key },
            .sig => .{ .primitive_type = .sig },
            .sha256 => .{ .primitive_type = .sha256 },
            .ripemd160 => .{ .primitive_type = .ripemd160 },
            .addr => .{ .primitive_type = .addr },
            .sig_hash_preimage => .{ .primitive_type = .sig_hash_preimage },
            .rabin_sig => .{ .primitive_type = .rabin_sig },
            .rabin_pub_key => .{ .primitive_type = .rabin_pub_key },
            .point => .{ .primitive_type = .point },
            .p256_point => .{ .primitive_type = .p256_point },
            .p384_point => .{ .primitive_type = .p384_point },
            .void => .{ .primitive_type = .void },
            else => .{ .custom_type = "unknown" },
        };
    }

    fn skipToSemicolon(self: *Parser) void {
        while (self.current.kind != .semicolon and self.current.kind != .eof and self.current.kind != .rbrace) _ = self.bump();
        _ = self.match(.semicolon);
    }

    /// Map Solidity-style type names to RunarType.
    fn resolveSolType(name: []const u8) RunarType {
        // Solidity-specific type aliases
        if (std.mem.eql(u8, name, "int") or std.mem.eql(u8, name, "uint") or
            std.mem.eql(u8, name, "int256") or std.mem.eql(u8, name, "uint256"))
            return .bigint;
        if (std.mem.eql(u8, name, "bool")) return .boolean;
        if (std.mem.eql(u8, name, "bytes") or std.mem.eql(u8, name, "bytes32")) return .byte_string;
        if (std.mem.eql(u8, name, "address")) return .addr;
        if (std.mem.eql(u8, name, "string")) return .byte_string;

        // Standard Runar type names (PubKey, Sig, Addr, ByteString, bigint, etc.)
        if (std.mem.eql(u8, name, "bigint")) return .bigint;
        if (std.mem.eql(u8, name, "boolean")) return .boolean;
        if (std.mem.eql(u8, name, "PubKey")) return .pub_key;
        if (std.mem.eql(u8, name, "Sig")) return .sig;
        if (std.mem.eql(u8, name, "Addr")) return .addr;
        if (std.mem.eql(u8, name, "ByteString")) return .byte_string;
        // N-108: `Sha256Digest` is NOT spelled on the Solidity-like surface.
        // It is a runar-lang TypeScript alias (`export type Sha256Digest =
        // Sha256`), resolved per SURFACE rather than per tier. The reference
        // tier keeps `TYPE_ALIASES` in `01-parse.ts` and neither `01-parse-sol.ts`
        // nor `01-parse-move.ts` applies it, so TypeScript, Go, Rust, Python,
        // Ruby and Java all answer "unsupported type 'Sha256Digest' in property
        // declaration" here. Zig alone accepted it, which made a contract using
        // the name compile in exactly one tier and emit a locking script no peer
        // would reproduce. Gate: conformance/negatives/N24-sha256digest-alias-sol.
        if (std.mem.eql(u8, name, "Sha256")) return .sha256;
        if (std.mem.eql(u8, name, "Ripemd160")) return .ripemd160;
        if (std.mem.eql(u8, name, "SigHashPreimage")) return .sig_hash_preimage;
        if (std.mem.eql(u8, name, "RabinSig")) return .rabin_sig;
        if (std.mem.eql(u8, name, "RabinPubKey")) return .rabin_pub_key;
        if (std.mem.eql(u8, name, "Point")) return .point;
        if (std.mem.eql(u8, name, "P256Point")) return .p256_point;
        if (std.mem.eql(u8, name, "P384Point")) return .p384_point;
        if (std.mem.eql(u8, name, "void")) return .void;

        // Also check via PrimitiveTypeName for any we missed
        if (PrimitiveTypeName.fromTsString(name)) |ptn| {
            return types.typeNodeToRunarType(.{ .primitive_type = ptn });
        }

        return .unknown;
    }

    /// Map a RunarType back to its canonical string name.
    fn runarTypeToTypeName(t: RunarType) []const u8 {
        return types.runarTypeToString(t);
    }

    // ---- Constructor: constructor(Type _name, ...) { ... } ----

    fn parseSolConstructor(self: *Parser, properties: []const PropertyNode) ConstructorNode {
        const ctor_loc = self.tokenSourceLoc(self.bump()); // consume 'constructor'
        const params = self.parseSolParams(true);
        const body = self.parseBlock();
        // F-213 measure (B), before the recursive underscore rename below.
        if (self.nest.exceeded or input_limits.stmtsTooDeep(body, 1) != null) {
            self.refuseNesting();
            return .{ .params = params, .super_args = &.{}, .assignments = &.{} };
        }

        // Build super_args from params
        var super_args: std.ArrayListUnmanaged(Expression) = .empty;
        for (params) |param| {
            super_args.append(self.allocator, .{ .identifier = param.name }) catch {};
        }

        // Extract assignments from body (name = _name patterns).
        // Constructor params are stored without the leading underscore, but the
        // body may still reference `_name` — rewrite those references back to
        // the stripped param name so the ANF lowerer treats them consistently
        // with the other compilers (TS/Go/Rust/Python/Ruby).
        var assignments: std.ArrayListUnmanaged(AssignmentNode) = .empty;
        // R-040: the full constructor body, in source order, with the
        // underscore rename applied to EVERY statement rather than only to
        // assignment right-hand sides. Solidity has no `super` to write, so
        // nothing is stripped here; ANF lowering emits super from
        // `super_args` and then lowers this list. Without it a
        // `require(_target > 0)` in a constructor was parsed and thrown away.
        var ctor_body: std.ArrayListUnmanaged(Statement) = .empty;
        // A local hides the property of the same name from its declaration on.
        var locals: std.StringHashMapUnmanaged(void) = .empty;
        defer locals.deinit(self.allocator);
        for (body) |stmt| {
            switch (stmt) {
                .const_decl => |d| locals.put(self.allocator, d.name, {}) catch {},
                .let_decl => |d| locals.put(self.allocator, d.name, {}) catch {},
                else => {},
            }
            switch (stmt) {
                .assign => |assign| {
                    var renamed = self.solRenameAssign(assign, params);
                    const is_local = !renamed.target_is_property and locals.contains(renamed.target);
                    if (!is_local) assignments.append(self.allocator, .{ .target = renamed.target, .value = renamed.value }) catch {};
                    // As in the six other tiers: a top-level assignment to a
                    // property name is a property write (`target = _target;`),
                    // even though the parameter carries the same name.
                    if (assign.index_target == null and !is_local) {
                        for (properties) |p| {
                            if (std.mem.eql(u8, p.name, renamed.target)) renamed.target_is_property = true;
                        }
                    }
                    ctor_body.append(self.allocator, .{ .assign = renamed }) catch {};
                },
                else => ctor_body.append(self.allocator, self.solRenameStmt(stmt, params)) catch {},
            }
        }

        // If no explicit assignments but there are properties, auto-generate them
        // from matching constructor params
        if (assignments.items.len == 0 and properties.len > 0) {
            for (properties) |prop| {
                if (prop.initializer != null) continue; // skip initialized props
                for (params) |param| {
                    if (std.mem.eql(u8, param.name, prop.name)) {
                        assignments.append(self.allocator, .{
                            .target = prop.name,
                            .value = .{ .identifier = param.name },
                        }) catch {};
                        // Keep `body` a complete description of the
                        // constructor: the auto-generated writes have no
                        // source statement, so append them after whatever the
                        // author did write.
                        ctor_body.append(self.allocator, .{ .assign = .{
                            .target = prop.name,
                            .value = .{ .identifier = param.name },
                            .target_is_property = true,
                        } }) catch {};
                        break;
                    }
                }
            }
        }

        return .{
            .params = params,
            .super_args = super_args.items,
            .assignments = assignments.items,
            .body = ctor_body.items,
            .super_loc = ctor_loc,
        };
    }

    /// The target is renamed too: `_k = 5;` writes the parameter `k`.
    fn solRenameAssign(self: *Parser, assign: types.Assign, params: []const ParamNode) types.Assign {
        var out = assign;
        out.value = self.solRenameUnderscoreIdents(assign.value, params);
        if (assign.index_target) |ia| {
            _ = self.solRenameUnderscoreIdents(.{ .index_access = ia }, params);
        } else if (!assign.target_is_property) {
            out.target = self.solRenameUnderscoreIdents(.{ .identifier = assign.target }, params).identifier;
        }
        return out;
    }

    /// Apply `solRenameUnderscoreIdents` to every expression a statement
    /// carries. The expression walker mutates nested nodes in place and only
    /// ever RETURNS a new value for a bare identifier, so a statement whose
    /// expression is a bare `_name` needs the returned value written back.
    fn solRenameStmt(self: *Parser, stmt: Statement, params: []const ParamNode) Statement {
        switch (stmt) {
            .const_decl => |d| {
                var out = d;
                out.value = self.solRenameUnderscoreIdents(d.value, params);
                return .{ .const_decl = out };
            },
            .let_decl => |d| {
                var out = d;
                if (d.value) |v| out.value = self.solRenameUnderscoreIdents(v, params);
                return .{ .let_decl = out };
            },
            .assign => |a| {
                return .{ .assign = self.solRenameAssign(a, params) };
            },
            .expr_stmt => |e| {
                var out = e;
                out.expr = self.solRenameUnderscoreIdents(e.expr, params);
                return .{ .expr_stmt = out };
            },
            .assert_stmt => |a| {
                var out = a;
                out.condition = self.solRenameUnderscoreIdents(a.condition, params);
                return .{ .assert_stmt = out };
            },
            .if_stmt => |i| {
                var out = i;
                out.condition = self.solRenameUnderscoreIdents(i.condition, params);
                for (out.then_body, 0..) |s, idx| out.then_body[idx] = self.solRenameStmt(s, params);
                if (out.else_body) |eb| {
                    for (eb, 0..) |s, idx| eb[idx] = self.solRenameStmt(s, params);
                }
                return .{ .if_stmt = out };
            },
            .for_stmt => |f| {
                var out = f;
                for (out.body, 0..) |s, idx| out.body[idx] = self.solRenameStmt(s, params);
                return .{ .for_stmt = out };
            },
            .return_stmt => |maybe_r| {
                const maybe = maybe_r.value;
                if (maybe) |e| return .{ .return_stmt = .{ .value = self.solRenameUnderscoreIdents(e, params), .source_loc = maybe_r.source_loc } };
                return stmt;
            },
        }
    }

    // ------------------------------------------------------------------
    // Bare state-variable resolution
    // ------------------------------------------------------------------
    //
    // Solidity reads and writes contract state variables WITHOUT a `this.`
    // prefix, so this parser produces `.identifier` where the ts / go / rust /
    // python / ruby / java surfaces produce `.property_access`. The other six
    // tiers close that gap in their own Solidity parsers, with a scope-aware
    // post-parse rewrite:
    //
    //   packages/runar-compiler/src/passes/01-parse-sol.ts  resolvePropertyAccess
    //   compilers/go/frontend/parser_sol.go                 solRewriteStmtBareProps
    //   compilers/rust/src/frontend/parser_sol.rs           sol_rewrite_stmt_bare_props
    //
    // Zig was the only tier without one. ANF lowering hid that for a long
    // time: `lowerIdentifier` and `lowerBinding`'s `writes_property` both fall
    // back to "not a local AND names a property", so reads and `update_prop`
    // writes still came out right and the surfaces agreed byte for byte.
    //
    // They stopped agreeing when `7dfb8c07` (R-028 sibling) keyed
    // `methodMutatesState` -> `stmtMutatesStateRec` strictly on
    // `Assign.target_is_property`, matching the reference's
    // `stmt.target.kind === 'property_access'`. That walker has no local
    // scope, so it cannot use the fallback — and with the flag never set on
    // this surface, every bare state-variable write became invisible to the
    // continuation-shape decision. A stateful `.runar.sol` contract compiled
    // to a TERMINAL method: no `_changePKH` / `_changeAmount` / `_newAmount`,
    // no `hashOutputs` continuation, no `_codePart` witness and hence none of
    // R-010's `_codePart` authentication, on a script that still moves the
    // contract's funds. Five conformance fixtures diverged from the other six
    // tiers on `.runar.sol` alone.
    //
    // Fixing the AST rather than re-widening the walker keeps the flag's
    // meaning intact, so R-028 sibling's own invariant survives: a LOCAL that
    // merely shadows a property is in `locals` here and is left as an
    // identifier, exactly as `lowerBinding` treats it.

    /// Whether `name` refers to a contract property at this point in the
    /// method body — i.e. it names one and no parameter or local declared so
    /// far shadows it.
    fn solIsBareProp(
        name: []const u8,
        properties: []const PropertyNode,
        locals: *const std.StringHashMapUnmanaged(void),
    ) bool {
        if (locals.contains(name)) return false;
        for (properties) |p| {
            if (std.mem.eql(u8, p.name, name)) return true;
        }
        return false;
    }

    /// Rewrite every bare property reference inside `expr`. Compound nodes are
    /// heap-allocated and mutated in place; only a bare `.identifier` needs a
    /// new value returned, so callers must write the result back — the same
    /// contract `solRenameUnderscoreIdents` uses.
    fn solResolveBarePropsExpr(
        self: *Parser,
        expr: Expression,
        properties: []const PropertyNode,
        locals: *const std.StringHashMapUnmanaged(void),
    ) Expression {
        switch (expr) {
            .identifier => |name| {
                if (solIsBareProp(name, properties, locals)) {
                    return .{ .property_access = .{ .object = "this", .property = name } };
                }
                return expr;
            },
            .binary_op => |bop| {
                bop.left = self.solResolveBarePropsExpr(bop.left, properties, locals);
                bop.right = self.solResolveBarePropsExpr(bop.right, properties, locals);
                return expr;
            },
            .unary_op => |uop| {
                uop.operand = self.solResolveBarePropsExpr(uop.operand, properties, locals);
                return expr;
            },
            .call => |c| {
                // The callee is a bareword name, not an expression: a bare
                // call to a private helper is resolved by name downstream, so
                // only the arguments carry references to rewrite.
                for (c.args, 0..) |arg, i| {
                    c.args[i] = self.solResolveBarePropsExpr(arg, properties, locals);
                }
                return expr;
            },
            .method_call => |mc| {
                for (mc.args, 0..) |arg, i| {
                    mc.args[i] = self.solResolveBarePropsExpr(arg, properties, locals);
                }
                return expr;
            },
            .ternary => |t| {
                t.condition = self.solResolveBarePropsExpr(t.condition, properties, locals);
                t.then_expr = self.solResolveBarePropsExpr(t.then_expr, properties, locals);
                t.else_expr = self.solResolveBarePropsExpr(t.else_expr, properties, locals);
                return expr;
            },
            .index_access => |ia| {
                ia.object = self.solResolveBarePropsExpr(ia.object, properties, locals);
                ia.index = self.solResolveBarePropsExpr(ia.index, properties, locals);
                return expr;
            },
            .increment => |inc| {
                inc.operand = self.solResolveBarePropsExpr(inc.operand, properties, locals);
                return expr;
            },
            .decrement => |dec| {
                dec.operand = self.solResolveBarePropsExpr(dec.operand, properties, locals);
                return expr;
            },
            else => return expr,
        }
    }

    /// Rewrite bare property references across `stmts`, threading the set of
    /// names a parameter or an earlier local declaration shadows. `locals` is
    /// cloned for each nested block so a local declared inside an `if` or a
    /// loop does not leak out of it.
    fn solResolveBarePropsStmts(
        self: *Parser,
        stmts: []Statement,
        properties: []const PropertyNode,
        locals: *std.StringHashMapUnmanaged(void),
    ) void {
        for (stmts) |*stmt| {
            switch (stmt.*) {
                .assign => |*a| {
                    a.value = self.solResolveBarePropsExpr(a.value, properties, locals);
                    // `Assign` stores a bare target NAME plus this flag rather
                    // than a target expression, so the rewrite lands on the
                    // flag.
                    if (!a.target_is_property and solIsBareProp(a.target, properties, locals)) {
                        a.target_is_property = true;
                    }
                    // An element write (`grid[0][0] = v`) also carries the
                    // whole LHS chain on `index_target`, and Solidity writes
                    // it bare. `expand_fixed_arrays.zig` only resolves a chain
                    // rooted at `this.<prop>`, so the root has to be rewritten
                    // here too — `solResolveBarePropsExpr` mutates the
                    // heap-allocated chain in place.
                    if (a.index_target) |ia| {
                        _ = self.solResolveBarePropsExpr(.{ .index_access = ia }, properties, locals);
                    }
                },
                .const_decl => |*d| {
                    d.value = self.solResolveBarePropsExpr(d.value, properties, locals);
                    locals.put(self.allocator, d.name, {}) catch {};
                },
                .let_decl => |*d| {
                    // The initializer is resolved in the scope BEFORE the
                    // declaration: the new local does not shadow until after.
                    if (d.value) |v| d.value = self.solResolveBarePropsExpr(v, properties, locals);
                    locals.put(self.allocator, d.name, {}) catch {};
                },
                .expr_stmt => |*e| {
                    e.expr = self.solResolveBarePropsExpr(e.expr, properties, locals);
                },
                .assert_stmt => |*a| {
                    a.condition = self.solResolveBarePropsExpr(a.condition, properties, locals);
                },
                .if_stmt => |*i| {
                    i.condition = self.solResolveBarePropsExpr(i.condition, properties, locals);
                    var then_locals = locals.clone(self.allocator) catch return;
                    defer then_locals.deinit(self.allocator);
                    self.solResolveBarePropsStmts(i.then_body, properties, &then_locals);
                    if (i.else_body) |eb| {
                        var else_locals = locals.clone(self.allocator) catch return;
                        defer else_locals.deinit(self.allocator);
                        self.solResolveBarePropsStmts(eb, properties, &else_locals);
                    }
                },
                .for_stmt => |*f| {
                    // `ForStmt` carries integer bounds, not expressions — only
                    // the loop variable and the body need scoping.
                    //
                    // F-025: except the NAME of an identifier bound, which
                    // picks the refusal sentence. A bare state variable
                    // (`i < n`) is `this.n` in the reference, so it takes the
                    // runtime-bound sentence, not the identifier one.
                    if (f.bound_ident) |name| {
                        if (solIsBareProp(name, properties, locals)) f.bound_ident = null;
                    }
                    var body_locals = locals.clone(self.allocator) catch return;
                    defer body_locals.deinit(self.allocator);
                    body_locals.put(self.allocator, f.var_name, {}) catch {};
                    self.solResolveBarePropsStmts(f.body, properties, &body_locals);
                },
                .return_stmt => |*maybe| {
                    if (maybe.value) |e| maybe.value = self.solResolveBarePropsExpr(e, properties, locals);
                },
            }
        }
    }

    /// Entry point: resolve bare property references in every method body.
    ///
    /// The constructor is deliberately excluded, matching Go's
    /// `parseSolConstructor`. Its writes are already carried by
    /// `ConstructorNode.assignments` (name-keyed), and `passes/validate.zig`
    /// uses `target_is_property` to reject writes to `readonly` properties —
    /// which a constructor is the one place allowed to make.
    fn solResolveBareProps(self: *Parser, properties: []const PropertyNode, methods: []MethodNode) void {
        if (properties.len == 0) return;
        for (methods) |*m| {
            var locals: std.StringHashMapUnmanaged(void) = .empty;
            defer locals.deinit(self.allocator);
            for (m.params) |p| locals.put(self.allocator, p.name, {}) catch {};
            self.solResolveBarePropsStmts(m.body, properties, &locals);
        }
    }

    /// Auto-generate a constructor for contracts without an explicit one.
    /// Only non-initialized properties become constructor params.
    fn autoGenerateConstructor(self: *Parser, properties: []const PropertyNode, ctor_loc: types.SourceLocation) ConstructorNode {
        var params: std.ArrayListUnmanaged(ParamNode) = .empty;
        var super_args: std.ArrayListUnmanaged(Expression) = .empty;
        var assignments: std.ArrayListUnmanaged(AssignmentNode) = .empty;

        for (properties) |prop| {
            if (prop.initializer != null) continue;
            params.append(self.allocator, .{
                .name = prop.name,
                .type_info = prop.type_info,
                .type_name = runarTypeToTypeName(prop.type_info),
            }) catch {};
            super_args.append(self.allocator, .{ .identifier = prop.name }) catch {};
            assignments.append(self.allocator, .{
                .target = prop.name,
                .value = .{ .identifier = prop.name },
            }) catch {};
        }

        return .{
            .params = params.items,
            .super_args = super_args.items,
            .assignments = assignments.items,
            .super_loc = ctor_loc,
        };
    }

    // ---- Function: function name(Type name, ...) [public|private|...] { ... } ----

    fn parseFunction(self: *Parser) MethodNode {
        _ = self.bump(); // consume 'function'

        var name: []const u8 = "anonymous";
        var loc = self.currentSourceLoc();
        if (self.current.kind == .ident) {
            const name_tok = self.bump();
            name = name_tok.text;
            loc = self.tokenSourceLoc(name_tok);
        } else {
            self.addError("expected function name");
        }

        const params = self.parseSolParams(false);

        // Parse visibility modifiers, N-093's `sighash(FLAGS)` (the native
        // spelling of the `@sighash` directive; FLAGS must be identifiers
        // separated by `|`) and skip 'returns (Type)' clauses
        var is_public = false;
        var saw_visibility = false;
        var pending_ret: ?[]const u8 = null;
        var sighash_specs: std.ArrayListUnmanaged(?[]const u8) = .empty;
        while (self.current.kind == .ident) {
            const mod = self.current.text;
            if (std.mem.eql(u8, mod, "sighash") and self.peekNextKind() == .lparen) {
                _ = self.bump();
                sighash_specs.append(self.allocator, self.parseSighashFlagTokens()) catch {};
            } else if (std.mem.eql(u8, mod, "public") or std.mem.eql(u8, mod, "external") or
                std.mem.eql(u8, mod, "private") or std.mem.eql(u8, mod, "internal"))
            {
                if (saw_visibility) self.addError(lex_diag.SOL_SECOND_VISIBILITY);
                saw_visibility = true;
                if (std.mem.eql(u8, mod, "public") or std.mem.eql(u8, mod, "external")) is_public = true;
                _ = self.bump();
            } else if (std.mem.eql(u8, mod, "view") or std.mem.eql(u8, mod, "pure") or std.mem.eql(u8, mod, "payable")) {
                _ = self.bump();
            } else if (std.mem.eql(u8, mod, "returns")) {
                _ = self.bump();
                // Skip (Type) clause
                if (self.current.kind == .lparen) {
                    _ = self.bump();
                    // N-331: the AST keeps no return type; an unknown name is refused.
                    // N-332: checked after the modifier loop, because `public`
                    // may follow `returns (...)`.
                    if (self.current.kind == .ident) pending_ret = self.current.text;
                    var paren_depth: u32 = 1;
                    while (paren_depth > 0 and self.current.kind != .eof) {
                        if (self.current.kind == .lparen) paren_depth += 1;
                        if (self.current.kind == .rparen) paren_depth -= 1;
                        _ = self.bump();
                    }
                }
            } else break;
        }

        var declared_return: ?types.RunarType = null;
        if (pending_ret) |ret_name| {
            const ret_ti = resolveSolType(ret_name);
            // D12 FE-F4: the declared type is kept on the method.
            declared_return = types.declaredReturnType(ret_ti);
            if (ret_ti == .unknown) {
                self.addErrorFmt(lex_diag.UNKNOWN_RETURN_TYPE_FMT, .{ ret_name, name });
            } else if (is_public and ret_ti != .void) {
                self.addErrorFmt(lex_diag.PUBLIC_RETURN_TYPE_FMT, .{name});
            }
        }

        const body = self.parseBlock();
        var sighash_type: ?i32 = null;
        if (sighash_directive.resolveNativeSighash(self.allocator, name, is_public, sighash_specs.items)) |r| switch (r) {
            .value => |v| sighash_type = v,
            .err => |e| self.addErrorAtLoc(loc, e),
        };
        return .{ .name = name, .is_public = is_public, .params = params, .body = body, .sighash_type = sighash_type, .source_loc = loc, .return_type = declared_return };
    }

    // ---- Parameters: (Type name, Type name, ...) ----
    // Solidity style: type comes before name, strip leading underscores

    fn parseSolParams(self: *Parser, strip_underscore: bool) []ParamNode {
        _ = self.expect(.lparen);
        var params: std.ArrayListUnmanaged(ParamNode) = .empty;

        while (self.current.kind != .rparen and self.current.kind != .eof) {
            // Type name
            if (self.current.kind != .ident) break;
            const type_tok = self.bump();
            const type_name = type_tok.text;

            // Skip memory/storage/calldata qualifiers
            while (self.current.kind == .ident and
                (std.mem.eql(u8, self.current.text, "memory") or
                std.mem.eql(u8, self.current.text, "storage") or
                std.mem.eql(u8, self.current.text, "calldata")))
            {
                _ = self.bump();
            }

            // Parameter name
            if (self.current.kind != .ident) {
                self.addErrorFmt("expected parameter name after type '{s}'", .{type_name});
                break;
            }
            const name_tok = self.bump();
            const raw_name = name_tok.text;

            // Strip leading underscore (Solidity convention) for CONSTRUCTOR
            // params only, whose body parseSolConstructor renames. Method
            // params keep their name verbatim, as in TS 01-parse-sol.ts (N-142).
            const clean_name = if (strip_underscore and raw_name.len > 1 and raw_name[0] == '_')
                raw_name[1..]
            else
                raw_name;

            const type_info = resolveSolType(type_name);

            params.append(self.allocator, .{
                .name = clean_name,
                .type_info = type_info,
                .type_name = runarTypeToTypeName(type_info),
                .spelled_type = types.spelledIfUnknown(type_info, type_name),
            }) catch {};

            if (self.current.kind == .comma) {
                _ = self.bump();
            } else break;
        }
        _ = self.expect(.rparen);
        return params.items;
    }

    // ---- Block parsing: { statements... } ----

    fn parseBlock(self: *Parser) []Statement {
        if (self.expect(.lbrace) == null) return &.{};
        var stmts: std.ArrayListUnmanaged(Statement) = .empty;
        while (self.current.kind != .rbrace and self.current.kind != .eof) {
            // N-153: an empty statement `;` is refused, as in the TS reference
            // (a statement's own trailing `;` is consumed by its handler).
            if (self.current.kind == .semicolon) {
                self.addError("Unexpected token in expression: ';'");
                _ = self.bump();
                continue;
            }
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
        // require(...) -> assert(...)
        if (self.checkIdent("require")) return self.parseRequire();

        // assert(...) -> assert(...)
        if (self.checkIdent("assert")) return self.parseAssert();

        // if (...) { ... } [else { ... }]
        if (self.checkIdent("if")) return self.parseIfStmt();

        // for (...) { ... }
        if (self.checkIdent("for")) return self.parseForStmt();

        // return ...;
        if (self.checkIdent("return")) return self.parseReturnStmt();

        // `let Type name = expr;` — Rúnar-Solidity local variable declaration.
        // The Sol surface syntax requires the explicit `let` keyword in front
        // of the type so the parser can disambiguate against a free-standing
        // call expression like `numToBin(...)`.
        if (self.checkIdent("let")) {
            _ = self.bump(); // consume 'let'
            return self.parseSolVarDecl();
        }

        // Variable declaration: Type name = expr;
        // We detect this by checking if current is a type identifier followed by another identifier
        if (self.current.kind == .ident and self.isTypeStart()) {
            return self.parseSolVarDecl();
        }

        // Expression statement (including assignments and calls)
        return self.parseExpressionStatement();
    }

    /// Check if the current token looks like a type name (for "Type name" pattern).
    /// Returns true if the current identifier is a known type and the next token is also an identifier.
    fn isTypeStart(self: *Parser) bool {
        if (self.current.kind != .ident) return false;

        // Peek at the next token to see if it's an identifier
        // We save tokenizer state for look-ahead
        const saved_pos = self.tokenizer.pos;
        const saved_line = self.tokenizer.line;
        const saved_col = self.tokenizer.col;
        const next_tok = self.tokenizer.next();
        self.tokenizer.pos = saved_pos;
        self.tokenizer.line = saved_line;
        self.tokenizer.col = saved_col;

        if (next_tok.kind != .ident) return false;

        // Check if current token looks like a type
        const name = self.current.text;
        // Also check for "immutable" as a keyword after the type (e.g. "int immutable x")
        if (std.mem.eql(u8, next_tok.text, "immutable")) return false; // that's a property, not a local var

        // Known Solidity and Runar types
        if (resolveSolType(name) != .unknown) return true;
        // Capitalized names are likely types
        if (name.len > 0 and name[0] >= 'A' and name[0] <= 'Z') return true;

        return false;
    }

    fn parseRequire(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        _ = self.bump(); // consume 'require'
        if (self.expect(.lparen) == null) return null;
        const cond = self.parseExpression() orelse return null;
        if (self.current.kind == .comma) self.addError(lex_diag.SOL_REQUIRE_ARGS);
        while (self.current.kind == .comma) {
            _ = self.bump();
            _ = self.parseExpression();
        }
        _ = self.expect(.rparen);
        _ = self.expect(.semicolon);
        return .{ .assert_stmt = .{ .condition = cond, .source_loc = loc } };
    }

    fn parseAssert(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        _ = self.bump(); // consume 'assert'
        if (self.expect(.lparen) == null) return null;
        const cond = self.parseExpression() orelse return null;
        _ = self.expect(.rparen);
        _ = self.expect(.semicolon);
        return .{ .assert_stmt = .{ .condition = cond, .source_loc = loc } };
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
        _ = self.bump(); // consume 'for'
        if (self.expect(.lparen) == null) return null;

        // For now, parse C-style for loops: for (Type i = 0; i < N; i++)
        // Extract: var_name, init_value, bound
        var var_name: []const u8 = "_i";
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
        // F-0189: the literal endpoints, for the oversize refusal.
        var start_ep: ?loop_condition.Endpoint = null;
        var bound_ep: ?loop_condition.Endpoint = null;
        // F-0638: a literal bound too wide for an i64 (see `ForStmt.bound_oversize`).
        var big_bound_ep: ?loop_condition.Endpoint = null;
        var bound_oversize: ?[]const u8 = null;

        // Initializer: Type varname = expr OR let/const varname = expr
        if (self.current.kind == .ident and self.isTypeStart()) {
            // Solidity style: int i = 0
            _ = self.bump(); // skip type
            if (self.current.kind == .ident) {
                const decl_loc = self.currentSourceLoc();
                var_name = self.bump().text;
                // F-0260: `for (int i; ...)` is refused, as in statement
                // position; it used to unroll from 0 silently.
                if (self.current.kind != .assign) {
                    types.refuseMissingInitializer(self.allocator, &self.errors, self.file_name, decl_loc, var_name);
                }
                if (self.current.kind == .assign) {
                    _ = self.bump();
                    if (self.current.kind == .number) {
                        // F-0189: a start that does not fit in an i64 is
                        // refused below; it used to be read as 0.
                        const ep = loop_condition.readEndpoint(self.bump().text, 0, false);
                        start_ep = ep;
                        init_value = ep.value orelse 0;
                    } else if (self.parseExpression()) |e| {
                        // N-138: keep a negated literal instead of discarding it.
                        if (loopStartLiteral(e)) |v| init_value = v else {
                            init_is_const = false;
                        }
                    }
                }
            }
        } else if (self.checkIdent("let") or self.checkIdent("const")) {
            _ = self.bump();
            if (self.current.kind == .ident) {
                const decl_loc = self.currentSourceLoc();
                var_name = self.bump().text;
                // F-0260 round 2: `for (let i; ...)` / `for (const i; ...)`
                // likewise used to unroll from 0 silently.
                if (self.current.kind != .assign) {
                    types.refuseMissingInitializer(self.allocator, &self.errors, self.file_name, decl_loc, var_name);
                }
                if (self.current.kind == .assign) {
                    _ = self.bump();
                    if (self.current.kind == .number) {
                        // F-0189: a start that does not fit in an i64 is
                        // refused below; it used to be read as 0.
                        const ep = loop_condition.readEndpoint(self.bump().text, 0, false);
                        start_ep = ep;
                        init_value = ep.value orelse 0;
                    } else if (self.parseExpression()) |e| {
                        // N-138: keep a negated literal instead of discarding it.
                        if (loopStartLiteral(e)) |v| init_value = v else {
                            init_is_const = false;
                        }
                    }
                }
            }
        } else {
            // Skip non-standard initializer
            while (self.current.kind != .semicolon and self.current.kind != .eof) _ = self.bump();
        }
        _ = self.expect(.semicolon);

        // Condition: i < N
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
        _ = self.expect(.semicolon);

        // Update: `i++`, `i--`, … N-061: the clause used to be parsed and
        // discarded, so anything the unrolled loop model cannot represent was
        // silently coerced to a unit step. Record it for validate.zig.
        var update: ?*const Statement = null;
        if (self.current.kind != .rparen) {
            if (self.parseExpression()) |e| update = self.storeUpdateStmt(.{ .expr_stmt = .{ .expr = e } });
        } else {
            // N-132: the TS reference's Solidity parser always parses an
            // update expression here, so an empty slot is refused at the `)`.
            self.addError("Unexpected token in expression: ')'");
        }
        if (self.expect(.rparen) == null) return null;
        if (loop_condition.oversizeRefusal(self.allocator, start_ep, bound_ep, descending, inclusive)) |m| {
            self.addErrorAtLoc(loc, m);
        }
        if (big_bound_ep) |bep| {
            bound_oversize = loop_condition.oversizeRefusal(self.allocator, start_ep, bep, descending, inclusive);
        }

        const body = self.parseBlockOrStatement();

        return .{ .for_stmt = .{ .var_name = var_name, .init_value = init_value, .init_is_const = init_is_const, .bound = bound, .bound_is_const = bound_is_const, .bound_oversize = bound_oversize, .bound_ident = bound_ident, .descending = descending, .inclusive = inclusive, .cond_tests_iter = cond_tests_iter, .update = update, .body = body, .source_loc = loc, .cond_op = cond_op } };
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
        _ = self.expect(.semicolon);
        return .{ .return_stmt = .{ .value = expr, .source_loc = loc } };
    }

    fn parseSolVarDecl(self: *Parser) ?Statement {
        // Type name [= expr];
        const loc = self.currentSourceLoc();
        const type_tok = self.bump(); // consume type
        const type_name = type_tok.text;

        if (self.current.kind != .ident) {
            self.addErrorFmt("expected variable name after type '{s}'", .{type_name});
            return null;
        }
        const name_tok = self.bump();

        var val: ?Expression = null;
        if (self.current.kind == .assign) {
            _ = self.bump();
            val = self.parseExpression();
        } else {
            // F-0260: refused (spec/grammar.md requires an initializer); the
            // zero placeholder only keeps the AST well-formed after the error.
            types.refuseMissingInitializer(self.allocator, &self.errors, self.file_name, loc, name_tok.text);
            val = .{ .literal_int = 0 };
        }

        _ = self.expect(.semicolon);

        // Solidity variables are mutable (let_decl)
        const ti = resolveSolType(type_name);
        return .{ .let_decl = .{ .name = name_tok.text, .type_info = ti, .value = val, .source_loc = loc, .type_name = type_name } };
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
            _ = self.expect(.semicolon);
            return self.buildAssignment(expr, rhs, loc);
        }

        // Compound assignments: +=, -=, *=, /=, %=
        if (isCompoundAssignOp(self.current.kind)) {
            const op_kind = self.current.kind;
            _ = self.bump();
            const rhs = self.parseExpression() orelse return null;
            _ = self.expect(.semicolon);
            const bin_op = binOpFromCompoundAssign(op_kind);
            const compound_rhs = self.makeBinaryExpr(bin_op, expr, rhs) orelse return null;
            return self.buildAssignment(expr, compound_rhs, loc);
        }

        _ = self.expect(.semicolon);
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
                // `this.arr[idx] = value` — carry the full index-access target
                // on the Assign so `expand_fixed_arrays.zig` can rewrite it
                // into leaf or dispatch form. `target` keeps the base property
                // name so debug output stays meaningful. Without this arm the
                // statement fell through to `else`, became
                // `Assign{ target = "unknown", index_target = null }`, and the
                // element write was silently dropped (N-059). Every other
                // surface parser in this tier already carried it.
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

    /// Recursively rewrite identifiers `_name` -> `name` whenever `name` is the
    /// stripped form of a constructor parameter. Used to clean constructor body
    /// expressions so that the ANF lowerer doesn't see stale `_xxx` references.
    fn solRenameUnderscoreIdents(self: *Parser, expr: Expression, params: []const ParamNode) Expression {
        switch (expr) {
            .identifier => |name| {
                if (name.len > 1 and name[0] == '_') {
                    const stripped = name[1..];
                    for (params) |p| {
                        if (std.mem.eql(u8, p.name, stripped)) {
                            return .{ .identifier = stripped };
                        }
                    }
                }
                return expr;
            },
            .binary_op => |bop| {
                bop.left = self.solRenameUnderscoreIdents(bop.left, params);
                bop.right = self.solRenameUnderscoreIdents(bop.right, params);
                return expr;
            },
            .unary_op => |uop| {
                uop.operand = self.solRenameUnderscoreIdents(uop.operand, params);
                return expr;
            },
            .call => |c| {
                for (c.args, 0..) |arg, i| {
                    c.args[i] = self.solRenameUnderscoreIdents(arg, params);
                }
                return expr;
            },
            .method_call => |mc| {
                for (mc.args, 0..) |arg, i| {
                    mc.args[i] = self.solRenameUnderscoreIdents(arg, params);
                }
                return expr;
            },
            .ternary => |t| {
                t.condition = self.solRenameUnderscoreIdents(t.condition, params);
                t.then_expr = self.solRenameUnderscoreIdents(t.then_expr, params);
                t.else_expr = self.solRenameUnderscoreIdents(t.else_expr, params);
                return expr;
            },
            .index_access => |ia| {
                ia.object = self.solRenameUnderscoreIdents(ia.object, params);
                ia.index = self.solRenameUnderscoreIdents(ia.index, params);
                return expr;
            },
            else => return expr,
        }
    }

    // ---- Expressions ----
    // Operator precedence (lowest to highest):
    //   ternary (? :)
    //   logical or (||)
    //   logical and (&&)
    //   bitwise or (|)
    //   bitwise xor (^)
    //   bitwise and (&)
    //   equality (== !=)  -- mapped to === !==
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
        var expr = self.parseLogicalOr() orelse return null;
        if (self.current.kind == .question) {
            _ = self.bump();
            const consequent = self.nestedParse(Expression, Parser.parseTernary) orelse return null;
            if (self.expect(.colon) == null) return null;
            const alternate = self.nestedParse(Expression, Parser.parseTernary) orelse return null;
            const tern = self.allocator.create(Ternary) catch return null;
            tern.* = .{ .condition = expr, .then_expr = consequent, .else_expr = alternate };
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
        // Solidity uses == and != which we map to === and !==
        while (self.current.kind == .eqeq or self.current.kind == .bang_eq) {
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
                    const arg_locs = self.last_arg_locs;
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
                    // Property access: expr.property
                    switch (expr) {
                        .identifier => |id| {
                            if (std.mem.eql(u8, id, "this")) {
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
                // Direct call: expr(...) -- only for identifiers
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
            } else if (self.current.kind == .plus_plus) {
                // Postfix ++
                _ = self.bump();
                const inc = self.allocator.create(IncrementExpr) catch return null;
                inc.* = .{ .operand = expr, .prefix = false };
                expr = .{ .increment = inc };
            } else if (self.current.kind == .minus_minus) {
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
                const open = self.bump();
                const inner_first = self.current;
                const inner = self.parseExpression() orelse break :blk null;
                if (self.expect(.rparen)) |close| self.operand_locs.recordParen(self.allocator, open, inner_first, close);
                break :blk inner;
            },
            .lbracket => blk: {
                break :blk self.parseArrayLiteral();
            },
            .ident => blk: {
                const tok = self.bump();
                const name = tok.text;

                if (std.mem.eql(u8, name, "true")) break :blk Expression{ .literal_bool = true };
                if (std.mem.eql(u8, name, "false")) break :blk Expression{ .literal_bool = false };
                if (std.mem.eql(u8, name, "this")) break :blk Expression{ .identifier = "this" };

                // F-0187: `keccak256` is not renamed to `sha256` (no other
                // tier does, keccak256 is not SHA-256, and the rename ran
                // before own-method lookup, so a private `keccak256` helper
                // was replaced by the builtin). It is an ordinary name.
                const callee_name = name;

                // Function call: name(...)
                if (self.current.kind == .lparen) {
                    _ = self.bump();
                    const args = self.parseArgList();
                    const arg_locs = self.last_arg_locs;
                    const call = self.allocator.create(CallExpr) catch break :blk null;
                    call.* = .{ .callee = callee_name, .args = args, .arg_locs = arg_locs };
                    break :blk Expression{ .call = call };
                }

                break :blk Expression{ .identifier = callee_name };
            },
            else => blk: {
                self.addErrorFmt("unexpected token: '{s}'", .{self.current.text});
                break :blk null;
            },
        };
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

    test "N-057: binOpFromCompoundAssign has no silent fallback to add (Solidity)" {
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
        const src = @embedFile("parse_sol.zig");
        try std.testing.expect(std.mem.indexOf(u8, src, bad_arm) == null);
    }

    /// F-026: a number token's `text` becomes the canonical decimal value of
    /// its literal (`raw` keeps the literal as written), validated against
    /// this surface's host-language rules
    /// (packages/runar-compiler/src/passes/int-literal.ts). A malformed
    /// literal is refused with the shared `invalid <Language> integer literal`.
    fn normalizeNumber(self: *Parser, tok: Token) Token {
        if (tok.kind != .number) return tok;
        // A lowercase `0x` spells a ByteString on this surface.
        if (std.mem.startsWith(u8, tok.raw, "0x")) return tok;
        var t = tok;
        const lit = int_literal.parse(self.allocator, "sol", tok.raw) orelse {
            const msg = int_literal.invalidIntegerLiteral(self.allocator, "sol", tok.raw);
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
        // A lowercase `0x` spells a ByteString on this surface (any length;
        // an odd one is refused downstream, as in the TS reference).
        if (std.mem.startsWith(u8, tok.raw, "0x")) return Expression{ .literal_bytes = .{ .value = tok.raw[2..], .location = self.tokenSourceLoc(tok) } };
        if (std.fmt.parseInt(i64, tok.text, 10)) |v| return Expression{ .literal_int = v } else |_| {}
        return Expression{ .literal_bigint = tok.text };
    }

};

// ============================================================================
// Tests
// ============================================================================

test "sol tokenizer basics" {
    var t = Tokenizer.init("contract P2PKH is SmartContract { }");
    try std.testing.expectEqual(TokenKind.ident, t.next().kind); // contract
    const id = t.next();
    try std.testing.expectEqualStrings("P2PKH", id.text);
    try std.testing.expectEqual(TokenKind.ident, t.next().kind); // is
    try std.testing.expectEqual(TokenKind.ident, t.next().kind); // SmartContract
    try std.testing.expectEqual(TokenKind.lbrace, t.next().kind);
    try std.testing.expectEqual(TokenKind.rbrace, t.next().kind);
    try std.testing.expectEqual(TokenKind.eof, t.next().kind);
}

test "sol tokenizer operators" {
    var t = Tokenizer.init("== != <= >= << >> && || += -= *= /= %= ++ --");
    const expected = [_]TokenKind{
        .eqeq, .bang_eq, .lt_eq, .gt_eq,
        .lshift, .rshift, .amp_amp, .pipe_pipe, .plus_eq, .minus_eq,
        .star_eq, .slash_eq, .percent_eq, .plus_plus, .minus_minus, .eof,
    };
    for (expected) |e| try std.testing.expectEqual(e, t.next().kind);
}

test "sol tokenizer strings" {
    var t = Tokenizer.init("'hello' \"world\"");
    const s1 = t.next();
    try std.testing.expectEqual(TokenKind.string_literal, s1.kind);
    try std.testing.expectEqualStrings("hello", s1.text);
    const s2 = t.next();
    try std.testing.expectEqual(TokenKind.string_literal, s2.kind);
    try std.testing.expectEqualStrings("world", s2.text);
}

test "sol tokenizer numbers" {
    var t = Tokenizer.init("42 0xff 100n");
    const n1 = t.next();
    try std.testing.expectEqual(TokenKind.number, n1.kind);
    try std.testing.expectEqualStrings("42", n1.text);
    const n2 = t.next();
    try std.testing.expectEqual(TokenKind.number, n2.kind);
    try std.testing.expectEqualStrings("0xff", n2.text);
    const n3 = t.next();
    try std.testing.expectEqual(TokenKind.number, n3.kind);
    try std.testing.expectEqualStrings("100", n3.text); // 'n' suffix stripped
}

test "sol parse basic P2PKH" {
    const source =
        \\pragma runar ^0.1.0;
        \\
        \\contract P2PKH is SmartContract {
        \\    Addr immutable pubKeyHash;
        \\
        \\    constructor(Addr _pubKeyHash) {
        \\        pubKeyHash = _pubKeyHash;
        \\    }
        \\
        \\    function unlock(Sig _sig, PubKey _pubKey) public {
        \\        require(hash160(_pubKey) == pubKeyHash);
        \\        require(checkSig(_sig, _pubKey));
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const result = parseSol(arena.allocator(), source, "P2PKH.runar.sol");
    for (result.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), result.errors.len);
    try std.testing.expect(result.contract != null);
    const c = result.contract.?;
    try std.testing.expectEqualStrings("P2PKH", c.name);
    try std.testing.expectEqual(ParentClass.smart_contract, c.parent_class);
    try std.testing.expectEqual(@as(usize, 1), c.properties.len);
    try std.testing.expectEqualStrings("pubKeyHash", c.properties[0].name);
    try std.testing.expect(c.properties[0].readonly);
    try std.testing.expectEqual(RunarType.addr, c.properties[0].type_info);
    try std.testing.expectEqual(@as(usize, 1), c.methods.len);
    try std.testing.expectEqualStrings("unlock", c.methods[0].name);
    try std.testing.expect(c.methods[0].is_public);
    try std.testing.expectEqual(@as(usize, 2), c.methods[0].params.len);
}

test "sol parse stateful counter" {
    const source =
        \\pragma runar ^0.1.0;
        \\
        \\contract Counter is StatefulSmartContract {
        \\    bigint count;
        \\
        \\    constructor(bigint _count) {
        \\        count = _count;
        \\    }
        \\
        \\    function increment() public {
        \\        this.count++;
        \\    }
        \\
        \\    function decrement() public {
        \\        require(this.count > 0);
        \\        this.count--;
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const result = parseSol(arena.allocator(), source, "Counter.runar.sol");
    for (result.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), result.errors.len);
    try std.testing.expect(result.contract != null);
    const c = result.contract.?;
    try std.testing.expectEqualStrings("Counter", c.name);
    try std.testing.expectEqual(ParentClass.stateful_smart_contract, c.parent_class);
    try std.testing.expectEqual(@as(usize, 1), c.properties.len);
    try std.testing.expectEqualStrings("count", c.properties[0].name);
    try std.testing.expect(!c.properties[0].readonly);
    try std.testing.expectEqual(@as(usize, 2), c.methods.len);
    try std.testing.expectEqualStrings("increment", c.methods[0].name);
    try std.testing.expectEqualStrings("decrement", c.methods[1].name);
}

test "sol parse property initializers" {
    const source =
        \\pragma runar ^0.1.0;
        \\
        \\contract PropInit is StatefulSmartContract {
        \\    int count = 0;
        \\    int immutable maxCount;
        \\    bool immutable active = true;
        \\
        \\    constructor(int _maxCount) {
        \\        maxCount = _maxCount;
        \\    }
        \\
        \\    function increment(int _amount) public {
        \\        require(active);
        \\        count = count + _amount;
        \\        require(count <= maxCount);
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const result = parseSol(arena.allocator(), source, "PropInit.runar.sol");
    for (result.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), result.errors.len);
    try std.testing.expect(result.contract != null);
    const c = result.contract.?;
    try std.testing.expectEqual(@as(usize, 3), c.properties.len);
    // count has initializer
    try std.testing.expectEqualStrings("count", c.properties[0].name);
    try std.testing.expect(c.properties[0].initializer != null);
    try std.testing.expect(!c.properties[0].readonly);
    // maxCount has no initializer
    try std.testing.expectEqualStrings("maxCount", c.properties[1].name);
    try std.testing.expect(c.properties[1].initializer == null);
    try std.testing.expect(c.properties[1].readonly);
    // active has initializer and is readonly
    try std.testing.expectEqualStrings("active", c.properties[2].name);
    try std.testing.expect(c.properties[2].initializer != null);
    try std.testing.expect(c.properties[2].readonly);
}

test "sol parse for loop" {
    const source =
        \\pragma runar ^0.1.0;
        \\
        \\contract LoopTest is SmartContract {
        \\    int immutable expectedSum;
        \\
        \\    constructor(int _expectedSum) {
        \\        expectedSum = _expectedSum;
        \\    }
        \\
        \\    function verify(int _start) public {
        \\        int sum = 0;
        \\        for (int i = 0; i < 5; i++) {
        \\            sum = sum + _start + i;
        \\        }
        \\        require(sum == expectedSum);
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const result = parseSol(arena.allocator(), source, "LoopTest.runar.sol");
    for (result.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), result.errors.len);
    try std.testing.expect(result.contract != null);
    const c = result.contract.?;
    try std.testing.expectEqualStrings("LoopTest", c.name);
    try std.testing.expectEqual(@as(usize, 1), c.methods.len);
    // The method body should have a let_decl, for_stmt, and assert_stmt
    try std.testing.expectEqual(@as(usize, 3), c.methods[0].body.len);
}

test "sol parse function with returns clause" {
    const source =
        \\pragma runar ^0.1.0;
        \\
        \\contract FuncTest is StatefulSmartContract {
        \\    bigint immutable owner;
        \\    bigint balance;
        \\
        \\    constructor(bigint _owner, bigint _balance) {
        \\        owner = _owner;
        \\        balance = _balance;
        \\    }
        \\
        \\    function computeFee(bigint _amount, bigint _feeBps) private returns (bigint) {
        \\        return percentOf(_amount, _feeBps);
        \\    }
        \\
        \\    function deposit(bigint _amount) public {
        \\        require(_amount > 0);
        \\        balance = balance + _amount;
        \\    }
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const result = parseSol(arena.allocator(), source, "FuncTest.runar.sol");
    for (result.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), result.errors.len);
    try std.testing.expect(result.contract != null);
    const c = result.contract.?;
    try std.testing.expectEqual(@as(usize, 2), c.methods.len);
    // computeFee is private
    try std.testing.expectEqualStrings("computeFee", c.methods[0].name);
    try std.testing.expect(!c.methods[0].is_public);
    // deposit is public
    try std.testing.expectEqualStrings("deposit", c.methods[1].name);
    try std.testing.expect(c.methods[1].is_public);
}

test "sol type resolution" {
    // Solidity aliases
    try std.testing.expectEqual(RunarType.bigint, Parser.resolveSolType("int"));
    try std.testing.expectEqual(RunarType.bigint, Parser.resolveSolType("uint"));
    try std.testing.expectEqual(RunarType.bigint, Parser.resolveSolType("int256"));
    try std.testing.expectEqual(RunarType.bigint, Parser.resolveSolType("uint256"));
    try std.testing.expectEqual(RunarType.boolean, Parser.resolveSolType("bool"));
    try std.testing.expectEqual(RunarType.byte_string, Parser.resolveSolType("bytes"));
    try std.testing.expectEqual(RunarType.byte_string, Parser.resolveSolType("bytes32"));
    try std.testing.expectEqual(RunarType.addr, Parser.resolveSolType("address"));
    // Standard Runar types
    try std.testing.expectEqual(RunarType.bigint, Parser.resolveSolType("bigint"));
    try std.testing.expectEqual(RunarType.pub_key, Parser.resolveSolType("PubKey"));
    try std.testing.expectEqual(RunarType.sig, Parser.resolveSolType("Sig"));
    try std.testing.expectEqual(RunarType.point, Parser.resolveSolType("Point"));
    // Unknown
    try std.testing.expectEqual(RunarType.unknown, Parser.resolveSolType("SomeRandomType"));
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
