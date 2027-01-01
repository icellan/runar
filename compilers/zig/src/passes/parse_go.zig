//! Pass 1 (Go frontend): Hand-written tokenizer + recursive descent parser for .runar.go files.
//!
//! Parses Go contract syntax into the Runar IR ContractNode.
//!
//! Syntax conventions:
//!   - `package contractname` at top (skipped)
//!   - `import "runar"` or `import "github.com/icellan/runar/packages/runar-go"` (skipped)
//!   - `type Name struct { ... }` declares the contract
//!   - First field in struct: `runar.SmartContract` or `runar.StatefulSmartContract` (embedded)
//!   - Properties: `FieldName Type` with optional `\`runar:"readonly"\`` tag
//!   - Types after name: `FieldName runar.PubKey`
//!   - Type mappings: `int64`/`runar.Int`/`runar.Bigint` -> bigint, `bool`/`runar.Bool` -> boolean, etc.
//!   - Constructor auto-generated from non-initialized properties
//!   - Methods: `func (c *Name) MethodName(params) { ... }` (receiver is self)
//!   - Public = uppercase first letter; private = lowercase first letter
//!   - `runar.Assert(cond)` -> assert, `runar.CheckSig(sig, pk)` -> checkSig, etc.
//!   - Property access: `c.FieldName` -> this.fieldName (PascalCase -> camelCase)
//!   - `:=` for short variable declarations, `=` for assignments
//!   - `if cond { ... } else { ... }` — no parens around condition
//!   - `for i := 0; i < n; i++ { ... }` — C-style for loops
//!   - `==` maps to `===`, `!=` maps to `!==`
//!   - `func (c *Name) init()` — private init method extracts property initializers
//!   - `c.AddOutput(...)` / `c.addOutput(...)` -> this.addOutput(...)
//!   - `var name Type = value` for variable declarations

const std = @import("std");
const lex_diag = @import("lex_diag.zig");
const int_literal = @import("int_literal.zig");
const types = @import("../ir/types.zig");
const operand_loc = @import("operand_loc.zig");
const loop_condition = @import("loop_condition.zig");
const constructor_writes = @import("constructor_writes.zig");
const identifier_collision = @import("identifier_collision.zig");
const builtin_arity = @import("../ir/builtin_arity.zig");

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

// F-010 diagnostics -- emitted verbatim by every tier's .runar.go parser (TS
// reference: goNoContractMessage / goMultipleContractsMessage /
// goForeignReceiverMessage in packages/runar-compiler/src/passes/01-parse-go.ts).
const go_no_contract_message = "no Rúnar contract struct found in Go source";
const go_multiple_contracts_fmt = "multiple Rúnar contract structs found in Go source: '{s}' and '{s}'; exactly one struct may embed runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract";
/// F-0274 -- every tier's .runar.go parser emits this verbatim.
const go_predeclared_shadow_fmt = "'{s}' shadows the predeclared constant '{s}'; shadowing true or false is not supported in .runar.go source, rename it";
/// F-0742 -- every tier's .runar.go parser emits this verbatim (second, first).
const go_second_base_fmt = "a second Rúnar base embedding 'runar.{s}' (after 'runar.{s}'); a contract struct embeds exactly one of runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract";
/// F-0273 -- every tier's .runar.go parser emits this verbatim.
const go_embedded_field = "embedded field in a contract struct is not supported in .runar.go source; embed exactly one of runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract, by value and under the import name runar";
/// F-0273 -- every tier's .runar.go parser emits this verbatim.
const go_pointer_base_fmt = "pointer embedding '*runar.{s}' is not supported in .runar.go source; embed the base by value: runar.{s}";
/// F-0271 / F-0278 / F-0280 -- the type of an array composite literal is checked
/// against its elements, then dropped (`array_literal` holds the elements only).
/// Every tier's .runar.go parser emits these verbatim (TS reference:
/// goArrayLiteral*Message in 01-parse-go.ts).
const go_array_literal_count_fmt = "array literal type declares length {s} but the literal lists {d}; list every element in .runar.go source (Go fills omitted elements with zero values, Rúnar does not)";
const go_array_literal_nesting_msg = "array literal nesting does not match its type; each [N] of the type needs one level of { } in the literal";
const go_array_literal_element_type_fmt = "unsupported array literal element type '{s}' in .runar.go source";
/// F-0743 -- every tier's .runar.go parser emits this verbatim.
const go_else_newline_msg = "'else' must directly follow the closing '}' of the if block on the same line in .runar.go source (Go ends the if statement at a line break or ';')";
/// F-0272 -- every tier's .runar.go parser emits this verbatim.
const go_receiver_shadow_fmt = "'{s}' shadows the method receiver '{s}' (names are compared after camelCase conversion); shadowing the receiver is not supported in .runar.go source, rename it";
const go_foreign_receiver_fmt = "method '{s}' has receiver type '{s}', not the contract type '{s}'; methods on other types are not allowed";

/// A parsed `func`: the method, the Go spelling of its name, and its receiver
/// type (`*` stripped), or null for a free function.
/// F-0187: the refusal for a contract function spelled like a
/// `runar.`-qualified call. The same sentence in all seven tiers.
const runar_qualified_capture_fmt = "Contract function '{s}' is spelled like 'runar.{s}' (ignoring case and underscores); a runar.-qualified call always names the runar package, never a contract function, so the call is ambiguous; rename the function.";

const FuncDecl = struct {
    method: MethodNode,
    go_name: []const u8,
    receiver_type: ?[]const u8,
};

/// Whether `word` is a Go keyword that leaves its statement open: every keyword
/// but `return`, `break`, `continue` and `fallthrough`.
fn leavesOpen(word: []const u8) bool {
    const words = [_][]const u8{
        "case", "chan",      "const", "default", "defer", "else",   "for",    "func",   "go",   "goto", "if",
        "import", "interface", "map",   "package", "range", "select", "struct", "switch", "type", "var",
    };
    for (words) |w| if (std.mem.eql(u8, w, word)) return true;
    return false;
}

/// F-0717: whether `tok` starts a line and continues the line above, which Go
/// has already ended (GO_LINE_BREAK).
fn continuesLineAbove(before: ?Token, tok: Token, closes: bool) bool {
    const p = before orelse return false;
    if (tok.line <= p.line) return false;
    switch (p.kind) {
        .ident => if (leavesOpen(p.text)) return false,
        .number, .string_literal, .rparen, .rbracket, .rbrace => {},
        else => return false,
    }
    return switch (tok.kind) {
        .plus, .minus, .star, .slash, .percent, .ampersand, .pipe, .caret,
        .lshift, .rshift, .amp_amp, .pipe_pipe, .eqeq, .bang_eq, .lt, .lt_eq,
        .gt, .gt_eq, .dot, .comma, .lparen, .lbracket, .lbrace, .assign,
        .colon_assign, .plus_eq, .minus_eq, .star_eq, .slash_eq, .percent_eq,
        .plus_plus, .minus_minus => true,
        .rparen, .rbracket => closes,
        else => false,
    };
}

/// The diagnostic for a `return` value on a later line, a statement on the line
/// of the `}` before it (F-0717), and `const` (F-0793) or `var (` (F-0038)
/// inside a method.
fn refusedAfter(before: ?Token, tok: Token, depth: i32) ?[]const u8 {
    const word = if (tok.kind == .ident) tok.text else "";
    if (depth > 0 and std.mem.eql(u8, word, "const")) return lex_diag.GO_LOCAL_CONST;
    const p = before orelse return null;
    const p_word = if (p.kind == .ident) p.text else "";
    if (std.mem.eql(u8, p_word, "return") and tok.line > p.line and tok.kind != .rbrace and tok.kind != .semicolon) return lex_diag.GO_RETURN_LINE_BREAK;
    if (depth > 0 and std.mem.eql(u8, p_word, "var") and tok.kind == .lparen) return lex_diag.GO_VAR_GROUP;
    if (p.kind == .rbrace and tok.line == p.line and tok.kind == .ident and !std.mem.eql(u8, word, "else")) return lex_diag.GO_GLUED_STATEMENTS;
    return null;
}

pub fn parseGo(allocator: Allocator, source: []const u8, file_name: []const u8) ParseResult {
    // DoS-bound size guard, enforced at every exported parser entry,
    // not just runPipeline's Pass 0. N-136.
    if (input_limits.sourceSizeGuardErrors(allocator, source)) |errs| {
        return .{ .contract = null, .errors = errs };
    }
    // X-0007 / X-0008: the dispatcher's lone-CR and separator refusal, here too.
    if (input_limits.loneCrGuardErrors(allocator, source)) |errs| {
        return .{ .contract = null, .errors = errs };
    }
    var parser = Parser.init(allocator, source, file_name);
    parser.directives = collectGoDirectives(allocator, source);
    const r = parser.parse();
    // F-213: an over-nested source is refused with the one shared diagnostic,
    // before anything here or downstream recurses over the tree.
    if (input_limits.nestingGuardErrors(allocator, parser.nest_error, r.contract, file_name)) |errs| {
        return .{ .contract = null, .errors = errs };
    }
    // F-011: tokenize the whole source once more so an unterminated literal
    // is reported even where the parser stopped before reaching it.
    // F-0717: and so is a line that starts by continuing the line above.
    var t = Tokenizer.init(source);
    var guard: usize = 0;
    var line_break: ?lex_diag.Pos = null;
    var refused: ?[]const u8 = null;
    var refused_at: ?lex_diag.Pos = null;
    var prev: ?Token = null;
    var depth: i32 = 0;
    // Per open `(` or `[`: is it a call's, whose missing `,` the argument
    // parser refuses.
    var calls: std.ArrayListUnmanaged(bool) = .empty;
    defer calls.deinit(allocator);
    while (guard <= source.len) : (guard += 1) {
        const tok = t.next();
        if (tok.kind == .eof) break;
        if (tok.kind == .lparen or tok.kind == .lbracket) {
            calls.append(allocator, tok.kind == .lparen and prev != null and prev.?.kind == .ident and !leavesOpen(prev.?.text)) catch {};
        }
        const closes = (tok.kind == .rparen or tok.kind == .rbracket) and !(calls.pop() orelse false) and depth > 0;
        const at: lex_diag.Pos = .{ .line = tok.line, .col = tok.col };
        if (line_break == null and continuesLineAbove(prev, tok, closes)) line_break = at;
        if (refused == null) refused_at = at;
        if (refused == null) refused = refusedAfter(prev, tok, depth);
        if (tok.kind == .lbrace) depth += 1;
        if (tok.kind == .rbrace) depth -= 1;
        prev = tok;
    }
    var errs = lex_diag.prepend(allocator, r.errors, file_name, lex_diag.UNTERMINATED_STRING_LITERAL, t.unterminated);
    errs = lex_diag.prepend(allocator, errs, file_name, lex_diag.UNTERMINATED_BLOCK_COMMENT, t.unterminated_comment);
    errs = lex_diag.prepend(allocator, errs, file_name, lex_diag.GO_LINE_BREAK, line_break);
    if (refused) |msg| errs = lex_diag.prepend(allocator, errs, file_name, msg, refused_at);
    // N-437: a string-literal escape Go refuses is refused here too.
    if (t.bad_escape) |be| {
        const msg = std.fmt.allocPrint(allocator, lex_diag.INVALID_ESCAPE_SEQUENCE_FMT, .{be.text}) catch lex_diag.UNTERMINATED_STRING_LITERAL;
        errs = lex_diag.prepend(allocator, errs, file_name, msg, be.at);
    }
    return .{ .contract = r.contract, .errors = lex_diag.prependUnexpected(allocator, errs, file_name, t.unexpected) };
}


// ============================================================================
// N-093: Go DSL directive comments
// ============================================================================

/// A Go DSL directive comment `//runar:<name> <args>` (Go's own `//go:`
/// convention: no space after `//`). `attach_line`/`attach_col` locate the
/// first token after the comment, so a directive attaches to the declaration
/// that follows it, with only comments and blank lines in between.
const GoDirective = struct {
    name: []const u8,
    args: []const u8,
    line: u32,
    col: u32,
    attach_line: u32,
    attach_col: u32,
    consumed: bool = false,
};

/// Every `//runar:` directive comment in `source`, in source order. Walks the
/// real tokenizer so a `//runar:` inside a string literal is never read as a
/// directive; each whitespace/comment gap between two tokens is re-scanned
/// for line comments (the gap holds nothing else, so the re-scan is exact).
fn collectGoDirectives(allocator: Allocator, source: []const u8) []GoDirective {
    var out: std.ArrayListUnmanaged(GoDirective) = .empty;
    var t = Tokenizer.init(source);
    var guard: usize = 0;
    while (guard <= source.len) : (guard += 1) {
        const gap_start = t.pos;
        var line = t.line;
        var col = t.col;
        t.skipWhitespaceAndComments();
        const first = out.items.len;
        var i = gap_start;
        while (i < t.pos) {
            const c = source[i];
            if (c == '/' and i + 1 < t.pos and source[i + 1] == '/') {
                const start = i;
                const start_col = col;
                while (i < t.pos and source[i] != '\n') : (i += 1) col += 1;
                var text = source[start..i];
                if (text.len > 0 and text[text.len - 1] == '\r') text = text[0 .. text.len - 1];
                const prefix = "//runar:";
                if (std.mem.startsWith(u8, text, prefix)) {
                    const body = text[prefix.len..];
                    const name_end = std.mem.indexOfAny(u8, body, " \t") orelse body.len;
                    out.append(allocator, .{
                        .name = body[0..name_end],
                        .args = body[name_end..],
                        .line = line,
                        .col = start_col,
                        .attach_line = 0,
                        .attach_col = 0,
                    }) catch {};
                }
                continue;
            }
            if (c == '/' and i + 1 < t.pos and source[i + 1] == '*') {
                i += 2;
                col += 2;
                while (i < t.pos) {
                    if (source[i] == '*' and i + 1 < t.pos and source[i + 1] == '/') {
                        i += 2;
                        col += 2;
                        break;
                    }
                    if (source[i] == '\n') {
                        line += 1;
                        col = 1;
                    } else col += 1;
                    i += 1;
                }
                continue;
            }
            if (c == '\n') {
                line += 1;
                col = 1;
            } else col += 1;
            i += 1;
        }
        for (out.items[first..]) |*d| {
            d.attach_line = t.line;
            d.attach_col = t.col;
        }
        if (t.next().kind == .eof) break;
    }
    return out.items;
}

/// N-093: the value of a contract field's struct tag, or null when the tag is
/// anything but one `runar:"..."` key.
/// Mirrors the TS reference's `/^\s*runar:"([^"]*)"\s*$/`.
fn goRunarTagValue(tag: []const u8) ?[]const u8 {
    const key = "runar:\"";
    const t = std.mem.trim(u8, tag, " \t\r\n");
    if (t.len <= key.len or !std.mem.startsWith(u8, t, key) or t[t.len - 1] != '"') return null;
    const value = t[key.len .. t.len - 1];
    return if (std.mem.indexOfScalar(u8, value, '"') == null) value else null;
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
    colon_assign, // :=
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
    backtick_string, // backtick-delimited struct tags
    ellipsis, // ...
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
    /// F-0741: the opening `/*` of a block comment still open at end of file.
    unterminated_comment: ?lex_diag.Pos = null,
    /// N-214: the first unrecognised character, if any.
    unexpected: ?lex_diag.Unexpected = null,
    /// N-437: the first string-literal escape Go refuses (its text, located
    /// at the opening quote), if any.
    bad_escape: ?struct { at: lex_diag.Pos, text: []const u8 } = null,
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
                // Multi-line comment. F-0741: one still open at end of file is
                // recorded and refused at its opening `/*`, as Go does. Go
                // block comments do not nest.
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

        // String literals: double quotes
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
            if (self.bad_escape == null) {
                if (decodeGoBody(std.heap.page_allocator, self.source[start + 1 .. content_end], null) catch null) |esc| {
                    self.bad_escape = .{ .at = .{ .line = sl, .col = sc }, .text = esc };
                }
            }
            return .{ .kind = .string_literal, .text = self.source[start + 1 .. content_end], .line = sl, .col = sc };
        }

        // Backtick-delimited struct tags: `runar:"readonly"`
        if (c == '`') {
            _ = self.advance();
            // F-011: this literal may span lines, so only end of file leaves
            // it unterminated.
            while (self.pos < self.source.len and self.source[self.pos] != '`') {
                _ = self.advance();
            }
            const content_end = self.pos;
            if (self.pos < self.source.len) {
                _ = self.advance();
            } else if (self.unterminated == null) {
                self.unterminated = .{ .line = sl, .col = sc };
            }
            return .{ .kind = .backtick_string, .text = self.source[start + 1 .. content_end], .line = sl, .col = sc };
        }

        // Numbers (decimal, hex, octal, binary)
        if (c >= '0' and c <= '9') {
            // F-026: the whole glued [0-9A-Za-z_] run is one integer literal
            // (prefix, digits, separators and any suffix), validated whole.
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

        // Operators: try multi-char first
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
            '~' => .{ .kind = .tilde, .text = t, .line = sl, .col = sc },
            '^' => .{ .kind = .caret, .text = t, .line = sl, .col = sc },
            '?' => .{ .kind = .question, .text = t, .line = sl, .col = sc },
            '.' => if (c2 == '.' and self.peekAt(1) == '.') blk: {
                _ = self.advance();
                _ = self.advance();
                break :blk .{ .kind = .ellipsis, .text = self.source[start..self.pos], .line = sl, .col = sc };
            } else .{ .kind = .dot, .text = t, .line = sl, .col = sc },
            ':' => if (c2 == '=') blk: {
                _ = self.advance();
                break :blk .{ .kind = .colon_assign, .text = self.source[start..self.pos], .line = sl, .col = sc };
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
        return (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or c == '_';
    }

    fn isIdentChar(c: u8) bool {
        return isIdentStart(c) or (c >= '0' and c <= '9');
    }

};

// ============================================================================
// Name conversion helpers
// ============================================================================

/// Convert a Go PascalCase name to camelCase.
/// "PubKeyHash" -> "pubKeyHash", "Count" -> "count", "X" -> "x"
/// Names that start with lowercase are returned unchanged.
fn goToCamelCase(allocator: Allocator, name: []const u8) []const u8 {
    if (name.len == 0) return name;
    if (name[0] >= 'a' and name[0] <= 'z') return name;
    // Already lowercase first letter
    if (!(name[0] >= 'A' and name[0] <= 'Z')) return name;
    // Allocate a copy with the first letter lowered
    const buf = allocator.alloc(u8, name.len) catch return name;
    buf[0] = name[0] + ('a' - 'A');
    if (name.len > 1) {
        @memcpy(buf[1..], name[1..]);
    }
    return buf;
}

/// Check if a Go name starts with uppercase (exported = public).
fn isExported(name: []const u8) bool {
    if (name.len == 0) return false;
    return name[0] >= 'A' and name[0] <= 'Z';
}

/// Map a Go type name to a Runar RunarType.
fn mapGoType(name: []const u8) RunarType {
    const map = std.StaticStringMap(RunarType).initComptime(.{
        .{ "Int", .bigint },
        .{ "Bigint", .bigint },
        .{ "BigintBig", .bigint },
        .{ "int64", .bigint },
        .{ "Bool", .boolean },
        .{ "bool", .boolean },
        .{ "ByteString", .byte_string },
        .{ "PubKey", .pub_key },
        .{ "Sig", .sig },
        .{ "Sha256", .sha256 },
        .{ "Sha256Digest", .sha256 },
        .{ "Ripemd160", .ripemd160 },
        .{ "Ripemd160Hash", .ripemd160 },
        .{ "Addr", .addr },
        .{ "SigHashPreimage", .sig_hash_preimage },
        .{ "RabinSig", .rabin_sig },
        .{ "RabinPubKey", .rabin_pub_key },
        .{ "Point", .point },
        .{ "P256Point", .p256_point },
        .{ "P384Point", .p384_point },
        .{ "SigHashType", .unknown },
    });
    return map.get(name) orelse .unknown;
}

/// Map a Go builtin name (PascalCase from runar.FuncName) to the Runar camelCase equivalent.
fn mapGoBuiltin(name: []const u8) []const u8 {
    const map = std.StaticStringMap([]const u8).initComptime(.{
        // the *Big peers of num2bin / bin2num. They lower to the SAME builtins as
        // Num2Bin / Bin2Num, exactly as compilers/go has always done: the suffix
        // names a different Go RUNTIME type (*big.Int, so the Go-side mock does not
        // truncate), not a different Script operation. Six tiers fell through to the
        // default rule and produced `num2BinBig` / `bin2NumBig`, names no builtin
        // registry has (R-Bigint).
        .{ "Num2BinBig", "num2bin" },
        .{ "Bin2NumBig", "bin2num" },

        // the *Big peers of abs / gcd. Same rule as Num2BinBig / Bin2NumBig above: the
        // suffix names a different Go RUNTIME type (*big.Int, so the Go-side mock does
        // not narrow at MinInt64), not a different Script operation -- OP_ABS and the
        // gcd builtin are arbitrary-width after Genesis. These were mapped in ZERO
        // tiers while `Abs(math.MinInt64)` and `Gcd(math.MinInt64, 0)` in
        // packages/runar-go panic telling the author to use them, naming the .runar.go
        // parser as the thing that lowers them.
        .{ "AbsBig", "abs" },
        .{ "GcdBig", "gcd" },
        .{ "Assert", "assert" },
        .{ "Hash160", "hash160" },
        .{ "Hash256", "hash256" },
        .{ "Sha256", "sha256" },
        .{ "Sha256Hash", "sha256" },
        .{ "Ripemd160", "ripemd160" },
        .{ "CheckSig", "checkSig" },
        .{ "CheckMultiSig", "checkMultiSig" },
        .{ "CheckPreimage", "checkPreimage" },
        .{ "VerifyRabinSig", "verifyRabinSig" },
        .{ "VerifyWOTS", "verifyWOTS" },
        .{ "VerifyWOTSPlus", "verifyWOTSPlus" },
        .{ "VerifySLHDSA_SHA2_128s", "verifySLHDSA_SHA2_128s" },
        .{ "VerifySLHDSA_SHA2_128f", "verifySLHDSA_SHA2_128f" },
        .{ "VerifySLHDSA_SHA2_192s", "verifySLHDSA_SHA2_192s" },
        .{ "VerifySLHDSA_SHA2_192f", "verifySLHDSA_SHA2_192f" },
        .{ "VerifySLHDSA_SHA2_256s", "verifySLHDSA_SHA2_256s" },
        .{ "VerifySLHDSA_SHA2_256f", "verifySLHDSA_SHA2_256f" },
        .{ "Num2Bin", "num2bin" },
        .{ "Bin2Num", "bin2num" },
        .{ "Cat", "cat" },
        .{ "Substr", "substr" },
        .{ "Len", "len" },
        .{ "ReverseBytes", "reverseBytes" },
        .{ "ExtractLocktime", "extractLocktime" },
        .{ "ExtractOutputHash", "extractOutputHash" },
        .{ "ExtractHashPrevouts", "extractHashPrevouts" },
        .{ "ExtractOutpoint", "extractOutpoint" },
        .{ "AddOutput", "addOutput" },
        .{ "AddRawOutput", "addRawOutput" },
        .{ "AddDataOutput", "addDataOutput" },
        .{ "GetStateScript", "getStateScript" },
        .{ "Safediv", "safediv" },
        .{ "Safemod", "safemod" },
        .{ "Clamp", "clamp" },
        .{ "Sign", "sign" },
        .{ "Pow", "pow" },
        .{ "MulDiv", "mulDiv" },
        .{ "PercentOf", "percentOf" },
        .{ "Sqrt", "sqrt" },
        .{ "Gcd", "gcd" },
        .{ "Divmod", "divmod" },
        .{ "Log2", "log2" },
        .{ "ToBool", "bool" },
        .{ "Abs", "abs" },
        .{ "Min", "min" },
        .{ "Max", "max" },
        .{ "Within", "within" },
        .{ "EcAdd", "ecAdd" },
        .{ "EcMul", "ecMul" },
        .{ "EcMulGen", "ecMulGen" },
        .{ "EcNegate", "ecNegate" },
        .{ "EcOnCurve", "ecOnCurve" },
        .{ "EcModReduce", "ecModReduce" },
        .{ "EcEncodeCompressed", "ecEncodeCompressed" },
        .{ "EcMakePoint", "ecMakePoint" },
        .{ "EcPointX", "ecPointX" },
        .{ "EcPointY", "ecPointY" },
        .{ "VerifyECDSAP256", "verifyECDSA_P256" },
        .{ "P256Add", "p256Add" },
        .{ "P256Mul", "p256Mul" },
        .{ "P256MulGen", "p256MulGen" },
        .{ "P256Negate", "p256Negate" },
        .{ "P256OnCurve", "p256OnCurve" },
        .{ "P256EncodeCompressed", "p256EncodeCompressed" },
        .{ "VerifyECDSAP384", "verifyECDSA_P384" },
        .{ "P384Add", "p384Add" },
        .{ "P384Mul", "p384Mul" },
        .{ "P384MulGen", "p384MulGen" },
        .{ "P384Negate", "p384Negate" },
        .{ "P384OnCurve", "p384OnCurve" },
        .{ "P384EncodeCompressed", "p384EncodeCompressed" },
        .{ "Sha256Compress", "sha256Compress" },
        .{ "Sha256Finalize", "sha256Finalize" },
        .{ "Blake3Compress", "blake3Compress" },
        .{ "Blake3Hash", "blake3Hash" },
        .{ "Left", "left" },
        .{ "Right", "right" },
        .{ "Split", "split" },
        .{ "Int2Str", "int2str" },
        .{ "ToByteString", "toByteString" },
        .{ "Pack", "pack" },
        .{ "Unpack", "unpack" },
        .{ "Bool", "bool" },
        .{ "Exit", "exit" },
        .{ "BuildChangeOutput", "buildChangeOutput" },
        .{ "ExtractVersion", "extractVersion" },
        .{ "ExtractHashSequence", "extractHashSequence" },
        .{ "ExtractInputIndex", "extractInputIndex" },
        .{ "ExtractScriptCode", "extractScriptCode" },
        .{ "ExtractAmount", "extractAmount" },
        .{ "ExtractSequence", "extractSequence" },
        .{ "ExtractOutputs", "extractOutputs" },
        .{ "ExtractSigHashType", "extractSigHashType" },
    });
    return map.get(name) orelse name;
}

/// Map a Go builtin name, falling back to camelCase conversion for names
/// without an explicit override. This mirrors the TS/Go/Rust/Python Go parsers
/// which all fall back to camelCase (e.g. `BbFieldAdd` -> `bbFieldAdd`,
/// `MerkleRootSha256` -> `merkleRootSha256`).
fn mapGoBuiltinCamel(allocator: Allocator, name: []const u8) []const u8 {
    const mapped = mapGoBuiltin(name);
    // If the static map had no override it returns the input unchanged. In
    // that case, apply the default camelCase conversion so unknown runar.*
    // builtins match the Runar naming convention used by other compilers.
    if (std.mem.eql(u8, mapped, name)) {
        return goToCamelCase(allocator, name);
    }
    return mapped;
}

/// N-437: decode the body of a Go interpreted string literal with Go's rules
/// (https://go.dev/ref/spec#String_literals): `\a \b \f \n \r \t \v \\ \"`,
/// `\xNN`, octal `\NNN` (at most 255) and `\uNNNN` / `\UNNNNNNNN` (UTF-8
/// encoded); literal text is already UTF-8. The bytes are appended to `out`
/// when given. Returns the offending escape (a slice of `body`, the backslash
/// plus the escape letter, or the whole octal run) for an escape Go refuses,
/// else null. `allocator` is only used when `out` is set.
fn decodeGoBody(allocator: Allocator, body: []const u8, out: ?*std.ArrayListUnmanaged(u8)) !?[]const u8 {
    var i: usize = 0;
    while (i < body.len) {
        const c = body[i];
        if (c != '\\') {
            if (out) |o| try o.append(allocator, c);
            i += 1;
            continue;
        }
        const e: u8 = if (i + 1 < body.len) body[i + 1] else 0;
        const simple: ?u8 = switch (e) {
            'a' => 0x07,
            'b' => 0x08,
            'f' => 0x0c,
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'v' => 0x0b,
            '\\' => '\\',
            '"' => '"',
            else => null,
        };
        if (simple) |s| {
            if (out) |o| try o.append(allocator, s);
            i += 2;
        } else if (e == 'x') {
            if (i + 4 > body.len or !std.ascii.isHex(body[i + 2]) or !std.ascii.isHex(body[i + 3])) return body[i .. i + 2];
            if (out) |o| try o.append(allocator, std.fmt.parseInt(u8, body[i + 2 .. i + 4], 16) catch unreachable);
            i += 4;
        } else if (e == 'u' or e == 'U') {
            const width: usize = if (e == 'u') 4 else 8;
            if (i + 2 + width > body.len) return body[i .. i + 2];
            var cp: u32 = 0;
            for (body[i + 2 .. i + 2 + width]) |d| {
                if (!std.ascii.isHex(d)) return body[i .. i + 2];
                cp = cp * 16 + (std.fmt.charToDigit(d, 16) catch unreachable);
            }
            if (cp > 0x10FFFF or (cp >= 0xD800 and cp <= 0xDFFF)) return body[i .. i + 2];
            if (out) |o| {
                var buf: [4]u8 = undefined;
                const n = std.unicode.utf8Encode(@intCast(cp), &buf) catch return body[i .. i + 2];
                try o.appendSlice(allocator, buf[0..n]);
            }
            i += 2 + width;
        } else if (e >= '0' and e <= '7') {
            var j = i + 1;
            while (j < body.len and j < i + 4 and body[j] >= '0' and body[j] <= '7') j += 1;
            const run = body[i + 1 .. j];
            if (run.len < 3) return body[i..j];
            const b = std.fmt.parseInt(u16, run, 8) catch unreachable;
            if (b > 0xff) return body[i..j];
            if (out) |o| try o.append(allocator, @intCast(b));
            i += 4;
        } else {
            if (i + 1 >= body.len) return body[i .. i + 1];
            return body[i .. i + 1 + lex_diag.charLen(body, i + 1)];
        }
    }
    return null;
}

/// Hex-encode `bytes`.
fn hexOfBytes(allocator: Allocator, bytes: []const u8) ![]const u8 {
    const hex = try allocator.alloc(u8, bytes.len * 2);
    const digits = "0123456789abcdef";
    for (bytes, 0..) |b, idx| {
        hex[idx * 2] = digits[(b >> 4) & 0xf];
        hex[idx * 2 + 1] = digits[b & 0xf];
    }
    return hex;
}

/// The Rúnar binary operator each `BigintBig` helper stands for.
///
/// `runar.BigintBig` is *big.Int in packages/runar-go and Go has no operator
/// overloading, so a .runar.go contract carrying arbitrary-precision values
/// spells `a === b` as `runar.BigintBigEqual(a, b)` -- and it has to emit the
/// script the operator emits. Mirrors bigintBigOpFor in
/// compilers/go/frontend/parser_gocontract.go, GO_BIGINTBIG_OPS in
/// packages/runar-compiler/src/passes/01-parse-go.ts, go_bigintbig_op in
/// compilers/rust/src/frontend/parser_gocontract.rs, _GO_BIGINTBIG_OPS in
/// compilers/python, and the eleven helpers in packages/runar-go/runar.go.
/// The rewrite lived only in compilers/go until R-Bigint, although all seven
/// tiers parse .runar.go.
fn bigintBigOp(name: []const u8) ?BinOperator {
    const map = std.StaticStringMap(BinOperator).initComptime(.{
        .{ "BigintBigLess", .lt },
        .{ "BigintBigLessEq", .lte },
        .{ "BigintBigGreater", .gt },
        .{ "BigintBigGreaterEq", .gte },
        .{ "BigintBigEqual", .eq },
        .{ "BigintBigNotEqual", .neq },
        .{ "BigintBigAdd", .add },
        .{ "BigintBigSub", .sub },
        .{ "BigintBigMul", .mul },
        .{ "BigintBigMod", .mod },
        .{ "BigintBigDiv", .div },
    });
    return map.get(name);
}

/// Check if a Go type name is a type conversion (not a function call).
/// e.g., runar.Int(0), runar.Bigint(x), runar.Bool(true) are type casts.
fn isTypeConversion(name: []const u8) bool {
    const convs = std.StaticStringMap(void).initComptime(.{
        .{ "Int", {} },
        .{ "Bigint", {} },
        .{ "BigintBig", {} },
        .{ "Bool", {} },
    });
    return convs.has(name);
}

// ============================================================================
// Parser
// ============================================================================

// ============================================================================
// N-056 — ambiguous operator precedence (mirrors 01-parse-go.ts)
// ============================================================================
//
// Go: `* / % << >> & &^` > `+ - | ^` > comparisons > `&&` > `||`. C ladder
// (this parser): MulDiv > AddSub > Shift > Comparison > Equality > BitAnd >
// BitXor > BitOr > And > Or. For `x OP1 y OP2 z` a scheme groups left iff
// prec(OP1) >= prec(OP2). The ordered (OP1 class, OP2 class) pairs on which
// the schemes disagree: 23 class pairs, 72 operator pairs. `&^` lexes as `&`
// over a prefix `^`, i.e. `&`.

const GoPrecClass = enum { mul, shift, @"and", add, @"or", xor, rel, eq, land, lor };

const go_ambiguous_precedence_pairs = [_][2]GoPrecClass{
    .{ .shift, .mul },  .{ .shift, .add },
    .{ .@"and", .mul }, .{ .@"and", .shift }, .{ .@"and", .add }, .{ .@"and", .rel }, .{ .@"and", .eq },
    .{ .add, .shift },  .{ .add, .@"and" },
    .{ .@"or", .add },  .{ .@"or", .xor },    .{ .@"or", .rel },  .{ .@"or", .eq },
    .{ .xor, .add },    .{ .xor, .rel },      .{ .xor, .eq },
    .{ .rel, .@"and" }, .{ .rel, .@"or" },    .{ .rel, .xor },
    .{ .eq, .@"and" },  .{ .eq, .@"or" },     .{ .eq, .xor },     .{ .eq, .rel },
};

fn goPrecClass(op: BinOperator) GoPrecClass {
    return switch (op) {
        .mul, .div, .mod => .mul,
        .lshift, .rshift => .shift,
        .bitand => .@"and",
        .add, .sub => .add,
        .bitor => .@"or",
        .bitxor => .xor,
        .lt, .lte, .gt, .gte => .rel,
        .eq, .neq => .eq,
        .and_op => .land,
        .or_op => .lor,
    };
}

fn isGoAmbiguousPrecedence(first: BinOperator, second: BinOperator) bool {
    const a = goPrecClass(first);
    const b = goPrecClass(second);
    for (go_ambiguous_precedence_pairs) |pair| {
        if (pair[0] == a and pair[1] == b) return true;
    }
    return false;
}

fn goSpelling(op: BinOperator) []const u8 {
    return switch (op) {
        .eq => "==",
        .neq => "!=",
        else => op.toTsString(),
    };
}

const go_ambiguous_precedence_fmt = "ambiguous operator precedence in .runar.go: `a {s} b {s} c` groups differently " ++
    "under Go precedence than in Rúnar's other surfaces; add parentheses";

const BarePending = struct { ptr: [*]const u8, len: usize, err_idx: usize };

const Parser = struct {
    allocator: Allocator,
    tokenizer: Tokenizer,
    current: Token,
    /// N-464: the argument locations of the list `parseArgList` returned
    /// last; the caller copies them onto the call node it builds, as
    /// parse_ts.zig does (N-463).
    last_arg_locs: []const ?types.SourceLocation = &.{},
    /// N-154: the token `bump` consumed last (null before the first), so a
    /// `;` can tell whether it ends a statement on the same line.
    prev: ?Token = null,
    file_name: []const u8,
    /// N-492: parenthesised-primary positions, for operand locations.
    operand_locs: operand_loc.OperandLocs(Token) = .{},
    errors: std.ArrayListUnmanaged([]const u8),
    nest: input_limits.NestingCounter = .{},
    nest_error: ?[]const u8 = null,
    /// N-448: bare string literals refused so far, withdrawable by
    /// `exemptBareLiteral` (matched by the literal's bytes pointer).
    bare_pending: std.ArrayListUnmanaged(BarePending) = .empty,
    /// N-093: every `//runar:` directive in the file, in source order.
    directives: []GoDirective = &.{},
    receiver_name: []const u8, // current method's receiver variable name (e.g. "c", "m", "self")
    contract_name: []const u8, // the contract struct name
    /// F-017: declared (spelling, Rúnar name) pairs.
    idents: identifier_collision.DeclaredIdents = .{},
    /// N-056: binary nodes that are expression operands (parenthesised
    /// groups, BigintBig rewrites) and so are atoms to the precedence check.
    go_atoms: std.AutoHashMapUnmanaged(*BinaryOp, void) = .empty,
    /// N-233: the first token of each binary node built by the precedence
    /// ladder, so the N-056 refusal is anchored where the TS reference anchors
    /// it (the ambiguous expression's leftmost operand).
    go_starts: std.AutoHashMapUnmanaged(*BinaryOp, Token) = .empty,
    /// F-0187: every `runar.<member>` expression reference, in source order.
    runar_refs: std.ArrayListUnmanaged(Token) = .empty,

    /// N-093: the flag specs of the `//runar:sighash` directives attached to
    /// the declaration whose first token is at `line`/`col` (null for a
    /// malformed one).
    fn takeSighashDirectives(self: *Parser, line: u32, col: u32) []const ?[]const u8 {
        var specs: std.ArrayListUnmanaged(?[]const u8) = .empty;
        for (self.directives) |*d| {
            if (d.attach_line != line or d.attach_col != col or !std.mem.eql(u8, d.name, "sighash")) continue;
            d.consumed = true;
            var ok = d.args.len == 0 or d.args[0] == ' ' or d.args[0] == '\t';
            for (d.args) |ch| {
                if (!(std.ascii.isAlphanumeric(ch) or ch == '_' or ch == '|' or ch == ' ' or ch == '\t')) ok = false;
            }
            specs.append(self.allocator, if (ok) d.args else null) catch {};
        }
        return specs.items;
    }

    /// F-0187: a `runar.`-qualified call never binds a contract function. In
    /// Go, `runar.X` can only be the runar package's `X`, but the parsers drop
    /// the qualifier, so a contract function spelled `X` captured the call in
    /// some tiers (`runar.PubKey(a)` next to `func PubKey`,
    /// `runar.Bn254FieldNegP` next to `func Bn254FieldNegP`) and not in
    /// others. Refuse every such pair, comparing names ignoring case and
    /// underscores. A name spelled like a built-in is left to F-0033's
    /// validator rule, which already refuses it.
    fn checkRunarQualifiedCapture(self: *Parser, funcs: []const FuncDecl) void {
        const refs = self.runar_refs.items;
        for (refs, 0..) |ref, i| {
            if (builtin_arity.isBuiltinLookalikeName(ref.text)) continue;
            var func_name: ?[]const u8 = null;
            for (funcs) |f| {
                if (builtin_arity.lookalike(f.go_name, ref.text)) {
                    func_name = f.go_name;
                    break;
                }
            }
            const name = func_name orelse continue;
            // One diagnostic per spelling.
            var repeat = false;
            for (refs[0..i]) |prev| {
                if (builtin_arity.lookalike(prev.text, ref.text)) repeat = true;
            }
            if (repeat) continue;
            const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: " ++ runar_qualified_capture_fmt, .{ self.file_name, ref.line, lex_diag.diagCol(ref.col), name, ref.text }) catch continue;
            self.errors.append(self.allocator, f) catch {};
        }
    }

    /// N-093: refuse every directive that is unknown or attached to no func.
    fn reportStrayDirectives(self: *Parser) void {
        for (self.directives) |d| {
            if (d.consumed) continue;
            const msg = if (std.mem.eql(u8, d.name, "sighash"))
                sighash_directive.LOST_SIGHASH_ERROR
            else
                sighash_directive.unknownGoDirectiveMessage(self.allocator, std.mem.concat(self.allocator, u8, &.{ d.name, d.args }) catch d.name);
            const full = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, d.line, lex_diag.diagCol(d.col), msg }) catch continue;
            self.errors.append(self.allocator, full) catch {};
        }
    }

    /// Convert a DECLARED identifier and record it for the F-017 collision
    /// rule (see identifier_collision.zig).
    fn declare(self: *Parser, raw: []const u8) []const u8 {
        return self.idents.declare(self.allocator, raw, goToCamelCase(self.allocator, raw));
    }

    /// F-0742: refuse a second recognized base embedding at its `runar` token.
    fn reportSecondBase(self: *Parser, tok: Token, first: []const u8, second: []const u8) void {
        const msg = std.fmt.allocPrint(self.allocator, go_second_base_fmt, .{ second, first }) catch return;
        const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, tok.line, lex_diag.diagCol(tok.col), msg }) catch return;
        self.errors.append(self.allocator, f) catch {};
    }

    /// F-0272: refuse, at the binding, a parameter or local whose camelCase
    /// name equals the receiver's. Selector resolution compares against one
    /// method-wide receiver name, so a selector on such a binding would
    /// otherwise be read as a contract property.
    ///
    /// F-0274: also refuses, in every func, a binding spelled `true` or
    /// `false` (predeclared constants in Go, not keywords): every later
    /// `true` / `false` would still be read as the literal.
    fn checkReceiverShadow(self: *Parser, tok: Token) void {
        if (std.mem.eql(u8, tok.text, "true") or std.mem.eql(u8, tok.text, "false")) {
            const pmsg = std.fmt.allocPrint(self.allocator, go_predeclared_shadow_fmt, .{ tok.text, tok.text }) catch return;
            const pf = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, tok.line, lex_diag.diagCol(tok.col), pmsg }) catch return;
            self.errors.append(self.allocator, pf) catch {};
        }
        const recv = self.receiver_name;
        if (recv.len == 0 or std.mem.eql(u8, recv, "_") or std.mem.eql(u8, tok.text, "_")) return;
        if (!std.mem.eql(u8, goToCamelCase(self.allocator, tok.text), goToCamelCase(self.allocator, recv))) return;
        const msg = std.fmt.allocPrint(self.allocator, go_receiver_shadow_fmt, .{ tok.text, recv }) catch return;
        const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, tok.line, lex_diag.diagCol(tok.col), msg }) catch return;
        self.errors.append(self.allocator, f) catch {};
    }

    fn init(allocator: Allocator, source: []const u8, file_name: []const u8) Parser {
        var tokenizer = Tokenizer.init(source);
        const first = tokenizer.next();
        var p: Parser = .{
            .allocator = allocator,
            .tokenizer = tokenizer,
            .current = first,
            .file_name = file_name,
            .errors = .empty,
            .receiver_name = "c",
            .contract_name = "",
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

    /// N-448: a bare non-empty string literal used as a ByteString value is
    /// refused. Natively it is ASCII text; the compiler reads it as hex. The
    /// error is recorded now and withdrawn by `exemptBareLiteral` when the
    /// literal turns out to be the argument of the explicit hex helper or the
    /// body of an `asm` call (both parse their arguments as ordinary
    /// expressions first). Exempt outright: the empty string.
    fn refuseBareLiteral(self: *Parser, tok: Token, value: []const u8) void {
        if (value.len == 0) return;
        const msg = std.fmt.allocPrint(self.allocator, lex_diag.GO_BARE_STRING_LITERAL_FMT, .{ value, value, value }) catch return;
        const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, tok.line, lex_diag.diagCol(tok.col), msg }) catch return;
        // A speculative re-parse of the same tokens must not repeat the refusal.
        for (self.errors.items) |e| if (std.mem.eql(u8, e, f)) return;
        self.errors.append(self.allocator, f) catch return;
        self.bare_pending.append(self.allocator, .{ .ptr = value.ptr, .len = value.len, .err_idx = self.errors.items.len - 1 }) catch {};
    }

    fn exemptBareLiteral(self: *Parser, e: Expression) void {
        if (e != .literal_bytes) return;
        const v = e.literal_bytes.value;
        var i: usize = 0;
        while (i < self.bare_pending.items.len) : (i += 1) {
            const it = self.bare_pending.items[i];
            if (it.ptr == v.ptr and it.len == v.len) {
                _ = self.errors.orderedRemove(it.err_idx);
                _ = self.bare_pending.orderedRemove(i);
                for (self.bare_pending.items) |*o| {
                    if (o.err_idx > it.err_idx) o.err_idx -= 1;
                }
                return;
            }
        }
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
        self.prev = prev;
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

    // ---- Top-level ----

    /// F-0274 round 2: a package-scope `const` / `var` / `type` / `func`
    /// whose name is `true` or `false` shadows the predeclared constant for
    /// the whole file, and every later `true` / `false` would still be read as
    /// the literal. The parser skips package-scope `const` / `var`, so they
    /// are found here by a token scan at brace depth 0 over a fresh
    /// tokenization of the source. Inside a `( ... )` group a spec starts at
    /// the group's first token, after `;`, and at the first token of a line
    /// when Go would have inserted a semicolon there.
    fn checkPackageScopePredeclared(self: *Parser) void {
        var toks: std.ArrayListUnmanaged(Token) = .empty;
        var tk = Tokenizer.init(self.tokenizer.source);
        var guard: usize = 0;
        while (guard <= self.tokenizer.source.len) : (guard += 1) {
            const t = tk.next();
            if (t.kind == .eof) break;
            toks.append(self.allocator, t) catch return;
        }
        const items = toks.items;
        var depth: i64 = 0;
        var i: usize = 0;
        while (i < items.len) : (i += 1) {
            const t = items[i];
            if (t.kind == .lbrace) depth += 1;
            if (t.kind == .rbrace) depth -= 1;
            if (depth != 0 or t.kind != .ident) continue;
            if (std.mem.eql(u8, t.text, "func")) {
                self.checkPredeclaredNames(items, i + 1);
            } else if (std.mem.eql(u8, t.text, "const") or std.mem.eql(u8, t.text, "var") or std.mem.eql(u8, t.text, "type")) {
                if (i + 1 < items.len and items[i + 1].kind == .lparen) {
                    var pd: usize = 1;
                    var spec_start = true;
                    var j: usize = i + 2;
                    while (j < items.len and pd > 0) : (j += 1) {
                        const u = items[j];
                        const prev = items[j - 1];
                        const ends = switch (prev.kind) {
                            .ident, .number, .string_literal, .backtick_string, .rparen, .rbracket, .rbrace => true,
                            else => false,
                        };
                        if (pd == 1 and (spec_start or (u.line > prev.line and ends))) self.checkPredeclaredNames(items, j);
                        spec_start = false;
                        switch (u.kind) {
                            .lparen => pd += 1,
                            .rparen => pd -= 1,
                            .semicolon => {
                                if (pd == 1) spec_start = true;
                            },
                            else => {},
                        }
                        i = j;
                    }
                } else {
                    self.checkPredeclaredNames(items, i + 1);
                }
            }
        }
    }

    fn checkPredeclaredNames(self: *Parser, items: []const Token, start: usize) void {
        var j = start;
        while (j < items.len and items[j].kind == .ident) {
            const n = items[j];
            if (std.mem.eql(u8, n.text, "true") or std.mem.eql(u8, n.text, "false")) {
                const msg = std.fmt.allocPrint(self.allocator, go_predeclared_shadow_fmt, .{ n.text, n.text }) catch return;
                const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, n.line, lex_diag.diagCol(n.col), msg }) catch return;
                self.errors.append(self.allocator, f) catch {};
            }
            if (j + 2 < items.len and items[j + 1].kind == .comma and items[j + 2].kind == .ident) {
                j += 2;
            } else break;
        }
    }

    fn parse(self: *Parser) ParseResult {
        self.checkPackageScopePredeclared();
        // Skip `package ...`
        self.skipPackageDecl();
        // Skip `import ...`
        self.skipImportDecl();

        var properties: std.ArrayListUnmanaged(PropertyNode) = .empty;
        var parent_class: ParentClass = .smart_contract;
        var methods: std.ArrayListUnmanaged(MethodNode) = .empty;
        var funcs: std.ArrayListUnmanaged(FuncDecl) = .empty;
        var found_struct = false;
        // N-490: the synthesized constructor is anchored at the contract's
        // `struct` keyword, not a fake 1:0.
        var ctor_loc: types.SourceLocation = .{ .file = self.file_name, .line = 1, .column = 1 };

        // Parse top-level declarations: type struct, func
        while (self.current.kind != .eof) {
            if (self.checkIdent("type")) {
                const result = self.parseTypeDecl();
                if (result.found) {
                    if (found_struct) {
                        // F-010: exactly one contract struct; never merged.
                        self.addErrorFmt(go_multiple_contracts_fmt, .{ self.contract_name, result.name });
                        continue;
                    }
                    found_struct = true;
                    ctor_loc = result.struct_loc;
                    self.contract_name = result.name;
                    parent_class = result.parent_class;
                    for (result.properties) |p| {
                        properties.append(self.allocator, p) catch {};
                    }
                }
            } else if (self.checkIdent("func")) {
                if (self.parseFuncDecl()) |f| {
                    funcs.append(self.allocator, f) catch {};
                }
            } else if (self.checkIdent("const") or self.checkIdent("var")) {
                self.skipIgnoredDecl(self.bump());
            } else if (self.current.kind == .semicolon) {
                _ = self.bump();
            } else {
                self.refuseNonDeclaration();
            }
        }
        self.reportStrayDirectives();
        self.checkRunarQualifiedCapture(funcs.items);

        if (!found_struct) {
            self.addError(go_no_contract_message);
            return .{ .contract = null, .errors = self.errors.items };
        }

        // F-010: a method whose receiver (value or pointer) is not the
        // contract type is refused -- checked once the whole file is read, so
        // a method declared before the contract struct is judged the same way.
        for (funcs.items) |f| {
            if (f.receiver_type) |recv_type| {
                if (!std.mem.eql(u8, recv_type, self.contract_name)) {
                    const msg = std.fmt.allocPrint(self.allocator, go_foreign_receiver_fmt, .{ f.go_name, recv_type, self.contract_name }) catch continue;
                    const loc = f.method.source_loc orelse self.currentSourceLoc();
                    const full = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, loc.line, lex_diag.diagCol(loc.column), msg }) catch continue;
                    self.errors.append(self.allocator, full) catch {};
                    continue;
                }
            } else if (std.mem.eql(u8, f.go_name, "init") or std.mem.eql(u8, f.go_name, "main")) {
                // N-018: a free `init`/`main` is not an ordinary private
                // helper. Real Go reserves both names for the package
                // initializer / entry point, which can never be called as a
                // function.
                continue;
            }
            if (std.mem.eql(u8, f.method.name, "init") and !std.mem.eql(u8, f.go_name, "init") and f.method.params.len == 0) {
                self.addErrorAtLoc(f.method.source_loc orelse self.currentSourceLoc(), constructor_writes.INIT_EXPORTED_MESSAGE);
                continue;
            }
            methods.append(self.allocator, f.method) catch {};
        }

        // Process init() method: extract property initializers
        var final_methods: std.ArrayListUnmanaged(MethodNode) = .empty;
        for (methods.items) |m| {
            if (std.mem.eql(u8, m.name, "init") and m.params.len == 0) {
                // Extract property assignments as initializers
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

        // Build auto-generated constructor from non-initialized properties
        var uninit_props: std.ArrayListUnmanaged(PropertyNode) = .empty;
        for (properties.items) |prop| {
            if (prop.initializer == null) {
                uninit_props.append(self.allocator, prop) catch {};
            }
        }

        var ctor_params = self.allocator.alloc(ParamNode, uninit_props.items.len) catch return .{ .contract = null, .errors = self.errors.items };
        var super_args = self.allocator.alloc(Expression, uninit_props.items.len) catch return .{ .contract = null, .errors = self.errors.items };
        var assignments = self.allocator.alloc(AssignmentNode, uninit_props.items.len) catch return .{ .contract = null, .errors = self.errors.items };

        for (uninit_props.items, 0..) |prop, i| {
            ctor_params[i] = .{
                .name = prop.name,
                .type_info = prop.type_info,
                .type_name = types.runarTypeToString(prop.type_info),
            };
            super_args[i] = .{ .identifier = prop.name };
            assignments[i] = .{ .target = prop.name, .value = .{ .identifier = prop.name } };
        }

        const constructor = ConstructorNode{
            .params = ctor_params,
            .super_args = super_args,
            .assignments = assignments,
            .super_loc = ctor_loc,
        };

        if (self.idents.message(self.allocator)) |m| self.errors.append(self.allocator, m) catch {};
        return .{
            .contract = ContractNode{
                .name = self.contract_name,
                .parent_class = parent_class,
                .properties = properties.items,
                .constructor = constructor,
                .methods = final_methods.items,
            },
            .errors = self.errors.items,
        };
    }

    // ---- Package & Import ----

    fn skipPackageDecl(self: *Parser) void {
        if (!self.checkIdent("package")) return;
        _ = self.bump(); // consume 'package'
        // Consume package name
        if (self.current.kind == .ident) _ = self.bump();
        while (self.current.kind == .semicolon) _ = self.bump();
    }

    fn skipImportDecl(self: *Parser) void {
        while (self.checkIdent("import")) {
            _ = self.bump(); // consume 'import'
            if (self.current.kind == .string_literal) {
                _ = self.bump(); // consume "runar" or path
            } else if (self.current.kind == .lparen) {
                // import ( "runar" )
                _ = self.bump(); // consume '('
                while (self.current.kind != .rparen and self.current.kind != .eof) {
                    _ = self.bump();
                }
                if (self.current.kind == .rparen) _ = self.bump();
            } else if (self.current.kind == .ident or self.current.kind == .dot) {
                // import alias "path"
                _ = self.bump(); // alias
                if (self.current.kind == .string_literal) _ = self.bump();
            }
            while (self.current.kind == .semicolon) _ = self.bump();
        }
    }

    // ---- Type declaration (struct) ----

    const TypeDeclResult = struct {
        found: bool,
        name: []const u8,
        parent_class: ParentClass,
        properties: []PropertyNode,
        /// N-490: the `struct` keyword, where the synthesized constructor is anchored.
        struct_loc: types.SourceLocation = .{ .file = "", .line = 0, .column = 0 },
    };

    /// F-0273: the base at `*runar.<base>`, or null. Looks ahead on a copy of
    /// the tokenizer.
    fn pointerBase(self: *const Parser) ?[]const u8 {
        if (self.current.kind != .star) return null;
        var ahead = self.tokenizer;
        const pkg = ahead.next();
        if (pkg.kind != .ident or !std.mem.eql(u8, pkg.text, "runar")) return null;
        if (ahead.next().kind != .dot) return null;
        const base = ahead.next();
        if (base.kind != .ident) return null;
        for ([_][]const u8{ "SmartContract", "StatefulSmartContract", "UnsafeSmartContract" }) |b| {
            if (std.mem.eql(u8, base.text, b)) return b;
        }
        return null;
    }

    /// Whether Go puts a `;` at the line break before `toks[i]`.
    fn breaksAt(toks: []const Token, i: usize) bool {
        if (toks[i].line <= toks[i - 1].line) return false;
        return switch (toks[i - 1].kind) {
            .ident, .number, .string_literal, .backtick_string, .rparen, .rbracket, .rbrace => true,
            else => false,
        };
    }

    fn endsFieldAt(toks: []const Token, i: usize) bool {
        return switch (toks[i].kind) {
            .eof, .semicolon, .rbrace, .string_literal, .backtick_string => true,
            else => breaksAt(toks, i),
        };
    }

    fn isBaseAt(toks: []const Token, i: usize) bool {
        if (i + 2 >= toks.len or toks[i].kind != .ident or !std.mem.eql(u8, toks[i].text, "runar")) return false;
        if (toks[i + 1].kind != .dot or toks[i + 2].kind != .ident) return false;
        for ([_][]const u8{ "SmartContract", "StatefulSmartContract", "UnsafeSmartContract" }) |b| {
            if (std.mem.eql(u8, toks[i + 2].text, b)) return true;
        }
        return false;
    }

    /// F-0273: refuse every embedded field of a contract struct that is not
    /// exactly `runar.<Base>` by value. A stateful base under a second import
    /// name compiled as a stateless contract. The parser is at the first token
    /// of the body and does not move: the body is read on a copy of the
    /// tokenizer. A struct without a base is left alone: it is not the contract
    /// (F-010).
    fn refuseOtherEmbeds(self: *Parser) void {
        var body: std.ArrayListUnmanaged(Token) = .empty;
        var ahead = self.tokenizer;
        var t = self.current;
        var nesting: usize = 0;
        while (t.kind != .eof) : (t = ahead.next()) {
            if (t.kind == .lbrace) nesting += 1;
            if (t.kind == .rbrace) {
                if (nesting == 0) break;
                nesting -= 1;
            }
            body.append(self.allocator, t) catch return;
        }
        // The list always ends in an `eof`, which no scan below passes.
        t.kind = .eof;
        body.append(self.allocator, t) catch return;
        const toks = body.items;

        var refused: std.ArrayListUnmanaged(Token) = .empty;
        var has_base = false;
        var i: usize = 0;
        while (toks[i].kind != .rbrace and toks[i].kind != .eof) {
            if (toks[i].kind == .semicolon) {
                i += 1;
                continue;
            }
            var embedded = true; // or no field at all
            if (toks[i].kind == .string_literal or toks[i].kind == .backtick_string) {
                embedded = false; // the tag of an embedded base
            } else if (toks[i].kind == .star and isBaseAt(toks, i + 1)) {
                has_base = true;
                embedded = false; // go_pointer_base_fmt
            } else if (toks[i].kind == .ident and toks[i + 1].kind == .dot) {
                const base = isBaseAt(toks, i);
                has_base = has_base or base;
                embedded = !base or !endsFieldAt(toks, i + 3);
            } else if (toks[i].kind == .ident) {
                // `Name[int]` is embedded, `Name [2]int` is not.
                var end = i + 1;
                if (toks[end].kind == .lbracket and !breaksAt(toks, end)) {
                    while (toks[end].kind != .rbracket and toks[end].kind != .rbrace and toks[end].kind != .eof) end += 1;
                    if (toks[end].kind == .rbracket) end += 1;
                }
                embedded = endsFieldAt(toks, end);
            }
            if (embedded) refused.append(self.allocator, toks[i]) catch return;
            var depth: i64 = 0;
            while (toks[i].kind != .eof) {
                if (embedded and isBaseAt(toks, i)) has_base = true; // `(runar.<Base>)`
                switch (toks[i].kind) {
                    .lparen, .lbracket, .lbrace => depth += 1,
                    .rparen, .rbracket, .rbrace => depth -= 1,
                    else => {},
                }
                i += 1;
                if (depth > 0) continue;
                if (toks[i].kind == .semicolon or toks[i].kind == .rbrace or toks[i].kind == .eof or breaksAt(toks, i)) break;
            }
        }
        if (!has_base) return;
        for (refused.items) |r| {
            const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, r.line, lex_diag.diagCol(r.col), go_embedded_field }) catch return;
            self.errors.append(self.allocator, f) catch {};
        }
    }

    fn parseTypeDecl(self: *Parser) TypeDeclResult {
        const empty = TypeDeclResult{ .found = false, .name = "", .parent_class = .smart_contract, .properties = &.{} };

        const type_tok = self.bump(); // consume 'type'

        if (self.current.kind == .lparen) {
            self.skipIgnoredDecl(type_tok);
            return empty;
        }
        if (self.current.kind != .ident) {
            self.addError("expected type name after 'type'");
            return empty;
        }
        const name_tok = self.bump();

        if (!self.checkIdent("struct")) {
            // Not a struct declaration; skip to end
            self.skipIgnoredDecl(type_tok);
            return empty;
        }
        const struct_loc = self.tokenSourceLoc(self.bump()); // consume 'struct'

        if (self.expect(.lbrace) == null) return empty;
        self.refuseOtherEmbeds();

        var parent_class: ParentClass = .smart_contract;
        var found_parent = false;
        // F-0742: the first recognized base embedding, to refuse a second one.
        var first_base: ?[]const u8 = null;
        var properties: std.ArrayListUnmanaged(PropertyNode) = .empty;

        // Parse struct fields
        while (self.current.kind != .rbrace and self.current.kind != .eof) {
            // F-0256: an unclosed struct must not take the next method with it.
            if (self.startsFuncDecl()) {
                self.refuseUnfinishedDecl(type_tok);
                return empty;
            }
            // Check for embedded parent class: runar.SmartContract or runar.StatefulSmartContract
            if (self.checkIdent("runar") and self.tokenizer.peek() == '.') {
                const embed_tok = self.bump(); // consume 'runar'
                _ = self.expect(.dot); // consume '.'
                if (self.current.kind == .ident) {
                    const parent_name = self.bump().text;
                    if (std.mem.eql(u8, parent_name, "SmartContract") or
                        std.mem.eql(u8, parent_name, "StatefulSmartContract") or
                        std.mem.eql(u8, parent_name, "UnsafeSmartContract"))
                    {
                        if (first_base) |first| {
                            self.reportSecondBase(embed_tok, first, parent_name);
                        } else first_base = parent_name;
                    }
                    if (std.mem.eql(u8, parent_name, "SmartContract")) {
                        parent_class = .smart_contract;
                        found_parent = true;
                    } else if (std.mem.eql(u8, parent_name, "StatefulSmartContract")) {
                        parent_class = .stateful_smart_contract;
                        found_parent = true;
                    } else if (std.mem.eql(u8, parent_name, "UnsafeSmartContract")) {
                        parent_class = .unsafe_smart_contract;
                        found_parent = true;
                    }
                }
                continue;
            }

            // F-0273: a pointer embedding of a base is refused, not read as the
            // base with its `*` skipped. It counts as the base from here on, so
            // the refusal is the only diagnostic for it.
            if (self.pointerBase()) |base| {
                self.addErrorFmt(go_pointer_base_fmt, .{ base, base });
                parent_class = if (std.mem.eql(u8, base, "SmartContract"))
                    .smart_contract
                else if (std.mem.eql(u8, base, "StatefulSmartContract"))
                    .stateful_smart_contract
                else
                    .unsafe_smart_contract;
                found_parent = true;
                for (0..4) |_| _ = self.bump();
                continue;
            }

            // Parse property: FieldName Type [`runar:"readonly"`]
            if (self.current.kind != .ident) {
                _ = self.bump();
                continue;
            }

            const field_name_tok = self.bump();
            const field_name = self.declare(field_name_tok.text);

            // Parse type — captures FixedArray shape so `expand_fixed_arrays.zig`
            // can see the property after typecheck. Mirrors parse_zig.zig and
            // parse_python.zig.
            const parsed_type = self.parseGoFieldType();

            // Check for struct tag. The `runar` key holds comma-separated
            // options (N-093): `readonly`, and `embedAlways` — the native
            // spelling of the `@embedAlways` directive — in any order.
            var is_readonly = false;
            var embed_always = false;
            // F-0425: any other tag is refused. A misspelled key or option
            // used to be dropped, which made the field mutable state.
            if (self.current.kind == .string_literal) {
                // F-0425: a double-quoted tag is refused: the compilers read it differently.
                self.addError("unsupported struct tag: a contract field's tag must be written in backquotes");
                _ = self.bump();
            } else if (self.current.kind == .backtick_string) {
                const tag = self.current.text;
                var known = false;
                if (goRunarTagValue(tag)) |value| {
                    known = true;
                    // `runar:""` spells a mutable field.
                    const no_options = std.mem.trim(u8, value, " \t\r\n").len == 0;
                    var opts = std.mem.splitScalar(u8, value, ',');
                    while (opts.next()) |raw_opt| {
                        const opt = std.mem.trim(u8, raw_opt, " \t\r\n");
                        if (std.mem.eql(u8, opt, "readonly")) {
                            is_readonly = true;
                        } else if (std.mem.eql(u8, opt, "embedAlways")) {
                            embed_always = true;
                        } else if (!no_options) {
                            known = false;
                        }
                    }
                }
                if (!known) self.addErrorFmt("unsupported struct tag `{s}` (expected runar:\"readonly\", runar:\"embedAlways\" or both in one tag)", .{tag});
                _ = self.bump();
            }

            // For SmartContract (and UnsafeSmartContract), all properties are readonly
            const readonly = if (parent_class == .smart_contract or parent_class == .unsafe_smart_contract) true else is_readonly;

            properties.append(self.allocator, .{
                .name = field_name,
                .type_info = parsed_type.type_info,
                .readonly = readonly,
                .embed_always = embed_always,
                // N-109: spelled type name + field-name token, for the
                // validator's unsupported-type diagnostic. Diagnostics only.
                .type_name = parsed_type.type_name,
                .source_loc = self.tokenSourceLoc(field_name_tok),
                .fixed_array_length = parsed_type.fixed_array_length,
                .fixed_array_element = parsed_type.fixed_array_element,
                .fixed_array_nested_length = parsed_type.fixed_array_nested_length,
                .fixed_array_leaf = parsed_type.fixed_array_leaf,
                .fixed_array_deeper_lengths = parsed_type.fixed_array_deeper_lengths,
                .fixed_array_depth = parsed_type.fixed_array_depth,
            }) catch {};
        }

        _ = self.expect(.rbrace);

        // F-010: a struct that embeds no runar base is not the contract and
        // is ignored (a method on it is what gets refused, in parse()).
        if (!found_parent) return empty;

        return .{
            .found = true,
            .name = name_tok.text,
            .parent_class = parent_class,
            .properties = properties.items,
            .struct_loc = struct_loc,
        };
    }

    /// F-0256: consume the rest of one package-scope `const` / `var` /
    /// non-contract `type` declaration (`first` is its keyword), up to a `;`
    /// or a line break where Go inserts one. A declaration that starts inside
    /// it means that it is unfinished: that is refused, or the declaration
    /// would vanish with it.
    fn skipIgnoredDecl(self: *Parser, first: Token) void {
        var prev: ?Token = null; // null at the keyword
        var depth: usize = 0;
        while (true) {
            const t = self.current;
            const complete = if (prev) |p| switch (p.kind) {
                .ident, .number, .string_literal, .backtick_string, .rparen, .rbracket, .rbrace => true,
                else => false,
            } else false;
            if (depth == 0 and complete and t.line > prev.?.line) return;
            const closes = t.kind == .rparen or t.kind == .rbracket or t.kind == .rbrace;
            if (t.kind == .eof or (depth == 0 and (closes or t.kind == .semicolon))) {
                if (depth > 0 or !complete) self.refuseUnfinishedDecl(first);
                return;
            }
            if (self.startsFuncDecl() or (depth == 0 and (self.checkIdent("type") or self.checkIdent("const") or
                self.checkIdent("var") or self.checkIdent("import") or self.checkIdent("package"))))
            {
                self.refuseUnfinishedDecl(first);
                return;
            }
            if (t.kind == .lparen or t.kind == .lbracket or t.kind == .lbrace) {
                depth += 1;
            } else if (closes) depth -= 1;
            prev = self.bump();
        }
    }

    /// F-0256: at `func Name` or `func (...) Name(`, which only a declaration
    /// has. Looks ahead on a copy of the tokenizer.
    fn startsFuncDecl(self: *const Parser) bool {
        if (!self.checkIdent("func")) return false;
        var ahead = self.tokenizer;
        var t = ahead.next();
        if (t.kind != .lparen) return t.kind == .ident;
        var depth: usize = 1;
        while (depth > 0) {
            t = ahead.next();
            switch (t.kind) {
                .eof => return false,
                .lparen => depth += 1,
                .rparen => depth -= 1,
                else => {},
            }
        }
        return ahead.next().kind == .ident and ahead.next().kind == .lparen;
    }

    fn refuseUnfinishedDecl(self: *Parser, first: Token) void {
        const found = if (self.current.kind == .eof) "end of file" else self.current.text;
        self.addErrorFmt("unexpected {s} in the {s} declaration at line {d}", .{ found, first.text, first.line });
    }

    /// F-0256: the current token begins no top-level declaration. Report it,
    /// as go/parser does, and resume at the next one. It used to be skipped,
    /// so a stray `}` ended a method early and the statements after it, a
    /// signature check included, vanished.
    fn refuseNonDeclaration(self: *Parser) void {
        self.addErrorFmt("expected declaration, found {s}", .{self.current.text});
        _ = self.bump();
        while (self.current.kind != .eof and !self.checkIdent("func") and !self.checkIdent("type") and
            !self.checkIdent("const") and !self.checkIdent("var")) _ = self.bump();
    }

    fn skipToEndOfDecl(self: *Parser) void {
        var depth: i32 = 0;
        while (self.current.kind != .eof) {
            if (self.current.kind == .lbrace) {
                depth += 1;
                _ = self.bump();
            } else if (self.current.kind == .rbrace) {
                if (depth <= 0) return;
                depth -= 1;
                _ = self.bump();
                if (depth == 0) return;
            } else {
                _ = self.bump();
            }
        }
    }

    // ---- Go Type parsing ----

    const ParsedGoType = struct {
        type_info: RunarType,
        /// The type name as the author spelled it (`runar.PubKey` spells as
        /// `PubKey`, `[N]T` as `FixedArray`). Diagnostics only — N-109.
        type_name: []const u8 = "",
        fixed_array_length: u32 = 0,
        fixed_array_element: RunarType = .unknown,
        fixed_array_nested_length: u32 = 0,
        /// D12 FE-F1: leaf type of a nested array (see PropertyNode).
        fixed_array_leaf: RunarType = .unknown,
        fixed_array_deeper_lengths: []const u32 = &.{},
        /// F-0034: FixedArray nesting depth (see PropertyNode).
        fixed_array_depth: u32 = 0,
    };

    /// Parse a Go field type, capturing FixedArray shape on outer + nested
    /// `[N]T` arrays. Mirrors `parseFieldTypeNode` in parse_zig.zig.
    fn parseGoFieldType(self: *Parser) ParsedGoType {
        // Fixed-length array: [N]T (recursive for [M][N]T)
        if (self.current.kind == .lbracket) {
            _ = self.bump(); // consume '['
            if (self.current.kind == .rbracket) {
                // N-338: `[]byte` is not a documented Go-surface spelling
                // (docs/formats/go.md); it stays unresolved so the validator refuses it.
                _ = self.bump(); // consume ']'
                if (self.checkIdent("byte")) {
                    _ = self.bump();
                    return .{ .type_info = .unknown, .type_name = "[]byte" };
                }
                return .{ .type_info = .unknown };
            }
            if (self.current.kind != .number) {
                self.addError("FixedArray length must be a positive integer literal");
                while (self.current.kind != .rbracket and self.current.kind != .eof) _ = self.bump();
                if (self.current.kind == .rbracket) _ = self.bump();
                return .{ .type_info = .unknown };
            }
            const size_tok = self.bump();
            const size = std.fmt.parseInt(u32, size_tok.text, 10) catch 0;
            _ = self.expect(.rbracket);
            const inner = self.nestedValue(ParsedGoType, .{ .type_info = .unknown }, Parser.parseGoFieldType, .{});
            // Outer FixedArray: track its length and element type. If the
            // element is itself a FixedArray, fold its length into
            // fixed_array_nested_length so expand_fixed_arrays sees the full
            // shape (matches parse_zig / parse_python behaviour).
            //
            // Note: when the element is a nested FixedArray, fixed_array_element
            // stays as `.fixed_array` (NOT the inner element type), matching
            // parse_zig.zig's `typeNodeToRunarType` behaviour. expand_fixed_arrays
            // checks `element == .fixed_array && nested_length > 0` to know it
            // needs to recursively expand into a 2-D synthetic grid.
            var nested: u32 = 0;
            var leaf: RunarType = .unknown;
            var deeper: []const u32 = &.{};
            if (inner.type_info == .fixed_array) {
                nested = inner.fixed_array_length;
                leaf = inner.fixed_array_element;
                // F-0210: three or more levels.
                if (inner.fixed_array_element == .fixed_array) {
                    leaf = inner.fixed_array_leaf;
                    deeper = types.prependDeeperLength(self.allocator, inner.fixed_array_nested_length, inner.fixed_array_deeper_lengths);
                }
            }
            return .{
                .type_info = .fixed_array,
                .type_name = "FixedArray",
                .fixed_array_length = size,
                .fixed_array_element = inner.type_info,
                .fixed_array_nested_length = nested,
                .fixed_array_leaf = leaf,
                .fixed_array_deeper_lengths = deeper,
                .fixed_array_depth = 1 + inner.fixed_array_depth,
            };
        }

        var spelled: []const u8 = "";
        const info = self.parseGoTypeNamed(&spelled);
        return .{ .type_info = info, .type_name = spelled };
    }

    /// `parseGoType`, additionally reporting the type name as the author
    /// spelled it. `parseGoType` collapses every unrecognised name to
    /// `.unknown`, so the name is the only thing a diagnostic can quote back
    /// (N-109). Left empty on the shapes that have no single spelled name.
    fn parseGoTypeNamed(self: *Parser, out_name: *[]const u8) RunarType {
        // runar.TypeName
        if (self.checkIdent("runar") and self.tokenizer.peek() == '.') {
            _ = self.bump(); // consume 'runar'
            _ = self.expect(.dot); // consume '.'
            if (self.current.kind == .ident) {
                const type_name = self.bump().text;
                out_name.* = type_name;
                return mapGoType(type_name);
            }
            return .unknown;
        }

        // N-338: `[]byte` is not a documented Go-surface spelling; it stays unresolved.
        if (self.current.kind == .lbracket) {
            _ = self.bump(); // consume '['
            if (self.current.kind == .rbracket) {
                _ = self.bump(); // consume ']'
                if (self.checkIdent("byte")) {
                    _ = self.bump();
                    out_name.* = "[]byte";
                    return .unknown;
                }
            } else {
                // Fixed-length array nested via parseGoType (legacy path) -- skip
                while (self.current.kind != .rbracket and self.current.kind != .eof) _ = self.bump();
                if (self.current.kind == .rbracket) _ = self.bump();
                if (self.current.kind == .ident) _ = self.bump();
            }
            return .unknown;
        }

        // Plain type name: int64, bool, etc.
        if (self.current.kind == .ident) {
            const type_name = self.bump().text;
            out_name.* = type_name;
            if (std.mem.eql(u8, type_name, "int64")) return .bigint;
            if (std.mem.eql(u8, type_name, "bool")) return .boolean;
            return mapGoType(type_name);
        }

        // Star pointer: *Type (skip the star, parse the type)
        if (self.current.kind == .star) {
            _ = self.bump();
            return self.nestedValue(RunarType, .unknown, Parser.parseGoTypeNamed, .{out_name});
        }

        return .unknown;
    }

    // ---- Function declarations ----

    /// Parse one `func` declaration. `receiver_type` is the receiver's type
    /// name (`*` stripped) or null for a free function; parse() checks it
    /// against the contract struct once the whole file is read (F-010).
    fn parseFuncDecl(self: *Parser) ?FuncDecl {
        // N-093: the `//runar:sighash` directives directly above this func.
        const func_line = self.current.line;
        const func_col = self.current.col;
        _ = self.bump(); // consume 'func'

        // Check for receiver: (c *Type)
        var has_receiver = false;
        var receiver_type: ?[]const u8 = null;
        // F-0272: no receiver until one is read. The name used to carry over
        // from the previous func (initially "c"), so a free function's
        // parameter or local could be taken for the receiver.
        self.receiver_name = "";
        if (self.current.kind == .lparen) {
            // This is a method with a receiver
            _ = self.bump(); // consume '('

            // Receiver variable name
            if (self.current.kind == .ident) {
                self.receiver_name = self.bump().text;
            }

            // *Type
            if (self.current.kind == .star) {
                _ = self.bump(); // consume '*'
            }
            receiver_type = "";
            if (self.current.kind == .ident) {
                receiver_type = self.bump().text;
            } else if (self.current.kind == .rparen) {
                // Unnamed receiver `(Type)`: the only identifier is the
                // type. N-018: real Go forbids referencing it in the method
                // body at all, so it must not default to "c" -- that wrongly
                // turned a same-spelled parameter into a self-reference.
                receiver_type = self.receiver_name;
                self.receiver_name = "";
            }
            _ = self.expect(.rparen);
            has_receiver = true;
        }

        // Method/function name
        if (self.current.kind != .ident) {
            self.addError("expected function name");
            self.skipToEndOfDecl();
            return null;
        }
        const name_tok = self.bump();
        const raw_name = name_tok.text;
        const method_loc = self.tokenSourceLoc(name_tok);
        const method_name = self.declare(raw_name);
        const is_public = isExported(raw_name);

        // Parse parameters
        const params = self.parseGoParams();

        // Skip optional return type (anything before '{'); N-331 refuses an
        // unknown name in it.
        // D12 FE-F4: the declared type is kept on the method.
        const declared_return = self.checkReturnType(method_name, is_public and has_receiver);
        self.skipReturnType();

        // Parse body
        const body = self.parseBlock();

        // Standalone function: a private helper. F-010: exported ones too,
        // exactly as in the TS reference.
        const final_public = has_receiver and is_public;
        var sighash_type: ?i32 = null;
        if (sighash_directive.resolveNativeSighash(self.allocator, method_name, final_public, self.takeSighashDirectives(func_line, func_col))) |r| switch (r) {
            .value => |v| sighash_type = v,
            .err => |e| {
                const full = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, method_loc.line, lex_diag.diagCol(method_loc.column), e }) catch e;
                self.errors.append(self.allocator, full) catch {};
            },
        };

        if (!has_receiver) {
            self.receiver_name = "";
            return .{ .method = .{ .name = method_name, .is_public = false, .params = params, .body = body, .sighash_type = sighash_type, .source_loc = method_loc, .return_type = declared_return }, .go_name = raw_name, .receiver_type = null };
        }

        return .{ .method = .{ .name = method_name, .is_public = is_public, .params = params, .body = body, .sighash_type = sighash_type, .source_loc = method_loc, .return_type = declared_return }, .go_name = raw_name, .receiver_type = receiver_type };
    }

    fn parseGoParams(self: *Parser) []ParamNode {
        if (self.expect(.lparen) == null) return &.{};
        var params: std.ArrayListUnmanaged(ParamNode) = .empty;

        while (self.current.kind != .rparen and self.current.kind != .eof) {
            // Go parameter syntax: name Type  or  name1, name2 Type
            // Collect names first
            var names: std.ArrayListUnmanaged([]const u8) = .empty;

            while (self.current.kind == .ident) {
                const name_tok = self.bump();
                self.checkReceiverShadow(name_tok);
                names.append(self.allocator, name_tok.text) catch {};

                if (self.current.kind == .comma) {
                    // Check if next is another name followed by a type, or if this comma
                    // separates parameters with different types
                    // In Go: `a, b Type` means both have Type
                    // Peek ahead to see if after the comma we have: ident (Type) or ident ident/runar (another name)
                    const saved_pos = self.tokenizer.pos;
                    const saved_line = self.tokenizer.line;
                    const saved_col = self.tokenizer.col;
                    const saved_current = self.current;

                    _ = self.bump(); // consume ','

                    // Check if next is name followed by type or just a type
                    if (self.current.kind == .ident) {
                        // Save state to look further ahead
                        const next_tok = self.current;
                        const next_pos = self.tokenizer.pos;
                        const next_line = self.tokenizer.line;
                        const next_col = self.tokenizer.col;

                        _ = self.bump(); // consume the next ident

                        // After consuming `, name`, decide whether `name` is a fresh
                        // parameter name (more names follow before the type) or actually
                        // the parameter type (e.g. `a, T` shorthand is invalid Go but the
                        // common shape is `name1, name2, ..., nameN Type`).
                        //
                        // Cases that mean `name` was another *parameter name*:
                        //   - next is `,`     → another `, name` group follows
                        //   - next is `ident` → a type token (runar/T/...) — name had
                        //     no inline type, and the type for this whole run is what we
                        //     are looking at right now. So `name` was a name.
                        //   - next is `[` `*` `.` → array/pointer/qualified type
                        //
                        // Case that means `name` was actually the type (we should stop):
                        //   - next is `)` → end of params, and the previous name's type
                        //     was inlined as `name1 Type`. Restore.
                        if (self.current.kind == .comma or
                            self.current.kind == .ident or
                            self.current.kind == .lbracket or
                            self.current.kind == .star or
                            self.current.kind == .dot)
                        {
                            // next_tok is another parameter name, restore to after comma
                            self.tokenizer.pos = next_pos;
                            self.tokenizer.line = next_line;
                            self.tokenizer.col = next_col;
                            self.current = next_tok;
                            continue; // collect more names
                        } else {
                            // next_tok was actually a type -- restore fully
                            self.tokenizer.pos = saved_pos;
                            self.tokenizer.line = saved_line;
                            self.tokenizer.col = saved_col;
                            self.current = saved_current;
                            break;
                        }
                    } else {
                        // Not an ident after comma -- restore
                        self.tokenizer.pos = saved_pos;
                        self.tokenizer.line = saved_line;
                        self.tokenizer.col = saved_col;
                        self.current = saved_current;
                        break;
                    }
                } else {
                    break;
                }
            }

            // Now parse the type
            var param_spelled: []const u8 = "";
            const param_type = self.parseGoTypeNamed(&param_spelled);

            // Create params for all collected names
            for (names.items) |name| {
                const camel = self.declare(name);
                params.append(self.allocator, .{
                    .name = camel,
                    .type_info = param_type,
                    .type_name = types.runarTypeToString(param_type),
                    .spelled_type = types.spelledIfUnknown(param_type, param_spelled),
                }) catch {};
            }

            // Consume comma between parameter groups
            if (self.current.kind == .comma) {
                _ = self.bump();
            } else {
                break;
            }
        }

        _ = self.expect(.rparen);
        return params.items;
    }

    /// N-331: a single (unparenthesised) result type that is not a Rúnar type
    /// is refused where it is spelled. D12 FE-F4: returns the declared type
    /// (null for none, a parenthesised list, or an unknown name).
    /// A parenthesised result list is left to `skipReturnType`.
    /// N-332: a PUBLIC method (`is_public`) may declare no result at all,
    /// parenthesised list and native `bool` included.
    fn checkReturnType(self: *Parser, method_name: []const u8, is_public: bool) ?types.RunarType {
        if (self.current.kind == .lbrace or self.current.kind == .eof) return null;
        if (self.current.kind == .lparen) {
            if (is_public) self.addErrorFmt(lex_diag.PUBLIC_RETURN_TYPE_FMT, .{method_name});
            return null;
        }
        var spelled: []const u8 = "";
        const ti = self.parseGoTypeNamed(&spelled);
        const unknown = types.spelledIfUnknown(ti, spelled);
        if (unknown.len > 0) {
            self.addErrorFmt(lex_diag.UNKNOWN_RETURN_TYPE_FMT, .{ unknown, method_name });
        } else if (is_public and ti != .void) {
            self.addErrorFmt(lex_diag.PUBLIC_RETURN_TYPE_FMT, .{method_name});
        }
        return types.declaredReturnType(ti);
    }

    fn skipReturnType(self: *Parser) void {
        // Skip everything between ')' and '{' -- the return type.
        // F-0272 / F-0274 round 2: in a parenthesised result list, an
        // identifier that starts an element (after `(` or `,`) and is
        // followed by a type is a result NAME, a binding like a parameter,
        // so the same checks apply.
        var depth: usize = 0;
        var element_start = false;
        while (self.current.kind != .lbrace and self.current.kind != .eof) {
            const tok = self.bump();
            switch (tok.kind) {
                .lparen => {
                    depth += 1;
                    element_start = depth == 1;
                    continue;
                },
                .rparen => {
                    if (depth > 0) depth -= 1;
                },
                .comma => {
                    element_start = depth == 1;
                    continue;
                },
                .ident => {
                    // `(C, a T)`: an element followed by `,` may be a name
                    // too; a bare type identifier there is never spelled
                    // like the receiver or `true` / `false` in a valid
                    // contract, so it is checked the same way.
                    if (element_start and (self.current.kind == .ident or self.current.kind == .lbracket or self.current.kind == .star or self.current.kind == .comma)) {
                        self.checkReceiverShadow(tok);
                    }
                },
                else => {},
            }
            element_start = false;
        }
    }

    // ---- Block parsing ----

    fn parseBlock(self: *Parser) []Statement {
        if (self.expect(.lbrace) == null) return &.{};
        var stmts: std.ArrayListUnmanaged(Statement) = .empty;
        while (self.current.kind != .rbrace and self.current.kind != .eof) {
            self.skipStatementSeparators();
            if (self.current.kind == .rbrace or self.current.kind == .eof) break;
            if (self.parseStatement()) |s| stmts.append(self.allocator, s) catch {};
        }
        _ = self.expect(.rbrace);
        return stmts.items;
    }

    /// N-154: a `;` that ends a statement on the same line separates it from
    /// the next one (`a := 1; b := 2`, `runar.Assert(x);`), as go/parser
    /// accepts. Any other `;` -- right after `{`, after another `;`, or on a
    /// later line than the statement it would end (where Go has already
    /// inserted one) -- is an EMPTY statement, which stays refused (N-153)
    /// with the TS reference's diagnostic. Called before every statement of
    /// a block, never in a `for` header.
    fn skipStatementSeparators(self: *Parser) void {
        if (self.prev) |p| {
            const open = p.kind == .lbrace or p.kind == .rbrace or p.kind == .semicolon;
            const closed = self.current.kind == .rbrace or self.current.kind == .semicolon or self.current.kind == .eof;
            if (p.line == self.current.line and !open and !closed) {
                self.addErrorAtLoc(self.tokenSourceLoc(self.current), lex_diag.GO_GLUED_STATEMENTS);
            }
        }
        while (self.current.kind == .semicolon) {
            const separates = if (self.prev) |p|
                p.kind != .lbrace and p.kind != .semicolon and p.line == self.current.line
            else
                false;
            if (!separates) self.addError("Unexpected token in expression: ';'");
            _ = self.bump();
        }
    }

    // ---- Statements ----

    fn parseStatement(self: *Parser) ?Statement {
        if (!self.enterNest()) return null;
        defer self.nest.exit();
        return self.parseStatementInner();
    }

    fn parseStatementInner(self: *Parser) ?Statement {
        // F-0743: an `else` cannot start a statement. One that does was cut
        // off from its if by a `;` (`}; else if ...`), and used to be read as
        // an identifier expression statement followed by a separate if.
        if (self.checkIdent("else")) {
            self.addError(go_else_newline_msg);
            _ = self.bump();
            return self.parseStatement();
        }

        // if statement (Go: no parens around condition)
        if (self.checkIdent("if")) return self.parseIfStmt();

        // for statement
        if (self.checkIdent("for")) return self.parseForStmt();

        // return statement
        if (self.checkIdent("return")) return self.parseReturnStmt();

        // var declaration: var name Type = value. A `const` was refused by
        // refusedAfter and is read as a `var`.
        if (self.checkIdent("var") or self.checkIdent("const")) return self.parseVarDecl();

        // Expression statement (including := short decl, assignments, calls)
        return self.parseExpressionStatement();
    }

    fn parseVarDecl(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        _ = self.bump(); // consume 'var'

        if (self.current.kind != .ident) {
            self.addError("expected variable name after 'var'");
            return null;
        }
        const name_tok = self.bump();
        self.checkReceiverShadow(name_tok);
        const var_name = self.declare(name_tok.text);

        // Type annotation (optional if initializer present)
        var ti: ?RunarType = null;
        var spelled: []const u8 = "";
        if (self.current.kind != .assign and self.current.kind != .eof) {
            // There's a type before the =
            if (self.current.kind == .ident or self.current.kind == .lbracket or self.current.kind == .star) {
                ti = self.parseGoTypeNamed(&spelled);
            }
        }

        // Initializer
        if (self.current.kind == .assign) {
            _ = self.bump(); // consume '='
            const val = self.parseExpression() orelse return null;
            return .{ .let_decl = .{ .name = var_name, .type_info = ti, .value = val, .source_loc = loc, .type_name = spelled } };
        }

        // F-0260 / F-0769: `var x T` with no initializer is refused at parse
        // with a location (the Go reference refuses it too). It used to reach
        // ANF with no binding and fail late and unlocated, or compile when
        // assigned before use. The zero placeholder only keeps the AST
        // well-formed after the error.
        types.refuseMissingInitializer(self.allocator, &self.errors, self.file_name, loc, name_tok.text);
        return .{ .let_decl = .{ .name = var_name, .type_info = ti, .value = .{ .literal_int = 0 }, .source_loc = loc, .type_name = spelled } };
    }

    fn parseIfStmt(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        _ = self.bump(); // consume 'if'

        // Go: condition without parens, body in braces
        const cond = self.parseExpression() orelse return null;

        const then_body = self.parseBlock();

        var else_body: ?[]Statement = null;
        if (self.checkIdent("else")) {
            // F-0743: Go ends the if statement at a line break after `}`, so
            // an `else` on a later line is not this statement's branch.
            if (self.prev) |close| {
                if (close.line != self.current.line) self.addError(go_else_newline_msg);
            }
            _ = self.bump();
            if (self.checkIdent("if")) {
                // else if ...
                const nested = self.nestedParse(Statement, Parser.parseIfStmt) orelse return null;
                const a = self.allocator.alloc(Statement, 1) catch return null;
                a[0] = nested;
                else_body = a;
            } else {
                else_body = self.parseBlock();
            }
        }

        return .{ .if_stmt = .{ .condition = cond, .then_body = then_body, .else_body = else_body, .source_loc = loc } };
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

        // Go for loop: for i := 0; i < n; i++ { ... }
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
        var update: ?*const Statement = null;
        // F-0189: the literal endpoints, for the oversize refusal.
        var start_ep: ?loop_condition.Endpoint = null;
        var bound_ep: ?loop_condition.Endpoint = null;
        // F-0638: a literal bound too wide for an i64 (see `ForStmt.bound_oversize`).
        var big_bound_ep: ?loop_condition.Endpoint = null;
        var bound_oversize: ?[]const u8 = null;
        // R-065: did we actually parse a C-style three-part header? Everything
        // below depends on it — `bound` comes from the condition and `update`
        // from the post clause, and neither has a meaningful default. The flag
        // is what lets the refusal below distinguish "a header we read" from
        // "a header we gave up on", which is precisely the distinction the
        // pre-fix code erased.
        var three_part: bool = false;

        // Check if we have an initializer (look for :=)
        // Parse: varname := expr
        if (self.current.kind == .ident) {
            // Could be `i := 0` or just a condition
            // Peek to see if next is :=
            const saved_pos = self.tokenizer.pos;
            const saved_line = self.tokenizer.line;
            const saved_col = self.tokenizer.col;
            const saved_current = self.current;
            const name_tok = self.bump();

            if (self.current.kind == .colon_assign) {
                // for i := expr; ...
                three_part = true;
                self.checkReceiverShadow(name_tok);
                var_name = self.declare(name_tok.text);
                _ = self.bump(); // consume ':='

                // Parse init expression -- try to extract int literal.
                //
                // N-129: the `runar.Int(N)` arm used to DISCARD the parsed
                // expression, leaving init_value at 0. `for i := runar.Int(3)`
                // — the idiomatic Go-DSL spelling, and the one every checked-in
                // example would use for a non-zero start — therefore became a
                // loop starting at 0, and since the count is derived from the
                // bound, `i := runar.Int(3); i < 7` unrolled as 0..6 instead of
                // 3..6. Seven iterations of the wrong values: the contract
                // compiled to a script computing a DIFFERENT NUMBER than the
                // source says, in this tier only.
                //
                // `parseExpression` already folds `runar.Int(<literal>)` to a
                // literal, so the fix is to look at what it returned instead of
                // throwing it away.
                if (self.current.kind == .number) {
                    // F-0189: a start that does not fit in an i64 is refused
                    // below; it used to be read as 0.
                    const ep = loop_condition.readEndpoint(self.bump().text, 0, false);
                    start_ep = ep;
                    init_value = ep.value orelse 0;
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

                _ = self.expect(.semicolon);

                // Parse condition: i < N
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
                                // F-025: only a (possibly negated) integer
                                // literal is unrollable; anything else used
                                // to leave `bound` at 0 and compile a loop
                                // that runs zero times.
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

                // Parse update: i++, i += 1, etc. N-061: the clause used to
                // be parsed and discarded, so anything the unrolled loop model
                // cannot represent was silently coerced to a unit step. Record
                // it for validate.zig.
                if (self.current.kind != .lbrace) {
                    const operand = self.parseExpression();
                    // Consume postfix ++ / -- (Go: i++ is a statement, not part of expression)
                    if (self.current.kind == .plus_plus or self.current.kind == .minus_minus) {
                        const is_inc = self.current.kind == .plus_plus;
                        _ = self.bump();
                        if (operand) |o| {
                            if (is_inc) {
                                const inc = self.allocator.create(types.IncrementExpr) catch null;
                                if (inc) |ptr| {
                                    ptr.* = .{ .operand = o, .prefix = false };
                                    update = self.storeUpdateStmt(.{ .expr_stmt = .{ .expr = .{ .increment = ptr } } });
                                }
                            } else {
                                const dec = self.allocator.create(types.DecrementExpr) catch null;
                                if (dec) |ptr| {
                                    ptr.* = .{ .operand = o, .prefix = false };
                                    update = self.storeUpdateStmt(.{ .expr_stmt = .{ .expr = .{ .decrement = ptr } } });
                                }
                            }
                        }
                    } else if (operand) |o| {
                        update = self.storeUpdateStmt(.{ .expr_stmt = .{ .expr = o } });
                    }
                }
            } else {
                // Not a three-part for. Restore so the refusal below reports
                // the header's real first token rather than the one we peeked
                // past.
                self.tokenizer.pos = saved_pos;
                self.tokenizer.line = saved_line;
                self.tokenizer.col = saved_col;
                self.current = saved_current;
            }
        }

        // R-065 — refuse any `for` header this parser could not read as the
        // three-part form.
        //
        // This branch used to DISCARD the header outright:
        //
        //     while (self.current.kind != .lbrace and ...) { _ = self.bump(); }
        //
        // and then fall through to the shared `return .{ .for_stmt = ... }`
        // below with every field at its declaration default. `bound` stayed 0,
        // so `anf_lower.lowerForStatement` computed `base = bound - start = 0`
        // and unrolled the loop ZERO times; `update` was null only as a side
        // effect, which is why validate.zig's R-065 rule never had anything to
        // inspect. Measured on the three shapes a developer can actually write:
        //
        //     for i < 5 { sum = sum + start + i; i++ }
        //         16 hexchars, `0000007b7c9c7777` — body gone. `sum` never
        //         accumulates, so the guard degrades to `0 == expectedSum`:
        //         anyone-can-spend if that constant is 0, permanently
        //         unspendable if it is not. Fund loss either way.
        //     for { sum = sum + start }
        //         8 hexchars, `00009c77` — same shape from a bare Go infinite
        //         loop. Go's tier rejects it.
        //     for i := runar.Int(0); i < 5; { ... }
        //         reaches validate.zig instead; see the R-065 rule there.
        //
        // The unrolled loop model carries `{count, iterVar, start, step, body}`
        // and synthesises iteration k as `start + k*step`. A header with no
        // update clause puts the advance (if any) in the BODY, where nothing
        // proves it runs unconditionally, runs once per iteration, or advances
        // by one — so no count is derivable. spec/grammar.md:420 already says
        // so: "The loop variable MUST use simple increment (`++`) or decrement
        // (`--`)". Six peer tiers refuse these programs; the Rust tier used to
        // guess a count from the condition alone, which is unsound for a body
        // whose update is conditional, and has been fixed to refuse too.
        //
        // The statement is DROPPED rather than returned with a default bound:
        // a loop whose shape the parser could not derive has no honest AST,
        // and handing one downstream is the defect itself. The body is still
        // consumed so the rest of the file parses and the user sees every
        // diagnostic, not just this one.
        if (!three_part) {
            self.addError("For loop header must be the three-part form `for i := <literal>; i < <bound>; i++`. " ++
                "A `for <cond> { }` or bare `for { }` loop carries no update clause, so the unrolled " ++
                "loop model -- which synthesises iteration k as `start + k*step` -- has no iteration " ++
                "count to derive; an update written in the body is not guaranteed to run, to run once " ++
                "per iteration, or to advance by one");
            while (self.current.kind != .lbrace and self.current.kind != .eof) {
                _ = self.bump();
            }
            _ = self.parseBlock();
            return null;
        }

        if (loop_condition.oversizeRefusal(self.allocator, start_ep, bound_ep, descending, inclusive)) |m| {
            const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, loc.line, lex_diag.diagCol(loc.column), m }) catch m;
            self.errors.append(self.allocator, f) catch {};
        }
        if (big_bound_ep) |bep| {
            bound_oversize = loop_condition.oversizeRefusal(self.allocator, start_ep, bep, descending, inclusive);
        }

        const body = self.parseBlock();
        return .{ .for_stmt = .{ .var_name = var_name, .init_value = init_value, .init_is_const = init_is_const, .bound = bound, .bound_is_const = bound_is_const, .bound_oversize = bound_oversize, .bound_ident = bound_ident, .descending = descending, .inclusive = inclusive, .cond_tests_iter = cond_tests_iter, .update = update, .body = body, .source_loc = loc, .header_requires_update = true, .cond_op = cond_op } };
    }

    fn parseReturnStmt(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        _ = self.bump(); // consume 'return'

        // If the next token is } or eof (or, N-154, a `;` separator), it's a
        // bare return
        if (self.current.kind == .rbrace or self.current.kind == .eof or self.current.kind == .semicolon) {
            return .{ .return_stmt = .{ .value = null, .source_loc = loc } };
        }

        const expr = self.parseExpression();
        return .{ .return_stmt = .{ .value = expr, .source_loc = loc } };
    }

    fn parseExpressionStatement(self: *Parser) ?Statement {
        const loc = self.currentSourceLoc();
        const target_tok = self.current;
        const expr = self.parseExpression() orelse {
            _ = self.bump();
            return null;
        };

        // Short variable declaration: name := value
        // We detect this post-hoc: if expr is an identifier and next is :=
        if (self.current.kind == .colon_assign) {
            // F-0718: only a name may stand on the left. `(y) := x` and
            // `runar.Abs := x` parse to an identifier too, so check that the
            // left side was exactly one token.
            const one_token = if (self.prev) |p| p.line == target_tok.line and p.col == target_tok.col else false;
            if (!one_token) self.addError("the left side of := must be an identifier");
            _ = self.bump(); // consume ':='
            const rhs = self.parseExpression() orelse return null;
            if (!one_token) return null;
            // Extract the variable name from the LHS identifier
            switch (expr) {
                .identifier => |id| {
                    if (target_tok.kind == .ident) {
                        self.checkReceiverShadow(target_tok);
                        _ = self.idents.declare(self.allocator, target_tok.text, id);
                    }
                    return .{ .let_decl = .{ .name = id, .type_info = null, .value = rhs, .source_loc = loc } };
                },
                else => {
                    // F-0274: `true := x` declares a name in Go; refused
                    // with the shared sentence.
                    if (target_tok.kind == .ident and (std.mem.eql(u8, target_tok.text, "true") or std.mem.eql(u8, target_tok.text, "false"))) {
                        self.checkReceiverShadow(target_tok);
                        return null;
                    }
                    self.addError("left side of := must be an identifier");
                    return null;
                },
            }
        }

        // Assignment: expr = value
        if (self.current.kind == .assign) {
            _ = self.bump();
            const rhs = self.parseExpression() orelse return null;
            return self.buildAssignment(expr, rhs, loc);
        }

        // Compound assignments: +=, -=, *=, /=, %=
        if (isCompoundAssignOp(self.current.kind)) {
            const op_kind = self.current.kind;
            _ = self.bump();
            const rhs = self.parseExpression() orelse return null;
            const bin_op = binOpFromCompoundAssign(op_kind);
            const compound_rhs = self.makeBinaryExpr(bin_op, expr, rhs) orelse return null;
            return self.buildAssignment(expr, compound_rhs, loc);
        }

        // Postfix ++ / -- as statement (Go: i++ is a statement, not expression)
        if (self.current.kind == .plus_plus) {
            _ = self.bump();
            const inc = self.allocator.create(IncrementExpr) catch return null;
            inc.* = .{ .operand = expr, .prefix = false };
            return .{ .expr_stmt = .{ .expr = .{ .increment = inc }, .source_loc = loc } };
        }
        if (self.current.kind == .minus_minus) {
            _ = self.bump();
            const dec = self.allocator.create(DecrementExpr) catch return null;
            dec.* = .{ .operand = expr, .prefix = false };
            return .{ .expr_stmt = .{ .expr = .{ .decrement = dec }, .source_loc = loc } };
        }

        return .{ .expr_stmt = .{ .expr = expr, .source_loc = loc } };
    }

    /// F-0254: a source-level `this` is not the receiver of this method.
    /// A scalar read of it is the contract property in all seven tiers, but the
    /// six peers refuse it as an assignment target and as the base of an index.
    /// Called after the member name; the current token decides.
    fn refuseBareThisTarget(self: *Parser, target: Expression, loc: types.SourceLocation) void {
        const next = self.current.kind;
        if (next == .lbracket) {
            types.appendBareThisIndex(self.allocator, &self.errors, self.file_name, loc);
        } else if (next == .assign or next == .plus_plus or next == .minus_minus or isCompoundAssignOp(next)) {
            types.appendUnwritableTarget(self.allocator, &self.errors, self.file_name, loc, target);
        }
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
                // `c.Board[i] = v` — extract the base property name and
                // attach the IndexAccess so `expand_fixed_arrays.zig` can
                // rewrite it into direct (literal index) or dispatch
                // (runtime index) form. Mirrors parse_zig.zig's
                // `extractAssignTarget` + `index_target` handling.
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

    /// N-233: a precedence-ladder binary node whose left operand began at `start`.
    fn goBin(self: *Parser, op: BinOperator, left: Expression, left_loc: ?types.SourceLocation, right: Expression, right_loc: ?types.SourceLocation, start: Token) ?Expression {
        const e = self.makeLocatedBinaryExpr(op, left, left_loc, right, right_loc) orelse return null;
        self.go_starts.put(self.allocator, e.binary_op, start) catch {};
        return e;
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

    // ---- Expressions ----
    // Operator precedence (lowest to highest):
    //   logical or (||)
    //   logical and (&&)
    //   bitwise or (|)
    //   bitwise xor (^)
    //   bitwise and (&)
    //   equality (== !=)
    //   comparison (< <= > >=)
    //   shift (<< >>)
    //   additive (+ -)
    //   multiplicative (* / %)
    //   unary (! - ~ )
    //   postfix (. [] ())
    //   primary

    fn parseExpression(self: *Parser) ?Expression {
        if (!self.enterNest()) return null;
        defer self.nest.exit();
        const expr = self.parseLogicalOr() orelse return null;
        self.checkGoPrecedence(expr);
        return expr;
    }

    /// N-056: refuse an unparenthesised operand edge that groups differently
    /// under Go precedence; nested ( ... ) groups were checked by their own
    /// parseExpression call and are atoms here.
    fn checkGoPrecedence(self: *Parser, expr: Expression) void {
        var work: std.ArrayListUnmanaged(*BinaryOp) = .empty;
        defer work.deinit(self.allocator);
        if (expr != .binary_op or self.go_atoms.contains(expr.binary_op)) return;
        work.append(self.allocator, expr.binary_op) catch return;
        while (work.pop()) |e| {
            const sides = [_]struct { child: Expression, left_side: bool }{
                .{ .child = e.left, .left_side = true },
                .{ .child = e.right, .left_side = false },
            };
            for (sides) |side| {
                if (side.child != .binary_op or self.go_atoms.contains(side.child.binary_op)) continue;
                const c = side.child.binary_op;
                const first = if (side.left_side) c.op else e.op;
                const second = if (side.left_side) e.op else c.op;
                if (isGoAmbiguousPrecedence(first, second)) {
                    const at = self.go_starts.get(e) orelse self.current;
                    const msg = std.fmt.allocPrint(self.allocator, go_ambiguous_precedence_fmt, .{ goSpelling(first), goSpelling(second) }) catch return;
                    defer self.allocator.free(msg);
                    const f = std.fmt.allocPrint(self.allocator, "{s}:{d}:{d}: {s}", .{ self.file_name, at.line, lex_diag.diagCol(at.col), msg }) catch return;
                    self.errors.append(self.allocator, f) catch {};
                    return;
                }
                work.append(self.allocator, c) catch return;
            }
        }
    }

    fn parseLogicalOr(self: *Parser) ?Expression {
        const start = self.current;
        var left = self.parseLogicalAnd() orelse return null;
        var left_loc = self.operandLocFrom(start);
        while (self.current.kind == .pipe_pipe) {
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseLogicalAnd() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.goBin(.or_op, left, left_loc, right, right_loc, start) orelse return null;
            left_loc = self.operandLocFrom(start);
        }
        return left;
    }

    fn parseLogicalAnd(self: *Parser) ?Expression {
        const start = self.current;
        var left = self.parseBitwiseOr() orelse return null;
        var left_loc = self.operandLocFrom(start);
        while (self.current.kind == .amp_amp) {
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseBitwiseOr() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.goBin(.and_op, left, left_loc, right, right_loc, start) orelse return null;
            left_loc = self.operandLocFrom(start);
        }
        return left;
    }

    fn parseBitwiseOr(self: *Parser) ?Expression {
        const start = self.current;
        var left = self.parseBitwiseXor() orelse return null;
        var left_loc = self.operandLocFrom(start);
        while (self.current.kind == .pipe) {
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseBitwiseXor() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.goBin(.bitor, left, left_loc, right, right_loc, start) orelse return null;
            left_loc = self.operandLocFrom(start);
        }
        return left;
    }

    fn parseBitwiseXor(self: *Parser) ?Expression {
        const start = self.current;
        var left = self.parseBitwiseAnd() orelse return null;
        var left_loc = self.operandLocFrom(start);
        while (self.current.kind == .caret) {
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseBitwiseAnd() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.goBin(.bitxor, left, left_loc, right, right_loc, start) orelse return null;
            left_loc = self.operandLocFrom(start);
        }
        return left;
    }

    fn parseBitwiseAnd(self: *Parser) ?Expression {
        const start = self.current;
        var left = self.parseEquality() orelse return null;
        var left_loc = self.operandLocFrom(start);
        while (self.current.kind == .ampersand) {
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseEquality() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.goBin(.bitand, left, left_loc, right, right_loc, start) orelse return null;
            left_loc = self.operandLocFrom(start);
        }
        return left;
    }

    fn parseEquality(self: *Parser) ?Expression {
        const start = self.current;
        var left = self.parseComparison() orelse return null;
        var left_loc = self.operandLocFrom(start);
        while (self.current.kind == .eqeq or self.current.kind == .bang_eq) {
            // Go == maps to === , Go != maps to !==
            const op: BinOperator = if (self.current.kind == .eqeq) .eq else .neq;
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseComparison() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.goBin(op, left, left_loc, right, right_loc, start) orelse return null;
            left_loc = self.operandLocFrom(start);
            // N-505: the comparison node is located at its first token (a leading
            // `(` included), as the TS reference locates it; `===` / `!==` type
            // errors anchor here.
            left.binary_op.loc = left_loc;
        }
        return left;
    }

    fn parseComparison(self: *Parser) ?Expression {
        const start = self.current;
        var left = self.parseShift() orelse return null;
        var left_loc = self.operandLocFrom(start);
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
            left = self.goBin(op, left, left_loc, right, right_loc, start) orelse return null;
            left_loc = self.operandLocFrom(start);
        }
        return left;
    }

    fn parseShift(self: *Parser) ?Expression {
        const start = self.current;
        var left = self.parseAdditive() orelse return null;
        var left_loc = self.operandLocFrom(start);
        while (self.current.kind == .lshift or self.current.kind == .rshift) {
            const op: BinOperator = if (self.current.kind == .lshift) .lshift else .rshift;
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseAdditive() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.goBin(op, left, left_loc, right, right_loc, start) orelse return null;
            left_loc = self.operandLocFrom(start);
        }
        return left;
    }

    fn parseAdditive(self: *Parser) ?Expression {
        const start = self.current;
        var left = self.parseMultiplicative() orelse return null;
        var left_loc = self.operandLocFrom(start);
        while (self.current.kind == .plus or self.current.kind == .minus) {
            const op: BinOperator = if (self.current.kind == .plus) .add else .sub;
            _ = self.bump();
            const right_start = self.current;
            const right = self.parseMultiplicative() orelse return null;
            const right_loc = self.operandLocFrom(right_start);
            left = self.goBin(op, left, left_loc, right, right_loc, start) orelse return null;
            left_loc = self.operandLocFrom(start);
        }
        return left;
    }

    fn parseMultiplicative(self: *Parser) ?Expression {
        const start = self.current;
        var left = self.parseUnary() orelse return null;
        var left_loc = self.operandLocFrom(start);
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
            left = self.goBin(op, left, left_loc, right, right_loc, start) orelse return null;
            left_loc = self.operandLocFrom(start);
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
        if (self.current.kind == .caret) {
            // Go uses ^ as unary XOR (bitwise NOT)
            const op_loc = self.tokenSourceLoc(self.bump());
            const o = self.nestedParse(Expression, Parser.parseUnary) orelse return null;
            const uop = self.allocator.create(UnaryOp) catch return null;
            uop.* = .{ .op = .bitnot, .operand = o, .location = op_loc };
            return .{ .unary_op = uop };
        }
        const expr = self.parsePostfix() orelse return null;
        // N-056: an operand is an atom to the precedence check.
        if (expr == .binary_op) self.go_atoms.put(self.allocator, expr.binary_op, {}) catch {};
        return expr;
    }

    fn parsePostfix(self: *Parser) ?Expression {
        const start_loc = self.currentSourceLoc();
        var expr = self.parsePrimary() orelse return null;
        while (true) {
            if (self.current.kind == .dot) {
                _ = self.bump();
                if (self.current.kind != .ident) {
                    self.addError("expected identifier after '.'");
                    return null;
                }
                const member_tok = self.bump();
                const member = member_tok.text;
                if (expr == .identifier and std.mem.eql(u8, expr.identifier, "runar")) {
                    self.runar_refs.append(self.allocator, member_tok) catch {};
                }

                // N-437: runar.ByteString() -- a raw string is its text
                // verbatim as UTF-8, carriage returns discarded (Go spec).
                if (self.current.kind == .lparen and std.mem.eql(u8, member, "ByteString") and
                    expr == .identifier and std.mem.eql(u8, expr.identifier, "runar"))
                {
                    const saved_tokenizer = self.tokenizer;
                    const saved_current = self.current;
                    _ = self.bump(); // '('
                    if (self.current.kind == .string_literal) {
                        const str_tok = self.bump();
                        if (self.current.kind == .rparen) {
                            _ = self.bump(); // ')'
                            var decoded: std.ArrayListUnmanaged(u8) = .empty;
                            _ = decodeGoBody(self.allocator, str_tok.text, &decoded) catch return null;
                            expr = .{ .literal_bytes = .{ .value = hexOfBytes(self.allocator, decoded.items) catch return null } };
                            continue;
                        }
                    } else if (self.current.kind == .backtick_string) {
                        const raw_tok = self.bump();
                        if (self.current.kind == .rparen) {
                            _ = self.bump(); // ')'
                            var kept: std.ArrayListUnmanaged(u8) = .empty;
                            for (raw_tok.text) |b| {
                                if (b != '\r') kept.append(self.allocator, b) catch return null;
                            }
                            expr = .{ .literal_bytes = .{ .value = hexOfBytes(self.allocator, kept.items) catch return null } };
                            continue;
                        }
                    }
                    self.tokenizer = saved_tokenizer;
                    self.current = saved_current;
                }

                // Check if this is a call: expr.member(args)
                if (self.current.kind == .lparen) {
                    _ = self.bump(); // consume '('
                    const args = self.parseArgList();
                    const arg_locs = self.last_arg_locs;

                    switch (expr) {
                        .identifier => |id| {
                            // runar.FuncName(args) -> check for type conversion or builtin call
                            if (std.mem.eql(u8, id, "runar")) {
                                // N-448: a runar.Asm body is an opcode string, not a ByteString value.
                                if (std.mem.eql(u8, member, "Asm") and args.len > 0) self.exemptBareLiteral(args[0]);
                                // N-448: runar.HexToBytes("deadbeef") is the explicit hex spelling.
                                if (std.mem.eql(u8, member, "HexToBytes")) {
                                    if (args.len == 1 and args[0] == .literal_bytes) {
                                        self.exemptBareLiteral(args[0]);
                                        expr = args[0];
                                        continue;
                                    }
                                    self.addError("runar.HexToBytes expects a single string literal argument");
                                    return null;
                                }
                                // Check for type conversions: runar.Int(0), runar.Bigint(x), runar.BigintBig(x), runar.Bool(true)
                                if (isTypeConversion(member) and args.len == 1) {
                                    expr = args[0];
                                } else if (args.len == 2 and bigintBigOp(member) != null) {
                                    // runar.BigintBigEqual(a, b) -> a === b.
                                    expr = self.makeBinaryExpr(bigintBigOp(member).?, args[0], args[1]) orelse return null;
                                } else if (std.mem.eql(u8, member, "ByteString") and args.len == 1) {
                                    // runar.ByteString("literal") -> literal_bytes (hex-encoded);
                                    // runar.ByteString(variable) -> unwrap.
                                    expr = args[0];
                                } else {
                                    // Builtin call: runar.CheckSig(sig, pk) -> checkSig(sig, pk)
                                    const builtin_name = mapGoBuiltinCamel(self.allocator, member);
                                    const call = self.allocator.create(CallExpr) catch return null;
                                    call.* = .{ .callee = builtin_name, .args = args, .arg_locs = arg_locs };
                                    expr = .{ .call = call };
                                }
                            } else if (self.isReceiver(id)) {
                                // c.MethodName(args) -> this.methodName(args)
                                const camel_member = goToCamelCase(self.allocator, member);
                                const mc = self.allocator.create(MethodCall) catch return null;
                                mc.* = .{ .object = "this", .method = camel_member, .args = args, .arg_locs = arg_locs };
                                expr = .{ .method_call = mc };
                            } else {
                                // Other: obj.method(args)
                                const mc = self.allocator.create(MethodCall) catch return null;
                                mc.* = .{ .object = id, .method = goToCamelCase(self.allocator, member), .args = args, .arg_locs = arg_locs };
                                expr = .{ .method_call = mc };
                            }
                        },
                        else => {
                            const mc = self.allocator.create(MethodCall) catch return null;
                            mc.* = .{ .object = "unknown", .method = goToCamelCase(self.allocator, member), .args = args, .arg_locs = arg_locs };
                            expr = .{ .method_call = mc };
                        },
                    }
                } else {
                    // Property access: expr.property
                    switch (expr) {
                        .identifier => |id| {
                            if (self.isReceiver(id)) {
                                // c.FieldName -> this.fieldName
                                expr = .{ .property_access = .{ .object = "this", .property = goToCamelCase(self.allocator, member) } };
                            } else if (std.mem.eql(u8, id, "runar")) {
                                // runar.SomeConstant -> identifier
                                expr = .{ .identifier = mapGoBuiltinCamel(self.allocator, member) };
                            } else {
                                expr = .{ .property_access = .{ .object = id, .property = goToCamelCase(self.allocator, member) } };
                                if (std.mem.eql(u8, id, "this")) self.refuseBareThisTarget(expr, start_loc);
                            }
                        },
                        else => {
                            expr = .{ .property_access = .{ .object = "unknown", .property = goToCamelCase(self.allocator, member) } };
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
                // Direct function call: expr(args) -- for identifiers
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
            .string_literal => blk: {
                // N-439: a bare quoted literal is Go's decoded string (the
                // tokenizer has already refused an invalid escape); the
                // hex check then sees the decoded text, as in the Go tier.
                const tok = self.bump();
                var decoded: std.ArrayListUnmanaged(u8) = .empty;
                _ = decodeGoBody(self.allocator, tok.text, &decoded) catch break :blk null;
                self.refuseBareLiteral(tok, decoded.items); // N-448
                break :blk Expression{ .literal_bytes = .{ .value = decoded.items, .location = self.tokenSourceLoc(tok) } };
            },
            .backtick_string => blk: {
                // N-439: a bare raw literal is its text verbatim, CR discarded.
                const tok = self.bump();
                var kept: std.ArrayListUnmanaged(u8) = .empty;
                for (tok.text) |b| {
                    if (b != '\r') kept.append(self.allocator, b) catch break :blk null;
                }
                self.refuseBareLiteral(tok, kept.items); // N-448
                break :blk Expression{ .literal_bytes = .{ .value = kept.items, .location = self.tokenSourceLoc(tok) } };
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

                // Go boolean literals
                if (std.mem.eql(u8, name, "true")) break :blk Expression{ .literal_bool = true };
                if (std.mem.eql(u8, name, "false")) break :blk Expression{ .literal_bool = false };

                // F-0775: `nil` is not a Rúnar value. It is an undefined name here,
                // as in the other six tiers; it used to read as `false`.
                break :blk Expression{ .identifier = goToCamelCase(self.allocator, name) };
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
            } else {
                // F-0749: Go inserts a `;` after the last argument when `)` is
                // on a later line, so that argument needs a trailing `,`.
                if (self.current.kind == .rparen) {
                    if (self.prev) |last| {
                        if (last.line != self.current.line) self.addError("missing ',' before newline in argument list");
                    }
                }
                break;
            }
        }
        _ = self.expect(.rparen);
        return args.items;
    }

    fn parseArrayLiteral(self: *Parser) ?Expression {
        const open_loc = self.tokenSourceLoc(self.current);
        _ = self.expect(.lbracket);
        // Go composite literal form: `[N]T{a, b, c}` or `[N][M]T{...}`.
        // The array literal AST node tracks elements only, so the `[N]T` shape
        // is checked against them here and then discarded.
        if (self.current.kind == .number) {
            // The declared lengths, outermost first (decimal text; null: `[]`).
            var dims: std.ArrayListUnmanaged(?[]const u8) = .empty;
            dims.append(self.allocator, self.bump().text) catch return null; // consume N
            _ = self.expect(.rbracket);
            // Element type: `[M]T`, `runar.X`, or plain ident
            const elem_type = self.parseCompositeLiteralType(&dims) orelse return null;
            const lit = self.parseCompositeLiteralBody() orelse return null;
            const bare = if (std.mem.startsWith(u8, elem_type, "runar.")) elem_type["runar.".len..] else elem_type;
            // `int64` and `bool` are Go's own; the runar package has neither.
            const native = std.mem.eql(u8, bare, "int64") or std.mem.eql(u8, bare, "bool");
            if (mapGoType(bare) == .unknown or (native and bare.len != elem_type.len)) {
                self.addErrorAtLoc(open_loc, std.fmt.allocPrint(self.allocator, go_array_literal_element_type_fmt, .{elem_type}) catch return null);
            } else if (self.arrayLiteralMismatch(lit.array_literal, dims.items)) |msg| {
                self.addErrorAtLoc(open_loc, msg);
            }
            return lit;
        }
        // Fallback: legacy JS-style `[a, b, c]` literal.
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

    /// Parse the `{...}` body of a Go composite literal. Each element may be
    /// a regular expression OR a nested implicit composite literal `{ ... }`
    /// when the outer element type is itself a composite type (e.g. the inner
    /// `{0, 0}` of `[2][2]int{{0,0}, {0,0}}`).
    fn parseCompositeLiteralBody(self: *Parser) ?Expression {
        _ = self.expect(.lbrace);
        var elements: std.ArrayListUnmanaged(Expression) = .empty;
        while (self.current.kind != .rbrace and self.current.kind != .eof) {
            const elem: ?Expression = if (self.current.kind == .lbrace)
                self.nestedParse(Expression, Parser.parseCompositeLiteralBody)
            else
                self.parseExpression();
            if (elem) |e| {
                elements.append(self.allocator, e) catch {};
            } else break;
            if (self.current.kind == .comma) {
                _ = self.bump();
            } else break;
        }
        _ = self.expect(.rbrace);
        return .{ .array_literal = elements.items };
    }

    /// The first mismatch between a composite literal's elements and the lengths
    /// its type declares, outermost first; null when there is none.
    fn arrayLiteralMismatch(self: *Parser, elements: []const Expression, dims: []const ?[]const u8) ?[]const u8 {
        if (dims[0]) |declared| {
            const listed = std.fmt.allocPrint(self.allocator, "{d}", .{elements.len}) catch return go_array_literal_nesting_msg;
            if (!std.mem.eql(u8, declared, listed)) {
                return std.fmt.allocPrint(self.allocator, go_array_literal_count_fmt, .{ declared, elements.len }) catch go_array_literal_nesting_msg;
            }
        }
        for (elements) |el| switch (el) {
            .array_literal => |inner| {
                if (dims.len == 1) return go_array_literal_nesting_msg;
                if (self.arrayLiteralMismatch(inner, dims[1..])) |msg| return msg;
            },
            else => if (dims.len > 1) return go_array_literal_nesting_msg,
        };
        return null;
    }

    /// Consume the element type in a Go composite literal: `[M]T` (recursive;
    /// each length is appended to `dims`), `runar.X`, or plain ident. Stops
    /// just before `{` and returns the innermost type as spelled.
    fn parseCompositeLiteralType(self: *Parser, dims: *std.ArrayListUnmanaged(?[]const u8)) ?[]const u8 {
        while (self.current.kind == .lbracket) {
            _ = self.bump();
            const dim: ?[]const u8 = if (self.current.kind == .number) self.bump().text else null;
            dims.append(self.allocator, dim) catch return null;
            _ = self.expect(.rbracket);
        }
        if (self.current.kind != .ident) return "";
        const name = self.bump().text;
        if (self.current.kind != .dot) return name;
        _ = self.bump();
        const member = if (self.current.kind == .ident) self.bump().text else "";
        return std.fmt.allocPrint(self.allocator, "{s}.{s}", .{ name, member }) catch null;
    }

    // ---- Helpers ----

    fn isReceiver(self: *const Parser, name: []const u8) bool {
        // N-018: this must be an exact match on the actual declared
        // receiver name, never a hardcoded "c"/"self"/"m" -- that wrongly
        // turned ANY same-spelled parameter or local into a self-reference
        // even when the receiver was named something else, or unnamed
        // (self.receiver_name == "", which real Go forbids referencing at
        // all).
        return self.receiver_name.len > 0 and std.mem.eql(u8, name, self.receiver_name);
    }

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

    test "N-057: binOpFromCompoundAssign has no silent fallback to add (Go)" {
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
        const src = @embedFile("parse_go.zig");
        try std.testing.expect(std.mem.indexOf(u8, src, bad_arm) == null);
    }

    /// Delegates to the canonical implementation in types.zig.
    const typeNodeToRunarType = types.typeNodeToRunarType;

    /// F-026: a number token's `text` becomes the canonical decimal value of
    /// its literal (`raw` keeps the literal as written), validated against
    /// this surface's host-language rules
    /// (packages/runar-compiler/src/passes/int-literal.ts). A malformed
    /// literal is refused with the shared `invalid <Language> integer literal`.
    fn normalizeNumber(self: *Parser, tok: Token) Token {
        if (tok.kind != .number) return tok;
        var t = tok;
        const lit = int_literal.parse(self.allocator, "go", tok.raw) orelse {
            const msg = int_literal.invalidIntegerLiteral(self.allocator, "go", tok.raw);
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

test "go tokenizer basics" {
    var t = Tokenizer.init("package contract\nimport \"runar\"\ntype P2PKH struct { }");
    // package
    const pkg = t.next();
    try std.testing.expectEqual(TokenKind.ident, pkg.kind);
    try std.testing.expectEqualStrings("package", pkg.text);
    // contract
    try std.testing.expectEqualStrings("contract", t.next().text);
    // import
    try std.testing.expectEqualStrings("import", t.next().text);
    // "runar"
    const s = t.next();
    try std.testing.expectEqual(TokenKind.string_literal, s.kind);
    try std.testing.expectEqualStrings("runar", s.text);
    // type
    try std.testing.expectEqualStrings("type", t.next().text);
    // P2PKH
    try std.testing.expectEqualStrings("P2PKH", t.next().text);
    // struct
    try std.testing.expectEqualStrings("struct", t.next().text);
    try std.testing.expectEqual(TokenKind.lbrace, t.next().kind);
    try std.testing.expectEqual(TokenKind.rbrace, t.next().kind);
    try std.testing.expectEqual(TokenKind.eof, t.next().kind);
}

test "go tokenizer operators" {
    var t = Tokenizer.init(":= == != <= >= << >> && || += -= *= /= %= ++ --");
    const expected = [_]TokenKind{
        .colon_assign, .eqeq, .bang_eq, .lt_eq, .gt_eq,
        .lshift, .rshift, .amp_amp, .pipe_pipe, .plus_eq, .minus_eq,
        .star_eq, .slash_eq, .percent_eq, .plus_plus, .minus_minus, .eof,
    };
    for (expected) |e| try std.testing.expectEqual(e, t.next().kind);
}

test "go tokenizer backtick struct tag" {
    var t = Tokenizer.init("`runar:\"readonly\"`");
    const tag = t.next();
    try std.testing.expectEqual(TokenKind.backtick_string, tag.kind);
    try std.testing.expectEqualStrings("runar:\"readonly\"", tag.text);
}

test "go tokenizer comments" {
    var t = Tokenizer.init("// line comment\ntype /* block\n comment */ X struct { }");
    try std.testing.expectEqualStrings("type", t.next().text);
    try std.testing.expectEqualStrings("X", t.next().text);
    try std.testing.expectEqualStrings("struct", t.next().text);
    try std.testing.expectEqual(TokenKind.lbrace, t.next().kind);
    try std.testing.expectEqual(TokenKind.rbrace, t.next().kind);
    try std.testing.expectEqual(TokenKind.eof, t.next().kind);
}

test "goToCamelCase" {
    const allocator = std.testing.allocator;
    // PascalCase -> camelCase
    const r1 = goToCamelCase(allocator, "PubKeyHash");
    defer allocator.free(r1);
    try std.testing.expectEqualStrings("pubKeyHash", r1);

    // Single letter
    const r2 = goToCamelCase(allocator, "X");
    defer allocator.free(r2);
    try std.testing.expectEqualStrings("x", r2);

    // Already camelCase -- returned as-is (no alloc)
    const r3 = goToCamelCase(allocator, "count");
    try std.testing.expectEqualStrings("count", r3);

    // "Count" -> "count"
    const r4 = goToCamelCase(allocator, "Count");
    defer allocator.free(r4);
    try std.testing.expectEqualStrings("count", r4);
}

test "parse P2PKH contract (Go)" {
    const source =
        \\package contract
        \\
        \\import "runar"
        \\
        \\type P2PKH struct {
        \\  runar.SmartContract
        \\  PubKeyHash runar.Addr `runar:"readonly"`
        \\}
        \\
        \\func (c *P2PKH) Unlock(sig runar.Sig, pubKey runar.PubKey) {
        \\  runar.Assert(runar.Hash160(pubKey) == c.PubKeyHash)
        \\  runar.Assert(runar.CheckSig(sig, pubKey))
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseGo(arena.allocator(), source, "P2PKH.runar.go");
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
    // Auto-generated constructor should have 1 param
    try std.testing.expectEqual(@as(usize, 1), c.constructor.params.len);
    try std.testing.expectEqual(@as(usize, 1), c.methods.len);
    try std.testing.expectEqualStrings("unlock", c.methods[0].name);
    try std.testing.expect(c.methods[0].is_public);
    try std.testing.expectEqual(@as(usize, 2), c.methods[0].params.len);
    try std.testing.expectEqual(@as(usize, 2), c.methods[0].body.len);
}

test "parse Counter contract (stateful, Go)" {
    const source =
        \\package contract
        \\
        \\import "runar"
        \\
        \\type Counter struct {
        \\  runar.StatefulSmartContract
        \\  Count runar.Bigint
        \\}
        \\
        \\func (c *Counter) Increment() {
        \\  c.Count++
        \\}
        \\
        \\func (c *Counter) Decrement() {
        \\  runar.Assert(c.Count > 0)
        \\  c.Count--
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseGo(arena.allocator(), source, "Counter.runar.go");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    try std.testing.expect(r.contract != null);
    const c = r.contract.?;
    try std.testing.expectEqualStrings("Counter", c.name);
    try std.testing.expectEqual(ParentClass.stateful_smart_contract, c.parent_class);
    try std.testing.expectEqual(@as(usize, 1), c.properties.len);
    try std.testing.expectEqualStrings("count", c.properties[0].name);
    try std.testing.expectEqual(RunarType.bigint, c.properties[0].type_info);
    try std.testing.expect(!c.properties[0].readonly);
    try std.testing.expectEqual(@as(usize, 2), c.methods.len);
    try std.testing.expectEqualStrings("increment", c.methods[0].name);
    try std.testing.expect(c.methods[0].is_public);
    try std.testing.expectEqualStrings("decrement", c.methods[1].name);
    try std.testing.expect(c.methods[1].is_public);
}

test "parse Arithmetic contract (Go)" {
    const source =
        \\package contract
        \\
        \\import "runar"
        \\
        \\type Arithmetic struct {
        \\  runar.SmartContract
        \\  Target runar.Int `runar:"readonly"`
        \\}
        \\
        \\func (c *Arithmetic) Verify(a runar.Int, b runar.Int) {
        \\  sum := a + b
        \\  diff := a - b
        \\  prod := a * b
        \\  quot := a / b
        \\  result := sum + diff + prod + quot
        \\  runar.Assert(result == c.Target)
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseGo(arena.allocator(), source, "Arithmetic.runar.go");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    try std.testing.expect(r.contract != null);
    const c = r.contract.?;
    try std.testing.expectEqualStrings("Arithmetic", c.name);
    try std.testing.expectEqual(@as(usize, 1), c.methods.len);
    // Body should have 5 short var decls + 1 assert
    try std.testing.expectEqual(@as(usize, 6), c.methods[0].body.len);
}

test "parse PropertyInitializers contract (Go)" {
    const source =
        \\package contract
        \\
        \\import "runar"
        \\
        \\type PropertyInitializers struct {
        \\  runar.StatefulSmartContract
        \\  Count    runar.Int
        \\  MaxCount runar.Int `runar:"readonly"`
        \\  Active   runar.Bool `runar:"readonly"`
        \\}
        \\
        \\func (c *PropertyInitializers) init() {
        \\  c.Count = 0
        \\  c.Active = true
        \\}
        \\
        \\func (c *PropertyInitializers) Increment(amount runar.Int) {
        \\  runar.Assert(c.Active)
        \\  c.Count = c.Count + amount
        \\  runar.Assert(c.Count <= c.MaxCount)
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseGo(arena.allocator(), source, "PropertyInitializers.runar.go");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    try std.testing.expect(r.contract != null);
    const c = r.contract.?;
    try std.testing.expectEqualStrings("PropertyInitializers", c.name);
    // Count and Active should have initializers from init()
    // Only MaxCount should be in the constructor (Count has init, Active has init)
    try std.testing.expectEqual(@as(usize, 3), c.properties.len);
    // count has initializer
    try std.testing.expect(c.properties[0].initializer != null);
    // active has initializer
    try std.testing.expect(c.properties[2].initializer != null);
    // Constructor should have only maxCount (the only non-initialized prop)
    try std.testing.expectEqual(@as(usize, 1), c.constructor.params.len);
    try std.testing.expectEqualStrings("maxCount", c.constructor.params[0].name);
    // init() should be removed from methods, leaving only Increment
    try std.testing.expectEqual(@as(usize, 1), c.methods.len);
    try std.testing.expectEqualStrings("increment", c.methods[0].name);
}

test "parse BoundedLoop contract (Go)" {
    const source =
        \\package contract
        \\
        \\import "runar"
        \\
        \\type BoundedLoop struct {
        \\  runar.SmartContract
        \\  ExpectedSum runar.Int `runar:"readonly"`
        \\}
        \\
        \\func (c *BoundedLoop) Verify(start runar.Int) {
        \\  sum := runar.Int(0)
        \\  for i := runar.Int(0); i < 5; i++ {
        \\    sum = sum + start + i
        \\  }
        \\  runar.Assert(sum == c.ExpectedSum)
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseGo(arena.allocator(), source, "BoundedLoop.runar.go");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    try std.testing.expect(r.contract != null);
    const c = r.contract.?;
    try std.testing.expectEqualStrings("BoundedLoop", c.name);
    try std.testing.expectEqual(@as(usize, 1), c.methods.len);
    // Body: short var decl + for loop + assert = 3 statements
    try std.testing.expectEqual(@as(usize, 3), c.methods[0].body.len);
}

test "parse BigintBig property and param (Go)" {
    // runar.BigintBig is the big.Int-backed alias for the bigint primitive on
    // the Go mock side. The DSL parser must map it to the same bigint type so
    // arithmetic against runar.Bigint typechecks cleanly.
    const source =
        \\package contract
        \\
        \\import "runar"
        \\
        \\type BigMath struct {
        \\  runar.SmartContract
        \\  Target runar.BigintBig `runar:"readonly"`
        \\}
        \\
        \\func (c *BigMath) Check(a runar.Bigint, b runar.BigintBig) {
        \\  runar.Assert(a + b == c.Target)
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseGo(arena.allocator(), source, "BigMath.runar.go");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    try std.testing.expect(r.contract != null);
    const c = r.contract.?;
    // Target property must map to bigint.
    try std.testing.expectEqual(RunarType.bigint, c.properties[0].type_info);
    // Method param b runar.BigintBig must also map to bigint.
    try std.testing.expectEqual(@as(usize, 1), c.methods.len);
    try std.testing.expectEqual(RunarType.bigint, c.methods[0].params[1].type_info);
}

test "parse ByteString literal and variable (Go)" {
    // runar.ByteString("\x00\x6a") emits literal_bytes with hex "006a".
    // runar.ByteString(data) is a no-op type conversion.
    const source =
        \\package contract
        \\
        \\import "runar"
        \\
        \\type LitDemo struct {
        \\  runar.SmartContract
        \\  Expected runar.ByteString `runar:"readonly"`
        \\}
        \\
        \\func (c *LitDemo) Check(data runar.ByteString) {
        \\  runar.Assert(runar.ByteString("\x00\x6a") == c.Expected)
        \\  runar.Assert(runar.ByteString(data) == c.Expected)
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseGo(arena.allocator(), source, "LitDemo.runar.go");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    try std.testing.expect(r.contract != null);
    const c = r.contract.?;
    try std.testing.expectEqual(@as(usize, 1), c.methods.len);

    // Body: [assert_stmt(literal), assert_stmt(variable)].
    try std.testing.expectEqual(@as(usize, 2), c.methods[0].body.len);

    // Walk the first assert's expression and find a literal_bytes == "006a".
    const Finder = struct {
        fn find(expr: types.Expression) ?[]const u8 {
            return switch (expr) {
                .literal_bytes => |v| v.value,
                .binary_op => |bop| find(bop.left) orelse find(bop.right),
                .call => |call| blk: {
                    for (call.args) |a| if (find(a)) |v| break :blk v;
                    break :blk null;
                },
                else => null,
            };
        }
        fn findIdent(expr: types.Expression, name: []const u8) bool {
            return switch (expr) {
                .identifier => |s| std.mem.eql(u8, s, name),
                .binary_op => |bop| findIdent(bop.left, name) or findIdent(bop.right, name),
                .call => |call| blk: {
                    // Reject a wrapping `byteString(...)` call — that means
                    // the unwrap didn't happen.
                    if (std.mem.eql(u8, call.callee, "byteString")) break :blk false;
                    for (call.args) |a| if (findIdent(a, name)) break :blk true;
                    break :blk false;
                },
                else => false,
            };
        }
    };

    const stmt_0 = c.methods[0].body[0];
    try std.testing.expect(stmt_0 == .expr_stmt);
    const lit = Finder.find(stmt_0.expr_stmt.expr);
    try std.testing.expect(lit != null);
    try std.testing.expectEqualStrings("006a", lit.?);

    const stmt_1 = c.methods[0].body[1];
    try std.testing.expect(stmt_1 == .expr_stmt);
    try std.testing.expect(Finder.findIdent(stmt_1.expr_stmt.expr, "data"));
}

test "parse IfElse contract (Go)" {
    const source =
        \\package contract
        \\
        \\import "runar"
        \\
        \\type IfElse struct {
        \\  runar.SmartContract
        \\  Limit runar.Int `runar:"readonly"`
        \\}
        \\
        \\func (c *IfElse) Check(value runar.Int, mode runar.Bool) {
        \\  result := runar.Int(0)
        \\  if mode {
        \\    result = value + c.Limit
        \\  } else {
        \\    result = value - c.Limit
        \\  }
        \\  runar.Assert(result > 0)
        \\}
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseGo(arena.allocator(), source, "IfElse.runar.go");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    try std.testing.expect(r.contract != null);
    const c = r.contract.?;
    try std.testing.expectEqual(@as(usize, 1), c.methods.len);
    // Body: short var decl + if-else + assert = 3 statements
    try std.testing.expectEqual(@as(usize, 3), c.methods[0].body.len);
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

// ============================================================================
// F-010: a method is a contract method only if its receiver IS the contract.
// This tier refused shape A only by accident (it errored on ANY struct not
// embedding a runar base, so a helper struct was refused but a method on an
// undeclared type, or declared before the contract struct, got through the
// empty-contract-name gate). The rule (user decision R9), diagnostics
// verbatim in all seven tiers:
//   - the contract is THE struct embedding a runar base; others are ignored;
//   - zero or several such structs refuse the file;
//   - a method whose receiver (value or pointer) is another type refuses it;
//   - a free function, exported or not, is a private helper.
// Proves: this tier's .runar.go diagnostics and method set per shape.
// Does NOT prove: the other tiers, or anything on chain.
// ============================================================================

const f010_prelude = "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n";
const f010_guarded = "\ntype Guarded struct {\n\trunar.SmartContract\n\tPubKey runar.PubKey `runar:\"readonly\"`\n}\n" ++
    "\nfunc (c *Guarded) Unlock(sig runar.Sig) {\n\trunar.Assert(runar.CheckSig(sig, c.PubKey))\n}\n";
const f010_receiver_error = "method 'Drain' has receiver type 'Unrelated', not the contract type 'Guarded'; methods on other types are not allowed";

fn f010Unrelated(comptime recv: []const u8) []const u8 {
    return "\ntype Unrelated struct{}\n\nfunc (" ++ recv ++ ") Drain(amount runar.Bigint) {\n\trunar.Assert(true)\n}\n";
}

/// Every error is `file:line:col: message`; compare the message part.
fn f010ExpectOnlyError(source: []const u8, want: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseGo(arena.allocator(), source, "Guarded.runar.go");
    // The one refusal is the expected outcome; print only an unexpected set.
    if (r.errors.len != 1) for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 1), r.errors.len);
    try std.testing.expect(std.mem.endsWith(u8, r.errors[0], want));
    try std.testing.expect(std.mem.endsWith(u8, r.errors[0][0 .. r.errors[0].len - want.len], ": "));
}

fn f010ExpectMethods(source: []const u8, want: []const []const u8, want_public: []const bool) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseGo(arena.allocator(), source, "Guarded.runar.go");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract.?;
    try std.testing.expectEqual(want.len, c.methods.len);
    for (c.methods, want, want_public) |m, name, public| {
        try std.testing.expectEqualStrings(name, m.name);
        try std.testing.expectEqual(public, m.is_public);
    }
}

test "F-010: a method on another type is refused (value/pointer, before/after, undeclared)" {
    try f010ExpectOnlyError(f010_prelude ++ f010_guarded ++ comptime f010Unrelated("u Unrelated"), f010_receiver_error);
    try f010ExpectOnlyError(f010_prelude ++ f010_guarded ++ comptime f010Unrelated("u *Unrelated"), f010_receiver_error);
    try f010ExpectOnlyError(f010_prelude ++ comptime f010Unrelated("u Unrelated") ++ f010_guarded, f010_receiver_error);
    try f010ExpectOnlyError(f010_prelude ++ comptime f010Unrelated("u *Unrelated") ++ f010_guarded, f010_receiver_error);
    try f010ExpectOnlyError(f010_prelude ++ f010_guarded ++ "\nfunc (u Unrelated) Drain(amount runar.Bigint) {\n\trunar.Assert(true)\n}\n", f010_receiver_error);
}

test "F-010: value- and pointer-receiver methods on the contract are kept" {
    try f010ExpectMethods(
        f010_prelude ++ f010_guarded ++ "\nfunc (c Guarded) Drain(amount runar.Bigint) {\n\trunar.Assert(amount > 0)\n}\n",
        &.{ "unlock", "drain" },
        &.{ true, true },
    );
}

test "F-010: an exported free function is a private helper" {
    try f010ExpectMethods(
        f010_prelude ++ f010_guarded ++ "\nfunc Drain(amount runar.Bigint) {\n\trunar.Assert(true)\n}\n",
        &.{ "unlock", "drain" },
        &.{ true, false },
    );
}

test "F-010: a helper struct never renames the contract or replaces its properties" {
    const helper = "\ntype Helper struct {\n\tAmount runar.Bigint\n}\n";
    inline for (.{ f010_prelude ++ f010_guarded ++ helper, f010_prelude ++ helper ++ f010_guarded }) |source| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const r = parseGo(arena.allocator(), source, "Guarded.runar.go");
        for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
        try std.testing.expectEqual(@as(usize, 0), r.errors.len);
        const c = r.contract.?;
        try std.testing.expectEqualStrings("Guarded", c.name);
        try std.testing.expectEqual(@as(usize, 1), c.properties.len);
        try std.testing.expectEqualStrings("pubKey", c.properties[0].name);
    }
}

test "F-010: a file with no contract struct is refused" {
    try f010ExpectOnlyError(f010_prelude ++ "\ntype Helper struct {\n\tAmount runar.Bigint\n}\n", "no Rúnar contract struct found in Go source");
}

test "F-010: a file with two contract structs is refused" {
    try f010ExpectOnlyError(
        f010_prelude ++ f010_guarded ++ "\ntype Other struct {\n\trunar.StatefulSmartContract\n\tCount runar.Bigint\n}\n",
        "multiple Rúnar contract structs found in Go source: 'Guarded' and 'Other'; exactly one struct may embed runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract",
    );
}

// N-018: a free `init`/`main` is not an ordinary private helper. Real Go
// reserves both names for the package initializer / entry point, which can
// never be called as a function; the Go/Rust/Python/Java tiers already skip
// it (TS/Ruby carried the identical bug and are fixed alongside this one;
// see their own suites).
//
// A 0-param free `init()` is not a case this test reaches: the existing
// init-extraction pass below (`m.name == "init" and m.params.len == 0`)
// already absorbs it regardless of receiver. A free `init` WITH a parameter
// does reach the skip added by F-010's standalone-function loop.
test "N-018: a free init(param)/main() is dropped, not kept as a private helper" {
    try f010ExpectMethods(
        f010_prelude ++ f010_guarded ++
            "\nfunc main() {\n\trunar.Assert(true)\n}\n" ++
            "\nfunc init(amount runar.Bigint) {\n\trunar.Assert(amount > 0)\n}\n",
        &.{"unlock"},
        &.{true},
    );
}

// N-018: the unnamed receiver `(T)` must leave the receiver unreferenceable.
// Real Go forbids referencing an unnamed receiver in the method body at all
// -- there is no name bound to it. This tier instead defaulted the unnamed
// receiver's name to "c" AND (independently) hardcoded "c"/"self"/"m" as
// always meaning "the receiver" regardless of the actual declared name, so
// a parameter literally named `c` was silently read as the contract's own
// `PubKey` -- `this.pubKey`, not the parameter. The TS/Ruby reference
// already gets this right; Go, Rust, Python and Java carried the identical
// hardcoded-alias bug and are fixed alongside this one (see their own
// suites).
//
// Proves: this tier's .runar.go parser never treats a same-spelled
// non-receiver identifier as the contract's self, for an unnamed receiver;
// `c.PubKey` parses as a property_access on the parameter `c`, not on
// "this". Does NOT prove: the other six tiers.
test "N-018: unnamed receiver's parameter named c is not self" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const source = f010_prelude ++ f010_guarded ++
        "\nfunc (Guarded) CheckC(c runar.PubKey) {\n\trunar.Assert(c.PubKey)\n}\n";
    const r = parseGo(arena.allocator(), source, "Guarded.runar.go");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract.?;
    var method: ?MethodNode = null;
    for (c.methods) |m| {
        if (std.mem.eql(u8, m.name, "checkC")) method = m;
    }
    try std.testing.expect(method != null);
    const stmt = method.?.body[0];
    const call = switch (stmt) {
        .expr_stmt => |es| switch (es.expr) {
            .call => |call| call,
            else => return error.TestExpectedCall,
        },
        else => return error.TestExpectedExprStmt,
    };
    const pa = switch (call.args[0]) {
        .property_access => |pa| pa,
        else => return error.TestExpectedPropertyAccess,
    };
    try std.testing.expectEqualStrings("c", pa.object);
    try std.testing.expectEqualStrings("pubKey", pa.property);
}

// F-0272 (CX-BUG-039): a parameter or local whose camelCase name equals the
// method receiver's is refused at the binding. Selector resolution compares
// against one method-wide receiver name, so `c := a + 1; c.K` inside a branch
// compiled as a read of the contract property K. The receiver name is also
// reset at every `func`, so a free function never inherits the previous
// method's receiver (it used to start as "c").
// Proves: each binding form is refused with the shared sentence, and a free
// function's parameter spelled like an earlier receiver is not.
// Does NOT prove: the other tiers (conformance/negatives/
// f0272-go-receiver-shadow-parity.test.ts).
const f0272_head = "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" ++
    "type Shadow struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n";

fn f0272Src(comptime sig: []const u8, comptime body: []const u8) []const u8 {
    return f0272_head ++ "func (c *Shadow) Unlock(" ++ sig ++ ") {\n" ++ body ++ "\n\trunar.Assert(c.K == a)\n}\n";
}

fn f0272Msg(comptime name: []const u8) []const u8 {
    return "'" ++ name ++ "' shadows the method receiver 'c' (names are compared after camelCase conversion); shadowing the receiver is not supported in .runar.go source, rename it";
}

fn f0272ExpectError(source: []const u8, want: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseGo(arena.allocator(), source, "Shadow.runar.go");
    for (r.errors) |err| {
        if (std.mem.endsWith(u8, err, want)) return;
    }
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    return error.TestExpectedShadowDiagnostic;
}

test "F-0272: a binding that shadows the receiver is refused" {
    try f0272ExpectError(comptime f0272Src("a runar.Bigint", "\tif a > 0 {\n\t\tc := a + 1\n\t\trunar.Assert(c.K == 2)\n\t}"), comptime f0272Msg("c"));
    try f0272ExpectError(comptime f0272Src("a runar.Bigint", "\tif a > 0 {\n\t\tC := a + 1\n\t\trunar.Assert(C == 2)\n\t}"), comptime f0272Msg("C"));
    try f0272ExpectError(comptime f0272Src("a runar.Bigint", "\tif a > 0 {\n\t\tvar c runar.Bigint = a\n\t\trunar.Assert(c == 2)\n\t}"), comptime f0272Msg("c"));
    try f0272ExpectError(comptime f0272Src("a runar.Bigint", "\tfor c := 0; c < 2; c++ {\n\t\trunar.Assert(a == a)\n\t}"), comptime f0272Msg("c"));
    try f0272ExpectError(comptime f0272Src("a runar.Bigint, C runar.Bigint", "\trunar.Assert(C == 2)"), comptime f0272Msg("C"));
}

test "F-0272: a renamed binding and a free function's c are accepted" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const source = comptime f0272Src("a runar.Bigint", "\tif a > 0 {\n\t\tx := a + 1\n\t\trunar.Assert(x == helper(x))\n\t}") ++
        "\nfunc helper(c runar.Bigint) runar.Bigint {\n\treturn c\n}\n";
    const r = parseGo(arena.allocator(), source, "Shadow.runar.go");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
}

// F-0274 (CX-BUG-045): a binding spelled `true` or `false` is refused with
// the shared sentence. In Go those are predeclared constants, not keywords,
// so the binding is legal Go; this tier accepted it and then read every
// later `true` / `false` as the literal.
// Proves: each binding form is refused; a parameter `True` is an ordinary
// name. Does NOT prove: the other tiers.
const f0274_head = "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" ++
    "type B struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n";

fn f0274Src(comptime helper: []const u8, comptime body: []const u8) []const u8 {
    return f0274_head ++ helper ++ "\nfunc (c *B) Unlock(a runar.Bigint, b runar.Bool) {\n" ++ body ++ "\n\trunar.Assert(a == c.K)\n}\n";
}

fn f0274Msg(comptime n: []const u8) []const u8 {
    return "'" ++ n ++ "' shadows the predeclared constant '" ++ n ++ "'; shadowing true or false is not supported in .runar.go source, rename it";
}

test "F-0274: a binding spelled true or false is refused" {
    try f0272ExpectError(comptime f0274Src("\nfunc pick(true runar.Bool) runar.Bool {\n\treturn true\n}\n", "\trunar.Assert(pick(b))"), comptime f0274Msg("true"));
    try f0272ExpectError(comptime f0274Src("", "\tfalse := b\n\trunar.Assert(false)"), comptime f0274Msg("false"));
    try f0272ExpectError(comptime f0274Src("", "\tvar true runar.Bool = b\n\trunar.Assert(true)"), comptime f0274Msg("true"));
    try f0272ExpectError(comptime f0274Src("", "\tfor true := 0; true < 2; true++ {\n\t\trunar.Assert(b)\n\t}"), comptime f0274Msg("true"));
}

// F-0718 (CL-BUG-159): only a name may stand left of `:=`. A parenthesised name
// and a `runar.` member parse to an identifier, so this tier declared a local
// named after them.
// Proves: each left side is refused. Does NOT prove: the other tiers (see
// conformance/negatives/f0718-go-define-non-name-parity.test.ts).
test "F-0718: a non-name left side of := is refused" {
    const want = "the left side of := must be an identifier";
    try f0272ExpectError(comptime f0274Src("", "\tc.K := a"), want);
    try f0272ExpectError(comptime f0274Src("", "\t(y) := a"), want);
    try f0272ExpectError(comptime f0274Src("", "\trunar.Abs := a"), want);
    try f0272ExpectError(comptime f0274Src("", "\trunar.Bigint(y) := a"), want);
    try f0272ExpectError(comptime f0274Src("", "\ta + 1 := a"), want);
}

test "F-0274: a parameter named True is an ordinary name" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = parseGo(arena.allocator(), comptime f0274Src("\nfunc pick(True runar.Bool) runar.Bool {\n\treturn True\n}\n", "\trunar.Assert(pick(b))"), "B.runar.go");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
}

// F-0279 (CX-BUG-054): the unnamed POINTER receiver `(*T)` binds no name
// either. This tier used to keep the previous func's receiver name (or the
// initial "c") for that shape, so `c.PubKey` was read as the contract's own
// property. The reset at the top of every func (F-0272) fixes it.
// Proves: under `(*Guarded)`, a parameter named c is not self.
// Does NOT prove: the other six tiers.
test "F-0279: unnamed pointer receiver's parameter named c is not self" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const source = f010_prelude ++ f010_guarded ++
        "\nfunc (*Guarded) CheckC(c runar.PubKey) {\n\trunar.Assert(c.PubKey)\n}\n";
    const r = parseGo(arena.allocator(), source, "Guarded.runar.go");
    for (r.errors) |err| std.debug.print("ERROR: {s}\n", .{err});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    var method: ?MethodNode = null;
    for (r.contract.?.methods) |m| {
        if (std.mem.eql(u8, m.name, "checkC")) method = m;
    }
    try std.testing.expect(method != null);
    const call = switch (method.?.body[0]) {
        .expr_stmt => |es| switch (es.expr) {
            .call => |call| call,
            else => return error.TestExpectedCall,
        },
        else => return error.TestExpectedExprStmt,
    };
    const pa = switch (call.args[0]) {
        .property_access => |pa| pa,
        else => return error.TestExpectedPropertyAccess,
    };
    try std.testing.expectEqualStrings("c", pa.object);
}

// F-0272 / F-0274 round 2: a named result is a binding like a parameter.
// This tier skipped the result list, so `(C runar.Bigint) { return C.K }`
// read the contract property and `(true runar.Bool) { return true }` returned
// the literal. Proves: both are refused with the shared sentences.
// Does NOT prove: the other tiers.
test "F-0272/F-0274: a named result is checked like a parameter" {
    try f0272ExpectError(f0272_head ++ "func (c *Shadow) Unlock(a runar.Bigint) {\n\trunar.Assert(c.pick(a) == a)\n}\n\n" ++
        "func (c *Shadow) pick(x runar.Bigint) (C runar.Bigint) {\n\treturn C.K\n}\n", comptime f0272Msg("C"));
    try f0272ExpectError(f0272_head ++ "func pick(x runar.Bool) (true runar.Bool) {\n\treturn true\n}\n\n" ++
        "func (c *Shadow) Unlock(a runar.Bigint, b runar.Bool) {\n\trunar.Assert(pick(b) == b)\n\trunar.Assert(a == c.K)\n}\n", comptime f0274Msg("true"));
}

// F-0274 round 2 (review): a package-scope const, var, type or func spelled
// `true` / `false` shadows the predeclared constant for the whole file. The
// parser skipped package-scope const/var, so `const true = false` compiled
// with every later `true` read as the literal.
// Proves: each form is refused with the shared sentence. Does NOT prove: the
// other tiers.
fn f0274Pkg(comptime decl: []const u8, comptime body: []const u8) []const u8 {
    return "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" ++ decl ++ "\n\n" ++
        "type B struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n" ++
        "func (c *B) Unlock(a runar.Bigint, b runar.Bool) {\n" ++ body ++ "\n\trunar.Assert(a == c.K)\n}\n";
}

test "F-0274: a package-scope binding spelled true or false is refused" {
    try f0272ExpectError(comptime f0274Pkg("const true = false", "\trunar.Assert(true == b)"), comptime f0274Msg("true"));
    try f0272ExpectError(comptime f0274Pkg("var false = true", "\trunar.Assert(false == b)"), comptime f0274Msg("false"));
    try f0272ExpectError(comptime f0274Pkg("const (\n\tx    = 1\n\ttrue = false\n)", "\trunar.Assert(true == b)"), comptime f0274Msg("true"));
    try f0272ExpectError(comptime f0274Pkg("func true() runar.Bool {\n\treturn false\n}", "\trunar.Assert(b)"), comptime f0274Msg("true"));
}
