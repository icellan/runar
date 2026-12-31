//! Build tool: gives the operators in `.runar.zig` contracts Script semantics
//! for native tests (F-0199). The runtime is script_operators.zig.
//!
//!     runar-script-operators <source dir> <output dir>
//!
//! It copies the source directory. Next to every `X.runar.zig` it writes
//! `X.script.zig`, the same contract with its operators turned into calls, and in
//! every other `.zig` file it points `@import("X.runar.zig")` at that twin. An
//! `@embedFile("X.runar.zig")`, as for a compile check, still reads the original.
//! Line numbers stay the same. The twin of a contract it cannot rewrite is a
//! compile error that says why, so the contract can still be compile-checked but
//! not run natively.
//!
//! It imports nothing but std, so its tests run on their own.

const std = @import("std");
const Ast = std.zig.Ast;

const contract_suffix = ".runar.zig";
const twin_suffix = ".script.zig";
const rt = "runar.script_operators.";

const Error = error{OutOfMemory};

pub fn main(init: std.process.Init) !void {
    var args = std.process.Args.Iterator.init(init.minimal.args);
    _ = args.next();
    const source_path = args.next() orelse return error.MissingSourceDirectory;
    const output_path = args.next() orelse return error.MissingOutputDirectory;

    const gpa = init.gpa;
    const io = init.io;
    const cwd = std.Io.Dir.cwd();
    var source = try cwd.openDir(io, source_path, .{ .iterate = true });
    defer source.close(io);
    var output = try cwd.openDir(io, output_path, .{});
    defer output.close(io);

    var walker = try source.walkSelectively(gpa);
    defer walker.deinit();
    while (try walker.next(io)) |entry| {
        switch (entry.kind) {
            .directory => {
                if (std.mem.startsWith(u8, entry.basename, ".") or std.mem.eql(u8, entry.basename, "zig-out") or
                    std.mem.eql(u8, entry.basename, "zig-pkg")) continue;
                try output.createDirPath(io, entry.path);
                try walker.enter(io, entry);
            },
            .file => {
                if (!std.mem.endsWith(u8, entry.basename, ".zig")) {
                    try entry.dir.copyFile(entry.basename, output, entry.path, io, .{});
                    continue;
                }
                const text = try entry.dir.readFileAlloc(io, entry.basename, gpa, .limited(16 * 1024 * 1024));
                defer gpa.free(text);
                const contract = std.mem.endsWith(u8, entry.basename, contract_suffix);
                const text_z = try gpa.allocSentinel(u8, text.len, 0);
                defer gpa.free(text_z);
                @memcpy(text_z, text);
                const rewritten = try rewrite(gpa, text_z, entry.path, contract);
                defer gpa.free(rewritten);
                if (contract) {
                    try output.writeFile(io, .{ .sub_path = entry.path, .data = text });
                    const stem = entry.path[0 .. entry.path.len - contract_suffix.len];
                    const twin = try std.mem.concat(gpa, u8, &.{ stem, twin_suffix });
                    defer gpa.free(twin);
                    try output.writeFile(io, .{ .sub_path = twin, .data = rewritten });
                } else {
                    try output.writeFile(io, .{ .sub_path = entry.path, .data = rewritten });
                }
            },
            else => {},
        }
    }
}

const Edit = struct {
    at: usize,
    end: usize,
    text: []const u8,
    /// At one place: closing brackets, then opening calls, the outermost first,
    /// then the token that is replaced.
    rank: enum(u2) { close, open, replace },
    span: usize = 0,

    fn before(_: void, a: Edit, b: Edit) bool {
        if (a.at != b.at) return a.at < b.at;
        if (a.rank != b.rank) return @intFromEnum(a.rank) < @intFromEnum(b.rank);
        return a.span > b.span;
    }
};

const Rewriter = struct {
    arena: std.mem.Allocator,
    ast: *const Ast,
    path: []const u8,
    edits: std.ArrayList(Edit) = .empty,
    /// The first form without a Script counterpart.
    refusal: ?[]const u8 = null,

    fn refuse(self: *Rewriter, node: Ast.Node.Index, why: []const u8) Error!void {
        if (self.refusal != null) return;
        const at = self.ast.tokenStart(self.ast.firstToken(node));
        const line = std.mem.count(u8, self.ast.source[0..at], "\n") + 1;
        self.refusal = try std.fmt.allocPrint(self.arena, "{s}:{d}: {s}", .{ self.path, line, why });
    }

    fn start(self: *Rewriter, node: Ast.Node.Index) usize {
        return self.ast.tokenStart(self.ast.firstToken(node));
    }

    fn end(self: *Rewriter, node: Ast.Node.Index) usize {
        const last = self.ast.lastToken(node);
        return self.ast.tokenStart(last) + self.ast.tokenSlice(last).len;
    }

    /// `prefix` before the node and `)` after it. An argument's wrapper goes
    /// around the operator call that covers the same source.
    fn wrap(self: *Rewriter, node: Ast.Node.Index, prefix: []const u8, kind: enum { operator, argument }) Error!void {
        const from = self.start(node);
        const to = self.end(node);
        try self.edits.append(self.arena, .{ .at = from, .end = from, .text = prefix, .rank = .open, .span = to - from + @intFromEnum(kind) });
        try self.edits.append(self.arena, .{ .at = to, .end = to, .text = ")", .rank = .close });
    }

    fn replace(self: *Rewriter, token: Ast.TokenIndex, text: []const u8) Error!void {
        const at = self.ast.tokenStart(token);
        try self.edits.append(self.arena, .{ .at = at, .end = at + self.ast.tokenSlice(token).len, .text = text, .rank = .replace });
    }

    /// `a op b` becomes `runar.script_operators.<function>("op", a , b)`.
    fn operator(self: *Rewriter, node: Ast.Node.Index, function: []const u8) Error!void {
        const token = self.ast.nodeMainToken(node);
        const op = self.ast.tokenSlice(token);
        const prefix = if (std.mem.eql(u8, function, "assign"))
            try std.fmt.allocPrint(self.arena, rt ++ "assign(\"{s}\", &", .{op[0 .. op.len - 1]})
        else if (std.mem.endsWith(u8, function, "equal"))
            try std.fmt.allocPrint(self.arena, "{s}" ++ rt ++ "equal(", .{if (function[0] == '!') "!" else ""})
        else
            try std.fmt.allocPrint(self.arena, rt ++ "{s}(\"{s}\", ", .{ function, op });
        try self.wrap(node, prefix, .operator);
        try self.replace(token, ",");
    }

    fn call(self: *Rewriter, node: Ast.Node.Index) Error!void {
        var buf: [1]Ast.Node.Index = undefined;
        const full = self.ast.fullCall(&buf, node) orelse return;
        const name_token = self.ast.lastToken(full.ast.fn_expr);
        const name = self.ast.tokenSlice(name_token);
        const first = self.ast.firstToken(full.ast.fn_expr);
        const is = std.mem.eql;
        const builtin = name_token == first + 2 and is(u8, self.ast.tokenSlice(first), "runar");
        if (builtin and is(u8, name, "assert")) return self.replace(name_token, "script_operators.assert");
        const outputs = !builtin and (is(u8, name, "addOutput") or is(u8, name, "addRawOutput") or is(u8, name, "addDataOutput"));
        if (!builtin and !outputs) return;
        const raw_first = is(u8, name, "num2bin") or is(u8, name, "int2str") or is(u8, name, "pack");
        for (full.ast.params, 0..) |param, i| {
            // These take their type from the parameter, and hold no raw number.
            if (self.typedByUse(param)) continue;
            try self.wrap(param, if (outputs) rt ++ "output(" else if (raw_first and i == 0) rt ++ "num2binOperand(" else rt ++ "argument(", .argument);
        }
    }

    fn typedByUse(self: *Rewriter, node: Ast.Node.Index) bool {
        return switch (self.ast.nodeTag(node)) {
            .number_literal, .address_of, .enum_literal => true,
            .builtin_call_two, .builtin_call_two_comma => std.mem.eql(u8, self.ast.tokenSlice(self.ast.nodeMainToken(node)), "@intCast"),
            else => false,
        };
    }

    fn zigBuiltin(self: *Rewriter, node: Ast.Node.Index) Error!void {
        const token = self.ast.nodeMainToken(node);
        const name = self.ast.tokenSlice(token);
        const is = std.mem.eql;
        // The .runar.zig parsers lower @divTrunc to OP_DIV, and @mod to its floored
        // value (F-0548). They refuse @divFloor and @rem.
        if (is(u8, name, "@divTrunc") or is(u8, name, "@divFloor")) return self.replace(token, rt ++ "divTrunc");
        if (is(u8, name, "@rem")) return self.replace(token, rt ++ "rem");
        if (is(u8, name, "@mod")) return self.replace(token, rt ++ "mod");
        if (is(u8, name, "@intCast")) {
            var buf: [2]Ast.Node.Index = undefined;
            for (self.ast.builtinCallParams(&buf, node) orelse &.{}) |param| try self.wrap(param, rt ++ "argument(", .argument);
            return;
        }
        if (is(u8, name, "@import") or is(u8, name, "@as") or is(u8, name, "@This")) return;
        return self.refuse(node, "this Zig builtin has no Script counterpart in a contract");
    }

    /// Marks a public method with a mutable contract as a spend.
    fn method(self: *Rewriter, node: Ast.Node.Index) Error!void {
        var buf: [1]Ast.Node.Index = undefined;
        const proto = self.ast.fullFnProto(&buf, node) orelse return;
        if (proto.visib_token == null) return;
        var params = proto.iterate(self.ast);
        const receiver = params.next() orelse return;
        const receiver_name = receiver.name_token orelse return;
        const first = self.ast.firstToken(receiver.type_expr orelse return);
        if (self.ast.tokenTag(first) != .asterisk or self.ast.tokenTag(first + 1) == .keyword_const) return;
        var args: std.ArrayList(u8) = .empty;
        while (params.next()) |param| {
            const token = param.name_token orelse continue;
            const name = self.ast.tokenSlice(token);
            const kind = param.type_expr orelse continue;
            // The other types hold no script number.
            if (std.mem.eql(u8, name, "_") or !std.mem.eql(u8, self.ast.getNodeSource(kind), "i64")) continue;
            try args.appendSlice(self.arena, if (args.items.len == 0) " " else ", ");
            try args.appendSlice(self.arena, name);
        }
        const self_name = self.ast.tokenSlice(receiver_name);
        const text = try std.fmt.allocPrint(
            self.arena,
            " const __runar_spend = " ++ rt ++ "enter({s}, .{{{s}{s}}}); defer __runar_spend.leave({s});",
            .{ self_name, args.items, if (args.items.len == 0) "" else " ", self_name },
        );
        const body = self.ast.nodeData(node).node_and_node[1];
        const at = self.ast.tokenStart(self.ast.nodeMainToken(body)) + 1;
        try self.edits.append(self.arena, .{ .at = at, .end = at, .text = text, .rank = .close });
    }

    fn visit(self: *Rewriter, node: Ast.Node.Index) Error!void {
        switch (self.ast.nodeTag(node)) {
            .add, .sub, .mul, .div, .mod, .shl, .shr, .bit_and, .bit_or, .bit_xor => try self.operator(node, "binary"),
            .less_than, .less_or_equal, .greater_than, .greater_or_equal => try self.operator(node, "compare"),
            .equal_equal => try self.operator(node, "equal"),
            .bang_equal => try self.operator(node, "!equal"),
            .assign_add, .assign_sub, .assign_mul, .assign_div, .assign_mod, .assign_shl, .assign_shr, .assign_bit_and, .assign_bit_or, .assign_bit_xor => try self.operator(node, "assign"),
            .bit_not, .negation => {
                const operand = self.ast.nodeData(node).node;
                const negation = self.ast.nodeTag(node) == .negation;
                if (negation and self.ast.nodeTag(operand) == .number_literal) return;
                const to = self.end(node);
                try self.replace(self.ast.nodeMainToken(node), if (negation) rt ++ "negate(" else rt ++ "invert(");
                try self.edits.append(self.arena, .{ .at = to, .end = to, .text = ")", .rank = .close });
            },
            .call, .call_comma, .call_one, .call_one_comma => try self.call(node),
            .builtin_call, .builtin_call_comma, .builtin_call_two, .builtin_call_two_comma => try self.zigBuiltin(node),
            .fn_decl => try self.method(node),
            .@"switch", .switch_comma => return self.refuse(node, "a switch compares with Zig's ==; use if in a contract"),
            .add_wrap, .sub_wrap, .mul_wrap, .add_sat, .sub_sat, .mul_sat, .shl_sat, .negation_wrap, .assign_add_wrap, .assign_sub_wrap, .assign_mul_wrap, .assign_add_sat, .assign_sub_sat, .assign_mul_sat, .assign_shl_sat => return self.refuse(node, "a wrapping or saturating operator has no Script counterpart"),
            else => {},
        }
    }
};

fn refused(gpa: std.mem.Allocator, where: []const u8, why: []const u8) Error![]u8 {
    return std.fmt.allocPrint(gpa, "comptime {{\n    @compileError(\"{f}: {f}\");\n}}\n", .{
        std.zig.fmtString(where), std.zig.fmtString(why),
    });
}

/// The source with a contract's operators rewritten, or, for another file, with
/// its contract imports pointed at the rewritten twins. The caller frees it.
pub fn rewrite(gpa: std.mem.Allocator, source: [:0]const u8, path: []const u8, contract: bool) Error![]u8 {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var edits: std.ArrayList(Edit) = .empty;
    if (contract) {
        // Zig 0.16 takes the mode, 0.17 an options struct.
        const ast = try Ast.parse(arena, source, if (@hasDecl(Ast, "ParseOptions")) .{} else .zig);
        if (ast.errors.len != 0) return refused(gpa, path, "does not parse as Zig");
        if (std.mem.indexOf(u8, source, "const runar = @import(\"runar\");") == null)
            return refused(gpa, path, "a contract needs `const runar = @import(\"runar\");`");
        var rewriter: Rewriter = .{ .arena = arena, .ast = &ast, .path = path };
        for (1..ast.nodes.len) |i| try rewriter.visit(@enumFromInt(@as(u32, @intCast(i))));
        if (rewriter.refusal) |why| return refused(gpa, why, "the contract cannot run natively");
        edits = rewriter.edits;
    } else {
        var tokens = std.zig.Tokenizer.init(source);
        var import = false;
        while (true) {
            const token = tokens.next();
            const text = source[token.loc.start..token.loc.end];
            switch (token.tag) {
                .eof => break,
                .builtin => import = std.mem.eql(u8, text, "@import"),
                .l_paren => {},
                .string_literal => {
                    if (import and std.mem.endsWith(u8, text, contract_suffix ++ "\"")) {
                        const at = token.loc.end - 1 - contract_suffix.len;
                        try edits.append(arena, .{ .at = at, .end = token.loc.end - 1, .text = twin_suffix, .rank = .replace });
                    }
                    import = false;
                },
                else => import = false,
            }
        }
    }

    // Stable: a method's prologue and the closing brackets keep their order.
    std.mem.sort(Edit, edits.items, {}, Edit.before);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var pos: usize = 0;
    for (edits.items) |e| {
        try out.appendSlice(gpa, source[pos..e.at]);
        try out.appendSlice(gpa, e.text);
        pos = e.end;
    }
    try out.appendSlice(gpa, source[pos..]);
    return out.toOwnedSlice(gpa);
}
