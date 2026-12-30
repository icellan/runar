//! F-0935 (warning): a key listed twice in one `checkMultiSig` key list.
//!
//! OP_CHECKMULTISIG treats every entry of the list as a separate key, so the
//! holder of a key listed twice can supply two of the required signatures. This
//! can be meant (a weighted signer), so it is a warning. Port of
//! packages/runar-compiler/src/passes/multisig-repeated-key.ts; see its header
//! for what the rule does not follow.

const std = @import("std");
const types = @import("../ir/types.zig");

const Allocator = std.mem.Allocator;
const Expression = types.Expression;
const Statement = types.Statement;
const CompilerDiagnostic = types.CompilerDiagnostic;

/// F-0935: the shared warning text (method name, key).
pub const REPEATED_KEY_FMT =
    "checkMultiSig() in method '{s}' lists the key '{s}' more than once; each listing counts as a " ++
    "separate key, so the holder of that key can supply more than one of the required signatures";

const Error = Allocator.Error;

/// `id` is equal for equal keys, `shown` goes in the text.
const Key = struct { id: []const u8, shown: []const u8 };

const Walk = struct {
    /// Working memory, freed at the end of the pass.
    arena: Allocator,
    /// Owns the messages.
    allocator: Allocator,
    method: []const u8 = "",
    /// Every array literal a local was given so far.
    lists: std.StringHashMapUnmanaged([]const []const Expression) = .empty,
    seen_texts: std.StringHashMapUnmanaged(void) = .empty,
    out: *std.ArrayListUnmanaged(CompilerDiagnostic),

    fn keyOf(w: *Walk, e: Expression) Error!?Key {
        switch (e) {
            .identifier => |name| return .{ .id = try std.fmt.allocPrint(w.arena, "local {s}", .{name}), .shown = name },
            .property_access => |pa| return .{
                .id = try std.fmt.allocPrint(w.arena, "{s} {s}", .{ pa.object, pa.property }),
                .shown = pa.property,
            },
            .literal_bytes => |b| {
                const v = try std.ascii.allocLowerString(w.arena, b.value);
                return .{ .id = try std.fmt.allocPrint(w.arena, "hex {s}", .{v}), .shown = v };
            },
            .index_access => |ia| {
                const base = (try w.keyOf(ia.object)) orelse return null;
                const n = switch (ia.index) {
                    .literal_int => |i| i,
                    else => return null,
                };
                return .{
                    .id = try std.fmt.allocPrint(w.arena, "{s}[{d}]", .{ base.id, n }),
                    .shown = try std.fmt.allocPrint(w.arena, "{s}[{d}]", .{ base.shown, n }),
                };
            },
            else => return null,
        }
    }

    fn literals(w: *Walk, e: Expression) Error![]const []const Expression {
        switch (e) {
            .array_literal => |elems| {
                const one = try w.arena.alloc([]const Expression, 1);
                one[0] = elems;
                return one;
            },
            .identifier => |name| return w.lists.get(name) orelse &.{},
            .ternary => |t| return std.mem.concat(w.arena, []const Expression, &.{
                try w.literals(t.then_expr),
                try w.literals(t.else_expr),
            }),
            else => return &.{},
        }
    }

    fn give(w: *Walk, name: []const u8, value: Expression) Error!void {
        const found = try w.literals(value);
        if (found.len == 0) return;
        const before = w.lists.get(name) orelse &.{};
        try w.lists.put(w.arena, name, try std.mem.concat(w.arena, []const Expression, &.{ before, found }));
    }

    fn check(w: *Walk, keys: []const Expression) Error!void {
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        for (keys) |k| {
            const key = (try w.keyOf(k)) orelse continue;
            if (!(try seen.getOrPut(w.arena, key.id)).found_existing) continue;
            const text = try std.fmt.allocPrint(w.arena, REPEATED_KEY_FMT, .{ w.method, key.shown });
            if ((try w.seen_texts.getOrPut(w.arena, text)).found_existing) continue;
            const owned = try w.allocator.dupe(u8, text);
            errdefer w.allocator.free(owned);
            try w.out.append(w.allocator, .{ .message = owned, .owned_message = true, .severity = .warning });
        }
    }

    fn stmts(w: *Walk, list: []const Statement) Error!void {
        for (list) |s| switch (s) {
            .expr_stmt => |e| try w.expr(e.expr),
            .const_decl => |cd| {
                try w.expr(cd.value);
                try w.give(cd.name, cd.value);
            },
            .let_decl => |ld| if (ld.value) |v| {
                try w.expr(v);
                try w.give(ld.name, v);
            },
            .assign => |a| {
                try w.expr(a.value);
                if (!a.target_is_property) try w.give(a.target, a.value);
            },
            .assert_stmt => |a| try w.expr(a.condition),
            .if_stmt => |i| {
                try w.expr(i.condition);
                try w.stmts(i.then_body);
                if (i.else_body) |eb| try w.stmts(eb);
            },
            .for_stmt => |f| try w.stmts(f.body),
            .return_stmt => |r| if (r.value) |v| try w.expr(v),
        };
    }

    fn expr(w: *Walk, e: Expression) Error!void {
        switch (e) {
            .call => |call| {
                for (call.args) |a| try w.expr(a);
                if (call.args.len == 2 and std.mem.eql(u8, call.callee, "checkMultiSig")) {
                    for (try w.literals(call.args[1])) |keys| try w.check(keys);
                }
            },
            .method_call => |mc| for (mc.args) |a| try w.expr(a),
            .binary_op => |b| {
                try w.expr(b.left);
                try w.expr(b.right);
            },
            .unary_op => |u| try w.expr(u.operand),
            .increment => |i| try w.expr(i.operand),
            .decrement => |d| try w.expr(d.operand),
            .ternary => |t| {
                try w.expr(t.condition);
                try w.expr(t.then_expr);
                try w.expr(t.else_expr);
            },
            .index_access => |ia| {
                try w.expr(ia.object);
                try w.expr(ia.index);
            },
            .array_literal => |elems| for (elems) |el| try w.expr(el),
            else => {},
        }
    }
};

/// Append the F-0935 warnings of a contract to `out`, in source order. The
/// messages are allocated with `allocator`.
pub fn warn(allocator: Allocator, contract: types.ContractNode, out: *std.ArrayListUnmanaged(CompilerDiagnostic)) Error!void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var w: Walk = .{ .arena = arena.allocator(), .allocator = allocator, .out = out };
    for (contract.methods) |m| {
        w.method = m.name;
        w.lists = .empty;
        try w.stmts(m.body);
    }
}
