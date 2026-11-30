//! F-0028 — the loop variable is read-only inside the loop body.
//!
//! The unrolled loop takes its trip count from the loop header alone and binds
//! the iterator to `start + k*step` at the top of every lap. A write to the
//! iterator in the body (`i = e`, `i += e`, `i++`, `--i`) therefore changes
//! nothing about which laps run: the source's skipped lap is still executed.
//! With a signature or hash check in lap 0 and a permissive arm in lap 1, that
//! phantom lap makes the predicate spendable by anyone (audit probe IterSkip).
//! This tier additionally dropped the write itself.
//!
//! `find` appends the location of every such write. It is scope-aware, because
//! shadowing the iterator is legal and compiles (N-046): a declaration of the
//! iterator's name in a block hides it for the rest of that block (its own
//! initializer still sees the loop variable), and a nested `for` declaring the
//! same name hides it for that loop's update and body.
//!
//! Two callers: the validator (diagnostics) and `anf_lower.lowerForStatement`
//! (backstop for callers that lower without validating). The rule and the
//! sentence are identical in all seven tiers.

const std = @import("std");
const types = @import("../ir/types.zig");

const Allocator = std.mem.Allocator;
const Statement = types.Statement;
const Expression = types.Expression;
const SourceLocation = types.SourceLocation;

/// The one sentence every tier emits; the argument is the loop variable.
pub const MESSAGE_FMT =
    "Cannot assign to '{s}' inside the loop body: the loop variable is read-only. " ++
    "The unrolled loop binds it to start + k*step on every lap and takes its trip count " ++
    "from the loop header alone, so a write to it in the body would not change which laps run";

pub const Writes = std.ArrayListUnmanaged(?SourceLocation);

fn isIdentifierNamed(e: Expression, iter: []const u8) bool {
    return switch (e) {
        .identifier => |name| std.mem.eql(u8, name, iter),
        else => false,
    };
}

fn exprWrites(allocator: Allocator, e: Expression, iter: []const u8, loc: ?SourceLocation, out: *Writes) Allocator.Error!void {
    switch (e) {
        .increment => |x| {
            if (isIdentifierNamed(x.operand, iter)) try out.append(allocator, loc);
            try exprWrites(allocator, x.operand, iter, loc, out);
        },
        .decrement => |x| {
            if (isIdentifierNamed(x.operand, iter)) try out.append(allocator, loc);
            try exprWrites(allocator, x.operand, iter, loc, out);
        },
        .binary_op => |b| {
            try exprWrites(allocator, b.left, iter, loc, out);
            try exprWrites(allocator, b.right, iter, loc, out);
        },
        .unary_op => |u| try exprWrites(allocator, u.operand, iter, loc, out),
        .call => |c| for (c.args) |a| try exprWrites(allocator, a, iter, loc, out),
        .method_call => |mc| for (mc.args) |a| try exprWrites(allocator, a, iter, loc, out),
        .ternary => |t| {
            try exprWrites(allocator, t.condition, iter, loc, out);
            try exprWrites(allocator, t.then_expr, iter, loc, out);
            try exprWrites(allocator, t.else_expr, iter, loc, out);
        },
        .index_access => |ia| {
            try exprWrites(allocator, ia.object, iter, loc, out);
            try exprWrites(allocator, ia.index, iter, loc, out);
        },
        .array_literal => |els| for (els) |el| try exprWrites(allocator, el, iter, loc, out),
        .literal_int, .literal_bool, .literal_bytes, .literal_bigint, .identifier, .property_access => {},
    }
}

fn statementWrites(allocator: Allocator, stmt: Statement, iter: []const u8, out: *Writes) Allocator.Error!void {
    switch (stmt) {
        .const_decl => |d| try exprWrites(allocator, d.value, iter, d.source_loc, out),
        .let_decl => |d| if (d.value) |v| try exprWrites(allocator, v, iter, d.source_loc, out),
        .assign => |a| {
            // `target` is a bare name; `this.i = e` is a property write, not a
            // write to a loop variable that happens to share the name.
            if (!a.target_is_property and std.mem.eql(u8, a.target, iter)) {
                try out.append(allocator, a.source_loc);
            }
            if (a.index_target) |it| {
                try exprWrites(allocator, it.object, iter, a.source_loc, out);
                try exprWrites(allocator, it.index, iter, a.source_loc, out);
            }
            try exprWrites(allocator, a.value, iter, a.source_loc, out);
        },
        .if_stmt => |i| {
            try exprWrites(allocator, i.condition, iter, i.source_loc, out);
            try blockWrites(allocator, i.then_body, iter, out);
            if (i.else_body) |eb| try blockWrites(allocator, eb, iter, out);
        },
        .for_stmt => |f| {
            // A nested loop declaring the same name owns it from here on.
            if (std.mem.eql(u8, f.var_name, iter)) return;
            if (f.update) |u| try statementWrites(allocator, u.*, iter, out);
            try blockWrites(allocator, f.body, iter, out);
        },
        .expr_stmt => |e| try exprWrites(allocator, e.expr, iter, e.source_loc, out),
        .assert_stmt => |a| try exprWrites(allocator, a.condition, iter, a.source_loc, out),
        .return_stmt => |r| if (r.value) |v| try exprWrites(allocator, v, iter, r.source_loc, out),
    }
}

fn blockWrites(allocator: Allocator, stmts: []const Statement, iter: []const u8, out: *Writes) Allocator.Error!void {
    for (stmts) |stmt| {
        try statementWrites(allocator, stmt, iter, out);
        // A declaration of the same name shadows the loop variable for the
        // rest of this block.
        const declared: ?[]const u8 = switch (stmt) {
            .const_decl => |d| d.name,
            .let_decl => |d| d.name,
            else => null,
        };
        if (declared) |name| {
            if (std.mem.eql(u8, name, iter)) return;
        }
    }
}

/// Append to `out` the location of every write to the loop variable `iter` in
/// a loop `body` (null where the statement carries no location).
pub fn find(allocator: Allocator, body: []const Statement, iter: []const u8, out: *Writes) Allocator.Error!void {
    try blockWrites(allocator, body, iter, out);
}
