//! Statements in a constructor body, or in a `.runar.go` / `.runar.rs` `init()`, that
//! no compiled contract would carry.
//!
//! The constructor body is not compiled into the locking script. One statement in
//! it sets a value: a top-level `this.p = x`, where `x` is a constructor
//! parameter, which gives `p` its deploy-time slot. Every other write used to
//! vanish without a word: `c: bigint = 0n` with `this.c = 5n` in the constructor
//! deployed 0, and `if (c > 5n) { c = 5n; } this.c = c;` deployed the argument
//! unclamped.
//!
//! `find` appends every such write, following calls to the contract's own
//! methods. A bare name counts as a write when it is a parameter or a property
//! (`.runar.sol` writes `c++` for `this.c++`) and no local of that name is in
//! scope. A property that has no initializer and is never assigned a parameter is
//! left out for its top-level writes: the "has no deploy-time value" check
//! already refuses it.
//!
//! An output intrinsic (`this.addOutput(...)`) reached from the constructor is
//! reported too: the constructor adds no output.
//!
//! An `assert` reached from the constructor is reported too: it does not check the
//! deployment arguments.
//!
//! A call to any other built-in is reported too, whether or not its value is used:
//! `safediv(1n, k)` looks like a zero check and checks nothing.
//!
//! The rule and the sentences are identical in all seven tiers.

const std = @import("std");
const types = @import("../ir/types.zig");

const Allocator = std.mem.Allocator;
const ContractNode = types.ContractNode;
const Statement = types.Statement;
const Expression = types.Expression;
const SourceLocation = types.SourceLocation;

/// A statement in `init()` other than `property = value`.
pub const INIT_STATEMENT_MESSAGE =
    "init() may contain only 'property = value' assignments to declared properties; " ++
    "any other statement in it would be ignored";

/// An exported `Init()` without parameters in `.runar.go`. It lowers to the name of
/// the `init()` hook and would be consumed as one, not kept as a public method (F-0093).
pub const INIT_EXPORTED_MESSAGE =
    "exported Init() is not the property-initializer hook: name it init() (unexported) to set " ++
    "property defaults, or give it parameters to make it a public method";

/// The argument is the property, or the constructor parameter, that is written.
pub const MESSAGE_FMT =
    "The constructor's write to '{s}' would be ignored: the constructor body is not compiled into the locking script, " ++
    "and only a top-level assignment of a constructor parameter to a property sets a value. " ++
    "Give the property a literal initializer, or pass the value as a constructor argument.";

/// The argument is the output intrinsic that is called.
pub const OUTPUT_FMT =
    "The constructor's call to '{s}' would be ignored: the constructor body is not compiled into the locking script, " ++
    "so it cannot add an output. Add the output in a public method.";

pub const ASSERT_MESSAGE =
    "The constructor's assert would be ignored: the constructor body is not compiled into the locking script, so it d" ++
    "oes not check the deployment arguments. Check them before deploying, or assert the condition in a public method.";

/// The argument is the built-in that is called.
pub const CALL_FMT =
    "The constructor's call to '{s}' would be ignored: the constructor body is not compiled into the locking script, " ++
    "so the call has no effect. Compute or check the value before deploying, or make the call in a public method.";

pub const Kind = enum { write, output, assertion, call };

pub const Write = struct { kind: Kind = .write, name: []const u8, loc: ?SourceLocation };
pub const Writes = std.ArrayListUnmanaged(Write);

/// Local names declared so far, innermost last; a block restores the length.
const Locals = std.ArrayListUnmanaged([]const u8);

const Finder = struct {
    allocator: Allocator,
    contract: ContractNode,
    out: *Writes,
    locals: Locals = .empty,
    /// Called own methods, with the constructor statement that reaches them.
    calls: Writes = .empty,
    /// Set while a called method is walked: its writes are reported at the call
    /// and a bare name in it is never the constructor's.
    call: ?Write = null,

    fn isParam(self: *const Finder, name: []const u8) bool {
        for (self.contract.constructor.params) |p| {
            if (std.mem.eql(u8, p.name, name)) return true;
        }
        return false;
    }

    fn isLocal(self: *const Finder, name: []const u8) bool {
        for (self.locals.items) |l| {
            if (std.mem.eql(u8, l, name)) return true;
        }
        return false;
    }

    fn isProperty(self: *const Finder, name: []const u8) bool {
        for (self.contract.properties) |p| {
            if (std.mem.eql(u8, p.name, name)) return true;
        }
        return false;
    }

    fn hasInitializer(self: *const Finder, name: []const u8) bool {
        for (self.contract.properties) |p| {
            if (std.mem.eql(u8, p.name, name)) return p.initializer != null;
        }
        return false;
    }

    /// A top-level constructor statement assigns a parameter to property `name`.
    fn isParamFed(self: *const Finder, name: []const u8) bool {
        for (self.contract.constructor.assignments) |a| {
            if (!std.mem.eql(u8, a.target, name)) continue;
            if (a.value == .identifier and self.isParam(a.value.identifier)) return true;
        }
        return false;
    }

    fn report(self: *Finder, name: []const u8, loc: ?SourceLocation) Allocator.Error!void {
        try self.out.append(self.allocator, .{ .name = name, .loc = if (self.call) |c| c.loc else loc });
    }

    fn writeName(self: *Finder, name: []const u8, is_property: bool, loc: ?SourceLocation) Allocator.Error!void {
        const bare = self.call == null and !self.isLocal(name) and (self.isParam(name) or self.isProperty(name));
        if (is_property or bare) try self.report(name, loc);
    }

    fn write(self: *Finder, target: Expression, loc: ?SourceLocation) Allocator.Error!void {
        var t = target;
        while (t == .index_access) t = t.index_access.object;
        switch (t) {
            .property_access => |pa| try self.writeName(pa.property, true, loc),
            .identifier => |name| try self.writeName(name, false, loc),
            else => {},
        }
    }

    fn asserted(self: *Finder, loc: ?SourceLocation) Allocator.Error!void {
        try self.out.append(self.allocator, .{ .kind = .assertion, .name = "assert", .loc = if (self.call) |c| c.loc else loc });
    }

    fn builtinCall(self: *Finder, name: []const u8, loc: ?SourceLocation) Allocator.Error!void {
        if (std.mem.eql(u8, name, "super") or std.mem.eql(u8, name, "assert")) return;
        for (self.contract.methods) |m| {
            if (std.mem.eql(u8, m.name, name)) return;
        }
        try self.out.append(self.allocator, .{ .kind = .call, .name = name, .loc = if (self.call) |c| c.loc else loc });
    }

    fn called(self: *Finder, name: []const u8, loc: ?SourceLocation) Allocator.Error!void {
        for ([_][]const u8{ "addOutput", "addRawOutput", "addDataOutput" }) |intrinsic| {
            if (!std.mem.eql(u8, intrinsic, name)) continue;
            try self.out.append(self.allocator, .{ .kind = .output, .name = intrinsic, .loc = if (self.call) |c| c.loc else loc });
        }
        for (self.contract.methods) |m| {
            if (!std.mem.eql(u8, m.name, name)) continue;
            try self.calls.append(self.allocator, .{ .name = m.name, .loc = if (self.call) |c| c.loc else loc });
            return;
        }
    }

    fn expr(self: *Finder, e: Expression, loc: ?SourceLocation) Allocator.Error!void {
        switch (e) {
            .increment => |x| {
                try self.write(x.operand, loc);
                try self.expr(x.operand, loc);
            },
            .decrement => |x| {
                try self.write(x.operand, loc);
                try self.expr(x.operand, loc);
            },
            .binary_op => |b| {
                try self.expr(b.left, loc);
                try self.expr(b.right, loc);
            },
            .unary_op => |u| try self.expr(u.operand, loc),
            .call => |c| {
                // A bare super(...) runs no method of the contract.
                if (!std.mem.eql(u8, c.callee, "super")) try self.called(c.callee, loc);
                try self.builtinCall(c.callee, loc);
                if (std.mem.eql(u8, c.callee, "assert")) try self.asserted(loc);
                for (c.args) |a| try self.expr(a, loc);
            },
            .method_call => |mc| {
                try self.called(mc.method, loc);
                if (std.mem.eql(u8, mc.method, "getStateScript")) try self.builtinCall(mc.method, loc);
                for (mc.args) |a| try self.expr(a, loc);
            },
            .ternary => |t| {
                try self.expr(t.condition, loc);
                try self.expr(t.then_expr, loc);
                try self.expr(t.else_expr, loc);
            },
            .index_access => |ia| {
                try self.expr(ia.object, loc);
                try self.expr(ia.index, loc);
            },
            .array_literal => |els| for (els) |el| try self.expr(el, loc),
            .literal_int, .literal_bool, .literal_bytes, .literal_bigint, .identifier, .property_access => {},
        }
    }

    fn statement(self: *Finder, stmt: Statement, top: bool) Allocator.Error!void {
        switch (stmt) {
            .const_decl => |d| {
                try self.expr(d.value, d.source_loc);
                try self.locals.append(self.allocator, d.name);
            },
            .let_decl => |d| {
                if (d.value) |v| try self.expr(v, d.source_loc);
                try self.locals.append(self.allocator, d.name);
            },
            .assign => |a| {
                const plain = top and a.target_is_property and a.index_target == null;
                const from_param = a.value == .identifier and self.isParam(a.value.identifier) and !self.isLocal(a.value.identifier);
                const handled = plain and
                    (from_param or (!self.hasInitializer(a.target) and !self.isParamFed(a.target)));
                if (a.index_target) |it| {
                    // `a.target` does not name the root of `this.g[i][j]`.
                    try self.write(it.object, a.source_loc);
                    try self.expr(it.object, a.source_loc);
                    try self.expr(it.index, a.source_loc);
                } else if (!handled) {
                    try self.writeName(a.target, a.target_is_property, a.source_loc);
                }
                try self.expr(a.value, a.source_loc);
            },
            .if_stmt => |i| {
                try self.expr(i.condition, i.source_loc);
                try self.block(i.then_body, false);
                if (i.else_body) |eb| try self.block(eb, false);
            },
            .for_stmt => |f| {
                const mark = self.locals.items.len;
                try self.locals.append(self.allocator, f.var_name);
                if (f.update) |u| try self.statement(u.*, false);
                try self.block(f.body, false);
                self.locals.shrinkRetainingCapacity(mark);
            },
            .expr_stmt => |e| try self.expr(e.expr, e.source_loc),
            .assert_stmt => |a| {
                try self.asserted(a.source_loc);
                try self.expr(a.condition, a.source_loc);
            },
            .return_stmt => |r| if (r.value) |v| try self.expr(v, r.source_loc),
        }
    }

    fn block(self: *Finder, stmts: []const Statement, top: bool) Allocator.Error!void {
        const mark = self.locals.items.len;
        for (stmts) |stmt| try self.statement(stmt, top);
        self.locals.shrinkRetainingCapacity(mark);
    }
};

/// Append to `out` every constructor statement that would be ignored. A synthesized
/// constructor (`body` empty) holds only parameter assignments and has none.
pub fn find(allocator: Allocator, contract: ContractNode, out: *Writes) Allocator.Error!void {
    var f = Finder{ .allocator = allocator, .contract = contract, .out = out };
    defer f.locals.deinit(allocator);
    defer f.calls.deinit(allocator);

    const ctor = contract.constructor;
    for (ctor.super_args) |a| try f.expr(a, ctor.super_loc);
    try f.block(ctor.body, true);

    var i: usize = 0;
    while (i < f.calls.items.len) : (i += 1) {
        const call = f.calls.items[i];
        const seen = for (f.calls.items[0..i]) |c| {
            if (std.mem.eql(u8, c.name, call.name)) break true;
        } else false;
        if (seen) continue;
        f.call = call;
        for (contract.methods) |m| {
            if (std.mem.eql(u8, m.name, call.name)) {
                try f.block(m.body, false);
                break;
            }
        }
    }
}
