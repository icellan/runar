//! D18 on --ir input. Port of assertIrNoDroppedContinuation in
//! packages/runar-compiler/src/passes/continuation-rules.ts: compile-ir skips
//! typecheck, so the rule is re-derived from the ANF, per path. A public
//! method of a StatefulSmartContract program that declares an output
//! (add_output / add_raw_output, at any depth and through method_calls to
//! private methods) and has a path that reaches an update_prop but no
//! add_output is refused with the source path's text; D27: else a path whose
//! last add_output is followed by an update_prop is refused with its sibling
//! text. Path states are the bits {W = update_prop reached, A = add_output
//! reached, D = update_prop since the last add_output} as a u8 mask (see
//! passes/continuation_rules.zig): `if` unions its arms, a loop unions with
//! skipping it, a method_call to a private method composes with that method's
//! exit states. F-0163 is a second walk (`unbound`): W marks an add_raw_output /
//! add_data_output instead of an update_prop, so a path with one and no
//! add_output is refused, unless the method commits under a SIGHASH_SINGLE base
//! and no other-mode method can claim its output.
//! Run after the N-101 stateful-scaffolding check.

const std = @import("std");
const types = @import("types.zig");
const required_fields = @import("required_fields.zig");
const continuation_rules = @import("../passes/continuation_rules.zig");

const Allocator = std.mem.Allocator;

pub const Error = error{ DroppedContinuation, OutOfMemory };

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn privateNamed(methods: []const types.ANFMethod, name: []const u8) ?types.ANFMethod {
    for (methods) |t| {
        if (t.is_public or eql(t.name, "constructor") or !eql(t.name, name)) continue;
        return t;
    }
    return null;
}

/// Any add_output / add_raw_output at any depth, through method_calls.
/// Explicit work list: no host recursion on deep nesting.
fn declaresOutput(a: Allocator, method: types.ANFMethod, methods: []const types.ANFMethod) Allocator.Error!bool {
    var visited: std.StringHashMapUnmanaged(void) = .empty;
    var work: std.ArrayListUnmanaged([]const types.ANFBinding) = .empty;
    try work.append(a, method.body);
    while (work.pop()) |bindings| {
        for (bindings) |b| {
            switch (b.value) {
                .add_output, .add_raw_output => return true,
                .method_call => |mc| if (privateNamed(methods, mc.method)) |t| {
                    const gop = try visited.getOrPut(a, t.name);
                    if (!gop.found_existing) try work.append(a, t.body);
                },
                .@"if" => |iff| {
                    try work.append(a, iff.then);
                    try work.append(a, iff.@"else");
                },
                .loop => |lp| try work.append(a, lp.body),
                else => {},
            }
        }
    }
    return false;
}

/// The private methods a binding list calls, at any depth.
fn callees(a: Allocator, body: []const types.ANFBinding, methods: []const types.ANFMethod) Allocator.Error![]const types.ANFMethod {
    var out: std.ArrayListUnmanaged(types.ANFMethod) = .empty;
    var work: std.ArrayListUnmanaged([]const types.ANFBinding) = .empty;
    try work.append(a, body);
    while (work.pop()) |bindings| {
        for (bindings) |b| {
            switch (b.value) {
                .method_call => |mc| if (privateNamed(methods, mc.method)) |t| try out.append(a, t),
                .@"if" => |iff| {
                    try work.append(a, iff.then);
                    try work.append(a, iff.@"else");
                },
                .loop => |lp| try work.append(a, lp.body),
                else => {},
            }
        }
    }
    return out.items;
}

const Exits = std.StringHashMapUnmanaged(u8);

fn run(bindings: []const types.ANFBinding, states: u8, methods: []const types.ANFMethod, exits: *const Exits, unbound: bool) u8 {
    var s = states;
    for (bindings) |b| {
        switch (b.value) {
            .update_prop => if (!unbound) {
                s = continuation_rules.write(s);
            },
            .add_raw_output, .add_data_output => if (unbound) {
                s = continuation_rules.write(s);
            },
            .add_output => s = continuation_rules.addOutput(s),
            .method_call => |mc| if (privateNamed(methods, mc.method)) |t| {
                s = continuation_rules.compose(s, exits.get(t.name) orelse continuation_rules.ZERO);
            },
            .@"if" => |iff| s = run(iff.then, s, methods, exits, unbound) | run(iff.@"else", s, methods, exits, unbound),
            .loop => |lp| s |= run(lp.body, s, methods, exits, unbound),
            else => {},
        }
    }
    return s;
}

/// Exit states of every private method reachable from `method`, bottom-up by
/// an explicit post-order (N-264: no host recursion across helper chains). A
/// helper on the open path (a cycle) stays unresolved and contributes {0}.
fn helperExits(a: Allocator, method: types.ANFMethod, methods: []const types.ANFMethod, unbound: bool) Allocator.Error!Exits {
    const Frame = struct { helper: ?types.ANFMethod, todo: []const types.ANFMethod };
    var exits: Exits = .empty;
    var open: std.StringHashMapUnmanaged(void) = .empty;
    var stack: std.ArrayListUnmanaged(Frame) = .empty;
    try stack.append(a, .{ .helper = null, .todo = try callees(a, method.body, methods) });
    while (stack.items.len > 0) {
        const top = stack.items[stack.items.len - 1];
        var next: ?types.ANFMethod = null;
        for (top.todo) |t| {
            if (!exits.contains(t.name) and !open.contains(t.name)) {
                next = t;
                break;
            }
        }
        if (next) |t| {
            try open.put(a, t.name, {});
            try stack.append(a, .{ .helper = t, .todo = try callees(a, t.body, methods) });
        } else {
            _ = stack.pop();
            if (top.helper) |h| {
                try exits.put(a, h.name, run(h.body, continuation_rules.ZERO, methods, &exits, unbound));
                _ = open.remove(h.name);
            }
        }
    }
    return exits;
}

fn verdictOf(a: Allocator, method: types.ANFMethod, methods: []const types.ANFMethod, aliasing: ?[]const u8) Allocator.Error!continuation_rules.Verdict {
    if (!try declaresOutput(a, method, methods)) return .none;
    const v = continuation_rules.verdict(try methodExits(a, method, methods, false));
    if (v != .none) return v;
    if (!continuation_rules.droppedState(try methodExits(a, method, methods, true))) return .none;
    if (!continuation_rules.isSingle(method.sighash_type)) return .unbound_output;
    return if (aliasing != null) .aliased_output else .none;
}

fn methodExits(a: Allocator, method: types.ANFMethod, methods: []const types.ANFMethod, unbound: bool) Allocator.Error!u8 {
    const exits = try helperExits(a, method, methods, unbound);
    return run(method.body, continuation_rules.ZERO, methods, &exits, unbound);
}

/// Refuses the first public method that drops its state write, or (F-0163)
/// declares an output that names no input
/// (error.DroppedContinuation, message in the required_fields diagnostic channel).
pub fn check(allocator: Allocator, methods: []const types.ANFMethod) Error!void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    // F-0163: continuation_rules.aliasingMethod, read off the IR.
    const aliasing: ?[]const u8 = for (methods) |m| {
        if (!m.is_public or eql(m.name, "constructor") or continuation_rules.isSingle(m.sighash_type)) continue;
        if (continuation_rules.declaresUnbound(try methodExits(arena.allocator(), m, methods, true))) break m.name;
    } else null;
    for (methods) |m| {
        if (!m.is_public or eql(m.name, "constructor")) continue;
        switch (try verdictOf(arena.allocator(), m, methods, aliasing)) {
            .dropped => {
                required_fields.setDiag("IR validation: " ++ continuation_rules.DROPPED_CONTINUATION_FMT, .{m.name});
                return error.DroppedContinuation;
            },
            // D27: same error class, the sibling text.
            .dead_write => {
                required_fields.setDiag("IR validation: " ++ continuation_rules.DEAD_STATE_WRITE_FMT, .{m.name});
                return error.DroppedContinuation;
            },
            .unbound_output => {
                required_fields.setDiag("IR validation: " ++ continuation_rules.UNBOUND_OUTPUT_FMT, .{m.name});
                return error.DroppedContinuation;
            },
            .aliased_output => {
                required_fields.setDiag("IR validation: " ++ continuation_rules.ALIASED_OUTPUT_FMT, .{ m.name, aliasing.? });
                return error.DroppedContinuation;
            },
            .none => {},
        }
    }
}
