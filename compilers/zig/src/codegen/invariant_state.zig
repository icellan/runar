//! #244: which state properties a public method may change, computed from the
//! final ANF exactly as the TS reference
//! (packages/runar-compiler/src/artifact/invariant-state.ts, which documents
//! the rules) does.

const std = @import("std");
const types = @import("../ir/types.zig");
const stack_lower = @import("../passes/stack_lower.zig");

const Error = error{OutOfMemory};
const NameSet = std.StringHashMapUnmanaged(void);
/// Null: bound more than once, or not by a binding.
const Defs = std.StringHashMapUnmanaged(?types.ANFValue);
const ref_prefix = "@ref:";

const Walk = struct {
    a: std.mem.Allocator,
    program: types.ANFProgram,
    state: []const []const u8,
    seen: NameSet = .empty,
    changing: NameSet = .empty,

    fn allChange(self: *Walk) Error!void {
        for (self.state) |n| try self.changing.put(self.a, n, {});
    }

    fn define(self: *Walk, defs: *Defs, name: []const u8, value: ?types.ANFValue) Error!void {
        const e = try defs.getOrPut(self.a, name);
        e.value_ptr.* = if (e.found_existing) null else value;
    }

    fn collect(self: *Walk, body: []const types.ANFBinding, defs: *Defs, values: *std.ArrayListUnmanaged(types.ANFValue)) Error!void {
        for (body) |b| {
            try self.define(defs, b.name, b.value);
            try values.append(self.a, b.value);
            switch (b.value) {
                .@"if" => |v| {
                    try self.collect(v.then, defs, values);
                    try self.collect(v.@"else", defs, values);
                },
                .loop => |v| {
                    try self.define(defs, v.iter_var, null);
                    try self.collect(v.body, defs, values);
                },
                else => {},
            }
        }
    }

    fn visit(self: *Walk, method: types.ANFMethod) Error!void {
        const s = try self.seen.getOrPut(self.a, method.name);
        if (s.found_existing) return;

        var defs: Defs = .empty;
        var values: std.ArrayListUnmanaged(types.ANFValue) = .empty;
        for (method.params) |p| try self.define(&defs, p.name, null);
        try self.collect(stack_lower.methodBindings(method), &defs, &values);

        for (values.items) |value| switch (value) {
            .update_prop => |v| try self.changing.put(self.a, v.name, {}),
            .add_output => |v| {
                if (v.state_values.len != self.state.len) {
                    try self.allChange();
                    continue;
                }
                for (self.state, v.state_values) |n, ref| {
                    const prop = propOf(&defs, ref);
                    if (prop == null or !std.mem.eql(u8, prop.?, n)) try self.changing.put(self.a, n, {});
                }
            },
            .method_call => |v| {
                for (self.program.methods) |callee| {
                    if (!std.mem.eql(u8, callee.name, v.method)) continue;
                    try self.visit(callee);
                    break;
                } else try self.allChange();
            },
            .raw_script => try self.allChange(),
            else => {},
        };
    }
};

/// The property whose value `ref` holds, if that is certain.
fn propOf(defs: *const Defs, ref: []const u8) ?[]const u8 {
    var name = ref;
    var hops: usize = 0;
    while (hops <= defs.count()) : (hops += 1) {
        const def = (defs.get(name) orelse return null) orelse return null;
        switch (def) {
            .load_prop => |v| return v.name,
            .load_const => |v| switch (v.value) {
                .string => |s| {
                    if (!std.mem.startsWith(u8, s, ref_prefix)) return null;
                    name = s[ref_prefix.len..];
                },
                else => return null,
            },
            else => return null,
        }
    }
    return null;
}

/// The state properties a public method may change. A property not in the
/// result keeps its value in every continuation the contract builds. Pass an
/// arena: nothing allocated here is freed.
pub fn changingStateProps(arena: std.mem.Allocator, program: types.ANFProgram) Error!NameSet {
    var state: std.ArrayListUnmanaged([]const u8) = .empty;
    for (program.properties) |p| if (!p.readonly) try state.append(arena, p.name);
    var walk = Walk{ .a = arena, .program = program, .state = state.items };
    for (program.methods) |m| {
        if (m.is_public and !std.mem.eql(u8, m.name, "constructor")) try walk.visit(m);
    }
    return walk.changing;
}
