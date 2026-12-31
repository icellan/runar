//! F-0164 (part A): `--ir` operands must name an earlier binding on their
//! path, and property names must be unique.
//!
//! Port of packages/runar-compiler/src/ir/ir-ref-scope.ts (shared rule and
//! diagnostics, 7 tiers); read its header for the full spec. In short: S1 no
//! two properties share a name; S2 every operand ref (stack lowering's
//! collectRefs minus `load_param.name` and the `method_call` object, which
//! S4 covers; an empty `add_output`
//! preimage is exempt) names a binding made EARLIER in the same block or an
//! enclosing one, an enclosing loop's iterVar, or a parameter (always in
//! scope; F-0164 R2 stays OPEN, see ir-ref-scope.ts). Arm and loop-body
//! bindings do not escape. Run by main.zig compileFromIR right after
//! parseANFProgram (whose last rule is D25), before every output mode, and by
//! compiler_api.zig on the source path after its D25 check; not inside the
//! parser, whose unit tests parse semantically incomplete fragments. The
//! message is left on the required_fields diagnostic channel that main.zig
//! prints.

const std = @import("std");
const types = @import("types.zig");
const required_fields = @import("required_fields.zig");

const Allocator = std.mem.Allocator;
pub const Error = error{ RefScopeViolation, OutOfMemory };

const Scope = std.StringHashMapUnmanaged(void);

fn methodBindings(m: types.ANFMethod) []const types.ANFBinding {
    return if (m.body.len > 0) m.body else m.bindings;
}

fn undefinedRef(method: []const u8, binding: []const u8, ref: []const u8) Error {
    required_fields.setDiag(
        "IR validation: method '{s}': binding '{s}' reads '{s}', which no earlier binding on its path defines; " ++
            "an operand must name a binding made before it in the same or an enclosing block (a parameter is read through load_param)",
        .{ method, binding, ref },
    );
    return error.RefScopeViolation;
}

fn need(scope: *const Scope, method: []const u8, binding: []const u8, ref: []const u8) Error!void {
    if (!scope.contains(ref)) return undefinedRef(method, binding, ref);
}

fn needAll(scope: *const Scope, method: []const u8, binding: []const u8, refs: []const []const u8) Error!void {
    for (refs) |r| try need(scope, method, binding, r);
}

fn checkOperands(scope: *const Scope, method: []const u8, b: types.ANFBinding) Error!void {
    const n = b.name;
    switch (b.value) {
        .load_const => |lc| switch (lc.value) {
            .string => |s| if (std.mem.startsWith(u8, s, "@ref:")) try need(scope, method, n, s[5..]),
            else => {},
        },
        .add_output => |ao| {
            try need(scope, method, n, ao.satoshis);
            try needAll(scope, method, n, ao.state_values);
            if (ao.preimage.len > 0) try need(scope, method, n, ao.preimage);
        },
        .add_raw_output => |ar| {
            try need(scope, method, n, ar.satoshis);
            try need(scope, method, n, ar.script_bytes);
        },
        .add_data_output => |ad| {
            try need(scope, method, n, ad.satoshis);
            try need(scope, method, n, ad.script_bytes);
        },
        .bin_op => |bo| {
            try need(scope, method, n, bo.left);
            try need(scope, method, n, bo.right);
        },
        .unary_op => |uo| try need(scope, method, n, uo.operand),
        .call => |c| try needAll(scope, method, n, c.args),
        .method_call => |mc| try needAll(scope, method, n, mc.args),
        .@"if" => |iv| try need(scope, method, n, iv.cond),
        .assert => |a| try need(scope, method, n, a.value),
        .update_prop => |up| try need(scope, method, n, up.value),
        .check_preimage => |cp| try need(scope, method, n, cp.preimage),
        .deserialize_state => |ds| try need(scope, method, n, ds.preimage),
        .array_literal => |al| try needAll(scope, method, n, al.elements),
        else => {},
    }
}

fn checkBlock(a: Allocator, bindings: []const types.ANFBinding, outer: *const Scope, method: []const u8) Error!void {
    var scope = try outer.clone(a);
    for (bindings) |b| {
        try checkOperands(&scope, method, b);
        switch (b.value) {
            .@"if" => |iv| {
                try checkBlock(a, iv.then, &scope, method);
                try checkBlock(a, iv.@"else", &scope, method);
            },
            .loop => |lp| {
                var inner = try scope.clone(a);
                try inner.put(a, lp.iter_var, {});
                try checkBlock(a, lp.body, &inner, method);
            },
            else => {},
        }
        try scope.put(a, b.name, {});
    }
}

fn localProperty(method: []const u8, what: []const u8, name: []const u8) Error {
    required_fields.setDiag(
        "IR validation: method '{s}': {s} '{s}' has the name of a property; " ++
            "stack lowering resolves this.{s} by name and would read the {s}, so the frontends bind it as '{s}@local'",
        .{ method, what, name, name, what, name },
    );
    return error.RefScopeViolation;
}

/// S3 for bindings (F-0987): no binding or loop variable of a method may have a
/// property's name. Its slot would answer `load_prop`, and the state continuation,
/// in place of the property. Every frontend spells such a local `<p>@local`.
/// Runs after stack lowering, so a refusal lowering raises keeps its own message.
pub fn checkLocals(allocator: Allocator, properties: []const types.ANFProperty, methods: []const types.ANFMethod) Error!void {
    var props: Scope = .empty;
    defer props.deinit(allocator);
    for (properties) |p| try props.put(allocator, p.name, {});
    for (methods) |m| {
        if (!std.mem.eql(u8, m.name, "constructor")) try checkLocalNames(methodBindings(m), &props, m.name);
    }
}

fn checkLocalNames(bindings: []const types.ANFBinding, props: *const Scope, method: []const u8) Error!void {
    for (bindings) |b| {
        if (props.contains(b.name)) return localProperty(method, "binding", b.name);
        switch (b.value) {
            .@"if" => |iv| {
                try checkLocalNames(iv.then, props, method);
                try checkLocalNames(iv.@"else", props, method);
            },
            .loop => |lp| {
                if (props.contains(lp.iter_var)) return localProperty(method, "loop variable", lp.iter_var);
                try checkLocalNames(lp.body, props, method);
            },
            else => {},
        }
    }
}

/// For S5: the properties a call to each method writes, itself or through the methods
/// it calls. The value says whether every such write sits in an `if` with results or
/// without an else arm: lowering then replaces the property's slot at the end of that
/// `if`, so the write is not a slot the calling arm leaves behind.
const PropWrites = std.StringHashMapUnmanaged(bool);
const CalledWrites = std.StringHashMapUnmanaged(PropWrites);

fn calledWrites(a: Allocator, methods: []const types.ANFMethod) Error!CalledWrites {
    var writes: CalledWrites = .empty;
    for (methods) |m| try writes.put(a, m.name, .empty);
    var changed = true;
    while (changed) {
        changed = false;
        for (methods) |m| {
            var found: std.ArrayListUnmanaged(Write) = .empty;
            try scanWrites(a, methodBindings(m), false, &writes, &found);
            const into = writes.getPtr(m.name).?;
            for (found.items) |w| {
                const in_place = w.in_place.?;
                if (into.get(w.prop)) |was| if (in_place or !was) continue;
                try into.put(a, w.prop, in_place);
                changed = true;
            }
        }
    }
    return writes;
}

/// A write of `prop`; `in_place` is its calledWrites value, or null for one the
/// bindings under check make themselves.
const Write = struct { prop: []const u8, in_place: ?bool };

/// Appends every write the bindings make, with its calledWrites value.
fn scanWrites(
    a: Allocator,
    bindings: []const types.ANFBinding,
    in_place: bool,
    called: *const CalledWrites,
    out: *std.ArrayListUnmanaged(Write),
) Error!void {
    for (bindings) |b| {
        switch (b.value) {
            .update_prop => |up| try out.append(a, .{ .prop = up.name, .in_place = in_place }),
            .method_call => |mc| if (called.get(mc.method)) |callee| {
                var it = callee.iterator();
                while (it.next()) |w| try out.append(a, .{ .prop = w.key_ptr.*, .in_place = in_place or w.value_ptr.* });
            },
            .loop => |lp| try scanWrites(a, lp.body, in_place, called, out),
            .@"if" => |iv| {
                const kept = in_place or iv.@"else".len == 0 or iv.results.len > 0;
                try scanWrites(a, iv.then, kept, called, out);
                try scanWrites(a, iv.@"else", kept, called, out);
            },
            else => {},
        }
    }
}

/// S5: the `results` of an `if` must list every property its arms write, nested `if`
/// arms, loop bodies and the private methods the arms call included. Stack lowering
/// trims each arm to the listed results, so an unlisted write was dropped and the state
/// continuation committed to the old value. Without a list, both arms of an `if` with an
/// else arm must write the property themselves, not in a nested block or a called method;
/// a called method may also write it where lowering replaces the slot (see calledWrites),
/// which is how the frontends emit a ternary that calls one. Without an else arm lowering
/// keeps the old values by name. The frontends build the list from the same walk. The
/// constructor is exempt.
/// Runs after stack lowering, so a refusal lowering raises keeps its own message.
pub fn checkIfResults(
    allocator: Allocator,
    properties: []const types.ANFProperty,
    methods: []const types.ANFMethod,
) Error!void {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const called = try calledWrites(a, methods);
    for (methods) |m| {
        if (std.mem.eql(u8, m.name, "constructor")) continue;
        var written: std.ArrayListUnmanaged(Write) = .empty;
        try collectWrites(a, methodBindings(m), m.name, properties, &called, &written);
    }
}

fn containsName(names: []const []const u8, name: []const u8) bool {
    for (names) |n| if (std.mem.eql(u8, n, name)) return true;
    return false;
}

/// Whether one of the bindings itself, not one nested in it, writes `prop`.
fn writesProp(bindings: []const types.ANFBinding, prop: []const u8) bool {
    for (bindings) |b| {
        if (b.value == .update_prop and std.mem.eql(u8, b.value.update_prop.name, prop)) return true;
    }
    return false;
}

/// Appends every write the bindings make, in program order, to `written`, and
/// checks each `if` in them.
fn collectWrites(
    a: Allocator,
    bindings: []const types.ANFBinding,
    method: []const u8,
    properties: []const types.ANFProperty,
    called: *const CalledWrites,
    written: *std.ArrayListUnmanaged(Write),
) Error!void {
    for (bindings) |b| {
        switch (b.value) {
            .update_prop => |up| try written.append(a, .{ .prop = up.name, .in_place = null }),
            .method_call => |mc| if (called.get(mc.method)) |callee| {
                for (properties) |p| {
                    if (callee.get(p.name)) |in_place| try written.append(a, .{ .prop = p.name, .in_place = in_place });
                }
            },
            .loop => |lp| try collectWrites(a, lp.body, method, properties, called, written),
            .@"if" => |iv| {
                const start = written.items.len;
                try collectWrites(a, iv.then, method, properties, called, written);
                try collectWrites(a, iv.@"else", method, properties, called, written);
                for (written.items[start..]) |w| {
                    const kept = if (iv.results.len > 0)
                        containsName(iv.results, w.prop)
                    else
                        iv.@"else".len == 0 or
                            (w.in_place orelse (writesProp(iv.then, w.prop) and writesProp(iv.@"else", w.prop)));
                    if (!kept) {
                        required_fields.setDiag(
                            "IR validation: method '{s}': if '{s}' has an arm that writes this.{s}, but its results do not list '{s}'; " ++
                                "stack lowering keeps only the listed values, so the write would be lost",
                            .{ method, b.name, w.prop, w.prop },
                        );
                        return error.RefScopeViolation;
                    }
                }
            },
            else => {},
        }
    }
}

const MethodNames = struct {
    /// Where each value is bound: n / -n for the then / else arm of the n-th `if`.
    values: std.StringHashMapUnmanaged(std.ArrayListUnmanaged([]const i64)) = .empty,
    this_refs: Scope = .empty,
    calls: std.ArrayListUnmanaged(ObjectUse) = .empty,
    ifs: i64 = 0,

    /// `own_load`: the first call after an `@this` load of its object in its block.
    const ObjectUse = struct { binding: []const u8, object: []const u8, arms: []const i64, own_load: bool };

    fn addValue(self: *MethodNames, a: Allocator, name: []const u8, arms: []const i64) Error!void {
        const gop = try self.values.getOrPut(a, name);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        try gop.value_ptr.append(a, arms);
    }

    fn collect(self: *MethodNames, a: Allocator, bindings: []const types.ANFBinding, arms: []const i64) Error!void {
        var loads: Scope = .empty; // `@this` loads of this block that no call used yet
        for (bindings) |b| {
            switch (b.value) {
                .load_const => |v| if (v.value == .string and std.mem.eql(u8, v.value.string, "@this")) {
                    try self.this_refs.put(a, b.name, {});
                    try loads.put(a, b.name, {});
                    continue;
                },
                .method_call => |mc| {
                    const own_load = loads.remove(mc.object);
                    try self.calls.append(a, .{ .binding = b.name, .object = mc.object, .arms = arms, .own_load = own_load });
                },
                .@"if" => |iv| {
                    self.ifs += 1;
                    const arm = self.ifs;
                    for (iv.results) |r| try self.addValue(a, r, arms);
                    try self.collect(a, iv.then, try inArm(a, arms, arm));
                    try self.collect(a, iv.@"else", try inArm(a, arms, -arm));
                },
                .loop => |lp| {
                    try self.addValue(a, lp.iter_var, arms);
                    try self.collect(a, lp.body, arms);
                },
                else => {},
            }
            try self.addValue(a, b.name, arms);
            _ = loads.remove(b.name);
        }
    }

    fn inArm(a: Allocator, arms: []const i64, arm: i64) Error![]const i64 {
        const out = try a.alloc(i64, arms.len + 1);
        @memcpy(out[0..arms.len], arms);
        out[arms.len] = arm;
        return out;
    }

    fn accepts(self: *const MethodNames, call: ObjectUse) bool {
        if (!self.this_refs.contains(call.object)) return false;
        const values = self.values.get(call.object) orelse return true;
        for (values.items) |at| {
            if (!call.own_load or !inOtherArm(at, call.arms)) return false;
        }
        return true;
    }

    fn inOtherArm(at: []const i64, arms: []const i64) bool {
        for (at) |x| {
            if (std.mem.indexOfScalar(i64, arms, -x) != null) return true;
        }
        return false;
    }
};

/// S4 (F-0987): a method_call's object must be bound to `@this`, and to nothing
/// else, in its method. The object has no runtime value, so lowering drops the slot
/// of that name before it inlines the call. A value of that name was dropped, and a
/// later read then found an older one. A private method that does not bind the name
/// dropped its caller's value. An object that names nothing in the whole program
/// matches no slot and still compiles (F-0159, F-0164), unless it is empty or starts
/// with `_`, as unnamed and implicit slots do. The constructor is exempt.
/// One value of the name is allowed: a binding in the other arm of an `if` around the
/// call, when the call is the first one after an `@this` load in its own block. The
/// frontends number both arms from the same temporary, and the drop then takes that load.
/// Run again on the optimized program, which has bindings the EC optimizer named.
pub fn checkObjects(allocator: Allocator, properties: []const types.ANFProperty, methods: []const types.ANFMethod) Error!void {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var names: Scope = .empty;
    for (properties) |p| try names.put(a, p.name, {});
    try checkMethodCallObjects(a, methods, &names);
}

/// `taken` holds the property names on entry.
fn checkMethodCallObjects(a: Allocator, methods: []const types.ANFMethod, taken: *Scope) Error!void {
    var offenders: std.ArrayListUnmanaged(Offender) = .empty;
    for (methods) |m| {
        if (!std.mem.eql(u8, m.name, "constructor")) try methodCallOffenders(a, m, taken, &offenders);
    }
    for (offenders.items) |o| {
        if (o.object.len > 0 and o.object[0] != '_' and !taken.contains(o.object)) continue;
        required_fields.setDiag(
            "IR validation: method '{s}': method_call '{s}' has object '{s}', which is not bound to @this only; " ++
                "stack lowering drops the value of that name before the call",
            .{ o.method, o.binding, o.object },
        );
        return error.RefScopeViolation;
    }
}

const Offender = struct { method: []const u8, binding: []const u8, object: []const u8 };

/// Adds the method's names to `taken`, and its calls whose object is not `@this` only to `out`.
fn methodCallOffenders(a: Allocator, m: types.ANFMethod, taken: *Scope, out: *std.ArrayListUnmanaged(Offender)) Error!void {
    var names: MethodNames = .{};
    for (m.params) |p| try names.addValue(a, p.name, &.{});
    try names.collect(a, methodBindings(m), &.{});
    var value_names = names.values.keyIterator();
    while (value_names.next()) |n| try taken.put(a, n.*, {});
    var this_names = names.this_refs.keyIterator();
    while (this_names.next()) |n| try taken.put(a, n.*, {});
    for (names.calls.items) |c| {
        if (names.accepts(c)) continue;
        try out.append(a, .{ .method = m.name, .binding = c.binding, .object = c.object });
    }
}

/// S1, S3, S2 then S4, methods in program order; the first refusal wins.
pub fn check(allocator: Allocator, properties: []const types.ANFProperty, methods: []const types.ANFMethod) Error!void {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    var seen: Scope = .empty;
    for (properties) |p| {
        const gop = try seen.getOrPut(a, p.name);
        if (gop.found_existing) {
            required_fields.setDiag(
                "IR validation: property '{s}' is declared more than once; " ++
                    "properties are resolved by name, so one declaration would stand in for the other",
                .{p.name},
            );
            return error.RefScopeViolation;
        }
    }
    // S3 (F-0409): a private method's parameter may not share a property's
    // name. Inlining pushes the argument under the parameter's name and
    // load_prop / load_param resolve by name, so `this.<p>` inside the helper
    // read the argument. Every frontend binds such a parameter as `<p>@local`
    // (N-016); this is that rule on the `--ir` boundary. The constructor is
    // exempt.
    for (methods) |m| {
        if (m.is_public or std.mem.eql(u8, m.name, "constructor")) continue;
        for (m.params) |p| {
            if (seen.contains(p.name)) {
                required_fields.setDiag(
                    "IR validation: method '{s}': parameter '{s}' has the name of a property; " ++
                        "stack lowering resolves this.{s} by name and would read the argument, so the frontends bind it as '{s}@local'",
                    .{ m.name, p.name, p.name, p.name },
                );
                return error.RefScopeViolation;
            }
        }
    }
    for (methods) |m| {
        const body = methodBindings(m);
        var seed: Scope = .empty;
        for (m.params) |p| try seed.put(a, p.name, {});
        try checkBlock(a, body, &seed, m.name);
    }
    try checkMethodCallObjects(a, methods, &seen);
}
