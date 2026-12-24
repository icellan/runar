//! F-0164 (part A): `--ir` operands must name an earlier binding on their
//! path, and property names must be unique.
//!
//! Port of packages/runar-compiler/src/ir/ir-ref-scope.ts (shared rule and
//! diagnostics, 7 tiers); read its header for the full spec. In short: S1 no
//! two properties share a name; S2 every operand ref (stack lowering's
//! collectRefs minus `load_param.name` and the `method_call` object, which
//! lowering drops only when a slot of that name exists; an empty `add_output`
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

/// S1, S3 then S2, methods in program order; the first refusal wins.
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
        if (!std.mem.eql(u8, m.name, "constructor")) try checkLocalNames(methodBindings(m), &seen, m.name);
    }
    for (methods) |m| {
        const body = methodBindings(m);
        var seed: Scope = .empty;
        for (m.params) |p| try seed.put(a, p.name, {});
        try checkBlock(a, body, &seed, m.name);
    }
}
