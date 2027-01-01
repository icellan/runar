//! D26 on --ir input. Port of assertIrLocktimeDomain in
//! packages/runar-compiler/src/passes/locktime-domain.ts: compile-ir skips the
//! frontend, so the rule is re-derived from the ANF of every public method
//! (stateless and stateful): a `bin_op` gate whose operand resolves (through
//! `load_const "@ref:"` aliases) to a `call extractLocktime`, and an `assert`
//! whose value resolves to a pin compare, or to the `&&` lowering (a value
//! `if` whose `else` arm is the single constant `false`) of a chain with a pin
//! conjunct. Per path: `if` unions its arms, a loop unions with skipping it, a
//! method_call to a private method composes with that method's exit states
//! (cached by name plus argument taint). Run after the D15 preimage rules.

const std = @import("std");
const types = @import("types.zig");
const required_fields = @import("required_fields.zig");
const ld = @import("../passes/locktime_domain.zig");

const Allocator = std.mem.Allocator;

pub const Error = error{ LocktimeDomain, OutOfMemory };

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn refOf(v: types.ANFValue) ?[]const u8 {
    if (v != .load_const) return null;
    return switch (v.load_const.value) {
        .string => |s| if (std.mem.startsWith(u8, s, "@ref:")) s[5..] else null,
        else => null,
    };
}

fn lastName(arm: []const types.ANFBinding) ?[]const u8 {
    return if (arm.len == 0) null else arm[arm.len - 1].name;
}

/// `bs[i]` is the ANF image of `currentBlockHeight()` (anf_lower.zig): a
/// `call extractLocktime` followed in the same block by `load_const 500000000;
/// bin_op < (bs[i], that const); assert (that compare)`. The assert runs on
/// every path through the block before any later use, so the read is a height
/// by construction and the --ir path does not count it as a locktime read
/// (nothing derived from it is a gate), as the source path does not count
/// `currentBlockHeight()`. Its assert still counts as a pin. Matches only that
/// exact four-binding shape. Mirrors isSelfPinnedLocktimeRead.
pub fn isSelfPinnedLocktimeRead(bs: []const types.ANFBinding, i: usize) bool {
    if (i + 3 >= bs.len) return false;
    const r = bs[i];
    const l = bs[i + 1];
    const c = bs[i + 2];
    const a = bs[i + 3];
    if (r.value != .call or !eql(r.value.call.func, "extractLocktime")) return false;
    if (l.value != .load_const) return false;
    const n: ?i128 = switch (l.value.load_const.value) {
        .integer => |x| x,
        .big_integer => |x| ld.parseBig(x),
        else => null,
    };
    if (n == null or n.? != 500000000) return false;
    if (c.value != .bin_op) return false;
    const b = c.value.bin_op;
    if (!eql(b.op, "<") or !eql(b.left, r.name) or !eql(b.right, l.name)) return false;
    return a.value == .assert and eql(a.value.assert.value, c.name);
}

/// Prefilter: some binding (if / loop arms included) is a `call
/// extractLocktime` that is not currentBlockHeight()'s self-pinned one.
fn reads(bs: []const types.ANFBinding) bool {
    for (bs, 0..) |b, i| switch (b.value) {
        .call => |c| if (eql(c.func, "extractLocktime") and !isSelfPinnedLocktimeRead(bs, i)) return true,
        .@"if" => |iff| if (reads(iff.then) or reads(iff.@"else")) return true,
        .loop => |lp| if (reads(lp.body)) return true,
        else => {},
    };
    return false;
}

const Defs = std.StringHashMapUnmanaged(std.ArrayListUnmanaged(types.ANFValue));

const IrLevelCtx = struct {
    params: *const ld.Levels,
    gates: *const Gates,

    fn levelsOf(c: IrLevelCtx, names: []const []const u8, env: *const ld.Levels) []ld.Level {
        const out = c.gates.prog.a.alloc(ld.Level, names.len) catch @panic("out of memory");
        for (names, 0..) |n, i| out[i] = env.get(n) orelse ld.NONE;
        return out;
    }

    fn lastLevel(arm: []const types.ANFBinding, env: *const ld.Levels) ld.Level {
        return if (lastName(arm)) |n| env.get(n) orelse ld.NONE else ld.NONE;
    }

    pub fn level(c: IrLevelCtx, v: types.ANFValue, env: *const ld.Levels) ld.Level {
        if (refOf(v)) |r| return env.get(r) orelse ld.NONE;
        const g = c.gates;
        switch (v) {
            .call => |call| {
                if (eql(call.func, "extractLocktime")) return ld.DIRECT;
                const lits = g.prog.a.alloc(ld.Lit, call.args.len) catch @panic("out of memory");
                for (call.args, 0..) |x, i| lits[i] = g.lit(x);
                return ld.builtinLevel(call.func, c.levelsOf(call.args, env), lits);
            },
            .load_param => |lp| {
                // A reassigned parameter is bound under its own name, and read
                // back with load_param all the same (F-0459, X-0024).
                const own = c.params.get(lp.name) orelse ld.NONE;
                const bound = env.get(lp.name) orelse return own;
                return ld.joinLevels(&.{ own, bound });
            },
            .bin_op => |b| return ld.binaryLevel(
                types.BinOperator.fromTsString(b.op),
                env.get(b.left) orelse ld.NONE,
                env.get(b.right) orelse ld.NONE,
                g.lit(b.left),
                g.lit(b.right),
            ),
            .unary_op => |u| return ld.unaryLevel(types.UnaryOperator.fromTsString(u.op), env.get(u.operand) orelse ld.NONE),
            .@"if" => |iff| {
                const arms = g.valueArms(iff);
                return ld.ternaryLevel(env.get(iff.cond) orelse ld.NONE, lastLevel(iff.then, env), lastLevel(iff.@"else", env), arms[0], arms[1]);
            },
            .array_literal => |al| return ld.builtinLevel("", c.levelsOf(al.elements, env), &.{}),
            // The inlined call yields the helper's return value: it carries
            // the helper's locktime taint into the caller.
            .method_call => |mc| {
                const levels = c.levelsOf(mc.args, env);
                for (levels) |lv| if (lv == ld.BOT) return ld.BOT;
                return (g.prog.helperReturn(mc.method, levels) catch @panic("out of memory")) orelse ld.NONE;
            },
            else => return ld.NONE,
        }
    }
};

const Program = struct {
    a: Allocator,
    methods: []const types.ANFMethod,
    exits_of: std.StringHashMapUnmanaged(ld.PathSet) = .empty,
    in_progress: std.StringHashMapUnmanaged(void) = .empty,
    returns_of: std.StringHashMapUnmanaged(ld.Level) = .empty,
    returns_in_progress: std.StringHashMapUnmanaged(void) = .empty,

    /// A helper's RETURN level: the level of its last binding (the value the
    /// inlined call yields), given its argument levels. A cycle contributes
    /// NONE; null when `name` is no private helper.
    fn helperReturn(p: *Program, name: []const u8, arg_levels: []const ld.Level) Allocator.Error!?ld.Level {
        const m = p.private(name) orelse return null;
        var params: ld.Levels = .empty;
        for (m.params, 0..) |prm, i| {
            if (i < arg_levels.len and arg_levels[i] != ld.NONE) try params.put(p.a, prm.name, arg_levels[i]);
        }
        const key = try ld.helperKey(p.a, m.name, m.params.len, arg_levels);
        if (p.returns_of.get(key)) |lv| return lv;
        if (p.returns_in_progress.contains(key) or m.body.len == 0) return ld.NONE;
        try p.returns_in_progress.put(p.a, key, {});
        var g = try Gates.init(p, m, params);
        const lv = g.level(m.body[m.body.len - 1].name);
        _ = p.returns_in_progress.remove(key);
        try p.returns_of.put(p.a, key, lv);
        return lv;
    }

    fn private(p: *Program, name: []const u8) ?types.ANFMethod {
        for (p.methods) |m| {
            if (m.is_public or eql(m.name, "constructor") or !eql(m.name, name)) continue;
            return m;
        }
        return null;
    }

    fn exits(p: *Program, m: types.ANFMethod, arg_levels: []const ld.Level) Allocator.Error!ld.PathSet {
        var params: ld.Levels = .empty;
        for (m.params, 0..) |prm, i| {
            if (i < arg_levels.len and arg_levels[i] != ld.NONE) try params.put(p.a, prm.name, arg_levels[i]);
        }
        const key = try ld.helperKey(p.a, m.name, m.params.len, arg_levels);
        if (p.exits_of.get(key)) |cached| return cached;
        if (p.in_progress.contains(m.name)) return ld.ZERO;
        try p.in_progress.put(p.a, m.name, {});
        var g = try Gates.init(p, m, params);
        const ex = try g.run(m.body, ld.ZERO);
        _ = p.in_progress.remove(m.name);
        try p.exits_of.put(p.a, key, ex);
        return ex;
    }
};

const Gates = struct {
    prog: *Program,
    /// Every binding of the method, by name (a name bound more than once keeps all its values).
    defs: Defs,
    taint: ld.Levels,
    /// Names of the `bin_op <` of each currentBlockHeight() image: its read
    /// is no locktime read, but its assert still pins the domain on its path
    /// (the pin bounds the transaction's nLockTime, whichever read it is
    /// spelled on). Honoured only for a singly-bound name (as every pin is).
    self_pin_cmps: std.StringHashMapUnmanaged(void),
    params: []const types.ParamNode,

    /// The value the taint solve sees for a currentBlockHeight() image's read:
    /// the source-level call it lowers from, which is no locktime read.
    const self_pinned_read: types.ANFValue = .{ .call = .{ .func = "currentBlockHeight", .args = &.{} } };

    fn index(a: Allocator, defs: *Defs, names: *std.ArrayListUnmanaged([]const u8), vals: *std.ArrayListUnmanaged(types.ANFValue), cmps: *std.StringHashMapUnmanaged(void), bs: []const types.ANFBinding) Allocator.Error!void {
        for (bs, 0..) |b, i| {
            const pinned = isSelfPinnedLocktimeRead(bs, i);
            if (pinned) try cmps.put(a, bs[i + 2].name, {});
            // Nested bindings first: an `if` value is read from its arms' last ones.
            switch (b.value) {
                .@"if" => |iff| {
                    try index(a, defs, names, vals, cmps, iff.then);
                    try index(a, defs, names, vals, cmps, iff.@"else");
                },
                .loop => |lp| try index(a, defs, names, vals, cmps, lp.body),
                else => {},
            }
            const gop = try defs.getOrPut(a, b.name);
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            try gop.value_ptr.append(a, b.value);
            try names.append(a, b.name);
            try vals.append(a, if (pinned) self_pinned_read else b.value);
        }
    }

    fn init(prog: *Program, m: types.ANFMethod, params: ld.Levels) Allocator.Error!Gates {
        const a = prog.a;
        var defs: Defs = .empty;
        var names: std.ArrayListUnmanaged([]const u8) = .empty;
        var vals: std.ArrayListUnmanaged(types.ANFValue) = .empty;
        var cmps: std.StringHashMapUnmanaged(void) = .empty;
        try index(a, &defs, &names, &vals, &cmps, m.body);
        const ps = try a.create(ld.Levels);
        ps.* = params;
        const g = try a.create(Gates);
        g.* = .{ .prog = prog, .defs = defs, .taint = .empty, .self_pin_cmps = cmps, .params = m.params };
        g.taint = try ld.solveLevels(types.ANFValue, a, names.items, vals.items, IrLevelCtx{ .params = ps, .gates = g });
        return g.*;
    }

    fn level(g: *const Gates, name: []const u8) ld.Level {
        return g.taint.get(name) orelse ld.NONE;
    }

    fn single(g: *const Gates, name: []const u8) ?types.ANFValue {
        const list = g.defs.get(name) orelse return null;
        return if (list.items.len == 1) list.items[0] else null;
    }

    /// The boolean literal each arm of a VALUE `if` is (`&&`, `||`, a ternary
    /// with a literal arm), or null. An arm that assigns a name the method
    /// binds elsewhere (or a parameter) is a statement, not a value.
    fn valueArms(g: *const Gates, iff: *const types.ANFIf) [2]?bool {
        if (iff.then.len == 0 or iff.@"else".len == 0) return .{ null, null };
        return .{ g.boolArm(iff.then), g.boolArm(iff.@"else") };
    }

    fn boolArm(g: *const Gates, arm: []const types.ANFBinding) ?bool {
        if (arm.len != 1 or arm[0].value != .load_const) return null;
        if (g.single(arm[0].name) == null) return null;
        for (g.params) |p| if (eql(p.name, arm[0].name)) return null;
        return switch (arm[0].value.load_const.value) {
            .boolean => |b| b,
            else => null,
        };
    }

    /// The bigint or boolean a name resolves to through `@ref:` aliases.
    fn lit(g: *const Gates, start: []const u8) ld.Lit {
        var name = start;
        var hops: usize = 0;
        while (hops <= g.defs.count()) : (hops += 1) {
            const v = g.single(name) orelse return .none;
            if (v != .load_const) return .none;
            switch (v.load_const.value) {
                .boolean => |b| return .{ .boolean = b },
                .integer => |n| return .{ .int = n },
                .big_integer => |s| return .{ .int = ld.parseBig(s) },
                .string => |s| {
                    if (!std.mem.startsWith(u8, s, "@ref:")) return .none;
                    name = s[5..];
                },
            }
        }
        return .none; // an alias cycle
    }

    fn compare(g: *const Gates, v: types.ANFValue) ld.Class {
        if (v != .bin_op) return .none;
        const b = v.bin_op;
        const op = ld.cmpFromTs(b.op) orelse return .none;
        return ld.classifyCompare(op, g.level(b.left), g.lit(b.left).intValue(), g.level(b.right), g.lit(b.right).intValue());
    }

    /// Does `assert(name)` imply a pin? Explicit work list with a seen set.
    fn assertedPin(g: *const Gates, start: []const u8) Allocator.Error!bool {
        const a = g.prog.a;
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        var work: std.ArrayListUnmanaged([]const u8) = .empty;
        try work.append(a, start);
        while (work.pop()) |name| {
            const gop = try seen.getOrPut(a, name);
            if (gop.found_existing) continue;
            const v = g.single(name) orelse continue;
            if (g.compare(v) == .pin or g.self_pin_cmps.contains(name)) return true;
            if (refOf(v)) |r| {
                try work.append(a, r);
                continue;
            }
            // `a && b` lowers to `if a then [..., b] else [false]`.
            if (v == .@"if") {
                const iff = v.@"if";
                if (isConstFalseArm(iff.@"else") and iff.then.len > 0) {
                    try work.append(a, iff.cond);
                    try work.append(a, iff.then[iff.then.len - 1].name);
                }
            }
        }
        return false;
    }

    fn levels(g: *const Gates, names: []const []const u8) Allocator.Error![]ld.Level {
        const out = try g.prog.a.alloc(ld.Level, names.len);
        for (names, 0..) |n, i| out[i] = g.level(n);
        return out;
    }

    fn run(g: *Gates, bs: []const types.ANFBinding, states: ld.PathSet) Allocator.Error!ld.PathSet {
        var s = states;
        for (bs) |b| {
            switch (b.value) {
                .bin_op => |op| {
                    if (g.compare(b.value) == .gate) s = ld.orAll(s, ld.G);
                    if (ld.opFails(types.BinOperator.fromTsString(op.op), g.level(op.right))) s = ld.orAll(s, ld.G2);
                },
                .call => |c| {
                    const lvs = try g.levels(c.args);
                    if (eql(c.func, "exit") and c.args.len > 0) {
                        s = ld.assertStates(s, lvs[0], g.lit(c.args[0]));
                    } else if (ld.callConsumes(c.func, lvs)) s = ld.orAll(s, ld.G2);
                },
                .update_prop => |up| if (ld.on(g.level(up.value), ld.BT | ld.BF)) {
                    s = ld.orAll(s, ld.G2);
                },
                .add_output => |ao| for (ao.state_values) |x| {
                    if (ld.on(g.level(x), ld.BT | ld.BF)) s = ld.orAll(s, ld.G2);
                },
                .assert => |as_| {
                    s = ld.assertStates(s, g.level(as_.value), g.lit(as_.value));
                    if (try g.assertedPin(as_.value)) s = ld.orAll(s, ld.P);
                },
                .method_call => |mc| if (g.prog.private(mc.method)) |t| {
                    s = ld.compose(s, try g.prog.exits(t, try g.levels(mc.args)));
                },
                .@"if" => |iff| {
                    const arms = g.valueArms(iff);
                    const value_only = (arms[0] != null or arms[1] != null) and !callsHelper(iff.then) and !callsHelper(iff.@"else");
                    const cond = g.level(iff.cond);
                    const in = ld.enterArms(s, cond, value_only);
                    s = ld.joinArms(try g.run(iff.then, in.then), try g.run(iff.@"else", in.alt), cond, value_only);
                },
                .loop => |lp| s |= try g.run(lp.body, s),
                else => {},
            }
        }
        return s;
    }
};

/// True iff a method_call sits anywhere in `bs`.
fn callsHelper(bs: []const types.ANFBinding) bool {
    for (bs) |b| switch (b.value) {
        .method_call => return true,
        .@"if" => |iff| if (callsHelper(iff.then) or callsHelper(iff.@"else")) return true,
        .loop => |lp| if (callsHelper(lp.body)) return true,
        else => {},
    };
    return false;
}

fn isConstFalseArm(arm: []const types.ANFBinding) bool {
    if (arm.len != 1) return false;
    const v = arm[0].value;
    if (v != .load_const) return false;
    return switch (v.load_const.value) {
        .boolean => |b| !b,
        else => false,
    };
}

/// Refuses the first public method with an unpinned locktime gate on some
/// path (error.LocktimeDomain, message in the required_fields diagnostic channel).
pub fn check(allocator: Allocator, methods: []const types.ANFMethod) Error!void {
    var any = false;
    for (methods) |m| {
        if (reads(m.body)) any = true;
    }
    if (!any) return;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var prog: Program = .{ .a = arena.allocator(), .methods = methods };
    for (methods) |m| {
        if (!m.is_public or eql(m.name, "constructor")) continue;
        if (ld.unpinned(try prog.exits(m, &.{}))) {
            required_fields.setDiag("IR validation: " ++ ld.LOCKTIME_DOMAIN_FMT, .{m.name});
            return error.LocktimeDomain;
        }
    }
}
