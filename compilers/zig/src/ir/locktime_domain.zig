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
    /// F-0459: parameters an equality ties to a locktime-derived value.
    ties: *const std.StringHashMapUnmanaged(void),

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
                var own = c.params.get(lp.name) orelse ld.NONE;
                if (c.ties.contains(lp.name)) own = ld.joinLevels(&.{ own, ld.INC | ld.DEC });
                const bound = env.get(lp.name) orelse return own;
                return ld.joinLevels(&.{ own, bound });
            },
            .load_prop => |lp| return if (g.prog.tied_props.contains(lp.name)) ld.INC | ld.DEC else ld.NONE,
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
                return g.prog.helperReturn(mc.method, levels) catch @panic("out of memory");
            },
            else => return ld.NONE,
        }
    }
};

fn hasByteOp(bs: []const types.ANFBinding) bool {
    for (bs) |b| switch (b.value) {
        .bin_op => |op| if (ld.isByteOp(types.BinOperator.fromTsString(op.op))) return true,
        .unary_op => |u| if (eql(u.op, "~")) return true,
        .@"if" => |iff| if (hasByteOp(iff.then) or hasByteOp(iff.@"else")) return true,
        .loop => |lp| if (hasByteOp(lp.body)) return true,
        else => {},
    };
    return false;
}

const Program = struct {
    a: Allocator,
    methods: []const types.ANFMethod,
    /// F-0459: does the program use a byte operator (see `ld.opMayFail`)?
    byte_ops: bool,
    exits_of: std.StringHashMapUnmanaged(ld.PathSet) = .empty,
    in_progress: std.StringHashMapUnmanaged(void) = .empty,
    gates_of: std.StringHashMapUnmanaged(?*Gates) = .empty,
    returns_reached: std.StringHashMapUnmanaged(void) = .empty,
    numbers: std.StringHashMapUnmanaged(bool) = .empty,
    /// F-0459: as SourceGates.tied_props.
    tied_props: std.StringHashMapUnmanaged(void) = .empty,

    /// The analysis of `m` for these argument levels; null inside a call cycle.
    fn gates(p: *Program, m: types.ANFMethod, arg_levels: []const ld.Level) Allocator.Error!?*Gates {
        const key = try ld.helperKey(p.a, m.name, m.params.len, arg_levels);
        if (p.gates_of.get(key)) |cached| return cached;
        try p.gates_of.put(p.a, key, null);
        const g = try Gates.init(p, m, try ld.helperParams(p.a, m.params, arg_levels));
        try p.gates_of.put(p.a, key, g);
        return g;
    }

    /// A helper's RETURN level: the level of its last binding (the value the
    /// inlined call yields), given its argument levels. A cycle contributes NONE.
    fn helperReturn(p: *Program, name: []const u8, arg_levels: []const ld.Level) Allocator.Error!ld.Level {
        const m = p.private(name) orelse return ld.NONE;
        const last = lastName(m.body) orelse return ld.NONE;
        const g = (try p.gates(m, arg_levels)) orelse return ld.NONE;
        return g.level(last);
    }

    /// F-0459: as SourceGates.reachReturn.
    fn reachReturn(p: *Program, name: []const u8) Allocator.Error!void {
        const m = p.private(name) orelse return;
        const gop = try p.returns_reached.getOrPut(p.a, m.name);
        if (gop.found_existing) return;
        const last = lastName(m.body) orelse return;
        if (try p.gates(m, &.{})) |g| _ = try g.reach(&.{last});
    }

    /// F-0459: Gates.isNumber of the helper's return value.
    fn returnsNumber(p: *Program, name: []const u8) Allocator.Error!bool {
        const m = p.private(name) orelse return false;
        const last = lastName(m.body) orelse return false;
        if (p.numbers.get(m.name)) |n| return n;
        try p.numbers.put(p.a, m.name, false); // a call cycle
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        const n = if (try p.gates(m, &.{})) |g| try g.isNumber(last, &seen) else false;
        try p.numbers.put(p.a, m.name, n);
        return n;
    }

    fn private(p: *Program, name: []const u8) ?types.ANFMethod {
        for (p.methods) |m| {
            if (m.is_public or eql(m.name, "constructor") or !eql(m.name, name)) continue;
            return m;
        }
        return null;
    }

    fn exits(p: *Program, m: types.ANFMethod, arg_levels: []const ld.Level) Allocator.Error!ld.PathSet {
        const g = (try p.gates(m, arg_levels)) orelse return ld.ZERO;
        const key = try ld.helperKey(p.a, m.name, m.params.len, arg_levels);
        if (p.exits_of.get(key)) |cached| return cached;
        if (p.in_progress.contains(m.name)) return ld.ZERO;
        try p.in_progress.put(p.a, m.name, {});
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
    /// The block each name is (last) bound in.
    home: std.StringHashMapUnmanaged([*]const types.ANFBinding) = .empty,
    /// F-0459: the `if`s an assert requires to be true (SourceGates.expr's `must`).
    must: std.AutoHashMapUnmanaged(*const types.ANFIf, void) = .empty,
    /// F-0459: as Analysis.tied.
    tied: []const bool = &.{},

    /// The value the taint solve sees for a currentBlockHeight() image's read:
    /// the source-level call it lowers from, which is no locktime read.
    const self_pinned_read: types.ANFValue = .{ .call = .{ .func = "currentBlockHeight", .args = &.{} } };

    fn index(a: Allocator, defs: *Defs, names: *std.ArrayListUnmanaged([]const u8), vals: *std.ArrayListUnmanaged(types.ANFValue), cmps: *std.StringHashMapUnmanaged(void), home: *std.StringHashMapUnmanaged([*]const types.ANFBinding), bs: []const types.ANFBinding) Allocator.Error!void {
        for (bs, 0..) |b, i| {
            const pinned = isSelfPinnedLocktimeRead(bs, i);
            if (pinned) try cmps.put(a, bs[i + 2].name, {});
            // Nested bindings first: an `if` value is read from its arms' last ones.
            switch (b.value) {
                .@"if" => |iff| {
                    try index(a, defs, names, vals, cmps, home, iff.then);
                    try index(a, defs, names, vals, cmps, home, iff.@"else");
                },
                .loop => |lp| try index(a, defs, names, vals, cmps, home, lp.body),
                else => {},
            }
            const gop = try defs.getOrPut(a, b.name);
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            try gop.value_ptr.append(a, b.value);
            try home.put(a, b.name, bs.ptr);
            try names.append(a, b.name);
            try vals.append(a, if (pinned) self_pinned_read else b.value);
        }
    }

    fn init(prog: *Program, m: types.ANFMethod, params: ld.Levels) Allocator.Error!*Gates {
        const a = prog.a;
        var defs: Defs = .empty;
        var names: std.ArrayListUnmanaged([]const u8) = .empty;
        var vals: std.ArrayListUnmanaged(types.ANFValue) = .empty;
        var cmps: std.StringHashMapUnmanaged(void) = .empty;
        var home: std.StringHashMapUnmanaged([*]const types.ANFBinding) = .empty;
        try index(a, &defs, &names, &vals, &cmps, &home, m.body);
        const ps = try a.create(ld.Levels);
        ps.* = params;
        const g = try a.create(Gates);
        g.* = .{ .prog = prog, .defs = defs, .taint = .empty, .self_pin_cmps = cmps, .params = m.params, .home = home };
        try g.requireAsserted(m.body);
        var ties: std.StringHashMapUnmanaged(void) = .empty;
        while (true) {
            g.taint = try ld.solveLevels(types.ANFValue, a, names.items, vals.items, IrLevelCtx{ .params = ps, .gates = g, .ties = &ties });
            const before = prog.tied_props.count();
            const reached = try g.reach(try g.equated());
            const tied = try a.alloc(bool, m.params.len);
            var fresh = false;
            for (m.params, 0..) |p, i| {
                tied[i] = reached.contains(p.name);
                if (!tied[i] or ties.contains(p.name)) continue;
                // A parameter's own level, its reassignments aside, as the source path solves it.
                if (ld.joinLevels(&.{ params.get(p.name) orelse ld.NONE, g.level(p.name) }) != ld.NONE) continue;
                fresh = true;
                try ties.put(a, p.name, {});
            }
            if (fresh or prog.tied_props.count() != before) continue;
            g.tied = tied;
            return g;
        }
    }

    /// F-0459: marks the `if`s an assert of the same block requires to be true:
    /// the asserted one, and through it what each arm yields and (when the else
    /// arm is the literal `false`, the `&&` lowering) the condition.
    fn requireAsserted(g: *Gates, bs: []const types.ANFBinding) Allocator.Error!void {
        for (bs) |b| switch (b.value) {
            .assert => |as_| try g.mark(as_.value, bs),
            .@"if" => |iff| {
                try g.requireAsserted(iff.then);
                try g.requireAsserted(iff.@"else");
            },
            .loop => |lp| try g.requireAsserted(lp.body),
            else => {},
        };
    }

    fn mark(g: *Gates, name: []const u8, block: []const types.ANFBinding) Allocator.Error!void {
        const v = g.single(name) orelse return;
        if (v != .@"if" or g.home.get(name).? != block.ptr) return;
        const iff = v.@"if";
        try g.must.put(g.prog.a, iff, {});
        if (isConstFalseArm(iff.@"else")) try g.mark(iff.cond, block);
        if (lastName(iff.then)) |n| try g.mark(n, iff.then);
        if (lastName(iff.@"else")) |n| try g.mark(n, iff.@"else");
    }

    /// F-0459: as SourceGates.equated: the names the method equates with a
    /// locktime-derived value.
    fn equated(g: *const Gates) Allocator.Error![]const []const u8 {
        const a = g.prog.a;
        var out: std.ArrayListUnmanaged([]const u8) = .empty;
        var it = g.defs.valueIterator();
        while (it.next()) |vs| for (vs.items) |v| {
            var tests: [2]?[]const u8 = .{ null, null };
            switch (v) {
                .bin_op => |b| {
                    if (!eql(b.op, "===") and !eql(b.op, "!==")) continue;
                    if (g.lit(b.left) == .boolean or g.lit(b.right) == .boolean) {
                        tests = .{ b.left, b.right };
                    } else if (ld.carries(g.level(b.left)) or ld.carries(g.level(b.right))) try out.appendSlice(a, &.{ b.left, b.right });
                },
                .method_call => |mc| {
                    const m = g.prog.private(mc.method) orelse continue;
                    const h = (try g.prog.gates(m, try g.levels(mc.args))) orelse continue;
                    for (mc.args, 0..) |x, i| if (i < h.tied.len and h.tied[i]) try out.append(a, x);
                },
                .call => |c| if (eql(c.func, "bool") and c.args.len > 0 and ld.carries(g.level(c.args[0]))) {
                    try out.append(a, c.args[0]);
                },
                .update_prop => |up| if (g.prog.tied_props.contains(up.name)) try out.append(a, up.value),
                .@"if" => |iff| tests[0] = iff.cond,
                .unary_op => |u| if (eql(u.op, "!")) {
                    tests[0] = u.operand;
                },
                else => {},
            }
            // A number used as a boolean (hand-written IR only) is a compare with zero.
            for (tests) |t| if (t) |n| {
                var seen: std.StringHashMapUnmanaged(void) = .empty;
                if (ld.carries(g.level(n)) and try g.isNumber(n, &seen)) try out.append(a, n);
            };
        };
        return out.items;
    }

    /// May this value be a number (or byte string), not a boolean?
    fn isNumber(g: *const Gates, name: []const u8, seen: *std.StringHashMapUnmanaged(void)) Allocator.Error!bool {
        const gop = try seen.getOrPut(g.prog.a, name);
        if (gop.found_existing) return false;
        const list = g.defs.get(name) orelse return false;
        for (list.items) |v| {
            if (refOf(v)) |r| {
                if (try g.isNumber(r, seen)) return true;
                continue;
            }
            const number = switch (v) {
                .bin_op => |b| if (types.BinOperator.fromTsString(b.op)) |op| switch (op) {
                    .add, .sub, .mul, .div, .mod, .bitand, .bitor, .bitxor, .lshift, .rshift => true,
                    else => false,
                } else false,
                .unary_op => |u| eql(u.op, "-") or eql(u.op, "~"),
                .call => |c| !ld.returnsBoolean(c.func),
                .method_call => |mc| try g.prog.returnsNumber(mc.method),
                .@"if" => |iff| (if (lastName(iff.then)) |n| try g.isNumber(n, seen) else false) or
                    (if (lastName(iff.@"else")) |n| try g.isNumber(n, seen) else false),
                .load_param => |lp| for (g.params) |p| {
                    if (eql(p.name, lp.name) and !eql(p.type_name, "boolean")) break true;
                } else false,
                else => false,
            };
            if (number) return true;
        }
        return false;
    }

    /// F-0459: as SourceGates.reach, over temps; returns the parameters.
    fn reach(g: *const Gates, roots: []const []const u8) Allocator.Error!std.StringHashMapUnmanaged(void) {
        const a = g.prog.a;
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        var out: std.StringHashMapUnmanaged(void) = .empty;
        var work: std.ArrayListUnmanaged([]const u8) = .empty;
        try work.appendSlice(a, roots);
        while (work.pop()) |n| {
            const gop = try seen.getOrPut(a, n);
            if (gop.found_existing) continue;
            const list = g.defs.get(n) orelse continue;
            for (list.items) |v| {
                if (refOf(v)) |r| {
                    try work.append(a, r);
                    continue;
                }
                switch (v) {
                    .load_param => |lp| {
                        for (g.params) |p| if (eql(p.name, lp.name)) try out.put(a, lp.name, {});
                        try work.append(a, lp.name);
                    },
                    .load_prop => |lp| try g.prog.tied_props.put(a, lp.name, {}),
                    .bin_op => |b| try work.appendSlice(a, &.{ b.left, b.right }),
                    .unary_op => |u| try work.append(a, u.operand),
                    // The read itself is no name.
                    .call => |c| if (!eql(c.func, "extractLocktime")) try work.appendSlice(a, c.args),
                    .method_call => |mc| {
                        try g.prog.reachReturn(mc.method);
                        try work.appendSlice(a, mc.args);
                    },
                    .array_literal => |al| try work.appendSlice(a, al.elements),
                    .@"if" => |iff| {
                        try work.append(a, iff.cond);
                        if (lastName(iff.then)) |l| try work.append(a, l);
                        if (lastName(iff.@"else")) |l| try work.append(a, l);
                    },
                    else => {},
                }
            }
        }
        return out;
    }

    /// F-0459: as SourceGates.armOf.
    fn armOf(g: *const Gates, bs: []const types.ANFBinding, literal: ?bool) ld.Arm {
        var arm: ld.Arm = .{ .lit = literal };
        for (bs) |b| {
            var rebound = g.single(b.name) == null;
            for (g.params) |p| if (eql(p.name, b.name)) {
                rebound = true;
            };
            var active = rebound;
            var effect = rebound;
            switch (b.value) {
                .load_param, .load_prop, .load_const, .array_literal => {},
                .unary_op => |u| active = active or g.prog.byte_ops or eql(u.op, "~"),
                .bin_op => |op| active = active or ld.opMayFail(types.BinOperator.fromTsString(op.op), g.directLit(op.right), g.prog.byte_ops),
                .call => |c| active = active or g.prog.byte_ops or !ld.neverFails(c.func),
                .@"if" => |iff| for ([2][]const types.ANFBinding{ iff.then, iff.@"else" }) |inner| {
                    const x = g.armOf(inner, null);
                    active = active or x.active;
                    effect = effect or x.effect;
                },
                .assert, .check_preimage, .get_state_script, .deserialize_state => active = true,
                else => {
                    active = true;
                    effect = true;
                },
            }
            arm.active = arm.active or active;
            arm.effect = arm.effect or effect;
        }
        return arm;
    }

    /// The constant a temp is bound to itself (not through a local, as the
    /// source path reads a literal).
    fn directLit(g: *const Gates, name: []const u8) ld.Lit {
        const v = g.single(name) orelse return .none;
        return if (refOf(v) == null) g.lit(name) else .none;
    }

    /// F-0459: does storing `value` in property `prop` lose sight of the
    /// locktime? An arm that stores the property's own value back stores
    /// nothing: a store in one arm of a statement `if` is lowered to
    /// `prop = if c then value else prop`.
    fn storeEscapes(g: *const Gates, prop: []const u8, value: []const u8) bool {
        if (g.defs.get(value)) |list| {
            const own = for (list.items) |v| {
                if (v != .load_prop or !eql(v.load_prop.name, prop)) break false;
            } else true;
            if (own) return false;
        }
        if (g.single(value)) |v| if (v == .@"if") {
            const iff = v.@"if";
            const arms = g.valueArms(iff);
            if (arms[0] == null and arms[1] == null) {
                if (lastName(iff.then)) |t| if (lastName(iff.@"else")) |e| {
                    return g.storeEscapes(prop, t) or g.storeEscapes(prop, e);
                };
            }
        };
        return ld.escapes(g.level(value));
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
                    if (ld.opFails(types.BinOperator.fromTsString(op.op), g.level(op.left), g.level(op.right))) s = ld.orAll(s, ld.G2);
                },
                .unary_op => |u| if (ld.unaryFails(types.UnaryOperator.fromTsString(u.op), g.level(u.operand))) {
                    s = ld.orAll(s, ld.G2);
                },
                .call => |c| {
                    const lvs = try g.levels(c.args);
                    if (eql(c.func, "exit") and c.args.len > 0) {
                        s = ld.assertStates(s, lvs[0], g.lit(c.args[0]));
                    } else if (ld.callConsumes(c.func, lvs)) s = ld.orAll(s, ld.G2);
                },
                .update_prop => |up| if (g.storeEscapes(up.name, up.value)) {
                    s = ld.orAll(s, ld.G2);
                },
                .add_output => |ao| {
                    if (ld.escapes(g.level(ao.satoshis))) s = ld.orAll(s, ld.G2);
                    for (ao.state_values) |x| if (ld.escapes(g.level(x))) {
                        s = ld.orAll(s, ld.G2);
                    };
                },
                .add_raw_output => |ro| if (ld.escapes(g.level(ro.satoshis)) or ld.escapes(g.level(ro.script_bytes))) {
                    s = ld.orAll(s, ld.G2);
                },
                .add_data_output => |do| if (ld.escapes(g.level(do.satoshis)) or ld.escapes(g.level(do.script_bytes))) {
                    s = ld.orAll(s, ld.G2);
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
                    const cond = g.level(iff.cond);
                    const in = ld.enterArms(s, cond, g.must.contains(iff), g.armOf(iff.then, arms[0]), g.armOf(iff.@"else", arms[1]));
                    s = ld.joinArms(try g.run(iff.then, in.then), try g.run(iff.@"else", in.alt), cond);
                },
                .loop => |lp| s |= try g.run(lp.body, s),
                else => {},
            }
        }
        return s;
    }
};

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
    const a = arena.allocator();
    const byte_ops = for (methods) |m| {
        if (hasByteOp(m.body)) break true;
    } else false;
    for (methods) |m| {
        if (!m.is_public or eql(m.name, "constructor")) continue;
        // F-0459: as SourceGates.tied_props: the walk repeats until it stops growing.
        var tied_props: std.StringHashMapUnmanaged(void) = .empty;
        const ex = while (true) {
            const before = tied_props.count();
            var prog: Program = .{ .a = a, .methods = methods, .byte_ops = byte_ops, .tied_props = tied_props };
            const ex = try prog.exits(m, &.{});
            tied_props = prog.tied_props;
            if (tied_props.count() == before) break ex;
        };
        if (ld.unpinned(ex)) {
            required_fields.setDiag("IR validation: " ++ ld.LOCKTIME_DOMAIN_FMT, .{m.name});
            return error.LocktimeDomain;
        }
    }
}
