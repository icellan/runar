//! D26: a block-height locktime gate must pin the locktime domain. Port of
//! packages/runar-compiler/src/passes/locktime-domain.ts (see its header for
//! the full rationale and the exact GATE / PIN / DERIVED definitions).
//!
//! Consensus reads an nLockTime of 500000000 or more as a Unix timestamp, so
//! `extractLocktime(p) >= H` for a height H passes for any such locktime. Per
//! path (D18's path walk, two bits: gate seen G, pin seen P), every path
//! through a public method that carries a lower-bound gate on a locktime read
//! must also carry an asserted domain pin. This file holds the shared
//! classification and the source path (typecheck.zig reports it); the --ir
//! path lives in ir/locktime_domain.zig.

const std = @import("std");
const types = @import("../ir/types.zig");

const Allocator = std.mem.Allocator;
const ContractNode = types.ContractNode;
const MethodNode = types.MethodNode;
const Expression = types.Expression;
const Statement = types.Statement;

/// D26: the shared error text (method name).
pub const LOCKTIME_DOMAIN_FMT =
    "method '{s}' compares extractLocktime against a lower bound without pinning the locktime domain: " ++
    "consensus reads an nLockTime of 500000000 or more as a Unix timestamp, so on that path any such locktime " ++
    "passes a block-height gate at once. On every path that compares, assert(extractLocktime(preimage) < " ++
    "500000000n) for a block-height gate, or assert(extractLocktime(preimage) >= 500000000n) for a timestamp gate";

/// The first nLockTime value consensus reads as a Unix timestamp.
pub const LOCKTIME_THRESHOLD: i128 = 500000000;

// ---------------------------------------------------------------------------
// Path states: G (gate seen) and P (pin seen); a set of the four states is a
// u4 mask (bit x set iff state x is live).
// ---------------------------------------------------------------------------

pub const G: u2 = 1;
pub const P: u2 = 2;
/// The single fresh path {0}.
pub const ZERO: u4 = 1;

/// Every live state `x` becomes `x | bits`.
pub fn orAll(states: u4, bits: u2) u4 {
    var out: u4 = 0;
    for (0..4) |x| {
        if ((states >> @intCast(x)) & 1 != 0) out |= @as(u4, 1) << (@as(u2, @intCast(x)) | bits);
    }
    return out;
}

/// {x | y : x in a, y in b}.
pub fn compose(a: u4, b: u4) u4 {
    var out: u4 = 0;
    for (0..4) |y| {
        if ((b >> @intCast(y)) & 1 != 0) out |= orAll(a, @intCast(y));
    }
    return out;
}

/// Some live path carries a gate (G) and no pin (not P): state 1.
pub fn unpinned(states: u4) bool {
    return states & (@as(u4, 1) << G) != 0;
}

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

pub const Cmp = enum { lt, lte, gt, gte };
pub const Class = enum { none, gate, pin };

fn flip(op: Cmp) Cmp {
    return switch (op) {
        .lt => .gt,
        .lte => .gte,
        .gt => .lt,
        .gte => .lte,
    };
}

pub fn cmpFromTs(op: []const u8) ?Cmp {
    if (std.mem.eql(u8, op, "<")) return .lt;
    if (std.mem.eql(u8, op, "<=")) return .lte;
    if (std.mem.eql(u8, op, ">")) return .gt;
    if (std.mem.eql(u8, op, ">=")) return .gte;
    return null;
}

/// Decimal integer text as i128; a value past i128 clamps by sign (every
/// bound classify compares against is far inside the range).
pub fn parseBig(text: []const u8) i128 {
    return std.fmt.parseInt(i128, text, 10) catch
        if (text.len > 0 and text[0] == '-') std.math.minInt(i128) else std.math.maxInt(i128);
}

/// Classify `lt <op> other` (the locktime read on the left); `other` is the
/// literal's value, or null when it is not a bigint literal.
fn classify(op: Cmp, other: ?i128) Class {
    if (op == .gte or op == .gt) {
        // `>= 0` is vacuous (every locktime passes it): no gate. Only literal 0:
        // a negative bound is a negation in source but may be a literal in IR.
        if (other) |n| {
            if (op == .gte and n == 0) return .none;
            const ts = if (op == .gte) n >= LOCKTIME_THRESHOLD else n >= LOCKTIME_THRESHOLD - 1;
            return if (ts) .pin else .gate;
        }
        return .gate;
    }
    const n = other orelse return .none;
    const height = if (op == .lt) n > 0 and n <= LOCKTIME_THRESHOLD else n >= 0 and n < LOCKTIME_THRESHOLD;
    return if (height) .pin else .none;
}

/// Taint level: not a locktime read / a direct read / derived from one.
pub const NONE: u2 = 0;
pub const DIRECT: u2 = 1;
pub const DERIVED: u2 = 2;

fn side(lv: u2, op: Cmp, other: ?i128) Class {
    if (lv == DIRECT) return classify(op, other);
    if (lv == DERIVED) return if (op == .gte or op == .gt) .gate else .none;
    return .none;
}

/// Classify a compare given its operands' taint levels and literal values:
/// each tainted side is read as the left one; a gate on either side wins.
pub fn classifyCompare(op: Cmp, left_level: u2, left_lit: ?i128, right_level: u2, right_lit: ?i128) Class {
    const a = side(left_level, op, right_lit);
    const b = side(right_level, flip(op), left_lit);
    if (a == .gate or b == .gate) return .gate;
    return if (a == .pin or b == .pin) .pin else .none;
}

/// Taint of a set of names from their bindings, order-blind: least fixpoint
/// for the tainted set, then greatest fixpoint (within it) for the names all
/// of whose bindings are direct reads. `Ctx` supplies
/// `tainted(ctx, binding, *const Levels) bool` (names in the map are tainted)
/// and `direct(ctx, binding, *const Levels) bool` (names in the map are direct).
pub const Levels = std.StringHashMapUnmanaged(u2);

pub fn solveTaint(
    comptime B: type,
    a: Allocator,
    names: []const []const u8,
    binds: []const B,
    ctx: anytype,
) Allocator.Error!Levels {
    var t: Levels = .empty;
    var changed = true;
    while (changed) {
        changed = false;
        for (names, binds) |n, b| {
            if (!t.contains(n) and ctx.tainted(b, &t)) {
                try t.put(a, n, DIRECT);
                changed = true;
            }
        }
    }
    var d: Levels = .empty;
    var it = t.iterator();
    while (it.next()) |e| try d.put(a, e.key_ptr.*, DIRECT);
    changed = true;
    while (changed) {
        changed = false;
        for (names, binds) |n, b| {
            if (d.contains(n) and !ctx.direct(b, &d)) {
                _ = d.remove(n);
                changed = true;
            }
        }
    }
    var out: Levels = .empty;
    var it2 = t.iterator();
    while (it2.next()) |e| try out.put(a, e.key_ptr.*, if (d.contains(e.key_ptr.*)) DIRECT else DERIVED);
    return out;
}

// ---------------------------------------------------------------------------
// Source path
// ---------------------------------------------------------------------------

fn isCallTo(e: Expression, name: []const u8) bool {
    return e == .call and std.mem.eql(u8, e.call.callee, name);
}

/// A D26 locktime read. currentBlockHeight() is not one: it asserts its own
/// value < 500000000 at the call (anf_lower.zig), so it is a height by
/// construction. Mirrors locktime-domain.ts.
fn isLocktimeRead(e: Expression) bool {
    return isCallTo(e, "extractLocktime");
}

fn exprReads(e: Expression) bool {
    if (isLocktimeRead(e)) return true;
    return switch (e) {
        .call => |c| for (c.args) |x| {
            if (exprReads(x)) break true;
        } else false,
        .method_call => |mc| for (mc.args) |x| {
            if (exprReads(x)) break true;
        } else false,
        .binary_op => |b| exprReads(b.left) or exprReads(b.right),
        .unary_op => |u| exprReads(u.operand),
        .ternary => |t| exprReads(t.condition) or exprReads(t.then_expr) or exprReads(t.else_expr),
        .index_access => |ia| exprReads(ia.object) or exprReads(ia.index),
        .increment => |inc| exprReads(inc.operand),
        .decrement => |dec| exprReads(dec.operand),
        .array_literal => |els| for (els) |x| {
            if (exprReads(x)) break true;
        } else false,
        else => false,
    };
}

fn stmtsRead(list: []const Statement) bool {
    for (list) |st| {
        const hit = switch (st) {
            .expr_stmt => |e| exprReads(e.expr),
            .const_decl => |cd| exprReads(cd.value),
            .let_decl => |ld| if (ld.value) |v| exprReads(v) else false,
            .assign => |as_| exprReads(as_.value) or
                (if (as_.index_target) |it| exprReads(it.object) or exprReads(it.index) else false),
            .assert_stmt => |as_s| exprReads(as_s.condition),
            .return_stmt => |r| if (r.value) |v| exprReads(v) else false,
            .if_stmt => |if_s| exprReads(if_s.condition) or stmtsRead(if_s.then_body) or
                (if (if_s.else_body) |eb| stmtsRead(eb) else false),
            .for_stmt => |fs| stmtsRead(fs.body) or (if (fs.update) |u| stmtsRead(u[0..1]) else false),
        };
        if (hit) return true;
    }
    return false;
}

/// The shared error text for a currentBlockHeight() compare against a
/// timestamp-domain bound (method name).
pub const CBH_TIMESTAMP_FMT =
    "method '{s}' compares currentBlockHeight() against a Unix-timestamp bound: currentBlockHeight() asserts " ++
    "its value is below 500000000 (a block height), so this compare can never pass and an output gated on it " ++
    "could never be spent. Use extractLocktime(this.txPreimage) for a timestamp gate";

/// Locals every binding of which is a direct currentBlockHeight() call.
const CbhSet = std.StringHashMapUnmanaged(bool);

fn isCbh(e: Expression, cbh: *const CbhSet) bool {
    if (isCallTo(e, "currentBlockHeight")) return true;
    return e == .identifier and (cbh.get(e.identifier) orelse false);
}

fn cbhTimestampHit(e: Expression, cbh: *const CbhSet) bool {
    if (e != .binary_op) return false;
    const b = e.binary_op;
    const op: Cmp = switch (b.op) {
        .lt => .lt,
        .lte => .lte,
        .gt => .gt,
        .gte => .gte,
        else => return false,
    };
    if (isCbh(b.left, cbh) and (op == .gte or op == .gt) and classify(op, literalOf(b.right)) == .pin) return true;
    const f = flip(op);
    return isCbh(b.right, cbh) and (f == .gte or f == .gt) and classify(f, literalOf(b.left)) == .pin;
}

fn exprHasCbhTimestamp(e: Expression, cbh: *const CbhSet) bool {
    if (cbhTimestampHit(e, cbh)) return true;
    return switch (e) {
        .call => |c| for (c.args) |x| {
            if (exprHasCbhTimestamp(x, cbh)) break true;
        } else false,
        .method_call => |mc| for (mc.args) |x| {
            if (exprHasCbhTimestamp(x, cbh)) break true;
        } else false,
        .binary_op => |b| exprHasCbhTimestamp(b.left, cbh) or exprHasCbhTimestamp(b.right, cbh),
        .unary_op => |u| exprHasCbhTimestamp(u.operand, cbh),
        .ternary => |t| exprHasCbhTimestamp(t.condition, cbh) or exprHasCbhTimestamp(t.then_expr, cbh) or exprHasCbhTimestamp(t.else_expr, cbh),
        .index_access => |ia| exprHasCbhTimestamp(ia.object, cbh) or exprHasCbhTimestamp(ia.index, cbh),
        .increment => |inc| exprHasCbhTimestamp(inc.operand, cbh),
        .decrement => |dec| exprHasCbhTimestamp(dec.operand, cbh),
        .array_literal => |els| for (els) |x| {
            if (exprHasCbhTimestamp(x, cbh)) break true;
        } else false,
        else => false,
    };
}

fn stmtsHaveCbhTimestamp(list: []const Statement, cbh: *const CbhSet) bool {
    for (list) |st| {
        const hit = switch (st) {
            .expr_stmt => |e| exprHasCbhTimestamp(e.expr, cbh),
            .const_decl => |cd| exprHasCbhTimestamp(cd.value, cbh),
            .let_decl => |ld| if (ld.value) |v| exprHasCbhTimestamp(v, cbh) else false,
            .assign => |as_| exprHasCbhTimestamp(as_.value, cbh) or
                (if (as_.index_target) |it| exprHasCbhTimestamp(it.object, cbh) or exprHasCbhTimestamp(it.index, cbh) else false),
            .assert_stmt => |as_s| exprHasCbhTimestamp(as_s.condition, cbh),
            .return_stmt => |r| if (r.value) |v| exprHasCbhTimestamp(v, cbh) else false,
            .if_stmt => |if_s| exprHasCbhTimestamp(if_s.condition, cbh) or stmtsHaveCbhTimestamp(if_s.then_body, cbh) or
                (if (if_s.else_body) |eb| stmtsHaveCbhTimestamp(eb, cbh) else false),
            .for_stmt => |fs| stmtsHaveCbhTimestamp(fs.body, cbh) or
                (if (fs.update) |u| stmtsHaveCbhTimestamp(u[0..1], cbh) else false),
        };
        if (hit) return true;
    }
    return false;
}

fn cbhBind(a: Allocator, cbh: *CbhSet, name: []const u8, v: ?Expression) Allocator.Error!void {
    const ok = if (v) |e| isCallTo(e, "currentBlockHeight") else false;
    const prev = cbh.get(name) orelse true;
    try cbh.put(a, name, prev and ok);
}

fn cbhCollect(a: Allocator, list: []const Statement, cbh: *CbhSet) Allocator.Error!void {
    for (list) |st| switch (st) {
        .const_decl => |cd| try cbhBind(a, cbh, cd.name, cd.value),
        .let_decl => |ld| try cbhBind(a, cbh, ld.name, ld.value),
        .assign => |as_| if (!as_.target_is_property and as_.index_target == null) try cbhBind(a, cbh, as_.target, as_.value),
        .if_stmt => |if_s| {
            try cbhCollect(a, if_s.then_body, cbh);
            if (if_s.else_body) |eb| try cbhCollect(a, eb, cbh);
        },
        .for_stmt => |fs| try cbhCollect(a, fs.body, cbh),
        else => {},
    };
}

/// True iff `method` contains, anywhere, a lower-bound compare of a direct
/// currentBlockHeight() call (or a local every binding of which is one)
/// against a timestamp-domain bigint literal (`>= N`, N >= 500000000;
/// `> N`, N >= 499999999; or reversed). currentBlockHeight() asserts its
/// value is below 500000000, so such a compare can never pass. Mirrors
/// comparesCurrentBlockHeightToTimestamp in locktime-domain.ts.
pub fn comparesCurrentBlockHeightToTimestamp(method: MethodNode) bool {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    var cbh: CbhSet = .empty;
    cbhCollect(arena.allocator(), method.body, &cbh) catch @panic("out of memory");
    return stmtsHaveCbhTimestamp(method.body, &cbh);
}

/// D26 prefilter: some method reads the locktime (extractLocktime) anywhere. Without one there is no gate to walk for.
pub fn contractReadsLocktime(contract: ContractNode) bool {
    for (contract.methods) |m| if (stmtsRead(m.body)) return true;
    return false;
}

const PROPAGATE_BIN = [_]types.BinOperator{ .add, .sub, .mul, .div, .mod, .bitand, .bitor, .bitxor, .lshift, .rshift };

fn propagates(op: types.BinOperator) bool {
    for (PROPAGATE_BIN) |p| if (p == op) return true;
    return false;
}

/// Bare callees anf_lower.zig's lowerCallExpr takes as an intrinsic BEFORE it
/// looks the name up among the contract's methods: a private helper of that
/// name called bare is never emitted, the intrinsic is (F-0175). Kept equal to
/// the lowerer by conformance/negatives/f0175-bare-helper-locktime-domain-parity.test.ts.
const lowerer_first = [_][]const u8{
    // F-0175 lowerer-first: begin
    "toByteString", // only with one byte-string literal argument
    "super",
    "asm",
    "assert",
    "checkPreimage", // only with at least one argument
    "extractPrevOutputScript",
    "requireOutputP2PKH",
    "continuationAmount",
    "currentBlockHeight",
    // F-0175 lowerer-first: end
};

/// True when the lowerer emits the intrinsic for this bare call, not a private helper.
pub fn lowersAsIntrinsic(name: []const u8, args: []const Expression) bool {
    for (lowerer_first) |n| {
        if (!std.mem.eql(u8, n, name)) continue;
        if (std.mem.eql(u8, name, "toByteString")) return args.len == 1 and args[0] == .literal_bytes;
        if (std.mem.eql(u8, name, "checkPreimage")) return args.len >= 1;
        return true;
    }
    return false;
}

/// Taint level of a source expression, given the taint of the names in scope.
/// `g` (when given) resolves a private helper's return level.
fn exprLevel(e: Expression, names: *const Levels, g: ?*SourceGates) u2 {
    if (isLocktimeRead(e)) return DIRECT;
    switch (e) {
        .identifier => |n| return names.get(n) orelse NONE,
        .binary_op => |b| return if (propagates(b.op) and (exprLevel(b.left, names, g) != NONE or exprLevel(b.right, names, g) != NONE)) DERIVED else NONE,
        .unary_op => |u| return if ((u.op == .negate or u.op == .bitnot) and exprLevel(u.operand, names, g) != NONE) DERIVED else NONE,
        .ternary => |t| return if (exprLevel(t.then_expr, names, g) != NONE or exprLevel(t.else_expr, names, g) != NONE) DERIVED else NONE,
        // F-0177: a `++`/`--` value carries its operand's taint, as `t + 1n` does.
        .increment => |inc| return if (exprLevel(inc.operand, names, g) != NONE) DERIVED else NONE,
        .decrement => |dec| return if (exprLevel(dec.operand, names, g) != NONE) DERIVED else NONE,
        .call => |c| {
            // A bare `h(...)` naming a private method is that helper (F-0175),
            // as the ANF lowerer resolves it: its return carries the taint
            // exactly as `this.h(...)`'s does (below).
            if (g) |gg| {
                if (if (lowersAsIntrinsic(c.callee, c.args)) null else gg.lookupPrivate(c.callee)) |h| {
                    const levels = gg.a.alloc(u2, c.args.len) catch @panic("out of memory");
                    for (c.args, 0..) |x, i| levels[i] = exprLevel(x, names, g);
                    return gg.helperReturn(h, levels) catch @panic("out of memory");
                }
            }
            // A builtin (bare callee) derives from its arguments.
            for (c.args) |x| if (exprLevel(x, names, g) != NONE) return DERIVED;
            return NONE;
        },
        // A private helper's return carries the locktime taint into the caller
        // (inlined, `this.height()` IS its returned expression).
        .method_call => |mc| {
            const gg = g orelse return NONE;
            const h = gg.lookupPrivate(mc.method) orelse return NONE;
            const levels = gg.a.alloc(u2, mc.args.len) catch @panic("out of memory");
            for (mc.args, 0..) |x, i| levels[i] = exprLevel(x, names, g);
            return gg.helperReturn(h, levels) catch @panic("out of memory");
        },
        else => return NONE,
    }
}

/// Every `return` expression of a method body (if arms and loop bodies included).
fn returnExpressions(a: Allocator, body: []const Statement) Allocator.Error![]const Expression {
    var out: std.ArrayListUnmanaged(Expression) = .empty;
    var work: std.ArrayListUnmanaged([]const Statement) = .empty;
    try work.append(a, body);
    while (work.pop()) |list| {
        for (list) |st| switch (st) {
            .return_stmt => |r| if (r.value) |v| try out.append(a, v),
            .if_stmt => |if_s| {
                try work.append(a, if_s.then_body);
                if (if_s.else_body) |eb| try work.append(a, eb);
            },
            .for_stmt => |fs| try work.append(a, fs.body),
            else => {},
        };
    }
    return out.items;
}

fn literalOf(e: Expression) ?i128 {
    return switch (e) {
        .literal_int => |v| @as(i128, v),
        .literal_bigint => |s| parseBig(s),
        else => null,
    };
}

/// A binding of a local or parameter: an initializer, or a parameter's level.
const SourceBind = union(enum) { expr: Expression, level: u2 };

const SourceTaintCtx = struct {
    g: ?*SourceGates = null,
    fn tainted(c: SourceTaintCtx, b: SourceBind, t: *const Levels) bool {
        return switch (b) {
            .level => |lv| lv != NONE,
            .expr => |e| exprLevel(e, t, c.g) != NONE,
        };
    }
    fn direct(c: SourceTaintCtx, b: SourceBind, d: *const Levels) bool {
        return switch (b) {
            .level => |lv| lv == DIRECT,
            .expr => |e| isLocktimeRead(e) or (e == .identifier and d.contains(e.identifier)) or
                // A builtin call is never DIRECT (exprLevel derives it); a
                // helper call, bare or `this.`, is DIRECT when its return is.
                ((e == .method_call or e == .call) and exprLevel(e, d, c.g) == DIRECT),
        };
    }
};

const Flow = struct { live: u4, returned: u4 };

const SourceGates = struct {
    a: Allocator,
    contract: ContractNode,
    /// Helper exits, by helper name and the taint level of each argument.
    helper_exits: std.StringHashMapUnmanaged(u4) = .empty,
    in_progress: std.StringHashMapUnmanaged(void) = .empty,
    /// Taint level of the locals and parameters of the method being walked.
    locals: Levels = .empty,
    /// Helper return levels, by helper key (name + argument levels).
    return_levels: std.StringHashMapUnmanaged(u2) = .empty,
    return_in_progress: std.StringHashMapUnmanaged(void) = .empty,

    /// Level of a private helper's return value: DIRECT when every `return`
    /// expression is a direct read, DERIVED when some is tainted, else NONE
    /// (the rule a local with several bindings follows). A call cycle
    /// contributes NONE. Mirrors SourceGates.helperReturn in locktime-domain.ts.
    fn helperReturn(g: *SourceGates, m: MethodNode, arg_levels: []const u2) Allocator.Error!u2 {
        var params: Levels = .empty;
        var key: std.ArrayListUnmanaged(u8) = .empty;
        try key.appendSlice(g.a, m.name);
        try key.append(g.a, '|');
        for (m.params, 0..) |p, i| {
            const lv = if (i < arg_levels.len) arg_levels[i] else NONE;
            if (lv != NONE) try params.put(g.a, p.name, lv);
            if (i > 0) try key.append(g.a, ',');
            try key.append(g.a, '0' + @as(u8, lv));
        }
        if (g.return_levels.get(key.items)) |lv| return lv;
        if (g.return_in_progress.contains(key.items)) return NONE;
        try g.return_in_progress.put(g.a, key.items, {});
        const body = try scopedBody(g.a, m, g.contract.properties);
        const locals = try collectLocals(g.a, body, try seedParams(g.a, m, params), g);
        var all_none = true;
        var all_direct = true;
        for (try returnExpressions(g.a, body)) |r| {
            const lv = exprLevel(r, &locals, g);
            if (lv != NONE) all_none = false;
            if (lv != DIRECT) all_direct = false;
        }
        _ = g.return_in_progress.remove(key.items);
        const lv: u2 = if (all_none) NONE else if (all_direct) DIRECT else DERIVED;
        try g.return_levels.put(g.a, key.items, lv);
        return lv;
    }

    fn lookupPrivate(g: *SourceGates, name: []const u8) ?MethodNode {
        for (g.contract.methods) |m| {
            if (!m.is_public and std.mem.eql(u8, m.name, name)) return m;
        }
        return null;
    }

    fn exits(g: *SourceGates, method: MethodNode, params: Levels) Allocator.Error!u4 {
        const saved = g.locals;
        const body = try scopedBody(g.a, method, g.contract.properties);
        g.locals = try collectLocals(g.a, body, try seedParams(g.a, method, params), g);
        const f = try g.stmts(body, ZERO);
        g.locals = saved;
        return f.live | f.returned;
    }

    fn level(g: *SourceGates, e: Expression) u2 {
        return exprLevel(e, &g.locals, g);
    }

    fn compare(g: *SourceGates, e: Expression) Class {
        if (e != .binary_op) return .none;
        const b = e.binary_op;
        const op: Cmp = switch (b.op) {
            .lt => .lt,
            .lte => .lte,
            .gt => .gt,
            .gte => .gte,
            else => return .none,
        };
        return classifyCompare(op, g.level(b.left), literalOf(b.left), g.level(b.right), literalOf(b.right));
    }

    fn assertedPin(g: *SourceGates, e: Expression) bool {
        if (g.compare(e) == .pin) return true;
        if (e == .binary_op and e.binary_op.op == .and_op) return g.assertedPin(e.binary_op.left) or g.assertedPin(e.binary_op.right);
        return false;
    }

    fn stmts(g: *SourceGates, list: []const Statement, states: u4) Allocator.Error!Flow {
        var live = states;
        var returned: u4 = 0;
        for (list) |st| {
            if (live == 0) break;
            const f = try g.stmt(st, live);
            returned |= f.returned;
            live = f.live;
        }
        return .{ .live = live, .returned = returned };
    }

    fn stmt(g: *SourceGates, st: Statement, states: u4) Allocator.Error!Flow {
        switch (st) {
            .assign => |as_| {
                var s = states;
                if (as_.index_target) |it| s = try g.expr(it.index, try g.expr(it.object, s));
                return .{ .live = try g.expr(as_.value, s), .returned = 0 };
            },
            .expr_stmt => |e| return .{ .live = try g.expr(e.expr, states), .returned = 0 },
            .const_decl => |cd| return .{ .live = try g.expr(cd.value, states), .returned = 0 },
            .let_decl => |ld| return .{ .live = if (ld.value) |v| try g.expr(v, states) else states, .returned = 0 },
            .assert_stmt => |as_s| {
                const s = try g.expr(as_s.condition, states);
                return .{ .live = if (g.assertedPin(as_s.condition)) orAll(s, P) else s, .returned = 0 };
            },
            .return_stmt => |r| return .{ .live = 0, .returned = if (r.value) |v| try g.expr(v, states) else states },
            .if_stmt => |if_s| {
                const c = try g.expr(if_s.condition, states);
                const t = try g.stmts(if_s.then_body, c);
                const e: Flow = if (if_s.else_body) |eb| try g.stmts(eb, c) else .{ .live = c, .returned = 0 };
                return .{ .live = t.live | e.live, .returned = t.returned | e.returned };
            },
            // The header's init / bound are integers: nothing to walk there.
            .for_stmt => |fs| {
                const b = try g.stmts(fs.body, states);
                const u: Flow = if (fs.update) |up| try g.stmt(up.*, b.live) else .{ .live = b.live, .returned = 0 };
                return .{ .live = states | u.live, .returned = b.returned | u.returned };
            },
        }
    }

    fn expr(g: *SourceGates, e: Expression, states: u4) Allocator.Error!u4 {
        switch (e) {
            .call => |c| {
                var s = states;
                for (c.args) |x| s = try g.expr(x, s);
                if (std.mem.eql(u8, c.callee, "assert") and c.args.len > 0 and g.assertedPin(c.args[0])) return orAll(s, P);
                // A bare `h(...)` resolves to the private method first, as the
                // ANF lowerer resolves it (F-0175): it is how the Solidity,
                // Move, Java, Go, Rust, Python and Zig surfaces spell a helper call.
                // Not when the lowerer takes that bare call as an intrinsic
                // first: then the helper is never emitted.
                if (lowersAsIntrinsic(c.callee, c.args)) return s;
                const h = g.lookupPrivate(c.callee) orelse return s;
                var levels = try g.a.alloc(u2, c.args.len);
                for (c.args, 0..) |x, i| levels[i] = g.level(x);
                return compose(s, try g.helper(h, levels));
            },
            .method_call => |mc| {
                var s = states;
                for (mc.args) |x| s = try g.expr(x, s);
                const h = g.lookupPrivate(mc.method) orelse return s;
                var levels = try g.a.alloc(u2, mc.args.len);
                for (mc.args, 0..) |x, i| levels[i] = g.level(x);
                return compose(s, try g.helper(h, levels));
            },
            .binary_op => |b| {
                // The right operand of && / || runs on some paths only: union
                // the paths that skip it with the paths through it, as the
                // ternary case does (F-0175 review B2). Otherwise a pin helper
                // there pinned every path.
                if (b.op == .and_op or b.op == .or_op) {
                    const l = try g.expr(b.left, states);
                    return l | (try g.expr(b.right, l));
                }
                const s = try g.expr(b.right, try g.expr(b.left, states));
                return if (g.compare(e) == .gate) orAll(s, G) else s;
            },
            .unary_op => |u| return g.expr(u.operand, states),
            .ternary => |t| {
                const c = try g.expr(t.condition, states);
                return (try g.expr(t.then_expr, c)) | (try g.expr(t.else_expr, c));
            },
            .index_access => |ia| return g.expr(ia.index, try g.expr(ia.object, states)),
            .increment => |inc| return g.expr(inc.operand, states),
            .decrement => |dec| return g.expr(dec.operand, states),
            .array_literal => |els| {
                var s = states;
                for (els) |x| s = try g.expr(x, s);
                return s;
            },
            else => return states,
        }
    }

    fn helper(g: *SourceGates, m: MethodNode, arg_levels: []const u2) Allocator.Error!u4 {
        var params: Levels = .empty;
        var key: std.ArrayListUnmanaged(u8) = .empty;
        try key.appendSlice(g.a, m.name);
        try key.append(g.a, '|');
        for (m.params, 0..) |p, i| {
            const lv = if (i < arg_levels.len) arg_levels[i] else NONE;
            if (lv != NONE) try params.put(g.a, p.name, lv);
            if (i > 0) try key.append(g.a, ',');
            try key.append(g.a, '0' + @as(u8, lv));
        }
        if (g.helper_exits.get(key.items)) |cached| return cached;
        // Recursion is refused by the validator; a cycle contributes nothing.
        if (g.in_progress.contains(m.name)) return ZERO;
        try g.in_progress.put(g.a, m.name, {});
        const ex = try g.exits(m, params);
        _ = g.in_progress.remove(m.name);
        try g.helper_exits.put(g.a, key.items, ex);
        return ex;
    }
};

/// F-0178: every parameter of `m`, at the level its call passes it (NONE for a
/// public method's, or an untainted argument). Each is one binding of its
/// name, so a parameter that is also assigned a locktime read is DERIVED
/// (bound to both), never DIRECT. Mirrors `seedParams` in locktime-domain.ts.
fn seedParams(a: Allocator, m: MethodNode, params: Levels) Allocator.Error!Levels {
    var out: Levels = .empty;
    for (m.params) |p| try out.put(a, p.name, params.get(p.name) orelse NONE);
    return out;
}

/// F-0178: the method body with every shadowing declaration alpha-renamed, as
/// the ANF lowerer's `declareLocal` renames it (N-046): a declaration (a
/// `const`, a `let` with a value, or a loop variable) whose name is already in
/// scope (a parameter, a local of an enclosing block or declared earlier in
/// this one, a loop variable) is bound under the fresh `<name>@<n>` for the
/// rest of its block, and every use it binds is renamed with it. A declaration
/// that collides with nothing keeps its name, as the lowerer keeps it; so does
/// a valueless `let`, which the lowerer never renames. Without this a
/// block-scoped `const y = extractLocktime(p)` lent its taint to the parameter
/// `y` it shadows, and an assert on the spender's `y` counted as the domain
/// pin. Callees and property names are strings, never renamed. Mirrors
/// `scopedBody` in locktime-domain.ts.
///
/// Round 2 (N-016 `localName`): a declaration that collides with nothing in
/// scope but shares a contract PROPERTY's name is bound as `<name>@local`, as
/// the lowerer binds it, so a bare read of the property outside the
/// declaration's block is not mistaken for the local (and its locktime taint).
fn scopedBody(a: Allocator, m: MethodNode, props: []const types.PropertyNode) Allocator.Error![]Statement {
    const Scope = std.StringHashMapUnmanaged([]const u8);
    const Scoper = struct {
        a: Allocator,
        props: []const types.PropertyNode,
        scopes: std.ArrayListUnmanaged(Scope) = .empty,
        seq: usize = 0,

        fn isProperty(sc: *@This(), name: []const u8) bool {
            for (sc.props) |p| {
                if (std.mem.eql(u8, p.name, name)) return true;
            }
            return false;
        }

        fn lookup(sc: *@This(), name: []const u8) []const u8 {
            var i = sc.scopes.items.len;
            while (i > 0) {
                i -= 1;
                if (sc.scopes.items[i].get(name)) |b| return b;
            }
            return name;
        }

        fn declare(sc: *@This(), name: []const u8) Allocator.Error![]const u8 {
            var binding = name;
            if (sc.isProperty(name)) binding = try std.fmt.allocPrint(sc.a, "{s}@local", .{name});
            for (sc.scopes.items) |s_| {
                if (s_.contains(name)) {
                    sc.seq += 1;
                    binding = try std.fmt.allocPrint(sc.a, "{s}@{d}", .{ name, sc.seq });
                    break;
                }
            }
            try sc.scopes.items[sc.scopes.items.len - 1].put(sc.a, name, binding);
            return binding;
        }

        fn exprs(sc: *@This(), es: []const Expression) Allocator.Error![]Expression {
            const out = try sc.a.alloc(Expression, es.len);
            for (es, 0..) |x, i| out[i] = try sc.expr(x);
            return out;
        }

        fn expr(sc: *@This(), e: Expression) Allocator.Error!Expression {
            switch (e) {
                .identifier => |n| return .{ .identifier = sc.lookup(n) },
                .binary_op => |b| {
                    const p = try sc.a.create(types.BinaryOp);
                    p.* = b.*;
                    p.left = try sc.expr(b.left);
                    p.right = try sc.expr(b.right);
                    return .{ .binary_op = p };
                },
                .unary_op => |u| {
                    const p = try sc.a.create(types.UnaryOp);
                    p.* = u.*;
                    p.operand = try sc.expr(u.operand);
                    return .{ .unary_op = p };
                },
                .call => |c| {
                    const p = try sc.a.create(types.CallExpr);
                    p.* = c.*;
                    p.args = try sc.exprs(c.args);
                    return .{ .call = p };
                },
                .method_call => |mc| {
                    const p = try sc.a.create(types.MethodCall);
                    p.* = mc.*;
                    p.args = try sc.exprs(mc.args);
                    return .{ .method_call = p };
                },
                .ternary => |t| {
                    const p = try sc.a.create(types.Ternary);
                    p.* = t.*;
                    p.condition = try sc.expr(t.condition);
                    p.then_expr = try sc.expr(t.then_expr);
                    p.else_expr = try sc.expr(t.else_expr);
                    return .{ .ternary = p };
                },
                .index_access => |ia| return .{ .index_access = try sc.indexAccess(ia) },
                .increment => |inc| {
                    const p = try sc.a.create(types.IncrementExpr);
                    p.* = inc.*;
                    p.operand = try sc.expr(inc.operand);
                    return .{ .increment = p };
                },
                .decrement => |dec| {
                    const p = try sc.a.create(types.DecrementExpr);
                    p.* = dec.*;
                    p.operand = try sc.expr(dec.operand);
                    return .{ .decrement = p };
                },
                .array_literal => |els| return .{ .array_literal = try sc.exprs(els) },
                else => return e,
            }
        }

        fn indexAccess(sc: *@This(), ia: *types.IndexAccess) Allocator.Error!*types.IndexAccess {
            const p = try sc.a.create(types.IndexAccess);
            p.* = .{ .object = try sc.expr(ia.object), .index = try sc.expr(ia.index) };
            return p;
        }

        fn block(sc: *@This(), list: []const Statement) Allocator.Error![]Statement {
            try sc.scopes.append(sc.a, .empty);
            const out = try sc.a.alloc(Statement, list.len);
            for (list, 0..) |st, i| out[i] = try sc.stmt(st);
            _ = sc.scopes.pop();
            return out;
        }

        fn stmt(sc: *@This(), st: Statement) Allocator.Error!Statement {
            switch (st) {
                .const_decl => |cd| {
                    // The initializer is read before the new name is bound.
                    var out = cd;
                    out.value = try sc.expr(cd.value);
                    out.name = try sc.declare(cd.name);
                    return .{ .const_decl = out };
                },
                .let_decl => |ld| {
                    var out = ld;
                    if (ld.value) |v| {
                        out.value = try sc.expr(v);
                        out.name = try sc.declare(ld.name);
                    }
                    return .{ .let_decl = out };
                },
                .assign => |as_| {
                    var out = as_;
                    if (!as_.target_is_property and as_.index_target == null) out.target = sc.lookup(as_.target);
                    if (as_.index_target) |it| out.index_target = try sc.indexAccess(it);
                    out.value = try sc.expr(as_.value);
                    return .{ .assign = out };
                },
                .expr_stmt => |es| {
                    var out = es;
                    out.expr = try sc.expr(es.expr);
                    return .{ .expr_stmt = out };
                },
                .assert_stmt => |as_s| {
                    var out = as_s;
                    out.condition = try sc.expr(as_s.condition);
                    return .{ .assert_stmt = out };
                },
                .return_stmt => |r| {
                    var out = r;
                    if (r.value) |v| out.value = try sc.expr(v);
                    return .{ .return_stmt = out };
                },
                .if_stmt => |if_s| {
                    var out = if_s;
                    out.condition = try sc.expr(if_s.condition);
                    out.then_body = try sc.block(if_s.then_body);
                    if (if_s.else_body) |eb| out.else_body = try sc.block(eb);
                    return .{ .if_stmt = out };
                },
                .for_stmt => |fs| {
                    // The loop variable is scoped to the loop (header and body).
                    try sc.scopes.append(sc.a, .empty);
                    var out = fs;
                    out.var_name = try sc.declare(fs.var_name);
                    out.body = try sc.block(fs.body);
                    if (fs.update) |u| {
                        const p = try sc.a.create(Statement);
                        p.* = try sc.stmt(u.*);
                        out.update = p;
                    }
                    _ = sc.scopes.pop();
                    return .{ .for_stmt = out };
                },
            }
        }
    };
    var sc: Scoper = .{ .a = a, .props = props };
    var root: Scope = .empty;
    for (m.params) |p| try root.put(a, p.name, p.name);
    try sc.scopes.append(a, root);
    const out = try a.alloc(Statement, m.body.len);
    for (m.body, 0..) |st, i| out[i] = try sc.stmt(st);
    return out;
}

/// Taint of the method's locals and parameters, from every binding in the
/// body (declaration or assignment, anywhere) plus one binding per parameter
/// (F-0178: every parameter, NONE included; the level its call passes it),
/// run on the alpha-renamed body (`scopedBody`). Order-blind on purpose
/// within a name.
fn collectLocals(a: Allocator, body: []const Statement, params: Levels, g: ?*SourceGates) Allocator.Error!Levels {
    var names: std.ArrayListUnmanaged([]const u8) = .empty;
    var binds: std.ArrayListUnmanaged(SourceBind) = .empty;
    var it = params.iterator();
    while (it.next()) |e| {
        try names.append(a, e.key_ptr.*);
        try binds.append(a, .{ .level = e.value_ptr.* });
    }
    const Visit = struct {
        fn run(al: Allocator, list: []const Statement, ns: *std.ArrayListUnmanaged([]const u8), bs: *std.ArrayListUnmanaged(SourceBind)) Allocator.Error!void {
            for (list) |st| switch (st) {
                .const_decl => |cd| {
                    try ns.append(al, cd.name);
                    try bs.append(al, .{ .expr = cd.value });
                },
                .let_decl => |ld| if (ld.value) |v| {
                    try ns.append(al, ld.name);
                    try bs.append(al, .{ .expr = v });
                },
                .assign => |as_| if (!as_.target_is_property and as_.index_target == null) {
                    try ns.append(al, as_.target);
                    try bs.append(al, .{ .expr = as_.value });
                },
                .if_stmt => |if_s| {
                    try run(al, if_s.then_body, ns, bs);
                    if (if_s.else_body) |eb| try run(al, eb, ns, bs);
                },
                .for_stmt => |fs| try run(al, fs.body, ns, bs),
                else => {},
            };
        }
    };
    try Visit.run(a, body, &names, &binds);
    // F-0177: `t++` / `--t` (anywhere, at any depth) is one more binding of the
    // local `t`, derived from it, exactly as `t = t + 1n` is.
    const Incs = struct {
        al: Allocator,
        ns: *std.ArrayListUnmanaged([]const u8),
        bs: *std.ArrayListUnmanaged(SourceBind),
        fn stmts(w: @This(), list: []const Statement) Allocator.Error!void {
            for (list) |st| try w.stmt(st);
        }
        fn stmt(w: @This(), st: Statement) Allocator.Error!void {
            switch (st) {
                .const_decl => |cd| try w.expr(cd.value),
                .let_decl => |ld| if (ld.value) |v| try w.expr(v),
                .assign => |as_| {
                    if (as_.index_target) |it_| {
                        try w.expr(it_.object);
                        try w.expr(it_.index);
                    }
                    try w.expr(as_.value);
                },
                .expr_stmt => |es| try w.expr(es.expr),
                .assert_stmt => |as_s| try w.expr(as_s.condition),
                .if_stmt => |if_s| {
                    try w.expr(if_s.condition);
                    try w.stmts(if_s.then_body);
                    if (if_s.else_body) |eb| try w.stmts(eb);
                },
                .for_stmt => |fs| {
                    if (fs.update) |u| try w.stmt(u.*);
                    try w.stmts(fs.body);
                },
                .return_stmt => |r| if (r.value) |v| try w.expr(v),
            }
        }
        fn expr(w: @This(), e: Expression) Allocator.Error!void {
            switch (e) {
                .increment => |inc| {
                    if (inc.operand == .identifier) {
                        try w.ns.append(w.al, inc.operand.identifier);
                        try w.bs.append(w.al, .{ .expr = e });
                    }
                    try w.expr(inc.operand);
                },
                .decrement => |dec| {
                    if (dec.operand == .identifier) {
                        try w.ns.append(w.al, dec.operand.identifier);
                        try w.bs.append(w.al, .{ .expr = e });
                    }
                    try w.expr(dec.operand);
                },
                .call => |c| for (c.args) |x| try w.expr(x),
                .method_call => |mc| for (mc.args) |x| try w.expr(x),
                .binary_op => |b| {
                    try w.expr(b.left);
                    try w.expr(b.right);
                },
                .unary_op => |u| try w.expr(u.operand),
                .ternary => |t| {
                    try w.expr(t.condition);
                    try w.expr(t.then_expr);
                    try w.expr(t.else_expr);
                },
                .index_access => |ia| {
                    try w.expr(ia.object);
                    try w.expr(ia.index);
                },
                .array_literal => |els| for (els) |x| try w.expr(x),
                else => {},
            }
        }
    };
    try (Incs{ .al = a, .ns = &names, .bs = &binds }).stmts(body);
    return solveTaint(SourceBind, a, names.items, binds.items, SourceTaintCtx{ .g = g });
}

/// D26 (source path): true iff some path through public `method` carries an
/// unpinned gate. Callers gate it on `contractReadsLocktime`.
pub fn hasUnpinnedLocktimeGate(contract: ContractNode, method: MethodNode) bool {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    var g: SourceGates = .{ .a = arena.allocator(), .contract = contract };
    const ex = g.exits(method, .empty) catch @panic("out of memory");
    return unpinned(ex);
}
