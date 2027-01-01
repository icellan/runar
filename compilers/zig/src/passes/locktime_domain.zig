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
//!
//! F-0459: a lower bound also has spellings that are no lower-bound compare
//! (`!(lt < H)`, `within`, `max(lt, H) === lt`, `-lt <= -H`, `if (lt < H) {
//! assert(false) }`). Each value carries a level (the DIRECT.. bits) saying
//! whether a boolean's true / false outcome relies on a large locktime, and a
//! second, stricter-only gate (G2) is charged where that outcome is consumed.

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
// Path states: G (gate seen) and P (pin seen) plus the F-0459 bits; a set of
// the 64 states is a u64 mask (bit x set iff state x is live).
// ---------------------------------------------------------------------------

pub const PathSet = u64;
pub const G: u6 = 1;
pub const P: u6 = 2;
/// F-0459: gate by polarity seen / pin in any spelling seen / path cannot
/// complete. RET tags a returned state while the two arms of an `if` are walked.
pub const G2: u6 = 4;
const P2: u6 = 8;
const DEAD: u6 = 16;
const RET: u6 = 32;
/// The single fresh path {0}.
pub const ZERO: PathSet = 1;

fn has(states: PathSet, x: u6) bool {
    return (states >> x) & 1 != 0;
}

/// Every live state `x` becomes `x | mask`.
pub fn orAll(states: PathSet, mask: u6) PathSet {
    var out: PathSet = 0;
    for (0..64) |i| {
        const x: u6 = @intCast(i);
        if (has(states, x)) out |= @as(PathSet, 1) << (x | mask);
    }
    return out;
}

/// {x | y : x in a, y in b}.
pub fn compose(a: PathSet, b: PathSet) PathSet {
    var out: PathSet = 0;
    for (0..64) |y| {
        if (has(b, @intCast(y))) out |= orAll(a, @intCast(y));
    }
    return out;
}

/// Some live path carries a gate and no pin for it.
pub fn unpinned(states: PathSet) bool {
    for (0..64) |i| {
        const x: u6 = @intCast(i);
        if (!has(states, x)) continue;
        if (x & G != 0 and x & P == 0) return true;
        if (x & G2 != 0 and x & (P | P2 | DEAD) == 0) return true;
    }
    return false;
}

fn allDead(states: PathSet) bool {
    for (0..64) |i| {
        const x: u6 = @intCast(i);
        if (has(states, x) and x & DEAD == 0) return false;
    }
    return true;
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

// ---------------------------------------------------------------------------
// Levels (F-0459): what a value says about the locktime, as a bit set. Mirrors
// the "Levels" section of locktime-domain.ts.
// ---------------------------------------------------------------------------

pub const Level = i32;
/// No locktime read.
pub const NONE: Level = 0;
/// The read itself.
pub const DIRECT: Level = 1;
/// Derived from it: can grow / can shrink as the locktime grows.
const INC: Level = 2;
const DEC: Level = 4;
/// Derived so that even an EQUALITY on it can encode an order test.
const OPQ: Level = 8;
/// A boolean whose TRUE / FALSE outcome relies on a large locktime.
pub const BT: Level = 16;
pub const BF: Level = 32;
/// A boolean whose TRUE / FALSE outcome pins the locktime domain.
const PT: Level = 64;
const PF: Level = 128;
const ANY: Level = INC | DEC | OPQ;
const BOOL: Level = BT | BF | PT | PF;
/// A name whose bindings are not solved yet (solveLevels only).
pub const BOT: Level = -1;

/// The literal an operand is, if any.
pub const Lit = union(enum) {
    none,
    int: i128,
    boolean: bool,

    pub fn intValue(l: Lit) ?i128 {
        return if (l == .int) l.int else null;
    }
    pub fn boolValue(l: Lit) ?bool {
        return if (l == .boolean) l.boolean else null;
    }
};

fn bits(c: bool, v: Level) Level {
    return if (c) v else 0;
}

fn pathBits(c: bool, v: u6) u6 {
    return if (c) v else 0;
}

pub fn on(lv: Level, bit: Level) bool {
    return lv & bit != 0;
}

/// The value as a number operand: a direct read grows with itself; a boolean is opaque.
fn num(lv: Level) Level {
    return if (on(lv, BOOL)) ANY else bits(on(lv, DIRECT), INC) | (lv & ANY);
}

fn flipDir(lv: Level) Level {
    return (lv & OPQ) | bits(on(lv, INC), DEC) | bits(on(lv, DEC), INC);
}

/// The value as a boolean: an opaque one may be an order test either way round.
fn asBool(lv: Level) Level {
    return (lv & BOOL) | bits(on(lv, OPQ), BT | BF);
}

fn notBits(lv: Level) Level {
    const b = asBool(lv);
    return bits(on(b, BT), BF) | bits(on(b, BF), BT) | bits(on(b, PT), PF) | bits(on(b, PF), PT);
}

/// A derived number (not the read itself): the operand of a failing operation.
fn isDerived(lv: Level) bool {
    return lv > 0 and lv != DIRECT;
}

/// Level of a name with several bindings (or a helper with several returns).
pub fn joinLevels(levels: []const Level) Level {
    if (levels.len == 1) return levels[0];
    var any = false;
    var all_direct = true;
    var out: Level = NONE;
    for (levels) |l| {
        if (l == BOT) continue;
        any = true;
        if (l != DIRECT) all_direct = false;
        // Pins do not survive a join: two bindings may pin different domains.
        out |= bits(on(l, DIRECT), INC) | (l & (ANY | BT | BF));
    }
    if (!any) return if (levels.len == 0) NONE else BOT;
    return if (all_direct) DIRECT else out;
}

fn negate(op: Cmp) Cmp {
    return switch (op) {
        .lt => .gte,
        .lte => .gt,
        .gt => .lte,
        .gte => .lt,
    };
}

fn orderSide(lv: Level, op: Cmp, other: Lit, lower_is_gate: bool) Level {
    if (lv == NONE) return 0;
    if (lv == DIRECT) {
        const t = classify(op, other.intValue());
        const f = classify(negate(op), other.intValue());
        return bits(t == .gate and lower_is_gate, BT) | bits(t == .pin, PT) | bits(f == .gate, BF) | bits(f == .pin, PF);
    }
    const n = num(lv);
    if (op == .gte or op == .gt) return bits(lower_is_gate, BT) | bits(on(n, DEC), BF);
    return bits(on(n, DEC), BT) | bits(on(n, INC), BF);
}

/// Boolean bits of `l <op> r`; `lower_is_gate` counts what the first rule
/// already charges at the compare.
fn orderBits(op: Cmp, l: Level, r: Level, ll: Lit, rl: Lit, lower_is_gate: bool) Level {
    return orderSide(l, op, rl, lower_is_gate) | orderSide(r, flip(op), ll, lower_is_gate);
}

/// Level of `c ? t : e`; a literal arm makes it a boolean value of `c` (`&&` /
/// `||` are two such shapes). `tl` / `el` are the arms' boolean literals.
pub fn ternaryLevel(c: Level, t: Level, e: Level, tl: ?bool, el: ?bool) Level {
    if (c == BOT or t == BOT or e == BOT) return BOT;
    var out: Level = if (on(t | e, BOOL)) (t | e) & ANY else num(t) | num(e);
    out |= (t | e) & (BT | BF);
    if (tl == null and el == null) return out;
    const t_t = tl != null and tl.?;
    const t_f = tl != null and !tl.?;
    const e_t = el != null and el.?;
    const e_f = el != null and !el.?;
    const b = asBool(c);
    out |= bits((!t_f and !e_t and on(b, BT)) or (!e_f and !t_t and on(b, BF)), BT);
    out |= bits((!t_t and !e_f and on(b, BT)) or (!e_t and !t_f and on(b, BF)), BF);
    // A pin needs the outcome to have ONE way: two ways may pin two domains.
    if ((e_f and !t_f and (on(b, PT) or on(t, PT))) or (t_f and !e_f and (on(b, PF) or on(e, PT)))) out = (out | PT) & ~BT;
    if ((e_t and !t_t and (on(b, PT) or on(t, PF))) or (t_t and !e_t and (on(b, PF) or on(e, PF)))) out = (out | PF) & ~BF;
    return out;
}

fn positive(l: Lit) bool {
    return l == .int and l.int > 0;
}

/// Level of a binary operation from its operands' levels and literal values.
/// A text that is no Rúnar operator derives nothing.
pub fn binaryLevel(op_: ?types.BinOperator, l: Level, r: Level, ll: Lit, rl: Lit) Level {
    if (l == BOT or r == BOT) return BOT;
    const op = op_ orelse return NONE;
    if (op == .and_op) return ternaryLevel(l, r, NONE, rl.boolValue(), false);
    if (op == .or_op) return ternaryLevel(l, NONE, r, true, rl.boolValue());
    if (l == NONE and r == NONE) return NONE;
    return switch (op) {
        .and_op, .or_op => unreachable,
        .lt => orderBits(.lt, l, r, ll, rl, false),
        .lte => orderBits(.lte, l, r, ll, rl, false),
        .gt => orderBits(.gt, l, r, ll, rl, false),
        .gte => orderBits(.gte, l, r, ll, rl, false),
        .eq, .neq => {
            const keep = op == .eq;
            if (rl.boolValue()) |b| return if (b == keep) asBool(l) else notBits(l);
            if (ll.boolValue()) |b| return if (b == keep) asBool(r) else notBits(r);
            return bits(on(l | r, OPQ | BT | BF), BT | BF);
        },
        .add => num(l) | num(r),
        .sub => num(l) | flipDir(num(r)),
        .mul => if (positive(rl)) num(l) else if (positive(ll)) num(r) else ANY,
        .div => if (positive(rl)) num(l) | OPQ else ANY,
        .mod, .bitand, .bitor, .bitxor, .lshift, .rshift => ANY,
    };
}

pub fn unaryLevel(op_: ?types.UnaryOperator, lv: Level) Level {
    if (lv == BOT or lv == NONE) return lv;
    const op = op_ orelse return NONE;
    return switch (op) {
        .not => notBits(lv),
        .negate => flipDir(num(lv)),
        .bitnot => ANY,
    };
}

fn oneOf(name: []const u8, names: []const []const u8) bool {
    for (names) |n| if (std.mem.eql(u8, n, name)) return true;
    return false;
}

/// Builtins that carry their argument exactly (an encoding, a hash, a
/// signature check): equality stays exact.
const exact_builtins = [_][]const u8{
    "num2bin",   "bin2num", "int2str", "pack",           "unpack",         "cat",            "reverseBytes", "toByteString", "sha256",
    "ripemd160", "hash160", "hash256", "sha256Compress", "sha256Finalize", "blake3Compress", "blake3Hash",   "checkSig",     "checkMultiSig",
};

/// Level of a builtin call; `lits` are the arguments' literals (read for within only).
pub fn builtinLevel(name: []const u8, args: []const Level, lits: []const Lit) Level {
    var all_none = true;
    var is_opaque = false;
    for (args) |a| {
        if (a == BOT) return BOT;
        if (a != NONE) all_none = false;
        if (on(a, OPQ | BOOL)) is_opaque = true;
    }
    if (all_none) return NONE;
    if (std.mem.eql(u8, name, "within") and args.len == 3) {
        // within(x, lo, hi) is x >= lo && x < hi.
        const b = orderBits(.gte, args[0], args[1], lits[0], lits[1], true) |
            orderBits(.lt, args[0], args[2], lits[0], lits[2], true);
        return INC | DEC | (b & (BF | PT)) | bits(!on(b, PT), b & BT);
    }
    if (std.mem.eql(u8, name, "bool")) return INC | DEC | bits(is_opaque, BT | BF);
    if (oneOf(name, &.{ "min", "max" })) {
        var out: Level = OPQ;
        for (args) |a| out |= num(a);
        return out;
    }
    if (oneOf(name, &exact_builtins) or std.mem.startsWith(u8, name, "verify")) return INC | DEC | bits(is_opaque, OPQ);
    return ANY;
}

/// Argument positions at which a builtin FAILS the script for a negative (or
/// too small) value.
fn failsNegative(name: []const u8) []const usize {
    if (oneOf(name, &.{ "sqrt", "log2" })) return &.{0};
    if (oneOf(name, &.{ "pow", "left", "right", "split", "num2bin", "int2str" })) return &.{1};
    if (std.mem.eql(u8, name, "substr")) return &.{ 1, 2 };
    return &.{};
}

/// The argument position at which a builtin FAILS the script for zero.
fn failsZero(name: []const u8) ?usize {
    if (oneOf(name, &.{ "safediv", "safemod", "divmod", "ecModReduce" })) return 1;
    if (std.mem.eql(u8, name, "mulDiv")) return 2;
    return null;
}

/// Does this builtin call consume a boolean hazard, or fail for a small locktime?
pub fn callConsumes(name: []const u8, args: []const Level) bool {
    for (args) |a| if (on(a, BT | BF)) return true;
    for (failsNegative(name)) |i| if (i < args.len and isDerived(args[i])) return true;
    const z = failsZero(name) orelse return false;
    return z < args.len and on(args[z], OPQ);
}

/// Does this operator fail for a small locktime (zero divisor, negative shift)?
pub fn opFails(op_: ?types.BinOperator, r: Level) bool {
    const op = op_ orelse return false;
    return switch (op) {
        .div, .mod => on(r, OPQ),
        .lshift, .rshift => isDerived(r),
        else => false,
    };
}

/// States after `assert(v)`.
pub fn assertStates(s: PathSet, lv: Level, lit: Lit) PathSet {
    if (lit == .boolean and !lit.boolean) return orAll(s, DEAD);
    const b = asBool(lv);
    return orAll(s, pathBits(on(b, BT), G2) | pathBits(on(b, PT), P2));
}

pub const Arms = struct { then: PathSet, alt: PathSet };

/// The states the two arms of `if (c)` are entered with: each is charged when
/// the condition enters it on a large locktime (not when `value_only`: the
/// result carries it).
pub fn enterArms(s: PathSet, cond: Level, value_only: bool) Arms {
    const c = if (value_only) 0 else asBool(cond);
    return .{ .then = orAll(s, pathBits(on(c, BT), G2)), .alt = orAll(s, pathBits(on(c, BF), G2)) };
}

/// The arms' exit states joined: an arm that cannot complete asserts the other outcome.
pub fn joinArms(t: PathSet, e: PathSet, cond: Level, value_only: bool) PathSet {
    const c = if (value_only) 0 else asBool(cond);
    if (allDead(t) and on(c, PF)) return t | orAll(e, P2);
    if (allDead(e) and on(c, PT)) return orAll(t, P2) | e;
    return t | e;
}

fn side(lv: Level, op: Cmp, other: ?i128) Class {
    if (lv == DIRECT) return classify(op, other);
    if (lv != NONE) return if (op == .gte or op == .gt) .gate else .none;
    return .none;
}

/// Classify a compare given its operands' taint levels and literal values:
/// each tainted side is read as the left one; a gate on either side wins.
pub fn classifyCompare(op: Cmp, left_level: Level, left_lit: ?i128, right_level: Level, right_lit: ?i128) Class {
    const a = side(left_level, op, right_lit);
    const b = side(right_level, flip(op), left_lit);
    if (a == .gate or b == .gate) return .gate;
    return if (a == .pin or b == .pin) .pin else .none;
}

pub const Levels = std.StringHashMapUnmanaged(Level);

/// Least solution of the names' levels from their bindings, order-blind.
/// `ctx.level(binding, *const Levels) Level` is the level of one binding.
pub fn solveLevels(
    comptime B: type,
    a: Allocator,
    names: []const []const u8,
    binds: []const B,
    ctx: anytype,
) Allocator.Error!Levels {
    var of: std.StringArrayHashMapUnmanaged(std.ArrayListUnmanaged(B)) = .empty;
    var env: Levels = .empty;
    for (names, binds) |n, b| {
        const gop = try of.getOrPut(a, n);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        try gop.value_ptr.append(a, b);
        try env.put(a, n, BOT);
    }
    var changed = true;
    while (changed) {
        changed = false;
        for (of.keys(), of.values()) |n, bs| {
            const levels = try a.alloc(Level, bs.items.len);
            for (bs.items, 0..) |b, i| levels[i] = ctx.level(b, &env);
            const lv = joinLevels(levels);
            if (env.get(n).? != lv) {
                try env.put(a, n, lv);
                changed = true;
            }
        }
    }
    // A name bound only to itself has no value: fail closed.
    var it = env.iterator();
    while (it.next()) |e| {
        if (e.value_ptr.* == BOT) e.value_ptr.* = ANY;
    }
    return env;
}

/// Cache key of a helper: its name and the level of each argument.
pub fn helperKey(a: Allocator, name: []const u8, n_params: usize, arg_levels: []const Level) Allocator.Error![]const u8 {
    var key: []const u8 = try std.fmt.allocPrint(a, "{s}|", .{name});
    for (0..n_params) |i| {
        const lv = if (i < arg_levels.len) arg_levels[i] else NONE;
        key = try std.fmt.allocPrint(a, "{s}{d},", .{ key, lv });
    }
    return key;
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

fn sourceLit(e: Expression) Lit {
    if (e == .literal_bool) return .{ .boolean = e.literal_bool };
    return if (literalOf(e)) |n| .{ .int = n } else .none;
}

fn exprLevels(a: Allocator, es: []const Expression, names: *const Levels, g: ?*SourceGates) []Level {
    const out = a.alloc(Level, es.len) catch @panic("out of memory");
    for (es, 0..) |x, i| out[i] = exprLevel(a, x, names, g);
    return out;
}

/// Level of a source expression, given the levels of the names in scope. `g`
/// (when given) resolves a private helper's return level. Each operand is read
/// once (#326).
fn exprLevel(a: Allocator, e: Expression, names: *const Levels, g: ?*SourceGates) Level {
    if (isLocktimeRead(e)) return DIRECT;
    switch (e) {
        .identifier => |n| return names.get(n) orelse NONE,
        .binary_op => |b| return binaryLevel(b.op, exprLevel(a, b.left, names, g), exprLevel(a, b.right, names, g), sourceLit(b.left), sourceLit(b.right)),
        .unary_op => |u| return unaryLevel(u.op, exprLevel(a, u.operand, names, g)),
        .ternary => |t| return ternaryLevel(
            exprLevel(a, t.condition, names, g),
            exprLevel(a, t.then_expr, names, g),
            exprLevel(a, t.else_expr, names, g),
            sourceLit(t.then_expr).boolValue(),
            sourceLit(t.else_expr).boolValue(),
        ),
        // F-0177: a `++`/`--` value carries its operand's taint, as `t + 1n` does.
        .increment => |inc| return binaryLevel(.add, exprLevel(a, inc.operand, names, g), NONE, .none, .none),
        .decrement => |dec| return binaryLevel(.add, exprLevel(a, dec.operand, names, g), NONE, .none, .none),
        .index_access => |ia| return builtinLevel("", &.{ exprLevel(a, ia.object, names, g), exprLevel(a, ia.index, names, g) }, &.{}),
        .array_literal => |els| return builtinLevel("", exprLevels(a, els, names, g), &.{}),
        .call => |c| {
            const levels = exprLevels(a, c.args, names, g);
            for (levels) |lv| if (lv == BOT) return BOT;
            // A bare `h(...)` naming a private method is that helper (F-0175),
            // as the ANF lowerer resolves it: its return carries the taint
            // exactly as `this.h(...)`'s does (below).
            if (g) |gg| {
                if (if (lowersAsIntrinsic(c.callee, c.args)) null else gg.lookupPrivate(c.callee)) |h| {
                    return gg.helperReturn(h, levels) catch @panic("out of memory");
                }
            }
            // A builtin (bare callee) derives from its arguments.
            const lits = a.alloc(Lit, c.args.len) catch @panic("out of memory");
            for (c.args, 0..) |x, i| lits[i] = sourceLit(x);
            return builtinLevel(c.callee, levels, lits);
        },
        // A private helper's return carries the locktime taint into the caller
        // (inlined, `this.height()` IS its returned expression).
        .method_call => |mc| {
            const levels = exprLevels(a, mc.args, names, g);
            for (levels) |lv| if (lv == BOT) return BOT;
            const gg = g orelse return NONE;
            const h = gg.lookupPrivate(mc.method) orelse return NONE;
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
const SourceBind = union(enum) { expr: Expression, level: Level };

const SourceLevelCtx = struct {
    a: Allocator,
    g: ?*SourceGates = null,
    fn level(c: SourceLevelCtx, b: SourceBind, env: *const Levels) Level {
        return switch (b) {
            .level => |lv| lv,
            .expr => |e| exprLevel(c.a, e, env, c.g),
        };
    }
};

const Flow = struct { live: PathSet, returned: PathSet };

const SourceGates = struct {
    a: Allocator,
    contract: ContractNode,
    /// Helper exits, by helper name and the taint level of each argument.
    helper_exits: std.StringHashMapUnmanaged(PathSet) = .empty,
    in_progress: std.StringHashMapUnmanaged(void) = .empty,
    /// Taint level of the locals and parameters of the method being walked.
    locals: Levels = .empty,
    /// Helper return levels, by helper key (name + argument levels).
    return_levels: std.StringHashMapUnmanaged(Level) = .empty,
    return_in_progress: std.StringHashMapUnmanaged(void) = .empty,

    /// Level of a private helper's return value: its `return` expressions
    /// joined (the rule a local with several bindings follows). A call cycle
    /// contributes NONE. Mirrors SourceGates.helperReturn in locktime-domain.ts.
    fn helperReturn(g: *SourceGates, m: MethodNode, arg_levels: []const Level) Allocator.Error!Level {
        var params: Levels = .empty;
        for (m.params, 0..) |p, i| {
            if (i < arg_levels.len and arg_levels[i] != NONE) try params.put(g.a, p.name, arg_levels[i]);
        }
        const key = try helperKey(g.a, m.name, m.params.len, arg_levels);
        if (g.return_levels.get(key)) |lv| return lv;
        if (g.return_in_progress.contains(key)) return NONE;
        try g.return_in_progress.put(g.a, key, {});
        const body = try scopedBody(g.a, m, g.contract.properties);
        const locals = try collectLocals(g.a, body, try seedParams(g.a, m, params), g);
        const rets = try returnExpressions(g.a, body);
        const levels = try g.a.alloc(Level, rets.len);
        for (rets, 0..) |r, i| levels[i] = exprLevel(g.a, r, &locals, g);
        _ = g.return_in_progress.remove(key);
        const lv = joinLevels(levels);
        try g.return_levels.put(g.a, key, lv);
        return lv;
    }

    fn lookupPrivate(g: *SourceGates, name: []const u8) ?MethodNode {
        for (g.contract.methods) |m| {
            if (!m.is_public and std.mem.eql(u8, m.name, name)) return m;
        }
        return null;
    }

    fn exits(g: *SourceGates, method: MethodNode, params: Levels) Allocator.Error!PathSet {
        const saved = g.locals;
        const body = try scopedBody(g.a, method, g.contract.properties);
        g.locals = try collectLocals(g.a, body, try seedParams(g.a, method, params), g);
        const f = try g.stmts(body, ZERO);
        g.locals = saved;
        return f.live | f.returned;
    }

    fn level(g: *SourceGates, e: Expression) Level {
        return exprLevel(g.a, e, &g.locals, g);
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

    fn stmts(g: *SourceGates, list: []const Statement, states: PathSet) Allocator.Error!Flow {
        var live = states;
        var returned: PathSet = 0;
        for (list) |st| {
            if (live == 0) break;
            const f = try g.stmt(st, live);
            returned |= f.returned;
            live = f.live;
        }
        return .{ .live = live, .returned = returned };
    }

    fn stmt(g: *SourceGates, st: Statement, states: PathSet) Allocator.Error!Flow {
        switch (st) {
            .assign => |as_| {
                var s = states;
                if (as_.index_target) |it| s = try g.expr(it.index, try g.expr(it.object, s));
                s = try g.expr(as_.value, s);
                // F-0459: a boolean stored in a property leaves the analysis.
                const out = (as_.target_is_property or as_.index_target != null) and on(g.level(as_.value), BT | BF);
                return .{ .live = orAll(s, pathBits(out, G2)), .returned = 0 };
            },
            .expr_stmt => |e| return .{ .live = try g.expr(e.expr, states), .returned = 0 },
            .const_decl => |cd| return .{ .live = try g.expr(cd.value, states), .returned = 0 },
            .let_decl => |ld| return .{ .live = if (ld.value) |v| try g.expr(v, states) else states, .returned = 0 },
            .assert_stmt => |as_s| {
                const s = assertStates(try g.expr(as_s.condition, states), g.level(as_s.condition), sourceLit(as_s.condition));
                return .{ .live = if (g.assertedPin(as_s.condition)) orAll(s, P) else s, .returned = 0 };
            },
            .return_stmt => |r| return .{ .live = 0, .returned = if (r.value) |v| try g.expr(v, states) else states },
            .if_stmt => |if_s| {
                const c = try g.expr(if_s.condition, states);
                const cond = g.level(if_s.condition);
                const in = enterArms(c, cond, false);
                const t = try g.stmts(if_s.then_body, in.then);
                const e: Flow = if (if_s.else_body) |eb| try g.stmts(eb, in.alt) else .{ .live = in.alt, .returned = 0 };
                // A returned state is tagged RET while the arms are joined.
                const out = joinArms(t.live | orAll(t.returned, RET), e.live | orAll(e.returned, RET), cond, false);
                var f: Flow = .{ .live = 0, .returned = 0 };
                for (0..64) |i| {
                    const x: u6 = @intCast(i);
                    if (!has(out, x)) continue;
                    if (x & RET != 0) f.returned |= @as(PathSet, 1) << (x & ~RET) else f.live |= @as(PathSet, 1) << x;
                }
                return f;
            },
            // The header's init / bound are integers: nothing to walk there.
            .for_stmt => |fs| {
                const b = try g.stmts(fs.body, states);
                const u: Flow = if (fs.update) |up| try g.stmt(up.*, b.live) else .{ .live = b.live, .returned = 0 };
                return .{ .live = states | u.live, .returned = b.returned | u.returned };
            },
        }
    }

    fn expr(g: *SourceGates, e: Expression, states: PathSet) Allocator.Error!PathSet {
        switch (e) {
            .call => |c| {
                var s = states;
                for (c.args) |x| s = try g.expr(x, s);
                const is_assert = std.mem.eql(u8, c.callee, "assert");
                if ((is_assert or std.mem.eql(u8, c.callee, "exit")) and c.args.len > 0) {
                    s = assertStates(s, g.level(c.args[0]), sourceLit(c.args[0]));
                    return if (is_assert and g.assertedPin(c.args[0])) orAll(s, P) else s;
                }
                const levels = exprLevels(g.a, c.args, &g.locals, g);
                // A bare `h(...)` resolves to the private method first, as the
                // ANF lowerer resolves it (F-0175): it is how the Solidity,
                // Move, Java, Go, Rust, Python and Zig surfaces spell a helper call.
                // Not when the lowerer takes that bare call as an intrinsic
                // first: then the helper is never emitted.
                const h = (if (lowersAsIntrinsic(c.callee, c.args)) null else g.lookupPrivate(c.callee)) orelse
                    return orAll(s, pathBits(callConsumes(c.callee, levels), G2));
                return compose(s, try g.helper(h, levels));
            },
            .method_call => |mc| {
                var s = states;
                for (mc.args) |x| s = try g.expr(x, s);
                const levels = exprLevels(g.a, mc.args, &g.locals, g);
                const h = g.lookupPrivate(mc.method) orelse return orAll(s, pathBits(callConsumes("", levels), G2));
                return compose(s, try g.helper(h, levels));
            },
            .binary_op => |b| {
                // The right operand of && / || runs on some paths only: union
                // the paths that skip it with the paths through it, as the
                // ternary case does (F-0175 review B2). Otherwise a pin helper
                // there pinned every path.
                if (b.op == .and_op or b.op == .or_op) {
                    const l = try g.expr(b.left, states);
                    // F-0459: the outcome carries the left operand's polarity, but
                    // a private helper on the right can have effects: that is a path.
                    const c = if (g.callsHelper(b.right)) asBool(g.level(b.left)) else 0;
                    const hit = on(c, if (b.op == .and_op) BT else BF);
                    return l | (try g.expr(b.right, orAll(l, pathBits(hit, G2))));
                }
                const s = try g.expr(b.right, try g.expr(b.left, states));
                if (opFails(b.op, g.level(b.right))) return orAll(s, G2);
                return if (g.compare(e) == .gate) orAll(s, G) else s;
            },
            .unary_op => |u| return g.expr(u.operand, states),
            .ternary => |t| {
                const c = try g.expr(t.condition, states);
                const literal_arm = t.then_expr == .literal_bool or t.else_expr == .literal_bool;
                const value_only = literal_arm and !g.callsHelper(t.then_expr) and !g.callsHelper(t.else_expr);
                const cond = g.level(t.condition);
                const in = enterArms(c, cond, value_only);
                return joinArms(try g.expr(t.then_expr, in.then), try g.expr(t.else_expr, in.alt), cond, value_only);
            },
            .index_access => |ia| {
                const s = try g.expr(ia.index, try g.expr(ia.object, states));
                return orAll(s, pathBits(isDerived(g.level(ia.index)), G2));
            },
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

    /// True iff `e` calls a private helper anywhere.
    fn callsHelper(g: *SourceGates, e: Expression) bool {
        switch (e) {
            .call => |c| {
                if (!lowersAsIntrinsic(c.callee, c.args) and g.lookupPrivate(c.callee) != null) return true;
                for (c.args) |x| if (g.callsHelper(x)) return true;
                return false;
            },
            .method_call => |mc| {
                if (g.lookupPrivate(mc.method) != null) return true;
                for (mc.args) |x| if (g.callsHelper(x)) return true;
                return false;
            },
            .binary_op => |b| return g.callsHelper(b.left) or g.callsHelper(b.right),
            .unary_op => |u| return g.callsHelper(u.operand),
            .ternary => |t| return g.callsHelper(t.condition) or g.callsHelper(t.then_expr) or g.callsHelper(t.else_expr),
            .index_access => |ia| return g.callsHelper(ia.object) or g.callsHelper(ia.index),
            .increment => |inc| return g.callsHelper(inc.operand),
            .decrement => |dec| return g.callsHelper(dec.operand),
            .array_literal => |els| {
                for (els) |x| if (g.callsHelper(x)) return true;
                return false;
            },
            else => return false,
        }
    }

    fn helper(g: *SourceGates, m: MethodNode, arg_levels: []const Level) Allocator.Error!PathSet {
        var params: Levels = .empty;
        for (m.params, 0..) |p, i| {
            if (i < arg_levels.len and arg_levels[i] != NONE) try params.put(g.a, p.name, arg_levels[i]);
        }
        const key = try helperKey(g.a, m.name, m.params.len, arg_levels);
        if (g.helper_exits.get(key)) |cached| return cached;
        // Recursion is refused by the validator; a cycle contributes nothing.
        if (g.in_progress.contains(m.name)) return ZERO;
        try g.in_progress.put(g.a, m.name, {});
        const ex = try g.exits(m, params);
        _ = g.in_progress.remove(m.name);
        try g.helper_exits.put(g.a, key, ex);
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
                .for_stmt => |fs| {
                    // The loop variable starts from the header's integer.
                    try ns.append(al, fs.var_name);
                    try bs.append(al, .{ .level = NONE });
                    try run(al, fs.body, ns, bs);
                    if (fs.update) |u| try run(al, u[0..1], ns, bs);
                },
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
    return solveLevels(SourceBind, a, names.items, binds.items, SourceLevelCtx{ .a = a, .g = g });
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
