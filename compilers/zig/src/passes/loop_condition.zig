//! N-115 — normalise a reversed loop comparison to the canonical spelling.
//!
//! Every later check reads a loop's iterator off the LEFT-hand side of its
//! condition (W4, `cond_tests_iter`) and its bound off the right. `10 > i`
//! says the same thing as `i < 10`, so each surface parser rewrites it once,
//! right after parsing the condition, before digesting it into a `ForStmt`:
//!
//!   N >  i  ->  i <  N        N <  i  ->  i >  N
//!   N >= i  ->  i <= N        N <= i  ->  i >= N
//!
//! The rule, identical in all seven tiers: the condition is a `<`/`<=`/`>`/`>=`
//! comparison, its RIGHT operand is the loop variable, and its LEFT operand is
//! not -> swap the operands and mirror the operator. Nothing else is touched,
//! so the W4 refusals (N40, N41) and the direction rule (N42) keep firing.

const std = @import("std");
const types = @import("../ir/types.zig");

fn mirrored(op: types.BinOperator) ?types.BinOperator {
    return switch (op) {
        .lt => .gt,
        .lte => .gte,
        .gt => .lt,
        .gte => .lte,
        else => null,
    };
}

fn isIdent(e: types.Expression, name: []const u8) bool {
    return e == .identifier and std.mem.eql(u8, e.identifier, name);
}

/// Rewrite `cond` in place to the canonical form for a loop over `iter`.
///
/// `iter` is null where the parser has not learned the loop variable yet (a
/// Zig `while` or Move `while`, whose variable is read off the condition and
/// matched to the preceding declaration afterwards). The loop variable is then
/// taken to be the right-hand identifier when the left-hand side is not an
/// identifier at all. That differs from the rule above only for
/// identifier-vs-identifier conditions, which every tier refuses either way:
/// an identifier is never an unrollable bound.
pub fn normalize(cond: types.Expression, iter: ?[]const u8) void {
    if (cond != .binary_op) return;
    const bop = cond.binary_op;
    const m = mirrored(bop.op) orelse return;
    const swap = if (iter) |name|
        isIdent(bop.right, name) and !isIdent(bop.left, name)
    else
        bop.right == .identifier and bop.left != .identifier;
    if (!swap) return;
    // Through temporaries: a struct literal assigned to `bop.*` writes in
    // place, so `.right = bop.left` would read the already-overwritten field.
    const left = bop.left;
    const right = bop.right;
    bop.* = .{ .op = m, .left = right, .right = left };
}

/// F-0189 (CL-BUG-177): one endpoint of a counted loop, read from an integer
/// literal token in the loop header.
///
/// The surface parsers used to read such a literal with
/// `parseInt(i64, text, radix) catch 0`, so a start or bound that does not fit
/// in an i64 silently became 0. `for (let i = 10000000000000000000n; i > 5n;
/// i--)` then unrolled zero times and every assert in its body vanished (the
/// script reduced to `OP_1`), where the other six tiers refuse the loop for its
/// iteration count. An endpoint whose `value` is null is refused by
/// `oversizeRefusal`; the parser keeps reading so every diagnostic is reported.
pub const Endpoint = struct {
    /// The value the unrolled loop counts with; null when the literal does not
    /// fit in an i64 (or is not an integer literal at all).
    value: ?i64,
    /// The same value at i128, for the iteration count named in the refusal;
    /// null beyond i128.
    wide: ?i128,
    /// The literal as written, without its sign, for the refusal.
    text: []const u8,
    negative: bool = false,

    pub fn of(v: i64) Endpoint {
        return .{ .value = v, .wide = v, .text = "" };
    }
};

/// Read a loop-endpoint literal. `digits` is the token text with any digit
/// separators and type suffix removed; `negative` is set when a unary minus
/// preceded it. The i64 value is the magnitude's value negated, exactly as the
/// callers computed it before, so a literal reads as the same value it did
/// whenever it fits; only the silent 0 for one that does not is gone.
pub fn readEndpoint(digits: []const u8, radix: u8, negative: bool) Endpoint {
    const mag: ?i64 = std.fmt.parseInt(i64, digits, radix) catch null;
    const wide_mag: ?i128 = std.fmt.parseInt(i128, digits, radix) catch null;
    return .{
        .value = if (mag) |m| (if (negative) -m else m) else null,
        .wide = if (wide_mag) |w| (if (negative) -w else w) else null,
        .text = digits,
        .negative = negative,
    };
}

/// The diagnostic for a counted loop one of whose literal endpoints does not
/// fit in an i64, or null when every endpoint fits. `start` / `bound` are null
/// when that endpoint is not a literal (the validator refuses those itself).
///
/// When both endpoints are known the count is computed as ANF lowering
/// computes it (`bound - start` ascending, `start - bound` descending, plus one
/// when inclusive); a count above `MAX_LOOP_COUNT` gets the other tiers'
/// loop-count sentence word for word. Any other oversize endpoint (a loop that
/// would run zero or few times from a 64-bit-overflowing start, or a count past
/// i128) is refused with a sentence of this tier's own: the unrolled loop
/// counts in an i64, so it cannot represent that endpoint.
pub fn oversizeRefusal(allocator: std.mem.Allocator, start: ?Endpoint, bound: ?Endpoint, descending: bool, inclusive: bool) ?[]const u8 {
    const start_over = if (start) |s| s.value == null else false;
    const bound_over = if (bound) |b| b.value == null else false;
    if (!start_over and !bound_over) return null;
    if (start != null and bound != null and start.?.wide != null and bound.?.wide != null) {
        const s = start.?.wide.?;
        const b = bound.?.wide.?;
        const base: ?i128 = if (descending)
            (std.math.sub(i128, s, b) catch null)
        else
            (std.math.sub(i128, b, s) catch null);
        var raw: ?i128 = base;
        if (inclusive) {
            if (base) |x| raw = std.math.add(i128, x, 1) catch null;
        }
        if (raw) |count| {
            if (count > types.MAX_LOOP_COUNT) {
                return std.fmt.allocPrint(
                    allocator,
                    "For loop unrolls to {d} iterations, exceeding the maximum loop count of {d}.",
                    .{ count, types.MAX_LOOP_COUNT },
                ) catch OVERSIZE_FALLBACK;
            }
        }
    }
    const ep = if (start_over) start.? else bound.?;
    return std.fmt.allocPrint(
        allocator,
        "For loop endpoint {s}{s} does not fit in a 64-bit signed integer; the unrolled loop cannot represent it",
        .{ if (ep.negative) "-" else "", ep.text },
    ) catch OVERSIZE_FALLBACK;
}

/// F-0638: a loop bound that is an integer literal too wide for an i64.
/// The surface parsers route such a literal to a `.literal_bigint` node
/// (canonical decimal text, optional leading `-`), possibly under a unary
/// minus. Returns its endpoint (with `value == null`), or null when `expr` is
/// not such a literal. The caller hands it to `oversizeRefusal` and stores the
/// sentence in `ForStmt.bound_oversize`, so the validator refuses the loop for
/// its range instead of calling a literal bound "not a compile-time constant".
pub fn oversizeLiteralEndpoint(expr: types.Expression) ?Endpoint {
    return switch (expr) {
        .literal_bigint => |t| if (t.len > 0 and t[0] == '-')
            readEndpoint(t[1..], 10, true)
        else
            readEndpoint(t, 10, false),
        .unary_op => |u| switch (u.op) {
            .negate => switch (u.operand) {
                .literal_bigint => |t| if (t.len > 0 and t[0] != '-') readEndpoint(t, 10, true) else null,
                else => null,
            },
            else => null,
        },
        else => null,
    };
}

/// Returned when the diagnostic cannot be allocated, so the loop is still
/// refused.
const OVERSIZE_FALLBACK = "For loop endpoint does not fit in a 64-bit signed integer";

test "F-0189: an endpoint literal that does not fit in an i64 is refused, never read as 0" {
    const a = std.testing.allocator;
    // The audit probe's start (TsBigStart): the six tiers' loop-count sentence.
    const big = readEndpoint("10000000000000000000", 10, false);
    try std.testing.expect(big.value == null);
    const m1 = oversizeRefusal(a, big, Endpoint.of(5), true, false).?;
    defer a.free(m1);
    try std.testing.expectEqualStrings("For loop unrolls to 9999999999999999995 iterations, exceeding the maximum loop count of 10000.", m1);
    // RsBigRange2: `0..10000000000000000000u64` (ascending, exclusive).
    const m2 = oversizeRefusal(a, Endpoint.of(0), big, false, false).?;
    defer a.free(m2);
    try std.testing.expectEqualStrings("For loop unrolls to 10000000000000000000 iterations, exceeding the maximum loop count of 10000.", m2);
    // A start past i64 that would run zero times is still refused.
    const m3 = oversizeRefusal(a, big, Endpoint.of(5), false, false).?;
    defer a.free(m3);
    try std.testing.expectEqualStrings("For loop endpoint 10000000000000000000 does not fit in a 64-bit signed integer; the unrolled loop cannot represent it", m3);
    // Past i128 too.
    const huge = readEndpoint("1000000000000000000000000000000000000000000", 10, true);
    try std.testing.expect(huge.value == null and huge.wide == null);
    const m4 = oversizeRefusal(a, huge, null, false, false).?;
    defer a.free(m4);
    try std.testing.expectEqualStrings("For loop endpoint -1000000000000000000000000000000000000000000 does not fit in a 64-bit signed integer; the unrolled loop cannot represent it", m4);
    // Endpoints that fit are read as before and refused by nobody.
    const ok = readEndpoint("0x10", 0, true);
    try std.testing.expectEqual(@as(?i64, -16), ok.value);
    try std.testing.expect(oversizeRefusal(a, ok, Endpoint.of(5), false, false) == null);
    try std.testing.expect(oversizeRefusal(a, null, null, false, false) == null);
}

test "reversed comparisons are mirrored, everything else is left alone" {
    var b1 = types.BinaryOp{ .op = .gt, .left = .{ .literal_int = 10 }, .right = .{ .identifier = "i" } };
    normalize(.{ .binary_op = &b1 }, "i");
    try std.testing.expectEqual(types.BinOperator.lt, b1.op);
    try std.testing.expectEqualStrings("i", b1.left.identifier);
    try std.testing.expectEqual(@as(i64, 10), b1.right.literal_int);

    var b2 = types.BinaryOp{ .op = .lte, .left = .{ .literal_int = 1 }, .right = .{ .identifier = "i" } };
    normalize(.{ .binary_op = &b2 }, null);
    try std.testing.expectEqual(types.BinOperator.gte, b2.op);
    try std.testing.expectEqualStrings("i", b2.left.identifier);

    // N41's shape: a different variable on the left, a literal on the right.
    var b3 = types.BinaryOp{ .op = .lt, .left = .{ .identifier = "j" }, .right = .{ .literal_int = 3 } };
    normalize(.{ .binary_op = &b3 }, "i");
    try std.testing.expectEqual(types.BinOperator.lt, b3.op);
    try std.testing.expectEqualStrings("j", b3.left.identifier);

    // `!=` carries no direction and is not mirrored.
    var b4 = types.BinaryOp{ .op = .neq, .left = .{ .literal_int = 3 }, .right = .{ .identifier = "i" } };
    normalize(.{ .binary_op = &b4 }, "i");
    try std.testing.expectEqual(types.BinOperator.neq, b4.op);
}
