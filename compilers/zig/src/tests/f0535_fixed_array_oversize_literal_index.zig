//! F-0535 (CL-BUG-091, compiler-pipeline-b-134): a FixedArray index written as
//! an integer literal too wide for i64 is still a literal index, and is refused
//! as out of range.
//!
//! The defect: `asLiteralIndex` only recognised `.literal_int`, so a literal
//! the parser had to keep as `.literal_bigint` (past i64), or its negation,
//! took the runtime-index path, whose read dispatch falls back to the last
//! slot. The six other tiers refuse with "Index <n> is out of range for
//! FixedArray of length <len>". The `++` / `--` statement form also bound a
//! negated oversize literal to a temporary before the range check could see it,
//! because `isPureReference` did not count `-<literal_bigint>` as pure.
//!
//! What this proves: each oversize shape below draws the shared diagnostic from
//! `expand`, with the index printed in decimal, and an in-range literal draws
//! none. What it does NOT prove: anything after expansion. The 7-tier shape is
//! conformance/negatives/f0535-fixedarray-oversize-literal-index-parity.test.ts.

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");
const expand_fixed_arrays = @import("../passes/expand_fixed_arrays.zig");

fn expandBody(work: std.mem.Allocator, body: []const u8) !expand_fixed_arrays.Result {
    const src = try std.fmt.allocPrint(work,
        \\class BigLit extends StatefulSmartContract {{
        \\  arr: FixedArray<bigint, 3> = [1n, 2n, 7n];
        \\  constructor() {{ super(); }}
        \\  public set(v: bigint) {{
        \\    {s}
        \\    assert(v > 0n);
        \\  }}
        \\}}
        \\
    , .{body});
    const parsed = compiler_api.parseSource(work, src, "BigLit.runar.ts");
    if (parsed.errors.len > 0) {
        for (parsed.errors) |e| std.debug.print("F-0535: parse error: {s}\n", .{e});
        return error.ParseFailed;
    }
    return expand_fixed_arrays.expand(work, parsed.contract.?);
}

fn hasMessage(res: expand_fixed_arrays.Result, msg: []const u8) bool {
    for (res.errors) |e| {
        if (std.mem.indexOf(u8, e.message, msg) != null) return true;
    }
    return false;
}

const P128 = "340282366920938463463374607431768211456";
const I64_MIN = "9223372036854775808";

const Case = struct { body: []const u8, index: []const u8 };

const refused = [_]Case{
    .{ .body = "assert(this.arr[" ++ P128 ++ "n] == v);", .index = P128 },
    .{ .body = "assert(this.arr[-" ++ P128 ++ "n] == v);", .index = "-" ++ P128 },
    .{ .body = "assert(this.arr[99999999999999999999n] == v);", .index = "99999999999999999999" },
    .{ .body = "const w: bigint = this.arr[" ++ P128 ++ "n]; assert(w == v);", .index = P128 },
    .{ .body = "this.arr[" ++ P128 ++ "n] = v;", .index = P128 },
    .{ .body = "this.arr[" ++ P128 ++ "n]++;", .index = P128 },
    .{ .body = "this.arr[-" ++ I64_MIN ++ "n]++;", .index = "-" ++ I64_MIN },
    .{ .body = "this.arr[-" ++ P128 ++ "n]++;", .index = "-" ++ P128 },
    .{ .body = "this.arr[-" ++ P128 ++ "n]--;", .index = "-" ++ P128 },
};

test "F-0535: an oversize literal FixedArray index is refused as out of range" {
    for (refused) |c| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const work = arena.allocator();
        const res = try expandBody(work, c.body);
        const want = try std.fmt.allocPrint(work, "Index {s} is out of range for FixedArray of length 3", .{c.index});
        if (!hasMessage(res, want)) {
            std.debug.print("F-0535: no \"{s}\" for: {s}\n", .{ want, c.body });
            return error.TestUnexpectedResult;
        }
    }
}

test "F-0535: an in-range literal index is not refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const res = try expandBody(arena.allocator(), "this.arr[2n]++;");
    try std.testing.expectEqual(@as(usize, 0), res.errors.len);
}
