//! F-0199: the native Zig builtins against the shared table of native integer
//! operators, fixtures/f0199-native-operators-onchain.json (derived on @bsv/sdk
//! Spend, cross-checked on go-sdk).
//!
//! Proves: safediv, safemod, divmod, abs, num2bin and pack return the script's result
//! for every row whose operands and result fit i64, and Zig's own
//! @divTrunc / @rem agree with OP_DIV / OP_MOD on them.
//! Does NOT prove: native aborts. A row the script fails ends in a Zig panic,
//! which a test cannot observe in-process; builtins_n173_panic_text_test.zig
//! covers num2bin's negative size out of process. Nor that the operators in a
//! contract follow Script: script_operators_f0199_test.zig proves that for a
//! rewritten contract. The last test pins that Zig's own do not.

const std = @import("std");
const builtins = @import("builtins.zig");

const vectors_json = @embedFile("fixtures/f0199-native-operators-onchain.json");

const Row = struct {
    rpn: []const []const u8,
    bytes: []const u8,
    num: ?[]const u8 = null,

    fn op(self: Row) []const u8 {
        return self.rpn[self.rpn.len - 1];
    }

    /// Operand `i`, or null when it is an operator or does not fit i64.
    fn arg(self: Row, i: usize) ?i64 {
        return std.fmt.parseInt(i64, self.rpn[i], 10) catch null;
    }
};

const Table = struct { _doc: []const u8, rows: []const Row };

fn nativeInt(op: []const u8, a: i64, b: i64) ?i64 {
    const eq = std.mem.eql;
    if (eq(u8, op, "safediv")) return builtins.safediv(a, b);
    if (eq(u8, op, "safemod")) return builtins.safemod(a, b);
    if (eq(u8, op, "divmod")) return builtins.divmod(a, b);
    if (eq(u8, op, "abs")) return builtins.abs(a);
    if (eq(u8, op, "div")) return @divTrunc(a, b);
    if (eq(u8, op, "mod")) return if (b == -1) 0 else @rem(a, b);
    return null;
}

test "F-0199: native builtins return the script's result for every row that fits i64" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(Table, allocator, vectors_json, .{});
    defer parsed.deinit();

    var checked: usize = 0;
    for (parsed.value.rows) |row| {
        if (row.rpn.len > 3 or std.mem.eql(u8, row.bytes, "abort")) continue;
        const a = row.arg(0) orelse continue;
        const b: i64 = if (row.rpn.len == 3) (row.arg(1) orelse continue) else 0;

        const packs = std.mem.eql(u8, row.op(), "pack");
        if (packs or std.mem.eql(u8, row.op(), "num2bin")) {
            const want = try allocator.alloc(u8, row.bytes.len / 2);
            defer allocator.free(want);
            _ = try std.fmt.hexToBytes(want, row.bytes);
            try std.testing.expectEqualSlices(u8, want, if (packs) builtins.pack(a) else builtins.num2bin(a, b));
            checked += 1;
            continue;
        }

        // A quotient or magnitude beyond i64 panics; see the header.
        const want = std.fmt.parseInt(i64, row.num.?, 10) catch continue;
        const got = nativeInt(row.op(), a, b) orelse continue;
        if (got != want) {
            std.debug.print("F-0199 {s}({d}, {d}): native {d}, script {d}\n", .{ row.op(), a, b, got, want });
            return error.NativeDiffersFromScript;
        }
        checked += 1;
    }
    try std.testing.expect(checked >= 45);
}

test "F-0199: host shift and bitwise operators do not follow Script" {
    // Table rows `5 256 and` (the script aborts), `5 not` (-122), `255 1 shl`
    // (254) and `-1 1 shr` (64).
    const five: i64 = 5;
    const minus_one: i64 = -1;
    const wide: i64 = 255;
    try std.testing.expectEqual(@as(i64, 0), five & 256);
    try std.testing.expectEqual(@as(i64, -6), ~five);
    try std.testing.expectEqual(@as(i64, 510), wide << 1);
    try std.testing.expectEqual(@as(i64, -1), minus_one >> 1);
}
