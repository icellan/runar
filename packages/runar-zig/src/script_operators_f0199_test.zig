//! F-0199: contract operators rewritten by script_operators_rewrite.zig, against
//! the shared table fixtures/f0199-native-operators-onchain.json (derived on
//! @bsv/sdk Spend, cross-checked on go-sdk).
//!
//! Proves: every row whose operands fit i64 gives the script's bytes and its
//! numeric reading, chained rows and results wider than i64 included, or panics
//! where the script fails; the same for literals, assignments, state and
//! outputs; what the rewrite refuses and what it leaves alone.
//! Does NOT prove: rows with an operand wider than i64, which a contract cannot
//! spell, and anything about code outside a `.runar.zig` file, which keeps Zig's
//! operators.

const std = @import("std");
const options = @import("options");
const ScriptOps = @import("ScriptOps").ScriptOps;
const rewriter = @import("script_operators_rewrite.zig");

const Row = struct { rpn: []const []const u8, bytes: []const u8, num: ?[]const u8 = null };
const Table = struct { _doc: []const u8, rows: []const Row };

/// The probe's first output line. The caller frees it.
fn probe(mode: []const u8, what: []const u8) ![]u8 {
    const gpa = std.testing.allocator;
    const result = try std.process.run(gpa, std.testing.io, .{
        .argv = &.{ options.probe, mode, what },
        .stdout_limit = .limited(64 * 1024),
        .stderr_limit = .limited(64 * 1024),
    });
    defer gpa.free(result.stdout);
    defer gpa.free(result.stderr);
    switch (result.term) {
        .exited => |code| if (code != 0) return error.ProbeFailed,
        else => return error.ProbeFailed,
    }
    return gpa.dupe(u8, std.mem.trimEnd(u8, result.stderr, "\n"));
}

fn expectOutput(name: []const u8, want: []const u8, got: []const u8) !void {
    const ok = if (std.mem.eql(u8, want, "abort")) std.mem.startsWith(u8, got, "abort: ") else std.mem.eql(u8, want, got);
    if (!ok) {
        std.debug.print("{s}: native {s}, script {s}\n", .{ name, got, want });
        return error.TestUnexpectedResult;
    }
}

fn hexOfNumber(text: []const u8, buf: []u8) ![]const u8 {
    const n = try std.fmt.parseInt(i512, text, 10);
    var magnitude: u512 = @abs(n);
    var bytes: [65]u8 = undefined;
    var len: usize = 0;
    while (magnitude != 0) : (magnitude >>= 8) {
        bytes[len] = @truncate(magnitude);
        len += 1;
    }
    if (len > 0 and bytes[len - 1] & 0x80 != 0) {
        bytes[len] = 0;
        len += 1;
    }
    if (n < 0) bytes[len - 1] |= 0x80;
    return std.fmt.bufPrint(buf, "{x}", .{bytes[0..len]});
}

test "F-0199: every row gives the script's result through rewritten operators" {
    const gpa = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(Table, gpa, @embedFile("fixtures/f0199-native-operators-onchain.json"), .{});
    defer parsed.deinit();

    var checked: usize = 0;
    var wide: usize = 0;
    var refused: usize = 0;
    rows: for (parsed.value.rows, 0..) |row, i| {
        const name = try std.mem.join(gpa, " ", row.rpn);
        defer gpa.free(name);
        for (row.rpn) |token| {
            if (std.fmt.parseInt(i64, token, 10)) |_| {} else |e| if (e == error.Overflow) {
                wide += 1;
                continue :rows;
            }
        }
        var index_buf: [8]u8 = undefined;
        const index = try std.fmt.bufPrint(&index_buf, "{d}", .{i});
        const bytes = try probe("bytes", index);
        defer gpa.free(bytes);
        // A builtin's result does not fit its i64 return type: the script
        // succeeds and the native run panics.
        for ([_][]const u8{
            "-9223372036854775808 abs",
            "-9223372036854775808 -1 safediv",
            "-9223372036854775808 -1 divmod",
        }) |known| if (std.mem.eql(u8, known, name)) {
            try expectOutput(name, "abort", bytes);
            refused += 1;
            continue :rows;
        };
        try expectOutput(name, row.bytes, bytes);
        checked += 1;
        const op = row.rpn[row.rpn.len - 1];
        if (std.mem.eql(u8, op, "num2bin") or std.mem.eql(u8, op, "pack")) continue;
        const number = try probe("number", index);
        defer gpa.free(number);
        var hex: [130]u8 = undefined;
        const num = row.num orelse "abort";
        try expectOutput(name, if (std.mem.eql(u8, num, "abort")) num else try hexOfNumber(num, &hex), number);
    }
    try std.testing.expectEqual([3]usize{ 247, 5, 3 }, .{ checked, wide, refused });
}

test "F-0199: a contract panics where the script fails" {
    inline for (.{
        .{ "literals", "equal lengths" },
        .{ "restore-after-halve", "equal lengths" },
        .{ "index-by-raw", "non-minimally encoded" },
        .{ "assert", "runar assertion failed" },
        .{ "wide-state", "does not fit i64" },
        .{ "reserved-state", "reserve" },
        .{ "reserved-argument", "reserve" },
    }) |case| {
        const got = try probe("refuse", case[0]);
        defer std.testing.allocator.free(got);
        errdefer std.debug.print("{s}: {s}\n", .{ case[0], got });
        try std.testing.expect(std.mem.startsWith(u8, got, "abort: "));
        try std.testing.expect(std.mem.indexOf(u8, got, case[1]) != null);
    }
}

// The script's values: conformance/negatives/f0548-zig-floored-mod-execution-parity.test.ts.
test "F-0548: @mod takes the sign of the divisor" {
    for ([_][3]i64{
        .{ 7, 3, 1 },   .{ -7, 3, 2 },   .{ 6, 3, 0 },  .{ -6, 3, 0 },  .{ -1, 3, 2 },
        .{ 7, -3, -2 }, .{ -7, -3, -1 }, .{ 6, -3, 0 }, .{ -6, -3, 0 }, .{ 1, -3, -2 },
    }) |row| try std.testing.expectEqual(row[2], ScriptOps.floored(row[0], row[1]));
}

test "F-0199: literals and assignments" {
    try std.testing.expectEqual([3]i64{ -122, -3, 5 }, ScriptOps.moreLiterals());
    // ff00 -> fe00 -> 7f00 -> 3f80; 3f80 | 0001 = 3f81 = -0x13f; + 2 - 1.
    try std.testing.expectEqual(@as(i64, -0x13e), ScriptOps.assigned(255, 1));
    const c: ScriptOps = .{ .count = 1 };
    c.check(2);
}

// packages/runar-sdk/src/__tests__/f0199-state-boundary-two-spends.test.ts proves
// these verdicts with two chained transactions.
test "F-0199: state is a minimal number in the next spend" {
    var c: ScriptOps = .{ .count = 1 };
    c.halve();
    try std.testing.expectEqual(@as(i64, 0), c.count);
    c.orZero();
    try std.testing.expectEqual(@as(i64, 0), c.count);
    c.count = 1;
    c.both();
    try std.testing.expectEqual(@as(i64, 5), c.count);
    c.count = 1;
    c.outer();
    try std.testing.expectEqual(@as(i64, 5), c.count);
    c.halveCell();
    try std.testing.expectEqual([2]i64{ 0, 1 }, c.cells);

    const Recorder = struct {
        satoshis: i64 = -1,
        count: i64 = -1,

        pub fn addOutput(self: *@This(), satoshis: i64, values: anytype) void {
            self.satoshis = satoshis;
            self.count = values[0];
        }
    };
    var recorder: Recorder = .{};
    c.count = 1;
    c.emit(&recorder);
    try std.testing.expectEqual(Recorder{ .satoshis = 0, .count = 0 }, recorder);

    c.count = std.math.maxInt(i64);
    c.average(std.math.maxInt(i64)); // the sum does not fit, the result does
    try std.testing.expectEqual(@as(i64, std.math.maxInt(i64)), c.count);
}

const header = "const runar = @import(\"runar\");\n";

fn expectRewrite(source: [:0]const u8, contract: bool, want: []const u8) !void {
    const got = try rewriter.rewrite(std.testing.allocator, source, "test.zig", contract);
    defer std.testing.allocator.free(got);
    try std.testing.expectEqualStrings(want, got);
}

test "F-0199: only contract imports change outside a contract" {
    try expectRewrite(
        "const A = @import(\"a/A.runar.zig\").A; const s = @embedFile(\"A.runar.zig\"); const x = 1 + 2;",
        false,
        "const A = @import(\"a/A.script.zig\").A; const s = @embedFile(\"A.runar.zig\"); const x = 1 + 2;",
    );
}

test "F-0199: nesting keeps the operands' grouping" {
    const p = "runar.script_operators.";
    try expectRewrite(
        header ++ "fn f(a: i64) i64 { return a+1<<2; }",
        true,
        header ++ "fn f(a: i64) i64 { return " ++ p ++ "binary(\"<<\", " ++ p ++ "binary(\"+\", a,1),2); }",
    );
}

test "F-0199: a form without a Script counterpart is refused" {
    inline for (.{
        .{ header ++ "fn f(a: i64) i64 { return a +% 1; }", "test.zig:2: a wrapping" },
        .{ header ++ "fn f(a: i64) i64 { return switch (a) { 0 => 1, else => 2 }; }", "test.zig:2: a switch" },
        .{ header ++ "fn f(a: i64) i64 { return @shlExact(a, 1); }", "test.zig:2: this Zig builtin" },
        .{ header ++ "fn f(a: i64) i64 { return a +; }", "does not parse" },
        .{ "fn f() void {}", "a contract needs" },
    }) |case| {
        const got = try rewriter.rewrite(std.testing.allocator, case[0], "test.zig", true);
        defer std.testing.allocator.free(got);
        try std.testing.expect(std.mem.startsWith(u8, got, "comptime {\n    @compileError(\""));
        try std.testing.expect(std.mem.indexOf(u8, got, case[1]) != null);
        try std.testing.expect(std.mem.indexOf(u8, got, "fn f") == null);
    }
}
