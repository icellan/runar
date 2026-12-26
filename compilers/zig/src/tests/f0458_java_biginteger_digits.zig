//! F-0458 (CL-BUG-374): the string of a .runar.java `new BigInteger(str[, radix])` is
//! one optional sign and one or more ASCII digits of the radix, as
//! java.math.BigInteger reads it (which also takes non-ASCII digits; no tier does).
//! This tier read a radix-10 string as an integer literal (`0x`, `0b`, `0o` and `L`
//! included), dropped every `_`, and refused a signed decimal past 64 bits.
//!
//! What this proves, for this tier: the listed strings are refused with a `cannot
//! parse` diagnostic, and signed, upper-case and leading-zero strings keep their
//! value. What it does not prove: the other tiers and the emitted script
//! (conformance/negatives/f0458-java-biginteger-string-digits-parity.test.ts).

const std = @import("std");
const parse_java = @import("../passes/parse_java.zig");

fn parse(work: std.mem.Allocator, args: []const u8) !parse_java.ParseResult {
    const source = try std.fmt.allocPrint(work,
        \\import java.math.BigInteger;
        \\import runar.lang.SmartContract;
        \\import runar.lang.annotations.Public;
        \\import runar.lang.annotations.Readonly;
        \\import static runar.lang.Builtins.assertThat;
        \\class T extends SmartContract {{
        \\    @Readonly BigInteger k = new BigInteger({s});
        \\    T() {{ super(); }}
        \\    @Public
        \\    void unlock(BigInteger a) {{ assertThat(a == this.k); }}
        \\}}
        \\
    , .{args});
    return parse_java.parseJava(work, source, "T.runar.java");
}

test "F-0458: a BigInteger string that is not a sign and digits is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    for ([_][]const u8{
        "\"0x10\"",
        "\"0b11\"",
        "\"0o17\"",
        "\"12L\"",
        "\"\"",
        "\" 16 \"",
        "\"1_6\"",
        "\"_5\"",
        "\"5_\"",
        "\"0x1f\", 16",
        "\"0b101\", 2",
        "\"0o17\", 8",
        "\"f_f\", 16",
        "\"١٢\"",
        "\"１２\", 16",
        "\"\\u0031\", 36",
        "\"\\b1\", 16",
    }) |args| {
        const r = try parse(arena.allocator(), args);
        var found = false;
        for (r.errors) |e| {
            if (std.mem.indexOf(u8, e, "cannot parse 'new BigInteger(") != null) found = true;
        }
        std.testing.expect(found) catch |err| {
            std.debug.print("new BigInteger({s}) was accepted\n", .{args});
            return err;
        };
    }
}

test "F-0458: a signed or upper-case BigInteger string keeps its value" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    for ([_][2][]const u8{
        .{ "\"16\"", "16" },
        .{ "\"012\"", "12" },
        .{ "\"+5\"", "5" },
        .{ "\"-5\"", "-5" },
        .{ "\"FF\", 16", "255" },
        .{ "\"0b1\", 16", "177" },
        .{ "\"-ff\", 16", "-255" },
        .{ "\"-101\", 2", "-5" },
        .{ "\"-z\", 36", "-35" },
        .{ "\"-123456789012345678901234567890\"", "-123456789012345678901234567890" },
    }) |c| {
        const r = try parse(work, c[0]);
        try std.testing.expectEqual(@as(usize, 0), r.errors.len);
        const got = switch (r.contract.?.properties[0].initializer.?) {
            .literal_int => |v| try std.fmt.allocPrint(work, "{d}", .{v}),
            .literal_bigint => |v| v,
            else => return error.TestUnexpectedResult,
        };
        try std.testing.expectEqualStrings(c[1], got);
    }
}
