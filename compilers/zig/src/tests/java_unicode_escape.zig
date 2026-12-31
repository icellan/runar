//! javac decodes a unicode escape before it reads comments; the other lexers do not.
//! What this proves, for this tier: an escape is refused at its position in the raw
//! text, and an even run of backslashes and a capital U are left alone. The other
//! tiers and the emitted script: conformance/negatives/java-unicode-escape-parity.test.ts.

const std = @import("std");
const parse_java = @import("../passes/parse_java.zig");

test "a unicode escape in a .runar.java source is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    for ([_]struct { []const u8, usize, usize }{
        .{ "\\u0041", 1, 1 },
        .{ "a\n// \u{e9}\\u000a", 2, 6 },
        .{ "// \\\\\\u000a", 1, 6 },
        .{ "\"\\uu0022\"", 1, 2 },
        .{ "// c:\\users", 1, 6 },
    }) |c| {
        const r = parse_java.parseJava(work, c[0], "P.runar.java");
        const want = try std.fmt.allocPrint(work, "unicode escape (\\u) at line {d}, column {d} is not allowed in a .runar.java source file; write the character itself", .{ c[1], c[2] });
        try std.testing.expectEqual(@as(usize, 1), r.errors.len);
        try std.testing.expectEqualStrings(want, r.errors[0]);
        try std.testing.expect(r.contract == null);
    }
    for ([_][]const u8{ "// \\\\u000a", "// \\\\\\\\u000a", "// \\U000a", "/* \\*/", "\\" }) |src| {
        for (parse_java.parseJava(work, src, "P.runar.java").errors) |e| {
            try std.testing.expect(std.mem.indexOf(u8, e, "unicode escape") == null);
        }
    }
}
