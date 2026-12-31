//! Shapes a parser must refuse instead of dropping, Zig tier. The rows are the
//! cross-tier ones in conformance/negatives/parser-refusal-cases.json (read
//! relative to compilers/zig, the test cwd).
//!
//! Proves: this tier's parser refuses every `refuse` row with the shared text
//! and parses every `accept` row without an error. Does not prove: the other
//! tiers, or the emitted bytes (parser-refusal-parity.test.ts).

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

test "parser refusals: refuse rows are refused with the shared text, accept rows parse" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const raw = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "../../conformance/negatives/parser-refusal-cases.json", a, .limited(4 * 1024 * 1024));
    const corpus = (try std.json.parseFromSlice(std.json.Value, a, raw, .{})).value;

    var bad: usize = 0;
    const refuse = corpus.object.get("refuse").?.array.items;
    try std.testing.expect(refuse.len > 0);
    for (refuse) |row| {
        const r = compiler_api.parseSource(a, row.object.get("src").?.string, row.object.get("file").?.string);
        var ok = false;
        for (r.errors) |e| switch (row.object.get("want").?) {
            .string => |want| {
                if (std.mem.indexOf(u8, e, want) != null) ok = true;
            },
            else => ok = true,
        };
        if (!ok) {
            bad += 1;
            std.debug.print("not refused as wanted: {s}\n", .{row.object.get("name").?.string});
            for (r.errors) |e| std.debug.print("  {s}\n", .{e});
        }
    }

    const accept = corpus.object.get("accept").?.array.items;
    try std.testing.expect(accept.len > 0);
    for (accept) |row| {
        const r = compiler_api.parseSource(a, row.object.get("src").?.string, row.object.get("file").?.string);
        if (r.errors.len != 0 or r.contract == null) {
            bad += 1;
            std.debug.print("refused: {s}\n", .{row.object.get("name").?.string});
            for (r.errors) |e| std.debug.print("  {s}\n", .{e});
        }
    }
    try std.testing.expectEqual(@as(usize, 0), bad);
}
