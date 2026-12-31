//! An `if` whose arms write properties through a private method they call. The
//! frontend left those properties out of the node's results, so stack lowering
//! dropped the write and the script accepted a continuation with the old value.
//!
//! Proves: every case of conformance/negatives/helper-write-in-if-cases.json
//! compiles from source, and its `if` nodes have the hand-written results lists.
//! Does not prove what the scripts accept (packages/runar-testing/src/__tests__/
//! helper-write-in-if.test.ts spends them) or cross-tier agreement
//! (conformance/negatives/helper-write-in-if.test.ts does).

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");
const validate = @import("../passes/validate.zig");
const typecheck = @import("../passes/typecheck.zig");
const anf_lower = @import("../passes/anf_lower.zig");
const compiler_api = @import("../compiler_api.zig");
const types = @import("../ir/types.zig");

const corpus_path = "../../conformance/negatives/helper-write-in-if-cases.json";
const Lists = std.ArrayListUnmanaged([]const []const u8);

fn listsIn(a: std.mem.Allocator, bindings: []const types.ANFBinding, out: *Lists) !void {
    for (bindings) |b| {
        switch (b.value) {
            .loop => |lp| try listsIn(a, lp.body, out),
            .@"if" => |iv| {
                if (iv.results.len > 0) try out.append(a, iv.results);
                try listsIn(a, iv.then, out);
                try listsIn(a, iv.@"else", out);
            },
            else => {},
        }
    }
}

test "a property write in a helper called from an if arm is one of its results" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const raw = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, corpus_path, a, .limited(4 * 1024 * 1024));
    const corpus = try std.json.parseFromSliceLeaky(std.json.Value, a, raw, .{});
    const cases = corpus.object.get("cases").?.array.items;
    try std.testing.expect(cases.len >= 33);
    for (cases) |c| {
        const source = c.object.get("source").?.string;
        const parsed = parse_ts.parseTs(a, source, "Two.runar.ts");
        try std.testing.expectEqual(@as(usize, 0), parsed.errors.len);
        const contract = parsed.contract orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(usize, 0), (try validate.validate(a, contract)).errors.len);
        const checked = try typecheck.typeCheck(a, contract);
        try std.testing.expectEqual(@as(usize, 0), checked.errors.len);

        var got: Lists = .empty;
        const program = try anf_lower.lowerToANF(a, checked.contract);
        for (program.methods) |m| try listsIn(a, if (m.body.len > 0) m.body else m.bindings, &got);
        const want = c.object.get("results").?.array.items;
        try std.testing.expectEqual(want.len, got.items.len);
        for (want, got.items) |w, g| {
            try std.testing.expectEqual(w.array.items.len, g.len);
            for (w.array.items, g) |name, actual| try std.testing.expectEqualStrings(name.string, actual);
        }

        _ = try compiler_api.compileSource(a, source, "Two.runar.ts");
    }
}
