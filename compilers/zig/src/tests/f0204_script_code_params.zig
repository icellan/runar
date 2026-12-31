//! F-0204 / F-0250: the artifact records which part of the locking script each
//! Sig and SigHashPreimage param is checked against.
//!
//! Proves: the exact JSON text of `scriptCodeParams` and `scriptCodePaths` (key
//! order included), or their absence, for every contract in the `shapes` list of
//! conformance/sdk-call/script-code-params.json, whose expectations are written
//! by hand.
//! Does NOT prove: what an SDK does with the field.

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

test "F-0204: scriptCodeParams of every shared shape" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const path = "../../conformance/sdk-call/script-code-params.json";
    const raw = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, a, .limited(4 * 1024 * 1024));
    const shapes = (try std.json.parseFromSliceLeaky(std.json.Value, a, raw, .{})).object.get("shapes").?.array.items;
    try std.testing.expect(shapes.len > 0);
    const fields = [_][3][]const u8{
        .{ "scriptCodeParams", "\"scriptCodeParams\":", "}]" },
        .{ "scriptCodePaths", "\"scriptCodePaths\":", "]}]" },
    };
    for (shapes) |shape| {
        const name = shape.object.get("name").?.string;
        errdefer std.debug.print("shape {s}\n", .{name});
        const artifact = (try compiler_api.compileSource(a, shape.object.get("source").?.string, "C.runar.ts")).artifact_json.?;
        for (fields) |field| {
            const at = std.mem.indexOf(u8, artifact, field[1]);
            switch (shape.object.get(field[0]).?) {
                .string => |want| {
                    const start = (at orelse return error.MissingScriptCodeField) + field[1].len;
                    const end = std.mem.indexOfPos(u8, artifact, start, field[2]).? + field[2].len;
                    try std.testing.expectEqualStrings(want, artifact[start..end]);
                },
                else => try std.testing.expect(at == null),
            }
        }
    }
}
