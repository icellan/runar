//! F-0290 — the artifact wrote an integer past 2^53 - 1 as a bare JSON number,
//! which any double-based JSON reader, the TS SDK included, rounds.
//!
//! Proves: compiling the source of the shared vector
//! conformance/negatives/f0290-artifact-big-int.json gives an artifact whose
//! method constants (in `anf`) and initial values (in `anf.properties` and
//! `stateFields`) are written as recorded there. Does NOT prove how an SDK
//! reads them; that, and the other six tiers, is
//! conformance/negatives/f0290-artifact-big-int-parity.test.ts.
//!
//! Reads the vector relative to compilers/zig, as `zig build test` runs.

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

const VECTOR = "../../conformance/negatives/f0290-artifact-big-int.json";

/// Fails unless `haystack` holds `key` followed by each text, in order.
/// Returns the rest of `haystack` after the last one.
fn expectInOrder(haystack: []const u8, key: []const u8, texts: []const std.json.Value, a: std.mem.Allocator) ![]const u8 {
    var rest = haystack;
    for (texts) |t| {
        // The byte after the text ends the JSON value, so a longer number does not match.
        const want = try std.mem.concat(a, u8, &.{ key, t.string });
        const at = std.mem.indexOf(u8, rest, want) orelse {
            std.debug.print("artifact lacks {s}\n", .{want});
            return error.TestExpectedEqual;
        };
        rest = rest[at + want.len ..];
        try std.testing.expect(rest.len > 0 and (rest[0] == ',' or rest[0] == '}'));
    }
    return rest;
}

test "F-0290: the artifact writes integers past 2^53 - 1 as the shared vector records" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const raw = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, VECTOR, a, .limited(1024 * 1024));
    const vector = try std.json.parseFromSliceLeaky(std.json.Value, a, raw, .{});
    const cases = vector.object.get("cases").?.array.items;
    try std.testing.expect(cases.len > 0);

    for (cases) |case| {
        const c = case.object;
        const name = try std.mem.concat(a, u8, &.{ c.get("name").?.string, ".runar.ts" });
        const result = try compiler_api.compileSourceWithOptions(a, c.get("source").?.string, name, true);
        const json = result.artifact_json.?;

        const initial = c.get("initialValues").?.array.items;
        const constants = c.get("constants").?.array.items;
        try std.testing.expect(initial.len > 0 and constants.len > 0);

        const state_fields = std.mem.indexOf(u8, json, "\"stateFields\":") orelse return error.TestExpectedEqual;
        _ = try expectInOrder(json[state_fields..], "\"initialValue\":", initial, a);

        const anf = std.mem.indexOf(u8, json, "\"anf\":") orelse return error.TestExpectedEqual;
        const methods = try expectInOrder(json[anf..], "\"initialValue\":", initial, a);
        _ = try expectInOrder(methods, "\"value\":", constants, a);
    }
}
