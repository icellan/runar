//! F-0742 (CX-BUG-041): a `.runar.go` struct that embeds a second Rúnar base
//! is refused at that embedding, in every tier with one sentence.
//!
//! Pre-fix this tier took the last recognized base, while TS and Ruby kept
//! StatefulSmartContract once seen, so `runar.StatefulSmartContract` then
//! `runar.SmartContract` compiled stateless here and stateful there.
//!
//! What this proves: each two-base order (the same base twice included) is
//! refused with the shared sentence at the second embedding (1-based line,
//! 0-based column); a single base parses clean.
//! What it does not prove: the other tiers
//! (conformance/negatives/f0742-go-second-base-embedding-parity.test.ts), or
//! anything about pointer embeddings or named base fields (F-0273).
//! Verified by reading and `zig ast-check` only: the host Zig cannot build
//! the repo (CI pins 0.16.0).

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

const FILE = "A.runar.go";

fn src(comptime a: []const u8, comptime b: []const u8) []const u8 {
    return "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\ntype A struct {\n" ++
        "\trunar." ++ a ++ "\n" ++ (if (b.len > 0) "\trunar." ++ b ++ "\n" else "") ++
        "\tK runar.Bigint `runar:\"readonly\"`\n}\n\nfunc (c *A) Unlock(x runar.Bigint) {\n\trunar.Assert(x == c.K)\n}\n";
}

fn expectRefused(comptime a: []const u8, comptime b: []const u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const r = compiler_api.parseSource(arena_state.allocator(), src(a, b), FILE);
    const want = FILE ++ ":7:1: a second Rúnar base embedding 'runar." ++ b ++ "' (after 'runar." ++ a ++
        "'); a contract struct embeds exactly one of runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract";
    for (r.errors) |e| if (std.mem.eql(u8, e, want)) return;
    std.debug.print("want \"{s}\"; got:\n", .{want});
    for (r.errors) |e| std.debug.print("  {s}\n", .{e});
    return error.MissingDiagnostic;
}

test "F-0742 a second Rúnar base embedding is refused" {
    try expectRefused("SmartContract", "StatefulSmartContract");
    try expectRefused("StatefulSmartContract", "SmartContract");
    try expectRefused("SmartContract", "UnsafeSmartContract");
    try expectRefused("SmartContract", "SmartContract");
}

test "F-0742 a single base parses" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const r = compiler_api.parseSource(arena_state.allocator(), src("StatefulSmartContract", ""), FILE);
    for (r.errors) |e| std.debug.print("unexpected error: {s}\n", .{e});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
}
