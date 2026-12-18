//! F-0749 (CX-BUG-060, round 2): in `.runar.go`, a call whose closing `)`
//! is on a later line than its last argument needs a trailing `,`, as in Go
//! (which inserts a semicolon at that line break; gofmt: "missing ',' before
//! newline in argument list").
//!
//! Pre-fix this tier accepted `c.add(\n x,\n x\n)` and compiled it, while
//! the Go, Python and Java tiers refuse it.
//!
//! What this proves: that call is refused with the shared sentence at the
//! `)` (1-based line, 0-based column); the same call with a trailing `,`, and
//! the one-line call, parse clean.
//! What it does not prove: the other tiers
//! (conformance/negatives/f0749-go-call-args-parity.test.ts).
//! Verified by reading and `zig ast-check` only: the host Zig cannot build
//! the repo (CI pins 0.16.0).

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

const FILE = "A.runar.go";

fn src(comptime stmt: []const u8) []const u8 {
    return "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" ++
        "type A struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n" ++
        "func (c *A) add(a runar.Bigint, b runar.Bigint) runar.Bigint {\n\treturn a + b\n}\n\n" ++
        "func (c *A) Unlock(x runar.Bigint) {\n\t" ++ stmt ++ "\n}\n";
}

fn errorCount(source: []const u8, want: ?[]const u8) !usize {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const r = compiler_api.parseSource(arena_state.allocator(), source, FILE);
    if (want) |w| {
        for (r.errors) |e| if (std.mem.eql(u8, e, w)) return r.errors.len;
        std.debug.print("want \"{s}\"; got:\n", .{w});
        for (r.errors) |e| std.debug.print("  {s}\n", .{e});
        return error.MissingDiagnostic;
    }
    for (r.errors) |e| std.debug.print("unexpected error: {s}\n", .{e});
    return r.errors.len;
}

test "F-0749 a multi-line call without a trailing comma is refused" {
    _ = try errorCount(src("runar.Assert(c.add(\n\t\tx,\n\t\tx\n\t) == c.K)"), FILE ++ ":18:1: missing ',' before newline in argument list");
}

test "F-0749 trailing-comma and one-line calls parse" {
    try std.testing.expectEqual(@as(usize, 0), try errorCount(src("runar.Assert(c.add(\n\t\tx,\n\t\tx,\n\t) == c.K)"), null));
    try std.testing.expectEqual(@as(usize, 0), try errorCount(src("runar.Assert(c.add(x, x) == c.K)"), null));
}
