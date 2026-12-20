//! F-0743 (CX-BUG-042): in `.runar.go`, an `else` that starts on a later
//! line than the closing `}` of its `if` block is a syntax error, as in Go
//! (which inserts a semicolon at the line break).
//!
//! Pre-fix this tier attached the `else` to the preceding `if` and compiled
//! the conditional, while the Go tier refused it.
//!
//! What this proves: `else {` and `else if` on the next line (also after a
//! trailing line comment) are refused with the shared sentence at the `else`
//! (1-based line, 0-based column); `} else {` on one line parses clean.
//! What it does not prove: the other tiers
//! (conformance/negatives/f0743-go-else-newline-parity.test.ts).
//! Verified by reading and `zig ast-check` only: the host Zig cannot build
//! the repo (CI pins 0.16.0).

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

const FILE = "A.runar.go";
const MSG = "'else' must directly follow the closing '}' of the if block on the same line in .runar.go source (Go ends the if statement at a line break or ';')";
const ELSE_BLOCK = "else {\n\t\ty = x + 1\n\t}";
const ELSE_IF = "else if x > 2 {\n\t\ty = x + 1\n\t}";

fn src(comptime between: []const u8, comptime tail: []const u8) []const u8 {
    return "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" ++
        "type A struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n" ++
        "func (c *A) Unlock(x runar.Bigint) {\n\ty := x\n\tif x > 5 {\n\t\ty = x - 1\n\t}" ++
        between ++ tail ++ "\n\trunar.Assert(y == c.K)\n}\n";
}

fn expectRefused(source: []const u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const r = compiler_api.parseSource(arena_state.allocator(), source, FILE);
    const want = FILE ++ ":15:1: " ++ MSG;
    for (r.errors) |e| if (std.mem.eql(u8, e, want)) return;
    std.debug.print("want \"{s}\"; got:\n", .{want});
    for (r.errors) |e| std.debug.print("  {s}\n", .{e});
    return error.MissingDiagnostic;
}

test "F-0743 an else on the line after the if block's } is refused" {
    try expectRefused(src("\n\t", ELSE_BLOCK));
    try expectRefused(src("\n\t", ELSE_IF));
    try expectRefused(src(" // done\n\t", ELSE_BLOCK));
}

// Round 3 (review): `}; else if ...` reached the statement parser as an
// identifier statement `else`; a statement that starts with `else` is now a
// parse error with the shared sentence (14:4 = the `else`).
test "F-0743 an else after }; is refused at the else" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const r = compiler_api.parseSource(arena_state.allocator(), src("; ", ELSE_IF), FILE);
    const want = FILE ++ ":14:4: " ++ MSG;
    for (r.errors) |e| if (std.mem.eql(u8, e, want)) return;
    std.debug.print("want \"{s}\"; got:\n", .{want});
    for (r.errors) |e| std.debug.print("  {s}\n", .{e});
    return error.MissingDiagnostic;
}

test "F-0743 } else { on one line parses" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const r = compiler_api.parseSource(arena_state.allocator(), src(" ", ELSE_BLOCK), FILE);
    for (r.errors) |e| std.debug.print("unexpected error: {s}\n", .{e});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
}
