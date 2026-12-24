//! F-0741 (CX-BUG-040): a `.runar.go` block comment left open at end of
//! file is an error at its opening `/*`, as in Go ("comment not terminated").
//!
//! Pre-fix this tier's Go tokenizer stopped the comment scan at EOF with no
//! diagnostic, so a complete contract followed by an unclosed `/*` compiled
//! (009c), while the Go and Rust tiers refused it.
//!
//! What this proves: an unclosed comment after a complete contract (on its
//! own line, or as the file's last two bytes) is refused with "unterminated
//! block comment" at the line and 0-based column of `/*`; a closed comment
//! and a non-nesting `/* a /* b */` parse with no errors.
//! What it does not prove: the other tiers
//! (conformance/negatives/f0741-go-unterminated-block-comment-parity.test.ts).
//! Verified by reading and `zig ast-check` only: the host Zig cannot build
//! the repo (CI pins 0.16.0).

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

const FILE = "A.runar.go";
const MSG = "unterminated block comment";

const BASE =
    "package contract\n" ++
    "\n" ++
    "import runar \"github.com/icellan/runar/packages/runar-go\"\n" ++
    "\n" ++
    "type A struct {\n" ++
    "\trunar.SmartContract\n" ++
    "\tK runar.Bigint `runar:\"readonly\"`\n" ++
    "}\n" ++
    "\n" ++
    "func (c *A) Unlock(x runar.Bigint) {\n" ++
    "\trunar.Assert(x == c.K)\n" ++
    "}\n";

fn expectRefused(src: []const u8, want: []const u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const r = compiler_api.parseSource(arena_state.allocator(), src, FILE);
    for (r.errors) |e| if (std.mem.eql(u8, e, want)) return;
    std.debug.print("want \"{s}\"; got:\n", .{want});
    for (r.errors) |e| std.debug.print("  {s}\n", .{e});
    return error.MissingDiagnostic;
}

fn expectClean(src: []const u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const r = compiler_api.parseSource(arena_state.allocator(), src, FILE);
    for (r.errors) |e| std.debug.print("unexpected error: {s}\n", .{e});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
}

test "F-0741 an unclosed .runar.go block comment is refused at its opener" {
    try expectRefused(BASE ++ "\n  /* never closed\n", FILE ++ ":14:2: " ++ MSG);
    try expectRefused(BASE ++ "/*", FILE ++ ":13:0: " ++ MSG);
}

test "F-0741 closed and non-nesting .runar.go block comments parse" {
    try expectClean(BASE ++ "\n/* closed */\n");
    try expectClean(BASE ++ "\n/* a /* b */\n");
}
