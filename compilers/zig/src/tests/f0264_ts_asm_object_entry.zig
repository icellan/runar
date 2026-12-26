//! F-0264 (CL-BUG-496): a `.runar.ts` asm() object literal accepts only plain
//! `name: value` entries.
//!
//! Pre-fix this tier skipped a quoted or computed key without a diagnostic, so
//! `asm({ body: '9c', ['in_arity']: 2, out_arity: 1 })` fell back to in_arity
//! 0 and compiled to `9c7777` instead of `9c`: the honest spend failed and a
//! padded unlocking script satisfied another predicate. Shorthand, spread and
//! method entries were already refused, with token-level messages.
//!
//! What this proves: every entry that is not `name: value` is a parse error
//! with one sentence, parsing ends, and plain entries parse clean.
//! What it does not prove: the other tiers.
//! Run only on the host Zig 0.17.1, in a scratch copy with the syntax 0.17
//! removed rewritten; not run on the pinned 0.16.0.

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

fn parseErrors(a: std.mem.Allocator, args: []const u8) ![]const []const u8 {
    const src = try std.fmt.allocPrint(a,
        \\import {{ UnsafeSmartContract, asm }} from 'runar-lang';
        \\class A extends UnsafeSmartContract {{
        \\  constructor() {{ super(); }}
        \\  public unlock(a: bigint, b: bigint) {{
        \\    asm({s});
        \\  }}
        \\}}
        \\
    , .{args});
    return compiler_api.parseSource(a, src, "A.runar.ts").errors;
}

test "F-0264 an asm() entry that is not a plain assignment is refused" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const want = "asm() object-literal entries must be plain property assignments";
    for ([_][]const u8{
        "{ body: '9c', ['in_arity']: 2, out_arity: 1 }",
        "{ body: '9c', 'in_arity': 2, out_arity: 1 }",
        "{ body: '9c', in_arity, out_arity: 1 }",
        "{ body: '9c', in_arity }",
        "{ body: '9c', ...{ in_arity: 2 }, out_arity: 1 }",
        "{ body: '9c', in_arity() { return 2n; }, out_arity: 1 }",
        "{ body: '9c', get in_arity() { return 2n; }, out_arity: 1 }",
    }) |args| {
        const errors = try parseErrors(a, args);
        for (errors) |e| {
            if (std.mem.indexOf(u8, e, want) != null) break;
        } else {
            std.debug.print("{s}: no \"{s}\"; got:\n", .{ args, want });
            for (errors) |e| std.debug.print("  {s}\n", .{e});
            return error.MissingDiagnostic;
        }
    }
}

test "F-0264 plain asm() entries parse" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    for ([_][]const u8{
        "{ body: '9c', in_arity: 2, out_arity: 1 }",
        "{ /* c */ body: [OP_NUMEQUAL], in_arity: 2n, }",
    }) |args| {
        const errors = try parseErrors(arena_state.allocator(), args);
        for (errors) |e| std.debug.print("unexpected error: {s}\n", .{e});
        try std.testing.expectEqual(@as(usize, 0), errors.len);
    }
}
