//! F-0387 (AG-BUG-078, Zig half) -- `const_reassign.zig` recorded every loop
//! variable as mutable, so a write in the body of `for (const i = ...)` did not
//! get the diagnostic the other six tiers print for it.
//!
//! The program was never accepted: `parse_ts.zig` refuses the header's own
//! `i++`. Only the diagnostic for the body write was missing.
//!
//! WHAT THESE TESTS PROVE: the header and each body write of a `const` loop
//! variable are reported once each; a `let` loop variable gets none of these
//! diagnostics; a `let` in the body that shadows the loop variable stays
//! assignable.
//!
//! WHAT THEY DO NOT PROVE: `++` / `--` on a `const` inside a larger expression
//! (F-0319, f0319_const_nested_increment.zig).

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");

fn constWrites(comptime loop: []const u8) !usize {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const source =
        \\import { SmartContract, assert } from 'runar-lang';
        \\class P extends SmartContract {
        \\  readonly a: bigint;
        \\  constructor(a: bigint) { super(a); this.a = a; }
        \\  public m(y: bigint) {
        \\    let s = 0n;
        \\
    ++ loop ++
        \\
        \\    assert(s === y + this.a);
        \\  }
        \\}
        \\
    ;
    const result = parse_ts.parseTs(arena.allocator(), source, "P.runar.ts");
    var n: usize = 0;
    for (result.errors) |e| {
        if (std.mem.indexOf(u8, e, "Cannot assign to 'i' because it is a constant.") != null) n += 1;
    }
    return n;
}

test "F-0387: a body write to a const loop variable is reported beside the header" {
    try std.testing.expectEqual(@as(usize, 1), try constWrites("for (const i = 0n; i < 3n; i++) { s = s + i; }"));
    try std.testing.expectEqual(@as(usize, 2), try constWrites("for (const i = 0n; i < 3n; i++) { i = 7n; s = s + i; }"));
    try std.testing.expectEqual(@as(usize, 2), try constWrites("for (const i = 0n; i < 3n; i++) { if (y > 0n) { i++; } s = s + i; }"));
}

test "F-0387: a let loop variable and a shadowing let are not constants" {
    try std.testing.expectEqual(@as(usize, 0), try constWrites("for (let i = 0n; i < 3n; i++) { i = 7n; s = s + i; }"));
    try std.testing.expectEqual(@as(usize, 1), try constWrites("for (const i = 0n; i < 3n; i++) { let i = 1n; i = 7n; s = s + i; }"));
}
