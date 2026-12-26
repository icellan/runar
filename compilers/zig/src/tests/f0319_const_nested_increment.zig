//! F-0319 (CL-BUG-083, AG-BUG-078): `++` / `--` on a `const` local is refused inside
//! an expression too. The const-reassignment pass (N-342) only looked at `s++;` as a
//! whole statement, so `const s = x; let y = s++;` compiled and advanced a constant.
//!
//! What this proves, for this tier: a return value, a declaration initializer, a call
//! argument, an if condition and an operand are each refused once, at the enclosing
//! statement's line; the same program with `let` is accepted.
//! What it does not prove: the other tiers and the remaining positions
//! (conformance/negatives/f0319-const-nested-increment-parity.test.ts).

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");

const SENTENCE = "Cannot assign to 's' because it is a constant.";

fn source(comptime kw: []const u8) []const u8 {
    return
    \\import { SmartContract, assert } from 'runar-lang';
    \\class P extends SmartContract {
    \\  readonly n: bigint;
    \\  constructor(n: bigint) { super(n); this.n = n; }
    \\  private h(v: bigint): bigint {
    \\
    ++ "    " ++ kw ++ " s: bigint = v;" ++
        \\
        \\    return s++;
        \\  }
        \\  public u(x: bigint) {
        \\
    ++ "    " ++ kw ++ " s: bigint = x;" ++
        \\
        \\    let y: bigint = s++;
        \\    y = this.h(--s);
        \\    if (-(s--) > 3n) {
        \\      assert(this.n === s++);
        \\    }
        \\    assert(y + s === this.n);
        \\  }
        \\}
        \\
    ;
}

fn expectRefused(comptime kw: []const u8, lines: []const u32) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const result = parse_ts.parseTs(arena.allocator(), source(kw), "P.runar.ts");
    try std.testing.expectEqual(lines.len, result.errors.len);
    for (lines) |line| {
        const prefix = try std.fmt.allocPrint(arena.allocator(), "P.runar.ts:{d}:", .{line});
        var hits: usize = 0;
        for (result.errors) |e| {
            if (std.mem.startsWith(u8, e, prefix) and std.mem.endsWith(u8, e, SENTENCE)) hits += 1;
        }
        try std.testing.expectEqual(@as(usize, 1), hits);
    }
}

test "F-0319: ++ / -- on a const local inside an expression is refused" {
    try expectRefused("const", &.{ 7, 11, 12, 13, 14 });
}

test "F-0319: the let twin is accepted" {
    try expectRefused("let", &.{});
}
