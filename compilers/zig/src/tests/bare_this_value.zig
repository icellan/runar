//! A bare `this` used as a value has the type `<this>`, which nothing accepts.
//!
//! The type checker typed it unknown, which every check accepts, so
//! `this.count = this;` compiled to the script of `this.count = 0n;`. The other
//! six tiers refuse it.
//!
//! WHAT THESE TESTS PROVE: the type checker reports `<this>` for a `.runar.ts`
//! bare `this` used as a value, including a parameter-less helper's return, and
//! accepts an unused one.
//!
//! WHAT THEY DO NOT PROVE: the other surfaces or tiers (see
//! conformance/negatives/zig-bare-this-value-parity.test.ts).

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");
const typecheck = @import("../passes/typecheck.zig");

fn errorsNamingThis(comptime body: []const u8) !usize {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const source =
        \\import { StatefulSmartContract, abs } from 'runar-lang';
        \\class P extends StatefulSmartContract {
        \\  count: bigint;
        \\  constructor(count: bigint) { super(count); this.count = count; }
        \\  private bump(v: bigint): bigint { return v + 1n; }
        \\  private me() { return this; }
        \\  public go() {
        \\
    ++ body ++
        \\
        \\  }
        \\}
        \\
    ;
    const parsed = parse_ts.parseTs(arena.allocator(), source, "P.runar.ts");
    try std.testing.expectEqual(@as(usize, 0), parsed.errors.len);
    const result = try typecheck.typeCheck(arena.allocator(), parsed.contract.?);
    var n: usize = 0;
    for (result.errors) |e| {
        if (std.mem.indexOf(u8, e, "<this>") != null) n += 1;
    }
    try std.testing.expectEqual(n, result.errors.len);
    return n;
}

test "bare this: refused as a property value, an argument and a return" {
    try std.testing.expectEqual(@as(usize, 1), try errorsNamingThis("this.count = this;"));
    try std.testing.expectEqual(@as(usize, 1), try errorsNamingThis("this.count = this.bump(this);"));
    try std.testing.expectEqual(@as(usize, 1), try errorsNamingThis("this.count = abs(this);"));
    try std.testing.expectEqual(@as(usize, 1), try errorsNamingThis("this.count = this.me();"));
}

test "bare this: an unused one is accepted" {
    try std.testing.expectEqual(@as(usize, 0), try errorsNamingThis("const y = this; this; const a = [this]; const z = this.me();"));
}
