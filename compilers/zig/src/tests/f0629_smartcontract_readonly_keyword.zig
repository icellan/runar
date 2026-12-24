//! F-0629 (CL-BUG-394, gaphunt-005): a SmartContract property declared
//! without `readonly` (.runar.ts) or without `immutable` (.runar.sol) is
//! refused by validate.zig.
//!
//! The defect: parse_ts.zig and parse_sol.zig set `readonly = true` on every
//! property of a SmartContract (parse_sol.zig also of an UnsafeSmartContract),
//! whatever the source said, so validate.zig's "property in SmartContract must
//! be declared readonly" rule could never fire on those two surfaces. The
//! audit probes (`x: bigint;` in .ts, `bigint x = 6;` in .sol) compiled in Zig
//! (`009c`, `569c`) while the six other tiers refuse them.
//!
//! What this proves: on both surfaces the parser now records the keyword
//! verbatim and `validate` reports the rule for the probe sources; the same
//! sources with the keyword draw no such error.
//! What it does NOT prove: the other seven Zig surfaces (their readonly
//! derivation is unchanged and not covered here). The 7-tier shape is
//! conformance/negatives/f0629-smartcontract-readonly-keyword-parity.test.ts.

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");
const parse_sol = @import("../passes/parse_sol.zig");
const validate = @import("../passes/validate.zig");

const MSG = "property in SmartContract must be declared readonly";

fn readonlyErrors(work: std.mem.Allocator, comptime ext: []const u8, src: []const u8) !usize {
    const r = if (comptime std.mem.eql(u8, ext, "sol"))
        parse_sol.parseSol(work, src, "Mut1.runar.sol")
    else
        parse_ts.parseTs(work, src, "Mut1.runar.ts");
    if (r.errors.len > 0) {
        for (r.errors) |e| std.debug.print("F-0629: parse error: {s}\n", .{e});
        return error.TestUnexpectedResult;
    }
    const res = try validate.validate(work, r.contract.?);
    var n: usize = 0;
    for (res.errors) |e| {
        if (std.mem.indexOf(u8, e.message, MSG) != null) n += 1;
    }
    return n;
}

fn tsSrc(work: std.mem.Allocator, modifier: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\import {{ SmartContract, assert }} from 'runar-lang';
        \\class Mut1 extends SmartContract {{
        \\  {s}x: bigint;
        \\  constructor(x: bigint) {{ super(x); this.x = x; }}
        \\  public unlock(a: bigint) {{ assert(a === this.x); }}
        \\}}
        \\
    , .{modifier});
}

fn solSrc(work: std.mem.Allocator, modifier: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\pragma runar ^0.1.0;
        \\contract Mut1 is SmartContract {{
        \\    bigint {s}x = 6;
        \\    function unlock(bigint a) public {{ require(a == x); }}
        \\}}
        \\
    , .{modifier});
}

test "F-0629: a .runar.ts SmartContract property without readonly is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    try std.testing.expectEqual(@as(usize, 1), try readonlyErrors(work, "ts", try tsSrc(work, "")));
}

test "F-0629: a .runar.sol SmartContract property without immutable is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    try std.testing.expectEqual(@as(usize, 1), try readonlyErrors(work, "sol", try solSrc(work, "")));
}

test "F-0629 controls: the same properties with readonly / immutable draw no error" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    try std.testing.expectEqual(@as(usize, 0), try readonlyErrors(work, "ts", try tsSrc(work, "readonly ")));
    try std.testing.expectEqual(@as(usize, 0), try readonlyErrors(work, "sol", try solSrc(work, "immutable ")));
}
