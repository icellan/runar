//! F-0634 (CL-BUG-402): a property typed as a NESTED FixedArray of
//! SigHashPreimage is refused with the D9 sentence, as in the six other tiers.
//!
//! The defect: validate.zig's `holdsSigHashPreimage` checked only
//! `fixed_array_element`, which for `FixedArray<FixedArray<T, M>, N>` is
//! `.fixed_array`; the leaf `T` lives in `fixed_array_leaf` and was never
//! read. The audit probe NestPre2 (a 2x2 grid of preimages with a literal
//! initializer) compiled in Zig to `519c` while the six peers print "property
//! 'p' cannot hold a SigHashPreimage".
//!
//! What this proves: `validate` of NestPre2.runar.ts returns
//! PREIMAGE_PROPERTY_FMT for 'p'; the same grid of bigint draws no such error.
//! What it does NOT prove: three or more nesting levels (the parsers record
//! no leaf there, and the Zig tier's FixedArray expansion handles two levels
//! only; a 3-level grid of preimages still compiles in Zig: residual), or the
//! other surfaces. The 7-tier shape is
//! conformance/negatives/f0634-nested-fixedarray-preimage-property-parity.test.ts.

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");
const validate = @import("../passes/validate.zig");

fn preimageErrors(work: std.mem.Allocator, leaf: []const u8, init: []const u8) !usize {
    const src = try std.fmt.allocPrint(work,
        \\import {{ SmartContract, assert, toByteString }} from 'runar-lang';
        \\import type {{ FixedArray, SigHashPreimage }} from 'runar-lang';
        \\
        \\class NestPre2 extends SmartContract {{
        \\  readonly p: FixedArray<FixedArray<{s}, 2>, 2> = {s};
        \\  constructor() {{ super(); }}
        \\  public unlock(a: bigint) {{ assert(a === 1n); }}
        \\}}
        \\
    , .{ leaf, init });
    const r = parse_ts.parseTs(work, src, "NestPre2.runar.ts");
    if (r.errors.len > 0) {
        for (r.errors) |e| std.debug.print("F-0634: parse error: {s}\n", .{e});
        return error.TestUnexpectedResult;
    }
    const want = try std.fmt.allocPrint(work, validate.PREIMAGE_PROPERTY_FMT, .{"p"});
    const res = try validate.validate(work, r.contract.?);
    var n: usize = 0;
    for (res.errors) |d| {
        if (std.mem.eql(u8, d.message, want)) n += 1;
    }
    return n;
}

test "F-0634: NestPre2, a nested FixedArray of SigHashPreimage, is refused with the D9 sentence" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const init = "[[toByteString('00'), toByteString('00')], [toByteString('00'), toByteString('00')]]";
    try std.testing.expectEqual(@as(usize, 1), try preimageErrors(work, "SigHashPreimage", init));
}

test "F-0634 control: the same grid of bigint draws no preimage error" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    try std.testing.expectEqual(@as(usize, 0), try preimageErrors(work, "bigint", "[[0n, 0n], [0n, 0n]]"));
}
