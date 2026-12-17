//! F-0636 (CL-BUG-407): a public method that ends with a call to a METHOD
//! named `assert` (`this.assert(...)`) does not end with the built-in
//! assert() and is refused by validate.zig, as in the six other tiers.
//!
//! The defect: `isAssertCall` accepted any method call named `assert`, so the
//! audit probe ThisAssert (a private `assert(c: boolean): boolean` helper and
//! `public unlock(a) { this.assert(a === this.k); }`) passed validation and
//! was refused only during ANF lowering (`ANFLowerFailed`), while ts, go,
//! rust, python, ruby and java print "public method 'unlock' must end with an
//! assert() call" from their validators.
//!
//! What this proves: `validate` of ThisAssert.runar.ts reports "public method
//! must end with an assert() call"; the same method ending with the bare
//! built-in `assert(...)` draws no such error.
//! What it does NOT prove: the exact peer wording (Zig's sentence has no
//! method name); a method named `assert` is not itself refused (the peers do
//! not refuse it either). The 7-tier shape is
//! conformance/negatives/f0636-method-named-assert-parity.test.ts.

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");
const validate = @import("../passes/validate.zig");

const MSG = "public method must end with an assert() call";

fn endErrors(work: std.mem.Allocator, last: []const u8) !usize {
    const src = try std.fmt.allocPrint(work,
        \\import {{ SmartContract, assert }} from 'runar-lang';
        \\
        \\class ThisAssert extends SmartContract {{
        \\  readonly k: bigint;
        \\  constructor(k: bigint) {{ super(k); this.k = k; }}
        \\  private assert(c: boolean): boolean {{ return c; }}
        \\  public unlock(a: bigint) {{ {s} }}
        \\}}
        \\
    , .{last});
    const r = parse_ts.parseTs(work, src, "ThisAssert.runar.ts");
    if (r.errors.len > 0) {
        for (r.errors) |e| std.debug.print("F-0636: parse error: {s}\n", .{e});
        return error.TestUnexpectedResult;
    }
    const res = try validate.validate(work, r.contract.?);
    var n: usize = 0;
    for (res.errors) |d| {
        if (std.mem.eql(u8, d.message, MSG)) n += 1;
    }
    return n;
}

test "F-0636: ThisAssert, a public method ending with this.assert(...), is refused by validate" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqual(@as(usize, 1), try endErrors(arena.allocator(), "this.assert(a === this.k);"));
}

test "F-0636 control: the same method ending with the built-in assert(...) passes the rule" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqual(@as(usize, 0), try endErrors(arena.allocator(), "assert(this.assert(a === this.k));"));
}
