//! F-0633 (CL-BUG-401): the SINGLE multi-output refusal names the
//! auto-injected state continuation, as the six other tiers do.
//!
//! The defect: sighash_validate.zig counted the auto-injected continuation in
//! the "binds N outputs" total but printed only "(0 addOutput + 1
//! addDataOutput)", where TS, Go, Rust, Python, Ruby and Java print
//! "(0 addOutput + 1 addDataOutput + state continuation)". Diagnostic text
//! only; the method was refused either way.
//!
//! What this proves: for the audit probe DataCont (a state write plus an
//! addDataOutput under SINGLE) the Zig sentence equals Go's byte for byte; for
//! an explicit addOutput + addDataOutput (no injected continuation) no suffix
//! is printed, as in the peers.
//! What it does NOT prove: the source location prefix (compared by the 7-tier
//! negative conformance/negatives/f0633-sighash-single-continuation-suffix-parity.test.ts
//! on the sentence only).

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");
const validate = @import("../passes/validate.zig");

const GO_MSG = "@sighash SINGLE|FORKID: SINGLE commits ONLY to the output at this input's index, but this method binds 2 outputs (0 addOutput + 1 addDataOutput + state continuation). Outputs beyond the same-index one are uncommitted and attacker-controllable. A SINGLE covenant must bind exactly one same-index output.";
const CTL_MSG = "@sighash SINGLE|FORKID: SINGLE commits ONLY to the output at this input's index, but this method binds 2 outputs (1 addOutput + 1 addDataOutput). Outputs beyond the same-index one are uncommitted and attacker-controllable. A SINGLE covenant must bind exactly one same-index output.";

fn src(work: std.mem.Allocator, write: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\import {{ StatefulSmartContract, assert }} from 'runar-lang';
        \\import type {{ ByteString }} from 'runar-lang';
        \\
        \\class DataCont extends StatefulSmartContract {{
        \\  count: bigint;
        \\  constructor(count: bigint) {{ super(count); this.count = count; }}
        \\  /** @sighash SINGLE|FORKID */
        \\  public bump(d: ByteString) {{
        \\    {s}
        \\    this.addDataOutput(0n, d);
        \\    assert(true);
        \\  }}
        \\}}
        \\
    , .{write});
}

fn exactErrors(work: std.mem.Allocator, source: []const u8, msg: []const u8) !usize {
    const r = parse_ts.parseTs(work, source, "DataCont.runar.ts");
    if (r.errors.len > 0) {
        for (r.errors) |e| std.debug.print("F-0633: parse error: {s}\n", .{e});
        return error.TestUnexpectedResult;
    }
    const res = try validate.validate(work, r.contract.?);
    var n: usize = 0;
    for (res.errors) |d| {
        if (std.mem.eql(u8, d.message, msg)) n += 1;
    }
    return n;
}

test "F-0633: DataCont's SINGLE refusal names the state continuation, byte for byte as Go" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    try std.testing.expectEqual(@as(usize, 1), try exactErrors(work, try src(work, "this.count = this.count + 1n;"), GO_MSG));
}

test "F-0633 control: an explicit addOutput + addDataOutput prints no continuation suffix" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    try std.testing.expectEqual(@as(usize, 1), try exactErrors(work, try src(work, "this.addOutput(1000n, this.count + 1n);"), CTL_MSG));
}
