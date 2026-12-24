//! F-0467 (CL-BUG-405): a value of the wrong type written into, or passed to
//! addOutput for, a slot of a NESTED FixedArray state property is refused.
//!
//! The defect: the parsers record the leaf type of
//! `FixedArray<FixedArray<T, M>, N>` (`fixed_array_leaf`), but typecheck.zig
//! never used it at the two sites that need it. `collectStateSlots` typed
//! every nested slot `.unknown`, so addOutput's per-slot type check skipped
//! them, and the index-write arm only checked a single-level
//! `this.<prop>[i] = v` (a nested chain parses with `target = "unknown"`).
//! The audit probes NestOut and NestW compiled in this tier while the six
//! peers refuse them with the sentences below.
//!
//! What this proves: NestOut and NestW (TS surface) and the Solidity bare
//! spelling `g[0][1] = b` draw the peers' diagnostic from `typeCheck`; the
//! same shapes with bigint values draw none.
//! What it does NOT prove: nesting deeper than two levels (no leaf type is
//! recorded; still unchecked), or other surfaces' parsers beyond TS and Sol
//! (eight of the nine record `fixed_array_leaf`, D12 FE-F1; `parse_java.zig`
//! records neither the nested length nor the leaf, so a nested grid in a
//! `.runar.java` source stays unchecked: a residual, and the Java surface has
//! no working FixedArray spelling, see docs/formats/java.md). The 7-tier shape is
//! conformance/negatives/f0467-nested-fixedarray-leaf-type-parity.test.ts.

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");
const parse_sol = @import("../passes/parse_sol.zig");
const typecheck = @import("../passes/typecheck.zig");

const OUT_MSG = "addOutput() argument 2 (g__0__0) must be 'bigint', got 'ByteString'";
const WRITE_MSG = "type 'ByteString' is not assignable to type 'bigint'";

fn typeErrors(work: std.mem.Allocator, comptime ext: []const u8, src: []const u8) ![]const []const u8 {
    const r = if (comptime std.mem.eql(u8, ext, "sol"))
        parse_sol.parseSol(work, src, "T.runar.sol")
    else
        parse_ts.parseTs(work, src, "T.runar.ts");
    if (r.errors.len > 0) {
        for (r.errors) |e| std.debug.print("F-0467: parse error: {s}\n", .{e});
        return error.TestUnexpectedResult;
    }
    const res = try typecheck.typeCheck(work, r.contract.?);
    return res.errors;
}

fn countWith(errs: []const []const u8, msg: []const u8) usize {
    var n: usize = 0;
    for (errs) |e| {
        if (std.mem.indexOf(u8, e, msg) != null) n += 1;
    }
    return n;
}

fn tsGrid(work: std.mem.Allocator, body: []const u8) ![]const u8 {
    return tsGridOf(work, "bigint", "[[0n, 0n], [0n, 0n]]", body);
}

fn tsGridOf(work: std.mem.Allocator, leaf: []const u8, init: []const u8, body: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\import {{ StatefulSmartContract, assert, toByteString }} from 'runar-lang';
        \\import type {{ ByteString, FixedArray }} from 'runar-lang';
        \\class Nest extends StatefulSmartContract {{
        \\  g: FixedArray<FixedArray<{s}, 2>, 2> = {s};
        \\  constructor() {{ super(); }}
        \\  public set(b: ByteString, v: bigint) {{
        \\    {s}
        \\    assert(v > 0n);
        \\  }}
        \\}}
        \\
    , .{ leaf, init, body });
}

const BYTES_INIT = "[[toByteString('00'), toByteString('00')], [toByteString('00'), toByteString('00')]]";

fn solGrid(work: std.mem.Allocator, stmt: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\pragma runar ^0.1.0;
        \\contract Nest is StatefulSmartContract {{
        \\    bigint[2][2] g = [[0, 0], [0, 0]];
        \\    constructor() {{}}
        \\    function set(ByteString b, bigint v) public {{
        \\        {s}
        \\        this.addOutput(1000, v, 0, 0, 0);
        \\        require(v > 0);
        \\    }}
        \\}}
        \\
    , .{stmt});
}

test "F-0467: NestOut, a ByteString in a bigint nested addOutput slot, is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const errs = try typeErrors(work, "ts", try tsGrid(work, "this.addOutput(1000n, b, 0n, 0n, 0n);"));
    try std.testing.expectEqual(@as(usize, 1), countWith(errs, OUT_MSG));
}

test "F-0467: NestW, a ByteString written to a bigint nested element, is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const errs = try typeErrors(work, "ts", try tsGrid(work, "this.g[0][1] = b;\n    this.addOutput(1000n, v, 0n, 0n, 0n);"));
    try std.testing.expectEqual(@as(usize, 1), countWith(errs, WRITE_MSG));
    // The bare Solidity spelling resolves to the same property root.
    const sol_errs = try typeErrors(work, "sol", try solGrid(work, "g[0][1] = b;"));
    try std.testing.expectEqual(@as(usize, 1), countWith(sol_errs, WRITE_MSG));
}

test "F-0467 controls: bigint values in the same nested write and addOutput draw no type error" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const errs = try typeErrors(work, "ts", try tsGrid(work, "this.g[0][1] = v;\n    this.addOutput(1000n, v, 0n, 0n, 0n);"));
    try std.testing.expectEqual(@as(usize, 0), errs.len);
    const sol_errs = try typeErrors(work, "sol", try solGrid(work, "g[0][1] = v;"));
    try std.testing.expectEqual(@as(usize, 0), sol_errs.len);
}

// Review round 2: the rule follows the DECLARED leaf type. On a ByteString
// grid a bigint value is refused at both sites, with the peers' sentences,
// and ByteString values draw no error.
test "F-0467: a bigint in a ByteString nested grid is refused at the write and addOutput sites" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const w_errs = try typeErrors(work, "ts", try tsGridOf(work, "ByteString", BYTES_INIT, "this.g[0][1] = v;\n    this.addOutput(1000n, b, b, b, b);"));
    try std.testing.expectEqual(@as(usize, 1), countWith(w_errs, "type 'bigint' is not assignable to type 'ByteString'"));
    const o_errs = try typeErrors(work, "ts", try tsGridOf(work, "ByteString", BYTES_INIT, "this.addOutput(1000n, v, b, b, b);"));
    try std.testing.expectEqual(@as(usize, 1), countWith(o_errs, "addOutput() argument 2 (g__0__0) must be 'ByteString', got 'bigint'"));
    const ok = try typeErrors(work, "ts", try tsGridOf(work, "ByteString", BYTES_INIT, "this.g[0][1] = b;\n    this.addOutput(1000n, b, b, b, b);"));
    try std.testing.expectEqual(@as(usize, 0), ok.len);
}
