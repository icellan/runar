//! F-1770: a stack lowerer keeps several hand-written copies of the fixed-width
//! table: the state reader, the pinned state-section length, the two state
//! writers, and the constructor-slot growth. If one drifts, a contract deploys and
//! its funds lock. This compiles one contract per fixed-width type and reads the
//! width each copy put in the script, so a drift in any copy fails here.
//!
//! Byte patterns, where <n> is the minimal push of n, and rest is the state after `v`:
//!   reader        OP_SIZE <w+rest> OP_SUB OP_SPLIT OP_NIP <w> OP_SPLIT
//!   state length  OP_SIZE <1+w+rest> OP_NUMEQUALVERIFY
//!   writer        <w> OP_NUM2BIN (numeric), or OP_SIZE <w> OP_NUMEQUALVERIFY
//!   slot growth   OP_DUP <4-byte code-part length> OP_BIN2NUM OP_NUMEQUAL
//!                 OP_VERIFY; the length exceeds the template by the push header
//!                 plus w minus the one-byte placeholder
//!
//! Does not prove: that the script runs on chain, that other tiers agree (the
//! conformance suite does that), or anything about the push-data framed types
//! (ByteString, Sig, SigHashPreimage), which have no fixed width.

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

const STATE =
    \\import { StatefulSmartContract } from 'runar-lang';
    \\class WidthTie extends StatefulSmartContract {
    \\  v: @T;
    \\  tail: bigint;
    \\  constructor(v: @T, tail: bigint) { super(v, tail); this.v = v; this.tail = tail; }
    \\  public update(next: @T) { this.v = next;@O }
    \\}
;

const SLOT =
    \\import { StatefulSmartContract, assert } from 'runar-lang';
    \\class WidthTieSlot extends StatefulSmartContract {
    \\  readonly k: @T;
    \\  note: ByteString;
    \\  constructor(k: @T, note: ByteString) { super(k, note); this.k = k; this.note = note; }
    \\  public update(next: @T, note: ByteString) { assert(this.k === next); this.note = note; }
    \\}
;

const ADD_OUTPUT = " this.addOutput(1000n, next, this.tail);";

/// `raw`: a raw byte type, else a script number.
const Case = struct { typ: []const u8, width: u32, raw: bool };
const CASES = [_]Case{
    .{ .typ = "bigint", .width = 8, .raw = false },
    .{ .typ = "RabinSig", .width = 8, .raw = false },
    .{ .typ = "RabinPubKey", .width = 8, .raw = false },
    .{ .typ = "boolean", .width = 1, .raw = false },
    .{ .typ = "PubKey", .width = 33, .raw = true },
    .{ .typ = "Addr", .width = 20, .raw = true },
    .{ .typ = "Ripemd160", .width = 20, .raw = true },
    .{ .typ = "Sha256", .width = 32, .raw = true },
    .{ .typ = "Point", .width = 64, .raw = true },
    .{ .typ = "P256Point", .width = 64, .raw = true },
    .{ .typ = "P384Point", .width = 96, .raw = true },
};

fn hexOf(a: std.mem.Allocator, source: []const u8, typ: []const u8, extra: []const u8) ![]const u8 {
    const typed = try std.mem.replaceOwned(u8, a, source, "@T", typ);
    const src = try std.mem.replaceOwned(u8, a, typed, "@O", extra);
    return compiler_api.compileSourceToHex(a, src, "WidthTie.runar.ts");
}

fn push(a: std.mem.Allocator, n: u32) ![]const u8 {
    if (n <= 16) return std.fmt.allocPrint(a, "{x:0>2}", .{0x50 + n});
    if (n > 127) return std.fmt.allocPrint(a, "02{x:0>2}00", .{n});
    return std.fmt.allocPrint(a, "01{x:0>2}", .{n});
}

fn count(hex: []const u8, needle: []const u8) usize {
    return std.mem.count(u8, hex, needle);
}

/// The length pinned by OP_DUP PUSH4 <le32> OP_BIN2NUM OP_NUMEQUAL OP_VERIFY.
fn pinnedLength(hex: []const u8) !usize {
    var from: usize = 0;
    while (std.mem.indexOfPos(u8, hex, from, "7604")) |i| : (from = i + 1) {
        if (i + 18 > hex.len) break;
        if (!std.mem.eql(u8, hex[i + 12 .. i + 18], "819c69")) continue;
        const be = try std.fmt.parseInt(u32, hex[i + 4 .. i + 12], 16);
        return @byteSwap(be);
    }
    return error.NoCodePartLengthPin;
}

test "F-1770: every fixed-width table of the stack lowerer agrees" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    for (CASES) |c| {
        errdefer std.debug.print("F-1770: failing type {s}\n", .{c.typ});
        const w = try push(a, c.width);
        for ([_][]const u8{ "", ADD_OUTPUT }) |extra| {
            // The state after `v` is `tail` and, in the mutate-only contract, the 32-byte _spentOutpointHash.
            const rest: u32 = if (extra.len == 0) 8 + 32 else 8;
            const hex = try hexOf(a, STATE, c.typ, extra);
            const reader = try std.fmt.allocPrint(a, "82{s}947f77{s}7f", .{ try push(a, c.width + rest), w });
            // The control has every other occurrence of these patterns and none for `v`.
            // (OP_SIZE 40 .. 32 OP_SPLIT also slices hashOutputs out of the preimage, so a
            // plain `at least one` would miss a drifted Sha256 reader.)
            const other = if (std.mem.eql(u8, c.typ, "PubKey")) "Addr" else "PubKey";
            const control = try hexOf(a, STATE, other, extra);
            try std.testing.expectEqual(count(control, reader) + 1, count(hex, reader));
            const pin = try std.fmt.allocPrint(a, "82{s}9d", .{try push(a, 1 + c.width + rest)});
            try std.testing.expectEqual(@as(usize, 1), count(hex, pin));
            if (c.raw) {
                // One check at method entry, one in the writer.
                const check = try std.fmt.allocPrint(a, "82{s}9d", .{w});
                try std.testing.expectEqual(count(control, check) + 2, count(hex, check));
            } else {
                const word = try std.fmt.allocPrint(a, "{s}80", .{w});
                try std.testing.expectEqual(count(control, word) + 1, count(hex, word));
            }
        }

        const hex = try hexOf(a, SLOT, c.typ, "");
        const header: usize = if (c.width <= 75) 1 else 2;
        const growth: usize = if (c.raw) header + c.width - 1 else 0;
        try std.testing.expectEqual(hex.len / 2 + growth, try pinnedLength(hex));
    }
}
