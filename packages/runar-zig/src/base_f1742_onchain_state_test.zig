//! F-1742: the native `StatefulSmartContract` wrote its state in a layout of
//! its own, so its continuation scripts and `hashOutputs` never matched a
//! deployed contract.
//!
//! Proves: the state bytes are those of the SDK codec, checked against bytes
//! written by hand; with the code part as envelope, the continuation script is
//! the locking script `RunarContract` builds for the same state; and byte
//! values without declared types are refused, not guessed.
//! Does NOT prove: that a node accepts such a continuation, or anything about
//! the hidden `_spentOutpointHash` field (D25), which the native runtime does
//! not add.

const std = @import("std");
const bsvz = @import("bsvz");
const frontend = @import("runar_frontend");
const root = @import("root.zig");
const types = @import("sdk_types.zig");
const contract_mod = @import("sdk_contract.zig");

const TYPES = [_][]const u8{ "bigint", "bigint", "boolean", "PubKey", "ByteString", "ByteString" };
const PUB_KEY = [_]u8{0x02} ** 33;
const VALUES = .{ @as(i64, 300), @as(i64, -2), true, @as([]const u8, &PUB_KEY), "abc", "" };
const STATE = "\x2c\x01\x00\x00\x00\x00\x00\x00" ++ "\x02\x00\x00\x00\x00\x00\x00\x80" ++
    "\x01" ++ PUB_KEY ++ "\x03abc" ++ "\x00";

test "F-1742: native state bytes are the on-chain encoding" {
    const a = std.testing.allocator;
    var runtime = root.StatefulSmartContract.init(a);
    defer runtime.deinit();
    runtime.setStateTypes(&TYPES);
    try runtime.addOutput(1, VALUES);
    try std.testing.expectEqualSlices(u8, STATE, runtime.outputs()[0].stateScript);
    try runtime.setCurrentStateValues(VALUES);
    try std.testing.expectEqualSlices(u8, STATE, runtime.getStateScript());
    const helper = try root.serializeTestStateValues(a, &TYPES, VALUES);
    defer a.free(helper);
    try std.testing.expectEqualSlices(u8, STATE, helper);
}

test "F-1742: a native continuation is the locking script of the contract" {
    const a = std.testing.allocator;
    const source =
        \\import { StatefulSmartContract, assert } from 'runar-lang';
        \\import type { PubKey, ByteString } from 'runar-lang';
        \\class Mixed extends StatefulSmartContract {
        \\  count: bigint; flag: boolean; owner: PubKey; memo: ByteString;
        \\  constructor(count: bigint, flag: boolean, owner: PubKey, memo: ByteString) {
        \\    super(count, flag, owner, memo);
        \\    this.count = count; this.flag = flag; this.owner = owner; this.memo = memo;
        \\  }
        \\  public set(count: bigint, flag: boolean, owner: PubKey, memo: ByteString) {
        \\    this.addOutput(1000n, count, flag, owner, memo);
        \\  }
        \\}
    ;
    var compiled = try frontend.compileSource(a, source, "Mixed.runar.ts");
    defer compiled.deinit(a);
    var artifact = try types.RunarArtifact.fromJson(a, compiled.artifact_json.?);
    defer artifact.deinit();
    var contract = try contract_mod.RunarContract.init(a, &artifact, &.{
        .{ .int = -5 }, .{ .boolean = true }, .{ .bytes = "02" ** 33 }, .{ .bytes = "616263" },
    });
    defer contract.deinit();
    const want_hex = try contract.getLockingScript();
    defer a.free(want_hex);
    const want = try bsvz.primitives.hex.decode(a, want_hex);
    defer a.free(want);

    // The state section: 8 + 1 + 33 + 4 bytes. Before it, the code part and OP_RETURN.
    const prefix = want[0 .. want.len - 46];
    try std.testing.expectEqual(@as(u8, 0x6a), prefix[prefix.len - 1]);

    // The types as the artifact lists them.
    var state_types: [4][]const u8 = undefined;
    try std.testing.expectEqual(state_types.len, artifact.state_fields.len);
    for (&state_types, artifact.state_fields) |*t, f| t.* = f.type_name;

    var runtime = root.StatefulSmartContract.init(a);
    defer runtime.deinit();
    runtime.setStateTypes(&state_types);
    try runtime.setContinuationEnvelope(prefix, "");
    try runtime.addOutput(1000, .{ @as(i64, -5), true, &PUB_KEY, "abc" });
    try std.testing.expectEqualSlices(u8, want, runtime.outputs()[0].continuationScript);

    const got_hash = try runtime.hashOutputs();
    defer a.free(got_hash);
    const len = [_]u8{ 0xfd, @truncate(want.len), @truncate(want.len >> 8) };
    const output = try std.mem.concat(a, u8, &.{ "\xe8\x03\x00\x00\x00\x00\x00\x00", if (want.len < 0xfd) len[1..2] else &len, want });
    defer a.free(output);
    try std.testing.expectEqualSlices(u8, &bsvz.crypto.hash.hash256(output).bytes, got_hash);
}

test "F-1742: byte state without declared types is refused where its bytes are needed" {
    const a = std.testing.allocator;
    var runtime = root.StatefulSmartContract.init(a);
    defer runtime.deinit();

    // Numbers and booleans have one encoding each.
    try runtime.addOutput(1, .{ @as(i64, 300), true });
    try std.testing.expectEqualSlices(u8, STATE[0..8] ++ "\x01", runtime.outputs()[0].stateScript);

    // 33 bytes may be a PubKey or a ByteString. The values are still recorded.
    try runtime.addOutput(1, .{@as([]const u8, &PUB_KEY)});
    try std.testing.expectEqualSlices(u8, &PUB_KEY, runtime.outputs()[1].values[0].bytes);
    try std.testing.expectEqual(@as(usize, 0), runtime.outputs()[1].stateScript.len);
    try std.testing.expectEqual(@as(usize, 0), runtime.outputs()[1].continuationScript.len);
    try std.testing.expectError(error.StateTypesNotSet, runtime.hashOutputs());
    try std.testing.expectError(error.StateTypesNotSet, runtime.setCurrentStateValues(.{"abc"}));
}

test "F-1742: values that do not fit the declared types are refused" {
    var runtime = root.StatefulSmartContract.init(std.testing.allocator);
    defer runtime.deinit();
    runtime.setStateTypes(&.{ "PubKey", "bigint" });
    const key: []const u8 = &PUB_KEY;
    try std.testing.expectError(error.StateValueMismatch, runtime.addOutput(1, .{key})); // one too few
    try std.testing.expectError(error.StateValueMismatch, runtime.addOutput(1, .{ key[1..], 7 })); // 32 bytes
    try std.testing.expectError(error.StateValueMismatch, runtime.addOutput(1, .{ 7, key })); // wrong order
    try std.testing.expectError(error.StateValueMismatch, runtime.addOutput(1, .{ key, std.math.minInt(i64) })); // no 8-byte form
    try std.testing.expectEqual(@as(usize, 0), runtime.outputs().len);
    // A number is not a ByteString, and an unknown name has no encoding.
    for ([_][]const u8{ "ByteString", "Pubkey", "FixedArray<bigint, 1>" }) |t| {
        const one = [_][]const u8{t};
        runtime.setStateTypes(&one);
        try std.testing.expectError(error.StateValueMismatch, runtime.addOutput(1, .{7}));
    }
    runtime.setStateTypes(&.{"Pubkey"});
    try std.testing.expectError(error.StateValueMismatch, runtime.addOutput(1, .{key}));
}
