const std = @import("std");

const root = @import("../examples_test.zig");
const runar = @import("runar");
const FungibleTokenExample = @import("FungibleTokenExample.runar.zig").FungibleToken;
const pair = @import("pair_fixture.zig");

const contract_source = @embedFile("FungibleTokenExample.runar.zig");

test "compile-check FungibleTokenExample.runar.zig" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "FungibleTokenExample.runar.zig", .data = contract_source });

    const path = try std.fs.path.join(allocator, &.{ ".zig-cache", "tmp", tmp.sub_path[0..], "FungibleTokenExample.runar.zig" });
    defer allocator.free(path);
    try root.runar.compileCheckFile(allocator, path);
    try root.runar.compileCheckSource(allocator, contract_source, "FungibleTokenExample.runar.zig");
}

fn expectBytes(value: runar.OutputValue, expected: []const u8) !void {
    switch (value) {
        .bytes => |bytes| try std.testing.expectEqualSlices(u8, expected, bytes),
        else => return error.TestUnexpectedResult,
    }
}

fn expectBigint(value: runar.OutputValue, expected: i64) !void {
    switch (value) {
        .bigint => |bigint| try std.testing.expectEqual(expected, bigint),
        else => return error.TestUnexpectedResult,
    }
}

// The types of the mutable properties, in declaration order.
const STATE_TYPES = [_][]const u8{ "PubKey", "bigint", "bigint" };

fn expectContinuationOutput(
    output: runar.OutputSnapshot,
    prefix: []const u8,
    values: anytype,
    suffix: []const u8,
) !void {
    const expected_state = try runar.serializeTestStateValues(std.testing.allocator, &STATE_TYPES, values);
    defer std.testing.allocator.free(expected_state);
    const expected_continuation = try runar.wrapTestContinuationScript(std.testing.allocator, prefix, &STATE_TYPES, values, suffix);
    defer std.testing.allocator.free(expected_continuation);

    try std.testing.expectEqualSlices(u8, expected_state, output.stateScript);
    try std.testing.expectEqualSlices(u8, expected_continuation, output.continuationScript);
}

test "fungible token transfer records recipient and change outputs" {
    var runtime = runar.StatefulSmartContract.init(std.testing.allocator);
    defer runtime.deinit();
    runtime.setStateTypes(&STATE_TYPES);
    try runtime.setContinuationEnvelope("ft:", ":script");
    var token = FungibleTokenExample.init(runar.ALICE.pubKey, 40, 10, "token");
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));

    token.transfer(ctx, runar.signTestMessage(runar.ALICE), runar.BOB.pubKey, 30, 1);

    try std.testing.expectEqual(@as(usize, 2), ctx.outputs().len);
    try std.testing.expectEqual(@as(i64, 1), ctx.outputs()[0].satoshis);
    try expectBytes(ctx.outputs()[0].values[0], runar.BOB.pubKey);
    try expectBigint(ctx.outputs()[0].values[1], 30);
    try expectBigint(ctx.outputs()[0].values[2], 0);
    try expectContinuationOutput(ctx.outputs()[0], "ft:", .{ runar.BOB.pubKey, @as(i64, 30), @as(i64, 0) }, ":script");
    try expectBytes(ctx.outputs()[1].values[0], runar.ALICE.pubKey);
    try expectBigint(ctx.outputs()[1].values[1], 20);
    try expectBigint(ctx.outputs()[1].values[2], 0);
    try expectContinuationOutput(ctx.outputs()[1], "ft:", .{ runar.ALICE.pubKey, @as(i64, 20), @as(i64, 0) }, ":script");
}

test "fungible token send records a single full-balance output" {
    var runtime = runar.StatefulSmartContract.init(std.testing.allocator);
    defer runtime.deinit();
    runtime.setStateTypes(&STATE_TYPES);
    try runtime.setContinuationEnvelope("ft:", ":script");
    var token = FungibleTokenExample.init(runar.ALICE.pubKey, 25, 5, "token");
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));

    token.send(ctx, runar.signTestMessage(runar.ALICE), runar.BOB.pubKey, 1);

    try std.testing.expectEqual(@as(usize, 1), ctx.outputs().len);
    try expectBytes(ctx.outputs()[0].values[0], runar.BOB.pubKey);
    try expectBigint(ctx.outputs()[0].values[1], 30);
    try expectBigint(ctx.outputs()[0].values[2], 0);
    try expectContinuationOutput(ctx.outputs()[0], "ft:", .{ runar.BOB.pubKey, @as(i64, 30), @as(i64, 0) }, ":script");
}

test "fungible token merge preserves first-input ordering through the real contract" {
    var runtime = runar.StatefulSmartContract.init(std.testing.allocator);
    defer runtime.deinit();
    runtime.setStateTypes(&STATE_TYPES);
    try runtime.setContinuationEnvelope("ft:", ":script");
    var token = FungibleTokenExample.init(runar.ALICE.pubKey, 25, 5, "token");
    // A 255-byte companion locking script: 2-byte prologue, 204-byte code
    // body, then the 49-byte (owner, balance, mergeBalance) state tail.
    var companion_script = [_]u8{0x51} ** 255;
    companion_script[0] = 0x61;
    companion_script[1] = 0xab;
    @memcpy(companion_script[206..239], runar.ALICE.pubKey);
    std.mem.writeInt(i64, companion_script[239..247], 7, .little);
    std.mem.writeInt(i64, companion_script[247..255], 5, .little);

    // version, one empty-script input, output-count fd/fd00, output zero,
    // 252 zero-value empty-script outputs, locktime.  This is a complete
    // 253-output serialization, so the authenticated txid and CompactSize
    // offsets are exercised together.
    var companion_parent = [_]u8{0} ** 2587;
    std.mem.writeInt(i32, companion_parent[0..4], 2, .little);
    companion_parent[4] = 1;
    @memset(companion_parent[42..46], 0xff);
    companion_parent[46] = 0xfd;
    companion_parent[47] = 0xfd;
    companion_parent[48] = 0x00;
    std.mem.writeInt(i64, companion_parent[49..57], 1, .little);
    companion_parent[57] = 0xfd;
    companion_parent[58] = 0xff;
    companion_parent[59] = 0x00;
    @memcpy(companion_parent[60..315], companion_script[0..]);

    const first = [_]u8{'a'} ** 36;
    var second = [_]u8{0} ** 36;
    @memcpy(second[0..32], runar.hash256(companion_parent[0..]));
    const all_prevouts = first ++ second;
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{
        .hashPrevouts = runar.hash256(all_prevouts[0..]),
        .outpoint = first[0..],
        .scriptCode = companion_script[2..],
    }));

    token.merge(ctx, runar.signTestMessage(runar.ALICE), 12, all_prevouts[0..], companion_parent[0..], 1);

    try std.testing.expectEqual(@as(usize, 1), ctx.outputs().len);
    try expectBytes(ctx.outputs()[0].values[0], runar.ALICE.pubKey);
    try expectBigint(ctx.outputs()[0].values[1], 30);
    try expectBigint(ctx.outputs()[0].values[2], 12);
    try expectContinuationOutput(ctx.outputs()[0], "ft:", .{ runar.ALICE.pubKey, @as(i64, 30), @as(i64, 12) }, ":script");
}

test "fungible token merge dummy companion parent is refused" {
    try root.expectAssertFailure("token-ft-merge-dummy-parent");
}

test "fungible token rejects invalid transfers and prevout mismatches" {
    try root.expectAssertFailure("token-ft-transfer-too-much");
    try root.expectAssertFailure("token-ft-transfer-wrong-sig");
    try root.expectAssertFailure("token-ft-merge-prevouts-mismatch");
}

// F-1152: merge from BOTH input perspectives. The merge test above puts the
// spending input first in allPrevouts, so the `else` arm of the contract's final
// `if (myOutpoint == firstOutpoint)` never ran. The pair below is two
// independent token UTXOs with DISTINCT totals (30 and 70), each continuation
// script derived from its own state (see pair_fixture.zig); the first input's
// total must land in the primary slot and the second's in the secondary slot
// whichever input is spending.
fn expectPairMerge(
    me_primary: i64,
    me_merge: i64,
    other_primary: i64,
    other_merge: i64,
    me_first: bool,
    want_primary: i64,
    want_merge: i64,
) !void {
    var runtime = runar.StatefulSmartContract.init(std.testing.allocator);
    defer runtime.deinit();
    runtime.setStateTypes(&STATE_TYPES);
    try runtime.setContinuationEnvelope("ft:", ":script");
    var token = FungibleTokenExample.init(runar.ALICE.pubKey, me_primary, me_merge, "token");
    const p = pair.prepare(me_primary, me_merge, other_primary, other_merge, me_first, false);
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{
        .hashPrevouts = runar.hash256(p.all_prevouts[0..]),
        .outpoint = p.my_outpoint[0..],
        .scriptCode = p.my_script[2..],
    }));

    token.merge(ctx, runar.signTestMessage(runar.ALICE), p.other_total, p.all_prevouts[0..], p.other_parent[0..], 1);

    try std.testing.expectEqual(@as(usize, 1), ctx.outputs().len);
    try expectBytes(ctx.outputs()[0].values[0], runar.ALICE.pubKey);
    try expectBigint(ctx.outputs()[0].values[1], want_primary);
    try expectBigint(ctx.outputs()[0].values[2], want_merge);
}

test "fungible token merge yields the identical ordered tuple from the first and the second input" {
    // A = (30, 0) total 30, B = (50, 20) total 70. A first, B second.
    try expectPairMerge(30, 0, 50, 20, true, 30, 70);
    try expectPairMerge(50, 20, 30, 0, false, 30, 70);
}

test "fungible token merge swapped assignment yields the swapped, identical tuple" {
    // B first, A second.
    try expectPairMerge(50, 20, 30, 0, true, 70, 30);
    try expectPairMerge(30, 0, 50, 20, false, 70, 30);
}

// F-1154: identity mismatch, isolated. The accepted baseline is the pair merge
// above (independently derived scripts that differ only in the state tail); the
// probe is the same fixture with one byte of the companion's code body changed,
// and must die with the Runar assertion marker.
test "fungible token merge refuses a companion whose code body differs by one byte" {
    try expectPairMerge(30, 0, 50, 20, true, 30, 70);
    try root.expectAssertFailure("token-ft-merge-companion-code-differs");
}

// F-0848: balance conservation, isolated. The accepted baseline is the pair merge
// above; each probe is the same fixture with otherBalance off by one.
test "fungible token merge refuses an otherBalance that is off by one" {
    try expectPairMerge(30, 0, 50, 20, true, 30, 70);
    try root.expectAssertFailure("token-ft-merge-other-balance-high");
    try root.expectAssertFailure("token-ft-merge-other-balance-low");
}

// F-1156: owner authorization on every method. transfer's wrong-signature probe
// already exists above; send and merge get theirs here. Each is paired with the
// accepted in-process case that differs only in the signature (the send test
// above and the pair merge).
test "fungible token send and merge refuse a non-owner signature" {
    try expectPairMerge(30, 0, 50, 20, true, 30, 70);
    try root.expectAssertFailure("token-ft-send-wrong-sig");
    try root.expectAssertFailure("token-ft-merge-wrong-sig");
}

// F-1157: the funding guard `outputSatoshis >= 1` on every method. The accepted
// controls (outputSatoshis 1, checked by the transfer, send and pair-merge tests
// above) differ from these probes only in the funding, which is 0 here.
test "fungible token refuses zero output funding in transfer, send and merge" {
    try expectPairMerge(30, 0, 50, 20, true, 30, 70);
    try root.expectAssertFailure("token-ft-transfer-zero-satoshis");
    try root.expectAssertFailure("token-ft-send-zero-satoshis");
    try root.expectAssertFailure("token-ft-merge-zero-satoshis");
}
