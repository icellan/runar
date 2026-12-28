//! F-0071: a terminal call with `terminal_outputs` has no change output, so
//! every satoshi the outputs do not take is miner fee. The SDK refuses a fee
//! above max(50_000, 10 x estimate) unless the caller sets `allow_high_fee`. All
//! seven SDKs use the same rule; the numbers below appear in the test of each tier.

const std = @import("std");
const types = @import("sdk_types.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const contract_mod = @import("sdk_contract.zig");
const errors_mod = @import("sdk_errors.zig");

const ARTIFACT =
    \\{"contractName":"Escrow","version":"1","compilerVersion":"1.0","script":"51","asm":"OP_1",
    \\"abi":{"constructor":{"params":[]},"methods":[{"name":"settle","params":[],"isPublic":true}]},
    \\"stateFields":[],"constructorSlots":[],"buildTimestamp":"2024-01-01"}
;
const SMALL = "76a914" ++ "bb" ** 20 ++ "88ac";
/// One 60,000-byte output: 60,062 bytes in total, so 6,007 sats at 100 sat/KB.
const BIG = "6a" ++ "00" ** 59_999;

fn coin(txid: []const u8, index: i32, satoshis: i64) types.UTXO {
    return .{ .txid = txid, .output_index = index, .satoshis = satoshis, .script = SMALL };
}

fn check(refused: bool, contract_sats: i64, script: []const u8, payout: i64, fee_rate: i64, extra: types.CallOptions) !void {
    const allocator = std.testing.allocator;
    var artifact = try types.RunarArtifact.fromJson(allocator, ARTIFACT);
    defer artifact.deinit();
    var prov = provider_mod.MockProvider.init(allocator, "testnet");
    defer prov.deinit();
    prov.fee_rate = fee_rate;
    var signer = try signer_mod.LocalSigner.fromHex("00" ** 31 ++ "03");
    var contract = try contract_mod.RunarContract.fromUtxo(allocator, &artifact, .{
        .txid = "d0" ** 32,
        .output_index = 0,
        .satoshis = contract_sats,
        .script = "51",
    });
    defer contract.deinit();
    const outputs = [_]types.ContractOutput{.{ .script = script, .satoshis = payout }};
    var opts = extra;
    opts.terminal_outputs = &outputs;
    if (refused) {
        try std.testing.expectError(error.TerminalFeeTooHigh, contract.prepareCall("settle", &.{}, prov.provider(), signer.signer(), opts));
        try std.testing.expectError(error.TerminalFeeTooHigh, contract.call("settle", &.{}, prov.provider(), signer.signer(), opts));
        const rec = errors_mod.last_terminal_fee_error.?;
        try std.testing.expect(rec.fee_satoshis > rec.limit_satoshis);
        try std.testing.expectEqual(@as(usize, 0), prov.getBroadcastedTxs().len);
        return;
    }
    var prepared = try contract.prepareCall("settle", &.{}, prov.provider(), signer.signer(), opts);
    defer prepared.deinit(allocator);
    try std.testing.expect(std.mem.indexOf(u8, prepared.tx_hex, script) != null);
}

test "F-0071: a terminal call may pay up to 50,000 sats as fee" {
    try check(false, 51_000, SMALL, 1_000, 100, .{});
    try check(true, 51_001, SMALL, 1_000, 100, .{});
    try check(false, 50_000, SMALL, 50_000, 100, .{ .fee_utxo = coin("fe" ** 32, 0, 50_000) });
    try check(true, 50_000, SMALL, 50_000, 100, .{ .fee_utxo = coin("fe" ** 32, 0, 50_001) });
    const used = [_]types.UTXO{coin("fd" ** 32, 0, 20_000)};
    try check(false, 50_000, SMALL, 77_000, 100, .{ .funding_utxos = &used, .fee_utxo = coin("fe" ** 32, 0, 7_000) });
    const surplus = [_]types.UTXO{ coin("fd" ** 32, 0, 20_000), coin("fd" ** 32, 1, 7_000) };
    try check(true, 50_000, SMALL, 1, 100, .{ .funding_utxos = &surplus });
}

test "F-0071: above the floor, a terminal call may pay 10 times the estimate" {
    for ([_]i64{ 100, 0, 1 }) |rate| {
        try check(false, 60_071, BIG, 1, rate, .{});
        try check(true, 60_072, BIG, 1, rate, .{});
    }
    try check(false, 300_311, BIG, 1, 500, .{});
    try check(true, 300_312, BIG, 1, 500, .{});
}

test "F-0071: allow_high_fee and dust-sized calls are accepted" {
    try check(false, 5_000_000, SMALL, 1_000, 100, .{ .allow_high_fee = true });
    try check(false, 1, SMALL, 1, 100, .{});
    try check(false, 1, SMALL, 1, 100, .{ .fee_utxo = coin("fe" ** 32, 0, 20) });
}

test "F-0071: a stateful terminal call is refused too" {
    const allocator = std.testing.allocator;
    const raw = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "../../conformance/sdk-call/stateful-merge-prepared.json", allocator, .limited(8 * 1024 * 1024));
    defer allocator.free(raw);
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
    defer parsed.deinit();
    const v = parsed.value.object;
    const artifact_json = try std.json.Stringify.valueAlloc(allocator, v.get("artifact").?, .{});
    defer allocator.free(artifact_json);
    var artifact = try types.RunarArtifact.fromJson(allocator, artifact_json);
    defer artifact.deinit();
    var prov = provider_mod.MockProvider.init(allocator, "testnet");
    defer prov.deinit();
    var signer = try signer_mod.LocalSigner.fromHex(v.get("privKeyHex").?.string);
    const cu = v.get("contractUtxo").?.object;
    const satoshis = cu.get("satoshis").?.integer;
    var contract = try contract_mod.RunarContract.fromUtxo(allocator, &artifact, .{
        .txid = cu.get("txid").?.string,
        .output_index = @intCast(cu.get("outputIndex").?.integer),
        .satoshis = satoshis,
        .script = cu.get("script").?.string,
    });
    defer contract.deinit();

    const args = [_]types.StateValue{.{ .int = 0 }};
    const outputs = [_]types.ContractOutput{.{ .script = SMALL, .satoshis = satoshis }};
    var opts: types.CallOptions = .{ .terminal_outputs = &outputs, .fee_utxo = coin("fe" ** 32, 0, 1_000_000) };
    try std.testing.expectError(error.TerminalFeeTooHigh, contract.prepareCall("increment", &args, prov.provider(), signer.signer(), opts));
    try std.testing.expectError(error.TerminalFeeTooHigh, contract.call("increment", &args, prov.provider(), signer.signer(), opts));
    try std.testing.expectEqual(@as(usize, 0), prov.getBroadcastedTxs().len);
    opts.fee_utxo = coin("fe" ** 32, 0, 1_000);
    var prepared = try contract.prepareCall("increment", &args, prov.provider(), signer.signer(), opts);
    prepared.deinit(allocator);
}
