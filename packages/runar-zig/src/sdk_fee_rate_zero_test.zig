//! Fee rate 0 is a valid rate and a negative rate is refused, as in the
//! TypeScript SDK (user decision 2026-12-28).
//!
//! Test proves: 0 gives fee 0 in the estimators, both builders and deploy; a
//! negative rate is an error from both builders, deploy and a terminal call,
//! with nothing broadcast.
//! Test does not prove: that a miner accepts a transaction without a fee.

const std = @import("std");
const types = @import("sdk_types.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const contract_mod = @import("sdk_contract.zig");
const deploy_mod = @import("sdk_deploy.zig");
const call_mod = @import("sdk_call.zig");

const ARTIFACT =
    \\{"contractName":"Escrow","version":"1","compilerVersion":"1.0","script":"51","asm":"OP_1",
    \\"abi":{"constructor":{"params":[]},"methods":[{"name":"settle","params":[],"isPublic":true}]},
    \\"stateFields":[],"constructorSlots":[],"buildTimestamp":"2024-01-01"}
;
const PKH = "ff" ** 20;
const SCRIPT = "76a914" ++ PKH ++ "88ac";
const COIN = types.UTXO{ .txid = "ab" ** 32, .output_index = 0, .satoshis = 100_000, .script = SCRIPT };

test "fee rate 0 is used" {
    const allocator = std.testing.allocator;
    try std.testing.expectEqual(@as(i64, 0), deploy_mod.estimateDeployFee(1, 25, 0, 0, 0));
    try std.testing.expectEqual(@as(i64, 0), call_mod.estimateCallFee(1, &.{25}, 1, true, 0));

    var deployed = try deploy_mod.buildDeployTransaction(allocator, "51", &.{COIN}, 50_000, PKH, 0);
    defer deployed.deinit(allocator);
    // 50_000 = 50c3000000000000 as the change value: no fee is taken.
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, deployed.tx_hex, "50c3000000000000"));

    var called = try call_mod.buildCallTransaction(allocator, COIN, "51", "51", 60_000, PKH, &.{}, 0, null);
    defer called.deinit(allocator);
    // 40_000 = 409c000000000000
    try std.testing.expect(std.mem.indexOf(u8, called.tx_hex, "409c000000000000") != null);
}

test "a negative fee rate is refused by the builders" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidFeeRate, deploy_mod.buildDeployTransaction(allocator, "51", &.{COIN}, 50_000, PKH, -1));
    try std.testing.expectError(error.InvalidFeeRate, call_mod.buildCallTransaction(allocator, COIN, "51", "51", 60_000, PKH, &.{}, -1, null));
}

fn deployAt(fee_rate: i64) !usize {
    const allocator = std.testing.allocator;
    var artifact = try types.RunarArtifact.fromJson(allocator, ARTIFACT);
    defer artifact.deinit();
    var prov = provider_mod.MockProvider.init(allocator, "testnet");
    defer prov.deinit();
    prov.fee_rate = fee_rate;
    var signer = try signer_mod.LocalSigner.fromHex("00" ** 31 ++ "03");
    const address = try signer.signer().getAddress(allocator);
    defer allocator.free(address);
    try prov.addUtxo(address, COIN);
    var contract = try contract_mod.RunarContract.init(allocator, &artifact, &.{});
    defer contract.deinit();
    const txid = contract.deploy(prov.provider(), signer.signer(), .{ .satoshis = 100_000 }) catch |err| {
        try std.testing.expectEqual(@as(usize, 0), prov.getBroadcastedTxs().len);
        return err;
    };
    allocator.free(txid);
    return prov.getBroadcastedTxs().len;
}

test "deploy uses a provider rate of 0 and refuses a negative one" {
    try std.testing.expectEqual(@as(usize, 1), try deployAt(0));
    try std.testing.expectError(error.DeployFailed, deployAt(-1));
}

test "a terminal call refuses a negative fee rate" {
    const allocator = std.testing.allocator;
    var artifact = try types.RunarArtifact.fromJson(allocator, ARTIFACT);
    defer artifact.deinit();
    var prov = provider_mod.MockProvider.init(allocator, "testnet");
    defer prov.deinit();
    prov.fee_rate = -1;
    var signer = try signer_mod.LocalSigner.fromHex("00" ** 31 ++ "03");
    var contract = try contract_mod.RunarContract.fromUtxo(allocator, &artifact, .{
        .txid = "d0" ** 32,
        .output_index = 0,
        .satoshis = 60_000,
        .script = "51",
    });
    defer contract.deinit();
    const outputs = [_]types.ContractOutput{.{ .script = SCRIPT, .satoshis = 1 }};
    try std.testing.expectError(error.CallFailed, contract.prepareCall("settle", &.{}, prov.provider(), signer.signer(), .{ .terminal_outputs = &outputs }));
}
