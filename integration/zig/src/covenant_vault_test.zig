const std = @import("std");
const runar = @import("runar");
const helpers = @import("helpers.zig");
const compile = @import("compile.zig");

test "CovenantVault_Compile" {
    const allocator = std.testing.allocator;

    var artifact = try compile.compileContract(allocator, "examples/zig/covenant-vault/CovenantVault.runar.zig");
    defer artifact.deinit();

    try std.testing.expectEqualStrings("CovenantVault", artifact.contract_name);
    try std.testing.expect(!artifact.isStateful());
    std.log.info("CovenantVault compiled: {d} bytes", .{artifact.script.len / 2});
}

test "CovenantVault_Deploy" {
    const allocator = std.testing.allocator;

    helpers.requireNodeAvailable(allocator);

    var artifact = try compile.compileContract(allocator, "examples/zig/covenant-vault/CovenantVault.runar.zig");
    defer artifact.deinit();

    var owner = try helpers.newWallet(allocator);
    defer owner.deinit();
    var recipient = try helpers.newWallet(allocator);
    defer recipient.deinit();

    const owner_pk = try owner.pubKeyHex(allocator);
    defer allocator.free(owner_pk);
    const recipient_pkh = try recipient.pubKeyHashHex(allocator);
    defer allocator.free(recipient_pkh);

    // Constructor params: owner (PubKey), recipient (PubKeyHash), minAmount
    var contract = try runar.RunarContract.init(allocator, &artifact, &[_]runar.StateValue{
        .{ .bytes = owner_pk },
        .{ .bytes = recipient_pkh },
        .{ .int = 1000 },
    });
    defer contract.deinit();

    var funder = try helpers.newWallet(allocator);
    defer funder.deinit();
    const fund_txid = try helpers.fundWallet(allocator, &funder, 1.0);
    defer allocator.free(fund_txid);

    var rpc_provider = helpers.RPCProvider.init(allocator);
    var local_signer = try funder.localSigner();

    const deploy_txid = try contract.deploy(rpc_provider.provider(), local_signer.signer(), .{ .satoshis = 5000 });
    defer allocator.free(deploy_txid);

    try std.testing.expectEqual(@as(usize, 64), deploy_txid.len);
    std.log.info("CovenantVault deployed: {s}", .{deploy_txid});
}

test "CovenantVault_DeployZeroMinAmount" {
    const allocator = std.testing.allocator;

    helpers.requireNodeAvailable(allocator);

    var artifact = try compile.compileContract(allocator, "examples/zig/covenant-vault/CovenantVault.runar.zig");
    defer artifact.deinit();

    var owner = try helpers.newWallet(allocator);
    defer owner.deinit();
    var recipient = try helpers.newWallet(allocator);
    defer recipient.deinit();

    const owner_pk = try owner.pubKeyHex(allocator);
    defer allocator.free(owner_pk);
    const recipient_pkh = try recipient.pubKeyHashHex(allocator);
    defer allocator.free(recipient_pkh);

    var contract = try runar.RunarContract.init(allocator, &artifact, &[_]runar.StateValue{
        .{ .bytes = owner_pk },
        .{ .bytes = recipient_pkh },
        .{ .int = 0 },
    });
    defer contract.deinit();

    var funder = try helpers.newWallet(allocator);
    defer funder.deinit();
    const fund_txid = try helpers.fundWallet(allocator, &funder, 1.0);
    defer allocator.free(fund_txid);

    var rpc_provider = helpers.RPCProvider.init(allocator);
    var local_signer = try funder.localSigner();

    const deploy_txid = try contract.deploy(rpc_provider.provider(), local_signer.signer(), .{ .satoshis = 5000 });
    defer allocator.free(deploy_txid);

    const utxo = contract.getCurrentUtxo();
    try std.testing.expect(utxo != null);
    std.log.info("CovenantVault deployed with minAmount=0: {s}", .{deploy_txid});
}

test "CovenantVault_DeployLargeMinAmount" {
    const allocator = std.testing.allocator;

    helpers.requireNodeAvailable(allocator);

    var artifact = try compile.compileContract(allocator, "examples/zig/covenant-vault/CovenantVault.runar.zig");
    defer artifact.deinit();

    var owner = try helpers.newWallet(allocator);
    defer owner.deinit();
    var recipient = try helpers.newWallet(allocator);
    defer recipient.deinit();

    const owner_pk = try owner.pubKeyHex(allocator);
    defer allocator.free(owner_pk);
    const recipient_pkh = try recipient.pubKeyHashHex(allocator);
    defer allocator.free(recipient_pkh);

    var contract = try runar.RunarContract.init(allocator, &artifact, &[_]runar.StateValue{
        .{ .bytes = owner_pk },
        .{ .bytes = recipient_pkh },
        .{ .int = 100000000 },
    });
    defer contract.deinit();

    var funder = try helpers.newWallet(allocator);
    defer funder.deinit();
    const fund_txid = try helpers.fundWallet(allocator, &funder, 1.0);
    defer allocator.free(fund_txid);

    var rpc_provider = helpers.RPCProvider.init(allocator);
    var local_signer = try funder.localSigner();

    const deploy_txid = try contract.deploy(rpc_provider.provider(), local_signer.signer(), .{ .satoshis = 5000 });
    defer allocator.free(deploy_txid);

    const utxo = contract.getCurrentUtxo();
    try std.testing.expect(utxo != null);
    std.log.info("CovenantVault deployed with minAmount=100000000 (1 BTC): {s}", .{deploy_txid});
}

test "CovenantVault_DeploySameKey" {
    const allocator = std.testing.allocator;

    helpers.requireNodeAvailable(allocator);

    var artifact = try compile.compileContract(allocator, "examples/zig/covenant-vault/CovenantVault.runar.zig");
    defer artifact.deinit();

    var wallet = try helpers.newWallet(allocator);
    defer wallet.deinit();

    const pk_hex = try wallet.pubKeyHex(allocator);
    defer allocator.free(pk_hex);
    const pkh_hex = try wallet.pubKeyHashHex(allocator);
    defer allocator.free(pkh_hex);

    var contract = try runar.RunarContract.init(allocator, &artifact, &[_]runar.StateValue{
        .{ .bytes = pk_hex },
        .{ .bytes = pkh_hex },
        .{ .int = 1000 },
    });
    defer contract.deinit();

    var funder = try helpers.newWallet(allocator);
    defer funder.deinit();
    const fund_txid = try helpers.fundWallet(allocator, &funder, 1.0);
    defer allocator.free(fund_txid);

    var rpc_provider = helpers.RPCProvider.init(allocator);
    var local_signer = try funder.localSigner();

    const deploy_txid = try contract.deploy(rpc_provider.provider(), local_signer.signer(), .{ .satoshis = 5000 });
    defer allocator.free(deploy_txid);

    const utxo = contract.getCurrentUtxo();
    try std.testing.expect(utxo != null);
    std.log.info("CovenantVault deployed with same key as owner and recipient: {s}", .{deploy_txid});
}

test "CovenantVault_RejectWrongSigner" {
    // Covenant spending requires constructing a transaction whose outputs exactly
    // match the expected P2PKH output enforced by the contract. The SDK's generic
    // call() creates default outputs that don't satisfy this covenant constraint.
    // Instead, we test that a wrong signer is rejected (checkSig fails on-chain).
    const allocator = std.testing.allocator;

    helpers.requireNodeAvailable(allocator);

    var artifact = try compile.compileContract(allocator, "examples/zig/covenant-vault/CovenantVault.runar.zig");
    defer artifact.deinit();

    var owner = try helpers.newWallet(allocator);
    defer owner.deinit();
    var recipient = try helpers.newWallet(allocator);
    defer recipient.deinit();

    const owner_pk = try owner.pubKeyHex(allocator);
    defer allocator.free(owner_pk);
    const recipient_pkh = try recipient.pubKeyHashHex(allocator);
    defer allocator.free(recipient_pkh);

    const min_amount: i64 = 1000;

    var contract = try runar.RunarContract.init(allocator, &artifact, &[_]runar.StateValue{
        .{ .bytes = owner_pk },
        .{ .bytes = recipient_pkh },
        .{ .int = min_amount },
    });
    defer contract.deinit();

    var funder = try helpers.newWallet(allocator);
    defer funder.deinit();
    const fund_txid = try helpers.fundWallet(allocator, &funder, 1.0);
    defer allocator.free(fund_txid);

    var rpc_provider = helpers.RPCProvider.init(allocator);
    var local_signer = try funder.localSigner();

    const deploy_txid = try contract.deploy(rpc_provider.provider(), local_signer.signer(), .{ .satoshis = 5000 });
    defer allocator.free(deploy_txid);
    std.log.info("CovenantVault deployed: {s}", .{deploy_txid});

    // Fund a wrong signer wallet
    var wrong_signer_wallet = try helpers.newWallet(allocator);
    defer wrong_signer_wallet.deinit();
    const fund_txid2 = try helpers.fundWallet(allocator, &wrong_signer_wallet, 1.0);
    defer allocator.free(fund_txid2);

    var wrong_signer = try wrong_signer_wallet.localSigner();

    // spend(sig, txPreimage) with wrong signer -- checkSig should fail on-chain
    const probe = rpc_provider.rejectionProbe();
    const result = contract.call(
        "spend",
        &[_]runar.StateValue{
            .{ .int = 0 }, // sig: auto-sign (wrong key)
            .{ .int = 0 }, // txPreimage: auto-computed
        },
        rpc_provider.provider(),
        wrong_signer.signer(),
        null,
    );

    // Should fail with CallFailed (broadcast rejected)
    if (result) |txid| {
        allocator.free(txid);
        return error.TestUnexpectedResult; // should have failed
    } else |err| {
        // A negative test must prove CONSENSUS rejected the spend, not merely
        // that the call returned some error. `ContractError.CallFailed` is the
        // SDK's catch-all — it also covers a UTXO-fetch failure or a build-time
        // refusal — so assert the transaction actually reached the node.
        try std.testing.expectEqual(error.CallFailed, err);
        try rpc_provider.expectNodeRejected(probe, helpers.SCRIPT_VERIFY_FAILED);
        // Expected: call was rejected on-chain due to wrong signer
        std.log.info("CovenantVault correctly rejected wrong signer", .{});
    }
}

test "CovenantVault_SpendByOwner" {
    // F-0262: the SDK fills txPreimage from the transaction it builds.
    // CovenantVault_RejectWrongSigner above is the negative.
    const allocator = std.testing.allocator;

    helpers.requireNodeAvailable(allocator);

    var artifact = try compile.compileContract(allocator, "examples/zig/covenant-vault/CovenantVault.runar.zig");
    defer artifact.deinit();

    var owner = try helpers.newWallet(allocator);
    defer owner.deinit();
    var recipient = try helpers.newWallet(allocator);
    defer recipient.deinit();

    const owner_pk = try owner.pubKeyHex(allocator);
    defer allocator.free(owner_pk);
    const recipient_pkh = try recipient.pubKeyHashHex(allocator);
    defer allocator.free(recipient_pkh);

    var contract = try runar.RunarContract.init(allocator, &artifact, &[_]runar.StateValue{
        .{ .bytes = owner_pk },
        .{ .bytes = recipient_pkh },
        .{ .int = 1000 },
    });
    defer contract.deinit();

    const fund_txid = try helpers.fundWallet(allocator, &owner, 1.0);
    defer allocator.free(fund_txid);

    var rpc_provider = helpers.RPCProvider.init(allocator);
    var owner_signer = try owner.localSigner();
    const deploy_txid = try contract.deploy(rpc_provider.provider(), owner_signer.signer(), .{ .satoshis = 5000 });
    defer allocator.free(deploy_txid);

    // The single output the covenant demands.
    const payout_script = try std.mem.concat(allocator, u8, &.{ "76a914", recipient_pkh, "88ac" });
    defer allocator.free(payout_script);

    const txid = try contract.call(
        "spend",
        &[_]runar.StateValue{
            .{ .int = 0 }, // sig: auto-sign
            .{ .int = 0 }, // txPreimage: auto-computed
        },
        rpc_provider.provider(),
        owner_signer.signer(),
        .{ .terminal_outputs = &.{.{ .script = payout_script, .satoshis = 1000 }} },
    );
    defer allocator.free(txid);
    try std.testing.expectEqual(@as(usize, 64), txid.len);
}

const ONE_SHOT_SOURCE =
    \\import { StatefulSmartContract, assert, checkSig } from 'runar-lang';
    \\import type { PubKey, Sig } from 'runar-lang';
    \\
    \\class OneShot extends StatefulSmartContract {
    \\  readonly pubKey: PubKey;
    \\
    \\  constructor(pubKey: PubKey) {
    \\    super(pubKey);
    \\    this.pubKey = pubKey;
    \\  }
    \\
    \\  public claim(sig: Sig) {
    \\    assert(checkSig(sig, this.pubKey));
    \\  }
    \\
    \\  public claimWith(sig: Sig, code: bigint) {
    \\    assert(code === 7n);
    \\    assert(checkSig(sig, this.pubKey));
    \\  }
    \\}
;

test "OneShot_SpendWithoutMutableState" {
    // F-0262, the other shape: a StatefulSmartContract without mutable state.
    const allocator = std.testing.allocator;

    helpers.requireNodeAvailable(allocator);

    const result = try @import("runar_frontend").compileSource(allocator, ONE_SHOT_SOURCE, "OneShot.runar.ts");
    defer allocator.free(result.script_hex);
    defer {
        for (result.warnings) |line| allocator.free(line);
        allocator.free(result.warnings);
    }
    const json = result.artifact_json orelse return error.TestUnexpectedResult;
    defer allocator.free(json);
    var artifact = try runar.RunarArtifact.fromJson(allocator, json);
    defer artifact.deinit();

    var owner = try helpers.newWallet(allocator);
    defer owner.deinit();
    const owner_pk = try owner.pubKeyHex(allocator);
    defer allocator.free(owner_pk);
    const fund_txid = try helpers.fundWallet(allocator, &owner, 1.0);
    defer allocator.free(fund_txid);

    var contract = try runar.RunarContract.init(allocator, &artifact, &[_]runar.StateValue{.{ .bytes = owner_pk }});
    defer contract.deinit();

    var rpc_provider = helpers.RPCProvider.init(allocator);
    var owner_signer = try owner.localSigner();
    const deploy_txid = try contract.deploy(rpc_provider.provider(), owner_signer.signer(), .{ .satoshis = 5000 });
    defer allocator.free(deploy_txid);

    // sig: auto-sign; code; txPreimage: auto-computed
    const args = [_]runar.StateValue{ .{ .int = 0 }, .{ .int = 7 }, .{ .int = 0 } };
    const txid = try contract.call("claimWith", &args, rpc_provider.provider(), owner_signer.signer(), null);
    defer allocator.free(txid);
    try std.testing.expectEqual(@as(usize, 64), txid.len);
}
