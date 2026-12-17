//! F-0470 (CL-BUG-414): `RunarContract.call` on a stateful method that loads
//! an intent witness (`_prevOutScript_<i>` / `_serialisedOutputs`) must not
//! reach `unreachable`.
//!
//! The defect: `autoComputeState` / `autoComputeDataOutputs` run the method
//! through `computeNewStateWithMockEnv` with a MockEnv that never received the
//! witnesses stored by `setPrevOutScript` / `setSerialisedOutputs`. The
//! interpreter's `load_param` arm returns `error.MissingWitness` whenever a
//! MockEnv is present and lacks the witness, lenient mode included, and both
//! callers mapped that error to `unreachable`: a panic in Debug/ReleaseSafe,
//! undefined behaviour in ReleaseFast. So every `call("bind")` on the
//! conformance IntentPrevOutputScript contract died, witness set or not.
//!
//! The fixture is the TS compiler's artifact for
//! examples/ts/intent-prev-output-script (same script hex as the conformance
//! golden), with `sourceMap`, `ir`, `asm`, `buildTimestamp` and every
//! `sourceLoc` removed.
//!
//! What this proves: with the witness set, `call("bind")` returns a txid,
//! broadcasts, and advances `count` 0 -> 1 (the interpreter read the bound
//! witness); without it, the call returns `error.WitnessValueMissing` naming
//! `_prevOutScript_0` and broadcasts nothing.
//! What it does NOT prove: that the broadcast transaction validates on chain
//! (the Zig tier has no Script VM), or the `_serialisedOutputs` arm (same
//! helper, not executed here).

const std = @import("std");
const types = @import("sdk_types.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const contract_mod = @import("sdk_contract.zig");
const errors_mod = @import("sdk_errors.zig");

const RunarContract = contract_mod.RunarContract;

const ARTIFACT_JSON = @embedFile("fixtures/f0470-intent-prev-output-script-artifact.json");

const DEPLOYER_KEY = "00" ** 31 ++ "03";
const CALLER_KEY = "00" ** 31 ++ "04";
const FUND_SCRIPT = "76a914" ++ "00" ** 20 ++ "88ac";

/// The prev-output script witness: a P2PKH locking script.
const WITNESS_HEX = "76a914" ++ "cd" ** 20 ++ "88ac";

fn hash256Hex(allocator: std.mem.Allocator, hex: []const u8) ![]u8 {
    const raw = try allocator.alloc(u8, hex.len / 2);
    defer allocator.free(raw);
    _ = try std.fmt.hexToBytes(raw, hex);
    var h1: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(raw, &h1, .{});
    var h2: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&h1, &h2, .{});
    const out = try allocator.alloc(u8, 64);
    const charset = "0123456789abcdef";
    for (h2, 0..) |b, i| {
        out[i * 2] = charset[b >> 4];
        out[i * 2 + 1] = charset[b & 0x0f];
    }
    return out;
}

const Fixture = struct {
    artifact: types.RunarArtifact,
    prov: provider_mod.MockProvider,
    deployer: signer_mod.LocalSigner,
    caller: signer_mod.LocalSigner,
    expected_hash: []u8,
};

fn setup(allocator: std.mem.Allocator) !Fixture {
    var f: Fixture = .{
        .artifact = try types.RunarArtifact.fromJson(allocator, ARTIFACT_JSON),
        .prov = provider_mod.MockProvider.init(allocator, "testnet"),
        .deployer = try signer_mod.LocalSigner.fromHex(DEPLOYER_KEY),
        .caller = try signer_mod.LocalSigner.fromHex(CALLER_KEY),
        .expected_hash = try hash256Hex(allocator, WITNESS_HEX),
    };
    const dep_addr = try f.deployer.signer().getAddress(allocator);
    defer allocator.free(dep_addr);
    try f.prov.addUtxo(dep_addr, .{ .txid = "aa" ** 32, .output_index = 0, .satoshis = 500_000, .script = FUND_SCRIPT });
    const call_addr = try f.caller.signer().getAddress(allocator);
    defer allocator.free(call_addr);
    try f.prov.addUtxo(call_addr, .{ .txid = "bb" ** 32, .output_index = 0, .satoshis = 500_000, .script = FUND_SCRIPT });
    return f;
}

fn teardown(allocator: std.mem.Allocator, f: *Fixture) void {
    allocator.free(f.expected_hash);
    f.prov.deinit();
    f.artifact.deinit();
}

test "F-0470: call(\"bind\") with setPrevOutScript returns a txid and advances count" {
    const allocator = std.testing.allocator;
    var f = try setup(allocator);
    defer teardown(allocator, &f);

    // expectedHash, count
    const ctor = [_]types.StateValue{ .{ .bytes = f.expected_hash }, .{ .int = 0 } };
    var contract = try RunarContract.init(allocator, &f.artifact, &ctor);
    defer contract.deinit();

    const deploy_txid = try contract.deploy(f.prov.provider(), f.deployer.signer(), .{ .satoshis = 50_000 });
    defer allocator.free(deploy_txid);

    try contract.setPrevOutScript(0, WITNESS_HEX);
    // Before the fix this panicked (`error.MissingWitness => unreachable`).
    const txid = try contract.call("bind", &.{}, f.prov.provider(), f.caller.signer(), null);
    defer allocator.free(txid);

    try std.testing.expectEqual(@as(usize, 64), txid.len);
    try std.testing.expectEqual(@as(usize, 2), f.prov.getBroadcastedTxs().len);
    try std.testing.expectEqual(@as(i64, 1), contract.state[0].int);
}

test "F-0470: call(\"bind\") without the witness returns WitnessValueMissing, no broadcast" {
    const allocator = std.testing.allocator;
    var f = try setup(allocator);
    defer teardown(allocator, &f);

    const ctor = [_]types.StateValue{ .{ .bytes = f.expected_hash }, .{ .int = 0 } };
    var contract = try RunarContract.init(allocator, &f.artifact, &ctor);
    defer contract.deinit();

    const deploy_txid = try contract.deploy(f.prov.provider(), f.deployer.signer(), .{ .satoshis = 50_000 });
    defer allocator.free(deploy_txid);

    const result = contract.call("bind", &.{}, f.prov.provider(), f.caller.signer(), null);
    try std.testing.expectError(error.WitnessValueMissing, result);
    try std.testing.expectEqualStrings("_prevOutScript_0", errors_mod.last_witness_error.?.paramName());
    try std.testing.expectEqual(@as(usize, 1), f.prov.getBroadcastedTxs().len);
    try std.testing.expectEqual(@as(i64, 0), contract.state[0].int);
}
