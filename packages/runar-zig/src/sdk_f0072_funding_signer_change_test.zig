//! F-0072: with `funding_signer` set, the funding coins are looked up at the
//! funding signer's address, and the caller must say where the change goes. The
//! SDK used to look at the method signer's address and pay the change there.

const std = @import("std");
const types = @import("sdk_types.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const contract_mod = @import("sdk_contract.zig");
const deploy_mod = @import("sdk_deploy.zig");

const DIR = "../../conformance/sdk-call/";
/// sha256 of the call built from stateful-merge-prepared.json; the same in all seven SDKs.
const CALL_TX_SHA256 = "db87197026cc62f302436b450d691ff520e0419d8ffb680c9c1e772f6cf9e3bf";
const TRIVIAL =
    \\{"contractName":"Trivial","version":"1","compilerVersion":"1.0","script":"51","asm":"OP_1",
    \\"abi":{"constructor":{"params":[]},"methods":[{"name":"spend","params":[],"isPublic":true}]},
    \\"stateFields":[],"constructorSlots":[],"buildTimestamp":"2024-01-01"}
;

fn load(allocator: std.mem.Allocator, name: []const u8) !std.json.Parsed(std.json.Value) {
    const path = try std.mem.concat(allocator, u8, &.{ DIR, name });
    defer allocator.free(path);
    const raw = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(8 * 1024 * 1024));
    defer allocator.free(raw);
    return std.json.parseFromSlice(std.json.Value, allocator, raw, .{ .allocate = .alloc_always });
}

fn str(obj: std.json.ObjectMap, key: []const u8) []const u8 {
    return obj.get(key).?.string;
}

fn utxoOf(obj: std.json.ObjectMap) types.UTXO {
    return .{
        .txid = str(obj, "txid"),
        .output_index = @intCast(obj.get("outputIndex").?.integer),
        .satoshis = obj.get("satoshis").?.integer,
        .script = str(obj, "script"),
    };
}

/// The method signer and the funding signer each own one coin.
const Env = struct {
    guard: std.json.Parsed(std.json.Value),
    base: std.json.Parsed(std.json.Value),
    prov: provider_mod.MockProvider,
    method: signer_mod.LocalSigner,
    funder: signer_mod.LocalSigner,
    other: []const u8,
    other_script: []u8,

    fn init(allocator: std.mem.Allocator) !Env {
        const guard = try load(allocator, "n426-change-address-guard.json");
        const base = try load(allocator, "stateful-merge-prepared.json");
        const g = guard.value.object;
        const v = base.value.object;
        const other = str(g, "otherAddress");
        var env: Env = .{
            .guard = guard,
            .base = base,
            .prov = provider_mod.MockProvider.init(allocator, "testnet"),
            .method = try signer_mod.LocalSigner.fromHex(str(v, "privKeyHex")),
            .funder = try signer_mod.LocalSigner.fromHex(str(g, "otherPrivKeyHex")),
            .other = other,
            .other_script = try deploy_mod.buildP2PKHScript(allocator, other),
        };
        try env.prov.addUtxo(str(g, "ownAddress"), utxoOf(v.get("fundingUtxo").?.object));
        try env.prov.addUtxo(other, .{ .txid = "cd" ** 32, .output_index = 1, .satoshis = 90_000, .script = env.other_script });
        return env;
    }

    fn deinit(self: *Env, allocator: std.mem.Allocator) void {
        self.prov.deinit();
        allocator.free(self.other_script);
        self.guard.deinit();
        self.base.deinit();
    }

    fn expectFunderPays(self: *Env, tx: []const u8) !void {
        try std.testing.expect(std.mem.indexOf(u8, tx, "cd" ** 32) != null);
        try std.testing.expect(std.mem.indexOf(u8, tx, self.other_script) != null);
    }
};

test "F-0072: deploy spends the funder's coin and refuses without change_address" {
    const allocator = std.testing.allocator;
    var env = try Env.init(allocator);
    defer env.deinit(allocator);
    var artifact = try types.RunarArtifact.fromJson(allocator, TRIVIAL);
    defer artifact.deinit();
    var contract = try contract_mod.RunarContract.init(allocator, &artifact, &.{});
    defer contract.deinit();

    var opts: types.DeployOptions = .{ .satoshis = 1_000, .funding_signer = env.funder.signer() };
    for ([_]?[]const u8{ null, "" }) |missing| {
        opts.change_address = missing;
        try std.testing.expectError(error.FundingSignerNeedsChangeAddress, contract.deploy(env.prov.provider(), env.method.signer(), opts));
    }
    try std.testing.expectEqual(@as(usize, 0), env.prov.getBroadcastedTxs().len);
    opts.change_address = env.other;
    const txid = try contract.deploy(env.prov.provider(), env.method.signer(), opts);
    allocator.free(txid);
    try env.expectFunderPays(env.prov.getBroadcastedTxs()[0]);
}

test "F-0072: a stateless call does the same; terminal_outputs needs no address" {
    const allocator = std.testing.allocator;
    var env = try Env.init(allocator);
    defer env.deinit(allocator);
    var artifact = try types.RunarArtifact.fromJson(allocator, TRIVIAL);
    defer artifact.deinit();
    const coin: types.UTXO = .{ .txid = "c3" ** 32, .output_index = 0, .satoshis = 1_000, .script = "51" };
    try env.prov.addKnownOutpoint(coin.txid, coin.output_index, coin.script, coin.satoshis);
    var contract = try contract_mod.RunarContract.fromUtxo(allocator, &artifact, coin);
    defer contract.deinit();

    var opts: types.CallOptions = .{ .funding_signer = env.funder.signer() };
    try std.testing.expectError(error.FundingSignerNeedsChangeAddress, contract.prepareCall("spend", &.{}, env.prov.provider(), env.method.signer(), opts));
    try std.testing.expectError(error.FundingSignerNeedsChangeAddress, contract.call("spend", &.{}, env.prov.provider(), env.method.signer(), opts));
    {
        const outputs = [_]types.ContractOutput{.{ .script = "51", .satoshis = 900 }};
        var terminal = opts;
        terminal.terminal_outputs = &outputs;
        var prepared = try contract.prepareCall("spend", &.{}, env.prov.provider(), env.method.signer(), terminal);
        prepared.deinit(allocator);
    }
    opts.change_address = env.other;
    var prepared = try contract.prepareCall("spend", &.{}, env.prov.provider(), env.method.signer(), opts);
    defer prepared.deinit(allocator);
    try env.expectFunderPays(prepared.tx_hex);
}

test "F-0072: a stateful call pays the change to change_address, in the covenant too" {
    const allocator = std.testing.allocator;
    var env = try Env.init(allocator);
    defer env.deinit(allocator);
    const v = env.base.value.object;
    const artifact_json = try std.json.Stringify.valueAlloc(allocator, v.get("artifact").?, .{});
    defer allocator.free(artifact_json);
    var artifact = try types.RunarArtifact.fromJson(allocator, artifact_json);
    defer artifact.deinit();
    const coin = utxoOf(v.get("contractUtxo").?.object);
    try env.prov.addKnownOutpoint(coin.txid, coin.output_index, coin.script, coin.satoshis);
    var contract = try contract_mod.RunarContract.fromUtxo(allocator, &artifact, coin);
    defer contract.deinit();

    const args = [_]types.StateValue{.{ .int = 0 }};
    const count = try std.fmt.parseInt(i64, str(v.get("newState").?.object, "count"), 10);
    const new_state = [_]types.StateValue{.{ .int = count }};
    const base: types.CallOptions = .{ .funding_signer = env.funder.signer(), .new_state = &new_state };

    var no_address = base;
    try std.testing.expectError(error.FundingSignerNeedsChangeAddress, contract.call("increment", &args, env.prov.provider(), env.method.signer(), no_address));
    try std.testing.expectError(error.FundingSignerNeedsChangeAddress, contract.prepareCall("increment", &args, env.prov.provider(), env.method.signer(), no_address));
    no_address.change_pub_key = str(env.guard.value.object, "otherPubKeyHex");
    try std.testing.expectError(error.FundingSignerNeedsChangeAddress, contract.call("increment", &args, env.prov.provider(), env.method.signer(), no_address));

    var opts = base;
    opts.change_address = env.other;
    opts.change_pub_key = str(v, "pubKeyHex");
    try std.testing.expectError(error.ChangeAddressMismatch, contract.call("increment", &args, env.prov.provider(), env.method.signer(), opts));
    try std.testing.expectEqual(@as(usize, 0), env.prov.getBroadcastedTxs().len);

    opts.change_pub_key = null;
    const txid = try contract.call("increment", &args, env.prov.provider(), env.method.signer(), opts);
    allocator.free(txid);
    const tx_hex = env.prov.getBroadcastedTxs()[0];
    const raw = try allocator.alloc(u8, tx_hex.len / 2);
    defer allocator.free(raw);
    _ = try std.fmt.hexToBytes(raw, tx_hex);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(raw, &digest, .{});
    const got = std.fmt.bytesToHex(digest, .lower);
    try std.testing.expectEqualStrings(CALL_TX_SHA256, &got);
}
