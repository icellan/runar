//! F-0392 -- `change_address` given as a 40-hex pubkey hash. `call` and
//! `prepareCall` passed it to a builder that takes Base58Check only, so every
//! such call with change to return failed with `CallFailed`.
//!
//! Vector: conformance/sdk-call/change-pkh.json, stamped by the TS SDK and
//! re-checked with @bsv/sdk Spend in conformance/sdk-call/change-pkh.test.ts.
//!
//! Proves: on the stateful and the stateless path, Zig builds the vector's
//! prepared tx and sighash and broadcasts its final tx, whose last output pays
//! change to a key that is not the signer's. Does NOT prove: a public key given
//! as `change_address`, which Zig calls still refuse, or acceptance by a node.

const std = @import("std");
const types = @import("sdk_types.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const contract_mod = @import("sdk_contract.zig");

const VECTOR_PATH = "../../conformance/sdk-call/change-pkh.json";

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

const Mode = enum { prepare, call };

fn run(case_name: []const u8, mode: Mode) !void {
    const allocator = std.testing.allocator;
    const raw = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, VECTOR_PATH, allocator, .limited(8 * 1024 * 1024));
    defer allocator.free(raw);
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
    defer parsed.deinit();
    const v = parsed.value.object;
    const c = v.get(case_name).?.object;
    const stateful = std.mem.eql(u8, case_name, "stateful");

    const artifact_json = try std.json.Stringify.valueAlloc(allocator, c.get("artifact").?, .{});
    defer allocator.free(artifact_json);
    var artifact = try types.RunarArtifact.fromJson(allocator, artifact_json);
    defer artifact.deinit();

    const cu = utxoOf(c.get("contractUtxo").?.object);
    var prov = provider_mod.MockProvider.init(allocator, "testnet");
    defer prov.deinit();
    var signer = try signer_mod.LocalSigner.fromHex(str(v, "privKeyHex"));
    {
        const addr = try signer.signer().getAddress(allocator);
        defer allocator.free(addr);
        try prov.addUtxo(addr, utxoOf(v.get("fundingUtxo").?.object));
    }
    try prov.addKnownOutpoint(cu.txid, cu.output_index, cu.script, cu.satoshis);

    var contract = try contract_mod.RunarContract.fromUtxo(allocator, &artifact, cu);
    defer contract.deinit();

    // `.int = 0` at a Sig slot = auto-sign / external signature placeholder (TS `null`).
    const all_args = [_]types.StateValue{ .{ .int = 0 }, .{ .bytes = str(v, "pubKeyHex") } };
    const args: []const types.StateValue = if (stateful) all_args[0..1] else all_args[0..2];
    const new_state = [_]types.StateValue{.{ .int = 6 }};
    var options = types.CallOptions{ .change_address = str(v, "changePkh") };
    if (stateful) {
        options.change_pub_key = str(c, "changePubKey");
        options.new_state = &new_state;
    }

    switch (mode) {
        .prepare => {
            var prepared = try contract.prepareCall(str(c, "method"), args, prov.provider(), signer.signer(), options);
            defer prepared.deinit(allocator);
            try std.testing.expectEqualStrings(str(c, "preparedTxHex"), prepared.tx_hex);
            try std.testing.expectEqual(@as(usize, 1), prepared.sighashes.len);
            try std.testing.expectEqualStrings(str(c, "sighash"), prepared.sighashes[0]);
        },
        .call => {
            const txid = try contract.call(str(c, "method"), args, prov.provider(), signer.signer(), options);
            defer allocator.free(txid);
            const txs = prov.getBroadcastedTxs();
            try std.testing.expectEqual(@as(usize, 1), txs.len);
            try std.testing.expectEqualStrings(str(c, "broadcastTxHex"), txs[0]);
        },
    }
}

test "F-0392: a stateful call pays change to a pubkey hash, byte-equal to the TS vector" {
    try run("stateful", .prepare);
    try run("stateful", .call);
}

test "F-0392: a stateless call pays change to a pubkey hash, byte-equal to the TS vector" {
    try run("stateless", .prepare);
    try run("stateless", .call);
}
