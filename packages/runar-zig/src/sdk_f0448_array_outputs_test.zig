//! F-0448: the tracked state of a FixedArray field after a call with
//! `CallOptions.outputs`, and the call after it.
//!
//! Vector: conformance/sdk-call/array-outputs-then-call.json, shared by all seven
//! SDKs and stamped by the TS SDK, whose MockProvider ran the scripts. Zig keeps
//! one value per state field, so it has no scalar copies of the array that could
//! go stale; this test pins that.
//!
//! Proves: Zig broadcasts the vector's bytes for all three calls through call(),
//! and the tracked locking script is output 0's after each. Does not prove
//! acceptance by a node. prepareCall() does not carry `outputs`, so it is not
//! replayed.

const std = @import("std");
const types = @import("sdk_types.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const contract_mod = @import("sdk_contract.zig");

fn utxoOf(json: std.json.Value) types.UTXO {
    const u = json.object;
    return .{
        .txid = u.get("txid").?.string,
        .output_index = @intCast(u.get("outputIndex").?.integer),
        .satoshis = u.get("satoshis").?.integer,
        .script = u.get("script").?.string,
    };
}

/// MockProvider with the real txid as the broadcast result, as a node returns;
/// it makes one up itself, and the second call spends an output of the first.
fn nodeOf(mock: *provider_mod.MockProvider, vtable: *provider_mod.Provider.VTable) provider_mod.Provider {
    vtable.* = mock.provider().vtable.*;
    vtable.broadcast = broadcastRealTxid;
    return .{ .ptr = mock, .vtable = vtable };
}

fn broadcastRealTxid(ctx: *anyopaque, allocator: std.mem.Allocator, tx_hex: []const u8) provider_mod.ProviderError![]u8 {
    const mock: *provider_mod.MockProvider = @ptrCast(@alignCast(ctx));
    allocator.free(try mock.provider().broadcast(allocator, tx_hex));
    const raw = try allocator.alloc(u8, tx_hex.len / 2);
    defer allocator.free(raw);
    _ = std.fmt.hexToBytes(raw, tx_hex) catch return provider_mod.ProviderError.BroadcastFailed;
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(raw, &digest, .{});
    std.crypto.hash.sha2.Sha256.hash(&digest, &digest, .{});
    std.mem.reverse(u8, &digest);
    const hex = std.fmt.bytesToHex(digest, .lower);
    return allocator.dupe(u8, &hex);
}

test "F-0448: array state after a call with outputs matches the shared vector" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const raw = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        "../../conformance/sdk-call/array-outputs-then-call.json",
        arena,
        .limited(1024 * 1024),
    );
    const v = (try std.json.parseFromSliceLeaky(std.json.Value, arena, raw, .{})).object;

    const spec = v.get("outputs").?.array.items[0].object;
    var grid: [2]types.StateValue = undefined;
    for (spec.get("state").?.object.get("grid").?.array.items, 0..) |e, i| grid[i] = .{ .int = e.integer };
    const state = [_]types.StateValue{.{ .array_value = &grid }};
    const outputs = [_]types.OutputSpec{.{ .satoshis = spec.get("satoshis").?.integer, .state = &state }};

    var artifact = try types.RunarArtifact.fromJson(gpa, try std.json.Stringify.valueAlloc(arena, v.get("artifact").?, .{}));
    defer artifact.deinit();
    var signer = try signer_mod.LocalSigner.fromHex(v.get("privKeyHex").?.string);
    var prov = provider_mod.MockProvider.init(gpa, "testnet");
    defer prov.deinit();
    var vtable: provider_mod.Provider.VTable = undefined;
    const node = nodeOf(&prov, &vtable);
    const spent = utxoOf(v.get("contractUtxo").?);
    try prov.addKnownOutpoint(spent.txid, spent.output_index, spent.script, spent.satoshis);
    var contract = try contract_mod.RunarContract.fromUtxo(gpa, &artifact, spent);
    defer contract.deinit();

    for ([_][]const u8{ "first", "withOutputs", "after" }, 0..) |step, i| {
        try prov.addUtxo(try signer.signer().getAddress(arena), utxoOf(v.get("fundingUtxos").?.array.items[i]));
        const options: ?types.CallOptions = if (i == 1) .{ .outputs = &outputs } else null;
        gpa.free(try contract.call("bump", &.{}, node, signer.signer(), options));
        const txs = prov.getBroadcastedTxs();
        try std.testing.expectEqual(i + 1, txs.len);
        try std.testing.expectEqualStrings(v.get(step).?.object.get("broadcastTxHex").?.string, txs[i]);
        const script = try contract.getLockingScript();
        defer gpa.free(script);
        try std.testing.expectEqualStrings(contract.getCurrentUtxo().?.script, script);
    }
}
