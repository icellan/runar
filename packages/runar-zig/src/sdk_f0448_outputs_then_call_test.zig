//! F-0448: a call with `CallOptions.outputs` moves the tracked state to
//! outputs[0], and the next call without options builds on it.
//!
//! Vector: conformance/sdk-call/outputs-then-call.json, shared by all seven SDKs
//! and stamped by the TS SDK, whose MockProvider ran the scripts.
//!
//! Proves: Zig broadcasts the vector's bytes for `split` through call(), and for
//! `inc` after it through call() and through prepareCall() + finalizeCall().
//! prepareCall() does not carry `outputs`, so it refuses `split` and leaves the
//! contract as it was. The tracked UTXO carries output 0's script after each
//! call, and a tracked script too short to hold the OP_CODESEPARATOR is refused.
//! Does not prove acceptance by a node. The vector's
//! `sighash` is not compared: Zig returns one digest per Sig param and these
//! methods have none.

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

test "F-0448: a call with outputs and the call after it match the shared vector" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const raw = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        "../../conformance/sdk-call/outputs-then-call.json",
        arena,
        .limited(1024 * 1024),
    );
    const v = (try std.json.parseFromSliceLeaky(std.json.Value, arena, raw, .{})).object;

    var outputs: std.ArrayListUnmanaged(types.OutputSpec) = .empty;
    for (v.get("outputs").?.array.items) |o| {
        const state = try arena.alloc(types.StateValue, 1);
        state[0] = .{ .int = o.object.get("state").?.object.get("count").?.integer };
        try outputs.append(arena, .{ .satoshis = o.object.get("satoshis").?.integer, .state = state });
    }
    try std.testing.expectEqual(@as(usize, 2), outputs.items.len);

    for ([_]bool{ false, true }) |via_prepare| {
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

        for ([_][]const u8{ "split", "inc" }, 0..) |method, i| {
            const want = v.get(method).?.object;
            var options: ?types.CallOptions = null;
            if (i == 0) {
                options = .{ .outputs = outputs.items };
            } else {
                try prov.addUtxo(try signer.signer().getAddress(arena), utxoOf(v.get("fundingUtxo").?));
            }
            if (via_prepare and i == 0) {
                try std.testing.expectError(
                    contract_mod.ContractError.PrepareCallExtraOutputsUnsupported,
                    contract.prepareCall(method, &.{}, node, signer.signer(), options),
                );
                try std.testing.expectEqual(@as(usize, 0), prov.getBroadcastedTxs().len);
            }
            if (via_prepare and i == 1) {
                var prepared = try contract.prepareCall(method, &.{}, node, signer.signer(), options);
                defer prepared.deinit(gpa);
                try std.testing.expectEqualStrings(want.get("preparedTxHex").?.string, prepared.tx_hex);
                gpa.free(try contract.finalizeCall(&prepared, &.{}, node));
            } else {
                gpa.free(try contract.call(method, &.{}, node, signer.signer(), options));
            }
            const txs = prov.getBroadcastedTxs();
            try std.testing.expectEqual(i + 1, txs.len);
            try std.testing.expectEqualStrings(want.get("broadcastTxHex").?.string, txs[i]);
            // The tracked UTXO carries the script of output 0.
            const script = try contract.getLockingScript();
            defer gpa.free(script);
            try std.testing.expectEqualStrings(script, contract.getCurrentUtxo().?.script);
        }

        // A tracked script that ends before the artifact's OP_CODESEPARATOR is
        // refused by every call path that derives state from it. It panicked.
        const before = try contract.getLockingScript();
        defer gpa.free(before);
        try contract.setCurrentUtxo(.{ .txid = "33" ** 32, .output_index = 0, .satoshis = 10_000, .script = "61" });
        const failed = contract_mod.ContractError.CallFailed;
        try std.testing.expectError(failed, contract.call("inc", &.{}, node, signer.signer(), null));
        try std.testing.expectError(failed, contract.call("split", &.{}, node, signer.signer(), .{ .outputs = outputs.items }));
        try std.testing.expectError(failed, contract.prepareCall("inc", &.{}, node, signer.signer(), null));
        try std.testing.expectEqual(@as(usize, 2), prov.getBroadcastedTxs().len);
        const after = try contract.getLockingScript();
        defer gpa.free(after);
        try std.testing.expectEqualStrings(before, after);
    }
}
