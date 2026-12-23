//! F-0463: `.int = 0` ("auto-resolve") in `additional_contract_input_args`.
//! call() signs a Sig slot for each contract input and takes an auto PubKey
//! from the signer. Pre-fix the final unlock of the extra input pushed OP_0
//! for the PubKey; only the sizing placeholder held the signer's key.
//!
//! Vector: conformance/sdk-call/merge-null-args.json, shared by all seven SDKs
//! and stamped by the TS SDK, whose MockProvider ran the scripts.
//!
//! Proves: call() broadcasts the vector's bytes. Does not prove: prepareCall,
//! which refuses per-input args (N-277), nor acceptance by a node.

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

fn argsOf(arena: std.mem.Allocator, json: std.json.Value) ![]const types.StateValue {
    const out = try arena.alloc(types.StateValue, json.array.items.len);
    for (json.array.items, out) |arg, *slot| {
        slot.* = if (arg == .null) .{ .int = 0 } else .{ .bytes = arg.string };
    }
    return out;
}

test "F-0463: call() with auto per-input args matches the shared vector" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const raw = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        "../../conformance/sdk-call/merge-null-args.json",
        arena,
        .limited(1024 * 1024),
    );
    const v = (try std.json.parseFromSliceLeaky(std.json.Value, arena, raw, .{})).object;

    var artifact = try types.RunarArtifact.fromJson(gpa, try std.json.Stringify.valueAlloc(arena, v.get("artifact").?, .{}));
    defer artifact.deinit();
    const primary = utxoOf(v.get("contractUtxo").?);
    const extra = [_]types.UTXO{utxoOf(v.get("extraContractUtxo").?)};
    var signer = try signer_mod.LocalSigner.fromHex(v.get("privKeyHex").?.string);
    var prov = provider_mod.MockProvider.init(gpa, "testnet");
    defer prov.deinit();
    try prov.addKnownOutpoint(primary.txid, primary.output_index, primary.script, primary.satoshis);
    try prov.addKnownOutpoint(extra[0].txid, extra[0].output_index, extra[0].script, extra[0].satoshis);
    try prov.addUtxo(try signer.signer().getAddress(arena), utxoOf(v.get("fundingUtxo").?));

    var contract = try contract_mod.RunarContract.fromUtxo(gpa, &artifact, primary);
    defer contract.deinit();
    const per_input = [_][]const types.StateValue{try argsOf(arena, v.get("extraArgs").?)};
    gpa.free(try contract.call(
        v.get("method").?.string,
        try argsOf(arena, v.get("args").?),
        prov.provider(),
        signer.signer(),
        .{ .additional_contract_inputs = &extra, .additional_contract_input_args = &per_input },
    ));

    const txs = prov.getBroadcastedTxs();
    try std.testing.expectEqual(@as(usize, 1), txs.len);
    try std.testing.expectEqualStrings(v.get("broadcastTxHex").?.string, txs[0]);
}
