//! F-0901: the spend of an `@bindingVariant all` method is built with nVersion
//! 2, every other spend with nVersion 1.
//!
//! Vector: conformance/sdk-call/binding-variant-spend.json, shared by all seven
//! SDKs and stamped by the TS SDK; @bsv/sdk Spend accepts every input.
//!
//! What this proves: Zig builds the same prepared tx and broadcast tx as TS,
//! through call() and through prepareCall() + finalizeCall(). What it does not
//! prove: acceptance by a node.

const std = @import("std");
const types = @import("sdk_types.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const contract_mod = @import("sdk_contract.zig");

/// One case of the shared vector; the contract keeps pointers into it.
const Replay = struct {
    artifact: types.RunarArtifact,
    prov: provider_mod.MockProvider,
    signer: signer_mod.LocalSigner,
    contract: contract_mod.RunarContract,

    fn init(self: *Replay, arena: std.mem.Allocator, vector: std.json.ObjectMap, case: std.json.ObjectMap) !void {
        const gpa = std.testing.allocator;
        const entry = vector.get("contracts").?.object.get(case.get("contract").?.string).?.object;
        const json = try std.json.Stringify.valueAlloc(arena, entry.get("artifact").?, .{});
        self.artifact = try types.RunarArtifact.fromJson(gpa, json);
        errdefer self.artifact.deinit();
        self.signer = try signer_mod.LocalSigner.fromHex(vector.get("privKeyHex").?.string);
        self.prov = provider_mod.MockProvider.init(gpa, "testnet");
        errdefer self.prov.deinit();
        const utxo = utxoOf(entry.get("contractUtxo").?);
        try self.prov.addKnownOutpoint(utxo.txid, utxo.output_index, utxo.script, utxo.satoshis);
        if (case.get("funded").?.bool) {
            try self.prov.addUtxo(try self.signer.signer().getAddress(arena), utxoOf(vector.get("fundingUtxo").?));
        }
        self.contract = try contract_mod.RunarContract.fromUtxo(gpa, &self.artifact, utxo);
    }

    fn deinit(self: *Replay) void {
        self.contract.deinit();
        self.prov.deinit();
        self.artifact.deinit();
    }

    fn expectBroadcast(self: *Replay, want: []const u8) !void {
        const txs = self.prov.getBroadcastedTxs();
        try std.testing.expectEqual(@as(usize, 1), txs.len);
        try std.testing.expectEqualStrings(want, txs[0]);
    }
};

fn utxoOf(json: std.json.Value) types.UTXO {
    const u = json.object;
    return .{
        .txid = u.get("txid").?.string,
        .output_index = @intCast(u.get("outputIndex").?.integer),
        .satoshis = u.get("satoshis").?.integer,
        .script = u.get("script").?.string,
    };
}

test "F-0901: every case of the shared vector" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const raw = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        "../../conformance/sdk-call/binding-variant-spend.json",
        arena,
        .limited(4 * 1024 * 1024),
    );
    const vector = (try std.json.parseFromSliceLeaky(std.json.Value, arena, raw, .{})).object;
    const cases = vector.get("cases").?.object;
    try std.testing.expectEqual(@as(usize, 9), cases.count());

    for (cases.values()) |value| {
        const case = value.object;
        const method = case.get("method").?.string;
        var args: std.ArrayListUnmanaged(types.StateValue) = .empty;
        for (case.get("args").?.array.items) |arg| {
            // 0 stands for a value that the SDK supplies.
            try args.append(arena, .{ .int = if (arg == .null) 0 else arg.integer });
        }
        var options: ?types.CallOptions = null;
        if (case.get("terminalOutputs")) |list| {
            var outputs: std.ArrayListUnmanaged(types.ContractOutput) = .empty;
            for (list.array.items) |o| {
                try outputs.append(arena, .{
                    .script = o.object.get("scriptHex").?.string,
                    .satoshis = o.object.get("satoshis").?.integer,
                });
            }
            options = .{ .terminal_outputs = outputs.items };
        }
        const want_tx = case.get("broadcastTxHex").?.string;

        var direct: Replay = undefined;
        try direct.init(arena, vector, case);
        defer direct.deinit();
        gpa.free(try direct.contract.call(method, args.items, direct.prov.provider(), direct.signer.signer(), options));
        try direct.expectBroadcast(want_tx);

        var r: Replay = undefined;
        try r.init(arena, vector, case);
        defer r.deinit();
        var prepared = try r.contract.prepareCall(method, args.items, r.prov.provider(), r.signer.signer(), options);
        defer prepared.deinit(gpa);
        try std.testing.expectEqualStrings(case.get("preparedTxHex").?.string, prepared.tx_hex);
        var signatures: std.ArrayListUnmanaged([]const u8) = .empty;
        for (prepared.sighashes) |_| try signatures.append(arena, case.get("signature").?.string);
        gpa.free(try r.contract.finalizeCall(&prepared, signatures.items, r.prov.provider()));
        try r.expectBroadcast(want_tx);
    }
}
