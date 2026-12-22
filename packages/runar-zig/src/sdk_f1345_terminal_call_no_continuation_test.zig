//! F-1345 (CL-DOC-113) -- a terminal stateful method (ABI `isTerminal: true`)
//! called WITHOUT `terminal_outputs` must not re-create the contract. Before
//! the fix the SDK put the unchanged contract script and its whole value back
//! at output 0, so a `burn` reported success and burned nothing. Now no
//! continuation is built and the contract value returns to the caller as
//! change.
//!
//! Vector: conformance/sdk-call/terminal-call.json, shared by all seven SDKs
//! and stamped by the TS SDK, whose MockProvider ran the scripts.
//!
//! Proves: Zig builds the same prepared and broadcast bytes as TS, clears the
//! tracked UTXO, refuses options that describe a continuation, refuses a spend
//! whose value cannot pay the fee, and leaves an artifact without the flag on
//! its old path. Does not prove acceptance by a node.

const std = @import("std");
const types = @import("sdk_types.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const contract_mod = @import("sdk_contract.zig");

const VECTOR_PATH = "../../conformance/sdk-call/terminal-call.json";
const KEY = ("00" ** 31) ++ "01";
const P2PKH = "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac";

fn load(allocator: std.mem.Allocator, path: []const u8) !std.json.Parsed(std.json.Value) {
    const raw = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
    defer allocator.free(raw);
    return std.json.parseFromSlice(std.json.Value, allocator, raw, .{ .allocate = .alloc_always });
}

const Env = struct {
    base: std.json.Parsed(std.json.Value),
    artifact: types.RunarArtifact,
    prov: provider_mod.MockProvider,
    signer: signer_mod.LocalSigner,
    contract: contract_mod.RunarContract,

    /// Initialised in place: the contract keeps a pointer to `artifact`.
    fn init(self: *Env, satoshis: i64, funded: bool, keep_flag: bool) !void {
        const allocator = std.testing.allocator;
        self.base = try load(allocator, VECTOR_PATH);
        errdefer self.base.deinit();
        const root = self.base.value.object;
        const with_flag = try std.json.Stringify.valueAlloc(allocator, root.get("artifact").?, .{});
        defer allocator.free(with_flag);
        const json = if (keep_flag)
            try allocator.dupe(u8, with_flag)
        else
            try std.mem.replaceOwned(u8, allocator, with_flag, "\"isTerminal\":true", "\"isTerminal\":false");
        defer allocator.free(json);
        self.artifact = try types.RunarArtifact.fromJson(allocator, json);
        errdefer self.artifact.deinit();

        const lock = root.get("contractUtxo").?.object.get("script").?.string;
        self.signer = try signer_mod.LocalSigner.fromHex(KEY);
        self.prov = provider_mod.MockProvider.init(allocator, "testnet");
        errdefer self.prov.deinit();
        try self.prov.addKnownOutpoint("11" ** 32, 0, lock, satoshis);
        if (funded) {
            const addr = try self.signer.signer().getAddress(allocator);
            defer allocator.free(addr);
            try self.prov.addUtxo(addr, .{ .txid = "22" ** 32, .output_index = 1, .satoshis = 50_000, .script = P2PKH });
        }
        self.contract = try contract_mod.RunarContract.fromUtxo(allocator, &self.artifact, .{
            .txid = "11" ** 32,
            .output_index = 0,
            .satoshis = satoshis,
            .script = lock,
        });
    }

    fn deinit(self: *Env) void {
        self.contract.deinit();
        self.prov.deinit();
        self.artifact.deinit();
        self.base.deinit();
    }
};

const args = [_]types.StateValue{.{ .int = 0 }};

test "F-1345: a burn matches the shared vector and clears the tracked UTXO" {
    const allocator = std.testing.allocator;
    const vector = try load(allocator, VECTOR_PATH);
    defer vector.deinit();
    for ([_]bool{ true, false }) |funded| {
        const v = vector.value.object.get(if (funded) "funded" else "unfunded").?.object;
        {
            var env: Env = undefined;
            try env.init(10_000, funded, true);
            defer env.deinit();
            var prepared = try env.contract.prepareCall("burn", &args, env.prov.provider(), env.signer.signer(), null);
            defer prepared.deinit(allocator);
            try std.testing.expectEqualStrings(v.get("preparedTxHex").?.string, prepared.tx_hex);
            try std.testing.expectEqualStrings(v.get("sighash").?.string, prepared.sighashes[0]);
        }
        var env: Env = undefined;
        try env.init(10_000, funded, true);
        defer env.deinit();
        const txid = try env.contract.call("burn", &args, env.prov.provider(), env.signer.signer(), null);
        defer allocator.free(txid);
        try std.testing.expectEqualStrings(v.get("broadcastTxHex").?.string, env.prov.getBroadcastedTxs()[0]);
        try std.testing.expect(env.contract.getCurrentUtxo() == null);
    }
}

test "F-1345: an unfunded burn returns the contract value as the only output" {
    var env: Env = undefined;
    try env.init(10_000, false, true);
    defer env.deinit();
    const txid = try env.contract.call("burn", &args, env.prov.provider(), env.signer.signer(), null);
    defer std.testing.allocator.free(txid);
    const tx = env.prov.getBroadcastedTxs()[0];
    // output count 01 || 8-byte value || 19 || P2PKH || locktime
    const tail = tx[tx.len - (2 + 16 + 2 + P2PKH.len + 8) ..];
    try std.testing.expectEqualStrings("01", tail[0..2]);
    try std.testing.expectEqualStrings("19" ++ P2PKH ++ "00000000", tail[18..]);
    try std.testing.expect(env.contract.getCurrentUtxo() == null);
}

test "F-1345: refuses when the value cannot pay the fee" {
    var env: Env = undefined;
    try env.init(1, false, true);
    defer env.deinit();
    try std.testing.expectError(
        contract_mod.ContractError.InsufficientFunds,
        env.contract.call("burn", &args, env.prov.provider(), env.signer.signer(), null),
    );
    try std.testing.expectError(
        contract_mod.ContractError.InsufficientFunds,
        env.contract.prepareCall("burn", &args, env.prov.provider(), env.signer.signer(), null),
    );
    try std.testing.expectEqual(@as(usize, 0), env.prov.getBroadcastedTxs().len);
    try std.testing.expect(env.contract.getCurrentUtxo() != null);
}

test "F-1345: refuses options that describe a continuation" {
    var env: Env = undefined;
    try env.init(10_000, true, true);
    defer env.deinit();
    const state = [_]types.StateValue{.{ .bytes = "aabbcc" }};
    const outputs = [_]types.OutputSpec{.{ .satoshis = 1, .state = &state }};
    const term = [_]types.ContractOutput{.{ .script = P2PKH, .satoshis = 9_000 }};
    const cases = [_]types.CallOptions{
        .{ .outputs = &outputs },
        .{ .new_state = &state },
        .{ .satoshis = 7_000 },
        .{ .outputs = &outputs, .terminal_outputs = &term },
        .{ .new_state = &state, .terminal_outputs = &term },
        .{ .satoshis = 7_000, .terminal_outputs = &term },
    };
    const refused = contract_mod.ContractError.TerminalContinuationOptionsUnsupported;
    for (cases) |opts| {
        try std.testing.expectError(refused, env.contract.call("burn", &args, env.prov.provider(), env.signer.signer(), opts));
        try std.testing.expectError(refused, env.contract.prepareCall("burn", &args, env.prov.provider(), env.signer.signer(), opts));
    }
    try std.testing.expectEqual(@as(usize, 0), env.prov.getBroadcastedTxs().len);
}

test "F-1345 control: a method not flagged terminal keeps its continuation" {
    var env: Env = undefined;
    try env.init(10_000, true, false);
    defer env.deinit();
    const txid = try env.contract.call("burn", &args, env.prov.provider(), env.signer.signer(), null);
    defer std.testing.allocator.free(txid);
    const utxo = env.contract.getCurrentUtxo().?;
    try std.testing.expectEqual(@as(i64, 10_000), utxo.satoshis);
    try std.testing.expectEqualStrings(env.base.value.object.get("contractUtxo").?.object.get("script").?.string, utxo.script);
}
