//! F-0262 (CL-BUG-391): the SDK fills every SigHashPreimage parameter from the
//! transaction it builds, never from the caller's placeholder.
//!
//! Pre-fix it did so only for a contract with mutable state. A
//! StatefulSmartContract without any got the caller's `.int = 0` as an extra
//! OP_0 in front of the real preimage, and no method selector. A SmartContract
//! that calls checkPreimage (CovenantVault) got OP_0 as its preimage. No call
//! of either could be mined, and prepareCall / finalizeCall had both faults.
//!
//! Fixtures: compiled by this repo's Zig compiler with `--no-source-map` from
//! examples/zig/covenant-vault/CovenantVault.runar.zig, and from
//!   class TwoClaims extends StatefulSmartContract { readonly pubKey: PubKey;
//!     claim(sig) { assert(checkSig(sig, this.pubKey)); }
//!     claimWith(sig, code: bigint) { assert(code === 7n); assert(checkSig(sig, this.pubKey)); } }
//!
//! What this proves: for each shape, through call() and through prepareCall()
//! + finalizeCall(), input 0's unlocking script is exactly the declared args
//! with the BIP-143 preimage of the broadcast transaction in the declared
//! slot, then the selector; and the signature is over the subscript the script
//! checks it against.
//! The shared vector conformance/sdk-call/preimage-param-call.json, stamped by
//! the TS SDK, whose MockProvider ran the scripts, is replayed byte for byte:
//! prepared tx, sighash and broadcast tx.
//! What it does not prove: that a node accepts the spend (this tier has no
//! ScriptVM). `CovenantVault_SpendByOwner` in integration/zig covers that
//! for CovenantVault.

const std = @import("std");
const types = @import("sdk_types.zig");
const state_mod = @import("sdk_state.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const contract_mod = @import("sdk_contract.zig");
const oppushtx_mod = @import("sdk_oppushtx.zig");

const VAULT_JSON = @embedFile("fixtures/f0262-covenant-vault-artifact.json");
const CLAIMS_JSON = @embedFile("fixtures/f0262-two-claims-artifact.json");
const FUND_SCRIPT = "76a914" ++ "00" ** 20 ++ "88ac";
const RECIPIENT = "11" ** 20;
const PAYOUT = [_]types.ContractOutput{.{ .script = "76a914" ++ RECIPIENT ++ "88ac", .satoshis = 1000 }};
const AUTO: types.StateValue = .{ .int = 0 };

const Via = enum { call, prepare };

const Spend = struct {
    json: []const u8,
    ctor: enum { vault, claims, none },
    method: []const u8,
    args: []const types.StateValue,
    options: ?types.CallOptions = null,
    /// Pushes around the signature and the preimage, in script order.
    sig: bool = true,
    before_preimage: []const u8 = "",
    after_preimage: []const u8 = "",
    /// Whether the Sig is checked after OP_CODESEPARATOR.
    sig_after_separator: bool,
};

/// The unlocking script hex of input 0.
fn input0Unlock(tx: []const u8) ![]const u8 {
    var pos: usize = 8 + 2 + 72; // version, input count (< 0xfd), outpoint
    const first = try std.fmt.parseInt(u8, tx[pos..][0..2], 16);
    pos += 2;
    var len: usize = first;
    if (first == 0xfd) {
        const lo: usize = try std.fmt.parseInt(u8, tx[pos..][0..2], 16);
        const hi: usize = try std.fmt.parseInt(u8, tx[pos + 2 ..][0..2], 16);
        len = lo | (hi << 8);
        pos += 4;
    }
    return tx[pos..][0 .. len * 2];
}

fn expectSpend(s: Spend, via: Via) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // The contract itself runs on the leak-checking allocator.
    const gpa = std.testing.allocator;

    var artifact = try types.RunarArtifact.fromJson(gpa, s.json);
    defer artifact.deinit();
    var prov = provider_mod.MockProvider.init(gpa, "testnet");
    defer prov.deinit();
    var local = try signer_mod.LocalSigner.fromHex("00" ** 31 ++ "03");
    const signer = local.signer();
    const addr = try signer.getAddress(a);
    const pub_key = try signer.getPublicKey(a);
    try prov.addUtxo(addr, .{ .txid = "aa" ** 32, .output_index = 0, .satoshis = 100_000, .script = FUND_SCRIPT });

    const ctor: []const types.StateValue = switch (s.ctor) {
        .vault => &.{ .{ .bytes = pub_key }, .{ .bytes = RECIPIENT }, .{ .int = 1000 } },
        .claims => &.{.{ .bytes = pub_key }},
        .none => &.{},
    };
    var contract = try contract_mod.RunarContract.init(gpa, &artifact, ctor);
    defer contract.deinit();
    gpa.free(try contract.deploy(prov.provider(), signer, .{ .satoshis = 5_000, .change_address = addr }));
    const lock = try a.dupe(u8, contract.getCurrentUtxo().?.script);

    switch (via) {
        .call => gpa.free(try contract.call(s.method, s.args, prov.provider(), signer, s.options)),
        .prepare => {
            var prepared = try contract.prepareCall(s.method, s.args, prov.provider(), signer, s.options);
            defer prepared.deinit(gpa);
            const n: usize = if (s.sig) 1 else 0;
            try std.testing.expectEqual(n, prepared.sighashes.len);
            // The external signer: here the same key, over the prepared tx.
            const sig = try signSpend(a, signer, prepared.tx_hex, lock, &artifact, s);
            const sigs = [_][]const u8{sig};
            gpa.free(try contract.finalizeCall(&prepared, sigs[0..n], prov.provider()));
        },
    }
    try std.testing.expect(contract.getCurrentUtxo() == null);

    const txs = prov.getBroadcastedTxs();
    const tx = txs[txs.len - 1];
    const sep = try separator(&artifact, s.method);
    const ptx = try oppushtx_mod.computeOpPushTxPreimageWithSigHash(a, tx, 0, lock, 5_000, sep, 0x41);
    const sig_push = if (s.sig) try state_mod.encodePushData(a, try signSpend(a, signer, tx, lock, &artifact, s)) else "";
    const want = try std.mem.concat(a, u8, &.{
        sig_push, s.before_preimage, try state_mod.encodePushData(a, ptx.preimage_hex), s.after_preimage,
    });
    try std.testing.expectEqualStrings(want, try input0Unlock(tx));
}

fn separator(artifact: *const types.RunarArtifact, method: []const u8) !i32 {
    if (artifact.code_separator_indices.len == 0) return -1;
    for (artifact.abi.methods, 0..) |m, i| {
        // Deployed offset: each earlier constructor slot grew from 1 to 34 bytes.
        if (!std.mem.eql(u8, m.name, method)) continue;
        var off: i32 = artifact.code_separator_indices[i];
        const base = off;
        for (artifact.constructor_slots) |slot| {
            if (slot.byte_offset < base) off += 33;
        }
        return off;
    }
    return error.MethodNotFound;
}

fn signSpend(
    a: std.mem.Allocator,
    signer: signer_mod.Signer,
    tx: []const u8,
    lock: []const u8,
    artifact: *const types.RunarArtifact,
    s: Spend,
) ![]const u8 {
    const from: usize = if (s.sig_after_separator) @intCast((try separator(artifact, s.method) + 1) * 2) else 0;
    return signer.sign(a, tx, 0, lock[from..], 5_000, null);
}

const claim: Spend = .{
    .json = CLAIMS_JSON,
    .ctor = .claims,
    .method = "claim",
    .args = &.{ AUTO, AUTO },
    .after_preimage = "00",
    .sig_after_separator = true,
};
const claim_with: Spend = .{
    .json = CLAIMS_JSON,
    .ctor = .claims,
    .method = "claimWith",
    .args = &.{ AUTO, .{ .int = 7 }, AUTO },
    .before_preimage = "57",
    .after_preimage = "51",
    .sig_after_separator = true,
};
const vault: Spend = .{
    .json = VAULT_JSON,
    .ctor = .vault,
    .method = "spend",
    .args = &.{ AUTO, AUTO },
    .options = .{ .terminal_outputs = &PAYOUT },
    .sig_after_separator = false,
};
// checkPreimage's argument need not be the last one; a value the caller puts
// in that slot is not used either.
const middle: Spend = .{
    .json =
    \\{"contractName":"Plain","version":"1","compilerVersion":"1.0","parentClass":"SmartContract","script":"6d51","asm":"OP_2DROP OP_1",
    \\"abi":{"constructor":{"params":[]},"methods":[{"name":"m","params":[{"name":"txp","type":"SigHashPreimage"},{"name":"x","type":"bigint"}],"isPublic":true}]},
    \\"stateFields":[],"constructorSlots":[],"buildTimestamp":"2024-01-01"}
    ,
    .ctor = .none,
    .method = "m",
    .args = &.{ .{ .bytes = "abcd" }, .{ .int = 7 } },
    .sig = false,
    .after_preimage = "57",
    .sig_after_separator = false,
};

test "F-0262: call() fills SigHashPreimage of a stateful contract without mutable state" {
    try expectSpend(claim, .call);
    try expectSpend(claim_with, .call);
}

test "F-0262: call() fills SigHashPreimage of a stateless contract" {
    try expectSpend(vault, .call);
    try expectSpend(middle, .call);
}

test "F-0262: prepareCall + finalizeCall fill SigHashPreimage" {
    try expectSpend(claim, .prepare);
    try expectSpend(claim_with, .prepare);
    try expectSpend(vault, .prepare);
    try expectSpend(middle, .prepare);
}

test "F-0262: a contract without mutable state whose method takes change params is refused" {
    // The ABI the compiler gives `pay(sig, script) { assert(checkSig(...));
    // this.addRawOutput(1000n, script); }` on such a contract. The TypeScript
    // SDK builds a spend of it that the script rejects.
    const json =
        \\{"contractName":"Pay","version":"1","compilerVersion":"1.0","parentClass":"StatefulSmartContract","script":"51","asm":"OP_1",
        \\"abi":{"constructor":{"params":[]},"methods":[{"name":"pay","params":[{"name":"sig","type":"Sig"},{"name":"script","type":"ByteString"},
        \\{"name":"_changePKH","type":"Ripemd160"},{"name":"_changeAmount","type":"bigint"},{"name":"txPreimage","type":"SigHashPreimage"}],"isPublic":true}]},
        \\"stateFields":[],"constructorSlots":[],"buildTimestamp":"2024-01-01"}
    ;
    const args = [_]types.StateValue{ AUTO, .{ .bytes = "51" }, .{ .bytes = RECIPIENT }, .{ .int = 1 }, AUTO };
    const s: Spend = .{ .json = json, .ctor = .none, .method = "pay", .args = &args, .sig_after_separator = true };
    try std.testing.expectError(error.StatelessChangeParamsUnsupported, expectSpend(s, .call));
    try std.testing.expectError(error.StatelessChangeParamsUnsupported, expectSpend(s, .prepare));
}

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
        try std.testing.expect(self.contract.getCurrentUtxo() == null);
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

test "F-0262: call and prepareCall + finalizeCall match the shared vector" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const raw = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        "../../conformance/sdk-call/preimage-param-call.json",
        arena,
        .limited(1024 * 1024),
    );
    const vector = (try std.json.parseFromSliceLeaky(std.json.Value, arena, raw, .{})).object;
    const cases = vector.get("cases").?.object;
    try std.testing.expectEqual(@as(usize, 3), cases.count());

    for (cases.values()) |value| {
        const case = value.object;
        const method = case.get("method").?.string;
        const want_tx = case.get("broadcastTxHex").?.string;
        var args: std.ArrayListUnmanaged(types.StateValue) = .empty;
        for (case.get("args").?.array.items) |arg| {
            try args.append(arena, if (arg == .null) AUTO else .{ .int = arg.integer });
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
        {
            var r: Replay = undefined;
            try r.init(arena, vector, case);
            defer r.deinit();
            gpa.free(try r.contract.call(method, args.items, r.prov.provider(), r.signer.signer(), options));
            try r.expectBroadcast(want_tx);
        }
        var r: Replay = undefined;
        try r.init(arena, vector, case);
        defer r.deinit();
        var prepared = try r.contract.prepareCall(method, args.items, r.prov.provider(), r.signer.signer(), options);
        defer prepared.deinit(gpa);
        try std.testing.expectEqualStrings(case.get("preparedTxHex").?.string, prepared.tx_hex);
        try std.testing.expectEqualStrings(case.get("sighash").?.string, prepared.sighashes[0]);
        const signatures = [_][]const u8{case.get("signature").?.string};
        gpa.free(try r.contract.finalizeCall(&prepared, &signatures, r.prov.provider()));
        try r.expectBroadcast(want_tx);
    }
}
