//! F-0991: `prepareCall` built a transaction the covenant rejects, with no
//! error, where `call` builds the right one or refuses:
//!   - an explicit `new_state` skipped the check for data, raw and second
//!     continuation outputs, so the method's extra outputs were left out;
//!   - `outputs` and `data_outputs` were ignored;
//!   - the `.int = 0` marker for `allPrevouts` stayed OP_0;
//!   - `addOutput(N, ...)` was built at the spent input's value, not at N.
//!
//! An explicit `new_state` also hid the spent amount, nLockTime and nSequence
//! from the interpreter, in `call` too: `addOutput(extractAmount(..), ..)` was
//! built at 10000 sat.
//!
//! Proves: extra outputs are refused and leave the contract unchanged; the
//! marker is filled on a stateful method and refused on a stateless one; for
//! `addOutput(1000, ...)` prepareCall and call build the same continuation; and
//! for amounts computed from the preimage and for `allPrevouts` both broadcast
//! the transaction the TypeScript SDK broadcasts, whose input scripts that
//! SDK's MockProvider ran and accepted.
//! Does NOT prove: that a node accepts the prepared transaction (Zig has no
//! ScriptVM).

const std = @import("std");
const bsvz = @import("bsvz");
const types = @import("sdk_types.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const contract_mod = @import("sdk_contract.zig");
const deploy_mod = @import("sdk_deploy.zig");
const frontend = @import("runar_frontend");

const ContractError = contract_mod.ContractError;
const KEY = "00" ** 31 ++ "05";
const FUND_SCRIPT = "76a914" ++ "00" ** 20 ++ "88ac";
const RAW_SCRIPT = "76a914" ++ "ab" ** 20 ++ "88ac";

const RAW_ARTIFACT = @embedFile("fixtures/g1-raw-output-artifact.json");
const SAT_ARTIFACT = @embedFile("fixtures/satcounter-artifact.json");

/// The method body is `this.count = this.count + 1n; this.addDataOutput(0n, '6a');`.
/// The script is a stand-in: MockProvider runs no scripts.
const DATA_ARTIFACT =
    \\{"contractName":"DataCounter","version":"1","compilerVersion":"1.0","script":"00ab00","asm":"","parentClass":"StatefulSmartContract",
    \\"abi":{"constructor":{"params":[{"name":"count","type":"bigint"}]},"methods":[
    \\{"name":"note","params":[{"name":"_changePKH","type":"Ripemd160"},{"name":"_changeAmount","type":"bigint"},{"name":"txPreimage","type":"SigHashPreimage"}],"isPublic":true}]},
    \\"stateFields":[{"name":"count","type":"bigint","index":0,"ctorParamIndex":0}],
    \\"constructorSlots":[{"paramIndex":0,"byteOffset":0}],"codeSeparatorIndex":1,"buildTimestamp":"2024-01-01",
    \\"anf":{"contractName":"DataCounter","properties":[{"name":"count","type":"bigint","readonly":false}],"methods":[
    \\{"name":"note","isPublic":true,"params":[],"body":[
    \\{"name":"c","value":{"kind":"load_prop","name":"count"}},
    \\{"name":"one","value":{"kind":"load_const","value":"1n"}},
    \\{"name":"n","value":{"kind":"bin_op","op":"+","left":"c","right":"one"}},
    \\{"name":"u","value":{"kind":"update_prop","name":"count","value":"n"}},
    \\{"name":"z","value":{"kind":"load_const","value":"0n"}},
    \\{"name":"s","value":{"kind":"load_const","value":"6a"}},
    \\{"name":"d","value":{"kind":"add_data_output","satoshis":"z","scriptBytes":"s"}}]}]}}
;

/// `allPrevouts` on a stateful (`P`) and on a stateless (`S`) method.
const PREVOUTS_STATEFUL =
    \\{"contractName":"P","version":"1","compilerVersion":"1.0","script":"00ab00","asm":"",
    \\"abi":{"constructor":{"params":[{"name":"count","type":"bigint"}]},"methods":[{"name":"m","params":[{"name":"allPrevouts","type":"ByteString"},{"name":"txPreimage","type":"SigHashPreimage"}],"isPublic":true}]},
    \\"stateFields":[{"name":"count","type":"bigint","index":0,"ctorParamIndex":0}],
    \\"constructorSlots":[{"paramIndex":0,"byteOffset":0}],"codeSeparatorIndex":1,"buildTimestamp":"2024-01-01"}
;
const PREVOUTS_STATELESS =
    \\{"contractName":"S","version":"1","compilerVersion":"1.0","script":"51","asm":"OP_1",
    \\"abi":{"constructor":{"params":[]},"methods":[{"name":"m","params":[{"name":"allPrevouts","type":"ByteString"}],"isPublic":true}]},
    \\"stateFields":[],"constructorSlots":[],"buildTimestamp":"2024-01-01"}
;

const Fixture = struct {
    artifact: types.RunarArtifact,
    prov: provider_mod.MockProvider,
    signer: signer_mod.LocalSigner,
    contract: contract_mod.RunarContract,

    /// In place: `contract` keeps a pointer to `artifact`.
    fn init(self: *Fixture, artifact_json: []const u8, ctor: []const types.StateValue) !void {
        const a = std.testing.allocator;
        self.artifact = try types.RunarArtifact.fromJson(a, artifact_json);
        self.prov = provider_mod.MockProvider.init(a, "testnet");
        self.signer = try signer_mod.LocalSigner.fromHex(KEY);
        const addr = try self.signer.signer().getAddress(a);
        defer a.free(addr);
        try self.prov.addUtxo(addr, .{ .txid = "aa" ** 32, .output_index = 0, .satoshis = 500_000, .script = FUND_SCRIPT });
        try self.prov.addUtxo(addr, .{ .txid = "bb" ** 32, .output_index = 0, .satoshis = 500_000, .script = FUND_SCRIPT });
        self.contract = try contract_mod.RunarContract.init(a, &self.artifact, ctor);
        a.free(try self.contract.deploy(self.prov.provider(), self.signer.signer(), .{ .satoshis = 5000 }));
    }

    fn deinit(self: *Fixture) void {
        self.contract.deinit();
        self.prov.deinit();
        self.artifact.deinit();
    }

    fn prepare(self: *Fixture, method: []const u8, args: []const types.StateValue, options: ?types.CallOptions) !types.PreparedCall {
        return self.contract.prepareCall(method, args, self.prov.provider(), self.signer.signer(), options);
    }

    fn expectRefused(self: *Fixture, want: anyerror, method: []const u8, args: []const types.StateValue, options: ?types.CallOptions) !void {
        if (self.prepare(method, args, options)) |ok| {
            var prepared = ok;
            prepared.deinit(std.testing.allocator);
            return error.TestExpectedError;
        } else |err| try std.testing.expectEqual(want, err);
        // Only the deploy was broadcast, and the state did not move.
        try std.testing.expectEqual(@as(usize, 1), self.prov.getBroadcastedTxs().len);
        if (self.contract.state.len > 0) try std.testing.expectEqual(@as(i64, 0), self.contract.state[0].int);
    }
};

const zero = [_]types.StateValue{.{ .int = 0 }};
const one = [_]types.StateValue{.{ .int = 1 }};

test "F-0991: prepareCall with new_state refuses a method that emits a raw output" {
    var fx: Fixture = undefined;
    try fx.init(RAW_ARTIFACT, &zero);
    defer fx.deinit();
    const args = [_]types.StateValue{.{ .bytes = RAW_SCRIPT }};
    try fx.expectRefused(ContractError.PrepareCallExtraOutputsUnsupported, "sendToScript", &args, null);
    try fx.expectRefused(ContractError.PrepareCallExtraOutputsUnsupported, "sendToScript", &args, .{ .new_state = &one });
}

test "F-0991: prepareCall with new_state refuses a method that emits a data output" {
    var fx: Fixture = undefined;
    try fx.init(DATA_ARTIFACT, &zero);
    defer fx.deinit();
    try fx.expectRefused(ContractError.PrepareCallExtraOutputsUnsupported, "note", &.{}, null);
    try fx.expectRefused(ContractError.PrepareCallExtraOutputsUnsupported, "note", &.{}, .{ .new_state = &one });
}

test "F-0991: prepareCall refuses outputs and data_outputs, which it cannot carry" {
    var fx: Fixture = undefined;
    try fx.init(SAT_ARTIFACT, &zero);
    defer fx.deinit();
    const specs = [_]types.OutputSpec{.{ .satoshis = 1000, .state = &one }};
    const data = [_]types.ContractOutput{.{ .satoshis = 0, .script = "6a" }};
    try fx.expectRefused(ContractError.PrepareCallExtraOutputsUnsupported, "inc", &.{}, .{ .outputs = &specs });
    try fx.expectRefused(ContractError.PrepareCallExtraOutputsUnsupported, "inc", &.{}, .{ .data_outputs = &data });
    // Control: empty lists describe nothing.
    var prepared = try fx.prepare("inc", &.{}, .{ .outputs = &.{}, .data_outputs = &.{} });
    prepared.deinit(std.testing.allocator);
}

test "F-0991: prepareCall fills allPrevouts on a stateful method and refuses it on a stateless one" {
    const a = std.testing.allocator;
    var stateless: Fixture = undefined;
    try stateless.init(PREVOUTS_STATELESS, &.{});
    defer stateless.deinit();
    // As call() does: no preimage, so nothing checks the outpoints on chain.
    try stateless.expectRefused(ContractError.InvalidMethodArg, "m", &zero, null);
    var given = try stateless.prepare("m", &.{.{ .bytes = "cc" ** 72 }}, null);
    defer given.deinit(a);
    try std.testing.expect(std.mem.indexOf(u8, given.tx_hex, "cc" ** 72) != null);

    for ([_]types.StateValue{ .{ .int = 0 }, .{ .bytes = "cc" ** 72 } }) |arg| {
        var fx: Fixture = undefined;
        try fx.init(PREVOUTS_STATEFUL, &zero);
        defer fx.deinit();
        var prepared = try fx.prepare("m", &.{arg}, null);
        defer prepared.deinit(a);
        a.free(try fx.contract.finalizeCall(&prepared, &.{}, fx.prov.provider()));
        const tx_hex = fx.prov.getBroadcastedTxs()[1];
        const outpoints = try contract_mod.extractAllPrevoutsHex(a, tx_hex);
        defer a.free(outpoints);
        // The caller's own bytes are used as given.
        const want = if (arg == .bytes) arg.bytes else outpoints;
        const push = try std.mem.concat(a, u8, &.{ "48", want });
        defer a.free(push);
        try std.testing.expect(std.mem.indexOf(u8, tx_hex, push) != null);
    }
}

fn firstOutput(a: std.mem.Allocator, tx_hex: []const u8) !struct { satoshis: i64, script: []u8 } {
    const raw = try bsvz.primitives.hex.decode(a, tx_hex);
    defer a.free(raw);
    var tx = try bsvz.transaction.Transaction.parse(a, raw);
    defer tx.deinit(a);
    const script = try a.alloc(u8, tx.outputs[0].locking_script.bytes.len * 2);
    _ = try bsvz.primitives.hex.encodeLower(tx.outputs[0].locking_script.bytes, script);
    return .{ .satoshis = tx.outputs[0].satoshis, .script = script };
}

test "F-0991: prepareCall builds the continuation at the addOutput amount, as call does" {
    const a = std.testing.allocator;
    const cases = [_]struct { options: ?types.CallOptions, satoshis: i64 }{
        .{ .options = null, .satoshis = 1000 },
        .{ .options = .{ .new_state = &one }, .satoshis = 1000 },
        // An explicit amount wins, as in call().
        .{ .options = .{ .satoshis = 700 }, .satoshis = 700 },
    };
    for (cases) |case| {
        var called: Fixture = undefined;
        try called.init(SAT_ARTIFACT, &zero);
        defer called.deinit();
        a.free(try called.contract.call("inc", &.{}, called.prov.provider(), called.signer.signer(), case.options));
        const by_call = try firstOutput(a, called.prov.getBroadcastedTxs()[1]);
        defer a.free(by_call.script);
        try std.testing.expectEqual(case.satoshis, by_call.satoshis);

        var fx: Fixture = undefined;
        try fx.init(SAT_ARTIFACT, &zero);
        defer fx.deinit();
        var prepared = try fx.prepare("inc", &.{}, case.options);
        defer prepared.deinit(a);
        a.free(try fx.contract.finalizeCall(&prepared, &.{}, fx.prov.provider()));
        const by_prepare = try firstOutput(a, fx.prov.getBroadcastedTxs()[1]);
        defer a.free(by_prepare.script);
        try std.testing.expectEqual(by_call.satoshis, by_prepare.satoshis);
        try std.testing.expectEqualStrings(by_call.script, by_prepare.script);
        try std.testing.expectEqual(by_call.satoshis, fx.contract.getCurrentUtxo().?.satoshis);
    }
}

// ---------------------------------------------------------------------------
// Whole transactions against the TypeScript SDK
// ---------------------------------------------------------------------------

/// `conformance/sdk-call/MergeCounter.runar.ts` without its comments: the
/// continuation is worth `extractAmount(this.txPreimage)`, the spent value.
const AMOUNT_SRC =
    \\import { StatefulSmartContract, assert, checkSig, extractAmount } from 'runar-lang';
    \\import type { PubKey, Sig } from 'runar-lang';
    \\class MergeCounter extends StatefulSmartContract {
    \\  count: bigint;
    \\  readonly owner: PubKey;
    \\  constructor(count: bigint, owner: PubKey) { super(count, owner); this.count = count; this.owner = owner; }
    \\  public increment(sig: Sig) {
    \\    assert(checkSig(sig, this.owner));
    \\    this.addOutput(extractAmount(this.txPreimage), this.count + 1n);
    \\  }
    \\}
;

const PREVOUTS_SRC =
    \\import { StatefulSmartContract, assert, checkSig, hash256, extractHashPrevouts, extractAmount } from 'runar-lang';
    \\import type { PubKey, Sig, ByteString } from 'runar-lang';
    \\class PrevoutCounter extends StatefulSmartContract {
    \\  count: bigint;
    \\  readonly owner: PubKey;
    \\  constructor(count: bigint, owner: PubKey) { super(count, owner); this.count = count; this.owner = owner; }
    \\  public bump(sig: Sig, allPrevouts: ByteString) {
    \\    assert(checkSig(sig, this.owner));
    \\    assert(hash256(allPrevouts) === extractHashPrevouts(this.txPreimage));
    \\    this.addOutput(extractAmount(this.txPreimage), this.count + 1n);
    \\  }
    \\}
;

/// `AMOUNT_SRC` with the continuation worth nLockTime + nSequence.
const LOCKTIME_SRC =
    \\import { StatefulSmartContract, assert, checkSig, extractLocktime, extractSequence } from 'runar-lang';
    \\import type { PubKey, Sig } from 'runar-lang';
    \\class MergeCounter extends StatefulSmartContract {
    \\  count: bigint;
    \\  readonly owner: PubKey;
    \\  constructor(count: bigint, owner: PubKey) { super(count, owner); this.count = count; this.owner = owner; }
    \\  public increment(sig: Sig) {
    \\    assert(checkSig(sig, this.owner));
    \\    assert(extractLocktime(this.txPreimage) < 500000000n);
    \\    this.addOutput(extractLocktime(this.txPreimage) + extractSequence(this.txPreimage), this.count + 1n);
    \\  }
    \\}
;

const CONTRACT_SATS = 7777;

/// MockProvider returns a made-up txid, so hash the transaction itself.
fn txidFromHex(a: std.mem.Allocator, tx_hex: []const u8) ![]u8 {
    const raw = try bsvz.primitives.hex.decode(a, tx_hex);
    defer a.free(raw);
    const Sha256 = std.crypto.hash.sha2.Sha256;
    var d: [32]u8 = undefined;
    Sha256.hash(raw, &d, .{});
    Sha256.hash(&d, &d, .{});
    std.mem.reverse(u8, &d);
    return a.dupe(u8, &std.fmt.bytesToHex(d, .lower));
}

/// One broadcast of `method` on a contract of count 5 whose UTXO, dd..dd:1,
/// is worth 7777 sat. `funding` lists the values of the wallet's UTXOs
/// aa..aa:0 and bb..bb:1. With `merge`, ee..ee:3 (same script and value) is
/// spent too. Returns the
/// txid.
fn txidOf(src: []const u8, method: []const u8, n_args: usize, funding: []const i64, merge: bool, options: types.CallOptions, two_phase: bool) ![]u8 {
    const a = std.testing.allocator;
    var compiled = try frontend.compileSource(a, src, "C.runar.ts");
    defer compiled.deinit(a);
    var artifact = try types.RunarArtifact.fromJson(a, compiled.artifact_json.?);
    defer artifact.deinit();
    var prov = provider_mod.MockProvider.init(a, "testnet");
    defer prov.deinit();
    var local = try signer_mod.LocalSigner.fromHex(KEY);
    const signer = local.signer();
    const addr = try signer.getAddress(a);
    defer a.free(addr);
    const pk = try signer.getPublicKey(a);
    defer a.free(pk);
    const fund_script = try deploy_mod.buildP2PKHScript(a, addr);
    defer a.free(fund_script);
    for (funding, 0..) |sats, i| {
        try prov.addUtxo(addr, .{ .txid = ([_][]const u8{ "aa" ** 32, "bb" ** 32 })[i], .output_index = @intCast(i), .satoshis = sats, .script = fund_script });
    }
    var contract = try contract_mod.RunarContract.init(a, &artifact, &.{ .{ .int = 5 }, .{ .bytes = pk } });
    defer contract.deinit();
    const script = try contract.getLockingScript();
    defer a.free(script);
    try prov.addKnownOutpoint("dd" ** 32, 1, script, CONTRACT_SATS);
    try prov.addKnownOutpoint("ee" ** 32, 3, script, CONTRACT_SATS);
    try contract.setCurrentUtxo(.{ .txid = "dd" ** 32, .output_index = 1, .satoshis = CONTRACT_SATS, .script = script });

    const extra = [_]types.UTXO{.{ .txid = "ee" ** 32, .output_index = 3, .satoshis = CONTRACT_SATS, .script = script }};
    var opts = options;
    if (merge) opts.additional_contract_inputs = &extra;
    const args = ([_]types.StateValue{.{ .int = 0 }} ** 2)[0..n_args];
    if (!two_phase) {
        a.free(try contract.call(method, args, prov.provider(), signer, opts));
        return txidFromHex(a, prov.getBroadcastedTxs()[0]);
    }

    var prepared = try contract.prepareCall(method, args, prov.provider(), signer, opts);
    defer prepared.deinit(a);
    // The owner's checkSig runs after the OP_CODESEPARATOR.
    const code_sep: usize = @intCast((try contract.getCodeSepIndex(0)).?);
    const sig = try signer.sign(a, prepared.tx_hex, 0, script[(code_sep + 1) * 2 ..], CONTRACT_SATS, null);
    defer a.free(sig);
    a.free(try contract.finalizeCall(&prepared, &.{sig}, prov.provider()));
    return txidFromHex(a, prov.getBroadcastedTxs()[0]);
}

test "F-0991: with new_state, a computed addOutput amount matches the TypeScript SDK in call and in prepareCall" {
    const a = std.testing.allocator;
    const six = [_]types.StateValue{.{ .int = 6 }};
    // Each txid is the one the TypeScript SDK's call() broadcasts for the same
    // inputs, both with and without `newState: { count: 6n }`.
    const cases = [_]struct { src: []const u8, options: types.CallOptions, ts_txid: []const u8 }{
        .{ .src = AMOUNT_SRC, .options = .{}, .ts_txid = "9087703de50beb91d56943a24848a5059ec269028145317f206b5a1e1d52827f" },
        .{ .src = LOCKTIME_SRC, .options = .{ .locktime = 1500, .sequence = 100 }, .ts_txid = "af1f8968e0caae8fc3444f1348bc996c385130033efbc1ffcf63b39ac1750606" },
    };
    for (cases) |case| {
        for ([_]?[]const types.StateValue{ null, &six }) |new_state| {
            for ([_]bool{ false, true }) |two_phase| {
                var options = case.options;
                options.new_state = new_state;
                const txid = try txidOf(case.src, "increment", 1, &.{50_000}, false, options, two_phase);
                defer a.free(txid);
                try std.testing.expectEqualStrings(case.ts_txid, txid);
            }
        }
    }
}

test "F-0991: allPrevouts filled by prepareCall gives the transaction of the TypeScript SDK" {
    const a = std.testing.allocator;
    // The txids of the TypeScript SDK's call(), which is its prepareCall plus
    // finalizeCall. The arguments are the auto-signed Sig and `allPrevouts`.
    const cases = [_]struct { funding: []const i64, merge: bool, ts_txid: []const u8 }{
        .{ .funding = &.{50_000}, .merge = false, .ts_txid = "2b04580464b03826561ec776699619f269b67cf313bb62f789f72df8d3c61c22" },
        // Two funding inputs: the outpoints are 36 bytes longer than the first estimate.
        .{ .funding = &.{ 250, 240 }, .merge = false, .ts_txid = "5be8d679cd278aa9fcc5b3a2e2fe7731681e65545a2daba85491093a2ba26920" },
        .{ .funding = &.{50_000}, .merge = true, .ts_txid = "f9f87c372b662c21f026281e152b5fa81aae70c8be24b33fa375ee1ef3f6f959" },
    };
    for (cases) |case| {
        for ([_]bool{ false, true }) |two_phase| {
            const txid = try txidOf(PREVOUTS_SRC, "bump", 2, case.funding, case.merge, .{}, two_phase);
            defer a.free(txid);
            try std.testing.expectEqualStrings(case.ts_txid, txid);
        }
    }
}
