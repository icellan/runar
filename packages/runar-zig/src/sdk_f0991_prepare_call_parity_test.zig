//! F-0991: `prepareCall` built a transaction the covenant rejects, with no
//! error, where `call` builds the right one or refuses:
//!   - an explicit `new_state` skipped the check for data, raw and second
//!     continuation outputs, so the method's extra outputs were left out;
//!   - `outputs` and `data_outputs` were ignored;
//!   - the `.int = 0` marker for `allPrevouts` stayed OP_0;
//!   - `addOutput(N, ...)` was built at the spent input's value, not at N.
//!
//! Proves: the first three are refused and leave the contract unchanged, and
//! for `addOutput(1000, ...)` prepareCall and call build the same continuation.
//! Does NOT prove: that a node accepts the prepared transaction (Zig has no
//! ScriptVM).

const std = @import("std");
const bsvz = @import("bsvz");
const types = @import("sdk_types.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const contract_mod = @import("sdk_contract.zig");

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

test "F-0991: prepareCall refuses to auto-resolve allPrevouts" {
    for ([_][]const u8{ PREVOUTS_STATEFUL, PREVOUTS_STATELESS }, [_][]const types.StateValue{ &zero, &.{} }) |json, ctor| {
        var fx: Fixture = undefined;
        try fx.init(json, ctor);
        defer fx.deinit();
        try fx.expectRefused(ContractError.InvalidMethodArg, "m", &zero, null);
        // Control: the caller's own bytes are used as given.
        var prepared = try fx.prepare("m", &.{.{ .bytes = "cc" ** 72 }}, null);
        defer prepared.deinit(std.testing.allocator);
        try std.testing.expect(std.mem.indexOf(u8, prepared.tx_hex, "cc" ** 72) != null);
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
