//! F-1743: a `.bytes` method argument and a `finalizeCall` signature are hex
//! text that the SDK copies into the unlocking script. Odd-length or non-hex
//! text went in as it was, so the transaction was not hex and only the
//! broadcast failed, with an error that did not name the argument.
//!
//! Proves: call, both prepareCall paths and a merge's per-input args refuse such
//! an argument, and finalizeCall refuses such a signature, before anything is
//! broadcast; the PreparedCall then still takes a good signature.
//! Does NOT prove: that a signature is strict DER; see
//! sdk_finalize_call_strict_der_test.zig.

const std = @import("std");
const types = @import("sdk_types.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const contract_mod = @import("sdk_contract.zig");

const ContractError = contract_mod.ContractError;
const KEY = "00" ** 31 ++ "05";
const FUND_SCRIPT = "76a914" ++ "00" ** 20 ++ "88ac";

// The scripts are stand-ins: MockProvider runs no scripts.
const STATELESS =
    \\{"contractName":"S","version":"1","compilerVersion":"1.0","script":"51","asm":"OP_1",
    \\"abi":{"constructor":{"params":[]},"methods":[{"name":"m","params":[{"name":"sig","type":"Sig"},{"name":"data","type":"ByteString"}],"isPublic":true}]},
    \\"stateFields":[],"constructorSlots":[],"buildTimestamp":"2024-01-01"}
;
const STATEFUL =
    \\{"contractName":"T","version":"1","compilerVersion":"1.0","script":"00ab00","asm":"",
    \\"abi":{"constructor":{"params":[{"name":"count","type":"bigint"}]},"methods":[{"name":"m","params":[{"name":"sig","type":"Sig"},{"name":"data","type":"ByteString"},{"name":"_changePKH","type":"Ripemd160"},{"name":"_changeAmount","type":"bigint"},{"name":"txPreimage","type":"SigHashPreimage"}],"isPublic":true}]},
    \\"stateFields":[{"name":"count","type":"bigint","index":0,"ctorParamIndex":0}],
    \\"constructorSlots":[{"paramIndex":0,"byteOffset":0}],"codeSeparatorIndex":1,"buildTimestamp":"2024-01-01"}
;

const not_hex = [_][]const u8{ "abc", "zz", "0x00", "raw bytes!" };

fn check(artifact_json: []const u8, ctor: []const types.StateValue) !void {
    const a = std.testing.allocator;
    var artifact = try types.RunarArtifact.fromJson(a, artifact_json);
    defer artifact.deinit();
    var prov = provider_mod.MockProvider.init(a, "testnet");
    defer prov.deinit();
    var local = try signer_mod.LocalSigner.fromHex(KEY);
    const signer = local.signer();
    const addr = try signer.getAddress(a);
    defer a.free(addr);
    try prov.addUtxo(addr, .{ .txid = "aa" ** 32, .output_index = 0, .satoshis = 500_000, .script = FUND_SCRIPT });
    try prov.addUtxo(addr, .{ .txid = "bb" ** 32, .output_index = 0, .satoshis = 500_000, .script = FUND_SCRIPT });
    var contract = try contract_mod.RunarContract.init(a, &artifact, ctor);
    defer contract.deinit();
    a.free(try contract.deploy(prov.provider(), signer, .{ .satoshis = 5000 }));

    for (not_hex) |text| {
        for ([_][2]types.StateValue{
            .{ .{ .int = 0 }, .{ .bytes = text } }, // the ByteString
            .{ .{ .bytes = text }, .{ .bytes = "00" } }, // a caller-supplied Sig
        }) |args| {
            try std.testing.expectError(ContractError.InvalidMethodArg, contract.call("m", &args, prov.provider(), signer, null));
            try std.testing.expectError(ContractError.InvalidMethodArg, contract.prepareCall("m", &args, prov.provider(), signer, null));
        }
        if (ctor.len > 0) {
            const spent = contract.getCurrentUtxo().?;
            const extra = [_]types.UTXO{.{ .txid = "cc" ** 32, .output_index = 0, .satoshis = 5000, .script = spent.script }};
            const good = [_]types.StateValue{ .{ .int = 0 }, .{ .bytes = "00" } };
            const bad = [_]types.StateValue{ .{ .int = 0 }, .{ .bytes = text } };
            try std.testing.expectError(ContractError.InvalidMethodArg, contract.call("m", &good, prov.provider(), signer, .{
                .additional_contract_inputs = &extra,
                .additional_contract_input_args = &.{&bad},
            }));
        }
    }

    var prepared = try contract.prepareCall("m", &.{ .{ .int = 0 }, .{ .bytes = "AbCd" } }, prov.provider(), signer, null);
    defer prepared.deinit(a);
    for (not_hex) |text| {
        try std.testing.expectError(ContractError.SignatureNotHex, contract.finalizeCall(&prepared, &.{text}, prov.provider()));
    }
    try std.testing.expectEqual(@as(usize, 1), prov.getBroadcastedTxs().len);
    a.free(try contract.finalizeCall(&prepared, &.{"3045022100" ++ "ff" ** 32 ++ "0220" ++ "22" ** 32 ++ "41"}, prov.provider()));
    try std.testing.expectEqual(@as(usize, 2), prov.getBroadcastedTxs().len);
}

test "F-1743: a stateless call refuses an argument or signature that is not hex" {
    try check(STATELESS, &.{});
}

test "F-1743: a stateful call refuses an argument or signature that is not hex" {
    try check(STATEFUL, &.{.{ .int = 0 }});
}
