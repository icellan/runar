//! F-0162 (CL-BUG-019 / sdk-b-003 / crypto-070): a constructor or method arg
//! for a numeric (bigint / int / RabinSig / RabinPubKey) or boolean param must
//! be `.int` / `.big_int` (decimal digits) / `.boolean`. `encodeArg` dispatches
//! on the value, not the type, and pushed every `.bytes` as hex, so
//! `.bytes = "800001"` for a deadline baked 03 80 00 01 (65664) instead of
//! 03 01 35 0c (800001), and a Rabin modulus passed as `.bytes` became raw
//! bytes. A `.big_int` that is not decimal digits reached `encodeBigScriptNumber`,
//! which subtracts '0' from every byte unchecked.
//!
//! Proves: `RunarContract.init` returns `error.InvalidConstructorArg` for
//! `.bytes`, `.empty_sig`, a non-FixedArray `.array_value` and a non-decimal
//! `.big_int` on those params (and a `.bytes` leaf of a `FixedArray<bigint, 2>`);
//! `call` / `prepareCall` return `error.InvalidMethodArg` for a `.bytes`
//! numeric / boolean method arg; native values encode as before
//! (800001 -> 0301350c); `fromUtxo` still restores.
//! Does NOT prove: ByteString-family method-arg hex validation (out of scope),
//! bool/int cross-typing (byte-identical, left alone), on-chain execution.

const std = @import("std");
const types = @import("sdk_types.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const contract_mod = @import("sdk_contract.zig");

const PK = "02" ++ "11" ** 32;
const KEY = "00" ** 31 ++ "05";
const FUND_SCRIPT = "76a914" ++ "00" ** 20 ++ "88ac";

fn artifactJson(comptime ty: []const u8, comptime method_ty: []const u8) []const u8 {
    return "{\"contractName\":\"Price\",\"abi\":{\"constructor\":{\"params\":[{\"name\":\"deadline\",\"type\":\"" ++
        ty ++ "\"},{\"name\":\"owner\",\"type\":\"PubKey\"}]},\"methods\":[{\"name\":\"unlock\",\"params\":" ++
        "[{\"name\":\"x\",\"type\":\"" ++ method_ty ++ "\"}],\"isPublic\":true}]},\"script\":\"00006d7551\"," ++
        "\"stateFields\":[],\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":0},{\"paramIndex\":1,\"byteOffset\":1}]}";
}

/// Builds the contract and returns its locking script (caller frees).
fn lockingScript(comptime ty: []const u8, arg: types.StateValue) ![]u8 {
    const allocator = std.testing.allocator;
    var artifact = try types.RunarArtifact.fromJson(allocator, artifactJson(ty, "bigint"));
    defer artifact.deinit();
    const args = [_]types.StateValue{ arg, .{ .bytes = PK } };
    var contract = try contract_mod.RunarContract.init(allocator, &artifact, &args);
    defer contract.deinit();
    return contract.getLockingScript();
}

test "F-0162: the item assertion -- .bytes \"800001\" never bakes 03 80 00 01" {
    const r = lockingScript("bigint", .{ .bytes = "800001" });
    if (r) |s| {
        defer std.testing.allocator.free(s);
        try std.testing.expect(std.mem.indexOf(u8, s, "03800001") == null);
        return error.TestExpectedRefusal;
    } else |err| try std.testing.expectEqual(error.InvalidConstructorArg, err);
}

test "F-0162: a non-native numeric / boolean constructor arg is refused" {
    const leaves = [_]types.StateValue{.{ .int = 1 }};
    inline for (.{ "bigint", "RabinPubKey", "RabinSig" }) |ty| {
        try std.testing.expectError(error.InvalidConstructorArg, lockingScript(ty, .{ .bytes = "800001" }));
        try std.testing.expectError(error.InvalidConstructorArg, lockingScript(ty, .{ .bytes = "0c3501" }));
        try std.testing.expectError(error.InvalidConstructorArg, lockingScript(ty, .empty_sig));
        try std.testing.expectError(error.InvalidConstructorArg, lockingScript(ty, .{ .array_value = &leaves }));
        try std.testing.expectError(error.InvalidConstructorArg, lockingScript(ty, .{ .big_int = "0x0c3501" }));
        try std.testing.expectError(error.InvalidConstructorArg, lockingScript(ty, .{ .big_int = "" }));
        try std.testing.expectError(error.InvalidConstructorArg, lockingScript(ty, .{ .big_int = "-" }));
    }
    try std.testing.expectError(error.InvalidConstructorArg, lockingScript("boolean", .{ .bytes = "01" }));
}

test "F-0162: a .bytes leaf of a FixedArray<bigint, 2> is refused" {
    const allocator = std.testing.allocator;
    const json = "{\"contractName\":\"Fa\",\"abi\":{\"constructor\":{\"params\":[{\"name\":\"xs\"," ++
        "\"type\":\"FixedArray<bigint, 2>\",\"fixedArray\":{\"elementType\":\"bigint\",\"length\":2," ++
        "\"syntheticNames\":[\"xs__0\",\"xs__1\"]}}]},\"methods\":[]},\"script\":\"00006d51\"," ++
        "\"stateFields\":[],\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":0}]}";
    var artifact = try types.RunarArtifact.fromJson(allocator, json);
    defer artifact.deinit();
    const bad = [_]types.StateValue{ .{ .int = 1 }, .{ .bytes = "02" } };
    const bad_args = [_]types.StateValue{.{ .array_value = &bad }};
    try std.testing.expectError(error.InvalidConstructorArg, contract_mod.RunarContract.init(allocator, &artifact, &bad_args));
    const good = [_]types.StateValue{ .{ .int = 1 }, .{ .int = 2 } };
    const good_args = [_]types.StateValue{.{ .array_value = &good }};
    var c = try contract_mod.RunarContract.init(allocator, &artifact, &good_args);
    c.deinit();
}

test "F-0162: native values encode as before" {
    const tail = "21" ++ PK ++ "6d7551";
    const cases = .{
        .{ "bigint", types.StateValue{ .int = 800001 }, "0301350c" ++ tail },
        .{ "bigint", types.StateValue{ .big_int = "800001" }, "0301350c" ++ tail },
        .{ "RabinPubKey", types.StateValue{ .int = 800001 }, "0301350c" ++ tail },
        .{ "RabinPubKey", types.StateValue{ .big_int = "-800001" }, "0301358c" ++ tail },
        .{ "boolean", types.StateValue{ .boolean = true }, "51" ++ tail },
    };
    inline for (cases) |c| {
        const s = try lockingScript(c[0], c[1]);
        defer std.testing.allocator.free(s);
        try std.testing.expectEqualStrings(c[2], s);
    }
}

test "F-0162: fromUtxo still restores a native-arg contract" {
    const allocator = std.testing.allocator;
    const script = try lockingScript("RabinPubKey", .{ .int = 800001 });
    defer allocator.free(script);
    var artifact = try types.RunarArtifact.fromJson(allocator, artifactJson("RabinPubKey", "bigint"));
    defer artifact.deinit();
    var r = try contract_mod.RunarContract.fromUtxo(allocator, &artifact, .{
        .txid = "bb" ** 32, .output_index = 0, .satoshis = 1000, .script = script,
    });
    defer r.deinit();
    const again = try r.getLockingScript();
    defer allocator.free(again);
    try std.testing.expectEqualStrings(script, again);
}

fn callWith(comptime method_ty: []const u8, arg: types.StateValue, prepare: bool) !void {
    const allocator = std.testing.allocator;
    var artifact = try types.RunarArtifact.fromJson(allocator, artifactJson("bigint", method_ty));
    defer artifact.deinit();
    var prov = provider_mod.MockProvider.init(allocator, "testnet");
    defer prov.deinit();
    var signer = try signer_mod.LocalSigner.fromHex(KEY);
    {
        const addr = try signer.signer().getAddress(allocator);
        defer allocator.free(addr);
        try prov.addUtxo(addr, .{ .txid = "aa" ** 32, .output_index = 0, .satoshis = 500_000, .script = FUND_SCRIPT });
    }
    const ctor = [_]types.StateValue{ .{ .int = 800001 }, .{ .bytes = PK } };
    var contract = try contract_mod.RunarContract.init(allocator, &artifact, &ctor);
    defer contract.deinit();
    const deploy_txid = try contract.deploy(prov.provider(), signer.signer(), .{ .satoshis = 10_000 });
    defer allocator.free(deploy_txid);
    const args = [_]types.StateValue{arg};
    if (prepare) {
        var p = try contract.prepareCall("unlock", &args, prov.provider(), signer.signer(), null);
        p.deinit(allocator);
    } else {
        const txid = try contract.call("unlock", &args, prov.provider(), signer.signer(), null);
        allocator.free(txid);
    }
}

test "F-0162: a non-native numeric / boolean method arg is refused" {
    try std.testing.expectError(error.InvalidMethodArg, callWith("bigint", .{ .bytes = "1000" }, false));
    try std.testing.expectError(error.InvalidMethodArg, callWith("bigint", .{ .bytes = "1000" }, true));
    try std.testing.expectError(error.InvalidMethodArg, callWith("boolean", .{ .bytes = "01" }, false));
    try callWith("bigint", .{ .int = 1000 }, false);
}
