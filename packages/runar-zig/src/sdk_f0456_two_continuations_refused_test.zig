//! F-0456 (CL-BUG-358): a method with two or more `this.addOutput(...)` calls,
//! called without `options.outputs`, was built with ONE continuation at the
//! spent input's value. The covenant's hashOutputs commits to both outputs, so
//! the node rejects the spend with an opaque script error.
//!
//! Proves: `call` refuses it with and without `new_state`, `prepareCall`
//! refuses it, nothing but the deploy is broadcast, and the state is unchanged.
//! Does NOT prove: that a node accepts a call with `options.outputs` (Zig has
//! no ScriptVM), or that the caller's `outputs` match what the method emits.
//!
//! The artifact below was compiled by the TypeScript compiler (asm and source
//! map left out) from:
//!   split() { this.addOutput(1000n, this.count + 1n);
//!             this.addOutput(1000n, this.count + 100n); }

const std = @import("std");
const types = @import("sdk_types.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const contract_mod = @import("sdk_contract.zig");

const ContractError = contract_mod.ContractError;

const KEY = "00" ** 31 ++ "05";
const FUND_SCRIPT = "76a914" ++ "00" ** 20 ++ "88ac";

const ARTIFACT_JSON =
    \\{"version":"runar-v1.0.0-rc.1","compilerVersion":"1.0.0-rc.1","contractName":"Splitter","parentClass":"StatefulSmartContract","abi":{"constructor":{"params":[{"name":"count","type":"bigint"}]},"methods":[{"name":"split","params":[{"name":"_changePKH","type":"Ripemd160"},{"name":"_changeAmount","type":"bigint"},{"name":"txPreimage","type":"SigHashPreimage"}],"isPublic":true,"usesCodePart":true}]},"script":"61ab76009c637552798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686855798252947b7c7f8201299d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c947f758258947f75820128947f77587f7c817c02e80352798b547901447f7701247f75a85879016a7e7b58807e7c8201209d7e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e02e8035379016493557901447f7701247f75a85979016a7e7b58807e7c8201209d7e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e567a567a00787c9c9163041976a9147b7e0288ac7e7c58807c7e67007b7577687b7b7e7c7eaa537a820128947f7701207f758777777767519d53798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686856798252947b7c7f8201299d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c947f758258947f75820128947f77587f7c817c788b7b755279820134947f77587f758154797ca269557a557a00787c9c9163041976a9147b7e0288ac7e7c58807c7e67007b757768537901447f7701247f75a8537a757b58807c8201209d7e5279547a7c7558806b5379016a7e7c7e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e6c7c7e7c7eaa7c820128947f7701207f75877768","buildTimestamp":"2026-12-23T16:17:32.509Z","stateFields":[{"name":"count","type":"bigint","index":0,"ctorParamIndex":0,"encoding":"num2bin-le8","byteLength":8,"byteOffset":0,"tailOffset":-40},{"name":"_spentOutpointHash","type":"Sha256","index":1,"initialValue":"0000000000000000000000000000000000000000000000000000000000000000","encoding":"raw","byteLength":32,"byteOffset":8,"tailOffset":-32}],"anf":{"contractName":"Splitter","properties":[{"name":"count","type":"bigint","readonly":false},{"name":"_spentOutpointHash","type":"Sha256","readonly":false,"initialValue":"0000000000000000000000000000000000000000000000000000000000000000"}],"methods":[{"name":"constructor","params":[{"name":"count","type":"bigint"}],"body":[{"name":"t0","value":{"kind":"load_prop","name":"count"}},{"name":"t1","value":{"kind":"call","func":"super","args":["t0"]}},{"name":"t2","value":{"kind":"load_prop","name":"count"}},{"name":"t3","value":{"kind":"update_prop","name":"count","value":"t2"}}],"isPublic":false},{"name":"split","params":[{"name":"_changePKH","type":"Ripemd160"},{"name":"_changeAmount","type":"bigint"},{"name":"txPreimage","type":"SigHashPreimage"}],"body":[{"name":"t0","value":{"kind":"load_param","name":"txPreimage"}},{"name":"t1","value":{"kind":"check_preimage","preimage":"t0"}},{"name":"t2","value":{"kind":"assert","value":"t1"}},{"name":"t3","value":{"kind":"load_param","name":"txPreimage"}},{"name":"t4","value":{"kind":"call","func":"extractSigHashType","args":["t3"]}},{"name":"t5","value":{"kind":"load_const","value":65}},{"name":"t6","value":{"kind":"bin_op","op":"===","left":"t4","right":"t5"}},{"name":"t7","value":{"kind":"assert","value":"t6"}},{"name":"t8","value":{"kind":"load_param","name":"txPreimage"}},{"name":"t9","value":{"kind":"deserialize_state","preimage":"t8"}},{"name":"t10","value":{"kind":"load_const","value":1000}},{"name":"t11","value":{"kind":"load_prop","name":"count"}},{"name":"t12","value":{"kind":"load_const","value":1}},{"name":"t13","value":{"kind":"bin_op","op":"+","left":"t11","right":"t12"}},{"name":"t14","value":{"kind":"load_param","name":"txPreimage"}},{"name":"t15","value":{"kind":"call","func":"extractOutpoint","args":["t14"]}},{"name":"t16","value":{"kind":"call","func":"sha256","args":["t15"]}},{"name":"t17","value":{"kind":"add_output","satoshis":"t10","stateValues":["t13","t16"],"preimage":""}},{"name":"t18","value":{"kind":"load_const","value":1000}},{"name":"t19","value":{"kind":"load_prop","name":"count"}},{"name":"t20","value":{"kind":"load_const","value":100}},{"name":"t21","value":{"kind":"bin_op","op":"+","left":"t19","right":"t20"}},{"name":"t22","value":{"kind":"load_param","name":"txPreimage"}},{"name":"t23","value":{"kind":"call","func":"extractOutpoint","args":["t22"]}},{"name":"t24","value":{"kind":"call","func":"sha256","args":["t23"]}},{"name":"t25","value":{"kind":"add_output","satoshis":"t18","stateValues":["t21","t24"],"preimage":""}},{"name":"t26","value":{"kind":"load_param","name":"_changePKH"}},{"name":"t27","value":{"kind":"load_param","name":"_changeAmount"}},{"name":"t28","value":{"kind":"load_const","value":0}},{"name":"t29","value":{"kind":"bin_op","op":"!==","left":"t27","right":"t28"}},{"name":"t32","value":{"kind":"if","cond":"t29","then":[{"name":"t30","value":{"kind":"call","func":"buildChangeOutput","args":["t26","t27"]}}],"else":[{"name":"t31","value":{"kind":"load_const","value":""}}]}},{"name":"t33","value":{"kind":"call","func":"cat","args":["t17","t25"]}},{"name":"t34","value":{"kind":"call","func":"cat","args":["t33","t32"]}},{"name":"t35","value":{"kind":"call","func":"hash256","args":["t34"]}},{"name":"t36","value":{"kind":"load_param","name":"txPreimage"}},{"name":"t37","value":{"kind":"call","func":"extractOutputHash","args":["t36"]}},{"name":"t38","value":{"kind":"bin_op","op":"===","left":"t35","right":"t37","result_type":"bytes"}},{"name":"t39","value":{"kind":"assert","value":"t38","isAutoInjectedStateCheck":true}}],"isPublic":true}],"parentClass":"StatefulSmartContract"},"codeSeparatorIndex":1,"codeSeparatorIndices":[1],"rawScriptSpans":[{"offset":15,"length":422,"inArity":1,"outArity":1},{"offset":824,"length":422,"inArity":1,"outArity":1}]}
;

test "F-0456: a call that would drop a second addOutput continuation is refused" {
    const allocator = std.testing.allocator;

    var artifact = try types.RunarArtifact.fromJson(allocator, ARTIFACT_JSON);
    defer artifact.deinit();
    var prov = provider_mod.MockProvider.init(allocator, "testnet");
    defer prov.deinit();
    var signer = try signer_mod.LocalSigner.fromHex(KEY);
    {
        const addr = try signer.signer().getAddress(allocator);
        defer allocator.free(addr);
        try prov.addUtxo(addr, .{ .txid = "aa" ** 32, .output_index = 0, .satoshis = 500_000, .script = FUND_SCRIPT });
        try prov.addUtxo(addr, .{ .txid = "bb" ** 32, .output_index = 0, .satoshis = 500_000, .script = FUND_SCRIPT });
    }
    const ctor = [_]types.StateValue{.{ .int = 5 }};
    var contract = try contract_mod.RunarContract.init(allocator, &artifact, &ctor);
    defer contract.deinit();
    const deploy_txid = try contract.deploy(prov.provider(), signer.signer(), .{ .satoshis = 5000 });
    defer allocator.free(deploy_txid);

    const args = [_]types.StateValue{};
    const new_state = [_]types.StateValue{.{ .int = 6 }};
    try std.testing.expectError(
        ContractError.RawOutputLayoutUnsupported,
        contract.call("split", &args, prov.provider(), signer.signer(), null),
    );
    try std.testing.expectError(
        ContractError.RawOutputLayoutUnsupported,
        contract.call("split", &args, prov.provider(), signer.signer(), .{ .new_state = &new_state }),
    );
    try std.testing.expectError(
        ContractError.PrepareCallExtraOutputsUnsupported,
        contract.prepareCall("split", &args, prov.provider(), signer.signer(), null),
    );

    // Only the deploy was broadcast and the state did not move.
    try std.testing.expectEqual(@as(usize, 1), prov.getBroadcastedTxs().len);
    try std.testing.expectEqual(@as(i64, 5), contract.state[0].int);
}
