//! F-0410 follow-up (review finding Z1): an `--ir` `call` to
//! `buildStateOutput`, `getStateScript` or `deserializeState` is refused, as in
//! the six other tiers.
//!
//! `stack_lower.zig`'s `builtin_map` listed all three. No frontend in this tier
//! emits them as a `call` and no typechecker registers them, so only an IR
//! document reached them, and neither table in ir/builtin_arity.zig knew them.
//! `buildStateOutput` was a second name for `computeStateOutput`, so it kept
//! compiling with a surplus argument after that name got its arity rule;
//! `getStateScript` ignored its arguments.
//!
//! What these tests prove: lowering a program with such a call fails with
//! InvalidBuiltin, the error of every unknown name here, at the count the name
//! used to take and with surplus arguments; the same program calling
//! `computeStateOutput` still lowers. What they do NOT prove: the CLI's exit
//! status (see conformance/negatives/f0410-ir-intrinsic-arity-parity.test.ts).

const std = @import("std");
const json_parser = @import("../ir/json.zig");
const stack_lower = @import("../passes/stack_lower.zig");

/// The stateful-counter golden's `increment`, with an extra call before the
/// state write.
const before =
    \\{"contractName":"Counter","methods":[{"body":[{"name":"t0","value":{"kind":"load_prop","name":"count"}},{"name":"t1","value":{"args":["t0"],"func":"super","kind":"call"}},{"name":"t2","value":{"kind":"load_prop","name":"count"}},{"name":"t3","value":{"kind":"update_prop","name":"count","value":"t2"}}],"isPublic":false,"name":"constructor","params":[{"name":"count","type":"bigint"}]},{"body":[{"name":"t0","value":{"kind":"load_param","name":"txPreimage"}},{"name":"t1","value":{"kind":"check_preimage","preimage":"t0","sighashFlag":67}},{"name":"t2","value":{"kind":"assert","value":"t1"}},{"name":"t3","value":{"kind":"load_param","name":"txPreimage"}},{"name":"t4","value":{"args":["t3"],"func":"extractSigHashType","kind":"call"}},{"name":"t5","value":{"kind":"load_const","value":67}},{"name":"t6","value":{"kind":"bin_op","left":"t4","op":"===","right":"t5"}},{"name":"t7","value":{"kind":"assert","value":"t6"}},{"name":"t8","value":{"kind":"load_param","name":"txPreimage"}},{"name":"t9","value":{"kind":"deserialize_state","preimage":"t8"}},{"name":"t10","value":{"kind":"load_prop","name":"count"}},{"name":"t11","value":{"kind":"load_const","value":1}},{"name":"t12","value":{"kind":"bin_op","left":"t10","op":"+","right":"t11"}},{"name":"zPre","value":{"kind":"load_param","name":"txPreimage"}},{"name":"zState","value":{"kind":"get_state_script"}},{"name":"zAmt","value":{"kind":"load_param","name":"_newAmount"}},{"name":"zCall","value":
;
const after =
    \\},{"name":"zLen","value":{"args":["zCall"],"func":"len","kind":"call"}},{"name":"zMin","value":{"kind":"load_const","value":0}},{"name":"zCmp","value":{"kind":"bin_op","left":"zLen","op":">","right":"zMin"}},{"name":"zAssert","value":{"kind":"assert","value":"zCmp"}},{"name":"t13","value":{"kind":"update_prop","name":"count","value":"t12"}},{"name":"t14","value":{"kind":"load_param","name":"txPreimage"}},{"name":"t15","value":{"args":["t14"],"func":"extractAmount","kind":"call"}},{"name":"t16","value":{"kind":"load_param","name":"_newAmount"}},{"name":"t17","value":{"kind":"bin_op","left":"t16","op":">=","right":"t15"}},{"name":"t18","value":{"kind":"assert","value":"t17"}},{"name":"zPre2","value":{"kind":"load_param","name":"txPreimage"}},{"name":"zOut","value":{"args":["zPre2"],"func":"extractOutpoint","kind":"call"}},{"name":"zHash","value":{"args":["zOut"],"func":"sha256","kind":"call"}},{"name":"zBind","value":{"kind":"update_prop","name":"_spentOutpointHash","value":"zHash"}},{"name":"t19","value":{"kind":"get_state_script"}},{"name":"t20","value":{"kind":"load_param","name":"txPreimage"}},{"name":"t21","value":{"kind":"load_param","name":"_newAmount"}},{"name":"t22","value":{"args":["t20","t19","t21"],"func":"computeStateOutput","kind":"call"}},{"name":"t23","value":{"args":["t22"],"func":"hash256","kind":"call"}},{"name":"t24","value":{"kind":"load_param","name":"txPreimage"}},{"name":"t25","value":{"args":["t24"],"func":"extractOutputHash","kind":"call"}},{"name":"t26","value":{"kind":"bin_op","left":"t23","op":"===","result_type":"bytes","right":"t25"}},{"name":"t27","value":{"isAutoInjectedStateCheck":true,"kind":"assert","value":"t26"}}],"isPublic":true,"name":"increment","params":[{"name":"_newAmount","type":"bigint"},{"name":"txPreimage","type":"SigHashPreimage"}],"sigHashType":67}],"parentClass":"StatefulSmartContract","properties":[{"name":"count","readonly":false,"type":"bigint"},{"initialValue":"0000000000000000000000000000000000000000000000000000000000000000","name":"_spentOutpointHash","readonly":false,"type":"Sha256"}]}
;

fn lowerCall(comptime func: []const u8, comptime args: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const src = before ++ "{\"kind\":\"call\",\"func\":\"" ++ func ++ "\",\"args\":[" ++ args ++ "]}" ++ after;
    _ = try stack_lower.lower(a, try json_parser.parseANFProgram(a, src));
}

test "F-0410 control: the program lowers with computeStateOutput" {
    try lowerCall("computeStateOutput", "\"zPre\",\"zState\",\"zAmt\"");
}

test "F-0410: buildStateOutput, getStateScript and deserializeState are not call names" {
    const refused = error.InvalidBuiltin;
    try std.testing.expectError(refused, lowerCall("buildStateOutput", "\"zPre\",\"zState\",\"zAmt\""));
    try std.testing.expectError(refused, lowerCall("buildStateOutput", "\"zPre\",\"zState\",\"zAmt\",\"zAmt\""));
    try std.testing.expectError(refused, lowerCall("getStateScript", ""));
    try std.testing.expectError(refused, lowerCall("getStateScript", "\"zPre\",\"zAmt\""));
    try std.testing.expectError(refused, lowerCall("deserializeState", "\"zPre\""));
    try std.testing.expectError(refused, lowerCall("deserializeState", "\"zPre\",\"zState\",\"zAmt\""));
}
