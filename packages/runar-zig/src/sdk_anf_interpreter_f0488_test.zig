//! F-0488: a property holds the exact bytes the method wrote to it. `1 >> 1` leaves the
//! one byte 0x00, not the minimal (empty) zero, and stack lowering only renames the slot,
//! so a later read in the same method sees those bytes. The interpreter re-minimised the
//! value at the property: it passed a spend the script aborts (OP_ADD refuses the operand)
//! and refused one the script accepts (OP_AND on unequal widths).
//!
//! The script verdict of every case is proved on the real Spend engine by
//! packages/runar-sdk/src/__tests__/f0488-property-raw-bytes.test.ts, which has the same
//! cases. This file proves only that this tier agrees with it.

const std = @import("std");
const interp = @import("sdk_anf_interpreter.zig");

const ANFValue = interp.ANFValue;

/// The value `f` leaves in `v`.
fn run(json: []const u8, x: i64, k: i64) !i64 {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const anf = try interp.parseANFFromJson(a, json);
    var state = std.StringHashMap(ANFValue).init(a);
    try state.put("v", .{ .int = 7 });
    var args = std.StringHashMap(ANFValue).init(a);
    try args.put("x", .{ .int = x });
    try args.put("k", .{ .int = k });
    const result = try interp.executeStrict(a, &anf, "f", state, args, &.{});
    return result.state.get("v").?.int;
}

// this.v = x >> k; this.v = this.v + 1n
test "F-0488: non-minimal zero read by +" {
    try std.testing.expectError(error.ScriptNumberError, run(
        \\{"contractName":"Raw","properties":[{"name":"v","type":"bigint","readonly":false}],"methods":[
        \\{"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
        \\  {"name":"t0","value":{"kind":"load_param","name":"x"}},
        \\  {"name":"t1","value":{"kind":"load_param","name":"k"}},
        \\  {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
        \\  {"name":"t3","value":{"kind":"update_prop","name":"v","value":"t2"}},
        \\  {"name":"t4","value":{"kind":"load_prop","name":"v"}},
        \\  {"name":"t5","value":{"kind":"load_const","value":"1n"}},
        \\  {"name":"t6","value":{"kind":"bin_op","op":"+","left":"t4","right":"t5"}},
        \\  {"name":"t7","value":{"kind":"update_prop","name":"v","value":"t6"}}]}]}
    , 1, 1));
}

// this.v = x >> k; this.v = this.v + 1n
test "F-0488: minimal shift result read by +" {
    try std.testing.expectEqual(@as(i64, 2), try run(
        \\{"contractName":"Raw","properties":[{"name":"v","type":"bigint","readonly":false}],"methods":[
        \\{"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
        \\  {"name":"t0","value":{"kind":"load_param","name":"x"}},
        \\  {"name":"t1","value":{"kind":"load_param","name":"k"}},
        \\  {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
        \\  {"name":"t3","value":{"kind":"update_prop","name":"v","value":"t2"}},
        \\  {"name":"t4","value":{"kind":"load_prop","name":"v"}},
        \\  {"name":"t5","value":{"kind":"load_const","value":"1n"}},
        \\  {"name":"t6","value":{"kind":"bin_op","op":"+","left":"t4","right":"t5"}},
        \\  {"name":"t7","value":{"kind":"update_prop","name":"v","value":"t6"}}]}]}
    , 2, 1));
}

// this.v = x << k; this.v = this.v & 5n
test "F-0488: width kept for a later &" {
    try std.testing.expectEqual(@as(i64, 0), try run(
        \\{"contractName":"Raw","properties":[{"name":"v","type":"bigint","readonly":false}],"methods":[
        \\{"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
        \\  {"name":"t0","value":{"kind":"load_param","name":"x"}},
        \\  {"name":"t1","value":{"kind":"load_param","name":"k"}},
        \\  {"name":"t2","value":{"kind":"bin_op","op":"<<","left":"t0","right":"t1"}},
        \\  {"name":"t3","value":{"kind":"update_prop","name":"v","value":"t2"}},
        \\  {"name":"t4","value":{"kind":"load_prop","name":"v"}},
        \\  {"name":"t5","value":{"kind":"load_const","value":"5n"}},
        \\  {"name":"t6","value":{"kind":"bin_op","op":"&","left":"t4","right":"t5"}},
        \\  {"name":"t7","value":{"kind":"update_prop","name":"v","value":"t6"}}]}]}
    , 2, 8));
}

// this.w(x, k); this.v = this.v + 1n, w(x, k) { this.v = x >> k }
test "F-0488: written by a helper" {
    try std.testing.expectError(error.ScriptNumberError, run(
        \\{"contractName":"Raw","properties":[{"name":"v","type":"bigint","readonly":false}],"methods":[
        \\{"name":"w","isPublic":false,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
        \\  {"name":"t0","value":{"kind":"load_param","name":"x"}},
        \\  {"name":"t1","value":{"kind":"load_param","name":"k"}},
        \\  {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
        \\  {"name":"t3","value":{"kind":"update_prop","name":"v","value":"t2"}}]},
        \\{"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
        \\  {"name":"t0","value":{"kind":"load_param","name":"x"}},
        \\  {"name":"t1","value":{"kind":"load_param","name":"k"}},
        \\  {"name":"t2","value":{"kind":"load_const","value":"@this"}},
        \\  {"name":"t3","value":{"kind":"method_call","object":"t2","method":"w","args":["t0","t1"]}},
        \\  {"name":"t4","value":{"kind":"load_prop","name":"v"}},
        \\  {"name":"t5","value":{"kind":"load_const","value":"1n"}},
        \\  {"name":"t6","value":{"kind":"bin_op","op":"+","left":"t4","right":"t5"}},
        \\  {"name":"t7","value":{"kind":"update_prop","name":"v","value":"t6"}}]}]}
    , 1, 1));
}

// this.v = x >> k; this.v = this.r(), r() { return this.v + 1n }
test "F-0488: read by a helper" {
    try std.testing.expectError(error.ScriptNumberError, run(
        \\{"contractName":"Raw","properties":[{"name":"v","type":"bigint","readonly":false}],"methods":[
        \\{"name":"r","isPublic":false,"params":[],"body":[
        \\  {"name":"t0","value":{"kind":"load_prop","name":"v"}},
        \\  {"name":"t1","value":{"kind":"load_const","value":"1n"}},
        \\  {"name":"t2","value":{"kind":"bin_op","op":"+","left":"t0","right":"t1"}}]},
        \\{"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
        \\  {"name":"t0","value":{"kind":"load_param","name":"x"}},
        \\  {"name":"t1","value":{"kind":"load_param","name":"k"}},
        \\  {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
        \\  {"name":"t3","value":{"kind":"update_prop","name":"v","value":"t2"}},
        \\  {"name":"t4","value":{"kind":"load_const","value":"@this"}},
        \\  {"name":"t5","value":{"kind":"method_call","object":"t4","method":"r","args":[]}},
        \\  {"name":"t6","value":{"kind":"update_prop","name":"v","value":"t5"}}]}]}
    , 1, 1));
}

// this.v = x >> k; this.z(k); this.v = this.v + 1n, z(k) { this.v = k }
test "F-0488: overwritten by a helper" {
    try std.testing.expectEqual(@as(i64, 2), try run(
        \\{"contractName":"Raw","properties":[{"name":"v","type":"bigint","readonly":false}],"methods":[
        \\{"name":"z","isPublic":false,"params":[{"name":"k","type":"bigint"}],"body":[
        \\  {"name":"t0","value":{"kind":"load_param","name":"k"}},
        \\  {"name":"t1","value":{"kind":"update_prop","name":"v","value":"t0"}}]},
        \\{"name":"f","isPublic":true,"params":[{"name":"x","type":"bigint"},{"name":"k","type":"bigint"}],"body":[
        \\  {"name":"t0","value":{"kind":"load_param","name":"x"}},
        \\  {"name":"t1","value":{"kind":"load_param","name":"k"}},
        \\  {"name":"t2","value":{"kind":"bin_op","op":">>","left":"t0","right":"t1"}},
        \\  {"name":"t3","value":{"kind":"update_prop","name":"v","value":"t2"}},
        \\  {"name":"t4","value":{"kind":"load_param","name":"k"}},
        \\  {"name":"t5","value":{"kind":"load_const","value":"@this"}},
        \\  {"name":"t6","value":{"kind":"method_call","object":"t5","method":"z","args":["t4"]}},
        \\  {"name":"t7","value":{"kind":"load_prop","name":"v"}},
        \\  {"name":"t8","value":{"kind":"load_const","value":"1n"}},
        \\  {"name":"t9","value":{"kind":"bin_op","op":"+","left":"t7","right":"t8"}},
        \\  {"name":"t10","value":{"kind":"update_prop","name":"v","value":"t9"}}]}]}
    , 1, 1));
}
