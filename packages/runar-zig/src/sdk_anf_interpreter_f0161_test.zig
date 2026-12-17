//! F-0161 (CL-BUG-007): the Zig SDK ANF interpreter returned a VALUE for every
//! construct it does not model: `none` for an unknown ANF kind (`raw_script`
//! had no parser arm, so it was one) and for an unknown builtin or a
//! `method_call` naming no private method, `int 0` for an unknown numeric
//! bin_op, `""` for an unknown ByteString bin_op (including `&`), the operand
//! unchanged for an unknown unary op, and 32 zero bytes for `merkleRoot*`.
//! The SDK call path derives the continuation state with this interpreter, so a
//! state field fed by any of those was silently wrong. The TS reference (F-145)
//! refuses all of them.
//!
//! Proves: each construct above now makes `computeNewState` return
//! `error.NotModelled` (the ANF is parsed from JSON, as the SDK loads an
//! artifact); `raw_script` with out_arity 0 is accepted (TS carve-out);
//! `merkleRootSha256` computes the root TS computes -- that vector was checked
//! against the compiled script in @bsv/sdk's Spend -- and `bbFieldMul`, the
//! compiler scaffolding calls and `extractSigHashType` still evaluate.
//! Does NOT prove: script execution (Zig ships no ScriptVM), or that every ANF
//! construct the compiler can emit is modelled -- only that an unmodelled one
//! can no longer pass silently.

const std = @import("std");
const interp = @import("sdk_anf_interpreter.zig");

const ANFValue = interp.ANFValue;

/// Run method `m` of a one-property (`p`) probe whose body is `body_json`.
fn run(a: std.mem.Allocator, body_json: []const u8) !ANFValue {
    const json = try std.fmt.allocPrint(a,
        \\{{"contractName":"Probe","properties":[{{"name":"p","type":"bigint","readonly":false}}],
        \\"methods":[{{"name":"m","isPublic":true,"params":[],"body":{s}}}]}}
    , .{body_json});
    const anf = try interp.parseANFFromJson(a, json);
    var cs = std.StringHashMap(ANFValue).init(a);
    try cs.put("p", .{ .int = 7 });
    const call_args = std.StringHashMap(ANFValue).init(a);
    const ns = try interp.computeNewState(a, &anf, "m", cs, call_args, &.{});
    return ns.get("p").?;
}

fn expectRefused(body_json: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const r = run(arena.allocator(), body_json);
    if (r) |v| {
        std.debug.print("expected error.NotModelled for {s}, got {any}\n", .{ body_json, v });
        return error.TestExpectedRefusal;
    } else |e| try std.testing.expectEqual(error.NotModelled, e);
}

fn callBody(comptime func: []const u8) []const u8 {
    return
    \\[{"name":"a","value":{"kind":"load_const","value":"0000"}},
    \\ {"name":"r","value":{"kind":"call","func":"
    ++ func ++
        \\","args":["a","a"]}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"r"}}]
    ;
}

test "F-0161: r = call ecAdd(a, b); update_prop p = r is refused" {
    try expectRefused(callBody("ecAdd"));
}

test "F-0161: unmodelled builtins are refused" {
    // `verifyRabinSig` is absent: it is computed (X-0044), see the B1 tests
    // below.
    inline for (.{
        "verifyWOTS",     "blake3Hash",       "blake3Compress", "verifySLHDSA_SHA2_128s",
        "p256Add",        "p384Mul",          "verifyECDSA_P256", "merkleRootHash256",
        "ecMulGen",       "totallyMadeUpFn",
    }) |func| {
        try expectRefused(callBody(func));
    }
}

test "F-0161: raw_script with out_arity 1 is refused" {
    try expectRefused(
        \\[{"name":"r","value":{"kind":"raw_script","bytes":"76","in_arity":0,"out_arity":1}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"r"}}]
    );
}

test "F-0161 CONTROL: raw_script with out_arity 0 is accepted" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const v = try run(arena.allocator(),
        \\[{"name":"r","value":{"kind":"raw_script","bytes":"75","in_arity":1,"out_arity":0}},
        \\ {"name":"c","value":{"kind":"load_const","value":9}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"c"}}]
    );
    try std.testing.expectEqual(@as(i64, 9), v.int);
}

test "F-0161: unknown, missing and nop ANF kinds are refused" {
    try expectRefused(
        \\[{"name":"r","value":{"kind":"totally_bogus_kind"}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"r"}}]
    );
    try expectRefused(
        \\[{"name":"r","value":{}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"r"}}]
    );
    try expectRefused(
        \\[{"name":"r","value":{"kind":"nop"}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"r"}}]
    );
}

test "F-0161: unknown numeric bin_op is refused" {
    try expectRefused(
        \\[{"name":"a","value":{"kind":"load_const","value":2}},
        \\ {"name":"r","value":{"kind":"bin_op","op":"**","left":"a","right":"a"}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"r"}}]
    );
}

test "F-0161: ByteString & (not modelled here, as in TS) and other ByteString ops are refused" {
    try expectRefused(
        \\[{"name":"a","value":{"kind":"load_const","value":"ff"}},
        \\ {"name":"b","value":{"kind":"load_const","value":"0f"}},
        \\ {"name":"r","value":{"kind":"bin_op","op":"&","left":"a","right":"b","result_type":"bytes"}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"r"}}]
    );
    try expectRefused(
        \\[{"name":"a","value":{"kind":"load_const","value":"ff"}},
        \\ {"name":"r","value":{"kind":"bin_op","op":"<<","left":"a","right":"a","result_type":"bytes"}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"r"}}]
    );
}

test "F-0161: unknown unary ops are refused" {
    try expectRefused(
        \\[{"name":"a","value":{"kind":"load_const","value":5}},
        \\ {"name":"r","value":{"kind":"unary_op","op":"abs","operand":"a"}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"r"}}]
    );
    try expectRefused(
        \\[{"name":"a","value":{"kind":"load_const","value":"ff"}},
        \\ {"name":"r","value":{"kind":"unary_op","op":"-","operand":"a","result_type":"bytes"}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"r"}}]
    );
}

test "F-0161: method_call naming no private method is refused" {
    try expectRefused(
        \\[{"name":"r","value":{"kind":"method_call","object":"this","method":"nope","args":[]}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"r"}}]
    );
}

test "F-0161 CONTROL: merkleRootSha256 computes the root TS (and the script) computes" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const v = try run(arena.allocator(),
        \\[{"name":"l","value":{"kind":"load_const","value":"1111111111111111111111111111111111111111111111111111111111111111"}},
        \\ {"name":"pr","value":{"kind":"load_const","value":"
    ++ "aa" ** 32 ++ "bb" ** 32 ++ "cc" ** 32 ++ "dd" ** 32 ++
        \\"}},
        \\ {"name":"i","value":{"kind":"load_const","value":5}},
        \\ {"name":"d","value":{"kind":"load_const","value":4}},
        \\ {"name":"r","value":{"kind":"call","func":"merkleRootSha256","args":["l","pr","i","d"]}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"r"}}]
    );
    try std.testing.expectEqualStrings("17a34bb7bca6ae6c844340326be8a73283e1112c6604e7a7eeaefdbcc1fc0a3d", v.bytes);
}

test "F-0161 CONTROL: bbFieldMul, scaffolding calls and extractSigHashType still evaluate" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const v = try run(arena.allocator(),
        \\[{"name":"s0","value":{"kind":"call","func":"computeStateOutput","args":[]}},
        \\ {"name":"s1","value":{"kind":"call","func":"buildChangeOutput","args":[]}},
        \\ {"name":"s2","value":{"kind":"call","func":"super","args":[]}},
        \\ {"name":"pre","value":{"kind":"load_const","value":"00"}},
        \\ {"name":"h","value":{"kind":"call","func":"extractSigHashType","args":["pre"]}},
        \\ {"name":"a","value":{"kind":"load_const","value":2013265920}},
        \\ {"name":"b","value":{"kind":"load_const","value":2013265919}},
        \\ {"name":"r","value":{"kind":"call","func":"bbFieldMul","args":["a","b"]}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"r"}}]
    );
    try std.testing.expectEqual(@as(i64, 2), v.int);
}

// ---------------------------------------------------------------------------
// F-0161 review round (B1 / N1)
// ---------------------------------------------------------------------------

const RABIN_HEAD =
    \\[{"name":"a","value":{"kind":"load_const","value":"0000"}},
    \\ {"name":"v","value":{"kind":"call","func":"verifyRabinSig","args":["a","a","a","a"]}},
;

// X-0044: these three used to expect error.NotModelled (F-0161 B1). The
// builtin is now computed: with n = 0 the script aborts in OP_MOD and the TS
// reference interpreter answers false, so the verdict here is false.

test "F-0161 B1 (X-0044): verifyRabinSig feeding update_prop is computed" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const v = try run(arena.allocator(), RABIN_HEAD ++
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"v"}}]
    );
    try std.testing.expectEqual(false, v.boolean);
}

test "F-0161 B1 (X-0044): verifyRabinSig as an if condition is computed" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const v = try run(arena.allocator(), RABIN_HEAD ++
        \\ {"name":"c","value":{"kind":"if","cond":"v",
        \\   "then":[{"name":"o","value":{"kind":"load_const","value":1}},{"name":"u1","value":{"kind":"update_prop","name":"p","value":"o"}}],
        \\   "else":[{"name":"t","value":{"kind":"load_const","value":2}},{"name":"u2","value":{"kind":"update_prop","name":"p","value":"t"}}]}}]
    );
    try std.testing.expectEqual(@as(i64, 2), v.int);
}

test "F-0161 B1 (X-0044): verifyRabinSig through ! or an @ref: alias is computed" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const n = try run(arena.allocator(), RABIN_HEAD ++
        \\ {"name":"n","value":{"kind":"unary_op","op":"!","operand":"v"}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"n"}}]
    );
    try std.testing.expectEqual(true, n.boolean);
    const w = try run(arena.allocator(), RABIN_HEAD ++
        \\ {"name":"w","value":{"kind":"load_const","value":"@ref:v"}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"w"}}]
    );
    try std.testing.expectEqual(false, w.boolean);
}

test "F-0161 B1 CONTROL: assert-only verifyRabinSig still derives state" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const v = try run(arena.allocator(), RABIN_HEAD ++
        \\ {"name":"x","value":{"kind":"assert","value":"v"}},
        \\ {"name":"c","value":{"kind":"load_const","value":9}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"c"}}]
    );
    try std.testing.expectEqual(@as(i64, 9), v.int);
}

test "F-0161 N1: a non-numeric ByteString read as a number is refused" {
    try expectRefused(
        \\[{"name":"a","value":{"kind":"load_const","value":"ab"}},
        \\ {"name":"one","value":{"kind":"load_const","value":1}},
        \\ {"name":"r","value":{"kind":"bin_op","op":"+","left":"a","right":"one"}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"r"}}]
    );
}

test "F-0161 N1 CONTROL: a digit-only string is read as decimal (TS parity)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const v = try run(arena.allocator(),
        \\[{"name":"a","value":{"kind":"load_const","value":"12"}},
        \\ {"name":"one","value":{"kind":"load_const","value":1}},
        \\ {"name":"r","value":{"kind":"bin_op","op":"+","left":"a","right":"one"}},
        \\ {"name":"u","value":{"kind":"update_prop","name":"p","value":"r"}}]
    );
    try std.testing.expectEqual(@as(i64, 13), v.int);
}
