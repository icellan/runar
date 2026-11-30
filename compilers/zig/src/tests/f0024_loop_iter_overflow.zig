//! F-0024 — a loop whose iterator runs past `i64` must compile, not abort.
//!
//! Stack lowering unrolls a `loop` binding and pushes `start + n*step` on
//! iteration `n`. `start` is an `i64` in this tier and the sum was computed in
//! `i64` with plain `+` / `*`:
//!
//!     stack_lower.zig  LoopTask.step   fl.start + @as(i64, @intCast(n)) * fl.step
//!
//! Signed overflow is illegal behaviour in Zig: a safety-checked abort in
//! Debug/ReleaseSafe (measured `rc=134`, "panic: integer overflow") and
//! undefined behaviour in ReleaseFast. The loader bounds `count` (N-115) and
//! refuses a `start` outside `i64` (N-133), but nothing bounds their SUM, so
//! this perfectly well-formed `--ir` document killed the process:
//!
//!     {"kind":"loop","start":9223372036854775807,"step":1,"count":2, ...}
//!
//! The iterator is a Script number, which is arbitrary precision, and the Go
//! tier (start is a big integer there) compiles the same document. So the
//! value is not refused here either: the sum is taken in `i128`, which cannot
//! overflow for an `i64` start and a count capped at 10000, and a result
//! outside `i64` goes out through the arbitrary-precision push the tier
//! already has (`emitPushConstInteger`).
//!
//! The expected hex in every case below was MEASURED from the Go tier
//! (`compilers/go/runar-go --ir <doc> --hex`) on the identical document, so
//! each assertion is a cross-tier byte-parity claim, not this tier agreeing
//! with itself.
//!
//! WHAT THESE TESTS PROVE: for a `start` at either `i64` extreme, in both step
//! directions and in both spellings of `start` (bare number and `"<n>n"`
//! string), parse -> stack lowering -> peephole -> emit RETURNS, and returns
//! the bytes Go emits, including the 9-byte pushes for 2^63, 2^63 + 1 and
//! -(2^63) - 1. A panicking lowering never returns to the test runner, so
//! pre-fix each of the four overflow cases terminated the test process. The
//! controls prove iterator values that stay inside `i64` are unchanged.
//!
//! WHAT THEY DO NOT PROVE: that the pushed value is right when the script
//! runs (nothing here executes the script); that a `start` outside `i64`
//! compiles (it is still refused, N-133 — a real split with the tiers whose
//! start is arbitrary precision); or anything about the SOURCE path, where a
//! loop bound must itself be an `i64` literal and the sum therefore cannot
//! leave `i64` (measured: `for (i = 2^63-2; i <= 2^63-1; i++)` compiled before
//! this change).

const std = @import("std");
const json_parser = @import("../ir/json.zig");
const types = @import("../ir/types.zig");
const stack_lower = @import("../passes/stack_lower.zig");
const peephole = @import("../passes/peephole.zig");
const emit = @import("../codegen/emit.zig");

/// Mirror main.zig's compileFromIR --hex pipeline:
/// parse ANF JSON -> stack lower -> peephole -> emitArtifact -> "script" hex.
fn compileIrToHex(allocator: std.mem.Allocator, json: []const u8) ![]const u8 {
    const program = try json_parser.parseANFProgram(allocator, json);
    const stack_program = try stack_lower.lower(allocator, program);
    const optimized_methods = try peephole.optimize(allocator, stack_program.methods);
    const optimized_stack_program = types.StackProgram{
        .methods = optimized_methods,
        .contract_name = stack_program.contract_name,
        .properties = stack_program.properties,
        .constructor_params = stack_program.constructor_params,
    };
    const artifact = try emit.emitArtifact(allocator, optimized_stack_program, program);
    const marker = "\"script\":\"";
    const idx = std.mem.indexOf(u8, artifact, marker) orelse return error.MissingHex;
    const after = idx + marker.len;
    const end = std.mem.indexOfPos(u8, artifact, after, "\"") orelse return error.MissingHex;
    return artifact[after..end];
}

/// The `bounded-loop` conformance fixture's ANF (sum += start + i over the
/// loop, then assert(sum === expectedSum)) with the loop's `start`, `step`
/// and `count` supplied verbatim.
fn loopIr(allocator: std.mem.Allocator, start: []const u8, step: []const u8, count: []const u8) ![]const u8 {
    return std.fmt.allocPrint(allocator,
        \\{{"contractName":"BoundedLoop","parentClass":"SmartContract","properties":[{{"name":"expectedSum","readonly":true,"type":"bigint"}}],"methods":[{{"name":"constructor","isPublic":false,"params":[{{"name":"expectedSum","type":"bigint"}}],"body":[{{"name":"t0","value":{{"kind":"load_prop","name":"expectedSum"}}}},{{"name":"t1","value":{{"kind":"call","func":"super","args":["t0"]}}}},{{"name":"t2","value":{{"kind":"load_prop","name":"expectedSum"}}}},{{"name":"t3","value":{{"kind":"update_prop","name":"expectedSum","value":"t2"}}}}]}},{{"name":"verify","isPublic":true,"params":[{{"name":"start","type":"bigint"}}],"body":[{{"name":"t0","value":{{"kind":"load_const","value":0}}}},{{"name":"sum","value":{{"kind":"load_const","value":"@ref:t0"}}}},{{"name":"t5","value":{{"kind":"loop","iterVar":"i","start":{s},"step":{s},"count":{s},"body":[{{"name":"t1","value":{{"kind":"load_param","name":"start"}}}},{{"name":"t2","value":{{"kind":"bin_op","op":"+","left":"sum","right":"t1"}}}},{{"name":"t3","value":{{"kind":"load_param","name":"i"}}}},{{"name":"t4","value":{{"kind":"bin_op","op":"+","left":"t2","right":"t3"}}}},{{"name":"sum","value":{{"kind":"load_const","value":"@ref:t4"}}}}]}}}},{{"name":"t6","value":{{"kind":"load_prop","name":"expectedSum"}}}},{{"name":"t7","value":{{"kind":"bin_op","op":"===","left":"sum","right":"t6"}}}},{{"name":"t8","value":{{"kind":"assert","value":"t7"}}}}]}}]}}
    , .{ start, step, count });
}

fn expectLoopHex(start: []const u8, step: []const u8, count: []const u8, go_hex: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const hex = try compileIrToHex(a, try loopIr(a, start, step, count));
    try std.testing.expectEqualStrings(go_hex, hex);
}

// ---------------------------------------------------------------------------
// The iterator leaves i64: pre-fix every one of these aborted the process.
// ---------------------------------------------------------------------------

test "F-0024: a loop counting up from i64 max pushes 2^63, not an abort" {
    // Iterations: 2^63 - 1 (8-byte push), 2^63 (9-byte push 00..00 80 00).
    try expectLoopHex("9223372036854775807", "1", "2", "0008ffffffffffffff7f52797b7c937c93090000000000000080007b7b7c937c93009c");
}

test "F-0024: a loop counting up from i64 max keeps going past 2^63" {
    try expectLoopHex("9223372036854775807", "1", "3", "0008ffffffffffffff7f52797b7c937c930900000000000000800052797b7c937c93090100000000000080007b7b7c937c93009c");
}

test "F-0024: a loop counting down from i64 min pushes -(2^63) - 1, not an abort" {
    // Iterations: -(2^63) (9-byte push 00..00 80 80), -(2^63) - 1 (01 00..00 80 80).
    try expectLoopHex("-9223372036854775808", "-1", "2", "000900000000000000808052797b7c937c93090100000000000080807b7b7c937c93009c");
}

test "F-0024: the \"<n>n\" string spelling of an i64-max start takes the same path" {
    try expectLoopHex("\"9223372036854775807n\"", "1", "2", "0008ffffffffffffff7f52797b7c937c93090000000000000080007b7b7c937c93009c");
}

// ---------------------------------------------------------------------------
// Controls: iterator values that stay inside i64 are unchanged by the fix.
// ---------------------------------------------------------------------------

test "F-0024 control: a single iteration at i64 max" {
    try expectLoopHex("9223372036854775807", "1", "1", "0008ffffffffffffff7f7b7b7c937c93009c");
}

test "F-0024 control: counting down from i64 max stays in range" {
    try expectLoopHex("9223372036854775807", "-1", "3", "0008ffffffffffffff7f52797b7c937c9308feffffffffffff7f52797b7c937c9308fdffffffffffff7f7b7b7c937c93009c");
}

test "F-0024 control: counting up from i64 min stays in range" {
    try expectLoopHex("-9223372036854775808", "1", "2", "000900000000000000808052797b7c937c9308ffffffffffffffff7b7b7c937c93009c");
}

test "F-0024 control: an ordinary zero-start loop is byte-identical" {
    try expectLoopHex("0", "1", "2", "000052797b7c937c93517b7b7c937c93009c");
}
