//! F-0003 — an in-range JSON INTEGER that does not fit the field it is
//! narrowed into must produce an error on the `--ir` trust boundary, never an
//! abort.
//!
//! N-115 made the float lane total (`json.floatToInt`) and N-131 then refused
//! floats at the door. Neither touched the `.integer` arms beside them, which
//! narrowed an `i64` straight into an `i32` / `u32` with a bare `@intCast`:
//!
//!     json.zig  parseRawScript   "in_arity":  2147483648   (i32)
//!     json.zig  parseRawScript   "out_arity": 4294967296   (i32)
//!     json.zig  getU32           "index":     8589934592   (u32, syntheticArrayChain)
//!     json.zig  getU32           "length":    8589934592   (u32, syntheticArrayChain)
//!
//! `@intCast` on a value outside the destination is illegal behaviour: a
//! safety-checked abort in Debug/ReleaseSafe (measured `rc=134`, "integer does
//! not fit in destination type") and undefined behaviour in ReleaseFast. Every
//! value above is a perfectly ordinary JSON integer, so nothing in front of
//! the cast stops it.
//!
//! WHAT THESE TESTS PROVE: `parseANFProgram` RETURNS for each of the four
//! fields at the reviewers' exact magnitudes and at the i64 extreme, and what
//! it returns is a typed error. A panicking loader never returns to the test
//! runner, so `expectError` cannot be satisfied by accident — pre-fix the whole
//! test binary died on the first case. The controls prove the refusal is about
//! magnitude: the same documents load at the largest value each field holds.
//!
//! WHAT THEY DO NOT PROVE: that an in-range but absurd arity (2^31 - 1) is
//! handled sensibly by stack lowering — only that the LOADER accepts it. They
//! do not cover `sigHashType` / `sighashFlag`, whose narrowings are fenced by
//! `required_fields` (six legal values) before they run, nor the unguarded
//! `val.array` accesses and unchecked i64 arithmetic that AG-BUG-014 also
//! lists; those are a different defect class.

const std = @import("std");
const testing = std.testing;
const json = @import("json.zig");

/// An UnsafeSmartContract whose first binding is a raw_script with the two
/// arities supplied verbatim. N-071: a public method must end with an assert.
fn irWithArities(allocator: std.mem.Allocator, in_arity: []const u8, out_arity: []const u8) ![]const u8 {
    return std.fmt.allocPrint(allocator,
        \\{{"contractName":"Probe","parentClass":"UnsafeSmartContract","properties":[],"methods":[{{"name":"unlock","params":[],"isPublic":true,"body":[{{"name":"t0","value":{{"kind":"raw_script","bytes":"51","in_arity":{s},"out_arity":{s}}}}},{{"name":"_ok","value":{{"kind":"load_const","value":true}}}},{{"name":"_ok_assert","value":{{"kind":"assert","value":"_ok"}}}}]}}]}}
    , .{ in_arity, out_arity });
}

/// A contract with one readonly property carrying a one-level
/// syntheticArrayChain whose `index` and `length` are supplied verbatim.
fn irWithChainLevel(allocator: std.mem.Allocator, index: []const u8, length: []const u8) ![]const u8 {
    return std.fmt.allocPrint(allocator,
        \\{{"contractName":"Probe","properties":[{{"name":"g__0","type":"bigint","readonly":true,"syntheticArrayChain":[{{"base":"g","index":{s},"length":{s}}}]}}],"methods":[{{"name":"unlock","params":[],"isPublic":true,"body":[{{"name":"_ok","value":{{"kind":"load_const","value":true}}}},{{"name":"_ok_assert","value":{{"kind":"assert","value":"_ok"}}}}]}}]}}
    , .{ index, length });
}

fn expectLoads(src: []const u8, allocator: std.mem.Allocator) !void {
    const program = try json.parseANFProgram(allocator, src);
    try testing.expectEqualStrings("Probe", program.contract_name);
}

// ---------------------------------------------------------------------------
// raw_script arities (i32)
// ---------------------------------------------------------------------------

test "F-0003: a raw_script in_arity above i32 is InvalidConstValue, not an abort" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    // 2^31 (tests-1-190's probe), 2^32, and the largest JSON integer std.json
    // still hands over as `.integer`.
    for ([_][]const u8{ "2147483648", "4294967296", "9223372036854775807" }) |v| {
        const src = try irWithArities(a, v, "1");
        try testing.expectError(error.InvalidConstValue, json.parseANFProgram(a, src));
    }
}

test "F-0003: a raw_script out_arity above i32 is InvalidConstValue, not an abort" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    // 4294967296 is CL-BUG-101's R.arity4294967296.json.
    for ([_][]const u8{ "2147483648", "4294967296", "9223372036854775807" }) |v| {
        const src = try irWithArities(a, "0", v);
        try testing.expectError(error.InvalidConstValue, json.parseANFProgram(a, src));
    }
}

test "F-0003: a raw_script arity below i32 is InvalidConstValue, not an abort" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    // The `< 0` check sits AFTER the narrowing, so a negative magnitude past
    // i32 reached the cast before it reached the check.
    try testing.expectError(error.InvalidConstValue, json.parseANFProgram(a, try irWithArities(a, "-2147483649", "1")));
    try testing.expectError(error.InvalidConstValue, json.parseANFProgram(a, try irWithArities(a, "0", "-9223372036854775808")));
}

test "F-0003 control: raw_script arities at the i32 ceiling still load" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    try expectLoads(try irWithArities(a, "0", "1"), a);
    try expectLoads(try irWithArities(a, "2147483647", "2147483647"), a);
}

// ---------------------------------------------------------------------------
// syntheticArrayChain index / length (u32)
// ---------------------------------------------------------------------------

test "F-0003: a syntheticArrayChain index above u32 is an error, not an abort" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    // 8589934592 is CL-BUG-101's P.chainbig.json.
    for ([_][]const u8{ "4294967296", "8589934592", "9223372036854775807" }) |v| {
        const src = try irWithChainLevel(a, v, "1");
        try testing.expectError(error.UnexpectedValueType, json.parseANFProgram(a, src));
    }
}

test "F-0003: a syntheticArrayChain length above u32 is an error, not an abort" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    for ([_][]const u8{ "4294967296", "8589934592", "9223372036854775807" }) |v| {
        const src = try irWithChainLevel(a, "0", v);
        try testing.expectError(error.UnexpectedValueType, json.parseANFProgram(a, src));
    }
}

test "F-0003 control: a well-formed one-element syntheticArrayChain still loads" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    try expectLoads(try irWithChainLevel(a, "0", "1"), a);
}
