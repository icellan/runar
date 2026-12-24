//! F-0024 — a wrongly-typed IR field is a returned error, never a crash.
//!
//! `ir/json.zig` reads several fields with a BARE tagged-union access once it
//! has decided what kind of value it is looking at:
//!
//!     parseStringArray   val.array, item.string   (elements / args / stateValues / results)
//!     parseIf            then_val.array, else_val.array
//!     parseLoop          body_val.array
//!     parseBinding       value_json.object
//!
//! Accessing the inactive field of a tagged union is illegal behaviour in Zig:
//! a safety-checked abort in Debug/ReleaseSafe, undefined behaviour in
//! ReleaseFast. None of those reads is guarded where it happens. The ONLY
//! thing in front of them is `required_fields.assertRequiredIrFields`, which
//! `parseANFProgram` runs first and which type-checks each of those fields.
//! These tests pin that ordering: delete the walker's check for one of these
//! fields, or move the walk after the parse, and the matching test stops
//! returning and takes the test process down with it.
//!
//! `loop.count` is the other half of the item's assertion. It is not a union
//! read: -1 is refused by the range guard that sits before the `@intCast` to
//! `u32`, and 9223372036854775808 does not fit `i64`, so `std.json` hands it
//! over as a non-integer and the narrowing refuses it.
//!
//! WHAT THESE TESTS PROVE: for every document below `parseANFProgram` RETURNS,
//! and returns the specific error named in the test. A crashing parse never
//! returns to the test runner. Each malformed document differs from a
//! well-formed one in a single field, and the controls prove the well-formed
//! one parses (add_output excepted, see the control), so the refusal is caused
//! by that field and not by the fixture.
//!
//! WHAT THEY DO NOT PROVE: they were never RED. The guard predates this item
//! (the reviewer's claim that these inputs crash did not reproduce), so these
//! are regression pins, not a reproduction. They do not prove the absence of
//! a bare union read on a field NOT listed here, they do not exercise the CLI
//! exit code or diagnostic text, and they say nothing about ReleaseFast.

const std = @import("std");
const json_parser = @import("../ir/json.zig");

/// A one-method program whose public method body is `t0 = load_param a`, then
/// `binding` verbatim, then a terminal `assert(t0)`. The contract is stateless
/// with no properties.
fn programWith(allocator: std.mem.Allocator, binding: []const u8) ![]const u8 {
    return std.fmt.allocPrint(allocator,
        \\{{"contractName":"C","parentClass":"SmartContract","properties":[],"methods":[{{"name":"m","isPublic":true,"params":[{{"name":"a","type":"bigint"}}],"body":[{{"name":"t0","value":{{"kind":"load_param","name":"a"}}}},{s},{{"name":"t9","value":{{"kind":"assert","value":"t0"}}}}]}}]}}
    , .{binding});
}

fn expectRefused(expected: anyerror, binding: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectError(expected, json_parser.parseANFProgram(a, try programWith(a, binding)));
}

fn expectParses(binding: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    _ = try json_parser.parseANFProgram(a, try programWith(a, binding));
}

// ---------------------------------------------------------------------------
// Controls: the well-formed counterpart of every document below parses.
// ---------------------------------------------------------------------------

test "F-0024 control: the well-formed documents parse" {
    try expectParses("{\"name\":\"t1\",\"value\":{\"kind\":\"array_literal\",\"elements\":[\"t0\"]}}");
    try expectParses("{\"name\":\"t1\",\"value\":{\"kind\":\"call\",\"func\":\"abs\",\"args\":[\"t0\"]}}");
    try expectParses("{\"name\":\"t1\",\"value\":{\"kind\":\"method_call\",\"object\":\"this\",\"method\":\"h\",\"args\":[\"t0\"]}}");
    // No add_output control: a well-formed add_output is only legal inside the
    // full stateful scaffold (checkPreimage entry, state continuation), which
    // this fixture does not build. Its refusal below is still attributable:
    // IRFieldWrongType is raised only by the required-fields walker, which
    // runs before any parent-class rule.
    try expectParses("{\"name\":\"t1\",\"value\":{\"kind\":\"if\",\"cond\":\"t0\",\"then\":[],\"else\":[],\"results\":[]}}");
    try expectParses("{\"name\":\"t1\",\"value\":{\"kind\":\"if\",\"cond\":\"t0\",\"then\":[{\"name\":\"t2\",\"value\":{\"kind\":\"loop\",\"iterVar\":\"i\",\"count\":2,\"body\":[]}}],\"else\":[]}}");
    try expectParses("{\"name\":\"t1\",\"value\":{\"kind\":\"loop\",\"iterVar\":\"i\",\"count\":2,\"body\":[]}}");
}

// ---------------------------------------------------------------------------
// array_literal.elements — the item's literal assertion (parseStringArray).
// ---------------------------------------------------------------------------

test "F-0024: array_literal elements that is an integer is refused" {
    try expectRefused(error.IRFieldWrongType, "{\"name\":\"t1\",\"value\":{\"kind\":\"array_literal\",\"elements\":5}}");
}

test "F-0024: array_literal elements that is an object is refused" {
    try expectRefused(error.IRFieldWrongType, "{\"name\":\"t1\",\"value\":{\"kind\":\"array_literal\",\"elements\":{}}}");
}

test "F-0024: array_literal elements holding a non-string is refused" {
    try expectRefused(error.IRFieldWrongType, "{\"name\":\"t1\",\"value\":{\"kind\":\"array_literal\",\"elements\":[5]}}");
}

// ---------------------------------------------------------------------------
// The other string lists read through the same bare access.
// ---------------------------------------------------------------------------

test "F-0024: call args that is not an array is refused" {
    try expectRefused(error.IRFieldWrongType, "{\"name\":\"t1\",\"value\":{\"kind\":\"call\",\"func\":\"abs\",\"args\":5}}");
}

test "F-0024: method_call args that is not an array is refused" {
    try expectRefused(error.IRFieldWrongType, "{\"name\":\"t1\",\"value\":{\"kind\":\"method_call\",\"object\":\"this\",\"method\":\"h\",\"args\":\"t0\"}}");
}

test "F-0024: add_output stateValues that is not an array is refused" {
    try expectRefused(error.IRFieldWrongType, "{\"name\":\"t1\",\"value\":{\"kind\":\"add_output\",\"satoshis\":\"t0\",\"stateValues\":5}}");
}

test "F-0024: if results that is not an array is refused" {
    try expectRefused(error.IRFieldWrongType, "{\"name\":\"t1\",\"value\":{\"kind\":\"if\",\"cond\":\"t0\",\"then\":[],\"else\":[],\"results\":\"r\"}}");
}

// ---------------------------------------------------------------------------
// Binding lists (parseIf / parseLoop).
// ---------------------------------------------------------------------------

test "F-0024: if then that is not an array is refused" {
    try expectRefused(error.IRFieldWrongType, "{\"name\":\"t1\",\"value\":{\"kind\":\"if\",\"cond\":\"t0\",\"then\":5,\"else\":[]}}");
}

test "F-0024: if else that is not an array is refused" {
    try expectRefused(error.IRFieldWrongType, "{\"name\":\"t1\",\"value\":{\"kind\":\"if\",\"cond\":\"t0\",\"then\":[],\"else\":\"x\"}}");
}

test "F-0024: a non-array loop body nested inside an if arm is refused" {
    try expectRefused(error.IRFieldWrongType, "{\"name\":\"t1\",\"value\":{\"kind\":\"if\",\"cond\":\"t0\",\"then\":[{\"name\":\"t2\",\"value\":{\"kind\":\"loop\",\"iterVar\":\"i\",\"count\":2,\"body\":{}}}],\"else\":[]}}");
}

// ---------------------------------------------------------------------------
// loop.count — the item's literal assertion.
// ---------------------------------------------------------------------------

test "F-0024: loop count -1 is refused" {
    try expectRefused(error.LoopCountExceedsMaximum, "{\"name\":\"t1\",\"value\":{\"kind\":\"loop\",\"iterVar\":\"i\",\"count\":-1,\"body\":[]}}");
}

test "F-0024: loop count 9223372036854775808 is refused" {
    try expectRefused(error.UnexpectedValueType, "{\"name\":\"t1\",\"value\":{\"kind\":\"loop\",\"iterVar\":\"i\",\"count\":9223372036854775808,\"body\":[]}}");
}
