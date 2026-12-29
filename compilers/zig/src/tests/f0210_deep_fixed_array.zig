//! F-0210 (CL-BUG-399): a FixedArray property nested three or more levels.
//!
//! The parsers recorded two levels, and expand_fixed_arrays gave the third the
//! element type bigint. An element write then named a slot that did not exist
//! and was dropped without a diagnostic. With an initializer that fits two
//! levels the contract compiled, as a terminal method without a continuation:
//! anyone could spend it.
//!
//! What this proves: such an initializer is refused; three and four levels
//! expand to one slot per leaf, and an element write keeps the continuation; a
//! wrong leaf type in a write, an addOutput value or a SigHashPreimage property
//! is refused; expand_fixed_arrays refuses a nested array whose parser did not
//! record its whole shape.
//! What it does NOT prove: agreement with the other six tiers. That is
//! conformance/negatives/f0210-deep-fixed-array-parity.test.ts.

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");
const types = @import("../ir/types.zig");
const parse_ts = @import("../passes/parse_ts.zig");
const validate = @import("../passes/validate.zig");
const typecheck = @import("../passes/typecheck.zig");
const expand = @import("../passes/expand_fixed_arrays.zig");

const THREE = "FixedArray<FixedArray<FixedArray<bigint, 2>, 2>, 2>";
const THREE_INIT = "[[[1n, 2n], [3n, 4n]], [[5n, 6n], [7n, 8n]]]";

fn source(a: std.mem.Allocator, ty: []const u8, init: []const u8, stmt: []const u8) ![]const u8 {
    return std.fmt.allocPrint(a,
        \\import {{ StatefulSmartContract, assert }} from 'runar-lang';
        \\import type {{ FixedArray, ByteString, SigHashPreimage }} from 'runar-lang';
        \\class Cube extends StatefulSmartContract {{
        \\  cube: {s} = {s};
        \\  constructor() {{ super(); }}
        \\  public set(v: bigint, b: ByteString) {{
        \\    {s}
        \\    assert(v > 0n);
        \\  }}
        \\}}
    , .{ ty, init, stmt });
}

fn expectMessage(list: []const types.CompilerDiagnostic, want: []const u8) !void {
    for (list) |e| if (std.mem.indexOf(u8, e.message, want) != null) return;
    for (list) |e| std.debug.print("F-0210: got: {s}\n", .{e.message});
    std.debug.print("F-0210: no diagnostic holds: {s}\n", .{want});
    return error.TestUnexpectedResult;
}

fn typeErrors(a: std.mem.Allocator, contract: types.ContractNode) ![]const types.CompilerDiagnostic {
    const messages = (try typecheck.typeCheck(a, contract)).errors;
    const out = try a.alloc(types.CompilerDiagnostic, messages.len);
    for (out, messages) |*d, m| d.* = .{ .message = m, .severity = .@"error" };
    return out;
}

fn parsed(a: std.mem.Allocator, src: []const u8) !types.ContractNode {
    const r = parse_ts.parseTs(a, src, "Cube.runar.ts");
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    return r.contract.?;
}

test "F-0210: a two-level initializer on a three-level array is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try expand.expand(a, try parsed(a, try source(a, THREE, "[[5n, 6n], [7n, 8n]]", "this.cube[0][1][1] = v;")));
    try expectMessage(r.errors, "Nested FixedArray element must be an array literal");
}

test "F-0210: three and four levels expand to one slot per leaf" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const three = try expand.expand(a, try parsed(a, try source(a, THREE, THREE_INIT, "this.cube[0][1][1] = v;")));
    try std.testing.expectEqual(@as(usize, 0), three.errors.len);
    try std.testing.expectEqual(@as(usize, 8), three.contract.properties.len);
    try std.testing.expectEqualStrings("cube__0__0__0", three.contract.properties[0].name);
    try std.testing.expectEqualStrings("cube__1__1__1", three.contract.properties[7].name);

    const four = try expand.expand(a, try parsed(a, try source(
        a,
        "FixedArray<FixedArray<FixedArray<FixedArray<bigint, 3>, 2>, 1>, 2>",
        "[[[[1n, 2n, 3n], [4n, 5n, 6n]]], [[[7n, 8n, 9n], [10n, 11n, 12n]]]]",
        "this.cube[1][0][1][2] = v;",
    )));
    try std.testing.expectEqual(@as(usize, 0), four.errors.len);
    try std.testing.expectEqual(@as(usize, 12), four.contract.properties.len);
    try std.testing.expectEqualStrings("cube__1__0__1__2", four.contract.properties[11].name);
}

test "F-0210: a three-level element write keeps the state continuation" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try compiler_api.compileSource(a, try source(a, THREE, THREE_INIT, "this.cube[0][1][1] = v;"), "Cube.runar.ts");
    // OP_CODESEPARATOR after the first opcode, `61ab`, marks the continuation;
    // the dropped write compiled to a script that starts `76ab`.
    try std.testing.expectEqualStrings("61ab", r.script_hex[0..4]);
    try std.testing.expect(std.mem.indexOf(u8, r.artifact_json.?, "\"isTerminal\":true") == null);
}

test "F-0210: a three-level leaf has its declared type" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const write = try typeErrors(a, try parsed(a, try source(a, THREE, THREE_INIT, "this.cube[0][1][1] = b;")));
    try expectMessage(write, "type 'ByteString' is not assignable to type 'bigint'");
    const output = try typeErrors(a, try parsed(a, try source(a, THREE, THREE_INIT, "this.addOutput(1000n, 1n, 2n, 3n, 4n, b, 6n, 7n, 8n);")));
    try expectMessage(output, "addOutput() argument 6 (cube__1__0__0) must be 'bigint', got 'ByteString'");
    const preimages = try validate.validate(a, try parsed(a, try source(a, "FixedArray<FixedArray<FixedArray<SigHashPreimage, 2>, 2>, 2>", THREE_INIT, "assert(true);")));
    try expectMessage(preimages.errors, "property 'cube' cannot hold a SigHashPreimage");
}

test "F-0210: a nested array whose shape is not fully recorded is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const contract = try parsed(a, try source(a, THREE, THREE_INIT, "this.cube[0][1][1] = v;"));
    const Lost = enum { nested_length, leaf, deeper };
    for ([_]Lost{ .nested_length, .leaf, .deeper }) |lost| {
        const props = try a.dupe(types.PropertyNode, contract.properties);
        switch (lost) {
            .nested_length => props[0].fixed_array_nested_length = 0,
            .leaf => props[0].fixed_array_leaf = .unknown,
            .deeper => props[0].fixed_array_deeper_lengths = &.{},
        }
        var c = contract;
        c.properties = props;
        const r = try expand.expand(a, c);
        try expectMessage(r.errors, "FixedArray property 'cube' cannot be expanded");
    }
}
