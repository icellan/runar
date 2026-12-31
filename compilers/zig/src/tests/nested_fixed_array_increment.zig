//! A statement-position `++` / `--` on an element of a NESTED FixedArray
//! (`this.grid[0][1]++`).
//!
//! The N-124 desugar only matched a single-level chain: it asked whether the
//! increment's immediate object (`this.grid[0]`) was an array property, which
//! it is not, so the increment fell through to the expression-position refusal
//! ("only supported as a statement") even though it IS a statement. Go, and the
//! other tiers, compile it to exactly the hand-written assignment, which Zig
//! already accepts. This pins that the increment compiles to the bytes of the
//! assignment it is defined to be.
//!
//! F-0913: equal bytes alone also hold when both statements are dropped, as
//! F-0210 dropped element writes at three levels. Each case therefore also
//! needs the state continuation, and one script for a different element.
//! The 7-tier shape is
//! conformance/negatives/f0913-nested-fixed-array-increment-parity.test.ts.

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

fn src(comptime ty: []const u8, comptime init: []const u8, comptime body: []const u8) []const u8 {
    return "import { StatefulSmartContract, FixedArray } from 'runar-lang';\n" ++
        "class Grid extends StatefulSmartContract {\n" ++
        "  grid: " ++ ty ++ " = " ++ init ++ ";\n" ++
        "  constructor() { super(); }\n" ++
        "  public bump() {\n    " ++ body ++ "\n  }\n}\n";
}

const TWO = "FixedArray<FixedArray<bigint, 2>, 2>";
const TWO_INIT = "[[0n, 0n], [0n, 0n]]";
const THREE = "FixedArray<FixedArray<FixedArray<bigint, 2>, 2>, 2>";
const THREE_INIT = "[[[0n, 0n], [0n, 0n]], [[0n, 0n], [0n, 0n]]]";

fn compileHex(a: std.mem.Allocator, source: []const u8) ![]const u8 {
    const result = try compiler_api.compileSource(a, source, "Grid.runar.ts");
    if (result.artifact_json) |j| a.free(j);
    for (result.warnings) |line| a.free(line);
    a.free(result.warnings);
    return result.script_hex;
}

/// `incr` compiles to the bytes of `hand`, with a state continuation (`61ab`),
/// and `other`, the same statement on another element, does not.
fn expectIncrement(
    comptime ty: []const u8,
    comptime init: []const u8,
    comptime incr: []const u8,
    comptime hand: []const u8,
    comptime other: []const u8,
) !void {
    const a = std.testing.allocator;
    const got = try compileHex(a, src(ty, init, incr));
    defer a.free(got);
    const want = try compileHex(a, src(ty, init, hand));
    defer a.free(want);
    const differs = try compileHex(a, src(ty, init, other));
    defer a.free(differs);
    try std.testing.expectEqualStrings(want, got);
    try std.testing.expectEqualStrings("61ab", got[0..4]);
    try std.testing.expect(!std.mem.eql(u8, got, differs));
}

test "nested FixedArray: `this.grid[0][1]++` compiles to `this.grid[0][1] = this.grid[0][1] + 1n`" {
    try expectIncrement(TWO, TWO_INIT, "this.grid[0][1]++;", "this.grid[0][1] = this.grid[0][1] + 1n;", "this.grid[1][0]++;");
}

test "nested FixedArray: `this.grid[1][0]--` compiles to `this.grid[1][0] = this.grid[1][0] - 1n`" {
    try expectIncrement(TWO, TWO_INIT, "this.grid[1][0]--;", "this.grid[1][0] = this.grid[1][0] - 1n;", "this.grid[0][1]--;");
}

test "F-0913: three levels: `++` and `--` compile to the assignment they stand for" {
    try expectIncrement(THREE, THREE_INIT, "this.grid[0][1][1]++;", "this.grid[0][1][1] = this.grid[0][1][1] + 1n;", "this.grid[1][0][1]++;");
    try expectIncrement(THREE, THREE_INIT, "this.grid[1][0][0]--;", "this.grid[1][0][0] = this.grid[1][0][0] - 1n;", "this.grid[0][0][0]--;");
}
