//! F-0815 (CL-BUG-094): the Zig tier had no 800-item stack-depth check.
//!
//! spec/stack-ir.md says the compiler MUST statically verify that a method's
//! stack depth never exceeds 800, and spec/semantics.md lists ">800 items" as
//! a compile-time rejection. TS, Go, Rust, Python, Ruby and Java refuse a
//! method with 810 bigint parameters and `assert(p0 === p809)` with
//! "method 'm' exceeds maximum stack depth of 800 (actual: 811)". The Zig tier
//! tracked `max_depth`, copied it into the method record and never compared
//! it, so it emitted `0229037a7c9c7777...`.
//!
//! What this pins: lowering refuses 810 and 800 parameters with
//! `MaxStackDepthExceeded` and the peers' sentence (actual 811 and 801, the
//! depths every peer reports: one more than the parameter count, because the
//! OP_ROLL index is counted), the source pipeline records that sentence, and
//! 799 parameters (depth 800, accepted by every tier) still compile.
//! What it does NOT pin: that an 811-deep script is unspendable on chain, or
//! the depth of codegen-module internals (compiler-pipeline-a-063 / b-110).
//! Written and checked with `zig ast-check` only; CI (Zig 0.16.0) runs it.

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");
const stack_lower = @import("../passes/stack_lower.zig");

fn deepSource(a: std.mem.Allocator, n: usize) ![]const u8 {
    var params: std.ArrayListUnmanaged(u8) = .empty;
    for (0..n) |i| {
        if (i > 0) try params.appendSlice(a, ", ");
        try params.print(a, "p{d}: bigint", .{i});
    }
    return std.fmt.allocPrint(a,
        \\import {{ SmartContract, assert }} from 'runar-lang';
        \\class Deep extends SmartContract {{
        \\  constructor() {{ super(); }}
        \\  public m({s}) {{ assert(p0 === p{d}); }}
        \\}}
        \\
    , .{ params.items, n - 1 });
}

fn lowerParams(a: std.mem.Allocator, n: usize) !void {
    const src = try deepSource(a, n);
    var diag: compiler_api.Diagnostics = .{};
    const p = try compiler_api.runPipeline(a, src, "Deep.runar.ts", .{ .stop_after = .anf }, &diag);
    _ = try stack_lower.lower(a, p.program.?);
}

fn expectRefused(n: usize, actual: u32) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectError(error.MaxStackDepthExceeded, lowerParams(a, n));
    const want = try std.fmt.allocPrint(a, "method 'm' exceeds maximum stack depth of 800 (actual: {d})", .{actual});
    try std.testing.expect(std.mem.indexOf(u8, stack_lower.stackDepthDiag(), want) != null);
}

test "F-0815: 810 parameters are refused at depth 811" {
    try expectRefused(810, 811);
}

test "F-0815: 800 parameters are refused at depth 801" {
    try expectRefused(800, 801);
}

test "F-0815: the source pipeline records the shared sentence" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const src = try deepSource(a, 810);
    var diag: compiler_api.Diagnostics = .{};
    try std.testing.expectError(error.StackLowerFailed, compiler_api.runPipeline(a, src, "Deep.runar.ts", .{}, &diag));
    var found = false;
    for (diag.errors.items) |e| {
        if (std.mem.indexOf(u8, e, "exceeds maximum stack depth of 800 (actual: 811)") != null) found = true;
    }
    try std.testing.expect(found);
}

test "F-0815: 799 parameters (depth 800) still compile" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try lowerParams(arena.allocator(), 799);
}
