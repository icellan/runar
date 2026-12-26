//! F-0218: TypeScript allows no line break before a postfix `++` / `--` or
//! between `return` and its value.
//!
//! This tier dropped line breaks, so `this.last = a` followed by a line
//! `++this.uses` parsed as `this.last = a++; this.uses`: the increment was
//! lost and a use-limited covenant could be spent past its limit.
//!
//! Proves: each semicolon-free source compiles to the hex of the same source
//! written with semicolons (a line break inside a comment counts), and
//! `return` followed by a line break returns nothing.
//! Does not prove: the other tiers
//! (conformance/negatives/f0218-ts-line-break-restricted-productions-parity.test.ts).

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

const tail = "\n    assert(this.uses <= 3n)";

fn source(a: std.mem.Allocator, body: []const u8, helper: []const u8) ![]const u8 {
    return std.mem.concat(a, u8, &.{
        "import { StatefulSmartContract, assert } from 'runar-lang'\n",
        "class Uses extends StatefulSmartContract {\n",
        "  last: bigint\n  uses: bigint\n",
        "  constructor(last: bigint, uses: bigint) { super(last, uses); this.last = last; this.uses = uses }\n",
        helper,
        "  public use(a: bigint) {\n",
        body,
        "\n  }\n}\n",
    });
}

fn hex(a: std.mem.Allocator, body: []const u8, helper: []const u8) ![]const u8 {
    return compiler_api.compileSourceToHex(a, try source(a, body, helper), "Uses.runar.ts");
}

test "F-0218: a line break ends the statement before ++ and --" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{ "++", "--" }) |op| {
        const want = try hex(a, try std.mem.concat(a, u8, &.{ "    this.last = a;\n    ", op, "this.uses;", tail, ";" }), "");
        try std.testing.expect(want.len > 0);
        for ([_][]const u8{ "\n    ", " /* c\n */ ", " // c\n    " }) |gap| {
            const got = try hex(a, try std.mem.concat(a, u8, &.{ "    this.last = a", gap, op, "this.uses", tail }), "");
            try std.testing.expectEqualStrings(want, got);
        }
    }
}

test "F-0218: a postfix ++ on the operand's line still binds to it" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectEqualStrings(
        try hex(a, "    this.uses++;\n    this.last = a;" ++ tail ++ ";", ""),
        try hex(a, "    this.uses++\n    this.last = a" ++ tail, ""),
    );
}

test "F-0218: return does not take a value from the next line" {
    // Expected refusal: keep its diagnostic off stderr (see build.zig).
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const body = "    this.last = this.f(a)" ++ tail;
    _ = try hex(a, body, "  private f(a: bigint): bigint {\n    return a + 1n\n  }\n");
    // The bare `return` leaves `f` without a value. Every tier's type checker
    // reports that (N-511), so the error is TypeCheckFailed.
    var diagnostics: compiler_api.CompileDiagnostics = .{};
    try std.testing.expectError(error.TypeCheckFailed, compiler_api.compileSourceWithDiagnostics(
        a,
        try source(a, body, "  private f(a: bigint): bigint {\n    return\n    a + 1n\n  }\n"),
        "Uses.runar.ts",
        false,
        &diagnostics,
    ));
    var found = false;
    for (diagnostics.errors) |line| {
        if (std.mem.indexOf(u8, line, "Method 'f' declares return type 'bigint' but does not return a value on every path") != null) found = true;
    }
    try std.testing.expect(found);
}
