//! An array literal has the type `T[]`, so a local bound to one keeps its
//! element type; and `this` cannot be indexed.
//!
//! The type checker typed an array literal unknown, which every check accepts:
//! `const p = [this]; checkMultiSig([s1], p)` compiled with `OP_0` as the key,
//! and `const p = [x]` used the number `x` as a key.
//!
//! WHAT THESE TESTS PROVE: the type checker refuses a `<this>` or bigint element
//! in either argument of `checkMultiSig`, directly or through a local, accepts
//! the correct forms, and refuses `this[0]`, for `.runar.ts`.
//!
//! WHAT THEY DO NOT PROVE: the other surfaces or tiers (see
//! conformance/negatives/array-literal-element-type-parity.test.ts and
//! this-index-parity.test.ts).

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");
const typecheck = @import("../passes/typecheck.zig");

fn expectFirstError(comptime body: []const u8, expected: ?[]const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const source =
        \\import { SmartContract, assert, checkMultiSig, PubKey, Sig } from 'runar-lang';
        \\class P extends SmartContract {
        \\  readonly pk: PubKey;
        \\  constructor(pk: PubKey) { super(pk); this.pk = pk; }
        \\  public go(s1: Sig, x: bigint) {
        \\
    ++ body ++
        \\
        \\  }
        \\}
        \\
    ;
    const parsed = parse_ts.parseTs(arena.allocator(), source, "P.runar.ts");
    try std.testing.expectEqual(@as(usize, 0), parsed.errors.len);
    const result = try typecheck.typeCheck(arena.allocator(), parsed.contract.?);
    if (expected) |text| {
        try std.testing.expect(result.errors.len > 0);
        try std.testing.expectEqualStrings(text, result.errors[0]);
    } else {
        try std.testing.expectEqual(@as(usize, 0), result.errors.len);
    }
}

test "array literal: the element type reaches checkMultiSig" {
    try expectFirstError("const p = [this]; assert(checkMultiSig([s1], p));", "argument 2 of checkMultiSig(): expected 'PubKey[]', got '<this>[]'");
    try expectFirstError("const s = [x]; assert(checkMultiSig(s, [this.pk]));", "argument 1 of checkMultiSig(): expected 'Sig[]', got 'bigint[]'");
    try expectFirstError("assert(checkMultiSig([s1], [x]));", "argument 2 of checkMultiSig(): expected 'PubKey[]', got 'bigint[]'");
    try expectFirstError("const p = [[x]]; assert(checkMultiSig([s1], p));", "argument 2 of checkMultiSig(): expected 'PubKey[]', got 'bigint[][]'");
    try expectFirstError("let p = [this.pk]; p = [x];", "type 'bigint[]' is not assignable to type 'PubKey[]'");
}

test "array literal: the correct forms are accepted" {
    try expectFirstError("const s = [s1]; const p = [this.pk, this.pk]; assert(checkMultiSig(s, p));", null);
    try expectFirstError("let p = []; p = [x]; let q = [x]; q = [];", null);
    try expectFirstError("const p = [[[[[[[[[x]]]]]]]]];", null);
}

test "array literal: an empty local takes the type of the array assigned to it" {
    try expectFirstError("let p = []; p = [this]; assert(checkMultiSig([s1], p));", "argument 2 of checkMultiSig(): expected 'PubKey[]', got '<this>[]'");
    try expectFirstError("let p = []; if (x > 0n) { p = [x]; } assert(checkMultiSig([s1], p));", "argument 2 of checkMultiSig(): expected 'PubKey[]', got 'bigint[]'");
    try expectFirstError("let p = []; p = [this.pk]; assert(checkMultiSig([s1], p));", null);
}

test "array literal: a loop use before the assignment sees the assigned type" {
    try expectFirstError("let p = []; let q = []; for (let i = 0n; i < 2n; i++) { q = p; p = [x]; } assert(checkMultiSig([s1], q));", "argument 2 of checkMultiSig(): expected 'PubKey[]', got 'bigint[]'");
    try expectFirstError("let p = []; let q = []; for (let i = 0n; i < 2n; i++) { q = p; p = [this.pk]; } assert(checkMultiSig([s1], q));", null);
}

test "this cannot be indexed" {
    try expectFirstError("const y = this[0];", "Cannot index a value of type '<this>'");
}

test "a declared FixedArray return keeps its element type" {
    try expectReturnError("[this, this]", "Method 'k' returns '<this>[]', which is not assignable to its declared return type 'PubKey[]'");
    try expectReturnError("[n, n]", "Method 'k' returns 'bigint[]', which is not assignable to its declared return type 'PubKey[]'");
    try expectReturnError("[this.pk, this.pk]", null);
}

fn expectReturnError(comptime value: []const u8, expected: ?[]const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const source =
        \\import { SmartContract, assert, PubKey, FixedArray } from 'runar-lang';
        \\class P extends SmartContract {
        \\  readonly pk: PubKey;
        \\  constructor(pk: PubKey) { super(pk); this.pk = pk; }
        \\  private k(n: bigint): FixedArray<PubKey, 2> { return
    ++ " " ++ value ++
        \\; }
        \\  public go(x: bigint) { const p = this.k(x); assert(x === 1n); }
        \\}
        \\
    ;
    const parsed = parse_ts.parseTs(arena.allocator(), source, "P.runar.ts");
    try std.testing.expectEqual(@as(usize, 0), parsed.errors.len);
    const result = try typecheck.typeCheck(arena.allocator(), parsed.contract.?);
    if (expected) |text| {
        try std.testing.expect(result.errors.len > 0);
        try std.testing.expect(std.mem.endsWith(u8, result.errors[0], text));
    } else {
        try std.testing.expectEqual(@as(usize, 0), result.errors.len);
    }
}
