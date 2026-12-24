//! F-0193 / F-0255: on .runar.ts, a class member the parser does not use
//! (get/set accessor, `async` / `override` / generator `*` marker, `x?:` /
//! `x!:` property, untyped property, `static` property) never takes the
//! members after it with it, and an accessor is never a contract method.
//!
//! Before the fix this tier's member skipper ran from an unrecognised member
//! to the next `;` outside braces. A getter's `;` is inside its braces, so it
//! ran through every later member: `get k() { ... }` between `release` and
//! `refund` dropped `refund` from the script (CL-BUG-181).
//!
//! What this proves: the Zig frontend keeps both public methods around each
//! shape, ignores accessors, and refuses a `public` accessor, an untyped
//! property and an unknown member shape. What it does NOT prove: the other
//! tiers (their own suites and
//! conformance/negatives/f0193-ts-class-member-skip-parity.test.ts, which
//! also compares the scripts), or anything on chain.

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

const HEAD = "import { SmartContract, assert, checkSig } from 'runar-lang';\n" ++
    "import type { PubKey, Sig } from 'runar-lang';\n" ++
    "export class Escrow extends SmartContract {\n" ++
    "  readonly a: PubKey;\n" ++
    "  readonly b: PubKey;\n" ++
    "  constructor(a: PubKey, b: PubKey) { super(a, b); this.a = a; this.b = b; }\n" ++
    "  public release(sig: Sig) { assert(checkSig(sig, this.a)); }\n";

fn src(comptime extra: []const u8, comptime marker: []const u8) []const u8 {
    return HEAD ++ extra ++ "  public " ++ marker ++ "refund(sig: Sig) { assert(checkSig(sig, this.b)); }\n" ++ "}\n";
}

const FILE = "Escrow.runar.ts";

fn expectBothMethods(source: []const u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const r = compiler_api.parseSource(arena, source, FILE);
    for (r.errors) |e| std.debug.print("unexpected: {s}\n", .{e});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    var out: std.ArrayListUnmanaged(u8) = .empty;
    for (r.contract.?.methods, 0..) |m, i| {
        if (i > 0) try out.append(arena, ',');
        try out.appendSlice(arena, m.name);
        try out.appendSlice(arena, if (m.is_public) ":public" else ":private");
    }
    try std.testing.expectEqualStrings("release:public,refund:public", out.items);
}

fn expectRefused(source: []const u8, expected: []const u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const r = compiler_api.parseSource(arena_state.allocator(), source, FILE);
    for (r.errors) |e| {
        if (std.mem.endsWith(u8, e, expected)) return;
    }
    std.debug.print("expected '{s}', got {d} error(s):\n", .{ expected, r.errors.len });
    for (r.errors) |e| std.debug.print("  {s}\n", .{e});
    return error.TestExpectedRefusal;
}

test "F-0193 members after an ignored shape survive" {
    try expectBothMethods(src("  get parties(): PubKey { return this.a; }\n", ""));
    try expectBothMethods(src("  set parties(v: PubKey) { }\n", ""));
    try expectBothMethods(src("  get k(): bigint { const x = 1n; if (x > 0n) { return x; } return 2n; }\n", ""));
    try expectBothMethods(src("  get k(): { x: bigint; y: bigint } { return { x: 1n, y: 2n }; }\n", ""));
    try expectBothMethods(src("  get k(): bigint;\n", ""));
    try expectBothMethods(src("  static get k(): bigint { return 1n; }\n", ""));
    try expectBothMethods(src("  static readonly k: bigint = 1n\n", ""));
    try expectBothMethods(src("", "async "));
    try expectBothMethods(src("", "override "));
    try expectBothMethods(src("", "*"));
    try expectBothMethods(src("", "async *"));
}

test "F-0193 x?: T and x!: T are properties" {
    inline for (.{ "?", "!" }) |marker| {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();
        const source = comptime blk: {
            const s = src("", "");
            const at = std.mem.indexOf(u8, s, "readonly b:").? + "readonly b".len;
            break :blk s[0..at] ++ marker ++ s[at..];
        };
        const r = compiler_api.parseSource(arena_state.allocator(), source, FILE);
        for (r.errors) |e| std.debug.print("unexpected: {s}\n", .{e});
        try std.testing.expectEqual(@as(usize, 0), r.errors.len);
        try std.testing.expectEqual(@as(usize, 2), r.contract.?.properties.len);
        try std.testing.expectEqualStrings("b", r.contract.?.properties[1].name);
    }
}

test "F-0255 a public accessor is refused" {
    const msg = "accessor 'open' is declared public: a get/set accessor is not a contract method and never a spending entry point; declare a public method instead";
    try expectRefused(src("  public get open() { assert(true); }\n", ""), msg);
    try expectRefused(src("  public set open(v: bigint) { assert(v > 0n); }\n", ""), msg);
}

test "F-0193 an untyped property and an unknown member are refused" {
    try expectRefused(src("  c = 5n;\n", ""), "property 'c' must have an explicit type annotation");
    try expectRefused(src("  c = 5n\n", ""), "property 'c' must have an explicit type annotation");
    try expectRefused(src("  static k = 7n\n", ""), "property 'k' must have an explicit type annotation");
    try expectRefused(src("  foo<T>(x: T) { assert(true); }\n", ""), "unsupported class member 'foo': expected a property, a method or the constructor");
}

// Review round 2 (findings A, B, C): a body-less accessor without `;`, an
// object type after `keyof` / `is` / `readonly` in an accessor's return type,
// and an empty-bodied member with a non-identifier name. Each used to end
// member parsing silently.
const RELEASE = "  public release(sig: Sig) { assert(checkSig(sig, this.a)); }\n";

fn before(comptime member: []const u8) []const u8 {
    const at = comptime std.mem.indexOf(u8, HEAD, RELEASE).?;
    return HEAD[0..at] ++ member ++ RELEASE ++ "  public refund(sig: Sig) { assert(checkSig(sig, this.b)); }\n}\n";
}

fn expectAnyError(source: []const u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const r = compiler_api.parseSource(arena_state.allocator(), source, FILE);
    if (r.errors.len == 0) return error.TestExpectedRefusal;
}

test "F-0193 an accessor never takes a neighbouring member" {
    inline for (.{
        "  get k(): bigint\n",
        "  set k(v: bigint): void\n",
        "  get k()\n",
        "  get k(): bigint\n    | ByteString\n",
        "  get k(): keyof { a: bigint } { }\n",
        "  get k(): this is { a: PubKey } { }\n",
        "  get k(): readonly { a: bigint }[] { }\n",
    }) |m| {
        try expectBothMethods(src(m, ""));
        try expectBothMethods(before(m));
    }
}

test "F-0193 a member without a name is refused" {
    inline for (.{
        "  'x'() { }\n",
        "  ['x']() { }\n",
        "  0() { }\n",
        "  1n() { }\n",
        "  *'x'() { }\n",
        "  private 'x'() { }\n",
        "  'constructor'() { }\n",
        "  get k(): bigint { return 1n; } { }\n",
        "  get k(): bigint public\n",
    }) |m| {
        try expectAnyError(src(m, ""));
    }
}

// Review round 3 (finding X1): a `public` member typed inside an accessor's
// brackets was skipped with them, silently losing `refund`.
test "F-0193 a member inside an accessor's brackets is refused" {
    const msg = "'public' inside a get/set accessor starts a class member; close the accessor's brackets before it";
    const refund_line = "  public refund(sig: Sig) { assert(checkSig(sig, this.b)); }\n";
    inline for (.{
        .{ "  get k(): bigint { return 1n;\n", "  }\n" },
        .{ "  set k(v: bigint) {\n", "  }\n" },
        .{ "  private get k(): bigint {\n", "  }\n" },
        .{ "  get k(\n", "  ) { }\n" },
        .{ "  get k(): {\n", "  } { }\n" },
        .{ "  get k(): [\n", "  ] { }\n" },
    }) |c| {
        try expectRefused(HEAD ++ c[0] ++ refund_line ++ c[1] ++ "}\n", msg);
    }
    try expectBothMethods(src("  get k(): bigint { const o = { public: 1n }; return o.public; }\n", ""));
}
