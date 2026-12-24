//! Audit C3 — property initializers are restricted to literal values.
//!
//! `ts`, `go` and `java` enforced this; `rust`, `zig`, `python` and `ruby` did
//! not — they compiled e.g. `p: bigint = 1n + 2n;` and emitted a deployable
//! locking script for a program the language does not define.
//!
//! Mirrors packages/runar-compiler/src/__tests__/property-initializer-literal.test.ts

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");
const validate = @import("../passes/validate.zig");
const anf_lower = @import("../passes/anf_lower.zig");
const ir_json = @import("../ir/json.zig");
const compiler_api = @import("../compiler_api.zig");

/// The cross-tier diagnostic substring.
const NON_LITERAL_INIT = "initializer must be a literal value";

fn hasError(a: std.mem.Allocator, src: []const u8, needle: []const u8) !bool {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const w = arena.allocator();
    const parsed = parse_ts.parseTs(w, src, "X.runar.ts");
    for (parsed.errors) |e| {
        if (std.mem.indexOf(u8, e, needle) != null) return true;
    }
    if (parsed.contract == null) return false;
    const res = try validate.validate(w, parsed.contract.?);
    for (res.errors) |d| {
        if (std.mem.indexOf(u8, d.message, needle) != null) return true;
    }
    return false;
}

fn errorCount(a: std.mem.Allocator, src: []const u8) !usize {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const w = arena.allocator();
    const parsed = parse_ts.parseTs(w, src, "X.runar.ts");
    if (parsed.errors.len > 0) return parsed.errors.len;
    if (parsed.contract == null) return 0;
    const res = try validate.validate(w, parsed.contract.?);
    return res.errors.len;
}

test "initializer-literal: arithmetic initializer is rejected" {
    const a = std.testing.allocator;
    const src =
        \\class Bad extends StatefulSmartContract {
        \\  count: bigint = 1n + 2n;
        \\  readonly owner: Addr;
        \\  constructor(owner: Addr) { super(owner); this.owner = owner; }
        \\  public bump() {
        \\    this.count = this.count + 1n;
        \\  }
        \\}
    ;
    try std.testing.expect(try hasError(a, src, NON_LITERAL_INIT));
}

test "initializer-literal: call-expression initializer is rejected" {
    const a = std.testing.allocator;
    const src =
        \\class Bad2 extends StatefulSmartContract {
        \\  count: bigint = abs(-3n);
        \\  readonly owner: Addr;
        \\  constructor(owner: Addr) { super(owner); this.owner = owner; }
        \\  public bump() {
        \\    this.count = this.count + 1n;
        \\  }
        \\}
    ;
    try std.testing.expect(try hasError(a, src, NON_LITERAL_INIT));
}

test "initializer-literal: literal initializers are accepted" {
    const a = std.testing.allocator;
    const src =
        \\class Good extends StatefulSmartContract {
        \\  count: bigint = 7n;
        \\  flag: boolean = true;
        \\  tag: ByteString = 'deadbeef';
        \\  offset: bigint = -3n;
        \\  readonly owner: Addr;
        \\  constructor(owner: Addr) { super(owner); this.owner = owner; }
        \\  public bump() {
        \\    this.count = this.count + 1n;
        \\  }
        \\}
    ;
    try std.testing.expectEqual(@as(usize, 0), try errorCount(a, src));
}

// ---------------------------------------------------------------------------
// `toByteString('<hex>')` IS the ByteStringLiteral production — see
// spec/grammar.md section 11:
//
//     ByteStringLiteral = 'toByteString' '(' StringLiteral ')' ;
//
// 0e192af6 folded it in ANF lowering, which covers every EXPRESSION position.
// A property INITIALIZER is not one: the validator runs on the AST, BEFORE ANF
// lowering, and still saw a call node. The `.runar.rs` surface needs exactly
// this spelling in exactly this position — the Rust DSL writes initializers as
// assignments inside `init()` that the parser LIFTS into
// `PropertyNode.initializer`, and a bare `"1976a914"` is a `&str` that cannot
// be assigned to a `ByteString` (`Vec<u8>`).
//
// Both halves are asserted: accepting it in the validator alone yields a
// property that validates and then loses its default, because
// `extractLiteralValue` returns null for a call node.
// ---------------------------------------------------------------------------

const TO_BYTE_STRING_INIT =
    \\class Wrapped extends SmartContract {
    \\  readonly prefix: ByteString = toByteString('1976a914');
    \\  readonly owner: Addr;
    \\  constructor(owner: Addr) { super(owner); this.owner = owner; }
    \\  public unlock(x: ByteString) {
    \\    assert(x === this.prefix);
    \\  }
    \\}
;

const TO_BYTE_STRING_INIT_BARE =
    \\class Wrapped extends SmartContract {
    \\  readonly prefix: ByteString = '1976a914';
    \\  readonly owner: Addr;
    \\  constructor(owner: Addr) { super(owner); this.owner = owner; }
    \\  public unlock(x: ByteString) {
    \\    assert(x === this.prefix);
    \\  }
    \\}
;

test "initializer-literal: toByteString(<literal>) initializer is accepted" {
    const a = std.testing.allocator;
    try std.testing.expectEqual(@as(usize, 0), try errorCount(a, TO_BYTE_STRING_INIT));
}

test "initializer-literal: toByteString(<literal>) initializer unwraps in ANF" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const w = arena.allocator();

    const parsed = parse_ts.parseTs(w, TO_BYTE_STRING_INIT, "X.runar.ts");
    try std.testing.expect(parsed.contract != null);
    const wrapped = try anf_lower.lowerToANF(w, parsed.contract.?);

    const parsed_bare = parse_ts.parseTs(w, TO_BYTE_STRING_INIT_BARE, "X.runar.ts");
    try std.testing.expect(parsed_bare.contract != null);
    const bare = try anf_lower.lowerToANF(w, parsed_bare.contract.?);

    // Half two: a bare value, not a call node and not a dropped default.
    const init_value = wrapped.properties[0].initial_value orelse
        return error.InitialValueWasDropped;
    try std.testing.expectEqualStrings("1976a914", init_value.string);

    // ...and the whole program is indistinguishable from the bare spelling,
    // which is what keeps expected-ir.json from moving.
    const wrapped_json = try ir_json.serializeCanonicalJSON(w, wrapped);
    const bare_json = try ir_json.serializeCanonicalJSON(w, bare);
    try std.testing.expectEqualStrings(bare_json, wrapped_json);
}

test "initializer-literal: toByteString(<non-literal>) initializer is rejected" {
    // Not the ByteStringLiteral production — a real call, and a call is not a
    // literal. Guards the accept from widening into "any toByteString call".
    const a = std.testing.allocator;
    const src =
        \\class Bad3 extends SmartContract {
        \\  readonly prefix: ByteString = toByteString(someIdent);
        \\  readonly owner: Addr;
        \\  constructor(owner: Addr) { super(owner); this.owner = owner; }
        \\  public unlock(x: ByteString) {
        \\    assert(x === this.prefix);
        \\  }
        \\}
    ;
    try std.testing.expect(try hasError(a, src, NON_LITERAL_INIT));
}

// ---------------------------------------------------------------------------
// F-0180 (CL-BUG-099): a NEGATED big-integer literal initializer.
//
// The validator accepts `-<literal>` for both `literal_int` and
// `literal_bigint` (isLiteralExpression). `extractLiteralValue` lowered only
// the `literal_int` operand and returned null for `-<literal_bigint>`, i.e.
// for every negative initializer of magnitude >= 2^63 -- so the property
// reached stack lowering with NO initial value while still being left out of
// the auto constructor. Its load then fell through to the constructor-
// placeholder path and took the slot index of the NEXT constructor property:
// the deployer's argument for `owner` was spliced in where the constant
// belonged. Measured at c7c891aee with the stale zig-out binary (the six other
// tiers all agree with TS):
//
//     probe                             ts / go / rust / py / rb / java    zig
//     off = -18446744073709551616n      7c090000000000000000819d00ac        7c009d00ac
//     off = -9223372036854775808n       7c090000000000000080809d00ac        7c009d00ac
//     off = -(9223372036854775809n)     7c090100000000000080809d00ac        7c009d00ac
//     n   = -9223372036854775809n       09010000000000008080009f            00009f
//     state count = -9223372036854775809n   refused (8-byte state word)     ACCEPTED
//
// (Every row identical with constant folding ON and OFF.)
//
// What these tests prove: through the Zig pipeline, a negated oversize literal
// initializer keeps its exact value in the ANF (`initialValue` text identical
// to TS), the locking script equals the six-tier reference byte for byte in
// both folding modes, the following constructor property keeps slot 0 as its
// ONLY slot, the FixedArray-element and parenthesised spellings take the same
// route, and a mutable state field so initialised is refused like everywhere
// else. Controls (`-3n`, `-0n`, the positive twin) pin that the i64 path and
// the unnegated bigint path did not move.
//
// What they do not prove: on-chain execution of the scripts (the reference
// hex is what the other six tiers emit, and their execution is covered
// elsewhere); negated oversize literals in EXPRESSION position (those go
// through lowerExprToRef, not this helper, and already agreed).
// ---------------------------------------------------------------------------

/// The item's testable-assertion probe, verbatim apart from the imports.
const NEG_BIG_INIT =
    \\import { SmartContract, assert, PubKey } from 'runar-lang';
    \\class C extends SmartContract {
    \\  readonly n: bigint = -9223372036854775809n;
    \\  readonly owner: PubKey;
    \\  constructor(owner: PubKey) { super(owner); this.owner = owner; }
    \\  public f() { assert(this.n < 0n); }
    \\}
;

/// The initialised property sits BEFORE a constructor property that is read,
/// so a dropped initializer shows up as a shifted / duplicated slot.
fn slotProbe(comptime init: []const u8) []const u8 {
    return "import { SmartContract, assert, PubKey, Sig, checkSig } from 'runar-lang';\n" ++
        "class Neg extends SmartContract {\n" ++
        "  readonly off: bigint = " ++ init ++ ";\n" ++
        "  readonly owner: PubKey;\n" ++
        "  constructor(owner: PubKey) { super(owner); this.owner = owner; }\n" ++
        "  public run(x: bigint, sig: Sig) { assert(x === this.off); assert(checkSig(sig, this.owner)); }\n" ++
        "}\n";
}

const SlotCase = struct { init: []const u8, hex: []const u8 };

/// Reference hex: TS, Go, Rust, Python, Ruby and Java at c7c891aee, fold ON
/// and OFF (identical). The placeholder for `owner` is the `00` at byte 12 in
/// every row.
const SLOT_CASES = [_]SlotCase{
    .{ .init = "-18446744073709551616n", .hex = "7c090000000000000000819d00ac" },
    .{ .init = "-9223372036854775808n", .hex = "7c090000000000000080809d00ac" },
    .{ .init = "-9223372036854775809n", .hex = "7c090100000000000080809d00ac" },
    .{ .init = "-(9223372036854775809n)", .hex = "7c090100000000000080809d00ac" },
    // Controls: the i64 negate path, negative zero, and the unnegated bigint.
    .{ .init = "-3n", .hex = "7c01839d00ac" },
    .{ .init = "-0n", .hex = "7c009d00ac" },
    .{ .init = "9223372036854775809n", .hex = "7c090100000000000080009d00ac" },
};

fn compileBoth(comptime src: []const u8, fold_off: bool) !compiler_api.CompileResult {
    return compiler_api.compileSourceWithOptions(std.testing.allocator, src, "Neg.runar.ts", fold_off);
}

test "F-0180: negated oversize initializer keeps its value in the ANF" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const w = arena.allocator();

    const parsed = parse_ts.parseTs(w, NEG_BIG_INIT, "C.runar.ts");
    try std.testing.expect(parsed.contract != null);
    const program = try anf_lower.lowerToANF(w, parsed.contract.?);

    try std.testing.expectEqualStrings("n", program.properties[0].name);
    _ = program.properties[0].initial_value orelse return error.InitialValueWasDropped;
    try std.testing.expect(program.properties[1].initial_value == null);

    // Representation-independent: the canonical IR text TS emits for it.
    const json = try ir_json.serializeCanonicalJSON(w, program);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"initialValue\": \"-9223372036854775809n\"") != null);
}

test "F-0180: negated oversize initializer compiles to the six-tier bytes" {
    // NEG_BIG_INIT: `owner` is never read, so there is no slot at all.
    inline for (.{ false, true }) |fold_off| {
        const r = try compileBoth(NEG_BIG_INIT, fold_off);
        defer r.deinit(std.testing.allocator);
        try std.testing.expectEqualStrings("09010000000000008080009f", r.script_hex);
        try std.testing.expect(std.mem.indexOf(u8, r.artifact_json.?, "\"constructorSlots\"") == null);
    }
}

test "F-0180: negated oversize initializer leaves the next constructor slot alone" {
    inline for (SLOT_CASES) |case| {
        inline for (.{ false, true }) |fold_off| {
            const r = try compileBoth(comptime slotProbe(case.init), fold_off);
            defer r.deinit(std.testing.allocator);
            std.testing.expectEqualStrings(case.hex, r.script_hex) catch |err| {
                std.debug.print("initializer {s}, folding {s}\n", .{ case.init, if (fold_off) "OFF" else "ON" });
                return err;
            };
            // Exactly one slot, for `owner` (param 0), at its placeholder.
            try std.testing.expect(std.mem.indexOf(
                u8,
                r.artifact_json.?,
                "\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":" ++
                    std.fmt.comptimePrint("{d}", .{case.hex.len / 2 - 2}) ++ "}]",
            ) != null);
        }
    }
}

test "F-0180: negated oversize FixedArray element initializer is kept" {
    // expand_fixed_arrays distributes each element into a scalar sibling's
    // initializer, which reaches the same helper.
    const src =
        \\import { SmartContract, assert, FixedArray } from 'runar-lang';
        \\class A1 extends SmartContract {
        \\  readonly arr: FixedArray<bigint, 2> = [-9223372036854775809n, 1n];
        \\  readonly k: bigint;
        \\  constructor(k: bigint) { super(k); this.k = k; }
        \\  public run(x: bigint) { assert(x === this.arr[0] + this.k); }
        \\}
    ;
    inline for (.{ false, true }) |fold_off| {
        const r = try compileBoth(src, fold_off);
        defer r.deinit(std.testing.allocator);
        try std.testing.expectEqualStrings("0901000000000000808000939c", r.script_hex);
    }
}

test "F-0180: negated oversize STATE initializer is refused" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const w = arena.allocator();
    const src =
        \\import { StatefulSmartContract, assert } from 'runar-lang';
        \\class S1 extends StatefulSmartContract {
        \\  count: bigint = -9223372036854775809n;
        \\  readonly k: bigint;
        \\  constructor(k: bigint) { super(k); this.k = k; }
        \\  public inc() { this.count = this.count + this.k; assert(true); }
        \\}
    ;
    const parsed = parse_ts.parseTs(w, src, "S1.runar.ts");
    try std.testing.expect(parsed.contract != null);
    var diag: anf_lower.LowerDiagnostic = .{};
    try std.testing.expectError(
        error.UnrepresentableStateBigint,
        anf_lower.lowerToANFWithDiagnostic(w, parsed.contract.?, &diag),
    );
    // The six other tiers' sentence, value included.
    try std.testing.expect(std.mem.indexOf(
        u8,
        diag.message.?,
        "Cannot compile state property 'count' initialised to -9223372036854775809: " ++
            "it does not fit the fixed 8-byte sign-magnitude state word (magnitude must be < 2^63).",
    ) != null);
}
