//! F-0189 (CL-BUG-177): a loop start or bound literal that does not fit in an
//! i64 is refused by the surface parser instead of being read as 0.
//!
//! The defect: the C-style for-loop headers of the .runar.ts, .runar.sol and
//! .runar.go parsers read a literal start with `parseInt(i64, ...) catch 0`,
//! and the .runar.rs range header read its endpoints with a
//! `parseNumberLiteral` that does the same (after cutting the text at a
//! 64-byte buffer). `for (let i = 10000000000000000000n; i > 5n; i--)`
//! therefore started at 0, unrolled zero times, and every assert in its body
//! vanished: the stale CLI compiled the audit probes TsBigStart, SolBigStart,
//! GoBigStart and RsBigRange2 to `5177` (OP_1 OP_NIP), spendable with any
//! argument. The other six tiers refuse them for their iteration count.
//!
//! What this proves, at the parser: each audit probe is refused with the other
//! tiers' loop-count sentence (`For loop unrolls to N iterations, exceeding
//! the maximum loop count of 10000.`), the TS start negated past i64, a
//! zero-iteration loop from a start past i64 is
//! refused with this tier's own `does not fit` sentence, and the same headers
//! with a start that fits parse with no error.
//! What it does NOT prove: anything past the parser (see
//! conformance/negatives/f0189-loop-endpoint-overflow-parity.test.ts for the
//! seven tiers end to end), or the endpoints read through a general expression
//! (a parenthesised literal, a bound past i64 in .ts/.sol/.go/.py/.rb), which
//! were already refused, by the validator, as not compile-time constants.

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");
const parse_sol = @import("../passes/parse_sol.zig");
const parse_go = @import("../passes/parse_go.zig");
const parse_rust = @import("../passes/parse_rust.zig");
const parse_java = @import("../passes/parse_java.zig");

const COUNT_BIG = "For loop unrolls to 9999999999999999995 iterations, exceeding the maximum loop count of 10000.";
const COUNT_RANGE = "For loop unrolls to 10000000000000000000 iterations, exceeding the maximum loop count of 10000.";
const COUNT_NEG = "For loop unrolls to 10000000000000000005 iterations, exceeding the maximum loop count of 10000.";
const NO_FIT = "does not fit in a 64-bit signed integer; the unrolled loop cannot represent it";

fn errorsOf(work: std.mem.Allocator, comptime ext: []const u8, src: []const u8) []const []const u8 {
    const name = "T.runar." ++ ext;
    return if (comptime std.mem.eql(u8, ext, "ts"))
        parse_ts.parseTs(work, src, name).errors
    else if (comptime std.mem.eql(u8, ext, "sol"))
        parse_sol.parseSol(work, src, name).errors
    else if (comptime std.mem.eql(u8, ext, "go"))
        parse_go.parseGo(work, src, name).errors
    else if (comptime std.mem.eql(u8, ext, "rs"))
        parse_rust.parseRust(work, src, name).errors
    else if (comptime std.mem.eql(u8, ext, "java"))
        parse_java.parseJava(work, src, name).errors
    else
        @compileError("unknown extension");
}

fn expectRefused(work: std.mem.Allocator, comptime ext: []const u8, src: []const u8, msg: []const u8) !void {
    const errs = errorsOf(work, ext, src);
    for (errs) |e| {
        if (std.mem.indexOf(u8, e, msg) != null) return;
    }
    std.debug.print("F-0189: not refused with `{s}`; got {d} errors\n{s}\n", .{ msg, errs.len, src });
    for (errs) |e| std.debug.print("  {s}\n", .{e});
    return error.TestUnexpectedResult;
}

fn expectClean(work: std.mem.Allocator, comptime ext: []const u8, src: []const u8) !void {
    const errs = errorsOf(work, ext, src);
    if (errs.len == 0) return;
    std.debug.print("F-0189 control: {d} errors\n{s}\n", .{ errs.len, src });
    for (errs) |e| std.debug.print("  {s}\n", .{e});
    return error.TestUnexpectedResult;
}

fn ts(work: std.mem.Allocator, header: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\import {{ SmartContract, assert }} from 'runar-lang';
        \\class T extends SmartContract {{
        \\  readonly k: bigint;
        \\  constructor(k: bigint) {{ super(k); this.k = k; }}
        \\  public unlock(a: bigint) {{
        \\    for ({s}) {{
        \\      assert(a === this.k);
        \\    }}
        \\    assert(true);
        \\  }}
        \\}}
        \\
    , .{header});
}

fn sol(work: std.mem.Allocator, header: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\pragma runar ^0.1.0;
        \\contract T is SmartContract {{
        \\    bigint immutable k;
        \\    constructor(bigint _k) {{ k = _k; }}
        \\    function unlock(bigint a) public {{
        \\        for ({s}) {{
        \\            require(a == k);
        \\        }}
        \\        require(true);
        \\    }}
        \\}}
        \\
    , .{header});
}

fn go(work: std.mem.Allocator, header: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\package contracts
        \\
        \\import runar "github.com/icellan/runar/packages/runar-go"
        \\
        \\type T struct {{
        \\    runar.SmartContract
        \\    K runar.Bigint `runar:"readonly"`
        \\}}
        \\
        \\func (c *T) Unlock(a runar.Bigint) {{
        \\    for {s} {{
        \\        runar.Assert(a == c.K)
        \\    }}
        \\    runar.Assert(true)
        \\}}
        \\
    , .{header});
}

fn rs(work: std.mem.Allocator, range: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\use runar::prelude::*;
        \\
        \\#[runar::contract]
        \\pub struct T {{
        \\    #[readonly]
        \\    pub k: Bigint,
        \\}}
        \\
        \\impl T {{
        \\    pub fn unlock(&self, a: Bigint) {{
        \\        for i in {s} {{
        \\            assert!(a == self.k);
        \\        }}
        \\        assert!(true);
        \\    }}
        \\}}
        \\
    , .{range});
}

fn java(work: std.mem.Allocator, start: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\import runar.lang.SmartContract;
        \\import runar.lang.annotations.Public;
        \\import runar.lang.annotations.Readonly;
        \\import runar.lang.types.Bigint;
        \\import static runar.lang.Builtins.assertThat;
        \\
        \\class T extends SmartContract {{
        \\    @Readonly Bigint k;
        \\    T(Bigint k) {{ super(k); this.k = k; }}
        \\    @Public
        \\    void unlock(Bigint a) {{
        \\        for (Bigint i = {s}; i.gt(Bigint.of(5)); i = i.minus(Bigint.ONE)) {{
        \\            assertThat(a.eq(this.k));
        \\        }}
        \\        assertThat(a.gt(Bigint.ZERO));
        \\    }}
        \\}}
        \\
    , .{start});
}

test "F-0189: the audit probes' oversize loop endpoints are refused with the loop-count sentence" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    // TsBigStart, SolBigStart (both `int` and `let` initializers), GoBigStart.
    try expectRefused(work, "ts", try ts(work, "let i = 10000000000000000000n; i > 5n; i--"), COUNT_BIG);
    try expectRefused(work, "sol", try sol(work, "int i = 10000000000000000000; i > 5; i--"), COUNT_BIG);
    try expectRefused(work, "sol", try sol(work, "let i = 10000000000000000000; i > 5; i--"), COUNT_BIG);
    try expectRefused(work, "go", try go(work, "i := 10000000000000000000; i > 5; i--"), COUNT_BIG);
    // RsBigRange2, and its `.rev()` spelling.
    try expectRefused(work, "rs", try rs(work, "0..10000000000000000000u64"), COUNT_RANGE);
    try expectRefused(work, "rs", try rs(work, "(0..10000000000000000000u64).rev()"), COUNT_RANGE);
    // A negated start past i64 used to be read as -(0) = 0.
    try expectRefused(work, "ts", try ts(work, "let i = -10000000000000000000n; i < 5n; i++"), COUNT_NEG);
}

test "F-0189: a start past i64 that would not exceed the loop count is still refused, never read as 0" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    // Zero iterations in the source; this tier used to unroll 0..4.
    try expectRefused(work, "ts", try ts(work, "let i = 10000000000000000000n; i < 5n; i++"), "For loop endpoint 10000000000000000000 " ++ NO_FIT);
    try expectRefused(work, "go", try go(work, "i := 10000000000000000000; i < 5; i++"), "For loop endpoint 10000000000000000000 " ++ NO_FIT);
    try expectRefused(work, "rs", try rs(work, "10000000000000000000..5"), "For loop endpoint 10000000000000000000 " ++ NO_FIT);
}

test "F-0189 controls: a start that fits in an i64 parses with no error" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    try expectClean(work, "ts", try ts(work, "let i = 10n; i > 5n; i--"));
    try expectClean(work, "ts", try ts(work, "let i = -2n; i < 3n; i++"));
    try expectClean(work, "sol", try sol(work, "int i = 10; i > 5; i--"));
    try expectClean(work, "go", try go(work, "i := 10; i > 5; i--"));
    try expectClean(work, "rs", try rs(work, "0..5u64"));
    try expectClean(work, "rs", try rs(work, "(1_0..1_5).rev()"));
    try expectClean(work, "java", try java(work, "7L"));
    try expectClean(work, "java", try java(work, "Bigint.of(7)"));
}

// Round 2 (review): the .runar.java loop start read its literal with a
// `parseNumberLiteral` ending in `catch 0`, and the negative-only literal
// `9223372036854775808L` reached it without its minus: the loop started at 0,
// unrolled zero times and lost its assert (stale Zig `00a0`). The six other
// tiers refuse it with "invalid Java integer literal '9223372036854775808L'";
// the start is now read through the surface's own literal reader, which
// refuses it with that sentence.
test "F-0189 round 2: a negative-only Java literal as a loop start is refused, not read as 0" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    try expectRefused(work, "java", try java(work, "9223372036854775808L"), "invalid Java integer literal '9223372036854775808L'");
}
