//! F-0638 (CL-BUG-409, gaphunt-041): a loop whose literal bound does not fit
//! in an i64 is no longer refused as "not a compile-time constant".
//!
//! The defect: the .runar.ts / .sol / .go parsers record a loop bound only
//! when it is an i64 literal; a wider literal (a `.literal_bigint` node) left
//! `bound_is_const = false`, and validate.zig then printed "For loop bound
//! must be a compile-time constant (literal or const variable)" for a bound
//! that is a literal. The audit probe LU (`for (let i =
//! 9223372036854775806n; i < 9223372036854775809n; i++)`) compiles in the six
//! other tiers to one hex; Zig refused it with that sentence.
//!
//! The fix is the item's second option: this tier's ForStmt counts in an i64,
//! so the loop is still refused, but with a sentence that says why. When the
//! iteration count is known and over the cap, it is the peers' loop-count
//! sentence word for word; otherwise it is this tier's F-0189 range sentence.
//!
//! What this proves: on the .ts, .sol and .go surfaces, `validate` refuses LU
//! with "For loop endpoint 9223372036854775809 does not fit in a 64-bit signed
//! integer; ..." and never with the compile-time-constant sentence; a bound
//! of 2^63 + 1 from a start of 0 gets the peers' loop-count sentence.
//! What it does NOT prove: that LU compiles (it does not: a residual split
//! with the six tiers, whose loop bounds are arbitrary precision); the .py,
//! .rb, .zig, .rs, .move and .java surfaces (unchanged). The 7-tier shape is
//! conformance/negatives/f0638-loop-bound-past-i64-parity.test.ts.

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");
const parse_sol = @import("../passes/parse_sol.zig");
const parse_go = @import("../passes/parse_go.zig");
const validate = @import("../passes/validate.zig");

const RANGE = "For loop endpoint 9223372036854775809 does not fit in a 64-bit signed integer; the unrolled loop cannot represent it";
const COUNT = "For loop unrolls to 9223372036854775809 iterations, exceeding the maximum loop count of 10000.";
const CONSTANT = "For loop bound must be a compile-time constant";

fn tsSrc(work: std.mem.Allocator, start: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\import {{ SmartContract, assert }} from 'runar-lang';
        \\
        \\class LU extends SmartContract {{
        \\  readonly k: bigint;
        \\  constructor(k: bigint) {{ super(k); this.k = k; }}
        \\  public unlock(a: bigint) {{
        \\    let s: bigint = 0n;
        \\    for (let i = {s}n; i < 9223372036854775809n; i++) {{
        \\      s = s + 1n;
        \\    }}
        \\    assert(s + a === this.k);
        \\  }}
        \\}}
        \\
    , .{start});
}

const SOL_SRC =
    \\pragma runar ^0.1.0;
    \\contract LU is SmartContract {
    \\    int immutable k;
    \\    constructor(int _k) { k = _k; }
    \\    function unlock(int a) public {
    \\        int s = 0;
    \\        for (int i = 9223372036854775806; i < 9223372036854775809; i++) {
    \\            s = s + 1;
    \\        }
    \\        require(s + a == k);
    \\    }
    \\}
    \\
;

const GO_SRC =
    \\package contracts
    \\
    \\import runar "github.com/icellan/runar/packages/runar-go"
    \\
    \\type LU struct {
    \\    runar.SmartContract
    \\    K runar.Int `runar:"readonly"`
    \\}
    \\
    \\func (c *LU) Unlock(a runar.Int) {
    \\    s := runar.Int(0)
    \\    for i := 9223372036854775806; i < 9223372036854775809; i++ {
    \\        s = s + 1
    \\    }
    \\    runar.Assert(s+a == c.K)
    \\}
    \\
;

/// [count of errors equal to `want`, count mentioning the constant rule].
fn errorsFor(work: std.mem.Allocator, comptime ext: []const u8, src: []const u8, want: []const u8) ![2]usize {
    const name = "LU.runar." ++ ext;
    const r = if (comptime std.mem.eql(u8, ext, "sol"))
        parse_sol.parseSol(work, src, name)
    else if (comptime std.mem.eql(u8, ext, "go"))
        parse_go.parseGo(work, src, name)
    else
        parse_ts.parseTs(work, src, name);
    if (r.errors.len > 0) {
        for (r.errors) |e| std.debug.print("F-0638: parse error: {s}\n", .{e});
        return error.TestUnexpectedResult;
    }
    const res = try validate.validate(work, r.contract.?);
    var out = [2]usize{ 0, 0 };
    for (res.errors) |d| {
        if (std.mem.eql(u8, d.message, want)) out[0] += 1;
        if (std.mem.indexOf(u8, d.message, CONSTANT) != null) out[1] += 1;
    }
    return out;
}

test "F-0638: LU, a literal bound past i64, is refused for its range on .ts, .sol and .go" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const expected = [2]usize{ 1, 0 };
    try std.testing.expectEqual(expected, try errorsFor(work, "ts", try tsSrc(work, "9223372036854775806"), RANGE));
    try std.testing.expectEqual(expected, try errorsFor(work, "sol", SOL_SRC, RANGE));
    try std.testing.expectEqual(expected, try errorsFor(work, "go", GO_SRC, RANGE));
}

test "F-0638: a bound past i64 from a start of 0 gets the peers' loop-count sentence" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    try std.testing.expectEqual([2]usize{ 1, 0 }, try errorsFor(work, "ts", try tsSrc(work, "0"), COUNT));
}
