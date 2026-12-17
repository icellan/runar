//! F-0257 (CL-BUG-188): a C-style for loop whose condition is `==` / `!=`
//! (or any operator other than `<`, `<=`, `>`, `>=`) is refused.
//!
//! The defect: the .runar.ts / .sol / .go / .java parsers derived only the
//! `descending` / `inclusive` flags from the condition's operator and dropped
//! the operator, so `for (let i = 0n; i == 0n; i++) { assert(a === this.k); }`
//! read as `i < 0n`, unrolled zero times and lost the check: the audit probe
//! LoopEqTs compiled to `00a0` (only `a > 0` enforced) and was spent with
//! a != k on bitcoin-sv. The other six tiers refuse it with "For loop counting
//! up (i++) must use '<' or '<=' (got '===')." The operator is now recorded on
//! `ForStmt.cond_op` and the validator refuses it with that sentence.
//!
//! What this proves: the probes LoopEqTs and LoopEqCond.runar.go, `!=`, a
//! countdown `==` and the .sol / .java spellings are refused with the six
//! tiers' sentence, and the control `i < 1n` validates with no error.
//! What it does NOT prove: anything past the validator (see
//! conformance/negatives/f0257-loop-eq-condition-parity.test.ts). The
//! .runar.zig and .runar.move `while` forms were already refused by their
//! parsers and carry no `cond_op`.

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");
const validate = @import("../passes/validate.zig");

const Case = struct { file: []const u8, msg: []const u8, src: []const u8 };

const CASES = [_]Case{
    .{ .file = "LoopEqTs.runar.ts", .msg = "For loop counting up (i++) must use '<' or '<=' (got '===').", .src =
    \\import { SmartContract, assert } from 'runar-lang';
    \\
    \\class LoopEqTs extends SmartContract {
    \\  readonly k: bigint;
    \\
    \\  constructor(k: bigint) {
    \\    super(k);
    \\    this.k = k;
    \\  }
    \\
    \\  public unlock(a: bigint): void {
    \\    for (let i: bigint = 0n; i == 0n; i++) {
    \\      assert(a === this.k);
    \\    }
    \\    assert(a > 0n);
    \\  }
    \\}
    \\
    },
    .{ .file = "LoopEqCond.runar.go", .msg = "For loop counting up (i++) must use '<' or '<=' (got '===').", .src =
    \\package contract
    \\
    \\import runar "github.com/icellan/runar/packages/runar-go"
    \\
    \\type LoopEqCond struct {
    \\    runar.SmartContract
    \\    K runar.Int `runar:"readonly"`
    \\}
    \\
    \\func (c *LoopEqCond) Unlock(a runar.Int) {
    \\    for i := 0; i == 0; i++ {
    \\        runar.Assert(a == c.K)
    \\    }
    \\    runar.Assert(a > 0)
    \\}
    \\
    },
    .{ .file = "LoopNeqTs.runar.ts", .msg = "For loop counting up (i++) must use '<' or '<=' (got '!==').", .src =
    \\import { SmartContract, assert } from 'runar-lang';
    \\
    \\class LoopNeqTs extends SmartContract {
    \\  readonly k: bigint;
    \\
    \\  constructor(k: bigint) {
    \\    super(k);
    \\    this.k = k;
    \\  }
    \\
    \\  public unlock(a: bigint): void {
    \\    for (let i: bigint = 0n; i != 1n; i++) {
    \\      assert(a === this.k);
    \\    }
    \\    assert(a > 0n);
    \\  }
    \\}
    \\
    },
    .{ .file = "LoopEqDownTs.runar.ts", .msg = "For loop counting down (i--) must use '>' or '>=' (got '===').", .src =
    \\import { SmartContract, assert } from 'runar-lang';
    \\
    \\class LoopEqDownTs extends SmartContract {
    \\  readonly k: bigint;
    \\
    \\  constructor(k: bigint) {
    \\    super(k);
    \\    this.k = k;
    \\  }
    \\
    \\  public unlock(a: bigint): void {
    \\    for (let i: bigint = 3n; i == 3n; i--) {
    \\      assert(a === this.k);
    \\    }
    \\    assert(a > 0n);
    \\  }
    \\}
    \\
    },
    .{ .file = "LoopEqSol.runar.sol", .msg = "For loop counting up (i++) must use '<' or '<=' (got '===').", .src =
    \\pragma runar ^0.1.0;
    \\contract LoopEqSol is SmartContract {
    \\    bigint immutable k;
    \\    constructor(bigint _k) { k = _k; }
    \\    function unlock(bigint a) public {
    \\        for (int i = 0; i == 0; i++) {
    \\            require(a == k);
    \\        }
    \\        require(a > 0);
    \\    }
    \\}
    \\
    },
    .{ .file = "LoopEqJava.runar.java", .msg = "For loop counting up (i++) must use '<' or '<=' (got '===').", .src =
    \\import runar.lang.SmartContract;
    \\import runar.lang.annotations.Public;
    \\import runar.lang.annotations.Readonly;
    \\import runar.lang.types.Bigint;
    \\import static runar.lang.Builtins.assertThat;
    \\
    \\class LoopEqJava extends SmartContract {
    \\    @Readonly Bigint k;
    \\    LoopEqJava(Bigint k) { super(k); this.k = k; }
    \\    @Public
    \\    void unlock(Bigint a) {
    \\        for (Bigint i = Bigint.ZERO; i.eq(Bigint.ZERO); i = i.plus(Bigint.ONE)) {
    \\            assertThat(a.eq(this.k));
    \\        }
    \\        assertThat(a.gt(Bigint.ZERO));
    \\    }
    \\}
    \\
    },
};

fn validationErrors(work: std.mem.Allocator, file: []const u8, src: []const u8) ![]const []const u8 {
    const p = compiler_api.parseSource(work, src, file);
    if (p.errors.len != 0 or p.contract == null) {
        std.debug.print("F-0257: {s} did not parse\n", .{file});
        for (p.errors) |e| std.debug.print("  {s}\n", .{e});
        return error.TestUnexpectedResult;
    }
    const ext = file[std.mem.lastIndexOfScalar(u8, file, '.').? + 1 ..];
    const r = try validate.validateForFormat(work, p.contract.?, ext);
    var out: std.ArrayListUnmanaged([]const u8) = .empty;
    for (r.errors) |d| try out.append(work, d.message);
    return out.items;
}

test "F-0257: a for loop whose condition is == or != is refused" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    for (CASES) |c| {
        const errs = try validationErrors(work, c.file, c.src);
        for (errs) |e| {
            if (std.mem.indexOf(u8, e, c.msg) != null) break;
        } else {
            std.debug.print("F-0257: {s} not refused with `{s}`; {d} errors\n", .{ c.file, c.msg, errs.len });
            for (errs) |e| std.debug.print("  {s}\n", .{e});
            return error.TestUnexpectedResult;
        }
    }
}

test "F-0257 control: i < 1n validates" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const errs = try validationErrors(work, "LoopLtTs.runar.ts",
        \\import { SmartContract, assert } from 'runar-lang';
        \\
        \\class LoopLtTs extends SmartContract {
        \\  readonly k: bigint;
        \\
        \\  constructor(k: bigint) {
        \\    super(k);
        \\    this.k = k;
        \\  }
        \\
        \\  public unlock(a: bigint): void {
        \\    for (let i: bigint = 0n; i < 1n; i++) {
        \\      assert(a === this.k);
        \\    }
        \\    assert(a > 0n);
        \\  }
        \\}
        \\
    );
    for (errs) |e| std.debug.print("F-0257 control: {s}\n", .{e});
    try std.testing.expectEqual(@as(usize, 0), errs.len);
}
