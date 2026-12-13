// Issue #260: a merged local rebound before an `if` read its DEAD older value
// after the `if`, pinned to the fixed TS reference compiler's script.
//
// Mirrors packages/runar-testing/src/__tests__/i260-shadowed-merged-local-vm.test.ts.
//
// `let s = '30'; ...; s = num2bin(...)` leaves the dead '30' slot on the parent
// stack beneath the live `s`. After OP_ENDIF the declared-results reconcile
// drops the live pre-`if` `s`, and the #149 sink then lifted every crossed slot
// over the result block -- including the dead same-named `s`, which shadowed
// the result: `assert(s === expected)` compared against '30'. Silent, fold on
// and off.
//
//   oneIf   `s` declared before `m`
//   mFirst  `m` declared before `s`
//
//   p1, i280, i281  (#280/#281) a local rebound only inside a nested `if` arm
//                   or loop body must be merged by the outer `if` too
//
// Fix: the reconcile always restores the pre-`if` layout with each stale slot
// replaced in place by its result, and asserts each result is the shallowest
// slot of its name; ANF lowering merges nested-arm rebinds.

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

const ONE_IF =
    \\import { SmartContract, assert, ByteString, num2bin, cat } from 'runar-lang';
    \\
    \\class I260_oneIf extends SmartContract {
    \\  readonly k: bigint;
    \\  constructor(k: bigint) { super(k); this.k = k; }
    \\  public v(n: bigint, expected: ByteString) {
    \\    let s: ByteString = '30';
    \\    let m: bigint = n / 10n;
    \\    s = num2bin(48n + (n % 10n), 1n);
    \\    if (m > 0n) { s = cat(num2bin(48n + (m % 10n), 1n), s); m = m / 10n; }
    \\    assert(s === expected);
    \\  }
    \\}
;

const M_FIRST =
    \\import { SmartContract, assert, ByteString, num2bin, cat } from 'runar-lang';
    \\
    \\class I260_mFirst extends SmartContract {
    \\  readonly k: bigint;
    \\  constructor(k: bigint) { super(k); this.k = k; }
    \\  public v(n: bigint, expected: ByteString) {
    \\    let m: bigint = n / 10n;
    \\    let s: ByteString = '30';
    \\    s = num2bin(48n + (n % 10n), 1n);
    \\    if (m > 0n) { s = cat(num2bin(48n + (m % 10n), 1n), s); m = m / 10n; }
    \\    assert(s === expected);
    \\  }
    \\}
;

const P1 =
    \\import { SmartContract, assert } from 'runar-lang';
    \\
    \\class I260_p1 extends SmartContract {
    \\  readonly k: bigint;
    \\  constructor(k: bigint) { super(k); this.k = k; }
    \\  public v(n: bigint, e0: bigint, e1: bigint) {
    \\    let v0: bigint = 4n; let v1: bigint = 1n;
    \\    if (n > 7n) {
    \\      if (n > 8n) { v0 = 1n; v0 = 2n; }
    \\      if (n > 9n) { } else { v1 = 1n; v0 = 1n; }
    \\    } else { v1 = 5n; }
    \\    assert(v0 === e0); assert(v1 === e1);
    \\  }
    \\}
;

const I280 =
    \\import { SmartContract, assert } from 'runar-lang';
    \\
    \\class I260_i280 extends SmartContract {
    \\  readonly k: bigint;
    \\  constructor(k: bigint) { super(k); this.k = k; }
    \\  public v(n: bigint, e0: bigint, e1: bigint) {
    \\    let v0: bigint = 3n; let v1: bigint = 4n;
    \\    if (v0 > 4n) { } else { for (let i = 0n; i < 1n; i++) { v0 = 2n; } }
    \\    assert(v0 === e0); assert(v1 === e1);
    \\  }
    \\}
;

const I281 =
    \\import { SmartContract, assert } from 'runar-lang';
    \\
    \\class I260_i281 extends SmartContract {
    \\  readonly k: bigint;
    \\  constructor(k: bigint) { super(k); this.k = k; }
    \\  public v(n: bigint, e0: bigint, e1: bigint) {
    \\    let v0: bigint = 3n; let v1: bigint = 4n;
    \\    if (n > 0n) { } else { if (v1 > 1n) { v0 = 1n; v0 = v0 + v1; } }
    \\    assert(v0 === e0); assert(v1 === e1);
    \\  }
    \\}
;

const Case = struct {
    label: []const u8,
    file_name: []const u8,
    source: []const u8,
    want: []const u8,
};

// The fixed TS compiler's output; identical fold on and off.
const CASES = [_]Case{
    .{
        .label = "oneIf",
        .file_name = "I260_oneIf.runar.ts",
        .source = ONE_IF,
        .want = "013052795a960130547a5a979351800052797ca06301305a53797c97935180787e5a53797c966e7b757b756776527968537a757b757c537a877777",
    },
    .{
        .label = "mFirst",
        .file_name = "I260_mFirst.runar.ts",
        .source = M_FIRST,
        .want = "785a9601300130547a5a979351800053797ca06301305a54797c97935180787e5a54797c966e7b757b756776537968547a757b757b7b537a877777",
    },
};

test "issue 260: a dead older binding does not shadow a merged branch result" {
    const allocator = std.testing.allocator;
    for (CASES) |tc| {
        for ([_]bool{ false, true }) |disable| {
            const result = try compiler_api.compileSourceWithOptions(allocator, tc.source, tc.file_name, disable);
            defer result.deinit(allocator);
            std.testing.expectEqualStrings(tc.want, result.script_hex) catch |err| {
                std.debug.print("{s} (fold {s}): script hex diverged from the TS reference\n", .{ tc.label, if (disable) "off" else "on" });
                return err;
            };
        }
    }
}

const ModeCase = struct {
    label: []const u8,
    file_name: []const u8,
    source: []const u8,
    fold_off: []const u8,
    fold_on: []const u8,
};

// #280/#281: locals rebound only inside a nested `if` arm or loop body.
// The fixed TS compiler's output, fold off and fold on.
const NESTED_CASES = [_]ModeCase{
    .{
        .label = "p1",
        .file_name = "I260_p1.runar.ts",
        .source = P1,
        .fold_off = "5451547957a063547958a063515267787668537a75557a59a0635279786751516e7b757b75687b75537a757c7b7b527978547a537a537a537a7b756755765379577a757b7568537a757b757c537a7b7c9d7c9c",
        .fold_on = "5451547957a063547958a063515267787668537a75557a59a0635279786751516e7b757b75687b75537a757c7b7b527978547a537a537a537a7b756755765379577a757b7568537a757b757c537a7b7c9d7c9c",
    },
    .{
        .label = "i280",
        .file_name = "I260_i280.runar.ts",
        .source = I280,
        .fold_off = "53545452797ca06378670052777677687b757c537a7b7c9d7c9c77",
        .fold_on = "5354006378670052777677687b757c537a7b7c9d7c9c77",
    },
    .{
        .label = "i281",
        .file_name = "I260_i281.runar.ts",
        .source = I281,
        .fold_off = "5354547a00a063786751787ca063517652799367787668537a7576537a7b7b77687b757c537a7b7c9d7c9c",
        .fold_on = "5354547a00a06378675163515567787668537a7576537a7b7b77687b757c537a7b7c9d7c9c",
    },
};

test "issues 280/281: a local rebound in a nested arm or loop is merged by the outer if" {
    const allocator = std.testing.allocator;
    for (NESTED_CASES) |tc| {
        for ([_]bool{ true, false }) |disable| {
            const result = try compiler_api.compileSourceWithOptions(allocator, tc.source, tc.file_name, disable);
            defer result.deinit(allocator);
            const want = if (disable) tc.fold_off else tc.fold_on;
            std.testing.expectEqualStrings(want, result.script_hex) catch |err| {
                std.debug.print("{s} (fold {s}): script hex diverged from the TS reference\n", .{ tc.label, if (disable) "off" else "on" });
                return err;
            };
        }
    }
}
