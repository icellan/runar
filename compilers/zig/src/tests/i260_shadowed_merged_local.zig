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
// Fix: when a result's name is held in >= 2 parent slots, the reconcile
// restores the pre-`if` layout with each stale slot replaced in place by its
// result, and always asserts each result is the shallowest slot of its name.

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
