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
//   i279, r2a, r2b  (#279) a local rebound in a loop body and read after the
//                   loop must survive the final iteration's last body read
//   s3NestedIf      an output arm whose only extra rebinds sit in a nested
//                   `if` compiles (direct-only merge count)
//   i279CondRebind*, r3C1  (#279 r3) an `if` in a loop body implicitly reads
//                   the locals one arm rebinds, so a read before it (its
//                   condition) must not consume them
//   s3e             an output arm whose nested rebinds are read after the
//                   `if` compiles (clause 4 counts direct rebinds only)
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

const I279 =
    \\import { SmartContract, assert } from 'runar-lang';
    \\
    \\class I279_i279 extends SmartContract {
    \\  readonly k: bigint;
    \\  constructor(k: bigint) { super(k); this.k = k; }
    \\  public v(n: bigint, e0: bigint, e1: bigint, e2: bigint) {
    \\    let v0: bigint = 0n; let v1: bigint = 4n; let v2: bigint = 0n;
    \\    for (let i = 0n; i < 1n; i++) { v0 = 1n; v1 = v0 + v1; }
    \\    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
    \\  }
    \\}
;

const R2A =
    \\import { SmartContract, assert } from 'runar-lang';
    \\
    \\class I279_r2a extends SmartContract {
    \\  readonly k: bigint;
    \\  constructor(k: bigint) { super(k); this.k = k; }
    \\  public v(n: bigint, e0: bigint, e1: bigint, e2: bigint) {
    \\    let v0: bigint = 1n; let v1: bigint = 2n; let v2: bigint = 3n;
    \\    for (let i = 0n; i < 1n; i++) {
    \\      v2 = 4n; if (n > 8n) { v1 = 5n; } else { v2 = v2 + 3n; } v0 = v2 + v1; v1 = v2 - v0;
    \\    }
    \\    v0 = v1 + 1n;
    \\    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
    \\  }
    \\}
;

const R2B =
    \\import { SmartContract, assert } from 'runar-lang';
    \\
    \\class I279_r2b extends SmartContract {
    \\  readonly k: bigint;
    \\  constructor(k: bigint) { super(k); this.k = k; }
    \\  public v(n: bigint, e0: bigint, e1: bigint, e2: bigint) {
    \\    let v0: bigint = 1n; let v1: bigint = 2n; let v2: bigint = 3n;
    \\    if (n > 0n) { for (let i = 0n; i < 1n; i++) { for (let j = 0n; j < 1n; j++) { v0 = 2n; } v1 = v0; } }
    \\    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
    \\  }
    \\}
;

const S3_NESTED_IF =
    \\import { StatefulSmartContract, assert } from 'runar-lang';
    \\
    \\class S3_nestedIf extends StatefulSmartContract {
    \\  count: bigint;
    \\  tot: bigint;
    \\  constructor(count: bigint, tot: bigint) { super(count, tot); this.count = count; this.tot = tot; }
    \\  public step(n: bigint) {
    \\    let a: bigint = n;
    \\    let b: bigint = 1n;
    \\    if (n > 3n) { if (n > 5n) { a = a + 1n; b = b + 1n; } this.addOutput(60000n, a, b); }
    \\    else { this.addOutput(60000n, n, b); }
    \\  }
    \\}
;

const I279_COND_REBIND_CARRIED =
    \\import { SmartContract, assert } from 'runar-lang';
    \\
    \\class I279_condRebindCarried extends SmartContract {
    \\  readonly k: bigint;
    \\  constructor(k: bigint) { super(k); this.k = k; }
    \\  public v(n: bigint, e0: bigint, e1: bigint, e2: bigint) {
    \\    let v0: bigint = 0n; let v1: bigint = 0n; let v2: bigint = 0n;
    \\    v1 = n + 5n;
    \\    for (let i = 0n; i < 2n; i++) { if (n > 4n) { v1 = n; } const w: bigint = v1; v2 = v2 + w; }
    \\    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
    \\  }
    \\}
;

const I279_COND_REBIND_AFTER_COND =
    \\import { SmartContract, assert } from 'runar-lang';
    \\
    \\class I279_condRebindAfterCond extends SmartContract {
    \\  readonly k: bigint;
    \\  constructor(k: bigint) { super(k); this.k = k; }
    \\  public v(n: bigint, e0: bigint, e1: bigint, e2: bigint) {
    \\    let v0: bigint = 1n; let v1: bigint = 0n; let v2: bigint = 0n;
    \\    v0 = n - 2n;
    \\    for (let i = 0n; i < 1n; i++) { if (v0 > 2n) { v0 = 7n; } }
    \\    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
    \\  }
    \\}
;

const R3_C1 =
    \\import { SmartContract, assert } from 'runar-lang';
    \\
    \\class R3_C1 extends SmartContract {
    \\  readonly k: bigint;
    \\  constructor(k: bigint) { super(k); this.k = k; }
    \\  public v(n: bigint, p: bigint, e0: bigint, e1: bigint, e2: bigint) {
    \\    let v0: bigint = 4n; let v1: bigint = 4n; let v2: bigint = 0n; if (p >= 8n) { } else { for (let i3 = 0n; i3 < 3n; i3++) { if (n >= 1n) { v1 = i3 - 1n; } const w6: bigint = v1; } }
    \\    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
    \\  }
    \\}
;

const S3E =
    \\import { StatefulSmartContract, assert } from 'runar-lang';
    \\
    \\class S3E extends StatefulSmartContract {
    \\  count: bigint;
    \\  tot: bigint;
    \\  constructor(count: bigint, tot: bigint) { super(count, tot); this.count = count; this.tot = tot; }
    \\  public step(n: bigint, e: bigint) {
    \\    let a: bigint = n;
    \\    let b: bigint = 1n;
    \\    if (n > 3n) { if (n > 5n) { a = a + 1n; b = b + 1n; } this.addOutput(60000n, a, b); }
    \\    else { this.addOutput(60000n, n, b); }
    \\    assert(a + b === e);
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
    .{
        .label = "i279",
        .file_name = "I279_i279.runar.ts",
        .source = I279,
        .fold_off = "005400005176547a937b75567a7b7c9d547a9d7b9c7777",
        .fold_on = "005400005176547a937b75567a7b7c9d547a9d7b9c7777",
    },
    .{
        .label = "r2a",
        .file_name = "I279_r2a.runar.ts",
        .source = R2A,
        .fold_off = "5152530054587a58a063557652797b756753787c935479787b75687b75547a757c537a537a537a76547a936e94537a7551787c93587a9d567a9d547a7b7c9c777777",
        .fold_on = "5152530054587a58a063557652797b7567575479787b75687b75547a757c537a537a537a76547a936e94537a7551787c93587a9d567a9d547a7b7c9c777777",
    },
    .{
        .label = "r2b",
        .file_name = "I279_r2b.runar.ts",
        .source = R2B,
        .fold_off = "515253567a00a06300005277767b756e7b757b75675279527968537a75537a757b557a537a7c9d537a7b7c9d7c9c",
        .fold_on = "515253567a00a06300005277767b756e7b757b75675279527968537a75537a757b557a537a7c9d537a7b7c9d7c9c",
    },
    .{
        .label = "s3NestedIf",
        .file_name = "S3_nestedIf.runar.ts",
        .source = S3_NESTED_IF,
        .fold_off = "61ab52798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686856798252947b7c7f8201119d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c947f758258947f758260947f77587f7c817c81557951577953a063577a55a0635152797c935152797c936e7b757b75676e687b757b750360ea005879016a7e537a58807e7b58807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e670360ea00587a5979016a7e7c58807e7b58807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e7768557a557a00787c9c9163041976a9147b7e0288ac7e7c58807c7e67007b7577687eaa537a820128947f7701207f7587777777",
        .fold_on = "61ab52798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686856798252947b7c7f8201119d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c947f758258947f758260947f77587f7c817c81557951577953a063577a55a0635152797c93526e7b757b75676e687b757b750360ea005879016a7e537a58807e7b58807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e670360ea00587a5979016a7e7c58807e7b58807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e7768557a557a00787c9c9163041976a9147b7e0288ac7e7c58807c7e67007b7577687eaa537a820128947f7701207f7587777777",
    },
    .{
        .label = "i279CondRebindCarried",
        .file_name = "I279_condRebindCarried.runar.ts",
        .source = I279_COND_REBIND_CARRIED,
        .fold_off = "0000005679559300587954a06358796778687b7576537a7c937b7551587954a063587a67587a75527968537a7576537a7c937b75567a547a7c9d547a7b7c9d7b9c77",
        .fold_on = "0000005679559300587954a06358796778687b7576537a7c937b7551587954a063587a67587a75527968537a7576537a7c937b75567a547a7c9d547a7b7c9d7b9c77",
    },
    .{
        .label = "i279CondRebindAfterCond",
        .file_name = "I279_condRebindAfterCond.runar.ts",
        .source = I279_COND_REBIND_AFTER_COND,
        .fold_off = "510000567a5294005252797ca063576778687b7577567a9d547a7b7c9d7b9c77",
        .fold_on = "510000567a5294005252797ca063576778687b7577567a9d547a7b7c9d7b9c77",
    },
    .{
        .label = "r3C1",
        .file_name = "R3_C1.runar.ts",
        .source = R3_C1,
        .fold_off = "545400567a58a26378577a756700577951a2638c677578687b757651587951a2638c677578687b757652597a51a2638c677578687b757678547a75537a75777b7c687b757c557a537a7c9d537a7b7c9d7c9c",
        .fold_on = "545400567a58a26378577a756700577951a2638c677578687b757651587951a2638c677578687b757652597a51a2638c677578687b757678547a75537a75777b7c687b757c557a537a7c9d537a7b7c9d7c9c",
    },
    .{
        .label = "s3e",
        .file_name = "S3E.runar.ts",
        .source = S3E,
        .fold_off = "61ab52798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686857798252947b7c7f8201119d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c947f758258947f758260947f77587f7c817c81567951587953a063587a55a0635152797c935152797c936e7b757b75676e687b757b750360ea005979016a7e537958807e527958807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e670360ea00597a5a79016a7e7c58807e527958807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e687b7b93577a9d557a557a00787c9c9163041976a9147b7e0288ac7e7c58807c7e67007b7577687eaa537a820128947f7701207f7587777777",
        .fold_on = "61ab52798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686857798252947b7c7f8201119d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c947f758258947f758260947f77587f7c817c81567951587953a063587a55a0635152797c93526e7b757b75676e687b757b750360ea005979016a7e537958807e527958807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e670360ea00597a5a79016a7e7c58807e527958807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e687b7b93577a9d557a557a00787c9c9163041976a9147b7e0288ac7e7c58807c7e67007b7577687eaa537a820128947f7701207f7587777777",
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

// #284: an inlined helper closes its scope. A helper local or parameter left
// on the stack when the body ends no longer answers to its name, and arguments
// are bound to parameters only after every argument is resolved.

const H_LOCAL_COLLIDE =
    \\import { SmartContract, assert } from 'runar-lang';
    \\
    \\class H_localCollide extends SmartContract {
    \\  readonly k: bigint;
    \\  constructor(k: bigint) { super(k); this.k = k; }
    \\  private f(a: bigint): bigint { let x: bigint = a; x = x + 1n; return x * 2n; }
    \\  public v(n: bigint, p: bigint, e: bigint) {
    \\    let x: bigint = p + 3n; const r: bigint = this.f(n); x = x + r;
    \\    assert(x === e);
    \\  }
    \\}
;

const H_NESTED =
    \\import { SmartContract, assert } from 'runar-lang';
    \\
    \\class H_nested extends SmartContract {
    \\  readonly k: bigint;
    \\  constructor(k: bigint) { super(k); this.k = k; }
    \\  private f(a: bigint): bigint { a = a + 1n; return a * 3n; }
    \\  private g(b: bigint): bigint { const c: bigint = this.f(b); return c + 1n; }
    \\  public v(n: bigint, p: bigint, e: bigint) {
    \\    let a: bigint = p + 2n; const r: bigint = this.g(n); a = a + r;
    \\    assert(a === e);
    \\  }
    \\}
;

const H_ARG_SPELLS_EARLIER =
    \\import { SmartContract, assert } from 'runar-lang';
    \\
    \\class H_argSpellsEarlier extends SmartContract {
    \\  readonly k: bigint;
    \\  constructor(k: bigint) { super(k); this.k = k; }
    \\  private f(v1: bigint, v0: bigint): bigint { for (let k = 0n; k < 2n; k++) { if (v0 > k) { v1 = v1 + k; } } return v1; }
    \\  public v(n: bigint, p: bigint, e: bigint) {
    \\    let v0: bigint = 1n; let v1: bigint = p + 1n; v1 = this.f(1n, v1); v0 = v1 + n;
    \\    assert(v0 === e);
    \\  }
    \\}
;

const H_SAME_NAME_ARG =
    \\import { SmartContract, assert } from 'runar-lang';
    \\
    \\class H_sameNameArg extends SmartContract {
    \\  readonly k: bigint;
    \\  constructor(k: bigint) { super(k); this.k = k; }
    \\  private f(x: bigint): bigint { x = x + 1n; return x * 2n; }
    \\  public v(n: bigint, p: bigint, e: bigint) {
    \\    let x: bigint = p + n; const r: bigint = this.f(x); x = x + r;
    \\    assert(x === e);
    \\  }
    \\}
;

const S284_UPDATES =
    \\import { StatefulSmartContract, assert } from 'runar-lang';
    \\
    \\class S284_updates extends StatefulSmartContract {
    \\  count: bigint;
    \\  tot: bigint;
    \\  constructor(count: bigint, tot: bigint) { super(count, tot); this.count = count; this.tot = tot; }
    \\  private f(a: bigint): bigint { let x: bigint = a; x = x + 1n; this.count = this.count + x; return x * 2n; }
    \\  public v(n: bigint) { let x: bigint = n + 3n; const r: bigint = this.f(n); x = x + r; this.tot = x + this.count; }
    \\}
;

const REFUSE_NEST_READ =
    \\import { SmartContract, assert } from 'runar-lang';
    \\
    \\class REFUSE_nestRead extends SmartContract {
    \\  readonly k: bigint;
    \\  constructor(k: bigint) { super(k); this.k = k; }
    \\  public v(n: bigint, e0: bigint) {
    \\    let v0: bigint = 1n; v0 = n - 2n; for (let i = 0n; i < 1n; i++) { const w: bigint = v0 + 0n; for (let j = 0n; j < 1n; j++) { if (n > 100n) { v0 = 7n; } } }
    \\    assert(v0 === e0);
    \\  }
    \\}
;

// The fixed TS compiler's output, fold off and fold on.
const HELPER_SCOPE_CASES = [_]ModeCase{
    .{
        .label = "H_localCollide",
        .file_name = "H_localCollide.runar.ts",
        .source = H_LOCAL_COLLIDE,
        .fold_off = "7c53937b51787c9352957653797c9376557a9c77777777",
        .fold_on = "7c53937b51787c9352957653797c9376557a9c77777777",
    },
    .{
        .label = "H_nested",
        .file_name = "H_nested.runar.ts",
        .source = H_NESTED,
        .fold_off = "7c52937b768b53958b52797c9376547a9c777777",
        .fold_on = "7c52937b768b53958b52797c9376547a9c777777",
    },
    .{
        .label = "H_argSpellsEarlier",
        .file_name = "H_argSpellsEarlier.runar.ts",
        .source = H_ARG_SPELLS_EARLIER,
        .fold_off = "517b8b5178006ea0637b7c937c677568517c78a0639367756876557a93547a9c777777",
        .fold_on = "517b8b5178006ea0637b7c937c677568517c78a0639367756876557a93547a9c777777",
    },
    .{
        .label = "H_sameNameArg",
        .file_name = "H_sameNameArg.runar.ts",
        .source = H_SAME_NAME_ARG,
        .fold_off = "7c7b9376768b529552797c93537a9c7777",
        .fold_on = "7c7b9376768b529552797c93537a9c7777",
    },
    .{
        .label = "S284_updates",
        .file_name = "S284_updates.runar.ts",
        .source = S284_UPDATES,
        .fold_off = "61ab7676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01437e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686855798252947b7c7f8201119d517f75016a880261ab7c7e8869768254947f7701007e8101439d7601687f7782012c947f758258947f758260947f77587f7c817c8154795393557a51787c9354797893557a75527b7c957654797c9376537993567a755679820134947f77587f758158797ca269537a58807c58807e5579577a7c7558806b5679016a7e7c7e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e6c7c7eaa557a820128947f7701207f75877777777777",
        .fold_on = "61ab7676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01437e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686855798252947b7c7f8201119d517f75016a880261ab7c7e8869768254947f7701007e8101439d7601687f7782012c947f758258947f758260947f77587f7c817c8154795393557a51787c9354797893557a75527b7c957654797c9376537993567a755679820134947f77587f758158797ca269537a58807c58807e5579577a7c7558806b5679016a7e7c7e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e6c7c7eaa557a820128947f7701207f75877777777777",
    },
};

test "issue 284: an inlined helper's leftover slots do not shadow the caller's locals" {
    const allocator = std.testing.allocator;
    for (HELPER_SCOPE_CASES) |tc| {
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

// #260/#283 fail-closed guard: a read that resolves a name to a slot older
// than its newest binding is refused, never emitted.
test "issue 260: a read of a superseded binding slot is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_]bool{ true, false }) |disable| {
        var diag: compiler_api.Diagnostics = .{};
        if (compiler_api.runPipeline(a, REFUSE_NEST_READ, "REFUSE_nestRead.runar.ts", .{ .disable_constant_folding = disable }, &diag)) |_| {
            std.debug.print("REFUSE_nestRead (fold {s}): compiled, expected a refusal\n", .{if (disable) "off" else "on"});
            return error.TestUnexpectedResult;
        } else |_| {}
        const joined = try std.mem.join(a, "\n", diag.errors.items);
        std.testing.expect(std.mem.indexOf(u8, joined, "older binding of the same name") != null) catch |err| {
            std.debug.print("refusal message lacks the guard text: {s}\n", .{joined});
            return err;
        };
    }
}
