package compiler

// Issue #260: a ByteString local rebound after an older binding of the same
// name, then merged out of an `if`, read the DEAD older value after OP_ENDIF.
//
// Mirrors the fixed TypeScript compiler (05-stack-lower.ts, declared-results
// reconcile in lowerIf). `let s = '30'; ...; s = num2bin(...)` leaves the dead
// `'30'` slot in the parent stack under the same name. The #149 sink after
// OP_ENDIF rolled every crossed slot above the merged result — including that
// dead same-named slot, which then shadowed the result, so `assert(s ===
// expected)` compared against '30'. Silent miscompile.
//
// Fix: the #149 sink is gone; after OP_ENDIF, always
// restore the parent's pre-`if` layout with each stale slot replaced in place
// by its result. Fail closed if a result is not the shallowest slot of its name.
//
// The hexes are the fixed TS compiler's output (fold on and off agree).

import (
	"strings"
	"testing"
)

const i260OneIfSource = `import { SmartContract, assert, ByteString, num2bin, cat } from 'runar-lang';

class I260_oneIf extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, expected: ByteString) {
    let s: ByteString = '30';
    let m: bigint = n / 10n;
    s = num2bin(48n + (n % 10n), 1n);
    if (m > 0n) { s = cat(num2bin(48n + (m % 10n), 1n), s); m = m / 10n; }
    assert(s === expected);
  }
}`

const i260MFirstSource = `import { SmartContract, assert, ByteString, num2bin, cat } from 'runar-lang';

class I260_mFirst extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, expected: ByteString) {
    let m: bigint = n / 10n;
    let s: ByteString = '30';
    s = num2bin(48n + (n % 10n), 1n);
    if (m > 0n) { s = cat(num2bin(48n + (m % 10n), 1n), s); m = m / 10n; }
    assert(s === expected);
  }
}`

func TestI260ShadowedMergedLocal_MatchesTSScript(t *testing.T) {
	const oneIfHex = "013052795a960130547a5a979351800052797ca06301305a53797c97935180787e5a53797c966e7b757b756776527968537a757b757c537a877777"
	const mFirstHex = "785a9601300130547a5a979351800053797ca06301305a54797c97935180787e5a54797c966e7b757b756776537968547a757b757b7b537a877777"
	cases := []struct {
		label                  string
		source                 string
		disableConstantFolding bool
		want                   string
	}{
		{"oneIf/fold-on", i260OneIfSource, false, oneIfHex},
		{"oneIf/fold-off", i260OneIfSource, true, oneIfHex},
		{"mFirst/fold-on", i260MFirstSource, false, mFirstHex},
		{"mFirst/fold-off", i260MFirstSource, true, mFirstHex},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			got := compileScriptHex(t, tc.source, tc.disableConstantFolding)
			if got != tc.want {
				t.Fatalf("script hex diverged from the fixed TS compiler\n want %s\n  got %s", tc.want, got)
			}
		})
	}
}

// #260 follow-up (#280/#281): a local rebound only inside a NESTED `if` arm or
// loop body of an outer `if` arm is merged out of the outer `if` too, and the
// post-ENDIF in-place restore of the pre-`if` layout runs unconditionally (the
// #149 sinkBelow repair is gone). Hexes are the fixed TS compiler's output.

const i260P1Source = `import { SmartContract, assert } from 'runar-lang';

class I260_p1 extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint) {
    let v0: bigint = 4n; let v1: bigint = 1n;
    if (n > 7n) {
      if (n > 8n) { v0 = 1n; v0 = 2n; }
      if (n > 9n) { } else { v1 = 1n; v0 = 1n; }
    } else { v1 = 5n; }
    assert(v0 === e0); assert(v1 === e1);
  }
}`

const i260I280Source = `import { SmartContract, assert } from 'runar-lang';

class I260_i280 extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint) {
    let v0: bigint = 3n; let v1: bigint = 4n;
    if (v0 > 4n) { } else { for (let i = 0n; i < 1n; i++) { v0 = 2n; } }
    assert(v0 === e0); assert(v1 === e1);
  }
}`

const i260I281Source = `import { SmartContract, assert } from 'runar-lang';

class I260_i281 extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint) {
    let v0: bigint = 3n; let v1: bigint = 4n;
    if (n > 0n) { } else { if (v1 > 1n) { v0 = 1n; v0 = v0 + v1; } }
    assert(v0 === e0); assert(v1 === e1);
  }
}`

func TestI260NestedRebindMerged_MatchesTSScript(t *testing.T) {
	const p1Hex = "5451547957a063547958a063515267787668537a75557a59a0635279786751516e7b757b75687b75537a757c7b7b527978547a537a537a537a7b756755765379577a757b7568537a757b757c537a7b7c9d7c9c"
	cases := []struct {
		label                  string
		source                 string
		disableConstantFolding bool
		want                   string
	}{
		{"p1/fold-on", i260P1Source, false, p1Hex},
		{"p1/fold-off", i260P1Source, true, p1Hex},
		{"i280/fold-on", i260I280Source, false, "5354006378670052777677687b757c537a7b7c9d7c9c77"},
		{"i280/fold-off", i260I280Source, true, "53545452797ca06378670052777677687b757c537a7b7c9d7c9c77"},
		{"i281/fold-on", i260I281Source, false, "5354547a00a06378675163515567787668537a7576537a7b7b77687b757c537a7b7c9d7c9c"},
		{"i281/fold-off", i260I281Source, true, "5354547a00a063786751787ca063517652799367787668537a7576537a7b7b77687b757c537a7b7c9d7c9c"},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			got := compileScriptHex(t, tc.source, tc.disableConstantFolding)
			if got != tc.want {
				t.Fatalf("script hex diverged from the fixed TS compiler\n want %s\n  got %s", tc.want, got)
			}
		})
	}
}

// #279: a local the loop body rebinds BEFORE reading it, and that the
// enclosing scope reads AFTER the loop, must survive the final iteration (its
// final value is live past the loop). And (#280 follow-up) an output arm's
// "merges N local variables" refusal counts only the arm's DIRECT rebinds, so
// S3_nestedIf — whose output arm rebinds `a` and `b` only inside a nested
// `if` — compiles. Hexes are the fixed TS compiler's output.

const i279I279Source = `import { SmartContract, assert } from 'runar-lang';

class I279_i279 extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint, e2: bigint) {
    let v0: bigint = 0n; let v1: bigint = 4n; let v2: bigint = 0n;
    for (let i = 0n; i < 1n; i++) { v0 = 1n; v1 = v0 + v1; }
    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
  }
}`

const i279R2aSource = `import { SmartContract, assert } from 'runar-lang';

class I279_r2a extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint, e2: bigint) {
    let v0: bigint = 1n; let v1: bigint = 2n; let v2: bigint = 3n;
    for (let i = 0n; i < 1n; i++) {
      v2 = 4n; if (n > 8n) { v1 = 5n; } else { v2 = v2 + 3n; } v0 = v2 + v1; v1 = v2 - v0;
    }
    v0 = v1 + 1n;
    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
  }
}`

const i279R2bSource = `import { SmartContract, assert } from 'runar-lang';

class I279_r2b extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint, e2: bigint) {
    let v0: bigint = 1n; let v1: bigint = 2n; let v2: bigint = 3n;
    if (n > 0n) { for (let i = 0n; i < 1n; i++) { for (let j = 0n; j < 1n; j++) { v0 = 2n; } v1 = v0; } }
    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
  }
}`

const s3NestedIfSource = `import { StatefulSmartContract, assert } from 'runar-lang';

class S3_nestedIf extends StatefulSmartContract {
  count: bigint;
  tot: bigint;
  constructor(count: bigint, tot: bigint) { super(count, tot); this.count = count; this.tot = tot; }
  public step(n: bigint) {
    let a: bigint = n;
    let b: bigint = 1n;
    if (n > 3n) { if (n > 5n) { a = a + 1n; b = b + 1n; } this.addOutput(60000n, a, b); }
    else { this.addOutput(60000n, n, b); }
  }
}`

func TestI279LoopFinalValueReadAfterLoop_MatchesTSScript(t *testing.T) {
	cases := []struct {
		label                  string
		source                 string
		disableConstantFolding bool
		want                   string
	}{
		{"i279/fold-on", i279I279Source, false, "005400005176547a937b75567a7b7c9d547a9d7b9c7777"},
		{"i279/fold-off", i279I279Source, true, "005400005176547a937b75567a7b7c9d547a9d7b9c7777"},
		{"r2a/fold-on", i279R2aSource, false, "5152530054587a58a063557652797b7567575479787b75687b75547a757c537a537a537a76547a936e94537a7551787c93587a9d567a9d547a7b7c9c777777"},
		{"r2a/fold-off", i279R2aSource, true, "5152530054587a58a063557652797b756753787c935479787b75687b75547a757c537a537a537a76547a936e94537a7551787c93587a9d567a9d547a7b7c9c777777"},
		{"r2b/fold-on", i279R2bSource, false, "515253567a00a06300005277767b756e7b757b75675279527968537a75537a757b557a537a7c9d537a7b7c9d7c9c"},
		{"r2b/fold-off", i279R2bSource, true, "515253567a00a06300005277767b756e7b757b75675279527968537a75537a757b557a537a7c9d537a7b7c9d7c9c"},
		{"nestedIf/fold-on", s3NestedIfSource, false, "61ab52798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686856798252947b7c7f8201119d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c947f758258947f758260947f77587f7c817c81557951577953a063577a55a0635152797c93526e7b757b75676e687b757b750360ea005879016a7e537a58807e7b58807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e670360ea00587a5979016a7e7c58807e7b58807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e7768557a557a00787c9c9163041976a9147b7e0288ac7e7c58807c7e67007b7577687eaa537a820128947f7701207f7587777777"},
		{"nestedIf/fold-off", s3NestedIfSource, true, "61ab52798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686856798252947b7c7f8201119d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c947f758258947f758260947f77587f7c817c81557951577953a063577a55a0635152797c935152797c936e7b757b75676e687b757b750360ea005879016a7e537a58807e7b58807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e670360ea00587a5979016a7e7c58807e7b58807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e7768557a557a00787c9c9163041976a9147b7e0288ac7e7c58807c7e67007b7577687eaa537a820128947f7701207f7587777777"},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			got := compileScriptHex(t, tc.source, tc.disableConstantFolding)
			if got != tc.want {
				t.Fatalf("script hex diverged from the fixed TS compiler\n want %s\n  got %s", tc.want, got)
			}
		})
	}
}

// review r3 (#279 follow-up): an `if` inside a loop implicitly READS the
// locals one arm rebinds that the other arm does not (the untaken path keeps
// their incoming value), so a read before it — its condition, or an earlier
// read in the body — must not consume them. And an output arm's "reassigns
// local variables read after it" refusal counts only the arm's DIRECT rebinds,
// so S3E — whose output arm rebinds `a` and `b` only inside a nested `if`,
// both read after it — compiles. Hexes are the fixed TS compiler's output.

const i279CondRebindCarriedSource = `import { SmartContract, assert } from 'runar-lang';

class I279_condRebindCarried extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint, e2: bigint) {
    let v0: bigint = 0n; let v1: bigint = 0n; let v2: bigint = 0n;
    v1 = n + 5n;
    for (let i = 0n; i < 2n; i++) { if (n > 4n) { v1 = n; } const w: bigint = v1; v2 = v2 + w; }
    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
  }
}`

const i279CondRebindAfterCondSource = `import { SmartContract, assert } from 'runar-lang';

class I279_condRebindAfterCond extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint, e2: bigint) {
    let v0: bigint = 1n; let v1: bigint = 0n; let v2: bigint = 0n;
    v0 = n - 2n;
    for (let i = 0n; i < 1n; i++) { if (v0 > 2n) { v0 = 7n; } }
    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
  }
}`

const r3C1Source = `import { SmartContract, assert } from 'runar-lang';

class R3_C1 extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, p: bigint, e0: bigint, e1: bigint, e2: bigint) {
    let v0: bigint = 4n; let v1: bigint = 4n; let v2: bigint = 0n; if (p >= 8n) { } else { for (let i3 = 0n; i3 < 3n; i3++) { if (n >= 1n) { v1 = i3 - 1n; } const w6: bigint = v1; } }
    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
  }
}`

const s3eSource = `import { StatefulSmartContract, assert } from 'runar-lang';

class S3E extends StatefulSmartContract {
  count: bigint;
  tot: bigint;
  constructor(count: bigint, tot: bigint) { super(count, tot); this.count = count; this.tot = tot; }
  public step(n: bigint, e: bigint) {
    let a: bigint = n;
    let b: bigint = 1n;
    if (n > 3n) { if (n > 5n) { a = a + 1n; b = b + 1n; } this.addOutput(60000n, a, b); }
    else { this.addOutput(60000n, n, b); }
    assert(a + b === e);
  }
}`

func TestR3IfImplicitReadInLoop_MatchesTSScript(t *testing.T) {
	cases := []struct {
		label                  string
		source                 string
		disableConstantFolding bool
		want                   string
	}{
		{"condRebindCarried/fold-on", i279CondRebindCarriedSource, false, "0000005679559300587954a06358796778687b7576537a7c937b7551587954a063587a67587a75527968537a7576537a7c937b75567a547a7c9d547a7b7c9d7b9c77"},
		{"condRebindCarried/fold-off", i279CondRebindCarriedSource, true, "0000005679559300587954a06358796778687b7576537a7c937b7551587954a063587a67587a75527968537a7576537a7c937b75567a547a7c9d547a7b7c9d7b9c77"},
		{"condRebindAfterCond/fold-on", i279CondRebindAfterCondSource, false, "510000567a5294005252797ca063576778687b7577567a9d547a7b7c9d7b9c77"},
		{"condRebindAfterCond/fold-off", i279CondRebindAfterCondSource, true, "510000567a5294005252797ca063576778687b7577567a9d547a7b7c9d7b9c77"},
		{"r3c1/fold-on", r3C1Source, false, "545400567a58a26378577a756700577951a2638c677578687b757651587951a2638c677578687b757652597a51a2638c677578687b757678547a75537a75777b7c687b757c557a537a7c9d537a7b7c9d7c9c"},
		{"r3c1/fold-off", r3C1Source, true, "545400567a58a26378577a756700577951a2638c677578687b757651587951a2638c677578687b757652597a51a2638c677578687b757678547a75537a75777b7c687b757c557a537a7c9d537a7b7c9d7c9c"},
		{"s3e/fold-on", s3eSource, false, "61ab52798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686857798252947b7c7f8201119d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c947f758258947f758260947f77587f7c817c81567951587953a063587a55a0635152797c93526e7b757b75676e687b757b750360ea005979016a7e537958807e527958807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e670360ea00597a5a79016a7e7c58807e527958807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e687b7b93577a9d557a557a00787c9c9163041976a9147b7e0288ac7e7c58807c7e67007b7577687eaa537a820128947f7701207f7587777777"},
		{"s3e/fold-off", s3eSource, true, "61ab52798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686857798252947b7c7f8201119d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c947f758258947f758260947f77587f7c817c81567951587953a063587a55a0635152797c935152797c936e7b757b75676e687b757b750360ea005979016a7e537958807e527958807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e670360ea00597a5a79016a7e7c58807e527958807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e687b7b93577a9d557a557a00787c9c9163041976a9147b7e0288ac7e7c58807c7e67007b7577687eaa537a820128947f7701207f7587777777"},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			got := compileScriptHex(t, tc.source, tc.disableConstantFolding)
			if got != tc.want {
				t.Fatalf("script hex diverged from the fixed TS compiler\n want %s\n  got %s", tc.want, got)
			}
		})
	}
}

// #260 round 5 + #284: an inlined helper's parameters are bound in two phases
// and its scope is closed at exit (helper-born slots left on the stack are
// renamed out of reach), so a helper that reuses a caller's local name — as a
// local, a parameter, or via an argument spelling an earlier parameter — no
// longer shadows the caller's slot. And a read that would resolve a name to a
// slot older than its newest binding is refused (fail-closed guard). Hexes are
// the fixed TS compiler's output.

const r56HlocalCollideSource = `import { SmartContract, assert } from 'runar-lang';

class H_localCollide extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  private f(a: bigint): bigint { let x: bigint = a; x = x + 1n; return x * 2n; }
  public v(n: bigint, p: bigint, e: bigint) {
    let x: bigint = p + 3n; const r: bigint = this.f(n); x = x + r;
    assert(x === e);
  }
}`

const r56HnestedSource = `import { SmartContract, assert } from 'runar-lang';

class H_nested extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  private f(a: bigint): bigint { a = a + 1n; return a * 3n; }
  private g(b: bigint): bigint { const c: bigint = this.f(b); return c + 1n; }
  public v(n: bigint, p: bigint, e: bigint) {
    let a: bigint = p + 2n; const r: bigint = this.g(n); a = a + r;
    assert(a === e);
  }
}`

const r56HargSpellsEarlierSource = `import { SmartContract, assert } from 'runar-lang';

class H_argSpellsEarlier extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  private f(v1: bigint, v0: bigint): bigint { for (let k = 0n; k < 2n; k++) { if (v0 > k) { v1 = v1 + k; } } return v1; }
  public v(n: bigint, p: bigint, e: bigint) {
    let v0: bigint = 1n; let v1: bigint = p + 1n; v1 = this.f(1n, v1); v0 = v1 + n;
    assert(v0 === e);
  }
}`

const r56HsameNameArgSource = `import { SmartContract, assert } from 'runar-lang';

class H_sameNameArg extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  private f(x: bigint): bigint { x = x + 1n; return x * 2n; }
  public v(n: bigint, p: bigint, e: bigint) {
    let x: bigint = p + n; const r: bigint = this.f(x); x = x + r;
    assert(x === e);
  }
}`

const r56S284updatesSource = `import { StatefulSmartContract, assert } from 'runar-lang';

class S284_updates extends StatefulSmartContract {
  count: bigint;
  tot: bigint;
  constructor(count: bigint, tot: bigint) { super(count, tot); this.count = count; this.tot = tot; }
  private f(a: bigint): bigint { let x: bigint = a; x = x + 1n; this.count = this.count + x; return x * 2n; }
  public v(n: bigint) { let x: bigint = n + 3n; const r: bigint = this.f(n); x = x + r; this.tot = x + this.count; }
}`

const r56REFUSEnestReadSource = `import { SmartContract, assert } from 'runar-lang';

class REFUSE_nestRead extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint) {
    let v0: bigint = 1n; v0 = n - 2n; for (let i = 0n; i < 1n; i++) { const w: bigint = v0 + 0n; for (let j = 0n; j < 1n; j++) { if (n > 100n) { v0 = 7n; } } }
    assert(v0 === e0);
  }
}`

func TestR56HelperScope_MatchesTSScript(t *testing.T) {
	cases := []struct {
		label                  string
		source                 string
		disableConstantFolding bool
		want                   string
	}{
		{"H_localCollide/fold-on", r56HlocalCollideSource, false, "7c53937b51787c9352957653797c9376557a9c77777777"},
		{"H_localCollide/fold-off", r56HlocalCollideSource, true, "7c53937b51787c9352957653797c9376557a9c77777777"},
		{"H_nested/fold-on", r56HnestedSource, false, "7c52937b768b53958b52797c9376547a9c777777"},
		{"H_nested/fold-off", r56HnestedSource, true, "7c52937b768b53958b52797c9376547a9c777777"},
		{"H_argSpellsEarlier/fold-on", r56HargSpellsEarlierSource, false, "517b8b5178006ea0637b7c937c677568517c78a0639367756876557a93547a9c777777"},
		{"H_argSpellsEarlier/fold-off", r56HargSpellsEarlierSource, true, "517b8b5178006ea0637b7c937c677568517c78a0639367756876557a93547a9c777777"},
		{"H_sameNameArg/fold-on", r56HsameNameArgSource, false, "7c7b9376768b529552797c93537a9c7777"},
		{"H_sameNameArg/fold-off", r56HsameNameArgSource, true, "7c7b9376768b529552797c93537a9c7777"},
		{"S284_updates/fold-on", r56S284updatesSource, false, "61ab7676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01437e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686855798252947b7c7f8201119d517f75016a880261ab7c7e8869768254947f7701007e8101439d7601687f7782012c947f758258947f758260947f77587f7c817c8154795393557a51787c9354797893557a75527b7c957654797c9376537993567a755679820134947f77587f758158797ca269537a58807c58807e5579577a7c7558806b5679016a7e7c7e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e6c7c7eaa557a820128947f7701207f75877777777777"},
		{"S284_updates/fold-off", r56S284updatesSource, true, "61ab7676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01437e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686855798252947b7c7f8201119d517f75016a880261ab7c7e8869768254947f7701007e8101439d7601687f7782012c947f758258947f758260947f77587f7c817c8154795393557a51787c9354797893557a75527b7c957654797c9376537993567a755679820134947f77587f758158797ca269537a58807c58807e5579577a7c7558806b5679016a7e7c7e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e6c7c7eaa557a820128947f7701207f75877777777777"},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			got := compileScriptHex(t, tc.source, tc.disableConstantFolding)
			if got != tc.want {
				t.Fatalf("script hex diverged from the fixed TS compiler\n want %s\n  got %s", tc.want, got)
			}
		})
	}
}

// REFUSE_nestRead: the loop body reads v0 before a nested loop's else-less if
// rebinds it; the read would resolve to a superseded slot, so the compiler
// must refuse rather than emit a script that may use the wrong value.
func TestR56SupersededRead_Refused(t *testing.T) {
	for _, fold := range []bool{false, true} {
		result := CompileFromSourceStrWithResult(r56REFUSEnestReadSource, "C.runar.ts", CompileOptions{DisableConstantFolding: fold})
		if result.Success {
			t.Fatalf("fold-off=%v: compiled (%s), want a refusal", fold, result.ScriptHex)
		}
		var msgs []string
		for _, d := range result.Diagnostics {
			msgs = append(msgs, d.Message)
		}
		if !strings.Contains(strings.Join(msgs, "\n"), "older binding of the same name") {
			t.Fatalf("fold-off=%v: refused for the wrong reason: %v", fold, msgs)
		}
	}
}
