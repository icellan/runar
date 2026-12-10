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
// Fix: when a result's name occurs >= 2 times in the parent, skip the sink and
// restore the parent's pre-`if` layout with each stale slot replaced in place
// by its result. Fail closed if a result is not the shallowest slot of its name.
//
// The hexes are the fixed TS compiler's output (fold on and off agree).

import "testing"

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
