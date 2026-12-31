import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { BigNumber, ECDSA, Hash, LockingScript, PrivateKey, TransactionSignature, UnlockingScript } from '@bsv/sdk';
import { compile } from 'runar-compiler';
import { RunarContract, MockProvider, LocalSigner, buildP2PKHScript } from 'runar-sdk';
import { testKey } from '../../packages/runar-testing/src/oracle/real-crypto-execution.js';
import { CONSENSUS_SPEND_CONTEXT, newConsensusSpend } from '../../packages/runar-testing/src/consensus-spend.js';
import { buildIrTiers, buildSourceTiers, compileHex, judge, type Tier } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * checkMultiSig checks the keys and signatures the source says.
 *
 * An array local (`let k = [p1, p2]`) has no stack slot. Stack lowering keeps
 * the names of its elements and looks them up at checkMultiSig. Every tier used
 * the names recorded at the last literal it had lowered in that block, so:
 *
 *   - `if (x > 5n) { k = [p3, p4]; }` was ignored after the `if`: p1 and p2 could
 *     spend when only p3 and p4 may;
 *   - `const k = [q, p2]; q = p3;` checked p3, the later value of `q`;
 *   - a scalar named like an array of a finished loop was replaced by it
 *     (`ScopeLeakScalar`).
 *
 * All seven tiers agreed on the wrong script, so agreement alone proves nothing
 * here. Pass 4 now binds the elements of such an array as locals, or copies the
 * element, and pass 5 forgets an array as soon as one of its names is rebound.
 *
 * What this proves: per row, all tiers emit one script (fold OFF and ON as the
 * CLIs default), and that script, executed on `@bsv/sdk` Spend with real
 * signatures, accepts exactly the ordered signer pairs the source allows, out of
 * all sixteen, for x = 1, 2, 6 and 9. The pinned pre-fix scripts accept the
 * wrong ones. Shapes that cannot be lowered are refused by every tier, and so is
 * an ANF file (`--ir`) in the old form.
 *
 * An array returned by a private helper is refused (`RETURNED`). Before, the
 * caller found its elements only when a temporary of the caller had the name of
 * an array in the helper, which could be another array than the returned one.
 *
 * What it does NOT prove: anything about an array chosen by a ternary outside an
 * assignment to an existing local. That is refused, as before. `.runar.sol` and `.runar.java` have no syntax for an array
 * local, so they have no surface row.
 *
 * Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is rebuilt
 * from this source (CI pins Zig 0.16.0).
 */

const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const IR_TIERS = buildIrTiers().filter((t) => t.cmd !== null);

/** Without the wrapping some tiers apply to long diagnostics. */
const flat = (s: string) => s.replace(/\s+/g, ' ');

const source = (id: string, body: string, members = '') =>
  `import { SmartContract, assert, checkMultiSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';
class ${id} extends SmartContract {
  constructor() { super(); }
  ${members}
  public m(s1: Sig, s2: Sig, p1: PubKey, p2: PubKey, p3: PubKey, p4: PubKey, x: bigint) {
    ${body}
  }
}
`;

interface Row {
  id: string;
  body: string;
  members?: string;
  /**
   * The ordered pairs that may sign: 34 is "s1 by the owner of p3, s2 by the
   * owner of p4". Written from the source, not from a compiler's output.
   */
  want: (x: bigint) => number[];
}

const C = 'assert(checkMultiSig([s1, s2], k));';

const ROWS: Row[] = [
  {
    id: 'IfReassign',
    body: `let k = [p1, p2]; if (x > 5n) { k = [p3, p4]; } ${C}`,
    want: x => x > 5n ? [34] : [12],
  },
  {
    id: 'IfElseBoth',
    body: `let k = [p1, p2]; if (x > 5n) { k = [p3, p4]; } else { k = [p2, p3]; } ${C}`,
    want: x => x > 5n ? [34] : [23],
  },
  {
    id: 'ElseOnly',
    body: `let k = [p1, p2]; if (x > 5n) { assert(x > 1n); } else { k = [p3, p4]; } ${C}`,
    want: x => x > 5n ? [12] : [34],
  },
  {
    id: 'NestedIf',
    body: `let k = [p1, p2]; if (x > 2n) { if (x > 5n) { k = [p3, p4]; } } ${C}`,
    want: x => x > 5n ? [34] : [12],
  },
  {
    id: 'IfInLoop',
    body: `let k = [p1, p2]; for (let i = 0n; i < 3n; i++) { if (x > 5n + i) { k = [p3, p4]; } } ${C}`,
    want: x => x > 5n ? [34] : [12],
  },
  {
    id: 'AliasInIf',
    body: `let k = [p1, p2]; const j = [p3, p4]; if (x > 5n) { k = j; } ${C}`,
    want: x => x > 5n ? [34] : [12],
  },
  {
    id: 'SwapInIf',
    body: `let k = [p1, p2]; let j = [p3, p4]; if (x > 5n) { const t = k; k = j; j = t; } assert(checkMultiSig([s1, s2], j));`,
    want: x => x > 5n ? [12] : [34],
  },
  {
    id: 'ThreeKeys',
    body: `let k = [p1, p2, p3]; if (x > 5n) { k = [p2, p3, p4]; } ${C}`,
    want: x => x > 5n ? [23, 24, 34] : [12, 13, 23],
  },
  {
    id: 'ElemMutate',
    body: `let q = p1; const k = [q, p2]; q = p3; assert(x > 0n); ${C}`,
    want: () => [12],
  },
  {
    id: 'ElemMutateIf',
    body: `let q = p1; const k = [q, p2]; if (x > 5n) { q = p3; } ${C} assert(x > 5n ? q == p3 : q == p1);`,
    want: () => [12],
  },
  {
    id: 'AliasElemMutate',
    body: `let q = p1; const k0 = [q, p2]; const k = k0; q = p3; assert(x > 0n); ${C}`,
    want: () => [12],
  },
  {
    id: 'OuterArrayElemInArm',
    body: `let q = p1; const k = [q, p2]; if (x > 5n) { q = p3; ${C} } else { q = p4; ${C} }`,
    want: () => [12],
  },
  {
    id: 'LoopReassignLocal',
    body: `let k = [p1, p2]; let q = p3; for (let i = 0n; i < 2n; i++) { k = [q, p2]; q = p4; } assert(x > 0n); ${C}`,
    want: () => [42],
  },
  {
    id: 'LoopReassignLocal1',
    body: `let k = [p1, p2]; let q = p3; for (let i = 0n; i < 1n; i++) { k = [q, p2]; q = p4; } assert(x > 0n); ${C}`,
    want: () => [32],
  },
  {
    id: 'LapAlias',
    body: `let k = [p1, p2]; let j = k; for (let i = 0n; i < 2n; i++) { j = k; k = [i == 0n ? p3 : p4, p2]; } assert(x > 0n); assert(checkMultiSig([s1, s2], j));`,
    want: () => [32],
  },
  {
    id: 'LoopRead1',
    body: `let k = [p1, p2]; let ok = false; for (let i = 0n; i < 1n; i++) { if (x > 5n) { k = [p3, p4]; } ok = checkMultiSig([s1, s2], k); } assert(ok);`,
    want: x => x > 5n ? [34] : [12],
  },
  {
    id: 'TernaryAssign',
    body: `let k = [p1, p2]; k = x > 5n ? [p3, p4] : [p2, p3]; ${C}`,
    want: x => x > 5n ? [34] : [23],
  },
  {
    id: 'TernaryLoop',
    body: `let k = [p1, p2]; for (let i = 0n; i < 2n; i++) { k = x > 5n ? [p3, p4] : [p2, p3]; } ${C}`,
    want: x => x > 5n ? [34] : [23],
  },
  {
    id: 'SigIf',
    body: `let s = [s1, s2]; if (x > 5n) { s = [s2, s1]; } assert(checkMultiSig(s, [p1, p2]));`,
    want: x => x > 5n ? [21] : [12],
  },
  {
    id: 'SigElem',
    body: `let q = s1; const s = [q, s2]; q = s2; assert(x > 0n); assert(checkMultiSig(s, [p1, p2]));`,
    want: () => [12],
  },
  {
    id: 'TwoArrays',
    body: `let k = [p1, p2]; let s = [s1, s2]; if (x > 5n) { k = [p3, p4]; s = [s2, s1]; } assert(checkMultiSig(s, k));`,
    want: x => x > 5n ? [43] : [12],
  },
  {
    id: 'WithScalar',
    body: `let k = [p1, p2]; let c = 1n; if (x > 5n) { k = [p3, p4]; c = 2n; } else { c = 3n; } assert(checkMultiSig([s1, s2], k)); assert(x > 5n ? c == 2n : c == 3n);`,
    want: x => x > 5n ? [34] : [12],
  },
  {
    id: 'HelperIf',
    body: `assert(this.h(s1, s2, p1, p2, p3, p4, x));`,
    members: `private h(s1: Sig, s2: Sig, a: PubKey, b: PubKey, c: PubKey, d: PubKey, x: bigint): boolean { let k = [a, b]; if (x > 5n) { k = [c, d]; } return checkMultiSig([s1, s2], k); }`,
    want: x => x > 5n ? [34] : [12],
  },
  {
    id: 'HelperPick',
    body: `let k = [p1, p2]; if (x > 5n) { k = [this.pick(p3, p4, x), p4]; } ${C}`,
    members: `private pick(a: PubKey, b: PubKey, x: bigint): PubKey { let r = a; if (x > 7n) { r = b; } return r; }`,
    want: x => x > 7n ? [44] : x > 5n ? [34] : [12],
  },
  {
    id: 'HelperMutParam',
    body: `assert(this.h(s1, s2, p1, p2, p3, x));`,
    members: `private h(s1: Sig, s2: Sig, a: PubKey, b: PubKey, c: PubKey, x: bigint): boolean { const k = [a, b]; if (x > 5n) { a = c; } return checkMultiSig([s1, s2], k); }`,
    want: () => [12],
  },
  {
    id: 'ScopeLeakScalar',
    body: `let z = p2; for (let i = 0n; i < 1n; i++) { const w = [p3, p4]; } const w = p1; z = w; assert(x > 0n); assert(checkMultiSig([s1, s2], [z, p2]));`,
    want: () => [12],
  },
  {
    id: 'HelperAliasClash',
    body: `const a0 = [p1, p2]; const a1 = [p1, p2]; const a2 = [p3, p4]; const g = this.h(p1, p2, p3, p4, x); assert(g == p3); assert(checkMultiSig([s1, s2], a1));`,
    members: `private h(a: PubKey, b: PubKey, c: PubKey, d: PubKey, x: bigint): PubKey { const u = a; const v = b; const w = c; const z = d; const r = w; return r; }`,
    want: () => [12],
  },
  {
    // Zig dropped the element names of a literal inside an arm from its liveness
    // and refused this one.
    id: 'LiteralInArm',
    body: `const r = p2; assert(r !== p1); if (x > 5n) { assert(checkMultiSig([s1, s2], [p1, r])); } else { assert(checkMultiSig([s1, s2], [r, p1])); }`,
    want: (x) => x > 5n ? [12] : [21],
  },
  {
    // The call is legal when its result is ignored.
    id: 'HelperResultIgnored',
    body: `const k = [p1, p2]; this.mk(p3, p4); assert(x > 0n); ${C}`,
    members: 'private mk(a: PubKey, b: PubKey) { assert(a !== b); return [a, b]; }',
    want: () => [12],
  },
  {
    // Also at the end of an arm.
    id: 'HelperResultIgnoredInArm',
    body: `let k = [p1, p2]; if (x > 5n) { k = [p2, p3]; this.mk(p3, p4); } else { this.mk(p3, p4); } ${C}`,
    members: 'private mk(a: PubKey, b: PubKey) { assert(a !== b); return [a, b]; }',
    want: (x) => x > 5n ? [23] : [12],
  },
];

/** What every tier emitted before the fix, fold OFF. */
const BEFORE: Record<string, string> = {
  IfReassign:
    '54798201219d7553798201219d7552798201219d75788201219d75547a547a7b55a063537a537a7767537a757b750068547a547a007b7b' +
    '52567a567a52ae77',
  ElemMutate:
    '547a547a547a537a00a069557a557a007b7b52547a557a52ae7777',
  SigIf:
    '567956797b55a063567a577a7767577a75567a750068567a567a00557a557a52557a557a52ae777777',
  EmptyStart:
    '52798201219d75788201219d757b00547954797b7551567a567a7b75557a00a069577a577a007b7b52547a557a52ae77777777',
  ScopeLeakScalar:
    '54798201219d7552798201219d75788201219d75537900547a547a7b75557a547a00a069567a567a567a00537a537a52587a557a52ae77' +
    '7777',
};

const LENGTHS = (n: number, m: number) =>
  `Array local 'k' has ${n} element(s) before a conditional or loop that assigns it ${m}: ` +
  'the number of elements must be the same on every path';

/** `k` is `[p3, p2]` after two laps, and empty after one. */
const EMPTY_START =
  `let j = []; let k = []; let q = p3; for (let i = 0n; i < 2n; i++) { k = j; j = [q, p2]; q = p4; } assert(x > 0n); ${C}`;

const RETURNED = (method: string, helper: string) =>
  `method '${method}' uses the array that private method '${helper}' returns, but the elements of a returned array ` +
  'are not known at compile time: build the array in the method that uses it';

const REFUSED: { id: string; body: string; members?: string; message?: string }[] = [
  { id: 'LenIf', body: `let k = [p1, p2]; if (x > 5n) { k = [p3, p4, p1]; } ${C}`, message: LENGTHS(2, 3) },
  { id: 'LenTernary', body: `let k = [p1, p2]; k = x > 5n ? [p3, p4, p1] : [p2, p3]; ${C}`, message: LENGTHS(2, 3) },
  { id: 'EmptyStart', body: EMPTY_START, message: LENGTHS(0, 2).replace("'k'", "'j'") },
  { id: 'LenElse', body: `let k = [p1]; if (x > 5n) { k = [p3]; } else { k = [p1, p2]; } ${C}`, message: LENGTHS(1, 2) },
  {
    id: 'HelperResultInIf',
    body: `let k = [p1, p2]; if (x > 5n) { k = this.mk(p3, p4); } ${C}`,
    members: 'private mk(a: PubKey, b: PubKey) { return [a, b]; }',
    message:
      "Array local 'k' is assigned a value whose elements are not known at compile time: " +
      'assign an array literal or another array local',
  },
  // Refused before the fix too, each tier in its own words.
  {
    id: 'HelperResult',
    body: `const k = this.mk(p3, p4); assert(x > 0n); ${C}`,
    members: 'private mk(a: PubKey, b: PubKey) { return [a, b]; }',
    message: RETURNED('m', 'mk'),
  },
  {
    // Compiled before, because the names matched. See the pinned script below.
    id: 'HelperResultMatchingTemp',
    body: `const k = this.mk(p3); assert(x > 0n); ${C}`,
    members: 'private mk(a: PubKey) { return [a, a]; }',
    message: RETURNED('m', 'mk'),
  },
  {
    id: 'HelperResultDirect',
    body: 'assert(checkMultiSig([s1, s2], this.mk(p3, p4)));',
    members: 'private mk(a: PubKey, b: PubKey) { return [a, b]; }',
    message: RETURNED('m', 'mk'),
  },
  {
    id: 'HelperResultSigs',
    body: 'assert(checkMultiSig(this.mk(s1, s2), [p1, p2]));',
    members: 'private mk(a: Sig, b: Sig) { return [a, b]; }',
    message: RETURNED('m', 'mk'),
  },
  {
    id: 'HelperResultLocal',
    body: `const k = this.mk(p3, p4); ${C}`,
    members: 'private mk(a: PubKey, b: PubKey) { const u = [a, a]; assert(a !== b); const r = [a, b]; return r; }',
    message: RETURNED('m', 'mk'),
  },
  {
    id: 'HelperResultBranch',
    body: `const k = this.mk(p3, p4, x); ${C}`,
    members: 'private mk(a: PubKey, b: PubKey, x: bigint) { if (x > 5n) { return [a, b]; } else { return [b, a]; } }',
    message: RETURNED('m', 'mk'),
  },
  {
    id: 'HelperResultTernary',
    body: `const k = this.mk(p3, p4, x); ${C}`,
    members: 'private mk(a: PubKey, b: PubKey, x: bigint) { return x > 5n ? [a, b] : [b, a]; }',
    message: RETURNED('m', 'mk'),
  },
  {
    id: 'HelperResultNested',
    body: `const k = this.outer(p3, p4); ${C}`,
    members: 'private mk(a: PubKey, b: PubKey) { return [a, b]; } private outer(a: PubKey, b: PubKey) { return this.mk(a, b); }',
    message: RETURNED('m', 'outer'),
  },
  {
    id: 'HelperResultInHelper',
    body: 'assert(this.check(s1, s2, p3, p4));',
    members:
      'private mk(a: PubKey, b: PubKey) { return [a, b]; } ' +
      'private check(s1: Sig, s2: Sig, a: PubKey, b: PubKey): boolean { return checkMultiSig([s1, s2], this.mk(a, b)); }',
    message: RETURNED('check', 'mk'),
  },
  {
    id: 'HelperResultInLoop',
    body: `let ok = false; for (let i = 0n; i < 2n; i++) { if (x > i) { const k = this.mk(p3, p4); ok = x > 1n; } } assert(ok); assert(checkMultiSig([s1, s2], [p1, p2]));`,
    members: 'private mk(a: PubKey, b: PubKey) { return [a, b]; }',
    message: RETURNED('m', 'mk'),
  },
  {
    id: 'HelperResultUnread',
    body: 'const k = this.mk(); assert(x > 0n); assert(checkMultiSig([s1, s2], [p1, p2]));',
    members: 'private mk() { return [1n, 2n]; }',
    message: RETURNED('m', 'mk'),
  },
  // A ternary with an arm that is a helper's array.
  ...Object.entries({
    HelperResultThenArm: 'x > 5n ? this.mk(p3, p4) : [p1, p2]',
    HelperResultElseArm: 'x > 5n ? [p1, p2] : this.mk(p3, p4)',
    HelperResultBothArms: 'x > 5n ? this.mk(p3, p4) : this.mk(p1, p2)',
    HelperResultNestedArm: 'x > 5n ? (x > 9n ? [p1, p3] : this.mk(p3, p4)) : [p1, p2]',
  }).map(([id, value]) => ({
    id,
    body: `const k = ${value}; ${C}`,
    members: 'private mk(a: PubKey, b: PubKey) { return [a, b]; }',
    message: RETURNED('m', 'mk'),
  })),
  {
    id: 'HelperResultArmDirect',
    body: 'assert(checkMultiSig([s1, s2], x > 5n ? this.mk(p3, p4) : [p1, p2]));',
    members: 'private mk(a: PubKey, b: PubKey) { return [a, b]; }',
    message: RETURNED('m', 'mk'),
  },
  { id: 'TernaryDecl', body: `const k = x > 5n ? [p3, p4] : [p1, p2]; ${C}` },
  { id: 'TernaryArg', body: 'assert(checkMultiSig([s1, s2], x > 5n ? [p3, p4] : [p1, p2]));' },
];

/** `IfReassign` on the other surfaces that have array locals. */
const SURFACES: Record<string, string> = {
  go: `package contract

import "runar"

type K struct {
	runar.SmartContract
}

func (c *K) M(s1 runar.Sig, s2 runar.Sig, p1 runar.PubKey, p2 runar.PubKey, p3 runar.PubKey, p4 runar.PubKey, x runar.Int) {
	k := [2]runar.PubKey{p1, p2}
	if x > 5 {
		k = [2]runar.PubKey{p3, p4}
	}
	runar.Assert(runar.CheckMultiSig([2]runar.Sig{s1, s2}, k))
}
`,
  rs: `use runar::prelude::*;

#[runar::contract]
struct K {}

impl K {
    pub fn m(&self, s1: &Sig, s2: &Sig, p1: &PubKey, p2: &PubKey, p3: &PubKey, p4: &PubKey, x: Bigint) {
        let mut k = [p1, p2];
        if x > 5 {
            k = [p3, p4];
        }
        assert!(check_multi_sig([s1, s2], k));
    }
}
`,
  py: `from runar import SmartContract, PubKey, Sig, Bigint, public, assert_, check_multi_sig


class K(SmartContract):
    def __init__(self):
        super().__init__()

    @public
    def m(self, s1: Sig, s2: Sig, p1: PubKey, p2: PubKey, p3: PubKey, p4: PubKey, x: Bigint):
        k = [p1, p2]
        if x > 5:
            k = [p3, p4]
        assert_(check_multi_sig([s1, s2], k))
`,
  rb: `require 'runar'

class K < Runar::SmartContract
  def initialize
    super()
  end

  runar_public s1: Sig, s2: Sig, p1: PubKey, p2: PubKey, p3: PubKey, p4: PubKey, x: Bigint
  def m(s1, s2, p1, p2, p3, p4, x)
    k = [p1, p2]
    if x > 5
      k = [p3, p4]
    end
    assert check_multi_sig([s1, s2], k)
  end
end
`,
  move: `module K {
    use runar::types::{PubKey, Sig};
    use runar::crypto::{check_multi_sig};

    struct K {}

    public fun m(contract: &K, s1: Sig, s2: Sig, p1: PubKey, p2: PubKey, p3: PubKey, p4: PubKey, x: bigint) {
        let mut k = [p1, p2];
        if (x > 5) {
            k = [p3, p4];
        };
        assert!(check_multi_sig([s1, s2], k), 0);
    }
}
`,
  zig: `const runar = @import("runar");

pub const K = struct {
    pub const Contract = runar.SmartContract;

    pub fn init() K {
        return .{};
    }

    pub fn m(self: *const K, s1: runar.Sig, s2: runar.Sig, p1: runar.PubKey, p2: runar.PubKey, p3: runar.PubKey, p4: runar.PubKey, x: i64) void {
        var k = [_]runar.PubKey{ p1, p2 };
        if (x > 5) {
            k = [_]runar.PubKey{ p3, p4 };
        }
        runar.assert(runar.checkMultiSig(&.{ s1, s2 }, k));
    }
};
`,
};

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

const KEYS = ['alice', 'bob', 'charlie', 'dave'].map((n) => testKey(n));
const SCOPE = 0x41; // SIGHASH_ALL | SIGHASH_FORKID
const push = (hex: string) => (hex.length / 2).toString(16).padStart(2, '0') + hex;

/** Signs `digest` (hex) as it is, without hashing it again. */
const sign = (digest: string, privKey: string): string => {
  const s = ECDSA.sign(new BigNumber(digest, 16), PrivateKey.fromHex(privKey), true);
  return Buffer.from(new TransactionSignature(s.r, s.s, SCOPE).toChecksigFormat()).toString('hex');
};

/** Whether `script` accepts each unlocking script built from the four owners' signatures. */
function accepts(script: string, unlocking: (sigs: string[]) => string[]): boolean[] {
  const lockingScript = LockingScript.fromHex(script);
  const tx = { ...CONSENSUS_SPEND_CONTEXT, otherInputs: [], outputs: [] };
  const preimage = TransactionSignature.formatBytes({ ...tx, subscript: lockingScript, scope: SCOPE });
  const digest = Buffer.from(Hash.hash256(Array.from(preimage))).toString('hex');
  const sigs = KEYS.map((k) => sign(digest, k.privKey));
  return unlocking(sigs).map((hex) => {
    try {
      return newConsensusSpend({ ...tx, lockingScript, unlockingScript: UnlockingScript.fromHex(hex) }).validate();
    } catch (e) {
      // Only a failed script is a rejection; anything else is a broken test.
      if (!(e instanceof Error && e.message.startsWith('Script evaluation error:'))) throw e;
      return false;
    }
  });
}

/** The ordered signer pairs `script` accepts for `m(s1, s2, p1, p2, p3, p4, x)`. */
function signers(script: string, x: bigint): number[] {
  const args = KEYS.map((k) => push(k.pubKey)).join('') + (0x50 + Number(x)).toString(16);
  const pairs = [1, 2, 3, 4].flatMap((a) => [1, 2, 3, 4].map((b) => a * 10 + b));
  const verdicts = accepts(script, (sigs) =>
    pairs.map((p) => push(sigs[Math.floor(p / 10) - 1]!) + push(sigs[(p % 10) - 1]!) + args));
  return pairs.filter((_, i) => verdicts[i]);
}

const reference = (src: string, fileName: string, fold: boolean): string => {
  const r = compile(src, { fileName, disableConstantFolding: !fold });
  if (!r.artifact) throw new Error(r.diagnostics.map((d) => d.message).join('; '));
  return r.artifact.script;
};

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'multisig-array-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(file: string, content: string): string {
  const sub = join(dir, `c${n++}`);
  mkdirSync(sub);
  const p = join(sub, file);
  writeFileSync(p, content);
  return p;
}

const unfolded = (t: Tier): Tier => ({ ...t, argsFor: (p) => [...t.argsFor(p), '--disable-constant-folding'] });

describe('checkMultiSig reads an array local as the source has it', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TIERS.find((t) => t.id === 'ts')).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) {
      expect(TIERS.length).toBe(7);
      expect(IR_TIERS.length).toBe(7);
    }
  });

  for (const r of ROWS) {
    describe(r.id, () => {
      const src = source(r.id, r.body, r.members);

      for (const fold of [false, true]) {
        it(`accepts exactly the signers the source names (fold ${fold ? 'ON' : 'OFF'})`, () => {
          const script = reference(src, `${r.id}.runar.ts`, fold);
          for (const x of [1n, 2n, 6n, 9n]) {
            expect(signers(script, x), `x = ${x}`).toEqual(r.want(x));
          }
        }, 120_000);
      }

      for (const tier of TIERS) {
        it(`${tier.id} emits the reference script`, () => {
          const file = write(`${r.id}.runar.ts`, src);
          expect(compileHex(tier, file)).toBe(reference(src, `${r.id}.runar.ts`, true));
          if (tier.id !== 'ts') {
            expect(compileHex(unfolded(tier), file)).toBe(reference(src, `${r.id}.runar.ts`, false));
          }
        }, 240_000);
      }
    });
  }

  for (const [ext, src] of Object.entries(SURFACES)) {
    describe(`.runar.${ext}`, () => {
      for (const tier of TIERS) {
        it(`${tier.id} emits the script of the .runar.ts row`, () => {
          const row = ROWS[0]!;
          expect(compileHex(tier, write(`K.runar.${ext}`, src))).toBe(
            reference(source(row.id, row.body), `${row.id}.runar.ts`, true),
          );
        }, 240_000);
      }
    });
  }
});

describe('the scripts emitted before the fix', () => {
  it('accepted the wrong signers', () => {
    // k = [p3, p4] for x > 5, but p1 and p2 could spend.
    expect(signers(BEFORE.IfReassign!, 9n)).toEqual([12]);
    // k holds the old q (p1), but p3 could spend.
    expect(signers(BEFORE.ElemMutate!, 9n)).toEqual([32]);
    // s = [s2, s1] for x > 5, but the unswapped order was checked.
    expect(signers(BEFORE.SigIf!, 9n)).toEqual([12]);
    // k = [p3, p2], but p4 could spend instead of p3. Refused now.
    expect(signers(BEFORE.EmptyStart!, 9n)).toEqual([42]);
    // keys [p1, p2], but the first one was p2.
    expect(signers(BEFORE.ScopeLeakScalar!, 9n)).toEqual([22]);
  }, 120_000);

  it('accepted the owners of another array of a helper than the one it returned', () => {
    // What Go, Python and Ruby emitted for `const k = this.mk(x);
    // assert(checkMultiSig([s1], k));` with the keys p1..p4 as properties and
    //   private mk(n: bigint): FixedArray<PubKey, 2> { const u = [this.p3, this.p4]; return [this.p1, this.p2]; }
    // The four leading pushes are the slots of p3, p4, p1 and p2.
    const slots = [2, 3, 0, 1].map((i) => push(KEYS[i]!.pubKey)).join('');
    const script = `${slots}557a007c51567a567a52ae777777`;
    expect(accepts(script, (sigs) => sigs.map((s) => `${push(s)}59`))).toEqual([false, false, true, true]);
  }, 120_000);

  for (const row of ROWS.filter((r) => r.id in BEFORE)) {
    const { id } = row;
    it(`${id} compiles to another script now`, () => {
      expect(reference(source(id, row.body), `${id}.runar.ts`, false)).not.toBe(BEFORE[id]);
    });
  }
});

describe('shapes that are refused', () => {
  for (const r of REFUSED) {
    describe(r.id, () => {
      for (const tier of TIERS) {
        it(`${tier.id} refuses it`, () => {
          const { verdict, diag } = judge(tier, write(`${r.id}.runar.ts`, source(r.id, r.body, r.members)));
          expect(verdict).toBe('rejected');
          if (r.message) expect(flat(diag)).toContain(r.message);
        }, 240_000);
      }
    });
  }
});

/**
 * `--ir` skips pass 4, so a file written by an older compiler still carries the
 * old form. Pass 5 must not guess: it refuses the read.
 */
describe('an ANF file in which the array changed before it is read', () => {
  const bind = (name: string, value: Record<string, unknown>) => ({ name, value });
  const param = (name: string, p: string) => bind(name, { kind: 'load_param', name: p });
  const ref = (name: string, to: string) => bind(name, { kind: 'load_const', value: `@ref:${to}` });
  const array = (name: string, ...elements: string[]) => bind(name, { kind: 'array_literal', elements });

  const anf = (between: unknown[]) =>
    JSON.stringify({
      contractName: 'Old',
      parentClass: 'SmartContract',
      properties: [],
      methods: [
        { name: 'constructor', isPublic: false, params: [], body: [bind('t0', { kind: 'call', func: 'super', args: [] })] },
        {
          name: 'm',
          isPublic: true,
          params: [
            { name: 's1', type: 'Sig' },
            { name: 's2', type: 'Sig' },
            { name: 'p1', type: 'PubKey' },
            { name: 'p2', type: 'PubKey' },
            { name: 'p3', type: 'PubKey' },
            { name: 'x', type: 'bigint' },
          ],
          body: [
            param('t0', 'p1'),
            ref('q', 't0'),
            param('t1', 'p2'),
            array('t2', 'q', 't1'),
            ref('k', 't2'),
            param('t3', 'p3'),
            param('t4', 'x'),
            bind('t5', { kind: 'load_const', value: 5 }),
            bind('t6', { kind: 'bin_op', op: '>', left: 't4', right: 't5' }),
            ...between,
            param('t20', 's1'),
            param('t21', 's2'),
            array('t22', 't20', 't21'),
            bind('t23', { kind: 'call', func: 'checkMultiSig', args: ['t22', 'k'] }),
            bind('t24', { kind: 'assert', value: 't23' }),
          ],
        },
      ],
    });
  const branch = (then: unknown[]) => bind('t12', { kind: 'if', cond: 't6', then, else: [] });

  const cases = {
    'the array is rebound in an arm': [branch([array('t7', 't3', 't1'), ref('k', 't7')])],
    'an element is rebound': [bind('t7', { kind: 'assert', value: 't6' }), ref('q', 't3')],
  };

  for (const tier of IR_TIERS) {
    it(`${tier.id} compiles the file without the change`, () => {
      const file = write('old.json', anf([bind('t7', { kind: 'assert', value: 't6' })]));
      expect(judge(tier, file).verdict).toBe('accepted');
    }, 240_000);

    for (const [name, between] of Object.entries(cases)) {
      it(`${tier.id} refuses it: ${name}`, () => {
        const { verdict, diag } = judge(tier, write('old.json', anf(between)));
        expect(verdict, diag).toBe('rejected');
      }, 240_000);
    }
  }
});

describe('in a stateful contract', () => {
  // The sdk-output vector `branch-array-keys` pins the script of this contract.
  const SRC = readFileSync(join(__dirname, '../sdk-output/contracts/BranchArrayKeys.runar.ts'), 'utf8');

  /** Deploy, call `m(s1, s2, x)` signed by the owners of keys a and b, and return the verdict. */
  async function spend(x: bigint, a: number, b: number): Promise<string> {
    const { artifact } = compile(SRC, { fileName: 'BranchArrayKeys.runar.ts', disableConstantFolding: true });
    const funder = testKey('alice');
    const signer = new LocalSigner(funder.privKey);
    const provider = new MockProvider();
    provider.addUtxo(await signer.getAddress(), {
      txid: funder.privKey.slice(0, 64),
      outputIndex: 0,
      satoshis: 500_000,
      script: buildP2PKHScript(funder.pubKey),
    });
    const contract = new RunarContract(artifact!, KEYS.map((k) => k.pubKey));
    contract.connect(provider, signer);
    await contract.deploy({ satoshis: 10_000 });
    const prepared = await contract.prepareCall('m', [null, null, x]);
    try {
      // MockProvider runs every broadcast through Spend and throws on a rejection.
      await contract.finalizeCall(prepared, {
        0: sign(prepared.sighash, KEYS[a - 1]!.privKey),
        1: sign(prepared.sighash, KEYS[b - 1]!.privKey),
      });
      return 'accepted';
    } catch (e) {
      return e instanceof Error ? e.message : String(e);
    }
  }

  it('the branch decides who can spend', async () => {
    expect(await spend(9n, 3, 4)).toBe('accepted');
    expect(await spend(1n, 1, 2)).toBe('accepted');
    expect(await spend(9n, 1, 2)).toMatch(/Script evaluation error/);
    expect(await spend(1n, 3, 4)).toMatch(/Script evaluation error/);
  }, 120_000);

  for (const tier of TIERS) {
    it(`${tier.id} emits the reference script`, () => {
      expect(compileHex(tier, write('BranchArrayKeys.runar.ts', SRC))).toBe(reference(SRC, 'BranchArrayKeys.runar.ts', true));
    }, 240_000);
  }
});
