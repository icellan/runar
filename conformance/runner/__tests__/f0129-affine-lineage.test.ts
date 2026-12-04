import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { buildSourceTiers, compileHex, judge } from '../../negatives/tier-harness.js';
import { isCiEnv } from '../../env.js';

// ---------------------------------------------------------------------------
// F-0129 (AG-BUG-020): a Sig / SigHashPreimage may be consumed at most once,
// also when it reaches the consuming call through an array literal, an
// upcast to ByteString, `toByteString(..)` or a ternary
// ---------------------------------------------------------------------------
//
// Every tier's affine checker only looked at a consuming argument that WAS
// an identifier or `this.x` of affine type. So all seven compiled:
//
//   - `checkMultiSig([sig, sig], ..)`           (array-literal elements)
//   - `checkMultiSig([sig], ..); checkSig(sig, ..)`
//   - `const sigs = [sig, sig]; checkMultiSig(sigs, ..)`
//   - `const b: ByteString = sig; checkSig(b, ..); checkSig(b, ..)`
//     (the alias was recorded only for an affine-typed local)
//   - `checkSig(toByteString(sig), ..); checkSig(sig, ..)`
//   - `checkSig(c ? sig : sig, ..); checkSig(sig, ..)`
//   - `const s: Sig = c ? sig : sig2; checkSig(s, ..); checkSig(sig2, ..)`
//
// Each now resolves to the affine origins it carries (array elements
// concatenated, a ternary's arms merged -- one arm runs --, toByteString as an
// identity cast, a local bound to any of these as an alias) and every origin
// is consumed. Separately, Zig never typechecked a non-array-literal
// checkMultiSig argument (`checkMultiSig(sig, this.pk1)` reached stack
// lowering and failed there with InvalidBuiltin); it now refuses it in the
// type checker with the peers' diagnostic.
//
// What this proves: every available tier's real `source -> hex` CLI refuses
// each bypass form with the affine diagnostic, refuses a scalar checkMultiSig
// argument with the `expected 'Sig[]'` type diagnostic, and still accepts the
// controls (one consumption per if/else arm, a ternary consumed once, distinct
// Sigs in one array, an upcast alias that is never consumed) with the bytes
// pinned from the pre-fix go binary -- so the rule moved no valid contract.
// Rust's lattice additionally refuses ByteString -> Sig (F-0975, separate);
// it must still print the affine diagnostic, which it does.
//
// Aliases follow lexical scope (F-0129 review): a same-named local in a
// sibling arm or after a block does not inherit an alias recorded inside it,
// and an enclosing alias is honoured again after an inner shadow. A ternary
// over an alias does not grow that alias.
//
// What it does NOT prove: lineage through ASSIGNMENT (`b = sig` after
// declaration), through a helper method whose parameter is declared
// ByteString, through a helper that returns its Sig parameter
// (`this.id(sig)`), or through byte-copying builtins (`cat(sig, '')`) -- none
// is tracked, and none is asserted here. Nor the eight non-TS surfaces: the
// change is in the type checker, after every parser has produced the AST.

const TIERS = buildSourceTiers();
const available = TIERS.filter((t) => t.cmd !== null);
const DIR = mkdtempSync(join(tmpdir(), 'f0129-affine-lineage-'));

function contract(name: string, params: string, body: string): string {
  return `import { SmartContract, assert, checkSig, checkMultiSig, toByteString, len, PubKey, Sig, ByteString } from 'runar-lang';

class ${name} extends SmartContract {
  readonly pk1: PubKey;
  readonly pk2: PubKey;

  constructor(pk1: PubKey, pk2: PubKey) {
    super(pk1, pk2);
    this.pk1 = pk1;
    this.pk2 = pk2;
  }

  public unlock(sig: Sig${params}) {
${body}
  }
}
`;
}

const AFFINE = /affine value '[^']+' has already been consumed/;

const REFUSE: Record<string, string> = {
  MsArrDup: contract('MsArrDup', '', `    assert(checkMultiSig([sig, sig], [this.pk1, this.pk2]));`),
  MsArrThenSig: contract('MsArrThenSig', '', `    assert(checkMultiSig([sig], [this.pk1]));
    assert(checkSig(sig, this.pk2));`),
  SigThenMsArr: contract('SigThenMsArr', '', `    assert(checkSig(sig, this.pk2));
    assert(checkMultiSig([sig], [this.pk1]));`),
  ArrLocalDup: contract('ArrLocalDup', '', `    const sigs = [sig, sig];
    assert(checkMultiSig(sigs, [this.pk1, this.pk2]));`),
  ArrLocalThenSig: contract('ArrLocalThenSig', '', `    const sigs = [sig];
    assert(checkMultiSig(sigs, [this.pk1]));
    assert(checkSig(sig, this.pk2));`),
  UpcastAlias: contract('UpcastAlias', '', `    const b: ByteString = sig;
    assert(checkSig(b, this.pk1));
    assert(checkSig(b, this.pk2));`),
  UpcastAliasThenSig: contract('UpcastAliasThenSig', '', `    const b: ByteString = sig;
    assert(checkSig(b, this.pk1));
    assert(checkSig(sig, this.pk2));`),
  ToByteStringThenSig: contract('ToByteStringThenSig', '', `    assert(checkSig(toByteString(sig), this.pk1));
    assert(checkSig(sig, this.pk2));`),
  ToByteStringTwice: contract('ToByteStringTwice', '', `    assert(checkSig(toByteString(sig), this.pk1));
    assert(checkSig(toByteString(sig), this.pk2));`),
  TernaryThenSig: contract('TernaryThenSig', ', c: boolean', `    assert(checkSig(c ? sig : sig, this.pk1));
    assert(checkSig(sig, this.pk2));`),
  TernaryTwice: contract('TernaryTwice', ', c: boolean', `    assert(checkSig(c ? sig : sig, this.pk1));
    assert(checkSig(c ? sig : sig, this.pk2));`),
  TernaryLocal: contract('TernaryLocal', ', sig2: Sig, c: boolean', `    const s: Sig = c ? sig : sig2;
    assert(checkSig(s, this.pk1));
    assert(checkSig(sig2, this.pk2));`),
  // Aliases follow lexical scope: an inner block's same-named local shadows
  // the outer alias only inside that block (the outer alias is honoured again
  // after it), and an inner alias is tracked inside its block.
  OuterAliasAfterInnerShadow: contract('OuterAliasAfterInnerShadow', ', other: ByteString, c: boolean', `    const b: ByteString = sig;
    if (c) {
      const b: ByteString = other;
      assert(len(b) > 0n);
    }
    assert(checkSig(b, this.pk1));
    assert(checkSig(sig, this.pk2));`),
  OuterAliasAfterLoopShadow: contract('OuterAliasAfterLoopShadow', ', other: ByteString', `    const b: ByteString = sig;
    for (let i = 0n; i < 1n; i++) {
      const b: ByteString = other;
      assert(len(b) > 0n);
    }
    assert(checkSig(b, this.pk1));
    assert(checkSig(sig, this.pk2));`),
  InnerShadowAlias: contract('InnerShadowAlias', ', sig2: Sig, c: boolean', `    const b: ByteString = sig;
    if (c) {
      const b: ByteString = sig2;
      assert(checkSig(b, this.pk1));
      assert(checkSig(sig2, this.pk2));
    }
    assert(len(b) > 0n);`),
  // DELIBERATE, CONSERVATIVE refusal -- not a bug. A ternary carries every
  // Sig either arm can yield, so the two calls below are seen as consuming
  // both Sigs twice. Each Sig is in fact used once per path here, but two
  // DIFFERENT conditions could select the same Sig twice, and telling those
  // apart needs a path-sensitive rule this checker does not have (dispatcher
  // decision, F-0129 review). Documented in spec/type-system.md §4.3.
  TernaryCrossedConservative: contract('TernaryCrossedConservative', ', sig2: Sig, c: boolean', `    assert(checkSig(c ? sig : sig2, this.pk1));
    assert(checkSig(c ? sig2 : sig, this.pk2));`),
};

const NOT_AN_ARRAY: Record<string, string> = {
  MultiSigScalarArg: contract('MultiSigScalarArg', '', `    assert(checkMultiSig(sig, this.pk1));`),
};

/** Bytes stamped from the pre-fix go binary (built before this change): the fix
 *  must not move any accepted contract. */
const ACCEPT: Record<string, { source: string; hex: string; rustLattice?: boolean }> = {
  CtlSig: { source: contract('CtlSig', '', `    assert(checkSig(sig, this.pk1));`), hex: '00ac' },
  CtlMultiSigDistinct: {
    source: contract('CtlMultiSigDistinct', ', sig2: Sig', `    assert(checkMultiSig([sig, sig2], [this.pk1, this.pk2]));`),
    hex: '000000547a547a52557a557a52ae',
  },
  CtlArrayLocalDistinct: {
    source: contract('CtlArrayLocalDistinct', ', sig2: Sig', `    const sigs = [sig, sig2];
    assert(checkMultiSig(sigs, [this.pk1, this.pk2]));`),
    hex: '000000547a547a52557a557a52ae',
  },
  CtlIfElse: {
    source: contract('CtlIfElse', ', c: boolean', `    if (c) {
      assert(checkSig(sig, this.pk1));
    } else {
      assert(checkSig(sig, this.pk2));
    }`),
    hex: '767600877c51879b696300ac6700ac68',
  },
  CtlIfElseMultiSig: {
    source: contract('CtlIfElseMultiSig', ', c: boolean', `    if (c) {
      assert(checkMultiSig([sig], [this.pk1]));
    } else {
      assert(checkSig(sig, this.pk2));
    }`),
    hex: '767600877c51879b696300007b51537a51ae6700ac68',
  },
  CtlTernaryDistinct: {
    source: contract('CtlTernaryDistinct', ', sig2: Sig, c: boolean', `    assert(checkSig(c ? sig : sig2, this.pk1));`),
    hex: '767600877c51879b69637c7767776800ac',
  },
  CtlTernarySameOnce: {
    source: contract('CtlTernarySameOnce', ', c: boolean', `    assert(checkSig(c ? sig : sig, this.pk1));`),
    hex: '767600877c51879b69636800ac',
  },
  CtlUpcastNotConsumed: {
    source: contract('CtlUpcastNotConsumed', '', `    const b: ByteString = sig;
    assert(len(b) > 0n);
    assert(checkSig(sig, this.pk1));`),
    hex: '76827700a06900ac',
  },
  // A ternary over an alias must not grow the alias it reads (TS once
  // returned the stored alias list by reference and the ternary pushed into
  // it, so `b` became [sig, sig2]).
  CtlTernaryOverAlias: {
    source: contract('CtlTernaryOverAlias', ', sig2: Sig, c: boolean', `    const b: Sig = sig;
    const t: Sig = c ? b : sig2;
    assert(len(t) > 0n);
    assert(checkSig(b, this.pk1));
    assert(checkSig(sig2, this.pk2));`),
    hex: '767600877c51879b697b7c6376677868827700a06900ad00ac',
  },
  // An alias declared in one arm must not reach a same-named local in the
  // sibling arm, or one declared after the if. `sig` is consumed once on
  // every path. rustLattice: Rust refuses ByteString -> Sig (F-0975) but must
  // not report an affine double use.
  CtlSiblingArmName: {
    source: contract('CtlSiblingArmName', ', other: ByteString, c: boolean', `    if (c) {
      const b: ByteString = sig;
      assert(len(b) > 0n);
    } else {
      const b: ByteString = other;
      assert(checkSig(b, this.pk1));
    }
    assert(checkSig(sig, this.pk2));`),
    hex: '767600877c51879b696378827700a069756700ad6800ac',
    rustLattice: true,
  },
  CtlArmAliasNotAfter: {
    source: contract('CtlArmAliasNotAfter', ', other: ByteString, c: boolean', `    if (c) {
      const b: ByteString = sig;
      assert(len(b) > 0n);
    }
    const b: ByteString = other;
    assert(checkSig(b, this.pk1));
    assert(checkSig(sig, this.pk2));`),
    hex: '767600877c51879b696378827700a0696800ad00ac',
    rustLattice: true,
  },
};

function write(name: string, source: string): string {
  const file = join(DIR, `${name}.runar.ts`);
  writeFileSync(file, source);
  return file;
}

describe('F-0129: affine Sig lineage through arrays, upcasts, toByteString and ternaries (all 7 tiers)', () => {
  it('every tier is built (strict in CI, ts + a peer locally)', () => {
    const missing = TIERS.filter((t) => t.cmd === null).map((t) => t.id);
    if (isCiEnv(process.env)) expect(missing).toEqual([]);
    expect(available.find((t) => t.id === 'ts')).toBeDefined();
    expect(available.length).toBeGreaterThanOrEqual(2);
  });

  for (const tier of available) {
    for (const [name, source] of Object.entries(REFUSE)) {
      it(`${tier.id} refuses ${name} as a second consumption`, () => {
        const { verdict, diag } = judge(tier, write(name, source));
        expect(verdict, `${tier.id} accepted ${name}`).toBe('rejected');
        expect(diag).toMatch(AFFINE);
      }, tier.timeoutMs);
    }

    for (const [name, source] of Object.entries(NOT_AN_ARRAY)) {
      it(`${tier.id} refuses ${name} in the type checker`, () => {
        const { verdict, diag } = judge(tier, write(name, source));
        expect(verdict, `${tier.id} accepted ${name}`).toBe('rejected');
        expect(diag).toMatch(/Argument 1 of checkMultiSig\(\): expected 'Sig\[\]', got 'Sig'/i);
      }, tier.timeoutMs);
    }

    for (const [name, { source, hex, rustLattice }] of Object.entries(ACCEPT)) {
      if (rustLattice && tier.id === 'rust') {
        it(`rust refuses ${name} only on its ByteString -> Sig lattice, not as a double use`, () => {
          const { verdict, diag } = judge(tier, write(name, source));
          expect(verdict).toBe('rejected');
          expect(diag).toMatch(/expected 'Sig', got 'ByteString'/);
          expect(diag).not.toMatch(AFFINE);
        }, tier.timeoutMs);
        continue;
      }
      it(`${tier.id} accepts ${name} with the pre-fix bytes`, () => {
        expect(compileHex(tier, write(name, source))).toBe(hex);
      }, tier.timeoutMs);
    }
  }
});
