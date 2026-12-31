/**
 * F-0995: a leg that could not run a case is not a leg that rejected it. The
 * differential, tri-modal and fold oracles must report such a case as
 * inconclusive, never as reject/reject agreement.
 */
import { describe, expect, it } from 'vitest';
import { runDifferentialExecution, runTriModalExecution, runFoldEquivalence } from '../oracle/index.js';

// `checkMultiSig` needs an array literal, which the interpreter does not model.
const MULTISIG = `import { SmartContract, assert, checkMultiSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';
class M extends SmartContract {
  readonly pk: PubKey;
  constructor(pk: PubKey) { super(pk); this.pk = pk; }
  public unlock(sig: Sig) {
    assert(checkMultiSig([sig], [this.pk]));
  }
}
`;
const PLAIN = `import { SmartContract, assert } from 'runar-lang';
class P extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public unlock(x: bigint) { assert(x === this.k); }
}
`;
const multisig = {
  source: MULTISIG,
  fileName: 'M.runar.ts',
  method: 'unlock',
  constructorArgs: { pk: '02' + '11'.repeat(32) },
};
const plain = { source: PLAIN, fileName: 'P.runar.ts', method: 'unlock', constructorArgs: { k: 5n } };

describe('oracle verdicts for a case a leg cannot run', () => {
  it('differential: not agreement, and says why', () => {
    const r = runDifferentialExecution({ ...multisig, args: [new Uint8Array(0)] });
    expect(r.agrees).toBe(false);
    expect(r.inconclusive).toMatch(/interpreter could not run the case/);
  });

  it('tri-modal: not agreement', () => {
    const r = runTriModalExecution({ ...multisig, args: [new Uint8Array(0)] });
    expect(r.agrees).toBe(false);
    expect(r.inconclusive).toBeDefined();
  });

  it('fold equivalence: reported as a divergence', () => {
    const r = runFoldEquivalence({ ...multisig, witnesses: [[new Uint8Array(0)]] });
    expect(r.equivalent).toBe(false);
    expect(r.divergences[0]!.reason).toMatch(/inconclusive/);
  });

  it('an interpreter RangeError is a fault, not a rejection', () => {
    const source = PLAIN.replace('assert(x === this.k)', 'assert((this.k << x) === 0n)');
    const r = runTriModalExecution({ ...plain, source, args: [2n ** 70n] });
    expect(r.agrees).toBe(false);
    expect(r.inconclusive).toBeDefined();
  });

  it('a failed assert on both legs is still agreement', () => {
    const r = runDifferentialExecution({ ...plain, args: [6n] });
    expect(r).toMatchObject({ interpreterAccepted: false, vmAccepted: false, agrees: true });
    expect(r.inconclusive).toBeUndefined();
  });

  it('refuses an empty witness list', () => {
    expect(() => runFoldEquivalence({ ...plain, witnesses: [] })).toThrow(/no witnesses/);
  });
});
