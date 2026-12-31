/**
 * F-0625: the ANF interpreter evaluated `extractSigHashType` to undefined,
 * which a comparison read as 0. In strict mode a correct
 * `assert(extractSigHashType(this.txPreimage) === 65n)` was rejected and a
 * wrong `=== 0n` passed.
 *
 * Proves, on compiled contracts: strict mode answers the mode the method
 * declares (0x41 by default, 0x43 under `@sighash SINGLE|FORKID`), in the
 * method body and in a private helper, and refuses every other value; the
 * lenient walk stores the same number in state; a method with no compiler
 * prologue, whose mode the interpreter cannot know, is refused in strict mode.
 * Does not prove: anything on chain. The mode is what the prologue demands of
 * the preimage, not a value read from a transaction.
 */
import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import type { ANFProgram } from 'runar-ir-schema';
import { AssertionFailureError, computeNewState, executeStrict } from '../anf-interpreter.js';

function anfOf(source: string): ANFProgram {
  const { anf, success, diagnostics } = compile(source, { fileName: 'M.runar.ts' });
  if (!success || !anf) throw new Error(diagnostics.map((d) => d.message).join('; '));
  return anf as unknown as ANFProgram;
}

const stateful = (directive: string, body: string) => anfOf(`
import { StatefulSmartContract, assert, extractSigHashType } from 'runar-lang';
export class M extends StatefulSmartContract {
  n: bigint;
  constructor(n: bigint) { super(n); this.n = n; }
  ${directive}
  public go(want: bigint) { ${body} }
  private mode(): bigint { return extractSigHashType(this.txPreimage); }
}`);

const INLINE = 'assert(extractSigHashType(this.txPreimage) === want); this.n = this.n + 1n;';
const HELPER = 'assert(this.mode() === want); this.n = this.n + 1n;';

describe('F-0625: extractSigHashType off chain', () => {
  for (const [label, directive, mode] of [
    ['default mode', '', 0x41n],
    ['SINGLE|FORKID', '/** @sighash SINGLE|FORKID */', 0x43n],
  ] as const) {
    for (const [where, body] of [['in the method', INLINE], ['in a private helper', HELPER]] as const) {
      it(`${label}, ${where}: strict accepts ${mode} and refuses other values`, () => {
        const anf = stateful(directive, body);
        expect(executeStrict(anf, 'go', { n: 1n }, { want: mode }).state.n).toBe(2n);
        for (const want of [0n, 1n, mode === 0x41n ? 0x43n : 0x41n]) {
          expect(() => executeStrict(anf, 'go', { n: 1n }, { want })).toThrow(AssertionFailureError);
        }
      });
    }
  }

  it('the lenient walk stores the mode in state', () => {
    const anf = stateful('', 'assert(want === want); this.n = extractSigHashType(this.txPreimage);');
    expect(computeNewState(anf, 'go', { n: 1n }, { want: 0n }).n).toBe(0x41n);
  });

  it('a stateless method is refused in strict mode', () => {
    const anf = anfOf(`
import { SmartContract, assert, checkPreimage, extractSigHashType } from 'runar-lang';
import type { SigHashPreimage } from 'runar-lang';
export class M extends SmartContract {
  constructor() { super(); }
  public go(pre: SigHashPreimage) {
    assert(checkPreimage(pre));
    assert(extractSigHashType(pre) === 65n);
  }
}`);
    expect(() => executeStrict(anf, 'go', {}, { pre: '00' })).toThrow(/extractSigHashType.*cannot/);
  });
});
