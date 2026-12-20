/**
 * F-1208 (CX-DOC-038): the FunctionPatterns `normalize` and its `roundDown`
 * helper were documented as rounding "down" to a multiple of `step`. The helper
 * subtracts `safemod(value, step)`, and Script's modulo takes the dividend's
 * sign, so a negative value is rounded UP, toward zero: -40 with bounds
 * [-100, 100] and step 16 becomes -32, not -48. The Zig vector file
 * (examples/zig/function-patterns/onchain-vectors.json) already pins -32.
 *
 * Proves: (1) executed on the interpreter against the real TypeScript source,
 * normalize(-100, 100, 16) on balance -40 gives -32, and positive values still
 * round down (7777 with step 1000 gives 7000); (2) the TS, Go, Java, Python,
 * Rust and Zig sources describe the helper and `normalize` as rounding toward
 * zero for a positive step, with the -40 / -32 example, and none of them says
 * "rounds down" / "Round down" any more.
 * Does not prove: the on-chain result (the Zig vector file carries that pin and
 * is not run here), behaviour for a step of zero (it aborts) or a negative
 * step, or that no emitted byte moved (comment edits keep every code line where
 * it was; IR, hex and source map are compared before and after outside this
 * test). The Zig vector file is JSON and cannot carry prose, so it is not
 * edited; the Zig source gets the note instead.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract, ALICE, signTestMessage } from 'runar-testing';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

/** Strip comment leaders and collapse whitespace so wording matches however a format wraps it. */
function normalize(src: string): string {
  return src
    .split('\n')
    .map((l) => l.replace(/^\s*(\/\/\/?|\/\*\*|\/\*|\*\/|\*|#)\s?/, ''))
    .join(' ')
    .replace(/\s+/g, ' ');
}

const TS = 'examples/ts/function-patterns/FunctionPatterns.runar.ts';
const FILES = [
  TS,
  'examples/go/function-patterns/FunctionPatterns.runar.go',
  'examples/java/src/main/java/runar/examples/function-patterns/FunctionPatterns.runar.java',
  'examples/python/function-patterns/FunctionPatterns.runar.py',
  'examples/rust/function-patterns/FunctionPatterns.runar.rs',
  'examples/zig/function-patterns/FunctionPatterns.runar.zig',
];
const NO_HELPER_PROSE = ['examples/zig/function-patterns/FunctionPatterns.runar.zig'];

describe('F-1208: normalize on a negative balance rounds toward zero (executed)', () => {
  const make = (balance: bigint) =>
    TestContract.fromSource(read(TS), { owner: ALICE.pubKey, balance });
  const sig = signTestMessage(ALICE.privKey);

  it('-40 with bounds [-100, 100] and step 16 gives -32, not -48', () => {
    const c = make(-40n);
    const r = c.call('normalize', { sig, lo: -100n, hi: 100n, step: 16n });
    expect(r.success).toBe(true);
    expect(c.state.balance).toBe(-32n);
  });

  // Review round 2: every number in the helper comment is executed. 7777 gives 7000 only at
  // step 1000; at step 16 it gives 7776.
  it('7777 gives 7000 at step 1000 and 7776 at step 16', () => {
    for (const [step, want] of [[1000n, 7000n], [16n, 7776n]] as const) {
      const c = make(7777n);
      c.call('normalize', { sig, lo: 0n, hi: 10000n, step });
      expect(c.state.balance, `step ${step}`).toBe(want);
    }
  });

  it('a positive balance still rounds down: 7777 with step 1000 gives 7000', () => {
    const c = make(7777n);
    c.call('normalize', { sig, lo: 0n, hi: 10000n, step: 1000n });
    expect(c.state.balance).toBe(7000n);
  });
});

describe('F-1208: the sources describe rounding toward zero with the signed example', () => {
  for (const file of FILES) {
    describe(file, () => {
      const text = normalize(read(file));

      it('does not say rounds down', () => {
        expect(text).not.toMatch(/rounds? down/i);
      });

      it('describes normalize as rounding toward zero, with the -40 example', () => {
        expect(text).toMatch(
          /rounds it toward zero to a multiple of a positive step: -40, \[-100, 100\], step 16 gives -32/,
        );
      });

      if (!NO_HELPER_PROSE.includes(file)) {
        it('describes the helper the same way', () => {
          expect(text).toMatch(
            /[Rr]ound(s a value)? toward zero to a multiple of a positive step: 7777 gives 7000 \(step 1000\), -40 gives -32 \(step 16\)/,
          );
        });
      }
    });
  }
});
