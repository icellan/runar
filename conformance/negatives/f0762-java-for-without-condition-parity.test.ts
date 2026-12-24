import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0762 (CX-BUG-156) — a .runar.java `for` loop without a condition is
// refused by every tier, and by the Java tier with a located diagnostic
// instead of a null dereference.
//
// Java allows `for (init; ; update)`. Measured at HEAD 7528822c0 on
// `for (BigInteger i = BigInteger.ZERO; ; i = i + 1) { assertThat(a > i); }`:
// every tier refused it, but the Java tier did so by handing javac's null
// condition to its expression converter, which threw
//   Cannot invoke "com.sun.source.tree.ExpressionTree.getKind()" because "e" is null
// TS, Rust and Ruby refuse at the missing condition, Go and Python at
// validation (the loop bound is not a compile-time comparison), Zig at
// validation. The six other tiers have no shared sentence for this, so only
// the Java tier's text is pinned:
//   <file>:<line>:<col>: for-loop must have a condition
//
// What this proves, per tier, fold ON and fold OFF: the loop is refused by
// all seven; the Java tier's refusal carries that sentence and no null
// dereference; the control (the same loop with the condition `i < 3`)
// compiles to one hex in all seven, so the refusal is about the missing
// condition. What it does NOT prove: a shared sentence across tiers; the
// other eight formats.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0762-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'Probe.runar.java');
  writeFileSync(path, text);
  return path;
}

const java = (cond: string) => `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;

class Probe extends SmartContract {
    @Public
    void unlock(BigInteger a) {
        for (BigInteger i = BigInteger.ZERO; ${cond}; i = i + 1) { assertThat(a > i); }
        assertThat(a > 0);
    }
}
`;

describe('F-0762: a .runar.java for loop without a condition is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('refused: for (BigInteger i = BigInteger.ZERO; ; i = i + 1)', () => {
    const path = write(java(''));
    const got: Record<string, string> = {};
    const expected: Record<string, string> = {};
    for (const tier of TIERS) {
      for (const off of [false, true]) {
        const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
        expected[key] = 'rejected';
        const t = off ? foldOff(tier) : tier;
        const r = judge(t, path);
        const javaOk =
          tier.id !== 'java' ||
          (r.diag.includes('Probe.runar.java:9:8: for-loop must have a condition') && !r.diag.includes('Cannot invoke'));
        got[key] =
          r.verdict === 'rejected'
            ? javaOk
              ? 'rejected'
              : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
            : `ACCEPTED: ${compileHex(t, path)}`;
      }
    }
    expect(got).toEqual(expected);
  }, 900_000);

  it('control compiles to one hex in all seven tiers: the condition i < 3', () => {
    const path = write(java('i < 3'));
    for (const off of [false, true]) {
      const got: Record<string, string> = {};
      let want = '';
      for (const tier of TIERS) {
        const t = off ? foldOff(tier) : tier;
        const hex = compileHex(t, path);
        if (want === '') want = hex;
        got[tier.id] = hex === want ? 'same' : `differs: ${hex}`;
      }
      expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
    }
  }, 900_000);
});
