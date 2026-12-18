import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0765 (CX-BUG-159) — the .runar.java `a.compareTo(b) <cmp> 0` fold
// recognises only an integer zero.
//
// The Java tier tested the literal with Number.longValue() == 0, which a
// fractional literal also satisfies. Measured at HEAD 7528822c0 on
// `assertThat(a.compareTo(b) > 0.5)`: Java folded it to `a > b` and compiled
// `a06900ac`; the other six refused it (TS with "floating-point literals are
// unsupported", the hand-written tiers at the `.` of the literal).
//
// The rule: the zero is an int or long literal equal to 0; anything else is
// not folded and reaches the floating-point refusal. The TS reference and the
// Java tier now share the text "floating-point literals are unsupported";
// the five other tiers refuse at parse with their own words.
//
// What this proves, per tier, fold ON and fold OFF: `> 0.5`, `> 0.0` and
// `0.5 <` (literal on the left) are refused by all seven, the TS and Java
// texts pinned; the controls `> 0` and `> 0L` compile to `a06900ac` in all
// seven. What it does NOT prove: the other eight formats.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0765-'));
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
    void unlock(BigInteger a, BigInteger b) { assertThat(${cond}); assertThat(a > 0); }
}
`;

const FLOAT = 'floating-point literals are unsupported';

describe('F-0765: the compareTo fold accepts only an integer zero in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const cond of ['a.compareTo(b) > 0.5', 'a.compareTo(b) > 0.0', '0.5 < a.compareTo(b)']) {
    it(`refused: ${cond}`, () => {
      const path = write(java(cond));
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          const pinned = tier.id === 'java' || tier.id === 'ts';
          got[key] =
            r.verdict === 'rejected'
              ? !pinned || r.diag.includes(FLOAT)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const cond of ['a.compareTo(b) > 0', 'a.compareTo(b) > 0L']) {
    it(`control compiles to one hex in all seven tiers: ${cond}`, () => {
      const path = write(java(cond));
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
  }
});
