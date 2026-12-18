import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0764 (CX-BUG-158) — in .runar.java, `new BigInteger(str, radix)` folds
// only when the radix is an integer literal, and only in its one- and
// two-argument forms.
//
// The Java tier's fold started from radix 10 and replaced it only when the
// second argument was a numeric literal. Measured at HEAD 7528822c0 with
// `assertThat(r == new BigInteger(<args>))`:
//   R1 ("12", r), a variable radix: Java folded it as decimal 12 and compiled
//      `5c9d00ac`; the other six refused it at parse;
//   R2 ("12", (16)), a parenthesised radix: Java folded it as decimal 12
//      (`5c9d00ac`) where java.math.BigInteger gives 18; the other six
//      refused it;
//   R3 ("12", 16, 3), a third argument: Java ignored it and compiled
//      `01129d00ac`; the other six refused it.
// The Java tier also narrowed the radix through intValue(), so
// ("12", 4294967312L) folded with radix 16; that row needs the F-0757 fixes
// in the other tiers and is pinned by
// f0757-java-biginteger-radix-range-parity.test.ts.
//
// The rule (the hand-written tiers' grammar): the radix is an integer
// literal. The Java tier now refuses any other second argument, and a third
// argument, with `cannot parse ...`.
//
// What this proves, per tier, fold ON and fold OFF: R1, R2 and R3 are
// refused by all seven, the Java tier's text starting `cannot parse`; the
// controls ("ff", 16) = 255 and ("12", 16L) = 18 compile to the pinned hex in
// all seven. What it does NOT prove: radix range (F-0757); the other eight
// formats.
//
// Locally the Zig control rows fail on the stale binary, which predates the
// F-0190 radix fix (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0764-'));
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

const java = (args: string) => `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;

class Probe extends SmartContract {
    @Public
    void unlock(BigInteger r) { assertThat(r == new BigInteger(${args})); }
}
`;

const BAD = [
  { name: 'R1: ("12", r) variable radix', args: '"12", r' },
  { name: 'R2: ("12", (16)) parenthesised radix', args: '"12", (16)' },
  { name: 'R3: ("12", 16, 3) third argument', args: '"12", 16, 3' },
];

describe('F-0764: new BigInteger(str, radix) folds only with an integer-literal radix in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(java(c.args));
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          got[key] =
            r.verdict === 'rejected'
              ? tier.id !== 'java' || r.diag.includes('cannot parse `new BigInteger(')
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  const CONTROLS = [
    { name: '("ff", 16) is 255', args: '"ff", 16', hex: '02ff009c' },
    { name: '("12", 16L) is 18', args: '"12", 16L', hex: '01129c' },
  ];
  for (const c of CONTROLS) {
    it(`control compiles to ${c.hex} in all seven tiers: ${c.name}`, () => {
      const path = write(java(c.args));
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const hex = compileHex(t, path);
          got[tier.id] = hex === c.hex ? 'same' : `differs: ${hex}`;
        }
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      }
    }, 900_000);
  }
});
