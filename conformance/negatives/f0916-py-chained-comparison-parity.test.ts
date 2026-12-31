import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0916 — `.runar.py` refuses a chained comparison.
//
// The defect. Python reads `a == b == c` as `a == b and b == c`. All seven tiers
// read `(a == b) == c`: for three False values Python answers True and the
// script False; for False, True, False it is the other way round, so the script
// took a spend that the native contract rejects. `a == b < c` had the same
// fault with a second grouping, `a == (b < c)`.
//
// What this proves, per tier, fold ON and OFF: a second comparison operator in
// one unparenthesised comparison is refused with one sentence at one place, and
// the parenthesised and `and` forms compile to one hex.
// What it does NOT prove: anything about `is` / `in`, which no tier accepts.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0916-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string, name: string): string {
  const path = join(mkdtempSync(join(dir, `c${n++}-`)), name);
  writeFileSync(path, text);
  return path;
}

const everyTier = (f: (t: Tier) => string): Record<string, string> =>
  Object.fromEntries(TIERS.flatMap((t) => [[`${t.id} fold on`, f(t)], [`${t.id} fold off`, f(foldOff(t))]]));

const py = (expr: string) => `from runar import SmartContract, Bigint, public, assert_

class T(SmartContract):
    k: Bigint

    def __init__(self, k: Bigint):
        super().__init__(k)
        self.k = k

    @public
    def unlock(self, a: bool, b: bool, c: bool, n: Bigint):
        assert_(n == self.k)
        assert_(${expr})
`;
const FILE = 'T.runar.py';
const MSG = 'chained comparison: Python reads `a == b == c` as `a == b and b == c`; add parentheses or `and`';

/** Expression and the offset of the refused operator. */
const BAD: Array<[string, number]> = [
  ['a == b == c', 7],
  ['a != b != c', 7],
  ['a == b != c', 7],
  ['a == n < 3', 7],
  ['1 < n == a', 6],
  ['1 < n < 3', 6],
  ['a or b == c == a', 12],
  ['not a == b == c', 11],
  ['a == (b == c) == a', 14],
  ['a and (a == b == c)', 14],
];

const KEPT: string[] = [
  '(a == b) == c',
  'a == (b == c)',
  'a == b and b == c',
  'a == (n < 3)',
  '(1 < n) == a',
  '1 < n and n < 3',
  'a == b or b == c or 1 < n',
];

describe('F-0916: a chained comparison is refused (.runar.py)', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const [expr, offset] of BAD) {
    it(`refused: ${expr}`, () => {
      const path = write(py(expr), FILE);
      const got = everyTier((t) => {
        const r = judge(t, path);
        if (r.verdict !== 'rejected') return `ACCEPTED: ${compileHex(t, path)}`;
        return r.diag.includes(`${FILE}:13:${16 + offset}: ${MSG}`) ? 'refused' : r.diag.slice(-240);
      });
      expect(got).toEqual(everyTier(() => 'refused'));
    }, 900_000);
  }

  for (const expr of KEPT) {
    it(`compiles to one hex: ${expr}`, () => {
      const path = write(py(expr), FILE);
      const got = everyTier((t) => compileHex(t, path));
      expect(new Set(TIERS.map((t) => got[`${t.id} fold on`])).size).toBe(1);
      expect(new Set(TIERS.map((t) => got[`${t.id} fold off`])).size).toBe(1);
    }, 900_000);
  }
});
