import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0276 (CX-BUG-048) — in `.runar.go`, a for-loop header clause is never
// dropped.
//
// The defect. The Go, Python and Java tiers kept a for-loop initializer only
// if it parsed to a declaration. `for j = 0; j < 3; j++` (an assignment to a
// variable declared earlier) parsed fine and was then discarded, leaving the
// same empty init used for an omitted clause. Every tier still refused the
// contract, but only because the loop validator later met a loop over an
// unnamed variable ("For loop condition must compare the loop variable ''"),
// far from the cause. The Go tier also accepted a condition or update that
// failed to convert without a diagnostic of its own.
//
// The rule. A present initializer that is not a `:=` declaration is refused
// at the initializer. The Go, Python and Java tiers now say "for-loop
// initializer must declare the loop variable with := (an assignment or other
// statement there is not supported)"; TS, Rust, Ruby and Zig already refused
// the `=` token at parse time in their own words, so this gate compares the
// verdict only.
//
// What this proves, per tier, fold ON and fold OFF: an inner and an outer
// loop with an assignment initializer, and a loop whose condition or update
// uses unary `+`, are refused in all seven tiers; the same nested loops with
// `:=` initializers compile to one hex across all seven (vacuity guard).
// What it does NOT prove: a shared sentence in TS, Rust, Ruby and Zig; the
// location of the refusal (the unit tests in the Go, Python and Java tiers
// pin it at the initializer).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0276-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'L.runar.go');
  writeFileSync(path, text);
  return path;
}

const go = (loops: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type L struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

func (c *L) Unlock(a runar.Bigint) {
\ts := runar.Bigint(0)
${loops}
\trunar.Assert(s == c.K)
}
`;

const BAD: Array<{ name: string; text: string }> = [
  {
    name: 'inner loop initializer assigns an outer local (audit shape)',
    text: go('\tfor i := 0; i < 2; i++ {\n\t\tj := 5\n\t\tfor j = 0; j < 3; j++ {\n\t\t\ts = s + j\n\t\t}\n\t}'),
  },
  { name: 'outer loop initializer is an assignment', text: go('\ti := 7\n\tfor i = 0; i < 3; i++ {\n\t\ts = s + i\n\t}') },
  { name: 'condition with unary +', text: go('\tfor i := 0; +i < 2; i++ {\n\t\ts = s + i\n\t}') },
  { name: 'update with unary +', text: go('\tfor i := 0; i < 2; i = +i + 1 {\n\t\ts = s + i\n\t}') },
];

const SAME: Array<{ name: string; text: string; control: string }> = [
  {
    name: 'nested loops with := initializers',
    text: go('\tfor i := 0; i < 2; i++ {\n\t\tfor j := 0; j < 3; j++ {\n\t\t\ts = s + j\n\t\t}\n\t}'),
    control: go('\tfor i := 0; i < 2; i++ {\n\t\tfor j := 0; j < 3; j++ {\n\t\t\ts = s + j\n\t\t}\n\t}'),
  },
];

describe('F-0276: a .runar.go for-loop header clause is never dropped', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.text);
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
              ? 'rejected'
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const c of SAME) {
    it(`compiles to one hex across tiers: ${c.name}`, () => {
      const path = write(c.text);
      const control = write(c.control);
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        let want = '';
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          const ref = compileHex(t, control);
          if (want === '') want = ref;
          got[tier.id] =
            r.verdict === 'accepted'
              ? compileHex(t, path) === want
                ? 'same'
                : `differs: ${compileHex(t, path)}`
              : `refused: ${r.diag.slice(-200)}`;
        }
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      }
    }, 900_000);
  }
});
