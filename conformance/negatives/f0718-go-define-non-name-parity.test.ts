import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0718 (CL-BUG-159): in `.runar.go`, only a name may stand left of `:=`.
//
// The defect. `c.Count := x` is not legal Go. The Rust, Python and Java tiers
// read it as a declaration of a local with an EMPTY name, so the property write
// disappeared, the method no longer looked like it changed state, and the whole
// state continuation went with it: the three tiers compiled the stateful
// contract below to a script that does not constrain the spending transaction's
// outputs. `z[0] := x`, `runar.Abs(x) := x` and `x + 1 := x` were dropped the
// same way. `(y) := x`, `runar.Abs := x` and `runar.Bigint(y) := x` declared a
// local named after what the expression parser made of them (Python, Java and
// Zig; Rust for the last two).
//
// What this proves, per tier, fold ON and fold OFF: each of these left sides is
// refused, and `y := x` followed by `c.Count = y` still compiles to one hex.
// What it does NOT prove: the exact wording (TS and Ruby refuse with "Unexpected
// token in expression: ':='"; the others name the rule), or a `:=` with several
// names on the left, which has its own test (f0038).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const DIAG: Record<string, RegExp> = {
  ts: /Unexpected token in expression: ':='/,
  ruby: /Unexpected token in expression: ':='/,
  rust: /left side of := must be an identifier|Unexpected token in expression: ColonEq/,
};
const NAMED = /left side of := must be an identifier/;

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0718-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(body: string): string {
  const path = join(mkdtempSync(join(dir, `c${n++}-`)), 'C.runar.go');
  writeFileSync(
    path,
    `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type C struct {
\trunar.StatefulSmartContract
\tCount runar.Bigint
}

func (c *C) M(x runar.Bigint) {
\t${body}
\trunar.Assert(x > 0)
}
`,
  );
  return path;
}

const BAD: Array<[string, string]> = [
  ['property (audit shape)', 'c.Count := x'],
  ['local index', 'z := x\n\tz[0] := x\n\tc.Count = x'],
  ['call', 'runar.Abs(x) := x\n\tc.Count = x'],
  ['runar member', 'runar.Abs := x\n\tc.Count = x'],
  ['type conversion', 'runar.Bigint(y) := x\n\tc.Count = x'],
  ['parenthesised name', '(y) := x\n\tc.Count = x'],
  ['binary expression', 'x + 1 := x\n\tc.Count = x'],
  ['literal', '1 := x\n\tc.Count = x'],
];

describe('F-0718: a non-name left side of := is refused in .runar.go', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const [name, body] of BAD) {
    it(`refused: ${name}`, () => {
      const path = write(body);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          got[key] =
            r.verdict !== 'rejected'
              ? `ACCEPTED: ${compileHex(t, path)}`
              : (DIAG[tier.id] ?? NAMED).test(r.diag)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('control: a declared name still compiles to one hex in every tier', () => {
    const path = write('y := x\n\tc.Count = y');
    for (const off of [false, true]) {
      const hexes = new Set(TIERS.map((t) => compileHex(off ? foldOff(t) : t, path)));
      expect(hexes.size, `fold ${off ? 'off' : 'on'}`).toBe(1);
    }
  }, 900_000);
});
