import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0748 (CX-BUG-058) — a `.runar.go` fixed-array dimension needs its
// closing `]` and a supported value, in every tier.
//
// The defect (Rust tier). The Rust tier's Go parser only *matched* the `]`
// after a dimension, so `[3 runar.Bigint` compiled (547c9c) while the other
// six tiers refused it, and it converted the dimension with
// `to_usize().unwrap_or(0)`, so an out-of-range dimension became length 0
// (refused only later, at the property). It now requires `]`, refuses a
// dimension above 2147483647 at the dimension token with the F-0740 sentence,
// and refuses a non-numeric dimension with the Go tier's F-0277 sentence.
//
// What this proves, fold ON and fold OFF: the missing-bracket shape is
// refused by all seven tiers; the out-of-range dimension (beyond u64) is
// refused by ts, go, java, rust and zig; the control `[3]` compiles to one
// hex in all seven. Refusals must be diagnostics, not crashes.
// What it does NOT prove: the out-of-range row in python and ruby. Those
// tiers keep the exact length and build one slot per element in the
// fixed-array expansion, so the row would exhaust memory there (recorded in
// the F-0740 report as a separate defect with no agreed cap).
//
// Locally the Zig row runs whatever compilers/zig/zig-out/bin/runar-zig was
// last built; the Zig source is unchanged by this item.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const CRASH_RE = /panic:|Traceback \(most recent call last\)|Exception in thread|thread '.*' panicked|SIGABRT/;
// Tiers that bound the dimension before expansion (see header).
const BOUNDED = new Set(['ts', 'go', 'java', 'rust', 'zig']);

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0748-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'A.runar.go');
  writeFileSync(path, text);
  return path;
}

const contract = (typ: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
\tB ${typ} \`runar:"readonly"\`
}

func (c *A) init() {
\tc.B = [3]runar.Bigint{1, 2, 3}
}

func (c *A) Unlock(x runar.Bigint) {
\trunar.Assert(c.B[0] + c.B[2] == x)
}
`;

const BAD = [
  { name: 'missing ] after the dimension', typ: '[3 runar.Bigint', tiers: null },
  { name: 'dimension beyond u64', typ: '[99999999999999999999]runar.Bigint', tiers: BOUNDED },
];

describe('F-0748: a .runar.go array dimension needs ] and a supported value', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('control: [3]runar.Bigint compiles to one hex across tiers', () => {
    const path = write(contract('[3]runar.Bigint'));
    for (const off of [false, true]) {
      const hexes = TIERS.map((tier) => compileHex(off ? foldOff(tier) : tier, path));
      expect(new Set(hexes).size, `fold ${off ? 'off' : 'on'}: ${hexes.join(' ')}`).toBe(1);
    }
  }, 900_000);

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(contract(c.typ));
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS.filter((t) => c.tiers === null || c.tiers.has(t.id))) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          got[key] =
            r.verdict === 'rejected'
              ? CRASH_RE.test(r.diag)
                ? `CRASHED: ${r.diag.slice(0, 200)}`
                : 'rejected'
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }
});
