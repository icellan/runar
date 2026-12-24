import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0740 (CX-BUG-038) — a `.runar.go` array length above 2147483647 is
// refused, as a diagnostic and not a crash, in every tier.
//
// The defect. The TS parser converted the exact length token with parseInt,
// rounding anything beyond 2^53, and sent an oversized length on to the
// fixed-array expansion, where the compiler ran out of memory and was killed
// (SIGABRT) instead of answering. The Go tier refuses any length above
// math.MaxInt32 at parse (F-0277); the TS parser now applies the same bound
// at the dimension token: "array length <n> is out of range for a
// compile-time integer (maximum 2147483647)". The Java tier refuses it at
// parse too (Integer.parseInt).
//
// The oversized rows run ONLY in the tiers that refuse at parse (ts, go,
// java). Python and Ruby keep the exact length and the Rust and Zig tiers
// keep any length that fits usize / u32; all four then build one slot per
// element in the fixed-array expansion, so an oversized length exhausts
// memory instead of answering. Running those rows there would take the host
// down, not test anything. That unbounded expansion is a separate defect with
// no agreed cap in any tier (recorded in the F-0740 report); the Rust
// silent-zero conversion is F-0748.
//
// What this proves, fold ON and fold OFF: each oversized length is refused by
// a diagnostic (a crash or a kill fails the row) in ts, go and java, and the
// control `[3]` compiles to one hex in all seven.
// What it does NOT prove: anything about the oversized rows in python, ruby,
// rust or zig; a shared sentence (verdict only); the bound of any other
// format.
//
// Locally the Zig row runs whatever compilers/zig/zig-out/bin/runar-zig was
// last built.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
// Tiers that refuse an oversized length at parse; see the header for why the
// other four are not driven with these inputs.
const PARSE_BOUNDED = new Set(['ts', 'go', 'java']);
const CRASH_RE = /panic:|Traceback \(most recent call last\)|Exception in thread|thread '.*' panicked|SIGABRT|OutOfMemory/;

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0740-'));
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

const contract = (len: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
\tB [${len}]runar.Bigint \`runar:"readonly"\`
}

func (c *A) init() {
\tc.B = [3]runar.Bigint{1, 2, 3}
}

func (c *A) Unlock(x runar.Bigint) {
\trunar.Assert(c.B[0] + c.B[2] == x)
}
`;

const BAD = ['2147483648', '9007199254740993', '99999999999999999999'];

describe('F-0740: .runar.go array length range in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('control: [3] compiles to one hex across tiers', () => {
    const path = write(contract('3'));
    for (const off of [false, true]) {
      const hexes = TIERS.map((tier) => compileHex(off ? foldOff(tier) : tier, path));
      expect(new Set(hexes).size, `fold ${off ? 'off' : 'on'}: ${hexes.join(' ')}`).toBe(1);
    }
  }, 900_000);

  for (const len of BAD) {
    it(`refused: [${len}]runar.Bigint`, () => {
      const path = write(contract(len));
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS.filter((t) => PARSE_BOUNDED.has(t.id))) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          let cell: string;
          try {
            const r = judge(t, path);
            cell =
              r.verdict === 'rejected'
                ? CRASH_RE.test(r.diag)
                  ? `CRASHED: ${r.diag.slice(0, 200)}`
                  : 'rejected'
                : `ACCEPTED: ${compileHex(t, path)}`;
          } catch (e) {
            cell = `KILLED: ${String(e).slice(0, 200)}`;
          }
          got[key] = cell;
        }
      }
      expect(got).toEqual(expected);
    }, 1_800_000);
  }
});
