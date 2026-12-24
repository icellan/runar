import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0737 (CX-BUG-030) — a `.runar.ts` FixedArray size is one positive decimal
// integer literal.
//
// The defect (TypeScript tier only). The TS parser ran `parseInt` over the
// whole size argument, so a size type that only STARTED with a literal kept
// that prefix: `FixedArray<bigint, 3 | 4>` and `FixedArray<bigint, 3 & 4>`
// compiled as length 3 (547c9c) while the other six tiers refused both.
// Round 2: the Go tier read the size with strconv.Atoi, which takes a sign,
// so `FixedArray<bigint, +3>` compiled there (547c9c) while the other tiers
// refuse it; the Go tier now requires decimal digits too.
//
// The rule. The size is one numeric literal type made only of decimal digits,
// read exactly; anything else is refused. The TS tier says "FixedArray size
// must be a positive integer literal, got '<text>'", like the Go tier; the
// others refuse in their own words, so the rows compare the verdict only and
// check that the refusal is a diagnostic, not a crash.
//
// What this proves, per tier, fold ON and fold OFF: the union and
// intersection sizes are refused by all seven, and the control (`3`) compiles
// to one hex in all seven, so the rows are not vacuous.
// What it does NOT prove: a shared sentence, or anything about sizes beyond
// 2^53. The TS tier now refuses those in the parser (unit test
// packages/runar-compiler/src/__tests__/f0737-fixed-array-size-literal.test.ts),
// but measured before this change the Go tier panics (makeslice) and the Rust
// and TS tiers abort while expanding such an array; no tier has an agreed
// upper bound, so that input is not pinned here.
//
// Locally the Zig row runs whatever compilers/zig/zig-out/bin/runar-zig was
// last built; the Zig source is unchanged by this item.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const CRASH_RE = /panic:|Traceback \(most recent call last\)|Exception in thread|thread '.*' panicked|SIGABRT/;

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0737-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'A.runar.ts');
  writeFileSync(path, text);
  return path;
}

const contract = (size: string) => `import { SmartContract, assert, FixedArray } from 'runar-lang';

export class A extends SmartContract {
  readonly b: FixedArray<bigint, ${size}> = [1n, 2n, 3n];

  constructor() {
    super();
  }

  public unlock(x: bigint) {
    assert(this.b[0] + this.b[2] === x);
  }
}
`;

// Round 2 (review): `+3` compiled in the Go tier (strconv.Atoi takes a sign).
const BAD = ['3 | 4', '3 & 4', '+3'];

describe('F-0737: a .runar.ts FixedArray size is one decimal literal in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('control: FixedArray<bigint, 3> compiles to one hex across tiers', () => {
    const path = write(contract('3'));
    for (const off of [false, true]) {
      const hexes = TIERS.map((tier) => compileHex(off ? foldOff(tier) : tier, path));
      expect(new Set(hexes).size, `fold ${off ? 'off' : 'on'}: ${hexes.join(' ')}`).toBe(1);
    }
  }, 900_000);

  for (const size of BAD) {
    it(`refused: FixedArray<bigint, ${size}>`, () => {
      const path = write(contract(size));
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
