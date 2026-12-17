import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0406 (CL-BUG-062) — an array literal in a SCALAR FixedArray initializer
// slot (`FixedArray<bigint, 2> = [[1n, 2n], 3n]`) is refused by every tier
// with one sentence.
//
// The defect, in every tier's expand-fixed-arrays pass: the N-133 element
// check classified a slot's initializer by literal family, and an array
// literal has none, so it was never judged. The slot property was built with
// the array literal as its initializer; ANF lowering could not extract a value
// from it, so the slot silently became a constructor parameter (`a__0`). TS,
// Python, Java and Zig emitted `007c9c` (OP_0 placeholder, OP_SWAP,
// OP_NUMEQUAL) for a contract whose author fixed `a[0]` in source. Go, Rust and
// Ruby refused, but only through a later backstop ("malformed synthetic-array
// chain ... contiguous run has 1"), which does not name the mistake.
//
// What this proves, per tier, fold ON and fold OFF: an array literal in a
// scalar slot of a flat FixedArray, in a leaf slot of a nested grid, and on the
// `.runar.py` surface is refused with "Property '<p>' initializer element <i>
// is an array literal, but the FixedArray element type is '<T>'"; a
// well-formed nested grid initializer still compiles to one hex in all seven
// tiers.
// What it does NOT prove: anything about ANF lowering's handling of an
// initializer it cannot extract (left as is: the expand pass now refuses the
// only shape the validator lets through to it).
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0406-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string, fileName: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, fileName);
  writeFileSync(path, text);
  return path;
}

const diag = (prop: string, i: number, declared: string) =>
  `Property '${prop}' initializer element ${i} is an array literal, but the FixedArray element type is '${declared}'`;

const BAD = [
  {
    name: 'FixedArray<bigint, 2> = [[1n, 2n], 3n]',
    file: 'NestFlat.runar.ts',
    text: `import { SmartContract, assert, FixedArray } from 'runar-lang';
export class NestFlat extends SmartContract {
  readonly a: FixedArray<bigint, 2> = [[1n, 2n], 3n];
  constructor() { super(); }
  public go(x: bigint) { assert(this.a[0] === x); }
}
`,
    diag: diag('a', 0, 'bigint'),
  },
  {
    name: 'FixedArray<bigint, 2> = [1n, [2n, 3n]] (second slot)',
    file: 'NestFlat1.runar.ts',
    text: `import { SmartContract, assert, FixedArray } from 'runar-lang';
export class NestFlat1 extends SmartContract {
  readonly a: FixedArray<bigint, 2> = [1n, [2n, 3n]];
  constructor() { super(); }
  public go(x: bigint) { assert(this.a[1] === x); }
}
`,
    diag: diag('a', 1, 'bigint'),
  },
  {
    name: 'FixedArray<FixedArray<bigint, 2>, 2> = [[[1n, 2n], 2n], [3n, 4n]] (leaf slot of a grid)',
    file: 'NestGrid.runar.ts',
    text: `import { SmartContract, assert, FixedArray } from 'runar-lang';
export class NestGrid extends SmartContract {
  readonly g: FixedArray<FixedArray<bigint, 2>, 2> = [[[1n, 2n], 2n], [3n, 4n]];
  constructor() { super(); }
  public go(x: bigint) { assert(this.g[0][0] === x); }
}
`,
    diag: diag('g__0', 0, 'bigint'),
  },
  {
    name: '.runar.py FixedArray[Bigint, 2] = [[1, 2], 3]',
    file: 'NestPy.runar.py',
    text: `from runar import SmartContract, Bigint, FixedArray, Readonly, public, assert_

class NestPy(SmartContract):
    a: Readonly[FixedArray[Bigint, 2]] = [[1, 2], 3]

    def __init__(self):
        super().__init__()

    @public
    def go(self, x: Bigint):
        assert_(self.a[0] == x)
`,
    diag: diag('a', 0, 'bigint'),
  },
];

const CONTROL = `import { SmartContract, assert, FixedArray } from 'runar-lang';
export class NestGridCtl extends SmartContract {
  readonly g: FixedArray<FixedArray<bigint, 2>, 2> = [[1n, 2n], [3n, 4n]];
  constructor() { super(); }
  public go(x: bigint) { assert(this.g[0][1] === x); }
}
`;

describe('F-0406: an array literal in a scalar FixedArray initializer slot is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.text, c.file);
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
              ? r.diag.toLowerCase().includes(c.diag.toLowerCase())
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-400).replace(/\s+/g, ' ')}`
              : `ACCEPTED: ${compileHex(t, path).slice(0, 64)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('control compiles to one hex in all seven tiers: NestGridCtl (well-formed grid)', () => {
    const path = write(CONTROL, 'NestGridCtl.runar.ts');
    for (const off of [false, true]) {
      const got: Record<string, string> = {};
      let want = '';
      for (const tier of TIERS) {
        const t = off ? foldOff(tier) : tier;
        const hex = compileHex(t, path);
        if (want === '') want = hex;
        got[tier.id] = hex === want ? 'same' : `differs: ${hex.slice(0, 64)}`;
      }
      expect(want, `fold ${off ? 'off' : 'on'}: empty hex`).not.toBe('');
      expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
    }
  }, 900_000);
});
