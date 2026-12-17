import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0195 (CL-BUG-183) — a write to an element of a READONLY nested
// FixedArray (`this.grid[0][1] = v`) outside the constructor is refused by
// every tier.
//
// The defect, Zig-only, in compilers/zig/src/passes/validate.zig: the
// readonly-write rule keyed off `Assign.target`, which every Zig surface
// parser sets to the base property for a single index but to "unknown" for a
// nested one. The audit probe ZigGridRo, a stateful contract whose
// `grid: runar.Readonly([2][2]i64)` is initialised and then written as
// `self.grid[0][1] = v`, compiled in Zig (as did its .runar.ts twin TsGridRo)
// while the other six tiers refuse it with "cannot assign to readonly
// property 'grid'". The rule now resolves the root of the index chain.
//
// What this proves, per tier, fold ON and fold OFF: ZigGridRo, a `+=`
// spelling and TsGridRo are refused by all seven tiers, Zig with its rule's
// sentence naming `grid`; the control ZigGridCtl (the same write to a mutable
// grid) compiles to one hex in all seven tiers.
// Round 2: the bare Solidity spellings `grid[0][1] = v` / `+= v` on an
// `immutable` grid are refused by all seven tiers too; a mutable-grid bare
// write compiles to one hex in all seven.
// What it does NOT prove: the related state-continuation issue DYN-25, or
// spend behaviour (refused shapes have no script).
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0195-'));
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

const zigGrid = (name: string, fieldType: string, stmt: string, count = true) => `const runar = @import("runar");
pub const ${name} = struct {
    pub const Contract = runar.StatefulSmartContract;
${count ? '    count: i64 = 0,\n' : ''}    grid: ${fieldType} = .{ .{ 0, 0 }, .{ 0, 0 } },
    pub fn set(self: *${name}, v: i64) void {
        ${stmt}
${count ? '        self.count = self.count + 1;\n' : ''}        runar.assert(v > 0);
    }
};
`;

const solGrid = (name: string, modifier: string, stmt: string) => `pragma runar ^0.1.0;
contract ${name} is StatefulSmartContract {
    bigint count = 0;
    bigint[2][2] ${modifier}grid = [[0, 0], [0, 0]];
    constructor() {}
    function set(bigint v) public {
        ${stmt}
        this.count = this.count + 1;
        require(v > 0);
    }
}
`;

const GRID_RO = "cannot assign to readonly property 'grid' outside the constructor";

const BAD = [
  { name: 'ZigGridRo (audit probe)', file: 'ZigGridRo.runar.zig', text: zigGrid('ZigGridRo', 'runar.Readonly([2][2]i64)', 'self.grid[0][1] = v;') },
  { name: 'ZigGridRo with +=', file: 'ZigGridRoAdd.runar.zig', text: zigGrid('ZigGridRoAdd', 'runar.Readonly([2][2]i64)', 'self.grid[0][1] += v;') },
  {
    name: 'TsGridRo (audit probe)',
    file: 'TsGridRo.runar.ts',
    text: `import { StatefulSmartContract, assert, FixedArray } from 'runar-lang';
class TsGridRo extends StatefulSmartContract {
  count: bigint = 0n;
  readonly grid: FixedArray<FixedArray<bigint, 2>, 2> = [[0n, 0n], [0n, 0n]];
  constructor() { super(); }
  public set(v: bigint) { this.grid[0][1] = v; this.count = this.count + 1n; assert(v > 0n); }
}
`,
  },
  // Round 2 (review): the bare Solidity spelling, whose parser leaves
  // `target_is_property` false (stale Zig compiled all three).
  { name: 'SolGridRoBare: grid[0][1] = v', file: 'SolGridRoBare.runar.sol', text: solGrid('SolGridRoBare', 'immutable ', 'grid[0][1] = v;') },
  { name: 'SolGridRoBare: grid[0][1] += v', file: 'SolGridRoBareAdd.runar.sol', text: solGrid('SolGridRoBareAdd', 'immutable ', 'grid[0][1] += v;') },
];

describe('F-0195: a write to a readonly nested FixedArray element is refused by every tier', () => {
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
              ? tier.id !== 'zig' || r.diag.includes(GRID_RO)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('control compiles to one hex in all seven tiers: ZigGridCtl (mutable grid)', () => {
    const path = write(zigGrid('ZigGridCtl', '[2][2]i64', 'self.grid[0][1] = v;', false), 'ZigGridCtl.runar.zig');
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
  it('control compiles to one hex in all seven tiers: SolGridBareCtl (mutable grid, bare write)', () => {
    const path = write(solGrid('SolGridBareCtl', '', 'grid[0][1] = v;'), 'SolGridBareCtl.runar.sol');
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
