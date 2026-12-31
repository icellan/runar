import { describe, it, expect, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, compileHex } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0913 -- `++` and `--` on an element of a nested FixedArray, seven tiers.
 *
 * The Zig test compared the increment with the hand-written assignment in Zig
 * only. That also holds when the compiler drops both, and no test covered three
 * levels, where F-0210 dropped element writes.
 *
 * WHAT THIS PROVES: at two and three levels every tier compiles the increment
 * and the assignment to one hex, the hex of all seven, with a state
 * continuation (`61ab`), and a different element gives a different hex.
 *
 * WHAT IT DOES NOT PROVE: surfaces other than `.runar.ts`, or increments in
 * expression position. Nor anything about a `runar-zig` not built from this
 * source.
 */

const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const TMP = mkdtempSync(join(tmpdir(), 'f0913-'));
afterAll(() => rmSync(TMP, { recursive: true, force: true }));

const TWO: [string, string] = ['FixedArray<FixedArray<bigint, 2>, 2>', '[[0n, 0n], [0n, 0n]]'];
const THREE: [string, string] = [
  'FixedArray<FixedArray<FixedArray<bigint, 2>, 2>, 2>',
  '[[[0n, 0n], [0n, 0n]], [[0n, 0n], [0n, 0n]]]',
];

const CASES: [[string, string], string, string, string][] = [
  [TWO, 'this.grid[0][1]++;', 'this.grid[0][1] = this.grid[0][1] + 1n;', 'this.grid[1][0]++;'],
  [TWO, 'this.grid[1][0]--;', 'this.grid[1][0] = this.grid[1][0] - 1n;', 'this.grid[0][1]--;'],
  [THREE, 'this.grid[0][1][1]++;', 'this.grid[0][1][1] = this.grid[0][1][1] + 1n;', 'this.grid[1][0][1]++;'],
  [THREE, 'this.grid[1][0][0]--;', 'this.grid[1][0][0] = this.grid[1][0][0] - 1n;', 'this.grid[0][0][0]--;'],
];

let count = 0;
function write([type, init]: [string, string], stmt: string): string {
  const path = join(mkdtempSync(join(TMP, `${count++}-`)), 'Grid.runar.ts');
  writeFileSync(path, `import { StatefulSmartContract } from 'runar-lang';
import type { FixedArray } from 'runar-lang';

export class Grid extends StatefulSmartContract {
  grid: ${type} = ${init};

  constructor() {
    super();
  }

  public bump() {
    ${stmt}
  }
}
`);
  return path;
}

describe('F-0913: increments on nested FixedArray elements', () => {
  it('at least two tiers are available (all seven in CI)', () => {
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS).toHaveLength(7);
  });

  for (const [shape, incr, hand, other] of CASES) {
    it(incr, () => {
      const paths = [incr, hand, other].map((stmt) => write(shape, stmt));
      const reference = compileHex(TIERS[0]!, paths[1]!);
      expect(reference.slice(0, 4)).toBe('61ab');
      for (const tier of TIERS) {
        const [got, want, differs] = paths.map((p) => compileHex(tier, p));
        expect(want === reference, `${tier.id}: the assignment`).toBe(true);
        expect(got === reference, `${tier.id}: the increment`).toBe(true);
        expect(differs === reference, `${tier.id}: another element`).toBe(false);
      }
    }, 300_000);
  }
});
