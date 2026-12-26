import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { buildSourceTiers, compileHex } from './tier-harness.js';

/**
 * An `if` whose arms write properties through a private method they call.
 *
 * `if (flag > 0n) { this.h(x); } else { this.b = x + 3n; }`, where `h` writes `a`:
 * every compiler listed only `b` in the node's `results`, and stack lowering dropped
 * the write to `a`. The script accepted a continuation with the old `a`.
 *
 * WHAT THIS PROVES: for every case of `helper-write-in-if-cases.json` all seven
 * compilers emit the TypeScript script. packages/runar-testing/src/__tests__/
 * helper-write-in-if.test.ts spends that script.
 *
 * WHAT IT DOES NOT PROVE: that the shared script is right. The Zig rows need a
 * `runar-zig` built from this source (CI).
 */

const { cases } = JSON.parse(readFileSync(join(__dirname, 'helper-write-in-if-cases.json'), 'utf8')) as {
  cases: Array<{ name: string; source: string }>;
};
const TIERS = buildSourceTiers();

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'helper-write-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

describe('a property write in a helper called from an if arm (all 7 tiers)', () => {
  it('has all seven tiers and a corpus', () => {
    expect(TIERS).toHaveLength(7);
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
    expect(cases.length).toBeGreaterThanOrEqual(29);
  });

  for (const tier of TIERS) {
    for (const c of cases) {
      it(`${tier.id} compiles ${c.name} to the TypeScript script`, () => {
        const path = join(dir, 'Two.runar.ts');
        writeFileSync(path, c.source);
        for (const disableConstantFolding of [true, false]) {
          const ts = compile(c.source, { fileName: 'Two.runar.ts', disableConstantFolding }).scriptHex;
          expect(ts).toMatch(/^[0-9a-f]+$/);
          const args = disableConstantFolding ? ['--disable-constant-folding'] : [];
          const run = { ...tier, argsFor: (p: string) => [...tier.argsFor(p), ...args] };
          expect(compileHex(run, path)).toBe(ts);
        }
      }, 120_000);
    }
  }
});
