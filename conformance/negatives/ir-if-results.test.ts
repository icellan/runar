import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compileFromANF, loadANFFromJSON } from '../../packages/runar-compiler/src/index.js';
import { buildIrTiers, compileHex, judge } from './tier-harness.js';

/**
 * Rule S5 of ir-ref-scope.ts -- an `if` on `--ir` whose `results` do not list a
 * property one of its arms writes, itself or through a private method it calls.
 *
 * Stack lowering trims each arm to the listed results. With "a" taken out of
 * ["a","b"] every compiler dropped the write to `a` and emitted one identical
 * script, which accepted a continuation with the old `a` and refused the right one.
 * A node with no `results`, or an empty list, lost a write that only one of its two
 * arms makes.
 *
 * WHAT THIS PROVES: every case in `ir-if-results-cases.json` is refused by all
 * seven compilers with one diagnostic, and each accepted program still compiles to
 * the TypeScript script. packages/runar-testing/src/__tests__/ir-if-results.test.ts
 * spends those scripts.
 *
 * WHAT IT DOES NOT PROVE: that the frontends list what they must
 * (helper-write-in-if.test.ts). The Zig rows need a `runar-zig` built from this
 * source (CI).
 */

interface Ir { name: string; ir: unknown }
const CORPUS = JSON.parse(readFileSync(join(__dirname, 'ir-if-results-cases.json'), 'utf8')) as {
  accept: Ir[];
  cases: Array<Ir & { error: string }>;
};
const TIERS = buildIrTiers();

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'if-results-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
const write = (c: Ir): string => {
  const path = join(dir, `${c.name}.ir.json`);
  writeFileSync(path, JSON.stringify(c.ir));
  return path;
};

describe('an if on --ir lists every property its arms write (all 7 tiers)', () => {
  it('has all seven IR tiers and a corpus', () => {
    expect(TIERS).toHaveLength(7);
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
    expect(CORPUS.cases.length).toBeGreaterThanOrEqual(10);
    expect(CORPUS.accept.length).toBeGreaterThanOrEqual(10);
  });

  for (const tier of TIERS) {
    for (const c of CORPUS.cases) {
      it(`${tier.id} refuses ${c.name}`, () => {
        const r = judge(tier, write(c));
        expect(r.verdict, r.diag.slice(0, 80)).toBe('rejected');
        expect(r.diag).toContain(c.error);
      }, 120_000);
    }
    for (const a of CORPUS.accept) {
      it(`${tier.id} compiles ${a.name} to the TypeScript script`, () => {
        expect(compileHex(tier, write(a))).toBe(compileFromANF(loadANFFromJSON(JSON.stringify(a.ir))).scriptHex);
      }, 120_000);
    }
  }
});
