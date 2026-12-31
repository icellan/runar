/**
 * F-1763: `.runar.sol` and `.runar.move` are no tier's native format, so the
 * `native` render strategy of the `--ir` fuzzer never compiled either. It now
 * feeds both renderings of every program to every requested tier.
 *
 * PROVES: which (tier, format) lanes a run requests, that their output is
 * compared with the native lanes, and that a lane that compiles nothing all run
 * fails the run instead of narrowing it.
 * DOES NOT PROVE: anything about the six native binaries, which only the gate
 * (`fuzz:ir:gate`) and the nightly runs execute.
 */
import { describe, it, expect } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { lanesFor, runIRDifferentialFuzzing, type CompilerName, type IRFuzzerOptions } from '../ir-differential.js';

const SEVEN: CompilerName[] = ['ts', 'go', 'rust', 'python', 'zig', 'ruby', 'java'];

async function run(num: number, options: IRFuzzerOptions) {
  const dir = mkdtempSync(join(tmpdir(), 'f1763-'));
  try {
    return await runIRDifferentialFuzzing(num, { seed: 1763, findingsDir: dir, ...options });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe('F-1763: --render native compiles .sol and .move on every tier', () => {
  it('requests the native, .sol and .move source of each of the seven tiers', () => {
    const lanes = lanesFor(SEVEN, 'native').map((l) => l.name);
    expect(lanes.length).toBe(21);
    expect(new Set(lanes).size).toBe(21);
    for (const tier of SEVEN) expect(lanes).toEqual(expect.arrayContaining([tier, `${tier}-sol`, `${tier}-move`]));
  });

  it('CONTROL: --render ts still requests one source per tier', () => {
    expect(lanesFor(SEVEN, 'ts').map((l) => l.name)).toEqual(SEVEN);
  });

  it.each([
    ['hex', true],
    ['ANF', false],
  ])('compares the .sol and .move %s with the native output', async (_label, compareHex) => {
    const report = await run(20, { compilers: ['ts'], renderStrategy: 'native', includeStateful: true, compareHex });
    expect(report.results.length).toBe(20);
    for (const r of report.results) {
      expect(Object.keys(r.outputs).sort(), r.sources['ts-sol']).toEqual(['ts', 'ts-move', 'ts-sol']);
      expect(r.sources['ts-sol']).toMatch(/^pragma runar/);
      expect(r.sources['ts-move']).toMatch(/module /);
      expect(r.mismatchDetails).toBeUndefined();
    }
    expect(report.requiredTiers).toEqual(['ts', 'ts-sol', 'ts-move']);
    expect(report.missingRequiredTiers).toEqual([]);
  }, 120_000);

  it('a required tier that was not requested is missing in all three lanes', async () => {
    const report = await run(2, { compilers: ['ts'], renderStrategy: 'native', requireTiers: ['ts', 'go'] });
    expect(report.missingRequiredTiers).toEqual(['go', 'go-sol', 'go-move']);
  }, 120_000);
});
