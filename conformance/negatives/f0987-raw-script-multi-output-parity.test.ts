import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import { CONSENSUS_SPEND_CONTEXT, newConsensusSpend } from '../../packages/runar-testing/src/consensus-spend.js';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { buildIrTiers, buildSourceTiers, judge } from './tier-harness.js';

/**
 * F-0987 -- a `raw_script` with two or more outputs.
 *
 * Stack lowering gives those outputs names of its own. They were `<name>.0`,
 * `<name>.1`, which `--ir` also takes as binding names, so a later read of a
 * binding called `m.0` found an output of `m`. They are `<name>#0` now, and `#`
 * is reserved.
 *
 * WHAT THIS PROVES: every compiler tier emits the script recorded in
 * `f0987-raw-script-multi-output.json`, and on @bsv/sdk Spend each script
 * compares the value the contract names, not an output of the raw_script.
 *
 * WHAT IT DOES NOT PROVE: that a raw_script leaves as many values as it
 * declares; the declaration is trusted. The Zig rows need a `runar-zig` built
 * from this source (CI).
 */

interface Case {
  name: string;
  /** TypeScript source, or `ir` for a program no frontend spells. */
  source?: string;
  ir?: unknown;
  scriptHex: string;
  accept: string[];
  reject: string[];
}
const { cases } = JSON.parse(
  readFileSync(join(__dirname, 'f0987-raw-script-multi-output.json'), 'utf8'),
) as { cases: Case[] };

const SOURCE_TIERS = buildSourceTiers();
const IR_TIERS = buildIrTiers();

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0987-raw-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

/** @bsv/sdk Spend under consensus rules; a thrown validation error is a failed spend. */
function accepts(lockingHex: string, unlockingHex: string): boolean {
  try {
    return newConsensusSpend({
      ...CONSENSUS_SPEND_CONTEXT,
      lockingScript: LockingScript.fromHex(lockingHex),
      unlockingScript: UnlockingScript.fromHex(unlockingHex),
      otherInputs: [],
      outputs: [],
    }).validate();
  } catch {
    return false;
  }
}

describe('F-0987: a raw_script with several outputs compiles to the recorded script', () => {
  it('has all seven source tiers and all seven IR tiers', () => {
    expect([...SOURCE_TIERS, ...IR_TIERS].filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
    expect([SOURCE_TIERS.length, IR_TIERS.length]).toEqual([7, 7]);
  });

  cases.forEach((c, i) => {
    it(`every tier emits the recorded script: ${c.name}`, () => {
      const runs: Array<[string, typeof IR_TIERS, string]> = [];
      let ir = c.ir;
      if (c.source !== undefined) {
        const source = join(dir, `Raw${i}.runar.ts`);
        writeFileSync(source, c.source);
        runs.push(['source', SOURCE_TIERS, source]);
        ir = compile(c.source, { fileName: 'Raw.runar.ts', disableConstantFolding: true }).anf;
      }
      const irPath = join(dir, `Raw${i}.ir.json`);
      writeFileSync(irPath, JSON.stringify(ir, (_, v) => (typeof v === 'bigint' ? Number(v) : v)));
      runs.push(['--ir', IR_TIERS, irPath]);

      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const [mode, tiers, path] of runs) {
        for (const tier of tiers) {
          const { verdict, diag } = judge(tier, path);
          got[`${tier.id} ${mode}`] = verdict === 'accepted' ? diag.split('\n').pop()!.trim() : `refused: ${diag.slice(-200)}`;
          expected[`${tier.id} ${mode}`] = c.scriptHex;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);

    it(`Spend agrees: ${c.name}`, () => {
      expect(c.accept.length * c.reject.length).toBeGreaterThan(0);
      expect(c.accept.map((u) => accepts(c.scriptHex, u))).toEqual(c.accept.map(() => true));
      expect(c.reject.map((u) => accepts(c.scriptHex, u))).toEqual(c.reject.map(() => false));
    });
  });
});
