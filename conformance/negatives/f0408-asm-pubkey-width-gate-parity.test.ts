import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import {
  CONSENSUS_SPEND_CONTEXT,
  newConsensusSpend,
} from '../../packages/runar-testing/src/consensus-spend.js';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { buildIrTiers, buildSourceTiers, judge } from './tier-harness.js';

/**
 * F-0408 -- `asm()` with `in_arity > 0` is a use of every PubKey parameter of
 * the public method that reaches it.
 *
 * asm takes its operands by stack position, so the bytes it consumes may be the
 * key. The #180 / #213 / D13 width gate follows `load_param` bindings and saw no
 * use there: compiled source carried no gate, a spender could hand asm a key
 * with extra bytes, and `--ir` refused the ANF of the same source.
 *
 * WHAT THIS PROVES: every compiler tier emits the script recorded in
 * `f0408-asm-pubkey-width-gate.json`, from source and from that source's ANF on
 * `--ir`. On @bsv/sdk Spend those scripts take a 33-byte key and refuse one of
 * another length, also when asm sits in an if arm, a loop or a private helper.
 * asm that takes no input leaves a verified key without a gate.
 *
 * WHAT IT DOES NOT PROVE: that a gated key is a valid public key, or that a body
 * reads no deeper than its declared in_arity; the declaration is trusted. The
 * Zig rows need a `runar-zig` built from this source (CI).
 */

interface Case {
  name: string;
  source: string;
  scriptHex: string;
  accept: string[];
  reject: string[];
}
const { cases } = JSON.parse(
  readFileSync(join(__dirname, 'f0408-asm-pubkey-width-gate.json'), 'utf8'),
) as { cases: Case[] };

const SOURCE_TIERS = buildSourceTiers();
const IR_TIERS = buildIrTiers();

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0408-asm-'));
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

describe('F-0408: asm() that takes stack input makes a PubKey parameter width-gated', () => {
  it('has all seven source tiers and all seven IR tiers', () => {
    expect([...SOURCE_TIERS, ...IR_TIERS].filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
    expect([SOURCE_TIERS.length, IR_TIERS.length]).toEqual([7, 7]);
  });

  cases.forEach((c, i) => {
    it(`every tier emits the recorded script: ${c.name}`, () => {
      const source = join(dir, `AsmKey${i}.runar.ts`);
      writeFileSync(source, c.source);
      const r = compile(c.source, { fileName: 'AsmKey.runar.ts', disableConstantFolding: true });
      const ir = join(dir, `AsmKey${i}.ir.json`);
      writeFileSync(ir, JSON.stringify(r.anf, (_, v) => (typeof v === 'bigint' ? Number(v) : v)));

      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const [mode, tiers, path] of [['source', SOURCE_TIERS, source], ['--ir', IR_TIERS, ir]] as const) {
        for (const tier of tiers) {
          const { verdict, diag } = judge(tier, path);
          got[`${tier.id} ${mode}`] = verdict === 'accepted' ? diag.split('\n').pop()!.trim() : `refused: ${diag.slice(-200)}`;
          expected[`${tier.id} ${mode}`] = c.scriptHex;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);

    if (c.accept.length + c.reject.length > 0) {
      it(`Spend takes only 33-byte keys: ${c.name}`, () => {
        const r = compile(c.source, { fileName: 'AsmKey.runar.ts', disableConstantFolding: true });
        expect(c.accept.map((u) => accepts(r.scriptHex!, u))).toEqual(c.accept.map(() => true));
        expect(c.reject.map((u) => accepts(r.scriptHex!, u))).toEqual(c.reject.map(() => false));
      });
    }
  });
});
