import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import { CONSENSUS_SPEND_CONTEXT, newConsensusSpend } from '../../packages/runar-testing/src/consensus-spend.js';
import { REPO, buildIrTiers, judge } from './tier-harness.js';

/**
 * F-0529 follow-up -- an `--ir` constructor marked `isPublic: true` next to a
 * real public method.
 *
 * The constructor is no spend method. Six tiers skip it by name when they lower
 * methods; Zig skipped it only when the flag was false, so it became method 0
 * of the dispatch. When the constructor ends with an assert, that arm spends
 * without a key. `ir-public-constructor.test.ts` covers the contract that has
 * no other public method.
 *
 * WHAT THIS PROVES: every tier emits the script recorded in
 * `f0529-public-constructor.json`, which is the golden of the unmarked program,
 * and @bsv/sdk Spend refuses the unlocking scripts that spend the output an old
 * Zig build produced.
 *
 * WHAT IT DOES NOT PROVE: anything about a `runar-zig` not built from this
 * source. A local build that predates the fix fails the Zig row.
 */

interface Case {
  name: string;
  fixture: string;
  ir: { methods: Array<{ name: string; isPublic: boolean }> };
  scriptHex: string;
  accept: string[];
  reject: string[];
}
const { cases } = JSON.parse(
  readFileSync(join(__dirname, 'f0529-public-constructor.json'), 'utf8'),
) as { cases: Case[] };

/**
 * What a Zig build of 2026-12-11 printed, and a key-less spend of it. The first
 * case is absent: its arm failed the clean-stack rule, and lowering has refused
 * it since F-0529.
 */
const OLD_ZIG: Record<string, { scriptHex: string; unlock: string }> = {
  'arithmetic, constructor marked public and ending with an assert': {
    scriptHex: '76009c63750000537a755177777767519d6e9352795279945379537995547a547a96537a537a937b937c93009c68',
    unlock: '515100',
  },
  'multi-method, constructor marked public and ending with an assert': {
    scriptHex:
      '76009c6375000000557a7500557a755177777777776776519c637552958b5aa06900ac67529d00ac6868',
    unlock: '51515100',
  },
};

const TIERS = buildIrTiers();

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0529-ctor-'));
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

describe('F-0529: a constructor marked public is not a spend method on --ir', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
    expect(TIERS).toHaveLength(7);
    const names = cases.map((c) => c.name);
    expect(names).toHaveLength(3);
    expect(names).toEqual(expect.arrayContaining(Object.keys(OLD_ZIG)));
  });

  cases.forEach((c, i) => {
    it(`the case is marked, and its script is the fixture's golden: ${c.name}`, () => {
      const publics = c.ir.methods.filter((m) => m.isPublic).map((m) => m.name);
      expect(publics).toContain('constructor');
      expect(publics.length).toBeGreaterThan(1);
      const golden = readFileSync(join(REPO, 'conformance/tests', c.fixture, 'expected-script.hex'), 'utf8');
      expect(c.scriptHex).toBe(golden.trim());
    });

    for (const tier of TIERS) {
      it(`${tier.id} emits the recorded script: ${c.name}`, () => {
        const path = join(dir, `Ctor${i}.ir.json`);
        writeFileSync(path, JSON.stringify(c.ir));
        const { verdict, diag } = judge(tier, path);
        expect(verdict === 'accepted' ? diag.split('\n').pop()!.trim() : `refused: ${diag.slice(-200)}`).toBe(c.scriptHex);
      }, 200_000);
    }

    it(`Spend agrees: ${c.name}`, () => {
      expect(c.accept.map((u) => accepts(c.scriptHex, u))).toEqual(c.accept.map(() => true));
      expect(c.reject.map((u) => accepts(c.scriptHex, u))).toEqual(c.reject.map(() => false));
    });

    const old = OLD_ZIG[c.name];
    if (!old) return;
    it(`the extra dispatch arm spends without a key, the recorded script does not: ${c.name}`, () => {
      expect(c.reject).toContain(old.unlock);
      expect(accepts(old.scriptHex, old.unlock)).toBe(true);
      expect(accepts(c.scriptHex, old.unlock)).toBe(false);
    });
  });
});
