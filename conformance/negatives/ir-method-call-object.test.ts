import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import { CONSENSUS_SPEND_CONTEXT, newConsensusSpend } from '../../packages/runar-testing/src/consensus-spend.js';
import { compileFromANF, loadANFFromJSON } from '../../packages/runar-compiler/src/index.js';
import { buildIrTiers, compileHex, judge } from './tier-harness.js';

/**
 * F-0987 (rule S4) -- a `method_call` on `--ir` whose object is not `@this`.
 *
 * Stack lowering drops the slot the object names before it inlines the call.
 * In a stateless contract `v = a + 1; v = a + 5; h(b); assert(v === k)` with the
 * object changed to `v` lost the second `v`: the script accepted k = a + 1.
 *
 * WHAT THIS PROVES: every case in `ir-method-call-object-cases.json` is refused
 * by all seven compilers with one diagnostic, for each contract kind, and the
 * `@this` form still compiles to one script whose spends are right on @bsv/sdk.
 *
 * WHAT IT DOES NOT PROVE: anything about a program handed straight to a tier's
 * stack lowerer. The Zig rows need a `runar-zig` built from this source (CI).
 */

interface Ir { name: string; ir: unknown }
const CORPUS = JSON.parse(readFileSync(join(__dirname, 'ir-method-call-object-cases.json'), 'utf8')) as {
  accept: Array<Ir & { accepts: string[]; rejects: string[] }>;
  cases: Array<Ir & { error: string }>;
};
const TIERS = buildIrTiers();

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'mc-object-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
const write = (c: Ir): string => {
  const path = join(dir, `${c.name}.ir.json`);
  writeFileSync(path, JSON.stringify(c.ir));
  return path;
};

function spends(lockingHex: string, unlockingHex: string): boolean {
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

describe('F-0987: a method_call object on --ir is bound to @this only (all 7 tiers)', () => {
  it('has all seven IR tiers', () => {
    expect(TIERS.map((t) => [t.id, t.cmd !== null])).toHaveLength(7);
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of CORPUS.cases) {
    for (const tier of TIERS) {
      it(`${tier.id} refuses ${c.name}`, () => {
        const r = judge(tier, write(c));
        expect(r.verdict, r.diag.slice(0, 80)).toBe('rejected');
        expect(r.diag).toContain(c.error);
      }, 120_000);
    }
  }

  for (const a of CORPUS.accept) {
    const hex = (): string => compileFromANF(loadANFFromJSON(JSON.stringify(a.ir))).scriptHex!;
    for (const tier of TIERS) {
      it(`${tier.id} compiles ${a.name} to the TypeScript script`, () => {
        expect(compileHex(tier, write(a))).toBe(hex());
      }, 120_000);
    }
    it(`the script of ${a.name} checks the last value of v`, () => {
      expect(a.accepts.map((u) => spends(hex(), u))).toEqual(a.accepts.map(() => true));
      expect(a.rejects.map((u) => spends(hex(), u))).toEqual(a.rejects.map(() => false));
    });
  }
});
