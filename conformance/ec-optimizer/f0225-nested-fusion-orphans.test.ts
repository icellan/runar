import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import {
  CONSENSUS_SPEND_CONTEXT,
  newConsensusSpend,
} from '../../packages/runar-testing/src/consensus-spend.js';
import { Tier, buildSourceTiers, compileHex } from '../negatives/tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0225 -- an EC fusion that takes more than one sweep inside an `if` arm or a
 * loop body leaves no dead binding there.
 *
 * `ecAdd(ecMulGen(2n), ecMulGen(n - 2n))`, n the group order, becomes `ecMulGen(k)` with a minted
 * `k = 0` in one sweep and the point at infinity in the next, and then nothing
 * reads `k`. The prune of nested scopes only removed names the method had
 * referenced BEFORE the pass, which a minted name never is, so the script kept a
 * dead push of 2 to 8 bytes for each. It accepted and rejected the right spends
 * all the same: this is a size defect.
 *
 * What this proves, per available tier and in both fold modes: such a method
 * compiles to the same bytes as one that has the point at infinity written as a
 * literal, and that script executes as the source on `@bsv/sdk` Spend.
 *
 * What it does NOT prove: the case at the top level of a method, where the
 * scalar dies with an intermediate `ecMul` that N-113 removes. The size pins in
 * ec-fusion-dce.test.ts and ec-fusion-liveness.test.ts see that one.
 */

const O = `'${'00'.repeat(64)}'`;
/** The group order less 2 and less 5, written out: with folding OFF a `-2n` is
 *  not a constant, and the fusion does not fire. */
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const ZERO_SUM = `ecAdd(ecMulGen(2n), ecMulGen(${N - 2n}n))`;
/** One more fusion: 2 + 3, then + (n - 5), then the point at infinity. */
const ZERO_SUM_3 = `ecAdd(ecAdd(ecMulGen(2n), ecMulGen(3n)), ecMulGen(${N - 5n}n))`;

const contract = (z: string, z3: string): string =>
  `import { SmartContract, assert, ecAdd, ecMulGen, ecPointX } from 'runar-lang';
import type { Point } from 'runar-lang';
class Orphans extends SmartContract {
  constructor() { super(); }
  public arms(p: Point, f: bigint, ex: bigint) {
    let r: Point = p;
    if (f === 1n) { r = ${z}; } else { if (f === 2n) { r = ${z3}; } }
    assert(ecPointX(r) === ex);
  }
  public laps(p: Point, ex: bigint) {
    let r: Point = p;
    for (let i: bigint = 0n; i < 2n; i++) { r = ${z3}; }
    assert(ecPointX(r) === ex);
  }
}
`;

const GX = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const G = `40${GX}483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8`;
/** G's x as a minimal script number: little-endian, top bit clear. */
const GX_NUM = '20' + GX.match(/../g)!.reverse().join('');

// arms(p, f, ex) is method 0, laps(p, ex) is method 1. x(O) is 0.
const SPENDS: { what: string; unlock: string; ok: boolean }[] = [
  { what: 'arms f=1 gives O', unlock: `${G}510000`, ok: true },
  { what: 'arms f=1 does not give p', unlock: `${G}51${GX_NUM}00`, ok: false },
  { what: 'arms f=2 gives O', unlock: `${G}520000`, ok: true },
  { what: 'arms f=2 does not give p', unlock: `${G}52${GX_NUM}00`, ok: false },
  { what: 'arms f=3 gives p', unlock: `${G}53${GX_NUM}00`, ok: true },
  { what: 'arms f=3 does not give O', unlock: `${G}530000`, ok: false },
  { what: 'laps gives O', unlock: `${G}0051`, ok: true },
  { what: 'laps does not give p', unlock: `${G}${GX_NUM}51`, ok: false },
];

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
    return false; // a thrown validation error is a failed spend
  }
}

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);

let dir = '';
let fused = '';
let literal = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0225-'));
  fused = join(dir, 'Fused.runar.ts');
  literal = join(dir, 'Literal.runar.ts');
  writeFileSync(fused, contract(ZERO_SUM, ZERO_SUM_3));
  writeFileSync(literal, contract(O, O));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

describe('F-0225 a multi-sweep EC fusion leaves no dead binding in an if arm or a loop body', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TIERS.find((t) => t.id === 'ts')).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  for (const [label, mode] of [['fold OFF', foldOff], ['fold ON', (t: Tier) => t]] as const) {
    for (const tier of TIERS) {
      it(`${tier.id}: the same bytes as with the literal point, executing as the source (${label})`, () => {
        const hex = compileHex(mode(tier), fused);
        expect(hex).toBe(compileHex(mode(tier), literal));
        for (const s of SPENDS) expect(accepts(hex, s.unlock), s.what).toBe(s.ok);
      }, 240_000);
    }
  }
});
