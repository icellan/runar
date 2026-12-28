import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import {
  CONSENSUS_SPEND_CONTEXT,
  newConsensusSpend,
} from '../../packages/runar-testing/src/consensus-spend.js';
import { Tier, buildSourceTiers, compileHex, ALL_TIER_IDS } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0049 — `gcd(a, b)` must never return a value that is not the gcd.
 *
 * Every tier unrolls 256 Euclid rounds. The script then dropped the last
 * remainder without looking at it, so operands that need more rounds gave a
 * partial remainder: gcd(F259, F258) == 2 was accepted (the gcd is 1). The
 * script now ends the unroll with OP_NOT OP_VERIFY: it aborts unless the last
 * remainder is 0.
 *
 * Consecutive Fibonacci numbers are Euclid's worst case: gcd(F(n+1), F(n))
 * takes n - 1 rounds, and one more with the operands swapped.
 *
 * Oracle: `@bsv/sdk` Spend under consensus rules, on the hex each tier's own
 * CLI emits.
 *
 * What this proves, for every available tier, fold OFF and ON, with parameter
 * and with constant operands:
 *   - 256 rounds are enough: gcd(F258, F257) accepts 1 and rejects 0 and 2;
 *   - 257 rounds abort: neither the old partial remainder, nor the true gcd,
 *     nor 0 is accepted;
 *   - ordinary, negative and zero operands still give the gcd;
 *   - a gcd whose result is not used still aborts;
 *   - the unroll ends in OP_ENDIF OP_NOT OP_VERIFY, and every tier emits TS's
 *     bytes.
 * What it does NOT prove: anything about the off-chain runtimes and SDK
 * interpreters (each tier replays f033-math-builtins-onchain.json for that),
 * or about the Lean model.
 */

/** 256 x [OP_DUP OP_0NOTEQUAL OP_IF OP_TUCK OP_MOD OP_ENDIF]. */
const ROUNDS = '7692637d9768'.repeat(256);
const GUARDED = ROUNDS + '9169'; // OP_NOT OP_VERIFY

function fib(n: number): bigint {
  let a = 0n;
  let b = 1n;
  for (let i = 0; i < n; i++) [a, b] = [b, a + b];
  return a;
}

/** Rounds the unrolled loop needs before the remainder is 0. */
function rounds(a: bigint, b: bigint): number {
  let n = 0;
  for (; b !== 0n; n++) [a, b] = [b, a % b];
  return n;
}

/** Signed value as a minimal push. */
function push(v: bigint): string {
  if (v === 0n) return '00';
  if (v === -1n) return '4f';
  if (v >= 1n && v <= 16n) return (0x50 + Number(v)).toString(16);
  const out: number[] = [];
  for (let x = v < 0n ? -v : v; x > 0n; x >>= 8n) out.push(Number(x & 0xffn));
  if (out[out.length - 1]! & 0x80) out.push(0);
  if (v < 0n) out[out.length - 1]! |= 0x80;
  if (out.length > 75) throw new Error('push: operand > 75 bytes');
  return Buffer.from([out.length, ...out]).toString('hex');
}

function accepts(lockingHex: string, unlockingHex: string): boolean {
  try {
    return newConsensusSpend({
      ...CONSENSUS_SPEND_CONTEXT,
      lockingScript: LockingScript.fromHex(lockingHex),
      unlockingScript: UnlockingScript.fromHex(unlockingHex),
      otherInputs: [],
      outputs: [],
    }).validate();
  } catch (e) {
    // Only the engine's own verdict counts as a refused spend.
    if (e instanceof Error && /^Script evaluation error/.test(e.message)) return false;
    throw e;
  }
}

const PARAM_SRC = `import { SmartContract, assert, gcd } from 'runar-lang';
class F0049Gcd extends SmartContract {
  constructor() { super(); }
  public check(a: bigint, b: bigint, expected: bigint) {
    assert(gcd(a, b) === expected);
  }
}
`;

const UNUSED_SRC = `import { SmartContract, assert, gcd } from 'runar-lang';
class F0049GcdUnused extends SmartContract {
  constructor() { super(); }
  public check(a: bigint, b: bigint) {
    const g: bigint = gcd(a, b);
    assert(a !== 0n);
  }
}
`;

/** Constant operands: under fold ON the folder decides, else the script. */
const constSrc = (a: bigint, b: bigint) => `import { SmartContract, assert, gcd } from 'runar-lang';
class F0049GcdConst extends SmartContract {
  constructor() { super(); }
  public check(expected: bigint) {
    const g: bigint = gcd(${a}n, ${b}n);
    assert(g === expected);
  }
}
`;

const EXACT: [bigint, bigint, bigint][] = [
  [fib(258), fib(257), 1n],
  [-fib(258), -fib(257), 1n],
  [3n * fib(258), 3n * fib(257), 3n],
  [462n, 1071n, 21n],
  [12n, -18n, 6n],
  [0n, 0n, 0n],
  [0n, -5n, 5n],
  [-7n, 0n, 7n],
];

/** Operands past the unroll, and the partial remainder the old script returned. */
const ABORTS: [string, bigint, bigint, bigint][] = [
  ['F259, F258', fib(259), fib(258), 2n],
  ['F257, F258 (operands swapped)', fib(257), fib(258), 2n],
  ['-F259, F258', -fib(259), fib(258), 2n],
  ['F300, F299', fib(300), fib(299), 701408733n],
  // The last remainder, F(543), is itself 377 bits: OP_NOT reads a wide number.
  ['F800, F799', fib(800), fib(799), fib(544)],
];

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const TS_TIER = TIERS.find((t) => t.id === 'ts');
const MODES: { label: string; tier: (t: Tier) => Tier }[] = [
  { label: 'fold OFF', tier: foldOff },
  { label: 'fold ON', tier: (t) => t },
];

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0049-gcd-'));
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const SOURCES = {
  param: PARAM_SRC,
  unused: UNUSED_SRC,
  constIn: constSrc(fib(258), fib(257)),
  constOut: constSrc(fib(259), fib(258)),
};
type Name = keyof typeof SOURCES;
const NAMES = Object.keys(SOURCES) as Name[];

function compileAll(tier: Tier): Record<Name, string> {
  const out = {} as Record<Name, string>;
  for (const n of NAMES) {
    const p = join(dir, `${n}.runar.ts`);
    writeFileSync(p, SOURCES[n]);
    out[n] = compileHex(tier, p);
  }
  return out;
}

describe('F-0049 gcd aborts when 256 Euclid rounds are not enough — seven tiers, executed on @bsv/sdk', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TS_TIER).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(ALL_TIER_IDS.length);
  });

  it('preconditions: the vectors sit on both sides of 256 rounds', () => {
    expect(rounds(fib(258), fib(257))).toBe(256);
    expect(rounds(fib(259), fib(258))).toBe(257);
    expect(rounds(fib(257), fib(258))).toBe(257);
    expect(rounds(fib(300), fib(299))).toBeGreaterThan(256);
  });

  for (const mode of MODES) {
    describe(mode.label, () => {
      let ts: Record<Name, string>;
      beforeAll(() => {
        ts = compileAll(mode.tier(TS_TIER!));
      }, 240_000);

      for (const tier of TIERS) {
        it(`${tier.id}: exact within 256 rounds, aborts past them, TS bytes`, () => {
          const hex = tier.id === 'ts' ? ts : compileAll(mode.tier(tier));
          const spend = (a: bigint, b: bigint, e: bigint) => accepts(hex.param, push(a) + push(b) + push(e));

          for (const [a, b, g] of EXACT) {
            expect(spend(a, b, g), `gcd(${a}, ${b}) = ${g} rejected`).toBe(true);
            expect(spend(a, b, g + 1n), `gcd(${a}, ${b}) = ${g + 1n} accepted`).toBe(false);
            expect(spend(a, b, g - 1n), `gcd(${a}, ${b}) = ${g - 1n} accepted`).toBe(false);
          }
          for (const [label, a, b, partial] of ABORTS) {
            for (const e of [partial, 1n, 0n]) {
              expect(spend(a, b, e), `gcd(${label}) = ${e} accepted (must abort)`).toBe(false);
            }
          }

          expect(accepts(hex.constIn, push(1n)), 'const gcd(F258, F257) = 1 rejected').toBe(true);
          expect(accepts(hex.constIn, push(2n)), 'const gcd(F258, F257) = 2 accepted').toBe(false);
          for (const e of [2n, 1n, 0n]) {
            expect(accepts(hex.constOut, push(e)), `const gcd(F259, F258) = ${e} accepted (must abort)`).toBe(false);
          }

          expect(accepts(hex.unused, push(fib(258)) + push(fib(257))), 'unused gcd within 256 rounds rejected').toBe(true);
          expect(accepts(hex.unused, push(fib(259)) + push(fib(258))), 'unused gcd past 256 rounds accepted').toBe(false);

          expect(hex.param.split(GUARDED).length - 1, 'one guarded unroll').toBe(1);
          for (const n of NAMES) expect(hex[n], `${n} bytes`).toBe(ts[n]);
        }, 240_000);
      }
    });
  }
});
