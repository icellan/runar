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
 * F-0044 — `ecPointX`, `ecPointY`, `ecEncodeCompressed`, `p256EncodeCompressed`
 * and `p384EncodeCompressed` must refuse a coordinate that is not below p.
 *
 * They checked the width only, so one point had several accepted spellings:
 * (x, y + p) compressed to the key of -P (p is odd, so the parity byte flips),
 * and (x + p, y) gave another x and another key. A nullifier or a key hash
 * could be passed twice with one point.
 *
 * Oracle: `@bsv/sdk` Spend under consensus rules, on the hex each tier's own
 * CLI emits.
 *
 * What this proves, for every available tier, fold OFF and ON:
 *   - each builtin aborts when x >= p or y >= p, whatever result the spender
 *     claims for it, also when the result is not used;
 *   - every coordinate up to p - 1 still gives the exact value, off-curve
 *     points and the point at infinity included;
 *   - every tier emits TS's bytes.
 * What it does NOT prove: anything about the off-chain runtimes (each tier
 * replays n111-ec-operand-gates-onchain.json for that), or about the Lean
 * model. The builtins still have no on-curve check: `ecOnCurve` is that check.
 */

const SECP_P = 2n ** 256n - 2n ** 32n - 977n;
const P256_P = 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n;
const P384_P = 2n ** 384n - 2n ** 128n - 2n ** 96n + 2n ** 32n - 1n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

function modpow(b: bigint, e: bigint, m: bigint): bigint {
  let r = 1n;
  for (b %= m; e > 0n; e >>= 1n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
  }
  return r;
}

/** (CBRT, 1) is on secp256k1: x^3 = 1 - 7. The finding's own vector. */
const CBRT = modpow(SECP_P - 6n, (SECP_P + 2n) / 9n, SECP_P);

const be = (v: bigint, width: number) => v.toString(16).padStart(width * 2, '0');

/** Minimal push of a byte string of 0 or 2..255 bytes. */
function pushBytes(hex: string): string {
  const n = hex.length / 2;
  if (n < 2 || n > 255) throw new Error('pushBytes: length outside 2..255');
  return (n <= 75 ? '' : '4c') + n.toString(16).padStart(2, '0') + hex;
}

/** Minimal push of a non-negative number. */
function pushNum(v: bigint): string {
  if (v === 0n) return '00';
  if (v <= 16n) return (0x50 + Number(v)).toString(16);
  const out: number[] = [];
  for (let x = v; x > 0n; x >>= 8n) out.push(Number(x & 0xffn));
  if (out[out.length - 1]! & 0x80) out.push(0);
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

interface Builtin {
  fn: string;
  type: 'Point' | 'P256Point' | 'P384Point';
  result: 'bigint' | 'ByteString';
  p: bigint;
  width: number;
  /** The unlocking push of the raw answer: what the script gave before F-0044. */
  answer: (x: bigint, y: bigint) => string;
}

const compressed = (width: number) => (x: bigint, y: bigint) =>
  pushBytes((y & 1n ? '03' : '02') + be(x, width));

const BUILTINS: Builtin[] = [
  { fn: 'ecPointX', type: 'Point', result: 'bigint', p: SECP_P, width: 32, answer: (x) => pushNum(x) },
  { fn: 'ecPointY', type: 'Point', result: 'bigint', p: SECP_P, width: 32, answer: (_x, y) => pushNum(y) },
  { fn: 'ecEncodeCompressed', type: 'Point', result: 'ByteString', p: SECP_P, width: 32, answer: compressed(32) },
  { fn: 'p256EncodeCompressed', type: 'P256Point', result: 'ByteString', p: P256_P, width: 32, answer: compressed(32) },
  { fn: 'p384EncodeCompressed', type: 'P384Point', result: 'ByteString', p: P384_P, width: 48, answer: compressed(48) },
];

/** Two methods per builtin: the result is compared, or the result is not used. */
const SOURCE = `import {
  SmartContract, assert, Point, P256Point, P384Point, ByteString, ${BUILTINS.map((b) => b.fn).join(', ')},
} from 'runar-lang';
class F0044EcRange extends SmartContract {
  constructor() { super(); }
${BUILTINS.map((b, i) => `
  public check${i}(p: ${b.type}, expected: ${b.result}) {
    assert(${b.fn}(p) === expected);
  }
  public unused${i}(p: ${b.type}, flag: bigint) {
    const v: ${b.result} = ${b.fn}(p);
    assert(flag === 1n);
  }`).join('')}
}
`;

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const TS_TIER = TIERS.find((t) => t.id === 'ts');
const MODES: { label: string; tier: (t: Tier) => Tier }[] = [
  { label: 'fold OFF', tier: foldOff },
  { label: 'fold ON', tier: (t) => t },
];

let dir = '';
let src = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0044-ec-'));
  src = join(dir, 'F0044EcRange.runar.ts');
  writeFileSync(src, SOURCE);
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe('F-0044 EC encode and coordinate builtins refuse a coordinate >= p — seven tiers, executed on @bsv/sdk', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TS_TIER).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(ALL_TIER_IDS.length);
  });

  it('precondition: (CBRT, 1) is on secp256k1 and its alias (CBRT, 1 + p) has the other parity', () => {
    expect(modpow(CBRT, 3n, SECP_P)).toBe(SECP_P - 6n);
    const enc = compressed(32);
    expect(enc(CBRT, 1n + SECP_P)).toBe(enc(CBRT, SECP_P - 1n));
    expect(enc(CBRT, 1n + SECP_P)).not.toBe(enc(CBRT, 1n));
  });

  for (const mode of MODES) {
    describe(mode.label, () => {
      let ts = '';
      beforeAll(() => {
        ts = compileHex(mode.tier(TS_TIER!), src);
      }, 240_000);

      for (const tier of TIERS) {
        it(`${tier.id}: exact below p, aborts from p on, TS bytes`, () => {
          const hex = tier.id === 'ts' ? ts : compileHex(mode.tier(tier), src);
          // Collected, not thrown one by one: a red run names every bad row.
          const wrong: string[] = [];

          BUILTINS.forEach((b, i) => {
            const { p, width } = b;
            const max = 2n ** BigInt(width * 8) - 1n;
            const point = (x: bigint, y: bigint) => pushBytes(be(x, width) + be(y, width));
            const check = (pt: string, answer: string) => accepts(hex, pt + answer + pushNum(BigInt(2 * i)));
            const unused = (pt: string) => accepts(hex, pt + '51' + pushNum(BigInt(2 * i + 1)));

            const good: [string, bigint, bigint][] = [
              ['the point at infinity', 0n, 0n],
              ['off-curve (5, 7)', 5n, 7n],
              ['off-curve (5, 8)', 5n, 8n],
              ['(p-1, p-1)', p - 1n, p - 1n],
              ['(p-1, 0)', p - 1n, 0n],
              ['(0, p-1)', 0n, p - 1n],
            ];
            if (b.type === 'Point') good.push(['G', GX, GY], ['(cbrt(-6), 1)', CBRT, 1n]);
            for (const [label, x, y] of good) {
              if (!check(point(x, y), b.answer(x, y))) wrong.push(`${b.fn}(${label}) rejected`);
              if (check(point(x, y), b.answer(x ^ 1n, y ^ 1n))) wrong.push(`${b.fn}(${label}) wrong answer accepted`);
              if (!unused(point(x, y))) wrong.push(`unused ${b.fn}(${label}) rejected`);
            }

            const bad: [string, bigint, bigint][] = [
              ['x = p', p, 8n],
              ['y = p', 5n, p],
              ['x + p', p + 5n, 8n],
              ['y + p', 5n, p + 8n],
              ['x + p, y + p', p + 5n, p + 8n],
              ['x all ones', max, 8n],
              ['y all ones', 5n, max],
            ];
            if (b.type === 'Point') bad.push(['the finding: (cbrt(-6), 1 + p)', CBRT, 1n + p]);
            for (const [label, x, y] of bad) {
              // The raw answer (accepted before F-0044) and the reduced one.
              if (check(point(x, y), b.answer(x, y))) wrong.push(`${b.fn}(${label}) raw answer accepted`);
              if (check(point(x, y), b.answer(x % p, y % p))) wrong.push(`${b.fn}(${label}) reduced answer accepted`);
              if (unused(point(x, y))) wrong.push(`unused ${b.fn}(${label}) accepted`);
            }

            // The width gate (CL-BUG-095) must survive.
            const g = be(5n, width) + be(7n, width);
            for (const [label, blob] of [['one byte short', g.slice(0, -2)], ['one byte long', g + '00']] as const) {
              if (check(pushBytes(blob), b.answer(5n, 7n))) wrong.push(`${b.fn}(${label}) accepted`);
              if (unused(pushBytes(blob))) wrong.push(`unused ${b.fn}(${label}) accepted`);
            }
          });

          expect(wrong).toEqual([]);
          expect(hex, `${tier.id} bytes`).toBe(ts);
        }, 240_000);
      }
    });
  }
});
