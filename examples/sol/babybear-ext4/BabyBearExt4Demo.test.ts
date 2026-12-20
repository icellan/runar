import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'BabyBearExt4Demo.runar.sol'), 'utf8');
const FILE_NAME = 'BabyBearExt4Demo.runar.sol';

// Multiplication by the Ext4 identity (1, 0, 0, 0) leaves (a0, a1, a2, a3)
// unchanged, which lets us pin a known-good vector without reaching for the
// full Ext4 mul reference.
describe('BabyBearExt4Demo (Solidity)', () => {
  it('compiles via TestContract.fromSource', () => {
    const c = TestContract.fromSource(source, {}, FILE_NAME);
    expect(c).toBeDefined();
  });

  it('checkMul: (7,11,13,17) * (1,0,0,0) = (7,11,13,17)', () => {
    const c = TestContract.fromSource(source, {}, FILE_NAME);
    const r = c.call('checkMul', {
      a0: 7n, a1: 11n, a2: 13n, a3: 17n,
      b0: 1n, b1: 0n, b2: 0n, b3: 0n,
      e0: 7n, e1: 11n, e2: 13n, e3: 17n,
    });
    expect(r.success).toBe(true);
  });

  it('checkMul rejects a wrong product', () => {
    const c = TestContract.fromSource(source, {}, FILE_NAME);
    const r = c.call('checkMul', {
      a0: 7n, a1: 11n, a2: 13n, a3: 17n,
      b0: 1n, b1: 0n, b2: 0n, b3: 0n,
      e0: 0n, e1: 0n, e2: 0n, e3: 0n,
    });
    expect(r.success).toBe(false);
  });
});

// F-1028 / F-1030: independently computed Ext4 vectors (BabyBear p = 2013265921,
// quartic extension x^4 = 11). The identity-only tests above cannot catch a wrong
// reduction (x^4 = 11), a missing coefficient term, or a missing output comparison.
//
// Reference values: the mul vector below was computed with a plain-Python
// schoolbook product + reduction (4x4 convolution, x^(4+k) -> 11*x^k) that shares no
// code with the repo; the same reference reproduces all 226 vectors of
// tests/vectors/babybear_ext4_mul.json. The fold vector is the Plonky3-generated
// "generator power: x = g^1" row of tests/vectors/fri_colinearity.json (x = 31, distinct
// f(x) / f(-x), non-scalar alpha), re-derived by the same Python reference.
//
// Each tuple is accepted as a control, then every single expected coordinate is
// mutated alone (+1 mod p) and must be rejected, so removing ANY one of the four
// per-coordinate assertions makes exactly one row fail. Interpreter-level only:
// this proves the contract's assertion structure + builtin semantics against the
// reference, not emitted-Script behaviour.
const MUL_A = [2013265920n, 2013265919n, 2013265900n, 1234567n]; // three coefficients within 21 of p
const MUL_B = [2013265919n, 2013265918n, 7n, 2013265800n];
const MUL_E = [1972526257n, 95089617n, 370057285n, 2010796957n];

const FOLD_X = 31n;
const FOLD_FX = [1082605915n, 1318806220n, 797456116n, 1030451475n];
const FOLD_FNX = [1911913n, 1095584267n, 552172615n, 686283703n];
const FOLD_ALPHA = [151366831n, 679764828n, 1591477843n, 518711627n];
const FOLD_EG = [1199941803n, 1032289871n, 927308593n, 1013705011n];

const FIELD_P = 2013265921n;
// [row name, mutated coordinate index, or -1 for the unmodified control]
const MUTATIONS: Array<[string, number]> = [
  ['control (valid tuple)', -1],
  ['coordinate 0 + 1', 0],
  ['coordinate 1 + 1', 1],
  ['coordinate 2 + 1', 2],
  ['coordinate 3 + 1', 3],
];
function mutate(e: bigint[], i: number): bigint[] {
  return e.map((v, k) => (k === i ? (v + 1n) % FIELD_P : v));
}

describe('BabyBearExt4Demo (Solidity) independent Ext4 vectors', () => {
  it.each(MUTATIONS)('checkMul reduced near-modulus product: %s', (_name, i) => {
    const c = TestContract.fromSource(source, {}, FILE_NAME);
    const e = mutate(MUL_E, i);
    const r = c.call('checkMul', {
      a0: MUL_A[0], a1: MUL_A[1], a2: MUL_A[2], a3: MUL_A[3],
      b0: MUL_B[0], b1: MUL_B[1], b2: MUL_B[2], b3: MUL_B[3],
      e0: e[0], e1: e[1], e2: e[2], e3: e[3],
    });
    expect(r.success).toBe(i === -1);
  });

  it.each(MUTATIONS)('checkFriFold Plonky3 vector: %s', (_name, i) => {
    const c = TestContract.fromSource(source, {}, FILE_NAME);
    const eg = mutate(FOLD_EG, i);
    const r = c.call('checkFriFold', {
      x: FOLD_X,
      fx0: FOLD_FX[0], fx1: FOLD_FX[1], fx2: FOLD_FX[2], fx3: FOLD_FX[3],
      fnx0: FOLD_FNX[0], fnx1: FOLD_FNX[1], fnx2: FOLD_FNX[2], fnx3: FOLD_FNX[3],
      a0: FOLD_ALPHA[0], a1: FOLD_ALPHA[1], a2: FOLD_ALPHA[2], a3: FOLD_ALPHA[3],
      eg0: eg[0], eg1: eg[1], eg2: eg[2], eg3: eg[3],
    });
    expect(r.success).toBe(i === -1);
  });
});
