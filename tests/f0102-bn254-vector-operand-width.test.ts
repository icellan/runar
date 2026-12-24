/**
 * F-0102 (AG-BUG-066, second half): the BN254 research vectors in
 * `tests/vectors/bn254_*.json` are the ENTIRE oracle for the Go-tier BN254
 * field / G1 codegen (cross-tier parity is vacuous for a Go-only family). The
 * generator (`tests/generate-vectors/bn254/main.go`) drew every random operand
 * with `SetUint64(rng.Uint64())`, so every random case had operands below 2^64:
 *
 *   - fp_mul: a*b < 2^128 < p, so no random product ever reduced mod p;
 *   - fp_add / fp_sub: no random sum ever wrapped past p, no difference
 *     wrapped below 0 except by a sub-2^64 amount;
 *   - G1 scalar_mul: no random scalar touched the upper ~190 bits.
 *
 * Only a handful of hand-written edge cases (p-1 based) exercised full width.
 * This gate requires a real body of full-width operands in each file, so a
 * reduction bug in the upper limbs cannot hide behind the 64-bit randoms.
 *
 * What this proves: the checked-in vectors contain at least MIN_WIDE cases per
 * op whose operands are all above 2^250 (and, for add/mul, cases whose exact
 * integer result is >= p, i.e. a reduction really happens). Whether the Go
 * codegen PASSES on them is proven by the Go consumers
 * (compilers/go/codegen/script_correctness_test.go TestBN254Field*_Script,
 * packages/runar-go/bn254_vectors_test.go *_GnarkVectors), not here.
 *
 * What it does NOT prove: adversarial off-curve / small-subgroup G2 inputs
 * (the other part of AG-BUG-066) — those stay open.
 */

import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const vectorsDir = resolve(dirname(fileURLToPath(import.meta.url)), 'vectors');
const P = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
const WIDE = 1n << 250n;
/** An absolute floor, not a ratio: the files keep their small/edge cases. */
const MIN_WIDE = 20;

interface FpVector {
  op: string;
  a: string;
  b?: string;
  expected: string;
  description: string;
}

function loadFp(name: string): FpVector[] {
  const f = JSON.parse(readFileSync(resolve(vectorsDir, name), 'utf8')) as { vectors: FpVector[] };
  return f.vectors;
}

const big = (h: string): bigint => BigInt('0x' + h);

describe('F-0102: BN254 research vectors carry full-width operands', () => {
  for (const [file, binary] of [
    ['bn254_fp_add.json', true],
    ['bn254_fp_sub.json', true],
    ['bn254_fp_mul.json', true],
    ['bn254_fp_inv.json', false],
  ] as const) {
    it(`${file}: at least ${MIN_WIDE} vectors with every operand > 2^250`, () => {
      const vecs = loadFp(file);
      const wide = vecs.filter(
        (v) => big(v.a) > WIDE && (!binary || (v.b !== undefined && big(v.b) > WIDE)),
      );
      expect(wide.length, `${file}: ${wide.length} full-width vectors of ${vecs.length}`).toBeGreaterThanOrEqual(
        MIN_WIDE,
      );
      // Canonical encoding: every operand and result is reduced.
      for (const v of vecs) {
        expect(big(v.a) < P, `${file} ${v.description}: a not canonical`).toBe(true);
        if (v.b !== undefined) expect(big(v.b) < P, `${file} ${v.description}: b`).toBe(true);
        expect(big(v.expected) < P, `${file} ${v.description}: expected`).toBe(true);
      }
    });
  }

  it('fp_add / fp_mul: random full-width cases really reduce mod p', () => {
    const reducing = (file: string, f: (a: bigint, b: bigint) => bigint): number =>
      loadFp(file).filter((v) => v.description.startsWith('random') && f(big(v.a), big(v.b!)) >= P).length;
    expect(reducing('bn254_fp_add.json', (a, b) => a + b)).toBeGreaterThanOrEqual(5);
    expect(reducing('bn254_fp_mul.json', (a, b) => a * b)).toBeGreaterThanOrEqual(MIN_WIDE);
  });

  it(`bn254_g1.json: at least ${MIN_WIDE} scalar_mul vectors with a scalar > 2^250`, () => {
    const f = JSON.parse(readFileSync(resolve(vectorsDir, 'bn254_g1.json'), 'utf8')) as {
      vectors: Array<{ op: string; scalar?: string }>;
    };
    const wide = f.vectors.filter((v) => v.op === 'scalar_mul' && v.scalar !== undefined && big(v.scalar) > WIDE);
    expect(wide.length).toBeGreaterThanOrEqual(MIN_WIDE);
  });
});
