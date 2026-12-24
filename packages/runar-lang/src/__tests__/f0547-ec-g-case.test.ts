import { describe, it, expect } from 'vitest';
import { EC_G, ecMulGen, ecAdd, ecMul, ecNegate } from '../runtime/index.js';

/**
 * F-0547 (CL-BUG-131): runar-lang's native runtime represents a Point as a
 * hex string and compares Points with `===`, so case matters. The EC builtins
 * produce lower-case hex, while EC_G was written in upper case, so
 * `ecMulGen(1n) === EC_G` was false although the points are equal (in Script,
 * where they are bytes, it is true).
 *
 * What this proves: EC_G is the lower-case encoding the runtime EC builtins
 * produce, so the generator compares equal to what they compute.
 * What it does NOT prove: that a Point a user writes in upper case compares
 * equal to a computed one; Point literals are not normalised.
 */
describe('F-0547: EC_G compares equal to the runtime-computed generator', () => {
  it('ecMulGen(1n) === EC_G', () => {
    expect(ecMulGen(1n) === EC_G).toBe(true);
  });

  it('ecMul(EC_G, 1n) === EC_G and G + G - G === G', () => {
    expect(ecMul(EC_G, 1n) === EC_G).toBe(true);
    const twoG = ecAdd(EC_G, EC_G);
    expect(ecAdd(twoG, ecNegate(EC_G)) === EC_G).toBe(true);
  });

  it('EC_G is lower-case hex', () => {
    const g = EC_G as unknown as string;
    expect(g).toBe(g.toLowerCase());
  });
});
