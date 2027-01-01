import { describe, expect, it } from 'vitest';
import { merkleRootHash256, merkleRootSha256 } from '../runtime/index.js';
import type { ByteString } from '../types.js';

/**
 * F-0896: the Merkle root mocks took any depth, index and proof length. The
 * compiler refuses a depth outside 1..64, and the script aborts on an index
 * outside [0, 2^depth) and on a proof that is not 32 * depth bytes (executed in
 * packages/runar-testing/src/__tests__/r120-merkle-index-domain.test.ts).
 */
describe.each([
  ['merkleRootSha256', merkleRootSha256],
  ['merkleRootHash256', merkleRootHash256],
])('F-0896: %s', (_name, root) => {
  const leaf = '11'.repeat(32) as ByteString;
  const proof = (n: number) => '22'.repeat(n) as ByteString;

  it('refuses what the script refuses', () => {
    expect(root(leaf, proof(64), 3n, 2n)).toHaveLength(64); // the last leaf is in the domain
    for (const index of [4n, -1n, 1n << 40n]) {
      expect(() => root(leaf, proof(64), index, 2n)).toThrow('is outside [0, 2^2)');
    }
    for (const len of [32, 63, 65]) {
      expect(() => root(leaf, proof(len), 0n, 2n)).toThrow('expected exactly 64 (32 * depth)');
    }
    for (const depth of [0n, -1n, 65n]) {
      expect(() => root(leaf, proof(0), 0n, depth)).toThrow('depth must be between 1 and 64');
    }
    expect(root(leaf, proof(64 * 32), (1n << 63n) - 1n, 64n)).toHaveLength(64); // depth 64 is allowed
  });
});
