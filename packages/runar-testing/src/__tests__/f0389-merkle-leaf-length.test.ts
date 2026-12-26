import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { compile } from 'runar-compiler';
import { ScriptVM, TestContract } from '../index.js';

/**
 * F-0389 (AG-BUG-080) -- the reference interpreter hashed a Merkle leaf that is
 * not 32 bytes as if it were.
 *
 * The emitted script computes `hash(leaf || sibling)` (or the reverse) with
 * OP_CAT, whatever the leaf length. The interpreter copied both halves into a
 * fixed 64-byte buffer instead, so at the first level a short leaf was
 * zero-padded and a long one overwritten by its sibling: a root no script
 * computes, and a RangeError when the long leaf went on the right.
 *
 * What this proves: for leaves of 0, 31, 33 and 64 bytes at every index of a
 * depth-2 tree, `TestContract` and the compiled script (run on @bsv/sdk's
 * `Spend`) accept the same root, the one an independent walk computes, and both
 * refuse the root of the zero-padded / truncated leaf.
 * What it does NOT prove: that a leaf SHOULD be allowed to have another length.
 * Neither engine gates it. Adding that gate changes the emitted bytes of every
 * tier and is a separate decision; this only makes the two engines agree.
 */

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const DEPTH = 2;
const proof = Buffer.concat([Buffer.alloc(32, 1), Buffer.alloc(32, 2)]);

function walk(leaf: Uint8Array, index: number, double: boolean): string {
  let cur = Buffer.from(leaf);
  for (let i = 0; i < DEPTH; i++) {
    const sib = proof.subarray(i * 32, (i + 1) * 32);
    const pre = (index >> i) & 1 ? Buffer.concat([sib, cur]) : Buffer.concat([cur, sib]);
    cur = createHash('sha256').update(pre).digest();
    if (double) cur = createHash('sha256').update(cur).digest();
  }
  return hex(cur);
}

/** `leaf` forced to 32 bytes: zero-padded, or cut. */
function forced32(leaf: Uint8Array): Uint8Array {
  const out = new Uint8Array(32);
  out.set(leaf.subarray(0, 32));
  return out;
}

const push = (b: Uint8Array) => {
  if (b.length === 0) return '00';
  return (b.length > 75 ? '4c' : '') + b.length.toString(16).padStart(2, '0') + hex(b);
};

describe.each([
  { fn: 'merkleRootSha256', double: false },
  { fn: 'merkleRootHash256', double: true },
])('F-0389 $fn: a leaf that is not 32 bytes', ({ fn, double }) => {
  const source = `
class Leaf extends SmartContract {
  constructor() { super(); }
  public verify(leaf: ByteString, proof: ByteString, index: bigint, root: ByteString) {
    assert(${fn}(leaf, proof, index, 2n) === root);
  }
}
`;
  const compiled = compile(source, { fileName: 'Leaf.runar.ts' });
  const lock = compiled.scriptHex!;

  const script = (leaf: Uint8Array, index: number, root: string) => {
    const unlock =
      push(leaf) + push(proof) + (index === 0 ? '00' : (0x50 + index).toString(16)) + push(Buffer.from(root, 'hex'));
    return new ScriptVM().executeHex(unlock + lock).success;
  };
  const interp = (leaf: Uint8Array, index: number, root: string) =>
    TestContract.fromSource(source, {}, 'Leaf.runar.ts').call('verify', {
      leaf: hex(leaf), proof: hex(proof), index: BigInt(index), root,
    }).success;

  it.each([0, 31, 32, 33, 64])('%i bytes: interpreter and script agree', (len) => {
    const leaf = new Uint8Array(len).fill(0xaa);
    for (let index = 0; index < 1 << DEPTH; index++) {
      const root = walk(leaf, index, double);
      expect(script(leaf, index, root), `script, index ${index}`).toBe(true);
      expect(interp(leaf, index, root), `interpreter, index ${index}`).toBe(true);
      if (len !== 32) {
        const wrong = walk(forced32(leaf), index, double);
        expect(script(leaf, index, wrong), `script, forced-32 root, index ${index}`).toBe(false);
        expect(interp(leaf, index, wrong), `interpreter, forced-32 root, index ${index}`).toBe(false);
      }
    }
  });
});
