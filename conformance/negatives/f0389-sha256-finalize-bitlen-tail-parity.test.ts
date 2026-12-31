import { describe, it, expect, beforeAll } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import {
  CONSENSUS_SPEND_CONTEXT,
  newConsensusSpend,
} from '../../packages/runar-testing/src/consensus-spend.js';
import { Tier, buildSourceTiers, compileHex } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0389 (user decision 2026-12-28): sha256Finalize checks msgBitLen against the tail it hashes.
 *
 * A SHA-256 state exists only on a 64-byte block boundary. A message that reached `state` after k
 * blocks and ends in `remaining` therefore has 512*k + 8*len(remaining) bits, k >= 0. The script
 * used to write any msgBitLen in [0, 2^64) into the padding, so a spender who chose it could get
 * a digest for a message that cannot exist (4 tail bytes with 0, 8 or 31 bits). It now aborts
 * unless msgBitLen - 8*len(remaining) is a non-negative multiple of 512.
 *
 * Every refused row presents the digest the ungated script computed for that length, so only the
 * check can refuse it. Oracle: `@bsv/sdk` Spend under consensus rules, node's SHA-256, and a
 * FIPS 180-4 compression written here and anchored to node.
 *
 * Proves: every available tier, folding off and on, accepts honest one-block and two-block tails,
 * a state after sha256Compress, and k up to the top of the 64-bit field, and refuses the other
 * lengths at the check. Does not prove: that k is the number of blocks behind `state`. The
 * script cannot see that, and the rows with IV and k > 0 show it is accepted.
 */

const SRC = `import { SmartContract, assert, sha256Finalize } from 'runar-lang';
import type { ByteString } from 'runar-lang';

class FinalizeTail extends SmartContract {
  constructor() { super(); }

  public verify(state: ByteString, remaining: ByteString, msgBitLen: bigint, expected: ByteString) {
    assert(sha256Finalize(state, remaining, msgBitLen) === expected);
  }
}
`;

/** Partial SHA-256: the covenant pattern, one compression on chain, then the tail. */
const CHAINED_SRC = `import { SmartContract, assert, sha256, sha256Compress, sha256Finalize } from 'runar-lang';
import type { ByteString } from 'runar-lang';

class FinalizeChained extends SmartContract {
  constructor() { super(); }

  public verify(state: ByteString, block: ByteString, remaining: ByteString, msgBitLen: bigint, message: ByteString) {
    assert(sha256Finalize(sha256Compress(state, block), remaining, msgBitLen) === sha256(message));
  }
}
`;

const K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
const rotr = (x: number, n: number) => ((x >>> n) | (x << (32 - n))) >>> 0;

function refCompress(state: Buffer, block: Buffer): Buffer {
  const H = Array.from({ length: 8 }, (_, i) => state.readUInt32BE(i * 4));
  const W = Array.from({ length: 16 }, (_, i) => block.readUInt32BE(i * 4));
  for (let t = 16; t < 64; t++) {
    const s0 = rotr(W[t - 15]!, 7) ^ rotr(W[t - 15]!, 18) ^ (W[t - 15]! >>> 3);
    const s1 = rotr(W[t - 2]!, 17) ^ rotr(W[t - 2]!, 19) ^ (W[t - 2]! >>> 10);
    W.push((W[t - 16]! + s0 + W[t - 7]! + s1) >>> 0);
  }
  let [a, b, c, d, e, f, g, h] = H as [number, number, number, number, number, number, number, number];
  for (let t = 0; t < 64; t++) {
    const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[t]! + W[t]!) >>> 0;
    const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
    h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
  }
  const out = Buffer.alloc(32);
  [a, b, c, d, e, f, g, h].forEach((x, i) => out.writeUInt32BE((H[i]! + x) >>> 0, i * 4));
  return out;
}

/** What the ungated script computed: pad the tail, write any 64-bit length, compress. */
function refFinalize(state: Buffer, tail: Buffer, lengthField: bigint): Buffer {
  const padded = Buffer.alloc(tail.length <= 55 ? 64 : 128);
  tail.copy(padded);
  padded[tail.length] = 0x80;
  padded.writeBigUInt64BE(lengthField, padded.length - 8);
  let out = state;
  for (let i = 0; i < padded.length; i += 64) out = refCompress(out, padded.subarray(i, i + 64));
  return out;
}

const IV = Buffer.from('6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19', 'hex');
const nodeSha = (b: Buffer) => createHash('sha256').update(b).digest();
const msg = (n: number) => Buffer.from(Array.from({ length: n }, (_, i) => (i * 7 + 1) & 0xff));

function scriptNum(n: bigint): Buffer {
  const out: number[] = [];
  for (let m = n; m > 0n; m >>= 8n) out.push(Number(m & 0xffn));
  if (out.length > 0 && out[out.length - 1]! & 0x80) out.push(0);
  return Buffer.from(out);
}

function push(data: Buffer): string {
  if (data.length === 0) return '00';
  if (data.length === 1 && data[0]! >= 1 && data[0]! <= 16) return (0x50 + data[0]!).toString(16);
  if (data.length > 255) throw new Error('push: test data stays under 256 bytes');
  const len = data.length.toString(16).padStart(2, '0');
  return (data.length > 75 ? '4c' : '') + len + data.toString('hex');
}

function spend(lockingHex: string, unlockingHex: string): { accepted: boolean; message?: string; pc?: number } {
  try {
    return {
      accepted: newConsensusSpend({
        ...CONSENSUS_SPEND_CONTEXT,
        lockingScript: LockingScript.fromHex(lockingHex),
        unlockingScript: UnlockingScript.fromHex(unlockingHex),
        otherInputs: [],
        outputs: [],
      }).validate(),
    };
  } catch (e) {
    const err = e as { message?: string; programCounter?: number };
    return { accepted: false, message: err.message, pc: err.programCounter };
  }
}

/** Chunk indexes of the check's two OP_VERIFYs: `<0> GTE VERIFY <512> MOD NOT VERIFY`. */
function checkIndexes(lockingHex: string): { sign: number; multiple: number } {
  const chunks = LockingScript.fromHex(lockingHex).chunks;
  const at = chunks.findIndex(
    (c, i) =>
      c.op === 0x02 && Buffer.from(c.data ?? []).toString('hex') === '0002' &&
      chunks[i - 1]?.op === 0x69 && chunks[i - 2]?.op === 0xa2 &&
      chunks[i + 1]?.op === 0x97 && chunks[i + 2]?.op === 0x91 && chunks[i + 3]?.op === 0x69,
  );
  return at < 0 ? { sign: -1, multiple: -1 } : { sign: at - 1, multiple: at + 3 };
}

const ACCEPT: { tail: number; bits: bigint; why: string }[] = [
  { tail: 0, bits: 0n, why: 'empty message' },
  { tail: 0, bits: 512n, why: 'empty tail after one block' },
  { tail: 4, bits: 32n, why: 'k = 0' },
  { tail: 4, bits: 1056n, why: 'k = 2' },
  { tail: 4, bits: (1n << 64n) - 512n + 32n, why: 'largest k' },
  { tail: 55, bits: 440n, why: 'longest one-block tail' },
  { tail: 56, bits: 448n, why: 'shortest two-block tail' },
  { tail: 64, bits: 512n, why: 'tail holds a whole block' },
  { tail: 119, bits: 952n, why: 'longest tail' },
];
const REFUSE: { tail: number; bits: bigint; at: 'sign' | 'multiple' }[] = [
  { tail: 4, bits: 0n, at: 'sign' },
  { tail: 4, bits: 8n, at: 'sign' },
  { tail: 4, bits: 31n, at: 'sign' },
  { tail: 4, bits: 33n, at: 'multiple' },
  { tail: 4, bits: 40n, at: 'multiple' },
  { tail: 4, bits: 288n, at: 'multiple' },
  { tail: 4, bits: 512n, at: 'multiple' },
  { tail: 4, bits: (1n << 64n) - 8n, at: 'multiple' },
  { tail: 0, bits: 8n, at: 'multiple' },
  // 512 bits short of the tail: a multiple of 512, so only the sign check refuses it.
  { tail: 64, bits: 0n, at: 'sign' },
  { tail: 119, bits: 440n, at: 'sign' },
  { tail: 119, bits: 960n, at: 'multiple' },
];

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0389-'));
});

describe('F-0389 reference is anchored to node', () => {
  it('refFinalize equals node SHA-256 for every k = 0 accept row and after one block', () => {
    for (const n of [0, 4, 55, 56, 64, 119]) {
      expect(refFinalize(IV, msg(n), BigInt(n * 8)).equals(nodeSha(msg(n))), `length ${n}`).toBe(true);
    }
    const m = msg(100);
    expect(refFinalize(refCompress(IV, m.subarray(0, 64)), m.subarray(64), 800n).equals(nodeSha(m))).toBe(true);
  });
});

describe('F-0389 sha256Finalize refuses a msgBitLen that cannot belong to the tail', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TIERS.some((t) => t.id === 'ts')).toBe(true);
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  for (const [label, mode] of [['fold OFF', foldOff], ['fold ON', (t: Tier) => t]] as const) {
    for (const tier of TIERS) {
      it(`${tier.id} ${label}: honest lengths accept, the others abort at the check`, () => {
        const p = join(dir, `T-${tier.id}-${label.replace(' ', '')}.runar.ts`);
        writeFileSync(p, SRC);
        const hex = compileHex(mode(tier), p);
        const unlock = (tail: number, bits: bigint) =>
          push(IV) + push(msg(tail)) + push(scriptNum(bits)) + push(refFinalize(IV, msg(tail), bits));
        const got: string[] = [];
        for (const r of ACCEPT) {
          const o = spend(hex, unlock(r.tail, r.bits));
          if (!o.accepted) got.push(`REFUSED honest ${r.tail} bytes / ${r.bits} bits (${r.why}): ${o.message}`);
        }
        const at = checkIndexes(hex);
        for (const r of REFUSE) {
          const o = spend(hex, unlock(r.tail, r.bits));
          if (o.accepted) got.push(`ACCEPTED ${r.tail} bytes / ${r.bits} bits`);
          else if (o.pc !== at[r.at]) got.push(`${r.tail} bytes / ${r.bits} bits refused at pc ${o.pc}, not ${r.at}: ${o.message}`);
        }
        expect(got).toEqual([]);
      }, 240_000);

      it(`${tier.id} ${label}: a tail after sha256Compress matches OP_SHA256`, () => {
        const p = join(dir, `C-${tier.id}-${label.replace(' ', '')}.runar.ts`);
        writeFileSync(p, CHAINED_SRC);
        const hex = compileHex(mode(tier), p);
        const run = (total: number, bits: bigint) => {
          const m = msg(total);
          return spend(hex, push(IV) + push(m.subarray(0, 64)) + push(m.subarray(64)) + push(scriptNum(bits)) + push(m));
        };
        for (const total of [64, 100, 120, 183]) {
          const o = run(total, BigInt(total * 8));
          expect(o.accepted, `${total}-byte message refused: ${o.message}`).toBe(true);
        }
        expect(run(100, 804n).accepted).toBe(false);
      }, 240_000);
    }
  }
});
