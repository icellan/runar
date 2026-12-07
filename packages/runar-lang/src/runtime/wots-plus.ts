/**
 * RFC 8391 WOTS+ (WOTSP-SHA2_256) verification with the XMSS L-tree, for the
 * native runtime's `verifyWOTSPlus`. Real verification, not a stub: graded
 * against the RFC reference implementation's vectors by
 * `__tests__/runtime-wots-plus.test.ts`. Mirrors
 * `runar-testing/src/crypto/wots-plus.ts` (verify path only).
 */
import { Hash } from '@bsv/sdk';

const N = 32;
const W = 16;
const LEN = 67;
const SIG_BYTES = LEN * N; // 2144
const PUBKEY_BYTES = 104;

const sha = (...parts: number[][]): number[] => Hash.sha256(parts.flat());
const toByte = (x: number): number[] => { const b = new Array<number>(32).fill(0); b[31] = x; return b; };
const be4 = (x: number): number[] => [(x >>> 24) & 255, (x >>> 16) & 255, (x >>> 8) & 255, x & 255];
const adrs = (prefix: number[], w5: number, w6: number, w7: number): number[] =>
  [...prefix, ...be4(w5), ...be4(w6), ...be4(w7)];
const xor = (a: number[], b: number[]): number[] => a.map((x, i) => x ^ b[i]!);
const prf = (seed: number[], a: number[]): number[] => sha(toByte(3), seed, a);

function chain(x: number[], start: number, steps: number, seed: number[], ots: number[], i: number): number[] {
  let tmp = x;
  for (let k = start; k < start + steps; k++) {
    const key = prf(seed, adrs(ots, i, k, 0));
    const bm = prf(seed, adrs(ots, i, k, 1));
    tmp = sha(toByte(0), key, xor(tmp, bm));
  }
  return tmp;
}

function digits(msg: number[]): number[] {
  const d: number[] = [];
  for (const b of msg) d.push(b >> 4, b & 15);
  let csum = 0;
  for (const v of d) csum += W - 1 - v;
  csum <<= 4;
  return [...d, (csum >> 12) & 15, (csum >> 8) & 15, (csum >> 4) & 15];
}

function ltree(nodesIn: number[][], seed: number[], lt: number[]): number[] {
  let nodes = nodesIn;
  for (let height = 0; nodes.length > 1; height++) {
    const next: number[][] = [];
    for (let i = 0; i + 1 < nodes.length; i += 2) {
      const idx = i / 2;
      next.push(sha(toByte(1), prf(seed, adrs(lt, height, idx, 0)),
        xor(nodes[i]!, prf(seed, adrs(lt, height, idx, 1))),
        xor(nodes[i + 1]!, prf(seed, adrs(lt, height, idx, 2)))));
    }
    if (nodes.length % 2 === 1) next.push(nodes[nodes.length - 1]!);
    nodes = next;
  }
  return nodes[0]!;
}

/** Bytes in, verdict out. Any length other than 32 / 2144 / 104 is false. */
export function wotsPlusVerifyBytes(msg: number[], sig: number[], pk: number[]): boolean {
  if (msg.length !== N || sig.length !== SIG_BYTES || pk.length !== PUBKEY_BYTES) return false;
  const seed = pk.slice(0, 32);
  const ots = pk.slice(32, 52);
  const lt = pk.slice(52, 72);
  const d = digits(msg);
  const ends: number[][] = [];
  for (let i = 0; i < LEN; i++) ends.push(chain(sig.slice(i * N, (i + 1) * N), d[i]!, W - 1 - d[i]!, seed, ots, i));
  const got = ltree(ends, seed, lt);
  let diff = 0;
  for (let i = 0; i < N; i++) diff |= got[i]! ^ pk[72 + i]!;
  return diff === 0;
}
