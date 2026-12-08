/**
 * RFC 8391 WOTS+ (WOTSP-SHA2_256) with the XMSS L-tree: verification for the
 * native runtime's `verifyWOTSPlus`, plus key generation and signing for the
 * SDK's wallet helper. Browser-safe (`@bsv/sdk` Hash only). Graded against the
 * RFC reference implementation's vectors by `__tests__/runtime-wots-plus.test.ts`
 * and `__tests__/runtime-wots-plus-keys.test.ts`. Independent of
 * `runar-testing/src/crypto/wots-plus.ts`, which stays as a second reference.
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

const ADDRESS_BYTES = 20;

const need = (b: number[], len: number, what: string): void => {
  if (b.length !== len) throw new Error(`${what} must be ${len} bytes, got ${b.length}`);
};

/**
 * Secret chain start i (xmss-reference / NIST SP 800-208 expansion):
 * SHA-256(toByte(4,32) || skSeed || pubSeed || ADRS[chain = i]).
 */
const secret = (skSeed: number[], pubSeed: number[], ots: number[], i: number): number[] =>
  sha(toByte(4), skSeed, pubSeed, adrs(ots, i, 0, 0));

/**
 * The XMSS OTS (type 0) and L-tree (type 1) addresses of leaf `index`: ADRS
 * words 0..4 = layer, tree (64-bit, big-endian), type, leaf index. These are
 * the 20-byte address prefixes a verifyWOTSPlus public key carries. One
 * `skSeed` / `pubSeed` pair with a distinct index per key yields keys that
 * are the leaves of a single XMSS tree.
 */
export function wotsPlusAddresses(
  index: number,
  opts: { layer?: number; tree?: bigint } = {},
): { otsAddress: number[]; ltreeAddress: number[] } {
  if (!Number.isInteger(index) || index < 0 || index > 0xffffffff) {
    throw new Error(`WOTS+ key index must be an integer in [0, 2^32), got ${index}`);
  }
  const layer = opts.layer ?? 0;
  const tree = opts.tree ?? 0n;
  if (!Number.isInteger(layer) || layer < 0 || layer > 0xffffffff) {
    throw new Error(`XMSS layer must be an integer in [0, 2^32), got ${layer}`);
  }
  if (tree < 0n || tree >= 1n << 64n) throw new Error(`XMSS tree address must fit in 64 bits, got ${tree}`);
  const prefix = (type: number): number[] => [
    ...be4(layer),
    ...be4(Number(tree >> 32n)),
    ...be4(Number(tree & 0xffffffffn)),
    ...be4(type),
    ...be4(index),
  ];
  return { otsAddress: prefix(0), ltreeAddress: prefix(1) };
}

/**
 * The 104-byte verifyWOTSPlus public key: pubSeed(32) || otsAddress(20) ||
 * ltreeAddress(20) || leaf(32), the leaf being the L-tree root of the 67
 * chain ends.
 */
export function wotsPlusKeygenBytes(
  skSeed: number[], pubSeed: number[], otsAddress: number[], ltreeAddress: number[],
): number[] {
  need(skSeed, N, 'WOTS+ skSeed');
  need(pubSeed, N, 'WOTS+ pubSeed');
  need(otsAddress, ADDRESS_BYTES, 'WOTS+ OTS address');
  need(ltreeAddress, ADDRESS_BYTES, 'WOTS+ L-tree address');
  const ends: number[][] = [];
  for (let i = 0; i < LEN; i++) ends.push(chain(secret(skSeed, pubSeed, otsAddress, i), 0, W - 1, pubSeed, otsAddress, i));
  return [...pubSeed, ...otsAddress, ...ltreeAddress, ...ltree(ends, pubSeed, ltreeAddress)];
}

/**
 * Sign a 32-byte digest: 2144 bytes. ONE-TIME: a key must never sign two
 * different digests. Tracking that is the caller's responsibility.
 */
export function wotsPlusSignBytes(
  msg: number[], skSeed: number[], pubSeed: number[], otsAddress: number[],
): number[] {
  if (msg.length !== N) throw new Error(`WOTS+ signs a 32-byte digest, got ${msg.length} bytes`);
  need(skSeed, N, 'WOTS+ skSeed');
  need(pubSeed, N, 'WOTS+ pubSeed');
  need(otsAddress, ADDRESS_BYTES, 'WOTS+ OTS address');
  const d = digits(msg);
  const out: number[] = [];
  for (let i = 0; i < LEN; i++) out.push(...chain(secret(skSeed, pubSeed, otsAddress, i), 0, d[i]!, pubSeed, otsAddress, i));
  return out;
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
