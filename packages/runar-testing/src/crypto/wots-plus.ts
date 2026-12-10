/**
 * RFC 8391 WOTS+ (WOTSP-SHA2_256: n = 32, w = 16, len = 67) with the XMSS
 * L-tree, the reference for the `verifyWOTSPlus` builtin.
 *
 * Written from the RFC text, not from the legacy `wots.ts` (whose F is a
 * simplified, non-RFC tweak). Checked byte for byte against vectors emitted by
 * the RFC's reference implementation, xmss-reference 171ccbd
 * (tests/vectors/wots-rfc8391/).
 *
 *   PRF(SEED, ADRS) = SHA-256(toByte(3, 32) || SEED || ADRS)
 *   F(KEY, M)       = SHA-256(toByte(0, 32) || KEY || M)
 *   H(KEY, M)       = SHA-256(toByte(1, 32) || KEY || M)
 *
 * ADRS is 8 big-endian 32-bit words. The first five (layer, tree hi, tree lo,
 * type, OTS / L-tree index) are the caller's 20-byte address prefix; the last
 * three are set here (chain / height, hash / index, keyAndMask).
 *
 * Public key (104 bytes) as `verifyWOTSPlus` consumes it:
 *   pubSeed(32) || otsAddress(20) || ltreeAddress(20) || leaf(32)
 * where leaf = ltree(WOTS_pk, pubSeed, ltreeAddress), i.e. an XMSS leaf.
 *
 * Secret-key expansion follows xmss-reference / NIST SP 800-208:
 *   sk_i = SHA-256(toByte(4, 32) || skSeed || pubSeed || ADRS[chain = i]),
 * which the RFC leaves open; it only matters for reproducing vectors, never
 * for verification.
 */

import { createHash, randomBytes } from 'node:crypto';

const N = 32;
const W = 16;
const LEN1 = 64;
const LEN2 = 3;
const LEN = LEN1 + LEN2;
const ADDRESS_BYTES = 20;
const PUBKEY_BYTES = N + ADDRESS_BYTES + ADDRESS_BYTES + N; // 104
const SIG_BYTES = LEN * N; // 2144

export const WOTS_PLUS_PARAMS = { N, W, LEN1, LEN2, LEN, ADDRESS_BYTES, PUBKEY_BYTES, SIG_BYTES } as const;

function sha256(...parts: Uint8Array[]): Uint8Array {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
}

function toByte(x: number, n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = n - 1, v = x; i >= 0 && v > 0; i--, v = Math.floor(v / 256)) out[i] = v & 0xff;
  return out;
}

function xor(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i]! ^ b[i]!;
  return out;
}

/** Full 32-byte ADRS from a 20-byte prefix and the last three words. */
function adrs(prefix: Uint8Array, w5: number, w6: number, w7: number): Uint8Array {
  const out = new Uint8Array(32);
  out.set(prefix, 0);
  out.set(toByte(w5, 4), 20);
  out.set(toByte(w6, 4), 24);
  out.set(toByte(w7, 4), 28);
  return out;
}

function checkLen(name: string, b: Uint8Array, n: number): void {
  if (b.length !== n) throw new Error(`wots-plus: ${name} must be ${n} bytes, got ${b.length}`);
}

const PRF = (seed: Uint8Array, a: Uint8Array): Uint8Array => sha256(toByte(3, 32), seed, a);

/** RFC 8391 chaining function: `steps` applications of F from hash address `start`. */
export function wotsPlusChain(
  x: Uint8Array, start: number, steps: number, pubSeed: Uint8Array, otsAddress: Uint8Array, chainIndex: number,
): Uint8Array {
  let tmp = x;
  for (let k = start; k < start + steps; k++) {
    const key = PRF(pubSeed, adrs(otsAddress, chainIndex, k, 0));
    const bm = PRF(pubSeed, adrs(otsAddress, chainIndex, k, 1));
    tmp = sha256(toByte(0, 32), key, xor(tmp, bm));
  }
  return tmp;
}

/** base_w(M, 16, 64) followed by the 3 checksum digits (RFC 8391 Algorithm 5). */
export function wotsPlusDigits(msg: Uint8Array): number[] {
  checkLen('msg', msg, N);
  const d: number[] = [];
  for (const b of msg) d.push(b >> 4, b & 15);
  let csum = 0;
  for (const v of d) csum += W - 1 - v;
  csum <<= 4; // 8 - ((len2 * lg(w)) % 8)
  return [...d, (csum >> 12) & 15, (csum >> 8) & 15, (csum >> 4) & 15];
}

/** XMSS L-tree (RFC 8391 Algorithm 8) over a 67 x 32-byte WOTS+ public key. */
export function wotsPlusLtree(wotsPk: Uint8Array, pubSeed: Uint8Array, ltreeAddress: Uint8Array): Uint8Array {
  checkLen('WOTS+ public key', wotsPk, SIG_BYTES);
  let nodes: Uint8Array[] = [];
  for (let i = 0; i < LEN; i++) nodes.push(wotsPk.subarray(i * N, (i + 1) * N));
  for (let height = 0; nodes.length > 1; height++) {
    const next: Uint8Array[] = [];
    for (let i = 0; i + 1 < nodes.length; i += 2) {
      const idx = i / 2;
      const key = PRF(pubSeed, adrs(ltreeAddress, height, idx, 0));
      const bm1 = PRF(pubSeed, adrs(ltreeAddress, height, idx, 1));
      const bm2 = PRF(pubSeed, adrs(ltreeAddress, height, idx, 2));
      next.push(sha256(toByte(1, 32), key, xor(nodes[i]!, bm1), xor(nodes[i + 1]!, bm2)));
    }
    if (nodes.length % 2 === 1) next.push(nodes[nodes.length - 1]!);
    nodes = next;
  }
  return nodes[0]!;
}

function secretChain(skSeed: Uint8Array, pubSeed: Uint8Array, otsAddress: Uint8Array, i: number): Uint8Array {
  return sha256(toByte(4, 32), skSeed, pubSeed, adrs(otsAddress, i, 0, 0));
}

/** The full 2144-byte WOTS+ public key (all 67 chain endpoints). */
export function wotsPlusPkGen(skSeed: Uint8Array, pubSeed: Uint8Array, otsAddress: Uint8Array): Uint8Array {
  const out = new Uint8Array(SIG_BYTES);
  for (let i = 0; i < LEN; i++) {
    out.set(wotsPlusChain(secretChain(skSeed, pubSeed, otsAddress, i), 0, W - 1, pubSeed, otsAddress, i), i * N);
  }
  return out;
}

export interface WOTSPlusKeyPair {
  skSeed: Uint8Array;
  pubSeed: Uint8Array;
  otsAddress: Uint8Array;
  ltreeAddress: Uint8Array;
  /** 104 bytes: pubSeed || otsAddress || ltreeAddress || leaf. */
  pubkey: Uint8Array;
}

/**
 * Generate a key pair. Defaults: random seeds, an OTS address of type 0 and
 * an L-tree address of type 1, both at layer 0, tree 0, index 0.
 */
export function wotsPlusKeygen(opts: {
  skSeed?: Uint8Array; pubSeed?: Uint8Array; otsAddress?: Uint8Array; ltreeAddress?: Uint8Array;
} = {}): WOTSPlusKeyPair {
  const skSeed = opts.skSeed ?? new Uint8Array(randomBytes(N));
  const pubSeed = opts.pubSeed ?? new Uint8Array(randomBytes(N));
  const otsAddress = opts.otsAddress ?? new Uint8Array(ADDRESS_BYTES);
  const ltreeAddress = opts.ltreeAddress ?? (() => { const a = new Uint8Array(ADDRESS_BYTES); a[15] = 1; return a; })();
  checkLen('skSeed', skSeed, N);
  checkLen('pubSeed', pubSeed, N);
  checkLen('otsAddress', otsAddress, ADDRESS_BYTES);
  checkLen('ltreeAddress', ltreeAddress, ADDRESS_BYTES);
  const leaf = wotsPlusLtree(wotsPlusPkGen(skSeed, pubSeed, otsAddress), pubSeed, ltreeAddress);
  const pubkey = new Uint8Array(PUBKEY_BYTES);
  pubkey.set(pubSeed, 0);
  pubkey.set(otsAddress, N);
  pubkey.set(ltreeAddress, N + ADDRESS_BYTES);
  pubkey.set(leaf, N + 2 * ADDRESS_BYTES);
  return { skSeed, pubSeed, otsAddress, ltreeAddress, pubkey };
}

/** Sign a 32-byte digest. One-time: never sign twice with the same key. */
export function wotsPlusSign(msg: Uint8Array, key: Pick<WOTSPlusKeyPair, 'skSeed' | 'pubSeed' | 'otsAddress'>): Uint8Array {
  const digits = wotsPlusDigits(msg);
  const sig = new Uint8Array(SIG_BYTES);
  for (let i = 0; i < LEN; i++) {
    const sk = secretChain(key.skSeed, key.pubSeed, key.otsAddress, i);
    sig.set(wotsPlusChain(sk, 0, digits[i]!, key.pubSeed, key.otsAddress, i), i * N);
  }
  return sig;
}

/** Verify, with the same length rules the compiled script enforces. */
export function wotsPlusVerify(msg: Uint8Array, sig: Uint8Array, pubkey: Uint8Array): boolean {
  if (msg.length !== N || sig.length !== SIG_BYTES || pubkey.length !== PUBKEY_BYTES) return false;
  const pubSeed = pubkey.subarray(0, N);
  const otsAddress = pubkey.subarray(N, N + ADDRESS_BYTES);
  const ltreeAddress = pubkey.subarray(N + ADDRESS_BYTES, N + 2 * ADDRESS_BYTES);
  const leaf = pubkey.subarray(N + 2 * ADDRESS_BYTES);
  const digits = wotsPlusDigits(msg);
  const pk = new Uint8Array(SIG_BYTES);
  for (let i = 0; i < LEN; i++) {
    pk.set(wotsPlusChain(sig.subarray(i * N, (i + 1) * N), digits[i]!, W - 1 - digits[i]!, pubSeed, otsAddress, i), i * N);
  }
  const got = wotsPlusLtree(pk, pubSeed, ltreeAddress);
  let diff = 0;
  for (let i = 0; i < N; i++) diff |= got[i]! ^ leaf[i]!;
  return diff === 0;
}
