// ---------------------------------------------------------------------------
// runar-lang/runtime/pq.ts — Post-quantum signature VERIFICATION (real)
// ---------------------------------------------------------------------------
// Verify-only WOTS+ and SLH-DSA, used by the runtime `verifyWOTS` and
// `verifySLHDSA_SHA2_*` builtins. F-0010: those seven builtins used to be
// `return true`, so a contract run as native TypeScript accepted an empty or
// forged post-quantum signature that the compiled script rejects.
//
// This is a copy of the verification half of the reference implementations in
// `packages/runar-testing/src/crypto/{wots,slh-dsa}.ts` — the ones the
// TestContract interpreter uses and the dual-oracle / ACVP suites tie to the
// emitted script. It is a copy, not an import, because runar-testing depends
// on runar-lang. The only intended difference is the hash primitive (@bsv/sdk
// here, node:crypto there). Any change to verification there must be made
// here too; `runar-testing/src/__tests__/f0010-runtime-pq-verifiers.test.ts`
// compares the two on valid and forged signatures for every scheme.
//
// As on-chain, the 192/256 SLH-DSA sets are the SHA-256-only variant, not
// FIPS 205 (which needs SHA-512 there; #137).
// ---------------------------------------------------------------------------

import { Hash } from '@bsv/sdk';

function sha256(data: Uint8Array): Uint8Array {
  return new Uint8Array(Hash.sha256(Array.from(data)));
}

// ---------------------------------------------------------------------------
// WOTS+ (w=16, n=32) — see runar-testing/src/crypto/wots.ts
// ---------------------------------------------------------------------------

const W = 16;          // Winternitz parameter (base-16)
const N = 32;          // Hash output length (SHA-256)
const LEN1 = 64;       // ceil(8*N / LOG_W) = 256/4
const LEN2 = 3;        // floor(log2(LEN1 * (W-1)) / LOG_W) + 1
const LEN = LEN1 + LEN2; // 67

/**
 * Tweakable hash function F (RFC 8391 simplified).
 * F(pubSeed, chainIdx, stepIdx, msg) = SHA-256(pubSeed || byte(chainIdx) || byte(stepIdx) || msg)
 *
 * Provides domain separation per key (pubSeed), per chain (chainIdx), and per step (stepIdx).
 */
function F(pubSeed: Uint8Array, chainIdx: number, stepIdx: number, msg: Uint8Array): Uint8Array {
  const input = new Uint8Array(N + 2 + msg.length);
  input.set(pubSeed, 0);
  input[N] = chainIdx;
  input[N + 1] = stepIdx;
  input.set(msg, N + 2);
  return sha256(input);
}

/**
 * Chain function with tweakable hashing.
 * chain(x, startStep, steps, pubSeed, chainIdx) iterates F with incrementing hash address.
 */
function chain(x: Uint8Array, startStep: number, steps: number, pubSeed: Uint8Array, chainIdx: number): Uint8Array {
  let current = x;
  for (let j = startStep; j < startStep + steps; j++) {
    current = F(pubSeed, chainIdx, j, current);
  }
  return current;
}

/** Extract base-16 digits from a 32-byte hash. Returns LEN1 = 64 digits. */
function extractDigits(hash: Uint8Array): number[] {
  const digits: number[] = [];
  for (let i = 0; i < hash.length; i++) {
    digits.push((hash[i]! >> 4) & 0x0f);  // high nibble
    digits.push(hash[i]! & 0x0f);          // low nibble
  }
  return digits;
}

/** Compute WOTS+ checksum and return LEN2 = 3 checksum digits. */
function checksumDigits(msgDigits: number[]): number[] {
  let sum = 0;
  for (const d of msgDigits) {
    sum += (W - 1) - d;
  }
  // Encode sum in base-16 as LEN2 digits (big-endian)
  const digits: number[] = [];
  let remaining = sum;
  for (let i = LEN2 - 1; i >= 0; i--) {
    digits[i] = remaining % W;
    remaining = Math.floor(remaining / W);
  }
  return digits;
}

/** Get all LEN = 67 digits: 64 message digits + 3 checksum digits. */
function allDigits(msgHash: Uint8Array): number[] {
  const msg = extractDigits(msgHash);
  const csum = checksumDigits(msg);
  return [...msg, ...csum];
}

/**
 * Verify a WOTS+ signature.
 * @param msg   The original message (NOT pre-hashed).
 * @param sig   Signature bytes (67 x 32 = 2,144 bytes).
 * @param pk    Public key (64 bytes: pubSeed(32) || pkRoot(32)).
 * @returns true if the signature is valid.
 */
export function wotsVerify(msg: Uint8Array, sig: Uint8Array, pk: Uint8Array): boolean {
  if (sig.length !== LEN * N) return false;
  if (pk.length !== 2 * N) return false;

  // Split pk into pubSeed and pkRoot
  const pubSeed = pk.slice(0, N);
  const pkRoot = pk.slice(N, 2 * N);

  const msgHash = sha256(msg);
  const digits = allDigits(msgHash);

  // For each chain: continue from sig[i] to endpoint using tweakable chain
  const endpoints: Uint8Array[] = [];
  for (let i = 0; i < LEN; i++) {
    const sigElement = sig.slice(i * N, (i + 1) * N);
    const remaining = (W - 1) - digits[i]!;
    endpoints.push(chain(sigElement, digits[i]!, remaining, pubSeed, i));
  }

  // Reconstruct pkRoot
  const concat = new Uint8Array(LEN * N);
  for (let i = 0; i < LEN; i++) {
    concat.set(endpoints[i]!, i * N);
  }
  const computedPkRoot = sha256(concat);

  // Compare
  if (computedPkRoot.length !== pkRoot.length) return false;
  for (let i = 0; i < pkRoot.length; i++) {
    if (computedPkRoot[i] !== pkRoot[i]) return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// SLH-DSA (SHA2 parameter sets) — see runar-testing/src/crypto/slh-dsa.ts
// ---------------------------------------------------------------------------

export interface SLHParams {
  name: string;
  n: number;       // Security parameter (hash output bytes): 16, 24, or 32
  h: number;       // Total tree height
  d: number;       // Number of hypertree layers
  hp: number;      // Height of each subtree: h/d
  a: number;       // FORS tree height
  k: number;       // Number of FORS trees
  w: number;       // Winternitz parameter (always 16)
  len: number;     // WOTS+ chain count
}

function wotsLen(n: number, w: number): number {
  const len1 = Math.ceil((8 * n) / Math.log2(w));
  const len2 = Math.floor(Math.log2(len1 * (w - 1)) / Math.log2(w)) + 1;
  return len1 + len2;
}

export const SLH_SHA2_128s: SLHParams = { name: 'SLH-DSA-SHA2-128s', n: 16, h: 63, d: 7, hp: 9, a: 12, k: 14, w: 16, len: wotsLen(16, 16) };
export const SLH_SHA2_128f: SLHParams = { name: 'SLH-DSA-SHA2-128f', n: 16, h: 66, d: 22, hp: 3, a: 6, k: 33, w: 16, len: wotsLen(16, 16) };
export const SLH_SHA2_192s: SLHParams = { name: 'SLH-DSA-SHA2-192s', n: 24, h: 63, d: 7, hp: 9, a: 14, k: 17, w: 16, len: wotsLen(24, 16) };
export const SLH_SHA2_192f: SLHParams = { name: 'SLH-DSA-SHA2-192f', n: 24, h: 66, d: 22, hp: 3, a: 8, k: 33, w: 16, len: wotsLen(24, 16) };
export const SLH_SHA2_256s: SLHParams = { name: 'SLH-DSA-SHA2-256s', n: 32, h: 64, d: 8, hp: 8, a: 14, k: 22, w: 16, len: wotsLen(32, 16) };
export const SLH_SHA2_256f: SLHParams = { name: 'SLH-DSA-SHA2-256f', n: 32, h: 68, d: 17, hp: 4, a: 9, k: 35, w: 16, len: wotsLen(32, 16) };

// ---------------------------------------------------------------------------
// ADRS (Address) — 32-byte domain separator (FIPS 205 Section 4.2)
// ---------------------------------------------------------------------------

const ADRS_SIZE = 32;

// Address types
const ADRS_WOTS_HASH = 0;
const ADRS_WOTS_PK = 1;
const ADRS_TREE = 2;
const ADRS_FORS_TREE = 3;
const ADRS_FORS_ROOTS = 4;

function newADRS(): Uint8Array {
  return new Uint8Array(ADRS_SIZE);
}

function setLayerAddress(adrs: Uint8Array, layer: number): void {
  adrs[0] = (layer >> 24) & 0xff;
  adrs[1] = (layer >> 16) & 0xff;
  adrs[2] = (layer >> 8) & 0xff;
  adrs[3] = layer & 0xff;
}

function setTreeAddress(adrs: Uint8Array, tree: bigint): void {
  // Bytes 4-15 (12 bytes for tree address)
  for (let i = 0; i < 12; i++) {
    adrs[4 + 11 - i] = Number((tree >> BigInt(8 * i)) & 0xffn);
  }
}

function setType(adrs: Uint8Array, type: number): void {
  // Byte 16-19: type (big-endian u32), also zeroes bytes 20-31
  adrs[16] = (type >> 24) & 0xff;
  adrs[17] = (type >> 16) & 0xff;
  adrs[18] = (type >> 8) & 0xff;
  adrs[19] = type & 0xff;
  for (let i = 20; i < 32; i++) adrs[i] = 0;
}

function setKeyPairAddress(adrs: Uint8Array, kp: number): void {
  adrs[20] = (kp >> 24) & 0xff;
  adrs[21] = (kp >> 16) & 0xff;
  adrs[22] = (kp >> 8) & 0xff;
  adrs[23] = kp & 0xff;
}

function setChainAddress(adrs: Uint8Array, chain: number): void {
  adrs[24] = (chain >> 24) & 0xff;
  adrs[25] = (chain >> 16) & 0xff;
  adrs[26] = (chain >> 8) & 0xff;
  adrs[27] = chain & 0xff;
}

function setHashAddress(adrs: Uint8Array, hash: number): void {
  adrs[28] = (hash >> 24) & 0xff;
  adrs[29] = (hash >> 16) & 0xff;
  adrs[30] = (hash >> 8) & 0xff;
  adrs[31] = hash & 0xff;
}

function setTreeHeight(adrs: Uint8Array, height: number): void {
  // Uses same bytes as chain address (24-27)
  setChainAddress(adrs, height);
}

function setTreeIndex(adrs: Uint8Array, index: number): void {
  // Uses same bytes as hash address (28-31)
  setHashAddress(adrs, index);
}

/** Compressed ADRS for SHA2 (22 bytes): drop bytes 3..6 */
function compressADRS(adrs: Uint8Array): Uint8Array {
  const c = new Uint8Array(22);
  c[0] = adrs[3]!; // layer (1 byte)
  // tree address bytes 8-15 (8 bytes)
  c.set(adrs.subarray(8, 16), 1);
  // type (1 byte)
  c[9] = adrs[19]!;
  // bytes 20-31 (12 bytes)
  c.set(adrs.subarray(20, 32), 10);
  return c;
}

function concat(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((s, a) => s + a.length, 0);
  const result = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    result.set(a, offset);
    offset += a.length;
  }
  return result;
}

function trunc(data: Uint8Array, n: number): Uint8Array {
  return data.slice(0, n);
}

function toByte(value: number, n: number): Uint8Array {
  const b = new Uint8Array(n);
  for (let i = n - 1; i >= 0 && value > 0; i--) {
    b[i] = value & 0xff;
    value >>= 8;
  }
  return b;
}

/** Tweakable hash: T_l(PK.seed, ADRS, M) = trunc_n(SHA-256(PK.seed || pad || ADRSc || M)) */
function T(pkSeed: Uint8Array, adrs: Uint8Array, msg: Uint8Array, n: number): Uint8Array {
  const adrsC = compressADRS(adrs);
  const pad = new Uint8Array(64 - n); // zero padding to fill SHA-256 block
  const input = concat(pkSeed, pad, adrsC, msg);
  return trunc(sha256(input), n);
}

/**
 * Hmsg: hash message to get FORS + tree indices (MGF1-SHA-256).
 *
 * FIPS 205 Section 11.2.1: H_msg(R, PK.seed, PK.root, M) =
 *   MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m)
 * The `R || PK.seed` prefix on the MGF1 seed is mandatory — it mitigates
 * multi-target long-message second-preimage attacks. See issue #137.
 */
function Hmsg(R: Uint8Array, pkSeed: Uint8Array, pkRoot: Uint8Array, msg: Uint8Array, outLen: number): Uint8Array {
  const inner = sha256(concat(R, pkSeed, pkRoot, msg));
  const seed = concat(R, pkSeed, inner);
  const result = new Uint8Array(outLen);
  let offset = 0;
  let counter = 0;
  while (offset < outLen) {
    const block = sha256(concat(seed, toByte(counter, 4)));
    const copyLen = Math.min(32, outLen - offset);
    result.set(block.subarray(0, copyLen), offset);
    offset += copyLen;
    counter++;
  }
  return result;
}

// ---------------------------------------------------------------------------
// WOTS+ (FIPS 205 Section 5)
// ---------------------------------------------------------------------------

function wotsChain(x: Uint8Array, start: number, steps: number,
  pkSeed: Uint8Array, adrs: Uint8Array, n: number): Uint8Array {
  let tmp = x;
  for (let j = start; j < start + steps; j++) {
    setHashAddress(adrs, j);
    tmp = T(pkSeed, adrs, tmp, n);
  }
  return tmp;
}

function wotsLen1(n: number, w: number): number {
  return Math.ceil((8 * n) / Math.log2(w));
}

function wotsLen2(n: number, w: number): number {
  const l1 = wotsLen1(n, w);
  return Math.floor(Math.log2(l1 * (w - 1)) / Math.log2(w)) + 1;
}

function baseW(msg: Uint8Array, w: number, outLen: number): number[] {
  const logW = Math.log2(w);
  const bits: number[] = [];
  for (const byte of msg) {
    for (let j = 8 - logW; j >= 0; j -= logW) {
      bits.push((byte >> j) & (w - 1));
    }
  }
  return bits.slice(0, outLen);
}

function wotsPkFromSig(sig: Uint8Array, msg: Uint8Array, pkSeed: Uint8Array,
  adrs: Uint8Array, params: SLHParams): Uint8Array {
  const { n, w, len } = params;
  const l1 = wotsLen1(n, w);
  const l2 = wotsLen2(n, w);

  const msgDigits = baseW(msg, w, l1);

  // Compute checksum
  let csum = 0;
  for (const d of msgDigits) csum += (w - 1) - d;
  // Encode checksum in base-w
  const csumBytes = toByte(csum << (8 - ((l2 * Math.log2(w)) % 8)), Math.ceil((l2 * Math.log2(w)) / 8));
  const csumDigits = baseW(csumBytes, w, l2);

  const allDigits = [...msgDigits, ...csumDigits];

  const kpAddr = getKeyPairAddress(adrs);
  const tmpAdrs = new Uint8Array(adrs);
  setType(tmpAdrs, ADRS_WOTS_HASH); // Note: setType zeros bytes 20-31
  setKeyPairAddress(tmpAdrs, kpAddr); // Restore keypair address

  const parts: Uint8Array[] = [];
  for (let i = 0; i < len; i++) {
    setChainAddress(tmpAdrs, i);
    const sigI = sig.slice(i * n, (i + 1) * n);
    parts.push(wotsChain(sigI, allDigits[i]!, w - 1 - allDigits[i]!, pkSeed, tmpAdrs, n));
  }

  // Compress: T_len(PK.seed, ADRS_pk, pk_0 || pk_1 || ... || pk_{len-1})
  // FIPS 205 Algorithm 8 lines 8-11: setTypeAndClear(WOTS_PK) zeroes bytes
  // 20-31, so the key pair address MUST be restored afterwards. See #137.
  const pkAdrs = new Uint8Array(adrs);
  setType(pkAdrs, ADRS_WOTS_PK);
  setKeyPairAddress(pkAdrs, getKeyPairAddress(adrs));
  return T(pkSeed, pkAdrs, concat(...parts), n);
}

function getKeyPairAddress(adrs: Uint8Array): number {
  return (adrs[20]! << 24) | (adrs[21]! << 16) | (adrs[22]! << 8) | adrs[23]!;
}

function xmssPkFromSig(idx: number, sigXmss: Uint8Array, msg: Uint8Array,
  pkSeed: Uint8Array, adrs: Uint8Array, params: SLHParams): Uint8Array {
  const { n, hp, len } = params;
  const wotsSigLen = len * n;
  const wotsSig = sigXmss.slice(0, wotsSigLen);
  const auth = sigXmss.slice(wotsSigLen);

  // Reconstruct WOTS+ public key from signature
  const wAdrs = new Uint8Array(adrs);
  setType(wAdrs, ADRS_WOTS_HASH);
  setKeyPairAddress(wAdrs, idx);
  let node = wotsPkFromSig(wotsSig, msg, pkSeed, wAdrs, params);

  // Walk the authentication path up the Merkle tree
  const treeAdrs = new Uint8Array(adrs);
  setType(treeAdrs, ADRS_TREE);
  for (let j = 0; j < hp; j++) {
    const authJ = auth.slice(j * n, (j + 1) * n);
    setTreeHeight(treeAdrs, j + 1);
    if (((idx >> j) & 1) === 0) {
      setTreeIndex(treeAdrs, idx >> (j + 1));
      node = T(pkSeed, treeAdrs, concat(node, authJ), n);
    } else {
      setTreeIndex(treeAdrs, idx >> (j + 1));
      node = T(pkSeed, treeAdrs, concat(authJ, node), n);
    }
  }
  return node;
}

function forsPkFromSig(forsSignature: Uint8Array, md: Uint8Array,
  pkSeed: Uint8Array, adrs: Uint8Array, params: SLHParams): Uint8Array {
  const { n, a, k } = params;
  const roots: Uint8Array[] = [];
  let offset = 0;

  for (let i = 0; i < k; i++) {
    const idx = extractForsIdx(md, i, a);

    // Secret value → leaf
    const sk = forsSignature.slice(offset, offset + n);
    offset += n;

    const leafAdrs = new Uint8Array(adrs);
    setType(leafAdrs, ADRS_FORS_TREE);
    setKeyPairAddress(leafAdrs, getKeyPairAddress(adrs));
    setTreeHeight(leafAdrs, 0);
    setTreeIndex(leafAdrs, i * (1 << a) + idx);
    let node = T(pkSeed, leafAdrs, sk, n);

    // Walk auth path
    const authAdrs = new Uint8Array(adrs);
    setType(authAdrs, ADRS_FORS_TREE);
    setKeyPairAddress(authAdrs, getKeyPairAddress(adrs));

    for (let j = 0; j < a; j++) {
      const authJ = forsSignature.slice(offset, offset + n);
      offset += n;

      setTreeHeight(authAdrs, j + 1);
      if (((idx >> j) & 1) === 0) {
        setTreeIndex(authAdrs, (i * (1 << (a - j - 1))) + (idx >> (j + 1)));
        node = T(pkSeed, authAdrs, concat(node, authJ), n);
      } else {
        setTreeIndex(authAdrs, (i * (1 << (a - j - 1))) + (idx >> (j + 1)));
        node = T(pkSeed, authAdrs, concat(authJ, node), n);
      }
    }
    roots.push(node);
  }

  // Compress FORS roots into public key
  const forsPkAdrs = new Uint8Array(adrs);
  setType(forsPkAdrs, ADRS_FORS_ROOTS);
  setKeyPairAddress(forsPkAdrs, getKeyPairAddress(adrs));
  return T(pkSeed, forsPkAdrs, concat(...roots), n);
}

function extractForsIdx(md: Uint8Array, treeIdx: number, a: number): number {
  const bitStart = treeIdx * a;
  const byteStart = Math.floor(bitStart / 8);
  const bitOffset = bitStart % 8;

  // Read enough bytes to cover a bits starting at bitOffset
  let value = 0;
  const bitsNeeded = a;
  let bitsRead = 0;

  for (let i = byteStart; bitsRead < bitsNeeded; i++) {
    const byte = md[i] ?? 0;
    const availBits = (i === byteStart) ? (8 - bitOffset) : 8;
    const bitsToTake = Math.min(availBits, bitsNeeded - bitsRead);
    const shift = (i === byteStart) ? (availBits - bitsToTake) : (8 - bitsToTake);
    const mask = ((1 << bitsToTake) - 1);
    value = (value << bitsToTake) | ((byte >> shift) & mask);
    bitsRead += bitsToTake;
  }

  return value;
}

export function slhVerify(params: SLHParams, msg: Uint8Array, sig: Uint8Array, pk: Uint8Array): boolean {
  const { n, d, hp, k, a, len } = params;

  if (pk.length !== 2 * n) return false;

  // BUG-011: exact-length guard. Without this, signatures with trailing bytes
  // past the d-th hypertree layer verify as true because the parsing loop only
  // consumes the canonical layout and silently drops the tail. FIPS-205 mandates
  // rejecting any signature whose byte length isn't exactly:
  //   n + k*(1+a)*n + d*(len+hp)*n
  const forsSigLen = k * (1 + a) * n;
  const xmssSigLen = (len + hp) * n;
  const expectedSigLen = n + forsSigLen + d * xmssSigLen;
  if (sig.length !== expectedSigLen) return false;

  const pkSeed = pk.slice(0, n);
  const pkRoot = pk.slice(n, 2 * n);

  // Parse signature
  let offset = 0;
  const R = sig.slice(offset, offset + n); offset += n;
  const forsSig = sig.slice(offset, offset + forsSigLen); offset += forsSigLen;

  // Compute message digest
  const mdLen = Math.ceil((k * a) / 8);
  const treeIdxLen = Math.ceil((params.h - hp) / 8);
  const leafIdxLen = Math.ceil(hp / 8);
  const digestLen = mdLen + treeIdxLen + leafIdxLen;
  const digest = Hmsg(R, pkSeed, pkRoot, msg, digestLen);

  const md = digest.slice(0, mdLen);
  let treeIdx = 0n;
  for (let i = 0; i < treeIdxLen; i++) {
    treeIdx = (treeIdx << 8n) | BigInt(digest[mdLen + i]!);
  }
  treeIdx &= (1n << BigInt(params.h - hp)) - 1n;

  let leafIdx = 0;
  for (let i = 0; i < leafIdxLen; i++) {
    leafIdx = (leafIdx << 8) | (digest[mdLen + treeIdxLen + i]!);
  }
  leafIdx &= (1 << hp) - 1;

  // Verify FORS
  const forsAdrs = newADRS();
  setTreeAddress(forsAdrs, treeIdx);
  setType(forsAdrs, ADRS_FORS_TREE);
  setKeyPairAddress(forsAdrs, leafIdx);
  let currentMsg = forsPkFromSig(forsSig, md, pkSeed, forsAdrs, params);

  // Verify hypertree
  let currentTreeIdx = treeIdx;
  let currentLeafIdx = leafIdx;

  for (let layer = 0; layer < d; layer++) {
    const xmssSig = sig.slice(offset, offset + xmssSigLen); offset += xmssSigLen;

    const layerAdrs = newADRS();
    setLayerAddress(layerAdrs, layer);
    setTreeAddress(layerAdrs, currentTreeIdx);

    currentMsg = xmssPkFromSig(currentLeafIdx, xmssSig, currentMsg, pkSeed, layerAdrs, params);
    currentLeafIdx = Number(currentTreeIdx & BigInt((1 << hp) - 1));
    currentTreeIdx = currentTreeIdx >> BigInt(hp);
  }

  // Compare computed root to PK.root
  if (currentMsg.length !== pkRoot.length) return false;
  for (let i = 0; i < pkRoot.length; i++) {
    if (currentMsg[i] !== pkRoot[i]) return false;
  }
  return true;
}
