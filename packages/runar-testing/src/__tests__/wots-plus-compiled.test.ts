/**
 * verifyWOTSPlus (RFC 8391 WOTS+ + XMSS L-tree) against the COMPILED script.
 *
 * Anchors:
 *  - tests/vectors/wots-rfc8391/xmss-reference-vectors.json — bytes emitted by
 *    the RFC's reference implementation (xmss-reference 171ccbd). The script
 *    must accept every reference signature under its 104-byte pubkey.
 *  - A digit-coverage matrix: step j of chain i only runs when digit_i <= j,
 *    so a codegen bug confined to one (chain, step) is invisible to fixed
 *    messages. The digest is the input here, so messages are constructed to
 *    reach every (chain, digit) pair the scheme can produce, including the
 *    checksum chains (chain 64: digits 0..3).
 *  - Forgery attempts and exact length gates on msg (32), sig (2144) and
 *    pubkey (104).
 *  - The interpreter (TestContract) agrees with the script on every case.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { ScriptExecutionContract } from '../script-execution.js';
import { TestContract } from '../test-contract.js';
import {
  wotsPlusKeygen, wotsPlusSign, wotsPlusDigits, wotsPlusChain, wotsPlusLtree, WOTS_PLUS_PARAMS,
} from '../crypto/wots-plus.js';

const { N, W, LEN, LEN1, PUBKEY_BYTES } = WOTS_PLUS_PARAMS;
const toHex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
const hex = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, 'hex'));

const SOURCE = `
class PQWalletPlus extends SmartContract {
  readonly pubkey: ByteString;
  constructor(pubkey: ByteString) {
    super(pubkey);
    this.pubkey = pubkey;
  }
  public spend(msg: ByteString, sig: ByteString) {
    assert(verifyWOTSPlus(msg, sig, this.pubkey));
  }
}
`;

/** Compiled result, cross-checked against the interpreter on every call. */
function wallet(pubkey: Uint8Array) {
  const compiled = ScriptExecutionContract.fromSource(SOURCE, { pubkey: toHex(pubkey) });
  return (msg: Uint8Array, sig: Uint8Array): boolean => {
    const script = compiled.execute('spend', [toHex(msg), toHex(sig)]).success;
    const interp = TestContract.fromSource(SOURCE, { pubkey: toHex(pubkey) })
      .call('spend', { msg: toHex(msg), sig: toHex(sig) }).success;
    expect(script, 'compiled script and interpreter disagree').toBe(interp);
    return script;
  };
}

interface Vector {
  name: string; pubSeed: string; msg: string; otsAddr: string; ltreeAddr: string; sig: string; leaf: string;
}
const VECTORS: Vector[] = JSON.parse(readFileSync(
  new URL('../../../../tests/vectors/wots-rfc8391/xmss-reference-vectors.json', import.meta.url), 'utf8'));
const pubkeyOf = (v: Vector, ots = v.otsAddr, lt = v.ltreeAddr): Uint8Array =>
  new Uint8Array(Buffer.concat([hex(v.pubSeed), hex(ots).subarray(0, 20), hex(lt).subarray(0, 20), hex(v.leaf)]));

describe('verifyWOTSPlus compiled: RFC 8391 reference vectors', () => {
  for (const v of VECTORS) {
    it(`accepts the reference signature: ${v.name}`, () => {
      expect(wallet(pubkeyOf(v))(hex(v.msg), hex(v.sig))).toBe(true);
    });
    it(`rejects tampering: ${v.name}`, () => {
      const spend = wallet(pubkeyOf(v));
      const sig = hex(v.sig);
      const lastByte = new Uint8Array(sig); lastByte[lastByte.length - 1]! ^= 1;
      expect(spend(hex(v.msg), lastByte)).toBe(false);
      const otherMsg = hex(v.msg); otherMsg[31]! ^= 0x10;
      expect(spend(otherMsg, sig)).toBe(false);
      const badLeaf = pubkeyOf(v); badLeaf[103]! ^= 1;
      expect(wallet(badLeaf)(hex(v.msg), sig)).toBe(false);
      const badSeed = pubkeyOf(v); badSeed[0]! ^= 1;
      expect(wallet(badSeed)(hex(v.msg), sig)).toBe(false);
    });
    if (v.otsAddr.slice(0, 40) !== v.ltreeAddr.slice(0, 40)) {
      it(`binds the OTS and L-tree addresses separately (swap rejected): ${v.name}`, () => {
        expect(wallet(pubkeyOf(v, v.ltreeAddr, v.otsAddr))(hex(v.msg), hex(v.sig))).toBe(false);
      });
    }
  }
});

// One key for the coverage + forgery suites (realistic XMSS addresses: OTS
// type 0 / L-tree type 1 at leaf 5, layer 2, tree 0x0a0b0c0d0e0f1011).
const addr = (type: number): Uint8Array => {
  const a = new Uint8Array(20);
  a.set([0, 0, 0, 2, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0, 0, 0, type, 0, 0, 0, 5]);
  return a;
};
const kp = wotsPlusKeygen({
  skSeed: new Uint8Array(32).fill(0x5c), pubSeed: new Uint8Array(32).fill(0x3a),
  otsAddress: addr(0), ltreeAddress: addr(1),
});
const spend = wallet(kp.pubkey);

/** A digest whose 64 message digits sum to give checksum `t` (0..960). */
function digestWithChecksum(t: number, rotate: number): Uint8Array {
  const d = new Array<number>(LEN1).fill(W - 1);
  let left = t;
  for (let k = 0; k < LEN1 && left > 0; k++) {
    const i = (k + rotate) % LEN1;
    const take = Math.min(W - 1, left);
    d[i] = W - 1 - take;
    left -= take;
  }
  const m = new Uint8Array(N);
  for (let i = 0; i < N; i++) m[i] = (d[2 * i]! << 4) | d[2 * i + 1]!;
  return m;
}

function coveringDigests(): Uint8Array[] {
  const out: Uint8Array[] = [];
  for (let v = 0; v < W; v++) out.push(new Uint8Array(N).fill(v * 0x11)); // every message chain sees v
  // t = 256*j + 17*k puts k in both low checksum digits and j in chain 64.
  for (let k = 0; k < W; k++) {
    let j = k % 4;
    if (256 * j + 17 * k > 960) j -= 1;
    out.push(digestWithChecksum(256 * j + 17 * k, k));
  }
  out.push(digestWithChecksum(960, 0), digestWithChecksum(768, 3));
  return out;
}

describe('verifyWOTSPlus compiled: digit coverage', () => {
  const digests = coveringDigests();

  it('the digest set reaches every (chain, digit) pair the scheme can produce', () => {
    const seen = Array.from({ length: LEN }, () => new Set<number>());
    for (const m of digests) wotsPlusDigits(m).forEach((d, i) => seen[i]!.add(d));
    for (let i = 0; i < LEN; i++) {
      // csum <= 960, so chain 64 (csum >> 8) only ever carries 0..3.
      expect(seen[i]!.size, `chain ${i}`).toBe(i === LEN1 ? 4 : W);
    }
  });

  it('accepts an honest signature for every digest in the set', () => {
    const rejected = digests.map((m, k) => (spend(m, wotsPlusSign(m, kp)) ? -1 : k)).filter((k) => k >= 0);
    expect(rejected).toEqual([]);
  }, 600_000);
});

describe('verifyWOTSPlus compiled: forgery attempts', () => {
  const msg = new Uint8Array(N).map((_, i) => (i * 29 + 7) & 0xff);
  const sig = wotsPlusSign(msg, kp);
  const digits = wotsPlusDigits(msg);
  const chunk = (s: Uint8Array, i: number): Uint8Array => s.slice(i * N, (i + 1) * N);
  const advanced = (i: number, by: number): Uint8Array =>
    wotsPlusChain(chunk(sig, i), digits[i]!, by, kp.pubSeed, kp.otsAddress, i);

  it('CONTROL: the honest signature verifies', () => {
    expect(spend(msg, sig)).toBe(true);
  });

  it('rejects a one-bit flip in each of the 67 chains', () => {
    const accepted: number[] = [];
    for (let i = 0; i < LEN; i++) {
      const bad = new Uint8Array(sig);
      bad[i * N + ((i * 7) % N)]! ^= 0x01;
      if (spend(msg, bad)) accepted.push(i);
    }
    expect(accepted).toEqual([]);
  }, 600_000);

  it('rejects chain-advanced forgeries (one chain hashed one step forward)', () => {
    const accepted: number[] = [];
    for (let i = 0; i < LEN; i++) {
      if (digits[i] === W - 1) continue;
      const forged = new Uint8Array(sig);
      forged.set(advanced(i, 1), i * N);
      if (spend(msg, forged)) accepted.push(i);
    }
    expect(accepted).toEqual([]);
  }, 600_000);

  it('rejects every message chain pushed to its endpoint', () => {
    const forged = new Uint8Array(sig);
    for (let i = 0; i < LEN1; i++) forged.set(advanced(i, W - 1 - digits[i]!), i * N);
    expect(spend(msg, forged)).toBe(false);
  });

  it('rejects swapping two chains that carry the same digit', () => {
    let a = -1;
    let b = -1;
    for (let i = 0; i < LEN1 && b < 0; i++) {
      for (let j = i + 1; j < LEN1; j++) {
        if (digits[i] === digits[j]) { a = i; b = j; break; }
      }
    }
    expect(b).toBeGreaterThan(a);
    const swapped = new Uint8Array(sig);
    swapped.set(chunk(sig, b), a * N);
    swapped.set(chunk(sig, a), b * N);
    expect(spend(msg, swapped)).toBe(false);
  });

  it('rejects every chain replaced by chain 0, and an all-zero signature', () => {
    const forged = new Uint8Array(LEN * N);
    for (let i = 0; i < LEN; i++) forged.set(chunk(sig, 0), i * N);
    expect(spend(msg, forged)).toBe(false);
    expect(spend(msg, new Uint8Array(LEN * N))).toBe(false);
  });

  it('rejects the signature replayed against a different digest', () => {
    expect(spend(new Uint8Array(N).fill(0x77), sig)).toBe(false);
  });

  // The three checksum digits are forced by the 64 message digits (csum), so
  // an element that verifies at any OTHER digit must break the L-tree. Forge
  // each checksum chain from a zero start at every digit but the true one.
  // The forgeries above cannot reach this: they keep the honest checksum
  // elements in place and only move message-chain values around.
  it('rejects a checksum chain forged to verify at a digit the message does not allow', () => {
    const accepted: string[] = [];
    for (let c = 0; c < LEN - LEN1; c++) {
      const chain = LEN1 + c;
      for (let d = 0; d < W; d++) {
        if (d === digits[chain]) continue;
        const forged = new Uint8Array(sig);
        forged.set(wotsPlusChain(new Uint8Array(N), 0, d, kp.pubSeed, kp.otsAddress, chain), chain * N);
        if (spend(msg, forged)) accepted.push(`${chain}/${d}`);
      }
    }
    expect(accepted).toEqual([]);
  }, 600_000);
});

const ARG_SOURCE = `
class PQKeyArg extends SmartContract {
  readonly tag: bigint;
  constructor(tag: bigint) {
    super(tag);
    this.tag = tag;
  }
  public spend(msg: ByteString, sig: ByteString, pubkey: ByteString) {
    assert(verifyWOTSPlus(msg, sig, pubkey));
  }
}
`;

describe('verifyWOTSPlus compiled: exact length gates', () => {
  // pubkey is a spend argument here so the gate under test is the script's own,
  // not the compile-time / SDK constructor-length check (PQ-F1).
  const compiled = ScriptExecutionContract.fromSource(ARG_SOURCE, { tag: 1n });
  const run = (m: Uint8Array, s: Uint8Array, pk: Uint8Array): boolean => {
    const script = compiled.execute('spend', [toHex(m), toHex(s), toHex(pk)]).success;
    const interp = TestContract.fromSource(ARG_SOURCE, { tag: 1n })
      .call('spend', { msg: toHex(m), sig: toHex(s), pubkey: toHex(pk) }).success;
    expect(script, 'compiled script and interpreter disagree').toBe(interp);
    return script;
  };
  const msg = new Uint8Array(N).fill(0x10);
  const sig = wotsPlusSign(msg, kp);
  const plus = (b: Uint8Array, x: number): Uint8Array => new Uint8Array([...b, x]);

  it('CONTROL: the honest spend verifies', () => {
    expect(run(msg, sig, kp.pubkey)).toBe(true);
  });
  it('msg must be exactly 32 bytes (a trailing 0x00 would otherwise decode to the same digits)', () => {
    expect(run(plus(msg, 0x00), sig, kp.pubkey)).toBe(false);
    expect(run(plus(msg, 0x07), sig, kp.pubkey)).toBe(false);
    expect(run(msg.subarray(0, 31), sig, kp.pubkey)).toBe(false);
  });
  it('sig must be exactly 2144 bytes', () => {
    expect(run(msg, plus(sig, 0x00), kp.pubkey)).toBe(false);
    expect(run(msg, sig.subarray(0, LEN * N - 1), kp.pubkey)).toBe(false);
  });
  it('pubkey must be exactly 104 bytes', () => {
    expect(run(msg, sig, plus(kp.pubkey, 0x00))).toBe(false);
    expect(run(msg, sig, kp.pubkey.subarray(0, 103))).toBe(false);
  });

  // The script carries no explicit pubkey gate by design: under 72 bytes a
  // split aborts, above that a wrong-length leaf fails the final compare.
  // Pin that at EVERY length, not just the two sizes above — a refactor of
  // the split order, or an "added" gate, must not turn another size into a
  // pass.
  it('pubkey: every length in 0..2*104 except 104 is rejected (the no-gate design, exhaustively)', () => {
    const variant = (len: number): Uint8Array =>
      len <= kp.pubkey.length
        ? kp.pubkey.subarray(0, len)
        : new Uint8Array(Buffer.concat([kp.pubkey, new Uint8Array(len - kp.pubkey.length).fill(0x5a)]));
    const accepted: number[] = [];
    for (let len = 0; len <= 2 * PUBKEY_BYTES; len++) {
      if (len === PUBKEY_BYTES) continue; // the CONTROL above is the honest size
      if (run(msg, sig, variant(len))) accepted.push(len);
    }
    expect(accepted).toEqual([]);
  }, 600_000);
});

describe('verifyWOTSPlus compiled: random reference vectors', () => {
  const RANDOM: Vector[] = JSON.parse(readFileSync(
    new URL('../../../../tests/vectors/wots-rfc8391/xmss-reference-random-vectors.json', import.meta.url), 'utf8'));
  const compiled = ScriptExecutionContract.fromSource(ARG_SOURCE, { tag: 1n });
  const run = (m: Uint8Array, s: Uint8Array, pk: Uint8Array): boolean =>
    compiled.execute('spend', [toHex(m), toHex(s), toHex(pk)]).success;

  it(`accepts all ${RANDOM.length} random reference signatures and rejects each with its last byte flipped`, () => {
    const bad: string[] = [];
    for (const v of RANDOM) {
      const pk = pubkeyOf(v);
      if (!run(hex(v.msg), hex(v.sig), pk)) bad.push(`${v.name}: rejected`);
      const t = hex(v.sig); t[t.length - 1]! ^= 1;
      if (run(hex(v.msg), t, pk)) bad.push(`${v.name}: tamper accepted`);
    }
    expect(bad).toEqual([]);
  }, 600_000);
});

/**
 * Real XMSS signatures from xmss_core_sign (xmss-reference 171ccbd,
 * XMSS-SHA2_10_256) at leaves 0, 1, 777, 1022 of one fixed-seed key. Proves
 * the XMSS-leaf claim end to end: the WOTS+ part of a real XMSS signature,
 * over the real H_msg digest, verifies on the compiled script under a 104-byte
 * pubkey whose leaf, walked up the signature's own authentication path, is the
 * reference's XMSS root. The tree walk below is written here from RFC 8391
 * Alg. 13 (hash-tree ADRS type 2) — independent of wots-plus.ts.
 */
describe('verifyWOTSPlus compiled: real XMSS signatures', () => {
  const X = JSON.parse(readFileSync(
    new URL('../../../../tests/vectors/wots-rfc8391/xmss-reference-xmss-signatures.json', import.meta.url), 'utf8')) as
    { pk: string; signatures: { msg: string; sig: string }[] };
  const sha = (...p: Uint8Array[]): Uint8Array => { const h = createHash('sha256'); p.forEach((x) => h.update(x)); return new Uint8Array(h.digest()); };
  const toByte = (x: number, n: number): Uint8Array => { const b = new Uint8Array(n); for (let i = n - 1, v = x; i >= 0 && v > 0; i--, v = Math.floor(v / 256)) b[i] = v & 255; return b; };
  const words = (...w: number[]): Uint8Array => { const b = new Uint8Array(4 * w.length); w.forEach((x, i) => b.set(toByte(x, 4), 4 * i)); return b; };
  const xor = (a: Uint8Array, b: Uint8Array): Uint8Array => a.map((x, i) => x ^ b[i]!);
  const root = hex(X.pk).subarray(0, 32);
  const pubSeed = hex(X.pk).subarray(32, 64);
  const prf = (adrs: Uint8Array): Uint8Array => sha(toByte(3, 32), pubSeed, adrs);
  const treeNode = (height: number, index: number, l: Uint8Array, r: Uint8Array): Uint8Array => {
    const a = (kam: number) => words(0, 0, 0, 2, 0, height, index, kam);
    return sha(toByte(1, 32), prf(a(0)), xor(l, prf(a(1))), xor(r, prf(a(2))));
  };
  const compiled = ScriptExecutionContract.fromSource(ARG_SOURCE, { tag: 1n });
  const run = (m: Uint8Array, s: Uint8Array, pk: Uint8Array): boolean =>
    compiled.execute('spend', [toHex(m), toHex(s), toHex(pk)]).success;

  it('has the four reference signatures', () => {
    expect(X.signatures).toHaveLength(4);
  });

  for (const entry of X.signatures) {
    const sig = hex(entry.sig);
    const idx = new DataView(sig.buffer, sig.byteOffset).getUint32(0);
    it(`leaf ${idx}: WOTS+ part verifies on-chain and its leaf walks to the XMSS root`, () => {
      const r = sig.subarray(4, 36);
      const wotsSig = sig.subarray(36, 36 + LEN * N);
      const auth = sig.subarray(36 + LEN * N);
      expect(auth).toHaveLength(10 * 32);
      // RFC 8391 H_msg: SHA-256(toByte(2,32) || r || root || toByte(idx,32) || M).
      const digest = sha(toByte(2, 32), r, root, toByte(idx, 32), hex(entry.msg));
      const otsAddress = words(0, 0, 0, 0, idx);
      const ltreeAddress = words(0, 0, 0, 1, idx);
      // Leaf from the signature (pk_from_sig + L-tree), then the auth path.
      const digits = wotsPlusDigits(digest);
      const wotsPk = new Uint8Array(LEN * N);
      for (let i = 0; i < LEN; i++) {
        wotsPk.set(wotsPlusChain(wotsSig.subarray(i * N, (i + 1) * N), digits[i]!, W - 1 - digits[i]!, pubSeed, otsAddress, i), i * N);
      }
      const leaf = wotsPlusLtree(wotsPk, pubSeed, ltreeAddress);
      let node = leaf;
      for (let k = 0; k < 10; k++) {
        const sib = auth.subarray(32 * k, 32 * (k + 1));
        node = ((idx >> k) & 1) === 0 ? treeNode(k, idx >> (k + 1), node, sib) : treeNode(k, idx >> (k + 1), sib, node);
      }
      expect(toHex(node), 'leaf + auth path must rebuild the reference XMSS root').toBe(toHex(root));

      const pubkey = new Uint8Array(Buffer.concat([pubSeed, otsAddress, ltreeAddress, leaf]));
      expect(run(digest, wotsSig, pubkey)).toBe(true);
      const tampered = new Uint8Array(wotsSig); tampered[0]! ^= 1;
      expect(run(digest, tampered, pubkey)).toBe(false);
      const otherLeaf = new Uint8Array(pubkey); otherLeaf[103]! ^= 1;
      expect(run(digest, wotsSig, otherLeaf)).toBe(false);
    });
  }
});

