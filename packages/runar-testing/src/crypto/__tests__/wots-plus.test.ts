/**
 * RFC 8391 WOTS+ reference vs. the RFC's own reference implementation.
 *
 * Vectors: tests/vectors/wots-rfc8391/xmss-reference-vectors.json, emitted by
 * xmss-reference-driver.c built against xmss-reference 171ccbd (the code the
 * RFC cites). Every byte of pk, sig and L-tree leaf must match.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import {
  wotsPlusPkGen, wotsPlusSign, wotsPlusLtree, wotsPlusKeygen, wotsPlusVerify, wotsPlusDigits, WOTS_PLUS_PARAMS,
} from '../wots-plus.js';

interface Vector {
  name: string; skSeed: string; pubSeed: string; msg: string;
  otsAddr: string; ltreeAddr: string; pk: string; sig: string; leaf: string;
}
const VECTORS: Vector[] = JSON.parse(readFileSync(
  new URL('../../../../../tests/vectors/wots-rfc8391/xmss-reference-vectors.json', import.meta.url), 'utf8'));
const hex = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, 'hex'));
const toHex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
/** The reference prints full 32-byte addresses; the builtin takes the first 20. */
const prefix = (s: string): Uint8Array => hex(s).subarray(0, 20);

describe('RFC 8391 WOTS+ reference implementation', () => {
  it('has the five reference vectors', () => {
    expect(VECTORS).toHaveLength(5);
  });

  for (const v of VECTORS) {
    describe(v.name, () => {
      const pubSeed = hex(v.pubSeed);
      const key = { skSeed: hex(v.skSeed), pubSeed, otsAddress: prefix(v.otsAddr) };
      // Words 5..7 of the vector addresses are ignored: the reference overwrites
      // them (chain/height, hash/index, keyAndMask), as the builtin does.
      it('public key matches byte for byte', () => {
        expect(toHex(wotsPlusPkGen(key.skSeed, pubSeed, key.otsAddress))).toBe(v.pk);
      });
      it('signature matches byte for byte', () => {
        expect(toHex(wotsPlusSign(hex(v.msg), key))).toBe(v.sig);
      });
      it('L-tree leaf matches byte for byte', () => {
        expect(toHex(wotsPlusLtree(hex(v.pk), pubSeed, prefix(v.ltreeAddr)))).toBe(v.leaf);
      });
      it('verifies the reference signature under the 104-byte pubkey', () => {
        const pubkey = Buffer.concat([pubSeed, prefix(v.otsAddr), prefix(v.ltreeAddr), hex(v.leaf)]);
        expect(wotsPlusVerify(hex(v.msg), hex(v.sig), pubkey)).toBe(true);
      });
    });
  }

  it('reproduces go-xmssmt\'s published fingerprints (SHAKE128, 10 bytes)', () => {
    const fp = (b: Uint8Array): string => createHash('shake128', { outputLength: 10 }).update(b).digest('hex');
    expect(fp(hex(VECTORS[0]!.pk))).toBe('a5df5a7785a48961552e');
    expect(fp(hex(VECTORS[0]!.sig))).toBe('4443fb313e5b0c2e8bec');
    expect(fp(hex(VECTORS[1]!.leaf))).toBe('fc27066a9b31c0069597');
  });
});

describe('RFC 8391 WOTS+ verify', () => {
  const kp = wotsPlusKeygen({ skSeed: new Uint8Array(32).fill(7), pubSeed: new Uint8Array(32).fill(9) });
  const msg = new Uint8Array(32).fill(0x42);
  const sig = wotsPlusSign(msg, kp);

  it('round-trips', () => {
    expect(kp.pubkey).toHaveLength(WOTS_PLUS_PARAMS.PUBKEY_BYTES);
    expect(wotsPlusVerify(msg, sig, kp.pubkey)).toBe(true);
  });
  it('rejects wrong lengths of msg, sig and pubkey', () => {
    expect(wotsPlusVerify(new Uint8Array([...msg, 0]), sig, kp.pubkey)).toBe(false);
    expect(wotsPlusVerify(msg.subarray(1), sig, kp.pubkey)).toBe(false);
    expect(wotsPlusVerify(msg, new Uint8Array([...sig, 0]), kp.pubkey)).toBe(false);
    expect(wotsPlusVerify(msg, sig, kp.pubkey.subarray(1))).toBe(false);
  });
  it('rejects a different message and a tampered leaf', () => {
    expect(wotsPlusVerify(new Uint8Array(32).fill(0x43), sig, kp.pubkey)).toBe(false);
    const bad = new Uint8Array(kp.pubkey); bad[103]! ^= 1;
    expect(wotsPlusVerify(msg, sig, bad)).toBe(false);
  });
  it('checksum digits follow RFC 8391 Algorithm 5', () => {
    expect(wotsPlusDigits(new Uint8Array(32)).slice(64)).toEqual([3, 12, 0]);  // csum 960 << 4 = 0x3c00
    expect(wotsPlusDigits(new Uint8Array(32).fill(0xff)).slice(64)).toEqual([0, 0, 0]);
  });
});

/**
 * Deterministic random vectors from the same reference
 * (tests/vectors/wots-rfc8391/xmss-reference-extra-driver.c, `random 24
 * 20261207`): random seeds, digests and all five address words.
 * WOTS_PLUS_RANDOM_VECTORS points at a larger local run (e.g. `random 500`).
 */
describe('RFC 8391 WOTS+ reference implementation: random reference vectors', () => {
  const file = process.env.WOTS_PLUS_RANDOM_VECTORS
    ?? new URL('../../../../../tests/vectors/wots-rfc8391/xmss-reference-random-vectors.json', import.meta.url).pathname;
  const vectors: Vector[] = JSON.parse(readFileSync(file, 'utf8'));

  it(`matches all ${vectors.length} vectors byte for byte (pk, sig, leaf, verify)`, () => {
    expect(vectors.length).toBeGreaterThanOrEqual(24);
    const bad: string[] = [];
    for (const v of vectors) {
      const pubSeed = hex(v.pubSeed);
      const key = { skSeed: hex(v.skSeed), pubSeed, otsAddress: prefix(v.otsAddr) };
      const pk = wotsPlusPkGen(key.skSeed, pubSeed, key.otsAddress);
      if (toHex(pk) !== v.pk) { bad.push(`${v.name}: pk`); continue; }
      if (toHex(wotsPlusSign(hex(v.msg), key)) !== v.sig) bad.push(`${v.name}: sig`);
      if (toHex(wotsPlusLtree(pk, pubSeed, prefix(v.ltreeAddr))) !== v.leaf) bad.push(`${v.name}: leaf`);
      const pubkey = Buffer.concat([pubSeed, prefix(v.otsAddr), prefix(v.ltreeAddr), hex(v.leaf)]);
      if (!wotsPlusVerify(hex(v.msg), hex(v.sig), pubkey)) bad.push(`${v.name}: verify`);
    }
    expect(bad).toEqual([]);
  }, 600_000);
});

