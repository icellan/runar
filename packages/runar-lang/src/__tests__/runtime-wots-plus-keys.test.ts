/**
 * Browser-safe RFC 8391 WOTS+ key generation and signing in the runar-lang
 * runtime (used by the SDK's wallet helper). Graded against the RFC
 * reference implementation's own vectors (tests/vectors/wots-rfc8391/):
 * every public key, L-tree leaf and signature must match byte for byte, and
 * the address derivation must produce the reference's XMSS addresses.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import {
  wotsPlusAddresses,
  wotsPlusKeygenBytes,
  wotsPlusSignBytes,
  wotsPlusVerifyBytes,
} from '../runtime/wots-plus.js';

interface V {
  name: string; skSeed: string; pubSeed: string; msg: string;
  otsAddr: string; ltreeAddr: string; sig: string; leaf: string;
}
const load = (f: string): V[] => JSON.parse(readFileSync(
  new URL(`../../../../tests/vectors/wots-rfc8391/${f}`, import.meta.url), 'utf8'));
const vectors = [...load('xmss-reference-vectors.json'), ...load('xmss-reference-random-vectors.json')];
const bytes = (h: string): number[] => Array.from(Buffer.from(h, 'hex'));
const hex = (b: number[]): string => Buffer.from(b).toString('hex');
const addr20 = (h: string): number[] => bytes(h.slice(0, 40));

describe('runtime WOTS+ keygen / sign (RFC 8391)', () => {
  it('reproduces every reference public key (leaf) and signature', () => {
    expect(vectors).toHaveLength(29);
    for (const v of vectors) {
      const ots = addr20(v.otsAddr);
      const lt = addr20(v.ltreeAddr);
      const pk = wotsPlusKeygenBytes(bytes(v.skSeed), bytes(v.pubSeed), ots, lt);
      expect(hex(pk), `${v.name}: pubkey`).toBe(v.pubSeed + v.otsAddr.slice(0, 40) + v.ltreeAddr.slice(0, 40) + v.leaf);
      const sig = wotsPlusSignBytes(bytes(v.msg), bytes(v.skSeed), bytes(v.pubSeed), ots);
      expect(hex(sig), `${v.name}: signature`).toBe(v.sig);
      expect(wotsPlusVerifyBytes(bytes(v.msg), sig, pk), `${v.name}: verifies`).toBe(true);
    }
  });

  it('derives the XMSS OTS and L-tree addresses the reference uses for a leaf', () => {
    const byName = (n: string): V => vectors.find((v) => v.name.startsWith(n))!;
    const leaf7 = byName('xmss-leaf-7');
    expect(wotsPlusAddresses(7)).toEqual({ otsAddress: addr20(leaf7.otsAddr), ltreeAddress: addr20(leaf7.ltreeAddr) });
    const mt = byName('xmssmt layer=3');
    expect(wotsPlusAddresses(1023, { layer: 3, tree: 0x0102030405060708n }))
      .toEqual({ otsAddress: addr20(mt.otsAddr), ltreeAddress: addr20(mt.ltreeAddr) });
  });

  it('refuses wrong-length inputs and out-of-range indices instead of producing a key', () => {
    const v = vectors[0]!;
    const ots = addr20(v.otsAddr);
    const lt = addr20(v.ltreeAddr);
    expect(() => wotsPlusKeygenBytes(bytes(v.skSeed).slice(1), bytes(v.pubSeed), ots, lt)).toThrow(/32 bytes/);
    expect(() => wotsPlusKeygenBytes(bytes(v.skSeed), bytes(v.pubSeed), ots.slice(1), lt)).toThrow(/20 bytes/);
    expect(() => wotsPlusSignBytes(bytes(v.msg).slice(1), bytes(v.skSeed), bytes(v.pubSeed), ots)).toThrow(/32-byte/);
    expect(() => wotsPlusAddresses(-1)).toThrow(/index/);
    expect(() => wotsPlusAddresses(2 ** 32)).toThrow(/index/);
    expect(() => wotsPlusAddresses(1.5)).toThrow(/index/);
  });
});
