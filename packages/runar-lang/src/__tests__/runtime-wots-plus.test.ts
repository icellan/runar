/**
 * The runar-lang native runtime's verifyWOTSPlus is a REAL RFC 8391 verifier
 * (unlike the legacy verifyWOTS stub), graded against the RFC reference
 * implementation's own vectors (tests/vectors/wots-rfc8391/).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { verifyWOTSPlus } from '../runtime/builtins.js';
import type { ByteString } from '../types.js';

interface V { name: string; pubSeed: string; msg: string; otsAddr: string; ltreeAddr: string; sig: string; leaf: string }
const load = (f: string): V[] => JSON.parse(readFileSync(
  new URL(`../../../../tests/vectors/wots-rfc8391/${f}`, import.meta.url), 'utf8'));
const vectors = [...load('xmss-reference-vectors.json'), ...load('xmss-reference-random-vectors.json')];
const bs = (h: string): ByteString => h as unknown as ByteString;
const pubkey = (v: V): string => v.pubSeed + v.otsAddr.slice(0, 40) + v.ltreeAddr.slice(0, 40) + v.leaf;
const flip = (h: string, at: number): string => h.slice(0, at) + (h[at] === '0' ? '1' : '0') + h.slice(at + 1);

describe('runtime verifyWOTSPlus (RFC 8391, real verification)', () => {
  it('accepts every reference signature', () => {
    expect(vectors).toHaveLength(29);
    const rejected = vectors.filter((v) => !verifyWOTSPlus(bs(v.msg), bs(v.sig), bs(pubkey(v)))).map((v) => v.name);
    expect(rejected).toEqual([]);
  });

  it('rejects tampering and wrong lengths', () => {
    const v = vectors[0]!;
    expect(verifyWOTSPlus(bs(v.msg), bs(flip(v.sig, 7)), bs(pubkey(v)))).toBe(false);
    expect(verifyWOTSPlus(bs(flip(v.msg, 0)), bs(v.sig), bs(pubkey(v)))).toBe(false);
    expect(verifyWOTSPlus(bs(v.msg), bs(v.sig), bs(flip(pubkey(v), 207)))).toBe(false);
    expect(verifyWOTSPlus(bs(v.msg + '00'), bs(v.sig), bs(pubkey(v)))).toBe(false);
    expect(verifyWOTSPlus(bs(v.msg), bs(v.sig + '00'), bs(pubkey(v)))).toBe(false);
    expect(verifyWOTSPlus(bs(v.msg), bs(v.sig), bs(pubkey(v).slice(0, 206)))).toBe(false);
  });
});
