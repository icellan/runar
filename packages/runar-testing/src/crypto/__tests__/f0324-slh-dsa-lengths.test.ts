// F-0324 (CL-BUG-242, AG-BUG-083): slhKeygen and slhSign sliced the seed / sk
// without checking their lengths. Uint8Array.slice never throws, so a short
// seed or sk was silently zero-length-padded into SHORT key parts (a 47-byte
// seed produced a "key"), and a long one was silently truncated (two seeds,
// one key; a 65-byte sk signed with its first 64 bytes).
//
// Proves: a seed that is not exactly 3n bytes and an sk that is not exactly 4n
// bytes are refused with an Error naming the required length; exact lengths
// still sign and verify.
// Does not prove: slhVerify length handling (it already rejects a wrong pk or
// signature length; not changed here).
import { describe, it, expect } from 'vitest';
import { slhKeygen, slhSign, slhVerify, SLH_SHA2_128f } from '../slh-dsa.js';

describe('F-0324: SLH-DSA keygen/sign refuse wrong seed and sk lengths', () => {
  const p = SLH_SHA2_128f; // n = 16: seed 48, sk 64

  it('refuses a seed that is not 3n bytes', () => {
    for (const l of [47, 49, 0]) {
      expect(() => slhKeygen(p, new Uint8Array(l)), `seed of ${l}`).toThrow(/seed must be 48 bytes/);
    }
  });

  it('refuses an sk that is not 4n bytes, and exact lengths still work', () => {
    const kp = slhKeygen(p, new Uint8Array(48));
    const long = new Uint8Array(65);
    long.set(kp.sk);
    for (const sk of [kp.sk.slice(0, 63), long, new Uint8Array(0)]) {
      expect(() => slhSign(p, new Uint8Array([1]), sk), `sk of ${sk.length}`).toThrow(/sk must be 64 bytes/);
    }
    const msg = new Uint8Array([1]);
    expect(slhVerify(p, msg, slhSign(p, msg, kp.sk), kp.pk)).toBe(true);
  });
});
