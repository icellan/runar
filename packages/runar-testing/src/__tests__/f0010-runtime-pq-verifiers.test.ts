/**
 * F-0010 — the `runar-lang/runtime` post-quantum verifiers answered `true` to
 * everything.
 *
 * `runar-lang/runtime` is what a `.runar.ts` contract executes against when it
 * is run as native TypeScript. Its `verifyWOTS` and all six
 * `verifySLHDSA_SHA2_*` were literal `return true`, so a native test of a
 * post-quantum wallet accepted an empty signature, a forgery, and a signature
 * made with somebody else's key — while the compiled script and the
 * `TestContract` interpreter (which use the reference verifiers in
 * `../crypto/`) reject all three.
 *
 * This file lives in runar-testing rather than runar-lang because the signers
 * live here: a rejection test alone is satisfied by a verifier that is
 * always-false or mis-wired, so every scheme is also shown ACCEPTING a
 * genuinely valid signature, and every verdict is compared with the reference
 * verifier the interpreter uses.
 *
 * What this proves: for each of the seven verifiers, the runtime accepts a
 * valid signature, rejects each crafted forgery below, and agrees with
 * `wotsVerify` / `slhVerify` on every one of those inputs.
 *
 * What it does not prove: that the runtime verifier agrees with the EMITTED
 * script (the reference verifiers are tied to the script by the
 * post-quantum-*-dual-oracle and ACVP suites, not here); agreement on inputs
 * outside the listed cases; and nothing about `checkPreimage` or the preimage
 * extractors, which are still constants in this runtime.
 */
import { describe, it, expect } from 'vitest';
import {
  toByteString,
  verifyWOTS,
  verifySLHDSA_SHA2_128s,
  verifySLHDSA_SHA2_128f,
  verifySLHDSA_SHA2_192s,
  verifySLHDSA_SHA2_192f,
  verifySLHDSA_SHA2_256s,
  verifySLHDSA_SHA2_256f,
} from 'runar-lang/runtime';
import {
  wotsKeygen, wotsSign, wotsVerify, chain, messageDigits, WOTS_PARAMS,
} from '../crypto/wots.js';
import {
  slhKeygen, slhSign, slhVerify,
  SLH_SHA2_128s, SLH_SHA2_128f, SLH_SHA2_192s, SLH_SHA2_192f, SLH_SHA2_256s, SLH_SHA2_256f,
  type SLHParams,
} from '../crypto/slh-dsa.js';

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

function flip(bytes: Uint8Array, index: number): Uint8Array {
  const out = new Uint8Array(bytes);
  out[index]! ^= 0x01;
  return out;
}

type RuntimeVerifier = (msg: never, sig: never, pubkey: never) => boolean;

function run(fn: RuntimeVerifier, msg: Uint8Array, sig: Uint8Array, pk: Uint8Array): boolean {
  return (fn as unknown as (m: string, s: string, p: string) => boolean)(
    toByteString(toHex(msg)), toByteString(toHex(sig)), toByteString(toHex(pk)),
  );
}

describe('F-0010: runar-lang/runtime verifyWOTS is a real verifier', () => {
  const N = WOTS_PARAMS.N;
  const seed = new Uint8Array(32); seed[0] = 0x42;
  const pubSeed = new Uint8Array(32); pubSeed[0] = 0x01;
  const { sk, pk } = wotsKeygen(seed, pubSeed);
  const msg = new TextEncoder().encode('f-0010 wots');
  const sig = wotsSign(msg, sk, pubSeed);

  it('accepts a valid signature', () => {
    expect(wotsVerify(msg, sig, pk)).toBe(true);
    expect(run(verifyWOTS, msg, sig, pk)).toBe(true);
  });

  // Chain-advanced forgery: anyone holding a signature can hash one chain
  // element one step further without the secret key. That element is the
  // correct signature element for a message whose digit is one higher; the
  // checksum chains are what stop it being accepted.
  const digits = messageDigits(msg);
  const advIdx = digits.findIndex(d => d < WOTS_PARAMS.W - 1);
  const advanced = new Uint8Array(sig);
  advanced.set(
    chain(sig.slice(advIdx * N, (advIdx + 1) * N), digits[advIdx]!, 1, pubSeed, advIdx),
    advIdx * N,
  );

  const other = wotsKeygen(new Uint8Array(32).fill(0x07), pubSeed);
  const otherSeed = new Uint8Array(32); otherSeed[0] = 0x02;

  const cases: Array<[string, Uint8Array, Uint8Array, Uint8Array]> = [
    ['empty everything', new Uint8Array(0), new Uint8Array(0), new Uint8Array(0)],
    ['empty signature', msg, new Uint8Array(0), pk],
    ['all-zero signature of the right length', msg, new Uint8Array(sig.length), pk],
    ['one chain advanced one step', msg, advanced, pk],
    ['valid signature for a different message', new TextEncoder().encode('f-0010 wots!'), sig, pk],
    ['valid signature under a different key', msg, wotsSign(msg, other.sk, pubSeed), pk],
    ['right pkRoot, wrong pubSeed', msg, sig, concat(otherSeed, pk.slice(N))],
    ['32-byte public key (pkRoot only)', msg, sig, pk.slice(N)],
    ['valid signature with one trailing byte', msg, concat(sig, new Uint8Array(1)), pk],
    ['valid signature missing its last element', msg, sig.slice(0, sig.length - N), pk],
    ['one bit flipped in a checksum chain element', msg, flip(sig, 66 * N), pk],
  ];

  it.each(cases)('rejects: %s', (_name, m, s, p) => {
    expect(wotsVerify(m, s, p)).toBe(false);
    expect(run(verifyWOTS, m, s, p)).toBe(false);
  });
});

const SLH: Array<[SLHParams, RuntimeVerifier, SLHParams, RuntimeVerifier]> = [
  [SLH_SHA2_128s, verifySLHDSA_SHA2_128s, SLH_SHA2_128f, verifySLHDSA_SHA2_128f],
  [SLH_SHA2_128f, verifySLHDSA_SHA2_128f, SLH_SHA2_128s, verifySLHDSA_SHA2_128s],
  [SLH_SHA2_192s, verifySLHDSA_SHA2_192s, SLH_SHA2_192f, verifySLHDSA_SHA2_192f],
  [SLH_SHA2_192f, verifySLHDSA_SHA2_192f, SLH_SHA2_192s, verifySLHDSA_SHA2_192s],
  [SLH_SHA2_256s, verifySLHDSA_SHA2_256s, SLH_SHA2_256f, verifySLHDSA_SHA2_256f],
  [SLH_SHA2_256f, verifySLHDSA_SHA2_256f, SLH_SHA2_256s, verifySLHDSA_SHA2_256s],
];

describe.each(SLH)('F-0010: runar-lang/runtime $name verifier is real', (params, verify, sibling, siblingVerify) => {
  const { n, k, a } = params;
  const seed = new Uint8Array(3 * n); seed[0] = 0x42;
  const { sk, pk } = slhKeygen(params, seed);
  const msg = new TextEncoder().encode(`f-0010 ${params.name}`);
  const sig = slhSign(params, msg, sk);

  // PK.seed is the last third of the keygen seed, so it has to differ there
  // for `other` to carry a different PK.seed as well as a different PK.root.
  const otherSeed = new Uint8Array(3 * n); otherSeed[0] = 0x43; otherSeed[2 * n] = 0x99;
  const other = slhKeygen(params, otherSeed);

  it('accepts a valid signature', () => {
    expect(slhVerify(params, msg, sig, pk)).toBe(true);
    expect(run(verify, msg, sig, pk)).toBe(true);
  });

  // Same key size, same security level, different tree shape: a signature is
  // only valid under the parameter set that produced it.
  it('rejects a valid signature presented to the sibling parameter set', () => {
    expect(slhVerify(sibling, msg, sig, pk)).toBe(false);
    expect(run(siblingVerify, msg, sig, pk)).toBe(false);
  });

  const forsEnd = n + k * (1 + a) * n;
  const cases: Array<[string, Uint8Array, Uint8Array, Uint8Array]> = [
    ['empty everything', new Uint8Array(0), new Uint8Array(0), new Uint8Array(0)],
    ['empty signature', msg, new Uint8Array(0), pk],
    ['all-zero signature of the right length', msg, new Uint8Array(sig.length), pk],
    ['valid signature for a different message', new TextEncoder().encode('forged'), sig, pk],
    ['valid signature under a different key', msg, slhSign(params, msg, other.sk), pk],
    ['right PK.root, wrong PK.seed', msg, sig, concat(other.pk.slice(0, n), pk.slice(n))],
    ['right PK.seed, wrong PK.root', msg, sig, flip(pk, 2 * n - 1)],
    ['public key truncated to PK.seed', msg, sig, pk.slice(0, n)],
    ['valid signature with one trailing byte', msg, concat(sig, new Uint8Array(1)), pk],
    ['valid signature missing its last byte', msg, sig.slice(0, sig.length - 1), pk],
    ['one bit flipped in the randomizer R', msg, flip(sig, 0), pk],
    ['one bit flipped in the first FORS secret', msg, flip(sig, n), pk],
    ['one bit flipped in the last FORS auth node', msg, flip(sig, forsEnd - 1), pk],
    ['one bit flipped in the first hypertree WOTS element', msg, flip(sig, forsEnd), pk],
    ['one bit flipped in the top-layer auth path', msg, flip(sig, sig.length - 1), pk],
  ];

  it.each(cases)('rejects: %s', (_name, m, s, p) => {
    expect(slhVerify(params, m, s, p)).toBe(false);
    expect(run(verify, m, s, p)).toBe(false);
  });
});
