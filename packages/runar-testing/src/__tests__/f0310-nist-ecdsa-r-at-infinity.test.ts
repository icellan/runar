/**
 * F-0310: a P-256 / P-384 signature whose verification point R is the point at
 * infinity.
 *
 * ECDSA verification computes R = u1·G + u2·Q with u1 = e/s and u2 = r/s, and
 * must refuse R = O (FIPS 186-5 §6.4.2, step 8). Anyone who knows the private
 * key d can reach it: r = -e/d makes u1 + u2·d zero for every s. Both r and s
 * are then in [1, n-1], so the range checks in p256-p384-ecdsa-verify.test.ts
 * do not stop it. The adder sees P + (-P), and its all-zero answer must not
 * compare equal to r.
 *
 * Proves: on ScriptVM both compiled verifiers accept an OpenSSL signature, and
 * return false, without aborting, when only r is replaced by -e/d; OpenSSL
 * refuses the same bytes.
 * Does not prove: anything about a forger who does not know d.
 */
import { describe, it, expect } from 'vitest';
import { createHash, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { emitMethod, emitVerifyECDSA_P256, emitVerifyECDSA_P384 } from 'runar-compiler';
import type { StackOp } from 'runar-ir-schema';
import { ScriptVM } from '../index.js';

const CURVES = [
  {
    name: 'P-256', node: 'prime256v1', bytes: 32, emit: emitVerifyECDSA_P256,
    n: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
  },
  {
    name: 'P-384', node: 'secp384r1', bytes: 48, emit: emitVerifyECDSA_P384,
    n: 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
  },
];

const mod = (v: bigint, n: bigint) => ((v % n) + n) % n;

function powm(base: bigint, exp: bigint, n: bigint): bigint {
  let r = 1n;
  for (let b = mod(base, n), e = exp; e > 0n; e >>= 1n, b = (b * b) % n) {
    if (e & 1n) r = (r * b) % n;
  }
  return r;
}

const fromB64 = (s: string) => Buffer.from(s, 'base64url');

describe.each(CURVES)('F-0310: $name verifyECDSA refuses R = O', { timeout: 60_000 }, (c) => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: c.node });
  const jwk = privateKey.export({ format: 'jwk' }) as { d: string; x: string; y: string };
  const pad = (b: Buffer) => b.toString('hex').padStart(2 * c.bytes, '0');
  const y = fromB64(jwk.y);
  const pubkey = Buffer.from(((y[y.length - 1]! & 1) === 0 ? '02' : '03') + pad(fromB64(jwk.x)), 'hex');
  const msg = Buffer.from('F-0310 R at infinity');
  const genuine = sign('sha256', msg, { key: privateKey, dsaEncoding: 'ieee-p1363' });

  const e = BigInt('0x' + createHash('sha256').update(msg).digest('hex'));
  const d = BigInt('0x' + pad(fromB64(jwk.d)));
  const r = mod(-e * powm(d, c.n - 2n, c.n), c.n);
  const forged = Buffer.concat([
    Buffer.from(r.toString(16).padStart(2 * c.bytes, '0'), 'hex'),
    genuine.subarray(c.bytes),
  ]);

  const openssl = (sig: Buffer) =>
    verify('sha256', msg, { key: createPublicKey(privateKey), dsaEncoding: 'ieee-p1363' }, sig);

  /** The verifier's verdict. It must leave one boolean and never abort. */
  function script(sig: Buffer): boolean {
    const ops: StackOp[] = [msg, sig, pubkey].map(
      (value) => ({ op: 'push', value: Uint8Array.from(value) }) as StackOp,
    );
    c.emit((o: StackOp) => ops.push(o));
    const { scriptHex } = emitMethod({ name: 't', ops } as never) as { scriptHex: string };
    const res = new ScriptVM().executeHex(scriptHex);
    expect(res.error ?? null).toBe(null);
    expect(res.stack).toHaveLength(1);
    return res.stack[0]!.some((b) => b !== 0);
  }

  it('premise: r = -e/d is in range and gives u1 + u2·d = 0', () => {
    const s = BigInt('0x' + genuine.subarray(c.bytes).toString('hex'));
    const w = powm(s, c.n - 2n, c.n);
    expect(r > 0n && r < c.n && s > 0n && s < c.n).toBe(true);
    expect(mod(e * w + r * w * d, c.n)).toBe(0n);
  });

  it('CONTROL: accepts the genuine signature, as OpenSSL does', () => {
    expect(openssl(genuine)).toBe(true);
    expect(script(genuine)).toBe(true);
  });

  it('refuses the signature with only r replaced, as OpenSSL does', () => {
    expect(openssl(forged)).toBe(false);
    expect(script(forged)).toBe(false);
  });
});
