/**
 * F-1398: a fixed vector corpus for the compiled P-256 / P-384 verifiers.
 *
 * `testdata/nist-ecdsa-verify-vectors.json` holds OpenSSL signatures and
 * hand-constructed edge cases (high-S, R.x >= n, s = 1, range aliases,
 * u1*G + u2*Q = O, SEC1 prefixes, wrong lengths). Each row's `ref` was
 * computed by a reference implementation and cross-checked against OpenSSL,
 * not by any Rúnar code.
 *
 * The lock asserts `verify(...) === expected`, so a FALSE row passes only when
 * the verifier returns false: a script abort fails it.
 */
import { createPublicKey, verify, ECDH } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, it, expect } from 'vitest';
import { ScriptExecutionContract } from '../script-execution.js';

interface Vector { bits: 256 | 384; id: string; msg: string; sig: string; pk: string; ref: boolean }

const VECTORS = JSON.parse(
  readFileSync(resolve(__dirname, 'testdata/nist-ecdsa-verify-vectors.json'), 'utf8'),
) as Vector[];

/** OpenSSL's verdict. A key or signature it cannot parse is a rejection. */
function openssl(v: Vector): boolean {
  const width = v.bits / 8;
  try {
    const pk = Buffer.from(v.pk, 'hex');
    const sig = Buffer.from(v.sig, 'hex');
    if (pk.length !== width + 1 || (pk[0] !== 2 && pk[0] !== 3) || sig.length !== 2 * width) return false;
    const curve = v.bits === 256 ? 'prime256v1' : 'secp384r1';
    const full = ECDH.convertKey(pk, curve, undefined, undefined, 'uncompressed') as Buffer;
    const key = createPublicKey({
      format: 'jwk',
      key: {
        kty: 'EC',
        crv: v.bits === 256 ? 'P-256' : 'P-384',
        x: full.subarray(1, 1 + width).toString('base64url'),
        y: full.subarray(1 + width).toString('base64url'),
      },
    });
    return verify('sha256', Buffer.from(v.msg, 'hex'), { key, dsaEncoding: 'ieee-p1363' }, sig);
  } catch {
    return false;
  }
}

function lock(bits: 256 | 384): ScriptExecutionContract {
  const curve = `P${bits}`;
  return ScriptExecutionContract.fromSource(
    `import { SmartContract, assert, verifyECDSA_${curve} } from 'runar-lang';
import type { ByteString, ${curve}Point } from 'runar-lang';
class Verify extends SmartContract {
  constructor() { super(); }
  public check(msg: ByteString, sig: ByteString, pk: ByteString, expected: boolean) {
    assert(verifyECDSA_${curve}(msg, sig, pk) === expected);
  }
}
`,
    {},
    'Verify.runar.ts',
  );
}

describe('F-1398: NIST ECDSA vectors on the compiled verifiers', () => {
  it('the corpus has 26 accepting and 82 rejecting rows', () => {
    expect(VECTORS.filter((v) => v.ref).length).toBe(26);
    expect(VECTORS.filter((v) => !v.ref).length).toBe(82);
  });

  it('OpenSSL agrees with every expected verdict', () => {
    expect(VECTORS.filter((v) => openssl(v) !== v.ref).map((v) => `${v.bits} ${v.id}`)).toEqual([]);
  });

  for (const bits of [256, 384] as const) {
    const contract = lock(bits);
    const rows = VECTORS.filter((v) => v.bits === bits).map((v) => [v.id, v] as const);
    it.each(rows)(`P-${bits}: %s`, { timeout: 120_000 }, (_id, v) => {
      const r = contract.execute('check', [v.msg, v.sig, v.pk, v.ref]);
      expect(r.success, r.error).toBe(true);
    });
  }

  it('the lock is not satisfied by the opposite verdict', { timeout: 120_000 }, () => {
    const v = VECTORS[0]!;
    expect(lock(v.bits).execute('check', [v.msg, v.sig, v.pk, !v.ref]).success).toBe(false);
  });
});
