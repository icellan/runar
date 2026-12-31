import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJson, signEnvelope, verifyEnvelope } from '../envelope.js';
import type { SignedEnvelope } from '../envelope.js';

// F-0056: an integer outside -(2^53-1)..2^53-1 is refused on the envelope wire,
// by canonicalJson when it writes and by verifyEnvelope when it reads.
//
// Test proves: this SDK gives the answer in the shared vectors, and a bigint is
// refused as well as a number. Every envelope in the file is validly signed, so
// a missing check shows as ok.
// Test does not prove: the other six SDKs (each replays the same file), or that
// the integer in the caller's own data was not rounded before it got here.

const vectors = JSON.parse(
  readFileSync(
    resolve(dirname(fileURLToPath(import.meta.url)), '../../../../conformance/sdk-envelope/integer-domain-vectors.json'),
    'utf8',
  ),
) as {
  verify_now_ms: number;
  canonical_json: Array<{ _vector_id: string; input_text: string; expected?: string; expect_refused?: true }>;
  verify: Array<{ _vector_id: string; expect_ok: boolean; reason?: string; envelope: SignedEnvelope }>;
};

describe('F-0056: integers past 2^53-1 on the envelope wire', () => {
  it('has vectors', () => {
    expect(vectors.canonical_json.length).toBeGreaterThan(0);
    expect(vectors.verify.length).toBeGreaterThan(0);
  });

  it.each(vectors.canonical_json)('canonicalJson $_vector_id', (v) => {
    const value: unknown = JSON.parse(v.input_text);
    if (v.expect_refused) expect(() => canonicalJson(value)).toThrow(/2\^53/);
    else expect(canonicalJson(value)).toBe(v.expected);
  });

  it.each(vectors.verify)('verifyEnvelope $_vector_id', (v) => {
    const r = verifyEnvelope({ envelope: v.envelope, nowMs: vectors.verify_now_ms });
    expect(r.ok, `reason=${r.reason}`).toBe(v.expect_ok);
    expect(r.reason).toBe(v.reason);
  });

  it('applies the limit to a bigint', () => {
    expect(canonicalJson({ n: 9007199254740991n })).toBe('{"n":9007199254740991}');
    expect(canonicalJson({ n: -9007199254740991n })).toBe('{"n":-9007199254740991}');
    expect(() => canonicalJson({ n: 9007199254740992n })).toThrow(/2\^53/);
    expect(() => canonicalJson({ n: -9007199254740992n })).toThrow(/2\^53/);
    expect(() => canonicalJson({ n: 10n ** 30n })).toThrow(/2\^53/);
  });

  it('signEnvelope refuses before it asks for a signature', async () => {
    let signed = false;
    const signer = {
      signHash: async () => {
        signed = true;
        return '00';
      },
      getPublicKey: async () => '02' + '00'.repeat(32),
    };
    await expect(signEnvelope({ data: { id: 9007199254740993n }, signer })).rejects.toThrow(/2\^53/);
    expect(signed).toBe(false);
  });
});
