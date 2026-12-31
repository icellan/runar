import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { checkSig as langCheckSig, checkMultiSig as langCheckMultiSig } from 'runar-lang/runtime';
import { TEST_MESSAGE_DIGEST, verifyTestMessageSigHex } from '../crypto/ecdsa.js';

// ---------------------------------------------------------------------------
// F-242 (CL-BUG-160): the interpreter's checkSig (`verifyTestMessageSig`,
// REAL ECDSA over the fixed TEST_MESSAGE) must apply strict DER, as a node
// does. It parsed through @bsv/sdk `Signature.fromDER`, which accepts an
// INTEGER whose top bit is set without the 0x00 sign pad.
//
// Uses the conformance/sdk-der vectors signed over SHA256(TEST_MESSAGE) —
// the only digest this verifier checks against. Proves it reaches the fixture
// verdict on each of them (controls accepted, re-encodings refused). Does not
// prove anything about the vectors over other digests; der-strict.test.ts in
// runar-sdk covers those, and the fixture's own integrity.
// ---------------------------------------------------------------------------

const fixture = JSON.parse(
  readFileSync(
    resolve(dirname(fileURLToPath(import.meta.url)), '../../../../conformance/sdk-der/vectors.json'),
    'utf8',
  ),
) as { pubkey: string; vectors: Array<{ id: string; digest: string; sig: string; ok: boolean }> };

const vectors = fixture.vectors.filter((v) => v.digest === TEST_MESSAGE_DIGEST);

describe('verifyTestMessageSig strict DER (F-242)', () => {
  it('has vectors over the test-message digest, both controls and refusals', () => {
    expect(vectors.some((v) => v.ok)).toBe(true);
    expect(vectors.some((v) => !v.ok)).toBe(true);
  });

  for (const v of vectors) {
    it(`${v.ok ? 'accepts' : 'refuses'} ${v.id}`, () => {
      expect(verifyTestMessageSigHex(v.sig, fixture.pubkey)).toBe(v.ok);
    });
  }
});

// ---------------------------------------------------------------------------
// F-0137: the bare checkSig builtin also refuses a high S, as OP_CHECKSIG does.
// Both TypeScript implementations (runar-testing's and runar-lang's runtime)
// accepted one; the Go, Python and Zig builtins too. Proves the verdict on the
// four shared vectors, including both sides of the (n-1)/2 bound. Does not
// touch the signed envelope, which accepts a high S on purpose.
// ---------------------------------------------------------------------------

const lowS = JSON.parse(
  readFileSync(
    resolve(dirname(fileURLToPath(import.meta.url)), '../../../../conformance/sdk-der/low-s-vectors.json'),
    'utf8',
  ),
) as { vectors: Array<{ id: string; pubkey: string; sig: string; ok: boolean }> };

describe('checkSig builtin low-S (F-0137)', () => {
  it.each(lowS.vectors)('$id: ok=$ok', (v) => {
    expect(verifyTestMessageSigHex(v.sig, v.pubkey)).toBe(v.ok);
    expect(verifyTestMessageSigHex(`${v.sig}41`, v.pubkey)).toBe(v.ok);
    expect(langCheckSig(v.sig as never, v.pubkey as never)).toBe(v.ok);
    expect(langCheckMultiSig([v.sig as never], [v.pubkey as never])).toBe(v.ok);
  });
});
