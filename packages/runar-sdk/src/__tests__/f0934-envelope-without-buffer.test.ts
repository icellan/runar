/**
 * F-0934: canonicalJson and verifyEnvelope measured string byte lengths with
 * `Buffer.byteLength` (runar-ir-schema/src/canonical-json.ts and
 * src/envelope.ts), so the envelope wire protocol threw
 * `ReferenceError: Buffer is not defined` in an unpolyfilled browser, while the
 * README named only RPCProvider as needing Buffer.
 *
 * Proves: with `globalThis.Buffer` removed, canonicalJson produces the same
 * bytes as with it (ASCII and 2-, 3- and 4-byte characters; canonicalJson refuses a lone surrogate),
 * a signed envelope still round-trips through verifyEnvelope, and the
 * oversize guards still fire at the same boundary (payload of exactly
 * MAX_IR_BYTES UTF-8 bytes passes the size guard, one byte more is
 * `too-large`).
 * Does not prove: that nothing else in a browser bundle needs Buffer (RPCProvider
 * does, and @bsv/sdk's own internals were not audited), or any wire-byte change
 * (none is expected: only the length guard changed, not the serialization).
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { BigNumber, PrivateKey, Utils } from '@bsv/sdk';
import { sign as ecdsaSignRaw } from '@bsv/sdk/primitives/ECDSA';
import { canonicalJson, signEnvelope, verifyEnvelope } from '../index.js';
import type { EnvelopeSigner } from '../envelope.js';
import { InputLimits } from 'runar-ir-schema';

class TestSigner implements EnvelopeSigner {
  constructor(private readonly priv: PrivateKey) {}
  async signHash(digest: number[]): Promise<string> {
    const sig = ecdsaSignRaw(new BigNumber(digest), this.priv as unknown as BigNumber, true);
    return Utils.toHex(sig.toDER() as number[]);
  }
  async getPublicKey(): Promise<string> {
    return this.priv.toPublicKey().toDER('hex') as string;
  }
}

const SAMPLE = { a: 'plain', b: 'é', c: '€', d: '😀', e: ['x', { k: 'ü' }] };

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('F-0934: envelope wire protocol without Buffer', () => {
  it('canonicalJson gives the same bytes with and without globalThis.Buffer', () => {
    const withBuffer = canonicalJson(SAMPLE);
    vi.stubGlobal('Buffer', undefined);
    expect(typeof (globalThis as { Buffer?: unknown }).Buffer).toBe('undefined');
    expect(canonicalJson(SAMPLE)).toBe(withBuffer);
  });

  it('a signed envelope verifies with Buffer removed', async () => {
    const signer = new TestSigner(new PrivateKey(1n));
    const env = await signEnvelope({ data: { kind: 'hello', s: 'é€😀' }, signer });
    vi.stubGlobal('Buffer', undefined);
    const r = verifyEnvelope({ envelope: env });
    expect(r.ok, JSON.stringify(r)).toBe(true);
  });

  it('the payload size guard keeps its boundary with Buffer removed', async () => {
    const signer = new TestSigner(new PrivateKey(1n));
    const env = await signEnvelope({ data: { kind: 'x' }, signer });
    vi.stubGlobal('Buffer', undefined);
    const limit = InputLimits.MAX_IR_BYTES;
    // 'é' is 2 UTF-8 bytes, so limit/2 of them is exactly `limit` bytes.
    const atLimit = 'é'.repeat(limit / 2);
    const overByOne = atLimit + 'a';
    const at = verifyEnvelope({ envelope: { ...env, payload: atLimit } });
    expect(at.reason).not.toBe('too-large');
    const over = verifyEnvelope({ envelope: { ...env, payload: overByOne } });
    expect(over).toEqual({ ok: false, reason: 'too-large' });
  });
});
