/**
 * F-0310: malformed and forged SLH-DSA signatures against the COMPILED
 * verifiers of all six parameter sets.
 *
 * post-quantum-bounds.test.ts feeds these shapes to the interpreter. On the
 * emitted script this package had negatives only for 128s and 256f, and only a
 * flipped bit in the last byte: none had a signature of the wrong length.
 *
 * Every case spends the same script with the same message, key and signature
 * as the accepting control and changes one of the three. A wrong length must
 * also fail at the length gate, the only OP_EQUALVERIFY slh-dsa-codegen emits.
 *
 * Proves: each compiled verifier accepts its control and refuses the changes
 * below on @bsv/sdk's Spend.
 * Does not prove: FIPS 205 conformance. The signatures come from this repo's
 * own signer; post-quantum-slh-acvp-onchain.test.ts (128s) and
 * slh-dsa-256f-treeidx-boundary.test.ts replay third-party ones.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { ScriptExecutionContract } from '../script-execution.js';
import { bytesToHex } from '../vm/utils.js';
import {
  slhKeygen, slhSign,
  SLH_SHA2_128s, SLH_SHA2_128f,
  SLH_SHA2_192s, SLH_SHA2_192f,
  SLH_SHA2_256s, SLH_SHA2_256f,
} from '../crypto/slh-dsa.js';

const PARAM_SETS = {
  '128s': SLH_SHA2_128s, '128f': SLH_SHA2_128f,
  '192s': SLH_SHA2_192s, '192f': SLH_SHA2_192f,
  '256s': SLH_SHA2_256s, '256f': SLH_SHA2_256f,
};

const LENGTH_GATE = /OP_EQUALVERIFY requires the top two stack items to be equal/;
const NOT_VALID = /top stack element must be truthy/;

function flip(bytes: Uint8Array, at: number): Uint8Array {
  const out = bytes.slice();
  out[at]! ^= 0x01;
  return out;
}

describe.each(Object.entries(PARAM_SETS))('F-0310: compiled verifySLHDSA_SHA2_%s', { timeout: 120_000 }, (name, p) => {
  const msg = new TextEncoder().encode(`F-0310 ${name}`);
  const { sk, pk } = slhKeygen(p, new Uint8Array(3 * p.n).fill(0x31));
  const forsEnd = p.n + p.k * (1 + p.a) * p.n;
  let sig: Uint8Array;
  let contract: ScriptExecutionContract;

  const spend = (m: Uint8Array, s: Uint8Array, k: Uint8Array) =>
    contract.execute('spend', [bytesToHex(m), bytesToHex(s), bytesToHex(k)]);

  beforeAll(() => {
    sig = slhSign(p, msg, sk);
    contract = ScriptExecutionContract.fromSource(`
class W extends SmartContract {
  constructor() { super(); }
  public spend(msg: ByteString, sig: ByteString, pubkey: ByteString) {
    assert(verifySLHDSA_SHA2_${name}(msg, sig, pubkey));
  }
}`, {});
  }, 120_000);

  it('CONTROL: accepts the genuine signature', () => {
    expect(spend(msg, sig, pk)).toEqual({ success: true });
  });

  it.each([
    ['one byte appended', (s: Uint8Array) => Uint8Array.of(...s, 0)],
    ['the last byte removed', (s: Uint8Array) => s.slice(0, -1)],
    ['the last hypertree layer removed', (s: Uint8Array) => s.slice(0, -(p.len + p.hp) * p.n)],
    ['nothing in it', () => new Uint8Array(0)],
  ])('refuses at the length gate a signature with %s', (_what, change) => {
    const r = spend(msg, change(sig), pk);
    expect(r.success).toBe(false);
    expect(r.error).toMatch(LENGTH_GATE);
  });

  it.each([
    ['the randomizer R', 0],
    ['the first FORS secret', p.n],
    ['the first FORS authentication node', 2 * p.n],
    ['the first WOTS+ chain of layer 0', forsEnd],
    ['the first authentication node of layer 0', forsEnd + p.len * p.n],
  ])('refuses one flipped bit in %s', (_what, at) => {
    const r = spend(msg, flip(sig, at), pk);
    expect(r.success).toBe(false);
    expect(r.error).toMatch(NOT_VALID);
  });

  it('refuses the signature for another message, and under another key', () => {
    for (const r of [
      spend(flip(msg, 0), sig, pk),
      spend(msg, sig, flip(pk, 0)),        // PK.seed
      spend(msg, sig, flip(pk, p.n)),      // PK.root
    ]) {
      expect(r.success).toBe(false);
      expect(r.error).toMatch(NOT_VALID);
    }
  });
});
