/**
 * F-1184 — adversarial witnesses against the COMPILED verifyWOTS verifier.
 *
 * The existing executed negatives (r135-wots-length-gate.test.ts) cover
 * signature lengths +-1, +32, -32 and +4096, byte flips, a wrong message and a
 * wrong ECDSA message. None constructed the rows below: an empty signature, a
 * witness-supplied public key of the wrong length or with a wrong seed, a
 * signature whose checksum chains do not match its message chains, digit
 * endianness mistakes, and a chain-advance forgery. Each rejection here is
 * paired with the accepted control built from the same helpers, so a harness
 * fault cannot pass as a rejection; the signing helper takes an explicit digit
 * vector, so every crafted row differs from the control in exactly that vector
 * (or in the one witness field it names).
 *
 * Everything executes on @bsv/sdk's Spend through ScriptExecutionContract; the
 * reference verifier (crypto/wots.ts) is not the oracle for the verdict.
 *
 * Does not prove: the on-chain behaviour of a REUSED key beyond the replay row
 * (the k=2 / k=4 digit-dominance forgeries from the finding need a message with
 * dominating digits and are not constructed here), a committed cross-tier
 * known-answer vector (none is added), or the Java R-135 gate-op pin (the Java
 * WotsTest has no OP_SIZE assertion; that stays open).
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { ScriptExecutionContract } from '../script-execution.js';
import { chain, messageDigits, wotsKeygen, wotsSign, WOTS_PARAMS } from '../crypto/wots.js';

const { N, LEN, LEN1, W } = WOTS_PARAMS;

const toHex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const sha256 = (b: Uint8Array) => new Uint8Array(createHash('sha256').update(b).digest());

const WARG_SOURCE = `
class WArg extends SmartContract {
  constructor() { super(); }
  public spend(msg: ByteString, sig: ByteString, pk: ByteString) {
    assert(verifyWOTS(msg, sig, pk));
  }
}
`;

const seed = new Uint8Array(32);
seed[0] = 0x42;
const pubSeed = new Uint8Array(32);
pubSeed[0] = 0x01;
const { sk, pk } = wotsKeygen(seed, pubSeed);
const wArg = ScriptExecutionContract.fromSource(WARG_SOURCE, {}, 'WArg.runar.ts');

const MSG = new TextEncoder().encode('f1184 adversarial witnesses');
const MSG2 = new TextEncoder().encode('f1184 second message');

/** sig[i] = chain(sk[i], 0, digits[i]): a signature that reveals the given chain heights. */
function signDigits(digits: number[]): Uint8Array {
  const out = new Uint8Array(LEN * N);
  for (let i = 0; i < LEN; i++) out.set(chain(sk[i]!, 0, digits[i]!, pubSeed, i), i * N);
  return out;
}

function run(msg: Uint8Array, sig: Uint8Array, pkBytes: Uint8Array = pk): boolean {
  return wArg.execute('spend', [toHex(msg), toHex(sig), toHex(pkBytes)]).success;
}

describe('F-1184: verifyWOTS adversarial witnesses (compiled script on @bsv/sdk Spend)', () => {
  const md = messageDigits(MSG);
  const md2 = messageDigits(MSG2);
  const csum = md.slice(LEN1);
  const csum2 = md2.slice(LEN1);

  it('CONTROL: the helpers reproduce a genuine signature and it is accepted', () => {
    expect(toHex(signDigits(md))).toBe(toHex(wotsSign(MSG, sk, pubSeed)));
    expect(run(MSG, signDigits(md))).toBe(true);
    expect(run(MSG2, signDigits(md2))).toBe(true);
  });

  it('rejects an empty signature', () => {
    expect(run(MSG, new Uint8Array(0))).toBe(false);
  });

  describe('witness-supplied public key', () => {
    const sig = signDigits(md);
    it('CONTROL: the honest 64-byte key is accepted', () => {
      expect(run(MSG, sig, pk)).toBe(true);
    });
    it.each([0, 31, 32, 33, 63, 65, 96])('rejects a %i-byte public key', (len) => {
      const bad = new Uint8Array(len);
      bad.set(pk.slice(0, Math.min(len, pk.length)));
      expect(run(MSG, sig, bad)).toBe(false);
    });
    it('rejects a 64-byte key with the wrong public seed (right root)', () => {
      const bad = Uint8Array.from(pk);
      bad[0] ^= 0xff;
      expect(run(MSG, sig, bad)).toBe(false);
    });
    it('rejects a 64-byte key with the wrong root (right seed)', () => {
      const bad = Uint8Array.from(pk);
      bad[N] ^= 0xff;
      expect(run(MSG, sig, bad)).toBe(false);
    });
  });

  describe('checksum chains must match the message chains', () => {
    it('rejects message chains for m2 with checksum chains for m1', () => {
      const digits = [...md2.slice(0, LEN1), ...csum];
      expect(csum.join()).not.toBe(csum2.join());
      expect(run(MSG2, signDigits(digits))).toBe(false);
    });

    it('rejects a checksum chain one step too far (c + 1)', () => {
      const digits = [...md];
      const last = LEN - 1;
      expect(digits[last]).toBeLessThan(W - 1);
      digits[last] = digits[last]! + 1;
      expect(run(MSG, signDigits(digits))).toBe(false);
    });

    it('rejects a checksum chain one step short (c - 1)', () => {
      const digits = [...md];
      const last = LEN - 1;
      expect(digits[last]).toBeGreaterThan(0);
      digits[last] = digits[last]! - 1;
      expect(run(MSG, signDigits(digits))).toBe(false);
    });

    it('rejects the checksum digits in little-endian order', () => {
      const reversed = [...csum].reverse();
      expect(reversed.join()).not.toBe(csum.join());
      expect(run(MSG, signDigits([...md.slice(0, LEN1), ...reversed]))).toBe(false);
    });
  });

  describe('message digit extraction', () => {
    it('rejects digits taken low nibble first', () => {
      const hash = sha256(MSG);
      const lowFirst: number[] = [];
      for (const byte of hash) lowFirst.push(byte & 0x0f, (byte >> 4) & 0x0f);
      expect(lowFirst.join()).not.toBe(md.slice(0, LEN1).join());
      expect(run(MSG, signDigits([...lowFirst, ...csum]))).toBe(false);
    });
  });

  describe('chain advance', () => {
    it('rejects a classic one-signature advance (one message chain moved a step, checksum untouched)', () => {
      const digits = [...md];
      const i = digits.findIndex((d, idx) => idx < LEN1 && d < W - 1);
      expect(i).toBeGreaterThanOrEqual(0);
      digits[i] = digits[i]! + 1;
      expect(run(MSG, signDigits(digits))).toBe(false);
    });

    it('rejects a signature advanced by hashing the genuine elements forward', () => {
      // The attacker holds a genuine signature and can only move chains FORWARD.
      const sig = wotsSign(MSG, sk, pubSeed);
      const forged = Uint8Array.from(sig);
      const i = md.findIndex((d, idx) => idx < LEN1 && d < W - 1);
      forged.set(chain(sig.slice(i * N, (i + 1) * N), md[i]!, 1, pubSeed, i), i * N);
      expect(run(MSG, forged)).toBe(false);
    });
  });

  describe('replay is accepted by design', () => {
    it('the same genuine (message, signature, key) verifies on a second, independent execution', () => {
      // Stateless verifier: nothing in the script spends or marks the key. Replay
      // protection is the covenant's job (one UTXO, one spend), not the verifier's.
      const sig = wotsSign(MSG, sk, pubSeed);
      const first = new ScriptExecutionContract; void first;
      expect(run(MSG, sig)).toBe(true);
      expect(run(MSG, sig)).toBe(true);
    });
  });
});
