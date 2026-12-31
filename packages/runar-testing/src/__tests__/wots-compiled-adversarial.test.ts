/**
 * WOTS+ adversarial + digit-coverage tests against the COMPILED script.
 *
 * Every other WOTS+ attack test (post-quantum-bounds.test.ts,
 * crypto/__tests__/wots.test.ts) runs on the interpreter or the reference
 * `wotsVerify`, so it grades the reference, not the bytes that lock funds.
 * The compiled-script tests that did exist (dual-oracle, R-135) sign three
 * fixed messages, which leaves the verifier's per-(chain, step) code covered
 * only where those messages happen to land a digit.
 *
 * Why digit coverage matters: step j of chain i only executes when
 * digit_i <= j. A codegen bug confined to one (chain, step) — wrong ADRS byte,
 * mis-encoded push, off-by-one skip — makes honest spends fail only for the
 * messages that reach it (~1 in 16 per affected chain): a funds-locking bug
 * that the fixed-message tests let through. Measured: a seeded wrong step tag
 * at (chain 10, step 0) and at (checksum chain 66, steps 0-1) both passed the
 * dual-oracle + R-135 suites. The coverage matrix below kills both.
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { ScriptExecutionContract } from '../script-execution.js';
import { wotsKeygen, wotsSign, messageDigits, chain, WOTS_PARAMS } from '../crypto/wots.js';

const { W, N, LEN, LEN1 } = WOTS_PARAMS;

const toHex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);

const SOURCE = `
class PQWallet extends SmartContract {
  readonly pubkey: ByteString;
  constructor(pubkey: ByteString) {
    super(pubkey);
    this.pubkey = pubkey;
  }
  public spend(msg: ByteString, sig: ByteString) {
    assert(verifyWOTS(msg, sig, this.pubkey));
  }
}
`;

const seed = new Uint8Array(32);
seed[0] = 0x5c;
const pubSeed = new Uint8Array(32);
pubSeed[0] = 0x3a;
const { sk, pk } = wotsKeygen(seed, pubSeed);
const contract = ScriptExecutionContract.fromSource(SOURCE, { pubkey: toHex(pk) });

const spend = (msg: Uint8Array, sig: Uint8Array): boolean =>
  contract.execute('spend', [toHex(msg), toHex(sig)]).success;

/**
 * Greedily pick messages (from a deterministic pool) until every message chain
 * has seen every digit 0..15 and the two low checksum chains have seen every
 * digit. Checksum chain 64 (csum >> 8) is not forced: csum = sum(15 - d) over
 * 64 digits concentrates around 480, so only digits 1 and 2 are reachable in
 * practice (0 needs csum < 256, a ~6-sigma digest); it is asserted to see both.
 */
function coveringMessages(): { msgs: Uint8Array[]; seen: Set<number>[] } {
  const seen: Set<number>[] = Array.from({ length: LEN }, () => new Set<number>());
  const target = (i: number): number => (i === LEN1 ? 2 : W); // chain 64: {1,2}
  const done = (): boolean => seen.every((s, i) => s.size >= target(i));
  const msgs: Uint8Array[] = [];
  for (let k = 0; k < 100_000 && !done(); k++) {
    const msg = enc(`wots-coverage-${k}`);
    const d = messageDigits(msg);
    if (d.some((v, i) => !seen[i]!.has(v))) {
      msgs.push(msg);
      d.forEach((v, i) => seen[i]!.add(v));
    }
  }
  return { msgs, seen };
}

describe('WOTS+ compiled script: digit-coverage matrix', () => {
  const { msgs, seen } = coveringMessages();

  it('the message set reaches every (chain, digit) pair the scheme can produce', () => {
    for (let i = 0; i < LEN; i++) {
      if (i === LEN1) {
        expect([...seen[i]!].sort()).toEqual(expect.arrayContaining([1, 2]));
      } else {
        expect(seen[i]!.size, `chain ${i}`).toBe(W);
      }
    }
  });

  it('accepts an honest signature for every message in the covering set', () => {
    const rejected: number[] = [];
    msgs.forEach((m, k) => {
      if (!spend(m, wotsSign(m, sk, pubSeed))) rejected.push(k);
    });
    expect(rejected, `${rejected.length}/${msgs.length} honest spends rejected`).toEqual([]);
  }, 600_000);
});

describe('WOTS+ compiled script: forgery attempts', () => {
  const msg = enc('wots compiled adversarial');
  const sig = wotsSign(msg, sk, pubSeed);
  const digits = messageDigits(msg);
  const chunk = (s: Uint8Array, i: number): Uint8Array => s.slice(i * N, (i + 1) * N);

  it('CONTROL: the honest signature verifies', () => {
    expect(spend(msg, sig)).toBe(true);
  });

  it('rejects a one-bit flip in each of the 67 chains (message and checksum)', () => {
    const accepted: number[] = [];
    for (let i = 0; i < LEN; i++) {
      const bad = new Uint8Array(sig);
      bad[i * N + ((i * 7) % N)]! ^= 0x01;
      if (spend(msg, bad)) accepted.push(i);
    }
    expect(accepted).toEqual([]);
  }, 600_000);

  it('rejects chain-advanced forgeries (hash one chain one step forward)', () => {
    // The classic WOTS+ move: anyone can push a chain forward, which is how a
    // signature for digit d becomes one for digit d+1 without the secret key.
    // Tried on every chain that is not already at its endpoint.
    const accepted: number[] = [];
    for (let i = 0; i < LEN; i++) {
      if (digits[i] === W - 1) continue;
      const forged = new Uint8Array(sig);
      forged.set(chain(chunk(sig, i), digits[i]!, 1, pubSeed, i), i * N);
      if (spend(msg, forged)) accepted.push(i);
    }
    expect(accepted).toEqual([]);
  }, 600_000);

  it('rejects every message chain pushed to its endpoint (public-key parts as signature)', () => {
    const forged = new Uint8Array(sig);
    for (let i = 0; i < LEN1; i++) {
      forged.set(chain(chunk(sig, i), digits[i]!, W - 1 - digits[i]!, pubSeed, i), i * N);
    }
    expect(spend(msg, forged)).toBe(false);
  });

  it('rejects swapping two chains that carry the same digit (chain index is bound into F)', () => {
    let a = -1;
    let b = -1;
    for (let i = 0; i < LEN1 && b < 0; i++) {
      for (let j = i + 1; j < LEN1; j++) {
        if (digits[i] === digits[j] && digits[i]! < W - 1) {
          a = i;
          b = j;
          break;
        }
      }
    }
    expect(b).toBeGreaterThan(a);
    const swapped = new Uint8Array(sig);
    swapped.set(chunk(sig, b), a * N);
    swapped.set(chunk(sig, a), b * N);
    expect(spend(msg, swapped)).toBe(false);
  });

  it('rejects every chain replaced by chain 0 (cross-chain reuse)', () => {
    const forged = new Uint8Array(LEN * N);
    for (let i = 0; i < LEN; i++) forged.set(chunk(sig, 0), i * N);
    expect(spend(msg, forged)).toBe(false);
  });

  it('rejects an all-zero signature of the correct length', () => {
    expect(spend(msg, new Uint8Array(LEN * N))).toBe(false);
  });

  it('rejects the checksum chains zeroed', () => {
    const forged = new Uint8Array(sig);
    forged.fill(0, LEN1 * N);
    expect(spend(msg, forged)).toBe(false);
  });

  it('rejects the honest signature replayed against a different message', () => {
    const other = createHash('sha256').update('another message').digest();
    expect(spend(new Uint8Array(other), sig)).toBe(false);
  });
});
