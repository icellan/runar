import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ALICE,
  BOB,
  RABIN_TEST_KEY,
  rabinSign,
  runStatelessSigned,
  type StatelessArg,
} from 'runar-testing';

/**
 * The COMPILED PriceBet, executed on the @bsv/sdk Spend engine with real
 * ECDSA signatures over the real spend preimage and real Rabin attestations.
 * The per-language suites beside each source run native code or the
 * interpreter; none of them executes the locking script, its method dispatch
 * or the unlocking argument order (F-1129, F-1164).
 *
 * Proves, for each of the nine sources: the winner's signature alone settles
 * above, below and at the strike; the loser's alone does not; the oracle
 * attestation is bound to the submitted price and to 0 <= padding < 65536;
 * cancel needs both signatures. Does not prove: anything about outputs (the
 * contract constrains none) or behaviour on a node.
 */
const __dirname = dirname(fileURLToPath(import.meta.url));

const VARIANTS: readonly string[] = [
  'ts/PriceBet.runar.ts',
  'sol/PriceBet.runar.sol',
  'move/PriceBet.runar.move',
  'go/PriceBet.runar.go',
  'rust/PriceBet.runar.rs',
  'python/PriceBet.runar.py',
  'zig/PriceBet.runar.zig',
  'ruby/PriceBet.runar.rb',
  'java/src/main/java/runar/end2end/PriceBet.runar.java',
];

const STRIKE = 50000n;
const EMPTY = new Uint8Array(0);
const ALICE_SIGNS = { signWith: 'alice' };
const BOB_SIGNS = { signWith: 'bob' };

/** Unsigned little-endian bytes, as the contract reads a padding or a Rabin signature. */
function le(n: bigint): Uint8Array {
  const out: number[] = [];
  for (let v = n; v > 0n; v >>= 8n) out.push(Number(v & 0xffn));
  // A set top bit would read as a negative script number.
  if (out.length === 0 || out[out.length - 1]! & 0x80) out.push(0);
  return Uint8Array.from(out);
}

/** num2bin(price, 8) for a non-negative price. */
function priceMsg(price: bigint): Uint8Array {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, price, true);
  return buf;
}

function attest(price: bigint): { rabinSig: bigint; padding: Uint8Array } {
  const { sig, padding } = rabinSign(priceMsg(price), RABIN_TEST_KEY);
  return { rabinSig: sig, padding: le(padding) };
}

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let r = 1n;
  for (let b = base % mod, e = exp; e > 0n; e >>= 1n, b = (b * b) % mod) {
    if (e & 1n) r = (r * b) % mod;
  }
  return r;
}

/** A genuine attestation of `price` whose padding is the first usable one >= `from`. */
function attestWithPaddingFrom(price: bigint, from: bigint): { rabinSig: bigint; padding: bigint } {
  const { p, q, n } = RABIN_TEST_KEY;
  const digest = createHash('sha256').update(priceMsg(price)).digest();
  const hash = BigInt('0x' + Buffer.from(digest).reverse().toString('hex')) % n;
  for (let padding = from; padding < from + 1000n; padding++) {
    const target = (((hash - padding) % n) + n) % n;
    const rp = modPow(target, (p + 1n) / 4n, p);
    const rq = modPow(target, (q + 1n) / 4n, q);
    const sig = (rp * q * modPow(q, p - 2n, p) + rq * p * modPow(p, q - 2n, q)) % n;
    if ((sig * sig + padding) % n === hash) return { rabinSig: sig, padding };
  }
  throw new Error('no padding found');
}

for (const rel of VARIANTS) {
  const path = join(__dirname, rel);
  const source = readFileSync(path, 'utf8');

  function run(method: 'settle' | 'cancel', args: StatelessArg[]): boolean {
    const result = runStatelessSigned({
      source,
      fileName: path,
      constructorArgs: {
        alicePubKey: ALICE.pubKey,
        bobPubKey: BOB.pubKey,
        oraclePubKey: RABIN_TEST_KEY.n,
        strikePrice: STRIKE,
      },
      method,
      args,
      checkInterpreter: false,
    });
    expect(result.reachedEngine, result.vmError).toBe(true);
    return result.vmAccepted;
  }

  function settle(
    price: bigint,
    aliceSig: StatelessArg,
    bobSig: StatelessArg,
    oracle: { rabinSig: bigint; padding: Uint8Array } = attest(price),
  ): boolean {
    return run('settle', [price, le(oracle.rabinSig), oracle.padding, aliceSig, bobSig]);
  }

  describe(`PriceBet compiled script: ${rel}`, () => {
    it.each([
      ['above', 60000n, 'alice'],
      ['below', 30000n, 'bob'],
      ['at', STRIKE, 'bob'],
    ])('%s the strike only %s winner settles', (_where, price, winner) => {
      const alice = winner === 'alice';
      expect(settle(price, alice ? ALICE_SIGNS : EMPTY, alice ? EMPTY : BOB_SIGNS)).toBe(true);
      expect(settle(price, alice ? EMPTY : ALICE_SIGNS, alice ? BOB_SIGNS : EMPTY)).toBe(false);
    });

    it('rejects a zero price that the oracle attested', () => {
      expect(settle(0n, ALICE_SIGNS, BOB_SIGNS)).toBe(false);
    });

    it('rejects an attestation of a different price', () => {
      expect(settle(60000n, ALICE_SIGNS, BOB_SIGNS, attest(70000n))).toBe(false);
    });

    it('accepts a padding below 65536 and rejects a genuine one at or above it', () => {
      const low = attestWithPaddingFrom(60000n, 0n);
      expect(low.padding < 65536n).toBe(true);
      expect(settle(60000n, ALICE_SIGNS, EMPTY, { rabinSig: low.rabinSig, padding: le(low.padding) })).toBe(true);
      const high = attestWithPaddingFrom(60000n, 65536n);
      expect(settle(60000n, ALICE_SIGNS, EMPTY, { rabinSig: high.rabinSig, padding: le(high.padding) })).toBe(false);
    });

    it('cancel needs both signatures', () => {
      expect(run('cancel', [ALICE_SIGNS, BOB_SIGNS])).toBe(true);
      expect(run('cancel', [EMPTY, BOB_SIGNS])).toBe(false);
      expect(run('cancel', [ALICE_SIGNS, EMPTY])).toBe(false);
    });
  });
}
