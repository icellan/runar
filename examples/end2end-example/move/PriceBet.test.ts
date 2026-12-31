import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract, ALICE, BOB, signTestMessage, rabinSign, RABIN_TEST_KEY } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'PriceBet.runar.move'), 'utf8');
const FILE_NAME = 'PriceBet.runar.move';

const ALICE_PK = ALICE.pubKey;
const BOB_PK = BOB.pubKey;
const ORACLE_PK = RABIN_TEST_KEY.n;
const STRIKE = 50000n;
const ALICE_SIG = signTestMessage(ALICE.privKey);
const BOB_SIG = signTestMessage(BOB.privKey);

/**
 * Encode a non-negative price as 8-byte little-endian (matches num2bin(price, 8n)).
 * Supported range: 0 .. 2^63 - 1. num2bin(price, 8n) is a sign-magnitude script
 * number, so from 2^63 it needs a 9th byte and aborts, and a negative price sets
 * the sign bit, which this unsigned encoder does not model. Both throw rather
 * than produce a message the contract would never compute (F-0693).
 */
function priceToMsg(price: bigint): Uint8Array {
  if (price < 0n || price >= 1n << 63n) {
    throw new RangeError(`price ${price} out of range for the 8-byte num2bin encoding (0 .. 2^63 - 1)`);
  }
  const buf = new Uint8Array(8);
  let p = price;
  for (let i = 0; i < 8 && p > 0n; i++) {
    buf[i] = Number(p & 0xffn);
    p >>= 8n;
  }
  return buf;
}

/** Sign a price with the Rabin test key, returning sig (bigint) and padding (hex string) */
function signPrice(price: bigint): { rabinSig: bigint; padding: string } {
  const { sig, padding } = rabinSign(priceToMsg(price), RABIN_TEST_KEY);
  // Convert padding bigint to hex ByteString (unsigned LE)
  if (padding === 0n) return { rabinSig: sig, padding: '00' };
  const padBytes: number[] = [];
  let p = padding;
  while (p > 0n) { padBytes.push(Number(p & 0xffn)); p >>= 8n; }
  return { rabinSig: sig, padding: padBytes.map(b => b.toString(16).padStart(2, '0')).join('') };
}

describe('PriceBet (Move)', () => {
  function makeBet() {
    return TestContract.fromSource(source, {
      alicePubKey: ALICE_PK,
      bobPubKey: BOB_PK,
      oraclePubKey: ORACLE_PK,
      strikePrice: STRIKE,
    }, FILE_NAME);
  }

  it('settles to Alice when price exceeds strike', () => {
    const bet = makeBet();
    const { rabinSig, padding } = signPrice(60000n);
    const result = bet.call('settle', {
      price: 60000n,
      rabinSig,
      padding,
      aliceSig: ALICE_SIG,
      bobSig: BOB_SIG,
    });
    expect(result.success).toBe(true);
  });

  it('settles to Bob when price is below strike', () => {
    const bet = makeBet();
    const { rabinSig, padding } = signPrice(30000n);
    const result = bet.call('settle', {
      price: 30000n,
      rabinSig,
      padding,
      aliceSig: ALICE_SIG,
      bobSig: BOB_SIG,
    });
    expect(result.success).toBe(true);
  });

  it('settles to Bob when price equals strike', () => {
    const bet = makeBet();
    const { rabinSig, padding } = signPrice(50000n);
    const result = bet.call('settle', {
      price: 50000n,
      rabinSig,
      padding,
      aliceSig: ALICE_SIG,
      bobSig: BOB_SIG,
    });
    expect(result.success).toBe(true);
  });

  it('rejects settlement when price is zero', () => {
    const bet = makeBet();
    const { rabinSig, padding } = signPrice(0n);
    const result = bet.call('settle', {
      price: 0n,
      rabinSig,
      padding,
      aliceSig: ALICE_SIG,
      bobSig: BOB_SIG,
    });
    expect(result.success).toBe(false);
  });

  // F-1087: with both signatures valid the branch taken is unobservable. The empty
  // signature is the well-formed way to make a checkSig answer false (NULLFAIL).
  describe('settle authorization (winner vs loser signature slot)', () => {
    for (const [name, price, winner] of [
      ['above strike', 60000n, 'alice'],
      ['below strike', 30000n, 'bob'],
      ['at strike', STRIKE, 'bob'],
    ] as const) {
      const sigs = (signer: 'alice' | 'bob') => ({
        aliceSig: signer === 'alice' ? ALICE_SIG : '',
        bobSig: signer === 'bob' ? BOB_SIG : '',
      });
      it(`${name}: only the ${winner} signature settles`, () => {
        const { rabinSig, padding } = signPrice(price);
        const loser = winner === 'alice' ? 'bob' : 'alice';
        expect(makeBet().call('settle', { price, rabinSig, padding, ...sigs(winner) }).success).toBe(true);
        expect(makeBet().call('settle', { price, rabinSig, padding, ...sigs(loser) }).success).toBe(false);
      });
    }
  });

  // F-1087: each participant's signature is required on its own.
  it.each([
    ['Alice empty', '', BOB_SIG],
    ['Bob empty', ALICE_SIG, ''],
    ['Alice slot holds Bob signature', BOB_SIG, BOB_SIG],
    ['Bob slot holds Alice signature', ALICE_SIG, ALICE_SIG],
  ])('cancel is rejected: %s', (_name, aliceSig, bobSig) => {
    expect(makeBet().call('cancel', { aliceSig, bobSig }).success).toBe(false);
  });

  // F-1088: winner authorization is valid and the price positive, so only the
  // oracle binding can reject; the matching attestation is the control.
  it('rejects an attestation of a different price', () => {
    const settle = (attested: bigint) => {
      const { rabinSig, padding } = signPrice(attested);
      return makeBet().call('settle', { price: 60000n, rabinSig, padding, aliceSig: ALICE_SIG, bobSig: '' });
    };
    expect(settle(60000n).success).toBe(true);
    expect(settle(70000n).success).toBe(false);
  });

  it('cancel succeeds with both signatures', () => {
    const bet = makeBet();
    const result = bet.call('cancel', {
      aliceSig: ALICE_SIG,
      bobSig: BOB_SIG,
    });
    expect(result.success).toBe(true);
  });
});

// F-0693: priceToMsg is documented as matching `num2bin(price, 8n)`. It returned
// a zero buffer for a negative price and silently dropped every bit past the
// eighth byte, so an out-of-range price produced a signed message the contract
// would never compute. OP_NUM2BIN re-encodes the value as a minimal
// sign-magnitude script number and ABORTS when that needs more than 8 bytes
// (see checkNum2BinWidth in runar-testing's interpreter); a non-negative value
// needs 9 bytes from 2^63 up because the top bit of the last byte is the sign.
// The helper only encodes the non-negative range, so it must refuse the rest.
//
// What this proves: the helper's range is exactly 0 .. 2^63-1 and everything
// else throws a range error; the in-range encoding of known values is
// unchanged. What it does not prove: that num2bin itself accepts every value
// in that range (read from the interpreter, not executed here).
describe('priceToMsg encoder range (F-0693)', () => {
  const MAX = (1n << 63n) - 1n;

  it.each([
    ['negative one', -1n],
    ['a large negative', -50000n],
    ['2^63, which num2bin needs 9 bytes for', 1n << 63n],
    ['2^64', 1n << 64n],
    ['a value past eight bytes', (1n << 64n) + 5n],
  ])('throws an explicit range error for %s', (_label, price) => {
    expect(() => priceToMsg(price)).toThrow(/price .* out of range/);
  });

  it('encodes the boundary values as 8-byte little-endian', () => {
    expect([...priceToMsg(0n)]).toEqual([0, 0, 0, 0, 0, 0, 0, 0]);
    expect([...priceToMsg(50000n)]).toEqual([0x50, 0xc3, 0, 0, 0, 0, 0, 0]);
    expect([...priceToMsg(MAX)]).toEqual([0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]);
  });
});
