import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract, ALICE, BOB, signTestMessage, rabinSign, RABIN_TEST_KEY } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'PriceBet.runar.ts'), 'utf8');

const ALICE_PK = ALICE.pubKey;
const BOB_PK = BOB.pubKey;
const ORACLE_PK = RABIN_TEST_KEY.n;
const STRIKE = 50000n;
const ALICE_SIG = signTestMessage(ALICE.privKey);
const BOB_SIG = signTestMessage(BOB.privKey);

/** Encode a positive price as 8-byte unsigned LE (matches num2bin(price, 8n)) */
function priceToMsg(price: bigint): Uint8Array {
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

describe('PriceBet', () => {
  function makeBet() {
    return TestContract.fromSource(source, {
      alicePubKey: ALICE_PK,
      bobPubKey: BOB_PK,
      oraclePubKey: ORACLE_PK,
      strikePrice: STRIKE,
    });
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

  // F-0891: which participant must sign. The settle tests above hand BOTH
  // signatures to the contract, so they cannot tell "only the winner signs"
  // from "both sign" or from "the loser signs". Here the winner and loser
  // signature slots are controlled independently; the empty signature is the
  // well-formed way to make a checkSig answer false (NULLFAIL forbids a
  // non-empty bad one, it aborts instead of answering).
  //
  // Proves: winner-only authorization settles and loser-only authorization
  // does not, strictly above, strictly below and exactly at the strike.
  // Does not prove: the oracle check (F-0892) or the cancel path (F-0893).
  describe('settle authorization (winner vs loser signature slot)', () => {
    const EMPTY_SIG = '';
    const cases: Array<{ name: string; price: bigint; winner: 'alice' | 'bob' }> = [
      { name: 'above strike', price: 60000n, winner: 'alice' },
      { name: 'below strike', price: 30000n, winner: 'bob' },
      { name: 'at strike', price: STRIKE, winner: 'bob' },
    ];

    for (const { name, price, winner } of cases) {
      const winnerSig = winner === 'alice' ? ALICE_SIG : BOB_SIG;
      const slot = (winnerSigValue: string, loserSigValue: string) =>
        winner === 'alice'
          ? { aliceSig: winnerSigValue, bobSig: loserSigValue }
          : { aliceSig: loserSigValue, bobSig: winnerSigValue };

      it(`${name}: winner (${winner}) signature alone settles`, () => {
        const { rabinSig, padding } = signPrice(price);
        const result = makeBet().call('settle', {
          price, rabinSig, padding, ...slot(winnerSig, EMPTY_SIG),
        });
        expect(result.success).toBe(true);
      });

      it(`${name}: loser signature alone does not settle`, () => {
        const { rabinSig, padding } = signPrice(price);
        const loserSig = winner === 'alice' ? BOB_SIG : ALICE_SIG;
        const result = makeBet().call('settle', {
          price, rabinSig, padding, ...slot(EMPTY_SIG, loserSig),
        });
        expect(result.success).toBe(false);
      });
    }
  });

  // F-0892: isolate oracle verification. The zero-price case also trips the
  // separate `price > 0` assert, and every other settle test derives the oracle
  // arguments from the submitted price, so deleting verifyRabinSig would leave
  // them green. Here the winner authorization is valid and the price is
  // positive, but the Rabin attestation is for a DIFFERENT positive price.
  //
  // Proves: settle depends on the oracle attestation matching the submitted
  // price, both when the forged price is on the same side of the strike and
  // when the attested price would have made the other participant the winner.
  // Does not prove: rejection of a signature under a different oracle key.
  describe('settle rejects an oracle attestation for a different positive price', () => {
    const cases: Array<{ name: string; submitted: bigint; attested: bigint; aliceSig: string; bobSig: string }> = [
      { name: 'same side (Alice wins either way)', submitted: 60000n, attested: 70000n, aliceSig: ALICE_SIG, bobSig: '' },
      { name: 'attested price would make Bob the winner', submitted: 60000n, attested: 30000n, aliceSig: ALICE_SIG, bobSig: '' },
      { name: 'submitted price is Bob\'s win, attestation is Alice\'s', submitted: 30000n, attested: 60000n, aliceSig: '', bobSig: BOB_SIG },
    ];

    for (const { name, submitted, attested, aliceSig, bobSig } of cases) {
      it(name, () => {
        const { rabinSig, padding } = signPrice(attested);
        const result = makeBet().call('settle', { price: submitted, rabinSig, padding, aliceSig, bobSig });
        expect(result.success).toBe(false);
      });
    }

    it('control: the same winner authorization settles with the matching attestation', () => {
      const { rabinSig, padding } = signPrice(60000n);
      const result = makeBet().call('settle', {
        price: 60000n, rabinSig, padding, aliceSig: ALICE_SIG, bobSig: '',
      });
      expect(result.success).toBe(true);
    });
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

  // F-0893: cancel checks each participant's signature on its own, but the only
  // cancel test supplied both valid ones, so dropping either check stayed green.
  // Each case keeps one participant's authorization valid and breaks the other,
  // once with the empty signature and once with the other participant's valid
  // signature in the wrong slot (a signature by the wrong key).
  //
  // Proves: cancel needs BOTH signatures. Does not prove: anything about the
  // settle path, or signature binding to a transaction (TestContract signs a
  // fixed message).
  describe('cancel rejects when either participant authorization is invalid', () => {
    const cases: Array<{ name: string; aliceSig: string; bobSig: string }> = [
      { name: 'Alice empty, Bob valid', aliceSig: '', bobSig: BOB_SIG },
      { name: 'Bob empty, Alice valid', aliceSig: ALICE_SIG, bobSig: '' },
      { name: 'Alice slot holds Bob signature, Bob valid', aliceSig: BOB_SIG, bobSig: BOB_SIG },
      { name: 'Bob slot holds Alice signature, Alice valid', aliceSig: ALICE_SIG, bobSig: ALICE_SIG },
    ];

    for (const { name, aliceSig, bobSig } of cases) {
      it(name, () => {
        const result = makeBet().call('cancel', { aliceSig, bobSig });
        expect(result.success).toBe(false);
      });
    }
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
