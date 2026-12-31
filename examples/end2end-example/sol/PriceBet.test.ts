import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract, ALICE, BOB, signTestMessage, rabinSign, RABIN_TEST_KEY } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'PriceBet.runar.sol'), 'utf8');
const FILE_NAME = 'PriceBet.runar.sol';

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

describe('PriceBet (Solidity)', () => {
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

  it('rejects a positive-price settlement whose oracle proof authenticates a different price', () => {
    // Isolates the oracle check (F-1139): price > 0, both party signatures
    // valid, only the Rabin proof is bound to another price. The price-zero
    // case above cannot do this: it fails on require(price > 0) whether or
    // not the oracle check works.
    const bet = makeBet();
    const price = 60000n;
    const honest = signPrice(price);
    const other = signPrice(70000n);
    // Accepted control: same call shape, proof for the supplied price.
    const control = bet.call('settle', {
      price,
      rabinSig: honest.rabinSig,
      padding: honest.padding,
      aliceSig: ALICE_SIG,
      bobSig: BOB_SIG,
    });
    expect(control.success).toBe(true);

    const result = makeBet().call('settle', {
      price,
      rabinSig: other.rabinSig,
      padding: other.padding,
      aliceSig: ALICE_SIG,
      bobSig: BOB_SIG,
    });
    expect(result.success).toBe(false);
    // The interpreter reports a bare "assert failed" without naming the
    // require, so isolation comes from construction: the accepted control above
    // differs from this call ONLY in the Rabin proof, and price > 0 and both
    // signatures hold, so the oracle require is the only one that can fail.
    expect(result.error).toMatch(/assert/i);
  });

  // F-1137: with both signatures valid the branch taken is unobservable. The empty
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

  // F-1138: each participant's signature is required on its own.
  it.each([
    ['Alice empty', '', BOB_SIG],
    ['Bob empty', ALICE_SIG, ''],
    ['Alice slot holds Bob signature', BOB_SIG, BOB_SIG],
    ['Bob slot holds Alice signature', ALICE_SIG, ALICE_SIG],
  ])('cancel is rejected: %s', (_name, aliceSig, bobSig) => {
    expect(makeBet().call('cancel', { aliceSig, bobSig }).success).toBe(false);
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
