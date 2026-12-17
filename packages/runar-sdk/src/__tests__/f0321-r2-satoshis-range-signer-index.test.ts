// F-0321 round 2 (review of e68b0cfe4).
//
// 1. Satoshis range. Every tier now uses one rule: 0 <= satoshis <= 2^63 - 1
//    (the int64 range Go, Rust, Java and Zig take). A JS number cannot hold
//    integers above 2^53 - 1 exactly, so this tier refuses above
//    Number.MAX_SAFE_INTEGER. That used to happen only through an upstream
//    @bsv/sdk error ("The number is larger than 2 ^ 53 (unsafe)"); it is now
//    the SDK's own refusal, naming satoshis.
// 2. LocalSigner.sign read `tx.inputs[inputIndex]!` with no bounds check, so a
//    negative or past-the-end index crashed with an unrelated TypeError.
//
// Proves: computeOpPushTx / computeOpPushTxPreimage refuse 2^53 + 2 and 2^64
// with an error naming satoshis and still accept 2^53 - 1; LocalSigner.sign
// refuses -1, inputs.length and 0.5 with an error naming the input index.
import { describe, it, expect } from 'vitest';
import { Transaction, Script } from '@bsv/sdk';
import { computeOpPushTx, computeOpPushTxPreimage } from '../oppushtx.js';
import { LocalSigner } from '../signers/local.js';

function makeTx(): Transaction {
  const tx = new Transaction();
  tx.version = 1;
  for (let i = 0; i < 2; i++) {
    tx.addInput({
      sourceTXID: (i === 0 ? '11' : '22').repeat(32),
      sourceOutputIndex: i,
      sequence: 0xffffffff,
      unlockingScript: new Script(),
    });
  }
  tx.addOutput({ satoshis: 1000, lockingScript: Script.fromHex('51') });
  tx.lockTime = 0;
  return tx;
}

describe('F-0321 round 2: satoshis range', () => {
  for (const sats of [2 ** 53 + 2, 2 ** 64]) {
    it(`refuses ${sats}`, () => {
      expect(() => computeOpPushTx(makeTx(), 0, '51ab5152', sats)).toThrow(/computeOpPushTx: satoshis/);
      expect(() => computeOpPushTxPreimage(makeTx(), 0, '51ab5152', sats)).toThrow(/computeOpPushTx: satoshis/);
    });
  }
  it('still accepts Number.MAX_SAFE_INTEGER', () => {
    expect(computeOpPushTxPreimage(makeTx(), 0, '51ab5152', Number.MAX_SAFE_INTEGER).preimageHex.length).toBeGreaterThan(0);
  });
});

describe('F-0321 round 2: LocalSigner.sign refuses an out-of-range input index', () => {
  const signer = new LocalSigner('01'.repeat(32));
  for (const idx of [-1, 2, 0.5]) {
    it(`refuses ${idx}`, async () => {
      await expect(signer.sign(makeTx().toHex(), idx, '51', 1000)).rejects.toThrow(/input index/);
    });
  }
  it('still signs an in-range index', async () => {
    expect((await signer.sign(makeTx().toHex(), 1, '51', 1000)).length).toBeGreaterThan(0);
  });
});
