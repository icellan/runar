// F-0322 (crypto-109, AG-BUG-079): codeSeparatorIndex was range-checked only
// as `(idx + 1) * 2 > subscript.length`. A negative index below -1 made that
// trim position negative, and String.slice(-2) returned the subscript's LAST
// byte, which was then signed as the scriptCode. A fractional index produced
// an odd hex offset.
//
// Proves: computeOpPushTx and computeOpPushTxPreimage refuse an index below -1
// and a non-integer index, naming codeSeparatorIndex; undefined, -1 and an
// in-range index still work.
// Does not prove: that the byte at an in-range index is OP_CODESEPARATOR
// (0xab). That check is NOT added: oppushtx.test.ts pins preimages built at
// in-range offsets 0 and 2 of a P2PKH script (not 0xab), so it needs a user
// decision.
import { describe, it, expect } from 'vitest';
import { Transaction, Script } from '@bsv/sdk';
import { computeOpPushTx, computeOpPushTxPreimage } from '../oppushtx.js';

function makeTx(): Transaction {
  const tx = new Transaction();
  tx.version = 1;
  tx.addInput({
    sourceTXID: '11'.repeat(32),
    sourceOutputIndex: 0,
    sequence: 0xffffffff,
    unlockingScript: new Script(),
  });
  tx.addOutput({ satoshis: 1000, lockingScript: Script.fromHex('51') });
  tx.lockTime = 0;
  return tx;
}

describe('F-0322: an out-of-domain codeSeparatorIndex is refused', () => {
  for (const idx of [-2, -3, -100, 0.5]) {
    it(`refuses ${idx}`, () => {
      expect(() => computeOpPushTx(makeTx(), 0, 'ab51', 1000, idx)).toThrow(/codeSeparatorIndex/);
      expect(() => computeOpPushTxPreimage(makeTx(), 0, 'ab51', 1000, idx)).toThrow(/codeSeparatorIndex/);
    });
  }

  it('still accepts undefined, -1 and an in-range index', () => {
    const none = computeOpPushTxPreimage(makeTx(), 0, 'ab51', 1000).preimageHex;
    expect(computeOpPushTxPreimage(makeTx(), 0, 'ab51', 1000, -1).preimageHex).toBe(none);
    expect(computeOpPushTxPreimage(makeTx(), 0, 'ab51', 1000, 0).preimageHex).not.toBe(none);
  });
});
