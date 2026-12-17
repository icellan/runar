// F-0321 (CL-BUG-238, AG-BUG-079): buildOpPushTxPreimage read
// `tx.inputs[inputIndex]!` with no bounds check, so a negative (or past-the-end)
// index crashed with an unrelated TypeError on `undefined.sourceTXID`; a
// negative satoshis value and a sighash type without the FORKID bit (0x01) or
// above one byte (0x141, appended flag byte masked to 0x41) were passed on to
// @bsv/sdk.
//
// Proves: computeOpPushTx and computeOpPushTxPreimage refuse each hostile
// argument with an Error that names it, and the FORKID types the SDK uses still
// build. Does not prove: anything about codeSeparatorIndex (F-0322).
import { describe, it, expect } from 'vitest';
import { Transaction, Script } from '@bsv/sdk';
import { computeOpPushTx, computeOpPushTxPreimage } from '../oppushtx.js';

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

describe('F-0321: hostile OP_PUSH_TX arguments are refused', () => {
  const cases: Array<[string, number, number, number, RegExp]> = [
    ['negative inputIndex', -1, 1000, 0x41, /input index/i],
    ['past-the-end inputIndex', 2, 1000, 0x41, /input index/i],
    ['fractional inputIndex', 0.5, 1000, 0x41, /input index/i],
    ['negative satoshis', 0, -1, 0x41, /satoshis/i],
    ['sighash without FORKID (0x01)', 0, 1000, 0x01, /sighash/i],
    ['sighash above one byte (0x141)', 0, 1000, 0x141, /sighash/i],
    ['negative sighash', 0, 1000, -1, /sighash/i],
  ];
  for (const [name, idx, sats, st, re] of cases) {
    it(name, () => {
      expect(() => computeOpPushTx(makeTx(), idx, '51', sats, undefined, st)).toThrow(re);
      expect(() => computeOpPushTxPreimage(makeTx(), idx, '51', sats, undefined, st)).toThrow(re);
    });
  }

  it('still builds every FORKID type the SDK uses', () => {
    for (const st of [0x41, 0x42, 0x43, 0xc1, 0xc2, 0xc3]) {
      const { sigHex, preimageHex } = computeOpPushTx(makeTx(), 1, '51', 1000, undefined, st);
      expect(sigHex.endsWith(st.toString(16).padStart(2, '0'))).toBe(true);
      expect(preimageHex.length).toBeGreaterThan(0);
    }
  });
});
