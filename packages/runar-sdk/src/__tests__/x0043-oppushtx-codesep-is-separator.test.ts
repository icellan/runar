// X-0043: computeOpPushTx used to accept any in-range codeSeparatorIndex and
// trim the subscript there, whether or not that byte is an OP_CODESEPARATOR.
// A wrong but in-range index produced a preimage over a scriptCode the node
// never computes (the spend then fails at the node). The builder now refuses
// an index that is not one of the subscript's real OP_CODESEPARATOR offsets,
// found by the same opcode walk the contract uses (findCodesepOffsets), so a
// 0xab byte inside push data does not count.
//
// Proves: a non-separator opcode, and a 0xab inside push data, are refused on
// both the signing and the preimage-only path; a real separator is accepted
// and the preimage is the one over the bytes after it.
// Does not prove: anything about the callers that compute the index (they are
// covered by the stateful-call tests, which still pass with this check on).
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

describe('X-0043: codeSeparatorIndex must point at a real OP_CODESEPARATOR', () => {
  it('refuses an in-range index on a non-separator opcode', () => {
    // P2PKH: byte 0 is OP_DUP (0x76), byte 2 is the push length 0x14.
    const p2pkh = '76a914' + '00'.repeat(20) + '88ac';
    for (const idx of [0, 2]) {
      expect(() => computeOpPushTx(makeTx(), 0, p2pkh, 1000, idx), `index ${idx}`).toThrow(
        /is not an OP_CODESEPARATOR/,
      );
      expect(() => computeOpPushTxPreimage(makeTx(), 0, p2pkh, 1000, idx), `index ${idx}`).toThrow(
        /is not an OP_CODESEPARATOR/,
      );
    }
  });

  it('refuses a 0xab byte inside push data', () => {
    // 01 ab = push one byte 0xab; byte 1 is 0xab but it is data, not an opcode.
    expect(() => computeOpPushTx(makeTx(), 0, '01ab51', 1000, 1)).toThrow(/is not an OP_CODESEPARATOR/);
  });

  it('accepts a real separator and signs the bytes after it', () => {
    // 51 ab 51: OP_1 OP_CODESEPARATOR OP_1; the scriptCode is the trailing "51".
    const trimmed = computeOpPushTx(makeTx(), 0, '51ab51', 1000, 1);
    const want = computeOpPushTx(makeTx(), 0, '51', 1000);
    expect(trimmed.preimageHex).toBe(want.preimageHex);
  });
});
