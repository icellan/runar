// ---------------------------------------------------------------------------
// runar-sdk/oppushtx.ts — OP_PUSH_TX helper for checkPreimage contracts
// ---------------------------------------------------------------------------
//
// Computes the BIP-143 sighash preimage and OP_PUSH_TX signature for contracts
// that use checkPreimage() (both stateful and stateless).
//
// The OP_PUSH_TX technique uses private key k=1 (public key = generator point G).
// The on-chain script derives the signature from the preimage, so both must be
// provided in the unlocking script.
// ---------------------------------------------------------------------------

import { PrivateKey, TransactionSignature, Hash, Transaction, Script, BigNumber } from '@bsv/sdk';
import { findCodesepOffsets } from './contract.js';

/** SIGHASH_ALL | SIGHASH_FORKID — the default BSV sighash type. */
const SIGHASH_ALL_FORKID = 0x41;

/** secp256k1 curve order N. */
const CURVE_ORDER = new BigNumber('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141', 16);

/** OP_PUSH_TX private key (k=1). */
const opPushTxPrivKey = PrivateKey.fromHex('0000000000000000000000000000000000000000000000000000000000000001');

/**
 * Compute the OP_PUSH_TX DER signature and BIP-143 preimage for a contract input.
 *
 * @param txOrHex     - The Transaction object or raw hex string
 * @param inputIndex  - The contract input index (usually 0)
 * @param subscript   - The locking script of the UTXO being spent (hex)
 * @param satoshis    - The satoshi value of the UTXO being spent
 * @param codeSeparatorIndex - Byte offset of OP_CODESEPARATOR in the locking script (optional).
 *                             When present, the scriptCode in BIP-143 is the portion AFTER
 *                             the OP_CODESEPARATOR (excluding the separator byte itself).
 * @param sigHashType - BIP-143 sighash type the preimage is built under (issue #123).
 *                      Defaults to `0x41` (ALL|FORKID). Must match the method's declared
 *                      `@sighash` mode: it drives which preimage fields @bsv/sdk zeroes
 *                      (hashPrevouts / hashSequence / hashOutputs) AND the sighash flag
 *                      byte appended to the DER signature. A mismatch makes the on-chain
 *                      OP_PUSH_TX binding fail to verify.
 * @returns Object with `sigHex` (DER + sighash byte) and `preimageHex` (raw preimage)
 */
export function computeOpPushTx(
  txOrHex: Transaction | string,
  inputIndex: number,
  subscript: string,
  satoshis: number,
  codeSeparatorIndex?: number,
  sigHashType: number = SIGHASH_ALL_FORKID,
): { sigHex: string; preimageHex: string } {
  const preimage = buildOpPushTxPreimage(
    txOrHex, inputIndex, subscript, satoshis, codeSeparatorIndex, sigHashType,
  );

  // Double-SHA256 for BIP-143 sighash
  const sighash = Hash.sha256(preimage);

  // Sign with k=1 private key
  const signature = opPushTxPrivKey.sign(sighash);

  // Enforce low-S
  const halfN = CURVE_ORDER.div(new BigNumber(2));
  if (signature.s.gt(halfN)) {
    signature.s = CURVE_ORDER.sub(signature.s);
  }

  const derHex = signature.toDER('hex') as string;
  const sigHex = derHex + (sigHashType & 0xff).toString(16).padStart(2, '0');

  return { sigHex, preimageHex: bytesToHex(preimage) };
}

/**
 * N-253: the BIP-143 preimage `computeOpPushTx` returns, WITHOUT the k=1
 * ECDSA signature. Post-BUG-100 the on-chain script derives the OP_PUSH_TX
 * signature from the preimage and the unlocking script has no slot for one,
 * so callers that only need the preimage (the stateful prepareCall path)
 * should not pay for a signature they discard. Same parameters, same
 * validation and same preimage bytes as `computeOpPushTx`.
 */
export function computeOpPushTxPreimage(
  txOrHex: Transaction | string,
  inputIndex: number,
  subscript: string,
  satoshis: number,
  codeSeparatorIndex?: number,
  sigHashType: number = SIGHASH_ALL_FORKID,
): { preimageHex: string } {
  return {
    preimageHex: bytesToHex(
      buildOpPushTxPreimage(txOrHex, inputIndex, subscript, satoshis, codeSeparatorIndex, sigHashType),
    ),
  };
}

function bytesToHex(bytes: ArrayLike<number>): string {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function buildOpPushTxPreimage(
  txOrHex: Transaction | string,
  inputIndex: number,
  subscript: string,
  satoshis: number,
  codeSeparatorIndex: number | undefined,
  sigHashType: number,
): number[] {
  const tx = typeof txOrHex === 'string' ? Transaction.fromHex(txOrHex) : txOrHex;

  // F-0321: these used to be passed through unchecked. A negative or
  // past-the-end index crashed on `undefined.sourceTXID`; a negative amount and
  // a sighash type without FORKID (or above one byte, whose appended flag byte
  // was masked: 0x141 -> 0x41) reached @bsv/sdk.
  if (!Number.isInteger(inputIndex) || inputIndex < 0 || inputIndex >= tx.inputs.length) {
    throw new Error(
      `computeOpPushTx: input index ${inputIndex} out of range (${tx.inputs.length} inputs)`,
    );
  }
  // F-0321: every tier accepts 0 <= satoshis <= 2^63 - 1 (int64). A JS number
  // is exact only up to 2^53 - 1, so this tier stops at Number.MAX_SAFE_INTEGER
  // (above it @bsv/sdk used to throw its own "larger than 2 ^ 53" error).
  if (!Number.isSafeInteger(satoshis) || satoshis < 0) {
    throw new Error(
      `computeOpPushTx: satoshis ${satoshis} is not an integer in [0, Number.MAX_SAFE_INTEGER]`,
    );
  }
  if (!Number.isInteger(sigHashType) || sigHashType < 0 || sigHashType > 0xff || (sigHashType & 0x40) === 0) {
    throw new Error(`computeOpPushTx: sighash type ${sigHashType} is not a one-byte FORKID type`);
  }
  const input = tx.inputs[inputIndex]!;

  const otherInputs = tx.inputs
    .filter((_inp, i) => i !== inputIndex)
    .map((inp) => ({
      sourceTXID: inp.sourceTXID!,
      sourceOutputIndex: inp.sourceOutputIndex,
      sequence: inp.sequence!,
    }));

  const outputs = tx.outputs.map((out) => ({
    satoshis: out.satoshis!,
    lockingScript: out.lockingScript,
  }));

  // N-041: the subscript is the locking script of the UTXO being spent (e.g.
  // a provider's contract UTXO). An empty one can never match the script the
  // node executes, so refuse it.
  if (!subscript) {
    throw new Error(
      `computeOpPushTx: refusing to build a preimage for input ${inputIndex} with an empty subscript (scriptCode)`,
    );
  }

  // If OP_CODESEPARATOR is present, use only the script after it as scriptCode.
  // The separator byte itself (0xab) is excluded from the scriptCode.
  let scriptCode = subscript;
  // F-0322: undefined and -1 are the only "no separator" values. An index
  // below -1 made the trim position negative and String.slice() then returned
  // the subscript's TAIL; a fractional one produced an odd hex offset.
  if (codeSeparatorIndex !== undefined && (!Number.isInteger(codeSeparatorIndex) || codeSeparatorIndex < -1)) {
    throw new Error(
      `computeOpPushTx: codeSeparatorIndex ${codeSeparatorIndex} is not an integer >= -1 ` +
        '(use -1 or omit it for no separator)',
    );
  }
  if (codeSeparatorIndex !== undefined) {
    // Each byte is 2 hex chars. Skip past the separator byte (+1 byte = +2 hex chars).
    // R-178: String.slice() past the end returns '', so an out-of-range index
    // used to sign an EMPTY scriptCode — silently, from a fund-moving
    // primitive. There is no correct signature for a separator offset that is
    // not in the script.
    const trimPos = (codeSeparatorIndex + 1) * 2;
    if (trimPos > subscript.length) {
      throw new Error(
        `computeOpPushTx: codeSeparatorIndex ${codeSeparatorIndex} is past the end of ` +
          `the subscript (${subscript.length / 2} bytes)`,
      );
    }
    scriptCode = subscript.slice(trimPos);

    // N-155: codeSeparatorIndex pointing at the LAST byte of the subscript is
    // "in range" by the check above (trimPos === subscript.length) but trims
    // scriptCode down to the empty string — the same unsignable condition the
    // empty-subscript check above exists to catch, just reached a different
    // way. Refuse it too, with the same message.
    if (!scriptCode) {
      throw new Error(
        `computeOpPushTx: refusing to build a preimage for input ${inputIndex} with an empty subscript (scriptCode)`,
      );
    }

    // X-0043: an in-range index that is not an OP_CODESEPARATOR trims the
    // subscript at a place the node never does, so the preimage commits to a
    // scriptCode the node never computes. The index must be one of the
    // separators the opcode walk finds (a 0xab inside push data is data).
    // -1 reaches this block too and means "no separator": it is exempt.
    if (codeSeparatorIndex !== -1 && !findCodesepOffsets(subscript).includes(codeSeparatorIndex)) {
      throw new Error(
        `computeOpPushTx: codeSeparatorIndex ${codeSeparatorIndex} is not an OP_CODESEPARATOR in the subscript`,
      );
    }
  }

  // Compute BIP-143 preimage
  const preimage = TransactionSignature.format({
    sourceTXID: input.sourceTXID!,
    sourceOutputIndex: input.sourceOutputIndex,
    sourceSatoshis: satoshis,
    transactionVersion: tx.version,
    otherInputs: otherInputs as Parameters<typeof TransactionSignature.format>[0]['otherInputs'],
    outputs: outputs as unknown as Parameters<typeof TransactionSignature.format>[0]['outputs'],
    inputIndex,
    subscript: Script.fromHex(scriptCode) as unknown as Parameters<typeof TransactionSignature.format>[0]['subscript'],
    inputSequence: input.sequence!,
    lockTime: tx.lockTime,
    scope: sigHashType,
  });

  return preimage;
}
