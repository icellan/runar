/**
 * F-0448: the cross-SDK vector for the call after a call with
 * `CallOptions.outputs` (`outputs-then-call.json`) is (a) what the TS SDK
 * derives today, through call() and through prepareCall() + finalizeCall(), and
 * (b) consensus-valid: @bsv/sdk Spend accepts every input of both transactions.
 * inc() writes 7, the successor of the first continuation of split(), not 6, the
 * successor of the state from before it.
 *
 * Does not prove: that the other six SDKs reproduce it (each tier's own F-0448
 * test does that against this file), nor acceptance by a node.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { LockingScript, Spend, Transaction } from '@bsv/sdk';
import { buildOutputsThenCallVector, OUTPUTS_THEN_CALL_VECTOR_PATH } from './generate-outputs-then-call.js';

interface U { txid: string; outputIndex: number; satoshis: number; script: string }
interface Call { preparedTxHex: string; sighash: string; broadcastTxHex: string }
interface Vector { contractUtxo: U; fundingUtxo: U; split: Call; inc: Call }

const vector: Vector = JSON.parse(readFileSync(OUTPUTS_THEN_CALL_VECTOR_PATH, 'utf8'));
const split = Transaction.fromHex(vector.split.broadcastTxHex);
const inc = Transaction.fromHex(vector.inc.broadcastTxHex);
const continuation: U = {
  txid: split.id('hex'),
  outputIndex: 0,
  satoshis: split.outputs[0]!.satoshis!,
  script: split.outputs[0]!.lockingScript.toHex(),
};

function spendInput(tx: Transaction, i: number, prevout: U): boolean {
  const input = tx.inputs[i]!;
  const spend = new Spend({
    sourceTXID: input.sourceTXID!,
    sourceOutputIndex: input.sourceOutputIndex,
    sourceSatoshis: prevout.satoshis,
    lockingScript: LockingScript.fromHex(prevout.script),
    transactionVersion: tx.version,
    otherInputs: tx.inputs.filter((_, idx) => idx !== i),
    outputs: tx.outputs,
    unlockingScript: input.unlockingScript!,
    inputIndex: i,
    inputSequence: input.sequence!,
    lockTime: tx.lockTime,
  });
  try {
    return spend.validate();
  } catch (e) {
    if (e instanceof Error && /^Script evaluation error:/.test(e.message)) return false;
    throw e;
  }
}

/** The state section holds an 8-byte LE count and the 32-byte outpoint hash. */
const countOf = (script: string) => Number(Buffer.from(script.slice(-80, -64), 'hex').readBigInt64LE());

describe('F-0448 sdk-call vector: a call after CallOptions.outputs', () => {
  it('matches a fresh TS SDK derivation', async () => {
    expect(JSON.parse(JSON.stringify(await buildOutputsThenCallVector()))).toEqual(vector);
  });

  it('inc spends the first continuation of split and writes its successor', () => {
    expect([0, 1].map((i) => countOf(split.outputs[i]!.lockingScript.toHex()))).toEqual([6, 105]);
    expect(inc.inputs.map((i) => `${i.sourceTXID}:${i.sourceOutputIndex}`))
      .toEqual([continuation, vector.fundingUtxo].map((u) => `${u.txid}:${u.outputIndex}`));
    expect(countOf(inc.outputs[0]!.lockingScript.toHex())).toBe(7);
  });

  it('Spend accepts every input of both transactions', () => {
    expect(split.inputs).toHaveLength(1);
    expect(spendInput(split, 0, vector.contractUtxo)).toBe(true);
    expect(spendInput(inc, 0, continuation)).toBe(true);
    expect(spendInput(inc, 1, vector.fundingUtxo)).toBe(true);
  });
});
