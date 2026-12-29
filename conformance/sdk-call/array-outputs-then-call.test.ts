/**
 * F-0448: the cross-SDK vector for array state after a call with
 * `CallOptions.outputs` (`array-outputs-then-call.json`) is (a) what the TS SDK
 * derives today, through call() and through prepareCall() + finalizeCall(), and
 * (b) consensus-valid: @bsv/sdk Spend accepts every input of the three
 * transactions. The last one writes [4, 2], the successor of the grid the
 * caller passed in `outputs`, not [3, 2], the successor of the first call's.
 *
 * Does not prove: that the other six SDKs reproduce it (each tier's own F-0448
 * array test does that against this file), nor acceptance by a node.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { LockingScript, Spend, Transaction } from '@bsv/sdk';
import { ARRAY_OUTPUTS_VECTOR_PATH, buildArrayOutputsVector } from './generate-array-outputs-then-call.js';

interface U { txid: string; outputIndex: number; satoshis: number; script: string }
interface Call { preparedTxHex: string; sighash: string; broadcastTxHex: string }
interface Vector { contractUtxo: U; fundingUtxos: U[]; first: Call; withOutputs: Call; after: Call }

const vector: Vector = JSON.parse(readFileSync(ARRAY_OUTPUTS_VECTOR_PATH, 'utf8'));
const txs = [vector.first, vector.withOutputs, vector.after].map((c) => Transaction.fromHex(c.broadcastTxHex));
const output0 = (tx: Transaction): U => ({
  txid: tx.id('hex'),
  outputIndex: 0,
  satoshis: tx.outputs[0]!.satoshis!,
  script: tx.outputs[0]!.lockingScript.toHex(),
});
/** What each transaction spends: the contract, then the new funding UTXO. */
const prevouts = txs.map((_, i) => [i === 0 ? vector.contractUtxo : output0(txs[i - 1]!), vector.fundingUtxos[i]!]);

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

/** The state section holds two 8-byte LE elements, then the 32-byte `_spentOutpointHash`. */
const gridOf = (script: string) =>
  [script.slice(-96, -80), script.slice(-80, -64)].map((w) => Number(Buffer.from(w, 'hex').readBigInt64LE()));

describe('F-0448 sdk-call vector: array state after CallOptions.outputs', () => {
  it('matches a fresh TS SDK derivation', async () => {
    expect(JSON.parse(JSON.stringify(await buildArrayOutputsVector()))).toEqual(vector);
  });

  it('each call spends output 0 of the one before and writes its successor', () => {
    txs.forEach((tx, i) => {
      expect(tx.inputs.map((inp) => `${inp.sourceTXID}:${inp.sourceOutputIndex}`))
        .toEqual(prevouts[i]!.map((u) => `${u.txid}:${u.outputIndex}`));
    });
    expect([vector.contractUtxo.script, ...txs.map((tx) => output0(tx).script)].map(gridOf))
      .toEqual([[1, 2], [2, 2], [3, 2], [4, 2]]);
  });

  it('Spend accepts every input of the three transactions', () => {
    txs.forEach((tx, i) => {
      prevouts[i]!.forEach((u, n) => expect(spendInput(tx, n, u), `call ${i}, input ${n}`).toBe(true));
    });
  });
});
