/**
 * F-1345: the cross-SDK terminal-call vector (`terminal-call.json`) is (a) what
 * the TS SDK derives today, (b) consensus-valid: @bsv/sdk Spend accepts every
 * input, and (c) a real burn: the only output is the signer's P2PKH change and
 * it carries the whole value minus the fee.
 *
 * Does not prove: that the other six SDKs reproduce it (each tier's own F-1345
 * test does that against this file), nor acceptance by a node.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { LockingScript, Spend, Transaction } from '@bsv/sdk';
import { buildTerminalVector, TERMINAL_VECTOR_PATH } from './generate-terminal-call.js';

interface U { txid: string; outputIndex: number; satoshis: number; script: string }
interface Case { preparedTxHex: string; sighash: string; broadcastTxHex: string }
interface Vector { contractUtxo: U; fundingUtxo: U; funded: Case; unfunded: Case }

const vector: Vector = JSON.parse(readFileSync(TERMINAL_VECTOR_PATH, 'utf8'));
/** P2PKH of private key 1, written out so it does not come from the SDK. */
const P2PKH = '76a914751e76e8199196d454941c45d1b3a323f1433bd688ac';

function spendInput(tx: Transaction, prevouts: U[], i: number): boolean {
  const input = tx.inputs[i]!;
  const spend = new Spend({
    sourceTXID: input.sourceTXID!,
    sourceOutputIndex: input.sourceOutputIndex,
    sourceSatoshis: prevouts[i]!.satoshis,
    lockingScript: LockingScript.fromHex(prevouts[i]!.script),
    transactionVersion: tx.version,
    otherInputs: tx.inputs.flatMap((inp, idx) => (idx === i ? [] : [{
      inputIndex: idx,
      sourceOutputIndex: inp.sourceOutputIndex,
      sourceTXID: inp.sourceTXID!,
      sequence: inp.sequence,
      unlockingScript: undefined as never,
      sourceSatoshis: prevouts[idx]!.satoshis,
      lockingScript: LockingScript.fromHex(prevouts[idx]!.script),
    }])),
    outputs: tx.outputs.map((o) => ({ lockingScript: o.lockingScript, satoshis: o.satoshis })),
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

describe('F-1345 sdk-call vector: terminal call without terminalOutputs', () => {
  it('matches a fresh TS SDK derivation', async () => {
    expect(JSON.parse(JSON.stringify(await buildTerminalVector()))).toEqual(vector);
  });

  for (const name of ['funded', 'unfunded'] as const) {
    const prevouts = name === 'funded' ? [vector.contractUtxo, vector.fundingUtxo] : [vector.contractUtxo];
    const load = () => Transaction.fromHex(vector[name].broadcastTxHex);

    it(`${name}: spends the contract to one change output holding the value minus the fee`, () => {
      const tx = load();
      expect(tx.inputs.map((i) => `${i.sourceTXID}:${i.sourceOutputIndex}`))
        .toEqual(prevouts.map((u) => `${u.txid}:${u.outputIndex}`));
      expect(tx.outputs.map((o) => o.lockingScript.toHex())).toEqual([P2PKH]);
      const fee = prevouts.reduce((n, u) => n + u.satoshis, 0) - tx.outputs[0]!.satoshis!;
      expect(fee).toBeGreaterThan(0);
      expect(fee).toBeLessThan(1_000);
    });

    it(`${name}: Spend accepts every input, and rejects the contract input when the output changes`, () => {
      for (let i = 0; i < prevouts.length; i++) expect(spendInput(load(), prevouts, i)).toBe(true);
      const tampered = load();
      tampered.outputs[0]!.satoshis = tampered.outputs[0]!.satoshis! - 1;
      expect(spendInput(tampered, prevouts, 0)).toBe(false);
    });
  }
});
