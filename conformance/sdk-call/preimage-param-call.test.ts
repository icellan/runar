/**
 * F-0262: the cross-SDK vector for methods of a contract without mutable state
 * whose ABI carries a SigHashPreimage param (`preimage-param-call.json`) is
 * (a) what the TS SDK derives today, through call() and through prepareCall()
 * + finalizeCall(), (b) consensus-valid: @bsv/sdk Spend accepts every input,
 * and (c) bound to its transaction: Spend refuses the contract input once an
 * output changes, once the preimage becomes the caller's placeholder (what the
 * Zig SDK sent before the fix), and once the selector is dropped.
 *
 * Does not prove: that the other six SDKs reproduce it (each tier's own F-0262
 * test does that against this file), nor acceptance by a node.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { LockingScript, Spend, Transaction, UnlockingScript } from '@bsv/sdk';
import { buildPreimageParamVector, PREIMAGE_PARAM_VECTOR_PATH } from './generate-preimage-param-call.js';

interface U { txid: string; outputIndex: number; satoshis: number; script: string }
interface Case { contract: string; funded: boolean; signature: string; broadcastTxHex: string }
interface Vector { fundingUtxo: U; contracts: Record<string, { contractUtxo: U }>; cases: Record<string, Case> }

const vector: Vector = JSON.parse(readFileSync(PREIMAGE_PARAM_VECTOR_PATH, 'utf8'));
/** Hand-written: the covenant's recipient, and P2PKH of private key 1. */
const RECIPIENT = `76a914${'11'.repeat(20)}88ac`;
const OWNER = '76a914751e76e8199196d454941c45d1b3a323f1433bd688ac';
/** What follows the preimage in the unlocking script, and the pushes before it. */
const SHAPES: Record<string, { output: string; before: string; after: string }> = {
  covenantSpend: { output: RECIPIENT, before: '', after: '' },
  claim: { output: OWNER, before: '', after: '00' },
  claimWith: { output: OWNER, before: '57', after: '51' },
};

function spendInput(tx: Transaction, prevouts: U[], i: number, unlock?: string): boolean {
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
    unlockingScript: unlock === undefined ? input.unlockingScript! : UnlockingScript.fromHex(unlock),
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

describe('F-0262 sdk-call vector: a SigHashPreimage param without mutable state', () => {
  it('matches a fresh TS SDK derivation', async () => {
    expect(JSON.parse(JSON.stringify(await buildPreimageParamVector()))).toEqual(vector);
  });

  it('holds exactly the three cases', () => {
    expect(Object.keys(vector.cases)).toEqual(Object.keys(SHAPES));
  });

  for (const [name, shape] of Object.entries(SHAPES)) {
    const c = vector.cases[name]!;
    const contractUtxo = vector.contracts[c.contract]!.contractUtxo;
    const prevouts = c.funded ? [contractUtxo, vector.fundingUtxo] : [contractUtxo];
    const load = () => Transaction.fromHex(c.broadcastTxHex);

    it(`${name}: spends the contract to one output, with no continuation`, () => {
      const tx = load();
      expect(tx.inputs.map((i) => `${i.sourceTXID}:${i.sourceOutputIndex}`))
        .toEqual(prevouts.map((u) => `${u.txid}:${u.outputIndex}`));
      expect(tx.outputs.map((o) => o.lockingScript.toHex())).toEqual([shape.output]);
      const fee = prevouts.reduce((n, u) => n + u.satoshis, 0) - tx.outputs[0]!.satoshis!;
      expect(fee).toBeGreaterThan(0);
      expect(fee).toBeLessThan(1_000);
    });

    it(`${name}: Spend accepts every input, and only with the real preimage, the selector and these outputs`, () => {
      for (let i = 0; i < prevouts.length; i++) expect(spendInput(load(), prevouts, i)).toBe(true);

      const tampered = load();
      tampered.outputs[0]!.satoshis = tampered.outputs[0]!.satoshis! - 1;
      expect(spendInput(tampered, prevouts, 0)).toBe(false);

      // <sig> <declared args> <preimage> <selector>
      const unlock = load().inputs[0]!.unlockingScript!.toHex();
      const head = (c.signature.length / 2).toString(16) + c.signature + shape.before;
      expect(unlock.startsWith(head)).toBe(true);
      expect(unlock.endsWith(shape.after)).toBe(true);
      expect(spendInput(load(), prevouts, 0, unlock)).toBe(true);
      expect(spendInput(load(), prevouts, 0, `${head}00${shape.after}`)).toBe(false);
      if (shape.after) expect(spendInput(load(), prevouts, 0, unlock.slice(0, -2))).toBe(false);
    });
  }
});
