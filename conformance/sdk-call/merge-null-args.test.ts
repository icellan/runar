/**
 * F-0463: the cross-SDK vector for null in `additionalContractInputArgs`
 * (`merge-null-args.json`) is (a) what the TS SDK derives today, through call()
 * and through prepareCall() + finalizeCall(), (b) consensus-valid: @bsv/sdk
 * Spend accepts every input, and (c) discriminating: Spend refuses the second
 * contract input once its `owner` becomes the first PubKey param, which is what
 * the TS SDK pushed before the fix, or its signature stays a placeholder.
 *
 * Does not prove: that the other six SDKs reproduce it (each tier's own F-0463
 * test does that against this file), nor acceptance by a node.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { LockingScript, Spend, Transaction, UnlockingScript } from '@bsv/sdk';
import { buildMergeNullArgsVector, MERGE_NULL_ARGS_VECTOR_PATH } from './generate-merge-null-args.js';

interface U { txid: string; outputIndex: number; satoshis: number; script: string }
interface Vector {
  pubKeyHex: string;
  contractUtxo: U;
  extraContractUtxo: U;
  fundingUtxo: U;
  args: Array<string | null>;
  extraArgs: Array<string | null>;
  signature: string;
  broadcastTxHex: string;
}

const vector: Vector = JSON.parse(readFileSync(MERGE_NULL_ARGS_VECTOR_PATH, 'utf8'));
const prevouts = [vector.contractUtxo, vector.extraContractUtxo, vector.fundingUtxo];
const load = () => Transaction.fromHex(vector.broadcastTxHex);
const push = (hex: string) => (hex.length / 2).toString(16).padStart(2, '0') + hex;

function spendInput(i: number, unlock?: string): boolean {
  const tx = load();
  const input = tx.inputs[i]!;
  const spend = new Spend({
    sourceTXID: input.sourceTXID!,
    sourceOutputIndex: input.sourceOutputIndex,
    sourceSatoshis: prevouts[i]!.satoshis,
    lockingScript: LockingScript.fromHex(prevouts[i]!.script),
    transactionVersion: tx.version,
    otherInputs: tx.inputs.filter((_, idx) => idx !== i),
    outputs: tx.outputs,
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

describe('F-0463 sdk-call vector: null in additionalContractInputArgs', () => {
  const referee = vector.args[0]!;
  const unlock = load().inputs[1]!.unlockingScript!.toHex();

  it('matches a fresh TS SDK derivation', async () => {
    expect(JSON.parse(JSON.stringify(await buildMergeNullArgsVector()))).toEqual(vector);
  });

  it('names the referee and leaves the signature and the owner to the SDK', () => {
    expect(vector.extraArgs).toEqual([referee, null, null]);
    expect(referee).not.toBe(vector.pubKeyHex);
  });

  it('Spend accepts every input of the merge', () => {
    expect(load().inputs.map((i) => `${i.sourceTXID}:${i.sourceOutputIndex}`))
      .toEqual(prevouts.map((u) => `${u.txid}:${u.outputIndex}`));
    for (let i = 0; i < prevouts.length; i++) expect(spendInput(i)).toBe(true);
  });

  it('the second contract input needs the signer key as owner and its own signature', () => {
    // <_codePart: PUSHDATA2> <referee> <sig> <owner> <change params> <preimage>
    expect(unlock.slice(0, 2)).toBe('4d');
    const codePartBytes = parseInt(unlock.slice(4, 6) + unlock.slice(2, 4), 16);
    const start = 6 + 2 * codePartBytes + 68;
    expect(unlock.slice(start - 68, start)).toBe(push(referee));
    const sigEnd = start + 2 + 2 * parseInt(unlock.slice(start, start + 2), 16);
    const sig = unlock.slice(start + 2, sigEnd);
    const rest = unlock.slice(sigEnd + 68);
    const head = unlock.slice(0, start);
    expect(unlock === head + push(sig) + push(vector.pubKeyHex) + rest).toBe(true);
    expect(sig).not.toBe(vector.signature);

    expect(spendInput(1, head + push(sig) + push(referee) + rest)).toBe(false);
    expect(spendInput(1, head + push('00'.repeat(72)) + push(vector.pubKeyHex) + rest)).toBe(false);
    expect(spendInput(1, head + push(vector.signature) + push(vector.pubKeyHex) + rest)).toBe(false);
  });
});
