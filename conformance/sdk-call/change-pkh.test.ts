/**
 * F-0392: the cross-SDK change-pkh vector (`change-pkh.json`) is (a) what the TS
 * SDK derives today, (b) consensus-valid: @bsv/sdk Spend accepts every input,
 * and (c) pays its change to the pubkey hash given as `changeAddress`, which is
 * not the signer's.
 *
 * Does not prove: that the Zig SDK reproduces it. That is
 * `packages/runar-zig/src/sdk_f0392_change_pkh_test.zig`; the Go SDK replays it
 * in `packages/runar-go/sdk_f0392_change_pkh_test.go`.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { Hash, LockingScript, Spend, Transaction, Utils } from '@bsv/sdk';
import { buildChangePkhVector, CHANGE_PKH_VECTOR_PATH } from './generate-change-pkh.js';

interface U { txid: string; outputIndex: number; satoshis: number; script: string }
interface Case { contractUtxo: U; changePubKey?: string; preparedTxHex: string; sighash: string; broadcastTxHex: string }
interface Vector { pubKeyHex: string; changePkh: string; changeAddressBase58: string; fundingUtxo: U; stateful: Case; stateless: Case }

const vector: Vector = JSON.parse(readFileSync(CHANGE_PKH_VECTOR_PATH, 'utf8'));
const hash160 = (hex: string) => Utils.toHex(Hash.hash160(Utils.toArray(hex, 'hex')));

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

describe('F-0392 sdk-call vector: changeAddress given as a pubkey hash', () => {
  it('matches a fresh TS SDK derivation', async () => {
    expect(JSON.parse(JSON.stringify(await buildChangePkhVector()))).toEqual(vector);
  });

  it('names the change key consistently, and it is not the signer', () => {
    expect(vector.changePkh).toMatch(/^[0-9a-f]{40}$/);
    expect(hash160(vector.stateful.changePubKey!)).toBe(vector.changePkh);
    expect(Utils.toHex(Utils.fromBase58Check(vector.changeAddressBase58).data as number[])).toBe(vector.changePkh);
    expect(hash160(vector.pubKeyHex)).not.toBe(vector.changePkh);
  });

  for (const name of ['stateful', 'stateless'] as const) {
    const c = vector[name];
    const prevouts = [c.contractUtxo, vector.fundingUtxo];
    const load = () => Transaction.fromHex(c.broadcastTxHex);

    it(`${name}: the last output returns the rest of the value to the pubkey hash`, () => {
      const tx = load();
      expect(tx.inputs.map((i) => `${i.sourceTXID}:${i.sourceOutputIndex}`))
        .toEqual(prevouts.map((u) => `${u.txid}:${u.outputIndex}`));
      expect(tx.outputs).toHaveLength(name === 'stateful' ? 2 : 1);
      expect(tx.outputs.at(-1)!.lockingScript.toHex()).toBe(`76a914${vector.changePkh}88ac`);
      const fee = 60_000 - tx.outputs.reduce((n, o) => n + o.satoshis!, 0);
      expect(fee).toBeGreaterThan(0);
      expect(fee).toBeLessThan(1_000);
    });

    it(`${name}: Spend accepts both inputs, and refuses the contract input when the change moves`, () => {
      for (const i of [0, 1]) expect(spendInput(load(), prevouts, i)).toBe(true);
      const tampered = load();
      tampered.outputs.at(-1)!.lockingScript = LockingScript.fromHex(vector.fundingUtxo.script);
      expect(spendInput(tampered, prevouts, 0)).toBe(false);
    });
  }
});
