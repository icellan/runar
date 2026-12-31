/**
 * N-038 — the cross-SDK SIGHASH_SINGLE stateful call vector
 * (`sighash-single-stateful.json`) is (a) what the TS SDK derives today, and
 * (b) consensus-valid: its recorded call tx's contract input is accepted by
 * @bsv/sdk Spend, and rejected once output[0] (the one output SINGLE commits)
 * is tampered in state or satoshis.
 *
 * Also pins the fold-OFF compiler outputs (`expected-ir.json`,
 * `expected-script.hex`) every tier's N-038 compiler test compares against, and
 * checks they equal a fresh TS compile and the vector's own artifact script.
 *
 * Does not prove: the other six SDKs / compilers reproduce it — each tier's own
 * N-038 test does that against these files.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { LockingScript, Spend, Transaction } from '@bsv/sdk';
import {
  buildCompilerPins, buildCounterVector, buildOldCounterVector, buildVector,
  COUNTER_VECTOR_PATH, IR_PATH, OLD_COUNTER_VECTOR_PATH, SCRIPT_PATH, VECTOR_PATH,
} from './generate.js';

interface Vector {
  artifact: { stateFields: Array<{ name: string }> };
  contractUtxo: { satoshis: number; script: string };
  expected: { referenceTxHex: string; input0UnlockingHex: string; outputCount: number; methodParams: string[] };
}

const vector: Vector = JSON.parse(readFileSync(VECTOR_PATH, 'utf8'));

function spendInput0(tx: Transaction, v: Vector = vector): { valid: boolean; error?: string } {
  const input = tx.inputs[0]!;
  const spend = new Spend({
    sourceTXID: input.sourceTXID!,
    sourceOutputIndex: input.sourceOutputIndex,
    sourceSatoshis: v.contractUtxo.satoshis,
    lockingScript: LockingScript.fromHex(v.contractUtxo.script),
    transactionVersion: tx.version,
    otherInputs: tx.inputs.slice(1).map((inp, idx) => ({
      inputIndex: idx + 1,
      sourceOutputIndex: inp.sourceOutputIndex,
      sourceTXID: inp.sourceTXID!,
      sequence: inp.sequence,
      unlockingScript: undefined as never,
      sourceSatoshis: 0,
      lockingScript: LockingScript.fromHex(''),
    })),
    outputs: tx.outputs.map((o) => ({ lockingScript: o.lockingScript, satoshis: o.satoshis })),
    unlockingScript: input.unlockingScript!,
    inputIndex: 0,
    inputSequence: input.sequence!,
    lockTime: tx.lockTime,
  });
  try {
    return { valid: spend.validate() };
  } catch (e) {
    if (e instanceof Error && /^Script evaluation error:/.test(e.message)) return { valid: false, error: e.message };
    throw e;
  }
}

describe('N-038 sdk-call vector — SIGHASH_SINGLE stateful call with change', () => {
  it('matches a fresh TS SDK derivation', async () => {
    expect(JSON.parse(JSON.stringify(await buildVector()))).toEqual(vector);
  });

  it('the compiler pins match a fresh TS compile and the vector artifact', () => {
    const pins = buildCompilerPins();
    expect(readFileSync(IR_PATH, 'utf8')).toBe(pins.ir);
    expect(readFileSync(SCRIPT_PATH, 'utf8')).toBe(pins.script);
    const v = JSON.parse(readFileSync(VECTOR_PATH, 'utf8')) as { artifact: { script: string } };
    expect(v.artifact.script).toBe(pins.script.trim());
  });

  it('declares no change params and carries a change output', () => {
    expect(vector.expected.methodParams).toEqual(['txPreimage']);
    expect(vector.expected.outputCount).toBe(2);
  });

  it('the recorded contract input is accepted by Spend', () => {
    const tx = Transaction.fromHex(vector.expected.referenceTxHex);
    expect(tx.inputs[0]!.unlockingScript!.toHex()).toBe(vector.expected.input0UnlockingHex);
    expect(spendInput0(tx)).toEqual({ valid: true });
  });

  it('a tampered output[0] (state byte or satoshis) is rejected', () => {
    const state = Transaction.fromHex(vector.expected.referenceTxHex);
    const hex = state.outputs[0]!.lockingScript.toHex();
    state.outputs[0]!.lockingScript = LockingScript.fromHex(
      hex.slice(0, -2) + (parseInt(hex.slice(-2), 16) ^ 0xff).toString(16).padStart(2, '0'),
    );
    expect(spendInput0(state).valid).toBe(false);
    const sats = Transaction.fromHex(vector.expected.referenceTxHex);
    sats.outputs[0]!.satoshis = sats.outputs[0]!.satoshis! - 1;
    expect(spendInput0(sats).valid).toBe(false);
  });
});

describe('sdk-call vectors: a mutate-only contract with and without the outpoint field', () => {
  for (const { name, path, build, fields } of [
    { name: 'as compiled today', path: COUNTER_VECTOR_PATH, build: buildCounterVector, fields: ['count', '_spentOutpointHash'] },
    { name: 'as compiled before the field existed', path: OLD_COUNTER_VECTOR_PATH, build: buildOldCounterVector, fields: ['count'] },
  ]) {
    it(`${name}: the SDK derives the recorded call and Spend accepts it`, async () => {
      const v: Vector = JSON.parse(readFileSync(path, 'utf8'));
      expect(JSON.parse(JSON.stringify(await build()))).toEqual(v);
      expect(v.artifact.stateFields.map((f) => f.name)).toEqual(fields);
      expect(v.expected.outputCount).toBe(2);
      const tx = Transaction.fromHex(v.expected.referenceTxHex);
      expect(spendInput0(tx, v)).toEqual({ valid: true });
      tx.outputs[0]!.satoshis = tx.outputs[0]!.satoshis! - 1;
      expect(spendInput0(tx, v).valid).toBe(false);
    });
  }
});
