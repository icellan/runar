/**
 * F-0199 (review R1): what a byte operator leaves in a state property does not
 * survive the spend.
 *
 * `1 >> 1` leaves the one byte 00, which is not a minimal number. Inside one
 * method a later byte operator sees that byte. The state continuation then
 * writes the property at a fixed width, and the next spend reads the minimal
 * number 0, the empty string.
 *
 * Proves, with two chained transactions through Spend.validate() and the ANF
 * removed (so no interpreter has a say): after `halve` leaves 00 in state,
 * `count | 5` in the next spend fails on operand length, while `count | 0`
 * succeeds; in ONE method `(count >> 1) | 5` succeeds.
 * The native tiers assert the same verdicts: runar-py
 * tests/test_f0199_native_operators.py, runar-rb
 * spec/runar/f0199_native_operators_spec.rb, runar-java
 * F0199StateBoundaryTest.
 * Does not prove: anything about properties other than bigint.
 */
import { describe, expect, it } from 'vitest';
import { compile } from 'runar-compiler';
import { LockingScript, Spend, Transaction } from '@bsv/sdk';
import type { RunarArtifact } from 'runar-ir-schema';
import { RunarContract } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { buildP2PKHScript } from '../script-utils.js';
import { LocalSigner } from '../signers/local.js';

const SOURCE = `import { StatefulSmartContract } from 'runar-lang';

export class Counter extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  public halve(): void { this.count = this.count >> 1n; }
  public restore(): void { this.count = this.count | 5n; }
  public orZero(): void { this.count = this.count | 0n; }
  public both(): void { this.count = (this.count >> 1n) | 5n; }
}`;

/** Deploy with count = 1, make the calls, and return each spend's verdict. */
async function spends(calls: Array<[string, bigint]>): Promise<Array<true | string>> {
  const r = compile(SOURCE, { fileName: 'Counter.runar.ts' });
  if (!r.artifact) throw new Error(r.diagnostics.map((d) => d.message).join('; '));
  const signer = new LocalSigner('1'.repeat(63) + '7');
  // Take invalid transactions too: the verdict comes from the Spend below.
  const provider = new MockProvider('testnet', { validateBroadcasts: false });
  provider.addUtxo(await signer.getAddress(), {
    txid: 'ee'.repeat(32), outputIndex: 0, satoshis: 1_000_000,
    script: buildP2PKHScript(await signer.getPublicKey()),
  });
  const contract = new RunarContract({ ...r.artifact, anf: undefined } as RunarArtifact, [1n]);
  contract.connect(provider, signer);
  await contract.deploy({ satoshis: 50_000 });
  for (const [method, count] of calls) await contract.call(method, [], { newState: { count } });

  const txs = provider.getBroadcastedTxs().map((h) => Transaction.fromHex(h));
  return txs.slice(1).map((tx, i) => {
    const input = tx.inputs[0]!;
    const parent = txs[i]!;
    expect(input.sourceTXID).toBe(parent.id('hex'));
    const spent = parent.outputs[input.sourceOutputIndex]!;
    try {
      return new Spend({
        sourceTXID: input.sourceTXID!,
        sourceOutputIndex: input.sourceOutputIndex,
        sourceSatoshis: spent.satoshis!,
        lockingScript: LockingScript.fromHex(spent.lockingScript.toHex()),
        transactionVersion: tx.version,
        otherInputs: tx.inputs.slice(1) as never,
        outputs: tx.outputs.map((o) => ({ lockingScript: o.lockingScript, satoshis: o.satoshis ?? 0 })),
        unlockingScript: input.unlockingScript!,
        inputIndex: 0,
        inputSequence: input.sequence ?? 0xffffffff,
        lockTime: tx.lockTime,
      }).validate() as true;
    } catch (e) {
      return (e as Error).message;
    }
  });
}

describe('F-0199: a non-minimal result written to state, over two real spends', () => {
  it('halve, then count | 5: the second spend fails on operand length', async () => {
    const [first, second] = await spends([['halve', 0n], ['restore', 5n]]);
    expect(first).toBe(true);
    expect(second).toMatch(/OP_OR requires .* same size/);
  });

  it('halve, then count | 0: accepted, the state is the empty number', async () => {
    expect(await spends([['halve', 0n], ['orZero', 0n]])).toEqual([true, true]);
  });

  it('(count >> 1) | 5 in one method: accepted', async () => {
    expect(await spends([['both', 5n]])).toEqual([true]);
  });
});
