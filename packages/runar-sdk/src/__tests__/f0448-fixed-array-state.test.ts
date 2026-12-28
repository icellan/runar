/**
 * F-0448 follow-up: the tracked state of a FixedArray field. A call whose state
 * the interpreter derives used to leave the compiler's scalar names (`grid__0`)
 * in the tracked state next to the grouped `grid`. The serializer and the
 * interpreter both prefer the scalars, so a grouped value written later (by
 * `outputs`, `newState` or `setState`) was tracked but not used.
 *
 * Proves: after each of these the tracked locking script is the script on chain
 * (`outputs`, `newState`) or the script of the value set (`setState`), and the
 * next call builds on it and passes MockProvider's script validation.
 * Does NOT prove: anything for an artifact without ANF.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { compile } from 'runar-compiler';
import { Transaction } from '@bsv/sdk';
import { RunarContract } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { buildP2PKHScript } from '../script-utils.js';

const SOURCE = readFileSync(
  new URL('../../../../conformance/sdk-call/GridBump.runar.ts', import.meta.url), 'utf8');

/** A deployed GridBump after one derived call: grid is [2, 2]. */
async function bumped() {
  const r = compile(SOURCE, { fileName: 'GridBump.runar.ts' });
  if (!r.artifact) throw new Error(`compile failed: ${JSON.stringify(r.diagnostics)}`);
  const signer = new LocalSigner('00'.repeat(31) + '03');
  const provider = new MockProvider();
  const script = buildP2PKHScript(await signer.getPublicKey());
  for (const txid of ['aa', 'bb', 'cc', 'dd']) {
    provider.addUtxo(await signer.getAddress(), { txid: txid.repeat(32), outputIndex: 0, satoshis: 500_000, script });
  }
  const contract = new RunarContract(r.artifact, []);
  contract.connect(provider, signer);
  await contract.deploy({ satoshis: 5000 });
  await contract.call('bump', []);
  expect(contract.state.grid).toEqual([2n, 2n]);
  const lastOutput0 = () => Transaction.fromHex(provider.getBroadcastedTxs().at(-1)!).outputs[0]!.lockingScript.toHex();
  const scriptOf = (grid: bigint[]) => {
    const other = new RunarContract(r.artifact!, []);
    other.setState({ grid, _spentOutpointHash: contract.state._spentOutpointHash });
    return other.getLockingScript();
  };
  return { contract, lastOutput0, scriptOf };
}

describe('F-0448 tracked FixedArray state', () => {
  it.each([
    ['outputs', { outputs: [{ satoshis: 5000, state: { grid: [3n, 2n] } }] }],
    ['newState', { newState: { grid: [3n, 2n] } }],
  ])('after a call with %s the tracked script is output 0, and the next call builds on it', async (_name, options) => {
    const { contract, lastOutput0 } = await bumped();
    await contract.call('bump', [], options);
    expect(contract.state.grid).toEqual([3n, 2n]);
    expect(contract.getLockingScript()).toBe(lastOutput0());
    expect(contract.getUtxo()!.script).toBe(lastOutput0());

    await contract.call('bump', []);
    expect(contract.state.grid).toEqual([4n, 2n]);
    expect(contract.getLockingScript()).toBe(lastOutput0());
  });

  it('a copy of the tracked state with a new grouped value works as outputs[0]', async () => {
    const { contract, lastOutput0 } = await bumped();
    await contract.call('bump', [], { outputs: [{ satoshis: 5000, state: { ...contract.state, grid: [3n, 2n] } }] });
    expect(contract.getLockingScript()).toBe(lastOutput0());
    await contract.call('bump', []);
    expect(contract.state.grid).toEqual([4n, 2n]);
  });

  it('setState changes the locking script, with a grouped value or with one element', async () => {
    const { contract, scriptOf } = await bumped();
    contract.setState({ grid: [7n, 8n] });
    expect(contract.getLockingScript()).toBe(scriptOf([7n, 8n]));
    contract.setState({ grid__1: 9n });
    expect(contract.state.grid).toEqual([7n, 9n]);
    expect(contract.getLockingScript()).toBe(scriptOf([7n, 9n]));
    contract.setState({ grid: [2n, 2n] });
    await contract.call('bump', []);
    expect(contract.state.grid).toEqual([3n, 2n]);
  });
});
