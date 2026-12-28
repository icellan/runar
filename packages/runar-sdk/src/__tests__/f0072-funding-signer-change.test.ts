/**
 * F-0072: with `fundingSigner` set, the funding coins are looked up at the
 * funding signer's address, and the caller must say where the change goes.
 * The SDK used to look at the method signer's address and pay the change there.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { Transaction } from '@bsv/sdk';
import type { RunarArtifact } from 'runar-ir-schema';
import { RunarContract } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { buildP2PKHScript } from '../script-utils.js';

const TRIVIAL: RunarArtifact = {
  version: 'runar-v0.1.0',
  compilerVersion: '0.1.0',
  contractName: 'Trivial',
  asm: '',
  buildTimestamp: '2026-03-02T00:00:00.000Z',
  script: '51',
  abi: { constructor: { params: [] }, methods: [{ name: 'spend', params: [], isPublic: true }] },
};
// `add` calls addOutput, so its covenant is ALL-mode and commits to the change output.
const COUNTER = compile(`
  class Counter extends StatefulSmartContract {
    count: bigint;
    constructor(count: bigint) { super(count); this.count = count; }
    public add(): void { this.addOutput(1000n, this.count + 1n); }
  }
`, { fileName: 'Counter.runar.ts' }).artifact!;

/** sha256 of the call built from conformance/sdk-call/stateful-merge-prepared.json; the same in all seven SDKs. */
const CALL_TX_SHA256 = 'db87197026cc62f302436b450d691ff520e0419d8ffb680c9c1e772f6cf9e3bf';
const NO_CHANGE = /fundingSigner is set without changeAddress/;

async function setup() {
  const method = new LocalSigner('00'.repeat(31) + '03');
  const funder = new LocalSigner('00'.repeat(31) + '07');
  // Validates scripts, conservation and the fee of every broadcast.
  const provider = new MockProvider('testnet');
  const asked: string[] = [];
  const getUtxos = provider.getUtxos.bind(provider);
  provider.getUtxos = async (address: string) => { asked.push(address); return getUtxos(address); };
  for (const [signer, txid] of [[method, 'a1'], [funder, 'b2']] as const) {
    provider.addUtxo(await signer.getAddress(), {
      txid: txid.repeat(32), outputIndex: 0, satoshis: 100_000,
      script: buildP2PKHScript(await signer.getPublicKey()),
    });
  }
  const funderAddress = await funder.getAddress();
  return { method, funder, funderAddress, provider, asked };
}
const lastTx = (p: MockProvider) => Transaction.fromHex(p.getBroadcastedTxs().at(-1)!);

describe('F-0072: fundingSigner coins and change', () => {
  it('deploy spends the funder coin and pays the change to changeAddress', async () => {
    const { method, funder, funderAddress, provider, asked } = await setup();
    await new RunarContract(TRIVIAL, []).deploy(provider, method, {
      satoshis: 1_000, fundingSigner: funder, changeAddress: funderAddress,
    });
    expect(asked).toEqual([funderAddress]);
    const tx = lastTx(provider);
    expect(tx.inputs.map((i) => i.sourceTXID)).toEqual(['b2'.repeat(32)]);
    expect(tx.outputs[1]!.lockingScript.toHex()).toBe(buildP2PKHScript(funderAddress));
  });

  it('deploy and call refuse without changeAddress, before anything is broadcast', async () => {
    const { method, funder, provider, asked } = await setup();
    await expect(new RunarContract(TRIVIAL, []).deploy(provider, method, { fundingSigner: funder })).rejects.toThrow(NO_CHANGE);
    for (const artifact of [TRIVIAL, COUNTER]) {
      const stateful = artifact === COUNTER;
      const script = new RunarContract(artifact, stateful ? [0n] : []).getLockingScript();
      const contract = RunarContract.fromUtxo(artifact, { txid: 'c3'.repeat(32), outputIndex: 0, satoshis: 1_000, script });
      contract.connect(provider, method);
      const name = stateful ? 'add' : 'spend';
      await expect(contract.prepareCall(name, [], { fundingSigner: funder })).rejects.toThrow(NO_CHANGE);
      await expect(contract.call(name, [], { fundingSigner: funder })).rejects.toThrow(NO_CHANGE);
      const changePubKey = await funder.getPublicKey();
      await expect(contract.call(name, [], { fundingSigner: funder, changePubKey })).rejects.toThrow(NO_CHANGE);
    }
    expect(asked).toEqual([]);
    expect(provider.getBroadcastedTxs()).toEqual([]);
  });

  for (const withPubKey of [false, true]) {
    it(`a stateful call is a valid spend with the change at changeAddress${withPubKey ? ' and changePubKey' : ''}`, async () => {
      const { method, funder, funderAddress, provider, asked } = await setup();
      const contract = new RunarContract(COUNTER, [0n]);
      await contract.deploy(provider, method, { satoshis: 1_000 });
      asked.length = 0;
      await contract.call('add', [], provider, method, {
        fundingSigner: funder, changeAddress: funderAddress,
        ...(withPubKey ? { changePubKey: await funder.getPublicKey() } : {}),
      });
      expect(asked).toEqual([funderAddress]);
      const tx = lastTx(provider);
      expect(tx.inputs[1]!.sourceTXID).toBe('b2'.repeat(32));
      expect(tx.outputs.at(-1)!.lockingScript.toHex()).toBe(buildP2PKHScript(funderAddress));
      expect(contract.state.count).toBe(1n);
    });
  }

  it('builds the transaction that the other six SDKs build', async () => {
    const dir = new URL('../../../../conformance/sdk-call/', import.meta.url);
    const read = (name: string) => JSON.parse(readFileSync(new URL(name, dir), 'utf8'));
    const v = read('stateful-merge-prepared.json');
    const g = read('n426-change-address-guard.json');
    const provider = new MockProvider('testnet');
    provider.addUtxo(g.ownAddress, v.fundingUtxo);
    provider.addUtxo(g.otherAddress, { txid: 'cd'.repeat(32), outputIndex: 1, satoshis: 90_000, script: buildP2PKHScript(g.otherAddress) });
    provider.addContractUtxo(v.contractUtxo.script, v.contractUtxo);
    const contract = RunarContract.fromUtxo(v.artifact, v.contractUtxo);
    await contract.call(v.method, [null], provider, new LocalSigner(v.privKeyHex), {
      fundingSigner: new LocalSigner(g.otherPrivKeyHex), changeAddress: g.otherAddress,
    });
    expect(createHash('sha256').update(provider.getBroadcastedTxs()[0]!, 'hex').digest('hex')).toBe(CALL_TX_SHA256);
  });

  it('a stateful call refuses a changePubKey of another address', async () => {
    const { method, funder, funderAddress, provider } = await setup();
    const contract = new RunarContract(COUNTER, [0n]);
    await contract.deploy(provider, method, { satoshis: 1_000 });
    await expect(contract.call('add', [], provider, method, {
      fundingSigner: funder, changeAddress: funderAddress, changePubKey: await method.getPublicKey(),
    })).rejects.toThrow(/changeAddress/);
    expect(provider.getBroadcastedTxs()).toHaveLength(1);
  });

  it('terminalOutputs needs no changeAddress: there is no change and no lookup', async () => {
    const { method, funder, provider, asked } = await setup();
    const contract = RunarContract.fromUtxo(TRIVIAL, { txid: 'c3'.repeat(32), outputIndex: 0, satoshis: 1_000, script: '51' });
    contract.connect(provider, method);
    await contract.prepareCall('spend', [], { fundingSigner: funder, terminalOutputs: [{ scriptHex: '51', satoshis: 900 }] });
    expect(asked).toEqual([]);
  });
});
