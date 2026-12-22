/**
 * F-1345 (CL-DOC-113): a terminal stateful method (ABI `isTerminal: true`)
 * called WITHOUT `terminalOutputs` must not re-create the contract.
 *
 * Before the fix, `nft.call('burn', [null])` put the unchanged contract script
 * and its whole value back at output 0, reported success and kept tracking the
 * UTXO: the token was not burned. Now no continuation is built and the contract
 * value is returned to the caller as change.
 *
 * Proves: the built and broadcast transactions, on a MockProvider that runs
 * every input's script; that options describing a continuation are refused;
 * that a method without the flag keeps its continuation; and that the bytes
 * equal the shared vector every SDK tier replays (conformance/sdk-call/terminal-call.json).
 *
 * Does not prove: acceptance by a node.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { compile } from 'runar-compiler';
import type { RunarArtifact } from 'runar-ir-schema';
import { RunarContract, MockProvider, LocalSigner, buildP2PKHScript } from '../index.js';
import type { CallOptions } from '../index.js';

const root = resolve(__dirname, '../../../..');
const NFT = 'examples/ts/token-nft/NFTExample.runar.ts';
const AUCTION = 'examples/ts/auction/Auction.runar.ts';

function artifactOf(p: string): RunarArtifact {
  const r = compile(readFileSync(resolve(root, p), 'utf8'), { fileName: p });
  if (!r.artifact) throw new Error(JSON.stringify(r.diagnostics));
  return r.artifact as RunarArtifact;
}

async function deployed(which: 'burn' | 'close', satoshis = 5000, artifact?: RunarArtifact) {
  const provider = new MockProvider('testnet');
  const signer = new LocalSigner('11'.repeat(32));
  const address = await signer.getAddress();
  const pk = await signer.getPublicKey();
  provider.addUtxo(address, {
    txid: '11'.repeat(32), outputIndex: 0, satoshis: 200_000, script: buildP2PKHScript(address),
  });
  const contract = which === 'burn'
    ? new RunarContract(artifact ?? artifactOf(NFT), [pk, 'aa', 'bb'])
    : new RunarContract(artifact ?? artifactOf(AUCTION), [pk, pk, 0n, 800_000n]);
  await contract.deploy(provider, signer, { satoshis });
  return { provider, signer, address, contract, base: which === 'close' ? { locktime: 800_000 } : {} };
}

function unfund(provider: MockProvider): void {
  (provider as unknown as { getUtxos: () => Promise<unknown[]> }).getUtxos = async () => [];
}

describe('F-1345: terminal call without terminalOutputs', () => {
  for (const which of ['burn', 'close'] as const) {
    it(`${which}: spends the contract to a single change output`, async () => {
      const { provider, signer, address, contract, base } = await deployed(which);
      const { tx, continuations } = await contract.call(which, [null], provider, signer, base);
      expect(tx.outputs.map((o) => o.script)).toEqual([buildP2PKHScript(address)]);
      expect(continuations).toEqual([]);
      expect(contract.getUtxo()).toBeNull();
    });
  }

  it('returns the contract value when the wallet has nothing to add', async () => {
    const { provider, signer, address, contract } = await deployed('burn');
    unfund(provider);
    const { tx } = await contract.call('burn', [null], provider, signer);
    expect(tx.inputs).toHaveLength(1);
    expect(tx.outputs.map((o) => o.script)).toEqual([buildP2PKHScript(address)]);
    const fee = 5000 - tx.outputs[0]!.satoshis;
    expect(fee).toBeGreaterThan(0);
    expect(fee).toBeLessThan(1000);
  });

  it('refuses, before broadcast, when the value cannot pay the fee', async () => {
    const { provider, signer, contract } = await deployed('burn', 1);
    unfund(provider);
    const sent = provider.getBroadcastedTxs().length;
    await expect(contract.call('burn', [null], provider, signer)).rejects.toThrow(/insufficient funds/);
    expect(provider.getBroadcastedTxs()).toHaveLength(sent);
    expect(contract.getUtxo()).not.toBeNull();
  });

  // A transaction without the change output is 34 bytes smaller, so for these
  // values from 338 to 341 the fee check alone accepts a transaction with no outputs.
  for (const satoshis of [337, 338, 339, 340, 341, 342]) {
    const refuse = satoshis < 342;
    it(`fee boundary, ${satoshis} sats: ${refuse ? 'refused by prepareCall and call' : 'one change output'}`, async () => {
      const v = JSON.parse(readFileSync(resolve(root, 'conformance/sdk-call/terminal-call.json'), 'utf8'));
      const signer = new LocalSigner(v.privKeyHex);
      const provider = new MockProvider('testnet');
      const utxo = { ...v.contractUtxo, satoshis };
      provider.addContractUtxo('x', utxo);
      const contract = RunarContract.fromUtxo(v.artifact, utxo);
      contract.connect(provider, signer);
      if (refuse) {
        await expect(contract.prepareCall(v.method, [null])).rejects.toThrow(/insufficient funds/);
        await expect(contract.call(v.method, [null])).rejects.toThrow(/insufficient funds/);
        expect(provider.getBroadcastedTxs()).toEqual([]);
        expect(contract.getUtxo()).toMatchObject(utxo);
      } else {
        const { tx } = await contract.call(v.method, [null]);
        expect(tx.outputs).toEqual([{ satoshis: 1, script: buildP2PKHScript(await signer.getAddress()) }]);
        expect(contract.getUtxo()).toBeNull();
      }
    });
  }

  const refused: Array<[string, (c: RunarContract) => CallOptions]> = [
    ['outputs', (c) => ({ outputs: [{ satoshis: 1, state: { ...c.state } }] })],
    ['newState', (c) => ({ newState: { ...c.state } })],
    ['satoshis', () => ({ satoshis: 7000 })],
  ];
  for (const [name, make] of refused) {
    it(`refuses CallOptions.${name}, with and without terminalOutputs`, async () => {
      const { provider, signer, address, contract } = await deployed('burn');
      const sent = provider.getBroadcastedTxs().length;
      const re = new RegExp(`'burn' is terminal.*CallOptions\\.${name}`);
      const opts = make(contract);
      await expect(contract.call('burn', [null], provider, signer, opts)).rejects.toThrow(re);
      await expect(contract.call('burn', [null], provider, signer, {
        ...opts, terminalOutputs: [{ scriptHex: buildP2PKHScript(address), satoshis: 4500 }],
      })).rejects.toThrow(re);
      expect(provider.getBroadcastedTxs()).toHaveLength(sent);
    });
  }

  it('control: without the isTerminal flag the continuation is still built', async () => {
    const artifact = structuredClone(artifactOf(NFT));
    delete artifact.abi.methods.find((m) => m.name === 'burn')!.isTerminal;
    const { provider, signer, contract } = await deployed('burn', 5000, artifact);
    const lock = contract.getLockingScript();
    const { tx } = await contract.call('burn', [null], provider, signer);
    expect(tx.outputs[0]).toMatchObject({ satoshis: 5000, script: lock });
    expect(contract.getUtxo()).not.toBeNull();
  });

  for (const which of ['funded', 'unfunded'] as const) {
    it(`matches the shared cross-SDK vector: ${which}`, async () => {
      const v = JSON.parse(readFileSync(resolve(root, 'conformance/sdk-call/terminal-call.json'), 'utf8'));
      const signer = new LocalSigner(v.privKeyHex);
      const provider = new MockProvider('testnet');
      provider.addContractUtxo('x', v.contractUtxo);
      if (which === 'funded') provider.addUtxo(await signer.getAddress(), v.fundingUtxo);
      const contract = RunarContract.fromUtxo(v.artifact, v.contractUtxo);
      contract.connect(provider, signer);
      const prepared = await contract.prepareCall(v.method, [null]);
      const preparedTxHex = prepared.tx.toHex();
      await contract.call(v.method, [null]);
      expect({ preparedTxHex, sighash: prepared.sighash, broadcastTxHex: provider.getBroadcastedTxs()[0] })
        .toEqual(v[which]);
      expect(contract.getUtxo()).toBeNull();
    });
  }
});
