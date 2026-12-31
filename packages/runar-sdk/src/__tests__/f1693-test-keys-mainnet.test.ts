// F-1693: the private keys of ALICE and the other test keys are public, and
// nothing stopped a mainnet deploy that one of them pays for.
import { describe, expect, it } from 'vitest';
import { TEST_KEYS } from 'runar-testing';
import { LocalSigner, MockProvider, RunarContract, buildP2PKHScript } from '../index.js';

async function deploy(key: string, network: 'mainnet' | 'testnet') {
  const signer = new LocalSigner(key);
  const address = await signer.getAddress();
  const provider = new MockProvider(network);
  provider.addUtxo(address, {
    txid: 'ab'.repeat(32), outputIndex: 0, satoshis: 100_000, script: buildP2PKHScript(address),
  });
  const artifact = {
    version: 'runar-v1.0.0-rc.1', compilerVersion: '1.0.0-rc.1', contractName: 'Always',
    abi: { constructor: { params: [] }, methods: [] }, script: '51', asm: 'OP_1', buildTimestamp: '',
  };
  return new RunarContract(artifact, []).deploy(provider, signer, { satoshis: 1000 });
}

describe('F-1693: published test keys on mainnet', () => {
  const keys = [...TEST_KEYS.map((k) => k.privKey), 'c3'.repeat(32)]; // c3...: Go's Charlie

  it('has every test key', () => expect(TEST_KEYS).toHaveLength(10));

  it.each(keys)('refuses to fund a mainnet deploy from %s', async (key) => {
    await expect(deploy(key, 'mainnet')).rejects.toThrow(/Always\.deploy: the funding address .* test key/);
    await deploy(key, 'testnet');
  });

  it('deploys on mainnet with an ordinary key', () => deploy('0123456789abcdef'.repeat(4), 'mainnet'));
});
