// F-1693: the private keys of ALICE and the other test keys are public, and
// nothing stopped a mainnet deploy that one of them pays for.
import { describe, expect, it } from 'vitest';
import { TEST_KEYS } from 'runar-testing';
import { LocalSigner, MockProvider, RunarContract, buildP2PKHScript, pubkeyToPKH } from '../index.js';

async function deploy(
  key: string, network: 'mainnet' | 'testnet', changeAddress?: string, addressNetwork: 'mainnet' | 'testnet' = 'mainnet',
) {
  const signer = new LocalSigner(key, { network: addressNetwork });
  const address = await signer.getAddress();
  const provider = new MockProvider(network);
  provider.addUtxo(address, {
    txid: 'ab'.repeat(32), outputIndex: 0, satoshis: 100_000, script: buildP2PKHScript(address),
  });
  const artifact = {
    version: 'runar-v1.0.0-rc.1', compilerVersion: '1.0.0-rc.1', contractName: 'Always',
    abi: { constructor: { params: [] }, methods: [] }, script: '51', asm: 'OP_1', buildTimestamp: '',
  };
  return new RunarContract(artifact, []).deploy(provider, signer, { satoshis: 1000, changeAddress });
}

const ORDINARY = '0123456789abcdef'.repeat(4);

describe('F-1693: published test keys on mainnet', () => {
  const keys = [...TEST_KEYS.map((k) => k.privKey), 'c3'.repeat(32)]; // c3...: Go's Charlie

  it('has every test key', () => expect(TEST_KEYS).toHaveLength(10));

  it.each(keys)('refuses to fund a mainnet deploy from %s', async (key) => {
    await expect(deploy(key, 'mainnet')).rejects.toThrow(/Always\.deploy: the funding address .* test key/);
    await deploy(key, 'testnet');
  });

  it('deploys on mainnet with an ordinary key', () => deploy(ORDINARY, 'mainnet'));

  it.each(keys)('refuses %s in its testnet address form too', async (key) => {
    await expect(deploy(key, 'mainnet', undefined, 'testnet')).rejects.toThrow(/the funding address m.* test key|the funding address n.* test key/);
  });

  it.each(keys)('refuses to send mainnet change to %s', async (key) => {
    const signer = new LocalSigner(key);
    const pubKey = await signer.getPublicKey();
    const forms = [
      await signer.getAddress(),
      await new LocalSigner(key, { network: 'testnet' }).getAddress(),
      pubKey,
      pubkeyToPKH(pubKey).toUpperCase(),
    ];
    for (const form of forms) {
      await expect(deploy(ORDINARY, 'mainnet', form)).rejects.toThrow(/Always\.deploy: the change address .* test key/);
      await deploy(ORDINARY, 'testnet', form);
    }
  });

  it.each(['', 'main'])('refuses when the provider reports network %j', async (network) => {
    await expect(deploy(keys[0]!, network as never)).rejects.toThrow(/test key/);
    await deploy(ORDINARY, network as never);
  });
});
