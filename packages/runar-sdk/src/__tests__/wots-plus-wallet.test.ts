/**
 * The SDK's WOTS+ hybrid wallet helper (src/wots-plus-wallet.ts), from key to
 * accepted spend. Oracles are independent of the helper:
 * - key derivation against the RFC reference implementation's xmss-leaf-7
 *   vector (same seeds, leaf index 7);
 * - spends through MockProvider, which runs @bsv/sdk's Spend, so the
 *   compiled verifyWOTSPlus script (graded against the reference vectors)
 *   decides; "accepted" means the script ran and returned true.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { buildP2PKHScript } from '../script-utils.js';
import type { Signer } from '../signers/signer.js';
import {
  wotsPlusWalletKey,
  wotsPlusWalletContract,
  spendWotsPlusWallet,
} from '../wots-plus-wallet.js';

const KEY = '0000000000000000000000000000000000000000000000000000000000000009';
const SK = '42'.repeat(32);
const PS = '13'.repeat(32);

interface V { name: string; skSeed: string; pubSeed: string; otsAddr: string; ltreeAddr: string; leaf: string }
const vectors: V[] = JSON.parse(readFileSync(
  new URL('../../../../tests/vectors/wots-rfc8391/xmss-reference-vectors.json', import.meta.url), 'utf8'));
const hash160 = (hex: string): string =>
  createHash('ripemd160').update(createHash('sha256').update(Buffer.from(hex, 'hex')).digest()).digest('hex');

async function funded(signer: Signer) {
  const provider = new MockProvider('testnet');
  const address = await signer.getAddress();
  provider.addUtxo(address, {
    txid: '22'.repeat(32), outputIndex: 0, satoshis: 1_000_000, script: buildP2PKHScript(await signer.getPublicKey()),
  });
  return provider;
}

async function deployed(index: number, signer: Signer = new LocalSigner(KEY)) {
  const provider = await funded(signer);
  const key = wotsPlusWalletKey({ skSeed: SK, pubSeed: PS, index });
  const contract = wotsPlusWalletContract(hash160(await signer.getPublicKey()), key);
  contract.connect(provider, signer);
  await contract.deploy(provider, signer, { satoshis: 50_000 });
  return { contract, key, signer, provider };
}

describe('WOTS+ wallet helper', () => {
  it('derives the reference XMSS leaf key for a leaf index', () => {
    const v = vectors.find((x) => x.name.startsWith('xmss-leaf-7'))!;
    const key = wotsPlusWalletKey({ skSeed: v.skSeed, pubSeed: v.pubSeed, index: 7 });
    expect(key.publicKey).toBe(v.pubSeed + v.otsAddr.slice(0, 40) + v.ltreeAddr.slice(0, 40) + v.leaf);
    expect(key.publicKeyHash).toBe(createHash('sha256').update(Buffer.from(key.publicKey, 'hex')).digest('hex'));
  });

  it('spends a deployed wallet output: the compiled verifier accepts it', async () => {
    const { contract, key, signer } = await deployed(3);
    const res = await spendWotsPlusWallet(contract, key, signer);
    expect(res.txid).toMatch(/^[0-9a-f]{64}$/);
  });

  it('a key whose hash the output does not commit to is rejected on-chain', async () => {
    const { contract, signer } = await deployed(3);
    const other = wotsPlusWalletKey({ skSeed: SK, pubSeed: PS, index: 4 });
    await expect(spendWotsPlusWallet(contract, other, signer)).rejects.toThrow(/refusing to broadcast invalid transaction/);
  });

  it('refuses an ECDSA signature that is not SIGHASH_ALL|FORKID before broadcasting', async () => {
    const real = new LocalSigner(KEY);
    const wrongScope: Signer = {
      getPublicKey: () => real.getPublicKey(),
      getAddress: () => real.getAddress(),
      sign: (tx, i, sub, sats) => real.sign(tx, i, sub, sats, 0xc3),
    };
    const { contract, key } = await deployed(5, wrongScope);
    await expect(spendWotsPlusWallet(contract, key, wrongScope)).rejects.toThrow(/SIGHASH_ALL\|FORKID/);
  });

  it('rejects invalid key parameters', () => {
    expect(() => wotsPlusWalletKey({ skSeed: SK.slice(2), pubSeed: PS, index: 0 })).toThrow(/32 bytes/);
    expect(() => wotsPlusWalletKey({ skSeed: SK, pubSeed: PS, index: -1 })).toThrow(/index/);
    expect(() => wotsPlusWalletContract('00'.repeat(19), wotsPlusWalletKey({ skSeed: SK, pubSeed: PS, index: 0 })))
      .toThrow(/20 bytes/);
  });
});
