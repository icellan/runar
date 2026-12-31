/**
 * F-0071: a terminal call with `terminalOutputs` has no change output, so every
 * satoshi the outputs do not take is miner fee. The SDK refuses a fee above
 * max(50_000, 10 x estimate) unless the caller sets `allowHighFee`. All seven
 * SDKs use the same rule; the numbers below appear in the test of each tier.
 */
import { describe, it, expect } from 'vitest';
import { RunarContract } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { buildP2PKHScript } from '../script-utils.js';
import type { RunarArtifact } from 'runar-ir-schema';
import type { CallOptions, UTXO } from '../types.js';

const ARTIFACT: RunarArtifact = {
  version: 'runar-v0.1.0',
  compilerVersion: '0.1.0',
  contractName: 'Escrow',
  asm: '',
  buildTimestamp: '2026-03-02T00:00:00.000Z',
  script: '51', // OP_TRUE
  abi: { constructor: { params: [] }, methods: [{ name: 'settle', params: [], isPublic: true }] },
};
const PAYOUT = '76a914' + 'bb'.repeat(20) + '88ac';
/** One 60,000-byte output: 60,062 bytes in total, so 6,007 sats at 100 sat/KB. */
const BIG = '6a' + '00'.repeat(59_999);

async function prepare(contractSats: number, out: { scriptHex: string; satoshis: number }, extra: CallOptions = {}, feeRate?: number) {
  const signer = new LocalSigner('00'.repeat(31) + '03');
  const provider = new MockProvider('testnet');
  if (feeRate !== undefined) provider.setFeeRate(feeRate);
  const contract = RunarContract.fromUtxo(ARTIFACT, {
    txid: 'd0'.repeat(32), outputIndex: 0, satoshis: contractSats, script: '51',
  });
  contract.connect(provider, signer);
  return contract.prepareCall('settle', [], { terminalOutputs: [out], ...extra });
}

async function feeCoin(satoshis: number): Promise<UTXO> {
  const pub = await new LocalSigner('00'.repeat(31) + '03').getPublicKey();
  return { txid: 'fe'.repeat(32), outputIndex: 0, satoshis, script: buildP2PKHScript(pub) };
}

describe('F-0071: terminalOutputs fee bound', () => {
  it('accepts 50,000 sats on a small tx and refuses 50,001', async () => {
    await expect(prepare(51_000, { scriptHex: PAYOUT, satoshis: 1_000 })).resolves.toBeDefined();
    await expect(prepare(51_001, { scriptHex: PAYOUT, satoshis: 1_000 })).rejects.toThrow(/50001 sats.*allowHighFee/s);
  });

  it('counts the surplus of a feeUtxo', async () => {
    const out = { scriptHex: PAYOUT, satoshis: 50_000 };
    await expect(prepare(50_000, out, { feeUtxo: await feeCoin(50_000) })).resolves.toBeDefined();
    await expect(prepare(50_000, out, { feeUtxo: await feeCoin(50_001) })).rejects.toThrow(/allowHighFee/);
  });

  it('allows 10 times the estimate on a large tx, not more', async () => {
    await expect(prepare(60_071, { scriptHex: BIG, satoshis: 1 })).resolves.toBeDefined();
    await expect(prepare(60_072, { scriptHex: BIG, satoshis: 1 })).rejects.toThrow(/allowHighFee/);
  });

  it('follows a higher provider fee rate, and does not go below 100 sat/KB for a lower one', async () => {
    // 60,062 bytes at 500 sat/KB: 30,031 sats.
    await expect(prepare(300_311, { scriptHex: BIG, satoshis: 1 }, {}, 500)).resolves.toBeDefined();
    await expect(prepare(300_312, { scriptHex: BIG, satoshis: 1 }, {}, 500)).rejects.toThrow(/allowHighFee/);
    for (const rate of [0, 1]) {
      await expect(prepare(60_071, { scriptHex: BIG, satoshis: 1 }, {}, rate)).resolves.toBeDefined();
      await expect(prepare(60_072, { scriptHex: BIG, satoshis: 1 }, {}, rate)).rejects.toThrow(/allowHighFee/);
    }
  });

  it('allowHighFee accepts any fee', async () => {
    await expect(prepare(5_000_000, { scriptHex: PAYOUT, satoshis: 1_000 }, { allowHighFee: true })).resolves.toBeDefined();
  });

  it('leaves dust-sized and zero-fee calls alone', async () => {
    await expect(prepare(1, { scriptHex: PAYOUT, satoshis: 1 })).resolves.toBeDefined();
    await expect(prepare(1, { scriptHex: PAYOUT, satoshis: 1 }, { feeUtxo: await feeCoin(20) })).resolves.toBeDefined();
  });

  it('refuses a fee it cannot compute', async () => {
    const coin = { ...(await feeCoin(1)), satoshis: undefined as unknown as number };
    await expect(prepare(1_000, { scriptHex: PAYOUT, satoshis: 1_000 }, { feeUtxo: coin })).rejects.toThrow(/allowHighFee/);
  });
});
