/**
 * F-0460 — a fee rate that is not a finite non-negative number is refused.
 *
 * With NaN, `selectUtxos` took every UTXO and the change test `change > 0` was
 * false, so the surplus became miner fee. A negative rate built a tx that
 * spends more than its inputs, and the same value switched off MockProvider's
 * fee floor, which was also the only conservation check when it was on.
 *
 * Proves: the fee helpers, both tx builders, `deploy()`, a stateless call and
 * a stateful call refuse NaN / Infinity / negative rates before broadcasting;
 * MockProvider refuses them in `setFeeRate` and rejects an overspend even if
 * its rate is bad; 0 and fractional rates still work.
 * Does not prove: the other six SDKs, or that a finite rate is a sensible one.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Transaction, UnlockingScript, LockingScript } from '@bsv/sdk';
import { RunarContract } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { buildDeployTransaction, estimateDeployFee, selectUtxos } from '../deployment.js';
import { buildCallTransaction, estimateCallFee } from '../calling.js';
import type { UTXO } from '../types.js';

const BAD_RATES = [NaN, Infinity, -100];
const utxo: UTXO = { txid: 'aa'.repeat(32), outputIndex: 0, satoshis: 100_000, script: '51' };

const here = dirname(fileURLToPath(import.meta.url));
const vector = JSON.parse(
  readFileSync(join(here, '..', '..', '..', '..', 'conformance', 'sdk-call', 'stateful-merge-prepared.json'), 'utf8'),
) as { artifact: unknown; privKeyHex: string; contractUtxo: UTXO; fundingUtxo: UTXO };

const stateless = {
  version: 'runar-v0.1.0',
  contractName: 'Anyone',
  abi: { constructor: { params: [] }, methods: [{ name: 'spend', params: [], isPublic: true }] },
  script: '51',
};

/** A custom provider can report any number; MockProvider's setter is bypassed. */
class BadRateProvider extends MockProvider {
  constructor(private readonly rate: number) {
    super('testnet');
  }
  override async getFeeRate(): Promise<number> {
    return this.rate;
  }
}

async function setup(rate: number) {
  const signer = new LocalSigner(vector.privKeyHex);
  const provider = new BadRateProvider(rate);
  const address = await signer.getAddress();
  provider.addUtxo(address, vector.fundingUtxo);
  return { signer, provider };
}

describe('F-0460: invalid fee rate', () => {
  for (const rate of BAD_RATES) {
    describe(`rate ${rate}`, () => {
      it('is refused by the fee helpers and builders', () => {
        expect(() => estimateDeployFee(1, 1, rate)).toThrow(/fee rate/);
        expect(() => estimateCallFee(1, 1, 1, rate)).toThrow(/fee rate/);
        expect(() => selectUtxos([], 1000, 1, rate)).toThrow(/fee rate/);
        expect(() => buildDeployTransaction('51', [utxo], 1000, 'a', '51', rate)).toThrow(/fee rate/);
        expect(() => buildCallTransaction(utxo, '51', undefined, undefined, 'a', '51', undefined, rate))
          .toThrow(/fee rate/);
      });

      it('is refused by MockProvider.setFeeRate', () => {
        expect(() => new MockProvider().setFeeRate(rate)).toThrow(/fee rate/);
      });

      it('stops deploy() before broadcast', async () => {
        const { signer, provider } = await setup(rate);
        const c = new RunarContract(stateless as never, []);
        await expect(c.deploy(provider, signer, { satoshis: 1000 })).rejects.toThrow(/fee rate/);
        expect(provider.getBroadcastedTxs()).toEqual([]);
      });

      it('stops a stateless call before broadcast', async () => {
        const { signer, provider } = await setup(rate);
        provider.addContractUtxo('51', utxo);
        const c = RunarContract.fromUtxo(stateless as never, utxo);
        await expect(c.call('spend', [], provider, signer)).rejects.toThrow(/fee rate/);
        expect(provider.getBroadcastedTxs()).toEqual([]);
      });

      it('stops a stateful call before broadcast', async () => {
        const { signer, provider } = await setup(rate);
        provider.addContractUtxo(vector.contractUtxo.script, vector.contractUtxo);
        const c = RunarContract.fromUtxo(vector.artifact as never, vector.contractUtxo);
        await expect(c.call('increment', [null], provider, signer, { newState: { count: 1n } }))
          .rejects.toThrow(/fee rate/);
        expect(provider.getBroadcastedTxs()).toEqual([]);
      });
    });
  }

  it('MockProvider rejects an overspend even when its rate is bad', async () => {
    for (const rate of [NaN, -1_000_000]) {
      const provider = new MockProvider();
      // Bypass the setter: the conservation check must not depend on it.
      (provider as unknown as { feeRate: number }).feeRate = rate;
      provider.addContractUtxo('k', utxo);
      const tx = new Transaction();
      tx.addInput({ sourceTXID: utxo.txid, sourceOutputIndex: 0, unlockingScript: new UnlockingScript(), sequence: 0xffffffff });
      tx.addOutput({ satoshis: utxo.satoshis + 20, lockingScript: LockingScript.fromHex('51') });
      await expect(provider.broadcast(tx)).rejects.toThrow(/exceed known inputs/);
    }
  });

  it('accepts a zero and a fractional rate', () => {
    expect(estimateDeployFee(1, 1, 0)).toBe(0);
    expect(estimateDeployFee(1, 1, 0.5)).toBe(1);
    expect(() => new MockProvider().setFeeRate(0)).not.toThrow();
  });
});
