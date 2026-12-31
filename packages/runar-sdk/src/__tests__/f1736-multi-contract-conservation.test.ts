/**
 * F-1736: `assembleMultiContractCall` knows the satoshis of every input and of
 * every output, but copied the outputs into the transaction without comparing
 * the two. A mistyped output amount was signed and returned.
 *
 * Proves: outputs that add up to more than the inputs are refused before any
 * signature is made, with `dryRun` on or off, and outputs equal to the inputs
 * are accepted. An amount that would make the comparison meaningless (NaN,
 * negative, fraction) is refused too; for an output @bsv/sdk already did that.
 *
 * Does not prove: anything about a fee that is too LARGE (outputs far below
 * the inputs are still accepted), or about `buildContractUnlock`, which gets a
 * wallet-built transaction and does not know what its other inputs hold.
 */
import { describe, it, expect } from 'vitest';
import type { RunarArtifact } from 'runar-ir-schema';
import { RunarContract } from '../contract.js';
import { assembleMultiContractCall } from '../multi-contract.js';
import { LocalSigner } from '../signers/local.js';

const ARTIFACT = {
  version: 'runar-v0.1.0',
  compilerVersion: '0.0.0',
  contractName: 'Plain',
  abi: {
    constructor: { params: [] },
    methods: [{ name: 'spend', params: [{ name: 'sig', type: 'Sig' }], isPublic: true }],
  },
  script: '7551', // OP_DROP OP_1
  asm: 'OP_DROP OP_1',
  stateFields: [],
  constructorSlots: [],
  parentClass: 'SmartContract',
  buildTimestamp: '2024-01-01T00:00:00.000Z',
} as unknown as RunarArtifact;

function setup(sats: number[] = [1000, 2000]) {
  const real = new LocalSigner('00'.repeat(31) + '03');
  let signed = 0;
  const signer = {
    getPublicKey: () => real.getPublicKey(),
    getAddress: () => real.getAddress(),
    sign: (...a: Parameters<typeof real.sign>) => {
      signed++;
      return real.sign(...a);
    },
  };
  const inputs = sats.map((satoshis, i) => ({
    contract: new RunarContract(ARTIFACT, []),
    method: 'spend',
    args: [null],
    utxo: { txid: `${i + 1}${i + 1}`.repeat(32), outputIndex: 0, satoshis, script: '7551' },
    signer,
  }));
  return { inputs, signedCount: () => signed };
}

const out = (...sats: number[]) => sats.map((satoshis) => ({ satoshis, script: '51' }));

describe('F-1736: assembleMultiContractCall checks the satoshis it is given', () => {
  it('accepts outputs equal to the inputs (control)', async () => {
    const { inputs, signedCount } = setup();
    const { tx } = await assembleMultiContractCall(inputs, out(1500, 1500));
    expect(tx.outputs).toHaveLength(2);
    expect(signedCount()).toBe(2);
  });

  for (const dryRun of [true, false]) {
    it(`refuses outputs one satoshi above the inputs before signing (dryRun: ${dryRun})`, async () => {
      const { inputs, signedCount } = setup();
      await expect(assembleMultiContractCall(inputs, out(1500, 1501), { dryRun })).rejects.toThrow(
        /outputs total 3001 satoshis but the inputs hold 3000/,
      );
      expect(signedCount()).toBe(0);
    });
  }

  for (const [label, bad] of [
    ['NaN', Number.NaN],
    ['a negative amount', -1],
    ['a fraction', 0.5],
    ['an unsafe integer', 2 ** 53],
  ] as const) {
    it(`refuses ${label} as an output amount`, async () => {
      const { inputs, signedCount } = setup();
      await expect(assembleMultiContractCall(inputs, out(100, bad))).rejects.toThrow(/satoshis/);
      expect(signedCount()).toBe(0);
    });
  }

  it('refuses an input whose satoshis are not a whole number', async () => {
    const { inputs, signedCount } = setup([1000, Number.NaN]);
    await expect(assembleMultiContractCall(inputs, out(100))).rejects.toThrow(/outputs total 100 satoshis but the inputs hold NaN/);
    expect(signedCount()).toBe(0);
  });
});
