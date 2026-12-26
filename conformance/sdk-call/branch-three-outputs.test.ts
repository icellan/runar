/**
 * F-0251: the sdk-output vector `branch-three-outputs` spends on the real
 * engine. Its `else` arm emits three outputs, the shape whose joining
 * temporaries ANF lowering used to name twice.
 *
 * Proves: the pinned locking script is the one the TS SDK deploys; @bsv/sdk
 * Spend (through MockProvider's broadcast validation) accepts the outputs each
 * arm declares, and refuses the call when one of them is changed, dropped or
 * taken from the other arm.
 * Does not prove: that every compiler emits this script
 * (negatives/f0251-source-and-ir-routes-agree-parity.test.ts), nor acceptance
 * by a node.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { RunarContract } from '../../packages/runar-sdk/src/contract.js';
import { MockProvider } from '../../packages/runar-sdk/src/providers/mock.js';
import { LocalSigner } from '../../packages/runar-sdk/src/signers/local.js';
import { buildP2PKHScript } from '../../packages/runar-sdk/src/script-utils.js';

const DIR = join(__dirname, '../sdk-output/tests/branch-three-outputs');
const { artifact } = JSON.parse(readFileSync(join(DIR, 'input.json'), 'utf8'));
const pinned = readFileSync(join(DIR, 'expected-locking.hex'), 'utf8').trim();

const DATA = '006a0301e240';
type Out = { satoshis: number; state: { n: bigint } };
type Data = { satoshis: number; script: string };
const THEN = { outputs: [{ satoshis: 1000, state: { n: 9n } }], dataOutputs: [{ satoshis: 0, script: DATA }] };
const ELSE = {
  outputs: [{ satoshis: 2000, state: { n: 12n } }, { satoshis: 3000, state: { n: 13n } }],
  dataOutputs: [{ satoshis: 1, script: DATA }],
};

async function spend(c: boolean, opts: { outputs: Out[]; dataOutputs: Data[] }): Promise<number> {
  const signer = new LocalSigner('00'.repeat(31) + '01');
  const provider = new MockProvider('testnet');
  const utxo = { txid: '11'.repeat(32), outputIndex: 0, satoshis: 10_000, script: pinned };
  provider.addContractUtxo('primary', utxo);
  provider.addUtxo(await signer.getAddress(), {
    txid: '22'.repeat(32), outputIndex: 0, satoshis: 100_000, script: buildP2PKHScript(await signer.getPublicKey()),
  });
  const contract = RunarContract.fromUtxo(artifact, utxo);
  contract.connect(provider, signer);
  await contract.call('go', [c, DATA], opts);
  return provider.getValidationStats().validated;
}

describe('F-0251 sdk-output vector: an arm with three outputs', () => {
  it('is the script the TS SDK deploys for n = 7', () => {
    expect(new RunarContract(artifact, [7n]).getLockingScript()).toBe(pinned);
  });

  it('Spend accepts the outputs each arm declares', async () => {
    expect(await spend(true, THEN)).toBe(2);
    expect(await spend(false, ELSE)).toBe(2);
  });

  const [first, second] = ELSE.outputs as [Out, Out];
  const forged: Array<[string, boolean, { outputs: Out[]; dataOutputs: Data[] }]> = [
    ['a changed state', false, { ...ELSE, outputs: [first, { ...second, state: { n: 14n } }] }],
    ['a changed amount', false, { ...ELSE, outputs: [first, { ...second, satoshis: 2999 }] }],
    ['swapped outputs', false, { ...ELSE, outputs: [second, first] }],
    ['a dropped state output', false, { ...ELSE, outputs: [first] }],
    ['a dropped data output', false, { ...ELSE, dataOutputs: [] }],
    ['the other arm\'s outputs', false, THEN],
    ['the other arm\'s outputs (then)', true, ELSE],
  ];
  for (const [what, c, opts] of forged) {
    it(`Spend refuses ${what}`, async () => {
      await expect(spend(c, opts)).rejects.toThrow(/Script evaluation error|OP_[A-Z0-9]*VERIFY/);
    });
  }
});
