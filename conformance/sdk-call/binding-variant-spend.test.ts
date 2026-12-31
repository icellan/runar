/**
 * F-0901: the SDKs build the spend of an `@bindingVariant all` method with
 * nVersion 2.
 *
 * Proves: `binding-variant-spend.json` is what the TS SDK derives today; the
 * recorded txs have the version the variant needs; @bsv/sdk Spend accepts every
 * input, and refuses the `all` spends built with nVersion 1, which is what the
 * SDK builds for an artifact without the field; a multi-contract tx has version
 * 2 as soon as one input needs it, and an unlock for a tx of version 1 is refused;
 * the multi-contract assembler builds the recorded tx of every stateless case.
 * Does not prove: that the other six SDKs reproduce the vector (each has its
 * own replay test), nor acceptance by a node.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { LockingScript, Transaction } from '@bsv/sdk';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { RunarContract } from '../../packages/runar-sdk/src/contract.js';
import { assembleMultiContractCall, buildContractUnlock } from '../../packages/runar-sdk/src/multi-contract.js';
import { MockProvider } from '../../packages/runar-sdk/src/providers/mock.js';
import { LocalSigner } from '../../packages/runar-sdk/src/signers/local.js';
import { NullFailSpend } from '../../packages/runar-sdk/src/nullfail-spend.js';
import { BINDING_VARIANT_VECTOR_PATH, buildBindingVariantVector } from './generate-binding-variant-spend.js';

interface U { txid: string; outputIndex: number; satoshis: number; script: string }
interface Case {
  contract: string; method: string; args: (number | null)[]; version: number; funded: boolean;
  terminalOutputs?: { scriptHex: string; satoshis: number }[]; broadcastTxHex: string;
}
const vector: {
  privKeyHex: string; fundingUtxo: U; cases: Record<string, Case>;
  contracts: Record<string, { artifact: { abi: { methods: { name: string; bindingVariant?: string }[] } }; contractUtxo: U }>;
} = JSON.parse(readFileSync(BINDING_VARIANT_VECTOR_PATH, 'utf8'));

function spendInput(tx: Transaction, prevouts: U[], i: number): boolean {
  const input = tx.inputs[i]!;
  const spend = new NullFailSpend({
    sourceTXID: input.sourceTXID!,
    sourceOutputIndex: input.sourceOutputIndex,
    sourceSatoshis: prevouts[i]!.satoshis,
    lockingScript: LockingScript.fromHex(prevouts[i]!.script),
    transactionVersion: tx.version,
    otherInputs: tx.inputs.flatMap((inp, idx) => (idx === i ? [] : [{
      inputIndex: idx, sourceOutputIndex: inp.sourceOutputIndex, sourceTXID: inp.sourceTXID!, sequence: inp.sequence,
      unlockingScript: undefined as never, sourceSatoshis: prevouts[idx]!.satoshis,
      lockingScript: LockingScript.fromHex(prevouts[idx]!.script),
    }])),
    outputs: tx.outputs.map((o) => ({ lockingScript: o.lockingScript, satoshis: o.satoshis })),
    unlockingScript: input.unlockingScript!,
    inputIndex: i, inputSequence: input.sequence!, lockTime: tx.lockTime,
  });
  try {
    return spend.validate();
  } catch (e) {
    if (e instanceof Error && /^Script evaluation error:/.test(e.message)) return false;
    throw e;
  }
}

const at = (contract: string, txid?: string): U => ({ ...vector.contracts[contract]!.contractUtxo, ...(txid ? { txid } : {}) });
const connected = (contract: string, utxo = at(contract), artifact: unknown = vector.contracts[contract]!.artifact) => {
  const c = RunarContract.fromUtxo(artifact as never, utxo);
  const provider = new MockProvider('testnet');
  provider.addContractUtxo(utxo.script, utxo);
  c.connect(provider, new LocalSigner(vector.privKeyHex));
  return c;
};

describe('F-0901: the version of the call transaction', () => {
  it('matches a fresh TS SDK derivation', async () => {
    expect(JSON.parse(JSON.stringify(await buildBindingVariantVector()))).toEqual(vector);
  });

  for (const [name, c] of Object.entries(vector.cases)) {
    it(`${name}: version ${c.version}, and Spend accepts every input`, () => {
      const method = vector.contracts[c.contract]!.artifact.abi.methods.find((m) => m.name === c.method)!;
      expect(method.bindingVariant).toBe(c.version === 2 ? 'all' : undefined);
      const tx = Transaction.fromHex(c.broadcastTxHex);
      expect(tx.version).toBe(c.version);
      const prevouts = c.funded ? [at(c.contract), vector.fundingUtxo] : [at(c.contract)];
      expect(tx.inputs).toHaveLength(prevouts.length);
      for (let i = 0; i < prevouts.length; i++) expect(spendInput(tx, prevouts, i)).toBe(true);
    });
  }

  it('an artifact without the field still gives a version 1 tx, which Spend refuses', async () => {
    const { artifact } = vector.contracts.VariantStateless!;
    const old = structuredClone(artifact);
    for (const m of old.abi.methods) delete m.bindingVariant;
    const { tx } = await connected('VariantStateless', undefined, old)
      .prepareCall('compact', [null], { terminalOutputs: vector.cases.statelessTerminal!.terminalOutputs! });
    expect(tx.version).toBe(1);
    expect(spendInput(tx, [at('VariantStateless')], 0)).toBe(false);
  });

  const second = 'ab'.repeat(32);
  const input = (method: string, txid?: string) => ({
    contract: connected('VariantStateless', at('VariantStateless', txid)), method, args: [null], utxo: at('VariantStateless', txid),
  });

  it('a multi-contract tx has version 2 as soon as one input needs it', async () => {
    const outputs = [{ satoshis: 9_000, script: '51' }];
    const { tx } = await assembleMultiContractCall([input('compact'), input('compact', second)], outputs);
    expect(tx.version).toBe(2);
    const low = await assembleMultiContractCall([input('standard'), input('standard', second)], outputs);
    expect(low.tx.version).toBe(1);
    // `standard` asserts version 1, so its script cannot share a tx with `compact`.
    const mixed = await assembleMultiContractCall([input('standard'), input('compact', second)], outputs, { dryRun: false });
    expect(mixed.tx.version).toBe(2);
    expect(spendInput(mixed.tx, [at('VariantStateless'), at('VariantStateless', second)], 1)).toBe(true);
  });

  // multi-contract.ts is TS-only. The recorded transactions tie its version to
  // the one that all seven SDKs build with call(). In the funded cases the
  // second input is a P2PKH contract that needs only version 1.
  for (const [name, c] of Object.entries(vector.cases).filter(([, v]) => v.contract === 'VariantStateless')) {
    it(`${name}: assembleMultiContractCall builds the recorded tx`, async () => {
      const recorded = Transaction.fromHex(c.broadcastTxHex);
      const signer = new LocalSigner(vector.privKeyHex);
      const inputs = [{ contract: connected(c.contract), method: c.method, args: c.args, utxo: at(c.contract), signer }];
      if (c.funded) {
        const source = readFileSync(new URL('../sdk-multi-contract/P2PKH.runar.ts', import.meta.url), 'utf8');
        const p2pkh = new RunarContract(compile(source, { fileName: 'P2PKH.runar.ts' }).artifact!, [vector.fundingUtxo.script.slice(6, 46)]);
        expect(p2pkh.getLockingScript()).toBe(vector.fundingUtxo.script);
        inputs.push({ contract: p2pkh, method: 'unlock', args: [null, await signer.getPublicKey()] as never, utxo: vector.fundingUtxo, signer });
      }
      const outputs = recorded.outputs.map((o) => ({ satoshis: o.satoshis!, script: o.lockingScript.toHex() }));
      const { txHex } = await assembleMultiContractCall(inputs, outputs);
      expect(txHex).toBe(c.broadcastTxHex);
    });
  }

  it('refuses an unlock for a tx whose version the method cannot be spent with', async () => {
    const rest = vector.cases.statelessTerminal!.broadcastTxHex.slice(8);
    for (const version of ['01000000', '00000000', '00000080', 'ffffffff']) {
      const tx = Transaction.fromHex(version + rest);
      await expect(buildContractUnlock(tx, 0, input('compact'))).rejects.toThrow(/nVersion greater than 1/);
      if (version === '01000000') await buildContractUnlock(tx, 0, input('standard'));
    }
    await buildContractUnlock(Transaction.fromHex(`02000000${rest}`), 0, input('compact'));
  });
});
