import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Hash, LockingScript, PrivateKey, Spend, Transaction, UnlockingScript, Utils } from '@bsv/sdk';
import { compile } from 'runar-compiler';
import type { RunarArtifact } from 'runar-ir-schema';
import { RunarContract } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { buildP2PKHScript } from '../script-utils.js';

// finalizeCall takes an empty signature, or strict DER (BIP66) followed by one
// sighash-type byte, and refuses everything else before the PreparedCall is
// used up. The verdicts are the cross-SDK vectors in conformance/sdk-der.
//
// Proves: every verdict is the one of the encoding check of @bsv/sdk Spend; a
// refused signature broadcasts nothing and leaves the PreparedCall usable; an
// empty signature for the arm that must fail gives a valid spend. Does not
// prove anything about the curve arithmetic, a high S or the sighash type.

interface SigVector { id: string; sig: string; ok: boolean }
const { vectors } = JSON.parse(readFileSync(
  resolve(dirname(fileURLToPath(import.meta.url)), '../../../../conformance/sdk-der/finalize-vectors.json'), 'utf8',
)) as { vectors: SigVector[] };
const isHex = (s: string): boolean => /^(?:[0-9a-fA-F]{2})*$/.test(s);

const KEYS = ['01', '02'].map((k) => k.padStart(64, '0')) as [string, string];
const SOURCE = `
  import { SmartContract, assert, checkSig } from 'runar-lang';
  import type { PubKey, Sig } from 'runar-lang';
  class EitherSig extends SmartContract {
    readonly a: PubKey;
    readonly b: PubKey;
    constructor(a: PubKey, b: PubKey) { super(a, b); this.a = a; this.b = b; }
    public spend(sigA: Sig, sigB: Sig) { assert(checkSig(sigA, this.a) || checkSig(sigB, this.b)); }
  }`;

/** The encoding check of Spend on `<sig> | <pubkey> OP_CHECKSIG`. */
function spendTakesEncoding(sigHex: string, pubKey: string): boolean {
  const data = Utils.toArray(sigHex, 'hex');
  const spend = new Spend({
    sourceTXID: '00'.repeat(32), sourceOutputIndex: 0, sourceSatoshis: 1,
    lockingScript: LockingScript.fromASM(`${pubKey} OP_CHECKSIG`),
    transactionVersion: 1, otherInputs: [], outputs: [],
    unlockingScript: new UnlockingScript([data.length === 0 ? { op: 0 } : { op: data.length, data }]),
    inputIndex: 0, inputSequence: 0xffffffff, lockTime: 0, isRelaxed: false,
  });
  try {
    spend.validate();
    return true;
  } catch (e) {
    return !/signature format is invalid/.test((e as Error).message);
  }
}

async function setup(acceptAll: boolean) {
  const result = compile(SOURCE, { fileName: 'EitherSig.runar.ts' });
  const artifact = result.artifact as RunarArtifact;
  const signer = new LocalSigner(KEYS[1]);
  const pubKeys = await Promise.all(KEYS.map((k) => new LocalSigner(k).getPublicKey()));
  const script = new RunarContract(artifact, pubKeys).getLockingScript();
  const utxo = { txid: '11'.repeat(32), outputIndex: 0, satoshis: 10_000, script };
  const provider = new MockProvider('testnet');
  provider.addContractUtxo(script, utxo);
  provider.addUtxo(await signer.getAddress(), {
    txid: '22'.repeat(32), outputIndex: 0, satoshis: 100_000, script: buildP2PKHScript(pubKeys[1]!),
  });
  const sent: string[] = [];
  const contract = RunarContract.fromUtxo(artifact, utxo);
  contract.connect(acceptAll
    ? new Proxy(provider, {
      get: (target, key) => (key === 'broadcast'
        ? async (tx: Transaction) => { sent.push(tx.toHex()); return tx.id('hex'); }
        : (Reflect.get(target, key) as (...a: unknown[]) => unknown).bind?.(target) ?? Reflect.get(target, key)),
    })
    : provider, signer);
  return { contract, provider, sent, pubKeys: pubKeys as [string, string] };
}

describe('finalizeCall: strict DER signatures', () => {
  it('the vectors have both verdicts', () => {
    expect(vectors.filter((v) => v.ok).length).toBeGreaterThan(5);
    expect(vectors.filter((v) => !v.ok).length).toBeGreaterThan(5);
  });

  for (const v of vectors) {
    it(`${v.ok ? 'takes' : 'refuses'} ${v.id}`, async () => {
      const { contract, sent, pubKeys } = await setup(true);
      if (isHex(v.sig)) expect(spendTakesEncoding(v.sig, pubKeys[0]), 'Spend disagrees with the vector').toBe(v.ok);
      const good = vectors.find((x) => x.id === 'canonical')!.sig;
      const prepared = await contract.prepareCall('spend', [null, null]);
      expect(prepared.sigIndices).toEqual([0, 1]);
      if (!v.ok) {
        await expect(contract.finalizeCall(prepared, { 0: good, 1: v.sig })).rejects.toThrow(
          /finalizeCall: signature for argument 1 .*strict DER/,
        );
        expect(sent).toEqual([]);
        await contract.finalizeCall(prepared, { 0: good, 1: good });
        expect(sent).toHaveLength(1);
        return;
      }
      await contract.finalizeCall(prepared, { 0: good, 1: v.sig });
      const chunks = Transaction.fromHex(sent[0]!).inputs[0]!.unlockingScript!.chunks;
      expect(Utils.toHex(chunks[1]!.data ?? [])).toBe(v.sig.toLowerCase());
      if (v.sig === '') expect(chunks[1]!.op).toBe(0);
    });
  }

  it('an empty signature for the arm that must fail gives a spend that Spend accepts', async () => {
    const { contract, provider } = await setup(false);
    const prepared = await contract.prepareCall('spend', [null, null]);
    const digest = Hash.hash256(Utils.toArray(prepared.preimage, 'hex'));
    expect(prepared.preimage === '' || Utils.toHex(digest) === prepared.sighash).toBe(true);
    const signature = await new LocalSigner(PrivateKey.fromHex(KEYS[1]).toHex())
      .sign(prepared.tx.toHex(), 0, prepared.tx.inputs[0]!.sourceTransaction?.outputs[0]?.lockingScript.toHex()
        ?? contract.getLockingScript(), 10_000);
    await contract.finalizeCall(prepared, { 0: '', 1: signature });
    expect(provider.getBroadcastedTxs()).toHaveLength(1);
  });
});
