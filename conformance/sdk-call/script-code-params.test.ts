/**
 * F-0204 / F-0250: the compilers record, per Sig and SigHashPreimage param,
 * which part of the locking script it is checked against
 * (`scriptCodeParams`), and the SDKs sign that part.
 *
 * Proves: `script-code-params.json` is what the TS SDK derives today; @bsv/sdk
 * Spend accepts every input of every recorded tx, refuses the contract input
 * after an output changed, and refuses the signature an artifact without the
 * field led to for the signature-first shape. For a method whose script part
 * depends on the branch taken, the TS SDK behaves as it did before the field.
 * With Sigs in exclusive arms, some of them supplied by the caller, call()
 * signs each Sig over its own part, and so does a multi-contract call.
 * prepareCall() returns the digest of the one part that can work, or the digest it
 * returned before the field when the branch decides.
 *
 * Does not prove: that the other six SDKs reproduce the vector (each has its
 * own replay test), that the other six compilers record the field
 * (script-code-params-compilers.test.ts), nor acceptance by a node.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { BigNumber, ECDSA, LockingScript, PrivateKey, Transaction, UnlockingScript } from '@bsv/sdk';
import { RunarContract } from '../../packages/runar-sdk/src/contract.js';
import { assembleMultiContractCall } from '../../packages/runar-sdk/src/multi-contract.js';
import { MockProvider } from '../../packages/runar-sdk/src/providers/mock.js';
import { LocalSigner } from '../../packages/runar-sdk/src/signers/local.js';
import { NullFailSpend } from '../../packages/runar-sdk/src/nullfail-spend.js';
import { buildScriptCodeVector, SCRIPT_CODE_VECTOR_PATH } from './generate-script-code-params.js';

interface U { txid: string; outputIndex: number; satoshis: number; script: string }
interface Case {
  contract: string; funded: boolean; refused?: string;
  sighash?: string; legacySighash?: string; signature?: string; broadcastTxHex: string;
  method: string; args: Array<number | string | null>; terminalOutputs?: Array<{ scriptHex: string; satoshis: number }>;
  accepted?: 'wholeScript' | 'afterSeparator'; wholeScript?: Part; afterSeparator?: Part;
  perSig?: Array<Part & { arg: number }>;
}
interface Part { sighash: string; signature: string }
const vector: { privKeyHex: string; fundingUtxo: U; contracts: Record<string, { artifact: unknown; contractUtxo: U }>; cases: Record<string, Case> } =
  JSON.parse(readFileSync(SCRIPT_CODE_VECTOR_PATH, 'utf8'));

function spendInput(tx: Transaction, prevouts: U[], i: number, unlock?: string): boolean {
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
    unlockingScript: unlock === undefined ? input.unlockingScript! : UnlockingScript.fromHex(unlock),
    inputIndex: i, inputSequence: input.sequence!, lockTime: tx.lockTime,
  });
  try {
    return spend.validate();
  } catch (e) {
    if (e instanceof Error && /^Script evaluation error:/.test(e.message)) return false;
    throw e;
  }
}

describe('scriptCodeParams: the cross-SDK call vector', () => {
  it('matches a fresh TS SDK derivation', async () => {
    expect(JSON.parse(JSON.stringify(await buildScriptCodeVector()))).toEqual(vector);
  });

  it('signatures passed by the caller need no single digest', async () => {
    const { artifact, contractUtxo } = vector.contracts.Around!;
    const provider = new MockProvider('testnet');
    provider.addContractUtxo(contractUtxo.script, contractUtxo);
    const contract = RunarContract.fromUtxo(artifact as never, contractUtxo);
    contract.connect(provider, new LocalSigner(vector.privKeyHex));
    const sig = `30${'00'.repeat(71)}`;
    const options = { terminalOutputs: [{ scriptHex: '51', satoshis: 1_000 }] };
    expect((await contract.prepareCall('spend', [sig, sig, null], options)).sigIndices).toEqual([]);
  });

  it('call still spends SigThenPre with an artifact without the field', async () => {
    const { artifact, contractUtxo } = vector.contracts.SigThenPre!;
    const { scriptCodeParams: _dropped, ...old } = artifact as Record<string, unknown>;
    const provider = new MockProvider('testnet');
    provider.addContractUtxo(contractUtxo.script, contractUtxo);
    const contract = RunarContract.fromUtxo(old as never, contractUtxo);
    contract.connect(provider, new LocalSigner(vector.privKeyHex));
    const options = { terminalOutputs: [{ scriptHex: `76a914${'11'.repeat(20)}88ac`, satoshis: 1_000 }] };
    await contract.call('spend', [null, null], options);
    expect(provider.getBroadcastedTxs()).toEqual([vector.cases.sigFirst!.broadcastTxHex]);
  });

  it('a multi-contract call signs each Sig over its own part', async () => {
    const { artifact, contractUtxo } = vector.contracts.ArmsThenAfter!;
    const second = { ...contractUtxo, txid: 'ab'.repeat(32) };
    const inputs = [contractUtxo, second].map((utxo) => ({
      contract: RunarContract.fromUtxo(artifact as never, utxo), method: 'spend', utxo,
      // x = 2 takes the arm of s2, so the caller's s1 is not checked.
      args: [2n, `30${'00'.repeat(71)}`, null, null, null], signer: new LocalSigner(vector.privKeyHex),
    }));
    const { txHex } = await assembleMultiContractCall(inputs, [{ satoshis: 9_000, script: '51' }], { dryRun: false });
    const tx = Transaction.fromHex(txHex);
    for (const i of [0, 1]) expect(spendInput(tx, [contractUtxo, second], i)).toBe(true);
  });

  it('refuses different parts when the artifact lists no paths', async () => {
    const c = vector.cases.armsFirst!;
    const { artifact, contractUtxo } = vector.contracts.FourSigs!;
    const { scriptCodePaths: _dropped, ...noPaths } = artifact as Record<string, unknown>;
    const contract = RunarContract.fromUtxo(noPaths as never, contractUtxo);
    contract.connect(new MockProvider('testnet'), new LocalSigner(vector.privKeyHex));
    const args = c.args.map((a) => (typeof a === 'number' ? BigInt(a) : a));
    await expect(contract.prepareCall('spend', args, { terminalOutputs: c.terminalOutputs! })).rejects.toThrow(vector.cases.armsAllNull!.refused!);
  });

  it('getSubscriptForSigning: the part of one Sig, or the trim from before the field for all of them', () => {
    const { artifact, contractUtxo } = vector.contracts.ArmsThenAfter!;
    const contract = RunarContract.fromUtxo(artifact as never, contractUtxo);
    const after = contract.covenantSubscript(contractUtxo.script, 0);
    expect(contract.getSubscriptForSigning(contractUtxo.script, 0, [2, 3])).toBe(after);
    expect(contract.getSubscriptForSigning(contractUtxo.script, 0, [2, 3], 2)).toBe(contractUtxo.script);
    expect(contract.getSubscriptForSigning(contractUtxo.script, 0, [2, 3], 3)).toBe(after);
    expect(() => contract.getSubscriptForSigning(contractUtxo.script, 0)).toThrow(/F-0204/);
  });

  for (const [name, c] of Object.entries(vector.cases).filter(([, c]) => !c.refused)) {
    const contractUtxo = vector.contracts[c.contract]!.contractUtxo;
    const prevouts = c.funded ? [contractUtxo, vector.fundingUtxo] : [contractUtxo];

    it(`${name}: Spend accepts every input, bound to these outputs`, () => {
      const tx = Transaction.fromHex(c.broadcastTxHex);
      expect(tx.inputs).toHaveLength(prevouts.length);
      for (let i = 0; i < prevouts.length; i++) expect(spendInput(tx, prevouts, i)).toBe(true);
      if (name === 'noSeparatorMethod') return; // it checks nothing about the tx
      const tampered = Transaction.fromHex(c.broadcastTxHex);
      tampered.outputs[0]!.satoshis = tampered.outputs[0]!.satoshis! - 1;
      expect(spendInput(tampered, prevouts, 0)).toBe(false);
    });

    if (c.accepted) {
      const push = (s: string) => (s.length / 2).toString(16) + s;
      const [right, wrong] = c.accepted === 'wholeScript'
        ? [c.wholeScript!, c.afterSeparator!] : [c.afterSeparator!, c.wholeScript!];
      const connect = () => {
        const provider = new MockProvider('testnet');
        provider.addContractUtxo(contractUtxo.script, contractUtxo);
        const contract = RunarContract.fromUtxo(vector.contracts[c.contract]!.artifact as never, contractUtxo);
        contract.connect(provider, new LocalSigner(vector.privKeyHex));
        return { contract, provider };
      };
      const args = c.args.map((a) => (typeof a === 'number' ? BigInt(a) : a));
      const options = { terminalOutputs: c.terminalOutputs! };

      it(`${name}: Spend refuses the signature over the other part`, () => {
        const tx = Transaction.fromHex(c.broadcastTxHex);
        const unlock = tx.inputs[0]!.unlockingScript!.toHex();
        expect(unlock).toContain(push(right.signature));
        expect(spendInput(tx, prevouts, 0, unlock.replaceAll(push(right.signature), push(wrong.signature)))).toBe(false);
      });

      it(`${name}: call signs the whole script, prepareCall the part after the separator, as before the field`, async () => {
        const direct = connect();
        const called = direct.contract.call(c.method, args, options);
        if (c.accepted === 'wholeScript') await called;
        else await expect(called).rejects.toThrow(/[Ss]cript/);
        expect(direct.provider.getBroadcastedTxs()).toEqual(c.accepted === 'wholeScript' ? [c.broadcastTxHex] : []);
        expect((await connect().contract.prepareCall(c.method, args, options)).sighash).toBe(c.afterSeparator!.sighash);
      });
    }

    if (c.perSig) {
      const known = name === 'onePartOnly';
      it(`${name}: prepareCall returns the digest it returned without the fields${known ? ', which was wrong here' : ''}`, async () => {
        const { scriptCodeParams: _p, scriptCodePaths: _q, ...old } = vector.contracts[c.contract]!.artifact as Record<string, unknown>;
        const provider = new MockProvider('testnet');
        provider.addContractUtxo(contractUtxo.script, contractUtxo);
        const contract = RunarContract.fromUtxo(old as never, contractUtxo);
        contract.connect(provider, new LocalSigner(vector.privKeyHex));
        const args = c.args.map((a) => (typeof a === 'number' ? BigInt(a) : a));
        const prepared = await contract.prepareCall(c.method, args, { terminalOutputs: c.terminalOutputs! });
        if (known) {
          expect(prepared.sighash).not.toBe(c.sighash);
          expect(c.perSig!.find((p) => p.arg === 1)!.sighash).toBe(c.sighash);
        } else expect(prepared.sighash).toBe(c.sighash);
        expect(prepared.sigIndices).toEqual(c.perSig!.map((p) => p.arg));
        // The two parts both occur, or the case would not test the choice.
        expect(new Set(c.perSig!.map((p) => p.sighash)).size).toBe(2);
      });
    }

    if (c.legacySighash !== undefined && c.legacySighash !== c.sighash) {
      it(`${name}: Spend refuses the signature over the digest used before the field`, () => {
        const tx = Transaction.fromHex(c.broadcastTxHex);
        const key = PrivateKey.fromString(vector.privKeyHex, 'hex');
        const old = `${ECDSA.sign(new BigNumber(c.legacySighash!, 16), key, true).toDER('hex') as string}41`;
        const unlock = tx.inputs[0]!.unlockingScript!.toHex();
        const push = (s: string) => (s.length / 2).toString(16) + s;
        expect(unlock.startsWith(push(c.signature!))).toBe(true);
        expect(spendInput(tx, prevouts, 0, push(old) + unlock.slice(push(c.signature!).length))).toBe(false);
      });
    }
  }
});
