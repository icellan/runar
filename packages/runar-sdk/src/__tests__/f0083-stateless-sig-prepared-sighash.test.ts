/**
 * F-0083: `prepareCall()` returned an EMPTY `sighash` for a stateless method
 * that takes `Sig` params but has no `checkPreimage` (P2PKH `unlock`,
 * multisig). The digest was derived only from the covenant preimage, which
 * only exists when the method needs OP_PUSH_TX. An external signer (hardware
 * wallet, BRC-100 `signHash`) driving the documented prepareCall/finalizeCall
 * flow then had nothing to sign for the most common contract shape.
 *
 * What these tests prove:
 *  - `prepared.sighash` is the BIP-143 SIGHASH_ALL|FORKID digest of input 0
 *    over the FULL contract locking script (the subscript `call()` signs a
 *    stateless method's Sig with), computed here independently with
 *    @bsv/sdk's `TransactionSignature.format` + `Hash.hash256`.
 *  - Signing it directly (no re-hash) and splicing via `finalizeCall` gives a
 *    tx whose input 0 the real @bsv/sdk interpreter accepts, and which is
 *    byte-identical to what `call()` with the same key broadcasts
 *    (both signers are RFC 6979 deterministic).
 *  - Multisig: every Sig of the method signs the SAME digest (one input, one
 *    scriptCode, one sighash type), so the single `sighash` field suffices.
 *  - A two-method contract whose other method uses checkPreimage (and so
 *    carries an OP_CODESEPARATOR) still gets the full-script digest for the
 *    Sig-only method — the interpreter accepts it.
 *
 *  - The terminal-output prepare path (`terminalOutputs`) returns the same
 *    digest, and its finalizeCall tx equals call()'s.
 *
 * F1 (review r1) — fail closed. A stateless method with no SigHashPreimage
 * param can still EXECUTE an OP_CODESEPARATOR (e.g. `checkPreimage(pre)` with
 * `pre: ByteString`, or a raw `asm` span). Its user Sig then needs the
 * post-separator subscript, which the SDK cannot determine without a covenant
 * preimage, so `prepared.sighash` must stay EMPTY for it rather than be the
 * full-script digest the script rejects. Only the CALLED method's separators
 * matter: a Sig-only method before, between or after other methods'
 * separators (with a constructor-arg push in front of them) keeps its digest.
 *
 * What they do not prove: the stateless-WITH-checkPreimage digest (unchanged
 * here), the parentStateful arm of the helper (unreachable from a stateless
 * contract; not tested), or any other SDK tier.
 */
import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { RunarContract } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { buildP2PKHScript } from '../script-utils.js';
import {
  Spend, LockingScript, Transaction, TransactionSignature, PrivateKey, BigNumber, ECDSA, Hash,
} from '@bsv/sdk';
import type { RunarArtifact } from 'runar-ir-schema';

const KEY_A = '0000000000000000000000000000000000000000000000000000000000000007';
const KEY_B = '0000000000000000000000000000000000000000000000000000000000000009';

function compileSource(source: string, fileName: string): RunarArtifact {
  const result = compile(source, { fileName });
  if (!result.artifact) {
    const errors = (result.diagnostics || [])
      .filter((d: { severity: string }) => d.severity === 'error')
      .map((d: { message: string }) => d.message);
    throw new Error(`Compile failed: ${errors.join('; ')}`);
  }
  return result.artifact;
}

function validateSpend(tx: Transaction, inputIdx: number, sourceTx: Transaction, sourceOutputIdx: number): boolean {
  const input = tx.inputs[inputIdx]!;
  const sourceOutput = sourceTx.outputs[sourceOutputIdx]!;
  const spend = new Spend({
    sourceTXID: input.sourceTXID!,
    sourceOutputIndex: input.sourceOutputIndex,
    sourceSatoshis: sourceOutput.satoshis!,
    lockingScript: sourceOutput.lockingScript,
    transactionVersion: tx.version,
    otherInputs: tx.inputs
      .filter((_: unknown, i: number) => i !== inputIdx)
      .map((inp: { sourceOutputIndex: number; sourceTXID?: string; sequence?: number }, idx: number) => ({
        inputIndex: idx >= inputIdx ? idx + 1 : idx,
        sourceOutputIndex: inp.sourceOutputIndex,
        sourceTXID: inp.sourceTXID!,
        sequence: inp.sequence,
        unlockingScript: undefined as never,
        sourceSatoshis: 0,
        lockingScript: LockingScript.fromHex(''),
      })),
    outputs: tx.outputs.map((o: { lockingScript: unknown; satoshis?: number }) => ({
      lockingScript: o.lockingScript,
      satoshis: o.satoshis,
    })),
    unlockingScript: input.unlockingScript,
    inputIndex: inputIdx,
    inputSequence: input.sequence,
    lockTime: tx.lockTime,
  });
  return spend.validate();
}

/** Raw ECDSA over the handed-over 32 bytes, no re-hash (a `signHash` wallet). */
function signDigestDirect(privKeyHex: string, digestHex: string): string {
  const sig = ECDSA.sign(new BigNumber(digestHex, 16), PrivateKey.fromHex(privKeyHex), true);
  return (sig.toDER('hex') as string) + '41';
}

const P2PKH_SRC = `
  import { SmartContract, assert, checkSig, hash160 } from 'runar-lang';
  import type { PubKey, Sig, Addr } from 'runar-lang';
  class P2PKH extends SmartContract {
    readonly pubKeyHash: Addr;
    constructor(pubKeyHash: Addr) { super(pubKeyHash); this.pubKeyHash = pubKeyHash; }
    public unlock(sig: Sig, pubKey: PubKey): void {
      assert(hash160(pubKey) === this.pubKeyHash);
      assert(checkSig(sig, pubKey));
    }
  }
`;

const TWO_SIG_SRC = `
  import { SmartContract, assert, checkSig } from 'runar-lang';
  import type { PubKey, Sig } from 'runar-lang';
  class TwoSig extends SmartContract {
    readonly a: PubKey;
    readonly b: PubKey;
    constructor(a: PubKey, b: PubKey) { super(a, b); this.a = a; this.b = b; }
    public unlock(sigA: Sig, sigB: Sig): void {
      assert(checkSig(sigA, this.a));
      assert(checkSig(sigB, this.b));
    }
  }
`;

const MIXED_SRC = `
  import { SmartContract, assert, checkSig, checkPreimage } from 'runar-lang';
  import type { PubKey, Sig, SigHashPreimage } from 'runar-lang';
  class Mixed extends SmartContract {
    readonly owner: PubKey;
    constructor(owner: PubKey) { super(owner); this.owner = owner; }
    public cov(txPreimage: SigHashPreimage): void {
      assert(checkPreimage(txPreimage));
    }
    public a(sig: Sig): void {
      assert(checkSig(sig, this.owner));
    }
  }
`;

const F1_SRC = `
  import { SmartContract, assert, checkSig, checkPreimage } from 'runar-lang';
  import type { PubKey, Sig, ByteString } from 'runar-lang';
  class F1 extends SmartContract {
    readonly owner: PubKey;
    constructor(owner: PubKey) { super(owner); this.owner = owner; }
    public a(pre: ByteString, sig: Sig): void {
      assert(checkPreimage(pre));
      assert(checkSig(sig, this.owner));
    }
  }
`;

// Public order: first(0) cov(1) mid(2) f1(3) last(4). Separators sit in cov's
// and f1's dispatch branches; `this.owner` (a constructor-arg push) precedes
// both in byte order.
const ORDER_SRC = `
  import { SmartContract, assert, checkSig, checkPreimage } from 'runar-lang';
  import type { PubKey, Sig, SigHashPreimage, ByteString } from 'runar-lang';
  class Order extends SmartContract {
    readonly owner: PubKey;
    constructor(owner: PubKey) { super(owner); this.owner = owner; }
    public first(sig: Sig): void { assert(checkSig(sig, this.owner)); }
    public cov(txPreimage: SigHashPreimage): void { assert(checkPreimage(txPreimage)); }
    public mid(sig: Sig): void { assert(checkSig(sig, this.owner)); }
    public f1(pre: ByteString, sig: Sig): void {
      assert(checkPreimage(pre));
      assert(checkSig(sig, this.owner));
    }
    public last(sig: Sig): void { assert(checkSig(sig, this.owner)); }
  }
`;

async function deploy(artifact: RunarArtifact, ctorArgs: unknown[], fundKey: string) {
  const provider = new MockProvider('testnet');
  const signer = new LocalSigner(fundKey);
  const pubKeyHex = await signer.getPublicKey();
  provider.addUtxo(await signer.getAddress(), {
    txid: 'ab'.repeat(32), outputIndex: 0, satoshis: 500_000, script: buildP2PKHScript(pubKeyHex),
  });
  const contract = new RunarContract(artifact, ctorArgs);
  contract.connect(provider, signer);
  await contract.deploy(provider, signer, { satoshis: 50_000 });
  const deployTx = Transaction.fromHex(provider.getBroadcastedTxs()[0]!);
  return { contract, provider, signer, deployTx };
}

/** Independent BIP-143 ALL|FORKID digest of input 0 over the full locking script. */
function expectedDigest(tx: Transaction, utxo: { txid: string; outputIndex: number; satoshis: number; script: string }): string {
  const preimage = TransactionSignature.format({
    sourceTXID: utxo.txid, sourceOutputIndex: utxo.outputIndex, sourceSatoshis: utxo.satoshis,
    transactionVersion: tx.version,
    otherInputs: tx.inputs.slice(1).map((i) => ({ ...i, sourceTXID: i.sourceTXID! })),
    outputs: tx.outputs, inputIndex: 0, subscript: LockingScript.fromHex(utxo.script),
    inputSequence: tx.inputs[0]!.sequence!, lockTime: tx.lockTime,
    scope: 0x41,
  });
  return Buffer.from(Hash.hash256(preimage)).toString('hex');
}

describe('F-0083 — prepareCall sighash for stateless Sig methods without checkPreimage', () => {
  it('P2PKH unlock: sighash is the input-0 ALL|FORKID digest; finalizeCall == call()', async () => {
    const artifact = compileSource(P2PKH_SRC, 'P2PKH.runar.ts');
    const owner = new LocalSigner(KEY_A);
    const pkh = Buffer.from(Hash.hash160(Array.from(Buffer.from(await owner.getPublicKey(), 'hex')))).toString('hex');

    const ext = await deploy(artifact, [pkh], KEY_A);
    const utxo = ext.contract.getUtxo()!;
    const prepared = await ext.contract.prepareCall('unlock', [null, null]);
    expect(prepared.sigIndices).toEqual([0]);
    expect(prepared.sighash).toMatch(/^[0-9a-f]{64}$/);
    expect(prepared.sighash).toBe(expectedDigest(prepared.tx, utxo));

    await ext.contract.finalizeCall(prepared, { 0: signDigestDirect(KEY_A, prepared.sighash) });
    const extTxHex = ext.provider.getBroadcastedTxs()[1]!;
    expect(validateSpend(Transaction.fromHex(extTxHex), 0, ext.deployTx, 0)).toBe(true);

    const local = await deploy(artifact, [pkh], KEY_A);
    await local.contract.call('unlock', [null, null], local.provider, local.signer);
    expect(extTxHex).toBe(local.provider.getBroadcastedTxs()[1]!);
  });

  it('P2PKH unlock with terminalOutputs: same digest on the terminal prepare path; finalizeCall == call()', async () => {
    const artifact = compileSource(P2PKH_SRC, 'P2PKH.runar.ts');
    const owner = new LocalSigner(KEY_A);
    const pkh = Buffer.from(Hash.hash160(Array.from(Buffer.from(await owner.getPublicKey(), 'hex')))).toString('hex');
    const opts = { terminalOutputs: [{ scriptHex: buildP2PKHScript(await owner.getPublicKey()), satoshis: 40_000 }] };

    const ext = await deploy(artifact, [pkh], KEY_A);
    const utxo = ext.contract.getUtxo()!;
    const prepared = await ext.contract.prepareCall('unlock', [null, null], opts);
    expect(prepared.sigIndices).toEqual([0]);
    expect(prepared.sighash).toBe(expectedDigest(prepared.tx, utxo));

    await ext.contract.finalizeCall(prepared, { 0: signDigestDirect(KEY_A, prepared.sighash) });
    const extTxHex = ext.provider.getBroadcastedTxs()[1]!;
    expect(validateSpend(Transaction.fromHex(extTxHex), 0, ext.deployTx, 0)).toBe(true);

    const local = await deploy(artifact, [pkh], KEY_A);
    await local.contract.call('unlock', [null, null], local.provider, local.signer, opts);
    expect(extTxHex).toBe(local.provider.getBroadcastedTxs()[1]!);
  });

  it('two-Sig (multisig-shaped) unlock: both Sigs sign the one sighash and the spend validates', async () => {
    const artifact = compileSource(TWO_SIG_SRC, 'TwoSig.runar.ts');
    const pkA = await new LocalSigner(KEY_A).getPublicKey();
    const pkB = await new LocalSigner(KEY_B).getPublicKey();
    const ext = await deploy(artifact, [pkA, pkB], KEY_A);
    const utxo = ext.contract.getUtxo()!;
    const prepared = await ext.contract.prepareCall('unlock', [null, null]);
    expect(prepared.sigIndices).toEqual([0, 1]);
    expect(prepared.sighash).toBe(expectedDigest(prepared.tx, utxo));

    await ext.contract.finalizeCall(prepared, {
      0: signDigestDirect(KEY_A, prepared.sighash),
      1: signDigestDirect(KEY_B, prepared.sighash),
    });
    const callTx = Transaction.fromHex(ext.provider.getBroadcastedTxs()[1]!);
    expect(validateSpend(callTx, 0, ext.deployTx, 0)).toBe(true);
  });

  it('Mixed: the Sig-only method of a contract whose OTHER method uses checkPreimage signs the full script', async () => {
    const artifact = compileSource(MIXED_SRC, 'Mixed.runar.ts');
    const pk = await new LocalSigner(KEY_A).getPublicKey();
    const ext = await deploy(artifact, [pk], KEY_A);
    const utxo = ext.contract.getUtxo()!;
    const prepared = await ext.contract.prepareCall('a', [null]);
    expect(prepared.sigIndices).toEqual([0]);
    expect(prepared.sighash).toBe(expectedDigest(prepared.tx, utxo));

    await ext.contract.finalizeCall(prepared, { 0: signDigestDirect(KEY_A, prepared.sighash) });
    const callTx = Transaction.fromHex(ext.provider.getBroadcastedTxs()[1]!);
    expect(validateSpend(callTx, 0, ext.deployTx, 0)).toBe(true);
  });

  it('F1: a single method that executes an OP_CODESEPARATOR with no covenant preimage leaves sighash empty (both paths)', async () => {
    const artifact = compileSource(F1_SRC, 'F1.runar.ts');
    expect(artifact.codeSeparatorIndices?.length).toBe(1);
    const owner = new LocalSigner(KEY_A);
    const pk = await owner.getPublicKey();
    const ext = await deploy(artifact, [pk], KEY_A);
    const prepared = await ext.contract.prepareCall('a', ['00', null]);
    expect(prepared.sigIndices).toEqual([1]);
    expect(prepared.preimage).toBe('');
    expect(prepared.sighash).toBe('');

    const opts = { terminalOutputs: [{ scriptHex: buildP2PKHScript(pk), satoshis: 40_000 }] };
    const term = await ext.contract.prepareCall('a', ['00', null], opts);
    expect(term.sigIndices).toEqual([1]);
    expect(term.sighash).toBe('');
  });

  it('ordering: only the CALLED method\'s separators matter (Sig-only methods around them keep the digest)', async () => {
    const artifact = compileSource(ORDER_SRC, 'Order.runar.ts');
    expect(artifact.codeSeparatorIndices?.length).toBe(2);
    const pk = await new LocalSigner(KEY_A).getPublicKey();
    for (const m of ['first', 'mid', 'last']) {
      const ext = await deploy(artifact, [pk], KEY_A);
      const utxo = ext.contract.getUtxo()!;
      const prepared = await ext.contract.prepareCall(m, [null]);
      expect(prepared.sighash, m).toBe(expectedDigest(prepared.tx, utxo));
      await ext.contract.finalizeCall(prepared, { 0: signDigestDirect(KEY_A, prepared.sighash) });
      const callTx = Transaction.fromHex(ext.provider.getBroadcastedTxs()[1]!);
      expect(validateSpend(callTx, 0, ext.deployTx, 0), m).toBe(true);
    }
    const ext = await deploy(artifact, [pk], KEY_A);
    const f1 = await ext.contract.prepareCall('f1', ['00', null]);
    expect(f1.sigIndices).toEqual([1]);
    expect(f1.sighash).toBe('');
    const opts = { terminalOutputs: [{ scriptHex: buildP2PKHScript(pk), satoshis: 40_000 }] };
    expect((await ext.contract.prepareCall('f1', ['00', null], opts)).sighash).toBe('');
  });
});
