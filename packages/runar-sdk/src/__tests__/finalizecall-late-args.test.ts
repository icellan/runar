/**
 * finalizeCall's late-argument hook: a byte-string argument passed to
 * prepareCall as a same-length placeholder can be supplied to finalizeCall
 * after signing. That is what a value DERIVED FROM a signature needs (the
 * WOTS+ hybrid wallet signs sha256 of the ECDSA signature). The unlocking
 * script is not covered by the sighash and the length is unchanged, so the
 * signature and the fee computed at prepare time both still hold.
 *
 * MockProvider validates every broadcast with @bsv/sdk's Spend (real
 * secp256k1 + script execution), so "accepted" below means the script ran.
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { compile } from 'runar-compiler';
import { RunarContract } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { buildP2PKHScript } from '../script-utils.js';
import type { RunarArtifact } from 'runar-ir-schema';

const KEY = '0000000000000000000000000000000000000000000000000000000000000007';
const DATA = 'ab'.repeat(40);
const PLACEHOLDER = '00'.repeat(40);

const SRC = `
  import { SmartContract, assert, checkSig, sha256 } from 'runar-lang';
  import type { ByteString, PubKey, Sig, Sha256 } from 'runar-lang';

  class LateArg extends SmartContract {
    readonly commit: Sha256;
    constructor(commit: Sha256) {
      super(commit);
      this.commit = commit;
    }
    public spend(data: ByteString, sig: Sig, pubKey: PubKey, n: bigint): void {
      assert(sha256(data) == this.commit);
      assert(checkSig(sig, pubKey));
      assert(n == 5n);
    }
  }
`;

function artifact(): RunarArtifact {
  const r = compile(SRC, { fileName: 'LateArg.runar.ts' });
  if (!r.artifact) throw new Error(r.diagnostics.map((d) => d.message).join('; '));
  return r.artifact;
}

async function setup() {
  const provider = new MockProvider('testnet');
  const signer = new LocalSigner(KEY);
  const address = await signer.getAddress();
  const pubKey = await signer.getPublicKey();
  provider.addUtxo(address, { txid: '11'.repeat(32), outputIndex: 0, satoshis: 500_000, script: buildP2PKHScript(pubKey) });
  const commit = createHash('sha256').update(Buffer.from(DATA, 'hex')).digest('hex');
  const contract = new RunarContract(artifact(), [commit]);
  contract.connect(provider, signer);
  await contract.deploy(provider, signer, { satoshis: 10_000 });
  const prepared = await contract.prepareCall('spend', [PLACEHOLDER, null, pubKey, 5n]);
  const sig = await signer.sign(
    prepared.tx.toHex(), 0, contract.getSubscriptForSigning(prepared._contractUtxo.script, 0), prepared._contractUtxo.satoshis,
  );
  return { contract, prepared, sig };
}

describe('finalizeCall late arguments', () => {
  it('without the late value, the placeholder is broadcast and the script rejects it', async () => {
    const { contract, prepared, sig } = await setup();
    await expect(contract.finalizeCall(prepared, { 1: sig })).rejects.toThrow();
  });

  it('a same-length late value replaces the placeholder and the spend is accepted', async () => {
    const { contract, prepared, sig } = await setup();
    const res = await contract.finalizeCall(prepared, { 1: sig }, { 0: DATA });
    expect(res.txid).toMatch(/^[0-9a-f]{64}$/);
    expect(prepared.tx.inputs[0]!.unlockingScript!.toHex()).toContain(DATA);
  });

  it('refuses a late value of a different length', async () => {
    const { contract, prepared, sig } = await setup();
    await expect(contract.finalizeCall(prepared, { 1: sig }, { 0: DATA + 'ab' })).rejects.toThrow(/same byte length/);
  });

  it('refuses a late value for a Sig slot, a non-byte-string param, or an index out of range', async () => {
    const a = await setup();
    await expect(a.contract.finalizeCall(a.prepared, { 1: a.sig }, { 1: a.sig })).rejects.toThrow(/Sig/);
    const b = await setup();
    await expect(b.contract.finalizeCall(b.prepared, { 1: b.sig }, { 3: '05' })).rejects.toThrow(/bigint/);
    const c = await setup();
    await expect(c.contract.finalizeCall(c.prepared, { 1: c.sig }, { 9: DATA })).rejects.toThrow(/no argument/);
  });

  it('refuses a late value that is not hex', async () => {
    const { contract, prepared, sig } = await setup();
    await expect(contract.finalizeCall(prepared, { 1: sig }, { 0: 'zz'.repeat(40) })).rejects.toThrow(/hex/);
  });
});

// Stateful: finalize assembles the unlocking script on a different path (state
// continuation, OP_PUSH_TX preimage), so the late value must reach it there too.
const STATEFUL_SRC = `
  import { StatefulSmartContract, assert, checkSig, sha256 } from 'runar-lang';
  import type { ByteString, PubKey, Sig, Sha256 } from 'runar-lang';

  class LateState extends StatefulSmartContract {
    readonly commit: Sha256;
    readonly owner: PubKey;
    count: bigint;
    constructor(commit: Sha256, owner: PubKey, count: bigint) {
      super(commit, owner, count);
      this.commit = commit;
      this.owner = owner;
      this.count = count;
    }
    public bump(data: ByteString, sig: Sig): void {
      assert(sha256(data) == this.commit);
      assert(checkSig(sig, this.owner));
      this.count = this.count + 1n;
    }
  }
`;

async function setupStateful() {
  const r = compile(STATEFUL_SRC, { fileName: 'LateState.runar.ts' });
  if (!r.artifact) throw new Error(r.diagnostics.map((d) => d.message).join('; '));
  const provider = new MockProvider('testnet');
  const signer = new LocalSigner(KEY);
  const pubKey = await signer.getPublicKey();
  provider.addUtxo(await signer.getAddress(), { txid: '33'.repeat(32), outputIndex: 0, satoshis: 500_000, script: buildP2PKHScript(pubKey) });
  const commit = createHash('sha256').update(Buffer.from(DATA, 'hex')).digest('hex');
  const contract = new RunarContract(r.artifact, [commit, pubKey, 0n]);
  contract.connect(provider, signer);
  await contract.deploy(provider, signer, { satoshis: 10_000 });
  const prepared = await contract.prepareCall('bump', [PLACEHOLDER, null]);
  const sig = await signer.sign(
    prepared.tx.toHex(), 0, contract.getSubscriptForSigning(prepared._contractUtxo.script, 0), prepared._contractUtxo.satoshis,
  );
  return { contract, prepared, sig };
}

describe('finalizeCall late arguments on a stateful call', () => {
  it('without the late value, the placeholder is broadcast and the script rejects it', async () => {
    const { contract, prepared, sig } = await setupStateful();
    await expect(contract.finalizeCall(prepared, { 1: sig })).rejects.toThrow();
    expect(contract.state.count).toBe(0n);
  });

  it('the late value reaches the stateful unlocking script: accepted, and the state advances', async () => {
    const { contract, prepared, sig } = await setupStateful();
    await contract.finalizeCall(prepared, { 1: sig }, { 0: DATA });
    expect(prepared.tx.inputs[0]!.unlockingScript!.toHex()).toContain(DATA);
    expect(contract.state.count).toBe(1n);
  });

  it('still refuses a length change on the stateful path', async () => {
    const { contract, prepared, sig } = await setupStateful();
    await expect(contract.finalizeCall(prepared, { 1: sig }, { 0: DATA + 'ab' })).rejects.toThrow(/same byte length/);
  });
});
