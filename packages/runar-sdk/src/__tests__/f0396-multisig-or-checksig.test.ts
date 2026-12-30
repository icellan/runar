/**
 * F-0396: `assert(checkMultiSig(...) || checkSig(...))` called with every Sig
 * slot `null`. The SDK signs all of them with the one signer, so the multisig
 * arm fails with non-empty signatures and a node refuses the transaction
 * (NULLFAIL). The soft warning that says to pass `EMPTY_SIG` was suppressed for
 * any script holding OP_CHECKMULTISIG, which is exactly this shape.
 *
 * Proves: the warning is printed for this contract; MockProvider refuses the
 * all-`null` call and accepts the one with `EMPTY_SIG` in the multisig slots;
 * a plain multisig contract still prints no warning.
 * Does not prove: anything on a live node.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import { compile } from 'runar-compiler';
import type { RunarArtifact } from 'runar-ir-schema';
import { RunarContract, EMPTY_SIG } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { buildP2PKHScript } from '../script-utils.js';

const KEYS = ['03', '04', '05', '06'].map((b) => '00'.repeat(31) + b);

const source = (name: string, extraParam: string, extraArm: string) => `
import { SmartContract, assert, checkSig, checkMultiSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';
export class ${name} extends SmartContract {
  readonly pk1: PubKey; readonly pk2: PubKey; readonly pk3: PubKey; readonly pkB: PubKey;
  constructor(pk1: PubKey, pk2: PubKey, pk3: PubKey, pkB: PubKey) {
    super(pk1, pk2, pk3, pkB);
    this.pk1 = pk1; this.pk2 = pk2; this.pk3 = pk3; this.pkB = pkB;
  }
  public unlock(s1: Sig, s2: Sig${extraParam}) {
    assert(checkMultiSig([s1, s2], [this.pk1, this.pk2, this.pk3])${extraArm});
  }
}`;

async function deployed(name: string, extraParam: string, extraArm: string) {
  const { artifact, diagnostics } = compile(source(name, extraParam, extraArm), { fileName: `${name}.runar.ts` });
  if (!artifact) throw new Error(diagnostics.map((d) => d.message).join('; '));
  const signers = KEYS.map((k) => new LocalSigner(k));
  const pks = await Promise.all(signers.map((s) => s.getPublicKey()));
  const signer = signers[3]!;
  const provider = new MockProvider('testnet');
  provider.addUtxo(await signer.getAddress(), {
    txid: 'ab'.repeat(32), outputIndex: 0, satoshis: 500_000, script: buildP2PKHScript(pks[3]!),
  });
  const contract = new RunarContract(artifact as unknown as RunarArtifact, pks);
  await contract.deploy(provider, signer, { satoshis: 10_000 });
  return { contract, provider, signer };
}

describe('F-0396: checkMultiSig || checkSig', () => {
  afterEach(() => vi.restoreAllMocks());

  it('warns about the auto-signed slots, and MockProvider refuses the transaction', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const { contract, provider, signer } = await deployed('MsOr', ', sigB: Sig', ' || checkSig(sigB, this.pkB)');
    await expect(contract.call('unlock', [null, null, null], provider, signer)).rejects.toThrow(/NULLFAIL/);
    expect(warn.mock.calls.map((c) => String(c[0])).join('\n')).toMatch(/3 auto-signed Sig slots.*EMPTY_SIG/s);
  });

  it('EMPTY_SIG in the multisig slots is accepted, with no warning', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const { contract, provider, signer } = await deployed('MsOr', ', sigB: Sig', ' || checkSig(sigB, this.pkB)');
    const { txid } = await contract.call('unlock', [EMPTY_SIG, EMPTY_SIG, null], provider, signer);
    expect(txid).toMatch(/^[0-9a-f]{64}$/);
    expect(warn).not.toHaveBeenCalled();
  });

  it('a plain multisig prints no warning (control)', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const { contract, provider, signer } = await deployed('MsOnly', '', '');
    contract.connect(provider, signer);
    const { sigIndices } = await contract.prepareCall('unlock', [null, null]);
    expect(sigIndices).toEqual([0, 1]);
    expect(warn).not.toHaveBeenCalled();
  });
});
