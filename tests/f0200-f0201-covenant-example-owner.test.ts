/**
 * F-0200 (CL-BUG-254) and F-0201 (CL-BUG-258): four example contracts had no
 * signature check, so anyone could spend them.
 *
 * StateCovenant and StateCovenantMechanics accepted any new state root from any
 * caller. CrossCovenantRef and ConvergenceProof are stateless and check public
 * or replayable data only, so a stranger could spend them, or copy a published
 * witness into a transaction that pays himself.
 *
 * Every public method now needs a signature by the readonly `owner` key. Each
 * case runs the compiled TypeScript example on the @bsv/sdk Spend engine:
 *   - the owner's spend is accepted;
 *   - the same spend signed by another key is refused;
 *   - the owner's published witness is refused in a transaction with other
 *     outputs (stateless) or another state root (stateful).
 *
 * Arguments are filled in by ABI name, so the drain cases also run against the
 * old sources, where the stranger's spend was accepted.
 *
 * Does not prove: anything about an owner who signs with SIGHASH_NONE or
 * SIGHASH_SINGLE. The contracts do not pin the sighash flag; their headers say
 * so. The other eight formats are held to the same bytes by the conformance
 * suite.
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  Hash,
  LockingScript,
  PrivateKey,
  Transaction,
  TransactionSignature,
  UnlockingScript,
} from '@bsv/sdk';
import { compile } from 'runar-compiler';
import type { RunarArtifact } from 'runar-ir-schema';
import { LocalSigner, MockProvider, RunarContract, buildP2PKHScript } from 'runar-sdk';
import { CONSENSUS_SPEND_CONTEXT, newConsensusSpend } from '../packages/runar-testing/src/consensus-spend.js';
import { testKey } from '../packages/runar-testing/src/index.js';

const ROOT = resolve(__dirname, '..');
const OWNER = testKey('alice');
const STRANGER = testKey('bob');
const SCOPE = TransactionSignature.SIGHASH_ALL | TransactionSignature.SIGHASH_FORKID;

const sha256 = (hex: string) => createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex');
const hash256 = (hex: string) => sha256(sha256(hex));

function compileExample(rel: string): RunarArtifact {
  const path = `examples/ts/${rel}`;
  const r = compile(readFileSync(join(ROOT, path), 'utf8'), { fileName: path });
  if (!r.artifact) throw new Error(JSON.stringify(r.diagnostics));
  return r.artifact;
}

type Values = Record<string, unknown>;

/** Positional arguments for `names`, in ABI order. */
function positional(names: { name: string }[], values: Values): unknown[] {
  return names.map(({ name }) => {
    if (!(name in values)) throw new Error(`no value for parameter '${name}'`);
    return values[name];
  });
}

function methodAbi(artifact: RunarArtifact, name: string) {
  return artifact.abi.methods.find((m) => m.name === name && m.isPublic)!;
}

// ---------------------------------------------------------------------------
// Stateless: CrossCovenantRef and ConvergenceProof
// ---------------------------------------------------------------------------

type Outputs = { satoshis: number; lockingScript: LockingScript }[];
const paying = (pubKey: string): Outputs => [
  { satoshis: 99_000, lockingScript: LockingScript.fromHex(buildP2PKHScript(pubKey)) },
];

/** DER signature over the ALL|FORKID digest of the spend with these outputs. */
function sign(lockingHex: string, outputs: Outputs, privKey: string): string {
  const preimage = TransactionSignature.formatBytes({
    ...CONSENSUS_SPEND_CONTEXT,
    otherInputs: [],
    outputs,
    subscript: LockingScript.fromHex(lockingHex),
    scope: SCOPE,
  });
  const sig = PrivateKey.fromHex(privKey).sign(Hash.sha256(Array.from(preimage)));
  return Buffer.from(new TransactionSignature(sig.r, sig.s, SCOPE).toChecksigFormat()).toString('hex');
}

function spend(lockingHex: string, unlockingHex: string, outputs: Outputs): { ok: boolean; error?: string } {
  try {
    const ok = newConsensusSpend({
      ...CONSENSUS_SPEND_CONTEXT,
      otherInputs: [],
      outputs,
      lockingScript: LockingScript.fromHex(lockingHex),
      unlockingScript: UnlockingScript.fromHex(unlockingHex),
    }).validate();
    return { ok };
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : String(e) };
  }
}

const ROOT_BYTES = '11'.repeat(32);
const REFERENCED_OUTPUT = 'e803000000000000' + '22' + '6a20' + ROOT_BYTES;
const G = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
  + '483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8';
const G2 = 'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5'
  + '1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a';

const STATELESS = [
  {
    file: 'cross-covenant/CrossCovenantRef.runar.ts',
    method: 'verifyAndExtract',
    ctor: { sourceScriptHash: hash256(REFERENCED_OUTPUT) },
    args: { referencedOutput: REFERENCED_OUTPUT, expectedStateRoot: ROOT_BYTES, stateRootOffset: 11n },
  },
  {
    file: 'cross-covenant/CrossCovenantRef.runar.ts',
    method: 'verifyAndExtractNumeric',
    ctor: { sourceScriptHash: hash256(REFERENCED_OUTPUT) },
    args: { referencedOutput: REFERENCED_OUTPUT, expectedValue: 1000n, valueOffset: 0n, valueLen: 8n },
  },
  {
    file: 'convergence-proof/ConvergenceProof.runar.ts',
    method: 'proveConvergence',
    ctor: { rA: G2, rB: G },
    args: { deltaO: 1n },
  },
];

describe.each(STATELESS)('F-0201: $file $method', ({ file, method, ctor, args }) => {
  const artifact = compileExample(file);
  const contract = new RunarContract(artifact, positional(artifact.abi.constructor.params, { ...ctor, owner: OWNER.pubKey }));
  const locking = contract.getLockingScript();
  const unlock = (privKey: string, outputs: Outputs) =>
    contract.buildUnlockingScript(
      method,
      positional(methodAbi(artifact, method).params, { ...args, sig: sign(locking, outputs, privKey) }),
    );

  it('accepts the spend the owner signed', () => {
    const outputs = paying(OWNER.pubKey);
    expect(spend(locking, unlock(OWNER.privKey, outputs), outputs)).toEqual({ ok: true });
  });

  it('refuses a stranger who knows every public value and pays himself', () => {
    const outputs = paying(STRANGER.pubKey);
    expect(spend(locking, unlock(STRANGER.privKey, outputs), outputs).ok).toBe(false);
  });

  it("refuses the owner's published witness in a transaction that pays a stranger", () => {
    const published = unlock(OWNER.privKey, paying(OWNER.pubKey));
    expect(spend(locking, published, paying(STRANGER.pubKey)).ok).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Stateful: StateCovenant and StateCovenantMechanics
// ---------------------------------------------------------------------------

const ZERO = '00'.repeat(32);
const LEAF = 'aa'.repeat(32);
const SIBLINGS = ['01', '02', '03', '04'].map((b) => b.repeat(32));
const MERKLE_ROOT = SIBLINGS.reduce((node, sibling) => sha256(node + sibling), LEAF);

const advance = (newStateRoot: string, newBlockNumber: bigint): Values => ({
  newStateRoot,
  newBlockNumber,
  batchDataHash: hash256(ZERO + newStateRoot),
  preStateRoot: ZERO,
  proofFieldA: 3n,
  proofFieldB: 5n,
  proofFieldC: 15n,
  merkleLeaf: LEAF,
  merkleProof: SIBLINGS.join(''),
  merkleIndex: 0n,
});

/** Only the engine's verdict on the contract input counts as a refusal. */
const SCRIPT_REFUSED = /dry-run rejected the primary contract input|\(C8\): input 0: /;

describe.each([
  'state-covenant/StateCovenant.runar.ts',
  'state-covenant-mechanics/StateCovenantMechanics.runar.ts',
])('F-0200: %s advanceState', (file) => {
  const artifact = compileExample(file);
  const params = methodAbi(artifact, 'advanceState').params.filter((p) => !p.name.startsWith('_') && p.name !== 'txPreimage');

  async function deployed() {
    const provider = new MockProvider();
    const wallets = [OWNER, STRANGER].map((k) => new LocalSigner(k.privKey));
    for (const [i, key] of [OWNER, STRANGER].entries()) {
      provider.addUtxo(await wallets[i]!.getAddress(), {
        txid: String(i + 1).repeat(64), outputIndex: 0, satoshis: 500_000, script: buildP2PKHScript(key.pubKey),
      });
    }
    const ctor = { stateRoot: ZERO, blockNumber: 0n, verifyingKeyHash: MERKLE_ROOT, owner: OWNER.pubKey };
    const contract = new RunarContract(artifact, positional(artifact.abi.constructor.params, ctor));
    await contract.deploy(provider, wallets[0]!, { satoshis: 10_000 });
    const utxo = contract.getUtxo()!;
    /** One spend of the deployed output; returns the broadcast transaction. */
    const call = async (wallet: LocalSigner, values: Values) => {
      const before = provider.getBroadcastedTxs().length;
      await RunarContract.fromUtxo(artifact, utxo).call('advanceState', positional(params, values), provider, wallet, { dryRun: true });
      return Transaction.fromHex(provider.getBroadcastedTxs()[before]!);
    };
    return { owner: wallets[0]!, stranger: wallets[1]!, utxo, call };
  }

  it('accepts the advance the owner signed', async () => {
    const { owner, call } = await deployed();
    const tx = await call(owner, { ...advance('22'.repeat(32), 1n), sig: null });
    expect(tx.outputs[0]!.lockingScript.toHex()).toContain('22'.repeat(32));
    expect(tx.outputs[0]!.satoshis).toBe(10_000);
  });

  it('refuses a stranger who picks his own state root and block number', async () => {
    const { stranger, call } = await deployed();
    await expect(call(stranger, { ...advance('ee'.repeat(32), 1_000_000_000n), sig: null })).rejects.toThrow(SCRIPT_REFUSED);
  });

  it("refuses the owner's published signature with another state root", async () => {
    // The deploy is deterministic, so a second chain holds the same outpoint, still unspent.
    const seen = await deployed();
    const honest = await seen.call(seen.owner, { ...advance('22'.repeat(32), 1n), sig: null });
    const { stranger, utxo, call } = await deployed();
    expect(utxo).toEqual(seen.utxo);
    const sig = honest.inputs[0]!.unlockingScript!.chunks
      .map((c) => Buffer.from(c.data ?? []).toString('hex'))
      .find((d) => /^30[0-9a-f]{130,144}41$/.test(d));
    await expect(call(stranger, { ...advance('ee'.repeat(32), 2n), sig })).rejects.toThrow(SCRIPT_REFUSED);
  });
});
