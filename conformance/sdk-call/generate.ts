#!/usr/bin/env npx tsx
/**
 * N-038 cross-SDK call vector: a stateful `@sighash SINGLE|FORKID` call that
 * carries a change output.
 *
 * Under BIP-143 SINGLE the contract input's preimage commits hashOutputs to
 * hash256(output[0]) only and zeroes hashSequence, so the preimage — and with
 * it the whole input-0 unlocking script — depends only on the inputs and on
 * the continuation output, NOT on the change amount or the fee policy. Every
 * SDK given the same artifact, contract UTXO, funding UTXO and key must
 * therefore push byte-identical input-0 unlocking bytes, and must push NO
 * `_changePKH` / `_changeAmount` (the SINGLE method's ABI declares none).
 *
 * TypeScript is the reference producer. The recorded call tx is replayed
 * through @bsv/sdk Spend in `sdk-call.test.ts` (accept, plus tampered
 * output[0] rejects), so the vector's bytes are checked by the consensus
 * interpreter, not only by the SDK that wrote them. Each other tier loads this
 * file, builds the same call through its own SDK, and asserts equality.
 *
 * Run: `cd conformance && npx tsx sdk-call/generate.ts` (`--check` re-derives
 * and fails on drift without rewriting).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Transaction, UnlockingScript, Utils, Hash } from '@bsv/sdk';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { serializeArtifact } from '../../packages/runar-compiler/src/artifact/assembler.js';
import { RunarContract } from '../../packages/runar-sdk/src/contract.js';
import { MockProvider } from '../../packages/runar-sdk/src/providers/mock.js';
import { LocalSigner } from '../../packages/runar-sdk/src/signers/local.js';
import { buildP2PKHScript } from '../../packages/runar-sdk/src/script-utils.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, '..', '..');
export const VECTOR_PATH = join(__dirname, 'sighash-single-stateful.json');

/**
 * A mutate-only contract, twice: as the compiler emits it today, with the
 * hidden `_spentOutpointHash` state field, and as it emitted it before
 * 2026-12-28, without the field. Outputs locked by the old script stay
 * spendable, so every SDK must still call an artifact that lacks the field.
 * The old artifact cannot be compiled again; it lives in its vector file.
 */
export const COUNTER_VECTOR_PATH = join(__dirname, 'mutate-only-counter.json');
export const OLD_COUNTER_VECTOR_PATH = join(__dirname, 'mutate-only-counter-without-outpoint-field.json');

const SOURCE = 'conformance/sdk-call/SingleCounter.runar.ts';
const COUNTER_SOURCE = 'examples/ts/stateful-counter/Counter.runar.ts';
const PRIV = '0000000000000000000000000000000000000000000000000000000000000001';
const CONTRACT_TXID = 'aa'.repeat(32);
const FUNDING_TXID = 'bb'.repeat(32);
const CONTRACT_SATS = 10_000;
const FUNDING_SATS = 100_000;

/** The canonical artifact JSON (bigints as `"<n>n"`), as every SDK loads it. */
function compileArtifact(source: string): Record<string, unknown> {
  const r = compile(readFileSync(join(ROOT, source), 'utf8'), { fileName: basename(source) });
  if (!r.artifact) throw new Error('compile failed');
  const artifact = JSON.parse(serializeArtifact(r.artifact));
  // The only non-deterministic artifact field; pinned so the vector is reproducible.
  artifact.buildTimestamp = '1970-01-01T00:00:00.000Z';
  return artifact;
}

export async function buildVector(): Promise<Record<string, unknown>> {
  return callVector(SOURCE, compileArtifact(SOURCE), 'bump', '');
}

export async function buildCounterVector(): Promise<Record<string, unknown>> {
  return callVector(COUNTER_SOURCE, compileArtifact(COUNTER_SOURCE), 'increment',
    'The contract is mutate-only, so its last state field is the hidden _spentOutpointHash. ');
}

export async function buildOldCounterVector(): Promise<Record<string, unknown>> {
  const { artifact } = JSON.parse(readFileSync(OLD_COUNTER_VECTOR_PATH, 'utf8'));
  return callVector(COUNTER_SOURCE, artifact, 'increment',
    'The artifact was compiled before 2026-12-28 and has no _spentOutpointHash state field; ' +
      'generate.ts keeps it as it is and re-derives only the call. ');
}

async function callVector(source: string, artifactJson: Record<string, unknown>, method: string, note: string): Promise<Record<string, unknown>> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const artifact = artifactJson as any;

  const lockingHex = new RunarContract(artifact, [0n]).getLockingScript();
  const signer = new LocalSigner(PRIV);
  const pubKey = await signer.getPublicKey();
  const address = await signer.getAddress();
  const changePKH = Utils.toHex(Hash.hash160(Utils.toArray(pubKey, 'hex')));
  const contractUtxo = { txid: CONTRACT_TXID, outputIndex: 0, satoshis: CONTRACT_SATS, script: lockingHex };
  const fundingUtxo = { txid: FUNDING_TXID, outputIndex: 1, satoshis: FUNDING_SATS, script: buildP2PKHScript(pubKey) };

  const provider = new MockProvider('testnet');
  provider.addUtxo(address, fundingUtxo);
  provider.addContractUtxo(lockingHex, contractUtxo);
  const contract = RunarContract.fromUtxo(artifact, contractUtxo);
  await contract.call(method, [], provider, signer);
  const tx = Transaction.fromHex(provider.getBroadcastedTxs()[0]!);

  const unlock = tx.inputs[0]!.unlockingScript!;
  let preimage: number[] = [];
  for (const c of UnlockingScript.fromHex(unlock.toHex()).chunks) {
    if (c.data && c.data.length > preimage.length) preimage = c.data;
  }
  return {
    vector_version: 1,
    notes:
      `N-038 cross-SDK vector. ${note}Build the \`${method}\` call (no args) on the contract UTXO with the funding UTXO, ` +
      'signing with privKeyHex (change to the same key). Assert: input 0 unlocking script == expected.input0UnlockingHex ' +
      '(it carries no _changePKH/_changeAmount push), output 0 == expected.output0, the tx has expected.outputCount ' +
      'outputs (continuation + change), and contract state count == expected.newCount. The change value and fee are ' +
      'tier policy and are NOT pinned: SINGLE does not commit them. Generated by conformance/sdk-call/generate.ts; ' +
      'replayed through @bsv/sdk Spend by conformance/sdk-call/sdk-call.test.ts.',
    source,
    artifact,
    constructorArgs: { count: '0' },
    privKeyHex: PRIV,
    pubKeyHex: pubKey,
    changePKHHex: changePKH,
    contractUtxo,
    fundingUtxo,
    method,
    args: [],
    expected: {
      sigHashType: 0x43,
      methodParams: artifact.abi.methods.find((m: { name: string }) => m.name === method).params.map((p: { name: string }) => p.name),
      input0UnlockingHex: unlock.toHex(),
      preimageHex: Utils.toHex(preimage),
      output0: { satoshis: tx.outputs[0]!.satoshis, scriptHex: tx.outputs[0]!.lockingScript.toHex() },
      outputCount: tx.outputs.length,
      newCount: '1',
      referenceTxHex: tx.toHex(),
    },
  };
}

export const IR_PATH = join(__dirname, 'expected-ir.json');
export const SCRIPT_PATH = join(__dirname, 'expected-script.hex');

/**
 * The fold-OFF compiler pins every tier's N-038 compiler test compares
 * against (canonical conformance IR: sorted keys, no sourceLoc; and the script
 * hex). Fold ON emits the same bytes for this contract.
 */
export function buildCompilerPins(): { ir: string; script: string } {
  const src = readFileSync(join(ROOT, SOURCE), 'utf8');
  const r = compile(src, { fileName: 'SingleCounter.runar.ts', disableConstantFolding: true });
  if (!r.artifact || !r.anf) throw new Error('compile failed');
  const canon = (x: unknown): unknown => {
    if (typeof x === 'bigint') return Number(x);
    if (Array.isArray(x)) return x.map(canon);
    if (x && typeof x === 'object') {
      const o: Record<string, unknown> = {};
      for (const k of Object.keys(x).sort()) if (k !== 'sourceLoc') o[k] = canon((x as Record<string, unknown>)[k]);
      return o;
    }
    return x;
  };
  return { ir: JSON.stringify(canon(r.anf), null, 2) + '\n', script: r.artifact.script + '\n' };
}

async function main(): Promise<void> {
  const json = async (v: Promise<Record<string, unknown>>) => JSON.stringify(await v, null, 2) + '\n';
  const pins = buildCompilerPins();
  const outputs: Array<[string, string]> = [
    [VECTOR_PATH, await json(buildVector())],
    [COUNTER_VECTOR_PATH, await json(buildCounterVector())],
    [OLD_COUNTER_VECTOR_PATH, await json(buildOldCounterVector())],
    [IR_PATH, pins.ir],
    [SCRIPT_PATH, pins.script],
  ];
  if (process.argv.includes('--check')) {
    let drift = false;
    for (const [p, want] of outputs) {
      if (readFileSync(p, 'utf8') !== want) {
        console.error(`drift: ${p} differs from a fresh derivation`);
        drift = true;
      }
    }
    if (drift) process.exit(1);
    console.log('sdk-call vector and compiler pins up to date');
    return;
  }
  for (const [p, want] of outputs) {
    writeFileSync(p, want);
    console.log(`wrote ${p}`);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void main();
}
