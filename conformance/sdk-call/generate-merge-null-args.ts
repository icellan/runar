#!/usr/bin/env npx tsx
/**
 * F-0463 cross-SDK call vector: `null` in `additionalContractInputArgs`.
 *
 * TwoKeyMerge.merge(referee: PubKey, sig: Sig, owner: PubKey) spends two
 * contract UTXOs into one continuation. The primary args and the per-input args
 * of the second contract input both name `referee` and leave `sig` and `owner`
 * null. The SDK must sign `sig` for each input and take `owner` from the signer.
 *
 * Everything is fixed (key, outpoints, amounts, MockProvider's default fee
 * rate), so every SDK given the same artifact, UTXOs and key must produce the
 * same bytes.
 *
 * Acceptance oracle: MockProvider's default broadcast validation runs @bsv/sdk
 * Spend on every input; `merge-null-args.test.ts` re-checks that with Spend
 * directly.
 *
 * Run: `cd conformance && npx tsx sdk-call/generate-merge-null-args.ts`
 * (`--check` re-derives and fails on drift without rewriting).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { BigNumber, ECDSA, PrivateKey } from '@bsv/sdk';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { serializeArtifact } from '../../packages/runar-compiler/src/artifact/assembler.js';
import { RunarContract } from '../../packages/runar-sdk/src/contract.js';
import { MockProvider } from '../../packages/runar-sdk/src/providers/mock.js';
import { LocalSigner } from '../../packages/runar-sdk/src/signers/local.js';
import { buildP2PKHScript } from '../../packages/runar-sdk/src/script-utils.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, '..', '..');
export const MERGE_NULL_ARGS_VECTOR_PATH = join(__dirname, 'merge-null-args.json');

const SOURCE = 'conformance/sdk-call/TwoKeyMerge.runar.ts';
const PRIV = '0000000000000000000000000000000000000000000000000000000000000001';
/** The public key of private key 2; it signs nothing here. */
const REFEREE = '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5';
const METHOD = 'merge';
/** null = supplied by the SDK. */
const ARGS = [REFEREE, null, null];

export async function buildMergeNullArgsVector(): Promise<Record<string, unknown>> {
  const signer = new LocalSigner(PRIV);
  const pubKey = await signer.getPublicKey();
  const address = await signer.getAddress();

  const r = compile(readFileSync(join(ROOT, SOURCE), 'utf8'), { fileName: basename(SOURCE) });
  if (!r.artifact) throw new Error(`compile failed: ${SOURCE}`);
  const compiled = r.artifact;
  const artifact = JSON.parse(serializeArtifact(compiled));
  artifact.buildTimestamp = '1970-01-01T00:00:00.000Z';

  const script = new RunarContract(compiled, [0n, REFEREE, pubKey]).getLockingScript();
  const contractUtxo = { txid: '11'.repeat(32), outputIndex: 0, satoshis: 10_000, script };
  const extraContractUtxo = { txid: '33'.repeat(32), outputIndex: 1, satoshis: 10_000, script };
  const fundingUtxo = { txid: '22'.repeat(32), outputIndex: 0, satoshis: 100_000, script: buildP2PKHScript(pubKey) };

  const connect = () => {
    const provider = new MockProvider('testnet');
    provider.addContractUtxo('primary', contractUtxo);
    provider.addContractUtxo('extra', extraContractUtxo);
    provider.addUtxo(address, fundingUtxo);
    const contract = RunarContract.fromUtxo(compiled, contractUtxo);
    contract.connect(provider, signer);
    const broadcast = () => {
      const validated = provider.getValidationStats().validated;
      if (validated !== 3) throw new Error(`expected Spend validation of 3 inputs, got ${validated}`);
      return provider.getBroadcastedTxs()[0]!;
    };
    return { contract, broadcast };
  };
  const options = () => ({
    additionalContractInputs: [extraContractUtxo],
    additionalContractInputArgs: [[...ARGS]],
    newState: { count: 1n },
  });

  const direct = connect();
  await direct.contract.call(METHOD, [...ARGS], options());
  const broadcastTxHex = direct.broadcast();

  const external = connect();
  const prepared = await external.contract.prepareCall(METHOD, [...ARGS], options());
  const preparedTxHex = prepared.tx.toHex();
  // The external signer: it signs the sighash of input 0 and nothing else.
  const key = PrivateKey.fromString(PRIV, 'hex');
  const signature = `${ECDSA.sign(new BigNumber(prepared.sighash, 16), key, true).toDER('hex') as string}41`;
  await external.contract.finalizeCall(prepared, { 1: signature });
  if (external.broadcast() !== broadcastTxHex) throw new Error('finalizeCall and call built different transactions');

  return {
    vector_version: 1,
    notes:
      'F-0463 cross-SDK vector: null in additionalContractInputArgs. Load the artifact, build the contract from ' +
      'contractUtxo, connect a provider and the privKeyHex signer, register fundingUtxo for the signer address, and ' +
      'call `method` with `args` (null = supplied by the SDK), additional contract input extraContractUtxo with ' +
      '`extraArgs` as its per-input args, and `newState`. Assert: the broadcast tx hex of call(), and, for SDKs whose ' +
      'prepareCall takes per-input args, the prepared tx hex and sighash and the broadcast tx hex of finalizeCall() ' +
      'with `signature` for argument 1. The Zig prepareCall refuses per-input args (N-277), so Zig replays call() ' +
      'only. The vector does not cover a null per-input Sig or allPrevouts in a slot the primary args set. ' +
      'Generated by conformance/sdk-call/generate-merge-null-args.ts (MockProvider Spend-validated every input); ' +
      'replayed through @bsv/sdk Spend by conformance/sdk-call/merge-null-args.test.ts.',
    source: SOURCE,
    artifact,
    privKeyHex: PRIV,
    pubKeyHex: pubKey,
    contractUtxo,
    extraContractUtxo,
    fundingUtxo,
    method: METHOD,
    args: ARGS,
    extraArgs: ARGS,
    newState: { count: 1 },
    preparedTxHex,
    sighash: prepared.sighash,
    signature,
    broadcastTxHex,
  };
}

async function main(): Promise<void> {
  const want = JSON.stringify(await buildMergeNullArgsVector(), null, 2) + '\n';
  if (process.argv.includes('--check')) {
    if (readFileSync(MERGE_NULL_ARGS_VECTOR_PATH, 'utf8') !== want) {
      console.error(`drift: ${MERGE_NULL_ARGS_VECTOR_PATH} differs from a fresh derivation`);
      process.exit(1);
    }
    console.log('merge-null-args vector up to date');
    return;
  }
  writeFileSync(MERGE_NULL_ARGS_VECTOR_PATH, want);
  console.log(`wrote ${MERGE_NULL_ARGS_VECTOR_PATH}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void main();
}
