#!/usr/bin/env npx tsx
/**
 * F-0448 cross-SDK call vector: a call with `CallOptions.outputs`, then a call
 * without options on the same contract object.
 *
 * Splitter.split() emits two continuations (count + 1 and count + 100), whose
 * states the caller names in `outputs`. The SDK tracks the first one, so the
 * following inc() must write count + 2. An SDK that keeps the state from before
 * the split writes count + 1 instead, which the covenant refuses.
 *
 * Everything is fixed (key, outpoints, amounts, MockProvider's default fee
 * rate), so every SDK given the same artifact, UTXOs and key must produce the
 * same bytes. split() is paid from the contract UTXO; the funding UTXO is
 * registered after it, so no SDK can pick it for the first call.
 *
 * Acceptance oracle: MockProvider's default broadcast validation runs @bsv/sdk
 * Spend on every input; `outputs-then-call.test.ts` re-checks that with Spend
 * directly.
 *
 * Run: `cd conformance && npx tsx sdk-call/generate-outputs-then-call.ts`
 * (`--check` re-derives and fails on drift without rewriting).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { serializeArtifact } from '../../packages/runar-compiler/src/artifact/assembler.js';
import { RunarContract } from '../../packages/runar-sdk/src/contract.js';
import { MockProvider } from '../../packages/runar-sdk/src/providers/mock.js';
import { LocalSigner } from '../../packages/runar-sdk/src/signers/local.js';
import { buildP2PKHScript } from '../../packages/runar-sdk/src/script-utils.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, '..', '..');
export const OUTPUTS_THEN_CALL_VECTOR_PATH = join(__dirname, 'outputs-then-call.json');

const SOURCE = 'conformance/sdk-call/Splitter.runar.ts';
const PRIV = '0000000000000000000000000000000000000000000000000000000000000001';
/** The states and amounts split() emits for count = 5. */
const OUTPUTS = [{ satoshis: 1_000, state: { count: 6 } }, { satoshis: 1_000, state: { count: 105 } }];

export async function buildOutputsThenCallVector(): Promise<Record<string, unknown>> {
  const signer = new LocalSigner(PRIV);
  const pubKey = await signer.getPublicKey();
  const address = await signer.getAddress();

  const r = compile(readFileSync(join(ROOT, SOURCE), 'utf8'), { fileName: basename(SOURCE) });
  if (!r.artifact) throw new Error(`compile failed: ${SOURCE}`);
  const compiled = r.artifact;
  const artifact = JSON.parse(serializeArtifact(compiled));
  artifact.buildTimestamp = '1970-01-01T00:00:00.000Z';

  const script = new RunarContract(compiled, [5n]).getLockingScript();
  const contractUtxo = { txid: '11'.repeat(32), outputIndex: 0, satoshis: 10_000, script };
  const fundingUtxo = { txid: '22'.repeat(32), outputIndex: 0, satoshis: 100_000, script: buildP2PKHScript(pubKey) };
  const options = () => ({
    outputs: OUTPUTS.map((o) => ({ satoshis: o.satoshis, state: { count: BigInt(o.state.count) } })),
  });

  const connect = () => {
    const provider = new MockProvider('testnet');
    provider.addContractUtxo('contract', contractUtxo);
    const contract = RunarContract.fromUtxo(compiled, contractUtxo);
    contract.connect(provider, signer);
    return { provider, contract };
  };

  const direct = connect();
  await direct.contract.call('split', [], options());
  direct.provider.addUtxo(address, fundingUtxo);
  await direct.contract.call('inc', []);
  const sent = direct.provider.getBroadcastedTxs();
  const validated = direct.provider.getValidationStats().validated;
  if (validated !== 3) throw new Error(`expected Spend validation of 3 inputs, got ${validated}`);

  const external = connect();
  const split = await external.contract.prepareCall('split', [], options());
  const splitTxHex = split.tx.toHex();
  await external.contract.finalizeCall(split, {});
  external.provider.addUtxo(address, fundingUtxo);
  const inc = await external.contract.prepareCall('inc', []);
  const incTxHex = inc.tx.toHex();
  await external.contract.finalizeCall(inc, {});
  if (external.provider.getBroadcastedTxs().join() !== sent.join()) {
    throw new Error('finalizeCall and call built different transactions');
  }

  return {
    vector_version: 1,
    notes:
      'F-0448 cross-SDK vector: the call after a call with CallOptions.outputs. Load the artifact, build the contract ' +
      'from contractUtxo, connect a provider and the privKeyHex signer, and call `split` without args and with ' +
      '`outputs`. Then register fundingUtxo for the signer address and call `inc` without args or options on the same ' +
      'contract object. Assert: the broadcast tx hex of both calls; the prepared tx hex and sighash of both, and the ' +
      'broadcast tx hex when each is finalized without signatures; and that the tracked count is 6 after `split` and 7 ' +
      'after `inc`. Generated by conformance/sdk-call/generate-outputs-then-call.ts (MockProvider Spend-validated every ' +
      'input); replayed through @bsv/sdk Spend by conformance/sdk-call/outputs-then-call.test.ts.',
    source: SOURCE,
    artifact,
    privKeyHex: PRIV,
    pubKeyHex: pubKey,
    contractUtxo,
    fundingUtxo,
    outputs: OUTPUTS,
    split: { preparedTxHex: splitTxHex, sighash: split.sighash, broadcastTxHex: sent[0]! },
    inc: { preparedTxHex: incTxHex, sighash: inc.sighash, broadcastTxHex: sent[1]! },
  };
}

async function main(): Promise<void> {
  const want = JSON.stringify(await buildOutputsThenCallVector(), null, 2) + '\n';
  if (process.argv.includes('--check')) {
    if (readFileSync(OUTPUTS_THEN_CALL_VECTOR_PATH, 'utf8') !== want) {
      console.error(`drift: ${OUTPUTS_THEN_CALL_VECTOR_PATH} differs from a fresh derivation`);
      process.exit(1);
    }
    console.log('outputs-then-call vector up to date');
    return;
  }
  writeFileSync(OUTPUTS_THEN_CALL_VECTOR_PATH, want);
  console.log(`wrote ${OUTPUTS_THEN_CALL_VECTOR_PATH}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void main();
}
