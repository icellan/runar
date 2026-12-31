#!/usr/bin/env npx tsx
/**
 * F-0448 cross-SDK call vector for array state: a call, the same call with
 * `CallOptions.outputs`, then a call without options, on one contract object.
 *
 * GridBump.bump() adds 1 to grid[0], from [1, 2]. The first call leaves the SDK
 * with the scalars `grid__0` = 2 and `grid__1` = 2 next to the grouped `grid`.
 * The second call names its state in `outputs`, as `{ grid: [3, 2] }`. The third
 * must write [4, 2]. An SDK that keeps the scalars of the first call builds the
 * third from [2, 2] and writes [3, 2], which the covenant refuses.
 *
 * Everything is fixed (key, outpoints, amounts, MockProvider's default fee
 * rate), so every SDK given the same artifact, UTXOs and key must produce the
 * same bytes. Each funding UTXO is registered just before its call and is larger
 * than the ones before it, so largest-first selection always takes the new one.
 *
 * Acceptance oracle: MockProvider's default broadcast validation runs @bsv/sdk
 * Spend on every input; `array-outputs-then-call.test.ts` re-checks that with
 * Spend directly.
 *
 * Run: `cd conformance && npx tsx sdk-call/generate-array-outputs-then-call.ts`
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
export const ARRAY_OUTPUTS_VECTOR_PATH = join(__dirname, 'array-outputs-then-call.json');

const SOURCE = 'conformance/sdk-call/GridBump.runar.ts';
const PRIV = '0000000000000000000000000000000000000000000000000000000000000001';
/** The amount every bump() keeps, and the state its second call emits. */
const CONTRACT_SATOSHIS = 10_000;
const OUTPUTS = [{ satoshis: CONTRACT_SATOSHIS, state: { grid: [3, 2] } }];
const STEPS = ['first', 'withOutputs', 'after'] as const;

export async function buildArrayOutputsVector(): Promise<Record<string, unknown>> {
  const signer = new LocalSigner(PRIV);
  const pubKey = await signer.getPublicKey();
  const address = await signer.getAddress();

  const r = compile(readFileSync(join(ROOT, SOURCE), 'utf8'), { fileName: basename(SOURCE) });
  if (!r.artifact) throw new Error(`compile failed: ${SOURCE}: ${JSON.stringify(r.diagnostics)}`);
  const compiled = r.artifact;
  const artifact = JSON.parse(serializeArtifact(compiled));
  artifact.buildTimestamp = '1970-01-01T00:00:00.000Z';

  const contractUtxo = {
    txid: '11'.repeat(32), outputIndex: 0, satoshis: CONTRACT_SATOSHIS,
    script: new RunarContract(compiled, []).getLockingScript(),
  };
  const fundingUtxos = [100_000, 200_000, 300_000].map((satoshis, i) => ({
    txid: `${i + 2}${i + 2}`.repeat(32), outputIndex: 0, satoshis, script: buildP2PKHScript(pubKey),
  }));
  const options = (step: string) =>
    step === 'withOutputs'
      ? { outputs: OUTPUTS.map((o) => ({ satoshis: o.satoshis, state: { grid: o.state.grid.map(BigInt) } })) }
      : undefined;

  const connect = () => {
    const provider = new MockProvider('testnet');
    provider.addContractUtxo('contract', contractUtxo);
    const contract = RunarContract.fromUtxo(compiled, contractUtxo);
    contract.connect(provider, signer);
    return { provider, contract };
  };

  const direct = connect();
  const external = connect();
  const calls: Record<string, unknown> = {};
  for (const [i, step] of STEPS.entries()) {
    direct.provider.addUtxo(address, fundingUtxos[i]!);
    await direct.contract.call('bump', [], options(step));
    const sent = direct.provider.getBroadcastedTxs()[i]!;

    external.provider.addUtxo(address, fundingUtxos[i]!);
    const prepared = await external.contract.prepareCall('bump', [], options(step));
    calls[step] = { preparedTxHex: prepared.tx.toHex(), sighash: prepared.sighash, broadcastTxHex: sent };
    await external.contract.finalizeCall(prepared, {});
    if (external.provider.getBroadcastedTxs()[i] !== sent) {
      throw new Error(`${step}: finalizeCall and call built different transactions`);
    }
  }
  const validated = direct.provider.getValidationStats().validated;
  if (validated !== 6) throw new Error(`expected Spend validation of 6 inputs, got ${validated}`);

  return {
    vector_version: 1,
    notes:
      'F-0448 cross-SDK vector: array state after a call with CallOptions.outputs. Load the artifact, build the ' +
      'contract from contractUtxo, connect a provider and the privKeyHex signer, and call `bump` without args three ' +
      'times on the same contract object: `first` without options, `withOutputs` with `outputs`, `after` without ' +
      'options. Before call i register fundingUtxos[i] for the signer address. Assert: the broadcast tx hex of each ' +
      'call; the prepared tx hex and sighash of each, and the broadcast tx hex when each is finalized without ' +
      'signatures; and that the tracked grid is [2, 2], [3, 2] and [4, 2]. Generated by ' +
      'conformance/sdk-call/generate-array-outputs-then-call.ts (MockProvider Spend-validated every input); replayed ' +
      'through @bsv/sdk Spend by conformance/sdk-call/array-outputs-then-call.test.ts.',
    source: SOURCE,
    artifact,
    privKeyHex: PRIV,
    pubKeyHex: pubKey,
    contractUtxo,
    fundingUtxos,
    outputs: OUTPUTS,
    ...calls,
  };
}

async function main(): Promise<void> {
  const want = JSON.stringify(await buildArrayOutputsVector(), null, 2) + '\n';
  if (process.argv.includes('--check')) {
    if (readFileSync(ARRAY_OUTPUTS_VECTOR_PATH, 'utf8') !== want) {
      console.error(`drift: ${ARRAY_OUTPUTS_VECTOR_PATH} differs from a fresh derivation`);
      process.exit(1);
    }
    console.log('array-outputs-then-call vector up to date');
    return;
  }
  writeFileSync(ARRAY_OUTPUTS_VECTOR_PATH, want);
  console.log(`wrote ${ARRAY_OUTPUTS_VECTOR_PATH}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void main();
}
