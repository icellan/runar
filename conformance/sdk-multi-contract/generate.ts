#!/usr/bin/env npx tsx
/**
 * F-0158 multi-contract call vector: one transaction spending three covenant
 * UTXOs from three different artifacts, assembled by the TS SDK's
 * `assembleMultiContractCall` (packages/runar-sdk/src/multi-contract.ts).
 *
 *   input 0  BumpToken.bump   stateful: SDK-supplied change + trailing preimage + selector
 *   input 1  P2PKH.unlock     stateless, no preimage at all
 *   input 2  StatelessCov.spend  stateless, the preimage is a USER arg
 *
 * Two variants: `null-preimage` (input 2's SigHashPreimage arg is null and
 * resolved in place) and `concrete-preimage` (the caller passes the preimage
 * computed by the first assembly as a concrete value; all three inputs are
 * kept, so this variant also re-checks the P2PKH layout). Before F-0158 a
 * stateless input got an extra trailing preimage push, which made input 1 (and
 * input 2 in the concrete variant) unspendable.
 *
 * `signatureFirst` (F-0204) is a second call: SigThenPre.spend, which checks its
 * signature before the preimage, next to a P2PKH input. Its transaction is the
 * `sigFirstFunded` case of sdk-call/script-code-params.json, which all seven SDKs
 * replay through call().
 *
 * multi-contract.ts is TS-only: no other SDK implements it, so there is no
 * peer tier to agree with. The oracle is the script engine: the generator
 * refuses to write a vector whose inputs do not all validate on @bsv/sdk
 * Spend, and `sdk-multi-contract.test.ts` replays every input of the
 * committed bytes on Spend and reassembles them from scratch. Signing is
 * LocalSigner (RFC 6979), so the bytes are deterministic.
 *
 * Run: `cd conformance && npx tsx sdk-multi-contract/generate.ts` (`--check`
 * re-derives and fails on drift without rewriting).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Hash, LockingScript, Spend, Transaction, Utils } from '@bsv/sdk';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { RunarContract } from '../../packages/runar-sdk/src/contract.js';
import {
  assembleMultiContractCall,
  buildContractUnlockSkeleton,
  type MultiContractCallInput,
} from '../../packages/runar-sdk/src/multi-contract.js';
import { LocalSigner } from '../../packages/runar-sdk/src/signers/local.js';
import type { RunarArtifact } from '../../packages/runar-ir-schema/src/index.js';
import { SCRIPT_CODE_SHAPES } from '../sdk-call/script-code/shapes.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
export const VECTOR_PATH = join(__dirname, 'vectors.json');

const SOURCES = {
  token: 'BumpToken.runar.ts',
  p2pkh: 'P2PKH.runar.ts',
  cov: 'StatelessCov.runar.ts',
} as const;
const PRIV = '0000000000000000000000000000000000000000000000000000000000000001';
const COV_TAG = 7n;

function compileHere(file: string, source = readFileSync(join(__dirname, file), 'utf8')): RunarArtifact {
  const r = compile(source, { fileName: file });
  if (!r.artifact) throw new Error(`compile failed for ${file}: ${JSON.stringify(r.diagnostics)}`);
  return r.artifact;
}

export interface VectorUtxo {
  txid: string;
  outputIndex: number;
  satoshis: number;
  script: string;
}

export interface VectorVariant {
  name: string;
  txHex: string;
  unlockingScripts: string[];
  preimages: string[];
  skeletonLengths: number[];
}

export interface Vector {
  vector_version: number;
  sources: string[];
  privKeyHex: string;
  pubKeyHex: string;
  changePKHHex: string;
  utxos: VectorUtxo[];
  outputs: Array<{ satoshis: number; script: string }>;
  variants: VectorVariant[];
  signatureFirst: Omit<VectorVariant, 'name'> & { utxos: VectorUtxo[]; outputs: Vector['outputs'] };
}

/** Run input `i` of `txHex` on @bsv/sdk's Spend (real ECDSA, real BIP-143, clean stack). */
export function spendInput(txHex: string, i: number, utxo: VectorUtxo): { valid: boolean; error?: string } {
  const tx = Transaction.fromHex(txHex);
  const input = tx.inputs[i]!;
  try {
    const spend = new Spend({
      sourceTXID: input.sourceTXID!,
      sourceOutputIndex: input.sourceOutputIndex,
      sourceSatoshis: utxo.satoshis,
      lockingScript: LockingScript.fromHex(utxo.script),
      transactionVersion: tx.version,
      otherInputs: tx.inputs.filter((_, j) => j !== i),
      outputs: tx.outputs,
      inputIndex: i,
      unlockingScript: input.unlockingScript!,
      inputSequence: input.sequence ?? 0xffffffff,
      lockTime: tx.lockTime,
    });
    return { valid: spend.validate() };
  } catch (e) {
    return { valid: false, error: e instanceof Error ? e.message : String(e) };
  }
}

/** The three-input call, built fresh. `covPreimage` is input 2's SigHashPreimage arg. */
export async function buildInputs(covPreimage: string | null) {
  const tokenArtifact = compileHere(SOURCES.token);
  const p2pkhArtifact = compileHere(SOURCES.p2pkh);
  const covArtifact = compileHere(SOURCES.cov);
  const signer = new LocalSigner(PRIV);
  const pubKey = await signer.getPublicKey();
  const changePKH = Utils.toHex(Hash.hash160(Utils.toArray(pubKey, 'hex')));

  const token = new RunarContract(tokenArtifact, [pubKey, 5n]);
  const p2pkh = new RunarContract(p2pkhArtifact, [changePKH]);
  const cov = new RunarContract(covArtifact, [COV_TAG]);
  const utxos: VectorUtxo[] = [
    { txid: 'aa'.repeat(32), outputIndex: 0, satoshis: 5000, script: token.getLockingScript() },
    { txid: 'bb'.repeat(32), outputIndex: 1, satoshis: 3000, script: p2pkh.getLockingScript() },
    { txid: 'cc'.repeat(32), outputIndex: 2, satoshis: 4000, script: cov.getLockingScript() },
  ];
  const tokenNext = new RunarContract(tokenArtifact, [pubKey, 5n]);
  tokenNext.setState({ owner: pubKey, value: 6n });
  // BumpToken.bump hashes [continuation, P2PKH change]; the stateless inputs
  // commit to nothing about the outputs beyond their own preimage check.
  const outputs = [
    { satoshis: 2000, script: tokenNext.getLockingScript() },
    { satoshis: 1000, script: '76a914' + changePKH + '88ac' },
  ];
  const inputs: MultiContractCallInput[] = [
    {
      contract: token, method: 'bump', args: [null, 2000n], utxo: utxos[0],
      signer, changePKH, changeAmount: 1000n,
    },
    { contract: p2pkh, method: 'unlock', args: [null, pubKey], utxo: utxos[1], signer },
    { contract: cov, method: 'spend', args: [COV_TAG, covPreimage], utxo: utxos[2] },
  ];
  return { inputs, outputs, utxos, pubKey, changePKH };
}

async function buildVariant(name: string, covPreimage: string | null): Promise<VectorVariant> {
  const { inputs, outputs } = await buildInputs(covPreimage);
  // dryRun off: the byte comparison in the test must report a diff, not an
  // assembler throw. The engine check is spendInput(), run on every input below
  // and again by the test.
  const a = await assembleMultiContractCall(inputs, outputs, { dryRun: false });
  return {
    name,
    txHex: a.txHex,
    unlockingScripts: a.unlocks,
    preimages: a.preimages,
    skeletonLengths: inputs.map((inp) => buildContractUnlockSkeleton(inp).length),
  };
}

/** F-0204: a null Sig that is checked before the preimage, next to a P2PKH input. */
async function buildSignatureFirst(): Promise<Vector['signatureFirst']> {
  const signer = new LocalSigner(PRIV);
  const pubKey = await signer.getPublicKey();
  const pkh = Utils.toHex(Hash.hash160(Utils.toArray(pubKey, 'hex')));
  const { name, source } = SCRIPT_CODE_SHAPES.find((s) => s.name === 'SigThenPre')!;
  const contract = new RunarContract(compileHere(`${name}.runar.ts`, source), [pubKey]);
  const p2pkh = new RunarContract(compileHere(SOURCES.p2pkh), [pkh]);
  const utxos: VectorUtxo[] = [
    { txid: '31'.repeat(32), outputIndex: 0, satoshis: 5000, script: contract.getLockingScript() },
    { txid: '22'.repeat(32), outputIndex: 1, satoshis: 50000, script: p2pkh.getLockingScript() },
  ];
  const outputs = [{ satoshis: 54910, script: p2pkh.getLockingScript() }];
  const inputs: MultiContractCallInput[] = [
    { contract, method: 'spend', args: [null, null], utxo: utxos[0], signer },
    { contract: p2pkh, method: 'unlock', args: [null, pubKey], utxo: utxos[1], signer },
  ];
  const a = await assembleMultiContractCall(inputs, outputs, { dryRun: false });
  return {
    utxos,
    outputs,
    txHex: a.txHex,
    unlockingScripts: a.unlocks,
    preimages: a.preimages,
    skeletonLengths: inputs.map((inp) => buildContractUnlockSkeleton(inp).length),
  };
}

export async function buildVector(): Promise<Vector> {
  const { outputs, utxos, pubKey, changePKH } = await buildInputs(null);
  const nullVariant = await buildVariant('null-preimage', null);
  // BIP-143 preimages never cover unlocking scripts, so input 2's preimage from
  // the first assembly is the correct concrete value for the same tx shape.
  const concreteVariant = await buildVariant('concrete-preimage', nullVariant.preimages[2]!);
  return {
    vector_version: 1,
    sources: Object.values(SOURCES).map((f) => `conformance/sdk-multi-contract/${f}`),
    privKeyHex: PRIV,
    pubKeyHex: pubKey,
    changePKHHex: changePKH,
    utxos,
    outputs,
    variants: [nullVariant, concreteVariant],
    signatureFirst: await buildSignatureFirst(),
  };
}

async function main(): Promise<void> {
  const vector = await buildVector();
  const rendered = JSON.stringify(vector, null, 2) + '\n';
  if (process.argv.includes('--check')) {
    if (readFileSync(VECTOR_PATH, 'utf8') !== rendered) {
      console.error(`drift: ${VECTOR_PATH} differs from a fresh derivation`);
      process.exit(1);
    }
    console.log('sdk-multi-contract vector up to date');
    return;
  }
  const calls = [
    ...vector.variants.map((v) => ({ ...v, utxos: vector.utxos })),
    { ...vector.signatureFirst, name: 'signature-first' },
  ];
  for (const v of calls) {
    v.utxos.forEach((u, i) => {
      const r = spendInput(v.txHex, i, u);
      if (!r.valid) throw new Error(`refusing to write: ${v.name} input ${i} fails Spend: ${r.error ?? 'invalid'}`);
    });
  }
  writeFileSync(VECTOR_PATH, rendered);
  console.log(`wrote ${VECTOR_PATH}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void main();
}
