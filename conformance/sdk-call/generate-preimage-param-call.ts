#!/usr/bin/env npx tsx
/**
 * F-0262 cross-SDK call vector: methods of a contract WITHOUT mutable state
 * whose ABI carries a SigHashPreimage param.
 *
 * Two contracts: CovenantVault (a SmartContract that calls checkPreimage) and
 * TwoClaims (a StatefulSmartContract with only readonly fields). The SDK, not
 * the caller, supplies the preimage of the spend, in the declared slot; a
 * method selector, if any, follows it. Neither contract gets a continuation.
 *
 * Everything is fixed (key, outpoints, amounts, MockProvider's default fee
 * rate), so every SDK given the same artifact, UTXOs and key must produce the
 * same prepared tx, sighash and broadcast tx.
 *
 * Acceptance oracle: MockProvider's default broadcast validation runs @bsv/sdk
 * Spend on every input; `preimage-param-call.test.ts` re-checks that with Spend
 * directly.
 *
 * Run: `cd conformance && npx tsx sdk-call/generate-preimage-param-call.ts`
 * (`--check` re-derives and fails on drift without rewriting).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { BigNumber, ECDSA, Hash, PrivateKey, Script, TransactionSignature } from '@bsv/sdk';
import type { Transaction } from '@bsv/sdk';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { serializeArtifact } from '../../packages/runar-compiler/src/artifact/assembler.js';
import { RunarContract } from '../../packages/runar-sdk/src/contract.js';
import { MockProvider } from '../../packages/runar-sdk/src/providers/mock.js';
import { LocalSigner } from '../../packages/runar-sdk/src/signers/local.js';
import { buildP2PKHScript } from '../../packages/runar-sdk/src/script-utils.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, '..', '..');
export const PREIMAGE_PARAM_VECTOR_PATH = join(__dirname, 'preimage-param-call.json');

const PRIV = '0000000000000000000000000000000000000000000000000000000000000001';
const RECIPIENT = '11'.repeat(20);
const PAYOUT = 1_000;

interface CaseSpec {
  contract: 'covenantVault' | 'twoClaims';
  method: string;
  /** null = supplied by the SDK (a Sig is signed, a SigHashPreimage computed). */
  args: Array<number | null>;
  terminalOutputs?: Array<{ scriptHex: string; satoshis: number }>;
  funded: boolean;
}

const CASES: Record<string, CaseSpec> = {
  covenantSpend: {
    contract: 'covenantVault',
    method: 'spend',
    args: [null, null],
    terminalOutputs: [{ scriptHex: `76a914${RECIPIENT}88ac`, satoshis: PAYOUT }],
    funded: false,
  },
  claim: { contract: 'twoClaims', method: 'claim', args: [null, null], funded: true },
  claimWith: { contract: 'twoClaims', method: 'claimWith', args: [null, 7, null], funded: false },
};

/**
 * The digest CovenantVault's OP_CHECKSIG verifies. It runs before the
 * OP_CODESEPARATOR of checkPreimage, so the subscript is the whole locking
 * script. PreparedCall.sighash of the TS SDK is not that digest: it trims at the
 * separator, which is right for TwoClaims only. The vector records the digest
 * the script checks.
 */
function wholeScriptSighash(tx: Transaction, utxo: { satoshis: number; script: string }): string {
  const input = tx.inputs[0]!;
  const preimage = TransactionSignature.format({
    sourceTXID: input.sourceTXID!,
    sourceOutputIndex: input.sourceOutputIndex,
    sourceSatoshis: utxo.satoshis,
    transactionVersion: tx.version,
    otherInputs: [],
    outputs: tx.outputs.map((o) => ({ lockingScript: o.lockingScript, satoshis: o.satoshis! })),
    inputIndex: 0,
    subscript: Script.fromHex(utxo.script),
    inputSequence: input.sequence!,
    lockTime: tx.lockTime,
    scope: TransactionSignature.SIGHASH_ALL | TransactionSignature.SIGHASH_FORKID,
  });
  return new BigNumber(Hash.hash256(preimage)).toHex(32);
}

export async function buildPreimageParamVector(): Promise<Record<string, unknown>> {
  const signer = new LocalSigner(PRIV);
  const pubKey = await signer.getPublicKey();
  const address = await signer.getAddress();
  const fundingUtxo = { txid: '22'.repeat(32), outputIndex: 1, satoshis: 50_000, script: buildP2PKHScript(pubKey) };

  const contract = (source: string, args: Array<string | bigint>, txid: string, satoshis: number) => {
    const r = compile(readFileSync(join(ROOT, source), 'utf8'), { fileName: basename(source) });
    if (!r.artifact) throw new Error(`compile failed: ${source}`);
    const artifact = JSON.parse(serializeArtifact(r.artifact));
    artifact.buildTimestamp = '1970-01-01T00:00:00.000Z';
    const utxo = { txid, outputIndex: 0, satoshis, script: new RunarContract(r.artifact, args).getLockingScript() };
    return { compiled: r.artifact, json: { source, artifact, contractUtxo: utxo } };
  };
  const contracts = {
    covenantVault: contract(
      'examples/ts/covenant-vault/CovenantVault.runar.ts', [pubKey, RECIPIENT, BigInt(PAYOUT)], '11'.repeat(32), 1_200,
    ),
    twoClaims: contract('conformance/sdk-call/TwoClaims.runar.ts', [pubKey], '33'.repeat(32), 10_000),
  };

  const run = async (spec: CaseSpec) => {
    const { compiled, json: { contractUtxo } } = contracts[spec.contract];
    const connect = () => {
      const provider = new MockProvider('testnet');
      provider.addContractUtxo(contractUtxo.script, contractUtxo);
      if (spec.funded) provider.addUtxo(address, fundingUtxo);
      const c = RunarContract.fromUtxo(compiled, contractUtxo);
      c.connect(provider, signer);
      const broadcast = () => {
        const inputs = spec.funded ? 2 : 1;
        const validated = provider.getValidationStats().validated;
        if (validated !== inputs) throw new Error(`expected Spend validation of ${inputs} inputs, got ${validated}`);
        return provider.getBroadcastedTxs()[0]!;
      };
      return { c, broadcast };
    };
    const args = spec.args.map((a) => (a === null ? null : BigInt(a)));
    const options = spec.terminalOutputs ? { terminalOutputs: spec.terminalOutputs } : undefined;

    const direct = connect();
    await direct.c.call(spec.method, args, options);
    const broadcastTxHex = direct.broadcast();

    const external = connect();
    const prepared = await external.c.prepareCall(spec.method, args, options);
    const preparedTxHex = prepared.tx.toHex();
    const sighash = spec.contract === 'covenantVault' ? wholeScriptSighash(prepared.tx, contractUtxo) : prepared.sighash;
    // The external signer: it signs the sighash and nothing else.
    const key = PrivateKey.fromString(PRIV, 'hex');
    const signature = `${ECDSA.sign(new BigNumber(sighash, 16), key, true).toDER('hex') as string}41`;
    await external.c.finalizeCall(prepared, { 0: signature });
    if (external.broadcast() !== broadcastTxHex) throw new Error('finalizeCall and call built different transactions');
    return { ...spec, preparedTxHex, sighash, signature, broadcastTxHex };
  };

  const cases: Record<string, unknown> = {};
  for (const [name, spec] of Object.entries(CASES)) cases[name] = await run(spec);

  return {
    vector_version: 1,
    notes:
      'F-0262 cross-SDK vector: methods of a contract without mutable state whose ABI carries a SigHashPreimage param. ' +
      'For each case load the artifact of `contracts[case.contract]`, build the contract from its contractUtxo, connect ' +
      'a provider and the privKeyHex signer, register fundingUtxo for the signer address when `funded`, and call ' +
      '`method` with `args` (null = supplied by the SDK) and `terminalOutputs`, if present. Assert: the prepared tx hex ' +
      'and sighash, the broadcast tx hex of call() and of prepareCall() + finalizeCall() with `signature` for argument 0, ' +
      'and that the SDK no longer tracks a contract UTXO. `sighash` is the digest the script checks. For covenantSpend ' +
      'only the Zig SDK returns it from prepareCall; the other six return the digest over the script after the ' +
      'OP_CODESEPARATOR, which CovenantVault does not check, so their tests compare `sighash` for the other cases ' +
      'only. Generated by ' +
      'conformance/sdk-call/generate-preimage-param-call.ts (MockProvider Spend-validated every input); replayed ' +
      'through @bsv/sdk Spend by conformance/sdk-call/preimage-param-call.test.ts.',
    privKeyHex: PRIV,
    pubKeyHex: pubKey,
    fundingUtxo,
    contracts: { covenantVault: contracts.covenantVault.json, twoClaims: contracts.twoClaims.json },
    cases,
  };
}

async function main(): Promise<void> {
  const want = JSON.stringify(await buildPreimageParamVector(), null, 2) + '\n';
  if (process.argv.includes('--check')) {
    if (readFileSync(PREIMAGE_PARAM_VECTOR_PATH, 'utf8') !== want) {
      console.error(`drift: ${PREIMAGE_PARAM_VECTOR_PATH} differs from a fresh derivation`);
      process.exit(1);
    }
    console.log('preimage-param-call vector up to date');
    return;
  }
  writeFileSync(PREIMAGE_PARAM_VECTOR_PATH, want);
  console.log(`wrote ${PREIMAGE_PARAM_VECTOR_PATH}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void main();
}
