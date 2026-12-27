#!/usr/bin/env npx tsx
/**
 * F-0204 / F-0250 cross-SDK call vector: stateless methods whose signature and
 * preimage cover different parts of the locking script, as the artifact's
 * `scriptCodeParams` records it.
 *
 * Everything is fixed (key, outpoints, amounts, MockProvider's default fee
 * rate), so every SDK given the same artifact, UTXOs and key must produce the
 * same prepared tx, sighash and broadcast tx, or the same refusal.
 *
 * Acceptance oracle: MockProvider's default broadcast validation runs @bsv/sdk
 * Spend on every input; `script-code-params.test.ts` re-checks that with Spend
 * directly.
 *
 * Run: `cd conformance && npx tsx sdk-call/generate-script-code-params.ts`
 * (`--check` re-derives and fails on drift without rewriting).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { BigNumber, ECDSA, Hash, PrivateKey, Transaction, Utils } from '@bsv/sdk';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { serializeArtifact } from '../../packages/runar-compiler/src/artifact/assembler.js';
import { RunarContract, findCodesepOffsets } from '../../packages/runar-sdk/src/contract.js';
import { MockProvider } from '../../packages/runar-sdk/src/providers/mock.js';
import { computeOpPushTxPreimage } from '../../packages/runar-sdk/src/oppushtx.js';
import { LocalSigner } from '../../packages/runar-sdk/src/signers/local.js';
import { buildP2PKHScript } from '../../packages/runar-sdk/src/script-utils.js';
import { SCRIPT_CODE_SHAPES } from './script-code/shapes.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
export const SCRIPT_CODE_VECTOR_PATH = join(__dirname, 'script-code-params.json');

const PRIV = '0000000000000000000000000000000000000000000000000000000000000001';
/** A signature by the caller that the path taken never checks. */
const UNCHECKED_SIG = `30${'00'.repeat(71)}`;
/** Stand-ins for a signature the caller makes itself, over the tx the call builds. */
const SIG_WHOLE = 'sig over the whole script';
const SIG_AFTER = 'sig after the separator';
const PAYOUT = [{ scriptHex: `76a914${'11'.repeat(20)}88ac`, satoshis: 1_000 }];

interface CaseSpec {
  contract: string;
  method: string;
  /** null = supplied by the SDK, a string = bytes as hex. */
  args: Array<number | string | null>;
  /** Without terminal outputs the call is funded and takes the SDK's change output. */
  funded?: boolean;
  /** The SDK must refuse both call() and prepareCall(). */
  refused?: boolean;
  /** Also record what prepareCall returned before the field existed. */
  legacy?: boolean;
  /**
   * The part the signature needs depends on the branch taken, so the artifact
   * records nothing and an SDK signs what it signed before the field existed:
   * one of the two parts. This is the part the script accepts for these args.
   */
  accepted?: 'wholeScript' | 'afterSeparator';
  /**
   * The Sigs the SDK signs cover different parts, but one path needs only one
   * of the parts: call() signs each Sig over its own part.
   */
  perSig?: boolean;
  /** With `perSig`: every path that needs one digest needs this part, so prepareCall() must return it. */
  known?: number;
}

const CASES: Record<string, CaseSpec> = {
  sigFirst: { contract: 'SigThenPre', method: 'spend', args: [null, null], legacy: true },
  sigFirstFunded: { contract: 'SigThenPre', method: 'spend', args: [null, null], funded: true, legacy: true },
  preimageFirst: { contract: 'PreThenSig', method: 'spend', args: [null, null], legacy: true },
  preimageFirstFunded: { contract: 'PreThenSig', method: 'spend', args: [null, null], funded: true, legacy: true },
  noSeparatorMethod: { contract: 'ThreeM', method: 'a', args: [7] },
  separatorAfterPlainMethod: { contract: 'ThreeM', method: 'b', args: [null] },
  separatorAfterPlainMethodFunded: { contract: 'ThreeM', method: 'b', args: [null], funded: true },
  secondSeparator: { contract: 'ThreeM', method: 'c', args: [null, null] },
  secondSeparatorFunded: { contract: 'ThreeM', method: 'c', args: [null, null], funded: true },
  signatureOnlyMethod: { contract: 'ThreeM', method: 'd', args: [null] },
  multiSigBefore: { contract: 'MultiSigBefore', method: 'spend', args: [null, null, null] },
  multiSigAfter: { contract: 'MultiSigAfter', method: 'spend', args: [null, null, null] },
  bothSides: { contract: 'Around', method: 'spend', args: [null, null, null], refused: true },
  bothSidesFunded: { contract: 'Around', method: 'spend', args: [null, null, null], funded: true, refused: true },
  branchOrders: { contract: 'IfOrders', method: 'spend', args: [1, null, null], accepted: 'wholeScript' },
  branchPreimage: { contract: 'IfBothPre', method: 'spend', args: [1, null] },
  branchPreimageSig: { contract: 'IfBothPreSig', method: 'spend', args: [1, null, null], accepted: 'afterSeparator' },
  branchSigBefore: { contract: 'IfSigArms', method: 'spend', args: [1, null, null, null], accepted: 'wholeScript' },
  branchSigAfter: { contract: 'IfSigArms', method: 'spend', args: [2, null, null, null], accepted: 'afterSeparator' },
  branchOneNullSig: { contract: 'IfSigArms', method: 'spend', args: [1, null, UNCHECKED_SIG, null], accepted: 'wholeScript' },
  branchOneArm: { contract: 'IfOneArm', method: 'spend', args: [2, null, null, null], accepted: 'afterSeparator' },
  besideBranchMethod: { contract: 'IfSigArms', method: 'plain', args: [null, null] },
  bothSidesOneSupplied: { contract: 'Around', method: 'spend', args: [null, 'sig after the separator', null] },
  firstPreimageSupplied: { contract: 'TwoPreimages', method: 'spend', args: ['preimage at 0', null] },
  secondPreimageSupplied: { contract: 'TwoPreimages', method: 'spend', args: [null, 'preimage at 1'] },
  bothPreimagesSupplied: { contract: 'TwoPreimages', method: 'spend', args: ['preimage at 0', 'preimage at 1'] },
  bothPreimagesNull: { contract: 'TwoPreimages', method: 'spend', args: [null, null], refused: true },
  missingSeparatorPreimageSupplied: { contract: 'SigThenPreMissing', method: 'spend', args: [null, 'preimage at 0'] },
  missingSeparator: { contract: 'SigThenPreMissing', method: 'spend', args: [null, null], refused: true },
  preimageWithoutSeparator: { contract: 'SigThenPreWhole', method: 'spend', args: [null, null], refused: true },
  armsFirst: { contract: 'FourSigs', method: 'spend', args: [1, null, null, SIG_WHOLE, SIG_AFTER, null], perSig: true },
  armsSecond: { contract: 'FourSigs', method: 'spend', args: [2, null, null, SIG_WHOLE, SIG_AFTER, null], perSig: true },
  armsAllNull: { contract: 'FourSigs', method: 'spend', args: [1, null, null, null, null, null], refused: true },
  armBeforeSupplied: { contract: 'ArmsThenAfter', method: 'spend', args: [1, SIG_WHOLE, null, null, null], perSig: true },
  otherArmBeforeSupplied: { contract: 'ArmsThenAfter', method: 'spend', args: [2, null, SIG_WHOLE, null, null], perSig: true },
  noArmBeforeSupplied: { contract: 'ArmsThenAfter', method: 'spend', args: [1, null, null, null, null], refused: true },
  multiSigOneSupplied: { contract: 'MultiSigThenAfter', method: 'spend', args: [null, UNCHECKED_SIG, null, null], refused: true },
  unknownPaths: { contract: 'ManyArms', method: 'spend', args: [3, ...Array.from({ length: 16 }, () => null)], perSig: true },
  onePartOnly: { contract: 'BeforeThenArms', method: 'spend', args: [2, null, null, SIG_AFTER, null], perSig: true, known: -1 },
};

/** Artifacts no compiler writes: SigThenPre with this separator recorded for its preimage. */
const ALTERED: Record<string, number> = { SigThenPreMissing: 1, SigThenPreWhole: -1 };

export async function buildScriptCodeVector(): Promise<Record<string, unknown>> {
  const signer = new LocalSigner(PRIV);
  const pubKey = await signer.getPublicKey();
  const address = await signer.getAddress();
  const fundingUtxo = { txid: '22'.repeat(32), outputIndex: 1, satoshis: 50_000, script: buildP2PKHScript(pubKey) };

  const contracts: Record<string, { artifact: Record<string, unknown>; contractUtxo: typeof fundingUtxo }> = {};
  for (const { contract } of Object.values(CASES)) {
    if (contracts[contract]) continue;
    const name = contract in ALTERED ? 'SigThenPre' : contract;
    const shape = SCRIPT_CODE_SHAPES.find((s) => s.name === name)!;
    const r = compile(shape.source, { fileName: `${name}.runar.ts` });
    if (!r.artifact) throw new Error(`compile failed: ${contract}`);
    const artifact = JSON.parse(serializeArtifact(r.artifact));
    artifact.buildTimestamp = '1970-01-01T00:00:00.000Z';
    delete artifact.sourceMap;
    if (contract in ALTERED) artifact.scriptCodeParams[1].separator = ALTERED[contract];
    contracts[contract] = {
      artifact,
      contractUtxo: {
        txid: (0x31 + Object.keys(contracts).length).toString(16).repeat(32), outputIndex: 0, satoshis: 5_000,
        script: new RunarContract(r.artifact, [pubKey]).getLockingScript(),
      },
    };
  }

  const run = async (spec: CaseSpec) => {
    const { artifact, contractUtxo } = contracts[spec.contract]!;
    const connect = (a = artifact) => {
      const provider = new MockProvider('testnet');
      provider.addContractUtxo(contractUtxo.script, contractUtxo);
      if (spec.funded) provider.addUtxo(address, fundingUtxo);
      const c = RunarContract.fromUtxo(a as never, contractUtxo);
      c.connect(provider, signer);
      return { c, provider };
    };
    const options = spec.funded ? undefined : { terminalOutputs: PAYOUT };
    const native = (list: CaseSpec['args']) => list.map((a) => (typeof a === 'number' ? BigInt(a) : a));
    let args = native(spec.args);
    const isStandIn = (a: unknown) => typeof a === 'string' && a.includes(' ');
    if (spec.args.some(isStandIn)) {
      // The caller supplies these values itself, over the tx the call builds.
      const { c } = connect();
      const { tx } = await c.prepareCall(
        spec.method, native(spec.args.map((a) => (isStandIn(a) ? UNCHECKED_SIG : a))), options,
      );
      const offsets = findCodesepOffsets(contractUtxo.script);
      const part = (k: number) => contractUtxo.script.slice((offsets[k]! + 1) * 2);
      args = await Promise.all(args.map(async (a) => {
        if (!isStandIn(a)) return a;
        if (a === SIG_WHOLE) return signer.sign(tx.toHex(), 0, contractUtxo.script, contractUtxo.satoshis);
        if (a === SIG_AFTER) return signer.sign(tx.toHex(), 0, part(0), contractUtxo.satoshis);
        const at = Number((a as string).slice('preimage at '.length));
        return computeOpPushTxPreimage(tx, 0, part(at), contractUtxo.satoshis, undefined, 0x41).preimageHex;
      }));
    }
    const base = {
      contract: spec.contract, method: spec.method,
      args: args.map((a) => (typeof a === 'bigint' ? Number(a) : a)), funded: spec.funded === true,
      ...(options ?? {}),
    };

    if (spec.refused) {
      const refusal = async (fn: () => Promise<unknown>): Promise<string> => {
        try { await fn(); } catch (e) { return (e as Error).message; }
        throw new Error(`${spec.contract}.${spec.method} was not refused`);
      };
      const called = connect();
      const viaCall = await refusal(() => called.c.call(spec.method, args, options));
      if (called.provider.getBroadcastedTxs().length !== 0) throw new Error('broadcast before refusing');
      const viaPrepare = await refusal(() => connect().c.prepareCall(spec.method, args, options));
      if (viaCall !== viaPrepare) throw new Error(`call and prepareCall refuse differently: ${viaCall} / ${viaPrepare}`);
      return { ...base, refused: viaCall };
    }

    const digestOver = async (tx: Parameters<typeof computeOpPushTxPreimage>[0], script: string) => ({
      sighash: Utils.toHex(Hash.hash256(Utils.toArray(
        computeOpPushTxPreimage(tx, 0, script, contractUtxo.satoshis, undefined, 0x41).preimageHex, 'hex',
      ))),
      signature: await signer.sign((tx as Transaction).toHex(), 0, script, contractUtxo.satoshis),
    });

    if (spec.perSig) {
      const direct = connect();
      await direct.c.call(spec.method, args, options);
      const broadcastTxHex = direct.provider.getBroadcastedTxs()[0]!;
      const { c, provider } = connect();
      const prepared = await c.prepareCall(spec.method, args, options);
      const preparedTxHex = prepared.tx.toHex(); // finalizeCall changes the tx
      // From the hand-written shape, not from what the SDK read.
      const parts = SCRIPT_CODE_SHAPES.find((s) => s.name === spec.contract)!.expected!;
      const perSig: Array<{ arg: number; sighash: string; signature: string }> = [];
      for (const arg of prepared.sigIndices) {
        const script = parts[arg - 1]![2] === -1 ? contractUtxo.script : c.covenantSubscript(contractUtxo.script, 0);
        perSig.push({ arg, ...(await digestOver(prepared.tx, script)) });
      }
      await c.finalizeCall(prepared, Object.fromEntries(perSig.map((p) => [p.arg, p.signature])));
      if (provider.getBroadcastedTxs()[0] !== broadcastTxHex) {
        throw new Error('finalizeCall and call built different transactions');
      }
      if (spec.known !== undefined
        && prepared.sighash !== perSig.find((p) => parts[p.arg - 1]![2] === spec.known)!.sighash) {
        throw new Error(`${spec.contract}.${spec.method}: prepareCall did not return the one digest that can work`);
      }
      return { ...base, preparedTxHex, broadcastTxHex, sighash: prepared.sighash, perSig };
    }

    if (spec.accepted) {
      const { c, provider } = connect();
      const prepared = await c.prepareCall(spec.method, args, options);
      const txHex = prepared.tx.toHex();
      const part = (script: string) => digestOver(prepared.tx, script);
      const parts = {
        wholeScript: await part(contractUtxo.script),
        afterSeparator: await part(c.covenantSubscript(contractUtxo.script, 0)),
      };
      const { signature } = parts[spec.accepted];
      await c.finalizeCall(prepared, Object.fromEntries(prepared.sigIndices.map((i) => [i, signature])));
      return {
        ...base, preparedTxHex: txHex, broadcastTxHex: provider.getBroadcastedTxs()[0]!,
        accepted: spec.accepted, ...parts,
      };
    }

    const direct = connect();
    await direct.c.call(spec.method, args, options);
    const broadcastTxHex = direct.provider.getBroadcastedTxs()[0]!;

    const external = connect();
    const prepared = await external.c.prepareCall(spec.method, args, options);
    const out: Record<string, unknown> = { ...base, preparedTxHex: prepared.tx.toHex(), broadcastTxHex };
    const signatures: Record<number, string> = {};
    if (prepared.sigIndices.length > 0) {
      out.sighash = prepared.sighash;
      const key = PrivateKey.fromString(PRIV, 'hex');
      out.signature = `${ECDSA.sign(new BigNumber(prepared.sighash, 16), key, true).toDER('hex') as string}41`;
      for (const i of prepared.sigIndices) signatures[i] = out.signature as string;
    }
    await external.c.finalizeCall(prepared, signatures);
    if (external.provider.getBroadcastedTxs()[0] !== broadcastTxHex) {
      throw new Error('finalizeCall and call built different transactions');
    }
    if (spec.legacy) {
      const { scriptCodeParams: _, ...old } = artifact;
      out.legacySighash = (await connect(old).c.prepareCall(spec.method, args, options)).sighash;
    }
    return out;
  };

  const cases: Record<string, unknown> = {};
  for (const [name, spec] of Object.entries(CASES)) cases[name] = await run(spec);

  return {
    vector_version: 1,
    notes:
      'F-0204 / F-0250 cross-SDK vector: the artifact field scriptCodeParams says which part of the locking script ' +
      'each Sig and SigHashPreimage param is checked against. For each case load the artifact of ' +
      '`contracts[case.contract]`, build the contract from its contractUtxo, connect a provider and the privKeyHex ' +
      'signer, register fundingUtxo for the signer address when `funded`, and call `method` with `args` (null = ' +
      'supplied by the SDK) and `terminalOutputs`, if present. Assert the prepared tx hex and sighash, and the ' +
      'broadcast tx hex of call() and of prepareCall() + finalizeCall() with `signature` for every null Sig. With ' +
      '`refused`, both call() and prepareCall() must fail with that text and broadcast nothing. With `accepted`, the ' +
      'part a signature needs depends on the branch taken, so the artifact records nothing for the method and the SDK ' +
      'must behave as before the field: prepareCall() returns the sighash of the part that SDK uses (afterSeparator; ' +
      'Zig wholeScript) and call() signs the part it uses (wholeScript; Java afterSeparator). The recorded broadcast ' +
      'tx carries the signature of the accepted part. With `perSig`, the null Sigs cover different parts but ' +
      '`scriptCodePaths` lists a path that needs only one of them: call() must sign each Sig over its own part and ' +
      'broadcast that tx, prepareCall() + finalizeCall() with the listed signatures must broadcast the same tx, and ' +
      'prepareCall() returns `sighash` (the only part such a path needs, or, when they need different parts or none, ' +
      'the digest it returned before the field existed), or, in the Java and Zig ' +
      'SDKs, the listed sighash of each Sig. A preimage arg given as bytes is the caller\'s own: an SDK looks up ' +
      'only the preimages it supplies. The Java and Zig SDKs replace every preimage param of a stateless method once ' +
      'they supply one (Zig always), so with two such params they refuse instead. `legacySighash` is ' +
      'what prepareCall returned before the field existed, and must still return for the artifact without it (the ' +
      'Zig SDK never did: it uses the whole script). Generated by conformance/sdk-call/generate-script-code-params.ts ' +
      '(MockProvider Spend-validated every input). `shapes` lists the contracts of script-code/shapes.ts with the ' +
      'compact JSON text every compiler must record for each field (null = no field). Replayed through @bsv/sdk Spend by ' +
      'conformance/sdk-call/script-code-params.test.ts.',
    privKeyHex: PRIV,
    pubKeyHex: pubKey,
    fundingUtxo,
    contracts,
    cases,
    shapes: SCRIPT_CODE_SHAPES.map(({ name, source, expected, paths }) => ({
      name,
      source,
      scriptCodeParams: expected && JSON.stringify(expected.map(([method, param, separator]) => ({ method, param, separator }))),
      scriptCodePaths: paths ? JSON.stringify(paths.map(([method, params]) => ({ method, params }))) : null,
    })),
  };
}

async function main(): Promise<void> {
  const want = JSON.stringify(await buildScriptCodeVector(), null, 2) + '\n';
  if (process.argv.includes('--check')) {
    if (readFileSync(SCRIPT_CODE_VECTOR_PATH, 'utf8') !== want) {
      console.error(`drift: ${SCRIPT_CODE_VECTOR_PATH} differs from a fresh derivation`);
      process.exit(1);
    }
    console.log('script-code-params vector up to date');
    return;
  }
  writeFileSync(SCRIPT_CODE_VECTOR_PATH, want);
  console.log(`wrote ${SCRIPT_CODE_VECTOR_PATH}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void main();
}
