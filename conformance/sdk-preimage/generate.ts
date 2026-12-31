#!/usr/bin/env npx tsx
/**
 * F-0227 cross-SDK vectors: the on-chain authoritative mode of the seven SDK
 * interpreters over compiled stateful methods.
 *
 * Every accepted case is a real spend: the SDK builds it with prepareCall and
 * finalizeCall, and MockProvider runs @bsv/sdk Spend on it. The vector holds
 * the transaction, the BIP-143 preimage of input 0 and the state in the spent
 * script. `packages/runar-sdk/src/__tests__/f0227-onchain-preimage.test.ts`
 * runs Spend on the recorded transactions again.
 *
 * A refused case changes one thing in an accepted one. Unless it says
 * otherwise, its `sighash` is the hash of its own preimage, so a hash check
 * alone would accept it.
 *
 * Run: `cd conformance && npx tsx sdk-preimage/generate.ts`
 * (`--check` re-derives and fails on drift without rewriting).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Hash, PrivateKey, Utils } from '@bsv/sdk';
import { compile } from '../../packages/runar-compiler/src/index.js';
import type { RunarArtifact } from '../../packages/runar-ir-schema/src/index.js';
import { RunarContract, findCodesepOffsets as separatorOffsets } from '../../packages/runar-sdk/src/contract.js';
import { MockProvider } from '../../packages/runar-sdk/src/providers/mock.js';
import { LocalSigner } from '../../packages/runar-sdk/src/signers/local.js';
import { buildP2PKHScript } from '../../packages/runar-sdk/src/script-utils.js';

const HERE = dirname(fileURLToPath(import.meta.url));
export const VECTORS_PATH = join(HERE, 'vectors.json');
const SOURCE = 'OnChainProbe.runar.ts';
const STATELESS_SOURCE = 'OnChainStateless.runar.ts';
const ASM_SOURCE = 'OnChainAsm.runar.ts';
const PRIV = '0000000000000000000000000000000000000000000000000000000000000001';
const TAG = '02abcd';
const SATS = 10_000;

type Value = bigint | boolean | string;
interface Case {
  name: string;
  method: string;
  state: Record<string, Value>;
  args: Record<string, Value>;
  sighash: string;
  /** null: accepted, and the state is unchanged. */
  refused: null | 'assert' | 'abort' | 'state' | 'continuation' | 'script' | 'argument' | 'build' | 'recompile' | 'digest' | 'version' | 'asm';
  /** Replaces the field of `artifact`. */
  scriptCodeParams?: { method: string; param: string; separator: number }[];
}

const hash256 = (hex: string): string => Utils.toHex(Hash.hash256(Utils.toArray(hex, 'hex')));
const le = (n: number, width: number): string => {
  let out = '';
  for (let v = BigInt(n), i = 0; i < width; i++, v >>= 8n) out += Number(v & 0xffn).toString(16).padStart(2, '0');
  return out;
};
/** `hex` with the bytes at `offset` (negative: from the end) replaced. */
const patch = (hex: string, offset: number, bytes: string): string => {
  const at = offset < 0 ? hex.length + offset * 2 : offset * 2;
  return hex.slice(0, at) + bytes + hex.slice(at + bytes.length);
};
const replaceOnce = (hex: string, from: string, to: string): string => {
  if (hex.split(from).length !== 2) throw new Error(`${from} does not occur exactly once`);
  return hex.replace(from, to);
};

const compactSize = (n: number): string => (n < 0xfd ? le(n, 1) : `fd${le(n, 2)}`);
/** The preimage with another script as its scriptCode. */
const withScript = (preimage: string, script: string): string =>
  preimage.slice(0, 208) + compactSize(script.length / 2) + script + preimage.slice(-104);
/** The script in the preimage's scriptCode. */
const scriptOf = (preimage: string): string =>
  preimage.slice(208 + (preimage.slice(208, 210) === 'fd' ? 6 : 2), -104);

/** The signature by `key` over the preimage, with the type byte of the sighash (0x41) after the DER. */
const sign = (preimage: string, key = PRIV): string =>
  `${PrivateKey.fromHex(key).sign(Hash.sha256(Utils.toArray(preimage, 'hex'))).toDER('hex') as string}41`;
/** The same signature with another type byte. */
const withType = (sig: string, type: string): string => sig.slice(0, -2) + type;

/** What the SDKs read of the artifact; `anf` is in the vectors once, on its own. */
const sdkArtifact = ({ anf: _anf, sourceMap: _map, asm: _asm, buildTimestamp: _at, ...rest }: RunarArtifact) =>
  ({ ...rest, asm: '', buildTimestamp: '1970-01-01T00:00:00.000Z' });

const compileFile = (file: string) => {
  const result = compile(readFileSync(join(HERE, file), 'utf8'), { fileName: file });
  if (!result.artifact || !result.anf) throw new Error(JSON.stringify(result.diagnostics));
  return { artifact: result.artifact, anf: result.anf };
};

/** A stateless method that checks a preimage it takes as an argument. */
async function buildStateless(signer: LocalSigner, other: string): Promise<Record<string, unknown>> {
  const { artifact, anf } = compileFile(STATELESS_SOURCE);
  const constructorArgs = [await signer.getPublicKey(), 5n];
  const spend = async (
    method: string, args: (bigint | string | null)[], inscribed = false, built = constructorArgs, signed = 0,
    signedPart = (preimage: string, _script: string): string => preimage,
  ) => {
    const contract = new RunarContract(artifact, built);
    if (inscribed) contract.withInscription({ contentType: 'text/plain', data: '6869' });
    const script = contract.getLockingScript();
    const utxo = { txid: '11'.repeat(32), outputIndex: 3, satoshis: SATS, script };
    const provider = new MockProvider('testnet');
    provider.addContractUtxo(script, utxo);
    const connected = RunarContract.fromUtxo(artifact, utxo);
    connected.connect(provider, signer);
    const prepared = await connected.prepareCall(method, args, {
      terminalOutputs: [{ satoshis: SATS - 5_000, scriptHex: buildP2PKHScript(constructorArgs[0] as string) }],
    });
    const sig = sign(signedPart(prepared.preimage, script));
    await connected.finalizeCall(prepared, Object.fromEntries(Array.from({ length: signed }, (_, i) => [i, sig])));
    if (provider.getValidationStats().validated < 1) throw new Error(`${method}: not validated`);
    return { script, preimage: prepared.preimage };
  };
  const make = (name: string, method: string, x: bigint, preimage: string, refused: Case['refused']): Case =>
    ({ name, method, state: {}, args: { x, preimage }, sighash: hash256(preimage), refused });
  const first = await spend('first', [5n, null]);
  const second = await spend('second', [6n, null]);
  const inscribed = await spend('first', [5n, null], true);
  const otherLimit = await spend('first', [6n, null], false, [constructorArgs[0]!, 6n]);
  const otherOwner = await spend('first', [5n, null], false, [other, 5n]);
  if (scriptOf(first.preimage) === scriptOf(second.preimage)) throw new Error('both methods have one scriptCode');
  const code = scriptOf(first.preimage);
  // The preimage does not depend on the arguments, so the note can repeat it.
  const labelled = await spend('labelled', ['01', null]);
  const copied = await spend('labelled', [labelled.preimage, null]);
  if (copied.preimage !== labelled.preimage) throw new Error('labelled: the preimage depends on the note');
  // The two scriptCodes of checkedTwice, by the separators at which the parts of the full script start.
  const checked = (artifact.scriptCodeParams ?? []).filter((e) => e.method === 'checkedTwice').map((e) => e.separator);
  const parts = checked.map((at) => first.script.slice((separatorOffsets(first.script)[at]! + 1) * 2));
  if (parts.length !== 2 || parts[0] === parts[1]) throw new Error('checkedTwice does not check two parts');
  const both = (name: string, part: string): Case => {
    const preimage = withScript(first.preimage, part);
    return {
      name, method: 'checkedTwice', state: {}, refused: 'script', args: { preimage, again: preimage }, sighash: hash256(preimage),
    };
  };
  const viaHelper = await spend('viaHelper', [5n, null]);
  const separators = separatorOffsets(first.script);
  const ownPart = separators.length - 2;
  const assembledToo = (name: string, refused: Case['refused'], more: Partial<Case>): Case => {
    const preimage = withScript(first.preimage, first.script.slice((separators[ownPart]! + 1) * 2));
    return {
      name, method: 'checkedAndAssembled', state: {}, refused, sighash: hash256(preimage),
      args: { preimage, head: preimage.slice(0, 200), tail: preimage.slice(200) }, ...more,
    };
  };
  const twice = await spend('signedTwice', [null, null, null], false, constructorArgs, 2);
  const signedTwice = (name: string, type1: string, type2: string, refused: Case['refused']): Case => {
    const sig = sign(twice.preimage);
    return {
      name, method: 'signedTwice', state: {}, refused, sighash: hash256(twice.preimage),
      args: { sig1: withType(sig, type1), sig2: withType(sig, type2), preimage: twice.preimage },
    };
  };
  const typed = (name: string, method: string, preimage: string, type: string): Case =>
    make(`the preimage has sighash type ${name}`, method, 5n, patch(preimage, -4, type), 'assert');
  const singled = await spend('singled', [5n, null]);
  const compact = await spend('compact', [5n, null]);
  const versioned = (name: string, version: string): Case =>
    make(`@bindingVariant all and version ${name}`, 'compact', 5n, patch(compact.preimage, 0, version), 'version');
  // The signature of signedBefore covers the whole script.
  const early = await spend('signedBefore', [null, null], false, constructorArgs, 1, withScript);
  const whole = withScript(early.preimage, early.script);
  const signedBefore = (name: string, sig: string, digest: string, refused: Case['refused']): Case => ({
    name, method: 'signedBefore', state: {}, refused, args: { sig, preimage: early.preimage }, sighash: hash256(digest),
  });
  if ((await spend('signedBefore', ['', null])).preimage !== early.preimage) throw new Error('signedBefore: the preimage depends on sig');
  const sum = await spend('sum', [7n, null]);
  const summed = (name: string, limit: bigint, refused: Case['refused']): Case =>
    ({ ...make(name, 'sum', 0n, sum.preimage, refused), args: { limit, preimage: sum.preimage } });
  return {
    source: `conformance/sdk-preimage/${STATELESS_SOURCE}`,
    constructorArgs,
    cases: [
      make('the right preimage', 'first', 5n, first.preimage, null),
      make('the right preimage, after another OP_CODESEPARATOR', 'second', 6n, second.preimage, null),
      make('the output carries an inscription', 'first', 5n, inscribed.preimage, null),
      make('the whole locking script', 'first', 5n, withScript(first.preimage, first.script), 'script'),
      make('the scriptCode of another method', 'first', 5n, withScript(first.preimage, scriptOf(second.preimage)), 'script'),
      make('the script of an instance with another limit', 'first', 5n, otherLimit.preimage, 'script'),
      make('the script of an instance with another owner', 'first', 5n, otherOwner.preimage, 'script'),
      make('an empty scriptCode', 'first', 5n, withScript(first.preimage, ''), 'script'),
      make('one byte after the script', 'first', 5n, withScript(first.preimage, `${code}61`), 'script'),
      { ...make('another argument is a copy of the preimage', 'labelled', 0n, copied.preimage, null),
        args: { note: copied.preimage, preimage: copied.preimage } },
      both('two preimage arguments, both with the script of the first check', parts[0]!),
      both('two preimage arguments, both with the script of the second check', parts[1]!),
      make('the preimage argument is checked under other names', 'viaHelper', 5n, viaHelper.preimage, null),
      assembledToo('an argument is checked, then an assembled preimage; the artifact records no part', 'recompile', {}),
      assembledToo('an argument is checked, then an assembled preimage; the artifact records the part of the argument', 'argument', {
        scriptCodeParams: [{ method: 'checkedAndAssembled', param: 'preimage', separator: ownPart }],
      }),
      { ...make('the state holds another value of a readonly property', 'first', 5n, first.preimage, null), state: { limit: 6n } },
      { ...make('the state holds a readonly property that only that value satisfies', 'first', 6n, first.preimage, 'assert'),
        state: { limit: 6n } },
      { ...make('the artifact names an OP_CODESEPARATOR the script does not have', 'first', 5n, first.preimage, 'build'),
        scriptCodeParams: [{ method: 'first', param: 'preimage', separator: 99 }] },
      { ...make('the artifact names no single part of the script', 'first', 5n, first.preimage, 'build'),
        scriptCodeParams: [{ method: 'first', param: 'preimage', separator: -2 }] },
      { ...make('the artifact records the part for another method only', 'first', 5n, first.preimage, 'recompile'),
        scriptCodeParams: [{ method: 'second', param: 'preimage', separator: 1 }] },
      { ...make('the artifact records no part, and the script has several', 'first', 5n, first.preimage, 'recompile'), scriptCodeParams: [] },
      signedTwice('both signatures have the sighash type of the preimage', '41', '41', null),
      signedTwice('the first signature has sighash type NONE|FORKID', '42', '41', 'digest'),
      signedTwice('the last signature has sighash type ALL|FORKID|ANYONECANPAY', '41', 'c1', 'digest'),
      typed('SINGLE|FORKID|ANYONECANPAY', 'first', first.preimage, 'c3000000'),
      typed('NONE|FORKID', 'first', first.preimage, '42000000'),
      typed('ALL without FORKID', 'first', first.preimage, '01000000'),
      typed('ALL|FORKID with another high byte', 'first', first.preimage, '41000001'),
      make('the right preimage of a method with @sighash', 'singled', 5n, singled.preimage, null),
      typed('ALL|FORKID, and the method has another @sighash', 'singled', singled.preimage, '41000000'),
      make('the right preimage of a method with @bindingVariant all', 'compact', 5n, compact.preimage, null),
      versioned('1', '01000000'),
      versioned('0', '00000000'),
      versioned('-1', 'ffffffff'),
      signedBefore('a signature is checked first; the sighash of the preimage', sign(whole), early.preimage, 'digest'),
      signedBefore('a signature is checked first; the sighash of the signature', sign(whole), whole, 'digest'),
      signedBefore('a signature is checked first, and it covers the preimage', sign(early.preimage), early.preimage, 'digest'),
      signedBefore('an empty signature is checked first', '', early.preimage, null),
      summed('a parameter named like a property', 7n, null),
      summed('a parameter named like a property, and only twice its value fits', 6n, 'assert'),
      {
        name: 'the method assembles the preimage', method: 'assembled', state: {}, refused: 'argument',
        args: { head: first.preimage.slice(0, 200), tail: first.preimage.slice(200) }, sighash: hash256(first.preimage),
      },
    ],
    artifact: sdkArtifact(artifact),
    anf,
  };
}

/** A program the mode cannot follow. The ANF of `rebound` is not what the compiler writes. */
async function buildAsm(signer: LocalSigner): Promise<Record<string, unknown>> {
  const { artifact, anf } = compileFile(ASM_SOURCE);
  const script = new RunarContract(artifact, [5n]).getLockingScript();
  const utxo = { txid: '11'.repeat(32), outputIndex: 3, satoshis: SATS, script };
  const spend = async (method: string, args: (string | null)[]): Promise<string> => {
    const provider = new MockProvider('testnet');
    provider.addContractUtxo(script, utxo);
    const contract = RunarContract.fromUtxo(artifact, utxo);
    contract.connect(provider, signer);
    const prepared = await contract.prepareCall(method, args, { terminalOutputs: [{ satoshis: SATS - 5_000, scriptHex: '51' }] });
    await contract.finalizeCall(prepared, {});
    if (provider.getValidationStats().validated < 1) throw new Error(`${method}: not validated`);
    return prepared.preimage;
  };
  const preimage = await spend('rebound', ['01', '02', null]);
  const opaque = await spend('opaque', [null]);
  const { body } = anf.methods.find((m) => m.name === 'rebound')!;
  const at = body.findIndex((b) => b.value.kind === 'check_preimage');
  const checked = (body[at]!.value as { preimage: string }).preimage;
  body.splice(at + 2, 0,
    { name: 'head_', value: { kind: 'load_param', name: 'head' } },
    { name: 'tail_', value: { kind: 'load_param', name: 'tail' } },
    { name: checked, value: { kind: 'call', func: 'cat', args: ['head_', 'tail_'] } },
    { name: 'again', value: { kind: 'check_preimage', preimage: checked } },
    { name: 'assert_', value: { kind: 'assert', value: 'again' } });
  return {
    source: `conformance/sdk-preimage/${ASM_SOURCE}`,
    constructorArgs: [5n],
    cases: [
      {
        name: 'an assembled preimage under the name of the argument', method: 'rebound', state: {}, refused: 'argument',
        args: { head: preimage.slice(0, 200), tail: preimage.slice(200), preimage }, sighash: hash256(preimage),
      },
      { name: 'an asm() check', method: 'opaque', state: {}, refused: 'asm', args: { preimage: opaque }, sighash: hash256(opaque) },
    ] satisfies Case[],
    artifact: sdkArtifact(artifact),
    anf,
  };
}

export async function buildVectors(): Promise<Record<string, unknown>> {
  const { artifact } = compileFile(SOURCE);
  const signer = new LocalSigner(PRIV);
  const pubKey = await signer.getPublicKey();
  const address = await signer.getAddress();
  const script = new RunarContract(artifact, [TAG, 5n, true, pubKey]).getLockingScript();
  const utxo = { txid: '11'.repeat(32), outputIndex: 3, satoshis: SATS, script };
  const spentOutpointHash = script.slice(-64);
  const state: Record<string, Value> = {
    tag: TAG, count: 5n, flag: true, grid__0: 7n, grid__1: 8n, _spentOutpointHash: spentOutpointHash,
  };
  const terminalOutputs = [{ satoshis: SATS - 5_000, scriptHex: buildP2PKHScript(pubKey) }];

  const connect = () => {
    const provider = new MockProvider('testnet');
    provider.addContractUtxo(script, utxo);
    provider.addUtxo(address, { txid: '22'.repeat(32), outputIndex: 0, satoshis: 100_000, script: buildP2PKHScript(pubKey) });
    const contract = RunarContract.fromUtxo(artifact, utxo);
    contract.connect(provider, signer);
    return { provider, contract };
  };
  const spend = async (method: string, args: (bigint | string | null)[], sig?: 'sign') => {
    const { provider, contract } = connect();
    const prepared = await contract.prepareCall(method, args, method === 'bump' ? {} : { terminalOutputs, locktime: 1_234, sequence: 0xfffffffe });
    // `bump` checks a SINGLE preimage; `prepared.sighash` is what a user signs.
    if (method !== 'bump' && hash256(prepared.preimage) !== prepared.sighash) throw new Error(`${method}: sighash is not hash256(preimage)`);
    const signature = sig ? sign(prepared.preimage) : '';
    await contract.finalizeCall(prepared, sig ? { 0: signature } : {});
    if (provider.getValidationStats().validated < 1) throw new Error(`${method}: not validated`);
    return { txHex: provider.getBroadcastedTxs()[0]!, preimage: prepared.preimage, signature };
  };

  // Every terminal method here spends into the same outputs, so all of them
  // have one preimage except for the ones that depend on the transaction.
  const close = await spend('close', [5n]);
  const signed = await spend('closeSigned', [null], 'sign');
  const helper = await spend('closeByHelper', [BigInt(SATS)]);
  const closeSum = await spend('closeSum', [7n]);
  const bump = await spend('bump', []);
  const p = close.preimage;
  const bytes = (from: number, to?: number): string => p.slice(from * 2, to === undefined ? undefined : to * 2);
  const n = p.length / 2;
  const fieldArgs = {
    version: 1n,
    hashPrevouts: bytes(4, 36),
    hashSequence: bytes(36, 68),
    outpoint: bytes(68, 104),
    vout: 3n,
    scriptCodeLength: BigInt(n - 104 - 52),
    amount: BigInt(SATS),
    sequence: BigInt(`0x${(bytes(n - 44, n - 40).match(/../g) as string[]).reverse().join('')}`),
    hashOutputs: bytes(n - 40, n - 8),
    locktime: BigInt(`0x${(bytes(n - 8, n - 4).match(/../g) as string[]).reverse().join('')}`),
    sigHashType: 0x41n,
  };
  const fields = await spend('fields', Object.values(fieldArgs));
  if (fields.preimage !== p) throw new Error('fields: the preimage is not the one its arguments were read from');

  const accepted = (name: string, method: string, args: Record<string, Value>, preimage: string): Case =>
    ({ name, method, state, args: { ...args, txPreimage: preimage }, sighash: hash256(preimage), refused: null });
  const right = accepted('the right preimage', 'close', { x: 5n }, p);
  const rightSigned = accepted('the right preimage and a signature', 'closeSigned', { sig: signed.signature }, signed.preimage);
  const rightHelper = accepted('a private helper reads the preimage', 'closeByHelper', { amount: BigInt(SATS) }, helper.preimage);
  const rightSum = accepted('a parameter named like a state value', 'closeSum', { count: 7n }, closeSum.preimage);
  const rightFields = accepted('every field of the preimage', 'fields', fieldArgs, p);

  const but = (base: Case, name: string, refused: Case['refused'], change: {
    preimage?: string; state?: Record<string, Value>; args?: Record<string, Value>; sighash?: string;
  }): Case => {
    const preimage = change.preimage ?? (base.args.txPreimage as string);
    return {
      ...base, name, refused,
      state: { ...base.state, ...change.state },
      args: { ...base.args, txPreimage: preimage, ...change.args },
      sighash: change.sighash ?? hash256(preimage),
    };
  };
  const { txPreimage: _, ...noPreimage } = right.args;
  const word = (v: number): string => le(v, 8);
  const tail = scriptOf(p).slice(scriptOf(p).lastIndexOf(`6a03${TAG}${word(5)}`));
  const code = scriptOf(p).slice(0, -tail.length);
  const otherKey = await new LocalSigner(`${'00'.repeat(31)}02`).getPublicKey();
  const signedFor = (base: Case, preimage: string): Case => ({
    ...base,
    args: { ...base.args, sig: sign(preimage), txPreimage: preimage },
    sighash: hash256(preimage),
  });
  const cases: Case[] = [
    right, rightSigned, rightHelper, rightSum, rightFields,
    but(rightSum, 'a parameter named like a state value, and only twice its value fits', 'assert', { args: { count: 6n } }),
    but(right, 'a preimage of another sighash', 'assert', { sighash: '00'.repeat(32) }),
    but(right, 'one byte of the preimage changed', 'assert', { preimage: patch(p, 0, '02'), sighash: right.sighash }),
    but(right, 'the last byte of the preimage missing', 'assert', { preimage: p.slice(0, -2), sighash: right.sighash }),
    but(right, 'an integer instead of the preimage', 'assert', { args: { txPreimage: BigInt(SATS) } }),
    { ...right, name: 'no preimage', args: noPreimage, refused: 'assert' as const },
    but(right, 'sighash type SINGLE|FORKID|ANYONECANPAY', 'assert', { preimage: patch(p, -4, 'c3000000') }),
    but(right, 'a state value of the caller differs', 'state', { state: { count: 6n } }),
    but(right, 'a boolean of the caller differs', 'state', { state: { flag: false } }),
    but(right, 'an array element of the caller differs', 'state', { state: { grid__1: 9n } }),
    but(right, 'the hidden outpoint hash of the caller differs', 'state', { state: { _spentOutpointHash: '33'.repeat(32) } }),
    // 03 02abcd ends with 02 abcd: the bytes of the caller's state are the
    // tail of the script, but not its state.
    but(right, "the caller's state is only the tail of the real one", 'state', { state: { tag: 'abcd' } }),
    but(right, 'a state value in the preimage differs', 'state', {
      preimage: replaceOnce(p, `6a03${TAG}${word(5)}`, `6a03${TAG}${word(4)}`),
    }),
    but(right, 'no OP_RETURN before the state', 'state', { preimage: replaceOnce(p, `6a03${TAG}${word(5)}`, `6103${TAG}${word(5)}`) }),
    but(rightSigned, 'the signature covers another preimage', 'abort', { preimage: patch(signed.preimage, 0, '02') }),
    ...([
      ['ALL without FORKID', '01'], ['SINGLE|FORKID', '43'], ['ALL|FORKID|ANYONECANPAY', 'c1'], ['0', '00'],
    ] as const).map(([name, type]) =>
      but(rightSigned, `the signature has sighash type ${name}`, 'digest', { args: { sig: withType(signed.signature, type) } })),
    but(rightSigned, 'the state holds another value of the readonly owner', null, { state: { owner: otherKey } }),
    but(rightSigned, 'the state holds another owner, who signed', 'abort', {
      state: { owner: otherKey }, args: { sig: sign(signed.preimage, `${'00'.repeat(31)}02`) },
    }),
    but(rightHelper, 'a private helper reads another amount', 'assert', { preimage: patch(helper.preimage, -52, le(SATS - 1, 8)) }),
    ...([
      ['version', 0, '02000000'], ['hashPrevouts', 4, '44'], ['hashSequence', 36, '44'], ['outpoint', 68, '44'],
      ['vout', 100, '04'], ['amount', -52, '11'], ['sequence', -44, '01'], ['hashOutputs', -40, '44'],
      ['locktime', -8, '01'],
    ] as const).map(([field, at, to]) => but(rightFields, `another ${field}`, 'assert', { preimage: patch(p, at, to) })),
    // Words with the top bit set are read as unsigned.
    but(rightFields, 'version, sequence and locktime above 2^31', null, {
      preimage: patch(patch(patch(p, 0, 'ffffffff'), -44, 'f0ffffff'), -8, 'feffffff'),
      args: { version: 0xffffffffn, sequence: 0xfffffff0n, locktime: 0xfffffffen },
    }),
    accepted('a method with a continuation', 'bump', { _newAmount: BigInt(SATS) }, bump.preimage),
    but(accepted('', 'bump', { _newAmount: BigInt(SATS) }, bump.preimage), 'a method with a continuation and other outputs', 'continuation', {
      preimage: patch(bump.preimage, -40, '44'.repeat(32)),
    }),
    but(right, 'a preimage of 3 bytes', 'abort', { preimage: '000000' }),
    but(right, 'a preimage too short for a scriptCode', 'abort', { preimage: `${'00'.repeat(151)}41000000` }),
    // The scriptCode of another contract, or of another instance of this one.
    // The state in it is that of the call in every one of them.
    but(right, 'one byte of the code changed', 'script', { preimage: withScript(p, patch(code + tail, 0, '61')) }),
    but(right, 'OP_1 as the whole code', 'script', { preimage: withScript(p, `51${tail}`) }),
    but(right, 'no code', 'script', { preimage: withScript(p, tail) }),
    but(right, 'the whole locking script', 'script', { preimage: withScript(p, script) }),
    but(right, 'a byte between the code and the state', 'script', { preimage: withScript(p, `${code}61${tail}`) }),
    { ...signedFor(rightSigned, withScript(signed.preimage, scriptOf(signed.preimage).replaceAll(pubKey, otherKey))),
      name: 'the script of another owner, signed by the owner of the call', refused: 'script' as const },
  ].map((c) => (c.name === 'a method with a continuation' ? { ...c, refused: 'continuation' as const } : c));

  return {
    vector_version: 1,
    notes:
      'F-0227: executeOnChainAuthoritative on compiled stateful methods. Run `method` of `anf` with `state`, `args`, ' +
      '`constructorArgs` and `sighash`. A string "<n>n" is an integer; every other string is hex. With `refused` null the ' +
      'call must succeed and return `state` unchanged. Otherwise it must be refused: `assert` = a failed assertion; ' +
      '`abort` = an operation the script aborts on; `state` = the preimage does not carry the state of the caller; ' +
      '`script` = the preimage carries another script than the one `artifact` and `constructorArgs` give; ' +
      '`argument` = the checked preimage is no SigHashPreimage argument of the method, so its script was not compared; ' +
      '`build` = the part of the script the method checks cannot be derived from the artifact. A case with ' +
      '`scriptCodeParams` runs with that field of `artifact` replaced; ' +
      '`recompile` = the artifact does not record which part of the script the preimage is checked against; ' +
      '`digest` = a signature covers another digest than `sighash` (another part of the script, or another sighash ' +
      'type), so it cannot be verified; `version` = the method has @bindingVariant all and the preimage has no ' +
      'nVersion greater than 1; `asm` = the method has an asm() span, which is not interpreted; ' +
      '`continuation` = the method creates a continuation, whose outputs the interpreter cannot rebuild, so it cannot ' +
      'check hashOutputs. `spends` are the transactions behind the accepted cases. ' +
      '`stateless` holds the same for a contract without state, and `asm` for a program the mode cannot follow. Generated by conformance/sdk-preimage/generate.ts.',
    source: `conformance/sdk-preimage/${SOURCE}`,
    constructorArgs: [TAG, 5n, true, pubKey],
    spentOutput: { script, satoshis: SATS },
    spends: { close: close.txHex, closeSigned: signed.txHex, closeByHelper: helper.txHex, fields: fields.txHex, bump: bump.txHex },
    cases,
    anf: artifact.anf,
    artifact: sdkArtifact(artifact),
    stateless: await buildStateless(signer, otherKey),
    asm: await buildAsm(signer),
  };
}

const encode = (v: unknown): string =>
  `${JSON.stringify(v, (_, x: unknown) => (typeof x === 'bigint' ? `${x}n` : x), 2)}\n`;

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const text = encode(await buildVectors());
  if (process.argv.includes('--check')) {
    if (readFileSync(VECTORS_PATH, 'utf8') !== text) throw new Error('vectors.json is stale: run without --check');
  } else {
    writeFileSync(VECTORS_PATH, text);
  }
}
