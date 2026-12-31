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
import { RunarContract } from '../../packages/runar-sdk/src/contract.js';
import { MockProvider } from '../../packages/runar-sdk/src/providers/mock.js';
import { LocalSigner } from '../../packages/runar-sdk/src/signers/local.js';
import { buildP2PKHScript } from '../../packages/runar-sdk/src/script-utils.js';

const HERE = dirname(fileURLToPath(import.meta.url));
export const VECTORS_PATH = join(HERE, 'vectors.json');
const SOURCE = 'OnChainProbe.runar.ts';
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
  refused: null | 'assert' | 'abort' | 'state' | 'continuation';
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

export async function buildVectors(): Promise<Record<string, unknown>> {
  const { artifact, diagnostics } = compile(readFileSync(join(HERE, SOURCE), 'utf8'), { fileName: SOURCE });
  if (!artifact) throw new Error(JSON.stringify(diagnostics));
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
    const signature = sig
      ? `${PrivateKey.fromHex(PRIV).sign(Hash.sha256(Utils.toArray(prepared.preimage, 'hex'))).toDER('hex') as string}41`
      : '';
    await contract.finalizeCall(prepared, sig ? { 0: signature } : {});
    if (provider.getValidationStats().validated < 1) throw new Error(`${method}: not validated`);
    return { txHex: provider.getBroadcastedTxs()[0]!, preimage: prepared.preimage, signature };
  };

  // Every terminal method here spends into the same outputs, so all of them
  // have one preimage except for the ones that depend on the transaction.
  const close = await spend('close', [5n]);
  const signed = await spend('closeSigned', [null], 'sign');
  const helper = await spend('closeByHelper', [BigInt(SATS)]);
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
  const cases: Case[] = [
    right, rightSigned, rightHelper, rightFields,
    but(right, 'a preimage of another sighash', 'assert', { sighash: '00'.repeat(32) }),
    but(right, 'one byte of the preimage changed', 'assert', { preimage: patch(p, 0, '02'), sighash: right.sighash }),
    but(right, 'the last byte of the preimage missing', 'assert', { preimage: p.slice(0, -2), sighash: right.sighash }),
    but(right, 'an integer instead of the preimage', 'assert', { args: { txPreimage: BigInt(SATS) } }),
    { ...right, name: 'no preimage', args: noPreimage, refused: 'assert' },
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
  ].map((c) => (c.name === 'a method with a continuation' ? { ...c, refused: 'continuation' as const } : c));

  return {
    vector_version: 1,
    notes:
      'F-0227: executeOnChainAuthoritative on compiled stateful methods. Run `method` of `anf` with `state`, `args`, ' +
      '`constructorArgs` and `sighash`. A string "<n>n" is an integer; every other string is hex. With `refused` null the ' +
      'call must succeed and return `state` unchanged. Otherwise it must be refused: `assert` = a failed assertion; ' +
      '`abort` = an operation the script aborts on; `state` = the preimage does not carry the state of the caller; ' +
      '`continuation` = the method creates a continuation, whose outputs the interpreter cannot rebuild, so it cannot ' +
      'check hashOutputs. `spends` are the transactions behind the accepted cases. ' +
      'Generated by conformance/sdk-preimage/generate.ts.',
    source: `conformance/sdk-preimage/${SOURCE}`,
    constructorArgs: [TAG, 5n, true, pubKey],
    spentOutput: { script, satoshis: SATS },
    spends: { close: close.txHex, closeSigned: signed.txHex, closeByHelper: helper.txHex, fields: fields.txHex, bump: bump.txHex },
    cases,
    anf: artifact.anf,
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
