/**
 * mock-preimage.ts — Standalone helpers for building mock BIP-143 preimages
 * for stateful Runar contracts.
 *
 * Designed for applications like the Runar Playground that need to execute
 * compiled contracts without real Bitcoin transactions.
 *
 * Uses @bsv/sdk (already a dependency of runar-testing) for ECDSA signing and
 * hashing.
 */

import type {
  RunarArtifact,
  StateField,
} from 'runar-ir-schema';
import {
  PrivateKey,
  Hash,
  BigNumber,
} from '@bsv/sdk';
import { encodeArg, encodeScriptNumber, patchCodePartLenSlots } from 'runar-sdk';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface StatefulPreimageParams {
  /** The compiled artifact */
  artifact: RunarArtifact;
  /** Constructor arguments (used to build the code part of the locking script) */
  constructorArgs: Record<string, bigint | boolean | string>;
  /** Current state values (the state that's in the UTXO being spent) */
  state: Record<string, bigint | boolean | string>;
  /** Which public method is being called (index into artifact.abi.methods filtered to public only) */
  methodIndex?: number;
  /** Satoshis in the UTXO being spent (default: 10000) */
  satoshis?: bigint;
  /** For state-mutating methods: the new state after the method executes (`_spentOutpointHash` is filled in) */
  newState?: Record<string, bigint | boolean | string>;
  /** For state-mutating methods: satoshis in the continuation output (default: same as input) */
  outputSatoshis?: bigint;
  /** Additional raw outputs (hex-encoded, for multi-output methods) */
  additionalOutputs?: string[];
  /** Override BIP-143 fields */
  version?: number;
  locktime?: number;
  sequence?: number;
  /**
   * Outpoint of the input being spent (72 hex chars: 32-byte txid +
   * 4-byte LE vout). Defaults to the first entry of `prevouts` when that
   * is given, otherwise to 36 zero bytes (legacy behaviour).
   */
  outpoint?: string;
  /**
   * All input outpoints of the spending transaction, in input order
   * (each 72 hex chars). When given,
   * `hashPrevouts = hash256(concat(prevouts))`, enabling multi-input
   * covenant tests (`extractHashPrevouts` / companion-input checks).
   * Defaults to `[outpoint]` (single-input, legacy behaviour).
   */
  prevouts?: string[];
}

export interface StatefulPreimageResult {
  /** Hex-encoded BIP-143 preimage */
  preimageHex: string;
  /** DER-encoded OP_PUSH_TX signature (with sighash byte) */
  signatureHex: string;
  /** Full locking script (codePart + OP_RETURN + state) */
  lockingScript: string;
  /** Just the code part (without OP_RETURN + state) */
  codePart: string;
  /** The scriptCode used in BIP-143 (post-OP_CODESEPARATOR portion) */
  scriptCode: string;
  /** hashOutputs used in the preimage */
  hashOutputs: string;
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/** SIGHASH_ALL | SIGHASH_FORKID */
const SIGHASH_ALL_FORKID = 0x41;

/** 32 zero bytes — BIP-143 fills zeroed digest fields (hashPrevouts /
 *  hashSequence / hashOutputs) with this under the relaxed sighash flags. */
const ZERO32 = '00'.repeat(32);

/** secp256k1 curve order N. */
const CURVE_ORDER = new BigNumber(
  'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141',
  16,
);

/** OP_PUSH_TX private key (k=1). */
const opPushTxPrivKey = PrivateKey.fromHex(
  '0000000000000000000000000000000000000000000000000000000000000001',
);

// ---------------------------------------------------------------------------
// Hex / byte utilities
// ---------------------------------------------------------------------------

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }
  return bytes;
}

function bytesToHex(bytes: Uint8Array | number[]): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function uint32LE(n: number): string {
  const buf = new Uint8Array(4);
  buf[0] = n & 0xff;
  buf[1] = (n >>> 8) & 0xff;
  buf[2] = (n >>> 16) & 0xff;
  buf[3] = (n >>> 24) & 0xff;
  return bytesToHex(buf);
}

function uint64LE(n: bigint): string {
  const buf = new Uint8Array(8);
  let val = n < 0n ? 0n : n;
  for (let i = 0; i < 8; i++) {
    buf[i] = Number(val & 0xffn);
    val >>= 8n;
  }
  return bytesToHex(buf);
}

// ---------------------------------------------------------------------------
// Hash helpers (using @bsv/sdk)
// ---------------------------------------------------------------------------

function sha256(data: Uint8Array): Uint8Array {
  // Hash.sha256 takes number[] and returns number[]
  const result = Hash.sha256(Array.from(data));
  return new Uint8Array(result);
}

function hash256(data: Uint8Array): Uint8Array {
  return sha256(sha256(data));
}

// ---------------------------------------------------------------------------
// State serialization (self-contained, matching runar-sdk/state.ts)
// ---------------------------------------------------------------------------

/**
 * Encode an integer as a fixed-width LE sign-magnitude byte string,
 * matching OP_NUM2BIN behaviour.
 */
function encodeNum2Bin(n: bigint, width: number): string {
  const bytes = new Uint8Array(width);
  const negative = n < 0n;
  let absVal = negative ? -n : n;

  for (let i = 0; i < width && absVal > 0n; i++) {
    bytes[i] = Number(absVal & 0xffn);
    absVal >>= 8n;
  }

  if (negative) {
    bytes[width - 1]! |= 0x80;
  }

  return bytesToHex(bytes);
}

/**
 * Encode variable-length data as Bitcoin Script push data (with length prefix).
 */
function encodePushDataState(dataHex: string): string {
  const len = dataHex.length / 2;
  if (len <= 75) {
    return len.toString(16).padStart(2, '0') + dataHex;
  } else if (len <= 0xff) {
    return '4c' + len.toString(16).padStart(2, '0') + dataHex;
  } else if (len <= 0xffff) {
    const lo = (len & 0xff).toString(16).padStart(2, '0');
    const hi = ((len >> 8) & 0xff).toString(16).padStart(2, '0');
    return '4d' + lo + hi + dataHex;
  }
  const b0 = (len & 0xff).toString(16).padStart(2, '0');
  const b1 = ((len >> 8) & 0xff).toString(16).padStart(2, '0');
  const b2 = ((len >> 16) & 0xff).toString(16).padStart(2, '0');
  const b3 = ((len >> 24) & 0xff).toString(16).padStart(2, '0');
  return '4e' + b0 + b1 + b2 + b3 + dataHex;
}

function encodeStateValue(value: unknown, type: string): string {
  switch (type) {
    case 'int':
    case 'bigint': {
      let n: bigint;
      if (typeof value === 'bigint') {
        n = value;
      } else if (typeof value === 'string' && value.endsWith('n')) {
        n = BigInt(value.slice(0, -1));
      } else {
        n = BigInt(value as number);
      }
      return encodeNum2Bin(n, 8);
    }
    case 'bool': {
      return value ? '01' : '00';
    }
    case 'PubKey':
    case 'Addr':
    case 'Ripemd160':
    case 'Sha256':
    case 'Point':
      return String(value);
    default: {
      const hex = String(value);
      if (hex.length === 0) return '00';
      return encodePushDataState(hex);
    }
  }
}

/** The hidden state field the compiler adds; a caller may leave it out where the value is known. */
const OUTPOINT_FIELD = '_spentOutpointHash';

/** `state` as deployed: the hidden field is 32 zero bytes unless the caller gives it. */
function deployedState<T>(state: Record<string, T>): Record<string, T | string> {
  return { [OUTPOINT_FIELD]: ZERO32, ...state };
}

/**
 * Serialize state values to hex bytes (no OP_RETURN prefix).
 *
 * Field order is determined by the `index` property of each StateField.
 */
export function serializeState(
  fields: StateField[],
  values: Record<string, unknown>,
): string {
  const sorted = [...fields].sort((a, b) => a.index - b.index);
  let hex = '';
  for (const field of sorted) {
    const value = values[field.name];
    if (value === undefined && field.name === OUTPOINT_FIELD) {
      throw new Error(`serializeState: no value for '${OUTPOINT_FIELD}', the sha256 of the outpoint the continuation spends`);
    }
    hex += encodeStateValue(value, field.type);
  }
  return hex;
}

// ---------------------------------------------------------------------------
// Varint encoding
// ---------------------------------------------------------------------------

function encodeVarint(n: number): string {
  if (n < 0xfd) return n.toString(16).padStart(2, '0');
  if (n <= 0xffff) {
    return (
      'fd' +
      (n & 0xff).toString(16).padStart(2, '0') +
      ((n >> 8) & 0xff).toString(16).padStart(2, '0')
    );
  }
  if (n <= 0xffffffff) {
    return 'fe' + uint32LE(n);
  }
  throw new Error('Varint too large');
}

// ---------------------------------------------------------------------------
// Code part building
// ---------------------------------------------------------------------------

/**
 * Build the code part of the locking script the way `RunarContract` deploys
 * it (F-0064): constructor args into `constructorSlots`, the ADJUSTED
 * OP_CODESEPARATOR index into every `codeSepIndexSlots` placeholder, and the
 * deployed code-part length into every `codePartLenSlots` pin field.
 *
 * Args are encoded with the SDK's `encodeArg` (minimal script-number /
 * push-data encodings) so the code part — and anything hashed from it — is
 * byte-identical to the script `RunarContract` deploys. The codeSep-slot and
 * offset arithmetic mirrors `RunarContract._resolvedCodeSepSlotValues` /
 * `adjustCodeSepOffset`; the pin patch is the SDK's own `patchCodePartLenSlots`.
 *
 * A constructor arg missing from `constructorArgs` leaves its OP_0
 * placeholder in place (legacy behaviour) and contributes no offset shift.
 */
function ctorSlotEncodings(
  artifact: RunarArtifact,
  constructorArgs: Record<string, bigint | boolean | string>,
): Array<{ byteOffset: number; encoded: string }> {
  const out: Array<{ byteOffset: number; encoded: string }> = [];
  for (const slot of artifact.constructorSlots ?? []) {
    const paramName = artifact.abi.constructor.params[slot.paramIndex]?.name;
    if (!paramName) continue;
    const value = constructorArgs[paramName];
    if (value === undefined) continue;
    out.push({ byteOffset: slot.byteOffset, encoded: encodeArg(value) });
  }
  return out;
}

/** Adjusted codeSep index per `codeSepIndexSlots` entry (ascending template order). */
function resolvedCodeSepSlotValues(
  artifact: RunarArtifact,
  ctorSubs: ReadonlyArray<{ byteOffset: number; encoded: string }>,
): Array<{ templateByteOffset: number; adjustedValue: number }> {
  const sorted = [...(artifact.codeSepIndexSlots ?? [])].sort(
    (a, b) => a.byteOffset - b.byteOffset,
  );
  const result: Array<{ templateByteOffset: number; adjustedValue: number }> = [];
  for (const slot of sorted) {
    let shift = 0;
    for (const cs of ctorSubs) {
      if (cs.byteOffset < slot.codeSepIndex) shift += cs.encoded.length / 2 - 1;
    }
    for (const prev of result) {
      if (prev.templateByteOffset < slot.codeSepIndex) {
        shift += encodeScriptNumber(BigInt(prev.adjustedValue)).length / 2 - 1;
      }
    }
    result.push({ templateByteOffset: slot.byteOffset, adjustedValue: slot.codeSepIndex + shift });
  }
  return result;
}

/** All template substitutions (constructor args + codeSep index slots). */
function templateSubstitutions(
  artifact: RunarArtifact,
  constructorArgs: Record<string, bigint | boolean | string>,
): Array<{ byteOffset: number; encoded: string }> {
  const ctorSubs = ctorSlotEncodings(artifact, constructorArgs);
  const subs = [...ctorSubs];
  for (const rs of resolvedCodeSepSlotValues(artifact, ctorSubs)) {
    subs.push({
      byteOffset: rs.templateByteOffset,
      encoded: encodeScriptNumber(BigInt(rs.adjustedValue)),
    });
  }
  return subs;
}

/** Map a template byte offset to its offset in the substituted script. */
function adjustTemplateOffset(
  baseOffset: number,
  subs: ReadonlyArray<{ byteOffset: number; encoded: string }>,
): number {
  let shift = 0;
  for (const s of subs) {
    if (s.byteOffset < baseOffset) shift += s.encoded.length / 2 - 1;
  }
  return baseOffset + shift;
}

function buildCodePart(
  artifact: RunarArtifact,
  constructorArgs: Record<string, bigint | boolean | string>,
): string {
  let script = artifact.script;
  const subs = templateSubstitutions(artifact, constructorArgs);
  // F-0141: a `codePartLenSlots`-only artifact still needs its length pins
  // patched (matches Java `ContractScript.buildCodeScript`).
  if (subs.length === 0 && !(artifact.codePartLenSlots?.length)) return script;
  // Apply descending by byteOffset so each splice leaves lower offsets valid.
  const desc = [...subs].sort((a, b) => b.byteOffset - a.byteOffset);
  for (const sub of desc) {
    const hexOffset = sub.byteOffset * 2;
    // Replace the OP_0 placeholder (2 hex chars) with the encoded value
    script = script.slice(0, hexOffset) + sub.encoded + script.slice(hexOffset + 2);
  }
  return patchCodePartLenSlots(artifact, script, subs, script.length / 2);
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Build the locking script for a stateful contract:
 * codePart + OP_RETURN + serialized state. A `_spentOutpointHash` field that
 * `state` leaves out is written as deployed (32 zero bytes).
 */
export function buildLockingScript(
  artifact: RunarArtifact,
  constructorArgs: Record<string, bigint | boolean | string>,
  state: Record<string, bigint | boolean | string>,
): string {
  const codePart = buildCodePart(artifact, constructorArgs);
  const stateFields = artifact.stateFields ?? [];
  if (stateFields.length === 0) {
    return codePart;
  }
  const stateHex = serializeState(stateFields, deployedState(state));
  // 0x6a = OP_RETURN
  return codePart + '6a' + stateHex;
}

/**
 * Build a continuation output (for state-mutating methods).
 * Returns the serialized output: amount(8-byte LE) + varint(scriptLen) + script.
 * If the contract has the hidden `_spentOutpointHash` field, `newState` must hold
 * it: the sha256 of the spent outpoint. `buildStatefulPreimage` fills it in.
 */
export function buildContinuationOutput(
  codePart: string,
  stateFields: StateField[],
  newState: Record<string, bigint | boolean | string>,
  satoshis: bigint,
): string {
  const stateHex = serializeState(stateFields, newState);
  const script = codePart + '6a' + stateHex;
  const scriptBytes = script.length / 2;
  return uint64LE(satoshis) + encodeVarint(scriptBytes) + script;
}

/**
 * Compute hashOutputs for BIP-143 from one or more serialized outputs.
 * Each output is: amount(8-byte LE) + varint(scriptLen) + script
 */
export function computeHashOutputs(outputs: string[]): string {
  if (outputs.length === 0) {
    // hash256 of empty data
    return bytesToHex(hash256(new Uint8Array(0)));
  }
  const combined = outputs.join('');
  return bytesToHex(hash256(hexToBytes(combined)));
}

/**
 * Build a complete mock BIP-143 preimage that passes all compiled contract
 * verification (checkPreimage signature check + state deserialization).
 *
 * Returns the preimage hex, the OP_PUSH_TX signature, the full locking script,
 * and the codePart (code without state).
 */
export function buildStatefulPreimage(
  params: StatefulPreimageParams,
): StatefulPreimageResult {
  const {
    artifact,
    constructorArgs,
    state,
    methodIndex = 0,
    satoshis = 10000n,
    newState,
    outputSatoshis,
    additionalOutputs = [],
    version = 1,
    locktime = 0,
    sequence = 0xffffffff,
    outpoint,
    prevouts,
  } = params;

  // Validate outpoint / prevouts overrides (72 hex chars = 36 bytes each).
  const OUTPOINT_RE = /^[0-9a-fA-F]{72}$/;
  if (outpoint !== undefined && !OUTPOINT_RE.test(outpoint)) {
    throw new Error(
      `buildStatefulPreimage: outpoint must be 72 hex chars (32-byte txid + 4-byte LE vout), got ${outpoint.length} chars`,
    );
  }
  if (prevouts !== undefined) {
    if (prevouts.length === 0) {
      throw new Error('buildStatefulPreimage: prevouts must not be empty');
    }
    for (const [idx, po] of prevouts.entries()) {
      if (!OUTPOINT_RE.test(po)) {
        throw new Error(
          `buildStatefulPreimage: prevouts[${idx}] must be 72 hex chars (32-byte txid + 4-byte LE vout), got ${po.length} chars`,
        );
      }
    }
  }

  // Build code part and full locking script
  const codePart = buildCodePart(artifact, constructorArgs);
  const stateFields = artifact.stateFields ?? [];
  const lockingScript =
    stateFields.length > 0
      ? codePart + '6a' + serializeState(stateFields, deployedState(state))
      : codePart;

  // Issue #123: resolve the method's declared @sighash mode (default 0x41).
  // methodIndex indexes the public-methods list.
  const publicMethods = (artifact.abi?.methods ?? []).filter((m) => m.isPublic);
  const sigHashType = publicMethods[methodIndex]?.sigHashType ?? SIGHASH_ALL_FORKID;
  const base = sigHashType & 0x1f;
  const acp = (sigHashType & 0x80) !== 0;

  // Determine OP_CODESEPARATOR offset for the scriptCode
  let codeSepIndex: number | undefined;
  if (
    artifact.codeSeparatorIndices &&
    artifact.codeSeparatorIndices.length > methodIndex
  ) {
    codeSepIndex = artifact.codeSeparatorIndices[methodIndex];
  } else if (artifact.codeSeparatorIndex !== undefined) {
    codeSepIndex = artifact.codeSeparatorIndex;
  }

  // scriptCode: post-OP_CODESEPARATOR portion of the locking script.
  // The separator byte (0xab) is excluded from scriptCode.
  let scriptCode: string;
  if (codeSepIndex !== undefined) {
    // F-0064: the template index shifted by every slot expansion before it
    // (what RunarContract.getSubscriptForSigning signs over).
    codeSepIndex = adjustTemplateOffset(
      codeSepIndex,
      templateSubstitutions(artifact, constructorArgs),
    );
    scriptCode = lockingScript.slice((codeSepIndex + 1) * 2);
  } else {
    scriptCode = lockingScript;
  }

  // Outpoint of the input being spent. Default: first prevout when given,
  // otherwise 32 zero bytes (txid) + 00000000 (vout 0) — legacy behaviour.
  const spentOutpoint = (
    outpoint ?? prevouts?.[0] ?? '00'.repeat(32) + '00000000'
  ).toLowerCase();

  // Build outputs
  const outputs: string[] = [];
  if (newState) {
    const outSats = outputSatoshis ?? satoshis;
    const bound = { [OUTPOINT_FIELD]: bytesToHex(sha256(hexToBytes(spentOutpoint))), ...newState };
    outputs.push(
      buildContinuationOutput(codePart, stateFields, bound, outSats),
    );
  }
  for (const rawOut of additionalOutputs) {
    outputs.push(rawOut);
  }

  // BIP-143 hashOutputs by sighash base:
  //   ALL    -> hash256(all outputs)
  //   SINGLE -> hash256(the single output at THIS input's index), or 32 zero
  //             bytes when inputIndex >= outputs.length. It must NOT digest the
  //             whole output set — under SINGLE every other output is
  //             attacker-controllable, so hashing them all would diverge from
  //             the real BIP-143 sighash and make the mock validate spends the
  //             chain rejects. The mock spends a single input at index 0.
  //   NONE   -> 32 zero bytes (no outputs committed)
  const inputIndex = 0;
  let hashOutputsHex: string;
  if (base === 0x02 /* NONE */) {
    hashOutputsHex = ZERO32;
  } else if (base === 0x03 /* SINGLE */) {
    hashOutputsHex =
      inputIndex < outputs.length
        ? bytesToHex(hash256(hexToBytes(outputs[inputIndex]!)))
        : ZERO32;
  } else {
    hashOutputsHex = computeHashOutputs(outputs);
  }

  // Build BIP-143 preimage manually
  //
  // Format:
  //   nVersion (4 bytes LE)
  //   hashPrevouts (32 bytes)
  //   hashSequence (32 bytes)
  //   outpoint (36 bytes: txid 32 + vout 4)
  //   scriptCode (varint + script bytes)
  //   amount (8 bytes LE)
  //   nSequence (4 bytes LE)
  //   hashOutputs (32 bytes)
  //   nLocktime (4 bytes LE)
  //   sighashType (4 bytes LE)

  const nVersion = uint32LE(version);

  // hashPrevouts = hash256(concat(all input outpoints)).
  // Default (single input): hash256(spent outpoint).
  // Issue #123: ANYONECANPAY zeroes hashPrevouts (only this input is signed).
  const prevoutsHex = prevouts
    ? prevouts.join('').toLowerCase()
    : spentOutpoint;
  const hashPrevouts = acp ? ZERO32 : bytesToHex(hash256(hexToBytes(prevoutsHex)));

  // hashSequence = hash256(sequence as 4-byte LE).
  // Issue #123: zeroed under anything but pure SIGHASH_ALL (NONE / SINGLE /
  // ANYONECANPAY all clear it).
  const hashSequenceSound = base === 0x01 /* ALL */ && !acp;
  const hashSequence = hashSequenceSound
    ? bytesToHex(hash256(hexToBytes(uint32LE(sequence))))
    : ZERO32;

  // scriptCode with varint length prefix
  const scriptCodeBytes = scriptCode.length / 2;
  const scriptCodePrefixed = encodeVarint(scriptCodeBytes) + scriptCode;

  // amount (8 bytes LE, unsigned)
  const amountHex = uint64LE(satoshis);

  // nSequence (4 bytes LE)
  const nSequence = uint32LE(sequence);

  // nLocktime (4 bytes LE)
  const nLocktime = uint32LE(locktime);

  // sighashType (4 bytes LE) — the method's declared @sighash mode (issue #123).
  const sighashType = uint32LE(sigHashType);

  const preimageHex =
    nVersion +
    hashPrevouts +
    hashSequence +
    spentOutpoint +
    scriptCodePrefixed +
    amountHex +
    nSequence +
    hashOutputsHex +
    nLocktime +
    sighashType;

  // Sign the preimage with k=1
  // BIP-143: sighash = sha256(preimage), then PrivateKey.sign does another sha256
  // internally, so we pass sha256(preimage) to get hash256(preimage) as the
  // actual ECDSA digest.
  const preimageBytes = hexToBytes(preimageHex);
  const singleHash = sha256(preimageBytes);
  const signature = opPushTxPrivKey.sign(Array.from(singleHash));

  // Enforce low-S
  const halfN = CURVE_ORDER.div(new BigNumber(2));
  if (signature.s.gt(halfN)) {
    signature.s = CURVE_ORDER.sub(signature.s);
  }

  const derHex = signature.toDER('hex') as string;
  const signatureHex =
    derHex + (sigHashType & 0xff).toString(16).padStart(2, '0');

  return {
    preimageHex,
    signatureHex,
    lockingScript,
    codePart,
    scriptCode,
    hashOutputs: hashOutputsHex,
  };
}
