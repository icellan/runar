/**
 * Rúnar Reference Interpreter — a definitional interpreter that directly
 * executes the Rúnar AST without compiling to Bitcoin Script.
 *
 * This serves as a semantic oracle for testing: given the same inputs,
 * the interpreter and the compiled+executed Bitcoin Script should produce
 * equivalent results.
 *
 * We import types from runar-ir-schema (the Rúnar AST definitions).
 */

import { createHash, createVerify, createPublicKey } from 'node:crypto';
import { wotsVerify as wotsVerifyImpl } from '../crypto/wots.js';
import { wotsPlusVerify as wotsPlusVerifyImpl } from '../crypto/wots-plus.js';
import {
  slhVerify as slhVerifyImpl,
  SLH_SHA2_128s, SLH_SHA2_128f,
  SLH_SHA2_192s, SLH_SHA2_192f,
  SLH_SHA2_256s, SLH_SHA2_256f,
} from '../crypto/slh-dsa.js';
import { STATE_FIELD_WIDTHS } from 'runar-ir-schema';
import { onlyReaches } from './param-use.js';
import { verifyTestMessageSig, checkSigEncodingError } from '../crypto/ecdsa.js';
import { rabinVerify as rabinVerifyImpl } from '../crypto/rabin.js';
import type {
  ContractNode,
  MethodNode,
  Statement,
  Expression,
  BinaryOp,
  UnaryOp,
} from 'runar-ir-schema';
import {
  hexToBytes,
  encodeScriptNumber,
  decodeScriptNumber,
  scriptNumberBitwiseBytes,
  scriptNumberInvertBytes,
  scriptNumberShiftBytes,
} from '../vm/utils.js';

// ---------------------------------------------------------------------------
// Interpreter value types
// ---------------------------------------------------------------------------

export type RunarValue =
  // `scriptBytes`, when present, is the EXACT byte array this value would occupy
  // on the deployed script's stack. It is set ONLY by the byte-array ops
  // (`<< >> & | ^ ~`), whose results can be non-minimal (e.g. `2 << 8` leaves a
  // 1-byte 0x00). A subsequent length-sensitive `& | ^`/shift must see that real
  // length to agree with the deployed script, so those ops thread `scriptBytes`.
  // Absent means "derive the minimal encoding of `value`" — correct for values
  // from every other source (literals, arithmetic, loads), which are minimal
  // on-chain.
  //
  // "only `value` matters" for non-byte ops is WRONG and used to be written
  // here. Every NUMERIC consumer on chain (OP_ADD/OP_SUB/OP_MUL/OP_DIV/OP_MOD,
  // OP_NUMEQUAL and the relational ops, and a shift's COUNT operand) decodes
  // its operand with fRequireMinimal=true and ABORTS on a non-minimal encoding.
  // A shift result such as `1 >> 1` = [0x00] is exactly that. Reading only
  // `value` there re-minimises it and accepts a spend the deployed script
  // rejects — the funds-locking direction. See `assertMinimalNumericOperand`.
  | { kind: 'bigint'; value: bigint; scriptBytes?: Uint8Array }
  | { kind: 'boolean'; value: boolean }
  | { kind: 'bytes'; value: Uint8Array }
  | { kind: 'void' };

// ---------------------------------------------------------------------------
// Result types
// ---------------------------------------------------------------------------

export interface InterpreterResult {
  success: boolean;
  error?: string;
  returnValue?: RunarValue;
  /**
   * F-0995: the failure is the interpreter's own (a construct or a witness it
   * cannot run), so it says nothing about whether the contract accepts.
   */
  notModelled?: boolean;
}

// ---------------------------------------------------------------------------
// Internal exceptions for control flow
// ---------------------------------------------------------------------------


/**
 * R-119 — the reference interpreter must refuse exactly what the emitted script
 * refuses.
 *
 * `bbEmitCanonVerify` (compilers/go/codegen/babybear.go and its five ports)
 * gates every witness operand of the BabyBear builtins to [0, p-1] with
 * `OP_WITHIN OP_VERIFY`. Without the same bound here the source-vs-script
 * differential oracle disagrees on every non-canonical witness, and
 * `TestContract` keeps telling an author a spend works that the chain rejects.
 * Same three-places rule as `pow` (R-169), minus the folder — the constant
 * folder does not fold these builtins.
 *
 * The bound is on the INPUT, not a fix-up of the output, for the reason the
 * emitter records: reducing would leave `v` and `v + p` as two accepted
 * spellings of one element, which is the aliasing the finding is about.
 */
const BB_FIELD_P = 2013265921n;

function assertBBFieldElement(funcName: string, v: bigint, argIndex: number): bigint {
  if (v < 0n || v >= BB_FIELD_P) {
    throw new Error(
      `${funcName}: argument ${argIndex} is ${v}, which is not a BabyBear field ` +
      `element — the emitted script requires 0 <= x < ${BB_FIELD_P}`,
    );
  }
  return v;
}

/** F-0995: the interpreter cannot run this case. Not a contract verdict. */
class NotModelledError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'NotModelledError';
  }
}

class AssertionError extends Error {
  constructor(message?: string) {
    super(message ?? 'assert failed');
    this.name = 'AssertionError';
  }
}

/** Byte width of a fixed-width byte type, the one the script checks on public-method parameters. */
function paramWidth(type: string): number | undefined {
  const field = STATE_FIELD_WIDTHS[type];
  return field?.encoding === 'raw' ? field.size : undefined;
}
/** A PubKey that reaches only these has no width check (05-stack-lower.ts PUBKEY_VERIFY_FUNCS). */
const PUBKEY_VERIFY_FUNCS: ReadonlySet<string> = new Set(['checkSig', 'checkMultiSig', 'hash160']);

class ReturnException {
  constructor(public readonly value: RunarValue | undefined) {}
}

// ---------------------------------------------------------------------------
// Environment (lexical scope)
// ---------------------------------------------------------------------------

class Environment {
  private readonly scopes: Map<string, RunarValue>[] = [];

  constructor(initial?: Map<string, RunarValue>) {
    this.scopes.push(initial ?? new Map());
  }

  pushScope(): void {
    this.scopes.push(new Map());
  }

  popScope(): void {
    if (this.scopes.length <= 1) {
      throw new NotModelledError('Cannot pop the root scope');
    }
    this.scopes.pop();
  }

  get(name: string): RunarValue {
    for (let i = this.scopes.length - 1; i >= 0; i--) {
      const scope = this.scopes[i]!;
      if (scope.has(name)) {
        return scope.get(name)!;
      }
    }
    throw new NotModelledError(`Undefined variable: ${name}`);
  }

  set(name: string, value: RunarValue): void {
    // Try to find and update in existing scopes first (assignment).
    for (let i = this.scopes.length - 1; i >= 0; i--) {
      const scope = this.scopes[i]!;
      if (scope.has(name)) {
        scope.set(name, value);
        return;
      }
    }
    // Otherwise define in the current (innermost) scope.
    this.scopes[this.scopes.length - 1]!.set(name, value);
  }

  define(name: string, value: RunarValue): void {
    this.scopes[this.scopes.length - 1]!.set(name, value);
  }
}

/**
 * The value a property holds once a call is over (F-0488). Within a call the
 * property keeps the exact, possibly non-minimal bytes the method wrote,
 * because the script only renames the stack slot. Between calls the state is
 * serialized at a fixed width and read back through `OP_BIN2NUM`, so a width
 * never outlives the call.
 */
function committed(value: RunarValue): RunarValue {
  return value.kind === 'bigint' && value.scriptBytes !== undefined
    ? { kind: 'bigint', value: value.value }
    : value;
}

/**
 * `OP_SPLIT` aborts on an out-of-range index — it does not clamp (NEW-010).
 *
 * `Uint8Array.slice` clamps an out-of-range range and reads a NEGATIVE start
 * from the END of the array, so forwarding a caller's bounds to it made the
 * interpreter accept three families of call the chain aborts on: `start > len`,
 * `start + len > len`, and a negative bound.
 *
 * The guard is the engine's own, verbatim — `@bsv/sdk`'s `Spend` for
 * `OP_SPLIT`:
 *
 *     if (splitIndexBigInt < 0n || splitIndexBigInt > BigInt(dataToSplit.length))
 *
 * Callers must apply it once per `OP_SPLIT` the compiler actually emits, with
 * the size of the buffer THAT split sees — `substr` lowers to two of them, and
 * the second sees only the remainder.
 */
function checkSplitIndex(size: bigint, index: bigint): void {
  if (index < 0n || index > size) {
    throw new Error(
      'OP_SPLIT requires the first stack item to be a non-negative number ' +
        'less than or equal to the size of the second-from-top stack item.',
    );
  }
}

/** `@bsv/sdk`'s `Spend` push/element ceiling, which `OP_NUM2BIN` also enforces. */
const MAX_SCRIPT_ELEMENT_SIZE = 1024n * 1024n * 1024n;

/**
 * `OP_NUM2BIN` aborts when the requested width cannot hold the value — it does
 * not truncate (NEW-011).
 *
 * The old code kept `encoded.slice(0, min(encoded.length, byteLen))`, so
 * `num2bin(70000n, 1n)` returned the bytes of 112 with no error: not merely a
 * wrong accept/reject bit, but a VALUE the chain never produces, silently fed
 * to every downstream comparison in the test.
 *
 * The engine minimally-encodes the number it pops before measuring it, which is
 * what `encodeScriptNumber` already returns here — so comparing the minimal
 * width against the requested one is the same test `Spend` makes:
 *
 *     rawnum = minimallyEncode(rawnum); if (rawnum.length > size) abort
 *
 * The size bound is the engine's too: a negative width, or one past the element
 * ceiling, aborts before the width comparison.
 */
function checkNum2BinWidth(minimalWidth: number, byteLen: bigint): void {
  if (byteLen < 0n || byteLen > MAX_SCRIPT_ELEMENT_SIZE) {
    throw new Error(
      `It's not currently possible to push data larger than ${MAX_SCRIPT_ELEMENT_SIZE} ` +
        'bytes or negative size.',
    );
  }
  if (BigInt(minimalWidth) > byteLen) {
    throw new Error(
      'OP_NUM2BIN requires that the size expressed in the top stack item is ' +
        'large enough to hold the value expressed in the second-from-top stack item.',
    );
  }
}

// ---------------------------------------------------------------------------
// RunarInterpreter
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Partial SHA-256 (FIPS 180-4 §6.2.2), for the `sha256Compress` /
// `sha256Finalize` builtins. Pure byte functions, mirroring the reference in
// `packages/runar-py/runar/builtins.py` (R-226).
// ---------------------------------------------------------------------------

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const rotr32 = (x: number, n: number): number => ((x >>> n) | (x << (32 - n))) >>> 0;

/** One SHA-256 block compression: 32-byte state + 64-byte block -> 32-byte state. */
function sha256Compress(state: Uint8Array, block: Uint8Array): Uint8Array {
  const h = new Uint32Array(8);
  const sv = new DataView(state.buffer, state.byteOffset, state.byteLength);
  for (let i = 0; i < 8; i++) h[i] = sv.getUint32(i * 4, false);

  const w = new Uint32Array(64);
  const bv = new DataView(block.buffer, block.byteOffset, block.byteLength);
  for (let i = 0; i < 16; i++) w[i] = bv.getUint32(i * 4, false);
  for (let t = 16; t < 64; t++) {
    const s0 = (rotr32(w[t - 15]!, 7) ^ rotr32(w[t - 15]!, 18) ^ (w[t - 15]! >>> 3)) >>> 0;
    const s1 = (rotr32(w[t - 2]!, 17) ^ rotr32(w[t - 2]!, 19) ^ (w[t - 2]! >>> 10)) >>> 0;
    w[t] = (s1 + w[t - 7]! + s0 + w[t - 16]!) >>> 0;
  }

  let [a, b, c, d, e, f, g, hh] = [h[0]!, h[1]!, h[2]!, h[3]!, h[4]!, h[5]!, h[6]!, h[7]!];
  for (let t = 0; t < 64; t++) {
    const S1 = (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) >>> 0;
    const ch = ((e & f) ^ (~e & g)) >>> 0;
    const temp1 = (hh + S1 + ch + SHA256_K[t]! + w[t]!) >>> 0;
    const S0 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) >>> 0;
    const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
    const temp2 = (S0 + maj) >>> 0;
    hh = g; g = f; f = e;
    e = (d + temp1) >>> 0;
    d = c; c = b; b = a;
    a = (temp1 + temp2) >>> 0;
  }

  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  const next = [a, b, c, d, e, f, g, hh];
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, (h[i]! + next[i]!) >>> 0, false);
  return out;
}

/**
 * Whether `method`, or a private helper it calls, names `addOutput` or
 * `addRawOutput` on any path. This is static, as in the compiler: it decides
 * whether the method gets the default state continuation.
 */
function emitsStateOutput(method: MethodNode, methods: MethodNode[], seen = new Set<MethodNode>()): boolean {
  seen.add(method);
  const visit = (node: unknown): boolean => {
    if (typeof node !== 'object' || node === null) return false;
    const { kind, callee } = node as { kind?: string; callee?: { name?: string; property?: string } };
    if (kind === 'call_expr' && callee) {
      const name = callee.property ?? callee.name;
      if (name === 'addOutput' || name === 'addRawOutput') return true;
      const helper = methods.find((m) => m.name === name);
      if (helper && !seen.has(helper) && emitsStateOutput(helper, methods, seen)) return true;
    }
    return Object.values(node).some(visit);
  };
  return visit(method.body);
}

/** SHA-256 padding + the final one or two compressions. */
function sha256Finalize(state: Uint8Array, remaining: Uint8Array, msgBitLen: bigint): Uint8Array {
  const withMarker = new Uint8Array(remaining.length + 1);
  withMarker.set(remaining);
  withMarker[remaining.length] = 0x80;

  const blocks = withMarker.length + 8 <= 64 ? 1 : 2;
  const padded = new Uint8Array(blocks * 64);
  padded.set(withMarker);
  new DataView(padded.buffer).setBigUint64(padded.length - 8, msgBitLen, false);

  let s = state;
  for (let i = 0; i < blocks; i++) {
    s = sha256Compress(s, padded.subarray(i * 64, (i + 1) * 64));
  }
  return s;
}


export class RunarInterpreter {
  private props: Map<string, RunarValue>;
  private _outputs: { satoshis: RunarValue; stateValues: Record<string, RunarValue> }[] = [];
  private _contract: ContractNode | null = null;
  private _mockPreimage: Record<string, bigint> = {
    locktime: 0n,
    amount: 10000n,
    version: 1n,
    sequence: 0xfffffffen,
  };
  private _mockPreimageBytes: Record<string, Uint8Array> = {};
  // F-024 (R14): the value `continuationAmount()` reads (the default
  // continuation's `_newAmount`). Unset = the honest continuation, which
  // keeps the input's value (the mock preimage's `amount`).
  private _continuationAmount: bigint | undefined;
  // Witness bytes for auto-injected intent-intrinsic params, keyed by the
  // ANF-level synthetic name (`_prevOutScript_<idx>`, `_serialisedOutputs`).
  // Tests populate these via TestContract.setPrevOutScript / .setSerialisedOutputs;
  // the AST interpreter consults this map when evaluating the desugar of
  // extractPrevOutputScript / requireOutputP2PKH (see evalCallExpr).
  private _witnessBytes: Record<string, Uint8Array> = {};
  // F-0214: set only while `outcomeIgnoringAsserts` runs.
  private _ignoreAsserts = false;
  private _attempted: { props: Map<string, RunarValue>; outputs: { satoshis: RunarValue; stateValues: Record<string, RunarValue> }[] } | undefined;

  /**
   * @param properties - Contract constructor properties (name -> value).
   */
  constructor(properties: Record<string, RunarValue>) {
    this.props = new Map();
    for (const [k, v] of Object.entries(properties)) {
      this.props.set(k, v);
    }
  }

  setContract(contract: ContractNode): void { this._contract = contract; }
  setMockPreimage(overrides: Record<string, bigint>): void { Object.assign(this._mockPreimage, overrides); }
  setMockPreimageBytes(overrides: Record<string, Uint8Array>): void { Object.assign(this._mockPreimageBytes, overrides); }
  setContinuationAmount(amount: bigint | undefined): void { this._continuationAmount = amount; }
  setPrevOutScript(inputIndex: bigint | number, bytes: Uint8Array): void {
    const idx = typeof inputIndex === 'bigint' ? inputIndex.toString() : String(inputIndex);
    this._witnessBytes[`_prevOutScript_${idx}`] = bytes;
  }
  setSerialisedOutputs(bytes: Uint8Array): void {
    this._witnessBytes['_serialisedOutputs'] = bytes;
  }
  setWitnessBytes(overrides: Record<string, Uint8Array>): void { Object.assign(this._witnessBytes, overrides); }
  /** Copy of the witness map, for a caller that wants to restore it after a one-shot override. */
  snapshotWitnessBytes(): Record<string, Uint8Array> { return { ...this._witnessBytes }; }
  restoreWitnessBytes(snapshot: Record<string, Uint8Array>): void { this._witnessBytes = { ...snapshot }; }
  resetOutputs(): void { this._outputs = []; }
  getOutputs(): { satoshis: RunarValue; stateValues: Record<string, RunarValue> }[] { return [...this._outputs]; }
  getState(): Record<string, RunarValue> {
    const state: Record<string, RunarValue> = {};
    for (const [k, v] of this.props) state[k] = v;
    return state;
  }
  setState(state: Record<string, RunarValue>): void { this.props = new Map(Object.entries(state)); }

  /** The transaction fields the `extract*` / `continuationAmount` builtins read (F-0214). */
  spendContext(): {
    preimage: { locktime: bigint; amount: bigint; version: bigint; sequence: bigint };
    preimageBytes: Record<string, Uint8Array>;
    continuationAmount: bigint;
    witness: Record<string, Uint8Array>;
  } {
    const m = this._mockPreimage;
    const amount = m['amount'] ?? 10000n;
    return {
      preimage: { locktime: m['locktime'] ?? 0n, amount, version: m['version'] ?? 1n, sequence: m['sequence'] ?? 0xfffffffen },
      preimageBytes: { ...this._mockPreimageBytes },
      continuationAmount: this._continuationAmount ?? amount,
      witness: { ...this._witnessBytes },
    };
  }

  /**
   * F-0214: the state and outputs `methodName` would leave if no `assert`,
   * parameter gate, intrinsic guard or failed signature stopped it, i.e. the
   * transaction an attacker builds for a call this interpreter rejects. An error
   * with no value to go on with (a zero divisor, an out-of-range split, a
   * construct this interpreter does not support) still ends the run; `stoppedBy`
   * then says why, and the state and outputs are only what was built so far.
   * The contract's own state and outputs are not changed.
   */
  outcomeIgnoringAsserts(
    contract: ContractNode,
    methodName: string,
    args: Record<string, RunarValue>,
  ): {
    state: Record<string, RunarValue>;
    outputs: { satoshis: RunarValue; stateValues: Record<string, RunarValue> }[];
    stoppedBy: string | undefined;
  } {
    const props = this.props;
    const outputs = this._outputs;
    this.props = new Map(props);
    this._outputs = [];
    this._attempted = undefined;
    this._ignoreAsserts = true;
    try {
      const run = this.executeMethod(contract, methodName, args);
      // A call refused before its body ran attempted nothing.
      const attempted = (this._attempted ?? { props, outputs: [] }) as { props: Map<string, RunarValue>; outputs: typeof outputs };
      return {
        state: Object.fromEntries(attempted.props),
        outputs: attempted.outputs,
        stoppedBy: run.success ? undefined : (run.error ?? 'unknown error'),
      };
    } finally {
      this._ignoreAsserts = false;
      this._attempted = undefined;
      this.props = props;
      this._outputs = outputs;
    }
  }

  /**
   * Execute a public method on a parsed Rúnar contract AST.
   *
   * @param contract  - The parsed ContractNode (Rúnar AST).
   * @param methodName - Name of the public method to execute.
   * @param args      - Method arguments (name -> value).
   */
  executeMethod(
    contract: ContractNode,
    methodName: string,
    args: Record<string, RunarValue>,
  ): InterpreterResult {
    const method = contract.methods.find(
      (m) => m.name === methodName && m.visibility === 'public',
    );
    if (!method) {
      return { success: false, error: `Method not found: ${methodName}`, notModelled: true };
    }

    // Build the initial environment with method parameters.
    const initMap = new Map<string, RunarValue>();
    for (const param of method.params) {
      const arg = args[param.name];
      if (arg === undefined) {
        return {
          success: false,
          error: `Missing argument: ${param.name}`,
          notModelled: true,
        };
      }
      // W3 / BoolBamboozle mirror (F-0149): the compiled script gates every
      // `boolean` public-method parameter to the ABI encoding {[], [0x01]}
      // before the body runs (05-stack-lower.ts emitBooleanParamGate, a
      // bytewise OP_EQUAL). A JS boolean always encodes to one of those; a raw
      // ByteString or a bigint handed to a boolean parameter may not, and the
      // deployed script rejects it whatever the body would do with it.
      if (
        param.type.kind === 'primitive_type' &&
        param.type.name === 'boolean' &&
        arg.kind !== 'boolean' &&
        !this._ignoreAsserts &&
        !isBooleanAbiEncoding(arg)
      ) {
        return {
          success: false,
          error:
            `boolean parameter '${param.name}' is not one of the ABI encodings [] / [01]; ` +
            'the deployed script rejects it at the boolean parameter gate',
        };
      }
      // #180 / #213 / D13 mirror: the script also checks the width of a
      // fixed-width parameter before the body runs (05-stack-lower.ts
      // paramNeedsWidthGate), except a PubKey that only reaches a signature
      // check or hash160.
      const width = param.type.kind === 'primitive_type' ? paramWidth(param.type.name) : undefined;
      if (
        width !== undefined &&
        !this._ignoreAsserts &&
        this.toBytes(arg).length !== width &&
        !(
          param.type.kind === 'primitive_type' &&
          param.type.name === 'PubKey' &&
          onlyReaches(contract, methodName, param.name, (f) => PUBKEY_VERIFY_FUNCS.has(f))
        )
      ) {
        return {
          success: false,
          error:
            `parameter '${param.name}' is ${this.toBytes(arg).length} bytes, not ${width}; ` +
            'the deployed script rejects it at the parameter width gate',
        };
      }
      initMap.set(param.name, arg);
    }

    const env = new Environment(initMap);

    // F-0482: a call that fails is a spend that never happened. Nothing it
    // wrote may survive, in the state or in the outputs. The values are never
    // mutated in place, so copying the containers is enough.
    const propsBefore = new Map(this.props);
    const outputsBefore = [...this._outputs];

    try {
      const returnValue = this.executeStatements(method.body, env, contract.methods);
      for (const [name, value] of this.props) this.props.set(name, committed(value));
      if (!this._ignoreAsserts) this.assertStateFits(contract, method);
      this._attempted = { props: this.props, outputs: this._outputs };
      return { success: true, returnValue: returnValue ?? { kind: 'void' } };
    } catch (e) {
      this._attempted = { props: this.props, outputs: this._outputs };
      this.props = propsBefore;
      this._outputs = outputsBefore;
      // A TypeError or a ReferenceError is a defect in this interpreter, and a
      // RangeError is a limit of this host (`1n << 2n ** 70n`).
      if (
        e instanceof NotModelledError || e instanceof TypeError || e instanceof ReferenceError ||
        e instanceof RangeError
      ) {
        return { success: false, error: e.message, notModelled: true };
      }
      if (e instanceof Error) {
        return { success: false, error: e.message };
      }
      return { success: false, error: String(e) };
    }
  }

  /**
   * F-1683: the continuation stores a numeric state field as `OP_NUM2BIN 8`,
   * which aborts on a magnitude of 2^63 or more. A method that emits its own
   * state outputs commits only their values; any other method gets the default
   * continuation, which commits the properties.
   */
  private assertStateFits(contract: ContractNode, method: MethodNode): void {
    if (contract.parentClass !== 'StatefulSmartContract') return;
    const states = this._outputs.map((o) => o.stateValues);
    if (!emitsStateOutput(method, contract.methods)) states.push(Object.fromEntries(this.props));
    for (const prop of contract.properties) {
      if (prop.readonly || prop.type.kind !== 'primitive_type') continue;
      if (STATE_FIELD_WIDTHS[prop.type.name]?.encoding !== 'num2bin-le8') continue;
      for (const state of states) {
        const v = state[prop.name];
        if (v?.kind !== 'bigint') continue;
        if (v.value >= 1n << 63n || v.value <= -(1n << 63n)) {
          throw new Error(
            `state field '${prop.name}' = ${v.value} does not fit the fixed 8-byte ` +
              'sign-magnitude state word (magnitude must be < 2^63)',
          );
        }
      }
    }
  }

  // -------------------------------------------------------------------------
  // Statement execution
  // -------------------------------------------------------------------------

  private executeStatements(
    stmts: Statement[],
    env: Environment,
    methods: MethodNode[],
  ): RunarValue | undefined {
    for (const stmt of stmts) {
      try {
        this.executeStatement(stmt, env, methods);
      } catch (e) {
        if (e instanceof ReturnException) {
          return e.value ?? { kind: 'void' };
        }
        throw e;
      }
    }
    return undefined;
  }

  private executeStatement(
    stmt: Statement,
    env: Environment,
    methods: MethodNode[],
  ): void {
    switch (stmt.kind) {
      case 'variable_decl': {
        const value = this.evalExpr(stmt.init, env, methods);
        env.define(stmt.name, value);
        break;
      }

      case 'assignment': {
        const value = this.evalExpr(stmt.value, env, methods);
        if (stmt.target.kind === 'identifier') {
          env.set(stmt.target.name, value);
        } else if (stmt.target.kind === 'property_access') {
          this.props.set(stmt.target.property, value);
        } else {
          throw new NotModelledError(`Cannot assign to expression of kind: ${stmt.target.kind}`);
        }
        break;
      }

      case 'if_statement': {
        const cond = this.evalExpr(stmt.condition, env, methods);
        let ifReturnVal: RunarValue | undefined;
        if (this.toBool(cond)) {
          env.pushScope();
          try {
            ifReturnVal = this.executeStatements(stmt.then, env, methods);
          } finally {
            env.popScope();
          }
        } else if (stmt.else) {
          env.pushScope();
          try {
            ifReturnVal = this.executeStatements(stmt.else, env, methods);
          } finally {
            env.popScope();
          }
        }
        if (ifReturnVal !== undefined) {
          throw new ReturnException(ifReturnVal);
        }
        break;
      }

      case 'for_statement': {
        env.pushScope();
        try {
          // Init
          this.executeStatement(stmt.init, env, methods);
          // Bounded loop: evaluate condition, execute body, update
          const MAX_ITERATIONS = 100_000;
          let iterations = 0;
          while (this.toBool(this.evalExpr(stmt.condition, env, methods))) {
            if (iterations++ > MAX_ITERATIONS) {
              throw new NotModelledError('Loop iteration limit exceeded');
            }
            env.pushScope();
            let forReturnVal: RunarValue | undefined;
            try {
              forReturnVal = this.executeStatements(stmt.body, env, methods);
            } finally {
              env.popScope();
            }
            if (forReturnVal !== undefined) {
              throw new ReturnException(forReturnVal);
            }
            this.executeStatement(stmt.update, env, methods);
          }
        } finally {
          env.popScope();
        }
        break;
      }

      case 'return_statement': {
        const value = stmt.value
          ? this.evalExpr(stmt.value, env, methods)
          : undefined;
        throw new ReturnException(value);
      }

      case 'expression_statement': {
        this.evalExpr(stmt.expression, env, methods);
        break;
      }

      default: {
        const _exhaustive: never = stmt;
        throw new NotModelledError(`Unknown statement kind: ${(_exhaustive as Statement).kind}`);
      }
    }
  }

  // -------------------------------------------------------------------------
  // Expression evaluation
  // -------------------------------------------------------------------------

  private evalExpr(
    expr: Expression,
    env: Environment,
    methods: MethodNode[],
  ): RunarValue {
    switch (expr.kind) {
      case 'bigint_literal':
        return { kind: 'bigint', value: expr.value };

      case 'bool_literal':
        return { kind: 'boolean', value: expr.value };

      case 'bytestring_literal':
        return { kind: 'bytes', value: hexToBytes(expr.value) };

      case 'identifier':
        return env.get(expr.name);

      case 'property_access': {
        if (expr.property === 'txPreimage') {
          // Return mock preimage bytes (181 zero bytes — valid BIP-143 length)
          return { kind: 'bytes', value: new Uint8Array(181) };
        }
        const val = this.props.get(expr.property);
        if (val === undefined) {
          throw new NotModelledError(`Undefined property: this.${expr.property}`);
        }
        return val;
      }

      case 'binary_expr':
        return this.evalBinaryExpr(expr.op, expr.left, expr.right, env, methods);

      case 'unary_expr':
        return this.evalUnaryExpr(expr.op, expr.operand, env, methods);

      case 'call_expr':
        return this.evalCallExpr(expr.callee, expr.args, env, methods);

      case 'member_expr': {
        // Evaluate the object and access a member.
        const obj = this.evalExpr(expr.object, env, methods);
        // For bytes, support `.length`
        if (obj.kind === 'bytes' && expr.property === 'length') {
          return { kind: 'bigint', value: BigInt(obj.value.length) };
        }
        throw new NotModelledError(
          `Cannot access property '${expr.property}' on ${obj.kind}`,
        );
      }

      case 'ternary_expr': {
        const cond = this.evalExpr(expr.condition, env, methods);
        if (this.toBool(cond)) {
          return this.evalExpr(expr.consequent, env, methods);
        }
        return this.evalExpr(expr.alternate, env, methods);
      }

      case 'index_access': {
        const obj = this.evalExpr(expr.object, env, methods);
        const idx = this.evalExpr(expr.index, env, methods);
        if (obj.kind === 'bytes' && idx.kind === 'bigint') {
          // The index is OP_SPLIT's position operand on chain: a numeric
          // consumer, so a non-minimal index aborts there (F-0149).
          assertMinimalNumericOperand(idx, 'index');
          const i = Number(idx.value);
          if (i < 0 || i >= obj.value.length) {
            throw new Error(`Index out of bounds: ${i}`);
          }
          return { kind: 'bigint', value: BigInt(obj.value[i]!) };
        }
        throw new NotModelledError(`Cannot index ${obj.kind} with ${idx.kind}`);
      }

      case 'increment_expr': {
        const operand = this.evalExpr(expr.operand, env, methods);
        if (operand.kind !== 'bigint') {
          throw new NotModelledError('Increment requires bigint');
        }
        // Lowered to OP_ADD with 1: minimal encoding enforced (F-0149).
        assertMinimalNumericOperand(operand, '++');
        const newVal: RunarValue = { kind: 'bigint', value: operand.value + 1n };
        this.assignTarget(expr.operand, newVal, env);
        return expr.prefix ? newVal : operand;
      }

      case 'decrement_expr': {
        const operand = this.evalExpr(expr.operand, env, methods);
        if (operand.kind !== 'bigint') {
          throw new NotModelledError('Decrement requires bigint');
        }
        // Lowered to OP_SUB with 1: minimal encoding enforced (F-0149).
        assertMinimalNumericOperand(operand, '--');
        const newVal: RunarValue = { kind: 'bigint', value: operand.value - 1n };
        this.assignTarget(expr.operand, newVal, env);
        return expr.prefix ? newVal : operand;
      }

      case 'array_literal': {
        // Array literals are not supported at runtime — they exist for
        // compile-time constructs only. Throw if encountered during interpretation.
        throw new NotModelledError('Array literals are not supported in the interpreter');
      }

      default: {
        const _exhaustive: never = expr;
        throw new NotModelledError(`Unknown expression kind: ${(_exhaustive as Expression).kind}`);
      }
    }
  }

  // -------------------------------------------------------------------------
  // Binary expression evaluation
  // -------------------------------------------------------------------------

  private evalBinaryExpr(
    op: BinaryOp,
    leftExpr: Expression,
    rightExpr: Expression,
    env: Environment,
    methods: MethodNode[],
  ): RunarValue {
    // Short-circuit for logical operators.
    if (op === '&&') {
      const left = this.evalExpr(leftExpr, env, methods);
      if (!this.toBool(left)) return { kind: 'boolean', value: false };
      const right = this.evalExpr(rightExpr, env, methods);
      return { kind: 'boolean', value: this.toBool(right) };
    }

    if (op === '||') {
      const left = this.evalExpr(leftExpr, env, methods);
      if (this.toBool(left)) return { kind: 'boolean', value: true };
      const right = this.evalExpr(rightExpr, env, methods);
      return { kind: 'boolean', value: this.toBool(right) };
    }

    const left = this.evalExpr(leftExpr, env, methods);
    const right = this.evalExpr(rightExpr, env, methods);

    // Arithmetic operations (bigint, bigint) -> bigint
    if (left.kind === 'bigint' && right.kind === 'bigint') {
      // Numeric consumers enforce minimal encoding on chain; byte-array ops
      // (`& | ^` and a shift's VALUE operand) do not. Gate exactly the numeric
      // ones, so a non-minimal shift result aborts here as it would on a node.
      switch (op) {
        case '+': case '-': case '*': case '/': case '%':
        case '===': case '!==': case '<': case '<=': case '>': case '>=':
          assertMinimalNumericOperand(left, op);
          assertMinimalNumericOperand(right, op);
          break;
        case '<<': case '>>':
          // Only the COUNT is read as a number; the value stays a byte array.
          assertMinimalNumericOperand(right, `${op} count`);
          break;
        default:
          break;
      }
      switch (op) {
        case '+': return { kind: 'bigint', value: left.value + right.value };
        case '-': return { kind: 'bigint', value: left.value - right.value };
        case '*': return { kind: 'bigint', value: left.value * right.value };
        case '/': {
          if (right.value === 0n) throw new Error('Division by zero');
          return { kind: 'bigint', value: left.value / right.value };
        }
        case '%': {
          if (right.value === 0n) throw new Error('Modulo by zero');
          return { kind: 'bigint', value: left.value % right.value };
        }
        // Bitwise/shift are byte-array Script ops (OP_AND/OP_OR/OP_XOR/
        // OP_LSHIFT/OP_RSHIFT operate on the operands' stack BYTES, not their
        // numeric value). Thread the exact stack bytes so chained expressions
        // agree with the deployed script byte-for-byte (a shift/bitwise result
        // can be non-minimal, and feeds the next op's length check). Operands
        // from other sources are minimal on-chain -> derive minimal bytes.
        case '&':
        case '|':
        case '^': {
          const ab = left.scriptBytes ?? encodeScriptNumber(left.value);
          const bb = right.scriptBytes ?? encodeScriptNumber(right.value);
          const rb = scriptNumberBitwiseBytes(op, ab, bb);
          return { kind: 'bigint', value: decodeScriptNumber(rb), scriptBytes: rb };
        }
        case '<<':
        case '>>': {
          // The shift count is read as a number on-chain, so only the left
          // operand's bytes are length-significant.
          const ab = left.scriptBytes ?? encodeScriptNumber(left.value);
          const rb = scriptNumberShiftBytes(op, ab, right.value);
          return { kind: 'bigint', value: decodeScriptNumber(rb), scriptBytes: rb };
        }
        case '===': return { kind: 'boolean', value: left.value === right.value };
        case '!==': return { kind: 'boolean', value: left.value !== right.value };
        case '<': return { kind: 'boolean', value: left.value < right.value };
        case '<=': return { kind: 'boolean', value: left.value <= right.value };
        case '>': return { kind: 'boolean', value: left.value > right.value };
        case '>=': return { kind: 'boolean', value: left.value >= right.value };
      }
    }

    // Boolean comparisons
    if (left.kind === 'boolean' && right.kind === 'boolean') {
      switch (op) {
        case '===': return { kind: 'boolean', value: left.value === right.value };
        case '!==': return { kind: 'boolean', value: left.value !== right.value };
      }
    }

    // Bytes comparisons
    if (left.kind === 'bytes' && right.kind === 'bytes') {
      switch (op) {
        case '===': return { kind: 'boolean', value: bytesEqual(left.value, right.value) };
        case '!==': return { kind: 'boolean', value: !bytesEqual(left.value, right.value) };
        case '+': {
          // Concatenation
          const result = new Uint8Array(left.value.length + right.value.length);
          result.set(left.value, 0);
          result.set(right.value, left.value.length);
          return { kind: 'bytes', value: result };
        }
      }
    }

    throw new NotModelledError(
      `Unsupported binary operation: ${left.kind} ${op} ${right.kind}`,
    );
  }

  // -------------------------------------------------------------------------
  // Unary expression evaluation
  // -------------------------------------------------------------------------

  private evalUnaryExpr(
    op: UnaryOp,
    operandExpr: Expression,
    env: Environment,
    methods: MethodNode[],
  ): RunarValue {
    const operand = this.evalExpr(operandExpr, env, methods);

    switch (op) {
      case '!': {
        return { kind: 'boolean', value: !this.toBool(operand) };
      }
      case '-': {
        if (operand.kind !== 'bigint') {
          throw new NotModelledError(`Cannot negate ${operand.kind}`);
        }
        // OP_NEGATE decodes its operand with minimal encoding enforced (F-0149).
        assertMinimalNumericOperand(operand, 'unary -');
        return { kind: 'bigint', value: -operand.value };
      }
      case '~': {
        if (operand.kind !== 'bigint') {
          throw new NotModelledError(`Cannot bitwise-not ${operand.kind}`);
        }
        // OP_INVERT flips the bits of the operand's stack bytes (length-
        // preserving), not the numeric two's-complement ~n. Thread the exact
        // bytes so a chained invert of a non-minimal intermediate stays faithful.
        const ab = operand.scriptBytes ?? encodeScriptNumber(operand.value);
        const rb = scriptNumberInvertBytes(ab);
        return { kind: 'bigint', value: decodeScriptNumber(rb), scriptBytes: rb };
      }
    }
  }

  // -------------------------------------------------------------------------
  // Function call evaluation
  // -------------------------------------------------------------------------

  /**
   * The diagnostic text for a failed `assert(cond, message)`. A string
   * literal is reported verbatim; a non-literal ByteString expression (the
   * pre-existing path) is evaluated and UTF-8 decoded; no message is
   * 'assert failed'.
   */
  private assertMessage(
    expr: Expression | undefined,
    env: Environment,
    methods: MethodNode[],
  ): string {
    if (!expr) return 'assert failed';
    if (expr.kind === 'bytestring_literal') return expr.value;
    const value = this.evalExpr(expr, env, methods);
    return value.kind === 'bytes' ? new TextDecoder().decode(value.value) : 'assert failed';
  }

  private evalCallExpr(
    callee: Expression,
    argExprs: Expression[],
    env: Environment,
    methods: MethodNode[],
  ): RunarValue {
    // Handle this.method() where callee is property_access
    if (callee.kind === 'property_access') {
      const methodName = callee.property;

      if (methodName === 'addOutput') {
        const evaluatedArgs = argExprs.map(a => this.evalExpr(a, env, methods));
        const satoshis = evaluatedArgs[0]!;
        const stateValues: Record<string, RunarValue> = {};
        if (this._contract) {
          const mutableProps = this._contract.properties.filter(p => !p.readonly);
          for (let i = 0; i < mutableProps.length && i + 1 < evaluatedArgs.length; i++) {
            stateValues[mutableProps[i]!.name] = evaluatedArgs[i + 1]!;
          }
        }
        this._outputs.push({ satoshis, stateValues });
        return { kind: 'void' };
      }

      if (methodName === 'addRawOutput') {
        const evaluatedArgs = argExprs.map(a => this.evalExpr(a, env, methods));
        const satoshis = evaluatedArgs[0]!;
        const scriptBytes = evaluatedArgs[1]!;
        this._outputs.push({ satoshis, stateValues: { _rawScript: scriptBytes } });
        return { kind: 'void' };
      }

      if (methodName === 'addDataOutput') {
        const evaluatedArgs = argExprs.map(a => this.evalExpr(a, env, methods));
        const satoshis = evaluatedArgs[0]!;
        const scriptBytes = evaluatedArgs[1]!;
        this._outputs.push({ satoshis, stateValues: { _dataScript: scriptBytes } });
        return { kind: 'void' };
      }

      if (methodName === 'getStateScript') {
        return { kind: 'bytes', value: new Uint8Array(0) };
      }

      if (methodName === 'buildP2PKH') {
        return { kind: 'bytes', value: new Uint8Array(25) };
      }

      // Fall through to regular method resolution — set funcName and continue
      // Actually, private method calls via this.method() come through here too.
      // Evaluate args and try to find the private method.
      const evaluatedArgs = argExprs.map(a => this.evalExpr(a, env, methods));
      const method = methods.find(m => m.name === methodName);
      if (method) {
        return this.executePrivateMethod(method, evaluatedArgs, env, methods);
      }
      throw new NotModelledError(`Unknown method: this.${methodName}`);
    }

    // Determine function name.
    let funcName: string;
    if (callee.kind === 'identifier') {
      funcName = callee.name;
    } else if (callee.kind === 'member_expr') {
      // e.g. this.somePrivateMethod(...)
      // For now, only support method calls on 'this'.
      if (callee.object.kind === 'identifier' && callee.object.name === 'this') {
        funcName = callee.property;
      } else {
        throw new NotModelledError('Only this.method() calls are supported');
      }
    } else {
      throw new NotModelledError(`Cannot call expression of kind: ${callee.kind}`);
    }

    // `assert(cond, "message")`: the message is a plain string on the
    // documented surface (language-reference "Assert", spec/grammar
    // `message?: string`), stripped by the compiler and never a ByteString.
    // The parser lowers EVERY string literal to `bytestring_literal`, so
    // evaluating it with the other arguments read it as hex and threw
    // `Invalid hex character` for any human-readable message — on every call
    // of the method, passing or failing. Evaluate the condition alone and
    // read the message as the text it is.
    if (funcName === 'assert') {
      if (argExprs.length < 1) throw new Error('assert requires at least one argument');
      if (!this.toBool(this.evalExpr(argExprs[0]!, env, methods)) && !this._ignoreAsserts) {
        throw new AssertionError(this.assertMessage(argExprs[1], env, methods));
      }
      return { kind: 'void' };
    }

    const args = argExprs.map((a) => this.evalExpr(a, env, methods));

    // Built-in functions.
    switch (funcName) {
      case 'exit': {
        if (args.length < 1) throw new Error('exit requires at least one argument');
        if (!this.toBool(args[0]!) && !this._ignoreAsserts) {
          throw new AssertionError('exit(false)');
        }
        return { kind: 'void' };
      }

      case 'pack': {
        // #320: the MINIMAL script-number encoding, which is what the compiled
        // OP_BIN2NUM OP_SIZE OP_NUM2BIN leaves for any encoding of the value.
        return { kind: 'bytes', value: this.toBytes(args[0]!) };
      }

      case 'toByteString': {
        // Identity — already a ByteString
        return args[0]!;
      }

      case 'sha256': {
        const data = this.toBytes(args[0]!);
        const hash = createHash('sha256').update(data).digest();
        return { kind: 'bytes', value: new Uint8Array(hash) };
      }

      // R-226: the partial-SHA-256 pair. Without these the interpreter threw
      // "Unknown function", so the two contracts that use them
      // (examples/ts/sha256-compress, sha256-finalize — both also conformance
      // fixtures) could only ever be executed by the ScriptVM. That leaves the
      // differential oracle with ONE engine for this codegen family: a
      // miscompile of the partial-SHA-256 emitter would have had nothing to
      // disagree with it.
      //
      // FIPS 180-4 §6.2.2, mirroring packages/runar-py/runar/builtins.py.
      case 'sha256Compress': {
        const state = this.toBytes(args[0]!);
        const block = this.toBytes(args[1]!);
        if (state.length !== 32) {
          throw new Error(`sha256Compress: state must be 32 bytes, got ${state.length}`);
        }
        if (block.length !== 64) {
          throw new Error(`sha256Compress: block must be 64 bytes, got ${block.length}`);
        }
        return { kind: 'bytes', value: sha256Compress(state, block) };
      }

      case 'sha256Finalize': {
        const state = this.toBytes(args[0]!);
        const remaining = this.toBytes(args[1]!);
        const bitLenVal = args[2]!;
        if (bitLenVal.kind !== 'bigint') {
          throw new Error('sha256Finalize: msgBitLen must be a bigint');
        }
        if (state.length !== 32) {
          throw new Error(`sha256Finalize: state must be 32 bytes, got ${state.length}`);
        }
        if (remaining.length > 119) {
          // Past 119 the padding needs a third block, which neither the codegen
          // nor this function emits. Refusing beats returning a digest that no
          // engine agrees with.
          throw new Error(
            `sha256Finalize: remaining must be 0-119 bytes, got ${remaining.length}`,
          );
        }
        if (bitLenVal.value < 0n || bitLenVal.value >= 1n << 64n) {
          // GK-BUG-013: the compiled script refuses a msgBitLen outside
          // [0, 2^64) (the 9th byte of its 9-byte OP_NUM2BIN form must be 0x00).
          // setBigUint64 below would wrap it modulo 2^64 instead.
          throw new Error(
            `sha256Finalize: msgBitLen must be in [0, 2^64), got ${bitLenVal.value}`,
          );
        }
        // F-0389: the state sits on a 64-byte block boundary, so the total length
        // is 512*k + 8*len(remaining), k >= 0. The script aborts on any other.
        const excess = bitLenVal.value - 8n * BigInt(remaining.length);
        if (excess < 0n || excess % 512n !== 0n) {
          throw new Error(
            `sha256Finalize: msgBitLen must be 8 * remaining length plus a multiple of 512, got ${bitLenVal.value}`,
          );
        }
        return {
          kind: 'bytes',
          value: sha256Finalize(state, remaining, bitLenVal.value),
        };
      }

      case 'ripemd160': {
        const data = this.toBytes(args[0]!);
        const hash = createHash('ripemd160').update(data).digest();
        return { kind: 'bytes', value: new Uint8Array(hash) };
      }

      case 'hash160': {
        const data = this.toBytes(args[0]!);
        const sha = createHash('sha256').update(data).digest();
        const hash = createHash('ripemd160').update(sha).digest();
        return { kind: 'bytes', value: new Uint8Array(hash) };
      }

      case 'hash256': {
        const data = this.toBytes(args[0]!);
        const sha1 = createHash('sha256').update(data).digest();
        const sha2 = createHash('sha256').update(sha1).digest();
        return { kind: 'bytes', value: new Uint8Array(sha2) };
      }

      case 'checkSig': {
        // Real ECDSA verification over the fixed TEST_MESSAGE.
        const sig = this.toBytes(args[0]!);
        const pubKey = this.toBytes(args[1]!);
        // Not `true` for a signature that fails: a method may branch on the
        // result, and the script takes the arm of the real one.
        if (this._ignoreAsserts) {
          return {
            kind: 'boolean',
            value: checkSigEncodingError(sig, pubKey) === null && verifyTestMessageSig(sig, pubKey),
          };
        }
        // F-227: OP_CHECKSIG ABORTS on a malformed signature or public-key
        // encoding; it does not push false. Answering false here let
        // `checkSig(a, A) || checkSig(b, B)` take the other arm and accept a
        // spend the chain aborts on.
        const encodingError = checkSigEncodingError(sig, pubKey);
        if (encodingError !== null) {
          throw new Error(
            `checkSig: ${encodingError} — OP_CHECKSIG aborts the script on a malformed ` +
              'signature or public key encoding, it does not push false',
          );
        }
        const ok = verifyTestMessageSig(sig, pubKey);
        // N-198: NULLFAIL (BIP146). On a node, a NON-EMPTY signature that
        // does not verify aborts the script; only an empty one pushes false.
        // So the arm of `checkSig(a, A) || checkSig(b, B)` that must fail
        // takes an empty signature (EMPTY_SIG, issue #106).
        if (!ok && sig.length > 0) {
          throw new Error(
            'checkSig: the signature is non-empty and does not verify (NULLFAIL) — ' +
              'OP_CHECKSIG aborts the script under NULLFAIL (BIP146) rather than push false; ' +
              'the arm that must fail takes an empty signature (EMPTY_SIG)',
          );
        }
        return { kind: 'boolean', value: ok };
      }

      case 'checkMultiSig': {
        // R-112: this used to `return false`, silently.
        //
        // A stub that answers is worse than one that refuses. Every
        // `TestContract` test of a multisig contract was asserting against a
        // hardcoded failure — the spend could not have succeeded whatever the
        // signatures were, so the test proved nothing and would not have
        // noticed a broken contract. The three example suites that call it all
        // asserted `typeof result.success === 'boolean'`, which is true of any
        // outcome.
        //
        // Verifying properly needs array values, which the interpreter does
        // not have (see the `array_literal` refusal above). Until it does, say
        // so: a caller who needs a real answer has ScriptVM, which runs the
        // compiled OP_CHECKMULTISIG against real secp256k1.
        throw new NotModelledError(
          'checkMultiSig is not implemented in the interpreter (it cannot verify a ' +
          'signature set without array values, and must not answer as though it had). ' +
          'Use ScriptVM — it executes the compiled OP_CHECKMULTISIG against real secp256k1.',
        );
      }

      case 'len': {
        const data = this.toBytes(args[0]!);
        return { kind: 'bigint', value: BigInt(data.length) };
      }

      case 'cat': {
        const a = this.toBytes(args[0]!);
        const b = this.toBytes(args[1]!);
        const result = new Uint8Array(a.length + b.length);
        result.set(a, 0);
        result.set(b, a.length);
        return { kind: 'bytes', value: result };
      }

      case 'substr': {
        // `lowerSubstr` emits <data> <start> OP_SPLIT OP_NIP <length> OP_SPLIT
        // OP_DROP, so there are TWO bounds checks: the first against the whole
        // buffer, the second against the remainder the first split left.
        const data = this.toBytes(args[0]!);
        const start = this.toBigInt(args[1]!);
        const length = this.toBigInt(args[2]!);
        checkSplitIndex(BigInt(data.length), start);
        checkSplitIndex(BigInt(data.length) - start, length);
        return {
          kind: 'bytes',
          value: data.slice(Number(start), Number(start) + Number(length)),
        };
      }

      case 'left': {
        // OP_SPLIT OP_DROP — the split index is `length`.
        const data = this.toBytes(args[0]!);
        const length = this.toBigInt(args[1]!);
        checkSplitIndex(BigInt(data.length), length);
        return { kind: 'bytes', value: data.slice(0, Number(length)) };
      }

      case 'right': {
        // OP_SWAP OP_SIZE OP_ROT OP_SUB OP_SPLIT OP_NIP — the split index is
        // `size - length`, so `length > size` makes it NEGATIVE and aborts.
        const data = this.toBytes(args[0]!);
        const length = this.toBigInt(args[1]!);
        checkSplitIndex(BigInt(data.length), BigInt(data.length) - length);
        return {
          kind: 'bytes',
          value: data.slice(data.length - Number(length)),
        };
      }

      case 'split': {
        // OP_SPLIT pushes [left, right] on the stack. The compiler's
        // stack-lower.ts binds the top-of-stack (right part) as the
        // result. The interpreter must match this convention.
        const data = this.toBytes(args[0]!);
        const index = this.toBigInt(args[1]!);
        checkSplitIndex(BigInt(data.length), index);
        return { kind: 'bytes', value: data.slice(Number(index)) };
      }

      case 'reverseBytes': {
        const data = this.toBytes(args[0]!);
        // D12: the compiled script reverses at most 520 bytes and drops the
        // rest; refuse a longer input instead of reporting a full reverse.
        if (data.length > 520) {
          throw new Error(
            `reverseBytes: input of ${data.length} bytes exceeds the 520-byte limit the compiled script reverses`,
          );
        }
        const reversed = new Uint8Array(data.length);
        for (let j = 0; j < data.length; j++) {
          reversed[j] = data[data.length - 1 - j]!;
        }
        return { kind: 'bytes', value: reversed };
      }

      case 'num2bin': {
        // D12 BM-F8: OP_NUM2BIN re-encodes its VALUE operand and does not
        // require it minimal (`num2bin(1n >> 1n, 2n)` is 0000 on chain).
        const value = this.num2binValue(args[0]!);
        const byteLen = this.toBigInt(args[1]!);
        // Encode as a minimal script number, then pad — never TRIM: a width
        // too small for the value aborts (NEW-011).
        const { encodeScriptNumber: encode } = await_import_utils();
        const encoded = encode(value);
        checkNum2BinWidth(encoded.length, byteLen);
        const result = new Uint8Array(Number(byteLen));
        result.set(encoded.slice(0, Math.min(encoded.length, result.length)), 0);
        if (encoded.length > 0 && encoded.length < result.length) {
          const lastByte = encoded[encoded.length - 1]!;
          if (lastByte & 0x80) {
            result[encoded.length - 1] = lastByte & 0x7f;
            result[result.length - 1] = 0x80;
          }
        }
        return { kind: 'bytes', value: result };
      }

      case 'unpack': // same opcode, OP_BIN2NUM
      case 'bin2num': {
        const data = this.toBytes(args[0]!);
        const { decodeScriptNumber: decode } = await_import_utils();
        return { kind: 'bigint', value: decode(data) };
      }

      case 'int2str': {
        // Alias for num2bin — same OP_NUM2BIN, same width guard (NEW-011).
        const value = this.num2binValue(args[0]!);
        const byteLen = this.toBigInt(args[1]!);
        const { encodeScriptNumber: encode } = await_import_utils();
        const encoded = encode(value);
        checkNum2BinWidth(encoded.length, byteLen);
        const result = new Uint8Array(Number(byteLen));
        result.set(encoded.slice(0, Math.min(encoded.length, result.length)), 0);
        if (encoded.length > 0 && encoded.length < result.length) {
          const lastByte = encoded[encoded.length - 1]!;
          if (lastByte & 0x80) {
            result[encoded.length - 1] = lastByte & 0x7f;
            result[result.length - 1] = 0x80;
          }
        }
        return { kind: 'bytes', value: result };
      }

      case 'abs': {
        const n = this.toBigInt(args[0]!);
        return { kind: 'bigint', value: n < 0n ? -n : n };
      }

      case 'min': {
        const a = this.toBigInt(args[0]!);
        const b = this.toBigInt(args[1]!);
        return { kind: 'bigint', value: a < b ? a : b };
      }

      case 'max': {
        const a = this.toBigInt(args[0]!);
        const b = this.toBigInt(args[1]!);
        return { kind: 'bigint', value: a > b ? a : b };
      }

      case 'within': {
        const value = this.toBigInt(args[0]!);
        const min = this.toBigInt(args[1]!);
        const max = this.toBigInt(args[2]!);
        return { kind: 'boolean', value: value >= min && value < max };
      }

      case 'safediv': {
        const a = this.toBigInt(args[0]!);
        const b = this.toBigInt(args[1]!);
        if (b === 0n) throw new Error('safediv: division by zero');
        return { kind: 'bigint', value: a / b };
      }

      case 'safemod': {
        const a = this.toBigInt(args[0]!);
        const b = this.toBigInt(args[1]!);
        if (b === 0n) throw new Error('safemod: modulo by zero');
        return { kind: 'bigint', value: a % b };
      }

      case 'clamp': {
        const val = this.toBigInt(args[0]!);
        const lo = this.toBigInt(args[1]!);
        const hi = this.toBigInt(args[2]!);
        // The compiled script is `<val> <lo> OP_MAX <hi> OP_MIN`, i.e.
        // min(max(val, lo), hi) — which differs from `val < lo ? lo : ...`
        // once lo > hi (N-029).
        const m = val > lo ? val : lo;
        return { kind: 'bigint', value: m < hi ? m : hi };
      }

      case 'sign': {
        const n = this.toBigInt(args[0]!);
        return { kind: 'bigint', value: n > 0n ? 1n : n < 0n ? -1n : 0n };
      }

      case 'pow': {
        const base = this.toBigInt(args[0]!);
        const exp = this.toBigInt(args[1]!);
        if (exp < 0n) throw new Error('pow: negative exponent');
        // Refuse outside the domain the compiled script enforces
        // (`05-stack-lower.ts#lowerPow`: 32 unrolled conditional multiplies,
        // guarded by `OP_DUP <0> <33> OP_WITHIN OP_VERIFY`). The script ABORTS
        // out here rather than returning base^32, so computing the true power
        // would put this interpreter and the deployed script back into
        // disagreement — R-169, the `pow` half.
        if (exp > 32n) throw new Error('pow: exponent outside the supported domain (exp > 32)');
        let result = 1n;
        for (let i = 0n; i < exp; i++) result *= base;
        return { kind: 'bigint', value: result };
      }

      case 'mulDiv': {
        const a = this.toBigInt(args[0]!);
        const b = this.toBigInt(args[1]!);
        const c = this.toBigInt(args[2]!);
        if (c === 0n) throw new Error('mulDiv: division by zero');
        return { kind: 'bigint', value: (a * b) / c };
      }

      case 'percentOf': {
        const amount = this.toBigInt(args[0]!);
        const bps = this.toBigInt(args[1]!);
        return { kind: 'bigint', value: (amount * bps) / 10000n };
      }

      case 'sqrt': {
        const n = this.toBigInt(args[0]!);
        if (n < 0n) throw new Error('sqrt: negative input');
        // Refuse outside the domain the compiled script enforces
        // (`05-stack-lower.ts#lowerSqrt`: n >= 0 and n encodable in <= 62
        // script bytes, i.e. n < 2^495). The script ABORTS out here rather
        // than returning a wrong root, so computing one would put this
        // interpreter and the deployed script back into disagreement.
        if (n >= 1n << 495n) throw new Error('sqrt: input outside the supported domain (n >= 2^495)');
        if (n === 0n) return { kind: 'bigint', value: 0n };
        let guess = n;
        for (let i = 0; i < 256; i++) {
          const next = (guess + n / guess) / 2n;
          if (next >= guess) break;
          guess = next;
        }
        return { kind: 'bigint', value: guess };
      }

      case 'gcd': {
        let a = this.toBigInt(args[0]!);
        let b = this.toBigInt(args[1]!);
        a = a < 0n ? -a : a;
        b = b < 0n ? -b : b;
        // The compiled script unrolls exactly 256 Euclid steps
        // (`05-stack-lower.ts#lowerGcd`) and aborts when they do not reach a
        // zero remainder (N-029, F-0049).
        for (let i = 0; i < 256 && b !== 0n; i++) {
          const temp = b;
          b = a % b;
          a = temp;
        }
        if (b !== 0n) throw new Error('gcd: operands need more than 256 Euclid rounds');
        return { kind: 'bigint', value: a };
      }

      case 'divmod': {
        const a = this.toBigInt(args[0]!);
        const b = this.toBigInt(args[1]!);
        if (b === 0n) throw new Error('divmod: division by zero');
        return { kind: 'bigint', value: a / b };
      }

      case 'log2': {
        const n = this.toBigInt(args[0]!);
        // The compiled script (`05-stack-lower.ts#lowerLog2`) is exact for
        // every n > 0 and aborts for n <= 0 (N-103).
        if (n <= 0n) throw new Error('log2: non-positive input');
        return { kind: 'bigint', value: BigInt(n.toString(2).length - 1) };
      }

      case 'bool': {
        const n = this.toBigInt(args[0]!);
        return { kind: 'boolean', value: n !== 0n };
      }

      case 'checkPreimage':
        return { kind: 'boolean', value: true };

      case 'verifyRabinSig': {
        // Real Rabin verification: (sig² + padding) mod n === SHA256(msg) mod n
        // F-144: the emitted script appends 0x00 to each of sig, padding and
        // pubKey and applies OP_BIN2NUM, i.e. it reads each operand's STACK
        // BYTES as an unsigned little-endian integer. Mirror that exactly: a raw
        // unsigned push keeps its unsigned value, a non-negative Script number is
        // unchanged, and a negative one is read as its bytes' unsigned value.
        const rabinOperandBytes = (v: RunarValue): Uint8Array =>
          v.kind === 'bigint' ? (v.scriptBytes ?? encodeScriptNumber(v.value)) : this.toBytes(v);
        const unsignedLE = (b: Uint8Array): bigint => {
          let r = 0n;
          for (let i = b.length - 1; i >= 0; i--) r = (r << 8n) | BigInt(b[i]!);
          return r;
        };
        const rabinMsg = this.toBytes(args[0]!);
        const rabinSig = unsignedLE(rabinOperandBytes(args[1]!));
        const rabinPad = rabinOperandBytes(args[2]!);
        const rabinPk = unsignedLE(rabinOperandBytes(args[3]!));
        return { kind: 'boolean', value: rabinVerifyImpl(rabinMsg, rabinSig, rabinPad, rabinPk) };
      }

      case 'verifyWOTS': {
        const wotsMsg = this.toBytes(args[0]!);
        const wotsSig = this.toBytes(args[1]!);
        const wotsPk = this.toBytes(args[2]!);
        return { kind: 'boolean', value: wotsVerifyImpl(wotsMsg, wotsSig, wotsPk) };
      }

      case 'verifyWOTSPlus':
        return {
          kind: 'boolean',
          value: wotsPlusVerifyImpl(this.toBytes(args[0]!), this.toBytes(args[1]!), this.toBytes(args[2]!)),
        };

      case 'verifySLHDSA_SHA2_128s':
      case 'verifySLHDSA_SHA2_128f':
      case 'verifySLHDSA_SHA2_192s':
      case 'verifySLHDSA_SHA2_192f':
      case 'verifySLHDSA_SHA2_256s':
      case 'verifySLHDSA_SHA2_256f': {
        const slhParamsMap: Record<string, typeof SLH_SHA2_128s> = {
          verifySLHDSA_SHA2_128s: SLH_SHA2_128s,
          verifySLHDSA_SHA2_128f: SLH_SHA2_128f,
          verifySLHDSA_SHA2_192s: SLH_SHA2_192s,
          verifySLHDSA_SHA2_192f: SLH_SHA2_192f,
          verifySLHDSA_SHA2_256s: SLH_SHA2_256s,
          verifySLHDSA_SHA2_256f: SLH_SHA2_256f,
        };
        const slhMsg = this.toBytes(args[0]!);
        const slhSig = this.toBytes(args[1]!);
        const slhPk = this.toBytes(args[2]!);
        const params = slhParamsMap[funcName]!;
        return { kind: 'boolean', value: slhVerifyImpl(params, slhMsg, slhSig, slhPk) };
      }

      case 'extractLocktime':
        return { kind: 'bigint', value: this._mockPreimage.locktime ?? 0n };

      // ---------------------------------------------------------------
      // Intent-covenant intrinsics (BSVM Phase 13). These desugar at
      // ANF-lowering time to (load_param + hash256/substr/cat/num2bin
      // + assert) chains; the AST interpreter must replay the same
      // semantics directly so contracts can be exercised end-to-end
      // without going through the stack VM.
      // ---------------------------------------------------------------
      case 'extractPrevOutputScript': {
        // 2-arg form: extractPrevOutputScript(inputIndex_lit, expectedScriptHash)
        // 3-arg form: extractPrevOutputScript(inputIndex_lit, expectedPrefixHash, prefixLen_lit)
        const idx = this.toBigInt(args[0]!);
        const witnessName = `_prevOutScript_${idx.toString()}`;
        const witness = this._witnessBytes[witnessName];
        if (witness === undefined) {
          throw new NotModelledError(
            `extractPrevOutputScript(${idx}) requires witness bytes. ` +
            `Call TestContract.setPrevOutScript(${idx}n, bytes) before invoking the method.`,
          );
        }
        const expectedHash = this.toBytes(args[1]!);
        let bytesToHash: Uint8Array;
        if (args.length === 3) {
          const prefixLen = Number(this.toBigInt(args[2]!));
          bytesToHash = witness.slice(0, prefixLen);
        } else {
          bytesToHash = witness;
        }
        const sha1 = createHash('sha256').update(bytesToHash).digest();
        const actualHash = new Uint8Array(createHash('sha256').update(sha1).digest());
        if (!bytesEqual(actualHash, expectedHash) && !this._ignoreAsserts) {
          throw new AssertionError(
            `extractPrevOutputScript(${idx}): hash256(witness) !== expectedHash`,
          );
        }
        return { kind: 'bytes', value: witness };
      }

      case 'requireOutputP2PKH': {
        // requireOutputP2PKH(outputIndex_lit, pubkeyHash, amount): asserts
        // serialised-outputs witness hashes to extractOutputHash(preimage),
        // and that the 34-byte slice at idx*34 equals the canonical P2PKH
        // output bytes (LE-8 amount ‖ 1976a914 ‖ pkh ‖ 88ac).
        const idx = this.toBigInt(args[0]!);
        const pubkeyHash = this.toBytes(args[1]!);
        const amount = this.toBigInt(args[2]!);
        const serialised = this._witnessBytes['_serialisedOutputs'];
        if (serialised === undefined) {
          throw new NotModelledError(
            'requireOutputP2PKH requires serialised-outputs witness bytes. ' +
            'Call TestContract.setSerialisedOutputs(bytes) before invoking the method.',
          );
        }
        // hash256(serialised) === extractOutputHash(preimage)
        const sOnce = createHash('sha256').update(serialised).digest();
        const sTwice = new Uint8Array(createHash('sha256').update(sOnce).digest());
        const expectedOutHash = this._mockPreimageBytes['outputHash'] ?? new Uint8Array(32);
        if (!bytesEqual(sTwice, expectedOutHash) && !this._ignoreAsserts) {
          throw new AssertionError(
            'requireOutputP2PKH: hash256(serialisedOutputs) !== preimage.hashOutputs',
          );
        }
        // Build expected P2PKH output: 8-byte LE amount ‖ 1976a914 ‖ pkh ‖ 88ac
        const amountLE = new Uint8Array(8);
        let a = amount;
        for (let i = 0; i < 8; i++) { amountLE[i] = Number(a & 0xffn); a >>= 8n; }
        const expected = new Uint8Array(8 + 4 + 20 + 2);
        expected.set(amountLE, 0);
        expected.set([0x19, 0x76, 0xa9, 0x14], 8);
        expected.set(pubkeyHash, 12);
        expected.set([0x88, 0xac], 32);
        // W2 backstop. `idx * 34` is the START of output idx only when every
        // earlier output is exactly 34 bytes, and nothing makes that true --
        // an attacker sizes output 0 freely and can hide the expected P2PKH
        // bytes inside its OP_RETURN payload at that offset. The compiler
        // refuses a literal index above 0 (typecheck plus an ANF-lowering
        // backstop); refuse it here too, or this interpreter would ACCEPT
        // spends the compiled script cannot even be built for, and would have
        // been a second implementation agreeing with the bug.
        if (idx !== 0n) {
          throw new AssertionError(
            `requireOutputP2PKH(${idx}): outputIndex must be 0 — byte offset ` +
            'idx*34 is an output boundary only at 0 (W2)',
          );
        }
        const offset = Number(idx * 34n);
        const slice = serialised.slice(offset, offset + 34);
        if (!bytesEqual(slice, expected) && !this._ignoreAsserts) {
          throw new AssertionError(
            `requireOutputP2PKH(${idx}): output bytes mismatch`,
          );
        }
        return { kind: 'void' };
      }

      case 'currentBlockHeight': {
        // extractLocktime(this.txPreimage), pinned to the block-height domain
        // exactly as the compiled script asserts it (04-anf-lower.ts): an
        // nLockTime >= 500000000 is a Unix timestamp, not a height.
        const lt = this._mockPreimage.locktime ?? 0n;
        if (lt >= 500000000n && !this._ignoreAsserts) {
          throw new AssertionError(
            `currentBlockHeight(): nLockTime ${lt} is a Unix timestamp (>= 500000000), not a block height`,
          );
        }
        return { kind: 'bigint', value: lt };
      }

      case 'extractAmount':
        return { kind: 'bigint', value: this._mockPreimage.amount ?? 10000n };

      case 'continuationAmount':
        // F-024 (R14): read-only view of the default continuation's
        // `_newAmount`; defaults to the input amount (an honest continuation).
        return { kind: 'bigint', value: this._continuationAmount ?? this._mockPreimage.amount ?? 10000n };

      case 'extractVersion':
        return { kind: 'bigint', value: this._mockPreimage.version ?? 1n };

      case 'extractSequence':
        return { kind: 'bigint', value: this._mockPreimage.sequence ?? 0xfffffffen };

      case 'extractOutputHash':
      case 'extractOutputs':
        return { kind: 'bytes', value: this._mockPreimageBytes['outputHash'] ?? new Uint8Array(32) };

      case 'extractHashPrevouts':
        return { kind: 'bytes', value: this._mockPreimageBytes['hashPrevouts'] ?? new Uint8Array(32) };

      case 'extractHashSequence':
        return { kind: 'bytes', value: this._mockPreimageBytes['hashSequence'] ?? new Uint8Array(32) };

      case 'extractOutpoint':
        return { kind: 'bytes', value: this._mockPreimageBytes['outpoint'] ?? new Uint8Array(36) };

      case 'extractInputIndex':
        return { kind: 'bigint', value: 0n };

      case 'extractScriptCode':
        return { kind: 'bytes', value: this._mockPreimageBytes['scriptCode'] ?? new Uint8Array(0) };

      case 'extractSigHashType':
        return { kind: 'bigint', value: 0x41n };

      // EC builtins
      case 'ecAdd': {
        const pa = this.toBytes(args[0]!);
        const pb = this.toBytes(args[1]!);
        return { kind: 'bytes', value: ecAddImpl(pa, pb) };
      }
      case 'ecMul': {
        const pt = this.toBytes(args[0]!);
        const k = this.toBigInt(args[1]!);
        return { kind: 'bytes', value: ecMulImpl(pt, k) };
      }
      case 'ecMulGen': {
        const k = this.toBigInt(args[0]!);
        return { kind: 'bytes', value: ecMulGenImpl(k) };
      }
      case 'ecNegate': {
        const pt = this.toBytes(args[0]!);
        return { kind: 'bytes', value: ecNegateImpl(pt) };
      }
      case 'ecOnCurve': {
        const pt = this.toBytes(args[0]!);
        return { kind: 'boolean', value: ecOnCurveImpl(pt) };
      }
      case 'ecModReduce': {
        const val = this.toBigInt(args[0]!);
        const mod = this.toBigInt(args[1]!);
        const r = ((val % mod) + mod) % mod;
        return { kind: 'bigint', value: r };
      }
      case 'ecEncodeCompressed': {
        const pt = this.toBytes(args[0]!);
        return { kind: 'bytes', value: ecEncodeCompressedImpl(pt) };
      }
      case 'ecMakePoint': {
        const x = this.toBigInt(args[0]!);
        const y = this.toBigInt(args[1]!);
        return { kind: 'bytes', value: ecMakePointImpl(x, y) };
      }
      case 'ecPointX': {
        const pt = this.toBytes(args[0]!);
        return { kind: 'bigint', value: ecPointXImpl(pt) };
      }
      case 'ecPointY': {
        const pt = this.toBytes(args[0]!);
        return { kind: 'bigint', value: ecPointYImpl(pt) };
      }

      // P-256 ECDSA verification — real implementation using Node.js crypto
      case 'verifyECDSA_P256': {
        const msg = this.toBytes(args[0]!);
        const rawSig = this.toBytes(args[1]!); // 64-byte r||s
        const compressedPub = this.toBytes(args[2]!); // 33-byte compressed
        return { kind: 'boolean', value: verifyECDSA_P256_impl(msg, rawSig, compressedPub) };
      }

      // P-384 ECDSA verification — real implementation using Node.js crypto
      case 'verifyECDSA_P384': {
        const msg = this.toBytes(args[0]!);
        const rawSig = this.toBytes(args[1]!); // 96-byte r||s
        const compressedPub = this.toBytes(args[2]!); // 49-byte compressed
        return { kind: 'boolean', value: verifyECDSA_P384_impl(msg, rawSig, compressedPub) };
      }

      // P-256 / P-384 curve operations.
      //
      // These were MOCKED — every point op returned 64 zero bytes and every
      // on-curve check returned `true`. Nothing on any path therefore executed
      // the emitted NIST script, which is exactly how `pNNNAdd(P, P)` and
      // `pNNNMul(P, 2n)` shipped wrong: the differential oracle compared a
      // constant against a constant and always agreed.
      case 'p256Add': {
        return { kind: 'bytes', value: nistAddImpl(P256, this.toBytes(args[0]!), this.toBytes(args[1]!)) };
      }
      case 'p256Mul': {
        return { kind: 'bytes', value: nistMulImpl(P256, this.toBytes(args[0]!), this.toBigInt(args[1]!)) };
      }
      case 'p256MulGen': {
        return { kind: 'bytes', value: nistMulGenImpl(P256, this.toBigInt(args[0]!)) };
      }
      case 'p256Negate': {
        return { kind: 'bytes', value: nistNegateImpl(P256, this.toBytes(args[0]!)) };
      }
      case 'p384Add': {
        return { kind: 'bytes', value: nistAddImpl(P384, this.toBytes(args[0]!), this.toBytes(args[1]!)) };
      }
      case 'p384Mul': {
        return { kind: 'bytes', value: nistMulImpl(P384, this.toBytes(args[0]!), this.toBigInt(args[1]!)) };
      }
      case 'p384MulGen': {
        return { kind: 'bytes', value: nistMulGenImpl(P384, this.toBigInt(args[0]!)) };
      }
      case 'p384Negate': {
        return { kind: 'bytes', value: nistNegateImpl(P384, this.toBytes(args[0]!)) };
      }

      case 'p256OnCurve': {
        return { kind: 'boolean', value: nistOnCurveImpl(P256, this.toBytes(args[0]!)) };
      }
      case 'p384OnCurve': {
        return { kind: 'boolean', value: nistOnCurveImpl(P384, this.toBytes(args[0]!)) };
      }

      case 'p256EncodeCompressed': {
        return { kind: 'bytes', value: nistEncodeCompressedImpl(P256, this.toBytes(args[0]!)) };
      }
      case 'p384EncodeCompressed': {
        return { kind: 'bytes', value: nistEncodeCompressedImpl(P384, this.toBytes(args[0]!)) };
      }

      case 'blake3Compress': {
        const cv = this.toBytes(args[0]!);
        const block = this.toBytes(args[1]!);
        // F-114: the compiled script aborts on a mis-sized operand, so the
        // interpreter must fail too, not truncate / zero-extend.
        if (cv.length !== 32) {
          throw new Error(`blake3Compress: chaining value must be 32 bytes, got ${cv.length}`);
        }
        if (block.length !== 64) {
          throw new Error(`blake3Compress: block must be 64 bytes, got ${block.length}`);
        }
        return { kind: 'bytes', value: blake3CompressImpl(cv, block) };
      }

      case 'blake3Hash': {
        const msg = this.toBytes(args[0]!);
        // The compiled script aborts on >64 bytes (OP_NUM2BIN with negative
        // padding size), so the interpreter must fail too, not truncate.
        if (msg.length > 64) {
          throw new Error(`blake3Hash: message must be <= 64 bytes, got ${msg.length}`);
        }
        // Standard BLAKE3 single block: zero-pad to 64 bytes, IV as chaining
        // value, real message length as block_len (correct for 0..64 bytes).
        const padded = new Uint8Array(64);
        padded.set(msg);
        return { kind: 'bytes', value: blake3CompressImpl(BLAKE3_IV_BYTES, padded, msg.length) };
      }

      // Baby Bear field arithmetic (p = 2013265921)
      case 'bbFieldAdd': {
        const a = assertBBFieldElement(funcName, this.toBigInt(args[0]!), 0);
        const b = assertBBFieldElement(funcName, this.toBigInt(args[1]!), 1);
        return { kind: 'bigint', value: (a + b) % 2013265921n };
      }
      case 'bbFieldSub': {
        const a = assertBBFieldElement(funcName, this.toBigInt(args[0]!), 0);
        const b = assertBBFieldElement(funcName, this.toBigInt(args[1]!), 1);
        return { kind: 'bigint', value: ((a - b) % 2013265921n + 2013265921n) % 2013265921n };
      }
      case 'bbFieldMul': {
        const a = assertBBFieldElement(funcName, this.toBigInt(args[0]!), 0);
        const b = assertBBFieldElement(funcName, this.toBigInt(args[1]!), 1);
        return { kind: 'bigint', value: (a * b) % 2013265921n };
      }
      case 'bbFieldInv': {
        const a = assertBBFieldElement(funcName, this.toBigInt(args[0]!), 0);
        const p = 2013265921n;
        let result = 1n, base = ((a % p) + p) % p, exp = p - 2n;
        while (exp > 0n) {
          if (exp & 1n) result = (result * base) % p;
          base = (base * base) % p;
          exp >>= 1n;
        }
        return { kind: 'bigint', value: result };
      }

      // Baby Bear quartic extension field (W = 11)
      case 'bbExt4Mul0': case 'bbExt4Mul1': case 'bbExt4Mul2': case 'bbExt4Mul3': {
        const p = 2013265921n;
        const W = 11n;
        const g = (i: number) => assertBBFieldElement(funcName, this.toBigInt(args[i]!), i);
        const a0 = g(0), a1 = g(1), a2 = g(2), a3 = g(3);
        const b0 = g(4), b1 = g(5), b2 = g(6), b3 = g(7);
        const fm = (x: bigint, y: bigint) => (x * y) % p;
        const fa = (x: bigint, y: bigint) => (x + y) % p;
        const r0 = fa(fm(a0, b0), fm(W, fa(fa(fm(a1, b3), fm(a2, b2)), fm(a3, b1))));
        const r1 = fa(fa(fm(a0, b1), fm(a1, b0)), fm(W, fa(fm(a2, b3), fm(a3, b2))));
        const r2 = fa(fa(fa(fm(a0, b2), fm(a1, b1)), fm(a2, b0)), fm(W, fm(a3, b3)));
        const r3 = fa(fa(fa(fm(a0, b3), fm(a1, b2)), fm(a2, b1)), fm(a3, b0));
        const components = [r0, r1, r2, r3];
        const idx = parseInt(funcName.slice(-1));
        return { kind: 'bigint', value: components[idx]! };
      }
      case 'bbExt4Inv0': case 'bbExt4Inv1': case 'bbExt4Inv2': case 'bbExt4Inv3': {
        const p = 2013265921n;
        const W = 11n;
        const g = (i: number) => assertBBFieldElement(funcName, this.toBigInt(args[i]!), i);
        const a0 = g(0), a1 = g(1), a2 = g(2), a3 = g(3);
        const fm = (x: bigint, y: bigint) => (x * y) % p;
        const fa = (x: bigint, y: bigint) => (x + y) % p;
        const fs = (x: bigint, y: bigint) => ((x - y) % p + p) % p;
        const finv = (a: bigint): bigint => {
          let result = 1n, base = ((a % p) + p) % p, exp = p - 2n;
          while (exp > 0n) {
            if (exp & 1n) result = (result * base) % p;
            base = (base * base) % p;
            exp >>= 1n;
          }
          return result;
        };
        // Tower of quadratic extensions
        const norm0 = fs(fa(fm(a0, a0), fm(W, fm(a2, a2))), fm(2n * W % p, fm(a1, a3)));
        const norm1 = fs(fs(fm(2n, fm(a0, a2)), fm(a1, a1)), fm(W, fm(a3, a3)));
        const det = fs(fm(norm0, norm0), fm(W, fm(norm1, norm1)));
        const scalar = finv(det);
        const invN0 = fm(norm0, scalar);
        const invN1 = fm(fs(0n, norm1), scalar); // -norm1 * scalar
        // quad_mul for even part: (a0, a2) * (invN0, invN1)
        const even0 = fa(fm(a0, invN0), fm(W, fm(a2, invN1)));
        const even1 = fa(fm(a0, invN1), fm(a2, invN0));
        // quad_mul for odd part: (a1, a3) * (invN0, invN1), then negate
        // odd0 = a1*invN0 + W*a3*invN1, odd1 = a1*invN1 + a3*invN0
        // r1 = -odd0, r3 = -odd1  (from: result = even - odd*X)
        const odd0 = fa(fm(a1, invN0), fm(W, fm(a3, invN1)));
        const odd1 = fa(fm(a1, invN1), fm(a3, invN0));
        const r1 = fs(0n, odd0); // negate
        const r3 = fs(0n, odd1); // negate
        const components = [even0, r1, even1, r3];
        const idx = parseInt(funcName.slice(-1));
        return { kind: 'bigint', value: components[idx]! };
      }

      // Merkle proof verification
      case 'merkleRootSha256':
      case 'merkleRootHash256': {
        const leaf = this.toBytes(args[0]!);
        const proof = this.toBytes(args[1]!);
        const index = this.toBigInt(args[2]!);
        const depth = Number(this.toBigInt(args[3]!));
        const useSha256 = funcName === 'merkleRootSha256';

        // R-120: refuse exactly what the emitted script refuses.
        //
        // The script reads bit i of the index at level i and never looks
        // above bit depth-1, then drops the index; and it OP_SPLITs the proof
        // 32 bytes at a time and used to drop the remainder unread. Both are
        // now OP_VERIFY gates in stack lowering, so the reference interpreter
        // has to refuse on the SAME bound — otherwise the source-vs-script
        // differential oracle disagrees on every out-of-domain witness, and
        // `TestContract` would keep telling an author that a spend works
        // which the chain rejects. (Same three-places rule as `pow`, R-169:
        // guard, folder and interpreter refuse together. The folder does not
        // fold these builtins, so there are two places here, not three.)
        if (index < 0n || index >= 1n << BigInt(depth)) {
          throw new Error(
            `${funcName}: index ${index} is outside [0, 2^${depth}) — ` +
            `the emitted script bounds it, because bits at or above ${depth} ` +
            `are never consulted and would silently alias another leaf`,
          );
        }
        if (proof.length !== 32 * depth) {
          throw new Error(
            `${funcName}: proof is ${proof.length} bytes, expected exactly ` +
            `${32 * depth} (32 * depth) — the emitted script requires the ` +
            `blob to be fully consumed`,
          );
        }

        let current = leaf;
        for (let i = 0; i < depth; i++) {
          const sibling = proof.subarray(i * 32, (i + 1) * 32);
          const bit = (index >> BigInt(i)) & 1n;
          // F-0389: OP_CAT, as the script does it. The leaf length is not gated
          // on chain, so a fixed 64-byte buffer padded or cut an odd-sized one.
          const preimage = bit === 1n
            ? Buffer.concat([sibling, current])
            : Buffer.concat([current, sibling]);
          const h1 = createHash('sha256').update(preimage).digest();
          current = useSha256
            ? new Uint8Array(h1)
            : new Uint8Array(createHash('sha256').update(h1).digest());
        }
        return { kind: 'bytes', value: current };
      }

      default: {
        // Try to find a private method in the contract.
        const method = methods.find((m) => m.name === funcName);
        if (method) {
          return this.executePrivateMethod(method, args, env, methods);
        }
        throw new NotModelledError(`Unknown function: ${funcName}`);
      }
    }
  }

  // -------------------------------------------------------------------------
  // Private method execution
  // -------------------------------------------------------------------------

  private executePrivateMethod(
    method: MethodNode,
    args: RunarValue[],
    _parentEnv: Environment,
    methods: MethodNode[],
  ): RunarValue {
    const methodEnv = new Map<string, RunarValue>();
    for (let j = 0; j < method.params.length; j++) {
      const param = method.params[j]!;
      const arg = args[j];
      if (arg === undefined) {
        throw new NotModelledError(`Missing argument for ${param.name}`);
      }
      methodEnv.set(param.name, arg);
    }

    const env = new Environment(methodEnv);
    const result = this.executeStatements(method.body, env, methods);
    return result ?? { kind: 'void' };
  }

  // -------------------------------------------------------------------------
  // Value conversion helpers
  // -------------------------------------------------------------------------

  private toBool(val: RunarValue): boolean {
    switch (val.kind) {
      case 'boolean':
        return val.value;
      case 'bigint':
        // Coercing a script number to a boolean is OP_NOT/OP_0NOTEQUAL on
        // chain — a NUMERIC consumer, so minimal encoding is enforced. Without
        // this a non-minimal shift result reaches `!`, `bool()` or an `if`
        // condition and the interpreter answers where a node aborts.
        assertMinimalNumericOperand(val, 'boolean coercion');
        return val.value !== 0n;
      case 'bytes':
        return castToBool(val.value);
      case 'void':
        return false;
    }
  }

  private toBytes(val: RunarValue): Uint8Array {
    switch (val.kind) {
      case 'bytes':
        return val.value;
      case 'bigint': {
        const { encodeScriptNumber: encode } = await_import_utils();
        return encode(val.value);
      }
      case 'boolean':
        return val.value ? new Uint8Array([1]) : new Uint8Array(0);
      case 'void':
        return new Uint8Array(0);
    }
  }

  /** num2bin/int2str VALUE operand: OP_NUM2BIN does not require it minimal. */
  private num2binValue(val: RunarValue): bigint {
    return val.kind === 'bigint' ? val.value : this.toBigInt(val);
  }

  private toBigInt(val: RunarValue): bigint {
    switch (val.kind) {
      case 'bigint':
        // The funnel every numeric builtin (`abs`, `min`, `max`, `within`,
        // `safediv`, ...) and unary `-` reads its operand through. All of them
        // lower to numeric opcodes, which require minimal encoding. The
        // byte-array ops do NOT come through here — they read `scriptBytes`
        // directly — so this does not over-reject `& | ^ << >> ~`.
        assertMinimalNumericOperand(val, 'numeric operand');
        return val.value;
      case 'boolean':
        return val.value ? 1n : 0n;
      case 'bytes': {
        const { decodeScriptNumber: decode } = await_import_utils();
        return decode(val.value);
      }
      case 'void':
        return 0n;
    }
  }

  // -------------------------------------------------------------------------
  // Assignment target helper
  // -------------------------------------------------------------------------

  private assignTarget(expr: Expression, value: RunarValue, env: Environment): void {
    if (expr.kind === 'identifier') {
      env.set(expr.name, value);
    } else if (expr.kind === 'property_access') {
      this.props.set(expr.property, value);
    } else {
      throw new NotModelledError(`Cannot assign to expression of kind: ${expr.kind}`);
    }
  }
}

// ---------------------------------------------------------------------------
// Lazy import helper for utils (avoids circular issues at module scope)
// ---------------------------------------------------------------------------

let _utils: {
  encodeScriptNumber: (n: bigint) => Uint8Array;
  decodeScriptNumber: (bytes: Uint8Array) => bigint;
} | undefined;

function await_import_utils() {
  if (!_utils) {
    // Synchronous re-import since utils is already loaded.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    _utils = {
      encodeScriptNumber: encodeScriptNumberLocal,
      decodeScriptNumber: decodeScriptNumberLocal,
    };
  }
  return _utils;
}

/**
 * Local copy of encodeScriptNumber to avoid any import order issues.
 */
function encodeScriptNumberLocal(n: bigint): Uint8Array {
  if (n === 0n) return new Uint8Array(0);
  const negative = n < 0n;
  let abs = negative ? -n : n;
  const bytes: number[] = [];
  while (abs > 0n) {
    bytes.push(Number(abs & 0xffn));
    abs >>= 8n;
  }
  const last = bytes[bytes.length - 1]!;
  if (last & 0x80) {
    bytes.push(negative ? 0x80 : 0x00);
  } else if (negative) {
    bytes[bytes.length - 1] = last | 0x80;
  }
  return new Uint8Array(bytes);
}

function decodeScriptNumberLocal(bytes: Uint8Array): bigint {
  if (bytes.length === 0) return 0n;
  let result = 0n;
  for (let i = 0; i < bytes.length; i++) {
    result |= BigInt(bytes[i]!) << BigInt(8 * i);
  }
  const lastByte = bytes[bytes.length - 1]!;
  if (lastByte & 0x80) {
    result &= ~(0x80n << BigInt(8 * (bytes.length - 1)));
    result = -result;
  }
  return result;
}

// ---------------------------------------------------------------------------
// P-256 ECDSA verification helper
// ---------------------------------------------------------------------------

/**
 * Verify a P-256 ECDSA signature using Node.js crypto.
 *
 * @param msg - The raw message bytes that were signed (hashed internally by the
 *   P-256 codegen as SHA-256 before calling OP_CHECKSIG equivalent)
 * @param rawSig - 64-byte raw r||s signature
 * @param compressedPub - 33-byte compressed P-256 public key
 */
function verifyECDSA_P256_impl(
  msg: Uint8Array,
  rawSig: Uint8Array,
  compressedPub: Uint8Array,
): boolean {
  try {
    // Exact widths, matching the emitted script's OP_SIZE gate. Without this
    // the subarrays below silently IGNORE trailing bytes, so `sig ‖ junk`
    // verified here while the script rejects it — a differential-oracle
    // divergence on the malleability case the size gate exists to close.
    if (rawSig.length !== 64 || compressedPub.length !== 33) return false;

    // Convert raw r||s (64 bytes) to DER for Node.js verify()
    const r = rawSig.subarray(0, 32);
    const s = rawSig.subarray(32, 64);

    function encodeDERInt(bytes: Uint8Array): Uint8Array {
      let start = 0;
      while (start < bytes.length - 1 && bytes[start] === 0) start++;
      const trimmed = bytes.subarray(start);
      if ((trimmed[0]! & 0x80) !== 0) {
        const padded = new Uint8Array(trimmed.length + 1);
        padded.set(trimmed, 1);
        return padded;
      }
      return trimmed;
    }

    const rDER = encodeDERInt(r);
    const sDER = encodeDERInt(s);
    const seqLen = 2 + rDER.length + 2 + sDER.length;
    const der = new Uint8Array(2 + seqLen);
    let off = 0;
    der[off++] = 0x30;
    der[off++] = seqLen;
    der[off++] = 0x02;
    der[off++] = rDER.length;
    der.set(rDER, off); off += rDER.length;
    der[off++] = 0x02;
    der[off++] = sDER.length;
    der.set(sDER, off);

    // Build SPKI DER for the compressed P-256 key (33 bytes).
    // SEQUENCE { SEQUENCE { OID id-ecPublicKey, OID prime256v1 },
    //            BIT STRING { 0x00, compressedKey[33] } }
    // Outer length = 19 (alg) + 2 (BIT STRING header) + 1 (unused bits) + 33 = 57 = 0x39
    // BIT STRING length = 1 (unused) + 33 = 34 = 0x22
    const spkiPrefix = new Uint8Array([
      0x30, 0x39, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
      0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
      0x22, 0x00,
    ]);
    const spki = new Uint8Array(spkiPrefix.length + compressedPub.length);
    spki.set(spkiPrefix);
    spki.set(compressedPub, spkiPrefix.length);

    const pubKeyObj = createPublicKey({ key: Buffer.from(spki), format: 'der', type: 'spki' });
    const verifier = createVerify('SHA256');
    verifier.update(Buffer.from(msg));
    return verifier.verify(pubKeyObj, Buffer.from(der));
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// P-384 ECDSA verification helper
// ---------------------------------------------------------------------------

/**
 * Verify a P-384 ECDSA signature using Node.js crypto.
 *
 * @param msg - The raw message bytes that were signed (hashed internally by the
 *   P-384 codegen as SHA-256 before verification — matching P-256 behaviour)
 * @param rawSig - 96-byte raw r||s signature
 * @param compressedPub - 49-byte compressed P-384 public key (02/03 + x[48])
 */
function verifyECDSA_P384_impl(
  msg: Uint8Array,
  rawSig: Uint8Array,
  compressedPub: Uint8Array,
): boolean {
  try {
    // Exact widths, matching the emitted script's OP_SIZE gate — see the
    // P-256 helper above for why ignoring trailing bytes is not harmless.
    if (rawSig.length !== 96 || compressedPub.length !== 49) return false;

    // Convert raw r||s (96 bytes) to DER for Node.js verify()
    const r = rawSig.subarray(0, 48);
    const s = rawSig.subarray(48, 96);

    function encodeDERInt(bytes: Uint8Array): Uint8Array {
      let start = 0;
      while (start < bytes.length - 1 && bytes[start] === 0) start++;
      const trimmed = bytes.subarray(start);
      if ((trimmed[0]! & 0x80) !== 0) {
        const padded = new Uint8Array(trimmed.length + 1);
        padded.set(trimmed, 1);
        return padded;
      }
      return trimmed;
    }

    const rDER = encodeDERInt(r);
    const sDER = encodeDERInt(s);
    const seqLen = 2 + rDER.length + 2 + sDER.length;
    // For P-384 signatures the full DER SEQUENCE length often exceeds 127
    // bytes, which requires the long-form ASN.1 length encoding (0x81 <len>).
    let der: Uint8Array;
    if (seqLen < 128) {
      der = new Uint8Array(2 + seqLen);
      let off = 0;
      der[off++] = 0x30;
      der[off++] = seqLen;
      der[off++] = 0x02;
      der[off++] = rDER.length;
      der.set(rDER, off); off += rDER.length;
      der[off++] = 0x02;
      der[off++] = sDER.length;
      der.set(sDER, off);
    } else {
      der = new Uint8Array(3 + seqLen);
      let off = 0;
      der[off++] = 0x30;
      der[off++] = 0x81;
      der[off++] = seqLen;
      der[off++] = 0x02;
      der[off++] = rDER.length;
      der.set(rDER, off); off += rDER.length;
      der[off++] = 0x02;
      der[off++] = sDER.length;
      der.set(sDER, off);
    }

    // Build SPKI DER for the compressed P-384 key (49 bytes).
    // SEQUENCE { SEQUENCE { OID id-ecPublicKey (06 07 2a 86 48 ce 3d 02 01),
    //                       OID secp384r1      (06 05 2b 81 04 00 22) },
    //            BIT STRING { 0x00 (unused), compressedKey[49] } }
    // AlgorithmIdentifier inner length = 9 + 7 = 16 = 0x10
    // BIT STRING content length = 1 (unused) + 49 = 50 = 0x32
    // Outer length = 2 (AlgId SEQ header) + 16 (AlgId content) + 2 (BIT STRING header) + 50 = 70 = 0x46
    const spkiPrefix = new Uint8Array([
      0x30, 0x46,
      0x30, 0x10,
      0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
      0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22,
      0x03, 0x32, 0x00,
    ]);
    const spki = new Uint8Array(spkiPrefix.length + compressedPub.length);
    spki.set(spkiPrefix);
    spki.set(compressedPub, spkiPrefix.length);

    const pubKeyObj = createPublicKey({ key: Buffer.from(spki), format: 'der', type: 'spki' });
    const verifier = createVerify('SHA256');
    verifier.update(Buffer.from(msg));
    return verifier.verify(pubKeyObj, Buffer.from(der));
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Utility
// ---------------------------------------------------------------------------

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * Bitcoin Script CastToBool: false for every encoding of zero, i.e. all bytes
 * zero except an optional final 0x80 (negative zero). `[0x80]` and
 * `[0x00 0x80]` are FALSE; `[0x80 0x00]` is TRUE. Mirrors `Spend`'s castToBool.
 */
function castToBool(bytes: Uint8Array): boolean {
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0) {
      return !(i === bytes.length - 1 && bytes[i] === 0x80);
    }
  }
  return false;
}

/** True when `v`'s stack bytes are exactly [] or [0x01] (the boolean ABI domain). */
function isBooleanAbiEncoding(v: RunarValue): boolean {
  let bytes: Uint8Array;
  if (v.kind === 'bytes') bytes = v.value;
  else if (v.kind === 'bigint') bytes = v.scriptBytes ?? encodeScriptNumber(v.value);
  else return false;
  return bytes.length === 0 || (bytes.length === 1 && bytes[0] === 0x01);
}

/**
 * Mirror the on-chain minimal-encoding rule for a NUMERIC operand.
 *
 * Every numeric consumer in the BSV interpreter (`OP_ADD`/`OP_SUB`/`OP_MUL`/
 * `OP_DIV`/`OP_MOD`, `OP_NUMEQUAL` and the relational ops, and a shift's count)
 * decodes with `fRequireMinimal = true` and ABORTS on a non-minimal encoding.
 *
 * Only values produced by the byte-array ops carry `scriptBytes`, and only
 * those can be non-minimal — `1 >> 1` is `[0x00]`, whose minimal encoding is
 * the EMPTY array. Everything else is minimal by construction, so this is a
 * no-op for them.
 *
 * Without this the interpreter re-minimises such a value, accepts, and the
 * deployed script rejects: the spend is impossible and the funds are locked.
 */
function assertMinimalNumericOperand(v: RunarValue, op: string): void {
  if (v.kind !== 'bigint' || v.scriptBytes === undefined) return;
  const minimal = encodeScriptNumber(v.value);
  if (!bytesEqual(v.scriptBytes, minimal)) {
    throw new Error(
      `non-minimally encoded script number consumed by '${op}': ` +
        `stack bytes [${Array.from(v.scriptBytes).map((b) => b.toString(16).padStart(2, '0')).join(' ')}] ` +
        `decode to ${v.value}, whose minimal encoding is ` +
        `[${Array.from(minimal).map((b) => b.toString(16).padStart(2, '0')).join(' ')}]. ` +
        `A node aborts here; see docs/language-reference.md on OP_LSHIFT/OP_RSHIFT byte semantics.`,
    );
  }
}

// ---------------------------------------------------------------------------
// EC (secp256k1) interpreter helpers
// ---------------------------------------------------------------------------

const EC_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const EC_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const EC_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
const EC_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;

function ecMod(a: bigint, m: bigint): bigint {
  return ((a % m) + m) % m;
}

function ecModInv(a: bigint, m: bigint): bigint {
  // Extended Euclidean algorithm
  let [old_r, r] = [ecMod(a, m), m];
  let [old_s, s] = [1n, 0n];
  while (r !== 0n) {
    const q = old_r / r;
    [old_r, r] = [r, old_r - q * r];
    [old_s, s] = [s, old_s - q * s];
  }
  return ecMod(old_s, m);
}

function ecDecodePoint(bytes: Uint8Array): [bigint, bigint] {
  if (bytes.length !== 64) throw new Error(`EC point must be 64 bytes, got ${bytes.length}`);
  let x = 0n;
  let y = 0n;
  for (let i = 0; i < 32; i++) {
    x = (x << 8n) | BigInt(bytes[i]!);
  }
  for (let i = 32; i < 64; i++) {
    y = (y << 8n) | BigInt(bytes[i]!);
  }
  return [x, y];
}

function ecEncodePoint(x: bigint, y: bigint): Uint8Array {
  const bytes = new Uint8Array(64);
  let vx = x;
  let vy = y;
  for (let i = 31; i >= 0; i--) {
    bytes[i] = Number(vx & 0xFFn);
    vx >>= 8n;
  }
  for (let i = 63; i >= 32; i--) {
    bytes[i] = Number(vy & 0xFFn);
    vy >>= 8n;
  }
  return bytes;
}

function ecPointAddCoords(
  x1: bigint, y1: bigint, x2: bigint, y2: bigint,
): [bigint, bigint] {
  const p = EC_P;
  // R-053: the all-zero point is the identity. The compiled `affineAdd`
  // selects over it (pinf / qinf, both coordinates zero) before the chord
  // and tangent paths; without this the interpreter took the chord for
  // (G, O) where the script returns G.
  if (x1 === 0n && y1 === 0n) return [x2, y2];
  if (x2 === 0n && y2 === 0n) return [x1, y1];
  // P + (-P) = O. Affine x||y cannot encode O, so both this interpreter and
  // `affineAdd` in ec-codegen.ts represent it as the ALL-ZERO point — the same
  // encoding `ecMul(P, 0n)` already yields. The two MUST agree: the differential
  // oracle in conformance/witnesses/real-crypto-execution.test.ts asserts
  // `interpreterAccepted === vmAccepted`, so a divergence here is a conformance
  // failure, and "make the interpreter match the script" would be the wrong
  // repair if the script were the one that had drifted.
  if (x1 === x2 && y1 !== y2) return [0n, 0n];
  if (x1 === x2 && y1 === y2) {
    // N-110: the compiled tangent OP_VERIFYs py != 0 (O + O returned above).
    if (y1 === 0n) {
      throw new Error('ecAdd: cannot double a point with y = 0 (the tangent is vertical)');
    }
    // Point doubling
    const s = ecMod(3n * x1 * x1 * ecModInv(2n * y1, p), p);
    const rx = ecMod(s * s - 2n * x1, p);
    const ry = ecMod(s * (x1 - rx) - y1, p);
    return [rx, ry];
  }
  const s = ecMod((y2 - y1) * ecModInv(x2 - x1, p), p);
  const rx = ecMod(s * s - x1 - x2, p);
  const ry = ecMod(s * (x1 - rx) - y1, p);
  return [rx, ry];
}

function ecScalarMul(x: bigint, y: bigint, k: bigint): [bigint, bigint] {
  const n = EC_N;
  k = ecMod(k, n);
  // k ≡ 0 (mod n) is the point at infinity. Affine x‖y cannot encode it, and
  // the emitted script yields the all-zero point there (fieldInv is Fermat, so
  // inv(0) = 0). Return the same thing rather than throwing: the interpreter is
  // a differential oracle for that script, so a throw here would be a
  // divergence the oracle can never report.
  if (k === 0n) return [0n, 0n];
  let rx = x;
  let ry = y;
  let started = false;
  for (let i = 255; i >= 0; i--) {
    if (started) {
      [rx, ry] = ecPointAddCoords(rx, ry, rx, ry); // double
    }
    if ((k >> BigInt(i)) & 1n) {
      if (!started) {
        rx = x;
        ry = y;
        started = true;
      } else {
        [rx, ry] = ecPointAddCoords(rx, ry, x, y); // add
      }
    }
  }
  return [rx, ry];
}

/**
 * N-111 / R-117: the compiled ecAdd and ecNegate OP_VERIFY that each
 * coordinate is a canonical field element (x < p, y < p) before any field
 * arithmetic, and so do ecPointX, ecPointY and ecEncodeCompressed (F-0044).
 * Abort the same way rather than reducing.
 */
function ecRequireCanonical(x: bigint, y: bigint, fn: string): void {
  if (x >= EC_P || y >= EC_P) {
    throw new Error(`${fn}: point coordinate is not a canonical field element (x and y must be < p)`);
  }
}

function ecAddImpl(a: Uint8Array, b: Uint8Array): Uint8Array {
  const [ax, ay] = ecDecodePoint(a);
  const [bx, by] = ecDecodePoint(b);
  ecRequireCanonical(ax, ay, 'ecAdd');
  ecRequireCanonical(bx, by, 'ecAdd');
  const [rx, ry] = ecPointAddCoords(ax, ay, bx, by);
  return ecEncodePoint(rx, ry);
}

function ecMulImpl(pt: Uint8Array, k: bigint): Uint8Array {
  const [x, y] = ecDecodePoint(pt);
  // N-111 / R-157: the compiled ecMul OP_VERIFYs `onCurve(P) OR P == O`
  // before the ladder (its +3n trick is sound only for points of order n).
  // On-curve already implies 64 bytes and canonical coordinates.
  if (!(x === 0n && y === 0n) && !ecOnCurveImpl(pt)) {
    throw new Error('ecMul: point is neither on secp256k1 nor the point at infinity');
  }
  const [rx, ry] = ecScalarMul(x, y, k);
  return ecEncodePoint(rx, ry);
}

function ecMulGenImpl(k: bigint): Uint8Array {
  const [rx, ry] = ecScalarMul(EC_GX, EC_GY, k);
  return ecEncodePoint(rx, ry);
}

function ecNegateImpl(pt: Uint8Array): Uint8Array {
  const [x, y] = ecDecodePoint(pt);
  ecRequireCanonical(x, y, 'ecNegate');
  return ecEncodePoint(x, ecMod(EC_P - y, EC_P));
}

function ecOnCurveImpl(pt: Uint8Array): boolean {
  // N-184: a predicate over untrusted bytes must stay total. The compiled
  // emitPointLengthGate ANDs a width flag into the result instead of
  // aborting, so a 63- or 65-byte blob is false, not a thrown error --
  // matching the `if (ecOnCurve(p)) {...} else {...}` idiom the codegen
  // itself documents for this builtin. ecDecodePoint throws on the wrong
  // width, which is correct for ecAdd/ecMul/ecNegate (the script aborts
  // there too) but wrong here, so this check must run before it.
  if (pt.length !== 64) return false;
  const [x, y] = ecDecodePoint(pt);
  // GAP-301: reject non-canonical coordinate encodings (x ≥ p or y ≥ p) to
  // match the compiled script, which range-checks the coordinates before the
  // field arithmetic reduces them mod p.
  if (x >= EC_P || y >= EC_P) return false;
  const lhs = ecMod(y * y, EC_P);
  const rhs = ecMod(x * x * x + 7n, EC_P);
  return lhs === rhs;
}

function ecEncodeCompressedImpl(pt: Uint8Array): Uint8Array {
  const [x, y] = ecDecodePoint(pt);
  ecRequireCanonical(x, y, 'ecEncodeCompressed');
  const prefix = (y & 1n) === 0n ? 0x02 : 0x03;
  const result = new Uint8Array(33);
  result[0] = prefix;
  let vx = x;
  for (let i = 32; i >= 1; i--) {
    result[i] = Number(vx & 0xFFn);
    vx >>= 8n;
  }
  return result;
}

function ecMakePointImpl(x: bigint, y: bigint): Uint8Array {
  // N-183 / R-156: the script requires each coordinate to be a field element
  // (0 <= v < p, OP_WITHIN + OP_VERIFY) before it builds the Point.
  if (x < 0n || x >= EC_P || y < 0n || y >= EC_P) {
    throw new Error('ecMakePoint: coordinate is not a field element (0 <= v < p)');
  }
  return ecEncodePoint(x, y);
}

function ecPointXImpl(pt: Uint8Array): bigint {
  const [x, y] = ecDecodePoint(pt);
  ecRequireCanonical(x, y, 'ecPointX');
  return x;
}

function ecPointYImpl(pt: Uint8Array): bigint {
  const [x, y] = ecDecodePoint(pt);
  ecRequireCanonical(x, y, 'ecPointY');
  return y;
}

// ---------------------------------------------------------------------------
// NIST P-256 / P-384 interpreter helpers
// ---------------------------------------------------------------------------
//
// Real arithmetic over y^2 = x^3 - 3x + b. These replace mocks that returned a
// constant zero point (and an unconditional `true` from the on-curve check),
// which made the source-vs-script differential oracle vacuous for both curves.
//
// `nistOnCurveImpl` carries the same GAP-301 canonicity guard as
// `ecOnCurveImpl`, because `emitP256OnCurve` / `emitP384OnCurve` now emit it
// too. The two must move together: a differential oracle that accepts an input
// the script rejects is not an oracle.

type NistCurve = {
  p: bigint;
  n: bigint;
  b: bigint;
  gx: bigint;
  gy: bigint;
  /** 32 for P-256, 48 for P-384 */
  coordBytes: number;
  name: string;
};

const P256: NistCurve = {
  p: 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFFn,
  n: 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551n,
  b: 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604Bn,
  gx: 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296n,
  gy: 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5n,
  coordBytes: 32,
  name: 'P-256',
};

const P384: NistCurve = {
  p: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFFn,
  n: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973n,
  b: 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEFn,
  gx: 0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7n,
  gy: 0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5Fn,
  coordBytes: 48,
  name: 'P-384',
};

function nistDecodePoint(c: NistCurve, bytes: Uint8Array): [bigint, bigint] {
  const w = c.coordBytes;
  if (bytes.length !== w * 2) {
    throw new Error(`${c.name} point must be ${w * 2} bytes, got ${bytes.length}`);
  }
  let x = 0n;
  let y = 0n;
  for (let i = 0; i < w; i++) x = (x << 8n) | BigInt(bytes[i]!);
  for (let i = w; i < w * 2; i++) y = (y << 8n) | BigInt(bytes[i]!);
  return [x, y];
}

function nistEncodePoint(c: NistCurve, x: bigint, y: bigint): Uint8Array {
  const w = c.coordBytes;
  const bytes = new Uint8Array(w * 2);
  let vx = x;
  let vy = y;
  for (let i = w - 1; i >= 0; i--) {
    bytes[i] = Number(vx & 0xFFn);
    vx >>= 8n;
  }
  for (let i = w * 2 - 1; i >= w; i--) {
    bytes[i] = Number(vy & 0xFFn);
    vy >>= 8n;
  }
  return bytes;
}

/** Affine addition on an a = -3 curve, with the tangent case for P == Q. */
function nistPointAddCoords(
  c: NistCurve, x1: bigint, y1: bigint, x2: bigint, y2: bigint,
): [bigint, bigint] {
  const p = c.p;
  // See ecPointAddCoords: P + (-P) = O, encoded as the all-zero point, exactly
  // as cAffineAdd in p256-p384-codegen.ts does.
  if (x1 === x2 && y1 !== y2) return [0n, 0n];
  const s = (x1 === x2 && y1 === y2)
    ? ecMod((3n * x1 * x1 - 3n) * ecModInv(2n * y1, p), p)   // tangent, a = -3
    : ecMod((y2 - y1) * ecModInv(x2 - x1, p), p);            // chord
  const rx = ecMod(s * s - x1 - x2, p);
  return [rx, ecMod(s * (x1 - rx) - y1, p)];
}

function nistScalarMul(c: NistCurve, x: bigint, y: bigint, k: bigint): [bigint, bigint] {
  const kk = ecMod(k, c.n);
  // See ecScalarMul: k ≡ 0 (mod n) is O, which the emitted script yields as the
  // all-zero point. Match it instead of throwing.
  if (kk === 0n) return [0n, 0n];
  let rx = x;
  let ry = y;
  let started = false;
  for (let i = c.coordBytes * 8 - 1; i >= 0; i--) {
    if (started) [rx, ry] = nistPointAddCoords(c, rx, ry, rx, ry);
    if ((kk >> BigInt(i)) & 1n) {
      if (!started) {
        rx = x;
        ry = y;
        started = true;
      } else {
        [rx, ry] = nistPointAddCoords(c, rx, ry, x, y);
      }
    }
  }
  return [rx, ry];
}

function nistAddImpl(c: NistCurve, a: Uint8Array, b: Uint8Array): Uint8Array {
  const [ax, ay] = nistDecodePoint(c, a);
  const [bx, by] = nistDecodePoint(c, b);
  // D12 NIST-F1: O (the all-zero blob) is the identity, as in the compiled
  // adder; the chord formula from (0, 0) would return garbage.
  if (ax === 0n && ay === 0n) return nistEncodePoint(c, bx, by);
  if (bx === 0n && by === 0n) return nistEncodePoint(c, ax, ay);
  const [rx, ry] = nistPointAddCoords(c, ax, ay, bx, by);
  return nistEncodePoint(c, rx, ry);
}

function nistMulImpl(c: NistCurve, pt: Uint8Array, k: bigint): Uint8Array {
  const [x, y] = nistDecodePoint(c, pt);
  const [rx, ry] = nistScalarMul(c, x, y, k);
  return nistEncodePoint(c, rx, ry);
}

function nistMulGenImpl(c: NistCurve, k: bigint): Uint8Array {
  const [rx, ry] = nistScalarMul(c, c.gx, c.gy, k);
  return nistEncodePoint(c, rx, ry);
}

function nistNegateImpl(c: NistCurve, pt: Uint8Array): Uint8Array {
  const [x, y] = nistDecodePoint(c, pt);
  return nistEncodePoint(c, x, ecMod(c.p - y, c.p));
}

function nistOnCurveImpl(c: NistCurve, pt: Uint8Array): boolean {
  const [x, y] = nistDecodePoint(c, pt);
  // GAP-301: reject non-canonical coordinate encodings (x >= p or y >= p) to
  // match the compiled script, which range-checks the coordinates before the
  // field arithmetic reduces them mod p.
  if (x >= c.p || y >= c.p) return false;
  return ecMod(y * y, c.p) === ecMod(x * x * x - 3n * x + c.b, c.p);
}

function nistEncodeCompressedImpl(c: NistCurve, pt: Uint8Array): Uint8Array {
  const [x, y] = nistDecodePoint(c, pt);
  // F-0044: the compiled pNNNEncodeCompressed OP_VERIFYs x < p and y < p.
  if (x >= c.p || y >= c.p) {
    throw new Error(`${c.name} EncodeCompressed: point coordinate is not a canonical field element (x and y must be < p)`);
  }
  const result = new Uint8Array(c.coordBytes + 1);
  result[0] = (y & 1n) === 0n ? 0x02 : 0x03;
  let vx = x;
  for (let i = c.coordBytes; i >= 1; i--) {
    result[i] = Number(vx & 0xFFn);
    vx >>= 8n;
  }
  return result;
}

// ---------------------------------------------------------------------------
// BLAKE3 interpreter helpers
// ---------------------------------------------------------------------------

const BLAKE3_IV_WORDS = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const BLAKE3_IV_BYTES = new Uint8Array(32);
for (let i = 0; i < 8; i++) {
  // Little-endian (standard BLAKE3): the CV/IV words are LE-encoded bytes.
  BLAKE3_IV_BYTES[i * 4] = BLAKE3_IV_WORDS[i]! & 0xff;
  BLAKE3_IV_BYTES[i * 4 + 1] = (BLAKE3_IV_WORDS[i]! >>> 8) & 0xff;
  BLAKE3_IV_BYTES[i * 4 + 2] = (BLAKE3_IV_WORDS[i]! >>> 16) & 0xff;
  BLAKE3_IV_BYTES[i * 4 + 3] = (BLAKE3_IV_WORDS[i]! >>> 24) & 0xff;
}

const BLAKE3_MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

function blake3Rotr32(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function blake3G(
  s: number[], a: number, b: number, c: number, d: number,
  mx: number, my: number,
): void {
  s[a] = (s[a]! + s[b]! + mx) >>> 0;
  s[d] = blake3Rotr32(s[d]! ^ s[a]!, 16);
  s[c] = (s[c]! + s[d]!) >>> 0;
  s[b] = blake3Rotr32(s[b]! ^ s[c]!, 12);
  s[a] = (s[a]! + s[b]! + my) >>> 0;
  s[d] = blake3Rotr32(s[d]! ^ s[a]!, 8);
  s[c] = (s[c]! + s[d]!) >>> 0;
  s[b] = blake3Rotr32(s[b]! ^ s[c]!, 7);
}

function blake3Round(s: number[], m: number[]): void {
  blake3G(s, 0, 4, 8, 12, m[0]!, m[1]!);
  blake3G(s, 1, 5, 9, 13, m[2]!, m[3]!);
  blake3G(s, 2, 6, 10, 14, m[4]!, m[5]!);
  blake3G(s, 3, 7, 11, 15, m[6]!, m[7]!);
  blake3G(s, 0, 5, 10, 15, m[8]!, m[9]!);
  blake3G(s, 1, 6, 11, 12, m[10]!, m[11]!);
  blake3G(s, 2, 7, 8, 13, m[12]!, m[13]!);
  blake3G(s, 3, 4, 9, 14, m[14]!, m[15]!);
}

/**
 * BLAKE3 single-block compression. Matches the on-chain codegen which
 * hardcodes blockLen=64, counter=0, flags=11 (CHUNK_START|CHUNK_END|ROOT).
 */
function blake3CompressImpl(cv: Uint8Array, block: Uint8Array, blockLen = 64): Uint8Array {
  // Parse chaining value as 8 little-endian u32 words (standard BLAKE3)
  const h: number[] = [];
  for (let i = 0; i < 8; i++) {
    h.push(
      (cv[i * 4]! | (cv[i * 4 + 1]! << 8) |
       (cv[i * 4 + 2]! << 16) | (cv[i * 4 + 3]! << 24)) >>> 0,
    );
  }

  // Parse block as 16 little-endian u32 words
  const m: number[] = [];
  for (let i = 0; i < 16; i++) {
    m.push(
      (block[i * 4]! | (block[i * 4 + 1]! << 8) |
       (block[i * 4 + 2]! << 16) | (block[i * 4 + 3]! << 24)) >>> 0,
    );
  }

  // Initialize 16-word state
  const state: number[] = [
    h[0]!, h[1]!, h[2]!, h[3]!,
    h[4]!, h[5]!, h[6]!, h[7]!,
    BLAKE3_IV_WORDS[0]!, BLAKE3_IV_WORDS[1]!, BLAKE3_IV_WORDS[2]!, BLAKE3_IV_WORDS[3]!,
    0,          // counter low
    0,          // counter high
    blockLen,   // blockLen (real message length for blake3Hash; 64 for full-block compress)
    11,         // flags = CHUNK_START | CHUNK_END | ROOT
  ];

  // 7 rounds with message permutation between rounds
  let msg = [...m];
  for (let r = 0; r < 7; r++) {
    blake3Round(state, msg);
    if (r < 6) msg = BLAKE3_MSG_PERM.map(i => msg[i]!);
  }

  // Output: XOR first 8 with last 8, encode as little-endian bytes (standard BLAKE3)
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    const w = (state[i]! ^ state[i + 8]!) >>> 0;
    out[i * 4] = w & 0xff;
    out[i * 4 + 1] = (w >>> 8) & 0xff;
    out[i * 4 + 2] = (w >>> 16) & 0xff;
    out[i * 4 + 3] = (w >>> 24) & 0xff;
  }
  return out;
}
