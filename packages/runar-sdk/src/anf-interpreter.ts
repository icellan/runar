/**
 * Lightweight ANF interpreter for auto-computing state transitions.
 *
 * Given a compiled artifact's ANF IR, the current contract state, and
 * method arguments, this interpreter walks the ANF bindings and computes
 * the new state. It handles `update_prop` nodes to track state mutations,
 * while skipping on-chain-only operations like `check_preimage`,
 * `deserialize_state`, `get_state_script`, `add_output`, and `add_raw_output`.
 *
 * Three execution modes:
 *
 *  1. **Lenient** (`computeNewState`, `computeNewStateAndDataOutputs`) —
 *     skips `assert` predicates so the SDK can pre-compute the post-state
 *     even when arguments wouldn't actually pass the on-chain script. This
 *     is the canonical use: auto-deriving `newState` for the next call.
 *  2. **Strict** (`executeStrict`) — evaluates every developer-written
 *     `assert` predicate and throws `AssertionFailureError` (carrying the
 *     contract method + ANF binding name of the failing predicate) on the
 *     first false assert. Use for "will this call go through?" / "would
 *     the asserts hold" smoke tests off-chain before paying broadcast
 *     fees. Crypto built-ins (`checkSig`, `checkMultiSig`, `checkPreimage`)
 *     still mock-return `true` — and so does the compiler's own
 *     auto-injected stateful-method prologue (the `checkPreimage` assert
 *     and the sighash-type assert `emitStatefulPrologue` puts at the start
 *     of every public `StatefulSmartContract` method, detected
 *     structurally by {@link detectAutoInjectedPrologueAsserts} — F-164).
 *     Only explicit, developer-written `assert(...)` predicates — anywhere
 *     outside that fixed prologue shape — are enforced.
 *  3. **On-chain authoritative** (`executeOnChainAuthoritative`) — strict
 *     assert enforcement PLUS real ECDSA / SHA-256 preimage verification
 *     against a caller-supplied `sighash`. The signature shape requires the
 *     caller to provide the sighash up front, so it is impossible to invoke
 *     this mode accidentally without the cryptographic inputs. Use this to
 *     validate the exact transaction the caller intends to broadcast: a
 *     `checkSig(sig, pk)` only passes if the supplied DER signature
 *     verifies against the supplied compressed public key over the
 *     supplied sighash, and `checkPreimage(preimage)` only passes if
 *     `SHA256(SHA256(preimage)) === sighash` (the canonical BIP-143
 *     `OP_PUSH_TX` semantic).
 */

import type {
  ANFProgram,
  ANFBinding,
  ANFValue,
  RunarArtifact,
} from 'runar-ir-schema';
import { Hash, Utils, PublicKey, Signature, BigNumber, TransactionSignature } from '@bsv/sdk';
// `verify` from @bsv/sdk's ECDSA module performs raw ECDSA verification
// against an already-hashed digest. We use this rather than
// `pubKey.verify(...)` (which internally sha256s its first arg) so the
// `sighash` passed by the caller is treated as the actual ECDSA digest,
// matching the on-chain CHECKSIG semantic where ECDSA verifies against
// the BIP-143 sighash directly with no extra hashing.
import { verify as ecdsaVerifyRaw } from '@bsv/sdk/primitives/ECDSA';
import { decodeScriptNumber } from './script-utils.js';
import { findLastOpReturn, serializeState } from './state.js';
import { isStrictDerSignature } from './der.js';
import { RunarContract } from './contract.js';
import { parseInscriptionEnvelope } from './ordinals/envelope.js';

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Compute the new state after executing a contract method.
 *
 * @param anf         The ANF IR from the compiled artifact.
 * @param methodName  The method to execute (must be a public method).
 * @param currentState  Current contract state (property name → value).
 * @param args        Method arguments (param name → value).
 * @param constructorArgs  Constructor arg values (declaration order) for readonly fields.
 * @returns The updated state (merged with currentState).
 */
export interface DataOutputEntry {
  satoshis: bigint | number;
  script: string;
}

/**
 * Raw outputs produced by `this.addRawOutput(satoshis, scriptBytes)` in the
 * method body. `script` is the **caller-supplied** locking-script bytes
 * (hex-encoded), in contrast to `DataOutputEntry.script`, which is the hex
 * payload that becomes part of an `OP_RETURN` data output. The simulator
 * cannot introspect these bytes — it surfaces them so a caller building
 * the broadcast transaction off-chain can splice them in at the correct
 * position. Entries appear in declaration order, after the state output
 * and after `dataOutputs`.
 */
export interface RawOutputEntry {
  satoshis: bigint | number;
  script: string;
}

/**
 * A single state-class output in the exact SOURCE order the method body emits
 * it, capturing the interleaving of `this.addOutput(...)` (state continuation)
 * and `this.addRawOutput(...)` (caller-supplied script). The compiler folds
 * these into the continuation `hashOutputs` in this same order (see
 * `packages/runar-compiler/src/passes/04-anf-lower.ts` — `add_output` and
 * `add_raw_output` share one `addOutputRefs` list), so a transaction builder
 * MUST emit them in this order or the on-chain state-check OP_VERIFY rejects
 * (finding G1). `script` is populated for `raw` entries only; `state` entries
 * take the freshly computed continuation locking script from the caller.
 * Data outputs (`add_data_output`) are NOT included here — they are always
 * emitted after every state-class output, in their own `dataOutputs` list.
 */
export interface OrderedOutputEntry {
  kind: 'state' | 'raw';
  satoshis: bigint;
  script?: string;
  /**
   * `state` entries only (#197): the FLAT mutable-property values THIS
   * `addOutput` serializes into its own continuation script (stateValues
   * mapped positionally onto the mutable properties, remaining properties at
   * their value when the call ran). A method with two `addOutput`s carries a
   * different state per continuation; the result's top-level `state` is only
   * the last write.
   */
  state?: Record<string, unknown>;
}

/**
 * The full result envelope produced by
 * {@link computeNewStateAndDataOutputs}, {@link executeStrict}, and
 * {@link executeOnChainAuthoritative}. All three modes return the same
 * shape; mode-specific behaviour only changes whether asserts and crypto
 * primitives are enforced or mocked, not what fields are populated.
 */
export interface ExecutionResult {
  state: Record<string, unknown>;
  dataOutputs: DataOutputEntry[];
  rawOutputs: RawOutputEntry[];
  /** State-class outputs (state continuation + raw) in source order. */
  outputs: OrderedOutputEntry[];
}

export function computeNewState(
  anf: ANFProgram,
  methodName: string,
  currentState: Record<string, unknown>,
  args: Record<string, unknown>,
  constructorArgs: unknown[] = [],
  continuation?: ContinuationContext,
): Record<string, unknown> {
  return computeNewStateAndDataOutputs(
    anf, methodName, currentState, args, constructorArgs, continuation,
  ).state;
}

/**
 * F-024 (R14): the values of the spend that the default state continuation
 * reads. `inputAmount` is the satoshis of the UTXO being spent — what
 * `extractAmount(txPreimage)` returns on-chain. The continuation's own
 * satoshis (`continuationAmount()`) are passed as the `_newAmount` arg. When
 * `inputAmount` is omitted, `extractAmount` keeps its historical dummy answer.
 *
 * R67: `scriptCode` is the CompactSize-prefixed bytes `extractScriptCode(txPreimage)`
 * returns on-chain — the contract's own codePart, exactly as `contract.ts`
 * computes it via `getSubscriptForSigning(getCodePartHex(), methodIndex)`.
 * When omitted, `extractScriptCode` keeps its historical empty-string dummy.
 */
export interface ContinuationContext {
  inputAmount?: bigint;
  scriptCode?: string;
  /**
   * D12 D2: the nVersion, the nLockTime, the spent input's nSequence, and the spent outpoint
   * (32-byte txid in wire order, i.e. reversed display hex, || 4-byte LE vout)
   * of the transaction being built — what `extractVersion`, `extractLocktime`,
   * `extractSequence` and `extractOutpoint` read on chain. `contract.ts`
   * always supplies them; a bare `computeNewState` probe without them keeps
   * the historical dummies.
   */
  locktime?: bigint;
  sequence?: bigint;
  outpoint?: string;
  version?: bigint;
}

/** Stand-in for `txPreimage` when the caller supplied the input amount and/or scriptCode. */
interface MockPreimageValue {
  readonly __runarMockPreimage: true;
  readonly amount?: bigint;
  readonly scriptCode?: string;
  readonly locktime?: bigint;
  readonly sequence?: bigint;
  readonly outpoint?: string;
  readonly sigHashType?: bigint;
  readonly version?: bigint;
}

/** N-360: the source name of a param bound under its `<name>@local` slot, else undefined. */
function renamedParamSource(name: string): string | undefined {
  return name.endsWith('@local') ? name.slice(0, -'@local'.length) : undefined;
}

function isMockPreimage(v: unknown): v is MockPreimageValue {
  return typeof v === 'object' && v !== null && (v as MockPreimageValue).__runarMockPreimage === true;
}

/**
 * Like {@link computeNewState} but also returns data outputs resolved
 * from `this.addDataOutput(...)` and raw outputs resolved from
 * `this.addRawOutput(...)` in the method body. Entries appear in
 * declaration order and are what `buildCallTransaction` should emit
 * between state outputs and the change output so the on-chain
 * continuation-hash check passes.
 */
export function computeNewStateAndDataOutputs(
  anf: ANFProgram,
  methodName: string,
  currentState: Record<string, unknown>,
  args: Record<string, unknown>,
  constructorArgs: unknown[] = [],
  continuation?: ContinuationContext,
): ExecutionResult {
  return runMethod(anf, methodName, currentState, args, constructorArgs, null, continuation);
}

/**
 * Thrown by {@link executeStrict} on the first failing `assert` predicate.
 * Carries enough context to point a developer at the exact ANF binding
 * that aborted: the method being executed and the binding name (e.g.
 * `assertPositive` from the source `assert(amount > 0)`).
 */
export class AssertionFailureError extends Error {
  readonly methodName: string;
  readonly bindingName: string;
  constructor(methodName: string, bindingName: string) {
    super(
      `assert failed in ${methodName}: binding '${bindingName}' evaluated to false`,
    );
    this.name = 'AssertionFailureError';
    this.methodName = methodName;
    this.bindingName = bindingName;
  }
}

/**
 * Thrown by {@link executeOnChainAuthoritative} when a check of the compiled
 * script cannot be reproduced off chain, or the reproduction disagrees with
 * the preimage. A refusal, like every {@link AssertionFailureError}.
 */
export class OnChainUnverifiableError extends AssertionFailureError {
  constructor(methodName: string, bindingName: string, reason: string) {
    super(methodName, bindingName);
    this.name = 'OnChainUnverifiableError';
    this.message = `on-chain check refused in ${methodName} at binding '${bindingName}': ${reason}`;
  }
}

/**
 * Strict-mode counterpart to {@link computeNewStateAndDataOutputs}: walks
 * the same ANF body but throws {@link AssertionFailureError} on the first
 * `assert(predicate)` whose predicate evaluates to a falsy value. Use this
 * before broadcasting a transaction to surface guard failures off-chain
 * instead of relying on a node rejection. Crypto built-ins (`checkSig`,
 * `checkMultiSig`, `checkPreimage`) still mock-return `true`, and so does
 * the compiler's own auto-injected stateful-method prologue (F-164) —
 * strict mode only enforces explicit, developer-written `assert(...)`
 * predicates outside that fixed prologue shape.
 */
export function executeStrict(
  anf: ANFProgram,
  methodName: string,
  currentState: Record<string, unknown>,
  args: Record<string, unknown>,
  constructorArgs: unknown[] = [],
  continuation?: ContinuationContext,
): ExecutionResult {
  return runMethod(anf, methodName, currentState, args, constructorArgs, {
    methodName,
  }, continuation);
}

/**
 * Required cryptographic context for {@link executeOnChainAuthoritative}.
 *
 * `sighash` is the 32-byte BIP-143 sighash digest the on-chain VM would
 * verify signatures against (and that the caller would have signed with
 * `LocalSigner.sign(...)` before broadcasting). The interpreter:
 *
 *  - verifies `checkSig(sig, pk)` by parsing `pk` as a compressed/uncompressed
 *    secp256k1 point, parsing `sig` as DER followed by its one sighash-type
 *    byte (checksig format — bare DER aborts, as in `Spend`, N-255), and calling `pubKey.verify(sighash, signature)` — a real
 *    ECDSA verification. An EMPTY signature returns `false`, which then
 *    trips the enclosing `assert(...)` and throws. A non-empty, well-formed
 *    signature that does not verify throws a plain `Error`: a node aborts
 *    the script there under NULLFAIL (BIP146, N-198). A malformed encoding — a non-empty signature that is not strict
 *    DER or has a high S, or a public key that is not 02/03+33 / 04+65 bytes
 *    on the curve — throws a plain `Error` instead, because `OP_CHECKSIG`
 *    aborts the script there rather than pushing false (N-197).
 *  - verifies `checkMultiSig(sigs, pks)` as `OP_CHECKMULTISIG` does: last
 *    signature against last key first, the same encoding gates on every pair
 *    it examines, and NULLFAIL on a failing check with a non-empty signature
 *    (N-259, see `verifyMultiSig`).
 *  - verifies `checkPreimage(preimage)` by computing `hash256(preimage)`
 *    (i.e. `SHA256(SHA256(preimage))`) and comparing it to `sighash`
 *    byte-for-byte — the on-chain `OP_PUSH_TX` semantic.
 */
export interface OnChainCryptoContext {
  /** 32-byte BIP-143 sighash, as a hex string or `Uint8Array`. */
  sighash: string | Uint8Array;
  /**
   * The artifact `anf` belongs to. Needed when the method calls
   * `checkPreimage`, as every stateful method does: with `constructorArgs` it
   * gives the script the preimage must carry. Without it such a call is refused.
   */
  artifact?: RunarArtifact;
}

/**
 * Like {@link executeStrict} but also performs real cryptographic
 * verification of `checkSig`, `checkMultiSig`, and `checkPreimage` against
 * the supplied `sighash`. Throws {@link AssertionFailureError} when any
 * `assert(...)` (including the implicit one wrapping a failed crypto
 * built-in) fires.
 *
 * F-0227: pass the BIP-143 preimage as the `txPreimage` argument, as hex or
 * bytes. Every `extract*` builtin reads it, and the state in its scriptCode
 * must be `currentState`; anything else throws {@link OnChainUnverifiableError}.
 * The code in it must be that of `ctx.artifact` with `constructorArgs`, from
 * after the OP_CODESEPARATOR the method checks the preimage at.
 * So does a method that creates a continuation: its output scripts cannot be
 * rebuilt here, so the preimage's hashOutputs cannot be checked.
 *
 * The `ctx` parameter is mandatory and carries the sighash, so it is
 * impossible to call this entry point accidentally without supplying the
 * cryptographic inputs the verification needs.
 */
export function executeOnChainAuthoritative(
  anf: ANFProgram,
  methodName: string,
  currentState: Record<string, unknown>,
  args: Record<string, unknown>,
  constructorArgs: unknown[],
  ctx: OnChainCryptoContext,
): ExecutionResult {
  const sighash = normalizeSighash(ctx.sighash);
  return runMethod(anf, methodName, currentState, args, constructorArgs, {
    methodName,
    realCrypto: { sighash, artifact: ctx.artifact },
  });
}

interface RealCrypto {
  sighash: number[];
  artifact?: RunarArtifact;
  /** The argument whose hash256 is `sighash`, once its scriptCode is checked. */
  preimage?: number[];
  /** A `checkPreimage` of that argument has passed in this run. */
  preimageChecked?: boolean;
  /** A non-empty signature has been checked in this run. */
  signed?: boolean;
}

interface StrictCtx {
  methodName: string;
  /** When set, crypto built-ins verify against this 32-byte sighash. */
  realCrypto?: RealCrypto;
  /**
   * F-164 (round 2): the specific `assert` ANFValue objects (by reference)
   * that are the auto-injected stateful-method prologue's own asserts
   * (checkPreimage's assert + the sighash-type assert) — see
   * {@link detectAutoInjectedPrologueAsserts}. Mocked (skipped) in plain
   * strict mode; left enforced in `executeOnChainAuthoritative` (unchanged).
   */
  mockedPrologueAsserts?: Set<ANFValue>;
}

/**
 * F-164 (round 2): structural (shape-based, NOT binding-name-based)
 * detection of the fixed sequence `emitStatefulPrologue` (stateful-
 * scaffold.ts) injects at the START of every public `StatefulSmartContract`
 * method's body:
 *
 *   [0] load_param txPreimage
 *   [1] check_preimage(preimage: [0])
 *   [2] assert([1])                              <- mocked in strict mode
 *   [3] load_param txPreimage
 *   [4] call extractSigHashType([3])
 *   [5] load_const <declared sighash mode>
 *   [6] bin_op === ([4], [5])
 *   [7] assert([6])                              <- mocked in strict mode
 *
 * This exact 8-binding sequence can ONLY appear at index 0 of a method
 * body: the compiler emits it unconditionally, before lowering a single
 * line of the developer's own code, for every public stateful method — so
 * user code can never occupy these positions. A developer who writes their
 * own `assert(checkPreimage(...))` or `assert(extractSigHashType(...) ===
 * ...)` has that code lowered AFTER this prologue, at a LATER index, so it
 * is never matched here and remains fully enforced (see the
 * "user-written-assert-not-mocked" test in anf-interpreter-strict.spec.ts).
 *
 * We cannot mark these two ANF nodes with the existing
 * `isAutoInjectedStateCheck` field the way the exit-time continuation-hash
 * assert is marked (stateful-scaffold.ts:171,188): that field is part of
 * the serialized ANF IR, and setting it on the prologue asserts would add
 * a key to each fixture's `conformance/tests/<fixture>/expected-ir.json`
 * golden — a compiler-golden move this item must not cause. This function
 * is the interpreter-only equivalent of that marker.
 */
function detectAutoInjectedPrologueAsserts(body: ANFBinding[]): Set<ANFValue> {
  const result = new Set<ANFValue>();
  if (body.length < 8) return result;
  const [b0, b1, b2, b3, b4, b5, b6, b7] = body;
  const isLoadTxPreimage = (b: ANFBinding): boolean =>
    b.value.kind === 'load_param' && (b.value as { name: string }).name === 'txPreimage';
  if (!isLoadTxPreimage(b0!)) return result;
  if (b1!.value.kind !== 'check_preimage' || (b1!.value as { preimage: string }).preimage !== b0!.name) return result;
  if (b2!.value.kind !== 'assert' || (b2!.value as { value: string }).value !== b1!.name) return result;
  if (!isLoadTxPreimage(b3!)) return result;
  if (
    b4!.value.kind !== 'call' ||
    (b4!.value as { func: string }).func !== 'extractSigHashType' ||
    (b4!.value as { args: string[] }).args[0] !== b3!.name
  ) return result;
  if (b5!.value.kind !== 'load_const') return result;
  if (
    b6!.value.kind !== 'bin_op' ||
    (b6!.value as { op: string }).op !== '===' ||
    (b6!.value as { left: string }).left !== b4!.name ||
    (b6!.value as { right: string }).right !== b5!.name
  ) return result;
  if (b7!.value.kind !== 'assert' || (b7!.value as { value: string }).value !== b6!.name) return result;
  result.add(b2!.value);
  result.add(b7!.value);
  return result;
}

function normalizeSighash(sighash: string | Uint8Array): number[] {
  let bytes: number[];
  if (typeof sighash === 'string') {
    bytes = Utils.toArray(sighash, 'hex');
  } else {
    bytes = Array.from(sighash);
  }
  if (bytes.length !== 32) {
    throw new Error(
      `executeOnChainAuthoritative: sighash must be exactly 32 bytes, got ${bytes.length}`,
    );
  }
  return bytes;
}

function runMethod(
  anf: ANFProgram,
  methodName: string,
  currentState: Record<string, unknown>,
  args: Record<string, unknown>,
  constructorArgs: unknown[],
  strict: StrictCtx | null,
  continuation?: ContinuationContext,
): ExecutionResult {
  // Find the method in ANF
  const method = anf.methods.find(
    (m) => m.name === methodName && m.isPublic,
  );
  if (!method) {
    throw new Error(
      `computeNewState: method '${methodName}' not found in ANF IR`,
    );
  }

  // Initialize the environment with property values and method params
  const env: Record<string, unknown> = {};

  // Load properties: mutable fields from currentState, readonly fields
  // from constructorArgs (matched by constructor param index, which excludes
  // initialized properties).
  // Build the constructor param index: position among non-initialized properties.
  const ctorParamNames = anf.properties
    .filter((p: { initialValue?: unknown }) => p.initialValue === undefined)
    .map((p: { name: string }) => p.name);
  for (const prop of anf.properties) {
    // A readonly property is part of the script, so on chain the state cannot
    // set it: its initial value or constructor arg wins.
    const fixed = strict?.realCrypto && prop.readonly
      && (prop.initialValue !== undefined || ctorParamNames.indexOf(prop.name) < constructorArgs.length);
    if (prop.name in currentState && !fixed) {
      env[prop.name] = currentState[prop.name];
    } else if (prop.initialValue !== undefined) {
      // F-0290: an integer is written as `"<n>n"`, as in `load_const` below.
      // Kept as a string it took the ByteString arm of a binary operator.
      const init: unknown = prop.initialValue;
      env[prop.name] = typeof init === 'string' && /^-?\d+n$/.test(init) ? BigInt(init.slice(0, -1)) : init;
    } else {
      const ctorIdx = ctorParamNames.indexOf(prop.name);
      if (ctorIdx >= 0 && ctorIdx < constructorArgs.length) {
        env[prop.name] = constructorArgs[ctorIdx];
      }
    }
  }

  // Load method params (skip implicit ones injected by the compiler)
  const implicitParams = new Set([
    '_changePKH', '_changeAmount', '_newAmount', 'txPreimage',
  ]);
  for (const param of method.params) {
    // F-024 (R14): `_newAmount` is what `continuationAmount()` reads and what
    // the injected `_newAmount >= extractAmount(txPreimage)` check compares,
    // so a caller that knows the continuation's satoshis binds it.
    // F-0227: on-chain mode takes the real preimage, as hex or bytes.
    const callerBound = param.name in args && (param.name === '_newAmount'
      || (param.name === 'txPreimage' && strict?.realCrypto !== undefined
        && (typeof args['txPreimage'] === 'string' || args['txPreimage'] instanceof Uint8Array)));
    if (implicitParams.has(param.name) && !callerBound) continue;
    if (param.name in args) {
      env[paramSlot(anf, param.name)] = args[param.name];
    } else {
      // N-360: a property-named public param the method reassigns is bound in
      // the ANF under its `<name>@local` slot; the caller's args (and the ABI)
      // use the source name.
      const source = renamedParamSource(param.name);
      if (source !== undefined && source in args) env[param.name] = args[source];
    }
  }
  const prologueAsserts = detectAutoInjectedPrologueAsserts(method.body);
  // F-0625: the prologue demands one sighash type of the preimage (binding 5 is
  // the constant), so that is what `extractSigHashType` answers. Not in on-chain
  // mode, which takes no mock preimage.
  const sigHashType = prologueAsserts.size > 0 && !strict?.realCrypto
    ? toBigInt((method.body[5]!.value as { value: unknown }).value)
    : undefined;
  if (
    sigHashType !== undefined ||
    ((continuation?.inputAmount !== undefined || continuation?.scriptCode !== undefined
      || continuation?.locktime !== undefined || continuation?.sequence !== undefined
      || continuation?.outpoint !== undefined || continuation?.version !== undefined)
    && method.params.some((p) => p.name === 'txPreimage'))
  ) {
    const mock: MockPreimageValue = {
      __runarMockPreimage: true,
      amount: continuation?.inputAmount,
      scriptCode: continuation?.scriptCode,
      locktime: continuation?.locktime,
      sequence: continuation?.sequence,
      outpoint: continuation?.outpoint,
      sigHashType,
      version: continuation?.version,
    };
    env['txPreimage'] = mock;
  }

  // Track state mutations, data outputs, and raw outputs.
  // `rawOutputs` holds entries from `add_raw_output` ANF kinds, which the
  // simulator does NOT introspect (the script is caller-supplied). They
  // are surfaced in the result envelope so an off-chain transaction
  // builder can splice them in at the correct index.
  const stateDelta: Record<string, unknown> = {};
  const dataOutputs: DataOutputEntry[] = [];
  const rawOutputs: RawOutputEntry[] = [];
  // Ordered state-class outputs (state continuation + raw) in source order.
  const outputs: OrderedOutputEntry[] = [];

  // F-164 (round 2): compute the mocked-prologue-assert set once per method,
  // for plain strict mode only (on-chain mode keeps enforcing both asserts
  // for real, unchanged).
  const scriptBytes: Record<string, number[]> = {};
  const strictWithPrologue: StrictCtx | null = !strict ? null : strict.realCrypto
    ? { ...strict, realCrypto: bindPreimage(strict.realCrypto, method, anf, env, constructorArgs, scriptBytes) }
    : { ...strict, mockedPrologueAsserts: prologueAsserts };

  // Walk bindings
  evalBindings(method.body, env, stateDelta, dataOutputs, rawOutputs, outputs, anf, strictWithPrologue, scriptBytes);

  return { state: { ...currentState, ...stateDelta }, dataOutputs, rawOutputs, outputs };
}

// ---------------------------------------------------------------------------
// Binding evaluation
// ---------------------------------------------------------------------------

/**
 * The `env` / `scriptBytes` key of parameter `name`. A property and a parameter
 * of one name are two values on chain, so the parameter gets a key of its own:
 * `load_param` and `load_prop` must not read each other's value.
 */
function paramSlot(anf: ANFProgram | undefined, name: string): string {
  return anf?.properties.some((p) => p.name === name) ? `${name}@param` : name;
}

function evalBindings(
  bindings: ANFBinding[],
  env: Record<string, unknown>,
  stateDelta: Record<string, unknown>,
  dataOutputs: DataOutputEntry[],
  rawOutputs: RawOutputEntry[],
  outputs: OrderedOutputEntry[],
  anf?: ANFProgram,
  strict: StrictCtx | null = null,
  // Per-binding raw stack bytes for byte-array-op results (& | ^ << >> ~). Keyed
  // by binding name; lets a chained op read the real (possibly non-minimal)
  // length of a prior op's result instead of re-minimizing its numeric value.
  // `env` stays pure (decoded values) so state serialization is unaffected.
  scriptBytes: Record<string, number[]> = {},
): void {
  for (const binding of bindings) {
    const val = evalValue(
      binding.value, env, stateDelta, dataOutputs, rawOutputs, outputs, anf, strict, binding.name, scriptBytes,
    );
    env[binding.name] = val;
    // A ByteString that an operation makes is not the argument whose name it takes.
    if (typeof val === 'string' && ['call', 'bin_op', 'unary_op'].includes(binding.value.kind)) delete scriptBytes[binding.name];
  }
}

function evalValue(
  value: ANFValue,
  env: Record<string, unknown>,
  stateDelta: Record<string, unknown>,
  dataOutputs: DataOutputEntry[],
  rawOutputs: RawOutputEntry[],
  outputs: OrderedOutputEntry[],
  anf?: ANFProgram,
  strict: StrictCtx | null = null,
  bindingName: string = '<anonymous>',
  scriptBytes: Record<string, number[]> = {},
): unknown {
  assertAnfShape(value, bindingName);
  switch (value.kind) {
    case 'load_param':
      // F-0004: a private helper's parameter slot holds the caller's stack
      // item, so its raw bytes (seeded under the param name by evalMethodCall)
      // follow the load. A public method's params have no entry: this clears.
      aliasScriptBytes(scriptBytes, paramSlot(anf, value.name), bindingName);
      return env[paramSlot(anf, value.name)];

    case 'load_prop':
      // F-0488: the property slot keeps the exact bytes `update_prop` left there.
      aliasScriptBytes(scriptBytes, value.name, bindingName);
      return env[value.name];

    case 'load_const': {
      const v = value.value;
      // Handle @ref: aliases (load_const with "@ref:targetName")
      if (typeof v === 'string' && v.startsWith('@ref:')) {
        const target = v.slice(5);
        aliasScriptBytes(scriptBytes, target, bindingName);
        return env[target];
      }
      // On-disk ANF spells every bigint as a `"<decimal>n"` STRING (see
      // `jsonWithBigInt` in runar-cli's compile command) — that is the artifact
      // every SDK loads with a bare `JSON.parse`. Decode it here so a const
      // operand is a `bigint`, not a `string`: the byte-op paths below gate on
      // `typeof !== 'string'`, so leaving it a string silently routes `<< >> &
      // | ^ ~` down the ByteString branch and the SDK builds a continuation the
      // deployed script disagrees with (NEW-008). Go / Rust / Zig already
      // decode this shape; this makes all seven agree with the script.
      //
      // Unambiguous: ANF ByteString literals are hex and `n` is not a hex
      // digit, so `^-?\d+n$` cannot be a bytestring.
      if (typeof v === 'string' && /^-?\d+n$/.test(v)) {
        return BigInt(v.slice(0, -1));
      }
      return v;
    }

    case 'bin_op': {
      // Numeric byte-array ops (& | ^ << >>) thread the operands' real stack
      // bytes so chained expressions match the deployed script (a shift/bitwise
      // result can be non-minimal; the next length-sensitive op must see that).
      // ByteString ops (result_type 'bytes' / string operands) fall through to
      // evalBinOp, which keeps the minimal-operand path for everything else.
      const isNumericByteOp =
        (value.op === '&' || value.op === '|' || value.op === '^' ||
          value.op === '<<' || value.op === '>>') &&
        value.result_type !== 'bytes' &&
        typeof env[value.left] !== 'string' &&
        typeof env[value.right] !== 'string';
      if (isNumericByteOp) {
        const ab = scriptBytes[value.left] ?? minimalScriptNumberBytes(toBigInt(env[value.left]));
        let rb: number[];
        if (value.op === '<<' || value.op === '>>') {
          // Shift count is read as a number on-chain — only `ab`'s length matters.
          rb = scriptNumberShiftBytes(value.op, ab, toBigInt(env[value.right]));
        } else {
          const bb = scriptBytes[value.right] ?? minimalScriptNumberBytes(toBigInt(env[value.right]));
          rb = scriptNumberBitwiseBytes(value.op as '&' | '|' | '^', ab, bb);
        }
        scriptBytes[bindingName] = rb;
        return decodeScriptNumber(Utils.toHex(rb));
      }
      // NUMERIC consumption: a node decodes with fRequireMinimal=true and
      // ABORTS on a non-minimal operand. Only the byte-array ops above may
      // take one. `&& !isNumericByteOp` is implicit — we only reach here when
      // the op is not one of them.
      assertMinimalNumericOperand(scriptBytes[value.left], env[value.left], value.op);
      assertMinimalNumericOperand(scriptBytes[value.right], env[value.right], value.op);
      return evalBinOp(
        value.op,
        env[value.left],
        env[value.right],
        value.result_type,
      );
    }

    case 'unary_op': {
      if (value.op === '~' && value.result_type !== 'bytes' && typeof env[value.operand] !== 'string') {
        const ab = scriptBytes[value.operand] ?? minimalScriptNumberBytes(toBigInt(env[value.operand]));
        const rb = scriptNumberInvertBytes(ab);
        scriptBytes[bindingName] = rb;
        return decodeScriptNumber(Utils.toHex(rb));
      }
      assertMinimalNumericOperand(scriptBytes[value.operand], env[value.operand], value.op);
      return evalUnaryOp(value.op, env[value.operand], value.result_type);
    }

    case 'call': {
      // Strict mode: a `call(assert, x)` lowering path must enforce the
      // predicate the same way the dedicated `assert` ANF node does.
      if (strict && value.func === 'assert') {
        const arg = env[value.args[0] ?? ''];
        if (!isTruthy(arg)) {
          throw new AssertionFailureError(strict.methodName, bindingName);
        }
        return undefined;
      }
      // X-0044: `verifyRabinSig` reads each operand's STACK BYTES (the script
      // appends 0x00 and applies OP_BIN2NUM, F-144), so it takes the threaded
      // bytes and is exempt from the minimal-operand gate below: OP_CAT does
      // not require a minimal encoding.
      if (value.func === 'verifyRabinSig') {
        return verifyRabinSigFn(value.args.map((a) => rabinOperandBytes(env[a], scriptBytes[a])));
      }
      if (value.func === 'extractSigHashType' && strict && !strict.realCrypto) {
        const preimage = env[value.args[0] ?? ''];
        if (!isMockPreimage(preimage) || preimage.sigHashType === undefined) {
          throw new Error(
            'extractSigHashType: the ANF interpreter cannot tell the sighash type of this preimage off chain',
          );
        }
      }
      // D12 BM-F6: a builtin's numeric operands are consumed by numeric
      // opcodes on chain, which abort on a non-minimal encoding (`1n >> 1n`
      // leaves [0x00]) exactly as bin_op/unary_op operands do. The exceptions
      // are the VALUE operand of num2bin/int2str (OP_NUM2BIN re-encodes it)
      // and of pack (#320: OP_BIN2NUM normalises it); neither needs it minimal.
      value.args.forEach((a, i) => {
        if (i === 0 && (value.func === 'num2bin' || value.func === 'int2str' || value.func === 'pack')) return;
        assertMinimalNumericOperand(scriptBytes[a], env[a], value.func);
      });
      if (value.func === 'checkPreimage' && strict?.realCrypto) {
        return checkBoundPreimage(
          env[value.args[0] ?? ''], (value.args[0] ?? '') in scriptBytes, strict.realCrypto, strict.methodName, bindingName,
        );
      }
      if (strict?.realCrypto && (value.func === 'checkSig' || value.func === 'checkMultiSig')) {
        checkSignatureDigest(env[value.args[0] ?? ''], strict.realCrypto, strict.methodName, bindingName);
      }
      return evalCall(
        value.func,
        value.args.map((a) => env[a]),
        strict?.realCrypto,
      );
    }

    case 'method_call':
      return evalMethodCall(
        env,
        value.method,
        value.args.map((a: string) => env[a]),
        stateDelta,
        dataOutputs,
        rawOutputs,
        outputs,
        anf,
        strict,
        value.args,
        bindingName,
        scriptBytes,
      );

    case 'if': {
      const cond = env[value.cond];
      const branch = isTruthy(cond) ? value.then : value.else;
      // Create a child env for the branch
      const childEnv = { ...env };
      evalBindings(branch, childEnv, stateDelta, dataOutputs, rawOutputs, outputs, anf, strict, scriptBytes);
      // Copy any new bindings back (the last binding is typically the branch result)
      Object.assign(env, childEnv);
      // Return the last binding's value from the branch
      if (branch.length > 0) {
        const lastName = branch[branch.length - 1]!.name;
        aliasScriptBytes(scriptBytes, lastName, bindingName);
        return childEnv[lastName];
      }
      return undefined;
    }

    case 'loop': {
      const { body, iterVar } = value;
      // Iteration `i` binds `iterVar = start + i*step` (issue #121). Older ANF
      // payloads without start/step describe zero-start counting-up loops.
      // The artifact is JSON on the wire: the TS/Ruby compilers write these
      // as "Nn" strings, the canonical ANF and Go as JSON numbers (F-0079).
      const raw = value as { start?: unknown; step?: unknown; count?: unknown };
      const start = loopInt('start', raw.start, 0n);
      const step = loopInt('step', raw.step, 1n);
      const countBig = loopInt('count', raw.count, undefined);
      if (countBig < 0n || countBig > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new Error(`ANF interpreter: loop count ${countBig} is out of range`);
      }
      const count = Number(countBig);
      let lastVal: unknown;
      for (let i = 0; i < count; i++) {
        env[iterVar] = start + BigInt(i) * step;
        const loopEnv = { ...env };
        evalBindings(body, loopEnv, stateDelta, dataOutputs, rawOutputs, outputs, anf, strict, scriptBytes);
        // Copy loop bindings back
        Object.assign(env, loopEnv);
        if (body.length > 0) {
          const lastName = body[body.length - 1]!.name;
          aliasScriptBytes(scriptBytes, lastName, bindingName);
          lastVal = loopEnv[lastName];
        }
      }
      return lastVal;
    }

    case 'assert': {
      if (strict) {
        // Marker-based skip: the auto-injected stateful-continuation
        // `assert(hash256(_) === extractOutputHash(_))` carries
        // `isAutoInjectedStateCheck: true` (set in
        // `packages/runar-compiler/src/passes/04-anf-lower.ts`). The
        // on-chain VM is authoritative for that check; off-chain we
        // have no realistic continuation hash. Developer-written
        // covenant asserts with the identical IR shape carry no
        // marker and ARE enforced (see BUG-002).
        if ((value as { isAutoInjectedStateCheck?: boolean }).isAutoInjectedStateCheck === true) {
          // F-0227: on-chain mode must not skip a check it cannot make.
          if (strict.realCrypto) {
            throw new OnChainUnverifiableError(
              strict.methodName, bindingName,
              'the continuation outputs cannot be rebuilt off-chain, so their hash cannot be ' +
                'checked against the preimage hashOutputs',
            );
          }
          return undefined;
        }
        // F-164 (round 2): the auto-injected prologue's checkPreimage assert
        // and sighash-type assert (detected structurally — see
        // detectAutoInjectedPrologueAsserts) are mocked in plain strict
        // mode, matching PROTOCOL.md's documented "crypto built-ins still
        // mock-return true" contract. Never set for executeOnChainAuthoritative
        // (runMethod only populates mockedPrologueAsserts when realCrypto is
        // absent), so on-chain mode keeps enforcing both for real.
        if (strict.mockedPrologueAsserts?.has(value)) {
          return undefined;
        }
        const predicate = env[value.value];
        if (!isTruthy(predicate)) {
          throw new AssertionFailureError(strict.methodName, bindingName);
        }
      }
      // Lenient: skip asserts (the on-chain script handles enforcement)
      return undefined;
    }

    case 'update_prop': {
      const newVal = env[value.value];
      env[value.name] = newVal;
      stateDelta[value.name] = newVal;
      // F-0488: the script renames the value's slot to the property; no
      // re-encoding happens until the state is serialized at the end.
      aliasScriptBytes(scriptBytes, value.value, value.name);
      return undefined;
    }

    case 'add_output': {
      // Extract implicit state changes from stateValues array.
      // stateValues[i] maps to the i-th mutable property (declaration order).
      //
      // `env` is deliberately NOT written: on-chain an `addOutput` only
      // serializes its stateValues into ITS OWN output script; it does not
      // update the property the later bindings `load_prop` (only `update_prop`
      // does). Writing `env` here made a second `addOutput(.., this.count +
      // 100n)` read the FIRST output's value and build a continuation the
      // covenant rejects (#197). `stateDelta` keeps the last write, which is
      // the post-call state of the single-continuation path.
      const entryState: Record<string, unknown> = {};
      if (anf) {
        for (const prop of anf.properties) {
          if (!prop.readonly && prop.name in env) entryState[prop.name] = env[prop.name];
        }
      }
      if (anf && value.stateValues && value.stateValues.length > 0) {
        const mutableProps = anf.properties.filter((p) => !p.readonly);
        for (let i = 0; i < value.stateValues.length && i < mutableProps.length; i++) {
          const propName = mutableProps[i]!.name;
          const ref = value.stateValues[i]!;
          const newVal = env[ref];
          entryState[propName] = newVal;
          stateDelta[propName] = newVal;
        }
      }
      // Record the state continuation output in source order (finding G1): a
      // method may interleave raw outputs around it, and the on-chain covenant
      // folds them into hashOutputs in exactly this order. `entryState` is the
      // state THIS output's script carries (#197).
      outputs.push({ kind: 'state', satoshis: toBigInt(env[value.satoshis]), state: entryState });
      return undefined;
    }

    case 'add_data_output': {
      // Resolve the two arg refs from env and record the data output.
      const sats = toBigInt(env[value.satoshis]);
      const script = outputScript(env[value.scriptBytes], 'add_data_output', bindingName);
      dataOutputs.push({
        satoshis: sats,
        script,
      });
      return undefined;
    }

    case 'add_raw_output': {
      // `addRawOutput(satoshis, scriptBytes)`. The simulator does not
      // introspect the script bytes (they're caller-supplied raw locking
      // script); it simply forwards them in the result envelope so an
      // off-chain transaction builder can emit the output at the correct
      // index. Crypto built-ins remain mocked even in strict mode.
      const sats = toBigInt(env[value.satoshis]);
      const script = outputScript(env[value.scriptBytes], 'add_raw_output', bindingName);
      rawOutputs.push({
        satoshis: sats,
        script,
      });
      // Also record in the ordered state-class output list so a transaction
      // builder can emit it at the correct source-order index (finding G1).
      outputs.push({
        kind: 'raw',
        satoshis: sats,
        script,
      });
      return undefined;
    }

    // F-164: the auto-injected stateful-method prologue
    // (`emitStatefulPrologue` in stateful-scaffold.ts) emits
    // `check_preimage` immediately followed by an UN-marked `assert` on
    // its result — unlike the exit-time continuation-hash assert, this one
    // carries no `isAutoInjectedStateCheck` flag, so strict mode enforces
    // it. PROTOCOL.md and this module's own doc comments promise that
    // `checkPreimage` (along with `checkSig` / `checkMultiSig`) still
    // mock-returns `true` in strict mode and only performs real
    // verification in `executeOnChainAuthoritative` — mirror the mock/real
    // split `evalCall`'s `checkPreimage` builtin case already uses below,
    // instead of unconditionally returning `undefined` (which `isTruthy`
    // treats as false and trips the un-marked assert on every stateful
    // method).
    case 'check_preimage': {
      if (!strict?.realCrypto) return true;
      return checkBoundPreimage(
        env[value.preimage], value.preimage in scriptBytes, strict.realCrypto, strict.methodName, bindingName,
        value.sighashFlag, value.bindingVariant,
      );
    }

    // On-chain-only operations — skip in simulation. These ANF kinds are
    // markers consumed by the codegen, not by the off-chain interpreter.
    // `bindPreimage` has compared the state in the preimage with `currentState`.
    case 'deserialize_state':
    case 'get_state_script':
      return undefined;

    // N-259: the element values, in order. Its only consumer is
    // `checkMultiSig`, which lenient mode mocks to true and on-chain mode
    // verifies over these lists; returning `undefined` here made on-chain
    // `checkMultiSig` answer false for every input, a valid multisig included.
    case 'array_literal':
      return value.elements.map(e => env[e]);

    // F-145: an opaque asm span. With out_arity 0 it produces no value
    // (a check, like a lenient-mode assert); with out_arity >= 1 its result
    // cannot be computed off-chain, so it falls through to the refusal.
    case 'raw_script':
      if (strict?.realCrypto) {
        throw new OnChainUnverifiableError(strict.methodName, bindingName, 'an asm() span of the method cannot be checked off-chain');
      }
      if (value.out_arity === 0) return undefined;
      throw new Error(
        `ANF interpreter does not model the ANF binding kind 'raw_script' (binding '${bindingName}', ` +
          `out_arity ${value.out_arity}). Its result cannot be computed off-chain.`,
      );

    default:
      // F-145: FAIL CLOSED. Returning `undefined` here let an ANF kind this
      // interpreter does not model (including opaque `raw_script` spans)
      // flow silently into state, so the `try/catch` guard in `contract.ts`
      // could never fire and the call built a continuation the covenant
      // rejects.
      throw new Error(
        `ANF interpreter does not model the ANF binding kind '${(value as { kind: string }).kind}' ` +
          `(binding '${bindingName}'). Its result cannot be computed off-chain.`,
      );
  }
}

// ---------------------------------------------------------------------------
// F-0161: malformed ANF fails closed
// ---------------------------------------------------------------------------

/**
 * The fields each ANF kind's arm in `evalValue` READS, and their wire shape.
 * A missing or mistyped one used to be defaulted (`env[undefined]` computed as
 * 0n, a missing body iterated nothing) into a state or output the deployed
 * script never produces. Optional fields (`result_type`, `stateValues`, loop
 * `start`/`step`, which `loopInt` decodes) are not listed. Kinds absent here
 * read no field, or are refused by `evalValue`'s own `default` arm.
 */
const ANF_REQUIRED_FIELDS: Record<string, ReadonlyArray<readonly [string, 'string' | 'array']>> = {
  load_param: [['name', 'string']],
  load_prop: [['name', 'string']],
  bin_op: [['op', 'string'], ['left', 'string'], ['right', 'string']],
  unary_op: [['op', 'string'], ['operand', 'string']],
  call: [['func', 'string'], ['args', 'array']],
  method_call: [['method', 'string'], ['args', 'array']],
  if: [['cond', 'string'], ['then', 'array'], ['else', 'array']],
  loop: [['iterVar', 'string'], ['body', 'array']],
  update_prop: [['name', 'string'], ['value', 'string']],
  add_output: [['satoshis', 'string']],
  add_data_output: [['satoshis', 'string'], ['scriptBytes', 'string']],
  add_raw_output: [['satoshis', 'string'], ['scriptBytes', 'string']],
  array_literal: [['elements', 'array']],
};

function assertAnfShape(value: ANFValue, bindingName: string): void {
  const fields = ANF_REQUIRED_FIELDS[(value as { kind: string }).kind];
  if (!fields) return;
  const v = value as unknown as Record<string, unknown>;
  for (const [field, shape] of fields) {
    const ok = shape === 'array' ? Array.isArray(v[field]) : typeof v[field] === 'string';
    if (!ok) {
      throw new Error(
        `ANF interpreter: binding '${bindingName}' of kind '${value.kind}' has a malformed ` +
          `'${field}' field (expected ${shape === 'array' ? 'an array' : 'a string'}, got ` +
          `${JSON.stringify(v[field]) ?? String(v[field])}). Refusing rather than defaulting it.`,
      );
    }
  }
}

/** F-0161: an output's script must be a ByteString; it used to default to ''. */
function outputScript(script: unknown, kind: string, bindingName: string): string {
  if (typeof script === 'string') return script;
  throw new Error(
    `ANF interpreter: ${kind} (binding '${bindingName}') script is not a ByteString ` +
      `(got ${typeof script}). Refusing rather than recording an empty script.`,
  );
}

// ---------------------------------------------------------------------------
// Script-number bitwise / shift semantics (byte-array ops, NOT numeric)
// ---------------------------------------------------------------------------
//
// OP_AND/OP_OR/OP_XOR/OP_INVERT/OP_LSHIFT/OP_RSHIFT operate on the RAW BYTES
// of the operands' minimal script-number encoding, not on their numeric
// value (spec/opcodes.md). AND/OR/XOR require equal-length operands and
// fail otherwise; shifts treat the byte array as a big-endian bit string
// and preserve its length. This reproduces EXACTLY what
// packages/runar-testing/src/vm/utils.ts's
// scriptNumberBitwise/scriptNumberInvert/scriptNumberShift do, so the SDK's
// off-chain state derivation agrees with the deployed script byte-for-byte.
// runar-sdk does not depend on runar-testing, so this is a local port using
// this package's own script-number decoder (`decodeScriptNumber` from
// ./script-utils.js). Note: `encodeScriptNumber` in ./contract.js is NOT
// reusable here — it returns the full *script push* encoding (with
// OP_0/OP_1..OP_16/OP_1NEGATE shortcuts), not the raw minimal bytes the
// bitwise/shift opcodes operate on, so `minimalScriptNumberBytes` below
// re-derives just the raw-byte core of that algorithm.

/** Minimal sign-magnitude bytes of a script-number-valued bigint
 *  (little-endian, no push-opcode wrapping). */
/**
 * Mirror the on-chain minimal-encoding rule for a NUMERIC operand.
 *
 * Only values produced by the byte-array ops carry threaded `scriptBytes`, and
 * only those can be non-minimal (`1 >> 1` is `[0x00]`, whose minimal encoding
 * is EMPTY). Everything else is minimal by construction, so this is a no-op.
 *
 * Without it this interpreter re-minimises such a value and reports a spend
 * valid that the deployed covenant aborts on — and since
 * `RunarContract.prepareCall` uses this interpreter to compute the
 * continuation state, it would build a broadcast against a state no node
 * accepts.
 */
function assertMinimalNumericOperand(
  bytes: number[] | undefined,
  value: unknown,
  op: string,
): void {
  if (bytes === undefined || typeof value !== 'bigint') return;
  const minimal = minimalScriptNumberBytes(value);
  if (bytes.length === minimal.length && bytes.every((b, i) => b === minimal[i])) return;
  throw new Error(
    `non-minimally encoded script number consumed by '${op}': stack bytes [` +
      bytes.map((b) => b.toString(16).padStart(2, '0')).join(' ') +
      `] decode to ${value}, whose minimal encoding is [` +
      minimal.map((b) => b.toString(16).padStart(2, '0')).join(' ') +
      `]. A node aborts here.`,
  );
}

function minimalScriptNumberBytes(n: bigint): number[] {
  if (n === 0n) return [];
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
  return bytes;
}

// The *Bytes helpers operate on RAW stack bytes (the exact byte array a value
// would occupy on the deployed script's stack), NOT a value's minimal encoding.
// This matters for CHAINED expressions: a shift/bitwise RESULT can be a
// non-minimal byte array (e.g. `2 << 8` leaves a 1-byte 0x00), and feeding it to
// a length-sensitive `& | ^`/shift must see that real length to agree with the
// deployed script. The interpreter threads these bytes via a per-binding side
// map (see `evalBindings`); values from other sources are minimal on-chain.

/**
 * Carry a binding's raw stack bytes across an ALIAS — a binding whose value IS
 * another binding's slot: the `load_const "@ref:<name>"` every local rebind
 * lowers to, an `if` adopting its taken arm's last value, a `loop` adopting its
 * body's. Without this, a chained length-sensitive op re-minimises the aliased
 * value and disagrees with the deployed script (NEW-006: `(4n ^ 4n)` is a
 * 1-byte `0x00` on the stack but `[]` when re-minimised from `0n`).
 *
 * The same holds for `update_prop` and `load_prop` (F-0488): `05-stack-lower.ts`
 * renames or copies the stack slot in every one of these cases and never emits
 * an `OP_BIN2NUM`.
 *
 * CLEARS when the source has no entry: the alias target is a freshly pushed,
 * minimal value, so a stale entry left by an earlier binding of the SAME name
 * (`let m0 = 4n ^ 4n; m0 = 300n;`) would otherwise be read as this slot's width.
 */
function aliasScriptBytes(
  scriptBytes: Record<string, number[]>,
  from: string,
  to: string,
): void {
  const bytes = scriptBytes[from];
  if (bytes !== undefined) {
    scriptBytes[to] = bytes;
  } else {
    delete scriptBytes[to];
  }
}

/** Copy (or clear) the raw stack bytes of every property across a helper-call boundary. */
function copyPropertyScriptBytes(
  anf: ANFProgram,
  from: Record<string, number[]>,
  to: Record<string, number[]>,
): void {
  for (const { name } of anf.properties) {
    const bytes = from[name];
    if (bytes !== undefined) to[name] = bytes;
    else delete to[name];
  }
}

/** OP_AND/OP_OR/OP_XOR on raw stack bytes. Throws on length mismatch. */
function scriptNumberBitwiseBytes(op: '&' | '|' | '^', av: number[], bv: number[]): number[] {
  if (av.length !== bv.length) {
    const name = op === '&' ? 'OP_AND' : op === '|' ? 'OP_OR' : 'OP_XOR';
    throw new Error(`${name}: operands must be same length`);
  }
  const result: number[] = new Array(av.length);
  for (let i = 0; i < av.length; i++) {
    const x = av[i]!;
    const y = bv[i]!;
    result[i] = op === '&' ? x & y : op === '|' ? x | y : x ^ y;
  }
  return result;
}

/** OP_INVERT: flip every bit of the operand's raw stack bytes (length-preserving). */
function scriptNumberInvertBytes(av: number[]): number[] {
  return av.map((b) => ~b & 0xff);
}

/** OP_LSHIFT/OP_RSHIFT on raw stack bytes as a big-endian bit string, preserving
 *  byte length. `shift` is the numeric shift count (read as a number on-chain,
 *  so only `val`'s bytes are length-significant). Negative shifts fail. */
function scriptNumberShiftBytes(op: '<<' | '>>', val: number[], shift: bigint): number[] {
  if (shift < 0n) {
    throw new Error(op === '<<' ? 'OP_LSHIFT: negative shift' : 'OP_RSHIFT: negative shift');
  }
  const n = Number(shift);
  if (val.length === 0 || n === 0) return val.slice();
  let num = 0n;
  for (let i = 0; i < val.length; i++) num = (num << 8n) | BigInt(val[i]!);
  if (op === '<<') {
    const bitLen = BigInt(val.length * 8);
    num = (num << BigInt(n)) & ((1n << bitLen) - 1n);
  } else {
    num >>= BigInt(n);
  }
  const result: number[] = new Array(val.length);
  for (let i = val.length - 1; i >= 0; i--) {
    result[i] = Number(num & 0xffn);
    num >>= 8n;
  }
  return result;
}

// bigint -> bigint wrappers (minimal operands) — used by the single-op
// truth-table tests. The interpreter uses the *Bytes helpers directly so it can
// thread non-minimal chained intermediates via the side map.
function scriptNumberBitwise(op: '&' | '|' | '^', a: bigint, b: bigint): bigint {
  return decodeScriptNumber(Utils.toHex(scriptNumberBitwiseBytes(op, minimalScriptNumberBytes(a), minimalScriptNumberBytes(b))));
}

function scriptNumberInvert(a: bigint): bigint {
  return decodeScriptNumber(Utils.toHex(scriptNumberInvertBytes(minimalScriptNumberBytes(a))));
}

function scriptNumberShift(op: '<<' | '>>', a: bigint, shift: bigint): bigint {
  return decodeScriptNumber(Utils.toHex(scriptNumberShiftBytes(op, minimalScriptNumberBytes(a), shift)));
}

// ---------------------------------------------------------------------------
// Binary operations
// ---------------------------------------------------------------------------

function evalBinOp(
  op: string,
  left: unknown,
  right: unknown,
  resultType?: string,
): unknown {
  if (resultType === 'bytes' || (typeof left === 'string' && typeof right === 'string')) {
    return evalBytesBinOp(op, String(left ?? ''), String(right ?? ''));
  }

  const l = toBigInt(left);
  const r = toBigInt(right);

  switch (op) {
    case '+': return l + r;
    case '-': return l - r;
    case '*': return l * r;
    // F-145: OP_DIV / OP_MOD abort the script on a zero divisor, so there is
    // no post-state to compute. Returning 0n here serialised a state the
    // deployed script can never produce.
    case '/':
      if (r === 0n) throw new Error('OP_DIV: division by zero (the script aborts here)');
      return l / r;
    case '%':
      if (r === 0n) throw new Error('OP_MOD: modulo by zero (the script aborts here)');
      return l % r;
    case '==': case '===': return l === r;
    case '!=': case '!==': return l !== r;
    case '<': return l < r;
    case '<=': return l <= r;
    case '>': return l > r;
    case '>=': return l >= r;
    case '&&': return isTruthy(left) && isTruthy(right);
    case '||': return isTruthy(left) || isTruthy(right);
    case '&': return scriptNumberBitwise('&', l, r);
    case '|': return scriptNumberBitwise('|', l, r);
    case '^': return scriptNumberBitwise('^', l, r);
    case '<<': return scriptNumberShift('<<', l, r);
    case '>>': return scriptNumberShift('>>', l, r);
    default:
      // F-145: fail closed instead of inventing 0n.
      throw new Error(`ANF interpreter does not model the binary operator '${op}' on numeric operands`);
  }
}

function evalBytesBinOp(op: string, left: string, right: string): unknown {
  switch (op) {
    case '+':  // cat
      return left + right;
    // F-0626: OP_EQUAL compares bytes, so hex case must not matter.
    case '==': case '===':
      return left.toLowerCase() === right.toLowerCase();
    case '!=': case '!==':
      return left.toLowerCase() !== right.toLowerCase();
    default:
      // F-145: fail closed instead of inventing ''.
      throw new Error(`ANF interpreter does not model the binary operator '${op}' on ByteString operands`);
  }
}

// ---------------------------------------------------------------------------
// Unary operations
// ---------------------------------------------------------------------------

function evalUnaryOp(op: string, operand: unknown, resultType?: string): unknown {
  if (resultType === 'bytes') {
    // Bitwise NOT on bytes
    if (op === '~') {
      const hex = String(operand ?? '');
      const bytes = Utils.toArray(hex, 'hex');
      for (let i = 0; i < bytes.length; i++) bytes[i] = ~bytes[i]! & 0xff;
      return Utils.toHex(bytes);
    }
    // F-145: fail closed instead of passing the operand through unchanged.
    throw new Error(`ANF interpreter does not model the unary operator '${op}' on ByteString operands`);
  }

  const val = toBigInt(operand);
  switch (op) {
    case '-': return -val;
    case '!': return !isTruthy(operand);
    case '~': return scriptNumberInvert(val);
    default:
      // F-145: fail closed instead of passing the operand through unchanged.
      throw new Error(`ANF interpreter does not model the unary operator '${op}' on numeric operands`);
  }
}

// ---------------------------------------------------------------------------
// Built-in function calls
// ---------------------------------------------------------------------------

function evalCall(
  func: string,
  args: unknown[],
  realCrypto?: RealCrypto,
): unknown {
  // F-0227: on-chain mode reads every field from the preimage, never a mock.
  if (realCrypto && Object.hasOwn(PREIMAGE_FIELDS, func)) return extractFromPreimage(func, args[0]);
  switch (func) {
    // Crypto — mocked unless real-crypto context is present.
    case 'checkSig': {
      if (!realCrypto) return true;
      // N-197: OP_CHECKSIG ABORTS on a malformed signature or public-key
      // encoding; it does not push false. Answering false let
      // `checkSig(a, A) || checkSig(b, B)` take the other arm and accept a
      // spend the chain aborts on.
      const encodingError = checkSigEncodingError(args[0], args[1]);
      if (encodingError !== null) {
        throw new Error(
          `checkSig: ${encodingError} — OP_CHECKSIG aborts the script on a malformed ` +
            'signature or public key encoding, it does not push false',
        );
      }
      const ok = verifyEcdsa(args[0], args[1], realCrypto.sighash);
      // N-198: NULLFAIL (BIP146). On a node, a NON-EMPTY signature that does
      // not verify aborts the script; only an empty one pushes false. So the
      // arm of `checkSig(a, A) || checkSig(b, B)` that must fail takes an
      // empty signature (EMPTY_SIG, issue #106). `Spend` has no NULLFAIL.
      if (!ok && (toByteArray(args[0])?.length ?? 0) > 0) {
        throw new Error(
          'checkSig: the signature is non-empty and does not verify (NULLFAIL) — ' +
            'OP_CHECKSIG aborts the script under NULLFAIL (BIP146) rather than push false; ' +
            'the arm that must fail takes an empty signature (EMPTY_SIG)',
        );
      }
      return ok;
    }
    case 'checkMultiSig': {
      if (!realCrypto) return true;
      return verifyMultiSig(args[0], args[1], realCrypto.sighash);
    }
    case 'checkPreimage':
      return true; // on-chain mode answers it in `evalValue`

    // Crypto — real hashes
    case 'sha256': return hashFn('sha256', args[0]);
    case 'hash256': return hashFn('hash256', args[0]);
    case 'hash160': return hashFn('hash160', args[0]);
    case 'ripemd160': return hashFn('ripemd160', args[0]);
    // D11: the compiled script's partial-SHA-256 finalize, refusing exactly
    // what it refuses (F-114 state size, F-142 remaining length, GK-BUG-013
    // msgBitLen domain) with the diagnostics every tier shares.
    case 'sha256Finalize': return sha256FinalizeFn(args[0], args[1], args[2]);
    // D16: one SHA-256 block compression, refusing what the compiled script
    // refuses (F-114: a state that is not 32 bytes or a block that is not 64)
    // with the diagnostics every tier shares.
    case 'sha256Compress': return sha256CompressFn(args[0], args[1]);

    // Assert — skip (on-chain handles it)
    case 'assert': return undefined;

    // Byte operations
    case 'num2bin': {
      const n = toBigInt(args[0]);
      const len = Number(toBigInt(args[1]));
      return num2binHex(n, len);
    }
    case 'pack': return packHex(toBigInt(args[0]));
    case 'unpack': // same opcode, OP_BIN2NUM
    case 'bin2num': {
      return bin2numBigInt(String(args[0] ?? ''));
    }
    case 'cat': {
      return String(args[0] ?? '') + String(args[1] ?? '');
    }
    // R67: `substr` compiles to `<data> <start> OP_SPLIT OP_NIP <length>
    // OP_SPLIT OP_DROP` — TWO chained OP_SPLITs, the second against the
    // REMAINDER `size(data) - start`. It ABORTS whenever `start` is outside
    // [0, size(data)] or `length` is outside [0, size(data) - start], which
    // collapses to: start<0, length<0, or start+length>size(data) (see the
    // native fix for the full derivation and the oracle vectors in
    // n171-split-substr-builtins-onchain.json). This used to clamp via
    // `.slice()`; `extractScriptCode` now supplies a realistic scriptCode
    // (R67) so the one caller that fed this an empty placeholder
    // (FungibleToken.merge) no longer hits the abort path either.
    case 'substr': {
      const hex = String(args[0] ?? '');
      const start = toBigInt(args[1]);
      const len = toBigInt(args[2]);
      const s = Number(start) * 2;
      const l = Number(len) * 2;
      if (start < 0n || len < 0n || s + l > hex.length) {
        throw new Error(
          `substr: start ${start}, length ${len} is outside a ${hex.length / 2}-byte value — ` +
            'OP_SPLIT aborts on a position below zero or past the end of the element, it does not clamp',
        );
      }
      return hex.slice(s, s + l);
    }
    // F-1420: `data[i]` on a ByteString, the unsigned value of one byte. The
    // script fails when there is no byte at `i`; it does not wrap or clamp.
    case '__array_access': {
      const hex = String(args[0] ?? '');
      const index = toBigInt(args[1]);
      const size = hex.length / 2;
      if (index < 0n || index >= BigInt(size)) {
        throw new Error(`index ${index} is outside a ByteString of ${size} bytes`);
      }
      const at = Number(index) * 2;
      return BigInt(parseInt(hex.slice(at, at + 2), 16));
    }
    case 'reverseBytes': {
      const hex = String(args[0] ?? '');
      // D12: the compiled script reverses at most 520 bytes (REVERSE_MAX_BYTES
      // in 05-stack-lower) and drops the rest, so a full reverse here would
      // derive a value the covenant never computes. Refuse instead.
      if (hex.length / 2 > 520) {
        throw new Error(
          `reverseBytes: input of ${hex.length / 2} bytes exceeds the 520-byte limit the compiled script reverses`,
        );
      }
      const pairs: string[] = [];
      for (let i = 0; i < hex.length; i += 2) pairs.push(hex.slice(i, i + 2));
      return pairs.reverse().join('');
    }
    case 'len': {
      const hex = String(args[0] ?? '');
      return BigInt(hex.length / 2);
    }
    // F-274: `left`/`right` compile to an OP_SPLIT-based script that ABORTS
    // whenever the computed split position is outside [0, size(data)] —
    // `left` splits at `length` directly, `right` splits at
    // `size(data) - length` (05-stack-lower.ts: BUILTIN_OPCODES.left,
    // lowerRight). A negative or past-the-end `length` must throw, never
    // return a clamped value.
    case 'left': {
      const data = String(args[0] ?? '');
      const length = toBigInt(args[1]);
      const n = Number(length) * 2;
      if (length < 0n || n > data.length) {
        throw new Error(
          `left: length ${length} is outside a ${data.length / 2}-byte value — OP_SPLIT aborts on ` +
            'a position below zero or past the end of the element, it does not clamp',
        );
      }
      return data.slice(0, n);
    }
    case 'right': {
      const data = String(args[0] ?? '');
      const length = toBigInt(args[1]);
      const n = Number(length) * 2;
      if (length < 0n || n > data.length) {
        throw new Error(
          `right: length ${length} is outside a ${data.length / 2}-byte value — OP_SPLIT aborts on ` +
            'a position below zero or past the end of the element, it does not clamp',
        );
      }
      return data.slice(data.length - n);
    }
    // N-171 (sibling of F-274): `split` is a bare OP_SPLIT and binds the
    // RIGHT half. It ABORTS whenever `index` is outside [0, size(data)].
    // Unmodelled before this (fell through to the `default` refusal below),
    // the same bug shape F-274 fixed for `left`/`right`.
    case 'split': {
      const data = String(args[0] ?? '');
      const index = toBigInt(args[1]);
      const n = Number(index) * 2;
      if (index < 0n || n > data.length) {
        throw new Error(
          `split: index ${index} is outside a ${data.length / 2}-byte value — OP_SPLIT aborts on ` +
            'a position below zero or past the end of the element, it does not clamp',
        );
      }
      return data.slice(n);
    }

    // Math builtins
    case 'abs': return toBigInt(args[0]) < 0n ? -toBigInt(args[0]) : toBigInt(args[0]);
    case 'min': return toBigInt(args[0]) < toBigInt(args[1]) ? toBigInt(args[0]) : toBigInt(args[1]);
    case 'max': return toBigInt(args[0]) > toBigInt(args[1]) ? toBigInt(args[0]) : toBigInt(args[1]);
    case 'within': {
      const x = toBigInt(args[0]);
      return x >= toBigInt(args[1]) && x < toBigInt(args[2]);
    }
    // The division-shaped builtins and pow/sqrt ABORT where the compiled
    // script aborts (zero divisor in OP_DIV/OP_MOD, the pow exponent guard,
    // the sqrt domain guards) instead of inventing a value, like the other
    // opcode-abort paths in this module (F-134).
    case 'safediv': {
      const d = toBigInt(args[1]);
      if (d === 0n) throw new Error('safediv: division by zero');
      return toBigInt(args[0]) / d;
    }
    case 'safemod': {
      const d = toBigInt(args[1]);
      if (d === 0n) throw new Error('safemod: modulo by zero');
      return toBigInt(args[0]) % d;
    }
    case 'clamp': {
      const v = toBigInt(args[0]);
      const lo = toBigInt(args[1]);
      const hi = toBigInt(args[2]);
      // The script is `OP_MAX` then `OP_MIN`: min(max(v, lo), hi) (N-030).
      const m = v > lo ? v : lo;
      return m < hi ? m : hi;
    }
    case 'sign': {
      const v = toBigInt(args[0]);
      return v > 0n ? 1n : v < 0n ? -1n : 0n;
    }
    case 'pow': {
      const base = toBigInt(args[0]);
      const exp = toBigInt(args[1]);
      if (exp < 0n) throw new Error('pow: negative exponent');
      if (exp > 32n) throw new Error('pow: exponent outside the supported domain (exp > 32)');
      let result = 1n;
      for (let i = 0n; i < exp; i++) result *= base;
      return result;
    }
    case 'sqrt': {
      const v = toBigInt(args[0]);
      if (v < 0n) throw new Error('sqrt: negative input');
      if (v >= 1n << 495n) throw new Error('sqrt: input outside the supported domain (n >= 2^495)');
      if (v === 0n) return 0n;
      let x = v;
      let y = (x + 1n) / 2n;
      while (y < x) { x = y; y = (x + v / x) / 2n; }
      return x;
    }
    case 'gcd': {
      let a = toBigInt(args[0]);
      let b = toBigInt(args[1]);
      if (a < 0n) a = -a;
      if (b < 0n) b = -b;
      // The script unrolls exactly 256 Euclid steps and aborts when they do
      // not reach a zero remainder (N-030, F-0049).
      for (let i = 0; i < 256 && b !== 0n; i++) { const t = b; b = a % b; a = t; }
      if (b !== 0n) throw new Error('gcd: operands need more than 256 Euclid rounds');
      return a;
    }
    case 'divmod': {
      const a = toBigInt(args[0]);
      const b = toBigInt(args[1]);
      if (b === 0n) throw new Error('divmod: division by zero');
      // Returns quotient; in ANF the second result is in a separate binding
      return a / b;
    }
    case 'log2': {
      const v = toBigInt(args[0]);
      // The script is exact for every n > 0 and aborts for n <= 0 (N-103).
      if (v <= 0n) throw new Error('log2: non-positive input');
      return BigInt(v.toString(2).length - 1);
    }
    // GK-BUG-010: `bool(x): boolean` in runar-lang, so a native boolean --
    // a boolean state field assigned from it must serialize as one.
    case 'bool': return isTruthy(args[0]);
    case 'mulDiv': {
      const c = toBigInt(args[2]);
      if (c === 0n) throw new Error('mulDiv: division by zero');
      return (toBigInt(args[0]) * toBigInt(args[1])) / c;
    }
    case 'percentOf': {
      return (toBigInt(args[0]) * toBigInt(args[1])) / 10000n;
    }
    // Baby Bear (p = 2^31 - 2^27 + 1). Needed so StateCovenant.advanceState
    // can auto-derive continuation state instead of failing closed.
    case 'bbFieldMul': {
      const p = 2013265921n;
      return (toBigInt(args[0]) * toBigInt(args[1])) % p;
    }
    case 'merkleRootSha256': {
      let current = String(args[0] ?? '');
      const proof = String(args[1] ?? '');
      const index = toBigInt(args[2]);
      const depth = Number(toBigInt(args[3]));
      for (let i = 0; i < depth; i++) {
        const sibling = proof.slice(i * 64, (i + 1) * 64);
        const bit = (index >> BigInt(i)) & 1n;
        const preimage = bit === 1n ? sibling + current : current + sibling;
        current = hashFn('sha256', preimage);
      }
      return current;
    }

    // F-0712: the legacy (non-RFC) WOTS+ verify, as the compiled script
    // (`wots-codegen.ts`) computes it. It has no state effect, but without
    // this arm every stateful method calling it was refused.
    case 'verifyWOTS': return verifyWotsFn(args[0], args[1], args[2]);

    // Preimage intrinsics — return dummy values in simulation
    case 'extractAmount':
      // F-024 (R14): the spent UTXO's satoshis when the caller supplied them.
      if (isMockPreimage(args[0]) && args[0].amount !== undefined) return args[0].amount;
      return '00'.repeat(32);
    case 'extractOutputHash':
      return '00'.repeat(32);
    case 'extractLocktime':
      // D12 D2: the real nLockTime of the tx being built when known.
      if (isMockPreimage(args[0]) && args[0].locktime !== undefined) return args[0].locktime;
      return 0n;
    // The nVersion of the tx the SDK builds (`callTxVersion`). Without this
    // arm `prepareCall` fails closed on PreimageExtractors.tick (NEW-006).
    case 'extractVersion':
      return isMockPreimage(args[0]) && args[0].version !== undefined ? args[0].version : 1n;
    // W7: this arm was MISSING while all six peer SDK interpreters
    // (runar-rs `anf_interpreter.rs`, runar-py, runar-zig — whose comment
    // claims it is mirroring this file — and runar-rb) already returned
    // `0xfffffffe` for it. The omission made every stateful call to a method
    // that reads nSequence fail closed in the TypeScript SDK alone, which is
    // exactly the finality guard #131 tells authors to write. `0xfffffffe` is
    // the SDK's own non-final default (`resolveInputSequence`), so it is the
    // honest off-chain answer for the same reason `extractLocktime` answers 0:
    // the real value is a property of a transaction that does not exist yet.
    case 'extractSequence':
      // D12 D2: the real nSequence placed on the spent input when known.
      if (isMockPreimage(args[0]) && args[0].sequence !== undefined) return args[0].sequence;
      return 0xfffffffen;
    // Dummy 32-byte prevouts hash. The real hash is a property of a
    // transaction that does not exist yet during off-chain state derivation;
    // lenient mode skips the on-chain assert that binds it. Without this arm
    // `prepareCall` fails closed on every `merge` (NEW-006), so no SDK caller
    // can build the call at all.
    case 'extractHashPrevouts':
    case 'extractHashSequence':
      return '00'.repeat(32);
    case 'extractOutpoint':
      // D12 D2: the real spent outpoint when known.
      if (isMockPreimage(args[0]) && args[0].outpoint !== undefined) return args[0].outpoint;
      return '00'.repeat(36);
    // R67: the contract's own real codePart when the caller supplied it
    // (see `ContinuationContext.scriptCode`'s doc comment) — `contract.ts`
    // always supplies it from `prepareCall` now. Falls back to the
    // historical empty dummy for a bare `computeNewState` call with no
    // `continuation` (e.g. a hand-built ANF probe in a test).
    case 'extractScriptCode':
      if (isMockPreimage(args[0]) && args[0].scriptCode !== undefined) return args[0].scriptCode;
      return '';

    // F-0625: the mode the compiler's prologue demands (see `runMethod`). A
    // method with no prologue has no mode the interpreter knows: strict mode
    // refuses the call before it gets here, and the lenient walk, which skips
    // the assert that reads it, keeps `undefined` (pinned by name in
    // `a3-unmodelled-builtin-fails-closed.test.ts`).
    case 'extractSigHashType':
      return isMockPreimage(args[0]) ? args[0].sigHashType : undefined;

    // A-3: compiler-synthesized pseudo-functions, NOT runar-lang builtins —
    // `04-anf-lower.ts` emits these `kind:'call'` nodes itself and none of
    // them is exported by `runar-lang`. They are covenant / constructor
    // scaffolding whose result the SDK reconstructs on its own (the state
    // continuation, the change output, the `super(...)` call), so
    // `undefined` is the correct off-chain answer and must stay
    // non-throwing. `computeStateOutput` runs on every stateful call in the
    // measured corpus; a blanket throw would have broken all of them.
    //
    // Cross-tier check: every `"func"` appearing in `conformance/
    // anf-interpreter/programs` is either modelled above or one of these four
    // (`buildChangeOutput` and `super` occur there and nowhere else in the
    // measured corpus), so the cross-interpreter parity fixtures still agree
    // with the six peer interpreters after this change.
    case 'computeStateOutput':
    case 'buildChangeOutput':
    case 'super':
      return undefined;

    default:
      // A-3 / NEW-006: FAIL CLOSED. This used to `return undefined`, which
      // made the `try/catch` guard in `contract.ts` structurally unable to
      // fire for the 76 of runar-lang's 105 builtins this interpreter does
      // not model — every EC op, every NIST P-256/P-384 op, all six SLH-DSA
      // verifies, Rabin (X-0044 modelled it, in the `call` arm), `merkleRootSha256` (D16 modelled `sha256Compress`; F-274 modelled
      // `left`/`right`, above; N-171 modelled `split` the same way, above).
      // `contract.ts` then spreads the result over the
      // real state and the `undefined` wins, so a `boolean` state field fed
      // by a signature verifier silently became false and the eventual error
      // pointed at the covenant instead of at this gap. Naming the builtin
      // here is the difference between a five-minute diagnosis and a
      // multi-hour one.
      throw new Error(
        `ANF interpreter does not model the builtin '${func}'. Its result cannot be ` +
          'computed off-chain, so any state field or data output derived from it would ' +
          'be silently wrong. `RunarContract.call()` refuses such a method even when an ' +
          'explicit `newState` is passed (NEW-006: the interpreter also derives the ' +
          "method's data outputs), so the fix is an arm for this builtin in `evalCall` in " +
          'packages/runar-sdk/src/anf-interpreter.ts.',
      );
  }
}

function evalMethodCall(
  callerEnv: Record<string, unknown>,
  methodName: string,
  args: unknown[],
  stateDelta: Record<string, unknown>,
  dataOutputs: DataOutputEntry[],
  rawOutputs: RawOutputEntry[],
  outputs: OrderedOutputEntry[],
  anf?: ANFProgram,
  strict: StrictCtx | null = null,
  argNames: string[] = [],
  bindingName = '',
  callerScriptBytes: Record<string, number[]> = {},
): unknown {
  // Private method calls appear in the ANF with their bodies available
  // in anf.methods. Execute the method body to compute its return value.
  if (anf) {
    const method = anf.methods.find(
      (m) => m.name === methodName && !m.isPublic,
    );
    if (method) {
      // Build env for the private method: copy property values for load_prop
      const methodEnv: Record<string, unknown> = {};
      for (const prop of anf.properties) {
        if (prop.name in callerEnv) {
          methodEnv[prop.name] = callerEnv[prop.name];
        }
      }
      // A helper reads `this.txPreimage` as `load_prop txPreimage`, but it is
      // not a property, so carry the caller's binding (the F-024 / R67 mock
      // preimage) or `extractAmount` / `extractScriptCode` in the helper answer
      // the placeholder (ports #172).
      if ('txPreimage' in callerEnv) methodEnv['txPreimage'] = callerEnv['txPreimage'];

      // Map method params to passed args
      for (let i = 0; i < method.params.length && i < args.length; i++) {
        methodEnv[paramSlot(anf, method.params[i]!.name)] = args[i];
      }

      // F-0004: the helper has its own binding-name scope (`t0`, `t1`, ...),
      // so it gets its own stack-bytes map, never the caller's. The raw bytes
      // of each argument cross the boundary under the parameter's name.
      // F-0488: so do the bytes of each property, in both directions.
      const methodScriptBytes: Record<string, number[]> = {};
      copyPropertyScriptBytes(anf, callerScriptBytes, methodScriptBytes);
      for (let i = 0; i < method.params.length && i < argNames.length; i++) {
        const bytes = callerScriptBytes[argNames[i]!];
        const slot = paramSlot(anf, method.params[i]!.name);
        if (bytes !== undefined) methodScriptBytes[slot] = bytes;
        else delete methodScriptBytes[slot];
      }

      // Execute the method body — pass real stateDelta so update_prop
      // mutations in private methods are captured. F-0004: the helper runs
      // under the CALLER's mode. Dropping `strict` here ran every helper
      // lenient: its asserts were skipped and, with `realCrypto` gone, its
      // checkSig / checkMultiSig / checkPreimage returned the mock `true`.
      evalBindings(
        method.body, methodEnv, stateDelta, dataOutputs, rawOutputs, outputs, anf, strict, methodScriptBytes,
      );

      // The call's value IS the helper's last binding: carry its raw bytes out
      // (or clear a stale entry under the caller's binding name).
      const returnBytes = method.body.length > 0
        ? methodScriptBytes[method.body[method.body.length - 1]!.name]
        : undefined;
      if (returnBytes !== undefined) {
        callerScriptBytes[bindingName] = returnBytes;
      } else {
        delete callerScriptBytes[bindingName];
      }

      // Propagate property changes back to the caller's env
      copyPropertyScriptBytes(anf, methodScriptBytes, callerScriptBytes);
      for (const prop of anf.properties) {
        if (prop.name in methodEnv) {
          callerEnv[prop.name] = methodEnv[prop.name];
        }
      }

      // Return the last binding's value (the method's return value)
      if (method.body.length > 0) {
        return methodEnv[method.body[method.body.length - 1]!.name];
      }
      return undefined;
    }
  }
  // F-145: fail closed. No private method of that name exists in the ANF, so
  // its return value and any state it would mutate are unknown.
  throw new Error(
    `ANF interpreter cannot resolve method_call '${methodName}': no private method of that name in the ANF IR`,
  );
}

// ---------------------------------------------------------------------------
// Hash helpers
// ---------------------------------------------------------------------------

/**
 * X-0044: the exact stack bytes of a `verifyRabinSig` operand. A numeric value
 * is its threaded bytes when a byte-array op produced it, else its minimal
 * Script-number encoding; a ByteString is its raw bytes (a digit-only hex
 * padding such as "10" is bytes, never decimal).
 */
function rabinOperandBytes(v: unknown, threaded: number[] | undefined): number[] {
  if (threaded !== undefined) return threaded;
  if (typeof v === 'string' && !/^-?\d+n$/.test(v)) {
    const bytes = toByteArray(v);
    if (bytes === null) throw new Error(`verifyRabinSig: operand ${JSON.stringify(v)} is not hex-encoded bytes`);
    return bytes;
  }
  if (v === undefined) throw new Error('verifyRabinSig: missing operand');
  // N1 (X-0044 round 2): anything but a number or a hex string (a Uint8Array,
  // a number[]) used to fall through to toBigInt and read as 0. Refuse it.
  if (typeof v !== 'bigint' && typeof v !== 'number' && typeof v !== 'boolean' && typeof v !== 'string') {
    throw new Error(`verifyRabinSig: unsupported operand of type ${Object.prototype.toString.call(v)}`);
  }
  return minimalScriptNumberBytes(toBigInt(v));
}

/**
 * X-0044: real Rabin verification, as the compiled script computes it
 * (`rabin-codegen.ts`) and as the runar-testing reference interpreter answers:
 * `(sig^2 + padding) mod n == SHA256(msg) mod n`, with sig, padding and n read
 * as UNSIGNED little-endian integers of their stack bytes (F-144).
 *
 * Round 2 (review B1): where the compiled script ABORTS this throws, in every
 * mode, instead of answering false. Measured on the real Spend engine, the
 * script aborts at exactly two OP_VERIFY gates, in this order: padding >=
 * 65536 (BUG-010) and sig >= n (F-368; n = 0 always trips it, so OP_MOD never
 * sees a zero modulus). Answering false let `!verifyRabinSig(..)` and the
 * any-of-N `verifyRabinSig(k1) || verifyRabinSig(k2)` report a spend valid that
 * the chain rejects.
 */
function verifyRabinSigFn(operands: number[][]): boolean {
  if (operands.length !== 4) throw new Error(`verifyRabinSig: expected 4 operands, got ${operands.length}`);
  const [msg, sigBytes, padBytes, nBytes] = operands as [number[], number[], number[], number[]];
  const unsignedLE = (b: number[]): bigint => {
    let r = 0n;
    for (let i = b.length - 1; i >= 0; i--) r = (r << 8n) | BigInt(b[i]!);
    return r;
  };
  const n = unsignedLE(nBytes);
  const padding = unsignedLE(padBytes);
  if (padding >= 65536n) {
    throw new Error('verifyRabinSig: padding >= 65536, the script aborts here (OP_VERIFY)');
  }
  const sig = unsignedLE(sigBytes);
  if (sig >= n) {
    throw new Error('verifyRabinSig: sig >= n, the script aborts here (OP_VERIFY)');
  }
  const digest = unsignedLE(Hash.sha256(msg));
  return (sig * sig + padding) % n === digest % n;
}

function hashFn(
  name: 'sha256' | 'hash256' | 'hash160' | 'ripemd160',
  input: unknown,
): string {
  const hex = String(input ?? '');
  const bytes = Utils.toArray(hex, 'hex');
  let result: number[];
  switch (name) {
    case 'sha256': result = Hash.sha256(bytes); break;
    case 'hash256': result = Hash.hash256(bytes); break;
    case 'hash160': result = Hash.hash160(bytes); break;
    case 'ripemd160': result = Hash.ripemd160(bytes); break;
  }
  return Utils.toHex(result);
}

// ---------------------------------------------------------------------------
// F-0712: verifyWOTS (legacy simplified WOTS+, w=16, n=32, len=67), the same
// algorithm as runar-testing/src/crypto/wots.ts and the compiled script
// (packages/runar-compiler/src/passes/wots-codegen.ts). Where the script
// ABORTS this throws instead of answering false, so `!verifyWOTS(..)` or an
// any-of-N `||` can never report a spend the chain rejects:
//   - the public key is OP_SPLIT at 32: shorter than 32 bytes aborts;
//   - the signature size is pinned by OP_SIZE <2144> OP_EQUALVERIFY (R-135).
// Otherwise the verdict is OP_EQUAL of the recomputed root against pk[32..],
// so a key of any other length (>= 32) is a plain false.
// ---------------------------------------------------------------------------

const WOTS_W = 16;
const WOTS_N = 32;
const WOTS_LEN1 = 64;
const WOTS_LEN2 = 3;
const WOTS_LEN = WOTS_LEN1 + WOTS_LEN2;

function wotsOperandBytes(v: unknown, what: string): number[] {
  if (typeof v !== 'string' || v.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(v)) {
    throw new Error(`verifyWOTS: ${what} must be hex-encoded bytes`);
  }
  return Utils.toArray(v, 'hex');
}

function verifyWotsFn(msgArg: unknown, sigArg: unknown, pkArg: unknown): boolean {
  const msg = wotsOperandBytes(msgArg, 'msg');
  const sig = wotsOperandBytes(sigArg, 'sig');
  const pk = wotsOperandBytes(pkArg, 'pubkey');
  if (pk.length < WOTS_N) {
    throw new Error(
      `verifyWOTS: public key is ${pk.length} bytes, shorter than the ${WOTS_N}-byte pubSeed split, the script aborts here (OP_SPLIT)`,
    );
  }
  if (sig.length !== WOTS_LEN * WOTS_N) {
    throw new Error(
      `verifyWOTS: signature is ${sig.length} bytes, not ${WOTS_LEN * WOTS_N}, the script aborts here (OP_EQUALVERIFY)`,
    );
  }
  const pubSeed = pk.slice(0, WOTS_N);
  const pkRoot = pk.slice(WOTS_N);
  const msgHash = Hash.sha256(msg);
  const digits: number[] = [];
  for (const b of msgHash) digits.push((b >> 4) & 0x0f, b & 0x0f);
  let csum = 0;
  for (const d of digits) csum += WOTS_W - 1 - d;
  const csumDigits: number[] = [];
  for (let i = WOTS_LEN2 - 1; i >= 0; i--) {
    csumDigits[i] = csum % WOTS_W;
    csum = Math.floor(csum / WOTS_W);
  }
  digits.push(...csumDigits);
  const endpoints: number[] = [];
  for (let i = 0; i < WOTS_LEN; i++) {
    let x = sig.slice(i * WOTS_N, (i + 1) * WOTS_N);
    for (let j = digits[i]!; j < WOTS_W - 1; j++) {
      x = Hash.sha256([...pubSeed, i, j, ...x]);
    }
    endpoints.push(...x);
  }
  const root = Hash.sha256(endpoints);
  return root.length === pkRoot.length && root.every((b, i) => b === pkRoot[i]);
}

// ---------------------------------------------------------------------------
// Partial SHA-256: sha256Compress (D16), one block compression, and
// sha256Finalize (D11), FIPS 180-4 padding + the final one or two
// compressions; the same functions as the runar-testing interpreter and every
// runar-lang runtime.
// ---------------------------------------------------------------------------

const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const rotr32 = (x: number, n: number): number => ((x >>> n) | (x << (32 - n))) >>> 0;

/** One SHA-256 block compression: 32-byte state + 64-byte block -> 32-byte state. */
function sha256CompressBytes(state: number[], block: number[]): number[] {
  const word = (b: number[], i: number): number =>
    ((b[i]! << 24) | (b[i + 1]! << 16) | (b[i + 2]! << 8) | b[i + 3]!) >>> 0;
  const h = Array.from({ length: 8 }, (_, i) => word(state, i * 4));
  const w = new Array<number>(64);
  for (let i = 0; i < 16; i++) w[i] = word(block, i * 4);
  for (let t = 16; t < 64; t++) {
    const s0 = (rotr32(w[t - 15]!, 7) ^ rotr32(w[t - 15]!, 18) ^ (w[t - 15]! >>> 3)) >>> 0;
    const s1 = (rotr32(w[t - 2]!, 17) ^ rotr32(w[t - 2]!, 19) ^ (w[t - 2]! >>> 10)) >>> 0;
    w[t] = (s1 + w[t - 7]! + s0 + w[t - 16]!) >>> 0;
  }
  let [a, b, c, d, e, f, g, hh] = h as [number, number, number, number, number, number, number, number];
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
  const out: number[] = [];
  [a, b, c, d, e, f, g, hh].forEach((v, i) => {
    const x = (h[i]! + v) >>> 0;
    out.push(x >>> 24, (x >>> 16) & 0xff, (x >>> 8) & 0xff, x & 0xff);
  });
  return out;
}

function sha256CompressFn(stateArg: unknown, blockArg: unknown): string {
  const state = Utils.toArray(String(stateArg ?? ''), 'hex');
  const block = Utils.toArray(String(blockArg ?? ''), 'hex');
  if (state.length !== 32) throw new Error(`sha256Compress: state must be 32 bytes, got ${state.length}`);
  if (block.length !== 64) throw new Error(`sha256Compress: block must be 64 bytes, got ${block.length}`);
  return Utils.toHex(sha256CompressBytes(state, block));
}

function sha256FinalizeFn(stateArg: unknown, remainingArg: unknown, bitLenArg: unknown): string {
  const state = Utils.toArray(String(stateArg ?? ''), 'hex');
  const remaining = Utils.toArray(String(remainingArg ?? ''), 'hex');
  // A literal msgBitLen reaches here as a `load_const` whose JSON value is a
  // bare number (or "<n>n" past 2^53); a method argument as a bigint.
  const bitLen =
    typeof bitLenArg === 'bigint'
      ? bitLenArg
      : (typeof bitLenArg === 'number' && Number.isSafeInteger(bitLenArg)) ||
          (typeof bitLenArg === 'string' && /^-?\d+n$/.test(bitLenArg))
        ? toBigInt(bitLenArg)
        : null;
  if (bitLen === null) throw new Error('sha256Finalize: msgBitLen must be a bigint');
  if (state.length !== 32) throw new Error(`sha256Finalize: state must be 32 bytes, got ${state.length}`);
  // Past 119 bytes the padding needs a third block, which the script never
  // emits: it aborts (F-142).
  if (remaining.length > 119) {
    throw new Error(`sha256Finalize: remaining must be 0-119 bytes, got ${remaining.length}`);
  }
  // GK-BUG-013: the script requires the 9th byte of msgBitLen's 9-byte
  // OP_NUM2BIN form to be 0x00, i.e. 0 <= msgBitLen < 2^64.
  if (bitLen < 0n || bitLen >= 1n << 64n) {
    throw new Error(`sha256Finalize: msgBitLen must be in [0, 2^64), got ${bitLen}`);
  }
  // F-0389: the state sits on a 64-byte block boundary, so the total length is
  // 512*k + 8*len(remaining), k >= 0. The script aborts on any other.
  const excess = bitLen - 8n * BigInt(remaining.length);
  if (excess < 0n || excess % 512n !== 0n) {
    throw new Error(
      `sha256Finalize: msgBitLen must be 8 * remaining length plus a multiple of 512, got ${bitLen}`,
    );
  }
  const blocks = remaining.length + 1 + 8 <= 64 ? 1 : 2;
  const padded = new Array<number>(blocks * 64).fill(0);
  remaining.forEach((v, i) => { padded[i] = v; });
  padded[remaining.length] = 0x80;
  for (let i = 0; i < 8; i++) {
    padded[padded.length - 1 - i] = Number((bitLen >> BigInt(8 * i)) & 0xffn);
  }
  let s = state;
  for (let i = 0; i < blocks; i++) s = sha256CompressBytes(s, padded.slice(i * 64, (i + 1) * 64));
  return Utils.toHex(s);
}

// ---------------------------------------------------------------------------
// Numeric helpers
// ---------------------------------------------------------------------------

/**
 * Strictly decode a loop field (`start` / `step` / `count`) from its wire
 * shape: a bigint, a safe-integer JSON number, or a decimal string with an
 * optional `n` suffix. `undefined` (field absent) takes `fallback`; anything
 * else, including null, a float, or a number past 2^53 whose precision
 * JSON.parse already lost, is refused rather than coerced (F-0079).
 */
function loopInt(field: string, v: unknown, fallback: bigint | undefined): bigint {
  if (v === undefined && fallback !== undefined) return fallback;
  if (typeof v === 'bigint') return v;
  if (typeof v === 'number' && Number.isSafeInteger(v)) return BigInt(v);
  if (typeof v === 'string' && /^-?\d+n?$/.test(v)) return BigInt(v.endsWith('n') ? v.slice(0, -1) : v);
  throw new Error(`ANF interpreter: loop ${field} ${JSON.stringify(v) ?? String(v)} is not an integer`);
}

function toBigInt(v: unknown): bigint {
  if (typeof v === 'bigint') return v;
  if (typeof v === 'number') return BigInt(v);
  if (typeof v === 'boolean') return v ? 1n : 0n;
  if (typeof v === 'string') {
    // Handle "42n" format from JSON
    if (/^-?\d+n$/.test(v)) return BigInt(v.slice(0, -1));
    // Handle plain numeric strings
    if (/^-?\d+$/.test(v)) return BigInt(v);
    // F-0161: a non-numeric string read as a number used to become 0n, a
    // value the script never computes. Refuse it.
    throw new Error(`ANF interpreter: ${JSON.stringify(v)} is not a number and cannot be read as one`);
  }
  return 0n;
}

function isTruthy(v: unknown): boolean {
  if (typeof v === 'boolean') return v;
  if (typeof v === 'bigint') return v !== 0n;
  if (typeof v === 'number') return v !== 0;
  if (typeof v === 'string') return v !== '' && v !== '0' && v !== 'false';
  return false;
}

// ---------------------------------------------------------------------------
// Byte encoding helpers
// ---------------------------------------------------------------------------

/** The minimal script-number encoding of `n`, as little-endian bytes. */
function minimalNumBytes(n: bigint): number[] {
  const negative = n < 0n;
  let abs = negative ? -n : n;

  const bytes: number[] = [];
  while (abs > 0n) {
    bytes.push(Number(abs & 0xffn));
    abs >>= 8n;
  }
  if (bytes.length > 0) {
    if ((bytes[bytes.length - 1]! & 0x80) !== 0) {
      bytes.push(negative ? 0x80 : 0x00);
    } else if (negative) {
      bytes[bytes.length - 1]! |= 0x80;
    }
  }
  return bytes;
}

/** `pack(n)` -- OP_BIN2NUM OP_SIZE OP_NUM2BIN: the minimal encoding (#320). */
function packHex(n: bigint): string {
  return minimalNumBytes(n).map((b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * `num2bin(n, byteLen)` — exactly what OP_NUM2BIN computes (NEW-013).
 *
 * The order of the two steps below is load-bearing. This function used to set
 * the sign bit on the last MAGNITUDE byte and pad zeros AFTER it, so
 * `num2bin(-1n, 2n)` produced `8100` while the script produces `0180`. The
 * result is the bytes the SDK puts in the call transaction, so the wrong order
 * built continuations the deployed script rejects — and six of the seven SDKs
 * shared the mistake, which is why tier-vs-tier parity never caught it.
 *
 * The engine (`@bsv/sdk` `Spend`, and BSV consensus) pads FIRST and then puts
 * the sign bit on the new most-significant byte.
 */
function num2binHex(n: bigint, byteLen: number): string {
  // 1. Minimal BSV script-number encoding: little-endian magnitude with the
  //    sign in bit 7 of the top byte, growing one byte when magnitude data
  //    already occupies that bit.
  const bytes = minimalNumBytes(n);

  // 2a. Field too narrow for the value (or a negative size): OP_NUM2BIN
  //     aborts the script. D12 BM-F5: refuse the same way instead of the
  //     historical truncation, which derived a value no covenant computes.
  //     An equal-length encoding is already final and needs no sign-bit move.
  if (byteLen < 0 || bytes.length > byteLen) {
    throw new Error(
      `num2bin: value ${n} needs ${bytes.length} byte(s), which does not fit a ${byteLen}-byte field — ` +
        'OP_NUM2BIN aborts the script here',
    );
  }
  if (bytes.length === byteLen) {
    return bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  // 2b. Padded: lift the sign bit off the magnitude, zero-extend, and re-apply
  //     it to the byte that is now most significant.
  let signBit = 0;
  if (bytes.length > 0) {
    signBit = bytes[bytes.length - 1]! & 0x80;
    bytes[bytes.length - 1]! &= 0x7f;
  }
  while (bytes.length < byteLen) bytes.push(0x00);
  if (signBit !== 0) bytes[byteLen - 1]! |= 0x80;

  return bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
}

// ---------------------------------------------------------------------------
// Real ECDSA / preimage verification (used by executeOnChainAuthoritative)
// ---------------------------------------------------------------------------

function toByteArray(v: unknown): number[] | null {
  if (typeof v === 'string') {
    if (v.length % 2 !== 0) return null;
    if (!/^[0-9a-fA-F]*$/.test(v)) return null;
    return Utils.toArray(v, 'hex');
  }
  if (v instanceof Uint8Array) return Array.from(v);
  if (Array.isArray(v)) return v as number[];
  return null;
}

function parseDerSignatureMaybeWithSighashByte(bytes: number[]): InstanceType<typeof Signature> | null {
  if (bytes.length < 8 || bytes[0] !== 0x30) return null;
  const declared = bytes[1]!;
  const expected = declared + 2;
  let pure: number[];
  if (bytes.length === expected) {
    pure = bytes;
  } else if (bytes.length === expected + 1) {
    // Drop trailing sighash type byte (e.g. 0x41 SIGHASH_ALL|FORKID).
    pure = bytes.slice(0, expected);
  } else {
    pure = bytes;
  }
  // F-242: strict DER (BIP66), as OP_CHECKSIG on a node. Signature.fromDER
  // alone accepts an unpadded high-bit INTEGER.
  if (!isStrictDerSignature(pure)) return null;
  try {
    return Signature.fromDER(pure);
  } catch {
    return null;
  }
}

/**
 * N-197: why `OP_CHECKSIG` would ABORT the whole script on these operands, or
 * `null` when it would run and push a boolean. Mirrors `@bsv/sdk` `Spend`'s
 * `checkSignatureEncoding` then `checkPublicKeyEncoding` (version-1 rules):
 * a non-empty signature must be strict DER (BIP66) with a low S; the public
 * key — checked even when the signature is empty — must be 33 bytes behind
 * 0x02/0x03 or 65 bytes behind 0x04 and decode to a curve point. An empty
 * signature, or a well-formed one that does not verify, is not an ENCODING
 * abort (`Spend` has no NULLFAIL; it pushes false) — the call site applies
 * NULLFAIL after verification (N-198). A non-empty signature is in checksig
 * format, DER followed by exactly one sighash-type byte, as `Spend` requires:
 * bare DER with no sighash byte aborts (N-255).
 * Operands that are not bytes at all are left to {@link verifyEcdsa}.
 */
function checkSigEncodingError(sigVal: unknown, pkVal: unknown): string | null {
  const sigBytes = toByteArray(sigVal);
  const pkBytes = toByteArray(pkVal);
  if (!sigBytes || !pkBytes) return null;
  if (sigBytes.length > 0) {
    if (sigBytes.length < 2 || sigBytes.length !== sigBytes[1]! + 3) {
      return 'the signature is not strict DER';
    }
    const der = sigBytes.slice(0, -1);
    if (!isStrictDerSignature(der)) return 'the signature is not strict DER';
    const sig = Signature.fromDER(der);
    if (!new TransactionSignature(sig.r, sig.s, 0).hasLowS()) {
      return 'the signature does not have a low S value';
    }
  }
  const prefix = pkBytes[0];
  const len = pkBytes.length;
  const shapeOk =
    ((prefix === 0x02 || prefix === 0x03) && len === 33) || (prefix === 0x04 && len === 65);
  if (!shapeOk) return 'the public key is not a 33-byte compressed or 65-byte uncompressed key';
  try {
    PublicKey.fromDER(pkBytes);
  } catch {
    return 'the public key is not a point on secp256k1';
  }
  return null;
}

function verifyEcdsa(
  sigVal: unknown,
  pkVal: unknown,
  sighash: number[],
): boolean {
  const sigBytes = toByteArray(sigVal);
  const pkBytes = toByteArray(pkVal);
  if (!sigBytes || !pkBytes) return false;
  try {
    const pubKey = PublicKey.fromDER(pkBytes);
    const sig = parseDerSignatureMaybeWithSighashByte(sigBytes);
    if (!sig) return false;
    // Raw ECDSA verify: treat `sighash` as the message digest directly,
    // matching the on-chain CHECKSIG semantic (and the cross-tier real-
    // crypto fixture convention). `pubKey.verify(msg, sig)` would re-hash
    // `msg` with sha256 internally, which makes the TS verification
    // disagree with every other SDK that simply ECDSA-verifies the
    // supplied 32-byte digest.
    const msgBN = new BigNumber(sighash);
    return ecdsaVerifyRaw(msgBN, sig, pubKey);
  } catch {
    return false;
  }
}

/**
 * N-259: `OP_CHECKMULTISIG` as `@bsv/sdk` `Spend` runs it over the compiled
 * layout `0 <sig1..sigN> N <pk1..pkM> M`. It examines the LAST signature
 * against the LAST key first and walks both lists toward the first, so:
 *  - each EXAMINED pair passes the N-197 encoding gates first, and a malformed
 *    one aborts the script (a pair never reached is never checked);
 *  - a signature that verifies consumes its key; a key is consumed either way;
 *  - the check fails as soon as fewer keys remain than signatures.
 * N > M aborts, as in `Spend`. NULLFAIL (BIP146, N-198): when the check fails
 * and ANY signature is non-empty a node aborts; `Spend` has no NULLFAIL and
 * pushes false. Only an all-empty failing check pushes false here.
 */
function verifyMultiSig(
  sigsVal: unknown,
  pksVal: unknown,
  sighash: number[],
): boolean {
  if (!Array.isArray(sigsVal) || !Array.isArray(pksVal)) return false;
  if (sigsVal.length > pksVal.length) {
    throw new Error(
      `checkMultiSig: ${sigsVal.length} signatures for ${pksVal.length} public keys — ` +
        'OP_CHECKMULTISIG aborts the script when there are more signatures than keys',
    );
  }
  let isig = sigsVal.length - 1;
  let ikey = pksVal.length - 1;
  let success = true;
  while (success && isig >= 0) {
    const encodingError = checkSigEncodingError(sigsVal[isig], pksVal[ikey]);
    if (encodingError !== null) {
      throw new Error(
        `checkMultiSig: ${encodingError} — OP_CHECKMULTISIG aborts the script on a malformed ` +
          'signature or public key encoding, it does not push false',
      );
    }
    const sigLen = toByteArray(sigsVal[isig])?.length ?? 0;
    if (sigLen > 0 && verifyEcdsa(sigsVal[isig], pksVal[ikey], sighash)) isig--;
    ikey--;
    if (isig > ikey) success = false; // fewer keys left than signatures
  }
  if (!success && sigsVal.some(s => (toByteArray(s)?.length ?? 0) > 0)) {
    throw new Error(
      'checkMultiSig: a signature is non-empty and the check fails (NULLFAIL) — ' +
        'OP_CHECKMULTISIG aborts the script under NULLFAIL (BIP146) rather than push false; ' +
        'a multisig that must fail takes empty signatures (EMPTY_SIG)',
    );
  }
  return success;
}

/**
 * BIP-143 / OP_PUSH_TX semantic: the on-chain check is
 * `hash256(preimage) === sighash`. We replicate that: the supplied preimage
 * is the serialised BIP-143 message; its double-SHA-256 must equal the
 * sighash the caller provided to {@link executeOnChainAuthoritative}.
 */
function verifyPreimage(preimageVal: unknown, sighash: number[]): boolean {
  const preBytes = toByteArray(preimageVal);
  if (!preBytes) return false;
  const computed = Hash.hash256(preBytes);
  if (computed.length !== sighash.length) return false;
  for (let i = 0; i < sighash.length; i++) {
    if (computed[i] !== sighash[i]) return false;
  }
  return true;
}

/** Why {@link checkSignatureDigest} and {@link checkBoundPreimage} refuse. */
const OTHER_DIGEST =
  'a signature covers another digest than the supplied sighash: ' +
  'it is checked at another point of the script than the preimage, or has another sighash type';

/**
 * On chain each check hashes the transaction with the script from the last
 * OP_CODESEPARATOR on, and a signature brings its own sighash type. This mode has
 * one digest: that of the preimage, where the method checks it. Refuse a
 * non-empty signature that has another one, before that check or of another type.
 * Without a preimage the type is unknown and is not checked.
 */
function checkSignatureDigest(sigs: unknown, realCrypto: RealCrypto, methodName: string, bindingName: string): void {
  for (const sig of Array.isArray(sigs) ? sigs : [sigs]) {
    const bytes = toByteArray(sig);
    if (!bytes?.length) continue;
    realCrypto.signed = true;
    const { preimage, preimageChecked } = realCrypto;
    if (preimage && !(preimageChecked && hasSighashType(preimage, bytes[bytes.length - 1]!))) {
      throw new OnChainUnverifiableError(methodName, bindingName, OTHER_DIGEST);
    }
  }
}

/** The last four bytes of a BIP-143 preimage are its sighash type, little-endian. */
function hasSighashType(preimage: number[], type: number): boolean {
  return Utils.toHex(preimage.slice(-4)) === Utils.toHex([type, 0, 0, 0]);
}

/**
 * `checkPreimage` on chain: false when the hash differs, or the sighash type is
 * not the one the script appends to its signature. `bound`: the operand is an
 * argument that `bindPreimage` compared with the contract's script. Equal bytes
 * from elsewhere are not enough: this check may cover another part of it.
 */
function checkBoundPreimage(
  preimage: unknown, bound: boolean, realCrypto: RealCrypto, methodName: string, bindingName: string,
  sighashType = 0x41, bindingVariant?: string,
): boolean {
  const refuse = (reason: string): never => { throw new OnChainUnverifiableError(methodName, bindingName, reason); };
  if (realCrypto.signed) refuse(OTHER_DIGEST);
  if (!verifyPreimage(preimage, realCrypto.sighash)) return false;
  if (!bound) {
    refuse('the preimage is not a SigHashPreimage argument of the method, so its scriptCode was not checked');
  }
  const bytes = toByteArray(preimage)!;
  if (!hasSighashType(bytes, sighashType)) return false;
  // nVersion is a signed 32-bit number.
  if (bindingVariant === 'all' && !(bytes[3]! < 0x80 && (bytes[0]! > 1 || bytes[1]! + bytes[2]! + bytes[3]! > 0))) {
    refuse('the method has @bindingVariant all, so it needs a transaction with nVersion greater than 1');
  }
  realCrypto.preimageChecked = true;
  return true;
}

/**
 * Refuse unless the scriptCode of every SigHashPreimage argument whose hash256
 * is the sighash is this contract's: the state of the call, and the code
 * `artifact` and `constructorArgs` give, from where the method checks that
 * argument. Each one gets an entry in `scriptBytes`, which follows the value
 * through aliases, branches and helpers; no other ByteString has one.
 */
function bindPreimage(
  realCrypto: RealCrypto, method: ANFProgram['methods'][number], anf: ANFProgram,
  env: Record<string, unknown>, constructorArgs: unknown[], scriptBytes: Record<string, number[]>,
): RealCrypto {
  let preimage: number[] | undefined;
  for (const param of method.params) {
    const slot = paramSlot(anf, param.name);
    if (param.type !== 'SigHashPreimage' || !verifyPreimage(env[slot], realCrypto.sighash)) continue;
    const state = anf.properties.some((p) => !p.readonly)
      ? checkPreimageState(env[slot], anf, env, method.name, param.name)
      : null;
    checkPreimageScript(env[slot], state, realCrypto.artifact, constructorArgs, method.name, param.name);
    preimage = toByteArray(env[slot])!;
    scriptBytes[slot] = preimage;
  }
  return { ...realCrypto, preimage };
}

/**
 * F-0227: where the compiled extractors (`lowerExtractor` in
 * `05-stack-lower.ts`) split each field out of the BIP-143 preimage. A negative
 * offset counts from the end. scriptCode has no fixed length: it runs from byte
 * 104 to 52 bytes before the end. `u` is a zero-padded OP_BIN2NUM, `s` a plain
 * one, `b` bytes.
 */
const PREIMAGE_FIELDS: Record<string, readonly [offset: number, length: number | null, kind: 'u' | 's' | 'b']> = {
  extractVersion: [0, 4, 'u'],
  extractHashPrevouts: [4, 32, 'b'],
  extractHashSequence: [36, 32, 'b'],
  extractOutpoint: [68, 36, 'b'],
  extractInputIndex: [100, 4, 's'],
  extractScriptCode: [104, null, 'b'],
  extractAmount: [-52, 8, 's'],
  extractSequence: [-44, 4, 'u'],
  extractOutputHash: [-40, 32, 'b'],
  extractOutputs: [-40, 32, 'b'],
  extractLocktime: [-8, 4, 'u'],
  extractSigHashType: [-4, 4, 'u'],
};

/** The bytes `func` splits out; throws where the script's OP_SPLIT aborts. */
function preimageField(func: string, preimage: unknown): number[] {
  const bytes = toByteArray(preimage);
  if (!bytes) throw new Error(`${func}: on-chain mode aborts: the preimage must be hex or bytes`);
  const [offset, length] = PREIMAGE_FIELDS[func]!;
  const start = offset < 0 ? bytes.length + offset : offset;
  const end = length === null ? bytes.length - 52 : start + length;
  if (start < 0 || end < start || end > bytes.length) {
    throw new Error(`${func}: preimage of ${bytes.length} bytes is too short; OP_SPLIT aborts`);
  }
  return bytes.slice(start, end);
}

function extractFromPreimage(func: string, preimage: unknown): unknown {
  const field = preimageField(func, preimage);
  switch (PREIMAGE_FIELDS[func]![2]) {
    case 'u': return bin2numBigInt(Utils.toHex([...field, 0]));
    case 's': return bin2numBigInt(Utils.toHex(field));
    default: return Utils.toHex(field);
  }
}

/** The script in a `scriptCode`, as hex, or null when its CompactSize length is wrong. */
function scriptCodeScript(scriptCode: number[]): string | null {
  const first = scriptCode[0] ?? 0;
  const size = first === 0xfd ? 2 : first === 0xfe ? 4 : first === 0xff ? 8 : 0;
  const script = Utils.toHex(scriptCode.slice(1 + size));
  const length = size === 0 ? first : Number(bin2numBigInt(Utils.toHex([...scriptCode.slice(1, 1 + size), 0])));
  return length * 2 === script.length ? script : null;
}

/** The bytes after the OP_RETURN that separates code from state, as hex, or null. */
function stateSection(scriptCode: number[]): string | null {
  const script = scriptCodeScript(scriptCode);
  const at = script === null ? -1 : findLastOpReturn(script);
  return at < 0 ? null : script!.slice(at + 2);
}

/**
 * Refuse unless the state section of the preimage's scriptCode is the
 * serialization of the mutable properties the interpreter runs with. The whole
 * section is compared: with a variable-length field, another state's bytes can
 * end with the caller's. Returns the section.
 */
function checkPreimageState(
  preimage: unknown, anf: ANFProgram, env: Record<string, unknown>, methodName: string, bindingName: string,
): string {
  const section = stateSection(preimageField('extractScriptCode', preimage));
  let state: string;
  try {
    state = serializeState(
      anf.properties.filter((p) => !p.readonly).map((p, index) => ({ name: p.name, type: p.type, index })), env,
    );
  } catch (e) {
    throw new OnChainUnverifiableError(
      methodName, bindingName, `the current state cannot be serialized: ${(e as Error).message}`,
    );
  }
  if (section !== state.toLowerCase()) {
    throw new OnChainUnverifiableError(
      methodName, bindingName, "the preimage's scriptCode does not carry the state the call runs with",
    );
  }
  return section;
}

/**
 * Refuse unless the preimage's scriptCode is the script of `artifact` with
 * `constructorArgs` and `state`, from after the OP_CODESEPARATOR the method
 * checks its preimage at. An inscription in it is data, not code: it is taken over.
 */
function checkPreimageScript(
  preimage: unknown, state: string | null, artifact: RunarArtifact | undefined, constructorArgs: unknown[],
  methodName: string, bindingName: string,
): void {
  const script = scriptCodeScript(preimageField('extractScriptCode', preimage));
  const refuse = (reason: string): never => { throw new OnChainUnverifiableError(methodName, bindingName, reason); };
  if (!artifact) return refuse("the artifact is needed to compare the preimage's scriptCode with the contract's script");
  let expected: string;
  try {
    const contract = new RunarContract(artifact, constructorArgs);
    const inscription = parseInscriptionEnvelope(script ?? '');
    if (inscription) contract.withInscription(inscription);
    expected = contract.preimageScript(methodName, bindingName, state === null ? '' : `6a${state}`).toLowerCase();
  } catch (e) {
    return refuse(`the contract's script cannot be built: ${(e as Error).message}`);
  }
  if (script !== expected) refuse("the preimage's scriptCode is not the script of this contract");
}

function bin2numBigInt(hex: string): bigint {
  if (!hex || hex.length === 0) return 0n;
  const bytes: number[] = [];
  for (let i = 0; i < hex.length; i += 2) {
    bytes.push(parseInt(hex.slice(i, i + 2), 16));
  }
  if (bytes.length === 0) return 0n;

  const negative = (bytes[bytes.length - 1]! & 0x80) !== 0;
  if (negative) {
    bytes[bytes.length - 1]! &= 0x7f;
  }

  let result = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    result = (result << 8n) | BigInt(bytes[i]!);
  }

  return negative ? -result : result;
}
