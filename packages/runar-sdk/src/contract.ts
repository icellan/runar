// ---------------------------------------------------------------------------
// runar-sdk/contract.ts — Main contract runtime wrapper
// ---------------------------------------------------------------------------

import type { RunarArtifact, ABIMethod, StateField } from 'runar-ir-schema';
import { InputLimits, pqPubKeyParams, pqPubKeyParamError, SCRIPT_CODE_UNDECIDED, SCRIPT_CODE_WHOLE } from 'runar-ir-schema';
import { assertScriptHexUnderLimit, InvalidConstructorArgError, MalformedScriptError, WitnessValueMissingError } from './errors.js';
import type { Provider } from './providers/provider.js';
import { txToTransactionData } from './providers/provider.js';
import type { Signer } from './signers/signer.js';
import type { TransactionData, UTXO, DeployOptions, CallOptions, PreparedCall, CallResult, CallContinuation } from './types.js';
import type { Inscription } from './ordinals/types.js';
import { buildDeployTransaction, selectUtxos } from './deployment.js';
import { buildCallTransaction, callTxVersion, resolveInputSequence, terminalFeeBound, TERMINAL_FEE_FLOOR_SATS } from './calling.js';
import { serializeState, extractStateFromScript, findLastOpReturn, assertFixedWidthValue, checkFixedArrayShape } from './state.js';
import { assertPlaceholderByte } from './slot-layout.js';
import { computeOpPushTx, computeOpPushTxPreimage } from './oppushtx.js';
import { assertChangeAddressMatchesCovenantKey, buildP2PKHScript, fundingSignerNeedsChangeAddress, extractConstructorArgs, isDeployedFromArtifact, isHexBytes } from './script-utils.js';
import { computeNewStateAndDataOutputs } from './anf-interpreter.js';
import type { OrderedOutputEntry } from './anf-interpreter.js';
import { buildInscriptionEnvelope, parseInscriptionEnvelope } from './ordinals/envelope.js';
import { Utils, Hash, Transaction as BsvTransaction, LockingScript, UnlockingScript, Spend } from '@bsv/sdk';
import { WalletProvider } from './providers/wallet-provider.js';
import { detachUnlockingScript } from './spend-safety.js';
import { isChecksigFormatOrEmpty } from './der.js';
import { assertUnsoundPrimitivesAcknowledged } from './unsound-primitives.js';
import { assertNoPublishedTestKey } from './test-key-guard.js';
import { isSdkSuppliedParam } from './sdk-params.js';

/**
 * Deep-review finding C8: opt-out for `finalizeCall`'s pre-broadcast local
 * dry-run, plus the internal field that carries it from `prepareCall` to
 * `finalizeCall`.
 *
 * This augments (does not redeclare) `CallOptions`/`PreparedCall` from
 * `./types.js` — kept here rather than in types.ts so this change stays
 * scoped to contract.ts, its only reader/writer, while that file is being
 * edited concurrently by other work in this tree.
 */
declare module './types.js' {
  interface CallOptions {
    /**
     * Run a local pre-broadcast Spend dry-run of the primary contract input
     * before `finalizeCall` broadcasts (deep-review C8). The dry-run replays
     * the fully-signed input through @bsv/sdk's production `Spend`
     * interpreter (real BIP-143, real OP_CHECKSIG) and throws instead of
     * broadcasting when the input would be rejected on-chain.
     *
     * **Default: OFF (opt-in).** C8 asked for this to default ON, and that is
     * still the goal — but it is not yet safe to. Flipping the internal
     * default to ON (F-360 investigation, 2026-10) shows 11 pre-existing tests
     * across 5 files (`sdk-fixes.test.ts`, `intent-witness-values.test.ts`,
     * `c19-multisig-sighash-digest.test.ts`, `c20-c27-branch-semantics.test.ts`,
     * `f045-token-wallet-signs-broadcast-tx.test.ts`) start failing their
     * broadcast with "The clean stack rule requires exactly one item to be on
     * the stack after script execution" — synthetic/stub artifacts whose
     * scripts were never written to consume every item they push, because
     * those tests assert something else about the broadcast tx and have
     * nothing to do with on-chain validity. The dry-run's verdict on them is
     * CORRECT (the production `Spend` engine would reject the same bytes on a
     * real network) — turning it on by default would just break those tests,
     * not uncover a modelling bug, so it stays opt-in until those 11 fixtures
     * are made clean-stack-valid (or explicitly opted out) and
     * `dryRunContractInput` agrees with `runStatefulSpend` on every
     * `witnesses/real-crypto/*.json` accept case.
     *
     * `Auction.bid()` was previously (through 2026-10) cited here as a case
     * where this dry-run FALSELY rejects a legitimate call that the
     * independent real-crypto oracle (`conformance/witnesses/real-crypto/
     * auction.json`, driven via `runStatefulSpend`) ACCEPTS. That claim was
     * wrong on two counts (F-360): `runStatefulSpend` itself calls
     * `contract.call(..., { dryRun: true })` (`real-crypto-execution.ts`), so
     * it is structurally incapable of reporting "accept" for anything THIS
     * dry-run rejects — the oracle is not independent of it, and can never be
     * used to prove a disagreement exists. And empirically, `Auction.bid()`
     * signed by a real `LocalSigner` does not get rejected by the dry-run
     * today (`codeseparator-signing.test.ts`, "F-360" describe block) — there
     * never was a disagreement to point to, on top of the oracle being unable
     * to show one either way.
     *
     * For a FAIL-CLOSED pre-broadcast gate a false rejection is worse than the
     * hole it closes: it would block legitimate calls and strand funds. So the
     * capability stays opt-in until the 11 fixtures above are resolved and the
     * real-crypto accept corpus agrees, as described above.
     *
     * Set `true` to opt in. Do not enable it for setups the local harness
     * cannot model — e.g. a covenant whose correctness depends on OTHER
     * inputs' final scripts that aren't known yet at `finalizeCall` time
     * (multi-party assembly finished by a later step), or a
     * deliberately-invalid tx built for negative testing.
     */
    dryRun?: boolean;
  }
  interface PreparedCall {
    /** @internal C8 — carries CallOptions.dryRun into finalizeCall. */
    _dryRun: boolean;
  }
}

/**
 * Producer-side marker (issue #106) for the deliberately-empty branch of an
 * OR-CHECKSIG method — `checkSig(sigA, pkA) || checkSig(sigB, pkB)`, where
 * `||` short-circuits (NEW-014), so the second `OP_CHECKSIG` runs only when the
 * first branch FAILS — and when it does, the first ran with a non-empty
 * signature. Only the
 * matching branch supplies a real signature; the failing branch MUST push an
 * empty signature (OP_0) or BIP146 NULLFAIL rejects the whole spend.
 *
 * Pass `EMPTY_SIG` as the call arg for the non-matching `Sig` slot: the SDK
 * pushes OP_0 for it and never signs it, distinct from `null` (auto-sign) and
 * an explicit hex-bytes value. Coexists with `null` at the same call —
 * `call('execute', [null, EMPTY_SIG])` signs only slot 0.
 *
 * Uses the global symbol registry so identity holds across duplicate module
 * instances (bundlers).
 */
export const EMPTY_SIG: unique symbol = Symbol.for('runar.sdk.emptySig');

/**
 * Deep-review finding C29: `PreparedCall` hands the caller a live, mutable
 * `Transaction` (`prepared.tx`) with no consume guard. `finalizeCall`
 * mutates `prepared.tx.inputs[0].unlockingScript` in place and broadcasts —
 * nothing stops the SAME `PreparedCall` from being finalized a second time
 * against a tx that has already been consumed (and, on a real network,
 * already spent), producing signatures that no longer correspond to a
 * fresh, still-live UTXO.
 *
 * Tracked by object identity (not a field on `PreparedCall` itself) so the
 * public shape stays untouched — a `WeakSet` also lets consumed entries be
 * garbage-collected once the caller drops its reference. Full
 * freezing/defensive-copying of `prepared.tx` was considered but rejected:
 * `finalizeCall` itself must mutate `prepared.tx` in place to insert the
 * final unlocking script, so freezing the object would break the one
 * caller that legitimately needs to write to it.
 */
const consumedPreparedCalls = new WeakSet<PreparedCall>();

/** Type guard: is this call arg the {@link EMPTY_SIG} marker (issue #106)? */
export function isEmptySig(value: unknown): value is typeof EMPTY_SIG {
  return value === EMPTY_SIG;
}

/**
 * True when the locking script looks like OR-CHECKSIG (OP_BOOLOR + OP_CHECKSIG)
 * rather than plain multi-sig (OP_CHECKMULTISIG and no OP_CHECKSIG). Used to
 * scope the multi-null-Sig soft warning so genuine checkMultiSig unlocks are
 * not spammed.
 *
 * Exported for unit tests.
 */
export function isLikelyOrCheckSigMethod(artifact: {
  asm?: string;
  script?: string;
  scriptHex?: string;
}): boolean {
  // F-0396: OP_CHECKMULTISIG in the script does not rule the shape out. In
  // `checkMultiSig(...) || checkSig(...)` the failing multisig arm needs empty
  // signatures too. A script with OP_CHECKMULTISIG alone matches neither test.
  const asm = (artifact.asm ?? '').toUpperCase();
  if (asm.includes('OP_BOOLOR') && asm.includes('OP_CHECKSIG')) {
    return true;
  }
  // NEW-014: `||` no longer lowers to OP_BOOLOR — it lowers to real
  // OP_IF / OP_ELSE / OP_ENDIF control flow. The NULLFAIL hazard SURVIVES that
  // change: when the FIRST branch fails, its OP_CHECKSIG has already run with a
  // non-empty signature, which is exactly what BIP146 rejects. Short-circuiting
  // only removes the hazard when the first branch succeeds, so this warning
  // must still fire for the branch-shaped form.
  if (asm.includes('OP_IF') && asm.includes('OP_CHECKSIG')) {
    return true;
  }
  // Fall back to hex when ASM is missing: OP_CHECKMULTISIG=0xae, OP_BOOLOR=0x9a
  const hex = (artifact.script ?? artifact.scriptHex ?? '').toLowerCase();
  if (hex.includes('ae') || hex.includes('af')) {
    // May false-positive inside push data; prefer ASM. If ASM empty and we see
    // ae, treat as multi-sig (safe: suppresses warning for MultiSig contracts).
    if (!asm) return false;
  }
  return false;
}

/**
 * Invalidate the @bsv/sdk Transaction's serialization caches after
 * directly modifying inputs/outputs. The SDK caches toHex()/toBinary()
 * results and only invalidates them through addInput/addOutput.
 */
function invalidateTxCache(tx: BsvTransaction): void {
  const t = tx as unknown as Record<string, unknown>;
  t.hexCache = undefined;
  t.rawBytesCache = undefined;
  t.cachedHash = undefined;
}

/**
 * The one ByteString parameter name whose `null` argument is auto-resolved to
 * the serialized outpoints of every input (deep-review finding G6). Must match
 * Go's `AutoPrevoutsParamName` and the Rust/Python/Ruby/Zig/Java equivalents —
 * this name is a cross-tier calling convention, not a per-tier ergonomic.
 */
const AUTO_PREVOUTS_PARAM_NAME = 'allPrevouts';

/** Finding G6: null is not auto-resolved for any other ByteString param. */
function nullByteStringArgError(name: string, index: number): Error {
  return new Error(
    `RunarContract.prepareCall: null arg for ByteString param ` +
      `'${name}' (index ${index}): null is only auto-resolved for ` +
      `Sig (auto-signed), PubKey (taken from the signer), SigHashPreimage, ` +
      `and the '${AUTO_PREVOUTS_PARAM_NAME}' outpoint slot. Pass an explicit ` +
      `value (hex string, or '' for an empty ByteString).`,
  );
}

/** Every input's outpoint (txid LE || vout LE), the value of `allPrevouts`. */
function serializeOutpoints(tx: BsvTransaction): string {
  let hex = '';
  for (const inp of tx.inputs) {
    const txidLE = inp.sourceTXID!.match(/.{2}/g)!.reverse().join('');
    const voutLE = inp.sourceOutputIndex.toString(16).padStart(8, '0')
      .match(/.{2}/g)!.reverse().join('');
    hex += txidLE + voutLE;
  }
  return hex;
}

/**
 * Decode the value of every EQUALITY `verify_code_part_len` pin in a compiled
 * script.
 *
 * The compiler emits the pin as a fixed-width, unambiguous nine-byte run:
 *
 *     76 | 04 LL LL LL LL | 81 | (9c | a2) | 69
 *     OP_DUP  <len LE32>    OP_BIN2NUM  cmp  OP_VERIFY
 *
 * `9c` is OP_NUMEQUAL — an exact pin, the only variant a longer code part can
 * violate. `a2` is OP_GREATERTHANOREQUAL, a lower bound that extra bytes
 * satisfy, so it is deliberately not returned here.
 *
 * Read from the emitted TEMPLATE rather than from a built code script: the
 * template holds OP_0 placeholders where constructor args go, so no
 * caller-supplied byte string can be mistaken for a pin.
 */
/**
 * N-051 — write the deployed code-part length into every `codePartLenSlots`
 * field of a spliced code script.
 *
 * The compiler cannot know the deployed length of a code part that bakes a
 * variable-width readonly constructor arg (a ByteString, a bigint), so the
 * `SIZE(_codePart)` equality pin carries a 4-byte little-endian field the SDK
 * fills in. The field is fixed-width, so writing it changes no length and no
 * offset. A wrong or missing value is fail-safe on chain (honest spends fail
 * OP_NUMEQUAL); it is never a lower bound.
 *
 * @param spliced     the template with every OP_0 placeholder substituted
 * @param subs        those substitutions, by TEMPLATE byte offset (each
 *                    replaced one placeholder byte with `encoded`)
 * @param codePartLen the deployed code-part length in bytes, including any
 *                    inscription envelope (it is part of `_codePart`)
 */
export function patchCodePartLenSlots(
  artifact: RunarArtifact,
  spliced: string,
  subs: ReadonlyArray<{ byteOffset: number; encoded: string }>,
  codePartLen: number,
): string {
  const slots = artifact.codePartLenSlots;
  if (!slots || slots.length === 0) return spliced;
  if (!Number.isInteger(codePartLen) || codePartLen < 0 || codePartLen > 0x7fffffff) {
    throw new Error(`patchCodePartLenSlots: code part length ${codePartLen} does not fit the 4-byte pin field`);
  }
  let le = '';
  for (let i = 0; i < 4; i++) le += ((codePartLen >>> (8 * i)) & 0xff).toString(16).padStart(2, '0');
  let out = spliced;
  for (const slot of slots) {
    const off = slot.byteOffset;
    // The template must carry `04 <4 bytes> OP_BIN2NUM OP_NUMEQUAL OP_VERIFY`
    // here; anything else means the descriptor does not describe this script.
    if (
      artifact.script.slice((off - 1) * 2, off * 2) !== '04' ||
      artifact.script.slice((off + 4) * 2, (off + 7) * 2) !== '819c69'
    ) {
      throw new Error(
        `patchCodePartLenSlots: ${artifact.contractName} codePartLenSlots entry at byteOffset ${off} ` +
          `does not point at a verify_code_part_len length field (corrupted or mismatched artifact)`,
      );
    }
    let shift = 0;
    for (const s of subs) {
      if (s.byteOffset < off) shift += s.encoded.length / 2 - 1;
    }
    const at = (off + shift) * 2;
    out = out.slice(0, at) + le + out.slice(at + 8);
  }
  return out;
}

/**
 * R67: BIP-143's `scriptCode` preimage field is a Bitcoin CompactSize-prefixed
 * script (same encoding as a transaction's `scriptSig`/`scriptPubKey` length),
 * which is exactly what `extractScriptCode` extracts on-chain
 * (`05-stack-lower.ts`'s `preimage[104 .. len-52]` spans the varint AND the
 * script bytes together — there is no separate trim step). Used to build the
 * REAL off-chain `scriptCode` mock passed to the ANF interpreter, below.
 */
function compactSizeHex(byteLen: number): string {
  const le = (n: number, width: number): string => {
    let out = '';
    for (let i = 0; i < width; i++) out += ((n >>> (8 * i)) & 0xff).toString(16).padStart(2, '0');
    return out;
  };
  if (byteLen < 0xfd) return byteLen.toString(16).padStart(2, '0');
  if (byteLen <= 0xffff) return 'fd' + le(byteLen, 2);
  return 'fe' + le(byteLen, 4);
}

function decodeExactCodePartLenPins(scriptHex: string): number[] {
  const values: number[] = [];
  for (let i = 0; i + 18 <= scriptHex.length; i += 2) {
    const seq = scriptHex.slice(i, i + 18);
    if (!seq.startsWith('7604')) continue;
    if (seq.slice(12, 14) !== '81') continue;
    if (seq.slice(14, 16) !== '9c') continue;
    if (seq.slice(16, 18) !== '69') continue;
    values.push(parseInt(seq.slice(4, 12).match(/../g)!.reverse().join(''), 16));
  }
  return values;
}

/**
 * Deep-review finding C8: offline dry-run of ONE input of a fully-assembled
 * tx through @bsv/sdk's production `Spend` interpreter (real `OP_CHECKSIG`,
 * real BIP-143). Used by `finalizeCall` to fail closed on a script-invalid
 * (or, via its caller, underfunded) tx BEFORE it reaches `provider.broadcast`.
 *
 * Deliberately self-contained rather than imported from `multi-contract.ts`
 * (which already has an equivalent `dryRunMultiContractInput`): that module
 * imports `encodeArg`/`encodePushData`/`encodeScriptNumber` FROM this file,
 * so importing back from it here would create a contract.ts <-> multi-contract.ts
 * import cycle. Keep both thin wrappers in sync if `Spend`'s constructor shape
 * ever changes.
 */
function dryRunContractInput(
  tx: BsvTransaction,
  inputIndex: number,
  utxoScriptHex: string,
  utxoSatoshis: number,
): { valid: boolean; error?: string } {
  const input = tx.inputs[inputIndex];
  if (!input) return { valid: false, error: `no input at index ${inputIndex}` };
  // `otherInputs` feeds BIP-143's hashPrevouts/hashSequence, so what it
  // contains matters: it must be exactly the OTHER inputs (current one
  // excluded), in their original relative order, or the input's
  // OP_CHECKSIG(VERIFY) fails for a perfectly valid transaction — a false
  // rejection, which for a fail-closed pre-broadcast gate is worse than the
  // hole C8 closes. Normalize to exactly the projection the proven harnesses
  // use (`validateSpend` in the SDK spend tests and `runStatefulSpend` in
  // runar-testing's real-crypto oracle, both of which agree with the
  // network).
  //
  // P2 (testing-gap remediation): the per-entry stubbing below
  // (`unlockingScript`/`sourceSatoshis`/`lockingScript`, and each entry's
  // own re-indexed `inputIndex`) is belt-and-braces, not load-bearing for
  // the sighash — `TransactionSignature.formatBip143` (the function `Spend`
  // delegates to) only ever reads `sourceTXID`, `sourceOutputIndex`, and
  // `sequence` off each `otherInputs` entry. Verified equivalent to
  // `providers/mock.ts`'s `validateBroadcastTx`, which passes the raw
  // filtered `tx.inputs` slice straight through with none of this stubbing —
  // both produce an identical sighash as long as the filter excludes exactly
  // the current input and preserves order, which both do. Keep both thin
  // wrappers in sync if `TransactionSignature`'s field usage ever changes.
  const otherInputs = tx.inputs
    .filter((_, i) => i !== inputIndex)
    .map((inp, idx) => ({
      inputIndex: idx >= inputIndex ? idx + 1 : idx,
      sourceOutputIndex: inp.sourceOutputIndex,
      sourceTXID: inp.sourceTXID!,
      sequence: inp.sequence,
      unlockingScript: undefined as never,
      sourceSatoshis: 0,
      lockingScript: LockingScript.fromHex(''),
    }));
  try {
    const spend = new Spend({
      sourceTXID: input.sourceTXID!,
      sourceOutputIndex: input.sourceOutputIndex,
      sourceSatoshis: utxoSatoshis,
      lockingScript: LockingScript.fromHex(utxoScriptHex),
      transactionVersion: tx.version,
      otherInputs: otherInputs as unknown as ConstructorParameters<typeof Spend>[0]['otherInputs'],
      outputs: tx.outputs,
      inputIndex,
      // NEW-005: `Spend` mutates the script it executes in place, so it must
      // never be handed the live in-flight input's own object — the dry-run
      // would corrupt every evaluation that follows it (including
      // `MockProvider.validateBroadcastTx`, one line later in `finalizeCall`).
      // See spend-safety.ts.
      unlockingScript: detachUnlockingScript(input.unlockingScript!),
      inputSequence: input.sequence ?? 0xffffffff,
      lockTime: tx.lockTime,
    });
    // P2: @bsv/sdk's `Spend.validate()` never actually returns `false` —
    // every failure path throws `ScriptEvaluationError` instead, so this
    // line always returns `{ valid: true }` when reached; every rejection
    // exits through the `catch` below. The `!!` is defensive belt-and-
    // braces in case a future @bsv/sdk version reverts to a boolean.
    return { valid: !!spend.validate() };
  } catch (e) {
    return { valid: false, error: e instanceof Error ? e.message : String(e) };
  }
}

/**
 * Walk a hex-encoded script and return the byte offsets of every
 * OP_CODESEPARATOR (0xab) that sits at a real opcode boundary (i.e. not inside
 * push-data). Correctly skips all BSV push opcodes (0x01..0x4b,
 * OP_PUSHDATA1/2/4).
 *
 * Used by getSubscriptForSigning to recover the true on-chain byte offsets when
 * the in-memory constructor args don't reflect what was actually baked into the
 * locking script (e.g. after fromTxid populates dummy placeholders).
 */
export function findCodesepOffsets(scriptHex: string): number[] {
  const out: number[] = [];
  let off = 0;
  const n = scriptHex.length;
  const b = (i: number): number => {
    const v = parseInt(scriptHex.slice(i, i + 2), 16);
    return Number.isNaN(v) ? 0 : v;
  };
  while (off + 2 <= n) {
    const op = b(off);
    const bytePos = off / 2;
    if (op === 0xab) {
      out.push(bytePos);
      off += 2;
    } else if (op >= 0x01 && op <= 0x4b) {
      off += 2 + op * 2;
    } else if (op === 0x4c) {
      if (off + 4 > n) break;
      const pushLen = b(off + 2);
      off += 4 + pushLen * 2;
    } else if (op === 0x4d) {
      if (off + 6 > n) break;
      const lo = b(off + 2);
      const hi = b(off + 4);
      const pushLen = lo | (hi << 8);
      off += 6 + pushLen * 2;
    } else if (op === 0x4e) {
      if (off + 10 > n) break;
      const b0 = b(off + 2);
      const b1 = b(off + 4);
      const b2 = b(off + 6);
      const b3 = b(off + 8);
      // >>> 0 forces uint32: with b3 >= 0x80 the signed OR result is negative,
      // which would walk the cursor backwards and never terminate the scan.
      const pushLen = (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;
      // A declared push length past the script end means a malformed script;
      // stop scanning rather than skipping into nothing.
      if (pushLen > (n - off - 10) / 2) break;
      off += 10 + pushLen * 2;
    } else {
      off += 2;
    }
  }
  return out;
}

/**
 * Runtime wrapper for a compiled Runar contract.
 *
 * Handles deployment, method invocation, state tracking, and script
 * construction. Works with any Provider and Signer implementation.
 *
 * ```ts
 * const artifact = JSON.parse(fs.readFileSync('./artifacts/Counter.json', 'utf8'));
 * const contract = new RunarContract(artifact, [0n]); // constructor args
 * const { txid } = await contract.deploy(provider, signer, { satoshis: 10000 });
 * ```
 */
export class RunarContract {
  readonly artifact: RunarArtifact;
  /**
   * Constructor arguments for the contract, typed as `unknown[]` because
   * they can be any of the Runar primitive types: `bigint`, `boolean`,
   * `ByteString` (hex string), `PubKey` (hex string), etc. TypeScript
   * generics are not practical here since the types depend on the specific
   * contract being used and are only known at runtime from the ABI.
   */
  private readonly constructorArgs: unknown[];
  private _state: Record<string, unknown> = {};
  private _codeScript: string | null = null;
  private _inscription: Inscription | null = null;
  private currentUtxo: UTXO | null = null;
  /** Returns the current UTXO tracked by this contract, if any. */
  getUtxo(): UTXO | null { return this.currentUtxo; }
  private _provider: Provider | null = null;
  private _signer: Signer | null = null;
  /**
   * Witness values for intent-covenant intrinsic auto-injected params.
   * `_prevOutScript_<i>` values are stored per-input-index in `_prevOutScripts`;
   * `_serialisedOutputs` is stored in `_serialisedOutputs`. Both are hex strings
   * (normalized in the setters). Read by the call-builder when assembling the
   * unlocking script for methods that use `extractPrevOutputScript` /
   * `requireOutputP2PKH`.
   */
  private _prevOutScripts: Map<number, string> = new Map();
  private _serialisedOutputs: string | null = null;

  constructor(artifact: RunarArtifact, constructorArgs: unknown[]) {
    this.artifact = artifact;
    this.constructorArgs = constructorArgs;

    // Fail closed on a malformed artifact rather than crash a few lines down
    // with a generic "Cannot read properties of null" TypeError. A conforming
    // producer always emits an array here (possibly empty); a non-array
    // (e.g. a pre-fix Go artifact that serialized a zero-parameter
    // constructor as `null` — see N-067) means the wire data itself is not
    // trustworthy, so this refuses rather than silently normalizing to [].
    if (!Array.isArray(artifact.abi.constructor.params)) {
      throw new Error(
        `RunarContract: malformed artifact for ${artifact.contractName}: abi.constructor.params must be an array, got ${JSON.stringify(artifact.abi.constructor.params)}`,
      );
    }

    // Validate constructor args match ABI
    const expected = artifact.abi.constructor.params.length;
    if (constructorArgs.length !== expected) {
      throw new Error(
        `RunarContract: expected ${expected} constructor args for ${artifact.contractName}, got ${constructorArgs.length}`,
      );
    }

    if (!restoringFromUtxo) {
      constructorArgs = checkByteStringCtorArgs(artifact, constructorArgs);
      // F-0162: numeric / boolean params take native values; null is refused for every type.
      artifact.abi.constructor.params.forEach((p, i) => {
        const problem = typedArgProblem(p.type, constructorArgs[i], true);
        if (problem !== null) {
          throw new InvalidConstructorArgError(
            `RunarContract: constructor arg '${p.name}' (${p.type}) of ${artifact.contractName} ${problem}`,
          );
        }
      });
      this.constructorArgs = constructorArgs;
      checkPqPubKeyCtorArgs(artifact, constructorArgs);
    }

    // Initialize state from constructor args for stateful contracts.
    // F-0182: a field with `initialValue` takes its compile-time default; any
    // other field is seeded from `constructorArgs[ctorParamIndex]`, the
    // compiler-declared argument position. Neither `index` (a declaration
    // position that counts initialized properties) nor a name match (the
    // constructor parameter may be named differently, or even cross another
    // property) identifies the argument, so a field that carries neither is
    // refused rather than guessed.
    if (artifact.stateFields && artifact.stateFields.length > 0) {
      for (const field of artifact.stateFields) {
        const fa = (field as { fixedArray?: { elementType: string; length: number; syntheticNames: string[] } }).fixedArray;
        const rawInit = (field as { initialValue?: unknown }).initialValue;
        // `initialValue: null` is the same as absent (as in every other tier).
        const hasInit = rawInit !== undefined && rawInit !== null;
        const hasCpi = (field as { ctorParamIndex?: unknown }).ctorParamIndex !== undefined;
        if (hasInit && hasCpi) {
          // Checked before the FixedArray branch so the rule is the same for
          // every field shape (and in every tier).
          if (!restoringFromUtxo) {
            throw new Error(
              `RunarContract: state field '${field.name}' of ${artifact.contractName} ` +
                `carries both initialValue and ctorParamIndex; the artifact is malformed`,
            );
          }
          continue;
        }
        if (fa) {
          // FixedArray state field. The assembler stores `initialValue`
          // (when every element has a compile-time default) as a real
          // JS array of element values — no more stringified-tuple
          // parsing. For nested arrays the stored value is a nested
          // JS array mirroring the declared shape. Leaf values may
          // still be bigint-as-string when the artifact was loaded
          // via a plain JSON import without the custom reviver, so
          // walk the tree and revive each leaf.
          if (Array.isArray(rawInit)) {
            this._state[field.name] = reviveNestedValue(rawInit, field.type);
            continue;
          }
          // A constructor parameter can never be a FixedArray, so no
          // constructor argument can seed one.
          if (!restoringFromUtxo) {
            throw new Error(
              `RunarContract: FixedArray state field '${field.name}' of ${artifact.contractName} ` +
                `has no array initialValue; a constructor parameter cannot be a FixedArray, ` +
                `so no constructor argument can seed it`,
            );
          }
          continue;
        }
        const seed = stateFieldSeedIndex(field, constructorArgs.length);
        if (seed.kind === 'init') {
          // Property has a compile-time default value.
          // Revive BigInt strings ("0n") that occur when artifacts are loaded
          // via plain JSON import (without the bigintReviver).
          this._state[field.name] = reviveJsonValue(rawInit, field.type);
        } else if (seed.kind === 'arg') {
          this._state[field.name] = constructorArgs[seed.index];
        } else if (!restoringFromUtxo) {
          // fromUtxo replaces the whole state with what it decodes from the
          // chain, so only a fresh contract needs the seed.
          throw new Error(`RunarContract: state field '${field.name}' of ${artifact.contractName} ${seed.problem}`);
        }
      }
    }
  }

  // -------------------------------------------------------------------------
  // Connection
  // -------------------------------------------------------------------------

  /**
   * Store a provider and signer on this contract so they don't need to be
   * passed to every `deploy()` and `call()` invocation.
   */
  connect(provider: Provider, signer: Signer): void {
    this._provider = provider;
    this._signer = signer;
  }

  // -------------------------------------------------------------------------
  // Ordinals
  // -------------------------------------------------------------------------

  /**
   * Attach a 1sat ordinals inscription to this contract. The inscription
   * envelope is injected into the locking script between the compiled code
   * and the state section (if any). Once deployed, the inscription is
   * immutable — it persists identically across all state transitions.
   *
   * ```ts
   * contract.withInscription({ contentType: 'image/png', data: pngHex });
   * ```
   *
   * N-043 — THROWS when the envelope would break the contract's own
   * `SIZE(_codePart)` pin. A stateful contract with a variable-length state
   * section carries an equality pin on the deployed code-part length, and the
   * envelope lands INSIDE the code part (see `getCodePartHex`). The compiler
   * bakes that number before any inscription exists, so the pinned length and
   * the real one differ by the envelope's size and every honest spend aborts
   * at OP_VERIFY — with the funds already committed. Refusing here turns a
   * permanent, silent lock into a loud error before a single satoshi moves.
   */
  withInscription(inscription: Inscription): this {
    const previous = this._inscription;
    this._inscription = inscription;
    try {
      this.assertCodePartLengthPinHonoured();
    } catch (err) {
      this._inscription = previous;
      throw err;
    }
    return this;
  }

  /**
   * Verify that every equality `verify_code_part_len` pin the compiler baked
   * into this artifact still describes the code part this contract produces.
   *
   * The check is the invariant itself, not a restatement of the compiler's
   * derivation: it decodes the pinned number straight out of the emitted
   * template and compares it to `getCodePartHex()`. So it permits every
   * combination that actually works — a stateless contract or a fixed-size
   * state layout carries no pin at all, and a lower-bound pin is satisfied by
   * a longer code part — and rejects only the shape that would lock funds.
   */
  private assertCodePartLengthPinHonoured(): void {
    // Decode from the code this contract really deploys: a deploy-time pin
    // (N-051 `codePartLenSlots`) is patched to the inscribed length there.
    const pinned = decodeExactCodePartLenPins(this.buildCodeScript());
    if (pinned.length === 0) return;
    const actual = this.getCodePartHex().length / 2;
    for (const value of pinned) {
      if (value === actual) continue;
      throw new Error(
        `RunarContract.withInscription: ${this.artifact.contractName} pins ` +
          `SIZE(_codePart) == ${value}, but with this inscription attached the ` +
          `code part is ${actual} bytes. Deploying it would make every spend ` +
          `fail OP_VERIFY and lock the contract's funds permanently. An ` +
          `inscription cannot be attached to a stateful contract with a ` +
          `variable-length state section: the envelope is part of the code ` +
          `part, and its length is not known when the pin is compiled.`,
      );
    }
  }

  /** Returns the current inscription, if any. */
  get inscription(): Inscription | null {
    return this._inscription;
  }

  /**
   * Resolve provider/signer: explicit args win, then connected, then error.
   */
  private resolveProviderSigner(
    provider?: Provider,
    signer?: Signer,
  ): { provider: Provider; signer: Signer } {
    const p = provider ?? this._provider;
    const s = signer ?? this._signer;
    if (!p || !s) {
      throw new Error(
        'No provider/signer available. Call connect() or pass them explicitly.',
      );
    }
    return { provider: p, signer: s };
  }

  // -------------------------------------------------------------------------
  // Deployment
  // -------------------------------------------------------------------------

  /**
   * Deploy the contract by creating a UTXO with the locking script.
   *
   * Provider and signer can be passed explicitly or omitted to use
   * the ones stored via `connect()`.
   */
  async deploy(options: DeployOptions): Promise<{ txid: string; tx: TransactionData }>;
  async deploy(
    provider: Provider,
    signer: Signer,
    options: DeployOptions,
  ): Promise<{ txid: string; tx: TransactionData }>;
  async deploy(
    providerOrOptions: Provider | DeployOptions,
    maybeSigner?: Signer,
    maybeOptions?: DeployOptions,
  ): Promise<{ txid: string; tx: TransactionData }> {
    let provider: Provider;
    let signer: Signer;
    let options: DeployOptions;

    if (maybeSigner !== undefined && maybeOptions !== undefined) {
      // Explicit: deploy(provider, signer, options)
      provider = providerOrOptions as Provider;
      signer = maybeSigner;
      options = maybeOptions;
    } else if (
      typeof providerOrOptions === 'object' &&
      !('getUtxos' in providerOrOptions)
    ) {
      // Connected: deploy(options)
      const resolved = this.resolveProviderSigner();
      provider = resolved.provider;
      signer = resolved.signer;
      options = providerOrOptions as DeployOptions;
    } else {
      throw new Error(
        'RunarContract.deploy: invalid arguments. Pass (options) or (provider, signer, options).',
      );
    }

    // F-0072: the coins that pay are the funding signer's, so look them up at
    // its address and never guess who gets the change.
    if (options.fundingSigner && !options.changeAddress) {
      throw new Error(fundingSignerNeedsChangeAddress('RunarContract.deploy'));
    }
    const fundingSigner = options.fundingSigner ?? signer;
    const address = await fundingSigner.getAddress();
    const changeAddress = options.changeAddress ?? address;
    assertNoPublishedTestKey(provider.getNetwork(), address, changeAddress, `${this.artifact.contractName}.deploy`);
    const deploySatoshis = options.satoshis ?? 1;
    const lockingScript = this.getLockingScript();

    // DoS-bound: reject pathological scripts BEFORE any signing / broadcast.
    assertScriptHexUnderLimit(
      lockingScript,
      InputLimits.MAX_SCRIPT_BYTES,
      `${this.artifact.contractName}.deploy`,
    );

    // R-062: and refuse to fund a script reaching a builtin the compiler does
    // not claim is sound unless the caller says so here, in the same breath as
    // the money. Same position as the guard above — before any signing or
    // broadcast.
    assertUnsoundPrimitivesAcknowledged(
      this.artifact,
      options.acknowledgeUnsound,
      `${this.artifact.contractName}.deploy`,
    );

    // Fetch fee rate and funding UTXOs
    const feeRate = await provider.getFeeRate();
    const allUtxos = await provider.getUtxos(address);
    if (allUtxos.length === 0) {
      throw new Error(`RunarContract.deploy: no UTXOs found for address ${address}`);
    }
    const utxos = selectUtxos(allUtxos, deploySatoshis, lockingScript.length / 2, feeRate);

    // Build the deploy transaction
    const changeScript = buildP2PKHScript(changeAddress);
    const { tx, inputCount } = buildDeployTransaction(
      lockingScript,
      utxos,
      deploySatoshis,
      changeAddress,
      changeScript,
      feeRate,
    );

    // Sign all inputs — need unsigned hex for signer. Funding inputs are
    // signed by fundingSigner when set (issue #134): the deploy signer may not
    // own the funding coins. Defaults to the connected signer.
    const unsignedHex = tx.toHex();
    for (let i = 0; i < inputCount; i++) {
      const utxo = utxos[i]!;
      const sig = await fundingSigner.sign(unsignedHex, i, utxo.script, utxo.satoshis);
      const pubKey = await fundingSigner.getPublicKey();
      // Build P2PKH unlocking script: <sig> <pubkey>
      const unlockScript = encodePushData(sig) + encodePushData(pubKey);
      tx.inputs[i]!.unlockingScript = UnlockingScript.fromHex(unlockScript);
    }
    invalidateTxCache(tx);

    // Broadcast
    const txid = await provider.broadcast(tx);

    // Track the deployed UTXO
    this.currentUtxo = {
      txid,
      outputIndex: 0,
      satoshis: deploySatoshis,
      script: lockingScript,
    };

    const txData = await provider.getTransaction(txid).catch((err) => {
      // Audit finding C4: the fallback reports the transaction this SDK
      // actually broadcast, not an empty `inputs: []` / `outputs: []` shell
      // that reads as a real confirmed tx. The warn stays — this is
      // locally-derived, unconfirmed data.
      console.warn('Failed to fetch transaction after broadcast:', err);
      return txToTransactionData(txid, tx);
    });

    return { txid, tx: txData };
  }

  /**
   * Deploy the contract using a BRC-100 wallet. The wallet owns the coins
   * and creates the transaction itself via `createAction()`.
   *
   * Requires the contract to be connected to a `WalletProvider` (via `connect()`).
   *
   * @param options.satoshis     - Satoshis to lock in the contract output (default: 1).
   * @param options.description  - Description for the wallet action.
   */
  async deployWithWallet(options: {
    satoshis?: number;
    description?: string;
    /**
     * R-062: builtins the caller accepts despite the compiler not claiming
     * they are sound. Required — naming each one — when the artifact declares
     * `unsoundPrimitives`; ignored otherwise. Same mechanism and same error as
     * `DeployOptions.acknowledgeUnsound` on the ordinary `deploy()` path.
     */
    acknowledgeUnsound?: readonly string[];
  } = {}): Promise<{ txid: string; outputIndex: number }> {
    if (!(this._provider instanceof WalletProvider)) {
      throw new Error(
        'deployWithWallet requires a connected WalletProvider. Call connect(walletProvider, signer) first.',
      );
    }
    const walletProvider = this._provider as WalletProvider;
    const wallet = walletProvider.walletClient;
    const basket = walletProvider.basketName;

    const lockingScript = this.getLockingScript();
    const satoshis = options.satoshis ?? 1;

    // DoS-bound: reject pathological scripts BEFORE involving the wallet.
    assertScriptHexUnderLimit(
      lockingScript,
      InputLimits.MAX_SCRIPT_BYTES,
      `${this.artifact.contractName}.deployWithWallet`,
    );

    // R-062: the wallet is a SECOND funding path, and it must make the same
    // decision `deploy()` makes — refuse to fund a script reaching a builtin
    // the compiler does not claim is sound unless the caller says so here.
    // Before `createAction`, so no wallet is ever asked for the coins.
    assertUnsoundPrimitivesAcknowledged(
      this.artifact,
      options.acknowledgeUnsound,
      `${this.artifact.contractName}.deployWithWallet`,
    );

    const result = await wallet.createAction({
      description: options.description ?? 'Runar contract deployment',
      outputs: [{
        lockingScript,
        satoshis,
        outputDescription: `Deploy ${this.artifact.contractName}`,
        basket,
      }],
    });

    // Parse BEEF to find the correct vout for our locking script
    let outputIndex = 0;
    let actualSatoshis = satoshis;
    if (result.tx) {
      // N-168: this used to swallow both a BEEF parse failure and a deploy
      // broadcast failure (routing each through warnNonFatal — a
      // console.warn — while still resolving normally), the same shape
      // F-248 fixed in WalletProvider.ensureFunding. deployWithWallet's
      // entire job is to hand back a real { txid, outputIndex } for a
      // contract UTXO that exists on chain; it must not report success when
      // the wallet handed back a BEEF it could not parse, or when this
      // extra ARC push was explicitly rejected. The caller would otherwise
      // try to spend a UTXO that was never actually broadcast.
      let tx: BsvTransaction;
      try {
        tx = BsvTransaction.fromAtomicBEEF(result.tx);
      } catch (e) {
        throw new Error(
          `${this.artifact.contractName}.deployWithWallet: deploy tx BEEF returned by ` +
            `the wallet did not parse: ${e instanceof Error ? e.message : String(e)}`,
        );
      }

      for (let i = 0; i < tx.outputs.length; i++) {
        const out = tx.outputs[i]!;
        if (out.lockingScript?.toHex() === lockingScript) {
          outputIndex = i;
          actualSatoshis = out.satoshis != null ? out.satoshis : satoshis;
          break;
        }
      }
      // Cache raw hex for EF child tx builds
      const cacheTxid = result.txid || '';
      if (cacheTxid) {
        walletProvider.cacheTx(cacheTxid, tx.toHex());
      }
      // Broadcast to ARC (may already be known — that is a success path,
      // not a failure one; see checkArcAccepted).
      try {
        await walletProvider.broadcast(tx);
      } catch (e) {
        throw new Error(
          `${this.artifact.contractName}.deployWithWallet: deploy tx broadcast failed, ` +
            `the contract UTXO may not exist on-chain: ${e instanceof Error ? e.message : String(e)}`,
        );
      }
    }

    const txid = result.txid || '';

    // Track the deployed UTXO
    this.currentUtxo = {
      txid,
      outputIndex,
      satoshis: actualSatoshis,
      script: lockingScript,
    };

    return { txid, outputIndex };
  }

  // -------------------------------------------------------------------------
  // Method invocation
  // -------------------------------------------------------------------------

  /**
   * Call a public method on the contract (spend the UTXO).
   *
   * For stateful contracts, a new UTXO is created with the updated state.
   * Provider and signer can be passed explicitly or omitted to use
   * the ones stored via `connect()`.
   */
  async call(
    methodName: string,
    args: unknown[],
    options?: CallOptions,
  ): Promise<CallResult>;
  async call(
    methodName: string,
    args: unknown[],
    provider: Provider,
    signer: Signer,
    options?: CallOptions,
  ): Promise<CallResult>;
  async call(
    methodName: string,
    args: unknown[],
    providerOrOptions?: Provider | CallOptions,
    maybeSigner?: Signer,
    maybeOptions?: CallOptions,
  ): Promise<CallResult> {
    // If explicit provider/signer passed, temporarily connect them for
    // prepareCall / finalizeCall which use the connected references.
    if (maybeSigner !== undefined) {
      const prevProvider = this._provider;
      const prevSigner = this._signer;
      this._provider = providerOrOptions as Provider;
      this._signer = maybeSigner;
      try {
        const result = await this.call(methodName, args, maybeOptions);
        return result;
      } finally {
        this._provider = prevProvider;
        this._signer = prevSigner;
      }
    }

    let options: CallOptions | undefined;
    if (
      providerOrOptions === undefined ||
      (typeof providerOrOptions === 'object' &&
        !('getUtxos' in providerOrOptions))
    ) {
      options = providerOrOptions as CallOptions | undefined;
    } else {
      // providerOrOptions looks like a Provider but no signer — try connected
      const prevProvider = this._provider;
      this._provider = providerOrOptions as Provider;
      try {
        const result = await this.call(methodName, args, undefined);
        return result;
      } finally {
        this._provider = prevProvider;
      }
    }

    const prepared = await this.prepareCall(methodName, args, options);
    const signer = this._signer!;

    // Stateful contracts: checkPreimage is auto-injected at method entry, so
    // the user checkSig executes AFTER the OP_CODESEPARATOR — the sighash must
    // be computed over the subscript trimmed at that separator (issue #42: the
    // trim must land at the *real* on-chain codesep byte position, recovered by
    // getSubscriptForSigning's byte-walker).
    // Stateless contracts: the user controls statement order and may place
    // checkSig BEFORE the codesep (e.g. CovenantVault) — those must use the
    // FULL script, so the trim stays gated on the parent class. A stateful
    // contract with ZERO mutable fields (empty stateFields) still injects
    // checkPreimage at entry, so the trim is gated on `_parentStateful`
    // (artifact.parentClass), NOT `_isStateful` (issue #44).
    // F-0204: that is the rule for an artifact without `scriptCodeParams`.
    // With the field, the compiler's record decides, here as in prepareCall,
    // except that each Sig gets its own part when they do not share one.
    let mIdx = 0;
    const pubMethods = this.artifact.abi.methods.filter((m) => m.isPublic);
    if (pubMethods.length > 1) {
      const idx = pubMethods.findIndex((m) => m.name === methodName);
      if (idx >= 0) mIdx = idx;
    }
    const { sigIndices } = prepared;
    const isTrimmed = (idx: number): boolean => prepared._parentStateful
      || [sigIndices, [idx]].some((slots) => this.recordedSeparator(mIdx, 'Sig', slots) !== undefined);

    const signatures: Record<number, string> = {};
    const txHex = prepared.tx.toHex();
    for (const idx of sigIndices) {
      signatures[idx] = await signer.sign(
        txHex, 0,
        isTrimmed(idx)
          ? this.getSubscriptForSigning(prepared._contractUtxo.script, mIdx, sigIndices, idx)
          : prepared._contractUtxo.script,
        prepared._contractUtxo.satoshis,
      );
    }
    // Not finalizeCall: that one checks signatures made outside the SDK, and
    // MockSigner returns a placeholder.
    return this.finalizeCallOnce(prepared, signatures);
  }

  // -------------------------------------------------------------------------
  // prepareCall / finalizeCall — multi-signer support
  // -------------------------------------------------------------------------

  /**
   * Build the transaction for a method call without signing the primary
   * contract input's Sig params. Returns a `PreparedCall` containing the
   * BIP-143 sighash that external signers need, plus opaque internals for
   * `finalizeCall()`.
   *
   * P2PKH funding inputs and additional contract inputs ARE signed with the
   * connected signer. Only the primary contract input's Sig params are left
   * as 72-byte placeholders.
   *
   * State tracking: `prepareCall` does NOT change `state` or the tracked UTXO,
   * whether it returns or throws. The post-call state travels in the
   * PreparedCall and `finalizeCall` commits it only after a successful
   * broadcast. An abandoned PreparedCall needs no cleanup, and with several
   * outstanding PreparedCalls only the one that is broadcast moves the object.
   */
  async prepareCall(
    methodName: string,
    args: unknown[],
    options?: CallOptions,
  ): Promise<PreparedCall> {
    // D12 SDK-F1/F2: prepareCall never leaves the tracked state changed, on
    // success or on a throw. The body below derives the post-call state in
    // `this._state` (the locking-script builders read it from there); it is
    // captured into the PreparedCall and the entry state is put back. Only a
    // successful `finalizeCall` broadcast commits it. So a throw partway
    // through (fee rate, UTXO lookup, funding signer, maxFundingInputs), an
    // abandoned PreparedCall, or a second outstanding prepare all leave the
    // object at the state the chain is at, and need no cleanup.
    const entryState = { ...this._state };
    try {
      const prepared = await this.prepareCallBody(methodName, args, options);
      prepared._stateAfter = { ...this._state };
      return prepared;
    } finally {
      this._state = entryState;
    }
  }

  private async prepareCallBody(
    methodName: string,
    args: unknown[],
    options?: CallOptions,
  ): Promise<PreparedCall> {
    const { provider, signer } = this.resolveProviderSigner();
    // The state this call starts from (the body advances `this._state` to the
    // post-call state; `prepareCall` restores the entry state afterwards).
    const stateBefore = { ...this._state };
    // Funding (and terminal fee) inputs are signed by fundingSigner when set
    // (issue #134). The method's own Sig args stay with the connected signer.
    const fundingSigner = options?.fundingSigner ?? signer;

    const method = this.findMethod(methodName);
    if (!method) {
      throw new Error(
        `RunarContract.prepareCall: method '${methodName}' not found in ${this.artifact.contractName}`,
      );
    }

    const isStateful =
      this.artifact.stateFields !== undefined &&
      this.artifact.stateFields.length > 0;
    // `isStateful` (derived from non-empty stateFields) drives continuation
    // params, op_push_tx, change outputs, etc. But a StatefulSmartContract
    // with ZERO mutable fields has empty stateFields yet STILL auto-injects
    // checkPreimage at method entry — so its user checkSig runs AFTER the
    // OP_CODESEPARATOR and needs the issue-#42 subscript trim. The parentClass
    // is the authoritative signal for the trim gate (issue #44). Fall back to
    // `isStateful` for older artifacts that predate the parentClass field.
    const parentStateful =
      this.artifact.parentClass !== undefined
        ? this.artifact.parentClass === 'StatefulSmartContract'
        : isStateful;
    const methodNeedsChange = method.params.some((p) => p.name === '_changePKH');
    const methodNeedsNewAmount = method.params.some((p) => p.name === '_newAmount');
    // N-038: a SIGHASH_SINGLE stateful method continues the contract but takes
    // no `_changePKH` (BIP-143 SINGLE does not commit the change output), so
    // "has a continuation" is read from the ABI's sighash base + isTerminal,
    // not from the change param alone.
    const methodHasContinuation =
      methodNeedsChange ||
      (((method.sigHashType ?? 0x41) & 0x1f) === 0x03 && method.isTerminal !== true);
    // Whether the unlocking script is prefixed with `_codePart`. New artifacts
    // carry the authoritative `usesCodePart` flag (true for continuation
    // builders AND terminal var-length-state readers — issue #100). Older
    // artifacts lack it; fall back to the legacy rule (codePart iff continuation).
    const methodUsesCodePart = method.usesCodePart ?? methodNeedsChange;
    // F-1345: a terminal stateful method has no continuation output. Without
    // `terminalOutputs` the contract value goes back to the caller as change;
    // re-creating the contract here would report e.g. a burn that never
    // happened. Options that describe a continuation are refused. An artifact
    // without the flag keeps the continuation: absent also means "not terminal".
    const isTerminalMethod = isStateful && method.isTerminal === true;
    if (isTerminalMethod) {
      const unusable = [
        ...(options?.outputs?.length ? ['CallOptions.outputs'] : []),
        ...(options?.newState && Object.keys(options.newState).length > 0 ? ['CallOptions.newState'] : []),
        ...(options?.satoshis !== undefined ? ['CallOptions.satoshis'] : []),
      ];
      if (unusable.length > 0) {
        throw new Error(
          `RunarContract.prepareCall: method '${methodName}' is terminal and has no continuation output, so ` +
            `${unusable.join(', ')} cannot be used. Pass terminalOutputs to choose the outputs, or omit it to ` +
            'return the contract value as change.',
        );
      }
    }
    // Drop auto-injected continuation params AND intent-intrinsic witness
    // params (`_prevOutScript_<i>`, `_serialisedOutputs`) from the
    // user-facing arg count check. Witness values come from
    // setPrevOutScript / setSerialisedOutputs, not from the args array.
    // Shared with the typed-wrapper codegen (F-245).
    const userParams = method.params.filter((p) => !isSdkSuppliedParam(p, isStateful));

    if (userParams.length !== args.length) {
      throw new Error(
        `RunarContract.prepareCall: method '${methodName}' expects ${userParams.length} args, got ${args.length}`,
      );
    }

    if (!this.currentUtxo) {
      throw new Error(
        'RunarContract.prepareCall: contract is not deployed. Call deploy() or fromTxId() first.',
      );
    }

    // DoS-bound: reject pathological scripts BEFORE any signing / broadcast.
    // Guards the current locking script (existing UTXO) AND the new locking
    // script if this is a stateful continuation, since both cross the wire.
    assertScriptHexUnderLimit(
      this.currentUtxo.script,
      InputLimits.MAX_SCRIPT_BYTES,
      `${this.artifact.contractName}.call(${methodName})`,
    );

    const contractUtxo: UTXO = { ...this.currentUtxo };
    // F-0072: the coins that pay are the funding signer's, so look them up at
    // its address and never guess who gets the change. A call with
    // terminalOutputs looks up no coins and has no change output.
    if (options?.fundingSigner && !options.changeAddress && !options.terminalOutputs) {
      throw new Error(fundingSignerNeedsChangeAddress('RunarContract.prepareCall'));
    }
    const address = await fundingSigner.getAddress();
    const changeAddress = options?.changeAddress ?? address;

    // Detect auto-compute params (user passed null)
    const sigIndices: number[] = [];
    const prevoutsIndices: number[] = [];
    let preimageIndex = -1;
    const resolvedArgs = [...args];
    for (let i = 0; i < userParams.length; i++) {
      if (userParams[i]!.type === 'Sig' && args[i] === null) {
        sigIndices.push(i);
        resolvedArgs[i] = '00'.repeat(72); // placeholder
      }
      if (userParams[i]!.type === 'PubKey' && args[i] === null) {
        resolvedArgs[i] = await signer.getPublicKey();
      }
      if (userParams[i]!.type === 'SigHashPreimage' && args[i] === null) {
        preimageIndex = i;
        resolvedArgs[i] = '00'.repeat(181);
      }
      if (userParams[i]!.type === 'ByteString' && args[i] === null) {
        // Finding G6: this stub used to be TYPE-blind — ANY null ByteString got
        // the allPrevouts outpoint stub, so a caller who passed null for an
        // ordinary ByteString param (say `memo`) silently got real outpoint
        // bytes spliced into their own parameter. That builds a tx which
        // broadcasts and then fails at script execution with an opaque error.
        // Gate on the documented parameter NAME instead: `allPrevouts` keeps
        // its auto-compute convention (used by the token-ft integration tests
        // across tiers), everything else fails loudly at build time naming the
        // offending parameter. Matches Go `isAutoPrevoutsParam`/`errNilNonSigArg`
        // and the Rust/Python/Ruby/Zig/Java equivalents.
        if (userParams[i]!.name !== AUTO_PREVOUTS_PARAM_NAME) {
          throw nullByteStringArgError(userParams[i]!.name, i);
        }
        prevoutsIndices.push(i);
        const estimatedInputs = 1 + (options?.additionalContractInputs?.length ?? 0) + 1;
        resolvedArgs[i] = '00'.repeat(36 * estimatedInputs);
      }
      // EMPTY_SIG (issue #106) is intentionally NOT handled here: it is not
      // `null`, so it is never added to `sigIndices` and never signed. It stays
      // in `resolvedArgs` and `encodeArg` emits OP_0 (empty sig) for it.
    }

    // F-0162: numeric / boolean args take native values, and no null survives
    // auto-resolution (it would be encoded as the text "null").
    for (let i = 0; i < userParams.length; i++) {
      const problem = typedArgProblem(userParams[i]!.type, resolvedArgs[i], true);
      if (problem !== null) {
        throw new Error(
          `RunarContract.prepareCall: method '${methodName}' arg '${userParams[i]!.name}' (${userParams[i]!.type}) ${problem}`,
        );
      }
    }

    // N-045 (defence in depth): a fixed-width method arg must have its
    // declared width — a covenant may copy it straight into its state.
    for (let i = 0; i < userParams.length; i++) {
      assertFixedWidthValue(
        resolvedArgs[i], userParams[i]!.type,
        `RunarContract.prepareCall: method '${methodName}' arg '${userParams[i]!.name}' (index ${i})`,
      );
    }

    // Soft heuristic (issue #106): more than one auto-signed Sig slot on an
    // OR-CHECKSIG method (`checkSig || checkSig` → OP_BOOLOR) usually means
    // the non-matching branch should use EMPTY_SIG — otherwise every branch
    // gets the same real signature and the failing CHECKSIG trips BIP146
    // NULLFAIL on broadcast.
    //
    // Do NOT warn for plain multi-sig (OP_CHECKMULTISIG / OP_CHECKMULTISIGVERIFY
    // with no OP_CHECKSIG beside it):
    // those require multiple real signatures (AND-style), not EMPTY_SIG.
    if (sigIndices.length >= 2 && isLikelyOrCheckSigMethod(this.artifact)) {
      console.warn(
        `runar-sdk: ${this.artifact.contractName}.call('${methodName}') has ` +
          `${sigIndices.length} auto-signed Sig slots. If this is an OR-CHECKSIG ` +
          `method, pass EMPTY_SIG for the non-matching branch(es) to satisfy ` +
          `BIP146 NULLFAIL (issue #106).`,
      );
    }

    const needsOpPushTx = preimageIndex >= 0 || isStateful;

    // Compute method selector and method index (needed for both terminal and non-terminal)
    //
    // N-270: `methodIndex` must be the REAL index among public methods
    // whenever `computeOpPushTxWithCodeSep` is going to use it to look up
    // `codeSeparatorIndices` / a method's `sigHashType` — not just when
    // `isStateful` (stateFields.length > 0). A zero-mutable-field
    // StatefulSmartContract has empty `stateFields` (`isStateful` false) but
    // still auto-injects checkPreimage per method, each with its OWN
    // OP_CODESEPARATOR offset, so a call to any method but the first used to
    // sign against method 0's offset. `methodSelectorHex` stays gated on
    // `isStateful`: it is appended only by the isStateful unlock-building
    // branch below — the stateless branch pushes its own selector via
    // `buildUnlockingScript()`, independent of this variable.
    let methodSelectorHex = '';
    let methodIndex = 0;
    const publicMethodsForIndex = this.artifact.abi.methods.filter((m) => m.isPublic);
    if (publicMethodsForIndex.length > 1) {
      const idx = publicMethodsForIndex.findIndex((m) => m.name === methodName);
      if (idx >= 0) {
        methodIndex = idx;
        if (isStateful) {
          methodSelectorHex = encodeScriptNumber(BigInt(idx));
        }
      }
    }

    // F-0204: refuse a method no single digest covers before building anything.
    if (sigIndices.length > 0) this.recordedSeparator(methodIndex, 'Sig', sigIndices);
    // A preimage the caller supplied needs no lookup. A contract with state
    // fields takes none from the caller: the SDK supplies them all.
    const preimageSlots = isStateful ? undefined
      : userParams.flatMap((p, i) => (p.type === 'SigHashPreimage' && args[i] === null ? [i] : []));
    this.recordedSeparator(methodIndex, 'SigHashPreimage', preimageSlots);

    // Compute change PKH for stateful methods that need it
    let changePKHHex = '';
    if (isStateful && methodNeedsChange) {
      if (options?.fundingSigner && options.changeAddress && !options.changePubKey) {
        // F-0072: the covenant pays the change to a pubkey hash, and the caller
        // named it: 76a914<pkh>88ac.
        changePKHHex = buildP2PKHScript(options.changeAddress).slice(6, 46);
      } else {
        const changePubKeyHex = options?.changePubKey ?? await signer.getPublicKey();
        const pubKeyBytes = Utils.toArray(changePubKeyHex, 'hex');
        const hash160Bytes = Hash.hash160(pubKeyBytes);
        changePKHHex = Utils.toHex(hash160Bytes);
      }
      // N-426: refuse before any signing/broadcast when the explicit change
      // address is not the key the covenant's _changePKH enforces.
      if (options?.changeAddress) {
        assertChangeAddressMatchesCovenantKey(options.changeAddress, changePKHHex);
      }
    }

    // Pre-resolve intent-intrinsic witness hex (throws WitnessValueMissingError
    // if a `_prevOutScript_<i>` or `_serialisedOutputs` param wasn't set on the
    // contract). Resolving up-front means the error is raised BEFORE any
    // signing / broadcast work, mirroring the deploy/call script-size guard.
    const witnessHex = this.buildIntentWitnessHex(method);

    // -------------------------------------------------------------------
    // Terminal method path
    // -------------------------------------------------------------------
    if (options?.terminalOutputs) {
      const terminalOutputs = options.terminalOutputs;

      // N-271: the terminal builder below lays out exactly one contract
      // input (plus an optional fee/funding input) and never reads
      // additionalContractInputs — accepting it here would silently spend
      // less than the caller asked for while reporting success. Fail
      // closed instead of dropping the extra UTXOs.
      if (options.additionalContractInputs && options.additionalContractInputs.length > 0) {
        throw new Error(
          `RunarContract.call(${methodName}): additionalContractInputs is only supported ` +
            'on the OP_PUSH_TX call path. Terminal calls spend the contract into a ' +
            'caller-supplied output set and take a single contract input.',
        );
      }

      let termUnlockScript: string;
      // Witness values are part of the size-estimation script too so the
      // BIP-143 preimage sees the same input weight that the final unlock
      // will produce; buildUnlockingScript puts them in their ABI slot
      // (before the method selector, N-412).
      if (needsOpPushTx) {
        termUnlockScript = encodePushData('00'.repeat(72)) +
          this.buildUnlockingScript(methodName, resolvedArgs, witnessHex);
      } else {
        termUnlockScript = this.buildUnlockingScript(methodName, resolvedArgs, witnessHex);
      }

      // Sequence (issue #131): all-final inputs make nLockTime a consensus
      // no-op — when a non-zero locktime is set, default to 0xfffffffe so the
      // terminal method's extractLocktime assertion is actually enforced.
      const termSequence = resolveInputSequence(options?.locktime, options?.sequence);

      const buildTerminalTx = (unlock: string): BsvTransaction => {
        const ttx = new BsvTransaction();
        ttx.version = callTxVersion(this.artifact, methodName);
        // Terminal calls (auction close/claim/withdraw) typically assert
        // `extractLocktime(preimage) >= deadline`. Default 0 preserves legacy
        // behavior for contracts that don't check locktime.
        ttx.lockTime = options?.locktime ?? 0;
        ttx.addInput({
          sourceTXID: contractUtxo.txid,
          sourceOutputIndex: contractUtxo.outputIndex,
          unlockingScript: UnlockingScript.fromHex(unlock),
          sequence: termSequence,
        });
        // Fee input (issue #118): a plain P2PKH input added BEFORE the
        // OP_PUSH_TX preimage is computed so hashPrevouts covers it. Consumed
        // entirely as fee (no change output) — the covenant's terminal output
        // assertions are untouched; only the input side grows. Its P2PKH sig is
        // filled in after the tx structure is final (below).
        if (options?.feeUtxo) {
          ttx.addInput({
            sourceTXID: options.feeUtxo.txid,
            sourceOutputIndex: options.feeUtxo.outputIndex,
            unlockingScript: new UnlockingScript(),
            sequence: termSequence,
          });
        }
        for (const out of terminalOutputs) {
          ttx.addOutput({
            satoshis: out.satoshis,
            lockingScript: LockingScript.fromHex(out.scriptHex),
          });
        }
        return ttx;
      };

      let termTx = buildTerminalTx(termUnlockScript);
      let finalPreimage = '';

      if (isStateful) {
        // Build stateful terminal unlock with PLACEHOLDER user sigs
        const buildUnlock = (tx: BsvTransaction): { unlock: string; preimage: string } => {
          // N-253: preimage only -- the stateful unlock carries no OP_PUSH_TX signature.
          const { preimageHex: preimage } = this.computeOpPushTxPreimageWithCodeSep(
            tx, 0, contractUtxo.script, contractUtxo.satoshis, methodIndex, preimageSlots,
          );
          let argsHex = '';
          for (const arg of resolvedArgs) argsHex += encodeArg(arg);
          let changeHex = '';
          if (methodNeedsChange && changePKHHex) {
            changeHex = encodePushData(changePKHHex) + encodeArg(0n);
          }
          let newAmountHex = '';
          if (methodNeedsNewAmount) {
            newAmountHex = encodeArg(BigInt(contractUtxo.satoshis));
          }
          const unlock = this.buildStatefulPrefix('', methodUsesCodePart) + argsHex + changeHex + newAmountHex + encodePushData(preimage) + witnessHex + methodSelectorHex;
          return { unlock, preimage };
        };

        // First pass
        const first = buildUnlock(termTx);
        termTx = buildTerminalTx(first.unlock);

        // Second pass
        const second = buildUnlock(termTx);
        termTx.inputs[0]!.unlockingScript = UnlockingScript.fromHex(second.unlock);
        invalidateTxCache(termTx);
        finalPreimage = second.preimage;
      } else if (needsOpPushTx || sigIndices.length > 0) {
        // Stateless terminal — keep placeholder sigs
        // N-433: preimage only -- buildStatefulPrefix ignores the signature.
        if (needsOpPushTx) {
          const { preimageHex } = this.computeOpPushTxPreimageWithCodeSep(
            termTx, 0, contractUtxo.script, contractUtxo.satoshis, methodIndex, preimageSlots,
          );
          resolvedArgs[preimageIndex] = preimageHex;
        }
        // Don't sign Sig params — keep 72-byte placeholders
        let realUnlock = this.buildUnlockingScript(methodName, resolvedArgs, witnessHex);
        if (needsOpPushTx) {
          realUnlock = this.buildStatefulPrefix('') + realUnlock;
          termTx.inputs[0]!.unlockingScript = UnlockingScript.fromHex(realUnlock);
          invalidateTxCache(termTx);
          const { preimageHex: finalPre } = this.computeOpPushTxPreimageWithCodeSep(
            termTx, 0, contractUtxo.script, contractUtxo.satoshis, methodIndex, preimageSlots,
          );
          resolvedArgs[preimageIndex] = finalPre;
          finalPreimage = finalPre;
          realUnlock = this.buildStatefulPrefix('') +
            this.buildUnlockingScript(methodName, resolvedArgs, witnessHex);
        }
        termTx.inputs[0]!.unlockingScript = UnlockingScript.fromHex(realUnlock);
        invalidateTxCache(termTx);
        if (!finalPreimage && needsOpPushTx) {
          finalPreimage = resolvedArgs[preimageIndex] as string;
        }
      }

      // F-0071: these outputs leave no change, so the rest of the inputs is miner
      // fee. Refuse a fee far above the estimate before anything is signed.
      // `!(fee <= ...)` also refuses a NaN fee.
      if (!options.allowHighFee) {
        const fee = contractUtxo.satoshis + (options.feeUtxo ? options.feeUtxo.satoshis : 0)
          - terminalOutputs.reduce((sum, o) => sum + o.satoshis, 0);
        if (!(fee <= TERMINAL_FEE_FLOOR_SATS)) {
          // The fee input is still unsigned: 41 of its 148 bytes are in the tx.
          const sizeBytes = termTx.toHex().length / 2 + (options.feeUtxo ? 107 : 0);
          const bound = terminalFeeBound(sizeBytes, await provider.getFeeRate());
          if (!(fee <= bound)) {
            throw new Error(
              `RunarContract.prepareCall(${methodName}): refusing to pay ${fee} sats as miner fee; the limit for ` +
                `this ${sizeBytes}-byte transaction is ${bound} sats. A call with terminalOutputs has no change ` +
                'output, so all input value above the outputs is fee. Add an output for the surplus, use a ' +
                'smaller fee coin, or set allowHighFee to pay it.',
            );
          }
        }
      }

      // Sign the fee input (issue #118). Its BIP-143 P2PKH sighash covers only
      // hashPrevouts / hashOutputs / its own outpoint — NOT input 0's scriptSig
      // — so it stays valid even after finalizeCall rewrites input 0. Owned by
      // fundingSigner ?? signer (composes with #134). The fee input sits at
      // index 1 (right after the primary contract input).
      if (options?.feeUtxo) {
        const feeInputIdx = 1;
        const feeTxHex = termTx.toHex();
        const feeSig = await fundingSigner.sign(
          feeTxHex, feeInputIdx, options.feeUtxo.script, options.feeUtxo.satoshis,
        );
        const feePubKey = await fundingSigner.getPublicKey();
        termTx.inputs[feeInputIdx]!.unlockingScript = UnlockingScript.fromHex(
          encodePushData(feeSig) + encodePushData(feePubKey),
        );
        invalidateTxCache(termTx);

        // #118: a feeUtxo is consumed ENTIRELY as fee — there is no change
        // output, because the covenant binds the exact terminal output set.
        // An oversized feeUtxo therefore silently BURNS the excess. Warn (but
        // never block) when it dwarfs the terminal tx's estimated fee.
        // Heuristic: excess is burned if the feeUtxo is > 5x the estimated fee
        // AND at least ~1000 sats of excess would be burned (an absolute floor
        // so a slightly-generous fee on a tiny tx does not nag). Best-effort:
        // any failure fetching the fee rate skips the advisory silently.
        try {
          const feeRate = await provider.getFeeRate(); // sat/KB
          const termTxSizeBytes = termTx.toHex().length / 2;
          const estimatedFee = Math.max(1, Math.ceil((termTxSizeBytes * feeRate) / 1000));
          const excess = options.feeUtxo.satoshis - estimatedFee;
          const OVERSIZE_FEE_MULTIPLE = 5;
          const OVERSIZE_MIN_EXCESS_SATS = 1000;
          if (
            options.feeUtxo.satoshis > estimatedFee * OVERSIZE_FEE_MULTIPLE &&
            excess > OVERSIZE_MIN_EXCESS_SATS
          ) {
            console.warn(
              `runar-sdk: ${this.artifact.contractName}.call('${methodName}'): feeUtxo is ` +
                `${options.feeUtxo.satoshis} sats but the terminal tx needs only ~${estimatedFee} sats ` +
                `of fee. A feeUtxo is consumed ENTIRELY as fee (no change output — the covenant binds ` +
                `the exact terminal outputs), so ~${excess} sats will be BURNED. Size the feeUtxo close ` +
                `to the intended fee (issue #118).`,
            );
          }
        } catch {
          // Advisory only — never fail a call because the fee-rate lookup threw.
        }
      }

      // Compute sighash from preimage (C19: the true BIP-143 digest external
      // signers must ECDSA-sign — hash256(preimage), not sha256(preimage)).
      const sighash = this.userSigDigest(
        finalPreimage, termTx, contractUtxo, methodIndex, sigIndices, parentStateful, preimageSlots,
      );

      return {
        sighash,
        preimage: finalPreimage,
        tx: termTx,
        sigIndices,
        _methodName: methodName,
        _resolvedArgs: resolvedArgs,
        _methodSelectorHex: methodSelectorHex,
        _isStateful: isStateful,
        _parentStateful: parentStateful,
        _isTerminal: true,
        _needsOpPushTx: needsOpPushTx,
        _methodNeedsChange: methodNeedsChange,
        _methodUsesCodePart: methodUsesCodePart,
        _changePKHHex: changePKHHex,
        _changeAmount: 0,
        _methodNeedsNewAmount: false,
        _newAmount: 0,
        _preimageIndex: preimageIndex,
        _contractUtxo: contractUtxo,
        _newLockingScript: '',
        _newSatoshis: 0,
        _hasMultiOutput: false,
        _contractOutputs: [],
        _continuations: [],
        _intentWitnessHex: witnessHex,
        _dryRun: options?.dryRun ?? false,
      };
    }

    // -------------------------------------------------------------------
    // Non-terminal path
    // -------------------------------------------------------------------

    // Build the initial unlocking script (with placeholders). Intent-witness
    // hex is included (before the selector, N-412) so size estimation (and any downstream
    // assertScriptHexUnderLimit / fee math) accounts for the witness pushes.
    // The real ABI-correct unlock is rebuilt by buildStatefulUnlock below for
    // stateful methods.
    let unlockingScript: string;
    if (needsOpPushTx) {
      unlockingScript = encodePushData('00'.repeat(72)) +
        this.buildUnlockingScript(methodName, resolvedArgs, witnessHex);
    } else {
      unlockingScript = this.buildUnlockingScript(methodName, resolvedArgs, witnessHex);
    }

    let newLockingScript: string | undefined;
    let newSatoshis: number | undefined;
    let contractOutputs: Array<{ script: string; satoshis: number }> | undefined;
    const extraContractUtxos = options?.additionalContractInputs ?? [];

    // N-227 Part 2 / N-258: the isStateful branch below builds a REAL
    // per-input unlock (its own OP_PUSH_TX preimage + signed Sig args) for
    // every extra contract input via buildStatefulUnlock. The non-stateful
    // branch does the same (N-258) only for a zero-mutable-field
    // StatefulSmartContract whose preimage the SDK derives (parentStateful
    // and needsOpPushTx); there each extra input gets its own preimage and
    // Sig. Any other non-stateful call (a plain SmartContract, or a
    // caller-supplied preimage) has no per-input unlock builder, and
    // shipping the SIZING placeholder as the FINAL unlocking script would
    // broadcast an invalid spend for every input after the primary. Fail
    // closed there.
    if (extraContractUtxos.length > 0 && !isStateful && !(parentStateful && needsOpPushTx)) {
      throw new Error(
        `RunarContract.call(${methodName}): additionalContractInputs is not supported for this ` +
          'call — only a StatefulSmartContract (with an SDK-derived preimage) builds a real ' +
          'unlock for each extra contract input; any other path would ship a placeholder ' +
          'unlock and the resulting tx would be invalid',
      );
    }

    // D25: a SIGHASH_SINGLE continuation (the default for a contract whose
    // continuation methods are all mutate-only) commits ONE output per input,
    // at that input's index. A call that spends extra contract inputs into the
    // one continuation (a many-to-one merge) is exactly the twin-input shape
    // SINGLE refuses: every extra input would need its own continuation at its
    // own index, so the tx cannot verify. Fail closed before building it.
    if (
      extraContractUtxos.length > 0 &&
      ((this.artifact.abi.methods.find((m) => m.name === methodName)?.sigHashType ?? 0x41) & 0x1f) === 0x03
    ) {
      throw new Error(
        `RunarContract.call(${methodName}): additionalContractInputs cannot be spent into one ` +
          'continuation by a SIGHASH_SINGLE method (the default for a contract whose continuation ' +
          'methods are all mutate-only, D25): SINGLE commits each input to its own output at its own ' +
          'index. Merge with an addOutput method instead (see FungibleToken.merge), or build each ' +
          "input's continuation with assembleMultiContractCall",
      );
    }

    const hasMultiOutput = options?.outputs && options.outputs.length > 0;

    // Data outputs declared via this.addDataOutput(...). Explicit
    // options.dataOutputs wins; otherwise populated by the ANF
    // interpreter pass below.
    let resolvedDataOutputs: Array<{ script: string; satoshis: number }> =
      options?.dataOutputs
        ? options.dataOutputs.map((d) => ({ script: d.script, satoshis: Number(d.satoshis) }))
        : [];

    // Always run the ANF interpreter on stateful artifacts so addDataOutput
    // payloads are extracted even when the caller pre-supplied newState.
    // newState only overrides the state continuation; data outputs are
    // method-body behaviour and the on-chain continuation hash check fails
    // at spend time if they're omitted. Mirrors Go SDK + Ruby SDK.
    let autoComputedState: Record<string, unknown> | undefined;
    let autoFlatState: Record<string, unknown> | undefined;
    // State-class outputs (state continuation + raw) in source order, from the
    // ANF interpreter. Empty for methods that emit no `this.addRawOutput(...)`
    // (finding G1) — the raw-output branch below is a no-op in that case.
    let anfOrderedOutputs: OrderedOutputEntry[] = [];
    if (isStateful && this.artifact.anf) {
      const namedArgs = buildNamedArgs(userParams, resolvedArgs);
      const flatState = flattenFixedArrayState(this._state, this.artifact.stateFields);
      const flatCtorArgs = flattenFixedArrayArgs(this.constructorArgs, this.artifact.abi.constructor.params);
      try {
        // F-024 (R14): a default single-output continuation reads its own
        // satoshis (`continuationAmount()` = `_newAmount`) and the spent
        // UTXO's (`extractAmount(txPreimage)`); both are known before the tx
        // is built, and the state the script re-derives must match.
        const interpArgs = methodNeedsNewAmount
          ? { ...namedArgs, _newAmount: BigInt(options?.satoshis ?? this.currentUtxo!.satoshis) }
          : namedArgs;
        // R67: give extractScriptCode(txPreimage) the contract's OWN real
        // codePart (post-OP_CODESEPARATOR, CompactSize-prefixed exactly as
        // the BIP-143 preimage carries it) instead of the historical empty
        // dummy, so a method like FungibleToken.merge that inspects its own
        // scriptCode during off-chain state derivation sees realistic bytes
        // rather than aborting substr on an empty value.
        // covenantSubscript trims it at the separator the preimage is built at.
        // N-189: trim the SPENT UTXO's locking script (the subscript the
        // primary input's preimage signs), not the bare codePart — BIP-143's
        // scriptCode carries the `OP_RETURN <state>` tail too.
        const scriptCodeHex = this.covenantSubscript(contractUtxo.script, methodIndex, preimageSlots);
        const { state: computed, dataOutputs: anfDataOutputs, outputs: anfOutputs } = computeNewStateAndDataOutputs(
          this.artifact.anf, methodName, flatState, interpArgs,
          flatCtorArgs,
          {
            ...(this.currentUtxo ? { inputAmount: BigInt(this.currentUtxo.satoshis) } : {}),
            scriptCode: compactSizeHex(scriptCodeHex.length / 2) + scriptCodeHex,
            // D12 D2: the nLockTime / nSequence buildCallTransaction puts on
            // this tx and the outpoint input 0 spends, so a state derived from
            // extractLocktime / extractSequence / extractOutpoint is the one
            // the covenant computes (they used to be dummies).
            locktime: BigInt(options?.locktime ?? 0),
            sequence: BigInt(resolveInputSequence(options?.locktime, options?.sequence)),
            outpoint: wireOutpointHex(contractUtxo.txid, contractUtxo.outputIndex),
            version: BigInt(callTxVersion(this.artifact, methodName)),
          },
        );
        autoComputedState = computed;
        autoFlatState = flatState;
        anfOrderedOutputs = anfOutputs;
        if (anfDataOutputs.length > 0 && resolvedDataOutputs.length === 0) {
          resolvedDataOutputs = anfDataOutputs.map((d) => ({
            script: d.script,
            satoshis: Number(d.satoshis),
          }));
        }
      } catch (err) {
        // FAIL CLOSED (NEW-006). The legacy behaviour was to swallow this and
        // build the continuation from the CURRENT state, which the covenant's
        // hashOutputs binding then rejects — a silent "your call cannot be
        // broadcast", plus silent loss of the method's data / raw outputs.
        // The interpreter is the only thing that knows this method's post-state
        // and its addDataOutput/addRawOutput payloads, so there is nothing to
        // fall back TO: an explicit `newState` covers only the state field and
        // still leaves the outputs missing.
        throw new Error(
          `RunarContract.call('${methodName}'): the ANF interpreter could not evaluate ` +
            `the method body, so the state continuation and data outputs this call would ` +
            `commit cannot be derived. Refusing to broadcast a transaction built from the ` +
            `pre-call state. Cause: ${err instanceof Error ? err.message : String(err)}`,
          { cause: err },
        );
      }
    }

    // D25: a bind-class contract's every continuation carries the hidden
    // `_spentOutpointHash` = sha256(outpoint this input spends), which the
    // covenant writes itself. A caller-supplied state (CallOptions.outputs /
    // newState) cannot be expected to know it — left out, serializeState
    // refuses; copied from `contract.state`, it is the PREVIOUS outpoint's
    // hash and the covenant rejects the spend. The value is fully determined
    // by the outpoint this call spends and no other value can ever validate,
    // so it is ALWAYS overwritten here, whatever the caller passed.
    const bindsOutpoint = !!this.artifact.stateFields?.some((f) => f.name === TWIN_BINDING_FIELD);
    const outpointBinding = bindsOutpoint
      ? Utils.toHex(Hash.sha256(Utils.toArray(wireOutpointHex(contractUtxo.txid, contractUtxo.outputIndex), 'hex')))
      : undefined;
    const withOutpointBinding = (state: Record<string, unknown>): Record<string, unknown> =>
      outpointBinding !== undefined ? { ...state, [TWIN_BINDING_FIELD]: outpointBinding } : state;

    if (isStateful && hasMultiOutput) {
      // N-075: getCodePartHex() carries the inscription envelope (as the
      // single-output path's getLockingScript() does); buildCodeScript() alone dropped it.
      const codeScript = this.getCodePartHex();
      contractOutputs = options!.outputs!.map((out) => {
        const stateHex = serializeState(this.artifact.stateFields!, withOutpointBinding(out.state));
        return { script: codeScript + '6a' + stateHex, satoshis: out.satoshis ?? 1 };
      });
      // F-0448: outputs[0] is the tracked continuation, so its state is the next state.
      this._state = this.mergedState(this._state, withOutpointBinding(options!.outputs![0]!.state));
    } else if (isStateful && !isTerminalMethod) {
      // Honor an explicit `this.addOutput(<sats>, ...)` state continuation: the
      // ANF interpreter records that amount in `anfOrderedOutputs` (one
      // `kind:'state'` entry per addOutput). A method with a single explicit
      // addOutput and no raw output must build its continuation at that amount,
      // not default to the spent input's value — otherwise the covenant's
      // hashOutputs binding rejects the spend and funds are stranded. Finding G1
      // reads the same satoshis but only on the raw-output-present branch below;
      // this generalizes it to the no-raw single-continuation path. With no
      // explicit addOutput (the auto-injected continuation) `anfOrderedOutputs`
      // is empty and the input-value default is kept.
      const anfStateEntries = anfOrderedOutputs.filter((o) => o.kind === 'state');
      const singleExplicitStateSats =
        anfOrderedOutputs.length === 1 && anfStateEntries.length === 1
          ? Number(anfStateEntries[0]!.satoshis)
          : undefined;
      newSatoshis = options?.satoshis ?? singleExplicitStateSats ?? this.currentUtxo.satoshis;
      if (options?.newState) {
        // Explicit newState takes priority (backward compat)
        this._state = this.mergedState(this._state, withOutpointBinding(options.newState));
      } else if (methodHasContinuation && autoComputedState && autoFlatState) {
        const merged = { ...autoFlatState, ...autoComputedState };
        const regrouped = regroupFixedArrayState(merged, this.artifact.stateFields);
        this._state = this.mergedState(this._state, regrouped);
      }
      newLockingScript = this.getLockingScript();
      // DoS-bound: also reject pathological continuation scripts BEFORE broadcast.
      assertScriptHexUnderLimit(
        newLockingScript,
        InputLimits.MAX_SCRIPT_BYTES,
        `${this.artifact.contractName}.call(${methodName}).continuation`,
      );
    }

    // Finding G1 / #197: a method that calls `this.addRawOutput(...)`, or emits
    // MORE THAN ONE `this.addOutput(...)`, folds all of those outputs into the
    // covenant's continuation hashOutputs IN SOURCE ORDER. The single-stateful
    // branch above builds exactly one continuation, so the built tx's outputs
    // would mismatch hashOutputs and input 0's OP_VERIFY would reject. Rebuild
    // an ORDERED `contractOutputs` from the interpreter's source-ordered list:
    // each `state` entry gets a locking script built from ITS OWN state, raw
    // entries carry their caller-supplied script, and data outputs follow later
    // (buildCallTransaction emits them after every state/raw output, then
    // change, matching the covenant's hash order wherever addDataOutput is
    // written). Every state entry is a continuation, recorded BY OUTPUT INDEX.
    const ordStateEntries = anfOrderedOutputs.filter((o) => o.kind === 'state');
    const ordHasRaw = anfOrderedOutputs.some((o) => o.kind === 'raw');
    let continuations: Array<CallContinuation & { script: string }> = [];
    if (isStateful && hasMultiOutput && ordHasRaw) {
      // The caller's explicit outputs and the interpreter's raw outputs are two
      // sources of truth for one transaction; do not blend them.
      throw new Error(
        `RunarContract.call('${methodName}'): cannot combine CallOptions.outputs with a method that ` +
          `calls addRawOutput; the interpreter's source-ordered outputs are authoritative (#197).`,
      );
    }
    if (isStateful && !hasMultiOutput && (ordHasRaw || ordStateEntries.length >= 2)) {
      if (ordStateEntries.length >= 2 && options?.newState) {
        this._state = { ...stateBefore }; // the single-output block above already applied it
        throw new Error(
          `RunarContract.call('${methodName}'): CallOptions.newState is ambiguous for a method with ` +
            `${ordStateEntries.length} state continuations (which one would it override?); remove it, ` +
            `the interpreter derives each continuation's own state (#197).`,
        );
      }
      if (ordStateEntries.length === 1 && !newLockingScript) {
        this._state = { ...stateBefore };
        throw new Error(
          `RunarContract.call('${methodName}'): cannot build the continuation script for a method ` +
            `with raw outputs (finding G1).`,
        );
      }
      const base = ordStateEntries.length >= 2 ? stateBefore : this._state;
      const scriptsByIndex = new Map<number, { script: string; state: Record<string, unknown> }>();
      anfOrderedOutputs.forEach((o, idx) => {
        if (o.kind !== 'state') return;
        if (ordStateEntries.length === 1) {
          // One continuation: exactly the script the single-output path built
          // (honors an explicit newState override), so existing bytes are stable.
          scriptsByIndex.set(idx, { script: newLockingScript!, state: { ...this._state } });
          return;
        }
        if (!o.state || !autoFlatState) {
          this._state = { ...stateBefore };
          throw new Error(
            `RunarContract.call('${methodName}'): the ANF interpreter did not report the state of ` +
              `continuation ${idx}; refusing to build ${ordStateEntries.length} continuations from guessed state (#197).`,
          );
        }
        const entryState = this.mergedState(
          base,
          regroupFixedArrayState({ ...autoFlatState, ...o.state }, this.artifact.stateFields),
        );
        scriptsByIndex.set(idx, { script: this.lockingScriptForState(entryState), state: entryState });
      });
      contractOutputs = anfOrderedOutputs.map((o, idx) =>
        o.kind === 'raw'
          ? { script: o.script!, satoshis: Number(o.satoshis) }
          : { script: scriptsByIndex.get(idx)!.script, satoshis: Number(o.satoshis) },
      );
      continuations = anfOrderedOutputs.flatMap((o, idx) =>
        o.kind === 'state'
          ? [{
              outputIndex: idx,
              satoshis: Number(o.satoshis),
              script: scriptsByIndex.get(idx)!.script,
              state: scriptsByIndex.get(idx)!.state,
            }]
          : [],
      );
      const tracked = continuations[0];
      if (tracked) {
        // The object tracks the index-first continuation: its state, script and
        // satoshis must describe the SAME UTXO `finalizeCall` records.
        this._state = { ...tracked.state };
        newLockingScript = tracked.script;
        // Keep the preimage's newAmount (buildStatefulUnlock) in step with the
        // continuation output's sats (`addOutput(0n, ...)` makes it 0).
        newSatoshis = tracked.satoshis;
      } else {
        // Raw outputs only: no continuation exists, so no continuation script
        // and the state did not advance.
        this._state = { ...stateBefore };
        newLockingScript = undefined;
      }
    } else if (isStateful && hasMultiOutput && contractOutputs) {
      continuations = contractOutputs.map((o, idx) => ({
        outputIndex: idx, satoshis: o.satoshis, script: o.script,
        state: withOutpointBinding({ ...(options!.outputs![idx]!.state) }),
      }));
    } else if (isStateful && newLockingScript) {
      continuations = [{
        outputIndex: 0,
        // buildCallTransaction places the continuation at `newSatoshis ?? input value`.
        satoshis: newSatoshis ?? this.currentUtxo.satoshis,
        script: newLockingScript,
        state: { ...this._state },
      }];
    }

    const feeRate = await provider.getFeeRate();
    const changeScript = buildP2PKHScript(changeAddress);
    const allFundingUtxos = await provider.getUtxos(address);
    // Never fund with an outpoint this tx already spends as a contract input
    // (the primary, or any additionalContractInputs — F-045: a merge's second
    // token UTXO listed at the same address was picked as a P2PKH funding
    // input too, spending one outpoint twice).
    const candidateFundingUtxos = allFundingUtxos.filter(
      (u) => !(u.txid === this.currentUtxo!.txid && u.outputIndex === this.currentUtxo!.outputIndex)
        && !extraContractUtxos.some((c) => c.txid === u.txid && c.outputIndex === u.outputIndex),
    );

    // Resolve per-input args for additional contract inputs. Hoisted ABOVE the
    // funding coin-selection (was below it) so the merge unlock placeholders —
    // and therefore the contract-input byte size the funding fee must cover —
    // are known before we size the funding. Consumed again later when the real
    // merge unlocks are built.
    // F-0463: a null per-input arg follows the primary's rules. The slots to
    // sign / fill with the prevouts are the primary's (N-296) plus the ones
    // this input left null.
    const signerPubKey = options?.additionalContractInputArgs ? await signer.getPublicKey() : '';
    const extraSigIndices: number[][] = [];
    const extraPrevoutsIndices: number[][] = [];
    const resolvedPerInputArgs: unknown[][] | undefined = options?.additionalContractInputArgs
      ? options.additionalContractInputArgs.map((inputArgs, inputNo) => {
          const resolved = [...inputArgs];
          const sigSlots = new Set(sigIndices);
          const prevoutsSlots = new Set(prevoutsIndices);
          for (let i = 0; i < userParams.length; i++) {
            if (userParams[i]!.type === 'Sig' && resolved[i] === null) {
              sigSlots.add(i);
              resolved[i] = '00'.repeat(72);
            }
            if (userParams[i]!.type === 'PubKey' && resolved[i] === null) {
              resolved[i] = signerPubKey;
            }
            // Only the slot that is rebuilt per input; elsewhere null is refused.
            if (i === preimageIndex && resolved[i] === null) {
              resolved[i] = '00'.repeat(181);
            }
            if (userParams[i]!.type === 'ByteString' && resolved[i] === null) {
              if (userParams[i]!.name !== AUTO_PREVOUTS_PARAM_NAME) {
                throw nullByteStringArgError(userParams[i]!.name, i);
              }
              prevoutsSlots.add(i);
              const estimatedInputs = 1 + (options?.additionalContractInputs?.length ?? 0) + 1;
              resolved[i] = '00'.repeat(36 * estimatedInputs);
            }
            // F-0162: numeric / boolean args take native values, and no null
            // survives auto-resolution (it would be encoded as the text "null").
            const problem = typedArgProblem(userParams[i]!.type, resolved[i], true);
            if (problem !== null) {
              throw new Error(
                `RunarContract.prepareCall: additionalContractInputArgs method '${methodName}' arg '${userParams[i]!.name}' (${userParams[i]!.type}) ${problem}`,
              );
            }
          }
          extraSigIndices[inputNo] = [...sigSlots];
          extraPrevoutsIndices[inputNo] = [...prevoutsSlots];
          return resolved;
        })
      : undefined;

    // Build placeholder unlocking scripts for merge inputs (witnessHex
    // suffixed for sizing — buildStatefulUnlock builds the real scripts).
    const extraUnlockPlaceholders = extraContractUtxos.map((_, i) => {
      const argsForPlaceholder = resolvedPerInputArgs?.[i] ?? resolvedArgs;
      return encodePushData('00'.repeat(72)) + this.buildUnlockingScript(methodName, argsForPlaceholder) + witnessHex;
    });

    // Coin selection for funding inputs (issue #133): don't sweep the whole
    // wallet. Compute how much the funding must cover — the contract's own
    // input value already offsets the contract/data outputs — and pick the
    // smallest largest-first set via selectUtxos (the strategy deploy uses).
    const contractOutputSats =
      (contractOutputs
        ? contractOutputs.reduce((sum, o) => sum + o.satoshis, 0)
        : (newSatoshis ?? 0))
      + resolvedDataOutputs.reduce((sum, o) => sum + o.satoshis, 0);
    const contractInputSats =
      this.currentUtxo.satoshis
      + extraContractUtxos.reduce((sum, u) => sum + u.satoshis, 0);
    const fundingTarget = Math.max(0, contractOutputSats - contractInputSats);
    // Fee sizing hint for selectUtxos: the continuation script length (falls
    // back to the first multi-output script, else 0 for stateless calls). A
    // terminal method has no continuation, but its unlock still carries a
    // preimage (and maybe codePart) as long as the spent script (F-1345).
    const fundingLockLen =
      (newLockingScript?.length ?? contractOutputs?.[0]?.script.length
        ?? (isTerminalMethod ? contractUtxo.script.length : 0)) / 2;
    // Contract-input unlock bytes. selectUtxos/estimateDeployFee otherwise model
    // ONLY the funding inputs (148-byte P2PKH each) + continuation + change —
    // they are blind to the contract input(s) being spent. For a MERGE each
    // covenant input embeds both parent txs as method args (tens of KB), so
    // ignoring them under-provisions the funding; buildCallTransaction then sees
    // change <= 0 and DROPS the change output, and the merge covenant — which
    // reconstructs [continuation][P2PKH change] UNCONDITIONALLY — fails its
    // hashOutputs OP_VERIFY. Size the funding fee against the SAME serialized
    // per-input bytes buildCallTransaction uses (32 outpoint + 4 index + varint +
    // script + 4 sequence) for the primary contract input plus every extra one.
    // Over-estimating is safe (a little more funding / higher change); under-
    // estimating is the bug. Small ops (single covenant input, tiny unlock) add
    // a correspondingly small term and are unaffected.
    const perInputBytes = (unlockHex: string): number => {
      const len = unlockHex.length / 2;
      const vi = len < 0xfd ? 1 : len <= 0xffff ? 3 : len <= 0xffffffff ? 5 : 9;
      return 32 + 4 + vi + len + 4;
    };
    // The `unlockingScript` / `extraUnlockPlaceholders` above are SIZING
    // placeholders: `encodePushData(sig72) + buildUnlockingScript(args) +
    // witnessHex`. For a stateful call the REAL unlock buildStatefulUnlock emits
    // is larger — it prepends the opSig codePart prefix and appends the BIP-143
    // preimage (whose scriptCode ≈ the locking script), the change + new-amount
    // pushes, and the method selector. That gap (~6.5 KB per input for the EAC
    // merge) is exactly what would make selectUtxos stop one UTXO short, leaving
    // change <= 0 so the covenant's [continuation][change] reconstruction fails.
    // Add a per-contract-input overestimate covering those omitted components:
    // codePart (≈ locking script) + preimage scriptCode (≈ locking script) + a
    // fixed buffer for sig/amount/selector/varint framing. Over-estimating only
    // pulls slightly more funding (bigger change) — always safe.
    const numContractInputs = 1 + extraContractUtxos.length;
    const perContractInputOverhead = 2 * Math.ceil(fundingLockLen) + 512;
    const contractInputBytes =
      perInputBytes(unlockingScript)
      + extraUnlockPlaceholders.reduce((sum, u) => sum + perInputBytes(u), 0)
      + numContractInputs * perContractInputOverhead;
    // C15: size the funding fee against ALL outputs, not just the single
    // continuation that `fundingLockLen` already covers. estimateDeployFee counts
    // one output of `fundingLockLen` bytes; add the framing (8 + varint +
    // scriptLen) of every OTHER contract output (extra multi-outputs + raw
    // outputs, finding G1) and every data output so selection does not stop one
    // UTXO short on multi-output / large-dataOutput calls. Single-output calls
    // net 0 (estimate unchanged). Over-estimating only pulls slightly more
    // funding (bigger change) — always safe.
    const outputFraming = (byteLen: number): number => {
      const vi = byteLen < 0xfd ? 1 : byteLen <= 0xffff ? 3 : byteLen <= 0xffffffff ? 5 : 9;
      return 8 + vi + byteLen;
    };
    const allOutputByteLens = [
      ...(contractOutputs
        ? contractOutputs.map((o) => o.script.length / 2)
        : newLockingScript ? [newLockingScript.length / 2] : []),
      ...resolvedDataOutputs.map((o) => o.script.length / 2),
    ];
    const totalOutputFraming = allOutputByteLens.reduce((s, n) => s + outputFraming(n), 0);
    const extraOutputBytes = Math.max(
      0, totalOutputFraming - outputFraming(Math.ceil(fundingLockLen)),
    );
    const additionalUtxos =
      candidateFundingUtxos.length > 0
        ? selectUtxos(candidateFundingUtxos, fundingTarget, fundingLockLen, feeRate, contractInputBytes, extraOutputBytes)
        : [];

    // Cap funding inputs when the caller sets maxFundingInputs. selectUtxos
    // returns the minimal largest-first set; if that still exceeds the cap the
    // funding can't cover outputs + fee within the budget, so fail loudly
    // instead of broadcasting an underfunded tx.
    if (
      options?.maxFundingInputs !== undefined &&
      additionalUtxos.length > options.maxFundingInputs
    ) {
      throw new Error(
        `RunarContract.call(${methodName}): funding requires ${additionalUtxos.length} input(s) ` +
          `but maxFundingInputs=${options.maxFundingInputs}. Increase maxFundingInputs, ` +
          `use larger UTXOs, or consolidate.`,
      );
    }

    // (resolvedPerInputArgs + extraUnlockPlaceholders are computed above, before
    // funding coin-selection, so their byte sizes feed the funding fee estimate.)

    let { tx, inputCount, changeAmount } = buildCallTransaction(
      this.currentUtxo,
      unlockingScript,
      newLockingScript,
      newSatoshis,
      changeAddress,
      changeScript,
      additionalUtxos.length > 0 ? additionalUtxos : undefined,
      feeRate,
      {
        contractOutputs,
        additionalContractInputs: extraContractUtxos.length > 0
          ? extraContractUtxos.map((utxo, i) => ({ utxo, unlockingScript: extraUnlockPlaceholders[i]! }))
          : undefined,
        dataOutputs: resolvedDataOutputs.length > 0 ? resolvedDataOutputs : undefined,
        // Thread CallOptions.locktime so contracts asserting
        // extractLocktime(preimage) can succeed. Default unset → 0.
        locktime: options?.locktime,
        // Thread CallOptions.sequence (issue #131): a non-zero locktime needs
        // non-final input sequences or consensus ignores nLockTime.
        sequence: options?.sequence,
        version: callTxVersion(this.artifact, methodName),
      },
    );

    // Sign P2PKH funding inputs (with fundingSigner — issue #134)
    let txHex = tx.toHex();
    const p2pkhStartIdx = 1 + extraContractUtxos.length;
    for (let i = p2pkhStartIdx; i < inputCount; i++) {
      const utxo = additionalUtxos[i - p2pkhStartIdx];
      if (utxo) {
        const sig = await fundingSigner.sign(txHex, i, utxo.script, utxo.satoshis);
        const pubKey = await fundingSigner.getPublicKey();
        const unlockScript = encodePushData(sig) + encodePushData(pubKey);
        tx.inputs[i]!.unlockingScript = UnlockingScript.fromHex(unlockScript);
        invalidateTxCache(tx);
        txHex = tx.toHex();
      }
    }

    let finalPreimage = '';

    if (isStateful) {
      const perInputArgs = options?.additionalContractInputArgs;

      // Helper: build a stateful unlock. For inputIdx===0 (primary), keeps
      // placeholder Sig params. For inputIdx>0 (extra), signs with signer.
      const buildStatefulUnlock = async (
        currentTx: BsvTransaction, inputIdx: number, subscript: string, sats: number,
        argsOverride?: unknown[], txChangeAmount?: number,
      ): Promise<{ unlock: string; preimage: string }> => {
        // N-253: preimage only -- the stateful unlock carries no OP_PUSH_TX signature.
        const { preimageHex: preimage } = this.computeOpPushTxPreimageWithCodeSep(
          currentTx, inputIdx, subscript, sats, methodIndex, preimageSlots,
        );
        const baseArgs = argsOverride ?? resolvedArgs;
        const inputArgs = [...baseArgs];
        // Only sign Sig params for extra inputs, not the primary
        if (inputIdx > 0) {
          // Stateful: user checkSig is AFTER OP_CODESEPARATOR — use trimmed script.
          const slots = extraSigIndices[inputIdx - 1] ?? sigIndices;
          const currentHex = currentTx.toHex();
          for (const idx of slots) {
            const trimmedSubscript = this.getSubscriptForSigning(subscript, methodIndex, slots, idx);
            inputArgs[idx] = await signer.sign(currentHex, inputIdx, trimmedSubscript, sats);
          }
        }
        const prevoutsSlots = inputIdx > 0
          ? extraPrevoutsIndices[inputIdx - 1] ?? prevoutsIndices
          : prevoutsIndices;
        if (prevoutsSlots.length > 0) {
          const allPrevoutsHex = serializeOutpoints(currentTx);
          for (const idx of prevoutsSlots) {
            inputArgs[idx] = allPrevoutsHex;
          }
        }
        let argsHex = '';
        for (const arg of inputArgs) argsHex += encodeArg(arg);
        let changeHex = '';
        if (methodNeedsChange && changePKHHex) {
          changeHex = encodePushData(changePKHHex) + encodeArg(BigInt(txChangeAmount ?? 0));
        }
        let newAmountHex = '';
        if (methodNeedsNewAmount) {
          newAmountHex = encodeArg(BigInt(newSatoshis ?? this.currentUtxo!.satoshis));
        }
        const unlock = this.buildStatefulPrefix('', methodUsesCodePart) + argsHex + changeHex + newAmountHex + encodePushData(preimage) + witnessHex + methodSelectorHex;
        return { unlock, preimage };
      };

      // First pass
      const { unlock: input0Unlock } = await buildStatefulUnlock(
        tx, 0, contractUtxo.script, contractUtxo.satoshis,
        undefined, changeAmount,
      );
      const extraUnlocks: string[] = [];
      for (let i = 0; i < extraContractUtxos.length; i++) {
        const mu = extraContractUtxos[i]!;
        const extraArgs = perInputArgs?.[i] ? resolvedPerInputArgs?.[i] : undefined;
        const { unlock } = await buildStatefulUnlock(tx, i + 1, mu.script, mu.satoshis, extraArgs, changeAmount);
        extraUnlocks.push(unlock);
      }

      // Rebuild TX with real unlocking scripts.
      //
      // Deep-review finding C13: the funding coin-selection above ran against
      // an ESTIMATE (placeholder unlock + the `perContractInputOverhead`
      // heuristic), not this REAL unlock — and there is no re-selection pass
      // here if the real size turns out bigger than estimated. Investigated:
      // this IS reachable (e.g. a stateful method whose current — spent —
      // locking script is far larger than its new/continuation one, since the
      // heuristic only has the NEW script's length to go on; see
      // `c13-call-funding-fee-bound.test.ts`). It can NEVER produce an
      // invalid or overspending tx, though: `buildCallTransaction` always
      // computes fee/change from these REAL bytes (not the estimate), and
      // finding C3's fail-closed guard guarantees `totalInput >=
      // contractOutputSats`, so the worst case is a lower-than-intended fee
      // down to (and never below) 0 — the same zero-fee "exact cover" floor
      // issue #116 already established as valid/intentional. No re-selection
      // loop is added here; see the linked test for the invariant this bound
      // relies on.
      ({ tx, inputCount, changeAmount } = buildCallTransaction(
        this.currentUtxo,
        input0Unlock,
        newLockingScript,
        newSatoshis,
        changeAddress,
        changeScript,
        additionalUtxos.length > 0 ? additionalUtxos : undefined,
        feeRate,
        {
          contractOutputs,
          additionalContractInputs: extraContractUtxos.length > 0
            ? extraContractUtxos.map((utxo, i) => ({ utxo, unlockingScript: extraUnlocks[i]! }))
            : undefined,
          dataOutputs: resolvedDataOutputs.length > 0 ? resolvedDataOutputs : undefined,
          // Rebuild path must honor the override too: a preimage computed on a
          // rebuilt tx with locktime 0 would mismatch the final on-chain tx.
          locktime: options?.locktime,
          // Same for sequence — the second-pass preimage must see the final
          // input sequences (issue #131).
          sequence: options?.sequence,
          version: callTxVersion(this.artifact, methodName),
        },
      ));
      if (isTerminalMethod && !(changeAmount > 0) && resolvedDataOutputs.length === 0) {
        // F-1345: with no change the tx would have no output at all.
        throw new Error(
          `RunarContract.prepareCall: insufficient funds: the inputs of terminal method '${methodName}' ` +
            'do not cover the fee, so nothing would be returned. Fund the signer address ' +
            '(or pass fundingSigner) and call again.',
        );
      }

      // Second pass: recompute with final tx
      const { unlock: finalInput0Unlock, preimage } = await buildStatefulUnlock(
        tx, 0, contractUtxo.script, contractUtxo.satoshis,
        undefined, changeAmount,
      );
      finalPreimage = preimage;
      tx.inputs[0]!.unlockingScript = UnlockingScript.fromHex(finalInput0Unlock);
      invalidateTxCache(tx);

      for (let i = 0; i < extraContractUtxos.length; i++) {
        const mu = extraContractUtxos[i]!;
        const extraArgs = perInputArgs?.[i] ? resolvedPerInputArgs?.[i] : undefined;
        const { unlock: finalMergeUnlock } = await buildStatefulUnlock(tx, i + 1, mu.script, mu.satoshis, extraArgs, changeAmount);
        tx.inputs[i + 1]!.unlockingScript = UnlockingScript.fromHex(finalMergeUnlock);
        invalidateTxCache(tx);
      }

      // Re-sign P2PKH funding inputs (with fundingSigner — issue #134)
      txHex = tx.toHex();
      for (let i = p2pkhStartIdx; i < inputCount; i++) {
        const utxo = additionalUtxos[i - p2pkhStartIdx];
        if (utxo) {
          const sig = await fundingSigner.sign(txHex, i, utxo.script, utxo.satoshis);
          const pubKey = await fundingSigner.getPublicKey();
          const unlockScript = encodePushData(sig) + encodePushData(pubKey);
          tx.inputs[i]!.unlockingScript = UnlockingScript.fromHex(unlockScript);
          invalidateTxCache(tx);
          txHex = tx.toHex();
        }
      }

      // Update resolvedArgs with real prevouts so finalizeCall can
      // rebuild the primary unlock with correct allPrevouts values.
      if (prevoutsIndices.length > 0) {
        let allPrevoutsHex = '';
        for (const inp of tx.inputs) {
          const txidLE = inp.sourceTXID!.match(/.{2}/g)!.reverse().join('');
          const voutLE = inp.sourceOutputIndex.toString(16).padStart(8, '0')
            .match(/.{2}/g)!.reverse().join('');
          allPrevoutsHex += txidLE + voutLE;
        }
        for (const idx of prevoutsIndices) {
          resolvedArgs[idx] = allPrevoutsHex;
        }
      }
    } else if (needsOpPushTx || sigIndices.length > 0) {
      // Stateless: keep placeholder sigs, compute OP_PUSH_TX
      // N-433: preimage only -- buildStatefulPrefix ignores the signature.
      if (needsOpPushTx) {
        const { preimageHex } = this.computeOpPushTxPreimageWithCodeSep(
          tx, 0, contractUtxo.script, contractUtxo.satoshis, methodIndex, preimageSlots,
        );
        resolvedArgs[preimageIndex] = preimageHex;
      }
      // Don't sign Sig params — keep placeholders
      let realUnlockingScript = this.buildUnlockingScript(methodName, resolvedArgs, witnessHex);
      if (needsOpPushTx) {
        realUnlockingScript = this.buildStatefulPrefix('') + realUnlockingScript;
        tx.inputs[0]!.unlockingScript = UnlockingScript.fromHex(realUnlockingScript);
        invalidateTxCache(tx);
        const { preimageHex: finalPre } = this.computeOpPushTxPreimageWithCodeSep(
          tx, 0, contractUtxo.script, contractUtxo.satoshis, methodIndex, preimageSlots,
        );
        resolvedArgs[preimageIndex] = finalPre;
        finalPreimage = finalPre;
        realUnlockingScript = this.buildStatefulPrefix('') +
          this.buildUnlockingScript(methodName, resolvedArgs, witnessHex);

        // N-258: a zero-mutable-field StatefulSmartContract merge. Each
        // extra contract input gets a REAL unlock of the same layout as the
        // primary's: its own OP_PUSH_TX preimage (its own outpoint,
        // scriptCode and amount) and its Sig params signed at its own input
        // index over the post-OP_CODESEPARATOR subscript (the contract is
        // parentStateful, issue #44). Built here once so the rebuild below
        // sizes fee/change against real bytes, and again after it because
        // the rebuild can move the change output that the sighash commits.
        // Same subscript index call() uses to sign the primary's Sig params.
        const sigMethodIndex = Math.max(
          0, this.artifact.abi.methods.filter((m) => m.isPublic).findIndex((m) => m.name === methodName),
        );
        const buildExtraUnlock = async (currentTx: BsvTransaction, i: number): Promise<string> => {
          const mu = extraContractUtxos[i]!;
          const inputArgs = [...(resolvedPerInputArgs?.[i] ?? resolvedArgs)];
          const { preimageHex: extraPre } = this.computeOpPushTxPreimageWithCodeSep(
            currentTx, i + 1, mu.script, mu.satoshis, methodIndex, preimageSlots,
          );
          const currentHex = currentTx.toHex();
          const slots = extraSigIndices[i] ?? sigIndices;
          for (const idx of slots) {
            const sigSubscript = this.getSubscriptForSigning(mu.script, sigMethodIndex, slots, idx);
            inputArgs[idx] = await signer.sign(currentHex, i + 1, sigSubscript, mu.satoshis);
          }
          for (const idx of extraPrevoutsIndices[i] ?? []) {
            inputArgs[idx] = serializeOutpoints(currentTx);
          }
          inputArgs[preimageIndex] = extraPre;
          return this.buildStatefulPrefix('') + this.buildUnlockingScript(methodName, inputArgs, witnessHex);
        };
        const extraRealUnlocks: string[] = [];
        for (let i = 0; i < extraContractUtxos.length; i++) {
          extraRealUnlocks.push(await buildExtraUnlock(tx, i));
        }

        // N-085: the BIP-143 scriptCode is everything AFTER the
        // checkPreimage-injected OP_CODESEPARATOR, which can sit right at
        // method entry — for a zero-mutable-field StatefulSmartContract
        // (empty `stateFields` makes `isStateful` false here even though it
        // IS `parentStateful` and still auto-injects checkPreimage) that
        // leaves almost the ENTIRE locking script as scriptCode. The real
        // preimage — and therefore `realUnlockingScript` — can end up far
        // bigger than the sizing pass above assumed (which stubbed a short
        // placeholder preimage). The `isStateful` branch above already
        // re-derives fee/change from the REAL unlock via a second
        // `buildCallTransaction` call; do the same here so `changeAmount`
        // isn't pinned to the undersized estimate — otherwise the broadcast
        // tx pays less than the fee floor even though its real byte size is
        // larger than what fee/change were computed for.
        ({ tx, inputCount, changeAmount } = buildCallTransaction(
          this.currentUtxo,
          realUnlockingScript,
          newLockingScript,
          newSatoshis,
          changeAddress,
          changeScript,
          additionalUtxos.length > 0 ? additionalUtxos : undefined,
          feeRate,
          {
            contractOutputs,
            additionalContractInputs: extraContractUtxos.length > 0
              ? extraContractUtxos.map((utxo, i) => ({ utxo, unlockingScript: extraRealUnlocks[i]! }))
              : undefined,
            dataOutputs: resolvedDataOutputs.length > 0 ? resolvedDataOutputs : undefined,
            locktime: options?.locktime,
            sequence: options?.sequence,
            version: callTxVersion(this.artifact, methodName),
          },
        ));
        // buildCallTransaction above returned a FRESH Transaction whose P2PKH
        // funding inputs (already signed once, before this stateless branch
        // ran) are blank again — re-sign them against the rebuilt tx (issue
        // #134's fundingSigner), mirroring the isStateful branch's re-sign
        // step below.
        txHex = tx.toHex();
        for (let i = p2pkhStartIdx; i < inputCount; i++) {
          const utxo = additionalUtxos[i - p2pkhStartIdx];
          if (utxo) {
            const sig = await fundingSigner.sign(txHex, i, utxo.script, utxo.satoshis);
            const pubKey = await fundingSigner.getPublicKey();
            const unlockScript = encodePushData(sig) + encodePushData(pubKey);
            tx.inputs[i]!.unlockingScript = UnlockingScript.fromHex(unlockScript);
            invalidateTxCache(tx);
            txHex = tx.toHex();
          }
        }
        // The rebuild may have changed the change output's satoshis, which
        // hashOutputs (and therefore the preimage above) commits to — the
        // preimage is now stale. Recompute it against the REBUILT tx before
        // embedding it in the final unlock (same scriptCode => same preimage
        // byte length, so this does not reopen the sizing question above).
        tx.inputs[0]!.unlockingScript = UnlockingScript.fromHex(realUnlockingScript);
        invalidateTxCache(tx);
        const { preimageHex: rebuiltPre } = this.computeOpPushTxPreimageWithCodeSep(
          tx, 0, contractUtxo.script, contractUtxo.satoshis, methodIndex, preimageSlots,
        );
        resolvedArgs[preimageIndex] = rebuiltPre;
        finalPreimage = rebuiltPre;
        realUnlockingScript = this.buildStatefulPrefix('') +
          this.buildUnlockingScript(methodName, resolvedArgs, witnessHex);

        // N-258: re-derive every extra input's preimage and Sig against the
        // rebuilt tx (its change output is final now).
        for (let i = 0; i < extraContractUtxos.length; i++) {
          tx.inputs[i + 1]!.unlockingScript = UnlockingScript.fromHex(await buildExtraUnlock(tx, i));
          invalidateTxCache(tx);
        }
      }
      tx.inputs[0]!.unlockingScript = UnlockingScript.fromHex(realUnlockingScript);
      invalidateTxCache(tx);
      if (!finalPreimage && needsOpPushTx) {
        finalPreimage = resolvedArgs[preimageIndex] as string;
      }
    }

    // Compute sighash from preimage (C19: the true BIP-143 digest external
    // signers must ECDSA-sign — hash256(preimage), not sha256(preimage)).
    const sighash = this.userSigDigest(
      finalPreimage, tx, contractUtxo, methodIndex, sigIndices, parentStateful, preimageSlots,
    );

    return {
      sighash,
      preimage: finalPreimage,
      tx,
      sigIndices,
      _methodName: methodName,
      _resolvedArgs: resolvedArgs,
      _methodSelectorHex: methodSelectorHex,
      _isStateful: isStateful,
      _parentStateful: parentStateful,
      _isTerminal: false,
      _needsOpPushTx: needsOpPushTx,
      _methodNeedsChange: methodNeedsChange,
        _methodUsesCodePart: methodUsesCodePart,
      _changePKHHex: changePKHHex,
      _changeAmount: changeAmount,
      _methodNeedsNewAmount: methodNeedsNewAmount,
      _newAmount: newSatoshis ?? this.currentUtxo.satoshis,
      _preimageIndex: preimageIndex,
      _contractUtxo: contractUtxo,
      _newLockingScript: newLockingScript ?? '',
      _newSatoshis: newSatoshis ?? 0,
      _hasMultiOutput: !!hasMultiOutput,
      _contractOutputs: contractOutputs ?? [],
      _continuations: continuations,
      _intentWitnessHex: witnessHex,
      _dryRun: options?.dryRun ?? false,
      _fundingCheck: options?.allowFeeBelowRate ? undefined : {
        utxos: [contractUtxo, ...extraContractUtxos, ...additionalUtxos]
          .map((u) => ({ txid: u.txid, outputIndex: u.outputIndex, satoshis: u.satoshis })),
        feeRate,
      },
    };
  }

  /**
   * Complete a prepared call by injecting external signatures and broadcasting.
   *
   * @param prepared    — The `PreparedCall` returned by `prepareCall()`.
   * @param signatures  — Map from arg index to DER signature hex (with sighash byte).
   *                      Each key must be one of `prepared.sigIndices`. Anything
   *                      but strict DER plus one sighash byte, or an empty
   *                      signature, is refused before anything is consumed or
   *                      broadcast.
   * @param lateArgs    — Optional map from arg index to hex, for byte-string
   *                      arguments whose value is only known after signing (for
   *                      example a WOTS+ signature over sha256 of the ECDSA
   *                      signature). Each was passed to `prepareCall` as a hex
   *                      placeholder of the SAME byte length, so the transaction
   *                      size, and so the fee, is unchanged; the unlocking script
   *                      is not covered by the sighash, so `signatures` still
   *                      hold. Sig and SigHashPreimage slots, non-byte-string
   *                      params and a length change are refused before anything
   *                      is consumed or broadcast.
   */
  async finalizeCall(
    prepared: PreparedCall,
    signatures: Record<number, string>,
    lateArgs?: Record<number, string>,
  ): Promise<CallResult> {
    // A second finalize of the same PreparedCall is refused below (C29) and
    // must not touch the state the first one committed.
    // D12 SDK-F2: the post-call state is committed by finalizeCallOnce only
    // after a successful broadcast, so a refused or failed finalize leaves
    // the tracked state exactly as it was. It must not "restore" anything:
    // with two outstanding PreparedCalls, the other one may already have
    // committed its state, and putting back this call's entry state would
    // clobber it.
    for (const idx of prepared.sigIndices) {
      const sig = signatures[idx];
      if (sig === undefined || isEmptySig(sig) || isChecksigFormatOrEmpty(sig)) continue; // F-247 reports a missing one
      throw new Error(
        `RunarContract.finalizeCall: signature for argument ${idx} of method '${prepared._methodName}' is not ` +
          'strict DER followed by one sighash-type byte (an empty signature is allowed). ' +
          'OP_CHECKSIG aborts on it; nothing was broadcast.',
      );
    }
    return this.finalizeCallOnce(prepared, signatures, lateArgs);
  }

  /**
   * Validate `finalizeCall`'s late arguments against the prepared call: each
   * index names a user-visible byte-string param (not Sig / SigHashPreimage)
   * whose prepare-time value was a hex placeholder of the same byte length.
   */
  private checkLateArgs(prepared: PreparedCall, lateArgs: Record<number, string>): void {
    const where = `RunarContract.finalizeCall: late argument`;
    const method = this.artifact.abi.methods.find((m) => m.name === prepared._methodName && m.isPublic);
    if (!method) throw new Error(`${where}: method '${prepared._methodName}' not found in the ABI`);
    const userParams = method.params.filter((p) => !isSdkSuppliedParam(p, prepared._isStateful));
    for (const [key, value] of Object.entries(lateArgs)) {
      const idx = Number(key);
      const param = Number.isInteger(idx) ? userParams[idx] : undefined;
      if (!param) {
        throw new Error(`${where} ${key}: method '${prepared._methodName}' has no argument at that index`);
      }
      if (param.type === 'Sig' || param.type === 'SigHashPreimage' || prepared.sigIndices.includes(idx)) {
        throw new Error(
          `${where} ${idx} ('${param.name}'): ${param.type} slots are filled by the signatures map or the ` +
            `SDK, not by lateArgs`,
        );
      }
      if (!BYTE_STRING_CTOR_TYPES.has(param.type)) {
        throw new Error(
          `${where} ${idx} ('${param.name}'): only byte-string params can be supplied late, this one is ${param.type}`,
        );
      }
      if (typeof value !== 'string' || !/^(?:[0-9a-fA-F]{2})*$/.test(value)) {
        throw new Error(`${where} ${idx} ('${param.name}'): value must be an even-length hex string`);
      }
      const placeholder = prepared._resolvedArgs[idx];
      if (typeof placeholder !== 'string' || !/^(?:[0-9a-fA-F]{2})*$/.test(placeholder)) {
        throw new Error(
          `${where} ${idx} ('${param.name}'): prepareCall must have been given a hex placeholder for it`,
        );
      }
      if (placeholder.length !== value.length) {
        throw new Error(
          `${where} ${idx} ('${param.name}'): must have the same byte length as its prepareCall placeholder ` +
            `(${placeholder.length / 2} bytes), got ${value.length / 2}. A different length changes the ` +
            `transaction size the fee was computed for.`,
        );
      }
    }
  }

  private async finalizeCallOnce(
    prepared: PreparedCall,
    signatures: Record<number, string>,
    lateArgs?: Record<number, string>,
  ): Promise<CallResult> {
    // C29: one-shot guard. Mark consumed BEFORE any mutation/broadcast work
    // so a second call fails fast regardless of whether the first attempt
    // succeeded, was rejected by the C8 dry-run, or threw during broadcast —
    // `prepared.tx` may already have been mutated by that first attempt in
    // every one of those cases.
    if (consumedPreparedCalls.has(prepared)) {
      throw new Error(
        'RunarContract.finalizeCall: this PreparedCall has already been finalized (deep-review C29). ' +
          'A PreparedCall is one-shot — call prepareCall() again to build a fresh one.',
      );
    }
    // Refuse bad late arguments before the PreparedCall is consumed, so a
    // mistake can be corrected and finalize retried.
    if (lateArgs) this.checkLateArgs(prepared, lateArgs);
    consumedPreparedCalls.add(prepared);

    const { provider } = this.resolveProviderSigner();

    // F-247: every declared sigIndices slot MUST be covered by `signatures`.
    // A missing entry would otherwise leave `resolvedArgs[idx]` at the
    // `'00'.repeat(72)` placeholder stubbed in by `prepareCall` — a
    // well-formed but all-zero signature push that silently reaches
    // `provider.broadcast()` below instead of being refused up front.
    const missingSigIndices = prepared.sigIndices.filter((idx) => signatures[idx] === undefined);
    if (missingSigIndices.length > 0) {
      throw new Error(
        `RunarContract.finalizeCall: missing signature(s) for method ` +
          `'${prepared._methodName}' at sigIndices [${missingSigIndices.join(', ')}] (F-247). ` +
          `Every index in \`prepared.sigIndices\` must have a corresponding entry in the ` +
          `\`signatures\` map, or finalizeCall would broadcast a 72-byte all-zero placeholder ` +
          `signature in its place.`,
      );
    }

    // Replace placeholder sigs with real signatures, then the late arguments
    // (validated above) with their values.
    const resolvedArgs = [...prepared._resolvedArgs];
    for (const idx of prepared.sigIndices) {
      if (signatures[idx] !== undefined) {
        resolvedArgs[idx] = signatures[idx];
      }
    }
    for (const [key, value] of Object.entries(lateArgs ?? {})) resolvedArgs[Number(key)] = value;

    // Assemble the primary unlocking script
    let primaryUnlock: string;
    if (prepared._isStateful) {
      let argsHex = '';
      for (const arg of resolvedArgs) argsHex += encodeArg(arg);
      let changeHex = '';
      if (prepared._methodNeedsChange && prepared._changePKHHex) {
        changeHex = encodePushData(prepared._changePKHHex) +
          encodeArg(BigInt(prepared._changeAmount));
      }
      let newAmountHex = '';
      if (prepared._methodNeedsNewAmount) {
        newAmountHex = encodeArg(BigInt(prepared._newAmount));
      }
      primaryUnlock =
        // F-369: buildStatefulPrefix's first param is accepted for call-site
        // compatibility but ignored (post-BUG-100 no signature is pushed) —
        // pass '' rather than a now-nonexistent `prepared.opPushTxSig`.
        this.buildStatefulPrefix('', prepared._methodUsesCodePart ?? prepared._methodNeedsChange) +
        argsHex +
        changeHex +
        newAmountHex +
        encodePushData(prepared.preimage) +
        prepared._intentWitnessHex +
        prepared._methodSelectorHex;
    } else if (prepared._needsOpPushTx) {
      // Stateless with SigHashPreimage: put preimage into resolvedArgs
      if (prepared._preimageIndex >= 0) {
        resolvedArgs[prepared._preimageIndex] = prepared.preimage;
      }
      primaryUnlock = this.buildStatefulPrefix('') +
        this.buildUnlockingScript(prepared._methodName, resolvedArgs, prepared._intentWitnessHex);
    } else {
      primaryUnlock = this.buildUnlockingScript(prepared._methodName, resolvedArgs, prepared._intentWitnessHex);
    }

    // Insert primary unlock into the transaction
    const finalTx = prepared.tx;
    finalTx.inputs[0]!.unlockingScript = UnlockingScript.fromHex(primaryUnlock);
    invalidateTxCache(finalTx);

    // C8: local pre-broadcast dry-run. Replay the fully-signed primary
    // contract input through @bsv/sdk's production Spend interpreter and fail
    // closed — instead of broadcasting a tx the network would reject — unless
    // the caller opted IN (CallOptions.dryRun, threaded via prepareCall).
    // Opt-in rather than default-on: see the CallOptions.dryRun docstring for
    // the false-rejection evidence that forced this polarity.
    if (prepared._dryRun) {
      const dryRun = dryRunContractInput(
        finalTx, 0, prepared._contractUtxo.script, prepared._contractUtxo.satoshis,
      );
      if (!dryRun.valid) {
        throw new Error(
          `RunarContract.finalizeCall: local pre-broadcast dry-run rejected the primary ` +
            `contract input (deep-review C8)${dryRun.error ? `: ${dryRun.error}` : ' (script evaluated to false)'}. ` +
            `Refusing to broadcast a tx the network would reject. Omit { dryRun: true } in ` +
            `CallOptions to bypass (see PreparedCall docs).`,
        );
      }
    }

    // D12 SDK-F4: refuse an underfunded call (funding missing or short)
    // locally instead of handing it to the node. The fee model is the one the builders size against and the
    // validating MockProvider enforces: ceil(size * feeRate / 1000).
    const inputSatoshis = prepared._fundingCheck
      ? sumKnownInputSatoshis(finalTx, prepared._fundingCheck.utxos)
      : undefined;
    if (prepared._fundingCheck && inputSatoshis !== undefined) {
      const { feeRate } = prepared._fundingCheck;
      const totalOut = finalTx.outputs.reduce((sum, o) => sum + (o.satoshis ?? 0), 0);
      const sizeBytes = finalTx.toHex().length / 2;
      const required = Math.ceil((sizeBytes * feeRate) / 1000);
      const paid = inputSatoshis - totalOut;
      // Only a call whose funding is exhausted (no change output left to
      // draw from) is refused here: that is missing or short funding. A
      // shortfall WITH change is a size-estimate gap, not a funding one, and
      // stays the node's call.
      if (paid < required && !(prepared._changeAmount > 0)) {
        throw new Error(
          `RunarContract.finalizeCall(${prepared._methodName}): insufficient funds: the transaction pays a fee of ` +
            `${paid} sats but needs >= ${required} sats (${sizeBytes} B @ ${feeRate} sat/KB). ` +
            'Fund the signer address (or pass fundingSigner) and call again; nothing was broadcast.',
        );
      }
    }

    // Broadcast
    const txid = await provider.broadcast(finalTx);

    // Update tracked UTXO. The continuation is read from `_continuations` by
    // OUTPUT INDEX (#197) — never found by script equality, which is ambiguous
    // when a raw output carries the same script — and with more than one
    // continuation the index-ordered FIRST is tracked (all are reported in the
    // result). No continuation (terminal, or raw outputs only) clears it.
    const tracked = prepared._isStateful ? prepared._continuations[0] : undefined;
    this.currentUtxo = tracked
      ? { txid, outputIndex: tracked.outputIndex, satoshis: tracked.satoshis, script: tracked.script }
      : null;
    // D12 SDK-F1/F2: the broadcast succeeded, so commit the post-call state
    // prepareCall derived (prepareCall itself never changes tracked state).
    if (prepared._stateAfter) this._state = { ...prepared._stateAfter };

    const txData = await provider.getTransaction(txid).catch((err) => {
      // Audit finding C4 — see the peer fallback in `deploy()`.
      console.warn('Failed to fetch transaction after broadcast:', err);
      return txToTransactionData(txid, finalTx);
    });

    return {
      txid,
      tx: txData,
      continuations: prepared._isStateful
        ? prepared._continuations.map(({ outputIndex, satoshis, state }) => ({ outputIndex, satoshis, state }))
        : [],
    };
  }

  // -------------------------------------------------------------------------
  // State access
  // -------------------------------------------------------------------------

  /** Get the current contract state (for stateful contracts). */
  get state(): Record<string, unknown> {
    return { ...this._state };
  }

  /** Update state values directly (for stateful contracts). */
  /**
   * The locking script for an arbitrary state, built exactly as
   * `getLockingScript()` builds it (inscription envelope, no state section for
   * zero mutable fields), WITHOUT leaving `_state` changed.
   */
  private lockingScriptForState(state: Record<string, unknown>): string {
    const saved = this._state;
    this._state = { ...state };
    try {
      return this.getLockingScript();
    } finally {
      this._state = saved;
    }
  }

  setState(newState: Record<string, unknown>): void {
    this._state = this.mergedState(this._state, newState);
  }

  /**
   * `state` with `update` applied, FixedArray fields in grouped form only
   * (F-0448). The scalar names of a field (`grid__0`) win over its grouped value
   * in `serializeState` and at the interpreter boundary, so a scalar kept from
   * an earlier call would hide a grouped value written later. Scalars in
   * `update` still win: they are folded into the grouped value.
   */
  private mergedState(
    state: Record<string, unknown>, update: Record<string, unknown>,
  ): Record<string, unknown> {
    const merged = { ...state, ...update };
    for (const field of this.artifact.stateFields ?? []) {
      if (!field.fixedArray) continue;
      const names = field.fixedArray.syntheticNames;
      if (!names.some((n) => n in merged)) continue;
      // flattenFixedArrayState refuses a grouped value of the wrong shape.
      const flat = flattenFixedArrayState(merged, [field]);
      merged[field.name] = regroupFixedArrayState(flat, [field])[field.name];
      for (const n of names) delete merged[n];
    }
    return merged;
  }

  // -------------------------------------------------------------------------
  // Intent-intrinsic witness values
  // -------------------------------------------------------------------------

  /**
   * Supply the prev-output locking-script witness for input `inputIndex`.
   * Required for methods that call `extractPrevOutputScript(inputIndex)`,
   * which the compiler lowers into an auto-injected
   * `_prevOutScript_<inputIndex>` ABI param.
   *
   * @param inputIndex the literal input index passed to extractPrevOutputScript
   * @param bytes      hex string (with or without 0x prefix) or raw bytes
   */
  setPrevOutScript(inputIndex: number, bytes: string | Uint8Array): void {
    this._prevOutScripts.set(inputIndex, normalizeWitnessBytes(bytes));
  }

  /**
   * Supply the serialised-outputs witness for the current call.
   * Required for methods that call `requireOutputP2PKH(...)`, which the
   * compiler lowers into an auto-injected `_serialisedOutputs` ABI param.
   *
   * @param bytes hex string (with or without 0x prefix) or raw bytes
   */
  setSerialisedOutputs(bytes: string | Uint8Array): void {
    this._serialisedOutputs = normalizeWitnessBytes(bytes);
  }

  /**
   * Build the trailing witness-hex for the auto-injected intent-intrinsic
   * params of a method, in ABI order (`_prevOutScript_*` first, then
   * `_serialisedOutputs`). Each value is pushed via PUSHDATA so that the
   * on-chain method body's `load_param` lifts the exact bytes the caller set.
   *
   * Throws {@link WitnessValueMissingError} for any auto-injected param the
   * caller hasn't supplied via setPrevOutScript / setSerialisedOutputs.
   */
  private buildIntentWitnessHex(method: ABIMethod): string {
    let hex = '';
    for (const p of method.params) {
      if (p.name.startsWith('_prevOutScript_')) {
        const idxStr = p.name.slice('_prevOutScript_'.length);
        const idx = Number(idxStr);
        const val = this._prevOutScripts.get(idx);
        if (val === undefined) {
          throw new WitnessValueMissingError({
            paramName: p.name,
            methodName: method.name,
            contractName: this.artifact.contractName,
          });
        }
        hex += encodePushData(val);
      } else if (p.name === '_serialisedOutputs') {
        if (this._serialisedOutputs === null) {
          throw new WitnessValueMissingError({
            paramName: p.name,
            methodName: method.name,
            contractName: this.artifact.contractName,
          });
        }
        hex += encodePushData(this._serialisedOutputs);
      }
    }
    return hex;
  }

  // -------------------------------------------------------------------------
  // Script construction
  // -------------------------------------------------------------------------

  /**
   * Get the full locking script hex for the contract.
   *
   * For stateful contracts this includes the code followed by OP_RETURN and
   * the serialized state fields.
   */
  getLockingScript(): string {
    // Use stored code script from chain if available (reconnected contract).
    // When loaded from chain, _codeScript already contains the inscription
    // envelope (if any). When built from the template, we splice it in.
    const builtFromTemplate = this._codeScript === null;
    let script = this._codeScript ?? this.buildCodeScript();

    // Inject inscription envelope between code and state (template-built only;
    // chain-loaded _codeScript already includes it).
    if (builtFromTemplate && this._inscription) {
      script += buildInscriptionEnvelope(
        this._inscription.contentType,
        this._inscription.data,
      );
    }

    // Append state section for stateful contracts
    if (this.artifact.stateFields && this.artifact.stateFields.length > 0) {
      const stateHex = serializeState(this.artifact.stateFields, this._state);
      if (stateHex.length > 0) {
        script += '6a'; // OP_RETURN
        script += stateHex;
      }
    }

    return script;
  }

  /**
   * Build the code portion of the locking script from the artifact and
   * constructor args. This is the script without any state suffix.
   */
  private buildCodeScript(): string {
    let script = this.artifact.script;

    const hasConstructorSlots = this.artifact.constructorSlots && this.artifact.constructorSlots.length > 0;
    const hasCodeSepSlots = this.artifact.codeSepIndexSlots && this.artifact.codeSepIndexSlots.length > 0;
    // F-0141: a `codePartLenSlots`-only artifact still needs its length pins
    // patched; skipping this block deployed the template placeholder and made
    // every spend fail (matches Java `ContractScript.buildCodeScript`).
    const hasCodePartLenSlots = !!this.artifact.codePartLenSlots && this.artifact.codePartLenSlots.length > 0;

    if (hasConstructorSlots || hasCodeSepSlots || hasCodePartLenSlots) {
      // Build a unified list of all template slot substitutions, then process
      // them in descending byte-offset order so each splice doesn't invalidate
      // the positions of earlier (higher-offset) entries.
      type Substitution = { byteOffset: number; encoded: string };
      const subs: Substitution[] = [];

      // Constructor arg slots: replace OP_0 placeholder with encoded arg.
      // N-081: the constructor only checks `constructorArgs.length` against
      // `abi.constructor.params.length` (see the constructor above) — it never
      // cross-checks that every slot's paramIndex actually falls within that
      // range. A malformed or hostile artifact can declare a slot whose
      // paramIndex is out of bounds; without this check,
      // `this.constructorArgs[slot.paramIndex]` reads `undefined`, which
      // `encodeArg`'s fallback silently turns into the literal bytes of the
      // string "undefined" spliced into the deployed script. Fail closed
      // with a named error instead (see `resolveConstructorArg`, shared with
      // `adjustCodeSepOffset` and `_resolvedCodeSepSlotValues` — N-223).
      if (hasConstructorSlots) {
        for (const slot of this.artifact.constructorSlots!) {
          subs.push({
            byteOffset: slot.byteOffset,
            encoded: encodeArg(this.resolveConstructorArg(slot.paramIndex)),
          });
        }
      }

      // CodeSepIndex slots: replace OP_0 placeholder with encoded adjusted
      // codeSeparatorIndex. The adjusted value accounts for constructor arg
      // expansion AND earlier codeSepIndex slot expansions that shift
      // OP_CODESEPARATOR positions in the substituted script.
      if (hasCodeSepSlots) {
        const resolved = this._resolvedCodeSepSlotValues();
        for (const rs of resolved) {
          subs.push({
            byteOffset: rs.templateByteOffset,
            encoded: encodeScriptNumber(BigInt(rs.adjustedValue)),
          });
        }
      }

      // F-0462: check every descriptor against the untouched template before
      // the first splice: each slot sits on its own OP_0 placeholder.
      const seen = new Set<number>();
      const check = (byteOffset: number, kind: string, label: string): void => {
        assertPlaceholderByte(this.artifact, byteOffset, kind, label, 'RunarContract');
        if (seen.has(byteOffset)) {
          throw new Error(
            `RunarContract: ${this.artifact.contractName} has two template slots at byteOffset ${byteOffset} ` +
              '(corrupted or mismatched artifact JSON)',
          );
        }
        seen.add(byteOffset);
      };
      for (const s of this.artifact.constructorSlots ?? []) {
        check(s.byteOffset, 'constructor slot', `'${s.name ?? `param${s.paramIndex}`}'`);
      }
      for (const s of this.artifact.codeSepIndexSlots ?? []) {
        check(s.byteOffset, 'codeSepIndex slot', `(index ${s.codeSepIndex})`);
      }

      // Sort descending by byte offset and apply
      subs.sort((a, b) => b.byteOffset - a.byteOffset);
      for (const sub of subs) {
        const hexOffset = sub.byteOffset * 2;
        // Replace the 1-byte OP_0 placeholder (2 hex chars) with the encoded value
        script = script.slice(0, hexOffset) + sub.encoded + script.slice(hexOffset + 2);
      }

      // N-051: the deploy-time code-part length pins. The inscription envelope,
      // when present, is part of `_codePart` (see getCodePartHex).
      const envelopeLen = this._inscription
        ? buildInscriptionEnvelope(this._inscription.contentType, this._inscription.data).length / 2
        : 0;
      script = patchCodePartLenSlots(this.artifact, script, subs, script.length / 2 + envelopeLen);
    }
    // R84: no fallback append for args without a constructor slot. A ctor arg
    // with no corresponding `constructorSlots` entry means the property it
    // initializes was eliminated by DCE (never read by any surviving method),
    // so there is no placeholder in the compiled template for it to fill —
    // appending it would deploy a script that is not the one the compiler
    // produced (and fails the consensus clean-stack rule on spend; see
    // n013-dce-eliminated-ctor-args.test.ts). Matches the Java SDK, which
    // never had this fallback. If there are no slots at all, the script is
    // already the compiled template and needs no further changes.

    return script;
  }

  /**
   * Build the unlocking script for a method call.
   *
   * The unlocking script pushes the method arguments onto the stack in
   * order, then `witnessHex` (the pre-encoded intent-witness pushes from
   * buildIntentWitnessHex — the method's trailing auto-injected params),
   * followed by a method selector (the method index as a Script number) if
   * the contract has multiple public methods.
   */
  buildUnlockingScript(methodName: string, args: unknown[], witnessHex = ''): string {
    let script = '';

    // Push each argument
    for (const arg of args) {
      script += encodeArg(arg);
    }

    // N-412: the auto-injected intent-witness params (`_prevOutScript_<i>`,
    // `_serialisedOutputs`) are the LAST ABI params, so the script reads them
    // directly beneath the selector — the same slot the stateful unlock
    // gives them (after the preimage, before the selector).
    script += witnessHex;

    // If there are multiple public methods, push the method selector
    const publicMethods = this.artifact.abi.methods.filter((m) => m.isPublic);
    if (publicMethods.length > 1) {
      const methodIndex = publicMethods.findIndex((m) => m.name === methodName);
      if (methodIndex < 0) {
        throw new Error(
          `buildUnlockingScript: public method '${methodName}' not found`,
        );
      }
      script += encodeScriptNumber(BigInt(methodIndex));
    }

    return script;
  }

  /**
   * Get the code script hex (locking script without state) for use as _codePart.
   * Returns the code portion that the on-chain contract uses for output reconstruction.
   * Includes the inscription envelope if one is attached — this is required for
   * stateful contracts where the on-chain hashOutputs verification includes
   * the envelope as part of the codePart.
   *
   * Public low-level assembly surface: needed for cross-artifact transaction
   * assembly (see `assembleMultiContractCall`), where a spending tx mixes
   * covenant inputs from DIFFERENT artifacts and each input's `_codePart` /
   * continuation script must be built outside `call()`.
   */
  getCodePartHex(): string {
    if (this._codeScript) return this._codeScript;
    let code = this.buildCodeScript();
    if (this._inscription) {
      code += buildInscriptionEnvelope(this._inscription.contentType, this._inscription.data);
    }
    return code;
  }

  /**
   * N-223: shared out-of-range guard for every `constructorArgs[paramIndex]`
   * read in this file. N-081 added this check only to `buildCodeScript`'s
   * constructor-slot loop; `adjustCodeSepOffset` (reached via
   * `getSubscriptForSigning` / `computeOpPushTxWithCodeSep` without going
   * through `buildCodeScript` first) and `_resolvedCodeSepSlotValues` read
   * the same array unguarded, so a malformed artifact could still splice
   * `encodeArg(undefined)`'s "undefined" bytes through either of those paths.
   */
  private resolveConstructorArg(paramIndex: number): unknown {
    if (paramIndex < 0 || paramIndex >= this.constructorArgs.length) {
      throw new Error(
        `RunarContract: constructorSlots entry for ${this.artifact.contractName} has out-of-range paramIndex ${paramIndex} (constructorArgs has ${this.constructorArgs.length} entries)`,
      );
    }
    return this.constructorArgs[paramIndex];
  }

  /**
   * Adjust a code separator byte offset from the base (template) script to
   * the fully-substituted script. Both constructor arg slots and codeSepIndex
   * slots replace OP_0 (1 byte) with encoded push data, shifting subsequent
   * byte offsets.
   */
  private adjustCodeSepOffset(baseOffset: number): number {
    let shift = 0;
    if (this.artifact.constructorSlots) {
      for (const slot of this.artifact.constructorSlots) {
        if (slot.byteOffset < baseOffset) {
          const encoded = encodeArg(this.resolveConstructorArg(slot.paramIndex));
          shift += encoded.length / 2 - 1; // encoded bytes minus the 1-byte OP_0 placeholder
        }
      }
    }
    // Account for codeSepIndex slot expansions. Each slot's encoded value
    // is the fully-adjusted codeSep index, computed by resolveCodeSepSlotValues.
    const resolvedSlots = this._resolvedCodeSepSlotValues();
    for (const rs of resolvedSlots) {
      if (rs.templateByteOffset < baseOffset) {
        const encoded = encodeScriptNumber(BigInt(rs.adjustedValue));
        shift += encoded.length / 2 - 1;
      }
    }
    return baseOffset + shift;
  }

  /**
   * Resolve the adjusted codeSep index values for all codeSepIndex slots,
   * processing them in ascending template byte-offset order so that each
   * slot's value correctly accounts for earlier slots' expansions.
   */
  private _resolvedCodeSepSlotValues(): Array<{ templateByteOffset: number; adjustedValue: number }> {
    if (!this.artifact.codeSepIndexSlots || this.artifact.codeSepIndexSlots.length === 0) {
      return [];
    }
    // Sort by template byte offset ascending (left-to-right in the script)
    const sorted = [...this.artifact.codeSepIndexSlots].sort(
      (a, b) => a.byteOffset - b.byteOffset,
    );
    const result: Array<{ templateByteOffset: number; adjustedValue: number }> = [];
    for (const slot of sorted) {
      // Compute the fully-adjusted codeSep index: constructor expansion +
      // expansion from earlier codeSepIndex slots that precede this slot's codeSepIndex.
      let shift = 0;
      if (this.artifact.constructorSlots) {
        for (const cs of this.artifact.constructorSlots) {
          if (cs.byteOffset < slot.codeSepIndex) {
            const encoded = encodeArg(this.resolveConstructorArg(cs.paramIndex));
            shift += encoded.length / 2 - 1;
          }
        }
      }
      for (const prev of result) {
        if (prev.templateByteOffset < slot.codeSepIndex) {
          const prevEncoded = encodeScriptNumber(BigInt(prev.adjustedValue));
          shift += prevEncoded.length / 2 - 1;
        }
      }
      result.push({ templateByteOffset: slot.byteOffset, adjustedValue: slot.codeSepIndex + shift });
    }
    return result;
  }

  /**
   * Get the subscript trimmed at the OP_CODESEPARATOR for a given method.
   * Used for BIP-143 sighash computation for the user CHECKSIG whenever the
   * script contains an OP_CODESEPARATOR before it (per BIP-143 / BSV consensus,
   * for stateful AND terminal methods alike). Returns the full script unchanged
   * when no OP_CODESEPARATOR is present.
   *
   * When `_codeScript` is set (the contract is loaded from chain, or the deploy
   * script has already been built from real constructor args), walk the actual
   * script and trim at the true on-chain byte position. This is required
   * because `fromTxid` populates constructorArgs with dummy placeholders — the
   * real arg bytes are already baked into the on-chain locking script — so
   * `adjustCodeSepOffset` computes a shift of zero and returns the wrong offset
   * whenever the OP_CODESEPARATOR sits after constructor slots that expand at
   * deploy time. The symptom of using the wrong offset is NULLFAIL at
   * OP_CHECKSIG for terminal methods.
   *
   * F-0204: an artifact with `scriptCodeParams` names the part this method's
   * Sig params cover, and that is what this returns. `sigIndices` limits that
   * to the args being signed (none given = all of them). When those cover
   * different parts it throws if no spend can do with one digest, returns the
   * part if only one can work, and trims as for an artifact without the field
   * otherwise. Pass `sigIndex` for the part
   * of that one Sig.
   *
   * Public low-level assembly surface: multi-contract tx assembly must sign
   * each covenant input's user `Sig` over ITS artifact's codesep-trimmed
   * subscript, which `call()` only does for its own single primary input.
   */
  getSubscriptForSigning(fullScript: string, methodIndex?: number, sigIndices?: readonly number[], sigIndex?: number): string {
    let separator = this.recordedSeparator(methodIndex, 'Sig', sigIndices);
    if (sigIndex !== undefined) separator = this.recordedSeparator(methodIndex, 'Sig', [sigIndex]) ?? separator;
    if (separator === undefined) return this.subscriptByMethodIndex(fullScript, methodIndex);
    if (separator === SCRIPT_CODE_WHOLE) return fullScript;
    return fullScript.slice((this.separatorOffset(separator) + 1) * 2);
  }

  /**
   * The part of `fullScript` the method's covenant preimage carries as its
   * scriptCode. Differs from {@link getSubscriptForSigning} when a stateless
   * method checks its signature before the preimage.
   *
   * @internal
   */
  covenantSubscript(fullScript: string, methodIndex?: number, preimageSlots?: readonly number[]): string {
    const separator = this.recordedSeparator(methodIndex, 'SigHashPreimage', preimageSlots);
    if (separator === undefined) return this.subscriptByMethodIndex(fullScript, methodIndex);
    return fullScript.slice((this.separatorOffset(separator) + 1) * 2);
  }

  /**
   * The script the preimage param `param` of `methodName` carries: the code part
   * and `tail`, from after the OP_CODESEPARATOR the method checks it at. Throws
   * when the artifact does not say which one that is. The lookup by method index
   * is for artifacts without `scriptCodeParams`. It can name the wrong separator
   * when there are more than one per method (stateful) or one in all (stateless).
   *
   * @internal
   */
  preimageScript(methodName: string, param: string, tail: string): string {
    const { abi, scriptCodeParams, codeSeparatorIndices, parentClass, stateFields } = this.artifact;
    const methods = abi.methods.filter((m) => m.isPublic);
    const index = methods.findIndex((m) => m.name === methodName);
    if (index < 0) throw new Error(`the artifact has no public method '${methodName}'`);
    const slots = [methods[index]!.params.findIndex((p) => p.name === param)];
    const stateful = parentClass !== undefined ? parentClass === 'StatefulSmartContract' : !!stateFields?.length;
    if (this.recordedSeparator(index, 'SigHashPreimage', slots) === undefined
        && (scriptCodeParams?.length || (codeSeparatorIndices?.length ?? 0) > (stateful ? methods.length : 1))) {
      throw new Error(
        `the artifact does not record which part of the script '${methodName}' checks '${param}' against` +
          '; compile the contract again with a current compiler',
      );
    }
    return this.covenantSubscript(this.getCodePartHex() + tail, index, slots);
  }

  /**
   * F-0204 / F-0250: the `scriptCodeParams` separator that all of the method's
   * params of `type` share, or undefined when the artifact records none.
   * When they do not share one, throws if a single digest cannot cover them:
   * for Sigs, if every path in `scriptCodePaths` checks two parts. Otherwise a
   * spend takes one of the other paths: the part they share, or undefined when
   * it depends on the branch, which the SDK cannot see.
   * `slots` limits this to the params at these arg indices (the params the SDK
   * supplies itself come after the user's, so an arg index is a param index).
   */
  private recordedSeparator(
    methodIndex: number | undefined, type: 'Sig' | 'SigHashPreimage', slots?: readonly number[],
  ): number | undefined {
    const entries = this.artifact.scriptCodeParams;
    if (!entries) return undefined;
    const methods = this.artifact.abi.methods.filter((m) => m.isPublic);
    const method = methods[methodIndex ?? 0];
    if (!method) return undefined;
    const names = new Set(method.params.filter((p, i) => p.type === type && (slots?.includes(i) ?? true)).map((p) => p.name));
    const parts = new Map(
      entries.filter((e) => e.method === method.name && names.has(e.param)).map((e) => [e.param, e.separator]),
    );
    const separators = new Set(parts.values());
    if (separators.size === 0) return undefined;
    if (separators.size > 1 || separators.has(SCRIPT_CODE_UNDECIDED)) {
      const paths = this.artifact.scriptCodePaths?.filter((p) => p.method === method.name) ?? [];
      const single = paths
        .map((path) => new Set(path.params.filter((p) => parts.has(p)).map((p) => parts.get(p))))
        .filter((needed) => needed.size <= 1);
      if (type === 'Sig' && !separators.has(SCRIPT_CODE_UNDECIDED) && single.length > 0) {
        const answers = new Set(single.map((needed) => [...needed][0]));
        return answers.size === 1 ? [...answers][0] : undefined;
      }
      throw new Error(
        `RunarContract: method '${method.name}' checks its ${type} params against more than one part of the ` +
        `locking script (before and after an OP_CODESEPARATOR), so no single digest covers them; ` +
        `refusing to build the call (F-0204)`,
      );
    }
    return [...separators][0];
  }

  /** Byte offset, in the deployed script, of the separator at this position in `codeSeparatorIndices`. */
  private separatorOffset(position: number): number {
    if (this._codeScript !== null) {
      const real = findCodesepOffsets(this._codeScript)[position];
      if (real !== undefined) return real;
    } else {
      const template = this.artifact.codeSeparatorIndices?.[position];
      if (template !== undefined) return this.adjustCodeSepOffset(template);
    }
    throw new Error(
      `RunarContract: scriptCodeParams names OP_CODESEPARATOR ${position}, which the script does not have (F-0204)`,
    );
  }

  /** The trim for an artifact without `scriptCodeParams`: by public-method index. */
  private subscriptByMethodIndex(fullScript: string, methodIndex?: number): string {
    if (this._codeScript !== null) {
      const realOffsets = findCodesepOffsets(this._codeScript);
      if (realOffsets.length > 0) {
        const indices = this.artifact.codeSeparatorIndices;
        let off: number | undefined;
        if (indices && methodIndex !== undefined && methodIndex < indices.length
            && methodIndex < realOffsets.length) {
          off = realOffsets[methodIndex];
        } else if (this.artifact.codeSeparatorIndex !== undefined) {
          off = realOffsets[0];
        }
        if (off !== undefined) {
          return fullScript.slice((off + 1) * 2);
        }
      }
    }

    const indices = this.artifact.codeSeparatorIndices;
    let codeSepIdx: number | undefined;
    if (indices && methodIndex !== undefined && methodIndex < indices.length) {
      codeSepIdx = indices[methodIndex];
    } else {
      codeSepIdx = this.artifact.codeSeparatorIndex;
    }
    if (codeSepIdx !== undefined) {
      codeSepIdx = this.adjustCodeSepOffset(codeSepIdx);
      // Skip past the separator byte (+1 byte = +2 hex chars)
      return fullScript.slice((codeSepIdx + 1) * 2);
    }
    return fullScript;
  }

  /**
   * Wrap computeOpPushTx to automatically pass the correct codeSeparatorIndex.
   * For multi-method contracts, each method has its own separator at a different
   * byte offset. Uses codeSeparatorIndices[methodIndex] if available, otherwise
   * falls back to the single codeSeparatorIndex.
   *
   * When `_codeScript` is set (chain-loaded, or a deploy script already built
   * from real constructor args), byte-walk the actual script for the true
   * on-chain OP_CODESEPARATOR offset — mirroring `getSubscriptForSigning`.
   * `adjustCodeSepOffset` derives the shift from the in-memory
   * `constructorArgs`, which are placeholders on the restore path (issue #132);
   * the byte-walk is independent of those args. The template `adjustCodeSepOffset`
   * path remains only for template-built (deploy-time) contracts.
   *
   * Public low-level assembly surface: each covenant input of a
   * multi-contract tx needs its own OP_PUSH_TX signature + BIP-143 preimage
   * computed against ITS artifact's code separator layout.
   */
  computeOpPushTxWithCodeSep(
    tx: BsvTransaction,
    inputIndex: number,
    subscript: string,
    satoshis: number,
    methodIndex?: number,
    preimageSlots?: readonly number[],
  ): { sigHex: string; preimageHex: string } {
    const { codeSepIdx, sigHashType } = this.resolveOpPushTxParams(methodIndex, preimageSlots);
    return computeOpPushTx(
      tx, inputIndex, subscript, satoshis,
      codeSepIdx,
      sigHashType,
    );
  }

  /**
   * N-253: `computeOpPushTxWithCodeSep` without the k=1 ECDSA signature -- the
   * same code-separator offset, sighash mode and preimage bytes. Post-BUG-100
   * the stateful unlock carries no OP_PUSH_TX signature, so the stateful
   * prepareCall path uses this instead of signing and discarding one.
   */
  computeOpPushTxPreimageWithCodeSep(
    tx: BsvTransaction,
    inputIndex: number,
    subscript: string,
    satoshis: number,
    methodIndex?: number,
    preimageSlots?: readonly number[],
  ): { preimageHex: string } {
    const { codeSepIdx, sigHashType } = this.resolveOpPushTxParams(methodIndex, preimageSlots);
    return computeOpPushTxPreimage(
      tx, inputIndex, subscript, satoshis,
      codeSepIdx,
      sigHashType,
    );
  }

  /**
   * D25: the digest an external signer signs for a user `Sig` argument. User
   * signatures are ALL|FORKID (the byte every signer appends), so when the
   * method's covenant preimage is built under another mode (SIGHASH_SINGLE is
   * the default for a mutate-only contract) the digest is recomputed over the
   * same tx, subscript and code separator under ALL|FORKID. The covenant's own
   * preimage (`PreparedCall.preimage`) is unchanged.
   */
  private userSigDigest(
    covenantPreimage: string,
    tx: BsvTransaction,
    utxo: UTXO,
    methodIndex: number,
    sigIndices: readonly number[] = [],
    parentStateful = false,
    preimageSlots?: readonly number[],
  ): string {
    // F-0204: the compiler recorded which part these Sigs cover.
    if (sigIndices.length > 0 && this.recordedSeparator(methodIndex, 'Sig', sigIndices) !== undefined) {
      const sub = this.getSubscriptForSigning(utxo.script, methodIndex, sigIndices);
      return computeBip143Sighash(computeOpPushTxPreimage(tx, 0, sub, utxo.satoshis, undefined, 0x41).preimageHex);
    }
    if (!covenantPreimage) {
      if (sigIndices.length === 0) return '';
      // F-0083: a stateless Sig method with no checkPreimage has no covenant
      // preimage, but its user Sigs still need a digest to sign: BIP-143
      // ALL|FORKID of input 0 over the same subscript call() signs with
      // (full locking script unless the contract is parentStateful).
      // The parentStateful arm is not reached by any test: a stateful method
      // always carries a covenant preimage, so it never gets here.
      // F-0083/F1: if THIS method may execute an OP_CODESEPARATOR, its Sig
      // needs a post-separator subscript the SDK cannot determine without a
      // covenant preimage — fail closed with no digest.
      if (!parentStateful) {
        const numPublic = this.artifact.abi.methods.filter((m) => m.isPublic).length;
        if (methodMayExecuteCodeSeparator(utxo.script, numPublic, methodIndex)) return '';
      }
      const sub = parentStateful ? this.getSubscriptForSigning(utxo.script, methodIndex) : utxo.script;
      return computeBip143Sighash(computeOpPushTxPreimage(tx, 0, sub, utxo.satoshis, undefined, 0x41).preimageHex);
    }
    const { codeSepIdx, sigHashType } = this.resolveOpPushTxParams(methodIndex, preimageSlots);
    if (sigHashType === 0x41) return computeBip143Sighash(covenantPreimage);
    const { preimageHex } = computeOpPushTxPreimage(tx, 0, utxo.script, utxo.satoshis, codeSepIdx, 0x41);
    return computeBip143Sighash(preimageHex);
  }

  private resolveOpPushTxParams(methodIndex?: number, preimageSlots?: readonly number[]): { codeSepIdx: number | undefined; sigHashType: number } {
    let codeSepIdx: number | undefined;

    // F-0250: the compiler recorded which separator the preimage is checked at.
    const recorded = this.recordedSeparator(methodIndex, 'SigHashPreimage', preimageSlots);
    if (recorded !== undefined) codeSepIdx = this.separatorOffset(recorded);

    if (codeSepIdx === undefined && this._codeScript !== null) {
      const realOffsets = findCodesepOffsets(this._codeScript);
      if (realOffsets.length > 0) {
        const indices = this.artifact.codeSeparatorIndices;
        if (indices && methodIndex !== undefined && methodIndex < indices.length
            && methodIndex < realOffsets.length) {
          codeSepIdx = realOffsets[methodIndex];
        } else if (this.artifact.codeSeparatorIndex !== undefined) {
          codeSepIdx = realOffsets[0];
        }
      }
    }

    if (codeSepIdx === undefined) {
      // Template (deploy-time) path: derive the shifted offset from the args.
      codeSepIdx = this.artifact.codeSeparatorIndex;
      const indices = this.artifact.codeSeparatorIndices;
      if (indices && methodIndex !== undefined && methodIndex < indices.length) {
        codeSepIdx = indices[methodIndex];
      }
      if (codeSepIdx !== undefined) {
        codeSepIdx = this.adjustCodeSepOffset(codeSepIdx);
      }
    }

    // Issue #123: build the preimage under the method's declared @sighash mode.
    // `methodIndex` indexes the public-methods list (same convention as the
    // codeSeparatorIndices lookup above); a method with no directive carries no
    // `sigHashType` and falls back to 0x41 (ALL|FORKID), unchanged behaviour.
    const publicMethods = this.artifact.abi.methods.filter((m) => m.isPublic);
    const sigHashType =
      (methodIndex !== undefined ? publicMethods[methodIndex]?.sigHashType : undefined) ?? 0x41;

    return { codeSepIdx, sigHashType };
  }

  /**
   * Build the prefix for an unlocking script: optionally _codePart.
   * needsCodePart should be true only when the method constructs continuation outputs
   * (non-terminal stateful calls). Terminal and stateless methods don't use _codePart.
   *
   * Public low-level assembly surface. BUG-100: the OP_PUSH_TX signature is
   * derived on-chain from the preimage (see codegen emitCheckPreimageBinding),
   * so NO signature is pushed here — the stateful unlock layout is
   * `[_codePart?] args... [_changePKH _changeAmount] [_newAmount] txPreimage
   * [selector]` (multi-contract assembly rebuilds it per input). `opSig` is
   * accepted for call-site compatibility but ignored.
   */
  buildStatefulPrefix(_opSig: string, needsCodePart: boolean = false): string {
    let prefix = '';
    if (needsCodePart && this.artifact.codeSeparatorIndex !== undefined) {
      prefix += encodePushData(this.getCodePartHex());
    }
    return prefix;
  }

  // -------------------------------------------------------------------------
  // Reconnection
  // -------------------------------------------------------------------------

  /**
   * Reconnect to an existing deployed contract from a known UTXO.
   *
   * This is the synchronous equivalent of `fromTxId()` — use it when the
   * UTXO data is already available (e.g. from an overlay service or cache)
   * without needing a Provider to fetch the transaction.
   *
   * @param artifact - The compiled artifact describing the contract.
   * @param utxo     - The UTXO containing the contract output.
   * @returns A RunarContract instance connected to the existing UTXO.
   * @throws {MalformedScriptError} when the script was not produced from the artifact.
   */
  static fromUtxo(
    artifact: RunarArtifact,
    utxo: { txid: string; outputIndex: number; satoshis: number; script: string },
  ): RunarContract {
    // N-320: the script is untrusted. Refuse anything that is not whole bytes
    // of hex before any reader sees it — the N-317 rule.
    if (!isHexBytes(utxo.script)) {
      throw new MalformedScriptError('RunarContract.fromUtxo: script is not an even-length hex string');
    }
    // N-330: restoreConstructorArgs fills unslotted params with a `0n`
    // placeholder, which the ByteString-family arg check would refuse. Those
    // are internal values, not user input, so the check is skipped here.
    let contract: RunarContract;
    restoringFromUtxo = true;
    try {
      contract = new RunarContract(
        artifact,
        restoreConstructorArgs(artifact, utxo.script),
      );
    } finally {
      restoringFromUtxo = false;
    }

    if (artifact.stateFields && artifact.stateFields.length > 0) {
      const lastOpReturn = findLastOpReturn(utxo.script);
      contract._codeScript = lastOpReturn !== -1
        ? utxo.script.slice(0, lastOpReturn)
        : utxo.script;
    } else {
      contract._codeScript = utxo.script;
    }

    // Detect inscription envelope in the code portion. Keep it in _codeScript
    // (do NOT strip) so that stateful continuation outputs preserve it.
    if (contract._codeScript) {
      const inscription = parseInscriptionEnvelope(contract._codeScript);
      if (inscription) {
        contract._inscription = inscription;
      }
    }

    contract.currentUtxo = {
      txid: utxo.txid,
      outputIndex: utxo.outputIndex,
      satoshis: utxo.satoshis,
      script: utxo.script,
    };

    if (artifact.stateFields && artifact.stateFields.length > 0) {
      const state = extractStateFromScript(artifact, utxo.script);
      // Deep-review finding C10: `extractStateFromScript` returns null ONLY
      // when the script has no recognisable state section at all (no
      // OP_RETURN found) — i.e. state extraction failed ENTIRELY, distinct
      // from "this one field has no on-chain slot" (issue #119's deliberate
      // zero-fill of unslotted CONSTRUCTOR args in `restoreConstructorArgs`,
      // untouched here). Silently keeping the constructor-initial `_state`
      // set by the `RunarContract` constructor above would present stale
      // deploy-time defaults as if they were live on-chain state. Fail
      // loudly instead of fabricating plausible-looking state.
      if (state === null) {
        // N-320: typed, so every tier classifies this script the same way.
        throw new MalformedScriptError(
          `RunarContract.fromUtxo: could not extract state for ${artifact.contractName} — ` +
            `no state section (OP_RETURN) found in the UTXO script, but the artifact declares ` +
            `${artifact.stateFields.length} state field(s). Refusing to silently present ` +
            `constructor-initial state as live on-chain state.`,
        );
      }
      contract._state = state;
    }

    // F-0308: a script of another contract would put foreign code into the
    // next continuation.
    if (!isDeployedFromArtifact(artifact, utxo.script)) {
      throw new MalformedScriptError(
        `RunarContract.fromUtxo: the script was not produced from the artifact ${artifact.contractName}`,
      );
    }

    return contract;
  }

  /**
   * Reconnect to an existing deployed contract from its deployment transaction.
   *
   * @param artifact     - The compiled artifact describing the contract.
   * @param txid         - The transaction ID containing the contract UTXO.
   * @param outputIndex  - The output index of the contract UTXO.
   * @param provider     - Blockchain provider.
   * @returns A RunarContract instance connected to the existing UTXO.
   */
  static async fromTxId(
    artifact: RunarArtifact,
    txid: string,
    outputIndex: number,
    provider: Provider,
  ): Promise<RunarContract> {
    const tx = await provider.getTransaction(txid);

    if (outputIndex < 0 || outputIndex >= tx.outputs.length) {
      throw new Error(
        `RunarContract.fromTxId: output index ${outputIndex} out of range (tx has ${tx.outputs.length} outputs)`,
      );
    }

    const output = tx.outputs[outputIndex]!;
    return RunarContract.fromUtxo(artifact, {
      txid,
      outputIndex,
      satoshis: output.satoshis,
      script: output.script,
    });
  }

  // -------------------------------------------------------------------------
  // Private helpers
  // -------------------------------------------------------------------------

  private findMethod(name: string): ABIMethod | undefined {
    return this.artifact.abi.methods.find(
      (m) => m.name === name && m.isPublic,
    );
  }
}

// ---------------------------------------------------------------------------
// JSON BigInt revival
// ---------------------------------------------------------------------------

/**
 * Revive a value that may have been serialized as a BigInt string ("0n")
 * when the artifact JSON was loaded without the bigintReviver (e.g. via
 * Vite's `import artifact from './artifact.json'`).
 */
function reviveJsonValue(value: unknown, type: string): unknown {
  if (typeof value === 'string' && (type === 'bigint' || type === 'int')) {
    if (value.endsWith('n')) return BigInt(value.slice(0, -1));
    return BigInt(value);
  }
  return value;
}

/**
 * Recursively revive a (possibly nested) initialValue tree against its
 * declared type. For `FixedArray<FixedArray<bigint, 2>, 2>` this walks
 * 2 levels deep and reviveJsonValues each leaf as `bigint`.
 */
function reviveNestedValue(value: unknown, type: string): unknown {
  if (!type.startsWith('FixedArray<')) {
    return reviveJsonValue(value, type);
  }
  // Peel one FixedArray<inner, N> layer.
  const inner = type.slice('FixedArray<'.length, -1);
  let depth = 0;
  let splitAt = -1;
  for (let i = inner.length - 1; i >= 0; i--) {
    const ch = inner[i]!;
    if (ch === '>') depth++;
    else if (ch === '<') depth--;
    else if (ch === ',' && depth === 0) {
      splitAt = i;
      break;
    }
  }
  if (splitAt < 0) return value;
  const elemType = inner.slice(0, splitAt).trim();
  if (!Array.isArray(value)) return value;
  return value.map(v => reviveNestedValue(v, elemType));
}

/**
 * Parse a nested `FixedArray<...>` type string into its outer dimensions,
 * returning `[outerLen, innerLen, ...]`. For example:
 *   "FixedArray<bigint, 9>"                        -> [9]
 *   "FixedArray<FixedArray<bigint, 2>, 2>"         -> [2, 2]
 *   "FixedArray<FixedArray<FixedArray<bigint,2>,3>,4>" -> [4, 3, 2]
 * A non-FixedArray type returns `[]`.
 */
function parseFixedArrayDims(type: string): number[] {
  const dims: number[] = [];
  let current = type.trim();
  while (current.startsWith('FixedArray<')) {
    const inner = current.slice('FixedArray<'.length, -1);
    // Find the matching comma that separates the element type from
    // the length — this is the last top-level comma, since the length
    // is always a bare integer and the element type may contain its
    // own `FixedArray<T, N>` commas.
    let depth = 0;
    let splitAt = -1;
    for (let i = inner.length - 1; i >= 0; i--) {
      const ch = inner[i]!;
      if (ch === '>') depth++;
      else if (ch === '<') depth--;
      else if (ch === ',' && depth === 0) {
        splitAt = i;
        break;
      }
    }
    if (splitAt < 0) return dims; // malformed
    const elemType = inner.slice(0, splitAt).trim();
    const lenStr = inner.slice(splitAt + 1).trim();
    const len = Number.parseInt(lenStr, 10);
    if (!Number.isFinite(len) || len <= 0) return dims;
    dims.push(len);
    current = elemType;
  }
  return dims;
}

/**
 * Recursively flatten a nested JS array of depth `dims.length` into a
 * flat list of leaf values in declaration order.
 */
function flattenNested(value: unknown, dims: number[]): unknown[] {
  if (dims.length === 0) return [value];
  const out: unknown[] = [];
  if (!Array.isArray(value)) {
    // Missing or wrong shape — emit `dims.reduce(*,1)` undefineds so
    // the caller can still reach the leaves.
    const total = dims.reduce((a, b) => a * b, 1);
    for (let i = 0; i < total; i++) out.push(undefined);
    return out;
  }
  const [, ...rest] = dims;
  for (const v of value) {
    out.push(...flattenNested(v, rest));
  }
  return out;
}

/**
 * Recursively rebuild a nested JS array of depth `dims.length` from a
 * flat list of leaf values in declaration order.
 */
function regroupNested(flat: unknown[], dims: number[], offset = 0): { value: unknown[]; consumed: number } {
  const [outerLen, ...rest] = dims;
  if (outerLen === undefined) {
    return { value: [], consumed: 0 };
  }
  const value: unknown[] = new Array(outerLen);
  let consumed = 0;
  if (rest.length === 0) {
    for (let i = 0; i < outerLen; i++) {
      value[i] = flat[offset + i];
    }
    consumed = outerLen;
  } else {
    for (let i = 0; i < outerLen; i++) {
      const sub = regroupNested(flat, rest, offset + consumed);
      value[i] = sub.value;
      consumed += sub.consumed;
    }
  }
  return { value, consumed };
}

/**
 * Flatten a state record whose grouped FixedArray entries (`Board`) hold
 * a (possibly nested) JS array of length N into a new record where each
 * leaf element is keyed by its underlying synthetic scalar name
 * (`Board__0`..`Board__8`, `Grid__0__0`..`Grid__1__1`, etc.). The
 * grouped entries are also preserved for callers that read them later.
 *
 * Used at the ANF-interpreter boundary, which knows only the expanded
 * scalar property names.
 */
function flattenFixedArrayState(
  state: Record<string, unknown>,
  stateFields: ReadonlyArray<{
    name: string;
    type: string;
    fixedArray?: { syntheticNames: string[] };
  }> | undefined,
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...state };
  if (!stateFields) return out;
  for (const field of stateFields) {
    if (!field.fixedArray) continue;
    const value = state[field.name];
    if (!Array.isArray(value)) continue;
    const dims = parseFixedArrayDims(field.type);
    checkFixedArrayShape(value, dims, field.name);
    const flat = flattenNested(value, dims);
    const syntheticNames = field.fixedArray.syntheticNames;
    for (let i = 0; i < syntheticNames.length; i++) {
      const synth = syntheticNames[i]!;
      // Do not overwrite an explicit scalar in the original state.
      if (!(synth in out)) out[synth] = flat[i];
    }
  }
  return out;
}

/**
 * Re-group a state record's synthetic scalar entries back into arrays
 * (possibly nested) under their grouped names. Non-synthetic scalars
 * are passed through.
 */
function regroupFixedArrayState(
  state: Record<string, unknown>,
  stateFields: ReadonlyArray<{
    name: string;
    type: string;
    fixedArray?: { length: number; syntheticNames: string[] };
  }> | undefined,
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...state };
  if (!stateFields) return out;
  for (const field of stateFields) {
    if (!field.fixedArray) continue;
    const syntheticNames = field.fixedArray.syntheticNames;
    const flat: unknown[] = new Array(syntheticNames.length);
    let sawAny = false;
    for (let i = 0; i < syntheticNames.length; i++) {
      const synth = syntheticNames[i]!;
      if (synth in out) {
        flat[i] = out[synth];
        sawAny = true;
      }
    }
    if (!sawAny) continue;
    // Fall back to the prior grouped value for still-missing leaves
    // by re-flattening it alongside the scalar updates.
    const prior = state[field.name];
    const dims = parseFixedArrayDims(field.type);
    if (Array.isArray(prior)) {
      const priorFlat = flattenNested(prior, dims);
      for (let i = 0; i < flat.length; i++) {
        if (flat[i] === undefined) flat[i] = priorFlat[i];
      }
    }
    const rebuilt = regroupNested(flat, dims);
    out[field.name] = rebuilt.value;
  }
  return out;
}

/** N-330: set only around the internal construction in `fromUtxo`. */
/**
 * F-0182: where a scalar state field's deploy-time value comes from. A field
 * with `initialValue` uses it; otherwise `ctorParamIndex` must name an
 * existing constructor argument. A field carrying both, neither, or an index
 * that is not a valid argument position is malformed: the result says why.
 */
function stateFieldSeedIndex(
  field: StateField,
  argCount: number,
): { kind: 'init' } | { kind: 'arg'; index: number } | { kind: 'bad'; problem: string } {
  // `initialValue: null` is the same as absent (as in every other tier).
  const init = (field as { initialValue?: unknown }).initialValue;
  const hasInit = init !== undefined && init !== null;
  const cpi = (field as { ctorParamIndex?: unknown }).ctorParamIndex;
  if (hasInit && cpi !== undefined) {
    return { kind: 'bad', problem: 'carries both initialValue and ctorParamIndex; the artifact is malformed' };
  }
  if (hasInit) return { kind: 'init' };
  if (cpi === undefined) {
    return {
      kind: 'bad',
      problem:
        'has neither initialValue nor ctorParamIndex, so the constructor argument that seeds it ' +
        'is unknown (artifact predates ctorParamIndex: recompile the contract)',
    };
  }
  if (typeof cpi !== 'number' || !Number.isSafeInteger(cpi) || cpi < 0 || cpi >= argCount) {
    return {
      kind: 'bad',
      problem: `has ctorParamIndex ${String(cpi)}, which is not a constructor argument position (0..${argCount - 1})`,
    };
  }
  return { kind: 'arg', index: cpi };
}

let restoringFromUtxo = false;

/**
 * Constructor param types whose arg is spliced into the locking script as a
 * push of hex-decoded bytes.
 */
const BYTE_STRING_CTOR_TYPES = new Set([
  'ByteString', 'PubKey', 'Sig', 'Addr', 'Ripemd160', 'Sha256',
  'Point', 'P256Point', 'P384Point', 'SigHashPreimage',
]);

/**
 * PQ-F1: refuse a constructor value that is used directly as the public key
 * of a post-quantum verifier but does not have the length that verifier's
 * parameter set needs; the locking script would refuse every honest
 * signature. The params come from the artifact's `pqPubKeyParams` (stateless
 * artifacts included); an artifact that predates the field falls back to the
 * same walk over its ANF (stateful artifacts only). Hash-committed keys
 * cannot be checked here. Same message in all seven SDKs.
 */
function checkPqPubKeyCtorArgs(artifact: RunarArtifact, constructorArgs: unknown[]): void {
  let params = artifact.pqPubKeyParams;
  if (params === undefined) {
    const anf = artifact.anf ?? artifact.ir?.anf;
    if (!anf) return;
    params = pqPubKeyParams(anf, artifact.abi.constructor.params.map((p) => p.name));
  }
  for (const p of params) {
    const msg = pqPubKeyParamError(p, constructorArgs[p.index]);
    if (msg !== null) throw new Error(msg);
  }
}

/** Sum of the tx's input values, or undefined when any input is not one of `utxos`. */
function sumKnownInputSatoshis(
  tx: BsvTransaction,
  utxos: Array<{ txid: string; outputIndex: number; satoshis: number }>,
): number | undefined {
  let total = 0;
  for (const inp of tx.inputs) {
    const u = utxos.find((x) => x.txid === inp.sourceTXID && x.outputIndex === inp.sourceOutputIndex);
    if (!u) return undefined;
    total += u.satoshis;
  }
  return total;
}

/** A spent outpoint as BIP-143 serializes it: txid in wire order || vout u32 LE. */
/** D25 hidden state field (mirrors runar-compiler's TWIN_BINDING_FIELD). */
const TWIN_BINDING_FIELD = '_spentOutpointHash';

function wireOutpointHex(txid: string, vout: number): string {
  const txidLE = txid.match(/.{2}/g)!.reverse().join('');
  const voutLE = (vout >>> 0).toString(16).padStart(8, '0').match(/.{2}/g)!.reverse().join('');
  return txidLE + voutLE;
}

/**
 * N-329 / N-330: a ByteString-family constructor arg must be an even-length hex
 * string or raw bytes (Uint8Array / Buffer). `encodeArg` treats every string as
 * hex, so raw text (e.g. 20 raw Addr bytes) was emitted as a push header
 * followed by non-hex text, and its `String(v)` fallback turned a Uint8Array
 * into "1,2,3" and null/undefined into "null"/"undefined": corrupt locking
 * scripts with no error. Raw bytes are converted to their hex string (so the
 * script and any state built from the arg agree); every other kind is refused.
 * Returns the (possibly rewritten) args; the caller's array is not mutated.
 * Same diagnostic in the TS/Go/Python/Ruby/Java/Rust tiers; Zig returns an error tag.
 */
function checkByteStringCtorArgs(
  artifact: RunarArtifact,
  args: unknown[],
): unknown[] {
  const params = artifact.abi.constructor.params as ReadonlyArray<{ name: string; type: string; fixedArray?: unknown }>;
  const out = args.slice();
  for (let i = 0; i < params.length && i < args.length; i++) {
    const param = params[i]!;
    let leafType = param.type;
    while (leafType.startsWith('FixedArray<') && leafType.endsWith('>')) {
      const inner = leafType.slice('FixedArray<'.length, -1);
      const comma = inner.lastIndexOf(',');
      if (comma < 0) break;
      leafType = inner.slice(0, comma).trim();
    }
    if (!BYTE_STRING_CTOR_TYPES.has(leafType)) continue;
    const refuse = (): never => {
      throw new InvalidConstructorArgError(
        `RunarContract: constructor arg '${param.name}' (${param.type}) of ${artifact.contractName} must be an even-length hex string`,
      );
    };
    // N-073: a fixed-width type must have its declared width (N-045's check
    // and message, re-thrown as the constructor-arg error type).
    const width = (hex: string): string => {
      try {
        assertFixedWidthValue(hex, leafType, `RunarContract: constructor arg '${param.name}'`);
      } catch (e) {
        throw new InvalidConstructorArgError((e as Error).message);
      }
      return hex;
    };
    const norm = (v: unknown): unknown => {
      if (typeof v === 'string') return isHexBytes(v) ? width(v) : refuse();
      if (v instanceof Uint8Array) return width(Array.from(v, (b) => b.toString(16).padStart(2, '0')).join(''));
      if (param.fixedArray && Array.isArray(v)) return v.map(norm);
      return refuse();
    };
    out[i] = norm(args[i]);
  }
  return out;
}

/** F-0162: param types whose arg is encoded as a Script number. */
const NUMERIC_ARG_TYPES = new Set(['bigint', 'int', 'RabinSig', 'RabinPubKey']);
/** F-0162: param types whose arg is encoded as OP_0 / OP_1. */
const BOOLEAN_ARG_TYPES = new Set(['boolean', 'bool']);

/**
 * F-0162: refuse a constructor / method arg whose runtime value does not
 * match its numeric or boolean ABI type. `encodeArg` dispatches on the value,
 * not the type, and treats every string as hex: the decimal string "800001"
 * for a `bigint` deadline was baked as the push 03 80 00 01 (65664), a
 * decimal Rabin modulus string became raw bytes, and null became the text
 * "null". A numeric param takes a bigint or an integral number, a boolean
 * param a boolean (bool/int cross-typing is byte-identical and left alone);
 * strings, null, undefined, bytes and objects are refused, never parsed. With
 * `refuseNullAll`, null/undefined is refused for every type (callers that
 * auto-resolve null slots run this after resolving them). FixedArray leaves
 * are checked one by one. Returns the problem, or null. Same rule in all
 * seven SDKs.
 */
export function typedArgProblem(type: string, value: unknown, refuseNullAll: boolean): string | null {
  let leaf = type.trim();
  const fixedArray = leaf.startsWith('FixedArray<');
  while (leaf.startsWith('FixedArray<') && leaf.endsWith('>')) {
    const inner = leaf.slice('FixedArray<'.length, -1);
    const comma = inner.lastIndexOf(',');
    if (comma < 0) break;
    leaf = inner.slice(0, comma).trim();
  }
  // A `number` must be a SAFE integer: above 2^53 it is no longer the integer
  // the caller meant (a JSON.parse'd Rabin modulus is the vector), so anything
  // larger has to arrive as a bigint (F-0162 R1).
  const isNum = (v: unknown) =>
    typeof v === 'bigint' || typeof v === 'boolean' || (typeof v === 'number' && Number.isSafeInteger(v));
  const check = (v: unknown): string | null => {
    if (fixedArray && Array.isArray(v)) {
      for (const x of v) {
        const p = check(x);
        if (p !== null) return p;
      }
      return null;
    }
    if (NUMERIC_ARG_TYPES.has(leaf)) return isNum(v) ? null : 'must be an integer (bigint, or a safe-integer number), not a string or other value';
    if (BOOLEAN_ARG_TYPES.has(leaf)) return isNum(v) ? null : 'must be a boolean, not a string or other value';
    if (refuseNullAll && (v === null || v === undefined)) return 'must not be null or undefined';
    return null;
  };
  return check(value);
}

/**
 * If a constructor arg list uses the grouped FixedArray form
 * (`[someArray, ...]`), expand each (possibly nested) array-valued arg
 * into consecutive positional slots so the ANF interpreter's index-based
 * lookup works.
 */
function flattenFixedArrayArgs(
  args: unknown[],
  abiParams: ReadonlyArray<{ name: string; type: string; fixedArray?: { length: number } }>,
): unknown[] {
  const out: unknown[] = [];
  for (let i = 0; i < args.length; i++) {
    const param = abiParams[i];
    const value = args[i];
    if (param?.fixedArray && Array.isArray(value)) {
      const dims = parseFixedArrayDims(param.type);
      if (dims.length > 0) {
        out.push(...flattenNested(value, dims));
      } else {
        for (const v of value) out.push(v);
      }
    } else {
      out.push(value);
    }
  }
  return out;
}

/**
 * Recover the positional constructor argument list from a deployed locking
 * script, so a restored contract (`fromUtxo` / `fromTxId`) operates on the real
 * baked-in values rather than `0n` placeholders.
 *
 * `extractConstructorArgs` returns a name→value map keyed by ABI param name;
 * `abi.constructor.params` is already ordered by paramIndex, so mapping over it
 * yields the positional `unknown[]` the `RunarContract` constructor expects.
 *
 * Params that carry no constructor slot (mutable state fields — their value
 * lives in the OP_RETURN state section, restored separately) are absent from
 * the extracted map; they fall back to `0n`, matching the prior placeholder
 * behaviour, and are immediately overwritten by `extractStateFromScript`.
 *
 * FixedArray constructor params are rejected by the compiler ("Constructor
 * parameter cannot be a FixedArray"), so no FixedArray grouping arises here.
 */
function restoreConstructorArgs(artifact: RunarArtifact, scriptHex: string): unknown[] {
  const params = artifact.abi.constructor.params;
  if (params.length === 0) return [];
  const extracted = extractConstructorArgs(artifact, scriptHex);
  return params.map((p) => (Object.prototype.hasOwnProperty.call(extracted, p.name) ? extracted[p.name] : 0n));
}

/**
 * Build a named argument map from positional args and user-visible params.
 * Used to feed the ANF interpreter for auto-state computation.
 */
function buildNamedArgs(
  userParams: Array<{ name: string; type: string }>,
  resolvedArgs: unknown[],
): Record<string, unknown> {
  const named: Record<string, unknown> = {};
  for (let i = 0; i < userParams.length; i++) {
    named[userParams[i]!.name] = resolvedArgs[i];
  }
  return named;
}

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

/**
 * Compute the BIP-143 sighash digest — `hash256(preimage)` i.e.
 * `sha256(sha256(preimage))` — that is ACTUALLY ECDSA-signed by
 * `OP_CHECKSIG` on-chain.
 *
 * Deep-review finding C19: `PreparedCall.sighash` previously stored only
 * `sha256(preimage)` (a SINGLE hash). That happened to work for the default
 * `call()` path only because `LocalSigner.sign()` hands its OWN independently
 * computed `sha256(preimage)` to `PrivateKey.sign()`, which re-hashes its
 * input once more internally — so the total ends up correct by accident of
 * that one call chain. An external wallet / hardware signer wired to the
 * multi-signer `prepareCall()` / `finalizeCall()` API is handed
 * `PreparedCall.sighash` and is expected to ECDSA-sign it DIRECTLY (no
 * further hashing) — e.g. a BRC-100 `signHash`-style API. Handed the
 * single-hashed value, such a signer signs the wrong digest and the node's
 * real `OP_CHECKSIG` rejects the spend.
 *
 * This is the WIRE-LEVEL digest external signers must sign — the same value
 * the Java SDK already stores in its `PreparedCall`. Port this exact
 * `hash256(preimage)` computation (not `sha256(preimage)`) to every other
 * tier's `PreparedCall.sighash` equivalent (Go/Rust/Python).
 */
/**
 * F-0083/F1: may public method `methodIndex` execute an OP_CODESEPARATOR of
 * `scriptHex`? False only when every separator provably sits inside ANOTHER
 * public method's dispatch branch (`OP_DUP <k> OP_NUMEQUAL OP_IF OP_DROP ..
 * OP_ELSE` for k < n-1, `<n-1> OP_NUMEQUALVERIFY .. OP_ENDIF` for the last).
 * Separators outside every branch (e.g. a prologue), a single-method script,
 * a malformed push or an unrecognised dispatch shape all answer true, so the
 * caller fails closed.
 */
function methodMayExecuteCodeSeparator(scriptHex: string, numPublic: number, methodIndex: number): boolean {
  const n = scriptHex.length / 2;
  const byte = (k: number) => parseInt(scriptHex.slice(k * 2, k * 2 + 2), 16);
  const ops: { op: number; s: number; e: number }[] = [];
  for (let i = 0; i < n;) {
    const op = byte(i);
    let hdr = 1;
    let len = 0;
    if (op >= 0x01 && op <= 0x4b) len = op;
    else if (op === 0x4c) { hdr = 2; len = byte(i + 1); }
    else if (op === 0x4d) { hdr = 3; len = byte(i + 1) | (byte(i + 2) << 8); }
    else if (op === 0x4e) { hdr = 5; len = (byte(i + 1) | (byte(i + 2) << 8) | (byte(i + 3) << 16)) + byte(i + 4) * 0x1000000; }
    else if (op === 0x65 || op === 0x66) return true; // OP_VERIF/OP_VERNOTIF: unknown shape
    const e = i + hdr + len;
    if (e > n || Number.isNaN(len)) return true;
    ops.push({ op, s: i, e });
    i = e;
  }
  const seps = ops.flatMap((o, j) => (o.op === 0xab ? [j] : []));
  if (seps.length === 0) return false;
  if (numPublic <= 1) return true;
  const eq = (j: number, hex: string) => j < ops.length && scriptHex.slice(ops[j]!.s * 2, ops[j]!.e * 2) === hex;
  const bodyEnd = (from: number): number => {
    let depth = 0;
    for (let j = from; j < ops.length; j++) {
      const o = ops[j]!.op;
      if (o === 0x63 || o === 0x64) depth++;
      else if (o === 0x68) { if (depth === 0) return j; depth--; }
      else if (o === 0x67 && depth === 0) return j;
    }
    return -1;
  };
  const others: [number, number][] = [];
  let p = 0;
  while (p < ops.length && (ops[p]!.op === 0x61 || ops[p]!.op === 0xab)) p++; // OP_NOP / OP_CODESEPARATOR prologue
  for (let k = 0; k < numPublic - 1; k++) {
    if (!(eq(p, '76') && eq(p + 1, encodeScriptNumber(BigInt(k))) && eq(p + 2, '9c') && eq(p + 3, '63') && eq(p + 4, '75'))) return true;
    const end = bodyEnd(p + 5);
    if (end < 0 || ops[end]!.op !== 0x67) return true;
    if (k !== methodIndex) others.push([p + 5, end]);
    p = end + 1;
  }
  if (!(eq(p, encodeScriptNumber(BigInt(numPublic - 1))) && eq(p + 1, '9d'))) return true;
  const end = bodyEnd(p + 2);
  if (end < 0 || ops[end]!.op !== 0x68) return true;
  if (numPublic - 1 !== methodIndex) others.push([p + 2, end]);
  return seps.some((j) => !others.some(([a, b]) => j >= a && j < b));
}

function computeBip143Sighash(preimageHex: string): string {
  const preimageBytes = Utils.toArray(preimageHex, 'hex');
  return Utils.toHex(Hash.hash256(preimageBytes));
}

/**
 * Encode an argument value as a Bitcoin Script push data element.
 *
 * Exported as part of the low-level assembly surface: downstream tooling
 * (runar-testing's mock-preimage builders) and multi-contract tx assembly (and
 * any external unlocking-script construction) must encode arguments
 * byte-identically to `buildUnlockingScript` — share this, don't copy it.
 */
export function encodeArg(value: unknown): string {
  if (isEmptySig(value)) {
    return '00'; // OP_0 — empty signature push for the failing OR-CHECKSIG branch (issue #106)
  }
  if (typeof value === 'bigint') {
    return encodeScriptNumber(value);
  }
  if (typeof value === 'number') {
    return encodeScriptNumber(BigInt(value));
  }
  if (typeof value === 'boolean') {
    return value ? '51' : '00';
  }
  if (typeof value === 'string') {
    // Assume hex-encoded data
    return encodePushData(value);
  }
  if (value === null || value === undefined) {
    // F-0451: String(null) would be pushed as if "null" were hex.
    throw new Error(`encodeArg: ${value} has no script encoding; pass an explicit value`);
  }
  // Fallback: convert to string
  return encodePushData(String(value));
}

/**
 * Encode a bigint as a minimally-encoded Bitcoin Script number push
 * (OP_0 / OP_1..OP_16 / OP_1NEGATE / sign-magnitude LE push data).
 * Exported as part of the low-level assembly surface.
 */
export function encodeScriptNumber(n: bigint): string {
  if (n === 0n) {
    return '00'; // OP_0
  }
  if (n >= 1n && n <= 16n) {
    // OP_1 through OP_16
    return (0x50 + Number(n)).toString(16);
  }
  if (n === -1n) {
    return '4f'; // OP_1NEGATE
  }

  const negative = n < 0n;
  let absVal = negative ? -n : n;
  const bytes: number[] = [];

  while (absVal > 0n) {
    bytes.push(Number(absVal & 0xffn));
    absVal >>= 8n;
  }

  if ((bytes[bytes.length - 1]! & 0x80) !== 0) {
    bytes.push(negative ? 0x80 : 0x00);
  } else if (negative) {
    bytes[bytes.length - 1]! |= 0x80;
  }

  const hex = bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
  return encodePushData(hex);
}

/**
 * Normalize a witness-value input (hex string or Uint8Array) into a
 * lowercase hex string suitable for `encodePushData`. Hex inputs may
 * optionally carry a `0x` prefix and any casing.
 */
function normalizeWitnessBytes(value: string | Uint8Array): string {
  if (typeof value === 'string') {
    const h = value.startsWith('0x') || value.startsWith('0X') ? value.slice(2) : value;
    if (h.length % 2 !== 0) {
      throw new Error(`witness value: hex string must have even length (got ${h.length})`);
    }
    if (!/^[0-9a-fA-F]*$/.test(h)) {
      throw new Error('witness value: invalid hex characters');
    }
    return h.toLowerCase();
  }
  // Uint8Array
  let out = '';
  for (let i = 0; i < value.length; i++) {
    out += value[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

/**
 * Encode raw hex bytes as a Bitcoin Script push (direct push / PUSHDATA1/2/4).
 * Exported as part of the low-level assembly surface.
 */
export function encodePushData(dataHex: string): string {
  if (dataHex.length === 0) return '00'; // OP_0
  const len = dataHex.length / 2;

  // MINIMALDATA: single-byte payloads in the OP_N range must use the
  // corresponding minimal opcode (`OP_1..OP_16` / `OP_1NEGATE`) rather than
  // the direct push `01 NN`, which is relay-rejected as "Data push larger
  // than necessary". `encodeScriptNumber` already short-circuits Int args to
  // OP_N; this brings the ByteString push path to the same standard. Kept
  // byte-identical with `encodePushDataState` in state.ts and the shared
  // `encode_push_data` in the other six SDKs.
  //
  // NOTE: 0x00 is deliberately NOT in that set. `OP_0` pushes the EMPTY byte
  // array, not a 1-byte `0x00` — so the minimal encoding of a 1-byte `0x00`
  // payload is the direct push `01 00` (matching the compiler's
  // `encodePushBytesHex` in push-encoding.ts), not `OP_0` (S1).
  if (len === 1) {
    const byte = parseInt(dataHex, 16);
    if (byte >= 0x01 && byte <= 0x10) return (0x50 + byte).toString(16).padStart(2, '0'); // OP_1..OP_16
    if (byte === 0x81) return '4f'; // OP_1NEGATE
  }

  if (len <= 75) {
    return len.toString(16).padStart(2, '0') + dataHex;
  } else if (len <= 0xff) {
    return '4c' + len.toString(16).padStart(2, '0') + dataHex;
  } else if (len <= 0xffff) {
    const lo = (len & 0xff).toString(16).padStart(2, '0');
    const hi = ((len >> 8) & 0xff).toString(16).padStart(2, '0');
    return '4d' + lo + hi + dataHex;
  } else {
    const b0 = (len & 0xff).toString(16).padStart(2, '0');
    const b1 = ((len >> 8) & 0xff).toString(16).padStart(2, '0');
    const b2 = ((len >> 16) & 0xff).toString(16).padStart(2, '0');
    const b3 = ((len >> 24) & 0xff).toString(16).padStart(2, '0');
    return '4e' + b0 + b1 + b2 + b3 + dataHex;
  }
}
