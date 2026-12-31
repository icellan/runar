// ---------------------------------------------------------------------------
// runar-lang — Rúnar smart contract language: base class, types, and builtins
// ---------------------------------------------------------------------------
// This is the contract author's import library for writing Bitcoin SV smart
// contracts in TypeScript.  Contracts extend `SmartContract`, use the
// branded domain types, and call the built-in functions — all of which the
// Rúnar compiler maps to Bitcoin Script opcodes.
//
// Design philosophy: No decorators.  TypeScript's own keywords (public,
// private, readonly, abstract) provide all the expressiveness needed.
// ---------------------------------------------------------------------------

import { requireScriptOperators } from './script-operators.js';
import type { ByteString, Addr, SigHashPreimage as SigHashPreimageType } from './types.js';

// ---------------------------------------------------------------------------
// Re-exports — types
// ---------------------------------------------------------------------------
// Names that exist as both a type alias AND a value-level constructor function
// (PubKey, Sig, etc.) must be re-exported in a single statement to satisfy
// isolatedModules.
// ---------------------------------------------------------------------------

export {
  // Value constructors (which also serve as the type names via declaration
  // merging at the consumer's import site):
  toByteString,
  PubKey,
  Sig,
  Ripemd160,
  Sha256,
  Addr,
  SigHashPreimage,
  OpCodeType,
  Point,
  P256Point,
  P384Point,
  SigHash,
  // Pure types (no runtime value):
  type ByteString,
  type Sha256Digest,
  type SigHashType,
  type RabinSig,
  type RabinPubKey,
  type FixedArray,
} from './types.js';

// ---------------------------------------------------------------------------
// Re-exports — builtins
// ---------------------------------------------------------------------------

export {
  // Crypto
  sha256,
  Sha256Hash,
  ripemd160,
  hash160,
  hash256,
  checkSig,
  checkMultiSig,
  // Byte operations
  len,
  cat,
  substr,
  left,
  right,
  split,
  reverseBytes,
  // Conversion
  num2bin,
  bin2num,
  int2str,
  pack,
  unpack,
  // Assertion
  assert,
  exit,
  // Math
  abs,
  min,
  max,
  within,
  safediv,
  safemod,
  clamp,
  sign,
  pow,
  mulDiv,
  percentOf,
  sqrt,
  gcd,
  divmod,
  log2,
  bool,
  // Rabin (also re-exported from oracle subpath)
  verifyRabinSig,
  // Post-quantum (hash-based)
  verifyWOTS,
  verifyWOTSPlus,
  verifySLHDSA_SHA2_128s,
  verifySLHDSA_SHA2_128f,
  verifySLHDSA_SHA2_192s,
  verifySLHDSA_SHA2_192f,
  verifySLHDSA_SHA2_256s,
  verifySLHDSA_SHA2_256f,
  // SHA-256 partial
  sha256Compress,
  sha256Finalize,
  // BLAKE3
  blake3Compress,
  blake3Hash,
  // Elliptic curve operations (secp256k1)
  ecAdd,
  ecMul,
  ecMulGen,
  ecNegate,
  ecOnCurve,
  ecModReduce,
  ecEncodeCompressed,
  ecMakePoint,
  ecPointX,
  ecPointY,
  // Elliptic curve operations (P-256 / secp256r1)
  p256Add,
  p256Mul,
  p256MulGen,
  p256Negate,
  p256OnCurve,
  p256EncodeCompressed,
  verifyECDSA_P256,
  // Elliptic curve operations (P-384 / secp384r1)
  p384Add,
  p384Mul,
  p384MulGen,
  p384Negate,
  p384OnCurve,
  p384EncodeCompressed,
  verifyECDSA_P384,
  // Baby Bear field arithmetic
  bbFieldAdd,
  bbFieldSub,
  bbFieldMul,
  bbFieldInv,
  // Baby Bear quartic extension field
  bbExt4Mul0,
  bbExt4Mul1,
  bbExt4Mul2,
  bbExt4Mul3,
  bbExt4Inv0,
  bbExt4Inv1,
  bbExt4Inv2,
  bbExt4Inv3,
  // KoalaBear field arithmetic
  kbFieldAdd,
  kbFieldSub,
  kbFieldMul,
  kbFieldInv,
  // KoalaBear quartic extension field
  kbExt4Mul0,
  kbExt4Mul1,
  kbExt4Mul2,
  kbExt4Mul3,
  kbExt4Inv0,
  kbExt4Inv1,
  kbExt4Inv2,
  kbExt4Inv3,
  // BN254 field arithmetic
  bn254FieldAdd,
  bn254FieldSub,
  bn254FieldMul,
  bn254FieldInv,
  bn254FieldNeg,
  // BN254 G1 curve operations
  bn254G1Add,
  bn254G1ScalarMul,
  bn254G1Negate,
  bn254G1OnCurve,
  // BN254 pairing
  bn254Pairing,
  bn254MultiPairing3,
  bn254MultiPairing4,
  // Go-tier STARK / Groth16
  verifySP1FRI,
  merkleRootPoseidon2KB,
  assertGroth16WitnessAssisted,
  assertGroth16WitnessAssistedWithMSM,
  groth16PublicInput,
  // Merkle proof verification
  merkleRootSha256,
  merkleRootHash256,
} from './builtins.js';

// ---------------------------------------------------------------------------
// Re-exports — elliptic curve constants
// ---------------------------------------------------------------------------

export { EC_P, EC_N, EC_G } from './ec.js';

// ---------------------------------------------------------------------------
// Re-exports — preimage
// ---------------------------------------------------------------------------

export {
  checkPreimage,
  extractVersion,
  extractHashPrevouts,
  extractHashSequence,
  extractOutpoint,
  extractInputIndex,
  extractScriptCode,
  extractAmount,
  extractSequence,
  extractOutputHash,
  extractOutputs,
  extractLocktime,
  extractSigHashType,
  // Intent sub-covenant intrinsics (BSVM Phase 13)
  extractPrevOutputScript,
  requireOutputP2PKH,
  currentBlockHeight,
  // F-024 (R14): read-only view of the default continuation's satoshis
  continuationAmount,
} from './preimage.js';

// ---------------------------------------------------------------------------
// SmartContract base class
// ---------------------------------------------------------------------------

/**
 * Abstract base class for all Rúnar smart contracts.
 *
 * Contract authors extend this class and define public methods that serve as
 * spending paths.  The compiler analyses the class and emits a Bitcoin Script
 * locking script.
 *
 * ```ts
 * import { SmartContract, assert, checkSig } from 'runar-lang';
 * import type { PubKey, Sig } from 'runar-lang';
 *
 * class P2PKH extends SmartContract {
 *   readonly pubKeyHash: Addr;
 *
 *   constructor(pubKeyHash: Addr) {
 *     super(pubKeyHash);
 *     this.pubKeyHash = pubKeyHash;
 *   }
 *
 *   public unlock(sig: Sig, pubkey: PubKey) {
 *     assert(hash160(pubkey) === this.pubKeyHash);
 *     assert(checkSig(sig, pubkey));
 *   }
 * }
 * ```
 */
export abstract class SmartContract {
  /**
   * Constructor arguments are the contract's compile-time parameters.
   * They become embedded in the locking script.
   *
   * Subclasses MUST call `super(...)` forwarding all constructor args so
   * the compiler can track them.
   */
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  constructor(..._args: unknown[]) {
    // The compiler extracts constructor parameters from the TypeScript AST, so
    // nothing is recorded here. An instance means the contract is about to run
    // as plain TypeScript, which needs Script's operators.
    requireScriptOperators(new.target);
  }

  // -----------------------------------------------------------------------
  // Compiler intrinsics
  // -----------------------------------------------------------------------

  /**
   * Return the serialized STATE TAIL of the contract: the current values of
   * the mutable (non-readonly) properties, in declaration order, concatenated.
   * It is NOT the locking script: it carries no code part and no OP_RETURN.
   * A bigint is 8 bytes, a boolean 1 byte, a fixed-width byte type (PubKey,
   * Sha256, ...) is taken as-is and a variable-length ByteString gets a
   * push-data length prefix. A contract with no mutable property gets the
   * empty ByteString.
   *
   * ```ts
   * // One bigint field, so the state tail is 8 bytes:
   * assert(len(this.getStateScript()) === 8n);
   * ```
   *
   * A stateful contract with a default or a `SIGHASH_SINGLE` continuation also
   * has the hidden last field `_spentOutpointHash` (32 bytes) in its state
   * tail, so the length above is 40 there.
   *
   * A `StatefulSmartContract` does not need to call this to continue its
   * state: for every method that changes a mutable property the compiler
   * builds the continuation output itself,
   * `amount || varint(scriptLen) || codePart || OP_RETURN || <this state tail>`,
   * and checks its hash256 against the preimage's hashOutputs. Do not rebuild
   * that output by hand from `getStateScript()`.
   *
   * Compiles to: an inline concatenation of the serialized mutable
   * properties.
   */
  protected getStateScript(): ByteString {
    throw new Error(
      'SmartContract.getStateScript() cannot be called at runtime — compile this contract.',
    );
  }

  /**
   * Build a standard P2PKH output script for the given address.
   *
   * Equivalent to:
   *   OP_DUP OP_HASH160 <addr> OP_EQUALVERIFY OP_CHECKSIG
   *
   * Useful for constructing expected outputs in contracts that enforce
   * payment to a specific address.
   *
   * @param addr - A 20-byte address (Hash160 of a pubkey).
   * @returns The serialized 25-byte P2PKH locking script.
   */
  protected buildP2PKH(_addr: Addr): ByteString {
    throw new Error(
      'SmartContract.buildP2PKH() cannot be called at runtime — compile this contract.',
    );
  }
}

// ---------------------------------------------------------------------------
// StatefulSmartContract base class
// ---------------------------------------------------------------------------

/**
 * Base class for stateful Rúnar smart contracts.
 *
 * Extends {@link SmartContract} with automatic transaction preimage
 * verification and state continuation. The compiler injects two things
 * into every public method:
 *
 * 1. **Preimage check** — `assert(checkPreimage(txPreimage))` at method
 *    entry, verifying the sighash preimage is valid for the current
 *    spending transaction.
 *
 * 2. **State continuation** — for methods that modify mutable (non-readonly)
 *    properties, at method exit an assertion that the hash256 of the
 *    continuation output (`amount || varint(scriptLen) || codePart ||
 *    OP_RETURN ||` the serialized mutable properties, which is what
 *    `this.getStateScript()` returns) equals the hashOutputs in `txPreimage`,
 *    ensuring the spending transaction carries the updated state forward.
 *
 * Contract methods can access preimage fields via the implicit
 * `this.txPreimage` property and the `extract*` helpers:
 *
 * ```ts
 * import { StatefulSmartContract, assert, extractLocktime } from 'runar-lang';
 * import type { PubKey, Sig } from 'runar-lang';
 *
 * class Counter extends StatefulSmartContract {
 *   count: bigint;
 *
 *   constructor(count: bigint) {
 *     super(count);
 *     this.count = count;
 *   }
 *
 *   public increment() {
 *     this.count++;
 *   }
 * }
 * ```
 */
export abstract class StatefulSmartContract extends SmartContract {
  /**
   * The sighash preimage for the current spending transaction.
   *
   * Automatically verified by the compiler at method entry via
   * `checkPreimage()`. Use the `extract*` helpers to read fields:
   *
   * ```ts
   * assert(extractLocktime(this.txPreimage) >= this.deadline);
   * ```
   */
  protected readonly txPreimage!: SigHashPreimageType;

  /**
   * Register a transaction output with custom state values.
   *
   * Each call adds one output to the transaction. At method exit, the
   * compiler verifies that all registered outputs match the transaction's
   * `hashOutputs` field.
   *
   * Arguments after `satoshis` correspond to the mutable (non-readonly)
   * properties **in declaration order**.
   *
   * ```ts
   * // For a contract with mutable props [owner: PubKey, balance: bigint]:
   * this.addOutput(satoshis, recipientPubKey, amount);
   * this.addOutput(satoshis, this.owner, this.balance - amount);
   * ```
   */
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  protected addOutput(_satoshis: bigint, ..._stateValues: unknown[]): void {
    throw new Error(
      'StatefulSmartContract.addOutput() cannot be called at runtime — compile this contract.',
    );
  }

  /**
   * Adds a raw output with caller-specified script bytes.
   * The script is used as-is without wrapping in the contract's codePart.
   */
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  protected addRawOutput(_satoshis: bigint, _scriptBytes: ByteString): void {
    throw new Error(
      'StatefulSmartContract.addRawOutput() cannot be called at runtime — compile this contract.',
    );
  }

  /**
   * Register an additional transaction output that is NOT a state continuation.
   *
   * Each call adds one output to the transaction with the caller-specified
   * satoshi amount and script bytes. Unlike `addOutput`, the output is not
   * derived from the contract's current state; unlike `addRawOutput`, it is
   * explicitly positioned in the continuation-hash composition AFTER state
   * outputs and BEFORE the change output.
   *
   * Typical use: emit an OP_RETURN with a data-availability payload or any
   * arbitrary third-party output alongside the contract's state continuation.
   *
   * ```ts
   * this.count = this.count + 1n;
   * this.addDataOutput(0n, toByteString('6a0568656c6c6f')); // OP_RETURN "hello"
   * ```
   */
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  protected addDataOutput(_satoshis: bigint, _scriptBytes: ByteString): void {
    throw new Error(
      'StatefulSmartContract.addDataOutput() cannot be called at runtime — compile this contract.',
    );
  }
}

// ---------------------------------------------------------------------------
// UnsafeSmartContract base class
// ---------------------------------------------------------------------------

/**
 * Escape-hatch base class for contracts that need to embed raw Bitcoin
 * Script bytes via the {@link asm} primitive.
 *
 * Structurally identical to {@link SmartContract} — same constructor /
 * super interface, same readonly property rules, no auto-injected
 * preimage check. The only difference is that the compiler permits
 * `asm({...})` calls inside its methods. Contracts that don't need
 * `asm` should keep extending `SmartContract` (or
 * {@link StatefulSmartContract}) so the language subset stays
 * statically enforced.
 *
 * ```ts
 * import { UnsafeSmartContract, asm } from 'runar-lang';
 *
 * class Anyone extends UnsafeSmartContract {
 *   constructor() { super(); }
 *
 *   public unlock() {
 *     // OP_1 — anyone-can-spend, written as raw script.
 *     asm({ body: '51', in_arity: 0, out_arity: 1 });
 *   }
 * }
 * ```
 *
 * Author guidance: `asm` skips the type checker for the bytes it emits
 * and is opaque to the EC algebraic / peephole optimizers. Use it only
 * for genuinely uncovered patterns; prefer regular Rúnar built-ins
 * everywhere else.
 */
export abstract class UnsafeSmartContract {
  /**
   * Constructor arguments are the contract's compile-time parameters.
   * They become embedded in the locking script.
   *
   * Subclasses MUST call `super(...)` forwarding all constructor args so
   * the compiler can track them.
   */
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  constructor(..._args: unknown[]) {
    // Intentionally empty — the compiler extracts constructor parameters
    // from the TypeScript AST. No runtime bookkeeping is needed.
  }

  /**
   * Return the serialized state tail (the mutable properties, not the locking
   * script).
   *
   * Mirrors {@link SmartContract.getStateScript}; exposed here so
   * unsafe contracts can still build the state part of a continuation output
   * by hand when they wrap it in `asm`.
   */
  protected getStateScript(): ByteString {
    throw new Error(
      'UnsafeSmartContract.getStateScript() cannot be called at runtime — compile this contract.',
    );
  }

  /**
   * Build a standard P2PKH output script for the given address.
   *
   * Mirrors {@link SmartContract.buildP2PKH}.
   */
  protected buildP2PKH(_addr: Addr): ByteString {
    throw new Error(
      'UnsafeSmartContract.buildP2PKH() cannot be called at runtime — compile this contract.',
    );
  }
}

// ---------------------------------------------------------------------------
// asm — opaque raw-script escape hatch (UnsafeSmartContract only)
// ---------------------------------------------------------------------------

/**
 * Structured argument for the {@link asm} compiler intrinsic.
 *
 * The compiler intercepts `asm({...})` calls at parse time and lowers
 * them to a `raw_script` ANF node. The runtime stub below only exists
 * so the TypeScript checker accepts the source — calling `asm` from
 * regular JS / TS code throws.
 */
export interface AsmArgs {
  /**
   * Even-length hex string of the raw Bitcoin Script opcode bytes to
   * embed verbatim. The compiler does not re-encode or validate the
   * semantics of these bytes — it only checks that the string is
   * valid hex with an even length.
   */
  body: string;

  /**
   * Number of stack items the embedded bytes consume on entry.
   * Defaults to `0`.
   */
  in_arity?: number;

  /**
   * Number of stack items the embedded bytes leave on exit. Defaults
   * to `1` so that the common "this is the terminal value of a public
   * method" case works without ceremony.
   */
  out_arity?: number;
}

/**
 * Embed a raw Bitcoin Script byte sequence in a contract method.
 *
 * Only callable from inside a contract that extends
 * {@link UnsafeSmartContract}. The compiler enforces this — a
 * `SmartContract` or `StatefulSmartContract` that calls `asm` will
 * fail validation.
 *
 * As a statement it has no value:
 *
 * ```ts
 * asm({ body: '76a90088ac', in_arity: 1, out_arity: 0 });
 * ```
 *
 * With a type argument, `bigint`, `boolean` or `ByteString`, the one element it
 * leaves is its value. The compiler takes the type on trust:
 *
 * ```ts
 * const x: bigint = asm<bigint>({ body: '52', in_arity: 0, out_arity: 1 });
 * ```
 *
 * The compiler also accepts an array `body` of opcode names and `push(...)`
 * calls. This package declares neither, so write the bytes as a hex string.
 * There is no form that returns more than one element.
 */
export function asm(args: AsmArgs): void;
export function asm<T extends bigint | boolean | ByteString>(args: AsmArgs): T;
// eslint-disable-next-line @typescript-eslint/no-unused-vars
export function asm(_args: AsmArgs): never {
  throw new Error(
    'asm() cannot be called at runtime — compile this contract with the Rúnar compiler.',
  );
}
