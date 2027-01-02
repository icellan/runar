/**
 * Artifact IR types — type definitions for the compiled artifact.
 *
 * These mirror the types in runar-ir-schema/artifact.ts and are defined
 * locally so the compiler package can be built independently.
 */

import type { ANFProgram } from './anf-ir.js';
import type { StackProgram } from './stack-ir.js';

// ---------------------------------------------------------------------------
// ABI
// ---------------------------------------------------------------------------

export interface ABIParam {
  name: string;
  type: string;
  /**
   * Present when this ABI param represents an expanded FixedArray<T, N>.
   * Callers can pass a plain array of length N; the SDK flattens it
   * into the underlying positional slots by `syntheticNames` order.
   */
  fixedArray?: {
    elementType: string;
    length: number;
    syntheticNames: string[];
  };
}

export interface ABIConstructor {
  params: ABIParam[];
}

export interface ABIMethod {
  name: string;
  params: ABIParam[];
  isPublic: boolean;
  /** True for stateful contract methods that don't mutate state (no continuation output). */
  isTerminal?: boolean;
  /** True if the unlocking script is prefixed with `_codePart` (issue #100). */
  usesCodePart?: boolean;
  /**
   * Issue #123: the BIP-143 sighash type this method's preimage/covenant is
   * built under (from a `@sighash` directive), e.g. `0x43` for SINGLE|FORKID.
   * Absent = default `ALL|FORKID` (0x41); the SDK falls back to 0x41 so
   * existing artifacts are unchanged and older SDKs keep working.
   */
  sigHashType?: number;
}

export interface ABI {
  constructor: ABIConstructor;
  methods: ABIMethod[];
}

// ---------------------------------------------------------------------------
// Source map
// ---------------------------------------------------------------------------

export interface SourceMapping {
  opcodeIndex: number;
  sourceFile: string;
  line: number;
  column: number;
}

export interface SourceMap {
  mappings: SourceMapping[];
}

// ---------------------------------------------------------------------------
// Stateful contracts
// ---------------------------------------------------------------------------

/**
 * A compile-time default value for a state field.
 *
 * Scalar state fields use `string | bigint | boolean`. Grouped
 * FixedArray state fields use a real JS array of element values; the
 * SDK consumes it directly without parsing a stringified tuple. For
 * nested FixedArrays (e.g. `FixedArray<FixedArray<bigint, 2>, 2>`)
 * the initial value is a recursive nested array that mirrors the
 * declared shape.
 */
export type StateFieldInitialValue =
  | string
  | bigint
  | boolean
  | ReadonlyArray<StateFieldInitialValue>;

export interface StateField {
  name: string;
  type: string;
  /**
   * Declaration position of this field among ALL contract properties after
   * FixedArray expansion — initialized and readonly properties included.
   * Use it only to ORDER state fields (monotonic, not 0-based-contiguous).
   * It is NOT a constructor-argument position: see `ctorParamIndex`.
   */
  index: number;
  initialValue?: StateFieldInitialValue;
  /**
   * F-0182: position in `abi.constructor.params` (equivalently in the
   * constructor-argument list) of the argument that seeds this field at
   * deploy. Counts only deploy-time properties (those with no
   * `initialValue`), the expanded leaves of one FixedArray counted once
   * (for source-compiled contracts, the list `constructorSlots[].paramIndex`
   * indexes).
   * Present exactly when `initialValue` is absent. SDKs seed the field from
   * `constructorArgs[ctorParamIndex]` and refuse a field that has neither.
   */
  ctorParamIndex?: number;
  /**
   * #244: `true` when no public method can change this field: every
   * continuation the contract builds carries the value over. For a FixedArray
   * this holds for every element. Absent, never `false`, when a method may
   * change the field, when the compiler cannot prove that none does, or when
   * the artifact is older than this flag.
   *
   * The flag covers the contract's own continuations only. It says nothing
   * about outputs built from caller-supplied bytes (`addRawOutput`,
   * `addDataOutput`), nor about a contract that someone deploys after a method
   * that ends this one. Such an output can hold the same code with another value.
   */
  invariant?: true;
  /**
   * For state fields representing an expanded FixedArray<T, N>:
   * - `type` is the user-facing type string (e.g. `FixedArray<bigint, 9>`)
   * - `fixedArray.elementType` is the element primitive type
   * - `fixedArray.length` is N
   * - `fixedArray.syntheticNames` is the flat list of underlying scalar
   *   state-field names, in order.
   */
  fixedArray?: {
    elementType: string;
    length: number;
    syntheticNames: string[];
  };

  // -- Byte-layout descriptors (additive; mirror the SDK's serializeState) --

  /** Wire encoding of the serialized field in the OP_RETURN state tail. */
  encoding?: 'num2bin-le8' | 'bool1' | 'raw' | 'pushdata';
  /** Byte offset from the byte AFTER the OP_RETURN separator. Omitted when
   *  any preceding field is variable-length. */
  byteOffset?: number;
  /** Serialized length in bytes. Omitted for variable-length fields. */
  byteLength?: number;
  /** NEGATIVE byte offset from the END of the locking script. Omitted when
   *  this or any following field is variable-length. */
  tailOffset?: number;
}

// ---------------------------------------------------------------------------
// Constructor slots
// ---------------------------------------------------------------------------

/**
 * One deploy-baked constructor slot: a 1-byte OP_0 placeholder in the
 * template script. The optional verification-descriptor fields carry
 * value-INDEPENDENT metadata (name/type/encoding); the SDK's
 * `resolveSlotLayout(artifact, constructorArgs)` resolves concrete deployed
 * offsets/lengths for given args.
 */
export interface ConstructorSlot {
  paramIndex: number;
  byteOffset: number;
  /** Constructor parameter name (matches `abi.constructor.params[paramIndex].name`). */
  name?: string;
  /** ABI type of the parameter (e.g. `PubKey`, `bigint`, `ByteString`). */
  type?: string;
  /** How the deploy-time value is encoded when spliced into the slot. */
  valueEncoding?: 'data' | 'scriptnum' | 'bool';
  /** For fixed-size data types only: baked value length in bytes. */
  fixedValueByteLength?: number;
  /** For fixed-size data types only: push-header bytes preceding the value. */
  fixedPushHeaderBytes?: number;
}

export interface CodeSepIndexSlot {
  /** Byte offset of the OP_0 placeholder in the template script */
  byteOffset: number;
  /** The template-relative codeSeparatorIndex value this placeholder represents */
  codeSepIndex: number;
}

/**
 * N-051 — a `verify_code_part_len` length field the SDK patches at deploy time
 * with the deployed code-part length (4 bytes, little-endian, overwritten in
 * place). Present only when the length is not known at compile time.
 */
export interface CodePartLenSlot {
  /** Byte offset, in the TEMPLATE script, of the first of the 4 length bytes. */
  byteOffset: number;
}

// ---------------------------------------------------------------------------
// Template digest (slot-excised script identity)
// ---------------------------------------------------------------------------

/** One piece of the slot-excised template identity. */
export interface TemplateDigestPiece {
  kind: 'code' | 'slot';
  /** For kind 'slot': the excised slot's constructor param name. */
  slot?: string;
  /** For kind 'slot': the slot's TEMPLATE byte offset. */
  byteOffset?: number;
}

/**
 * Recipe for recomputing the contract's slot-excised template hash:
 * hash256 over the resolved code part with every constructor slot's VALUE
 * bytes removed (push headers stay in the hashed template).
 */
export interface TemplateDigest {
  algorithm: 'hash256-excised-slots';
  pieces: TemplateDigestPiece[];
}

/**
 * Byte range in the locking script produced by a `raw_script` ANF node
 * (surfaced in source as `asm({ body, in_arity, out_arity })`). The static
 * analyzer reads these spans so it can skip the contents — the bytes are
 * opaque, peephole-barrier-protected, and not guaranteed to form a
 * well-formed opcode stream. The declared `inArity` / `outArity` carry
 * the stack-effect contract so depth tracking remains sound across the
 * span without walking it.
 */
export interface RawScriptSpan {
  offset: number;
  length: number;
  inArity: number;
  outArity: number;
}

// ---------------------------------------------------------------------------
// Top-level artifact
// ---------------------------------------------------------------------------

/**
 * PQ-F1: one constructor param passed directly as a post-quantum verifier's
 * public key. `index` is its position in `abi.constructor.params`, `scheme`
 * the verifier builtin (e.g. `verifyWOTS`), `length` the exact byte length
 * that verifier needs. Key order (index, name, scheme, length) is identical
 * in all seven compilers.
 */
export interface PqPubKeyParam {
  index: number;
  name: string;
  scheme: string;
  length: number;
}

/**
 * F-0204 / F-0250: which part of the locking script the checkSig /
 * checkMultiSig / checkPreimage that reads a public method's param covers.
 * `separator` is the position in `codeSeparatorIndices` of the
 * OP_CODESEPARATOR in force there, -1 for the whole script (no separator ran
 * yet), or -2 when every path checks the param against more than one part. A
 * method whose part depends on the path taken has no entry. Key order (method,
 * param, separator) is identical in all seven compilers.
 */
export interface ScriptCodeParam {
  method: string;
  param: string;
  separator: number;
}

/**
 * F-0204: Sig params of a public method that one path through it checks
 * together. Listed only for a method with `scriptCodeParams` entries whose Sig
 * params cover different parts of the script, without the sets that contain a
 * smaller one. When every listed path holds two Sigs an SDK signs that cover
 * different parts, no digest satisfies a spend and the SDK refuses. No `params`:
 * nothing is known. Key order (method, params) is identical in all seven
 * compilers.
 */
export interface ScriptCodePath {
  method: string;
  params: string[];
}

/**
 * Proof-carrying compilation certificate attached by `runar compile --verify-lean`.
 */
export interface LeanCertificate {
  theorem: string;
  deployment: string;
  fold: string;
  compilerAxioms: number;
  nativeDecideInTCB: boolean;
  scriptSha256?: string;
  abiSha256?: string;
  deployedScriptSha256?: string;
  hardeningTarget?: 'program' | 'parametric-ctor-template' | 'canonical-ctor-example';
  verifierVersion?: string;
}

export interface RunarArtifact {
  /** Schema version, e.g. "runar-v0.1.0" */
  version: string;

  /** Semver of the compiler that produced this artifact */
  compilerVersion: string;

  /** Name of the compiled contract */
  contractName: string;

  /**
   * The base class the contract extends. Authoritative stateful signal for
   * the issue-#42 terminal sighash subscript trim (a StatefulSmartContract
   * with zero mutable fields still needs the trim).
   */
  parentClass?: 'SmartContract' | 'StatefulSmartContract' | 'UnsafeSmartContract';

  /** Public ABI (constructor + methods) */
  abi: ABI;

  /** Hex-encoded locking script */
  script: string;

  /** Human-readable assembly (space-separated opcodes) */
  asm: string;

  /** Optional source-level debug mappings */
  sourceMap?: SourceMap;

  /** Optional IR snapshots for debugging / conformance checking */
  ir?: {
    anf?: ANFProgram;
    stack?: StackProgram;
  };

  /** ANF IR for SDK state computation (always included for stateful contracts) */
  anf?: ANFProgram;

  /** State field descriptors (present only for stateful contracts) */
  stateFields?: StateField[];

  /** Byte offsets of constructor parameter placeholders in the script,
   *  enriched with verification-descriptor metadata (name/type/encoding). */
  constructorSlots?: ConstructorSlot[];

  /** Recipe for recomputing the slot-excised template identity hash. */
  templateDigest?: TemplateDigest;

  /** Byte offsets of codeSepIndex placeholders in the script (OP_0 placeholders
   *  that the SDK must replace with the adjusted codeSeparatorIndex). */
  codeSepIndexSlots?: CodeSepIndexSlot[];
  /** N-051 — deploy-time `verify_code_part_len` length fields (see CodePartLenSlot). */
  codePartLenSlots?: CodePartLenSlot[];

  /** Byte offset of OP_CODESEPARATOR in the locking script (for BIP-143 sighash) */
  codeSeparatorIndex?: number;

  /** Per-method OP_CODESEPARATOR byte offsets (index 0 = first public method, etc.). */
  codeSeparatorIndices?: number[];

  /** Byte ranges produced by `raw_script` ANF nodes (opaque to the analyzer). */
  rawScriptSpans?: RawScriptSpan[];

  /** ISO-8601 build timestamp */
  buildTimestamp: string;

  /**
   * Unsound primitives this artifact's script reaches, if any.
   *
   * R-245: declared in `runar-ir-schema` and read by the SDKs
   * (`runar-sdk/src/unsound-primitives.ts`) and by all six native tiers, and
   * MISSING from this declaration and its sibling — three copies of one wire
   * type, two of them narrower than the format. A narrower interface does not
   * fail to compile in TypeScript: an object carrying the field still satisfies
   * it, and the field just cannot be read or set through this view.
   *
   * Absent (not empty) on every artifact that reaches no such builtin.
   */
  unsoundPrimitives?: string[];

  /**
   * PQ-F1: constructor params passed directly as the public key of a
   * post-quantum verifier (verifyWOTS / verifySLHDSA_SHA2_*), each with the
   * exact byte length that verifier needs. The SDKs refuse a wrong-length
   * value at construction. Sorted by (index, scheme); absent (not empty)
   * when there are none.
   */
  pqPubKeyParams?: PqPubKeyParam[];

  /**
   * F-0204 / F-0250: the script part each Sig / SigHashPreimage param is
   * checked against, in method then param order. Absent when the script has no
   * OP_CODESEPARATOR, and for a StatefulSmartContract whose separators follow
   * the public-method order. An SDK treats an artifact without the field as
   * before the field existed.
   */
  scriptCodeParams?: ScriptCodeParam[];

  /**
   * F-0204: which Sig params of a method one path checks together, for the
   * methods whose Sig params cover different parts. In method order, then by
   * the params' positions. Absent when there is no such method.
   */
  scriptCodePaths?: ScriptCodePath[];

  /**
   * Proof-carrying Lean 4 translation-validation certificate attached when
   * compiled with `runar compile --verify-lean`.
   */
  leanCertificate?: LeanCertificate;
}
