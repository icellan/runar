/**
 * runar-ir-schema — type definitions, JSON schemas, and validators for every
 * intermediate representation in the Rúnar compiler pipeline.
 *
 * Re-exports everything so consumers can `import { ANFProgram, canonicalJsonStringify } from 'runar-ir-schema'`.
 * The Node-only JSON Schema validators live in the `runar-ir-schema/validators` subpath.
 */

// Rúnar AST (Pass 1 output)
export type {
  SourceLocation,
  PrimitiveTypeName,
  PrimitiveTypeNode,
  FixedArrayTypeNode,
  CustomTypeNode,
  TypeNode,
  ContractNode,
  PropertyNode,
  MethodNode,
  ParamNode,
  VariableDeclStatement,
  AssignmentStatement,
  IfStatement,
  ForStatement,
  ReturnStatement,
  ExpressionStatement,
  Statement,
  BinaryOp,
  UnaryOp,
  BinaryExpr,
  UnaryExpr,
  OperandType,
  CallExpr,
  MemberExpr,
  Identifier,
  BigIntLiteral,
  BoolLiteral,
  ByteStringLiteral,
  TernaryExpr,
  PropertyAccessExpr,
  IndexAccessExpr,
  IncrementExpr,
  DecrementExpr,
  Expression,
} from './runar-ast.js';

// ANF IR (Pass 4 output — canonical conformance boundary)
export type {
  ANFProgram,
  ANFProperty,
  ANFSyntheticArrayLevel,
  ANFMethod,
  ANFParam,
  ANFBinding,
  LoadParam,
  LoadProp,
  LoadConst,
  BinOp,
  UnaryOp as ANFUnaryOp,
  Call,
  MethodCall,
  If,
  Loop,
  Assert,
  UpdateProp,
  GetStateScript,
  CheckPreimage,
  BindingVariant,
  AddOutput,
  // R-251: members of the ANFValue union that the barrel did not re-export, so
  // a consumer could import ANFValue and not name the member to narrow it to.
  AddRawOutput,
  AddDataOutput,
  DeserializeState,
  ArrayLiteral,
  RawScript,
  ANFValue,
} from './anf-ir.js';

export { MERGED_LOCAL_TEMP_PREFIX } from './anf-ir.js';

// Stack IR (Pass 5 output)
export type {
  StackProgram,
  StackMethod,
  StackSourceLoc,
  PushOp,
  DupOp,
  SwapOp,
  RollOp,
  PickOp,
  DropOp,
  OpcodeOp,
  IfOp,
  NipOp,
  OverOp,
  RotOp,
  TuckOp,
  PlaceholderOp,
  // R-251: members of the StackOp union, same omission.
  PushCodeSepIndexOp,
  VerifyCodePartLenOp,
  RawBytesOp,
  StackOp,
} from './stack-ir.js';

// Compiled artifact (Pass 6 output)
export type {
  ABIParam,
  ABIConstructor,
  ABIMethod,
  ABI,
  SourceMapping,
  SourceMap,
  StateField,
  ConstructorSlot,
  CodeSepIndexSlot,
  CodePartLenSlot,
  TemplateDigest,
  TemplateDigestPiece,
  RunarArtifact,
  PqPubKeyParam,
  ScriptCodeParam,
  ScriptCodePath,
  LeanCertificate,
} from './artifact.js';

// State-tail byte layout (shared width table: compiler + SDK + verifiers)
export {
  STATE_FIELD_WIDTHS,
  annotateStateFieldLayout,
  totalStateByteLength,
} from './state-layout.js';
export type { StateFieldEncoding } from './state-layout.js';

// Constructor-slot value encoding (shared classification: compiler + CLI + SDKs)
export { ABI_VALUE_ENCODINGS, abiValueEncoding } from './abi-type-encoding.js';
export type { AbiValueEncoding } from './abi-type-encoding.js';

// Validators (validateANF / validateArtifact / assertValid*) are NOT re-exported
// here: they load Node-only modules (node:fs, node:path, node:url) at module
// load, which breaks browser bundling of every consumer of this root entry.
// Import them from 'runar-ir-schema/validators' instead.

// Canonical JSON
export {
  canonicalJsonStringify,
  canonicalWireJson,
  hasUnsafeIntegerToken,
  canonicalise,
} from './canonical-json.js';

// Input limits + typed error (foundation for size guards, item 5)
export { InputLimits, CanonicalJsonError } from './input-limits.js';
export type { InputLimitsKey } from './input-limits.js';

// Hard error for unknown ANF kinds (item 3 / F-003)
export { UnknownANFKindError } from './unknown-anf-kind-error.js';

// D12 PQ-F1: post-quantum verifier public-key lengths (compile + deploy gate)
export {
  PQ_PUBKEY_BYTES,
  pqPubKeyRequirements,
  pqPubKeyLengthError,
  pqPubKeyParams,
  pqPubKeyParamError,
  pqPubKeyParamMessage,
} from './pq-pubkey.js';
export type { PqPubKeyRequirement } from './pq-pubkey.js';
export { abiBindingVariant } from './binding-variant.js';
export { scriptCodeParams, SCRIPT_CODE_WHOLE, SCRIPT_CODE_UNDECIDED } from './script-code-params.js';
