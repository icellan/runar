/-!
# ANF IR — Syntax

Lean 4 inductive definitions for the Rúnar ANF IR.

Mirrors `packages/runar-ir-schema/src/anf-ir.ts` and the JSON Schema at
`packages/runar-ir-schema/src/schemas/anf-ir.schema.json` 1:1, with two
deliberate refinements:

* `ConstValue` is a closed sum that distinguishes literal integers / bools /
  byte-strings from the two compile-time markers `@ref:NAME` and `@this`
  that the canonical IR encodes as magic strings inside `LoadConst.value`.
* `ANFType` is a closed inductive over the v0.x type vocabulary.

The TypeScript-side `kind` field becomes the constructor name; the JSON
field names are documented above each constructor and are produced
verbatim by `Json.lean`.
-/

namespace RunarVerification.ANF

/-! ## Source locations (debug-only — excluded from conformance) -/

structure SourceLoc where
  file : String
  line : Nat
  column : Nat
  deriving Repr, BEq, Inhabited

/-! ## Refined constant values (OQ-1: first-class) -/

/--
The set of values that may appear inside `LoadConst.value` (or in
`ANFProperty.initialValue`). The schema permits `string ∪ integer ∪ boolean`;
the string form has three sub-flavors that we surface as distinct
constructors:

* literal byte-strings, encoded as `0x…` hex on the wire,
* `@ref:NAME` aliases (zero-cost rename of an in-scope binding),
* `@this`, the contract instance marker.

Property `initialValue`s only ever use `int`, `bool`, or `bytes` —
`refAlias` and `thisRef` make no sense as property defaults and are
excluded by the well-formedness predicate.
-/
inductive ConstValue where
  | int      : Int → ConstValue
  | bool     : Bool → ConstValue
  | bytes    : ByteArray → ConstValue
  | refAlias : String → ConstValue
  | thisRef  : ConstValue
  deriving Inhabited

instance : Repr ConstValue where
  reprPrec v _ := match v with
    | .int i      => s!"ConstValue.int {i}"
    | .bool b     => s!"ConstValue.bool {b}"
    | .bytes _    => "ConstValue.bytes <…>"
    | .refAlias n => s!"ConstValue.refAlias {n}"
    | .thisRef    => "ConstValue.thisRef"

/-! ## Type vocabulary (OQ-6: closed sum) -/

/--
The closed set of v0.x ANF types. Adding a new variant requires a Lean
edit and re-deriving any `Decidable` instances; see the package README
for the extension protocol.
-/
inductive ANFType where
  | bigint
  | bool
  | byteString
  | pubKey
  | sig
  | sha256
  | ripemd160
  | addr
  | sigHashPreimage
  | point        -- secp256k1 (64 B: x ‖ y)
  | p256Point
  | p384Point
  | rabinPubKey
  | rabinSig
  /-- Homogeneous fixed-length array `elem[]`. The only producer is the
  `array_literal` ANF value (used by `checkMultiSig`'s `Sig[]` / `PubKey[]`
  operands); no conformance fixture carries an array-typed *param* or
  *property*, so this constructor never reaches the flat-String
  param/property serialization channel (`fromString?` / `toString`). -/
  | array (elem : ANFType)
  deriving Repr, BEq, DecidableEq, Inhabited

namespace ANFType

/-- Parse the canonical type-string used in ANFParam / ANFProperty. -/
def fromString? : String → Option ANFType
  | "bigint"          => some .bigint
  | "boolean"         => some .bool
  | "ByteString"      => some .byteString
  | "PubKey"          => some .pubKey
  | "Sig"             => some .sig
  | "Sha256"          => some .sha256
  | "Ripemd160"       => some .ripemd160
  | "Addr"            => some .addr
  | "SigHashPreimage" => some .sigHashPreimage
  | "Point"           => some .point
  | "P256Point"       => some .p256Point
  | "P384Point"       => some .p384Point
  | "RabinPubKey"     => some .rabinPubKey
  | "RabinSig"        => some .rabinSig
  | _                 => none

/-- Round-trip back to the canonical type-string. Array types render in the
TS `elem[]` convention (e.g. `Sig[]`, `PubKey[]`); see `fromString?` for why
the array form is intentionally *not* parsed back through this scalar channel. -/
def toString : ANFType → String
  | .bigint          => "bigint"
  | .bool            => "boolean"
  | .byteString      => "ByteString"
  | .pubKey          => "PubKey"
  | .sig             => "Sig"
  | .sha256          => "Sha256"
  | .ripemd160       => "Ripemd160"
  | .addr            => "Addr"
  | .sigHashPreimage => "SigHashPreimage"
  | .point           => "Point"
  | .p256Point       => "P256Point"
  | .p384Point       => "P384Point"
  | .rabinPubKey     => "RabinPubKey"
  | .rabinSig        => "RabinSig"
  | .array elem      => toString elem ++ "[]"

instance : ToString ANFType := ⟨ANFType.toString⟩

/-- `t` is one of the 14 scalar (non-array) constructors. The flat type-string
channel (`fromString?` / `toString`) is lossless exactly on this fragment; the
array form is carried structurally at the JSON layer instead (see
`Json.lean`'s `ANFType` object encoding), because no conformance fixture ever
serializes an array-typed param or property. -/
def IsScalar : ANFType → Prop
  | .array _ => False
  | _        => True

/-- The flat type-string serialization round-trips on every scalar `ANFType`.
Arrays are excluded by hypothesis: they are never written to this channel (no
fixture has array-typed params/props), and `toString (.array e) = "…[]"` is
deliberately *not* re-parsed by `fromString?` (which returns `none` for the
`[]` form). -/
theorem fromString_toString (t : ANFType) (h : IsScalar t) :
    fromString? t.toString = some t := by
  cases t <;> first | rfl | exact absurd h (by simp [IsScalar])

end ANFType

/-! ## ANF values and bindings (mutual nesting via `List`) -/

/--
Reference to a temporary or named binding in scope. Always a string at
the schema level; we wrap for documentation. The well-formedness
predicate enforces that every `TempRef` resolves to a binding defined
earlier in scope (or to a parameter / property / loop iterVar).
-/
abbrev TempRef := String

/--
The Any-S OP_PUSH_TX preimage-binding construction a `check_preimage` emits,
from the method's `@bindingVariant <lowS|all>` directive (ports #170 / #187;
TS `BindingVariant` in `packages/runar-compiler/src/ir/anf-ir.ts`).

* `lowS` (default; JSON field absent, `null` or `"lowS"`): the 422-byte
  low-S blob `Stack.Lower.checkPreimageBindingBytes`.
* `all` (JSON `"all"`): the 376-byte blob with no mod-n and no low-S fixup,
  `Stack.Lower.checkPreimageBindingAllBytes`. On chain it is spendable only
  when the spending tx has nVersion > 1; the Lean model has no nVersion.
-/
inductive BindingVariant where
  | lowS
  | all
  deriving Repr, BEq, DecidableEq, Inhabited

mutual

/--
A single ANF value. Exactly 18 constructors mirroring the JSON Schema's
`ANFValue` `oneOf` discriminated on the `kind` field.
-/
inductive ANFValue where
  /-- `{kind: "load_param", name}`  — load a method parameter onto the stack. -/
  | loadParam       (name : String) : ANFValue
  /-- `{kind: "load_prop", name}`   — load a contract property onto the stack. -/
  | loadProp        (name : String) : ANFValue
  /-- `{kind: "load_const", value}` — push a literal or alias marker. -/
  | loadConst       (value : ConstValue) : ANFValue
  /--
  `{kind: "bin_op", op, left, right, result_type?}` — two-operand primitive.
  `result_type` is `some "bytes"` when the operands are byte-typed
  (`PubKey`, `Sig`, `Sha256`, …) and disambiguates `===` between
  `OP_EQUAL` and `OP_NUMEQUAL`. Omitted on numeric ops.
  -/
  | binOp           (op : String) (left right : TempRef)
                    (resultType : Option String) : ANFValue
  /-- `{kind: "unary_op", op, operand, result_type?}` — single-operand op. -/
  | unaryOp         (op : String) (operand : TempRef)
                    (resultType : Option String) : ANFValue
  /-- `{kind: "call", func, args}` — built-in / framework call. -/
  | call            (func : String) (args : List TempRef) : ANFValue
  /-- `{kind: "method_call", object, method, args}` — `obj.method(args)`. -/
  | methodCall      (object : TempRef) (method : String)
                    (args : List TempRef) : ANFValue
  /--
  `{kind: "if", cond, then, else, results?}` — conditional with two binding
  lists.

  `results` are the multi-result branch node's DECLARED result slots,
  deepest first (`results[0]` is the deepest). Each names a local that both
  arms write and the code after the `if` reads. It defaults to `[]` so the
  ~840 existing 3-argument applications across the proof corpus keep
  elaborating unchanged; only the handful of pattern matches bind it.

  It is a declared field rather than something recovered from the trailing
  `__merge$N` bindings on purpose: the TS reference (`05-stack-lower.ts`
  `lowerIf`) used to infer results from that naming convention and
  deliberately stopped, so inferring it here would re-introduce the
  fragility the reference removed and verify against a convention instead
  of against the IR.
  -/
  | ifVal           (cond : TempRef) (thenBranch elseBranch : List ANFBinding)
                    (results : List String := []) : ANFValue
  /-- `{kind: "loop", count, body, iterVar, start?, step?}`. `start`/`step`
  default to `0`/`1` so existing `.loop c b v` applications stay valid.
  Countdown / non-zero-start goldens carry them explicitly. -/
  | loop            (count : Nat) (body : List ANFBinding) (iterVar : String)
                    (start : Int := 0) (step : Int := 1) : ANFValue
  /-- `{kind: "assert", value}` — script aborts iff `value` is false. -/
  | assert          (value : TempRef) : ANFValue
  /-- `{kind: "update_prop", name, value}` — write to a (mutable) property slot. -/
  | updateProp      (name : String) (value : TempRef) : ANFValue
  /-- `{kind: "get_state_script"}` — produce the contract's codePart bytes. -/
  | getStateScript  : ANFValue
  /-- `{kind: "check_preimage", preimage, sighashFlag?, bindingVariant?}` —
  BIP-143 preimage verification. `sighashFlag` (issue #123) is the sighash
  byte the on-chain OP_PUSH_TX binding appends to its derived signature;
  `none` = absent = default `ALL|FORKID` (`0x41`). `bindingVariant` (#187)
  selects the binding blob; absent = `.lowS`. Both are required (not
  optParams) so every pattern match must name them: an optParam would
  default-fill in patterns and silently route flagged / `all` nodes to an
  arm stated for the default. -/
  | checkPreimage   (preimage : TempRef) (sighashFlag : Option Nat)
                    (bindingVariant : BindingVariant) : ANFValue
  /-- `{kind: "deserialize_state", preimage}` — load mutable state from preimage scriptCode. -/
  | deserializeState (preimage : TempRef) : ANFValue
  /-- `{kind: "add_output", satoshis, stateValues, preimage}` — emit a state continuation output. -/
  | addOutput       (satoshis : TempRef) (stateValues : List TempRef)
                    (preimage : TempRef) : ANFValue
  /-- `{kind: "add_raw_output", satoshis, scriptBytes}` — emit an arbitrary-script output. -/
  | addRawOutput    (satoshis : TempRef) (scriptBytes : TempRef) : ANFValue
  /-- `{kind: "add_data_output", satoshis, scriptBytes}` — emit a data output (ordered after state outputs in continuation hash). -/
  | addDataOutput   (satoshis : TempRef) (scriptBytes : TempRef) : ANFValue
  /-- `{kind: "array_literal", elements}` — fixed-length array. -/
  | arrayLiteral    (elements : List TempRef) : ANFValue
  /--
  `{kind: "raw_script", bytes, in_arity, out_arity}` — an opaque
  opcode-byte span with declared stack arity. Mirrors the TS reference
  `RawScript` interface (`packages/runar-compiler/src/ir/anf-ir.ts:189`):
  the `bytes` hex-string is the verbatim Bitcoin Script payload, and
  `inArity` / `outArity` are the declared stack effect. The compiler
  treats the node as a hard optimisation barrier; we mirror that by
  carrying the decoded bytes directly so downstream proofs can reason
  about a single literal push.
  -/
  | rawScript       (bytes : ByteArray) (inArity outArity : Nat) : ANFValue

/--
A single let-binding `let <name> = <value>`.

Binding-name conventions (enforced by `WF.lean`):
* Names matching `^t\d+$` are SSA temporaries — globally unique within
  the (transitively flattened) method body.
* Other names are developer-introduced locals and may be re-bound; the
  last writer wins.
-/
inductive ANFBinding where
  | mk (name : String) (value : ANFValue) (sourceLoc : Option SourceLoc := none) : ANFBinding

end

namespace ANFBinding
def name : ANFBinding → String      | .mk n _ _ => n
def value : ANFBinding → ANFValue   | .mk _ v _ => v
def sourceLoc : ANFBinding → Option SourceLoc | .mk _ _ s => s
end ANFBinding

/-! ## Top-level structure -/

structure ANFParam where
  name : String
  type : ANFType
  deriving Repr, BEq, Inhabited

structure ANFProperty where
  name : String
  type : ANFType
  readonly : Bool
  initialValue : Option ConstValue := none
  deriving Inhabited

structure ANFMethod where
  name : String
  params : List ANFParam
  body : List ANFBinding
  isPublic : Bool
  sigHashType : Option Nat := none
  deriving Inhabited

structure ANFProgram where
  contractName : String
  properties : List ANFProperty
  methods : List ANFMethod
  deriving Inhabited

end RunarVerification.ANF
