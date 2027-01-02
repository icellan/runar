import Lean.Data.Json
import RunarVerification.ANF.Syntax

/-!
# ANF IR — JSON parsing & serialisation

`FromJson` / `ToJson` instances for every type in `Syntax.lean`, designed
to round-trip with the golden `expected-ir.json` files in
`conformance/tests/`.

Wire format details (per `packages/runar-ir-schema/`):

* JSON objects use the `kind` discriminator string (`load_param`,
  `bin_op`, …) and snake_case field names.
* `LoadConst.value` and `ANFProperty.initialValue` accept JSON
  `string | integer | boolean`. Strings are decoded as:
  - `"0x…"` → `ConstValue.bytes` (hex-decoded)
  - `"@ref:NAME"` → `ConstValue.refAlias`
  - `"@this"` → `ConstValue.thisRef`
* `bigint` literals are bare JSON integers with no quotes and no size
  bound (RFC 8785 / JCS). Lean's `Lean.Json.parse` handles arbitrary
  precision via `JsonNumber.mantissa : Int`.
* Optional fields (`sourceLoc`, `result_type`, `initialValue`) are
  omitted from the output when `none`.
-/

namespace RunarVerification.ANF

open Lean (Json JsonNumber FromJson ToJson)
open Lean.Json (mkObj)

/-! ## Hex helpers -/

private def hexDigit? (c : Char) : Option UInt8 :=
  if '0' ≤ c ∧ c ≤ '9' then some ((c.toNat - '0'.toNat).toUInt8)
  else if 'a' ≤ c ∧ c ≤ 'f' then some ((10 + c.toNat - 'a'.toNat).toUInt8)
  else if 'A' ≤ c ∧ c ≤ 'F' then some ((10 + c.toNat - 'A'.toNat).toUInt8)
  else none

private def hexCharLow (n : Nat) : Char :=
  if n < 10 then Char.ofNat ('0'.toNat + n)
  else Char.ofNat ('a'.toNat + (n - 10))

/--
Parse a hex-encoded byte-string literal into a `ByteArray`. Accepts the
canonical `"raw hex without prefix"` form used by the Rúnar conformance
goldens (e.g. `"1976a914…"`, `"006a"`, `"79be…"`). Also accepts an
optional `0x` prefix for resilience.

Returns `none` if the input has odd length or contains a non-hex
character. The empty string parses as the empty `ByteArray`.
-/
def parseHex? (s : String) : Option ByteArray := do
  -- Note: `String.drop` returns `String.Slice` in Lean ≥ v4.29; convert
  -- back to `String` so the rest of the function operates on a value
  -- with the standard `String` API (`.length`, `.toList`).
  let hex : String := if s.startsWith "0x" then (s.drop 2).toString else s
  guard (hex.length % 2 == 0)
  let rec go (acc : ByteArray) : List Char → Option ByteArray
    | [] => some acc
    | hi :: lo :: rest => do
        let h ← hexDigit? hi
        let l ← hexDigit? lo
        go (acc.push (h * 16 + l)) rest
    | _ => none
  go ByteArray.empty hex.toList

/--
Encode a `ByteArray` to the canonical raw-hex form (no `0x` prefix) used
by the Rúnar conformance goldens.
-/
def toHex (b : ByteArray) : String := Id.run do
  let mut s := ""
  for byte in b.toList do
    let n := byte.toNat
    s := s.push (hexCharLow (n / 16))
    s := s.push (hexCharLow (n % 16))
  return s

/-! ## JsonNumber → Int (only when exponent = 0) -/

private def jsonNumberToInt? : JsonNumber → Option Int
  | ⟨m, 0⟩ => some m
  | _      => none

/-! ## ConstValue -/

instance : FromJson ConstValue where
  fromJson? j := match j with
    | .bool b => .ok (.bool b)
    | .num n =>
        match jsonNumberToInt? n with
        | some i => .ok (.int i)
        | none   => .error s!"ConstValue: non-integer JSON number"
    | .str s =>
        if s == "@this" then
          .ok .thisRef
        else if s.startsWith "@ref:" then
          -- `String.drop` returns `String.Slice` in Lean ≥ v4.29.
          .ok (.refAlias (s.drop 5).toString)
        else if s.endsWith "n" then
          -- A `bigint` literal too large for a JSON number (e.g. a 256-bit
          -- field constant) is encoded as a decimal string with the JS
          -- `BigInt` `n` suffix (`"123n"` / `"-5n"`) — see the conformance
          -- IR change in BUG-001 ("preserve 'n' suffix in golden IR").
          -- `n` is not a hex digit, so this never collides with the
          -- bytestring-literal fallback below.
          match (s.dropEnd 1).toString.toInt? with
          | some i => .ok (.int i)
          | none   => .error s!"ConstValue: malformed bigint literal {s}"
        else
          -- Anything else is a hex-encoded ByteString literal
          -- (the Rúnar goldens encode bytestrings as raw hex without
          -- a `0x` prefix; the parser also accepts the prefix).
          match parseHex? s with
          | some b => .ok (.bytes b)
          | none   => .error s!"ConstValue: malformed bytestring literal {s}"
    | _ => .error s!"ConstValue: expected string|integer|boolean, got {j.compress}"

instance : ToJson ConstValue where
  toJson
    | .int i      => .num ⟨i, 0⟩
    | .bool b     => .bool b
    | .bytes b    => .str (toHex b)
    | .refAlias n => .str ("@ref:" ++ n)
    | .thisRef    => .str "@this"

/-! ## SourceLoc -/

instance : FromJson SourceLoc where
  fromJson? j := do
    let file ← j.getObjValAs? String "file"
    let line ← j.getObjValAs? Nat "line"
    let column ← j.getObjValAs? Nat "column"
    return { file, line, column }

instance : ToJson SourceLoc where
  toJson s := mkObj [
    ("file",   .str s.file),
    ("line",   .num ⟨s.line, 0⟩),
    ("column", .num ⟨s.column, 0⟩)
  ]

/-! ## ANFType

Scalar (non-array) types serialize as their canonical type-string (`"bigint"`,
`"Sig"`, …). Array types — which never appear as a serialized param/property
type in any conformance fixture, only as the inferred type of an in-body
`array_literal` — serialize structurally as a JSON object
`{"array": <element-type>}` so they round-trip losslessly without forcing the
flat-String channel to parse the `elem[]` form. -/

private def jsonRecFuelTy : Nat := 64

private def fromJsonANFTypeAux? (fuel : Nat) (j : Json) : Except String ANFType := do
  match fuel with
  | 0 => .error "ANFType: nesting too deep"
  | f + 1 =>
    match j with
    | .str s =>
        match ANFType.fromString? s with
        | some t => .ok t
        | none   => .error s!"ANFType: unknown type string {s}"
    | .obj _ =>
        match j.getObjVal? "array" with
        | .ok elemJ => (fromJsonANFTypeAux? f elemJ).map ANFType.array
        | .error _  => .error "ANFType: object form must carry an \"array\" field"
    | _ => .error "ANFType: expected string or {\"array\": …} object"

instance : FromJson ANFType where
  fromJson? j := fromJsonANFTypeAux? jsonRecFuelTy j

private def toJsonANFType : ANFType → Json
  | .array elem => mkObj [("array", toJsonANFType elem)]
  | t           => .str t.toString

instance : ToJson ANFType where
  toJson t := toJsonANFType t

/-! ## ANFParam -/

instance : FromJson ANFParam where
  fromJson? j := do
    let name ← j.getObjValAs? String "name"
    let type ← j.getObjValAs? ANFType "type"
    return { name, type }

instance : ToJson ANFParam where
  toJson p := mkObj [
    ("name", .str p.name),
    ("type", .str p.type.toString)
  ]

/-! ## ANFValue / ANFBinding (mutual recursion) -/

private def parseTempRefList? (j : Json) : Except String (List String) := do
  let arr ← j.getArr?
  arr.toList.mapM fun e => match e with
    | .str s => .ok s
    | _ => .error s!"expected string in ref list, got {e.compress}"

/-- Recursion-depth fuel for the JSON → ANF parser. ANF programs nest
at most a handful of levels deep (the deepest fixture in the conformance
corpus has < 50 nested binding/value frames), so a 10k cap is effectively
infinite for any realistic input while still letting Lean see the
recursion as well-founded. -/
private def jsonRecFuel : Nat := 10000

mutual

private def fromJsonANFValueAux? (fuel : Nat) (j : Json) : Except String ANFValue := do
  match fuel with
  | 0 => .error "json recursion too deep"
  | f + 1 =>
  let kind ← j.getObjValAs? String "kind"
  match kind with
  | "load_param" =>
      let name ← j.getObjValAs? String "name"
      return .loadParam name
  | "load_prop" =>
      let name ← j.getObjValAs? String "name"
      return .loadProp name
  | "load_const" =>
      let v ← j.getObjVal? "value"
      let cv ← FromJson.fromJson? (α := ConstValue) v
      return .loadConst cv
  | "bin_op" =>
      let op ← j.getObjValAs? String "op"
      let left ← j.getObjValAs? String "left"
      let right ← j.getObjValAs? String "right"
      -- N-208: present non-null `result_type` must be a string.
      let resultType ← match j.getObjVal? "result_type" with
        | .ok .null => .ok none
        | .ok (.str s) => .ok (some s)
        | .ok v => .error s!"bin_op: result_type must be a string, got {v.compress}"
        | .error _ => .ok none
      return .binOp op left right resultType
  | "unary_op" =>
      let op ← j.getObjValAs? String "op"
      let operand ← j.getObjValAs? String "operand"
      let resultType ← match j.getObjVal? "result_type" with
        | .ok .null => .ok none
        | .ok (.str s) => .ok (some s)
        | .ok v => .error s!"unary_op: result_type must be a string, got {v.compress}"
        | .error _ => .ok none
      return .unaryOp op operand resultType
  | "call" =>
      let func ← j.getObjValAs? String "func"
      let argsJ ← j.getObjVal? "args"
      let args ← parseTempRefList? argsJ
      return .call func args
  | "method_call" =>
      let object ← j.getObjValAs? String "object"
      let method ← j.getObjValAs? String "method"
      let argsJ ← j.getObjVal? "args"
      let args ← parseTempRefList? argsJ
      return .methodCall object method args
  | "if" =>
      let cond ← j.getObjValAs? String "cond"
      let thenJ ← j.getObjVal? "then"
      let elseJ ← j.getObjVal? "else"
      let thenArr ← thenJ.getArr?
      let elseArr ← elseJ.getArr?
      let thenBranch ← thenArr.toList.mapM (fromJsonANFBindingAux? f)
      let elseBranch ← elseArr.toList.mapM (fromJsonANFBindingAux? f)
      -- `results` is the multi-result branch node's declared result slots.
      -- Absent on the single-result `if`s that predate the node, so a
      -- missing key decodes as `[]` rather than failing the load.
      let results ←
        match j.getObjVal? "results" with
        | .ok rj => do
            let arr ← rj.getArr?
            arr.toList.mapM (fun x => x.getStr?)
        | .error _ => pure []
      return .ifVal cond thenBranch elseBranch results
  | "loop" =>
      let count ← j.getObjValAs? Nat "count"
      let bodyJ ← j.getObjVal? "body"
      let bodyArr ← bodyJ.getArr?
      let body ← bodyArr.toList.mapM (fromJsonANFBindingAux? f)
      let iterVar ← j.getObjValAs? String "iterVar"
      let start : Int ←
        match j.getObjVal? "start" with
        | .ok .null => .ok 0
        | .ok v => FromJson.fromJson? (α := Int) v
        | .error _ => .ok 0
      -- F-0415: `step`, when present and non-null, must be 1 or -1.
      let step : Int ←
        match j.getObjVal? "step" with
        | .ok .null => .ok 1
        | .ok v => do
            let n ← FromJson.fromJson? (α := Int) v
            if n == 1 || n == -1 then .ok n
            else .error s!"loop: step must be 1 or -1, got {n}"
        | .error _ => .ok 1
      return .loop count body iterVar start step
  | "assert" =>
      let value ← j.getObjValAs? String "value"
      return .assert value
  | "update_prop" =>
      let name ← j.getObjValAs? String "name"
      let value ← j.getObjValAs? String "value"
      return .updateProp name value
  | "get_state_script" =>
      return .getStateScript
  | "check_preimage" =>
      let preimage ← j.getObjValAs? String "preimage"
      -- Issue #123 / N-178: optional; absent or `null` = default ALL|FORKID.
      let sighashFlag ← match j.getObjVal? "sighashFlag" with
        | .ok .null => .ok none
        | .ok f     => (f.getNat?).map some
        | .error _  => .ok none
      -- #187: optional; absent / `null` / `"lowS"` = `.lowS`, `"all"` = `.all`,
      -- anything else is rejected (TS `anf-required-fields.ts`), so a
      -- malformed variant can never fail open to either blob.
      let bindingVariant ← match j.getObjVal? "bindingVariant" with
        | .ok .null           => .ok BindingVariant.lowS
        | .ok (.str "lowS")   => .ok BindingVariant.lowS
        | .ok (.str "all")    => .ok BindingVariant.all
        | .ok v               => .error s!"check_preimage: bindingVariant must be \"lowS\" or \"all\", got {v.compress}"
        | .error _            => .ok BindingVariant.lowS
      return .checkPreimage preimage sighashFlag bindingVariant
  | "deserialize_state" =>
      let preimage ← j.getObjValAs? String "preimage"
      return .deserializeState preimage
  | "add_output" =>
      let satoshis ← j.getObjValAs? String "satoshis"
      let svJ ← j.getObjVal? "stateValues"
      let stateValues ← parseTempRefList? svJ
      let preimage ← j.getObjValAs? String "preimage"
      return .addOutput satoshis stateValues preimage
  | "add_raw_output" =>
      let satoshis ← j.getObjValAs? String "satoshis"
      let scriptBytes ← j.getObjValAs? String "scriptBytes"
      return .addRawOutput satoshis scriptBytes
  | "add_data_output" =>
      let satoshis ← j.getObjValAs? String "satoshis"
      let scriptBytes ← j.getObjValAs? String "scriptBytes"
      return .addDataOutput satoshis scriptBytes
  | "array_literal" =>
      let elemsJ ← j.getObjVal? "elements"
      let elements ← parseTempRefList? elemsJ
      return .arrayLiteral elements
  | "raw_script" =>
      let bytesHex ← j.getObjValAs? String "bytes"
      let bytes ←
        match parseHex? bytesHex with
        | some b => .ok b
        | none   => .error s!"raw_script: malformed bytes hex {bytesHex}"
      let inArity ← j.getObjValAs? Nat "in_arity"
      let outArity ← j.getObjValAs? Nat "out_arity"
      return .rawScript bytes inArity outArity
  | other => .error s!"unknown ANFValue kind: {other}"

private def fromJsonANFBindingAux? (fuel : Nat) (j : Json) : Except String ANFBinding := do
  let name ← j.getObjValAs? String "name"
  let valueJ ← j.getObjVal? "value"
  let value ← fromJsonANFValueAux? fuel valueJ
  let sourceLoc ← match j.getObjVal? "sourceLoc" with
    | .ok sl =>
        match FromJson.fromJson? (α := SourceLoc) sl with
        | .ok s    => .ok (some s)
        | .error e => .error e
    | .error _ => .ok none
  return .mk name value sourceLoc

end

/-- Public wrapper: parse JSON to `ANFValue` with the default fuel cap. -/
def fromJsonANFValue? (j : Json) : Except String ANFValue :=
  fromJsonANFValueAux? jsonRecFuel j

/-- Public wrapper: parse JSON to `ANFBinding` with the default fuel cap. -/
def fromJsonANFBinding? (j : Json) : Except String ANFBinding :=
  fromJsonANFBindingAux? jsonRecFuel j

instance : FromJson ANFValue where
  fromJson? := fromJsonANFValue?

instance : FromJson ANFBinding where
  fromJson? := fromJsonANFBinding?

private def refList (xs : List String) : Json :=
  .arr (xs.map Json.str).toArray

mutual

private def toJsonANFValue : ANFValue → Json
  | .loadParam name => mkObj [("kind", .str "load_param"), ("name", .str name)]
  | .loadProp name  => mkObj [("kind", .str "load_prop"),  ("name", .str name)]
  | .loadConst cv   => mkObj [("kind", .str "load_const"), ("value", ToJson.toJson cv)]
  | .binOp op l r rt =>
      let base : List (String × Json) :=
        [("kind", .str "bin_op"), ("op", .str op), ("left", .str l), ("right", .str r)]
      mkObj (match rt with
        | some t => base ++ [("result_type", .str t)]
        | none   => base)
  | .unaryOp op operand rt =>
      let base : List (String × Json) :=
        [("kind", .str "unary_op"), ("op", .str op), ("operand", .str operand)]
      mkObj (match rt with
        | some t => base ++ [("result_type", .str t)]
        | none   => base)
  | .call func args =>
      mkObj [("kind", .str "call"), ("func", .str func), ("args", refList args)]
  | .methodCall obj m args =>
      mkObj [("kind", .str "method_call"), ("object", .str obj),
             ("method", .str m), ("args", refList args)]
  | .ifVal cond t e results =>
      -- Emit `results` only when non-empty, so single-result `if`s
      -- round-trip to exactly the JSON they came from.
      mkObj ([("kind", .str "if"), ("cond", .str cond),
              ("then", .arr (t.map toJsonANFBinding).toArray),
              ("else", .arr (e.map toJsonANFBinding).toArray)]
             ++ (if results.isEmpty then []
                 else [("results", .arr ((results.map Json.str)).toArray)]))
  | .loop count body iter start step =>
      mkObj ([("kind", .str "loop"), ("count", .num ⟨count, 0⟩),
              ("body", .arr (body.map toJsonANFBinding).toArray),
              ("iterVar", .str iter)]
             ++ (if start == 0 then [] else [("start", .num ⟨start, 0⟩)])
             ++ (if step == 1 then [] else [("step", .num ⟨step, 0⟩)]))
  | .assert value => mkObj [("kind", .str "assert"), ("value", .str value)]
  | .updateProp name value =>
      mkObj [("kind", .str "update_prop"), ("name", .str name), ("value", .str value)]
  | .getStateScript => mkObj [("kind", .str "get_state_script")]
  | .checkPreimage preimage sighashFlag bindingVariant =>
      mkObj ([("kind", .str "check_preimage"), ("preimage", .str preimage)]
             ++ (match sighashFlag with
                 | some f => [("sighashFlag", .num ⟨f, 0⟩)]
                 | none   => [])
             -- TS sets the field only for `'all'` (stateful-scaffold.ts).
             ++ (match bindingVariant with
                 | .all  => [("bindingVariant", .str "all")]
                 | .lowS => []))
  | .deserializeState preimage =>
      mkObj [("kind", .str "deserialize_state"), ("preimage", .str preimage)]
  | .addOutput sats sv preimage =>
      mkObj [("kind", .str "add_output"), ("satoshis", .str sats),
             ("stateValues", refList sv), ("preimage", .str preimage)]
  | .addRawOutput sats sb =>
      mkObj [("kind", .str "add_raw_output"), ("satoshis", .str sats), ("scriptBytes", .str sb)]
  | .addDataOutput sats sb =>
      mkObj [("kind", .str "add_data_output"), ("satoshis", .str sats), ("scriptBytes", .str sb)]
  | .arrayLiteral elems =>
      mkObj [("kind", .str "array_literal"), ("elements", refList elems)]
  | .rawScript bytes inArity outArity =>
      mkObj [("kind", .str "raw_script"),
             ("bytes", .str (toHex bytes)),
             ("in_arity", .num ⟨inArity, 0⟩),
             ("out_arity", .num ⟨outArity, 0⟩)]

private def toJsonANFBinding : ANFBinding → Json
  | .mk name value sourceLoc =>
      let base : List (String × Json) := [("name", .str name), ("value", toJsonANFValue value)]
      mkObj (match sourceLoc with
        | some sl => base ++ [("sourceLoc", ToJson.toJson sl)]
        | none    => base)

end

instance : ToJson ANFValue := ⟨toJsonANFValue⟩
instance : ToJson ANFBinding := ⟨toJsonANFBinding⟩

/-! ## ANFProperty -/

instance : FromJson ANFProperty where
  fromJson? j := do
    let name ← j.getObjValAs? String "name"
    let type ← j.getObjValAs? ANFType "type"
    let readonly ← j.getObjValAs? Bool "readonly"
    let initialValue ← match j.getObjVal? "initialValue" with
      | .ok iv =>
          match FromJson.fromJson? (α := ConstValue) iv with
          | .ok c    => .ok (some c)
          | .error e => .error e
      | .error _ => .ok none
    return { name, type, readonly, initialValue }

instance : ToJson ANFProperty where
  toJson p :=
    let base : List (String × Json) :=
      [("name", .str p.name), ("type", .str p.type.toString),
       ("readonly", .bool p.readonly)]
    mkObj (match p.initialValue with
      | some iv => base ++ [("initialValue", ToJson.toJson iv)]
      | none    => base)

/-! ## ANFMethod -/

instance : FromJson ANFMethod where
  fromJson? j := do
    let name ← j.getObjValAs? String "name"
    let paramsJ ← j.getObjVal? "params"
    let paramsArr ← paramsJ.getArr?
    let params ← paramsArr.toList.mapM (FromJson.fromJson? (α := ANFParam))
    let bodyJ ← j.getObjVal? "body"
    let bodyArr ← bodyJ.getArr?
    let body ← bodyArr.toList.mapM (FromJson.fromJson? (α := ANFBinding))
    let isPublic ← j.getObjValAs? Bool "isPublic"
    let sigHashType ←
      match j.getObjVal? "sigHashType" with
      | .ok (.num n) =>
          if n.exponent == 0 && n.mantissa >= 0 then pure (some n.mantissa.toNat)
          else .error "ANFMethod.sigHashType must be a non-negative integer"
      | .ok .null => pure none
      | .error _ => pure none
      | _ => .error "ANFMethod.sigHashType must be a non-negative integer"
    return { name, params, body, isPublic, sigHashType }

instance : ToJson ANFMethod where
  toJson m :=
    let base := [
      ("name", .str m.name),
      ("params", .arr (m.params.map ToJson.toJson).toArray),
      ("body", .arr (m.body.map ToJson.toJson).toArray),
      ("isPublic", .bool m.isPublic)
    ]
    mkObj (match m.sigHashType with
      | some sh => base ++ [("sigHashType", .num sh)]
      | none => base)

/-! ## ANFProgram -/

instance : FromJson ANFProgram where
  fromJson? j := do
    let contractName ← j.getObjValAs? String "contractName"
    let propsJ ← j.getObjVal? "properties"
    let propsArr ← propsJ.getArr?
    let properties ← propsArr.toList.mapM (FromJson.fromJson? (α := ANFProperty))
    let methodsJ ← j.getObjVal? "methods"
    let methodsArr ← methodsJ.getArr?
    let methods ← methodsArr.toList.mapM (FromJson.fromJson? (α := ANFMethod))
    return { contractName, properties, methods }

instance : ToJson ANFProgram where
  toJson p := mkObj [
    ("contractName", .str p.contractName),
    ("properties", .arr (p.properties.map ToJson.toJson).toArray),
    ("methods", .arr (p.methods.map ToJson.toJson).toArray)
  ]

/-! ## Top-level helpers -/

/--
Parse an ANF program from a JSON source string. Returns
`Except String ANFProgram` so that load failures are explicit.
-/
def ANFProgram.fromString (src : String) : Except String ANFProgram := do
  let j ← Lean.Json.parse src
  FromJson.fromJson? j

/-- Serialise an ANF program to compact JSON (not yet RFC 8785 canonical). -/
def ANFProgram.toJsonString (p : ANFProgram) : String :=
  (ToJson.toJson p).compress

end RunarVerification.ANF
