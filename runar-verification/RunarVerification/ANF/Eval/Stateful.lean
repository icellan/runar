import RunarVerification.ANF.Eval
import RunarVerification.Stack.Eval.Defs

/-!
# Stateful ANF Evaluator (`ANF.Eval.Stateful`)

Additive, consensus-faithful ANF semantics for `StatefulSmartContract`
constructs:

- All 13 BIP-143 preimage field extractors (`extractVersion`,
  `extractHashPrevouts`, `extractHashSequence`, `extractOutpoint`,
  `extractOutputHash`, `extractHashOutputs`, `extractOutputs`,
  `extractLocktime`, `extractNLocktime`, `extractSigHashType`,
  `extractSequence`, `extractAmount`, `extractScriptCode`), matching
  `Stack.Lower.extractorBody` on bounds and unsigned/signed decoding.
- `check_preimage` with R-010 `_codePart` authentication against `scriptCode`.
- `deserialize_state` (fixed-width state decoding from the preimage tail).
- `update_prop` and `get_state_script` (with N-045 fixed-width byte length
  enforcement and `OP_NUM2BIN` width serialization).
- `computeStateOutput`, `buildChangeOutput`, `add_output`, `add_raw_output`,
  and `add_data_output` returning exact serialized Bitcoin output bytes.

Kept in its own additive module so the ~60 legacy proof modules depending on
`ANF.Eval.Defs` (`evalBindings`, `evalBindingsP`) and the executable compiler
fingerprint (`mfExecutableModelFiles`) remain completely untouched.

Zero axioms, zero `sorry`, zero `partial def`.
-/

namespace RunarVerification.ANF.Eval

open RunarVerification.ANF
open RunarVerification.Stack (encodeMinimalLE decodeMinimalLE num2binEncode?)

/-! ## Property Width & Representation Helpers (Mirroring `Stack.Lower`) -/

/-- Fixed serialized byte width for a stateful property type (`0` for
variable-length `ByteString` or non-state types). Mirrors `Stack.Lower.propTypeFixedSize`. -/
def statePropFixedSize : ANFType → Nat
  | .bigint          => 8
  | .rabinSig        => 8
  | .rabinPubKey     => 8
  | .bool            => 1
  | .pubKey          => 33
  | .addr            => 20
  | .ripemd160       => 20
  | .sha256          => 32
  | .point           => 64
  | .p256Point       => 64
  | .p384Point       => 96
  | _                => 0

/-- True iff the property's stored representation is a script number
(`OP_NUM2BIN` on serialize, `OP_BIN2NUM` on deserialize). Mirrors `Stack.Lower.propTypeIsNumeric`. -/
def statePropIsNumeric : ANFType → Bool
  | .bigint      => true
  | .bool        => true
  | .rabinSig    => true
  | .rabinPubKey => true
  | _            => false

/-- True iff the property requires an N-045 fixed-width byte length check on
serialization (`OP_SIZE <w> OP_NUMEQUALVERIFY`). -/
def statePropNeedsWidthCheck : ANFType → Bool
  | .pubKey | .addr | .ripemd160 | .sha256 | .point | .p256Point | .p384Point => true
  | _ => false

/-- Optional fixed byte size of one mutable state field (`none` for varlen).
Mirrors `Stack.Lower.fixedStateFieldSize?`. -/
def stateFieldSize? : ANFType → Option Nat
  | .bigint | .rabinSig | .rabinPubKey => some 8
  | .bool => some 1
  | .pubKey => some 33
  | .addr | .ripemd160 => some 20
  | .sha256 => some 32
  | .point | .p256Point => some 64
  | .p384Point => some 96
  | _ => none

/-- Total fixed byte length of all mutable properties, or `none` if any mutable
property is variable-length. Mirrors `Stack.Lower.fixedStateSectionLength?`. -/
def fixedStateSectionLenGo : List ANFProperty → Option Nat
  | [] => some 0
  | p :: rest =>
      match stateFieldSize? p.type, fixedStateSectionLenGo rest with
      | some n, some acc => some (n + acc)
      | _, _ => none

def fixedStateSectionLen? (props : List ANFProperty) : Option Nat :=
  fixedStateSectionLenGo (props.filter (fun p => !p.readonly))

/-- Coerce a `Value` to its script-number integer (mirroring `Stack.Eval.asNum?`). -/
def valueAsNum? : Value → Option Int
  | .vBigint i => some i
  | .vBool true => some 1
  | .vBool false => some 0
  | .vBytes b => some (decodeMinimalLE b)
  | _ => none

/-- Coerce a `Value` to its byte representation (mirroring `Stack.Eval.asBytesNum?`). -/
def valueAsBytesNum? : Value → Option ByteArray
  | .vBytes b => some b
  | .vOpaque b => some b
  | .vBigint i => some (encodeMinimalLE i)
  | .vBool b => some (if b then ByteArray.mk #[0x01] else ByteArray.empty)
  | _ => none

/-! ## CompactSize VarInt & PushData Encoding/Decoding (Exact Stack Semantics) -/

/-- Exact Bitcoin CompactSize encoding matching `Stack.Lower.varintEncodingOps`. -/
def encodeVarIntChecked (n : Nat) : EvalResult ByteArray :=
  if n < 253 then
    match num2binEncode? (Int.ofNat n) 2 with
    | some bs => .ok (bs.extract 0 1)
    | none => .error (.typeError "OP_NUM2BIN: overflow")
  else if n < 0x10000 then
    match num2binEncode? (Int.ofNat n) 3 with
    | some bs => .ok (ByteArray.mk #[0xfd] ++ bs.extract 0 2)
    | none => .error (.typeError "OP_NUM2BIN: overflow")
  else if n < 0x100000000 then
    match num2binEncode? (Int.ofNat n) 5 with
    | some bs => .ok (ByteArray.mk #[0xfe] ++ bs.extract 0 4)
    | none => .error (.typeError "OP_NUM2BIN: overflow")
  else
    match num2binEncode? (Int.ofNat n) 9 with
    | some bs => .ok (ByteArray.mk #[0xff] ++ bs.extract 0 8)
    | none => .error (.typeError "OP_NUM2BIN: overflow")

/-- Exact Bitcoin CompactSize prefix strip matching `Stack.Lower.varintStripOps`. -/
def stripVarIntChecked (bs : ByteArray) : EvalResult ByteArray :=
  if bs.size < 1 then
    .error (.unsupported "OP_SPLIT out of bounds")
  else
    let fb := decodeMinimalLE (bs.extract 0 1 ++ ByteArray.mk #[0x00])
    let rest := bs.extract 1 bs.size
    if fb < 253 then
      .ok rest
    else if fb == 254 then
      if rest.size < 4 then .error (.unsupported "OP_SPLIT out of bounds")
      else .ok (rest.extract 4 rest.size)
    else if fb == 255 then
      if rest.size < 8 then .error (.unsupported "OP_SPLIT out of bounds")
      else .ok (rest.extract 8 rest.size)
    else
      if rest.size < 2 then .error (.unsupported "OP_SPLIT out of bounds")
      else .ok (rest.extract 2 rest.size)

/-- Exact Bitcoin push-data prefix encoding matching `Stack.Lower.pushDataEncodeOps`. -/
def encodePushDataChecked (bs : ByteArray) : EvalResult ByteArray :=
  let n := bs.size
  if n < 76 then
    match num2binEncode? (Int.ofNat n) 2 with
    | some hdr => .ok (hdr.extract 0 1 ++ bs)
    | none => .error (.typeError "OP_NUM2BIN: overflow")
  else if n < 256 then
    match num2binEncode? (Int.ofNat n) 2 with
    | some hdr => .ok (ByteArray.mk #[0x4c] ++ hdr.extract 0 1 ++ bs)
    | none => .error (.typeError "OP_NUM2BIN: overflow")
  else if n < 65536 then
    match num2binEncode? (Int.ofNat n) 4 with
    | some hdr => .ok (ByteArray.mk #[0x4d] ++ hdr.extract 0 2 ++ bs)
    | none => .error (.typeError "OP_NUM2BIN: overflow")
  else
    match num2binEncode? (Int.ofNat n) 5 with
    | some hdr => .ok (ByteArray.mk #[0x4e] ++ hdr.extract 0 4 ++ bs)
    | none => .error (.typeError "OP_NUM2BIN: overflow")

/-! ## BIP-143 Preimage Field Extractors (Exact `Stack.Lower.extractorBody` Semantics) -/

/-- Unsigned script-number decoding of a byte slice (appends `0x00` sign byte
before `decodeMinimalLE`, matching `emitUnsignedBin2Num`). -/
def unsignedSliceInt (bs : ByteArray) : Int :=
  decodeMinimalLE (bs ++ ByteArray.mk #[0x00])

/-- Evaluate any of the 13 BIP-143 preimage field extractors with exact bounds
matching `Stack.Lower.extractorBody`. Returns `.ok none` if `func` is not a
recognized extractor. -/
def evalExtractor? (func : String) (args : List Value) : EvalResult (Option Value) :=
  match args with
  | [v] =>
      match valueAsBytesNum? v with
      | none => .ok none
      | some pre =>
          match func with
          | "extractVersion" =>
              if pre.size < 4 then .error (.unsupported "OP_SPLIT out of bounds")
              else .ok (some (.vBigint (unsignedSliceInt (pre.extract 0 4))))
          | "extractHashPrevouts" =>
              if pre.size < 36 then .error (.unsupported "OP_SPLIT out of bounds")
              else .ok (some (.vBytes (pre.extract 4 36)))
          | "extractHashSequence" =>
              if pre.size < 68 then .error (.unsupported "OP_SPLIT out of bounds")
              else .ok (some (.vBytes (pre.extract 36 68)))
          | "extractOutpoint" =>
              if pre.size < 104 then .error (.unsupported "OP_SPLIT out of bounds")
              else .ok (some (.vBytes (pre.extract 68 104)))
          | "extractOutputHash" | "extractHashOutputs" | "extractOutputs" =>
              if pre.size < 40 then .error (.unsupported "OP_SPLIT out of bounds")
              else .ok (some (.vBytes (pre.extract (pre.size - 40) (pre.size - 8))))
          | "extractLocktime" | "extractNLocktime" =>
              if pre.size < 8 then .error (.unsupported "OP_SPLIT out of bounds")
              else .ok (some (.vBigint (unsignedSliceInt (pre.extract (pre.size - 8) (pre.size - 4)))))
          | "extractSigHashType" =>
              if pre.size < 4 then .error (.unsupported "OP_SPLIT out of bounds")
              else .ok (some (.vBigint (unsignedSliceInt (pre.extract (pre.size - 4) pre.size))))
          | "extractSequence" =>
              if pre.size < 44 then .error (.unsupported "OP_SPLIT out of bounds")
              else .ok (some (.vBigint (unsignedSliceInt (pre.extract (pre.size - 44) (pre.size - 40)))))
          | "extractAmount" =>
              if pre.size < 52 then .error (.unsupported "OP_SPLIT out of bounds")
              else .ok (some (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)))))
          | "extractScriptCode" =>
              if pre.size < 156 then .error (.unsupported "OP_SPLIT out of bounds")
              else .ok (some (.vBytes (pre.extract 104 (pre.size - 52))))
          | _ => .ok none
  | _ => .ok none

/-! ## R-010 `_codePart` Authentication, State Serialization & Output Builders -/

/-- Exact R-010 `_codePart` authentication check matching
`Stack.Lower.emitCodePartAuthentication`. -/
def authCodePartChecked (props : List ANFProperty) (pre codePart : ByteArray) :
    EvalResult Unit := do
  if pre.size < 156 then
    .error (.unsupported "OP_SPLIT out of bounds")
  let scWithVarint := pre.extract 104 (pre.size - 52)
  let sc ← stripVarIntChecked scWithVarint
  let hasState := !(props.filter (fun p => !p.readonly)).isEmpty
  let fixedLen? := fixedStateSectionLen? props
  -- `codePart.size - 2` must be non-negative (OP_SPLIT takes non-negative nat)
  if codePart.size < 2 then
    .error (.typeError "OP_SPLIT expects bytes and non-negative int")
  let cut := codePart.size - 2
  if sc.size < cut then
    .error (.unsupported "OP_SPLIT out of bounds")
  let scPrefix := sc.extract 0 cut
  let scRest := sc.extract cut sc.size
  match hasState, fixedLen? with
  | true, some n =>
      if scRest.size ≠ 1 + n then .error .assertFailed
      else if scRest.size < 1 then .error (.unsupported "OP_SPLIT out of bounds")
      else if (scRest.extract 0 1).toList ≠ [0x6a] then .error .assertFailed
      else if (ByteArray.mk #[0x61, 0xab] ++ scPrefix).toList ≠ codePart.toList then
        .error .assertFailed
      else .ok ()
  | true, none =>
      if scRest.size < 1 then .error (.unsupported "OP_SPLIT out of bounds")
      else if (scRest.extract 0 1).toList ≠ [0x6a] then .error .assertFailed
      else if (ByteArray.mk #[0x61, 0xab] ++ scPrefix).toList ≠ codePart.toList then
        .error .assertFailed
      else .ok ()
  | false, _ =>
      if scRest.size ≠ 0 then .error .assertFailed
      else if (ByteArray.mk #[0x61, 0xab] ++ scPrefix).toList ≠ codePart.toList then
        .error .assertFailed
      else .ok ()

/-- Split fixed-width serialized state bytes left-to-right into `(propName, Value)`
pairs, matching `Stack.Lower.splitFixedStateFieldsOps`. -/
def splitFixedStateFields : List ANFProperty → ByteArray → EvalResult (List (String × Value))
  | [], _ => .ok []
  | [p], bs =>
      let val : Value :=
        if statePropIsNumeric p.type then .vBigint (decodeMinimalLE bs)
        else .vBytes bs
      .ok [(p.name, val)]
  | p :: ps, bs =>
      let sz := statePropFixedSize p.type
      if bs.size < sz then
        .error (.unsupported "OP_SPLIT out of bounds")
      else
        let fld := bs.extract 0 sz
        let rest := bs.extract sz bs.size
        let val : Value :=
          if statePropIsNumeric p.type then .vBigint (decodeMinimalLE fld)
          else .vBytes fld
        match splitFixedStateFields ps rest with
        | .error e => .error e
        | .ok more => .ok ((p.name, val) :: more)

/-- Decode all fixed-width mutable properties from `preimage`, matching
`Stack.Lower.lowerDeserializeStateOpsLive` (fixed-width branch). -/
def deserializeFixedStateChecked (props : List ANFProperty) (pre : ByteArray) :
    EvalResult (List (String × Value)) :=
  let stateProps := props.filter (fun p => !p.readonly)
  match stateProps with
  | [] => .ok []
  | _ =>
      if pre.size < 156 then
        .error (.unsupported "OP_SPLIT out of bounds")
      else
        let sc := pre.extract 104 (pre.size - 52)
        let stateLen := stateProps.foldl (fun acc p => acc + statePropFixedSize p.type) 0
        if sc.size < stateLen then
          .error (.unsupported "OP_SPLIT out of bounds")
        else
          let stateBytes := sc.extract (sc.size - stateLen) sc.size
          splitFixedStateFields stateProps stateBytes

/-- Exact Bitcoin push-data prefix decoding matching `Stack.Lower.pushDataDecodeOps`.
Returns `(data, rest)` on success. -/
def decodePushDataChecked (bs : ByteArray) : EvalResult (ByteArray × ByteArray) :=
  if bs.size < 1 then
    .error (.unsupported "OP_SPLIT out of bounds")
  else
    let hb := decodeMinimalLE (bs.extract 0 1 ++ ByteArray.mk #[0x00])
    let rest := bs.extract 1 bs.size
    if hb < 76 then
      let len := hb.toNat
      if rest.size < len then .error (.unsupported "OP_SPLIT out of bounds")
      else .ok (rest.extract 0 len, rest.extract len rest.size)
    else
      let width? : Option Nat :=
        if hb == 76 then some 1
        else if hb == 77 then some 2
        else if hb == 78 then some 4
        else none
      match width? with
      | none => .error .assertFailed
      | some w =>
          if rest.size < w then .error (.unsupported "OP_SPLIT out of bounds")
          else
            let lenBytes := rest.extract 0 w
            let afterLen := rest.extract w rest.size
            let len := (decodeMinimalLE (lenBytes ++ ByteArray.mk #[0x00])).toNat
            if afterLen.size < len then .error (.unsupported "OP_SPLIT out of bounds")
            else .ok (afterLen.extract 0 len, afterLen.extract len afterLen.size)

/-- Split variable-length serialized state bytes left-to-right into `(propName, Value)`
pairs, matching `Stack.Lower.deserializeVarFields` (including N-044 exact-consumption
check on the final property). -/
def splitVarStateFields : List ANFProperty → ByteArray → EvalResult (List (String × Value))
  | [], _ => .ok []
  | [p], bs =>
      if p.type = .byteString then
        match decodePushDataChecked bs with
        | .error e => .error e
        | .ok (data, rem) =>
            if rem.toList ≠ [] then .error .assertFailed
            else .ok [(p.name, .vBytes data)]
      else
        let sz := statePropFixedSize p.type
        if bs.size < sz then .error (.unsupported "OP_SPLIT out of bounds")
        else
          let fld := bs.extract 0 sz
          let rem := bs.extract sz bs.size
          if rem.toList ≠ [] then .error .assertFailed
          else
            let val : Value :=
              if statePropIsNumeric p.type then .vBigint (decodeMinimalLE fld)
              else .vBytes fld
            .ok [(p.name, val)]
  | p :: p2 :: ps, bs =>
      if p.type = .byteString then
        match decodePushDataChecked bs with
        | .error e => .error e
        | .ok (data, rem) =>
            match splitVarStateFields (p2 :: ps) rem with
            | .error e => .error e
            | .ok more => .ok ((p.name, .vBytes data) :: more)
      else
        let sz := statePropFixedSize p.type
        if bs.size < sz then .error (.unsupported "OP_SPLIT out of bounds")
        else
          let fld := bs.extract 0 sz
          let rem := bs.extract sz bs.size
          let val : Value :=
            if statePropIsNumeric p.type then .vBigint (decodeMinimalLE fld)
            else .vBytes fld
          match splitVarStateFields (p2 :: ps) rem with
          | .error e => .error e
          | .ok more => .ok ((p.name, val) :: more)

/-- Decode all mutable properties from `preimage` when at least one mutable property is
variable-length `ByteString`, matching `Stack.Lower.lowerDeserializeStateOpsLive`
(variable-length branch, under `Stack.Eval`'s `.pushCodesepIndex = 0` semantics). -/
def deserializeVarStateChecked (props : List ANFProperty) (usesCodePart : Bool)
    (codePart pre : ByteArray) : EvalResult (List (String × Value)) :=
  let stateProps := props.filter (fun p => !p.readonly)
  match stateProps with
  | [] => .ok []
  | _ =>
      if pre.size < 156 then
        .error (.unsupported "OP_SPLIT out of bounds")
      else if !usesCodePart then
        .ok []
      else
        let scWithVarint := pre.extract 104 (pre.size - 52)
        match stripVarIntChecked scWithVarint with
        | .error e => .error e
        | .ok sc =>
            if sc.size < codePart.size then
              .error (.unsupported "OP_SPLIT out of bounds")
            else
              splitVarStateFields stateProps (sc.extract codePart.size sc.size)

/-- Unified `deserialize_state` semantics selecting fixed-width or variable-length
decoding based on whether all mutable properties have fixed width. -/
def deserializeStateChecked (props : List ANFProperty) (usesCodePart : Bool)
    (codePart pre : ByteArray) : EvalResult (List (String × Value)) :=
  let stateProps := props.filter (fun p => !p.readonly)
  if stateProps.all (fun p => p.type ≠ .byteString) then
    deserializeFixedStateChecked props pre
  else
    deserializeVarStateChecked props usesCodePart codePart pre

/-- Serialize a single mutable state field value, matching `getStateScriptPropLive`
and `addOutputStateValuesLive` (including N-045 fixed-width byte length check). -/
def serializeStateFieldChecked (p : ANFProperty) (v : Value) : EvalResult ByteArray := do
  if statePropNeedsWidthCheck p.type then
    match valueAsBytesNum? v with
    | none => .error (.typeError "OP_SIZE expects bytes")
    | some bs =>
        if bs.size ≠ statePropFixedSize p.type then
          .error .assertFailed
        else
          .ok bs
  else if statePropIsNumeric p.type then
    match valueAsNum? v with
    | none => .error (.typeError "OP_NUM2BIN expects numeric")
    | some i =>
        match num2binEncode? i (statePropFixedSize p.type) with
        | some bs => .ok bs
        | none => .error (.typeError "OP_NUM2BIN: overflow")
  else if p.type = .byteString then
    match valueAsBytesNum? v with
    | none => .error (.typeError "pushDataEncode expects bytes")
    | some bs => encodePushDataChecked bs
  else
    match valueAsBytesNum? v with
    | none => .error (.typeError "state field expects bytes")
    | some bs => .ok bs

/-- Serialize all mutable properties from `s.props` (with fallback to `initialValue`
or `0` when absent), matching `Stack.Lower.lowerGetStateScriptOpsLive`. -/
def serializeStatePropsChecked (props : List ANFProperty) (s : State) : EvalResult ByteArray :=
  let stateProps := props.filter (fun p => !p.readonly)
  let rec go (acc : ByteArray) : List ANFProperty → EvalResult ByteArray
    | [] => .ok acc
    | p :: ps => do
        let v : Value :=
          match s.lookupProp p.name with
          | some pv => pv
          | none =>
              match p.initialValue with
              | some (.int i)   => .vBigint i
              | some (.bool b)  => .vBool b
              | some (.bytes b) => .vBytes b
              | _               => .vBigint 0
        let enc ← serializeStateFieldChecked p v
        go (acc ++ enc) ps
  go ByteArray.empty stateProps

/-- Serialize explicit `(values, stateProps)` pairs for `add_output`. -/
def serializeAddOutputValsChecked :
    List Value → List ANFProperty → ByteArray → EvalResult ByteArray
  | [], _, acc => .ok acc
  | _, [], acc => .ok acc
  | v :: vs, p :: ps, acc => do
      let enc ← serializeStateFieldChecked p v
      serializeAddOutputValsChecked vs ps (acc ++ enc)

/-- Exact `buildChangeOutput(pkh, amount)` matching `Stack.Lower.lowerBuildChangeOutputOps`. -/
def buildChangeOutputChecked (pkh : ByteArray) (amount : Int) : EvalResult ByteArray :=
  match num2binEncode? amount 8 with
  | none => .error (.typeError "OP_NUM2BIN: overflow")
  | some amt8 =>
      .ok (amt8 ++ ByteArray.mk #[0x19, 0x76, 0xa9, 0x14] ++ pkh ++ ByteArray.mk #[0x88, 0xac])

/-- Exact `computeStateOutput(codePart, stateBytes, newAmount, hasState)` matching
`Stack.Lower.lowerComputeStateOutputOps` (including F-0052: append `0x6a`
`OP_RETURN` only when `hasState = true`). -/
def computeStateOutputChecked (codePart stateBytes : ByteArray) (newAmount : Int)
    (hasState : Bool := true) :
    EvalResult ByteArray := do
  let amt8 ← match num2binEncode? newAmount 8 with
    | some b => .ok b
    | none => .error (.typeError "OP_NUM2BIN: overflow")
  let script :=
    if hasState then codePart ++ ByteArray.mk #[0x6a] ++ stateBytes
    else codePart ++ stateBytes
  let vi ← encodeVarIntChecked script.size
  .ok (amt8 ++ vi ++ script)

/-- Exact `computeStateOutputHash(preimage, stateBytes)` output hash matching
`Stack.Lower.lowerComputeStateOutputHashOps` (Wave 84 / F-0052). Extracts the
8-byte LE satoshis from the preimage (`size - 52 .. size - 44`), builds the
continuation output (omitting `0x6a` when `hasState = false`), and returns
`hash256` of the serialized output. -/
def computeStateOutputHashChecked (codePart preBytes stateBytes : ByteArray)
    (hasState : Bool := true) : EvalResult ByteArray := do
  if preBytes.size < 52 then
    .error (.unsupported "OP_SPLIT out of bounds")
  else
    let amt8 := preBytes.extract (preBytes.size - 52) (preBytes.size - 44)
    let script :=
      if hasState then codePart ++ ByteArray.mk #[0x6a] ++ stateBytes
      else codePart ++ stateBytes
    let vi ← encodeVarIntChecked script.size
    .ok (Crypto.hash256 (amt8 ++ vi ++ script))

/-- Stateful unary operator semantics (Wave 84 / F-0048): extends `evalUnaryOp`
so logical negation `!` also accepts `.vBigint` values decoded via `OP_BIN2NUM`
from 1-byte mutable `boolean` state fields (matching Bitcoin Script `OP_NOT`
via `asBool?`: `0 ↦ true`, non-zero ↦ `false`). -/
def evalUnaryOpStateful (op : String) (operand : Value) (resultType : Option String) :
    EvalResult Value :=
  match op, operand with
  | "!", .vBigint i => .ok (.vBool (decide (i == 0)))
  | _, _ => evalUnaryOp op operand resultType

theorem evalUnaryOpStateful_of_evalUnaryOp {op : String} {ov v : Value} {rt : Option String}
    (h : evalUnaryOp op ov rt = .ok v) : evalUnaryOpStateful op ov rt = .ok v := by
  unfold evalUnaryOpStateful
  split
  · simp [evalUnaryOp] at h
  · exact h

theorem evalUnaryOpStateful_not_vOpaque (op : String) (a : Value) (rt : Option String) {v : Value}
    (h : evalUnaryOpStateful op a rt = .ok v) : ∀ b, v ≠ .vOpaque b := by
  unfold evalUnaryOpStateful at h
  split at h
  · injection h with h; subst h; intro b hb; cases hb
  · exact evalUnaryOp_not_vOpaque op a rt h

/-- Exact `add_raw_output` / `add_data_output` output serialization matching
`Stack.Lower.lowerAddRawOutputOpsLive`. -/
def buildRawOutputChecked (satoshis : Int) (scriptBytes : ByteArray) :
    EvalResult ByteArray := do
  let vi ← encodeVarIntChecked scriptBytes.size
  let amt8 ← match num2binEncode? satoshis 8 with
    | some b => .ok b
    | none => .error (.typeError "OP_NUM2BIN: overflow")
  .ok (amt8 ++ vi ++ scriptBytes)

/-! ## Bounded Math Builtins (`pow`, `sqrt`, `gcd`, `log2`)

Consensus-faithful specifications matching both `Stack.Lower` (`05-stack-lower.ts`)
and the official Runar TypeScript ANF interpreter (`interpreter.ts:1267-1345`). -/

/-- Exact `pow(base, exp)` on `[0, 32]`; errors outside `[0, 32]` (R-169). -/
def powStateful (base exp : Int) : EvalResult (Option Value) :=
  if exp < 0 || exp > 32 then .error (.typeError "pow: exponent out of domain [0, 32]")
  else .ok (some (.vBigint (base ^ exp.toNat)))

/-- Min-clamped Newton-Raphson loop for `sqrt`, matching `lowerSqrt` (`05-stack-lower.ts`). -/
def sqrtNewtonLoop (n : Int) : Nat → Int → Int
  | 0, g => g
  | k + 1, g => sqrtNewtonLoop n k (min g ((n / g + g) / 2))

/-- Exact `sqrt(n)` on `0 ≤ n` with minimal encoding `< 63` bytes (`n < 2^495`, R-169). -/
def sqrtStateful (n : Int) : EvalResult (Option Value) :=
  if n < 0 || (encodeMinimalLE n).size ≥ 63 then
    .error (.typeError "sqrt: input out of domain")
  else if n == 0 then
    .ok (some (.vBigint 0))
  else
    .ok (some (.vBigint (sqrtNewtonLoop n 256 n)))

/-- 256-step unrolled Euclidean loop for `gcd`, returning final `(x, y)` (N-029 / F-0049). -/
def gcdEuclidLoop : Nat → Int → Int → Int × Int
  | 0, x, y => (x, y)
  | k + 1, x, y =>
      if y ≠ 0 then gcdEuclidLoop k y (x % y)
      else gcdEuclidLoop k x y

/-- Bounded 256-step `gcd(|a|, |b|)` matching `lowerGcd` and `interpreter.ts` (N-029 / F-0049):
aborts when the 256-step Euclidean loop does not converge (`y ≠ 0`). -/
def gcdStateful (a b : Int) : EvalResult (Option Value) :=
  let (x, y) := gcdEuclidLoop 256 (Int.ofNat a.natAbs) (Int.ofNat b.natAbs)
  if y = 0 then .ok (some (.vBigint x))
  else .error .assertFailed

/-- Exact `⌊log2(n)⌋` for `n > 0`; errors for `n ≤ 0` (N-103). -/
def log2Stateful (n : Int) : EvalResult (Option Value) :=
  if n ≤ 0 then .error (.typeError "log2: non-positive input")
  else .ok (some (.vBigint (Int.ofNat (Nat.log2 n.toNat))))

/-! ## Stateful Program-Aware Evaluator (`evalValuePS` / `evalBindingsPS`) -/

/-- Builtins handled directly by `callBuiltinStateful?` before falling through to
`ANF.Eval.callBuiltin?`. -/
def isStatefulBuiltinOverride (func : String) : Bool :=
  func.startsWith "extract" ||
  func == "computeStateOutput" || func == "computeStateOutputHash" || func == "buildChangeOutput" ||
  func == "len" || func == "pow" || func == "sqrt" || func == "gcd" || func == "log2"

/-- Stateful builtin call dispatch: handles BIP-143 preimage extractors,
`computeStateOutput` / `computeStateOutputHash` (with live `codePart`),
`buildChangeOutput` (with checked `num2binEncode?`), numeric-aware `len`
(N-384), and domain-checked math builtins (`pow`, `sqrt`, `gcd`, `log2`),
falling through to `ANF.Eval.callBuiltin?`. -/
def callBuiltinStateful? (codePart : ByteArray) (func : String) (args : List Value)
    (txCtx : ByteArray := ByteArray.empty) (hasState : Bool := true) :
    EvalResult (Option Value) :=
  if func.startsWith "extract" then
    evalExtractor? func args
  else
    match func with
    | "computeStateOutput" =>
        match args with
        | [_preV, stateV, amtV] =>
            match valueAsBytesNum? stateV, valueAsNum? amtV with
            | some stateBytes, some amt => do
                let out ← computeStateOutputChecked codePart stateBytes amt hasState
                .ok (some (.vBytes out))
            | _, _ => .ok none
        | _ => .ok none
    | "computeStateOutputHash" =>
        match args with
        | [preV, stateV] =>
            match valueAsBytesNum? preV, valueAsBytesNum? stateV with
            | some preBytes, some stateBytes => do
                let out ← computeStateOutputHashChecked codePart preBytes stateBytes hasState
                .ok (some (.vBytes out))
            | _, _ => .ok none
        | _ => .ok none
    | "buildChangeOutput" =>
        match args with
        | [pkhV, amtV] =>
            match valueAsBytesNum? pkhV, valueAsNum? amtV with
            | some pkh, some amt => do
                let out ← buildChangeOutputChecked pkh amt
                .ok (some (.vBytes out))
            | _, _ => .ok none
        | _ => .ok none
    | "len" =>
        match args with
        | [v] =>
            match valueAsBytesNum? v with
            | some bs => .ok (some (.vBigint (Int.ofNat bs.size)))
            | none => .ok none
        | _ => .ok none
    | "pow" =>
        match args with
        | [.vBigint base, .vBigint exp] => powStateful base exp
        | _ => .ok none
    | "sqrt" =>
        match args with
        | [.vBigint n] => sqrtStateful n
        | _ => .ok none
    | "gcd" =>
        match args with
        | [.vBigint a, .vBigint b] => gcdStateful a b
        | _ => .ok none
    | "log2" =>
        match args with
        | [.vBigint n] => log2Stateful n
        | _ => .ok none
    | _ => callBuiltin? func args txCtx

theorem callBuiltinStateful?_of_not_override {cp : ByteArray} {func : String} {args : List Value}
    {txCtx : ByteArray} {hasState : Bool}
    (h : isStatefulBuiltinOverride func = false) :
    callBuiltinStateful? cp func args txCtx hasState = callBuiltin? func args txCtx := by
  unfold isStatefulBuiltinOverride at h
  simp only [Bool.or_eq_false_iff, beq_eq_false_iff_ne] at h
  obtain ⟨⟨⟨⟨⟨⟨⟨⟨hExt, h1⟩, h1b⟩, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩ := h
  unfold callBuiltinStateful?
  rw [hExt]; simp only [Bool.false_eq_true, ↓reduceIte]

mutual

/-- Single-level stateful evaluator (disallowing nested `.methodCall`), used by
`evalMethodCallPS` to evaluate inlined private helper bodies with full stateful
semantics (`extract*`, `update_prop`, `add_output`, etc.) without altering
`evalBindingsPS`'s termination metric. -/
def evalValuePSNoCall (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (s : State) : ANFValue → EvalResult (Value × State)
  | .loadParam name =>
      match s.lookupParam name with
      | some v => .ok (v, s)
      | none   => .error (.unboundName name)
  | .loadProp name =>
      match s.lookupProp name with
      | some v => .ok (v, s)
      | none   => .error (.unboundProperty name)
  | .loadConst (.int i)      => .ok (.vBigint i, s)
  | .loadConst (.bool b)     => .ok (.vBool b, s)
  | .loadConst (.bytes b)    => .ok (.vBytes b, s)
  | .loadConst (.refAlias n) => do
      let v ← lookupRef s n
      return (v, s)
  | .loadConst .thisRef       => .ok (.vThis, s)
  | .binOp op l r rt => do
      let lv ← lookupRef s l
      let rv ← lookupRef s r
      let v ← evalBinOp op lv rv rt
      return (v, s)
  | .unaryOp op operand rt => do
      let ov ← lookupRef s operand
      let v ← evalUnaryOpStateful op ov rt
      return (v, s)
  | .call func args => do
      let argVals ← args.mapM (lookupRef s)
      match ← callBuiltinStateful? codePart func argVals s.txCtx (props.any (fun p => !p.readonly)) with
      | some v => return (v, s)
      | none   => .error (.unsupported s!"call {func}")
  | .methodCall _ method _ =>
      .error (.unsupported s!"nested method_call {method}")
  | .ifVal cond thn els _ => do
      let cv ← lookupRef s cond
      match cv with
      | .vBool true =>
          let s' ← evalBindingsPSNoCall props usesCodePart codePart s thn
          match thn.getLast? with
          | some b =>
              match s'.lookupBinding b.name with
              | some v => return (v, s')
              | none   => .ok (.vBool true, s')
          | none => .ok (.vBool true, s')
      | .vBool false =>
          let s' ← evalBindingsPSNoCall props usesCodePart codePart s els
          match els.getLast? with
          | some b =>
              match s'.lookupBinding b.name with
              | some v => return (v, s')
              | none   => .ok (.vBool false, s')
          | none => .ok (.vBool false, s')
      | _ => .error (.typeError "if condition must be bool")
  | .loop count body iterVar start step => do
      let s' ← runLoopPSNoCall props usesCodePart codePart iterVar body count s start step
      return (.vBool true, s')
  | .assert ref => do
      let v ← lookupRef s ref
      match v with
      | .vBool true  => return (.vBool true, s)
      | .vBool false => .error .assertFailed
      | _            => .error (.typeError "assert expects boolean")
  | .updateProp name ref => do
      let v ← lookupRef s ref
      return (v, s.setProp name v)
  | .getStateScript => do
      let stateBytes ← serializeStatePropsChecked props s
      .ok (.vBytes stateBytes, s)
  | .checkPreimage preimage _ _ => do
      let pv ← lookupRef s preimage
      match pv.asBytes? with
      | some bytes =>
          if !(Crypto.checkPreimageTx s.txCtx bytes) then
            .ok (.vBool false, s)
          else if usesCodePart then do
            authCodePartChecked props bytes codePart
            .ok (.vBool (Stack.Eval.castToBoolBytes bytes), s)
          else
            .ok (.vBool (Stack.Eval.castToBoolBytes bytes), s)
      | none => .error (.typeError "checkPreimage expects bytes")
  | .deserializeState preimage => do
      let pv ← lookupRef s preimage
      match pv.asBytes? with
      | some bytes =>
          let decoded ← deserializeStateChecked props usesCodePart codePart bytes
          let s' := decoded.foldl (fun st (nm, val) => st.setProp nm val) s
          .ok (.vOpaque ByteArray.empty, s')
      | none => .error (.typeError "deserializeState expects bytes")
  | .addOutput sats sv _pre => do
      let satV ← lookupRef s sats
      let svs ← sv.mapM (lookupRef s)
      match valueAsNum? satV with
      | none => .error (.typeError "addOutput satoshis expects int")
      | some satI =>
          let stateProps := props.filter (fun p => !p.readonly)
          let stateBytes ← serializeAddOutputValsChecked svs stateProps ByteArray.empty
          let outBytes ← computeStateOutputChecked codePart stateBytes satI (props.any (fun p => !p.readonly))
          let s' := { s with outputs := s.outputs ++ [.state satI svs] }
          .ok (.vBytes outBytes, s')
  | .addRawOutput sats sb => do
      let satV ← lookupRef s sats
      let scrV ← lookupRef s sb
      match valueAsNum? satV, valueAsBytesNum? scrV with
      | some satI, some scrBytes =>
          let outBytes ← buildRawOutputChecked satI scrBytes
          let s' := { s with outputs := s.outputs ++ [.rawScript satI scrBytes] }
          .ok (.vBytes outBytes, s')
      | _, _ => .error (.typeError "addRawOutput expects int and bytes")
  | .addDataOutput sats sb => do
      let satV ← lookupRef s sats
      let scrV ← lookupRef s sb
      match valueAsNum? satV, valueAsBytesNum? scrV with
      | some satI, some scrBytes =>
          let outBytes ← buildRawOutputChecked satI scrBytes
          let s' := { s with outputs := s.outputs ++ [.dataOnly satI scrBytes] }
          .ok (.vBytes outBytes, s')
      | _, _ => .error (.typeError "addDataOutput expects int and bytes")
  | .arrayLiteral elems =>
      evalValueP [] s (.arrayLiteral elems)
  | .rawScript bytes _inArity _outArity =>
      .ok (.vBytes bytes, s)

def evalBindingsPSNoCall (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (s : State) : List ANFBinding → EvalResult State
  | [] => .ok s
  | .mk name v _ :: rest => do
      let (val, s') ← evalValuePSNoCall props usesCodePart codePart s v
      evalBindingsPSNoCall props usesCodePart codePart (s'.addBinding name val) rest

def runLoopPSNoCall (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (iterVar : String) (body : List ANFBinding) :
    Nat → State → Int → Int → EvalResult State
  | 0, s, _, _ => .ok s
  | remaining + 1, s, cur, step => do
      let withIter : State := s.enterLoopIter iterVar cur
      let sNext ← evalBindingsPSNoCall props usesCodePart codePart withIter body
      let stripped : State := sNext.exitLoopIter iterVar
      runLoopPSNoCall props usesCodePart codePart iterVar body remaining stripped (cur + step) step

end

/-- Stateful private helper call evaluator: binds callee params from caller `args`,
exposes caller's `txPreimage` param as a virtual `"txPreimage"` property if not
already in `s.props` (matching `this.txPreimage` lowered as `load_prop "txPreimage"`),
runs `evalBindingsPSNoCall` on the callee body, and propagates updated `props` and
`outputs` back to the caller state. -/
def evalMethodCallPS (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List ANFMethod) (s : State)
    (_object : String) (method : String) (args : List String) :
    EvalResult (Value × State) := do
  match lookupMethod methods method with
  | none => .error (.unsupported s!"method_call: unresolved method {method}")
  | some m =>
      let paramNames := m.params.map (·.name)
      let boundParams ← bindCallArgs s args paramNames
      let addedPreProp : Bool := !(props.any (·.name == "txPreimage")) && (s.lookupParam "txPreimage").isSome
      let calleeProps : List (String × Value) :=
        if !(props.any (·.name == "txPreimage")) then
          match s.lookupParam "txPreimage" with
          | some preV => ("txPreimage", preV) :: s.props
          | none => s.props
        else s.props
      let calleeState : State :=
        { params := boundParams, props := calleeProps, outputs := s.outputs, txCtx := s.txCtx }
      let calleeOut ← evalBindingsPSNoCall props usesCodePart codePart calleeState m.body
      let outProps : List (String × Value) :=
        if addedPreProp then calleeOut.props.filter (·.fst != "txPreimage") else calleeOut.props
      let sRet : State := { s with props := outProps, outputs := calleeOut.outputs }
      match m.body.getLast? with
      | some b =>
          match calleeOut.lookupBinding b.name with
          | some v => return (v, sRet)
          | none   => .error (.unsupported s!"method_call: last binding {b.name} not found in callee {method}")
      | none => .error (.unsupported s!"method_call: empty callee body {method}")

mutual

/-- Stateful program-aware ANF value evaluator. Matches `evalValueP` on all
stateless constructs and provides consensus-faithful semantics for
`check_preimage` (+ R-010 `_codePart` authentication), `deserialize_state`,
`update_prop`, `get_state_script`, `add_output`, `add_raw_output`,
`add_data_output`, `computeStateOutput`, `buildChangeOutput`, stateful private
`method_call`s, bounded `loop`s, and all 13 BIP-143 preimage extractors. -/
def evalValuePS (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List ANFMethod) (s : State) : ANFValue → EvalResult (Value × State)
  | .loadParam name =>
      match s.lookupParam name with
      | some v => .ok (v, s)
      | none   => .error (.unboundName name)
  | .loadProp name =>
      match s.lookupProp name with
      | some v => .ok (v, s)
      | none   => .error (.unboundProperty name)
  | .loadConst (.int i)      => .ok (.vBigint i, s)
  | .loadConst (.bool b)     => .ok (.vBool b, s)
  | .loadConst (.bytes b)    => .ok (.vBytes b, s)
  | .loadConst (.refAlias n) => do
      let v ← lookupRef s n
      return (v, s)
  | .loadConst .thisRef       => .ok (.vThis, s)
  | .binOp op l r rt => do
      let lv ← lookupRef s l
      let rv ← lookupRef s r
      let v ← evalBinOp op lv rv rt
      return (v, s)
  | .unaryOp op operand rt => do
      let ov ← lookupRef s operand
      let v ← evalUnaryOpStateful op ov rt
      return (v, s)
  | .call func args => do
      let argVals ← args.mapM (lookupRef s)
      match ← callBuiltinStateful? codePart func argVals s.txCtx (props.any (fun p => !p.readonly)) with
      | some v => return (v, s)
      | none   => .error (.unsupported s!"call {func}")
  | .methodCall obj method args =>
      evalMethodCallPS props usesCodePart codePart methods s obj method args
  | .ifVal cond thn els _ => do
      let cv ← lookupRef s cond
      match cv with
      | .vBool true =>
          let s' ← evalBindingsPS props usesCodePart codePart methods s thn
          match thn.getLast? with
          | some b =>
              match s'.lookupBinding b.name with
              | some v => return (v, s')
              | none   => .ok (.vBool true, s')
          | none => .ok (.vBool true, s')
      | .vBool false =>
          let s' ← evalBindingsPS props usesCodePart codePart methods s els
          match els.getLast? with
          | some b =>
              match s'.lookupBinding b.name with
              | some v => return (v, s')
              | none   => .ok (.vBool false, s')
          | none => .ok (.vBool false, s')
      | _ => .error (.typeError "if condition must be bool")
  | .loop count body iterVar start step => do
      let s' ← runLoopPS props usesCodePart codePart methods iterVar body count s start step
      return (.vBool true, s')
  | .assert ref => do
      let v ← lookupRef s ref
      match v with
      | .vBool true  => return (.vBool true, s)
      | .vBool false => .error .assertFailed
      | _            => .error (.typeError "assert expects boolean")
  | .updateProp name ref => do
      let v ← lookupRef s ref
      return (v, s.setProp name v)
  | .getStateScript => do
      let stateBytes ← serializeStatePropsChecked props s
      .ok (.vBytes stateBytes, s)
  | .checkPreimage preimage _ _ => do
      let pv ← lookupRef s preimage
      match pv.asBytes? with
      | some bytes =>
          if !(Crypto.checkPreimageTx s.txCtx bytes) then
            .ok (.vBool false, s)
          else if usesCodePart then do
            authCodePartChecked props bytes codePart
            .ok (.vBool (Stack.Eval.castToBoolBytes bytes), s)
          else
            .ok (.vBool (Stack.Eval.castToBoolBytes bytes), s)
      | none => .error (.typeError "checkPreimage expects bytes")
  | .deserializeState preimage => do
      let pv ← lookupRef s preimage
      match pv.asBytes? with
      | some bytes =>
          let decoded ← deserializeStateChecked props usesCodePart codePart bytes
          let s' := decoded.foldl (fun st (nm, val) => st.setProp nm val) s
          .ok (.vOpaque ByteArray.empty, s')
      | none => .error (.typeError "deserializeState expects bytes")
  | .addOutput sats sv _pre => do
      let satV ← lookupRef s sats
      let svs ← sv.mapM (lookupRef s)
      match valueAsNum? satV with
      | none => .error (.typeError "addOutput satoshis expects int")
      | some satI =>
          let stateProps := props.filter (fun p => !p.readonly)
          let stateBytes ← serializeAddOutputValsChecked svs stateProps ByteArray.empty
          let outBytes ← computeStateOutputChecked codePart stateBytes satI (props.any (fun p => !p.readonly))
          let s' := { s with outputs := s.outputs ++ [.state satI svs] }
          .ok (.vBytes outBytes, s')
  | .addRawOutput sats sb => do
      let satV ← lookupRef s sats
      let scrV ← lookupRef s sb
      match valueAsNum? satV, valueAsBytesNum? scrV with
      | some satI, some scrBytes =>
          let outBytes ← buildRawOutputChecked satI scrBytes
          let s' := { s with outputs := s.outputs ++ [.rawScript satI scrBytes] }
          .ok (.vBytes outBytes, s')
      | _, _ => .error (.typeError "addRawOutput expects int and bytes")
  | .addDataOutput sats sb => do
      let satV ← lookupRef s sats
      let scrV ← lookupRef s sb
      match valueAsNum? satV, valueAsBytesNum? scrV with
      | some satI, some scrBytes =>
          let outBytes ← buildRawOutputChecked satI scrBytes
          let s' := { s with outputs := s.outputs ++ [.dataOnly satI scrBytes] }
          .ok (.vBytes outBytes, s')
      | _, _ => .error (.typeError "addDataOutput expects int and bytes")
  | .arrayLiteral elems =>
      evalValueP methods s (.arrayLiteral elems)
  | .rawScript bytes _inArity _outArity =>
      .ok (.vBytes bytes, s)

/-- Stateful program-aware counterpart of `evalBindingsP`. -/
def evalBindingsPS (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List ANFMethod) (s : State) : List ANFBinding → EvalResult State
  | [] => .ok s
  | .mk name v _ :: rest => do
      let (val, s') ← evalValuePS props usesCodePart codePart methods s v
      evalBindingsPS props usesCodePart codePart methods (s'.addBinding name val) rest

/-- Bounded loop runner for `evalBindingsPS`, matching `runLoopP` (binds `iterVar`
in `s.params` and strips it after each iteration). -/
def runLoopPS (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List ANFMethod) (iterVar : String) (body : List ANFBinding) :
    Nat → State → Int → Int → EvalResult State
  | 0, s, _, _ => .ok s
  | remaining + 1, s, cur, step => do
      let withIter : State := s.enterLoopIter iterVar cur
      let sNext ← evalBindingsPS props usesCodePart codePart methods withIter body
      let stripped : State := sNext.exitLoopIter iterVar
      runLoopPS props usesCodePart codePart methods iterVar body remaining stripped (cur + step) step

end

/-! ## Unfolding & Equivalence Lemmas -/

mutual

theorem evalValuePSNoCall_eq_evalValuePS (props : List ANFProperty) (uc : Bool)
    (cp : ByteArray) (methods : List ANFMethod) (s : State) :
    ∀ (v : ANFValue),
      noMethodCallValue v = true →
      evalValuePSNoCall props uc cp s v = evalValuePS props uc cp methods s v
  | .loadParam _, _ | .loadProp _, _ | .loadConst (.int _), _ | .loadConst (.bool _), _
  | .loadConst (.bytes _), _ | .loadConst (.refAlias _), _ | .loadConst .thisRef, _
  | .binOp _ _ _ _, _ | .unaryOp _ _ _, _ | .call _ _, _ | .assert _, _
  | .updateProp _ _, _ | .getStateScript, _ | .checkPreimage _ _ _, _
  | .deserializeState _, _ | .addOutput _ _ _, _ | .addRawOutput _ _, _
  | .addDataOutput _ _, _ | .rawScript _ _ _, _ => by
      unfold evalValuePSNoCall evalValuePS; rfl
  | .arrayLiteral _, _ => by
      unfold evalValuePSNoCall evalValuePS evalValueP; rfl
  | .methodCall _ _ _, h => by simp [noMethodCallValue] at h
  | .ifVal cond thn els res, h => by
      simp only [noMethodCallValue, Bool.and_eq_true] at h
      unfold evalValuePSNoCall evalValuePS
      cases lookupRef s cond with
      | error e => rfl
      | ok cv =>
          cases cv with
          | vBool b =>
              cases b
              · dsimp only [Bind.bind, Except.bind]
                rw [evalBindingsPSNoCall_eq_evalBindingsPS props uc cp methods s els h.2]
              · dsimp only [Bind.bind, Except.bind]
                rw [evalBindingsPSNoCall_eq_evalBindingsPS props uc cp methods s thn h.1]
          | _ => rfl
  | .loop count body iterVar start step, h => by
      simp only [noMethodCallValue] at h
      unfold evalValuePSNoCall evalValuePS
      dsimp only [Bind.bind, Except.bind]
      rw [runLoopPSNoCall_eq_runLoopPS props uc cp methods iterVar body h count s start step]

theorem evalBindingsPSNoCall_eq_evalBindingsPS (props : List ANFProperty) (uc : Bool)
    (cp : ByteArray) (methods : List ANFMethod) (s : State) :
    ∀ (bs : List ANFBinding),
      noMethodCallBindings bs = true →
      evalBindingsPSNoCall props uc cp s bs = evalBindingsPS props uc cp methods s bs
  | [], _ => by unfold evalBindingsPSNoCall evalBindingsPS; rfl
  | ⟨bn, bv, bl⟩ :: rest, h => by
      simp only [noMethodCallBindings, Bool.and_eq_true] at h
      rw [evalBindingsPSNoCall.eq_2, evalBindingsPS.eq_2]
      dsimp only [Bind.bind, Except.bind]
      rw [evalValuePSNoCall_eq_evalValuePS props uc cp methods s bv h.1]
      cases evalValuePS props uc cp methods s bv with
      | error e => rfl
      | ok p => exact evalBindingsPSNoCall_eq_evalBindingsPS props uc cp methods (p.2.addBinding bn p.1) rest h.2

theorem runLoopPSNoCall_eq_runLoopPS (props : List ANFProperty) (uc : Bool)
    (cp : ByteArray) (methods : List ANFMethod) (iterVar : String) (body : List ANFBinding)
    (hNo : noMethodCallBindings body = true) :
    ∀ (rem : Nat) (s : State) (cur step : Int),
      runLoopPSNoCall props uc cp iterVar body rem s cur step =
      runLoopPS props uc cp methods iterVar body rem s cur step
  | 0, _, _, _ => by unfold runLoopPSNoCall runLoopPS; rfl
  | n + 1, s, cur, step => by
      unfold runLoopPSNoCall runLoopPS
      dsimp only [Bind.bind, Except.bind]
      rw [evalBindingsPSNoCall_eq_evalBindingsPS props uc cp methods (s.enterLoopIter iterVar cur) body hNo]
      cases evalBindingsPS props uc cp methods (s.enterLoopIter iterVar cur) body with
      | error e => rfl
      | ok sNext =>
          exact runLoopPSNoCall_eq_runLoopPS props uc cp methods iterVar body hNo n
            (sNext.exitLoopIter iterVar) (cur + step) step

end

theorem evalBindingsPS_append (props : List ANFProperty) (usesCodePart : Bool)
    (codePart : ByteArray) (methods : List ANFMethod) :
    ∀ (xs ys : List ANFBinding) (s : State),
      evalBindingsPS props usesCodePart codePart methods s (xs ++ ys) =
      (do let s1 ← evalBindingsPS props usesCodePart codePart methods s xs
          evalBindingsPS props usesCodePart codePart methods s1 ys)
  | [], ys, s => by
      simp only [List.nil_append]
      rw [evalBindingsPS.eq_1]
      rfl
  | ⟨bn, bv, bl⟩ :: rest, ys, s => by
      simp only [List.cons_append]
      rw [evalBindingsPS.eq_2, evalBindingsPS.eq_2]
      cases hV : evalValuePS props usesCodePart codePart methods s bv with
      | error e => simp [Bind.bind, Except.bind]
      | ok p =>
          rcases p with ⟨val, s1⟩
          simp only [Bind.bind, Except.bind]
          exact evalBindingsPS_append props usesCodePart codePart methods rest ys (s1.addBinding bn val)

end RunarVerification.ANF.Eval
