import RunarVerification.Stack.CompSim.StatefulCore

/-!
# Compositional Simulation — State Serialization & Outputs (`StatefulOutputs`)

Exact stack-execution simulation and `structureFlatIfs` theorems for the five
stateful contract operations lowered by `Stack.Lower`:

1. `deserialize_state` (fixed-width path): `splitFixedStateFieldsOps` and
   `runOps_deserializeFixedStateBody` ↔ `ANF.Eval.deserializeFixedStateChecked`.
2. `update_prop`: `removePropEntryOps` ↔ removing the first matching older
   property slot below the newly updated top slot.
3. Single state field serialization (`stateFieldCheckOps ++ stateFieldConvOpsStruct`)
   ↔ `ANF.Eval.serializeStateFieldChecked`.
4. `get_state_script`: `lowerGetStateScriptOpsLive` ↔ public structured spec
   (`lowerGetStateScriptOpsLive_eq_spec` via `List.foldl_congr`, zero edits to
   `Stack/Lower.lean`).
5. `add_output`, `add_raw_output` / `add_data_output`, `computeStateOutput`,
   and `buildChangeOutput`: structured counterparts + `structureFlatIfs` proofs.

Zero axioms, zero `sorry`, zero `native_decide`.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.Lower (StackMap)

/-! ## Width & Numeric Predicate Bridges -/

theorem statePropFixedSize_eq (t : ANFType) :
    statePropFixedSize t = Lower.propTypeFixedSize t := by
  cases t <;> rfl

theorem statePropIsNumeric_eq (t : ANFType) :
    statePropIsNumeric t = Lower.propTypeIsNumeric t := by
  cases t <;> rfl

/-- True for every legal mutable state property type in Rúnar (all 11 fixed-width
types plus variable-length `ByteString`). -/
def isValidStatePropType : ANFType → Bool
  | .bigint | .bool | .rabinSig | .rabinPubKey
  | .pubKey | .addr | .ripemd160 | .sha256
  | .point | .p256Point | .p384Point | .byteString => true
  | _ => false

theorem noFlatIfTokens_loadRefLive (sm : StackMap) (name : String)
    (ci : Nat) (lu : List (String × Nat)) (outerProtected : List String) :
    noFlatIfTokens (Lower.loadRefLive sm name ci lu outerProtected).1 = true :=
  noFlatIfTokens_bringToTop sm name _

theorem noFlatIfTokens_loadRefOperand (sm : StackMap) (name : String)
    (allOps : List String) (ci : Nat) (lu : List (String × Nat))
    (outerProtected : List String) :
    noFlatIfTokens (Lower.loadRefOperand sm name allOps ci lu outerProtected).1 = true := by
  unfold Lower.loadRefOperand
  exact noFlatIfTokens_bringToTop sm name _

/-! ## 1. Fixed-Width `deserialize_state` (`splitFixedStateFieldsOps`) -/

theorem noFlatIfTokens_splitFixedStateFieldsOps : ∀ (ps : List ANFProperty),
    noFlatIfTokens (Lower.splitFixedStateFieldsOps ps) = true
  | [] => by simp [Lower.splitFixedStateFieldsOps, noFlatIfTokens]
  | [p] => by
      unfold Lower.splitFixedStateFieldsOps Lower.deserializeFixedFieldFinal
      cases Lower.propTypeIsNumeric p.type <;> simp [noFlatIfTokens]
  | p :: p2 :: ps => by
      unfold Lower.splitFixedStateFieldsOps
      rw [noFlatIfTokens_append]
      have h1 : noFlatIfTokens (Lower.deserializeFixedFieldNonFinal p) = true := by
        unfold Lower.deserializeFixedFieldNonFinal
        cases Lower.propTypeIsNumeric p.type <;> simp [noFlatIfTokens]
      have ih := noFlatIfTokens_splitFixedStateFieldsOps (p2 :: ps)
      simp [h1, ih]

/-- Exact stack execution of `Lower.splitFixedStateFieldsOps` matching
`ANF.Eval.splitFixedStateFields` on any non-empty property list. Returns decoded
values in reverse order (last property on top of stack), matching
`stateProps.foldl (fun m p => m.push p.name)`. -/
theorem runOps_splitFixedStateFieldsOps :
    ∀ (ps : List ANFProperty) (bs : ByteArray) (rest : List Value) (s : StackState),
      ps ≠ [] →
      s.stack = .vBytes bs :: rest →
      match splitFixedStateFields ps bs with
      | .ok pairs =>
          pairs.map Prod.fst = ps.map ANFProperty.name ∧
          runOps (Lower.splitFixedStateFieldsOps ps) s =
            .ok { s with stack := (pairs.map Prod.snd).reverse ++ rest }
      | .error _ =>
          ∃ e, runOps (Lower.splitFixedStateFieldsOps ps) s = .error e
  | [], _, _, _, hNe, _ => absurd rfl hNe
  | [p], bs, rest, s, _, hStk => by
      cases s; simp only at hStk; subst hStk
      unfold splitFixedStateFields Lower.splitFixedStateFieldsOps Lower.deserializeFixedFieldFinal
      rw [← statePropIsNumeric_eq]
      cases statePropIsNumeric p.type with
      | true =>
          simp [runOps, stepNonIf, runOpcode, StackState.push, StackState.pop?, asBytes?]
      | false =>
          simp [runOps]
  | p :: p2 :: ps, bs, rest, s, _, hStk => by
      cases s with | mk st alt out pr pre =>
      simp only at hStk; subst hStk
      let s0 : StackState := { stack := .vBytes bs :: rest, altstack := alt, outputs := out, props := pr, preimage := pre }
      change match splitFixedStateFields (p :: p2 :: ps) bs with
        | .ok pairs =>
            pairs.map Prod.fst = (p :: p2 :: ps).map ANFProperty.name ∧
            runOps (Lower.splitFixedStateFieldsOps (p :: p2 :: ps)) s0 =
              .ok { s0 with stack := (pairs.map Prod.snd).reverse ++ rest }
        | .error _ =>
            ∃ e, runOps (Lower.splitFixedStateFieldsOps (p :: p2 :: ps)) s0 = .error e
      unfold splitFixedStateFields Lower.splitFixedStateFieldsOps Lower.deserializeFixedFieldNonFinal
      rw [← statePropFixedSize_eq, ← statePropIsNumeric_eq, runOps_append]
      have hNN : ¬((statePropFixedSize p.type : Int) < 0) := by omega
      have hTN : (statePropFixedSize p.type : Int).toNat = statePropFixedSize p.type := rfl
      by_cases hLt : bs.size < statePropFixedSize p.type
      · simp only [hLt, ↓reduceIte]
        have hErr :
            runOps ([.push (.bigint (statePropFixedSize p.type : Int)), .opcode "OP_SPLIT", .swap] ++
              (if statePropIsNumeric p.type then [.opcode "OP_BIN2NUM"] else []) ++ [.swap]) s0 =
            .error (.unsupported "OP_SPLIT: index past end") := by
          rw [runOps_append, runOps_append]
          have hSp : runOps [.push (.bigint (statePropFixedSize p.type : Int)), .opcode "OP_SPLIT", .swap] s0 =
              .error (.unsupported "OP_SPLIT: index past end") := by
            simp [s0, runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
              asNonNegativeNatNum?, asNum?, asInt?, hNN, hTN, hLt]
          rw [hSp]
        exact ⟨_, by rw [show Int.ofNat (statePropFixedSize p.type) = (statePropFixedSize p.type : Int) from rfl, hErr]⟩
      · simp only [hLt, ↓reduceIte]
        let fld := bs.extract 0 (statePropFixedSize p.type)
        let tl := bs.extract (statePropFixedSize p.type) bs.size
        let val : Value := if statePropIsNumeric p.type then .vBigint (decodeMinimalLE fld) else .vBytes fld
        have hHead :
            runOps ([.push (.bigint (statePropFixedSize p.type : Int)), .opcode "OP_SPLIT", .swap] ++
              (if statePropIsNumeric p.type then [.opcode "OP_BIN2NUM"] else []) ++ [.swap]) s0 =
            .ok { s0 with stack := .vBytes tl :: val :: rest } := by
          rw [runOps_append, runOps_append]
          have hSp : runOps [.push (.bigint (statePropFixedSize p.type : Int)), .opcode "OP_SPLIT", .swap] s0 =
              .ok { s0 with stack := .vBytes fld :: .vBytes tl :: rest } := by
            simp [s0, fld, tl, runOps, stepNonIf, runOpcode, popN, applySwap,
              StackState.push, StackState.pop?, asNonNegativeNatNum?, asNum?, asInt?,
              hNN, hTN, hLt]
          rw [hSp]; dsimp only
          cases hNum : statePropIsNumeric p.type
          · simp [val, hNum, s0, runOps, stepNonIf, applySwap]
          · simp [val, hNum, s0, runOps, stepNonIf, runOpcode, applySwap,
              StackState.push, StackState.pop?, asBytes?]
        rw [show Int.ofNat (statePropFixedSize p.type) = (statePropFixedSize p.type : Int) from rfl, hHead]; dsimp only
        have ih := runOps_splitFixedStateFieldsOps (p2 :: ps) tl (val :: rest)
          { s0 with stack := .vBytes tl :: val :: rest } (List.cons_ne_nil _ _) rfl
        cases hRec : splitFixedStateFields (p2 :: ps) tl with
        | error e =>
            simp only [hRec] at ih
            dsimp only
            exact ih
        | ok more =>
            simp only [hRec] at ih
            dsimp only
            obtain ⟨hNames, hRun⟩ := ih
            refine ⟨by simp [hNames], ?_⟩
            rw [hRun]
            simp [s0, val, fld, List.append_assoc]

private theorem byteArray_size_extract_hi (bs : ByteArray) (lo hi : Nat)
    (h1 : lo ≤ hi) (h2 : hi ≤ bs.size) :
    (bs.extract lo hi).size = hi - lo := by
  have hL : (bs.extract lo hi).size = (bs.extract lo hi).toList.length :=
    (RunarVerification.Crypto.WotsPlusSpec.toList_length _).symm
  rw [hL]
  have hE : (bs.extract lo hi).toList = (bs.toList.drop lo).take (hi - lo) := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList,
        RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
    have hdata : (bs.extract lo hi).data = bs.data.extract lo (lo + (hi - lo)) := by
      unfold ByteArray.extract ByteArray.copySlice
      change #[].extract 0 0 ++ bs.data.extract lo (lo + (hi - lo)) ++ #[].extract _ = _
      simp
    rw [hdata, Array.toList_extract]
    unfold List.extract
    rw [Nat.add_sub_cancel_left]
  rw [hE, List.length_take, List.length_drop, RunarVerification.Crypto.WotsPlusSpec.toList_length]
  omega

private theorem byteArray_extract_prefix_shrink (bs : ByteArray) (lo hi n : Nat)
    (h1 : lo + n ≤ hi) (_h2 : hi ≤ bs.size) :
    (bs.extract lo hi).extract 0 n = bs.extract lo (lo + n) := by
  have hToList : ∀ (a b : ByteArray), a.toList = b.toList → a = b := by
    intro a b hEq
    cases a with | mk da => cases b with | mk db =>
    have hD : da.toList = db.toList := by
      simpa [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList] using hEq
    congr 1; exact Array.ext' hD
  have hE : ∀ (a : ByteArray) (s e : Nat),
      (a.extract s e).toList = (a.toList.drop s).take (e - s) := by
    intro a s e
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList,
        RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
    have hdata : (a.extract s e).data = a.data.extract s (s + (e - s)) := by
      unfold ByteArray.extract ByteArray.copySlice
      change #[].extract 0 0 ++ a.data.extract s (s + (e - s)) ++ #[].extract _ = _
      simp
    rw [hdata, Array.toList_extract]
    unfold List.extract
    rw [Nat.add_sub_cancel_left]
  apply hToList
  rw [hE, hE, hE]
  simp only [List.drop_zero, Nat.sub_zero, List.take_take]
  have hMin : min n (hi - lo) = n := by omega
  have hSub : lo + n - lo = n := by omega
  rw [hMin, hSub]

private theorem stateLen_foldl_eq (ps : List ANFProperty) :
    ps.foldl (fun acc p => acc + Lower.propTypeFixedSize p.type) 0 =
    ps.foldl (fun acc p => acc + statePropFixedSize p.type) 0 := by
  simp only [← statePropFixedSize_eq]

theorem noFlatIfTokens_lowerDeserializeStateOpsLiveFixed
    (sm : StackMap) (preimage : String) (props : List ANFProperty)
    (ci : Nat) (lu : List (String × Nat)) (outerProtected : List String)
    (hFixed : (props.filter (fun p => !p.readonly)).all (fun p => p.type ≠ .byteString) = true) :
    noFlatIfTokens (Lower.lowerDeserializeStateOpsLive sm preimage props ci lu outerProtected).1 = true := by
  unfold Lower.lowerDeserializeStateOpsLive
  cases hSP : props.filter (fun p => !p.readonly) with
  | nil => simp [noFlatIfTokens]
  | cons p ps =>
      rw [hSP] at hFixed
      simp only [hFixed, ↓reduceIte, noFlatIfTokens_append,
        noFlatIfTokens_loadRefLive, noFlatIfTokens_splitFixedStateFieldsOps]
      simp [noFlatIfTokens]

/-- Exact stack execution of the fixed-width `deserialize_state` body (steps 1–5
after loading `preimage` onto top of stack), matching `deserializeFixedStateChecked`. -/
theorem runOps_deserializeFixedStateBody (props : List ANFProperty)
    (vPre : Value) (pre : ByteArray) (rest : List Value) (s : StackState)
    (hNonEmpty : ¬(props.filter (fun p => !p.readonly)).isEmpty)
    (hPre : asBytesNum? vPre = some pre)
    (hStk : s.stack = vPre :: rest) :
    let stateProps := props.filter (fun p => !p.readonly)
    let stateLen := stateProps.foldl (fun acc p => acc + Lower.propTypeFixedSize p.type) 0
    let body : List StackOp :=
      [.push (.bigint 104), .opcode "OP_SPLIT", .nip] ++
      [.opcode "OP_SIZE", .push (.bigint 44), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] ++
      [.opcode "OP_SIZE", .push (.bigint 8), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] ++
      [.opcode "OP_SIZE", .push (.bigint (Int.ofNat stateLen)), .opcode "OP_SUB", .opcode "OP_SPLIT", .nip] ++
      Lower.splitFixedStateFieldsOps stateProps
    match deserializeFixedStateChecked props pre with
    | .ok pairs =>
        pairs.map Prod.fst = stateProps.map ANFProperty.name ∧
        runOps body s = .ok { s with stack := (pairs.map Prod.snd).reverse ++ rest }
    | .error _ =>
        ∃ e, runOps body s = .error e := by
  cases s with | mk st alt out pr preImg =>
  simp only at hStk; subst hStk
  let s0 : StackState := { stack := vPre :: rest, altstack := alt, outputs := out, props := pr, preimage := preImg }
  have hSPCons : ∃ p0 ps0, props.filter (fun p => !p.readonly) = p0 :: ps0 := by
    cases h : props.filter (fun p => !p.readonly) with
    | nil => simp [h] at hNonEmpty
    | cons p0 ps0 => exact ⟨p0, ps0, rfl⟩
  obtain ⟨p0, ps0, hSP⟩ := hSPCons
  dsimp only
  let stateProps := props.filter (fun p => !p.readonly)
  rw [show deserializeFixedStateChecked props pre =
      if pre.size < 156 then .error (.unsupported "OP_SPLIT out of bounds")
      else
        let sc := pre.extract 104 (pre.size - 52)
        let stateLen := stateProps.foldl (fun acc p => acc + statePropFixedSize p.type) 0
        if sc.size < stateLen then .error (.unsupported "OP_SPLIT out of bounds")
        else splitFixedStateFields stateProps (sc.extract (sc.size - stateLen) sc.size) by
    unfold deserializeFixedStateChecked; simp only [stateProps, hSP]]
  rw [stateLen_foldl_eq (props.filter (fun p => !p.readonly))]
  let stateLen := stateProps.foldl (fun acc p => acc + statePropFixedSize p.type) 0
  change match (if pre.size < 156 then .error (.unsupported "OP_SPLIT out of bounds")
      else
        let sc := pre.extract 104 (pre.size - 52)
        if sc.size < stateLen then .error (.unsupported "OP_SPLIT out of bounds")
        else splitFixedStateFields stateProps (sc.extract (sc.size - stateLen) sc.size)) with
    | .ok pairs =>
        pairs.map Prod.fst = stateProps.map ANFProperty.name ∧
        runOps ([.push (.bigint 104), .opcode "OP_SPLIT", .nip] ++
          [.opcode "OP_SIZE", .push (.bigint 44), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] ++
          [.opcode "OP_SIZE", .push (.bigint 8), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] ++
          [.opcode "OP_SIZE", .push (.bigint (Int.ofNat stateLen)), .opcode "OP_SUB", .opcode "OP_SPLIT", .nip] ++
          Lower.splitFixedStateFieldsOps stateProps) s0 =
          .ok { s0 with stack := (pairs.map Prod.snd).reverse ++ rest }
    | .error _ =>
        ∃ e, runOps ([.push (.bigint 104), .opcode "OP_SPLIT", .nip] ++
          [.opcode "OP_SIZE", .push (.bigint 44), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] ++
          [.opcode "OP_SIZE", .push (.bigint 8), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] ++
          [.opcode "OP_SIZE", .push (.bigint (Int.ofNat stateLen)), .opcode "OP_SUB", .opcode "OP_SPLIT", .nip] ++
          Lower.splitFixedStateFieldsOps stateProps) s0 = .error e
  rw [runOps_append, runOps_append, runOps_append, runOps_append]
  by_cases h156 : pre.size < 156
  · simp only [h156, ↓reduceIte]
    by_cases h104 : pre.size < 104
    · have hE1 : runOps [.push (.bigint 104), .opcode "OP_SPLIT", .nip] s0 =
          .error (.unsupported "OP_SPLIT: index past end") := by
        simp [s0, runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
          asNonNegativeNatNum?, asNum?, asInt?, hPre, h104]
      exact ⟨_, by rw [hE1]⟩
    · have hS1 : runOps [.push (.bigint 104), .opcode "OP_SPLIT", .nip] s0 =
          .ok { s0 with stack := .vBytes (pre.extract 104 pre.size) :: rest } := by
        simp [s0, runOps, stepNonIf, runOpcode, popN, applyNip, StackState.push, StackState.pop?,
          asNonNegativeNatNum?, asNum?, asInt?, hPre, h104]
      rw [hS1]; dsimp only
      by_cases h148 : pre.size < 148
      · have hNeg : (((pre.size - 104 : Nat) : Int) - 44) < 0 := by omega
        have hE2 : runOps [.opcode "OP_SIZE", .push (.bigint 44), .opcode "OP_SUB",
            .opcode "OP_SPLIT", .drop] { s0 with stack := .vBytes (pre.extract 104 pre.size) :: rest } =
            .error (.typeError "OP_SPLIT expects bytes and non-negative index") := by
          simp [s0, runOps, stepNonIf, runOpcode, popN, liftIntBinNum, StackState.push,
            StackState.pop?, asNonNegativeNatNum?, asNum?, asInt?, hNeg]
        exact ⟨_, by rw [hE2]⟩
      · have hNN1 : ¬((((pre.size - 104 : Nat) : Int) - 44) < 0) := by omega
        have hTN1 : (((pre.size - 104 : Nat) : Int) - 44).toNat = pre.size - 148 := by omega
        have hNG1 : ¬(pre.size - 104 < pre.size - 148) := by omega
        have hEx1 : (pre.extract 104 pre.size).extract 0 (pre.size - 148) =
            pre.extract 104 (pre.size - 44) := by
          have h := byteArray_extract_prefix_shrink pre 104 pre.size (pre.size - 148) (by omega) (Nat.le_refl _)
          have ha : 104 + (pre.size - 148) = pre.size - 44 := by omega
          rw [ha] at h; exact h
        have hS2 : runOps [.opcode "OP_SIZE", .push (.bigint 44), .opcode "OP_SUB",
            .opcode "OP_SPLIT", .drop] { s0 with stack := .vBytes (pre.extract 104 pre.size) :: rest } =
            .ok { s0 with stack := .vBytes (pre.extract 104 (pre.size - 44)) :: rest } := by
          simp [s0, runOps, stepNonIf, runOpcode, popN, liftIntBinNum, applyDrop,
            StackState.push, StackState.pop?, asNonNegativeNatNum?, asNum?, asInt?,
            hNN1, hTN1, hNG1, hEx1]
        rw [hS2]; dsimp only
        have hSz2 := byteArray_size_extract_hi pre 104 (pre.size - 44) (by omega) (by omega)
        have hE3 : runOps [.opcode "OP_SIZE", .push (.bigint 8), .opcode "OP_SUB",
            .opcode "OP_SPLIT", .drop] { s0 with stack := .vBytes (pre.extract 104 (pre.size - 44)) :: rest } =
            .error (.typeError "OP_SPLIT expects bytes and non-negative index") := by
          simp [s0, runOps, stepNonIf, runOpcode, popN, liftIntBinNum, StackState.push,
            StackState.pop?, asNonNegativeNatNum?, asNum?, asInt?, hSz2,
            show (((pre.size - 44 - 104 : Nat) : Int) - 8) < 0 by omega]
        exact ⟨_, by rw [hE3]⟩
  · simp only [h156, ↓reduceIte]
    have hNG0 : ¬(pre.size < 104) := by omega
    have hS1 : runOps [.push (.bigint 104), .opcode "OP_SPLIT", .nip] s0 =
        .ok { s0 with stack := .vBytes (pre.extract 104 pre.size) :: rest } := by
      simp [s0, runOps, stepNonIf, runOpcode, popN, applyNip, StackState.push, StackState.pop?,
        asNonNegativeNatNum?, asNum?, asInt?, hPre, hNG0]
    rw [hS1]; dsimp only
    have hNN1 : ¬((((pre.size - 104 : Nat) : Int) - 44) < 0) := by omega
    have hTN1 : (((pre.size - 104 : Nat) : Int) - 44).toNat = pre.size - 148 := by omega
    have hNG1 : ¬(pre.size - 104 < pre.size - 148) := by omega
    have hEx1 : (pre.extract 104 pre.size).extract 0 (pre.size - 148) =
        pre.extract 104 (pre.size - 44) := by
      have h := byteArray_extract_prefix_shrink pre 104 pre.size (pre.size - 148) (by omega) (Nat.le_refl _)
      have ha : 104 + (pre.size - 148) = pre.size - 44 := by omega
      rw [ha] at h; exact h
    have hS2 : runOps [.opcode "OP_SIZE", .push (.bigint 44), .opcode "OP_SUB",
        .opcode "OP_SPLIT", .drop] { s0 with stack := .vBytes (pre.extract 104 pre.size) :: rest } =
        .ok { s0 with stack := .vBytes (pre.extract 104 (pre.size - 44)) :: rest } := by
      simp [s0, runOps, stepNonIf, runOpcode, popN, liftIntBinNum, applyDrop,
        StackState.push, StackState.pop?, asNonNegativeNatNum?, asNum?, asInt?,
        hNN1, hTN1, hNG1, hEx1]
    rw [hS2]; dsimp only
    have hSz2 := byteArray_size_extract_hi pre 104 (pre.size - 44) (by omega) (by omega)
    have hNN2 : ¬((((pre.size - 44 - 104 : Nat) : Int) - 8) < 0) := by omega
    have hTN2 : (((pre.size - 44 - 104 : Nat) : Int) - 8).toNat = pre.size - 156 := by omega
    have hNG2 : ¬(pre.size - 44 - 104 < pre.size - 156) := by omega
    have hEx2 : (pre.extract 104 (pre.size - 44)).extract 0 (pre.size - 156) =
        pre.extract 104 (pre.size - 52) := by
      have h := byteArray_extract_prefix_shrink pre 104 (pre.size - 44) (pre.size - 156) (by omega) (by omega)
      have ha : 104 + (pre.size - 156) = pre.size - 52 := by omega
      rw [ha] at h; exact h
    have hS3 : runOps [.opcode "OP_SIZE", .push (.bigint 8), .opcode "OP_SUB",
        .opcode "OP_SPLIT", .drop] { s0 with stack := .vBytes (pre.extract 104 (pre.size - 44)) :: rest } =
        .ok { s0 with stack := .vBytes (pre.extract 104 (pre.size - 52)) :: rest } := by
      simp [s0, runOps, stepNonIf, runOpcode, popN, liftIntBinNum, applyDrop,
        StackState.push, StackState.pop?, asNonNegativeNatNum?, asNum?, asInt?,
        hSz2, hNN2, hTN2, hNG2, hEx2]
    rw [hS3]; dsimp only
    generalize pre.extract 104 (pre.size - 52) = sc
    by_cases hScLt : sc.size < stateLen
    · simp only [hScLt, ↓reduceIte]
      have hNeg3 : ((sc.size : Int) - (stateLen : Int)) < 0 := by omega
      have hE4 : runOps [.opcode "OP_SIZE", .push (.bigint (stateLen : Int)), .opcode "OP_SUB",
          .opcode "OP_SPLIT", .nip] { s0 with stack := .vBytes sc :: rest } =
          .error (.typeError "OP_SPLIT expects bytes and non-negative index") := by
        simp [s0, runOps, stepNonIf, runOpcode, popN, liftIntBinNum, StackState.push,
          StackState.pop?, asNonNegativeNatNum?, asNum?, asInt?, hNeg3]
      exact ⟨_, by rw [show Int.ofNat stateLen = (stateLen : Int) from rfl, hE4]⟩
    · simp only [hScLt, ↓reduceIte]
      have hNN3 : ¬(((sc.size : Int) - (stateLen : Int)) < 0) := by omega
      have hTN3 : ((sc.size : Int) - (stateLen : Int)).toNat = sc.size - stateLen := by omega
      have hNG3 : ¬(sc.size < sc.size - stateLen) := by omega
      have hS4 : runOps [.opcode "OP_SIZE", .push (.bigint (stateLen : Int)), .opcode "OP_SUB",
          .opcode "OP_SPLIT", .nip] { s0 with stack := .vBytes sc :: rest } =
          .ok { s0 with stack := .vBytes (sc.extract (sc.size - stateLen) sc.size) :: rest } := by
        simp [s0, runOps, stepNonIf, runOpcode, popN, liftIntBinNum, applyNip,
          StackState.push, StackState.pop?, asNonNegativeNatNum?, asNum?, asInt?,
          hNN3, hTN3, hNG3]
      rw [show Int.ofNat stateLen = (stateLen : Int) from rfl, hS4]; dsimp only
      exact runOps_splitFixedStateFieldsOps stateProps (sc.extract (sc.size - stateLen) sc.size) rest
        { s0 with stack := .vBytes (sc.extract (sc.size - stateLen) sc.size) :: rest }
        (by intro h; simp [stateProps, h] at hNonEmpty) rfl

/-! ## 2. `update_prop` Cleanup (`removePropEntryOps`) -/

/-- Mirror of `Lower.removePropEntryAux` on the parallel runtime value tail:
removes the value at the first slot matching `some propName`. -/
def removePropValAux (propName : String) : StackMap → List Value → List Value
  | [], vs => vs
  | _, [] => []
  | x :: xs, v :: vs =>
      if x = some propName then vs
      else v :: removePropValAux propName xs vs

theorem noFlatIfTokens_reconcileRoll (d : Nat) :
    noFlatIfTokens (Lower.reconcileRoll d) = true := by
  unfold Lower.reconcileRoll
  split <;> simp [noFlatIfTokens]

theorem noFlatIfTokens_removePropEntryAux (propName : String) :
    ∀ (d : Nat) (xs : StackMap),
      noFlatIfTokens (Lower.removePropEntryAux propName d xs).1 = true
  | _, [] => by simp [Lower.removePropEntryAux, noFlatIfTokens]
  | d, x :: xs => by
      unfold Lower.removePropEntryAux
      by_cases hEq : x = some propName
      · simp only [hEq, ↓reduceIte]
        by_cases h1 : d = 1
        · simp [h1, noFlatIfTokens]
        · simp only [h1, ↓reduceIte, noFlatIfTokens_append, noFlatIfTokens_reconcileRoll]; simp [noFlatIfTokens]
      · simp only [hEq, ↓reduceIte]
        exact noFlatIfTokens_removePropEntryAux propName (d + 1) xs

theorem noFlatIfTokens_removePropEntryOps (sm : StackMap) (propName : String) :
    noFlatIfTokens (Lower.removePropEntryOps sm propName).1 = true := by
  cases sm with
  | nil => simp [Lower.removePropEntryOps, noFlatIfTokens]
  | cons _ rest => exact noFlatIfTokens_removePropEntryAux propName 1 rest

private theorem runOps_reconcileRoll_drop_so (d : Nat) (hd : d ≥ 2) (stk : StackState)
    (hLen : d < stk.stack.length) :
    runOps (Lower.reconcileRoll d ++ [.drop]) stk =
      .ok { stk with stack := stk.stack.eraseIdx d } := by
  cases stk with | mk st alt out pr pre =>
  simp only at hLen
  unfold Lower.reconcileRoll
  cases d with
  | zero => omega
  | succ d1 =>
      cases d1 with
      | zero => omega
      | succ d2 =>
          cases d2 with
          | zero =>
              rcases st with _ | ⟨a, _ | ⟨b, _ | ⟨c, rs⟩⟩⟩ <;> simp at hLen
              simp [runOps, stepNonIf, applyRot, applyDrop]
          | succ n =>
              have hNN : ¬(((n : Int) + 3) < 0) := by omega
              have hTN : ((n : Int) + 3).toNat = n + 3 := by omega
              have hNotLe : ¬(st.length ≤ n + 3) := by omega
              have hEqN : n + 1 + 1 + 1 = n + 3 := by omega
              simp [runOps, stepNonIf, runOpcode, applyRoll, applyDrop, StackState.push, StackState.pop?,
                asNonNegativeNat?, asInt?, hNN, hTN, hNotLe, hEqN]

private theorem removePropEntryAux_spec (propName : String) :
    ∀ (d : Nat) (preVals : List Value) (tailSm : StackMap) (tailVals : List Value)
      (stk : StackState),
      d = preVals.length →
      d ≥ 1 →
      tailSm.length = tailVals.length →
      stk.stack = preVals ++ tailVals →
      (Lower.removePropEntryAux propName d tailSm).2.length =
        (removePropValAux propName tailSm tailVals).length ∧
      runOps (Lower.removePropEntryAux propName d tailSm).1 stk =
        .ok { stk with stack := preVals ++ removePropValAux propName tailSm tailVals }
  | _, _, [], [], stk, _, _, _, hStk => by
      cases stk; simp only at hStk; subst hStk
      simp [Lower.removePropEntryAux, removePropValAux, runOps]
  | _, _, [], _ :: _, _, _, _, hLen, _ => by simp at hLen
  | _, _, _ :: _, [], _, _, _, hLen, _ => by simp at hLen
  | d, preVals, x :: xs, v :: vs, stk, hd, hd1, hLen, hStk => by
      have hLen' : xs.length = vs.length := by simp at hLen; exact hLen
      unfold Lower.removePropEntryAux removePropValAux
      by_cases hEq : x = some propName
      · simp only [hEq, ↓reduceIte]
        by_cases h1 : d = 1
        · simp only [h1, ↓reduceIte]
          refine ⟨hLen', ?_⟩
          cases preVals with
          | nil => simp [h1] at hd
          | cons top pRest =>
              cases pRest with
              | cons _ _ => simp [h1] at hd
              | nil =>
                  cases stk; simp only at hStk; subst hStk
                  simp [runOps, stepNonIf, applyNip]
        · simp only [h1, ↓reduceIte]
          refine ⟨hLen', ?_⟩
          have hd2 : d ≥ 2 := by omega
          have hLt : d < stk.stack.length := by rw [hStk, List.length_append]; simp; omega
          rw [runOps_reconcileRoll_drop_so d hd2 stk hLt, hStk]
          have hEr : (preVals ++ v :: vs).eraseIdx d = preVals ++ vs := by
            rw [hd, List.eraseIdx_append_of_length_le (Nat.le_refl _), Nat.sub_self]
            rfl
          rw [hEr]
      · simp only [hEq, ↓reduceIte]
        have ih := removePropEntryAux_spec propName (d + 1) (preVals ++ [v]) xs vs stk
          (by simp [hd]) (by omega) hLen' (by simp [hStk])
        refine ⟨by simp [ih.1], ?_⟩
        simpa [List.append_assoc] using ih.2

/-- Exact simulation of `Lower.removePropEntryOps`: keeps the newly updated top
slot intact and removes the first older `some propName` slot in the tail (both
in `StackMap` and on `StackState.stack`). -/
theorem runOps_removePropEntryOps (sm : StackMap) (propName : String)
    (top : Option String) (restSm : StackMap)
    (topVal : Value) (restVals : List Value) (stk : StackState)
    (hSm : sm = top :: restSm)
    (hLen : restSm.length = restVals.length)
    (hStk : stk.stack = topVal :: restVals) :
    let (ops, sm') := Lower.removePropEntryOps sm propName
    sm' = top :: (Lower.removePropEntryAux propName 1 restSm).2 ∧
    (Lower.removePropEntryAux propName 1 restSm).2.length =
      (removePropValAux propName restSm restVals).length ∧
    runOps ops stk = .ok { stk with stack := topVal :: removePropValAux propName restSm restVals } := by
  subst hSm
  dsimp only [Lower.removePropEntryOps]
  have h := removePropEntryAux_spec propName 1 [topVal] restSm restVals stk rfl (by omega) hLen
    (by simpa using hStk)
  exact ⟨rfl, h.1, by simpa using h.2⟩

/-- Every surviving `(slot, val)` pair after `removePropEntryAux` / `removePropValAux`
comes from an existing index `j` of the original `(tailSm, tailVals)`. -/
theorem removePropValAux_lookup :
    ∀ (propName : String) (tailSm : StackMap) (tailVals : List Value) (i : Nat),
      tailSm.length = tailVals.length →
      i < (Lower.removePropEntryAux propName (1 : Nat) tailSm).2.length →
      ∃ j, j < tailSm.length ∧
        (Lower.removePropEntryAux propName 1 tailSm).2[i]? = tailSm[j]? ∧
        (removePropValAux propName tailSm tailVals)[i]? = tailVals[j]? := by
  have hGen : ∀ (propName : String) (d : Nat) (tailSm : StackMap) (tailVals : List Value) (i : Nat),
      tailSm.length = tailVals.length →
      i < (Lower.removePropEntryAux propName d tailSm).2.length →
      ∃ j, j < tailSm.length ∧
        (Lower.removePropEntryAux propName d tailSm).2[i]? = tailSm[j]? ∧
        (removePropValAux propName tailSm tailVals)[i]? = tailVals[j]? := by
    intro propName d tailSm
    induction tailSm generalizing d with
    | nil => intro tailVals i _ hi; simp [Lower.removePropEntryAux] at hi
    | cons x xs ih =>
        intro tailVals i hLen hi
        cases tailVals with
        | nil => simp at hLen
        | cons v vs =>
            have hLen' : xs.length = vs.length := by simp at hLen; exact hLen
            unfold Lower.removePropEntryAux at hi ⊢
            unfold removePropValAux
            by_cases hEq : x = some propName
            · simp only [hEq, ↓reduceIte] at hi ⊢
              by_cases h1 : d = 1 <;> simp only [h1, ↓reduceIte] at hi ⊢
              · exact ⟨i + 1, by simp; omega, rfl, rfl⟩
              · exact ⟨i + 1, by simp; omega, rfl, rfl⟩
            · simp only [hEq, ↓reduceIte] at hi ⊢
              cases i with
              | zero => exact ⟨0, by simp, rfl, rfl⟩
              | succ i' =>
                  have hi' : i' < (Lower.removePropEntryAux propName (d + 1) xs).2.length := by
                    simp at hi; omega
                  obtain ⟨j, hj, hS, hV⟩ := ih (d + 1) vs i' hLen' hi'
                  exact ⟨j + 1, by simp; omega, hS, hV⟩
  intro propName tailSm tailVals i hLen hi
  exact hGen propName 1 tailSm tailVals i hLen hi

/-! ## 3. Single State Field Serialization (`check ++ conv` ↔ `serializeStateFieldChecked`) -/

/-- Exact N-045 width-check ops emitted by `getStateScriptPropLive` and
`addOutputStateValuesLive`. -/
def stateFieldCheckOps (t : ANFType) : List StackOp :=
  match t with
  | .pubKey | .addr | .ripemd160 | .sha256 | .point | .p256Point | .p384Point =>
      [.opcode "OP_SIZE", .push (.bigint (Int.ofNat (Lower.propTypeFixedSize t))),
       .opcode "OP_NUMEQUALVERIFY"]
  | _ => []

/-- Structured conversion ops (`OP_NUM2BIN` or `pushDataEncodeOpsStruct`). -/
def stateFieldConvOpsStruct (t : ANFType) : List StackOp :=
  if Lower.propTypeIsNumeric t then
    [.push (.bigint (Int.ofNat (Lower.propTypeFixedSize t))), .opcode "OP_NUM2BIN"]
  else match t with
  | .byteString => pushDataEncodeOpsStruct
  | _ => []

/-- Raw (unstructured) conversion ops matching `Lower.lean`. -/
def stateFieldConvOpsRaw (t : ANFType) : List StackOp :=
  if Lower.propTypeIsNumeric t then
    [.push (.bigint (Int.ofNat (Lower.propTypeFixedSize t))), .opcode "OP_NUM2BIN"]
  else match t with
  | .byteString => Lower.pushDataEncodeOps
  | _ => []

theorem structureFlatIfs_stateFieldCheckConv (t : ANFType) :
    structureFlatIfs (stateFieldCheckOps t ++ stateFieldConvOpsRaw t) =
      some (stateFieldCheckOps t ++ stateFieldConvOpsStruct t) := by
  have hChk : structureFlatIfs (stateFieldCheckOps t) = some (stateFieldCheckOps t) := by
    apply structureFlatIfs_of_noFlatIfTokens
    cases t <;> simp [stateFieldCheckOps, noFlatIfTokens]
  have hConv : structureFlatIfs (stateFieldConvOpsRaw t) = some (stateFieldConvOpsStruct t) := by
    cases t <;> first
      | exact structureFlatIfs_pushDataEncodeOps
      | exact structureFlatIfs_of_noFlatIfTokens (by simp [stateFieldConvOpsRaw, Lower.propTypeIsNumeric, noFlatIfTokens])
  exact structureFlatIfs_append hChk hConv

private theorem runOps_widthCheck (w : Nat) (v : Value) (rest : List Value) (s : StackState)
    (hStk : s.stack = v :: rest) :
    match asBytesNum? v with
    | none =>
        ∃ e, runOps [.opcode "OP_SIZE", .push (.bigint (w : Int)), .opcode "OP_NUMEQUALVERIFY"] s = .error e
    | some bs =>
        if bs.size = w then
          runOps [.opcode "OP_SIZE", .push (.bigint (w : Int)), .opcode "OP_NUMEQUALVERIFY"] s = .ok s
        else
          ∃ e, runOps [.opcode "OP_SIZE", .push (.bigint (w : Int)), .opcode "OP_NUMEQUALVERIFY"] s = .error e := by
  cases s with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  cases hB : asBytesNum? v with
  | none =>
      exact ⟨EvalError.typeError "OP_SIZE: not bytes", by
        simp [runOps, stepNonIf, runOpcode, hB]⟩
  | some bs =>
      by_cases hEq : bs.size = w
      · simp [hEq, runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
          asNum?, asInt?, hB]
      · have hNeI : (bs.size : Int) ≠ (w : Int) := by omega
        simp only [hEq, ↓reduceIte]
        exact ⟨EvalError.assertFailed, by
          simp [runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
            asNum?, asInt?, hB, hNeI]⟩

/-- Exact stack execution of `stateFieldCheckOps p.type ++ stateFieldConvOpsStruct p.type`
on top value `v` for any legal state property type, matching
`ANF.Eval.serializeStateFieldChecked p v`. On success, pushes a value `v'` whose
byte representation (`asBytesNum? v'`) equals the serialized bytes `bs` (and `v' = .vBytes bs`
whenever `p.type` is numeric, `.byteString`, or `v` was already `.vBytes`). -/
theorem runOps_stateFieldCheckConv (p : ANFProperty) (v : Value) (rest : List Value) (s : StackState)
    (hValid : isValidStatePropType p.type = true)
    (hStk : s.stack = v :: rest) :
    match serializeStateFieldChecked p v with
    | .ok bs =>
        ∃ v', asBytesNum? v' = some bs ∧
          (statePropNeedsWidthCheck p.type = false ∨ (∃ b, v = .vBytes b) → v' = .vBytes bs) ∧
          runOps (stateFieldCheckOps p.type ++ stateFieldConvOpsStruct p.type) s =
            .ok { s with stack := v' :: rest }
    | .error _ =>
        ∃ e, runOps (stateFieldCheckOps p.type ++ stateFieldConvOpsStruct p.type) s = .error e := by
  cases s with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  let s0 : StackState := { stack := v :: rest, altstack := alt, outputs := out, props := pr, preimage := pre }
  change match serializeStateFieldChecked p v with
    | .ok bs =>
        ∃ v', asBytesNum? v' = some bs ∧
          (statePropNeedsWidthCheck p.type = false ∨ (∃ b, v = .vBytes b) → v' = .vBytes bs) ∧
          runOps (stateFieldCheckOps p.type ++ stateFieldConvOpsStruct p.type) s0 =
            .ok { s0 with stack := v' :: rest }
    | .error _ =>
        ∃ e, runOps (stateFieldCheckOps p.type ++ stateFieldConvOpsStruct p.type) s0 = .error e
  have hWidthCase : ∀ (w : Nat),
      match (match valueAsBytesNum? v with
             | none => .error (.typeError "OP_SIZE expects bytes")
             | some bs => if bs.size ≠ w then .error .assertFailed else .ok bs : EvalResult ByteArray) with
      | .ok bs =>
          ∃ v', asBytesNum? v' = some bs ∧
            ((true = false ∨ ∃ b, v = .vBytes b) → v' = .vBytes bs) ∧
            runOps [.opcode "OP_SIZE", .push (.bigint (Int.ofNat w)), .opcode "OP_NUMEQUALVERIFY"] s0 =
              .ok { s0 with stack := v' :: rest }
      | .error _ =>
          ∃ e, runOps [.opcode "OP_SIZE", .push (.bigint (Int.ofNat w)), .opcode "OP_NUMEQUALVERIFY"] s0 = .error e := by
    intro w
    have hW := runOps_widthCheck w v rest s0 rfl
    cases hVB : valueAsBytesNum? v with
    | none =>
        have hB : asBytesNum? v = none := by rwa [← valueAsBytesNum?_eq_asBytesNum?]
        simp only [hB] at hW
        simpa [show Int.ofNat w = (w : Int) from rfl] using hW
    | some bs =>
        dsimp only
        have hB : asBytesNum? v = some bs := by rwa [← valueAsBytesNum?_eq_asBytesNum?]
        simp only [hB] at hW
        by_cases hEq : bs.size = w
        · rw [if_neg (fun h => h hEq)]
          simp only [hEq, ↓reduceIte] at hW
          refine ⟨v, hB, ?_, by simpa [s0, show Int.ofNat w = (w : Int) from rfl] using hW⟩
          rintro (hF | ⟨b, hv⟩)
          · cases hF
          · subst hv; simp [asBytesNum?, asBytes?] at hB; rw [hB]
        · rw [if_pos hEq]
          simp only [hEq, ↓reduceIte] at hW
          simpa [show Int.ofNat w = (w : Int) from rfl] using hW
  have hNumCase : ∀ (w : Nat),
      match (match valueAsNum? v with
             | none => .error (.typeError "OP_NUM2BIN expects numeric")
             | some i => match num2binEncode? i w with
                         | some bs => .ok bs
                         | none => .error (.typeError "OP_NUM2BIN: overflow") : EvalResult ByteArray) with
      | .ok bs =>
          ∃ v', asBytesNum? v' = some bs ∧
            ((True ∨ ∃ b, v = .vBytes b) → v' = .vBytes bs) ∧
            runOps [.push (.bigint (Int.ofNat w)), .opcode "OP_NUM2BIN"] s0 =
              .ok { s0 with stack := v' :: rest }
      | .error _ =>
          ∃ e, runOps [.push (.bigint (Int.ofNat w)), .opcode "OP_NUM2BIN"] s0 = .error e := by
    intro w
    have hNN : ¬((w : Int) < 0) := by omega
    have hTN : (w : Int).toNat = w := rfl
    rw [show Int.ofNat w = (w : Int) from rfl]
    cases hVN : valueAsNum? v with
    | none =>
        have hN : asNum? v = none := by rwa [← valueAsNum?_eq_asNum?]
        exact ⟨EvalError.typeError "OP_NUM2BIN expects int value and size", by
          simp [s0, runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?, hN]⟩
    | some i =>
        have hN : asNum? v = some i := by rwa [← valueAsNum?_eq_asNum?]
        dsimp only
        cases hEnc : num2binEncode? i w with
        | none =>
            exact ⟨EvalError.unsupported "OP_NUM2BIN: value does not fit target size", by
              simp [s0, runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
                asNum?_vBigint, hNN, hTN, hN, hEnc]⟩
        | some bs =>
            exact ⟨.vBytes bs, rfl, fun _ => rfl, by
              simp [s0, runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
                asNum?_vBigint, hNN, hTN, hN, hEnc]⟩
  unfold serializeStateFieldChecked
  cases hT : p.type with
  | pubKey =>
      simp only [statePropNeedsWidthCheck, stateFieldCheckOps, stateFieldConvOpsStruct,
        Lower.propTypeIsNumeric, Lower.propTypeFixedSize, statePropFixedSize,
        Bool.false_eq_true, ↓reduceIte, List.append_nil]
      exact hWidthCase 33
  | addr =>
      simp only [statePropNeedsWidthCheck, stateFieldCheckOps, stateFieldConvOpsStruct,
        Lower.propTypeIsNumeric, Lower.propTypeFixedSize, statePropFixedSize,
        Bool.false_eq_true, ↓reduceIte, List.append_nil]
      exact hWidthCase 20
  | ripemd160 =>
      simp only [statePropNeedsWidthCheck, stateFieldCheckOps, stateFieldConvOpsStruct,
        Lower.propTypeIsNumeric, Lower.propTypeFixedSize, statePropFixedSize,
        Bool.false_eq_true, ↓reduceIte, List.append_nil]
      exact hWidthCase 20
  | sha256 =>
      simp only [statePropNeedsWidthCheck, stateFieldCheckOps, stateFieldConvOpsStruct,
        Lower.propTypeIsNumeric, Lower.propTypeFixedSize, statePropFixedSize,
        Bool.false_eq_true, ↓reduceIte, List.append_nil]
      exact hWidthCase 32
  | point =>
      simp only [statePropNeedsWidthCheck, stateFieldCheckOps, stateFieldConvOpsStruct,
        Lower.propTypeIsNumeric, Lower.propTypeFixedSize, statePropFixedSize,
        Bool.false_eq_true, ↓reduceIte, List.append_nil]
      exact hWidthCase 64
  | p256Point =>
      simp only [statePropNeedsWidthCheck, stateFieldCheckOps, stateFieldConvOpsStruct,
        Lower.propTypeIsNumeric, Lower.propTypeFixedSize, statePropFixedSize,
        Bool.false_eq_true, ↓reduceIte, List.append_nil]
      exact hWidthCase 64
  | p384Point =>
      simp only [statePropNeedsWidthCheck, stateFieldCheckOps, stateFieldConvOpsStruct,
        Lower.propTypeIsNumeric, Lower.propTypeFixedSize, statePropFixedSize,
        Bool.false_eq_true, ↓reduceIte, List.append_nil]
      exact hWidthCase 96
  | bigint =>
      simp only [statePropNeedsWidthCheck, statePropIsNumeric, stateFieldCheckOps,
        stateFieldConvOpsStruct, Lower.propTypeIsNumeric, Lower.propTypeFixedSize,
        statePropFixedSize, Bool.false_eq_true, ↓reduceIte, List.nil_append]
      exact hNumCase 8
  | bool =>
      simp only [statePropNeedsWidthCheck, statePropIsNumeric, stateFieldCheckOps,
        stateFieldConvOpsStruct, Lower.propTypeIsNumeric, Lower.propTypeFixedSize,
        statePropFixedSize, Bool.false_eq_true, ↓reduceIte, List.nil_append]
      exact hNumCase 1
  | rabinSig =>
      simp only [statePropNeedsWidthCheck, statePropIsNumeric, stateFieldCheckOps,
        stateFieldConvOpsStruct, Lower.propTypeIsNumeric, Lower.propTypeFixedSize,
        statePropFixedSize, Bool.false_eq_true, ↓reduceIte, List.nil_append]
      exact hNumCase 8
  | rabinPubKey =>
      simp only [statePropNeedsWidthCheck, statePropIsNumeric, stateFieldCheckOps,
        stateFieldConvOpsStruct, Lower.propTypeIsNumeric, Lower.propTypeFixedSize,
        statePropFixedSize, Bool.false_eq_true, ↓reduceIte, List.nil_append]
      exact hNumCase 8
  | byteString =>
      simp only [statePropNeedsWidthCheck, statePropIsNumeric, Bool.false_eq_true, ↓reduceIte,
        stateFieldCheckOps, stateFieldConvOpsStruct, Lower.propTypeIsNumeric, List.nil_append]
      cases hVB : valueAsBytesNum? v with
      | none =>
          have hB : asBytesNum? v = none := by rwa [← valueAsBytesNum?_eq_asBytesNum?]
          exact ⟨EvalError.typeError "OP_SIZE: not bytes", by
            simp [s0, pushDataEncodeOpsStruct, runOps, stepNonIf, runOpcode, hB]⟩
      | some bs =>
          dsimp only
          have hB : asBytesNum? v = some bs := by rwa [← valueAsBytesNum?_eq_asBytesNum?]
          have hPD := runOps_pushDataEncodeOpsStruct v bs rest s0 hB rfl
          cases hEnc : encodePushDataChecked bs with
          | error e => simp only [hEnc] at hPD; exact hPD
          | ok outBs => simp only [hEnc] at hPD; exact ⟨.vBytes outBs, rfl, fun _ => rfl, hPD⟩
  | sig | sigHashPreimage | array _ =>
      simp [hT, isValidStatePropType] at hValid

/-! ## 4. `get_state_script` Public Spec & Structuring (Zero Edits to `Lower.lean`) -/

/-- Public mirror of `Lower.getStateScriptPropLive` (definitionally identical,
allowing compositional proofs without modifying `Stack/Lower.lean`). -/
def getStateScriptPropLiveSpec (outerProtected : List String)
    (sm : StackMap) (prop : ANFProperty) : (List StackOp × StackMap) :=
  let opc (s : String) : StackOp := .opcode s
  let push (n : Int) : StackOp := .push (.bigint n)
  let (load, sm1) :=
    match sm.depth? prop.name with
    | some _ =>
        let consume := !Lower.listContains outerProtected prop.name
        Lower.bringToTop sm prop.name consume
    | none =>
        let pushed : List StackOp :=
          match prop.initialValue with
          | some iv => [Lower.pushInitialValue iv]
          | none    => [push 0]
        (pushed, sm.push prop.name)
  let check : List StackOp :=
    match prop.type with
    | .pubKey | .addr | .ripemd160 | .sha256 | .point | .p256Point | .p384Point =>
        [opc "OP_SIZE", push (Int.ofNat (Lower.propTypeFixedSize prop.type)),
         opc "OP_NUMEQUALVERIFY"]
    | _ => []
  let conv : List StackOp :=
    if Lower.propTypeIsNumeric prop.type then
      [push (Int.ofNat (Lower.propTypeFixedSize prop.type)), opc "OP_NUM2BIN"]
    else if prop.type = .byteString then
      Lower.pushDataEncodeOps
    else
      []
  let smPostConv : StackMap :=
    if Lower.propTypeIsNumeric prop.type then (sm1.popN 1).push "_conv"
    else
      match sm1 with
      | _ :: rest => "_conv" :: rest
      | []        => ["_conv"]
  (load ++ check ++ conv, smPostConv)

/-- Structured counterpart of `getStateScriptPropLiveSpec`. -/
def getStateScriptPropLiveStruct (outerProtected : List String)
    (sm : StackMap) (prop : ANFProperty) : (List StackOp × StackMap) :=
  let (load, sm1) :=
    match sm.depth? prop.name with
    | some _ =>
        let consume := !Lower.listContains outerProtected prop.name
        Lower.bringToTop sm prop.name consume
    | none =>
        let pushed : List StackOp :=
          match prop.initialValue with
          | some iv => [Lower.pushInitialValue iv]
          | none    => [.push (.bigint 0)]
        (pushed, sm.push prop.name)
  let check := stateFieldCheckOps prop.type
  let conv := stateFieldConvOpsStruct prop.type
  let smPostConv : StackMap :=
    if Lower.propTypeIsNumeric prop.type then (sm1.popN 1).push "_conv"
    else
      match sm1 with
      | _ :: rest => "_conv" :: rest
      | []        => ["_conv"]
  (load ++ check ++ conv, smPostConv)

/-- Public mirror of `Lower.lowerGetStateScriptOpsLive` (definitionally identical). -/
def lowerGetStateScriptOpsLiveSpec (sm : StackMap) (bindingName : String)
    (props : List ANFProperty) (outerProtected : List String) : (List StackOp × StackMap) :=
  let stateProps := props.filter (fun p => !p.readonly)
  match stateProps with
  | [] => ([.push (.bytes (ByteArray.mk #[]))], sm.push bindingName)
  | first :: rest =>
      let (firstOps, sm1) := getStateScriptPropLiveSpec outerProtected sm first
      let foldStep (acc : List StackOp × StackMap) (p : ANFProperty) : List StackOp × StackMap :=
        let (accOps, accSm) := acc
        let (pOps, smP) := getStateScriptPropLiveSpec outerProtected accSm p
        let smCat := (smP.popN 2).push "_acc"
        (accOps ++ pOps ++ [.opcode "OP_CAT"], smCat)
      let (restOps, smRest) := rest.foldl (init := (firstOps, sm1)) foldStep
      let smFinal : StackMap :=
        match smRest with
        | _ :: tl => bindingName :: tl
        | []      => [bindingName]
      (restOps, smFinal)

/-- Structured counterpart of `Lower.lowerGetStateScriptOpsLive`. -/
def lowerGetStateScriptOpsLiveStruct (sm : StackMap) (bindingName : String)
    (props : List ANFProperty) (outerProtected : List String) : (List StackOp × StackMap) :=
  let stateProps := props.filter (fun p => !p.readonly)
  match stateProps with
  | [] => ([.push (.bytes (ByteArray.mk #[]))], sm.push bindingName)
  | first :: rest =>
      let (firstOps, sm1) := getStateScriptPropLiveStruct outerProtected sm first
      let foldStep (acc : List StackOp × StackMap) (p : ANFProperty) : List StackOp × StackMap :=
        let (accOps, accSm) := acc
        let (pOps, smP) := getStateScriptPropLiveStruct outerProtected accSm p
        let smCat := (smP.popN 2).push "_acc"
        (accOps ++ pOps ++ [.opcode "OP_CAT"], smCat)
      let (restOps, smRest) := rest.foldl (init := (firstOps, sm1)) foldStep
      let smFinal : StackMap :=
        match smRest with
        | _ :: tl => bindingName :: tl
        | []      => [bindingName]
      (restOps, smFinal)

/-- Exact definitional equality between `Lower.lowerGetStateScriptOpsLive` (which
calls the `private` helper `getStateScriptPropLive`) and our public
`lowerGetStateScriptOpsLiveSpec`, proved by `rfl` with zero edits to `Stack/Lower.lean`. -/
theorem lowerGetStateScriptOpsLive_eq_spec (sm : StackMap) (bindingName : String)
    (props : List ANFProperty) (ci : Nat) (lu : List (String × Nat))
    (outerProtected : List String) :
    Lower.lowerGetStateScriptOpsLive sm bindingName props ci lu outerProtected =
      lowerGetStateScriptOpsLiveSpec sm bindingName props outerProtected := rfl

theorem structureFlatIfs_getStateScriptPropLiveSpec (outerProtected : List String)
    (sm : StackMap) (prop : ANFProperty) :
    structureFlatIfs (getStateScriptPropLiveSpec outerProtected sm prop).1 =
      some (getStateScriptPropLiveStruct outerProtected sm prop).1 ∧
    (getStateScriptPropLiveSpec outerProtected sm prop).2 =
      (getStateScriptPropLiveStruct outerProtected sm prop).2 := by
  unfold getStateScriptPropLiveSpec getStateScriptPropLiveStruct
  dsimp only
  constructor
  · rw [List.append_assoc, List.append_assoc]
    apply structureFlatIfs_append
    · apply structureFlatIfs_of_noFlatIfTokens
      cases sm.depth? prop.name with
      | some _ => exact noFlatIfTokens_bringToTop _ _ _
      | none =>
          cases prop.initialValue with
          | none => simp [noFlatIfTokens]
          | some iv => cases iv <;> simp [Lower.pushInitialValue, noFlatIfTokens]
    · have hChk :
          (match prop.type with
            | .pubKey | .addr | .ripemd160 | .sha256 | .point | .p256Point | .p384Point =>
                [.opcode "OP_SIZE", .push (.bigint (Int.ofNat (Lower.propTypeFixedSize prop.type))),
                 .opcode "OP_NUMEQUALVERIFY"]
            | _ => []) = stateFieldCheckOps prop.type := rfl
      have hConv :
          (if Lower.propTypeIsNumeric prop.type then
              [.push (.bigint (Int.ofNat (Lower.propTypeFixedSize prop.type))), .opcode "OP_NUM2BIN"]
           else if prop.type = .byteString then
              Lower.pushDataEncodeOps
           else []) = stateFieldConvOpsRaw prop.type := by
        cases prop.type <;> rfl
      rw [hChk, hConv]
      exact structureFlatIfs_stateFieldCheckConv prop.type
  · rfl

theorem structureFlatIfs_lowerGetStateScriptOpsLive (sm : StackMap) (bindingName : String)
    (props : List ANFProperty) (ci : Nat) (lu : List (String × Nat))
    (outerProtected : List String) :
    structureFlatIfs (Lower.lowerGetStateScriptOpsLive sm bindingName props ci lu outerProtected).1 =
      some (lowerGetStateScriptOpsLiveStruct sm bindingName props outerProtected).1 ∧
    (Lower.lowerGetStateScriptOpsLive sm bindingName props ci lu outerProtected).2 =
      (lowerGetStateScriptOpsLiveStruct sm bindingName props outerProtected).2 := by
  rw [lowerGetStateScriptOpsLive_eq_spec]
  unfold lowerGetStateScriptOpsLiveSpec lowerGetStateScriptOpsLiveStruct
  cases props.filter (fun p => !p.readonly) with
  | nil =>
      exact ⟨structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens]), rfl⟩
  | cons first rest =>
      dsimp only
      have hFirst := structureFlatIfs_getStateScriptPropLiveSpec outerProtected sm first
      have hFold :
          ∀ (ps : List ANFProperty) (opsRaw opsStr : List StackOp) (accSm : StackMap),
            structureFlatIfs opsRaw = some opsStr →
            let resRaw := ps.foldl (init := (opsRaw, accSm)) fun acc p =>
              let (pOps, smP) := getStateScriptPropLiveSpec outerProtected acc.2 p
              (acc.1 ++ pOps ++ [.opcode "OP_CAT"], (smP.popN 2).push "_acc")
            let resStr := ps.foldl (init := (opsStr, accSm)) fun acc p =>
              let (pOps, smP) := getStateScriptPropLiveStruct outerProtected acc.2 p
              (acc.1 ++ pOps ++ [.opcode "OP_CAT"], (smP.popN 2).push "_acc")
            structureFlatIfs resRaw.1 = some resStr.1 ∧ resRaw.2 = resStr.2 := by
        intro ps
        induction ps with
        | nil => intro opsRaw opsStr accSm hS; exact ⟨hS, rfl⟩
        | cons p tl ih =>
            intro opsRaw opsStr accSm hS
            simp only [List.foldl_cons]
            have hP := structureFlatIfs_getStateScriptPropLiveSpec outerProtected accSm p
            have hCat : structureFlatIfs ([.opcode "OP_CAT"] : List StackOp) = some [.opcode "OP_CAT"] :=
              structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
            have hNext := structureFlatIfs_append (structureFlatIfs_append hS hP.1) hCat
            rw [← hP.2]
            exact ih _ _ _ hNext
      have hAll := hFold rest
        (getStateScriptPropLiveSpec outerProtected sm first).1
        (getStateScriptPropLiveStruct outerProtected sm first).1
        (getStateScriptPropLiveSpec outerProtected sm first).2
        hFirst.1
      rw [← hFirst.2]
      exact ⟨hAll.1, by rw [hAll.2]⟩

/-! ## 5. `add_output`, `add_raw_output`, `computeStateOutput`, `buildChangeOutput` Structuring -/

/-- Structured counterpart of `Lower.addOutputStateValuesLive`. -/
def addOutputStateValuesLiveStruct (currentIndex : Nat)
    (lastUses : List (String × Nat)) (outerProtected : List String)
    (allOperands : List String) :
    StackMap → List String → List ANFProperty → (List StackOp × StackMap)
  | sm, [], _ => ([], sm)
  | sm, _, [] => ([], sm)
  | sm, v :: vs, p :: ps =>
      let (load, sm1) := Lower.loadRefOperand sm v allOperands currentIndex lastUses outerProtected
      let check := stateFieldCheckOps p.type
      let conv := stateFieldConvOpsStruct p.type
      let smAfterConv := if Lower.propTypeIsNumeric p.type then (sm1.popN 1).push "_conv" else sm1
      let smAfterCat := (smAfterConv.popN 2).push "_acc"
      let (restOps, smRest) :=
        addOutputStateValuesLiveStruct currentIndex lastUses outerProtected allOperands smAfterCat vs ps
      (load ++ check ++ conv ++ [.opcode "OP_CAT"] ++ restOps, smRest)

theorem structureFlatIfs_addOutputStateValuesLive
    (ci : Nat) (lu : List (String × Nat)) (outerProtected allOperands : List String) :
    ∀ (sm : StackMap) (vs : List String) (ps : List ANFProperty),
      structureFlatIfs (Lower.addOutputStateValuesLive ci lu outerProtected allOperands sm vs ps).1 =
        some (addOutputStateValuesLiveStruct ci lu outerProtected allOperands sm vs ps).1 ∧
      (Lower.addOutputStateValuesLive ci lu outerProtected allOperands sm vs ps).2 =
        (addOutputStateValuesLiveStruct ci lu outerProtected allOperands sm vs ps).2
  | sm, [], _ => ⟨structureFlatIfs_of_noFlatIfTokens (by simp [Lower.addOutputStateValuesLive, noFlatIfTokens]), rfl⟩
  | sm, _ :: _, [] => ⟨structureFlatIfs_of_noFlatIfTokens (by simp [Lower.addOutputStateValuesLive, noFlatIfTokens]), rfl⟩
  | sm, v :: vs, p :: ps => by
      unfold Lower.addOutputStateValuesLive addOutputStateValuesLiveStruct
      dsimp only
      let sm1 := (Lower.loadRefOperand sm v allOperands ci lu outerProtected).2
      let smAfterConv := if Lower.propTypeIsNumeric p.type then (sm1.popN 1).push "_conv" else sm1
      let smAfterCat := (smAfterConv.popN 2).push "_acc"
      have ih := structureFlatIfs_addOutputStateValuesLive ci lu outerProtected allOperands smAfterCat vs ps
      refine ⟨?_, ih.2⟩
      have hLoad := structureFlatIfs_of_noFlatIfTokens
        (noFlatIfTokens_loadRefOperand sm v allOperands ci lu outerProtected)
      have hCC := structureFlatIfs_stateFieldCheckConv p.type
      have hCat : structureFlatIfs ([.opcode "OP_CAT"] : List StackOp) = some [.opcode "OP_CAT"] :=
        structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
      have hStep := structureFlatIfs_append (structureFlatIfs_append hLoad hCC) (structureFlatIfs_append hCat ih.1)
      change structureFlatIfs
          ((Lower.loadRefOperand sm v allOperands ci lu outerProtected).1 ++
            stateFieldCheckOps p.type ++ stateFieldConvOpsRaw p.type ++
            [.opcode "OP_CAT"] ++
            (Lower.addOutputStateValuesLive ci lu outerProtected allOperands smAfterCat vs ps).1) =
        some
          ((Lower.loadRefOperand sm v allOperands ci lu outerProtected).1 ++
            stateFieldCheckOps p.type ++ stateFieldConvOpsStruct p.type ++
            [.opcode "OP_CAT"] ++
            (addOutputStateValuesLiveStruct ci lu outerProtected allOperands smAfterCat vs ps).1)
      simpa [List.append_assoc] using hStep

/-- Structured counterpart of `Lower.lowerAddOutputOpsLive`. -/
def lowerAddOutputOpsLiveStruct (sm : StackMap) (bindingName : String)
    (satoshis : String) (stateValues : List String)
    (props : List ANFProperty) (currentIndex : Nat)
    (lastUses : List (String × Nat)) (outerProtected : List String) : (List StackOp × StackMap) :=
  let stateProps := props.filter (fun p => !p.readonly)
  let outputOperands : List String := satoshis :: stateValues
  let (s1, sm1) := Lower.bringToTop sm "_codePart" false
  let s2 : List StackOp :=
    if Lower.hasStateSection props then [.push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT"] else []
  let smAcc := (sm1.popN 1).push "_acc"
  let (s3, sm3) :=
    addOutputStateValuesLiveStruct currentIndex lastUses outerProtected outputOperands smAcc stateValues stateProps
  let s4 : List StackOp := [.opcode "OP_SIZE"] ++ varintEncodingOpsStruct
  let smAfterVarint := sm3.push "_varint"
  let s5 : List StackOp := [.swap, .opcode "OP_CAT"]
  let smAfterS5 := smAfterVarint.popN 1
  let (s6Load, sm6) :=
    Lower.loadRefOperand smAfterS5 satoshis outputOperands currentIndex lastUses outerProtected
  let s6Ops : List StackOp := [.push (.bigint 8), .opcode "OP_NUM2BIN", .swap, .opcode "OP_CAT"]
  let smFinal := (sm6.popN 2).push bindingName
  (s1 ++ s2 ++ s3 ++ s4 ++ s5 ++ s6Load ++ s6Ops, smFinal)

theorem structureFlatIfs_lowerAddOutputOpsLive (sm : StackMap) (bindingName : String)
    (satoshis : String) (stateValues : List String) (props : List ANFProperty)
    (ci : Nat) (lu : List (String × Nat)) (outerProtected : List String) :
    structureFlatIfs (Lower.lowerAddOutputOpsLive sm bindingName satoshis stateValues props ci lu outerProtected).1 =
      some (lowerAddOutputOpsLiveStruct sm bindingName satoshis stateValues props ci lu outerProtected).1 ∧
    (Lower.lowerAddOutputOpsLive sm bindingName satoshis stateValues props ci lu outerProtected).2 =
      (lowerAddOutputOpsLiveStruct sm bindingName satoshis stateValues props ci lu outerProtected).2 := by
  unfold Lower.lowerAddOutputOpsLive lowerAddOutputOpsLiveStruct
  dsimp only
  have hS3 := structureFlatIfs_addOutputStateValuesLive ci lu outerProtected
    (satoshis :: stateValues) (((Lower.bringToTop sm "_codePart" false).2.popN 1).push "_acc")
    stateValues (props.filter (fun p => !p.readonly))
  rw [hS3.2]
  refine ⟨?_, rfl⟩
  apply structureFlatIfs_append
  · apply structureFlatIfs_append
    · apply structureFlatIfs_append
      · apply structureFlatIfs_append
        · apply structureFlatIfs_append
          · apply structureFlatIfs_append
            · exact structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_bringToTop sm "_codePart" false)
            · exact structureFlatIfs_of_noFlatIfTokens (by cases Lower.hasStateSection props <;> simp [noFlatIfTokens])
          · exact hS3.1
        · apply structureFlatIfs_append
          · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
          · exact structureFlatIfs_varintEncodingOps
      · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
    · exact structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_loadRefOperand _ satoshis _ ci lu outerProtected)
  · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])

/-- Structured counterpart of `Lower.lowerAddRawOutputOpsLive`. -/
def lowerAddRawOutputOpsLiveStruct (sm : StackMap) (bindingName : String)
    (satoshis scriptBytes : String) (currentIndex : Nat)
    (lastUses : List (String × Nat)) (outerProtected : List String) : (List StackOp × StackMap) :=
  let rawOperands : List String := [satoshis, scriptBytes]
  let (s1, sm1) := Lower.loadRefOperand sm scriptBytes rawOperands currentIndex lastUses outerProtected
  let s2 := [.opcode "OP_SIZE"] ++ varintEncodingOpsStruct
  let smAfterVarint := sm1.push "_varint"
  let s3 := [.swap, .opcode "OP_CAT"]
  let smAfterS3 := smAfterVarint.popN 1
  let (s4Load, sm4) := Lower.loadRefOperand smAfterS3 satoshis rawOperands currentIndex lastUses outerProtected
  let s4 := s4Load ++ [.push (.bigint 8), .opcode "OP_NUM2BIN", .swap, .opcode "OP_CAT"]
  let smFinal := (sm4.popN 2).push bindingName
  (s1 ++ s2 ++ s3 ++ s4, smFinal)

theorem structureFlatIfs_lowerAddRawOutputOpsLive (sm : StackMap) (bindingName : String)
    (satoshis scriptBytes : String) (ci : Nat) (lu : List (String × Nat))
    (outerProtected : List String) :
    structureFlatIfs (Lower.lowerAddRawOutputOpsLive sm bindingName satoshis scriptBytes ci lu outerProtected).1 =
      some (lowerAddRawOutputOpsLiveStruct sm bindingName satoshis scriptBytes ci lu outerProtected).1 ∧
    (Lower.lowerAddRawOutputOpsLive sm bindingName satoshis scriptBytes ci lu outerProtected).2 =
      (lowerAddRawOutputOpsLiveStruct sm bindingName satoshis scriptBytes ci lu outerProtected).2 := by
  unfold Lower.lowerAddRawOutputOpsLive lowerAddRawOutputOpsLiveStruct
  dsimp only
  refine ⟨?_, rfl⟩
  apply structureFlatIfs_append
  · apply structureFlatIfs_append
    · apply structureFlatIfs_append
      · exact structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_loadRefOperand sm scriptBytes _ ci lu outerProtected)
      · apply structureFlatIfs_append
        · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
        · exact structureFlatIfs_varintEncodingOps
    · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
  · apply structureFlatIfs_append
    · exact structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_loadRefOperand _ satoshis _ ci lu outerProtected)
    · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])

/-- Structured counterpart of `Lower.lowerComputeStateOutputOps`. -/
def lowerComputeStateOutputOpsStruct (sm : StackMap) (bindingName : String)
    (preimage stateBytes newAmount : String) (currentIndex : Nat)
    (lastUses : List (String × Nat)) (outerProtected : List String)
    (hasState : Bool := true) : (List StackOp × StackMap) :=
  let csoOperands : List String := [preimage, stateBytes, newAmount]
  let (sA, smA) := Lower.loadRefOperand sm preimage csoOperands currentIndex lastUses outerProtected
  let sA' := sA ++ [.drop]
  let smA' := smA.popN 1
  let (sB, smB) := Lower.loadRefOperand smA' newAmount csoOperands currentIndex lastUses outerProtected
  let sB' := sB ++ [.push (.bigint 8), .opcode "OP_NUM2BIN", .opcode "OP_TOALTSTACK"]
  let smB' := smB.popN 1
  let (sC, smC) := Lower.loadRefOperand smB' stateBytes csoOperands currentIndex lastUses outerProtected
  let (sD, smD) := Lower.bringToTop smC "_codePart" false
  let sE : List StackOp :=
    if hasState then [.push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT"] else []
  let smE := (smD.popN 1).push "_codeRet"
  let sF : List StackOp := [.swap, .opcode "OP_CAT"]
  let smF := smE.popN 1
  let sG : List StackOp := [.opcode "OP_SIZE"] ++ varintEncodingOpsStruct
  let smG := smF.push "_varint"
  let sH : List StackOp := [.swap, .opcode "OP_CAT"]
  let smH := smG.popN 1
  let sI : List StackOp := [.opcode "OP_FROMALTSTACK", .swap, .opcode "OP_CAT"]
  let smFinal := (smH.popN 1).push bindingName
  (sA' ++ sB' ++ sC ++ sD ++ sE ++ sF ++ sG ++ sH ++ sI, smFinal)

theorem structureFlatIfs_lowerComputeStateOutputOps (sm : StackMap) (bindingName : String)
    (preimage stateBytes newAmount : String) (ci : Nat)
    (lu : List (String × Nat)) (outerProtected : List String) (hasState : Bool := true) :
    structureFlatIfs (Lower.lowerComputeStateOutputOps sm bindingName preimage stateBytes newAmount ci lu outerProtected hasState).1 =
      some (lowerComputeStateOutputOpsStruct sm bindingName preimage stateBytes newAmount ci lu outerProtected hasState).1 ∧
    (Lower.lowerComputeStateOutputOps sm bindingName preimage stateBytes newAmount ci lu outerProtected hasState).2 =
      (lowerComputeStateOutputOpsStruct sm bindingName preimage stateBytes newAmount ci lu outerProtected hasState).2 := by
  unfold Lower.lowerComputeStateOutputOps lowerComputeStateOutputOpsStruct
  dsimp only
  refine ⟨?_, rfl⟩
  apply structureFlatIfs_append
  · apply structureFlatIfs_append
    · apply structureFlatIfs_append
      · apply structureFlatIfs_append
        · apply structureFlatIfs_append
          · apply structureFlatIfs_append
            · apply structureFlatIfs_append
              · apply structureFlatIfs_append
                · apply structureFlatIfs_append
                  · exact structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_loadRefOperand sm preimage _ ci lu outerProtected)
                  · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
                · apply structureFlatIfs_append
                  · exact structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_loadRefOperand _ newAmount _ ci lu outerProtected)
                  · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
              · exact structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_loadRefOperand _ stateBytes _ ci lu outerProtected)
            · exact structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_bringToTop _ "_codePart" false)
          · exact structureFlatIfs_of_noFlatIfTokens (by cases hasState <;> simp [noFlatIfTokens])
        · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
      · apply structureFlatIfs_append
        · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
        · exact structureFlatIfs_varintEncodingOps
    · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
  · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])

/-- Structured counterpart of `Lower.lowerComputeStateOutputHashOps` (Wave 84 / F-0052). -/
def lowerComputeStateOutputHashOpsStruct (sm : StackMap) (bindingName : String)
    (preimage stateBytes : String) (currentIndex : Nat)
    (lastUses : List (String × Nat)) (outerProtected : List String)
    (hasState : Bool := true) : (List StackOp × StackMap) :=
  let opc (s : String) : StackOp := .opcode s
  let push (n : Int) : StackOp := .push (.bigint n)
  let (sA, smA) := Lower.loadRefOperand sm stateBytes [preimage, stateBytes] currentIndex lastUses outerProtected
  let (sB, smB) := Lower.loadRefOperand smA preimage [preimage, stateBytes] currentIndex lastUses outerProtected
  let sC : List StackOp :=
    [opc "OP_SIZE", push 52, opc "OP_SUB", opc "OP_SPLIT", .nip,
     push 8, opc "OP_SPLIT", .drop]
  let smC := (smB.popN 1).push "_amount"
  let sD : List StackOp := [opc "OP_TOALTSTACK"]
  let smD := smC.popN 1
  let (sE, smE) := Lower.bringToTop smD "_codePart" false
  let sF : List StackOp :=
    if hasState then [.push (.bytes (ByteArray.mk #[0x6a])), opc "OP_CAT"] else []
  let smF := (smE.popN 1).push "_codeRet"
  let sG : List StackOp := [.swap, opc "OP_CAT"]
  let smG := smF.popN 1
  let sH : List StackOp := [opc "OP_SIZE"] ++ varintEncodingOpsStruct
  let smH := smG.push "_varint"
  let sI : List StackOp := [.swap, opc "OP_CAT"]
  let smI := smH.popN 1
  let sJ : List StackOp := [opc "OP_FROMALTSTACK", .swap, opc "OP_CAT"]
  let sK : List StackOp := [opc "OP_HASH256"]
  let smFinal := (smI.popN 1).push bindingName
  (sA ++ sB ++ sC ++ sD ++ sE ++ sF ++ sG ++ sH ++ sI ++ sJ ++ sK, smFinal)

theorem structureFlatIfs_lowerComputeStateOutputHashOps (sm : StackMap) (bindingName : String)
    (preimage stateBytes : String) (ci : Nat)
    (lu : List (String × Nat)) (outerProtected : List String) (hasState : Bool := true) :
    structureFlatIfs (Lower.lowerComputeStateOutputHashOps sm bindingName preimage stateBytes ci lu outerProtected hasState).1 =
      some (lowerComputeStateOutputHashOpsStruct sm bindingName preimage stateBytes ci lu outerProtected hasState).1 ∧
    (Lower.lowerComputeStateOutputHashOps sm bindingName preimage stateBytes ci lu outerProtected hasState).2 =
      (lowerComputeStateOutputHashOpsStruct sm bindingName preimage stateBytes ci lu outerProtected hasState).2 := by
  unfold Lower.lowerComputeStateOutputHashOps lowerComputeStateOutputHashOpsStruct
  dsimp only
  refine ⟨?_, rfl⟩
  apply structureFlatIfs_append
  · apply structureFlatIfs_append
    · apply structureFlatIfs_append
      · apply structureFlatIfs_append
        · apply structureFlatIfs_append
          · apply structureFlatIfs_append
            · apply structureFlatIfs_append
              · apply structureFlatIfs_append
                · apply structureFlatIfs_append
                  · apply structureFlatIfs_append
                    · exact structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_loadRefOperand sm stateBytes _ ci lu outerProtected)
                    · exact structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_loadRefOperand _ preimage _ ci lu outerProtected)
                  · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
                · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
              · exact structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_bringToTop _ "_codePart" false)
            · exact structureFlatIfs_of_noFlatIfTokens (by cases hasState <;> simp [noFlatIfTokens])
          · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
        · apply structureFlatIfs_append
          · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
          · exact structureFlatIfs_varintEncodingOps
      · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
    · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
  · exact structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])

theorem noFlatIfTokens_lowerBuildChangeOutputOps (sm : StackMap) (bindingName : String)
    (pkh amount : String) (ci : Nat) (lu : List (String × Nat))
    (outerProtected : List String) :
    noFlatIfTokens (Lower.lowerBuildChangeOutputOps sm bindingName pkh amount ci lu outerProtected).1 = true := by
  unfold Lower.lowerBuildChangeOutputOps
  simp [noFlatIfTokens_append, noFlatIfTokens_loadRefOperand, noFlatIfTokens]

/-! ## 6. Variable-Length `deserialize_state` (`deserializeVarFieldsStruct`) -/

/-- Structured `.ifOp` form of `Lower.deserializeVarFieldNonFinal`. -/
def deserializeVarFieldNonFinalStruct (prop : ANFProperty) : List StackOp :=
  let opc (s : String) : StackOp := .opcode s
  let push (n : Int) : StackOp := .push (.bigint n)
  match prop.type with
  | .byteString => pushDataDecodeOpsStruct
  | _ =>
      let size := Lower.propTypeFixedSize prop.type
      let conv : List StackOp :=
        if Lower.propTypeIsNumeric prop.type then [opc "OP_BIN2NUM"] else []
      [push (Int.ofNat size), opc "OP_SPLIT", .swap] ++ conv ++ [.swap]

/-- Structured `.ifOp` form of `Lower.deserializeVarFieldFinal`. -/
def deserializeVarFieldFinalStruct (prop : ANFProperty) : List StackOp :=
  let opc (s : String) : StackOp := .opcode s
  match prop.type with
  | .byteString => pushDataDecodeOpsStruct ++ Lower.assertStateConsumedOps
  | _ =>
      let size := Lower.propTypeFixedSize prop.type
      [.push (.bigint (Int.ofNat size)), opc "OP_SPLIT"] ++ Lower.assertStateConsumedOps ++
        (if Lower.propTypeIsNumeric prop.type then [opc "OP_BIN2NUM"] else [])

/-- Structured `.ifOp` form of `Lower.deserializeVarFields`. -/
def deserializeVarFieldsStruct : List ANFProperty → List StackOp
  | [] => []
  | [p] => deserializeVarFieldFinalStruct p
  | p :: ps => deserializeVarFieldNonFinalStruct p ++ deserializeVarFieldsStruct ps

theorem structureFlatIfs_deserializeVarFieldNonFinal (prop : ANFProperty) :
    structureFlatIfs (Lower.deserializeVarFieldNonFinal prop) =
      some (deserializeVarFieldNonFinalStruct prop) := by
  unfold Lower.deserializeVarFieldNonFinal deserializeVarFieldNonFinalStruct
  cases prop.type with
  | byteString => exact structureFlatIfs_pushDataDecodeOps
  | _ =>
      apply structureFlatIfs_of_noFlatIfTokens
      cases Lower.propTypeIsNumeric _ <;> simp [noFlatIfTokens]

theorem structureFlatIfs_deserializeVarFieldFinal (prop : ANFProperty) :
    structureFlatIfs (Lower.deserializeVarFieldFinal prop) =
      some (deserializeVarFieldFinalStruct prop) := by
  unfold Lower.deserializeVarFieldFinal deserializeVarFieldFinalStruct
  cases prop.type with
  | byteString =>
      exact structureFlatIfs_append structureFlatIfs_pushDataDecodeOps
        (structureFlatIfs_of_noFlatIfTokens (by simp [Lower.assertStateConsumedOps, noFlatIfTokens]))
  | _ =>
      apply structureFlatIfs_of_noFlatIfTokens
      cases Lower.propTypeIsNumeric _ <;> simp [Lower.assertStateConsumedOps, noFlatIfTokens]

theorem structureFlatIfs_deserializeVarFields : ∀ (ps : List ANFProperty),
    structureFlatIfs (Lower.deserializeVarFields ps) = some (deserializeVarFieldsStruct ps)
  | [] => structureFlatIfs_of_noFlatIfTokens (by simp [Lower.deserializeVarFields, noFlatIfTokens])
  | [p] => structureFlatIfs_deserializeVarFieldFinal p
  | p :: p2 :: ps =>
      structureFlatIfs_append
        (structureFlatIfs_deserializeVarFieldNonFinal p)
        (structureFlatIfs_deserializeVarFields (p2 :: ps))

private theorem runOps_assertStateConsumedOps (rem : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes rem :: rest) :
    if rem.toList = [] then
      runOps Lower.assertStateConsumedOps s = .ok { s with stack := rest }
    else
      runOps Lower.assertStateConsumedOps s = .error .assertFailed := by
  cases s with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  have hEnc0 : (encodeMinimalLE 0).toList = [] := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; rfl
  by_cases hEmpty : rem.toList = []
  · simp [hEmpty, Lower.assertStateConsumedOps, runOps, stepNonIf, runOpcode, popN,
      StackState.push, StackState.pop?, asBytes?]
  · simp [hEmpty, Lower.assertStateConsumedOps, runOps, stepNonIf, runOpcode, popN,
      StackState.push, StackState.pop?, asBytes?]

/-- Exact stack execution of `deserializeVarFieldsStruct` matching
`ANF.Eval.splitVarStateFields` on any non-empty property list. -/
theorem runOps_deserializeVarFieldsStruct :
    ∀ (ps : List ANFProperty) (bs : ByteArray) (rest : List Value) (s : StackState),
      ps ≠ [] →
      s.stack = .vBytes bs :: rest →
      match splitVarStateFields ps bs with
      | .ok pairs =>
          pairs.map Prod.fst = ps.map ANFProperty.name ∧
          runOps (deserializeVarFieldsStruct ps) s =
            .ok { s with stack := (pairs.map Prod.snd).reverse ++ rest }
      | .error _ =>
          ∃ e, runOps (deserializeVarFieldsStruct ps) s = .error e
  | [], _, _, _, hNe, _ => absurd rfl hNe
  | [p], bs, rest, s, _, hStk => by
      cases s with | mk st alt out pr pre =>
      simp only at hStk; subst hStk
      let s0 : StackState := { stack := .vBytes bs :: rest, altstack := alt, outputs := out, props := pr, preimage := pre }
      change match splitVarStateFields [p] bs with
        | .ok pairs =>
            pairs.map Prod.fst = [p].map ANFProperty.name ∧
            runOps (deserializeVarFieldsStruct [p]) s0 =
              .ok { s0 with stack := (pairs.map Prod.snd).reverse ++ rest }
        | .error _ =>
            ∃ e, runOps (deserializeVarFieldsStruct [p]) s0 = .error e
      unfold splitVarStateFields deserializeVarFieldsStruct deserializeVarFieldFinalStruct
      by_cases hBs : p.type = .byteString
      · simp only [hBs, ↓reduceIte]
        have hPD := runOps_pushDataDecodeOpsStruct bs rest s0 rfl
        cases hDec : decodePushDataChecked bs with
        | error e =>
            simp only [hDec] at hPD
            obtain ⟨e', he'⟩ := hPD
            exact ⟨e', by rw [runOps_append, he']⟩
        | ok dr =>
            rcases dr with ⟨data, rem⟩
            simp only [hDec] at hPD
            have hAsc := runOps_assertStateConsumedOps rem (.vBytes data :: rest)
              { s0 with stack := .vBytes rem :: .vBytes data :: rest } rfl
            by_cases hEmpty : rem.toList = []
            · simp only [ne_eq, hEmpty, not_true_eq_false, ↓reduceIte] at hAsc ⊢
              refine ⟨rfl, ?_⟩
              rw [runOps_append, hPD]; dsimp only
              simpa [s0] using hAsc
            · simp only [ne_eq, hEmpty, not_false_eq_true, ↓reduceIte] at hAsc ⊢
              refine ⟨.assertFailed, ?_⟩
              rw [runOps_append, hPD]; dsimp only
              exact hAsc
      · simp only [hBs, ↓reduceIte]
        rw [← statePropFixedSize_eq, ← statePropIsNumeric_eq]
        have hNN : ¬((statePropFixedSize p.type : Int) < 0) := by omega
        have hTN : (statePropFixedSize p.type : Int).toNat = statePropFixedSize p.type := rfl
        by_cases hLt : bs.size < statePropFixedSize p.type
        · simp only [hLt, ↓reduceIte]
          have hErr : runOps [.push (.bigint (statePropFixedSize p.type : Int)), .opcode "OP_SPLIT"] s0 =
              .error (.unsupported "OP_SPLIT: index past end") := by
            simp [s0, runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
              asNonNegativeNatNum?, asNum?, asInt?, hNN, hTN, hLt]
          exact ⟨_, by
            rw [runOps_append, runOps_append,
              show Int.ofNat (statePropFixedSize p.type) = (statePropFixedSize p.type : Int) from rfl, hErr]⟩
        · simp only [hLt, ↓reduceIte]
          let fld := bs.extract 0 (statePropFixedSize p.type)
          let rem := bs.extract (statePropFixedSize p.type) bs.size
          have hSp : runOps [.push (.bigint (statePropFixedSize p.type : Int)), .opcode "OP_SPLIT"] s0 =
              .ok { s0 with stack := .vBytes rem :: .vBytes fld :: rest } := by
            simp [s0, fld, rem, runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
              asNonNegativeNatNum?, asNum?, asInt?, hNN, hTN, hLt]
          have hAsc := runOps_assertStateConsumedOps rem (.vBytes fld :: rest)
            { s0 with stack := .vBytes rem :: .vBytes fld :: rest } rfl
          by_cases hEmpty : (bs.extract (statePropFixedSize p.type) bs.size).toList = []
          · simp only [rem, ne_eq, hEmpty, not_true_eq_false, ↓reduceIte] at hAsc ⊢
            refine ⟨rfl, ?_⟩
            rw [runOps_append, runOps_append,
              show Int.ofNat (statePropFixedSize p.type) = (statePropFixedSize p.type : Int) from rfl, hSp]
            dsimp only; rw [hAsc]; dsimp only
            cases hNum : statePropIsNumeric p.type <;>
              simp [s0, fld, runOps, stepNonIf, runOpcode, StackState.push, StackState.pop?, asBytes?]
          · simp only [rem, ne_eq, hEmpty, not_false_eq_true, ↓reduceIte] at hAsc ⊢
            refine ⟨.assertFailed, ?_⟩
            rw [runOps_append, runOps_append,
              show Int.ofNat (statePropFixedSize p.type) = (statePropFixedSize p.type : Int) from rfl, hSp]
            dsimp only; rw [hAsc]
  | p :: p2 :: ps, bs, rest, s, _, hStk => by
      cases s with | mk st alt out pr pre =>
      simp only at hStk; subst hStk
      let s0 : StackState := { stack := .vBytes bs :: rest, altstack := alt, outputs := out, props := pr, preimage := pre }
      change match splitVarStateFields (p :: p2 :: ps) bs with
        | .ok pairs =>
            pairs.map Prod.fst = (p :: p2 :: ps).map ANFProperty.name ∧
            runOps (deserializeVarFieldsStruct (p :: p2 :: ps)) s0 =
              .ok { s0 with stack := (pairs.map Prod.snd).reverse ++ rest }
        | .error _ =>
            ∃ e, runOps (deserializeVarFieldsStruct (p :: p2 :: ps)) s0 = .error e
      unfold splitVarStateFields deserializeVarFieldsStruct deserializeVarFieldNonFinalStruct
      rw [runOps_append]
      by_cases hBs : p.type = .byteString
      · simp only [hBs, ↓reduceIte]
        have hPD := runOps_pushDataDecodeOpsStruct bs rest s0 rfl
        cases hDec : decodePushDataChecked bs with
        | error e =>
            simp only [hDec] at hPD
            obtain ⟨e', he'⟩ := hPD
            exact ⟨e', by rw [he']⟩
        | ok dr =>
            rcases dr with ⟨data, rem⟩
            simp only [hDec] at hPD
            rw [hPD]; dsimp only
            have ih := runOps_deserializeVarFieldsStruct (p2 :: ps) rem (.vBytes data :: rest)
              { s0 with stack := .vBytes rem :: .vBytes data :: rest } (List.cons_ne_nil _ _) rfl
            cases hRec : splitVarStateFields (p2 :: ps) rem with
            | error e => simp only [hRec] at ih; exact ih
            | ok more =>
                simp only [hRec] at ih
                obtain ⟨hNames, hRun⟩ := ih
                refine ⟨by simp [hNames], ?_⟩
                rw [hRun]; simp [s0, List.append_assoc]
      · simp only [hBs, ↓reduceIte]
        rw [← statePropFixedSize_eq, ← statePropIsNumeric_eq]
        have hNN : ¬((statePropFixedSize p.type : Int) < 0) := by omega
        have hTN : (statePropFixedSize p.type : Int).toNat = statePropFixedSize p.type := rfl
        by_cases hLt : bs.size < statePropFixedSize p.type
        · simp only [hLt, ↓reduceIte]
          have hErr :
              runOps ([.push (.bigint (statePropFixedSize p.type : Int)), .opcode "OP_SPLIT", .swap] ++
                (if statePropIsNumeric p.type then [.opcode "OP_BIN2NUM"] else []) ++ [.swap]) s0 =
              .error (.unsupported "OP_SPLIT: index past end") := by
            rw [runOps_append, runOps_append]
            have hSp : runOps [.push (.bigint (statePropFixedSize p.type : Int)), .opcode "OP_SPLIT", .swap] s0 =
                .error (.unsupported "OP_SPLIT: index past end") := by
              simp [s0, runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
                asNonNegativeNatNum?, asNum?, asInt?, hNN, hTN, hLt]
            rw [hSp]
          exact ⟨_, by
            rw [show Int.ofNat (statePropFixedSize p.type) = (statePropFixedSize p.type : Int) from rfl, hErr]⟩
        · simp only [hLt, ↓reduceIte]
          let fld := bs.extract 0 (statePropFixedSize p.type)
          let rem := bs.extract (statePropFixedSize p.type) bs.size
          let val : Value := if statePropIsNumeric p.type then .vBigint (decodeMinimalLE fld) else .vBytes fld
          have hHead :
              runOps ([.push (.bigint (statePropFixedSize p.type : Int)), .opcode "OP_SPLIT", .swap] ++
                (if statePropIsNumeric p.type then [.opcode "OP_BIN2NUM"] else []) ++ [.swap]) s0 =
              .ok { s0 with stack := .vBytes rem :: val :: rest } := by
            rw [runOps_append, runOps_append]
            have hSp : runOps [.push (.bigint (statePropFixedSize p.type : Int)), .opcode "OP_SPLIT", .swap] s0 =
                .ok { s0 with stack := .vBytes fld :: .vBytes rem :: rest } := by
              simp [s0, fld, rem, runOps, stepNonIf, runOpcode, popN, applySwap,
                StackState.push, StackState.pop?, asNonNegativeNatNum?, asNum?, asInt?,
                hNN, hTN, hLt]
            rw [hSp]; dsimp only
            cases hNum : statePropIsNumeric p.type
            · simp [val, hNum, s0, runOps, stepNonIf, applySwap]
            · simp [val, hNum, s0, runOps, stepNonIf, runOpcode, applySwap,
                StackState.push, StackState.pop?, asBytes?]
          rw [show Int.ofNat (statePropFixedSize p.type) = (statePropFixedSize p.type : Int) from rfl, hHead]
          dsimp only
          have ih := runOps_deserializeVarFieldsStruct (p2 :: ps) rem (val :: rest)
            { s0 with stack := .vBytes rem :: val :: rest } (List.cons_ne_nil _ _) rfl
          cases hRec : splitVarStateFields (p2 :: ps) rem with
          | error e => simp only [hRec] at ih; exact ih
          | ok more =>
              simp only [hRec] at ih
              obtain ⟨hNames, hRun⟩ := ih
              refine ⟨by simp [hNames], ?_⟩
              rw [hRun]; simp [s0, val, fld, List.append_assoc]

/-- Exact stack execution of steps 1–3 of `deserialize_state` (preimage → `scWithVarint`). -/
theorem runOps_extractScriptCodeWithVarint (vPre : Value) (pre : ByteArray)
    (rest : List Value) (s : StackState)
    (hPre : asBytesNum? vPre = some pre)
    (hStk : s.stack = vPre :: rest) :
    let body : List StackOp :=
      [.push (.bigint 104), .opcode "OP_SPLIT", .nip] ++
      [.opcode "OP_SIZE", .push (.bigint 44), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] ++
      [.opcode "OP_SIZE", .push (.bigint 8), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop]
    if pre.size < 156 then
      ∃ e, runOps body s = .error e
    else
      runOps body s = .ok { s with stack := .vBytes (pre.extract 104 (pre.size - 52)) :: rest } := by
  cases s with | mk st alt out pr preImg =>
  simp only at hStk; subst hStk
  let s0 : StackState := { stack := vPre :: rest, altstack := alt, outputs := out, props := pr, preimage := preImg }
  dsimp only
  rw [runOps_append, runOps_append]
  by_cases h156 : pre.size < 156
  · simp only [h156, ↓reduceIte]
    by_cases h104 : pre.size < 104
    · have hE1 : runOps [.push (.bigint 104), .opcode "OP_SPLIT", .nip] s0 =
          .error (.unsupported "OP_SPLIT: index past end") := by
        simp [s0, runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
          asNonNegativeNatNum?, asNum?, asInt?, hPre, h104]
      exact ⟨_, by rw [hE1]⟩
    · have hS1 : runOps [.push (.bigint 104), .opcode "OP_SPLIT", .nip] s0 =
          .ok { s0 with stack := .vBytes (pre.extract 104 pre.size) :: rest } := by
        simp [s0, runOps, stepNonIf, runOpcode, popN, applyNip, StackState.push, StackState.pop?,
          asNonNegativeNatNum?, asNum?, asInt?, hPre, h104]
      rw [hS1]; dsimp only
      by_cases h148 : pre.size < 148
      · have hNeg : (((pre.size - 104 : Nat) : Int) - 44) < 0 := by omega
        have hE2 : runOps [.opcode "OP_SIZE", .push (.bigint 44), .opcode "OP_SUB",
            .opcode "OP_SPLIT", .drop] { s0 with stack := .vBytes (pre.extract 104 pre.size) :: rest } =
            .error (.typeError "OP_SPLIT expects bytes and non-negative index") := by
          simp [s0, runOps, stepNonIf, runOpcode, popN, liftIntBinNum, StackState.push,
            StackState.pop?, asNonNegativeNatNum?, asNum?, asInt?, hNeg]
        exact ⟨_, by rw [hE2]⟩
      · have hNN1 : ¬((((pre.size - 104 : Nat) : Int) - 44) < 0) := by omega
        have hTN1 : (((pre.size - 104 : Nat) : Int) - 44).toNat = pre.size - 148 := by omega
        have hNG1 : ¬(pre.size - 104 < pre.size - 148) := by omega
        have hEx1 : (pre.extract 104 pre.size).extract 0 (pre.size - 148) =
            pre.extract 104 (pre.size - 44) := by
          have h := byteArray_extract_prefix_shrink pre 104 pre.size (pre.size - 148) (by omega) (Nat.le_refl _)
          have ha : 104 + (pre.size - 148) = pre.size - 44 := by omega
          rw [ha] at h; exact h
        have hS2 : runOps [.opcode "OP_SIZE", .push (.bigint 44), .opcode "OP_SUB",
            .opcode "OP_SPLIT", .drop] { s0 with stack := .vBytes (pre.extract 104 pre.size) :: rest } =
            .ok { s0 with stack := .vBytes (pre.extract 104 (pre.size - 44)) :: rest } := by
          simp [s0, runOps, stepNonIf, runOpcode, popN, liftIntBinNum, applyDrop,
            StackState.push, StackState.pop?, asNonNegativeNatNum?, asNum?, asInt?,
            hNN1, hTN1, hNG1, hEx1]
        rw [hS2]; dsimp only
        have hSz2 := byteArray_size_extract_hi pre 104 (pre.size - 44) (by omega) (by omega)
        have hE3 : runOps [.opcode "OP_SIZE", .push (.bigint 8), .opcode "OP_SUB",
            .opcode "OP_SPLIT", .drop] { s0 with stack := .vBytes (pre.extract 104 (pre.size - 44)) :: rest } =
            .error (.typeError "OP_SPLIT expects bytes and non-negative index") := by
          simp [s0, runOps, stepNonIf, runOpcode, popN, liftIntBinNum, StackState.push,
            StackState.pop?, asNonNegativeNatNum?, asNum?, asInt?, hSz2,
            show (((pre.size - 44 - 104 : Nat) : Int) - 8) < 0 by omega]
        exact ⟨_, by rw [hE3]⟩
  · simp only [h156, ↓reduceIte]
    have hNG0 : ¬(pre.size < 104) := by omega
    have hS1 : runOps [.push (.bigint 104), .opcode "OP_SPLIT", .nip] s0 =
        .ok { s0 with stack := .vBytes (pre.extract 104 pre.size) :: rest } := by
      simp [s0, runOps, stepNonIf, runOpcode, popN, applyNip, StackState.push, StackState.pop?,
        asNonNegativeNatNum?, asNum?, asInt?, hPre, hNG0]
    rw [hS1]; dsimp only
    have hNN1 : ¬((((pre.size - 104 : Nat) : Int) - 44) < 0) := by omega
    have hTN1 : (((pre.size - 104 : Nat) : Int) - 44).toNat = pre.size - 148 := by omega
    have hNG1 : ¬(pre.size - 104 < pre.size - 148) := by omega
    have hEx1 : (pre.extract 104 pre.size).extract 0 (pre.size - 148) =
        pre.extract 104 (pre.size - 44) := by
      have h := byteArray_extract_prefix_shrink pre 104 pre.size (pre.size - 148) (by omega) (Nat.le_refl _)
      have ha : 104 + (pre.size - 148) = pre.size - 44 := by omega
      rw [ha] at h; exact h
    have hS2 : runOps [.opcode "OP_SIZE", .push (.bigint 44), .opcode "OP_SUB",
        .opcode "OP_SPLIT", .drop] { s0 with stack := .vBytes (pre.extract 104 pre.size) :: rest } =
        .ok { s0 with stack := .vBytes (pre.extract 104 (pre.size - 44)) :: rest } := by
      simp [s0, runOps, stepNonIf, runOpcode, popN, liftIntBinNum, applyDrop,
        StackState.push, StackState.pop?, asNonNegativeNatNum?, asNum?, asInt?,
        hNN1, hTN1, hNG1, hEx1]
    rw [hS2]; dsimp only
    have hSz2 := byteArray_size_extract_hi pre 104 (pre.size - 44) (by omega) (by omega)
    have hNN2 : ¬((((pre.size - 44 - 104 : Nat) : Int) - 8) < 0) := by omega
    have hTN2 : (((pre.size - 44 - 104 : Nat) : Int) - 8).toNat = pre.size - 156 := by omega
    have hNG2 : ¬(pre.size - 44 - 104 < pre.size - 156) := by omega
    have hEx2 : (pre.extract 104 (pre.size - 44)).extract 0 (pre.size - 156) =
        pre.extract 104 (pre.size - 52) := by
      have h := byteArray_extract_prefix_shrink pre 104 (pre.size - 44) (pre.size - 156) (by omega) (by omega)
      have ha : 104 + (pre.size - 156) = pre.size - 52 := by omega
      rw [ha] at h; exact h
    simp [s0, runOps, stepNonIf, runOpcode, popN, liftIntBinNum, applyDrop,
      StackState.push, StackState.pop?, asNonNegativeNatNum?, asNum?, asInt?,
      hSz2, hNN2, hTN2, hNG2, hEx2]

/-- Exact stack execution of the variable-length `deserialize_state` body (when
`_codePart` is live on stack), matching `ANF.Eval.deserializeVarStateChecked props true`. -/
theorem runOps_deserializeVarStateBody (sm1 : StackMap) (props : List ANFProperty)
    (vPre : Value) (pre codePart : ByteArray) (rest : List Value) (s : StackState)
    (hNonEmpty : ¬(props.filter (fun p => !p.readonly)).isEmpty)
    (hPre : asBytesNum? vPre = some pre)
    (hStk : s.stack = vPre :: rest)
    (hPickCode : ∀ (sc : ByteArray),
      runOps (Lower.loadRef sm1 "_codePart") { s with stack := .vBytes sc :: rest } =
        .ok { s with stack := .vBytes codePart :: .vBytes sc :: rest }) :
    let stateProps := props.filter (fun p => !p.readonly)
    let body : List StackOp :=
      [.push (.bigint 104), .opcode "OP_SPLIT", .nip] ++
      [.opcode "OP_SIZE", .push (.bigint 44), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] ++
      [.opcode "OP_SIZE", .push (.bigint 8), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] ++
      varintStripOpsStruct ++
      (Lower.loadRef sm1 "_codePart" ++
        [.opcode "OP_SIZE", .nip, .pushCodesepIndex, .opcode "OP_SUB", .opcode "OP_SPLIT", .nip]) ++
      deserializeVarFieldsStruct stateProps
    match deserializeVarStateChecked props true codePart pre with
    | .ok pairs =>
        pairs.map Prod.fst = stateProps.map ANFProperty.name ∧
        runOps body s = .ok { s with stack := (pairs.map Prod.snd).reverse ++ rest }
    | .error _ =>
        ∃ e, runOps body s = .error e := by
  cases s with | mk st alt out pr preImg =>
  simp only at hStk; subst hStk
  let s0 : StackState := { stack := vPre :: rest, altstack := alt, outputs := out, props := pr, preimage := preImg }
  have hSPCons : ∃ p0 ps0, props.filter (fun p => !p.readonly) = p0 :: ps0 := by
    cases h : props.filter (fun p => !p.readonly) with
    | nil => simp [h] at hNonEmpty
    | cons p0 ps0 => exact ⟨p0, ps0, rfl⟩
  obtain ⟨p0, ps0, hSP⟩ := hSPCons
  dsimp only
  unfold deserializeVarStateChecked
  simp only [hSP, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  have hExt := runOps_extractScriptCodeWithVarint vPre pre rest s0 hPre rfl
  by_cases h156 : pre.size < 156
  · simp only [h156, ↓reduceIte] at hExt ⊢
    obtain ⟨e, he⟩ := hExt
    exact ⟨e, by rw [runOps_append, runOps_append, runOps_append, he]⟩
  · simp only [h156, ↓reduceIte] at hExt ⊢
    generalize pre.extract 104 (pre.size - 52) = scW at hExt ⊢
    have hStrip := runOps_varintStripOpsStruct scW rest { s0 with stack := .vBytes scW :: rest } rfl
    cases hSt : stripVarIntChecked scW with
    | error e =>
        simp only [hSt] at hStrip
        obtain ⟨e', he'⟩ := hStrip
        exact ⟨e', by rw [runOps_append, runOps_append, runOps_append, hExt]; dsimp only; rw [he']⟩
    | ok sc =>
        simp only [hSt] at hStrip
        have hCodeLoad := hPickCode sc
        have hNN : ¬((codePart.size : Int) < 0) := by omega
        by_cases hScLt : sc.size < codePart.size
        · simp only [hScLt, ↓reduceIte]
          have hErrSp :
              runOps [.opcode "OP_SIZE", .nip, .pushCodesepIndex, .opcode "OP_SUB", .opcode "OP_SPLIT", .nip]
                { s0 with stack := .vBytes codePart :: .vBytes sc :: rest } =
              .error (.unsupported "OP_SPLIT: index past end") := by
            simp [s0, runOps, stepNonIf, runOpcode, applyNip, liftIntBinNum, popN,
              StackState.push, StackState.pop?, asBytesNum?, asBytes?,
              asNonNegativeNatNum?, asNum?, asInt?, hNN, hScLt]
          refine ⟨.unsupported "OP_SPLIT: index past end", ?_⟩
          rw [runOps_append, runOps_append, runOps_append, hExt]; dsimp only
          rw [hStrip]; dsimp only
          rw [runOps_append, hCodeLoad]; dsimp only
          rw [hErrSp]
        · simp only [hScLt, ↓reduceIte]
          have hOkSp :
              runOps [.opcode "OP_SIZE", .nip, .pushCodesepIndex, .opcode "OP_SUB", .opcode "OP_SPLIT", .nip]
                { s0 with stack := .vBytes codePart :: .vBytes sc :: rest } =
              .ok { s0 with stack := .vBytes (sc.extract codePart.size sc.size) :: rest } := by
            simp [s0, runOps, stepNonIf, runOpcode, applyNip, liftIntBinNum, popN,
              StackState.push, StackState.pop?, asBytesNum?, asBytes?,
              asNonNegativeNatNum?, asNum?, asInt?, hNN, hScLt]
          have hFields := runOps_deserializeVarFieldsStruct (p0 :: ps0)
            (sc.extract codePart.size sc.size) rest
            { s0 with stack := .vBytes (sc.extract codePart.size sc.size) :: rest }
            (List.cons_ne_nil _ _) rfl
          cases hSV : splitVarStateFields (p0 :: ps0) (sc.extract codePart.size sc.size) with
          | error e =>
              simp only [hSV] at hFields
              obtain ⟨e', he'⟩ := hFields
              refine ⟨e', ?_⟩
              rw [runOps_append, runOps_append, runOps_append, hExt]; dsimp only
              rw [hStrip]; dsimp only
              rw [runOps_append, hCodeLoad]; dsimp only
              rw [hOkSp]; dsimp only
              exact he'
          | ok pairs =>
              simp only [hSV] at hFields
              obtain ⟨hNames, hRun⟩ := hFields
              refine ⟨hNames, ?_⟩
              rw [runOps_append, runOps_append, runOps_append, hExt]; dsimp only
              rw [hStrip]; dsimp only
              rw [runOps_append, hCodeLoad]; dsimp only
              rw [hOkSp]; dsimp only
              exact hRun

/-- Exact stack execution of the variable-length `deserialize_state` skip path
(when `_codePart` is NOT live on stack: steps 1–3 + `.drop`). -/
theorem runOps_deserializeVarStateDropBody (props : List ANFProperty)
    (vPre : Value) (pre codePart : ByteArray) (rest : List Value) (s : StackState)
    (hNonEmpty : ¬(props.filter (fun p => !p.readonly)).isEmpty)
    (hPre : asBytesNum? vPre = some pre)
    (hStk : s.stack = vPre :: rest) :
    let body : List StackOp :=
      [.push (.bigint 104), .opcode "OP_SPLIT", .nip] ++
      [.opcode "OP_SIZE", .push (.bigint 44), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] ++
      [.opcode "OP_SIZE", .push (.bigint 8), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] ++
      [.drop]
    match deserializeVarStateChecked props false codePart pre with
    | .ok pairs =>
        pairs = [] ∧ runOps body s = .ok { s with stack := rest }
    | .error _ =>
        ∃ e, runOps body s = .error e := by
  have hSPCons : ∃ p0 ps0, props.filter (fun p => !p.readonly) = p0 :: ps0 := by
    cases h : props.filter (fun p => !p.readonly) with
    | nil => simp [h] at hNonEmpty
    | cons p0 ps0 => exact ⟨p0, ps0, rfl⟩
  obtain ⟨p0, ps0, hSP⟩ := hSPCons
  dsimp only
  unfold deserializeVarStateChecked
  simp only [hSP, Bool.not_false, ↓reduceIte]
  have hExt := runOps_extractScriptCodeWithVarint vPre pre rest s hPre hStk
  by_cases h156 : pre.size < 156
  · simp only [h156, ↓reduceIte] at hExt ⊢
    obtain ⟨e, he⟩ := hExt
    exact ⟨e, by rw [runOps_append, he]⟩
  · simp only [h156, ↓reduceIte] at hExt ⊢
    refine ⟨trivial, ?_⟩
    rw [runOps_append, hExt]; dsimp only
    simp [runOps, stepNonIf, applyDrop]

end CompSim
end RunarVerification.Stack
