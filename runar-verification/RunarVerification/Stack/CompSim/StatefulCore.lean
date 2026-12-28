import RunarVerification.Stack.CompSim.StatefulEmit
import RunarVerification.Stack.CompSim.PureBuiltins

/-!
# Compositional Simulation — Stateful Core Primitives (`StatefulCore`)

Structured-IF counterparts and exact stack-execution simulation theorems for the
core stateful Bitcoin Script primitives emitted by `Stack.Lower`:

1. `varintEncodingOpsStruct` ↔ `ANF.Eval.encodeVarIntChecked`
2. `varintStripOpsStruct` ↔ `ANF.Eval.stripVarIntChecked`
3. `pushDataEncodeOpsStruct` ↔ `ANF.Eval.encodePushDataChecked`
4. `Stack.Lower.extractorBody` (all 13 BIP-143 extractors) ↔ `ANF.Eval.evalExtractor?`
5. `Stack.Lower.codePartAuthAfterPick` & `emitCodePartAuthentication` ↔ `ANF.Eval.authCodePartChecked`
6. `buildChangeOutput` & `computeStateOutput` core stack bodies ↔ `buildChangeOutputChecked` / `computeStateOutputChecked`

Zero axioms, zero `sorry`, zero `native_decide`.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.Lower (StackMap)

/-! ## Small Helper Lemmas for `ByteArray`, `num2binEncode?`, & `Stack.Eval` -/

theorem valueAsNum?_eq_asNum? (v : Value) : valueAsNum? v = asNum? v := by
  cases v with
  | vBool b => cases b <;> rfl
  | vBigint _ | vBytes _ | vOpaque _ | vThis => rfl

theorem valueAsBytesNum?_eq_asBytesNum? (v : Value) : valueAsBytesNum? v = asBytesNum? v := by
  cases v with
  | vBigint i => simp [valueAsBytesNum?, asBytesNum?_vBigint]
  | vBool b => cases b <;> rfl
  | vBytes _ | vOpaque _ | vThis => rfl

private theorem runOps_ifOp_true (thn : List StackOp) (els : Option (List StackOp))
    (rest : List Value) (s : StackState) (hStk : s.stack = .vBool true :: rest) :
    runOps [.ifOp thn els] s = runOps thn { s with stack := rest } := by
  cases s; simp only at hStk; subst hStk
  rw [runOps]; simp only [StackState.pop?, asBool?]
  cases runOps thn _ <;> simp [runOps]

private theorem runOps_ifOp_false (thn els : List StackOp)
    (rest : List Value) (s : StackState) (hStk : s.stack = .vBool false :: rest) :
    runOps [.ifOp thn (some els)] s = runOps els { s with stack := rest } := by
  cases s; simp only at hStk; subst hStk
  rw [runOps]; simp only [StackState.pop?, asBool?]
  cases runOps els _ <;> simp [runOps]

private theorem byteArray_size_extract_full (bs : ByteArray) (s : Nat) (h : s ≤ bs.size) :
    (bs.extract s bs.size).size = bs.size - s := by
  have hL : (bs.extract s bs.size).size = (bs.extract s bs.size).toList.length :=
    (RunarVerification.Crypto.WotsPlusSpec.toList_length _).symm
  rw [hL]
  have hE : (bs.extract s bs.size).toList = (bs.toList.drop s).take (bs.size - s) := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList,
        RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
    have hdata : (bs.extract s bs.size).data = bs.data.extract s (s + (bs.size - s)) := by
      unfold ByteArray.extract ByteArray.copySlice
      change #[].extract 0 0 ++ bs.data.extract s (s + (bs.size - s)) ++ #[].extract _ = _
      simp
    rw [hdata, Array.toList_extract]
    unfold List.extract
    rw [Nat.add_sub_cancel_left]
  rw [hE, List.length_take, List.length_drop, RunarVerification.Crypto.WotsPlusSpec.toList_length]
  omega

private theorem byteArray_extract_tail_prefix (bs : ByteArray) (s len : Nat) (h : s + len ≤ bs.size) :
    (bs.extract s bs.size).extract 0 len = bs.extract s (s + len) :=
  byteArray_extract_extract_zero bs s len h

private theorem noFlatIfTokens_cons_opcode {code : String} {l : List StackOp}
    (h1 : code ≠ "OP_IF") (h2 : code ≠ "OP_ELSE") (h3 : code ≠ "OP_ENDIF") :
    noFlatIfTokens (.opcode code :: l) = noFlatIfTokens l := by
  simp [noFlatIfTokens, h1, h2, h3]

theorem noFlatIfTokens_append : ∀ (xs ys : List StackOp),
    noFlatIfTokens (xs ++ ys) = (noFlatIfTokens xs && noFlatIfTokens ys)
  | [], ys => by simp [noFlatIfTokens]
  | op :: rest, ys => by
      cases op with
      | opcode code =>
          by_cases h1 : code = "OP_IF"
          · subst h1; simp [noFlatIfTokens]
          · by_cases h2 : code = "OP_ELSE"
            · subst h2; simp [noFlatIfTokens]
            · by_cases h3 : code = "OP_ENDIF"
              · subst h3; simp [noFlatIfTokens]
              · simp only [List.cons_append, noFlatIfTokens_cons_opcode h1 h2 h3,
                  noFlatIfTokens_append rest ys]
      | ifOp t e =>
          cases e with
          | none =>
              simp only [List.cons_append, noFlatIfTokens, noFlatIfTokens_append rest ys,
                Bool.and_assoc]
          | some e =>
              simp only [List.cons_append, noFlatIfTokens, noFlatIfTokens_append rest ys,
                Bool.and_assoc]
      | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
      | placeholder _ _ | pushCodesepIndex | rawBytes _ =>
          simp only [List.cons_append, noFlatIfTokens, noFlatIfTokens_append rest ys]

theorem noFlatIfTokens_bringToTop (sm : StackMap) (name : String) (consume : Bool) :
    noFlatIfTokens (Lower.bringToTop sm name consume).1 = true := by
  unfold Lower.bringToTop
  cases sm.depth? name with
  | none =>
      have hLenPre : ("OP_RUNAR_UNRESOLVED_" : String).length = 20 := rfl
      have h1 : s!"OP_RUNAR_UNRESOLVED_{name}" ≠ "OP_IF" := by
        intro h; have hl := congrArg String.length h
        have hR : ("OP_IF" : String).length = 5 := rfl
        simp [toString, hLenPre, hR] at hl; omega
      have h2 : s!"OP_RUNAR_UNRESOLVED_{name}" ≠ "OP_ELSE" := by
        intro h; have hl := congrArg String.length h
        have hR : ("OP_ELSE" : String).length = 7 := rfl
        simp [toString, hLenPre, hR] at hl; omega
      have h3 : s!"OP_RUNAR_UNRESOLVED_{name}" ≠ "OP_ENDIF" := by
        intro h; have hl := congrArg String.length h
        have hR : ("OP_ENDIF" : String).length = 8 := rfl
        simp [toString, hLenPre, hR] at hl; omega
      simp [noFlatIfTokens, h1, h2, h3]
  | some d =>
      cases consume <;> cases d with
      | zero => simp [noFlatIfTokens]
      | succ d1 =>
          cases d1 with
          | zero =>
              cases sm with
              | nil => simp [noFlatIfTokens]
              | cons _ r => cases r <;> simp [noFlatIfTokens]
          | succ d2 =>
              cases d2 with
              | zero => simp [noFlatIfTokens]
              | succ _ => simp [noFlatIfTokens]

private theorem padToSize_empty_size (target : Nat) :
    (Stack.padToSize ByteArray.empty target).size = target := by
  unfold Stack.padToSize
  by_cases h : ByteArray.empty.size ≥ target
  · have hz : target = 0 := by simp [ByteArray.size_empty] at h; omega
    subst hz; rfl
  · simp only [ByteArray.size_empty, Nat.sub_zero, ByteArray.size_append]
    have hSz : (ByteArray.mk (List.replicate target (0 : UInt8)).toArray).size = target := by
      simp [ByteArray.size]
    omega

theorem num2binEncode?_size {n : Int} {target : Nat} {bs : ByteArray}
    (h : num2binEncode? n target = some bs) : bs.size = target := by
  unfold num2binEncode? at h
  by_cases hn0 : n = 0
  · simp only [hn0, ↓reduceIte, Option.some.injEq] at h
    subst h
    exact padToSize_empty_size target
  · simp only [hn0, ↓reduceIte] at h
    by_cases hGt : (encodeMinimalLE n).size > target
    · simp [hGt] at h
    · simp only [hGt, ↓reduceIte] at h
      cases hRev : (encodeMinimalLE n).toList.reverse with
      | nil => simp [hRev] at h
      | cons last revBody =>
          simp only [hRev] at h
          have hLen : revBody.length + 1 = (encodeMinimalLE n).size := by
            have h1 := congrArg List.length hRev
            simp only [List.length_reverse, List.length_cons,
              RunarVerification.Crypto.WotsPlusSpec.toList_length] at h1
            omega
          by_cases hPad0 : target - (encodeMinimalLE n).size = 0
          · simp only [hPad0, ↓reduceIte] at h
            by_cases hNeg : n < 0 <;> simp only [hNeg, ↓reduceIte, Option.some.injEq] at h <;>
            · subst h
              change (revBody.reverse ++ [_]).toArray.size = target
              simp; omega
          · simp only [hPad0, ↓reduceIte, Option.some.injEq] at h
            subst h
            change ((revBody.reverse ++ [_] ++ (List.replicate (target - (encodeMinimalLE n).size) 0).dropLast) ++ [_]).toArray.size = target
            simp
            omega

private theorem runOps_numToLowBytes (w : Nat) (n : Nat) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBigint (n : Int) :: rest) :
    match num2binEncode? (n : Int) (w + 1) with
    | some bs =>
        runOps [.push (.bigint ((w + 1 : Nat) : Int)), .opcode "OP_NUM2BIN",
                .push (.bigint (w : Int)), .opcode "OP_SPLIT", .drop] s =
          .ok { s with stack := .vBytes (bs.extract 0 w) :: rest }
    | none =>
        ∃ e, runOps [.push (.bigint ((w + 1 : Nat) : Int)), .opcode "OP_NUM2BIN",
                     .push (.bigint (w : Int)), .opcode "OP_SPLIT", .drop] s = .error e := by
  cases s with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  have hNonNeg1 : ¬(((w : Int) + 1) < 0) := by omega
  have hNonNeg2 : ¬((w : Int) < 0) := by omega
  have hToNat1 : ((w : Int) + 1).toNat = w + 1 := by omega
  have hToNat2 : (w : Int).toNat = w := rfl
  cases hEnc : num2binEncode? (n : Int) (w + 1) with
  | none =>
      exact ⟨EvalError.unsupported "OP_NUM2BIN: value does not fit target size", by
        simp [runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
          asNum?, asInt?, hNonNeg1, hToNat1, hEnc]⟩
  | some bs =>
      have hSz : bs.size = w + 1 := num2binEncode?_size hEnc
      have hNotGt : ¬(bs.size < w) := by omega
      simp [runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
        asNum?, asInt?, asBytesNum?, asBytes?, asNonNegativeNatNum?, applyDrop,
        hNonNeg1, hNonNeg2, hToNat1, hToNat2, hEnc, hNotGt]

/-! ## 1. `varintEncodingOpsStruct` ↔ `encodeVarIntChecked` -/

/-- Structured `.ifOp` form of `Lower.varintEncodingOps`. -/
def varintEncodingOpsStruct : List StackOp :=
  let push (n : Int) : StackOp := .push (.bigint n)
  let opc (s : String) : StackOp := .opcode s
  let numToLowBytes (n : Int) : List StackOp :=
    [push (n + 1), opc "OP_NUM2BIN", push n, opc "OP_SPLIT", .drop]
  let emitPrefix (b : UInt8) : List StackOp :=
    [.push (.bytes (ByteArray.mk #[b])), .swap, opc "OP_CAT"]
  [ .dup, push 253, opc "OP_LESSTHAN"
  , .ifOp (numToLowBytes 1)
      (some [ .dup, push 0x10000, opc "OP_LESSTHAN"
            , .ifOp (numToLowBytes 2 ++ emitPrefix 0xfd)
                (some [ .dup, push 0x100000000, opc "OP_LESSTHAN"
                      , .ifOp (numToLowBytes 4 ++ emitPrefix 0xfe)
                          (some (numToLowBytes 8 ++ emitPrefix 0xff)) ]) ]) ]

theorem structureFlatIfs_varintEncodingOps :
    structureFlatIfs Lower.varintEncodingOps = some varintEncodingOpsStruct := by
  simp [structureFlatIfs, Lower.varintEncodingOps, varintEncodingOpsStruct,
    stackOpsNodeCount, structureFlatIfsAux]

theorem runOps_varintEncodingOpsStruct (n : Nat) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBigint (n : Int) :: rest) :
    match encodeVarIntChecked n with
    | .ok bs =>
        runOps varintEncodingOpsStruct s = .ok { s with stack := .vBytes bs :: rest }
    | .error _ =>
        ∃ e, runOps varintEncodingOpsStruct s = .error e := by
  cases s with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  let s0 : StackState := { stack := .vBigint (n : Int) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre }
  change match encodeVarIntChecked n with
    | .ok bs => runOps varintEncodingOpsStruct s0 = .ok { s0 with stack := .vBytes bs :: rest }
    | .error _ => ∃ e, runOps varintEncodingOpsStruct s0 = .error e
  unfold varintEncodingOpsStruct encodeVarIntChecked
  have hOfNat : Int.ofNat n = (n : Int) := rfl
  by_cases h1 : n < 253
  · have hLt : ((n : Int) < 253) := by omega
    simp only [h1, ↓reduceIte, hOfNat]
    have hHead :
        runOps [.dup, .push (.bigint 253), .opcode "OP_LESSTHAN"] s0 =
        .ok { s0 with stack := .vBool true :: .vBigint (n : Int) :: rest } := by
      simp [s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
        StackState.push, StackState.pop?, asNum?, asInt?, hLt]
    rw [show ([.dup, .push (.bigint 253), .opcode "OP_LESSTHAN", _] : List StackOp) =
        [.dup, .push (.bigint 253), .opcode "OP_LESSTHAN"] ++ [_] from rfl]
    rw [runOps_append, hHead]; dsimp only
    rw [runOps_ifOp_true _ _ _ _ rfl]
    have hLow := runOps_numToLowBytes 1 n rest s0 rfl
    cases hEnc : num2binEncode? (n : Int) 2 with
    | none =>
        simp only [hEnc] at hLow
        obtain ⟨e, he⟩ := hLow
        exact ⟨e, by simpa [s0] using he⟩
    | some bs =>
        simp only [hEnc] at hLow
        simpa [s0] using hLow
  · have hLt1 : ¬((n : Int) < 253) := by omega
    simp only [h1, ↓reduceIte, hOfNat]
    have hHead1 :
        runOps [.dup, .push (.bigint 253), .opcode "OP_LESSTHAN"] s0 =
        .ok { s0 with stack := .vBool false :: .vBigint (n : Int) :: rest } := by
      simp [s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
        StackState.push, StackState.pop?, asNum?, asInt?, hLt1]
    rw [show ([.dup, .push (.bigint 253), .opcode "OP_LESSTHAN", _] : List StackOp) =
        [.dup, .push (.bigint 253), .opcode "OP_LESSTHAN"] ++ [_] from rfl]
    rw [runOps_append, hHead1]; dsimp only
    rw [runOps_ifOp_false _ _ _ _ rfl]
    by_cases h2 : n < 0x10000
    · have hLt2 : ((n : Int) < 0x10000) := by omega
      simp only [h2, ↓reduceIte]
      have hHead2 :
          runOps [.dup, .push (.bigint 0x10000), .opcode "OP_LESSTHAN"] s0 =
          .ok { s0 with stack := .vBool true :: .vBigint (n : Int) :: rest } := by
        simp [s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
          StackState.push, StackState.pop?, asNum?, asInt?, hLt2]
      rw [show ([.dup, .push (.bigint 0x10000), .opcode "OP_LESSTHAN", _] : List StackOp) =
          [.dup, .push (.bigint 0x10000), .opcode "OP_LESSTHAN"] ++ [_] from rfl]
      rw [runOps_append, hHead2]; dsimp only
      rw [runOps_ifOp_true _ _ _ _ rfl]
      have hLow := runOps_numToLowBytes 2 n rest s0 rfl
      cases hEnc : num2binEncode? (n : Int) 3 with
      | none =>
          simp only [hEnc] at hLow
          obtain ⟨e, he⟩ := hLow
          exact ⟨e, by
            rw [runOps_append]
            have he' : runOps [.push (.bigint (2 + 1)), .opcode "OP_NUM2BIN",
                .push (.bigint 2), .opcode "OP_SPLIT", .drop] s0 = .error e := by
              simpa [s0] using he
            rw [he']⟩
      | some bs =>
          simp only [hEnc] at hLow
          rw [runOps_append]
          have hLow' : runOps [.push (.bigint (2 + 1)), .opcode "OP_NUM2BIN",
              .push (.bigint 2), .opcode "OP_SPLIT", .drop] s0 =
              .ok { s0 with stack := .vBytes (bs.extract 0 2) :: rest } := by
            simpa [s0] using hLow
          rw [hLow']; dsimp only
          simp [s0, runOps, stepNonIf, runOpcode, applySwap, liftBytesBin, popN,
            StackState.push, StackState.pop?, asBytesNum?, asBytes?]
    · have hLt2 : ¬((n : Int) < 0x10000) := by omega
      simp only [h2, ↓reduceIte]
      have hHead2 :
          runOps [.dup, .push (.bigint 0x10000), .opcode "OP_LESSTHAN"] s0 =
          .ok { s0 with stack := .vBool false :: .vBigint (n : Int) :: rest } := by
        simp [s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
          StackState.push, StackState.pop?, asNum?, asInt?, hLt2]
      rw [show ([.dup, .push (.bigint 0x10000), .opcode "OP_LESSTHAN", _] : List StackOp) =
          [.dup, .push (.bigint 0x10000), .opcode "OP_LESSTHAN"] ++ [_] from rfl]
      rw [runOps_append, hHead2]; dsimp only
      rw [runOps_ifOp_false _ _ _ _ rfl]
      by_cases h3 : n < 0x100000000
      · have hLt3 : ((n : Int) < 0x100000000) := by omega
        simp only [h3, ↓reduceIte]
        have hHead3 :
            runOps [.dup, .push (.bigint 0x100000000), .opcode "OP_LESSTHAN"] s0 =
            .ok { s0 with stack := .vBool true :: .vBigint (n : Int) :: rest } := by
          simp [s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
            StackState.push, StackState.pop?, asNum?, asInt?, hLt3]
        rw [show ([.dup, .push (.bigint 0x100000000), .opcode "OP_LESSTHAN", _] : List StackOp) =
            [.dup, .push (.bigint 0x100000000), .opcode "OP_LESSTHAN"] ++ [_] from rfl]
        rw [runOps_append, hHead3]; dsimp only
        rw [runOps_ifOp_true _ _ _ _ rfl]
        have hLow := runOps_numToLowBytes 4 n rest s0 rfl
        cases hEnc : num2binEncode? (n : Int) 5 with
        | none =>
            simp only [hEnc] at hLow
            obtain ⟨e, he⟩ := hLow
            exact ⟨e, by
              rw [runOps_append]
              have he' : runOps [.push (.bigint (4 + 1)), .opcode "OP_NUM2BIN",
                  .push (.bigint 4), .opcode "OP_SPLIT", .drop] s0 = .error e := by
                simpa [s0] using he
              rw [he']⟩
        | some bs =>
            simp only [hEnc] at hLow
            rw [runOps_append]
            have hLow' : runOps [.push (.bigint (4 + 1)), .opcode "OP_NUM2BIN",
                .push (.bigint 4), .opcode "OP_SPLIT", .drop] s0 =
                .ok { s0 with stack := .vBytes (bs.extract 0 4) :: rest } := by
              simpa [s0] using hLow
            rw [hLow']; dsimp only
            simp [s0, runOps, stepNonIf, runOpcode, applySwap, liftBytesBin, popN,
              StackState.push, StackState.pop?, asBytesNum?, asBytes?]
      · have hLt3 : ¬((n : Int) < 0x100000000) := by omega
        simp only [h3, ↓reduceIte]
        have hHead3 :
            runOps [.dup, .push (.bigint 0x100000000), .opcode "OP_LESSTHAN"] s0 =
            .ok { s0 with stack := .vBool false :: .vBigint (n : Int) :: rest } := by
          simp [s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
            StackState.push, StackState.pop?, asNum?, asInt?, hLt3]
        rw [show ([.dup, .push (.bigint 0x100000000), .opcode "OP_LESSTHAN", _] : List StackOp) =
            [.dup, .push (.bigint 0x100000000), .opcode "OP_LESSTHAN"] ++ [_] from rfl]
        rw [runOps_append, hHead3]; dsimp only
        rw [runOps_ifOp_false _ _ _ _ rfl]
        have hLow := runOps_numToLowBytes 8 n rest s0 rfl
        cases hEnc : num2binEncode? (n : Int) 9 with
        | none =>
            simp only [hEnc] at hLow
            obtain ⟨e, he⟩ := hLow
            exact ⟨e, by
              rw [runOps_append]
              have he' : runOps [.push (.bigint (8 + 1)), .opcode "OP_NUM2BIN",
                  .push (.bigint 8), .opcode "OP_SPLIT", .drop] s0 = .error e := by
                simpa [s0] using he
              rw [he']⟩
        | some bs =>
            simp only [hEnc] at hLow
            rw [runOps_append]
            have hLow' : runOps [.push (.bigint (8 + 1)), .opcode "OP_NUM2BIN",
                .push (.bigint 8), .opcode "OP_SPLIT", .drop] s0 =
                .ok { s0 with stack := .vBytes (bs.extract 0 8) :: rest } := by
              simpa [s0] using hLow
            rw [hLow']; dsimp only
            simp [s0, runOps, stepNonIf, runOpcode, applySwap, liftBytesBin, popN,
              StackState.push, StackState.pop?, asBytesNum?, asBytes?]

/-! ## 2. `varintStripOpsStruct` ↔ `stripVarIntChecked` -/

/-- Structured `.ifOp` form of `Lower.varintStripOps`. -/
def varintStripOpsStruct : List StackOp :=
  let opc (s : String) : StackOp := .opcode s
  let push (n : Int) : StackOp := .push (.bigint n)
  let dropMore (n : Int) : List StackOp := [push n, opc "OP_SPLIT", .nip]
  [ push 1, opc "OP_SPLIT", .swap
  , .push (.bytes (ByteArray.mk #[0x00])), opc "OP_CAT", opc "OP_BIN2NUM"
  , .dup, push 253, opc "OP_LESSTHAN"
  , .ifOp [.drop]
      (some [ .dup, push 254, opc "OP_NUMEQUAL"
            , .ifOp (.drop :: dropMore 4)
                (some [ .dup, push 255, opc "OP_NUMEQUAL"
                      , .ifOp (.drop :: dropMore 8)
                          (some (.drop :: dropMore 2)) ]) ]) ]

theorem structureFlatIfs_varintStripOps :
    structureFlatIfs Lower.varintStripOps = some varintStripOpsStruct := by
  simp [structureFlatIfs, Lower.varintStripOps, varintStripOpsStruct,
    stackOpsNodeCount, structureFlatIfsAux]

private theorem runOps_dropMore (k : Nat) (bs : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes bs :: rest) :
    (k ≤ bs.size →
      runOps [.push (.bigint (k : Int)), .opcode "OP_SPLIT", .nip] s =
        .ok { s with stack := .vBytes (bs.extract k bs.size) :: rest }) ∧
    (bs.size < k →
      ∃ e, runOps [.push (.bigint (k : Int)), .opcode "OP_SPLIT", .nip] s = .error e) := by
  cases s with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  have hNonNeg : ¬((k : Int) < 0) := by omega
  have hToNat : (k : Int).toNat = k := rfl
  constructor
  · intro hLe
    have hNotGt : ¬(bs.size < k) := by omega
    simp [runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
      asBytesNum?, asBytes?, asNonNegativeNatNum?, asNum?, asInt?, applyNip,
      hNonNeg, hToNat, hNotGt]
  · intro hLt
    exact ⟨EvalError.unsupported "OP_SPLIT: index past end", by
      simp [runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
        asBytesNum?, asBytes?, asNonNegativeNatNum?, asNum?, asInt?, hNonNeg, hToNat, hLt]⟩

theorem runOps_varintStripOpsStruct (bs : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes bs :: rest) :
    match stripVarIntChecked bs with
    | .ok out =>
        runOps varintStripOpsStruct s = .ok { s with stack := .vBytes out :: rest }
    | .error _ =>
        ∃ e, runOps varintStripOpsStruct s = .error e := by
  cases s with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  let s0 : StackState := { stack := .vBytes bs :: rest, altstack := alt, outputs := out, props := pr, preimage := pre }
  change match stripVarIntChecked bs with
    | .ok o => runOps varintStripOpsStruct s0 = .ok { s0 with stack := .vBytes o :: rest }
    | .error _ => ∃ e, runOps varintStripOpsStruct s0 = .error e
  unfold varintStripOpsStruct stripVarIntChecked
  by_cases hSz : bs.size < 1
  · simp only [hSz, ↓reduceIte]
    exact ⟨EvalError.unsupported "OP_SPLIT: index past end", by
      simp [s0, runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
        asBytesNum?, asBytes?, asNonNegativeNatNum?, asNum?, asInt?, hSz]⟩
  · simp only [hSz, ↓reduceIte]
    let fb : Int := decodeMinimalLE (bs.extract 0 1 ++ ByteArray.mk #[0x00])
    let tl : ByteArray := bs.extract 1 bs.size
    let s1 : StackState := { s0 with stack := .vBigint fb :: .vBytes tl :: rest }
    let sTl : StackState := { s0 with stack := .vBytes tl :: rest }
    have hPre :
        runOps [.push (.bigint 1), .opcode "OP_SPLIT", .swap,
                .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"] s0 =
        .ok s1 := by
      simp [s0, s1, fb, tl, runOps, stepNonIf, runOpcode, popN, applySwap, liftBytesBin,
        StackState.push, StackState.pop?, asBytesNum?, asBytes?, asNonNegativeNatNum?,
        asNum?, asInt?, hSz]
    rw [show ([.push (.bigint 1), .opcode "OP_SPLIT", .swap,
              .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM",
              .dup, .push (.bigint 253), .opcode "OP_LESSTHAN", _] : List StackOp) =
        [.push (.bigint 1), .opcode "OP_SPLIT", .swap,
         .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"] ++
        [.dup, .push (.bigint 253), .opcode "OP_LESSTHAN", _] from rfl]
    rw [runOps_append, hPre]; dsimp only
    change match (if fb < 253 then (Except.ok tl : EvalResult ByteArray)
                  else if (fb == 254) = true then
                    if tl.size < 4 then Except.error (.unsupported "OP_SPLIT out of bounds")
                    else Except.ok (tl.extract 4 tl.size)
                  else if (fb == 255) = true then
                    if tl.size < 8 then Except.error (.unsupported "OP_SPLIT out of bounds")
                    else Except.ok (tl.extract 8 tl.size)
                  else
                    if tl.size < 2 then Except.error (.unsupported "OP_SPLIT out of bounds")
                    else Except.ok (tl.extract 2 tl.size)) with
      | .ok o => _ | .error _ => _
    by_cases h1 : fb < 253
    · simp only [h1, ↓reduceIte]
      have hStep1 :
          runOps [.dup, .push (.bigint 253), .opcode "OP_LESSTHAN"] s1 =
          .ok { s1 with stack := .vBool true :: .vBigint fb :: .vBytes tl :: rest } := by
        simp [s1, s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
          StackState.push, StackState.pop?, asNum?, asInt?, h1]
      rw [show ([.dup, .push (.bigint 253), .opcode "OP_LESSTHAN", _] : List StackOp) =
          [.dup, .push (.bigint 253), .opcode "OP_LESSTHAN"] ++ [_] from rfl]
      rw [runOps_append, hStep1]; dsimp only
      rw [runOps_ifOp_true _ _ _ _ rfl]
      simp [s1, s0, runOps, stepNonIf, applyDrop]
    · simp only [h1, ↓reduceIte]
      have hStep1 :
          runOps [.dup, .push (.bigint 253), .opcode "OP_LESSTHAN"] s1 =
          .ok { s1 with stack := .vBool false :: .vBigint fb :: .vBytes tl :: rest } := by
        simp [s1, s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
          StackState.push, StackState.pop?, asNum?, asInt?, h1]
      rw [show ([.dup, .push (.bigint 253), .opcode "OP_LESSTHAN", _] : List StackOp) =
          [.dup, .push (.bigint 253), .opcode "OP_LESSTHAN"] ++ [_] from rfl]
      rw [runOps_append, hStep1]; dsimp only
      rw [runOps_ifOp_false _ _ _ _ rfl]
      by_cases h2 : fb = 254
      · have h2b : (fb == 254) = true := by simp [h2]
        simp only [h2b, ↓reduceIte]
        have hStep2 :
            runOps [.dup, .push (.bigint 254), .opcode "OP_NUMEQUAL"] s1 =
            .ok { s1 with stack := .vBool true :: .vBigint fb :: .vBytes tl :: rest } := by
          simp [s1, s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
            StackState.push, StackState.pop?, asNum?, asInt?, h2]
        rw [show ([.dup, .push (.bigint 254), .opcode "OP_NUMEQUAL", _] : List StackOp) =
            [.dup, .push (.bigint 254), .opcode "OP_NUMEQUAL"] ++ [_] from rfl]
        rw [runOps_append, hStep2]; dsimp only
        rw [runOps_ifOp_true _ _ _ _ rfl]
        have hDrop : runOps [.drop] s1 = .ok sTl := by simp [s1, sTl, s0, runOps, stepNonIf, applyDrop]
        have hDM := runOps_dropMore 4 tl rest sTl rfl
        rw [show ([.drop, .push (.bigint 4), .opcode "OP_SPLIT", .nip] : List StackOp) =
            [.drop] ++ [.push (.bigint 4), .opcode "OP_SPLIT", .nip] from rfl]
        rw [runOps_append, hDrop]; dsimp only
        by_cases hTl : tl.size < 4
        · simp only [hTl, ↓reduceIte]; exact hDM.2 hTl
        · simp only [hTl, ↓reduceIte]; exact hDM.1 (by omega)
      · have h2b : (fb == 254) = false := beq_false_of_ne h2
        simp only [h2b, Bool.false_eq_true, ↓reduceIte]
        have hStep2 :
            runOps [.dup, .push (.bigint 254), .opcode "OP_NUMEQUAL"] s1 =
            .ok { s1 with stack := .vBool false :: .vBigint fb :: .vBytes tl :: rest } := by
          simp [s1, s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
            StackState.push, StackState.pop?, asNum?, asInt?, h2]
        rw [show ([.dup, .push (.bigint 254), .opcode "OP_NUMEQUAL", _] : List StackOp) =
            [.dup, .push (.bigint 254), .opcode "OP_NUMEQUAL"] ++ [_] from rfl]
        rw [runOps_append, hStep2]; dsimp only
        rw [runOps_ifOp_false _ _ _ _ rfl]
        by_cases h3 : fb = 255
        · have h3b : (fb == 255) = true := by simp [h3]
          simp only [h3b, ↓reduceIte]
          have hStep3 :
              runOps [.dup, .push (.bigint 255), .opcode "OP_NUMEQUAL"] s1 =
              .ok { s1 with stack := .vBool true :: .vBigint fb :: .vBytes tl :: rest } := by
            simp [s1, s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
              StackState.push, StackState.pop?, asNum?, asInt?, h3]
          rw [show ([.dup, .push (.bigint 255), .opcode "OP_NUMEQUAL", _] : List StackOp) =
              [.dup, .push (.bigint 255), .opcode "OP_NUMEQUAL"] ++ [_] from rfl]
          rw [runOps_append, hStep3]; dsimp only
          rw [runOps_ifOp_true _ _ _ _ rfl]
          have hDrop : runOps [.drop] s1 = .ok sTl := by simp [s1, sTl, s0, runOps, stepNonIf, applyDrop]
          have hDM := runOps_dropMore 8 tl rest sTl rfl
          rw [show ([.drop, .push (.bigint 8), .opcode "OP_SPLIT", .nip] : List StackOp) =
              [.drop] ++ [.push (.bigint 8), .opcode "OP_SPLIT", .nip] from rfl]
          rw [runOps_append, hDrop]; dsimp only
          by_cases hTl : tl.size < 8
          · simp only [hTl, ↓reduceIte]; exact hDM.2 hTl
          · simp only [hTl, ↓reduceIte]; exact hDM.1 (by omega)
        · have h3b : (fb == 255) = false := beq_false_of_ne h3
          simp only [h3b, Bool.false_eq_true, ↓reduceIte]
          have hStep3 :
              runOps [.dup, .push (.bigint 255), .opcode "OP_NUMEQUAL"] s1 =
              .ok { s1 with stack := .vBool false :: .vBigint fb :: .vBytes tl :: rest } := by
            simp [s1, s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
              StackState.push, StackState.pop?, asNum?, asInt?, h3]
          rw [show ([.dup, .push (.bigint 255), .opcode "OP_NUMEQUAL", _] : List StackOp) =
              [.dup, .push (.bigint 255), .opcode "OP_NUMEQUAL"] ++ [_] from rfl]
          rw [runOps_append, hStep3]; dsimp only
          rw [runOps_ifOp_false _ _ _ _ rfl]
          have hDrop : runOps [.drop] s1 = .ok sTl := by simp [s1, sTl, s0, runOps, stepNonIf, applyDrop]
          have hDM := runOps_dropMore 2 tl rest sTl rfl
          rw [show ([.drop, .push (.bigint 2), .opcode "OP_SPLIT", .nip] : List StackOp) =
              [.drop] ++ [.push (.bigint 2), .opcode "OP_SPLIT", .nip] from rfl]
          rw [runOps_append, hDrop]; dsimp only
          by_cases hTl : tl.size < 2
          · simp only [hTl, ↓reduceIte]; exact hDM.2 hTl
          · simp only [hTl, ↓reduceIte]; exact hDM.1 (by omega)

/-! ## 3. `pushDataEncodeOpsStruct` ↔ `encodePushDataChecked` -/

/-- Structured `.ifOp` form of `Lower.pushDataEncodeOps`. -/
def pushDataEncodeOpsStruct : List StackOp :=
  let opc (s : String) : StackOp := .opcode s
  let push (n : Int) : StackOp := .push (.bigint n)
  [ opc "OP_SIZE", .dup, push 76, opc "OP_LESSTHAN"
  , .ifOp [push 2, opc "OP_NUM2BIN", push 1, opc "OP_SPLIT", .drop, .swap, opc "OP_CAT"]
      (some [ .dup, push 256, opc "OP_LESSTHAN"
            , .ifOp [push 2, opc "OP_NUM2BIN", push 1, opc "OP_SPLIT", .drop,
                     .push (.bytes (ByteArray.mk #[0x4c])), .swap, opc "OP_CAT",
                     .swap, opc "OP_CAT"]
                (some [ .dup, push 65536, opc "OP_LESSTHAN"
                      , .ifOp [push 4, opc "OP_NUM2BIN", push 2, opc "OP_SPLIT", .drop,
                               .push (.bytes (ByteArray.mk #[0x4d])), .swap, opc "OP_CAT",
                               .swap, opc "OP_CAT"]
                          (some [push 5, opc "OP_NUM2BIN", push 4, opc "OP_SPLIT", .drop,
                                 .push (.bytes (ByteArray.mk #[0x4e])), .swap, opc "OP_CAT",
                                 .swap, opc "OP_CAT"]) ]) ]) ]

theorem structureFlatIfs_pushDataEncodeOps :
    structureFlatIfs Lower.pushDataEncodeOps = some pushDataEncodeOpsStruct := by
  simp [structureFlatIfs, Lower.pushDataEncodeOps, pushDataEncodeOpsStruct,
    stackOpsNodeCount, structureFlatIfsAux]

private theorem runOps_pushDataArm (target splitW : Nat) (tag? : Option UInt8)
    (v : Value) (bs : ByteArray) (rest : List Value) (s : StackState)
    (hV : asBytesNum? v = some bs) (hLe : splitW ≤ target)
    (hStk : s.stack = .vBigint (bs.size : Int) :: v :: rest) :
    let core : List StackOp :=
      [.push (.bigint (target : Int)), .opcode "OP_NUM2BIN",
       .push (.bigint (splitW : Int)), .opcode "OP_SPLIT", .drop]
    let tail : List StackOp :=
      match tag? with
      | none => [.swap, .opcode "OP_CAT"]
      | some b => [.push (.bytes (ByteArray.mk #[b])), .swap, .opcode "OP_CAT",
                   .swap, .opcode "OP_CAT"]
    match num2binEncode? (bs.size : Int) target with
    | some hdr =>
        let res :=
          match tag? with
          | none => hdr.extract 0 splitW ++ bs
          | some b => ByteArray.mk #[b] ++ hdr.extract 0 splitW ++ bs
        runOps (core ++ tail) s = .ok { s with stack := .vBytes res :: rest }
    | none =>
        ∃ e, runOps (core ++ tail) s = .error e := by
  cases s with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  have hNonNeg1 : ¬((target : Int) < 0) := by omega
  have hNonNeg2 : ¬((splitW : Int) < 0) := by omega
  have hToNat1 : (target : Int).toNat = target := rfl
  have hToNat2 : (splitW : Int).toNat = splitW := rfl
  dsimp only
  rw [runOps_append]
  cases hEnc : num2binEncode? (bs.size : Int) target with
  | none =>
      refine ⟨EvalError.unsupported "OP_NUM2BIN: value does not fit target size", ?_⟩
      have hCoreErr :
          runOps [.push (.bigint (target : Int)), .opcode "OP_NUM2BIN",
                  .push (.bigint (splitW : Int)), .opcode "OP_SPLIT", .drop]
            { stack := .vBigint (bs.size : Int) :: v :: rest, altstack := alt,
              outputs := out, props := pr, preimage := pre } =
          .error (.unsupported "OP_NUM2BIN: value does not fit target size") := by
        simp [runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
          asNum?, asInt?, hNonNeg1, hToNat1, hEnc]
      rw [hCoreErr]
  | some hdr =>
      have hSz : hdr.size = target := num2binEncode?_size hEnc
      have hNotGt : ¬(hdr.size < splitW) := by omega
      have hCore :
          runOps [.push (.bigint (target : Int)), .opcode "OP_NUM2BIN",
                  .push (.bigint (splitW : Int)), .opcode "OP_SPLIT", .drop]
            { stack := .vBigint (bs.size : Int) :: v :: rest, altstack := alt,
              outputs := out, props := pr, preimage := pre } =
          .ok { stack := .vBytes (hdr.extract 0 splitW) :: v :: rest, altstack := alt,
                outputs := out, props := pr, preimage := pre } := by
        simp [runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
          asNum?, asInt?, asBytesNum?, asBytes?, asNonNegativeNatNum?, applyDrop,
          hNonNeg1, hNonNeg2, hToNat1, hToNat2, hEnc, hNotGt]
      rw [hCore]
      cases tag? with
      | none =>
          simp [runOps, stepNonIf, runOpcode, applySwap, liftBytesBin, popN,
            StackState.push, StackState.pop?, hV]
      | some b =>
          simp [runOps, stepNonIf, runOpcode, applySwap, liftBytesBin, popN,
            StackState.push, StackState.pop?, hV]

theorem runOps_pushDataEncodeOpsStruct (v : Value) (bs : ByteArray) (rest : List Value)
    (s : StackState) (hV : asBytesNum? v = some bs) (hStk : s.stack = v :: rest) :
    match encodePushDataChecked bs with
    | .ok out =>
        runOps pushDataEncodeOpsStruct s = .ok { s with stack := .vBytes out :: rest }
    | .error _ =>
        ∃ e, runOps pushDataEncodeOpsStruct s = .error e := by
  cases s with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  let s0 : StackState := { stack := v :: rest, altstack := alt, outputs := out, props := pr, preimage := pre }
  let s1 : StackState := { s0 with stack := .vBigint (bs.size : Int) :: v :: rest }
  change match encodePushDataChecked bs with
    | .ok o => runOps pushDataEncodeOpsStruct s0 = .ok { s0 with stack := .vBytes o :: rest }
    | .error _ => ∃ e, runOps pushDataEncodeOpsStruct s0 = .error e
  unfold pushDataEncodeOpsStruct encodePushDataChecked
  have hOfNat : Int.ofNat bs.size = (bs.size : Int) := rfl
  have hSize : runOps [.opcode "OP_SIZE"] s0 = .ok s1 := by
    simp [s0, s1, runOps, stepNonIf, runOpcode, StackState.push, hV]
  rw [show ([.opcode "OP_SIZE", .dup, .push (.bigint 76), .opcode "OP_LESSTHAN", _] : List StackOp) =
      [.opcode "OP_SIZE"] ++ [.dup, .push (.bigint 76), .opcode "OP_LESSTHAN", _] from rfl]
  rw [runOps_append, hSize]; dsimp only
  by_cases h1 : bs.size < 76
  · have hLt1 : ((bs.size : Int) < 76) := by omega
    simp only [h1, ↓reduceIte, hOfNat]
    have hHead1 :
        runOps [.dup, .push (.bigint 76), .opcode "OP_LESSTHAN"] s1 =
        .ok { s1 with stack := .vBool true :: .vBigint (bs.size : Int) :: v :: rest } := by
      simp [s1, s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
        StackState.push, StackState.pop?, asNum?, asInt?, hLt1]
    rw [show ([.dup, .push (.bigint 76), .opcode "OP_LESSTHAN", _] : List StackOp) =
        [.dup, .push (.bigint 76), .opcode "OP_LESSTHAN"] ++ [_] from rfl]
    rw [runOps_append, hHead1]; dsimp only
    rw [runOps_ifOp_true _ _ _ _ rfl]
    have hArm := runOps_pushDataArm 2 1 none v bs rest s1 hV (by omega) rfl
    cases hEnc : num2binEncode? (bs.size : Int) 2 <;> simpa [hEnc, s1, s0] using hArm
  · have hLt1 : ¬((bs.size : Int) < 76) := by omega
    simp only [h1, ↓reduceIte, hOfNat]
    have hHead1 :
        runOps [.dup, .push (.bigint 76), .opcode "OP_LESSTHAN"] s1 =
        .ok { s1 with stack := .vBool false :: .vBigint (bs.size : Int) :: v :: rest } := by
      simp [s1, s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
        StackState.push, StackState.pop?, asNum?, asInt?, hLt1]
    rw [show ([.dup, .push (.bigint 76), .opcode "OP_LESSTHAN", _] : List StackOp) =
        [.dup, .push (.bigint 76), .opcode "OP_LESSTHAN"] ++ [_] from rfl]
    rw [runOps_append, hHead1]; dsimp only
    rw [runOps_ifOp_false _ _ _ _ rfl]
    by_cases h2 : bs.size < 256
    · have hLt2 : ((bs.size : Int) < 256) := by omega
      simp only [h2, ↓reduceIte]
      have hHead2 :
          runOps [.dup, .push (.bigint 256), .opcode "OP_LESSTHAN"] s1 =
          .ok { s1 with stack := .vBool true :: .vBigint (bs.size : Int) :: v :: rest } := by
        simp [s1, s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
          StackState.push, StackState.pop?, asNum?, asInt?, hLt2]
      rw [show ([.dup, .push (.bigint 256), .opcode "OP_LESSTHAN", _] : List StackOp) =
          [.dup, .push (.bigint 256), .opcode "OP_LESSTHAN"] ++ [_] from rfl]
      rw [runOps_append, hHead2]; dsimp only
      rw [runOps_ifOp_true _ _ _ _ rfl]
      have hArm := runOps_pushDataArm 2 1 (some 0x4c) v bs rest s1 hV (by omega) rfl
      cases hEnc : num2binEncode? (bs.size : Int) 2 <;> simpa [hEnc, s1, s0] using hArm
    · have hLt2 : ¬((bs.size : Int) < 256) := by omega
      simp only [h2, ↓reduceIte]
      have hHead2 :
          runOps [.dup, .push (.bigint 256), .opcode "OP_LESSTHAN"] s1 =
          .ok { s1 with stack := .vBool false :: .vBigint (bs.size : Int) :: v :: rest } := by
        simp [s1, s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
          StackState.push, StackState.pop?, asNum?, asInt?, hLt2]
      rw [show ([.dup, .push (.bigint 256), .opcode "OP_LESSTHAN", _] : List StackOp) =
          [.dup, .push (.bigint 256), .opcode "OP_LESSTHAN"] ++ [_] from rfl]
      rw [runOps_append, hHead2]; dsimp only
      rw [runOps_ifOp_false _ _ _ _ rfl]
      by_cases h3 : bs.size < 65536
      · have hLt3 : ((bs.size : Int) < 65536) := by omega
        simp only [h3, ↓reduceIte]
        have hHead3 :
            runOps [.dup, .push (.bigint 65536), .opcode "OP_LESSTHAN"] s1 =
            .ok { s1 with stack := .vBool true :: .vBigint (bs.size : Int) :: v :: rest } := by
          simp [s1, s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
            StackState.push, StackState.pop?, asNum?, asInt?, hLt3]
        rw [show ([.dup, .push (.bigint 65536), .opcode "OP_LESSTHAN", _] : List StackOp) =
            [.dup, .push (.bigint 65536), .opcode "OP_LESSTHAN"] ++ [_] from rfl]
        rw [runOps_append, hHead3]; dsimp only
        rw [runOps_ifOp_true _ _ _ _ rfl]
        have hArm := runOps_pushDataArm 4 2 (some 0x4d) v bs rest s1 hV (by omega) rfl
        cases hEnc : num2binEncode? (bs.size : Int) 4 <;> simpa [hEnc, s1, s0] using hArm
      · have hLt3 : ¬((bs.size : Int) < 65536) := by omega
        simp only [h3, ↓reduceIte]
        have hHead3 :
            runOps [.dup, .push (.bigint 65536), .opcode "OP_LESSTHAN"] s1 =
            .ok { s1 with stack := .vBool false :: .vBigint (bs.size : Int) :: v :: rest } := by
          simp [s1, s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
            StackState.push, StackState.pop?, asNum?, asInt?, hLt3]
        rw [show ([.dup, .push (.bigint 65536), .opcode "OP_LESSTHAN", _] : List StackOp) =
            [.dup, .push (.bigint 65536), .opcode "OP_LESSTHAN"] ++ [_] from rfl]
        rw [runOps_append, hHead3]; dsimp only
        rw [runOps_ifOp_false _ _ _ _ rfl]
        have hArm := runOps_pushDataArm 5 4 (some 0x4e) v bs rest s1 hV (by omega) rfl
        cases hEnc : num2binEncode? (bs.size : Int) 5 <;> simpa [hEnc, s1, s0] using hArm

/-! ## 4. All 13 BIP-143 Preimage Extractors (`Lower.extractorBody` ↔ `evalExtractor?`) -/

def isPreimageExtractor (func : String) : Bool :=
  match func with
  | "extractVersion" | "extractHashPrevouts" | "extractHashSequence"
  | "extractOutpoint" | "extractOutputHash" | "extractHashOutputs"
  | "extractOutputs" | "extractLocktime" | "extractNLocktime"
  | "extractSigHashType" | "extractSequence" | "extractAmount"
  | "extractScriptCode" => true
  | _ => false

theorem noFlatIfTokens_extractorBody (func : String) :
    noFlatIfTokens (Lower.extractorBody func) = true := by
  unfold Lower.extractorBody
  split <;> simp [noFlatIfTokens]

private theorem runOps_unsignedBin2Num (bs : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes bs :: rest) :
    runOps [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"] s =
      .ok { s with stack := .vBigint (unsignedSliceInt bs) :: rest } := by
  cases s with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  simp [unsignedSliceInt, runOps, stepNonIf, runOpcode, liftBytesBin, popN,
    StackState.push, StackState.pop?, asBytesNum?, asBytes?]

private theorem runOps_frontSlice (off len : Nat) (v : Value) (pre : ByteArray)
    (rest : List Value) (s : StackState)
    (hV : asBytesNum? v = some pre) (hStk : s.stack = v :: rest) :
    (off + len ≤ pre.size →
      runOps [.push (.bigint (off : Int)), .opcode "OP_SPLIT", .nip,
              .push (.bigint (len : Int)), .opcode "OP_SPLIT", .drop] s =
        .ok { s with stack := .vBytes (pre.extract off (off + len)) :: rest }) ∧
    (pre.size < off + len →
      ∃ e, runOps [.push (.bigint (off : Int)), .opcode "OP_SPLIT", .nip,
                   .push (.bigint (len : Int)), .opcode "OP_SPLIT", .drop] s = .error e) := by
  cases s with | mk st alt out pr preImg =>
  simp only at hStk; subst hStk
  have hNN1 : ¬((off : Int) < 0) := by omega
  have hNN2 : ¬((len : Int) < 0) := by omega
  have hTN1 : (off : Int).toNat = off := rfl
  have hTN2 : (len : Int).toNat = len := rfl
  constructor
  · intro hLe
    have hNG1 : ¬(pre.size < off) := by omega
    have hNG2 : ¬(pre.size - off < len) := by omega
    have hEx := byteArray_extract_tail_prefix pre off len hLe
    simp [runOps, stepNonIf, runOpcode, popN, applyNip, applyDrop,
      StackState.push, StackState.pop?, asNonNegativeNatNum?,
      asNum?, asInt?, hV, hNN1, hNN2, hTN1, hTN2, hNG1, hNG2, hEx]
  · intro hLt
    by_cases hOff : pre.size < off
    · exact ⟨EvalError.unsupported "OP_SPLIT: index past end", by
        simp [runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
          asNonNegativeNatNum?, asNum?, asInt?, hV, hNN1, hTN1, hOff]⟩
    · have hG2 : pre.size - off < len := by omega
      exact ⟨EvalError.unsupported "OP_SPLIT: index past end", by
        simp [runOps, stepNonIf, runOpcode, popN, applyNip,
          StackState.push, StackState.pop?, asNonNegativeNatNum?,
          asNum?, asInt?, hV, hNN1, hNN2, hTN1, hTN2, hOff, hG2]⟩

private theorem runOps_tailSlice (fromEnd len : Nat) (hFL : len ≤ fromEnd)
    (v : Value) (pre : ByteArray) (rest : List Value) (s : StackState)
    (hV : asBytesNum? v = some pre) (hStk : s.stack = v :: rest) :
    (fromEnd ≤ pre.size →
      runOps [.opcode "OP_SIZE", .push (.bigint (fromEnd : Int)), .opcode "OP_SUB",
              .opcode "OP_SPLIT", .nip,
              .push (.bigint (len : Int)), .opcode "OP_SPLIT", .drop] s =
        .ok { s with stack := .vBytes (pre.extract (pre.size - fromEnd) (pre.size - (fromEnd - len))) :: rest }) ∧
    (pre.size < fromEnd →
      ∃ e, runOps [.opcode "OP_SIZE", .push (.bigint (fromEnd : Int)), .opcode "OP_SUB",
                   .opcode "OP_SPLIT", .nip,
                   .push (.bigint (len : Int)), .opcode "OP_SPLIT", .drop] s = .error e) := by
  cases s with | mk st alt out pr preImg =>
  simp only at hStk; subst hStk
  have hNN2 : ¬((len : Int) < 0) := by omega
  have hTN2 : (len : Int).toNat = len := rfl
  constructor
  · intro hLe
    have hDiffNN : ¬(((pre.size : Int) - (fromEnd : Int)) < 0) := by omega
    have hDiffTN : ((pre.size : Int) - (fromEnd : Int)).toNat = pre.size - fromEnd := by omega
    have hNG1 : ¬(pre.size < pre.size - fromEnd) := by omega
    have hNG2 : ¬(pre.size - (pre.size - fromEnd) < len) := by omega
    have hEx : (pre.extract (pre.size - fromEnd) pre.size).extract 0 len =
        pre.extract (pre.size - fromEnd) (pre.size - (fromEnd - len)) := by
      have h1 := byteArray_extract_tail_prefix pre (pre.size - fromEnd) len (by omega)
      have hArith : pre.size - fromEnd + len = pre.size - (fromEnd - len) := by omega
      rw [hArith] at h1; exact h1
    simp [runOps, stepNonIf, runOpcode, popN, liftIntBinNum, applyNip, applyDrop,
      StackState.push, StackState.pop?, asNonNegativeNatNum?,
      asNum?, asInt?, hV, hDiffNN, hDiffTN, hNG1, hNN2, hTN2, hNG2, hEx]
  · intro hLt
    have hDiffNeg : ((pre.size : Int) - (fromEnd : Int)) < 0 := by omega
    exact ⟨EvalError.typeError "OP_SPLIT expects bytes and non-negative index", by
      simp [runOps, stepNonIf, runOpcode, popN, liftIntBinNum,
        StackState.push, StackState.pop?, asNonNegativeNatNum?,
        asNum?, asInt?, hV, hDiffNeg]⟩

/-- Exact stack simulation of all 13 BIP-143 preimage extractors in `Lower.extractorBody`. -/
theorem runOps_extractorBody (func : String) (v : Value) (pre : ByteArray)
    (rest : List Value) (s : StackState)
    (hExt : isPreimageExtractor func = true)
    (hV : valueAsBytesNum? v = some pre)
    (hStk : s.stack = v :: rest) :
    match evalExtractor? func [v] with
    | .ok (some res) =>
        runOps (Lower.extractorBody func) s = .ok { s with stack := res :: rest }
    | .ok none => False
    | .error _ =>
        ∃ e, runOps (Lower.extractorBody func) s = .error e := by
  have hVB : asBytesNum? v = some pre := by rwa [← valueAsBytesNum?_eq_asBytesNum?]
  cases s with | mk st alt out pr preImg =>
  simp only at hStk; subst hStk
  let s0 : StackState := { stack := v :: rest, altstack := alt, outputs := out, props := pr, preimage := preImg }
  change match evalExtractor? func [v] with
    | .ok (some res) => runOps (Lower.extractorBody func) s0 = .ok { s0 with stack := res :: rest }
    | .ok none => False
    | .error _ => ∃ e, runOps (Lower.extractorBody func) s0 = .error e
  unfold isPreimageExtractor at hExt
  split at hExt
  · -- extractVersion
    simp only [evalExtractor?, hV, Lower.extractorBody]
    by_cases hLt : pre.size < 4
    · simp only [hLt, ↓reduceIte]
      exact ⟨EvalError.unsupported "OP_SPLIT: index past end", by
        rw [runOps_append]
        simp [s0, runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
          asNonNegativeNatNum?, asNum?, asInt?, hVB, hLt]⟩
    · simp only [hLt, ↓reduceIte]
      have hPre :
          runOps [.push (.bigint 4), .opcode "OP_SPLIT", .drop] s0 =
          .ok { s0 with stack := .vBytes (pre.extract 0 4) :: rest } := by
        simp [s0, runOps, stepNonIf, runOpcode, popN, applyDrop,
          StackState.push, StackState.pop?, asNonNegativeNatNum?, asNum?, asInt?, hVB, hLt]
      rw [runOps_append, hPre]
      exact runOps_unsignedBin2Num (pre.extract 0 4) rest _ rfl
  · -- extractHashPrevouts
    simp only [evalExtractor?, hV, Lower.extractorBody]
    have hF := runOps_frontSlice 4 32 v pre rest s0 hVB rfl
    by_cases hLt : pre.size < 36
    · simp only [hLt, ↓reduceIte]; exact hF.2 (by omega)
    · simp only [hLt, ↓reduceIte]; exact hF.1 (by omega)
  · -- extractHashSequence
    simp only [evalExtractor?, hV, Lower.extractorBody]
    have hF := runOps_frontSlice 36 32 v pre rest s0 hVB rfl
    by_cases hLt : pre.size < 68
    · simp only [hLt, ↓reduceIte]; exact hF.2 (by omega)
    · simp only [hLt, ↓reduceIte]; exact hF.1 (by omega)
  · -- extractOutpoint
    simp only [evalExtractor?, hV, Lower.extractorBody]
    have hF := runOps_frontSlice 68 36 v pre rest s0 hVB rfl
    by_cases hLt : pre.size < 104
    · simp only [hLt, ↓reduceIte]; exact hF.2 (by omega)
    · simp only [hLt, ↓reduceIte]; exact hF.1 (by omega)
  · -- extractOutputHash
    simp only [evalExtractor?, hV, Lower.extractorBody]
    have hT := runOps_tailSlice 40 32 (by omega) v pre rest s0 hVB rfl
    by_cases hLt : pre.size < 40
    · simp only [hLt, ↓reduceIte]; exact hT.2 (by omega)
    · simp only [hLt, ↓reduceIte]; exact hT.1 (by omega)
  · -- extractHashOutputs
    simp only [evalExtractor?, hV, Lower.extractorBody]
    have hT := runOps_tailSlice 40 32 (by omega) v pre rest s0 hVB rfl
    by_cases hLt : pre.size < 40
    · simp only [hLt, ↓reduceIte]; exact hT.2 (by omega)
    · simp only [hLt, ↓reduceIte]; exact hT.1 (by omega)
  · -- extractOutputs
    simp only [evalExtractor?, hV, Lower.extractorBody]
    have hT := runOps_tailSlice 40 32 (by omega) v pre rest s0 hVB rfl
    by_cases hLt : pre.size < 40
    · simp only [hLt, ↓reduceIte]; exact hT.2 (by omega)
    · simp only [hLt, ↓reduceIte]; exact hT.1 (by omega)
  · -- extractLocktime
    simp only [evalExtractor?, hV, Lower.extractorBody]
    have hT := runOps_tailSlice 8 4 (by omega) v pre rest s0 hVB rfl
    simp only [show ((8 : Nat) : Int) = 8 from rfl, show ((4 : Nat) : Int) = 4 from rfl] at hT
    by_cases hLt : pre.size < 8
    · simp only [hLt, ↓reduceIte]
      rw [runOps_append]
      obtain ⟨e, he⟩ := hT.2 (by omega)
      exact ⟨e, by rw [he]⟩
    · simp only [hLt, ↓reduceIte]
      rw [runOps_append, hT.1 (by omega)]
      exact runOps_unsignedBin2Num _ rest _ rfl
  · -- extractNLocktime
    simp only [evalExtractor?, hV, Lower.extractorBody]
    have hT := runOps_tailSlice 8 4 (by omega) v pre rest s0 hVB rfl
    simp only [show ((8 : Nat) : Int) = 8 from rfl, show ((4 : Nat) : Int) = 4 from rfl] at hT
    by_cases hLt : pre.size < 8
    · simp only [hLt, ↓reduceIte]
      rw [runOps_append]
      obtain ⟨e, he⟩ := hT.2 (by omega)
      exact ⟨e, by rw [he]⟩
    · simp only [hLt, ↓reduceIte]
      rw [runOps_append, hT.1 (by omega)]
      exact runOps_unsignedBin2Num _ rest _ rfl
  · -- extractSigHashType
    simp only [evalExtractor?, hV, Lower.extractorBody]
    by_cases hLt : pre.size < 4
    · simp only [hLt, ↓reduceIte]
      have hNeg : ((pre.size : Int) - 4) < 0 := by omega
      exact ⟨EvalError.typeError "OP_SPLIT expects bytes and non-negative index", by
        rw [runOps_append]
        simp [s0, runOps, stepNonIf, runOpcode, popN, liftIntBinNum,
          StackState.push, StackState.pop?, asNonNegativeNatNum?, asNum?, asInt?, hVB, hNeg]⟩
    · simp only [hLt, ↓reduceIte]
      have hNN : ¬(((pre.size : Int) - 4) < 0) := by omega
      have hTN : ((pre.size : Int) - 4).toNat = pre.size - 4 := by omega
      have hNG : ¬(pre.size < pre.size - 4) := by omega
      have hHead :
          runOps [.opcode "OP_SIZE", .push (.bigint 4), .opcode "OP_SUB",
                  .opcode "OP_SPLIT", .nip] s0 =
          .ok { s0 with stack := .vBytes (pre.extract (pre.size - 4) pre.size) :: rest } := by
        simp [s0, runOps, stepNonIf, runOpcode, popN, liftIntBinNum, applyNip,
          StackState.push, StackState.pop?, asNonNegativeNatNum?, asNum?, asInt?,
          hVB, hNN, hTN, hNG]
      rw [runOps_append, hHead]
      exact runOps_unsignedBin2Num _ rest _ rfl
  · -- extractSequence
    simp only [evalExtractor?, hV, Lower.extractorBody]
    have hT := runOps_tailSlice 44 4 (by omega) v pre rest s0 hVB rfl
    simp only [show ((44 : Nat) : Int) = 44 from rfl, show ((4 : Nat) : Int) = 4 from rfl] at hT
    by_cases hLt : pre.size < 44
    · simp only [hLt, ↓reduceIte]
      rw [runOps_append]
      obtain ⟨e, he⟩ := hT.2 (by omega)
      exact ⟨e, by rw [he]⟩
    · simp only [hLt, ↓reduceIte]
      rw [runOps_append, hT.1 (by omega)]
      exact runOps_unsignedBin2Num _ rest _ rfl
  · -- extractAmount
    simp only [evalExtractor?, hV, Lower.extractorBody]
    have hT := runOps_tailSlice 52 8 (by omega) v pre rest s0 hVB rfl
    simp only [show ((52 : Nat) : Int) = 52 from rfl, show ((8 : Nat) : Int) = 8 from rfl] at hT
    have hSplit :
        ([.opcode "OP_SIZE", .push (.bigint 52), .opcode "OP_SUB", .opcode "OP_SPLIT", .nip,
          .push (.bigint 8), .opcode "OP_SPLIT", .drop, .opcode "OP_BIN2NUM"] : List StackOp) =
        [.opcode "OP_SIZE", .push (.bigint 52), .opcode "OP_SUB", .opcode "OP_SPLIT", .nip,
         .push (.bigint 8), .opcode "OP_SPLIT", .drop] ++ [.opcode "OP_BIN2NUM"] := rfl
    rw [hSplit, runOps_append]
    by_cases hLt : pre.size < 52
    · simp only [hLt, ↓reduceIte]
      obtain ⟨e, he⟩ := hT.2 (by omega)
      exact ⟨e, by rw [he]⟩
    · simp only [hLt, ↓reduceIte]
      rw [hT.1 (by omega)]
      simp [s0, runOps, stepNonIf, runOpcode, StackState.push, StackState.pop?, asBytes?]
  · -- extractScriptCode
    simp only [evalExtractor?, hV, Lower.extractorBody]
    by_cases hLt : pre.size < 156
    · simp only [hLt, ↓reduceIte]
      by_cases h104 : pre.size < 104
      · exact ⟨EvalError.unsupported "OP_SPLIT: index past end", by
          simp [s0, runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
            asNonNegativeNatNum?, asNum?, asInt?, hVB, h104]⟩
      · have hNeg : (((pre.size - 104 : Nat) : Int) - 52) < 0 := by omega
        exact ⟨EvalError.typeError "OP_SPLIT expects bytes and non-negative index", by
          simp [s0, runOps, stepNonIf, runOpcode, popN, applyNip, liftIntBinNum,
            StackState.push, StackState.pop?, asNonNegativeNatNum?,
            asNum?, asInt?, hVB, h104, hNeg]⟩
    · simp only [hLt, ↓reduceIte]
      have hNG1 : ¬(pre.size < 104) := by omega
      have hNN : ¬((((pre.size - 104 : Nat) : Int) - 52) < 0) := by omega
      have hTN : (((pre.size - 104 : Nat) : Int) - 52).toNat = pre.size - 156 := by omega
      have hNG2 : ¬(pre.size - 104 < pre.size - 156) := by omega
      have hEx : (pre.extract 104 pre.size).extract 0 (pre.size - 156) =
          pre.extract 104 (pre.size - 52) := by
        have h1 := byteArray_extract_tail_prefix pre 104 (pre.size - 156) (by omega)
        have hArith : 104 + (pre.size - 156) = pre.size - 52 := by omega
        rw [hArith] at h1; exact h1
      simp [s0, runOps, stepNonIf, runOpcode, popN, applyNip, applyDrop, liftIntBinNum,
        StackState.push, StackState.pop?, asNonNegativeNatNum?,
        asNum?, asInt?, hVB, hNG1, hNN, hTN, hNG2, hEx]
  · simp at hExt

/-! ## 5. R-010 `_codePart` Authentication (`emitCodePartAuthentication` ↔ `authCodePartChecked`) -/

theorem stateFieldSize?_eq_fixedStateFieldSize? (t : ANFType) :
    stateFieldSize? t = Lower.fixedStateFieldSize? t := by
  cases t <;> rfl

theorem fixedStateSectionLen?_eq (props : List ANFProperty) :
    fixedStateSectionLen? props = Lower.fixedStateSectionLength? props := by
  unfold fixedStateSectionLen? Lower.fixedStateSectionLength? Lower.mutableProperties
  induction (props.filter (fun p => !p.readonly)) with
  | nil => rfl
  | cons p ps ih =>
      simp only [fixedStateSectionLenGo, Lower.fixedStateSectionLengthGo,
        stateFieldSize?_eq_fixedStateFieldSize?, ih]
      cases Lower.fixedStateFieldSize? p.type <;> cases Lower.fixedStateSectionLengthGo ps <;> rfl

theorem noFlatIfTokens_codePartAuthAfterPick (hasState : Bool) (fixedRestLen : Option Nat) :
    noFlatIfTokens (Lower.codePartAuthAfterPick hasState fixedRestLen) = true := by
  unfold Lower.codePartAuthAfterPick Lower.verifyCodePartLenOps
  cases hasState <;> cases fixedRestLen <;> simp [noFlatIfTokens]

/-- Structured counterpart of `Lower.emitCodePartAuthentication`. -/
def emitCodePartAuthenticationStruct (sm : StackMap) (props : List ANFProperty) : List StackOp :=
  let opc (s : String) : StackOp := .opcode s
  let push (n : Int) : StackOp := .push (.bigint n)
  let headerOps : List StackOp :=
    [.dup, push 104, opc "OP_SPLIT", .nip,
     opc "OP_SIZE", push 52, opc "OP_SUB", opc "OP_SPLIT", .drop]
    ++ varintStripOpsStruct
  let smWork := sm.pushAnon
  let (sCode, _) := Lower.bringToTop smWork "_codePart" false
  let hasState := Lower.hasStateSection props
  let pinOps : List StackOp :=
    match hasState, Lower.fixedStateSectionLength? props with
    | true, none   => Lower.codePartAuthAfterPick true none
    | true, some n => Lower.codePartAuthAfterPick true (some (1 + n))
    | false, _     => Lower.codePartAuthAfterPick false (some 0)
  headerOps ++ sCode ++ pinOps

theorem structureFlatIfs_emitCodePartAuthentication (sm : StackMap) (props : List ANFProperty) :
    structureFlatIfs (Lower.emitCodePartAuthentication sm props).1 =
      some (emitCodePartAuthenticationStruct sm props) := by
  unfold Lower.emitCodePartAuthentication emitCodePartAuthenticationStruct
  dsimp only
  have h1 : structureFlatIfs [.dup, .push (.bigint 104), .opcode "OP_SPLIT", .nip,
      .opcode "OP_SIZE", .push (.bigint 52), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] =
      some [.dup, .push (.bigint 104), .opcode "OP_SPLIT", .nip,
            .opcode "OP_SIZE", .push (.bigint 52), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] :=
    structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
  have hHead := structureFlatIfs_append h1 structureFlatIfs_varintStripOps
  have hCode : structureFlatIfs (Lower.bringToTop (sm.pushAnon) "_codePart" false).1 =
      some (Lower.bringToTop (sm.pushAnon) "_codePart" false).1 :=
    structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_bringToTop _ _ _)
  have hPin : noFlatIfTokens
      (match Lower.hasStateSection props, Lower.fixedStateSectionLength? props with
       | true, none   => Lower.codePartAuthAfterPick true none
       | true, some n => Lower.codePartAuthAfterPick true (some (1 + n))
       | false, _     => Lower.codePartAuthAfterPick false (some 0)) = true := by
    cases Lower.hasStateSection props <;> cases Lower.fixedStateSectionLength? props <;>
      exact noFlatIfTokens_codePartAuthAfterPick _ _
  exact structureFlatIfs_append (structureFlatIfs_append hHead hCode)
    (structureFlatIfs_of_noFlatIfTokens hPin)

private theorem decodeMinimalLE_zeros4 : decodeMinimalLE (ByteArray.mk #[0, 0, 0, 0]) = 0 := by
  have hL : (ByteArray.mk #[0, 0, 0, 0]).toList = [0, 0, 0, 0] := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  simp [decodeMinimalLE, decodeMagnitudeLE, hL]

private theorem runOps_verifyCodePartLenOps (n : Nat) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBigint (n : Int) :: rest) :
    runOps Lower.verifyCodePartLenOps s = .ok s := by
  cases s with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  have hGe : (n : Int) ≥ 0 := by omega
  simp [Lower.verifyCodePartLenOps, runOps, stepNonIf, runOpcode, applyDup,
    liftIntBinNum, popN, StackState.push, StackState.pop?, asBytes?, asNum?, asInt?, asBool?,
    decodeMinimalLE_zeros4, hGe]

private theorem runOps_opReturnPrefixCheck (bs : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes bs :: rest) :
    if bs.size < 1 then
      ∃ e, runOps [.push (.bigint 1), .opcode "OP_SPLIT", .drop,
                   .push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_EQUALVERIFY"] s = .error e
    else if (bs.extract 0 1).toList = [0x6a] then
      runOps [.push (.bigint 1), .opcode "OP_SPLIT", .drop,
              .push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_EQUALVERIFY"] s =
        .ok { s with stack := rest }
    else
      runOps [.push (.bigint 1), .opcode "OP_SPLIT", .drop,
              .push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_EQUALVERIFY"] s =
        .error .assertFailed := by
  cases s with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  by_cases h1 : bs.size < 1
  · simp only [h1, ↓reduceIte]
    exact ⟨EvalError.unsupported "OP_SPLIT: index past end", by
      simp [runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
        asNonNegativeNatNum?, asNum?, asInt?, h1]⟩
  · simp only [h1, ↓reduceIte]
    have hPre :
        runOps [.push (.bigint 1), .opcode "OP_SPLIT", .drop]
          { stack := .vBytes bs :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } =
        .ok { stack := .vBytes (bs.extract 0 1) :: rest, altstack := alt,
              outputs := out, props := pr, preimage := pre } := by
      simp [runOps, stepNonIf, runOpcode, popN, applyDrop, StackState.push, StackState.pop?,
        asNonNegativeNatNum?, asNum?, asInt?, h1]
    have hSplit :
        ([.push (.bigint 1), .opcode "OP_SPLIT", .drop,
          .push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_EQUALVERIFY"] : List StackOp) =
        [.push (.bigint 1), .opcode "OP_SPLIT", .drop] ++
        [.push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_EQUALVERIFY"] := rfl
    have hMk : (ByteArray.mk #[0x6a]).toList = [0x6a] := by
      rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
    by_cases hRet : (bs.extract 0 1).toList = [0x6a]
    · simp only [hRet, ↓reduceIte]
      rw [hSplit, runOps_append, hPre]
      simp [runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?, asBytes?, hMk, hRet]
    · simp only [hRet, ↓reduceIte]
      rw [hSplit, runOps_append, hPre]
      simp [runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?, asBytes?, hMk, hRet]

private theorem runOps_codePartAuthAfterPick (hasState : Bool) (fixedRestLen : Option Nat)
    (sc codePart : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes codePart :: .vBytes sc :: rest) :
    let check : EvalResult Unit :=
      if codePart.size < 2 then .error (.typeError "OP_SPLIT")
      else
        let cut := codePart.size - 2
        if sc.size < cut then .error (.unsupported "OP_SPLIT")
        else
          let scPrefix := sc.extract 0 cut
          let scRest := sc.extract cut sc.size
          let sizeOk : Bool :=
            match fixedRestLen with
            | some n => decide (scRest.size = n)
            | none => true
          if !sizeOk then .error .assertFailed
          else if hasState then
            if scRest.size < 1 then .error (.unsupported "OP_SPLIT")
            else if (scRest.extract 0 1).toList ≠ [0x6a] then .error .assertFailed
            else if (ByteArray.mk #[0x61, 0xab] ++ scPrefix).toList ≠ codePart.toList then
              .error .assertFailed
            else .ok ()
          else
            if (ByteArray.mk #[0x61, 0xab] ++ scPrefix).toList ≠ codePart.toList then
              .error .assertFailed
            else .ok ()
    match check with
    | .ok () => runOps (Lower.codePartAuthAfterPick hasState fixedRestLen) s =
        .ok { s with stack := rest }
    | .error _ => ∃ e, runOps (Lower.codePartAuthAfterPick hasState fixedRestLen) s = .error e := by
  cases s with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  let s0 : StackState := { stack := .vBytes codePart :: .vBytes sc :: rest, altstack := alt, outputs := out, props := pr, preimage := pre }
  dsimp only
  unfold Lower.codePartAuthAfterPick
  let lenPin : List StackOp :=
    match hasState, fixedRestLen with
    | true, none => Lower.verifyCodePartLenOps
    | _, _ => []
  let sizePin : List StackOp :=
    match fixedRestLen with
    | some n => [.opcode "OP_SIZE", .push (.bigint (n : Int)), .opcode "OP_NUMEQUALVERIFY"]
    | none => []
  let restPin : List StackOp :=
    if hasState then
      [.push (.bigint 1), .opcode "OP_SPLIT", .drop,
       .push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_EQUALVERIFY"]
    else [.drop]
  let finPin : List StackOp :=
    [.push (.bytes (ByteArray.mk #[0x61, 0xab])), .swap, .opcode "OP_CAT",
     .opcode "OP_EQUALVERIFY"]
  have hStep1 :
      runOps ([.opcode "OP_SIZE"] ++ lenPin) s0 =
      .ok { s0 with stack := .vBigint (codePart.size : Int) :: .vBytes codePart :: .vBytes sc :: rest } := by
    rw [runOps_append]
    have hSz : runOps [.opcode "OP_SIZE"] s0 =
        .ok { s0 with stack := .vBigint (codePart.size : Int) :: .vBytes codePart :: .vBytes sc :: rest } := by
      simp [s0, runOps, stepNonIf, runOpcode, StackState.push, asBytesNum?, asBytes?]
    rw [hSz]; dsimp only
    cases hasState <;> cases fixedRestLen
    · simp [lenPin, runOps]
    · simp [lenPin, runOps]
    · exact runOps_verifyCodePartLenOps codePart.size _ _ rfl
    · simp [lenPin, runOps]
  have hReass :
      ([.opcode "OP_SIZE"] ++ lenPin ++ [.push (.bigint 2), .opcode "OP_SUB", .rot, .swap, .opcode "OP_SPLIT"]
       ++ sizePin ++ restPin ++ finPin) =
      ([.opcode "OP_SIZE"] ++ lenPin) ++
      ([.push (.bigint 2), .opcode "OP_SUB", .rot, .swap, .opcode "OP_SPLIT"] ++
       (sizePin ++ (restPin ++ finPin))) := by
    simp [List.append_assoc]
  change match (_ : EvalResult Unit) with
    | Except.ok () => runOps ([.opcode "OP_SIZE"] ++ lenPin ++ [.push (.bigint 2), .opcode "OP_SUB", .rot, .swap, .opcode "OP_SPLIT"]
        ++ sizePin ++ restPin ++ finPin) s0 = .ok { s0 with stack := rest }
    | Except.error _ => ∃ e, runOps ([.opcode "OP_SIZE"] ++ lenPin ++ [.push (.bigint 2), .opcode "OP_SUB", .rot, .swap, .opcode "OP_SPLIT"]
        ++ sizePin ++ restPin ++ finPin) s0 = .error e
  rw [hReass, runOps_append, hStep1]; dsimp only
  rw [runOps_append]
  by_cases hCp2 : codePart.size < 2
  · simp only [hCp2, ↓reduceIte]
    have hNeg : ((codePart.size : Int) - 2) < 0 := by omega
    exact ⟨EvalError.typeError "OP_SPLIT expects bytes and non-negative index", by
      simp [s0, runOps, stepNonIf, runOpcode, liftIntBinNum, applyRot, applySwap, popN,
        StackState.push, StackState.pop?, asBytesNum?, asBytes?, asNonNegativeNatNum?,
        asNum?, asInt?, hNeg]⟩
  · simp only [hCp2, ↓reduceIte]
    have hNN : ¬(((codePart.size : Int) - 2) < 0) := by omega
    have hTN : ((codePart.size : Int) - 2).toNat = codePart.size - 2 := by omega
    by_cases hScCut : sc.size < codePart.size - 2
    · simp only [hScCut, ↓reduceIte]
      exact ⟨EvalError.unsupported "OP_SPLIT: index past end", by
        simp [s0, runOps, stepNonIf, runOpcode, liftIntBinNum, applyRot, applySwap, popN,
          StackState.push, StackState.pop?, asBytesNum?, asBytes?, asNonNegativeNatNum?,
          asNum?, asInt?, hNN, hTN, hScCut]⟩
    · simp only [hScCut, ↓reduceIte]
      have hStep2 :
          runOps [.push (.bigint 2), .opcode "OP_SUB", .rot, .swap, .opcode "OP_SPLIT"]
            { s0 with stack := .vBigint (codePart.size : Int) :: .vBytes codePart :: .vBytes sc :: rest } =
          .ok { s0 with stack := .vBytes (sc.extract (codePart.size - 2) sc.size) ::
                                 .vBytes (sc.extract 0 (codePart.size - 2)) :: .vBytes codePart :: rest } := by
        simp [s0, runOps, stepNonIf, runOpcode, liftIntBinNum, applyRot,
          applySwap, popN, StackState.push, StackState.pop?, asBytesNum?, asBytes?,
          asNonNegativeNatNum?, asNum?, asInt?, hNN, hTN, hScCut]
      rw [hStep2]; dsimp only
      generalize sc.extract 0 (codePart.size - 2) = scPre
      generalize sc.extract (codePart.size - 2) sc.size = scRest
      rw [runOps_append]
      have hSizePin :
          let ok : Bool := match fixedRestLen with | some n => decide (scRest.size = n) | none => true
          if ok then
            runOps sizePin { s0 with stack := .vBytes scRest :: .vBytes scPre :: .vBytes codePart :: rest } =
            .ok { s0 with stack := .vBytes scRest :: .vBytes scPre :: .vBytes codePart :: rest }
          else
            ∃ e, runOps sizePin { s0 with stack := .vBytes scRest :: .vBytes scPre :: .vBytes codePart :: rest } = .error e := by
        cases fixedRestLen with
        | none => simp [sizePin, runOps]
        | some n =>
            by_cases hEq : scRest.size = n
            · simp [sizePin, s0, hEq, runOps, stepNonIf, runOpcode, popN, StackState.push,
                StackState.pop?, asBytesNum?, asBytes?, asNum?, asInt?]
            · have hNeI : (scRest.size : Int) ≠ (n : Int) := by omega
              simp only [decide_eq_false hEq, Bool.false_eq_true, ↓reduceIte]
              exact ⟨EvalError.assertFailed, by
                simp [sizePin, s0, runOps, stepNonIf, runOpcode, popN, StackState.push,
                  StackState.pop?, asBytesNum?, asBytes?, asNum?, asInt?, hNeI]⟩
      cases hSzOk : (match fixedRestLen with | some n => decide (scRest.size = n) | none => true) with
      | false =>
          simp only [hSzOk, Bool.false_eq_true, ↓reduceIte] at hSizePin
          obtain ⟨e, he⟩ := hSizePin
          simp only [Bool.not_false, ↓reduceIte]
          exact ⟨e, by simp [he]⟩
      | true =>
          simp only [hSzOk, ↓reduceIte] at hSizePin
          simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          rw [hSizePin]; dsimp only
          rw [runOps_append]
          have hFinal :
              runOps finPin { s0 with stack := .vBytes scPre :: .vBytes codePart :: rest } =
              if (ByteArray.mk #[0x61, 0xab] ++ scPre).toList = codePart.toList then
                .ok { s0 with stack := rest }
              else .error .assertFailed := by
            by_cases h : (ByteArray.mk #[0x61, 0xab] ++ scPre).toList = codePart.toList
            · simp [finPin, s0, runOps, stepNonIf, runOpcode, applySwap, liftBytesBin, popN,
                StackState.push, StackState.pop?, asBytesNum?, asBytes?, h]
            · have hSym : codePart.toList ≠ (ByteArray.mk #[0x61, 0xab] ++ scPre).toList := Ne.symm h
              simp [finPin, s0, runOps, stepNonIf, runOpcode, applySwap, liftBytesBin, popN,
                StackState.push, StackState.pop?, asBytesNum?, asBytes?, h, hSym]
          cases hasState with
          | false =>
              simp only [Bool.false_eq_true, ↓reduceIte]
              have hDrop :
                  runOps restPin { s0 with stack := .vBytes scRest :: .vBytes scPre :: .vBytes codePart :: rest } =
                  .ok { s0 with stack := .vBytes scPre :: .vBytes codePart :: rest } := by
                simp [restPin, s0, runOps, stepNonIf, applyDrop]
              rw [hDrop]; dsimp only; rw [hFinal]
              by_cases hEq : (ByteArray.mk #[0x61, 0xab] ++ scPre).toList = codePart.toList
              · simp [hEq]
              · simp [hEq]
          | true =>
              simp only [↓reduceIte]
              have hChk := runOps_opReturnPrefixCheck scRest (.vBytes scPre :: .vBytes codePart :: rest)
                { s0 with stack := .vBytes scRest :: .vBytes scPre :: .vBytes codePart :: rest } rfl
              by_cases hR1 : scRest.size < 1
              · simp only [hR1, ↓reduceIte] at hChk ⊢
                obtain ⟨e, he⟩ := hChk
                exact ⟨e, by simp [restPin, he]⟩
              · simp only [hR1, ↓reduceIte] at hChk ⊢
                by_cases hRet : (scRest.extract 0 1).toList = [0x6a]
                · simp only [hRet, ↓reduceIte] at hChk
                  simp [hRet]
                  have hChk' : runOps restPin
                      { s0 with stack := .vBytes scRest :: .vBytes scPre :: .vBytes codePart :: rest } =
                      .ok { s0 with stack := .vBytes scPre :: .vBytes codePart :: rest } := by
                    simpa [restPin] using hChk
                  rw [hChk']; dsimp only; rw [hFinal]
                  by_cases hEq : (ByteArray.mk #[0x61, 0xab] ++ scPre).toList = codePart.toList
                  · simp [hEq]
                  · simp [hEq]
                · simp only [hRet, ↓reduceIte] at hChk
                  simp [hRet]
                  have hChk' : runOps restPin
                      { s0 with stack := .vBytes scRest :: .vBytes scPre :: .vBytes codePart :: rest } =
                      .error .assertFailed := by
                    simpa [restPin] using hChk
                  exact ⟨.assertFailed, by rw [hChk']⟩

/-- Exact simulation of `emitCodePartAuthenticationStruct` against `authCodePartChecked`.
Takes the `_codePart` PICK step as a hypothesis so it composes cleanly with any
`StackMap` invariant. -/
theorem runOps_emitCodePartAuthenticationStruct (sm : StackMap) (props : List ANFProperty)
    (pre codePart : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes pre :: rest)
    (hPickCode : ∀ (sc : ByteArray),
      runOps (Lower.bringToTop (sm.pushAnon) "_codePart" false).1
        { s with stack := .vBytes sc :: .vBytes pre :: rest } =
        .ok { s with stack := .vBytes codePart :: .vBytes sc :: .vBytes pre :: rest }) :
    match authCodePartChecked props pre codePart with
    | .ok () => runOps (emitCodePartAuthenticationStruct sm props) s = .ok s
    | .error _ => ∃ e, runOps (emitCodePartAuthenticationStruct sm props) s = .error e := by
  cases s with | mk st alt out pr preImg =>
  simp only at hStk; subst hStk
  let s0 : StackState := { stack := .vBytes pre :: rest, altstack := alt, outputs := out, props := pr, preimage := preImg }
  change match authCodePartChecked props pre codePart with
    | .ok () => runOps (emitCodePartAuthenticationStruct sm props) s0 = .ok s0
    | .error _ => ∃ e, runOps (emitCodePartAuthenticationStruct sm props) s0 = .error e
  unfold emitCodePartAuthenticationStruct authCodePartChecked
  dsimp only
  rw [runOps_append, runOps_append, runOps_append]
  have hDup : runOps [.dup] s0 = .ok { s0 with stack := .vBytes pre :: .vBytes pre :: rest } := by
    simp [s0, runOps, stepNonIf, applyDup, StackState.push]
  have hSc := runOps_extractorBody "extractScriptCode" (.vBytes pre) pre
    (.vBytes pre :: rest)
    { s0 with stack := .vBytes pre :: .vBytes pre :: rest }
    rfl (by simp [valueAsBytesNum?]) rfl
  have hHdrSplit :
      ([.dup, .push (.bigint 104), .opcode "OP_SPLIT", .nip,
        .opcode "OP_SIZE", .push (.bigint 52), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] : List StackOp) =
      [.dup] ++ Lower.extractorBody "extractScriptCode" := rfl
  rw [hHdrSplit, runOps_append, hDup]
  dsimp only
  by_cases h156 : pre.size < 156
  · simp only [h156, ↓reduceIte, evalExtractor?, valueAsBytesNum?,
      Bind.bind, Except.bind] at hSc ⊢
    obtain ⟨e, he⟩ := hSc
    exact ⟨e, by rw [he]⟩
  · simp only [h156, ↓reduceIte, evalExtractor?, valueAsBytesNum?,
      Bind.bind, Except.bind, Pure.pure, Except.pure] at hSc ⊢
    rw [hSc]; dsimp only
    generalize pre.extract 104 (pre.size - 52) = scWithV
    have hStrip := runOps_varintStripOpsStruct scWithV (.vBytes pre :: rest)
      { s0 with stack := .vBytes scWithV :: .vBytes pre :: rest } rfl
    cases hS : stripVarIntChecked scWithV with
    | error e =>
        simp only [hS] at hStrip
        obtain ⟨e', he'⟩ := hStrip
        exact ⟨e', by rw [he']⟩
    | ok sc =>
        simp only [hS] at hStrip
        rw [hStrip]; dsimp only
        rw [hPickCode sc]; dsimp only
        have hHasEq : Lower.hasStateSection props = !(props.filter (fun p => !p.readonly)).isEmpty := rfl
        have hFixEq : Lower.fixedStateSectionLength? props = fixedStateSectionLen? props :=
          (fixedStateSectionLen?_eq props).symm
        rw [hHasEq, hFixEq]
        cases hHS : !(props.filter (fun p => !p.readonly)).isEmpty with
        | false =>
            have hPin := runOps_codePartAuthAfterPick false (some 0) sc codePart (.vBytes pre :: rest)
              { s0 with stack := .vBytes codePart :: .vBytes sc :: .vBytes pre :: rest } rfl
            dsimp only at hPin
            by_cases hCp2 : codePart.size < 2
            · simp only [hCp2, ↓reduceIte] at hPin ⊢; exact hPin
            · simp only [hCp2, ↓reduceIte] at hPin ⊢
              by_cases hScCut : sc.size < codePart.size - 2
              · simp only [hScCut, ↓reduceIte] at hPin ⊢; exact hPin
              · simp only [hScCut, ↓reduceIte] at hPin ⊢
                generalize sc.extract 0 (codePart.size - 2) = scPre at hPin ⊢
                generalize sc.extract (codePart.size - 2) sc.size = scRest at hPin ⊢
                by_cases hZ : scRest.size = 0
                · simp [hZ] at hPin ⊢
                  by_cases hEq : (ByteArray.mk #[0x61, 0xab] ++ scPre).toList = codePart.toList <;>
                    simp [hEq] at hPin ⊢ <;> exact hPin
                · simp [hZ] at hPin ⊢; exact hPin
        | true =>
            cases hFL : fixedStateSectionLen? props with
            | none =>
                have hPin := runOps_codePartAuthAfterPick true none sc codePart (.vBytes pre :: rest)
                  { s0 with stack := .vBytes codePart :: .vBytes sc :: .vBytes pre :: rest } rfl
                dsimp only at hPin
                by_cases hCp2 : codePart.size < 2
                · simp only [hCp2, ↓reduceIte] at hPin ⊢; exact hPin
                · simp only [hCp2, ↓reduceIte] at hPin ⊢
                  by_cases hScCut : sc.size < codePart.size - 2
                  · simp only [hScCut, ↓reduceIte] at hPin ⊢; exact hPin
                  · simp only [hScCut, ↓reduceIte] at hPin ⊢
                    simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hPin
                    generalize sc.extract 0 (codePart.size - 2) = scPre at hPin ⊢
                    generalize sc.extract (codePart.size - 2) sc.size = scRest at hPin ⊢
                    by_cases hR1 : scRest.size < 1
                    · simp [hR1] at hPin ⊢; exact hPin
                    · simp [hR1] at hPin ⊢
                      by_cases hRet : (scRest.extract 0 1).toList = [0x6a]
                      · simp [hRet] at hPin ⊢
                        by_cases hEq : (ByteArray.mk #[0x61, 0xab] ++ scPre).toList = codePart.toList <;>
                          simp [hEq] at hPin ⊢ <;> exact hPin
                      · simp [hRet] at hPin ⊢; exact hPin
            | some n =>
                have hPin := runOps_codePartAuthAfterPick true (some (1 + n)) sc codePart (.vBytes pre :: rest)
                  { s0 with stack := .vBytes codePart :: .vBytes sc :: .vBytes pre :: rest } rfl
                dsimp only at hPin
                by_cases hCp2 : codePart.size < 2
                · simp only [hCp2, ↓reduceIte] at hPin ⊢; exact hPin
                · simp only [hCp2, ↓reduceIte] at hPin ⊢
                  by_cases hScCut : sc.size < codePart.size - 2
                  · simp only [hScCut, ↓reduceIte] at hPin ⊢; exact hPin
                  · simp only [hScCut, ↓reduceIte] at hPin ⊢
                    generalize sc.extract 0 (codePart.size - 2) = scPre at hPin ⊢
                    generalize sc.extract (codePart.size - 2) sc.size = scRest at hPin ⊢
                    by_cases hLen : scRest.size = 1 + n
                    · simp [hLen] at hPin ⊢
                      by_cases hRet : (scRest.extract 0 1).toList = [0x6a]
                      · simp [hRet] at hPin ⊢
                        by_cases hEq : (ByteArray.mk #[0x61, 0xab] ++ scPre).toList = codePart.toList <;>
                          simp [hEq] at hPin ⊢ <;> exact hPin
                      · simp [hRet] at hPin ⊢; exact hPin
                    · simp [hLen] at hPin ⊢; exact hPin

/-! ## 6. Core Output Builders (`buildChangeOutput`, `computeStateOutput`, `buildRawOutput`) -/

/-- Exact stack execution of `[OP_SIZE] ++ varintEncodingOpsStruct ++ [swap, OP_CAT]`
on top `scriptBytes`. -/
theorem runOps_varintPrefixScript (vScript : Value) (scriptBs : ByteArray)
    (rest : List Value) (s : StackState)
    (hScript : asBytesNum? vScript = some scriptBs)
    (hStk : s.stack = vScript :: rest) :
    match encodeVarIntChecked scriptBs.size with
    | .ok vi =>
        runOps ([.opcode "OP_SIZE"] ++ varintEncodingOpsStruct ++ [.swap, .opcode "OP_CAT"]) s =
          .ok { s with stack := .vBytes (vi ++ scriptBs) :: rest }
    | .error _ =>
        ∃ e, runOps ([.opcode "OP_SIZE"] ++ varintEncodingOpsStruct ++ [.swap, .opcode "OP_CAT"]) s =
          .error e := by
  cases s with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  let s0 : StackState := { stack := vScript :: rest, altstack := alt, outputs := out, props := pr, preimage := pre }
  rw [runOps_append, runOps_append]
  have hSz : runOps [.opcode "OP_SIZE"] s0 =
      .ok { s0 with stack := .vBigint (scriptBs.size : Int) :: vScript :: rest } := by
    simp [s0, runOps, stepNonIf, runOpcode, StackState.push, hScript]
  rw [hSz]; dsimp only
  have hVi := runOps_varintEncodingOpsStruct scriptBs.size (vScript :: rest)
    { s0 with stack := .vBigint (scriptBs.size : Int) :: vScript :: rest } rfl
  cases hE : encodeVarIntChecked scriptBs.size with
  | error e =>
      simp only [hE] at hVi
      obtain ⟨e', he'⟩ := hVi
      exact ⟨e', by simp [he']⟩
  | ok vi =>
      simp only [hE] at hVi
      rw [hVi]; dsimp only
      simp [s0, runOps, stepNonIf, runOpcode, applySwap, liftBytesBin, popN,
        StackState.push, StackState.pop?, hScript]

/-- Exact stack execution of `[push 8, OP_NUM2BIN, swap, OP_CAT]` prepending an 8-byte LE
amount onto a serialized `varint || script` payload. -/
theorem runOps_prependAmount8LE (vAmt : Value) (amt : Int) (payload : ByteArray)
    (rest : List Value) (s : StackState)
    (hAmt : asNum? vAmt = some amt)
    (hStk : s.stack = vAmt :: .vBytes payload :: rest) :
    match num2binEncode? amt 8 with
    | some amtBs =>
        runOps [.push (.bigint 8), .opcode "OP_NUM2BIN", .swap, .opcode "OP_CAT"] s =
          .ok { s with stack := .vBytes (amtBs ++ payload) :: rest }
    | none =>
        ∃ e, runOps [.push (.bigint 8), .opcode "OP_NUM2BIN", .swap, .opcode "OP_CAT"] s =
          .error e := by
  cases s with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  cases hEnc : num2binEncode? amt 8 with
  | none =>
      exact ⟨EvalError.unsupported "OP_NUM2BIN: value does not fit target size", by
        simp [runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
          hAmt, hEnc]⟩
  | some amtBs =>
      simp [runOps, stepNonIf, runOpcode, applySwap, liftBytesBin, popN,
        StackState.push, StackState.pop?, hAmt, hEnc]

/-- Exact stack execution of the `computeStateOutput` continuation-script assembly:
`[push 0x6a, OP_CAT, swap, OP_CAT, OP_SIZE] ++ varintEncodingOpsStruct ++
 [swap, OP_CAT, OP_FROMALTSTACK, swap, OP_CAT]` starting from
`stack = codePart :: stateBytes :: rest` and `altstack = amtBs :: alt`. -/
theorem runOps_computeStateOutputTail
    (codePart : ByteArray) (vState : Value) (stateBs : ByteArray) (amtBs : ByteArray)
    (rest alt : List Value) (s : StackState)
    (hState : asBytesNum? vState = some stateBs)
    (hStk : s.stack = .vBytes codePart :: vState :: rest)
    (hAlt : s.altstack = .vBytes amtBs :: alt) :
    let script := codePart ++ ByteArray.mk #[0x6a] ++ stateBs
    match encodeVarIntChecked script.size with
    | .ok vi =>
        runOps ([.push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT",
                 .swap, .opcode "OP_CAT", .opcode "OP_SIZE"]
                ++ varintEncodingOpsStruct
                ++ [.swap, .opcode "OP_CAT", .opcode "OP_FROMALTSTACK", .swap, .opcode "OP_CAT"]) s =
          .ok { s with stack := .vBytes (amtBs ++ vi ++ script) :: rest, altstack := alt }
    | .error _ =>
        ∃ e, runOps ([.push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT",
                      .swap, .opcode "OP_CAT", .opcode "OP_SIZE"]
                     ++ varintEncodingOpsStruct
                     ++ [.swap, .opcode "OP_CAT", .opcode "OP_FROMALTSTACK", .swap, .opcode "OP_CAT"]) s =
          .error e := by
  cases s with | mk st alt0 out pr pre =>
  simp only at hStk hAlt; subst hStk; subst hAlt
  dsimp only
  let script := codePart ++ ByteArray.mk #[0x6a] ++ stateBs
  have hStep1 :
      runOps [.push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT",
              .swap, .opcode "OP_CAT"]
        { stack := .vBytes codePart :: vState :: rest, altstack := .vBytes amtBs :: alt,
          outputs := out, props := pr, preimage := pre } =
      .ok { stack := .vBytes script :: rest, altstack := .vBytes amtBs :: alt,
            outputs := out, props := pr, preimage := pre } := by
    simp [script, runOps, stepNonIf, runOpcode, applySwap, liftBytesBin, popN,
      StackState.push, StackState.pop?, hState]
  have hReass :
      ([.push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT",
        .swap, .opcode "OP_CAT", .opcode "OP_SIZE"]
       ++ varintEncodingOpsStruct
       ++ [.swap, .opcode "OP_CAT", .opcode "OP_FROMALTSTACK", .swap, .opcode "OP_CAT"]) =
      [.push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT", .swap, .opcode "OP_CAT"] ++
      ([.opcode "OP_SIZE"] ++ varintEncodingOpsStruct ++ [.swap, .opcode "OP_CAT"]) ++
      [.opcode "OP_FROMALTSTACK", .swap, .opcode "OP_CAT"] := by
    simp [List.append_assoc]
  rw [hReass, runOps_append, runOps_append, hStep1]
  dsimp only
  have hVi := runOps_varintPrefixScript (.vBytes script) script rest
    { stack := .vBytes script :: rest, altstack := .vBytes amtBs :: alt,
      outputs := out, props := pr, preimage := pre } rfl rfl
  cases hE : encodeVarIntChecked script.size with
  | error e =>
      simp only [hE] at hVi
      obtain ⟨e', he'⟩ := hVi
      exact ⟨e', by rw [he']⟩
  | ok vi =>
      simp only [hE] at hVi
      rw [hVi]; dsimp only
      simp [script, runOps, stepNonIf, runOpcode, applySwap, liftBytesBin, popN,
        StackState.push, StackState.pop?, ByteArray.append_assoc]

/-- F-0052 zero-mutable counterpart of `runOps_computeStateOutputTail` (no `0x6a` `OP_RETURN` separator). -/
theorem runOps_computeStateOutputTail_noState
    (codePart : ByteArray) (vState : Value) (stateBs : ByteArray) (amtBs : ByteArray)
    (rest alt : List Value) (s : StackState)
    (hState : asBytesNum? vState = some stateBs)
    (hStk : s.stack = .vBytes codePart :: vState :: rest)
    (hAlt : s.altstack = .vBytes amtBs :: alt) :
    let script := codePart ++ stateBs
    match encodeVarIntChecked script.size with
    | .ok vi =>
        runOps ([.swap, .opcode "OP_CAT", .opcode "OP_SIZE"]
                ++ varintEncodingOpsStruct
                ++ [.swap, .opcode "OP_CAT", .opcode "OP_FROMALTSTACK", .swap, .opcode "OP_CAT"]) s =
          .ok { s with stack := .vBytes (amtBs ++ vi ++ script) :: rest, altstack := alt }
    | .error _ =>
        ∃ e, runOps ([.swap, .opcode "OP_CAT", .opcode "OP_SIZE"]
                     ++ varintEncodingOpsStruct
                     ++ [.swap, .opcode "OP_CAT", .opcode "OP_FROMALTSTACK", .swap, .opcode "OP_CAT"]) s =
          .error e := by
  cases s with | mk st alt0 out pr pre =>
  simp only at hStk hAlt; subst hStk; subst hAlt
  dsimp only
  let script := codePart ++ stateBs
  have hStep1 :
      runOps [.swap, .opcode "OP_CAT"]
        { stack := .vBytes codePart :: vState :: rest, altstack := .vBytes amtBs :: alt,
          outputs := out, props := pr, preimage := pre } =
      .ok { stack := .vBytes script :: rest, altstack := .vBytes amtBs :: alt,
            outputs := out, props := pr, preimage := pre } := by
    simp [script, runOps, stepNonIf, runOpcode, applySwap, liftBytesBin, popN,
      StackState.push, StackState.pop?, hState]
  have hReass :
      ([.swap, .opcode "OP_CAT", .opcode "OP_SIZE"]
       ++ varintEncodingOpsStruct
       ++ [.swap, .opcode "OP_CAT", .opcode "OP_FROMALTSTACK", .swap, .opcode "OP_CAT"]) =
      [.swap, .opcode "OP_CAT"] ++
      ([.opcode "OP_SIZE"] ++ varintEncodingOpsStruct ++ [.swap, .opcode "OP_CAT"]) ++
      [.opcode "OP_FROMALTSTACK", .swap, .opcode "OP_CAT"] := by
    simp [List.append_assoc]
  rw [hReass, runOps_append, runOps_append, hStep1]
  dsimp only
  have hVi := runOps_varintPrefixScript (.vBytes script) script rest
    { stack := .vBytes script :: rest, altstack := .vBytes amtBs :: alt,
      outputs := out, props := pr, preimage := pre } rfl rfl
  cases hE : encodeVarIntChecked script.size with
  | error e =>
      simp only [hE] at hVi
      obtain ⟨e', he'⟩ := hVi
      exact ⟨e', by rw [he']⟩
  | ok vi =>
      simp only [hE] at hVi
      rw [hVi]; dsimp only
      simp [script, runOps, stepNonIf, runOpcode, applySwap, liftBytesBin, popN,
        StackState.push, StackState.pop?, ByteArray.append_assoc]

/-! ## 8. `pushDataDecodeOpsStruct` ↔ `decodePushDataChecked` -/

/-- Structured `.ifOp` form of `Lower.pushDataDecodeOps`. -/
def pushDataDecodeOpsStruct : List StackOp :=
  let opc (s : String) : StackOp := .opcode s
  let push (n : Int) : StackOp := .push (.bigint n)
  let unsignedBin2Num : List StackOp :=
    [.push (.bytes (ByteArray.mk #[0x00])), opc "OP_CAT", opc "OP_BIN2NUM"]
  [push 1, opc "OP_SPLIT", .swap] ++ unsignedBin2Num ++
  [.dup, push 76, opc "OP_LESSTHAN",
   .ifOp [opc "OP_SPLIT"]
     (some ([.dup, push 76, opc "OP_NUMEQUAL",
             .ifOp [.drop, push 1]
               (some [.dup, push 77, opc "OP_NUMEQUAL",
                      .ifOp [.drop, push 2]
                        (some [push 78, opc "OP_NUMEQUALVERIFY", push 4])])] ++
            [opc "OP_SPLIT", .swap] ++ unsignedBin2Num ++ [opc "OP_SPLIT"]))]

theorem structureFlatIfs_pushDataDecodeOps :
    structureFlatIfs Lower.pushDataDecodeOps = some pushDataDecodeOpsStruct := by
  simp [structureFlatIfs, Lower.pushDataDecodeOps, pushDataDecodeOpsStruct,
    stackOpsNodeCount, structureFlatIfsAux]

/-- Appending a trailing `0x00` byte guarantees a non-negative `decodeMinimalLE`. -/
theorem decodeMinimalLE_append_zero_nonneg (bs : ByteArray) :
    0 ≤ decodeMinimalLE (bs ++ ByteArray.mk #[0x00]) := by
  unfold decodeMinimalLE
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_append]
  have hZ : (ByteArray.mk #[0x00]).toList = [0x00] := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  rw [hZ]
  dsimp only
  rw [List.reverse_append, List.reverse_singleton, List.singleton_append]
  have hSign : ((0x00 : UInt8) &&& 0x80) = 0 := by decide
  simp [hSign]

/-- Exact stack execution of `pushDataDecodeOpsStruct` on top byte-string `bs`,
matching `ANF.Eval.decodePushDataChecked`. -/
theorem runOps_pushDataDecodeOpsStruct (bs : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes bs :: rest) :
    match decodePushDataChecked bs with
    | .ok (data, rem) =>
        runOps pushDataDecodeOpsStruct s = .ok { s with stack := .vBytes rem :: .vBytes data :: rest }
    | .error _ =>
        ∃ e, runOps pushDataDecodeOpsStruct s = .error e := by
  cases s with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  let s0 : StackState := { stack := .vBytes bs :: rest, altstack := alt, outputs := out, props := pr, preimage := pre }
  change match decodePushDataChecked bs with
    | .ok (data, rem) =>
        runOps pushDataDecodeOpsStruct s0 = .ok { s0 with stack := .vBytes rem :: .vBytes data :: rest }
    | .error _ =>
        ∃ e, runOps pushDataDecodeOpsStruct s0 = .error e
  unfold pushDataDecodeOpsStruct decodePushDataChecked
  by_cases hSz : bs.size < 1
  · simp only [hSz, ↓reduceIte]
    have hE : runOps ([.push (.bigint 1), .opcode "OP_SPLIT", .swap,
        .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM",
        .dup, .push (.bigint 76), .opcode "OP_LESSTHAN"]) s0 =
        .error (.unsupported "OP_SPLIT: index past end") := by
      simp [s0, runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
        asNonNegativeNatNum?, asNum?, asInt?, hSz]
    exact ⟨_, by
      change runOps (([.push (.bigint 1), .opcode "OP_SPLIT", .swap,
          .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM",
          .dup, .push (.bigint 76), .opcode "OP_LESSTHAN"]) ++ [_]) s0 = _
      rw [runOps_append, hE]⟩
  · simp only [hSz, ↓reduceIte]
    have hHbNN : ¬ (decodeMinimalLE (bs.extract 0 1 ++ ByteArray.mk #[0x00]) < 0) := by
      have := decodeMinimalLE_append_zero_nonneg (bs.extract 0 1); omega
    generalize hHbEq : decodeMinimalLE (bs.extract 0 1 ++ ByteArray.mk #[0x00]) = hb at hHbNN ⊢
    generalize hTlEq : bs.extract 1 bs.size = tl
    have hHead : runOps [.push (.bigint 1), .opcode "OP_SPLIT", .swap,
        .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM",
        .dup, .push (.bigint 76), .opcode "OP_LESSTHAN"] s0 =
        .ok { s0 with stack := .vBool (decide (hb < 76)) :: .vBigint hb :: .vBytes tl :: rest } := by
      simp [s0, ← hHbEq, ← hTlEq, runOps, stepNonIf, runOpcode, applySwap, applyDup, liftBytesBin,
        liftIntBinNum, popN, StackState.push, StackState.pop?, asBytesNum?, asBytes?,
        asNonNegativeNatNum?, asNum?, asInt?, hSz]
    have hSplitTop :
        ([.push (.bigint 1), .opcode "OP_SPLIT", .swap] ++
         [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"] ++
         [.dup, .push (.bigint 76), .opcode "OP_LESSTHAN",
          .ifOp [.opcode "OP_SPLIT"]
            (some ([.dup, .push (.bigint 76), .opcode "OP_NUMEQUAL",
                    .ifOp [.drop, .push (.bigint 1)]
                      (some [.dup, .push (.bigint 77), .opcode "OP_NUMEQUAL",
                             .ifOp [.drop, .push (.bigint 2)]
                               (some [.push (.bigint 78), .opcode "OP_NUMEQUALVERIFY", .push (.bigint 4)])])] ++
                   [.opcode "OP_SPLIT", .swap] ++
                   [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"] ++
                   [.opcode "OP_SPLIT"]))] : List StackOp) =
        [.push (.bigint 1), .opcode "OP_SPLIT", .swap,
         .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM",
         .dup, .push (.bigint 76), .opcode "OP_LESSTHAN"] ++
        [.ifOp [.opcode "OP_SPLIT"]
          (some ([.dup, .push (.bigint 76), .opcode "OP_NUMEQUAL",
                  .ifOp [.drop, .push (.bigint 1)]
                    (some [.dup, .push (.bigint 77), .opcode "OP_NUMEQUAL",
                           .ifOp [.drop, .push (.bigint 2)]
                             (some [.push (.bigint 78), .opcode "OP_NUMEQUALVERIFY", .push (.bigint 4)])])] ++
                 [.opcode "OP_SPLIT", .swap,
                  .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM",
                  .opcode "OP_SPLIT"]))] := rfl
    by_cases hLt76 : hb < 76
    · rw [if_pos hLt76]
      by_cases hLenLt : tl.size < hb.toNat
      · rw [if_pos hLenLt]
        refine ⟨.unsupported "OP_SPLIT: index past end", ?_⟩
        rw [hSplitTop, runOps_append, hHead]; dsimp only
        rw [show decide (hb < 76) = true from decide_eq_true hLt76]
        rw [runOps_ifOp_true _ _ _ _ rfl]
        simp [s0, runOps, stepNonIf, runOpcode, popN, StackState.pop?,
          asBytesNum?, asBytes?, asNonNegativeNatNum?, asNum?, asInt?, hHbNN, hLenLt]
      · rw [if_neg hLenLt]
        rw [hSplitTop, runOps_append, hHead]; dsimp only
        rw [show decide (hb < 76) = true from decide_eq_true hLt76]
        rw [runOps_ifOp_true _ _ _ _ rfl]
        simp [s0, runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
          asBytesNum?, asBytes?, asNonNegativeNatNum?, asNum?, asInt?, hHbNN, hLenLt]
    · rw [if_neg hLt76]
      have hWidthTail : ∀ (w : Nat),
          match (if tl.size < w then .error (.unsupported "OP_SPLIT out of bounds")
                 else
                   let lenBytes := tl.extract 0 w
                   let afterLen := tl.extract w tl.size
                   let len := (decodeMinimalLE (lenBytes ++ ByteArray.mk #[0x00])).toNat
                   if afterLen.size < len then .error (.unsupported "OP_SPLIT out of bounds")
                   else .ok (afterLen.extract 0 len, afterLen.extract len afterLen.size) : EvalResult (ByteArray × ByteArray)) with
          | .ok (data, rem) =>
              runOps [.opcode "OP_SPLIT", .swap,
                .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM",
                .opcode "OP_SPLIT"]
                { s0 with stack := .vBigint (w : Int) :: .vBytes tl :: rest } =
                .ok { s0 with stack := .vBytes rem :: .vBytes data :: rest }
          | .error _ =>
              ∃ e, runOps [.opcode "OP_SPLIT", .swap,
                .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM",
                .opcode "OP_SPLIT"]
                { s0 with stack := .vBigint (w : Int) :: .vBytes tl :: rest } = .error e := by
        intro w
        have hWNN : ¬((w : Int) < 0) := by omega
        have hWTN : (w : Int).toNat = w := rfl
        by_cases hWl : tl.size < w
        · simp only [hWl, ↓reduceIte]
          exact ⟨.unsupported "OP_SPLIT: index past end", by
            simp [s0, runOps, stepNonIf, runOpcode, popN, StackState.pop?,
              asNonNegativeNatNum?, asNum?, asInt?, hWNN, hWTN, hWl]⟩
        · simp only [hWl, ↓reduceIte]
          have hLenNN : ¬ (decodeMinimalLE (tl.extract 0 w ++ ByteArray.mk #[0x00]) < 0) := by
            have := decodeMinimalLE_append_zero_nonneg (tl.extract 0 w); omega
          generalize hLenEq : decodeMinimalLE (tl.extract 0 w ++ ByteArray.mk #[0x00]) = lenI at hLenNN ⊢
          generalize hALEq : tl.extract w tl.size = afterLen
          have hStep1 :
              runOps [.opcode "OP_SPLIT", .swap,
                .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"]
                { s0 with stack := .vBigint (w : Int) :: .vBytes tl :: rest } =
              .ok { s0 with stack := .vBigint lenI :: .vBytes afterLen :: rest } := by
            simp [s0, ← hLenEq, ← hALEq, runOps, stepNonIf, runOpcode, applySwap,
              liftBytesBin, popN, StackState.push, StackState.pop?, asBytesNum?, asBytes?,
              asNonNegativeNatNum?, asNum?, asInt?, hWNN, hWTN, hWl]
          by_cases hAL : afterLen.size < lenI.toNat
          · rw [if_pos hAL]
            refine ⟨.unsupported "OP_SPLIT: index past end", ?_⟩
            rw [show ([.opcode "OP_SPLIT", .swap,
                .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM",
                .opcode "OP_SPLIT"] : List StackOp) =
                [.opcode "OP_SPLIT", .swap,
                 .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"] ++
                [.opcode "OP_SPLIT"] from rfl,
              runOps_append, hStep1]; dsimp only
            simp [s0, runOps, stepNonIf, runOpcode, popN, StackState.pop?,
              asNonNegativeNatNum?, asNum?, asInt?, hLenNN, hAL]
          · rw [if_neg hAL]
            rw [show ([.opcode "OP_SPLIT", .swap,
                .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM",
                .opcode "OP_SPLIT"] : List StackOp) =
                [.opcode "OP_SPLIT", .swap,
                 .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"] ++
                [.opcode "OP_SPLIT"] from rfl,
              runOps_append, hStep1]; dsimp only
            simp [s0, runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
              asNonNegativeNatNum?, asNum?, asInt?, hLenNN, hAL]
      have hElsePrefix :
          runOps [.dup, .push (.bigint 76), .opcode "OP_NUMEQUAL",
                  .ifOp [.drop, .push (.bigint 1)]
                    (some [.dup, .push (.bigint 77), .opcode "OP_NUMEQUAL",
                           .ifOp [.drop, .push (.bigint 2)]
                             (some [.push (.bigint 78), .opcode "OP_NUMEQUALVERIFY", .push (.bigint 4)])])]
            { s0 with stack := .vBigint hb :: .vBytes tl :: rest } =
          if hb = 76 then .ok { s0 with stack := .vBigint (1 : Int) :: .vBytes tl :: rest }
          else if hb = 77 then .ok { s0 with stack := .vBigint (2 : Int) :: .vBytes tl :: rest }
          else if hb = 78 then .ok { s0 with stack := .vBigint (4 : Int) :: .vBytes tl :: rest }
          else .error .assertFailed := by
        have h1 : runOps [.dup, .push (.bigint 76), .opcode "OP_NUMEQUAL"]
            { s0 with stack := .vBigint hb :: .vBytes tl :: rest } =
            .ok { s0 with stack := .vBool (decide (hb = 76)) :: .vBigint hb :: .vBytes tl :: rest } := by
          simp [s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
            StackState.push, StackState.pop?, asNum?, asInt?]
        rw [show ([.dup, .push (.bigint 76), .opcode "OP_NUMEQUAL", _] : List StackOp) =
            [.dup, .push (.bigint 76), .opcode "OP_NUMEQUAL"] ++ [_] from rfl,
          runOps_append, h1]; dsimp only
        by_cases h76 : hb = 76
        · simp only [h76, decide_true, ↓reduceIte]
          rw [runOps_ifOp_true _ _ _ _ rfl]
          simp [s0, runOps, stepNonIf, applyDrop, StackState.push]
        · simp only [h76, decide_false, ↓reduceIte]
          rw [runOps_ifOp_false _ _ _ _ rfl]
          have h2 : runOps [.dup, .push (.bigint 77), .opcode "OP_NUMEQUAL"]
              { s0 with stack := .vBigint hb :: .vBytes tl :: rest } =
              .ok { s0 with stack := .vBool (decide (hb = 77)) :: .vBigint hb :: .vBytes tl :: rest } := by
            simp [s0, runOps, stepNonIf, runOpcode, applyDup, liftIntBinNum, popN,
              StackState.push, StackState.pop?, asNum?, asInt?]
          rw [show ([.dup, .push (.bigint 77), .opcode "OP_NUMEQUAL", _] : List StackOp) =
              [.dup, .push (.bigint 77), .opcode "OP_NUMEQUAL"] ++ [_] from rfl,
            runOps_append, h2]; dsimp only
          by_cases h77 : hb = 77
          · simp only [h77, decide_true, ↓reduceIte]
            rw [runOps_ifOp_true _ _ _ _ rfl]
            simp [s0, runOps, stepNonIf, applyDrop, StackState.push]
          · simp only [h77, decide_false, ↓reduceIte]
            rw [runOps_ifOp_false _ _ _ _ rfl]
            by_cases h78 : hb = 78
            · simp [s0, h78, runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
                asNum?, asInt?]
            · simp [s0, h78, runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?,
                asNum?, asInt?]
      by_cases h76 : hb = 76
      · simp only [h76, beq_self_eq_true, ↓reduceIte]
        have hW := hWidthTail 1
        cases hRes : (if tl.size < 1 then .error (.unsupported "OP_SPLIT out of bounds")
            else
              let lenBytes := tl.extract 0 1
              let afterLen := tl.extract 1 tl.size
              let len := (decodeMinimalLE (lenBytes ++ ByteArray.mk #[0x00])).toNat
              if afterLen.size < len then .error (.unsupported "OP_SPLIT out of bounds")
              else .ok (afterLen.extract 0 len, afterLen.extract len afterLen.size) : EvalResult (ByteArray × ByteArray)) with
        | error e =>
            simp only [hRes] at hW
            obtain ⟨e', he'⟩ := hW
            refine ⟨e', ?_⟩
            rw [hSplitTop, runOps_append, hHead]; dsimp only
            rw [show decide (hb < 76) = false from decide_eq_false hLt76,
              runOps_ifOp_false _ _ _ _ rfl, runOps_append, hElsePrefix]
            simp only [h76, ↓reduceIte]; exact he'
        | ok p =>
            rcases p with ⟨data, rem⟩
            simp only [hRes] at hW
            rw [hSplitTop, runOps_append, hHead]; dsimp only
            rw [show decide (hb < 76) = false from decide_eq_false hLt76,
              runOps_ifOp_false _ _ _ _ rfl, runOps_append, hElsePrefix]
            simp only [h76, ↓reduceIte]; exact hW
      · have h76B : (hb == 76) = false := beq_false_of_ne h76
        by_cases h77 : hb = 77
        · rw [h76B]; simp only [h77, beq_self_eq_true, Bool.false_eq_true, ↓reduceIte]
          have hW := hWidthTail 2
          cases hRes : (if tl.size < 2 then .error (.unsupported "OP_SPLIT out of bounds")
              else
                let lenBytes := tl.extract 0 2
                let afterLen := tl.extract 2 tl.size
                let len := (decodeMinimalLE (lenBytes ++ ByteArray.mk #[0x00])).toNat
                if afterLen.size < len then .error (.unsupported "OP_SPLIT out of bounds")
                else .ok (afterLen.extract 0 len, afterLen.extract len afterLen.size) : EvalResult (ByteArray × ByteArray)) with
          | error e =>
              simp only [hRes] at hW
              obtain ⟨e', he'⟩ := hW
              refine ⟨e', ?_⟩
              rw [hSplitTop, runOps_append, hHead]; dsimp only
              rw [show decide (hb < 76) = false from decide_eq_false hLt76,
                runOps_ifOp_false _ _ _ _ rfl, runOps_append, hElsePrefix, if_neg h76, if_pos h77]
              exact he'
          | ok p =>
              rcases p with ⟨data, rem⟩
              simp only [hRes] at hW
              rw [hSplitTop, runOps_append, hHead]; dsimp only
              rw [show decide (hb < 76) = false from decide_eq_false hLt76,
                runOps_ifOp_false _ _ _ _ rfl, runOps_append, hElsePrefix, if_neg h76, if_pos h77]
              exact hW
        · have h77B : (hb == 77) = false := beq_false_of_ne h77
          by_cases h78 : hb = 78
          · rw [h76B, h77B]; simp only [h78, beq_self_eq_true, Bool.false_eq_true, ↓reduceIte]
            have hW := hWidthTail 4
            cases hRes : (if tl.size < 4 then .error (.unsupported "OP_SPLIT out of bounds")
                else
                  let lenBytes := tl.extract 0 4
                  let afterLen := tl.extract 4 tl.size
                  let len := (decodeMinimalLE (lenBytes ++ ByteArray.mk #[0x00])).toNat
                  if afterLen.size < len then .error (.unsupported "OP_SPLIT out of bounds")
                  else .ok (afterLen.extract 0 len, afterLen.extract len afterLen.size) : EvalResult (ByteArray × ByteArray)) with
            | error e =>
                simp only [hRes] at hW
                obtain ⟨e', he'⟩ := hW
                refine ⟨e', ?_⟩
                rw [hSplitTop, runOps_append, hHead]; dsimp only
                rw [show decide (hb < 76) = false from decide_eq_false hLt76,
                  runOps_ifOp_false _ _ _ _ rfl, runOps_append, hElsePrefix, if_neg h76, if_neg h77, if_pos h78]
                exact he'
            | ok p =>
                rcases p with ⟨data, rem⟩
                simp only [hRes] at hW
                rw [hSplitTop, runOps_append, hHead]; dsimp only
                rw [show decide (hb < 76) = false from decide_eq_false hLt76,
                  runOps_ifOp_false _ _ _ _ rfl, runOps_append, hElsePrefix, if_neg h76, if_neg h77, if_pos h78]
                exact hW
          · have h78B : (hb == 78) = false := beq_false_of_ne h78
            simp only [h76B, h77B, h78B, Bool.false_eq_true, ↓reduceIte]
            refine ⟨.assertFailed, ?_⟩
            rw [hSplitTop, runOps_append, hHead]; dsimp only
            rw [show decide (hb < 76) = false from decide_eq_false hLt76,
              runOps_ifOp_false _ _ _ _ rfl, runOps_append, hElsePrefix, if_neg h76, if_neg h77, if_neg h78]

end CompSim
end RunarVerification.Stack
