import RunarVerification.Stack.CompSim.Core
import RunarVerification.Stack.CompSim.PureBuiltins
import RunarVerification.Stack.Merkle
import RunarVerification.Stack.Rabin
import RunarVerification.ANF.Eval

/-!
# Compositional Simulation — `merkleRootSha256`, `merkleRootHash256`, `.arrayLiteral`, and `checkMultiSig`

Wave 2a simulation lemmas for:
* Unconditional byte-list serialization round-trip (`decodeByteList_encodeByteList`);
* `.arrayLiteral` (no-op on the stack, byte-list encoded in `.vOpaque` in ANF);
* `checkMultiSig` (Bitcoin full-frame `OP_CHECKMULTISIG` ↔ `ANF.Eval.Crypto.checkMultiSig`);
* `merkleRootSha256` & `merkleRootHash256` (full R-120 index bound + arbitrary-depth
  tree walk + proof-length empty check ↔ `ANF.Eval.Crypto.merkleRoot*`).

Zero `sorry`, zero `native_decide`, zero new axioms.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps stepNonIf)
open RunarVerification.Stack.Lower (StackMap)
open RunarVerification.Stack.Merkle

private theorem runOps_nonIf_step_mm (op : StackOp) (rest : List StackOp) (s s1 : StackState)
    (hNotIf : ∀ t e, op ≠ .ifOp t e)
    (hStep : stepNonIf op s = .ok s1) :
    runOps (op :: rest) s = runOps rest s1 := by
  rw [Stack.Eval.runOps_cons_nonIf_eq op rest s hNotIf, hStep]

/-! ## Lowering Equation Lemmas -/

theorem lowerValueP_arrayLiteral (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn : String) (elems : List String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.arrayLiteral elems) rawSlots insideBranch arrayElems =
    ([], sm, localBindings) := by
  unfold Lower.lowerValueP; rfl

theorem lowerValueP_call_checkMultiSig (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn sigsRef pksRef : String)
    (sigElems pkElems : List String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (hSigs : Lower.arrayElemsLookup arrayElems sigsRef = some sigElems)
    (hPks : Lower.arrayElemsLookup arrayElems pksRef = some pkElems) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "checkMultiSig" [sigsRef, pksRef]) rawSlots insideBranch arrayElems =
    (let p := Lower.lowerCheckMultiSigOpsLive sm bn sigElems pkElems idx lastUses outerProtected
     (p.1, p.2, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [
    show "checkMultiSig".startsWith "extract" = false by decide +kernel,
    String.reduceEq, decide_false, Bool.or_false,
    Bool.false_eq_true, ↓reduceIte, hSigs, hPks]

theorem lowerValueP_call_merkleRoot (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn func leaf proof indexRef depthArg : String)
    (di : Int)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (hFunc : func = "merkleRootSha256" ∨ func = "merkleRootHash256")
    (hConst : Lower.constIntsLookup constInts depthArg = some di)
    (hRange : ¬(di < 1 ∨ di > 64)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call func [leaf, proof, indexRef, depthArg]) rawSlots insideBranch arrayElems =
    (let depth : Nat := di.toNat
     let (depthDropOps, smPostDepth) :=
       match sm.depth? depthArg with
       | some _ =>
           let (toTop, sm1) := Lower.bringToTop sm depthArg true
           (toTop ++ [StackOp.drop], sm1.popN 1)
       | none => ([], sm)
     let args := [leaf, proof, indexRef, depthArg]
     let (loadLeaf, sm2) := Lower.loadRefOperand smPostDepth leaf args idx lastUses outerProtected
     let (loadProof, sm3) := Lower.loadRefOperand sm2 proof args idx lastUses outerProtected
     let (loadIndex, sm4) := Lower.loadRefOperand sm3 indexRef args idx lastUses outerProtected
     let body : List StackOp :=
       if func = "merkleRootSha256" then merkleRootSha256Ops depth
       else merkleRootHash256Ops depth
     (depthDropOps ++ loadLeaf ++ loadProof ++ loadIndex ++ body,
      (sm4.popN 3).push bn, localBindings)) := by
  rcases hFunc with rfl | rfl
  · unfold Lower.lowerValueP Lower.isExtractor
    simp only [
      show "merkleRootSha256".startsWith "extract" = false by decide +kernel,
      String.reduceEq, decide_false, decide_true, Bool.or_false, Bool.false_eq_true, ↓reduceIte]
    unfold Lower.lowerMerkleRootOpsLive
    simp only [hConst, hRange, ↓reduceIte]
    rfl
  · unfold Lower.lowerValueP Lower.isExtractor
    simp only [
      show "merkleRootHash256".startsWith "extract" = false by decide +kernel,
      String.reduceEq, decide_false, decide_true, Bool.or_false,
      Bool.or_true, Bool.false_eq_true, ↓reduceIte]
    unfold Lower.lowerMerkleRootOpsLive
    simp only [hConst, hRange, ↓reduceIte]
    rfl

/-! ## Byte-List Round-Trip (`decodeByteList_encodeByteList`) -/

private theorem unescapeArrayElemBytes_escape (l tail : List UInt8) :
    ANF.Eval.unescapeArrayElemBytes (ANF.Eval.escapeArrayElemBytes l ++ 0x00 :: tail) =
      some (l, tail) := by
  induction l with
  | nil =>
      unfold ANF.Eval.escapeArrayElemBytes
      simp only [List.nil_append]
      unfold ANF.Eval.unescapeArrayElemBytes
      simp only [show ((0x00 : UInt8) == 0x00) = true by decide, ↓reduceIte]
  | cons b rest ih =>
      by_cases h0 : b = 0x00
      · subst h0
        simp only [ANF.Eval.escapeArrayElemBytes, beq_self_eq_true, ↓reduceIte,
          List.cons_append, ANF.Eval.unescapeArrayElemBytes,
          show ((0x01 : UInt8) == 0x00) = false by decide,
          Bool.false_eq_true, Bool.true_or, ih]
      · by_cases h1 : b = 0x01
        · subst h1
          simp only [ANF.Eval.escapeArrayElemBytes, beq_self_eq_true, ↓reduceIte,
            show ((0x01 : UInt8) == 0x00) = false by decide,
            Bool.false_eq_true, List.cons_append, ANF.Eval.unescapeArrayElemBytes,
            Bool.or_true, ih]
        · have hb0 : (b == (0x00 : UInt8)) = false := beq_false_of_ne h0
          have hb1 : (b == (0x01 : UInt8)) = false := beq_false_of_ne h1
          unfold ANF.Eval.escapeArrayElemBytes
          simp only [hb0, hb1, Bool.false_eq_true, ↓reduceIte, List.cons_append]
          unfold ANF.Eval.unescapeArrayElemBytes
          simp only [hb0, hb1, Bool.false_eq_true, ↓reduceIte, ih]

private theorem length_encodeByteListL_ge (xs : List ByteArray) :
    xs.length ≤ (ANF.Eval.encodeByteListL xs).length := by
  induction xs with
  | nil => simp [ANF.Eval.encodeByteListL]
  | cons bs rest ih =>
      simp only [ANF.Eval.encodeByteListL, List.length_append, List.length_cons]
      omega

private theorem byteArray_mk_toList_eq (bs : ByteArray) :
    ByteArray.mk bs.toList.toArray = bs := by
  cases bs with
  | mk arr =>
      congr 1
      rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]

private theorem decodeByteListAux_encodeByteListL (xs : List ByteArray) :
    ∀ (fuel : Nat), xs.length ≤ fuel →
      ANF.Eval.decodeByteListAux fuel (ANF.Eval.encodeByteListL xs) = some xs := by
  induction xs with
  | nil =>
      intro fuel _
      cases fuel <;> rfl
  | cons bs rest ih =>
      intro fuel hFuel
      cases fuel with
      | zero => simp at hFuel
      | succ f =>
          simp only [ANF.Eval.encodeByteListL]
          have hNonNil : ANF.Eval.escapeArrayElemBytes bs.toList ++ 0x00 :: ANF.Eval.encodeByteListL rest ≠ [] := by
            intro h
            have hLen := congrArg List.length h
            simp at hLen
          cases hEq : (ANF.Eval.escapeArrayElemBytes bs.toList ++ 0x00 :: ANF.Eval.encodeByteListL rest) with
          | nil => exact absurd hEq hNonNil
          | cons hd tl =>
              unfold ANF.Eval.decodeByteListAux
              rw [← hEq, unescapeArrayElemBytes_escape]; dsimp only
              rw [ih f (by simp at hFuel; omega)]; dsimp only
              rw [byteArray_mk_toList_eq]

theorem decodeByteList_encodeByteList (xs : List ByteArray) :
    ANF.Eval.decodeByteList? (ANF.Eval.encodeByteList xs) = some xs := by
  unfold ANF.Eval.decodeByteList? ANF.Eval.encodeByteList
  have hL : (ByteArray.mk (ANF.Eval.encodeByteListL xs).toArray).toList = ANF.Eval.encodeByteListL xs := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  rw [hL]
  exact decodeByteListAux_encodeByteListL xs _ (length_encodeByteListL_ge xs)

/-! ## `checkMultiSig` Execution Lemma -/

private theorem popBytesN_append_vBytes (role : String) (xs : List ByteArray) :
    ∀ (rest : List Value) (s : StackState),
      s.stack = xs.map Value.vBytes ++ rest →
      Stack.Eval.popBytesN role xs.length s = .ok (xs, { s with stack := rest }) := by
  induction xs with
  | nil =>
      intro rest s hStk
      cases s with | mk st alt out pr pre =>
      simp only at hStk; subst hStk
      rfl
  | cons b tail ih =>
      intro rest s hStk
      cases s with | mk st alt out pr pre =>
      simp only at hStk; subst hStk
      simp only [List.length_cons, List.map_cons, List.cons_append]
      unfold Stack.Eval.popBytesN
      simp only [StackState.pop?, Stack.Eval.asBytes?]
      have hRec := ih rest { stack := tail.map Value.vBytes ++ rest, altstack := alt, outputs := out, props := pr, preimage := pre } rfl
      rw [hRec]

theorem runOps_checkMultiSig_body (sigs pks : List ByteArray)
    (stk : StackState) (rest : List Value)
    (hStk : stk.stack =
      .vBigint (Int.ofNat pks.length) ::
        (pks.reverse.map Value.vBytes ++
          .vBigint (Int.ofNat sigs.length) ::
            (sigs.reverse.map Value.vBytes ++ .vBigint 0 :: rest))) :
    (∃ v, ANF.Eval.callBuiltin? "checkMultiSig"
            [.vOpaque (ANF.Eval.encodeByteList sigs), .vOpaque (ANF.Eval.encodeByteList pks)] stk.preimage = .ok (some v) ∧
          runOps [.opcode "OP_CHECKMULTISIG"] stk = .ok { stk with stack := v :: rest } ∧
          valMatchesType v .tBool) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "checkMultiSig"
                [.vOpaque (ANF.Eval.encodeByteList sigs), .vOpaque (ANF.Eval.encodeByteList pks)] stk.preimage = .error e1 ∧
              runOps [.opcode "OP_CHECKMULTISIG"] stk = .error e2) := by
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  have hAnf : ANF.Eval.callBuiltin? "checkMultiSig"
      [.vOpaque (ANF.Eval.encodeByteList sigs), .vOpaque (ANF.Eval.encodeByteList pks)] pre =
      if sigs.length > pks.length then
        .error (.typeError "checkMultiSig signature count exceeds pubkey count")
      else
        .ok (some (.vBool (ANF.Eval.Crypto.checkMultiSigTx pre sigs pks))) := by
    simp [ANF.Eval.callBuiltin?, decodeByteList_encodeByteList, Pure.pure, Except.pure]
  rw [hAnf]
  have hPopPks := popBytesN_append_vBytes "OP_CHECKMULTISIG pubkeys" pks.reverse
    (.vBigint (Int.ofNat sigs.length) :: (sigs.reverse.map Value.vBytes ++ .vBigint 0 :: rest))
    { stack := pks.reverse.map Value.vBytes ++ .vBigint (Int.ofNat sigs.length) :: (sigs.reverse.map Value.vBytes ++ .vBigint 0 :: rest),
      altstack := alt, outputs := out, props := pr, preimage := pre } rfl
  simp only [List.length_reverse] at hPopPks
  have hPopSigs := popBytesN_append_vBytes "OP_CHECKMULTISIG signatures" sigs.reverse
    (.vBigint 0 :: rest)
    { stack := sigs.reverse.map Value.vBytes ++ .vBigint 0 :: rest,
      altstack := alt, outputs := out, props := pr, preimage := pre } rfl
  simp only [List.length_reverse] at hPopSigs
  have hNatPks : Stack.Eval.asNonNegativeNat? (.vBigint (Int.ofNat pks.length)) = some pks.length := by
    simp [Stack.Eval.asNonNegativeNat?, Stack.Eval.asInt?]
  have hNatPksNum : Stack.Eval.asNonNegativeNatNum? (.vBigint (Int.ofNat pks.length)) = some pks.length := by
    simp [Stack.Eval.asNonNegativeNatNum?, Stack.Eval.asNum?, Stack.Eval.asInt?]
  have hNatSigsNum : Stack.Eval.asNonNegativeNatNum? (.vBigint (Int.ofNat sigs.length)) = some sigs.length := by
    simp [Stack.Eval.asNonNegativeNatNum?, Stack.Eval.asNum?, Stack.Eval.asInt?]
  have hParse : Stack.Eval.parseCheckMultiSigFrame
      { stack := .vBigint (Int.ofNat pks.length) ::
          (pks.reverse.map Value.vBytes ++
            .vBigint (Int.ofNat sigs.length) ::
              (sigs.reverse.map Value.vBytes ++ .vBigint 0 :: rest)),
        altstack := alt, outputs := out, props := pr, preimage := pre } =
      if sigs.length > pks.length then
        .error (.typeError "OP_CHECKMULTISIG signature count exceeds pubkey count")
      else
        .ok (sigs, pks, { stack := rest, altstack := alt, outputs := out, props := pr, preimage := pre }) := by
    unfold Stack.Eval.parseCheckMultiSigFrame
    simp only [StackState.pop?, hNatPksNum, hPopPks, hNatSigsNum]
    by_cases hGt : sigs.length > pks.length
    · simp only [hGt, ↓reduceIte]
    · simp only [hGt, ↓reduceIte, hPopSigs, List.reverse_reverse]
  by_cases hGt : sigs.length > pks.length
  · right
    simp only [hGt, ↓reduceIte] at hParse ⊢
    refine ⟨_, .typeError "OP_CHECKMULTISIG signature count exceeds pubkey count", rfl, ?_⟩
    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
    simp only [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.runCheckMultiSig,
          Stack.Eval.runCheckMultiSigFull, hNatPks, hParse]
  · left
    simp only [hGt, ↓reduceIte] at hParse ⊢
    refine ⟨.vBool (ANF.Eval.Crypto.checkMultiSigTx pre sigs pks), rfl, ?_, trivial⟩
    have hStep : stepNonIf (.opcode "OP_CHECKMULTISIG")
        { stack := .vBigint (Int.ofNat pks.length) ::
            (pks.reverse.map Value.vBytes ++
              .vBigint (Int.ofNat sigs.length) ::
                (sigs.reverse.map Value.vBytes ++ .vBigint 0 :: rest)),
          altstack := alt, outputs := out, props := pr, preimage := pre } =
        .ok { stack := .vBool (ANF.Eval.Crypto.checkMultiSigTx pre sigs pks) :: rest,
              altstack := alt, outputs := out, props := pr, preimage := pre } := by
      simp only [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.runCheckMultiSig,
            Stack.Eval.runCheckMultiSigFull, hNatPks, hParse, StackState.push,
            Bool.false_eq_true, ↓reduceIte]
    rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) hStep, Stack.Eval.runOps_nil]

/-! ## Merkle Execution Lemmas (`merkleRootSha256` & `merkleRootHash256`) -/

private theorem runOps_merkleIndexBound (d : Nat) (idx : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint idx :: rest) :
    runOps (merkleIndexBound d) stk =
      if 0 ≤ idx ∧ idx < Int.ofNat (2 ^ d) then .ok stk
      else .error .assertFailed := by
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  unfold merkleIndexBound mPushI mOpc
  rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
  rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
  dsimp only [StackState.push]
  rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
  dsimp only [StackState.push]
  have hWithin : stepNonIf (.opcode "OP_WITHIN")
      { stack := .vBigint (Int.ofNat (2 ^ d)) :: .vBigint 0 :: .vBigint idx :: .vBigint idx :: rest,
        altstack := alt, outputs := out, props := pr, preimage := pre } =
      .ok { stack := .vBool (decide (0 ≤ idx ∧ idx < Int.ofNat (2 ^ d))) :: .vBigint idx :: rest,
            altstack := alt, outputs := out, props := pr, preimage := pre } := by
    simp [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
          Stack.Eval.asNum?, Stack.Eval.asInt?, StackState.push]
  rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) hWithin]
  rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  by_cases hIn : 0 ≤ idx ∧ idx < Int.ofNat (2 ^ d)
  · have hDec : decide (0 ≤ idx ∧ idx < Int.ofNat (2 ^ d)) = true := decide_eq_true hIn
    simp only [hIn]
    simp [stepNonIf, Stack.Eval.runOpcode, StackState.pop?, Stack.Eval.asBool?, Stack.Eval.runOps_nil]
  · have hDec : decide (0 ≤ idx ∧ idx < Int.ofNat (2 ^ d)) = false := decide_eq_false hIn
    simp only [hIn, ↓reduceIte]
    simp [stepNonIf, Stack.Eval.runOpcode, StackState.pop?, Stack.Eval.asBool?]

private theorem int_ofNat_div_eq (a b : Nat) :
    (Int.ofNat a : Int) / (Int.ofNat b : Int) = Int.ofNat (a / b) := rfl

private theorem int_ofNat_mod_eq (a b : Nat) :
    (Int.ofNat a : Int) % (Int.ofNat b : Int) = Int.ofNat (a % b) := rfl

private theorem int_pow_ofNat (a : Nat) : ∀ n : Nat, (Int.ofNat a : Int) ^ n = Int.ofNat (a ^ n)
  | 0 => rfl
  | k + 1 => by
      rw [Int.pow_succ, Nat.pow_succ, int_pow_ofNat a k]
      rfl

private theorem runOps_mShiftBits (i : Nat) (idx : Int) (hNonNeg : 0 ≤ idx)
    (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint idx :: rest) :
    runOps (mShiftBits i) stk =
      .ok { stk with stack := .vBigint (Int.ofNat (idx.natAbs / 2 ^ i)) :: rest } := by
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  have hEqNat : idx = Int.ofNat idx.natAbs := (Int.natAbs_of_nonneg hNonNeg).symm
  match i with
  | 0 =>
      simp only [mShiftBits, Nat.pow_zero, Nat.div_one, ← hEqNat]
      exact Stack.Eval.runOps_nil _
  | 1 =>
      unfold mShiftBits mOpc
      have hDiv : Int.tdiv idx (2 : Int) = Int.ofNat (idx.natAbs / 2 ^ 1) := by
        rw [Int.tdiv_eq_ediv_of_nonneg hNonNeg, hEqNat]; exact int_ofNat_div_eq idx.natAbs 2
      have hStep : stepNonIf (.opcode "OP_2DIV")
          { stack := .vBigint idx :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } =
          .ok { stack := .vBigint (Int.ofNat (idx.natAbs / 2 ^ 1)) :: rest,
                altstack := alt, outputs := out, props := pr, preimage := pre } := by
        simp only [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.liftIntUnary, StackState.pop?,
              Stack.Eval.asNum?_vBigint, StackState.push, hDiv]
      rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) hStep, Stack.Eval.runOps_nil]
  | n + 2 =>
      unfold mShiftBits mPushI mOpc
      rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
      dsimp only [StackState.push]
      have hToNat : (Int.ofNat (n + 2)).toNat = n + 2 := rfl
      have hDiv : Int.tdiv idx ((2 : Int) ^ (Int.ofNat (n + 2)).toNat) = Int.ofNat (idx.natAbs / 2 ^ (n + 2)) := by
        rw [Int.tdiv_eq_ediv_of_nonneg hNonNeg, hEqNat, hToNat, show (2 : Int) = Int.ofNat 2 from rfl, int_pow_ofNat 2 (n + 2)]
        exact int_ofNat_div_eq idx.natAbs (2 ^ (n + 2))
      have hStep : stepNonIf (.opcode "OP_RSHIFTNUM")
          { stack := .vBigint (Int.ofNat (n + 2)) :: .vBigint idx :: rest,
            altstack := alt, outputs := out, props := pr, preimage := pre } =
          .ok { stack := .vBigint (Int.ofNat (idx.natAbs / 2 ^ (n + 2))) :: rest,
                altstack := alt, outputs := out, props := pr, preimage := pre } := by
        have hNotNeg : ¬ (Int.ofNat (n + 2) < 0) := by omega
        simp only [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN,
                   StackState.pop?, Stack.Eval.asNum?, Stack.Eval.asInt?, hNotNeg, ↓reduceIte,
                   StackState.push, hDiv]
      rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) hStep, Stack.Eval.runOps_nil]

private theorem runOps_mLevel_short_error (i : Nat) (hashOp : String)
    (idx : Int) (proof cur : ByteArray) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint idx :: .vBytes proof :: .vBytes cur :: rest)
    (hShort : proof.size < 32) :
    ∃ e, runOps (mLevel i hashOp) stk = .error e := by
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  unfold mLevel mPushI mOpc
  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  have hHead : ∃ e, runOps [.swap, .push (.bigint 32), .opcode "OP_SPLIT", .opcode "OP_TOALTSTACK", .swap, .opcode "OP_DUP"]
      { stack := .vBigint idx :: .vBytes proof :: .vBytes cur :: rest,
        altstack := alt, outputs := out, props := pr, preimage := pre } = .error e := by
    rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
    rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
    dsimp only [StackState.push]
    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
    have hGt : (32 : Nat) > proof.size := by omega
    refine ⟨.unsupported "OP_SPLIT: index past end", ?_⟩
    simp [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
          Stack.Eval.asBytesNum?, Stack.Eval.asBytes?, Stack.Eval.asNonNegativeNatNum?,
          Stack.Eval.asNum?, Stack.Eval.asInt?, hGt]
  obtain ⟨e, hE⟩ := hHead
  exact ⟨e, by rw [hE]⟩

private theorem runOps_mLevel_step (i : Nat) (hashOp : String)
    (hHash : hashOp = "OP_SHA256" ∨ hashOp = "OP_HASH256")
    (idx : Int) (hNonNeg : 0 ≤ idx) (proof cur : ByteArray)
    (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint idx :: .vBytes proof :: .vBytes cur :: rest)
    (hGe : 32 ≤ proof.size) :
    let hFn : ByteArray → ByteArray :=
      if hashOp = "OP_HASH256" then ANF.Eval.Crypto.hash256 else ANF.Eval.Crypto.sha256
    let (cur', proof') := ANF.Eval.Crypto.merkleVerifyStep hFn cur proof idx i
    runOps (mLevel i hashOp) stk =
      .ok { stk with stack := .vBigint idx :: .vBytes proof' :: .vBytes cur' :: rest } := by
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  unfold mLevel mPushI mOpc
  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
  rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
  dsimp only [StackState.push]
  have hNotGt : ¬((32 : Nat) > proof.size) := by omega
  have hSp : stepNonIf (.opcode "OP_SPLIT")
      { stack := .vBigint 32 :: .vBytes proof :: .vBigint idx :: .vBytes cur :: rest,
        altstack := alt, outputs := out, props := pr, preimage := pre } =
      .ok { stack := .vBytes (proof.extract 32 proof.size) :: .vBytes (proof.extract 0 32) :: .vBigint idx :: .vBytes cur :: rest,
            altstack := alt, outputs := out, props := pr, preimage := pre } := by
    simp [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
          Stack.Eval.asBytesNum?, Stack.Eval.asBytes?, Stack.Eval.asNonNegativeNatNum?,
          Stack.Eval.asNum?, Stack.Eval.asInt?, hNotGt, StackState.push]
  rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) hSp]
  rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
  rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
  rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
  rw [Stack.Eval.runOps_nil]; dsimp only
  rw [runOps_mShiftBits i idx hNonNeg _ _ rfl]; dsimp only
  rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
  dsimp only [StackState.push]
  have hMod : stepNonIf (.opcode "OP_MOD")
      { stack := .vBigint 2 :: .vBigint (Int.ofNat (idx.natAbs / 2 ^ i)) :: .vBigint idx :: .vBytes (proof.extract 0 32) :: .vBytes cur :: rest,
        altstack := .vBytes (proof.extract 32 proof.size) :: alt, outputs := out, props := pr, preimage := pre } =
      .ok { stack := .vBigint (Int.ofNat ((idx.natAbs / 2 ^ i) % 2)) :: .vBigint idx :: .vBytes (proof.extract 0 32) :: .vBytes cur :: rest,
            altstack := .vBytes (proof.extract 32 proof.size) :: alt, outputs := out, props := pr, preimage := pre } := by
    simp only [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN,
               StackState.pop?, Stack.Eval.asNum?, Stack.Eval.asInt?, StackState.push,
               show ((2 : Int) == 0) = false by decide, Bool.false_eq_true, ↓reduceIte]
    rfl
  rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) hMod]
  rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
  rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
  rw [runOps]
  simp only [StackState.pop?, Stack.Eval.asBool?]
  have hTail : ∀ (combined : ByteArray),
      runOps [.opcode "OP_CAT", .opcode hashOp, .opcode "OP_FROMALTSTACK", .opcode "OP_FROMALTSTACK", .swap]
        { stack := (if (idx.natAbs / 2 ^ i) % 2 = 0 then .vBytes (proof.extract 0 32) :: .vBytes cur :: rest
                    else .vBytes cur :: .vBytes (proof.extract 0 32) :: rest),
          altstack := .vBigint idx :: .vBytes (proof.extract 32 proof.size) :: alt,
          outputs := out, props := pr, preimage := pre } =
      (if combined = (if (idx.natAbs / 2 ^ i) % 2 = 0 then cur ++ proof.extract 0 32 else proof.extract 0 32 ++ cur) then
        .ok { stack := .vBigint idx :: .vBytes (proof.extract 32 proof.size) ::
                .vBytes ((if hashOp = "OP_HASH256" then ANF.Eval.Crypto.hash256 else ANF.Eval.Crypto.sha256) combined) :: rest,
              altstack := alt, outputs := out, props := pr, preimage := pre }
       else runOps [.opcode "OP_CAT", .opcode hashOp, .opcode "OP_FROMALTSTACK", .opcode "OP_FROMALTSTACK", .swap]
              { stack := (if (idx.natAbs / 2 ^ i) % 2 = 0 then .vBytes (proof.extract 0 32) :: .vBytes cur :: rest
                          else .vBytes cur :: .vBytes (proof.extract 0 32) :: rest),
                altstack := .vBigint idx :: .vBytes (proof.extract 32 proof.size) :: alt,
                outputs := out, props := pr, preimage := pre }) := by
    intro combined
    by_cases hEqC : combined = (if (idx.natAbs / 2 ^ i) % 2 = 0 then cur ++ proof.extract 0 32 else proof.extract 0 32 ++ cur)
    · rw [if_pos hEqC]; subst hEqC
      have hCat : stepNonIf (.opcode "OP_CAT")
          { stack := (if (idx.natAbs / 2 ^ i) % 2 = 0 then .vBytes (proof.extract 0 32) :: .vBytes cur :: rest
                      else .vBytes cur :: .vBytes (proof.extract 0 32) :: rest),
            altstack := .vBigint idx :: .vBytes (proof.extract 32 proof.size) :: alt,
            outputs := out, props := pr, preimage := pre } =
          .ok { stack := .vBytes (if (idx.natAbs / 2 ^ i) % 2 = 0 then cur ++ proof.extract 0 32 else proof.extract 0 32 ++ cur) :: rest,
                altstack := .vBigint idx :: .vBytes (proof.extract 32 proof.size) :: alt,
                outputs := out, props := pr, preimage := pre } := by
        split <;> rfl
      rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) hCat]
      have hHashStep : stepNonIf (.opcode hashOp)
          { stack := .vBytes (if (idx.natAbs / 2 ^ i) % 2 = 0 then cur ++ proof.extract 0 32 else proof.extract 0 32 ++ cur) :: rest,
            altstack := .vBigint idx :: .vBytes (proof.extract 32 proof.size) :: alt,
            outputs := out, props := pr, preimage := pre } =
          .ok { stack := .vBytes ((if hashOp = "OP_HASH256" then ANF.Eval.Crypto.hash256 else ANF.Eval.Crypto.sha256)
                  (if (idx.natAbs / 2 ^ i) % 2 = 0 then cur ++ proof.extract 0 32 else proof.extract 0 32 ++ cur)) :: rest,
                altstack := .vBigint idx :: .vBytes (proof.extract 32 proof.size) :: alt,
                outputs := out, props := pr, preimage := pre } := by
        rcases hHash with rfl | rfl
        · simp only [show ("OP_SHA256" = "OP_HASH256") = false by decide]; rfl
        · simp only [↓reduceIte]; rfl
      rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) hHashStep]
      rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
      rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
      rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
      exact Stack.Eval.runOps_nil _
    · rw [if_neg hEqC]
  by_cases hDir : (idx.natAbs / 2 ^ i) % 2 = 0
  · have hDec : decide (Int.ofNat ((idx.natAbs / 2 ^ i) % 2) ≠ 0) = false := by simp [hDir]
    rw [hDec]; dsimp only
    have hT := hTail (cur ++ proof.extract 0 32)
    simp only [hDir, ↓reduceIte] at hT
    rw [hT]; unfold ANF.Eval.Crypto.merkleVerifyStep; simp only [hDir, ↓reduceIte]
  · have hNe : Int.ofNat ((idx.natAbs / 2 ^ i) % 2) ≠ 0 := by intro h; exact hDir (Int.ofNat.inj h)
    have hDec : decide (Int.ofNat ((idx.natAbs / 2 ^ i) % 2) ≠ 0) = true := decide_eq_true hNe
    rw [hDec]; dsimp only
    have hSw : runOps [.swap]
        { stack := .vBytes (proof.extract 0 32) :: .vBytes cur :: rest,
          altstack := .vBigint idx :: .vBytes (proof.extract 32 proof.size) :: alt,
          outputs := out, props := pr, preimage := pre } =
        .ok { stack := .vBytes cur :: .vBytes (proof.extract 0 32) :: rest,
              altstack := .vBigint idx :: .vBytes (proof.extract 32 proof.size) :: alt,
              outputs := out, props := pr, preimage := pre } := by
      rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl, Stack.Eval.runOps_nil]
    rw [hSw]; dsimp only
    have hT := hTail (proof.extract 0 32 ++ cur)
    simp only [hDir, ↓reduceIte] at hT
    rw [hT]; unfold ANF.Eval.Crypto.merkleVerifyStep; simp only [hDir, ↓reduceIte]

private theorem runOps_mAllLevelsAux_ge (d : Nat) (hashOp : String)
    (hHash : hashOp = "OP_SHA256" ∨ hashOp = "OP_HASH256") :
    ∀ (base : Nat) (idx : Int) (_hNonNeg : 0 ≤ idx) (proof cur : ByteArray)
      (stk : StackState) (rest : List Value),
      stk.stack = .vBigint idx :: .vBytes proof :: .vBytes cur :: rest →
      32 * d ≤ proof.size →
      ∃ remProof,
        runOps (mAllLevelsAux hashOp base d) stk =
          .ok { stk with
                stack := .vBigint idx :: .vBytes remProof ::
                  .vBytes (ANF.Eval.Crypto.merkleVerifyPathFrom
                    (if hashOp = "OP_HASH256" then ANF.Eval.Crypto.hash256 else ANF.Eval.Crypto.sha256)
                    cur proof idx base d) :: rest } ∧
        remProof.size = proof.size - 32 * d := by
  induction d with
  | zero =>
      intro base idx _ proof cur stk rest hStk _
      cases stk with | mk st alt out pr pre =>
      simp only at hStk; subst hStk
      exact ⟨proof, Stack.Eval.runOps_nil _, by omega⟩
  | succ k ih =>
      intro base idx hNonNeg proof cur stk rest hStk hGe
      unfold mAllLevelsAux
      rw [Stack.Eval.runOps_append, runOps_mLevel_step base hashOp hHash idx hNonNeg proof cur stk rest hStk (by omega)]
      dsimp only
      let hFn := if hashOp = "OP_HASH256" then ANF.Eval.Crypto.hash256 else ANF.Eval.Crypto.sha256
      let p1 := ANF.Eval.Crypto.merkleVerifyStep hFn cur proof idx base
      have hProof1Eq : p1.2 = proof.extract 32 proof.size := rfl
      have hSz1 : p1.2.size = proof.size - 32 := by
        rw [hProof1Eq, ByteArray.size_extract]; omega
      let stk1 : StackState := { stk with stack := .vBigint idx :: .vBytes p1.2 :: .vBytes p1.1 :: rest }
      obtain ⟨remProof, hRun, hRemSz⟩ := ih (base + 1) idx hNonNeg p1.2 p1.1 stk1 rest rfl (by omega)
      exact ⟨remProof, hRun, by omega⟩

private theorem runOps_mAllLevelsAux_short_error (d : Nat) (hashOp : String)
    (hHash : hashOp = "OP_SHA256" ∨ hashOp = "OP_HASH256") :
    ∀ (base : Nat) (idx : Int) (_hNonNeg : 0 ≤ idx) (proof cur : ByteArray)
      (stk : StackState) (rest : List Value),
      stk.stack = .vBigint idx :: .vBytes proof :: .vBytes cur :: rest →
      proof.size < 32 * d →
      ∃ e, runOps (mAllLevelsAux hashOp base d) stk = .error e := by
  induction d with
  | zero =>
      intro _ _ _ _ _ _ _ _ hLt; omega
  | succ k ih =>
      intro base idx hNonNeg proof cur stk rest hStk hLt
      unfold mAllLevelsAux
      rw [Stack.Eval.runOps_append]
      by_cases h32 : proof.size < 32
      · obtain ⟨e, hE⟩ := runOps_mLevel_short_error base hashOp idx proof cur stk rest hStk h32
        exact ⟨e, by rw [hE]⟩
      · have hGe32 : 32 ≤ proof.size := by omega
        rw [runOps_mLevel_step base hashOp hHash idx hNonNeg proof cur stk rest hStk hGe32]
        dsimp only
        let hFn := if hashOp = "OP_HASH256" then ANF.Eval.Crypto.hash256 else ANF.Eval.Crypto.sha256
        let p1 := ANF.Eval.Crypto.merkleVerifyStep hFn cur proof idx base
        have hSz1 : p1.2.size = proof.size - 32 := by
          change (proof.extract 32 proof.size).size = proof.size - 32
          rw [ByteArray.size_extract]; omega
        let stk1 : StackState := { stk with stack := .vBigint idx :: .vBytes p1.2 :: .vBytes p1.1 :: rest }
        exact ih (base + 1) idx hNonNeg p1.2 p1.1 stk1 rest rfl (by omega)

private theorem runOps_merkleProofEmptyCheck (idx : Int) (remProof root : ByteArray)
    (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint idx :: .vBytes remProof :: .vBytes root :: rest) :
    runOps merkleProofEmptyCheck stk =
      if remProof.size = 0 then .ok { stk with stack := .vBytes root :: rest }
      else .error .assertFailed := by
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  unfold merkleProofEmptyCheck mOpc mPushI
  rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
  rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
  dsimp only [StackState.push]
  rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl]
  dsimp only [StackState.push]
  by_cases h0 : remProof.size = 0
  · rw [if_pos h0]
    have hStep : stepNonIf (.opcode "OP_NUMEQUALVERIFY")
        { stack := .vBigint 0 :: .vBigint (remProof.size : Int) :: .vBytes remProof :: .vBytes root :: rest,
          altstack := alt, outputs := out, props := pr, preimage := pre } =
        .ok { stack := .vBytes remProof :: .vBytes root :: rest,
              altstack := alt, outputs := out, props := pr, preimage := pre } := by
      simp only [h0, stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
                 Stack.Eval.asNum?, Stack.Eval.asInt?]; rfl
    rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) hStep]
    rw [runOps_nonIf_step_mm _ _ _ _ (by intro _ _ h; cases h) rfl, Stack.Eval.runOps_nil]
  · rw [if_neg h0]
    have hNe : ¬((remProof.size : Int) = 0) := by omega
    have hDec : decide ((remProof.size : Int) = 0) = false := decide_eq_false hNe
    have hStep : stepNonIf (.opcode "OP_NUMEQUALVERIFY")
        { stack := .vBigint 0 :: .vBigint (remProof.size : Int) :: .vBytes remProof :: .vBytes root :: rest,
          altstack := alt, outputs := out, props := pr, preimage := pre } =
        .error .assertFailed := by
      simp only [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN,
                 StackState.pop?, Stack.Eval.asNum?, Stack.Eval.asInt?, hDec, Bool.false_eq_true, ↓reduceIte]
    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h), hStep]

theorem runOps_merkleRootOps_body (func : String)
    (hFunc : func = "merkleRootSha256" ∨ func = "merkleRootHash256")
    (leaf proof : ByteArray) (idx di : Int) (hDiNonNeg : 0 ≤ di)
    (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint idx :: .vBytes proof :: .vBytes leaf :: rest) :
    let body :=
      if func = "merkleRootSha256" then merkleRootSha256Ops di.toNat
      else merkleRootHash256Ops di.toNat
    (∃ v, ANF.Eval.callBuiltin? func [.vBytes leaf, .vBytes proof, .vBigint idx, .vBigint di] = .ok (some v) ∧
          runOps body stk = .ok { stk with stack := v :: rest } ∧
          valMatchesType v .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? func [.vBytes leaf, .vBytes proof, .vBigint idx, .vBigint di] = .error e1 ∧
              runOps body stk = .error e2) := by
  have hNotNegDi : ¬(di < 0) := by omega
  let d := di.toNat
  rcases hFunc with rfl | rfl
  · -- merkleRootSha256
    simp only [↓reduceIte]
    unfold merkleRootSha256Ops mAllLevels
    rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
    rw [runOps_merkleIndexBound d idx stk (.vBytes proof :: .vBytes leaf :: rest) hStk]
    by_cases hIdx : 0 ≤ idx ∧ idx < Int.ofNat (2 ^ d)
    · rw [if_pos hIdx]; dsimp only
      by_cases hSz : proof.size = 32 * d
      · left
        obtain ⟨remProof, hLevels, hRemSz⟩ :=
          runOps_mAllLevelsAux_ge d "OP_SHA256" (Or.inl rfl) 0 idx hIdx.1 proof leaf stk rest hStk (by omega)
        have hRem0 : remProof.size = 0 := by omega
        refine ⟨.vBytes (ANF.Eval.Crypto.merkleRootSha256 leaf proof idx di), ?_, ?_, trivial⟩
        · have hAnf : ANF.Eval.callBuiltin? "merkleRootSha256" [.vBytes leaf, .vBytes proof, .vBigint idx, .vBigint di] =
              if di < 0 then .error (.typeError "merkleRootSha256 expects non-negative depth")
              else if !(0 ≤ idx ∧ idx < Int.ofNat (2 ^ d)) then .error .assertFailed
              else if proof.size ≠ 32 * d then .error .assertFailed
              else .ok (some (.vBytes (ANF.Eval.Crypto.merkleRootSha256 leaf proof idx di))) := rfl
          rw [hAnf, if_neg hNotNegDi, if_neg (by simpa using hIdx), if_neg (by omega)]
        · rw [hLevels]; dsimp only
          rw [runOps_merkleProofEmptyCheck idx remProof _ _ rest rfl, if_pos hRem0]
          rfl
      · right
        have hAnfErr : ANF.Eval.callBuiltin? "merkleRootSha256"
            [.vBytes leaf, .vBytes proof, .vBigint idx, .vBigint di] = .error .assertFailed := by
          have hAnf : ANF.Eval.callBuiltin? "merkleRootSha256" [.vBytes leaf, .vBytes proof, .vBigint idx, .vBigint di] =
              if di < 0 then .error (.typeError "merkleRootSha256 expects non-negative depth")
              else if !(0 ≤ idx ∧ idx < Int.ofNat (2 ^ d)) then .error .assertFailed
              else if proof.size ≠ 32 * d then .error .assertFailed
              else .ok (some (.vBytes (ANF.Eval.Crypto.merkleRootSha256 leaf proof idx di))) := rfl
          rw [hAnf, if_neg hNotNegDi, if_neg (by simpa using hIdx), if_pos hSz]
        by_cases hLt : proof.size < 32 * d
        · obtain ⟨e2, hE2⟩ := runOps_mAllLevelsAux_short_error d "OP_SHA256" (Or.inl rfl) 0 idx hIdx.1 proof leaf stk rest hStk hLt
          exact ⟨.assertFailed, e2, hAnfErr, by rw [hE2]⟩
        · obtain ⟨remProof, hLevels, hRemSz⟩ :=
            runOps_mAllLevelsAux_ge d "OP_SHA256" (Or.inl rfl) 0 idx hIdx.1 proof leaf stk rest hStk (by omega)
          have hRemNe : remProof.size ≠ 0 := by omega
          refine ⟨.assertFailed, .assertFailed, hAnfErr, ?_⟩
          rw [hLevels]; dsimp only
          rw [runOps_merkleProofEmptyCheck idx remProof _ _ rest rfl, if_neg hRemNe]
    · right
      rw [if_neg hIdx]; dsimp only
      refine ⟨.assertFailed, .assertFailed, ?_, rfl⟩
      have hAnf : ANF.Eval.callBuiltin? "merkleRootSha256" [.vBytes leaf, .vBytes proof, .vBigint idx, .vBigint di] =
          if di < 0 then .error (.typeError "merkleRootSha256 expects non-negative depth")
          else if !(0 ≤ idx ∧ idx < Int.ofNat (2 ^ d)) then .error .assertFailed
          else if proof.size ≠ 32 * d then .error .assertFailed
          else .ok (some (.vBytes (ANF.Eval.Crypto.merkleRootSha256 leaf proof idx di))) := rfl
      have hNotB : (!decide (0 ≤ idx ∧ idx < Int.ofNat (2 ^ d))) = true := by rw [decide_eq_false hIdx]; rfl
      rw [hAnf, if_neg hNotNegDi, if_pos hNotB]
  · -- merkleRootHash256
    dsimp only
    rw [if_neg (by decide : "merkleRootHash256" ≠ "merkleRootSha256")]
    unfold merkleRootHash256Ops mAllLevels
    rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
    rw [runOps_merkleIndexBound d idx stk (.vBytes proof :: .vBytes leaf :: rest) hStk]
    by_cases hIdx : 0 ≤ idx ∧ idx < Int.ofNat (2 ^ d)
    · rw [if_pos hIdx]; dsimp only
      by_cases hSz : proof.size = 32 * d
      · left
        obtain ⟨remProof, hLevels, hRemSz⟩ :=
          runOps_mAllLevelsAux_ge d "OP_HASH256" (Or.inr rfl) 0 idx hIdx.1 proof leaf stk rest hStk (by omega)
        have hRem0 : remProof.size = 0 := by omega
        refine ⟨.vBytes (ANF.Eval.Crypto.merkleRootHash256 leaf proof idx di), ?_, ?_, trivial⟩
        · have hAnf : ANF.Eval.callBuiltin? "merkleRootHash256" [.vBytes leaf, .vBytes proof, .vBigint idx, .vBigint di] =
              if di < 0 then .error (.typeError "merkleRootHash256 expects non-negative depth")
              else if !(0 ≤ idx ∧ idx < Int.ofNat (2 ^ d)) then .error .assertFailed
              else if proof.size ≠ 32 * d then .error .assertFailed
              else .ok (some (.vBytes (ANF.Eval.Crypto.merkleRootHash256 leaf proof idx di))) := rfl
          rw [hAnf, if_neg hNotNegDi, if_neg (by simpa using hIdx), if_neg (by omega)]
        · rw [hLevels]; dsimp only
          rw [runOps_merkleProofEmptyCheck idx remProof _ _ rest rfl, if_pos hRem0]
          rfl
      · right
        have hAnfErr : ANF.Eval.callBuiltin? "merkleRootHash256"
            [.vBytes leaf, .vBytes proof, .vBigint idx, .vBigint di] = .error .assertFailed := by
          have hAnf : ANF.Eval.callBuiltin? "merkleRootHash256" [.vBytes leaf, .vBytes proof, .vBigint idx, .vBigint di] =
              if di < 0 then .error (.typeError "merkleRootHash256 expects non-negative depth")
              else if !(0 ≤ idx ∧ idx < Int.ofNat (2 ^ d)) then .error .assertFailed
              else if proof.size ≠ 32 * d then .error .assertFailed
              else .ok (some (.vBytes (ANF.Eval.Crypto.merkleRootHash256 leaf proof idx di))) := rfl
          rw [hAnf, if_neg hNotNegDi, if_neg (by simpa using hIdx), if_pos hSz]
        by_cases hLt : proof.size < 32 * d
        · obtain ⟨e2, hE2⟩ := runOps_mAllLevelsAux_short_error d "OP_HASH256" (Or.inr rfl) 0 idx hIdx.1 proof leaf stk rest hStk hLt
          exact ⟨.assertFailed, e2, hAnfErr, by rw [hE2]⟩
        · obtain ⟨remProof, hLevels, hRemSz⟩ :=
            runOps_mAllLevelsAux_ge d "OP_HASH256" (Or.inr rfl) 0 idx hIdx.1 proof leaf stk rest hStk (by omega)
          have hRemNe : remProof.size ≠ 0 := by omega
          refine ⟨.assertFailed, .assertFailed, hAnfErr, ?_⟩
          rw [hLevels]; dsimp only
          rw [runOps_merkleProofEmptyCheck idx remProof _ _ rest rfl, if_neg hRemNe]
    · right
      rw [if_neg hIdx]; dsimp only
      refine ⟨.assertFailed, .assertFailed, ?_, rfl⟩
      have hAnf : ANF.Eval.callBuiltin? "merkleRootHash256" [.vBytes leaf, .vBytes proof, .vBigint idx, .vBigint di] =
          if di < 0 then .error (.typeError "merkleRootHash256 expects non-negative depth")
          else if !(0 ≤ idx ∧ idx < Int.ofNat (2 ^ d)) then .error .assertFailed
          else if proof.size ≠ 32 * d then .error .assertFailed
          else .ok (some (.vBytes (ANF.Eval.Crypto.merkleRootHash256 leaf proof idx di))) := rfl
      have hNotB : (!decide (0 ≤ idx ∧ idx < Int.ofNat (2 ^ d))) = true := by rw [decide_eq_false hIdx]; rfl
      rw [hAnf, if_neg hNotNegDi, if_pos hNotB]

/-! ## Zero-Axiom `verifyRabinSig` Lowering & Full Success/Error Simulation -/

theorem lowerValueP_call_verifyRabinSig (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn msg sig padding pubKey : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "verifyRabinSig" [msg, sig, padding, pubKey]) rawSlots insideBranch arrayElems =
    (let allArgs := [msg, sig, padding, pubKey]
     let (loadMsg, sm1) := Lower.loadRefOperand sm msg allArgs idx lastUses outerProtected
     let (loadSig, sm2) := Lower.loadRefOperand sm1 sig allArgs idx lastUses outerProtected
     let (loadPad, sm3) := Lower.loadRefOperand sm2 padding allArgs idx lastUses outerProtected
     let (loadPk, sm4)  := Lower.loadRefOperand sm3 pubKey allArgs idx lastUses outerProtected
     (loadMsg ++ loadSig ++ loadPad ++ loadPk ++ Stack.Rabin.rabinBodyOps,
      (sm4.popN 4).push bn, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [
    show "verifyRabinSig".startsWith "extract" = false by decide +kernel,
    String.reduceEq, decide_false, Bool.or_false,
    Bool.false_eq_true, ↓reduceIte]
  unfold Lower.lowerVerifyRabinSigOpsLive Stack.Rabin.rabinBodyOps
  rfl

private theorem runOps_rabin_prefix11 (msg sigB padB pkB : ByteArray)
    (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBytes pkB :: .vBytes padB :: .vBytes sigB :: .vBytes msg :: rest) :
    runOps (Stack.Rabin.rabinBodyOps.take 11) stk =
      .ok { stk with stack :=
              Value.vBool (decide (0 ≤ Stack.Rabin.unsignedOperand padB ∧ Stack.Rabin.unsignedOperand padB < Lower.rabinPaddingLimit))
                :: Value.vBigint (Stack.Rabin.unsignedOperand padB)
                :: Value.vBigint (Stack.Rabin.unsignedOperand pkB)
                :: Value.vBytes sigB :: Value.vBytes msg :: rest } := by
  cases stk with | mk st alt o p pre =>
  simp only at hStk; subst hStk
  change runOps
    [ .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM",
      .swap,
      .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM",
      .dup, .push (.bigint 0), .push (.bigint Lower.rabinPaddingLimit), .opcode "OP_WITHIN" ] _ = _
  simp only [runOps, stepNonIf, StackState.push, Stack.Eval.runOpcode, Stack.Eval.liftBytesBin,
    Stack.Eval.popN, StackState.pop?, Stack.Eval.asBytesNum?, Stack.Eval.asBytes?,
    Stack.Eval.applySwap, Stack.Eval.applyDup, Stack.Eval.asNum?, Stack.Eval.asInt?,
    Stack.Rabin.unsignedOperand]
  rfl

private theorem runOps_rabin_mid8 (msg sigB : ByteArray) (padI pkI : Int)
    (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint padI :: .vBigint pkI :: .vBytes sigB :: .vBytes msg :: rest) :
    runOps ((Stack.Rabin.rabinBodyOps.drop 12).take 8) stk =
      .ok { stk with stack :=
              Value.vBool (decide (Stack.Rabin.unsignedOperand sigB < pkI))
                :: Value.vBigint (Stack.Rabin.unsignedOperand sigB)
                :: Value.vBigint padI :: Value.vBigint pkI :: Value.vBytes msg :: rest } := by
  cases stk with | mk st alt o p pre =>
  simp only at hStk; subst hStk
  change runOps
    [ .rot,
      .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM",
      .dup, .push (.bigint 3), .opcode "OP_PICK", .opcode "OP_LESSTHAN" ] _ = _
  simp only [runOps, stepNonIf, StackState.push, Stack.Eval.runOpcode, Stack.Eval.liftBytesBin,
    Stack.Eval.popN, StackState.pop?, Stack.Eval.asBytesNum?, Stack.Eval.asBytes?,
    Stack.Eval.applyRot, Stack.Eval.applyDup, Stack.Eval.asNonNegativeNat?,
    Stack.Eval.asInt?, Stack.Eval.applyPick, Stack.Eval.liftIntBinNum, Stack.Eval.asNum?,
    Stack.Rabin.unsignedOperand]
  simp

/-- Full zero-axiom simulation of `Stack.Rabin.rabinBodyOps` against `ANF.Eval.callBuiltin? "verifyRabinSig"`
covering both the valid domain (via `Stack.Rabin.runOps_rabinBodyOps_eq`) and all three
rejection/error paths (`!(0 ≤ pad < 65536)`, `!(sig < pk)`, `pk = 0`). -/
theorem runOps_rabinBodyOps_sim (msg sigB padB pkB : ByteArray)
    (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBytes pkB :: .vBytes padB :: .vBytes sigB :: .vBytes msg :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "verifyRabinSig" [.vBytes msg, .vBytes sigB, .vBytes padB, .vBytes pkB] = .ok (some v) ∧
          runOps Stack.Rabin.rabinBodyOps stk = .ok { stk with stack := v :: rest } ∧
          valMatchesType v .tBool) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "verifyRabinSig" [.vBytes msg, .vBytes sigB, .vBytes padB, .vBytes pkB] = .error e1 ∧
              runOps Stack.Rabin.rabinBodyOps stk = .error e2) := by
  let pkI  := Stack.Rabin.unsignedOperand pkB
  let padI := Stack.Rabin.unsignedOperand padB
  let sigI := Stack.Rabin.unsignedOperand sigB
  have hAnfDef : ANF.Eval.callBuiltin? "verifyRabinSig" [.vBytes msg, .vBytes sigB, .vBytes padB, .vBytes pkB] =
      if !(0 ≤ padI ∧ padI < Lower.rabinPaddingLimit) then .error .assertFailed
      else if !(sigI < pkI) then .error .assertFailed
      else if pkI == 0 then .error .divByZero
      else .ok (some (.vBool (ANF.Eval.Crypto.verifyRabinSig msg sigB padB pkB))) := rfl
  by_cases hPad : 0 ≤ padI ∧ padI < Lower.rabinPaddingLimit
  · by_cases hSig : sigI < pkI
    · by_cases hPk0 : pkI = 0
      · -- `pkI = 0`: both error with `.divByZero` at `OP_MOD` (step 25)
        right
        refine ⟨.divByZero, .divByZero, ?_, ?_⟩
        · rw [hAnfDef, if_neg (by simpa using hPad), if_neg (by simpa using hSig),
              if_pos (beq_iff_eq.mpr hPk0)]
        · have hSplit1 : Stack.Rabin.rabinBodyOps =
              Stack.Rabin.rabinBodyOps.take 11 ++ [.opcode "OP_VERIFY"] ++
              (Stack.Rabin.rabinBodyOps.drop 12).take 8 ++ [.opcode "OP_VERIFY"] ++
              [.dup, .opcode "OP_MUL", .opcode "OP_ADD", .over, .opcode "OP_MOD"] ++
              Stack.Rabin.rabinBodyOps.drop 26 := rfl
          rw [hSplit1, Stack.Eval.runOps_append, Stack.Eval.runOps_append,
              Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append]
          rw [runOps_rabin_prefix11 msg sigB padB pkB stk rest hStk]
          dsimp only
          have hV1 : runOps [.opcode "OP_VERIFY"]
              { stk with stack := .vBool (decide (0 ≤ padI ∧ padI < Lower.rabinPaddingLimit))
                  :: .vBigint padI :: .vBigint pkI :: .vBytes sigB :: .vBytes msg :: rest } =
              .ok { stk with stack := .vBigint padI :: .vBigint pkI :: .vBytes sigB :: .vBytes msg :: rest } := by
            simp [hPad, runOps, stepNonIf, Stack.Eval.runOpcode, StackState.pop?, Stack.Eval.asBool?]
          rw [hV1]; dsimp only
          rw [runOps_rabin_mid8 msg sigB padI pkI _ rest rfl]
          dsimp only
          have hV2 : runOps [.opcode "OP_VERIFY"]
              { stk with stack := .vBool (decide (sigI < pkI))
                  :: .vBigint sigI :: .vBigint padI :: .vBigint pkI :: .vBytes msg :: rest } =
              .ok { stk with stack := .vBigint sigI :: .vBigint padI :: .vBigint pkI :: .vBytes msg :: rest } := by
            simp [hSig, runOps, stepNonIf, Stack.Eval.runOpcode, StackState.pop?, Stack.Eval.asBool?]
          rw [hV2]; dsimp only
          have hMod : runOps [.dup, .opcode "OP_MUL", .opcode "OP_ADD", .over, .opcode "OP_MOD"]
              { stk with stack := .vBigint sigI :: .vBigint padI :: .vBigint pkI :: .vBytes msg :: rest } =
              .error .divByZero := by
            simp [hPk0, runOps, stepNonIf, Stack.Eval.applyDup, Stack.Eval.applyOver,
              Stack.Eval.runOpcode, Stack.Eval.liftIntBinNum, Stack.Eval.popN, StackState.pop?,
              Stack.Eval.asNum?, Stack.Eval.asInt?, StackState.push]
          rw [hMod]
      · -- Valid domain: reuse zero-axiom `Stack.Rabin.runOps_rabinBodyOps_eq` directly!
        left
        refine ⟨.vBool (ANF.Eval.Crypto.verifyRabinSig msg sigB padB pkB), ?_, ?_, trivial⟩
        · rw [hAnfDef, if_neg (by simpa using hPad), if_neg (by simpa using hSig),
              if_neg (by simp [hPk0])]
        · have hSpec : ANF.Eval.Crypto.verifyRabinSig msg sigB padB pkB =
              RunarVerification.Crypto.Spec.verifyRabinSig_spec msg sigI padI pkI := rfl
          rw [hSpec]
          have hMain := Stack.Rabin.runOps_rabinBodyOps_eq msg sigB padB pkB
            { stk with stack := rest } hPk0 hPad.1 hPad.2 hSig
          have hStEq : { ({ stk with stack := rest } : StackState) with
                stack := .vBytes pkB :: .vBytes padB :: .vBytes sigB :: .vBytes msg :: rest } = stk := by
            cases stk; simp only at hStk; subst hStk; rfl
          simpa [hStEq] using hMain
    · -- `¬(sigI < pkI)`: both fail with `.assertFailed` at step 20
      right
      refine ⟨.assertFailed, .assertFailed, ?_, ?_⟩
      · rw [hAnfDef, if_neg (by simpa using hPad), if_pos (by simp [hSig])]
      · have hSplit1 : Stack.Rabin.rabinBodyOps =
            Stack.Rabin.rabinBodyOps.take 11 ++ [.opcode "OP_VERIFY"] ++
            (Stack.Rabin.rabinBodyOps.drop 12).take 8 ++ [.opcode "OP_VERIFY"] ++
            Stack.Rabin.rabinBodyOps.drop 21 := rfl
        rw [hSplit1, Stack.Eval.runOps_append, Stack.Eval.runOps_append,
            Stack.Eval.runOps_append, Stack.Eval.runOps_append]
        rw [runOps_rabin_prefix11 msg sigB padB pkB stk rest hStk]
        dsimp only
        have hV1 : runOps [.opcode "OP_VERIFY"]
            { stk with stack := .vBool (decide (0 ≤ padI ∧ padI < Lower.rabinPaddingLimit))
                :: .vBigint padI :: .vBigint pkI :: .vBytes sigB :: .vBytes msg :: rest } =
            .ok { stk with stack := .vBigint padI :: .vBigint pkI :: .vBytes sigB :: .vBytes msg :: rest } := by
          simp [hPad, runOps, stepNonIf, Stack.Eval.runOpcode, StackState.pop?, Stack.Eval.asBool?]
        rw [hV1]; dsimp only
        rw [runOps_rabin_mid8 msg sigB padI pkI _ rest rfl]
        dsimp only
        have hV2 : runOps [.opcode "OP_VERIFY"]
            { stk with stack := .vBool (decide (sigI < pkI))
                :: .vBigint sigI :: .vBigint padI :: .vBigint pkI :: .vBytes msg :: rest } =
            .error .assertFailed := by
          simp [hSig, runOps, stepNonIf, Stack.Eval.runOpcode, StackState.pop?, Stack.Eval.asBool?]
        rw [hV2]
  · -- `¬(0 ≤ padI ∧ padI < 65536)`: both fail with `.assertFailed` at step 11
    right
    refine ⟨.assertFailed, .assertFailed, ?_, ?_⟩
    · rw [hAnfDef, if_pos (by simp [hPad])]
    · have hSplit1 : Stack.Rabin.rabinBodyOps =
          Stack.Rabin.rabinBodyOps.take 11 ++ [.opcode "OP_VERIFY"] ++ Stack.Rabin.rabinBodyOps.drop 12 := rfl
      rw [hSplit1, Stack.Eval.runOps_append, Stack.Eval.runOps_append]
      rw [runOps_rabin_prefix11 msg sigB padB pkB stk rest hStk]
      dsimp only
      have hV1 : runOps [.opcode "OP_VERIFY"]
          { stk with stack := .vBool (decide (0 ≤ padI ∧ padI < Lower.rabinPaddingLimit))
              :: .vBigint padI :: .vBigint pkI :: .vBytes sigB :: .vBytes msg :: rest } =
          .error .assertFailed := by
        simp [hPad, runOps, stepNonIf, Stack.Eval.runOpcode, StackState.pop?, Stack.Eval.asBool?]
      rw [hV1]

end CompSim
end RunarVerification.Stack
