import RunarVerification.Stack.CompSim.Core
import RunarVerification.Stack.CompSim.Step

/-!
# Compositional ANF → Stack Simulation — Pure Math & Byte Builtins

Wave 1b shard proving exact operational equivalence between `Lower.lowerValueP`
(compiled Bitcoin Script op sequences) and `ANF.Eval.callBuiltin?` for the
multi-op pure builtins beyond `Step.simpleBuiltinSig?`:

* `len` (`OP_SIZE; OP_NIP`)
* `safediv` (`OP_DUP; OP_0NOTEQUAL; OP_VERIFY; OP_DIV`)
* `safemod` (`OP_DUP; OP_0NOTEQUAL; OP_VERIFY; OP_MOD`)
* `divmod` (`OP_2DUP; OP_DIV; OP_ROT; OP_ROT; OP_MOD; OP_DROP`)
* `percentOf` (`OP_MUL; push 10000; OP_DIV`)
* `mulDiv` (interleaved: `OP_MUL`, then load 3rd arg, then `OP_DIV`)
* `clamp` (interleaved: `OP_MAX`, then load 3rd arg, then `OP_MIN`)
* `sign` (`OP_DUP; OP_IF [OP_DUP, OP_ABS, SWAP, OP_DIV]`)

Zero `sorry`, zero `native_decide`, zero new axioms.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps stepNonIf)
open RunarVerification.Stack.Lower (StackMap)

/-! ## Fast Single-Step Unfolding Lemmas for `Lower.lowerValueP` -/

theorem lowerValueP_call_len (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn arg : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "len" [arg]) rawSlots insideBranch arrayElems =
    (let (argOps, sm1) := Lower.lowerArgsLive idx lastUses outerProtected [arg] sm [arg]
     (argOps ++ [.opcode "OP_SIZE", .opcode "OP_NIP"], (sm1.popN 1).push bn, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [
    show "len".startsWith "extract" = false by decide +kernel,
    String.reduceEq, decide_false, Bool.false_or, Bool.false_eq_true, ↓reduceIte]
  rfl

theorem lowerValueP_call_safediv (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn a b : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "safediv" [a, b]) rawSlots insideBranch arrayElems =
    (let (loadA, sm1) := Lower.loadRefOperand sm a [a, b] idx lastUses outerProtected
     let (loadB, sm2) := Lower.loadRefOperand sm1 b [a, b] idx lastUses outerProtected
     (loadA ++ loadB ++ [.opcode "OP_DUP", .opcode "OP_0NOTEQUAL", .opcode "OP_VERIFY", .opcode "OP_DIV"],
      (sm2.popN 2).push bn, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [
    show "safediv".startsWith "extract" = false by decide +kernel,
    String.reduceEq, decide_false, decide_true, Bool.true_or,
    Bool.false_eq_true, ↓reduceIte]

theorem lowerValueP_call_safemod (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn a b : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "safemod" [a, b]) rawSlots insideBranch arrayElems =
    (let (loadA, sm1) := Lower.loadRefOperand sm a [a, b] idx lastUses outerProtected
     let (loadB, sm2) := Lower.loadRefOperand sm1 b [a, b] idx lastUses outerProtected
     (loadA ++ loadB ++ [.opcode "OP_DUP", .opcode "OP_0NOTEQUAL", .opcode "OP_VERIFY", .opcode "OP_MOD"],
      (sm2.popN 2).push bn, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [
    show "safemod".startsWith "extract" = false by decide +kernel,
    String.reduceEq, decide_false, decide_true, Bool.or_true,
    Bool.false_eq_true, ↓reduceIte]

theorem lowerValueP_call_divmod (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn a b : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "divmod" [a, b]) rawSlots insideBranch arrayElems =
    (let (loadA, sm1) := Lower.loadRefOperand sm a [a, b] idx lastUses outerProtected
     let (loadB, sm2) := Lower.loadRefOperand sm1 b [a, b] idx lastUses outerProtected
     (loadA ++ loadB ++
        [.opcode "OP_2DUP", .opcode "OP_DIV", .opcode "OP_ROT", .opcode "OP_ROT", .opcode "OP_MOD", .drop],
      (sm2.popN 2).push bn, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [
    show "divmod".startsWith "extract" = false by decide +kernel,
    String.reduceEq, decide_false, Bool.false_or, Bool.false_eq_true, ↓reduceIte]

theorem lowerValueP_call_percentOf (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn amount bps : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "percentOf" [amount, bps]) rawSlots insideBranch arrayElems =
    (let (loadA, sm1) := Lower.loadRefOperand sm amount [amount, bps] idx lastUses outerProtected
     let (loadB, sm2) := Lower.loadRefOperand sm1 bps [amount, bps] idx lastUses outerProtected
     (loadA ++ loadB ++ [.opcode "OP_MUL", .push (.bigint 10000), .opcode "OP_DIV"],
      (sm2.popN 2).push bn, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [
    show "percentOf".startsWith "extract" = false by decide +kernel,
    String.reduceEq, Bool.false_eq_true, ↓reduceIte]

theorem lowerValueP_call_mulDiv (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn a b c : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "mulDiv" [a, b, c]) rawSlots insideBranch arrayElems =
    (let (loadA, sm1) := Lower.loadRefOperand sm a [a, b, c] idx lastUses outerProtected
     let (loadB, sm2) := Lower.loadRefOperand sm1 b [a, b, c] idx lastUses outerProtected
     let smPostMul : StackMap := (sm2.popN 2).push "_mulDiv_intermediate"
     let (loadC, sm3) := Lower.loadRefOperand smPostMul c [a, b, c] idx lastUses outerProtected
     (loadA ++ loadB ++ [.opcode "OP_MUL"] ++ loadC ++ [.opcode "OP_DIV"],
      (sm3.popN 2).push bn, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [
    show "mulDiv".startsWith "extract" = false by decide +kernel,
    String.reduceEq, Bool.false_eq_true, ↓reduceIte]

theorem lowerValueP_call_clamp (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn val lo hi : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "clamp" [val, lo, hi]) rawSlots insideBranch arrayElems =
    (let (loadV, sm1) := Lower.loadRefOperand sm val [val, lo, hi] idx lastUses outerProtected
     let (loadL, sm2) := Lower.loadRefOperand sm1 lo [val, lo, hi] idx lastUses outerProtected
     let smPostMax : StackMap := (sm2.popN 2).push "_clamp_intermediate"
     let (loadH, sm3) := Lower.loadRefOperand smPostMax hi [val, lo, hi] idx lastUses outerProtected
     (loadV ++ loadL ++ [.opcode "OP_MAX"] ++ loadH ++ [.opcode "OP_MIN"],
      (sm3.popN 2).push bn, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [
    show "clamp".startsWith "extract" = false by decide +kernel,
    String.reduceEq, decide_false, Bool.false_or, Bool.false_eq_true, ↓reduceIte]

theorem lowerValueP_call_sign (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn x : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "sign" [x]) rawSlots insideBranch arrayElems =
    (let (loadX, sm1) := Lower.loadRefLive sm x idx lastUses outerProtected
     let body : List StackOp :=
       [.opcode "OP_DUP",
        .ifOp [.opcode "OP_DUP", .opcode "OP_ABS", .swap, .opcode "OP_DIV"] none]
     (loadX ++ body, (sm1.popN 1).push bn, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [
    show "sign".startsWith "extract" = false by decide +kernel,
    String.reduceEq, decide_false, Bool.false_or, Bool.false_eq_true, ↓reduceIte]

theorem lowerValueP_call_split (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn data idxRef : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "split" [data, idxRef]) rawSlots insideBranch arrayElems =
    (let (argOps, sm1) := Lower.lowerArgsLive idx lastUses outerProtected [data, idxRef] sm [data, idxRef]
     (argOps ++ [.opcode "OP_SPLIT", .nip], (sm1.popN 2).push bn, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [
    show "split".startsWith "extract" = false by decide +kernel,
    String.reduceEq, Bool.false_eq_true, ↓reduceIte]

theorem lowerValueP_call_arrayAccess (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn data idxRef : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "__array_access" [data, idxRef]) rawSlots insideBranch arrayElems =
    (let (argOps, sm1) := Lower.lowerArgsLive idx lastUses outerProtected [data, idxRef] sm [data, idxRef]
     (argOps ++ [.opcode "OP_SPLIT", .nip, .push (.bigint 1), .opcode "OP_SPLIT", .drop,
                 .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"],
      (sm1.popN 2).push bn, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [
    show "__array_access".startsWith "extract" = false by decide +kernel,
    String.reduceEq, decide_false, Bool.false_or, Bool.false_eq_true, ↓reduceIte]

theorem lowerValueP_call_substr (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn data startRef lenRef : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "substr" [data, startRef, lenRef]) rawSlots insideBranch arrayElems =
    (let (loadData, sm1) := Lower.loadRefOperand sm data [data, startRef, lenRef] idx lastUses outerProtected
     let (loadStart, sm2) := Lower.loadRefOperand sm1 startRef [data, startRef, lenRef] idx lastUses outerProtected
     let smAfterFirst : StackMap := (sm2.popN 2).push "_substr_right"
     let (loadLen, sm3) := Lower.loadRefOperand smAfterFirst lenRef [data, startRef, lenRef] idx lastUses outerProtected
     (loadData ++ loadStart ++ [.opcode "OP_SPLIT", .nip] ++ loadLen ++ [.opcode "OP_SPLIT", .drop],
      (sm3.popN 2).push bn, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [
    show "substr".startsWith "extract" = false by decide +kernel,
    String.reduceEq, Bool.false_eq_true, ↓reduceIte]

/-- Single iteration op list of `reverseBytes` (matching `Stack/Lower.lean:4527-4538`). -/
def reverseBytesIterOps : List StackOp :=
  [ .dup
  , .opcode "OP_SIZE"
  , .nip
  , .ifOp
      [ .push (.bigint 1)
      , .opcode "OP_SPLIT"
      , .swap
      , .rot
      , .opcode "OP_CAT"
      , .swap ]
      none ]

/-- Full 520-iteration body of `reverseBytes` (matching `Stack/Lower.lean:4539-4542`). -/
def reverseBytesBodyOps : List StackOp :=
  [.push (.bytes ByteArray.empty), .swap]
    ++ (List.range 520).flatMap (fun _ => reverseBytesIterOps)
    ++ [.push (.bytes ByteArray.empty), .opcode "OP_EQUALVERIFY"]

theorem lowerValueP_call_reverseBytes (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn arg : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "reverseBytes" [arg]) rawSlots insideBranch arrayElems =
    (let (load, sm1) := Lower.loadRefLive sm arg idx lastUses outerProtected
     (load ++ reverseBytesBodyOps, (sm1.popN 1).push bn, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [
    show "reverseBytes".startsWith "extract" = false by decide +kernel,
    String.reduceEq, Bool.false_eq_true, ↓reduceIte]
  rfl

/-! ## Step Execution Lemmas (`runOps` ↔ `ANF.Eval.callBuiltin?`) -/

private theorem runOps_nonIf_step (op : StackOp) (rest : List StackOp) (s s1 : StackState)
    (hNotIf : ∀ t e, op ≠ .ifOp t e)
    (hStep : stepNonIf op s = .ok s1) :
    runOps (op :: rest) s = runOps rest s1 := by
  rw [Stack.Eval.runOps_cons_nonIf_eq op rest s hNotIf, hStep]

theorem runOps_len_body (bs : ByteArray) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBytes bs :: rest) :
    ANF.Eval.callBuiltin? "len" [.vBytes bs] = .ok (some (.vBigint bs.size)) ∧
    runOps [.opcode "OP_SIZE", .opcode "OP_NIP"] stk = .ok { stk with stack := .vBigint bs.size :: rest } := by
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  refine ⟨rfl, ?_⟩
  rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
  rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
  exact Stack.Eval.runOps_nil _

theorem runOps_safediv_body (a b : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint b :: .vBigint a :: rest) :
    let ops : List StackOp := [.opcode "OP_DUP", .opcode "OP_0NOTEQUAL", .opcode "OP_VERIFY", .opcode "OP_DIV"]
    (∃ v, ANF.Eval.callBuiltin? "safediv" [.vBigint a, .vBigint b] = .ok (some v) ∧
          runOps ops stk = .ok { stk with stack := v :: rest } ∧
          valMatchesType v .tInt) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "safediv" [.vBigint a, .vBigint b] = .error e1 ∧
              runOps ops stk = .error e2) := by
  intro ops
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  by_cases hb : b = 0
  · subst hb
    right
    refine ⟨.divByZero, .assertFailed, rfl, ?_⟩
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
    rfl
  · have hbeq : (b == 0) = false := beq_false_of_ne hb
    have hne : decide (b ≠ 0) = true := decide_eq_true hb
    left
    refine ⟨.vBigint (Int.tdiv a b), ?_, ?_, trivial⟩
    · change (if (b == 0) = true then Except.error EvalError.divByZero else Except.ok (some (Value.vBigint (Int.tdiv a b)))) = _
      simp [hbeq]
    · rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
      dsimp only [StackState.push]
      have h0ne : stepNonIf (.opcode "OP_0NOTEQUAL")
          { stack := .vBigint b :: .vBigint b :: .vBigint a :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } =
          .ok { stack := .vBool true :: .vBigint b :: .vBigint a :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } := by
        change Except.ok ({ stack := .vBool (decide (b ≠ 0)) :: .vBigint b :: .vBigint a :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } : StackState) = _
        rw [hne]
      rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) h0ne]
      rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
      have hDiv : stepNonIf (.opcode "OP_DIV")
          { stack := .vBigint b :: .vBigint a :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } =
          .ok { stack := .vBigint (Int.tdiv a b) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } := by
        change (if (b == 0) = true then Except.error EvalError.divByZero else Except.ok ({ stack := .vBigint (Int.tdiv a b) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } : StackState)) = _
        simp [hbeq]
      rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) hDiv]
      exact Stack.Eval.runOps_nil _

theorem runOps_safemod_body (a b : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint b :: .vBigint a :: rest) :
    let ops : List StackOp := [.opcode "OP_DUP", .opcode "OP_0NOTEQUAL", .opcode "OP_VERIFY", .opcode "OP_MOD"]
    (∃ v, ANF.Eval.callBuiltin? "safemod" [.vBigint a, .vBigint b] = .ok (some v) ∧
          runOps ops stk = .ok { stk with stack := v :: rest } ∧
          valMatchesType v .tInt) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "safemod" [.vBigint a, .vBigint b] = .error e1 ∧
              runOps ops stk = .error e2) := by
  intro ops
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  by_cases hb : b = 0
  · subst hb
    right
    refine ⟨.divByZero, .assertFailed, rfl, ?_⟩
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
    rfl
  · have hbeq : (b == 0) = false := beq_false_of_ne hb
    have hne : decide (b ≠ 0) = true := decide_eq_true hb
    left
    refine ⟨.vBigint (Int.tmod a b), ?_, ?_, trivial⟩
    · change (if (b == 0) = true then Except.error EvalError.divByZero else Except.ok (some (Value.vBigint (Int.tmod a b)))) = _
      simp [hbeq]
    · rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
      dsimp only [StackState.push]
      have h0ne : stepNonIf (.opcode "OP_0NOTEQUAL")
          { stack := .vBigint b :: .vBigint b :: .vBigint a :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } =
          .ok { stack := .vBool true :: .vBigint b :: .vBigint a :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } := by
        change Except.ok ({ stack := .vBool (decide (b ≠ 0)) :: .vBigint b :: .vBigint a :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } : StackState) = _
        rw [hne]
      rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) h0ne]
      rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
      have hMod : stepNonIf (.opcode "OP_MOD")
          { stack := .vBigint b :: .vBigint a :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } =
          .ok { stack := .vBigint (Int.tmod a b) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } := by
        change (if (b == 0) = true then Except.error EvalError.divByZero else Except.ok ({ stack := .vBigint (Int.tmod a b) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } : StackState)) = _
        simp [hbeq]
      rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) hMod]
      exact Stack.Eval.runOps_nil _

theorem runOps_divmod_body (a b : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint b :: .vBigint a :: rest) :
    let ops : List StackOp := [.opcode "OP_2DUP", .opcode "OP_DIV", .opcode "OP_ROT", .opcode "OP_ROT", .opcode "OP_MOD", .drop]
    (∃ v, ANF.Eval.callBuiltin? "divmod" [.vBigint a, .vBigint b] = .ok (some v) ∧
          runOps ops stk = .ok { stk with stack := v :: rest } ∧
          valMatchesType v .tInt) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "divmod" [.vBigint a, .vBigint b] = .error e1 ∧
              runOps ops stk = .error e2) := by
  intro ops
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  by_cases hb : b = 0
  · subst hb
    right
    refine ⟨.divByZero, .divByZero, rfl, ?_⟩
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
    rfl
  · have hbeq : (b == 0) = false := beq_false_of_ne hb
    left
    refine ⟨.vBigint (Int.tdiv a b), ?_, ?_, trivial⟩
    · change (if (b == 0) = true then Except.error EvalError.divByZero else Except.ok (some (Value.vBigint (Int.tdiv a b)))) = _
      simp [hbeq]
    · rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
      have hDiv : stepNonIf (.opcode "OP_DIV")
          { stack := .vBigint b :: .vBigint a :: .vBigint b :: .vBigint a :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } =
          .ok { stack := .vBigint (Int.tdiv a b) :: .vBigint b :: .vBigint a :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } := by
        change (if (b == 0) = true then Except.error EvalError.divByZero else Except.ok ({ stack := .vBigint (Int.tdiv a b) :: .vBigint b :: .vBigint a :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } : StackState)) = _
        simp [hbeq]
      rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) hDiv]
      rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
      rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
      have hMod : stepNonIf (.opcode "OP_MOD")
          { stack := .vBigint b :: .vBigint a :: .vBigint (Int.tdiv a b) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } =
          .ok { stack := .vBigint (Int.tmod a b) :: .vBigint (Int.tdiv a b) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } := by
        change (if (b == 0) = true then Except.error EvalError.divByZero else Except.ok ({ stack := .vBigint (Int.tmod a b) :: .vBigint (Int.tdiv a b) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } : StackState)) = _
        simp [hbeq]
      rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) hMod]
      rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
      exact Stack.Eval.runOps_nil _

theorem runOps_percentOf_body (amount bps : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint bps :: .vBigint amount :: rest) :
    ANF.Eval.callBuiltin? "percentOf" [.vBigint amount, .vBigint bps] = .ok (some (.vBigint (Int.tdiv (amount * bps) 10000))) ∧
    runOps [.opcode "OP_MUL", .push (.bigint 10000), .opcode "OP_DIV"] stk =
      .ok { stk with stack := .vBigint (Int.tdiv (amount * bps) 10000) :: rest } := by
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  refine ⟨rfl, ?_⟩
  rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
  rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
  rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
  exact Stack.Eval.runOps_nil _

theorem runOps_mul_step (a b : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint b :: .vBigint a :: rest) :
    runOps [.opcode "OP_MUL"] stk = .ok { stk with stack := .vBigint (a * b) :: rest } := by
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
  exact Stack.Eval.runOps_nil _

theorem runOps_div_step (a b : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint b :: .vBigint a :: rest) :
    (b ≠ 0 → runOps [.opcode "OP_DIV"] stk = .ok { stk with stack := .vBigint (Int.tdiv a b) :: rest }) ∧
    (b = 0 → runOps [.opcode "OP_DIV"] stk = .error .divByZero) := by
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  constructor
  · intro hb
    have hbeq : (b == 0) = false := beq_false_of_ne hb
    have hDiv : stepNonIf (.opcode "OP_DIV")
        { stack := .vBigint b :: .vBigint a :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } =
        .ok { stack := .vBigint (Int.tdiv a b) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } := by
      change (if (b == 0) = true then Except.error EvalError.divByZero else Except.ok ({ stack := .vBigint (Int.tdiv a b) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } : StackState)) = _
      simp [hbeq]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) hDiv]
    exact Stack.Eval.runOps_nil _
  · intro hb; subst hb
    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
    rfl

theorem runOps_max_step (a b : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint b :: .vBigint a :: rest) :
    runOps [.opcode "OP_MAX"] stk = .ok { stk with stack := .vBigint (max a b) :: rest } := by
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
  exact Stack.Eval.runOps_nil _

theorem runOps_min_step (a b : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint b :: .vBigint a :: rest) :
    runOps [.opcode "OP_MIN"] stk = .ok { stk with stack := .vBigint (min a b) :: rest } := by
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
  exact Stack.Eval.runOps_nil _

private theorem natAbs_tdiv_self (i : Int) (hi : i ≠ 0) :
    Int.tdiv (i.natAbs : Int) i = if i > 0 then 1 else -1 := by
  by_cases hPos : i > 0
  · simp only [hPos, ↓reduceIte]
    have hAbs : (i.natAbs : Int) = i := by omega
    rw [hAbs, Int.tdiv_eq_ediv_of_nonneg (by omega)]
    exact Int.ediv_self hi
  · simp only [hPos, ↓reduceIte]
    have hNeg : i < 0 := by omega
    have hAbs : (i.natAbs : Int) = -i := by omega
    have hEq : i = -(-i) := by omega
    rw [hAbs]
    conv => lhs; rhs; rw [hEq]
    rw [Int.tdiv_neg, Int.tdiv_eq_ediv_of_nonneg (by omega), Int.ediv_self (by omega)]

theorem runOps_sign_body (i : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint i :: rest) :
    let sgn : Int := if i = 0 then 0 else if i > 0 then 1 else -1
    let ops : List StackOp :=
      [.opcode "OP_DUP", .ifOp [.opcode "OP_DUP", .opcode "OP_ABS", .swap, .opcode "OP_DIV"] none]
    ANF.Eval.callBuiltin? "sign" [.vBigint i] = .ok (some (.vBigint sgn)) ∧
    runOps ops stk = .ok { stk with stack := .vBigint sgn :: rest } := by
  intro sgn ops
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  refine ⟨rfl, ?_⟩
  rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
  rw [runOps]
  simp only [StackState.push, StackState.pop?, Stack.Eval.asBool?]
  by_cases hi : i = 0
  · subst hi
    simp only [ne_eq, not_true_eq_false, decide_false, sgn, ↓reduceIte]
    exact Stack.Eval.runOps_nil _
  · have hne : decide (i ≠ 0) = true := decide_eq_true hi
    have hbeq : (i == 0) = false := beq_false_of_ne hi
    simp only [hne, sgn, hi, ↓reduceIte]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    dsimp only [StackState.push]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    dsimp only [StackState.push]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    have hDiv : stepNonIf (.opcode "OP_DIV")
        { stack := .vBigint i :: .vBigint i.natAbs :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } =
        .ok { stack := .vBigint (Int.tdiv (i.natAbs : Int) i) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } := by
      change (if (i == 0) = true then Except.error EvalError.divByZero else Except.ok ({ stack := .vBigint (Int.tdiv (i.natAbs : Int) i) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } : StackState)) = _
      simp [hbeq]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) hDiv]
    rw [Stack.Eval.runOps_nil]
    dsimp only
    rw [Stack.Eval.runOps_nil, natAbs_tdiv_self i hi]

/-! ## `split`, `substr`, and `reverseBytes` Step Execution Lemmas -/

private theorem byteArray_ext_toList {a b : ByteArray} (h : a.toList = b.toList) : a = b := by
  apply ByteArray.ext
  apply Array.ext'
  rw [← RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList a,
      ← RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList b]
  exact h

private theorem byteArray_toList_length (bs : ByteArray) : bs.toList.length = bs.size :=
  RunarVerification.Crypto.WotsPlusSpec.toList_length bs

private theorem byteArray_toList_append (a b : ByteArray) :
    (a ++ b).toList = a.toList ++ b.toList :=
  RunarVerification.Crypto.WotsPlusSpec.toList_append a b

private theorem byteArray_toList_extract (bs : ByteArray) (s e : Nat) :
    (bs.extract s e).toList = (bs.toList.drop s).take (e - s) := by
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList,
      RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  have hdata : (bs.extract s e).data = bs.data.extract s (s + (e - s)) := by
    unfold ByteArray.extract ByteArray.copySlice
    change #[].extract 0 0 ++ bs.data.extract s (s + (e - s)) ++ #[].extract _ = _
    simp
  rw [hdata, Array.toList_extract]
  unfold List.extract
  rw [Nat.add_sub_cancel_left]

theorem byteArray_extract_extract_zero (bs : ByteArray) (s l : Nat) (h : s + l ≤ bs.size) :
    (bs.extract s bs.size).extract 0 l = bs.extract s (s + l) := by
  apply byteArray_ext_toList
  rw [byteArray_toList_extract, byteArray_toList_extract, byteArray_toList_extract]
  simp only [List.drop_zero, Nat.sub_zero, List.take_take]
  have hMin : min l (bs.size - s) = l := by omega
  have hSub : s + l - s = l := by omega
  rw [hMin, hSub]

theorem runOps_split_nip_step (bs : ByteArray) (idx : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint idx :: .vBytes bs :: rest) :
    (0 ≤ idx ∧ idx.toNat ≤ bs.size →
      runOps [.opcode "OP_SPLIT", .nip] stk = .ok { stk with stack := .vBytes (bs.extract idx.toNat bs.size) :: rest }) ∧
    (¬(0 ≤ idx ∧ idx.toNat ≤ bs.size) →
      ∃ e, runOps [.opcode "OP_SPLIT", .nip] stk = .error e) := by
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  constructor
  · intro ⟨hGe, hLe⟩
    have hNeg : ¬(idx < 0) := by omega
    have hGt : ¬(idx.toNat > bs.size) := by omega
    have hSp : stepNonIf (.opcode "OP_SPLIT")
        { stack := .vBigint idx :: .vBytes bs :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } =
        .ok { stack := .vBytes (bs.extract idx.toNat bs.size) :: .vBytes (bs.extract 0 idx.toNat) :: rest,
              altstack := alt, outputs := out, props := pr, preimage := pre } := by
      simp [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
            Stack.Eval.asBytesNum?, Stack.Eval.asBytes?, Stack.Eval.asNonNegativeNatNum?,
            Stack.Eval.asNum?, Stack.Eval.asInt?, hNeg, hGt, StackState.push]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) hSp]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    exact Stack.Eval.runOps_nil _
  · intro hNot
    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
    by_cases hNeg : idx < 0
    · refine ⟨.typeError "OP_SPLIT expects bytes and non-negative index", ?_⟩
      simp [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
            Stack.Eval.asBytesNum?, Stack.Eval.asBytes?, Stack.Eval.asNonNegativeNatNum?,
            Stack.Eval.asNum?, Stack.Eval.asInt?, hNeg]
    · have hGt : idx.toNat > bs.size := by omega
      refine ⟨.unsupported "OP_SPLIT: index past end", ?_⟩
      simp [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
            Stack.Eval.asBytesNum?, Stack.Eval.asBytes?, Stack.Eval.asNonNegativeNatNum?,
            Stack.Eval.asNum?, Stack.Eval.asInt?, hNeg, hGt]

theorem runOps_split_drop_step (bs : ByteArray) (len : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint len :: .vBytes bs :: rest) :
    (0 ≤ len ∧ len.toNat ≤ bs.size →
      runOps [.opcode "OP_SPLIT", .drop] stk = .ok { stk with stack := .vBytes (bs.extract 0 len.toNat) :: rest }) ∧
    (¬(0 ≤ len ∧ len.toNat ≤ bs.size) →
      ∃ e, runOps [.opcode "OP_SPLIT", .drop] stk = .error e) := by
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  constructor
  · intro ⟨hGe, hLe⟩
    have hNeg : ¬(len < 0) := by omega
    have hGt : ¬(len.toNat > bs.size) := by omega
    have hSp : stepNonIf (.opcode "OP_SPLIT")
        { stack := .vBigint len :: .vBytes bs :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } =
        .ok { stack := .vBytes (bs.extract len.toNat bs.size) :: .vBytes (bs.extract 0 len.toNat) :: rest,
              altstack := alt, outputs := out, props := pr, preimage := pre } := by
      simp [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
            Stack.Eval.asBytesNum?, Stack.Eval.asBytes?, Stack.Eval.asNonNegativeNatNum?,
            Stack.Eval.asNum?, Stack.Eval.asInt?, hNeg, hGt, StackState.push]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) hSp]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    exact Stack.Eval.runOps_nil _
  · intro hNot
    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
    by_cases hNeg : len < 0
    · refine ⟨.typeError "OP_SPLIT expects bytes and non-negative index", ?_⟩
      simp [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
            Stack.Eval.asBytesNum?, Stack.Eval.asBytes?, Stack.Eval.asNonNegativeNatNum?,
            Stack.Eval.asNum?, Stack.Eval.asInt?, hNeg]
    · have hGt : len.toNat > bs.size := by omega
      refine ⟨.unsupported "OP_SPLIT: index past end", ?_⟩
      simp [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
            Stack.Eval.asBytesNum?, Stack.Eval.asBytes?, Stack.Eval.asNonNegativeNatNum?,
            Stack.Eval.asNum?, Stack.Eval.asInt?, hNeg, hGt]

theorem callBuiltin_split_eq (bs : ByteArray) (idx : Int) :
    ANF.Eval.callBuiltin? "split" [.vBytes bs, .vBigint idx] =
      if idx < 0 then .error (.typeError "split expects non-negative index")
      else if idx.toNat > bs.size then .error (.typeError "split index past end")
      else .ok (some (.vBytes (bs.extract idx.toNat bs.size))) := by
  have hEq : ANF.Eval.callBuiltin? "split" [.vBytes bs, .vBigint idx] =
      ((if idx < 0 then .error (.typeError "split expects non-negative index") else .ok idx.toNat) >>=
        fun index' =>
          if index' > bs.size then .error (.typeError "split index past end")
          else .ok (some (.vBytes (bs.extract index' bs.size)))) := rfl
  rw [hEq]
  by_cases hNeg : idx < 0
  · simp [hNeg, Bind.bind, Except.bind]
  · by_cases hGt : idx.toNat > bs.size <;> simp [hNeg, hGt, Bind.bind, Except.bind]

theorem callBuiltin_substr_eq (bs : ByteArray) (start len : Int) :
    ANF.Eval.callBuiltin? "substr" [.vBytes bs, .vBigint start, .vBigint len] =
      if start < 0 then .error (.typeError "substr expects non-negative start")
      else if len < 0 then .error (.typeError "substr expects non-negative length")
      else if start.toNat + len.toNat > bs.size then .error (.typeError "substr out of bounds")
      else .ok (some (.vBytes (bs.extract start.toNat (start.toNat + len.toNat)))) := by
  have hEq : ANF.Eval.callBuiltin? "substr" [.vBytes bs, .vBigint start, .vBigint len] =
      ((if start < 0 then .error (.typeError "substr expects non-negative start") else .ok start.toNat) >>=
        fun start' =>
          (if len < 0 then .error (.typeError "substr expects non-negative length") else .ok len.toNat) >>=
            fun len' =>
              if start' + len' > bs.size then .error (.typeError "substr out of bounds")
              else .ok (some (.vBytes (bs.extract start' (start' + len'))))) := rfl
  rw [hEq]
  by_cases hs : start < 0
  · simp [hs, Bind.bind, Except.bind]
  · by_cases hl : len < 0
    · simp [hs, hl, Bind.bind, Except.bind]
    · by_cases hb : start.toNat + len.toNat > bs.size <;> simp [hs, hl, hb, Bind.bind, Except.bind]

theorem runOps_split_body (bs : ByteArray) (idx : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint idx :: .vBytes bs :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "split" [.vBytes bs, .vBigint idx] = .ok (some v) ∧
          runOps [.opcode "OP_SPLIT", .nip] stk = .ok { stk with stack := v :: rest } ∧
          valMatchesType v .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "split" [.vBytes bs, .vBigint idx] = .error e1 ∧
              runOps [.opcode "OP_SPLIT", .nip] stk = .error e2) := by
  rw [callBuiltin_split_eq]
  by_cases hOK : 0 ≤ idx ∧ idx.toNat ≤ bs.size
  · left
    have hNeg : ¬(idx < 0) := by omega
    have hGt : ¬(idx.toNat > bs.size) := by omega
    simp only [hNeg, hGt, ↓reduceIte]
    exact ⟨.vBytes (bs.extract idx.toNat bs.size), rfl, (runOps_split_nip_step bs idx stk rest hStk).1 hOK, trivial⟩
  · right
    obtain ⟨e2, hE2⟩ := (runOps_split_nip_step bs idx stk rest hStk).2 hOK
    by_cases hNeg : idx < 0
    · simp only [hNeg, ↓reduceIte]; exact ⟨_, e2, rfl, hE2⟩
    · have hGt : idx.toNat > bs.size := by omega
      simp only [hNeg, hGt, ↓reduceIte]; exact ⟨_, e2, rfl, hE2⟩

/-! ## Wave 81 (F-0166): Unsigned Single-Byte Indexing (`__array_access`) -/

private theorem decodeMinimalLE_singleByte_zero (b : UInt8) :
    RunarVerification.Stack.decodeMinimalLE (ByteArray.mk #[b] ++ ByteArray.mk #[0x00]) =
      Int.ofNat b.toNat := by
  have hCat : (ByteArray.mk #[b] ++ ByteArray.mk #[0x00]).toList = [b, 0x00] := by
    rw [byteArray_toList_append]
    simp [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  unfold RunarVerification.Stack.decodeMinimalLE
  rw [hCat]
  simp [RunarVerification.Stack.decodeMagnitudeLE]

private theorem byteArray_extract_single (bs : ByteArray) (i : Nat) (hLt : i < bs.size) :
    bs.extract i (i + 1) = ByteArray.mk #[bs.data[i]'hLt] := by
  apply byteArray_ext_toList
  rw [byteArray_toList_extract]
  have hLen : i < bs.toList.length := by rw [byteArray_toList_length]; exact hLt
  have hDrop : (bs.toList.drop i).take 1 = [bs.toList[i]'hLen] := by
    rw [List.drop_eq_getElem_cons hLen]; rfl
  have hSub : i + 1 - i = 1 := by omega
  rw [hSub, hDrop]
  simp [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  rfl

theorem callBuiltin_arrayAccess_eq (bs : ByteArray) (idx : Int) :
    ANF.Eval.callBuiltin? "__array_access" [.vBytes bs, .vBigint idx] =
      if idx < 0 then .error (.typeError "__array_access expects non-negative index")
      else if hLt : idx.toNat < bs.size then
        .ok (some (.vBigint (Int.ofNat (bs.data[idx.toNat]'hLt).toNat)))
      else .error (.typeError "__array_access index out of bounds") := by
  have hEq : ANF.Eval.callBuiltin? "__array_access" [.vBytes bs, .vBigint idx] =
      ((if idx < 0 then .error (.typeError "__array_access expects non-negative index") else .ok idx.toNat) >>=
        fun idx' =>
          if hLt : idx' < bs.size then
            .ok (some (.vBigint (Int.ofNat (bs.data[idx']'hLt).toNat)))
          else .error (.typeError "__array_access index out of bounds")) := rfl
  rw [hEq]
  by_cases hNeg : idx < 0
  · simp [hNeg, Bind.bind, Except.bind]
  · by_cases hLt : idx.toNat < bs.size <;> simp [hNeg, hLt, Bind.bind, Except.bind]

/-- Exact BSV Stack VM simulation for F-0166 unsigned byte indexing (`__array_access`):
for every byte string `bs` and index `idx`, `OP_SPLIT OP_NIP <1> OP_SPLIT OP_DROP <00>
OP_CAT OP_BIN2NUM` accepts iff `0 ≤ idx ∧ idx.toNat < bs.size` and pushes the unsigned
integer `0..255` (e.g. `0x80 ↦ 128`, `0xff ↦ 255`). -/
theorem runOps_arrayAccess_body (bs : ByteArray) (idx : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint idx :: .vBytes bs :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "__array_access" [.vBytes bs, .vBigint idx] = .ok (some v) ∧
          runOps [.opcode "OP_SPLIT", .nip, .push (.bigint 1), .opcode "OP_SPLIT", .drop,
                  .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"] stk =
            .ok { stk with stack := v :: rest } ∧
          valMatchesType v .tInt) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "__array_access" [.vBytes bs, .vBigint idx] = .error e1 ∧
              runOps [.opcode "OP_SPLIT", .nip, .push (.bigint 1), .opcode "OP_SPLIT", .drop,
                      .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"] stk =
                .error e2) := by
  have hSplitOps :
      ([.opcode "OP_SPLIT", .nip, .push (.bigint 1), .opcode "OP_SPLIT", .drop,
        .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"] : List StackOp) =
      [.opcode "OP_SPLIT", .nip] ++
      ([.push (.bigint 1)] ++ [.opcode "OP_SPLIT", .drop]) ++
      [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"] := rfl
  rw [callBuiltin_arrayAccess_eq, hSplitOps, Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  by_cases hOK : 0 ≤ idx ∧ idx.toNat < bs.size
  · left
    have hNeg : ¬(idx < 0) := by omega
    have hLe : idx.toNat ≤ bs.size := by omega
    have hLt : idx.toNat < bs.size := hOK.2
    simp only [hNeg, hLt, ↓reduceIte]
    have hStep1 := (runOps_split_nip_step bs idx stk rest hStk).1 ⟨hOK.1, hLe⟩
    rw [hStep1]; dsimp only [Bind.bind, Except.bind]
    rw [Stack.Eval.runOps_append]
    have hPush1 : runOps [.push (.bigint 1)] { stk with stack := .vBytes (bs.extract idx.toNat bs.size) :: rest } =
        .ok { stk with stack := .vBigint 1 :: .vBytes (bs.extract idx.toNat bs.size) :: rest } := by
      simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, StackState.push]
    rw [hPush1]; dsimp only [Bind.bind, Except.bind]
    have hRemSz : 1 ≤ (bs.extract idx.toNat bs.size).size := by
      have hSz : (bs.extract idx.toNat bs.size).size = bs.size - idx.toNat := by
        rw [← byteArray_toList_length, byteArray_toList_extract]
        simp [byteArray_toList_length]
      omega
    have hStep2 := (runOps_split_drop_step (bs.extract idx.toNat bs.size) 1
      { stk with stack := .vBigint 1 :: .vBytes (bs.extract idx.toNat bs.size) :: rest } rest rfl).1
      ⟨by omega, by simpa using hRemSz⟩
    rw [hStep2]; dsimp only [Bind.bind, Except.bind]
    have hEx : (bs.extract idx.toNat bs.size).extract 0 1 = ByteArray.mk #[bs.data[idx.toNat]'hLt] := by
      rw [byteArray_extract_extract_zero bs idx.toNat 1 (by omega)]
      exact byteArray_extract_single bs idx.toNat hLt
    have hBin : runOps [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"]
        { stk with stack := .vBytes ((bs.extract idx.toNat bs.size).extract 0 (1 : Int).toNat) :: rest } =
        .ok { stk with stack := .vBigint (Int.ofNat (bs.data[idx.toNat]'hLt).toNat) :: rest } := by
      have h1 : (1 : Int).toNat = 1 := rfl
      rw [h1, hEx]
      simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN,
        Stack.Eval.liftBytesBin, StackState.push, StackState.pop?,
        Stack.Eval.asBytesNum?, Stack.Eval.asBytes?, decodeMinimalLE_singleByte_zero]
    exact ⟨.vBigint (Int.ofNat (bs.data[idx.toNat]'hLt).toNat), rfl, hBin, trivial⟩
  · right
    by_cases hNeg : idx < 0
    · simp only [hNeg, ↓reduceIte]
      obtain ⟨e2, hE2⟩ := (runOps_split_nip_step bs idx stk rest hStk).2 (by omega)
      rw [hE2]; exact ⟨_, e2, rfl, rfl⟩
    · have hGe : ¬(idx.toNat < bs.size) := by omega
      simp only [hNeg, hGe, ↓reduceIte]
      by_cases hGt : idx.toNat > bs.size
      · obtain ⟨e2, hE2⟩ := (runOps_split_nip_step bs idx stk rest hStk).2 (by omega)
        rw [hE2]; exact ⟨_, e2, rfl, rfl⟩
      · have hEqSz : idx.toNat = bs.size := by omega
        have hStep1 := (runOps_split_nip_step bs idx stk rest hStk).1 ⟨by omega, by omega⟩
        rw [hStep1]; dsimp only [Bind.bind, Except.bind]
        rw [Stack.Eval.runOps_append]
        have hPush1 : runOps [.push (.bigint 1)] { stk with stack := .vBytes (bs.extract idx.toNat bs.size) :: rest } =
            .ok { stk with stack := .vBigint 1 :: .vBytes (bs.extract idx.toNat bs.size) :: rest } := by
          simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, StackState.push]
        rw [hPush1]; dsimp only [Bind.bind, Except.bind]
        have hRemZero : (bs.extract idx.toNat bs.size).size = 0 := by
          rw [← byteArray_toList_length, byteArray_toList_extract]
          simp [hEqSz]
        obtain ⟨e2, hE2⟩ := (runOps_split_drop_step (bs.extract idx.toNat bs.size) 1
          { stk with stack := .vBigint 1 :: .vBytes (bs.extract idx.toNat bs.size) :: rest } rest rfl).2
          (by omega)
        rw [hE2]; exact ⟨_, e2, rfl, rfl⟩

private theorem runOps_reverseBytesIter_step (rem acc : ByteArray) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBytes rem :: .vBytes acc :: rest) :
    runOps reverseBytesIterOps stk =
      if rem.size = 0 then
        .ok { stk with stack := .vBytes rem :: .vBytes acc :: rest }
      else
        .ok { stk with stack := .vBytes (rem.extract 1 rem.size) :: .vBytes (rem.extract 0 1 ++ acc) :: rest } := by
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  unfold reverseBytesIterOps
  rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
  rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
  rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
  rw [runOps]
  simp only [StackState.pop?, Stack.Eval.asBool?]
  by_cases h0 : rem.size = 0
  · simp only [h0, Int.ofNat_zero, ne_eq, not_true_eq_false, decide_false, ↓reduceIte]
    exact Stack.Eval.runOps_nil _
  · have hNe : (rem.size : Int) ≠ 0 := by omega
    have hGt : ¬(1 > rem.size) := by omega
    simp only [h0, ↓reduceIte, decide_eq_true hNe]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    dsimp only [StackState.push]
    have hSp : stepNonIf (.opcode "OP_SPLIT")
        { stack := .vBigint 1 :: .vBytes rem :: .vBytes acc :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } =
        .ok { stack := .vBytes (rem.extract 1 rem.size) :: .vBytes (rem.extract 0 1) :: .vBytes acc :: rest,
              altstack := alt, outputs := out, props := pr, preimage := pre } := by
      simp [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
            Stack.Eval.asBytesNum?, Stack.Eval.asBytes?, Stack.Eval.asNonNegativeNatNum?,
            Stack.Eval.asNum?, Stack.Eval.asInt?, hGt, StackState.push]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) hSp]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    rw [Stack.Eval.runOps_nil]
    exact Stack.Eval.runOps_nil _

private theorem runOps_reverseBytes_range (k : Nat) :
    ∀ (rem acc : ByteArray) (stk : StackState) (rest : List Value),
      stk.stack = .vBytes rem :: .vBytes acc :: rest →
      ∃ rem' acc',
        runOps ((List.range k).flatMap (fun _ => reverseBytesIterOps)) stk =
          .ok { stk with stack := .vBytes rem' :: .vBytes acc' :: rest } ∧
        rem'.size = rem.size - k ∧
        (rem.size ≤ k → acc'.toList = rem.toList.reverse ++ acc.toList) := by
  induction k with
  | zero =>
      intro rem acc stk rest hStk
      cases stk with | mk st alt out pr pre =>
      simp only at hStk; subst hStk
      refine ⟨rem, acc, ?_, by omega, ?_⟩
      · simp [Stack.Eval.runOps_nil]
      · intro hLe
        have hSz : rem.size = 0 := by omega
        have hNil : rem.toList = [] := by
          have hL : rem.toList.length = 0 := by rw [byteArray_toList_length]; exact hSz
          exact List.eq_nil_of_length_eq_zero hL
        simp [hNil]
  | succ k ih =>
      intro rem acc stk rest hStk
      have hSplit : (List.range (k + 1)).flatMap (fun _ => reverseBytesIterOps) =
          reverseBytesIterOps ++ (List.range k).flatMap (fun _ => reverseBytesIterOps) := by
        rw [List.range_succ_eq_map, List.flatMap_cons, List.flatMap_map]
      rw [hSplit, Stack.Eval.runOps_append, runOps_reverseBytesIter_step rem acc stk rest hStk]
      by_cases h0 : rem.size = 0
      · simp only [h0, ↓reduceIte]
        obtain ⟨rem', acc', hRun, hSz, hRev⟩ := ih rem acc { stk with stack := .vBytes rem :: .vBytes acc :: rest } rest rfl
        refine ⟨rem', acc', hRun, by omega, fun _ => hRev (by omega)⟩
      · simp only [h0, ↓reduceIte]
        let rem1 := rem.extract 1 rem.size
        let acc1 := rem.extract 0 1 ++ acc
        obtain ⟨rem', acc', hRun, hSz, hRev⟩ := ih rem1 acc1 { stk with stack := .vBytes rem1 :: .vBytes acc1 :: rest } rest rfl
        have hRem1Sz : rem1.size = rem.size - 1 := by
          have hL : rem1.toList.length = rem.size - 1 := by
            rw [show rem1.toList = (rem.toList.drop 1).take (rem.size - 1) from byteArray_toList_extract rem 1 rem.size]
            simp [byteArray_toList_length]
          rw [← byteArray_toList_length rem1]; exact hL
        refine ⟨rem', acc', hRun, by omega, ?_⟩
        intro hLe
        have hAccEq := hRev (by omega)
        rw [hAccEq, byteArray_toList_append, ← List.append_assoc]
        congr 1
        have hCons : rem.toList = rem.toList.take 1 ++ rem.toList.drop 1 :=
          (List.take_append_drop 1 rem.toList).symm
        have hOne : (rem.extract 0 1).toList = rem.toList.take 1 := by
          simp [byteArray_toList_extract]
        have hDrop : rem1.toList = rem.toList.drop 1 := by
          simp only [rem1, byteArray_toList_extract]
          rw [List.take_of_length_le (by simp [byteArray_toList_length])]
        have hTkLen : (rem.toList.take 1).length = 1 := by
          rw [List.length_take, byteArray_toList_length]; omega
        have hTkRev : (rem.toList.take 1).reverse = rem.toList.take 1 := by
          match hT : rem.toList.take 1 with
          | [b] => rfl
          | [] => simp [hT] at hTkLen
          | _ :: _ :: _ => simp [hT] at hTkLen
        rw [hDrop, hOne]
        conv => rhs; rw [hCons, List.reverse_append, hTkRev]

theorem runOps_reverseBytes_body (bs : ByteArray) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBytes bs :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "reverseBytes" [.vBytes bs] = .ok (some v) ∧
          runOps reverseBytesBodyOps stk = .ok { stk with stack := v :: rest } ∧
          valMatchesType v .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "reverseBytes" [.vBytes bs] = .error e1 ∧
              runOps reverseBytesBodyOps stk = .error e2) := by
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  unfold reverseBytesBodyOps
  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  have hInit : runOps [.push (.bytes ByteArray.empty), .swap]
      { stack := .vBytes bs :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } =
      .ok { stack := .vBytes bs :: .vBytes ByteArray.empty :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } := by
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    exact Stack.Eval.runOps_nil _
  rw [hInit]; dsimp only
  obtain ⟨rem', acc', hLoop, hSz, hRev⟩ :=
    runOps_reverseBytes_range 520 bs ByteArray.empty
      { stack := .vBytes bs :: .vBytes ByteArray.empty :: rest, altstack := alt, outputs := out, props := pr, preimage := pre }
      rest rfl
  rw [hLoop]; dsimp only
  have hAnfDef : ANF.Eval.callBuiltin? "reverseBytes" [.vBytes bs] =
      if bs.size > 520 then .error (.typeError "reverseBytes input exceeds the 520-byte limit")
      else .ok (some (.vBytes (ByteArray.mk bs.toList.reverse.toArray))) := rfl
  rw [hAnfDef]
  by_cases hGt : bs.size > 520
  · right
    simp only [hGt, ↓reduceIte]
    refine ⟨_, .assertFailed, rfl, ?_⟩
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    dsimp only [StackState.push]
    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
    have hNe : rem'.toList ≠ [] := by
      intro hEq
      have hLen : rem'.toList.length = 0 := by rw [hEq]; rfl
      rw [byteArray_toList_length] at hLen; omega
    have hEmptyList : ByteArray.empty.toList = [] := by
      rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; rfl
    simp [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
          Stack.Eval.asBytes?, hEmptyList, hNe]
  · left
    simp only [hGt, ↓reduceIte]
    have hLe : bs.size ≤ 520 := by omega
    have hEmptyList : ByteArray.empty.toList = [] := by
      rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; rfl
    have hAccEq : acc' = ByteArray.mk bs.toList.reverse.toArray := by
      apply byteArray_ext_toList
      rw [hRev hLe, hEmptyList, List.append_nil,
          RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
      rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
    have hRemEq : rem'.toList = [] := by
      have hLen : rem'.toList.length = 0 := by rw [byteArray_toList_length]; omega
      exact List.eq_nil_of_length_eq_zero hLen
    refine ⟨.vBytes (ByteArray.mk bs.toList.reverse.toArray), rfl, ?_, trivial⟩
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
    dsimp only [StackState.push]
    have hEqV : stepNonIf (.opcode "OP_EQUALVERIFY")
        { stack := .vBytes ByteArray.empty :: .vBytes rem' :: .vBytes acc' :: rest,
          altstack := alt, outputs := out, props := pr, preimage := pre } =
        .ok { stack := .vBytes acc' :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } := by
      simp [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
            Stack.Eval.asBytes?, hEmptyList, hRemEq]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) hEqV, Stack.Eval.runOps_nil, hAccEq]

end CompSim
end RunarVerification.Stack
