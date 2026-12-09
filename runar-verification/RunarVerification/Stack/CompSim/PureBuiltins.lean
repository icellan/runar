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
    refine ⟨.vBigint (a / b), ?_, ?_, trivial⟩
    · change (if (b == 0) = true then Except.error EvalError.divByZero else Except.ok (some (Value.vBigint (a / b)))) = _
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
          .ok { stack := .vBigint (a / b) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } := by
        change (if (b == 0) = true then Except.error EvalError.divByZero else Except.ok ({ stack := .vBigint (a / b) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } : StackState)) = _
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
    refine ⟨.vBigint (a % b), ?_, ?_, trivial⟩
    · change (if (b == 0) = true then Except.error EvalError.divByZero else Except.ok (some (Value.vBigint (a % b)))) = _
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
          .ok { stack := .vBigint (a % b) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } := by
        change (if (b == 0) = true then Except.error EvalError.divByZero else Except.ok ({ stack := .vBigint (a % b) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } : StackState)) = _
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
    refine ⟨.vBigint (a / b), ?_, ?_, trivial⟩
    · change (if (b == 0) = true then Except.error EvalError.divByZero else Except.ok (some (Value.vBigint (a / b)))) = _
      simp [hbeq]
    · rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
      have hDiv : stepNonIf (.opcode "OP_DIV")
          { stack := .vBigint b :: .vBigint a :: .vBigint b :: .vBigint a :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } =
          .ok { stack := .vBigint (a / b) :: .vBigint b :: .vBigint a :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } := by
        change (if (b == 0) = true then Except.error EvalError.divByZero else Except.ok ({ stack := .vBigint (a / b) :: .vBigint b :: .vBigint a :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } : StackState)) = _
        simp [hbeq]
      rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) hDiv]
      rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
      rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
      have hMod : stepNonIf (.opcode "OP_MOD")
          { stack := .vBigint b :: .vBigint a :: .vBigint (a / b) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } =
          .ok { stack := .vBigint (a % b) :: .vBigint (a / b) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } := by
        change (if (b == 0) = true then Except.error EvalError.divByZero else Except.ok ({ stack := .vBigint (a % b) :: .vBigint (a / b) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } : StackState)) = _
        simp [hbeq]
      rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) hMod]
      rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) rfl]
      exact Stack.Eval.runOps_nil _

theorem runOps_percentOf_body (amount bps : Int) (stk : StackState) (rest : List Value)
    (hStk : stk.stack = .vBigint bps :: .vBigint amount :: rest) :
    ANF.Eval.callBuiltin? "percentOf" [.vBigint amount, .vBigint bps] = .ok (some (.vBigint ((amount * bps) / 10000))) ∧
    runOps [.opcode "OP_MUL", .push (.bigint 10000), .opcode "OP_DIV"] stk =
      .ok { stk with stack := .vBigint ((amount * bps) / 10000) :: rest } := by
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
    (b ≠ 0 → runOps [.opcode "OP_DIV"] stk = .ok { stk with stack := .vBigint (a / b) :: rest }) ∧
    (b = 0 → runOps [.opcode "OP_DIV"] stk = .error .divByZero) := by
  cases stk with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  constructor
  · intro hb
    have hbeq : (b == 0) = false := beq_false_of_ne hb
    have hDiv : stepNonIf (.opcode "OP_DIV")
        { stack := .vBigint b :: .vBigint a :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } =
        .ok { stack := .vBigint (a / b) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } := by
      change (if (b == 0) = true then Except.error EvalError.divByZero else Except.ok ({ stack := .vBigint (a / b) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } : StackState)) = _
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

private theorem natAbs_div_self (i : Int) (hi : i ≠ 0) :
    (i.natAbs : Int) / i = if i > 0 then 1 else -1 := by
  by_cases hPos : i > 0
  · simp only [hPos, ↓reduceIte]
    have hAbs : (i.natAbs : Int) = i := by omega
    rw [hAbs]
    exact Int.ediv_self hi
  · simp only [hPos, ↓reduceIte]
    have hAbs : (i.natAbs : Int) = -i := by omega
    have hMul : -i = i * (-1) := by omega
    rw [hAbs, hMul]
    exact Int.mul_ediv_cancel_left (-1) hi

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
        .ok { stack := .vBigint ((i.natAbs : Int) / i) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } := by
      change (if (i == 0) = true then Except.error EvalError.divByZero else Except.ok ({ stack := .vBigint ((i.natAbs : Int) / i) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } : StackState)) = _
      simp [hbeq]
    rw [runOps_nonIf_step _ _ _ _ (by intro _ _ h; cases h) hDiv]
    rw [Stack.Eval.runOps_nil]
    dsimp only
    rw [Stack.Eval.runOps_nil, natAbs_div_self i hi]

end CompSim
end RunarVerification.Stack
