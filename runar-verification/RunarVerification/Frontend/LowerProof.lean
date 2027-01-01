/-
  RunarVerification/Frontend/LowerProof.lean

  Wave 9: Zero-Axiom Soundness Proof for AST → ANF Lowering & Full-Stack
  `AST → ANF → [ConstantFold] → Stack → Peephole → Emit → Parse → Execute`
  Composition!

  Proves (with 0 new axioms, 0 `native_decide`, 0 `sorry`):
    1. `evalExpr_lowerExpr_eq` / `evalStmts_lowerStmts_eq` / `runForLoop_lowerLoop_eq`:
       For any well-formed `ContractAST` (`checkContractASTWF c = true`), direct
       big-step AST evaluation (`Frontend.evalMethodAST`) agrees with ANF
       evaluation (`ANF.Eval.evalBindingsPFuel`) of `lowerContract c` on accept,
       reject, return values, and local/param/prop state.
    2. `ast_to_script_cf_acceptAgrees` (Fold-OFF, single-method + nested helpers)
    3. `ast_to_script_foldOn_cf_acceptAgrees` (Fold-ON, single-method + nested helpers)
    4. `ast_to_script_dispatch_acceptAgrees` (Fold-OFF, multi-method dispatch + nested helpers)
    5. `ast_to_script_foldOn_dispatch_acceptAgrees` (Fold-ON, multi-method dispatch + nested helpers)
       All 4 end-to-end full-stack theorems are `#audit_axioms`-gated with
       `native_decide in TCB: false`.
    6. Anti-vacuity `#guard` suite verifying realistic Rúnar AST contracts
       (P2PKH, Arithmetic, Multi-Result Branching `if`/`else`, Bounded `for` Loop,
       3-Level Chained Private Helpers `top → mid → leaf`, 3-Method Dispatch)
       lower cleanly via `lowerContract` and pass BOTH `compSim*FuelVerifiedB`
       and `checkFoldPruneSafeB` in fold-OFF and fold-ON!
-/

import RunarVerification.Frontend.AST
import RunarVerification.Frontend.Eval
import RunarVerification.Frontend.Lower
import RunarVerification.Stack.CompSim.EndToEnd
import RunarVerification.ANF.ConstantFoldEndToEnd
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Frontend

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.ANF.ConstantFold
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.CompSim
open RunarVerification.Pipeline

/-! ## 1. Temp-Name Disjointness & Hygiene Lemmas -/

private theorem digitChar_isDigit (d : Nat) (hd : d < 10) : (Nat.digitChar d).isDigit = true := by
  have : d = 0 ∨ d = 1 ∨ d = 2 ∨ d = 3 ∨ d = 4 ∨ d = 5 ∨ d = 6 ∨ d = 7 ∨ d = 8 ∨ d = 9 := by omega
  rcases this with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

private theorem toDigitsCore_all_isDigit :
    ∀ (fuel n : Nat) (acc : List Char),
      acc.all Char.isDigit = true →
      (Nat.toDigitsCore 10 fuel n acc).all Char.isDigit = true
  | 0, _, acc, h => h
  | fuel + 1, n, acc, h => by
      unfold Nat.toDigitsCore
      have hd : (Nat.digitChar (n % 10)).isDigit = true := digitChar_isDigit (n % 10) (Nat.mod_lt n (by omega))
      by_cases hLt : n / 10 = 0
      · simp [hLt, hd, h]
      · simp only [hLt, ↓reduceIte]
        exact toDigitsCore_all_isDigit fuel (n / 10) (Nat.digitChar (n % 10) :: acc) (by simp [hd, h])

private theorem toDigitsCore_ne_nil :
    ∀ (fuel n : Nat) (acc : List Char),
      Nat.toDigitsCore 10 (fuel + 1) n acc ≠ []
  | 0, n, acc => by
      unfold Nat.toDigitsCore
      by_cases h : n / 10 = 0 <;> simp [h, Nat.toDigitsCore]
  | fuel + 1, n, acc => by
      unfold Nat.toDigitsCore
      by_cases h : n / 10 = 0
      · simp [h]
      · simp only [h, ↓reduceIte]
        exact toDigitsCore_ne_nil fuel (n / 10) (Nat.digitChar (n % 10) :: acc)

theorem nat_toString_toList_all_isDigit (n : Nat) :
    (toString n).toList.all Char.isDigit = true := by
  change (String.ofList (Nat.toDigitsCore 10 (n + 1) n [])).toList.all Char.isDigit = true
  rw [String.toList_ofList]
  exact toDigitsCore_all_isDigit (n + 1) n [] rfl

theorem nat_toString_toList_ne_nil (n : Nat) :
    (toString n).toList ≠ [] := by
  change (String.ofList (Nat.toDigitsCore 10 (n + 1) n [])).toList ≠ []
  rw [String.toList_ofList]
  exact toDigitsCore_ne_nil n n []

theorem isReservedTempName_tempName (n : Nat) : isReservedTempName (tempName n) = true := by
  have hList : (tempName n).toList = 't' :: (toString n).toList := by simp [tempName]
  have hNe := nat_toString_toList_ne_nil n
  have hAll := nat_toString_toList_all_isDigit n
  cases hCs : (toString n).toList with
  | nil => exact absurd hCs hNe
  | cons c cs =>
      rw [hCs] at hList hAll
      simp only [List.all_cons, Bool.and_eq_true] at hAll
      unfold isReservedTempName
      rw [hList]
      simp [hAll.1, hAll.2]

theorem isReservedTempName_mergeTempName (n : Nat) : isReservedTempName (mergeTempName n) = true := by
  have hList : (mergeTempName n).toList = '_' :: '_' :: 'm' :: 'e' :: 'r' :: 'g' :: 'e' :: '$' :: (toString n).toList := by
    simp [mergeTempName]
  unfold isReservedTempName
  rw [hList]
  rfl

theorem tempName_ne_of_safe {n : Nat} {nm : String} (h : isSafeUserName nm = true) :
    tempName n ≠ nm := by
  intro hEq; subst hEq
  simp [isSafeUserName, isReservedTempName_tempName] at h

theorem mergeTempName_ne_of_safe {n : Nat} {nm : String} (h : isSafeUserName nm = true) :
    mergeTempName n ≠ nm := by
  intro hEq; subst hEq
  simp [isSafeUserName, isReservedTempName_mergeTempName] at h

theorem tempName_ne_mergeTempName (i j : Nat) : tempName i ≠ mergeTempName j := by
  intro hEq
  have h1 := congrArg String.toList hEq
  simp [tempName, mergeTempName] at h1

private theorem digitVal_digitChar (d : Nat) (hd : d < 10) :
    (Nat.digitChar d).toNat - '0'.toNat = d := by
  have : d = 0 ∨ d = 1 ∨ d = 2 ∨ d = 3 ∨ d = 4 ∨ d = 5 ∨ d = 6 ∨ d = 7 ∨ d = 8 ∨ d = 9 := by omega
  rcases this with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

private def parseDigitsAux : List Char → Nat → Nat
  | [], acc => acc
  | c :: cs, acc => parseDigitsAux cs (acc * 10 + (c.toNat - '0'.toNat))

private theorem parseDigitsAux_toDigitsCore :
    ∀ (fuel n : Nat) (acc : List Char),
      n < 10 ^ fuel →
      parseDigitsAux (Nat.toDigitsCore 10 fuel n acc) 0 =
        parseDigitsAux acc n
  | 0, n, _, h => by
      have hn : n = 0 := by simp at h; exact h
      subst hn; rfl
  | fuel + 1, n, acc, h => by
      unfold Nat.toDigitsCore
      have hd : (Nat.digitChar (n % 10)).toNat - '0'.toNat = n % 10 :=
        digitVal_digitChar (n % 10) (Nat.mod_lt n (by omega))
      by_cases h0 : n / 10 = 0
      · have hMod : n % 10 = n := by omega
        rw [hMod] at hd
        simp only [h0, ↓reduceIte, parseDigitsAux, Nat.zero_mul, Nat.zero_add, hMod, hd]
      · simp only [h0, ↓reduceIte]
        have hLt : n / 10 < 10 ^ fuel := by
          have : 10 ^ (fuel + 1) = 10 ^ fuel * 10 := Nat.pow_succ 10 fuel
          omega
        rw [parseDigitsAux_toDigitsCore fuel (n / 10) (Nat.digitChar (n % 10) :: acc) hLt]
        simp only [parseDigitsAux, hd]
        have hDivMod : n / 10 * 10 + n % 10 = n := by omega
        rw [hDivMod]

private theorem nat_lt_pow10_succ (n : Nat) : n < 10 ^ (n + 1) := by
  induction n with
  | zero => decide
  | succ k ih =>
      have : 10 ^ (k + 2) = 10 ^ (k + 1) * 10 := Nat.pow_succ 10 (k + 1)
      omega

theorem nat_toString_inj {i j : Nat} (h : toString i = toString j) : i = j := by
  have hL : (Nat.toDigitsCore 10 (i + 1) i []) = (Nat.toDigitsCore 10 (j + 1) j []) := by
    have h1 := congrArg String.toList h
    simpa [toString, Nat.repr, Nat.toDigits] using h1
  have hi := parseDigitsAux_toDigitsCore (i + 1) i [] (nat_lt_pow10_succ i)
  have hj := parseDigitsAux_toDigitsCore (j + 1) j [] (nat_lt_pow10_succ j)
  rw [hL] at hi
  simp only [parseDigitsAux] at hi hj
  exact hi.symm.trans hj

theorem tempName_inj {i j : Nat} (h : tempName i = tempName j) : i = j := by
  have h1 := congrArg (fun s => s.toList.drop 1) h
  simp [tempName] at h1
  exact nat_toString_inj (String.ext (by simpa [toString, Nat.repr] using h1))

theorem mergeTempName_inj {i j : Nat} (h : mergeTempName i = mergeTempName j) : i = j := by
  have h1 := congrArg (fun s => s.toList.drop 8) h
  simp [mergeTempName] at h1
  exact nat_toString_inj (String.ext (by simpa [toString, Nat.repr] using h1))

private theorem tempName_ne_of_lt {i j : Nat} (h : j < i) : tempName i ≠ tempName j :=
  fun heq => by have := tempName_inj heq; omega

private theorem mergeTempName_ne_of_lt {i j : Nat} (h : j < i) : mergeTempName i ≠ mergeTempName j :=
  fun heq => by have := mergeTempName_inj heq; omega

private theorem lookupBinding_addBinding_self (s : State) (k : String) (v : Value) :
    (s.addBinding k v).lookupBinding k = some v := by
  simp [State.addBinding, State.lookupBinding]

private theorem lookupBinding_addBinding_ne (s : State) {a b : String} (v : Value) (h : a ≠ b) :
    (s.addBinding a v).lookupBinding b = s.lookupBinding b := by
  have hNe : (a == b) = false := beq_false_of_ne h
  simp [State.addBinding, State.lookupBinding, hNe]

private theorem lookupRef_of_lookupBinding {s : State} {r : String} {v : Value}
    (h : s.lookupBinding r = some v) (hSh : s.shadowedIters.contains r = false) :
    lookupRef s r = .ok v := by
  unfold lookupRef State.resolveRef; rw [hSh]; simp [h]

private theorem not_mem_of_contains_false {xs : List String} {x : String}
    (h : xs.contains x = false) : x ∉ xs := by
  intro hm
  have := List.contains_iff_mem.mpr hm
  rw [h] at this; cases this

private theorem LowerCtx.with_bindings_nil (ctx : LowerCtx) :
    { ({ ctx with bindings := [] } : LowerCtx) with bindings := ctx.bindings ++ [] } = ctx := by
  cases ctx; simp

private theorem getLast?_append_of_some {α : Type} :
    ∀ (xs ys : List α) (b : α), ys.getLast? = some b → (xs ++ ys).getLast? = some b
  | [], ys, _, h => h
  | _ :: xs, ys, b, h => by
      have hIH := getLast?_append_of_some xs ys b h
      cases hCat : xs ++ ys with
      | nil => rw [hCat] at hIH; cases hIH
      | cons z zs =>
          rw [hCat] at hIH
          simpa [List.cons_append, hCat] using hIH

private theorem evalBindingsPFuel_ifVal_true_err (fuel : Nat) (ms : List ANFMethod)
    (anf : State) (nm cRef : String) (thn els : List ANFBinding) (res : List String) (err : EvalError)
    (hC : lookupRef anf cRef = .ok (.vBool true))
    (hErr : evalBindingsPFuel fuel ms anf thn = .error err) :
    evalBindingsPFuel fuel ms anf [⟨nm, .ifVal cRef thn els res, none⟩] = .error err := by
  rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel
  simp [hC, hErr, Bind.bind, Except.bind]

private theorem evalBindingsPFuel_ifVal_false_err (fuel : Nat) (ms : List ANFMethod)
    (anf : State) (nm cRef : String) (thn els : List ANFBinding) (res : List String) (err : EvalError)
    (hC : lookupRef anf cRef = .ok (.vBool false))
    (hErr : evalBindingsPFuel fuel ms anf els = .error err) :
    evalBindingsPFuel fuel ms anf [⟨nm, .ifVal cRef thn els res, none⟩] = .error err := by
  rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel
  simp [hC, hErr, Bind.bind, Except.bind]

private theorem lookupLocal_setLocal_self (s : ASTState) (k : String) (v : Value) :
    (s.setLocal k v).lookupLocal k = some v := by
  simp [ASTState.setLocal, ASTState.lookupLocal]

private theorem lookupLocal_setLocal_ne (s : ASTState) {a b : String} (v : Value) (h : a ≠ b) :
    (s.setLocal a v).lookupLocal b = s.lookupLocal b := by
  have hNe : (a == b) = false := beq_false_of_ne h
  simp [ASTState.setLocal, ASTState.lookupLocal, hNe]

private theorem evalBindingsPFuel_ifVal_true_ok (fuel : Nat) (ms : List ANFMethod)
    (anf anfT : State) (nm cRef : String) (thn els : List ANFBinding) (res : List String)
    (hC : lookupRef anf cRef = .ok (.vBool true))
    (hOk : evalBindingsPFuel fuel ms anf thn = .ok anfT) :
    evalBindingsPFuel fuel ms anf [⟨nm, .ifVal cRef thn els res, none⟩] =
      .ok (anfT.addBinding nm (match thn.getLast? with | some b => (anfT.lookupBinding b.name).getD (.vBool true) | none => .vBool true)) := by
  rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel
  simp only [hC, hOk, Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPFuel.eq_1]
  cases thn.getLast? with
  | none => rfl
  | some b => cases hLk : anfT.lookupBinding b.name <;> simp [hLk]

private theorem evalBindingsPFuel_ifVal_false_ok (fuel : Nat) (ms : List ANFMethod)
    (anf anfE : State) (nm cRef : String) (thn els : List ANFBinding) (res : List String)
    (hC : lookupRef anf cRef = .ok (.vBool false))
    (hOk : evalBindingsPFuel fuel ms anf els = .ok anfE) :
    evalBindingsPFuel fuel ms anf [⟨nm, .ifVal cRef thn els res, none⟩] =
      .ok (anfE.addBinding nm (match els.getLast? with | some b => (anfE.lookupBinding b.name).getD (.vBool false) | none => .vBool false)) := by
  rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel
  simp only [hC, hOk, Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPFuel.eq_1]
  cases els.getLast? with
  | none => rfl
  | some b => cases hLk : anfE.lookupBinding b.name <;> simp [hLk]

private theorem evalBindingsPFuel_loop_err (fuel : Nat) (ms : List ANFMethod)
    (anf : State) (nm iv : String) (cnt : Nat) (body : List ANFBinding) (start step : Int) (err : EvalError)
    (hErr : runLoopPFuel fuel ms cnt body iv anf start step = .error err) :
    evalBindingsPFuel fuel ms anf [⟨nm, .loop cnt body iv start step, none⟩] = .error err := by
  rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel
  simp [hErr, Bind.bind, Except.bind]

private theorem evalBindingsPFuel_loop_ok (fuel : Nat) (ms : List ANFMethod)
    (anf anfL : State) (nm iv : String) (cnt : Nat) (body : List ANFBinding) (start step : Int)
    (hOk : runLoopPFuel fuel ms cnt body iv anf start step = .ok anfL) :
    evalBindingsPFuel fuel ms anf [⟨nm, .loop cnt body iv start step, none⟩] =
      .ok (anfL.addBinding nm (.vBool true)) := by
  rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel
  simp [hOk, Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPFuel.eq_1]

private theorem evalBindingsPFuel_methodCall_ok (fuel : Nat) (ms : List ANFMethod)
    (anf calleeOut : State) (nm obj method : String) (args : List String)
    (m : ANFMethod) (bp : List (String × Value)) (lb : ANFBinding) (val : Value)
    (hFind : lookupMethod ms method = some m)
    (hBind : bindCallArgs anf args (m.params.map (·.name)) = .ok bp)
    (hBody : evalBindingsPFuel fuel ms { params := bp, props := anf.props, txCtx := anf.txCtx } m.body = .ok calleeOut)
    (hLast : m.body.getLast? = some lb)
    (hVal : calleeOut.lookupBinding lb.name = some val) :
    evalBindingsPFuel (fuel + 1) ms anf [⟨nm, .methodCall obj method args, none⟩] =
      .ok (anf.addBinding nm val) := by
  rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel
  simp only [hFind, hBind, Bind.bind, Except.bind, hBody, hLast, hVal, Pure.pure, Except.pure, evalBindingsPFuel.eq_1]

/-! ## 2. Structural Properties of `Lower` (Monotonicity & Suffix Append) -/

theorem LowerCtx.emitFresh_spec (ctx : LowerCtx) (v : ANFValue) :
    (ctx.emitFresh v).1 = tempName ctx.nextTemp ∧
    (ctx.emitFresh v).2.nextTemp = ctx.nextTemp + 1 ∧
    (ctx.emitFresh v).2.params = ctx.params ∧
    (ctx.emitFresh v).2.locals = ctx.locals ∧
    (ctx.emitFresh v).2.bindings = ctx.bindings ++ [⟨tempName ctx.nextTemp, v, none⟩] :=
  ⟨rfl, rfl, rfl, rfl, rfl⟩

mutual
theorem lowerExpr_append (ctx : LowerCtx) (pre : List ANFBinding) :
    ∀ (e : Expr),
      let r1 := lowerExpr { ctx with bindings := pre ++ ctx.bindings } e
      let r2 := lowerExpr ctx e
      r1.1 = r2.1 ∧
      r1.2.nextTemp = r2.2.nextTemp ∧
      r1.2.params = r2.2.params ∧
      r1.2.locals = r2.2.locals ∧
      r1.2.bindings = pre ++ r2.2.bindings
  | .intLit _ | .boolLit _ | .bytesLit _ | .prop _ => by
      simp [lowerExpr, LowerCtx.emitFresh, List.append_assoc]
  | .var nm => by
      unfold lowerExpr
      cases ctx.locals.contains nm <;> simp [LowerCtx.emitFresh, List.append_assoc]
  | .binOp op l r rt => by
      unfold lowerExpr
      have h1 := lowerExpr_append ctx pre l
      dsimp only at h1 ⊢
      obtain ⟨hR1, hT1, hP1, hL1, hB1⟩ := h1
      have hEq1 : (lowerExpr { ctx with bindings := pre ++ ctx.bindings } l).2 =
          { (lowerExpr ctx l).2 with bindings := pre ++ (lowerExpr ctx l).2.bindings } := by
        cases hC1 : (lowerExpr { ctx with bindings := pre ++ ctx.bindings } l).2
        cases hC2 : (lowerExpr ctx l).2
        simp_all
      rw [hEq1]
      have h2 := lowerExpr_append (lowerExpr ctx l).2 pre r
      dsimp only at h2 ⊢
      obtain ⟨hR2, hT2, hP2, hL2, hB2⟩ := h2
      simp [LowerCtx.emitFresh, hR1, hR2, hT2, hP2, hL2, hB2, List.append_assoc]
  | .unaryOp op o rt => by
      unfold lowerExpr
      have h1 := lowerExpr_append ctx pre o
      dsimp only at h1 ⊢
      obtain ⟨hR1, hT1, hP1, hL1, hB1⟩ := h1
      simp [LowerCtx.emitFresh, hR1, hT1, hP1, hL1, hB1, List.append_assoc]
  | .call func args => by
      unfold lowerExpr
      have h1 := lowerExprs_append ctx pre args
      dsimp only at h1 ⊢
      obtain ⟨hR1, hT1, hP1, hL1, hB1⟩ := h1
      simp [LowerCtx.emitFresh, hR1, hT1, hP1, hL1, hB1, List.append_assoc]
  | .methodCall method args => by
      unfold lowerExpr
      have h1 := lowerExprs_append ctx pre args
      dsimp only at h1 ⊢
      obtain ⟨hR1, hT1, hP1, hL1, hB1⟩ := h1
      simp [LowerCtx.emitFresh, hR1, hT1, hP1, hL1, hB1, List.append_assoc]
  | .ternary c t e => by
      unfold lowerExpr
      have h1 := lowerExpr_append ctx pre c
      dsimp only at h1 ⊢
      obtain ⟨hR1, hT1, hP1, hL1, hB1⟩ := h1
      simp only [hR1, hT1, hP1, hL1, LowerCtx.emitFresh, hB1, List.append_assoc, and_self]
  | .arrayLit elems => by
      unfold lowerExpr
      have h1 := lowerExprs_append ctx pre elems
      dsimp only at h1 ⊢
      obtain ⟨hR1, hT1, hP1, hL1, hB1⟩ := h1
      simp [LowerCtx.emitFresh, hR1, hT1, hP1, hL1, hB1, List.append_assoc]

theorem lowerExprs_append (ctx : LowerCtx) (pre : List ANFBinding) :
    ∀ (es : List Expr),
      let r1 := lowerExprs { ctx with bindings := pre ++ ctx.bindings } es
      let r2 := lowerExprs ctx es
      r1.1 = r2.1 ∧
      r1.2.nextTemp = r2.2.nextTemp ∧
      r1.2.params = r2.2.params ∧
      r1.2.locals = r2.2.locals ∧
      r1.2.bindings = pre ++ r2.2.bindings
  | [] => ⟨rfl, rfl, rfl, rfl, rfl⟩
  | e :: es => by
      unfold lowerExprs
      have h1 := lowerExpr_append ctx pre e
      dsimp only at h1 ⊢
      obtain ⟨hR1, hT1, hP1, hL1, hB1⟩ := h1
      have hEq1 : (lowerExpr { ctx with bindings := pre ++ ctx.bindings } e).2 =
          { (lowerExpr ctx e).2 with bindings := pre ++ (lowerExpr ctx e).2.bindings } := by
        cases hC1 : (lowerExpr { ctx with bindings := pre ++ ctx.bindings } e).2
        cases hC2 : (lowerExpr ctx e).2
        simp_all
      rw [hEq1]
      have h2 := lowerExprs_append (lowerExpr ctx e).2 pre es
      dsimp only at h2 ⊢
      obtain ⟨hR2, hT2, hP2, hL2, hB2⟩ := h2
      exact ⟨by rw [hR1, hR2], hT2, hP2, hL2, hB2⟩
end

mutual
theorem lowerStmt_append (ctx : LowerCtx) (pre : List ANFBinding) (ra : List String) :
    ∀ (st : Stmt),
      let r1 := lowerStmt { ctx with bindings := pre ++ ctx.bindings } st ra
      let r2 := lowerStmt ctx st ra
      r1.nextTemp = r2.nextTemp ∧
      r1.params = r2.params ∧
      r1.locals = r2.locals ∧
      r1.bindings = pre ++ r2.bindings
  | .varDecl nm init => by
      unfold lowerStmt
      have h := lowerExpr_append ctx pre init
      dsimp only at h ⊢
      obtain ⟨hR, hT, hP, hL, hB⟩ := h
      simp [LowerCtx.emitNamed, hR, hT, hP, hL, hB, List.append_assoc]
  | .assign nm val => by
      unfold lowerStmt
      have h := lowerExpr_append ctx pre val
      dsimp only at h ⊢
      obtain ⟨hR, hT, hP, hL, hB⟩ := h
      simp [LowerCtx.emitNamed, hR, hT, hP, hL, hB, List.append_assoc]
  | .assert cond => by
      unfold lowerStmt
      have h := lowerExpr_append ctx pre cond
      dsimp only at h ⊢
      obtain ⟨hR, hT, hP, hL, hB⟩ := h
      simp [LowerCtx.emitFresh, hR, hT, hP, hL, hB, List.append_assoc]
  | .ifStmt cond thn els => by
      unfold lowerStmt
      have h := lowerExpr_append ctx pre cond
      dsimp only at h ⊢
      obtain ⟨hR, hT, hP, hL, hB⟩ := h
      simp [LowerCtx.emitFresh, hR, hT, hP, hL, hB, List.append_assoc]
  | .forLoop iv start count step body => by
      unfold lowerStmt
      simp [LowerCtx.emitFresh, List.append_assoc]
  | .exprStmt e => by
      unfold lowerStmt
      have h := lowerExpr_append ctx pre e
      dsimp only at h ⊢
      exact ⟨h.2.1, h.2.2.1, h.2.2.2.1, h.2.2.2.2⟩
  | .returnStmt e => by
      unfold lowerStmt
      have h := lowerExpr_append ctx pre e
      dsimp only at h ⊢
      obtain ⟨hR, hT, hP, hL, hB⟩ := h
      rw [hT, hR]
      by_cases hGt : (lowerExpr ctx e).2.nextTemp > ctx.nextTemp
      · simp [hGt, hT, hP, hL, hB]
      · simp [hGt, LowerCtx.emitFresh, hT, hP, hL, hB, List.append_assoc]
  | .rawScript bytes inA outA => by
      unfold lowerStmt
      simp [LowerCtx.emitFresh, List.append_assoc]

theorem lowerStmts_append (ctx : LowerCtx) (pre : List ANFBinding) (ra : List String) :
    ∀ (ss : List Stmt),
      let r1 := lowerStmts { ctx with bindings := pre ++ ctx.bindings } ss ra
      let r2 := lowerStmts ctx ss ra
      r1.nextTemp = r2.nextTemp ∧
      r1.params = r2.params ∧
      r1.locals = r2.locals ∧
      r1.bindings = pre ++ r2.bindings
  | [] => ⟨rfl, rfl, rfl, rfl⟩
  | st :: rest => by
      unfold lowerStmts
      have h1 := lowerStmt_append ctx pre (stmtsReads rest ++ ra) st
      dsimp only at h1 ⊢
      obtain ⟨hT1, hP1, hL1, hB1⟩ := h1
      have hEq1 : lowerStmt { ctx with bindings := pre ++ ctx.bindings } st (stmtsReads rest ++ ra) =
          { lowerStmt ctx st (stmtsReads rest ++ ra) with bindings := pre ++ (lowerStmt ctx st (stmtsReads rest ++ ra)).bindings } := by
        cases hC1 : lowerStmt { ctx with bindings := pre ++ ctx.bindings } st (stmtsReads rest ++ ra)
        cases hC2 : lowerStmt ctx st (stmtsReads rest ++ ra)
        simp_all
      rw [hEq1]
      exact lowerStmts_append (lowerStmt ctx st (stmtsReads rest ++ ra)) pre ra rest
end

/-! ## 3. Multi-Result Merge Tail Preservation & State Refinement -/

private def mergeSnapsFrom (off : Nat) : List String → List ANFBinding
  | [] => []
  | r :: rs => ⟨mergeTempName off, .loadConst (.refAlias r), none⟩ :: mergeSnapsFrom (off + 1) rs

private def mergeRebindsFrom (off : Nat) : List String → List ANFBinding
  | [] => []
  | r :: rs => ⟨r, .loadConst (.refAlias (mergeTempName off)), none⟩ :: mergeRebindsFrom (off + 1) rs

private theorem mapIdx_go_snaps (rs : List String) (acc : Array ANFBinding) :
    List.mapIdx.go (fun idx r => ⟨mergeTempName idx, .loadConst (.refAlias r), none⟩) rs acc =
      acc.toList ++ mergeSnapsFrom acc.size rs := by
  induction rs generalizing acc with
  | nil => simp [List.mapIdx.go, mergeSnapsFrom]
  | cons r rs ih =>
      simp only [List.mapIdx.go, mergeSnapsFrom]
      rw [ih]
      simp [List.append_assoc]

private theorem mapIdx_go_rebinds (rs : List String) (acc : Array ANFBinding) :
    List.mapIdx.go (fun idx r => ⟨r, .loadConst (.refAlias (mergeTempName idx)), none⟩) rs acc =
      acc.toList ++ mergeRebindsFrom acc.size rs := by
  induction rs generalizing acc with
  | nil => simp [List.mapIdx.go, mergeRebindsFrom]
  | cons r rs ih =>
      simp only [List.mapIdx.go, mergeRebindsFrom]
      rw [ih]
      simp [List.append_assoc]

private theorem emitMergeTail_eq (rs : List String) :
    emitMergeTail rs = mergeSnapsFrom 0 rs ++ mergeRebindsFrom 0 rs := by
  unfold emitMergeTail List.mapIdx
  rw [mapIdx_go_snaps, mapIdx_go_rebinds]
  simp

private theorem evalBindingsPFuel_mergeSnaps (fuel : Nat) (ms : List ANFMethod) :
    ∀ (off : Nat) (rs : List String) (s : State),
      (∀ r ∈ rs, isSafeUserName r = true) →
      (∀ r ∈ rs, (s.lookupBinding r).isSome = true) →
      (∀ r ∈ rs, s.shadowedIters.contains r = false) →
      ∃ s',
        evalBindingsPFuel fuel ms s (mergeSnapsFrom off rs) = .ok s' ∧
        s'.params = s.params ∧
        s'.props = s.props ∧
        s'.shadowedIters.Sublist s.shadowedIters ∧
        (∀ x, isSafeUserName x = true → s'.lookupBinding x = s.lookupBinding x) ∧
        (∀ k, s'.lookupBinding (tempName k) = s.lookupBinding (tempName k)) ∧
        (∀ j, j < off → s'.lookupBinding (mergeTempName j) = s.lookupBinding (mergeTempName j)) ∧
        (∀ (i : Nat) (r : String), rs[i]? = some r →
          s'.lookupBinding (mergeTempName (off + i)) = s.lookupBinding r ∧
          s'.shadowedIters.contains (mergeTempName (off + i)) = false)
  | _, [], s, _, _, _ =>
      ⟨s, by rw [mergeSnapsFrom, evalBindingsPFuel.eq_1], rfl, rfl, List.Sublist.refl _,
       fun _ _ => rfl, fun _ => rfl, fun _ _ => rfl, fun _ _ h => by simp at h⟩
  | off, r :: rs, s, hSafe, hBound, hNoSh => by
      have hRSafe : isSafeUserName r = true := hSafe r (by simp)
      obtain ⟨vr, hVr⟩ := Option.isSome_iff_exists.mp (hBound r (by simp))
      have hLookR : lookupRef s r = .ok vr := lookupRef_of_lookupBinding hVr (hNoSh r (by simp))
      let s1 := s.addBinding (mergeTempName off) vr
      have hSub1 : s1.shadowedIters.Sublist s.shadowedIters := List.filter_sublist
      have hEv1 : evalValuePFuel fuel ms s (.loadConst (.refAlias r)) = .ok (vr, s) := by
        unfold evalValuePFuel evalValue; simp [hLookR, Bind.bind, Except.bind, Pure.pure, Except.pure]
      have hSafe1 : ∀ x, isSafeUserName x = true → s1.lookupBinding x = s.lookupBinding x :=
        fun x hx => lookupBinding_addBinding_ne s vr (mergeTempName_ne_of_safe hx)
      have hBound1 : ∀ x ∈ rs, (s1.lookupBinding x).isSome = true := by
        intro x hx
        rw [hSafe1 x (hSafe x (by simp [hx]))]
        exact hBound x (by simp [hx])
      have hNoSh1 : ∀ x ∈ rs, s1.shadowedIters.contains x = false :=
        fun x hx => State.contains_eq_false_of_sublist hSub1 (hNoSh x (by simp [hx]))
      obtain ⟨s', hEvR, hP, hPr, hSubR, hSfR, hTmpR, hMltR, hMiR⟩ :=
        evalBindingsPFuel_mergeSnaps fuel ms (off + 1) rs s1
          (fun x hx => hSafe x (by simp [hx])) hBound1 hNoSh1
      refine ⟨s', ?_, hP, hPr, hSubR.trans hSub1, ?_, ?_, ?_, ?_⟩
      · unfold mergeSnapsFrom
        rw [evalBindingsPFuel.eq_2, hEv1]
        simpa [Bind.bind, Except.bind, s1] using hEvR
      · intro x hx
        exact (hSfR x hx).trans (hSafe1 x hx)
      · intro k
        exact (hTmpR k).trans (lookupBinding_addBinding_ne s vr (Ne.symm (tempName_ne_mergeTempName k off)))
      · intro j hj
        exact (hMltR j (by omega)).trans (lookupBinding_addBinding_ne s vr (mergeTempName_ne_of_lt hj))
      · intro i x hi
        cases i with
        | zero =>
            simp only [List.getElem?_cons_zero, Option.some.injEq] at hi; subst hi
            have hAt := hMltR off (by omega)
            simp only [Nat.add_zero]
            exact ⟨by rw [hAt, lookupBinding_addBinding_self, hVr],
              State.contains_eq_false_of_sublist hSubR (State.shadowedIters_contains_addBinding_self s _ vr)⟩
        | succ i' =>
            simp only [List.getElem?_cons_succ] at hi
            have hAt := hMiR i' x hi
            have hIdx : off + (i' + 1) = off + 1 + i' := by omega
            rw [hIdx]
            exact ⟨by rw [hAt.1, hSafe1 x (hSafe x (by simp [List.mem_of_getElem? hi]))], hAt.2⟩

private theorem evalBindingsPFuel_mergeRebinds (fuel : Nat) (ms : List ANFMethod) :
    ∀ (off : Nat) (rs : List String) (s s0 : State),
      (∀ r ∈ rs, isSafeUserName r = true) →
      (∀ x, isSafeUserName x = true → s.lookupBinding x = s0.lookupBinding x) →
      (∀ (i : Nat) (r : String), rs[i]? = some r →
        s.lookupBinding (mergeTempName (off + i)) = s0.lookupBinding r ∧
        (s0.lookupBinding r).isSome = true ∧
        s.shadowedIters.contains (mergeTempName (off + i)) = false) →
      ∃ s',
        evalBindingsPFuel fuel ms s (mergeRebindsFrom off rs) = .ok s' ∧
        s'.params = s.params ∧
        s'.props = s.props ∧
        s'.shadowedIters.Sublist s.shadowedIters ∧
        (∀ x, isSafeUserName x = true → s'.lookupBinding x = s0.lookupBinding x) ∧
        (∀ k, s'.lookupBinding (tempName k) = s.lookupBinding (tempName k))
  | _, [], s, _, _, hSf, _ =>
      ⟨s, by rw [mergeRebindsFrom, evalBindingsPFuel.eq_1], rfl, rfl, List.Sublist.refl _, hSf, fun _ => rfl⟩
  | off, r :: rs, s, s0, hSafe, hSf, hSnap => by
      have hRSafe : isSafeUserName r = true := hSafe r (by simp)
      have hSnap0 := hSnap 0 r (by simp)
      simp only [Nat.add_zero] at hSnap0
      obtain ⟨vr, hVr0⟩ := Option.isSome_iff_exists.mp hSnap0.2.1
      have hM0 : s.lookupBinding (mergeTempName off) = some vr := hSnap0.1.trans hVr0
      have hLookM : lookupRef s (mergeTempName off) = .ok vr := lookupRef_of_lookupBinding hM0 hSnap0.2.2
      let s1 := s.addBinding r vr
      have hSub1 : s1.shadowedIters.Sublist s.shadowedIters := List.filter_sublist
      have hEv1 : evalValuePFuel fuel ms s (.loadConst (.refAlias (mergeTempName off))) = .ok (vr, s) := by
        unfold evalValuePFuel evalValue; simp [hLookM, Bind.bind, Except.bind, Pure.pure, Except.pure]
      have hSf1 : ∀ x, isSafeUserName x = true → s1.lookupBinding x = s0.lookupBinding x := by
        intro x hx
        by_cases hEq : r = x
        · subst hEq; rw [lookupBinding_addBinding_self, hVr0]
        · exact (lookupBinding_addBinding_ne s vr hEq).trans (hSf x hx)
      have hSnap1 : ∀ (i : Nat) (x : String), rs[i]? = some x →
          s1.lookupBinding (mergeTempName (off + 1 + i)) = s0.lookupBinding x ∧
          (s0.lookupBinding x).isSome = true ∧
          s1.shadowedIters.contains (mergeTempName (off + 1 + i)) = false := by
        intro i x hi
        have hIdx : off + 1 + i = off + (i + 1) := by omega
        have h0 := hSnap (i + 1) x (by simpa using hi)
        rw [hIdx]
        exact ⟨(lookupBinding_addBinding_ne s vr (Ne.symm (mergeTempName_ne_of_safe hRSafe))).trans h0.1,
          h0.2.1, State.contains_eq_false_of_sublist hSub1 h0.2.2⟩
      obtain ⟨s', hEvR, hP, hPr, hSubR, hSfR, hTmpR⟩ :=
        evalBindingsPFuel_mergeRebinds fuel ms (off + 1) rs s1 s0
          (fun x hx => hSafe x (by simp [hx])) hSf1 hSnap1
      refine ⟨s', ?_, hP, hPr, hSubR.trans hSub1, hSfR, ?_⟩
      · unfold mergeRebindsFrom
        rw [evalBindingsPFuel.eq_2, hEv1]
        simpa [Bind.bind, Except.bind, s1] using hEvR
      · intro k
        exact (hTmpR k).trans (lookupBinding_addBinding_ne s vr (Ne.symm (tempName_ne_of_safe hRSafe)))

theorem evalBindingsPFuel_emitMergeTail (fuel : Nat) (ms : List ANFMethod)
    (rs : List String) (s : State)
    (hSafe : ∀ r ∈ rs, isSafeUserName r = true)
    (hBound : ∀ r ∈ rs, (s.lookupBinding r).isSome = true)
    (hNoSh : ∀ r ∈ rs, s.shadowedIters.contains r = false) :
    ∃ s',
      evalBindingsPFuel fuel ms s (emitMergeTail rs) = .ok s' ∧
      s'.params = s.params ∧
      s'.props = s.props ∧
      s'.shadowedIters.Sublist s.shadowedIters ∧
      (∀ x, isSafeUserName x = true → s'.lookupBinding x = s.lookupBinding x) ∧
      (∀ k, s'.lookupBinding (tempName k) = s.lookupBinding (tempName k)) := by
  rw [emitMergeTail_eq, evalBindingsPFuel_append]
  obtain ⟨s1, hEv1, hP1, hPr1, hSub1, hSf1, hTmp1, _, hSnap1⟩ :=
    evalBindingsPFuel_mergeSnaps fuel ms 0 rs s hSafe hBound hNoSh
  obtain ⟨s2, hEv2, hP2, hPr2, hSub2, hSf2, hTmp2⟩ :=
    evalBindingsPFuel_mergeRebinds fuel ms 0 rs s1 s hSafe hSf1 (fun i r hi =>
      ⟨(hSnap1 i r hi).1, hBound r (List.mem_of_getElem? hi), (hSnap1 i r hi).2⟩)
  exact ⟨s2, by rw [hEv1]; exact hEv2, hP2.trans hP1, hPr2.trans hPr1, hSub2.trans hSub1, hSf2,
    fun k => (hTmp2 k).trans (hTmp1 k)⟩

private theorem evalValue_txCtx_eq (s s' : State) (v : ANFValue) (val : Value)
    (hNN : (match v with | .ifVal _ _ _ _ | .loop _ _ _ _ _ => false | _ => true) = true)
    (h : evalValue s v = .ok (val, s')) : s'.txCtx = s.txCtx ∧ s'.shadowedIters = s.shadowedIters := by
  cases v with
  | ifVal _ _ _ _ | loop _ _ _ _ _ => simp at hNN
  | loadParam nm =>
      unfold evalValue at h
      cases hL : s.lookupParam nm with | none => rw [hL] at h; cases h | some _ => rw [hL] at h; injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩
  | loadProp nm =>
      unfold evalValue at h
      cases hL : s.lookupProp nm with | none => rw [hL] at h; cases h | some _ => rw [hL] at h; injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩
  | loadConst c =>
      cases c with
      | int _ | bool _ | bytes _ | thisRef => unfold evalValue at h; injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩
      | refAlias r =>
          unfold evalValue at h
          cases hL : lookupRef s r with | error _ => rw [hL] at h; cases h | ok _ => rw [hL] at h; simp only [Bind.bind, Except.bind, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
  | binOp op l r rt =>
      unfold evalValue at h
      cases h1 : lookupRef s l with | error _ => rw [h1] at h; cases h | ok lv =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : lookupRef s r with | error _ => rw [h2] at h; cases h | ok rv =>
      rw [h2] at h; dsimp only at h
      cases h3 : evalBinOp op lv rv rt with | error _ => rw [h3] at h; cases h | ok _ =>
      rw [h3] at h; simp only [pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
  | unaryOp op o rt =>
      unfold evalValue at h
      cases h1 : lookupRef s o with | error _ => rw [h1] at h; cases h | ok ov =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : evalUnaryOp op ov rt with | error _ => rw [h2] at h; cases h | ok _ =>
      rw [h2] at h; simp only [pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
  | call fn args =>
      unfold evalValue at h
      cases h1 : args.mapM (lookupRef s) with | error _ => rw [h1] at h; cases h | ok vs =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : callBuiltin? fn vs s.txCtx with | error _ => rw [h2] at h; cases h | ok opt =>
      rw [h2] at h; dsimp only at h
      cases opt with | none => cases h | some _ => injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩
  | methodCall _ _ _ => unfold evalValue at h; cases h
  | assert ref =>
      unfold evalValue at h
      cases h1 : lookupRef s ref with | error _ => rw [h1] at h; cases h | ok cv =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases cv with
      | vBool b => cases b with | false => cases h | true => injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩
      | _ => cases h
  | updateProp nm ref =>
      unfold evalValue at h
      cases h1 : lookupRef s ref with | error _ => rw [h1] at h; cases h | ok _ =>
      rw [h1] at h; simp only [Bind.bind, Except.bind, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
  | getStateScript | deserializeState _ | rawScript _ _ _ =>
      unfold evalValue at h; injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩
  | checkPreimage pre _ _ =>
      unfold evalValue at h
      cases h1 : lookupRef s pre with | error _ => rw [h1] at h; cases h | ok pv =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : pv.asBytes? with | none => rw [h2] at h; cases h | some _ => rw [h2] at h; injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩
  | addOutput sats sv _ =>
      rw [evalValue_addOutput_eq] at h
      simp only [Bind.bind, Except.bind] at h
      cases h1 : lookupIntP s sats with | error _ => rw [h1] at h; cases h | ok _ =>
      rw [h1] at h
      cases h2 : sv.mapM (lookupRef s) with | error _ => rw [h2] at h; cases h | ok _ =>
      rw [h2] at h; injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩
  | addRawOutput sats sb =>
      rw [evalValue_addRawOutput_eq] at h
      simp only [Bind.bind, Except.bind] at h
      cases h1 : lookupIntP s sats with | error _ => rw [h1] at h; cases h | ok _ =>
      rw [h1] at h
      cases h2 : lookupBytesP s sb with | error _ => rw [h2] at h; cases h | ok _ =>
      rw [h2] at h; injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩
  | addDataOutput sats sb =>
      rw [evalValue_addDataOutput_eq] at h
      simp only [Bind.bind, Except.bind] at h
      cases h1 : lookupIntP s sats with | error _ => rw [h1] at h; cases h | ok _ =>
      rw [h1] at h
      cases h2 : lookupBytesP s sb with | error _ => rw [h2] at h; cases h | ok _ =>
      rw [h2] at h; injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩
  | arrayLiteral elems =>
      unfold evalValue at h
      cases h1 : elems.mapM (lookupRef s) with | error _ => rw [h1] at h; cases h | ok _ =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      split at h <;> (injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩)

mutual
private theorem evalValuePFuel_txCtx_sublist (methods : List ANFMethod) :
    ∀ (fuel : Nat) (s s' : State) (v : ANFValue) (val : Value),
      evalValuePFuel fuel methods s v = .ok (val, s') →
      s'.txCtx = s.txCtx ∧ s'.shadowedIters.Sublist s.shadowedIters
  | fuel, s, s', .ifVal cond thn els _, val, h => by
      unfold evalValuePFuel at h; simp only [Bind.bind, Except.bind] at h
      cases hC : lookupRef s cond with
      | error _ => rw [hC] at h; cases h
      | ok cv =>
          rw [hC] at h
          cases cv with
          | vBool b =>
              cases b with
              | true =>
                  cases hT : evalBindingsPFuel fuel methods s thn with
                  | error _ => rw [hT] at h; cases h
                  | ok st =>
                      rw [hT] at h
                      have hTx := evalBindingsPFuel_txCtx_sublist methods fuel s st thn hT
                      cases hGL : thn.getLast? with
                      | none => simp [hGL] at h; rcases h with ⟨_, rfl⟩; exact hTx
                      | some lb =>
                          simp only [hGL] at h
                          cases hLk : st.lookupBinding lb.name <;> simp [hLk, pure, Except.pure] at h <;>
                            (rcases h with ⟨_, rfl⟩; exact hTx)
              | false =>
                  cases hE : evalBindingsPFuel fuel methods s els with
                  | error _ => rw [hE] at h; cases h
                  | ok se =>
                      rw [hE] at h
                      have hTx := evalBindingsPFuel_txCtx_sublist methods fuel s se els hE
                      cases hGL : els.getLast? with
                      | none => simp [hGL] at h; rcases h with ⟨_, rfl⟩; exact hTx
                      | some lb =>
                          simp only [hGL] at h
                          cases hLk : se.lookupBinding lb.name <;> simp [hLk, pure, Except.pure] at h <;>
                            (rcases h with ⟨_, rfl⟩; exact hTx)
          | _ => cases h
  | fuel, s, s', .loop cnt body iv start step, val, h => by
      unfold evalValuePFuel at h; simp only [Bind.bind, Except.bind] at h
      cases hL : runLoopPFuel fuel methods cnt body iv s start step with
      | error _ => rw [hL] at h; cases h
      | ok sl =>
          rw [hL] at h; simp only [pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h
          rcases h with ⟨_, rfl⟩
          exact runLoopPFuel_txCtx_sublist methods fuel cnt body iv s sl start step hL
  | 0, _, _, .methodCall _ _ _, _, h => by unfold evalValuePFuel at h; cases h
  | fuel' + 1, s, s', .methodCall _ method args, val, h => by
      unfold evalValuePFuel at h; simp only [Bind.bind, Except.bind] at h
      cases hM : lookupMethod methods method with
      | none => rw [hM] at h; cases h
      | some m =>
          rw [hM] at h; dsimp only at h
          cases hA : bindCallArgs s args (m.params.map (·.name)) with
          | error _ => rw [hA] at h; cases h
          | ok bp =>
              rw [hA] at h; dsimp only at h
              cases hB : evalBindingsPFuel fuel' methods _ m.body with
              | error _ => rw [hB] at h; cases h
              | ok calleeOut =>
                  rw [hB] at h; dsimp only at h
                  cases hGL : m.body.getLast? with
                  | none => simp [hGL] at h
                  | some b =>
                      simp only [hGL] at h
                      cases hLk : calleeOut.lookupBinding b.name with
                      | none => simp [hLk] at h
                      | some rv =>
                          simp only [hLk, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h
                          rcases h with ⟨_, rfl⟩; exact ⟨rfl, List.Sublist.refl _⟩
  | fuel, s, s', .loadParam nm, val, h => let r := evalValue_txCtx_eq s s' (.loadParam nm) val rfl (by unfold evalValuePFuel at h; exact h); ⟨r.1, r.2 ▸ List.Sublist.refl _⟩
  | fuel, s, s', .loadProp nm, val, h => let r := evalValue_txCtx_eq s s' (.loadProp nm) val rfl (by unfold evalValuePFuel at h; exact h); ⟨r.1, r.2 ▸ List.Sublist.refl _⟩
  | fuel, s, s', .loadConst c, val, h => let r := evalValue_txCtx_eq s s' (.loadConst c) val rfl (by unfold evalValuePFuel at h; exact h); ⟨r.1, r.2 ▸ List.Sublist.refl _⟩
  | fuel, s, s', .binOp op l r rt, val, h => let res := evalValue_txCtx_eq s s' (.binOp op l r rt) val rfl (by unfold evalValuePFuel at h; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | fuel, s, s', .unaryOp op o rt, val, h => let res := evalValue_txCtx_eq s s' (.unaryOp op o rt) val rfl (by unfold evalValuePFuel at h; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | fuel, s, s', .call fn args, val, h => let res := evalValue_txCtx_eq s s' (.call fn args) val rfl (by unfold evalValuePFuel at h; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | fuel, s, s', .assert ref, val, h => let res := evalValue_txCtx_eq s s' (.assert ref) val rfl (by unfold evalValuePFuel at h; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | fuel, s, s', .updateProp nm ref, val, h => let res := evalValue_txCtx_eq s s' (.updateProp nm ref) val rfl (by unfold evalValuePFuel at h; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | fuel, s, s', .getStateScript, val, h => let res := evalValue_txCtx_eq s s' .getStateScript val rfl (by unfold evalValuePFuel at h; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | fuel, s, s', .checkPreimage pre fl sig, val, h => let res := evalValue_txCtx_eq s s' (.checkPreimage pre fl sig) val rfl (by unfold evalValuePFuel at h; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | fuel, s, s', .deserializeState pre, val, h => let res := evalValue_txCtx_eq s s' (.deserializeState pre) val rfl (by unfold evalValuePFuel at h; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | fuel, s, s', .addOutput sats sv pre, val, h => let res := evalValue_txCtx_eq s s' (.addOutput sats sv pre) val rfl (by unfold evalValuePFuel at h; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | fuel, s, s', .addRawOutput sats sb, val, h => let res := evalValue_txCtx_eq s s' (.addRawOutput sats sb) val rfl (by unfold evalValuePFuel at h; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | fuel, s, s', .addDataOutput sats sb, val, h => let res := evalValue_txCtx_eq s s' (.addDataOutput sats sb) val rfl (by unfold evalValuePFuel at h; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | fuel, s, s', .arrayLiteral elems, val, h => let res := evalValue_txCtx_eq s s' (.arrayLiteral elems) val rfl (by unfold evalValuePFuel at h; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | fuel, s, s', .rawScript bs i o, val, h => let res := evalValue_txCtx_eq s s' (.rawScript bs i o) val rfl (by unfold evalValuePFuel at h; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
termination_by fuel _ _ v _ _ => (fuel, sizeOf v, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

private theorem evalBindingsPFuel_txCtx_sublist (methods : List ANFMethod) :
    ∀ (fuel : Nat) (s s' : State) (bs : List ANFBinding),
      evalBindingsPFuel fuel methods s bs = .ok s' →
      s'.txCtx = s.txCtx ∧ s'.shadowedIters.Sublist s.shadowedIters
  | _, s, s', [], h => by rw [evalBindingsPFuel.eq_1] at h; injection h with hEq; subst hEq; exact ⟨rfl, List.Sublist.refl _⟩
  | fuel, s, s', ⟨nm, val, loc⟩ :: rest, h => by
      rw [evalBindingsPFuel.eq_2] at h; simp only [Bind.bind, Except.bind] at h
      cases hV : evalValuePFuel fuel methods s val with
      | error _ => rw [hV] at h; cases h
      | ok p =>
          rw [hV] at h
          have h1 := evalValuePFuel_txCtx_sublist methods fuel s p.2 val p.1 hV
          have h2 := evalBindingsPFuel_txCtx_sublist methods fuel (p.2.addBinding nm p.1) s' rest h
          exact ⟨h2.1.trans h1.1, h2.2.trans (List.filter_sublist.trans h1.2)⟩
termination_by fuel _ _ bs _ => (fuel, sizeOf bs, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

private theorem runLoopPFuel_txCtx_sublist (methods : List ANFMethod) :
    ∀ (fuel rem : Nat) (body : List ANFBinding) (iv : String) (s s' : State) (cur step : Int),
      runLoopPFuel fuel methods rem body iv s cur step = .ok s' →
      s'.txCtx = s.txCtx ∧ s'.shadowedIters.Sublist s.shadowedIters
  | _, 0, _, _, s, s', _, _, h => by rw [runLoopPFuel.eq_1] at h; injection h with hEq; subst hEq; exact ⟨rfl, List.Sublist.refl _⟩
  | fuel, rem + 1, body, iv, s, s', cur, step, h => by
      rw [runLoopPFuel.eq_2] at h; simp only [Bind.bind, Except.bind] at h
      cases hB : evalBindingsPFuel fuel methods (s.enterLoopIter iv cur) body with
      | error _ => rw [hB] at h; cases h
      | ok sNext =>
          rw [hB] at h
          have h1 := evalBindingsPFuel_txCtx_sublist methods fuel (s.enterLoopIter iv cur) sNext body hB
          have h2 := runLoopPFuel_txCtx_sublist methods fuel rem body iv (sNext.exitLoopIter iv) s' (cur + step) step h
          exact ⟨h2.1.trans h1.1, h2.2.trans (State.sublist_erase_of_sublist_cons h1.2)⟩
termination_by fuel rem body _ _ _ _ _ _ => (fuel, sizeOf body, rem + 1)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))
end

private theorem evalBindingsPFuel_txCtx_eq (methods : List ANFMethod) (fuel : Nat)
    (s s' : State) (bs : List ANFBinding) (h : evalBindingsPFuel fuel methods s bs = .ok s') :
    s'.txCtx = s.txCtx :=
  (evalBindingsPFuel_txCtx_sublist methods fuel s s' bs h).1

private theorem evalBindingsPFuel_shadowedIters_sublist (methods : List ANFMethod) (fuel : Nat)
    (s s' : State) (bs : List ANFBinding) (h : evalBindingsPFuel fuel methods s bs = .ok s') :
    s'.shadowedIters.Sublist s.shadowedIters :=
  (evalBindingsPFuel_txCtx_sublist methods fuel s s' bs h).2

/-- State-refinement invariant between direct AST evaluation (`ASTState`) and
ANF evaluation (`ANF.Eval.State`). -/
structure StateRefines (params locals : List String)
    (ast : ASTState) (anf : State) : Prop where
  paramsEq         : anf.params = ast.params
  propsEq          : anf.props = ast.props
  localsEq         : ∀ x, x ∈ locals → anf.lookupBinding x = ast.lookupLocal x
  noExtraLocal     : ∀ x, x ∉ locals → ast.lookupLocal x = none
  localsBound      : ∀ x, x ∈ locals → (ast.lookupLocal x).isSome = true
  txCtxEq          : anf.txCtx = ast.txCtx
  shadowedNotLocal : ∀ x, x ∈ locals → anf.shadowedIters.contains x = false

private theorem find?_filter_key {α : Type} (p : String → Bool) (x : String) :
    ∀ (xs : List (String × α)),
      (xs.filter (fun kv => p kv.1)).find? (fun kv => kv.1 == x) =
        if p x then xs.find? (fun kv => kv.1 == x) else none
  | [] => by split <;> rfl
  | (k, v) :: rest => by
      simp only [List.filter_cons]
      by_cases hkx : k = x
      · subst hkx
        cases hpk : p k <;> simp [hpk, find?_filter_key p k rest]
      · have hNe : (k == x) = false := beq_false_of_ne hkx
        cases p k <;> simp [hNe, find?_filter_key p x rest]

private theorem ASTState.lookupLocal_restoreScope (after before : ASTState) (x : String) :
    (after.restoreScope before).lookupLocal x =
      if (before.lookupLocal x).isSome then after.lookupLocal x else none := by
  unfold ASTState.restoreScope ASTState.lookupLocal
  have h := find?_filter_key (fun k => (before.lookupLocal k).isSome) x after.locals
  change Option.map Prod.snd ((after.locals.filter (fun kv => (before.lookupLocal kv.1).isSome)).find? (fun kv => kv.1 == x)) =
    if (before.lookupLocal x).isSome then Option.map Prod.snd (after.locals.find? (fun kv => kv.1 == x)) else none
  rw [h]
  cases (before.lookupLocal x).isSome <;> rfl

private theorem lookupMethod_lowerContract (ms : List MethodAST) (name : String) :
    ANF.Eval.lookupMethod (ms.map lowerMethod) name = (lookupMethodAST ms name).map lowerMethod := by
  induction ms with
  | nil => rfl
  | cons m rest ih =>
      unfold ANF.Eval.lookupMethod lookupMethodAST at ih ⊢
      simp only [List.map_cons, List.find?_cons]
      have hName : (lowerMethod m).name = m.name := rfl
      rw [hName]
      cases (m.name == name) <;> simp [ih]

private theorem bindCallArgs_eq_bindASTArgs (s : State) :
    ∀ (refs : List String) (vs : List Value) (pns : List String),
      refs.mapM (lookupRef s) = .ok vs →
      bindCallArgs s refs pns = .ok (bindASTArgs vs pns)
  | [], vs, pns, hM => by
      simp only [List.mapM_nil, Pure.pure, Except.pure, Except.ok.injEq] at hM
      subst hM; cases pns <;> rfl
  | r :: rs, vs, [], hM => by
      simp only [List.mapM_cons, Bind.bind, Except.bind] at hM
      cases hR : lookupRef s r <;> simp [hR] at hM
      cases hRs : rs.mapM (lookupRef s) <;> simp [hRs, Pure.pure, Except.pure] at hM
      subst hM; rfl
  | r :: rs, vs, p :: ps, hM => by
      simp only [List.mapM_cons, Bind.bind, Except.bind] at hM
      cases hR : lookupRef s r with
      | error _ => simp [hR] at hM
      | ok v =>
          simp only [hR] at hM
          cases hRs : rs.mapM (lookupRef s) with
          | error _ => simp [hRs] at hM
          | ok vr =>
              simp only [hRs, Pure.pure, Except.pure, Except.ok.injEq] at hM
              subst hM
              unfold bindCallArgs bindASTArgs
              rw [hR]; simp only [Bind.bind, Except.bind]
              rw [bindCallArgs_eq_bindASTArgs s rs vr ps hRs]
              rfl

private def mkArrayBindingsFrom (off : Nat) : List Value → List (String × Value)
  | [] => []
  | v :: vs => (tempName off, v) :: mkArrayBindingsFrom (off + 1) vs

private def mkArrayRefsFrom (off : Nat) : List Value → List String
  | [] => []
  | _ :: vs => tempName off :: mkArrayRefsFrom (off + 1) vs

private theorem mapIdx_go_arrBs (vs : List Value) (acc : Array (String × Value)) :
    List.mapIdx.go (fun i v => (tempName i, v)) vs acc = acc.toList ++ mkArrayBindingsFrom acc.size vs := by
  induction vs generalizing acc with
  | nil => simp [List.mapIdx.go, mkArrayBindingsFrom]
  | cons v vs ih => simp only [List.mapIdx.go, mkArrayBindingsFrom]; rw [ih]; simp [List.append_assoc]

private theorem mapIdx_go_arrRs (vs : List Value) (acc : Array String) :
    List.mapIdx.go (fun i (_ : Value) => tempName i) vs acc = acc.toList ++ mkArrayRefsFrom acc.size vs := by
  induction vs generalizing acc with
  | nil => simp [List.mapIdx.go, mkArrayRefsFrom]
  | cons v vs ih => simp only [List.mapIdx.go, mkArrayRefsFrom]; rw [ih]; simp [List.append_assoc]

private theorem lookupRef_mkArrayFrom :
    ∀ (off : Nat) (vs : List Value) (pre : List (String × Value)),
      (∀ k, off ≤ k → pre.find? (fun kv => kv.1 == tempName k) = none) →
      (mkArrayRefsFrom off vs).mapM (lookupRef { bindings := pre ++ mkArrayBindingsFrom off vs }) = .ok vs
  | _, [], _, _ => rfl
  | off, v :: vs, pre, hPre => by
      have hFind0 : (pre ++ (tempName off, v) :: mkArrayBindingsFrom (off + 1) vs).find?
          (fun kv => kv.1 == tempName off) = some (tempName off, v) := by
        rw [List.find?_append, hPre off (Nat.le_refl off)]
        simp
      have hL0 : lookupRef { bindings := pre ++ mkArrayBindingsFrom off (v :: vs) } (tempName off) = .ok v := by
        apply lookupRef_of_lookupBinding
        · unfold State.lookupBinding
          simpa [mkArrayBindingsFrom] using congrArg (Option.map Prod.snd) hFind0
        · rfl
      have hPre1 : ∀ k, off + 1 ≤ k →
          (pre ++ [(tempName off, v)]).find? (fun kv => kv.1 == tempName k) = none := by
        intro k hk
        rw [List.find?_append, hPre k (by omega)]
        have hNe : (tempName off == tempName k) = false :=
          beq_false_of_ne (fun h => by have := tempName_inj h; omega)
        simp [hNe]
      have hTail := lookupRef_mkArrayFrom (off + 1) vs (pre ++ [(tempName off, v)]) hPre1
      have hEqBs : pre ++ mkArrayBindingsFrom off (v :: vs) =
          (pre ++ [(tempName off, v)]) ++ mkArrayBindingsFrom (off + 1) vs := by
        simp [mkArrayBindingsFrom, List.append_assoc]
      rw [hEqBs] at hL0 ⊢
      simp only [mkArrayRefsFrom, List.mapM_cons, hL0, Bind.bind, Except.bind]
      rw [hTail]; rfl

private theorem astArrayVal_eq_evalValue (s : State) (refs : List String) (vs : List Value)
    (hM : refs.mapM (lookupRef s) = .ok vs) :
    evalValue s (.arrayLiteral refs) = .ok (astArrayVal vs, s) := by
  have hMap0 : (vs.mapIdx (fun i _ => tempName i)).mapM
      (lookupRef { bindings := vs.mapIdx (fun i v => (tempName i, v)) }) = .ok vs := by
    unfold List.mapIdx
    rw [mapIdx_go_arrBs, mapIdx_go_arrRs]
    simpa using lookupRef_mkArrayFrom 0 vs [] (fun _ _ => rfl)
  unfold astArrayVal
  unfold evalValue
  simp only [hM, hMap0, Bind.bind, Except.bind]
  split <;> rfl

/-! ## 4. Main Compositional AST → ANF Lowering Soundness Theorem -/

mutual
theorem lowerExpr_shape (ctx : LowerCtx) :
    ∀ (e : Expr),
      let res := lowerExpr ctx e
      ctx.nextTemp ≤ res.2.nextTemp ∧
      res.2.params = ctx.params ∧
      res.2.locals = ctx.locals ∧
      ((∃ x ∈ ctx.locals, res.1 = x ∧ res.2.nextTemp = ctx.nextTemp ∧ res.2.bindings = ctx.bindings) ∨
       (∃ k, ctx.nextTemp ≤ k ∧ k < res.2.nextTemp ∧ res.1 = tempName k ∧
         ∃ lb, res.2.bindings.getLast? = some lb ∧ lb.name = tempName k))
  | .intLit _ | .boolLit _ | .bytesLit _ | .prop _ => by
      refine ⟨by simp [lowerExpr, LowerCtx.emitFresh], rfl, rfl, Or.inr ⟨ctx.nextTemp, Nat.le_refl _, by simp [lowerExpr, LowerCtx.emitFresh], rfl, ?_⟩⟩
      exact ⟨_, List.getLast?_concat, rfl⟩
  | .var nm => by
      unfold lowerExpr
      cases hC : ctx.locals.contains nm with
      | true =>
          exact ⟨Nat.le_refl _, rfl, rfl, Or.inl ⟨nm, List.contains_iff_mem.mp hC, rfl, rfl, rfl⟩⟩
      | false =>
          refine ⟨by simp [LowerCtx.emitFresh], rfl, rfl, Or.inr ⟨ctx.nextTemp, Nat.le_refl _, by simp [LowerCtx.emitFresh], rfl, ?_⟩⟩
          exact ⟨_, List.getLast?_concat, rfl⟩
  | .binOp op l r rt => by
      unfold lowerExpr
      have h1 := lowerExpr_shape ctx l
      have h2 := lowerExpr_shape (lowerExpr ctx l).2 r
      dsimp only at h1 h2 ⊢
      refine ⟨by simp [LowerCtx.emitFresh]; omega, by simp [LowerCtx.emitFresh, h2.2.1, h1.2.1], by simp [LowerCtx.emitFresh, h2.2.2.1, h1.2.2.1], Or.inr ?_⟩
      refine ⟨(lowerExpr (lowerExpr ctx l).2 r).2.nextTemp, by omega, by simp [LowerCtx.emitFresh], rfl, ?_⟩
      exact ⟨_, List.getLast?_concat, rfl⟩
  | .unaryOp op o rt => by
      unfold lowerExpr
      have h1 := lowerExpr_shape ctx o
      dsimp only at h1 ⊢
      refine ⟨by simp [LowerCtx.emitFresh]; omega, by simp [LowerCtx.emitFresh, h1.2.1], by simp [LowerCtx.emitFresh, h1.2.2.1], Or.inr ?_⟩
      refine ⟨(lowerExpr ctx o).2.nextTemp, by omega, by simp [LowerCtx.emitFresh], rfl, ?_⟩
      exact ⟨_, List.getLast?_concat, rfl⟩
  | .call func args => by
      unfold lowerExpr
      have h1 := lowerExprs_shape ctx args
      dsimp only at h1 ⊢
      refine ⟨by simp [LowerCtx.emitFresh]; omega, by simp [LowerCtx.emitFresh, h1.2.1], by simp [LowerCtx.emitFresh, h1.2.2], Or.inr ?_⟩
      refine ⟨(lowerExprs ctx args).2.nextTemp, by omega, by simp [LowerCtx.emitFresh], rfl, ?_⟩
      exact ⟨_, List.getLast?_concat, rfl⟩
  | .methodCall method args => by
      unfold lowerExpr
      have h1 := lowerExprs_shape ctx args
      dsimp only at h1 ⊢
      refine ⟨by simp [LowerCtx.emitFresh]; omega, by simp [LowerCtx.emitFresh, h1.2.1], by simp [LowerCtx.emitFresh, h1.2.2], Or.inr ?_⟩
      refine ⟨(lowerExprs ctx args).2.nextTemp + 1, by omega, by simp [LowerCtx.emitFresh], rfl, ?_⟩
      exact ⟨_, List.getLast?_concat, rfl⟩
  | .ternary c t e => by
      unfold lowerExpr
      have h1 := lowerExpr_shape ctx c
      dsimp only at h1 ⊢
      let ctx1 := (lowerExpr ctx c).2
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hT := lowerExpr_shape tInit t
      let tCtx := (lowerExpr tInit t).2
      let tCtx' := if tCtx.nextTemp > tInit.nextTemp then tCtx else (tCtx.emitFresh (.loadConst (.refAlias (lowerExpr tInit t).1))).2
      have hTLe : ctx1.nextTemp ≤ tCtx'.nextTemp := by
        dsimp only [tCtx']; split <;> simp [LowerCtx.emitFresh, tInit, tCtx] at hT ⊢ <;> omega
      let eInit : LowerCtx := { nextTemp := tCtx'.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hE := lowerExpr_shape eInit e
      let eCtx := (lowerExpr eInit e).2
      let eCtx' := if eCtx.nextTemp > eInit.nextTemp then eCtx else (eCtx.emitFresh (.loadConst (.refAlias (lowerExpr eInit e).1))).2
      have hELe : tCtx'.nextTemp ≤ eCtx'.nextTemp := by
        dsimp only [eCtx']; split <;> simp [LowerCtx.emitFresh, eInit, eCtx] at hE ⊢ <;> omega
      have hLeAll : ctx.nextTemp ≤ eCtx'.nextTemp := Nat.le_trans h1.1 (Nat.le_trans hTLe hELe)
      refine ⟨by simp only [LowerCtx.emitFresh]; change ctx.nextTemp ≤ eCtx'.nextTemp + 1; omega,
        by simp [LowerCtx.emitFresh, h1.2.1], by simp [LowerCtx.emitFresh, h1.2.2.1], Or.inr ?_⟩
      refine ⟨eCtx'.nextTemp, hLeAll, by simp only [LowerCtx.emitFresh]; change eCtx'.nextTemp < eCtx'.nextTemp + 1; omega, rfl, ?_⟩
      exact ⟨_, List.getLast?_concat, rfl⟩
  | .arrayLit elems => by
      unfold lowerExpr
      have h1 := lowerExprs_shape ctx elems
      dsimp only at h1 ⊢
      refine ⟨by simp [LowerCtx.emitFresh]; omega, by simp [LowerCtx.emitFresh, h1.2.1], by simp [LowerCtx.emitFresh, h1.2.2], Or.inr ?_⟩
      refine ⟨(lowerExprs ctx elems).2.nextTemp, by omega, by simp [LowerCtx.emitFresh], rfl, ?_⟩
      exact ⟨_, List.getLast?_concat, rfl⟩

theorem lowerExprs_shape (ctx : LowerCtx) :
    ∀ (es : List Expr),
      let res := lowerExprs ctx es
      ctx.nextTemp ≤ res.2.nextTemp ∧
      res.2.params = ctx.params ∧
      res.2.locals = ctx.locals
  | [] => ⟨Nat.le_refl _, rfl, rfl⟩
  | e :: es => by
      unfold lowerExprs
      have h1 := lowerExpr_shape ctx e
      have h2 := lowerExprs_shape (lowerExpr ctx e).2 es
      exact ⟨Nat.le_trans h1.1 h2.1, h2.2.1.trans h1.2.1, h2.2.2.trans h1.2.2.1⟩
end

theorem lowerExprs_refs_safe_or_lt (ctx : LowerCtx) (hLS : ∀ x ∈ ctx.locals, isSafeUserName x = true) :
    ∀ (es : List Expr), ∀ r ∈ (lowerExprs ctx es).1,
      isSafeUserName r = true ∨ ∃ k, r = tempName k ∧ k < (lowerExprs ctx es).2.nextTemp
  | [], _, hr => by cases hr
  | e :: es, r, hr => by
      unfold lowerExprs at hr ⊢
      have h1 := lowerExpr_shape ctx e
      have h2 := lowerExprs_shape (lowerExpr ctx e).2 es
      rcases List.mem_cons.mp hr with rfl | hrTail
      · rcases h1.2.2.2 with ⟨x, hx, hEq, _, _⟩ | ⟨k, _, hkLt, hEq, _⟩
        · exact Or.inl (hEq ▸ hLS x hx)
        · exact Or.inr ⟨k, hEq, Nat.lt_of_lt_of_le hkLt h2.1⟩
      · exact lowerExprs_refs_safe_or_lt (lowerExpr ctx e).2
          (fun x hx => hLS x (h1.2.2.1 ▸ hx)) es r hrTail

mutual
theorem lowerStmt_shape (ctx : LowerCtx) (ra : List String) :
    ∀ (st : Stmt),
      ctx.nextTemp ≤ (lowerStmt ctx st ra).nextTemp ∧
      (lowerStmt ctx st ra).params = ctx.params ∧
      (∀ x ∈ ctx.locals, x ∈ (lowerStmt ctx st ra).locals) ∧
      (∀ x ∈ (lowerStmt ctx st ra).locals, x ∈ ctx.locals ∨ x ∈ declaredNamesStmt st)
  | .varDecl nm init => by
      unfold lowerStmt
      have h := lowerExpr_shape ctx init
      refine ⟨h.1, h.2.1, fun x hx => by simp [LowerCtx.emitNamed, h.2.2.1, hx], ?_⟩
      intro x hx; simp only [LowerCtx.emitNamed, h.2.2.1, List.mem_cons] at hx
      rcases hx with rfl | hx
      · exact Or.inr (by simp [declaredNamesStmt])
      · exact Or.inl hx
  | .assign nm val => by
      unfold lowerStmt
      have h := lowerExpr_shape ctx val
      exact ⟨h.1, h.2.1, fun x hx => by simpa [LowerCtx.emitNamed, h.2.2.1] using hx,
        fun x hx => Or.inl (by simpa [LowerCtx.emitNamed, h.2.2.1] using hx)⟩
  | .assert cond => by
      unfold lowerStmt
      have h := lowerExpr_shape ctx cond
      exact ⟨by simp [LowerCtx.emitFresh]; omega, by simp [LowerCtx.emitFresh, h.2.1],
        fun x hx => by simpa [LowerCtx.emitFresh, h.2.2.1] using hx,
        fun x hx => Or.inl (by simpa [LowerCtx.emitFresh, h.2.2.1] using hx)⟩
  | .ifStmt cond thn els => by
      unfold lowerStmt
      have h := lowerExpr_shape ctx cond
      let ctx1 := (lowerExpr ctx cond).2
      have hT := lowerStmts_shape { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] } ra thn
      have hE := lowerStmts_shape { nextTemp := (lowerStmts { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] } thn ra).nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] } ra els
      dsimp only at h hT hE ⊢
      have hLeAll : ctx.nextTemp ≤ (lowerStmts { nextTemp := (lowerStmts { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] } thn ra).nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] } els ra).nextTemp :=
        Nat.le_trans h.1 (Nat.le_trans hT.1 hE.1)
      refine ⟨by simp only [LowerCtx.emitFresh]; exact Nat.le_succ_of_le hLeAll, by simp [LowerCtx.emitFresh, h.2.1],
        fun x hx => by simpa [LowerCtx.emitFresh, h.2.2.1] using hx,
        fun x hx => Or.inl (by simpa [LowerCtx.emitFresh, h.2.2.1] using hx)⟩
  | .forLoop iv start count step body => by
      unfold lowerStmt
      have hB := lowerStmts_shape { nextTemp := ctx.nextTemp, params := iv :: ctx.params, locals := ctx.locals, bindings := [] } (stmtsReads body ++ ra) body
      dsimp only at hB ⊢
      exact ⟨by simp [LowerCtx.emitFresh]; omega, rfl, fun x hx => hx, fun x hx => Or.inl hx⟩
  | .exprStmt e => by
      unfold lowerStmt
      have h := lowerExpr_shape ctx e
      exact ⟨h.1, h.2.1, fun x hx => by simpa [h.2.2.1] using hx,
        fun x hx => Or.inl (by simpa [h.2.2.1] using hx)⟩
  | .returnStmt e => by
      unfold lowerStmt
      have h := lowerExpr_shape ctx e
      by_cases hGt : (lowerExpr ctx e).2.nextTemp > ctx.nextTemp
      · simp only [hGt, ↓reduceIte]
        exact ⟨h.1, h.2.1, fun x hx => by simpa [h.2.2.1] using hx,
          fun x hx => Or.inl (by simpa [h.2.2.1] using hx)⟩
      · simp only [hGt, ↓reduceIte]
        exact ⟨by simp [LowerCtx.emitFresh]; omega, by simp [LowerCtx.emitFresh, h.2.1],
          fun x hx => by simpa [LowerCtx.emitFresh, h.2.2.1] using hx,
          fun x hx => Or.inl (by simpa [LowerCtx.emitFresh, h.2.2.1] using hx)⟩
  | .rawScript bytes inA outA => by
      unfold lowerStmt
      exact ⟨by simp [LowerCtx.emitFresh], rfl, fun x hx => hx, fun x hx => Or.inl hx⟩

theorem lowerStmts_shape (ctx : LowerCtx) (ra : List String) :
    ∀ (ss : List Stmt),
      ctx.nextTemp ≤ (lowerStmts ctx ss ra).nextTemp ∧
      (lowerStmts ctx ss ra).params = ctx.params ∧
      (∀ x ∈ ctx.locals, x ∈ (lowerStmts ctx ss ra).locals) ∧
      (∀ x ∈ (lowerStmts ctx ss ra).locals, x ∈ ctx.locals ∨ x ∈ declaredNamesStmts ss)
  | [] => ⟨Nat.le_refl _, rfl, fun _ h => h, fun _ h => Or.inl h⟩
  | st :: rest => by
      unfold lowerStmts
      have h1 := lowerStmt_shape ctx (stmtsReads rest ++ ra) st
      have h2 := lowerStmts_shape (lowerStmt ctx st (stmtsReads rest ++ ra)) ra rest
      refine ⟨Nat.le_trans h1.1 h2.1, h2.2.1.trans h1.2.1,
        fun x hx => h2.2.2.1 x (h1.2.2.1 x hx), ?_⟩
      intro x hx
      rcases h2.2.2.2 x hx with hx1 | hx2
      · rcases h1.2.2.2 x hx1 with hx0 | hxS
        · exact Or.inl hx0
        · exact Or.inr (by simp [declaredNamesStmts, hxS])
      · exact Or.inr (by simp [declaredNamesStmts, hx2])
end

private theorem evalStmtsFuel_returnStmt_last_some (ms : List MethodAST) (fuel : Nat) :
    ∀ (ss : List Stmt) (s : ASTState) (retOpt : Option Value) (s' : ASTState) (e : Expr),
      ss.getLast? = some (.returnStmt e) →
      evalStmtsFuel ms fuel s ss = .ok (retOpt, s') →
      retOpt.isSome = true
  | [], _, _, _, _, hGL, _ => by simp at hGL
  | [st], s, retOpt, s', e, hGL, hEv => by
      simp only [List.getLast?_singleton, Option.some.injEq] at hGL; subst hGL
      unfold evalStmtsFuel evalStmtFuel at hEv
      cases hE : evalExprFuel ms fuel s e <;> simp [hE, Bind.bind, Except.bind] at hEv
      rcases hEv with ⟨rfl, _⟩; rfl
  | st :: st2 :: rest, s, retOpt, s', e, hGL, hEv => by
      have hGL2 : (st2 :: rest).getLast? = some (.returnStmt e) := by simpa using hGL
      unfold evalStmtsFuel at hEv
      cases h1 : evalStmtFuel ms fuel s st with
      | error _ => simp [h1, Bind.bind, Except.bind] at hEv
      | ok r1 =>
          simp only [h1, Bind.bind, Except.bind] at hEv
          exact evalStmtsFuel_returnStmt_last_some ms fuel (st2 :: rest) r1.2 retOpt s' e hGL2 hEv

set_option maxHeartbeats 400000 in
mutual
/-- Core mutual soundness theorem: AST evaluation agrees with ANF evaluation of
`lowerContract c` across expressions, argument lists, statements, statement
sequences, and bounded `for` loops up to arbitrary call depth `fuel`. -/
theorem evalExpr_lowerExpr_eq (c : ContractAST) (hWF : checkContractASTWF c = true) :
    ∀ (fuel : Nat) (ctx : LowerCtx) (ast : ASTState) (anf : State) (e : Expr),
      ctx.bindings = [] →
      StateRefines ctx.params ctx.locals ast anf →
      checkExprWF c.methods ctx.params ctx.locals e = true →
      (∀ p ∈ ctx.params, isSafeUserName p = true) →
      (∀ x ∈ ctx.locals, isSafeUserName x = true) →
      let (ref, ctx') := lowerExpr ctx e
      match evalExprFuel c.methods fuel ast e with
      | .error _ =>
          ∃ err, evalBindingsPFuel fuel (lowerContract c).methods anf ctx'.bindings = .error err
      | .ok v =>
          ∃ anf',
            evalBindingsPFuel fuel (lowerContract c).methods anf ctx'.bindings = .ok anf' ∧
            anf'.params = anf.params ∧
            anf'.props = anf.props ∧
            (∀ nm, isSafeUserName nm = true → anf'.lookupBinding nm = anf.lookupBinding nm) ∧
            (∀ k, k < ctx.nextTemp → anf'.lookupBinding (tempName k) = anf.lookupBinding (tempName k)) ∧
            anf'.lookupBinding ref = some v ∧
            anf'.shadowedIters.contains ref = false
  | fuel, ctx, ast, anf, .intLit i, hEmpty, _, _, _, _ => by
      simp only [lowerExpr, LowerCtx.emitFresh, hEmpty, List.nil_append, evalExprFuel]
      refine ⟨anf.addBinding (tempName ctx.nextTemp) (.vBigint i), ?_, rfl, rfl,
        fun nm hNm => lookupBinding_addBinding_ne anf _ (tempName_ne_of_safe hNm),
        fun k hk => lookupBinding_addBinding_ne anf _ (tempName_ne_of_lt hk),
        lookupBinding_addBinding_self anf _ _,
        State.shadowedIters_contains_addBinding_self anf _ _⟩
      rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
      simp [Bind.bind, Except.bind, evalBindingsPFuel.eq_1]
  | fuel, ctx, ast, anf, .boolLit b, hEmpty, _, _, _, _ => by
      simp only [lowerExpr, LowerCtx.emitFresh, hEmpty, List.nil_append, evalExprFuel]
      refine ⟨anf.addBinding (tempName ctx.nextTemp) (.vBool b), ?_, rfl, rfl,
        fun nm hNm => lookupBinding_addBinding_ne anf _ (tempName_ne_of_safe hNm),
        fun k hk => lookupBinding_addBinding_ne anf _ (tempName_ne_of_lt hk),
        lookupBinding_addBinding_self anf _ _,
        State.shadowedIters_contains_addBinding_self anf _ _⟩
      rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
      simp [Bind.bind, Except.bind, evalBindingsPFuel.eq_1]
  | fuel, ctx, ast, anf, .bytesLit bs, hEmpty, _, _, _, _ => by
      simp only [lowerExpr, LowerCtx.emitFresh, hEmpty, List.nil_append, evalExprFuel]
      refine ⟨anf.addBinding (tempName ctx.nextTemp) (.vBytes bs), ?_, rfl, rfl,
        fun nm hNm => lookupBinding_addBinding_ne anf _ (tempName_ne_of_safe hNm),
        fun k hk => lookupBinding_addBinding_ne anf _ (tempName_ne_of_lt hk),
        lookupBinding_addBinding_self anf _ _,
        State.shadowedIters_contains_addBinding_self anf _ _⟩
      rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
      simp [Bind.bind, Except.bind, evalBindingsPFuel.eq_1]
  | fuel, ctx, ast, anf, .var nm, hEmpty, hRef, hE, _, _ => by
      simp only [checkExprWF, Bool.and_eq_true, Bool.or_eq_true, List.contains_iff_mem] at hE
      obtain ⟨hNmSafe, hMem⟩ := hE
      unfold lowerExpr
      by_cases hLoc : ctx.locals.contains nm = true
      · simp only [hLoc, ↓reduceIte, hEmpty]
        have hMemL : nm ∈ ctx.locals := List.contains_iff_mem.mp hLoc
        obtain ⟨v, hLv⟩ := Option.isSome_iff_exists.mp (hRef.localsBound nm hMemL)
        have hAnfL : anf.lookupBinding nm = some v := (hRef.localsEq nm hMemL).trans hLv
        unfold evalExprFuel
        simp only [hLv]
        exact ⟨anf, by rw [evalBindingsPFuel.eq_1], rfl, rfl, fun _ _ => rfl, fun _ _ => rfl, hAnfL,
          hRef.shadowedNotLocal nm hMemL⟩
      · have hLocF : ctx.locals.contains nm = false := Bool.eq_false_iff.mpr hLoc
        have hNotL : nm ∉ ctx.locals := fun h => hLoc (List.contains_iff_mem.mpr h)
        have hMemP : nm ∈ ctx.params := by
          rcases hMem with hL | hP
          · exact absurd hL hNotL
          · exact hP
        have hNoLoc : ast.lookupLocal nm = none := hRef.noExtraLocal nm hNotL
        simp only [hLocF, Bool.false_eq_true, ↓reduceIte, LowerCtx.emitFresh, hEmpty, List.nil_append]
        unfold evalExprFuel
        simp only [hNoLoc]
        have hPEq : anf.lookupParam nm = ast.lookupParam nm := by
          unfold State.lookupParam ASTState.lookupParam; rw [hRef.paramsEq]
        cases hP : ast.lookupParam nm with
        | none =>
            refine ⟨.unboundName nm, ?_⟩
            rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
            rw [hPEq, hP]; rfl
        | some v =>
            refine ⟨anf.addBinding (tempName ctx.nextTemp) v, ?_, rfl, rfl,
              fun x hx => lookupBinding_addBinding_ne anf v (tempName_ne_of_safe hx),
              fun k hk => lookupBinding_addBinding_ne anf v (tempName_ne_of_lt hk),
              lookupBinding_addBinding_self anf _ v,
              State.shadowedIters_contains_addBinding_self anf _ v⟩
            rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
            rw [hPEq, hP]; simp [Bind.bind, Except.bind, evalBindingsPFuel.eq_1]
  | fuel, ctx, ast, anf, .prop nm, hEmpty, hRef, _, _, _ => by
      simp only [lowerExpr, LowerCtx.emitFresh, hEmpty, List.nil_append]
      unfold evalExprFuel
      have hPrEq : anf.lookupProp nm = ast.lookupProp nm := by
        unfold State.lookupProp ASTState.lookupProp; rw [hRef.propsEq]
      cases hP : ast.lookupProp nm with
      | none =>
          refine ⟨.unboundProperty nm, ?_⟩
          rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
          rw [hPrEq, hP]; rfl
      | some v =>
          refine ⟨anf.addBinding (tempName ctx.nextTemp) v, ?_, rfl, rfl,
            fun x hx => lookupBinding_addBinding_ne anf v (tempName_ne_of_safe hx),
            fun k hk => lookupBinding_addBinding_ne anf v (tempName_ne_of_lt hk),
            lookupBinding_addBinding_self anf _ v,
            State.shadowedIters_contains_addBinding_self anf _ v⟩
          rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
          rw [hPrEq, hP]; simp [Bind.bind, Except.bind, evalBindingsPFuel.eq_1]
  | fuel, ctx, ast, anf, .binOp op l r rt, hEmpty, hRef, hE, hPS, hLS => by
      simp only [checkExprWF, Bool.and_eq_true] at hE
      obtain ⟨hEl, hEr⟩ := hE
      unfold lowerExpr
      have hShL := lowerExpr_shape ctx l
      let lRef := (lowerExpr ctx l).1
      let ctx1 := (lowerExpr ctx l).2
      let ctx1Nil : LowerCtx := { ctx1 with bindings := [] }
      have hAppR := lowerExpr_append ctx1Nil ctx1.bindings r
      have hCtx1Eq : { ctx1Nil with bindings := ctx1.bindings ++ ctx1Nil.bindings } = ctx1 :=
        LowerCtx.with_bindings_nil ctx1
      rw [hCtx1Eq] at hAppR
      have hShR := lowerExpr_shape ctx1Nil r
      have hIH1 := evalExpr_lowerExpr_eq c hWF fuel ctx ast anf l hEmpty hRef hEl hPS hLS
      dsimp only [lRef, ctx1] at hShL hAppR hIH1 ⊢
      unfold evalExprFuel
      cases hEvL : evalExprFuel c.methods fuel ast l with
      | error eL =>
          rw [hEvL] at hIH1
          obtain ⟨err, hErr1⟩ := hIH1
          refine ⟨err, ?_⟩
          simp only [LowerCtx.emitFresh, hAppR.2.2.2.2, List.append_assoc, evalBindingsPFuel_append, hErr1, Bind.bind, Except.bind]
      | ok lv =>
          rw [hEvL] at hIH1
          obtain ⟨anf1, hEv1, hP1, hPr1, hSf1, hTmp1, hLk1, hShL1⟩ := hIH1
          have hRef1 : StateRefines ctx1Nil.params ctx1Nil.locals ast anf1 := by
            have hp : ctx1Nil.params = ctx.params := hShL.2.1
            have hl : ctx1Nil.locals = ctx.locals := hShL.2.2.1
            rw [hp, hl]
            exact ⟨hP1.trans hRef.paramsEq, hPr1.trans hRef.propsEq,
              fun x hx => (hSf1 x (hLS x hx)).trans (hRef.localsEq x hx),
              hRef.noExtraLocal, hRef.localsBound,
              (evalBindingsPFuel_txCtx_eq _ fuel anf anf1 _ hEv1).trans hRef.txCtxEq,
              fun x hx => State.contains_eq_false_of_sublist (evalBindingsPFuel_shadowedIters_sublist _ fuel anf anf1 _ hEv1) (hRef.shadowedNotLocal x hx)⟩
          have hIH2 := evalExpr_lowerExpr_eq c hWF fuel ctx1Nil ast anf1 r rfl hRef1
            (by rw [show ctx1Nil.params = ctx.params from hShL.2.1, show ctx1Nil.locals = ctx.locals from hShL.2.2.1]; exact hEr)
            (by rw [show ctx1Nil.params = ctx.params from hShL.2.1]; exact hPS)
            (by rw [show ctx1Nil.locals = ctx.locals from hShL.2.2.1]; exact hLS)
          simp only [Bind.bind, Except.bind]
          cases hEvR : evalExprFuel c.methods fuel ast r with
          | error eR =>
              rw [hEvR] at hIH2
              obtain ⟨err, hErr2⟩ := hIH2
              refine ⟨err, ?_⟩
              simp only [LowerCtx.emitFresh, hAppR.2.2.2.2, List.append_assoc, evalBindingsPFuel_append, hEv1, hErr2, Bind.bind, Except.bind]
          | ok rv =>
              rw [hEvR] at hIH2
              dsimp only
              obtain ⟨anf2, hEv2, hP2, hPr2, hSf2, hTmp2, hLk2, hShR2⟩ := hIH2
              have hLkL2 : anf2.lookupBinding lRef = some lv := by
                rcases hShL.2.2.2 with ⟨x, hxL, hEq, _, _⟩ | ⟨k, _, hkLt, hEq, _⟩
                · dsimp only [lRef]; rw [hEq, hSf2 x (hLS x hxL), ← hEq]; exact hLk1
                · dsimp only [lRef]; rw [hEq, hTmp2 k hkLt, ← hEq]; exact hLk1
              have hLookL : lookupRef anf2 (lowerExpr ctx l).1 = .ok lv :=
                lookupRef_of_lookupBinding hLkL2
                  (State.contains_eq_false_of_sublist (evalBindingsPFuel_shadowedIters_sublist _ fuel anf1 anf2 _ hEv2) hShL1)
              have hLookR : lookupRef anf2 (lowerExpr (lowerExpr ctx l).2 r).1 = .ok rv :=
                lookupRef_of_lookupBinding (by rw [hAppR.1]; exact hLk2) (by rw [hAppR.1]; exact hShR2)
              have hNext2 : (lowerExpr ctx1 r).2.nextTemp = (lowerExpr ctx1Nil r).2.nextTemp := hAppR.2.1
              cases hOp : evalBinOp op lv rv rt with
              | error eOp =>
                  refine ⟨eOp, ?_⟩
                  simp only [LowerCtx.emitFresh, hAppR.2.2.2.2, List.append_assoc, evalBindingsPFuel_append, hEv1, hEv2, Bind.bind, Except.bind]
                  rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
                  simp [hLookL, hLookR, hOp, Bind.bind, Except.bind]
              | ok resV =>
                  refine ⟨anf2.addBinding (tempName (lowerExpr ctx1 r).2.nextTemp) resV, ?_, hP2.trans hP1, hPr2.trans hPr1, ?_, ?_, ?_, ?_⟩
                  · simp only [LowerCtx.emitFresh, hAppR.2.2.2.2, List.append_assoc, evalBindingsPFuel_append, hEv1, hEv2, Bind.bind, Except.bind]
                    rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
                    simp [hLookL, hLookR, hOp, Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPFuel.eq_1]; rfl
                  · intro nm hNm
                    exact (lookupBinding_addBinding_ne anf2 resV (tempName_ne_of_safe hNm)).trans ((hSf2 nm hNm).trans (hSf1 nm hNm))
                  · intro k hk
                    have hLt2 : k < (lowerExpr ctx1 r).2.nextTemp := by rw [hNext2]; exact Nat.lt_of_lt_of_le (Nat.lt_of_lt_of_le hk hShL.1) hShR.1
                    exact (lookupBinding_addBinding_ne anf2 resV (tempName_ne_of_lt hLt2)).trans ((hTmp2 k (Nat.lt_of_lt_of_le hk hShL.1)).trans (hTmp1 k hk))
                  · exact lookupBinding_addBinding_self anf2 _ resV
                  · exact State.shadowedIters_contains_addBinding_self anf2 _ resV
  | fuel, ctx, ast, anf, .unaryOp op o rt, hEmpty, hRef, hE, hPS, hLS => by
      simp only [checkExprWF] at hE
      unfold lowerExpr
      have hSh1 := lowerExpr_shape ctx o
      have hIH1 := evalExpr_lowerExpr_eq c hWF fuel ctx ast anf o hEmpty hRef hE hPS hLS
      dsimp only at hSh1 hIH1 ⊢
      unfold evalExprFuel
      cases hEvO : evalExprFuel c.methods fuel ast o with
      | error eO =>
          rw [hEvO] at hIH1
          obtain ⟨err, hErr1⟩ := hIH1
          exact ⟨err, by simp [LowerCtx.emitFresh, evalBindingsPFuel_append, hErr1, Bind.bind, Except.bind]⟩
      | ok ov =>
          rw [hEvO] at hIH1
          obtain ⟨anf1, hEv1, hP1, hPr1, hSf1, hTmp1, hLk1, hShO1⟩ := hIH1
          have hLookO : lookupRef anf1 (lowerExpr ctx o).1 = .ok ov := lookupRef_of_lookupBinding hLk1 hShO1
          simp only [Bind.bind, Except.bind]
          cases hOp : evalUnaryOp op ov rt with
          | error eOp =>
              refine ⟨eOp, ?_⟩
              simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hEv1, Bind.bind, Except.bind]
              rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
              simp [hLookO, hOp, Bind.bind, Except.bind]
          | ok resV =>
              refine ⟨anf1.addBinding (tempName (lowerExpr ctx o).2.nextTemp) resV, ?_, hP1, hPr1,
                fun nm hNm => (lookupBinding_addBinding_ne anf1 resV (tempName_ne_of_safe hNm)).trans (hSf1 nm hNm),
                fun k hk => (lookupBinding_addBinding_ne anf1 resV (tempName_ne_of_lt (Nat.lt_of_lt_of_le hk hSh1.1))).trans (hTmp1 k hk),
                lookupBinding_addBinding_self anf1 _ resV,
                State.shadowedIters_contains_addBinding_self anf1 _ resV⟩
              simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hEv1, Bind.bind, Except.bind]
              rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
              simp [hLookO, hOp, Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPFuel.eq_1]
  | fuel, ctx, ast, anf, .call func args, hEmpty, hRef, hE, hPS, hLS => by
      simp only [checkExprWF] at hE
      unfold lowerExpr
      have hSh := lowerExprs_shape ctx args
      have hIH := evalExprs_lowerExprs_eq c hWF fuel ctx ast anf args hEmpty hRef hE hPS hLS
      dsimp only at hSh hIH ⊢
      unfold evalExprFuel
      cases hEvA : evalExprsFuel c.methods fuel ast args with
      | error eA =>
          rw [hEvA] at hIH
          obtain ⟨err, hErr⟩ := hIH
          exact ⟨err, by simp [LowerCtx.emitFresh, evalBindingsPFuel_append, hErr, Bind.bind, Except.bind]⟩
      | ok vs =>
          rw [hEvA] at hIH
          obtain ⟨anf1, hEv1, hP1, hPr1, hSf1, hTmp1, hMapM⟩ := hIH
          have hTx1 : anf1.txCtx = ast.txCtx :=
            (evalBindingsPFuel_txCtx_eq _ fuel anf anf1 _ hEv1).trans hRef.txCtxEq
          simp only [Bind.bind, Except.bind]
          cases hCall : callBuiltin? func vs ast.txCtx with
          | error eC =>
              refine ⟨eC, ?_⟩
              simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hEv1, Bind.bind, Except.bind]
              rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
              simp [hMapM, hTx1, hCall, Bind.bind, Except.bind]
          | ok optV =>
              cases optV with
              | none =>
                  refine ⟨.unsupported s!"builtin {func} (axiomatized — see Crypto)", ?_⟩
                  simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hEv1, Bind.bind, Except.bind]
                  rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
                  simp [hMapM, hTx1, hCall, Bind.bind, Except.bind]
              | some resV =>
                  refine ⟨anf1.addBinding (tempName (lowerExprs ctx args).2.nextTemp) resV, ?_, hP1, hPr1,
                    fun nm hNm => (lookupBinding_addBinding_ne anf1 resV (tempName_ne_of_safe hNm)).trans (hSf1 nm hNm),
                    fun k hk => (lookupBinding_addBinding_ne anf1 resV (tempName_ne_of_lt (Nat.lt_of_lt_of_le hk hSh.1))).trans (hTmp1 k hk),
                    lookupBinding_addBinding_self anf1 _ resV,
                    State.shadowedIters_contains_addBinding_self anf1 _ resV⟩
                  simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hEv1, Bind.bind, Except.bind]
                  rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
                  simp [hMapM, hTx1, hCall, Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPFuel.eq_1]
  | 0, ctx, ast, anf, .methodCall method args, hEmpty, hRef, hE, hPS, hLS => by
      simp only [checkExprWF, Bool.and_eq_true] at hE
      obtain ⟨_, hArgsWF⟩ := hE
      unfold lowerExpr evalExprFuel
      have hIH := evalExprs_lowerExprs_eq c hWF 0 ctx ast anf args hEmpty hRef hArgsWF hPS hLS
      dsimp only [LowerCtx.emitFresh] at hIH ⊢
      cases hEvA : evalExprsFuel c.methods 0 ast args with
      | error eA =>
          rw [hEvA] at hIH
          obtain ⟨err, hErr⟩ := hIH
          refine ⟨err, ?_⟩
          rw [List.append_assoc, evalBindingsPFuel_append]
          simp [hErr, Bind.bind, Except.bind]
      | ok vs =>
          rw [hEvA] at hIH
          obtain ⟨anf1, hEv1, _, _, _, _, _⟩ := hIH
          have hEv0 : evalValuePFuel 0 (lowerContract c).methods anf1 (.loadConst .thisRef) = .ok (.vThis, anf1) := by
            unfold evalValuePFuel evalValue; rfl
          refine ⟨.unsupported s!"method_call: budget exhausted for {method}", ?_⟩
          rw [List.append_assoc, evalBindingsPFuel_append]; simp only [hEv1, Bind.bind, Except.bind]
          rw [List.singleton_append, evalBindingsPFuel.eq_2, hEv0]; simp only [Bind.bind, Except.bind]
          rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel; rfl
  | fuel + 1, ctx, ast, anf, .methodCall method args, hEmpty, hRef, hE, hPS, hLS => by
      simp only [checkExprWF, Bool.and_eq_true] at hE
      obtain ⟨hPriv, hArgsWF⟩ := hE
      unfold lowerExpr evalExprFuel
      have hSh := lowerExprs_shape ctx args
      have hIH := evalExprs_lowerExprs_eq c hWF (fuel + 1) ctx ast anf args hEmpty hRef hArgsWF hPS hLS
      dsimp only [LowerCtx.emitFresh] at hSh hIH ⊢
      cases hEvA : evalExprsFuel c.methods (fuel + 1) ast args with
      | error eA =>
          rw [hEvA] at hIH
          obtain ⟨err, hErr⟩ := hIH
          refine ⟨err, ?_⟩
          rw [List.append_assoc, evalBindingsPFuel_append]
          simp [hErr, Bind.bind, Except.bind]
      | ok vs =>
          rw [hEvA] at hIH
          obtain ⟨anf1, hEv1, hP1, hPr1, hSf1, hTmp1, hMapM⟩ := hIH
          have hEv0 : evalValuePFuel (fuel + 1) (lowerContract c).methods anf1 (.loadConst .thisRef) = .ok (.vThis, anf1) := by
            unfold evalValuePFuel evalValue; rfl
          let anf0 := anf1.addBinding (tempName (lowerExprs ctx args).2.nextTemp) .vThis
          have hMapM0 : (lowerExprs ctx args).1.mapM (lookupRef anf0) = .ok vs := by
            have hSub := lowerExprs_refs_safe_or_lt ctx hLS args
            have hMapEq : ∀ rs : List String, (∀ r ∈ rs, (lookupRef anf0 r = lookupRef anf1 r)) →
                rs.mapM (lookupRef anf0) = rs.mapM (lookupRef anf1) := by
              intro rs hrs
              induction rs with
              | nil => rfl
              | cons r rs ih =>
                  simp only [List.mapM_cons, hrs r (List.mem_cons_self ..), ih (fun x hx => hrs x (List.mem_cons_of_mem _ hx))]
            rw [hMapEq (lowerExprs ctx args).1 ?_, hMapM]
            intro r hr
            unfold lookupRef State.resolveRef
            dsimp only [anf0]
            rcases hSub r hr with hSafe | ⟨k, hkEq, hkLt⟩
            · rw [State.shadowedIters_contains_addBinding_ne anf1 _ r .vThis (Ne.symm (tempName_ne_of_safe hSafe)),
                  lookupBinding_addBinding_ne anf1 .vThis (tempName_ne_of_safe hSafe)]; rfl
            · rw [hkEq, State.shadowedIters_contains_addBinding_ne anf1 _ _ .vThis (Ne.symm (tempName_ne_of_lt hkLt)),
                  lookupBinding_addBinding_ne anf1 .vThis (tempName_ne_of_lt hkLt)]; rfl
          simp only [Bind.bind, Except.bind]
          have hFindEq := lookupMethod_lowerContract c.methods method
          cases hM : lookupMethodAST c.methods method with
          | none =>
              refine ⟨.unsupported s!"method_call: unresolved method {method}", ?_⟩
              rw [List.append_assoc, evalBindingsPFuel_append]; simp only [hEv1, Bind.bind, Except.bind]
              rw [List.singleton_append, evalBindingsPFuel.eq_2, hEv0]; simp only [Bind.bind, Except.bind]
              rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel
              simp [lowerContract, hFindEq, hM, Bind.bind, Except.bind]
          | some m =>
              rw [hM] at hPriv
              have hPubF : m.isPublic = false := by cases hPub : m.isPublic <;> simp [hPub] at hPriv ⊢
              have hMemM : m ∈ c.methods := List.mem_of_find?_eq_some hM
              have hMWF : checkMethodASTWF c.methods m = true := List.all_eq_true.mp hWF m hMemM
              unfold checkMethodASTWF at hMWF
              simp only [Bool.and_eq_true] at hMWF
              obtain ⟨⟨⟨hPSafeM, _⟩, hBodyWF⟩, hPrivShape⟩ := hMWF
              have hPSafeM' : ∀ p ∈ m.params.map (·.name), isSafeUserName p = true :=
                fun p hp => List.all_eq_true.mp hPSafeM p hp
              let bp := bindASTArgs vs (m.params.map (·.name))
              have hBindA : bindCallArgs anf0 (lowerExprs ctx args).1 (m.params.map (·.name)) = .ok bp :=
                bindCallArgs_eq_bindASTArgs anf0 (lowerExprs ctx args).1 vs (m.params.map (·.name)) hMapM0
              let calleeAst : ASTState := { params := bp, props := ast.props, locals := [], txCtx := ast.txCtx }
              let calleeAnf : State := { params := bp, props := anf0.props, txCtx := anf0.txCtx }
              have hCalleeRef : StateRefines (m.params.map (·.name)) [] calleeAst calleeAnf :=
                ⟨rfl, hPr1.trans hRef.propsEq, (fun _ h => by cases h), (fun _ _ => rfl), (fun _ h => by cases h),
                 (evalBindingsPFuel_txCtx_eq _ (fuel + 1) anf anf1 _ hEv1).trans hRef.txCtxEq, (fun _ h => by cases h)⟩
              let mInit : LowerCtx := { nextTemp := 0, params := m.params.map (·.name), locals := [], bindings := [] }
              have hBodySim := evalStmts_lowerStmts_eq c hWF fuel mInit (!m.isPublic) calleeAst calleeAnf m.body []
                rfl hCalleeRef hBodyWF hPSafeM' (fun _ h => by cases h)
              have hLowerM : (lowerMethod m).body = (lowerStmts mInit m.body).bindings := rfl
              dsimp only
              cases hEvB : evalStmtsFuel c.methods fuel calleeAst m.body with
              | error eB =>
                  rw [hEvB] at hBodySim
                  obtain ⟨err, hErrB⟩ := hBodySim
                  change match (match evalStmtsFuel c.methods fuel calleeAst m.body with
                    | Except.error err => Except.error err
                    | Except.ok r => match r.1 with | some v => Except.ok v | none => Except.ok (.vBool true)) with | _ => _
                  rw [hEvB]
                  refine ⟨err, ?_⟩
                  rw [List.append_assoc, evalBindingsPFuel_append]; simp only [hEv1, Bind.bind, Except.bind]
                  rw [List.singleton_append, evalBindingsPFuel.eq_2, hEv0]; simp only [Bind.bind, Except.bind]
                  rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel
                  simp only [lowerContract, hFindEq, hM, Option.map_some]
                  change (do let boundParams ← bindCallArgs anf0 (lowerExprs ctx args).1 (m.params.map (fun p : ANFParam => p.name))
                             let calleeOut ← evalBindingsPFuel fuel (c.methods.map lowerMethod) { params := boundParams, props := anf0.props, txCtx := anf0.txCtx } (lowerMethod m).body
                             match (lowerMethod m).body.getLast? with
                             | some b => match calleeOut.lookupBinding b.name with | some val => return (val, anf0) | none => .error (.unsupported s!"method_call: last binding {b.name} not found in callee {method}")
                             | none => .error (.unsupported s!"method_call: empty callee body {method}")) >>= _ = _
                  rw [hBindA]; simp only [Bind.bind, Except.bind, hLowerM]
                  rw [show evalBindingsPFuel fuel (c.methods.map lowerMethod) calleeAnf (lowerStmts mInit m.body).bindings = .error err from hErrB]
              | ok resB =>
                  rcases resB with ⟨retOpt, astB⟩
                  rw [hEvB] at hBodySim
                  change match (match evalStmtsFuel c.methods fuel calleeAst m.body with
                    | Except.error err => Except.error err
                    | Except.ok r => match r.1 with | some v => Except.ok v | none => Except.ok (.vBool true)) with | _ => _
                  rw [hEvB]
                  obtain ⟨anfB, hEvAnfB, _, _, _, hRetSome, hRetAssert⟩ := hBodySim
                  have hFinalVal :
                      ∃ lb, (lowerStmts mInit m.body).bindings.getLast? = some lb ∧
                        anfB.lookupBinding lb.name = some (retOpt.getD (.vBool true)) := by
                    cases retOpt with
                    | some rv => exact hRetSome rv rfl
                    | none =>
                        simp only [hPubF, Bool.false_eq_true, ↓reduceIte] at hPrivShape
                        have hLast : ∃ lst, m.body.getLast? = some lst ∧
                            (match lst with | .returnStmt _ => true | .assert _ => true | _ => false) = true := by
                          cases hGL : m.body.getLast? with
                          | none => simp [hGL] at hPrivShape
                          | some lst =>
                              rw [hGL] at hPrivShape
                              refine ⟨lst, rfl, ?_⟩
                              cases lst <;> simp at hPrivShape ⊢
                        obtain ⟨lst, hGL, hLstOk⟩ := hLast
                        cases lst with
                        | returnStmt re =>
                            have hIsSome := evalStmtsFuel_returnStmt_last_some c.methods fuel m.body calleeAst none astB re hGL hEvB
                            simp at hIsSome
                        | assert cond => exact hRetAssert rfl ⟨cond, hGL⟩
                        | varDecl _ _ | assign _ _ | ifStmt _ _ _ | forLoop _ _ _ _ _ | exprStmt _ | rawScript _ _ _ =>
                            simp at hLstOk
                  obtain ⟨lb, hLb, hLbVal⟩ := hFinalVal
                  let resV := retOpt.getD (.vBool true)
                  suffices hMain :
                      ∃ anf',
                        evalBindingsPFuel (fuel + 1) (lowerContract c).methods anf
                            (((lowerExprs ctx args).2.bindings ++ [⟨tempName (lowerExprs ctx args).2.nextTemp, .loadConst .thisRef, none⟩]) ++
                              [⟨tempName ((lowerExprs ctx args).2.nextTemp + 1),
                                .methodCall (tempName (lowerExprs ctx args).2.nextTemp) method (lowerExprs ctx args).1, none⟩]) = .ok anf' ∧
                        anf'.params = anf.params ∧
                        anf'.props = anf.props ∧
                        (∀ nm, isSafeUserName nm = true → anf'.lookupBinding nm = anf.lookupBinding nm) ∧
                        (∀ k, k < ctx.nextTemp → anf'.lookupBinding (tempName k) = anf.lookupBinding (tempName k)) ∧
                        anf'.lookupBinding (tempName ((lowerExprs ctx args).2.nextTemp + 1)) = some resV ∧
                        anf'.shadowedIters.contains (tempName ((lowerExprs ctx args).2.nextTemp + 1)) = false by
                    cases retOpt <;> exact hMain
                  refine ⟨anf0.addBinding (tempName ((lowerExprs ctx args).2.nextTemp + 1)) resV, ?_, hP1, hPr1, ?_, ?_, ?_, ?_⟩
                  · rw [List.append_assoc, evalBindingsPFuel_append]; simp only [hEv1, Bind.bind, Except.bind]
                    rw [List.singleton_append, evalBindingsPFuel.eq_2, hEv0]; simp only [Bind.bind, Except.bind]
                    exact evalBindingsPFuel_methodCall_ok fuel (lowerContract c).methods anf0 anfB
                      _ (tempName (lowerExprs ctx args).2.nextTemp) method (lowerExprs ctx args).1
                      (lowerMethod m) bp lb resV
                      (by simp only [lowerContract, hFindEq, hM, Option.map_some])
                      hBindA hEvAnfB hLb hLbVal
                  · intro nm hNm
                    exact (lookupBinding_addBinding_ne anf0 resV (tempName_ne_of_safe hNm)).trans
                      ((lookupBinding_addBinding_ne anf1 .vThis (tempName_ne_of_safe hNm)).trans (hSf1 nm hNm))
                  · intro k hk
                    have hLt1 : k < (lowerExprs ctx args).2.nextTemp := Nat.lt_of_lt_of_le hk hSh.1
                    have hLt2 : k < (lowerExprs ctx args).2.nextTemp + 1 := Nat.lt_succ_of_lt hLt1
                    exact (lookupBinding_addBinding_ne anf0 resV (tempName_ne_of_lt hLt2)).trans
                      ((lookupBinding_addBinding_ne anf1 .vThis (tempName_ne_of_lt hLt1)).trans (hTmp1 k hk))
                  · exact lookupBinding_addBinding_self anf0 _ resV
                  · exact State.shadowedIters_contains_addBinding_self anf0 _ resV
  | fuel, ctx, ast, anf, .ternary cond t e, hEmpty, hRef, hE, hPS, hLS => by
      simp only [checkExprWF, Bool.and_eq_true] at hE
      obtain ⟨⟨hEc, hEt⟩, hEe⟩ := hE
      unfold lowerExpr evalExprFuel
      have hShC := lowerExpr_shape ctx cond
      have hIHc := evalExpr_lowerExpr_eq c hWF fuel ctx ast anf cond hEmpty hRef hEc hPS hLS
      dsimp only at hShC hIHc ⊢
      let cRef := (lowerExpr ctx cond).1
      let ctx1 := (lowerExpr ctx cond).2
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      let tRes := lowerExpr tInit t
      let tCtx := tRes.2
      let tCtx' := if tCtx.nextTemp > tInit.nextTemp then tCtx else (tCtx.emitFresh (.loadConst (.refAlias tRes.1))).2
      let eInit : LowerCtx := { nextTemp := tCtx'.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      let eRes := lowerExpr eInit e
      let eCtx := eRes.2
      let eCtx' := if eCtx.nextTemp > eInit.nextTemp then eCtx else (eCtx.emitFresh (.loadConst (.refAlias eRes.1))).2
      have hShT := lowerExpr_shape tInit t
      have hShE := lowerExpr_shape eInit e
      have hTLe : ctx1.nextTemp ≤ tCtx'.nextTemp := by
        dsimp only [tCtx']; split <;> simp [LowerCtx.emitFresh, tInit, tCtx, tRes] at hShT ⊢ <;> omega
      have hELe : tCtx'.nextTemp ≤ eCtx'.nextTemp := by
        dsimp only [eCtx']; split <;> simp [LowerCtx.emitFresh, eInit, eCtx, eRes] at hShE ⊢ <;> omega
      cases hEvC : evalExprFuel c.methods fuel ast cond with
      | error eC =>
          rw [hEvC] at hIHc
          obtain ⟨err, hErrC⟩ := hIHc
          exact ⟨err, by simp [LowerCtx.emitFresh, evalBindingsPFuel_append, hErrC, Bind.bind, Except.bind]⟩
      | ok cv =>
          rw [hEvC] at hIHc
          obtain ⟨anf1, hEv1, hP1, hPr1, hSf1, hTmp1, hLk1, hShC1⟩ := hIHc
          have hLookC : lookupRef anf1 cRef = .ok cv := lookupRef_of_lookupBinding hLk1 hShC1
          have hRef1 : StateRefines ctx1.params ctx1.locals ast anf1 := by
            rw [show ctx1.params = ctx.params from hShC.2.1, show ctx1.locals = ctx.locals from hShC.2.2.1]
            exact ⟨hP1.trans hRef.paramsEq, hPr1.trans hRef.propsEq,
              fun x hx => (hSf1 x (hLS x hx)).trans (hRef.localsEq x hx),
              hRef.noExtraLocal, hRef.localsBound,
              (evalBindingsPFuel_txCtx_eq _ fuel anf anf1 _ hEv1).trans hRef.txCtxEq,
              fun x hx => State.contains_eq_false_of_sublist (evalBindingsPFuel_shadowedIters_sublist _ fuel anf anf1 _ hEv1) (hRef.shadowedNotLocal x hx)⟩
          simp only [Bind.bind, Except.bind]
          cases cv with
          | vBigint _ | vBytes _ | vThis | vOpaque _ =>
              refine ⟨.typeError "if expects boolean condition", ?_⟩
              simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hEv1, Bind.bind, Except.bind]
              rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel
              simp [cRef, hLookC, Bind.bind, Except.bind]
          | vBool b =>
              cases b with
              | true =>
                  have hIHt := evalExpr_lowerExpr_eq c hWF fuel tInit ast anf1 t rfl hRef1
                    (by rw [show tInit.params = ctx.params from hShC.2.1, show tInit.locals = ctx.locals from hShC.2.2.1]; exact hEt)
                    (by rw [show tInit.params = ctx.params from hShC.2.1]; exact hPS)
                    (by rw [show tInit.locals = ctx.locals from hShC.2.2.1]; exact hLS)
                  cases hEvT : evalExprFuel c.methods fuel ast t with
                  | error errT =>
                      rw [hEvT] at hIHt
                      obtain ⟨err, hErrT⟩ := hIHt
                      refine ⟨err, ?_⟩
                      simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hEv1, Bind.bind, Except.bind]
                      have hTBsErr : evalBindingsPFuel fuel (lowerContract c).methods anf1 tCtx'.bindings = .error err := by
                        dsimp only [tCtx']
                        split
                        · exact hErrT
                        · simp only [LowerCtx.emitFresh, evalBindingsPFuel_append]
                          rw [show evalBindingsPFuel fuel (lowerContract c).methods anf1 tCtx.bindings = .error err from hErrT]
                          rfl
                      exact evalBindingsPFuel_ifVal_true_err fuel (lowerContract c).methods anf1
                        (tempName eCtx'.nextTemp) cRef tCtx'.bindings eCtx'.bindings [] err hLookC hTBsErr
                  | ok tv =>
                      rw [hEvT] at hIHt
                      obtain ⟨anfT, hEvAnfT, hPT, hPrT, hSfT, hTmpT, hLkT, hShT1⟩ := hIHt
                      have hBranchOk :
                          ∃ anfT',
                            evalBindingsPFuel fuel (lowerContract c).methods anf1 tCtx'.bindings = .ok anfT' ∧
                            anfT'.params = anf1.params ∧ anfT'.props = anf1.props ∧
                            (∀ nm, isSafeUserName nm = true → anfT'.lookupBinding nm = anf1.lookupBinding nm) ∧
                            (∀ k, k < ctx1.nextTemp → anfT'.lookupBinding (tempName k) = anf1.lookupBinding (tempName k)) ∧
                            ∃ lb, tCtx'.bindings.getLast? = some lb ∧ anfT'.lookupBinding lb.name = some tv := by
                        dsimp only [tCtx']
                        by_cases hGt : tCtx.nextTemp > tInit.nextTemp
                        · simp only [hGt, ↓reduceIte]
                          rcases hShT.2.2.2 with ⟨_, _, _, hEqN, _⟩ | ⟨k, _, _, hRefEq, lb, hLb, hLbNm⟩
                          · dsimp only [tCtx, tRes] at hGt; omega
                          · refine ⟨anfT, hEvAnfT, hPT, hPrT, hSfT, hTmpT, lb, hLb, ?_⟩
                            rw [hLbNm, ← hRefEq]; exact hLkT
                        · simp only [hGt, ↓reduceIte, LowerCtx.emitFresh]
                          have hLookTR : lookupRef anfT tRes.1 = .ok tv := lookupRef_of_lookupBinding hLkT hShT1
                          refine ⟨anfT.addBinding (tempName tCtx.nextTemp) tv, ?_, hPT, hPrT,
                            fun nm hNm => (lookupBinding_addBinding_ne anfT tv (tempName_ne_of_safe hNm)).trans (hSfT nm hNm),
                            fun k hk => (lookupBinding_addBinding_ne anfT tv (tempName_ne_of_lt (Nat.lt_of_lt_of_le hk hShT.1))).trans (hTmpT k hk),
                            ⟨tempName tCtx.nextTemp, .loadConst (.refAlias tRes.1), none⟩, List.getLast?_concat, lookupBinding_addBinding_self anfT _ tv⟩
                          rw [evalBindingsPFuel_append, hEvAnfT]; simp only [Bind.bind, Except.bind]
                          rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
                          simp [hLookTR, Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPFuel.eq_1]
                      obtain ⟨anfT', hEvT', hPT', hPrT', hSfT', hTmpT', lb, hLb, hLbVal⟩ := hBranchOk
                      refine ⟨anfT'.addBinding (tempName eCtx'.nextTemp) tv, ?_, hPT'.trans hP1, hPrT'.trans hPr1,
                        fun nm hNm => (lookupBinding_addBinding_ne anfT' tv (tempName_ne_of_safe hNm)).trans ((hSfT' nm hNm).trans (hSf1 nm hNm)),
                        fun k hk => (lookupBinding_addBinding_ne anfT' tv (tempName_ne_of_lt (Nat.lt_of_lt_of_le (Nat.lt_of_lt_of_le (Nat.lt_of_lt_of_le hk hShC.1) hTLe) hELe))).trans ((hTmpT' k (Nat.lt_of_lt_of_le hk hShC.1)).trans (hTmp1 k hk)),
                        lookupBinding_addBinding_self anfT' _ tv,
                        State.shadowedIters_contains_addBinding_self anfT' _ tv⟩
                      simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hEv1, Bind.bind, Except.bind]
                      have hStep := evalBindingsPFuel_ifVal_true_ok fuel (lowerContract c).methods anf1 anfT'
                        (tempName eCtx'.nextTemp) cRef tCtx'.bindings eCtx'.bindings [] hLookC hEvT'
                      simpa [hLb, hLbVal] using hStep
              | false =>
                  have hIHe := evalExpr_lowerExpr_eq c hWF fuel eInit ast anf1 e rfl hRef1
                    (by rw [show eInit.params = ctx.params from hShC.2.1, show eInit.locals = ctx.locals from hShC.2.2.1]; exact hEe)
                    (by rw [show eInit.params = ctx.params from hShC.2.1]; exact hPS)
                    (by rw [show eInit.locals = ctx.locals from hShC.2.2.1]; exact hLS)
                  cases hEvE : evalExprFuel c.methods fuel ast e with
                  | error errE =>
                      rw [hEvE] at hIHe
                      obtain ⟨err, hErrE⟩ := hIHe
                      refine ⟨err, ?_⟩
                      simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hEv1, Bind.bind, Except.bind]
                      have hEBsErr : evalBindingsPFuel fuel (lowerContract c).methods anf1 eCtx'.bindings = .error err := by
                        dsimp only [eCtx']
                        split
                        · exact hErrE
                        · simp only [LowerCtx.emitFresh, evalBindingsPFuel_append]
                          rw [show evalBindingsPFuel fuel (lowerContract c).methods anf1 eCtx.bindings = .error err from hErrE]
                          rfl
                      exact evalBindingsPFuel_ifVal_false_err fuel (lowerContract c).methods anf1
                        (tempName eCtx'.nextTemp) cRef tCtx'.bindings eCtx'.bindings [] err hLookC hEBsErr
                  | ok ev =>
                      rw [hEvE] at hIHe
                      obtain ⟨anfE, hEvAnfE, hPE, hPrE, hSfE, hTmpE, hLkE, hShE1⟩ := hIHe
                      have hBranchOk :
                          ∃ anfE',
                            evalBindingsPFuel fuel (lowerContract c).methods anf1 eCtx'.bindings = .ok anfE' ∧
                            anfE'.params = anf1.params ∧ anfE'.props = anf1.props ∧
                            (∀ nm, isSafeUserName nm = true → anfE'.lookupBinding nm = anf1.lookupBinding nm) ∧
                            (∀ k, k < ctx1.nextTemp → anfE'.lookupBinding (tempName k) = anf1.lookupBinding (tempName k)) ∧
                            ∃ lb, eCtx'.bindings.getLast? = some lb ∧ anfE'.lookupBinding lb.name = some ev := by
                        dsimp only [eCtx']
                        by_cases hGt : eCtx.nextTemp > eInit.nextTemp
                        · simp only [hGt, ↓reduceIte]
                          rcases hShE.2.2.2 with ⟨_, _, _, hEqN, _⟩ | ⟨k, _, _, hRefEq, lb, hLb, hLbNm⟩
                          · dsimp only [eCtx, eRes] at hGt; omega
                          · refine ⟨anfE, hEvAnfE, hPE, hPrE, hSfE, fun k hk => hTmpE k (Nat.lt_of_lt_of_le hk hTLe), lb, hLb, ?_⟩
                            rw [hLbNm, ← hRefEq]; exact hLkE
                        · simp only [hGt, ↓reduceIte, LowerCtx.emitFresh]
                          have hLookER : lookupRef anfE eRes.1 = .ok ev := lookupRef_of_lookupBinding hLkE hShE1
                          refine ⟨anfE.addBinding (tempName eCtx.nextTemp) ev, ?_, hPE, hPrE,
                            fun nm hNm => (lookupBinding_addBinding_ne anfE ev (tempName_ne_of_safe hNm)).trans (hSfE nm hNm),
                            fun k hk => (lookupBinding_addBinding_ne anfE ev (tempName_ne_of_lt (Nat.lt_of_lt_of_le (Nat.lt_of_lt_of_le hk hTLe) hShE.1))).trans (hTmpE k (Nat.lt_of_lt_of_le hk hTLe)),
                            ⟨tempName eCtx.nextTemp, .loadConst (.refAlias eRes.1), none⟩, List.getLast?_concat, lookupBinding_addBinding_self anfE _ ev⟩
                          rw [evalBindingsPFuel_append, hEvAnfE]; simp only [Bind.bind, Except.bind]
                          rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
                          simp [hLookER, Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPFuel.eq_1]
                      obtain ⟨anfE', hEvE', hPE', hPrE', hSfE', hTmpE', lb, hLb, hLbVal⟩ := hBranchOk
                      refine ⟨anfE'.addBinding (tempName eCtx'.nextTemp) ev, ?_, hPE'.trans hP1, hPrE'.trans hPr1,
                        fun nm hNm => (lookupBinding_addBinding_ne anfE' ev (tempName_ne_of_safe hNm)).trans ((hSfE' nm hNm).trans (hSf1 nm hNm)),
                        fun k hk => (lookupBinding_addBinding_ne anfE' ev (tempName_ne_of_lt (Nat.lt_of_lt_of_le (Nat.lt_of_lt_of_le (Nat.lt_of_lt_of_le hk hShC.1) hTLe) hELe))).trans ((hTmpE' k (Nat.lt_of_lt_of_le hk hShC.1)).trans (hTmp1 k hk)),
                        lookupBinding_addBinding_self anfE' _ ev,
                        State.shadowedIters_contains_addBinding_self anfE' _ ev⟩
                      simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hEv1, Bind.bind, Except.bind]
                      have hStep := evalBindingsPFuel_ifVal_false_ok fuel (lowerContract c).methods anf1 anfE'
                        (tempName eCtx'.nextTemp) cRef tCtx'.bindings eCtx'.bindings [] hLookC hEvE'
                      simpa [hLb, hLbVal] using hStep
  | fuel, ctx, ast, anf, .arrayLit elems, hEmpty, hRef, hE, hPS, hLS => by
      simp only [checkExprWF] at hE
      unfold lowerExpr
      have hSh := lowerExprs_shape ctx elems
      have hIH := evalExprs_lowerExprs_eq c hWF fuel ctx ast anf elems hEmpty hRef hE hPS hLS
      dsimp only at hSh hIH ⊢
      unfold evalExprFuel
      cases hEvA : evalExprsFuel c.methods fuel ast elems with
      | error eA =>
          rw [hEvA] at hIH
          obtain ⟨err, hErr⟩ := hIH
          exact ⟨err, by simp [LowerCtx.emitFresh, evalBindingsPFuel_append, hErr, Bind.bind, Except.bind]⟩
      | ok vs =>
          rw [hEvA] at hIH
          obtain ⟨anf1, hEv1, hP1, hPr1, hSf1, hTmp1, hMapM⟩ := hIH
          simp only [Bind.bind, Except.bind]
          have hArr := astArrayVal_eq_evalValue anf1 (lowerExprs ctx elems).1 vs hMapM
          refine ⟨anf1.addBinding (tempName (lowerExprs ctx elems).2.nextTemp) (astArrayVal vs), ?_, hP1, hPr1,
            fun nm hNm => (lookupBinding_addBinding_ne anf1 _ (tempName_ne_of_safe hNm)).trans (hSf1 nm hNm),
            fun k hk => (lookupBinding_addBinding_ne anf1 _ (tempName_ne_of_lt (Nat.lt_of_lt_of_le hk hSh.1))).trans (hTmp1 k hk),
            lookupBinding_addBinding_self anf1 _ _,
            State.shadowedIters_contains_addBinding_self anf1 _ _⟩
          simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hEv1, Bind.bind, Except.bind]
          rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel
          rw [hArr]; simp [Bind.bind, Except.bind, evalBindingsPFuel.eq_1]
termination_by fuel _ _ _ e _ _ _ _ _ => (fuel, sizeOf e, 1)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem evalExprs_lowerExprs_eq (c : ContractAST) (hWF : checkContractASTWF c = true) :
    ∀ (fuel : Nat) (ctx : LowerCtx) (ast : ASTState) (anf : State) (es : List Expr),
      ctx.bindings = [] →
      StateRefines ctx.params ctx.locals ast anf →
      checkExprsWF c.methods ctx.params ctx.locals es = true →
      (∀ p ∈ ctx.params, isSafeUserName p = true) →
      (∀ x ∈ ctx.locals, isSafeUserName x = true) →
      let (refs, ctx') := lowerExprs ctx es
      match evalExprsFuel c.methods fuel ast es with
      | .error _ =>
          ∃ err, evalBindingsPFuel fuel (lowerContract c).methods anf ctx'.bindings = .error err
      | .ok vs =>
          ∃ anf',
            evalBindingsPFuel fuel (lowerContract c).methods anf ctx'.bindings = .ok anf' ∧
            anf'.params = anf.params ∧
            anf'.props = anf.props ∧
            (∀ nm, isSafeUserName nm = true → anf'.lookupBinding nm = anf.lookupBinding nm) ∧
            (∀ k, k < ctx.nextTemp → anf'.lookupBinding (tempName k) = anf.lookupBinding (tempName k)) ∧
            refs.mapM (lookupRef anf') = .ok vs
  | fuel, ctx, ast, anf, [], hEmpty, _, _, _, _ => by
      simp only [lowerExprs, hEmpty, evalExprsFuel]
      exact ⟨anf, by rw [evalBindingsPFuel.eq_1], rfl, rfl, fun _ _ => rfl, fun _ _ => rfl, rfl⟩
  | fuel, ctx, ast, anf, e :: es, hEmpty, hRef, hE, hPS, hLS => by
      simp only [checkExprsWF, Bool.and_eq_true] at hE
      obtain ⟨hEe, hEes⟩ := hE
      unfold lowerExprs
      have hSh1 := lowerExpr_shape ctx e
      let r1 := (lowerExpr ctx e).1
      let ctx1 := (lowerExpr ctx e).2
      let ctx1Nil : LowerCtx := { ctx1 with bindings := [] }
      have hApp2 := lowerExprs_append ctx1Nil ctx1.bindings es
      have hCtx1Eq : { ctx1Nil with bindings := ctx1.bindings ++ ctx1Nil.bindings } = ctx1 :=
        LowerCtx.with_bindings_nil ctx1
      rw [hCtx1Eq] at hApp2
      have hIH1 := evalExpr_lowerExpr_eq c hWF fuel ctx ast anf e hEmpty hRef hEe hPS hLS
      dsimp only [r1, ctx1] at hSh1 hApp2 hIH1 ⊢
      unfold evalExprsFuel
      cases hEv1 : evalExprFuel c.methods fuel ast e with
      | error e1 =>
          rw [hEv1] at hIH1
          obtain ⟨err, hErr1⟩ := hIH1
          refine ⟨err, ?_⟩
          rw [hApp2.2.2.2.2, evalBindingsPFuel_append, hErr1]; rfl
      | ok v1 =>
          rw [hEv1] at hIH1
          obtain ⟨anf1, hAnf1, hP1, hPr1, hSf1, hTmp1, hLk1, hShE1⟩ := hIH1
          have hRef1 : StateRefines ctx1Nil.params ctx1Nil.locals ast anf1 := by
            rw [show ctx1Nil.params = ctx.params from hSh1.2.1, show ctx1Nil.locals = ctx.locals from hSh1.2.2.1]
            exact ⟨hP1.trans hRef.paramsEq, hPr1.trans hRef.propsEq,
              fun x hx => (hSf1 x (hLS x hx)).trans (hRef.localsEq x hx),
              hRef.noExtraLocal, hRef.localsBound,
              (evalBindingsPFuel_txCtx_eq _ fuel anf anf1 _ hAnf1).trans hRef.txCtxEq,
              fun x hx => State.contains_eq_false_of_sublist (evalBindingsPFuel_shadowedIters_sublist _ fuel anf anf1 _ hAnf1) (hRef.shadowedNotLocal x hx)⟩
          have hIH2 := evalExprs_lowerExprs_eq c hWF fuel ctx1Nil ast anf1 es rfl hRef1
            (by rw [show ctx1Nil.params = ctx.params from hSh1.2.1, show ctx1Nil.locals = ctx.locals from hSh1.2.2.1]; exact hEes)
            (by rw [show ctx1Nil.params = ctx.params from hSh1.2.1]; exact hPS)
            (by rw [show ctx1Nil.locals = ctx.locals from hSh1.2.2.1]; exact hLS)
          simp only [Bind.bind, Except.bind]
          cases hEv2 : evalExprsFuel c.methods fuel ast es with
          | error e2 =>
              rw [hEv2] at hIH2
              obtain ⟨err, hErr2⟩ := hIH2
              refine ⟨err, ?_⟩
              rw [hApp2.2.2.2.2, evalBindingsPFuel_append, hAnf1]; exact hErr2
          | ok vs =>
              rw [hEv2] at hIH2
              obtain ⟨anf2, hAnf2, hP2, hPr2, hSf2, hTmp2, hMapM2⟩ := hIH2
              have hLk1' : anf2.lookupBinding r1 = some v1 := by
                rcases hSh1.2.2.2 with ⟨x, hxL, hEq, _, _⟩ | ⟨k, _, hkLt, hEq, _⟩
                · dsimp only [r1]; rw [hEq, hSf2 x (hLS x hxL), ← hEq]; exact hLk1
                · dsimp only [r1]; rw [hEq, hTmp2 k hkLt, ← hEq]; exact hLk1
              have hLook1 : lookupRef anf2 r1 = .ok v1 :=
                lookupRef_of_lookupBinding hLk1'
                  (State.contains_eq_false_of_sublist (evalBindingsPFuel_shadowedIters_sublist _ fuel anf1 anf2 _ hAnf2) hShE1)
              refine ⟨anf2, ?_, hP2.trans hP1, hPr2.trans hPr1,
                fun nm hNm => (hSf2 nm hNm).trans (hSf1 nm hNm),
                fun k hk => (hTmp2 k (Nat.lt_of_lt_of_le hk hSh1.1)).trans (hTmp1 k hk), ?_⟩
              · rw [hApp2.2.2.2.2, evalBindingsPFuel_append, hAnf1]; exact hAnf2
              · dsimp only [r1] at hLook1
                simp [List.mapM_cons, hLook1, hApp2.1, hMapM2, Bind.bind, Except.bind, Pure.pure, Except.pure]
termination_by fuel _ _ _ es _ _ _ _ _ => (fuel, sizeOf es, 1)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem evalStmt_lowerStmt_eq (c : ContractAST) (hWF : checkContractASTWF c = true) :
    ∀ (fuel : Nat) (ctx : LowerCtx) (allowRet : Bool) (ast : ASTState) (anf : State) (st : Stmt)
      (ra : List String),
      ctx.bindings = [] →
      StateRefines ctx.params ctx.locals ast anf →
      checkStmtsWF c.methods allowRet ctx.params ctx.locals [st] = true →
      (∀ p ∈ ctx.params, isSafeUserName p = true) →
      (∀ x ∈ ctx.locals, isSafeUserName x = true) →
      let ctx' := lowerStmt ctx st ra
      match evalStmtFuel c.methods fuel ast st with
      | .error _ =>
          ∃ err, evalBindingsPFuel fuel (lowerContract c).methods anf ctx'.bindings = .error err
      | .ok (retOpt, ast') =>
          ∃ anf',
            evalBindingsPFuel fuel (lowerContract c).methods anf ctx'.bindings = .ok anf' ∧
            StateRefines ctx'.params ctx'.locals ast' anf' ∧
            (∀ k, k < ctx.nextTemp → anf'.lookupBinding (tempName k) = anf.lookupBinding (tempName k)) ∧
            (∀ x, isSafeUserName x = true → x ∉ declaredNamesStmt st → x ∉ assignedNamesStmt st →
              anf'.lookupBinding x = anf.lookupBinding x) ∧
            (∀ v, retOpt = some v → ∃ lb, ctx'.bindings.getLast? = some lb ∧ anf'.lookupBinding lb.name = some v) ∧
            (retOpt = none → (∃ cond, st = .assert cond) →
              ∃ lb, ctx'.bindings.getLast? = some lb ∧ anf'.lookupBinding lb.name = some (.vBool true))
  | fuel, ctx, allowRet, ast, anf, .varDecl nm init, ra, hEmpty, hRef, hS, hPS, hLS => by
      simp only [checkStmtsWF, Bool.and_eq_true, Bool.not_eq_true'] at hS
      obtain ⟨⟨⟨⟨hNmSafe, hNotP⟩, hNotL⟩, hInitWF⟩, _⟩ := hS
      unfold lowerStmt evalStmtFuel
      have hSh := lowerExpr_shape ctx init
      have hIH := evalExpr_lowerExpr_eq c hWF fuel ctx ast anf init hEmpty hRef hInitWF hPS hLS
      dsimp only at hSh hIH ⊢
      cases hEv : evalExprFuel c.methods fuel ast init with
      | error e =>
          rw [hEv] at hIH
          obtain ⟨err, hErr⟩ := hIH
          exact ⟨err, by simp [LowerCtx.emitNamed, evalBindingsPFuel_append, hErr, Bind.bind, Except.bind]⟩
      | ok v =>
          rw [hEv] at hIH
          obtain ⟨anf1, hAnf1, hP1, hPr1, hSf1, hTmp1, hLk1, hShI1⟩ := hIH
          have hLookV : lookupRef anf1 (lowerExpr ctx init).1 = .ok v := lookupRef_of_lookupBinding hLk1 hShI1
          let anf2 := anf1.addBinding nm v
          refine ⟨anf2, ?_, ?_, ?_, ?_, (fun _ h => by cases h), (fun _ ⟨_, h⟩ => by cases h)⟩
          · simp only [LowerCtx.emitNamed, evalBindingsPFuel_append, hAnf1, Bind.bind, Except.bind]
            rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
            simp [hLookV, Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPFuel.eq_1, anf2]
          · simp only [LowerCtx.emitNamed, hSh.2.1, hSh.2.2.1]
            refine ⟨hP1.trans hRef.paramsEq, hPr1.trans hRef.propsEq, ?_, ?_, ?_, (evalBindingsPFuel_txCtx_eq _ fuel anf anf1 _ hAnf1).trans hRef.txCtxEq, ?_⟩
            · intro x hx
              simp only [List.mem_cons] at hx
              by_cases hEq : nm = x
              · subst hEq
                rw [show anf2.lookupBinding nm = some v from lookupBinding_addBinding_self anf1 nm v, lookupLocal_setLocal_self]
              · have hxL : x ∈ ctx.locals := by rcases hx with rfl | hx'; exact absurd rfl hEq; exact hx'
                rw [show anf2.lookupBinding x = anf1.lookupBinding x from lookupBinding_addBinding_ne anf1 v hEq, lookupLocal_setLocal_ne ast v hEq]
                exact (hSf1 x (hLS x hxL)).trans (hRef.localsEq x hxL)
            · intro x hxNotL
              simp only [List.mem_cons, not_or] at hxNotL
              rw [lookupLocal_setLocal_ne ast v (Ne.symm hxNotL.1)]
              exact hRef.noExtraLocal x hxNotL.2
            · intro x hx
              simp only [List.mem_cons] at hx
              by_cases hEq : nm = x
              · subst hEq; rw [lookupLocal_setLocal_self]; rfl
              · have hxL : x ∈ ctx.locals := by rcases hx with rfl | hx'; exact absurd rfl hEq; exact hx'
                rw [lookupLocal_setLocal_ne ast v hEq]
                exact hRef.localsBound x hxL
            · intro x hx
              simp only [List.mem_cons] at hx
              rcases hx with rfl | hxL
              · exact State.shadowedIters_contains_addBinding_self anf1 x v
              · exact State.contains_eq_false_of_sublist (List.filter_sublist.trans (evalBindingsPFuel_shadowedIters_sublist _ fuel anf anf1 _ hAnf1)) (hRef.shadowedNotLocal x hxL)
          · intro k hk
            exact (lookupBinding_addBinding_ne anf1 v (Ne.symm (tempName_ne_of_safe hNmSafe))).trans (hTmp1 k hk)
          · intro x hxSafe hxND _
            simp only [declaredNamesStmt, List.mem_singleton] at hxND
            exact (lookupBinding_addBinding_ne anf1 v (Ne.symm hxND)).trans (hSf1 x hxSafe)
  | fuel, ctx, allowRet, ast, anf, .assign nm val, ra, hEmpty, hRef, hS, hPS, hLS => by
      simp only [checkStmtsWF, Bool.and_eq_true, Bool.not_eq_true', List.contains_iff_mem] at hS
      obtain ⟨⟨⟨⟨hNmSafe, hInL⟩, hNotP⟩, hValWF⟩, _⟩ := hS
      unfold lowerStmt evalStmtFuel
      have hSh := lowerExpr_shape ctx val
      have hIH := evalExpr_lowerExpr_eq c hWF fuel ctx ast anf val hEmpty hRef hValWF hPS hLS
      dsimp only at hSh hIH ⊢
      cases hEv : evalExprFuel c.methods fuel ast val with
      | error e =>
          rw [hEv] at hIH
          obtain ⟨err, hErr⟩ := hIH
          exact ⟨err, by simp [LowerCtx.emitNamed, evalBindingsPFuel_append, hErr, Bind.bind, Except.bind]⟩
      | ok v =>
          rw [hEv] at hIH
          obtain ⟨anf1, hAnf1, hP1, hPr1, hSf1, hTmp1, hLk1, hShV1⟩ := hIH
          have hLookV : lookupRef anf1 (lowerExpr ctx val).1 = .ok v := lookupRef_of_lookupBinding hLk1 hShV1
          let anf2 := anf1.addBinding nm v
          refine ⟨anf2, ?_, ?_, ?_, ?_, (fun _ h => by cases h), (fun _ ⟨_, h⟩ => by cases h)⟩
          · simp only [LowerCtx.emitNamed, evalBindingsPFuel_append, hAnf1, Bind.bind, Except.bind]
            rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
            simp [hLookV, Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPFuel.eq_1, anf2]
          · simp only [LowerCtx.emitNamed, hSh.2.1, hSh.2.2.1]
            refine ⟨hP1.trans hRef.paramsEq, hPr1.trans hRef.propsEq, ?_, ?_, ?_, (evalBindingsPFuel_txCtx_eq _ fuel anf anf1 _ hAnf1).trans hRef.txCtxEq,
              fun x hx => State.contains_eq_false_of_sublist (List.filter_sublist.trans (evalBindingsPFuel_shadowedIters_sublist _ fuel anf anf1 _ hAnf1)) (hRef.shadowedNotLocal x hx)⟩
            · intro x hx
              by_cases hEq : nm = x
              · subst hEq
                rw [show anf2.lookupBinding nm = some v from lookupBinding_addBinding_self anf1 nm v, lookupLocal_setLocal_self]
              · rw [show anf2.lookupBinding x = anf1.lookupBinding x from lookupBinding_addBinding_ne anf1 v hEq, lookupLocal_setLocal_ne ast v hEq]
                exact (hSf1 x (hLS x hx)).trans (hRef.localsEq x hx)
            · intro x hxNotL
              rw [lookupLocal_setLocal_ne ast v (fun h => hxNotL (by rw [← h]; exact hInL))]
              exact hRef.noExtraLocal x hxNotL
            · intro x hx
              by_cases hEq : nm = x
              · subst hEq; rw [lookupLocal_setLocal_self]; rfl
              · rw [lookupLocal_setLocal_ne ast v hEq]
                exact hRef.localsBound x hx
          · intro k hk
            exact (lookupBinding_addBinding_ne anf1 v (Ne.symm (tempName_ne_of_safe hNmSafe))).trans (hTmp1 k hk)
          · intro x hxSafe _ hxNA
            simp only [assignedNamesStmt, List.mem_singleton] at hxNA
            exact (lookupBinding_addBinding_ne anf1 v (Ne.symm hxNA)).trans (hSf1 x hxSafe)
  | fuel, ctx, allowRet, ast, anf, .assert cond, ra, hEmpty, hRef, hS, hPS, hLS => by
      simp only [checkStmtsWF, Bool.and_eq_true] at hS
      obtain ⟨hCondWF, _⟩ := hS
      unfold lowerStmt evalStmtFuel
      have hSh := lowerExpr_shape ctx cond
      have hIH := evalExpr_lowerExpr_eq c hWF fuel ctx ast anf cond hEmpty hRef hCondWF hPS hLS
      dsimp only at hSh hIH ⊢
      cases hEv : evalExprFuel c.methods fuel ast cond with
      | error e =>
          rw [hEv] at hIH
          obtain ⟨err, hErr⟩ := hIH
          exact ⟨err, by simp [LowerCtx.emitFresh, evalBindingsPFuel_append, hErr, Bind.bind, Except.bind]⟩
      | ok cv =>
          rw [hEv] at hIH
          obtain ⟨anf1, hAnf1, hP1, hPr1, hSf1, hTmp1, hLk1, hShC1⟩ := hIH
          have hLookC : lookupRef anf1 (lowerExpr ctx cond).1 = .ok cv := lookupRef_of_lookupBinding hLk1 hShC1
          simp only [Bind.bind, Except.bind]
          cases cv with
          | vBigint _ | vBytes _ | vThis | vOpaque _ =>
              refine ⟨.typeError "assert expects boolean", ?_⟩
              simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hAnf1, Bind.bind, Except.bind]
              rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
              simp [hLookC, Bind.bind, Except.bind]
          | vBool b =>
              cases b with
              | false =>
                  refine ⟨.assertFailed, ?_⟩
                  simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hAnf1, Bind.bind, Except.bind]
                  rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
                  simp [hLookC, Bind.bind, Except.bind]
              | true =>
                  let anf2 := anf1.addBinding (tempName (lowerExpr ctx cond).2.nextTemp) (.vBool true)
                  refine ⟨anf2, ?_, ?_, ?_, ?_, (fun _ h => by cases h), (fun _ _ => ?_)⟩
                  · simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hAnf1, Bind.bind, Except.bind]
                    rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
                    simp [hLookC, Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPFuel.eq_1, anf2]
                  · simp only [LowerCtx.emitFresh, hSh.2.1, hSh.2.2.1]
                    refine ⟨hP1.trans hRef.paramsEq, hPr1.trans hRef.propsEq, ?_, hRef.noExtraLocal, hRef.localsBound, (evalBindingsPFuel_txCtx_eq _ fuel anf anf1 _ hAnf1).trans hRef.txCtxEq,
                      fun x hx => State.contains_eq_false_of_sublist (List.filter_sublist.trans (evalBindingsPFuel_shadowedIters_sublist _ fuel anf anf1 _ hAnf1)) (hRef.shadowedNotLocal x hx)⟩
                    intro x hx
                    exact (lookupBinding_addBinding_ne anf1 _ (tempName_ne_of_safe (hLS x hx))).trans ((hSf1 x (hLS x hx)).trans (hRef.localsEq x hx))
                  · intro k hk
                    exact (lookupBinding_addBinding_ne anf1 _ (tempName_ne_of_lt (Nat.lt_of_lt_of_le hk hSh.1))).trans (hTmp1 k hk)
                  · intro x hxSafe _ _
                    exact (lookupBinding_addBinding_ne anf1 _ (tempName_ne_of_safe hxSafe)).trans (hSf1 x hxSafe)
                  · exact ⟨⟨tempName (lowerExpr ctx cond).2.nextTemp, .assert (lowerExpr ctx cond).1, none⟩,
                      List.getLast?_concat, lookupBinding_addBinding_self anf1 _ _⟩
  | fuel, ctx, allowRet, ast, anf, .ifStmt cond thn els, ra, hEmpty, hRef, hS, hPS, hLS => by
      simp only [checkStmtsWF, Bool.and_eq_true] at hS
      obtain ⟨⟨⟨hCondWF, hThnWF⟩, hElsWF⟩, _⟩ := hS
      unfold lowerStmt evalStmtFuel
      have hShC := lowerExpr_shape ctx cond
      have hIHc := evalExpr_lowerExpr_eq c hWF fuel ctx ast anf cond hEmpty hRef hCondWF hPS hLS
      dsimp only at hShC hIHc ⊢
      let cRef := (lowerExpr ctx cond).1
      let ctx1 := (lowerExpr ctx cond).2
      let directLocals := (dedupStringsOrder [] (directAssignedNamesStmts thn ++ directAssignedNamesStmts els)).filter (ctx1.locals.contains ·)
      let nestedLocals := (dedupStringsOrder directLocals (nestedAssignedNamesStmts false thn ++ nestedAssignedNamesStmts false els)).filter (fun nm => ctx1.locals.contains nm && ra.contains nm)
      let reassigned := directLocals ++ nestedLocals
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      let tCtx := lowerStmts tInit thn ra
      let eInit : LowerCtx := { nextTemp := tCtx.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      let eCtx := lowerStmts eInit els ra
      have hShT := lowerStmts_shape tInit ra thn
      have hShE := lowerStmts_shape eInit ra els
      have hReassMem : ∀ r ∈ reassigned, r ∈ ctx.locals := by
        intro r hr
        simp only [reassigned, directLocals, nestedLocals, List.mem_append, List.mem_filter,
          Bool.and_eq_true, List.contains_iff_mem] at hr
        rw [← hShC.2.2.1]
        rcases hr with ⟨_, hL⟩ | ⟨_, hL, _⟩ <;> exact hL
      cases hEvC : evalExprFuel c.methods fuel ast cond with
      | error eC =>
          rw [hEvC] at hIHc
          obtain ⟨err, hErrC⟩ := hIHc
          exact ⟨err, by simp [LowerCtx.emitFresh, evalBindingsPFuel_append, hErrC, Bind.bind, Except.bind]⟩
      | ok cv =>
          rw [hEvC] at hIHc
          obtain ⟨anf1, hEv1, hP1, hPr1, hSf1, hTmp1, hLk1, hShC1⟩ := hIHc
          have hLookC : lookupRef anf1 cRef = .ok cv := lookupRef_of_lookupBinding hLk1 hShC1
          have hRef1 : StateRefines ctx1.params ctx1.locals ast anf1 := by
            rw [show ctx1.params = ctx.params from hShC.2.1, show ctx1.locals = ctx.locals from hShC.2.2.1]
            exact ⟨hP1.trans hRef.paramsEq, hPr1.trans hRef.propsEq,
              fun x hx => (hSf1 x (hLS x hx)).trans (hRef.localsEq x hx),
              hRef.noExtraLocal, hRef.localsBound,
              (evalBindingsPFuel_txCtx_eq _ fuel anf anf1 _ hEv1).trans hRef.txCtxEq,
              fun x hx => State.contains_eq_false_of_sublist (evalBindingsPFuel_shadowedIters_sublist _ fuel anf anf1 _ hEv1) (hRef.shadowedNotLocal x hx)⟩
          simp only [Bind.bind, Except.bind]
          cases cv with
          | vBigint _ | vBytes _ | vThis | vOpaque _ =>
              refine ⟨.typeError "if expects boolean condition", ?_⟩
              simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hEv1, Bind.bind, Except.bind]
              rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel
              simp [cRef, hLookC, Bind.bind, Except.bind]
          | vBool b =>
              cases b with
              | true =>
                  have hIHt := evalStmts_lowerStmts_eq c hWF fuel tInit false ast anf1 thn ra rfl hRef1
                    (by rw [show tInit.params = ctx.params from hShC.2.1, show tInit.locals = ctx.locals from hShC.2.2.1]; exact hThnWF)
                    (by rw [show tInit.params = ctx.params from hShC.2.1]; exact hPS)
                    (by rw [show tInit.locals = ctx.locals from hShC.2.2.1]; exact hLS)
                  cases hEvT : evalStmtsFuel c.methods fuel ast thn with
                  | error eT =>
                      rw [hEvT] at hIHt
                      obtain ⟨err, hErrT⟩ := hIHt
                      refine ⟨err, ?_⟩
                      simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hEv1, Bind.bind, Except.bind]
                      have hTBsErr : evalBindingsPFuel fuel (lowerContract c).methods anf1
                          (if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then (tCtx.bindings ++ emitMergeTail reassigned, eCtx.bindings ++ emitMergeTail reassigned, reassigned) else (tCtx.bindings, eCtx.bindings, [])).1 = .error err := by
                        split
                        · rw [evalBindingsPFuel_append, show evalBindingsPFuel fuel (lowerContract c).methods anf1 tCtx.bindings = .error err from hErrT]; rfl
                        · exact hErrT
                      exact evalBindingsPFuel_ifVal_true_err fuel (lowerContract c).methods anf1
                        (tempName eCtx.nextTemp) cRef _ _ _ err hLookC hTBsErr
                  | ok resT =>
                      rcases resT with ⟨_, astT⟩
                      rw [hEvT] at hIHt
                      obtain ⟨anfT, hEvAnfT, hRefT, hTmpT, hSfT, _, _⟩ := hIHt
                      let thnBs := if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then tCtx.bindings ++ emitMergeTail reassigned else tCtx.bindings
                      have hThnBsOk :
                          ∃ anfT',
                            evalBindingsPFuel fuel (lowerContract c).methods anf1 thnBs = .ok anfT' ∧
                            anfT'.params = anfT.params ∧ anfT'.props = anfT.props ∧
                            anfT'.shadowedIters.Sublist anfT.shadowedIters ∧
                            (∀ x, isSafeUserName x = true → anfT'.lookupBinding x = anfT.lookupBinding x) ∧
                            (∀ k, k < ctx1.nextTemp → anfT'.lookupBinding (tempName k) = anf1.lookupBinding (tempName k)) := by
                        dsimp only [thnBs]
                        by_cases hLen : reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty)
                        · simp only [hLen, ↓reduceIte, evalBindingsPFuel_append]
                          rw [show evalBindingsPFuel fuel (lowerContract c).methods anf1 tCtx.bindings = .ok anfT from hEvAnfT]
                          simp only [Bind.bind, Except.bind]
                          have hBoundR : ∀ r ∈ reassigned, (anfT.lookupBinding r).isSome = true := by
                            intro r hr
                            have hrL : r ∈ ctx1.locals := hShC.2.2.1 ▸ hReassMem r hr
                            have hrTL : r ∈ tCtx.locals := hShT.2.2.1 r hrL
                            rw [hRefT.localsEq r hrTL]; exact hRefT.localsBound r hrTL
                          have hNoShR : ∀ r ∈ reassigned, anfT.shadowedIters.contains r = false := by
                            intro r hr
                            have hrL : r ∈ ctx1.locals := hShC.2.2.1 ▸ hReassMem r hr
                            exact hRefT.shadowedNotLocal r (hShT.2.2.1 r hrL)
                          obtain ⟨anfM, hEvM, hPM, hPrM, hSubM, hSfM, hTmpM⟩ :=
                            evalBindingsPFuel_emitMergeTail fuel (lowerContract c).methods reassigned anfT
                              (fun r hr => hLS r (hReassMem r hr)) hBoundR hNoShR
                          exact ⟨anfM, hEvM, hPM, hPrM, hSubM, hSfM, fun k hk => (hTmpM k).trans (hTmpT k hk)⟩
                        · simp only [hLen]
                          exact ⟨anfT, hEvAnfT, rfl, rfl, List.Sublist.refl _, fun _ _ => rfl, hTmpT⟩
                      obtain ⟨anfT', hEvT', hPT', hPrT', hSubT', hSfT', hTmpT'⟩ := hThnBsOk
                      let resV : Value := match thnBs.getLast? with | some lb => (anfT'.lookupBinding lb.name).getD (.vBool true) | none => .vBool true
                      let anf2 := anfT'.addBinding (tempName eCtx.nextTemp) resV
                      refine ⟨anf2, ?_, ?_, ?_, ?_, (fun _ h => by cases h), (fun _ ⟨_, h⟩ => by cases h)⟩
                      · simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hEv1, Bind.bind, Except.bind]
                        have hEqThn : (if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then (tCtx.bindings ++ emitMergeTail reassigned, eCtx.bindings ++ emitMergeTail reassigned, reassigned) else (tCtx.bindings, eCtx.bindings, [])).1 = thnBs := by
                          dsimp only [thnBs]; split <;> rfl
                        have hEvT'' : evalBindingsPFuel fuel (lowerContract c).methods anf1
                            (if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then (tCtx.bindings ++ emitMergeTail reassigned, eCtx.bindings ++ emitMergeTail reassigned, reassigned) else (tCtx.bindings, eCtx.bindings, [])).1 = .ok anfT' := by
                          rw [hEqThn]; exact hEvT'
                        have hStep := evalBindingsPFuel_ifVal_true_ok fuel (lowerContract c).methods anf1 anfT'
                          (tempName eCtx.nextTemp) cRef
                          (if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then (tCtx.bindings ++ emitMergeTail reassigned, eCtx.bindings ++ emitMergeTail reassigned, reassigned) else (tCtx.bindings, eCtx.bindings, [])).1
                          (if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then (tCtx.bindings ++ emitMergeTail reassigned, eCtx.bindings ++ emitMergeTail reassigned, reassigned) else (tCtx.bindings, eCtx.bindings, [])).2.1
                          (if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then (tCtx.bindings ++ emitMergeTail reassigned, eCtx.bindings ++ emitMergeTail reassigned, reassigned) else (tCtx.bindings, eCtx.bindings, [])).2.2
                          hLookC hEvT''
                        exact hStep.trans (by rw [hEqThn])
                      · simp only [LowerCtx.emitFresh, hShC.2.1, hShC.2.2.1]
                        refine ⟨hPT'.trans hRefT.paramsEq, hPrT'.trans hRefT.propsEq, ?_, ?_, ?_, (evalBindingsPFuel_txCtx_eq _ fuel anf1 anfT' _ hEvT').trans ((evalBindingsPFuel_txCtx_eq _ fuel anf1 anfT _ hEvAnfT).symm.trans hRefT.txCtxEq),
                          fun x hx => State.contains_eq_false_of_sublist (List.filter_sublist.trans hSubT') (hRefT.shadowedNotLocal x (hShT.2.2.1 x (hShC.2.2.1 ▸ hx)))⟩
                        · intro x hx
                          have hxTL : x ∈ tCtx.locals := hShT.2.2.1 x (hShC.2.2.1 ▸ hx)
                          rw [ASTState.lookupLocal_restoreScope, hRef.localsBound x hx]
                          simp only [↓reduceIte]
                          exact (lookupBinding_addBinding_ne anfT' resV (tempName_ne_of_safe (hLS x hx))).trans ((hSfT' x (hLS x hx)).trans (hRefT.localsEq x hxTL))
                        · intro x hxNotL
                          rw [ASTState.lookupLocal_restoreScope, hRef.noExtraLocal x hxNotL]; rfl
                        · intro x hx
                          rw [ASTState.lookupLocal_restoreScope, hRef.localsBound x hx]
                          simp only [↓reduceIte]
                          exact hRefT.localsBound x (hShT.2.2.1 x (hShC.2.2.1 ▸ hx))
                      · intro k hk
                        have hLtE : k < eCtx.nextTemp := Nat.lt_of_lt_of_le (Nat.lt_of_lt_of_le (Nat.lt_of_lt_of_le hk hShC.1) hShT.1) hShE.1
                        exact (lookupBinding_addBinding_ne anfT' resV (tempName_ne_of_lt hLtE)).trans ((hTmpT' k (Nat.lt_of_lt_of_le hk hShC.1)).trans (hTmp1 k hk))
                      · intro x hxSafe hxND hxNA
                        simp only [declaredNamesStmt, assignedNamesStmt, List.mem_append, not_or] at hxND hxNA
                        exact (lookupBinding_addBinding_ne anfT' resV (tempName_ne_of_safe hxSafe)).trans ((hSfT' x hxSafe).trans ((hSfT x hxSafe hxND.1 hxNA.1).trans (hSf1 x hxSafe)))
              | false =>
                  have hIHe := evalStmts_lowerStmts_eq c hWF fuel eInit false ast anf1 els ra rfl hRef1
                    (by rw [show eInit.params = ctx.params from hShC.2.1, show eInit.locals = ctx.locals from hShC.2.2.1]; exact hElsWF)
                    (by rw [show eInit.params = ctx.params from hShC.2.1]; exact hPS)
                    (by rw [show eInit.locals = ctx.locals from hShC.2.2.1]; exact hLS)
                  cases hEvE : evalStmtsFuel c.methods fuel ast els with
                  | error eE =>
                      rw [hEvE] at hIHe
                      obtain ⟨err, hErrE⟩ := hIHe
                      refine ⟨err, ?_⟩
                      simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hEv1, Bind.bind, Except.bind]
                      have hEBsErr : evalBindingsPFuel fuel (lowerContract c).methods anf1
                          (if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then (tCtx.bindings ++ emitMergeTail reassigned, eCtx.bindings ++ emitMergeTail reassigned, reassigned) else (tCtx.bindings, eCtx.bindings, [])).2.1 = .error err := by
                        split
                        · rw [evalBindingsPFuel_append, show evalBindingsPFuel fuel (lowerContract c).methods anf1 eCtx.bindings = .error err from hErrE]; rfl
                        · exact hErrE
                      exact evalBindingsPFuel_ifVal_false_err fuel (lowerContract c).methods anf1
                        (tempName eCtx.nextTemp) cRef _ _ _ err hLookC hEBsErr
                  | ok resE =>
                      rcases resE with ⟨_, astE⟩
                      rw [hEvE] at hIHe
                      obtain ⟨anfE, hEvAnfE, hRefE, hTmpE, hSfE, _, _⟩ := hIHe
                      let elsBs := if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then eCtx.bindings ++ emitMergeTail reassigned else eCtx.bindings
                      have hElsBsOk :
                          ∃ anfE',
                            evalBindingsPFuel fuel (lowerContract c).methods anf1 elsBs = .ok anfE' ∧
                            anfE'.params = anfE.params ∧ anfE'.props = anfE.props ∧
                            anfE'.shadowedIters.Sublist anfE.shadowedIters ∧
                            (∀ x, isSafeUserName x = true → anfE'.lookupBinding x = anfE.lookupBinding x) ∧
                            (∀ k, k < ctx1.nextTemp → anfE'.lookupBinding (tempName k) = anf1.lookupBinding (tempName k)) := by
                        dsimp only [elsBs]
                        by_cases hLen : reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty)
                        · simp only [hLen, ↓reduceIte, evalBindingsPFuel_append]
                          rw [show evalBindingsPFuel fuel (lowerContract c).methods anf1 eCtx.bindings = .ok anfE from hEvAnfE]
                          simp only [Bind.bind, Except.bind]
                          have hBoundR : ∀ r ∈ reassigned, (anfE.lookupBinding r).isSome = true := by
                            intro r hr
                            have hrL : r ∈ ctx1.locals := hShC.2.2.1 ▸ hReassMem r hr
                            have hrEL : r ∈ eCtx.locals := hShE.2.2.1 r hrL
                            rw [hRefE.localsEq r hrEL]; exact hRefE.localsBound r hrEL
                          have hNoShR : ∀ r ∈ reassigned, anfE.shadowedIters.contains r = false := by
                            intro r hr
                            have hrL : r ∈ ctx1.locals := hShC.2.2.1 ▸ hReassMem r hr
                            exact hRefE.shadowedNotLocal r (hShE.2.2.1 r hrL)
                          obtain ⟨anfM, hEvM, hPM, hPrM, hSubM, hSfM, hTmpM⟩ :=
                            evalBindingsPFuel_emitMergeTail fuel (lowerContract c).methods reassigned anfE
                              (fun r hr => hLS r (hReassMem r hr)) hBoundR hNoShR
                          exact ⟨anfM, hEvM, hPM, hPrM, hSubM, hSfM, fun k hk => (hTmpM k).trans (hTmpE k (Nat.lt_of_lt_of_le hk hShT.1))⟩
                        · simp only [hLen]
                          exact ⟨anfE, hEvAnfE, rfl, rfl, List.Sublist.refl _, fun _ _ => rfl, fun k hk => hTmpE k (Nat.lt_of_lt_of_le hk hShT.1)⟩
                      obtain ⟨anfE', hEvE', hPE', hPrE', hSubE', hSfE', hTmpE'⟩ := hElsBsOk
                      let resV : Value := match elsBs.getLast? with | some lb => (anfE'.lookupBinding lb.name).getD (.vBool false) | none => .vBool false
                      let anf2 := anfE'.addBinding (tempName eCtx.nextTemp) resV
                      refine ⟨anf2, ?_, ?_, ?_, ?_, (fun _ h => by cases h), (fun _ ⟨_, h⟩ => by cases h)⟩
                      · simp only [LowerCtx.emitFresh, evalBindingsPFuel_append, hEv1, Bind.bind, Except.bind]
                        have hEqEls : (if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then (tCtx.bindings ++ emitMergeTail reassigned, eCtx.bindings ++ emitMergeTail reassigned, reassigned) else (tCtx.bindings, eCtx.bindings, [])).2.1 = elsBs := by
                          dsimp only [elsBs]; split <;> rfl
                        have hEvE'' : evalBindingsPFuel fuel (lowerContract c).methods anf1
                            (if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then (tCtx.bindings ++ emitMergeTail reassigned, eCtx.bindings ++ emitMergeTail reassigned, reassigned) else (tCtx.bindings, eCtx.bindings, [])).2.1 = .ok anfE' := by
                          rw [hEqEls]; exact hEvE'
                        have hStep := evalBindingsPFuel_ifVal_false_ok fuel (lowerContract c).methods anf1 anfE'
                          (tempName eCtx.nextTemp) cRef
                          (if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then (tCtx.bindings ++ emitMergeTail reassigned, eCtx.bindings ++ emitMergeTail reassigned, reassigned) else (tCtx.bindings, eCtx.bindings, [])).1
                          (if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then (tCtx.bindings ++ emitMergeTail reassigned, eCtx.bindings ++ emitMergeTail reassigned, reassigned) else (tCtx.bindings, eCtx.bindings, [])).2.1
                          (if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then (tCtx.bindings ++ emitMergeTail reassigned, eCtx.bindings ++ emitMergeTail reassigned, reassigned) else (tCtx.bindings, eCtx.bindings, [])).2.2
                          hLookC hEvE''
                        exact hStep.trans (by rw [hEqEls])
                      · simp only [LowerCtx.emitFresh, hShC.2.1, hShC.2.2.1]
                        refine ⟨hPE'.trans hRefE.paramsEq, hPrE'.trans hRefE.propsEq, ?_, ?_, ?_, (evalBindingsPFuel_txCtx_eq _ fuel anf1 anfE' _ hEvE').trans ((evalBindingsPFuel_txCtx_eq _ fuel anf1 anfE _ hEvAnfE).symm.trans hRefE.txCtxEq),
                          fun x hx => State.contains_eq_false_of_sublist (List.filter_sublist.trans hSubE') (hRefE.shadowedNotLocal x (hShE.2.2.1 x (hShC.2.2.1 ▸ hx)))⟩
                        · intro x hx
                          have hxEL : x ∈ eCtx.locals := hShE.2.2.1 x (hShC.2.2.1 ▸ hx)
                          rw [ASTState.lookupLocal_restoreScope, hRef.localsBound x hx]
                          simp only [↓reduceIte]
                          exact (lookupBinding_addBinding_ne anfE' resV (tempName_ne_of_safe (hLS x hx))).trans ((hSfE' x (hLS x hx)).trans (hRefE.localsEq x hxEL))
                        · intro x hxNotL
                          rw [ASTState.lookupLocal_restoreScope, hRef.noExtraLocal x hxNotL]; rfl
                        · intro x hx
                          rw [ASTState.lookupLocal_restoreScope, hRef.localsBound x hx]
                          simp only [↓reduceIte]
                          exact hRefE.localsBound x (hShE.2.2.1 x (hShC.2.2.1 ▸ hx))
                      · intro k hk
                        have hLtE : k < eCtx.nextTemp := Nat.lt_of_lt_of_le (Nat.lt_of_lt_of_le (Nat.lt_of_lt_of_le hk hShC.1) hShT.1) hShE.1
                        exact (lookupBinding_addBinding_ne anfE' resV (tempName_ne_of_lt hLtE)).trans ((hTmpE' k (Nat.lt_of_lt_of_le hk hShC.1)).trans (hTmp1 k hk))
                      · intro x hxSafe hxND hxNA
                        simp only [declaredNamesStmt, assignedNamesStmt, List.mem_append, not_or] at hxND hxNA
                        exact (lookupBinding_addBinding_ne anfE' resV (tempName_ne_of_safe hxSafe)).trans ((hSfE' x hxSafe).trans ((hSfE x hxSafe hxND.2 hxNA.2).trans (hSf1 x hxSafe)))
  | fuel, ctx, allowRet, ast, anf, .forLoop iv start count step body, ra, hEmpty, hRef, hS, hPS, hLS => by
      simp only [checkStmtsWF, Bool.and_eq_true, Bool.not_eq_true'] at hS
      obtain ⟨⟨⟨⟨⟨hIvSafe, hIvNotP⟩, hIvNotL⟩, hIvNotDecl⟩, hBodyWF⟩, _⟩ := hS
      unfold lowerStmt evalStmtFuel
      let bodyReads := stmtsReads body ++ ra
      let bInit : LowerCtx := { nextTemp := ctx.nextTemp, params := iv :: ctx.params, locals := ctx.locals, bindings := [] }
      let bCtx := lowerStmts bInit body bodyReads
      have hShB := lowerStmts_shape bInit bodyReads body
      have hLoopIH := runForLoop_lowerLoop_eq c hWF fuel ctx iv body bodyReads count ast anf start step
        hRef hIvSafe (not_mem_of_contains_false hIvNotP) (not_mem_of_contains_false hIvNotL) hBodyWF hPS hLS
      cases hEvL : runForLoopFuel c.methods fuel iv body count ast start step with
      | error eL =>
          rw [hEvL] at hLoopIH
          obtain ⟨err, hErrL⟩ := hLoopIH
          refine ⟨err, ?_⟩
          simp only [LowerCtx.emitFresh, hEmpty, List.nil_append]
          exact evalBindingsPFuel_loop_err fuel (lowerContract c).methods anf
            (tempName bCtx.nextTemp) iv count bCtx.bindings start step err hErrL
      | ok astL =>
          rw [hEvL] at hLoopIH
          obtain ⟨anfL, hEvAnfL, hRefL, hTmpL, hSfL⟩ := hLoopIH
          let anf2 := anfL.addBinding (tempName bCtx.nextTemp) (.vBool true)
          refine ⟨anf2, ?_, ?_, ?_, ?_, (fun _ h => by cases h), (fun _ ⟨_, h⟩ => by cases h)⟩
          · simp only [LowerCtx.emitFresh, hEmpty, List.nil_append]
            exact evalBindingsPFuel_loop_ok fuel (lowerContract c).methods anf anfL
              (tempName bCtx.nextTemp) iv count bCtx.bindings start step hEvAnfL
          · simp only [LowerCtx.emitFresh]
            refine ⟨hRefL.paramsEq, hRefL.propsEq, ?_, hRefL.noExtraLocal, hRefL.localsBound, hRefL.txCtxEq,
              fun x hx => State.contains_eq_false_of_sublist List.filter_sublist (hRefL.shadowedNotLocal x hx)⟩
            intro x hx
            exact (lookupBinding_addBinding_ne anfL _ (tempName_ne_of_safe (hLS x hx))).trans (hRefL.localsEq x hx)
          · intro k hk
            exact (lookupBinding_addBinding_ne anfL _ (tempName_ne_of_lt (Nat.lt_of_lt_of_le hk hShB.1))).trans (hTmpL k hk)
          · intro x hxSafe hxND hxNA
            simp only [declaredNamesStmt, assignedNamesStmt, List.mem_cons, not_or] at hxND hxNA
            exact (lookupBinding_addBinding_ne anfL _ (tempName_ne_of_safe hxSafe)).trans (hSfL x hxSafe hxND.2 hxNA)
  | fuel, ctx, allowRet, ast, anf, .exprStmt e, ra, hEmpty, hRef, hS, hPS, hLS => by
      simp only [checkStmtsWF, Bool.and_eq_true] at hS
      obtain ⟨hEWF, _⟩ := hS
      unfold lowerStmt evalStmtFuel
      have hSh := lowerExpr_shape ctx e
      have hIH := evalExpr_lowerExpr_eq c hWF fuel ctx ast anf e hEmpty hRef hEWF hPS hLS
      dsimp only at hSh hIH ⊢
      cases hEv : evalExprFuel c.methods fuel ast e with
      | error err => rw [hEv] at hIH; exact hIH
      | ok v =>
          rw [hEv] at hIH
          obtain ⟨anf1, hAnf1, hP1, hPr1, hSf1, hTmp1, _, _⟩ := hIH
          refine ⟨anf1, hAnf1, ?_, hTmp1, fun x hx _ _ => hSf1 x hx, (fun _ h => by cases h), (fun _ ⟨_, h⟩ => by cases h)⟩
          rw [hSh.2.1, hSh.2.2.1]
          exact ⟨hP1.trans hRef.paramsEq, hPr1.trans hRef.propsEq,
            fun x hx => (hSf1 x (hLS x hx)).trans (hRef.localsEq x hx),
            hRef.noExtraLocal, hRef.localsBound,
            (evalBindingsPFuel_txCtx_eq _ fuel anf anf1 _ hAnf1).trans hRef.txCtxEq,
            fun x hx => State.contains_eq_false_of_sublist (evalBindingsPFuel_shadowedIters_sublist _ fuel anf anf1 _ hAnf1) (hRef.shadowedNotLocal x hx)⟩
  | fuel, ctx, allowRet, ast, anf, .rawScript bytes inA outA, ra, hEmpty, hRef, _, _, hLS => by
      unfold lowerStmt evalStmtFuel
      simp only [LowerCtx.emitFresh, hEmpty, List.nil_append]
      refine ⟨anf.addBinding (tempName ctx.nextTemp) (.vBytes bytes), ?_, ?_, ?_, ?_, (fun _ h => by cases h), (fun _ ⟨_, h⟩ => by cases h)⟩
      · rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
        simp [Bind.bind, Except.bind, evalBindingsPFuel.eq_1]
      · exact ⟨hRef.paramsEq, hRef.propsEq,
          fun x hx => (lookupBinding_addBinding_ne anf (.vBytes bytes) (tempName_ne_of_safe (hLS x hx))).trans (hRef.localsEq x hx),
          hRef.noExtraLocal, hRef.localsBound, hRef.txCtxEq,
          fun x hx => State.contains_eq_false_of_sublist List.filter_sublist (hRef.shadowedNotLocal x hx)⟩
      · intro k hk
        exact lookupBinding_addBinding_ne anf (.vBytes bytes) (tempName_ne_of_lt hk)
      · intro x hxSafe _ _
        exact lookupBinding_addBinding_ne anf (.vBytes bytes) (tempName_ne_of_safe hxSafe)
  | fuel, ctx, allowRet, ast, anf, .returnStmt e, ra, hEmpty, hRef, hS, hPS, hLS => by
      simp only [checkStmtsWF, Bool.and_eq_true] at hS
      obtain ⟨_, hEWF⟩ := hS
      unfold lowerStmt evalStmtFuel
      have hSh := lowerExpr_shape ctx e
      have hIH := evalExpr_lowerExpr_eq c hWF fuel ctx ast anf e hEmpty hRef hEWF hPS hLS
      dsimp only at hSh hIH ⊢
      cases hEv : evalExprFuel c.methods fuel ast e with
      | error err =>
          rw [hEv] at hIH
          obtain ⟨errA, hErrA⟩ := hIH
          refine ⟨errA, ?_⟩
          split
          · exact hErrA
          · simp [LowerCtx.emitFresh, evalBindingsPFuel_append, hErrA, Bind.bind, Except.bind]
      | ok v =>
          rw [hEv] at hIH
          obtain ⟨anf1, hAnf1, hP1, hPr1, hSf1, hTmp1, hLk1, hShR1⟩ := hIH
          by_cases hGt : (lowerExpr ctx e).2.nextTemp > ctx.nextTemp
          · simp only [hGt, ↓reduceIte]
            rcases hSh.2.2.2 with ⟨_, _, _, hEqN, _⟩ | ⟨k, _, _, hRefEq, lb, hLb, hLbNm⟩
            · omega
            · refine ⟨anf1, hAnf1, ?_, hTmp1, fun x hx _ _ => hSf1 x hx, ?_, fun h => by cases h⟩
              · rw [hSh.2.1, hSh.2.2.1]
                exact ⟨hP1.trans hRef.paramsEq, hPr1.trans hRef.propsEq,
                  fun x hx => (hSf1 x (hLS x hx)).trans (hRef.localsEq x hx),
                  hRef.noExtraLocal, hRef.localsBound,
                  (evalBindingsPFuel_txCtx_eq _ fuel anf anf1 _ hAnf1).trans hRef.txCtxEq,
                  fun x hx => State.contains_eq_false_of_sublist (evalBindingsPFuel_shadowedIters_sublist _ fuel anf anf1 _ hAnf1) (hRef.shadowedNotLocal x hx)⟩
              · intro v' hv'; injection hv' with hEqV; subst hEqV
                exact ⟨lb, hLb, by rw [hLbNm, ← hRefEq]; exact hLk1⟩
          · simp only [hGt, ↓reduceIte, LowerCtx.emitFresh]
            have hLookR : lookupRef anf1 (lowerExpr ctx e).1 = .ok v := lookupRef_of_lookupBinding hLk1 hShR1
            let anf2 := anf1.addBinding (tempName (lowerExpr ctx e).2.nextTemp) v
            refine ⟨anf2, ?_, ?_, ?_, ?_, ?_, fun h => by cases h⟩
            · rw [evalBindingsPFuel_append, hAnf1]; simp only [Bind.bind, Except.bind]
              rw [evalBindingsPFuel.eq_2]; unfold evalValuePFuel evalValue
              simp [hLookR, Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPFuel.eq_1, anf2]
            · rw [hSh.2.1, hSh.2.2.1]
              refine ⟨hP1.trans hRef.paramsEq, hPr1.trans hRef.propsEq, ?_, hRef.noExtraLocal, hRef.localsBound, (evalBindingsPFuel_txCtx_eq _ fuel anf anf1 _ hAnf1).trans hRef.txCtxEq,
                fun x hx => State.contains_eq_false_of_sublist (List.filter_sublist.trans (evalBindingsPFuel_shadowedIters_sublist _ fuel anf anf1 _ hAnf1)) (hRef.shadowedNotLocal x hx)⟩
              intro x hx
              exact (lookupBinding_addBinding_ne anf1 v (tempName_ne_of_safe (hLS x hx))).trans ((hSf1 x (hLS x hx)).trans (hRef.localsEq x hx))
            · intro k hk
              exact (lookupBinding_addBinding_ne anf1 v (tempName_ne_of_lt (Nat.lt_of_lt_of_le hk hSh.1))).trans (hTmp1 k hk)
            · intro x hxSafe _ _
              exact (lookupBinding_addBinding_ne anf1 v (tempName_ne_of_safe hxSafe)).trans (hSf1 x hxSafe)
            · intro v' hv'; injection hv' with hEqV; subst hEqV
              exact ⟨⟨tempName (lowerExpr ctx e).2.nextTemp, .loadConst (.refAlias (lowerExpr ctx e).1), none⟩,
                List.getLast?_concat, lookupBinding_addBinding_self anf1 _ v⟩
termination_by fuel _ _ _ _ st _ _ _ _ _ _ => (fuel, sizeOf st, 1)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem evalStmts_lowerStmts_eq (c : ContractAST) (hWF : checkContractASTWF c = true) :
    ∀ (fuel : Nat) (ctx : LowerCtx) (allowRet : Bool) (ast : ASTState) (anf : State) (ss : List Stmt)
      (ra : List String),
      ctx.bindings = [] →
      StateRefines ctx.params ctx.locals ast anf →
      checkStmtsWF c.methods allowRet ctx.params ctx.locals ss = true →
      (∀ p ∈ ctx.params, isSafeUserName p = true) →
      (∀ x ∈ ctx.locals, isSafeUserName x = true) →
      let ctx' := lowerStmts ctx ss ra
      match evalStmtsFuel c.methods fuel ast ss with
      | .error _ =>
          ∃ err, evalBindingsPFuel fuel (lowerContract c).methods anf ctx'.bindings = .error err
      | .ok (retOpt, ast') =>
          ∃ anf',
            evalBindingsPFuel fuel (lowerContract c).methods anf ctx'.bindings = .ok anf' ∧
            StateRefines ctx'.params ctx'.locals ast' anf' ∧
            (∀ k, k < ctx.nextTemp → anf'.lookupBinding (tempName k) = anf.lookupBinding (tempName k)) ∧
            (∀ x, isSafeUserName x = true → x ∉ declaredNamesStmts ss → x ∉ assignedNamesStmts ss →
              anf'.lookupBinding x = anf.lookupBinding x) ∧
            (∀ v, retOpt = some v → ∃ lb, ctx'.bindings.getLast? = some lb ∧ anf'.lookupBinding lb.name = some v) ∧
            (retOpt = none → (∃ cond, ss.getLast? = some (.assert cond)) →
              ∃ lb, ctx'.bindings.getLast? = some lb ∧ anf'.lookupBinding lb.name = some (.vBool true))
  | fuel, ctx, allowRet, ast, anf, [], ra, hEmpty, hRef, _, _, _ => by
      simp only [lowerStmts, evalStmtsFuel, hEmpty]
      exact ⟨anf, by rw [evalBindingsPFuel.eq_1], hRef, fun _ _ => rfl, fun _ _ _ _ => rfl,
        (fun _ h => by cases h), (fun _ ⟨_, h⟩ => by simp at h)⟩
  | fuel, ctx, allowRet, ast, anf, [st], ra, hEmpty, hRef, hS, hPS, hLS => by
      have h1 := evalStmt_lowerStmt_eq c hWF fuel ctx allowRet ast anf st (stmtsReads [] ++ ra) hEmpty hRef hS hPS hLS
      simp only [lowerStmts, evalStmtsFuel, declaredNamesStmts, assignedNamesStmts, List.append_nil,
        List.getLast?_singleton, Option.some.injEq] at h1 ⊢
      exact h1
  | fuel, ctx, allowRet, ast, anf, st :: st2 :: rest, ra, hEmpty, hRef, hS, hPS, hLS => by
      let raSt := stmtsReads (st2 :: rest) ++ ra
      have hSplit :
          checkStmtsWF c.methods false ctx.params ctx.locals [st] = true ∧
          checkStmtsWF c.methods allowRet (lowerStmt ctx st raSt).params (lowerStmt ctx st raSt).locals (st2 :: rest) = true ∧
          (∀ x ∈ (lowerStmt ctx st raSt).locals, isSafeUserName x = true) := by
        cases st with
        | returnStmt _ => simp [checkStmtsWF] at hS
        | varDecl nm init =>
            simp only [checkStmtsWF, Bool.and_eq_true, lowerStmt, LowerCtx.emitNamed] at hS ⊢
            have hSh := lowerExpr_shape ctx init
            rw [hSh.2.1, hSh.2.2.1]
            refine ⟨⟨hS.1, trivial⟩, hS.2, ?_⟩
            intro x hx; simp only [List.mem_cons] at hx
            rcases hx with rfl | hx'; exact hS.1.1.1.1; exact hLS x hx'
        | assign nm val =>
            simp only [checkStmtsWF, Bool.and_eq_true, lowerStmt, LowerCtx.emitNamed] at hS ⊢
            have hSh := lowerExpr_shape ctx val
            rw [hSh.2.1, hSh.2.2.1]
            exact ⟨⟨hS.1, trivial⟩, hS.2, hLS⟩
        | assert cond =>
            simp only [checkStmtsWF, Bool.and_eq_true, lowerStmt, LowerCtx.emitFresh] at hS ⊢
            have hSh := lowerExpr_shape ctx cond
            rw [hSh.2.1, hSh.2.2.1]
            exact ⟨⟨hS.1, trivial⟩, hS.2, hLS⟩
        | ifStmt cond thn els =>
            simp only [checkStmtsWF, Bool.and_eq_true, lowerStmt, LowerCtx.emitFresh] at hS ⊢
            have hSh := lowerExpr_shape ctx cond
            rw [hSh.2.1, hSh.2.2.1]
            exact ⟨⟨hS.1, trivial⟩, hS.2, hLS⟩
        | forLoop iv s0 cnt stp body =>
            simp only [checkStmtsWF, Bool.and_eq_true, lowerStmt, LowerCtx.emitFresh] at hS ⊢
            exact ⟨⟨hS.1, trivial⟩, hS.2, hLS⟩
        | exprStmt e =>
            simp only [checkStmtsWF, Bool.and_eq_true, lowerStmt] at hS ⊢
            have hSh := lowerExpr_shape ctx e
            rw [hSh.2.1, hSh.2.2.1]
            exact ⟨⟨hS.1, trivial⟩, hS.2, hLS⟩
        | rawScript _ _ _ =>
            simp only [checkStmtsWF, lowerStmt, LowerCtx.emitFresh] at hS ⊢
            exact ⟨trivial, hS, hLS⟩
      obtain ⟨hS1, hS2, hLS1⟩ := hSplit
      unfold lowerStmts evalStmtsFuel
      have hSh1 := lowerStmt_shape ctx raSt st
      let ctx1 := lowerStmt ctx st raSt
      let ctx1Nil : LowerCtx := { ctx1 with bindings := [] }
      have hApp2 := lowerStmts_append ctx1Nil ctx1.bindings ra (st2 :: rest)
      have hCtx1Eq : { ctx1Nil with bindings := ctx1.bindings ++ ctx1Nil.bindings } = ctx1 :=
        LowerCtx.with_bindings_nil ctx1
      rw [hCtx1Eq] at hApp2
      have hIH1 := evalStmt_lowerStmt_eq c hWF fuel ctx false ast anf st raSt hEmpty hRef hS1 hPS hLS
      dsimp only [ctx1] at hSh1 hApp2 hIH1 ⊢
      cases hEv1 : evalStmtFuel c.methods fuel ast st with
      | error e1 =>
          rw [hEv1] at hIH1
          obtain ⟨err, hErr1⟩ := hIH1
          refine ⟨err, ?_⟩
          rw [hApp2.2.2.2, evalBindingsPFuel_append, hErr1]; rfl
      | ok r1 =>
          rcases r1 with ⟨_, ast1⟩
          rw [hEv1] at hIH1
          obtain ⟨anf1, hAnf1, hRef1, hTmp1, hSf1, _, _⟩ := hIH1
          have hIH2 := evalStmts_lowerStmts_eq c hWF fuel ctx1Nil allowRet ast1 anf1 (st2 :: rest) ra
            rfl hRef1 hS2 (by rw [show ctx1Nil.params = ctx.params from hSh1.2.1]; exact hPS) hLS1
          simp only [Bind.bind, Except.bind]
          cases hEv2 : evalStmtsFuel c.methods fuel ast1 (st2 :: rest) with
          | error e2 =>
              rw [hEv2] at hIH2
              obtain ⟨err, hErr2⟩ := hIH2
              refine ⟨err, ?_⟩
              rw [hApp2.2.2.2, evalBindingsPFuel_append, hAnf1]; exact hErr2
          | ok r2 =>
              rcases r2 with ⟨retOpt, ast2⟩
              rw [hEv2] at hIH2
              obtain ⟨anf2, hAnf2, hRef2, hTmp2, hSf2, hRet2, hAss2⟩ := hIH2
              refine ⟨anf2, ?_, ?_, ?_, ?_, ?_, ?_⟩
              · rw [hApp2.2.2.2, evalBindingsPFuel_append, hAnf1]; exact hAnf2
              · rw [hApp2.2.1, hApp2.2.2.1]; exact hRef2
              · intro k hk
                exact (hTmp2 k (Nat.lt_of_lt_of_le hk hSh1.1)).trans (hTmp1 k hk)
              · intro x hxSafe hxND hxNA
                have hxND' : x ∉ declaredNamesStmt st ∧ x ∉ declaredNamesStmts (st2 :: rest) := by
                  simpa [declaredNamesStmts, List.mem_append, not_or] using hxND
                have hxNA' : x ∉ assignedNamesStmt st ∧ x ∉ assignedNamesStmts (st2 :: rest) := by
                  simpa [assignedNamesStmts, List.mem_append, not_or] using hxNA
                exact (hSf2 x hxSafe hxND'.2 hxNA'.2).trans (hSf1 x hxSafe hxND'.1 hxNA'.1)
              · intro v hv
                obtain ⟨lb, hLb, hLbVal⟩ := hRet2 v hv
                exact ⟨lb, by rw [hApp2.2.2.2]; exact getLast?_append_of_some _ _ lb hLb, hLbVal⟩
              · intro hNone ⟨cond, hGL⟩
                have hGL2 : (st2 :: rest).getLast? = some (.assert cond) := by simpa using hGL
                obtain ⟨lb, hLb, hLbVal⟩ := hAss2 hNone ⟨cond, hGL2⟩
                exact ⟨lb, by rw [hApp2.2.2.2]; exact getLast?_append_of_some _ _ lb hLb, hLbVal⟩
termination_by fuel _ _ _ _ ss _ _ _ _ _ _ => (fuel, sizeOf ss, 1)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem runForLoop_lowerLoop_eq (c : ContractAST) (hWF : checkContractASTWF c = true) :
    ∀ (fuel : Nat) (ctx : LowerCtx) (iv : String) (body : List Stmt) (bodyReads : List String)
      (rem : Nat) (ast : ASTState) (anf : State) (cur step : Int),
      StateRefines ctx.params ctx.locals ast anf →
      isSafeUserName iv = true →
      iv ∉ ctx.params →
      iv ∉ ctx.locals →
      checkStmtsWF c.methods false (iv :: ctx.params) ctx.locals body = true →
      (∀ p ∈ ctx.params, isSafeUserName p = true) →
      (∀ x ∈ ctx.locals, isSafeUserName x = true) →
      let bInit : LowerCtx := { nextTemp := ctx.nextTemp, params := iv :: ctx.params, locals := ctx.locals, bindings := [] }
      let bCtx := lowerStmts bInit body bodyReads
      match runForLoopFuel c.methods fuel iv body rem ast cur step with
      | .error _ =>
          ∃ err, runLoopPFuel fuel (lowerContract c).methods rem bCtx.bindings iv anf cur step = .error err
      | .ok ast' =>
          ∃ anf',
            runLoopPFuel fuel (lowerContract c).methods rem bCtx.bindings iv anf cur step = .ok anf' ∧
            StateRefines ctx.params ctx.locals ast' anf' ∧
            (∀ k, k < ctx.nextTemp → anf'.lookupBinding (tempName k) = anf.lookupBinding (tempName k)) ∧
            (∀ x, isSafeUserName x = true → x ∉ declaredNamesStmts body → x ∉ assignedNamesStmts body →
              anf'.lookupBinding x = anf.lookupBinding x)
  | fuel, ctx, iv, body, bodyReads, 0, ast, anf, cur, step, hRef, _, _, _, _, _, _ => by
      simp only [runForLoopFuel]
      exact ⟨anf, by rw [runLoopPFuel.eq_1], hRef, fun _ _ => rfl, fun _ _ _ _ => rfl⟩
  | fuel, ctx, iv, body, bodyReads, rem + 1, ast, anf, cur, step, hRef, hIvSafe, hIvNotP, hIvNotL, hBodyWF, hPS, hLS => by
      unfold runForLoopFuel
      let bInit : LowerCtx := { nextTemp := ctx.nextTemp, params := iv :: ctx.params, locals := ctx.locals, bindings := [] }
      let bCtx := lowerStmts bInit body bodyReads
      have hShB := lowerStmts_shape bInit bodyReads body
      let astIn : ASTState := { ast with params := (iv, .vBigint cur) :: ast.params }
      let anfIn : State := anf.enterLoopIter iv cur
      have hRefIn : StateRefines (iv :: ctx.params) ctx.locals astIn anfIn :=
        ⟨by simp [astIn, anfIn, State.enterLoopIter, hRef.paramsEq], hRef.propsEq, hRef.localsEq, hRef.noExtraLocal, hRef.localsBound, hRef.txCtxEq,
         fun x hx => by
           have hne : x ≠ iv := fun h => hIvNotL (h ▸ hx)
           rw [State.shadowedIters_contains_enterLoopIter_ne anf iv x cur hne]
           exact hRef.shadowedNotLocal x hx⟩
      have hPS' : ∀ p ∈ iv :: ctx.params, isSafeUserName p = true := by
        intro p hp; simp only [List.mem_cons] at hp
        rcases hp with rfl | hp'; exact hIvSafe; exact hPS p hp'
      have hIHB := evalStmts_lowerStmts_eq c hWF fuel bInit false astIn anfIn body bodyReads rfl hRefIn hBodyWF hPS' hLS
      cases hEvB : evalStmtsFuel c.methods fuel astIn body with
      | error eB =>
          rw [hEvB] at hIHB
          obtain ⟨err, hErrB⟩ := hIHB
          refine ⟨err, ?_⟩
          rw [runLoopPFuel.eq_2]; simp only [Bind.bind, Except.bind]
          change (do let sNext ← evalBindingsPFuel fuel (lowerContract c).methods anfIn bCtx.bindings; _) = _
          rw [hErrB]; rfl
      | ok rB =>
          rcases rB with ⟨_, ast1⟩
          rw [hEvB] at hIHB
          obtain ⟨anf1, hAnf1, hRef1, hTmp1, hSf1, _, _⟩ := hIHB
          let astScoped := ast1.restoreScope ast
          let astNext : ASTState := { astScoped with params := astScoped.params.filter (·.fst != iv) }
          let anfNext : State := anf1.exitLoopIter iv
          have hRefNext : StateRefines ctx.params ctx.locals astNext anfNext := by
            refine ⟨by simp [astNext, astScoped, ASTState.restoreScope, anfNext, State.exitLoopIter, hRef1.paramsEq],
              hRef1.propsEq, ?_, ?_, ?_, hRef1.txCtxEq, ?_⟩
            · intro x hx
              change anf1.lookupBinding x = (ast1.restoreScope ast).lookupLocal x
              rw [ASTState.lookupLocal_restoreScope, hRef.localsBound x hx]
              simp only [↓reduceIte]
              exact hRef1.localsEq x (hShB.2.2.1 x hx)
            · intro x hxNotL
              change (ast1.restoreScope ast).lookupLocal x = none
              rw [ASTState.lookupLocal_restoreScope, hRef.noExtraLocal x hxNotL]; rfl
            · intro x hx
              change ((ast1.restoreScope ast).lookupLocal x).isSome = true
              rw [ASTState.lookupLocal_restoreScope, hRef.localsBound x hx]
              simp only [↓reduceIte]
              exact hRef1.localsBound x (hShB.2.2.1 x hx)
            · intro x hx
              have hne : x ≠ iv := fun h => hIvNotL (h ▸ hx)
              rw [State.shadowedIters_contains_exitLoopIter_ne anf1 iv x hne]
              exact hRef1.shadowedNotLocal x (hShB.2.2.1 x hx)
          have hIHR := runForLoop_lowerLoop_eq c hWF fuel ctx iv body bodyReads rem astNext anfNext (cur + step) step
            hRefNext hIvSafe hIvNotP hIvNotL hBodyWF hPS hLS
          simp only [Bind.bind, Except.bind]
          cases hEvR : runForLoopFuel c.methods fuel iv body rem astNext (cur + step) step with
          | error eR =>
              rw [hEvR] at hIHR
              obtain ⟨err, hErrR⟩ := hIHR
              refine ⟨err, ?_⟩
              rw [runLoopPFuel.eq_2]; simp only [Bind.bind, Except.bind]
              change (do let sNext ← evalBindingsPFuel fuel (lowerContract c).methods anfIn bCtx.bindings
                         runLoopPFuel fuel (lowerContract c).methods rem bCtx.bindings iv (sNext.exitLoopIter iv) (cur + step) step) = _
              rw [hAnf1]; exact hErrR
          | ok ast2 =>
              rw [hEvR] at hIHR
              obtain ⟨anf2, hAnf2, hRef2, hTmp2, hSf2⟩ := hIHR
              refine ⟨anf2, ?_, hRef2, fun k hk => (hTmp2 k hk).trans (hTmp1 k hk),
                fun x hxS hxND hxNA => (hSf2 x hxS hxND hxNA).trans (hSf1 x hxS hxND hxNA)⟩
              rw [runLoopPFuel.eq_2]; simp only [Bind.bind, Except.bind]
              change (do let sNext ← evalBindingsPFuel fuel (lowerContract c).methods anfIn bCtx.bindings
                         runLoopPFuel fuel (lowerContract c).methods rem bCtx.bindings iv (sNext.exitLoopIter iv) (cur + step) step) = _
              rw [hAnf1]; exact hAnf2
termination_by fuel _ _ body _ rem _ _ _ _ _ _ _ _ _ _ _ => (fuel, sizeOf body, rem + 2)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))
end

/-! ## 5. Full-Stack End-to-End `AST → ANF → [Fold] → Stack → Peephole → Emit → Parse → Execute` Theorems -/

private theorem acceptAgrees_of_isSome_eq_fe {α β : Type}
    {a : EvalResult α} {b : EvalResult β} {r : EvalResult StackState}
    (hEq : a.toOption.isSome = b.toOption.isSome) (hB : acceptAgrees b r) :
    acceptAgrees a r := by
  unfold acceptAgrees at hB ⊢
  rw [hEq]
  exact hB

/-- Direct AST method evaluation accepts iff ANF evaluation of `lowerMethod m`
in `lowerContract c` accepts (for any call depth `fuel`). -/
theorem evalMethodAST_lowerContract_toOption_isSome_eq
    (c : ContractAST) (hWF : checkContractASTWF c = true)
    (m : MethodAST) (hMem : m ∈ c.methods) (fuel : Nat) (initialAnf : State) :
    (evalMethodAST fuel c m initialAnf.params initialAnf.props initialAnf.txCtx).toOption.isSome =
      (evalBindingsPFuel fuel (lowerContract c).methods initialAnf (lowerMethod m).body).toOption.isSome := by
  have hMWF : checkMethodASTWF c.methods m = true := List.all_eq_true.mp hWF m hMem
  unfold checkMethodASTWF at hMWF
  simp only [Bool.and_eq_true] at hMWF
  obtain ⟨⟨⟨hPSafe, _⟩, hBodyWF⟩, _⟩ := hMWF
  have hPSafe' : ∀ p ∈ m.params.map (·.name), isSafeUserName p = true :=
    fun p hp => List.all_eq_true.mp hPSafe p hp
  let initCtx : LowerCtx := { nextTemp := 0, params := m.params.map (·.name), locals := [], bindings := [] }
  let initAst : ASTState := { params := initialAnf.params, props := initialAnf.props, locals := [], txCtx := initialAnf.txCtx }
  have hRef : StateRefines (m.params.map (·.name)) [] initAst initialAnf :=
    ⟨rfl, rfl, (fun _ h => by cases h), (fun _ _ => rfl), (fun _ h => by cases h), rfl, (fun _ h => by cases h)⟩
  have hSim := evalStmts_lowerStmts_eq c hWF fuel initCtx (!m.isPublic) initAst initialAnf m.body []
    rfl hRef hBodyWF hPSafe' (fun _ h => by cases h)
  unfold evalMethodAST lowerMethod
  cases hAst : evalStmtsFuel c.methods fuel initAst m.body with
  | error e =>
      rw [hAst] at hSim
      obtain ⟨err, hErr⟩ := hSim
      dsimp only [initCtx] at hErr
      rw [hErr]; rfl
  | ok r =>
      rcases r with ⟨retOpt, ast'⟩
      rw [hAst] at hSim
      obtain ⟨anf', hOk, _, _, _, _, _⟩ := hSim
      dsimp only [initCtx] at hOk
      rw [hOk]; rfl

private theorem lowerContract_public_filter (c : ContractAST) :
    (lowerContract c).methods.filter (·.isPublic) =
      (c.methods.filter (·.isPublic)).map lowerMethod := by
  unfold lowerContract
  induction c.methods with
  | nil => rfl
  | cons m rest ih =>
      simp only [List.map_cons, List.filter_cons]
      have hPub : (lowerMethod m).isPublic = m.isPublic := rfl
      rw [hPub]
      cases m.isPublic <;> simp [ih]

private theorem lowerContract_public_single (c : ContractAST) (m : MethodAST)
    (hPub : c.methods.filter (·.isPublic) = [m]) :
    (lowerContract c).methods.filter (·.isPublic) = [lowerMethod m] ∧ m ∈ c.methods := by
  have hF : (lowerContract c).methods.filter (·.isPublic) = [lowerMethod m] := by
    rw [lowerContract_public_filter, hPub]; rfl
  have hMem : m ∈ c.methods := by
    have : m ∈ c.methods.filter (·.isPublic) := by rw [hPub]; simp
    exact (List.mem_filter.mp this).1
  exact ⟨hF, hMem⟩

/-- **Wave 9 Headline Theorem 1 (Fold-OFF, Single-Method + Nested Helpers):**
Full-stack `AST → ANF → Stack → Peephole → Emit → Parse → Execute` soundness.
Zero `sorry`, zero `native_decide`, zero codegen axioms. -/
theorem ast_to_script_cf_acceptAgrees
    (c : ContractAST) (m : MethodAST) (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : State) (initialStack : StackState)
    (hWF : checkContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hVer : compSimCFFuelVerifiedB (lowerContract c) = true)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (lowerContract c) = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch c.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgrees
      (evalMethodAST Lower.defaultInlineBudget c m initialAnf.params initialAnf.props initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨hPubL, hMem⟩ := lowerContract_public_single c m hPub
  have hBase := compileSafe_compSim_cf_nestedCall_acceptAgrees
    (lowerContract c) (lowerMethod m) Γ0 bytes initialAnf initialStack
    hVer hPubL hΓ0 hComp hInv hAlt0 hT hProps hParams
  exact acceptAgrees_of_isSome_eq_fe
    (evalMethodAST_lowerContract_toOption_isSome_eq c hWF m hMem Lower.defaultInlineBudget initialAnf)
    hBase

/-- **Wave 9 Headline Theorem 2 (Fold-ON, Single-Method + Nested Helpers):**
Full-stack `AST → ANF → ConstantFold → Stack → Peephole → Emit → Parse → Execute` soundness.
Zero `sorry`, zero `native_decide`, zero codegen axioms. -/
theorem ast_to_script_foldOn_cf_acceptAgrees
    (c : ContractAST) (m : MethodAST) (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : State) (initialStack : StackState)
    (hWF : checkContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hPrune : checkFoldPruneSafeB (lowerContract c) = true)
    (hVer : compSimCFFuelVerifiedB (foldConstantsAndPrune (lowerContract c)) = true)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (foldConstantsAndPrune (lowerContract c)) = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch c.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgrees
      (evalMethodAST Lower.defaultInlineBudget c m initialAnf.params initialAnf.props initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨hPubL, hMem⟩ := lowerContract_public_single c m hPub
  have hBase := compileSafe_foldOn_compSim_cf_nestedCall_acceptAgrees
    (lowerContract c) (lowerMethod m) Γ0 bytes initialAnf initialStack
    hPrune hVer hPubL hΓ0 hComp hInv hAlt0 hT hProps hParams
  exact acceptAgrees_of_isSome_eq_fe
    (evalMethodAST_lowerContract_toOption_isSome_eq c hWF m hMem Lower.defaultInlineBudget initialAnf)
    hBase

/-- **Wave 9 Headline Theorem 3 (Fold-OFF, Multi-Method Dispatch + Nested Helpers):**
Full-stack `AST → ANF → Stack → Peephole → Emit → Parse → Execute` soundness.
Zero `sorry`, zero `native_decide`, zero codegen axioms. -/
theorem ast_to_script_dispatch_acceptAgrees
    (c : ContractAST) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (c.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : State) (initialStack : StackState)
    (hWF : checkContractASTWF c = true)
    (hVer : compSimDispatchFuelVerifiedB (lowerContract c) = true)
    (hComp : Pipeline.compileSafe (lowerContract c) = .ok bytes)
    (hΓ0 : initialParamTypes? ((c.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((c.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch c.properties initialAnf)
    (hParams : ParamsBound (((c.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf) :
    acceptAgrees
      (evalMethodAST Lower.defaultInlineBudget c ((c.methods.filter (·.isPublic))[sel]'hSel)
        initialAnf.params initialAnf.props initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  have hSelL : sel < ((lowerContract c).methods.filter (·.isPublic)).length := by
    rw [lowerContract_public_filter, List.length_map]; exact hSel
  have hGetL : ((lowerContract c).methods.filter (·.isPublic))[sel]'hSelL =
      lowerMethod ((c.methods.filter (·.isPublic))[sel]'hSel) := by
    simp only [lowerContract_public_filter, List.getElem_map]
  have hMem : ((c.methods.filter (·.isPublic))[sel]'hSel) ∈ c.methods :=
    (List.mem_filter.mp (List.getElem_mem hSel)).1
  have hBase := compileSafe_compSim_dispatch_nestedCall_acceptAgrees
    (lowerContract c) bytes sel hSelL Γ0 initialAnf initialStack
    hVer hComp (by rw [hGetL]; exact hΓ0) (by rw [hGetL]; exact hInv)
    hAlt0 hT hProps (by rw [hGetL]; exact hParams)
  rw [hGetL] at hBase
  exact acceptAgrees_of_isSome_eq_fe
    (evalMethodAST_lowerContract_toOption_isSome_eq c hWF _ hMem Lower.defaultInlineBudget initialAnf)
    hBase

/-- **Wave 9 Headline Theorem 4 (Fold-ON, Multi-Method Dispatch + Nested Helpers):**
Full-stack `AST → ANF → ConstantFold → Stack → Peephole → Emit → Parse → Execute` soundness.
Zero `sorry`, zero `native_decide`, zero codegen axioms. -/
theorem ast_to_script_foldOn_dispatch_acceptAgrees
    (c : ContractAST) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (c.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : State) (initialStack : StackState)
    (hWF : checkContractASTWF c = true)
    (hPrune : checkFoldPruneSafeB (lowerContract c) = true)
    (hVer : compSimDispatchFuelVerifiedB (foldConstantsAndPrune (lowerContract c)) = true)
    (hComp : Pipeline.compileSafe (foldConstantsAndPrune (lowerContract c)) = .ok bytes)
    (hΓ0 : initialParamTypes? ((c.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((c.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch c.properties initialAnf)
    (hParams : ParamsBound (((c.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf) :
    acceptAgrees
      (evalMethodAST Lower.defaultInlineBudget c ((c.methods.filter (·.isPublic))[sel]'hSel)
        initialAnf.params initialAnf.props initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  have hSelL : sel < ((lowerContract c).methods.filter (·.isPublic)).length := by
    rw [lowerContract_public_filter, List.length_map]; exact hSel
  have hGetL : ((lowerContract c).methods.filter (·.isPublic))[sel]'hSelL =
      lowerMethod ((c.methods.filter (·.isPublic))[sel]'hSel) := by
    simp only [lowerContract_public_filter, List.getElem_map]
  have hMem : ((c.methods.filter (·.isPublic))[sel]'hSel) ∈ c.methods :=
    (List.mem_filter.mp (List.getElem_mem hSel)).1
  have hBase := compileSafe_foldOn_compSim_dispatch_nestedCall_acceptAgrees
    (lowerContract c) bytes sel hSelL Γ0 initialAnf initialStack
    hPrune hVer hComp (by rw [hGetL]; exact hΓ0) (by rw [hGetL]; exact hInv)
    hAlt0 hT hProps (by rw [hGetL]; exact hParams)
  rw [hGetL] at hBase
  exact acceptAgrees_of_isSome_eq_fe
    (evalMethodAST_lowerContract_toOption_isSome_eq c hWF _ hMem Lower.defaultInlineBudget initialAnf)
    hBase

/-! ## Machine-Checked Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms ast_to_script_cf_acceptAgrees
#audit_axioms ast_to_script_foldOn_cf_acceptAgrees
#audit_axioms ast_to_script_dispatch_acceptAgrees
#audit_axioms ast_to_script_foldOn_dispatch_acceptAgrees

/-! ## 6. Anti-Vacuity Kernel `#guard` Suite (6 Realistic Rúnar AST Contracts) -/

/-- 1. Classic P2PKH contract written directly in Core AST. -/
def astP2PKH : ContractAST :=
  { contractName := "AST_P2PKH"
    properties :=
      [ { name := "pubKeyHash", type := .ripemd160, readonly := true,
          initialValue := some (.bytes (ByteArray.mk (Array.replicate 20 0x42))) } ]
    methods :=
      [ { name := "unlock"
          params := [{ name := "sig", type := .sig }, { name := "pubKey", type := .pubKey }]
          body :=
            [ .assert (.binOp "===" (.call "hash160" [.var "pubKey"]) (.prop "pubKeyHash") (some "bytes"))
            , .assert (.call "checkSig" [.var "sig", .var "pubKey"]) ]
          isPublic := true } ] }

/-- 2. Arithmetic with immutable locals (`varDecl`) and property threshold. -/
def astArithmetic : ContractAST :=
  { contractName := "AST_Arithmetic"
    properties :=
      [ { name := "target", type := .bigint, readonly := true, initialValue := some (.int 42) } ]
    methods :=
      [ { name := "verify"
          params := [{ name := "a", type := .bigint }, { name := "b", type := .bigint }, { name := "c", type := .bigint }]
          body :=
            [ .varDecl "sum" (.binOp "+" (.var "a") (.var "b") (some "bigint"))
            , .varDecl "prod" (.binOp "*" (.var "sum") (.var "c") (some "bigint"))
            , .assert (.binOp ">" (.var "prod") (.prop "target") (some "bigint")) ]
          isPublic := true } ] }

/-- 3. Multi-result `if`/`else` updating 2 outer locals (triggers `__merge$0 / __merge$1`). -/
def astMultiResultIf : ContractAST :=
  { contractName := "AST_MultiResultIf"
    properties := []
    methods :=
      [ { name := "check"
          params := [{ name := "flag", type := .bool }, { name := "a", type := .bigint }, { name := "b", type := .bigint }, { name := "expected", type := .bigint }]
          body :=
            [ .varDecl "x" (.var "a")
            , .varDecl "y" (.var "b")
            , .ifStmt (.var "flag")
                [ .assign "x" (.binOp "+" (.var "x") (.intLit 10) (some "bigint"))
                , .assign "y" (.binOp "+" (.var "y") (.intLit 20) (some "bigint")) ]
                [ .assign "x" (.binOp "-" (.var "x") (.intLit 3) (some "bigint"))
                , .assign "y" (.binOp "*" (.var "y") (.intLit 2) (some "bigint")) ]
            , .assert (.binOp "===" (.binOp "+" (.var "x") (.var "y") (some "bigint")) (.var "expected") (some "bigint")) ]
          isPublic := true } ] }

/-- 4. Bounded `for` loop accumulating over `iterVar`. -/
def astBoundedForLoop : ContractAST :=
  { contractName := "AST_BoundedForLoop"
    properties := []
    methods :=
      [ { name := "check"
          params := [{ name := "init", type := .bigint }, { name := "expected", type := .bigint }]
          body :=
            [ .varDecl "acc" (.var "init")
            , .forLoop "i" 0 4 1
                [ .assign "acc" (.binOp "+" (.var "acc") (.var "i") (some "bigint")) ]
            , .assert (.binOp "===" (.var "acc") (.var "expected") (some "bigint")) ]
          isPublic := true } ] }

/-- 5. 3-level chained private helpers (`top → mid → leaf`) + `ternary` expression. -/
def astChainedHelpers : ContractAST :=
  { contractName := "AST_ChainedHelpers"
    properties := []
    methods :=
      [ { name := "leaf"
          params := [{ name := "v", type := .bigint }]
          body :=
            [ .returnStmt (.binOp "+" (.var "v") (.intLit 1) (some "bigint")) ]
          isPublic := false }
      , { name := "mid"
          params := [{ name := "v", type := .bigint }]
          body :=
            [ .varDecl "l" (.methodCall "leaf" [.var "v"])
            , .returnStmt (.binOp "*" (.var "l") (.intLit 2) (some "bigint")) ]
          isPublic := false }
      , { name := "top"
          params := [{ name := "v", type := .bigint }, { name := "bonus", type := .bool }]
          body :=
            [ .varDecl "m" (.methodCall "mid" [.var "v"])
            , .varDecl "adj" (.ternary (.var "bonus") (.intLit 5) (.intLit 0))
            , .returnStmt (.binOp "+" (.var "m") (.var "adj") (some "bigint")) ]
          isPublic := false }
      , { name := "verify"
          params := [{ name := "x", type := .bigint }, { name := "bonus", type := .bool }, { name := "expected", type := .bigint }]
          body :=
            [ .varDecl "res" (.methodCall "top" [.var "x", .var "bonus"])
            , .assert (.binOp "===" (.var "res") (.var "expected") (some "bigint")) ]
          isPublic := true } ] }

/-- 6. 3-method multi-method dispatch contract calling a shared private helper. -/
def astDispatch3 : ContractAST :=
  { contractName := "AST_Dispatch3"
    properties := []
    methods :=
      [ { name := "scale"
          params := [{ name := "v", type := .bigint }]
          body :=
            [ .returnStmt (.binOp "+" (.binOp "*" (.var "v") (.intLit 3) (some "bigint")) (.intLit 1) (some "bigint")) ]
          isPublic := false }
      , { name := "checkSum"
          params := [{ name := "a", type := .bigint }, { name := "b", type := .bigint }, { name := "expected", type := .bigint }]
          body :=
            [ .varDecl "sa" (.methodCall "scale" [.var "a"])
            , .assert (.binOp "===" (.binOp "+" (.var "sa") (.var "b") (some "bigint")) (.var "expected") (some "bigint")) ]
          isPublic := true }
      , { name := "checkDiff"
          params := [{ name := "a", type := .bigint }, { name := "b", type := .bigint }, { name := "expected", type := .bigint }]
          body :=
            [ .varDecl "sb" (.methodCall "scale" [.var "b"])
            , .assert (.binOp "===" (.binOp "-" (.var "a") (.var "sb") (some "bigint")) (.var "expected") (some "bigint")) ]
          isPublic := true }
      , { name := "checkLoop"
          params := [{ name := "base", type := .bigint }, { name := "expected", type := .bigint }]
          body :=
            [ .varDecl "acc" (.methodCall "scale" [.var "base"])
            , .forLoop "i" 1 3 1
                [ .assign "acc" (.binOp "+" (.var "acc") (.var "i") (some "bigint")) ]
            , .assert (.binOp "===" (.var "acc") (.var "expected") (some "bigint")) ]
          isPublic := true } ] }

-- Kernel anti-vacuity checks: every contract passes AST WF, Fold-OFF & Fold-ON
-- zero-axiom CompSim certification, Fold-Prune safety, AND Pipeline.compileSafe!

#guard checkContractASTWF astP2PKH == true
#guard compSimCFFuelVerifiedB (lowerContract astP2PKH) == true
#guard checkFoldPruneSafeB (lowerContract astP2PKH) == true
#guard compSimCFFuelVerifiedB (foldConstantsAndPrune (lowerContract astP2PKH)) == true
#guard (Pipeline.compileSafe (lowerContract astP2PKH)).isOk == true
#guard (Pipeline.compileSafe (foldConstantsAndPrune (lowerContract astP2PKH))).isOk == true

#guard checkContractASTWF astArithmetic == true
#guard compSimCFFuelVerifiedB (lowerContract astArithmetic) == true
#guard checkFoldPruneSafeB (lowerContract astArithmetic) == true
#guard compSimCFFuelVerifiedB (foldConstantsAndPrune (lowerContract astArithmetic)) == true
#guard (Pipeline.compileSafe (lowerContract astArithmetic)).isOk == true
#guard (Pipeline.compileSafe (foldConstantsAndPrune (lowerContract astArithmetic))).isOk == true

#guard checkContractASTWF astMultiResultIf == true
#guard compSimCFFuelVerifiedB (lowerContract astMultiResultIf) == true
#guard checkFoldPruneSafeB (lowerContract astMultiResultIf) == true
#guard compSimCFFuelVerifiedB (foldConstantsAndPrune (lowerContract astMultiResultIf)) == true
#guard (Pipeline.compileSafe (lowerContract astMultiResultIf)).isOk == true
#guard (Pipeline.compileSafe (foldConstantsAndPrune (lowerContract astMultiResultIf))).isOk == true

#guard checkContractASTWF astBoundedForLoop == true
#guard compSimCFFuelVerifiedB (lowerContract astBoundedForLoop) == true
#guard checkFoldPruneSafeB (lowerContract astBoundedForLoop) == true
#guard compSimCFFuelVerifiedB (foldConstantsAndPrune (lowerContract astBoundedForLoop)) == true
#guard (Pipeline.compileSafe (lowerContract astBoundedForLoop)).isOk == true
#guard (Pipeline.compileSafe (foldConstantsAndPrune (lowerContract astBoundedForLoop))).isOk == true

#guard checkContractASTWF astChainedHelpers == true
#guard compSimCFFuelVerifiedB (lowerContract astChainedHelpers) == true
#guard checkFoldPruneSafeB (lowerContract astChainedHelpers) == true
#guard compSimCFFuelVerifiedB (foldConstantsAndPrune (lowerContract astChainedHelpers)) == true
#guard (Pipeline.compileSafe (lowerContract astChainedHelpers)).isOk == true
#guard (Pipeline.compileSafe (foldConstantsAndPrune (lowerContract astChainedHelpers))).isOk == true

#guard checkContractASTWF astDispatch3 == true
#guard compSimDispatchFuelVerifiedB (lowerContract astDispatch3) == true
#guard checkFoldPruneSafeB (lowerContract astDispatch3) == true
#guard compSimDispatchFuelVerifiedB (foldConstantsAndPrune (lowerContract astDispatch3)) == true
#guard (Pipeline.compileSafe (lowerContract astDispatch3)).isOk == true
#guard (Pipeline.compileSafe (foldConstantsAndPrune (lowerContract astDispatch3))).isOk == true

end RunarVerification.Frontend


