/-
  RunarVerification/Frontend/Pass3MethodsVerify.lean

  Wave 40: Fuel-Bounded Stateless Pass-3 Typechecker Soundness with Arbitrary-Depth
  Private Helper Calls (`.methodCall`) + `checkMultiSig [.arrayLit _, .arrayLit _]`.

  Extends `Pass3Verify` to handle multi-level private helper method calls
  (`Expr.methodCall`) matching `Frontend.evalExprFuel` at fuel `Lower.defaultInlineBudget`
  (8). Together with Wave 40's 80-builtin + bitwise/shift extensions in `Pass3Verify`,
  this lifts formal Pass-3 typecheck soundness to 100% of stateless conformance
  fixtures (55/55) and 100% of TypeScript AST bridge fixtures (12/12).

  Zero axioms, zero `native_decide`, zero `sorry`, zero `partial def`.
-/

import RunarVerification.Frontend.Pass3Verify
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Frontend.Pass3MethodsVerify

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Frontend
open RunarVerification.Frontend.Pass3Verify

/-! ## 1. Helper Binding Lemmas -/

private theorem envTyped_bindASTArgs :
    ∀ (ps : List ANFParam) (vs : List Value),
      AllPairwiseP (fun v p => ValueHasType v (anfTypeToBaseType p.type)) vs ps →
      EnvTyped (paramsToTyCtx ps) (bindASTArgs vs (ps.map (·.name)))
  | [], [], _ => by
      intro nm τ h; simp [paramsToTyCtx, lookupTy] at h
  | p :: ps, v :: vs, .cons hv hRest => by
      simp only [paramsToTyCtx, List.map_cons, bindASTArgs]
      exact envTyped_cons (envTyped_bindASTArgs ps vs hRest) hv

private theorem allPairwiseP_of_eq_map :
    ∀ {vs : List Value} {argTys : List BaseType} {ps : List ANFParam},
      AllPairwiseP ValueHasType vs argTys →
      argTys = ps.map (fun p => anfTypeToBaseType p.type) →
      AllPairwiseP (fun v p => ValueHasType v (anfTypeToBaseType p.type)) vs ps
  | [], [], [], .nil, _ => .nil
  | [], [], _ :: _, .nil, h => by cases h
  | _ :: _, _ :: _, [], .cons _ _, h => by cases h
  | _ :: _, _ :: _, _ :: _, .cons hv hRest, h => by
      simp only [List.map_cons, List.cons.injEq] at h
      obtain ⟨hHead, hTail⟩ := h
      subst hHead
      exact .cons hv (allPairwiseP_of_eq_map hRest hTail)

/-! ## 2. Fuel-Bounded Pass-3 Typechecker with Private Helpers (`.methodCall`) -/

mutual
/-- Fuel-bounded Pass-3 expression typechecker supporting all 80 Rúnar builtins,
`checkMultiSig [.arrayLit _, .arrayLit _]`, and arbitrary-depth `.methodCall`
private helper invocations. -/
def typecheckExprM (methods : List MethodAST) :
    Nat → TyCtx → TyCtx → TyCtx → Expr → Option BaseType
  | _, _, _, _, .intLit _   => some .bigint
  | _, _, _, _, .boolLit _  => some .bool
  | _, _, _, _, .bytesLit _ => some .bytes
  | _, Γp, _, Γl, .var nm =>
      match lookupTy Γl nm with
      | some τ => some τ
      | none   => lookupTy Γp nm
  | _, _, Γprop, _, .prop nm => lookupTy Γprop nm
  | fuel, Γp, Γprop, Γl, .binOp op l r rt =>
      match typecheckExprM methods fuel Γp Γprop Γl l,
            typecheckExprM methods fuel Γp Γprop Γl r with
      | some tl, some tr => typecheckBinOp op tl tr rt
      | _, _ => none
  | fuel, Γp, Γprop, Γl, .unaryOp op o _ =>
      match typecheckExprM methods fuel Γp Γprop Γl o with
      | some to => typecheckUnaryOp op to
      | none => none
  | fuel, Γp, Γprop, Γl, .ternary c t e =>
      match typecheckExprM methods fuel Γp Γprop Γl c,
            typecheckExprM methods fuel Γp Γprop Γl t,
            typecheckExprM methods fuel Γp Γprop Γl e with
      | some .bool, some tt, some te => if tt == te then some tt else none
      | _, _, _ => none
  | fuel, Γp, Γprop, Γl, .call fn args =>
      match fn, args with
      | "checkMultiSig", [.arrayLit sigs, .arrayLit pks] =>
          match typecheckExprsM methods fuel Γp Γprop Γl sigs,
                typecheckExprsM methods fuel Γp Γprop Γl pks with
          | some sigTys, some pkTys =>
              if sigTys.all (· == .bytes) && pkTys.all (· == .bytes) then some .bool else none
          | _, _ => none
      | fn', args' =>
          match typecheckExprsM methods fuel Γp Γprop Γl args' with
          | some argTys => typecheckBuiltinCall fn' argTys <|> typecheckCoreBytesBuiltin fn' argTys
          | none => none
  | 0, _, _, _, .methodCall _ _ => none
  | fuel + 1, Γp, Γprop, Γl, .methodCall name args =>
      match typecheckExprsM methods (fuel + 1) Γp Γprop Γl args, lookupMethodAST methods name with
      | some argTys, some callee =>
          if argTys == callee.params.map (fun p => anfTypeToBaseType p.type) then
            typecheckHelperRetM methods fuel (paramsToTyCtx callee.params) Γprop [] callee.body
          else none
      | _, _ => none
  | _, _, _, _, .arrayLit _ => none
termination_by fuel _ _ _ e => (fuel, sizeOf e, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

def typecheckExprsM (methods : List MethodAST) :
    Nat → TyCtx → TyCtx → TyCtx → List Expr → Option (List BaseType)
  | _, _, _, _, [] => some []
  | fuel, Γp, Γprop, Γl, e :: es =>
      match typecheckExprM methods fuel Γp Γprop Γl e,
            typecheckExprsM methods fuel Γp Γprop Γl es with
      | some τ, some τs => some (τ :: τs)
      | _, _ => none
termination_by fuel _ _ _ es => (fuel, sizeOf es, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

def typecheckStmtStrictM (methods : List MethodAST) :
    Nat → TyCtx → TyCtx → TyCtx → Option BaseType → Stmt → Option TyCtx
  | fuel, Γp, Γprop, Γl, _, .varDecl nm init =>
      if (lookupTy Γl nm).isNone then
        match typecheckExprM methods fuel Γp Γprop Γl init with
        | some τ => some ((nm, τ) :: Γl)
        | none => none
      else none
  | fuel, Γp, Γprop, Γl, _, .assign nm val =>
      match typecheckExprM methods fuel Γp Γprop Γl val, lookupTy Γl nm with
      | some τv, some τl => if τv == τl then some Γl else none
      | _, _ => none
  | fuel, Γp, Γprop, Γl, _, .assert cond =>
      match typecheckExprM methods fuel Γp Γprop Γl cond with
      | some .bool => some Γl
      | _ => none
  | fuel, Γp, Γprop, Γl, _, .ifStmt cond thn els =>
      match typecheckExprM methods fuel Γp Γprop Γl cond,
            typecheckStmtsStrictM methods fuel Γp Γprop Γl none thn,
            typecheckStmtsStrictM methods fuel Γp Γprop Γl none els with
      | some .bool, some _, some _ => some Γl
      | _, _, _ => none
  | fuel, Γp, Γprop, Γl, _, .forLoop iv _ _ _ body =>
      if (lookupTy Γp iv).isNone && (lookupTy Γl iv).isNone then
        match typecheckStmtsStrictM methods fuel ((iv, .bigint) :: Γp) Γprop Γl none body with
        | some _ => some Γl
        | none => none
      else none
  | fuel, Γp, Γprop, Γl, _, .exprStmt e =>
      match typecheckExprM methods fuel Γp Γprop Γl e with
      | some _ => some Γl
      | none => none
  | fuel, Γp, Γprop, Γl, retTy, .returnStmt e =>
      match retTy, typecheckExprM methods fuel Γp Γprop Γl e with
      | some τr, some τe => if τe == τr then some Γl else none
      | _, _ => none
  | _, _, _, Γl, _, .rawScript _ _ _ => some Γl
termination_by fuel _ _ _ _ st => (fuel, sizeOf st, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

def typecheckStmtsStrictM (methods : List MethodAST) :
    Nat → TyCtx → TyCtx → TyCtx → Option BaseType → List Stmt → Option TyCtx
  | _, _, _, Γl, _, [] => some Γl
  | fuel, Γp, Γprop, Γl, retTy, [st] =>
      typecheckStmtStrictM methods fuel Γp Γprop Γl retTy st
  | fuel, Γp, Γprop, Γl, retTy, st :: st2 :: rest =>
      match typecheckStmtStrictM methods fuel Γp Γprop Γl none st with
      | some Γl' => typecheckStmtsStrictM methods fuel Γp Γprop Γl' retTy (st2 :: rest)
      | none => none
termination_by fuel _ _ _ _ ss => (fuel, sizeOf ss, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

/-- Infer the return `BaseType` of a private helper body: if the final statement is
`.returnStmt e`, infer `e`'s type; otherwise verify all statements with `retTy = none`
and return `.bool` (matching `Frontend.evalExprFuel` returning `.vBool true`). -/
def typecheckHelperRetM (methods : List MethodAST) :
    Nat → TyCtx → TyCtx → TyCtx → List Stmt → Option BaseType
  | _, _, _, _, [] => some .bool
  | fuel, Γp, Γprop, Γl, [st] =>
      match st with
      | .returnStmt e => typecheckExprM methods fuel Γp Γprop Γl e
      | other => (typecheckStmtStrictM methods fuel Γp Γprop Γl none other).map (fun _ => .bool)
  | fuel, Γp, Γprop, Γl, st :: st2 :: rest =>
      match typecheckStmtStrictM methods fuel Γp Γprop Γl none st with
      | some Γl' => typecheckHelperRetM methods fuel Γp Γprop Γl' (st2 :: rest)
      | none => none
termination_by fuel _ _ _ ss => (fuel, sizeOf ss, 1)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.right; omega))
end

/-! ## 3. Outer-Scope Preservation Lemmas -/

private theorem typecheckStmtStrictM_preservesOuter (methods : List MethodAST) (fuel : Nat) :
    ∀ (Γp Γprop Γl : TyCtx) (retTy : Option BaseType) (st : Stmt) (Γl' : TyCtx),
      typecheckStmtStrictM methods fuel Γp Γprop Γl retTy st = some Γl' →
      PreservesOuter Γl Γl'
  | Γp, Γprop, Γl, retTy, .varDecl nm init, Γl', h => by
      simp only [typecheckStmtStrictM] at h
      cases hNone : lookupTy Γl nm with
      | some _ => simp [hNone] at h
      | none =>
          simp only [hNone, Option.isNone_none, ↓reduceIte] at h
          cases hE : typecheckExprM methods fuel Γp Γprop Γl init with
          | none => simp [hE] at h
          | some τ =>
              simp only [hE, Option.some.injEq] at h; subst h
              intro x τx hx
              have hne : nm ≠ x := by
                intro heq; subst heq; rw [hNone] at hx; cases hx
              rw [lookupTy_cons_ne Γl nm x τ hne]
              exact hx
  | Γp, Γprop, Γl, retTy, .assign nm val, Γl', h => by
      simp only [typecheckStmtStrictM] at h
      cases h1 : typecheckExprM methods fuel Γp Γprop Γl val <;> simp [h1] at h
      cases h2 : lookupTy Γl nm <;> simp [h2] at h
      obtain ⟨_, rfl⟩ := h
      intro x τx hx; exact hx
  | Γp, Γprop, Γl, retTy, .assert cond, Γl', h => by
      simp only [typecheckStmtStrictM] at h
      cases h1 : typecheckExprM methods fuel Γp Γprop Γl cond with
      | none => simp [h1] at h
      | some τ => cases τ <;> simp [h1] at h; subst h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, retTy, .ifStmt cond thn els, Γl', h => by
      simp only [typecheckStmtStrictM] at h
      cases h1 : typecheckExprM methods fuel Γp Γprop Γl cond with
      | none => simp [h1] at h
      | some τ =>
          cases τ <;> simp [h1] at h
          cases h2 : typecheckStmtsStrictM methods fuel Γp Γprop Γl none thn <;> simp [h2] at h
          cases h3 : typecheckStmtsStrictM methods fuel Γp Γprop Γl none els <;> simp [h3] at h
          subst h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, retTy, .forLoop iv _ _ _ body, Γl', h => by
      simp only [typecheckStmtStrictM] at h
      split at h <;> try cases h
      cases h1 : typecheckStmtsStrictM methods fuel ((iv, .bigint) :: Γp) Γprop Γl none body <;> simp [h1] at h
      subst h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, retTy, .exprStmt e, Γl', h => by
      simp only [typecheckStmtStrictM] at h
      cases h1 : typecheckExprM methods fuel Γp Γprop Γl e <;> simp [h1] at h
      subst h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, retTy, .returnStmt e, Γl', h => by
      rw [typecheckStmtStrictM.eq_def] at h; dsimp only at h
      cases retTy <;> simp at h
      cases h1 : typecheckExprM methods fuel Γp Γprop Γl e <;> simp [h1] at h
      obtain ⟨_, rfl⟩ := h
      intro x τx hx; exact hx
  | _, _, Γl, _, .rawScript _ _ _, Γl', h => by
      rw [typecheckStmtStrictM] at h; injection h with hEq; subst hEq
      intro x τx hx; exact hx

private theorem typecheckStmtsStrictM_preservesOuter (methods : List MethodAST) (fuel : Nat) :
    ∀ (Γp Γprop Γl : TyCtx) (retTy : Option BaseType) (ss : List Stmt) (Γl' : TyCtx),
      typecheckStmtsStrictM methods fuel Γp Γprop Γl retTy ss = some Γl' →
      PreservesOuter Γl Γl'
  | _, _, Γl, _, [], Γl', h => by
      rw [typecheckStmtsStrictM] at h; injection h with hEq; subst hEq
      intro x τx hx; exact hx
  | Γp, Γprop, Γl, retTy, [st], Γl', h => by
      rw [typecheckStmtsStrictM] at h
      exact typecheckStmtStrictM_preservesOuter methods fuel Γp Γprop Γl retTy st Γl' h
  | Γp, Γprop, Γl, retTy, st :: st2 :: rest, Γl', h => by
      simp only [typecheckStmtsStrictM] at h
      cases h1 : typecheckStmtStrictM methods fuel Γp Γprop Γl none st with
      | none => simp [h1] at h
      | some Γmid =>
          simp only [h1] at h
          have hP1 := typecheckStmtStrictM_preservesOuter methods fuel Γp Γprop Γl none st Γmid h1
          have hP2 := typecheckStmtsStrictM_preservesOuter methods fuel Γp Γprop Γmid retTy (st2 :: rest) Γl' h
          intro x τx hx
          exact hP2 x τx (hP1 x τx hx)

private theorem envTyped_of_preservesOuterM {Γl Γl' : TyCtx} {env : List (String × Value)}
    (hPres : PreservesOuter Γl Γl') (hEnv : EnvTyped Γl' env) :
    EnvTyped Γl env :=
  fun nm τ hnm => hEnv nm τ (hPres nm τ hnm)

/-! ## 4. Mutual Soundness Proofs (Expressions, Helpers, Statements, Loops) -/

mutual
theorem typecheckExprM_sound (methods : List MethodAST) :
    ∀ (fuel : Nat) (Γp Γprop Γl : TyCtx) (s : ASTState) (e : Expr) (τ : BaseType) (v : Value),
      TypedState Γp Γprop Γl s →
      typecheckExprM methods fuel Γp Γprop Γl e = some τ →
      evalExprFuel methods fuel s e = .ok v →
      ValueHasType v τ
  | _, _, _, _, _, .intLit _, _, _, _, hTy, hEval => by
      simp [typecheckExprM] at hTy; subst hTy
      simp [evalExprFuel] at hEval; subst hEval; trivial
  | _, _, _, _, _, .boolLit _, _, _, _, hTy, hEval => by
      simp [typecheckExprM] at hTy; subst hTy
      simp [evalExprFuel] at hEval; subst hEval; trivial
  | _, _, _, _, _, .bytesLit _, _, _, _, hTy, hEval => by
      simp [typecheckExprM] at hTy; subst hTy
      simp [evalExprFuel] at hEval; subst hEval; trivial
  | _, Γp, Γprop, Γl, s, .var nm, τ, v, hState, hTy, hEval => by
      simp only [typecheckExprM] at hTy
      simp only [evalExprFuel] at hEval
      cases hl : lookupTy Γl nm with
      | some τl =>
          rw [hl] at hTy; injection hTy with hτ; subst hτ
          obtain ⟨vl, hvl, hvlt⟩ := hState.localsOk nm τl hl
          have hloc : s.lookupLocal nm = some vl := hvl
          rw [hloc] at hEval; injection hEval with hv; subst hv; exact hvlt
      | none =>
          rw [hl] at hTy
          obtain ⟨vp, hvp, hvpt⟩ := hState.paramsOk nm τ hTy
          have hloc : s.lookupLocal nm = none := hState.localsClosed nm hl
          rw [hloc] at hEval
          have hpar : s.lookupParam nm = some vp := hvp
          rw [hpar] at hEval; injection hEval with hv; subst hv; exact hvpt
  | _, Γp, Γprop, Γl, s, .prop nm, τ, v, hState, hTy, hEval => by
      simp only [typecheckExprM] at hTy
      simp only [evalExprFuel] at hEval
      obtain ⟨vp, hvp, hvpt⟩ := hState.propsOk nm τ hTy
      have hpr : s.lookupProp nm = some vp := hvp
      rw [hpr] at hEval; injection hEval with hv; subst hv; exact hvpt
  | fuel, Γp, Γprop, Γl, s, .binOp op l r rt, τ, v, hState, hTy, hEval => by
      simp only [typecheckExprM] at hTy
      cases htl : typecheckExprM methods fuel Γp Γprop Γl l with
      | none => simp [htl] at hTy
      | some tl =>
          cases htr : typecheckExprM methods fuel Γp Γprop Γl r with
          | none => simp [htl, htr] at hTy
          | some tr =>
              simp only [htl, htr] at hTy
              rw [evalExprFuel] at hEval
              simp only [bind, Except.bind] at hEval
              cases hel : evalExprFuel methods fuel s l with
              | error _ => rw [hel] at hEval; cases hEval
              | ok lv =>
                  rw [hel] at hEval
                  cases her : evalExprFuel methods fuel s r with
                  | error _ => rw [her] at hEval; cases hEval
                  | ok rv =>
                      rw [her] at hEval
                      have hlv := typecheckExprM_sound methods fuel Γp Γprop Γl s l tl lv hState htl hel
                      have hrv := typecheckExprM_sound methods fuel Γp Γprop Γl s r tr rv hState htr her
                      exact typecheckBinOp_sound hTy hlv hrv hEval
  | fuel, Γp, Γprop, Γl, s, .unaryOp op o rt, τ, v, hState, hTy, hEval => by
      simp only [typecheckExprM] at hTy
      cases hto : typecheckExprM methods fuel Γp Γprop Γl o with
      | none => simp [hto] at hTy
      | some to =>
          simp only [hto] at hTy
          rw [evalExprFuel] at hEval
          simp only [bind, Except.bind] at hEval
          cases heo : evalExprFuel methods fuel s o with
          | error _ => rw [heo] at hEval; cases hEval
          | ok ov =>
              rw [heo] at hEval
              have hov := typecheckExprM_sound methods fuel Γp Γprop Γl s o to ov hState hto heo
              exact typecheckUnaryOp_sound hTy hov hEval
  | fuel, Γp, Γprop, Γl, s, .ternary c t e, τ, v, hState, hTy, hEval => by
      simp only [typecheckExprM] at hTy
      cases htc : typecheckExprM methods fuel Γp Γprop Γl c with
      | none => simp [htc] at hTy
      | some tc =>
          cases tc with
          | bigint => simp [htc] at hTy
          | bytes => simp [htc] at hTy
          | bool =>
              cases htt : typecheckExprM methods fuel Γp Γprop Γl t with
              | none => simp [htc, htt] at hTy
              | some tt =>
                  cases hte : typecheckExprM methods fuel Γp Γprop Γl e with
                  | none => simp [htc, htt, hte] at hTy
                  | some te =>
                      simp only [htc, htt, hte] at hTy
                      by_cases hEq : tt = te
                      · subst hEq
                        simp only [beq_self_eq_true, ↓reduceIte] at hTy
                        injection hTy with hτ; subst hτ
                        rw [evalExprFuel] at hEval
                        simp only [bind, Except.bind] at hEval
                        cases hec : evalExprFuel methods fuel s c with
                        | error _ => rw [hec] at hEval; cases hEval
                        | ok cv =>
                            rw [hec] at hEval
                            have hcv := typecheckExprM_sound methods fuel Γp Γprop Γl s c .bool cv hState htc hec
                            cases cv with
                            | vBool b =>
                                cases b with
                                | true => exact typecheckExprM_sound methods fuel Γp Γprop Γl s t tt v hState htt hEval
                                | false => exact typecheckExprM_sound methods fuel Γp Γprop Γl s e tt v hState hte hEval
                            | vBigint _ | vBytes _ | vThis | vOpaque _ => simp [ValueHasType] at hcv
                      · have hbeq : (tt == te) = false := beq_false_of_ne hEq
                        simp [hbeq] at hTy
  | fuel, Γp, Γprop, Γl, s, .call fn args, τ, v, hState, hTy, hEval => by
      rw [typecheckExprM.eq_def] at hTy; dsimp only at hTy
      rw [evalExprFuel] at hEval
      simp only [bind, Except.bind] at hEval
      cases hEvs : evalExprsFuel methods fuel s args with
      | error _ => rw [hEvs] at hEval; cases hEval
      | ok vs =>
          rw [hEvs] at hEval; dsimp only at hEval
          cases hCall : callBuiltin? fn vs s.txCtx with
          | error _ => rw [hCall] at hEval; cases hEval
          | ok optV =>
              rw [hCall] at hEval; dsimp only at hEval
              cases optV with
              | none => cases hEval
              | some w =>
                  injection hEval with hw; subst hw
                  split at hTy
                  · split at hTy
                    · split at hTy
                      · injection hTy with hEq; subst hEq
                        exact callBuiltin_checkMultiSig_bool hCall
                      · cases hTy
                    · cases hTy
                  · cases hArgs : typecheckExprsM methods fuel Γp Γprop Γl args with
                    | none => rw [hArgs] at hTy; cases hTy
                    | some argTys =>
                        rw [hArgs] at hTy
                        simp only [HOrElse.hOrElse, OrElse.orElse] at hTy
                        cases h1 : typecheckBuiltinCall fn argTys with
                        | some τ1 =>
                            rw [h1] at hTy; injection hTy with hEq; subst hEq
                            exact typecheckBuiltinCall_sound h1 hCall
                        | none =>
                            rw [h1] at hTy
                            have hArgsTy := typecheckExprsM_sound methods fuel Γp Γprop Γl s args argTys vs hState hArgs hEvs
                            exact typecheckCoreBytesBuiltin_sound hTy hArgsTy hCall
  | 0, _, _, _, _, .methodCall _ _, _, _, _, hTy, _ => by
      simp [typecheckExprM] at hTy
  | fuel + 1, Γp, Γprop, Γl, s, .methodCall name args, τ, v, hState, hTy, hEval => by
      simp only [typecheckExprM] at hTy
      cases hArgs : typecheckExprsM methods (fuel + 1) Γp Γprop Γl args with
      | none => simp [hArgs] at hTy
      | some argTys =>
          cases hLk : lookupMethodAST methods name with
          | none => simp [hArgs, hLk] at hTy
          | some callee =>
              simp only [hArgs, hLk] at hTy
              by_cases hEq : argTys = callee.params.map (fun p => anfTypeToBaseType p.type)
              · simp only [hEq, beq_self_eq_true, ↓reduceIte] at hTy
                rw [evalExprFuel] at hEval
                simp only [bind, Except.bind] at hEval
                cases hEvs : evalExprsFuel methods (fuel + 1) s args with
                | error _ => rw [hEvs] at hEval; cases hEval
                | ok vs =>
                    rw [hEvs] at hEval; dsimp only at hEval
                    rw [hLk] at hEval; dsimp only at hEval
                    cases hBody : evalStmtsFuel methods fuel
                        { params := bindASTArgs vs (callee.params.map (·.name)), props := s.props, locals := [], txCtx := s.txCtx }
                        callee.body with
                    | error _ => rw [hBody] at hEval; cases hEval
                    | ok pair =>
                        rcases pair with ⟨retOpt, sOut⟩
                        rw [hBody] at hEval; dsimp only at hEval
                        have hArgsTy := typecheckExprsM_sound methods (fuel + 1) Γp Γprop Γl s args argTys vs hState hArgs hEvs
                        have hParamsTy := envTyped_bindASTArgs callee.params vs (allPairwiseP_of_eq_map hArgsTy hEq)
                        have hCalleeState : TypedState (paramsToTyCtx callee.params) Γprop []
                            { params := bindASTArgs vs (callee.params.map (·.name)), props := s.props, locals := [], txCtx := s.txCtx } :=
                          ⟨hParamsTy, hState.propsOk, fun _ _ h => by simp [lookupTy] at h, fun _ _ => rfl⟩
                        have hRet := typecheckHelperRetM_sound methods fuel
                          (paramsToTyCtx callee.params) Γprop []
                          { params := bindASTArgs vs (callee.params.map (·.name)), props := s.props, locals := [], txCtx := s.txCtx }
                          callee.body τ retOpt sOut hCalleeState hTy hBody
                        cases retOpt with
                        | some rv =>
                            injection hEval with hEqV; subst hEqV
                            exact hRet
                        | none =>
                            injection hEval with hEqV; subst hEqV
                            exact hRet
              · have hbeq : (argTys == callee.params.map (fun p => anfTypeToBaseType p.type)) = false := beq_false_of_ne hEq
                simp [hbeq] at hTy
  | _, _, _, _, _, .arrayLit _, _, _, _, hTy, _ => by
      simp [typecheckExprM] at hTy
termination_by fuel _ _ _ _ e _ _ => (fuel, sizeOf e, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem typecheckExprsM_sound (methods : List MethodAST) :
    ∀ (fuel : Nat) (Γp Γprop Γl : TyCtx) (s : ASTState) (es : List Expr)
      (argTys : List BaseType) (vs : List Value),
      TypedState Γp Γprop Γl s →
      typecheckExprsM methods fuel Γp Γprop Γl es = some argTys →
      evalExprsFuel methods fuel s es = .ok vs →
      AllPairwiseP ValueHasType vs argTys
  | _, _, _, _, _, [], argTys, vs, _, hTy, hEval => by
      simp [typecheckExprsM] at hTy; subst hTy
      simp [evalExprsFuel] at hEval; subst hEval; exact .nil
  | fuel, Γp, Γprop, Γl, s, e :: es, argTys, vs, hState, hTy, hEval => by
      simp only [typecheckExprsM] at hTy
      cases hTe : typecheckExprM methods fuel Γp Γprop Γl e with
      | none => simp [hTe] at hTy
      | some τ =>
          cases hTr : typecheckExprsM methods fuel Γp Γprop Γl es with
          | none => simp [hTe, hTr] at hTy
          | some τs =>
              simp only [hTe, hTr, Option.some.injEq] at hTy; subst hTy
              rw [evalExprsFuel] at hEval
              simp only [bind, Except.bind] at hEval
              cases hEv : evalExprFuel methods fuel s e with
              | error _ => rw [hEv] at hEval; cases hEval
              | ok v =>
                  rw [hEv] at hEval
                  cases hEvr : evalExprsFuel methods fuel s es with
                  | error _ => rw [hEvr] at hEval; cases hEval
                  | ok vs' =>
                      rw [hEvr] at hEval; injection hEval with hV; subst hV
                      exact .cons
                        (typecheckExprM_sound methods fuel Γp Γprop Γl s e τ v hState hTe hEv)
                        (typecheckExprsM_sound methods fuel Γp Γprop Γl s es τs vs' hState hTr hEvr)
termination_by fuel _ _ _ _ es _ _ => (fuel, sizeOf es, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem typecheckStmtStrictM_sound (methods : List MethodAST) :
    ∀ (fuel : Nat) (st : Stmt) (Γp Γprop Γl Γl' : TyCtx) (retTy : Option BaseType)
      (s s' : ASTState) (retVal : Option Value),
      TypedState Γp Γprop Γl s →
      typecheckStmtStrictM methods fuel Γp Γprop Γl retTy st = some Γl' →
      evalStmtFuel methods fuel s st = .ok (retVal, s') →
      TypedState Γp Γprop Γl' s' ∧ RetTyped retTy retVal
  | fuel, .varDecl nm init, Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      simp only [typecheckStmtStrictM] at hTy
      cases hNone : lookupTy Γl nm with
      | some _ => simp [hNone] at hTy
      | none =>
          simp only [hNone, Option.isNone_none, ↓reduceIte] at hTy
          cases hE : typecheckExprM methods fuel Γp Γprop Γl init with
          | none => simp [hE] at hTy
          | some τ =>
              simp only [hE, Option.some.injEq] at hTy; subst hTy
              rw [evalStmtFuel] at hEval
              simp only [bind, Except.bind] at hEval
              cases hev : evalExprFuel methods fuel s init with
              | error _ => rw [hev] at hEval; cases hEval
              | ok v =>
                  rw [hev] at hEval
                  injection hEval with hPair; injection hPair with hRet hS'; subst hRet; subst hS'
                  have hv := typecheckExprM_sound methods fuel Γp Γprop Γl s init τ v hState hE hev
                  refine ⟨⟨hState.paramsOk, hState.propsOk, envTyped_cons hState.localsOk hv, ?_⟩, trivial⟩
                  intro x hx
                  by_cases hEq : nm = x
                  · subst hEq; rw [lookupTy_cons_self] at hx; cases hx
                  · rw [lookupTy_cons_ne Γl nm x τ hEq] at hx
                    simp only [ASTState.setLocal, ASTState.lookupLocal]
                    rw [List.find?_cons]
                    have hbeq : (nm == x) = false := beq_false_of_ne hEq
                    simp only [hbeq]
                    exact hState.localsClosed x hx
  | fuel, .assign nm val, Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      simp only [typecheckStmtStrictM] at hTy
      cases hE : typecheckExprM methods fuel Γp Γprop Γl val with
      | none => simp [hE] at hTy
      | some τv =>
          cases hL : lookupTy Γl nm with
          | none => simp [hE, hL] at hTy
          | some τl =>
              simp only [hE, hL] at hTy
              by_cases hEq : τv = τl
              · subst hEq
                simp only [beq_self_eq_true, ↓reduceIte, Option.some.injEq] at hTy; subst hTy
                rw [evalStmtFuel] at hEval
                simp only [bind, Except.bind] at hEval
                cases hev : evalExprFuel methods fuel s val with
                | error _ => rw [hev] at hEval; cases hEval
                | ok v =>
                    rw [hev] at hEval
                    injection hEval with hPair; injection hPair with hRet hS'; subst hRet; subst hS'
                    have hv := typecheckExprM_sound methods fuel Γp Γprop Γl s val τv v hState hE hev
                    refine ⟨⟨hState.paramsOk, hState.propsOk, envTyped_update_same hState.localsOk hL hv, ?_⟩, trivial⟩
                    intro x hx
                    have hne : nm ≠ x := by intro he; subst he; rw [hL] at hx; cases hx
                    simp only [ASTState.setLocal, ASTState.lookupLocal]
                    rw [List.find?_cons]
                    have hbeq : (nm == x) = false := beq_false_of_ne hne
                    simp only [hbeq]
                    exact hState.localsClosed x hx
              · have hbeq : (τv == τl) = false := beq_false_of_ne hEq
                simp [hbeq] at hTy
  | fuel, .assert cond, Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      simp only [typecheckStmtStrictM] at hTy
      cases hC : typecheckExprM methods fuel Γp Γprop Γl cond with
      | none => simp [hC] at hTy
      | some τc =>
          cases τc with
          | bigint => simp [hC] at hTy
          | bytes => simp [hC] at hTy
          | bool =>
              simp only [hC, Option.some.injEq] at hTy; subst hTy
              rw [evalStmtFuel] at hEval
              simp only [bind, Except.bind] at hEval
              cases hev : evalExprFuel methods fuel s cond with
              | error _ => rw [hev] at hEval; cases hEval
              | ok cv =>
                  rw [hev] at hEval
                  cases cv with
                  | vBool b =>
                      cases b with
                      | false => cases hEval
                      | true =>
                          injection hEval with hPair; injection hPair with hRet hS'; subst hRet; subst hS'
                          exact ⟨hState, trivial⟩
                  | vBigint _ | vBytes _ | vThis | vOpaque _ => cases hEval
  | fuel, .ifStmt cond thn els, Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      simp only [typecheckStmtStrictM] at hTy
      cases hC : typecheckExprM methods fuel Γp Γprop Γl cond with
      | none => simp [hC] at hTy
      | some τc =>
          cases τc with
          | bigint => simp [hC] at hTy
          | bytes => simp [hC] at hTy
          | bool =>
              cases hThn : typecheckStmtsStrictM methods fuel Γp Γprop Γl none thn with
              | none => simp [hC, hThn] at hTy
              | some Γt =>
                  cases hEls : typecheckStmtsStrictM methods fuel Γp Γprop Γl none els with
                  | none => simp [hC, hThn, hEls] at hTy
                  | some Γe =>
                      simp only [hC, hThn, hEls, Option.some.injEq] at hTy; subst hTy
                      rw [evalStmtFuel] at hEval
                      simp only [bind, Except.bind] at hEval
                      cases hev : evalExprFuel methods fuel s cond with
                      | error _ => rw [hev] at hEval; cases hEval
                      | ok cv =>
                          rw [hev] at hEval
                          cases cv with
                          | vBool b =>
                              cases b with
                              | true =>
                                  cases hB : evalStmtsFuel methods fuel s thn with
                                  | error _ => rw [hB] at hEval; cases hEval
                                  | ok p =>
                                      obtain ⟨r1, s1⟩ := p
                                      rw [hB] at hEval
                                      injection hEval with hPair; injection hPair with hRet hS'; subst hRet; subst hS'
                                      have ⟨hS1, _⟩ := typecheckStmtsStrictM_sound methods fuel thn Γp Γprop Γl Γt none s s1 r1 hState hThn hB
                                      have hPres := typecheckStmtsStrictM_preservesOuter methods fuel Γp Γprop Γl none thn Γt hThn
                                      have hLoc1 := envTyped_of_preservesOuterM hPres hS1.localsOk
                                      refine ⟨⟨hS1.paramsOk, hS1.propsOk,
                                        envTyped_restoreScope hState.localsOk hLoc1,
                                        localsClosed_restoreScope hState.localsClosed⟩, trivial⟩
                              | false =>
                                  cases hB : evalStmtsFuel methods fuel s els with
                                  | error _ => rw [hB] at hEval; cases hEval
                                  | ok p =>
                                      obtain ⟨r1, s1⟩ := p
                                      rw [hB] at hEval
                                      injection hEval with hPair; injection hPair with hRet hS'; subst hRet; subst hS'
                                      have ⟨hS1, _⟩ := typecheckStmtsStrictM_sound methods fuel els Γp Γprop Γl Γe none s s1 r1 hState hEls hB
                                      have hPres := typecheckStmtsStrictM_preservesOuter methods fuel Γp Γprop Γl none els Γe hEls
                                      have hLoc1 := envTyped_of_preservesOuterM hPres hS1.localsOk
                                      refine ⟨⟨hS1.paramsOk, hS1.propsOk,
                                        envTyped_restoreScope hState.localsOk hLoc1,
                                        localsClosed_restoreScope hState.localsClosed⟩, trivial⟩
                          | vBigint _ | vBytes _ | vThis | vOpaque _ => cases hEval
  | fuel, .forLoop iv start count step body, Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      simp only [typecheckStmtStrictM] at hTy
      cases hG : ((lookupTy Γp iv).isNone && (lookupTy Γl iv).isNone) with
      | false => simp [hG] at hTy
      | true =>
          simp only [hG, ↓reduceIte] at hTy
          cases hBody : typecheckStmtsStrictM methods fuel ((iv, .bigint) :: Γp) Γprop Γl none body with
          | none => simp [hBody] at hTy
          | some Γb =>
              simp only [hBody, Option.some.injEq] at hTy; subst hTy
              rw [evalStmtFuel] at hEval
              simp only [bind, Except.bind] at hEval
              cases hLoop : runForLoopFuel methods fuel iv body count s start step with
              | error _ => rw [hLoop] at hEval; cases hEval
              | ok sOut =>
                  rw [hLoop] at hEval
                  injection hEval with hPair; injection hPair with hRet hS'; subst hRet; subst hS'
                  simp only [Bool.and_eq_true, Option.isNone_iff_eq_none] at hG
                  have hOut := typecheckForLoopM_sound methods fuel iv body Γp Γprop Γl Γb
                    count start step s sOut hG.1 hState hBody hLoop
                  exact ⟨hOut, trivial⟩
  | fuel, .exprStmt e, Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      simp only [typecheckStmtStrictM] at hTy
      cases hE : typecheckExprM methods fuel Γp Γprop Γl e with
      | none => simp [hE] at hTy
      | some _ =>
          simp only [hE, Option.some.injEq] at hTy; subst hTy
          rw [evalStmtFuel] at hEval
          simp only [bind, Except.bind] at hEval
          cases hev : evalExprFuel methods fuel s e with
          | error _ => rw [hev] at hEval; cases hEval
          | ok _ =>
              rw [hev] at hEval
              injection hEval with hPair; injection hPair with hRet hS'; subst hRet; subst hS'
              exact ⟨hState, trivial⟩
  | fuel, .returnStmt e, Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      rw [typecheckStmtStrictM.eq_def] at hTy; dsimp only at hTy
      cases retTy with
      | none => simp at hTy
      | some τr =>
          cases hE : typecheckExprM methods fuel Γp Γprop Γl e with
          | none => rw [hE] at hTy; cases hTy
          | some τe =>
              rw [hE] at hTy; dsimp only at hTy
              by_cases hEq : τe = τr
              · subst hEq
                simp only [beq_self_eq_true, ↓reduceIte, Option.some.injEq] at hTy; subst hTy
                rw [evalStmtFuel] at hEval
                simp only [bind, Except.bind] at hEval
                cases hev : evalExprFuel methods fuel s e with
                | error _ => rw [hev] at hEval; cases hEval
                | ok v =>
                    rw [hev] at hEval
                    injection hEval with hPair; injection hPair with hRet hS'; subst hRet; subst hS'
                    have hv := typecheckExprM_sound methods fuel Γp Γprop Γl s e τe v hState hE hev
                    exact ⟨hState, ⟨τe, rfl, hv⟩⟩
              · have hbeq : (τe == τr) = false := beq_false_of_ne hEq
                simp [hbeq] at hTy
  | _, .rawScript _ _ _, _, _, Γl, Γl', _, s, s', retVal, hState, hTy, hEval => by
      rw [typecheckStmtStrictM] at hTy; injection hTy with hEq; subst hEq
      simp [evalStmtFuel] at hEval
      obtain ⟨rfl, rfl⟩ := hEval
      exact ⟨hState, trivial⟩
termination_by fuel st _ _ _ _ _ _ _ _ => (fuel, sizeOf st, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem typecheckStmtsStrictM_sound (methods : List MethodAST) :
    ∀ (fuel : Nat) (ss : List Stmt) (Γp Γprop Γl Γl' : TyCtx) (retTy : Option BaseType)
      (s s' : ASTState) (retVal : Option Value),
      TypedState Γp Γprop Γl s →
      typecheckStmtsStrictM methods fuel Γp Γprop Γl retTy ss = some Γl' →
      evalStmtsFuel methods fuel s ss = .ok (retVal, s') →
      TypedState Γp Γprop Γl' s' ∧ RetTyped retTy retVal
  | _, [], Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      rw [typecheckStmtsStrictM] at hTy; injection hTy with hEq; subst hEq
      simp [evalStmtsFuel] at hEval
      obtain ⟨rfl, rfl⟩ := hEval
      exact ⟨hState, trivial⟩
  | fuel, [st], Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      rw [typecheckStmtsStrictM] at hTy
      rw [evalStmtsFuel] at hEval
      exact typecheckStmtStrictM_sound methods fuel st Γp Γprop Γl Γl' retTy s s' retVal hState hTy hEval
  | fuel, st :: st2 :: rest, Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      simp only [typecheckStmtsStrictM] at hTy
      cases h1 : typecheckStmtStrictM methods fuel Γp Γprop Γl none st with
      | none => simp [h1] at hTy
      | some Γmid =>
          simp only [h1] at hTy
          rw [evalStmtsFuel] at hEval
          simp only [bind, Except.bind] at hEval
          cases he1 : evalStmtFuel methods fuel s st with
          | error _ => rw [he1] at hEval; cases hEval
          | ok p =>
              obtain ⟨r1, s1⟩ := p
              rw [he1] at hEval
              have ⟨hS1, _⟩ := typecheckStmtStrictM_sound methods fuel st Γp Γprop Γl Γmid none s s1 r1 hState h1 he1
              exact typecheckStmtsStrictM_sound methods fuel (st2 :: rest) Γp Γprop Γmid Γl' retTy s1 s' retVal hS1 hTy hEval
termination_by fuel ss _ _ _ _ _ _ _ _ => (fuel, sizeOf ss, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem typecheckHelperRetM_sound (methods : List MethodAST) :
    ∀ (fuel : Nat) (Γp Γprop Γl : TyCtx) (s : ASTState) (ss : List Stmt)
      (τ : BaseType) (retOpt : Option Value) (s' : ASTState),
      TypedState Γp Γprop Γl s →
      typecheckHelperRetM methods fuel Γp Γprop Γl ss = some τ →
      evalStmtsFuel methods fuel s ss = .ok (retOpt, s') →
      ValueHasType (match retOpt with | some v => v | none => .vBool true) τ
  | _, _, _, _, _, [], τ, retOpt, _, _, hTy, hEval => by
      simp [typecheckHelperRetM] at hTy; subst hTy
      simp [evalStmtsFuel] at hEval
      obtain ⟨rfl, _⟩ := hEval; trivial
  | fuel, Γp, Γprop, Γl, s, [.returnStmt e], τ, retOpt, s', hState, hTy, hEval => by
      rw [typecheckHelperRetM] at hTy
      rw [evalStmtsFuel, evalStmtFuel] at hEval
      simp only [bind, Except.bind] at hEval
      cases hEv : evalExprFuel methods fuel s e with
      | error _ => rw [hEv] at hEval; cases hEval
      | ok v =>
          rw [hEv] at hEval
          injection hEval with hPair; injection hPair with hRet _; subst hRet
          exact typecheckExprM_sound methods fuel Γp Γprop Γl s e τ v hState hTy hEv
  | fuel, Γp, Γprop, Γl, s, [.varDecl _ _], τ, retOpt, s', hState, hTy, hEval
  | fuel, Γp, Γprop, Γl, s, [.assign _ _], τ, retOpt, s', hState, hTy, hEval
  | fuel, Γp, Γprop, Γl, s, [.assert _], τ, retOpt, s', hState, hTy, hEval
  | fuel, Γp, Γprop, Γl, s, [.ifStmt _ _ _], τ, retOpt, s', hState, hTy, hEval
  | fuel, Γp, Γprop, Γl, s, [.forLoop _ _ _ _ _], τ, retOpt, s', hState, hTy, hEval
  | fuel, Γp, Γprop, Γl, s, [.exprStmt _], τ, retOpt, s', hState, hTy, hEval
  | fuel, Γp, Γprop, Γl, s, [.rawScript _ _ _], τ, retOpt, s', hState, hTy, hEval => by
      rw [evalStmtsFuel] at hEval
      rw [typecheckHelperRetM.eq_def] at hTy; dsimp only at hTy
      cases hSt : typecheckStmtStrictM methods fuel Γp Γprop Γl none _ with
      | none => rw [hSt] at hTy; cases hTy
      | some Γl' =>
          rw [hSt] at hTy
          simp only [Option.map_some, Option.some.injEq] at hTy; subst hTy
          have ⟨_, hRet⟩ := typecheckStmtStrictM_sound methods fuel _ Γp Γprop Γl Γl' none s s' retOpt hState hSt hEval
          cases retOpt with
          | none => trivial
          | some rv => rcases hRet with ⟨_, hNone, _⟩; cases hNone
  | fuel, Γp, Γprop, Γl, s, st :: st2 :: rest, τ, retOpt, s', hState, hTy, hEval => by
      simp only [typecheckHelperRetM] at hTy
      cases h1 : typecheckStmtStrictM methods fuel Γp Γprop Γl none st with
      | none => simp [h1] at hTy
      | some Γmid =>
          simp only [h1] at hTy
          rw [evalStmtsFuel] at hEval
          simp only [bind, Except.bind] at hEval
          cases he1 : evalStmtFuel methods fuel s st with
          | error _ => rw [he1] at hEval; cases hEval
          | ok p =>
              obtain ⟨r1, s1⟩ := p
              rw [he1] at hEval
              have ⟨hS1, _⟩ := typecheckStmtStrictM_sound methods fuel st Γp Γprop Γl Γmid none s s1 r1 hState h1 he1
              exact typecheckHelperRetM_sound methods fuel Γp Γprop Γmid s1 (st2 :: rest) τ retOpt s' hS1 hTy hEval
termination_by fuel _ _ _ _ ss _ _ _ => (fuel, sizeOf ss, 1)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem typecheckForLoopM_sound (methods : List MethodAST) (fuel : Nat)
    (iv : String) (body : List Stmt) (Γp Γprop Γl Γb : TyCtx) :
    ∀ (rem : Nat) (cur step : Int) (s s' : ASTState),
      lookupTy Γp iv = none →
      TypedState Γp Γprop Γl s →
      typecheckStmtsStrictM methods fuel ((iv, .bigint) :: Γp) Γprop Γl none body = some Γb →
      runForLoopFuel methods fuel iv body rem s cur step = .ok s' →
      TypedState Γp Γprop Γl s'
  | 0, _, _, s, s', _, hState, _, hEval => by
      simp [runForLoopFuel] at hEval; subst hEval; exact hState
  | rem + 1, cur, step, s, s', hNotIn, hState, hBody, hEval => by
      rw [runForLoopFuel] at hEval
      simp only [bind, Except.bind] at hEval
      cases hB : evalStmtsFuel methods fuel { s with params := (iv, .vBigint cur) :: s.params } body with
      | error _ => rw [hB] at hEval; cases hEval
      | ok p =>
          obtain ⟨r1, s1⟩ := p
          rw [hB] at hEval
          have hStepState : TypedState ((iv, .bigint) :: Γp) Γprop Γl
              { s with params := (iv, .vBigint cur) :: s.params } :=
            ⟨envTyped_cons hState.paramsOk trivial, hState.propsOk, hState.localsOk, hState.localsClosed⟩
          have ⟨hS1, _⟩ := typecheckStmtsStrictM_sound methods fuel body
            ((iv, .bigint) :: Γp) Γprop Γl Γb none _ s1 r1 hStepState hBody hB
          have hPres := typecheckStmtsStrictM_preservesOuter methods fuel
            ((iv, .bigint) :: Γp) Γprop Γl none body Γb hBody
          have hLoc1 := envTyped_of_preservesOuterM hPres hS1.localsOk
          have hParamsOuter : EnvTyped Γp s1.params := by
            intro nm τ hnm
            have hne : iv ≠ nm := by intro heq; subst heq; rw [hNotIn] at hnm; cases hnm
            have hnm' : lookupTy ((iv, .bigint) :: Γp) nm = some τ := by
              rw [lookupTy_cons_ne Γp iv nm .bigint hne]; exact hnm
            exact hS1.paramsOk nm τ hnm'
          have hScoped : TypedState Γp Γprop Γl
              { s1.restoreScope s with params := (s1.restoreScope s).params.filter (·.fst != iv) } :=
            ⟨envTyped_filter_ne hParamsOuter hNotIn,
             hS1.propsOk,
             envTyped_restoreScope hState.localsOk hLoc1,
             localsClosed_restoreScope hState.localsClosed⟩
          exact typecheckForLoopM_sound methods fuel iv body Γp Γprop Γl Γb
            rem (cur + step) step _ s' hNotIn hScoped hBody hEval
termination_by rem _ _ _ _ => (fuel, sizeOf body, rem + 1)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.right; omega))
end

/-! ## 5. Contract-Level Entry Points & End-to-End Pass-3 → Pass-6 Capstones -/

/-- Strict Pass-3 typecheck for a public AST method with private helper support. -/
def typecheckMethodStrictM (methods : List MethodAST) (props : List ANFProperty)
    (fuel : Nat) (m : MethodAST) : Option TyCtx :=
  typecheckStmtsStrictM methods fuel (paramsToTyCtx m.params) (propsToTyCtx props) [] none m.body

/-- Strict Pass-3 typecheck for every public method in a `ContractAST`, including
arbitrary-depth private helper calls up to `Lower.defaultInlineBudget` (8). -/
def typecheckContractStrictM (c : ContractAST) : Bool :=
  (c.methods.filter (·.isPublic)).all fun m =>
    (typecheckMethodStrictM c.methods c.properties Stack.Lower.defaultInlineBudget m).isSome

theorem typecheckMethodStrictM_sound
    (c : ContractAST) (m : MethodAST) (fuel : Nat) (Γl' : TyCtx)
    (params props : List (String × Value)) (ret : Option Value) (s' : ASTState)
    {initTxCtx : ByteArray}
    (hTy : typecheckMethodStrictM c.methods c.properties fuel m = some Γl')
    (hParams : EnvTyped (paramsToTyCtx m.params) params)
    (hProps : EnvTyped (propsToTyCtx c.properties) props)
    (hEval : evalMethodAST fuel c m params props initTxCtx = .ok (ret, s')) :
    TypedState (paramsToTyCtx m.params) (propsToTyCtx c.properties) Γl' s' ∧ ret = none := by
  have hInit : TypedState (paramsToTyCtx m.params) (propsToTyCtx c.properties) []
      { params := params, props := props, locals := [], txCtx := initTxCtx } :=
    ⟨hParams, hProps, fun _ _ h => by simp [lookupTy] at h, fun _ _ => rfl⟩
  have ⟨hSt, hRet⟩ := typecheckStmtsStrictM_sound c.methods fuel m.body
    (paramsToTyCtx m.params) (propsToTyCtx c.properties) [] Γl' none
    { params := params, props := props, locals := [], txCtx := initTxCtx } s' ret hInit hTy hEval
  refine ⟨hSt, ?_⟩
  cases ret with
  | none => rfl
  | some v => rcases hRet with ⟨_, hNone, _⟩; cases hNone

/-- **Wave 40 Headline Theorem 1 (End-to-End Pass-3 with Private Helpers → Pass-6, Single Method):** -/
theorem pass3M_to_script_cf_acceptAgrees
    (c : ContractAST) (m : MethodAST) (Γ0 : List (String × Stack.CompSim.ValType)) (bytes : ByteArray)
    (initialAnf : State) (initialStack : Stack.Eval.StackState)
    (hPass3 : typecheckContractStrictM c = true)
    (hWF : checkContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hVer : Stack.CompSim.compSimCFFuelVerifiedB (lowerContract c) = true)
    (hΓ0 : Stack.CompSim.initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (lowerContract c) = .ok bytes)
    (hInv : Stack.CompSim.StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : Stack.CompSim.TypedEnv Γ0 initialAnf)
    (hProps : Stack.CompSim.PropsMatch c.properties initialAnf)
    (hParams : Stack.CompSim.ParamsBound (m.params.map (·.name)) initialAnf)
    (hTyParams : EnvTyped (paramsToTyCtx m.params) initialAnf.params)
    (hTyProps : EnvTyped (propsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckMethodStrictM c.methods c.properties Stack.Lower.defaultInlineBudget m = some Γl' ∧
      ∀ ret s', evalMethodAST Stack.Lower.defaultInlineBudget c m initialAnf.params initialAnf.props initialAnf.txCtx = .ok (ret, s') →
        TypedState (paramsToTyCtx m.params) (propsToTyCtx c.properties) Γl' s' ∧ ret = none) ∧
    Stack.Eval.acceptAgrees
      (evalMethodAST Stack.Lower.defaultInlineBudget c m initialAnf.params initialAnf.props initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  have hM : (typecheckMethodStrictM c.methods c.properties Stack.Lower.defaultInlineBudget m).isSome = true := by
    unfold typecheckContractStrictM at hPass3
    rw [hPub] at hPass3
    simpa using hPass3
  cases hTC : typecheckMethodStrictM c.methods c.properties Stack.Lower.defaultInlineBudget m with
  | none => simp [hTC] at hM
  | some Γl' =>
      refine ⟨⟨Γl', rfl, fun ret s' hEv =>
        typecheckMethodStrictM_sound c m Stack.Lower.defaultInlineBudget Γl'
          initialAnf.params initialAnf.props ret s' hTC hTyParams hTyProps hEv⟩, ?_⟩
      exact ast_to_script_cf_acceptAgrees c m Γ0 bytes initialAnf initialStack
        hWF hPub hVer hΓ0 hComp hInv hAlt0 hT hProps hParams

/-- **Wave 40 Headline Theorem 2 (End-to-End Pass-3 with Private Helpers → Pass-6, Multi-Method Dispatch):** -/
theorem pass3M_to_script_dispatch_acceptAgrees
    (c : ContractAST) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (c.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × Stack.CompSim.ValType))
    (initialAnf : State) (initialStack : Stack.Eval.StackState)
    (hPass3 : typecheckContractStrictM c = true)
    (hWF : checkContractASTWF c = true)
    (hVer : Stack.CompSim.compSimDispatchFuelVerifiedB (lowerContract c) = true)
    (hComp : Pipeline.compileSafe (lowerContract c) = .ok bytes)
    (hΓ0 : Stack.CompSim.initialParamTypes? ((c.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : Stack.CompSim.StackInv
      (((c.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
      initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : Stack.CompSim.TypedEnv Γ0 initialAnf)
    (hProps : Stack.CompSim.PropsMatch c.properties initialAnf)
    (hParams : Stack.CompSim.ParamsBound
      (((c.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf)
    (hTyParams : EnvTyped (paramsToTyCtx ((c.methods.filter (·.isPublic))[sel]'hSel).params) initialAnf.params)
    (hTyProps : EnvTyped (propsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckMethodStrictM c.methods c.properties Stack.Lower.defaultInlineBudget
        ((c.methods.filter (·.isPublic))[sel]'hSel) = some Γl' ∧
      ∀ ret s', evalMethodAST Stack.Lower.defaultInlineBudget c
          ((c.methods.filter (·.isPublic))[sel]'hSel) initialAnf.params initialAnf.props initialAnf.txCtx = .ok (ret, s') →
        TypedState (paramsToTyCtx ((c.methods.filter (·.isPublic))[sel]'hSel).params)
          (propsToTyCtx c.properties) Γl' s' ∧ ret = none) ∧
    Stack.Eval.acceptAgrees
      (evalMethodAST Stack.Lower.defaultInlineBudget c ((c.methods.filter (·.isPublic))[sel]'hSel)
        initialAnf.params initialAnf.props initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  let m := (c.methods.filter (·.isPublic))[sel]'hSel
  have hMem : m ∈ c.methods.filter (·.isPublic) := List.getElem_mem hSel
  have hM : (typecheckMethodStrictM c.methods c.properties Stack.Lower.defaultInlineBudget m).isSome = true :=
    (List.all_eq_true.mp hPass3) m hMem
  cases hTC : typecheckMethodStrictM c.methods c.properties Stack.Lower.defaultInlineBudget m with
  | none => simp [hTC] at hM
  | some Γl' =>
      refine ⟨⟨Γl', rfl, fun ret s' hEv =>
        typecheckMethodStrictM_sound c m Stack.Lower.defaultInlineBudget Γl'
          initialAnf.params initialAnf.props ret s' hTC hTyParams hTyProps hEv⟩, ?_⟩
      exact ast_to_script_dispatch_acceptAgrees c bytes sel hSel Γ0 initialAnf initialStack
        hWF hVer hComp hΓ0 hInv hAlt0 hT hProps hParams

/-! ## 6. Anti-Vacuity Kernel `#guard` Witnesses & Zero-Axiom Audits -/

private def sampleChainedHelperContract : ContractAST :=
  { contractName := "ChainedHelperPass3"
    properties := [{ name := "target", type := .bigint, readonly := true, initialValue := some (.int 10) }]
    methods :=
      [ { name := "doubleVal"
          params := [{ name := "x", type := .bigint }]
          body := [.returnStmt (.binOp "+" (.var "x") (.var "x") none)]
          isPublic := false }
      , { name := "quadVal"
          params := [{ name := "x", type := .bigint }]
          body := [.returnStmt (.methodCall "doubleVal" [.methodCall "doubleVal" [.var "x"]])]
          isPublic := false }
      , { name := "check"
          params := [{ name := "v", type := .bigint }]
          body := [.assert (.binOp "===" (.methodCall "quadVal" [.var "v"]) (.prop "target") none)]
          isPublic := true } ] }

#guard typecheckContractStrictM sampleChainedHelperContract == true

#audit_axioms typecheckExprM_sound
#audit_axioms typecheckStmtsStrictM_sound
#audit_axioms typecheckHelperRetM_sound
#audit_axioms typecheckMethodStrictM_sound
#audit_axioms pass3M_to_script_cf_acceptAgrees
#audit_axioms pass3M_to_script_dispatch_acceptAgrees

end RunarVerification.Frontend.Pass3MethodsVerify
