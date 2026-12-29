/-
  RunarVerification/Frontend/StatefulPass3MethodsVerify.lean

  Wave 46a: Fuel-Bounded Arbitrary-Depth Stateful Pass-3 Typechecker Soundness
  (matching stateless `Pass3MethodsVerify.lean`).

  Lifts `Frontend/StatefulPass3Verify.lean` from 1-level private helpers to
  **arbitrary-depth fuel-bounded stateful private helpers** (both value-returning
  `.methodCall` expressions AND void or value-returning state-mutating `.callMethod`
  statements, defaulting to `Lower.defaultInlineBudget = 8`), supporting:
  - Multi-level helper call chains (`publicMethod → helper1 → helper2 → ...`),
  - Void state-mutating private helpers (`updateProp`, `addOutput`, etc.) AND
    value-returning private helpers at arbitrary call depth,
  - `txPreimage` forwarding across nested helpers, `ifStmt`, `ifOutput`, `forLoop`,
    `deserializeState`, `addOutput`/`addRawOutput`/`addDataOutput`, and all 80+
    stateful builtins at arbitrary call depth,
  - Formal soundness (`tcHelperCallFuel_sound`, `typecheckSExprM_sound`,
    `typecheckSStmtsM_sound`, `typecheckSMethodStrictM_sound`,
    `wellTyped_stateful_methodCall_no_typeError`),
  - Kernel `#guard` anti-vacuity witnesses on a 2-level nested stateful private
    helper contract (rejected by 1-level `typecheckSContractStrict`, accepted by
    `typecheckSContractStrictM`), a negative guard catching a 2-level nested
    property-update type mismatch, AND all 6 flagship stateful contracts from
    `StatefulPass3Verify`.

  All headline theorems are `#audit_axioms`-gated (`native_decide in TCB: false`).
  Zero axioms, zero `native_decide`, zero `sorry`, zero `partial def`.
-/

import RunarVerification.Frontend.StatefulPass3Verify
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Frontend.StatefulPass3MethodsVerify

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Frontend
open RunarVerification.Frontend.Pass3Verify
open RunarVerification.Frontend.StatefulPass3Verify

/-! ## 1. Fuel-Bounded Arbitrary-Depth Stateful AST Evaluator -/

/-- Failing helper-call oracle used at `fuel = 0` (no nested helper calls permitted). -/
def failHelperCall (_ : SASTState) (nm : String) (_ : List Value) :
    EvalResult (Option Value × SASTState) :=
  .error (.unsupported s!"nested method_call {nm}")

-- Stepwise stateful expression evaluator parameterized by any helper-call oracle.
mutual
def evalSExprStep
    (callHelper : SASTState → String → List Value → EvalResult (Option Value × SASTState))
    (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (s : SASTState) : SExpr → EvalResult Value
  | .intLit i => .ok (.vBigint i)
  | .boolLit b => .ok (.vBool b)
  | .bytesLit bs => .ok (.vBytes bs)
  | .var nm =>
      match s.lookupLocal nm with
      | some v => .ok v
      | none =>
          match s.lookupParam nm with
          | some v => .ok v
          | none => .error (.unboundName nm)
  | .prop nm =>
      match s.lookupProp nm with
      | some v => .ok v
      | none => .error (.unboundProperty nm)
  | .binOp op l r rt => do
      let lv ← evalSExprStep callHelper props usesCodePart codePart s l
      let rv ← evalSExprStep callHelper props usesCodePart codePart s r
      evalBinOp op lv rv rt
  | .unaryOp op o rt => do
      let ov ← evalSExprStep callHelper props usesCodePart codePart s o
      evalUnaryOpStateful op ov rt
  | .call func args => do
      let vs ← evalSExprsStep callHelper props usesCodePart codePart s args
      match ← callBuiltinStateful? codePart func vs s.txCtx (props.any (fun p => !p.readonly)) with
      | some v => .ok v
      | none => .error (.unsupported s!"call {func}")
  | .methodCall method args => do
      let vs ← evalSExprsStep callHelper props usesCodePart codePart s args
      let (v?, _) ← callHelper s method vs
      match v? with
      | some v => .ok v
      | none => .error (.unsupported s!"method_call: void callee {method}")
  | .ternary c t e => do
      let cv ← evalSExprStep callHelper props usesCodePart codePart s c
      match cv with
      | .vBool true => evalSExprStep callHelper props usesCodePart codePart s t
      | .vBool false => evalSExprStep callHelper props usesCodePart codePart s e
      | _ => .error (.typeError "if condition must be bool")
  | .arrayLit elems => do
      let vs ← evalSExprsStep callHelper props usesCodePart codePart s elems
      .ok (astArrayVal vs)
  | .checkPreimage pre _ => do
      let pv ← evalSExprStep callHelper props usesCodePart codePart s pre
      match pv.asBytes? with
      | some bytes =>
          if !(Crypto.checkPreimageTx s.txCtx bytes) then
            .ok (.vBool false)
          else if usesCodePart then do
            authCodePartChecked props bytes codePart
            .ok (.vBool (Stack.Eval.castToBoolBytes bytes))
          else
            .ok (.vBool (Stack.Eval.castToBoolBytes bytes))
      | none => .error (.typeError "checkPreimage expects bytes")
  | .getStateScript => do
      let stateBytes ← serializeStatePropsChecked props s.toPropsOnlyAnf
      .ok (.vBytes stateBytes)
  | .currentBlockHeight useProp => do
      let preV ←
        if useProp then
          match s.lookupProp "txPreimage" with
          | some v => .ok v
          | none => .error (.unboundProperty "txPreimage")
        else
          match s.lookupLocal "txPreimage" with
          | some v => .ok v
          | none =>
              match s.lookupParam "txPreimage" with
              | some v => .ok v
              | none => .error (.unboundName "txPreimage")
      let lt ←
        match ← callBuiltinStateful? codePart "extractLocktime" [preV] with
        | some v => .ok v
        | none => .error (.unsupported "call extractLocktime")
      let okV ← evalBinOp "<" lt (.vBigint 500000000) none
      match okV with
      | .vBool true => .ok lt
      | .vBool false => .error .assertFailed
      | _ => .error (.typeError "assert expects boolean")

def evalSExprsStep
    (callHelper : SASTState → String → List Value → EvalResult (Option Value × SASTState))
    (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (s : SASTState) : List SExpr → EvalResult (List Value)
  | [] => .ok []
  | e :: es => do
      let v ← evalSExprStep callHelper props usesCodePart codePart s e
      let vs ← evalSExprsStep callHelper props usesCodePart codePart s es
      .ok (v :: vs)
end

-- Stepwise stateful statement & loop evaluator parameterized by any helper-call oracle.
mutual
def evalSStmtStep
    (callHelper : SASTState → String → List Value → EvalResult (Option Value × SASTState))
    (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (s : SASTState) : SStmt → EvalResult (Option Value × SASTState)
  | .varDecl nm init => do
      let v ← evalSExprStep callHelper props usesCodePart codePart s init
      .ok (none, s.setLocal nm v)
  | .assign nm val => do
      let v ← evalSExprStep callHelper props usesCodePart codePart s val
      .ok (none, s.setLocal nm v)
  | .updateProp nm val => do
      let v ← evalSExprStep callHelper props usesCodePart codePart s val
      .ok (none, s.setProp nm v)
  | .assert cond => do
      let v ← evalSExprStep callHelper props usesCodePart codePart s cond
      match v with
      | .vBool true => .ok (none, s)
      | .vBool false => .error .assertFailed
      | _ => .error (.typeError "assert expects boolean")
  | .ifStmt cond thn els => do
      let cv ← evalSExprStep callHelper props usesCodePart codePart s cond
      match cv with
      | .vBool true =>
          let (_, s2) ← evalSStmtsStep callHelper props usesCodePart codePart s thn
          .ok (none, SASTState.restoreScope s2 s)
      | .vBool false =>
          let (_, s2) ← evalSStmtsStep callHelper props usesCodePart codePart s els
          .ok (none, SASTState.restoreScope s2 s)
      | _ => .error (.typeError "if condition must be bool")
  | .ifOutput cond thn els bn => do
      let cv ← evalSExprStep callHelper props usesCodePart codePart s cond
      match cv with
      | .vBool true =>
          let (v?, s2) ← evalSStmtsStep callHelper props usesCodePart codePart s thn
          let outV := if hasAnyOutputSStmts thn then v?.getD (.vBytes ByteArray.empty) else .vBytes ByteArray.empty
          .ok (some outV, (SASTState.restoreScope s2 s).setLocal bn outV)
      | .vBool false =>
          let (v?, s2) ← evalSStmtsStep callHelper props usesCodePart codePart s els
          let outV := if hasAnyOutputSStmts els then v?.getD (.vBytes ByteArray.empty) else .vBytes ByteArray.empty
          .ok (some outV, (SASTState.restoreScope s2 s).setLocal bn outV)
      | _ => .error (.typeError "if condition must be bool")
  | .forLoop iv start count step body => do
      let s1 ← runSForLoopStep callHelper props usesCodePart codePart iv body count s start step
      .ok (none, s1)
  | .deserializeState pre => do
      let pv ← evalSExprStep callHelper props usesCodePart codePart s pre
      match pv.asBytes? with
      | some bytes =>
          let decoded ← deserializeStateChecked props usesCodePart codePart bytes
          let s2 := decoded.foldl (fun st (nm, val) => st.setProp nm val) s
          .ok (none, s2)
      | none => .error (.typeError "deserializeState expects bytes")
  | .addOutput sats svs bindName => do
      let satV ← evalSExprStep callHelper props usesCodePart codePart s sats
      let svVals ← evalSExprsStep callHelper props usesCodePart codePart s svs
      match valueAsNum? satV with
      | none => .error (.typeError "addOutput satoshis expects int")
      | some satI =>
          let stateProps := props.filter (fun p => !p.readonly)
          let stateBytes ← serializeAddOutputValsChecked svVals stateProps ByteArray.empty
          let outBytes ← computeStateOutputChecked codePart stateBytes satI (props.any (fun p => !p.readonly))
          let s1 : SASTState := { s with outputs := s.outputs ++ [.state satI svVals] }
          let s2 := match bindName with | some bn => s1.setLocal bn (.vBytes outBytes) | none => s1
          .ok (some (.vBytes outBytes), s2)
  | .addRawOutput sats sb bindName => do
      let satV ← evalSExprStep callHelper props usesCodePart codePart s sats
      let sbV ← evalSExprStep callHelper props usesCodePart codePart s sb
      match valueAsNum? satV, sbV.asBytes? with
      | some satI, some sbB =>
          let outBytes ← buildRawOutputChecked satI sbB
          let s1 : SASTState := { s with outputs := s.outputs ++ [.rawScript satI sbB] }
          let s2 := match bindName with | some bn => s1.setLocal bn (.vBytes outBytes) | none => s1
          .ok (some (.vBytes outBytes), s2)
      | _, _ => .error (.typeError "addRawOutput expects int and bytes")
  | .addDataOutput sats sb bindName => do
      let satV ← evalSExprStep callHelper props usesCodePart codePart s sats
      let sbV ← evalSExprStep callHelper props usesCodePart codePart s sb
      match valueAsNum? satV, sbV.asBytes? with
      | some satI, some sbB =>
          let outBytes ← buildRawOutputChecked satI sbB
          let s1 : SASTState := { s with outputs := s.outputs ++ [.dataOnly satI sbB] }
          let s2 := match bindName with | some bn => s1.setLocal bn (.vBytes outBytes) | none => s1
          .ok (some (.vBytes outBytes), s2)
      | _, _ => .error (.typeError "addDataOutput expects int and bytes")
  | .callMethod nm args => do
      let vs ← evalSExprsStep callHelper props usesCodePart codePart s args
      let (v?, s') ← callHelper s nm vs
      .ok (v?, s')
  | .exprStmt e => do
      let v ← evalSExprStep callHelper props usesCodePart codePart s e
      .ok (some v, s)
  | .returnStmt e => do
      let v ← evalSExprStep callHelper props usesCodePart codePart s e
      .ok (some v, s)
termination_by st => (sizeOf st, 0)
decreasing_by
  all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))

def evalSStmtsStep
    (callHelper : SASTState → String → List Value → EvalResult (Option Value × SASTState))
    (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (s : SASTState) : List SStmt → EvalResult (Option Value × SASTState)
  | [] => .ok (none, s)
  | [st] => evalSStmtStep callHelper props usesCodePart codePart s st
  | st :: st2 :: rest => do
      let (_, s1) ← evalSStmtStep callHelper props usesCodePart codePart s st
      evalSStmtsStep callHelper props usesCodePart codePart s1 (st2 :: rest)
termination_by ss => (sizeOf ss, 0)
decreasing_by
  all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))

def runSForLoopStep
    (callHelper : SASTState → String → List Value → EvalResult (Option Value × SASTState))
    (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (iv : String) (body : List SStmt) :
    Nat → SASTState → Int → Int → EvalResult SASTState
  | 0, s, _, _ => .ok s
  | k + 1, s, cur, step => do
      let withIter : SASTState := { s with params := (iv, .vBigint cur) :: s.params }
      let (_, sNext) ← evalSStmtsStep callHelper props usesCodePart codePart withIter body
      let sRestored := SASTState.restoreScope sNext withIter
      let stripped : SASTState := { sRestored with params := sRestored.params.filter (·.fst != iv) }
      runSForLoopStep callHelper props usesCodePart codePart iv body k stripped (cur + step) step
termination_by k _ _ _ => (sizeOf body, k + 1)
decreasing_by
  all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))
end

def evalMethodCallSASTBody
    (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List SMethodAST)
    (innerHelper : SASTState → String → List Value → EvalResult (Option Value × SASTState))
    (s : SASTState) (method : String) (argVals : List Value) :
    EvalResult (Option Value × SASTState) := do
  match lookupSMethod methods method with
  | none => .error (.unsupported s!"method_call: unresolved method {method}")
  | some m =>
      let paramNames := m.params.map (·.name)
      if argVals.length != paramNames.length then
        .error (.unsupported s!"method_call: arity mismatch")
      else
        let boundParams := paramNames.zip argVals
        let addedPreProp : Bool := !(props.any (·.name == "txPreimage")) && (s.lookupParam "txPreimage").isSome
        let calleeProps : List (String × Value) :=
          if !(props.any (·.name == "txPreimage")) then
            match s.lookupParam "txPreimage" with
            | some preV => ("txPreimage", preV) :: s.props
            | none => s.props
          else s.props
        let calleeState : SASTState :=
          { params := boundParams, props := calleeProps, locals := [], outputs := s.outputs, txCtx := s.txCtx }
        let (v?, calleeOut) ← evalSStmtsStep innerHelper props usesCodePart codePart calleeState m.body
        let outProps : List (String × Value) :=
          if addedPreProp then calleeOut.props.filter (·.fst != "txPreimage") else calleeOut.props
        let sRet : SASTState := { s with props := outProps, outputs := calleeOut.outputs }
        .ok (v?, sRet)

/-- Fuel-bounded stateful private helper call evaluator (`fuel = 0` allows non-calling helpers;
`fuel + 1` allows helpers that call helpers at depth `fuel`). -/
def evalMethodCallSASTFuel
    (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List SMethodAST) :
    Nat → SASTState → String → List Value → EvalResult (Option Value × SASTState)
  | 0, s, method, argVals =>
      evalMethodCallSASTBody props usesCodePart codePart methods failHelperCall s method argVals
  | fuel + 1, s, method, argVals =>
      evalMethodCallSASTBody props usesCodePart codePart methods
        (evalMethodCallSASTFuel props usesCodePart codePart methods fuel) s method argVals

def evalHelperForFuel
    (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List SMethodAST) :
    Nat → SASTState → String → List Value → EvalResult (Option Value × SASTState)
  | 0 => failHelperCall
  | fuel + 1 => evalMethodCallSASTFuel props usesCodePart codePart methods fuel

def evalSExprFuel (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List SMethodAST) (fuel : Nat) (s : SASTState) (e : SExpr) : EvalResult Value :=
  evalSExprStep (evalHelperForFuel props usesCodePart codePart methods fuel) props usesCodePart codePart s e

def evalSStmtsFuel (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List SMethodAST) (fuel : Nat) (s : SASTState) (ss : List SStmt) :
    EvalResult (Option Value × SASTState) :=
  evalSStmtsStep (evalHelperForFuel props usesCodePart codePart methods fuel) props usesCodePart codePart s ss

/-- Top-level fuel-bounded stateful AST method evaluation (default fuel = `Lower.defaultInlineBudget = 8`). -/
def evalStatefulMethodASTFuel (fuel : Nat) (c : SContractAST) (usesCodePart : Bool)
    (codePart : ByteArray) (m : SMethodAST)
    (params props : List (String × Value)) (outputs : List Output := [])
    (initTxCtx : ByteArray := ByteArray.empty) :
    EvalResult (Option Value × SASTState) :=
  evalSStmtsFuel c.properties usesCodePart codePart c.methods fuel
    { params, props, locals := [], outputs, txCtx := initTxCtx } (expandStatefulBodyWith c.methods m)

/-! ## 2. Fuel-Bounded Arbitrary-Depth Stateful Pass-3 Typechecker -/

/-- Property context passed to a private helper callee at arbitrary call depth:
if `txPreimage` is not already a declared property or already present in `Γprop`,
and the caller has `txPreimage : .bytes` in `Γp`, forward `("txPreimage", .bytes)`. -/
def helperPropTyCtxM (props : List ANFProperty) (Γp Γprop : TyCtx) : TyCtx :=
  if !(props.any (·.name == "txPreimage")) &&
     (lookupTy Γp "txPreimage" == some .bytes) &&
     (lookupTy Γprop "txPreimage" == none) then
    ("txPreimage", .bytes) :: Γprop
  else
    Γprop

/-- Return type summary of a helper-call oracle:
- `none` = typecheck failed,
- `some none` = valid void state-mutating helper (usable in `.callMethod`),
- `some (some τ)` = valid value-returning helper of type `τ` (usable in `.methodCall` & `.callMethod`). -/
abbrev HelperCallOracle := TyCtx → TyCtx → String → List BaseType → Option (Option BaseType)

def typecheckSExprStep (tcCall : HelperCallOracle) (Γp Γprop Γl : TyCtx) : SExpr → Option BaseType
  | .intLit _   => some .bigint
  | .boolLit _  => some .bool
  | .bytesLit _ => some .bytes
  | .var nm =>
      match lookupTy Γl nm with
      | some τ => some τ
      | none   => lookupTy Γp nm
  | .prop nm => lookupTy Γprop nm
  | .binOp op l r rt =>
      match typecheckSExprStep tcCall Γp Γprop Γl l, typecheckSExprStep tcCall Γp Γprop Γl r with
      | some tl, some tr => typecheckBinOp op tl tr rt
      | _, _ => none
  | .unaryOp op o _ =>
      match typecheckSExprStep tcCall Γp Γprop Γl o with
      | some to => typecheckUnaryOp op to
      | none => none
  | .call fn args =>
      match args.mapM (typecheckSExprStep tcCall Γp Γprop Γl) with
      | some argTys => typecheckStatefulBuiltinCall fn argTys
      | none => none
  | .methodCall nm args =>
      match args.mapM (typecheckSExprStep tcCall Γp Γprop Γl) with
      | some argTys =>
          match tcCall Γp Γprop nm argTys with
          | some (some τ) => some τ
          | _ => none
      | none => none
  | .ternary c t e =>
      match typecheckSExprStep tcCall Γp Γprop Γl c,
            typecheckSExprStep tcCall Γp Γprop Γl t,
            typecheckSExprStep tcCall Γp Γprop Γl e with
      | some .bool, some tt, some te => if tt == te then some tt else none
      | _, _, _ => none
  | .arrayLit _ => none
  | .checkPreimage pre _ =>
      match typecheckSExprStep tcCall Γp Γprop Γl pre with
      | some .bytes => some .bool
      | _ => none
  | .getStateScript => some .bytes
  | .currentBlockHeight useProp =>
      if useProp then
        match lookupTy Γprop "txPreimage" with
        | some .bytes => some .bigint
        | _ => none
      else
        match lookupTy Γl "txPreimage" <|> lookupTy Γp "txPreimage" with
        | some .bytes => some .bigint
        | _ => none

mutual
def typecheckSStmtStep (tcCall : HelperCallOracle) (Γp Γprop Γl : TyCtx) : SStmt → Option TyCtx
  | .varDecl nm init =>
      if (lookupTy Γl nm).isNone then
        match typecheckSExprStep tcCall Γp Γprop Γl init with
        | some τ => some ((nm, τ) :: Γl)
        | none => none
      else none
  | .assign nm val =>
      match lookupTy Γl nm, typecheckSExprStep tcCall Γp Γprop Γl val with
      | some τ, some τv => if τ == τv then some Γl else none
      | _, _ => none
  | .updateProp nm val =>
      match lookupTy Γprop nm, typecheckSExprStep tcCall Γp Γprop Γl val with
      | some τ, some τv => if τ == τv then some Γl else none
      | _, _ => none
  | .assert cond =>
      match typecheckSExprStep tcCall Γp Γprop Γl cond with
      | some .bool => some Γl
      | _ => none
  | .ifStmt cond thn els =>
      match typecheckSExprStep tcCall Γp Γprop Γl cond with
      | some .bool =>
          match typecheckSStmtsStep tcCall Γp Γprop Γl thn,
                typecheckSStmtsStep tcCall Γp Γprop Γl els with
          | some _, some _ => some Γl
          | _, _ => none
      | _ => none
  | .ifOutput cond thn els bn =>
      if (lookupTy Γl bn).isNone && isValidIfOutputArm thn && isValidIfOutputArm els then
        match typecheckSExprStep tcCall Γp Γprop Γl cond with
        | some .bool =>
            match typecheckSStmtsStep tcCall Γp Γprop Γl thn,
                  typecheckSStmtsStep tcCall Γp Γprop Γl els with
            | some _, some _ => some ((bn, .bytes) :: Γl)
            | _, _ => none
        | _ => none
      else none
  | .forLoop iv _ _ _ body =>
      if (lookupTy Γp iv).isNone && (lookupTy Γl iv).isNone && iv != "txPreimage" then
        match typecheckSStmtsStep tcCall ((iv, .bigint) :: Γp) Γprop Γl body with
        | some _ => some Γl
        | none => none
      else none
  | .deserializeState pre =>
      match typecheckSExprStep tcCall Γp Γprop Γl pre with
      | some .bytes => some Γl
      | _ => none
  | .addOutput sats svs bindName =>
      match typecheckSExprStep tcCall Γp Γprop Γl sats,
            svs.mapM (typecheckSExprStep tcCall Γp Γprop Γl) with
      | some .bigint, some _ =>
          match bindName with
          | none => some Γl
          | some bn => if (lookupTy Γl bn).isNone then some ((bn, .bytes) :: Γl) else none
      | _, _ => none
  | .addRawOutput sats sb bindName =>
      match typecheckSExprStep tcCall Γp Γprop Γl sats,
            typecheckSExprStep tcCall Γp Γprop Γl sb with
      | some .bigint, some .bytes =>
          match bindName with
          | none => some Γl
          | some bn => if (lookupTy Γl bn).isNone then some ((bn, .bytes) :: Γl) else none
      | _, _ => none
  | .addDataOutput sats sb bindName =>
      match typecheckSExprStep tcCall Γp Γprop Γl sats,
            typecheckSExprStep tcCall Γp Γprop Γl sb with
      | some .bigint, some .bytes =>
          match bindName with
          | none => some Γl
          | some bn => if (lookupTy Γl bn).isNone then some ((bn, .bytes) :: Γl) else none
      | _, _ => none
  | .callMethod nm args =>
      match args.mapM (typecheckSExprStep tcCall Γp Γprop Γl) with
      | some argTys =>
          match tcCall Γp Γprop nm argTys with
          | some _ => some Γl
          | none => none
      | none => none
  | .exprStmt e =>
      match typecheckSExprStep tcCall Γp Γprop Γl e with
      | some _ => some Γl
      | none => none
  | .returnStmt e =>
      match typecheckSExprStep tcCall Γp Γprop Γl e with
      | some _ => some Γl
      | none => none

def typecheckSStmtsStep (tcCall : HelperCallOracle) (Γp Γprop Γl : TyCtx) : List SStmt → Option TyCtx
  | [] => some Γl
  | st :: rest =>
      match typecheckSStmtStep tcCall Γp Γprop Γl st with
      | some Γl' => typecheckSStmtsStep tcCall Γp Γprop Γl' rest
      | none => none
end

def typecheckSStmtsReturnStep (tcCall : HelperCallOracle) (Γp Γprop Γl : TyCtx) :
    List SStmt → Option BaseType
  | [] => none
  | [.exprStmt e] => typecheckSExprStep tcCall Γp Γprop Γl e
  | [.returnStmt e] => typecheckSExprStep tcCall Γp Γprop Γl e
  | [.callMethod nm args] =>
      match args.mapM (typecheckSExprStep tcCall Γp Γprop Γl) with
      | some argTys =>
          match tcCall Γp Γprop nm argTys with
          | some (some τ) => some τ
          | _ => none
      | none => none
  | [.addOutput sats svs bindName] =>
      match typecheckSStmtStep tcCall Γp Γprop Γl (.addOutput sats svs bindName) with
      | some _ => some .bytes
      | none => none
  | [.addRawOutput sats sb bindName] =>
      match typecheckSStmtStep tcCall Γp Γprop Γl (.addRawOutput sats sb bindName) with
      | some _ => some .bytes
      | none => none
  | [.addDataOutput sats sb bindName] =>
      match typecheckSStmtStep tcCall Γp Γprop Γl (.addDataOutput sats sb bindName) with
      | some _ => some .bytes
      | none => none
  | [.ifOutput c thn els bn] =>
      match typecheckSStmtStep tcCall Γp Γprop Γl (.ifOutput c thn els bn) with
      | some _ => some .bytes
      | none => none
  | [_] => none
  | st :: st2 :: rest =>
      match typecheckSStmtStep tcCall Γp Γprop Γl st with
      | some Γl' => typecheckSStmtsReturnStep tcCall Γp Γprop Γl' (st2 :: rest)
      | none => none

def tcHelperCallBody (props : List ANFProperty) (methods : List SMethodAST)
    (innerOracle : HelperCallOracle) : HelperCallOracle
  | Γp, Γprop, nm, argTys =>
      match lookupSMethod methods nm with
      | some callee =>
          if checkArgTypesMatch argTys callee.params &&
             callee.params.all (·.name != "txPreimage") then
            let cΓp := paramsToTyCtx callee.params
            let cΓprop := helperPropTyCtxM props Γp Γprop
            match typecheckSStmtsReturnStep innerOracle cΓp cΓprop [] callee.body with
            | some τ => some (some τ)
            | none =>
                match typecheckSStmtsStep innerOracle cΓp cΓprop [] callee.body with
                | some _ => some none
                | none => none
          else none
      | none => none

/-- Fuel-bounded stateful private helper call oracle in exact lockstep with
`evalMethodCallSASTFuel` (`fuel = 0` checks helper bodies with no nested calls;
`fuel + 1` checks helper bodies allowed to call helpers at depth `fuel`). -/
def tcHelperCallFuel (props : List ANFProperty) (methods : List SMethodAST) :
    Nat → HelperCallOracle
  | 0 => tcHelperCallBody props methods (fun _ _ _ _ => none)
  | k + 1 => tcHelperCallBody props methods (tcHelperCallFuel props methods k)

def oracleForFuel (props : List ANFProperty) (methods : List SMethodAST) : Nat → HelperCallOracle
  | 0 => fun _ _ _ _ => none
  | k + 1 => tcHelperCallFuel props methods k

def typecheckSExprM (props : List ANFProperty) (methods : List SMethodAST)
    (fuel : Nat) (Γp Γprop Γl : TyCtx) (e : SExpr) : Option BaseType :=
  typecheckSExprStep (oracleForFuel props methods fuel) Γp Γprop Γl e

def typecheckSStmtsM (props : List ANFProperty) (methods : List SMethodAST)
    (fuel : Nat) (Γp Γprop Γl : TyCtx) (ss : List SStmt) : Option TyCtx :=
  typecheckSStmtsStep (oracleForFuel props methods fuel) Γp Γprop Γl ss

/-- Fuel-bounded strict Pass-3 typechecker for a single stateful method (default fuel = 8). -/
def typecheckSMethodStrictM (c : SContractAST) (m : SMethodAST)
    (fuel : Nat := Stack.Lower.defaultInlineBudget) : Option TyCtx :=
  let Γp := paramsToTyCtx (effectiveStatefulParams m)
  let Γprop := statefulPropsToTyCtx c.properties
  if propsTyConsistent c.properties Γprop then
    typecheckSStmtsM c.properties c.methods fuel Γp Γprop [] (expandStatefulBodyWith c.methods m)
  else none

/-- Fuel-bounded strict Pass-3 typechecker for an entire stateful contract (default fuel = 8). -/
def typecheckSContractStrictM (c : SContractAST)
    (fuel : Nat := Stack.Lower.defaultInlineBudget) : Bool :=
  let pubs := c.methods.filter (·.isPublic)
  !pubs.isEmpty && pubs.all (fun m => (typecheckSMethodStrictM c m fuel).isSome)

/-! ## 3. Environment & Scope Preservation Lemmas -/

private theorem find?_pair_of_map_some {xs : List (String × Value)} {x : String} {v : Value}
    (h : (xs.find? (·.fst == x)).map Prod.snd = some v) :
    xs.find? (·.fst == x) = some (x, v) := by
  cases h1 : xs.find? (·.fst == x) with
  | none => simp [h1] at h
  | some p =>
      have h' := List.find?_some h1
      have hpx : p.fst = x := beq_iff_eq.mp h'
      rw [h1] at h; simp only [Option.map_some, Option.some.injEq] at h
      rcases p with ⟨pf, ps⟩; simp only at hpx h; subst hpx; subst h; rfl

private theorem find?_filter_of_pred_m {α : Type} (p q : α → Bool) :
    ∀ (xs : List α) (a : α),
      xs.find? q = some a → p a = true →
      (xs.filter p).find? q = some a
  | [], _, h, _ => by simp at h
  | x :: xs, a, h, hpa => by
      rw [List.find?_cons] at h
      cases hqx : q x
      · rw [hqx] at h
        rw [List.filter_cons]
        cases p x
        · simp only [Bool.false_eq_true, ↓reduceIte]
          exact find?_filter_of_pred_m p q xs a h hpa
        · simp only [↓reduceIte, List.find?_cons, hqx]
          exact find?_filter_of_pred_m p q xs a h hpa
      · rw [hqx] at h
        injection h with hxa; subst hxa
        rw [List.filter_cons, hpa]
        simp only [↓reduceIte, List.find?_cons, hqx]

private theorem find?_filter_none_of_none_m {α : Type} (p q : α → Bool) :
    ∀ (xs : List α), xs.find? q = none → (xs.filter p).find? q = none
  | [], _ => rfl
  | x :: xs, h => by
      rw [List.find?_cons] at h
      cases hqx : q x
      · rw [hqx] at h
        rw [List.filter_cons]
        cases p x
        · simp only [Bool.false_eq_true, ↓reduceIte]; exact find?_filter_none_of_none_m p q xs h
        · simp only [↓reduceIte, List.find?_cons, hqx]; exact find?_filter_none_of_none_m p q xs h
      · rw [hqx] at h; cases h

private theorem envTyped_cons_existing_m {Γ : TyCtx} {env : List (String × Value)}
    {nm : String} {τ : BaseType} {v : Value}
    (hOk : EnvTyped Γ env) (hLk : lookupTy Γ nm = some τ) (hv : ValueHasType v τ) :
    EnvTyped Γ ((nm, v) :: env) := by
  intro x τx hx
  by_cases hEq : nm = x
  · subst hEq; rw [hLk] at hx; injection hx with hτ; subst hτ
    exact ⟨v, by simp, hv⟩
  · obtain ⟨v', hv', hvt⟩ := hOk x τx hx
    exact ⟨v', by rw [List.find?_cons]; simp [beq_false_of_ne hEq, hv'], hvt⟩

private theorem envTyped_cons_new_m {Γ : TyCtx} {env : List (String × Value)}
    {nm : String} {τ : BaseType} {v : Value}
    (hOk : EnvTyped Γ env) (hv : ValueHasType v τ) :
    EnvTyped ((nm, τ) :: Γ) ((nm, v) :: env) := by
  intro x τx hx
  simp only [lookupTy, List.find?_cons] at hx
  by_cases hEq : nm = x
  · subst hEq; simp only [beq_self_eq_true, Option.map_some, Option.some.injEq] at hx; subst hx
    exact ⟨v, by simp, hv⟩
  · have hBeq : (nm == x) = false := beq_false_of_ne hEq
    simp only [hBeq] at hx
    obtain ⟨v', hv', hvt⟩ := hOk x τx hx
    exact ⟨v', by rw [List.find?_cons]; simp [hBeq, hv'], hvt⟩

private theorem envTyped_setProp_existing_m {Γ : TyCtx} {env : List (String × Value)}
    {nm : String} {τ : BaseType} {v : Value}
    (hOk : EnvTyped Γ env) (hLk : lookupTy Γ nm = some τ) (hv : ValueHasType v τ) :
    EnvTyped Γ ((nm, v) :: env.filter (·.fst != nm)) := by
  intro x τx hx
  by_cases hEq : nm = x
  · subst hEq; rw [hLk] at hx; injection hx with hτ; subst hτ
    exact ⟨v, by simp, hv⟩
  · have hBeq : (nm == x) = false := beq_false_of_ne hEq
    obtain ⟨v', hv', hvt⟩ := hOk x τx hx
    have hF := find?_filter_of_pred_m (·.fst != nm) (·.fst == x) env (x, v')
      (find?_pair_of_map_some hv') (bne_iff_ne.mpr (Ne.symm hEq))
    exact ⟨v', by rw [List.find?_cons]; simp [hBeq, hF], hvt⟩

private theorem sTypedState_setLocal_existing_m {Γp Γprop Γl : TyCtx} {s : SASTState}
    {nm : String} {τ : BaseType} {v : Value}
    (hSt : STypedState Γp Γprop Γl s) (hLk : lookupTy Γl nm = some τ) (hv : ValueHasType v τ) :
    STypedState Γp Γprop Γl (s.setLocal nm v) :=
  ⟨hSt.paramsOk, hSt.propsOk, envTyped_cons_existing_m hSt.localsOk hLk hv,
   fun x hx => by
     have hNe : nm ≠ x := by intro hEq; subst hEq; rw [hLk] at hx; cases hx
     unfold SASTState.setLocal SASTState.lookupLocal
     rw [List.find?_cons, beq_false_of_ne hNe]
     exact hSt.localsClosed x hx⟩

private theorem sTypedState_setLocal_new_m {Γp Γprop Γl : TyCtx} {s : SASTState}
    {nm : String} {τ : BaseType} {v : Value}
    (hSt : STypedState Γp Γprop Γl s) (hv : ValueHasType v τ) :
    STypedState Γp Γprop ((nm, τ) :: Γl) (s.setLocal nm v) :=
  ⟨hSt.paramsOk, hSt.propsOk, envTyped_cons_new_m hSt.localsOk hv,
   fun x hx => by
     simp only [lookupTy, List.find?_cons] at hx
     by_cases hEq : nm = x
     · subst hEq; simp at hx
     · have hBeq : (nm == x) = false := beq_false_of_ne hEq
       simp only [hBeq] at hx
       unfold SASTState.setLocal SASTState.lookupLocal
       rw [List.find?_cons, hBeq]
       exact hSt.localsClosed x hx⟩

private theorem sTypedState_setProp_existing_m {Γp Γprop Γl : TyCtx} {s : SASTState}
    {nm : String} {τ : BaseType} {v : Value}
    (hSt : STypedState Γp Γprop Γl s) (hLk : lookupTy Γprop nm = some τ) (hv : ValueHasType v τ) :
    STypedState Γp Γprop Γl (s.setProp nm v) :=
  ⟨hSt.paramsOk, envTyped_setProp_existing_m hSt.propsOk hLk hv, hSt.localsOk, hSt.localsClosed⟩

private theorem envTyped_restoreScope_m {Γl : TyCtx} {s2 s : SASTState}
    (hL1 : EnvTyped Γl s.locals) (hL2 : EnvTyped Γl s2.locals) :
    EnvTyped Γl (SASTState.restoreScope s2 s).locals := by
  intro x τ hx
  obtain ⟨v1, hv1, _⟩ := hL1 x τ hx
  obtain ⟨v2, hv2, hv2t⟩ := hL2 x τ hx
  have hBefSome : (s.lookupLocal x).isSome = true := by
    unfold SASTState.lookupLocal; simp [hv1]
  have hF := find?_filter_of_pred_m (fun kv : String × Value => (s.lookupLocal kv.1).isSome)
    (·.fst == x) s2.locals (x, v2) (find?_pair_of_map_some hv2) hBefSome
  exact ⟨v2, by unfold SASTState.restoreScope; simp [hF], hv2t⟩

private theorem localsClosed_restoreScope_m {Γl : TyCtx} {s2 s : SASTState}
    (hCl : ∀ x, lookupTy Γl x = none → s.lookupLocal x = none) :
    ∀ x, lookupTy Γl x = none → (SASTState.restoreScope s2 s).lookupLocal x = none := by
  intro x hx
  have hNone : s.lookupLocal x = none := hCl x hx
  change ((s2.locals.filter (fun kv => (s.lookupLocal kv.1).isSome)).find? (·.fst == x)).map Prod.snd = none
  cases hF : (s2.locals.filter (fun kv => (s.lookupLocal kv.1).isSome)).find? (·.fst == x) with
  | none => rfl
  | some p =>
      have hMem := List.mem_filter.mp (List.mem_of_find?_eq_some hF)
      have h' := List.find?_some hF
      have hEq : p.1 = x := beq_iff_eq.mp h'
      have hIsSome := hMem.2
      rw [hEq, hNone] at hIsSome; cases hIsSome

private theorem typecheckSStmtStep_preservesOuter
    (tcCall : HelperCallOracle) (Γp Γprop Γl : TyCtx) (st : SStmt) (Γl' : TyCtx)
    (hTy : typecheckSStmtStep tcCall Γp Γprop Γl st = some Γl') :
    ∀ x τ, lookupTy Γl x = some τ → lookupTy Γl' x = some τ := by
  cases st with
  | varDecl nm init =>
      simp only [typecheckSStmtStep] at hTy
      split at hTy
      · rename_i hNone
        cases hE : typecheckSExprStep tcCall Γp Γprop Γl init with
        | none => simp [hE] at hTy
        | some τ0 =>
            simp only [hE, Option.some.injEq] at hTy; subst hTy
            intro x τ hx
            simp only [lookupTy, List.find?_cons]
            by_cases hEq : nm = x
            · subst hEq; rw [Option.isNone_iff_eq_none.mp hNone] at hx; cases hx
            · simp only [beq_false_of_ne hEq]; exact hx
      · cases hTy
  | ifOutput cond thn els bn =>
      simp only [typecheckSStmtStep] at hTy
      split at hTy
      · rename_i hG
        simp only [Bool.and_eq_true, Option.isNone_iff_eq_none] at hG
        cases hC : typecheckSExprStep tcCall Γp Γprop Γl cond with
        | none => simp [hC] at hTy
        | some τc =>
            cases τc <;> simp [hC] at hTy
            cases hT : typecheckSStmtsStep tcCall Γp Γprop Γl thn with
            | none => simp [hT] at hTy
            | some _ =>
                cases hEl : typecheckSStmtsStep tcCall Γp Γprop Γl els with
                | none => simp [hT, hEl] at hTy
                | some _ =>
                    simp only [hT, hEl, Option.some.injEq] at hTy; subst hTy
                    intro x τ hx
                    simp only [lookupTy, List.find?_cons]
                    by_cases hEq : bn = x
                    · subst hEq; rw [hG.1.1] at hx; cases hx
                    · simp only [beq_false_of_ne hEq]; exact hx
      · cases hTy
  | addOutput sats svs bindName =>
      simp only [typecheckSStmtStep] at hTy
      cases hS : typecheckSExprStep tcCall Γp Γprop Γl sats with
      | none => simp [hS] at hTy
      | some τs =>
          cases τs <;> simp [hS] at hTy
          cases hV : svs.mapM (typecheckSExprStep tcCall Γp Γprop Γl) with
          | none => simp [hV] at hTy
          | some _ =>
              simp only [hV] at hTy
              cases bindName with
              | none => simp only [Option.some.injEq] at hTy; subst hTy; exact fun _ _ h => h
              | some bn =>
                  dsimp only at hTy
                  split at hTy
                  · rename_i hNone
                    injection hTy with hEq; subst hEq
                    intro x τ hx
                    simp only [lookupTy, List.find?_cons]
                    by_cases hEq : bn = x
                    · subst hEq; rw [hNone] at hx; cases hx
                    · simp only [beq_false_of_ne hEq]; exact hx
                  · cases hTy
  | addRawOutput sats sb bindName =>
      simp only [typecheckSStmtStep] at hTy
      cases hS : typecheckSExprStep tcCall Γp Γprop Γl sats with
      | none => simp [hS] at hTy
      | some τs =>
          cases τs <;> simp [hS] at hTy
          cases hB : typecheckSExprStep tcCall Γp Γprop Γl sb with
          | none => simp [hB] at hTy
          | some τb =>
              cases τb <;> simp [hB] at hTy
              cases bindName with
              | none => simp only [Option.some.injEq] at hTy; subst hTy; exact fun _ _ h => h
              | some bn =>
                  dsimp only at hTy
                  split at hTy
                  · rename_i hNone
                    injection hTy with hEq; subst hEq
                    intro x τ hx
                    simp only [lookupTy, List.find?_cons]
                    by_cases hEq : bn = x
                    · subst hEq; rw [hNone] at hx; cases hx
                    · simp only [beq_false_of_ne hEq]; exact hx
                  · cases hTy
  | addDataOutput sats sb bindName =>
      simp only [typecheckSStmtStep] at hTy
      cases hS : typecheckSExprStep tcCall Γp Γprop Γl sats with
      | none => simp [hS] at hTy
      | some τs =>
          cases τs <;> simp [hS] at hTy
          cases hB : typecheckSExprStep tcCall Γp Γprop Γl sb with
          | none => simp [hB] at hTy
          | some τb =>
              cases τb <;> simp [hB] at hTy
              cases bindName with
              | none => simp only [Option.some.injEq] at hTy; subst hTy; exact fun _ _ h => h
              | some bn =>
                  dsimp only at hTy
                  split at hTy
                  · rename_i hNone
                    injection hTy with hEq; subst hEq
                    intro x τ hx
                    simp only [lookupTy, List.find?_cons]
                    by_cases hEq : bn = x
                    · subst hEq; rw [hNone] at hx; cases hx
                    · simp only [beq_false_of_ne hEq]; exact hx
                  · cases hTy
  | assign _ _ | updateProp _ _ | assert _ | ifStmt _ _ _ | forLoop _ _ _ _ _
    | deserializeState _ | callMethod _ _ | exprStmt _ | returnStmt _ =>
      simp only [typecheckSStmtStep] at hTy
      repeat (any_goals split at hTy)
      all_goals first | (injection hTy with hEq; subst hEq; exact fun _ _ h => h) | cases hTy

private theorem typecheckSStmtsStep_preservesOuter
    (tcCall : HelperCallOracle) (Γp Γprop : TyCtx) :
    ∀ (ss : List SStmt) (Γl Γl' : TyCtx),
      typecheckSStmtsStep tcCall Γp Γprop Γl ss = some Γl' →
      ∀ x τ, lookupTy Γl x = some τ → lookupTy Γl' x = some τ
  | [], Γl, Γl', hTy => by simp [typecheckSStmtsStep] at hTy; subst hTy; exact fun _ _ h => h
  | st :: rest, Γl, Γl', hTy => by
      simp only [typecheckSStmtsStep] at hTy
      cases h1 : typecheckSStmtStep tcCall Γp Γprop Γl st with
      | none => rw [h1] at hTy; cases hTy
      | some Γ1 =>
          rw [h1] at hTy
          intro x τ hx
          exact typecheckSStmtsStep_preservesOuter tcCall Γp Γprop rest Γ1 Γl' hTy x τ
            (typecheckSStmtStep_preservesOuter tcCall Γp Γprop Γl st Γ1 h1 x τ hx)

/-! ## 4. Parameterized Soundness Under Any Sound Helper-Call Oracle -/

/-- Invariant propagated across nested helper calls: if `"txPreimage"` is already in `Γprop`,
then the caller is a private helper whose `params` do not shadow `"txPreimage"`. -/
def PreimageDisjoint (Γprop : TyCtx) (s : SASTState) : Prop :=
  (lookupTy Γprop "txPreimage").isSome = true → s.lookupParam "txPreimage" = none

/-- Soundness contract for an abstract helper-call oracle `(tcCall, callHelper)`. -/
structure HelperCallSoundM
    (props : List ANFProperty)
    (tcCall : HelperCallOracle)
    (callHelper : SASTState → String → List Value → EvalResult (Option Value × SASTState)) : Prop where
  sound :
    ∀ {Γp Γprop Γl : TyCtx} {nm : String} {argTys : List BaseType} {tout? : Option BaseType}
      {s s' : SASTState} {vs : List Value} {ret? : Option Value},
      propsTyConsistent props Γprop = true →
      PreimageDisjoint Γprop s →
      STypedState Γp Γprop Γl s →
      tcCall Γp Γprop nm argTys = some tout? →
      AllPairwise ValueHasType vs argTys →
      callHelper s nm vs = .ok (ret?, s') →
      (∀ τ, tout? = some τ → ∃ v, ret? = some v ∧ ValueHasType v τ) ∧
      STypedState Γp Γprop Γl s' ∧
      PreimageDisjoint Γprop s'

private theorem evalSExprsStep_forall2
    {tcCall callHelper props uc cp Γp Γprop Γl s} :
    ∀ (es : List SExpr) (argTys : List BaseType) (vs : List Value),
      (∀ e ∈ es, ∀ τ v,
        typecheckSExprStep tcCall Γp Γprop Γl e = some τ →
        evalSExprStep callHelper props uc cp s e = .ok v →
        ValueHasType v τ) →
      es.mapM (typecheckSExprStep tcCall Γp Γprop Γl) = some argTys →
      evalSExprsStep callHelper props uc cp s es = .ok vs →
      AllPairwise ValueHasType vs argTys
  | [], argTys, vs, _, hTy, hEv => by
      simp only [List.mapM_nil, Pure.pure, Option.some.injEq] at hTy; subst hTy
      simp [evalSExprsStep] at hEv; subst hEv; exact .nil
  | e :: es, argTys, vs, hElem, hTy, hEv => by
      simp only [List.mapM_cons, Bind.bind] at hTy
      cases h1 : typecheckSExprStep tcCall Γp Γprop Γl e with
      | none => rw [h1] at hTy; cases hTy
      | some τ =>
          rw [h1] at hTy
          cases h2 : es.mapM (typecheckSExprStep tcCall Γp Γprop Γl) with
          | none => rw [h2] at hTy; simp at hTy
          | some τs =>
              rw [h2] at hTy; simp only [Option.bind_some, Pure.pure, Option.some.injEq] at hTy; subst hTy
              simp only [evalSExprsStep, Bind.bind, Except.bind] at hEv
              cases he1 : evalSExprStep callHelper props uc cp s e with
              | error _ => rw [he1] at hEv; cases hEv
              | ok v =>
                  rw [he1] at hEv
                  cases he2 : evalSExprsStep callHelper props uc cp s es with
                  | error _ => rw [he2] at hEv; cases hEv
                  | ok vs' =>
                      rw [he2] at hEv; simp only [Except.ok.injEq] at hEv; subst hEv
                      exact .cons (hElem e (.head _) τ v h1 he1)
                        (evalSExprsStep_forall2 es τs vs' (fun e' he' => hElem e' (.tail _ he')) h2 he2)

private theorem typecheckSExprStep_sound
    {props uc cp tcCall callHelper Γp Γprop Γl s}
    (hHelper : HelperCallSoundM props tcCall callHelper)
    (hCons : propsTyConsistent props Γprop = true)
    (hDisj : PreimageDisjoint Γprop s)
    (hSt : STypedState Γp Γprop Γl s) :
    ∀ (e : SExpr) (τ : BaseType) (v : Value),
      typecheckSExprStep tcCall Γp Γprop Γl e = some τ →
      evalSExprStep callHelper props uc cp s e = .ok v →
      ValueHasType v τ
  | .intLit _, τ, v, hTy, hEv => by simp [typecheckSExprStep] at hTy; subst hTy; simp [evalSExprStep] at hEv; subst hEv; trivial
  | .boolLit _, τ, v, hTy, hEv => by simp [typecheckSExprStep] at hTy; subst hTy; simp [evalSExprStep] at hEv; subst hEv; trivial
  | .bytesLit _, τ, v, hTy, hEv => by simp [typecheckSExprStep] at hTy; subst hTy; simp [evalSExprStep] at hEv; subst hEv; trivial
  | .var nm, τ, v, hTy, hEv => by
      simp only [typecheckSExprStep] at hTy; simp only [evalSExprStep] at hEv
      cases hl : lookupTy Γl nm with
      | some τl =>
          rw [hl] at hTy; injection hTy with hEq; subst hEq
          obtain ⟨vl, hvl, hvlt⟩ := hSt.localsOk nm τl hl
          have hloc : s.lookupLocal nm = some vl := hvl
          rw [hloc] at hEv; injection hEv with hv; subst hv; exact hvlt
      | none =>
          rw [hl] at hTy
          rw [hSt.localsClosed nm hl] at hEv
          obtain ⟨vp, hvp, hvpt⟩ := hSt.paramsOk nm τ hTy
          have hpar : s.lookupParam nm = some vp := hvp
          rw [hpar] at hEv; injection hEv with hv; subst hv; exact hvpt
  | .prop nm, τ, v, hTy, hEv => by
      simp only [typecheckSExprStep] at hTy; simp only [evalSExprStep] at hEv
      obtain ⟨vp, hvp, hvpt⟩ := hSt.propsOk nm τ hTy
      have hpr : s.lookupProp nm = some vp := hvp
      rw [hpr] at hEv; injection hEv with hv; subst hv; exact hvpt
  | .binOp op l r rt, τ, v, hTy, hEv => by
      simp only [typecheckSExprStep] at hTy
      cases hl : typecheckSExprStep tcCall Γp Γprop Γl l with
      | none => simp [hl] at hTy
      | some tl =>
          cases hr : typecheckSExprStep tcCall Γp Γprop Γl r with
          | none => simp [hl, hr] at hTy
          | some tr =>
              simp only [hl, hr] at hTy
              simp only [evalSExprStep, Bind.bind, Except.bind] at hEv
              cases hel : evalSExprStep callHelper props uc cp s l with
              | error _ => rw [hel] at hEv; cases hEv
              | ok lv =>
                  rw [hel] at hEv
                  cases her : evalSExprStep callHelper props uc cp s r with
                  | error _ => rw [her] at hEv; cases hEv
                  | ok rv =>
                      rw [her] at hEv
                      exact typecheckBinOp_sound hTy
                        (typecheckSExprStep_sound hHelper hCons hDisj hSt l tl lv hl hel)
                        (typecheckSExprStep_sound hHelper hCons hDisj hSt r tr rv hr her) hEv
  | .unaryOp op o rt, τ, v, hTy, hEv => by
      simp only [typecheckSExprStep] at hTy
      cases ho : typecheckSExprStep tcCall Γp Γprop Γl o with
      | none => simp [ho] at hTy
      | some to =>
          simp only [ho] at hTy
          simp only [evalSExprStep, Bind.bind, Except.bind] at hEv
          cases heo : evalSExprStep callHelper props uc cp s o with
          | error _ => rw [heo] at hEv; cases hEv
          | ok ov =>
              rw [heo] at hEv
              exact typecheckUnaryOp_sound_stateful hTy (typecheckSExprStep_sound hHelper hCons hDisj hSt o to ov ho heo) hEv
  | .call fn args, τ, v, hTy, hEv => by
      simp only [typecheckSExprStep] at hTy
      cases ha : args.mapM (typecheckSExprStep tcCall Γp Γprop Γl) with
      | none => simp [ha] at hTy
      | some argTys =>
          simp only [ha] at hTy
          simp only [evalSExprStep, Bind.bind, Except.bind] at hEv
          cases hea : evalSExprsStep callHelper props uc cp s args with
          | error _ => rw [hea] at hEv; cases hEv
          | ok vs =>
              rw [hea] at hEv; dsimp only at hEv
              cases hcb : callBuiltinStateful? cp fn vs s.txCtx (props.any (fun p => !p.readonly)) with
              | error _ => rw [hcb] at hEv; cases hEv
              | ok opt =>
                  rw [hcb] at hEv; dsimp only at hEv
                  cases opt with
                  | none => cases hEv
                  | some out =>
                      injection hEv with hv; subst hv
                      have hPW := evalSExprsStep_forall2 args argTys vs
                        (fun e _ => typecheckSExprStep_sound hHelper hCons hDisj hSt e) ha hea
                      exact typecheckStatefulBuiltinCall_sound hTy hPW hcb
  | .methodCall nm args, τ, v, hTy, hEv => by
      simp only [typecheckSExprStep] at hTy
      cases ha : args.mapM (typecheckSExprStep tcCall Γp Γprop Γl) with
      | none => simp [ha] at hTy
      | some argTys =>
          simp only [ha] at hTy
          cases htc : tcCall Γp Γprop nm argTys with
          | none => simp [htc] at hTy
          | some tout? =>
              cases tout? with
              | none => simp [htc] at hTy
              | some τ0 =>
                  simp only [htc, Option.some.injEq] at hTy; subst hTy
                  simp only [evalSExprStep, Bind.bind, Except.bind] at hEv
                  cases hea : evalSExprsStep callHelper props uc cp s args with
                  | error _ => rw [hea] at hEv; cases hEv
                  | ok vs =>
                      rw [hea] at hEv; dsimp only at hEv
                      cases hc : callHelper s nm vs with
                      | error _ => rw [hc] at hEv; cases hEv
                      | ok pr =>
                          rcases pr with ⟨ret?, s'⟩
                          rw [hc] at hEv; dsimp only at hEv
                          cases ret? with
                          | none => cases hEv
                          | some ret =>
                              injection hEv with hv; subst hv
                              have hPW := evalSExprsStep_forall2 args argTys vs
                                (fun e _ => typecheckSExprStep_sound hHelper hCons hDisj hSt e) ha hea
                              obtain ⟨v0, hv0, hvt⟩ := (hHelper.sound hCons hDisj hSt htc hPW hc).1 τ0 rfl
                              injection hv0 with hvEq; subst hvEq; exact hvt
  | .ternary c t e, τ, v, hTy, hEv => by
      simp only [typecheckSExprStep] at hTy
      cases hc : typecheckSExprStep tcCall Γp Γprop Γl c with
      | none => simp [hc] at hTy
      | some tc =>
          cases tc <;> simp [hc] at hTy
          cases ht : typecheckSExprStep tcCall Γp Γprop Γl t with
          | none => simp [ht] at hTy
          | some tt =>
              cases he : typecheckSExprStep tcCall Γp Γprop Γl e with
              | none => simp [ht, he] at hTy
              | some te =>
                  simp only [ht, he] at hTy
                  by_cases hEq : tt = te
                  · subst hEq; simp only [↓reduceIte, Option.some.injEq] at hTy; subst hTy
                    simp only [evalSExprStep, Bind.bind, Except.bind] at hEv
                    cases hec : evalSExprStep callHelper props uc cp s c with
                    | error _ => rw [hec] at hEv; cases hEv
                    | ok cv =>
                        rw [hec] at hEv; dsimp only at hEv
                        cases cv with
                        | vBool b =>
                            cases b with
                            | true => exact typecheckSExprStep_sound hHelper hCons hDisj hSt t tt v ht hEv
                            | false => exact typecheckSExprStep_sound hHelper hCons hDisj hSt e tt v he hEv
                        | vBigint _ | vBytes _ | vThis | vOpaque _ => cases hEv
                  · simp [hEq] at hTy
  | .arrayLit _, _, _, hTy, _ => by simp [typecheckSExprStep] at hTy
  | .checkPreimage pre fl, τ, v, hTy, hEv => by
      simp only [typecheckSExprStep] at hTy
      cases hp : typecheckSExprStep tcCall Γp Γprop Γl pre with
      | none => simp [hp] at hTy
      | some tp =>
          cases tp <;> simp [hp] at hTy; subst hTy
          simp only [evalSExprStep, Bind.bind, Except.bind] at hEv
          cases hep : evalSExprStep callHelper props uc cp s pre with
          | error _ => rw [hep] at hEv; cases hEv
          | ok pv =>
              rw [hep] at hEv; dsimp only at hEv
              cases hpb : pv.asBytes? with
              | none => rw [hpb] at hEv; cases hEv
              | some bs =>
                  rw [hpb] at hEv; dsimp only at hEv
                  split at hEv
                  · injection hEv with hv; subst hv; trivial
                  · split at hEv
                    · cases ha : authCodePartChecked props bs cp with
                      | error _ => rw [ha] at hEv; cases hEv
                      | ok _ => rw [ha] at hEv; dsimp only at hEv; injection hEv with hv; subst hv; trivial
                    · injection hEv with hv; subst hv; trivial
  | .getStateScript, τ, v, hTy, hEv => by
      simp only [typecheckSExprStep, Option.some.injEq] at hTy; subst hTy
      simp only [evalSExprStep, Bind.bind, Except.bind] at hEv
      cases hs : serializeStatePropsChecked props s.toPropsOnlyAnf with
      | error _ => rw [hs] at hEv; cases hEv
      | ok bs => rw [hs] at hEv; injection hEv with hv; subst hv; trivial
  | .currentBlockHeight useProp, τ, v, hTy, hEv => by
      simp only [typecheckSExprStep] at hTy
      have hTau : τ = .bigint := by
        split at hTy
        · cases h1 : lookupTy Γprop "txPreimage" with
          | none => simp [h1] at hTy
          | some t => cases t <;> simp [h1] at hTy; exact hTy.symm
        · cases h1 : (lookupTy Γl "txPreimage" <|> lookupTy Γp "txPreimage") with
          | none => simp [h1] at hTy
          | some t => cases t <;> simp [h1] at hTy; exact hTy.symm
      subst hTau
      simp only [evalSExprStep] at hEv
      have hRest : ∀ preV : Value,
          (do
            let lt ←
              match ← callBuiltinStateful? cp "extractLocktime" [preV] with
              | some v => Except.ok v
              | none => Except.error (EvalError.unsupported "call extractLocktime")
            let okV ← evalBinOp "<" lt (.vBigint 500000000) none
            match okV with
            | .vBool true => Except.ok lt
            | .vBool false => Except.error .assertFailed
            | _ => Except.error (.typeError "assert expects boolean")) = .ok v →
          ValueHasType v .bigint := by
        intro preV hR
        simp only [Bind.bind, Except.bind] at hR
        cases hExt : callBuiltinStateful? cp "extractLocktime" [preV] with
        | error _ => rw [hExt] at hR; cases hR
        | ok opt =>
            rw [hExt] at hR; dsimp only at hR
            cases opt with
            | none => cases hR
            | some lt =>
                dsimp only at hR
                cases hCmp : evalBinOp "<" lt (.vBigint 500000000) none with
                | error _ => rw [hCmp] at hR; cases hR
                | ok cv =>
                    rw [hCmp] at hR; dsimp only at hR
                    cases cv with
                    | vBool b =>
                        cases b with
                        | false => cases hR
                        | true =>
                            injection hR with hv; subst hv
                            cases lt with
                            | vBigint _ => trivial
                            | vBool _ | vBytes _ | vOpaque _ | vThis =>
                                simp [evalBinOp] at hCmp
                    | vBigint _ | vBytes _ | vOpaque _ | vThis => cases hR
      simp only [Bind.bind, Except.bind] at hEv
      cases useProp with
      | true =>
          simp only [↓reduceIte] at hEv
          cases hP : s.lookupProp "txPreimage" with
          | none => rw [hP] at hEv; cases hEv
          | some preV => rw [hP] at hEv; exact hRest preV hEv
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte] at hEv
          cases hL : s.lookupLocal "txPreimage" with
          | some preV => rw [hL] at hEv; exact hRest preV hEv
          | none =>
              rw [hL] at hEv
              cases hP : s.lookupParam "txPreimage" with
              | none => rw [hP] at hEv; cases hEv
              | some preV => rw [hP] at hEv; exact hRest preV hEv

private theorem evalSStmtsStep_ifOutput_bytes
    {callHelper props uc cp} :
    ∀ (arm : List SStmt) (s : SASTState) (ret : Option Value) (s' : SASTState),
      isValidIfOutputArm arm = true →
      hasAnyOutputSStmts arm = true →
      evalSStmtsStep callHelper props uc cp s arm = .ok (ret, s') →
      ∃ bs : ByteArray, ret = some (.vBytes bs)
  | [], _, _, _, _, hHas, _ => by simp [hasAnyOutputSStmts, hasStateOutputSStmts, hasDataOutputSStmts] at hHas
  | [st], s, ret, s', hVal, hHas, hEv => by
      cases st with
      | addOutput sats svs bn =>
          simp only [evalSStmtsStep, evalSStmtStep, Bind.bind, Except.bind] at hEv
          cases h1 : evalSExprStep callHelper props uc cp s sats with
          | error _ => rw [h1] at hEv; cases hEv
          | ok satV =>
              rw [h1] at hEv; dsimp only at hEv
              cases h2 : evalSExprsStep callHelper props uc cp s svs with
              | error _ => rw [h2] at hEv; cases hEv
              | ok svVals =>
                  rw [h2] at hEv; dsimp only at hEv
                  cases h3 : valueAsNum? satV with
                  | none => rw [h3] at hEv; cases hEv
                  | some satI =>
                      rw [h3] at hEv; dsimp only at hEv
                      cases h4 : serializeAddOutputValsChecked svVals (props.filter (fun p => !p.readonly)) ByteArray.empty with
                      | error _ => rw [h4] at hEv; cases hEv
                      | ok stateBytes =>
                          rw [h4] at hEv; dsimp only at hEv
                          cases h5 : computeStateOutputChecked cp stateBytes satI (props.any (fun p => !p.readonly)) with
                          | error _ => rw [h5] at hEv; cases hEv
                          | ok outB =>
                              rw [h5] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv
                              exact ⟨outB, hEv.1.symm⟩
      | addRawOutput sats sb bn =>
          simp only [evalSStmtsStep, evalSStmtStep, Bind.bind, Except.bind] at hEv
          cases h1 : evalSExprStep callHelper props uc cp s sats with
          | error _ => rw [h1] at hEv; cases hEv
          | ok satV =>
              rw [h1] at hEv; dsimp only at hEv
              cases h2 : evalSExprStep callHelper props uc cp s sb with
              | error _ => rw [h2] at hEv; cases hEv
              | ok sbV =>
                  rw [h2] at hEv; dsimp only at hEv
                  cases h3 : valueAsNum? satV with
                  | none => rw [h3] at hEv; cases hEv
                  | some satI =>
                      cases h4 : sbV.asBytes? with
                      | none => rw [h3, h4] at hEv; cases hEv
                      | some sbB =>
                          rw [h3, h4] at hEv; dsimp only at hEv
                          cases h5 : buildRawOutputChecked satI sbB with
                          | error _ => rw [h5] at hEv; cases hEv
                          | ok outB =>
                              rw [h5] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv
                              exact ⟨outB, hEv.1.symm⟩
      | addDataOutput sats sb bn =>
          simp only [evalSStmtsStep, evalSStmtStep, Bind.bind, Except.bind] at hEv
          cases h1 : evalSExprStep callHelper props uc cp s sats with
          | error _ => rw [h1] at hEv; cases hEv
          | ok satV =>
              rw [h1] at hEv; dsimp only at hEv
              cases h2 : evalSExprStep callHelper props uc cp s sb with
              | error _ => rw [h2] at hEv; cases hEv
              | ok sbV =>
                  rw [h2] at hEv; dsimp only at hEv
                  cases h3 : valueAsNum? satV with
                  | none => rw [h3] at hEv; cases hEv
                  | some satI =>
                      cases h4 : sbV.asBytes? with
                      | none => rw [h3, h4] at hEv; cases hEv
                      | some sbB =>
                          rw [h3, h4] at hEv; dsimp only at hEv
                          cases h5 : buildRawOutputChecked satI sbB with
                          | error _ => rw [h5] at hEv; cases hEv
                          | ok outB =>
                              rw [h5] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv
                              exact ⟨outB, hEv.1.symm⟩
      | varDecl _ _ | assign _ _ | updateProp _ _ | assert _ | ifStmt _ _ _ | ifOutput _ _ _ _
        | forLoop _ _ _ _ _ | deserializeState _ | callMethod _ _ | exprStmt _ | returnStmt _ =>
          simp [isValidIfOutputArm, hasAnyOutputSStmts, hasStateOutputSStmts, hasDataOutputSStmts, hasStateOutputSStmt, hasDataOutputSStmt] at hVal hHas
          try simp [hVal] at hHas
  | st :: st2 :: rest, s, ret, s', hVal, hHas, hEv => by
      simp only [isValidIfOutputArm, Bool.and_eq_true, Bool.not_eq_true'] at hVal
      obtain ⟨⟨hNS, hND⟩, hValR⟩ := hVal
      have hHasR : hasAnyOutputSStmts (st2 :: rest) = true := by
        simp only [hasAnyOutputSStmts, hasStateOutputSStmts, hasDataOutputSStmts, hNS, hND, Bool.false_or] at hHas ⊢
        exact hHas
      simp only [evalSStmtsStep, Bind.bind, Except.bind] at hEv
      cases h1 : evalSStmtStep callHelper props uc cp s st with
      | error _ => rw [h1] at hEv; cases hEv
      | ok p1 =>
          rcases p1 with ⟨_, s1⟩
          rw [h1] at hEv
          exact evalSStmtsStep_ifOutput_bytes (st2 :: rest) s1 ret s' hValR hHasR hEv

private theorem sTypedState_foldl_decoded {props Γp Γprop Γl}
    (hCons : propsTyConsistent props Γprop = true) :
    ∀ (dec : List (String × Value)) (s : SASTState),
      STypedState Γp Γprop Γl s →
      (∀ kv ∈ dec, ∃ τ, lookupTy Γprop kv.1 = some τ ∧ ValueHasType kv.2 τ) →
      STypedState Γp Γprop Γl (dec.foldl (fun st (nm, val) => st.setProp nm val) s)
  | [], s, hSt, _ => hSt
  | (nm, val) :: rest, s, hSt, hAll => by
      obtain ⟨τ, hLk, hv⟩ := hAll (nm, val) (.head _)
      exact sTypedState_foldl_decoded hCons rest (s.setProp nm val)
        (sTypedState_setProp_existing_m hSt hLk hv)
        (fun kv hkv => hAll kv (.tail _ hkv))

mutual
private theorem typecheckSStmtStep_sound
    {props uc cp tcCall callHelper}
    (hHelper : HelperCallSoundM props tcCall callHelper)
    (Γp Γprop Γl Γl' : TyCtx)
    (hCons : propsTyConsistent props Γprop = true)
    (s : SASTState) (st : SStmt) (ret : Option Value) (s' : SASTState)
    (hDisj : PreimageDisjoint Γprop s)
    (hSt : STypedState Γp Γprop Γl s)
    (hTy : typecheckSStmtStep tcCall Γp Γprop Γl st = some Γl')
    (hEv : evalSStmtStep callHelper props uc cp s st = .ok (ret, s')) :
    STypedState Γp Γprop Γl' s' ∧ PreimageDisjoint Γprop s' := by
  cases hStEq : st with
  | varDecl nm init =>
      rw [hStEq] at hTy hEv
      simp only [typecheckSStmtStep] at hTy
      split at hTy
      · cases hE : typecheckSExprStep tcCall Γp Γprop Γl init with
        | none => simp [hE] at hTy
        | some τ =>
            simp only [hE, Option.some.injEq] at hTy; subst hTy
            simp only [evalSStmtStep, Bind.bind, Except.bind] at hEv
            cases he : evalSExprStep callHelper props uc cp s init with
            | error _ => rw [he] at hEv; cases hEv
            | ok v =>
                rw [he] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv; obtain ⟨_, rfl⟩ := hEv
                exact ⟨sTypedState_setLocal_new_m hSt (typecheckSExprStep_sound hHelper hCons hDisj hSt init τ v hE he), hDisj⟩
      · cases hTy
  | assign nm val =>
      rw [hStEq] at hTy hEv
      simp only [typecheckSStmtStep] at hTy
      cases hLk : lookupTy Γl nm with
      | none => simp [hLk] at hTy
      | some τ =>
          cases hE : typecheckSExprStep tcCall Γp Γprop Γl val with
          | none => simp [hLk, hE] at hTy
          | some τv =>
              simp only [hLk, hE] at hTy
              by_cases hEq : τ = τv
              · subst hEq; simp only [beq_self_eq_true, ↓reduceIte, Option.some.injEq] at hTy; subst hTy
                simp only [evalSStmtStep, Bind.bind, Except.bind] at hEv
                cases he : evalSExprStep callHelper props uc cp s val with
                | error _ => rw [he] at hEv; cases hEv
                | ok v =>
                    rw [he] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv; obtain ⟨_, rfl⟩ := hEv
                    exact ⟨sTypedState_setLocal_existing_m hSt hLk (typecheckSExprStep_sound hHelper hCons hDisj hSt val τ v hE he), hDisj⟩
              · simp [beq_false_of_ne hEq] at hTy
  | updateProp nm val =>
      rw [hStEq] at hTy hEv
      simp only [typecheckSStmtStep] at hTy
      cases hLk : lookupTy Γprop nm with
      | none => simp [hLk] at hTy
      | some τ =>
          cases hE : typecheckSExprStep tcCall Γp Γprop Γl val with
          | none => simp [hLk, hE] at hTy
          | some τv =>
              simp only [hLk, hE] at hTy
              by_cases hEq : τ = τv
              · subst hEq; simp only [beq_self_eq_true, ↓reduceIte, Option.some.injEq] at hTy; subst hTy
                simp only [evalSStmtStep, Bind.bind, Except.bind] at hEv
                cases he : evalSExprStep callHelper props uc cp s val with
                | error _ => rw [he] at hEv; cases hEv
                | ok v =>
                    rw [he] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv; obtain ⟨_, rfl⟩ := hEv
                    exact ⟨sTypedState_setProp_existing_m hSt hLk (typecheckSExprStep_sound hHelper hCons hDisj hSt val τ v hE he), hDisj⟩
              · simp [beq_false_of_ne hEq] at hTy
  | assert cond =>
      rw [hStEq] at hTy hEv
      simp only [typecheckSStmtStep] at hTy
      cases hC : typecheckSExprStep tcCall Γp Γprop Γl cond with
      | none => simp [hC] at hTy
      | some τ =>
          cases τ <;> simp [hC] at hTy; subst hTy
          simp only [evalSStmtStep, Bind.bind, Except.bind] at hEv
          cases he : evalSExprStep callHelper props uc cp s cond with
          | error _ => rw [he] at hEv; cases hEv
          | ok cv =>
              rw [he] at hEv
              cases cv with
              | vBool b => cases b <;> simp at hEv; obtain ⟨_, rfl⟩ := hEv; exact ⟨hSt, hDisj⟩
              | _ => cases hEv
  | ifStmt cond thn els =>
      rw [hStEq] at hTy hEv
      simp only [typecheckSStmtStep] at hTy
      cases hC : typecheckSExprStep tcCall Γp Γprop Γl cond with
      | none => simp [hC] at hTy
      | some τ =>
          cases τ <;> simp [hC] at hTy
          cases hT : typecheckSStmtsStep tcCall Γp Γprop Γl thn with
          | none => simp [hT] at hTy
          | some Γt =>
              cases hEl : typecheckSStmtsStep tcCall Γp Γprop Γl els with
              | none => simp [hT, hEl] at hTy
              | some Γe =>
                  simp only [hT, hEl, Option.some.injEq] at hTy; subst hTy
                  simp only [evalSStmtStep, Bind.bind, Except.bind] at hEv
                  cases he : evalSExprStep callHelper props uc cp s cond with
                  | error _ => rw [he] at hEv; cases hEv
                  | ok cv =>
                      rw [he] at hEv
                      cases cv with
                      | vBool b =>
                          cases b with
                          | true =>
                              cases hB : evalSStmtsStep callHelper props uc cp s thn with
                              | error _ => rw [hB] at hEv; cases hEv
                              | ok pr =>
                                  rcases pr with ⟨rB, s2⟩
                                  rw [hB] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv; obtain ⟨_, rfl⟩ := hEv
                                  obtain ⟨hSt2, hD2⟩ := typecheckSStmtsStep_sound hHelper Γp Γprop Γl Γt hCons s thn rB s2 hDisj hSt hT hB
                                  have hPres := typecheckSStmtsStep_preservesOuter tcCall Γp Γprop thn Γl Γt hT
                                  exact ⟨⟨hSt2.paramsOk, hSt2.propsOk,
                                    envTyped_restoreScope_m hSt.localsOk (fun x τx hx => hSt2.localsOk x τx (hPres x τx hx)),
                                    localsClosed_restoreScope_m hSt.localsClosed⟩, hD2⟩
                          | false =>
                              cases hB : evalSStmtsStep callHelper props uc cp s els with
                              | error _ => rw [hB] at hEv; cases hEv
                              | ok pr =>
                                  rcases pr with ⟨rB, s2⟩
                                  rw [hB] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv; obtain ⟨_, rfl⟩ := hEv
                                  obtain ⟨hSt2, hD2⟩ := typecheckSStmtsStep_sound hHelper Γp Γprop Γl Γe hCons s els rB s2 hDisj hSt hEl hB
                                  have hPres := typecheckSStmtsStep_preservesOuter tcCall Γp Γprop els Γl Γe hEl
                                  exact ⟨⟨hSt2.paramsOk, hSt2.propsOk,
                                    envTyped_restoreScope_m hSt.localsOk (fun x τx hx => hSt2.localsOk x τx (hPres x τx hx)),
                                    localsClosed_restoreScope_m hSt.localsClosed⟩, hD2⟩
                      | _ => cases hEv
  | ifOutput cond thn els bn =>
      rw [hStEq] at hTy hEv
      simp only [typecheckSStmtStep] at hTy
      split at hTy
      · rename_i hG
        simp only [Bool.and_eq_true, Option.isNone_iff_eq_none] at hG
        cases hC : typecheckSExprStep tcCall Γp Γprop Γl cond with
        | none => simp [hC] at hTy
        | some τ =>
            cases τ <;> simp [hC] at hTy
            cases hT : typecheckSStmtsStep tcCall Γp Γprop Γl thn with
            | none => simp [hT] at hTy
            | some Γt =>
                cases hEl : typecheckSStmtsStep tcCall Γp Γprop Γl els with
                | none => simp [hT, hEl] at hTy
                | some Γe =>
                    simp only [hT, hEl, Option.some.injEq] at hTy; subst hTy
                    simp only [evalSStmtStep, Bind.bind, Except.bind] at hEv
                    cases he : evalSExprStep callHelper props uc cp s cond with
                    | error _ => rw [he] at hEv; cases hEv
                    | ok cv =>
                        rw [he] at hEv
                        cases cv with
                        | vBool b =>
                            cases b with
                            | true =>
                                cases hB : evalSStmtsStep callHelper props uc cp s thn with
                                | error _ => rw [hB] at hEv; cases hEv
                                | ok pr =>
                                    rcases pr with ⟨rB, s2⟩
                                    rw [hB] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv; obtain ⟨_, rfl⟩ := hEv
                                    obtain ⟨hSt2, hD2⟩ := typecheckSStmtsStep_sound hHelper Γp Γprop Γl Γt hCons s thn rB s2 hDisj hSt hT hB
                                    have hPres := typecheckSStmtsStep_preservesOuter tcCall Γp Γprop thn Γl Γt hT
                                    have hRest : STypedState Γp Γprop Γl (SASTState.restoreScope s2 s) :=
                                      ⟨hSt2.paramsOk, hSt2.propsOk,
                                       envTyped_restoreScope_m hSt.localsOk (fun x τx hx => hSt2.localsOk x τx (hPres x τx hx)),
                                       localsClosed_restoreScope_m hSt.localsClosed⟩
                                    have hOutTy : ValueHasType
                                        (if hasAnyOutputSStmts thn then rB.getD (.vBytes ByteArray.empty) else .vBytes ByteArray.empty) .bytes := by
                                      cases hHas : hasAnyOutputSStmts thn with
                                      | false => simp [ValueHasType]
                                      | true =>
                                          obtain ⟨bs, rfl⟩ := evalSStmtsStep_ifOutput_bytes thn s rB s2 hG.1.2 hHas hB
                                          simp [ValueHasType]
                                    exact ⟨sTypedState_setLocal_new_m hRest hOutTy, hD2⟩
                            | false =>
                                cases hB : evalSStmtsStep callHelper props uc cp s els with
                                | error _ => rw [hB] at hEv; cases hEv
                                | ok pr =>
                                    rcases pr with ⟨rB, s2⟩
                                    rw [hB] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv; obtain ⟨_, rfl⟩ := hEv
                                    obtain ⟨hSt2, hD2⟩ := typecheckSStmtsStep_sound hHelper Γp Γprop Γl Γe hCons s els rB s2 hDisj hSt hEl hB
                                    have hPres := typecheckSStmtsStep_preservesOuter tcCall Γp Γprop els Γl Γe hEl
                                    have hRest : STypedState Γp Γprop Γl (SASTState.restoreScope s2 s) :=
                                      ⟨hSt2.paramsOk, hSt2.propsOk,
                                       envTyped_restoreScope_m hSt.localsOk (fun x τx hx => hSt2.localsOk x τx (hPres x τx hx)),
                                       localsClosed_restoreScope_m hSt.localsClosed⟩
                                    have hOutTy : ValueHasType
                                        (if hasAnyOutputSStmts els then rB.getD (.vBytes ByteArray.empty) else .vBytes ByteArray.empty) .bytes := by
                                      cases hHas : hasAnyOutputSStmts els with
                                      | false => simp [ValueHasType]
                                      | true =>
                                          obtain ⟨bs, rfl⟩ := evalSStmtsStep_ifOutput_bytes els s rB s2 hG.2 hHas hB
                                          simp [ValueHasType]
                                    exact ⟨sTypedState_setLocal_new_m hRest hOutTy, hD2⟩
                        | _ => cases hEv
      · cases hTy
  | forLoop iv start count step body =>
      rw [hStEq] at hTy hEv
      simp only [typecheckSStmtStep] at hTy
      split at hTy
      · rename_i hFresh
        simp only [Bool.and_eq_true, Option.isNone_iff_eq_none, bne_iff_ne] at hFresh
        cases hB : typecheckSStmtsStep tcCall ((iv, .bigint) :: Γp) Γprop Γl body with
        | none => simp [hB] at hTy
        | some Γb =>
            simp only [hB, Option.some.injEq] at hTy; subst hTy
            simp only [evalSStmtStep, Bind.bind, Except.bind] at hEv
            cases hL : runSForLoopStep callHelper props uc cp iv body count s start step with
            | error _ => rw [hL] at hEv; cases hEv
            | ok s1 =>
                rw [hL] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv; obtain ⟨_, rfl⟩ := hEv
                exact runSForLoopStep_sound hHelper Γp Γprop Γl Γb hCons iv body hFresh.1.1 hFresh.2 hB count s start step s1 hDisj hSt hL
      · cases hTy
  | deserializeState pre =>
      rw [hStEq] at hTy hEv
      simp only [typecheckSStmtStep] at hTy
      cases hE : typecheckSExprStep tcCall Γp Γprop Γl pre with
      | none => simp [hE] at hTy
      | some τ =>
          cases τ <;> simp [hE] at hTy; subst hTy
          simp only [evalSStmtStep, Bind.bind, Except.bind] at hEv
          cases he : evalSExprStep callHelper props uc cp s pre with
          | error _ => rw [he] at hEv; cases hEv
          | ok pv =>
              rw [he] at hEv; dsimp only at hEv
              cases hpb : pv.asBytes? with
              | none => rw [hpb] at hEv; cases hEv
              | some bs =>
                  rw [hpb] at hEv; dsimp only at hEv
                  cases hd : deserializeStateChecked props uc cp bs with
                  | error _ => rw [hd] at hEv; cases hEv
                  | ok dec =>
                      rw [hd] at hEv; dsimp only at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv; obtain ⟨_, rfl⟩ := hEv
                      have hFoldParams : ∀ (ds : List (String × Value)) (st0 : SASTState),
                          (ds.foldl (fun st (nm, val) => st.setProp nm val) st0).params = st0.params := by
                        intro ds; induction ds with
                        | nil => intro _; rfl
                        | cons kv rest ih => intro st0; exact ih (st0.setProp kv.1 kv.2)
                      refine ⟨sTypedState_foldl_decoded hCons dec s hSt
                        (deserializeStateChecked_typed props Γprop uc cp bs dec hCons hd), ?_⟩
                      intro hPre
                      unfold SASTState.lookupParam
                      rw [hFoldParams dec s]
                      exact hDisj hPre
  | addOutput sats svs bindName =>
      rw [hStEq] at hTy hEv
      simp only [typecheckSStmtStep] at hTy
      cases hS : typecheckSExprStep tcCall Γp Γprop Γl sats with
      | none => simp [hS] at hTy
      | some τs =>
          cases τs <;> simp [hS] at hTy
          cases hV : svs.mapM (typecheckSExprStep tcCall Γp Γprop Γl) with
          | none => simp [hV] at hTy
          | some _ =>
              simp only [hV] at hTy
              simp only [evalSStmtStep, Bind.bind, Except.bind] at hEv
              cases he1 : evalSExprStep callHelper props uc cp s sats with
              | error _ => rw [he1] at hEv; cases hEv
              | ok satV =>
                  rw [he1] at hEv; dsimp only at hEv
                  cases he2 : evalSExprsStep callHelper props uc cp s svs with
                  | error _ => rw [he2] at hEv; cases hEv
                  | ok svVals =>
                      rw [he2] at hEv; dsimp only at hEv
                      cases hN : valueAsNum? satV with
                      | none => rw [hN] at hEv; cases hEv
                      | some satI =>
                          rw [hN] at hEv; dsimp only at hEv
                          cases hSer : serializeAddOutputValsChecked svVals (props.filter (fun p => !p.readonly)) ByteArray.empty with
                          | error _ => rw [hSer] at hEv; cases hEv
                          | ok stateBytes =>
                              rw [hSer] at hEv; dsimp only at hEv
                              cases hOut : computeStateOutputChecked cp stateBytes satI (props.any (fun p => !p.readonly)) with
                              | error _ => rw [hOut] at hEv; cases hEv
                              | ok outBytes =>
                                  rw [hOut] at hEv; dsimp only at hEv
                                  simp only [Except.ok.injEq, Prod.mk.injEq] at hEv; obtain ⟨_, rfl⟩ := hEv
                                  have hS1 : STypedState Γp Γprop Γl { s with outputs := s.outputs ++ [.state satI svVals] } :=
                                    ⟨hSt.paramsOk, hSt.propsOk, hSt.localsOk, hSt.localsClosed⟩
                                  cases bindName with
                                  | none => simp only [Option.some.injEq] at hTy; subst hTy; exact ⟨hS1, hDisj⟩
                                  | some bn =>
                                      dsimp only at hTy
                                      split at hTy
                                      · injection hTy with hEq; subst hEq
                                        exact ⟨sTypedState_setLocal_new_m hS1 (by trivial), hDisj⟩
                                      · cases hTy
  | addRawOutput sats sb bindName =>
      rw [hStEq] at hTy hEv
      simp only [typecheckSStmtStep] at hTy
      cases hS : typecheckSExprStep tcCall Γp Γprop Γl sats with
      | none => simp [hS] at hTy
      | some τs =>
          cases τs <;> simp [hS] at hTy
          cases hB : typecheckSExprStep tcCall Γp Γprop Γl sb with
          | none => simp [hB] at hTy
          | some τb =>
              cases τb <;> simp [hB] at hTy
              simp only [evalSStmtStep, Bind.bind, Except.bind] at hEv
              cases he1 : evalSExprStep callHelper props uc cp s sats with
              | error _ => rw [he1] at hEv; cases hEv
              | ok satV =>
                  rw [he1] at hEv; dsimp only at hEv
                  cases he2 : evalSExprStep callHelper props uc cp s sb with
                  | error _ => rw [he2] at hEv; cases hEv
                  | ok sbV =>
                      rw [he2] at hEv; dsimp only at hEv
                      cases hN : valueAsNum? satV with
                      | none => rw [hN] at hEv; cases hEv
                      | some satI =>
                          cases hBs : sbV.asBytes? with
                          | none => rw [hN, hBs] at hEv; cases hEv
                          | some sbB =>
                              rw [hN, hBs] at hEv; dsimp only at hEv
                              cases hOut : buildRawOutputChecked satI sbB with
                              | error _ => rw [hOut] at hEv; cases hEv
                              | ok outBytes =>
                                  rw [hOut] at hEv; dsimp only at hEv
                                  simp only [Except.ok.injEq, Prod.mk.injEq] at hEv; obtain ⟨_, rfl⟩ := hEv
                                  have hS1 : STypedState Γp Γprop Γl { s with outputs := s.outputs ++ [.rawScript satI sbB] } :=
                                    ⟨hSt.paramsOk, hSt.propsOk, hSt.localsOk, hSt.localsClosed⟩
                                  cases bindName with
                                  | none => simp only [Option.some.injEq] at hTy; subst hTy; exact ⟨hS1, hDisj⟩
                                  | some bn =>
                                      dsimp only at hTy
                                      split at hTy
                                      · injection hTy with hEq; subst hEq
                                        exact ⟨sTypedState_setLocal_new_m hS1 (by trivial), hDisj⟩
                                      · cases hTy
  | addDataOutput sats sb bindName =>
      rw [hStEq] at hTy hEv
      simp only [typecheckSStmtStep] at hTy
      cases hS : typecheckSExprStep tcCall Γp Γprop Γl sats with
      | none => simp [hS] at hTy
      | some τs =>
          cases τs <;> simp [hS] at hTy
          cases hB : typecheckSExprStep tcCall Γp Γprop Γl sb with
          | none => simp [hB] at hTy
          | some τb =>
              cases τb <;> simp [hB] at hTy
              simp only [evalSStmtStep, Bind.bind, Except.bind] at hEv
              cases he1 : evalSExprStep callHelper props uc cp s sats with
              | error _ => rw [he1] at hEv; cases hEv
              | ok satV =>
                  rw [he1] at hEv; dsimp only at hEv
                  cases he2 : evalSExprStep callHelper props uc cp s sb with
                  | error _ => rw [he2] at hEv; cases hEv
                  | ok sbV =>
                      rw [he2] at hEv; dsimp only at hEv
                      cases hN : valueAsNum? satV with
                      | none => rw [hN] at hEv; cases hEv
                      | some satI =>
                          cases hBs : sbV.asBytes? with
                          | none => rw [hN, hBs] at hEv; cases hEv
                          | some sbB =>
                              rw [hN, hBs] at hEv; dsimp only at hEv
                              cases hOut : buildRawOutputChecked satI sbB with
                              | error _ => rw [hOut] at hEv; cases hEv
                              | ok outBytes =>
                                  rw [hOut] at hEv; dsimp only at hEv
                                  simp only [Except.ok.injEq, Prod.mk.injEq] at hEv; obtain ⟨_, rfl⟩ := hEv
                                  have hS1 : STypedState Γp Γprop Γl { s with outputs := s.outputs ++ [.dataOnly satI sbB] } :=
                                    ⟨hSt.paramsOk, hSt.propsOk, hSt.localsOk, hSt.localsClosed⟩
                                  cases bindName with
                                  | none => simp only [Option.some.injEq] at hTy; subst hTy; exact ⟨hS1, hDisj⟩
                                  | some bn =>
                                      dsimp only at hTy
                                      split at hTy
                                      · injection hTy with hEq; subst hEq
                                        exact ⟨sTypedState_setLocal_new_m hS1 (by trivial), hDisj⟩
                                      · cases hTy
  | callMethod nm args =>
      rw [hStEq] at hTy hEv
      simp only [typecheckSStmtStep] at hTy
      cases ha : args.mapM (typecheckSExprStep tcCall Γp Γprop Γl) with
      | none => simp [ha] at hTy
      | some argTys =>
          simp only [ha] at hTy
          cases htc : tcCall Γp Γprop nm argTys with
          | none => simp [htc] at hTy
          | some tout? =>
              simp only [htc, Option.some.injEq] at hTy; subst hTy
              simp only [evalSStmtStep, Bind.bind, Except.bind] at hEv
              cases hea : evalSExprsStep callHelper props uc cp s args with
              | error _ => rw [hea] at hEv; cases hEv
              | ok vs =>
                  rw [hea] at hEv; dsimp only at hEv
                  cases hc : callHelper s nm vs with
                  | error _ => rw [hc] at hEv; cases hEv
                  | ok pr =>
                      rcases pr with ⟨v?, s2⟩
                      rw [hc] at hEv; dsimp only at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv; obtain ⟨_, rfl⟩ := hEv
                      have hPW := evalSExprsStep_forall2 args argTys vs
                        (fun e _ => typecheckSExprStep_sound hHelper hCons hDisj hSt e) ha hea
                      obtain ⟨_, hSt2, hD2⟩ := hHelper.sound hCons hDisj hSt htc hPW hc
                      exact ⟨hSt2, hD2⟩
  | exprStmt e =>
      rw [hStEq] at hTy hEv
      simp only [typecheckSStmtStep] at hTy
      cases hE : typecheckSExprStep tcCall Γp Γprop Γl e with
      | none => simp [hE] at hTy
      | some _ =>
          simp only [hE, Option.some.injEq] at hTy; subst hTy
          simp only [evalSStmtStep, Bind.bind, Except.bind] at hEv
          cases he : evalSExprStep callHelper props uc cp s e with
          | error _ => rw [he] at hEv; cases hEv
          | ok _ => rw [he] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv; obtain ⟨_, rfl⟩ := hEv; exact ⟨hSt, hDisj⟩
  | returnStmt e =>
      rw [hStEq] at hTy hEv
      simp only [typecheckSStmtStep] at hTy
      cases hE : typecheckSExprStep tcCall Γp Γprop Γl e with
      | none => simp [hE] at hTy
      | some _ =>
          simp only [hE, Option.some.injEq] at hTy; subst hTy
          simp only [evalSStmtStep, Bind.bind, Except.bind] at hEv
          cases he : evalSExprStep callHelper props uc cp s e with
          | error _ => rw [he] at hEv; cases hEv
          | ok _ => rw [he] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv; obtain ⟨_, rfl⟩ := hEv; exact ⟨hSt, hDisj⟩
termination_by (sizeOf st, 0)
decreasing_by
  all_goals (simp_wf; try subst hStEq; first | (apply Prod.Lex.left; simp_wf; omega) | (apply Prod.Lex.right; omega))

private theorem typecheckSStmtsStep_sound
    {props uc cp tcCall callHelper}
    (hHelper : HelperCallSoundM props tcCall callHelper)
    (Γp Γprop Γl Γl' : TyCtx)
    (hCons : propsTyConsistent props Γprop = true)
    (s : SASTState) (ss : List SStmt) (ret : Option Value) (s' : SASTState)
    (hDisj : PreimageDisjoint Γprop s)
    (hSt : STypedState Γp Γprop Γl s)
    (hTy : typecheckSStmtsStep tcCall Γp Γprop Γl ss = some Γl')
    (hEv : evalSStmtsStep callHelper props uc cp s ss = .ok (ret, s')) :
    STypedState Γp Γprop Γl' s' ∧ PreimageDisjoint Γprop s' := by
  cases hSsEq : ss with
  | nil =>
      rw [hSsEq] at hTy hEv
      simp [typecheckSStmtsStep] at hTy; subst hTy
      simp [evalSStmtsStep] at hEv; obtain ⟨_, rfl⟩ := hEv; exact ⟨hSt, hDisj⟩
  | cons st rest =>
      cases hRestEq : rest with
      | nil =>
          rw [hSsEq, hRestEq] at hTy hEv
          simp only [typecheckSStmtsStep] at hTy
          cases h1 : typecheckSStmtStep tcCall Γp Γprop Γl st with
          | none => rw [h1] at hTy; cases hTy
          | some Γ1 =>
              rw [h1] at hTy; simp only [Option.some.injEq] at hTy; subst hTy
              simp only [evalSStmtsStep] at hEv
              exact typecheckSStmtStep_sound hHelper Γp Γprop Γl Γ1 hCons s st ret s' hDisj hSt h1 hEv
      | cons st2 tail =>
          rw [hSsEq, hRestEq] at hTy hEv
          simp only [typecheckSStmtsStep] at hTy
          cases h1 : typecheckSStmtStep tcCall Γp Γprop Γl st with
          | none => rw [h1] at hTy; cases hTy
          | some Γ1 =>
              rw [h1] at hTy
              simp only [evalSStmtsStep, Bind.bind, Except.bind] at hEv
              cases he1 : evalSStmtStep callHelper props uc cp s st with
              | error _ => rw [he1] at hEv; cases hEv
              | ok pr =>
                  rcases pr with ⟨r1, s1⟩
                  rw [he1] at hEv
                  obtain ⟨hSt1, hD1⟩ := typecheckSStmtStep_sound hHelper Γp Γprop Γl Γ1 hCons s st r1 s1 hDisj hSt h1 he1
                  exact typecheckSStmtsStep_sound hHelper Γp Γprop Γ1 Γl' hCons s1 (st2 :: tail) ret s' hD1 hSt1 hTy hEv
termination_by (sizeOf ss, 0)
decreasing_by
  all_goals (simp_wf; try subst hSsEq; try subst hRestEq; first | (apply Prod.Lex.left; simp_wf; omega) | (apply Prod.Lex.right; omega))

private theorem runSForLoopStep_sound
    {props uc cp tcCall callHelper}
    (hHelper : HelperCallSoundM props tcCall callHelper)
    (Γp Γprop Γl Γb : TyCtx)
    (hCons : propsTyConsistent props Γprop = true)
    (iv : String) (body : List SStmt)
    (hFreshP : lookupTy Γp iv = none) (hNePre : iv ≠ "txPreimage")
    (hB : typecheckSStmtsStep tcCall ((iv, .bigint) :: Γp) Γprop Γl body = some Γb)
    (count : Nat) (s : SASTState) (cur step : Int) (sFinal : SASTState)
    (hDisj : PreimageDisjoint Γprop s)
    (hSt : STypedState Γp Γprop Γl s)
    (hEv : runSForLoopStep callHelper props uc cp iv body count s cur step = .ok sFinal) :
    STypedState Γp Γprop Γl sFinal ∧ PreimageDisjoint Γprop sFinal := by
  cases count with
  | zero => simp [runSForLoopStep] at hEv; subst hEv; exact ⟨hSt, hDisj⟩
  | succ k =>
      simp only [runSForLoopStep, Bind.bind, Except.bind] at hEv
      let withIter : SASTState := { s with params := (iv, .vBigint cur) :: s.params }
      cases hStep : evalSStmtsStep callHelper props uc cp withIter body with
      | error _ => rw [hStep] at hEv; cases hEv
      | ok pr =>
          rcases pr with ⟨rB, sNext⟩
          rw [hStep] at hEv
          have hIterParams : EnvTyped ((iv, .bigint) :: Γp) withIter.params :=
            envTyped_cons_new_m hSt.paramsOk trivial
          have hDisjIter : PreimageDisjoint Γprop withIter := by
            intro hPre
            unfold SASTState.lookupParam
            simp only [withIter, List.find?_cons, beq_false_of_ne hNePre]
            exact hDisj hPre
          have hStIter : STypedState ((iv, .bigint) :: Γp) Γprop Γl withIter :=
            ⟨hIterParams, hSt.propsOk, hSt.localsOk, hSt.localsClosed⟩
          obtain ⟨hStNext, hDNext⟩ := typecheckSStmtsStep_sound hHelper ((iv, .bigint) :: Γp) Γprop Γl Γb hCons
            withIter body rB sNext hDisjIter hStIter hB hStep
          have hPres := typecheckSStmtsStep_preservesOuter tcCall ((iv, .bigint) :: Γp) Γprop body Γl Γb hB
          let sRestored := SASTState.restoreScope sNext withIter
          let stripped : SASTState := { sRestored with params := sRestored.params.filter (·.fst != iv) }
          have hStrippedParams : EnvTyped Γp stripped.params := by
            intro x τ hx
            have hNe : iv ≠ x := by intro hEq; subst hEq; rw [hFreshP] at hx; cases hx
            have hbp : (iv == x) = false := beq_false_of_ne hNe
            have hLk2 : lookupTy ((iv, .bigint) :: Γp) x = some τ := by
              simp only [lookupTy, List.find?_cons, hbp]; exact hx
            obtain ⟨vp, hvp, hvpt⟩ := hStNext.paramsOk x τ hLk2
            have hF := find?_filter_of_pred_m (·.fst != iv) (·.fst == x) sNext.params (x, vp)
              (find?_pair_of_map_some hvp) (bne_iff_ne.mpr (Ne.symm hNe))
            exact ⟨vp, by simp [stripped, sRestored, SASTState.restoreScope, hF], hvpt⟩
          have hDisjStripped : PreimageDisjoint Γprop stripped := by
            intro hPre
            have hN := hDNext hPre
            have hOrig : sNext.params.find? (·.fst == "txPreimage") = none := by
              unfold SASTState.lookupParam at hN
              cases hO : sNext.params.find? (·.fst == "txPreimage") with
              | none => rfl
              | some _ => simp [hO] at hN
            unfold SASTState.lookupParam
            simp [stripped, sRestored, SASTState.restoreScope, find?_filter_none_of_none_m _ _ sNext.params hOrig]
          have hStStripped : STypedState Γp Γprop Γl stripped :=
            ⟨hStrippedParams, hStNext.propsOk,
             envTyped_restoreScope_m hSt.localsOk (fun x τx hx => hStNext.localsOk x τx (hPres x τx hx)),
             localsClosed_restoreScope_m hSt.localsClosed⟩
          exact runSForLoopStep_sound hHelper Γp Γprop Γl Γb hCons iv body hFreshP hNePre hB k stripped (cur + step) step sFinal hDisjStripped hStStripped hEv
termination_by (sizeOf body, count + 1)
decreasing_by
  all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))
end

private theorem typecheckSStmtsReturnStep_sound
    {props uc cp tcCall callHelper}
    (hHelper : HelperCallSoundM props tcCall callHelper)
    (Γp Γprop : TyCtx)
    (hCons : propsTyConsistent props Γprop = true) :
    ∀ (ss : List SStmt) (Γl : TyCtx) (tout : BaseType) (s : SASTState) (ret : Option Value) (s' : SASTState),
      PreimageDisjoint Γprop s →
      STypedState Γp Γprop Γl s →
      typecheckSStmtsReturnStep tcCall Γp Γprop Γl ss = some tout →
      evalSStmtsStep callHelper props uc cp s ss = .ok (ret, s') →
      (∃ v, ret = some v ∧ ValueHasType v tout) ∧ EnvTyped Γprop s'.props
  | [], _, _, _, _, _, _, _, hTy, _ => by cases hTy
  | [.exprStmt e], Γl, tout, s, ret, s', hDisj, hSt, hTy, hEv => by
      simp only [typecheckSStmtsReturnStep] at hTy
      simp only [evalSStmtsStep, evalSStmtStep, Bind.bind, Except.bind] at hEv
      cases he : evalSExprStep callHelper props uc cp s e with
      | error _ => rw [he] at hEv; cases hEv
      | ok v =>
          rw [he] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv; obtain ⟨rfl, rfl⟩ := hEv
          exact ⟨⟨v, rfl, typecheckSExprStep_sound hHelper hCons hDisj hSt e tout v hTy he⟩, hSt.propsOk⟩
  | [.returnStmt e], Γl, tout, s, ret, s', hDisj, hSt, hTy, hEv => by
      simp only [typecheckSStmtsReturnStep] at hTy
      simp only [evalSStmtsStep, evalSStmtStep, Bind.bind, Except.bind] at hEv
      cases he : evalSExprStep callHelper props uc cp s e with
      | error _ => rw [he] at hEv; cases hEv
      | ok v =>
          rw [he] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv; obtain ⟨rfl, rfl⟩ := hEv
          exact ⟨⟨v, rfl, typecheckSExprStep_sound hHelper hCons hDisj hSt e tout v hTy he⟩, hSt.propsOk⟩
  | [.callMethod nm args], Γl, tout, s, ret, s', hDisj, hSt, hTy, hEv => by
      simp only [typecheckSStmtsReturnStep] at hTy
      cases ha : args.mapM (typecheckSExprStep tcCall Γp Γprop Γl) with
      | none => simp [ha] at hTy
      | some argTys =>
          simp only [ha] at hTy
          cases htc : tcCall Γp Γprop nm argTys with
          | none => simp [htc] at hTy
          | some tout? =>
              cases tout? with
              | none => simp [htc] at hTy
              | some τ0 =>
                  simp only [htc, Option.some.injEq] at hTy; subst hTy
                  simp only [evalSStmtsStep, evalSStmtStep, Bind.bind, Except.bind] at hEv
                  cases hea : evalSExprsStep callHelper props uc cp s args with
                  | error _ => rw [hea] at hEv; cases hEv
                  | ok vs =>
                      rw [hea] at hEv; dsimp only at hEv
                      cases hc : callHelper s nm vs with
                      | error _ => rw [hc] at hEv; cases hEv
                      | ok pr =>
                          rcases pr with ⟨v?, s2⟩
                          rw [hc] at hEv; dsimp only at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv; obtain ⟨rfl, rfl⟩ := hEv
                          have hPW := evalSExprsStep_forall2 args argTys vs
                            (fun e _ => typecheckSExprStep_sound hHelper hCons hDisj hSt e) ha hea
                          obtain ⟨hRet, hSt2, _⟩ := hHelper.sound hCons hDisj hSt htc hPW hc
                          exact ⟨hRet τ0 rfl, hSt2.propsOk⟩
  | [.addOutput sats svs bn], Γl, tout, s, ret, s', hDisj, hSt, hTy, hEv => by
      simp only [typecheckSStmtsReturnStep] at hTy
      cases h1 : typecheckSStmtStep tcCall Γp Γprop Γl (.addOutput sats svs bn) with
      | none => rw [h1] at hTy; cases hTy
      | some Γ1 =>
          rw [h1] at hTy; injection hTy with hEq; subst hEq
          have hEv1 : evalSStmtStep callHelper props uc cp s (.addOutput sats svs bn) = .ok (ret, s') := by
            simpa only [evalSStmtsStep] using hEv
          obtain ⟨hSt', _⟩ := typecheckSStmtStep_sound hHelper Γp Γprop Γl Γ1 hCons s (.addOutput sats svs bn) ret s' hDisj hSt h1 hEv1
          obtain ⟨bs, rfl⟩ : ∃ bs : ByteArray, ret = some (.vBytes bs) := by
            simp only [evalSStmtStep, Bind.bind, Except.bind] at hEv1
            cases he1 : evalSExprStep callHelper props uc cp s sats with
            | error _ => rw [he1] at hEv1; cases hEv1
            | ok satV =>
                rw [he1] at hEv1; dsimp only at hEv1
                cases he2 : evalSExprsStep callHelper props uc cp s svs with
                | error _ => rw [he2] at hEv1; cases hEv1
                | ok svVals =>
                    rw [he2] at hEv1; dsimp only at hEv1
                    cases hN : valueAsNum? satV with
                    | none => rw [hN] at hEv1; cases hEv1
                    | some satI =>
                        rw [hN] at hEv1; dsimp only at hEv1
                        cases hSer : serializeAddOutputValsChecked svVals (props.filter (fun p => !p.readonly)) ByteArray.empty with
                        | error _ => rw [hSer] at hEv1; cases hEv1
                        | ok stateBytes =>
                            rw [hSer] at hEv1; dsimp only at hEv1
                            cases hOut : computeStateOutputChecked cp stateBytes satI (props.any (fun p => !p.readonly)) with
                            | error _ => rw [hOut] at hEv1; cases hEv1
                            | ok outB =>
                                rw [hOut] at hEv1; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv1
                                exact ⟨outB, hEv1.1.symm⟩
          exact ⟨⟨.vBytes bs, rfl, trivial⟩, hSt'.propsOk⟩
  | [.addRawOutput sats sb bn], Γl, tout, s, ret, s', hDisj, hSt, hTy, hEv => by
      simp only [typecheckSStmtsReturnStep] at hTy
      cases h1 : typecheckSStmtStep tcCall Γp Γprop Γl (.addRawOutput sats sb bn) with
      | none => rw [h1] at hTy; cases hTy
      | some Γ1 =>
          rw [h1] at hTy; injection hTy with hEq; subst hEq
          have hEv1 : evalSStmtStep callHelper props uc cp s (.addRawOutput sats sb bn) = .ok (ret, s') := by
            simpa only [evalSStmtsStep] using hEv
          obtain ⟨hSt', _⟩ := typecheckSStmtStep_sound hHelper Γp Γprop Γl Γ1 hCons s (.addRawOutput sats sb bn) ret s' hDisj hSt h1 hEv1
          obtain ⟨bs, rfl⟩ : ∃ bs : ByteArray, ret = some (.vBytes bs) := by
            simp only [evalSStmtStep, Bind.bind, Except.bind] at hEv1
            cases he1 : evalSExprStep callHelper props uc cp s sats with
            | error _ => rw [he1] at hEv1; cases hEv1
            | ok satV =>
                rw [he1] at hEv1; dsimp only at hEv1
                cases he2 : evalSExprStep callHelper props uc cp s sb with
                | error _ => rw [he2] at hEv1; cases hEv1
                | ok sbV =>
                    rw [he2] at hEv1; dsimp only at hEv1
                    cases hN : valueAsNum? satV with
                    | none => rw [hN] at hEv1; cases hEv1
                    | some satI =>
                        cases hBs : sbV.asBytes? with
                        | none => rw [hN, hBs] at hEv1; cases hEv1
                        | some sbB =>
                            rw [hN, hBs] at hEv1; dsimp only at hEv1
                            cases hOut : buildRawOutputChecked satI sbB with
                            | error _ => rw [hOut] at hEv1; cases hEv1
                            | ok outB =>
                                rw [hOut] at hEv1; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv1
                                exact ⟨outB, hEv1.1.symm⟩
          exact ⟨⟨.vBytes bs, rfl, trivial⟩, hSt'.propsOk⟩
  | [.addDataOutput sats sb bn], Γl, tout, s, ret, s', hDisj, hSt, hTy, hEv => by
      simp only [typecheckSStmtsReturnStep] at hTy
      cases h1 : typecheckSStmtStep tcCall Γp Γprop Γl (.addDataOutput sats sb bn) with
      | none => rw [h1] at hTy; cases hTy
      | some Γ1 =>
          rw [h1] at hTy; injection hTy with hEq; subst hEq
          have hEv1 : evalSStmtStep callHelper props uc cp s (.addDataOutput sats sb bn) = .ok (ret, s') := by
            simpa only [evalSStmtsStep] using hEv
          obtain ⟨hSt', _⟩ := typecheckSStmtStep_sound hHelper Γp Γprop Γl Γ1 hCons s (.addDataOutput sats sb bn) ret s' hDisj hSt h1 hEv1
          obtain ⟨bs, rfl⟩ : ∃ bs : ByteArray, ret = some (.vBytes bs) := by
            simp only [evalSStmtStep, Bind.bind, Except.bind] at hEv1
            cases he1 : evalSExprStep callHelper props uc cp s sats with
            | error _ => rw [he1] at hEv1; cases hEv1
            | ok satV =>
                rw [he1] at hEv1; dsimp only at hEv1
                cases he2 : evalSExprStep callHelper props uc cp s sb with
                | error _ => rw [he2] at hEv1; cases hEv1
                | ok sbV =>
                    rw [he2] at hEv1; dsimp only at hEv1
                    cases hN : valueAsNum? satV with
                    | none => rw [hN] at hEv1; cases hEv1
                    | some satI =>
                        cases hBs : sbV.asBytes? with
                        | none => rw [hN, hBs] at hEv1; cases hEv1
                        | some sbB =>
                            rw [hN, hBs] at hEv1; dsimp only at hEv1
                            cases hOut : buildRawOutputChecked satI sbB with
                            | error _ => rw [hOut] at hEv1; cases hEv1
                            | ok outB =>
                                rw [hOut] at hEv1; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv1
                                exact ⟨outB, hEv1.1.symm⟩
          exact ⟨⟨.vBytes bs, rfl, trivial⟩, hSt'.propsOk⟩
  | [.ifOutput cond thn els bn], Γl, tout, s, ret, s', hDisj, hSt, hTy, hEv => by
      simp only [typecheckSStmtsReturnStep] at hTy
      cases h1 : typecheckSStmtStep tcCall Γp Γprop Γl (.ifOutput cond thn els bn) with
      | none => rw [h1] at hTy; cases hTy
      | some Γ1 =>
          rw [h1] at hTy; injection hTy with hEq; subst hEq
          have hEv1 : evalSStmtStep callHelper props uc cp s (.ifOutput cond thn els bn) = .ok (ret, s') := by
            simpa only [evalSStmtsStep] using hEv
          obtain ⟨hSt', _⟩ := typecheckSStmtStep_sound hHelper Γp Γprop Γl Γ1 hCons s (.ifOutput cond thn els bn) ret s' hDisj hSt h1 hEv1
          simp only [typecheckSStmtStep] at h1
          split at h1
          · rename_i hG
            simp only [Bool.and_eq_true] at hG
            simp only [evalSStmtStep, Bind.bind, Except.bind] at hEv1
            cases hc : evalSExprStep callHelper props uc cp s cond with
            | error _ => rw [hc] at hEv1; cases hEv1
            | ok cv =>
                rw [hc] at hEv1; dsimp only at hEv1
                cases cv with
                | vBigint _ | vBytes _ | vOpaque _ | vThis => cases hEv1
                | vBool b =>
                    cases b with
                    | true =>
                        cases hB : evalSStmtsStep callHelper props uc cp s thn with
                        | error _ => rw [hB] at hEv1; cases hEv1
                        | ok pr =>
                            rcases pr with ⟨rB, s2⟩
                            rw [hB] at hEv1; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv1; obtain ⟨rfl, _⟩ := hEv1
                            cases hHas : hasAnyOutputSStmts thn with
                            | false => exact ⟨⟨.vBytes ByteArray.empty, by simp, trivial⟩, hSt'.propsOk⟩
                            | true =>
                                obtain ⟨bs, rfl⟩ := evalSStmtsStep_ifOutput_bytes thn s rB s2 hG.1.2 hHas hB
                                exact ⟨⟨.vBytes bs, by simp, trivial⟩, hSt'.propsOk⟩
                    | false =>
                        cases hB : evalSStmtsStep callHelper props uc cp s els with
                        | error _ => rw [hB] at hEv1; cases hEv1
                        | ok pr =>
                            rcases pr with ⟨rB, s2⟩
                            rw [hB] at hEv1; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv1; obtain ⟨rfl, _⟩ := hEv1
                            cases hHas : hasAnyOutputSStmts els with
                            | false => exact ⟨⟨.vBytes ByteArray.empty, by simp, trivial⟩, hSt'.propsOk⟩
                            | true =>
                                obtain ⟨bs, rfl⟩ := evalSStmtsStep_ifOutput_bytes els s rB s2 hG.2 hHas hB
                                exact ⟨⟨.vBytes bs, by simp, trivial⟩, hSt'.propsOk⟩
          · cases h1
  | [.varDecl _ _], _, _, _, _, _, _, _, hTy, _ => by cases hTy
  | [.assign _ _], _, _, _, _, _, _, _, hTy, _ => by cases hTy
  | [.updateProp _ _], _, _, _, _, _, _, _, hTy, _ => by cases hTy
  | [.assert _], _, _, _, _, _, _, _, hTy, _ => by cases hTy
  | [.ifStmt _ _ _], _, _, _, _, _, _, _, hTy, _ => by cases hTy
  | [.forLoop _ _ _ _ _], _, _, _, _, _, _, _, hTy, _ => by cases hTy
  | [.deserializeState _], _, _, _, _, _, _, _, hTy, _ => by cases hTy
  | st :: st2 :: rest, Γl, tout, s, ret, s', hDisj, hSt, hTy, hEv => by
      simp only [typecheckSStmtsReturnStep] at hTy
      cases h1 : typecheckSStmtStep tcCall Γp Γprop Γl st with
      | none => rw [h1] at hTy; cases hTy
      | some Γ1 =>
          rw [h1] at hTy
          simp only [evalSStmtsStep, Bind.bind, Except.bind] at hEv
          cases he1 : evalSStmtStep callHelper props uc cp s st with
          | error _ => rw [he1] at hEv; cases hEv
          | ok pr =>
              rcases pr with ⟨r1, s1⟩
              rw [he1] at hEv
              obtain ⟨hSt1, hD1⟩ := typecheckSStmtStep_sound hHelper Γp Γprop Γl Γ1 hCons s st r1 s1 hDisj hSt h1 he1
              exact typecheckSStmtsReturnStep_sound hHelper Γp Γprop hCons (st2 :: rest) Γ1 tout s1 ret s' hD1 hSt1 hTy hEv

/-! ## 5. Helper-Context Lemmas & Induction Over Arbitrary Call Depth `fuel` -/

private theorem propsTyConsistent_helperPropTyCtxM (props : List ANFProperty) (Γp Γprop : TyCtx)
    (hCons : propsTyConsistent props Γprop = true) :
    propsTyConsistent props (helperPropTyCtxM props Γp Γprop) = true := by
  unfold helperPropTyCtxM
  split
  · rename_i hCond
    simp only [Bool.and_eq_true, Bool.not_eq_true'] at hCond
    have hNotAny : ∀ p ∈ props, p.name ≠ "txPreimage" := by
      intro p hp hEq
      have hT : props.any (·.name == "txPreimage") = true :=
        List.any_eq_true.mpr ⟨p, hp, beq_iff_eq.mpr hEq⟩
      rw [hT] at hCond; cases hCond.1.1
    unfold propsTyConsistent at hCons ⊢
    rw [List.all_eq_true] at hCons ⊢
    intro p hp
    have hNe : "txPreimage" ≠ p.name := Ne.symm (hNotAny p hp)
    have hLk : lookupTy (("txPreimage", .bytes) :: Γprop) p.name = lookupTy Γprop p.name := by
      simp [lookupTy, beq_false_of_ne hNe]
    rw [hLk]; exact hCons p hp
  · exact hCons

private theorem envTyped_calleeProps_m
    (props : List ANFProperty) {Γp Γprop : TyCtx} {s : SASTState}
    (hDisj : PreimageDisjoint Γprop s)
    (hParamsOk : EnvTyped Γp s.params) (hPropsOk : EnvTyped Γprop s.props) :
    EnvTyped (helperPropTyCtxM props Γp Γprop)
      (if !(props.any (·.name == "txPreimage")) then
        match s.lookupParam "txPreimage" with
        | some preV => ("txPreimage", preV) :: s.props
        | none => s.props
       else s.props) := by
  unfold helperPropTyCtxM
  by_cases hAny : props.any (·.name == "txPreimage") = true
  · simp [hAny, hPropsOk]
  · have hAnyF : props.any (·.name == "txPreimage") = false := Bool.eq_false_iff.mpr hAny
    simp only [hAnyF, Bool.not_false, Bool.true_and, ↓reduceIte]
    cases hLkG : lookupTy Γprop "txPreimage" with
    | some τg =>
        have hParNone : s.lookupParam "txPreimage" = none := hDisj (by simp [hLkG])
        simp [hParNone, hPropsOk]
    | none =>
        simp only [beq_self_eq_true, Bool.and_true]
        cases hLkP : lookupTy Γp "txPreimage" with
        | none =>
            simp only [show (none == some BaseType.bytes) = false from rfl, Bool.false_eq_true, ↓reduceIte]
            cases hPar : s.lookupParam "txPreimage" with
            | none => exact hPropsOk
            | some preV =>
                intro x τx hx
                have hNe : "txPreimage" ≠ x := by intro hEq; subst hEq; rw [hLkG] at hx; cases hx
                obtain ⟨v', hv', hvt⟩ := hPropsOk x τx hx
                exact ⟨v', by rw [List.find?_cons]; simp [beq_false_of_ne hNe, hv'], hvt⟩
        | some τp =>
            cases τp with
            | bigint | bool =>
                simp only [Option.some.injEq, reduceCtorEq, beq_iff_eq, ↓reduceIte]
                cases hPar : s.lookupParam "txPreimage" with
                | none => exact hPropsOk
                | some preV =>
                    intro x τx hx
                    have hNe : "txPreimage" ≠ x := by intro hEq; subst hEq; rw [hLkG] at hx; cases hx
                    obtain ⟨v', hv', hvt⟩ := hPropsOk x τx hx
                    exact ⟨v', by rw [List.find?_cons]; simp [beq_false_of_ne hNe, hv'], hvt⟩
            | bytes =>
                simp only [beq_self_eq_true, ↓reduceIte]
                obtain ⟨preV, hPreV, hPreTy⟩ := hParamsOk "txPreimage" .bytes hLkP
                have hP : s.lookupParam "txPreimage" = some preV := hPreV
                rw [hP]
                exact envTyped_cons_new_m hPropsOk hPreTy

private theorem envTyped_restoreProps_m
    (props : List ANFProperty) {Γp Γprop : TyCtx} {s : SASTState} {outProps : List (String × Value)}
    (hDisj : PreimageDisjoint Γprop s)
    (hOutOk : EnvTyped (helperPropTyCtxM props Γp Γprop) outProps) :
    EnvTyped Γprop
      (if (!(props.any (·.name == "txPreimage")) && (s.lookupParam "txPreimage").isSome) then
        outProps.filter (·.fst != "txPreimage")
      else outProps) := by
  have hBase : EnvTyped Γprop outProps := by
    unfold helperPropTyCtxM at hOutOk
    split at hOutOk
    · rename_i hCond
      simp only [Bool.and_eq_true, beq_iff_eq] at hCond
      intro x τx hx
      have hNe : "txPreimage" ≠ x := by intro hEq; subst hEq; rw [hCond.2] at hx; cases hx
      exact hOutOk x τx (by simp only [lookupTy, List.find?_cons, beq_false_of_ne hNe]; exact hx)
    · exact hOutOk
  split
  · rename_i hAdded
    simp only [Bool.and_eq_true] at hAdded
    have hLkNone : lookupTy Γprop "txPreimage" = none := by
      cases hG : lookupTy Γprop "txPreimage" with
      | none => rfl
      | some _ =>
          have hPN := hDisj (by simp [hG])
          rw [hPN] at hAdded; simp at hAdded
    intro x τx hx
    have hNe : "txPreimage" ≠ x := by intro hEq; subst hEq; rw [hLkNone] at hx; cases hx
    obtain ⟨v', hv', hvt⟩ := hBase x τx hx
    have hF := find?_filter_of_pred_m (·.fst != "txPreimage") (·.fst == x) outProps (x, v')
      (find?_pair_of_map_some hv') (bne_iff_ne.mpr (Ne.symm hNe))
    exact ⟨v', by simp [hF], hvt⟩
  · exact hBase

private theorem envTyped_zip_params_m :
    ∀ (ps : List ANFParam) (argTys : List BaseType) (vs : List Value),
      checkArgTypesMatch argTys ps = true →
      AllPairwise ValueHasType vs argTys →
      EnvTyped (paramsToTyCtx ps) ((ps.map (·.name)).zip vs)
  | [], [], [], _, .nil => fun _ _ h => by simp [paramsToTyCtx, lookupTy] at h
  | p :: ps, τ :: τs, v :: vs, hMatch, .cons hv hRest => by
      simp only [checkArgTypesMatch, beq_iff_eq, List.map_cons, List.cons.injEq] at hMatch
      obtain ⟨hTyEq, hMatchR⟩ := hMatch
      rw [hTyEq] at hv
      have hRec := envTyped_zip_params_m ps τs vs (by simp [checkArgTypesMatch, hMatchR]) hRest
      exact envTyped_cons_new_m hRec hv
  | [], _ :: _, _, hMatch, _ => by simp [checkArgTypesMatch] at hMatch
  | _ :: _, [], _, hMatch, _ => by simp [checkArgTypesMatch] at hMatch
  | _ :: _, _ :: _, [], _, hPW => by cases hPW

private theorem zip_params_no_preimage :
    ∀ (ps : List ANFParam) (vs : List Value),
      ps.all (·.name != "txPreimage") = true →
      (((ps.map (·.name)).zip vs).find? (·.fst == "txPreimage")).map (·.snd) = none
  | [], _, _ => rfl
  | _ :: _, [], _ => rfl
  | p :: ps, v :: vs, hAll => by
      simp only [List.all_cons, Bool.and_eq_true, bne_iff_ne] at hAll
      simp only [List.map_cons, List.zip_cons_cons, List.find?_cons, beq_false_of_ne hAll.1]
      exact zip_params_no_preimage ps vs hAll.2

private theorem helperCallSoundM_fail (props : List ANFProperty) :
    HelperCallSoundM props (fun _ _ _ _ => none) failHelperCall :=
  ⟨fun _ _ _ hTy _ _ => by cases hTy⟩

private theorem tcHelperCallBody_sound
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray) (methods : List SMethodAST)
    {innerOracle : HelperCallOracle}
    {innerHelper : SASTState → String → List Value → EvalResult (Option Value × SASTState)}
    (hInner : HelperCallSoundM props innerOracle innerHelper) :
    HelperCallSoundM props
      (tcHelperCallBody props methods innerOracle)
      (evalMethodCallSASTBody props uc cp methods innerHelper) := by
  refine ⟨fun {Γp Γprop Γl nm argTys tout? s s' vs ret?} hCons hDisj hSt hTy hPW hEv => ?_⟩
  simp only [tcHelperCallBody] at hTy
  cases hLk : lookupSMethod methods nm with
  | none => rw [hLk] at hTy; cases hTy
  | some callee =>
      rw [hLk] at hTy; dsimp only at hTy
      split at hTy
      · rename_i hCond
        simp only [Bool.and_eq_true] at hCond
        obtain ⟨hMatch, hNoPre⟩ := hCond
        unfold evalMethodCallSASTBody at hEv
        simp only [hLk, Bind.bind, Except.bind] at hEv
        split at hEv
        · cases hEv
        · let calleeProps :=
            if !(props.any (·.name == "txPreimage")) then
              match s.lookupParam "txPreimage" with
              | some preV => ("txPreimage", preV) :: s.props
              | none => s.props
            else s.props
          let calleeState : SASTState :=
            { params := (callee.params.map (·.name)).zip vs
              props := calleeProps, locals := [], outputs := s.outputs, txCtx := s.txCtx }
          cases hBody : evalSStmtsStep innerHelper props uc cp calleeState callee.body with
          | error _ => rw [hBody] at hEv; cases hEv
          | ok pr =>
              rcases pr with ⟨v?, calleeOut⟩
              rw [hBody] at hEv; dsimp only at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv
              obtain ⟨rfl, rfl⟩ := hEv
              have hCalCons := propsTyConsistent_helperPropTyCtxM props Γp Γprop hCons
              have hCalDisj : PreimageDisjoint (helperPropTyCtxM props Γp Γprop) calleeState :=
                fun _ => zip_params_no_preimage callee.params vs hNoPre
              have hCalSt : STypedState (paramsToTyCtx callee.params)
                  (helperPropTyCtxM props Γp Γprop) [] calleeState :=
                ⟨envTyped_zip_params_m callee.params argTys vs hMatch hPW,
                 envTyped_calleeProps_m props hDisj hSt.paramsOk hSt.propsOk,
                 fun _ _ h => by simp [lookupTy] at h,
                 fun _ _ => rfl⟩
              cases hRetTy : typecheckSStmtsReturnStep innerOracle
                  (paramsToTyCtx callee.params) (helperPropTyCtxM props Γp Γprop) [] callee.body with
              | some τ =>
                  rw [hRetTy] at hTy; dsimp only at hTy; injection hTy with hEq; subst hEq
                  obtain ⟨hRet, hPr⟩ := typecheckSStmtsReturnStep_sound hInner
                    (paramsToTyCtx callee.params) (helperPropTyCtxM props Γp Γprop) hCalCons
                    callee.body [] τ calleeState v? calleeOut hCalDisj hCalSt hRetTy hBody
                  refine ⟨fun τ1 h1 => by injection h1 with h2; subst h2; exact hRet,
                    ⟨hSt.paramsOk, envTyped_restoreProps_m props hDisj hPr, hSt.localsOk, hSt.localsClosed⟩,
                    hDisj⟩
              | none =>
                  rw [hRetTy] at hTy; dsimp only at hTy
                  cases hStmtsTy : typecheckSStmtsStep innerOracle
                      (paramsToTyCtx callee.params) (helperPropTyCtxM props Γp Γprop) [] callee.body with
                  | none => rw [hStmtsTy] at hTy; cases hTy
                  | some Γf =>
                      rw [hStmtsTy] at hTy; dsimp only at hTy; injection hTy with hEq; subst hEq
                      obtain ⟨hOutSt, _⟩ := typecheckSStmtsStep_sound hInner
                        (paramsToTyCtx callee.params) (helperPropTyCtxM props Γp Γprop) [] Γf hCalCons
                        calleeState callee.body v? calleeOut hCalDisj hCalSt hStmtsTy hBody
                      exact ⟨(fun _ h => by cases h),
                        ⟨hSt.paramsOk, envTyped_restoreProps_m props hDisj hOutSt.propsOk, hSt.localsOk, hSt.localsClosed⟩,
                        hDisj⟩
      · cases hTy

/-- **Wave 46a Headline Theorem 1 (Core Inductive Soundness of `tcHelperCallFuel` at Arbitrary Depth):** -/
theorem tcHelperCallFuel_sound
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray) (methods : List SMethodAST) :
    ∀ (fuel : Nat),
      HelperCallSoundM props
        (tcHelperCallFuel props methods fuel)
        (evalMethodCallSASTFuel props uc cp methods fuel) := by
  intro fuel
  induction fuel with
  | zero =>
      exact tcHelperCallBody_sound props uc cp methods (helperCallSoundM_fail props)
  | succ k ih =>
      exact tcHelperCallBody_sound props uc cp methods ih

/-! ## 6. Headline Soundness Theorems (Arbitrary Call Depth `fuel`) -/

/-- **Wave 46a Headline Theorem 2 (Arbitrary-Depth Stateful Expression Type Soundness):** -/
theorem typecheckSExprM_sound
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray) (methods : List SMethodAST)
    (fuel : Nat) {Γp Γprop Γl : TyCtx} {s : SASTState}
    (hCons : propsTyConsistent props Γprop = true)
    (hDisj : PreimageDisjoint Γprop s)
    (hSt : STypedState Γp Γprop Γl s)
    (e : SExpr) (τ : BaseType) (v : Value)
    (hTy : typecheckSExprM props methods fuel Γp Γprop Γl e = some τ)
    (hEv : evalSExprFuel props uc cp methods fuel s e = .ok v) :
    ValueHasType v τ := by
  cases fuel with
  | zero =>
      exact typecheckSExprStep_sound (helperCallSoundM_fail props) hCons hDisj hSt e τ v hTy hEv
  | succ k =>
      exact typecheckSExprStep_sound (tcHelperCallFuel_sound props uc cp methods k) hCons hDisj hSt e τ v hTy hEv

/-- **Wave 46a Headline Theorem 3 (Arbitrary-Depth Stateful Statement List Type Soundness):** -/
theorem typecheckSStmtsM_sound
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray) (methods : List SMethodAST)
    (fuel : Nat) (Γp Γprop Γl Γl' : TyCtx)
    (hCons : propsTyConsistent props Γprop = true)
    (s : SASTState) (ss : List SStmt) (ret : Option Value) (s' : SASTState)
    (hDisj : PreimageDisjoint Γprop s)
    (hSt : STypedState Γp Γprop Γl s)
    (hTy : typecheckSStmtsM props methods fuel Γp Γprop Γl ss = some Γl')
    (hEv : evalSStmtsFuel props uc cp methods fuel s ss = .ok (ret, s')) :
    STypedState Γp Γprop Γl' s' := by
  cases fuel with
  | zero =>
      exact (typecheckSStmtsStep_sound (helperCallSoundM_fail props) Γp Γprop Γl Γl' hCons s ss ret s' hDisj hSt hTy hEv).1
  | succ k =>
      exact (typecheckSStmtsStep_sound (tcHelperCallFuel_sound props uc cp methods k) Γp Γprop Γl Γl' hCons s ss ret s' hDisj hSt hTy hEv).1

/-- **Wave 46a Headline Theorem 4 (Well-Typed Stateful Method Soundness at Arbitrary Helper Depth):** -/
theorem typecheckSMethodStrictM_sound
    (c : SContractAST) (m : SMethodAST) (fuel : Nat)
    (uc : Bool) (cp : ByteArray) (Γl' : TyCtx)
    (params props : List (String × Value)) (outputs : List Output)
    (ret : Option Value) (s' : SASTState) {initTxCtx : ByteArray}
    (hNoPreProp : c.properties.any (·.name == "txPreimage") = false)
    (hTy : typecheckSMethodStrictM c m fuel = some Γl')
    (hTyParams : EnvTyped (paramsToTyCtx (effectiveStatefulParams m)) params)
    (hTyProps : EnvTyped (statefulPropsToTyCtx c.properties) props)
    (hEv : evalStatefulMethodASTFuel fuel c uc cp m params props outputs initTxCtx = .ok (ret, s')) :
    STypedState (paramsToTyCtx (effectiveStatefulParams m)) (statefulPropsToTyCtx c.properties) Γl' s' := by
  unfold typecheckSMethodStrictM at hTy
  dsimp only at hTy
  split at hTy
  · rename_i hCons
    have hDisj0 : PreimageDisjoint (statefulPropsToTyCtx c.properties) { params, props, locals := [], outputs, txCtx := initTxCtx } := by
      intro hSome
      have hNone : lookupTy (statefulPropsToTyCtx c.properties) "txPreimage" = none := by
        have hGo : ∀ ps : List ANFProperty, ps.any (·.name == "txPreimage") = false →
            lookupTy (statefulPropsToTyCtx ps) "txPreimage" = none := by
          intro ps; induction ps with
          | nil => intro _; rfl
          | cons p ps ih =>
              intro hA
              simp only [List.any_cons, Bool.or_eq_false_iff] at hA
              simp only [statefulPropsToTyCtx, List.map_cons, lookupTy, List.find?_cons, hA.1]
              exact ih hA.2
        exact hGo c.properties hNoPreProp
      rw [hNone] at hSome; cases hSome
    have hSt0 : STypedState (paramsToTyCtx (effectiveStatefulParams m)) (statefulPropsToTyCtx c.properties) []
        { params, props, locals := [], outputs, txCtx := initTxCtx } :=
      ⟨hTyParams, hTyProps, fun _ _ h => by simp [lookupTy] at h, fun _ _ => rfl⟩
    exact typecheckSStmtsM_sound c.properties uc cp c.methods fuel
      (paramsToTyCtx (effectiveStatefulParams m)) (statefulPropsToTyCtx c.properties) [] Γl'
      hCons { params, props, locals := [], outputs, txCtx := initTxCtx } (expandStatefulBodyWith c.methods m) ret s'
      hDisj0 hSt0 hTy hEv
  · cases hTy

/-- **Wave 46a Headline Theorem 5 (No Type Error on Well-Typed Stateful `assert` at Arbitrary Helper Depth):** -/
theorem wellTyped_stateful_methodCall_no_typeError
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray) (methods : List SMethodAST)
    (fuel : Nat) {Γp Γprop Γl : TyCtx} {s : SASTState} {cond : SExpr} {v : Value}
    (hCons : propsTyConsistent props Γprop = true)
    (hDisj : PreimageDisjoint Γprop s)
    (hSt : STypedState Γp Γprop Γl s)
    (hTy : typecheckSExprM props methods fuel Γp Γprop Γl cond = some .bool)
    (hEv : evalSExprFuel props uc cp methods fuel s cond = .ok v) :
    ∃ b : Bool, v = .vBool b := by
  have hv := typecheckSExprM_sound props uc cp methods fuel hCons hDisj hSt cond .bool v hTy hEv
  cases v with
  | vBool b => exact ⟨b, rfl⟩
  | vBigint _ | vBytes _ | vOpaque _ | vThis => exact False.elim hv

/-! ## 7. Kernel Anti-Vacuity `#guard` Witnesses (2-Level Nested Stateful Private Helpers!) -/

/-- A 2-level nested stateful private helper contract:
`bump` (public) calls `applyStep` (private, level 1, void mutator), which calls
`computeDelta` (private, level 2, value-returning) and updates `this.count`!
- Rejected by 1-level `typecheckSContractStrict` (`== false`),
- Accepted by Wave 46a fuel-bounded `typecheckSContractStrictM` (`== true`)! -/
private def sampleTwoLevelStatefulContract : SContractAST :=
  { contractName := "TwoLevelStatefulHelpers"
    properties :=
      [ { name := "count", type := .bigint, readonly := false, initialValue := some (.int 0) }
      , { name := "limit", type := .bigint, readonly := true, initialValue := some (.int 100) } ]
    methods :=
      [ { name := "computeDelta"
          params := [{ name := "x", type := .bigint }]
          body :=
            [ .assert (.binOp ">" (.var "x") (.intLit 0) none)
            , .returnStmt (.binOp "+" (.var "x") (.intLit 1) none) ]
          isPublic := false
          continuation := .manual }
      , { name := "applyStep"
          params := [{ name := "step", type := .bigint }]
          body :=
            [ .varDecl "d" (.methodCall "computeDelta" [.var "step"])
            , .varDecl "next" (.binOp "+" (.prop "count") (.var "d") none)
            , .assert (.binOp "<=" (.var "next") (.prop "limit") none)
            , .updateProp "count" (.var "next") ]
          isPublic := false
          continuation := .manual }
      , { name := "bump"
          params := [{ name := "step", type := .bigint }]
          body :=
            [ .callMethod "applyStep" [.var "step"] ]
          isPublic := true
          continuation := .autoSingleForkId } ] }

-- 1-level `StatefulPass3Verify.typecheckSContractStrict` rejects 2-level nested helpers:
#guard typecheckSContractStrict sampleTwoLevelStatefulContract == false
-- Wave 46a `typecheckSContractStrictM` (fuel = 8) certifies 2-level nested stateful helpers:
#guard typecheckSContractStrictM sampleTwoLevelStatefulContract == true

-- Negative guard: a type mismatch inside the 2nd-level private helper (`updateProp` with `bool`)
-- is cleanly caught and rejected by `typecheckSContractStrictM`:
private def badTwoLevelStatefulContract : SContractAST :=
  { sampleTwoLevelStatefulContract with
    methods :=
      [ { name := "computeDelta"
          params := [{ name := "x", type := .bigint }]
          body := [ .returnStmt (.boolLit true) ]
          isPublic := false
          continuation := .manual }
      , { name := "applyStep"
          params := [{ name := "step", type := .bigint }]
          body :=
            [ .varDecl "d" (.methodCall "computeDelta" [.var "step"])
            , .updateProp "count" (.var "d") ]
          isPublic := false
          continuation := .manual }
      , { name := "bump"
          params := [{ name := "step", type := .bigint }]
          body := [ .callMethod "applyStep" [.var "step"] ]
          isPublic := true
          continuation := .autoSingleForkId } ] }

#guard typecheckSContractStrictM badTwoLevelStatefulContract == false

-- Also verify 100% backward compatibility on all 6 flagship stateful contracts from `StatefulPass3Verify`:
#guard typecheckSContractStrictM astStatefulCounterSingle == true
#guard typecheckSContractStrictM astStatefulCounterWithChange == true
#guard typecheckSContractStrictM astStatefulCounterIf == true
#guard typecheckSContractStrictM astStatefulCounterDispatch2 == true
#guard typecheckSContractStrictM astStatefulC20ArraySet == true
#guard typecheckSContractStrictM astStatefulPrivateHelperHeight == true

/-! ## 8. Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms tcHelperCallFuel_sound
#audit_axioms typecheckSExprM_sound
#audit_axioms typecheckSStmtsM_sound
#audit_axioms typecheckSMethodStrictM_sound
#audit_axioms wellTyped_stateful_methodCall_no_typeError

end RunarVerification.Frontend.StatefulPass3MethodsVerify
