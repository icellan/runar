/-
  RunarVerification/Frontend/Eval.lean

  Wave 9: Direct Big-Step Operational Semantics for the Core Rúnar AST.

  Evaluates Rúnar AST expressions, statements, bounded `for` loops, and
  arbitrary-depth private method calls directly on AST syntax — WITHOUT
  lowering to ANF — sharing only the primitive value domain (`Value`),
  operator semantics (`evalBinOp`, `evalUnaryOp`), and builtin calls
  (`callBuiltin?`) with `ANF.Eval`.

  Zero axioms, zero `native_decide`, zero `sorry`.
-/

import RunarVerification.Frontend.AST
import RunarVerification.ANF.Eval.NestedCall

namespace RunarVerification.Frontend

open RunarVerification.ANF
open RunarVerification.ANF.Eval

/-- Runtime state of direct AST evaluation (stateless contracts). -/
structure ASTState where
  params : List (String × Value) := []
  props  : List (String × Value) := []
  locals : List (String × Value) := []
  txCtx  : ByteArray := ByteArray.empty
  deriving Inhabited

def ASTState.lookupParam (s : ASTState) (nm : String) : Option Value :=
  (s.params.find? (·.fst == nm)).map Prod.snd

def ASTState.lookupProp (s : ASTState) (nm : String) : Option Value :=
  (s.props.find? (·.fst == nm)).map Prod.snd

def ASTState.lookupLocal (s : ASTState) (nm : String) : Option Value :=
  (s.locals.find? (·.fst == nm)).map Prod.snd

def ASTState.setLocal (s : ASTState) (nm : String) (v : Value) : ASTState :=
  { s with locals := (nm, v) :: s.locals }

/-- Restore lexical block scope at block exit of `ifStmt` / `forLoop`: keep every
updated value of locals that already existed in `before`, while discarding
block-scoped locals declared inside the block. -/
def ASTState.restoreScope (after before : ASTState) : ASTState :=
  { after with locals := after.locals.filter (fun kv => (before.lookupLocal kv.1).isSome) }

/-- Bind call arguments positionally to callee parameter names (exact match with
`ANF.Eval.bindCallArgs`). -/
def bindASTArgs : List Value → List String → List (String × Value)
  | [], _ => []
  | _ :: _, [] => []
  | v :: vs, p :: ps => (p, v) :: bindASTArgs vs ps

/-- Helper matching `ANF.Eval.evalValue` for `.arrayLiteral` directly. -/
def astArrayVal (vs : List Value) : Value :=
  let bs := vs.mapIdx (fun i v => (tempName i, v))
  let refs := vs.mapIdx (fun i _ => tempName i)
  match ANF.Eval.evalValue { bindings := bs } (.arrayLiteral refs) with
  | .ok (v, _) => v
  | .error _ => .vOpaque ByteArray.empty

mutual
/-- Evaluate an AST expression directly under fuel `fuel` (for nested private
method calls). Pure: does not mutate `ASTState`. -/
def evalExprFuel (methods : List MethodAST) :
    Nat → ASTState → Expr → EvalResult Value
  | _, _, .intLit i => .ok (.vBigint i)
  | _, _, .boolLit b => .ok (.vBool b)
  | _, _, .bytesLit bs => .ok (.vBytes bs)
  | _, s, .var nm =>
      match s.lookupLocal nm with
      | some v => .ok v
      | none =>
          match s.lookupParam nm with
          | some v => .ok v
          | none => .error (.unboundName nm)
  | _, s, .prop nm =>
      match s.lookupProp nm with
      | some v => .ok v
      | none => .error (.unboundProperty nm)
  | fuel, s, .binOp op l r rt => do
      let lv ← evalExprFuel methods fuel s l
      let rv ← evalExprFuel methods fuel s r
      evalBinOp op lv rv rt
  | fuel, s, .unaryOp op o rt => do
      let ov ← evalExprFuel methods fuel s o
      evalUnaryOp op ov rt
  | fuel, s, .call func args => do
      let vs ← evalExprsFuel methods fuel s args
      match ← callBuiltin? func vs s.txCtx with
      | some v => .ok v
      | none => .error (.unsupported s!"call {func}")
  | 0, _, .methodCall method _ =>
      .error (.unsupported s!"method_call: budget exhausted for {method}")
  | fuel + 1, s, .methodCall method args => do
      let vs ← evalExprsFuel methods (fuel + 1) s args
      match lookupMethodAST methods method with
      | none => .error (.unsupported s!"method_call: unresolved method {method}")
      | some m =>
          let bp := bindASTArgs vs (m.params.map (·.name))
          let calleeState : ASTState := { params := bp, props := s.props, locals := [], txCtx := s.txCtx }
          let (retOpt, _) ← evalStmtsFuel methods fuel calleeState m.body
          match retOpt with
          | some v => .ok v
          | none => .ok (.vBool true)
  | fuel, s, .ternary c t e => do
      let cv ← evalExprFuel methods fuel s c
      match cv with
      | .vBool true => evalExprFuel methods fuel s t
      | .vBool false => evalExprFuel methods fuel s e
      | _ => .error (.typeError "if condition must be bool")
  | fuel, s, .arrayLit elems => do
      let vs ← evalExprsFuel methods fuel s elems
      .ok (astArrayVal vs)
termination_by fuel _ e => (fuel, sizeOf e, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

def evalExprsFuel (methods : List MethodAST) :
    Nat → ASTState → List Expr → EvalResult (List Value)
  | _, _, [] => .ok []
  | fuel, s, e :: es => do
      let v ← evalExprFuel methods fuel s e
      let vs ← evalExprsFuel methods fuel s es
      .ok (v :: vs)
termination_by fuel _ es => (fuel, sizeOf es, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

/-- Evaluate a single AST statement, returning `(optionalReturnVal, nextState)`. -/
def evalStmtFuel (methods : List MethodAST) :
    Nat → ASTState → Stmt → EvalResult (Option Value × ASTState)
  | fuel, s, .varDecl nm init => do
      let v ← evalExprFuel methods fuel s init
      .ok (none, s.setLocal nm v)
  | fuel, s, .assign nm val => do
      let v ← evalExprFuel methods fuel s val
      .ok (none, s.setLocal nm v)
  | fuel, s, .assert cond => do
      let v ← evalExprFuel methods fuel s cond
      match v with
      | .vBool true => .ok (none, s)
      | .vBool false => .error .assertFailed
      | _ => .error (.typeError "assert expects boolean")
  | fuel, s, .ifStmt cond thn els => do
      let cv ← evalExprFuel methods fuel s cond
      match cv with
      | .vBool true =>
          let (_, s') ← evalStmtsFuel methods fuel s thn
          .ok (none, s'.restoreScope s)
      | .vBool false =>
          let (_, s') ← evalStmtsFuel methods fuel s els
          .ok (none, s'.restoreScope s)
      | _ => .error (.typeError "if condition must be bool")
  | fuel, s, .forLoop iv start count step body => do
      let s' ← runForLoopFuel methods fuel iv body count s start step
      .ok (none, s')
  | fuel, s, .exprStmt e => do
      let _ ← evalExprFuel methods fuel s e
      .ok (none, s)
  | fuel, s, .returnStmt e => do
      let v ← evalExprFuel methods fuel s e
      .ok (some v, s)
  | _, s, .rawScript _ _ _ =>
      .ok (none, s)
termination_by fuel _ st => (fuel, sizeOf st, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

/-- Evaluate a sequence of AST statements. -/
def evalStmtsFuel (methods : List MethodAST) :
    Nat → ASTState → List Stmt → EvalResult (Option Value × ASTState)
  | _, s, [] => .ok (none, s)
  | fuel, s, [st] => evalStmtFuel methods fuel s st
  | fuel, s, st :: st2 :: rest => do
      let (_, s1) ← evalStmtFuel methods fuel s st
      evalStmtsFuel methods fuel s1 (st2 :: rest)
termination_by fuel _ ss => (fuel, sizeOf ss, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

/-- Evaluate `rem` iterations of a bounded `for` loop directly on AST statements. -/
def runForLoopFuel (methods : List MethodAST) :
    Nat → String → List Stmt → Nat → ASTState → Int → Int → EvalResult ASTState
  | _, _, _, 0, s, _, _ => .ok s
  | fuel, iv, body, rem + 1, s, cur, step => do
      let (_, s1) ← evalStmtsFuel methods fuel { s with params := (iv, .vBigint cur) :: s.params } body
      let sScoped := s1.restoreScope s
      let sNext : ASTState := { sScoped with params := sScoped.params.filter (·.fst != iv) }
      runForLoopFuel methods fuel iv body rem sNext (cur + step) step
termination_by fuel _ body rem _ _ _ => (fuel, sizeOf body, rem + 1)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; apply Prod.Lex.right; omega))
end

/-- Direct AST evaluation of a public method body starting from an initial
`ANF.Eval.State` (converting its `(params, props)` into an `ASTState` with empty
locals). Returns `Except EvalError (Option Value × ASTState)`. -/
def evalMethodAST (fuel : Nat) (c : ContractAST) (m : MethodAST)
    (initParams initProps : List (String × Value))
    (initTxCtx : ByteArray := ByteArray.empty) : EvalResult (Option Value × ASTState) :=
  evalStmtsFuel c.methods fuel { params := initParams, props := initProps, locals := [], txCtx := initTxCtx } m.body

end RunarVerification.Frontend
