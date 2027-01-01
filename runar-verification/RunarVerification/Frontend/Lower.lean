/-
  RunarVerification/Frontend/Lower.lean

  Wave 9: Executable AST → ANF Lowering Pass (Pass 4 mirror).

  Pure functional Lean implementation of Rúnar's Pass 4 (`04-anf-lower.ts`):
    - Flattens nested `Expr` trees into flat `t0, t1, ...` ANF bindings.
    - Lowers `varDecl` / `assign` into `@ref:` alias bindings.
    - Lowers `ifStmt` with automatic detection of reassigned outer locals and
      standard Rúnar `__merge$0 / __merge$1` multi-result tail emission when
      `≥ 2` outer locals are updated across branches.
    - Lowers bounded `forLoop` into ANF `.loop` nodes with `iterVar` in param scope.
    - Lowers `methodCall` (`this.helper(args...)`) into `.loadConst .thisRef`
      followed by `.methodCall`, and ensures `returnStmt` / `assert` leaves the
      return value in the callee's final binding.

  Zero axioms, zero `native_decide`, zero `sorry`.
-/

import RunarVerification.Frontend.AST

namespace RunarVerification.Frontend

open RunarVerification.ANF

/-- Lowering state mirroring `LoweringContext` in `04-anf-lower.ts`. -/
structure LowerCtx where
  nextTemp : Nat := 0
  params   : List String := []
  locals   : List String := []
  bindings : List ANFBinding := []
  deriving Inhabited

/-- Emit a binding with a fresh temporary name `t<nextTemp>`. -/
def LowerCtx.emitFresh (ctx : LowerCtx) (v : ANFValue) : String × LowerCtx :=
  let nm := tempName ctx.nextTemp
  (nm, { ctx with nextTemp := ctx.nextTemp + 1, bindings := ctx.bindings ++ [⟨nm, v, none⟩] })

/-- Emit a binding with an explicit name (local variable or merge temp). -/
def LowerCtx.emitNamed (ctx : LowerCtx) (nm : String) (v : ANFValue) : LowerCtx :=
  { ctx with bindings := ctx.bindings ++ [⟨nm, v, none⟩] }

/-- Emit the standard Rúnar ANF multi-result merge tail for `results` (`≥ 2`):
first snapshot each `r_i` into `__merge$i`, then rebind each `r_i` to `@ref:__merge$i`.
This preserves exact ANF evaluation semantics while matching `05-stack-lower.ts`'s
top-of-stack declared-result layout. -/
def emitMergeTail (results : List String) : List ANFBinding :=
  let snaps := results.mapIdx (fun idx r =>
    ⟨mergeTempName idx, .loadConst (.refAlias r), none⟩)
  let rebinds := results.mapIdx (fun idx r =>
    ⟨r, .loadConst (.refAlias (mergeTempName idx)), none⟩)
  snaps ++ rebinds

mutual
/-- Lower an AST expression to an ANF `TempRef` plus updated `LowerCtx`. -/
def lowerExpr (ctx : LowerCtx) : Expr → String × LowerCtx
  | .intLit i => ctx.emitFresh (.loadConst (.int i))
  | .boolLit b => ctx.emitFresh (.loadConst (.bool b))
  | .bytesLit bs => ctx.emitFresh (.loadConst (.bytes bs))
  | .var nm =>
      if ctx.locals.contains nm then (nm, ctx)
      else ctx.emitFresh (.loadParam nm)
  | .prop nm => ctx.emitFresh (.loadProp nm)
  | .binOp op l r rt =>
      let (lRef, ctx1) := lowerExpr ctx l
      let (rRef, ctx2) := lowerExpr ctx1 r
      ctx2.emitFresh (.binOp op lRef rRef rt)
  | .unaryOp op o rt =>
      let (oRef, ctx1) := lowerExpr ctx o
      ctx1.emitFresh (.unaryOp op oRef rt)
  | .call func args =>
      let (argRefs, ctx1) := lowerExprs ctx args
      ctx1.emitFresh (.call func argRefs)
  | .methodCall method args =>
      let (argRefs, ctx1) := lowerExprs ctx args
      let (thisRef, ctx2) := ctx1.emitFresh (.loadConst .thisRef)
      ctx2.emitFresh (.methodCall thisRef method argRefs)
  | .ternary c t e =>
      let (cRef, ctx1) := lowerExpr ctx c
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      let (tRef, tCtx) := lowerExpr tInit t
      -- Ensure the branch's last binding holds `tRef` (even if `t` was a bare local `.var`)
      let tCtx' :=
        if tCtx.nextTemp > tInit.nextTemp then tCtx
        else (tCtx.emitFresh (.loadConst (.refAlias tRef))).2
      let eInit : LowerCtx := { nextTemp := tCtx'.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      let (eRef, eCtx) := lowerExpr eInit e
      let eCtx' :=
        if eCtx.nextTemp > eInit.nextTemp then eCtx
        else (eCtx.emitFresh (.loadConst (.refAlias eRef))).2
      let ctxMerged : LowerCtx := { ctx1 with nextTemp := eCtx'.nextTemp }
      ctxMerged.emitFresh (.ifVal cRef tCtx'.bindings eCtx'.bindings [])
  | .arrayLit elems =>
      let (elemRefs, ctx1) := lowerExprs ctx elems
      ctx1.emitFresh (.arrayLiteral elemRefs)

def lowerExprs (ctx : LowerCtx) : List Expr → List String × LowerCtx
  | [] => ([], ctx)
  | e :: es =>
      let (r, ctx1) := lowerExpr ctx e
      let (rs, ctx2) := lowerExprs ctx1 es
      (r :: rs, ctx2)
end

mutual
/-- Lower a single AST statement into `LowerCtx`. `readsAfter` carries the
identifiers read after this statement (enclosing statements + loop continuation),
used by X-0032 `collectNestedMergedLocals` (`04-anf-lower.ts:2038`). -/
def lowerStmt (ctx : LowerCtx) (st : Stmt) (readsAfter : List String := []) : LowerCtx :=
  match st with
  | .varDecl nm init =>
      let (valRef, ctx1) := lowerExpr ctx init
      let ctx2 := ctx1.emitNamed nm (.loadConst (.refAlias valRef))
      { ctx2 with locals := nm :: ctx2.locals }
  | .assign nm val =>
      let (valRef, ctx1) := lowerExpr ctx val
      ctx1.emitNamed nm (.loadConst (.refAlias valRef))
  | .assert cond =>
      let (cRef, ctx1) := lowerExpr ctx cond
      (ctx1.emitFresh (.assert cRef)).2
  | .ifStmt cond thn els =>
      let (cRef, ctx1) := lowerExpr ctx cond
      let directLocals :=
        (dedupStringsOrder [] (directAssignedNamesStmts thn ++ directAssignedNamesStmts els)).filter
          (ctx1.locals.contains ·)
      let nestedLocals :=
        (dedupStringsOrder directLocals (nestedAssignedNamesStmts false thn ++ nestedAssignedNamesStmts false els)).filter
          (fun nm => ctx1.locals.contains nm && readsAfter.contains nm)
      let reassigned := directLocals ++ nestedLocals
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      let tCtx := lowerStmts tInit thn readsAfter
      let eInit : LowerCtx := { nextTemp := tCtx.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      let eCtx := lowerStmts eInit els readsAfter
      let (thnBs, elsBs, results) :=
        if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then
          (tCtx.bindings ++ emitMergeTail reassigned, eCtx.bindings ++ emitMergeTail reassigned, reassigned)
        else
          (tCtx.bindings, eCtx.bindings, [])
      let ctxMerged : LowerCtx := { ctx1 with nextTemp := eCtx.nextTemp }
      (ctxMerged.emitFresh (.ifVal cRef thnBs elsBs results)).2
  | .forLoop iv start count step body =>
      let bodyReads := stmtsReads body ++ readsAfter
      let bInit : LowerCtx := { nextTemp := ctx.nextTemp, params := iv :: ctx.params, locals := ctx.locals, bindings := [] }
      let bCtx := lowerStmts bInit body bodyReads
      let ctxAfter : LowerCtx := { ctx with nextTemp := bCtx.nextTemp }
      (ctxAfter.emitFresh (.loop count bCtx.bindings iv start step)).2
  | .exprStmt e =>
      (lowerExpr ctx e).2
  | .returnStmt e =>
      let (rRef, ctx1) := lowerExpr ctx e
      if ctx1.nextTemp > ctx.nextTemp then ctx1
      else (ctx1.emitFresh (.loadConst (.refAlias rRef))).2
  | .rawScript bytes inA outA =>
      (ctx.emitFresh (.rawScript bytes inA outA)).2

/-- Lower a sequence of AST statements into `LowerCtx`. -/
def lowerStmts (ctx : LowerCtx) (ss : List Stmt) (readsAfter : List String := []) : LowerCtx :=
  match ss with
  | [] => ctx
  | st :: rest => lowerStmts (lowerStmt ctx st (stmtsReads rest ++ readsAfter)) rest readsAfter
end

/-- Lower a single `MethodAST` into an `ANFMethod`. -/
def lowerMethod (m : MethodAST) : ANFMethod :=
  let initCtx : LowerCtx := { nextTemp := 0, params := m.params.map (·.name), locals := [], bindings := [] }
  let finalCtx := lowerStmts initCtx m.body
  { name := m.name, params := m.params, body := finalCtx.bindings, isPublic := m.isPublic }

/-- Lower a complete `ContractAST` into an `ANFProgram`. -/
def lowerContract (c : ContractAST) : ANFProgram :=
  { contractName := c.contractName
    properties := c.properties
    methods := c.methods.map lowerMethod }

-- Wave 86 (PR #312 F-0131): returning an outer local from an empty branch/context
-- MUST emit an explicit `@ref:` binding so the branch/helper carries the return value.
#guard
  let emptyCtx : LowerCtx := { nextTemp := 3, params := ["p"], locals := ["r"], bindings := [] }
  match (lowerStmt emptyCtx (.returnStmt (.var "r"))).bindings with
  | [⟨"t3", .loadConst (.refAlias "r"), none⟩] => true
  | _ => false

end RunarVerification.Frontend
