/-
  RunarVerification/Frontend/Stateful.lean

  Wave 14 + Wave 32: Stateful Rúnar Contract AST, Direct Stateful Operational
  Semantics, and Executable Pass-4 Stateful AST → ANF Lowering
  (`StatefulSmartContract`).

  Extends Wave 9 (`Frontend/{AST,Eval,Lower}.lean`) to cover the full 102/102
  in-scope conformance corpus of `StatefulSmartContract`:
    - Stateful expressions: `getStateScript`, `checkPreimage` (lowS),
      `currentBlockHeight` (public param or private-helper prop preimage),
      read-only private helper `methodCall`, plus all Core expressions.
    - Stateful statements: `updateProp` (`this.x = e`), `deserializeState`,
      `addOutput`, `addRawOutput`, `addDataOutput`, conditional output-producing
      `ifOutput`, void/state-mutating private helper `callMethod`, plus all Core
      statements (`varDecl`, `assign`, `assert`, `ifStmt`, `forLoop`, `exprStmt`,
      `returnStmt`).
    - Pass-4 automatic stateful prologue (`checkPreimage + assert +
      extractSigHashType + deserializeState`), output-helper inlining
      (`inlineOutputHelpers`), conditional branch output tagging (`ifOutput`),
      multi-result branch merging for both locals AND properties (`armProps`),
      C20 top-level `liftBranchUpdateProps` flattening (`liftUpdateChainsStmts`),
      and continuation epilogue, matching
      `packages/runar-compiler/src/passes/04-anf-lower.ts` byte-for-byte.

  Zero axioms, zero `native_decide`, zero `sorry`.
-/

import RunarVerification.Frontend.AST
import RunarVerification.Frontend.Eval
import RunarVerification.Frontend.Lower
import RunarVerification.ANF.Eval.Stateful

namespace RunarVerification.Frontend

open RunarVerification.ANF
open RunarVerification.ANF.Eval

/-! ## Stateful AST Syntax -/

/-- Stateful expression AST extending Core `Expr` with stateful intrinsics. -/
inductive SExpr where
  | intLit             (value : Int) : SExpr
  | boolLit            (value : Bool) : SExpr
  | bytesLit           (value : ByteArray) : SExpr
  | var                (name : String) : SExpr
  | prop               (name : String) : SExpr
  | binOp              (op : String) (left right : SExpr) (resultType : Option String := none) : SExpr
  | unaryOp            (op : String) (operand : SExpr) (resultType : Option String := none) : SExpr
  | call               (func : String) (args : List SExpr) : SExpr
  | methodCall         (method : String) (args : List SExpr) : SExpr
  | ternary            (cond thenExpr elseExpr : SExpr) : SExpr
  | arrayLit           (elems : List SExpr) : SExpr
  | checkPreimage      (preimage : SExpr) (sighashFlag : Option Nat := none) : SExpr
  | getStateScript     : SExpr
  | currentBlockHeight (usePropPreimage : Bool := false) : SExpr
  deriving Inhabited

/-- Stateful statement AST extending Core `Stmt` with property mutation,
preimage state deserialization, output construction, conditional branch outputs,
and state-mutating private helper calls. -/
inductive SStmt where
  | varDecl          (name : String) (init : SExpr) : SStmt
  | assign           (name : String) (value : SExpr) : SStmt
  | updateProp       (name : String) (value : SExpr) : SStmt
  | assert           (cond : SExpr) : SStmt
  | ifStmt           (cond : SExpr) (thenBody elseBody : List SStmt) : SStmt
  | ifOutput         (cond : SExpr) (thenBody elseBody : List SStmt) (bindName : String) : SStmt
  | forLoop          (iterVar : String) (start : Int) (count : Nat) (step : Int)
                     (body : List SStmt) : SStmt
  | deserializeState (preimage : SExpr) : SStmt
  | addOutput        (satoshis : SExpr) (stateValues : List SExpr) (bindName : Option String := none) : SStmt
  | addRawOutput     (satoshis : SExpr) (scriptBytes : SExpr) (bindName : Option String := none) : SStmt
  | addDataOutput    (satoshis : SExpr) (scriptBytes : SExpr) (bindName : Option String := none) : SStmt
  | callMethod       (method : String) (args : List SExpr) : SStmt
  | exprStmt         (expr : SExpr) : SStmt
  | returnStmt       (expr : SExpr) : SStmt
  deriving Inhabited

/-- Continuation mode for Pass 4 auto-injection on a stateful public method. -/
inductive ContinuationMode where
  /-- Method already contains explicit prologue/epilogue statements (no injection). -/
  | manual : ContinuationMode
  /-- Single-output continuation with conditional change output (`ALL|FORKID`, `0x41`). -/
  | autoWithChange : ContinuationMode
  /-- Single-output continuation without change output (`SINGLE|FORKID`, `0x43`). -/
  | autoSingleForkId : ContinuationMode
  /-- Multi-output continuation (`addOutput`/`addRawOutput`) with conditional change (`ALL|FORKID`, `0x41`). -/
  | autoMultiOutput : ContinuationMode
  /-- Multi-output continuation (`addOutput`/`addRawOutput`) without change (`SINGLE|FORKID`, `0x43`). -/
  | autoMultiOutputSingle : ContinuationMode
  /-- Terminal method (no state mutation/output) with mutable state (`ALL|FORKID`, `0x41`). -/
  | autoTerminal : ContinuationMode
  /-- Terminal method with mutable state (`SINGLE|FORKID`, `0x43`). -/
  | autoTerminalSingle : ContinuationMode
  /-- Terminal method on an all-readonly `StatefulSmartContract` (no `deserializeState`). -/
  | autoTerminalNoState : ContinuationMode
  deriving Inhabited, BEq, DecidableEq

/-- A method in a `StatefulContractAST`. -/
structure SMethodAST where
  name           : String
  params         : List ANFParam
  body           : List SStmt
  isPublic       : Bool
  continuation   : ContinuationMode := .manual
  hasReplayGuard : Bool := false
  extraParams    : List ANFParam := []
  deriving Inhabited

/-- A validated/type-checked `StatefulSmartContract` in the core AST. -/
structure SContractAST where
  contractName : String
  properties   : List ANFProperty
  methods      : List SMethodAST
  deriving Inhabited

/-- Look up a stateful AST method by name. -/
def lookupSMethod (methods : List SMethodAST) (name : String) : Option SMethodAST :=
  methods.find? (fun m => m.name == name)

/-! ## Output, Mutation, & Purity Predicates -/

mutual
def hasStateOutputSStmt : SStmt → Bool
  | .addOutput _ _ _ | .addRawOutput _ _ _ => true
  | .ifStmt _ thn els | .ifOutput _ thn els _ =>
      hasStateOutputSStmts thn || hasStateOutputSStmts els
  | .forLoop _ _ _ _ body => hasStateOutputSStmts body
  | _ => false

def hasStateOutputSStmts : List SStmt → Bool
  | [] => false
  | s :: rest => hasStateOutputSStmt s || hasStateOutputSStmts rest
end

mutual
def hasDataOutputSStmt : SStmt → Bool
  | .addDataOutput _ _ _ => true
  | .ifStmt _ thn els | .ifOutput _ thn els _ =>
      hasDataOutputSStmts thn || hasDataOutputSStmts els
  | .forLoop _ _ _ _ body => hasDataOutputSStmts body
  | _ => false

def hasDataOutputSStmts : List SStmt → Bool
  | [] => false
  | s :: rest => hasDataOutputSStmt s || hasDataOutputSStmts rest
end

def hasAnyOutputSStmts (ss : List SStmt) : Bool :=
  hasStateOutputSStmts ss || hasDataOutputSStmts ss

mutual
/-- Collect property names updated via `updateProp` anywhere in a stateful statement. -/
def updatedPropsSStmt : SStmt → List String
  | .updateProp nm _ => [nm]
  | .ifStmt _ thn els | .ifOutput _ thn els _ =>
      updatedPropsSStmts thn ++ updatedPropsSStmts els
  | .forLoop _ _ _ _ body => updatedPropsSStmts body
  | _ => []

def updatedPropsSStmts : List SStmt → List String
  | [] => []
  | s :: rest => updatedPropsSStmt s ++ updatedPropsSStmts rest
end

mutual
/-- True iff an `SExpr` contains no nested `methodCall`. -/
def noMethodCallSExpr : SExpr → Bool
  | .intLit _ | .boolLit _ | .bytesLit _ | .var _ | .prop _
  | .getStateScript | .currentBlockHeight _ => true
  | .binOp _ l r _ => noMethodCallSExpr l && noMethodCallSExpr r
  | .unaryOp _ o _ => noMethodCallSExpr o
  | .call _ args => noMethodCallSExprs args
  | .methodCall _ _ => false
  | .ternary c t e => noMethodCallSExpr c && noMethodCallSExpr t && noMethodCallSExpr e
  | .arrayLit elems => noMethodCallSExprs elems
  | .checkPreimage p _ => noMethodCallSExpr p

def noMethodCallSExprs : List SExpr → Bool
  | [] => true
  | e :: es => noMethodCallSExpr e && noMethodCallSExprs es
end

mutual
/-- True iff a statement list contains no `methodCall` or `callMethod`. -/
def noMethodCallSStmt : SStmt → Bool
  | .varDecl _ e | .assign _ e | .updateProp _ e | .assert e
  | .deserializeState e | .exprStmt e | .returnStmt e => noMethodCallSExpr e
  | .ifStmt c thn els | .ifOutput c thn els _ =>
      noMethodCallSExpr c && noMethodCallSStmts thn && noMethodCallSStmts els
  | .forLoop _ _ _ _ body => noMethodCallSStmts body
  | .addOutput sats svs _ => noMethodCallSExpr sats && noMethodCallSExprs svs
  | .addRawOutput sats sb _ | .addDataOutput sats sb _ =>
      noMethodCallSExpr sats && noMethodCallSExpr sb
  | .callMethod _ _ => false

def noMethodCallSStmts : List SStmt → Bool
  | [] => true
  | s :: rest => noMethodCallSStmt s && noMethodCallSStmts rest
end

mutual
/-- True iff a private helper body mutates neither `props` nor `outputs` (and has no nested calls). -/
def isPureSStmt : SStmt → Bool
  | .varDecl _ e | .assign _ e | .assert e | .exprStmt e | .returnStmt e => noMethodCallSExpr e
  | .ifStmt c thn els => noMethodCallSExpr c && isPureSStmts thn && isPureSStmts els
  | .forLoop _ _ _ _ body => isPureSStmts body
  | .updateProp _ _ | .deserializeState _ | .addOutput _ _ _ | .addRawOutput _ _ _
  | .addDataOutput _ _ _ | .callMethod _ _ | .ifOutput _ _ _ _ => false

def isPureSStmts : List SStmt → Bool
  | [] => true
  | s :: rest => isPureSStmt s && isPureSStmts rest
end

/-- True iff an arm of `ifOutput` is either output-free or ends in a single
unbound output statement (`addOutput`/`addRawOutput`/`addDataOutput` with `bindName = none`),
with no earlier output statements. -/
def isValidIfOutputArm : List SStmt → Bool
  | [] => true
  | [.addOutput _ _ none] | [.addRawOutput _ _ none] | [.addDataOutput _ _ none] => true
  | s :: rest =>
      !hasStateOutputSStmt s && !hasDataOutputSStmt s && isValidIfOutputArm rest

/-! ## Pass-4 Output-Helper Inlining & Auto-Injection Expansion -/

private def lookupRename (ren : List (String × String)) (nm : String) : String :=
  match ren.find? (·.fst == nm) with
  | some (_, nm') => nm'
  | none => nm

mutual
private def renameSExpr (ren : List (String × String)) : SExpr → SExpr
  | .intLit i => .intLit i
  | .boolLit b => .boolLit b
  | .bytesLit bs => .bytesLit bs
  | .var nm => .var (lookupRename ren nm)
  | .prop nm => if nm == "txPreimage" then .var "txPreimage" else .prop nm
  | .binOp op l r rt => .binOp op (renameSExpr ren l) (renameSExpr ren r) rt
  | .unaryOp op o rt => .unaryOp op (renameSExpr ren o) rt
  | .call f args => .call f (renameSExprs ren args)
  | .methodCall m args => .methodCall m (renameSExprs ren args)
  | .ternary c t e => .ternary (renameSExpr ren c) (renameSExpr ren t) (renameSExpr ren e)
  | .arrayLit elems => .arrayLit (renameSExprs ren elems)
  | .checkPreimage p fl => .checkPreimage (renameSExpr ren p) fl
  | .getStateScript => .getStateScript
  | .currentBlockHeight _ => .currentBlockHeight false

private def renameSExprs (ren : List (String × String)) : List SExpr → List SExpr
  | [] => []
  | e :: es => renameSExpr ren e :: renameSExprs ren es
end

mutual
private def declaredLocalsSStmt : SStmt → List String
  | .varDecl nm _ => [nm]
  | .ifStmt _ thn els => declaredLocalsSStmts thn ++ declaredLocalsSStmts els
  | .ifOutput _ thn els bn => bn :: (declaredLocalsSStmts thn ++ declaredLocalsSStmts els)
  | .forLoop iv _ _ _ body => iv :: declaredLocalsSStmts body
  | .addOutput _ _ (some bn) | .addRawOutput _ _ (some bn) | .addDataOutput _ _ (some bn) => [bn]
  | _ => []

private def declaredLocalsSStmts : List SStmt → List String
  | [] => []
  | s :: rest => declaredLocalsSStmt s ++ declaredLocalsSStmts rest
end

mutual
private def renameSStmt (ren : List (String × String)) : SStmt → SStmt
  | .varDecl nm e => .varDecl (lookupRename ren nm) (renameSExpr ren e)
  | .assign nm e => .assign (lookupRename ren nm) (renameSExpr ren e)
  | .updateProp nm e => .updateProp nm (renameSExpr ren e)
  | .assert e => .assert (renameSExpr ren e)
  | .ifStmt c thn els => .ifStmt (renameSExpr ren c) (renameSStmts ren thn) (renameSStmts ren els)
  | .ifOutput c thn els bn => .ifOutput (renameSExpr ren c) (renameSStmts ren thn) (renameSStmts ren els) (lookupRename ren bn)
  | .forLoop iv st cnt step body => .forLoop (lookupRename ren iv) st cnt step (renameSStmts ren body)
  | .deserializeState p => .deserializeState (renameSExpr ren p)
  | .addOutput sats svs bn => .addOutput (renameSExpr ren sats) (renameSExprs ren svs) (bn.map (lookupRename ren))
  | .addRawOutput sats sb bn => .addRawOutput (renameSExpr ren sats) (renameSExpr ren sb) (bn.map (lookupRename ren))
  | .addDataOutput sats sb bn => .addDataOutput (renameSExpr ren sats) (renameSExpr ren sb) (bn.map (lookupRename ren))
  | .callMethod m args => .callMethod m (renameSExprs ren args)
  | .exprStmt e => .exprStmt (renameSExpr ren e)
  | .returnStmt e => .returnStmt (renameSExpr ren e)

private def renameSStmts (ren : List (String × String)) : List SStmt → List SStmt
  | [] => []
  | s :: rest => renameSStmt ren s :: renameSStmts ren rest
end

/-- Helper for `inlineOutputHelpersGo` tracking `usedLocals` across caller statements
and previously inlined helper bodies (PR #312 `F-0167`): a local declared inside an
inlined helper is renamed to `___inl_<idx>_<nm>` when an enclosing/prior scope already
declared `<nm>`, preventing local-name collisions on repeated inlines while keeping
single non-colliding inlines byte-identical. -/
def inlineOutputHelpersGoWith (methods : List SMethodAST) (usedLocals : List String) (idx : Nat) :
    List SStmt → List SStmt
  | [] => []
  | st :: rest =>
      let tryInline (nm : String) (args : List SExpr) : Option (List SStmt × List String) :=
        match lookupSMethod methods nm with
        | some callee =>
            if !callee.isPublic && hasAnyOutputSStmts callee.body &&
               args.length == callee.params.length && noMethodCallSStmts callee.body then
              let paramRen := callee.params.map (fun p => (p.name, s!"___inl_{idx}_{p.name}"))
              let calleeLocs := declaredLocalsSStmts callee.body
              let locRen := (calleeLocs.filter (usedLocals.contains ·)).map
                (fun l => (l, s!"___inl_{idx}_{l}"))
              let ren := paramRen ++ locRen
              let binds := (callee.params.zip args).map (fun (p, a) =>
                SStmt.varDecl s!"___inl_{idx}_{p.name}" a)
              let addedLocs := (callee.params.map (fun p => s!"___inl_{idx}_{p.name}")) ++
                calleeLocs.map (lookupRename ren)
              some (binds ++ renameSStmts ren callee.body, usedLocals ++ addedLocs)
            else none
        | none => none
      match st with
      | .callMethod nm args =>
          match tryInline nm args with
          | some (inlined, used') => inlined ++ inlineOutputHelpersGoWith methods used' (idx + 1) rest
          | none => st :: inlineOutputHelpersGoWith methods usedLocals idx rest
      | .exprStmt (.methodCall nm args) =>
          match tryInline nm args with
          | some (inlined, used') => inlined ++ inlineOutputHelpersGoWith methods used' (idx + 1) rest
          | none => st :: inlineOutputHelpersGoWith methods usedLocals idx rest
      | _ => st :: inlineOutputHelpersGoWith methods (usedLocals ++ declaredLocalsSStmt st) idx rest

/-- Inline top-level calls to private helpers that emit `addOutput`/`addRawOutput`/
`addDataOutput` directly into a public stateful method's body before output tagging,
matching `04-anf-lower.ts` `inlinePrivateMethodCall` (`private-helper-outputs` + `F-0167`). -/
def inlineOutputHelpersGo (methods : List SMethodAST) (idx : Nat) (ss : List SStmt) : List SStmt :=
  inlineOutputHelpersGoWith methods [] idx ss

/-- Implicit parameters appended by Pass 4 (`04-anf-lower.ts`) for each continuation mode. -/
def implicitStatefulParams : ContinuationMode → List ANFParam
  | .manual => []
  | .autoWithChange =>
      [ { name := "_changePKH", type := .ripemd160 }
      , { name := "_changeAmount", type := .bigint }
      , { name := "_newAmount", type := .bigint }
      , { name := "txPreimage", type := .sigHashPreimage } ]
  | .autoSingleForkId =>
      [ { name := "_newAmount", type := .bigint }
      , { name := "txPreimage", type := .sigHashPreimage } ]
  | .autoMultiOutput =>
      [ { name := "_changePKH", type := .ripemd160 }
      , { name := "_changeAmount", type := .bigint }
      , { name := "txPreimage", type := .sigHashPreimage } ]
  | .autoMultiOutputSingle | .autoTerminal | .autoTerminalSingle | .autoTerminalNoState =>
      [ { name := "txPreimage", type := .sigHashPreimage } ]

/-- Effective parameter list of a stateful method after Pass-4 parameter injection. -/
def effectiveStatefulParams (m : SMethodAST) : List ANFParam :=
  if m.isPublic then m.params ++ implicitStatefulParams m.continuation ++ m.extraParams else m.params

/-- Pass-4 auto-injected stateful prologue (`checkPreimage`, `extractSigHashType`,
optional `deserializeState`) expressed directly in `SStmt`. -/
def statefulPrologueStmts (sighashFlag : Option Nat) (flagVal : Int) (hasMutable : Bool := true) : List SStmt :=
  [ .assert (.checkPreimage (.var "txPreimage") sighashFlag)
  , .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit flagVal)) ] ++
  (if hasMutable then [.deserializeState (.var "txPreimage")] else [])

/-- Tag top-level `addOutput`/`addRawOutput`/`addDataOutput` AND conditional
output-producing `ifStmt` statements with fresh epilogue-internal local names so
the continuation epilogue can concatenate their exact emitted output byte strings
in declaration order, matching `04-anf-lower.ts`. -/
def tagOutputsStmtsGo (outIdx dataIdx : Nat) :
    List SStmt → List SStmt × List String × List String
  | [] => ([], [], [])
  | .addOutput sats svs none :: rest =>
      let nm := s!"___ep_out_{outIdx}"
      let (rest', outs, datas) := tagOutputsStmtsGo (outIdx + 1) dataIdx rest
      (.addOutput sats svs (some nm) :: rest', nm :: outs, datas)
  | .addRawOutput sats sb none :: rest =>
      let nm := s!"___ep_out_{outIdx}"
      let (rest', outs, datas) := tagOutputsStmtsGo (outIdx + 1) dataIdx rest
      (.addRawOutput sats sb (some nm) :: rest', nm :: outs, datas)
  | .addDataOutput sats sb none :: rest =>
      let nm := s!"___ep_data_{dataIdx}"
      let (rest', outs, datas) := tagOutputsStmtsGo outIdx (dataIdx + 1) rest
      (.addDataOutput sats sb (some nm) :: rest', outs, nm :: datas)
  | .ifStmt cond thn els :: rest =>
      if hasStateOutputSStmts thn || hasStateOutputSStmts els then
        let nm := s!"___ep_out_{outIdx}"
        let (rest', outs, datas) := tagOutputsStmtsGo (outIdx + 1) dataIdx rest
        (.ifOutput cond thn els nm :: rest', nm :: outs, datas)
      else if hasDataOutputSStmts thn || hasDataOutputSStmts els then
        let nm := s!"___ep_data_{dataIdx}"
        let (rest', outs, datas) := tagOutputsStmtsGo outIdx (dataIdx + 1) rest
        (.ifOutput cond thn els nm :: rest', outs, nm :: datas)
      else
        let (rest', outs, datas) := tagOutputsStmtsGo outIdx dataIdx rest
        (.ifStmt cond thn els :: rest', outs, datas)
  | st :: rest =>
      let (rest', outs, datas) := tagOutputsStmtsGo outIdx dataIdx rest
      (st :: rest', outs, datas)

private def statefulChangeStmts : List SStmt :=
  [ .varDecl "___ep_chgPKH" (.var "_changePKH")
  , .varDecl "___ep_chgAmt" (.var "_changeAmount")
  , .varDecl "___ep_chgOut"
      (.ternary
        (.binOp "!==" (.var "___ep_chgAmt") (.intLit 0))
        (.call "buildChangeOutput" [.var "___ep_chgPKH", .var "___ep_chgAmt"])
        (.bytesLit ByteArray.empty)) ]

private def catExprChain (init : SExpr) (names : List String) : SExpr :=
  names.foldl (fun acc nm => .call "cat" [acc, .var nm]) init

/-- Pass-4 auto-injected continuation epilogue expressed directly in `SStmt`,
matching `packages/runar-compiler/src/passes/stateful-scaffold.ts` exact
evaluation order for both single-output (with optional data outputs) and
multi-output (`addOutput`/`addRawOutput` + optional data outputs) continuations. -/
def statefulContinuationEpilogue (includesChange : Bool) (outNames dataNames : List String)
    (hasReplayGuard : Bool := false) : List SStmt :=
  let replayStmts : List SStmt :=
    if hasReplayGuard then
      [ .updateProp "_spentOutpointHash"
          (.call "sha256" [.call "extractOutpoint" [.var "txPreimage"]]) ]
    else []
  match outNames with
  | o0 :: oRest =>
      let chgStmts := if includesChange then statefulChangeStmts else []
      let acc0 := catExprChain (.var o0) (oRest ++ dataNames)
      let allOut := if includesChange then .call "cat" [acc0, .var "___ep_chgOut"] else acc0
      chgStmts ++
      [ .assert
          (.binOp "==="
            (.call "hash256" [allOut])
            (.call "extractOutputHash" [.var "txPreimage"])
            (some "bytes")) ]
  | [] =>
      let amtStmts :=
        [ .varDecl "___ep_inAmt" (.call "extractAmount" [.var "txPreimage"])
        , .assert (.binOp ">=" (.var "_newAmount") (.var "___ep_inAmt")) ]
      let chgStmts := if includesChange then statefulChangeStmts else []
      let stateStmts :=
        [ .varDecl "___ep_stScr" .getStateScript
        , .varDecl "___ep_stOut"
            (.call "computeStateOutput" [.var "txPreimage", .var "___ep_stScr", .var "_newAmount"]) ]
      let acc0 := catExprChain (.var "___ep_stOut") dataNames
      let allOut := if includesChange then .call "cat" [acc0, .var "___ep_chgOut"] else acc0
      amtStmts ++ chgStmts ++ replayStmts ++ stateStmts ++
      [ .assert
          (.binOp "==="
            (.call "hash256" [allOut])
            (.call "extractOutputHash" [.var "txPreimage"])
            (some "bytes")) ]

/-- Legacy single-output epilogue alias (preserved for backwards compatibility). -/
def statefulEpilogueStmts : ContinuationMode → List SStmt
  | .manual | .autoTerminal | .autoTerminalSingle | .autoTerminalNoState => []
  | .autoWithChange | .autoMultiOutput => statefulContinuationEpilogue true [] []
  | .autoSingleForkId | .autoMultiOutputSingle => statefulContinuationEpilogue false [] []

/-! ## Pass-4 C20 `liftBranchUpdateProps` AST-to-AST Flattening -/

/-- Check if an expression is a numeric equality check `x === k` against an integer literal. -/
def matchVarIntEq? : SExpr → Option (String × Int)
  | .binOp op (.var x) (.intLit k) rt =>
      if op == "===" && rt != some "bytes" then some (x, k) else none
  | _ => none

/-- Peel an `if (x == k_0) { this.p_0 = e_0 } else if ... else { assert(false) }`
chain into `(x, [(k_0, p_0, e_0), ...])`. -/
def peelUpdateChain (propNames : List String) (targetVar : String) :
    List SStmt → Option (List (Int × String × SExpr))
  | [.assert (.boolLit false)] => some []
  | [.ifStmt cond [.updateProp p e] els] =>
      match matchVarIntEq? cond with
      | some (x, k) =>
          if x == targetVar && propNames.contains p && noMethodCallSExpr e then
            match peelUpdateChain propNames targetVar els with
            | some rest => some ((k, p, e) :: rest)
            | none => none
          else none
      | none => none
  | _ => none

/-- Recognize a top-level liftable `updateProp` dispatch chain of length `≥ 2`
with distinct target properties and terminal `assert(false)`. -/
def extractUpdateChain (propNames : List String) :
    SStmt → Option (String × List (Int × String × SExpr))
  | .ifStmt cond [.updateProp p e] els =>
      match matchVarIntEq? cond with
      | some (x, k) =>
          if isSafeUserName x && propNames.contains p && noMethodCallSExpr e then
            match peelUpdateChain propNames x els with
            | some rest =>
                let branches := (k, p, e) :: rest
                let ps := branches.map (fun b => b.2.1)
                if branches.length ≥ 2 && (dedupStringsOrder [] ps).length == ps.length then
                  some (x, branches)
                else none
            | none => none
          else none
      | none => none
  | _ => none

def andVarChain : List String → SExpr
  | [] => .boolLit true
  | [nm] => .var nm
  | nm :: rest => rest.foldl (fun acc r => .binOp "&&" acc (.var r) (some "bool")) (.var nm)

def orVarChain : List String → SExpr
  | [] => .boolLit false
  | [nm] => .var nm
  | nm :: rest => rest.foldl (fun acc r => .binOp "||" acc (.var r) (some "bool")) (.var nm)

/-- Fresh internal local name for C20 `liftBranchUpdateProps` flattening (`___lu_0`, `___lu_1`, ...). -/
def luName (n : Nat) : String := "___lu_" ++ toString n

/-- True iff `s` begins with the reserved C20 lifting prefix `"___lu_"`. -/
def isLuName (s : String) : Bool :=
  match s.toList with
  | '_' :: '_' :: '_' :: 'l' :: 'u' :: '_' :: _ => true
  | _ => false

/-- Helper building the negation and effective-condition declarations for `liftUpdateChainToSStmts`. -/
def buildLiftEffs (condBase nextId i : Nat) (negNames : List String) :
    List (Int × String × SExpr) → List SStmt × List String × Nat
  | [] => ([], [], nextId)
  | _ :: rest =>
      if i == 0 then
        let (rStmts, rEffs, finalId) := buildLiftEffs condBase nextId 1 [] rest
        (rStmts, luName condBase :: rEffs, finalId)
      else
        let negNm := luName nextId
        let negDecl := SStmt.varDecl negNm (.unaryOp "!" (.var (luName (condBase + i - 1))) (some "bool"))
        let negs' := negNames ++ [negNm]
        let effNm := luName (nextId + 1)
        let effDecl := SStmt.varDecl effNm
          (.binOp "&&" (andVarChain negs') (.var (luName (condBase + i))) (some "bool"))
        let (rStmts, rEffs, finalId) := buildLiftEffs condBase (nextId + 2) (i + 1) negs' rest
        (negDecl :: effDecl :: rStmts, effNm :: rEffs, finalId)

/-- Materialize a recognized C20 `updateProp` chain into flat `SStmt` bindings
using strictly increasing fresh `luName` locals starting at `baseId`,
matching `04-anf-lower.ts` `liftBranchUpdateProps` operation-for-operation. -/
def liftUpdateChainToSStmts (baseId : Nat) (x : String)
    (branches : List (Int × String × SExpr)) : List SStmt × Nat :=
  let n := branches.length
  let condNames := (List.range n).map (fun i => luName (baseId + i))
  let condDecls := (branches.zipIdx).map (fun ((k, _, _), i) =>
    SStmt.varDecl (luName (baseId + i)) (.binOp "===" (.var x) (.intLit k) (some "bigint")))
  let (effDecls, effNames, afterEffId) := buildLiftEffs baseId (baseId + n) 0 [] branches
  let guardStmt := SStmt.assert (orVarChain condNames)
  let updates := ((branches.zip effNames).zipIdx).flatMap (fun (((_, p, e), effNm), i) =>
    let oldNm := luName (afterEffId + i)
    [ SStmt.varDecl oldNm (.prop p)
    , SStmt.updateProp p (.ternary (.var effNm) e (.var oldNm)) ])
  (condDecls ++ effDecls ++ [guardStmt] ++ updates, afterEffId + n)

-- Collect variable/local names bound or reassigned by a stateful statement
-- (mirroring PR #312 `F-0169` `liftWrittenNames` in `04-anf-lower.ts`).
mutual
def sStmtWrittenNames : SStmt → List String
  | .varDecl nm _ => [nm]
  | .assign nm _ => [nm]
  | .ifStmt _ thn els => sStmtsWrittenNames thn ++ sStmtsWrittenNames els
  | .ifOutput _ thn els bn => bn :: (sStmtsWrittenNames thn ++ sStmtsWrittenNames els)
  | .forLoop iv _ _ _ body => iv :: sStmtsWrittenNames body
  | .addOutput _ _ (some bn) | .addRawOutput _ _ (some bn) | .addDataOutput _ _ (some bn) => [bn]
  | _ => []

def sStmtsWrittenNames : List SStmt → List String
  | [] => []
  | st :: rest => sStmtWrittenNames st ++ sStmtsWrittenNames rest
end

/-- Recognize a liftable `updateProp` chain whose discriminant `x` was NOT bound or
reassigned by an earlier statement in the method (`F-0169`). Chains whose arms contain
local rebindings are already excluded by `extractUpdateChain`/`peelUpdateChain` (`F-0027`). -/
def extractSafeUpdateChain (propNames written : List String) (st : SStmt) :
    Option (String × List (Int × String × SExpr)) :=
  match extractUpdateChain propNames st with
  | some (x, branches) => if !written.contains x then some (x, branches) else none
  | none => none

/-- Top-level pass rewriting liftable `updateProp` chains while tracking `written`
variable names (`F-0169`). -/
def liftUpdateChainsWithWritten (propNames written : List String) (nextId : Nat) :
    List SStmt → List SStmt
  | [] => []
  | st :: rest =>
      match extractSafeUpdateChain propNames written st with
      | some (x, branches) =>
          let (lifted, nextId') := liftUpdateChainToSStmts nextId x branches
          lifted ++ liftUpdateChainsWithWritten propNames written nextId' rest
      | none =>
          st :: liftUpdateChainsWithWritten propNames (sStmtWrittenNames st ++ written) nextId rest

/-- Top-level pass rewriting liftable `updateProp` chains in a method body,
respecting PR #312 `F-0169` (`written`-name tracking) and `F-0027` (no arm local rebinds). -/
def liftUpdateChainsGo (propNames : List String) (nextId : Nat) (ss : List SStmt) : List SStmt :=
  liftUpdateChainsWithWritten propNames [] nextId ss

/-- Full statement list of a stateful method after Pass-4 helper inlining,
output tagging, and prologue/epilogue expansion (prior to C20 lifting). -/
def expandStatefulBodyWith (methods : List SMethodAST) (m : SMethodAST) : List SStmt :=
  if !m.isPublic then m.body
  else
    let inlined := inlineOutputHelpersGo methods 0 m.body
    match m.continuation with
    | .manual => inlined
    | .autoWithChange | .autoMultiOutput =>
        let (body', outNames, dataNames) := tagOutputsStmtsGo 0 0 inlined
        statefulPrologueStmts none 65 true ++ body' ++
          statefulContinuationEpilogue true outNames dataNames m.hasReplayGuard
    | .autoSingleForkId | .autoMultiOutputSingle =>
        let (body', outNames, dataNames) := tagOutputsStmtsGo 0 0 inlined
        statefulPrologueStmts (some 67) 67 true ++ body' ++
          statefulContinuationEpilogue false outNames dataNames m.hasReplayGuard
    | .autoTerminal =>
        statefulPrologueStmts none 65 true ++ inlined
    | .autoTerminalSingle =>
        statefulPrologueStmts (some 67) 67 true ++ inlined
    | .autoTerminalNoState =>
        statefulPrologueStmts none 65 false ++ inlined

/-- Legacy single-method expansion alias (for contracts without output-emitting private helpers). -/
def expandStatefulBody (m : SMethodAST) : List SStmt :=
  expandStatefulBodyWith [] m

/-! ## Static Hygiene & Well-Formedness Checker -/

mutual
def assignedNamesSStmt : SStmt → List String
  | .assign nm _ => [nm]
  | .ifStmt _ thn els | .ifOutput _ thn els _ => assignedNamesSStmts thn ++ assignedNamesSStmts els
  | .forLoop _ _ _ _ body => assignedNamesSStmts body
  | _ => []

def assignedNamesSStmts : List SStmt → List String
  | [] => []
  | s :: rest => assignedNamesSStmt s ++ assignedNamesSStmts rest
end

/-- Collect local variable names directly assigned (via top-level `.assign`)
in a stateful statement list, matching TS `collectBranchMergedLocals` (`04-anf-lower.ts:1734`). -/
def directAssignedNamesSStmts : List SStmt → List String
  | [] => []
  | .assign nm _ :: rest => nm :: directAssignedNamesSStmts rest
  | _ :: rest => directAssignedNamesSStmts rest

mutual
/-- Collect every local/param variable name read by a stateful expression (`04-anf-lower.ts:1270`). -/
def sexprReads : SExpr → List String
  | .var nm => [nm]
  | .binOp _ l r _ => sexprReads l ++ sexprReads r
  | .unaryOp _ o _ => sexprReads o
  | .call _ args => sexprsReads args
  | .methodCall _ args => sexprsReads args
  | .ternary c t e => sexprReads c ++ sexprReads t ++ sexprReads e
  | .arrayLit elems => sexprsReads elems
  | .checkPreimage p _ => sexprReads p
  | _ => []

def sexprsReads : List SExpr → List String
  | [] => []
  | e :: es => sexprReads e ++ sexprsReads es
end

mutual
/-- Collect every variable name read by a stateful statement (`04-anf-lower.ts:1238`). -/
def sstmtReads : SStmt → List String
  | .varDecl _ init => sexprReads init
  | .assign _ val => sexprReads val
  | .updateProp _ val => sexprReads val
  | .assert cond => sexprReads cond
  | .ifStmt cond thn els => sexprReads cond ++ sstmtsReads thn ++ sstmtsReads els
  | .ifOutput cond thn els _ => sexprReads cond ++ sstmtsReads thn ++ sstmtsReads els
  | .forLoop _ _ _ _ body => sstmtsReads body
  | .deserializeState pre => sexprReads pre
  | .addOutput sats svs _ => sexprReads sats ++ sexprsReads svs
  | .addRawOutput sats sb _ => sexprReads sats ++ sexprReads sb
  | .addDataOutput sats sb _ => sexprReads sats ++ sexprReads sb
  | .callMethod _ args => sexprsReads args
  | .exprStmt e => sexprReads e
  | .returnStmt e => sexprReads e

def sstmtsReads : List SStmt → List String
  | [] => []
  | s :: rest => sstmtReads s ++ sstmtsReads rest
end

/-- X-0032: collect local variable names reassigned inside a nested `if` arm
in a stateful statement list (loop bodies reset `inNested := false` per F-0130),
matching TS `collectNestedMergedLocals` (`04-anf-lower.ts:2038`). -/
def nestedAssignedNamesSStmts (inNested : Bool) : List SStmt → List String
  | [] => []
  | .ifStmt _ thn els :: rest | .ifOutput _ thn els _ :: rest =>
      nestedAssignedNamesSStmts true thn ++ nestedAssignedNamesSStmts true els ++
        nestedAssignedNamesSStmts inNested rest
  | .forLoop _ _ _ _ body :: rest =>
      nestedAssignedNamesSStmts false body ++ nestedAssignedNamesSStmts inNested rest
  | .assign nm _ :: rest =>
      (if inNested then [nm] else []) ++ nestedAssignedNamesSStmts inNested rest
  | _ :: rest => nestedAssignedNamesSStmts inNested rest

/-! ### Reserved `___lu_` Prefix Check -/

mutual
def noLuPrefixSStmt : SStmt → Bool
  | .varDecl nm _ => !isLuName nm
  | .ifStmt _ thn els => noLuPrefixSStmts thn && noLuPrefixSStmts els
  | .ifOutput _ thn els bn => !isLuName bn && noLuPrefixSStmts thn && noLuPrefixSStmts els
  | .forLoop iv _ _ _ body => !isLuName iv && noLuPrefixSStmts body
  | .addOutput _ _ (some bn) | .addRawOutput _ _ (some bn) | .addDataOutput _ _ (some bn) =>
      !isLuName bn
  | _ => true

def noLuPrefixSStmts : List SStmt → Bool
  | [] => true
  | s :: rest => noLuPrefixSStmt s && noLuPrefixSStmts rest
end

/-- True iff a statement list ends with `.returnStmt _`. -/
def endsWithReturnSStmts (ss : List SStmt) : Bool :=
  match ss.getLast? with
  | some (.returnStmt _) => true
  | _ => false

/-- True iff a statement list ends with a statement guaranteed to emit a final ANF binding
and produce `some _` under `evalSStmtNoCall`. -/
def endsWithBindingSStmts (ss : List SStmt) : Bool :=
  match ss.getLast? with
  | some (.varDecl _ _) | some (.assign _ _) | some (.updateProp _ _)
  | some (.assert _) | some (.forLoop _ _ _ _ _) | some (.returnStmt _)
  | some (.addOutput _ _ _) | some (.addRawOutput _ _ _) | some (.addDataOutput _ _ _) => true
  | _ => false

mutual
def checkSExprWF (methods : List SMethodAST) (allowCall : Bool)
    (params locals : List String) : SExpr → Bool
  | .intLit _ | .boolLit _ | .bytesLit _ | .getStateScript => true
  | .var nm => isSafeUserName nm && (locals.contains nm || params.contains nm)
  | .prop nm => isSafeUserName nm && (!allowCall || nm != "txPreimage")
  | .binOp _ l r _ =>
      checkSExprWF methods allowCall params locals l &&
      checkSExprWF methods allowCall params locals r
  | .unaryOp _ o _ => checkSExprWF methods allowCall params locals o
  | .call _ args => checkSExprsWF methods allowCall params locals args
  | .methodCall nm args =>
      allowCall &&
      checkSExprsWF methods allowCall params locals args &&
      match lookupSMethod methods nm with
      | some m =>
          !m.isPublic &&
          m.params.length == args.length &&
          isPureSStmts m.body &&
          endsWithReturnSStmts m.body
      | none => false
  | .ternary c t e =>
      checkSExprWF methods allowCall params locals c &&
      checkSExprWF methods allowCall params locals t &&
      checkSExprWF methods allowCall params locals e
  | .arrayLit elems => checkSExprsWF methods allowCall params locals elems
  | .checkPreimage p _ => checkSExprWF methods allowCall params locals p
  | .currentBlockHeight useProp =>
      if useProp then !allowCall else (locals.contains "txPreimage" || params.contains "txPreimage")

def checkSExprsWF (methods : List SMethodAST) (allowCall : Bool)
    (params locals : List String) : List SExpr → Bool
  | [] => true
  | e :: es =>
      checkSExprWF methods allowCall params locals e &&
      checkSExprsWF methods allowCall params locals es
end

mutual
def checkSStmtsWF (propNames : List String) (methods : List SMethodAST)
    (allowReturn allowCall : Bool) (params locals : List String) : List SStmt → Bool
  | [] => true
  | [.returnStmt e] => allowReturn && checkSExprWF methods allowCall params locals e
  | .returnStmt _ :: _ :: _ => false
  | .varDecl nm init :: rest =>
      isSafeUserName nm &&
      !locals.contains nm &&
      !params.contains nm &&
      checkSExprWF methods allowCall params locals init &&
      checkSStmtsWF propNames methods allowReturn allowCall params (nm :: locals) rest
  | .assign nm val :: rest =>
      isSafeUserName nm &&
      locals.contains nm &&
      checkSExprWF methods allowCall params locals val &&
      checkSStmtsWF propNames methods allowReturn allowCall params locals rest
  | .updateProp nm val :: rest =>
      isSafeUserName nm &&
      propNames.contains nm &&
      checkSExprWF methods allowCall params locals val &&
      checkSStmtsWF propNames methods allowReturn allowCall params locals rest
  | .assert cond :: rest =>
      checkSExprWF methods allowCall params locals cond &&
      checkSStmtsWF propNames methods allowReturn allowCall params locals rest
  | .ifStmt cond thn els :: rest =>
      let reassigned :=
        (dedupStringsOrder [] (assignedNamesSStmts thn ++ assignedNamesSStmts els)).filter
          (locals.contains ·)
      let armProps := updatedPropsSStmts thn ++ updatedPropsSStmts els
      reassigned.all (fun r => !armProps.contains r) &&
      checkSExprWF methods allowCall params locals cond &&
      checkSStmtsWF propNames methods false allowCall params locals thn &&
      checkSStmtsWF propNames methods false allowCall params locals els &&
      checkSStmtsWF propNames methods allowReturn allowCall params locals rest
  | .ifOutput cond thn els bn :: rest =>
      isSafeUserName bn &&
      !locals.contains bn &&
      !params.contains bn &&
      isValidIfOutputArm thn &&
      isValidIfOutputArm els &&
      checkSExprWF methods allowCall params locals cond &&
      checkSStmtsWF propNames methods false allowCall params locals thn &&
      checkSStmtsWF propNames methods false allowCall params locals els &&
      checkSStmtsWF propNames methods allowReturn allowCall params (bn :: locals) rest
  | .forLoop iv _ _ _ body :: rest =>
      (isSafeUserName iv && iv != "txPreimage") &&
      !locals.contains iv &&
      !params.contains iv &&
      checkSStmtsWF propNames methods false allowCall (iv :: params) locals body &&
      checkSStmtsWF propNames methods allowReturn allowCall params locals rest
  | .deserializeState pre :: rest =>
      checkSExprWF methods allowCall params locals pre &&
      checkSStmtsWF propNames methods allowReturn allowCall params locals rest
  | .addOutput sats svs bindName :: rest =>
      checkSExprWF methods allowCall params locals sats &&
      checkSExprsWF methods allowCall params locals svs &&
      match bindName with
      | none => checkSStmtsWF propNames methods allowReturn allowCall params locals rest
      | some nm =>
          isSafeUserName nm && !locals.contains nm && !params.contains nm &&
          checkSStmtsWF propNames methods allowReturn allowCall params (nm :: locals) rest
  | .addRawOutput sats sb bindName :: rest =>
      checkSExprWF methods allowCall params locals sats &&
      checkSExprWF methods allowCall params locals sb &&
      match bindName with
      | none => checkSStmtsWF propNames methods allowReturn allowCall params locals rest
      | some nm =>
          isSafeUserName nm && !locals.contains nm && !params.contains nm &&
          checkSStmtsWF propNames methods allowReturn allowCall params (nm :: locals) rest
  | .addDataOutput sats sb bindName :: rest =>
      checkSExprWF methods allowCall params locals sats &&
      checkSExprWF methods allowCall params locals sb &&
      match bindName with
      | none => checkSStmtsWF propNames methods allowReturn allowCall params locals rest
      | some nm =>
          isSafeUserName nm && !locals.contains nm && !params.contains nm &&
          checkSStmtsWF propNames methods allowReturn allowCall params (nm :: locals) rest
  | .callMethod nm args :: rest =>
      allowCall &&
      checkSExprsWF methods allowCall params locals args &&
      (match lookupSMethod methods nm with
       | some m =>
           !m.isPublic &&
           !hasAnyOutputSStmts m.body &&
           m.params.length == args.length &&
           noMethodCallSStmts m.body &&
           endsWithBindingSStmts m.body
       | none => false) &&
      checkSStmtsWF propNames methods allowReturn allowCall params locals rest
  | .exprStmt e :: rest =>
      checkSExprWF methods allowCall params locals e &&
      checkSStmtsWF propNames methods allowReturn allowCall params locals rest
end

def checkSMethodASTWF (propNames : List String) (methods : List SMethodAST) (m : SMethodAST) : Bool :=
  let effParams := effectiveStatefulParams m
  let pNames := effParams.map (·.name)
  let body := expandStatefulBodyWith methods m
  pNames.all (fun p => isSafeUserName p && !isLuName p) &&
  (dedupStringsOrder [] pNames).length == pNames.length &&
  noLuPrefixSStmts body &&
  (if !m.isPublic && hasAnyOutputSStmts m.body then true
   else checkSStmtsWF propNames methods (!m.isPublic) m.isPublic pNames [] body)

def checkSContractASTWF (c : SContractAST) : Bool :=
  let propNames := c.properties.map (·.name)
  let mNames := c.methods.map (·.name)
  c.properties.all (fun p => isSafeUserName p.name && !isLuName p.name && p.name != "txPreimage") &&
  (dedupStringsOrder [] mNames).length == mNames.length &&
  c.methods.all (checkSMethodASTWF propNames c.methods)

/-! ## Direct Big-Step Stateful AST Operational Semantics -/

/-- Runtime state of direct stateful AST evaluation (without ANF lowering). -/
structure SASTState where
  params  : List (String × Value) := []
  props   : List (String × Value) := []
  locals  : List (String × Value) := []
  outputs : List Output := []
  txCtx   : ByteArray := ByteArray.empty
  deriving Inhabited

def SASTState.lookupParam (s : SASTState) (nm : String) : Option Value :=
  (s.params.find? (·.fst == nm)).map Prod.snd

def SASTState.lookupProp (s : SASTState) (nm : String) : Option Value :=
  (s.props.find? (·.fst == nm)).map Prod.snd

def SASTState.lookupLocal (s : SASTState) (nm : String) : Option Value :=
  (s.locals.find? (·.fst == nm)).map Prod.snd

def SASTState.setLocal (s : SASTState) (nm : String) (v : Value) : SASTState :=
  { s with locals := (nm, v) :: s.locals }

def SASTState.setProp (s : SASTState) (nm : String) (v : Value) : SASTState :=
  { s with props := (nm, v) :: s.props.filter (·.fst != nm) }

def SASTState.restoreScope (after before : SASTState) : SASTState :=
  { after with locals := after.locals.filter (fun kv => (before.lookupLocal kv.1).isSome) }

/-- Project a stateful AST state to an `ANF.Eval.State` carrying identical `props`
(for `serializeStatePropsChecked`). -/
def SASTState.toPropsOnlyAnf (s : SASTState) : ANF.Eval.State :=
  { props := s.props }

/-! ### Single-Level Helper Evaluator (`evalSExprNoCall` / `evalSStmtsNoCall`) -/

mutual
/-- Single-level evaluator for private helper bodies (disallowing nested method calls),
mirroring `ANF.Eval.evalBindingsPSNoCall`. -/
def evalSExprNoCall (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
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
      let lv ← evalSExprNoCall props usesCodePart codePart s l
      let rv ← evalSExprNoCall props usesCodePart codePart s r
      evalBinOp op lv rv rt
  | .unaryOp op o rt => do
      let ov ← evalSExprNoCall props usesCodePart codePart s o
      evalUnaryOpStateful op ov rt
  | .call func args => do
      let vs ← evalSExprsNoCall props usesCodePart codePart s args
      match ← callBuiltinStateful? codePart func vs s.txCtx (props.any (fun p => !p.readonly)) with
      | some v => .ok v
      | none => .error (.unsupported s!"call {func}")
  | .methodCall nm _ => .error (.unsupported s!"nested method_call {nm}")
  | .ternary c t e => do
      let cv ← evalSExprNoCall props usesCodePart codePart s c
      match cv with
      | .vBool true => evalSExprNoCall props usesCodePart codePart s t
      | .vBool false => evalSExprNoCall props usesCodePart codePart s e
      | _ => .error (.typeError "if condition must be bool")
  | .arrayLit elems => do
      let vs ← evalSExprsNoCall props usesCodePart codePart s elems
      .ok (astArrayVal vs)
  | .checkPreimage pre _ => do
      let pv ← evalSExprNoCall props usesCodePart codePart s pre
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

def evalSExprsNoCall (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (s : SASTState) : List SExpr → EvalResult (List Value)
  | [] => .ok []
  | e :: es => do
      let v ← evalSExprNoCall props usesCodePart codePart s e
      let vs ← evalSExprsNoCall props usesCodePart codePart s es
      .ok (v :: vs)
end

mutual
def evalSStmtNoCall (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (s : SASTState) : SStmt → EvalResult (Option Value × SASTState)
  | .varDecl nm init => do
      let v ← evalSExprNoCall props usesCodePart codePart s init
      .ok (some v, s.setLocal nm v)
  | .assign nm val => do
      let v ← evalSExprNoCall props usesCodePart codePart s val
      .ok (some v, s.setLocal nm v)
  | .updateProp nm val => do
      let v ← evalSExprNoCall props usesCodePart codePart s val
      .ok (some v, s.setProp nm v)
  | .assert cond => do
      let v ← evalSExprNoCall props usesCodePart codePart s cond
      match v with
      | .vBool true => .ok (some (.vBool true), s)
      | .vBool false => .error .assertFailed
      | _ => .error (.typeError "assert expects boolean")
  | .ifStmt cond thn els => do
      let cv ← evalSExprNoCall props usesCodePart codePart s cond
      match cv with
      | .vBool true =>
          let (v, s2) ← evalSStmtsNoCall props usesCodePart codePart s thn
          .ok (v, SASTState.restoreScope s2 s)
      | .vBool false =>
          let (v, s2) ← evalSStmtsNoCall props usesCodePart codePart s els
          .ok (v, SASTState.restoreScope s2 s)
      | _ => .error (.typeError "if condition must be bool")
  | .ifOutput cond thn els bn => do
      let cv ← evalSExprNoCall props usesCodePart codePart s cond
      match cv with
      | .vBool true =>
          let (v?, s2) ← evalSStmtsNoCall props usesCodePart codePart s thn
          let outV := if hasAnyOutputSStmts thn then v?.getD (.vBytes ByteArray.empty) else .vBytes ByteArray.empty
          .ok (some outV, (SASTState.restoreScope s2 s).setLocal bn outV)
      | .vBool false =>
          let (v?, s2) ← evalSStmtsNoCall props usesCodePart codePart s els
          let outV := if hasAnyOutputSStmts els then v?.getD (.vBytes ByteArray.empty) else .vBytes ByteArray.empty
          .ok (some outV, (SASTState.restoreScope s2 s).setLocal bn outV)
      | _ => .error (.typeError "if condition must be bool")
  | .forLoop iv start count step body => do
      let s1 ← runSForLoopNoCall props usesCodePart codePart iv body count s start step
      .ok (some (.vBool true), s1)
  | .deserializeState pre => do
      let pv ← evalSExprNoCall props usesCodePart codePart s pre
      match pv.asBytes? with
      | some bytes =>
          let decoded ← deserializeStateChecked props usesCodePart codePart bytes
          let s2 := decoded.foldl (fun st (nm, val) => st.setProp nm val) s
          .ok (none, s2)
      | none => .error (.typeError "deserializeState expects bytes")
  | .addOutput sats svs bindName => do
      let satV ← evalSExprNoCall props usesCodePart codePart s sats
      let svVals ← evalSExprsNoCall props usesCodePart codePart s svs
      match valueAsNum? satV with
      | none => .error (.typeError "addOutput satoshis expects int")
      | some satI =>
          let stateProps := props.filter (fun p => !p.readonly)
          let stateBytes ← serializeAddOutputValsChecked svVals stateProps ByteArray.empty
          let outBytes ← computeStateOutputChecked codePart stateBytes satI (props.any (fun p => !p.readonly))
          let s1 : SASTState := { s with outputs := s.outputs ++ [.state satI svVals] }
          let s2 := match bindName with | some nm => s1.setLocal nm (.vBytes outBytes) | none => s1
          .ok (some (.vBytes outBytes), s2)
  | .addRawOutput sats sb bindName => do
      let satV ← evalSExprNoCall props usesCodePart codePart s sats
      let scrV ← evalSExprNoCall props usesCodePart codePart s sb
      match valueAsNum? satV, valueAsBytesNum? scrV with
      | some satI, some scrBytes =>
          let outBytes ← buildRawOutputChecked satI scrBytes
          let s1 : SASTState := { s with outputs := s.outputs ++ [.rawScript satI scrBytes] }
          let s2 := match bindName with | some nm => s1.setLocal nm (.vBytes outBytes) | none => s1
          .ok (some (.vBytes outBytes), s2)
      | _, _ => .error (.typeError "addRawOutput expects int and bytes")
  | .addDataOutput sats sb bindName => do
      let satV ← evalSExprNoCall props usesCodePart codePart s sats
      let scrV ← evalSExprNoCall props usesCodePart codePart s sb
      match valueAsNum? satV, valueAsBytesNum? scrV with
      | some satI, some scrBytes =>
          let outBytes ← buildRawOutputChecked satI scrBytes
          let s1 : SASTState := { s with outputs := s.outputs ++ [.dataOnly satI scrBytes] }
          let s2 := match bindName with | some nm => s1.setLocal nm (.vBytes outBytes) | none => s1
          .ok (some (.vBytes outBytes), s2)
      | _, _ => .error (.typeError "addDataOutput expects int and bytes")
  | .callMethod nm _ => .error (.unsupported s!"nested method_call {nm}")
  | .exprStmt e => do
      let v ← evalSExprNoCall props usesCodePart codePart s e
      .ok (some v, s)
  | .returnStmt e => do
      let v ← evalSExprNoCall props usesCodePart codePart s e
      .ok (some v, s)
termination_by st => (sizeOf st, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))

def evalSStmtsNoCall (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (s : SASTState) : List SStmt → EvalResult (Option Value × SASTState)
  | [] => .ok (none, s)
  | [st] => evalSStmtNoCall props usesCodePart codePart s st
  | st :: st2 :: rest => do
      let (_, s1) ← evalSStmtNoCall props usesCodePart codePart s st
      evalSStmtsNoCall props usesCodePart codePart s1 (st2 :: rest)
termination_by ss => (sizeOf ss, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))

def runSForLoopNoCall (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (iv : String) (body : List SStmt) :
    Nat → SASTState → Int → Int → EvalResult SASTState
  | 0, s, _, _ => .ok s
  | k + 1, s, cur, step => do
      let withIter : SASTState := { s with params := (iv, .vBigint cur) :: s.params }
      let (_, sNext) ← evalSStmtsNoCall props usesCodePart codePart withIter body
      let sRestored := SASTState.restoreScope sNext withIter
      let stripped : SASTState := { sRestored with params := sRestored.params.filter (·.fst != iv) }
      runSForLoopNoCall props usesCodePart codePart iv body k stripped (cur + step) step
termination_by k _ _ _ => (sizeOf body, k + 1)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))
end

/-- Direct AST private helper call matching `ANF.Eval.evalMethodCallPS`:
binds argument values to callee params, forwards `txPreimage` into `calleeProps`
when not already a contract property, evaluates the helper body via `evalSStmtsNoCall`,
and propagates updated `props` and `outputs` back to the caller state. -/
def evalMethodCallSAST (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List SMethodAST) (s : SASTState) (method : String) (argVals : List Value) :
    EvalResult (Value × SASTState) := do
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
        let (v?, calleeOut) ← evalSStmtsNoCall props usesCodePart codePart calleeState m.body
        let outProps : List (String × Value) :=
          if addedPreProp then calleeOut.props.filter (·.fst != "txPreimage") else calleeOut.props
        let sRet : SASTState := { s with props := outProps, outputs := calleeOut.outputs }
        match v? with
        | some v => .ok (v, sRet)
        | none => .error (.unsupported s!"method_call: empty callee body {method}")

mutual
/-- Direct big-step evaluator for stateful AST expressions (no ANF lowering).
All `SExpr` constructs are state-pure (including read-only private `methodCall`;
state-mutating private helper calls live in `SStmt.callMethod`). -/
def evalSExpr (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List SMethodAST) (s : SASTState) : SExpr → EvalResult Value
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
      let lv ← evalSExpr props usesCodePart codePart methods s l
      let rv ← evalSExpr props usesCodePart codePart methods s r
      evalBinOp op lv rv rt
  | .unaryOp op o rt => do
      let ov ← evalSExpr props usesCodePart codePart methods s o
      evalUnaryOpStateful op ov rt
  | .call func args => do
      let vs ← evalSExprs props usesCodePart codePart methods s args
      match ← callBuiltinStateful? codePart func vs s.txCtx (props.any (fun p => !p.readonly)) with
      | some v => .ok v
      | none => .error (.unsupported s!"call {func}")
  | .methodCall method args => do
      let vs ← evalSExprs props usesCodePart codePart methods s args
      let (v, _) ← evalMethodCallSAST props usesCodePart codePart methods s method vs
      .ok v
  | .ternary c t e => do
      let cv ← evalSExpr props usesCodePart codePart methods s c
      match cv with
      | .vBool true => evalSExpr props usesCodePart codePart methods s t
      | .vBool false => evalSExpr props usesCodePart codePart methods s e
      | _ => .error (.typeError "if condition must be bool")
  | .arrayLit elems => do
      let vs ← evalSExprs props usesCodePart codePart methods s elems
      .ok (astArrayVal vs)
  | .checkPreimage pre _ => do
      let pv ← evalSExpr props usesCodePart codePart methods s pre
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

def evalSExprs (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List SMethodAST) (s : SASTState) : List SExpr → EvalResult (List Value)
  | [] => .ok []
  | e :: es => do
      let v ← evalSExpr props usesCodePart codePart methods s e
      let vs ← evalSExprs props usesCodePart codePart methods s es
      .ok (v :: vs)
end

mutual
/-- Direct big-step evaluator for stateful AST statements. -/
def evalSStmt (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List SMethodAST) (s : SASTState) : SStmt → EvalResult (Option Value × SASTState)
  | .varDecl nm init => do
      let v ← evalSExpr props usesCodePart codePart methods s init
      .ok (none, s.setLocal nm v)
  | .assign nm val => do
      let v ← evalSExpr props usesCodePart codePart methods s val
      .ok (none, s.setLocal nm v)
  | .updateProp nm val => do
      let v ← evalSExpr props usesCodePart codePart methods s val
      .ok (none, s.setProp nm v)
  | .assert cond => do
      let v ← evalSExpr props usesCodePart codePart methods s cond
      match v with
      | .vBool true => .ok (none, s)
      | .vBool false => .error .assertFailed
      | _ => .error (.typeError "assert expects boolean")
  | .ifStmt cond thn els => do
      let cv ← evalSExpr props usesCodePart codePart methods s cond
      match cv with
      | .vBool true =>
          let (_, s2) ← evalSStmts props usesCodePart codePart methods s thn
          .ok (none, SASTState.restoreScope s2 s)
      | .vBool false =>
          let (_, s2) ← evalSStmts props usesCodePart codePart methods s els
          .ok (none, SASTState.restoreScope s2 s)
      | _ => .error (.typeError "if condition must be bool")
  | .ifOutput cond thn els bn => do
      let cv ← evalSExpr props usesCodePart codePart methods s cond
      match cv with
      | .vBool true =>
          let (v?, s2) ← evalSStmts props usesCodePart codePart methods s thn
          let outV := if hasAnyOutputSStmts thn then v?.getD (.vBytes ByteArray.empty) else .vBytes ByteArray.empty
          .ok (some outV, (SASTState.restoreScope s2 s).setLocal bn outV)
      | .vBool false =>
          let (v?, s2) ← evalSStmts props usesCodePart codePart methods s els
          let outV := if hasAnyOutputSStmts els then v?.getD (.vBytes ByteArray.empty) else .vBytes ByteArray.empty
          .ok (some outV, (SASTState.restoreScope s2 s).setLocal bn outV)
      | _ => .error (.typeError "if condition must be bool")
  | .forLoop iv start count step body => do
      let s1 ← runSForLoop props usesCodePart codePart methods iv body count s start step
      .ok (none, s1)
  | .deserializeState pre => do
      let pv ← evalSExpr props usesCodePart codePart methods s pre
      match pv.asBytes? with
      | some bytes =>
          let decoded ← deserializeStateChecked props usesCodePart codePart bytes
          let s2 := decoded.foldl (fun st (nm, val) => st.setProp nm val) s
          .ok (none, s2)
      | none => .error (.typeError "deserializeState expects bytes")
  | .addOutput sats svs bindName => do
      let satV ← evalSExpr props usesCodePart codePart methods s sats
      let svVals ← evalSExprs props usesCodePart codePart methods s svs
      match valueAsNum? satV with
      | none => .error (.typeError "addOutput satoshis expects int")
      | some satI =>
          let stateProps := props.filter (fun p => !p.readonly)
          let stateBytes ← serializeAddOutputValsChecked svVals stateProps ByteArray.empty
          let outBytes ← computeStateOutputChecked codePart stateBytes satI (props.any (fun p => !p.readonly))
          let s1 : SASTState := { s with outputs := s.outputs ++ [.state satI svVals] }
          let s2 := match bindName with | some nm => s1.setLocal nm (.vBytes outBytes) | none => s1
          .ok (some (.vBytes outBytes), s2)
  | .addRawOutput sats sb bindName => do
      let satV ← evalSExpr props usesCodePart codePart methods s sats
      let scrV ← evalSExpr props usesCodePart codePart methods s sb
      match valueAsNum? satV, valueAsBytesNum? scrV with
      | some satI, some scrBytes =>
          let outBytes ← buildRawOutputChecked satI scrBytes
          let s1 : SASTState := { s with outputs := s.outputs ++ [.rawScript satI scrBytes] }
          let s2 := match bindName with | some nm => s1.setLocal nm (.vBytes outBytes) | none => s1
          .ok (some (.vBytes outBytes), s2)
      | _, _ => .error (.typeError "addRawOutput expects int and bytes")
  | .addDataOutput sats sb bindName => do
      let satV ← evalSExpr props usesCodePart codePart methods s sats
      let scrV ← evalSExpr props usesCodePart codePart methods s sb
      match valueAsNum? satV, valueAsBytesNum? scrV with
      | some satI, some scrBytes =>
          let outBytes ← buildRawOutputChecked satI scrBytes
          let s1 : SASTState := { s with outputs := s.outputs ++ [.dataOnly satI scrBytes] }
          let s2 := match bindName with | some nm => s1.setLocal nm (.vBytes outBytes) | none => s1
          .ok (some (.vBytes outBytes), s2)
      | _, _ => .error (.typeError "addDataOutput expects int and bytes")
  | .callMethod method args => do
      let vs ← evalSExprs props usesCodePart codePart methods s args
      let (_, sRet) ← evalMethodCallSAST props usesCodePart codePart methods s method vs
      .ok (none, sRet)
  | .exprStmt e => do
      let _ ← evalSExpr props usesCodePart codePart methods s e
      .ok (none, s)
  | .returnStmt e => do
      let v ← evalSExpr props usesCodePart codePart methods s e
      .ok (some v, s)
termination_by st => (sizeOf st, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))

def evalSStmts (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List SMethodAST) (s : SASTState) : List SStmt → EvalResult (Option Value × SASTState)
  | [] => .ok (none, s)
  | [st] => evalSStmt props usesCodePart codePart methods s st
  | st :: st2 :: rest => do
      let (_, s1) ← evalSStmt props usesCodePart codePart methods s st
      evalSStmts props usesCodePart codePart methods s1 (st2 :: rest)
termination_by ss => (sizeOf ss, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))

def runSForLoop (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List SMethodAST) (iv : String) (body : List SStmt) :
    Nat → SASTState → Int → Int → EvalResult SASTState
  | 0, s, _, _ => .ok s
  | k + 1, s, cur, step => do
      let withIter : SASTState := { s with params := (iv, .vBigint cur) :: s.params }
      let (_, sNext) ← evalSStmts props usesCodePart codePart methods withIter body
      let sRestored := SASTState.restoreScope sNext withIter
      let stripped : SASTState := { sRestored with params := sRestored.params.filter (·.fst != iv) }
      runSForLoop props usesCodePart codePart methods iv body k stripped (cur + step) step
termination_by k _ _ _ => (sizeOf body, k + 1)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))
end

/-- Top-level direct evaluation of a stateful AST method. -/
def evalStatefulMethodAST (c : SContractAST) (usesCodePart : Bool) (codePart : ByteArray)
    (m : SMethodAST) (params props : List (String × Value)) (outputs : List Output := [])
    (initTxCtx : ByteArray := ByteArray.empty) :
    EvalResult (Option Value × SASTState) :=
  evalSStmts c.properties usesCodePart codePart c.methods
    { params, props, locals := [], outputs, txCtx := initTxCtx } (expandStatefulBodyWith c.methods m)

/-! ## Executable Stateful Pass-4 AST → ANF Lowering -/

/-- Emit the stateful branch merge tail for `results` (merged locals + arm-written properties):
Pass 1 snapshots each local via `@ref:r` and each property via `loadProp r` into `__merge$i`;
Pass 2 rebinds each local to `@ref:__merge$i` and updates each property via `updateProp r __merge$i`. -/
def emitStatefulMergeTail (results : List String) (armProps : List String)
    (startTemp : Nat) : List ANFBinding × Nat :=
  let snaps := results.mapIdx (fun idx r =>
    if armProps.contains r then
      ⟨mergeTempName idx, .loadProp r, none⟩
    else
      ⟨mergeTempName idx, .loadConst (.refAlias r), none⟩)
  let rec mkRebinds (idx nextT : Nat) : List String → List ANFBinding × Nat
    | [] => ([], nextT)
    | r :: rs =>
        if armProps.contains r then
          let b : ANFBinding := ⟨tempName nextT, .updateProp r (mergeTempName idx), none⟩
          let (rest, finalT) := mkRebinds (idx + 1) (nextT + 1) rs
          (b :: rest, finalT)
        else
          let b : ANFBinding := ⟨r, .loadConst (.refAlias (mergeTempName idx)), none⟩
          let (rest, finalT) := mkRebinds (idx + 1) nextT rs
          (b :: rest, finalT)
  let (rebinds, finalT) := mkRebinds 0 startTemp results
  (snaps ++ rebinds, finalT)

/-- True iff the binding list does not end with a binding named `ref` (requiring
explicit `@ref:ref` materialization for ternary/return value positioning). -/
def needsRefMaterialize (bs : List ANFBinding) (ref : String) : Bool :=
  match bs.getLast? with
  | some b => b.name != ref
  | none => true

mutual
def lowerSExpr (ctx : LowerCtx) : SExpr → String × LowerCtx
  | .intLit i => ctx.emitFresh (.loadConst (.int i))
  | .boolLit b => ctx.emitFresh (.loadConst (.bool b))
  | .bytesLit bs => ctx.emitFresh (.loadConst (.bytes bs))
  | .var nm =>
      if ctx.locals.contains nm then (nm, ctx)
      else ctx.emitFresh (.loadParam nm)
  | .prop nm => ctx.emitFresh (.loadProp nm)
  | .binOp op l r rt =>
      let (lRef, ctx1) := lowerSExpr ctx l
      let (rRef, ctx2) := lowerSExpr ctx1 r
      ctx2.emitFresh (.binOp op lRef rRef rt)
  | .unaryOp op o rt =>
      let (oRef, ctx1) := lowerSExpr ctx o
      ctx1.emitFresh (.unaryOp op oRef rt)
  | .call func args =>
      let (argRefs, ctx1) := lowerSExprs ctx args
      ctx1.emitFresh (.call func argRefs)
  | .methodCall method args =>
      let (argRefs, ctx1) := lowerSExprs ctx args
      let (thisRef, ctx2) := ctx1.emitFresh (.loadConst .thisRef)
      ctx2.emitFresh (.methodCall thisRef method argRefs)
  | .ternary c t e =>
      let (cRef, ctx1) := lowerSExpr ctx c
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      let (tRef, tCtx) := lowerSExpr tInit t
      let tCtx' :=
        if !needsRefMaterialize tCtx.bindings tRef then tCtx
        else (tCtx.emitFresh (.loadConst (.refAlias tRef))).2
      let eInit : LowerCtx := { nextTemp := tCtx'.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      let (eRef, eCtx) := lowerSExpr eInit e
      let eCtx' :=
        if !needsRefMaterialize eCtx.bindings eRef then eCtx
        else (eCtx.emitFresh (.loadConst (.refAlias eRef))).2
      let ctxMerged : LowerCtx := { ctx1 with nextTemp := eCtx'.nextTemp }
      ctxMerged.emitFresh (.ifVal cRef tCtx'.bindings eCtx'.bindings [])
  | .arrayLit elems =>
      let (elemRefs, ctx1) := lowerSExprs ctx elems
      ctx1.emitFresh (.arrayLiteral elemRefs)
  | .checkPreimage pre flag =>
      let (pRef, ctx1) := lowerSExpr ctx pre
      ctx1.emitFresh (.checkPreimage pRef flag .lowS)
  | .getStateScript =>
      ctx.emitFresh .getStateScript
  | .currentBlockHeight useProp =>
      let (preRef, ctx1) :=
        if useProp then ctx.emitFresh (.loadProp "txPreimage")
        else if ctx.locals.contains "txPreimage" then ("txPreimage", ctx)
        else ctx.emitFresh (.loadParam "txPreimage")
      let (ltRef, ctx2) := ctx1.emitFresh (.call "extractLocktime" [preRef])
      let (limRef, ctx3) := ctx2.emitFresh (.loadConst (.int 500000000))
      let (okRef, ctx4) := ctx3.emitFresh (.binOp "<" ltRef limRef none)
      let (_, ctx5) := ctx4.emitFresh (.assert okRef)
      (ltRef, ctx5)

def lowerSExprs (ctx : LowerCtx) : List SExpr → List String × LowerCtx
  | [] => ([], ctx)
  | e :: es =>
      let (r, ctx1) := lowerSExpr ctx e
      let (rs, ctx2) := lowerSExprs ctx1 es
      (r :: rs, ctx2)
end

/-- Rename the final binding in `bs` from `ref` to `nm` when `bs` ends with `ref`
(used for compiler-internal `___ep_*` / `___inl_*` bindings to avoid emitting a
redundant `@ref:` alias after `method_call` inlining). -/
def renameLastBinding? (bs : List ANFBinding) (ref nm : String) : Option (List ANFBinding) :=
  match bs.reverse with
  | ⟨bName, bVal, bLoc⟩ :: revRest =>
      if bName == ref then some ((⟨nm, bVal, bLoc⟩ :: revRest).reverse)
      else none
  | [] => none

mutual
def lowerSStmt (propNames : List String) (ctx : LowerCtx) (st : SStmt)
    (readsAfter : List String := []) : LowerCtx :=
  match st with
  | .varDecl nm init =>
      let (valRef, initCtx) := lowerSExpr { ctx with bindings := [] } init
      let ctx1 : LowerCtx := { initCtx with bindings := ctx.bindings ++ initCtx.bindings }
      let ctx2 :=
        if nm.startsWith "___ep_" || nm.startsWith "___inl_" then
          match renameLastBinding? initCtx.bindings valRef nm with
          | some bs' => { initCtx with bindings := ctx.bindings ++ bs' }
          | none => ctx1.emitNamed nm (.loadConst (.refAlias valRef))
        else
          ctx1.emitNamed nm (.loadConst (.refAlias valRef))
      { ctx2 with locals := nm :: ctx2.locals }
  | .assign nm val =>
      let (valRef, ctx1) := lowerSExpr ctx val
      ctx1.emitNamed nm (.loadConst (.refAlias valRef))
  | .updateProp nm val =>
      let (valRef, ctx1) := lowerSExpr ctx val
      (ctx1.emitFresh (.updateProp nm valRef)).2
  | .assert cond =>
      let (cRef, ctx1) := lowerSExpr ctx cond
      (ctx1.emitFresh (.assert cRef)).2
  | .ifStmt cond thn els =>
      let (cRef, ctx1) := lowerSExpr ctx cond
      let directLocals :=
        (dedupStringsOrder [] (directAssignedNamesSStmts thn ++ directAssignedNamesSStmts els)).filter
          (ctx1.locals.contains ·)
      let nestedLocals :=
        (dedupStringsOrder directLocals (nestedAssignedNamesSStmts false thn ++ nestedAssignedNamesSStmts false els)).filter
          (fun nm => ctx1.locals.contains nm && readsAfter.contains nm)
      let reassigned := directLocals ++ nestedLocals
      let armProps := updatedPropsSStmts thn ++ updatedPropsSStmts els
      let propResults := propNames.filter (armProps.contains ·)
      let resultNames := reassigned ++ propResults
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      let tCtx := lowerSStmts propNames tInit thn readsAfter
      let eInit : LowerCtx := { nextTemp := tCtx.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      let eCtx := lowerSStmts propNames eInit els readsAfter
      let declares := reassigned.length ≥ 2 || (resultNames.length ≥ 1 && !eCtx.bindings.isEmpty)
      let (thnBs, elsBs, results, finalTemp) :=
        if declares then
          let (tTail, tNext) := emitStatefulMergeTail resultNames armProps tCtx.nextTemp
          let (eTail, eNext) := emitStatefulMergeTail resultNames armProps (Nat.max eCtx.nextTemp tNext)
          (tCtx.bindings ++ tTail, eCtx.bindings ++ eTail, resultNames, eNext)
        else
          (tCtx.bindings, eCtx.bindings, [], eCtx.nextTemp)
      let ctxMerged : LowerCtx := { ctx1 with nextTemp := finalTemp }
      (ctxMerged.emitFresh (.ifVal cRef thnBs elsBs results)).2
  | .ifOutput cond thn els bindName =>
      let (cRef, ctx1) := lowerSExpr ctx cond
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      let tCtx0 := lowerSStmts propNames tInit thn readsAfter
      let tCtx :=
        if hasAnyOutputSStmts thn then tCtx0
        else (tCtx0.emitFresh (.loadConst (.bytes ByteArray.empty))).2
      let eInit : LowerCtx := { nextTemp := tCtx.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      let eCtx0 := lowerSStmts propNames eInit els readsAfter
      let eCtx :=
        if hasAnyOutputSStmts els then eCtx0
        else (eCtx0.emitFresh (.loadConst (.bytes ByteArray.empty))).2
      let ctxMerged : LowerCtx := { ctx1 with nextTemp := eCtx.nextTemp }
      let ctx2 := ctxMerged.emitNamed bindName (.ifVal cRef tCtx.bindings eCtx.bindings [])
      { ctx2 with locals := bindName :: ctx2.locals }
  | .forLoop iv start count step body =>
      let bodyReads := sstmtsReads body ++ readsAfter
      let bInit : LowerCtx := { nextTemp := ctx.nextTemp, params := iv :: ctx.params, locals := ctx.locals, bindings := [] }
      let bCtx := lowerSStmts propNames bInit body bodyReads
      let ctxAfter : LowerCtx := { ctx with nextTemp := bCtx.nextTemp }
      (ctxAfter.emitFresh (.loop count bCtx.bindings iv start step)).2
  | .deserializeState pre =>
      let (pRef, ctx1) := lowerSExpr ctx pre
      (ctx1.emitFresh (.deserializeState pRef)).2
  | .addOutput sats svs bindName =>
      let (satRef, ctx1) := lowerSExpr ctx sats
      let (svRefs, ctx2) := lowerSExprs ctx1 svs
      match bindName with
      | none => (ctx2.emitFresh (.addOutput satRef svRefs "")).2
      | some nm =>
          let ctx3 := ctx2.emitNamed nm (.addOutput satRef svRefs "")
          { ctx3 with locals := nm :: ctx3.locals }
  | .addRawOutput sats sb bindName =>
      let (satRef, ctx1) := lowerSExpr ctx sats
      let (sbRef, ctx2) := lowerSExpr ctx1 sb
      match bindName with
      | none => (ctx2.emitFresh (.addRawOutput satRef sbRef)).2
      | some nm =>
          let ctx3 := ctx2.emitNamed nm (.addRawOutput satRef sbRef)
          { ctx3 with locals := nm :: ctx3.locals }
  | .addDataOutput sats sb bindName =>
      let (satRef, ctx1) := lowerSExpr ctx sats
      let (sbRef, ctx2) := lowerSExpr ctx1 sb
      match bindName with
      | none => (ctx2.emitFresh (.addDataOutput satRef sbRef)).2
      | some nm =>
          let ctx3 := ctx2.emitNamed nm (.addDataOutput satRef sbRef)
          { ctx3 with locals := nm :: ctx3.locals }
  | .callMethod method args =>
      let (argRefs, ctx1) := lowerSExprs ctx args
      let (thisRef, ctx2) := ctx1.emitFresh (.loadConst .thisRef)
      (ctx2.emitFresh (.methodCall thisRef method argRefs)).2
  | .exprStmt e =>
      (lowerSExpr ctx e).2
  | .returnStmt e =>
      let (rRef, ctx1) := lowerSExpr ctx e
      if !needsRefMaterialize ctx1.bindings rRef then ctx1
      else (ctx1.emitFresh (.loadConst (.refAlias rRef))).2

def lowerSStmts (propNames : List String) (ctx : LowerCtx) (ss : List SStmt)
    (readsAfter : List String := []) : LowerCtx :=
  match ss with
  | [] => ctx
  | st :: rest =>
      lowerSStmts propNames (lowerSStmt propNames ctx st (sstmtsReads rest ++ readsAfter)) rest readsAfter
end

/-- Lower a stateful method within contract context `(propNames, methods)`,
applying Pass-4 expansion and top-level C20 `liftUpdateChainsGo`. -/
def lowerStatefulMethodIn (propNames : List String) (methods : List SMethodAST) (m : SMethodAST) : ANFMethod :=
  let effParams := effectiveStatefulParams m
  let initCtx : LowerCtx := { nextTemp := 0, params := effParams.map (·.name), locals := [], bindings := [] }
  let body := expandStatefulBodyWith methods m
  let lifted := if m.isPublic then liftUpdateChainsGo propNames 0 body else body
  let finalCtx := lowerSStmts propNames initCtx lifted
  { name := m.name, params := effParams, body := finalCtx.bindings, isPublic := m.isPublic }

/-- Lower a stateful method in the context of its owning contract `c`. -/
def lowerStatefulMethodOf (c : SContractAST) (m : SMethodAST) : ANFMethod :=
  lowerStatefulMethodIn (c.properties.map (·.name)) c.methods m

/-- Legacy standalone stateful method lowering alias. -/
def lowerStatefulMethod (m : SMethodAST) : ANFMethod :=
  lowerStatefulMethodIn [] [] m

def lowerStatefulContract (c : SContractAST) : ANFProgram :=
  let propNames := c.properties.map (·.name)
  { contractName := c.contractName
    properties := c.properties
    methods := c.methods.map (lowerStatefulMethodIn propNames c.methods) }

-- Wave 86 (PR #312 Pass 4 parity `#guard` regression suite):
-- 1. F-0169: chain whose discriminant `x` was bound/reassigned earlier (`let x = ~d`) is NOT lifted,
--    whereas an untouched parameter discriminant `sel` IS lifted.
#guard
  let chain (v : String) : SStmt :=
    .ifStmt (.binOp "===" (.var v) (.intLit 0) (some "bigint"))
      [.updateProp "a" (.intLit 1)]
      [.ifStmt (.binOp "===" (.var v) (.intLit 1) (some "bigint"))
        [.updateProp "b" (.intLit 2)]
        [.assert (.boolLit false)]]
  let unsafeOk :=
    match liftUpdateChainsGo ["a", "b"] 0 [.varDecl "x" (.unaryOp "~" (.var "d") none), chain "x"] with
    | [.varDecl "x" _, .ifStmt _ _ _] => true
    | _ => false
  let safeOk :=
    match liftUpdateChainsGo ["a", "b"] 0 [chain "sel"] with
    | .varDecl "___lu_0" _ :: _ => true
    | _ => false
  unsafeOk && safeOk

-- 2. F-0027: chain whose arm rebinds a local variable (`k = 5; this.a = 1`) is NOT lifted.
#guard
  let armRebindChain : SStmt :=
    .ifStmt (.binOp "===" (.var "sel") (.intLit 0) (some "bigint"))
      [.assign "k" (.intLit 5), .updateProp "a" (.intLit 1)]
      [.ifStmt (.binOp "===" (.var "sel") (.intLit 1) (some "bigint"))
        [.updateProp "b" (.intLit 2)]
        [.assert (.boolLit false)]]
  (extractUpdateChain ["a", "b"] armRebindChain).isNone

-- 3. F-0167: inlining an output helper with local `tmp` twice renames the second inline's
--    `tmp` to `___inl_1_tmp` (preventing collision) while keeping the first inline's `tmp` unchanged.
#guard
  let helper : SMethodAST :=
    { name := "emitOut", params := [{ name := "amt", type := .bigint }], isPublic := false,
      body := [.varDecl "tmp" (.binOp "+" (.var "amt") (.intLit 1) (some "bigint")),
               .addRawOutput (.var "tmp") (.bytesLit ByteArray.empty) none] }
  let body : List SStmt := [.callMethod "emitOut" [.intLit 10], .callMethod "emitOut" [.intLit 20]]
  match inlineOutputHelpersGo [helper] 0 body with
  | [ .varDecl "___inl_0_amt" _
    , .varDecl "tmp" _
    , .addRawOutput (.var "tmp") _ none
    , .varDecl "___inl_1_amt" _
    , .varDecl "___inl_1_tmp" _
    , .addRawOutput (.var "___inl_1_tmp") _ none ] => true
  | _ => false

-- 4. F-0131: returning an outer local `r` from an empty stateful branch/context emits `@ref:r`.
#guard
  let emptyCtx : LowerCtx := { nextTemp := 4, params := ["p"], locals := ["r"], bindings := [] }
  match (lowerSStmt [] emptyCtx (.returnStmt (.var "r"))).bindings with
  | [⟨"t4", .loadConst (.refAlias "r"), none⟩] => true
  | _ => false

end RunarVerification.Frontend
