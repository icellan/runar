/-
  RunarVerification/Frontend/Stateful.lean

  Wave 14: Stateful Rúnar Contract AST, Direct Stateful Operational Semantics,
  and Executable Pass-4 Stateful AST → ANF Lowering (`StatefulSmartContract`).

  Extends Wave 9 (`Frontend/{AST,Eval,Lower}.lean`) to cover `StatefulSmartContract`:
    - Stateful expressions: `getStateScript`, `checkPreimage` (lowS), plus all
      Core expressions (`intLit`, `boolLit`, `bytesLit`, `var`, `prop`, `binOp`,
      `unaryOp`, `call`, `ternary`, `arrayLit`).
    - Stateful statements: `updateProp` (`this.x = e`), `deserializeState`,
      `addOutput`, `addRawOutput`, `addDataOutput`, plus all Core statements
      (`varDecl`, `assign`, `assert`, `ifStmt`, `forLoop`, `exprStmt`, `returnStmt`).
    - Pass-4 automatic stateful prologue (`checkPreimage + assert +
      extractSigHashType + deserializeState`) and continuation epilogue
      (`extractAmount + _newAmount >= + [changeOutput] + getStateScript +
      computeStateOutput + hash256 + extractOutputHash === + assert`), matching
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
  | intLit        (value : Int) : SExpr
  | boolLit       (value : Bool) : SExpr
  | bytesLit      (value : ByteArray) : SExpr
  | var           (name : String) : SExpr
  | prop          (name : String) : SExpr
  | binOp         (op : String) (left right : SExpr) (resultType : Option String := none) : SExpr
  | unaryOp       (op : String) (operand : SExpr) (resultType : Option String := none) : SExpr
  | call          (func : String) (args : List SExpr) : SExpr
  | ternary       (cond thenExpr elseExpr : SExpr) : SExpr
  | arrayLit      (elems : List SExpr) : SExpr
  | checkPreimage (preimage : SExpr) (sighashFlag : Option Nat := none) : SExpr
  | getStateScript : SExpr
  deriving Inhabited

/-- Stateful statement AST extending Core `Stmt` with property mutation,
preimage state deserialization, and output construction. -/
inductive SStmt where
  | varDecl          (name : String) (init : SExpr) : SStmt
  | assign           (name : String) (value : SExpr) : SStmt
  | updateProp       (name : String) (value : SExpr) : SStmt
  | assert           (cond : SExpr) : SStmt
  | ifStmt           (cond : SExpr) (thenBody elseBody : List SStmt) : SStmt
  | forLoop          (iterVar : String) (start : Int) (count : Nat) (step : Int)
                     (body : List SStmt) : SStmt
  | deserializeState (preimage : SExpr) : SStmt
  | addOutput        (satoshis : SExpr) (stateValues : List SExpr) (bindName : Option String := none) : SStmt
  | addRawOutput     (satoshis : SExpr) (scriptBytes : SExpr) (bindName : Option String := none) : SStmt
  | addDataOutput    (satoshis : SExpr) (scriptBytes : SExpr) (bindName : Option String := none) : SStmt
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

/-! ## Pass-4 Auto-Injection Expansion (Prologue & Continuation Epilogue) -/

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

/-- Tag top-level `addOutput`/`addRawOutput`/`addDataOutput` statements with fresh
epilogue-internal local names so the continuation epilogue can concatenate their
exact emitted output byte strings in declaration order, matching `04-anf-lower.ts`. -/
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

/-- Full statement list of a stateful method after Pass-4 prologue/epilogue expansion. -/
def expandStatefulBody (m : SMethodAST) : List SStmt :=
  if !m.isPublic then m.body
  else match m.continuation with
  | .manual => m.body
  | .autoWithChange | .autoMultiOutput =>
      let (body', outNames, dataNames) := tagOutputsStmtsGo 0 0 m.body
      statefulPrologueStmts none 65 true ++ body' ++
        statefulContinuationEpilogue true outNames dataNames m.hasReplayGuard
  | .autoSingleForkId | .autoMultiOutputSingle =>
      let (body', outNames, dataNames) := tagOutputsStmtsGo 0 0 m.body
      statefulPrologueStmts (some 67) 67 true ++ body' ++
        statefulContinuationEpilogue false outNames dataNames m.hasReplayGuard
  | .autoTerminal =>
      statefulPrologueStmts none 65 true ++ m.body
  | .autoTerminalSingle =>
      statefulPrologueStmts (some 67) 67 true ++ m.body
  | .autoTerminalNoState =>
      statefulPrologueStmts none 65 false ++ m.body

/-! ## Static Hygiene & Well-Formedness Checker -/

mutual
def assignedNamesSStmt : SStmt → List String
  | .assign nm _ => [nm]
  | .ifStmt _ thn els => assignedNamesSStmts thn ++ assignedNamesSStmts els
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
def checkSExprWF (params locals : List String) : SExpr → Bool
  | .intLit _ | .boolLit _ | .bytesLit _ | .getStateScript => true
  | .var nm => isSafeUserName nm && (locals.contains nm || params.contains nm)
  | .prop nm => isSafeUserName nm
  | .binOp _ l r _ => checkSExprWF params locals l && checkSExprWF params locals r
  | .unaryOp _ o _ => checkSExprWF params locals o
  | .call _ args => checkSExprsWF params locals args
  | .ternary c t e =>
      checkSExprWF params locals c && checkSExprWF params locals t && checkSExprWF params locals e
  | .arrayLit elems => checkSExprsWF params locals elems
  | .checkPreimage p _ => checkSExprWF params locals p

def checkSExprsWF (params locals : List String) : List SExpr → Bool
  | [] => true
  | e :: es => checkSExprWF params locals e && checkSExprsWF params locals es
end

mutual
def checkSStmtsWF (allowReturn : Bool) (params locals : List String) : List SStmt → Bool
  | [] => true
  | [.returnStmt e] => allowReturn && checkSExprWF params locals e
  | .returnStmt _ :: _ :: _ => false
  | .varDecl nm init :: rest =>
      isSafeUserName nm &&
      !locals.contains nm &&
      !params.contains nm &&
      checkSExprWF params locals init &&
      checkSStmtsWF allowReturn params (nm :: locals) rest
  | .assign nm val :: rest =>
      isSafeUserName nm &&
      locals.contains nm &&
      checkSExprWF params locals val &&
      checkSStmtsWF allowReturn params locals rest
  | .updateProp nm val :: rest =>
      isSafeUserName nm &&
      checkSExprWF params locals val &&
      checkSStmtsWF allowReturn params locals rest
  | .assert cond :: rest =>
      checkSExprWF params locals cond &&
      checkSStmtsWF allowReturn params locals rest
  | .ifStmt cond thn els :: rest =>
      checkSExprWF params locals cond &&
      checkSStmtsWF false params locals thn &&
      checkSStmtsWF false params locals els &&
      checkSStmtsWF allowReturn params locals rest
  | .forLoop iv _ _ _ body :: rest =>
      isSafeUserName iv &&
      !locals.contains iv &&
      !params.contains iv &&
      checkSStmtsWF false (iv :: params) locals body &&
      checkSStmtsWF allowReturn params locals rest
  | .deserializeState pre :: rest =>
      checkSExprWF params locals pre &&
      checkSStmtsWF allowReturn params locals rest
  | .addOutput sats svs bindName :: rest =>
      checkSExprWF params locals sats &&
      checkSExprsWF params locals svs &&
      match bindName with
      | none => checkSStmtsWF allowReturn params locals rest
      | some nm =>
          isSafeUserName nm && !locals.contains nm && !params.contains nm &&
          checkSStmtsWF allowReturn params (nm :: locals) rest
  | .addRawOutput sats sb bindName :: rest =>
      checkSExprWF params locals sats &&
      checkSExprWF params locals sb &&
      match bindName with
      | none => checkSStmtsWF allowReturn params locals rest
      | some nm =>
          isSafeUserName nm && !locals.contains nm && !params.contains nm &&
          checkSStmtsWF allowReturn params (nm :: locals) rest
  | .addDataOutput sats sb bindName :: rest =>
      checkSExprWF params locals sats &&
      checkSExprWF params locals sb &&
      match bindName with
      | none => checkSStmtsWF allowReturn params locals rest
      | some nm =>
          isSafeUserName nm && !locals.contains nm && !params.contains nm &&
          checkSStmtsWF allowReturn params (nm :: locals) rest
  | .exprStmt e :: rest =>
      checkSExprWF params locals e &&
      checkSStmtsWF allowReturn params locals rest
end

def checkSMethodASTWF (m : SMethodAST) : Bool :=
  let effParams := effectiveStatefulParams m
  let pNames := effParams.map (·.name)
  pNames.all isSafeUserName &&
  (dedupStringsOrder [] pNames).length == pNames.length &&
  checkSStmtsWF (!m.isPublic) pNames [] (expandStatefulBody m)

def checkSContractASTWF (c : SContractAST) : Bool :=
  c.properties.all (fun p => isSafeUserName p.name) &&
  c.methods.all checkSMethodASTWF

/-! ## Direct Big-Step Stateful AST Operational Semantics -/

/-- Runtime state of direct stateful AST evaluation (without ANF lowering). -/
structure SASTState where
  params  : List (String × Value) := []
  props   : List (String × Value) := []
  locals  : List (String × Value) := []
  outputs : List Output := []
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

mutual
/-- Direct big-step evaluator for stateful AST expressions (no ANF lowering).
All `SExpr` constructs are state-pure (mutations live in `SStmt`). -/
def evalSExpr (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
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
      let lv ← evalSExpr props usesCodePart codePart s l
      let rv ← evalSExpr props usesCodePart codePart s r
      evalBinOp op lv rv rt
  | .unaryOp op o rt => do
      let ov ← evalSExpr props usesCodePart codePart s o
      evalUnaryOp op ov rt
  | .call func args => do
      let vs ← evalSExprs props usesCodePart codePart s args
      match ← callBuiltinStateful? codePart func vs with
      | some v => .ok v
      | none => .error (.unsupported s!"call {func}")
  | .ternary c t e => do
      let cv ← evalSExpr props usesCodePart codePart s c
      match cv with
      | .vBool true => evalSExpr props usesCodePart codePart s t
      | .vBool false => evalSExpr props usesCodePart codePart s e
      | _ => .error (.typeError "if condition must be bool")
  | .arrayLit elems => do
      let vs ← evalSExprs props usesCodePart codePart s elems
      .ok (astArrayVal vs)
  | .checkPreimage pre _ => do
      let pv ← evalSExpr props usesCodePart codePart s pre
      match pv.asBytes? with
      | some bytes =>
          if !(Crypto.checkPreimage bytes) then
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

def evalSExprs (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (s : SASTState) : List SExpr → EvalResult (List Value)
  | [] => .ok []
  | e :: es => do
      let v ← evalSExpr props usesCodePart codePart s e
      let vs ← evalSExprs props usesCodePart codePart s es
      .ok (v :: vs)
end

mutual
/-- Direct big-step evaluator for stateful AST statements. -/
def evalSStmt (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (s : SASTState) : SStmt → EvalResult (Option Value × SASTState)
  | .varDecl nm init => do
      let v ← evalSExpr props usesCodePart codePart s init
      .ok (none, s.setLocal nm v)
  | .assign nm val => do
      let v ← evalSExpr props usesCodePart codePart s val
      .ok (none, s.setLocal nm v)
  | .updateProp nm val => do
      let v ← evalSExpr props usesCodePart codePart s val
      .ok (none, s.setProp nm v)
  | .assert cond => do
      let v ← evalSExpr props usesCodePart codePart s cond
      match v with
      | .vBool true => .ok (none, s)
      | .vBool false => .error .assertFailed
      | _ => .error (.typeError "assert expects boolean")
  | .ifStmt cond thn els => do
      let cv ← evalSExpr props usesCodePart codePart s cond
      match cv with
      | .vBool true =>
          let (_, s2) ← evalSStmts props usesCodePart codePart s thn
          .ok (none, SASTState.restoreScope s2 s)
      | .vBool false =>
          let (_, s2) ← evalSStmts props usesCodePart codePart s els
          .ok (none, SASTState.restoreScope s2 s)
      | _ => .error (.typeError "if condition must be bool")
  | .forLoop iv start count step body => do
      let s1 ← runSForLoop props usesCodePart codePart iv body count s start step
      .ok (none, s1)
  | .deserializeState pre => do
      let pv ← evalSExpr props usesCodePart codePart s pre
      match pv.asBytes? with
      | some bytes =>
          let decoded ← deserializeStateChecked props usesCodePart codePart bytes
          let s2 := decoded.foldl (fun st (nm, val) => st.setProp nm val) s
          .ok (none, s2)
      | none => .error (.typeError "deserializeState expects bytes")
  | .addOutput sats svs bindName => do
      let satV ← evalSExpr props usesCodePart codePart s sats
      let svVals ← evalSExprs props usesCodePart codePart s svs
      match valueAsNum? satV with
      | none => .error (.typeError "addOutput satoshis expects int")
      | some satI =>
          let stateProps := props.filter (fun p => !p.readonly)
          let stateBytes ← serializeAddOutputValsChecked svVals stateProps ByteArray.empty
          let outBytes ← computeStateOutputChecked codePart stateBytes satI
          let s1 : SASTState := { s with outputs := s.outputs ++ [.state satI svVals] }
          let s2 := match bindName with | some nm => s1.setLocal nm (.vBytes outBytes) | none => s1
          .ok (none, s2)
  | .addRawOutput sats sb bindName => do
      let satV ← evalSExpr props usesCodePart codePart s sats
      let scrV ← evalSExpr props usesCodePart codePart s sb
      match valueAsNum? satV, valueAsBytesNum? scrV with
      | some satI, some scrBytes =>
          let outBytes ← buildRawOutputChecked satI scrBytes
          let s1 : SASTState := { s with outputs := s.outputs ++ [.rawScript satI scrBytes] }
          let s2 := match bindName with | some nm => s1.setLocal nm (.vBytes outBytes) | none => s1
          .ok (none, s2)
      | _, _ => .error (.typeError "addRawOutput expects int and bytes")
  | .addDataOutput sats sb bindName => do
      let satV ← evalSExpr props usesCodePart codePart s sats
      let scrV ← evalSExpr props usesCodePart codePart s sb
      match valueAsNum? satV, valueAsBytesNum? scrV with
      | some satI, some scrBytes =>
          let outBytes ← buildRawOutputChecked satI scrBytes
          let s1 : SASTState := { s with outputs := s.outputs ++ [.dataOnly satI scrBytes] }
          let s2 := match bindName with | some nm => s1.setLocal nm (.vBytes outBytes) | none => s1
          .ok (none, s2)
      | _, _ => .error (.typeError "addDataOutput expects int and bytes")
  | .exprStmt e => do
      let _ ← evalSExpr props usesCodePart codePart s e
      .ok (none, s)
  | .returnStmt e => do
      let v ← evalSExpr props usesCodePart codePart s e
      .ok (some v, s)
termination_by st => (sizeOf st, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))

def evalSStmts (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (s : SASTState) : List SStmt → EvalResult (Option Value × SASTState)
  | [] => .ok (none, s)
  | [st] => evalSStmt props usesCodePart codePart s st
  | st :: st2 :: rest => do
      let (_, s1) ← evalSStmt props usesCodePart codePart s st
      evalSStmts props usesCodePart codePart s1 (st2 :: rest)
termination_by ss => (sizeOf ss, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))

def runSForLoop (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (iv : String) (body : List SStmt) :
    Nat → SASTState → Int → Int → EvalResult SASTState
  | 0, s, _, _ => .ok s
  | k + 1, s, cur, step => do
      let withIter : SASTState := { s with params := (iv, .vBigint cur) :: s.params }
      let (_, sNext) ← evalSStmts props usesCodePart codePart withIter body
      let sRestored := SASTState.restoreScope sNext withIter
      let stripped : SASTState := { sRestored with params := sRestored.params.filter (·.fst != iv) }
      runSForLoop props usesCodePart codePart iv body k stripped (cur + step) step
termination_by k _ _ _ => (sizeOf body, k + 1)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))
end

/-- Top-level direct evaluation of a stateful AST method. -/
def evalStatefulMethodAST (c : SContractAST) (usesCodePart : Bool) (codePart : ByteArray)
    (m : SMethodAST) (params props : List (String × Value)) (outputs : List Output := []) :
    EvalResult (Option Value × SASTState) :=
  evalSStmts c.properties usesCodePart codePart
    { params, props, locals := [], outputs } (expandStatefulBody m)

/-! ## Executable Stateful Pass-4 AST → ANF Lowering -/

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
  | .ternary c t e =>
      let (cRef, ctx1) := lowerSExpr ctx c
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      let (tRef, tCtx) := lowerSExpr tInit t
      let tCtx' :=
        if tCtx.nextTemp > tInit.nextTemp then tCtx
        else (tCtx.emitFresh (.loadConst (.refAlias tRef))).2
      let eInit : LowerCtx := { nextTemp := tCtx'.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      let (eRef, eCtx) := lowerSExpr eInit e
      let eCtx' :=
        if eCtx.nextTemp > eInit.nextTemp then eCtx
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

def lowerSExprs (ctx : LowerCtx) : List SExpr → List String × LowerCtx
  | [] => ([], ctx)
  | e :: es =>
      let (r, ctx1) := lowerSExpr ctx e
      let (rs, ctx2) := lowerSExprs ctx1 es
      (r :: rs, ctx2)
end

mutual
def lowerSStmt (ctx : LowerCtx) : SStmt → LowerCtx
  | .varDecl nm init =>
      let (valRef, ctx1) := lowerSExpr ctx init
      let ctx2 := ctx1.emitNamed nm (.loadConst (.refAlias valRef))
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
      let reassigned :=
        (dedupStringsOrder [] (directAssignedNamesSStmts thn ++ directAssignedNamesSStmts els)).filter
          (ctx1.locals.contains ·)
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      let tCtx := lowerSStmts tInit thn
      let eInit : LowerCtx := { nextTemp := tCtx.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      let eCtx := lowerSStmts eInit els
      let (thnBs, elsBs, results) :=
        if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then
          (tCtx.bindings ++ emitMergeTail reassigned, eCtx.bindings ++ emitMergeTail reassigned, reassigned)
        else
          (tCtx.bindings, eCtx.bindings, [])
      let ctxMerged : LowerCtx := { ctx1 with nextTemp := eCtx.nextTemp }
      (ctxMerged.emitFresh (.ifVal cRef thnBs elsBs results)).2
  | .forLoop iv start count step body =>
      let bInit : LowerCtx := { nextTemp := ctx.nextTemp, params := iv :: ctx.params, locals := ctx.locals, bindings := [] }
      let bCtx := lowerSStmts bInit body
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
  | .exprStmt e =>
      (lowerSExpr ctx e).2
  | .returnStmt e =>
      let (rRef, ctx1) := lowerSExpr ctx e
      if ctx1.nextTemp > ctx.nextTemp then ctx1
      else (ctx1.emitFresh (.loadConst (.refAlias rRef))).2

def lowerSStmts (ctx : LowerCtx) : List SStmt → LowerCtx
  | [] => ctx
  | st :: rest => lowerSStmts (lowerSStmt ctx st) rest
end

def lowerStatefulMethod (m : SMethodAST) : ANFMethod :=
  let effParams := effectiveStatefulParams m
  let initCtx : LowerCtx := { nextTemp := 0, params := effParams.map (·.name), locals := [], bindings := [] }
  let finalCtx := lowerSStmts initCtx (expandStatefulBody m)
  { name := m.name, params := effParams, body := finalCtx.bindings, isPublic := m.isPublic }

def lowerStatefulContract (c : SContractAST) : ANFProgram :=
  { contractName := c.contractName
    properties := c.properties
    methods := c.methods.map lowerStatefulMethod }

end RunarVerification.Frontend
