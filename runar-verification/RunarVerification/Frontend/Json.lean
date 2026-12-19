/-
  RunarVerification/Frontend/Json.lean

  Wave 14: JSON Decoder for Post-Typecheck Pass-3 Core Rúnar ASTs.

  Decodes serialized Pass-3 AST JSON (produced from the real TypeScript
  compiler's `parse` + `validate` + `typecheck` passes by
  `scripts/frontend-ast-bridge.cts`) into Lean's `ContractAST` (stateless)
  and `SContractAST` (stateful) types for end-to-end Pass 4 → Pass 6
  translation validation and certification in `frontendVerify --ast-json`.

  Uses fuel-bounded structural recursion (default depth 256) so there are
  zero `partial def`s, zero axioms, zero `native_decide`, zero `sorry`.
-/

import Lean.Data.Json
import RunarVerification.ANF.Json
import RunarVerification.Frontend.AST
import RunarVerification.Frontend.Stateful

namespace RunarVerification.Frontend.Json

open Lean (Json FromJson)
open RunarVerification.ANF
open RunarVerification.Frontend

private def getStr (j : Json) (k : String) : Except String String :=
  j.getObjValAs? String k

private def getOptStr (j : Json) (k : String) : Option String :=
  match j.getObjVal? k with
  | .ok (.str s) => some s
  | _ => none

private def getIntVal (j : Json) (k : String) : Except String Int := do
  let v ← j.getObjVal? k
  match v with
  | .num n =>
      if n.exponent == 0 then .ok n.mantissa
      else .error s!"expected integer for '{k}', got float"
  | .str s =>
      let t := if s.endsWith "n" then (s.dropEnd 1).toString else s
      match t.toInt? with
      | some i => .ok i
      | none => .error s!"invalid integer string '{s}' for '{k}'"
  | _ => .error s!"expected integer for '{k}'"

private def getNatVal (j : Json) (k : String) : Except String Nat := do
  let i ← getIntVal j k
  if i ≥ 0 then .ok i.toNat
  else .error s!"expected non-negative integer for '{k}', got {i}"

private def getOptNatVal (j : Json) (k : String) : Option Nat :=
  match getNatVal j k with
  | .ok n => some n
  | .error _ => none

private def getArr (j : Json) (k : String) : Except String (List Json) := do
  let v ← j.getObjVal? k
  match v with
  | .arr xs => .ok xs.toList
  | _ => .error s!"expected array for '{k}'"

private def parseBytesVal (j : Json) (k : String) : Except String ByteArray := do
  let hex ← getStr j k
  if hex.isEmpty then .ok ByteArray.empty
  else match parseHex? hex with
  | some bs => .ok bs
  | none => .error s!"invalid hex '{hex}' for '{k}'"

/-- Default AST nesting depth fuel for JSON decoding. -/
def defaultDecodeFuel : Nat := 256

/-! ## Stateless `Expr` / `Stmt` / `ContractAST` JSON Decoder -/

mutual
def decodeExprFuel : Nat → Json → Except String Expr
  | 0, _ => .error "AST JSON nesting depth exceeded while decoding Expr"
  | fuel + 1, j => do
      let kind ← getStr j "kind"
      match kind with
      | "intLit" => .ok (.intLit (← getIntVal j "value"))
      | "boolLit" => .ok (.boolLit (← j.getObjValAs? Bool "value"))
      | "bytesLit" => .ok (.bytesLit (← parseBytesVal j "value"))
      | "var" => .ok (.var (← getStr j "name"))
      | "prop" => .ok (.prop (← getStr j "name"))
      | "binOp" =>
          let op ← getStr j "op"
          let l ← decodeExprFuel fuel (← j.getObjVal? "left")
          let r ← decodeExprFuel fuel (← j.getObjVal? "right")
          .ok (.binOp op l r (getOptStr j "resultType"))
      | "unaryOp" =>
          let op ← getStr j "op"
          let o ← decodeExprFuel fuel (← j.getObjVal? "operand")
          .ok (.unaryOp op o (getOptStr j "resultType"))
      | "call" =>
          let fn ← getStr j "func"
          let args ← decodeExprsFuel fuel (← getArr j "args")
          .ok (.call fn args)
      | "methodCall" =>
          let meth ← getStr j "method"
          let args ← decodeExprsFuel fuel (← getArr j "args")
          .ok (.methodCall meth args)
      | "ternary" =>
          let c ← decodeExprFuel fuel (← j.getObjVal? "cond")
          let t ← decodeExprFuel fuel (← j.getObjVal? "thenExpr")
          let e ← decodeExprFuel fuel (← j.getObjVal? "elseExpr")
          .ok (.ternary c t e)
      | "arrayLit" =>
          let elems ← decodeExprsFuel fuel (← getArr j "elems")
          .ok (.arrayLit elems)
      | other => .error s!"unknown Expr kind: {other}"

def decodeExprsFuel (fuel : Nat) : List Json → Except String (List Expr)
  | [] => .ok []
  | x :: xs => do
      let e ← decodeExprFuel fuel x
      let es ← decodeExprsFuel fuel xs
      .ok (e :: es)
end

mutual
def decodeStmtFuel : Nat → Json → Except String Stmt
  | 0, _ => .error "AST JSON nesting depth exceeded while decoding Stmt"
  | fuel + 1, j => do
      let kind ← getStr j "kind"
      match kind with
      | "varDecl" =>
          .ok (.varDecl (← getStr j "name") (← decodeExprFuel defaultDecodeFuel (← j.getObjVal? "init")))
      | "assign" =>
          .ok (.assign (← getStr j "name") (← decodeExprFuel defaultDecodeFuel (← j.getObjVal? "value")))
      | "assert" =>
          .ok (.assert (← decodeExprFuel defaultDecodeFuel (← j.getObjVal? "cond")))
      | "ifStmt" =>
          let c ← decodeExprFuel defaultDecodeFuel (← j.getObjVal? "cond")
          let t ← decodeStmtsFuel fuel (← getArr j "thenBody")
          let e ← decodeStmtsFuel fuel (← getArr j "elseBody")
          .ok (.ifStmt c t e)
      | "forLoop" =>
          let iv ← getStr j "iterVar"
          let start ← getIntVal j "start"
          let count ← getNatVal j "count"
          let step ← getIntVal j "step"
          let body ← decodeStmtsFuel fuel (← getArr j "body")
          .ok (.forLoop iv start count step body)
      | "exprStmt" =>
          .ok (.exprStmt (← decodeExprFuel defaultDecodeFuel (← j.getObjVal? "expr")))
      | "returnStmt" =>
          .ok (.returnStmt (← decodeExprFuel defaultDecodeFuel (← j.getObjVal? "expr")))
      | "rawScript" =>
          let bytes ← parseBytesVal j "bytes"
          let inA ← getNatVal j "inArity"
          let outA ← getNatVal j "outArity"
          .ok (.rawScript bytes inA outA)
      | other => .error s!"unknown Stmt kind: {other}"

def decodeStmtsFuel (fuel : Nat) : List Json → Except String (List Stmt)
  | [] => .ok []
  | x :: xs => do
      let s ← decodeStmtFuel fuel x
      let ss ← decodeStmtsFuel fuel xs
      .ok (s :: ss)
end

def decodeExpr (j : Json) : Except String Expr := decodeExprFuel defaultDecodeFuel j
def decodeStmt (j : Json) : Except String Stmt := decodeStmtFuel defaultDecodeFuel j

def decodeMethodAST (j : Json) : Except String MethodAST := do
  let name ← getStr j "name"
  let params ← (← getArr j "params").mapM (FromJson.fromJson? (α := ANFParam))
  let body ← decodeStmtsFuel defaultDecodeFuel (← getArr j "body")
  let isPublic ← j.getObjValAs? Bool "isPublic"
  .ok { name, params, body, isPublic }

def decodeContractAST (j : Json) : Except String ContractAST := do
  let contractName ← getStr j "contractName"
  let properties ← (← getArr j "properties").mapM (FromJson.fromJson? (α := ANFProperty))
  let methods ← (← getArr j "methods").mapM decodeMethodAST
  .ok { contractName, properties, methods }

def ContractAST.fromJsonString (s : String) : Except String ContractAST := do
  let j ← Lean.Json.parse s
  decodeContractAST j

/-! ## Stateful `SExpr` / `SStmt` / `SContractAST` JSON Decoder -/

mutual
def decodeSExprFuel : Nat → Json → Except String SExpr
  | 0, _ => .error "AST JSON nesting depth exceeded while decoding SExpr"
  | fuel + 1, j => do
      let kind ← getStr j "kind"
      match kind with
      | "intLit" => .ok (.intLit (← getIntVal j "value"))
      | "boolLit" => .ok (.boolLit (← j.getObjValAs? Bool "value"))
      | "bytesLit" => .ok (.bytesLit (← parseBytesVal j "value"))
      | "var" => .ok (.var (← getStr j "name"))
      | "prop" => .ok (.prop (← getStr j "name"))
      | "binOp" =>
          let op ← getStr j "op"
          let l ← decodeSExprFuel fuel (← j.getObjVal? "left")
          let r ← decodeSExprFuel fuel (← j.getObjVal? "right")
          .ok (.binOp op l r (getOptStr j "resultType"))
      | "unaryOp" =>
          let op ← getStr j "op"
          let o ← decodeSExprFuel fuel (← j.getObjVal? "operand")
          .ok (.unaryOp op o (getOptStr j "resultType"))
      | "call" =>
          let fn ← getStr j "func"
          let args ← decodeSExprsFuel fuel (← getArr j "args")
          .ok (.call fn args)
      | "methodCall" =>
          let m ← getStr j "method"
          let args ← decodeSExprsFuel fuel (← getArr j "args")
          .ok (.methodCall m args)
      | "ternary" =>
          let c ← decodeSExprFuel fuel (← j.getObjVal? "cond")
          let t ← decodeSExprFuel fuel (← j.getObjVal? "thenExpr")
          let e ← decodeSExprFuel fuel (← j.getObjVal? "elseExpr")
          .ok (.ternary c t e)
      | "arrayLit" =>
          let elems ← decodeSExprsFuel fuel (← getArr j "elems")
          .ok (.arrayLit elems)
      | "checkPreimage" =>
          let p ← decodeSExprFuel fuel (← j.getObjVal? "preimage")
          .ok (.checkPreimage p (getOptNatVal j "sighashFlag"))
      | "getStateScript" => .ok .getStateScript
      | "currentBlockHeight" =>
          let useProp :=
            match j.getObjValAs? Bool "usePropPreimage" with
            | .ok b => b
            | .error _ => false
          .ok (.currentBlockHeight useProp)
      | other => .error s!"unknown SExpr kind: {other}"

def decodeSExprsFuel (fuel : Nat) : List Json → Except String (List SExpr)
  | [] => .ok []
  | x :: xs => do
      let e ← decodeSExprFuel fuel x
      let es ← decodeSExprsFuel fuel xs
      .ok (e :: es)
end

mutual
def decodeSStmtFuel : Nat → Json → Except String SStmt
  | 0, _ => .error "AST JSON nesting depth exceeded while decoding SStmt"
  | fuel + 1, j => do
      let kind ← getStr j "kind"
      match kind with
      | "varDecl" =>
          .ok (.varDecl (← getStr j "name") (← decodeSExprFuel defaultDecodeFuel (← j.getObjVal? "init")))
      | "assign" =>
          .ok (.assign (← getStr j "name") (← decodeSExprFuel defaultDecodeFuel (← j.getObjVal? "value")))
      | "updateProp" =>
          .ok (.updateProp (← getStr j "name") (← decodeSExprFuel defaultDecodeFuel (← j.getObjVal? "value")))
      | "assert" =>
          .ok (.assert (← decodeSExprFuel defaultDecodeFuel (← j.getObjVal? "cond")))
      | "ifStmt" =>
          let c ← decodeSExprFuel defaultDecodeFuel (← j.getObjVal? "cond")
          let t ← decodeSStmtsFuel fuel (← getArr j "thenBody")
          let e ← decodeSStmtsFuel fuel (← getArr j "elseBody")
          .ok (.ifStmt c t e)
      | "forLoop" =>
          let iv ← getStr j "iterVar"
          let start ← getIntVal j "start"
          let count ← getNatVal j "count"
          let step ← getIntVal j "step"
          let body ← decodeSStmtsFuel fuel (← getArr j "body")
          .ok (.forLoop iv start count step body)
      | "deserializeState" =>
          .ok (.deserializeState (← decodeSExprFuel defaultDecodeFuel (← j.getObjVal? "preimage")))
      | "addOutput" =>
          let sats ← decodeSExprFuel defaultDecodeFuel (← j.getObjVal? "satoshis")
          let svs ← decodeSExprsFuel defaultDecodeFuel (← getArr j "stateValues")
          .ok (.addOutput sats svs)
      | "addRawOutput" =>
          let sats ← decodeSExprFuel defaultDecodeFuel (← j.getObjVal? "satoshis")
          let sb ← decodeSExprFuel defaultDecodeFuel (← j.getObjVal? "scriptBytes")
          .ok (.addRawOutput sats sb)
      | "addDataOutput" =>
          let sats ← decodeSExprFuel defaultDecodeFuel (← j.getObjVal? "satoshis")
          let sb ← decodeSExprFuel defaultDecodeFuel (← j.getObjVal? "scriptBytes")
          .ok (.addDataOutput sats sb)
      | "callMethod" =>
          let m ← getStr j "method"
          let args ← decodeSExprsFuel defaultDecodeFuel (← getArr j "args")
          .ok (.callMethod m args)
      | "exprStmt" =>
          .ok (.exprStmt (← decodeSExprFuel defaultDecodeFuel (← j.getObjVal? "expr")))
      | "returnStmt" =>
          .ok (.returnStmt (← decodeSExprFuel defaultDecodeFuel (← j.getObjVal? "expr")))
      | other => .error s!"unknown SStmt kind: {other}"

def decodeSStmtsFuel (fuel : Nat) : List Json → Except String (List SStmt)
  | [] => .ok []
  | x :: xs => do
      let s ← decodeSStmtFuel fuel x
      let ss ← decodeSStmtsFuel fuel xs
      .ok (s :: ss)
end

def decodeSExpr (j : Json) : Except String SExpr := decodeSExprFuel defaultDecodeFuel j
def decodeSStmt (j : Json) : Except String SStmt := decodeSStmtFuel defaultDecodeFuel j

private def decodeContinuationMode (j : Json) : ContinuationMode :=
  match getOptStr j "continuation" with
  | some "autoWithChange" => .autoWithChange
  | some "autoSingleForkId" => .autoSingleForkId
  | some "autoMultiOutput" => .autoMultiOutput
  | some "autoMultiOutputSingle" => .autoMultiOutputSingle
  | some "autoTerminal" => .autoTerminal
  | some "autoTerminalSingle" => .autoTerminalSingle
  | some "autoTerminalNoState" => .autoTerminalNoState
  | _ => .manual

def decodeSMethodAST (j : Json) : Except String SMethodAST := do
  let name ← getStr j "name"
  let params ← (← getArr j "params").mapM (FromJson.fromJson? (α := ANFParam))
  let body ← decodeSStmtsFuel defaultDecodeFuel (← getArr j "body")
  let isPublic ← j.getObjValAs? Bool "isPublic"
  let hasReplayGuard :=
    match j.getObjValAs? Bool "hasReplayGuard" with
    | .ok b => b
    | .error _ => false
  let extraParams ←
    match j.getObjVal? "extraParams" with
    | .ok (.arr xs) => xs.toList.mapM (FromJson.fromJson? (α := ANFParam))
    | _ => .ok []
  .ok { name, params, body, isPublic, continuation := decodeContinuationMode j, hasReplayGuard, extraParams }

def decodeSContractAST (j : Json) : Except String SContractAST := do
  let contractName ← getStr j "contractName"
  let properties ← (← getArr j "properties").mapM (FromJson.fromJson? (α := ANFProperty))
  let methods ← (← getArr j "methods").mapM decodeSMethodAST
  .ok { contractName, properties, methods }

def SContractAST.fromJsonString (s : String) : Except String SContractAST := do
  let j ← Lean.Json.parse s
  decodeSContractAST j

end RunarVerification.Frontend.Json
