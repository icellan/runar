/-
  RunarVerification/Stack/CompSim/Wave83Remediation.lean

  Wave 83 — PR #312 Residual Parity Verification Suite:
  Zero-axiom `#guard` tests and algebraic soundness theorems covering every
  remediation guard landed in Wave 83:
    1. `F-0092` (Evaluator half): loop iterator shadows outer binding of the
       same name inside the loop body and restores the outer binding on exit.
    2. `X-0032` (`Stack/Lower.lean`):
       - Declared-results route (`trimArmHasDoomedProtected`): refuses trimming
         a protected parent-held slot (`OP_RUNAR_X0032_STALE_NESTED_REASSIGN`).
       - Zero-result fallback route (`hasStaleFallbackAdopt`): refuses adopting
         a protected parent-held local while exempting the `sameProp` case.
    3. `F-0031` (`Stack/Lower.lean`): `adoptDeclaredResults` refuses lifting a
       stale duplicate of a declared result name from the sink window
       (`OP_RUNAR_F0031_STALE_RESULT_LIFT`).
    4. `F-0415` (`ANF/Json.lean`, `ANF/WF.lean`): loop `step` must be `1` or
       `-1` (or omitted/null → `1`); `start` must be an integer.
    5. `N-208` (`ANF/Json.lean`): `result_type`, when present and non-null,
       must be a JSON string.
    6. `F-0164` S1/S2 (`ANF/WF.lean`): rejects duplicate property/param names
       and `update_prop` on readonly properties outside constructors.
    7. `F-0171` (`ANF/WF.lean`): rejects body bindings named after compiler-
       injected stateful parameters (`txPreimage`, `_changePKH`, `_changeAmount`,
       `_newAmount`, `_codePart`).
    8. `F-0128` (`ANF/WF.lean`): enforces `@sighash` field-usage rules on
       `checkPreimage` with explicit `sighashFlag`.
-/

import RunarVerification.ANF.Json
import RunarVerification.ANF.WF
import RunarVerification.ANF.Eval
import RunarVerification.ANF.Eval.Stateful
import RunarVerification.Stack.Lower
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Stack.CompSim.Wave83Remediation

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack

/-! ## 1. F-0092 — Evaluator Loop-Iterator Shadowing -/

/-- Algebraic theorem: inside a single loop iteration, `enterLoopIter` makes
`resolveRef` return the loop iterator value `cur` even when an outer binding
of the same name exists in `bindings`, and `exitLoopIter` restores the outer
binding afterward (provided the body did not rebind `iv` and `iv` was not
already shadowed). -/
theorem f0092_loopIter_shadows_and_restores (s : State) (iv : String) (vOuter : Value) (cur : Int)
    (hOuter : s.lookupBinding iv = some vOuter)
    (hNotSh : s.shadowedIters.contains iv = false) :
    (s.enterLoopIter iv cur).resolveRef iv = some (.vBigint cur) ∧
    ((s.enterLoopIter iv cur).exitLoopIter iv).resolveRef iv = some vOuter := by
  constructor
  · exact State.resolveRef_enterLoopIter_self s iv cur
  · have hEqSh : ((s.enterLoopIter iv cur).exitLoopIter iv).shadowedIters = s.shadowedIters := by
      simp [State.enterLoopIter, State.exitLoopIter]
    unfold State.resolveRef
    rw [hEqSh, hNotSh]
    change (s.lookupBinding iv <|> _) = some vOuter
    rw [hOuter]
    rfl

#audit_axioms f0092_loopIter_shadows_and_restores

-- Concrete execution test: outer binding `i = 42`, loop `iterVar = "i"` for 3
-- iterations (`start = 0, step = 1`) accumulates `acc := acc + i` (0 + 1 + 2 = 3),
-- then reads `i` after the loop (must still be `42`) and asserts `acc + i == 45`.
private def f0092LoopBody : List ANFBinding :=
  [ ⟨"t_add", .binOp "+" "acc" "i" none, none⟩
  , ⟨"acc", .loadConst (.refAlias "t_add"), none⟩ ]

private def f0092ProgramBindings : List ANFBinding :=
  [ ⟨"i", .loadConst (.int 42), none⟩
  , ⟨"acc", .loadConst (.int 0), none⟩
  , ⟨"t_loop", .loop 3 f0092LoopBody "i" 0 1, none⟩
  , ⟨"t_sum", .binOp "+" "acc" "i" none, none⟩
  , ⟨"t_45", .loadConst (.int 45), none⟩
  , ⟨"t_ok", .binOp "===" "t_sum" "t_45" none, none⟩
  , ⟨"t_assert", .assert "t_ok", none⟩ ]

#guard
  match evalBindingsP [] {} f0092ProgramBindings with
  | .ok sFinal =>
      match sFinal.resolveRef "i", sFinal.resolveRef "acc", sFinal.resolveRef "t_sum" with
      | some (.vBigint 42), some (.vBigint 3), some (.vBigint 45) => true
      | _, _, _ => false
  | .error _ => false

-- Stateful evaluator (`evalBindingsPS`) exhibits identical F-0092 shadowing.
#guard
  match evalBindingsPS [] false ByteArray.empty [] {} f0092ProgramBindings with
  | .ok sFinal =>
      match sFinal.resolveRef "i", sFinal.resolveRef "acc", sFinal.resolveRef "t_sum" with
      | some (.vBigint 42), some (.vBigint 3), some (.vBigint 45) => true
      | _, _, _ => false
  | .error _ => false

/-! ## 2. X-0032 — Stale Nested Reassignment Guards (`Stack/Lower.lean`) -/

-- Declared-results route: trimming an arm of length 3 down to target 2 when
-- `results = ["a"]` (k = 1) would drop slot index 1 (`"x"`), which is protected
-- AND has a deeper stale copy (`countName "x" > 1`).
#guard
  Lower.trimArmHasDoomedProtected ["x"] ["a"] 1 2 3 [some "a", some "x", some "x"] == true

-- Not triggered when `"x"` has only 1 copy, is not protected, or is anonymous.
#guard
  Lower.trimArmHasDoomedProtected ["x"] ["a"] 1 2 3 [some "a", some "x", some "p"] == false
#guard
  Lower.trimArmHasDoomedProtected ["y"] ["a"] 1 2 3 [some "a", some "x", some "x"] == false
#guard
  Lower.trimArmHasDoomedProtected ["x"] ["a"] 1 2 3 [some "a", none, some "x"] == false

-- Zero-result fallback route: refuses adopting when top-of-arm is a protected
-- local that also exists in `smParent`.
#guard
  Lower.hasStaleFallbackAdopt [] "t_if" ["x"] [some "x", some "p"] [some "x", some "p"] [some "p"] == true

-- Zero-result fallback route: exempts `sameProp` (both arms top-of-stack hold
-- the same declared contract property already present in `smParent`).
private def countProp : ANFProperty := { name := "count", type := .bigint, readonly := false }
#guard
  Lower.hasStaleFallbackAdopt [countProp] "t_if" ["count"]
    [some "count", some "p"] [some "count", some "p"] [some "count", some "p"] == false

/-! ## 3. F-0031 — Stale Result Lift Guard (`adoptDeclaredResults`) -/

private def isF0031Sentinel : StackOp → Bool
  | .opcode "OP_RUNAR_F0031_STALE_RESULT_LIFT" => true
  | _ => false

-- Construct a stack map with two stale copies of `"a"` separated by `"p"`,
-- so Phase 1 removes the first `"a"` leaving a second `"a"` inside the sink window.
#guard
  let sm : Lower.StackMap := [some "p", some "a", some "a", some "b"]
  let (ops, _) := Lower.adoptDeclaredResults sm ["a", "b"]
  ops.any isF0031Sentinel == true

-- Clean single-copy parent slots adopt cleanly without firing the F-0031 guard.
#guard
  let sm : Lower.StackMap := [some "p", some "a", some "b"]
  let (ops, _) := Lower.adoptDeclaredResults sm ["a", "b"]
  ops.any isF0031Sentinel == false

/-! ## 4. F-0415 & N-208 — JSON Parser & WF Loop Step / `result_type` Guards -/

private def mkJsonProgram (bodyJson : String) : String :=
  "{\"contractName\":\"T\",\"properties\":[],\"methods\":[{\"name\":\"m\",\"params\":[],\"isPublic\":true,\"body\":[" ++ bodyJson ++ "]}]}"

-- F-0415 JSON: step = 2 rejected; step = 1, step = -1, omitted step accepted.
#guard
  match ANFProgram.fromString (mkJsonProgram "{\"name\":\"t0\",\"value\":{\"kind\":\"loop\",\"count\":2,\"iterVar\":\"i\",\"start\":0,\"step\":2,\"body\":[]}}") with
  | .error _ => true
  | .ok _ => false

#guard
  match ANFProgram.fromString (mkJsonProgram "{\"name\":\"t0\",\"value\":{\"kind\":\"loop\",\"count\":2,\"iterVar\":\"i\",\"start\":0,\"step\":-1,\"body\":[]}}") with
  | .ok _ => true
  | .error _ => false

#guard
  match ANFProgram.fromString (mkJsonProgram "{\"name\":\"t0\",\"value\":{\"kind\":\"loop\",\"count\":2,\"iterVar\":\"i\",\"body\":[]}}") with
  | .ok _ => true
  | .error _ => false

-- F-0415 JSON: non-integer `start` rejected.
#guard
  match ANFProgram.fromString (mkJsonProgram "{\"name\":\"t0\",\"value\":{\"kind\":\"loop\",\"count\":2,\"iterVar\":\"i\",\"start\":\"zero\",\"body\":[]}}") with
  | .error _ => true
  | .ok _ => false

-- N-208 JSON: non-string `result_type` rejected; string or null accepted.
#guard
  match ANFProgram.fromString (mkJsonProgram "{\"name\":\"t0\",\"value\":{\"kind\":\"load_const\",\"value\":1}},{\"name\":\"t1\",\"value\":{\"kind\":\"bin_op\",\"op\":\"+\",\"left\":\"t0\",\"right\":\"t0\",\"result_type\":123}}") with
  | .error _ => true
  | .ok _ => false

#guard
  match ANFProgram.fromString (mkJsonProgram "{\"name\":\"t0\",\"value\":{\"kind\":\"load_const\",\"value\":1}},{\"name\":\"t1\",\"value\":{\"kind\":\"bin_op\",\"op\":\"+\",\"left\":\"t0\",\"right\":\"t0\",\"result_type\":\"bigint\"}}") with
  | .ok _ => true
  | .error _ => false

-- F-0415 WF: rejects loop with step = 2, accepts step = 1 and step = -1.
private def mkLoopProg (step : Int) : ANFProgram :=
  { contractName := "LoopStepWF"
    properties := []
    methods :=
      [ { name := "m", params := [], isPublic := true
          body := [⟨"t0", .loop 2 [] "i" 0 step, none⟩] } ] }

#guard ANF.WF.programIsWF (mkLoopProg 2) == false
#guard ANF.WF.programIsWF (mkLoopProg 1) == true
#guard ANF.WF.programIsWF (mkLoopProg (-1)) == true

/-! ## 5. F-0164 S1/S2 — Duplicate Names & Readonly Property Mutation -/

-- Duplicate property names rejected.
#guard
  ANF.WF.programIsWF
    { contractName := "DupProp"
      properties := [countProp, countProp]
      methods := [] } == false

-- Duplicate parameter names rejected.
#guard
  ANF.WF.programIsWF
    { contractName := "DupParam"
      properties := []
      methods :=
        [ { name := "m"
            params := [{ name := "x", type := .bigint }, { name := "x", type := .bigint }]
            isPublic := true, body := [] } ] } == false

-- `update_prop` on readonly property rejected in public method, allowed in constructor.
private def roProp : ANFProperty := { name := "owner", type := .bigint, readonly := true }

#guard
  ANF.WF.programIsWF
    { contractName := "MutateReadonly"
      properties := [roProp]
      methods :=
        [ { name := "m", params := [{ name := "v", type := .bigint }], isPublic := true
            body :=
              [ ⟨"t0", .loadParam "v", none⟩
              , ⟨"t1", .updateProp "owner" "t0", none⟩ ] } ] } == false

#guard
  ANF.WF.programIsWF
    { contractName := "InitReadonlyInCtor"
      properties := [roProp]
      methods :=
        [ { name := "constructor", params := [{ name := "v", type := .bigint }], isPublic := false
            body :=
              [ ⟨"t0", .loadParam "v", none⟩
              , ⟨"t1", .updateProp "owner" "t0", none⟩ ] } ] } == true

/-! ## 6. F-0171 — Injected Parameter Name Collision in Body Bindings -/

#guard
  ANF.WF.programIsWF
    { contractName := "InjectedShadow"
      properties := [countProp]
      methods :=
        [ { name := "m"
            params := [{ name := "txPreimage", type := .sigHashPreimage }]
            isPublic := true
            body := [⟨"_changePKH", .loadConst (.int 0), none⟩] } ] } == false

/-! ## 7. F-0128 — `@sighash` Field-Usage Validation -/

-- SIGHASH_NONE (0x42) with state continuation (`update_prop`) must be rejected.
#guard
  ANF.WF.programIsWF
    { contractName := "SighashNoneContinuation"
      properties := [countProp]
      methods :=
        [ { name := "m"
            params := [{ name := "txPreimage", type := .sigHashPreimage }]
            isPublic := true
            body :=
              [ ⟨"t0", .loadParam "txPreimage", none⟩
              , ⟨"t1", .checkPreimage "t0" (some 0x42) .lowS, none⟩
              , ⟨"t2", .loadConst (.int 1), none⟩
              , ⟨"t3", .updateProp "count" "t2", none⟩ ] } ] } == false

-- SIGHASH_ALL | FORKID (0x41) with state continuation is accepted.
#guard
  ANF.WF.programIsWF
    { contractName := "SighashAllContinuation"
      properties := [countProp]
      methods :=
        [ { name := "m"
            params := [{ name := "txPreimage", type := .sigHashPreimage }]
            isPublic := true
            body :=
              [ ⟨"t0", .loadParam "txPreimage", none⟩
              , ⟨"t1", .checkPreimage "t0" (some 0x41) .lowS, none⟩
              , ⟨"t2", .loadConst (.int 1), none⟩
              , ⟨"t3", .updateProp "count" "t2", none⟩ ] } ] } == true

-- ANYONECANPAY (0xC1) with `extractHashPrevouts` must be rejected.
#guard
  ANF.WF.programIsWF
    { contractName := "SighashAcpPrevouts"
      properties := []
      methods :=
        [ { name := "m"
            params := [{ name := "txPreimage", type := .sigHashPreimage }]
            isPublic := true
            body :=
              [ ⟨"t0", .loadParam "txPreimage", none⟩
              , ⟨"t1", .checkPreimage "t0" (some 0xC1) .lowS, none⟩
              , ⟨"t2", .call "extractHashPrevouts" ["t0"], none⟩ ] } ] } == false

end RunarVerification.Stack.CompSim.Wave83Remediation
