/-
  tests/FrontendVerify.lean

  Wave 9: Concrete 3-Way End-to-End Frontend Verification Harness:
    `AST.evalMethodAST` == `ANF.evalBindingsPFuel` == `Script.runParsedBytes`
  in BOTH Fold-OFF and Fold-ON across realistic Rúnar AST contracts:
    1. `astP2PKH` (symbolic AST WF + Fold-OFF/ON zero-axiom cert + compile)
    2. `astArithmetic` (locals, arithmetic, property threshold)
    3. `astMultiResultIf` (2-result `if`/`else` with automatic `__merge$0 / __merge$1`)
    4. `astBoundedForLoop` (bounded `for` loop with `iterVar`)
    5. `astChainedHelpers` (3-level private helper chain `top → mid → leaf` + `ternary`)
    6. `astDispatch3` (3-method multi-method dispatch + shared helper + loop + invalid selectors)
-/

import RunarVerification.Frontend.LowerProof

open RunarVerification
open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.ANF.ConstantFold
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.CompSim
open RunarVerification.Frontend

private def initPropsOf (c : ContractAST) : List (String × Value) :=
  c.properties.filterMap fun prop =>
    match prop.initialValue with
    | some (.int i)   => some (prop.name, .vBigint i)
    | some (.bool b)  => some (prop.name, .vBool b)
    | some (.bytes b) => some (prop.name, .vBytes b)
    | _               => none

private def evalResultAccepts {α : Type} : EvalResult α → Bool
  | .ok _    => true
  | .error _ => false

private def checkSingleWitness
    (label : String) (c : ContractAST) (m : MethodAST)
    (bytesOff bytesOn : ByteArray)
    (params : List (String × Value)) (expected : Bool) : IO Bool := do
  let props := initPropsOf c
  let astRes := evalMethodAST Lower.defaultInlineBudget c m params props
  let astAcc := evalResultAccepts astRes
  let anfState : State := { params := params, props := props }
  let anfRes := evalBindingsPFuel Lower.defaultInlineBudget (lowerContract c).methods anfState (lowerMethod m).body
  let anfAcc := evalResultAccepts anfRes
  let initStack : StackState := { stack := (params.map Prod.snd).reverse, altstack := [] }
  let scOff := scriptAccepts (Pipeline.Soundness.runParsedBytes bytesOff initStack)
  let scOn  := scriptAccepts (Pipeline.Soundness.runParsedBytes bytesOn initStack)
  if astAcc == expected && anfAcc == expected && scOff == expected && scOn == expected then
    pure true
  else
    IO.println s!"FAIL [{label}]: expected={expected} ast={astAcc} anf={anfAcc} scriptOff={scOff} scriptOn={scOn}"
    pure false

private def checkDispatchWitness
    (label : String) (c : ContractAST) (sel : Nat) (hSel : sel < (c.methods.filter (·.isPublic)).length)
    (bytesOff bytesOn : ByteArray)
    (params : List (String × Value)) (expected : Bool) : IO Bool := do
  let m := (c.methods.filter (·.isPublic))[sel]'hSel
  let props := initPropsOf c
  let astRes := evalMethodAST Lower.defaultInlineBudget c m params props
  let astAcc := evalResultAccepts astRes
  let anfState : State := { params := params, props := props }
  let anfRes := evalBindingsPFuel Lower.defaultInlineBudget (lowerContract c).methods anfState (lowerMethod m).body
  let anfAcc := evalResultAccepts anfRes
  let initStack : StackState := { stack := .vBigint (Int.ofNat sel) :: (params.map Prod.snd).reverse, altstack := [] }
  let scOff := scriptAccepts (Pipeline.Soundness.runParsedBytes bytesOff initStack)
  let scOn  := scriptAccepts (Pipeline.Soundness.runParsedBytes bytesOn initStack)
  if astAcc == expected && anfAcc == expected && scOff == expected && scOn == expected then
    pure true
  else
    IO.println s!"FAIL [{label}]: expected={expected} ast={astAcc} anf={anfAcc} scriptOff={scOff} scriptOn={scOn}"
    pure false

private def checkInvalidSelector
    (label : String) (bytesOff bytesOn : ByteArray) (sel : Int) : IO Bool := do
  let initStack : StackState := { stack := [.vBigint sel], altstack := [] }
  let scOff := scriptAccepts (Pipeline.Soundness.runParsedBytes bytesOff initStack)
  let scOn  := scriptAccepts (Pipeline.Soundness.runParsedBytes bytesOn initStack)
  if !scOff && !scOn then
    pure true
  else
    IO.println s!"FAIL [{label}]: invalid selector {sel} accepted! scriptOff={scOff} scriptOn={scOn}"
    pure false

private def compilePair (c : ContractAST) (isDispatch : Bool) : IO (Option (ByteArray × ByteArray)) := do
  if !checkContractASTWF c then
    IO.println s!"FAIL [{c.contractName}]: checkContractASTWF = false"
    return none
  let anf := lowerContract c
  let anfFold := foldConstantsAndPrune anf
  let certOff := if isDispatch then compSimDispatchFuelVerifiedB anf else compSimCFFuelVerifiedB anf
  let certOn  := if isDispatch then compSimDispatchFuelVerifiedB anfFold else compSimCFFuelVerifiedB anfFold
  let pruneOk := checkFoldPruneSafeB anf
  if !certOff || !pruneOk || !certOn then
    IO.println s!"FAIL [{c.contractName}]: certOff={certOff} pruneOk={pruneOk} certOn={certOn}"
    return none
  match Pipeline.compileSafe anf, Pipeline.compileSafe anfFold with
  | .ok bOff, .ok bOn =>
      IO.println s!"  [CERT] {c.contractName}: WF=true certOff=true pruneSafe=true certOn=true ({bOff.size}B / {bOn.size}B)"
      return some (bOff, bOn)
  | .error e, _ =>
      IO.println s!"FAIL [{c.contractName}]: compileSafe(off) failed: {repr e}"
      return none
  | _, .error e =>
      IO.println s!"FAIL [{c.contractName}]: compileSafe(on) failed: {repr e}"
      return none

def main : IO UInt32 := do
  IO.println "=== Wave 9 Frontend AST -> ANF -> [Fold] -> Script Verification Suite ==="
  let mut passed : Nat := 0
  let mut failed : Nat := 0

  -- 1. AST_P2PKH (symbolic cert + compilation)
  match ← compilePair astP2PKH false with
  | some _ => passed := passed + 1
  | none   => failed := failed + 1

  -- 2. AST_Arithmetic: (a + b) * c > 42
  match ← compilePair astArithmetic false with
  | none => failed := failed + 1
  | some (bOff, bOn) =>
      let m := astArithmetic.methods[0]!
      let cases : List (String × Int × Int × Int × Bool) :=
        [ ("arith_accept_48", 5, 3, 6, true)
        , ("arith_accept_43", 43, 0, 1, true)
        , ("arith_reject_42", 4, 3, 6, false)
        , ("arith_reject_neg", -5, 2, 10, false)
        , ("arith_accept_neg_neg", -5, -2, -7, true) ]
      for (nm, a, b, c, exp) in cases do
        let ok ← checkSingleWitness nm astArithmetic m bOff bOn
          [("a", .vBigint a), ("b", .vBigint b), ("c", .vBigint c)] exp
        if ok then passed := passed + 1 else failed := failed + 1

  -- 3. AST_MultiResultIf: flag ? (a+10)+(b+20) : (a-3)+(b*2) == expected
  match ← compilePair astMultiResultIf false with
  | none => failed := failed + 1
  | some (bOff, bOn) =>
      let m := astMultiResultIf.methods[0]!
      let cases : List (String × Bool × Int × Int × Int × Bool) :=
        [ ("if_true_accept", true, 5, 7, 42, true)
        , ("if_true_reject", true, 5, 7, 41, false)
        , ("if_false_accept", false, 10, 6, 19, true)
        , ("if_false_reject", false, 10, 6, 20, false)
        , ("if_true_neg_accept", true, -10, -20, 0, true)
        , ("if_false_zero_accept", false, 3, 0, 0, true) ]
      for (nm, fl, a, b, expV, exp) in cases do
        let ok ← checkSingleWitness nm astMultiResultIf m bOff bOn
          [("flag", .vBool fl), ("a", .vBigint a), ("b", .vBigint b), ("expected", .vBigint expV)] exp
        if ok then passed := passed + 1 else failed := failed + 1

  -- 4. AST_BoundedForLoop: init + (0 + 1 + 2 + 3) == expected
  match ← compilePair astBoundedForLoop false with
  | none => failed := failed + 1
  | some (bOff, bOn) =>
      let m := astBoundedForLoop.methods[0]!
      let cases : List (String × Int × Int × Bool) :=
        [ ("loop_accept_0", 0, 6, true)
        , ("loop_accept_10", 10, 16, true)
        , ("loop_accept_neg", -6, 0, true)
        , ("loop_reject_wrong", 10, 15, false) ]
      for (nm, initV, expV, exp) in cases do
        let ok ← checkSingleWitness nm astBoundedForLoop m bOff bOn
          [("init", .vBigint initV), ("expected", .vBigint expV)] exp
        if ok then passed := passed + 1 else failed := failed + 1

  -- 5. AST_ChainedHelpers: ((x + 1) * 2) + (bonus ? 5 : 0) == expected
  match ← compilePair astChainedHelpers false with
  | none => failed := failed + 1
  | some (bOff, bOn) =>
      let m := (astChainedHelpers.methods.filter (·.isPublic))[0]!
      let cases : List (String × Int × Bool × Int × Bool) :=
        [ ("chain_bonus_true_accept", 4, true, 15, true)
        , ("chain_bonus_true_reject", 4, true, 10, false)
        , ("chain_bonus_false_accept", 4, false, 10, true)
        , ("chain_bonus_false_reject", 4, false, 15, false)
        , ("chain_neg_accept", -3, true, 1, true)
        , ("chain_zero_accept", 0, false, 2, true) ]
      for (nm, x, bonus, expV, exp) in cases do
        let ok ← checkSingleWitness nm astChainedHelpers m bOff bOn
          [("x", .vBigint x), ("bonus", .vBool bonus), ("expected", .vBigint expV)] exp
        if ok then passed := passed + 1 else failed := failed + 1

  -- 6. AST_Dispatch3: 3 public methods + shared `scale(v) = 3*v + 1` + loop + invalid selectors
  match ← compilePair astDispatch3 true with
  | none => failed := failed + 1
  | some (bOff, bOn) =>
      have hLen : (astDispatch3.methods.filter (·.isPublic)).length = 3 := by decide
      -- sel 0: checkSum: (3*a + 1) + b == expected
      let ok0a ← checkDispatchWitness "disp_sum_accept" astDispatch3 0 (by omega) bOff bOn
        [("a", .vBigint 5), ("b", .vBigint 4), ("expected", .vBigint 20)] true
      let ok0b ← checkDispatchWitness "disp_sum_reject" astDispatch3 0 (by omega) bOff bOn
        [("a", .vBigint 5), ("b", .vBigint 4), ("expected", .vBigint 19)] false
      -- sel 1: checkDiff: a - (3*b + 1) == expected
      let ok1a ← checkDispatchWitness "disp_diff_accept" astDispatch3 1 (by omega) bOff bOn
        [("a", .vBigint 20), ("b", .vBigint 4), ("expected", .vBigint 7)] true
      let ok1b ← checkDispatchWitness "disp_diff_reject" astDispatch3 1 (by omega) bOff bOn
        [("a", .vBigint 20), ("b", .vBigint 4), ("expected", .vBigint 8)] false
      -- sel 2: checkLoop: (3*base + 1) + (1 + 2 + 3) == expected
      let ok2a ← checkDispatchWitness "disp_loop_accept" astDispatch3 2 (by omega) bOff bOn
        [("base", .vBigint 3), ("expected", .vBigint 16)] true
      let ok2b ← checkDispatchWitness "disp_loop_reject" astDispatch3 2 (by omega) bOff bOn
        [("base", .vBigint 3), ("expected", .vBigint 15)] false
      -- invalid selectors: -1, 3, 99
      let okInv1 ← checkInvalidSelector "disp_inv_neg1" bOff bOn (-1)
      let okInv2 ← checkInvalidSelector "disp_inv_3" bOff bOn 3
      let okInv3 ← checkInvalidSelector "disp_inv_99" bOff bOn 99
      for ok in [ok0a, ok0b, ok1a, ok1b, ok2a, ok2b, okInv1, okInv2, okInv3] do
        if ok then passed := passed + 1 else failed := failed + 1

  IO.println s!"=== FrontendVerify Summary: {passed} passed, {failed} failed (each witness checked AST == ANF == Script[Off] == Script[On]) ==="
  return if failed == 0 then 0 else 1
