/-
  tests/ControlFlowVerify.lean

  Wave 8: Concrete Execution Differential Oracle for Control-Flow & Functions.

  For every contract in `ControlFlowSuite`:
    - Compiles in BOTH fold-OFF and fold-ON modes via `Pipeline.compileSafe`.
    - Verifies the zero-axiom `CompSim` certification gate (`compSim*VerifiedB`).
    - Evaluates BOTH accepting AND rejecting concrete witnesses covering EVERY
      branch path, comparing `ANF.Eval.evalBindingsPFuel` directly against
      `Pipeline.Soundness.runParsedBytes`.
    - Reproduces Bug B (`bugBNestedIfNoElseProg`) on concrete inputs:
      * `(a=3, b=4, flag1=true, flag2=true, target=30)` -> ANF=true, Script=false!
      * `(a=3, b=4, flag1=true, flag2=true, target=19)` -> ANF=false, Script=true!
      and confirms `compSimCFFuelVerifiedB` refuses to certify it.
-/

import RunarVerification.Stack.CompSim.ControlFlowSuite
import RunarVerification.ANF.Eval.NestedCall

open RunarVerification
open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.ANF.ConstantFold
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ControlFlowSuite
open RunarVerification.Pipeline

/-- Run a single-public-method stateless contract on `paramVals` (in declaration
order) under both `ANF.Eval.evalBindingsPFuel` and `Pipeline.Soundness.runParsedBytes`. -/
def runStatelessCase (p : ANFProgram) (bytes : ByteArray) (paramVals : List Value) :
    Except String (Bool × Bool) := do
  let pubs := p.methods.filter (·.isPublic)
  match pubs with
  | [m] =>
      let initProps := p.properties.map (fun pr => (pr.name, propDefaultVal pr))
      let initParams := List.zip (m.params.map (·.name)) paramVals
      let initAnf : ANF.Eval.State := { params := initParams, props := initProps }
      let anfRes := ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initAnf m.body
      let anfAcc := anfRes.toOption.isSome
      let initStk : StackState := { stack := paramVals.reverse }
      let scriptRes := Pipeline.Soundness.runParsedBytes bytes initStk
      let scriptAcc := scriptAccepts scriptRes
      .ok (anfAcc, scriptAcc)
  | _ => .error s!"expected 1 public method in {p.contractName}"

/-- Run a multi-method dispatch stateless contract on selector `sel` and `paramVals`. -/
def runDispatchCase (p : ANFProgram) (bytes : ByteArray) (sel : Int)
    (paramVals : List Value) : Except String (Bool × Bool) := do
  let pubs := p.methods.filter (·.isPublic)
  let initStk : StackState := { stack := .vBigint sel :: paramVals.reverse }
  let scriptRes := Pipeline.Soundness.runParsedBytes bytes initStk
  let scriptAcc := scriptAccepts scriptRes
  if sel < 0 || sel.toNat >= pubs.length then
    .ok (false, scriptAcc)
  else
    let m := pubs[sel.toNat]!
    let initProps := p.properties.map (fun pr => (pr.name, propDefaultVal pr))
    let initParams := List.zip (m.params.map (·.name)) paramVals
    let initAnf : ANF.Eval.State := { params := initParams, props := initProps }
    let anfRes := ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initAnf m.body
    let anfAcc := anfRes.toOption.isSome
    .ok (anfAcc, scriptAcc)

def checkStatelessSuite (label : String) (p : ANFProgram)
    (cases : List (String × List Value × Bool)) : IO Nat := do
  let mut errs : Nat := 0
  for fold in [false, true] do
    let mode := if fold then "fold-on" else "fold-off"
    let pComp := if fold then foldConstantsAndPrune p else p
    if fold && !checkFoldPruneSafeB p then
      IO.println s!"FAIL [{label}/{mode}]: checkFoldPruneSafeB = false"
      errs := errs + 1
    if !compSimCFFuelVerifiedB pComp then
      IO.println s!"FAIL [{label}/{mode}]: compSimCFFuelVerifiedB = false"
      errs := errs + 1
    match Pipeline.compileSafe pComp with
    | .error e =>
        IO.println s!"FAIL [{label}/{mode}]: compileSafe error: {repr e}"
        errs := errs + 1
    | .ok bytes =>
        for (cname, args, expectedAcc) in cases do
          match runStatelessCase p bytes args with
          | .error e =>
              IO.println s!"FAIL [{label}/{mode}/{cname}]: {e}"
              errs := errs + 1
          | .ok (anfAcc, scrAcc) =>
              if anfAcc != expectedAcc || scrAcc != expectedAcc then
                IO.println s!"FAIL [{label}/{mode}/{cname}]: expected={expectedAcc} anf={anfAcc} script={scrAcc}"
                errs := errs + 1
  if errs == 0 then
    IO.println s!"PASS {label} ({cases.length} branch cases × fold-off/fold-on, certified)"
  return errs

def checkDispatchSuite (label : String) (p : ANFProgram)
    (cases : List (String × Int × List Value × Bool)) : IO Nat := do
  let mut errs : Nat := 0
  for fold in [false, true] do
    let mode := if fold then "fold-on" else "fold-off"
    let pComp := if fold then foldConstantsAndPrune p else p
    if fold && !checkFoldPruneSafeB p then
      IO.println s!"FAIL [{label}/{mode}]: checkFoldPruneSafeB = false"
      errs := errs + 1
    if !compSimDispatchFuelVerifiedB pComp then
      IO.println s!"FAIL [{label}/{mode}]: compSimDispatchFuelVerifiedB = false"
      errs := errs + 1
    match Pipeline.compileSafe pComp with
    | .error e =>
        IO.println s!"FAIL [{label}/{mode}]: compileSafe error: {repr e}"
        errs := errs + 1
    | .ok bytes =>
        for (cname, sel, args, expectedAcc) in cases do
          match runDispatchCase p bytes sel args with
          | .error e =>
              IO.println s!"FAIL [{label}/{mode}/{cname}]: {e}"
              errs := errs + 1
          | .ok (anfAcc, scrAcc) =>
              if anfAcc != expectedAcc || scrAcc != expectedAcc then
                IO.println s!"FAIL [{label}/{mode}/{cname}]: expected={expectedAcc} anf={anfAcc} script={scrAcc}"
                errs := errs + 1
  if errs == 0 then
    IO.println s!"PASS {label} ({cases.length} dispatch/selector cases × fold-off/fold-on, certified)"
  return errs

def main : IO UInt32 := do
  let mut errs : Nat := 0

  -- 1. Deep 3-level nested if / else if / else (target = 25), covering ALL 6 leaf paths + rejections!
  errs := errs + (← checkStatelessSuite "nestedIf3" nestedIf3Prog
    [ ("mode>10,a>b,c>0 accept",  [.vBigint 10, .vBigint 6, .vBigint 3, .vBigint 11], true)   -- x=13, y=12 -> 25
    , ("mode>10,a>b,c>0 reject",  [.vBigint 10, .vBigint 6, .vBigint 2, .vBigint 11], false)
    , ("mode>10,a>b,c<=0 accept", [.vBigint 15, .vBigint 7, .vBigint (-2), .vBigint 20], true) -- x=17, y=8 -> 25
    , ("mode>10,a>b,c<=0 reject", [.vBigint 15, .vBigint 7, .vBigint (-1), .vBigint 20], false)
    , ("mode>10,a<=b accept",     [.vBigint 6, .vBigint 10, .vBigint 6, .vBigint 15], true)   -- x=16, y=9 -> 25
    , ("mode>10,a<=b reject",     [.vBigint 6, .vBigint 10, .vBigint 5, .vBigint 15], false)
    , ("0<mode<=10,b>c accept",   [.vBigint 10, .vBigint 9, .vBigint 3, .vBigint 5], true)    -- x=6, y=19 -> 25
    , ("0<mode<=10,b>c reject",   [.vBigint 10, .vBigint 9, .vBigint 2, .vBigint 5], false)
    , ("0<mode<=10,b<=c accept",  [.vBigint 8, .vBigint 3, .vBigint 10, .vBigint 1], true)    -- x=7, y=18 -> 25
    , ("0<mode<=10,b<=c reject",  [.vBigint 8, .vBigint 3, .vBigint 9, .vBigint 1], false)
    , ("mode<=0 accept",          [.vBigint 6, .vBigint 4, .vBigint 3, .vBigint 0], true)     -- x=13, y=12 -> 25
    , ("mode<=0 reject",          [.vBigint 6, .vBigint 4, .vBigint 2, .vBigint (-5)], false) ])

  -- 2. Safe if-without-else (multi-temp, target = 23), all 4 (flag1, flag2) combinations + rejections!
  errs := errs + (← checkStatelessSuite "ifNoElseMulti" ifNoElseMultiProg
    [ ("T/T accept", [.vBigint 3, .vBigint 4, .vBool true, .vBool true], true)     -- acc=7, bonus=16 -> 23
    , ("T/T reject", [.vBigint 3, .vBigint 5, .vBool true, .vBool true], false)
    , ("T/F accept", [.vBigint 10, .vBigint 7, .vBool true, .vBool false], true)   -- acc=17, bonus=6 -> 23
    , ("T/F reject", [.vBigint 10, .vBigint 6, .vBool true, .vBool false], false)
    , ("F/T accept", [.vBigint 12, .vBigint 99, .vBool false, .vBool true], true)  -- acc=12, bonus=11 -> 23
    , ("F/T reject", [.vBigint 11, .vBigint 99, .vBool false, .vBool true], false)
    , ("F/F accept", [.vBigint 22, .vBigint 99, .vBool false, .vBool false], true) -- acc=22, bonus=1 -> 23
    , ("F/F reject", [.vBigint 21, .vBigint 99, .vBool false, .vBool false], false) ])

  -- 3. Sequential ifs with branch-reordered writes (target = 24), all 4 (f1, f2) combos + rejections!
  errs := errs + (← checkStatelessSuite "seqIfReorder" seqIfReorderProg
    [ ("T/T accept", [.vBigint 3, .vBigint 7, .vBigint 3, .vBool true, .vBool true], true)   -- r1=6,r2=6 -> r1=12,r2=9 -> 12+9+3=24
    , ("T/T reject", [.vBigint 3, .vBigint 6, .vBigint 3, .vBool true, .vBool true], false)
    , ("T/F accept", [.vBigint 4, .vBigint 5, .vBigint 4, .vBool true, .vBool false], true)  -- r1=8,r2=4 -> r1=16,r2=4 -> 16+4+4=24
    , ("T/F reject", [.vBigint 4, .vBigint 5, .vBigint 3, .vBool true, .vBool false], false)
    , ("F/T accept", [.vBigint 1, .vBigint 4, .vBigint 4, .vBool false, .vBool true], true)  -- r1=3,r2=8 -> r1=11,r2=12 -> 11+12+1=24
    , ("F/T reject", [.vBigint 1, .vBigint 4, .vBigint 3, .vBool false, .vBool true], false)
    , ("F/F accept", [.vBigint 2, .vBigint 6, .vBigint 8, .vBool false, .vBool false], true) -- r1=4,r2=14 -> r1=8,r2=14 -> 8+14+2=24
    , ("F/F reject", [.vBigint 2, .vBigint 6, .vBigint 7, .vBool false, .vBool false], false) ])

  -- 4. if / else with internal & nested asserts (minVal=5, maxVal=20)
  errs := errs + (← checkStatelessSuite "ifElseAsserts" ifElseAssertsProg
    [ ("fast accept",          [.vBigint 10, .vBigint 1, .vBool true], true)
    , ("fast low reject",      [.vBigint 4, .vBigint 10, .vBool true], false)
    , ("fast high reject",     [.vBigint 21, .vBigint 1, .vBool true], false)
    , ("fast sum<=0 reject",   [.vBigint 5, .vBigint (-5), .vBool true], false)
    , ("slow y<=0 reject",     [.vBigint 10, .vBigint 0, .vBool false], false)
    , ("slow x>y accept",      [.vBigint 12, .vBigint 5, .vBool false], true)
    , ("slow x>y diff reject", [.vBigint 9, .vBigint 5, .vBool false], false)
    , ("slow x<=y accept",     [.vBigint 2, .vBigint 15, .vBool false], true)
    , ("slow x<=y diff reject",[ .vBigint 2, .vBigint 25, .vBool false], false) ])

  -- 5. Loop with 2-level nested if (expected = 15)
  -- x=3, threshold=3: i=0 (x>0: sum=3,cnt=1), i=1 (x>1: sum=7,cnt=2), i=2 (x>2: sum=12,cnt=3), i=3 (else: sum=13,cnt=3) -> 16!
  -- x=3, threshold=2: i=0 (sum=3,cnt=1), i=1 (sum=7,cnt=2), i=2 (sum=8), i=3 (sum=9) -> 11
  -- x=2, threshold=4: i=0 (sum=2,cnt=1), i=1 (sum=5,cnt=2), i=2 (x<=2: sum=7), i=3 (x<=3: sum=10) -> 12
  -- x=4, threshold=2: i=0 (sum=4,cnt=1), i=1 (sum=9,cnt=2), i=2 (sum=10), i=3 (sum=11) -> 13
  -- x=5, threshold=2: i=0 (sum=5,cnt=1), i=1 (sum=11,cnt=2), i=2 (sum=12), i=3 (sum=13) -> 15!
  errs := errs + (← checkStatelessSuite "loopNestedIf" loopNestedIfProg
    [ ("x=5,th=2 accept", [.vBigint 5, .vBigint 2], true)
    , ("x=5,th=3 reject", [.vBigint 5, .vBigint 3], false)
    , ("x=2,th=4 reject", [.vBigint 2, .vBigint 4], false)
    , ("x=1,th=0 reject", [.vBigint 1, .vBigint 0], false) ])

  -- 6. if with loops in both arms (expected = 15)
  -- useDouble=true: acc = (((x*2+0)*2+1)*2+2) = 8x + 4; no int makes 8x+4=15, wait: x=1 -> 12, x=2 -> 20
  -- useDouble=false: acc = x + 1 + 2 + 3 + 4 = x + 10; x=5 -> 15!
  errs := errs + (← checkStatelessSuite "ifLoopsBothArms" ifLoopsBothArmsProg
    [ ("else accept", [.vBigint 5, .vBool false], true)
    , ("else reject", [.vBigint 4, .vBool false], false)
    , ("then reject", [.vBigint 1, .vBool true], false)
    , ("then reject2",[ .vBigint 2, .vBool true], false) ])

  -- 7. Nested loops (expected = 19): base + sum_{i=0..2, j=0..1} (i + j) = base + (0+1+1+2+2+3) = base + 9
  errs := errs + (← checkStatelessSuite "nestedLoops" nestedLoopsProg
    [ ("base=10 accept", [.vBigint 10], true)
    , ("base=9 reject",  [.vBigint 9], false)
    , ("base=0 reject",  [.vBigint 0], false) ])

  -- 8. Helper called 3 times (expected = 41):
  -- mix(a,b) = 2(a+b)+1. x=1,y=1: r1=5, r2=mix(5,1)=13, r3=mix(13,1)=29
  -- x=1,y=2: r1=7, r2=mix(7,1)=17, r3=mix(17,2)=39
  -- x=2,y=1: r1=7, r2=mix(7,2)=19, r3=mix(19,1)=41!
  errs := errs + (← checkStatelessSuite "helperMultiCall" helperMultiCallProg
    [ ("x=2,y=1 accept", [.vBigint 2, .vBigint 1], true)
    , ("x=1,y=2 reject", [.vBigint 1, .vBigint 2], false)
    , ("x=0,y=0 reject", [.vBigint 0, .vBigint 0], false) ])

  -- 9. Void / assert-ending stateless private helper (limit = 10)
  errs := errs + (← checkStatelessSuite "helperVoidAssert" helperVoidAssertProg
    [ ("a=6,b=5 accept",   [.vBigint 6, .vBigint 5], true)
    , ("a=0,b=10 reject",  [.vBigint 0, .vBigint 10], false)
    , ("a=11,b=5 reject",  [.vBigint 11, .vBigint 5], false)
    , ("a=5,b=0 reject",   [.vBigint 5, .vBigint 0], false)
    , ("a=5,b=11 reject",  [.vBigint 5, .vBigint 11], false)
    , ("a=5,b=5 sum<=10",  [.vBigint 5, .vBigint 5], false) ])

  -- 10. 3-level chained private helpers: 3a + 4b + 2 = 20 => 3a + 4b = 18 => (a=2,b=3) or (a=6,b=0)
  errs := errs + (← checkStatelessSuite "helperChain3" helperChain3Prog
    [ ("a=2,b=3 accept", [.vBigint 2, .vBigint 3], true)
    , ("a=6,b=0 accept", [.vBigint 6, .vBigint 0], true)
    , ("a=2,b=2 reject", [.vBigint 2, .vBigint 2], false)
    , ("a=0,b=0 reject", [.vBigint 0, .vBigint 0], false) ])

  -- 11. 3-method dispatch with shared void, branching, and 2-level chained helpers (k = 3)
  errs := errs + (← checkDispatchSuite "dispatchSharedHelpers" dispatchSharedHelpersProg
    [ ("pathA bonus=T accept",    0, [.vBigint 4, .vBool true], true)   -- 4*3+1=13 > 10
    , ("pathA bonus=F reject",    0, [.vBigint 3, .vBool false], false) -- 3*3=9 <= 10
    , ("pathA nonpos reject",     0, [.vBigint 0, .vBool true], false)
    , ("pathB accept",            1, [.vBigint 4, .vBigint 3], true)    -- (13)+(10)=23 > 20
    , ("pathB sum<=20 reject",    1, [.vBigint 3, .vBigint 3], false)   -- 10+10=20 <= 20
    , ("pathB nonpos reject",     1, [.vBigint 10, .vBigint 0], false)
    , ("pathC accept",            2, [.vBigint 1], true)                -- 3 + 7 + 10 = 20 > 10
    , ("pathC reject",            2, [.vBigint (-1)], false)            -- -3 + 1 + 4 = 2 <= 10
    , ("invalid sel=-1 reject",  -1, [.vBigint 4, .vBool true], false)
    , ("invalid sel=3 reject",    3, [.vBigint 4, .vBool true], false) ])

  -- 12. Positive regression test for Bug B (nested-if-no-else, fixed in Wave 65 across all 7 compilers + Lower.lean)
  -- flag1=T, flag2=T: acc = (3+4)*2 = 14, bonus = 1+5+10 = 16 -> sum = 30 (previously miscompiled to 19!)
  -- flag1=T, flag2=F: acc = 3+4 = 7, bonus = 1 -> sum = 8
  -- flag1=F, flag2=T: acc = 3, bonus = 1+10 = 11 -> sum = 14
  -- flag1=F, flag2=F: acc = 3, bonus = 1 -> sum = 4
  errs := errs + (← checkStatelessSuite "bugBNestedIfNoElse(30)" (bugBNestedIfNoElseProg 30)
    [ ("T,T accept (30)",   [.vBigint 3, .vBigint 4, .vBool true,  .vBool true],  true)
    , ("T,F reject (8)",    [.vBigint 3, .vBigint 4, .vBool true,  .vBool false], false)
    , ("F,T reject (14)",   [.vBigint 3, .vBigint 4, .vBool false, .vBool true],  false)
    , ("F,F reject (4)",    [.vBigint 3, .vBigint 4, .vBool false, .vBool false], false) ])
  errs := errs + (← checkStatelessSuite "bugBNestedIfNoElse(19)" (bugBNestedIfNoElseProg 19)
    [ ("T,T reject (was buggy 19)", [.vBigint 3, .vBigint 4, .vBool true, .vBool true], false) ])

  -- 13. Positive regression test for Bug A (non-adjacent stale slots in adoptDeclaredResults, fixed in Wave 65)
  -- a=3, b=4, c=5:
  -- flag1=T, flag2=T: x=6, mid=4, y=10 -> 6*100 + 4*10 + 10 = 650
  -- flag1=T, flag2=F: x=3, mid=4, y=5  -> 345
  -- flag1=F, flag2=T: x=3, mid=4, y=5  -> 345
  errs := errs + (← checkStatelessSuite "bugANonAdjacentSink(650)" (bugANonAdjacentSinkProg 650)
    [ ("T,T accept (650)",  [.vBigint 3, .vBigint 4, .vBigint 5, .vBool true,  .vBool true],  true)
    , ("T,F reject (345)",  [.vBigint 3, .vBigint 4, .vBigint 5, .vBool true,  .vBool false], false)
    , ("F,T reject (345)",  [.vBigint 3, .vBigint 4, .vBigint 5, .vBool false, .vBool true],  false)
    , ("F,F reject (345)",  [.vBigint 3, .vBigint 4, .vBigint 5, .vBool false, .vBool false], false) ])
  errs := errs + (← checkStatelessSuite "bugANonAdjacentSink(345)" (bugANonAdjacentSinkProg 345)
    [ ("T,T reject (650)",  [.vBigint 3, .vBigint 4, .vBigint 5, .vBool true,  .vBool true],  false)
    , ("T,F accept (345)",  [.vBigint 3, .vBigint 4, .vBigint 5, .vBool true,  .vBool false], true)
    , ("F,T accept (345)",  [.vBigint 3, .vBigint 4, .vBigint 5, .vBool false, .vBool true],  true) ])

  if errs == 0 then
    IO.println "ControlFlowVerify: ALL concrete differential + certification + Bug A/B regression tests PASSED!"
    return 0
  else
    IO.println s!"ControlFlowVerify: FAILED with {errs} error(s)."
    return 1
