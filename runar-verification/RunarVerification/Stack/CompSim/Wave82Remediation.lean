/-
  RunarVerification/Stack/CompSim/Wave82Remediation.lean

  Wave 82 regression tests for the remaining PR #312 stack-lowerer security
  remediations mirrored in Lean 4 + proved in zero-axiom `CompSim`:

  1. **F-0165 (`iterVarCleanup` + `helperOuterReads`):**
     - `IterDead`: inlined private helper `for (let i = ...)` whose iterator
       name shadows a live caller local `i` must NOT drop the caller's slot
       (pre-fix accepted `(a=1, b=0, ex=1)` fail-open).
     - `S18`: nested helper `g` loop over `i` inside helper `h` with local `i`
       must NOT treat `g`'s own iterator as a caller outer read (pre-fix
       accepted `(a=1, b=0, ex=2)` fail-open).
  2. **X-0004 / X-0005 (inlined helper slot hiding, placeholder args, residue
     renaming, `drainBranchPrivateResidue`, surplus-arg sentinel):**
     - `P1a`: unread helper parameter `i` colliding with caller local `i`
       (pre-fix accepted `(a=0, b=1, ex=0)` fail-open).
     - `ArgAfterParam`: `this.h(a, i)` where helper's first param is named `i`
       binds arguments under placeholders `#@arg` first so the second argument
       resolves to caller's `i`, not the first parameter (pre-fix accepted
       `(a=0, b=1, ex=0)` fail-open).
     - `ArmLocal`: helper local `i` inside an `if` arm does NOT merge into or
       consume the caller's live `i` (pre-fix accepted `(a=0, b=1, ex=3)`).
     - Surplus-arg guard: calling a 1-parameter helper with 2 arguments emits
       `OP_RUNAR_SURPLUS_METHOD_ARGS` and is rejected by `Pipeline.compileSafe`
       and `compSimCFVerifiedB`.
  3. **F-0130 (`DeclaredArm` + `dropRebindPredecessors`):**
     - `ReadBackOneIteration`: a local `acc`/`b` rebound inside a `for` loop
       inside an `if` arm with declared results drops its stale predecessor
       slots so post-`if` reads see `11` on `c = true`, not stale `1`/`10`.
-/

import RunarVerification.Stack.CompSim.EndToEnd

namespace RunarVerification.Stack.CompSim.Wave82Remediation

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.CompSim
open RunarVerification.Pipeline

private def runProg (p : ANFProgram) (argsTopDown : List Value) : Bool :=
  match Pipeline.compileSafe p with
  | .ok bytes => scriptAccepts (Pipeline.Soundness.runParsedBytes bytes { stack := argsTopDown })
  | .error _ => false

/-! ## 1. F-0165: Helper Loop Iterator Shadowing (`IterDead` & `S18`) -/

def f0165IterDeadProg : ANFProgram :=
  { contractName := "IterDead"
    properties := []
    methods :=
      [ { name := "constructor", params := [], body := [], isPublic := false }
      , { name := "h"
          params := [{ name := "n", type := .bigint }]
          isPublic := false
          body :=
            [ ⟨"t0", .loadConst (.int 0), none⟩
            , ⟨"s", .loadConst (.refAlias "t0"), none⟩
            , ⟨"t1", .loop 1
                [ ⟨"t2", .loadConst (.refAlias "s"), none⟩
                , ⟨"t3", .loadParam "i", none⟩
                , ⟨"t4", .binOp "+" "t2" "t3" none, none⟩
                , ⟨"s", .loadConst (.refAlias "t4"), none⟩
                ] "i" 0 1, none⟩
            , ⟨"t5", .loadConst (.refAlias "s"), none⟩
            , ⟨"t6", .loadParam "n", none⟩
            , ⟨"t7", .binOp "===" "t5" "t6" none, none⟩
            ] }
      , { name := "m"
          params :=
            [ { name := "a", type := .bigint }
            , { name := "b", type := .bigint }
            , { name := "ex", type := .bigint }
            ]
          isPublic := true
          body :=
            [ ⟨"t0", .loadParam "a", none⟩
            , ⟨"i", .loadConst (.refAlias "t0"), none⟩
            , ⟨"t1", .loadConst (.refAlias "i"), none⟩
            , ⟨"t2", .loadConst (.int 1), none⟩
            , ⟨"t3", .binOp "+" "t1" "t2" none, none⟩
            , ⟨"i", .loadConst (.refAlias "t3"), none⟩
            , ⟨"t4", .loadConst .thisRef, none⟩
            , ⟨"t5", .loadParam "b", none⟩
            , ⟨"t6", .methodCall "t4" "h" ["t5"], none⟩
            , ⟨"t7", .assert "t6", none⟩
            , ⟨"t8", .loadConst (.refAlias "i"), none⟩
            , ⟨"t9", .loadParam "ex", none⟩
            , ⟨"t10", .binOp "===" "t8" "t9" none, none⟩
            , ⟨"t11", .assert "t10", none⟩
            ] }
      ] }

#guard (Pipeline.compileSafe f0165IterDeadProg).isOk == true
#guard compSimCFVerifiedB f0165IterDeadProg == true
-- Stack top-down: [ex, b, a]. Valid: b = 0, ex = a + 1.
#guard runProg f0165IterDeadProg [.vBigint 2, .vBigint 0, .vBigint 1] == true
-- Pre-fix fail-open tuple (a=1, b=0, ex=1) MUST be rejected!
#guard runProg f0165IterDeadProg [.vBigint 1, .vBigint 0, .vBigint 1] == false
#guard runProg f0165IterDeadProg [.vBigint 2, .vBigint 1, .vBigint 1] == false

def f0165S18Prog : ANFProgram :=
  { contractName := "S18"
    properties := []
    methods :=
      [ { name := "constructor", params := [], body := [], isPublic := false }
      , { name := "g"
          params := [{ name := "n", type := .bigint }]
          isPublic := false
          body :=
            [ ⟨"t0", .loadParam "n", none⟩
            , ⟨"s", .loadConst (.refAlias "t0"), none⟩
            , ⟨"t1", .loop 1
                [ ⟨"t2", .loadConst (.refAlias "s"), none⟩
                , ⟨"t3", .loadParam "i", none⟩
                , ⟨"t4", .binOp "+" "t2" "t3" none, none⟩
                , ⟨"s", .loadConst (.refAlias "t4"), none⟩
                ] "i" 0 1, none⟩
            , ⟨"t5", .loadConst (.refAlias "s"), none⟩
            ] }
      , { name := "h"
          params := [{ name := "n", type := .bigint }]
          isPublic := false
          body :=
            [ ⟨"t0", .loadParam "n", none⟩
            , ⟨"t1", .loadConst (.int 1), none⟩
            , ⟨"t2", .binOp "+" "t0" "t1" none, none⟩
            , ⟨"i", .loadConst (.refAlias "t2"), none⟩
            , ⟨"t3", .loadConst .thisRef, none⟩
            , ⟨"t4", .loadConst (.int 0), none⟩
            , ⟨"t5", .methodCall "t3" "g" ["t4"], none⟩
            , ⟨"t", .loadConst (.refAlias "t5"), none⟩
            , ⟨"t6", .loadConst (.refAlias "i"), none⟩
            , ⟨"t7", .loadConst (.refAlias "t"), none⟩
            , ⟨"t8", .binOp "+" "t6" "t7" none, none⟩
            ] }
      , { name := "m"
          params :=
            [ { name := "a", type := .bigint }
            , { name := "b", type := .bigint }
            , { name := "ex", type := .bigint }
            ]
          isPublic := true
          body :=
            [ ⟨"t0", .loadParam "a", none⟩
            , ⟨"i", .loadConst (.refAlias "t0"), none⟩
            , ⟨"t1", .loadConst (.refAlias "i"), none⟩
            , ⟨"t2", .loadConst (.int 1), none⟩
            , ⟨"t3", .binOp "+" "t1" "t2" none, none⟩
            , ⟨"i", .loadConst (.refAlias "t3"), none⟩
            , ⟨"t4", .loadConst .thisRef, none⟩
            , ⟨"t5", .loadParam "b", none⟩
            , ⟨"t6", .methodCall "t4" "h" ["t5"], none⟩
            , ⟨"t7", .loadConst (.refAlias "i"), none⟩
            , ⟨"t8", .binOp "+" "t6" "t7" none, none⟩
            , ⟨"t9", .loadParam "ex", none⟩
            , ⟨"t10", .binOp "===" "t8" "t9" none, none⟩
            , ⟨"t11", .assert "t10", none⟩
            ] }
      ] }

#guard (Pipeline.compileSafe f0165S18Prog).isOk == true
#guard compSimCFFuelVerifiedB f0165S18Prog == true
-- Valid: (b + 1) + (a + 1) == ex. For a=1, b=0: ex = 3.
#guard runProg f0165S18Prog [.vBigint 3, .vBigint 0, .vBigint 1] == true
-- Pre-fix fail-open tuple (a=1, b=0, ex=2) MUST be rejected!
#guard runProg f0165S18Prog [.vBigint 2, .vBigint 0, .vBigint 1] == false

/-! ## 2. X-0004 / X-0005: Helper Slot Hiding, Placeholder Args, Residue & Surplus-Arg Guard -/

def x0004P1aProg : ANFProgram :=
  { contractName := "X0004P1a"
    properties := []
    methods :=
      [ { name := "constructor", params := [], body := [], isPublic := false }
      , { name := "h"
          params := [{ name := "i", type := .bigint }, { name := "n", type := .bigint }]
          isPublic := false
          body :=
            [ ⟨"t0", .loadParam "n", none⟩
            , ⟨"t1", .loadConst (.int 1), none⟩
            , ⟨"t2", .binOp "===" "t0" "t1" none, none⟩
            ] }
      , { name := "m"
          params :=
            [ { name := "a", type := .bigint }
            , { name := "b", type := .bigint }
            , { name := "ex", type := .bigint }
            ]
          isPublic := true
          body :=
            [ ⟨"t0", .loadParam "a", none⟩
            , ⟨"t1", .loadConst (.int 1), none⟩
            , ⟨"t2", .binOp "+" "t0" "t1" none, none⟩
            , ⟨"i", .loadConst (.refAlias "t2"), none⟩
            , ⟨"t3", .loadConst .thisRef, none⟩
            , ⟨"t4", .loadParam "a", none⟩
            , ⟨"t5", .loadParam "b", none⟩
            , ⟨"t6", .methodCall "t3" "h" ["t4", "t5"], none⟩
            , ⟨"t7", .assert "t6", none⟩
            , ⟨"t8", .loadConst (.refAlias "i"), none⟩
            , ⟨"t9", .loadParam "ex", none⟩
            , ⟨"t10", .binOp "===" "t8" "t9" none, none⟩
            , ⟨"t11", .assert "t10", none⟩
            ] }
      ] }

#guard (Pipeline.compileSafe x0004P1aProg).isOk == true
#guard compSimCFVerifiedB x0004P1aProg == true
-- Valid: b = 1, ex = a + 1. For a=0, b=1: ex = 1.
#guard runProg x0004P1aProg [.vBigint 1, .vBigint 1, .vBigint 0] == true
-- Pre-fix fail-open tuple (a=0, b=1, ex=0) MUST be rejected!
#guard runProg x0004P1aProg [.vBigint 0, .vBigint 1, .vBigint 0] == false

def x0004ArgAfterParamProg : ANFProgram :=
  { contractName := "X0004ArgAfterParam"
    properties := []
    methods :=
      [ { name := "constructor", params := [], body := [], isPublic := false }
      , { name := "h"
          params := [{ name := "i", type := .bigint }, { name := "n", type := .bigint }]
          isPublic := false
          body :=
            [ ⟨"t0", .loadParam "n", none⟩
            ] }
      , { name := "m"
          params :=
            [ { name := "a", type := .bigint }
            , { name := "b", type := .bigint }
            , { name := "ex", type := .bigint }
            ]
          isPublic := true
          body :=
            [ ⟨"t0", .loadParam "b", none⟩
            , ⟨"t1", .loadConst (.int 1), none⟩
            , ⟨"t2", .binOp "+" "t0" "t1" none, none⟩
            , ⟨"i", .loadConst (.refAlias "t2"), none⟩
            , ⟨"t3", .loadConst .thisRef, none⟩
            , ⟨"t4", .loadParam "a", none⟩
            , ⟨"t5", .loadConst (.refAlias "i"), none⟩
            , ⟨"t6", .methodCall "t3" "h" ["t4", "t5"], none⟩
            , ⟨"r", .loadConst (.refAlias "t6"), none⟩
            , ⟨"t7", .loadConst (.refAlias "r"), none⟩
            , ⟨"t8", .loadConst (.refAlias "i"), none⟩
            , ⟨"t9", .binOp "+" "t7" "t8" none, none⟩
            , ⟨"t10", .loadParam "ex", none⟩
            , ⟨"t11", .binOp "===" "t9" "t10" none, none⟩
            , ⟨"t12", .assert "t11", none⟩
            ] }
      ] }

#guard (Pipeline.compileSafe x0004ArgAfterParamProg).isOk == true
#guard compSimCFVerifiedB x0004ArgAfterParamProg == true
-- Valid: 2*(b + 1) == ex. For a=0, b=1: ex = 4.
#guard runProg x0004ArgAfterParamProg [.vBigint 4, .vBigint 1, .vBigint 0] == true
-- Pre-fix fail-open tuple (a=0, b=1, ex=0) MUST be rejected!
#guard runProg x0004ArgAfterParamProg [.vBigint 0, .vBigint 1, .vBigint 0] == false

def x0005ArmLocalProg : ANFProgram :=
  { contractName := "X0005ArmLocal"
    properties := []
    methods :=
      [ { name := "constructor", params := [], body := [], isPublic := false }
      , { name := "f"
          params := [{ name := "n", type := .bigint }]
          isPublic := false
          body :=
            [ ⟨"t0", .loadParam "n", none⟩
            , ⟨"t1", .loadConst (.int 0), none⟩
            , ⟨"t2", .binOp ">" "t0" "t1" none, none⟩
            , ⟨"t3", .ifVal "t2"
                [ ⟨"t4", .loadParam "n", none⟩
                , ⟨"t5", .loadConst (.int 1), none⟩
                , ⟨"t6", .binOp "+" "t4" "t5" none, none⟩
                , ⟨"i", .loadConst (.refAlias "t6"), none⟩
                ] [] [], none⟩
            , ⟨"t7", .loadParam "n", none⟩
            ] }
      , { name := "m"
          params :=
            [ { name := "a", type := .bigint }
            , { name := "b", type := .bigint }
            , { name := "ex", type := .bigint }
            ]
          isPublic := true
          body :=
            [ ⟨"t0", .loadParam "a", none⟩
            , ⟨"t1", .loadConst (.int 1), none⟩
            , ⟨"t2", .binOp "+" "t0" "t1" none, none⟩
            , ⟨"i", .loadConst (.refAlias "t2"), none⟩
            , ⟨"t3", .loadConst .thisRef, none⟩
            , ⟨"t4", .loadParam "b", none⟩
            , ⟨"t5", .methodCall "t3" "f" ["t4"], none⟩
            , ⟨"r", .loadConst (.refAlias "t5"), none⟩
            , ⟨"t6", .loadConst (.refAlias "i"), none⟩
            , ⟨"t7", .loadConst (.refAlias "r"), none⟩
            , ⟨"t8", .binOp "+" "t6" "t7" none, none⟩
            , ⟨"t9", .loadParam "ex", none⟩
            , ⟨"t10", .binOp "===" "t8" "t9" none, none⟩
            , ⟨"t11", .assert "t10", none⟩
            ] }
      ] }

#guard (Pipeline.compileSafe x0005ArmLocalProg).isOk == true
-- Valid: (a + 1) + b == ex. For a=0, b=1: ex = 2.
#guard runProg x0005ArmLocalProg [.vBigint 2, .vBigint 1, .vBigint 0] == true
-- Pre-fix fail-open tuple (a=0, b=1, ex=3) MUST be rejected!
#guard runProg x0005ArmLocalProg [.vBigint 3, .vBigint 1, .vBigint 0] == false

def x0005ArmLocalCertProg : ANFProgram :=
  { contractName := "X0005ArmLocalCert"
    properties := []
    methods :=
      [ { name := "constructor", params := [], body := [], isPublic := false }
      , { name := "f"
          params := [{ name := "n", type := .bigint }]
          isPublic := false
          body :=
            [ ⟨"t0", .loadParam "n", none⟩
            , ⟨"t1", .loadConst (.int 0), none⟩
            , ⟨"t2", .binOp ">" "t0" "t1" none, none⟩
            , ⟨"t3", .ifVal "t2"
                [ ⟨"t4", .loadParam "n", none⟩
                , ⟨"t5", .loadConst (.int 1), none⟩
                , ⟨"t6", .binOp "+" "t4" "t5" none, none⟩
                , ⟨"i", .loadConst (.refAlias "t6"), none⟩
                ]
                [ ⟨"t4e", .loadParam "n", none⟩
                , ⟨"t5e", .loadConst (.int 2), none⟩
                , ⟨"t6e", .binOp "+" "t4e" "t5e" none, none⟩
                , ⟨"i", .loadConst (.refAlias "t6e"), none⟩
                ] [], none⟩
            , ⟨"t7", .loadParam "n", none⟩
            ] }
      , { name := "m"
          params :=
            [ { name := "a", type := .bigint }
            , { name := "b", type := .bigint }
            , { name := "ex", type := .bigint }
            ]
          isPublic := true
          body :=
            [ ⟨"t0", .loadParam "a", none⟩
            , ⟨"t1", .loadConst (.int 1), none⟩
            , ⟨"t2", .binOp "+" "t0" "t1" none, none⟩
            , ⟨"i", .loadConst (.refAlias "t2"), none⟩
            , ⟨"t3", .loadConst .thisRef, none⟩
            , ⟨"t4", .loadParam "b", none⟩
            , ⟨"t5", .methodCall "t3" "f" ["t4"], none⟩
            , ⟨"r", .loadConst (.refAlias "t5"), none⟩
            , ⟨"t6", .loadConst (.refAlias "i"), none⟩
            , ⟨"t7", .loadConst (.refAlias "r"), none⟩
            , ⟨"t8", .binOp "+" "t6" "t7" none, none⟩
            , ⟨"t9", .loadParam "ex", none⟩
            , ⟨"t10", .binOp "===" "t8" "t9" none, none⟩
            , ⟨"t11", .assert "t10", none⟩
            ] }
      ] }

#guard (Pipeline.compileSafe x0005ArmLocalCertProg).isOk == true
#guard compSimCFVerifiedB x0005ArmLocalCertProg == true
#guard runProg x0005ArmLocalCertProg [.vBigint 2, .vBigint 1, .vBigint 0] == true
#guard runProg x0005ArmLocalCertProg [.vBigint 3, .vBigint 1, .vBigint 0] == false

def x0004SurplusArgsProg : ANFProgram :=
  { contractName := "SurplusArgs"
    properties := []
    methods :=
      [ { name := "constructor", params := [], body := [], isPublic := false }
      , { name := "h"
          params := [{ name := "a", type := .bigint }]
          isPublic := false
          body := [⟨"p0", .loadParam "a", none⟩] }
      , { name := "m"
          params := [{ name := "x", type := .bigint }, { name := "y", type := .bigint }]
          isPublic := true
          body :=
            [ ⟨"t0", .loadConst .thisRef, none⟩
            , ⟨"t1", .loadParam "x", none⟩
            , ⟨"t2", .loadParam "y", none⟩
            , ⟨"t3", .methodCall "t0" "h" ["t1", "t2"], none⟩
            , ⟨"t4", .loadParam "x", none⟩
            , ⟨"t5", .binOp "===" "t3" "t4" none, none⟩
            , ⟨"t6", .assert "t5", none⟩
            ] }
      ] }

#guard (Pipeline.compileSafe x0004SurplusArgsProg).isOk == false
#guard compSimCFVerifiedB x0004SurplusArgsProg == false

/-! ## 3. F-0130: Loop Rebind Inside Declared-Results `if` Arm (`ReadBackOneIteration`) -/

def f0130ReadBack1Prog : ANFProgram :=
  { contractName := "ReadBack1"
    properties := []
    methods :=
      [ { name := "constructor", params := [], body := [], isPublic := false }
      , { name := "unlock"
          params := [{ name := "c", type := .bool }, { name := "e", type := .bigint }]
          isPublic := true
          body :=
            [ ⟨"t0", .loadConst (.int 0), none⟩
            , ⟨"acc", .loadConst (.refAlias "t0"), none⟩
            , ⟨"t1", .loadConst (.int 0), none⟩
            , ⟨"b", .loadConst (.refAlias "t1"), none⟩
            , ⟨"t2", .loadParam "c", none⟩
            , ⟨"t3", .ifVal "t2"
                [ ⟨"t4", .loop 1
                    [ ⟨"t5", .loadConst (.refAlias "acc"), none⟩
                    , ⟨"t6", .loadConst (.int 1), none⟩
                    , ⟨"t7", .binOp "+" "t5" "t6" none, none⟩
                    , ⟨"acc", .loadConst (.refAlias "t7"), none⟩
                    , ⟨"t8", .loadConst (.refAlias "acc"), none⟩
                    , ⟨"b", .loadConst (.refAlias "t8"), none⟩
                    ] "i" 0 1, none⟩
                ]
                [ ⟨"t9", .loadConst (.int 4), none⟩
                , ⟨"acc", .loadConst (.refAlias "acc"), none⟩
                , ⟨"b", .loadConst (.refAlias "t9"), none⟩
                ] ["acc", "b"], none⟩
            , ⟨"t10", .loadConst (.refAlias "acc"), none⟩
            , ⟨"t11", .loadConst (.int 10), none⟩
            , ⟨"t12", .binOp "*" "t10" "t11" none, none⟩
            , ⟨"t13", .loadConst (.refAlias "b"), none⟩
            , ⟨"t14", .binOp "+" "t12" "t13" none, none⟩
            , ⟨"acc", .loadConst (.refAlias "t14"), none⟩
            , ⟨"t15", .loadConst (.refAlias "acc"), none⟩
            , ⟨"t16", .loadParam "e", none⟩
            , ⟨"t17", .binOp "===" "t15" "t16" none, none⟩
            , ⟨"t18", .assert "t17", none⟩
            ] }
      ] }

#guard (Pipeline.compileSafe f0130ReadBack1Prog).isOk == true
#guard compSimCFVerifiedB f0130ReadBack1Prog == true
-- Stack top-down: [e, c]. Valid: (c=true, e=11) and (c=false, e=4).
#guard runProg f0130ReadBack1Prog [.vBigint 11, .vBool true] == true
#guard runProg f0130ReadBack1Prog [.vBigint 4, .vBool false] == true
-- Pre-fix stale values (e=1 or e=10 on c=true) MUST be rejected!
#guard runProg f0130ReadBack1Prog [.vBigint 1, .vBool true] == false
#guard runProg f0130ReadBack1Prog [.vBigint 10, .vBool true] == false

end RunarVerification.Stack.CompSim.Wave82Remediation
