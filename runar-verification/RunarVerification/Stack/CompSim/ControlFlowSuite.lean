/-
  RunarVerification/Stack/CompSim/ControlFlowSuite.lean

  Wave 8: Permanent Control-Flow & Private-Function Verification Suite.

  Exercises zero-axiom `CompSim` + `ConstantFoldEndToEnd` certification gates
  across complex control flow and multi-level private helpers:
    1. Deep 3-level nested `if` / `else if` / `else` (`nestedIf3Prog`)
    2. Safe `if`-without-`else` (single & multi-temp `restoreInheritedLayout`)
    3. Sequential `if` blocks with branch-reordered writes (`seqIfReorderProg`)
    4. `if` / `else` with internal + nested `assert`s (`ifElseAssertsProg`)
    5. Bounded `loop` containing 2-level nested `if` (`loopNestedIfProg`)
    6. `if` containing loops in both arms (`ifLoopsBothArmsProg`)
    7. Nested `loop`s (`nestedLoopsProg`)
    8. Private helper called multiple times (`helperMultiCallProg`)
    9. Void / assert-ending stateless private helper (`helperVoidAssertProg`)
   10. 3-level chained private helpers `top → mid → leaf` (`helperChain3Prog`)
   11. 3-method dispatch sharing void, branching, & chained helpers (`dispatchSharedHelpersProg`)
   12. Bug B positive regression test (`bugBNestedIfNoElseProg`):
       formerly a negative guard for the `sinkBelow` off-by-one bug in
       `adoptDeclaredResults`; Wave 65 fixed `sinkBelow` across all 7 compiler
       tiers + `Lower.lean`, so both Fold-OFF and Fold-ON now certify cleanly!
   13. Bug A positive regression test (`bugANonAdjacentSinkProg`):
       non-adjacent stale slots in `adoptDeclaredResults` where a live variable
       sits between two overwritten locals dropped deepest-first, verifying the
       `crossed < sinkBelow ⇒ sinkBelow--` decrement!

  Zero new axioms, zero `native_decide`, zero `sorry`.
-/

import RunarVerification.Stack.CompSim.EndToEnd
import RunarVerification.ANF.ConstantFoldEndToEnd

namespace RunarVerification.Stack.CompSim.ControlFlowSuite

open RunarVerification.ANF
open RunarVerification.ANF.ConstantFold
open RunarVerification.Stack
open RunarVerification.Stack.CompSim
open RunarVerification.Pipeline

/-- Helper: emit the standard Rúnar ANF 2-result merge tail pushing `a` then `b`
onto the top of a branch's stack in canonical order (`results = [a, b]`). -/
private def mergeTail2 (a b : String) : List ANFBinding :=
  [ ⟨"__merge$0", .loadConst (.refAlias a), none⟩
  , ⟨"__merge$1", .loadConst (.refAlias b), none⟩
  , ⟨a, .loadConst (.refAlias "__merge$0"), none⟩
  , ⟨b, .loadConst (.refAlias "__merge$1"), none⟩ ]

/-- 1. Deep 3-level nested `if` / `else if` / `else` updating `(x, y)`. -/
def nestedIf3Prog : ANFProgram :=
  { contractName := "DeepNestedIfSafe"
    properties :=
      [ { name := "target", type := .bigint, readonly := true, initialValue := some (.int 25) } ]
    methods :=
      [ { name := "check"
          params :=
            [ { name := "a", type := .bigint }
            , { name := "b", type := .bigint }
            , { name := "c", type := .bigint }
            , { name := "mode", type := .bigint } ]
          body :=
            [ ⟨"x", .loadParam "a", none⟩
            , ⟨"y", .loadParam "b", none⟩
            , ⟨"t_m", .loadParam "mode", none⟩
            , ⟨"t_10", .loadConst (.int 10), none⟩
            , ⟨"c_gt10", .binOp ">" "t_m" "t_10" (some "bigint"), none⟩
            , ⟨"if_top", .ifVal "c_gt10"
                -- then: mode > 10
                ([ ⟨"t_a1", .loadParam "a", none⟩
                 , ⟨"t_b1", .loadParam "b", none⟩
                 , ⟨"c_ab", .binOp ">" "t_a1" "t_b1" (some "bigint"), none⟩
                 , ⟨"if_ab", .ifVal "c_ab"
                     ([ ⟨"t_c1", .loadParam "c", none⟩
                      , ⟨"t_0", .loadConst (.int 0), none⟩
                      , ⟨"c_c0", .binOp ">" "t_c1" "t_0" (some "bigint"), none⟩
                      , ⟨"if_c", .ifVal "c_c0"
                          ([ ⟨"t_a2", .loadParam "a", none⟩
                           , ⟨"t_c2", .loadParam "c", none⟩
                           , ⟨"x", .binOp "+" "t_a2" "t_c2" (some "bigint"), none⟩
                           , ⟨"t_b2", .loadParam "b", none⟩
                           , ⟨"t_2", .loadConst (.int 2), none⟩
                           , ⟨"y", .binOp "*" "t_b2" "t_2" (some "bigint"), none⟩ ] ++ mergeTail2 "x" "y")
                          ([ ⟨"t_a3", .loadParam "a", none⟩
                           , ⟨"t_c3", .loadParam "c", none⟩
                           , ⟨"x", .binOp "-" "t_a3" "t_c3" (some "bigint"), none⟩
                           , ⟨"t_b3", .loadParam "b", none⟩
                           , ⟨"t_1", .loadConst (.int 1), none⟩
                           , ⟨"y", .binOp "+" "t_b3" "t_1" (some "bigint"), none⟩ ] ++ mergeTail2 "x" "y")
                          ["x", "y"], none⟩ ] ++ mergeTail2 "x" "y")
                     ([ ⟨"t_b4", .loadParam "b", none⟩
                      , ⟨"t_c4", .loadParam "c", none⟩
                      , ⟨"x", .binOp "+" "t_b4" "t_c4" (some "bigint"), none⟩
                      , ⟨"t_a4", .loadParam "a", none⟩
                      , ⟨"t_3", .loadConst (.int 3), none⟩
                      , ⟨"y", .binOp "+" "t_a4" "t_3" (some "bigint"), none⟩ ] ++ mergeTail2 "x" "y")
                     ["x", "y"], none⟩ ] ++ mergeTail2 "x" "y")
                -- else: mode <= 10
                ([ ⟨"t_m2", .loadParam "mode", none⟩
                 , ⟨"t_0b", .loadConst (.int 0), none⟩
                 , ⟨"c_gt0", .binOp ">" "t_m2" "t_0b" (some "bigint"), none⟩
                 , ⟨"if_gt0", .ifVal "c_gt0"
                     ([ ⟨"t_b5", .loadParam "b", none⟩
                      , ⟨"t_c5", .loadParam "c", none⟩
                      , ⟨"c_bc", .binOp ">" "t_b5" "t_c5" (some "bigint"), none⟩
                      , ⟨"if_bc", .ifVal "c_bc"
                          ([ ⟨"t_b6", .loadParam "b", none⟩
                           , ⟨"t_c6", .loadParam "c", none⟩
                           , ⟨"x", .binOp "-" "t_b6" "t_c6" (some "bigint"), none⟩
                           , ⟨"t_b7", .loadParam "b", none⟩
                           , ⟨"t_a7", .loadParam "a", none⟩
                           , ⟨"y", .binOp "+" "t_b7" "t_a7" (some "bigint"), none⟩ ] ++ mergeTail2 "x" "y")
                          ([ ⟨"t_c8", .loadParam "c", none⟩
                           , ⟨"t_b8", .loadParam "b", none⟩
                           , ⟨"x", .binOp "-" "t_c8" "t_b8" (some "bigint"), none⟩
                           , ⟨"t_c9", .loadParam "c", none⟩
                           , ⟨"t_a9", .loadParam "a", none⟩
                           , ⟨"y", .binOp "+" "t_c9" "t_a9" (some "bigint"), none⟩ ] ++ mergeTail2 "x" "y")
                          ["x", "y"], none⟩ ] ++ mergeTail2 "x" "y")
                     ([ ⟨"t_a10", .loadParam "a", none⟩
                      , ⟨"t_b10", .loadParam "b", none⟩
                      , ⟨"t_ab10", .binOp "+" "t_a10" "t_b10" (some "bigint"), none⟩
                      , ⟨"t_c10", .loadParam "c", none⟩
                      , ⟨"x", .binOp "+" "t_ab10" "t_c10" (some "bigint"), none⟩
                      , ⟨"t_a11", .loadParam "a", none⟩
                      , ⟨"t_2b", .loadConst (.int 2), none⟩
                      , ⟨"y", .binOp "*" "t_a11" "t_2b" (some "bigint"), none⟩ ] ++ mergeTail2 "x" "y")
                     ["x", "y"], none⟩ ] ++ mergeTail2 "x" "y")
                ["x", "y"], none⟩
            , ⟨"t_sum", .binOp "+" "x" "y" (some "bigint"), none⟩
            , ⟨"t_tgt", .loadProp "target", none⟩
            , ⟨"t_eq", .binOp "===" "t_sum" "t_tgt" (some "bigint"), none⟩
            , ⟨"t_ok", .assert "t_eq", none⟩ ]
          isPublic := true } ] }

/-- 2. Safe `if`-without-`else` (both 2-result merge + single-temp `restoreInheritedLayout`). -/
def ifNoElseMultiProg : ANFProgram :=
  { contractName := "IfNoElseMulti"
    properties :=
      [ { name := "target", type := .bigint, readonly := true, initialValue := some (.int 23) } ]
    methods :=
      [ { name := "check"
          params :=
            [ { name := "a", type := .bigint }
            , { name := "b", type := .bigint }
            , { name := "flag1", type := .bool }
            , { name := "flag2", type := .bool } ]
          body :=
            [ ⟨"acc", .loadParam "a", none⟩
            , ⟨"bonus", .loadConst (.int 1), none⟩
            , ⟨"f1", .loadParam "flag1", none⟩
            , ⟨"if1", .ifVal "f1"
                ([ ⟨"t_b", .loadParam "b", none⟩
                 , ⟨"acc", .binOp "+" "acc" "t_b" (some "bigint"), none⟩
                 , ⟨"t_5", .loadConst (.int 5), none⟩
                 , ⟨"bonus", .binOp "+" "bonus" "t_5" (some "bigint"), none⟩ ] ++ mergeTail2 "acc" "bonus")
                (mergeTail2 "acc" "bonus")
                ["acc", "bonus"], none⟩
            , ⟨"f2", .loadParam "flag2", none⟩
            , ⟨"if2", .ifVal "f2"
                [ ⟨"t_10", .loadConst (.int 10), none⟩
                , ⟨"bonus", .binOp "+" "bonus" "t_10" (some "bigint"), none⟩ ]
                []
                [], none⟩
            , ⟨"t_sum", .binOp "+" "acc" "bonus" (some "bigint"), none⟩
            , ⟨"t_tgt", .loadProp "target", none⟩
            , ⟨"t_eq", .binOp "===" "t_sum" "t_tgt" (some "bigint"), none⟩
            , ⟨"t_ok", .assert "t_eq", none⟩ ]
          isPublic := true } ] }

/-- 3. Sequential `if` blocks with branch-reordered writes (`r1`/`r2`). -/
def seqIfReorderProg : ANFProgram :=
  { contractName := "SeqIfReorder"
    properties :=
      [ { name := "target", type := .bigint, readonly := true, initialValue := some (.int 24) } ]
    methods :=
      [ { name := "check"
          params :=
            [ { name := "a", type := .bigint }
            , { name := "b", type := .bigint }
            , { name := "c", type := .bigint }
            , { name := "f1", type := .bool }
            , { name := "f2", type := .bool } ]
          body :=
            [ ⟨"r1", .loadParam "a", none⟩
            , ⟨"r2", .loadParam "b", none⟩
            , ⟨"tf1", .loadParam "f1", none⟩
            , ⟨"if1", .ifVal "tf1"
                ([ ⟨"tc1", .loadParam "c", none⟩
                 , ⟨"ta1", .loadParam "a", none⟩
                 , ⟨"r1", .binOp "+" "tc1" "ta1" (some "bigint"), none⟩
                 , ⟨"tb1", .loadParam "b", none⟩
                 , ⟨"t1", .loadConst (.int 1), none⟩
                 , ⟨"r2", .binOp "-" "tb1" "t1" (some "bigint"), none⟩ ] ++ mergeTail2 "r1" "r2")
                ([ ⟨"tc2", .loadParam "c", none⟩
                 , ⟨"tb2", .loadParam "b", none⟩
                 , ⟨"r2", .binOp "+" "tc2" "tb2" (some "bigint"), none⟩
                 , ⟨"ta2", .loadParam "a", none⟩
                 , ⟨"t2", .loadConst (.int 2), none⟩
                 , ⟨"r1", .binOp "+" "ta2" "t2" (some "bigint"), none⟩ ] ++ mergeTail2 "r1" "r2")
                ["r1", "r2"], none⟩
            , ⟨"tf2", .loadParam "f2", none⟩
            , ⟨"if2", .ifVal "tf2"
                ([ ⟨"r1", .binOp "+" "r1" "r2" (some "bigint"), none⟩
                 , ⟨"tc3", .loadParam "c", none⟩
                 , ⟨"r2", .binOp "+" "r2" "tc3" (some "bigint"), none⟩ ] ++ mergeTail2 "r1" "r2")
                ([ ⟨"t2b", .loadConst (.int 2), none⟩
                 , ⟨"r1", .binOp "*" "r1" "t2b" (some "bigint"), none⟩ ] ++ mergeTail2 "r1" "r2")
                ["r1", "r2"], none⟩
            , ⟨"t_s1", .binOp "+" "r1" "r2" (some "bigint"), none⟩
            , ⟨"ta3", .loadParam "a", none⟩
            , ⟨"t_s2", .binOp "+" "t_s1" "ta3" (some "bigint"), none⟩
            , ⟨"t_tgt", .loadProp "target", none⟩
            , ⟨"t_eq", .binOp "===" "t_s2" "t_tgt" (some "bigint"), none⟩
            , ⟨"t_ok", .assert "t_eq", none⟩ ]
          isPublic := true } ] }

/-- 4. `if` / `else` with internal & nested `assert`s. -/
def ifElseAssertsProg : ANFProgram :=
  { contractName := "IfElseAsserts"
    properties :=
      [ { name := "minVal", type := .bigint, readonly := true, initialValue := some (.int 5) }
      , { name := "maxVal", type := .bigint, readonly := true, initialValue := some (.int 20) } ]
    methods :=
      [ { name := "verify"
          params :=
            [ { name := "x", type := .bigint }
            , { name := "y", type := .bigint }
            , { name := "fastPath", type := .bool } ]
          body :=
            [ ⟨"fp", .loadParam "fastPath", none⟩
            , ⟨"if_fp", .ifVal "fp"
                [ ⟨"x1", .loadParam "x", none⟩
                , ⟨"mn1", .loadProp "minVal", none⟩
                , ⟨"c1", .binOp ">=" "x1" "mn1" (some "bigint"), none⟩
                , ⟨"a1", .assert "c1", none⟩
                , ⟨"x2", .loadParam "x", none⟩
                , ⟨"mx1", .loadProp "maxVal", none⟩
                , ⟨"c2", .binOp "<=" "x2" "mx1" (some "bigint"), none⟩
                , ⟨"a2", .assert "c2", none⟩ ]
                [ ⟨"y1", .loadParam "y", none⟩
                , ⟨"z0", .loadConst (.int 0), none⟩
                , ⟨"c3", .binOp ">" "y1" "z0" (some "bigint"), none⟩
                , ⟨"a3", .assert "c3", none⟩
                , ⟨"x3", .loadParam "x", none⟩
                , ⟨"y2", .loadParam "y", none⟩
                , ⟨"cxy", .binOp ">" "x3" "y2" (some "bigint"), none⟩
                , ⟨"if_xy", .ifVal "cxy"
                    [ ⟨"x4", .loadParam "x", none⟩
                    , ⟨"y3", .loadParam "y", none⟩
                    , ⟨"d1", .binOp "-" "x4" "y3" (some "bigint"), none⟩
                    , ⟨"mn2", .loadProp "minVal", none⟩
                    , ⟨"c4", .binOp ">=" "d1" "mn2" (some "bigint"), none⟩
                    , ⟨"a4", .assert "c4", none⟩ ]
                    [ ⟨"y4", .loadParam "y", none⟩
                    , ⟨"x5", .loadParam "x", none⟩
                    , ⟨"d2", .binOp "-" "y4" "x5" (some "bigint"), none⟩
                    , ⟨"mx2", .loadProp "maxVal", none⟩
                    , ⟨"c5", .binOp "<=" "d2" "mx2" (some "bigint"), none⟩
                    , ⟨"a5", .assert "c5", none⟩ ]
                    [], none⟩ ]
                [], none⟩
            , ⟨"xf", .loadParam "x", none⟩
            , ⟨"yf", .loadParam "y", none⟩
            , ⟨"s", .binOp "+" "xf" "yf" (some "bigint"), none⟩
            , ⟨"z1", .loadConst (.int 0), none⟩
            , ⟨"cf", .binOp ">" "s" "z1" (some "bigint"), none⟩
            , ⟨"af", .assert "cf", none⟩ ]
          isPublic := true } ] }

/-- 5. Bounded `loop` containing 2-level nested `if` / `else` updating `(sum, cnt)`. -/
def loopNestedIfProg : ANFProgram :=
  { contractName := "LoopWithNestedIf"
    properties :=
      [ { name := "expected", type := .bigint, readonly := true, initialValue := some (.int 15) } ]
    methods :=
      [ { name := "run"
          params := [{ name := "x", type := .bigint }, { name := "threshold", type := .bigint }]
          body :=
            [ ⟨"sum", .loadConst (.int 0), none⟩
            , ⟨"cnt", .loadConst (.int 0), none⟩
            , ⟨"lp", .loop 4
                [ ⟨"ti", .loadParam "i", none⟩
                , ⟨"tth", .loadParam "threshold", none⟩
                , ⟨"c1", .binOp "<" "ti" "tth" (some "bigint"), none⟩
                , ⟨"if1", .ifVal "c1"
                    ([ ⟨"tx1", .loadParam "x", none⟩
                     , ⟨"ti2", .loadParam "i", none⟩
                     , ⟨"c2", .binOp ">" "tx1" "ti2" (some "bigint"), none⟩
                     , ⟨"if2", .ifVal "c2"
                         ([ ⟨"tx2", .loadParam "x", none⟩
                          , ⟨"s1", .binOp "+" "sum" "tx2" (some "bigint"), none⟩
                          , ⟨"ti3", .loadParam "i", none⟩
                          , ⟨"sum", .binOp "+" "s1" "ti3" (some "bigint"), none⟩
                          , ⟨"k1", .loadConst (.int 1), none⟩
                          , ⟨"cnt", .binOp "+" "cnt" "k1" (some "bigint"), none⟩ ] ++ mergeTail2 "sum" "cnt")
                         ([ ⟨"ti4", .loadParam "i", none⟩
                          , ⟨"sum", .binOp "+" "sum" "ti4" (some "bigint"), none⟩ ] ++ mergeTail2 "sum" "cnt")
                         ["sum", "cnt"], none⟩ ] ++ mergeTail2 "sum" "cnt")
                    ([ ⟨"k2", .loadConst (.int 1), none⟩
                     , ⟨"sum", .binOp "+" "sum" "k2" (some "bigint"), none⟩ ] ++ mergeTail2 "sum" "cnt")
                    ["sum", "cnt"], none⟩ ]
                "i" 0 1, none⟩
            , ⟨"tot", .binOp "+" "sum" "cnt" (some "bigint"), none⟩
            , ⟨"exp", .loadProp "expected", none⟩
            , ⟨"eq", .binOp "===" "tot" "exp" (some "bigint"), none⟩
            , ⟨"ok", .assert "eq", none⟩ ]
          isPublic := true } ] }

/-- 6. `if` / `else` with bounded loops in both arms (`start = 0` vs `start = 1`). -/
def ifLoopsBothArmsProg : ANFProgram :=
  { contractName := "IfWithLoops"
    properties :=
      [ { name := "expected", type := .bigint, readonly := true, initialValue := some (.int 15) } ]
    methods :=
      [ { name := "run"
          params := [{ name := "x", type := .bigint }, { name := "useDouble", type := .bool }]
          body :=
            [ ⟨"acc", .loadParam "x", none⟩
            , ⟨"ud", .loadParam "useDouble", none⟩
            , ⟨"if_ud", .ifVal "ud"
                [ ⟨"lp1", .loop 3
                    [ ⟨"k2", .loadConst (.int 2), none⟩
                    , ⟨"t1", .binOp "*" "acc" "k2" (some "bigint"), none⟩
                    , ⟨"ti", .loadParam "i", none⟩
                    , ⟨"acc", .binOp "+" "t1" "ti" (some "bigint"), none⟩ ]
                    "i" 0 1, none⟩
                , ⟨"t_then", .loadConst (.refAlias "acc"), none⟩ ]
                [ ⟨"lp2", .loop 4
                    [ ⟨"tj", .loadParam "j", none⟩
                    , ⟨"acc", .binOp "+" "acc" "tj" (some "bigint"), none⟩ ]
                    "j" 1 1, none⟩
                , ⟨"t_else", .loadConst (.refAlias "acc"), none⟩ ]
                [], none⟩
            , ⟨"exp", .loadProp "expected", none⟩
            , ⟨"eq", .binOp "===" "if_ud" "exp" (some "bigint"), none⟩
            , ⟨"ok", .assert "eq", none⟩ ]
          isPublic := true } ] }

/-- 7. Nested bounded loops (`3 × 2 = 6` iterations). -/
def nestedLoopsProg : ANFProgram :=
  { contractName := "NestedLoops"
    properties :=
      [ { name := "expected", type := .bigint, readonly := true, initialValue := some (.int 19) } ]
    methods :=
      [ { name := "run"
          params := [{ name := "base", type := .bigint }]
          body :=
            [ ⟨"acc", .loadParam "base", none⟩
            , ⟨"lp_out", .loop 3
                [ ⟨"lp_in", .loop 2
                    [ ⟨"ti", .loadParam "i", none⟩
                    , ⟨"t1", .binOp "+" "acc" "ti" (some "bigint"), none⟩
                    , ⟨"tj", .loadParam "j", none⟩
                    , ⟨"acc", .binOp "+" "t1" "tj" (some "bigint"), none⟩ ]
                    "j" 0 1, none⟩ ]
                "i" 0 1, none⟩
            , ⟨"exp", .loadProp "expected", none⟩
            , ⟨"eq", .binOp "===" "acc" "exp" (some "bigint"), none⟩
            , ⟨"ok", .assert "eq", none⟩ ]
          isPublic := true } ] }

/-- 8. Single private helper called 3 times in a data-flow chain (`r1 → r2 → r3`). -/
def helperMultiCallProg : ANFProgram :=
  { contractName := "HelperMultiCall"
    properties :=
      [ { name := "expected", type := .bigint, readonly := true, initialValue := some (.int 41) } ]
    methods :=
      [ { name := "mix"
          params := [{ name := "a", type := .bigint }, { name := "b", type := .bigint }]
          body :=
            [ ⟨"ha", .loadParam "a", none⟩
            , ⟨"hb", .loadParam "b", none⟩
            , ⟨"hs", .binOp "+" "ha" "hb" (some "bigint"), none⟩
            , ⟨"h2", .loadConst (.int 2), none⟩
            , ⟨"hm", .binOp "*" "hs" "h2" (some "bigint"), none⟩
            , ⟨"h1", .loadConst (.int 1), none⟩
            , ⟨"hr", .binOp "+" "hm" "h1" (some "bigint"), none⟩ ]
          isPublic := false }
      , { name := "run"
          params := [{ name := "x", type := .bigint }, { name := "y", type := .bigint }]
          body :=
            [ ⟨"th1", .loadConst .thisRef, none⟩
            , ⟨"x1", .loadParam "x", none⟩
            , ⟨"y1", .loadParam "y", none⟩
            , ⟨"r1", .methodCall "th1" "mix" ["x1", "y1"], none⟩
            , ⟨"th2", .loadConst .thisRef, none⟩
            , ⟨"x2", .loadParam "x", none⟩
            , ⟨"r2", .methodCall "th2" "mix" ["r1", "x2"], none⟩
            , ⟨"th3", .loadConst .thisRef, none⟩
            , ⟨"y2", .loadParam "y", none⟩
            , ⟨"r3", .methodCall "th3" "mix" ["r2", "y2"], none⟩
            , ⟨"exp", .loadProp "expected", none⟩
            , ⟨"eq", .binOp "===" "r3" "exp" (some "bigint"), none⟩
            , ⟨"ok", .assert "eq", none⟩ ]
          isPublic := true } ] }

/-- 9. Void / assert-ending stateless private helper called twice. -/
def helperVoidAssertProg : ANFProgram :=
  { contractName := "HelperVoidAssert"
    properties :=
      [ { name := "limit", type := .bigint, readonly := true, initialValue := some (.int 10) } ]
    methods :=
      [ { name := "checkRange"
          params := [{ name := "v", type := .bigint }]
          body :=
            [ ⟨"hv1", .loadParam "v", none⟩
            , ⟨"h0", .loadConst (.int 0), none⟩
            , ⟨"hc1", .binOp ">" "hv1" "h0" (some "bigint"), none⟩
            , ⟨"ha1", .assert "hc1", none⟩
            , ⟨"hv2", .loadParam "v", none⟩
            , ⟨"hlim", .loadProp "limit", none⟩
            , ⟨"hc2", .binOp "<=" "hv2" "hlim" (some "bigint"), none⟩
            , ⟨"ha2", .assert "hc2", none⟩ ]
          isPublic := false }
      , { name := "verify"
          params := [{ name := "a", type := .bigint }, { name := "b", type := .bigint }]
          body :=
            [ ⟨"th1", .loadConst .thisRef, none⟩
            , ⟨"a1", .loadParam "a", none⟩
            , ⟨"c1", .methodCall "th1" "checkRange" ["a1"], none⟩
            , ⟨"th2", .loadConst .thisRef, none⟩
            , ⟨"b1", .loadParam "b", none⟩
            , ⟨"c2", .methodCall "th2" "checkRange" ["b1"], none⟩
            , ⟨"a2", .loadParam "a", none⟩
            , ⟨"b2", .loadParam "b", none⟩
            , ⟨"s", .binOp "+" "a2" "b2" (some "bigint"), none⟩
            , ⟨"lim", .loadProp "limit", none⟩
            , ⟨"gt", .binOp ">" "s" "lim" (some "bigint"), none⟩
            , ⟨"ok", .assert "gt", none⟩ ]
          isPublic := true } ] }

/-- 10. **3-level chained private helpers (`verify → top → mid → leaf`, depth 3)**.
`top(a, b) = mid(a, b) + leaf(b) = (3a + 1 + b) + (3b + 1) = 3a + 4b + 2`. -/
def helperChain3Prog : ANFProgram :=
  { contractName := "HelperChain3Level"
    properties :=
      [ { name := "expected", type := .bigint, readonly := true, initialValue := some (.int 20) } ]
    methods :=
      [ { name := "leaf"
          params := [{ name := "x", type := .bigint }]
          body :=
            [ ⟨"lx", .loadParam "x", none⟩
            , ⟨"l3", .loadConst (.int 3), none⟩
            , ⟨"lm", .binOp "*" "lx" "l3" (some "bigint"), none⟩
            , ⟨"l1", .loadConst (.int 1), none⟩
            , ⟨"lr", .binOp "+" "lm" "l1" (some "bigint"), none⟩ ]
          isPublic := false }
      , { name := "mid"
          params := [{ name := "x", type := .bigint }, { name := "y", type := .bigint }]
          body :=
            [ ⟨"mth", .loadConst .thisRef, none⟩
            , ⟨"mx", .loadParam "x", none⟩
            , ⟨"mlx", .methodCall "mth" "leaf" ["mx"], none⟩
            , ⟨"my", .loadParam "y", none⟩
            , ⟨"mr", .binOp "+" "mlx" "my" (some "bigint"), none⟩ ]
          isPublic := false }
      , { name := "top"
          params := [{ name := "x", type := .bigint }, { name := "y", type := .bigint }]
          body :=
            [ ⟨"tth1", .loadConst .thisRef, none⟩
            , ⟨"tx1", .loadParam "x", none⟩
            , ⟨"ty1", .loadParam "y", none⟩
            , ⟨"tm1", .methodCall "tth1" "mid" ["tx1", "ty1"], none⟩
            , ⟨"tth2", .loadConst .thisRef, none⟩
            , ⟨"ty2", .loadParam "y", none⟩
            , ⟨"tm2", .methodCall "tth2" "leaf" ["ty2"], none⟩
            , ⟨"tr", .binOp "+" "tm1" "tm2" (some "bigint"), none⟩ ]
          isPublic := false }
      , { name := "verify"
          params := [{ name := "a", type := .bigint }, { name := "b", type := .bigint }]
          body :=
            [ ⟨"th", .loadConst .thisRef, none⟩
            , ⟨"pa", .loadParam "a", none⟩
            , ⟨"pb", .loadParam "b", none⟩
            , ⟨"r", .methodCall "th" "top" ["pa", "pb"], none⟩
            , ⟨"exp", .loadProp "expected", none⟩
            , ⟨"eq", .binOp "===" "r" "exp" (some "bigint"), none⟩
            , ⟨"ok", .assert "eq", none⟩ ]
          isPublic := true } ] }

/-- 11. **3-method dispatch sharing void, branching, and 2-level chained helpers**.
`pathA(x, bonus)`: `requirePos(x); assert(scale(x, bonus) > 10)`
`pathB(x, y)`: `requirePos(x); requirePos(y); assert(scaledSum(x, y) > 20)` (calls `scaledSum → leaf`)
`pathC(x)`: loop calling `scale(x + i, i > 0)`, `assert(acc > 10)`. -/
def dispatchSharedHelpersProg : ANFProgram :=
  { contractName := "MultiMethodSharedHelpers"
    properties :=
      [ { name := "k", type := .bigint, readonly := true, initialValue := some (.int 3) } ]
    methods :=
      [ { name := "requirePos"
          params := [{ name := "v", type := .bigint }]
          body :=
            [ ⟨"rv", .loadParam "v", none⟩
            , ⟨"r0", .loadConst (.int 0), none⟩
            , ⟨"rc", .binOp ">" "rv" "r0" (some "bigint"), none⟩
            , ⟨"ra", .assert "rc", none⟩ ]
          isPublic := false }
      , { name := "leaf"
          params := [{ name := "v", type := .bigint }]
          body :=
            [ ⟨"lv", .loadParam "v", none⟩
            , ⟨"lk", .loadProp "k", none⟩
            , ⟨"lm", .binOp "*" "lv" "lk" (some "bigint"), none⟩
            , ⟨"l1", .loadConst (.int 1), none⟩
            , ⟨"lr", .binOp "+" "lm" "l1" (some "bigint"), none⟩ ]
          isPublic := false }
      , { name := "scaledSum"
          params := [{ name := "x", type := .bigint }, { name := "y", type := .bigint }]
          body :=
            [ ⟨"sth1", .loadConst .thisRef, none⟩
            , ⟨"sx", .loadParam "x", none⟩
            , ⟨"ss1", .methodCall "sth1" "leaf" ["sx"], none⟩
            , ⟨"sth2", .loadConst .thisRef, none⟩
            , ⟨"sy", .loadParam "y", none⟩
            , ⟨"ss2", .methodCall "sth2" "leaf" ["sy"], none⟩
            , ⟨"sr", .binOp "+" "ss1" "ss2" (some "bigint"), none⟩ ]
          isPublic := false }
      , { name := "scale"
          params := [{ name := "v", type := .bigint }, { name := "bonus", type := .bool }]
          body :=
            [ ⟨"sb", .loadParam "bonus", none⟩
            , ⟨"sif", .ifVal "sb"
                [ ⟨"sv1", .loadParam "v", none⟩
                , ⟨"sk1", .loadProp "k", none⟩
                , ⟨"sm1", .binOp "*" "sv1" "sk1" (some "bigint"), none⟩
                , ⟨"s1", .loadConst (.int 1), none⟩
                , ⟨"sr1", .binOp "+" "sm1" "s1" (some "bigint"), none⟩ ]
                [ ⟨"sv2", .loadParam "v", none⟩
                , ⟨"sk2", .loadProp "k", none⟩
                , ⟨"sr2", .binOp "*" "sv2" "sk2" (some "bigint"), none⟩ ]
                [], none⟩ ]
          isPublic := false }
      , { name := "pathA"
          params := [{ name := "x", type := .bigint }, { name := "bonus", type := .bool }]
          body :=
            [ ⟨"ath1", .loadConst .thisRef, none⟩
            , ⟨"ax1", .loadParam "x", none⟩
            , ⟨"ap1", .methodCall "ath1" "requirePos" ["ax1"], none⟩
            , ⟨"ath2", .loadConst .thisRef, none⟩
            , ⟨"ax2", .loadParam "x", none⟩
            , ⟨"ab", .loadParam "bonus", none⟩
            , ⟨"as", .methodCall "ath2" "scale" ["ax2", "ab"], none⟩
            , ⟨"a10", .loadConst (.int 10), none⟩
            , ⟨"ac", .binOp ">" "as" "a10" (some "bigint"), none⟩
            , ⟨"aok", .assert "ac", none⟩ ]
          isPublic := true }
      , { name := "pathB"
          params := [{ name := "x", type := .bigint }, { name := "y", type := .bigint }]
          body :=
            [ ⟨"bth1", .loadConst .thisRef, none⟩
            , ⟨"bx1", .loadParam "x", none⟩
            , ⟨"bp1", .methodCall "bth1" "requirePos" ["bx1"], none⟩
            , ⟨"bth2", .loadConst .thisRef, none⟩
            , ⟨"by1", .loadParam "y", none⟩
            , ⟨"bp2", .methodCall "bth2" "requirePos" ["by1"], none⟩
            , ⟨"bth3", .loadConst .thisRef, none⟩
            , ⟨"bx2", .loadParam "x", none⟩
            , ⟨"by2", .loadParam "y", none⟩
            , ⟨"btot", .methodCall "bth3" "scaledSum" ["bx2", "by2"], none⟩
            , ⟨"b20", .loadConst (.int 20), none⟩
            , ⟨"bc", .binOp ">" "btot" "b20" (some "bigint"), none⟩
            , ⟨"bok", .assert "bc", none⟩ ]
          isPublic := true }
      , { name := "pathC"
          params := [{ name := "x", type := .bigint }]
          body :=
            [ ⟨"acc", .loadConst (.int 0), none⟩
            , ⟨"clp", .loop 3
                [ ⟨"cth", .loadConst .thisRef, none⟩
                , ⟨"cx", .loadParam "x", none⟩
                , ⟨"ci1", .loadParam "i", none⟩
                , ⟨"cxi", .binOp "+" "cx" "ci1" (some "bigint"), none⟩
                , ⟨"ci2", .loadParam "i", none⟩
                , ⟨"c0", .loadConst (.int 0), none⟩
                , ⟨"cpos", .binOp ">" "ci2" "c0" (some "bigint"), none⟩
                , ⟨"csc", .methodCall "cth" "scale" ["cxi", "cpos"], none⟩
                , ⟨"acc", .binOp "+" "acc" "csc" (some "bigint"), none⟩ ]
                "i" 0 1, none⟩
            , ⟨"c10", .loadConst (.int 10), none⟩
            , ⟨"cc", .binOp ">" "acc" "c10" (some "bigint"), none⟩
            , ⟨"cok", .assert "cc", none⟩ ]
          isPublic := true } ] }

/-- 12. **Bug B positive regression test (`nested-if-no-else`, fixed in Wave 65)**.
When `flag1 = true, flag2 = true`, ANF evaluates `acc = (a + b) * 2`, `bonus = 1 + 5 + 10 = 16`,
so for `(a=3, b=4)` ANF expects `acc + bonus = 30`.
Prior to Wave 65, `adoptDeclaredResults` used `max sink (d - n)` instead of decrementing
`sink` when a shallower stale slot was dropped below the deepest drop, causing `sinkResultBlock`
to erroneously lift the outer stale `acc = 3` above the updated `acc = 14` (yielding `19`).
With Wave 65's `if crossed < sink then sink - 1 else crossed` fix across all 7 compiler tiers
and `Lower.lean`, `bugBNestedIfNoElseProg` compiles cleanly and is certified by zero-axiom `CompSim`! -/
def bugBNestedIfNoElseProg (targetVal : Int := 30) : ANFProgram :=
  { contractName := "BugBNestedIfNoElse"
    properties :=
      [ { name := "target", type := .bigint, readonly := true, initialValue := some (.int targetVal) } ]
    methods :=
      [ { name := "check"
          params :=
            [ { name := "a", type := .bigint }
            , { name := "b", type := .bigint }
            , { name := "flag1", type := .bool }
            , { name := "flag2", type := .bool } ]
          body :=
            [ ⟨"acc", .loadParam "a", none⟩
            , ⟨"bonus", .loadConst (.int 1), none⟩
            , ⟨"f1", .loadParam "flag1", none⟩
            , ⟨"if1", .ifVal "f1"
                ([ ⟨"tb", .loadParam "b", none⟩
                 , ⟨"acc", .binOp "+" "acc" "tb" (some "bigint"), none⟩
                 , ⟨"f2a", .loadParam "flag2", none⟩
                 , ⟨"if2", .ifVal "f2a"
                     ([ ⟨"k2", .loadConst (.int 2), none⟩
                      , ⟨"acc", .binOp "*" "acc" "k2" (some "bigint"), none⟩
                      , ⟨"k5", .loadConst (.int 5), none⟩
                      , ⟨"bonus", .binOp "+" "bonus" "k5" (some "bigint"), none⟩ ] ++ mergeTail2 "acc" "bonus")
                     (mergeTail2 "acc" "bonus")
                     ["acc", "bonus"], none⟩ ] ++ mergeTail2 "acc" "bonus")
                (mergeTail2 "acc" "bonus")
                ["acc", "bonus"], none⟩
            , ⟨"f2b", .loadParam "flag2", none⟩
            , ⟨"if3", .ifVal "f2b"
                [ ⟨"k10", .loadConst (.int 10), none⟩
                , ⟨"bonus", .binOp "+" "bonus" "k10" (some "bigint"), none⟩ ]
                []
                [], none⟩
            , ⟨"sum", .binOp "+" "acc" "bonus" (some "bigint"), none⟩
            , ⟨"tgt", .loadProp "target", none⟩
            , ⟨"eq", .binOp "===" "sum" "tgt" (some "bigint"), none⟩
            , ⟨"ok", .assert "eq", none⟩ ]
          isPublic := true } ] }

/-- 13. **Bug A positive regression test (non-adjacent stale slots in `adoptDeclaredResults`)**.
`x`, `mid`, `y` are live on the stack (with `mid` between `x` and `y`). Inside a nested `if`,
`y` is updated first and `x` second, so `results = ["y", "x"]` and the reverse drop loop drops
deep `x` first (`crossed = 2`) and shallow `y` second (`crossed = 0 < 2`). Wave 65's fix
decrements `sinkBelow` from `2` to `1` so only `mid` (not the slot below `x`) is lifted. -/
def bugANonAdjacentSinkProg (targetVal : Int := 650) : ANFProgram :=
  { contractName := "BugANonAdjacentSink"
    properties :=
      [ { name := "target", type := .bigint, readonly := true, initialValue := some (.int targetVal) } ]
    methods :=
      [ { name := "check"
          params :=
            [ { name := "a", type := .bigint }
            , { name := "b", type := .bigint }
            , { name := "c", type := .bigint }
            , { name := "flag1", type := .bool }
            , { name := "flag2", type := .bool } ]
          body :=
            [ ⟨"x", .loadParam "a", none⟩
            , ⟨"mid", .loadParam "b", none⟩
            , ⟨"y", .loadParam "c", none⟩
            , ⟨"f1", .loadParam "flag1", none⟩
            , ⟨"if1", .ifVal "f1"
                ([ ⟨"f2", .loadParam "flag2", none⟩
                 , ⟨"if2", .ifVal "f2"
                     ([ ⟨"k5", .loadConst (.int 5), none⟩
                      , ⟨"y", .binOp "+" "y" "k5" (some "bigint"), none⟩
                      , ⟨"k2", .loadConst (.int 2), none⟩
                      , ⟨"x", .binOp "*" "x" "k2" (some "bigint"), none⟩ ] ++ mergeTail2 "y" "x")
                     (mergeTail2 "y" "x")
                     ["y", "x"], none⟩ ] ++ mergeTail2 "y" "x")
                (mergeTail2 "y" "x")
                ["y", "x"], none⟩
            , ⟨"k100", .loadConst (.int 100), none⟩
            , ⟨"p1", .binOp "*" "x" "k100" (some "bigint"), none⟩
            , ⟨"k10", .loadConst (.int 10), none⟩
            , ⟨"p2", .binOp "*" "mid" "k10" (some "bigint"), none⟩
            , ⟨"s1", .binOp "+" "p1" "p2" (some "bigint"), none⟩
            , ⟨"s2", .binOp "+" "s1" "y" (some "bigint"), none⟩
            , ⟨"tgt", .loadProp "target", none⟩
            , ⟨"eq", .binOp "===" "s2" "tgt" (some "bigint"), none⟩
            , ⟨"ok", .assert "eq", none⟩ ]
          isPublic := true } ] }

/-! ## Kernel-Checked Certification & Anti-Vacuity Guards (Fold-OFF & Fold-ON) -/

-- 1. Deep 3-level nested if / else if / else
#guard compSimCFVerifiedB nestedIf3Prog == true
#guard checkFoldPruneSafeB nestedIf3Prog == true
#guard compSimCFVerifiedB (foldConstantsAndPrune nestedIf3Prog) == true

-- 2. Safe if-without-else (multi-temp restoreInheritedLayout)
#guard compSimCFVerifiedB ifNoElseMultiProg == true
#guard checkFoldPruneSafeB ifNoElseMultiProg == true
#guard compSimCFVerifiedB (foldConstantsAndPrune ifNoElseMultiProg) == true

-- 3. Sequential ifs with branch-reordered writes
#guard compSimCFVerifiedB seqIfReorderProg == true
#guard checkFoldPruneSafeB seqIfReorderProg == true
#guard compSimCFVerifiedB (foldConstantsAndPrune seqIfReorderProg) == true

-- 4. if / else with internal & nested asserts
#guard compSimCFVerifiedB ifElseAssertsProg == true
#guard checkFoldPruneSafeB ifElseAssertsProg == true
#guard compSimCFVerifiedB (foldConstantsAndPrune ifElseAssertsProg) == true

-- 5. Loop with 2-level nested if
#guard compSimCFVerifiedB loopNestedIfProg == true
#guard checkFoldPruneSafeB loopNestedIfProg == true
#guard compSimCFVerifiedB (foldConstantsAndPrune loopNestedIfProg) == true

-- 6. if with loops in both arms (start=0 and start=1)
#guard compSimCFVerifiedB ifLoopsBothArmsProg == true
#guard checkFoldPruneSafeB ifLoopsBothArmsProg == true
#guard compSimCFVerifiedB (foldConstantsAndPrune ifLoopsBothArmsProg) == true

-- 7. Nested loops
#guard compSimCFVerifiedB nestedLoopsProg == true
#guard checkFoldPruneSafeB nestedLoopsProg == true
#guard compSimCFVerifiedB (foldConstantsAndPrune nestedLoopsProg) == true

-- 8. Single helper called 3 times
#guard compSimCFVerifiedB helperMultiCallProg == true
#guard checkFoldPruneSafeB helperMultiCallProg == true
#guard compSimCFVerifiedB (foldConstantsAndPrune helperMultiCallProg) == true

-- 9. Void / assert-ending stateless private helper
#guard compSimCFVerifiedB helperVoidAssertProg == true
#guard checkFoldPruneSafeB helperVoidAssertProg == true
#guard compSimCFVerifiedB (foldConstantsAndPrune helperVoidAssertProg) == true

-- 10. 3-level chained private helpers (top → mid → leaf)
#guard compSimCFFuelVerifiedB helperChain3Prog == true
#guard checkFoldPruneSafeB helperChain3Prog == true
#guard compSimCFFuelVerifiedB (foldConstantsAndPrune helperChain3Prog) == true

-- 11. 3-method dispatch sharing void, branching, and 2-level chained helpers
#guard compSimDispatchFuelVerifiedB dispatchSharedHelpersProg == true
#guard checkFoldPruneSafeB dispatchSharedHelpersProg == true
#guard compSimDispatchFuelVerifiedB (foldConstantsAndPrune dispatchSharedHelpersProg) == true

-- 12. POSITIVE REGRESSION GUARD (Bug B, fixed in Wave 65): CompSim MUST CERTIFY nested-if-no-else!
#guard compSimCFVerifiedB (bugBNestedIfNoElseProg 30) == true
#guard checkFoldPruneSafeB (bugBNestedIfNoElseProg 30) == true
#guard compSimCFVerifiedB (foldConstantsAndPrune (bugBNestedIfNoElseProg 30)) == true

-- 13. POSITIVE REGRESSION GUARD (Bug A, fixed in Wave 65): non-adjacent stale slots in adoptDeclaredResults!
#guard compSimCFVerifiedB (bugANonAdjacentSinkProg 650) == true
#guard checkFoldPruneSafeB (bugANonAdjacentSinkProg 650) == true
#guard compSimCFVerifiedB (foldConstantsAndPrune (bugANonAdjacentSinkProg 650)) == true

end RunarVerification.Stack.CompSim.ControlFlowSuite
