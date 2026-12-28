/-
  RunarVerification/Stack/CompSim/Wave81Remediation.lean

  Wave 81 regression tests for PR #312 stack-lowerer security remediations
  mirrored in Lean 4 + proved in `CompSim`:

  1. **F-0166**: Unsigned single-byte `ByteString[i]` (`__array_access` lowers
     to `OP_SPLIT OP_NIP <1> OP_SPLIT OP_DROP <00> OP_CAT OP_BIN2NUM`).
     Pins exact compiled hex `007f77517f7501007e8101649f`, verifies zero-axiom
     `compSimCFVerifiedB = true`, and checks concrete Bitcoin Script VM
     execution (`runParsedBytes`) on high-bit bytes `0xff` (255, not -127),
     `0x80` (128, not -0), `0xc8` (200), `0x7f` (127), and `0x05` (5).
  2. **F-0052**: Zero-mutable `StatefulSmartContract` continuation output
     builders (`computeStateOutput` / `computeStateOutputHash`) omit the `0x6a`
     (`OP_RETURN`) separator when `hasStateSection props = false`, while
     preserving `0x6a` when `hasStateSection props = true`.
  3. **F-0173**: `method_call` naming no private method (both unknown/builtin
     names like `"sha256"` / `"getStateScript"` AND `isPublic = true` methods)
     is rejected by `Pipeline.compileSafe` (`OP_RUNAR_UNKNOWN_METHOD_CALL`) and
     refused by `CompSim` gates; a private helper named `"getStateScript"`
     (`isPublic = false`) is inlined and certified normally.
  4. **F-0048**: Terminal var-length stateful methods calling `getStateScript()`
     force `_codePart` (`Lower.methodNeedsCodePart = true`), and certify under
     `compSimStatefulLowSVerifiedB = true`.
-/

import RunarVerification.Stack.CompSim.EndToEnd

namespace RunarVerification.Stack.CompSim.Wave81Remediation

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.CompSim
open RunarVerification.Pipeline

/-! ## 1. F-0166: Unsigned `ByteString[i]` (`__array_access`) -/

def f0166GuardProg : ANFProgram :=
  { contractName := "ByteIdx"
    properties := [{ name := "k", type := .bigint, readonly := true, initialValue := some (.int 1) }]
    methods :=
      [ { name := "constructor", params := [{ name := "k", type := .bigint }], body := [], isPublic := false }
      , { name := "check"
          params := [{ name := "data", type := .byteString }]
          isPublic := true
          body :=
            [ ⟨"t0", .loadParam "data", none⟩
            , ⟨"t1", .loadConst (.int 0), none⟩
            , ⟨"t2", .call "__array_access" ["t0", "t1"], none⟩
            , ⟨"t3", .loadConst (.int 100), none⟩
            , ⟨"t4", .binOp "<" "t2" "t3" none, none⟩
            , ⟨"t5", .assert "t4", none⟩
            ] }
      ] }

def f0166EqProg : ANFProgram :=
  { contractName := "ByteIdxEq"
    properties := [{ name := "k", type := .bigint, readonly := true, initialValue := some (.int 1) }]
    methods :=
      [ { name := "constructor", params := [{ name := "k", type := .bigint }], body := [], isPublic := false }
      , { name := "check"
          params := [{ name := "data", type := .byteString }, { name := "want", type := .bigint }]
          isPublic := true
          body :=
            [ ⟨"t0", .loadParam "data", none⟩
            , ⟨"t1", .loadConst (.int 1), none⟩
            , ⟨"t2", .call "__array_access" ["t0", "t1"], none⟩
            , ⟨"t3", .loadParam "want", none⟩
            , ⟨"t4", .binOp "===" "t2" "t3" none, none⟩
            , ⟨"t5", .assert "t4", none⟩
            ] }
      ] }

-- Exact pinned hex from TS/Go/Rust/Python F-0166 tests:
-- `00 7f 77 51 7f 75 01 00 7e 81 01 64 9f`
-- (`OP_0 OP_SPLIT OP_NIP OP_1 OP_SPLIT OP_DROP <00> OP_CAT OP_BIN2NUM <100> OP_LESSTHAN`).
#guard (Pipeline.compileHexSafe f0166GuardProg).toOption == some "007f77517f7501007e8101649f"
#guard compSimCFVerifiedB f0166GuardProg == true
#guard compSimCFVerifiedB f0166EqProg == true

def runGuardScript (b0 : UInt8) : Bool :=
  match Pipeline.compileSafe f0166GuardProg with
  | .ok bytes =>
      scriptAccepts (Pipeline.Soundness.runParsedBytes bytes { stack := [.vBytes (ByteArray.mk #[b0, 0x00])] })
  | .error _ => false

def runEqScript (b1 : UInt8) (want : Int) : Bool :=
  match Pipeline.compileSafe f0166EqProg with
  | .ok bytes =>
      scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBigint want, .vBytes (ByteArray.mk #[0xaa, b1, 0xbb])] })
  | .error _ => false

-- High-bit attack bytes: 0xff = 255 (not -127), 0x80 = 128 (not -0), 0xc8 = 200 (not -72).
#guard runGuardScript 0xff == false
#guard runGuardScript 0x80 == false
#guard runGuardScript 0xc8 == false
#guard runGuardScript 0x7f == false
#guard runGuardScript 0x05 == true
#guard runGuardScript 0x63 == true

#guard runEqScript 0xff 255 == true
#guard runEqScript 0xff (-127) == false
#guard runEqScript 0x80 128 == true
#guard runEqScript 0x80 0 == false
#guard runEqScript 0x7f 127 == true

/-! ## 2. F-0052: Zero-mutable `StatefulSmartContract` omits `0x6a` (`OP_RETURN`) -/

def sampleCodePart : ByteArray := ByteArray.mk #[0x51, 0x52, 0x93]

#guard (ANF.Eval.computeStateOutputChecked sampleCodePart ByteArray.empty 1000 false).toOption.map (·.toList) ==
  some [0xe8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x51, 0x52, 0x93]

#guard (ANF.Eval.computeStateOutputChecked sampleCodePart (ByteArray.mk #[0x01]) 1000 true).toOption.map (·.toList) ==
  some [0xe8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x51, 0x52, 0x93, 0x6a, 0x01]

/-! ## 3. F-0173: Non-private `method_call` is rejected -/

def f0173BuiltinMethodCallProg : ANFProgram :=
  { contractName := "BadBuiltinMethodCall"
    properties := []
    methods :=
      [ { name := "constructor", params := [], body := [], isPublic := false }
      , { name := "check"
          params := [{ name := "x", type := .byteString }, { name := "h", type := .sha256 }]
          isPublic := true
          body :=
            [ ⟨"t0", .loadParam "x", none⟩
            , ⟨"t1", .methodCall "@this" "sha256" ["t0"], none⟩
            , ⟨"t2", .loadParam "h", none⟩
            , ⟨"t3", .binOp "===" "t1" "t2" (some "bytes"), none⟩
            , ⟨"t4", .assert "t3", none⟩
            ] }
      ] }

def f0173GetStateScriptMethodCallProg : ANFProgram :=
  { contractName := "BadGssMethodCall"
    properties := []
    methods :=
      [ { name := "constructor", params := [], body := [], isPublic := false }
      , { name := "check"
          params := [{ name := "h", type := .sha256 }]
          isPublic := true
          body :=
            [ ⟨"t0", .methodCall "@this" "getStateScript" [], none⟩
            , ⟨"t1", .call "sha256" ["t0"], none⟩
            , ⟨"t2", .loadParam "h", none⟩
            , ⟨"t3", .binOp "===" "t1" "t2" (some "bytes"), none⟩
            , ⟨"t4", .assert "t3", none⟩
            ] }
      ] }

def f0173PublicMethodCallProg : ANFProgram :=
  { contractName := "BadPublicMethodCall"
    properties := []
    methods :=
      [ { name := "constructor", params := [], body := [], isPublic := false }
      , { name := "helperPub"
          params := [{ name := "a", type := .bigint }]
          isPublic := true
          body :=
            [ ⟨"p0", .loadParam "a", none⟩
            , ⟨"p1", .loadConst (.int 1), none⟩
            , ⟨"p2", .binOp ">" "p0" "p1" none, none⟩
            , ⟨"p3", .assert "p2", none⟩
            ] }
      , { name := "caller"
          params := [{ name := "x", type := .bigint }]
          isPublic := true
          body :=
            [ ⟨"t0", .loadParam "x", none⟩
            , ⟨"t1", .methodCall "@this" "helperPub" ["t0"], none⟩
            , ⟨"t2", .loadConst (.bool true), none⟩
            , ⟨"t3", .assert "t2", none⟩
            ] }
      ] }

def f0173PrivateNamedGssProg : ANFProgram :=
  { contractName := "PrivNamedGss"
    properties := []
    methods :=
      [ { name := "constructor", params := [], body := [], isPublic := false }
      , { name := "getStateScript"
          params := [{ name := "a", type := .bigint }]
          isPublic := false
          body :=
            [ ⟨"p0", .loadParam "a", none⟩
            , ⟨"p1", .loadConst (.int 1), none⟩
            , ⟨"p2", .binOp "+" "p0" "p1" none, none⟩
            ] }
      , { name := "check"
          params := [{ name := "x", type := .bigint }, { name := "want", type := .bigint }]
          isPublic := true
          body :=
            [ ⟨"t0", .loadConst .thisRef, none⟩
            , ⟨"t1", .loadParam "x", none⟩
            , ⟨"t2", .methodCall "t0" "getStateScript" ["t1"], none⟩
            , ⟨"t3", .loadParam "want", none⟩
            , ⟨"t4", .binOp "===" "t2" "t3" none, none⟩
            , ⟨"t5", .assert "t4", none⟩
            ] }
      ] }

#guard (Pipeline.compileSafe f0173BuiltinMethodCallProg).isOk == false
#guard compSimCFVerifiedB f0173BuiltinMethodCallProg == false
#guard (Pipeline.compileSafe f0173GetStateScriptMethodCallProg).isOk == false
#guard (Pipeline.compileSafe f0173PublicMethodCallProg).isOk == false
#guard compSimDispatchVerifiedB f0173PublicMethodCallProg == false
#guard (Pipeline.compileSafe f0173PrivateNamedGssProg).isOk == true
#guard compSimCFVerifiedB f0173PrivateNamedGssProg == true

/-! ## 4. F-0048: Var-len terminal `getStateScript()` forces `_codePart` -/

def f0048TerminalVarLenProg : ANFProgram :=
  { contractName := "GssTerminal"
    properties :=
      [ { name := "tag", type := .byteString, readonly := false }
      , { name := "count", type := .bigint, readonly := false }
      ]
    methods :=
      [ { name := "constructor"
          params := [{ name := "tag", type := .byteString }, { name := "count", type := .bigint }]
          body := []
          isPublic := false }
      , { name := "check"
          params := [{ name := "h", type := .sha256 }, { name := "txPreimage", type := .sigHashPreimage }]
          isPublic := true
          body :=
            [ ⟨"t0", .loadParam "txPreimage", none⟩
            , ⟨"t1", .checkPreimage "t0" none .lowS, none⟩
            , ⟨"t2", .assert "t1", none⟩
            , ⟨"t3", .loadParam "txPreimage", none⟩
            , ⟨"t4", .deserializeState "t3", none⟩
            , ⟨"t5", .getStateScript, none⟩
            , ⟨"t6", .call "sha256" ["t5"], none⟩
            , ⟨"t7", .loadParam "h", none⟩
            , ⟨"t8", .binOp "===" "t6" "t7" (some "bytes"), none⟩
            , ⟨"t9", .assert "t8", none⟩
            ] }
      ] }

#guard Lower.methodNeedsCodePart f0048TerminalVarLenProg.methods f0048TerminalVarLenProg.properties
    (f0048TerminalVarLenProg.methods[1]!) == true
#guard compSimStatefulLowSVerifiedB f0048TerminalVarLenProg == true

end RunarVerification.Stack.CompSim.Wave81Remediation
