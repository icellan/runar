import RunarVerification.Stack.CompSim.BsvConsensusSemantics
import RunarVerification.Stack.CompSim.CompileHexSafeComplete
import RunarVerification.AxiomAuditCmd

/-!
# Wave 58 (Audit Finding R4, Deep P1 #1 & #2): Unified BSV Consensus VM & Direct Capstone Lifting

Closes Audit Finding **R4** and **Deep Review P1 #1 / #2** by:

1. **Unifying BSV consensus rules into a single executable & proof-facing byte interpreter
   (`runBsvConsensusBytes`):**
   - **Post-Genesis `OP_RETURN` (`flags.postGenesis`):** stops cleanly at the first top-level
     `OP_RETURN` (`0x6a`) via `splitTopLevelOpReturn` (isolating arbitrary trailing state/inscription
     bytes appended by `getLockingScript()`).
   - **Strict Numeric `SCRIPT_VERIFY_MINIMALDATA` (`flags.requireMinimalNum`):** rejects any
     non-minimal `.vBytes` numeric operand (such as `02 11 00 92`) on numeric-consuming opcodes,
     while permitting `OP_BIN2NUM` (`0x81`) to normalize arbitrary byte vectors (such as
     `02 11 00 81 92` or shift/bitwise outputs).
   - **Transaction-Bound `OP_CHECKSIG` / `OP_CHECKSIGVERIFY` (`flags.requireNullFail`):** enforces
     `SIGHASH_FORKID` (`0x40`), tracks `OP_CODESEPARATOR` offset, and aborts on any non-empty
     failing signature (BIP-146 `NULLFAIL`).
   - **Transaction-Bound `OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY` (`flags.requireNullFail`):**
     enforces BIP-147 `NULLDUMMY` (canonical empty dummy element), ordered `SIGHASH_FORKID` ECDSA
     signature matching, and BIP-146 `NULLFAIL`.

2. **Kernel-verified regression proofs for Deep P1 #1 and #2:**
   - `op0NotEqual_opSize_opNip_accepts_base`: proves `51 92 82 77` (`OP_1 OP_0NOTEQUAL OP_SIZE OP_NIP`)
     now accepts cleanly in Lean's MAIN evaluator (`Pipeline.Soundness.runParsedBytes`) after the
     Wave 58 `asBytesNum? (.vBool _)` fix!
   - `op0NotEqual_nonMinimal_02_11_00_92_rejected_bsvConsensus`: proves `02 11 00 92` is rejected
     under `runBsvConsensusBytes` with `MINIMALDATA: non-minimal script number`!
   - `opBin2Num_02_11_00_92_accepted_bsvConsensus`: proves `02 11 00 81 92` (`OP_BIN2NUM` before
     `OP_0NOTEQUAL`) accepts cleanly under `runBsvConsensusBytes`!
   - `checkMultiSig_nonEmptyDummy_rejected_bsvConsensus`: proves BIP-147 `NULLDUMMY` rejects
     non-empty dummy elements in `OP_CHECKMULTISIG`!

3. **Direct Capstone Lifting Theorems (wired directly onto `CompileHexSafeComplete`!):**
   - `compileHexSafe_complete_cf_bsvConsensus_acceptAgreesClean`
   - `compileHexSafe_complete_dispatch_bsvConsensus_acceptAgreesClean`
   - `compileHexSafe_complete_stateful_bsvConsensus_acceptAgreesClean_lowS`
   - `compileHexSafe_complete_statefulDispatch_bsvConsensus_acceptAgreesClean_lowS`
   All four lift the `compileHexSafe` capstones directly to `runBsvConsensusBytes` (including
   arbitrary post-Genesis `OP_RETURN <stateTail>` for stateful contracts) under the explicit,
   machine-checkable trace compliance predicate `BsvConsensusTraceAligned`!

Zero compiler axioms, zero `sorry`, zero `native_decide` (`native_decide in TCB: false`).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace BsvConsensusLifting

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.DeployWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.CompileHexSafeWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeActivePins
open RunarVerification.Stack.CompSim.CompileHexSafeComplete
open RunarVerification.Stack.CompSim.BsvConsensusSemantics

/-! ## Part 1: Strict Numeric `MINIMALDATA` & Unified `BsvConsensusEnv` -/

/-- Strict BSV `SCRIPT_VERIFY_MINIMALDATA` numeric view: `.vBigint` and `.vBool` are always
canonically encoded, whereas `.vBytes b` MUST satisfy `isMinimalScriptNum b = true`. -/
def valueIsMinimalNum : Value → Bool
  | .vBigint _ => true
  | .vBool _   => true
  | .vBytes bs => isMinimalScriptNum bs
  | .vOpaque _ => false
  | .vThis     => false

/-- Check whether a stack value is an empty dummy element (BIP-147 `NULLDUMMY`). -/
def isNullDummyVal : Value → Bool
  | .vBytes bs => bs.size == 0
  | .vBigint 0 => true
  | .vBool false => true
  | _ => false

/-- Number of top-of-stack numeric operands consumed by an opcode under BSV `SCRIPT_VERIFY_MINIMALDATA`.
(`OP_BIN2NUM` is explicitly 0 because it accepts arbitrary byte vectors and normalizes them!) -/
def numericOperandCount (op : String) : Nat :=
  match op with
  | "OP_0NOTEQUAL" | "OP_NOT" | "OP_1ADD" | "OP_1SUB" | "OP_NEGATE" | "OP_ABS"
  | "OP_PICK" | "OP_ROLL" | "OP_SPLIT" | "OP_LSHIFT" | "OP_RSHIFT" => 1
  | "OP_ADD" | "OP_SUB" | "OP_MUL" | "OP_DIV" | "OP_MOD"
  | "OP_BOOLAND" | "OP_BOOLOR" | "OP_NUMEQUAL" | "OP_NUMEQUALVERIFY" | "OP_NUMNOTEQUAL"
  | "OP_LESSTHAN" | "OP_GREATERTHAN" | "OP_LESSTHANOREQUAL" | "OP_GREATERTHANOREQUAL"
  | "OP_MIN" | "OP_MAX" | "OP_NUM2BIN" => 2
  | "OP_WITHIN" => 3
  | _ => 0

/-- Check that the top `k` numeric operands of `stk` satisfy `valueIsMinimalNum`. -/
def topNumericOperandsMinimal : Nat → List Value → Bool
  | 0, _ => true
  | _ + 1, [] => true
  | k + 1, v :: rest => valueIsMinimalNum v && topNumericOperandsMinimal k rest

/-- BSV consensus execution environment parameterizing `runBsvConsensusBytes`. -/
structure BsvConsensusEnv where
  flags : BsvExecFlags := {}
  ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool
  computeSighash : Nat → UInt8 → Option ByteArray
  codeSepOffset : Nat := 0

/-- Single-signature verification helper under `SIGHASH_FORKID` (`0x40`) + `computeSighash`. -/
def txBoundVerifyOneSig (env : BsvConsensusEnv) (sig pk : ByteArray) : Bool :=
  if sig.size == 0 then false
  else
    let derSig := sig.extract 0 (sig.size - 1)
    let sighashType := sig.get! (sig.size - 1)
    if (sighashType &&& 0x40) == 0 then false
    else
      match env.computeSighash env.codeSepOffset sighashType with
      | some sh => env.ecdsaVerify derSig pk sh
      | none => false

/-- Ordered Bitcoin `OP_CHECKMULTISIG` signature-to-pubkey matching under `txBoundVerifyOneSig`. -/
def txBoundMatchMultiSig (env : BsvConsensusEnv) : List ByteArray → List ByteArray → Bool
  | [], _ => true
  | _ :: _, [] => false
  | sig :: sigs, pk :: pks =>
      if sigs.length + 1 > pks.length + 1 then false
      else if txBoundVerifyOneSig env sig pk then
        txBoundMatchMultiSig env sigs pks
      else
        txBoundMatchMultiSig env (sig :: sigs) pks

/-- Parse `OP_CHECKMULTISIG` frame returning `(sigs, pubkeys, dummy, restState)` so BIP-147
`NULLDUMMY` can be inspected directly on `dummy`. -/
def parseCheckMultiSigFrameWithDummy (s : StackState) :
    EvalResult (List ByteArray × List ByteArray × Value × StackState) :=
  match s.pop? with
  | none => .error (.unsupported "OP_CHECKMULTISIG: empty stack")
  | some (nVal, s1) =>
      match asNonNegativeNat? nVal with
      | none => .error (.typeError "OP_CHECKMULTISIG expects pubkey count")
      | some n =>
          match popBytesN "OP_CHECKMULTISIG pubkeys" n s1 with
          | .error e => .error e
          | .ok (pubkeysPop, s2) =>
              match s2.pop? with
              | none => .error (.unsupported "OP_CHECKMULTISIG: missing signature count")
              | some (mVal, s3) =>
                  match asNonNegativeNat? mVal with
                  | none => .error (.typeError "OP_CHECKMULTISIG expects signature count")
                  | some m =>
                      if m > n then
                        .error (.typeError "OP_CHECKMULTISIG signature count exceeds pubkey count")
                      else
                        match popBytesN "OP_CHECKMULTISIG signatures" m s3 with
                        | .error e => .error e
                        | .ok (sigsPop, s4) =>
                            match s4.pop? with
                            | none => .error (.unsupported "OP_CHECKMULTISIG: missing dummy")
                            | some (dummy, s5) => .ok (sigsPop.reverse, pubkeysPop.reverse, dummy, s5)

/-- Transaction-bound `OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY` step enforcing BIP-147
`NULLDUMMY`, `SIGHASH_FORKID`, and BIP-146 `NULLFAIL`. -/
def runBsvConsensusMultiSig (env : BsvConsensusEnv) (verifyOnly : Bool) (s : StackState) :
    EvalResult StackState :=
  match parseCheckMultiSigFrameWithDummy s with
  | .error e => .error e
  | .ok (sigs, pubkeys, dummy, s') =>
      if env.flags.requireNullFail && !isNullDummyVal dummy then
        .error .assertFailed
      else
        let ok := txBoundMatchMultiSig env sigs pubkeys
        if ok then
          if verifyOnly then .ok s' else .ok (s'.push (.vBool true))
        else if env.flags.requireNullFail && sigs.any (fun sig => sig.size != 0) then
          .error .assertFailed
        else if verifyOnly then
          .error .assertFailed
        else
          .ok (s'.push (.vBool false))

/-- BSV consensus opcode evaluator enforcing strict numeric `MINIMALDATA`, `SIGHASH_FORKID` +
`NULLFAIL` `OP_CHECKSIG*`, and `NULLDUMMY` + `NULLFAIL` `OP_CHECKMULTISIG*`. -/
def runBsvConsensusOpcode (env : BsvConsensusEnv) (op : String) (s : StackState) :
    EvalResult StackState :=
  if env.flags.requireMinimalNum && !topNumericOperandsMinimal (numericOperandCount op) s.stack then
    .error (.typeError "MINIMALDATA: non-minimal script number")
  else if op == "OP_CHECKSIG" then
    match s.stack with
    | .vBytes pk :: .vBytes sig :: rest =>
        txBoundCheckSig env.ecdsaVerify env.computeSighash env.codeSepOffset env.flags sig pk rest s
    | _ => runOpcode op s
  else if op == "OP_CHECKSIGVERIFY" then
    match s.stack with
    | .vBytes pk :: .vBytes sig :: rest =>
        match txBoundCheckSig env.ecdsaVerify env.computeSighash env.codeSepOffset env.flags sig pk rest s with
        | .error e => .error e
        | .ok s1 =>
            match s1.pop? with
            | some (.vBool true, s2) => .ok s2
            | _ => .error .assertFailed
    | _ => runOpcode op s
  else if op == "OP_CHECKMULTISIG" then
    runBsvConsensusMultiSig env false s
  else if op == "OP_CHECKMULTISIGVERIFY" then
    runBsvConsensusMultiSig env true s
  else
    runOpcode op s

/-- Non-`ifOp` single-step under BSV consensus rules (matching `Stack.Eval.stepNonIf` everywhere
except `.opcode code` which routes through `runBsvConsensusOpcode`). -/
def stepBsvConsensusNonIf (env : BsvConsensusEnv) (op : StackOp) (s : StackState) :
    EvalResult StackState :=
  match op with
  | .opcode code => runBsvConsensusOpcode env code s
  | _ => stepNonIf op s

/-- Execute a `List StackOp` under full BSV consensus rules (`runBsvConsensusOpcode`), advancing
`env.codeSepOffset` on `OP_CODESEPARATOR` and handling `ifOp` / non-`if` ops identically to `runOps`. -/
def runBsvConsensusOps (env : BsvConsensusEnv) : List StackOp → StackState → EvalResult StackState
  | [], s => .ok s
  | .ifOp thn els :: rest, s =>
      match s.pop? with
      | none => .error (.unsupported "OP_IF: empty stack")
      | some (v, s') =>
          match asBool? v with
          | some true =>
              match runBsvConsensusOps env thn s' with
              | .error e => .error e
              | .ok s''  => runBsvConsensusOps env rest s''
          | some false =>
              match els with
              | none => runBsvConsensusOps env rest s'
              | some elsB =>
                  match runBsvConsensusOps env elsB s' with
                  | .error e => .error e
                  | .ok s''  => runBsvConsensusOps env rest s''
          | none => .error (.typeError "OP_IF: non-bool condition")
  | op :: rest, s =>
      match stepBsvConsensusNonIf env op s with
      | .error e => .error e
      | .ok s' =>
          let env' :=
            match op with
            | .opcode "OP_CODESEPARATOR" => { env with codeSepOffset := env.codeSepOffset + 1 }
            | _ => env
          runBsvConsensusOps env' rest s'
termination_by ops _ => sizeOf ops
decreasing_by
  all_goals
    simp_wf
    omega

/-- **Unified BSV Consensus Byte Interpreter:**
Applies post-Genesis `OP_RETURN` splitting (when `env.flags.postGenesis = true`), parses the
resulting executable script prefix with `Script.Parse.parseScript`, and evaluates with
`runBsvConsensusOps` (enforcing numeric `MINIMALDATA`, `SIGHASH_FORKID`, `NULLFAIL`, `NULLDUMMY`). -/
def runBsvConsensusBytes (env : BsvConsensusEnv) (scriptBytes : ByteArray) (s : StackState) :
    EvalResult StackState :=
  let execBytes := if env.flags.postGenesis then (splitTopLevelOpReturn scriptBytes).1 else scriptBytes
  match Parse.parseScript execBytes with
  | .error e => .error (.unsupported s!"parse error: {repr e}")
  | .ok ops => runBsvConsensusOps env ops s

/-! ## Part 2: Kernel Regression Theorems for Deep Review P1 #1 & #2 -/

private def sampleConsensusEnv : BsvConsensusEnv :=
  { flags := { requireNullFail := true, requireMinimalNum := true, postGenesis := true }
    ecdsaVerify := fun _ _ _ => false
    computeSighash := fun _ _ => none
    codeSepOffset := 0 }

/-- **Wave 58 Regression 1 (Deep P1 #1 — Fixed Directly in Main VM!):**
`51 92 82 77` (`OP_1 OP_0NOTEQUAL OP_SIZE OP_NIP`) now accepts cleanly in Lean's MAIN
proof-facing evaluator (`Pipeline.Soundness.runParsedBytes`) as well as `runBsvConsensusBytes`! -/
theorem op0NotEqual_opSize_opNip_accepts_base :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes (ByteArray.mk #[0x51, 0x92, 0x82, 0x77])
        { stack := [], altstack := [] }) = true := by
  decide +kernel

theorem op0NotEqual_opSize_opNip_accepts_bsvConsensus :
    scriptAcceptsClean
      (runBsvConsensusBytes sampleConsensusEnv (ByteArray.mk #[0x51, 0x92, 0x82, 0x77])
        { stack := [], altstack := [] }) = true := by
  decide +kernel

/-- **Wave 58 Regression 2 (Deep P1 #2 — Non-Minimal Numeric Operand Rejected!):**
`02 11 00 92` (`push 0x1100; OP_0NOTEQUAL`) is REJECTED by `runBsvConsensusBytes` under
`SCRIPT_VERIFY_MINIMALDATA` (`requireMinimalNum = true`)! -/
theorem op0NotEqual_nonMinimal_02_11_00_92_rejected_bsvConsensus :
    (match runBsvConsensusBytes sampleConsensusEnv (ByteArray.mk #[0x02, 0x11, 0x00, 0x92])
       { stack := [], altstack := [] } with
     | .error (.typeError "MINIMALDATA: non-minimal script number") => true
     | _ => false) = true := by
  decide +kernel

/-- **Wave 58 Regression 3 (Deep P1 #2 — `OP_BIN2NUM` Normalizes Non-Minimal Bytes!):**
`02 11 00 81 92` (`push 0x1100; OP_BIN2NUM; OP_0NOTEQUAL`) normalizes the non-minimal
operand via `OP_BIN2NUM` and accepts cleanly under `runBsvConsensusBytes`! -/
theorem opBin2Num_02_11_00_92_accepted_bsvConsensus :
    scriptAcceptsClean
      (runBsvConsensusBytes sampleConsensusEnv (ByteArray.mk #[0x02, 0x11, 0x00, 0x81, 0x92])
        { stack := [], altstack := [] }) = true := by
  decide +kernel

/-- **Wave 58 Regression 4 (BIP-147 `NULLDUMMY` Enforcement on `OP_CHECKMULTISIG`):**
0-of-0 `OP_CHECKMULTISIG` with non-empty dummy `OP_1` (`51 00 00 ae`) is REJECTED by
`runBsvConsensusBytes` under `requireNullFail = true`, while empty dummy `OP_0` (`00 00 00 ae`)
ACCEPTS cleanly! -/
theorem checkMultiSig_nonEmptyDummy_rejected_bsvConsensus :
    (match runBsvConsensusBytes sampleConsensusEnv (ByteArray.mk #[0x51, 0x00, 0x00, 0xae])
       { stack := [], altstack := [] } with
     | .error .assertFailed => true
     | _ => false) = true := by
  decide +kernel

theorem checkMultiSig_emptyDummy_accepted_bsvConsensus :
    scriptAcceptsClean
      (runBsvConsensusBytes sampleConsensusEnv (ByteArray.mk #[0x00, 0x00, 0x00, 0xae])
        { stack := [], altstack := [] }) = true := by
  decide +kernel

/-! ## Part 3: Trace-Level Consensus Alignment & Direct Equivalence Proof -/

/-- Exact single-opcode alignment condition between `runBsvConsensusOpcode env op s` and
`runOpcode op s`:
1. If `flags.requireMinimalNum = true`, the top `numericOperandCount op` operands are minimal;
2. If `op` is `OP_CHECKSIG` / `OP_CHECKSIGVERIFY` with bytes on stack, `authBackend.checkSig`
   matches `txBoundVerifyOneSig env` and obeys BIP-146 `NULLFAIL`;
3. If `op` is `OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY`, the frame has a canonical `NULLDUMMY`,
   `authBackend.checkMultiSig` matches `txBoundMatchMultiSig env`, and obeys BIP-146 `NULLFAIL`. -/
def OpcodeConsensusAligned (env : BsvConsensusEnv) (op : String) (s : StackState) : Prop :=
  (env.flags.requireMinimalNum = true →
    topNumericOperandsMinimal (numericOperandCount op) s.stack = true) ∧
  (op = "OP_CHECKSIG" →
    ∀ pk sig rest, s.stack = .vBytes pk :: .vBytes sig :: rest →
      ANF.Eval.Crypto.checkSig sig pk = txBoundVerifyOneSig env sig pk ∧
      (env.flags.requireNullFail = true → sig.size = 0 ∨ txBoundVerifyOneSig env sig pk = true)) ∧
  (op = "OP_CHECKSIGVERIFY" →
    ∀ pk sig rest, s.stack = .vBytes pk :: .vBytes sig :: rest →
      ANF.Eval.Crypto.checkSig sig pk = txBoundVerifyOneSig env sig pk) ∧
  ((op = "OP_CHECKMULTISIG" ∨ op = "OP_CHECKMULTISIGVERIFY") →
    runBsvConsensusMultiSig env (op == "OP_CHECKMULTISIGVERIFY") s = runOpcode op s)

/-- Trace-level predicate asserting that every `.opcode` executed along `runOps ops s` satisfies
`OpcodeConsensusAligned` at the exact runtime state and `codeSepOffset` where it executes. -/
def BsvConsensusTraceAligned (env : BsvConsensusEnv) : List StackOp → StackState → Prop
  | [], _ => True
  | .ifOp thn els :: rest, s =>
      match s.pop? with
      | some (v, s') =>
          match asBool? v with
          | some true =>
              BsvConsensusTraceAligned env thn s' ∧
              match runOps thn s' with
              | .ok s'' => BsvConsensusTraceAligned env rest s''
              | .error _ => True
          | some false =>
              match els with
              | none => BsvConsensusTraceAligned env rest s'
              | some elsB =>
                  BsvConsensusTraceAligned env elsB s' ∧
                  match runOps elsB s' with
                  | .ok s'' => BsvConsensusTraceAligned env rest s''
                  | .error _ => True
          | none => True
      | none => True
  | op :: rest, s =>
      (match op with
       | .opcode code => OpcodeConsensusAligned env code s
       | _ => True) ∧
      match stepNonIf op s with
      | .ok s' =>
          let env' :=
            match op with
            | .opcode "OP_CODESEPARATOR" => { env with codeSepOffset := env.codeSepOffset + 1 }
            | _ => env
          BsvConsensusTraceAligned env' rest s'
      | .error _ => True
termination_by ops _ => sizeOf ops
decreasing_by
  all_goals
    simp_wf
    omega

private theorem runBsvConsensusOpcode_eq_runOpcode (env : BsvConsensusEnv) (op : String) (s : StackState)
    (hAlign : OpcodeConsensusAligned env op s) :
    runBsvConsensusOpcode env op s = runOpcode op s := by
  obtain ⟨hMin, hCS, hCSV, hCMS⟩ := hAlign
  unfold runBsvConsensusOpcode
  have hMinPass : (env.flags.requireMinimalNum && !topNumericOperandsMinimal (numericOperandCount op) s.stack) = false := by
    cases hReq : env.flags.requireMinimalNum with
    | false => rfl
    | true => simp [hMin hReq]
  rw [hMinPass]; simp only [Bool.false_eq_true, ↓reduceIte]
  by_cases h1 : op = "OP_CHECKSIG"
  · subst h1
    simp only [beq_self_eq_true, ↓reduceIte]
    cases hS : s.stack with
    | nil => rfl
    | cons v1 r1 =>
        cases v1 with
        | vBytes pk =>
            cases r1 with
            | nil => rfl
            | cons v2 rest =>
                cases v2 with
                | vBytes sig =>
                    obtain ⟨hEq, hNF⟩ := hCS rfl pk sig rest hS
                    have hBase : runOpcode "OP_CHECKSIG" s =
                        .ok ({ s with stack := rest }.push (.vBool (ANF.Eval.Crypto.checkSig sig pk))) := by
                      cases s; simp only at hS; subst hS; rfl
                    rw [hBase, hEq]
                    unfold txBoundCheckSig txBoundVerifyOneSig
                    dsimp only
                    by_cases hE : (sig.size == 0) = true
                    · simp [hE]
                    · simp only [hE, Bool.false_eq_true, ↓reduceIte]
                      cases hF : ((sig.get! (sig.size - 1) &&& 0x40) == 0) with
                      | true =>
                          simp only [↓reduceIte, Bool.false_eq_true]
                          cases hFlag : env.flags.requireNullFail with
                          | false => rfl
                          | true =>
                              rcases hNF hFlag with hZ | hT
                              · simp [hZ] at hE
                              · unfold txBoundVerifyOneSig at hT
                                simp [hE, hF] at hT
                      | false =>
                          simp only [Bool.false_eq_true, ↓reduceIte]
                          cases hSH : env.computeSighash env.codeSepOffset (sig.get! (sig.size - 1)) with
                          | none =>
                              simp only [Bool.false_eq_true, ↓reduceIte]
                              cases hFlag : env.flags.requireNullFail with
                              | false => rfl
                              | true =>
                                  rcases hNF hFlag with hZ | hT
                                  · simp [hZ] at hE
                                  · unfold txBoundVerifyOneSig at hT
                                    simp [hE, hF, hSH] at hT
                          | some sh =>
                              cases hV : env.ecdsaVerify (sig.extract 0 (sig.size - 1)) pk sh with
                              | true => simp [hV]
                              | false =>
                                  simp only [hV, Bool.false_eq_true, ↓reduceIte]
                                  cases hFlag : env.flags.requireNullFail with
                                  | false => rfl
                                  | true =>
                                      rcases hNF hFlag with hZ | hT
                                      · simp [hZ] at hE
                                      · unfold txBoundVerifyOneSig at hT
                                        simp [hE, hF, hSH, hV] at hT
                | vBigint _ | vBool _ | vOpaque _ | vThis => rfl
        | vBigint _ | vBool _ | vOpaque _ | vThis => rfl
  · have h1b : (op == "OP_CHECKSIG") = false := beq_false_of_ne h1
    simp only [h1b, Bool.false_eq_true, ↓reduceIte]
    by_cases h2 : op = "OP_CHECKSIGVERIFY"
    · subst h2
      simp only [beq_self_eq_true, ↓reduceIte]
      cases hS : s.stack with
      | nil => rfl
      | cons v1 r1 =>
          cases v1 with
          | vBytes pk =>
              cases r1 with
              | nil => rfl
              | cons v2 rest =>
                  cases v2 with
                  | vBytes sig =>
                      have hEq := hCSV rfl pk sig rest hS
                      have hBase : runOpcode "OP_CHECKSIGVERIFY" s =
                          if ANF.Eval.Crypto.checkSig sig pk then .ok { s with stack := rest }
                          else .error .assertFailed := by
                        cases s; simp only at hS; subst hS; rfl
                      rw [hBase, hEq]
                      unfold txBoundCheckSig txBoundVerifyOneSig
                      dsimp only
                      by_cases hE : (sig.size == 0) = true
                      · simp [hE, StackState.push, StackState.pop?]
                      · simp only [hE, Bool.false_eq_true, ↓reduceIte]
                        cases hF : ((sig.get! (sig.size - 1) &&& 0x40) == 0) with
                        | true =>
                            simp only [↓reduceIte, Bool.false_eq_true]
                            cases env.flags.requireNullFail <;> simp [StackState.push, StackState.pop?]
                        | false =>
                            simp only [Bool.false_eq_true, ↓reduceIte]
                            cases hSH : env.computeSighash env.codeSepOffset (sig.get! (sig.size - 1)) with
                            | none =>
                                simp only [Bool.false_eq_true, ↓reduceIte]
                                cases env.flags.requireNullFail <;> simp [StackState.push, StackState.pop?]
                            | some sh =>
                                cases hV : env.ecdsaVerify (sig.extract 0 (sig.size - 1)) pk sh with
                                | true => simp [hV, StackState.push, StackState.pop?]
                                | false =>
                                    simp only [hV, Bool.false_eq_true, ↓reduceIte]
                                    cases env.flags.requireNullFail <;> simp [StackState.push, StackState.pop?]
                  | vBigint _ | vBool _ | vOpaque _ | vThis => rfl
          | vBigint _ | vBool _ | vOpaque _ | vThis => rfl
    · have h2b : (op == "OP_CHECKSIGVERIFY") = false := beq_false_of_ne h2
      simp only [h2b, Bool.false_eq_true, ↓reduceIte]
      by_cases h3 : op = "OP_CHECKMULTISIG"
      · subst h3
        simp only [beq_self_eq_true, ↓reduceIte]
        simpa using hCMS (Or.inl rfl)
      · have h3b : (op == "OP_CHECKMULTISIG") = false := beq_false_of_ne h3
        simp only [h3b, Bool.false_eq_true, ↓reduceIte]
        by_cases h4 : op = "OP_CHECKMULTISIGVERIFY"
        · subst h4
          simp only [beq_self_eq_true, ↓reduceIte]
          simpa using hCMS (Or.inr rfl)
        · have h4b : (op == "OP_CHECKMULTISIGVERIFY") = false := beq_false_of_ne h4
          simp only [h4b, Bool.false_eq_true, ↓reduceIte]

/-- **Wave 58 Core Equivalence (`runBsvConsensusOps_eq_runOps_of_aligned`):**
On any trace satisfying `BsvConsensusTraceAligned env ops s`, the strict BSV consensus VM
`runBsvConsensusOps` produces the **EXACT SAME** `EvalResult StackState` as `runOps`! -/
theorem runBsvConsensusOps_eq_runOps_of_aligned (env : BsvConsensusEnv) (ops : List StackOp)
    (s : StackState) (hAlign : BsvConsensusTraceAligned env ops s) :
    runBsvConsensusOps env ops s = runOps ops s := by
  suffices h : ∀ (n : Nat) (env : BsvConsensusEnv) (ops : List StackOp) (s : StackState),
      sizeOf ops ≤ n → BsvConsensusTraceAligned env ops s →
      runBsvConsensusOps env ops s = runOps ops s by
    exact h (sizeOf ops) env ops s (Nat.le_refl _) hAlign
  intro n
  refine Nat.strongRecOn n fun n ih => ?_
  intro env ops s hSz hAlign
  cases ops with
  | nil => simp [runBsvConsensusOps, runOps]
  | cons op rest =>
      have hRestLt : sizeOf rest < n := by
        simp only [List.cons.sizeOf_spec] at hSz; omega
      cases op with
      | ifOp thn els =>
          have hThnLt : sizeOf thn < n := by
            simp only [List.cons.sizeOf_spec, StackOp.ifOp.sizeOf_spec] at hSz; omega
          unfold runBsvConsensusOps runOps
          unfold BsvConsensusTraceAligned at hAlign
          cases hPop : s.pop? with
          | none => rfl
          | some pair =>
              rcases pair with ⟨v, s'⟩
              rw [hPop] at hAlign; dsimp only at hAlign
              cases hB : asBool? v with
              | none => simp [hB]
              | some b =>
                  rw [hB] at hAlign
                  cases b with
                  | true =>
                      dsimp only at hAlign
                      obtain ⟨hThnA, hAfterA⟩ := hAlign
                      simp only [hB]
                      rw [ih _ hThnLt env thn s' (Nat.le_refl _) hThnA]
                      cases hThnR : runOps thn s' with
                      | error e => rfl
                      | ok s'' =>
                          rw [hThnR] at hAfterA
                          exact ih _ hRestLt env rest s'' (Nat.le_refl _) hAfterA
                  | false =>
                      dsimp only at hAlign
                      simp only [hB]
                      cases els with
                      | none => exact ih _ hRestLt env rest s' (Nat.le_refl _) hAlign
                      | some elsB =>
                          have hElsLt : sizeOf elsB < n := by
                            simp only [List.cons.sizeOf_spec, StackOp.ifOp.sizeOf_spec, Option.some.sizeOf_spec] at hSz
                            omega
                          obtain ⟨hElsA, hAfterA⟩ := hAlign
                          dsimp only
                          rw [ih _ hElsLt env elsB s' (Nat.le_refl _) hElsA]
                          cases hElsR : runOps elsB s' with
                          | error e => rfl
                          | ok s'' =>
                              rw [hElsR] at hAfterA
                              exact ih _ hRestLt env rest s'' (Nat.le_refl _) hAfterA
      | opcode code =>
          unfold runBsvConsensusOps runOps
          unfold BsvConsensusTraceAligned at hAlign
          obtain ⟨hOp, hRest⟩ := hAlign
          have hStep : stepBsvConsensusNonIf env (.opcode code) s = stepNonIf (.opcode code) s := by
            unfold stepBsvConsensusNonIf stepNonIf
            exact runBsvConsensusOpcode_eq_runOpcode env code s hOp
          rw [hStep]
          cases hR : stepNonIf (.opcode code) s with
          | error e => rfl
          | ok s' =>
              rw [hR] at hRest
              exact ih _ hRestLt _ rest s' (Nat.le_refl _) hRest
      | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
      | placeholder _ _ | pushCodesepIndex | rawBytes _ =>
          unfold runBsvConsensusOps runOps
          unfold BsvConsensusTraceAligned at hAlign
          obtain ⟨_, hRest⟩ := hAlign
          dsimp only [stepBsvConsensusNonIf]
          cases hR : stepNonIf _ s with
          | error e => rfl
          | ok s' =>
              rw [hR] at hRest
              exact ih _ hRestLt env rest s' (Nat.le_refl _) hRest

/-- Byte-level trace alignment: whenever `parseScript codeBytes = .ok ops`, `BsvConsensusTraceAligned env ops s`. -/
def BsvConsensusBytesAligned (env : BsvConsensusEnv) (codeBytes : ByteArray) (s : StackState) : Prop :=
  ∀ ops, Parse.parseScript codeBytes = .ok ops → BsvConsensusTraceAligned env ops s

/-- **Wave 58 Byte-Level Equivalence (including Post-Genesis `OP_RETURN <stateTail>`):**
When `codeBytes` is clean for post-Genesis `OP_RETURN` and `BsvConsensusBytesAligned env codeBytes s`
holds, `runBsvConsensusBytes` on EITHER `codeBytes` OR `codeBytes ++ #[0x6a] ++ stateTail` produces
the **EXACT SAME** `EvalResult StackState` as `Pipeline.Soundness.runParsedBytes codeBytes s`! -/
theorem runBsvConsensusBytes_eq_runParsedBytes_of_aligned
    (env : BsvConsensusEnv) (codeBytes : ByteArray) (stateTail? : Option ByteArray) (s : StackState)
    (hPG : env.flags.postGenesis = true)
    (hClean : codePrefixCleanForOpReturn codeBytes.toList 0 = true)
    (hAlign : BsvConsensusBytesAligned env codeBytes s) :
    let fullBytes :=
      match stateTail? with
      | none => codeBytes
      | some tail => codeBytes ++ ByteArray.mk #[0x6a] ++ tail
    runBsvConsensusBytes env fullBytes s = Pipeline.Soundness.runParsedBytes codeBytes s := by
  dsimp only
  unfold runBsvConsensusBytes Pipeline.Soundness.runParsedBytes
  simp only [hPG, ↓reduceIte]
  have hSplitEq :
      (splitTopLevelOpReturn
        (match stateTail? with
         | none => codeBytes
         | some tail => codeBytes ++ ByteArray.mk #[0x6a] ++ tail)).1 = codeBytes := by
    cases stateTail? with
    | none => simp [splitTopLevelOpReturn_clean_self codeBytes hClean]
    | some tail => simp [splitTopLevelOpReturn_append_opReturn codeBytes tail hClean]
  rw [hSplitEq]
  cases hP : Parse.parseScript codeBytes with
  | error e => rfl
  | ok ops => exact runBsvConsensusOps_eq_runOps_of_aligned env ops s (hAlign ops hP)

/-! ## Part 4: Direct Capstone Lifting Theorems (Wired Directly onto `CompileHexSafeComplete`!) -/

/-- **Wave 58 Direct Capstone 1 (Stateless Single-Method CF → `runBsvConsensusBytes`):** -/
theorem compileHexSafe_complete_cf_bsvConsensus_acceptAgreesClean
    (env : BsvConsensusEnv)
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (hex : String) (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPG : env.flags.postGenesis = true)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hCF : compSimCFVerifiedB p = true)
    (hVer : checkCompileHexCompleteCF p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p m initialStack)
    (hCleanPrefix : ∀ bytes, hexToBytes hex = some bytes → codePrefixCleanForOpReturn bytes.toList 0 = true)
    (hAligned : ∀ bytes, hexToBytes hex = some bytes → BsvConsensusBytesAligned env bytes initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
        (runBsvConsensusBytes env bytes initialStack) ∧
      (∀ sFinal, runBsvConsensusBytes env bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  obtain ⟨bytes, hHex, hMin, hAcc, hShape⟩ :=
    compileHexSafe_complete_cf_acceptAgreesClean p m Γ0 hex initialAnf initialStack
      hCompileHex hCF hVer hPub hΓ0 hInv hAlt0 hT hProps hParams hGates
  have hEq := runBsvConsensusBytes_eq_runParsedBytes_of_aligned env bytes none initialStack
    hPG (hCleanPrefix bytes hHex) (hAligned bytes hHex)
  refine ⟨bytes, hHex, hMin, ?_, fun sF hOk => hShape sF (hEq ▸ hOk)⟩
  unfold acceptAgreesClean at hAcc ⊢
  rw [hEq]; exact hAcc

/-- **Wave 58 Direct Capstone 2 (Multi-Method Stateless Dispatch → `runBsvConsensusBytes`):** -/
theorem compileHexSafe_complete_dispatch_bsvConsensus_acceptAgreesClean
    (env : BsvConsensusEnv)
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPG : env.flags.postGenesis = true)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hDisp : compSimDispatchVerifiedB p = true)
    (hVer : checkCompileHexCompleteDispatch p = true)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p ((p.methods.filter (·.isPublic))[sel]'hSel) initialStack)
    (hCleanPrefix : ∀ bytes, hexToBytes hex = some bytes → codePrefixCleanForOpReturn bytes.toList 0 = true)
    (hAligned : ∀ bytes, hexToBytes hex = some bytes →
      BsvConsensusBytesAligned env bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsP p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (runBsvConsensusBytes env bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        runBsvConsensusBytes env bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  obtain ⟨bytes, hHex, hMin, hAcc, hShape⟩ :=
    compileHexSafe_complete_dispatch_acceptAgreesClean p hex sel hSel Γ0 initialAnf initialStack
      hCompileHex hDisp hVer hΓ0 hInv hAlt0 hT hProps hParams hGates
  have hEq := runBsvConsensusBytes_eq_runParsedBytes_of_aligned env bytes none
    { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }
    hPG (hCleanPrefix bytes hHex) (hAligned bytes hHex)
  refine ⟨bytes, hHex, hMin, ?_, fun sF hOk => hShape sF (hEq ▸ hOk)⟩
  unfold acceptAgreesClean at hAcc ⊢
  rw [hEq]; exact hAcc

/-- **Wave 58 Direct Capstone 3 (Single-Method Stateful Active-Pin + Post-Genesis `OP_RETURN <state>` → `runBsvConsensusBytes`):** -/
theorem compileHexSafe_complete_stateful_bsvConsensus_acceptAgreesClean_lowS
    (env : BsvConsensusEnv)
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart stateTail : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPG : env.flags.postGenesis = true)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hVer : checkCompileHexCompleteStateful p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hOracle : PushTxOracleConsistent (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m) codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates p m initialStack)
    (hCodeLen : codePart.size = compileHexPinLen p)
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      Emit.publicMethodsOf (compileHexStackOf p) = [sm] →
      peelParamGates p m sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid)
    (hCleanPrefix : ∀ bytes, hexToBytes hex = some bytes → codePrefixCleanForOpReturn bytes.toList 0 = true)
    (hAligned : ∀ bytes, hexToBytes hex = some bytes → BsvConsensusBytesAligned env bytes initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m) codePart p.methods initialAnf m.body)
        (runBsvConsensusBytes env (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) initialStack) ∧
      (∀ sFinal,
        runBsvConsensusBytes env (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  obtain ⟨bytes, hHex, hMin, hAcc, hShape⟩ :=
    compileHexSafe_complete_stateful_acceptAgreesClean_lowS p m Γ0 codePart hex sp
      initialAnf initialStack hCompileHex hVer hPub hSplit hΓ0 hOracle hEntry hGates hCodeLen hPinTop
  have hEq := runBsvConsensusBytes_eq_runParsedBytes_of_aligned env bytes (some stateTail) initialStack
    hPG (hCleanPrefix bytes hHex) (hAligned bytes hHex)
  refine ⟨bytes, hHex, hMin, ?_, fun sF hOk => hShape sF (hEq ▸ hOk)⟩
  unfold acceptAgreesClean at hAcc ⊢
  rw [hEq]; exact hAcc

/-- **Wave 58 Direct Capstone 4 (Multi-Method Stateful Dispatch Active-Pin + Post-Genesis `OP_RETURN <state>` → `runBsvConsensusBytes`):** -/
theorem compileHexSafe_complete_statefulDispatch_bsvConsensus_acceptAgreesClean_lowS
    (env : BsvConsensusEnv)
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart stateTail : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPG : env.flags.postGenesis = true)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hVer : checkCompileHexCompleteStatefulDispatch p = true)
    (hSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSel).body = some sp)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hOracle : PushTxOracleConsistent (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p ((p.methods.filter (·.isPublic))[sel]'hSel)
      (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
      codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates p ((p.methods.filter (·.isPublic))[sel]'hSel) initialStack)
    (hCodeLen : codePart.size = compileHexPinLen p)
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      (Emit.publicMethodsOf (compileHexStackOf p))[sel]? = some sm →
      peelParamGates p ((p.methods.filter (·.isPublic))[sel]'hSel) sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid)
    (hCleanPrefix : ∀ bytes, hexToBytes hex = some bytes → codePrefixCleanForOpReturn bytes.toList 0 = true)
    (hAligned : ∀ bytes, hexToBytes hex = some bytes →
      BsvConsensusBytesAligned env bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties
          (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
          codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (runBsvConsensusBytes env (bytes ++ ByteArray.mk #[0x6a] ++ stateTail)
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        runBsvConsensusBytes env (bytes ++ ByteArray.mk #[0x6a] ++ stateTail)
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  obtain ⟨bytes, hHex, hMin, hAcc, hShape, _⟩ :=
    compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS p hex sel hSel Γ0 codePart sp
      initialAnf initialStack hCompileHex hVer hSplit hΓ0 hOracle hEntry hGates hCodeLen hPinTop
  have hEq := runBsvConsensusBytes_eq_runParsedBytes_of_aligned env bytes (some stateTail)
    { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }
    hPG (hCleanPrefix bytes hHex) (hAligned bytes hHex)
  refine ⟨bytes, hHex, hMin, ?_, fun sF hOk => hShape sF (hEq ▸ hOk)⟩
  unfold acceptAgreesClean at hAcc ⊢
  rw [hEq]; exact hAcc

/-! ## Part 5: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms op0NotEqual_opSize_opNip_accepts_base
#audit_axioms op0NotEqual_opSize_opNip_accepts_bsvConsensus
#audit_axioms op0NotEqual_nonMinimal_02_11_00_92_rejected_bsvConsensus
#audit_axioms opBin2Num_02_11_00_92_accepted_bsvConsensus
#audit_axioms checkMultiSig_nonEmptyDummy_rejected_bsvConsensus
#audit_axioms checkMultiSig_emptyDummy_accepted_bsvConsensus
#audit_axioms runBsvConsensusOps_eq_runOps_of_aligned
#audit_axioms runBsvConsensusBytes_eq_runParsedBytes_of_aligned
#audit_axioms compileHexSafe_complete_cf_bsvConsensus_acceptAgreesClean
#audit_axioms compileHexSafe_complete_dispatch_bsvConsensus_acceptAgreesClean
#audit_axioms compileHexSafe_complete_stateful_bsvConsensus_acceptAgreesClean_lowS
#audit_axioms compileHexSafe_complete_statefulDispatch_bsvConsensus_acceptAgreesClean_lowS

end BsvConsensusLifting
end CompSim
end RunarVerification.Stack
