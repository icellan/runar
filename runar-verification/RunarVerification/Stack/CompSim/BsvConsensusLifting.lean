import RunarVerification.Stack.CompSim.BsvConsensusSemantics
import RunarVerification.Stack.CompSim.Bip143TxDerivation
import RunarVerification.Stack.CompSim.CompileHexSafeComplete
import RunarVerification.AxiomAuditCmd

/-!
# Waves 58 & 61a: Unified BSV Consensus VM, Byte-Exact `OP_CODESEPARATOR` Slicing, & Direct Capstone Lifting

Closes Audit Finding **R4**, **Deep Review P1 #1 / #2**, and **Wave 61a**:

1. **Unifying BSV consensus rules into a single executable & proof-facing byte interpreter
   (`runBsvConsensusBytes`):**
   - **Post-Genesis `OP_RETURN` (`flags.postGenesis`):** stops cleanly at the first top-level
     `OP_RETURN` (`0x6a`) via `splitTopLevelOpReturn` (isolating arbitrary trailing state/inscription
     bytes appended by `getLockingScript()`).
   - **Byte-Exact `OP_CODESEPARATOR` Tracking (`parseScriptWithOffsets`, Wave 61a):** records exact
     raw-byte spans `(startOff, endOff)` during script parsing (preserving exact byte offsets even
     across non-minimal pushdata headers and `OP_NOTIF` branch swaps), sets `env.codeSepOffset := endOff`
     (`pos + 1`) on `OP_CODESEPARATOR`, propagates updated `codeSepOffset` out of `OP_IF`/`OP_ELSE`/
     `OP_NOTIF` branches, and wires `bsvConsensusEnvOfSpendingTx` directly to exact BIP-143
     `scriptCode := fullLockingScript.extract byteOff fullLockingScript.size`.
   - **Strict Numeric `SCRIPT_VERIFY_MINIMALDATA` (`flags.requireMinimalNum`):** rejects any
     non-minimal `.vBytes` numeric operand (such as `02 11 00 92`) on numeric-consuming opcodes
     (including `OP_2MUL`, `OP_2DIV`, `OP_LSHIFTNUM`, `OP_RSHIFTNUM`), while permitting `OP_BIN2NUM`
     (`0x81`) to normalize arbitrary byte vectors (such as `02 11 00 81 92` or shift/bitwise outputs).
   - **Transaction-Bound `OP_CHECKSIG` / `OP_CHECKSIGVERIFY` (`flags.requireNullFail`):** enforces
     `SIGHASH_FORKID` (`0x40`), tracks byte-exact `OP_CODESEPARATOR` offset, and aborts on any
     non-empty failing signature (BIP-146 `NULLFAIL`).
   - **Transaction-Bound `OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY` (`flags.requireNullFail`):**
     enforces BIP-147 `NULLDUMMY` (canonical empty dummy element), ordered `SIGHASH_FORKID` ECDSA
     signature matching, and BIP-146 `NULLFAIL`.

2. **Kernel-verified regression proofs (Waves 58 & 61a):**
   - `op0NotEqual_opSize_opNip_accepts_base` / `_bsvConsensus` (`51 92 82 77`)
   - `op0NotEqual_nonMinimal_02_11_00_92_rejected_bsvConsensus` (`02 11 00 92`)
   - `opBin2Num_02_11_00_92_accepted_bsvConsensus` (`02 11 00 81 92`)
   - `checkMultiSig_nonEmptyDummy_rejected_bsvConsensus` / `_emptyDummy_accepted_` (`51/00 00 00 ae`)
   - `codeSep_byteOffset_straightLine_exact`, `codeSep_byteOffset_ifBranch_propagates`,
     `codeSep_byteOffset_notif_exact`, `codeSep_byteOffset_spendingTx_scriptCode_exact`

3. **Direct Capstone Lifting Theorems (wired directly onto `CompileHexSafeComplete`!):**
   - `compileHexSafe_complete_cf_bsvConsensus_acceptAgreesClean`
   - `compileHexSafe_complete_dispatch_bsvConsensus_acceptAgreesClean`
   - `compileHexSafe_complete_stateful_bsvConsensus_acceptAgreesClean_lowS`
   - `compileHexSafe_complete_statefulDispatch_bsvConsensus_acceptAgreesClean_lowS`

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

/-- Check whether a stack value is a canonical `SCRIPT_VERIFY_MINIMALIF` boolean (`[]`, `[0x01]`,
`0`, `1`, or `.vBool`). Used when `BsvExecFlags.requireMinimalIf = true`. -/
def isMinimalIfVal : Value → Bool
  | .vBool _ => true
  | .vBigint 0 => true
  | .vBigint 1 => true
  | .vBytes bs => bs.size == 0 || (bs.size == 1 && bs.get! 0 == 0x01)
  | _ => false

/-- Check whether the leading push opcode in `bytes` violates BIP-62 `SCRIPT_VERIFY_MINIMALDATA`
push-encoding rules (e.g. `01 01..10`, `01 81`, `4c <76`, `4d <256`, `4e <65536`). -/
def isNonMinimalPushHead : List UInt8 → Bool
  | 0x01 :: b :: _ => b == 0x81 || (1 ≤ b.toNat && b.toNat ≤ 16)
  | 0x4c :: n :: _ => n.toNat ≤ 75
  | 0x4d :: b0 :: b1 :: _ => (b0.toNat ||| (b1.toNat <<< 8)) ≤ 255
  | 0x4e :: b0 :: b1 :: b2 :: b3 :: _ =>
      (b0.toNat ||| (b1.toNat <<< 8) ||| (b2.toNat <<< 16) ||| (b3.toNat <<< 24)) ≤ 65535
  | _ => false

/-- Check whether a stack value is an empty dummy element (BIP-147 `NULLDUMMY`). -/
def isNullDummyVal : Value → Bool
  | .vBytes bs => bs.size == 0
  | .vBigint 0 => true
  | .vBool false => true
  | _ => false

/-- Number of top-of-stack numeric operands consumed by an opcode under BSV `SCRIPT_VERIFY_MINIMALDATA`.
(`OP_BIN2NUM` is explicitly 0 because it accepts arbitrary byte vectors and normalizes them!
Wave 66: `OP_NUM2BIN` is 1, NOT 2 — per BSV C++ `interpreter.cpp:1741-1769`, only the top
`size` operand must be a minimal `CScriptNum`, while the second `data` operand may be
non-minimally padded and is normalized via `MinimallyEncode(data)` before sizing!) -/
def numericOperandCount (op : String) : Nat :=
  match op with
  | "OP_0NOTEQUAL" | "OP_NOT" | "OP_1ADD" | "OP_1SUB" | "OP_NEGATE" | "OP_ABS"
  | "OP_2MUL" | "OP_2DIV"
  | "OP_PICK" | "OP_ROLL" | "OP_SPLIT" | "OP_LSHIFT" | "OP_RSHIFT"
  | "OP_NUM2BIN" => 1
  | "OP_ADD" | "OP_SUB" | "OP_MUL" | "OP_DIV" | "OP_MOD"
  | "OP_LSHIFTNUM" | "OP_RSHIFTNUM"
  | "OP_BOOLAND" | "OP_BOOLOR" | "OP_NUMEQUAL" | "OP_NUMEQUALVERIFY" | "OP_NUMNOTEQUAL"
  | "OP_LESSTHAN" | "OP_GREATERTHAN" | "OP_LESSTHANOREQUAL" | "OP_GREATERTHANOREQUAL"
  | "OP_MIN" | "OP_MAX" => 2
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
  halted : Bool := false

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
`NULLDUMMY` and strict `SCRIPT_VERIFY_MINIMALDATA` on `n`/`m` counts can be enforced directly. -/
def parseCheckMultiSigFrameWithDummy (requireMinimal : Bool) (s : StackState) :
    EvalResult (List ByteArray × List ByteArray × Value × StackState) :=
  match s.pop? with
  | none => .error (.unsupported "OP_CHECKMULTISIG: empty stack")
  | some (nVal, s1) =>
      if requireMinimal && !valueIsMinimalNum nVal then
        .error (.typeError "MINIMALDATA: non-minimal script number")
      else
        -- Wave 106 (F8): Decode key/sig counts via `asNonNegativeNatNum?` so minimal byte-encoded
        -- counts ≥ 17 (e.g. `01 11`) match `bitcoin-sv v1.2.3` `interpreter.cpp:1519-1536`.
        match asNonNegativeNatNum? nVal with
        | none => .error (.typeError "OP_CHECKMULTISIG expects pubkey count")
        | some n =>
            match popBytesN "OP_CHECKMULTISIG pubkeys" n s1 with
            | .error e => .error e
            | .ok (pubkeysPop, s2) =>
                match s2.pop? with
                | none => .error (.unsupported "OP_CHECKMULTISIG: missing signature count")
                | some (mVal, s3) =>
                    if requireMinimal && !valueIsMinimalNum mVal then
                      .error (.typeError "MINIMALDATA: non-minimal script number")
                    else
                      match asNonNegativeNatNum? mVal with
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
`NULLDUMMY` (`env.flags.requireNullDummy`), strict `MINIMALDATA` on `n`/`m` counts
(`env.flags.requireMinimalNum`), `SIGHASH_FORKID`, and BIP-146 `NULLFAIL` (`env.flags.requireNullFail`). -/
def runBsvConsensusMultiSig (env : BsvConsensusEnv) (verifyOnly : Bool) (s : StackState) :
    EvalResult StackState :=
  match parseCheckMultiSigFrameWithDummy env.flags.requireMinimalNum s with
  | .error e => .error e
  | .ok (sigs, pubkeys, dummy, s') =>
      if env.flags.requireNullDummy && !isNullDummyVal dummy then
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

/-! ## Part 1b: Byte-Exact `OP_CODESEPARATOR` Spanned Parser (`Wave 61a`) -/

/-- A `StackOp` annotated with its exact raw-byte span `[startOff, endOff)` in the locking script.
Recording spans during parsing preserves exact raw byte offsets even across non-minimal pushdata
headers and `OP_NOTIF` (`0x64`) branch swaps.
Wave 66: `nonMinimalDepth` records when `OP_PICK`/`OP_ROLL` was folded from a non-minimal `.bytes`
depth push (e.g. `02 01 00 79`) so `runBsvConsensusBytes` rejects it under `requireMinimalNum = true`
(BSV C++ `interpreter.cpp:1006-1026`) while keeping `stripSpannedOp` identical to `Parse.parseScript`!
Wave 78B: `nonMinimalPush` records when a push opcode violates BIP-62 `SCRIPT_VERIFY_MINIMALDATA`
push-encoding rules (e.g. `01 01` or `4c 01 42`), checked at execution time when
`flags.requireMinimalPush = true` (matching Bitcoin C++ `fExec`-guarded `CheckMinimalPush`). -/
inductive SpannedOp where
  | leaf (op : StackOp) (startOff endOff : Nat) (nonMinimalDepth : Bool := false) (nonMinimalPush : Bool := false)
  | ifOp (thn : List SpannedOp) (els : Option (List SpannedOp)) (startOff endOff : Nat)

mutual
/-- Strip raw-byte spans back to plain `StackOp`. -/
def stripSpannedOp : SpannedOp → StackOp
  | .leaf op _ _ _ _ => op
  | .ifOp thn none _ _ => .ifOp (stripSpannedOps thn) none
  | .ifOp thn (some elsB) _ _ => .ifOp (stripSpannedOps thn) (some (stripSpannedOps elsB))

/-- Strip raw-byte spans across a list of `SpannedOp`. -/
def stripSpannedOps : List SpannedOp → List StackOp
  | [] => []
  | sop :: rest => stripSpannedOp sop :: stripSpannedOps rest
end

mutual
/-- Span-annotated mirror of `Parse.parseStackOpFuel`, tracking exact raw byte offset `pos`. -/
def parseStackOpSpannedFuel : Nat → Nat → List UInt8 →
    Except Parse.ParseError (SpannedOp × Nat × List UInt8)
  | 0,        _,   _         => .error .outOfFuel
  | _ + 1,    _,   []        => .error .unexpectedEnd
  | fuel + 1, pos, bytes@(b :: rest) =>
      match Parse.parsePushVal? bytes with
      | some result =>
          let nmPush := isNonMinimalPushHead bytes
          match result with
          | .error e => .error e
          | .ok (pv, tail) =>
              match pv, tail with
              | .bigint i, 0x7a :: tail' =>
                  if 0 ≤ i then
                    let endOff := pos + (bytes.length - tail'.length)
                    .ok (.leaf (.roll i.toNat) pos endOff false nmPush, endOff, tail')
                  else
                    let endOff := pos + (bytes.length - (0x7a :: tail').length)
                    .ok (.leaf (.push (.bigint i)) pos endOff false nmPush, endOff, 0x7a :: tail')
              | .bigint i, 0x79 :: tail' =>
                  if 0 ≤ i then
                    let endOff := pos + (bytes.length - tail'.length)
                    .ok (.leaf (.pick i.toNat) pos endOff false nmPush, endOff, tail')
                  else
                    let endOff := pos + (bytes.length - (0x79 :: tail').length)
                    .ok (.leaf (.push (.bigint i)) pos endOff false nmPush, endOff, 0x79 :: tail')
              | .bytes payload, 0x7a :: tail' =>
                  let depth := Parse.decodeScriptNumberL payload.toList
                  if 0 ≤ depth then
                    let endOff := pos + (bytes.length - tail'.length)
                    .ok (.leaf (.roll depth.toNat) pos endOff (!isMinimalScriptNum payload) nmPush, endOff, tail')
                  else
                    let endOff := pos + (bytes.length - (0x7a :: tail').length)
                    .ok (.leaf (.push (.bytes payload)) pos endOff false nmPush, endOff, 0x7a :: tail')
              | .bytes payload, 0x79 :: tail' =>
                  let depth := Parse.decodeScriptNumberL payload.toList
                  if 0 ≤ depth then
                    let endOff := pos + (bytes.length - tail'.length)
                    .ok (.leaf (.pick depth.toNat) pos endOff (!isMinimalScriptNum payload) nmPush, endOff, tail')
                  else
                    let endOff := pos + (bytes.length - (0x79 :: tail').length)
                    .ok (.leaf (.push (.bytes payload)) pos endOff false nmPush, endOff, 0x79 :: tail')
              | _, _ =>
                  let endOff := pos + (bytes.length - tail.length)
                  .ok (.leaf (.push pv) pos endOff false nmPush, endOff, tail)
      | none =>
          if b = 0x63 then
            match parseOpsSpannedFuel fuel (pos + 1) rest true with
            | .error e => .error e
            | .ok (thn, posThn, afterThn) =>
                match afterThn with
                | 0x67 :: rest' =>
                    match parseOpsSpannedFuel fuel (posThn + 1) rest' true with
                    | .error e => .error e
                    | .ok (els, posEls, afterEls) =>
                        match afterEls with
                        | 0x68 :: rest'' =>
                            let endOff := posEls + 1
                            .ok (.ifOp thn (some els) pos endOff, endOff, rest'')
                        | _ => .error .unmatchedIf
                | 0x68 :: rest' =>
                    let endOff := posThn + 1
                    .ok (.ifOp thn none pos endOff, endOff, rest')
                | _ => .error .unmatchedIf
          else if b = 0x64 then
            match parseOpsSpannedFuel fuel (pos + 1) rest true with
            | .error e => .error e
            | .ok (thn, posThn, afterThn) =>
                match afterThn with
                | 0x67 :: rest' =>
                    match parseOpsSpannedFuel fuel (posThn + 1) rest' true with
                    | .error e => .error e
                    | .ok (els, posEls, afterEls) =>
                        match afterEls with
                        | 0x68 :: rest'' =>
                            let endOff := posEls + 1
                            .ok (.ifOp els (some thn) pos endOff, endOff, rest'')
                        | _ => .error .unmatchedIf
                | 0x68 :: rest' =>
                    let endOff := posThn + 1
                    .ok (.ifOp [] (some thn) pos endOff, endOff, rest')
                | _ => .error .unmatchedIf
          else
            match Parse.parseStackOp1? b with
            | some op => .ok (.leaf op pos (pos + 1), pos + 1, rest)
            | none => .error (.unknownOpcode b)

/-- Span-annotated mirror of `Parse.parseOpsFuel`. -/
def parseOpsSpannedFuel : Nat → Nat → List UInt8 → Bool →
    Except Parse.ParseError (List SpannedOp × Nat × List UInt8)
  | 0,        _,   _,             _          => .error .outOfFuel
  | _ + 1,    pos, [],            _          => .ok ([], pos, [])
  | fuel + 1, pos, bytes@(b :: _), stopAtElse =>
      if stopAtElse ∧ (b = 0x67 ∨ b = 0x68) then
        .ok ([], pos, bytes)
      else
        match parseStackOpSpannedFuel fuel pos bytes with
        | .error e => .error e
        | .ok (sop, pos', rest) =>
            match parseOpsSpannedFuel fuel pos' rest stopAtElse with
            | .error e => .error e
            | .ok (sops, pos'', tail) => .ok (sop :: sops, pos'', tail)
end

/-- Parse a list of script bytes into span-annotated `SpannedOp`s. -/
def parseOpsSpanned (bytes : List UInt8) : Except Parse.ParseError (List SpannedOp) :=
  match parseOpsSpannedFuel (bytes.length + 1) 0 bytes false with
  | .error e => .error e
  | .ok (sops, _, tail) =>
      match tail with
      | [] => .ok sops
      | b :: _ => .error (.unknownOpcode b)

/-- Parse a `ByteArray` script into span-annotated `SpannedOp`s with exact byte offsets. -/
def parseScriptWithOffsets (bs : ByteArray) : Except Parse.ParseError (List SpannedOp) :=
  parseOpsSpanned bs.toList

mutual
/-- Predicate asserting every `OP_CODESEPARATOR` node in a `SpannedOp` has exact byte span
`endOff = startOff + 1` and points at byte `0xab` in `allBytes`. -/
def spannedOpCodeSepExact (allBytes : List UInt8) : SpannedOp → Prop
  | .leaf (.opcode name) startOff endOff _ _ =>
      if name = "OP_CODESEPARATOR" then
        endOff = startOff + 1 ∧ allBytes[startOff]? = some 0xab
      else True
  | .leaf _ _ _ _ _ => True
  | .ifOp thn none _ _ =>
      spannedOpsCodeSepExact allBytes thn
  | .ifOp thn (some elsB) _ _ =>
      spannedOpsCodeSepExact allBytes thn ∧ spannedOpsCodeSepExact allBytes elsB

def spannedOpsCodeSepExact (allBytes : List UInt8) : List SpannedOp → Prop
  | [] => True
  | sop :: rest => spannedOpCodeSepExact allBytes sop ∧ spannedOpsCodeSepExact allBytes rest
end

private theorem takeBytes_drop (n : Nat) (bs data tail : List UInt8)
    (h : Parse.takeBytes n bs = .ok (data, tail)) :
    tail.length + n = bs.length ∧ tail = bs.drop n := by
  induction n generalizing bs data tail with
  | zero =>
      cases h; simp
  | succ n ih =>
      cases bs with
      | nil => simp [Parse.takeBytes] at h
      | cons b rest =>
          simp only [Parse.takeBytes, bind, Except.bind] at h
          cases hRec : Parse.takeBytes n rest with
          | error e => rw [hRec] at h; cases h
          | ok pair =>
              rcases pair with ⟨d', t'⟩
              rw [hRec] at h
              cases h
              obtain ⟨hLen, hDrop⟩ := ih rest d' t' hRec
              exact ⟨by simp; omega, by simpa using hDrop⟩

private theorem parsePushVal?_drop (bs : List UInt8) (pv : PushVal) (tail : List UInt8)
    (h : Parse.parsePushVal? bs = some (.ok (pv, tail))) :
    tail.length ≤ bs.length ∧ tail = bs.drop (bs.length - tail.length) := by
  cases bs with
  | nil => simp [Parse.parsePushVal?] at h
  | cons b rest =>
      unfold Parse.parsePushVal? at h
      dsimp only at h
      split at h
      · cases h; exact ⟨Nat.le_succ _, by simp⟩
      · split at h
        · cases h; exact ⟨Nat.le_succ _, by simp⟩
        · split at h
          · cases h; exact ⟨Nat.le_succ _, by simp⟩
          · split at h
            · simp only [bind, Except.bind] at h
              cases hT : Parse.takeBytes b.toNat rest with
              | error e => rw [hT] at h; cases h
              | ok pair =>
                  rcases pair with ⟨d, t⟩
                  rw [hT] at h; cases h
                  obtain ⟨hL, hD⟩ := takeBytes_drop b.toNat rest d t hT
                  have hSub : (b :: rest).length - t.length = b.toNat + 1 := by
                    simp only [List.length_cons]; omega
                  refine ⟨by simp only [List.length_cons]; omega, ?_⟩
                  rw [hSub]; simpa using hD
            · split at h
              · cases rest with
                | nil => simp [Parse.parsePushdata1] at h
                | cons n r1 =>
                    simp only [Parse.parsePushdata1, bind, Except.bind] at h
                    cases hT : Parse.takeBytes n.toNat r1 with
                    | error e => rw [hT] at h; cases h
                    | ok pair =>
                        rcases pair with ⟨d, t⟩
                        rw [hT] at h; cases h
                        obtain ⟨hL, hD⟩ := takeBytes_drop n.toNat r1 d t hT
                        have hSub : (b :: n :: r1).length - t.length = n.toNat + 2 := by
                          simp only [List.length_cons]; omega
                        refine ⟨by simp only [List.length_cons]; omega, ?_⟩
                        rw [hSub]; simpa using hD
              · split at h
                · cases rest with
                  | nil => simp [Parse.parsePushdata2] at h
                  | cons b0 r0 =>
                      cases r0 with
                      | nil => simp [Parse.parsePushdata2] at h
                      | cons b1 r1 =>
                          simp only [Parse.parsePushdata2, bind, Except.bind] at h
                          cases hT : Parse.takeBytes (b0.toNat ||| (b1.toNat <<< 8)) r1 with
                          | error e => rw [hT] at h; cases h
                          | ok pair =>
                              rcases pair with ⟨d, t⟩
                              rw [hT] at h; cases h
                              obtain ⟨hL, hD⟩ := takeBytes_drop _ r1 d t hT
                              have hSub : (b :: b0 :: b1 :: r1).length - t.length =
                                  (b0.toNat ||| (b1.toNat <<< 8)) + 3 := by
                                simp only [List.length_cons]; omega
                              refine ⟨by simp only [List.length_cons]; omega, ?_⟩
                              rw [hSub]; simpa using hD
                · split at h
                  · cases rest with
                    | nil => simp [Parse.parsePushdata4] at h
                    | cons b0 r0 =>
                        cases r0 with
                        | nil => simp [Parse.parsePushdata4] at h
                        | cons b1 r1 =>
                            cases r1 with
                            | nil => simp [Parse.parsePushdata4] at h
                            | cons b2 r2 =>
                                cases r2 with
                                | nil => simp [Parse.parsePushdata4] at h
                                | cons b3 r3 =>
                                    simp only [Parse.parsePushdata4, bind, Except.bind] at h
                                    let k := b0.toNat ||| (b1.toNat <<< 8) ||| (b2.toNat <<< 16) ||| (b3.toNat <<< 24)
                                    cases hT : Parse.takeBytes k r3 with
                                    | error e => rw [hT] at h; cases h
                                    | ok pair =>
                                        rcases pair with ⟨d, t⟩
                                        rw [hT] at h; cases h
                                        obtain ⟨hL, hD⟩ := takeBytes_drop k r3 d t hT
                                        have hSub : (b :: b0 :: b1 :: b2 :: b3 :: r3).length - t.length =
                                            k + 5 := by
                                          simp only [List.length_cons]; omega
                                        refine ⟨by simp only [List.length_cons]; omega, ?_⟩
                                        rw [hSub]; simpa using hD
                  · cases h

private theorem parseStackOp1?_codeSep_bool :
    ∀ n : Fin 256,
      (match Parse.parseStackOp1? (UInt8.ofNat n.val) with
       | some (.opcode "OP_CODESEPARATOR") => UInt8.ofNat n.val == 0xab
       | _ => true) = true := by
  decide +kernel

private theorem parseStackOp1?_codeSep_eq (b : UInt8)
    (h : Parse.parseStackOp1? b = some (.opcode "OP_CODESEPARATOR")) : b = 0xab := by
  have hb := parseStackOp1?_codeSep_bool ⟨b.toNat, b.toFin.isLt⟩
  have hOf : UInt8.ofNat b.toNat = b := UInt8.ofNat_toNat
  rw [hOf, h] at hb
  exact eq_of_beq hb

private theorem drop_drop_add (allBytes : List UInt8) (pos k : Nat) :
    (allBytes.drop pos).drop k = allBytes.drop (pos + k) := by
  rw [List.drop_drop, Nat.add_comm]

private theorem drop_succ_of_cons :
    ∀ (pos : Nat) (allBytes : List UInt8) (b : UInt8) (rest : List UInt8),
      allBytes.drop pos = b :: rest →
      allBytes.drop (pos + 1) = rest ∧ allBytes[pos]? = some b
  | 0, [], _, _, h => by simp at h
  | 0, x :: xs, b, rest, h => by
      simp only [List.drop_zero] at h
      cases h
      exact ⟨rfl, rfl⟩
  | pos + 1, [], _, _, h => by simp at h
  | pos + 1, _ :: xs, b, rest, h => by
      simp only [List.drop_succ_cons] at h ⊢
      exact drop_succ_of_cons pos xs b rest h

private theorem parseFuel_spanned_equiv (fuel : Nat) :
    (∀ (allBytes bytes : List UInt8) (pos : Nat),
      allBytes.drop pos = bytes →
      (match parseStackOpSpannedFuel fuel pos bytes with
       | .error e => Parse.parseStackOpFuel fuel bytes = .error e
       | .ok (sop, pos', rest) =>
           Parse.parseStackOpFuel fuel bytes = .ok (stripSpannedOp sop, rest) ∧
           allBytes.drop pos' = rest ∧
           spannedOpCodeSepExact allBytes sop)) ∧
    (∀ (allBytes bytes : List UInt8) (pos : Nat) (stopAtElse : Bool),
      allBytes.drop pos = bytes →
      (match parseOpsSpannedFuel fuel pos bytes stopAtElse with
       | .error e => Parse.parseOpsFuel fuel bytes stopAtElse = .error e
       | .ok (sops, pos', rest) =>
           Parse.parseOpsFuel fuel bytes stopAtElse = .ok (stripSpannedOps sops, rest) ∧
           allBytes.drop pos' = rest ∧
           spannedOpsCodeSepExact allBytes sops)) := by
  induction fuel with
  | zero =>
      constructor
      · intro allBytes bytes pos _; simp [parseStackOpSpannedFuel, Parse.parseStackOpFuel]
      · intro allBytes bytes pos stopAtElse _; simp [parseOpsSpannedFuel, Parse.parseOpsFuel]
  | succ fuel ih =>
      obtain ⟨ihOp, ihOps⟩ := ih
      constructor
      · intro allBytes bytes pos hDrop
        cases bytes with
        | nil => simp [parseStackOpSpannedFuel, Parse.parseStackOpFuel]
        | cons b rest =>
            obtain ⟨hDropTail, hGetB⟩ := drop_succ_of_cons pos allBytes b rest hDrop
            unfold parseStackOpSpannedFuel Parse.parseStackOpFuel
            cases hPV : Parse.parsePushVal? (b :: rest) with
            | some res =>
                cases res with
                | error e => simp
                | ok pair =>
                    rcases pair with ⟨pv, tail⟩
                    obtain ⟨hLen, hTailDrop⟩ := parsePushVal?_drop (b :: rest) pv tail hPV
                    have hAllTail : allBytes.drop (pos + ((b :: rest).length - tail.length)) = tail := by
                      rw [← drop_drop_add, hDrop]; exact hTailDrop.symm
                    cases pv with
                    | bigint i =>
                        cases tail with
                        | nil =>
                            exact ⟨rfl, hAllTail, trivial⟩
                        | cons t0 tail' =>
                            have hAllTail' : allBytes.drop (pos + ((b :: rest).length - tail'.length)) = tail' := by
                              have h1 : (b :: rest).length - tail'.length =
                                  ((b :: rest).length - (t0 :: tail').length) + 1 := by
                                simp only [List.length_cons] at hLen ⊢; omega
                              rw [h1, ← Nat.add_assoc, ← drop_drop_add, hAllTail]; rfl
                            by_cases h7a : t0 = 0x7a
                            · subst h7a
                              by_cases hi : 0 ≤ i
                              · simp only [hi, ↓reduceIte]; exact ⟨rfl, hAllTail', trivial⟩
                              · simp only [hi, ↓reduceIte]; exact ⟨rfl, hAllTail, trivial⟩
                            · by_cases h79 : t0 = 0x79
                              · subst h79
                                by_cases hi : 0 ≤ i
                                · simp only [hi, ↓reduceIte]; exact ⟨rfl, hAllTail', trivial⟩
                                · simp only [hi, ↓reduceIte]; exact ⟨rfl, hAllTail, trivial⟩
                              · simp [h7a, h79, spannedOpCodeSepExact, stripSpannedOp]
                                simpa using hAllTail
                    | bytes payload =>
                        cases tail with
                        | nil =>
                            exact ⟨rfl, hAllTail, trivial⟩
                        | cons t0 tail' =>
                            have hAllTail' : allBytes.drop (pos + ((b :: rest).length - tail'.length)) = tail' := by
                              have h1 : (b :: rest).length - tail'.length =
                                  ((b :: rest).length - (t0 :: tail').length) + 1 := by
                                simp only [List.length_cons] at hLen ⊢; omega
                              rw [h1, ← Nat.add_assoc, ← drop_drop_add, hAllTail]; rfl
                            by_cases h7a : t0 = 0x7a
                            · subst h7a
                              by_cases hd : 0 ≤ Parse.decodeScriptNumberL payload.toList
                              · simp only [hd, ↓reduceIte]; exact ⟨rfl, hAllTail', trivial⟩
                              · simp only [hd, ↓reduceIte]; exact ⟨rfl, hAllTail, trivial⟩
                            · by_cases h79 : t0 = 0x79
                              · subst h79
                                by_cases hd : 0 ≤ Parse.decodeScriptNumberL payload.toList
                                · simp only [hd, ↓reduceIte]; exact ⟨rfl, hAllTail', trivial⟩
                                · simp only [hd, ↓reduceIte]; exact ⟨rfl, hAllTail, trivial⟩
                              · simp [h7a, h79, spannedOpCodeSepExact, stripSpannedOp]
                                simpa using hAllTail
                    | bool _ =>
                        exact ⟨rfl, hAllTail, trivial⟩
            | none =>
                dsimp only
                by_cases h63 : b = 0x63
                · subst h63; simp only [↓reduceIte]
                  have hThn := ihOps allBytes rest (pos + 1) true hDropTail
                  cases hT : parseOpsSpannedFuel fuel (pos + 1) rest true with
                  | error e => rw [hT] at hThn; dsimp only; rw [hThn]
                  | ok tRes =>
                      rcases tRes with ⟨thn, posThn, afterThn⟩
                      rw [hT] at hThn
                      obtain ⟨hThnEq, hThnDrop, hThnCS⟩ := hThn
                      dsimp only
                      cases afterThn with
                      | nil => rw [hThnEq]
                      | cons a0 afterRest =>
                          obtain ⟨hDropA, _⟩ := drop_succ_of_cons posThn allBytes a0 afterRest hThnDrop
                          by_cases h67 : a0 = 0x67
                          · subst h67
                            have hEls := ihOps allBytes afterRest (posThn + 1) true hDropA
                            cases hE : parseOpsSpannedFuel fuel (posThn + 1) afterRest true with
                            | error e => rw [hE] at hEls; simp [hE, hThnEq, hEls]
                            | ok eRes =>
                                rcases eRes with ⟨els, posEls, afterEls⟩
                                rw [hE] at hEls
                                obtain ⟨hElsEq, hElsDrop, hElsCS⟩ := hEls
                                cases afterEls with
                                | nil => simp [hE, hThnEq, hElsEq]
                                | cons e0 afterElsRest =>
                                    by_cases h68 : e0 = 0x68
                                    · subst h68
                                      obtain ⟨hDropE, _⟩ := drop_succ_of_cons posEls allBytes 0x68 afterElsRest hElsDrop
                                      simp [hE, hThnEq, hElsEq, stripSpannedOp, spannedOpCodeSepExact, hDropE, hThnCS, hElsCS]
                                    · simp [hE, h68, hThnEq, hElsEq]
                          · by_cases h68 : a0 = 0x68
                            · subst h68
                              rw [hThnEq]
                              exact ⟨rfl, hDropA, hThnCS⟩
                            · simp [h67, h68, hThnEq]
                · simp only [h63, ↓reduceIte]
                  by_cases h64 : b = 0x64
                  · subst h64; simp only [↓reduceIte]
                    have hThn := ihOps allBytes rest (pos + 1) true hDropTail
                    cases hT : parseOpsSpannedFuel fuel (pos + 1) rest true with
                    | error e => rw [hT] at hThn; dsimp only; rw [hThn]
                    | ok tRes =>
                        rcases tRes with ⟨thn, posThn, afterThn⟩
                        rw [hT] at hThn
                        obtain ⟨hThnEq, hThnDrop, hThnCS⟩ := hThn
                        dsimp only
                        cases afterThn with
                        | nil => rw [hThnEq]
                        | cons a0 afterRest =>
                            obtain ⟨hDropA, _⟩ := drop_succ_of_cons posThn allBytes a0 afterRest hThnDrop
                            by_cases h67 : a0 = 0x67
                            · subst h67
                              have hEls := ihOps allBytes afterRest (posThn + 1) true hDropA
                              cases hE : parseOpsSpannedFuel fuel (posThn + 1) afterRest true with
                              | error e => rw [hE] at hEls; simp [hE, hThnEq, hEls]
                              | ok eRes =>
                                  rcases eRes with ⟨els, posEls, afterEls⟩
                                  rw [hE] at hEls
                                  obtain ⟨hElsEq, hElsDrop, hElsCS⟩ := hEls
                                  cases afterEls with
                                  | nil => simp [hE, hThnEq, hElsEq]
                                  | cons e0 afterElsRest =>
                                      by_cases h68 : e0 = 0x68
                                      · subst h68
                                        obtain ⟨hDropE, _⟩ := drop_succ_of_cons posEls allBytes 0x68 afterElsRest hElsDrop
                                        simp [hE, hThnEq, hElsEq, stripSpannedOp, spannedOpCodeSepExact, hDropE, hThnCS, hElsCS]
                                      · simp [hE, h68, hThnEq, hElsEq]
                            · by_cases h68 : a0 = 0x68
                              · subst h68
                                rw [hThnEq]
                                exact ⟨rfl, hDropA, ⟨trivial, hThnCS⟩⟩
                              · simp [h67, h68, hThnEq]
                  · simp only [h64, ↓reduceIte]
                    cases h1 : Parse.parseStackOp1? b with
                    | none => rfl
                    | some op =>
                        refine ⟨rfl, hDropTail, ?_⟩
                        cases op with
                        | opcode name =>
                            by_cases hName : name = "OP_CODESEPARATOR"
                            · subst hName
                              have hb : b = 0xab := parseStackOp1?_codeSep_eq b h1
                              subst hb
                              show (if "OP_CODESEPARATOR" = "OP_CODESEPARATOR" then pos + 1 = pos + 1 ∧ allBytes[pos]? = some 0xab else True)
                              simp [hGetB]
                            · simp only [spannedOpCodeSepExact, hName, ↓reduceIte]
                        | _ => trivial
      · intro allBytes bytes pos stopAtElse hDrop
        cases bytes with
        | nil => exact ⟨rfl, hDrop, trivial⟩
        | cons b rest =>
            unfold parseOpsSpannedFuel Parse.parseOpsFuel
            by_cases hStop : stopAtElse ∧ (b = 0x67 ∨ b = 0x68)
            · simp only [hStop]
              exact ⟨rfl, hDrop, trivial⟩
            · simp only [hStop]
              have hFirst := ihOp allBytes (b :: rest) pos hDrop
              cases hF : parseStackOpSpannedFuel fuel pos (b :: rest) with
              | error e => rw [hF] at hFirst; simp [hFirst]
              | ok fRes =>
                  rcases fRes with ⟨sop, pos', rest'⟩
                  rw [hF] at hFirst
                  obtain ⟨hFEq, hFDrop, hFCS⟩ := hFirst
                  simp only [hFEq]
                  have hRest := ihOps allBytes rest' pos' stopAtElse hFDrop
                  cases hR : parseOpsSpannedFuel fuel pos' rest' stopAtElse with
                  | error e => rw [hR] at hRest; simp [hRest]
                  | ok rRes =>
                      rcases rRes with ⟨sops, pos'', tail⟩
                      rw [hR] at hRest
                      obtain ⟨hREq, hRDrop, hRCS⟩ := hRest
                      simp only [hREq]
                      exact ⟨rfl, hRDrop, ⟨hFCS, hRCS⟩⟩

/-- **Wave 61a Spanned-Parser Equivalence (`parseScriptWithOffsets_strip_eq_parseScript`):**
`parseScriptWithOffsets bs` fails with the EXACT same `ParseError` as `Parse.parseScript bs`,
and whenever it succeeds with `sops`, `Parse.parseScript bs = .ok (stripSpannedOps sops)` AND
every `OP_CODESEPARATOR` node in `sops` carries its exact raw byte span `[startOff, startOff + 1)`
pointing to byte `0xab` in `bs`! -/
theorem parseScriptWithOffsets_strip_and_codeSep_exact (bs : ByteArray) :
    match parseScriptWithOffsets bs with
    | .error e => Parse.parseScript bs = .error e
    | .ok sops =>
        Parse.parseScript bs = .ok (stripSpannedOps sops) ∧
        spannedOpsCodeSepExact bs.toList sops := by
  unfold parseScriptWithOffsets parseOpsSpanned Parse.parseScript Parse.parseOps
  have h := (parseFuel_spanned_equiv (bs.toList.length + 1)).2 bs.toList bs.toList 0 false (by simp)
  cases hP : parseOpsSpannedFuel (bs.toList.length + 1) 0 bs.toList false with
  | error e => rw [hP] at h; simp [h]
  | ok res =>
      rcases res with ⟨sops, pos', tail⟩
      rw [hP] at h
      obtain ⟨hEq, _, hCS⟩ := h
      simp only [hEq]
      cases tail with
      | nil => exact ⟨rfl, hCS⟩
      | cons b _ => rfl

/-- Helper recognizing `OP_RETURN` leaf ops without dependent match elaboration. -/
def isOpReturnOp : StackOp → Bool
  | .opcode "OP_RETURN" => true
  | _ => false

/-- Execute a `List SpannedOp` under full BSV consensus rules (`runBsvConsensusOpcode`), setting
`env.codeSepOffset := endOff` (exact BIP-143 post-separator raw byte offset `pos + 1`) on
`OP_CODESEPARATOR`, halting cleanly on post-Genesis `OP_RETURN` (including inside taken `OP_IF`),
and threading `env` through taken `OP_IF`/`OP_ELSE`/`OP_NOTIF` branches! -/
def runBsvConsensusSpannedOpsAux (env : BsvConsensusEnv) :
    List SpannedOp → StackState → EvalResult (StackState × BsvConsensusEnv)
  | [], s => .ok (s, env)
  | .ifOp thn els _ _ :: rest, s =>
      if env.halted then .ok (s, env)
      else
        match s.pop? with
        | none => .error (.unsupported "OP_IF: empty stack")
        | some (v, s') =>
            if env.flags.requireMinimalIf && !isMinimalIfVal v then
              .error (.typeError "MINIMALIF: non-minimal OP_IF condition")
            else
              match asBool? v with
              | some true =>
                  match runBsvConsensusSpannedOpsAux env thn s' with
                  | .error e => .error e
                  | .ok (s'', env'') =>
                      if env''.halted then .ok (s'', env'')
                      else runBsvConsensusSpannedOpsAux env'' rest s''
              | some false =>
                  match els with
                  | none => runBsvConsensusSpannedOpsAux env rest s'
                  | some elsB =>
                      match runBsvConsensusSpannedOpsAux env elsB s' with
                      | .error e => .error e
                      | .ok (s'', env'') =>
                          if env''.halted then .ok (s'', env'')
                          else runBsvConsensusSpannedOpsAux env'' rest s''
              | none => .error (.typeError "OP_IF: non-bool condition")
  | .leaf op _ endOff nonMinDepth nonMinPush :: rest, s =>
      if env.halted then .ok (s, env)
      else if env.flags.postGenesis && isOpReturnOp op then
        .ok (s, { env with halted := true })
      else if env.flags.requireMinimalNum && nonMinDepth then
        .error (.typeError "MINIMALDATA: non-minimal script number")
      else if env.flags.requireMinimalPush && nonMinPush then
        .error (.typeError "MINIMALDATA: non-minimal pushdata")
      else
        match stepBsvConsensusNonIf env op s with
        | .error e => .error e
        | .ok s' =>
            let env' :=
              match op with
              | .opcode "OP_CODESEPARATOR" => { env with codeSepOffset := endOff }
              | _ => env
            runBsvConsensusSpannedOpsAux env' rest s'
termination_by sops _ => sizeOf sops
decreasing_by
  all_goals
    simp_wf
    omega

/-- State-only projection of `runBsvConsensusSpannedOpsAux`. -/
def runBsvConsensusSpannedOps (env : BsvConsensusEnv) (sops : List SpannedOp) (s : StackState) :
    EvalResult StackState :=
  (runBsvConsensusSpannedOpsAux { env with halted := false } sops s).map Prod.fst

/-- **Wave 61a Concrete BIP-143 `SpendingTx` → `BsvConsensusEnv` Constructor:**
Computes the exact BIP-143 `scriptCode := fullLockingScript.extract byteOff fullLockingScript.size`
for any `OP_CODESEPARATOR` byte offset `byteOff` (including trailing `OP_RETURN <stateTail>` for
stateful contracts) and hashes the concrete BIP-143 preimage via `hash256`! -/
def bsvConsensusEnvOfSpendingTx
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat) (fullLockingScript : ByteArray)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (flags : BsvExecFlags := {}) : BsvConsensusEnv :=
  { flags := flags
    ecdsaVerify := ecdsaVerify
    computeSighash := fun byteOff sighashType =>
      let scriptCode := fullLockingScript.extract byteOff fullLockingScript.size
      (Bip143TxDerivation.txContextOfSpendingTx tx inputIdx scriptCode sighashType).map
        (fun ctx => ANF.Eval.Crypto.hash256 (TxContext.buildPreimage ctx))
    codeSepOffset := 0 }

/-- Wave 110 (Audit F4): Separate `BsvConsensusEnv` for evaluating an unlocking script (`scriptSig`)
under Chronicle (`nVersion > 1` non-push `scriptSig`): per `bitcoin-sv v1.2.3` `interpreter.cpp:1471-1486`,
`OP_CHECKSIG`/`OP_CHECKMULTISIG` inside `scriptSig` signs `unlockScript[codeSep..] ++ lockScript`. -/
def bsvConsensusEnvOfUnlockScript
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat)
    (unlockScript fullLockingScript : ByteArray)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (flags : BsvExecFlags := {}) : BsvConsensusEnv :=
  { flags := flags
    ecdsaVerify := ecdsaVerify
    computeSighash := fun byteOff sighashType =>
      let scriptCode := unlockScript.extract byteOff unlockScript.size ++ fullLockingScript
      (Bip143TxDerivation.txContextOfSpendingTx tx inputIdx scriptCode sighashType).map
        (fun ctx => ANF.Eval.Crypto.hash256 (TxContext.buildPreimage ctx))
    codeSepOffset := 0 }

/-- **Unified BSV Consensus Byte Interpreter (Waves 58, 61a & 66):**
Applies post-Genesis `OP_RETURN` splitting (when `env.flags.postGenesis = true`), parses the
resulting executable script prefix with `parseScriptWithOffsets` (preserving exact raw byte
offsets for every `OP_CODESEPARATOR` even inside `OP_IF`/`OP_ELSE`/`OP_NOTIF`), and evaluates
with `runBsvConsensusSpannedOps` (enforcing exact byte-offset `OP_CODESEPARATOR` slicing,
nested post-Genesis `OP_RETURN` halt, strict numeric `MINIMALDATA`, `SIGHASH_FORKID`,
BIP-146 `NULLFAIL`, and BIP-147 `NULLDUMMY`). -/
def runBsvConsensusBytes (env : BsvConsensusEnv) (scriptBytes : ByteArray) (s : StackState) :
    EvalResult StackState :=
  let execBytes := if env.flags.postGenesis then (splitTopLevelOpReturn scriptBytes).1 else scriptBytes
  match parseScriptWithOffsets execBytes with
  | .error e => .error (.unsupported s!"parse error: {repr e}")
  | .ok sops => runBsvConsensusSpannedOps env sops s

/-- Full `(StackState × BsvConsensusEnv)` byte-level execution helper (exposing final `codeSepOffset`). -/
def runBsvConsensusBytesWithEnv (env : BsvConsensusEnv) (scriptBytes : ByteArray) (s : StackState) :
    EvalResult (StackState × BsvConsensusEnv) :=
  let execBytes := if env.flags.postGenesis then (splitTopLevelOpReturn scriptBytes).1 else scriptBytes
  match parseScriptWithOffsets execBytes with
  | .error e => .error (.unsupported s!"parse error: {repr e}")
  | .ok sops => runBsvConsensusSpannedOpsAux { env with halted := false } sops s

/-! ## Part 2: Kernel Regression Theorems (Waves 58 & 61a) -/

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

/-- **Wave 61a Regression 5 (Byte-Exact Straight-Line `OP_CODESEPARATOR` Offset):**
In `0x61 0xab 0x51` (`OP_NOP OP_CODESEPARATOR OP_1`), `OP_CODESEPARATOR` sits at byte 1, so
`env.codeSepOffset` advances to exact byte offset `2` (NOT ordinal `1`!). -/
theorem codeSep_byteOffset_straightLine_exact :
    (match runBsvConsensusBytesWithEnv sampleConsensusEnv (ByteArray.mk #[0x61, 0xab, 0x51])
       { stack := [], altstack := [] } with
     | .ok (_, envFinal) => envFinal.codeSepOffset == 2
     | .error _ => false) = true := by
  decide +kernel

/-- **Wave 61a Regression 6 (`OP_CODESEPARATOR` Byte Offset Propagates Out of `OP_IF`/`OP_ELSE`):**
In `OP_1 OP_IF OP_NOP OP_CODESEPARATOR OP_ELSE OP_CODESEPARATOR OP_ENDIF OP_1`
(`51 63 61 ab 67 ab 68 51`), taking the then-branch sets `codeSepOffset = 4`, while taking the
else-branch (`00 63 61 ab 67 ab 68 51`) sets `codeSepOffset = 6`, and BOTH propagate past `OP_ENDIF`! -/
theorem codeSep_byteOffset_ifBranch_propagates :
    (match runBsvConsensusBytesWithEnv sampleConsensusEnv
             (ByteArray.mk #[0x51, 0x63, 0x61, 0xab, 0x67, 0xab, 0x68, 0x51])
             { stack := [], altstack := [] },
           runBsvConsensusBytesWithEnv sampleConsensusEnv
             (ByteArray.mk #[0x00, 0x63, 0x61, 0xab, 0x67, 0xab, 0x68, 0x51])
             { stack := [], altstack := [] } with
     | .ok (_, eThen), .ok (_, eElse) => eThen.codeSepOffset == 4 && eElse.codeSepOffset == 6
     | _, _ => false) = true := by
  decide +kernel

/-- **Wave 61a Regression 7 (`OP_NOTIF` Preserves Exact Raw Byte Offsets Across Swapped Branches):**
In `00 64 61 ab 67 ab 68 51` (`OP_0 OP_NOTIF OP_NOP OP_CODESEPARATOR OP_ELSE OP_CODESEPARATOR OP_ENDIF OP_1`),
`OP_NOTIF` enters its first textual branch (where `OP_CODESEPARATOR` is at byte 3 → `endOff = 4`),
even though `parseScript` swaps `thn`/`els` into `.ifOp els (some thn)`! -/
theorem codeSep_byteOffset_notif_exact :
    (match runBsvConsensusBytesWithEnv sampleConsensusEnv
             (ByteArray.mk #[0x00, 0x64, 0x61, 0xab, 0x67, 0xab, 0x68, 0x51])
             { stack := [], altstack := [] },
           runBsvConsensusBytesWithEnv sampleConsensusEnv
             (ByteArray.mk #[0x51, 0x64, 0x61, 0xab, 0x67, 0xab, 0x68, 0x51])
             { stack := [], altstack := [] } with
     | .ok (_, eFalse), .ok (_, eTrue) => eFalse.codeSepOffset == 4 && eTrue.codeSepOffset == 6
     | _, _ => false) = true := by
  decide +kernel

/-- **Wave 61a Regression 8 (Post-Genesis `OP_RETURN <stateTail>` + `bsvConsensusEnvOfSpendingTx`):**
In `OP_NOP OP_CODESEPARATOR OP_CHECKSIG OP_RETURN 0xde 0xad` (`61 ab ac 6a de ad`), execution stops
at `OP_RETURN`, `OP_CODESEPARATOR` sets `codeSepOffset = 2`, and `bsvConsensusEnvOfSpendingTx` slices
`scriptCode = #[0xac, 0x6a, 0xde, 0xad]` (including the trailing `OP_RETURN <stateTail>`)! -/
theorem codeSep_byteOffset_spendingTx_scriptCode_exact :
    let fullScript := ByteArray.mk #[0x61, 0xab, 0xac, 0x6a, 0xde, 0xad]
    let tx : Bip143TxDerivation.SpendingTx :=
      { version := 1
        inputs := [{ prevTxid := ByteArray.mk (Array.replicate 32 0x11), prevVout := 0,
                     prevSatoshis := 1000, sequence := 0xffffffff }]
        outputs := [{ satoshis := 500, lockingScript := ByteArray.mk #[0x51] }]
        locktime := 0 }
    let expectedScriptCode := ByteArray.mk #[0xac, 0x6a, 0xde, 0xad]
    let expectedSighash :=
      match Bip143TxDerivation.txContextOfSpendingTx tx 0 expectedScriptCode 0x41 with
      | some ctx => ANF.Eval.Crypto.hash256 (TxContext.buildPreimage ctx)
      | none => ByteArray.empty
    let env := bsvConsensusEnvOfSpendingTx tx 0 fullScript (fun _ _ sh => sh == expectedSighash)
    let initStack : StackState :=
      { stack := [.vBytes (ByteArray.mk #[0x02]), .vBytes (ByteArray.mk #[0x30, 0x41])], altstack := [] }
    scriptAcceptsClean (runBsvConsensusBytes env fullScript initStack) = true := by
  decide +kernel

/-- **Wave 66 Regression 9 (`OP_NUM2BIN` Accepts Non-Minimal `data`, Rejects Non-Minimal `size`):**
BSV C++ `interpreter.cpp:1741-1769` only requires `size` (top of stack) to be minimal; `data`
(second on stack) may be non-minimally padded (`02 11 00 51 80` accepts under `nVersion1`!),
while non-minimal `size` (`51 02 01 00 80`) is rejected! -/
theorem opNum2Bin_nonMinimalData_accepted_bsvConsensus :
    scriptAcceptsClean
      (runBsvConsensusBytes sampleConsensusEnv (ByteArray.mk #[0x02, 0x11, 0x00, 0x51, 0x80])
        { stack := [], altstack := [] }) = true := by
  decide +kernel

theorem opNum2Bin_nonMinimalSize_rejected_bsvConsensus :
    (match runBsvConsensusBytes sampleConsensusEnv (ByteArray.mk #[0x51, 0x02, 0x01, 0x00, 0x80])
       { stack := [], altstack := [] } with
     | .error (.typeError "MINIMALDATA: non-minimal script number") => true
     | _ => false) = true := by
  decide +kernel

/-- **Wave 66 Regression 10 (Non-Minimal Folded `OP_PICK` Depth Rejected under `nVersion1`):**
`51 52 02 01 00 79 77 77` (`OP_1 OP_2 <0x0100> OP_PICK OP_NIP OP_NIP`) is REJECTED under
`requireMinimalNum = true` (BSV C++ `interpreter.cpp:1006-1026`), matching strict BSV consensus,
and ACCEPTED under `nVersion2` (`requireMinimalNum = false`)! -/
theorem opPick_nonMinimalDepth_rejected_bsvConsensus :
    (match runBsvConsensusBytes sampleConsensusEnv
       (ByteArray.mk #[0x51, 0x52, 0x02, 0x01, 0x00, 0x79, 0x77, 0x77])
       { stack := [], altstack := [] } with
     | .error (.typeError "MINIMALDATA: non-minimal script number") => true
     | _ => false) = true := by
  decide +kernel

/-- **Wave 66 Regression 11 (Shift Output `[0x00]` Rejected by Numeric Opcode under `nVersion1`):**
`51 51 99 00 9c` (`OP_1 OP_1 OP_RSHIFT OP_0 OP_NUMEQUAL`) produces `[0x00]` (non-minimal zero)
which is REJECTED by `OP_NUMEQUAL` under `requireMinimalNum = true`! -/
theorem opRShift_zeroByte_numEqual_rejected_bsvConsensus :
    (match runBsvConsensusBytes sampleConsensusEnv
       (ByteArray.mk #[0x51, 0x51, 0x99, 0x00, 0x9c])
       { stack := [], altstack := [] } with
     | .error (.typeError "MINIMALDATA: non-minimal script number") => true
     | _ => false) = true := by
  decide +kernel

/-- **Wave 78B Regression 12 (Push-Opcode `SCRIPT_VERIFY_MINIMALDATA` on `01 01` & `4c 01 42`):**
Under `BsvExecFlags.nVersion1` (`requireMinimalPush = true`), non-minimal push opcodes `01 01`
(should be `OP_1`) and `4c 01 42` (should be `01 42`) are REJECTED at execution time, while
Chronicle `BsvExecFlags.nVersion2` (`requireMinimalPush = false`) accepts `01 01`! -/
theorem nonMinimalPush_01_01_rejected_nVersion1 :
    let envV1 : BsvConsensusEnv := { sampleConsensusEnv with flags := BsvExecFlags.nVersion1 }
    let envV2 : BsvConsensusEnv := { sampleConsensusEnv with flags := BsvExecFlags.nVersion2 }
    (match runBsvConsensusBytes envV1 (ByteArray.mk #[0x01, 0x01]) { stack := [], altstack := [] } with
     | .error (.typeError "MINIMALDATA: non-minimal pushdata") => true
     | _ => false) = true ∧
    (match runBsvConsensusBytes envV1 (ByteArray.mk #[0x4c, 0x01, 0x42]) { stack := [], altstack := [] } with
     | .error (.typeError "MINIMALDATA: non-minimal pushdata") => true
     | _ => false) = true ∧
    scriptAcceptsClean (runBsvConsensusBytes envV2 (ByteArray.mk #[0x01, 0x01]) { stack := [], altstack := [] }) = true := by
  decide +kernel

/-- **Wave 78B Regression 13 (Optional `SCRIPT_VERIFY_MINIMALIF` on `52 63 51 68`):**
Under `BsvExecFlags.strictAll` (`requireMinimalIf = true`), `OP_2 OP_IF OP_1 OP_ENDIF`
(`52 63 51 68`) is REJECTED with `MINIMALIF`, while BSV `nVersion1` (`requireMinimalIf = false`)
accepts it cleanly (matching BSV consensus). -/
theorem minimalIf_52_63_51_68_rejected_strictAll :
    let envStrict : BsvConsensusEnv := { sampleConsensusEnv with flags := BsvExecFlags.strictAll }
    let envV1 : BsvConsensusEnv := { sampleConsensusEnv with flags := BsvExecFlags.nVersion1 }
    (match runBsvConsensusBytes envStrict (ByteArray.mk #[0x52, 0x63, 0x51, 0x68]) { stack := [], altstack := [] } with
     | .error (.typeError "MINIMALIF: non-minimal OP_IF condition") => true
     | _ => false) = true ∧
    scriptAcceptsClean (runBsvConsensusBytes envV1 (ByteArray.mk #[0x52, 0x63, 0x51, 0x68]) { stack := [], altstack := [] }) = true := by
  decide +kernel

/-- **Wave 95 (Audit F6) Regression 14 (`OP_EQUAL` → `OP_BIN2NUM`, Chronicle v2 `NULLDUMMY`, BSV `CLEANSTACK`, `SIGPUSHONLY`):**
Kernel-verified regressions matching `bsvs` (`sv` + `teranode`) / `bitcoin-sv v1.2.3`:
1. `51` / `51 87 81` (`OP_1 OP_EQUAL OP_BIN2NUM`) accepts cleanly at `nVersion = 1` (`.vBool true` decodes to `1`).
2. `51` / `00 00 ae` (non-empty dummy in 0-of-0 `OP_CHECKMULTISIG`) is REJECTED at `nVersion = 1` and ACCEPTED at Chronicle `nVersion = 2`.
3. `51` / `6b 51` (non-empty altstack, 1 truthy item on main stack) is ACCEPTED by BSV `scriptAcceptsBsv true` at `nVersion = 1`, while stricter compiler `scriptAcceptsClean` rejects it.
4. `51` / `51` (2 items on main stack) is ACCEPTED by BSV `scriptAcceptsBsv false` at Chronicle `nVersion = 2`.
5. `51 51 93` (executable `OP_ADD` in scriptSig) is REJECTED by `checkSigPushOnlyBytes`. -/
theorem audit_f6_five_bsvs_regressions :
    let envV1 : BsvConsensusEnv := { sampleConsensusEnv with flags := BsvExecFlags.nVersion1 }
    let envV2 : BsvConsensusEnv := { sampleConsensusEnv with flags := BsvExecFlags.nVersion2 }
    let s1 : StackState := { stack := [.vBigint 1], altstack := [] }
    scriptAcceptsBsv true (runBsvConsensusBytes envV1 (ByteArray.mk #[0x51, 0x87, 0x81]) s1) = true ∧
    scriptAcceptsBsv true (runBsvConsensusBytes envV1 (ByteArray.mk #[0x00, 0x00, 0xae]) s1) = false ∧
    scriptAcceptsBsv false (runBsvConsensusBytes envV2 (ByteArray.mk #[0x00, 0x00, 0xae]) s1) = true ∧
    scriptAcceptsBsv true (runBsvConsensusBytes envV1 (ByteArray.mk #[0x6b, 0x51]) s1) = true ∧
    scriptAcceptsClean (runBsvConsensusBytes envV1 (ByteArray.mk #[0x6b, 0x51]) s1) = false ∧
    scriptAcceptsBsv false (runBsvConsensusBytes envV2 (ByteArray.mk #[0x51]) s1) = true ∧
    checkSigPushOnlyBytes (ByteArray.mk #[0x51, 0x51, 0x93]) = false := by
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
      ANF.Eval.Crypto.checkSigTx s.preimage sig pk = txBoundVerifyOneSig env sig pk ∧
      (env.flags.requireNullFail = true → sig.size = 0 ∨ txBoundVerifyOneSig env sig pk = true)) ∧
  (op = "OP_CHECKSIGVERIFY" →
    ∀ pk sig rest, s.stack = .vBytes pk :: .vBytes sig :: rest →
      ANF.Eval.Crypto.checkSigTx s.preimage sig pk = txBoundVerifyOneSig env sig pk) ∧
  ((op = "OP_CHECKMULTISIG" ∨ op = "OP_CHECKMULTISIGVERIFY") →
    runBsvConsensusMultiSig env (op == "OP_CHECKMULTISIGVERIFY") s = runOpcode op s)

/-- Trace-level predicate asserting that every `.opcode` executed along `runBsvConsensusSpannedOpsAux`
satisfies `OpcodeConsensusAligned` at the exact runtime state and exact byte-offset `codeSepOffset`
where it executes (including across taken `OP_IF`/`OP_ELSE`/`OP_NOTIF` branches). -/
def BsvConsensusSpannedTraceAligned (env : BsvConsensusEnv) : List SpannedOp → StackState → Prop
  | [], _ => True
  | .ifOp thn els _ _ :: rest, s =>
      match s.pop? with
      | some (v, s') =>
          (env.flags.requireMinimalIf = true → isMinimalIfVal v = true) ∧
          match asBool? v with
          | some true =>
              BsvConsensusSpannedTraceAligned env thn s' ∧
              match runBsvConsensusSpannedOpsAux env thn s' with
              | .ok (s'', env'') => BsvConsensusSpannedTraceAligned env'' rest s''
              | .error _ => True
          | some false =>
              match els with
              | none => BsvConsensusSpannedTraceAligned env rest s'
              | some elsB =>
                  BsvConsensusSpannedTraceAligned env elsB s' ∧
                  match runBsvConsensusSpannedOpsAux env elsB s' with
                  | .ok (s'', env'') => BsvConsensusSpannedTraceAligned env'' rest s''
                  | .error _ => True
          | none => True
      | none => True
  | .leaf op _ endOff nonMinDepth nonMinPush :: rest, s =>
      (env.flags.postGenesis = true → op ≠ .opcode "OP_RETURN") ∧
      (env.flags.requireMinimalNum = true → nonMinDepth = false) ∧
      (env.flags.requireMinimalPush = true → nonMinPush = false) ∧
      (match op with
       | .opcode code => OpcodeConsensusAligned env code s
       | .ifOp _ _ => False
       | _ => True) ∧
      match stepNonIf op s with
      | .ok s' =>
          let env' :=
            match op with
            | .opcode "OP_CODESEPARATOR" => { env with codeSepOffset := endOff }
            | _ => env
          BsvConsensusSpannedTraceAligned env' rest s'
      | .error _ => True
termination_by sops _ => sizeOf sops
decreasing_by
  all_goals
    simp_wf
    omega

theorem runBsvConsensusOpcode_eq_runOpcode (env : BsvConsensusEnv) (op : String) (s : StackState)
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
                        .ok ({ s with stack := rest }.push (.vBool (ANF.Eval.Crypto.checkSigTx s.preimage sig pk))) := by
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
                          if ANF.Eval.Crypto.checkSigTx s.preimage sig pk then .ok { s with stack := rest }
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

/-- **Waves 58 & 61a Core Equivalence (`runBsvConsensusSpannedOps_eq_runOps_of_aligned`):**
On any trace satisfying `BsvConsensusSpannedTraceAligned { env with halted := false } sops s`,
the strict BSV consensus VM `runBsvConsensusSpannedOps` (with exact byte-offset `OP_CODESEPARATOR`
tracking, nested post-Genesis `OP_RETURN`, & branch propagation) produces the **EXACT SAME**
`EvalResult StackState` as `runOps (stripSpannedOps sops) s`! -/
theorem runBsvConsensusSpannedOps_eq_runOps_of_aligned (env : BsvConsensusEnv) (sops : List SpannedOp)
    (s : StackState) (hAlign : BsvConsensusSpannedTraceAligned { env with halted := false } sops s) :
    runBsvConsensusSpannedOps env sops s = runOps (stripSpannedOps sops) s := by
  suffices h : ∀ (n : Nat) (env : BsvConsensusEnv) (sops : List SpannedOp) (s : StackState),
      sizeOf sops ≤ n → env.halted = false → BsvConsensusSpannedTraceAligned env sops s →
      (runBsvConsensusSpannedOpsAux env sops s).map Prod.fst = runOps (stripSpannedOps sops) s ∧
      (∀ s' env', runBsvConsensusSpannedOpsAux env sops s = .ok (s', env') → env'.halted = false) by
    exact (h (sizeOf sops) { env with halted := false } sops s (Nat.le_refl _) rfl hAlign).1
  intro n
  refine Nat.strongRecOn n fun n ih => ?_
  intro env sops s hSz hHalted hAlign
  cases sops with
  | nil =>
      refine ⟨by simp [runBsvConsensusSpannedOpsAux, stripSpannedOps, runOps, Except.map], ?_⟩
      intro s' env' hOk; simp [runBsvConsensusSpannedOpsAux] at hOk; rcases hOk with ⟨_, rfl⟩; exact hHalted
  | cons sop rest =>
      have hRestLt : sizeOf rest < n := by
        simp only [List.cons.sizeOf_spec] at hSz; omega
      cases sop with
      | ifOp thn els startOff endOff =>
          have hThnLt : sizeOf thn < n := by
            simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec] at hSz; omega
          unfold runBsvConsensusSpannedOpsAux
          simp only [hHalted, Bool.false_eq_true, ↓reduceIte]
          cases els with
          | none =>
              simp only [stripSpannedOps, stripSpannedOp, runOps]
              unfold BsvConsensusSpannedTraceAligned at hAlign
              cases hPop : s.pop? with
              | none =>
                  refine ⟨rfl, fun _ _ hOk => by cases hOk⟩
              | some pair =>
                  rcases pair with ⟨v, s'⟩
                  rw [hPop] at hAlign; dsimp only at hAlign
                  obtain ⟨hMinIf, hAlign⟩ := hAlign
                  have hMinIfGuard : (env.flags.requireMinimalIf && !isMinimalIfVal v) = false := by
                    cases hReq : env.flags.requireMinimalIf with
                    | false => rfl
                    | true => simp [hMinIf hReq]
                  simp only [hMinIfGuard, Bool.false_eq_true, ↓reduceIte]
                  cases hB : asBool? v with
                  | none => refine ⟨by simp [Except.map], fun _ _ hOk => by cases hOk⟩
                  | some b =>
                      rw [hB] at hAlign
                      cases b with
                      | true =>
                          dsimp only at hAlign
                          obtain ⟨hThnA, hAfterA⟩ := hAlign
                          have hThnIH := ih _ hThnLt env thn s' (Nat.le_refl _) hHalted hThnA
                          cases hThnR : runBsvConsensusSpannedOpsAux env thn s' with
                          | error e =>
                              have hThnEq := hThnIH.1
                              rw [hThnR] at hThnEq
                              simp only [Except.map] at hThnEq
                              refine ⟨by rw [← hThnEq]; rfl, fun _ _ hOk => by cases hOk⟩
                          | ok pair2 =>
                              rcases pair2 with ⟨s'', env''⟩
                              have hH2 : env''.halted = false := hThnIH.2 s'' env'' hThnR
                              have hThnEq := hThnIH.1
                              rw [hThnR] at hThnEq hAfterA
                              simp only [Except.map] at hThnEq
                              simp only [hH2, Bool.false_eq_true, ↓reduceIte]
                              rw [← hThnEq]
                              exact ih _ hRestLt env'' rest s'' (Nat.le_refl _) hH2 hAfterA
                      | false =>
                          dsimp only at hAlign
                          exact ih _ hRestLt env rest s' (Nat.le_refl _) hHalted hAlign
          | some elsB =>
              have hElsLt : sizeOf elsB < n := by
                simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec, Option.some.sizeOf_spec] at hSz
                omega
              simp only [stripSpannedOps, stripSpannedOp, runOps]
              unfold BsvConsensusSpannedTraceAligned at hAlign
              cases hPop : s.pop? with
              | none => refine ⟨rfl, fun _ _ hOk => by cases hOk⟩
              | some pair =>
                  rcases pair with ⟨v, s'⟩
                  rw [hPop] at hAlign; dsimp only at hAlign
                  obtain ⟨hMinIf, hAlign⟩ := hAlign
                  have hMinIfGuard : (env.flags.requireMinimalIf && !isMinimalIfVal v) = false := by
                    cases hReq : env.flags.requireMinimalIf with
                    | false => rfl
                    | true => simp [hMinIf hReq]
                  simp only [hMinIfGuard, Bool.false_eq_true, ↓reduceIte]
                  cases hB : asBool? v with
                  | none => refine ⟨by simp [Except.map], fun _ _ hOk => by cases hOk⟩
                  | some b =>
                      rw [hB] at hAlign
                      cases b with
                      | true =>
                          dsimp only at hAlign
                          obtain ⟨hThnA, hAfterA⟩ := hAlign
                          have hThnIH := ih _ hThnLt env thn s' (Nat.le_refl _) hHalted hThnA
                          cases hThnR : runBsvConsensusSpannedOpsAux env thn s' with
                          | error e =>
                              have hThnEq := hThnIH.1
                              rw [hThnR] at hThnEq
                              simp only [Except.map] at hThnEq
                              refine ⟨by rw [← hThnEq]; rfl, fun _ _ hOk => by cases hOk⟩
                          | ok pair2 =>
                              rcases pair2 with ⟨s'', env''⟩
                              have hH2 : env''.halted = false := hThnIH.2 s'' env'' hThnR
                              have hThnEq := hThnIH.1
                              rw [hThnR] at hThnEq hAfterA
                              simp only [Except.map] at hThnEq
                              simp only [hH2, Bool.false_eq_true, ↓reduceIte]
                              rw [← hThnEq]
                              exact ih _ hRestLt env'' rest s'' (Nat.le_refl _) hH2 hAfterA
                      | false =>
                          dsimp only at hAlign
                          obtain ⟨hElsA, hAfterA⟩ := hAlign
                          have hElsIH := ih _ hElsLt env elsB s' (Nat.le_refl _) hHalted hElsA
                          cases hElsR : runBsvConsensusSpannedOpsAux env elsB s' with
                          | error e =>
                              have hElsEq := hElsIH.1
                              rw [hElsR] at hElsEq
                              simp only [Except.map] at hElsEq
                              refine ⟨by rw [← hElsEq]; rfl, fun _ _ hOk => by cases hOk⟩
                          | ok pair2 =>
                              rcases pair2 with ⟨s'', env''⟩
                              have hH2 : env''.halted = false := hElsIH.2 s'' env'' hElsR
                              have hElsEq := hElsIH.1
                              rw [hElsR] at hElsEq hAfterA
                              simp only [Except.map] at hElsEq
                              simp only [hH2, Bool.false_eq_true, ↓reduceIte]
                              rw [← hElsEq]
                              exact ih _ hRestLt env'' rest s'' (Nat.le_refl _) hH2 hAfterA
      | leaf op startOff endOff nonMinDepth nonMinPush =>
          unfold runBsvConsensusSpannedOpsAux
          dsimp only [stripSpannedOps, stripSpannedOp]
          unfold BsvConsensusSpannedTraceAligned at hAlign
          obtain ⟨hNotOpRet, hNonMin, hNonMinPush, hOp, hRest⟩ := hAlign
          have hOpRetGuard : (env.flags.postGenesis && isOpReturnOp op) = false := by
            cases hPG : env.flags.postGenesis with
            | false => rfl
            | true =>
                have hNe := hNotOpRet hPG
                cases hO : op with
                | opcode c =>
                    by_cases hc : c = "OP_RETURN"
                    · subst hc; exact absurd hO hNe
                    · simp [isOpReturnOp, hc]
                | _ => rfl
          have hMinGuard : (env.flags.requireMinimalNum && nonMinDepth) = false := by
            cases hReq : env.flags.requireMinimalNum with
            | false => rfl
            | true => simp [hNonMin hReq]
          have hMinPushGuard : (env.flags.requireMinimalPush && nonMinPush) = false := by
            cases hReq : env.flags.requireMinimalPush with
            | false => rfl
            | true => simp [hNonMinPush hReq]
          simp only [hHalted, hOpRetGuard, hMinGuard, hMinPushGuard, Bool.false_eq_true, ↓reduceIte]
          cases op with
          | opcode code =>
              have hStep : stepBsvConsensusNonIf env (.opcode code) s = stepNonIf (.opcode code) s := by
                unfold stepBsvConsensusNonIf stepNonIf
                exact runBsvConsensusOpcode_eq_runOpcode env code s hOp
              rw [hStep]
              unfold runOps
              cases hR : stepNonIf (.opcode code) s with
              | error e => refine ⟨rfl, fun _ _ hOk => by cases hOk⟩
              | ok s' =>
                  dsimp only
                  rw [hR] at hRest
                  by_cases hc : code = "OP_CODESEPARATOR"
                  · subst hc
                    simpa [hHalted] using ih _ hRestLt { env with codeSepOffset := endOff } rest s' (Nat.le_refl _) hHalted hRest
                  · have hEnvEq : (match StackOp.opcode code with | .opcode "OP_CODESEPARATOR" => { env with codeSepOffset := endOff } | _ => env) = env := by
                      simp [hc]
                    have hEnvEq' : (match StackOp.opcode code with | .opcode "OP_CODESEPARATOR" => { env with codeSepOffset := endOff, halted := false } | _ => env) = env := by
                      simp [hc]
                    rw [hEnvEq] at hRest
                    rw [hEnvEq']
                    exact ih _ hRestLt env rest s' (Nat.le_refl _) hHalted hRest
          | ifOp _ _ =>
              exact False.elim hOp
          | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
          | placeholder _ _ | pushCodesepIndex | rawBytes _ =>
              dsimp only [stepBsvConsensusNonIf]
              unfold runOps
              cases hR : stepNonIf _ s with
              | error e => refine ⟨rfl, fun _ _ hOk => by cases hOk⟩
              | ok s' =>
                  rw [hR] at hRest
                  exact ih _ hRestLt env rest s' (Nat.le_refl _) hHalted hRest

/-- Byte-level trace alignment: whenever `parseScriptWithOffsets codeBytes = .ok sops`,
`BsvConsensusSpannedTraceAligned { env with halted := false } sops s`. -/
def BsvConsensusBytesAligned (env : BsvConsensusEnv) (codeBytes : ByteArray) (s : StackState) : Prop :=
  ∀ sops, parseScriptWithOffsets codeBytes = .ok sops →
    BsvConsensusSpannedTraceAligned { env with halted := false } sops s

/-- **Waves 58 & 61a Byte-Level Equivalence (including Post-Genesis `OP_RETURN <stateTail>`):**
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
  have hStrip := parseScriptWithOffsets_strip_and_codeSep_exact codeBytes
  cases hP : parseScriptWithOffsets codeBytes with
  | error e =>
      rw [hP] at hStrip
      rw [hStrip]
  | ok sops =>
      rw [hP] at hStrip
      rw [hStrip.1]
      exact runBsvConsensusSpannedOps_eq_runOps_of_aligned env sops s (hAlign sops hP)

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
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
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
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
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

/-- `runBsvConsensusSpannedOpsAux` never mutates `StackState.preimage` (Wave 67). -/
private theorem pop?_preimage_bcl {s s' : StackState} {v : Value}
    (h : s.pop? = some (v, s')) : s'.preimage = s.preimage := by
  cases s with | mk stk _ _ _ _ => cases stk with | nil => cases h | cons _ _ => cases h; rfl

private theorem popBytesN_preimage_bcl (msg : String) : ∀ (n : Nat) (s s' : StackState) (bs : List ByteArray),
    popBytesN msg n s = .ok (bs, s') → s'.preimage = s.preimage
  | 0, _, _, _, h => by cases h; rfl
  | n + 1, s, s', bs, h => by
      unfold popBytesN at h
      cases hP : s.pop? with | none => simp [hP] at h | some p =>
      rcases p with ⟨v, s1⟩; simp only [hP] at h
      cases hB : asBytes? v with | none => simp [hB] at h | some _ =>
      simp only [hB] at h
      cases hR : popBytesN msg n s1 with | error _ => simp [hR] at h | ok p2 =>
      rcases p2 with ⟨bs2, s2⟩; simp only [hR, Except.ok.injEq, Prod.mk.injEq] at h
      rcases h with ⟨_, rfl⟩
      exact (popBytesN_preimage_bcl msg n s1 s2 bs2 hR).trans (pop?_preimage_bcl hP)

private theorem parseCheckMultiSigFrameWithDummy_preimage {req : Bool} {s s' : StackState}
    {sigs pks : List ByteArray} {dummy : Value}
    (h : parseCheckMultiSigFrameWithDummy req s = .ok (sigs, pks, dummy, s')) :
    s'.preimage = s.preimage := by
  unfold parseCheckMultiSigFrameWithDummy at h
  cases h1 : s.pop? with | none => simp [h1] at h | some p1 =>
  rcases p1 with ⟨nVal, s1⟩; simp only [h1] at h
  by_cases hM1 : (req && !valueIsMinimalNum nVal) = true
  · simp [hM1] at h
  · simp only [hM1, Bool.false_eq_true, ↓reduceIte] at h
    cases h2 : asNonNegativeNatNum? nVal with | none => simp [h2] at h | some n =>
    simp only [h2] at h
    cases h3 : popBytesN "OP_CHECKMULTISIG pubkeys" n s1 with | error _ => simp [h3] at h | ok p2 =>
    rcases p2 with ⟨pksPop, s2⟩; simp only [h3] at h
    cases h4 : s2.pop? with | none => simp [h4] at h | some p3 =>
    rcases p3 with ⟨mVal, s3⟩; simp only [h4] at h
    by_cases hM2 : (req && !valueIsMinimalNum mVal) = true
    · simp [hM2] at h
    · simp only [hM2, Bool.false_eq_true, ↓reduceIte] at h
      cases h5 : asNonNegativeNatNum? mVal with | none => simp [h5] at h | some m =>
      simp only [h5] at h
      by_cases hGt : m > n
      · simp [hGt] at h
      · simp only [hGt, ↓reduceIte] at h
        cases h6 : popBytesN "OP_CHECKMULTISIG signatures" m s3 with | error _ => simp [h6] at h | ok p4 =>
        rcases p4 with ⟨sigsPop, s4⟩; simp only [h6] at h
        cases h7 : s4.pop? with | none => simp [h7] at h | some p5 =>
        rcases p5 with ⟨d, s5⟩; simp only [h7, Except.ok.injEq, Prod.mk.injEq] at h
        rcases h with ⟨_, _, _, rfl⟩
        exact (pop?_preimage_bcl h7).trans <|
          (popBytesN_preimage_bcl _ m s3 s4 sigsPop h6).trans <|
          (pop?_preimage_bcl h4).trans <|
          (popBytesN_preimage_bcl _ n s1 s2 pksPop h3).trans (pop?_preimage_bcl h1)

private theorem txBoundCheckSig_preimage {ev : ByteArray → ByteArray → ByteArray → Bool}
    {cs : Nat → UInt8 → Option ByteArray} {off : Nat} {fl : BsvExecFlags}
    {sig pk : ByteArray} {rest : List Value} {s s' : StackState}
    (h : txBoundCheckSig ev cs off fl sig pk rest s = .ok s') :
    s'.preimage = s.preimage := by
  unfold txBoundCheckSig at h
  by_cases h0 : (sig.size == 0) = true
  · simp only [h0, ↓reduceIte, Except.ok.injEq] at h; subst h; rfl
  · simp only [h0, Bool.false_eq_true, ↓reduceIte] at h
    by_cases hF : ((sig.get! (sig.size - 1) &&& 0x40) == 0) = true
    · simp only [hF, ↓reduceIte, Bool.false_eq_true] at h
      cases hNF : fl.requireNullFail <;> simp [hNF] at h
      subst h; rfl
    · simp only [hF, Bool.false_eq_true, ↓reduceIte] at h
      cases hSH : cs off (sig.get! (sig.size - 1)) with
      | none =>
          simp only [hSH, Bool.false_eq_true, ↓reduceIte] at h
          cases hNF : fl.requireNullFail <;> simp [hNF] at h
          subst h; rfl
      | some sh =>
          simp only [hSH] at h
          cases hEv : ev (sig.extract 0 (sig.size - 1)) pk sh with
          | true => simp only [hEv, ↓reduceIte, Except.ok.injEq] at h; subst h; rfl
          | false =>
              simp only [hEv, Bool.false_eq_true, ↓reduceIte] at h
              cases hNF : fl.requireNullFail <;> simp [hNF] at h
              subst h; rfl

theorem stepBsvConsensusNonIf_preserves_preimage (env : BsvConsensusEnv) (op : StackOp)
    (s s' : StackState) (h : stepBsvConsensusNonIf env op s = .ok s') :
    s'.preimage = s.preimage := by
  cases op with
  | opcode code =>
      unfold stepBsvConsensusNonIf runBsvConsensusOpcode at h
      by_cases hMin : (env.flags.requireMinimalNum && !topNumericOperandsMinimal (numericOperandCount code) s.stack) = true
      · simp [hMin] at h
      · simp only [hMin, Bool.false_eq_true, ↓reduceIte] at h
        by_cases h1 : (code == "OP_CHECKSIG") = true
        · simp only [h1, ↓reduceIte] at h
          cases hS : s.stack with
          | nil => rw [hS] at h; exact runOpcode_preserves_preimage code s s' h
          | cons v1 r1 =>
              cases v1 with
              | vBytes pk =>
                  cases r1 with
                  | nil => rw [hS] at h; exact runOpcode_preserves_preimage code s s' h
                  | cons v2 rest =>
                      cases v2 with
                      | vBytes sig => rw [hS] at h; exact txBoundCheckSig_preimage h
                      | _ => rw [hS] at h; exact runOpcode_preserves_preimage code s s' h
              | _ => rw [hS] at h; exact runOpcode_preserves_preimage code s s' h
        · simp only [h1, Bool.false_eq_true, ↓reduceIte] at h
          by_cases h2 : (code == "OP_CHECKSIGVERIFY") = true
          · simp only [h2, ↓reduceIte] at h
            cases hS : s.stack with
            | nil => rw [hS] at h; exact runOpcode_preserves_preimage code s s' h
            | cons v1 r1 =>
                cases v1 with
                | vBytes pk =>
                    cases r1 with
                    | nil => rw [hS] at h; exact runOpcode_preserves_preimage code s s' h
                    | cons v2 rest =>
                        cases v2 with
                        | vBytes sig =>
                            rw [hS] at h
                            cases hCS : txBoundCheckSig env.ecdsaVerify env.computeSighash env.codeSepOffset env.flags sig pk rest s with
                            | error _ => simp [hCS] at h
                            | ok s1 =>
                                simp only [hCS] at h
                                cases hP : s1.pop? with
                                | none => simp [hP] at h
                                | some p =>
                                    rcases p with ⟨vb, s2⟩; simp only [hP] at h
                                    cases vb with
                                    | vBool b =>
                                        cases b with
                                        | false => simp at h
                                        | true =>
                                            simp only [Except.ok.injEq] at h; subst h
                                            exact (pop?_preimage_bcl hP).trans (txBoundCheckSig_preimage hCS)
                                    | _ => simp at h
                        | _ => rw [hS] at h; exact runOpcode_preserves_preimage code s s' h
                | _ => rw [hS] at h; exact runOpcode_preserves_preimage code s s' h
          · simp only [h2, Bool.false_eq_true, ↓reduceIte] at h
            have hCMS : ∀ v, runBsvConsensusMultiSig env v s = .ok s' → s'.preimage = s.preimage := by
              intro v hM; unfold runBsvConsensusMultiSig at hM
              cases hFrm : parseCheckMultiSigFrameWithDummy env.flags.requireMinimalNum s with
              | error _ => simp [hFrm] at hM
              | ok tup =>
                  rcases tup with ⟨sigs, pks, dummy, sMid⟩; simp only [hFrm] at hM
                  split at hM
                  · cases hM
                  · split at hM
                    · cases v <;> (simp only [Bool.false_eq_true, ↓reduceIte, Except.ok.injEq] at hM; subst hM; show sMid.preimage = s.preimage; exact parseCheckMultiSigFrameWithDummy_preimage hFrm)
                    · split at hM
                      · cases hM
                      · split at hM
                        · cases hM
                        · simp only [Except.ok.injEq] at hM; subst hM; show sMid.preimage = s.preimage; exact parseCheckMultiSigFrameWithDummy_preimage hFrm
            by_cases h3 : (code == "OP_CHECKMULTISIG") = true
            · simp only [h3, ↓reduceIte] at h; exact hCMS false h
            · simp only [h3, Bool.false_eq_true, ↓reduceIte] at h
              by_cases h4 : (code == "OP_CHECKMULTISIGVERIFY") = true
              · simp only [h4, ↓reduceIte] at h; exact hCMS true h
              · simp only [h4, Bool.false_eq_true, ↓reduceIte] at h
                exact runOpcode_preserves_preimage code s s' h
  | _ => unfold stepBsvConsensusNonIf at h; exact stepNonIf_preserves_preimage _ s s' h

theorem runBsvConsensusSpannedOpsAux_preserves_preimage
    (env : BsvConsensusEnv) (sops : List SpannedOp) (s s' : StackState) (env' : BsvConsensusEnv)
    (h : runBsvConsensusSpannedOpsAux env sops s = .ok (s', env')) :
    s'.preimage = s.preimage := by
  suffices aux : ∀ (n : Nat) (env : BsvConsensusEnv) (sops : List SpannedOp)
      (s s' : StackState) (env' : BsvConsensusEnv),
      sizeOf sops ≤ n → runBsvConsensusSpannedOpsAux env sops s = .ok (s', env') →
      s'.preimage = s.preimage by
    exact aux (sizeOf sops) env sops s s' env' (Nat.le_refl _) h
  intro n
  refine Nat.strongRecOn n fun n ih => ?_
  intro env sops s s' env' hSz hRun
  cases sops with
  | nil => simp [runBsvConsensusSpannedOpsAux] at hRun; rcases hRun with ⟨rfl, _⟩; rfl
  | cons sop rest =>
      have hRestLt : sizeOf rest < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
      cases sop with
      | ifOp thn els _ _ =>
          have hThnLt : sizeOf thn < n := by simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec] at hSz; omega
          unfold runBsvConsensusSpannedOpsAux at hRun
          by_cases hH : env.halted = true
          · simp [hH] at hRun; rcases hRun with ⟨rfl, _⟩; rfl
          · simp only [hH, Bool.false_eq_true, ↓reduceIte] at hRun
            cases hP : s.pop? with | none => simp [hP] at hRun | some p =>
            rcases p with ⟨v, s1⟩; simp only [hP] at hRun
            by_cases hMI : (env.flags.requireMinimalIf && !isMinimalIfVal v) = true
            · simp [hMI] at hRun
            · simp only [hMI, Bool.false_eq_true, ↓reduceIte] at hRun
              cases hB : asBool? v with | none => simp [hB] at hRun | some b =>
              simp only [hB] at hRun
              cases b with
              | true =>
                  cases hT : runBsvConsensusSpannedOpsAux env thn s1 with
                  | error _ => simp [hT] at hRun
                  | ok p2 =>
                      rcases p2 with ⟨s2, env2⟩; simp only [hT] at hRun
                      have hPre2 := (ih _ hThnLt env thn s1 s2 env2 (Nat.le_refl _) hT).trans (pop?_preimage_bcl hP)
                      by_cases hH2 : env2.halted = true
                      · simp [hH2] at hRun; rcases hRun with ⟨rfl, _⟩; exact hPre2
                      · simp only [hH2, Bool.false_eq_true, ↓reduceIte] at hRun
                        exact (ih _ hRestLt env2 rest s2 s' env' (Nat.le_refl _) hRun).trans hPre2
              | false =>
                  cases els with
                  | none => exact (ih _ hRestLt env rest s1 s' env' (Nat.le_refl _) hRun).trans (pop?_preimage_bcl hP)
                  | some elsB =>
                      have hElsLt : sizeOf elsB < n := by
                        simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec, Option.some.sizeOf_spec] at hSz; omega
                      cases hE : runBsvConsensusSpannedOpsAux env elsB s1 with
                      | error _ => simp [hE] at hRun
                      | ok p2 =>
                          rcases p2 with ⟨s2, env2⟩; simp only [hE] at hRun
                          have hPre2 := (ih _ hElsLt env elsB s1 s2 env2 (Nat.le_refl _) hE).trans (pop?_preimage_bcl hP)
                          by_cases hH2 : env2.halted = true
                          · simp [hH2] at hRun; rcases hRun with ⟨rfl, _⟩; exact hPre2
                          · simp only [hH2, Bool.false_eq_true, ↓reduceIte] at hRun
                            exact (ih _ hRestLt env2 rest s2 s' env' (Nat.le_refl _) hRun).trans hPre2
      | leaf op _ endOff nonMinDepth nonMinPush =>
          unfold runBsvConsensusSpannedOpsAux at hRun
          by_cases hH : env.halted = true
          · simp [hH] at hRun; rcases hRun with ⟨rfl, _⟩; rfl
          · simp only [hH, Bool.false_eq_true, ↓reduceIte] at hRun
            by_cases hOR : (env.flags.postGenesis && isOpReturnOp op) = true
            · simp [hOR] at hRun; rcases hRun with ⟨rfl, _⟩; rfl
            · simp only [hOR, Bool.false_eq_true, ↓reduceIte] at hRun
              by_cases hNM : (env.flags.requireMinimalNum && nonMinDepth) = true
              · simp [hNM] at hRun
              · simp only [hNM, Bool.false_eq_true, ↓reduceIte] at hRun
                by_cases hNMP : (env.flags.requireMinimalPush && nonMinPush) = true
                · simp [hNMP] at hRun
                · simp only [hNMP, Bool.false_eq_true, ↓reduceIte] at hRun
                  cases hStep : stepBsvConsensusNonIf env op s with
                  | error _ => simp [hStep] at hRun
                  | ok s1 =>
                      simp only [hStep] at hRun
                      exact (ih _ hRestLt _ rest s1 s' env' (Nat.le_refl _) hRun).trans
                        (stepBsvConsensusNonIf_preserves_preimage env op s s1 hStep)

/-- Wave 106 (F4): Strict `bitcoin-sv v1.2.3` ordered `OP_CHECKMULTISIG` matching returning
`.error` on any strict encoding violation (pubkey format, missing FORKID, Chronicle bit,
invalid sighash base type, or non-DER integer) during matching (`interpreter.cpp:1601-1619`). -/
def txBoundMatchMultiSigStrict (env : BsvConsensusEnv) :
    List ByteArray → List ByteArray → EvalResult Bool
  | [], _ => .ok true
  | _ :: _, [] => .ok false
  | sig :: sigs, pk :: pks =>
      if sigs.length + 1 > pks.length + 1 then .ok false
      else
        match checkStrictSigAndPubKeyEnc sig pk with
        | .error e => .error e
        | .ok false => txBoundMatchMultiSigStrict env (sig :: sigs) pks
        | .ok true =>
            let derSig := sig.extract 0 (sig.size - 1)
            let sighashType := sig.get! (sig.size - 1)
            let matched :=
              match env.computeSighash env.codeSepOffset sighashType with
              | some sh => env.ecdsaVerify derSig pk sh
              | none => false
            if matched then txBoundMatchMultiSigStrict env sigs pks
            else txBoundMatchMultiSigStrict env (sig :: sigs) pks

/-- Wave 110 (Audit F4): Decode a non-negative 4-byte-bounded Bitcoin Script integer count
matching `bitcoin-sv v1.2.3` `CScriptNum(..., nMaxNumSize=4)` (`interpreter.cpp:1519-1536`). -/
def asNonNegativeNatNum4? (v : Value) : Option Nat :=
  match v with
  | .vBigint i =>
      if i < 0 || i > 2147483647 then none else some i.toNat
  | .vBool false => some 0
  | .vBool true => some 1
  | .vBytes bs | .vOpaque bs =>
      if bs.size > 4 then none
      else
        let n := Stack.decodeMinimalLE bs
        if n < 0 then none else some n.toNat
  | .vThis => none

/-- Wave 110 (Audit F4): Top-first `OP_CHECKMULTISIG` frame parser matching `bitcoin-sv v1.2.3`
`interpreter.cpp:1519-1564`:
1. Enforces 4-byte `CScriptNum` ceiling on key & sig counts (`asNonNegativeNatNum4?`) and
   pre-Genesis `n ≤ 20` limit.
2. Preserves **top-of-stack-first** traversal order (NO `.reverse`), so `txBoundMatchMultiSigStrict`
   visits the nearest (last-pushed) signature and public key FIRST and stops immediately on match
   or hard encoding error in exact node order! -/
def parseCheckMultiSigFrameWithDummyTopFirst (requireMinimal postGenesis : Bool) (s : StackState) :
    EvalResult (List ByteArray × List ByteArray × Value × StackState) :=
  match s.pop? with
  | none => .error (.unsupported "OP_CHECKMULTISIG: empty stack")
  | some (nVal, s1) =>
      if requireMinimal && !valueIsMinimalNum nVal then
        .error (.typeError "MINIMALDATA: non-minimal script number")
      else
        match asNonNegativeNatNum4? nVal with
        | none => .error (.typeError "OP_CHECKMULTISIG expects 4-byte non-negative pubkey count")
        | some n =>
            if !postGenesis && n > 20 then
              .error (.typeError "OP_CHECKMULTISIG pubkey count exceeds pre-Genesis limit (20)")
            else
              match popBytesN "OP_CHECKMULTISIG pubkeys" n s1 with
              | .error e => .error e
              | .ok (pubkeysPop, s2) =>
                  match s2.pop? with
                  | none => .error (.unsupported "OP_CHECKMULTISIG: missing signature count")
                  | some (mVal, s3) =>
                      if requireMinimal && !valueIsMinimalNum mVal then
                        .error (.typeError "MINIMALDATA: non-minimal script number")
                      else
                        match asNonNegativeNatNum4? mVal with
                        | none => .error (.typeError "OP_CHECKMULTISIG expects 4-byte non-negative signature count")
                        | some m =>
                            if m > n then
                              .error (.typeError "OP_CHECKMULTISIG signature count exceeds pubkey count")
                            else
                              match popBytesN "OP_CHECKMULTISIG signatures" m s3 with
                              | .error e => .error e
                              | .ok (sigsPop, s4) =>
                                  match s4.pop? with
                                  | none => .error (.unsupported "OP_CHECKMULTISIG: missing dummy")
                                  | some (dummy, s5) => .ok (sigsPop, pubkeysPop, dummy, s5)

/-- Wave 106 + Wave 110 (F4 + F8): Strict `OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY` enforcing
exact `bitcoin-sv v1.2.3` top-first traversal order, 4-byte count bounds, `SCRIPT_VERIFY_STRICTENC`
error propagation, `NULLDUMMY`, `MINIMALDATA`, and `NULLFAIL`. -/
def runBsvConsensusMultiSigStrict (env : BsvConsensusEnv) (verifyOnly : Bool) (s : StackState) :
    EvalResult StackState :=
  match parseCheckMultiSigFrameWithDummyTopFirst env.flags.requireMinimalNum env.flags.postGenesis s with
  | .error e => .error e
  | .ok (sigs, pubkeys, dummy, s') =>
      if env.flags.requireNullDummy && !isNullDummyVal dummy then
        .error .assertFailed
      else
        match txBoundMatchMultiSigStrict env sigs pubkeys with
        | .error e => .error e
        | .ok true =>
            if verifyOnly then .ok s' else .ok (s'.push (.vBool true))
        | .ok false =>
            if env.flags.requireNullFail && sigs.any (fun sig => sig.size != 0) then
              .error .assertFailed
            else if verifyOnly then
              .error .assertFailed
            else
              .ok (s'.push (.vBool false))

/-- Wave 106 (F4 + F8): Strict `bitcoin-sv v1.2.3` opcode evaluator using the unified `BsvExecFlags`
profile (`utxoChronicleEra` gate for `OP_2MUL`/`OP_2DIV`, `requireStrictEnc` error propagation,
wire-byte conversion via `asBytesNum?` on `OP_CHECKSIG*` eliminating external `authBackend`
fallbacks even for `OP_0` = `.vBigint 0` empty signatures, and byte-encoded multisig counts ≥ 17). -/
def runBsvConsensusOpcodeStrict (env : BsvConsensusEnv) (op : String) (s : StackState) :
    EvalResult StackState :=
  if !env.flags.utxoChronicleEra && (op == "OP_2MUL" || op == "OP_2DIV") then
    .error (.unsupported s!"{op} disabled on pre-Chronicle UTXO")
  else if env.flags.requireMinimalNum && !topNumericOperandsMinimal (numericOperandCount op) s.stack then
    .error (.typeError "MINIMALDATA: non-minimal script number")
  else if op == "OP_CHECKSIG" then
    match s.stack with
    | vPk :: vSig :: rest =>
        match asBytesNum? vPk, asBytesNum? vSig with
        | some pk, some sig =>
            if env.flags.requireStrictEnc then
              txBoundCheckSigStrict env.ecdsaVerify env.computeSighash env.codeSepOffset env.flags sig pk rest s
            else
              txBoundCheckSig env.ecdsaVerify env.computeSighash env.codeSepOffset env.flags sig pk rest s
        | _, _ => .error (.typeError "OP_CHECKSIG expects byte-encodable operands")
    | _ => .error (.unsupported "OP_CHECKSIG: stack underflow")
  else if op == "OP_CHECKSIGVERIFY" then
    match s.stack with
    | vPk :: vSig :: rest =>
        match asBytesNum? vPk, asBytesNum? vSig with
        | some pk, some sig =>
            let res :=
              if env.flags.requireStrictEnc then
                txBoundCheckSigStrict env.ecdsaVerify env.computeSighash env.codeSepOffset env.flags sig pk rest s
              else
                txBoundCheckSig env.ecdsaVerify env.computeSighash env.codeSepOffset env.flags sig pk rest s
            match res with
            | .error e => .error e
            | .ok s1 =>
                match s1.pop? with
                | some (.vBool true, s2) => .ok s2
                | _ => .error .assertFailed
        | _, _ => .error (.typeError "OP_CHECKSIGVERIFY expects byte-encodable operands")
    | _ => .error (.unsupported "OP_CHECKSIGVERIFY: stack underflow")
  else if op == "OP_CHECKMULTISIG" then
    if env.flags.requireStrictEnc then runBsvConsensusMultiSigStrict env false s
    else runBsvConsensusMultiSig env false s
  else if op == "OP_CHECKMULTISIGVERIFY" then
    if env.flags.requireStrictEnc then runBsvConsensusMultiSigStrict env true s
    else runBsvConsensusMultiSig env true s
  else if op == "OP_NUM2BIN" then
    match s.stack with
    | sz :: _ :: _ =>
        match asNum? sz with
        | some target =>
            if target > 2147483647 then
              .error (.typeError "OP_NUM2BIN expects size in [0, 2^31 - 1]")
            else runOpcode op s
        | none => runOpcode op s
    | _ => runOpcode op s
  else
    runOpcode op s

def stepBsvConsensusNonIfStrict (env : BsvConsensusEnv) (op : StackOp) (s : StackState) :
    EvalResult StackState :=
  match op with
  | .opcode code => runBsvConsensusOpcodeStrict env code s
  | _ => stepNonIf op s

def runBsvConsensusSpannedOpsStrictAux (env : BsvConsensusEnv) :
    List SpannedOp → StackState → EvalResult (StackState × BsvConsensusEnv)
  | [], s => .ok (s, env)
  | .leaf op _ endOff nonMinDepth nonMinPush :: rest, s =>
      if env.halted then .ok (s, env)
      else if env.flags.postGenesis && isOpReturnOp op then
        .ok (s, { env with halted := true })
      else if env.flags.requireMinimalNum && nonMinDepth then
        .error (.typeError "MINIMALDATA: non-minimal script number")
      else if env.flags.requireMinimalPush && nonMinPush then
        .error (.typeError "MINIMALDATA: non-minimal pushdata")
      else
        match stepBsvConsensusNonIfStrict env op s with
        | .error e => .error e
        | .ok s' =>
            let env' :=
              match op with
              | .opcode "OP_CODESEPARATOR" => { env with codeSepOffset := endOff }
              | _ => env
            runBsvConsensusSpannedOpsStrictAux env' rest s'
  | .ifOp thn els _ _ :: rest, s =>
      if env.halted then .ok (s, env)
      else
        match s.pop? with
        | none => .error (.unsupported "OP_IF: empty stack")
        | some (v, s') =>
            if env.flags.requireMinimalIf && !isMinimalIfVal v then
              .error (.typeError "MINIMALIF: non-minimal OP_IF condition")
            else
              match asBool? v with
              | none => .error (.typeError "OP_IF: non-bool condition")
              | some true =>
                  match runBsvConsensusSpannedOpsStrictAux env thn s' with
                  | .error e => .error e
                  | .ok (s'', env'') =>
                      if env''.halted then .ok (s'', env'')
                      else runBsvConsensusSpannedOpsStrictAux env'' rest s''
              | some false =>
                  match els with
                  | none => runBsvConsensusSpannedOpsStrictAux env rest s'
                  | some elsB =>
                      match runBsvConsensusSpannedOpsStrictAux env elsB s' with
                      | .error e => .error e
                      | .ok (s'', env'') =>
                          if env''.halted then .ok (s'', env'')
                          else runBsvConsensusSpannedOpsStrictAux env'' rest s''
termination_by sops _ => sizeOf sops
decreasing_by
  all_goals
    simp_wf
    omega

/-- Wave 106 (F4 + F8): Full strict `bitcoin-sv v1.2.3` byte-level script evaluator using the
unified `BsvExecFlags` profile (`utxoChronicleEra`, `requireStrictEnc`, wire `OP_0` sig handling,
multisig count ≥ 17, `NUM2BIN` 32-bit ceiling). -/
def runBsvConsensusBytesStrict (env : BsvConsensusEnv) (scriptBytes : ByteArray) (s : StackState) :
    EvalResult StackState :=
  let codeBytes :=
    if env.flags.postGenesis then (splitTopLevelOpReturn scriptBytes).1
    else scriptBytes
  match parseScriptWithOffsets codeBytes with
  | .error e => .error (.unsupported s!"parse error: {reprStr e}")
  | .ok sops =>
      match runBsvConsensusSpannedOpsStrictAux { env with halted := false } sops s with
      | .error e => .error e
      | .ok (s', _) => .ok s'

/-- Wave 106 (F4): On an `OP_0`-encoded empty signature (`.vBigint 0`) with a valid compressed
public key, `runBsvConsensusOpcodeStrict` pushes `.vBool false` deterministically with ZERO
fallback to the external `authBackend` stub! -/
theorem runBsvConsensusOpcodeStrict_checkSig_op0_empty_no_oracle_fallback
    (env : BsvConsensusEnv) (pk : ByteArray) (rest : List Value) (s : StackState)
    (hStrict : env.flags.requireStrictEnc = true)
    (hPk : isValidPubKeyEncoding pk = true)
    (hStk : s.stack = .vBytes pk :: .vBigint 0 :: rest) :
    runBsvConsensusOpcodeStrict env "OP_CHECKSIG" s =
      .ok ({ s with stack := rest }.push (.vBool false)) := by
  unfold runBsvConsensusOpcodeStrict
  have hNum0 : numericOperandCount "OP_CHECKSIG" = 0 := rfl
  simp only [hNum0, topNumericOperandsMinimal, Bool.not_true, Bool.and_false,
    Bool.false_eq_true, ↓reduceIte, hStk, asBytesNum?_vBytes, asBytesNum?_vBigint,
    encodeMinimalLE_zero, hStrict]
  unfold txBoundCheckSigStrict checkStrictSigAndPubKeyEnc
  simp [hPk]

/-- Wave 106 (F8): `OP_2MUL` is rejected on pre-Chronicle UTXOs (`utxoChronicleEra = false`),
independent of the spending transaction's `nVersion`. -/
theorem runBsvConsensusOpcodeStrict_2mul_rejected_preChronicle_utxo
    (env : BsvConsensusEnv) (s : StackState)
    (hPre : env.flags.utxoChronicleEra = false) :
    runBsvConsensusOpcodeStrict env "OP_2MUL" s =
      .error (.unsupported "OP_2MUL disabled on pre-Chronicle UTXO") := by
  unfold runBsvConsensusOpcodeStrict
  simp [hPre]
  rfl

/-- Wave 106 (F8): `parseCheckMultiSigFrameWithDummy` accepts a minimally pushed count `17`
represented as `.vBytes #[0x11]` (whereas `asNonNegativeNat?` previously rejected counts ≥ 17!). -/
theorem parseCheckMultiSigFrameWithDummy_accepts_count_17_vBytes :
    let pks := List.replicate 17 (Value.vBytes (ByteArray.mk #[0x02]))
    let stk := Value.vBytes (ByteArray.mk #[0x11]) :: pks ++ [Value.vBigint 0, Value.vBigint 0]
    (parseCheckMultiSigFrameWithDummy true { stack := stk }).isOk = true := by
  decide +kernel

/-- Wave 106 (F8): `OP_NUM2BIN` enforces `bitcoin-sv v1.2.3`'s signed 32-bit size ceiling (`2^31 - 1`). -/
theorem opNum2Bin_rejects_over_int32_max (env : BsvConsensusEnv)
    (hEra : env.flags.utxoChronicleEra = true)
    (hNoMin : env.flags.requireMinimalNum = false) :
    runBsvConsensusOpcodeStrict env "OP_NUM2BIN" { stack := [.vBigint 2147483648, .vBigint 1] } =
      .error (.typeError "OP_NUM2BIN expects size in [0, 2^31 - 1]") := by
  unfold runBsvConsensusOpcodeStrict
  simp [hEra, hNoMin, asNum?, asInt?]

/-- Wave 110 (Audit F4): Concrete proof that `runBsvConsensusMultiSigStrict` traverses pubkeys
TOP-FIRST (matching `bitcoin-sv v1.2.3` `interpreter.cpp:1538-1633`):
- With stack `[n=2, goodKey (top), badKey (bottom), m=1, validSig, dummy=0]`, the nearest key
  `goodKey` matches `validSig` and exits immediately with `.ok [true]` BEFORE reaching `badKey`.
- With stack `[n=2, badKey (top), goodKey (bottom), m=1, validSig, dummy=0]`, the nearest key
  `badKey` is checked FIRST and aborts with `STRICTENC: invalid public key encoding`. -/
theorem runBsvConsensusMultiSigStrict_topFirst_order_exact :
    let goodKey := ByteArray.mk (#[0x02] ++ Array.replicate 32 0x11)
    let badKey  := ByteArray.mk #[0x99, 0x88]
    let validDerSig := ByteArray.mk #[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x41]
    let env : BsvConsensusEnv :=
      { flags := BsvExecFlags.forBsvProfile true true false 1
        ecdsaVerify := fun _ pk _ => pk.size == 33
        computeSighash := fun _ _ => some (ByteArray.mk (Array.replicate 32 0xaa)) }
    let stkGoodTop : List Value :=
      [.vBigint 2, .vBytes goodKey, .vBytes badKey, .vBigint 1, .vBytes validDerSig, .vBigint 0]
    let stkBadTop : List Value :=
      [.vBigint 2, .vBytes badKey, .vBytes goodKey, .vBigint 1, .vBytes validDerSig, .vBigint 0]
    runBsvConsensusMultiSigStrict env false { stack := stkGoodTop } = .ok { stack := [.vBool true] } ∧
    runBsvConsensusMultiSigStrict env false { stack := stkBadTop } =
      .error (.typeError "STRICTENC: invalid public key encoding") := by
  dsimp only
  have hPkGood : isValidPubKeyEncoding (ByteArray.mk (#[0x02] ++ Array.replicate 32 0x11)) = true := by
    decide +kernel
  have hPkBad : isValidPubKeyEncoding (ByteArray.mk #[0x99, 0x88]) = false := by
    decide +kernel
  have hGoodSz : (ByteArray.mk (#[0x02] ++ Array.replicate 32 0x11)).size = 33 := by
    decide +kernel
  have hDer : isValidDerSigEncoding
      ((ByteArray.mk #[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x41]).extract 0 8) = true := by
    decide +kernel
  have hChkGood : checkStrictSigAndPubKeyEnc
      (ByteArray.mk #[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x41])
      (ByteArray.mk (#[0x02] ++ Array.replicate 32 0x11)) = .ok true := by
    unfold checkStrictSigAndPubKeyEnc
    have hSz9 : (ByteArray.mk #[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x41]).size = 9 := rfl
    have hLast : (ByteArray.mk #[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x41]).get! 8 = 0x41 := rfl
    simp [hPkGood, hSz9, hLast, hDer]
    rfl
  constructor
  · unfold runBsvConsensusMultiSigStrict parseCheckMultiSigFrameWithDummyTopFirst
      txBoundMatchMultiSigStrict
    simp [BsvExecFlags.forBsvProfile, valueIsMinimalNum, asNonNegativeNatNum4?, popBytesN,
      StackState.pop?, asBytes?, isNullDummyVal, hChkGood, hGoodSz,
      txBoundMatchMultiSigStrict, StackState.push]
  · unfold runBsvConsensusMultiSigStrict parseCheckMultiSigFrameWithDummyTopFirst
      txBoundMatchMultiSigStrict checkStrictSigAndPubKeyEnc
    simp [BsvExecFlags.forBsvProfile, valueIsMinimalNum, asNonNegativeNatNum4?, popBytesN,
      StackState.pop?, asBytes?, isNullDummyVal, hPkBad]

/-- Wave 110 (Audit F4): 5-byte multisig count (`> 4`-byte `CScriptNum`) is PROVABLY rejected
by `parseCheckMultiSigFrameWithDummyTopFirst`. -/
theorem parseCheckMultiSigFrameWithDummyTopFirst_rejects_5byte_count :
    let bigCount := ByteArray.mk #[0x01, 0x00, 0x00, 0x00, 0x01]
    (parseCheckMultiSigFrameWithDummyTopFirst false true { stack := [.vBytes bigCount] }).isOk = false := by
  decide +kernel

/-! ### Wave 111A (Audit F3 + F5): General Strict-VM Transfer Theorem (`runBsvConsensusBytesStrict` ↔ `runBsvConsensusBytes` ↔ `runParsedBytes`)

Connects the compiler-proof evaluator (`runBsvConsensusBytes` / `runParsedBytes`) directly to the
strict node evaluator (`runBsvConsensusBytesStrict`) executed by `runarVerify --verify-spend`! -/

/-- Exact per-opcode condition under which `runBsvConsensusOpcodeStrict env op s = runBsvConsensusOpcode env op s`. -/
def BsvStrictOpcodeAligned (env : BsvConsensusEnv) (op : String) (s : StackState) : Prop :=
  runBsvConsensusOpcodeStrict env op s = runBsvConsensusOpcode env op s

/-- For any non-sig opcode on a Chronicle UTXO (`utxoChronicleEra = true`) whose `OP_NUM2BIN`
target size is within `bitcoin-sv v1.2.3`'s 32-bit ceiling, `BsvStrictOpcodeAligned` holds
automatically! -/
theorem bsvStrictOpcodeAligned_of_nonSig
    (env : BsvConsensusEnv) (op : String) (s : StackState)
    (hEra : (op == "OP_2MUL" || op == "OP_2DIV") = true → env.flags.utxoChronicleEra = true)
    (hNotSig : op ≠ "OP_CHECKSIG" ∧ op ≠ "OP_CHECKSIGVERIFY" ∧
               op ≠ "OP_CHECKMULTISIG" ∧ op ≠ "OP_CHECKMULTISIGVERIFY")
    (hNum2Bin : op = "OP_NUM2BIN" →
      match s.stack with
      | sz :: _ :: _ => match asNum? sz with | some t => t ≤ 2147483647 | none => True
      | _ => True) :
    BsvStrictOpcodeAligned env op s := by
  unfold BsvStrictOpcodeAligned runBsvConsensusOpcodeStrict runBsvConsensusOpcode
  have hEraGuard : (!env.flags.utxoChronicleEra && (op == "OP_2MUL" || op == "OP_2DIV")) = false := by
    cases hOp2 : (op == "OP_2MUL" || op == "OP_2DIV") with
    | false => simp
    | true => rw [hEra hOp2]; rfl
  simp only [hEraGuard, Bool.false_eq_true, ↓reduceIte]
  by_cases hMin : (env.flags.requireMinimalNum && !topNumericOperandsMinimal (numericOperandCount op) s.stack) = true
  · simp [hMin]
  · simp only [hMin, Bool.false_eq_true, ↓reduceIte]
    have h1 : (op == "OP_CHECKSIG") = false := beq_false_of_ne hNotSig.1
    have h2 : (op == "OP_CHECKSIGVERIFY") = false := beq_false_of_ne hNotSig.2.1
    have h3 : (op == "OP_CHECKMULTISIG") = false := beq_false_of_ne hNotSig.2.2.1
    have h4 : (op == "OP_CHECKMULTISIGVERIFY") = false := beq_false_of_ne hNotSig.2.2.2
    simp only [h1, h2, h3, h4, Bool.false_eq_true, ↓reduceIte]
    by_cases hN2B : op = "OP_NUM2BIN"
    · subst hN2B
      simp only [beq_self_eq_true, ↓reduceIte]
      have hBound := hNum2Bin rfl
      cases hStk : s.stack with
      | nil => rfl
      | cons sz rest =>
          cases rest with
          | nil => rfl
          | cons d rest' =>
              rw [hStk] at hBound
              dsimp only at hBound ⊢
              cases hA : asNum? sz with
              | none => rfl
              | some t =>
                  rw [hA] at hBound
                  have hNotGt : ¬(t > 2147483647) := by omega
                  simp [hNotGt]
    · have hN2BF : (op == "OP_NUM2BIN") = false := beq_false_of_ne hN2B
      simp [hN2BF]

/-- Trace-level strict-VM alignment along the spanned execution trace of `sops`. -/
def BsvStrictSpannedTraceAligned (env : BsvConsensusEnv) : List SpannedOp → StackState → Prop
  | [], _ => True
  | .leaf op _ endOff nonMinDepth nonMinPush :: rest, s =>
      if env.halted then True
      else if env.flags.postGenesis && isOpReturnOp op then True
      else if env.flags.requireMinimalNum && nonMinDepth then True
      else if env.flags.requireMinimalPush && nonMinPush then True
      else
        (match op with | .opcode code => BsvStrictOpcodeAligned env code s | _ => True) ∧
        (match stepBsvConsensusNonIf env op s with
         | .error _ => True
         | .ok s1 =>
             let env1 := match op with
               | .opcode "OP_CODESEPARATOR" => { env with codeSepOffset := endOff }
               | _ => env
             BsvStrictSpannedTraceAligned env1 rest s1)
  | .ifOp thnB els? _ _ :: rest, s =>
      if env.halted then True
      else
        match s.pop? with
        | none => True
        | some (condVal, s') =>
            if env.flags.requireMinimalIf && !isMinimalIfVal condVal then True
            else
              match asBool? condVal with
              | none => True
              | some true =>
                  BsvStrictSpannedTraceAligned env thnB s' ∧
                  (match runBsvConsensusSpannedOpsAux env thnB s' with
                   | .error _ => True
                   | .ok (s'', env'') =>
                       if env''.halted then True else BsvStrictSpannedTraceAligned env'' rest s'')
              | some false =>
                  match els? with
                  | none => BsvStrictSpannedTraceAligned env rest s'
                  | some elsB =>
                      BsvStrictSpannedTraceAligned env elsB s' ∧
                      (match runBsvConsensusSpannedOpsAux env elsB s' with
                       | .error _ => True
                       | .ok (s'', env'') =>
                           if env''.halted then True else BsvStrictSpannedTraceAligned env'' rest s'')
termination_by sops _ => sizeOf sops
decreasing_by
  all_goals
    simp_wf
    omega

/-- **Wave 111A Strict-VM Spanned-Op Transfer Theorem:**
Whenever `BsvStrictSpannedTraceAligned env sops s` holds, `runBsvConsensusSpannedOpsStrictAux`
and `runBsvConsensusSpannedOpsAux` produce the **EXACT SAME** result `(StackState × BsvConsensusEnv)`! -/
theorem runBsvConsensusSpannedOpsStrictAux_eq_aux
    (env : BsvConsensusEnv) (sops : List SpannedOp) (s : StackState)
    (hAlign : BsvStrictSpannedTraceAligned env sops s) :
    runBsvConsensusSpannedOpsStrictAux env sops s = runBsvConsensusSpannedOpsAux env sops s := by
  suffices h : ∀ (n : Nat) (env : BsvConsensusEnv) (sops : List SpannedOp) (s : StackState),
      sizeOf sops ≤ n →
      BsvStrictSpannedTraceAligned env sops s →
      runBsvConsensusSpannedOpsStrictAux env sops s = runBsvConsensusSpannedOpsAux env sops s from
    h (sizeOf sops) env sops s (Nat.le_refl _) hAlign
  intro n
  refine Nat.strongRecOn n fun n ih => ?_
  intro env sops s hSz hA
  cases sops with
  | nil =>
      rw [runBsvConsensusSpannedOpsStrictAux.eq_def, runBsvConsensusSpannedOpsAux.eq_def]
  | cons hd rest =>
      have hRestLt : sizeOf rest < n := by
        simp only [List.cons.sizeOf_spec] at hSz; omega
      cases hd with
      | leaf op startOff endOff nonMinDepth nonMinPush =>
          rw [runBsvConsensusSpannedOpsStrictAux.eq_def, runBsvConsensusSpannedOpsAux.eq_def]
          unfold BsvStrictSpannedTraceAligned at hA
          by_cases hH : env.halted = true
          · simp [hH]
          · simp only [hH, Bool.false_eq_true, ↓reduceIte] at hA ⊢
            by_cases hRet : (env.flags.postGenesis && isOpReturnOp op) = true
            · simp [hRet]
            · simp only [hRet, Bool.false_eq_true, ↓reduceIte] at hA ⊢
              by_cases hMinD : (env.flags.requireMinimalNum && nonMinDepth) = true
              · simp [hMinD]
              · simp only [hMinD, Bool.false_eq_true, ↓reduceIte] at hA ⊢
                by_cases hMinP : (env.flags.requireMinimalPush && nonMinPush) = true
                · simp [hMinP]
                · simp only [hMinP, Bool.false_eq_true, ↓reduceIte] at hA ⊢
                  obtain ⟨hOpA, hRestA⟩ := hA
                  have hStepEq : stepBsvConsensusNonIfStrict env op s = stepBsvConsensusNonIf env op s := by
                    cases op with
                    | opcode code => exact hOpA
                    | _ => rfl
                  rw [hStepEq]
                  cases hS1 : stepBsvConsensusNonIf env op s with
                  | error e => rfl
                  | ok s1 =>
                      rw [hS1] at hRestA
                      exact ih _ hRestLt _ rest s1 (Nat.le_refl _) hRestA
      | ifOp thnB els? startOff endOff =>
          have hThnLt : sizeOf thnB < n := by
            simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec] at hSz; omega
          rw [runBsvConsensusSpannedOpsStrictAux.eq_def, runBsvConsensusSpannedOpsAux.eq_def]
          unfold BsvStrictSpannedTraceAligned at hA
          by_cases hH : env.halted = true
          · simp [hH]
          · simp only [hH, Bool.false_eq_true, ↓reduceIte] at hA ⊢
            cases hPop : s.pop? with
            | none => rfl
            | some pair =>
                rcases pair with ⟨condVal, s'⟩
                rw [hPop] at hA
                dsimp only at hA ⊢
                by_cases hMinIf : (env.flags.requireMinimalIf && !isMinimalIfVal condVal) = true
                · simp [hMinIf]
                · simp only [hMinIf] at hA ⊢
                  cases hB : asBool? condVal with
                  | none => simp
                  | some b =>
                      simp only [hB] at hA ⊢
                      cases b with
                      | true =>
                          dsimp only at hA ⊢
                          obtain ⟨hThnA, hAfterA⟩ := hA
                          have hThnEq := ih _ hThnLt env thnB s' (Nat.le_refl _) hThnA
                          rw [hThnEq]
                          cases hR : runBsvConsensusSpannedOpsAux env thnB s' with
                          | error e => rfl
                          | ok pair2 =>
                              rcases pair2 with ⟨s'', env''⟩
                              rw [hR] at hAfterA
                              by_cases hH2 : env''.halted = true
                              · simp [hH2]
                              · simp only [hH2, Bool.false_eq_true, ↓reduceIte] at hAfterA ⊢
                                exact ih _ hRestLt env'' rest s'' (Nat.le_refl _) hAfterA
                      | false =>
                          dsimp only at hA ⊢
                          cases els? with
                          | none =>
                              exact ih _ hRestLt env rest s' (Nat.le_refl _) hA
                          | some elsB =>
                              dsimp only at hA ⊢
                              have hElsLt : sizeOf elsB < n := by
                                simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec, Option.some.sizeOf_spec] at hSz; omega
                              obtain ⟨hElsA, hAfterA⟩ := hA
                              have hElsEq := ih _ hElsLt env elsB s' (Nat.le_refl _) hElsA
                              rw [hElsEq]
                              cases hR : runBsvConsensusSpannedOpsAux env elsB s' with
                              | error e => rfl
                              | ok pair2 =>
                                  rcases pair2 with ⟨s'', env''⟩
                                  rw [hR] at hAfterA
                                  by_cases hH2 : env''.halted = true
                                  · simp [hH2]
                                  · simp only [hH2, Bool.false_eq_true, ↓reduceIte] at hAfterA ⊢
                                    exact ih _ hRestLt env'' rest s'' (Nat.le_refl _) hAfterA

/-- Byte-level strict-VM alignment predicate. -/
def BsvStrictBytesAligned (env : BsvConsensusEnv) (codeBytes : ByteArray) (s : StackState) : Prop :=
  ∀ sops, parseScriptWithOffsets codeBytes = .ok sops →
    BsvStrictSpannedTraceAligned { env with halted := false } sops s

/-- **Wave 111A Byte-Level Transfer Theorem (`runBsvConsensusBytesStrict` = `runBsvConsensusBytes`):** -/
theorem runBsvConsensusBytesStrict_eq_runBsvConsensusBytes_of_aligned
    (env : BsvConsensusEnv) (codeBytes : ByteArray) (stateTail? : Option ByteArray) (s : StackState)
    (hPG : env.flags.postGenesis = true)
    (hClean : codePrefixCleanForOpReturn codeBytes.toList 0 = true)
    (hStrictA : BsvStrictBytesAligned env codeBytes s) :
    let fullBytes :=
      match stateTail? with
      | none => codeBytes
      | some stTail => codeBytes ++ ByteArray.mk #[0x6a] ++ stTail
    runBsvConsensusBytesStrict env fullBytes s = runBsvConsensusBytes env fullBytes s := by
  have hSplit :
      (splitTopLevelOpReturn (match stateTail? with
        | none => codeBytes
        | some stTail => codeBytes ++ ByteArray.mk #[0x6a] ++ stTail)).1 = codeBytes := by
    cases stateTail? with
    | none => rw [splitTopLevelOpReturn_clean_self codeBytes hClean]
    | some stTail => rw [splitTopLevelOpReturn_append_opReturn codeBytes stTail hClean]
  dsimp only
  unfold runBsvConsensusBytesStrict runBsvConsensusBytes runBsvConsensusSpannedOps
  simp only [hPG, ↓reduceIte, hSplit]
  cases hParse : parseScriptWithOffsets codeBytes with
  | error _ => rfl
  | ok sops =>
      dsimp only
      rw [runBsvConsensusSpannedOpsStrictAux_eq_aux { env with halted := false } sops s (hStrictA sops hParse)]
      cases runBsvConsensusSpannedOpsAux { env with halted := false } sops s <;> rfl

/-- **Wave 111A Headline End-to-End Compiler-to-Strict-VM Transfer Theorem (Audit F3 + F5):**
Directly equates `runBsvConsensusBytesStrict` (the exact evaluator executed by `runarVerify --verify-spend`)
with `Pipeline.Soundness.runParsedBytes` on deployed `codeBytes ++ [0x6a ++ stateTail?]`,
unifying the compiler proof chain and the strict spend verifier into ONE shared VM! -/
theorem runBsvConsensusBytesStrict_eq_runParsedBytes_of_aligned
    (env : BsvConsensusEnv) (codeBytes : ByteArray) (stateTail? : Option ByteArray) (s : StackState)
    (hPG : env.flags.postGenesis = true)
    (hClean : codePrefixCleanForOpReturn codeBytes.toList 0 = true)
    (hAlign : BsvConsensusBytesAligned env codeBytes s)
    (hStrictA : BsvStrictBytesAligned env codeBytes s) :
    let fullBytes :=
      match stateTail? with
      | none => codeBytes
      | some stTail => codeBytes ++ ByteArray.mk #[0x6a] ++ stTail
    runBsvConsensusBytesStrict env fullBytes s =
      Pipeline.Soundness.runParsedBytes codeBytes s := by
  dsimp only
  have h1 := runBsvConsensusBytesStrict_eq_runBsvConsensusBytes_of_aligned env codeBytes stateTail? s hPG hClean hStrictA
  dsimp only at h1
  rw [h1]
  exact runBsvConsensusBytes_eq_runParsedBytes_of_aligned env codeBytes stateTail? s hPG hClean hAlign

/-! ## Part 5: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms bsvStrictOpcodeAligned_of_nonSig
#audit_axioms runBsvConsensusSpannedOpsStrictAux_eq_aux
#audit_axioms runBsvConsensusBytesStrict_eq_runBsvConsensusBytes_of_aligned
#audit_axioms runBsvConsensusBytesStrict_eq_runParsedBytes_of_aligned
#audit_axioms runBsvConsensusMultiSigStrict_topFirst_order_exact
#audit_axioms parseCheckMultiSigFrameWithDummyTopFirst_rejects_5byte_count
#audit_axioms runBsvConsensusOpcodeStrict_checkSig_op0_empty_no_oracle_fallback
#audit_axioms runBsvConsensusOpcodeStrict_2mul_rejected_preChronicle_utxo
#audit_axioms parseCheckMultiSigFrameWithDummy_accepts_count_17_vBytes
#audit_axioms opNum2Bin_rejects_over_int32_max

#audit_axioms parseScriptWithOffsets_strip_and_codeSep_exact
#audit_axioms op0NotEqual_opSize_opNip_accepts_base
#audit_axioms op0NotEqual_opSize_opNip_accepts_bsvConsensus
#audit_axioms op0NotEqual_nonMinimal_02_11_00_92_rejected_bsvConsensus
#audit_axioms opBin2Num_02_11_00_92_accepted_bsvConsensus
#audit_axioms checkMultiSig_nonEmptyDummy_rejected_bsvConsensus
#audit_axioms checkMultiSig_emptyDummy_accepted_bsvConsensus
#audit_axioms codeSep_byteOffset_straightLine_exact
#audit_axioms codeSep_byteOffset_ifBranch_propagates
#audit_axioms codeSep_byteOffset_notif_exact
#audit_axioms codeSep_byteOffset_spendingTx_scriptCode_exact
#audit_axioms opNum2Bin_nonMinimalData_accepted_bsvConsensus
#audit_axioms opNum2Bin_nonMinimalSize_rejected_bsvConsensus
#audit_axioms opPick_nonMinimalDepth_rejected_bsvConsensus
#audit_axioms opRShift_zeroByte_numEqual_rejected_bsvConsensus
#audit_axioms nonMinimalPush_01_01_rejected_nVersion1
#audit_axioms minimalIf_52_63_51_68_rejected_strictAll
#audit_axioms runBsvConsensusSpannedOps_eq_runOps_of_aligned
#audit_axioms runBsvConsensusBytes_eq_runParsedBytes_of_aligned
#audit_axioms compileHexSafe_complete_cf_bsvConsensus_acceptAgreesClean
#audit_axioms compileHexSafe_complete_dispatch_bsvConsensus_acceptAgreesClean
#audit_axioms compileHexSafe_complete_stateful_bsvConsensus_acceptAgreesClean_lowS
#audit_axioms compileHexSafe_complete_statefulDispatch_bsvConsensus_acceptAgreesClean_lowS

end BsvConsensusLifting
end CompSim
end RunarVerification.Stack
