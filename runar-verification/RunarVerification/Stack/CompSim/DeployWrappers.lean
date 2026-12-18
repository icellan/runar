import RunarVerification.Pipeline.Defs
import RunarVerification.Stack.CompSim.ConsensusHardening
import RunarVerification.AxiomAuditCmd

/-!
# Wave 20b: Formal Proofs of `Pipeline.compileHexSafe` Deployment Wrappers

Machine-checked, **zero-axiom**, **zero-`sorry`**, **zero-`native_decide`** formal proofs
closing the gap between `Pipeline.compileSafe` (the proof-facing compiler entry point) and
`Pipeline.compileHexSafe` (the byte-exact deployment compiler entry point):

1. **Boolean Parameter Gates (`W3 / BoolBamboozle`, `Pipeline.booleanParamGateOps`):**
   * `booleanParamGateOps_sound_vBool`: canonical `.vBool b` at depth `d` executes as exact
     state identity (`runOps (booleanParamGateOps d) s = .ok s`).
   * `booleanParamGateOps_sound_vBigint`: `.vBigint n` at depth `d` returns `.ok s` iff
     `n = 0 ∨ n = 1`, and `.error .assertFailed` otherwise.
   * `booleanParamGateOps_sound_vBytes`: `.vBytes bs` at depth `d` returns `.ok s` iff
     `bs.toList = [] ∨ bs.toList = [0x01]`, and `.error .assertFailed` otherwise — proving
     any non-canonical boolean witness (e.g. `0x02`, `0x00`, `0x80`, `0x0100`) is rejected.

2. **Fixed-Width Parameter Gates (`#180 / #213`, `Pipeline.widthParamGateOps`):**
   * `widthParamGateOps_sound_vBytes`: `.vBytes bs` at depth `d` returns `.ok s` iff
     `bs.size = w`, and `.error .assertFailed` otherwise (covering `PubKey` 33, `Sha256` 32,
     `Addr`/`Ripemd160` 20, `Point`/`P256Point` 64, `P384Point` 96).
   * `paramGates_compose_identity`: any sequence of satisfied boolean/width parameter gates
     preserves the exact `StackState` (stack, altstack, outputs, props, preimage) and hence
     preserves both `scriptAccepts` and BIP-62 `CLEANSTACK` (`scriptAcceptsClean`).

3. **R-010 `OP_NOP OP_CODESEPARATOR` Prologue (`Pipeline.r010CodeSeparatorPrologue`):**
   * `parseScript_r010_prepend`: prepending `#[0x61, 0xab]` parses to
     `.opcode "OP_NOP" :: .opcode "OP_CODESEPARATOR" :: ops` for ANY byte stream `bs`
     (exact fuel preservation in `Parse.parseOps`).
   * `r010CodeSeparatorPrologue_runParsedBytes_eq`: for EVERY `stack : StackProgram`,
     `bs : ByteArray`, and `s : StackState`, prepending `r010CodeSeparatorPrologue stack`
     preserves `runParsedBytes` identically — and hence preserves `scriptAccepts` and
     `scriptAcceptsClean`.

4. **BIP-62 `MINIMALDATA` for `compileHexSafe` Wrappers:**
   * `booleanParamGateOps_minimalData`, `widthParamGateOps_minimalData`,
     `r010CodeSeparatorPrologue_minimalData`.
   * `checkMinimalDataBytes_r095_patched_pin` & `checkMinimalDataBytes_patched_segments`:
     R-095 in-place 4-byte length-pin patching (`OP_DUP <4-byte len> OP_BIN2NUM OP_NUMEQUAL OP_VERIFY`)
     preserves `checkMinimalDataBytes` for arbitrary 32-bit length bytes `(b0, b1, b2, b3)`.
   * `compileHexSafe_prePatch_minimalData`: every `compileHexSafe` pre-patch byte stream
     (`r010CodeSeparatorPrologue stack ++ emitFast stack`) satisfies BIP-62 `MINIMALDATA`.

All headline theorems are gated by `#audit_axioms` (`native_decide in TCB: false`).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace DeployWrappers

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState stepNonIf runOps scriptAccepts)
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Script
open RunarVerification.Script.Emit
open RunarVerification.Pipeline

/-! ## 1. `copyAtDepth` Exact Step Semantics -/

private theorem copyAtDepth_ne_ifOp (d : Nat) (t : List StackOp) (e : Option (List StackOp)) :
    copyAtDepth d ≠ .ifOp t e := by
  cases d with
  | zero => intro h; cases h
  | succ d1 =>
      cases d1 with
      | zero => intro h; cases h
      | succ _ => intro h; cases h

theorem stepNonIf_copyAtDepth (d : Nat) (s : StackState) (v : Value)
    (hAt : s.stack[d]? = some v) :
    stepNonIf (copyAtDepth d) s = .ok (s.push v) := by
  cases d with
  | zero =>
      cases hS : s.stack with
      | nil => simp [hS] at hAt
      | cons a rest =>
          simp only [hS, List.getElem?_cons_zero, Option.some.injEq] at hAt
          subst hAt
          simp [copyAtDepth, stepNonIf, Stack.Eval.applyDup, StackState.push, hS]
  | succ d1 =>
      cases d1 with
      | zero =>
          cases hS : s.stack with
          | nil => simp [hS] at hAt
          | cons a r1 =>
              cases r1 with
              | nil => simp [hS] at hAt
              | cons b rest =>
                  simp only [hS, List.getElem?_cons_succ, List.getElem?_cons_zero,
                    Option.some.injEq] at hAt
                  subst hAt
                  simp [copyAtDepth, stepNonIf, Stack.Eval.applyOver, StackState.push, hS]
      | succ d2 =>
          obtain ⟨hLt, _⟩ := List.getElem?_eq_some_iff.mp hAt
          have hNotGe : ¬(d2 + 2 ≥ s.stack.length) := by omega
          have hGetBang : s.stack[d2 + 2]! = v := by
            rw [List.getElem!_eq_getElem?_getD, hAt]; rfl
          simp [copyAtDepth, stepNonIf, Stack.Eval.applyPickStruct, hNotGe, hGetBang]

/-! ## 2. Boolean Parameter Gate (`W3 / BoolBamboozle`) -/

private theorem runOps_cons_nonIf (op : StackOp) (rest : List StackOp) (s : StackState)
    (h : ∀ t e, op ≠ .ifOp t e) :
    runOps (op :: rest) s =
      match stepNonIf op s with
      | .error e => .error e
      | .ok s' => runOps rest s' :=
  Stack.Eval.runOps_cons_nonIf_eq op rest s h

private theorem encodeMinimalLE_zero_toList :
    (Stack.encodeMinimalLE 0).toList = [] := by
  rw [Parse.ByteArray.toList_eq_data_toList]; rfl

private theorem encodeMinimalLE_one_toList :
    (Stack.encodeMinimalLE 1).toList = [0x01] := by
  have hAbs0 : Stack.absToBytesLE 0 = [] := by unfold Stack.absToBytesLE; rfl
  have hAbs1 : Stack.absToBytesLE 1 = [0x01] := by
    conv => lhs; unfold Stack.absToBytesLE
    simp [show (1 : Nat) >>> 8 = 0 from rfl, hAbs0]
  rw [Parse.ByteArray.toList_eq_data_toList]
  unfold Stack.encodeMinimalLE
  simp [hAbs1]
  decide

private theorem runOps_booleanGateTail_vBool (b : Bool) (s : StackState) :
    runOps
      [ .dup
      , .push (.bigint 0), .opcode "OP_EQUAL"
      , .swap
      , .push (.bigint 1), .opcode "OP_EQUAL"
      , .opcode "OP_BOOLOR"
      , .opcode "OP_VERIFY" ]
      (s.push (.vBool b)) = .ok s := by
  cases b <;> cases s <;>
    simp [runOps, stepNonIf, StackState.push, StackState.pop?,
          Stack.Eval.applyDup, Stack.Eval.applySwap, Stack.Eval.runOpcode,
          Stack.Eval.popN, Stack.Eval.liftIntBinNum, Stack.Eval.asNum?,
          Stack.Eval.asBytes?, Stack.Eval.asInt?, Stack.Eval.asBool?]

/-- **W3 / BoolBamboozle (valid `.vBool`):**
When the witness at depth `d` is a typed boolean `.vBool b`, `booleanParamGateOps d`
succeeds and leaves the entire `StackState` completely unchanged. -/
theorem booleanParamGateOps_sound_vBool (d : Nat) (s : StackState) (b : Bool)
    (hAt : s.stack[d]? = some (.vBool b)) :
    runOps (booleanParamGateOps d) s = .ok s := by
  unfold booleanParamGateOps
  rw [runOps_cons_nonIf _ _ s (copyAtDepth_ne_ifOp d)]
  rw [stepNonIf_copyAtDepth d s (.vBool b) hAt]
  exact runOps_booleanGateTail_vBool b s

/-- **W3 / BoolBamboozle (integer witness):**
When the witness at depth `d` is `.vBigint n`, `booleanParamGateOps d` is an exact
state identity iff `n = 0 ∨ n = 1`, and rejects with `.error .assertFailed` otherwise. -/
theorem booleanParamGateOps_sound_vBigint (d : Nat) (s : StackState) (n : Int)
    (hAt : s.stack[d]? = some (.vBigint n)) :
    runOps (booleanParamGateOps d) s =
      if n = 0 ∨ n = 1 then .ok s else .error .assertFailed := by
  unfold booleanParamGateOps
  rw [runOps_cons_nonIf _ _ s (copyAtDepth_ne_ifOp d)]
  rw [stepNonIf_copyAtDepth d s (.vBigint n) hAt]
  by_cases h0 : n = 0
  · subst h0
    cases s
    simp [runOps, stepNonIf, StackState.push, StackState.pop?,
          Stack.Eval.applyDup, Stack.Eval.applySwap, Stack.Eval.runOpcode,
          Stack.Eval.popN, Stack.Eval.liftIntBinNum, Stack.Eval.asNum?,
          Stack.Eval.asBytes?, Stack.Eval.asInt?, Stack.Eval.asBool?]
  · by_cases h1 : n = 1
    · subst h1
      cases s
      simp [runOps, stepNonIf, StackState.push, StackState.pop?,
            Stack.Eval.applyDup, Stack.Eval.applySwap, Stack.Eval.runOpcode,
            Stack.Eval.popN, Stack.Eval.liftIntBinNum, Stack.Eval.asNum?,
            Stack.Eval.asBytes?, Stack.Eval.asInt?, Stack.Eval.asBool?]
    · cases s
      simp [h0, h1, runOps, stepNonIf, StackState.push, StackState.pop?,
            Stack.Eval.applyDup, Stack.Eval.applySwap, Stack.Eval.runOpcode,
            Stack.Eval.popN, Stack.Eval.liftIntBinNum, Stack.Eval.asNum?,
            Stack.Eval.asBytes?, Stack.Eval.asInt?, Stack.Eval.asBool?]

/-- **W3 / BoolBamboozle (raw byte-string witness):**
When the witness at depth `d` is `.vBytes bs`, `booleanParamGateOps d` is an exact
state identity iff `bs.toList = [] ∨ bs.toList = [0x01]`, and rejects every non-canonical
boolean witness (e.g. `[0x00]`, `[0x02]`, `[0x80]`, `[0x01, 0x00]`) with
`.error .assertFailed`. -/
theorem booleanParamGateOps_sound_vBytes (d : Nat) (s : StackState) (bs : ByteArray)
    (hAt : s.stack[d]? = some (.vBytes bs)) :
    runOps (booleanParamGateOps d) s =
      if bs.toList = [] ∨ bs.toList = [0x01] then .ok s else .error .assertFailed := by
  unfold booleanParamGateOps
  rw [runOps_cons_nonIf _ _ s (copyAtDepth_ne_ifOp d)]
  rw [stepNonIf_copyAtDepth d s (.vBytes bs) hAt]
  by_cases h0 : bs.toList = []
  · cases s
    simp [h0, encodeMinimalLE_one_toList,
          runOps, stepNonIf, StackState.push, StackState.pop?,
          Stack.Eval.applyDup, Stack.Eval.applySwap, Stack.Eval.runOpcode,
          Stack.Eval.popN, Stack.Eval.liftIntBinNum, Stack.Eval.asNum?,
          Stack.Eval.asBytes?, Stack.Eval.asInt?, Stack.Eval.asBool?]
  · by_cases h1 : bs.toList = [0x01]
    · cases s
      simp [h1, encodeMinimalLE_one_toList,
            runOps, stepNonIf, StackState.push, StackState.pop?,
            Stack.Eval.applyDup, Stack.Eval.applySwap, Stack.Eval.runOpcode,
            Stack.Eval.popN, Stack.Eval.liftIntBinNum, Stack.Eval.asNum?,
            Stack.Eval.asBytes?, Stack.Eval.asInt?, Stack.Eval.asBool?]
    · cases s
      simp [h0, h1, encodeMinimalLE_one_toList,
            runOps, stepNonIf, StackState.push, StackState.pop?,
            Stack.Eval.applyDup, Stack.Eval.applySwap, Stack.Eval.runOpcode,
            Stack.Eval.popN, Stack.Eval.liftIntBinNum, Stack.Eval.asNum?,
            Stack.Eval.asBytes?, Stack.Eval.asInt?, Stack.Eval.asBool?]

/-- Headline W3 / BoolBamboozle rejection corollary: any non-canonical byte witness
at a `boolean` parameter slot fails immediately with `.error .assertFailed`. -/
theorem booleanParamGateOps_rejects_nonCanonical_bytes (d : Nat) (s : StackState) (bs : ByteArray)
    (hAt : s.stack[d]? = some (.vBytes bs))
    (hNe0 : bs.toList ≠ []) (hNe1 : bs.toList ≠ [0x01]) :
    runOps (booleanParamGateOps d) s = .error .assertFailed := by
  rw [booleanParamGateOps_sound_vBytes d s bs hAt]
  have h : ¬(bs.toList = [] ∨ bs.toList = [0x01]) := fun hOr => hOr.elim hNe0 hNe1
  simp [h]

/-! ## 3. Fixed-Width Parameter Gate (`#180 / #213`) -/

/-- **#180 / #213 (Fixed-Width Parameter Gate):**
When the witness at depth `d` is `.vBytes bs`, `widthParamGateOps d w` succeeds as an
exact state identity iff `bs.size = w`, and rejects with `.error .assertFailed` for
any wrong-width byte string. -/
theorem widthParamGateOps_sound_vBytes (d w : Nat) (s : StackState) (bs : ByteArray)
    (hAt : s.stack[d]? = some (.vBytes bs)) :
    runOps (widthParamGateOps d w) s =
      if bs.size = w then .ok s else .error .assertFailed := by
  unfold widthParamGateOps
  rw [runOps_cons_nonIf _ _ s (copyAtDepth_ne_ifOp d)]
  rw [stepNonIf_copyAtDepth d s (.vBytes bs) hAt]; dsimp only
  cases s with | mk st alt o p pre =>
  -- Step 1: OP_SIZE
  rw [runOps_cons_nonIf (.opcode "OP_SIZE") _ _ (by intro _ _ h; cases h)]
  have hSizeStep :
      stepNonIf (.opcode "OP_SIZE")
        (({ stack := st, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBytes bs)) =
      .ok { stack := .vBigint (bs.size : Int) :: .vBytes bs :: st,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.asBytesNum?, Stack.Eval.asBytes?, StackState.push]
  rw [hSizeStep]; dsimp only
  -- Step 2: push w
  rw [runOps_cons_nonIf (.push (.bigint (Int.ofNat w))) _ _ (by intro _ _ h; cases h)]
  rw [show stepNonIf (.push (.bigint (Int.ofNat w)))
        { stack := .vBigint (bs.size : Int) :: .vBytes bs :: st,
          altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBigint (Int.ofNat w) :: .vBigint (bs.size : Int) :: .vBytes bs :: st,
            altstack := alt, outputs := o, props := p, preimage := pre } from rfl]
  dsimp only
  -- Step 3: OP_NUMEQUALVERIFY
  rw [runOps_cons_nonIf (.opcode "OP_NUMEQUALVERIFY") _ _ (by intro _ _ h; cases h)]
  by_cases hEq : bs.size = w
  · have hNumEq :
        stepNonIf (.opcode "OP_NUMEQUALVERIFY")
          { stack := .vBigint (Int.ofNat w) :: .vBigint (bs.size : Int) :: .vBytes bs :: st,
            altstack := alt, outputs := o, props := p, preimage := pre } =
        .ok { stack := .vBytes bs :: st, altstack := alt, outputs := o, props := p, preimage := pre } := by
      simp [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
            Stack.Eval.asNum?, Stack.Eval.asInt?, hEq]
    rw [hNumEq]; dsimp only
    simp [hEq, runOps, stepNonIf, Stack.Eval.applyDrop]
  · have hNumEq :
        stepNonIf (.opcode "OP_NUMEQUALVERIFY")
          { stack := .vBigint (Int.ofNat w) :: .vBigint (bs.size : Int) :: .vBytes bs :: st,
            altstack := alt, outputs := o, props := p, preimage := pre } =
        .error .assertFailed := by
      simp [stepNonIf, Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
            Stack.Eval.asNum?, Stack.Eval.asInt?]
      omega
    rw [hNumEq]; simp [hEq]

/-- Headline fixed-width rejection corollary: any wrong-width witness at a
`PubKey`/`Sha256`/`Addr`/`Ripemd160`/`Point`/`P256Point`/`P384Point` slot fails
immediately with `.error .assertFailed`. -/
theorem widthParamGateOps_rejects_wrong_width (d w : Nat) (s : StackState) (bs : ByteArray)
    (hAt : s.stack[d]? = some (.vBytes bs)) (hNe : bs.size ≠ w) :
    runOps (widthParamGateOps d w) s = .error .assertFailed := by
  rw [widthParamGateOps_sound_vBytes d w s bs hAt]
  simp [hNe]

/-- Composing any list of satisfied parameter-gate prefixes (each acting as identity
on `s`) preserves exact `StackState` — and hence preserves `runOps`, `scriptAccepts`,
and BIP-62 `CLEANSTACK` (`scriptAcceptsClean`). -/
theorem paramGates_compose_identity (gates : List (List StackOp)) (body : List StackOp)
    (s : StackState)
    (hGates : ∀ g ∈ gates, runOps g s = .ok s) :
    runOps (gates.flatten ++ body) s = runOps body s := by
  induction gates with
  | nil => rfl
  | cons g gs ih =>
      simp only [List.flatten_cons, List.append_assoc]
      rw [Stack.Eval.runOps_append, hGates g (List.mem_cons_self ..)]
      exact ih (fun g' hg' => hGates g' (List.mem_cons_of_mem _ hg'))

/-! ## 4. R-010 `OP_NOP OP_CODESEPARATOR` Prologue Semantic No-Op -/

private theorem parseStackOpFuel_nop (fuel : Nat) (rest : List UInt8) :
    Parse.parseStackOpFuel (fuel + 1) (0x61 :: rest) = .ok (.opcode "OP_NOP", rest) := by
  rfl

private theorem parseStackOpFuel_codesep (fuel : Nat) (rest : List UInt8) :
    Parse.parseStackOpFuel (fuel + 1) (0xab :: rest) = .ok (.opcode "OP_CODESEPARATOR", rest) := by
  rfl

private theorem parseOps_r010_prepend (xs : List UInt8) :
    Parse.parseOps (0x61 :: 0xab :: xs) =
      (Parse.parseOps xs).map (fun ops => .opcode "OP_NOP" :: .opcode "OP_CODESEPARATOR" :: ops) := by
  unfold Parse.parseOps
  have hLen : (0x61 :: 0xab :: xs).length + 1 = (xs.length + 1) + 2 := by simp
  rw [hLen]
  -- Step 1: peel 0x61 (OP_NOP), decrementing fuel by 1.
  rw [show Parse.parseOpsFuel ((xs.length + 1) + 2) (0x61 :: 0xab :: xs) false =
      match Parse.parseStackOpFuel ((xs.length + 1) + 1) (0x61 :: 0xab :: xs) with
      | .error e => .error e
      | .ok (op, rest) =>
          match Parse.parseOpsFuel ((xs.length + 1) + 1) rest false with
          | .error e => .error e
          | .ok (ops, tail) => .ok (op :: ops, tail) from rfl]
  rw [parseStackOpFuel_nop]
  dsimp only
  -- Step 2: peel 0xab (OP_CODESEPARATOR), decrementing fuel by 1 to `xs.length + 1`.
  rw [show Parse.parseOpsFuel ((xs.length + 1) + 1) (0xab :: xs) false =
      match Parse.parseStackOpFuel (xs.length + 1) (0xab :: xs) with
      | .error e => .error e
      | .ok (op, rest) =>
          match Parse.parseOpsFuel (xs.length + 1) rest false with
          | .error e => .error e
          | .ok (ops, tail) => .ok (op :: ops, tail) from rfl]
  rw [parseStackOpFuel_codesep]
  dsimp only
  cases hRest : Parse.parseOpsFuel (xs.length + 1) xs false with
  | error e => rfl
  | ok p =>
      rcases p with ⟨ops, tail⟩
      cases tail with
      | nil => rfl
      | cons b _ => rfl

/-- Exact parser effect of prepending the R-010 `OP_NOP OP_CODESEPARATOR` (`0x61 0xab`)
prologue to ANY raw Bitcoin Script `ByteArray`. -/
theorem parseScript_r010_prepend (bs : ByteArray) :
    Parse.parseScript (Emit.appendBA (ByteArray.mk #[0x61, 0xab]) bs) =
      (Parse.parseScript bs).map (fun ops => .opcode "OP_NOP" :: .opcode "OP_CODESEPARATOR" :: ops) := by
  unfold Parse.parseScript
  rw [EmitFastProof.appendBA_eq_append, Parse.ByteArray.toList_append]
  have hTwo : (ByteArray.mk #[0x61, 0xab]).toList = [0x61, 0xab] := by
    rw [Parse.ByteArray.toList_eq_data_toList]
  rw [hTwo, List.cons_append, List.cons_append, List.nil_append]
  exact parseOps_r010_prepend bs.toList

private theorem empty_append_byteArray_toList (bs : ByteArray) :
    (ByteArray.empty ++ bs).toList = bs.toList := by
  rw [Parse.ByteArray.toList_append]
  have hEmp : ByteArray.empty.toList = [] := by
    rw [Parse.ByteArray.toList_eq_data_toList]; rfl
  rw [hEmp, List.nil_append]

/-- **R-010 Prologue Semantic No-Op:**
For EVERY `stack : StackProgram`, EVERY raw locking script `bs : ByteArray`, and EVERY
initial `StackState` `s`, prepending `Pipeline.r010CodeSeparatorPrologue stack` leaves
`runParsedBytes` **definitionally identical** (hence preserves both `scriptAccepts` and
BIP-62 `CLEANSTACK` `scriptAcceptsClean`). -/
theorem r010CodeSeparatorPrologue_runParsedBytes_eq
    (stack : StackProgram) (bs : ByteArray) (s : StackState) :
    Pipeline.Soundness.runParsedBytes
        (Emit.appendBA (r010CodeSeparatorPrologue stack) bs) s =
      Pipeline.Soundness.runParsedBytes bs s := by
  unfold r010CodeSeparatorPrologue
  cases stack.methods.any (·.needsCodeSeparator) with
  | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      unfold Pipeline.Soundness.runParsedBytes Parse.parseScript
      rw [EmitFastProof.appendBA_eq_append, empty_append_byteArray_toList]
  | true =>
      simp only [↓reduceIte]
      unfold Pipeline.Soundness.runParsedBytes
      rw [parseScript_r010_prepend bs]
      cases Parse.parseScript bs with
      | error e => rfl
      | ok ops =>
          simp only [Except.map]
          rw [runOps_cons_nonIf (.opcode "OP_NOP") _ s (by intro _ _ h; cases h)]
          rw [show stepNonIf (.opcode "OP_NOP") s = .ok s from rfl]; dsimp only
          rw [runOps_cons_nonIf (.opcode "OP_CODESEPARATOR") _ s (by intro _ _ h; cases h)]
          rw [show stepNonIf (.opcode "OP_CODESEPARATOR") s = .ok s from rfl]

theorem r010CodeSeparatorPrologue_preserves_scriptAccepts
    (stack : StackProgram) (bs : ByteArray) (s : StackState) :
    scriptAccepts
        (Pipeline.Soundness.runParsedBytes
          (Emit.appendBA (r010CodeSeparatorPrologue stack) bs) s) =
      scriptAccepts (Pipeline.Soundness.runParsedBytes bs s) := by
  rw [r010CodeSeparatorPrologue_runParsedBytes_eq]

theorem r010CodeSeparatorPrologue_preserves_scriptAcceptsClean
    (stack : StackProgram) (bs : ByteArray) (s : StackState) :
    scriptAcceptsClean
        (Pipeline.Soundness.runParsedBytes
          (Emit.appendBA (r010CodeSeparatorPrologue stack) bs) s) =
      scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bs s) := by
  rw [r010CodeSeparatorPrologue_runParsedBytes_eq]

/-! ## 5. BIP-62 `MINIMALDATA` Compliance of `compileHexSafe` Wrappers -/

private theorem absToBytesLE_len_le_4 (n : Nat) (h : n < 2 ^ 32) :
    (Emit.absToBytesLE n).length ≤ 4 := by
  have step : ∀ k m, m < 2 ^ (8 * k) → (Emit.absToBytesLE m).length ≤ k := by
    intro k
    induction k with
    | zero =>
        intro m hm
        have hm0 : m = 0 := by omega
        subst hm0; unfold Emit.absToBytesLE; simp
    | succ k ih =>
        intro m hm
        by_cases h0 : m = 0
        · subst h0; unfold Emit.absToBytesLE; simp
        · have hUnf : Emit.absToBytesLE m = UInt8.ofNat (m &&& 0xff) :: Emit.absToBytesLE (m >>> 8) := by
            conv => lhs; unfold Emit.absToBytesLE
            simp [h0]
          rw [hUnf, List.length_cons]
          have hShift : m >>> 8 < 2 ^ (8 * k) := by
            rw [Nat.shiftRight_eq_div_pow]
            have hPow : 2 ^ (8 * (k + 1)) = 2 ^ 8 * 2 ^ (8 * k) := by
              rw [← Nat.pow_add]; congr 1; omega
            rw [hPow] at hm
            exact Nat.div_lt_of_lt_mul hm
          have := ih (m >>> 8) hShift
          omega
  exact step 4 n (by omega)

private theorem encodeScriptNumber_nat_size_lt (i : Nat) (h : i < 2 ^ 31) :
    (encodeScriptNumber (Int.ofNat i)).size < 2 ^ 32 := by
  unfold encodeScriptNumber
  by_cases h0 : Int.ofNat i = 0
  · simp only [h0, ↓reduceIte]; decide
  · simp only [h0, ↓reduceIte]
    have hAbs : absNat (Int.ofNat i) = i := rfl
    have hLen := absToBytesLE_len_le_4 (absNat (Int.ofNat i)) (by rw [hAbs]; omega)
    split <;>
      (try split) <;>
      simp only [ByteArray.size, List.size_toArray, List.length_append,
        List.length_dropLast, List.length_cons, List.length_nil] <;>
      omega

private theorem copyAtDepth_minimalSafe (d : Nat) (hD : d < 2 ^ 31) :
    opMinimalSafe (copyAtDepth d) = true := by
  cases d with
  | zero => rfl
  | succ d1 =>
      cases d1 with
      | zero => rfl
      | succ d2 =>
          simp only [copyAtDepth, opMinimalSafe, decide_eq_true_eq]
          exact encodeScriptNumber_nat_size_lt (d2 + 2) hD

/-- Every emitted `booleanParamGateOps d` (`d < 2^31`) satisfies BIP-62 `MINIMALDATA`. -/
theorem booleanParamGateOps_minimalData (d : Nat) (hD : d < 2 ^ 31) :
    checkMinimalDataBytes (Emit.emitOps (booleanParamGateOps d)).toList = true := by
  apply emitOps_minimalData
  unfold booleanParamGateOps opsMinimalSafe
  have hTail :
      opsMinimalSafe
        [ .dup
        , .push (.bigint 0), .opcode "OP_EQUAL"
        , .swap
        , .push (.bigint 1), .opcode "OP_EQUAL"
        , .opcode "OP_BOOLOR"
        , .opcode "OP_VERIFY" ] = true := by
    simp only [opsMinimalSafe, opMinimalSafe, Bool.and_eq_true, decide_eq_true_eq]
    refine ⟨trivial, encodeScriptNumber_nat_size_lt 0 (by decide), by decide, trivial,
            encodeScriptNumber_nat_size_lt 1 (by decide), by decide, by decide, by decide, trivial⟩
  simp only [copyAtDepth_minimalSafe d hD, hTail, Bool.true_and]

/-- Every emitted `widthParamGateOps d w` (`d, w < 2^31`) satisfies BIP-62 `MINIMALDATA`. -/
theorem widthParamGateOps_minimalData (d w : Nat) (hD : d < 2 ^ 31) (hW : w < 2 ^ 31) :
    checkMinimalDataBytes (Emit.emitOps (widthParamGateOps d w)).toList = true := by
  apply emitOps_minimalData
  unfold widthParamGateOps
  simp only [opsMinimalSafe, opMinimalSafe, Bool.and_eq_true, decide_eq_true_eq]
  exact ⟨copyAtDepth_minimalSafe d hD, by decide, encodeScriptNumber_nat_size_lt w hW,
         by decide, trivial, trivial⟩

private theorem checkMinimalDataBytes_cons_ge50 (b : UInt8) (rest : List UInt8)
    (h : b.toNat ≥ 0x50) :
    checkMinimalDataBytes (b :: rest) = checkMinimalDataBytes rest := by
  conv => lhs; unfold checkMinimalDataBytes
  have hCond : (b.toNat == 0 || b.toNat == 0x4f || decide (b.toNat ≥ 0x50)) = true := by
    simp only [Bool.or_eq_true, decide_eq_true_eq]; exact Or.inr h
  simp only [hCond, ↓reduceIte]

/-- `r010CodeSeparatorPrologue stack` unconditionally satisfies BIP-62 `MINIMALDATA`. -/
theorem r010CodeSeparatorPrologue_minimalData (stack : StackProgram) :
    checkMinimalDataBytes (r010CodeSeparatorPrologue stack).toList = true := by
  unfold r010CodeSeparatorPrologue
  cases stack.methods.any (·.needsCodeSeparator) with
  | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      rw [Parse.ByteArray.toList_eq_data_toList]
      unfold checkMinimalDataBytes; rfl
  | true =>
      simp only [↓reduceIte]
      have hTwo : (ByteArray.mk #[0x61, 0xab]).toList = [0x61, 0xab] := by
        rw [Parse.ByteArray.toList_eq_data_toList]
      rw [hTwo, checkMinimalDataBytes_cons_ge50 0x61 _ (by decide),
          checkMinimalDataBytes_cons_ge50 0xab _ (by decide)]
      unfold checkMinimalDataBytes; rfl

/-- **R-095 Patched Length-Pin `MINIMALDATA` Theorem:**
Every patched 9-byte R-095 `_codePart` length pin
`OP_DUP <04 b0 b1 b2 b3> OP_BIN2NUM OP_NUMEQUAL OP_VERIFY`
unconditionally satisfies BIP-62 `MINIMALDATA` for ANY 32-bit LE length bytes
`(b0, b1, b2, b3)`. -/
theorem checkMinimalDataBytes_r095_patched_pin (b0 b1 b2 b3 : UInt8) :
    checkMinimalDataBytes [0x76, 0x04, b0, b1, b2, b3, 0x81, 0x9c, 0x69] = true := by
  rw [checkMinimalDataBytes_cons_ge50 0x76 _ (by decide)]
  unfold checkMinimalDataBytes
  simp only [show (0x04 : UInt8).toNat = 4 from rfl, List.length_cons, List.length_nil]
  have h2 : (4 == 0 || 4 == 0x4f || decide (4 ≥ 0x50)) = false := by decide
  have h3 : (decide (1 ≤ 4) && decide (4 ≤ 0x4b)) = true := by decide
  have h4 : ¬((7 : Nat) < 4) := by decide
  have h5 : (4 == 1) = false := by decide
  simp only [h2, h3, h4, h5, Bool.false_eq_true, ↓reduceIte]
  simp only [List.drop_succ_cons, List.drop_zero]
  rw [checkMinimalDataBytes_cons_ge50 0x81 _ (by decide),
      checkMinimalDataBytes_cons_ge50 0x9c _ (by decide),
      checkMinimalDataBytes_cons_ge50 0x69 _ (by decide)]
  unfold checkMinimalDataBytes; rfl

/-- **Compositional R-095 Pin-Patching `MINIMALDATA` Theorem:**
For ANY script decomposed into minimal-data chunks and R-095 length pins, replacing
every pin's 4-byte length field with arbitrary `(b0, b1, b2, b3)` and `0x9c`
unconditionally preserves BIP-62 `checkMinimalDataBytes`. -/
theorem checkMinimalDataBytes_patched_segments (b0 b1 b2 b3 : UInt8)
    (segs : List (Option (List UInt8)))
    (hChunks : ∀ bs, some bs ∈ segs → checkMinimalDataBytes bs = true) :
    checkMinimalDataBytes
      ((segs.map fun
        | some bs => bs
        | none => [0x76, 0x04, b0, b1, b2, b3, 0x81, 0x9c, 0x69]).flatten) = true := by
  induction segs with
  | nil =>
      simp only [List.map_nil, List.flatten_nil]
      unfold checkMinimalDataBytes; rfl
  | cons seg rest ih =>
      simp only [List.map_cons, List.flatten_cons]
      apply checkMinimalDataBytes_append
      · cases seg with
        | none => exact checkMinimalDataBytes_r095_patched_pin b0 b1 b2 b3
        | some bs => exact hChunks bs (List.mem_cons_self ..)
      · exact ih (fun bs hbs => hChunks bs (List.mem_cons_of_mem _ hbs))

/-- **`compileHexSafe` Pre-Patch `MINIMALDATA` Theorem:**
For EVERY `stack : StackProgram` satisfying `programMinimalSafe stack = true`, the
exact pre-patch byte stream of `Pipeline.compileHexSafe`
(`Emit.appendBA (r010CodeSeparatorPrologue stack) (Emit.emitFast stack)`)
unconditionally satisfies BIP-62 `checkMinimalDataBytes = true`! -/
theorem compileHexSafe_prePatch_minimalData (stack : StackProgram)
    (hSafe : programMinimalSafe stack = true) :
    checkMinimalDataBytes
      (Emit.appendBA (r010CodeSeparatorPrologue stack) (Emit.emitFast stack)).toList = true := by
  rw [EmitFastProof.appendBA_eq_append, Parse.ByteArray.toList_append]
  exact checkMinimalDataBytes_append _ _
    (r010CodeSeparatorPrologue_minimalData stack)
    (emitFast_minimalData stack hSafe)

/-! ## 6. `#audit_axioms` Gate & Concrete Anti-Vacuity `#guard` Suite -/

#audit_axioms booleanParamGateOps_sound_vBool
#audit_axioms booleanParamGateOps_sound_vBigint
#audit_axioms booleanParamGateOps_sound_vBytes
#audit_axioms booleanParamGateOps_rejects_nonCanonical_bytes
#audit_axioms widthParamGateOps_sound_vBytes
#audit_axioms widthParamGateOps_rejects_wrong_width
#audit_axioms paramGates_compose_identity
#audit_axioms parseScript_r010_prepend
#audit_axioms r010CodeSeparatorPrologue_runParsedBytes_eq
#audit_axioms r010CodeSeparatorPrologue_preserves_scriptAcceptsClean
#audit_axioms booleanParamGateOps_minimalData
#audit_axioms widthParamGateOps_minimalData
#audit_axioms r010CodeSeparatorPrologue_minimalData
#audit_axioms checkMinimalDataBytes_r095_patched_pin
#audit_axioms checkMinimalDataBytes_patched_segments
#audit_axioms compileHexSafe_prePatch_minimalData

-- Concrete anti-vacuity `#guard` tests:
-- 1. BoolBamboozle: canonical `[]` and `[0x01]` pass; non-canonical `[0x02]`, `[0x00]`, `[0x01, 0x00]` reject!
private def testStateWith (v : Value) : StackState :=
  { stack := [v], altstack := [], outputs := [], props := [], preimage := ByteArray.empty }

#guard (runOps (booleanParamGateOps 0) (testStateWith (.vBool true))).isOk
#guard (runOps (booleanParamGateOps 0) (testStateWith (.vBool false))).isOk
#guard (runOps (booleanParamGateOps 0) (testStateWith (.vBytes ByteArray.empty))).isOk
#guard (runOps (booleanParamGateOps 0) (testStateWith (.vBytes (ByteArray.mk #[0x01])))).isOk
#guard !(runOps (booleanParamGateOps 0) (testStateWith (.vBytes (ByteArray.mk #[0x02])))).isOk
#guard !(runOps (booleanParamGateOps 0) (testStateWith (.vBytes (ByteArray.mk #[0x00])))).isOk
#guard !(runOps (booleanParamGateOps 0) (testStateWith (.vBytes (ByteArray.mk #[0x01, 0x00])))).isOk

-- 2. Fixed-width gate: 33-byte PubKey passes; 32-byte and 34-byte reject!
#guard (runOps (widthParamGateOps 0 33) (testStateWith (.vBytes (ByteArray.mk (Array.replicate 33 0x02))))).isOk
#guard !(runOps (widthParamGateOps 0 33) (testStateWith (.vBytes (ByteArray.mk (Array.replicate 32 0x02))))).isOk
#guard !(runOps (widthParamGateOps 0 33) (testStateWith (.vBytes (ByteArray.mk (Array.replicate 34 0x02))))).isOk

-- 3. R-010 prologue `0x61 0xab` + patched R-095 pin both pass `checkMinimalDataBytes`!
#guard checkMinimalDataBytes [0x61, 0xab, 0x76, 0x04, 0x2a, 0x01, 0x00, 0x00, 0x81, 0x9c, 0x69]

end DeployWrappers
end CompSim
end RunarVerification.Stack
