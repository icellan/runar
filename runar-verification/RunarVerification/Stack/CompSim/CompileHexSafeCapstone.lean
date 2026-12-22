import RunarVerification.Pipeline.Defs
import RunarVerification.Stack.CompSim.DeployWrappers
import RunarVerification.Stack.CompSim.ConsensusHardening
import RunarVerification.Stack.CompSim.StatefulConsensusHardening
import RunarVerification.AxiomAuditCmd

/-!
# Wave 25: End-to-End `Pipeline.compileHexSafe` Capstone & SDK Splicing / State Round-Trip Proofs

Machine-checked, **zero-axiom**, **zero-`sorry`**, **zero-`native_decide`** formal proofs
completing the full byte-level deployment story from `Pipeline.compileHexSafe` through
on-chain Bitcoin Script execution and off-chain SDK state/constructor operations:

1. **Exact Hex Round-Trip (`hexToBytes_bytesToHex`):**
   * Defines `hexToBytes : String → Option ByteArray` and proves
     `∀ bs : ByteArray, hexToBytes (Emit.bytesToHex bs) = some bs` (exact bijection between
     `Pipeline.compileHexSafe`'s emitted hex string and raw Bitcoin Script bytes).

2. **R-095 Pin-Free Identity (`patchCodePartLenPins_eq_self_of_noPin`):**
   * Defines `hasCodePartLenPin : List UInt8 → Bool` and proves that whenever a script contains
     no unpatched 9-byte R-095 `_codePart` length pin, `patchCodePartLenPins bs delta exact = bs`.

3. **End-to-End `Pipeline.compileHexSafe` Capstones:**
   * **`compileHexSafe_eq_compileSafe_bytes_of_unwrapped`:** When `!hasGates && !hasHoist` and
     no unpatched R-095 pin occurs, `compileHexSafe p = .ok hex` decodes via `hexToBytes hex`
     to `Emit.appendBA (r010CodeSeparatorPrologue stack) rawBytes` where `compileSafe p = .ok rawBytes`.
   * **`compileHexSafe_cf_acceptAgreesClean`:** Full end-to-end capstone directly on
     `Pipeline.compileHexSafe` hex output — proving BOTH BIP-62 `MINIMALDATA`
     (`checkMinimalDataBytes`) AND exact ANF ↔ parsed-byte Bitcoin Script acceptance with
     BIP-62 `CLEANSTACK` (`acceptAgreesClean`)!
   * **`gated_deploy_script_preserves_and_enforces_cleanStack` & `gated_deploy_script_rejects_bad_witness`:**
     When `compileHexSafe` prepends W3 boolean or #180/#213 fixed-width parameter gates,
     satisfied witnesses preserve exact `acceptAgreesClean`, while any non-canonical boolean
     or wrong-width byte witness is rejected (`scriptAcceptsClean = false`).

4. **SDK Constructor-Slot Splicing Correctness (`spliceConstructorSlots`):**
   * Models `packages/runar-sdk/src/contract.ts` slot splicing (replacing 1-byte `OP_0`
     `.placeholder` slots with `Emit.encodePushVal arg`).
   * **`spliceConstructorSlots_minimalData`:** Splicing arbitrary minimal-safe constructor
     arguments into minimal-data script segments unconditionally preserves BIP-62
     `checkMinimalDataBytes = true`.
   * **`spliceConstructorSlots_eq_directEmit`:** Splicing constructor args into emitted
     `.placeholder` ops yields byte-for-byte identical Bitcoin Script to direct emission
     with substituted `.push` ops.

5. **Universal BSV Script-Number & SDK State-Tail Round-Trip (`deserializeStateFields_serializeStateFields`):**
   * **`decodeMinimalLE_encodeMinimalLE`:** Universal proof (`∀ n : Int`) that
     `Stack.decodeMinimalLE (Stack.encodeMinimalLE n) = n`.
   * **`decodeMinimalLE_num2binEncode?`:** Universal proof (`∀ n target enc`) that whenever
     `Stack.num2binEncode? n target = some enc`, `enc.size = target` and
     `Stack.decodeMinimalLE enc = n`.
   * **`deserializeStateFields_serializeStateFields`:** Exact round-trip for the SDK state
     wire format (`packages/runar-sdk/src/state.ts`), plus C28 fail-closed rejection of
     trailing bytes (`deserializeStateFields_rejects_trailing`) and truncated blobs
     (`deserializeStateFields_rejects_truncated`).

All headline theorems are gated by `#audit_axioms` (`native_decide in TCB: false`).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace CompileHexSafeCapstone

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps scriptAccepts)
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.DeployWrappers
open RunarVerification.Script
open RunarVerification.Script.Emit
open RunarVerification.Pipeline

/-! ## Part 1: Exact `bytesToHex` / `hexToBytes` Bijection -/

private def hexCharToNibble? (c : Char) : Option Nat :=
  let n := c.toNat
  if 48 ≤ n ∧ n ≤ 57 then some (n - 48)
  else if 97 ≤ n ∧ n ≤ 102 then some (n - 87)
  else if 65 ≤ n ∧ n ≤ 70 then some (n - 55)
  else none

private def hexCharsToBytesList? : List Char → Option (List UInt8)
  | [] => some []
  | c1 :: c2 :: rest =>
      match hexCharToNibble? c1, hexCharToNibble? c2, hexCharsToBytesList? rest with
      | some hi, some lo, some tail => some (UInt8.ofNat (hi * 16 + lo) :: tail)
      | _, _, _ => none
  | [_] => none

/-- Exact inverse of `Emit.bytesToHex`: decodes an even-length hex string into raw bytes,
failing closed (`none`) on odd-length strings or non-hex characters. -/
def hexToBytes (s : String) : Option ByteArray :=
  (hexCharsToBytesList? s.toList).map (fun xs => ByteArray.mk xs.toArray)

private theorem nibble_roundTrip (v : Nat) (hv : v < 16) :
    hexCharToNibble? (if v < 10 then Char.ofNat (v + 48) else Char.ofNat (v + 87)) = some v := by
  have hCases : v = 0 ∨ v = 1 ∨ v = 2 ∨ v = 3 ∨ v = 4 ∨ v = 5 ∨ v = 6 ∨ v = 7 ∨
                v = 8 ∨ v = 9 ∨ v = 10 ∨ v = 11 ∨ v = 12 ∨ v = 13 ∨ v = 14 ∨ v = 15 := by omega
  rcases hCases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
                     rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

private theorem byteToHex_toList (b : UInt8) :
    (Emit.byteToHex b).toList =
      [ (if ((b >>> 4).toNat &&& 0xf) < 10 then Char.ofNat (((b >>> 4).toNat &&& 0xf) + 48)
         else Char.ofNat (((b >>> 4).toNat &&& 0xf) + 87)),
        (if (b.toNat &&& 0xf) < 10 then Char.ofNat ((b.toNat &&& 0xf) + 48)
         else Char.ofNat ((b.toNat &&& 0xf) + 87)) ] := by
  unfold Emit.byteToHex
  simp only [String.toList_ofList]
  rfl

private theorem byte_split_nibbles (b : UInt8) :
    UInt8.ofNat (((b >>> 4).toNat &&& 0xf) * 16 + (b.toNat &&& 0xf)) = b := by
  have hb : b.toNat < 256 := b.toNat_lt
  have hHi : (b >>> 4).toNat &&& 0xf = b.toNat / 16 := by
    have h1 : (b >>> 4).toNat = b.toNat / 16 := by
      have : (4 : UInt8).toNat = 4 := rfl
      simp [UInt8.toNat_shiftRight, this, Nat.shiftRight_eq_div_pow]
    rw [h1]
    change (b.toNat / 16) &&& (2 ^ 4 - 1) = b.toNat / 16
    rw [Nat.and_two_pow_sub_one_eq_mod]
    exact Nat.mod_eq_of_lt (by omega)
  have hLo : b.toNat &&& 0xf = b.toNat % 16 := by
    change b.toNat &&& (2 ^ 4 - 1) = b.toNat % 16
    rw [Nat.and_two_pow_sub_one_eq_mod]
  rw [hHi, hLo]
  have hRec : b.toNat / 16 * 16 + b.toNat % 16 = b.toNat := by omega
  rw [hRec, UInt8.ofNat_toNat]

private theorem hexCharsToBytesList?_append_byteToHex (b : UInt8) (rest : List Char) :
    hexCharsToBytesList? ((Emit.byteToHex b).toList ++ rest) =
      (hexCharsToBytesList? rest).map (fun xs => b :: xs) := by
  rw [byteToHex_toList]
  simp only [List.cons_append, List.nil_append]
  conv => lhs; unfold hexCharsToBytesList?
  have hHiLt : ((b >>> 4).toNat &&& 0xf) < 16 := by
    change ((b >>> 4).toNat &&& (2 ^ 4 - 1)) < 16
    rw [Nat.and_two_pow_sub_one_eq_mod]; omega
  have hLoLt : (b.toNat &&& 0xf) < 16 := by
    change (b.toNat &&& (2 ^ 4 - 1)) < 16
    rw [Nat.and_two_pow_sub_one_eq_mod]; omega
  rw [nibble_roundTrip _ hHiLt, nibble_roundTrip _ hLoLt]
  cases hexCharsToBytesList? rest with
  | none => rfl
  | some xs =>
      simp only [Option.map_some, Option.some.injEq, List.cons.injEq, and_true]
      exact byte_split_nibbles b

private theorem foldl_byteToHex_eq_concat (acc : String) (bs : List UInt8) :
    (bs.foldl (fun a x => a ++ Emit.byteToHex x) acc).toList =
      acc.toList ++ (bs.map (fun x => (Emit.byteToHex x).toList)).flatten := by
  induction bs generalizing acc with
  | nil => simp
  | cons b rest ih =>
      simp only [List.foldl_cons, List.map_cons, List.flatten_cons]
      rw [ih (acc ++ Emit.byteToHex b), String.toList_append, List.append_assoc]

private theorem hexCharsToBytesList?_bytesToHex_list (bs : List UInt8) :
    hexCharsToBytesList? ((bs.map (fun x => (Emit.byteToHex x).toList)).flatten) = some bs := by
  induction bs with
  | nil => rfl
  | cons b rest ih =>
      simp only [List.map_cons, List.flatten_cons]
      rw [hexCharsToBytesList?_append_byteToHex, ih]
      rfl

/-- **Exact Hex Round-Trip Theorem:**
For EVERY `ByteArray` `bs`, decoding `Emit.bytesToHex bs` with `hexToBytes` recovers `some bs`. -/
theorem hexToBytes_bytesToHex (bs : ByteArray) :
    hexToBytes (Emit.bytesToHex bs) = some bs := by
  unfold hexToBytes Emit.bytesToHex
  rw [foldl_byteToHex_eq_concat]
  simp only [String.toList_empty, List.nil_append]
  rw [hexCharsToBytesList?_bytesToHex_list]
  simp only [Option.map_some, Option.some.injEq]
  apply ByteArray.ext
  rw [Parse.ByteArray.toList_eq_data_toList]

/-! ## Part 2: R-095 Pin-Free Identity for `patchCodePartLenPins` -/

/-- Decidable detector for whether a raw byte stream contains an unpatched 9-byte R-095
`_codePart` length pin (`OP_DUP <04 00 00 00 00> OP_BIN2NUM (OP_NUMEQUAL|OP_GTE) OP_VERIFY`). -/
def hasCodePartLenPin : List UInt8 → Bool
  | 0x76 :: 0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c :: 0x69 :: rest =>
      if c == 0x9c || c == 0xa2 then true
      else hasCodePartLenPin (0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c :: 0x69 :: rest)
  | _ :: rest => hasCodePartLenPin rest
  | [] => false

private theorem patchCodePartLenPins_go_noPin (b0 b1 b2 b3 : UInt8) :
    ∀ (xs acc : List UInt8),
      hasCodePartLenPin xs = false →
      Pipeline.patchCodePartLenPins.go b0 b1 b2 b3 0x9c acc xs = acc.reverse ++ xs := by
  intro xs acc hNo
  refine Nat.strongRecOn (motive := fun k => ∀ xs acc, xs.length = k →
      hasCodePartLenPin xs = false →
      Pipeline.patchCodePartLenPins.go b0 b1 b2 b3 0x9c acc xs = acc.reverse ++ xs)
    xs.length ?_ xs acc rfl hNo
  intro k ih xs acc hLen hNo
  unfold Pipeline.patchCodePartLenPins.go
  split
  · rename_i c rest
    by_cases hC : (c == 0x9c || c == 0xa2) = true
    · unfold hasCodePartLenPin at hNo
      simp [hC] at hNo
    · have hCf : (c == 0x9c || c == 0xa2) = false := Bool.eq_false_iff.mpr hC
      unfold hasCodePartLenPin at hNo
      simp only [hCf, Bool.false_eq_true, ↓reduceIte] at hNo
      simp only [hCf, Bool.false_eq_true, ↓reduceIte]
      have hSub := ih (k - 1) (by simp at hLen; omega)
        (0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c :: 0x69 :: rest)
        (0x76 :: acc) (by simp at hLen; simp; omega) hNo
      rw [hSub, List.reverse_cons, List.append_assoc]
      rfl
  · rename_i x rest hNotPin
    have hNo' : hasCodePartLenPin rest = false := by
      rw [hasCodePartLenPin.eq_def] at hNo
      split at hNo
      · rename_i c r hEq
        injection hEq with h1 h2
        exfalso; exact hNotPin c r h1 h2
      · rename_i x' r' hEq
        injection hEq with _ hR; subst hR; exact hNo
      · rename_i hEq; cases hEq
    have hSub := ih (k - 1) (by simp at hLen; omega) rest (x :: acc) (by simp at hLen; omega) hNo'
    rw [hSub, List.reverse_cons, List.append_assoc]
    rfl
  · simp

/-- **R-095 Pin-Free Identity Theorem:**
Whenever `bs` contains no unpatched 9-byte R-095 `_codePart` length pin (true for all
stateless contracts and every script without `_codePart` length-pin sentinels),
`Pipeline.patchCodePartLenPins bs delta exact = bs`. -/
theorem patchCodePartLenPins_eq_self_of_noPin (bs : ByteArray) (delta : Nat) (exact : Bool)
    (hNoPin : hasCodePartLenPin bs.toList = false) :
    Pipeline.patchCodePartLenPins bs delta exact = bs := by
  unfold Pipeline.patchCodePartLenPins
  dsimp only
  rw [patchCodePartLenPins_go_noPin _ _ _ _ bs.toList [] hNoPin]
  simp only [List.reverse_nil, List.nil_append]
  apply ByteArray.ext
  rw [Parse.ByteArray.toList_eq_data_toList]

/-! ## Part 3: End-to-End `Pipeline.compileHexSafe` Capstones -/

/-- Exact byte-level bridge from `Pipeline.compileHexSafe` to `Pipeline.compileSafe`
for programs without injected parameter gates, hoisted `OP_CODESEPARATOR`, or unpatched
R-095 length pins. -/
theorem compileHexSafe_eq_compileSafe_bytes_of_unwrapped
    (p : ANFProgram) (hex : String)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hNoGates : (p.methods.any fun m => !(Pipeline.paramGatesForMethod p m).isEmpty) = false)
    (hNoHoist : ((Lower.lower p).methods.any (·.needsCodeSeparator)) = false)
    (hNoPin : hasCodePartLenPin
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue (peepholeProgram (Lower.lower p)))
        (Emit.emitFast (peepholeProgram (Lower.lower p)))).toList = false) :
    ∃ rawBytes : ByteArray,
      Pipeline.compileSafe p = .ok rawBytes ∧
      hexToBytes hex = some (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue (peepholeProgram (Lower.lower p)))
        rawBytes) := by
  unfold Pipeline.compileHexSafe at hCompileHex
  unfold Pipeline.compileSafe
  dsimp only [Bind.bind, Except.bind] at hCompileHex ⊢
  cases hVal : Pipeline.validateStackProgram (peepholeProgram (Lower.lower p)) with
  | error e =>
      rw [hVal] at hCompileHex
      cases hCompileHex
  | ok u =>
      rw [hVal] at hCompileHex
      simp only [hNoGates, hNoHoist, Bool.not_false, Bool.and_self, ↓reduceIte] at hCompileHex
      rw [patchCodePartLenPins_eq_self_of_noPin _ _ _ hNoPin] at hCompileHex
      injection hCompileHex with hHexEq
      refine ⟨Emit.emitFast (peepholeProgram (Lower.lower p)), rfl, ?_⟩
      rw [← hHexEq, hexToBytes_bytesToHex]

/-- **Headline `Pipeline.compileHexSafe` End-to-End Capstone (BIP-62 `MINIMALDATA` + `CLEANSTACK`):**
For ANY single-method ANF contract `p` accepted by the CompSim CF checker
(`compSimCFVerifiedB p = true`) whose `Pipeline.compileHexSafe p = .ok hex` runs without
injected param gates, hoisted `OP_CODESEPARATOR`, or R-095 pins, the decoded deployment
Bitcoin Script `bytes` (`hexToBytes hex = some bytes`) satisfies:
1. **BIP-62 `MINIMALDATA`**: `checkMinimalDataBytes bytes.toList = true`; and
2. **BIP-62 `CLEANSTACK` Observational Agreement**: `acceptAgreesClean` between ANF
   evaluation and `runParsedBytes bytes` on every well-typed witness! -/
theorem compileHexSafe_cf_acceptAgreesClean
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (hex : String)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hNoGates : (p.methods.any fun m => !(Pipeline.paramGatesForMethod p m).isEmpty) = false)
    (hNoHoist : ((Lower.lower p).methods.any (·.needsCodeSeparator)) = false)
    (hNoPin : hasCodePartLenPin
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue (peepholeProgram (Lower.lower p)))
        (Emit.emitFast (peepholeProgram (Lower.lower p)))).toList = false)
    (hMinSafe : programMinimalSafe (peepholeProgram (Lower.lower p)) = true)
    (hVer : CompSim.compSimCFVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hClean : checkCleanStackOps
      (foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops))
      m.params.length = true)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  obtain ⟨rawBytes, hCompileSafe, hHex⟩ :=
    compileHexSafe_eq_compileSafe_bytes_of_unwrapped p hex hCompileHex hNoGates hNoHoist hNoPin
  let stack := peepholeProgram (Lower.lower p)
  have hRawEq : rawBytes = Emit.emitFast stack := by
    unfold Pipeline.compileSafe at hCompileSafe
    dsimp only [Bind.bind, Except.bind] at hCompileSafe
    cases hV : Pipeline.validateStackProgram stack with
    | error e => rw [hV] at hCompileSafe; cases hCompileSafe
    | ok u =>
        rw [hV] at hCompileSafe
        injection hCompileSafe with hEq
        exact hEq.symm
  have hCleanRaw := compileSafe_compSim_cf_cleanStack_acceptAgrees
    p m Γ0 rawBytes initialAnf initialStack
    hVer hPub hClean hΓ0 hCompileSafe hInv hAlt0 hT hProps hParams
  refine ⟨Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) rawBytes, hHex, ?_, ?_, ?_⟩
  · rw [hRawEq]
    exact compileHexSafe_prePatch_minimalData stack hMinSafe
  · unfold acceptAgreesClean
    rw [r010CodeSeparatorPrologue_preserves_scriptAcceptsClean]
    exact hCleanRaw.1
  · intro sFinal hRun
    rw [r010CodeSeparatorPrologue_runParsedBytes_eq] at hRun
    exact hCleanRaw.2 sFinal hRun

/-- **Gated `compileHexSafe` Execution Theorem (Boolean & Fixed-Width Parameter Gates):**
When a deployment script prefixes a verified method body `bodyOps` with satisfied W3 boolean
and #180/#213 fixed-width parameter gates `gates` and an R-010 prologue, execution agrees
identically (including BIP-62 `CLEANSTACK`) with executing `bodyOps` directly — while any
failing gate causes immediate clean rejection (`scriptAcceptsClean = false`). -/
theorem gated_deploy_script_preserves_and_enforces_cleanStack
    (stack : StackProgram) (gates : List (List StackOp)) (bodyOps : List StackOp)
    (bs : ByteArray) (s : StackState)
    (hParse : Parse.parseScript bs = .ok (gates.flatten ++ bodyOps)) :
    (∀ g ∈ gates, runOps g s = .ok s) →
      scriptAcceptsClean
        (Pipeline.Soundness.runParsedBytes
          (Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) bs) s) =
      scriptAcceptsClean (runOps bodyOps s) := by
  intro hGates
  rw [r010CodeSeparatorPrologue_preserves_scriptAcceptsClean]
  unfold Pipeline.Soundness.runParsedBytes
  rw [hParse]
  exact congrArg scriptAcceptsClean (paramGates_compose_identity gates bodyOps s hGates)

/-- **Gated Rejection Corollary:** If ANY gate in `gates` rejects the witness `s` (e.g.
non-canonical boolean witness via `booleanParamGateOps_rejects_nonCanonical_bytes` or
wrong-width `PubKey`/`Sha256`/`Addr`/`Point` via `widthParamGateOps_rejects_wrong_width`)
and all prior gates succeed, the deployed script rejects with `scriptAcceptsClean = false`. -/
theorem gated_deploy_script_rejects_bad_witness
    (stack : StackProgram) (priorGates postGates : List (List StackOp))
    (badGate bodyOps : List StackOp) (bs : ByteArray) (s : StackState) (err : EvalError)
    (hParse : Parse.parseScript bs =
      .ok ((priorGates ++ [badGate] ++ postGates).flatten ++ bodyOps))
    (hPrior : ∀ g ∈ priorGates, runOps g s = .ok s)
    (hBad : runOps badGate s = .error err) :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes
        (Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) bs) s) = false := by
  rw [r010CodeSeparatorPrologue_preserves_scriptAcceptsClean]
  unfold Pipeline.Soundness.runParsedBytes
  rw [hParse]
  simp only [List.flatten_append, List.flatten_cons, List.flatten_nil,
    List.append_nil, List.append_assoc]
  change scriptAcceptsClean (runOps (priorGates.flatten ++ (badGate ++ (postGates.flatten ++ bodyOps))) s) = false
  rw [paramGates_compose_identity priorGates _ s hPrior]
  rw [Stack.Eval.runOps_append, hBad]
  rfl

/-! ## Part 4: SDK Constructor-Slot Splicing Correctness -/

/-- A compiled locking-script template segmented into literal script chunks and
`OP_0` (`0x00`) constructor placeholder slots, matching `artifact.constructorSlots`
in `packages/runar-sdk/src/contract.ts`. -/
inductive ScriptTemplatePart where
  | literal (bytes : List UInt8)
  | ctorSlot (paramIndex : Nat) (paramName : String)
  deriving Repr, DecidableEq

/-- Substitute constructor arguments into a template by replacing each `.ctorSlot i _`
with `Emit.encodePushVal (args i)`. Mirrors `RunarContract.getLockingScript()` slot splicing. -/
def spliceConstructorSlots (parts : List ScriptTemplatePart) (args : Nat → PushVal) : List UInt8 :=
  (parts.map fun
    | .literal bs => bs
    | .ctorSlot idx _ => (Emit.encodePushVal (args idx)).toList).flatten

/-- Substitute constructor arguments directly at the flat `StackOp` IR level before emission. -/
def substitutePlaceholdersFlat (args : Nat → PushVal) : List StackOp → List StackOp
  | [] => []
  | .placeholder idx _ :: rest => .push (args idx) :: substitutePlaceholdersFlat args rest
  | op :: rest => op :: substitutePlaceholdersFlat args rest

/-- Build the template parts of a flat (non-`ifOp`) `List StackOp` by emitting every
non-placeholder op verbatim and marking each `.placeholder` as a `.ctorSlot`. -/
def opsToTemplateParts : List StackOp → List ScriptTemplatePart
  | [] => []
  | .placeholder idx name :: rest => .ctorSlot idx name :: opsToTemplateParts rest
  | op :: rest => .literal (Emit.emitStackOp op).toList :: opsToTemplateParts rest

/-- Minimal-data safety predicate on a constructor `PushVal` argument (mirrors `opMinimalSafe`). -/
def pushValMinimalSafe (v : PushVal) : Bool :=
  opMinimalSafe (.push v)

private theorem encodePushVal_minimalData (v : PushVal) (h : pushValMinimalSafe v = true) :
    checkMinimalDataBytes (Emit.encodePushVal v).toList = true := by
  simpa [Emit.emitStackOp] using emitStackOp_minimalData (.push v) h

/-- **SDK Constructor-Slot Splicing BIP-62 `MINIMALDATA` Theorem:**
Replacing every constructor placeholder slot in a minimal-data script template with any
constructor argument `args i` satisfying `pushValMinimalSafe (args i) = true`
unconditionally preserves BIP-62 `checkMinimalDataBytes = true`! -/
theorem spliceConstructorSlots_minimalData
    (parts : List ScriptTemplatePart) (args : Nat → PushVal)
    (hLits : ∀ bs, .literal bs ∈ parts → checkMinimalDataBytes bs = true)
    (hArgs : ∀ idx name, .ctorSlot idx name ∈ parts → pushValMinimalSafe (args idx) = true) :
    checkMinimalDataBytes (spliceConstructorSlots parts args) = true := by
  induction parts with
  | nil =>
      simp only [spliceConstructorSlots, List.map_nil, List.flatten_nil]
      unfold checkMinimalDataBytes; rfl
  | cons part rest ih =>
      simp only [spliceConstructorSlots, List.map_cons, List.flatten_cons]
      apply checkMinimalDataBytes_append
      · cases part with
        | literal bs => exact hLits bs (List.mem_cons_self ..)
        | ctorSlot idx name =>
            exact encodePushVal_minimalData (args idx) (hArgs idx name (List.mem_cons_self ..))
      · exact ih
          (fun bs hbs => hLits bs (List.mem_cons_of_mem _ hbs))
          (fun idx name hmem => hArgs idx name (List.mem_cons_of_mem _ hmem))

private def flatNoIfOps : List StackOp → Bool
  | [] => true
  | .ifOp _ _ :: _ => false
  | _ :: rest => flatNoIfOps rest

private theorem emitOps_cons_toList (op : StackOp) (rest : List StackOp) :
    (Emit.emitOps (op :: rest)).toList = (Emit.emitStackOp op).toList ++ (Emit.emitOps rest).toList := by
  have hApp : Emit.emitOps (op :: rest) = Emit.emitStackOp op ++ Emit.emitOps rest := by
    cases rest with
    | nil => simp [Emit.emitOps]
    | cons _ _ => simp [Emit.emitOps]
  rw [hApp, Parse.ByteArray.toList_append]

/-- **SDK Constructor-Slot Splicing Exact Byte-Equivalence Theorem:**
For any flat op sequence `ops`, splicing concrete constructor values into the template's
placeholder slots produces **byte-for-byte identical** Bitcoin Script to directly emitting
`substitutePlaceholdersFlat args ops`! -/
theorem spliceConstructorSlots_eq_directEmit
    (ops : List StackOp) (args : Nat → PushVal) (hFlat : flatNoIfOps ops = true) :
    spliceConstructorSlots (opsToTemplateParts ops) args =
      (Emit.emitOps (substitutePlaceholdersFlat args ops)).toList := by
  induction ops with
  | nil =>
      simp [opsToTemplateParts, spliceConstructorSlots, substitutePlaceholdersFlat, Emit.emitOps,
        Parse.ByteArray.toList_eq_data_toList]
  | cons op rest ih =>
      cases op with
      | ifOp _ _ => simp [flatNoIfOps] at hFlat
      | placeholder idx name =>
          have hRest : flatNoIfOps rest = true := by simpa [flatNoIfOps] using hFlat
          simp only [opsToTemplateParts, spliceConstructorSlots, List.map_cons, List.flatten_cons,
            substitutePlaceholdersFlat]
          rw [emitOps_cons_toList]
          simp only [Emit.emitStackOp]
          congr 1
          exact ih hRest
      | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
        | opcode _ | pushCodesepIndex | rawBytes _ =>
          have hRest : flatNoIfOps rest = true := by simpa [flatNoIfOps] using hFlat
          simp only [opsToTemplateParts, spliceConstructorSlots, List.map_cons, List.flatten_cons,
            substitutePlaceholdersFlat]
          rw [emitOps_cons_toList]
          congr 1
          exact ih hRest

/-! ## Part 5: Universal Script-Number & SDK State-Tail Round-Trip Proofs -/

private theorem decodeMagnitudeLE_append (xs ys : List UInt8) :
    Stack.decodeMagnitudeLE (xs ++ ys) =
      Stack.decodeMagnitudeLE xs + 256 ^ xs.length * Stack.decodeMagnitudeLE ys := by
  induction xs with
  | nil => simp [Stack.decodeMagnitudeLE]
  | cons b bs ih =>
      simp only [List.cons_append, Stack.decodeMagnitudeLE, List.length_cons, ih]
      rw [Nat.pow_succ, Nat.mul_add]
      have hAssoc : 256 * (256 ^ bs.length * Stack.decodeMagnitudeLE ys) =
          256 ^ bs.length * 256 * Stack.decodeMagnitudeLE ys := by
        rw [Nat.mul_comm (256 ^ bs.length) 256, Nat.mul_assoc]
      omega

private theorem uint8_ofNat_toNat_eq (k : Nat) :
    (UInt8.ofNat k).toNat = k % 256 := by
  simp [UInt8.ofNat, UInt8.toNat]

private theorem decodeMagnitudeLE_absToBytesLE (n : Nat) :
    Stack.decodeMagnitudeLE (Stack.absToBytesLE n) = n := by
  refine Nat.strongRecOn n fun m ih => ?_
  conv => lhs; unfold Stack.absToBytesLE
  by_cases h0 : m = 0
  · subst h0; simp [Stack.decodeMagnitudeLE]
  · simp only [h0, ↓reduceDIte, Stack.decodeMagnitudeLE]
    have hLt : m >>> 8 < m := by
      have hpos : 0 < m := Nat.pos_of_ne_zero h0
      simpa [Nat.shiftRight_eq_div_pow] using Nat.div_lt_self hpos (by decide : (1 : Nat) < 2 ^ 8)
    rw [ih (m >>> 8) hLt]
    have hLo : (UInt8.ofNat (m &&& 0xff)).toNat = m % 256 := by
      rw [uint8_ofNat_toNat_eq]
      change (m &&& (2 ^ 8 - 1)) % 256 = m % 256
      rw [Nat.and_two_pow_sub_one_eq_mod]
      exact Nat.mod_eq_of_lt (Nat.mod_lt m (by decide))
    have hHi : m >>> 8 = m / 256 := by
      rw [Nat.shiftRight_eq_div_pow]
    rw [hLo, hHi]
    omega

private theorem absToBytesLE_ne_nil_of_ne_zero (n : Nat) (h : n ≠ 0) :
    Stack.absToBytesLE n ≠ [] := by
  conv => lhs; unfold Stack.absToBytesLE
  simp [h]

private theorem testBit_128_eq (i : Nat) :
    Nat.testBit 128 i = decide (i = 7) := by
  by_cases hi : i = 7
  · subst hi; decide
  · simp only [hi, decide_false]
    by_cases hLt : i < 8
    · have hCases : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 := by omega
      rcases hCases with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide
    · have hPow : 128 < 2 ^ i := by
        have h8 : (128 : Nat) < 2 ^ 8 := by decide
        have hMono : 2 ^ 8 ≤ 2 ^ i := Nat.pow_le_pow_right (by decide) (by omega)
        omega
      simp [Nat.testBit, Nat.shiftRight_eq_div_pow, Nat.div_eq_of_lt hPow]

private theorem uint8_and_7f_of_and_80_eq_zero (b : UInt8) (h : (b &&& 0x80) = 0) :
    b &&& 0x7f = b := by
  have h1 : b.toNat < 128 := by
    cases Nat.lt_or_ge b.toNat 128 with
    | inl hlt => exact hlt
    | inr hGe =>
        have hLt : b.toNat < 256 := b.toNat_lt
        have hBit : (b &&& 0x80).toNat.testBit 7 = true := by
          rw [UInt8.toNat_and, Nat.testBit_and]
          change b.toNat.testBit 7 && (128 : Nat).testBit 7 = true
          have hDiv : b.toNat / 128 = 1 := by omega
          have hT : b.toNat.testBit 7 = true := by
            simp [Nat.testBit, Nat.shiftRight_eq_div_pow, hDiv]
          rw [hT]; decide
        rw [h] at hBit
        exact absurd hBit (by decide)
  apply UInt8.toNat_inj.mp
  rw [UInt8.toNat_and]
  change b.toNat &&& (2 ^ 7 - 1) = b.toNat
  rw [Nat.and_two_pow_sub_one_eq_mod]
  exact Nat.mod_eq_of_lt h1

private theorem uint8_or_80_and_80 (b : UInt8) :
    ((b ||| 0x80) &&& 0x80) ≠ 0 := by
  intro h
  have hBit : ((b ||| 0x80) &&& 0x80).toNat.testBit 7 = true := by
    rw [UInt8.toNat_and, UInt8.toNat_or, Nat.testBit_and, Nat.testBit_or]
    change (b.toNat.testBit 7 || (128 : Nat).testBit 7) && (128 : Nat).testBit 7 = true
    have hT : (128 : Nat).testBit 7 = true := by decide
    simp [hT]
  rw [h] at hBit
  exact absurd hBit (by decide)

private theorem uint8_or_80_and_7f_of_and_80_eq_zero (b : UInt8) (h : (b &&& 0x80) = 0) :
    (b ||| 0x80) &&& 0x7f = b := by
  have h7f := uint8_and_7f_of_and_80_eq_zero b h
  apply UInt8.toNat_inj.mp
  have hDist : ((b ||| 0x80) &&& 0x7f).toNat = (b &&& 0x7f).toNat := by
    apply Nat.eq_of_testBit_eq
    intro i
    simp only [UInt8.toNat_and, UInt8.toNat_or, Nat.testBit_and, Nat.testBit_or]
    have h80 : (0x80 : UInt8).toNat = 128 := rfl
    have h7fN : (0x7f : UInt8).toNat = 127 := rfl
    rw [h80, h7fN, testBit_128_eq]
    by_cases hi : i = 7
    · subst hi; simp [show (127 : Nat).testBit 7 = false by decide]
    · simp [hi]
  rw [hDist, h7f]

private theorem uint8_and_7f_and_80 (b : UInt8) :
    (b &&& 0x7f) &&& 0x80 = 0 := by
  apply UInt8.toNat_inj.mp
  apply Nat.eq_of_testBit_eq
  intro i
  simp only [UInt8.toNat_and, Nat.testBit_and]
  have h80 : (0x80 : UInt8).toNat = 128 := rfl
  have h7fN : (0x7f : UInt8).toNat = 127 := rfl
  have h0N : (0 : UInt8).toNat = 0 := rfl
  rw [h80, h7fN, h0N, testBit_128_eq]
  by_cases hi : i = 7
  · subst hi; simp [show (127 : Nat).testBit 7 = false by decide]
  · simp [hi]

private theorem decodeMagnitudeLE_replicate_zero (k : Nat) :
    Stack.decodeMagnitudeLE (List.replicate k (0 : UInt8)) = 0 := by
  induction k with
  | zero => rfl
  | succ k ih =>
      simp [List.replicate_succ, Stack.decodeMagnitudeLE, ih]

private theorem decodeMinimalLE_body_last_zero (body : List UInt8) (signByte : UInt8)
    (hLow : signByte &&& 0x7f = 0) :
    Stack.decodeMinimalLE (ByteArray.mk (body ++ [signByte]).toArray) =
      if (signByte &&& 0x80) ≠ 0 then -(Stack.decodeMagnitudeLE body : Int)
      else (Stack.decodeMagnitudeLE body : Int) := by
  unfold Stack.decodeMinimalLE
  rw [Parse.ByteArray.toList_eq_data_toList]
  simp only [List.reverse_append, List.reverse_cons, List.reverse_nil,
    List.nil_append, List.cons_append, List.reverse_reverse, hLow]
  rw [decodeMagnitudeLE_append]
  simp [Stack.decodeMagnitudeLE]

/-- **Universal BSV Script-Number Round-Trip Theorem (`∀ n : Int`):**
For EVERY integer `n : Int` (positive, zero, or negative, arbitrarily large),
`Stack.decodeMinimalLE (Stack.encodeMinimalLE n) = n`. -/
theorem decodeMinimalLE_encodeMinimalLE (n : Int) :
    Stack.decodeMinimalLE (Stack.encodeMinimalLE n) = n := by
  by_cases h0 : n = 0
  · subst h0
    unfold Stack.encodeMinimalLE Stack.decodeMinimalLE
    rw [Parse.ByteArray.toList_eq_data_toList]
    rfl
  · unfold Stack.encodeMinimalLE
    simp only [h0, ↓reduceIte]
    have hNe : Stack.absToBytesLE n.natAbs ≠ [] :=
      absToBytesLE_ne_nil_of_ne_zero n.natAbs (Int.natAbs_ne_zero.mpr h0)
    have hRevNe : (Stack.absToBytesLE n.natAbs).reverse ≠ [] := by
      intro h; exact hNe (List.reverse_eq_nil_iff.mp h)
    cases hRev : (Stack.absToBytesLE n.natAbs).reverse with
    | nil => exact absurd hRev hRevNe
    | cons last revBody =>
        have hBytesEq : Stack.absToBytesLE n.natAbs = revBody.reverse ++ [last] := by
          have := congrArg List.reverse hRev
          simpa using this
        have hMag : Stack.decodeMagnitudeLE (revBody.reverse ++ [last]) = n.natAbs := by
          rw [← hBytesEq]; exact decodeMagnitudeLE_absToBytesLE n.natAbs
        by_cases hHigh : (last &&& 0x80) ≠ 0
        · dsimp only
          rw [if_pos hHigh]
          by_cases hNeg : n < 0
          · have hApp : revBody.reverse ++ [last, (0x80 : UInt8)] =
                (revBody.reverse ++ [last]) ++ [(0x80 : UInt8)] := by simp [List.append_assoc]
            rw [if_pos hNeg, hApp, decodeMinimalLE_body_last_zero (revBody.reverse ++ [last]) 0x80 (by decide)]
            have h80 : ((0x80 : UInt8) &&& 0x80) ≠ 0 := by decide
            rw [if_pos h80, hMag]
            omega
          · have hApp : revBody.reverse ++ [last, (0x00 : UInt8)] =
                (revBody.reverse ++ [last]) ++ [(0x00 : UInt8)] := by simp [List.append_assoc]
            rw [if_neg hNeg, hApp, decodeMinimalLE_body_last_zero (revBody.reverse ++ [last]) 0x00 (by decide)]
            have h00 : ¬(((0x00 : UInt8) &&& 0x80) ≠ 0) := by decide
            rw [if_neg h00, hMag]
            omega
        · have hHigh0 : last &&& 0x80 = 0 := Classical.not_not.mp hHigh
          dsimp only
          simp only [hHigh, ↓reduceIte]
          by_cases hNeg : n < 0
          · simp only [hNeg, ↓reduceIte]
            unfold Stack.decodeMinimalLE
            rw [Parse.ByteArray.toList_eq_data_toList]
            have hDec80 : decide (((last ||| 0x80) &&& 0x80) ≠ 0) = true :=
              decide_eq_true (uint8_or_80_and_80 last)
            simp only [List.reverse_append, List.reverse_cons,
              List.reverse_nil, List.nil_append, List.cons_append, List.reverse_reverse,
              hDec80, uint8_or_80_and_7f_of_and_80_eq_zero last hHigh0,
              ↓reduceIte, hMag]
            omega
          · simp only [hNeg, ↓reduceIte]
            unfold Stack.decodeMinimalLE
            rw [Parse.ByteArray.toList_eq_data_toList]
            have hDec0 : decide ((last &&& 0x80) ≠ 0) = false := decide_eq_false hHigh
            simp only [hRev, hDec0, Bool.false_eq_true, ↓reduceIte,
              uint8_and_7f_of_and_80_eq_zero last hHigh0, hMag]
            omega

/-- **Universal `OP_NUM2BIN` Round-Trip Theorem (`∀ n target enc`):**
Whenever `Stack.num2binEncode? n target = some enc`, `enc` has exact length `target` AND
`Stack.decodeMinimalLE enc = n` — covering the SDK's 8-byte `OP_NUM2BIN(8)` state encoding
across the ENTIRE 64-bit signed integer range `|n| < 2^63`! -/
theorem decodeMinimalLE_num2binEncode? (n : Int) (target : Nat) (enc : ByteArray)
    (hEnc : Stack.num2binEncode? n target = some enc) :
    enc.size = target ∧ Stack.decodeMinimalLE enc = n := by
  unfold Stack.num2binEncode? at hEnc
  by_cases h0 : n = 0
  · subst h0
    simp only [↓reduceIte, Option.some.injEq] at hEnc
    subst hEnc
    unfold Stack.padToSize
    have hList : (ByteArray.empty ++ ByteArray.mk (List.replicate (target - ByteArray.empty.size) (0 : UInt8)).toArray).toList =
        List.replicate target (0 : UInt8) := by
      rw [Parse.ByteArray.toList_append]
      have hEmp : ByteArray.empty.toList = [] := by
        rw [Parse.ByteArray.toList_eq_data_toList]; rfl
      have hEmpSz : ByteArray.empty.size = 0 := rfl
      rw [hEmp, hEmpSz, Nat.sub_zero, List.nil_append, Parse.ByteArray.toList_eq_data_toList]
    constructor
    · have hSz : (ByteArray.empty ++ ByteArray.mk (List.replicate (target - ByteArray.empty.size) (0 : UInt8)).toArray).size =
          (ByteArray.empty ++ ByteArray.mk (List.replicate (target - ByteArray.empty.size) (0 : UInt8)).toArray).toList.length := by
        rw [Parse.ByteArray.toList_eq_data_toList]; rfl
      rw [hSz, hList, List.length_replicate]
    · unfold Stack.decodeMinimalLE
      rw [hList]
      dsimp only
      cases target with
      | zero => rfl
      | succ k =>
          rw [List.reverse_replicate, List.replicate_succ]
          have h00 : ¬(((0 : UInt8) &&& 0x80) ≠ 0) := by decide
          have h7f : (0 : UInt8) &&& 0x7f = 0 := by decide
          simp only [List.reverse_replicate, h00, decide_false, Bool.false_eq_true, h7f, ↓reduceIte]
          have hApp : List.replicate k (0 : UInt8) ++ [0] = List.replicate (k + 1) (0 : UInt8) := by
            rw [List.replicate_succ']
          rw [hApp, decodeMagnitudeLE_replicate_zero]
          rfl
  · simp only [h0, ↓reduceIte] at hEnc
    have hDecMin0 : Stack.decodeMinimalLE (Stack.encodeMinimalLE n) = n :=
      decodeMinimalLE_encodeMinimalLE n
    generalize hMin : Stack.encodeMinimalLE n = minEnc at hEnc hDecMin0
    by_cases hOver : minEnc.size > target
    · simp [hOver] at hEnc
    · simp only [hOver, ↓reduceIte] at hEnc
      cases hRev : minEnc.toList.reverse with
      | nil => simp [hRev] at hEnc
      | cons last revBody =>
          simp only [hRev] at hEnc
          have hMinList : minEnc.toList = revBody.reverse ++ [last] := by
            have := congrArg List.reverse hRev
            simpa using this
          have hMinLen : minEnc.size = revBody.length + 1 := by
            have h1 : minEnc.size = minEnc.toList.length := by
              rw [Parse.ByteArray.toList_eq_data_toList]; rfl
            rw [h1, hMinList]; simp
          have hDecUnfold : Stack.decodeMinimalLE minEnc =
              if (last &&& 0x80) ≠ 0 then
                -(Stack.decodeMagnitudeLE (revBody.reverse ++ [last &&& 0x7f]) : Int)
              else
                (Stack.decodeMagnitudeLE (revBody.reverse ++ [last &&& 0x7f]) : Int) := by
            unfold Stack.decodeMinimalLE; simp [hRev]
          have hMagEq : Stack.decodeMagnitudeLE (revBody.reverse ++ [last &&& 0x7f]) = n.natAbs := by
            rw [hDecUnfold] at hDecMin0
            by_cases hs : (last &&& 0x80) ≠ 0
            · simp [hs] at hDecMin0; omega
            · simp [hs] at hDecMin0; omega
          by_cases hPad0 : target - minEnc.size = 0
          · simp only [hPad0, ↓reduceIte] at hEnc
            have h7f0 : (last &&& 0x7f) &&& 0x80 = 0 := uint8_and_7f_and_80 last
            by_cases hNeg : n < 0
            · simp only [hNeg, ↓reduceIte, Option.some.injEq] at hEnc
              subst hEnc
              constructor
              · change (revBody.reverse ++ [last &&& 0x7f ||| 0x80]).toArray.size = target
                simp; omega
              · unfold Stack.decodeMinimalLE
                rw [Parse.ByteArray.toList_eq_data_toList]
                have hDec80 : decide ((((last &&& 0x7f) ||| 0x80) &&& 0x80) ≠ 0) = true :=
                  decide_eq_true (uint8_or_80_and_80 (last &&& 0x7f))
                simp only [List.reverse_append, List.reverse_cons,
                  List.reverse_nil, List.nil_append, List.cons_append, List.reverse_reverse,
                  hDec80,
                  uint8_or_80_and_7f_of_and_80_eq_zero (last &&& 0x7f) h7f0,
                  ↓reduceIte, hMagEq]
                omega
            · simp only [hNeg, ↓reduceIte, Option.some.injEq] at hEnc
              subst hEnc
              constructor
              · change (revBody.reverse ++ [last &&& 0x7f]).toArray.size = target
                simp; omega
              · unfold Stack.decodeMinimalLE
                rw [Parse.ByteArray.toList_eq_data_toList]
                have hNot80 : ¬(((last &&& 0x7f) &&& 0x80) ≠ 0) := by rw [h7f0]; decide
                have hDec0 : decide (((last &&& 0x7f) &&& 0x80) ≠ 0) = false := decide_eq_false hNot80
                simp only [List.reverse_append, List.reverse_cons,
                  List.reverse_nil, List.nil_append, List.cons_append, List.reverse_reverse,
                  hDec0, Bool.false_eq_true,
                  uint8_and_7f_of_and_80_eq_zero (last &&& 0x7f) h7f0,
                  ↓reduceIte, hMagEq]
                omega
          · simp only [hPad0, ↓reduceIte, Option.some.injEq] at hEnc
            subst hEnc
            have hMidZeros : (List.replicate (target - minEnc.size) (0 : UInt8)).dropLast =
                List.replicate (target - minEnc.size - 1) (0 : UInt8) := by
              have hEq : target - minEnc.size = (target - minEnc.size - 1) + 1 := by omega
              conv => lhs; rw [hEq]
              rw [List.replicate_succ', List.dropLast_append_of_ne_nil (by simp),
                  List.dropLast_singleton, List.append_nil]
            constructor
            · change (revBody.reverse ++ [last &&& 0x7f] ++
                (List.replicate (target - minEnc.size) (0 : UInt8)).dropLast ++
                [if n < 0 then (0x80 : UInt8) else 0x00]).toArray.size = target
              rw [hMidZeros]; simp; omega
            · rw [hMidZeros]
              let signB : UInt8 := if n < 0 then 0x80 else 0x00
              have hLow0 : signB &&& 0x7f = 0 := by
                by_cases hNeg : n < 0 <;> simp [signB, hNeg] <;> decide
              rw [decodeMinimalLE_body_last_zero
                    (revBody.reverse ++ [last &&& 0x7f] ++ List.replicate (target - minEnc.size - 1) 0)
                    signB hLow0]
              rw [decodeMagnitudeLE_append, decodeMagnitudeLE_replicate_zero]
              simp only [Nat.mul_zero, Nat.add_zero, hMagEq]
              by_cases hNeg : n < 0
              · have h80 : (signB &&& 0x80) ≠ 0 := by simp [signB, hNeg]
                simp [h80]; omega
              · have h00 : ¬((signB &&& 0x80) ≠ 0) := by simp [signB, hNeg]
                simp [h00]; omega

/-! ### SDK State-Tail Wire Format (`packages/runar-sdk/src/state.ts`) -/

/-- State field schema matching `STATE_FIELD_WIDTHS` and `encodeStateValue`/`decodeStateValue`
in `packages/runar-sdk/src/state.ts`. -/
inductive StateFieldSpec where
  | bigint8                 -- 8-byte OP_NUM2BIN little-endian sign-magnitude
  | bool1                   -- 1 raw byte: 0x00 (false) or 0x01 (true)
  | fixedBytes (width : Nat) -- raw fixed-width bytes (PubKey 33, Sha256 32, Addr/Ripemd160 20, Point 64, P384Point 96)
  | varBytes                -- pushdata-framed ByteString (len < 2^32)
  deriving Repr, DecidableEq

/-- Typed state field runtime value. -/
inductive StateFieldVal where
  | vInt (n : Int)
  | vBool (b : Bool)
  | vBytes (bs : ByteArray)

instance : BEq StateFieldVal where
  beq
    | .vInt a, .vInt b => a == b
    | .vBool a, .vBool b => a == b
    | .vBytes a, .vBytes b => a.data == b.data
    | _, _ => false

/-- Encode a variable-length `ByteString` with Bitcoin Script pushdata length prefix
(matching `encodePushData` in `packages/runar-sdk/src/state.ts`). -/
def encodeVarBytesState (bs : ByteArray) : List UInt8 :=
  let n := bs.size
  if n ≤ 75 then
    UInt8.ofNat n :: bs.toList
  else if n ≤ 255 then
    0x4c :: UInt8.ofNat n :: bs.toList
  else if n ≤ 65535 then
    0x4d :: UInt8.ofNat (n &&& 0xff) :: UInt8.ofNat ((n >>> 8) &&& 0xff) :: bs.toList
  else
    0x4e :: UInt8.ofNat (n &&& 0xff) :: UInt8.ofNat ((n >>> 8) &&& 0xff) ::
      UInt8.ofNat ((n >>> 16) &&& 0xff) :: UInt8.ofNat ((n >>> 24) &&& 0xff) :: bs.toList

/-- Decode one pushdata-framed `ByteString` from a state byte stream, returning
`(payload, remainingBytes)` or `none` on truncation / malformed prefix. -/
def decodeVarBytesState : List UInt8 → Option (ByteArray × List UInt8)
  | [] => none
  | b :: rest =>
      let n := b.toNat
      if n ≤ 75 then
        if rest.length < n then none
        else some (ByteArray.mk (rest.take n).toArray, rest.drop n)
      else if n == 0x4c then
        match rest with
        | lenB :: tail =>
            let sz := lenB.toNat
            if tail.length < sz then none
            else some (ByteArray.mk (tail.take sz).toArray, tail.drop sz)
        | [] => none
      else if n == 0x4d then
        match rest with
        | lo :: hi :: tail =>
            let sz := lo.toNat + 256 * hi.toNat
            if tail.length < sz then none
            else some (ByteArray.mk (tail.take sz).toArray, tail.drop sz)
        | _ => none
      else if n == 0x4e then
        match rest with
        | b0 :: b1 :: b2 :: b3 :: tail =>
            let sz := b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat
            if tail.length < sz then none
            else some (ByteArray.mk (tail.take sz).toArray, tail.drop sz)
        | _ => none
      else none

/-- Encode one state field to raw bytes (failing closed on out-of-range integer or
wrong-width fixed bytes, matching `encodeStateValue` + `assertFixedWidthValue` in `state.ts`). -/
def serializeStateField : StateFieldSpec → StateFieldVal → Option (List UInt8)
  | .bigint8, .vInt n => (Stack.num2binEncode? n 8).map ByteArray.toList
  | .bool1, .vBool b => some [if b then 0x01 else 0x00]
  | .fixedBytes w, .vBytes bs => if bs.size = w then some bs.toList else none
  | .varBytes, .vBytes bs => if bs.size < 2 ^ 32 then some (encodeVarBytesState bs) else none
  | _, _ => none

/-- Decode one state field from the front of `bytes`, returning `(val, remainingBytes)` or
`none` on truncation or invalid boolean byte (C28 fail-closed). -/
def deserializeStateField : StateFieldSpec → List UInt8 → Option (StateFieldVal × List UInt8)
  | .bigint8, bytes =>
      if bytes.length < 8 then none
      else some (.vInt (Stack.decodeMinimalLE (ByteArray.mk (bytes.take 8).toArray)), bytes.drop 8)
  | .bool1, bytes =>
      match bytes with
      | 0x00 :: rest => some (.vBool false, rest)
      | 0x01 :: rest => some (.vBool true, rest)
      | _ => none
  | .fixedBytes w, bytes =>
      if bytes.length < w then none
      else some (.vBytes (ByteArray.mk (bytes.take w).toArray), bytes.drop w)
  | .varBytes, bytes =>
      (decodeVarBytesState bytes).map fun (bs, rest) => (.vBytes bs, rest)

/-- Serialize an ordered list of state fields into the post-`OP_RETURN` state blob. -/
def serializeStateFields : List (StateFieldSpec × StateFieldVal) → Option (List UInt8)
  | [] => some []
  | (spec, val) :: rest => do
      let hd ← serializeStateField spec val
      let tl ← serializeStateFields rest
      return hd ++ tl

private def deserializeStateFieldsAux :
    List StateFieldSpec → List UInt8 → Option (List StateFieldVal × List UInt8)
  | [], bytes => some ([], bytes)
  | spec :: rest, bytes => do
      let (v, rem1) ← deserializeStateField spec bytes
      let (vs, rem2) ← deserializeStateFieldsAux rest rem1
      return (v :: vs, rem2)

/-- Deserialize a post-`OP_RETURN` state blob against `schema`, failing closed (C28) on
BOTH truncation AND any leftover trailing bytes! -/
def deserializeStateFields (schema : List StateFieldSpec) (bytes : List UInt8) :
    Option (List StateFieldVal) :=
  match deserializeStateFieldsAux schema bytes with
  | some (vals, []) => some vals
  | _ => none

private theorem uint8_ofNat_and_ff (k : Nat) :
    (UInt8.ofNat (k &&& 0xff)).toNat = k % 256 := by
  rw [uint8_ofNat_toNat_eq]
  change (k &&& (2 ^ 8 - 1)) % 256 = k % 256
  rw [Nat.and_two_pow_sub_one_eq_mod]
  exact Nat.mod_eq_of_lt (Nat.mod_lt k (by decide))

private theorem decode_encode_le16 (n : Nat) (h : n ≤ 65535) :
    (UInt8.ofNat (n &&& 0xff)).toNat + 256 * (UInt8.ofNat ((n >>> 8) &&& 0xff)).toNat = n := by
  rw [uint8_ofNat_and_ff, uint8_ofNat_and_ff, Nat.shiftRight_eq_div_pow]
  have hlt : n / 256 < 256 := by omega
  change n % 256 + 256 * (n / 256 % 256) = n
  rw [Nat.mod_eq_of_lt hlt]; omega

private theorem decode_encode_le32 (n : Nat) (h : n < 2 ^ 32) :
    (UInt8.ofNat (n &&& 0xff)).toNat
      + 256 * (UInt8.ofNat ((n >>> 8) &&& 0xff)).toNat
      + 65536 * (UInt8.ofNat ((n >>> 16) &&& 0xff)).toNat
      + 16777216 * (UInt8.ofNat ((n >>> 24) &&& 0xff)).toNat = n := by
  rw [uint8_ofNat_and_ff, uint8_ofNat_and_ff, uint8_ofNat_and_ff, uint8_ofNat_and_ff]
  simp only [Nat.shiftRight_eq_div_pow]
  have hlt : n / 16777216 < 256 := by omega
  change n % 256 + 256 * (n / 256 % 256) + 65536 * (n / 65536 % 256) +
    16777216 * (n / 16777216 % 256) = n
  rw [Nat.mod_eq_of_lt hlt]; omega

private theorem byteArray_mk_toList (bs : ByteArray) :
    ByteArray.mk bs.toList.toArray = bs := by
  apply ByteArray.ext
  rw [Parse.ByteArray.toList_eq_data_toList]

private theorem deserializeStateField_serializeStateField
    (spec : StateFieldSpec) (val : StateFieldVal) (encoded rest : List UInt8)
    (hEnc : serializeStateField spec val = some encoded) :
    deserializeStateField spec (encoded ++ rest) = some (val, rest) := by
  cases spec with
  | bigint8 =>
      cases val with
      | vInt n =>
          unfold serializeStateField at hEnc
          cases hN2B : Stack.num2binEncode? n 8 with
          | none => simp [hN2B] at hEnc
          | some enc =>
              simp only [hN2B, Option.map_some, Option.some.injEq] at hEnc
              subst hEnc
              obtain ⟨hSz, hDec⟩ := decodeMinimalLE_num2binEncode? n 8 enc hN2B
              have hLen : enc.toList.length = 8 := by
                rw [Parse.ByteArray.toList_eq_data_toList]; exact hSz
              unfold deserializeStateField
              have hGe : ¬((enc.toList ++ rest).length < 8) := by simp [hLen]
              simp only [hGe, ↓reduceIte, List.take_append_of_le_length (Nat.le_of_eq hLen.symm),
                List.take_of_length_le (Nat.le_of_eq hLen),
                List.drop_append_of_le_length (Nat.le_of_eq hLen.symm),
                List.drop_of_length_le (Nat.le_of_eq hLen), List.nil_append,
                byteArray_mk_toList, hDec]
      | vBool _ => simp [serializeStateField] at hEnc
      | vBytes _ => simp [serializeStateField] at hEnc
  | bool1 =>
      cases val with
      | vBool b =>
          simp only [serializeStateField, Option.some.injEq] at hEnc
          subst hEnc
          cases b <;> rfl
      | vInt _ => simp [serializeStateField] at hEnc
      | vBytes _ => simp [serializeStateField] at hEnc
  | fixedBytes w =>
      cases val with
      | vBytes bs =>
          simp only [serializeStateField] at hEnc
          by_cases hW : bs.size = w
          · simp only [hW, ↓reduceIte, Option.some.injEq] at hEnc
            subst hEnc
            have hLen : bs.toList.length = w := by
              rw [Parse.ByteArray.toList_eq_data_toList]; exact hW
            unfold deserializeStateField
            have hGe : ¬((bs.toList ++ rest).length < w) := by simp [hLen]
            simp only [hGe, ↓reduceIte, List.take_append_of_le_length (Nat.le_of_eq hLen.symm),
              List.take_of_length_le (Nat.le_of_eq hLen),
              List.drop_append_of_le_length (Nat.le_of_eq hLen.symm),
              List.drop_of_length_le (Nat.le_of_eq hLen), List.nil_append,
              byteArray_mk_toList]
          · simp [hW] at hEnc
      | vInt _ => simp [serializeStateField] at hEnc
      | vBool _ => simp [serializeStateField] at hEnc
  | varBytes =>
      cases val with
      | vBytes bs =>
          simp only [serializeStateField] at hEnc
          by_cases hLt : bs.size < 2 ^ 32
          · simp only [hLt, ↓reduceIte, Option.some.injEq] at hEnc
            subst hEnc
            have hLen : bs.toList.length = bs.size := by
              rw [Parse.ByteArray.toList_eq_data_toList]; rfl
            unfold deserializeStateField decodeVarBytesState encodeVarBytesState
            by_cases h75 : bs.size ≤ 75
            · have hByte : (UInt8.ofNat bs.size).toNat = bs.size := by
                rw [uint8_ofNat_toNat_eq]; exact Nat.mod_eq_of_lt (by omega)
              have hGe : ¬((bs.toList ++ rest).length < bs.size) := by simp [hLen]
              simp only [h75, ↓reduceIte, List.cons_append, hByte, hGe,
                List.take_append_of_le_length (Nat.le_of_eq hLen.symm),
                List.take_of_length_le (Nat.le_of_eq hLen),
                List.drop_append_of_le_length (Nat.le_of_eq hLen.symm),
                List.drop_of_length_le (Nat.le_of_eq hLen), List.nil_append,
                byteArray_mk_toList, Option.map_some]
            · by_cases h255 : bs.size ≤ 255
              · have hByte : (UInt8.ofNat bs.size).toNat = bs.size := by
                  rw [uint8_ofNat_toNat_eq]; exact Nat.mod_eq_of_lt (by omega)
                have hGe : ¬((bs.toList ++ rest).length < bs.size) := by simp [hLen]
                have hNot75 : ¬((0x4c : UInt8).toNat ≤ 75) := by decide
                have h4c : ((0x4c : UInt8).toNat == 0x4c) = true := by decide
                simp only [h75, h255, ↓reduceIte, List.cons_append, hNot75, h4c, hByte, hGe,
                  List.take_append_of_le_length (Nat.le_of_eq hLen.symm),
                  List.take_of_length_le (Nat.le_of_eq hLen),
                  List.drop_append_of_le_length (Nat.le_of_eq hLen.symm),
                  List.drop_of_length_le (Nat.le_of_eq hLen), List.nil_append,
                  byteArray_mk_toList, Option.map_some]
              · by_cases h65535 : bs.size ≤ 65535
                · have hRec := decode_encode_le16 bs.size h65535
                  have hGe : ¬((bs.toList ++ rest).length < bs.size) := by simp [hLen]
                  have hNot75 : ¬((0x4d : UInt8).toNat ≤ 75) := by decide
                  have hNot4c : ((0x4d : UInt8).toNat == 0x4c) = false := by decide
                  have h4d : ((0x4d : UInt8).toNat == 0x4d) = true := by decide
                  simp only [h75, h255, h65535, ↓reduceIte, List.cons_append, hNot75, hNot4c, h4d,
                    Bool.false_eq_true, hRec, hGe,
                    List.take_append_of_le_length (Nat.le_of_eq hLen.symm),
                    List.take_of_length_le (Nat.le_of_eq hLen),
                    List.drop_append_of_le_length (Nat.le_of_eq hLen.symm),
                    List.drop_of_length_le (Nat.le_of_eq hLen), List.nil_append,
                    byteArray_mk_toList, Option.map_some]
                · have hRec := decode_encode_le32 bs.size hLt
                  have hGe : ¬((bs.toList ++ rest).length < bs.size) := by simp [hLen]
                  have hNot75 : ¬((0x4e : UInt8).toNat ≤ 75) := by decide
                  have hNot4c : ((0x4e : UInt8).toNat == 0x4c) = false := by decide
                  have hNot4d : ((0x4e : UInt8).toNat == 0x4d) = false := by decide
                  have h4e : ((0x4e : UInt8).toNat == 0x4e) = true := by decide
                  simp only [h75, h255, h65535, ↓reduceIte, List.cons_append, hNot75, hNot4c,
                    hNot4d, h4e, Bool.false_eq_true, hRec, hGe,
                    List.take_append_of_le_length (Nat.le_of_eq hLen.symm),
                    List.take_of_length_le (Nat.le_of_eq hLen),
                    List.drop_append_of_le_length (Nat.le_of_eq hLen.symm),
                    List.drop_of_length_le (Nat.le_of_eq hLen), List.nil_append,
                    byteArray_mk_toList, Option.map_some]
          · simp [hLt] at hEnc
      | vInt _ => simp [serializeStateField] at hEnc
      | vBool _ => simp [serializeStateField] at hEnc

private theorem deserializeStateFieldsAux_serializeStateFields
    (entries : List (StateFieldSpec × StateFieldVal)) (encoded trailing : List UInt8)
    (hEnc : serializeStateFields entries = some encoded) :
    deserializeStateFieldsAux (entries.map Prod.fst) (encoded ++ trailing) =
      some (entries.map Prod.snd, trailing) := by
  induction entries generalizing encoded with
  | nil =>
      simp only [serializeStateFields, Option.some.injEq] at hEnc
      subst hEnc
      rfl
  | cons entry rest ih =>
      rcases entry with ⟨spec, val⟩
      unfold serializeStateFields at hEnc
      dsimp only [Bind.bind, Option.bind, Pure.pure] at hEnc
      cases hHd : serializeStateField spec val with
      | none => simp [hHd] at hEnc
      | some hd =>
          rw [hHd] at hEnc
          cases hTl : serializeStateFields rest with
          | none => simp [hTl] at hEnc
          | some tl =>
              simp only [hTl, Option.some.injEq] at hEnc
              subst hEnc
              simp only [List.map_cons, deserializeStateFieldsAux, Bind.bind, Option.bind,
                Pure.pure, List.append_assoc]
              rw [deserializeStateField_serializeStateField spec val hd (tl ++ trailing) hHd]
              dsimp only
              rw [ih tl hTl]

/-- **Headline SDK State-Tail Round-Trip Theorem:**
For ANY state schema and ANY valid serialized state blob `encoded`,
`deserializeStateFields (entries.map Prod.fst) encoded = some (entries.map Prod.snd)`. -/
theorem deserializeStateFields_serializeStateFields
    (entries : List (StateFieldSpec × StateFieldVal)) (encoded : List UInt8)
    (hEnc : serializeStateFields entries = some encoded) :
    deserializeStateFields (entries.map Prod.fst) encoded = some (entries.map Prod.snd) := by
  unfold deserializeStateFields
  have h := deserializeStateFieldsAux_serializeStateFields entries encoded [] hEnc
  simp only [List.append_nil] at h
  rw [h]

/-- **C28 Fail-Closed Trailing-Bytes Rejection Theorem:**
Appending ANY non-empty trailing byte sequence `trailing ≠ []` to a valid serialized state
blob is unconditionally REJECTED (`none`) by `deserializeStateFields`! -/
theorem deserializeStateFields_rejects_trailing
    (entries : List (StateFieldSpec × StateFieldVal)) (encoded trailing : List UInt8)
    (hEnc : serializeStateFields entries = some encoded)
    (hNonEmpty : trailing ≠ []) :
    deserializeStateFields (entries.map Prod.fst) (encoded ++ trailing) = none := by
  unfold deserializeStateFields
  rw [deserializeStateFieldsAux_serializeStateFields entries encoded trailing hEnc]
  cases trailing with
  | nil => exact absurd rfl hNonEmpty
  | cons _ _ => rfl

/-- Fixed byte width of a fixed-width state schema (no `.varBytes`). -/
def fixedSchemaWidth : List StateFieldSpec → Option Nat
  | [] => some 0
  | .bigint8 :: rest => (fixedSchemaWidth rest).map (· + 8)
  | .bool1 :: rest => (fixedSchemaWidth rest).map (· + 1)
  | .fixedBytes w :: rest => (fixedSchemaWidth rest).map (· + w)
  | .varBytes :: _ => none

private theorem deserializeStateField_bool1_consumes
    (bytes : List UInt8) (v : StateFieldVal) (rem : List UInt8)
    (h : deserializeStateField .bool1 bytes = some (v, rem)) :
    bytes.length = 1 + rem.length := by
  cases bytes with
  | nil => simp [deserializeStateField] at h
  | cons b bs =>
      change (match b :: bs with
        | 0x00 :: rest => some (StateFieldVal.vBool false, rest)
        | 0x01 :: rest => some (StateFieldVal.vBool true, rest)
        | _ => none) = some (v, rem) at h
      by_cases hb0 : b = 0x00
      · subst hb0
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        rcases h with ⟨_, rfl⟩
        simp; omega
      · by_cases hb1 : b = 0x01
        · subst hb1
          simp only [Option.some.injEq, Prod.mk.injEq] at h
          rcases h with ⟨_, rfl⟩
          simp; omega
        · exfalso
          split at h
          · rename_i r hEq; injection hEq with hB _; exact hb0 hB
          · rename_i r hEq; injection hEq with hB _; exact hb1 hB
          · cases h

private theorem deserializeStateFieldsAux_fixed_consumes
    (schema : List StateFieldSpec) (w : Nat) (bytes : List UInt8)
    (vals : List StateFieldVal) (rem : List UInt8)
    (hW : fixedSchemaWidth schema = some w)
    (hDec : deserializeStateFieldsAux schema bytes = some (vals, rem)) :
    bytes.length = w + rem.length := by
  induction schema generalizing w bytes vals rem with
  | nil =>
      simp only [fixedSchemaWidth, Option.some.injEq] at hW
      subst hW
      simp only [deserializeStateFieldsAux, Option.some.injEq, Prod.mk.injEq] at hDec
      rcases hDec with ⟨_, rfl⟩
      omega
  | cons spec rest ih =>
      cases spec with
      | varBytes => simp [fixedSchemaWidth] at hW
      | bigint8 =>
          unfold fixedSchemaWidth at hW
          cases hRestW : fixedSchemaWidth rest with
          | none => simp [hRestW] at hW
          | some rw' =>
              simp only [hRestW, Option.map_some, Option.some.injEq] at hW
              subst hW
              unfold deserializeStateFieldsAux at hDec
              dsimp only [Bind.bind, Option.bind, Pure.pure] at hDec
              unfold deserializeStateField at hDec
              by_cases hLt : bytes.length < 8
              · simp [hLt] at hDec
              · simp only [hLt, ↓reduceIte] at hDec
                cases hAux : deserializeStateFieldsAux rest (bytes.drop 8) with
                | none => simp [hAux] at hDec
                | some p =>
                    rcases p with ⟨vs', rem'⟩
                    simp only [hAux, Option.some.injEq, Prod.mk.injEq] at hDec
                    have hSub := ih rw' (bytes.drop 8) vs' rem' hRestW hAux
                    simp only [List.length_drop] at hSub
                    rcases hDec with ⟨_, rfl⟩
                    omega
      | bool1 =>
          unfold fixedSchemaWidth at hW
          cases hRestW : fixedSchemaWidth rest with
          | none => simp [hRestW] at hW
          | some rw' =>
              simp only [hRestW, Option.map_some, Option.some.injEq] at hW
              subst hW
              unfold deserializeStateFieldsAux at hDec
              dsimp only [Bind.bind, Option.bind, Pure.pure] at hDec
              cases hStep : deserializeStateField .bool1 bytes with
              | none => simp [hStep] at hDec
              | some p1 =>
                  rcases p1 with ⟨v1, rem1⟩
                  simp only [hStep] at hDec
                  cases hAux : deserializeStateFieldsAux rest rem1 with
                  | none => simp [hAux] at hDec
                  | some p2 =>
                      rcases p2 with ⟨vs', rem'⟩
                      simp only [hAux, Option.some.injEq, Prod.mk.injEq] at hDec
                      have h1 := deserializeStateField_bool1_consumes bytes v1 rem1 hStep
                      have hSub := ih rw' rem1 vs' rem' hRestW hAux
                      rcases hDec with ⟨_, rfl⟩
                      omega
      | fixedBytes fw =>
          unfold fixedSchemaWidth at hW
          cases hRestW : fixedSchemaWidth rest with
          | none => simp [hRestW] at hW
          | some rw' =>
              simp only [hRestW, Option.map_some, Option.some.injEq] at hW
              subst hW
              unfold deserializeStateFieldsAux at hDec
              dsimp only [Bind.bind, Option.bind, Pure.pure] at hDec
              unfold deserializeStateField at hDec
              by_cases hLt : bytes.length < fw
              · simp [hLt] at hDec
              · simp only [hLt, ↓reduceIte] at hDec
                cases hAux : deserializeStateFieldsAux rest (bytes.drop fw) with
                | none => simp [hAux] at hDec
                | some p =>
                    rcases p with ⟨vs', rem'⟩
                    simp only [hAux, Option.some.injEq, Prod.mk.injEq] at hDec
                    have hSub := ih rw' (bytes.drop fw) vs' rem' hRestW hAux
                    simp only [List.length_drop] at hSub
                    rcases hDec with ⟨_, rfl⟩
                    omega

/-- **C28 Fail-Closed Truncation Rejection Theorem:**
Any state blob shorter than the declared fixed schema width `w` is unconditionally
REJECTED (`none`) by `deserializeStateFields`! -/
theorem deserializeStateFields_rejects_truncated
    (schema : List StateFieldSpec) (w : Nat) (bytes : List UInt8)
    (hW : fixedSchemaWidth schema = some w)
    (hShort : bytes.length < w) :
    deserializeStateFields schema bytes = none := by
  unfold deserializeStateFields
  cases hAux : deserializeStateFieldsAux schema bytes with
  | none => rfl
  | some p =>
      rcases p with ⟨vals, rem⟩
      have hLen := deserializeStateFieldsAux_fixed_consumes schema w bytes vals rem hW hAux
      omega

/-! ## Part 6: `#audit_axioms` Gate & Concrete `#guard` Smoke Suite -/

#audit_axioms hexToBytes_bytesToHex
#audit_axioms patchCodePartLenPins_eq_self_of_noPin
#audit_axioms compileHexSafe_eq_compileSafe_bytes_of_unwrapped
#audit_axioms compileHexSafe_cf_acceptAgreesClean
#audit_axioms gated_deploy_script_preserves_and_enforces_cleanStack
#audit_axioms gated_deploy_script_rejects_bad_witness
#audit_axioms spliceConstructorSlots_minimalData
#audit_axioms spliceConstructorSlots_eq_directEmit
#audit_axioms decodeMinimalLE_encodeMinimalLE
#audit_axioms decodeMinimalLE_num2binEncode?
#audit_axioms deserializeStateFields_serializeStateFields
#audit_axioms deserializeStateFields_rejects_trailing
#audit_axioms deserializeStateFields_rejects_truncated

-- Concrete anti-vacuity `#guard` tests:
#guard hexToBytes (Emit.bytesToHex (ByteArray.mk #[0x00, 0x51, 0x76, 0xa9, 0xab, 0xff])) ==
  some (ByteArray.mk #[0x00, 0x51, 0x76, 0xa9, 0xab, 0xff])
#guard hexToBytes "abc" == none
#guard hexToBytes "zz" == none

-- State round-trip + C28 fail-closed checks on [bigint8, bool1, fixedBytes 20, varBytes]:
private def sampleStateEntries : List (StateFieldSpec × StateFieldVal) :=
  [ (.bigint8, .vInt (-1000000))
  , (.bool1, .vBool true)
  , (.fixedBytes 20, .vBytes (ByteArray.mk (Array.replicate 20 0x42)))
  , (.varBytes, .vBytes (ByteArray.mk #[0xde, 0xad, 0xbe, 0xef])) ]

#guard
  match serializeStateFields sampleStateEntries with
  | some blob =>
      deserializeStateFields (sampleStateEntries.map Prod.fst) blob ==
        some (sampleStateEntries.map Prod.snd)
      && deserializeStateFields (sampleStateEntries.map Prod.fst) (blob ++ [0x00]) == none
      && deserializeStateFields [.bigint8, .bool1] (blob.take 8) == none
  | none => false

/-! ## Part 7 (Wave 29): Dispatch & Stateful `compileHexSafe` Capstones, Active R-095 Pin Patching, and BIP-146 `NULLFAIL` -/

/-- **Multi-Method Dispatch `Pipeline.compileHexSafe` Capstone (BIP-62 `MINIMALDATA` + `CLEANSTACK`):**
For ANY multi-method ANF contract `p` accepted by `compSimDispatchVerifiedB p = true` whose
`Pipeline.compileHexSafe p = .ok hex` runs without injected gates, hoisted `OP_CODESEPARATOR`,
or unpatched R-095 pins, the decoded deployment Bitcoin Script `bytes` satisfies:
1. BIP-62 `MINIMALDATA` (`checkMinimalDataBytes bytes.toList = true`),
2. Exact BIP-62 `CLEANSTACK` agreement (`acceptAgreesClean`) for every valid method selector `sel`,
3. Exact clean-stack invariant (`stack.length = 1 ∧ altstack = []`) on every accepting run, and
4. Clean rejection of every out-of-range selector (`sel < 0 ∨ sel ≥ pubCount`). -/
theorem compileHexSafe_dispatch_acceptAgreesClean
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hNoGates : (p.methods.any fun m => !(Pipeline.paramGatesForMethod p m).isEmpty) = false)
    (hNoHoist : ((Lower.lower p).methods.any (·.needsCodeSeparator)) = false)
    (hNoPin : hasCodePartLenPin
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue (peepholeProgram (Lower.lower p)))
        (Emit.emitFast (peepholeProgram (Lower.lower p)))).toList = false)
    (hMinSafe : programMinimalSafe (peepholeProgram (Lower.lower p)) = true)
    (hVer : CompSim.compSimDispatchVerifiedB p = true)
    (hClean :
      let m := (p.methods.filter (·.isPublic))[sel]'hSel
      checkCleanStackOps
        (foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops))
        m.params.length = true)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsP p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (∀ badSel : Int, badSel < 0 ∨ badSel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length →
        ∀ st : StackState,
          scriptAcceptsClean
            (Pipeline.Soundness.runParsedBytes bytes { st with stack := .vBigint badSel :: st.stack }) = false) := by
  obtain ⟨rawBytes, hCompileSafe, hHex⟩ :=
    compileHexSafe_eq_compileSafe_bytes_of_unwrapped p hex hCompileHex hNoGates hNoHoist hNoPin
  let stack := peepholeProgram (Lower.lower p)
  have hRawEq : rawBytes = Emit.emitFast stack := by
    unfold Pipeline.compileSafe at hCompileSafe
    dsimp only [Bind.bind, Except.bind] at hCompileSafe
    cases hV : Pipeline.validateStackProgram stack with
    | error e => rw [hV] at hCompileSafe; cases hCompileSafe
    | ok u =>
        rw [hV] at hCompileSafe
        injection hCompileSafe with hEq
        exact hEq.symm
  have hDisp := compileSafe_compSim_dispatch_cleanStack_acceptAgrees
    p rawBytes sel hSel Γ0 initialAnf initialStack
    hVer hCompileSafe hClean hΓ0 hInv hAlt0 hT hProps hParams
  refine ⟨Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) rawBytes, hHex, ?_, ?_, ?_, ?_⟩
  · rw [hRawEq]; exact compileHexSafe_prePatch_minimalData stack hMinSafe
  · unfold acceptAgreesClean
    rw [r010CodeSeparatorPrologue_preserves_scriptAcceptsClean]
    exact hDisp.1
  · intro sFinal hRun
    rw [r010CodeSeparatorPrologue_runParsedBytes_eq] at hRun
    exact hDisp.2 sFinal hRun
  · intro badSel hOut st
    rw [r010CodeSeparatorPrologue_preserves_scriptAcceptsClean]
    exact compileSafe_compSim_dispatch_invalid_selector_cleanRejects p rawBytes badSel hOut st hVer hCompileSafe

/-- **Stateful `OP_PUSH_TX` Low-S `Pipeline.compileHexSafe` Capstone (`MINIMALDATA` + `CLEANSTACK`):**
For ANY single-method stateful ANF contract `p` accepted by `compSimStatefulLowSVerifiedB p = true`
whose `Pipeline.compileHexSafe p = .ok hex` runs without injected gates, hoisted `OP_CODESEPARATOR`,
or unpatched R-095 pins, the decoded deployment Bitcoin Script `bytes` satisfies BOTH BIP-62
`MINIMALDATA` AND exact stateful BIP-62 `CLEANSTACK` observational agreement (`acceptAgreesClean`). -/
theorem compileHexSafe_stateful_acceptAgreesClean_lowS
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hNoGates : (p.methods.any fun m => !(Pipeline.paramGatesForMethod p m).isEmpty) = false)
    (hNoHoist : ((Lower.lower p).methods.any (·.needsCodeSeparator)) = false)
    (hNoPin : hasCodePartLenPin
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue (peepholeProgram (Lower.lower p)))
        (Emit.emitFast (peepholeProgram (Lower.lower p)))).toList = false)
    (hMinSafe : programMinimalSafe (peepholeProgram (Lower.lower p)) = true)
    (hVer : CompSim.compSimStatefulLowSVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody m.body = some sp)
    (hClean : checkStatefulCleanStackMethod p m sp.flag = true)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m)
      codePart Γ0 initialAnf initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
          codePart p.methods initialAnf m.body)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  obtain ⟨rawBytes, hCompileSafe, hHex⟩ :=
    compileHexSafe_eq_compileSafe_bytes_of_unwrapped p hex hCompileHex hNoGates hNoHoist hNoPin
  let stack := peepholeProgram (Lower.lower p)
  have hRawEq : rawBytes = Emit.emitFast stack := by
    unfold Pipeline.compileSafe at hCompileSafe
    dsimp only [Bind.bind, Except.bind] at hCompileSafe
    cases hV : Pipeline.validateStackProgram stack with
    | error e => rw [hV] at hCompileSafe; cases hCompileSafe
    | ok u =>
        rw [hV] at hCompileSafe
        injection hCompileSafe with hEq
        exact hEq.symm
  have hSt := compileSafe_compSim_stateful_cleanStack_lowS
    p m Γ0 codePart rawBytes sp initialAnf initialStack
    hVer hPub hSplit hClean hΓ0 hCompileSafe hOracle hEntry
  refine ⟨Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) rawBytes, hHex, ?_, ?_, ?_⟩
  · rw [hRawEq]; exact compileHexSafe_prePatch_minimalData stack hMinSafe
  · unfold acceptAgreesClean
    rw [r010CodeSeparatorPrologue_preserves_scriptAcceptsClean]
    exact hSt.1
  · intro sFinal hRun
    rw [r010CodeSeparatorPrologue_runParsedBytes_eq] at hRun
    exact hSt.2 sFinal hRun

/-! ### Active R-095 CodePart-Length Pin Patching Soundness -/

private theorem patchCodePartLenPins_go_length (b0 b1 b2 b3 op : UInt8) :
    ∀ (xs acc : List UInt8),
      (Pipeline.patchCodePartLenPins.go b0 b1 b2 b3 op acc xs).length = acc.length + xs.length := by
  intro xs acc
  refine Nat.strongRecOn (motive := fun k => ∀ xs acc, xs.length = k →
      (Pipeline.patchCodePartLenPins.go b0 b1 b2 b3 op acc xs).length = acc.length + xs.length)
    xs.length ?_ xs acc rfl
  intro k ih xs acc hLen
  unfold Pipeline.patchCodePartLenPins.go
  split
  · rename_i c rest
    by_cases hC : (c == 0x9c || c == 0xa2) = true
    · simp only [hC, ↓reduceIte]
      have hSub := ih (k - 9) (by simp at hLen; omega) rest
        (0x69 :: op :: 0x81 :: b3 :: b2 :: b1 :: b0 :: 0x04 :: 0x76 :: acc) (by simp at hLen; omega)
      rw [hSub]; simp at hLen ⊢; omega
    · have hCf : (c == 0x9c || c == 0xa2) = false := Bool.eq_false_iff.mpr hC
      simp only [hCf, Bool.false_eq_true, ↓reduceIte]
      have hSub := ih (k - 1) (by simp at hLen; omega)
        (0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c :: 0x69 :: rest)
        (0x76 :: acc) (by simp at hLen; simp; omega)
      rw [hSub]; simp at hLen ⊢; omega
  · rename_i x rest _
    have hSub := ih (k - 1) (by simp at hLen; omega) rest (x :: acc) (by simp at hLen; omega)
    rw [hSub]; simp at hLen ⊢; omega
  · simp

/-- **Active R-095 Pin-Patching Length Invariance:**
For EVERY compiled Bitcoin Script `bs` — including scripts containing arbitrary active
9-byte R-095 `_codePart` length pins — `Pipeline.patchCodePartLenPins bs delta exact`
preserves exact byte length (`size`), guaranteeing zero downstream offset drift. -/
theorem patchCodePartLenPins_size (bs : ByteArray) (delta : Nat) (exact : Bool) :
    (Pipeline.patchCodePartLenPins bs delta exact).size = bs.size := by
  unfold Pipeline.patchCodePartLenPins
  dsimp only
  change (ByteArray.mk (Pipeline.patchCodePartLenPins.go _ _ _ _ _ [] bs.toList).toArray).size = bs.size
  rw [ByteArray.size, List.size_toArray, patchCodePartLenPins_go_length]
  simp only [List.length_nil, Nat.zero_add]
  rw [Parse.ByteArray.toList_eq_data_toList]; rfl

/-- **Active R-095 Patched Pin Semantics & BIP-62 `MINIMALDATA`:**
Every patched 9-byte R-095 `_codePart` length pin
`[0x76, 0x04, b0, b1, b2, b3, 0x81, 0x9c, 0x69]` (`OP_DUP <4B LE> OP_BIN2NUM OP_NUMEQUAL OP_VERIFY`):
1. Unconditionally satisfies BIP-62 `MINIMALDATA` (`checkMinimalDataBytes`) for ALL 4-byte
   payloads `(b0, b1, b2, b3)` (4-byte direct push `0x04` is always minimal);
2. Parses cleanly and executes on any stack `.vBigint n :: rest` to `.ok s` (preserving `n`
   on top via `OP_DUP`) **if and only if** `n = decodeMinimalLE #[b0, b1, b2, b3]`, failing
   with `.assertFailed` otherwise! -/
theorem r095_patched_pin_minimalData_and_exec
    (b0 b1 b2 b3 : UInt8) (n : Int) (s : StackState) (rest : List ANF.Eval.Value)
    (hStk : s.stack = .vBigint n :: rest) :
    let pinBytes : List UInt8 := [0x76, 0x04, b0, b1, b2, b3, 0x81, 0x9c, 0x69]
    let target : Int := decodeMinimalLE (ByteArray.mk #[b0, b1, b2, b3])
    checkMinimalDataBytes pinBytes = true ∧
    Pipeline.Soundness.runParsedBytes (ByteArray.mk pinBytes.toArray) s =
      (if n = target then .ok s else .error .assertFailed) := by
  intro pinBytes target
  have hMin : checkMinimalDataBytes pinBytes = true := by
    simp [pinBytes, checkMinimalDataBytes]
  refine ⟨hMin, ?_⟩
  have hParse : Parse.parseScript (ByteArray.mk pinBytes.toArray) =
      .ok [.dup, .push (.bytes (ByteArray.mk #[b0, b1, b2, b3])),
           .opcode "OP_BIN2NUM", .opcode "OP_NUMEQUAL", .opcode "OP_VERIFY"] := by
    unfold Parse.parseScript
    rw [Parse.ByteArray.toList_eq_data_toList]
    rfl
  unfold Pipeline.Soundness.runParsedBytes
  rw [hParse]
  cases s with | mk stk alt outs prs pre =>
  simp only at hStk
  subst hStk
  simp only [runOps, Stack.Eval.stepNonIf, Stack.Eval.applyDup,
             Stack.Eval.runOpcode, Stack.Eval.liftIntBinNum, Stack.Eval.popN,
             StackState.pop?, StackState.push, Stack.Eval.asBytes?,
             Stack.Eval.asNum?, Stack.Eval.asInt?, Stack.Eval.asBool?, target]
  by_cases hEq : n = decodeMinimalLE (ByteArray.mk #[b0, b1, b2, b3])
  · simp [hEq]
  · simp [hEq]

/-! ### BIP-146 `SCRIPT_VERIFY_NULLFAIL` Consensus Hardening (Issue #106) -/

/-- BIP-146 `SCRIPT_VERIFY_NULLFAIL` semantics for `OP_CHECKSIG`:
a failing signature MUST be the empty byte vector (`EMPTY_SIG`, `sig.size = 0`);
any non-empty failing signature aborts script execution immediately with `.assertFailed`
instead of pushing `false`. -/
def checkSigNullFail (sig pk : ByteArray) : Except ANF.Eval.EvalError ANF.Eval.Value :=
  if ANF.Eval.Crypto.checkSig sig pk then
    .ok (.vBool true)
  else if sig.size == 0 then
    .ok (.vBool false)
  else
    .error .assertFailed

/-- Under BIP-146 `NULLFAIL`, `checkSigNullFail` agrees identically with standard
`OP_CHECKSIG` whenever the signature is either valid OR `EMPTY_SIG` (`ByteArray.empty`). -/
theorem nullFail_agrees_with_checkSig_on_valid_or_empty
    (sig pk : ByteArray)
    (hSafe : ANF.Eval.Crypto.checkSig sig pk = true ∨ sig = ByteArray.empty) :
    checkSigNullFail sig pk = .ok (.vBool (ANF.Eval.Crypto.checkSig sig pk)) := by
  unfold checkSigNullFail
  rcases hSafe with hValid | hEmpty
  · simp [hValid]
  · subst hEmpty
    have hSz : ByteArray.empty.size = 0 := rfl
    cases hC : ANF.Eval.Crypto.checkSig ByteArray.empty pk <;> simp [hSz]

/-- Under BIP-146 `NULLFAIL`, any non-empty failing signature is unconditionally rejected
with `.error .assertFailed`. -/
theorem nullFail_rejects_nonempty_invalid_sig
    (sig pk : ByteArray)
    (hInvalid : ANF.Eval.Crypto.checkSig sig pk = false)
    (hNonEmpty : sig.size ≠ 0) :
    checkSigNullFail sig pk = .error .assertFailed := by
  unfold checkSigNullFail
  have hNe : (sig.size == 0) = false := beq_false_of_ne hNonEmpty
  simp [hInvalid, hNe]

/-- **Issue #106 OR-CHECKSIG `EMPTY_SIG` Necessity Theorem:**
In a branched `checkSig(sigA, pkA) || checkSig(sigB, pkB)` authorization contract
evaluated under BIP-146 `NULLFAIL`, if branch A's signature is invalid
(`checkSig sigA pkA = false`), the OR-CHECKSIG succeeds **if and only if** the spender
passes `EMPTY_SIG` (`sigA.size = 0`) for the non-matching branch A AND a valid signature
`sigB` for branch B! -/
theorem nullFail_or_checksig_requires_empty_sig_for_fallback
    (sigA pkA sigB pkB : ByteArray)
    (hFailA : ANF.Eval.Crypto.checkSig sigA pkA = false) :
    ((do
        let a ← checkSigNullFail sigA pkA
        let b ← checkSigNullFail sigB pkB
        match a, b with
        | ANF.Eval.Value.vBool ba, ANF.Eval.Value.vBool bb =>
            .ok (ANF.Eval.Value.vBool (ba || bb))
        | _, _ => .error (.typeError "bool")) = .ok (ANF.Eval.Value.vBool true)) ↔
    (sigA.size = 0 ∧ ANF.Eval.Crypto.checkSig sigB pkB = true) := by
  constructor
  · intro hOk
    by_cases hSz : sigA.size = 0
    · have hA : checkSigNullFail sigA pkA = .ok (ANF.Eval.Value.vBool false) := by
        unfold checkSigNullFail; simp [hFailA, hSz]
      rw [hA] at hOk
      cases hB : ANF.Eval.Crypto.checkSig sigB pkB with
      | true => exact ⟨hSz, rfl⟩
      | false =>
          by_cases hSzB : sigB.size = 0
          · have hBRes : checkSigNullFail sigB pkB = .ok (ANF.Eval.Value.vBool false) := by
              unfold checkSigNullFail; simp [hB, hSzB]
            rw [hBRes] at hOk; simp [Bind.bind, Except.bind] at hOk
          · have hBRes : checkSigNullFail sigB pkB = .error .assertFailed :=
              nullFail_rejects_nonempty_invalid_sig sigB pkB hB hSzB
            rw [hBRes] at hOk; simp [Bind.bind, Except.bind] at hOk
    · rw [nullFail_rejects_nonempty_invalid_sig sigA pkA hFailA hSz] at hOk
      simp [Bind.bind, Except.bind] at hOk
  · rintro ⟨hSz, hValidB⟩
    have hA : checkSigNullFail sigA pkA = .ok (ANF.Eval.Value.vBool false) := by
      unfold checkSigNullFail; simp [hFailA, hSz]
    have hB : checkSigNullFail sigB pkB = .ok (ANF.Eval.Value.vBool true) := by
      unfold checkSigNullFail; simp [hValidB]
    simp [hA, hB, Bind.bind, Except.bind]

#audit_axioms compileHexSafe_dispatch_acceptAgreesClean
#audit_axioms compileHexSafe_stateful_acceptAgreesClean_lowS
#audit_axioms patchCodePartLenPins_size
#audit_axioms r095_patched_pin_minimalData_and_exec
#audit_axioms nullFail_agrees_with_checkSig_on_valid_or_empty
#audit_axioms nullFail_rejects_nonempty_invalid_sig
#audit_axioms nullFail_or_checksig_requires_empty_sig_for_fallback

/-! ## Part 8 (Wave 34): Multi-Method Stateful Dispatch `compileHexSafe` Capstone & Composed Active R-095 Pin Patching -/

/-- **Multi-Method Stateful Dispatch `Pipeline.compileHexSafe` Capstone (BIP-62 `MINIMALDATA` + `CLEANSTACK`):**
For ANY multi-method stateful contract `p` accepted by `compSimStatefulDispatchVerifiedB p = true`
whose `Pipeline.compileHexSafe p = .ok hex` runs without injected param gates, hoisted
`OP_CODESEPARATOR`, or unpatched R-095 pins, the decoded deployment Bitcoin Script `bytes` satisfies:
1. BIP-62 `MINIMALDATA` (`checkMinimalDataBytes bytes.toList = true`),
2. Exact stateful BIP-62 `CLEANSTACK` observational agreement (`acceptAgreesClean`) for every
   valid method selector `sel`,
3. Exact clean-stack invariant (`sFinal.stack.length = 1 ∧ sFinal.altstack = []`) on every
   accepting run, and
4. Clean rejection (`scriptAcceptsClean = false`) of every out-of-range selector
   (`badSel < 0 ∨ badSel ≥ pubCount`). -/
theorem compileHexSafe_statefulDispatch_acceptAgreesClean_lowS
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hNoGates : (p.methods.any fun m => !(Pipeline.paramGatesForMethod p m).isEmpty) = false)
    (hNoHoist : ((Lower.lower p).methods.any (·.needsCodeSeparator)) = false)
    (hNoPin : hasCodePartLenPin
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue (peepholeProgram (Lower.lower p)))
        (Emit.emitFast (peepholeProgram (Lower.lower p)))).toList = false)
    (hMinSafe : programMinimalSafe (peepholeProgram (Lower.lower p)) = true)
    (hVer : CompSim.compSimStatefulDispatchVerifiedB p = true)
    (hSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSel).body = some sp)
    (hClean : checkStatefulCleanStackMethod p ((p.methods.filter (·.isPublic))[sel]'hSel) sp.flag = true)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p ((p.methods.filter (·.isPublic))[sel]'hSel)
      (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
      codePart Γ0 initialAnf initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties
          (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
          codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (∀ badSel : Int, badSel < 0 ∨ badSel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length →
        ∀ st : StackState,
          scriptAcceptsClean
            (Pipeline.Soundness.runParsedBytes bytes { st with stack := .vBigint badSel :: st.stack }) = false) := by
  obtain ⟨rawBytes, hCompileSafe, hHex⟩ :=
    compileHexSafe_eq_compileSafe_bytes_of_unwrapped p hex hCompileHex hNoGates hNoHoist hNoPin
  let stack := peepholeProgram (Lower.lower p)
  have hRawEq : rawBytes = Emit.emitFast stack := by
    unfold Pipeline.compileSafe at hCompileSafe
    dsimp only [Bind.bind, Except.bind] at hCompileSafe
    cases hV : Pipeline.validateStackProgram stack with
    | error e => rw [hV] at hCompileSafe; cases hCompileSafe
    | ok u =>
        rw [hV] at hCompileSafe
        injection hCompileSafe with hEq
        exact hEq.symm
  have hSt := compileSafe_compSim_statefulDispatch_cleanStack_lowS
    p rawBytes sel hSel Γ0 codePart sp initialAnf initialStack
    hVer hCompileSafe hSplit hClean hΓ0 hOracle hEntry
  refine ⟨Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) rawBytes, hHex, ?_, ?_, ?_, ?_⟩
  · rw [hRawEq]; exact compileHexSafe_prePatch_minimalData stack hMinSafe
  · unfold acceptAgreesClean
    rw [r010CodeSeparatorPrologue_preserves_scriptAcceptsClean]
    exact hSt.1
  · intro sFinal hRun
    rw [r010CodeSeparatorPrologue_runParsedBytes_eq] at hRun
    exact hSt.2 sFinal hRun
  · intro badSel hOut st
    rw [r010CodeSeparatorPrologue_preserves_scriptAcceptsClean]
    exact compileSafe_compSim_statefulDispatch_invalid_selector_cleanRejects p rawBytes badSel hOut st hVer hCompileSafe

private theorem patchCodePartLenPins_go_singlePin (b0 b1 b2 b3 : UInt8) (c : UInt8)
    (hC : (c == 0x9c || c == 0xa2) = true) :
    ∀ (pre post acc : List UInt8),
      (∀ k, k < pre.length →
        match (pre ++ 0x76 :: 0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c :: 0x69 :: post).drop k with
        | 0x76 :: 0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c' :: 0x69 :: _ => (c' == 0x9c || c' == 0xa2) = false
        | _ => True) →
      hasCodePartLenPin post = false →
      Pipeline.patchCodePartLenPins.go b0 b1 b2 b3 0x9c acc
        (pre ++ 0x76 :: 0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c :: 0x69 :: post) =
      acc.reverse ++ pre ++ [0x76, 0x04, b0, b1, b2, b3, 0x81, 0x9c, 0x69] ++ post := by
  intro pre
  induction pre with
  | nil =>
      intro post acc _ hNoPost
      simp only [List.nil_append]
      unfold Pipeline.patchCodePartLenPins.go
      simp only [hC, ↓reduceIte]
      rw [patchCodePartLenPins_go_noPin b0 b1 b2 b3 post _ hNoPost]
      simp [List.reverse_cons, List.append_assoc]
  | cons x pre' ih =>
      intro post acc hNoCross hNoPost
      simp only [List.cons_append]
      have hHead := hNoCross 0 (by simp)
      simp only [List.drop_zero] at hHead
      have hTailCross : ∀ k, k < pre'.length →
          match (pre' ++ 0x76 :: 0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c :: 0x69 :: post).drop k with
          | 0x76 :: 0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c' :: 0x69 :: _ => (c' == 0x9c || c' == 0xa2) = false
          | _ => True := by
        intro k hk
        simpa using hNoCross (k + 1) (by simp; omega)
      have hStep := ih post (x :: acc) hTailCross hNoPost
      unfold Pipeline.patchCodePartLenPins.go
      split
      · rename_i c0 r0 hEq
        have hC0 : (c0 == 0x9c || c0 == 0xa2) = false := by
          simp only [List.cons_append] at hHead
          rw [hEq] at hHead
          exact hHead
        simp only [hC0, Bool.false_eq_true, ↓reduceIte]
        injection hEq with hX hRest
        subst hX
        have hEqR : (0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c0 :: 0x69 :: r0) =
            pre' ++ 0x76 :: 0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c :: 0x69 :: post := hRest.symm
        rw [hEqR, hStep]
        simp [List.reverse_cons, List.append_assoc]
      · rename_i x0 r0 _ hEq
        injection hEq with hX hRest
        subst hX
        have hEqR : r0 = pre' ++ 0x76 :: 0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c :: 0x69 :: post := hRest.symm
        rw [hEqR, hStep]
        simp [List.reverse_cons, List.append_assoc]
      · rename_i hEq; cases hEq

/-- **Wave 34 Composed Active R-095 Pin-Patching Theorem:**
For ANY stateful script `bs` containing an active 9-byte R-095 `_codePart` length pin
`pre ++ [0x76, 0x04, 0x00, 0x00, 0x00, 0x00, 0x81, c, 0x69] ++ post` (with `c ∈ {0x9c, 0xa2}`,
no pin spanning `pre`, and no pin in `post`), patching via `Pipeline.patchCodePartLenPins bs delta true`:
1. Rewrites the 9-byte sentinel in place to `[0x76, 0x04, b0, b1, b2, b3, 0x81, 0x9c, 0x69]`
   encoding the exact 4-byte LE target length `bs.size + delta` (preserving byte length `size`),
2. Preserves BIP-62 `MINIMALDATA` across the **entire patched script** whenever `pre` and `post`
   are minimal-data, and
3. Composes directly with `Pipeline.Soundness.runParsedBytes`: when the patched script parses as
   `preOps ++ pinOps ++ postOps` and `preOps` reaches `sMid` with `.vBigint n :: rest` on top,
   executing the patched script runs `postOps` from `sMid` iff `n = decodeMinimalLE #[b0, b1, b2, b3]`,
   and aborts with `.error .assertFailed` otherwise! -/
theorem patchCodePartLenPins_active_pin_bytes_minimalData_and_exec
    (bs : ByteArray) (delta : Nat) (pre post : List UInt8) (c : UInt8)
    (hC : (c == 0x9c || c == 0xa2) = true)
    (hDecomp : bs.toList = pre ++ 0x76 :: 0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c :: 0x69 :: post)
    (hNoCross : ∀ k, k < pre.length →
      match bs.toList.drop k with
      | 0x76 :: 0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c' :: 0x69 :: _ => (c' == 0x9c || c' == 0xa2) = false
      | _ => True)
    (hNoPost : hasCodePartLenPin post = false)
    (hMinPre : checkMinimalDataBytes pre = true)
    (hMinPost : checkMinimalDataBytes post = true) :
    let patched := Pipeline.patchCodePartLenPins bs delta true
    let totalLen := bs.size + delta
    let b0 : UInt8 := UInt8.ofNat (totalLen &&& 0xff)
    let b1 : UInt8 := UInt8.ofNat ((totalLen >>> 8) &&& 0xff)
    let b2 : UInt8 := UInt8.ofNat ((totalLen >>> 16) &&& 0xff)
    let b3 : UInt8 := UInt8.ofNat ((totalLen >>> 24) &&& 0xff)
    let pinOps : List StackOp :=
      [.dup, .push (.bytes (ByteArray.mk #[b0, b1, b2, b3])),
       .opcode "OP_BIN2NUM", .opcode "OP_NUMEQUAL", .opcode "OP_VERIFY"]
    patched.toList = pre ++ [0x76, 0x04, b0, b1, b2, b3, 0x81, 0x9c, 0x69] ++ post ∧
    patched.size = bs.size ∧
    checkMinimalDataBytes patched.toList = true ∧
    (∀ (preOps postOps : List StackOp) (s0 sMid : StackState) (n : Int) (rest : List ANF.Eval.Value),
      Parse.parseScript patched = .ok (preOps ++ pinOps ++ postOps) →
      runOps preOps s0 = .ok sMid →
      sMid.stack = .vBigint n :: rest →
      Pipeline.Soundness.runParsedBytes patched s0 =
        if n = decodeMinimalLE (ByteArray.mk #[b0, b1, b2, b3]) then runOps postOps sMid
        else .error .assertFailed) := by
  intro patched totalLen b0 b1 b2 b3 pinOps
  have hNoCross' : ∀ k, k < pre.length →
      match (pre ++ 0x76 :: 0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c :: 0x69 :: post).drop k with
      | 0x76 :: 0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c' :: 0x69 :: _ => (c' == 0x9c || c' == 0xa2) = false
      | _ => True := by
    intro k hk; rw [← hDecomp]; exact hNoCross k hk
  have hPatchedList : patched.toList = pre ++ [0x76, 0x04, b0, b1, b2, b3, 0x81, 0x9c, 0x69] ++ post := by
    dsimp only [patched, Pipeline.patchCodePartLenPins]
    rw [Parse.ByteArray.toList_eq_data_toList, List.toList_toArray]
    rw [hDecomp]
    have hGo := patchCodePartLenPins_go_singlePin b0 b1 b2 b3 c hC pre post [] hNoCross' hNoPost
    simpa [totalLen, b0, b1, b2, b3] using hGo
  refine ⟨hPatchedList, patchCodePartLenPins_size bs delta true, ?_, ?_⟩
  · rw [hPatchedList]
    have hMinPin : checkMinimalDataBytes [0x76, 0x04, b0, b1, b2, b3, 0x81, 0x9c, 0x69] = true := by
      simp [checkMinimalDataBytes]
    exact checkMinimalDataBytes_append _ _ (checkMinimalDataBytes_append _ _ hMinPre hMinPin) hMinPost
  · intro preOps postOps s0 sMid n rest hParse hPre hStk
    unfold Pipeline.Soundness.runParsedBytes
    rw [hParse]; dsimp only
    rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hPre]
    have hPinExec := (r095_patched_pin_minimalData_and_exec b0 b1 b2 b3 n sMid rest hStk).2
    have hParsePin : Parse.parseScript (ByteArray.mk ([0x76, 0x04, b0, b1, b2, b3, 0x81, 0x9c, 0x69] : List UInt8).toArray) = .ok pinOps := by
      unfold Parse.parseScript
      rw [Parse.ByteArray.toList_eq_data_toList]
      rfl
    unfold Pipeline.Soundness.runParsedBytes at hPinExec
    rw [hParsePin] at hPinExec
    dsimp only at hPinExec
    dsimp only [Bind.bind, Except.bind]
    rw [hPinExec]
    by_cases hEq : n = decodeMinimalLE (ByteArray.mk #[b0, b1, b2, b3]) <;> simp [hEq]

#audit_axioms compileHexSafe_statefulDispatch_acceptAgreesClean_lowS
#audit_axioms patchCodePartLenPins_active_pin_bytes_minimalData_and_exec

end CompileHexSafeCapstone
end CompSim
end RunarVerification.Stack
