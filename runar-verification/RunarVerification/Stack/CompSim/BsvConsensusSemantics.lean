import RunarVerification.Stack.CompSim.CompileHexSafeCapstone
import RunarVerification.AxiomAuditCmd

/-!
# Wave 55a: BSV Post-Genesis `OP_RETURN`, Numeric `MINIMALDATA`, `OP_0NOTEQUAL`, and Transaction-Bound `OP_CHECKSIG` / `NULLFAIL` (Audit Findings F3, D2, D6)

Zero-axiom, zero-`sorry`, zero-`native_decide` formalization closing the VM & consensus
correspondence gaps reported in F3, D2, and D6:

1. **Post-Genesis `OP_RETURN` Stateful Locking-Script Suffix Semantics (F3):**
   - `splitTopLevelOpReturn` scans raw Bitcoin Script bytes with exact push-data skipping
     (`0x01..0x4b`, `OP_PUSHDATA1/2/4`) and `OP_IF`/`OP_NOTIF`/`OP_ENDIF` nesting depth,
     stopping cleanly at the first top-level `OP_RETURN` (`0x6a`, depth 0).
   - **`runPostGenesisBytes_code_opReturn_state_eq`:** For ANY balanced-`if`, top-level-`OP_RETURN`-free
     compiled code prefix `codeBytes` and ANY arbitrary trailing `stateBytes : ByteArray`
     (including unparseable/raw serialized state or inscription payloads appended by the SDK's
     `getLockingScript()`), executing the full deployed stateful locking script
     `codeBytes ++ #[0x6a] ++ stateBytes` under post-Genesis BSV semantics produces the
     **EXACT SAME** `EvalResult StackState` (and `scriptAcceptsClean`) as executing `codeBytes`!

2. **Numeric `SCRIPT_VERIFY_MINIMALDATA` & `OP_BIN2NUM` Normalization (D6):**
   - `isMinimalScriptNum` matches BSV `CScriptNum(..., fRequireMinimal=true)` byte-for-byte.
   - **`encodeMinimalLE_isMinimalScriptNum`:** Every script number produced by `encodeMinimalLE`
     satisfies `isMinimalScriptNum = true`.
   - **`opBin2Num_normalizes_to_minimal`:** Running `OP_BIN2NUM` on ANY byte buffer (including
     non-minimal shift/bitwise outputs like `[0x00]`, `[0x80]`, `[0x01, 0x00]`) restores
     canonical minimal encoding while preserving exact `decodeMinimalLE` integer value.
   - **`op0NotEqual_bytes_17_accepts`:** Directly verifies the F3 byte sequence `01 11 92`
     (`push 17; OP_0NOTEQUAL`) accepts cleanly in Lean's proof-facing VM.

3. **Transaction-Bound `OP_CHECKSIG` + `OP_CODESEPARATOR` + BIP-146 `NULLFAIL` Semantics (F3, D2):**
   - `txBoundCheckSig` binds signature verification to a concrete `(ecdsaVerify, computeSighash)`
     at `lastCodeSepOffset`, enforces `SIGHASH_FORKID` (`0x40`), and aborts with `.error .assertFailed`
     on any non-empty failing signature under `flags.requireNullFail = true`.
   - Proves `txBoundCheckSig_nullFail_rejects_nonempty_invalid`, `txBoundCheckSig_requires_forkId`,
     `txBoundCheckSig_codeSep_isolation`, and exact agreement with base `OP_CHECKSIG` when
     all non-empty signatures succeed or are empty.
-/

namespace RunarVerification.Stack
namespace CompSim
namespace BsvConsensusSemantics

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps runOpcode asInt? asNum? asBytes? scriptAccepts)
open RunarVerification.Script
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone

/-! ## Part 1: Post-Genesis `OP_RETURN` Stateful Locking-Script Suffix Semantics (F3) -/

/-- Exact push payload length for a raw Bitcoin Script opcode byte `b` given the remaining
bytes `rest`. Returns `some (headerBytes, payloadBytes)` when `b` is a complete push
instruction (`0x01..0x4b`, `0x4c`, `0x4d`, `0x4e`), `none` for non-push opcodes or truncated pushes. -/
def pushInstructionLen (b : UInt8) (rest : List UInt8) : Option Nat :=
  let n := b.toNat
  if 1 ≤ n && n ≤ 0x4b then
    if rest.length ≥ n then some n else none
  else if n == 0x4c then
    match rest with
    | lenB :: tail =>
        let sz := lenB.toNat
        if tail.length ≥ sz then some (1 + sz) else none
    | [] => none
  else if n == 0x4d then
    match rest with
    | lo :: hi :: tail =>
        let sz := lo.toNat + 256 * hi.toNat
        if tail.length ≥ sz then some (2 + sz) else none
    | _ => none
  else if n == 0x4e then
    match rest with
    | b0 :: b1 :: b2 :: b3 :: tail =>
        let sz := b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat
        if tail.length ≥ sz then some (4 + sz) else none
    | _ => none
  else
    none

/-- Walk a Bitcoin Script byte list tracking `OP_IF`/`OP_NOTIF`/`OP_ENDIF` nesting `depth`.
Stops at the first top-level `OP_RETURN` (`0x6a`, `depth = 0`), returning `(prefixRev, some tail)`.
If no top-level `OP_RETURN` is encountered, returns `(allBytesRev, none)`. -/
def scanTopLevelOpReturnGo : List UInt8 → Nat → List UInt8 → List UInt8 × Option (List UInt8)
  | [], _, acc => (acc.reverse, none)
  | b :: rest, depth, acc =>
      match pushInstructionLen b rest with
      | some skip =>
          let payload := rest.take skip
          let after := rest.drop skip
          scanTopLevelOpReturnGo after depth ((b :: payload).reverse ++ acc)
      | none =>
          if b == 0x6a && depth == 0 then
            (acc.reverse, some rest)
          else if b == 0x63 || b == 0x64 then
            scanTopLevelOpReturnGo rest (depth + 1) (b :: acc)
          else if b == 0x68 then
            scanTopLevelOpReturnGo rest (depth - 1) (b :: acc)
          else
            scanTopLevelOpReturnGo rest depth (b :: acc)
termination_by bs _ _ => bs.length
decreasing_by
  all_goals simp_wf
  all_goals try simp only [List.length_drop]
  all_goals omega

/-- Split a deployed BSV post-Genesis locking script at its first top-level `OP_RETURN` (`0x6a`). -/
def splitTopLevelOpReturn (scriptBytes : ByteArray) : ByteArray × Option ByteArray :=
  match scanTopLevelOpReturnGo scriptBytes.toList 0 [] with
  | (pre, none) => (ByteArray.mk pre.toArray, none)
  | (pre, some suf) => (ByteArray.mk pre.toArray, some (ByteArray.mk suf.toArray))

/-- Predicate asserting a compiled code prefix has complete push instructions, balanced
`OP_IF`/`OP_NOTIF`/`OP_ENDIF` nesting (ending at depth 0), and no top-level `OP_RETURN`. -/
def codePrefixCleanForOpReturn : List UInt8 → Nat → Bool
  | [], depth => depth == 0
  | b :: rest, depth =>
      let n := b.toNat
      if 1 ≤ n && n ≤ 0x4b then
        if rest.length ≥ n then codePrefixCleanForOpReturn (rest.drop n) depth else false
      else if n == 0x4c then
        match rest with
        | lenB :: tail =>
            let sz := lenB.toNat
            if tail.length ≥ sz then codePrefixCleanForOpReturn (tail.drop sz) depth else false
        | [] => false
      else if n == 0x4d then
        match rest with
        | lo :: hi :: tail =>
            let sz := lo.toNat + 256 * hi.toNat
            if tail.length ≥ sz then codePrefixCleanForOpReturn (tail.drop sz) depth else false
        | _ => false
      else if n == 0x4e then
        match rest with
        | b0 :: b1 :: b2 :: b3 :: tail =>
            let sz := b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat
            if tail.length ≥ sz then codePrefixCleanForOpReturn (tail.drop sz) depth else false
        | _ => false
      else if b == 0x6a && depth == 0 then
        false
      else if b == 0x63 || b == 0x64 then
        codePrefixCleanForOpReturn rest (depth + 1)
      else if b == 0x68 then
        codePrefixCleanForOpReturn rest (depth - 1)
      else
        codePrefixCleanForOpReturn rest depth
termination_by bs _ => bs.length
decreasing_by
  all_goals simp_wf
  all_goals try simp only [List.length_drop]
  all_goals omega

/-- Post-Genesis BSV byte-level script execution: executes up to the first top-level
`OP_RETURN` (`0x6a`) and terminates cleanly without executing trailing state bytes. -/
def runPostGenesisBytes (scriptBytes : ByteArray) (s : StackState) : EvalResult StackState :=
  Pipeline.Soundness.runParsedBytes (splitTopLevelOpReturn scriptBytes).1 s

private theorem list_take_append_of_le {α : Type} {n : Nat} {xs ys : List α} (h : n ≤ xs.length) :
    (xs ++ ys).take n = xs.take n := by
  rw [List.take_append]
  have h0 : n - xs.length = 0 := Nat.sub_eq_zero_of_le h
  simp [h0]

private theorem list_drop_append_of_le {α : Type} {n : Nat} {xs ys : List α} (h : n ≤ xs.length) :
    (xs ++ ys).drop n = xs.drop n ++ ys := by
  rw [List.drop_append]
  have h0 : n - xs.length = 0 := Nat.sub_eq_zero_of_le h
  simp [h0]

private theorem scanTopLevelOpReturnGo_append_opReturn
    (code : List UInt8) (depth : Nat) (acc suf : List UInt8)
    (hClean : codePrefixCleanForOpReturn code depth = true) :
    scanTopLevelOpReturnGo (code ++ (0x6a :: suf)) depth acc =
      (acc.reverse ++ code, some suf) := by
  suffices h : ∀ (m : Nat) (code : List UInt8) (depth : Nat) (acc : List UInt8),
      codePrefixCleanForOpReturn code depth = true → code.length = m →
      scanTopLevelOpReturnGo (code ++ (0x6a :: suf)) depth acc = (acc.reverse ++ code, some suf) by
    exact h code.length code depth acc hClean rfl
  intro m
  refine Nat.strongRecOn m fun m ih => ?_
  intro code depth acc hClean hLen
  cases code with
      | nil =>
          simp only [codePrefixCleanForOpReturn, beq_iff_eq] at hClean
          subst hClean
          simp only [List.nil_append, List.append_nil]
          unfold scanTopLevelOpReturnGo
          have hNoPush : pushInstructionLen 0x6a suf = none := by
            unfold pushInstructionLen; rfl
          rw [hNoPush]
          simp
      | cons b rest =>
          unfold codePrefixCleanForOpReturn at hClean
          simp only [List.cons_append]
          unfold scanTopLevelOpReturnGo
          by_cases h1 : (1 ≤ b.toNat && b.toNat ≤ 0x4b) = true
          · simp only [h1, ↓reduceIte] at hClean
            split at hClean
            · rename_i hGe
              have hGeApp : (rest ++ 0x6a :: suf).length ≥ b.toNat := by
                simp only [List.length_append]; omega
              have hPush : pushInstructionLen b (rest ++ 0x6a :: suf) = some b.toNat := by
                unfold pushInstructionLen; simp only [h1, ↓reduceIte, hGeApp]
              rw [hPush]
              dsimp only
              rw [list_take_append_of_le hGe, list_drop_append_of_le hGe]
              have hDropLt : (rest.drop b.toNat).length < m := by
                simp only [List.length_cons] at hLen
                simp only [List.length_drop]; omega
              rw [ih (rest.drop b.toNat).length hDropLt (rest.drop b.toNat) depth _ hClean rfl]
              simp only [List.reverse_append, List.reverse_reverse, List.append_assoc,
                List.cons_append, List.take_append_drop]
            · cases hClean
          · simp only [h1, Bool.false_eq_true, ↓reduceIte] at hClean
            by_cases h4c : (b.toNat == 0x4c) = true
            · simp only [h4c, ↓reduceIte] at hClean
              cases rest with
              | nil => cases hClean
              | cons lenB tail =>
                  dsimp only at hClean
                  split at hClean
                  · rename_i hGe
                    have hGeApp : (tail ++ 0x6a :: suf).length ≥ lenB.toNat := by
                      simp only [List.length_append]; omega
                    have hPush : pushInstructionLen b (lenB :: tail ++ 0x6a :: suf) =
                        some (1 + lenB.toNat) := by
                      unfold pushInstructionLen
                      simp only [h1, Bool.false_eq_true, ↓reduceIte, h4c, List.cons_append,
                        hGeApp]
                    rw [hPush]; dsimp only
                    have hTake : (lenB :: tail ++ 0x6a :: suf).take (1 + lenB.toNat) =
                        lenB :: tail.take lenB.toNat := by
                      simp only [Nat.add_comm 1, List.cons_append, List.take_succ_cons]
                      rw [list_take_append_of_le hGe]
                    have hDrop : (lenB :: tail ++ 0x6a :: suf).drop (1 + lenB.toNat) =
                        tail.drop lenB.toNat ++ 0x6a :: suf := by
                      simp only [Nat.add_comm 1, List.cons_append, List.drop_succ_cons]
                      rw [list_drop_append_of_le hGe]
                    rw [hTake, hDrop]
                    have hDropLt : (tail.drop lenB.toNat).length < m := by
                      simp only [List.length_cons] at hLen
                      simp only [List.length_drop]; omega
                    rw [ih (tail.drop lenB.toNat).length hDropLt (tail.drop lenB.toNat) depth _ hClean rfl]
                    simp only [List.reverse_append, List.reverse_reverse, List.append_assoc,
                      List.cons_append, List.take_append_drop]
                  · cases hClean
            · simp only [h4c, Bool.false_eq_true, ↓reduceIte] at hClean
              by_cases h4d : (b.toNat == 0x4d) = true
              · simp only [h4d, ↓reduceIte] at hClean
                cases rest with
                | nil => cases hClean
                | cons lo rest1 =>
                    cases rest1 with
                    | nil => cases hClean
                    | cons hi tail =>
                        dsimp only at hClean
                        split at hClean
                        · rename_i hGe
                          have hGeApp : (tail ++ 0x6a :: suf).length ≥ lo.toNat + 256 * hi.toNat := by
                            simp only [List.length_append]; omega
                          have hPush : pushInstructionLen b (lo :: hi :: tail ++ 0x6a :: suf) =
                              some (2 + (lo.toNat + 256 * hi.toNat)) := by
                            unfold pushInstructionLen
                            simp only [h1, h4c, Bool.false_eq_true, ↓reduceIte, h4d,
                              List.cons_append, hGeApp]
                          rw [hPush]; dsimp only
                          have hTake : (lo :: hi :: tail ++ 0x6a :: suf).take (2 + (lo.toNat + 256 * hi.toNat)) =
                              lo :: hi :: tail.take (lo.toNat + 256 * hi.toNat) := by
                            have h2 : 2 + (lo.toNat + 256 * hi.toNat) = (lo.toNat + 256 * hi.toNat) + 1 + 1 := by omega
                            rw [h2]
                            simp only [List.cons_append, List.take_succ_cons]
                            rw [list_take_append_of_le hGe]
                          have hDrop : (lo :: hi :: tail ++ 0x6a :: suf).drop (2 + (lo.toNat + 256 * hi.toNat)) =
                              tail.drop (lo.toNat + 256 * hi.toNat) ++ 0x6a :: suf := by
                            have h2 : 2 + (lo.toNat + 256 * hi.toNat) = (lo.toNat + 256 * hi.toNat) + 1 + 1 := by omega
                            rw [h2]
                            simp only [List.cons_append, List.drop_succ_cons]
                            rw [list_drop_append_of_le hGe]
                          rw [hTake, hDrop]
                          have hDropLt : (tail.drop (lo.toNat + 256 * hi.toNat)).length < m := by
                            simp only [List.length_cons] at hLen
                            simp only [List.length_drop]; omega
                          rw [ih (tail.drop (lo.toNat + 256 * hi.toNat)).length hDropLt
                            (tail.drop (lo.toNat + 256 * hi.toNat)) depth _ hClean rfl]
                          simp only [List.reverse_append, List.reverse_reverse, List.append_assoc,
                            List.cons_append, List.take_append_drop]
                        · cases hClean
              · simp only [h4d, Bool.false_eq_true, ↓reduceIte] at hClean
                by_cases h4e : (b.toNat == 0x4e) = true
                · simp only [h4e, ↓reduceIte] at hClean
                  cases rest with
                  | nil => cases hClean
                  | cons b0 r1 =>
                  cases r1 with
                  | nil => cases hClean
                  | cons b1 r2 =>
                  cases r2 with
                  | nil => cases hClean
                  | cons b2 r3 =>
                  cases r3 with
                  | nil => cases hClean
                  | cons b3 tail =>
                      dsimp only at hClean
                      split at hClean
                      · rename_i hGe
                        let sz := b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat
                        have hGeApp : (tail ++ 0x6a :: suf).length ≥ sz := by
                          simp only [List.length_append]; omega
                        have hPush : pushInstructionLen b (b0 :: b1 :: b2 :: b3 :: tail ++ 0x6a :: suf) =
                            some (4 + sz) := by
                          unfold pushInstructionLen
                          simp only [h1, h4c, h4d, Bool.false_eq_true, ↓reduceIte, h4e,
                            List.cons_append, hGeApp, sz]
                        rw [hPush]; dsimp only
                        have hTake : (b0 :: b1 :: b2 :: b3 :: tail ++ 0x6a :: suf).take (4 + sz) =
                            b0 :: b1 :: b2 :: b3 :: tail.take sz := by
                          have h4 : 4 + sz = sz + 1 + 1 + 1 + 1 := by omega
                          rw [h4]
                          simp only [List.cons_append, List.take_succ_cons]
                          rw [list_take_append_of_le hGe]
                        have hDrop : (b0 :: b1 :: b2 :: b3 :: tail ++ 0x6a :: suf).drop (4 + sz) =
                            tail.drop sz ++ 0x6a :: suf := by
                          have h4 : 4 + sz = sz + 1 + 1 + 1 + 1 := by omega
                          rw [h4]
                          simp only [List.cons_append, List.drop_succ_cons]
                          rw [list_drop_append_of_le hGe]
                        rw [hTake, hDrop]
                        have hDropLt : (tail.drop sz).length < m := by
                          simp only [List.length_cons] at hLen
                          simp only [List.length_drop]; omega
                        rw [ih (tail.drop sz).length hDropLt (tail.drop sz) depth _ hClean rfl]
                        simp only [List.reverse_append, List.reverse_reverse, List.append_assoc,
                          List.cons_append, List.take_append_drop]
                      · cases hClean
                · simp only [h4e, Bool.false_eq_true, ↓reduceIte] at hClean
                  have hPush : pushInstructionLen b (rest ++ 0x6a :: suf) = none := by
                    unfold pushInstructionLen
                    simp only [h1, h4c, h4d, h4e, Bool.false_eq_true, ↓reduceIte]
                  rw [hPush]; dsimp only
                  have hRestLt : rest.length < m := by
                    simp only [List.length_cons] at hLen; omega
                  by_cases hRet : (b == 0x6a && depth == 0) = true
                  · simp only [hRet, ↓reduceIte] at hClean
                    cases hClean
                  · simp only [hRet, Bool.false_eq_true, ↓reduceIte] at hClean ⊢
                    by_cases hIf : (b == 0x63 || b == 0x64) = true
                    · simp only [hIf, ↓reduceIte] at hClean ⊢
                      rw [ih rest.length hRestLt rest (depth + 1) (b :: acc) hClean rfl]
                      simp [List.reverse_cons, List.append_assoc]
                    · simp only [hIf, Bool.false_eq_true, ↓reduceIte] at hClean ⊢
                      by_cases hEnd : (b == 0x68) = true
                      · simp only [hEnd, ↓reduceIte] at hClean ⊢
                        rw [ih rest.length hRestLt rest (depth - 1) (b :: acc) hClean rfl]
                        simp [List.reverse_cons, List.append_assoc]
                      · simp only [hEnd, Bool.false_eq_true, ↓reduceIte] at hClean ⊢
                        rw [ih rest.length hRestLt rest depth (b :: acc) hClean rfl]
                        simp [List.reverse_cons, List.append_assoc]

/-- Splitting `codeBytes ++ #[0x6a] ++ stateBytes` at its first top-level `OP_RETURN` recovers
exactly `(codeBytes, some stateBytes)` whenever `codePrefixCleanForOpReturn codeBytes.toList 0 = true`. -/
theorem splitTopLevelOpReturn_append_opReturn
    (codeBytes stateBytes : ByteArray)
    (hClean : codePrefixCleanForOpReturn codeBytes.toList 0 = true) :
    splitTopLevelOpReturn (codeBytes ++ ByteArray.mk #[0x6a] ++ stateBytes) =
      (codeBytes, some stateBytes) := by
  unfold splitTopLevelOpReturn
  have hToList : (codeBytes ++ ByteArray.mk #[0x6a] ++ stateBytes).toList =
      codeBytes.toList ++ (0x6a :: stateBytes.toList) := by
    rw [Parse.ByteArray.toList_append, Parse.ByteArray.toList_append]
    simp [Parse.ByteArray.toList_eq_data_toList]
  rw [hToList, scanTopLevelOpReturnGo_append_opReturn codeBytes.toList 0 [] stateBytes.toList hClean]
  simp only [List.reverse_nil, List.nil_append]
  have hMk1 : ByteArray.mk codeBytes.toList.toArray = codeBytes := by
    cases codeBytes with | mk arr => simp [Parse.ByteArray.toList_eq_data_toList]
  have hMk2 : ByteArray.mk stateBytes.toList.toArray = stateBytes := by
    cases stateBytes with | mk arr => simp [Parse.ByteArray.toList_eq_data_toList]
  rw [hMk1, hMk2]

private theorem scanTopLevelOpReturnGo_clean_only
    (code : List UInt8) (depth : Nat) (acc : List UInt8)
    (hClean : codePrefixCleanForOpReturn code depth = true) :
    scanTopLevelOpReturnGo code depth acc = (acc.reverse ++ code, none) := by
  suffices h : ∀ (m : Nat) (code : List UInt8) (depth : Nat) (acc : List UInt8),
      codePrefixCleanForOpReturn code depth = true → code.length = m →
      scanTopLevelOpReturnGo code depth acc = (acc.reverse ++ code, none) by
    exact h code.length code depth acc hClean rfl
  intro m
  refine Nat.strongRecOn m fun m ih => ?_
  intro code depth acc hClean hLen
  cases code with
  | nil => simp [scanTopLevelOpReturnGo]
  | cons b rest =>
      unfold codePrefixCleanForOpReturn at hClean
      unfold scanTopLevelOpReturnGo
      by_cases h1 : (1 ≤ b.toNat && b.toNat ≤ 0x4b) = true
      · simp only [h1, ↓reduceIte] at hClean
        split at hClean
        · rename_i hGe
          have hPush : pushInstructionLen b rest = some b.toNat := by
            unfold pushInstructionLen; simp only [h1, ↓reduceIte, hGe]
          rw [hPush]; dsimp only
          have hDropLt : (rest.drop b.toNat).length < m := by
            simp only [List.length_cons] at hLen; simp only [List.length_drop]; omega
          rw [ih (rest.drop b.toNat).length hDropLt (rest.drop b.toNat) depth _ hClean rfl]
          simp only [List.reverse_append, List.reverse_reverse, List.append_assoc,
            List.cons_append, List.take_append_drop]
        · cases hClean
      · simp only [h1, Bool.false_eq_true, ↓reduceIte] at hClean
        by_cases h4c : (b.toNat == 0x4c) = true
        · simp only [h4c, ↓reduceIte] at hClean
          cases rest with
          | nil => cases hClean
          | cons lenB tail =>
              dsimp only at hClean
              split at hClean
              · rename_i hGe
                have hPush : pushInstructionLen b (lenB :: tail) = some (1 + lenB.toNat) := by
                  unfold pushInstructionLen; simp only [h1, Bool.false_eq_true, ↓reduceIte, h4c, hGe]
                rw [hPush]; dsimp only
                have hTake : (lenB :: tail).take (1 + lenB.toNat) = lenB :: tail.take lenB.toNat := by
                  simp only [Nat.add_comm 1, List.take_succ_cons]
                have hDrop : (lenB :: tail).drop (1 + lenB.toNat) = tail.drop lenB.toNat := by
                  simp only [Nat.add_comm 1, List.drop_succ_cons]
                rw [hTake, hDrop]
                have hDropLt : (tail.drop lenB.toNat).length < m := by
                  simp only [List.length_cons] at hLen; simp only [List.length_drop]; omega
                rw [ih (tail.drop lenB.toNat).length hDropLt (tail.drop lenB.toNat) depth _ hClean rfl]
                simp only [List.reverse_append, List.reverse_reverse, List.append_assoc,
                  List.cons_append, List.take_append_drop]
              · cases hClean
        · simp only [h4c, Bool.false_eq_true, ↓reduceIte] at hClean
          by_cases h4d : (b.toNat == 0x4d) = true
          · simp only [h4d, ↓reduceIte] at hClean
            cases rest with
            | nil => cases hClean
            | cons lo tail1 =>
                cases tail1 with
                | nil => cases hClean
                | cons hi tail =>
                    dsimp only at hClean
                    split at hClean
                    · rename_i hGe
                      let sz := lo.toNat + 256 * hi.toNat
                      have hPush : pushInstructionLen b (lo :: hi :: tail) = some (2 + sz) := by
                        unfold pushInstructionLen
                        simp only [h1, h4c, Bool.false_eq_true, ↓reduceIte, h4d]
                        simp only [sz, hGe, ↓reduceIte]
                      rw [hPush]; dsimp only
                      have hTake : (lo :: hi :: tail).take (2 + sz) = lo :: hi :: tail.take sz := by
                        have hEq : 2 + sz = (sz + 1) + 1 := by omega
                        rw [hEq, List.take_succ_cons, List.take_succ_cons]
                      have hDrop : (lo :: hi :: tail).drop (2 + sz) = tail.drop sz := by
                        have hEq : 2 + sz = (sz + 1) + 1 := by omega
                        rw [hEq, List.drop_succ_cons, List.drop_succ_cons]
                      rw [hTake, hDrop]
                      have hDropLt : (tail.drop sz).length < m := by
                        simp only [List.length_cons] at hLen; simp only [List.length_drop]; omega
                      rw [ih (tail.drop sz).length hDropLt (tail.drop sz) depth _ hClean rfl]
                      simp only [List.reverse_append, List.reverse_reverse, List.append_assoc,
                        List.cons_append, List.take_append_drop]
                    · cases hClean
          · simp only [h4d, Bool.false_eq_true, ↓reduceIte] at hClean
            by_cases h4e : (b.toNat == 0x4e) = true
            · simp only [h4e, ↓reduceIte] at hClean
              cases rest with
              | nil => cases hClean
              | cons b0 t1 =>
                cases t1 with
                | nil => cases hClean
                | cons b1 t2 =>
                  cases t2 with
                  | nil => cases hClean
                  | cons b2 t3 =>
                    cases t3 with
                    | nil => cases hClean
                    | cons b3 tail =>
                        dsimp only at hClean
                        split at hClean
                        · rename_i hGe
                          let sz := b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat
                          have hPush : pushInstructionLen b (b0 :: b1 :: b2 :: b3 :: tail) = some (4 + sz) := by
                            unfold pushInstructionLen
                            simp only [h1, h4c, h4d, Bool.false_eq_true, ↓reduceIte, h4e]
                            simp only [sz, hGe, ↓reduceIte]
                          rw [hPush]; dsimp only
                          have hTake : (b0 :: b1 :: b2 :: b3 :: tail).take (4 + sz) =
                              b0 :: b1 :: b2 :: b3 :: tail.take sz := by
                            have hEq : 4 + sz = (((sz + 1) + 1) + 1) + 1 := by omega
                            rw [hEq, List.take_succ_cons, List.take_succ_cons, List.take_succ_cons, List.take_succ_cons]
                          have hDrop : (b0 :: b1 :: b2 :: b3 :: tail).drop (4 + sz) = tail.drop sz := by
                            have hEq : 4 + sz = (((sz + 1) + 1) + 1) + 1 := by omega
                            rw [hEq, List.drop_succ_cons, List.drop_succ_cons, List.drop_succ_cons, List.drop_succ_cons]
                          rw [hTake, hDrop]
                          have hDropLt : (tail.drop sz).length < m := by
                            simp only [List.length_cons] at hLen; simp only [List.length_drop]; omega
                          rw [ih (tail.drop sz).length hDropLt (tail.drop sz) depth _ hClean rfl]
                          simp only [List.reverse_append, List.reverse_reverse, List.append_assoc,
                            List.cons_append, List.take_append_drop]
                        · cases hClean
            · simp only [h4e, Bool.false_eq_true, ↓reduceIte] at hClean
              have hPush : pushInstructionLen b rest = none := by
                unfold pushInstructionLen
                simp only [h1, h4c, h4d, h4e, Bool.false_eq_true, ↓reduceIte]
              rw [hPush]; dsimp only
              have hRestLt : rest.length < m := by simp only [List.length_cons] at hLen; omega
              by_cases hRet : (b == 0x6a && depth == 0) = true
              · simp only [hRet, ↓reduceIte] at hClean; cases hClean
              · simp only [hRet, Bool.false_eq_true, ↓reduceIte] at hClean ⊢
                by_cases hIf : (b == 0x63 || b == 0x64) = true
                · simp only [hIf, ↓reduceIte] at hClean ⊢
                  rw [ih rest.length hRestLt rest (depth + 1) (b :: acc) hClean rfl]
                  simp [List.reverse_cons, List.append_assoc]
                · simp only [hIf, Bool.false_eq_true, ↓reduceIte] at hClean ⊢
                  by_cases hEnd : (b == 0x68) = true
                  · simp only [hEnd, ↓reduceIte] at hClean ⊢
                    rw [ih rest.length hRestLt rest (depth - 1) (b :: acc) hClean rfl]
                    simp [List.reverse_cons, List.append_assoc]
                  · simp only [hEnd, Bool.false_eq_true, ↓reduceIte] at hClean ⊢
                    rw [ih rest.length hRestLt rest depth (b :: acc) hClean rfl]
                    simp [List.reverse_cons, List.append_assoc]

/-- Splitting a clean top-level-`OP_RETURN`-free `codeBytes` returns `(codeBytes, none)`. -/
theorem splitTopLevelOpReturn_clean_self
    (codeBytes : ByteArray)
    (hClean : codePrefixCleanForOpReturn codeBytes.toList 0 = true) :
    splitTopLevelOpReturn codeBytes = (codeBytes, none) := by
  unfold splitTopLevelOpReturn
  rw [scanTopLevelOpReturnGo_clean_only codeBytes.toList 0 [] hClean]
  simp only [List.reverse_nil, List.nil_append]
  have hMk : ByteArray.mk codeBytes.toList.toArray = codeBytes := by
    cases codeBytes with | mk arr => simp [Parse.ByteArray.toList_eq_data_toList]
  rw [hMk]

/-- **Wave 55a Post-Genesis `OP_RETURN` Stateful Locking-Script Suffix Theorem (Audit Finding F3):**
For ANY compiled code prefix `codeBytes` satisfying `codePrefixCleanForOpReturn codeBytes.toList 0 = true`
and ANY arbitrary trailing `stateBytes : ByteArray` (serialized state, inscription envelope,
or even unparseable raw bytes appended by `RunarContract.getLockingScript()`), post-Genesis
execution of the full deployed stateful locking script `codeBytes ++ #[0x6a] ++ stateBytes`
is **identical** to `Pipeline.Soundness.runParsedBytes codeBytes`! -/
theorem runPostGenesisBytes_code_opReturn_state_eq
    (codeBytes stateBytes : ByteArray) (s : StackState)
    (hClean : codePrefixCleanForOpReturn codeBytes.toList 0 = true) :
    runPostGenesisBytes (codeBytes ++ ByteArray.mk #[0x6a] ++ stateBytes) s =
      Pipeline.Soundness.runParsedBytes codeBytes s := by
  unfold runPostGenesisBytes
  rw [splitTopLevelOpReturn_append_opReturn codeBytes stateBytes hClean]

/-! ## Part 2: Numeric `SCRIPT_VERIFY_MINIMALDATA` & `OP_BIN2NUM` Normalization (Audit Finding D6) -/

/-- Exact BSV `CScriptNum(..., fRequireMinimal=true)` numeric minimaldata predicate on a
byte list. Matches BSV node `src/script/script_num.cpp` byte-for-byte. -/
def isMinimalScriptNumList : List UInt8 → Bool
  | [] => true
  | l =>
      match l.reverse with
      | [] => true
      | [last] => (last &&& 0x7f) != 0
      | last :: prev :: _ => (last &&& 0x7f) != 0 || (prev &&& 0x80) != 0

/-- Exact BSV numeric `SCRIPT_VERIFY_MINIMALDATA` predicate on a `ByteArray`. -/
def isMinimalScriptNum (bs : ByteArray) : Bool :=
  isMinimalScriptNumList bs.toList

/-- Strict numeric decoder enforcing `SCRIPT_VERIFY_MINIMALDATA` on `.vBytes` operands
(rejecting padded zeros `[0x00]`, `[0x80]`, `[0x01, 0x00]` as standard BSV mempools do). -/
def asNumMinimal? (v : Value) : Option Int :=
  match v with
  | .vBytes bs => if isMinimalScriptNum bs then some (decodeMinimalLE bs) else none
  | v => asInt? v

theorem asNumMinimal?_agrees_with_asNum?_on_minimal (v : Value)
    (hMin : ∀ bs, v = .vBytes bs → isMinimalScriptNum bs = true) :
    asNumMinimal? v = asNum? v := by
  cases v with
  | vBytes bs => simp [asNumMinimal?, asNum?, hMin bs rfl]
  | vBigint _ | vBool _ | vOpaque _ | vThis => rfl

private theorem absToBytesLE_last_ne_zero (n : Nat) (hNe : n ≠ 0) :
    ∀ last revBody, (Stack.absToBytesLE n).reverse = last :: revBody → last ≠ 0 := by
  refine Nat.strongRecOn n (motive := fun m => m ≠ 0 → ∀ last revBody, (Stack.absToBytesLE m).reverse = last :: revBody → last ≠ 0) (fun m ih hM => ?_) hNe
  intro last revBody hRev
  conv at hRev => lhs; arg 1; unfold Stack.absToBytesLE
  simp only [hM, ↓reduceDIte, List.reverse_cons] at hRev
  by_cases hHi : m >>> 8 = 0
  · have hEmpty : Stack.absToBytesLE (m >>> 8) = [] := by
      rw [hHi]; unfold Stack.absToBytesLE; simp
    rw [hEmpty] at hRev
    simp only [List.reverse_nil, List.nil_append, List.cons.injEq] at hRev
    obtain ⟨rfl, _⟩ := hRev
    have hLt256 : m < 256 := by
      have : m / 256 = 0 := by simpa [Nat.shiftRight_eq_div_pow] using hHi
      omega
    intro hZero
    have hToNat : (UInt8.ofNat (m &&& 0xff)).toNat = 0 := by rw [hZero]; rfl
    have hMod : m % 256 = m := Nat.mod_eq_of_lt hLt256
    have hAnd : (m &&& 0xff) = m := by
      change m &&& (2 ^ 8 - 1) = m
      rw [Nat.and_two_pow_sub_one_eq_mod]; exact hMod
    rw [hAnd] at hToNat
    change m % 256 = 0 at hToNat
    omega
  · have hLt : m >>> 8 < m := by
      have hpos : 0 < m := Nat.pos_of_ne_zero hM
      simpa [Nat.shiftRight_eq_div_pow] using Nat.div_lt_self hpos (by decide : (1 : Nat) < 2 ^ 8)
    cases hSub : (Stack.absToBytesLE (m >>> 8)).reverse with
    | nil =>
        have hSubNil : Stack.absToBytesLE (m >>> 8) = [] := List.reverse_eq_nil_iff.mp hSub
        exfalso
        conv at hSubNil => lhs; unfold Stack.absToBytesLE
        simp [hHi] at hSubNil
    | cons b' rb' =>
        rw [hSub] at hRev
        simp only [List.cons_append, List.cons.injEq] at hRev
        obtain ⟨rfl, _⟩ := hRev
        exact ih (m >>> 8) hLt hHi b' rb' hSub

private theorem uint8_and_7f_ne_zero_of_ne_zero_of_and_80_zero (b : UInt8)
    (hNe : b ≠ 0) (h80 : (b &&& 0x80) = 0) : (b &&& 0x7f) ≠ 0 := by
  have hFin : ∀ x : Fin 256, UInt8.ofNat x.val ≠ 0 → (UInt8.ofNat x.val &&& 0x80) = 0 →
      (UInt8.ofNat x.val &&& 0x7f) ≠ 0 := by decide +kernel
  have hb : UInt8.ofNat b.toNat = b := UInt8.ofNat_toNat
  have := hFin ⟨b.toNat, b.toNat_lt⟩
  simpa [hb] using this (by simpa [hb] using hNe) (by simpa [hb] using h80)

private theorem uint8_or_80_and_7f (b : UInt8) :
    ((b ||| 0x80) &&& 0x7f) = (b &&& 0x7f) := by
  have hFin : ∀ x : Fin 256,
      ((UInt8.ofNat x.val ||| 0x80) &&& 0x7f) = (UInt8.ofNat x.val &&& 0x7f) := by decide +kernel
  have hb : UInt8.ofNat b.toNat = b := UInt8.ofNat_toNat
  simpa [hb] using hFin ⟨b.toNat, b.toNat_lt⟩

private theorem isMinimalScriptNumList_of_reverse (l : List UInt8) (last : UInt8) (revBody : List UInt8)
    (hRev : l.reverse = last :: revBody)
    (hOk : (last &&& 0x7f) ≠ 0 ∨ ∃ prev rest, revBody = prev :: rest ∧ (prev &&& 0x80) ≠ 0) :
    isMinimalScriptNumList l = true := by
  cases l with
  | nil => simp at hRev
  | cons a as =>
      unfold isMinimalScriptNumList
      dsimp only
      rw [hRev]
      cases revBody with
      | nil =>
          rcases hOk with h7f | ⟨_, _, hC, _⟩
          · simp [bne_iff_ne, h7f]
          · cases hC
      | cons prev rest =>
          simp only [Bool.or_eq_true, bne_iff_ne]
          rcases hOk with h7f | ⟨p, r, hEq, h80⟩
          · exact Or.inl h7f
          · injection hEq with hp _; subst hp; exact Or.inr h80

/-- **Wave 55a Universal Numeric `MINIMALDATA` Theorem (Audit Finding D6):**
Every `Int` encoded via `Stack.encodeMinimalLE` unconditionally satisfies BSV
`SCRIPT_VERIFY_MINIMALDATA` (`isMinimalScriptNum = true`). -/
theorem encodeMinimalLE_isMinimalScriptNum (n : Int) :
    isMinimalScriptNum (Stack.encodeMinimalLE n) = true := by
  unfold isMinimalScriptNum Stack.encodeMinimalLE
  by_cases h0 : n = 0
  · subst h0; simp [isMinimalScriptNumList, Parse.ByteArray.toList_eq_data_toList]
  · simp only [h0, ↓reduceIte]
    have hAbsNe : n.natAbs ≠ 0 := Int.natAbs_ne_zero.mpr h0
    cases hRev : (Stack.absToBytesLE n.natAbs).reverse with
    | nil =>
        simp [isMinimalScriptNumList, Parse.ByteArray.toList_eq_data_toList]
    | cons last revBody =>
        have hLastNe : last ≠ 0 := absToBytesLE_last_ne_zero n.natAbs hAbsNe last revBody hRev
        dsimp only
        by_cases h80 : (last &&& 0x80) ≠ 0
        · rw [if_pos h80]
          have hToL : (ByteArray.mk (revBody.reverse ++ [last, if n < 0 then 0x80 else 0x00]).toArray).toList =
              revBody.reverse ++ [last, if n < 0 then 0x80 else 0x00] := by
            simp [Parse.ByteArray.toList_eq_data_toList]
          rw [hToL]
          refine isMinimalScriptNumList_of_reverse _ (if n < 0 then 0x80 else 0x00) (last :: revBody)
            (by rw [List.reverse_append]; simp) (Or.inr ⟨last, revBody, rfl, h80⟩)
        · have h80eq : (last &&& 0x80) = 0 := Classical.byContradiction h80
          have h7f : (last &&& 0x7f) ≠ 0 :=
            uint8_and_7f_ne_zero_of_ne_zero_of_and_80_zero last hLastNe h80eq
          rw [if_neg h80]
          by_cases hNeg : n < 0
          · rw [if_pos hNeg]
            have hToL : (ByteArray.mk (revBody.reverse ++ [last ||| 0x80]).toArray).toList =
                revBody.reverse ++ [last ||| 0x80] := by
              simp [Parse.ByteArray.toList_eq_data_toList]
            rw [hToL]
            refine isMinimalScriptNumList_of_reverse _ (last ||| 0x80) revBody
              (by rw [List.reverse_append]; simp) (Or.inl (by rw [uint8_or_80_and_7f]; exact h7f))
          · rw [if_neg hNeg]
            have hToL : (ByteArray.mk (Stack.absToBytesLE n.natAbs).toArray).toList =
                Stack.absToBytesLE n.natAbs := by
              simp [Parse.ByteArray.toList_eq_data_toList]
            rw [hToL]
            exact isMinimalScriptNumList_of_reverse _ last revBody hRev (Or.inl h7f)

/-- **Wave 55a `OP_BIN2NUM` Normalization Theorem (Audit Finding D6):**
Applying `OP_BIN2NUM` to any byte buffer (such as a non-minimal shift/bitwise result `[0x00]`,
`[0x80]`, `[0x01, 0x00]`) produces a `SCRIPT_VERIFY_MINIMALDATA`-compliant script number
whose decoded integer value is identical to `decodeMinimalLE bs`. -/
theorem opBin2Num_normalizes_to_minimal (bs : ByteArray) :
    isMinimalScriptNum (Stack.encodeMinimalLE (Stack.decodeMinimalLE bs)) = true ∧
    Stack.decodeMinimalLE (Stack.encodeMinimalLE (Stack.decodeMinimalLE bs)) = Stack.decodeMinimalLE bs :=
  ⟨encodeMinimalLE_isMinimalScriptNum _, decodeMinimalLE_encodeMinimalLE _⟩

/-- **Wave 55a Audit Finding F3 Concrete Witness (`01 11 92`):**
The 3-byte script `01 11 92` (push 17 as 1-byte push, then `OP_0NOTEQUAL`) cleanly accepts
in Lean's proof-facing VM (`runParsedBytes`), matching BSV consensus. -/
theorem op0NotEqual_bytes_17_accepts :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes (ByteArray.mk #[0x01, 0x11, 0x92])
        { stack := [], altstack := [] }) = true := by
  decide +kernel

/-! ## Part 3: Transaction-Bound `OP_CHECKSIG` + `OP_CODESEPARATOR` + `NULLFAIL` (F3, D2) -/

/-- BSV execution policy/consensus flags relevant to script verification.
Wave 66 / Wave 78B: separates BIP-147 `requireNullDummy`, BIP-146 `requireNullFail`, numeric
`SCRIPT_VERIFY_MINIMALDATA` (`requireMinimalNum`), push-opcode `SCRIPT_VERIFY_MINIMALDATA`
(`requireMinimalPush`), and optional BTC/SegWit `SCRIPT_VERIFY_MINIMALIF` (`requireMinimalIf`).
Provides explicit `nVersion1` (strict BSV `nVersion = 1`: minimal pushes + minimal script numbers
+ `NULLFAIL` + `NULLDUMMY`), `nVersion2` (BSV Chronicle: relaxed `MINIMALDATA` while retaining
`NULLFAIL` + `NULLDUMMY`), `noNullFail` (permissive non-BIP-146 mode for static non-verify sig
lifting), and `strictAll` (`nVersion1` + `MINIMALIF`). -/
structure BsvExecFlags where
  requireNullFail : Bool := true
  requireNullDummy : Bool := true
  requireMinimalNum : Bool := true
  requireMinimalPush : Bool := false
  requireMinimalIf : Bool := false
  postGenesis : Bool := true
  /-- Wave 106 (F4): Enforce `bitcoin-sv v1.2.3` `SCRIPT_VERIFY_STRICTENC` + `SIGHASH_FORKID`
  encoding checks (pubkey format, FORKID bit, legal base sighash type, no unsupported Chronicle
  digest bit, strict DER minimal integers) returning script errors rather than `false`. -/
  requireStrictEnc : Bool := false
  /-- Wave 106 (F8): Spent prevout UTXO Chronicle activation era (distinct from spending
  `tx.version`), gating `OP_2MUL`/`OP_2DIV` per `bitcoin-sv v1.2.3` `interpreter.cpp:360-369`. -/
  utxoChronicleEra : Bool := true
  /-- Wave 106 (F8): Explicit `SCRIPT_VERIFY_SIGPUSHONLY` gate (relaxed for malleable Chronicle
  consensus transactions, enforced for `nVersion <= 1` and relay policy). -/
  requireSigPushOnly : Bool := true
  /-- Wave 106 (F8): Explicit `SCRIPT_VERIFY_CLEANSTACK` gate (policy flag in `bitcoin-sv`,
  distinct from raw consensus acceptance). -/
  requireCleanStack : Bool := true
  deriving Repr, DecidableEq

/-- Post-Genesis BSV consensus flags for `nVersion = 1` transactions (`SCRIPT_VERIFY_MINIMALDATA`
on BOTH push opcodes and script numbers + BIP-146 `NULLFAIL` + BIP-147 `NULLDUMMY`). -/
def BsvExecFlags.nVersion1 : BsvExecFlags :=
  { requireNullFail := true, requireNullDummy := true, requireMinimalNum := true,
    requireMinimalPush := true, requireMinimalIf := false, postGenesis := true,
    requireStrictEnc := false, utxoChronicleEra := true,
    requireSigPushOnly := true, requireCleanStack := true }

/-- Post-Genesis BSV execution flags for `nVersion = 2` (Chronicle) transactions:
per `bitcoin-sv v1.2.3` (`interpreter.cpp:1491-1497, 1664-1669`), Chronicle `nVersion > 1`
relaxes non-malleability gates (`MINIMALDATA`, `NULLDUMMY`, `NULLFAIL`, `LOW_S`, `SIGPUSHONLY`, `CLEANSTACK`). -/
def BsvExecFlags.nVersion2 : BsvExecFlags :=
  { requireNullFail := false, requireNullDummy := false, requireMinimalNum := false,
    requireMinimalPush := false, requireMinimalIf := false, postGenesis := true,
    requireStrictEnc := false, utxoChronicleEra := true,
    requireSigPushOnly := false, requireCleanStack := false }

/-- Wave 106 + Wave 110 (F4 + F8): Unified `bitcoin-sv v1.2.3` execution profile separating
spent-UTXO Chronicle era (`utxoChronicle`), spending transaction Chronicle activation (`txChronicle`,
`txVersion`), and block consensus vs mempool policy (`consensusOnly`), with `requireStrictEnc = true`.
Matches `bitcoin-sv v1.2.3` (`verify_script_flags.cpp:32-81` & `policy.h:178-243`, empirically
verified against `bsvs --config sv`):
- Block consensus (`consensusOnly = true`) for `nVersion <= 1`: enforces `NULLFAIL`, `SIGPUSHONLY`,
  `STRICTENC`, `postGenesis`, while NOT enabling policy-only `MINIMALDATA`, `NULLDUMMY`, `CLEANSTACK`.
- Mempool policy (`consensusOnly = false`) for `nVersion <= 1`: additionally enforces `MINIMALDATA`
  (push + numeric), `NULLDUMMY`, and `CLEANSTACK`.
- Chronicle `nVersion > 1`: relaxes `NULLFAIL`, `NULLDUMMY`, `MINIMALDATA`, `SIGPUSHONLY`, `CLEANSTACK`
  under both block consensus and policy while retaining `STRICTENC` and `postGenesis`. -/
def BsvExecFlags.forBsvProfile (utxoChronicle txChronicle consensusOnly : Bool) (txVersion : Int) :
    BsvExecFlags :=
  let nonMall := !(txChronicle && txVersion > 1)
  { requireNullFail := nonMall
    requireNullDummy := nonMall && !consensusOnly
    requireMinimalNum := nonMall && !consensusOnly
    requireMinimalPush := nonMall && !consensusOnly
    requireMinimalIf := false
    postGenesis := true
    requireStrictEnc := true
    utxoChronicleEra := utxoChronicle
    requireSigPushOnly := nonMall
    requireCleanStack := nonMall && !consensusOnly }

/-- Permissive non-BIP-146 (`requireNullFail = false`) execution preset — distinct from BSV
Chronicle `nVersion2` (which retains `requireNullFail = true`). Instantiates the static
non-verify signature lifting theorem `bsvConsensusBytesAligned_of_static_txBound_noNullFail`. -/
def BsvExecFlags.noNullFail : BsvExecFlags :=
  { requireNullFail := false, requireNullDummy := true, requireMinimalNum := true,
    requireMinimalPush := true, requireMinimalIf := false, postGenesis := true }

/-- Maximum strictness preset: BSV `nVersion = 1` plus optional `SCRIPT_VERIFY_MINIMALIF`
(rejecting non-minimal `OP_IF`/`OP_NOTIF` conditions such as `OP_2 OP_IF`). -/
def BsvExecFlags.strictAll : BsvExecFlags :=
  { requireNullFail := true, requireNullDummy := true, requireMinimalNum := true,
    requireMinimalPush := true, requireMinimalIf := true, postGenesis := true }

/-- Transaction-bound `OP_CHECKSIG` step parameterized by an explicit ECDSA verifier
`ecdsaVerify (derSig, pubKey, sighash32)`, a BIP-143 sighash computation
`computeSighash (lastCodeSepOffset, sighashType)`, and `BsvExecFlags`:
- Empty signature pushes `false` (allowed under BIP-146 `NULLFAIL`).
- Non-empty signature extracts trailing `sighashType`, requires `SIGHASH_FORKID` (`0x40`),
  hashes the transaction from `lastCodeSepOffset`, and verifies ECDSA.
- Under `flags.requireNullFail = true`, any non-empty failing signature aborts with
  `.error .assertFailed` (preventing `checkSig(bad, A) || checkSig(good, B)` divergence!). -/
def txBoundCheckSig
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (computeSighash : Nat → UInt8 → Option ByteArray)
    (lastCodeSepOffset : Nat) (flags : BsvExecFlags)
    (sig pk : ByteArray) (rest : List Value) (s : StackState) : EvalResult StackState :=
  if sig.size == 0 then
    .ok ({ s with stack := rest }.push (.vBool false))
  else
    let derSig := sig.extract 0 (sig.size - 1)
    let sighashType := sig.get! (sig.size - 1)
    let ok : Bool :=
      if (sighashType &&& 0x40) == 0 then false
      else
        match computeSighash lastCodeSepOffset sighashType with
        | some sighash32 => ecdsaVerify derSig pk sighash32
        | none => false
    if ok then
      .ok ({ s with stack := rest }.push (.vBool true))
    else if flags.requireNullFail then
      .error .assertFailed
    else
      .ok ({ s with stack := rest }.push (.vBool false))

/-- Under BIP-146 `NULLFAIL`, ANY non-empty failing signature aborts immediately (cannot
fall through to a second `|| checkSig(...)` branch). -/
theorem txBoundCheckSig_nullFail_rejects_nonempty_invalid
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (computeSighash : Nat → UInt8 → Option ByteArray)
    (codeSep : Nat) (flags : BsvExecFlags)
    (sig pk : ByteArray) (rest : List Value) (s : StackState)
    (hNF : flags.requireNullFail = true)
    (hNonEmpty : sig.size ≠ 0)
    (hInvalid :
      (sig.get! (sig.size - 1) &&& 0x40) = 0 ∨
      ∀ sh, computeSighash codeSep (sig.get! (sig.size - 1)) = some sh →
        ecdsaVerify (sig.extract 0 (sig.size - 1)) pk sh = false) :
    txBoundCheckSig ecdsaVerify computeSighash codeSep flags sig pk rest s = .error .assertFailed := by
  unfold txBoundCheckSig
  have hNe : (sig.size == 0) = false := beq_false_of_ne hNonEmpty
  simp only [hNe, Bool.false_eq_true, ↓reduceIte, hNF]
  rcases hInvalid with hNoFork | hBadSig
  · simp [hNoFork]
  · by_cases hF : ((sig.get! (sig.size - 1) &&& 0x40) == 0) = true
    · simp [hF]
    · simp only [hF, Bool.false_eq_true, ↓reduceIte]
      cases hSH : computeSighash codeSep (sig.get! (sig.size - 1)) with
      | none => rfl
      | some sh =>
          have hE := hBadSig sh hSH
          simp [hE]

/-- Any non-empty signature missing the BSV `SIGHASH_FORKID` bit (`0x40`) is rejected. -/
theorem txBoundCheckSig_requires_forkId
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (computeSighash : Nat → UInt8 → Option ByteArray)
    (codeSep : Nat) (flags : BsvExecFlags)
    (sig pk : ByteArray) (rest : List Value) (s : StackState)
    (hNF : flags.requireNullFail = true)
    (hNonEmpty : sig.size ≠ 0)
    (hNoFork : (sig.get! (sig.size - 1) &&& 0x40) = 0) :
    txBoundCheckSig ecdsaVerify computeSighash codeSep flags sig pk rest s = .error .assertFailed :=
  txBoundCheckSig_nullFail_rejects_nonempty_invalid ecdsaVerify computeSighash codeSep flags
    sig pk rest s hNF hNonEmpty (Or.inl hNoFork)

/-- When the base VM's `authBackend.checkSig` is instantiated to the transaction-bound check
at `codeSep`, `txBoundCheckSig` agrees identically with base `runOpcode "OP_CHECKSIG"` on
every valid signature and every empty signature (BIP-146 `NULLFAIL` compliant witness). -/
theorem txBoundCheckSig_agrees_with_base_when_bound
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (computeSighash : Nat → UInt8 → Option ByteArray)
    (codeSep : Nat) (flags : BsvExecFlags)
    (sig pk : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes pk :: .vBytes sig :: rest)
    (hBound :
      ANF.Eval.Crypto.checkSigTx s.preimage sig pk =
        (if sig.size == 0 then false
         else if (sig.get! (sig.size - 1) &&& 0x40) == 0 then false
         else match computeSighash codeSep (sig.get! (sig.size - 1)) with
              | some sh => ecdsaVerify (sig.extract 0 (sig.size - 1)) pk sh
              | none => false))
    (hNullFailSafe : sig.size = 0 ∨ ANF.Eval.Crypto.checkSigTx s.preimage sig pk = true) :
    txBoundCheckSig ecdsaVerify computeSighash codeSep flags sig pk rest s =
      runOpcode "OP_CHECKSIG" s := by
  have hBase : runOpcode "OP_CHECKSIG" s =
      .ok ({ s with stack := rest }.push (.vBool (ANF.Eval.Crypto.checkSigTx s.preimage sig pk))) := by
    cases s; simp only at hStk; subst hStk; rfl
  rw [hBase]
  unfold txBoundCheckSig
  rcases hNullFailSafe with hEmpty | hValid
  · simp only [hEmpty, beq_self_eq_true, ↓reduceIte] at hBound ⊢
    rw [hBound]
  · rw [hValid]
    by_cases hE : (sig.size == 0) = true
    · rw [hValid] at hBound; simp [hE] at hBound
    · simp only [hE, Bool.false_eq_true, ↓reduceIte] at hBound ⊢
      have hOk : (if (sig.get! (sig.size - 1) &&& 0x40) == 0 then false
          else match computeSighash codeSep (sig.get! (sig.size - 1)) with
               | some sh => ecdsaVerify (sig.extract 0 (sig.size - 1)) pk sh
               | none => false) = true := hBound.symm.trans hValid
      rw [if_pos hOk]

/-! ## Part 4: Concrete Anti-Vacuity `#guard` Witnesses -/

-- D6 numeric MINIMALDATA counterexamples rejected; canonical encodings accepted:
#guard isMinimalScriptNum (ByteArray.mk #[]) == true
#guard isMinimalScriptNum (ByteArray.mk #[0x00]) == false
#guard isMinimalScriptNum (ByteArray.mk #[0x80]) == false
#guard isMinimalScriptNum (ByteArray.mk #[0x01, 0x00]) == false
#guard isMinimalScriptNum (ByteArray.mk #[0x00, 0x80]) == false
#guard isMinimalScriptNum (ByteArray.mk #[0x80, 0x00]) == true   -- +128
#guard isMinimalScriptNum (ByteArray.mk #[0x80, 0x80]) == true   -- -128
#guard isMinimalScriptNum (Stack.encodeMinimalLE 0) == true
#guard isMinimalScriptNum (Stack.encodeMinimalLE (-128)) == true
#guard isMinimalScriptNum (Stack.encodeMinimalLE 128) == true

-- F3 post-Genesis OP_RETURN isolates arbitrary (even malformed `0x4c`) trailing state bytes:
private def sampleCodePrefix : ByteArray := ByteArray.mk #[0x01, 0x11, 0x92]
private def sampleMalformedStateTail : ByteArray := ByteArray.mk #[0x4c, 0xff, 0xde, 0xad]
#guard codePrefixCleanForOpReturn sampleCodePrefix.toList 0 == true
#guard scriptAcceptsClean
  (runPostGenesisBytes (sampleCodePrefix ++ ByteArray.mk #[0x6a] ++ sampleMalformedStateTail)
    { stack := [], altstack := [] }) == true

/-! ## Part 4b: Wave 63 Post-Genesis Early-Exit `OP_RETURN` (Top-Level & Nested `OP_IF`) -/

/-- Returns `true` iff a `List StackOp` contains no `OP_RETURN` opcode at any nesting depth. -/
def noOpReturnOps : List StackOp → Bool
  | [] => true
  | op :: rest =>
      (match op with
       | .opcode code => code != "OP_RETURN"
       | .ifOp thn els =>
           noOpReturnOps thn &&
           (match els with | none => true | some e => noOpReturnOps e)
       | _ => true) && noOpReturnOps rest

/-- Post-Genesis op-list execution returning `(haltedByOpReturn, state')`.
When a taken `OP_RETURN` executes (even inside a nested `OP_IF`/`OP_ELSE`), post-Genesis BSV
consensus terminates script execution cleanly (`halted = true`) and inspects top-of-stack truthiness
rather than failing unconditionally. -/
def runOpsPostGenesis : List StackOp → StackState → EvalResult (Bool × StackState)
  | [], s => .ok (false, s)
  | op :: rest, s =>
      match op with
      | .ifOp thn els =>
          match s.pop? with
          | none => .error (.unsupported "OP_IF: empty stack")
          | some (v, s') =>
              match Eval.asBool? v with
              | some true =>
                  match runOpsPostGenesis thn s' with
                  | .error e => .error e
                  | .ok (true, s'') => .ok (true, s'')
                  | .ok (false, s'') => runOpsPostGenesis rest s''
              | some false =>
                  match els with
                  | none => runOpsPostGenesis rest s'
                  | some elsB =>
                      match runOpsPostGenesis elsB s' with
                      | .error e => .error e
                      | .ok (true, s'') => .ok (true, s'')
                      | .ok (false, s'') => runOpsPostGenesis rest s''
              | none => .error (.typeError "OP_IF: non-bool condition")
      | .opcode code =>
          if code == "OP_RETURN" then .ok (true, s)
          else
            match Eval.stepNonIf (.opcode code) s with
            | .error e => .error e
            | .ok s' => runOpsPostGenesis rest s'
      | _ =>
          match Eval.stepNonIf op s with
          | .error e => .error e
          | .ok s' => runOpsPostGenesis rest s'

theorem runOpsPostGenesis_noOpReturn_eq :
    ∀ (ops : List StackOp) (s : StackState),
      noOpReturnOps ops = true →
      runOpsPostGenesis ops s = (runOps ops s).map (fun s' => (false, s'))
  | [], _s, _ => by simp [runOpsPostGenesis, runOps, Except.map]
  | op :: rest, s, hNo => by
      cases op with
      | ifOp thn els =>
          unfold noOpReturnOps at hNo
          simp only [Bool.and_eq_true] at hNo
          rcases hNo with ⟨⟨hThn, hEls⟩, hRest⟩
          unfold runOpsPostGenesis runOps
          cases hPop : s.pop? with
          | none => simp [Except.map]
          | some pair =>
              rcases pair with ⟨v, s'⟩
              dsimp only
              cases hB : Eval.asBool? v with
              | none => simp [Except.map]
              | some b =>
                  cases b with
                  | true =>
                      dsimp only
                      rw [runOpsPostGenesis_noOpReturn_eq thn s' hThn]
                      cases hR : runOps thn s' with
                      | error e => simp [Except.map]
                      | ok s'' =>
                          simp only [Except.map]
                          exact runOpsPostGenesis_noOpReturn_eq rest s'' hRest
                  | false =>
                      dsimp only
                      cases els with
                      | none => exact runOpsPostGenesis_noOpReturn_eq rest s' hRest
                      | some elsB =>
                          dsimp only
                          rw [runOpsPostGenesis_noOpReturn_eq elsB s' hEls]
                          cases hR : runOps elsB s' with
                          | error e => simp [Except.map]
                          | ok s'' =>
                              simp only [Except.map]
                              exact runOpsPostGenesis_noOpReturn_eq rest s'' hRest
      | opcode code =>
          unfold noOpReturnOps at hNo
          simp only [Bool.and_eq_true, bne_iff_ne, ne_eq] at hNo
          rcases hNo with ⟨hNe, hRest⟩
          have hBeq : (code == "OP_RETURN") = false := beq_false_of_ne hNe
          unfold runOpsPostGenesis runOps
          simp only [hBeq, Bool.false_eq_true, ↓reduceIte]
          cases hS : Eval.stepNonIf (.opcode code) s with
          | error e => simp [Except.map]
          | ok s' => exact runOpsPostGenesis_noOpReturn_eq rest s' hRest
      | push _ | dup | swap | roll _ | pick _ | drop | nip | over | rot | tuck
      | placeholder _ _ | rawBytes _ | pickStruct _ | pushCodesepIndex =>
          unfold noOpReturnOps at hNo
          simp only [Bool.true_and] at hNo
          unfold runOpsPostGenesis runOps
          cases hS : Eval.stepNonIf _ s with
          | error e => simp [Except.map]
          | ok s' => exact runOpsPostGenesis_noOpReturn_eq rest s' hNo

/-- **Wave 95 (Audit F6): Value Wire-Byte Representation Relation (`valWireBytes`):**
Maps Lean's typed VM `Value` to its exact Bitcoin Script wire byte vector:
- `.vBytes bs` / `.vOpaque bs` → `bs`
- `.vBigint i` → `Stack.encodeMinimalLE i`
- `.vBool true` → `#[0x01]`, `.vBool false` → `#[]` -/
def valWireBytes : ANF.Eval.Value → Option ByteArray
  | .vBytes bs  => some bs
  | .vOpaque bs => some bs
  | .vBigint i  => some (Stack.encodeMinimalLE i)
  | .vBool true => some (ByteArray.mk #[0x01])
  | .vBool false => some ByteArray.empty
  | .vThis      => none

/-- **Wave 95 (Audit F6): `OP_BIN2NUM` Wire-Byte Consistency Theorem:**
For EVERY representable stack value `v` (`.vBytes`, `.vOpaque`, `.vBigint`, or `.vBool`),
`runOpcode "OP_BIN2NUM"` decodes `v`'s exact Bitcoin Script wire byte vector via
`Stack.decodeMinimalLE` — proving that booleans produced by `OP_EQUAL` / `OP_NUMEQUAL`
(e.g., `51 87 81`) cross cleanly into numeric operations identically to BSV Script wire bytes. -/
theorem opBin2Num_wire_consistent (v : ANF.Eval.Value) (wb : ByteArray) (rest : List ANF.Eval.Value)
    (s : StackState) (hStk : s.stack = v :: rest) (hWire : valWireBytes v = some wb) :
    runOpcode "OP_BIN2NUM" s =
      .ok ({ s with stack := rest }.push (.vBigint (Stack.decodeMinimalLE wb))) := by
  cases s with | mk stk alt outs prs pre =>
  simp only at hStk; subst hStk
  cases v with
  | vBytes b =>
      simp only [valWireBytes, Option.some.injEq] at hWire; subst hWire; rfl
  | vOpaque b =>
      simp only [valWireBytes, Option.some.injEq] at hWire; subst hWire; rfl
  | vBigint i =>
      simp only [valWireBytes, Option.some.injEq] at hWire; subst hWire
      have hDec : Stack.decodeMinimalLE (Stack.encodeMinimalLE i) = i :=
        decodeMinimalLE_encodeMinimalLE i
      rw [hDec]
      cases i with
      | ofNat n =>
          cases n with
          | zero =>
              have h0 : Stack.decodeMinimalLE ByteArray.empty = 0 := by decide +kernel
              change Except.ok (({ stack := rest, altstack := alt, outputs := outs, props := prs, preimage := pre } : StackState).push (.vBigint (Stack.decodeMinimalLE ByteArray.empty))) = _
              rw [h0]; rfl
          | succ k => rfl
      | negSucc k => rfl
  | vBool b =>
      cases b with
      | true =>
          simp only [valWireBytes, Option.some.injEq] at hWire; subst hWire
          have h1 : Stack.decodeMinimalLE (ByteArray.mk #[0x01]) = 1 := by decide +kernel
          rw [h1]; rfl
      | false =>
          simp only [valWireBytes, Option.some.injEq] at hWire; subst hWire
          have h0 : Stack.decodeMinimalLE ByteArray.empty = 0 := by decide +kernel
          rw [h0]; rfl
  | vThis => simp [valWireBytes] at hWire

/-- **Wave 95 (Audit F6): `SCRIPT_VERIFY_SIGPUSHONLY` Byte-Level Checker (`CScript::IsPushOnly`):**
Matches `bitcoin-sv v1.2.3` `src/script/interpreter.cpp:2321-2333`: walks raw script bytes and
accepts iff every instruction is a push opcode (`≤ 0x60 = OP_16`) with a complete payload.
Rejects executable opcodes in `scriptSig` such as `51 51 93` (`OP_1 OP_1 OP_ADD`). -/
def checkSigPushOnlyFuel : Nat → List UInt8 → Bool
  | _, [] => true
  | 0, _ :: _ => false
  | fuel + 1, b :: rest =>
      let n := b.toNat
      if n == 0 then checkSigPushOnlyFuel fuel rest
      else if n ≤ 75 then
        if rest.length < n then false
        else checkSigPushOnlyFuel fuel (rest.drop n)
      else if n == 0x4c then
        match rest with
        | lenB :: r1 =>
            let sz := lenB.toNat
            if r1.length < sz then false
            else checkSigPushOnlyFuel fuel (r1.drop sz)
        | [] => false
      else if n == 0x4d then
        match rest with
        | b0 :: b1 :: r2 =>
            let sz := b0.toNat ||| (b1.toNat <<< 8)
            if r2.length < sz then false
            else checkSigPushOnlyFuel fuel (r2.drop sz)
        | _ => false
      else if n == 0x4e then
        match rest with
        | b0 :: b1 :: b2 :: b3 :: r4 =>
            let sz := b0.toNat ||| (b1.toNat <<< 8) ||| (b2.toNat <<< 16) ||| (b3.toNat <<< 24)
            if r4.length < sz then false
            else checkSigPushOnlyFuel fuel (r4.drop sz)
        | _ => false
      else if n ≤ 0x60 then
        -- OP_1NEGATE (0x4f), OP_RESERVED (0x50), OP_1..OP_16 (0x51..0x60)
        checkSigPushOnlyFuel fuel rest
      else
        false

def checkSigPushOnlyList (bs : List UInt8) : Bool :=
  checkSigPushOnlyFuel (bs.length + 1) bs

def checkSigPushOnlyBytes (bs : ByteArray) : Bool :=
  checkSigPushOnlyList bs.toList

#guard checkSigPushOnlyBytes (ByteArray.mk #[]) == true
#guard checkSigPushOnlyBytes (ByteArray.mk #[0x53]) == true
#guard checkSigPushOnlyBytes (ByteArray.mk #[0x51, 0x51, 0x93]) == false
#guard checkSigPushOnlyBytes (ByteArray.mk #[0x01, 0x03]) == true
#guard checkSigPushOnlyBytes (ByteArray.mk #[0x02, 0xaa]) == false

/-- **Wave 95 (Audit F6): Version-Dependent, Main-Stack-Only BSV Script Acceptance (`scriptAcceptsBsv`):**
Matches `bitcoin-sv v1.2.3` `src/script/interpreter.cpp:2430-2448`:
- BSV `CLEANSTACK` checks ONLY the main stack (`stack.length == 1`, ignoring `altstack`),
  and is enforced ONLY when `enforceCleanStack = true` (`enforceNonMalleability`, i.e., `nVersion ≤ 1` or pre-Chronicle).
- At Chronicle `nVersion > 1` (`enforceCleanStack = false`), any non-empty main stack with a truthy top element accepts.
- Distinct from Rúnar's stricter compiler invariant `scriptAcceptsClean` (`stack.length == 1 ∧ altstack == []`). -/
def scriptAcceptsBsv (enforceCleanStack : Bool) : EvalResult StackState → Bool
  | .ok s =>
      match s.stack with
      | v :: rest =>
          (if enforceCleanStack then rest.isEmpty else true) &&
          (Stack.Eval.asBool? v == some true)
      | [] => false
  | .error _ => false

/-- Strict Rúnar `scriptAcceptsClean` implies `scriptAcceptsBsv enforceCleanStack` for EVERY
`enforceCleanStack` (both `nVersion = 1` and Chronicle `nVersion > 1`). -/
theorem scriptAcceptsClean_imp_scriptAcceptsBsv (enforceCleanStack : Bool)
    (res : EvalResult StackState) (h : scriptAcceptsClean res = true) :
    scriptAcceptsBsv enforceCleanStack res = true := by
  cases res with
  | error e => simp [scriptAcceptsClean] at h
  | ok s =>
      cases hStk : s.stack with
      | nil => simp [scriptAcceptsClean, hStk] at h
      | cons v rest =>
          cases rest with
          | nil =>
              simp only [scriptAcceptsClean, hStk, List.length_singleton, beq_self_eq_true,
                Bool.true_and, Bool.and_eq_true, Stack.Eval.topTruthy] at h
              simp only [scriptAcceptsBsv, hStk, List.isEmpty_nil, ite_self, Bool.true_and]
              cases hB : Stack.Eval.asBool? v with
              | none => simp [hB] at h
              | some b =>
                  cases b with
                  | false => simp [hB] at h
                  | true => rfl
          | cons _ _ =>
              simp [scriptAcceptsClean, hStk] at h

/-- Wave 106 (F4): Strict DER integer validation matching `bitcoin-sv v1.2.3`
`IsValidSignatureEncoding` (`interpreter.cpp:177-244`): non-empty, non-negative sign bit,
and minimal leading `0x00` padding. -/
def isValidDerIntBytes : List UInt8 → Bool
  | [] => false
  | [b] => (b &&& 0x80) == 0
  | b0 :: b1 :: _ =>
      (b0 &&& 0x80) == 0 && !(b0 == 0x00 && (b1 &&& 0x80) == 0)

/-- Wave 106 (F4): Strict DER ECDSA signature layout + integer validation (without trailing sighash byte). -/
def isValidDerSigEncoding (der : ByteArray) : Bool :=
  match der.toList with
  | 0x30 :: totalLen :: 0x02 :: rLen :: rest =>
      if rest.length < rLen.toNat + 2 then false
      else
        let rBytes := rest.take rLen.toNat
        match rest.drop rLen.toNat with
        | 0x02 :: sLen :: sBytes =>
            sBytes.length == sLen.toNat &&
            totalLen.toNat == 4 + rLen.toNat + sLen.toNat &&
            isValidDerIntBytes rBytes && isValidDerIntBytes sBytes
        | _ => false
  | _ => false

/-- Wave 106 (F4): `bitcoin-sv v1.2.3` `CheckPubKeyEncoding` (`interpreter.cpp:265-285`):
accepts compressed (33B `0x02`/`0x03`) or uncompressed (65B `0x04`) SEC1 public keys. -/
def isValidPubKeyEncoding (pk : ByteArray) : Bool :=
  if pk.size == 33 then
    let b0 := pk.get! 0
    b0 == 0x02 || b0 == 0x03
  else if pk.size == 65 then
    pk.get! 0 == 0x04
  else false

/-- Wave 106 (F4): `bitcoin-sv v1.2.3` strict signature & public-key encoding check returning
`.error` on encoding violations (NEVER reducing to `false`), or `.ok false` on valid empty sig,
or `.ok true` when ready for BIP-143 sighash + ECDSA verification!
Order matches `bitcoin-sv v1.2.3` `interpreter.cpp:1459-1469`:
1. Public-key encoding is checked even when signature is empty.
2. Empty signature returns `.ok false` (allowed under `NULLFAIL`).
3. Non-empty signature must carry `SIGHASH_FORKID` (`0x40`), NOT `SIGHASH_CHRONICLE` (`0x20`),
   have legal base type in `{1, 2, 3}`, and pass strict DER integer encoding. -/
def checkStrictSigAndPubKeyEnc (sig pk : ByteArray) : EvalResult Bool :=
  if !isValidPubKeyEncoding pk then
    .error (.typeError "STRICTENC: invalid public key encoding")
  else if sig.size == 0 then
    .ok false
  else
    let derSig := sig.extract 0 (sig.size - 1)
    let sighashType := sig.get! (sig.size - 1)
    if (sighashType &&& 0x40) == 0 then
      .error (.typeError "STRICTENC: missing SIGHASH_FORKID")
    else if (sighashType &&& 0x20) != 0 then
      .error (.unsupported "SIGHASH_CHRONICLE digest algorithm out of scope of BIP-143 model")
    else
      let base := sighashType &&& 0x1f
      if base != 0x01 && base != 0x02 && base != 0x03 then
        .error (.typeError "STRICTENC: invalid sighash base type")
      else if sig.size < 9 || sig.size > 73 then
        .error (.typeError "STRICTENC: DER signature length outside [9, 73] bytes")
      else if !isValidDerSigEncoding derSig then
        .error (.typeError "STRICTENC: invalid DER signature encoding")
      else
        .ok true

/-- Wave 106 (F4): Strict `bitcoin-sv v1.2.3` transaction-bound `OP_CHECKSIG` step returning
script errors on encoding violations even when `flags.requireNullFail = false` (Chronicle v2)! -/
def txBoundCheckSigStrict
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (computeSighash : Nat → UInt8 → Option ByteArray)
    (lastCodeSepOffset : Nat) (flags : BsvExecFlags)
    (sig pk : ByteArray) (rest : List Value) (s : StackState) : EvalResult StackState :=
  match checkStrictSigAndPubKeyEnc sig pk with
  | .error e => .error e
  | .ok false => .ok ({ s with stack := rest }.push (.vBool false))
  | .ok true =>
      let derSig := sig.extract 0 (sig.size - 1)
      let sighashType := sig.get! (sig.size - 1)
      let ok : Bool :=
        match computeSighash lastCodeSepOffset sighashType with
        | some sighash32 => ecdsaVerify derSig pk sighash32
        | none => false
      if ok then
        .ok ({ s with stack := rest }.push (.vBool true))
      else if flags.requireNullFail then
        .error .assertFailed
      else
        .ok ({ s with stack := rest }.push (.vBool false))

/-- Wave 106 (F4): Even under Chronicle v2 (`requireNullFail = false`), a non-empty signature
missing `SIGHASH_FORKID` aborts with a script error (matching `bitcoin-sv v1.2.3`), never
pushing `false` to continue compound `||` predicates! -/
theorem txBoundCheckSigStrict_aborts_missing_forkId_even_chronicleV2
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (computeSighash : Nat → UInt8 → Option ByteArray)
    (codeSep : Nat) (sig pk : ByteArray) (rest : List Value) (s : StackState)
    (hPk : isValidPubKeyEncoding pk = true)
    (hNonEmpty : sig.size ≠ 0)
    (hNoFork : (sig.get! (sig.size - 1) &&& 0x40) = 0) :
    txBoundCheckSigStrict ecdsaVerify computeSighash codeSep BsvExecFlags.nVersion2 sig pk rest s =
      .error (.typeError "STRICTENC: missing SIGHASH_FORKID") := by
  unfold txBoundCheckSigStrict checkStrictSigAndPubKeyEnc
  have hNe : (sig.size == 0) = false := beq_false_of_ne hNonEmpty
  simp [hPk, hNe, hNoFork]

/-- Wave 106 (F4): Even with an empty signature, an invalid public-key encoding aborts under
`SCRIPT_VERIFY_STRICTENC` (matching `bitcoin-sv v1.2.3` `CheckPubKeyEncoding`). -/
theorem txBoundCheckSigStrict_aborts_bad_pubkey_even_empty_sig
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (computeSighash : Nat → UInt8 → Option ByteArray)
    (codeSep : Nat) (flags : BsvExecFlags) (pk : ByteArray) (rest : List Value) (s : StackState)
    (hBadPk : isValidPubKeyEncoding pk = false) :
    txBoundCheckSigStrict ecdsaVerify computeSighash codeSep flags ByteArray.empty pk rest s =
      .error (.typeError "STRICTENC: invalid public key encoding") := by
  unfold txBoundCheckSigStrict checkStrictSigAndPubKeyEnc
  simp [hBadPk]

/-- Wave 106 (F4): A signature carrying the `SIGHASH_CHRONICLE` (`0x20`) digest flag returns an
explicit out-of-scope `.error (.unsupported ...)` rather than silently hashing under BIP-143. -/
theorem txBoundCheckSigStrict_aborts_chronicle_sighash_bit
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (computeSighash : Nat → UInt8 → Option ByteArray)
    (codeSep : Nat) (flags : BsvExecFlags) (sig pk : ByteArray) (rest : List Value) (s : StackState)
    (hPk : isValidPubKeyEncoding pk = true)
    (hNonEmpty : sig.size ≠ 0)
    (hFork : (sig.get! (sig.size - 1) &&& 0x40) ≠ 0)
    (hChron : (sig.get! (sig.size - 1) &&& 0x20) ≠ 0) :
    txBoundCheckSigStrict ecdsaVerify computeSighash codeSep flags sig pk rest s =
      .error (.unsupported "SIGHASH_CHRONICLE digest algorithm out of scope of BIP-143 model") := by
  unfold txBoundCheckSigStrict checkStrictSigAndPubKeyEnc
  have hNe : (sig.size == 0) = false := beq_false_of_ne hNonEmpty
  have hF : ((sig.get! (sig.size - 1) &&& 0x40) == 0) = false := beq_false_of_ne hFork
  have hC : ((sig.get! (sig.size - 1) &&& 0x20) != 0) = true := bne_iff_ne.mpr hChron
  simp [hPk, hNe, hF, hC]

/-- Wave 110 (Audit F4): Structurally valid-looking 74-byte DER+sighash signature (`r=34B, s=33B`)
is PROVABLY rejected by `checkStrictSigAndPubKeyEnc` (matching `bitcoin-sv v1.2.3` 73-byte cap
in `IsValidSignatureEncoding`, `interpreter.cpp:192-200`). -/
theorem checkStrictSigAndPubKeyEnc_rejects_oversized_74B :
    let pk33 := ByteArray.mk (#[0x02] ++ Array.replicate 32 0x11)
    let sig74 := ByteArray.mk (#[0x30, 0x47, 0x02, 0x22] ++ Array.replicate 34 0x01 ++
                               #[0x02, 0x21] ++ Array.replicate 33 0x01 ++ #[0x41])
    checkStrictSigAndPubKeyEnc sig74 pk33 =
      .error (.typeError "STRICTENC: DER signature length outside [9, 73] bytes") := rfl

/-- Wave 110 (Audit F8): Under `nVersion = 1` block consensus (`consensusOnly = true`),
`forBsvProfile` disables policy-only `MINIMALDATA`, `NULLDUMMY`, and `CLEANSTACK` while
retaining consensus `NULLFAIL`, `SIGPUSHONLY`, and `STRICTENC`. -/
theorem forBsvProfile_v1_consensus_relaxes_policy_flags :
    let fCons := BsvExecFlags.forBsvProfile true true true 1
    let fPol  := BsvExecFlags.forBsvProfile true true false 1
    fCons.requireMinimalPush = false ∧ fCons.requireMinimalNum = false ∧
    fCons.requireNullDummy = false ∧ fCons.requireCleanStack = false ∧
    fCons.requireNullFail = true ∧ fCons.requireSigPushOnly = true ∧ fCons.requireStrictEnc = true ∧
    fPol.requireMinimalPush = true ∧ fPol.requireMinimalNum = true ∧
    fPol.requireNullDummy = true ∧ fPol.requireCleanStack = true := by
  decide +kernel

/-! ## Part 5: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms checkStrictSigAndPubKeyEnc_rejects_oversized_74B
#audit_axioms forBsvProfile_v1_consensus_relaxes_policy_flags
#audit_axioms txBoundCheckSigStrict_aborts_missing_forkId_even_chronicleV2
#audit_axioms txBoundCheckSigStrict_aborts_bad_pubkey_even_empty_sig
#audit_axioms txBoundCheckSigStrict_aborts_chronicle_sighash_bit

#audit_axioms runPostGenesisBytes_code_opReturn_state_eq
#audit_axioms runOpsPostGenesis_noOpReturn_eq
#audit_axioms encodeMinimalLE_isMinimalScriptNum
#audit_axioms opBin2Num_normalizes_to_minimal
#audit_axioms op0NotEqual_bytes_17_accepts
#audit_axioms opBin2Num_wire_consistent
#audit_axioms scriptAcceptsClean_imp_scriptAcceptsBsv
#audit_axioms txBoundCheckSig_nullFail_rejects_nonempty_invalid
#audit_axioms txBoundCheckSig_requires_forkId
#audit_axioms txBoundCheckSig_agrees_with_base_when_bound

end BsvConsensusSemantics
end CompSim
end RunarVerification.Stack
