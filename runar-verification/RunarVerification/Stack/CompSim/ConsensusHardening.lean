import RunarVerification.Script.EmitCorrect
import RunarVerification.Stack.CompSim.EndToEnd
import RunarVerification.Stack.CompSim.Dispatch
import RunarVerification.Stack.CompSim.PushTxProof
import RunarVerification.Frontend.LowerProof
import RunarVerification.AxiomAuditCmd

/-!
# Wave 18: Formal Bitcoin Script Consensus Hardening (`MINIMALDATA` & `CLEANSTACK`)

Machine-checked, **zero-axiom**, **zero-`sorry`**, **zero-`native_decide`** formal proofs of
the two central Bitcoin / BSV Script consensus hardening rules enforced by `SCRIPT_VERIFY_MINIMALDATA`
and `SCRIPT_VERIFY_CLEANSTACK` (BIP-62 Rules 3 & 6):

## Part 1 — BIP-62 `MINIMALDATA` (`checkMinimalDataBytes`)
Defines `checkMinimalDataBytes : List UInt8 → Bool` directly on raw Bitcoin Script byte streams
(matching Bitcoin Core / `@bsv/sdk` `CheckMinimalPush`):
* `0x00` (`OP_0`), `0x4f` (`OP_1NEGATE`), `0x51..0x60` (`OP_1..OP_16`), and non-push opcodes (`≥ 0x50`)
  are unconditionally minimal.
* Direct push `0x01..0x4b` of `n` bytes: requires `≥ n` trailing payload bytes, and when `n = 1`
  requires the single payload byte `x` to satisfy `¬(1 ≤ x ≤ 16) ∧ x ≠ 0x81`.
* `OP_PUSHDATA1` (`0x4c`): requires length `n ≥ 76` and `≥ n` trailing payload bytes.
* `OP_PUSHDATA2` (`0x4d`): requires 2-byte LE length `n ≥ 256` and `≥ n` trailing payload bytes.
* `OP_PUSHDATA4` (`0x4e`): requires 4-byte LE length `n ≥ 65536` and `≥ n` trailing payload bytes.

Proves:
* `checkMinimalDataBytes_append` (compositionality over script concatenation)
* `encodePushBool_minimalData`, `encodePushBytes_minimalData`, `encodePushBigInt_minimalData`
* `emitStackOp_minimalData`, `emitOps_minimalData`, `emitOpsFast_minimalData`
* `emitFast_minimalData`, **`compileSafe_minimalData`** (every compiled single-method OR
  multi-method dispatch script satisfies BIP-62 `MINIMALDATA`)
* Kernel `#guard` verifying the 422-byte low-S `OP_PUSH_TX` binding blob itself satisfies
  `checkMinimalDataBytes`.

## Part 2 — BIP-62 `CLEANSTACK` (`scriptAcceptsClean` / `acceptAgreesClean`)
Defines exact consensus clean-stack acceptance:
```lean
def scriptAcceptsClean (r : EvalResult StackState) : Bool :=
  match r with
  | .ok s => s.stack.length == 1 && s.altstack.isEmpty && Stack.Eval.topTruthy s.stack
  | .error _ => false
```
and proves:
* `canonListRel_length_eq`, `runOps_canonOpsExt_cleanStack_shape`,
  `scriptAcceptsClean_canonOpsExt_eq`
* **`compileSafe_compSim_cf_cleanStack_acceptAgrees`** (single-method `ANF → Script` + `CLEANSTACK`)
* **`compileSafe_compSim_cf_fuel_cleanStack_acceptAgrees`** (nested private helper chains + `CLEANSTACK`)
* **`compileSafe_compSim_dispatch_invalid_selector_cleanRejects`** (multi-method dispatch clean rejection)
* **`ast_to_script_cf_cleanStack_acceptAgrees`** & **`ast_to_script_foldOn_cf_cleanStack_acceptAgrees`**
  (full-stack `Core AST → ANF → [Fold] → Stack → Peephole → Emit → Parse → Execute` + `CLEANSTACK`)
* **`compileSafe_compSim_cf_consensusHardened`** (combined `CLEANSTACK` + `MINIMALDATA` theorem)

All headline theorems are gated by `#audit_axioms` (`native_decide in TCB: false`).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace ConsensusHardening

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps scriptAccepts acceptAgrees topTruthy)
open RunarVerification.Script
open RunarVerification.Script.Emit

/-! ## Part 1: BIP-62 `MINIMALDATA` Specification & Proofs -/

/-- Exact BIP-62 Rule 3 (`SCRIPT_VERIFY_MINIMALDATA`) verifier on a raw Bitcoin Script
byte stream. Every push instruction must use the shortest canonical opcode/length prefix,
and every push must have complete payload bytes (no truncated pushes). -/
def checkMinimalDataBytes : List UInt8 → Bool
  | [] => true
  | b :: rest =>
      let n := b.toNat
      if n == 0 || n == 0x4f || n ≥ 0x50 then
        checkMinimalDataBytes rest
      else if 1 ≤ n && n ≤ 0x4b then
        if rest.length < n then false
        else if n == 1 then
          match rest with
          | [] => false
          | x :: tail =>
              !(1 ≤ x.toNat && x.toNat ≤ 16) && (x != 0x81) && checkMinimalDataBytes tail
        else
          checkMinimalDataBytes (rest.drop n)
      else if n == 0x4c then
        match rest with
        | [] => false
        | lenB :: tail =>
            let sz := lenB.toNat
            if sz ≤ 75 || tail.length < sz then false
            else checkMinimalDataBytes (tail.drop sz)
      else if n == 0x4d then
        match rest with
        | lo :: hi :: tail =>
            let sz := lo.toNat + 256 * hi.toNat
            if sz ≤ 255 || tail.length < sz then false
            else checkMinimalDataBytes (tail.drop sz)
        | _ => false
      else -- n == 0x4e (OP_PUSHDATA4)
        match rest with
        | b0 :: b1 :: b2 :: b3 :: tail =>
            let sz := b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat
            if sz ≤ 65535 || tail.length < sz then false
            else checkMinimalDataBytes (tail.drop sz)
        | _ => false
termination_by bs => bs.length
decreasing_by
  all_goals simp_wf
  all_goals try simp only [List.length_drop]
  all_goals omega

/-! ### Compositionality of `checkMinimalDataBytes` -/

private theorem drop_append_of_le {α : Type} {n : Nat} {xs ys : List α} (h : n ≤ xs.length) :
    (xs ++ ys).drop n = xs.drop n ++ ys := by
  rw [List.drop_append]
  have h0 : n - xs.length = 0 := Nat.sub_eq_zero_of_le h
  simp [h0]

/-- `checkMinimalDataBytes` is closed under raw byte-stream concatenation. -/
theorem checkMinimalDataBytes_append :
    ∀ (a b : List UInt8),
      checkMinimalDataBytes a = true →
      checkMinimalDataBytes b = true →
      checkMinimalDataBytes (a ++ b) = true := by
  intro a
  suffices h : ∀ (k : Nat) (a b : List UInt8),
      a.length ≤ k →
      checkMinimalDataBytes a = true →
      checkMinimalDataBytes b = true →
      checkMinimalDataBytes (a ++ b) = true from
    fun b ha hb => h a.length a b (Nat.le_refl _) ha hb
  intro k
  induction k with
  | zero =>
      intro a b hLen _ hb
      cases a with
      | nil => exact hb
      | cons _ _ => simp at hLen
  | succ k ih =>
      intro a b hLen ha hb
      cases a with
      | nil => exact hb
      | cons hd rest =>
          simp only [List.cons_append]
          unfold checkMinimalDataBytes at ha ⊢
          dsimp only at ha ⊢
          by_cases hSimple : (hd.toNat == 0 || hd.toNat == 0x4f || decide (hd.toNat ≥ 0x50)) = true
          · rw [hSimple] at ha ⊢
            simp only [↓reduceIte] at ha ⊢
            exact ih rest b (by simp at hLen; omega) ha hb
          · rw [Bool.eq_false_iff.mpr hSimple] at ha ⊢
            simp only [Bool.false_eq_true, ↓reduceIte] at ha ⊢
            by_cases hDir : (decide (1 ≤ hd.toNat) && decide (hd.toNat ≤ 0x4b)) = true
            · rw [hDir] at ha ⊢
              simp only [↓reduceIte] at ha ⊢
              by_cases hShort : rest.length < hd.toNat
              · simp [hShort] at ha
              · have hGe : hd.toNat ≤ rest.length := Nat.le_of_not_lt hShort
                have hNotShortApp : ¬((rest ++ b).length < hd.toNat) := by
                  simp only [List.length_append]; omega
                simp only [hShort, hNotShortApp, ↓reduceIte] at ha ⊢
                by_cases hOne : (hd.toNat == 1) = true
                · rw [hOne] at ha ⊢
                  simp only [↓reduceIte] at ha ⊢
                  cases rest with
                  | nil => simp at ha
                  | cons x tail =>
                      simp only [List.cons_append, Bool.and_eq_true] at ha ⊢
                      obtain ⟨⟨hNot116, hNe81⟩, hTail⟩ := ha
                      exact ⟨⟨hNot116, hNe81⟩, ih tail b (by simp at hLen; omega) hTail hb⟩
                · rw [Bool.eq_false_iff.mpr hOne] at ha ⊢
                  simp only [Bool.false_eq_true, ↓reduceIte] at ha ⊢
                  rw [drop_append_of_le hGe]
                  exact ih (rest.drop hd.toNat) b
                    (by simp only [List.length_drop]; simp at hLen; omega) ha hb
            · rw [Bool.eq_false_iff.mpr hDir] at ha ⊢
              simp only [Bool.false_eq_true, ↓reduceIte] at ha ⊢
              by_cases h4c : (hd.toNat == 0x4c) = true
              · rw [h4c] at ha ⊢
                simp only [↓reduceIte] at ha ⊢
                cases rest with
                | nil => simp at ha
                | cons lenB tail =>
                    simp only [List.cons_append]
                    by_cases hBad : (decide (lenB.toNat ≤ 75) || decide (tail.length < lenB.toNat)) = true
                    · simp [hBad] at ha
                    · have hF1 : (decide (lenB.toNat ≤ 75) || decide (tail.length < lenB.toNat)) = false :=
                        Bool.eq_false_iff.mpr hBad
                      have hParts : ¬(lenB.toNat ≤ 75) ∧ ¬(tail.length < lenB.toNat) := by
                        simpa only [Bool.or_eq_false_iff, decide_eq_false_iff_not] using hF1
                      have hGe : lenB.toNat ≤ tail.length := by omega
                      have hF2 : (decide (lenB.toNat ≤ 75) || decide ((tail ++ b).length < lenB.toNat)) = false := by
                        simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not, List.length_append]; omega
                      simp only [hF1, Bool.false_eq_true, ↓reduceIte] at ha
                      simp only [hF2, Bool.false_eq_true, ↓reduceIte]
                      rw [drop_append_of_le hGe]
                      exact ih (tail.drop lenB.toNat) b
                        (by simp only [List.length_drop]; simp at hLen; omega) ha hb
              · rw [Bool.eq_false_iff.mpr h4c] at ha ⊢
                simp only [Bool.false_eq_true, ↓reduceIte] at ha ⊢
                by_cases h4d : (hd.toNat == 0x4d) = true
                · rw [h4d] at ha ⊢
                  simp only [↓reduceIte] at ha ⊢
                  cases rest with
                  | nil => simp at ha
                  | cons lo rest1 =>
                      cases rest1 with
                      | nil => simp at ha
                      | cons hi tail =>
                          simp only [List.cons_append]
                          let sz := lo.toNat + 256 * hi.toNat
                          by_cases hBad : (decide (sz ≤ 255) || decide (tail.length < sz)) = true
                          · simp [sz, hBad] at ha
                          · have hF1 : (decide (sz ≤ 255) || decide (tail.length < sz)) = false :=
                              Bool.eq_false_iff.mpr hBad
                            have hParts : ¬(sz ≤ 255) ∧ ¬(tail.length < sz) := by
                              simpa only [Bool.or_eq_false_iff, decide_eq_false_iff_not] using hF1
                            have hGe : sz ≤ tail.length := by omega
                            have hF2 : (decide (sz ≤ 255) || decide ((tail ++ b).length < sz)) = false := by
                              simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not, List.length_append]; omega
                            simp only [sz, hF1, Bool.false_eq_true, ↓reduceIte] at ha
                            simp only [sz, hF2, Bool.false_eq_true, ↓reduceIte]
                            rw [drop_append_of_le hGe]
                            exact ih (tail.drop sz) b
                              (by simp only [List.length_drop]; simp at hLen; omega) ha hb
                · rw [Bool.eq_false_iff.mpr h4d] at ha ⊢
                  simp only [Bool.false_eq_true, ↓reduceIte] at ha ⊢
                  cases rest with
                  | nil => simp at ha
                  | cons b0 r1 =>
                      cases r1 with
                      | nil => simp at ha
                      | cons b1 r2 =>
                          cases r2 with
                          | nil => simp at ha
                          | cons b2 r3 =>
                              cases r3 with
                              | nil => simp at ha
                              | cons b3 tail =>
                                  simp only [List.cons_append]
                                  let sz := b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat
                                  by_cases hBad : (decide (sz ≤ 65535) || decide (tail.length < sz)) = true
                                  · simp [sz, hBad] at ha
                                  · have hF1 : (decide (sz ≤ 65535) || decide (tail.length < sz)) = false :=
                                      Bool.eq_false_iff.mpr hBad
                                    have hParts : ¬(sz ≤ 65535) ∧ ¬(tail.length < sz) := by
                                      simpa only [Bool.or_eq_false_iff, decide_eq_false_iff_not] using hF1
                                    have hGe : sz ≤ tail.length := by omega
                                    have hF2 : (decide (sz ≤ 65535) || decide ((tail ++ b).length < sz)) = false := by
                                      simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not, List.length_append]; omega
                                    simp only [sz, hF1, Bool.false_eq_true, ↓reduceIte] at ha
                                    simp only [sz, hF2, Bool.false_eq_true, ↓reduceIte]
                                    rw [drop_append_of_le hGe]
                                    exact ih (tail.drop sz) b
                                      (by simp only [List.length_drop]; simp at hLen; omega) ha hb

private theorem ba_toList_append (a b : ByteArray) :
    (a ++ b).toList = a.toList ++ b.toList :=
  Parse.ByteArray.toList_append a b

private theorem ba_toList_singleton (b : UInt8) :
    (ByteArray.mk #[b]).toList = [b] :=
  Parse.ByteArray.toList_mk_singleton b

private theorem ba_toList_empty : ByteArray.empty.toList = [] := by
  rw [Parse.ByteArray.toList_eq_data_toList]; rfl

private theorem checkMinimalDataBytes_nil : checkMinimalDataBytes [] = true := by
  unfold checkMinimalDataBytes; rfl

private theorem checkMinimalDataBytes_empty :
    checkMinimalDataBytes ByteArray.empty.toList = true := by
  rw [ba_toList_empty]; exact checkMinimalDataBytes_nil

private theorem checkMinimalDataBytes_singleton_simple (b : UInt8)
    (h : b.toNat = 0 ∨ b.toNat = 0x4f ∨ b.toNat ≥ 0x50) :
    checkMinimalDataBytes [b] = true := by
  unfold checkMinimalDataBytes
  have hCond : (b.toNat == 0 || b.toNat == 0x4f || decide (b.toNat ≥ 0x50)) = true := by
    simp only [Bool.or_eq_true, beq_iff_eq, decide_eq_true_eq]
    rcases h with h1 | h2 | h3
    · exact Or.inl (Or.inl h1)
    · exact Or.inl (Or.inr h2)
    · exact Or.inr h3
  simp [hCond, checkMinimalDataBytes]

private theorem checkMinimalDataBytes_mk_singleton (b : UInt8)
    (h : b.toNat = 0 ∨ b.toNat = 0x4f ∨ b.toNat ≥ 0x50) :
    checkMinimalDataBytes (ByteArray.mk #[b]).toList = true := by
  rw [ba_toList_singleton]
  exact checkMinimalDataBytes_singleton_simple b h

private theorem uint8_ofNat_toNat_lt256 (n : Nat) (h : n < 256) :
    (UInt8.ofNat n).toNat = n := by
  simp [Nat.mod_eq_of_lt h]

private theorem uint8_ofNat_land_ff (n : Nat) :
    (UInt8.ofNat (n &&& 0xff)).toNat = n % 256 := by
  have hAnd : n &&& 0xff = n % 256 := by
    rw [show (0xff : Nat) = 2 ^ 8 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]
  rw [hAnd]
  exact uint8_ofNat_toNat_lt256 (n % 256) (Nat.mod_lt n (by decide))

private theorem checkMinimalDataBytes_encodePushData (data : ByteArray)
    (hGe : 1 ≤ data.size) (hLt : data.size < 2 ^ 32)
    (hOne : data.size = 1 →
      let x := data.get! 0
      ¬(1 ≤ x.toNat ∧ x.toNat ≤ 16) ∧ x ≠ 0x81) :
    checkMinimalDataBytes (encodePushData data).toList = true := by
  have hLenEq : data.toList.length = data.size := by
    rw [Parse.ByteArray.toList_eq_data_toList]; exact Array.length_toList
  unfold encodePushData
  dsimp only
  have hNe0 : data.size ≠ 0 := by omega
  simp only [hNe0, ↓reduceIte]
  by_cases h75 : data.size ≤ 75
  · simp only [h75, ↓reduceIte, ba_toList_append, ba_toList_singleton, List.singleton_append]
    unfold checkMinimalDataBytes
    dsimp only
    have hMod : (UInt8.ofNat data.size).toNat = data.size := uint8_ofNat_toNat_lt256 data.size (by omega)
    rw [hMod]
    have hNotSimple : (data.size == 0 || data.size == 0x4f || decide (data.size ≥ 0x50)) = false := by
      simp only [Bool.or_eq_false_iff, beq_eq_false_iff_ne, decide_eq_false_iff_not]; omega
    have hDir : (decide (1 ≤ data.size) && decide (data.size ≤ 0x4b)) = true := by
      simp only [Bool.and_eq_true, decide_eq_true_eq]; omega
    have hNotShort : ¬(data.toList.length < data.size) := by omega
    simp only [hNotSimple, Bool.false_eq_true, ↓reduceIte, hDir, hNotShort]
    by_cases hEq1 : data.size = 1
    · have hBeq1 : (data.size == 1) = true := beq_iff_eq.mpr hEq1
      simp only [hBeq1, ↓reduceIte]
      cases hList : data.toList with
      | nil => rw [hList] at hLenEq; simp at hLenEq; omega
      | cons x tail =>
          have hTailNil : tail = [] := by
            have : (x :: tail).length = 1 := by rw [← hList, hLenEq, hEq1]
            cases tail with
            | nil => rfl
            | cons _ _ => simp at this
          subst hTailNil
          have hxEq : x = data.get! 0 := by
            have hGet : data.toList[0]? = some x := by rw [hList]; rfl
            have h0Lt : 0 < data.size := by omega
            have hToL0 : data.toList[0]? = some (data.get! 0) := by
              rw [Parse.ByteArray.toList_eq_data_toList, Array.getElem?_toList]
              have hLtData : 0 < data.data.size := h0Lt
              rw [Array.getElem?_eq_getElem hLtData]
              congr 1
              show data.data[0] = data.data[0]!
              rw [getElem!_pos data.data 0 hLtData]
            rw [hGet] at hToL0
            cases hToL0
            rfl
          obtain ⟨hNot116, hNe81⟩ := hOne hEq1
          rw [← hxEq] at hNot116 hNe81
          have hNe81B : (x != 0x81) = true := bne_iff_ne.mpr hNe81
          simp [hNe81B, checkMinimalDataBytes_nil]
          omega
    · have hBeqF : (data.size == 1) = false := beq_false_of_ne hEq1
      simp only [hBeqF, Bool.false_eq_true, ↓reduceIte]
      have hDropNil : data.toList.drop data.size = [] := List.drop_eq_nil_of_le (by omega)
      rw [hDropNil]; exact checkMinimalDataBytes_nil
  · simp only [h75, ↓reduceIte]
    by_cases h255 : data.size ≤ 255
    · simp only [h255, ↓reduceIte, ba_toList_append]
      have hPre : (ByteArray.mk #[0x4c, UInt8.ofNat data.size]).toList = [0x4c, UInt8.ofNat data.size] := by
        rw [Parse.ByteArray.toList_eq_data_toList]
      rw [hPre, List.cons_append, List.singleton_append]
      unfold checkMinimalDataBytes
      have hMod : (UInt8.ofNat data.size).toNat = data.size := uint8_ofNat_toNat_lt256 data.size (by omega)
      have hDropNil : data.toList.drop data.size = [] := List.drop_eq_nil_of_le (by omega)
      have hCond : (decide (data.size ≤ 75) || decide (data.toList.length < data.size)) = false := by
        simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not, hLenEq]; omega
      simp [hMod, hCond, hDropNil, checkMinimalDataBytes_nil]
    · simp only [h255, ↓reduceIte]
      by_cases h65535 : data.size ≤ 65535
      · simp only [h65535, ↓reduceIte, ba_toList_append]
        let lo := UInt8.ofNat (data.size &&& 0xff)
        let hi := UInt8.ofNat ((data.size >>> 8) &&& 0xff)
        have hPre : (ByteArray.mk #[0x4d, lo, hi]).toList = [0x4d, lo, hi] := by
          rw [Parse.ByteArray.toList_eq_data_toList]
        rw [hPre, List.cons_append, List.cons_append, List.singleton_append]
        unfold checkMinimalDataBytes
        have hLo : lo.toNat = data.size % 256 := uint8_ofNat_land_ff data.size
        have hHi : hi.toNat = (data.size / 256) % 256 := by
          dsimp only [hi]; rw [uint8_ofNat_land_ff, Nat.shiftRight_eq_div_pow]
        have hSz : lo.toNat + 256 * hi.toNat = data.size := by
          rw [hLo, hHi]
          have hDivLt : data.size / 256 < 256 := by omega
          rw [Nat.mod_eq_of_lt hDivLt]; omega
        have hCond : (decide (lo.toNat + 256 * hi.toNat ≤ 255) ||
            decide (data.toList.length < lo.toNat + 256 * hi.toNat)) = false := by
          rw [hSz, hLenEq]; simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not]; omega
        have hDropNil : data.toList.drop (lo.toNat + 256 * hi.toNat) = [] := by
          rw [hSz]; exact List.drop_eq_nil_of_le (by omega)
        simp [hCond, hDropNil, checkMinimalDataBytes_nil]
      · simp only [h65535, ↓reduceIte, ba_toList_append]
        let b0 := UInt8.ofNat (data.size &&& 0xff)
        let b1 := UInt8.ofNat ((data.size >>> 8) &&& 0xff)
        let b2 := UInt8.ofNat ((data.size >>> 16) &&& 0xff)
        let b3 := UInt8.ofNat ((data.size >>> 24) &&& 0xff)
        have hPre : (ByteArray.mk #[0x4e, b0, b1, b2, b3]).toList = [0x4e, b0, b1, b2, b3] := by
          rw [Parse.ByteArray.toList_eq_data_toList]
        rw [hPre, List.cons_append, List.cons_append, List.cons_append, List.cons_append, List.singleton_append]
        unfold checkMinimalDataBytes
        have hB0 : b0.toNat = data.size % 256 := uint8_ofNat_land_ff data.size
        have hB1 : b1.toNat = (data.size / 256) % 256 := by
          dsimp only [b1]; rw [uint8_ofNat_land_ff, Nat.shiftRight_eq_div_pow]
        have hB2 : b2.toNat = (data.size / 65536) % 256 := by
          dsimp only [b2]; rw [uint8_ofNat_land_ff, Nat.shiftRight_eq_div_pow]
        have hB3 : b3.toNat = (data.size / 16777216) % 256 := by
          dsimp only [b3]; rw [uint8_ofNat_land_ff, Nat.shiftRight_eq_div_pow]
        have hSz : b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat = data.size := by
          rw [hB0, hB1, hB2, hB3]
          have hDiv3 : data.size / 16777216 < 256 := by omega
          rw [Nat.mod_eq_of_lt hDiv3]; omega
        have hCond : (decide (b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat ≤ 65535) ||
            decide (data.toList.length < b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat)) = false := by
          rw [hSz, hLenEq]; simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not]; omega
        have hDropNil : data.toList.drop (b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat) = [] := by
          rw [hSz]; exact List.drop_eq_nil_of_le (by omega)
        simp [hCond, hDropNil, checkMinimalDataBytes_nil]

/-- `encodePushBool` always satisfies BIP-62 `MINIMALDATA`. -/
theorem encodePushBool_minimalData (b : Bool) :
    checkMinimalDataBytes (encodePushBool b).toList = true := by
  cases b
  · exact checkMinimalDataBytes_mk_singleton 0x00 (Or.inl rfl)
  · exact checkMinimalDataBytes_mk_singleton 0x51 (Or.inr (Or.inr (by decide)))

/-- `encodePushBytes` satisfies BIP-62 `MINIMALDATA` for every byte array of length `< 2^32`. -/
theorem encodePushBytes_minimalData (data : ByteArray) (hLt : data.size < 2 ^ 32) :
    checkMinimalDataBytes (encodePushBytes data).toList = true := by
  unfold encodePushBytes
  by_cases h0 : data.size = 0
  · simp only [h0, ↓reduceIte]
    exact checkMinimalDataBytes_mk_singleton 0x00 (Or.inl rfl)
  · simp only [h0, ↓reduceIte]
    by_cases h1 : data.size = 1
    · simp only [h1, ↓reduceIte]
      by_cases hSmall : 1 ≤ (data.get! 0).toNat ∧ (data.get! 0).toNat ≤ 16
      · simp only [hSmall]
        apply checkMinimalDataBytes_mk_singleton
        have hMod : (UInt8.ofNat (0x50 + (data.get! 0).toNat)).toNat = 0x50 + (data.get! 0).toNat :=
          uint8_ofNat_toNat_lt256 _ (by omega)
        rw [hMod]; omega
      · simp only [hSmall, ↓reduceIte]
        by_cases h81 : data.get! 0 = 0x81
        · simp only [h81, ↓reduceIte]
          exact checkMinimalDataBytes_mk_singleton 0x4f (Or.inr (Or.inl rfl))
        · simp only [h81, ↓reduceIte]
          exact checkMinimalDataBytes_encodePushData data (by omega) hLt (fun _ => ⟨hSmall, h81⟩)
    · simp only [h1, ↓reduceIte]
      exact checkMinimalDataBytes_encodePushData data (by omega) hLt (fun h => absurd h h1)

/-! ### `encodeScriptNumber` minimality properties for `encodePushBigInt` -/

private theorem absToBytesLE_length_pos (n : Nat) (h : n ≠ 0) :
    1 ≤ (Emit.absToBytesLE n).length := by
  unfold Emit.absToBytesLE
  simp [h]

private theorem encodeScriptNumber_size_pos (n : Int) (h : n ≠ 0) :
    1 ≤ (encodeScriptNumber n).size := by
  unfold encodeScriptNumber
  simp only [h, ↓reduceIte]
  have hAbsNe : absNat n ≠ 0 := by unfold absNat; omega
  have hLen := absToBytesLE_length_pos (absNat n) hAbsNe
  split <;>
    (try split) <;>
    simp only [ByteArray.size, List.size_toArray, List.length_append,
      List.length_dropLast, List.length_cons, List.length_nil] <;>
    omega

private theorem uint8_and_0x80_zero_of_lt128 (k : Nat) (hk : k < 128) :
    (UInt8.ofNat k &&& 0x80) = 0 := by
  apply UInt8.eq_of_toBitVec_eq
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [UInt8.toBitVec_and, BitVec.getLsbD_and]
  have h0 : ((0 : UInt8).toBitVec).getLsbD i = false := by simp
  rw [h0]
  have hToNat : (UInt8.ofNat k).toBitVec.toNat = k := uint8_ofNat_toNat_lt256 k (by omega)
  by_cases h7 : i = 7
  · subst h7
    have hTest : ((UInt8.ofNat k).toBitVec).getLsbD 7 = (UInt8.ofNat k).toBitVec.toNat.testBit 7 := rfl
    rw [hTest, hToNat, Nat.testBit_eq_decide_div_mod_eq]
    have : k / 2 ^ 7 = 0 := Nat.div_eq_of_lt (by omega)
    simp [this]
  · have h80 : ((0x80 : UInt8).toBitVec).getLsbD i = false := by
      have : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 := by omega
      rcases this with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide
    rw [h80, Bool.and_false]

private theorem uint8_and_0x80_ne_zero_of_ge128 (k : Nat) (h1 : 128 ≤ k) (h2 : k < 256) :
    (UInt8.ofNat k &&& 0x80) ≠ 0 := by
  intro hEq
  have hBit := congrArg (fun x : UInt8 => x.toBitVec.getLsbD 7) hEq
  simp only [UInt8.toBitVec_and, BitVec.getLsbD_and] at hBit
  have h0 : ((0 : UInt8).toBitVec).getLsbD 7 = false := by decide
  have h80 : ((0x80 : UInt8).toBitVec).getLsbD 7 = true := by decide
  rw [h0, h80, Bool.and_true] at hBit
  change (UInt8.ofNat k).toBitVec.toNat.testBit 7 = false at hBit
  have hToNat : (UInt8.ofNat k).toBitVec.toNat = k := uint8_ofNat_toNat_lt256 k h2
  rw [hToNat, Nat.testBit_eq_decide_div_mod_eq] at hBit
  have : k / 2 ^ 7 = 1 := by omega
  simp [this] at hBit

private theorem uint8_or_0x80_toNat_of_lt128 (k : Nat) (hk : k < 128) :
    (UInt8.ofNat k ||| 0x80).toNat = 128 + k := by
  have hTo : (UInt8.ofNat k ||| 0x80).toNat = (UInt8.ofNat k).toNat ||| (0x80 : UInt8).toNat := rfl
  rw [hTo, uint8_ofNat_toNat_lt256 k (by omega)]
  change k ||| 128 = 128 + k
  -- Prove by bitwise extensionality on `k < 128`
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_or]
  by_cases h7 : i = 7
  · subst h7
    have hL : (128 : Nat).testBit 7 = true := by decide
    have hR : (128 + k).testBit 7 = true := by
      rw [Nat.testBit_eq_decide_div_mod_eq]
      have : (128 + k) / 2 ^ 7 = 1 := by omega
      simp [this]
    rw [hL, hR, Bool.or_true]
  · have h128 : (128 : Nat).testBit i = false := by
      rw [show (128 : Nat) = 2 ^ 7 from rfl, Nat.testBit_two_pow]
      simp [Ne.symm h7]
    rw [h128, Bool.or_false]
    by_cases hLt7 : i < 7
    · rw [Nat.testBit_eq_decide_div_mod_eq, Nat.testBit_eq_decide_div_mod_eq]
      have hDivPow : 2 ^ i ∣ 128 := by
        have : 128 = 2 ^ 7 := rfl
        rw [this]
        exact Nat.pow_dvd_pow 2 (by omega)
      have hQ : 128 = 2 ^ i * 2 ^ (7 - i) := by
        rw [← Nat.pow_add, show i + (7 - i) = 7 by omega]
      have hEven : 2 ∣ 2 ^ (7 - i) := by
        have hPos : 1 ≤ 7 - i := by omega
        exact Nat.dvd_trans (by decide : 2 ∣ 2 ^ 1) (Nat.pow_dvd_pow 2 hPos)
      have hDivAdd : (128 + k) / 2 ^ i = 2 ^ (7 - i) + k / 2 ^ i := by
        rw [hQ, Nat.mul_add_div (Nat.two_pow_pos i)]
      rw [hDivAdd]
      obtain ⟨m, hm⟩ := hEven
      rw [hm]
      have hMod : (2 * m + k / 2 ^ i) % 2 = (k / 2 ^ i) % 2 := by omega
      rw [hMod]
    · have hGe8 : 8 ≤ i := by omega
      have hPowGe : 256 ≤ 2 ^ i := by
        have := Nat.pow_le_pow_right (by decide : 0 < 2) hGe8
        simpa using this
      rw [Nat.testBit_eq_decide_div_mod_eq, Nat.testBit_eq_decide_div_mod_eq]
      have h1 : k / 2 ^ i = 0 := Nat.div_eq_of_lt (by omega)
      have h2 : (128 + k) / 2 ^ i = 0 := Nat.div_eq_of_lt (by omega)
      rw [h1, h2]

private theorem encodeScriptNumber_size_one_not_small (n : Int)
    (h0 : n ≠ 0) (hm1 : n ≠ -1) (h116 : ¬(1 ≤ n ∧ n ≤ 16))
    (hSz : (encodeScriptNumber n).size = 1) :
    let x := (encodeScriptNumber n).get! 0
    ¬(1 ≤ x.toNat ∧ x.toNat ≤ 16) ∧ x ≠ 0x81 := by
  have hAbsNe : absNat n ≠ 0 := by unfold absNat; omega
  have hAbsUnf : Emit.absToBytesLE (absNat n) =
      UInt8.ofNat (absNat n &&& 0xff) :: Emit.absToBytesLE (absNat n >>> 8) := by
    conv => lhs; unfold Emit.absToBytesLE
    simp [hAbsNe]
  have hHighZero : absNat n >>> 8 = 0 := by
    cases hQ : absNat n >>> 8 with
    | zero => rfl
    | succ q =>
        exfalso
        have hHi : absNat n >>> 8 ≠ 0 := by omega
        have hTailPos := absToBytesLE_length_pos (absNat n >>> 8) hHi
        have hBytesGe2 : 2 ≤ (Emit.absToBytesLE (absNat n)).length := by
          rw [hAbsUnf, List.length_cons]; omega
        unfold encodeScriptNumber at hSz
        simp only [h0, ↓reduceIte] at hSz
        split at hSz <;>
          (try split at hSz) <;>
          simp only [ByteArray.size, List.size_toArray, List.length_append,
            List.length_dropLast, List.length_cons, List.length_nil] at hSz <;>
          omega
  have hAbsLt256 : absNat n < 256 := by
    rw [Nat.shiftRight_eq_div_pow] at hHighZero
    omega
  have hBytesEq : Emit.absToBytesLE (absNat n) = [UInt8.ofNat (absNat n)] := by
    rw [hAbsUnf, hHighZero]
    have hNil : Emit.absToBytesLE 0 = [] := by unfold Emit.absToBytesLE; simp
    rw [hNil]
    have hAnd : absNat n &&& 0xff = absNat n := by
      rw [show (0xff : Nat) = 2 ^ 8 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod,
          Nat.mod_eq_of_lt hAbsLt256]
    rw [hAnd]
  have hLastSing : ([UInt8.ofNat (absNat n)] : List UInt8).getLast! = UInt8.ofNat (absNat n) := rfl
  have hAbsLt128 : absNat n < 128 := by
    by_cases hLt : absNat n < 128
    · exact hLt
    · exfalso
      have hGe : 128 ≤ absNat n := by omega
      have hHiBit := uint8_and_0x80_ne_zero_of_ge128 (absNat n) hGe hAbsLt256
      unfold encodeScriptNumber at hSz
      simp only [h0, ↓reduceIte, hBytesEq, hLastSing, List.dropLast_singleton] at hSz
      rw [if_pos hHiBit] at hSz
      simp only [ByteArray.size, List.size_toArray, List.length_append,
        List.length_cons, List.length_nil] at hSz
      omega
  have hBitZero : (UInt8.ofNat (absNat n) &&& 0x80) = 0 :=
    uint8_and_0x80_zero_of_lt128 (absNat n) hAbsLt128
  by_cases hNeg : n < 0
  · have hVal : (encodeScriptNumber n).get! 0 = UInt8.ofNat (absNat n) ||| 0x80 := by
      unfold encodeScriptNumber
      simp only [h0, ↓reduceIte, hBytesEq, hLastSing, List.dropLast_singleton,
        hBitZero, ne_eq, not_true_eq_false, hNeg, List.nil_append]
      rfl
    dsimp only
    rw [hVal]
    have hToNat := uint8_or_0x80_toNat_of_lt128 (absNat n) hAbsLt128
    have hAbsGe2 : 2 ≤ absNat n := by unfold absNat; omega
    constructor
    · rw [hToNat]; omega
    · intro hEq
      have hN := congrArg UInt8.toNat hEq
      rw [hToNat] at hN
      change 128 + absNat n = 0x81 at hN
      omega
  · have hVal : (encodeScriptNumber n).get! 0 = UInt8.ofNat (absNat n) := by
      unfold encodeScriptNumber
      simp only [h0, ↓reduceIte, hBytesEq, hLastSing,
        hBitZero, ne_eq, not_true_eq_false, hNeg]
      rfl
    dsimp only
    rw [hVal]
    have hToNat := uint8_ofNat_toNat_lt256 (absNat n) (by omega)
    have hAbsGe17 : 17 ≤ absNat n := by unfold absNat; omega
    constructor
    · rw [hToNat]; omega
    · intro hEq
      have hN := congrArg UInt8.toNat hEq
      rw [hToNat] at hN
      change absNat n = 0x81 at hN
      omega

/-- `encodePushBigInt n` satisfies BIP-62 `MINIMALDATA` for every integer `n` whose script
number fits within the 4 GiB `OP_PUSHDATA4` limit. -/
theorem encodePushBigInt_minimalData (n : Int) (hLt : (encodeScriptNumber n).size < 2 ^ 32) :
    checkMinimalDataBytes (encodePushBigInt n).toList = true := by
  unfold encodePushBigInt
  by_cases h0 : n = 0
  · simp only [h0, ↓reduceIte]
    exact checkMinimalDataBytes_mk_singleton 0x00 (Or.inl rfl)
  · simp only [h0, ↓reduceIte]
    by_cases hm1 : n = -1
    · simp only [hm1, ↓reduceIte]
      exact checkMinimalDataBytes_mk_singleton 0x4f (Or.inr (Or.inl rfl))
    · simp only [hm1, ↓reduceIte]
      by_cases h116 : 1 ≤ n ∧ n ≤ 16
      · simp only [h116]
        apply checkMinimalDataBytes_mk_singleton
        have hMod : (UInt8.ofNat (0x50 + n.natAbs)).toNat = 0x50 + n.natAbs :=
          uint8_ofNat_toNat_lt256 _ (by omega)
        rw [hMod]; omega
      · simp only [h116, ↓reduceIte]
        exact checkMinimalDataBytes_encodePushData (encodeScriptNumber n)
          (encodeScriptNumber_size_pos n h0) hLt
          (encodeScriptNumber_size_one_not_small n h0 hm1 h116)

/-! ### `emitStackOp`, `emitOpsFast`, `emitFast`, and `compileSafe` `MINIMALDATA` Theorems -/

mutual
/-- Decidable check that a `StackOp` stays within the 4 GiB pushdata limit, uses no bare
`OP_PUSHDATA1/2/4` opcode names, and any spliced `.rawBytes` satisfies `checkMinimalDataBytes`. -/
def opMinimalSafe : StackOp → Bool
  | .push (.bigint n) => (encodeScriptNumber n).size < 2 ^ 32
  | .push (.bool _)   => true
  | .push (.bytes bs) => bs.size < 2 ^ 32
  | .roll d | .pick d | .pickStruct d => (encodeScriptNumber (Int.ofNat d)).size < 2 ^ 32
  | .opcode name =>
      match opcodeByName? name with
      | some b => b.toNat == 0 || b.toNat == 0x4f || decide (b.toNat ≥ 0x50)
      | none   => false
  | .ifOp thn none => opsMinimalSafe thn
  | .ifOp thn (some els) => opsMinimalSafe thn && opsMinimalSafe els
  | .rawBytes bs => checkMinimalDataBytes bs.toList
  | _ => true

def opsMinimalSafe : List StackOp → Bool
  | [] => true
  | op :: rest => opMinimalSafe op && opsMinimalSafe rest
end

def programMinimalSafe (p : StackProgram) : Bool :=
  p.methods.length < 2 ^ 31 &&
  (publicMethodsOf p).all (fun m => opsMinimalSafe m.ops)

mutual
/-- Every `opMinimalSafe` `StackOp` emits BIP-62 `MINIMALDATA`-compliant bytes. -/
theorem emitStackOp_minimalData :
    ∀ (op : StackOp), opMinimalSafe op = true →
      checkMinimalDataBytes (emitStackOp op).toList = true
  | .push (.bigint n), hSafe => by
      simp only [opMinimalSafe, decide_eq_true_eq] at hSafe
      exact encodePushBigInt_minimalData n hSafe
  | .push (.bool b), _ => encodePushBool_minimalData b
  | .push (.bytes bs), hSafe => by
      simp only [opMinimalSafe, decide_eq_true_eq] at hSafe
      exact encodePushBytes_minimalData bs hSafe
  | .dup, _ => checkMinimalDataBytes_mk_singleton 0x76 (Or.inr (Or.inr (by decide)))
  | .swap, _ => checkMinimalDataBytes_mk_singleton 0x7c (Or.inr (Or.inr (by decide)))
  | .nip, _ => checkMinimalDataBytes_mk_singleton 0x77 (Or.inr (Or.inr (by decide)))
  | .over, _ => checkMinimalDataBytes_mk_singleton 0x78 (Or.inr (Or.inr (by decide)))
  | .rot, _ => checkMinimalDataBytes_mk_singleton 0x7b (Or.inr (Or.inr (by decide)))
  | .tuck, _ => checkMinimalDataBytes_mk_singleton 0x7d (Or.inr (Or.inr (by decide)))
  | .drop, _ => checkMinimalDataBytes_mk_singleton 0x75 (Or.inr (Or.inr (by decide)))
  | .placeholder _ _, _ => checkMinimalDataBytes_mk_singleton 0x00 (Or.inl rfl)
  | .pushCodesepIndex, _ => checkMinimalDataBytes_mk_singleton 0x00 (Or.inl rfl)
  | .roll d, hSafe => by
      simp only [opMinimalSafe, decide_eq_true_eq] at hSafe
      simp only [emitStackOp, ba_toList_append]
      exact checkMinimalDataBytes_append _ _ (encodePushBigInt_minimalData d hSafe)
        (checkMinimalDataBytes_mk_singleton 0x7a (Or.inr (Or.inr (by decide))))
  | .pick d, hSafe => by
      simp only [opMinimalSafe, decide_eq_true_eq] at hSafe
      simp only [emitStackOp, ba_toList_append]
      exact checkMinimalDataBytes_append _ _ (encodePushBigInt_minimalData d hSafe)
        (checkMinimalDataBytes_mk_singleton 0x79 (Or.inr (Or.inr (by decide))))
  | .pickStruct d, hSafe => by
      simp only [opMinimalSafe, decide_eq_true_eq] at hSafe
      simp only [emitStackOp, ba_toList_append]
      exact checkMinimalDataBytes_append _ _ (encodePushBigInt_minimalData d hSafe)
        (checkMinimalDataBytes_mk_singleton 0x79 (Or.inr (Or.inr (by decide))))
  | .opcode name, hSafe => by
      simp only [opMinimalSafe] at hSafe
      unfold emitStackOp
      cases hOp : opcodeByName? name with
      | none => simp [hOp] at hSafe
      | some b =>
          simp only [hOp, Bool.or_eq_true, beq_iff_eq, decide_eq_true_eq] at hSafe ⊢
          exact checkMinimalDataBytes_mk_singleton b (by rcases hSafe with (h1 | h2) | h3 <;> omega)
  | .rawBytes bs, hSafe => by simpa [opMinimalSafe, emitStackOp] using hSafe
  | .ifOp thn none, hSafe => by
      simp only [opMinimalSafe] at hSafe
      simp only [emitStackOp, ba_toList_append]
      apply checkMinimalDataBytes_append
      · apply checkMinimalDataBytes_append
        · exact checkMinimalDataBytes_append _ _
            (checkMinimalDataBytes_mk_singleton 0x63 (Or.inr (Or.inr (by decide))))
            (emitOps_minimalData thn hSafe)
        · exact checkMinimalDataBytes_empty
      · exact checkMinimalDataBytes_mk_singleton 0x68 (Or.inr (Or.inr (by decide)))
  | .ifOp thn (some []), hSafe => by
      simp only [opMinimalSafe, Bool.and_eq_true] at hSafe
      simp only [emitStackOp, ba_toList_append]
      apply checkMinimalDataBytes_append
      · apply checkMinimalDataBytes_append
        · exact checkMinimalDataBytes_append _ _
            (checkMinimalDataBytes_mk_singleton 0x63 (Or.inr (Or.inr (by decide))))
            (emitOps_minimalData thn hSafe.1)
        · exact checkMinimalDataBytes_empty
      · exact checkMinimalDataBytes_mk_singleton 0x68 (Or.inr (Or.inr (by decide)))
  | .ifOp thn (some (e0 :: es)), hSafe => by
      simp only [opMinimalSafe, Bool.and_eq_true] at hSafe
      simp only [emitStackOp, ba_toList_append]
      apply checkMinimalDataBytes_append
      · apply checkMinimalDataBytes_append
        · exact checkMinimalDataBytes_append _ _
            (checkMinimalDataBytes_mk_singleton 0x63 (Or.inr (Or.inr (by decide))))
            (emitOps_minimalData thn hSafe.1)
        · exact checkMinimalDataBytes_append _ _
            (checkMinimalDataBytes_mk_singleton 0x67 (Or.inr (Or.inr (by decide))))
            (emitOps_minimalData (e0 :: es) hSafe.2)
      · exact checkMinimalDataBytes_mk_singleton 0x68 (Or.inr (Or.inr (by decide)))

/-- Every `opsMinimalSafe` op list emits BIP-62 `MINIMALDATA`-compliant bytes via `emitOps`. -/
theorem emitOps_minimalData :
    ∀ (ops : List StackOp), opsMinimalSafe ops = true →
      checkMinimalDataBytes (emitOps ops).toList = true
  | [], _ => checkMinimalDataBytes_empty
  | op :: rest, h => by
      simp only [opsMinimalSafe, Bool.and_eq_true] at h
      simp only [emitOps, ba_toList_append]
      exact checkMinimalDataBytes_append _ _ (emitStackOp_minimalData op h.1) (emitOps_minimalData rest h.2)
end

/-- **BIP-62 `MINIMALDATA` for `emitOpsFast`.** -/
theorem emitOpsFast_minimalData (ops : List StackOp) (h : opsMinimalSafe ops = true) :
    checkMinimalDataBytes (emitOpsFast ops).toList = true := by
  rw [← EmitFastProof.emitOps_eq_emitOpsFast ops]
  exact emitOps_minimalData ops h

private theorem absToBytesLE_length_le_4 (n : Nat) (h : n < 2 ^ 32) :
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

private theorem encodeScriptNumber_ofNat_size_lt (i : Nat) (h : i < 2 ^ 31) :
    (encodeScriptNumber (Int.ofNat i)).size < 2 ^ 32 := by
  unfold encodeScriptNumber
  by_cases h0 : Int.ofNat i = 0
  · simp only [h0, ↓reduceIte]; decide
  · simp only [h0, ↓reduceIte]
    have hAbs : absNat (Int.ofNat i) = i := rfl
    have hLen := absToBytesLE_length_le_4 (absNat (Int.ofNat i)) (by rw [hAbs]; omega)
    split <;>
      (try split) <;>
      simp only [ByteArray.size, List.size_toArray, List.length_append,
        List.length_dropLast, List.length_cons, List.length_nil] <;>
      omega

private theorem emitEndifs_minimalData (n : Nat) :
    checkMinimalDataBytes (emitEndifs n).toList = true := by
  induction n with
  | zero => exact checkMinimalDataBytes_empty
  | succ k ih =>
      simp only [emitEndifs, ba_toList_append]
      exact checkMinimalDataBytes_append _ _
        (checkMinimalDataBytes_mk_singleton 0x68 (Or.inr (Or.inr (by decide)))) ih

private theorem checkMinimalDataBytes_dispatchTail :
    checkMinimalDataBytes (ByteArray.mk #[0x9c, 0x63, 0x75]).toList = true := by
  have hL : (ByteArray.mk #[0x9c, 0x63, 0x75]).toList = [0x9c, 0x63, 0x75] := by
    rw [Parse.ByteArray.toList_eq_data_toList]
  rw [hL]
  have h1 := checkMinimalDataBytes_singleton_simple 0x9c (Or.inr (Or.inr (by decide)))
  have h2 := checkMinimalDataBytes_singleton_simple 0x63 (Or.inr (Or.inr (by decide)))
  have h3 := checkMinimalDataBytes_singleton_simple 0x75 (Or.inr (Or.inr (by decide)))
  exact checkMinimalDataBytes_append [0x9c] [0x63, 0x75] h1
    (checkMinimalDataBytes_append [0x63] [0x75] h2 h3)

private theorem emitDispatchChain_minimalData (ms : List StackMethod) (base : Nat)
    (hBound : base + ms.length < 2 ^ 31)
    (hSafe : ms.all (fun m => opsMinimalSafe m.ops) = true) :
    checkMinimalDataBytes (emitDispatchChain base ms).toList = true := by
  induction ms generalizing base with
  | nil => exact checkMinimalDataBytes_empty
  | cons m rest ih =>
      simp only [List.all_cons, Bool.and_eq_true] at hSafe
      have hPush := encodePushBigInt_minimalData (Int.ofNat base)
        (encodeScriptNumber_ofNat_size_lt base (by simp at hBound; omega))
      have hOps := emitOps_minimalData m.ops hSafe.1
      cases rest with
      | nil =>
          simp only [emitDispatchChain, emitDispatchHeadLast, ba_toList_append]
          apply checkMinimalDataBytes_append
          · exact checkMinimalDataBytes_append _ _ hPush
              (checkMinimalDataBytes_mk_singleton 0x9d (Or.inr (Or.inr (by decide))))
          · exact hOps
      | cons m2 rest2 =>
          simp only [emitDispatchChain, emitDispatchHeadNonLast, emitElse, ba_toList_append]
          apply checkMinimalDataBytes_append
          · apply checkMinimalDataBytes_append
            · apply checkMinimalDataBytes_append
              · apply checkMinimalDataBytes_append
                · exact checkMinimalDataBytes_append _ _
                    (checkMinimalDataBytes_mk_singleton 0x76 (Or.inr (Or.inr (by decide)))) hPush
                · exact checkMinimalDataBytes_dispatchTail
              · exact hOps
            · exact checkMinimalDataBytes_mk_singleton 0x67 (Or.inr (Or.inr (by decide)))
          · exact ih (base + 1) (by simp at hBound ⊢; omega) hSafe.2

/-- **BIP-62 `MINIMALDATA` for `emitFast` (single-method AND multi-method dispatch).** -/
theorem emitFast_minimalData (p : StackProgram) (hSafe : programMinimalSafe p = true) :
    checkMinimalDataBytes (emitFast p).toList = true := by
  rw [← emit_eq_emitFast p]
  unfold programMinimalSafe at hSafe
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hSafe
  obtain ⟨hLen, hAll⟩ := hSafe
  have hPubLen : (publicMethodsOf p).length ≤ p.methods.length := by
    unfold publicMethodsOf
    exact List.length_filter_le _ _
  unfold emit
  cases hPub : publicMethodsOf p with
  | nil => exact checkMinimalDataBytes_empty
  | cons m rest =>
      rw [hPub] at hAll hPubLen
      cases rest with
      | nil =>
          simp only [List.all_cons, List.all_nil, Bool.and_true] at hAll
          exact emitOps_minimalData m.ops hAll
      | cons m2 rest2 =>
          simp only [emitDispatch, ba_toList_append]
          apply checkMinimalDataBytes_append
          · exact emitDispatchChain_minimalData (m :: m2 :: rest2) 0 (by omega) hAll
          · exact emitEndifs_minimalData ((m :: m2 :: rest2).length - 1)

/-- **Wave 18 Headline Theorem 1 (`MINIMALDATA` for `Pipeline.compileSafe`).**
Every Bitcoin Script emitted by `Pipeline.compileSafe p` (both single-method and
multi-method dispatch) satisfies BIP-62 Rule 3 (`SCRIPT_VERIFY_MINIMALDATA`).
Zero compiler axioms, zero `sorry`, `native_decide in TCB: false`. -/
theorem compileSafe_minimalData (p : ANFProgram) (bytes : ByteArray)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hSafe : programMinimalSafe (Pipeline.peepholeProgram (Lower.lower p)) = true) :
    checkMinimalDataBytes bytes.toList = true := by
  unfold Pipeline.compileSafe at hComp
  cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
  | error e => simp [hVal, Bind.bind, Except.bind] at hComp
  | ok _ =>
      simp only [hVal, Bind.bind, Except.bind, Except.ok.injEq] at hComp
      rw [← hComp]
      exact emitFast_minimalData (Pipeline.peepholeProgram (Lower.lower p)) hSafe

-- Kernel verification: the 422-byte low-S `OP_PUSH_TX` binding blob (`pushTxLowSOps`)
-- itself satisfies BIP-62 `MINIMALDATA` for both `SIGHASH_ALL|FORKID` (`0x41`) and
-- `SIGHASH_SINGLE|FORKID` (`0x43`).
#guard checkMinimalDataBytes (emitOpsFast (pushTxLowSOps 0x41)).toList
#guard checkMinimalDataBytes (emitOpsFast (pushTxLowSOps 0x43)).toList

/-! ## Part 2: BIP-62 `CLEANSTACK` (`SCRIPT_VERIFY_CLEANSTACK`) Specification & Proofs -/

/-- Exact Bitcoin / BSV `SCRIPT_VERIFY_CLEANSTACK` acceptance predicate:
execution must succeed, leave **exactly 1** element on the main stack, leave the
altstack **empty**, and the single remaining stack element must be truthy (`asBool? = some true`). -/
def scriptAcceptsClean (r : EvalResult StackState) : Bool :=
  match r with
  | .ok s => s.stack.length == 1 && s.altstack.isEmpty && topTruthy s.stack
  | .error _ => false

/-- Clean-stack acceptance agreement between ANF/AST evaluation and Bitcoin Script execution. -/
def acceptAgreesClean {α : Type} (rAnf : EvalResult α) (rStk : EvalResult StackState) : Prop :=
  (rAnf.toOption.isSome = true) ↔ (scriptAcceptsClean rStk = true)

/-- Decidable static `CLEANSTACK` checker for a compiled method's op list:
reuses `checkCanonOps` symbolic stack/altstack depth tracking to verify that every
non-failing execution path exits with `stack.length = 1` and `altstack = []`. -/
def checkCleanStackOps (ops : List StackOp) (nParams : Nat) : Bool :=
  match checkCanonOps ops (List.replicate nParams .exact) [] with
  | some (tags', altTags') => tags'.length == 1 && altTags'.isEmpty
  | none => false

private theorem canonListRel_length_eq :
    ∀ {ts : List CanonTag} {sP sO : List Value},
      CanonListRel ts sP sO → sP.length = ts.length ∧ sO.length = ts.length
  | [], [], [], _ => ⟨rfl, rfl⟩
  | [], _ :: _, _, h => False.elim h
  | [], [], _ :: _, h => False.elim h
  | _ :: _, [], _, h => False.elim h
  | _ :: _, _ :: _, [], h => False.elim h
  | _ :: ts, _ :: sP, _ :: sO, ⟨_, hRest⟩ => by
      have ⟨h1, h2⟩ := canonListRel_length_eq hRest
      exact ⟨by simp [h1], by simp [h2]⟩

private theorem canonListRel_replicate_exact_local :
    ∀ (xs : List Value), CanonListRel (List.replicate xs.length .exact) xs xs
  | [] => trivial
  | _ :: xs => ⟨rfl, canonListRel_replicate_exact_local xs⟩

/-- Whenever `checkCleanStackOps ops nParams = true`, executing `canonOpsExt ops` from any
entry state with `nParams` items and empty altstack can ONLY succeed with `stack.length = 1`
and `altstack = []`. -/
theorem runOps_canonOpsExt_cleanStack_shape
    (ops : List StackOp) (nParams : Nat) (s sFinal : StackState)
    (hClean : checkCleanStackOps ops nParams = true)
    (hLen : s.stack.length = nParams) (hAlt : s.altstack = [])
    (hOk : runOps (canonOpsExt ops) s = .ok sFinal) :
    sFinal.stack.length = 1 ∧ sFinal.altstack = [] := by
  unfold checkCleanStackOps at hClean
  cases hC : checkCanonOps ops (List.replicate nParams .exact) [] with
  | none => simp [hC] at hClean
  | some p =>
      rcases p with ⟨tags', altTags'⟩
      simp only [hC, Bool.and_eq_true, beq_iff_eq, List.isEmpty_iff] at hClean
      obtain ⟨hTLen, hAltNil⟩ := hClean
      have hRel0 : CanonStateRel (List.replicate nParams .exact) [] s s := by
        refine ⟨?_, ?_, rfl, rfl, rfl⟩
        · rw [← hLen]; exact canonListRel_replicate_exact_local s.stack
        · simp [hAlt, CanonListRel]
      have hRes := runOps_canonOpsExt_of_checkCanonOps ops (List.replicate nParams .exact) []
        tags' altTags' s s hC hRel0
      cases hO : runOps ops s with
      | error e => rw [hOk, hO] at hRes; exact False.elim hRes
      | ok sO =>
          rw [hOk, hO] at hRes
          have ⟨hSLen, _⟩ := canonListRel_length_eq hRes.1
          have ⟨hALen, _⟩ := canonListRel_length_eq hRes.2.1
          refine ⟨by omega, ?_⟩
          rw [hAltNil] at hALen
          exact List.eq_nil_of_length_eq_zero hALen

/-- Whenever `checkCleanStackOps ops nParams = true`, `scriptAcceptsClean` and `scriptAccepts`
coincide identically on `runOps (canonOpsExt ops) s`. -/
theorem scriptAcceptsClean_canonOpsExt_eq
    (ops : List StackOp) (nParams : Nat) (s : StackState)
    (hClean : checkCleanStackOps ops nParams = true)
    (hLen : s.stack.length = nParams) (hAlt : s.altstack = []) :
    scriptAcceptsClean (runOps (canonOpsExt ops) s) =
    scriptAccepts (runOps (canonOpsExt ops) s) := by
  cases hOk : runOps (canonOpsExt ops) s with
  | error e => rfl
  | ok sFinal =>
      obtain ⟨hSLen, hANil⟩ := runOps_canonOpsExt_cleanStack_shape ops nParams s sFinal hClean hLen hAlt hOk
      simp [scriptAcceptsClean, scriptAccepts, hSLen, hANil]

/-- Helper: extract emitted single-method parsed ops from `compSimCFVerifiedB`. -/
private theorem single_method_parse_of_compSimCF
    (p : ANFProgram) (m : ANFMethod) (bytes : ByteArray)
    (hVer : compSimCFVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hComp : Pipeline.compileSafe p = .ok bytes) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    let foldedOps := foldPushRollPick finalOps
    Parse.parseScript bytes = .ok (canonOpsExt foldedOps) := by
  unfold compSimCFVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hVer
      cases hCtor : (m.name == "constructor") with
      | true => simp [hCtor] at hVer
      | false =>
          have hNameNe : m.name ≠ "constructor" := by
            intro heq; rw [heq] at hCtor; cases hCtor
          simp only [hCtor, Bool.false_eq_true, ↓reduceIte] at hVer
          cases hDist : distinctNames (m.params.map (·.name)) with
          | false => simp [hDist] at hVer
          | true =>
              simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
              cases hExt : checkExtMethod p.methods p.properties m with
              | false => simp [hExt] at hVer
              | true =>
                  simp only [hExt, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
                  cases hΓ : initialParamTypes? m.params with
                  | none => simp [hΓ] at hVer
                  | some Γ0 =>
                      simp only [hΓ, Bool.and_eq_true] at hVer
                      obtain ⟨⟨_, hEmitOK⟩, _⟩ := hVer
                      have hBytesEq : bytes = Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) := by
                        unfold Pipeline.compileSafe at hComp
                        cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
                        | error e => simp [hVal, Bind.bind, Except.bind] at hComp
                        | ok _ => simp [hVal, Bind.bind, Except.bind] at hComp; exact hComp.symm
                      have ⟨hPubShape, _⟩ :=
                        Pipeline.Soundness.peepholeProgram_single_public_shape p m hPub hNameNe
                      let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
                      have hEmitSingle : bytes = Emit.emitOpsFast finalOps := by
                        rw [hBytesEq]; unfold Emit.emitFast; rw [hPubShape]; rfl
                      rw [hEmitSingle, ← emitOpsFast_foldPushRollPick finalOps]
                      exact parseScript_emitOpsFast_of_compEmittableExt (foldPushRollPick finalOps) hEmitOK

/-- Helper: extract emitted single-method parsed ops from `compSimCFFuelVerifiedB`. -/
private theorem single_method_parse_of_compSimCFFuel
    (p : ANFProgram) (m : ANFMethod) (bytes : ByteArray)
    (hVer : compSimCFFuelVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hComp : Pipeline.compileSafe p = .ok bytes) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    let foldedOps := foldPushRollPick finalOps
    Parse.parseScript bytes = .ok (canonOpsExt foldedOps) := by
  unfold compSimCFFuelVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hVer
      cases hCtor : (m.name == "constructor") with
      | true => simp [hCtor] at hVer
      | false =>
          have hNameNe : m.name ≠ "constructor" := by
            intro heq; rw [heq] at hCtor; cases hCtor
          simp only [hCtor, Bool.false_eq_true, ↓reduceIte] at hVer
          cases hDist : distinctNames (m.params.map (·.name)) with
          | false => simp [hDist] at hVer
          | true =>
              simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
              cases hExt : checkExtMethodFuel p.methods p.properties m with
              | false => simp [hExt] at hVer
              | true =>
                  simp only [hExt, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
                  cases hΓ : initialParamTypes? m.params with
                  | none => simp [hΓ] at hVer
                  | some Γ0 =>
                      simp only [hΓ, Bool.and_eq_true] at hVer
                      obtain ⟨⟨_, hEmitOK⟩, _⟩ := hVer
                      have hBytesEq : bytes = Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) := by
                        unfold Pipeline.compileSafe at hComp
                        cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
                        | error e => simp [hVal, Bind.bind, Except.bind] at hComp
                        | ok _ => simp [hVal, Bind.bind, Except.bind] at hComp; exact hComp.symm
                      have ⟨hPubShape, _⟩ :=
                        Pipeline.Soundness.peepholeProgram_single_public_shape p m hPub hNameNe
                      let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
                      have hEmitSingle : bytes = Emit.emitOpsFast finalOps := by
                        rw [hBytesEq]; unfold Emit.emitFast; rw [hPubShape]; rfl
                      rw [hEmitSingle, ← emitOpsFast_foldPushRollPick finalOps]
                      exact parseScript_emitOpsFast_of_compEmittableExt (foldPushRollPick finalOps) hEmitOK

/-- **Wave 18 Headline Theorem 2 (`CLEANSTACK` Single-Method End-to-End Soundness):**
For any single-public-method contract `p` accepted by `compSimCFVerifiedB` whose compiled ops
pass `checkCleanStackOps`:
1. ANF evaluation agrees with BIP-62 **`scriptAcceptsClean`** (exactly 1 truthy item on main
   stack, empty altstack) on every well-typed symbolic entry state.
2. Every non-failing execution of the parsed Bitcoin Script bytes exits with
   `sFinal.stack.length = 1 ∧ sFinal.altstack = []`. -/
theorem compileSafe_compSim_cf_cleanStack_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimCFVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hClean : checkCleanStackOps
      (foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops))
      m.params.length = true)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgreesClean
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
    (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have hBase := compileSafe_compSim_cf_acceptAgrees p m Γ0 bytes initialAnf initialStack
    hVer hPub hΓ0 hComp hInv hAlt0 hT hProps hParams
  have hParse := single_method_parse_of_compSimCF p m bytes hVer hPub hComp
  have hLen0 : initialStack.stack.length = m.params.length := by rw [hInv.lenEq]; simp
  have hRunEq : Pipeline.Soundness.runParsedBytes bytes initialStack =
      runOps (canonOpsExt (foldPushRollPick
        (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops))) initialStack := by
    unfold Pipeline.Soundness.runParsedBytes; rw [hParse]
  constructor
  · unfold acceptAgreesClean
    rw [hRunEq, scriptAcceptsClean_canonOpsExt_eq _ _ _ hClean hLen0 hAlt0, ← hRunEq]
    unfold acceptAgrees at hBase; exact hBase
  · intro sFinal hOk
    rw [hRunEq] at hOk
    exact runOps_canonOpsExt_cleanStack_shape _ _ _ _ hClean hLen0 hAlt0 hOk

/-- **Wave 18 Headline Theorem 3 (`CLEANSTACK` Arbitrary-Depth Nested Helpers End-to-End):** -/
theorem compileSafe_compSim_cf_fuel_cleanStack_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimCFFuelVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hClean : checkCleanStackOps
      (foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops))
      m.params.length = true)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgreesClean
      (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
    (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have hBase := compileSafe_compSim_cf_nestedCall_acceptAgrees p m Γ0 bytes initialAnf initialStack
    hVer hPub hΓ0 hComp hInv hAlt0 hT hProps hParams
  have hParse := single_method_parse_of_compSimCFFuel p m bytes hVer hPub hComp
  have hLen0 : initialStack.stack.length = m.params.length := by rw [hInv.lenEq]; simp
  have hRunEq : Pipeline.Soundness.runParsedBytes bytes initialStack =
      runOps (canonOpsExt (foldPushRollPick
        (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops))) initialStack := by
    unfold Pipeline.Soundness.runParsedBytes; rw [hParse]
  constructor
  · unfold acceptAgreesClean
    rw [hRunEq, scriptAcceptsClean_canonOpsExt_eq _ _ _ hClean hLen0 hAlt0, ← hRunEq]
    unfold acceptAgrees at hBase; exact hBase
  · intro sFinal hOk
    rw [hRunEq] at hOk
    exact runOps_canonOpsExt_cleanStack_shape _ _ _ _ hClean hLen0 hAlt0 hOk

/-- **Wave 18 Headline Theorem 4 (`CLEANSTACK` Full-Stack `Core AST → Script`, Fold-OFF):** -/
theorem ast_to_script_cf_cleanStack_acceptAgrees
    (c : Frontend.ContractAST) (m : Frontend.MethodAST) (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hWF : Frontend.checkContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hVer : compSimCFFuelVerifiedB (Frontend.lowerContract c) = true)
    (hClean : checkCleanStackOps
      (foldPushRollPick (Pipeline.peepholeMethodOps
        (Lower.lowerMethod (Frontend.lowerContract c).methods (Frontend.lowerContract c).properties (Frontend.lowerMethod m)).ops))
      m.params.length = true)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (Frontend.lowerContract c) = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch c.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgreesClean
      (Frontend.evalMethodAST Lower.defaultInlineBudget c m initialAnf.params initialAnf.props initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
    (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have hBase := Frontend.ast_to_script_cf_acceptAgrees c m Γ0 bytes initialAnf initialStack
    hWF hPub hVer hΓ0 hComp hInv hAlt0 hT hProps hParams
  have hPubL : (Frontend.lowerContract c).methods.filter (·.isPublic) = [Frontend.lowerMethod m] := by
    have hMapF : ∀ (ms : List Frontend.MethodAST),
        (ms.map Frontend.lowerMethod).filter (·.isPublic) =
        (ms.filter (·.isPublic)).map Frontend.lowerMethod := by
      intro ms; induction ms with
      | nil => rfl
      | cons x xs ih =>
          simp only [List.map_cons, List.filter_cons]
          have hP : (Frontend.lowerMethod x).isPublic = x.isPublic := rfl
          rw [hP]
          cases x.isPublic <;> simp [ih]
    show (c.methods.map Frontend.lowerMethod).filter (·.isPublic) = [Frontend.lowerMethod m]
    rw [hMapF, hPub]; rfl
  have hParse := single_method_parse_of_compSimCFFuel (Frontend.lowerContract c) (Frontend.lowerMethod m) bytes
    hVer hPubL hComp
  have hLen0 : initialStack.stack.length = m.params.length := by rw [hInv.lenEq]; simp
  have hRunEq : Pipeline.Soundness.runParsedBytes bytes initialStack =
      runOps (canonOpsExt (foldPushRollPick
        (Pipeline.peepholeMethodOps
          (Lower.lowerMethod (Frontend.lowerContract c).methods (Frontend.lowerContract c).properties (Frontend.lowerMethod m)).ops)))
        initialStack := by
    unfold Pipeline.Soundness.runParsedBytes; rw [hParse]
  constructor
  · unfold acceptAgreesClean
    rw [hRunEq, scriptAcceptsClean_canonOpsExt_eq _ _ _ hClean hLen0 hAlt0, ← hRunEq]
    unfold acceptAgrees at hBase; exact hBase
  · intro sFinal hOk
    rw [hRunEq] at hOk
    exact runOps_canonOpsExt_cleanStack_shape _ _ _ _ hClean hLen0 hAlt0 hOk

/-- **Wave 18 Headline Theorem 5 (`CLEANSTACK` Full-Stack `Core AST → ConstantFold → Script`, Fold-ON):** -/
theorem ast_to_script_foldOn_cf_cleanStack_acceptAgrees
    (c : Frontend.ContractAST) (m : Frontend.MethodAST) (mFold : ANFMethod)
    (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hWF : Frontend.checkContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hPrune : ConstantFold.checkFoldPruneSafeB (Frontend.lowerContract c) = true)
    (hVer : compSimCFFuelVerifiedB (ConstantFold.foldConstantsAndPrune (Frontend.lowerContract c)) = true)
    (hPubF : (ConstantFold.foldConstantsAndPrune (Frontend.lowerContract c)).methods.filter (·.isPublic) = [mFold])
    (hClean :
      let pFold := ConstantFold.foldConstantsAndPrune (Frontend.lowerContract c)
      checkCleanStackOps
        (foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod pFold.methods pFold.properties mFold).ops))
        m.params.length = true)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (ConstantFold.foldConstantsAndPrune (Frontend.lowerContract c)) = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch c.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgreesClean
      (Frontend.evalMethodAST Lower.defaultInlineBudget c m initialAnf.params initialAnf.props initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
    (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have hBase := Frontend.ast_to_script_foldOn_cf_acceptAgrees c m Γ0 bytes initialAnf initialStack
    hWF hPub hPrune hVer hΓ0 hComp hInv hAlt0 hT hProps hParams
  let pFold := ConstantFold.foldConstantsAndPrune (Frontend.lowerContract c)
  have hParse := single_method_parse_of_compSimCFFuel pFold mFold bytes hVer hPubF hComp
  have hLen0 : initialStack.stack.length = m.params.length := by rw [hInv.lenEq]; simp
  have hRunEq : Pipeline.Soundness.runParsedBytes bytes initialStack =
      runOps (canonOpsExt (foldPushRollPick
        (Pipeline.peepholeMethodOps (Lower.lowerMethod pFold.methods pFold.properties mFold).ops)))
        initialStack := by
    unfold Pipeline.Soundness.runParsedBytes; rw [hParse]
  constructor
  · unfold acceptAgreesClean
    rw [hRunEq, scriptAcceptsClean_canonOpsExt_eq _ _ _ hClean hLen0 hAlt0, ← hRunEq]
    unfold acceptAgrees at hBase; exact hBase
  · intro sFinal hOk
    rw [hRunEq] at hOk
    exact runOps_canonOpsExt_cleanStack_shape _ _ _ _ hClean hLen0 hAlt0 hOk

/-- **Wave 18 Headline Theorem 6a (Multi-Method Dispatch Valid-Selector `CLEANSTACK`):**
For any multi-method contract `p` accepted by `compSimDispatchVerifiedB`, valid selector `sel`,
and compiled method passing `checkCleanStackOps`:
1. ANF evaluation agrees with BIP-62 **`scriptAcceptsClean`** when executing with `sel` on top.
2. Every non-failing execution exits with `sFinal.stack.length = 1 ∧ sFinal.altstack = []`. -/
theorem compileSafe_compSim_dispatch_cleanStack_acceptAgrees
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimDispatchVerifiedB p = true)
    (hComp : Pipeline.compileSafe p = .ok bytes)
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
    acceptAgreesClean
      (ANF.Eval.evalBindingsP p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
    (∀ sFinal,
      Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have hBase := compileSafe_compSim_dispatch_acceptAgrees p bytes sel hSel Γ0 initialAnf initialStack
    hVer hComp hΓ0 hInv hAlt0 hT hProps hParams
  let pubAnf := p.methods.filter (·.isPublic)
  let m := pubAnf[sel]'hSel
  unfold compSimDispatchVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
      cases hRng : (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) with
      | true =>
          change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hVer
          rw [hRng] at hVer; cases hVer
      | false =>
          change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hVer
          rw [hRng] at hVer
          simp only [Bool.false_eq_true, ↓reduceIte, List.all_eq_true] at hVer
          have hBounds : 2 ≤ pubAnf.length ∧ pubAnf.length ≤ 17 := by
            simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not] at hRng; omega
          have hNoCtor : ∀ x ∈ pubAnf, x.name ≠ "constructor" := by
            intro x hx heq
            have hCx := hVer x hx
            unfold checkDispatchPublicMethod at hCx; simp [heq] at hCx
          have hBytesEq : bytes = Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) := by
            unfold Pipeline.compileSafe at hComp
            cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
            | error e => simp [hVal, Bind.bind, Except.bind] at hComp
            | ok _ => simp [hVal, Bind.bind, Except.bind] at hComp; exact hComp.symm
          let pubStack := pubAnf.map (fun x =>
            let sm := Lower.lowerMethod p.methods p.properties x
            { sm with ops := Pipeline.peepholeMethodOps sm.ops })
          have hPubStackEq : Emit.publicMethodsOf (Pipeline.peepholeProgram (Lower.lower p)) = pubStack :=
            peepholeProgram_publicMethodsOf_eq p hNoCtor
          have hEmitAll : ∀ sm ∈ pubStack, compEmittableOpsExt (foldPushRollPick sm.ops) = true := by
            intro sm hsm
            rw [List.mem_map] at hsm
            obtain ⟨x, hx, rfl⟩ := hsm
            have hCx := hVer x hx
            unfold checkDispatchPublicMethod at hCx
            have hNe : (x.name == "constructor") = false := beq_false_of_ne (hNoCtor x hx)
            simp only [hNe, Bool.false_eq_true, ↓reduceIte] at hCx
            cases hDist : dispatchDistinctNames (x.params.map (·.name)) with
            | false => simp [hDist] at hCx
            | true =>
                simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hCx
                cases hExt : checkExtMethod p.methods p.properties x with
                | false => simp [hExt] at hCx
                | true =>
                    simp only [hExt, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hCx
                    cases hG : initialParamTypes? x.params with
                    | none => simp [hG] at hCx
                    | some _ =>
                        simp only [hG, Bool.and_eq_true] at hCx
                        exact hCx.1.2
          have hParse : Parse.parseScript bytes =
              .ok (dispatchOps 0 (pubStack.map (fun x => { x with ops := canonOpsExt (foldPushRollPick x.ops) }))) := by
            rw [hBytesEq]
            exact parseScript_emitFast_dispatch (Pipeline.peepholeProgram (Lower.lower p))
              pubStack hPubStackEq (by simp [pubStack]; exact hBounds.1) (by simp [pubStack]; exact hBounds.2) hEmitAll
          let canonStack := pubStack.map (fun x => { x with ops := canonOpsExt (foldPushRollPick x.ops) })
          let foldedOps := foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops)
          have hSelCanon : sel < canonStack.length := by simp [canonStack, pubStack]; exact hSel
          have hRoute :
              Pipeline.Soundness.runParsedBytes bytes
                { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } =
              runOps (canonOpsExt foldedOps) initialStack := by
            unfold Pipeline.Soundness.runParsedBytes
            rw [hParse]; dsimp only
            change runOps (dispatchOps 0 canonStack)
              { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = _
            have hR := runOps_dispatchOps_valid canonStack 0 sel hSelCanon initialStack.stack initialStack
            simp only [Nat.zero_add] at hR
            rw [hR]
            have hOpsAt : canonStack[sel].ops = canonOpsExt foldedOps := by
              simp [canonStack, pubStack, foldedOps, m]
            rw [hOpsAt]
          have hLen0 : initialStack.stack.length = m.params.length := by rw [hInv.lenEq]; simp [m, pubAnf]
          constructor
          · unfold acceptAgreesClean
            rw [hRoute, scriptAcceptsClean_canonOpsExt_eq foldedOps m.params.length initialStack hClean hLen0 hAlt0, ← hRoute]
            unfold acceptAgrees at hBase; exact hBase
          · intro sFinal hOk
            rw [hRoute] at hOk
            exact runOps_canonOpsExt_cleanStack_shape foldedOps m.params.length initialStack sFinal hClean hLen0 hAlt0 hOk

/-- **Wave 18 Headline Theorem 6b (Multi-Method Dispatch Out-of-Range Selector Clean Rejection):**
Any out-of-range selector (`sel < 0 ∨ sel ≥ pubMethods.length`) rejects under `scriptAcceptsClean`. -/
theorem compileSafe_compSim_dispatch_invalid_selector_cleanRejects
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Int) (hOut : sel < 0 ∨ sel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length)
    (initialStack : StackState)
    (hVer : compSimDispatchVerifiedB p = true)
    (hComp : Pipeline.compileSafe p = .ok bytes) :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint sel :: initialStack.stack }) = false := by
  have hRej := compileSafe_compSim_dispatch_invalid_selector_rejects p bytes sel hOut initialStack hVer hComp
  cases hR : Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint sel :: initialStack.stack } with
  | error e => rfl
  | ok sFinal =>
      simp only [hR, scriptAccepts] at hRej
      simp [scriptAcceptsClean, hRej]

/-- **Wave 18 Headline Theorem 7 (Combined Consensus-Hardened Soundness: `CLEANSTACK` + `MINIMALDATA`):**
A single theorem certifying **simultaneously**:
1. BIP-62 `CLEANSTACK` acceptance equivalence (`acceptAgreesClean`) + exact final stack shape
   (`stack.length = 1 ∧ altstack = []`), AND
2. BIP-62 `MINIMALDATA` compliance (`checkMinimalDataBytes bytes.toList = true`) on the emitted
   locking-script bytes. -/
theorem compileSafe_compSim_cf_consensusHardened
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimCFVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hClean : checkCleanStackOps
      (foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops))
      m.params.length = true)
    (hMin : programMinimalSafe (Pipeline.peepholeProgram (Lower.lower p)) = true)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgreesClean
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
    (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
    checkMinimalDataBytes bytes.toList = true := by
  obtain ⟨hCleanAcc, hShape⟩ :=
    compileSafe_compSim_cf_cleanStack_acceptAgrees p m Γ0 bytes initialAnf initialStack
      hVer hPub hClean hΓ0 hComp hInv hAlt0 hT hProps hParams
  exact ⟨hCleanAcc, hShape, compileSafe_minimalData p bytes hComp hMin⟩

/-- Wave 85: Exact BSV node `SCRIPT_VERIFY_CLEANSTACK` rule (`interpreter.cpp`): after
script execution finishes, the **main** stack must contain exactly one truthy element.
Bitcoin Core / BSV node consensus does NOT check altstack emptiness; `scriptAcceptsClean`
above enforces the strictly stronger `altstack.isEmpty` invariant, so every theorem proved
under `scriptAcceptsClean` unconditionally implies `scriptAcceptsCleanMainStack`. -/
def scriptAcceptsCleanMainStack (r : EvalResult StackState) : Bool :=
  match r with
  | .ok s => s.stack.length == 1 && Stack.Eval.topTruthy s.stack
  | .error _ => false

theorem scriptAcceptsClean_implies_cleanMainStack (r : EvalResult StackState)
    (h : scriptAcceptsClean r = true) :
    scriptAcceptsCleanMainStack r = true := by
  cases r with
  | error _ => simp [scriptAcceptsClean] at h
  | ok s =>
      simp only [scriptAcceptsClean, Bool.and_eq_true] at h
      simp only [scriptAcceptsCleanMainStack, Bool.and_eq_true]
      exact ⟨h.1.1, h.2⟩

theorem scriptAcceptsCleanMainStack_implies_scriptAccepts (r : EvalResult StackState)
    (h : scriptAcceptsCleanMainStack r = true) :
    scriptAccepts r = true := by
  cases r with
  | error _ => simp [scriptAcceptsCleanMainStack] at h
  | ok s =>
      simp only [scriptAcceptsCleanMainStack, Bool.and_eq_true] at h
      simp only [scriptAccepts]
      exact h.2

theorem scriptAcceptsClean_eq_cleanMainStack_of_altEmpty (r : EvalResult StackState)
    (hAlt : ∀ s, r = .ok s → s.altstack = []) :
    scriptAcceptsClean r = scriptAcceptsCleanMainStack r := by
  cases r with
  | error _ => rfl
  | ok s =>
      have hA : s.altstack = [] := hAlt s rfl
      simp [scriptAcceptsClean, scriptAcceptsCleanMainStack, hA]

/-! ## Machine-Checked Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms encodePushBytes_minimalData
#audit_axioms encodePushBigInt_minimalData
#audit_axioms emitOpsFast_minimalData
#audit_axioms emitFast_minimalData
#audit_axioms compileSafe_minimalData
#audit_axioms compileSafe_compSim_cf_cleanStack_acceptAgrees
#audit_axioms compileSafe_compSim_cf_fuel_cleanStack_acceptAgrees
#audit_axioms ast_to_script_cf_cleanStack_acceptAgrees
#audit_axioms ast_to_script_foldOn_cf_cleanStack_acceptAgrees
#audit_axioms compileSafe_compSim_dispatch_cleanStack_acceptAgrees
#audit_axioms compileSafe_compSim_dispatch_invalid_selector_cleanRejects
#audit_axioms compileSafe_compSim_cf_consensusHardened
#audit_axioms scriptAcceptsClean_implies_cleanMainStack
#audit_axioms scriptAcceptsCleanMainStack_implies_scriptAccepts
#audit_axioms scriptAcceptsClean_eq_cleanMainStack_of_altEmpty

/-! ## Concrete Anti-Vacuity Checks (`#guard`, zero `native_decide` in TCB) -/

-- Verify `checkMinimalDataBytes` accepts canonical pushes and REJECTS non-minimal pushes:
#guard checkMinimalDataBytes [0x00] == true                       -- OP_0
#guard checkMinimalDataBytes [0x4f] == true                       -- OP_1NEGATE
#guard checkMinimalDataBytes [0x51] == true                       -- OP_1
#guard checkMinimalDataBytes [0x60] == true                       -- OP_16
#guard checkMinimalDataBytes [0x01, 0x00] == true                 -- minimal push of 0x00 byte
#guard checkMinimalDataBytes [0x01, 0x11] == true                 -- minimal push of 17
#guard checkMinimalDataBytes [0x01, 0x80] == true                 -- minimal push of -0
#guard checkMinimalDataBytes [0x01, 0x82] == true                 -- minimal push of -2
#guard checkMinimalDataBytes [0x01, 0x01] == false                -- non-minimal: should be OP_1
#guard checkMinimalDataBytes [0x01, 0x10] == false                -- non-minimal: should be OP_16
#guard checkMinimalDataBytes [0x01, 0x81] == false                -- non-minimal: should be OP_1NEGATE
#guard checkMinimalDataBytes [0x4c, 0x01, 0x20] == false          -- non-minimal PUSHDATA1 (len 1 <= 75)
#guard checkMinimalDataBytes [0x4c, 0x4b] == false                -- truncated PUSHDATA1
#guard checkMinimalDataBytes [0x4d, 0x4c, 0x00] == false          -- non-minimal PUSHDATA2 (len 76 <= 255)
#guard checkMinimalDataBytes [0x4e, 0x00, 0x01, 0x00, 0x00] == false -- non-minimal PUSHDATA4 (len 256 <= 65535)

-- Verify P2PKH concrete contract passes BOTH `checkCleanStackOps` AND `programMinimalSafe`:
private def sampleP2PKH : ANFProgram :=
  { contractName := "P2PKH_ConsensusHardened"
    properties := [{ name := "pubKeyHash", type := .ripemd160, readonly := true,
                     initialValue := some (.bytes (ByteArray.mk (Array.replicate 20 0x42))) }]
    methods :=
      [{ name := "unlock"
         params := [{ name := "sig", type := .sig }, { name := "pubKey", type := .pubKey }]
         isPublic := true
         body :=
           [ ANFBinding.mk "t0" (.loadParam "pubKey") none
           , ANFBinding.mk "t1" (.call "hash160" ["t0"]) none
           , ANFBinding.mk "t2" (.loadProp "pubKeyHash") none
           , ANFBinding.mk "t3" (.binOp "===" "t1" "t2" (some "bytes")) none
           , ANFBinding.mk "t4" (.assert "t3") none
           , ANFBinding.mk "t5" (.loadParam "sig") none
           , ANFBinding.mk "t6" (.loadParam "pubKey") none
           , ANFBinding.mk "t7" (.call "checkSig" ["t5", "t6"]) none
           , ANFBinding.mk "t8" (.assert "t7") none ] }] }

#guard compSimCFVerifiedB sampleP2PKH == true
#guard programMinimalSafe (Pipeline.peepholeProgram (Lower.lower sampleP2PKH)) == true
#guard checkCleanStackOps
  (foldPushRollPick (Pipeline.peepholeMethodOps
    (Lower.lowerMethod sampleP2PKH.methods sampleP2PKH.properties sampleP2PKH.methods[0]!).ops)) 2 == true

end ConsensusHardening
end CompSim
end RunarVerification.Stack
