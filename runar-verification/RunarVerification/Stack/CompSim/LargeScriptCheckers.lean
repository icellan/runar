/-
  RunarVerification/Stack/CompSim/LargeScriptCheckers.lean

  Wave 102 (Remaining Gap 1): Kernel-Proved O(N)-Time, O(1)-Stack Tail-Recursive
  Checkers for Large Scripts (>50 KB up to 2 MB P-384 / SLH-DSA / Groth16).

  Eliminates ALL unproved `>50 KB` iterative shortcuts and skips in `tests/RunarVerify.lean`:
  1. `checkMinimalDataBytesTR` + kernel-proved `checkMinimalDataBytesTR_eq`
     (replaces unproved `checkMinimalDataBytesFast` in `tests/RunarVerify.lean`).
  2. `codePrefixCleanForOpReturnTR` + kernel-proved `codePrefixCleanForOpReturnTR_eq`
     (O(N)-time, O(1)-stack direct `ByteArray` scan replacing O(N²) `List.length` scan).
  3. `parseScriptTR` + `checkCleanStackBytesTR` + kernel-proved `parseScriptTR_eq`,
     `checkCleanStackBytesTR_eq` (replaces unproved `checkProgramCleanStackIter`).
  4. `parseScriptWithOffsetsTR` + `checkPathStaticSpannedOpsTR` + `checkPathStaticDeployedForIrTR`
     with kernel-proved `parseScriptWithOffsetsTR_eq`, `checkPathStaticSpannedOpsTR_eq`,
     and `checkPathStaticDeployedForIrTR_eq` (eliminates the `codeBs.size > 50000` skip in
     `runarVerify --verify-deployed`!).

  Zero axioms, zero `sorry`, zero `partial def`, zero `native_decide`.
  Every headline equivalence theorem is gated by `#audit_axioms`.
-/

import RunarVerification.Stack.CompSim.ConsensusHardening
import RunarVerification.Stack.CompSim.CleanStackParsed
import RunarVerification.Stack.CompSim.BsvConsensusStatic
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Stack
namespace CompSim
namespace LargeScriptCheckers

open RunarVerification.ANF
open RunarVerification.Stack
open RunarVerification.Script
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.CleanStackParsed
open RunarVerification.Stack.CompSim.BsvConsensusSemantics
open RunarVerification.Stack.CompSim.BsvConsensusLifting
open RunarVerification.Stack.CompSim.BsvConsensusStatic

/-! ## Part 1: Shared `Array UInt8` / `ByteArray` Index & `List.drop` Lemmas -/

private theorem array_toList_drop_nil (d : Array UInt8) (i : Nat) (h : ¬(i < d.size)) :
    d.toList.drop i = [] := by
  rw [List.drop_eq_nil_iff, Array.length_toList]
  omega

private theorem array_toList_drop_cons (d : Array UInt8) (i : Nat) (h : i < d.size) :
    d.toList.drop i = d[i]'h :: d.toList.drop (i + 1) := by
  have hLen : i < d.toList.length := by rw [Array.length_toList]; exact h
  rw [List.drop_eq_getElem_cons hLen]
  exact congrArg (· :: _) (Array.getElem_toList h)

private theorem array_toList_drop_length (d : Array UInt8) (i : Nat) :
    (d.toList.drop i).length = d.size - i := by
  rw [List.length_drop, Array.length_toList]

private theorem array_toList_drop_drop (d : Array UInt8) (i k : Nat) :
    (d.toList.drop i).drop k = d.toList.drop (i + k) := by
  rw [List.drop_drop]

/-! ## Part 2: Kernel-Proved O(N), O(1)-Stack `checkMinimalDataBytesTR` -/

/-- Index-based tail-recursive BIP-62 `MINIMALDATA` verifier directly over `Array UInt8`.
Runs in O(N) time and O(1) stack with zero `List UInt8` allocation. -/
def checkMinimalDataBytesTR_aux (d : Array UInt8) (i : Nat) : Bool :=
  if h : i < d.size then
    let b := d[i]'h
    let n := b.toNat
    if n == 0 || n == 0x4f || n ≥ 0x50 then
      checkMinimalDataBytesTR_aux d (i + 1)
    else if 1 ≤ n && n ≤ 0x4b then
      if d.size - (i + 1) < n then false
      else if n == 1 then
        if h1 : i + 1 < d.size then
          let x := d[i + 1]'h1
          if !(1 ≤ x.toNat && x.toNat ≤ 16) && (x != 0x81) then
            checkMinimalDataBytesTR_aux d (i + 2)
          else false
        else false
      else
        checkMinimalDataBytesTR_aux d (i + 1 + n)
    else if n == 0x4c then
      if h1 : i + 1 < d.size then
        let sz := (d[i + 1]'h1).toNat
        if sz ≤ 75 || d.size - (i + 2) < sz then false
        else checkMinimalDataBytesTR_aux d (i + 2 + sz)
      else false
    else if n == 0x4d then
      if h2 : i + 2 < d.size then
        let lo := (d[i + 1]'(by omega)).toNat
        let hi := (d[i + 2]'h2).toNat
        let sz := lo + 256 * hi
        if sz ≤ 255 || d.size - (i + 3) < sz then false
        else checkMinimalDataBytesTR_aux d (i + 3 + sz)
      else false
    else -- n == 0x4e (OP_PUSHDATA4)
      if h4 : i + 4 < d.size then
        let b0 := (d[i + 1]'(by omega)).toNat
        let b1 := (d[i + 2]'(by omega)).toNat
        let b2 := (d[i + 3]'(by omega)).toNat
        let b3 := (d[i + 4]'h4).toNat
        let sz := b0 + 256 * b1 + 65536 * b2 + 16777216 * b3
        if sz ≤ 65535 || d.size - (i + 5) < sz then false
        else checkMinimalDataBytesTR_aux d (i + 5 + sz)
      else false
  else true
termination_by d.size - i
decreasing_by
  all_goals simp_wf
  all_goals omega

def checkMinimalDataBytesTR (bs : ByteArray) : Bool :=
  checkMinimalDataBytesTR_aux bs.data 0

private theorem checkMinimalDataBytesTR_aux_eq (d : Array UInt8) :
    ∀ (k i : Nat), d.size - i ≤ k →
      checkMinimalDataBytesTR_aux d i = checkMinimalDataBytes (d.toList.drop i) := by
  intro k
  induction k with
  | zero =>
      intro i hLe
      have hNot : ¬(i < d.size) := by omega
      rw [checkMinimalDataBytesTR_aux, dif_neg hNot, array_toList_drop_nil d i hNot]
      simp [checkMinimalDataBytes]
  | succ k ih =>
      intro i hLe
      by_cases h : i < d.size
      · rw [checkMinimalDataBytesTR_aux, dif_pos h, array_toList_drop_cons d i h]
        unfold checkMinimalDataBytes
        dsimp only
        by_cases hSimple : ((d[i]'h).toNat == 0 || (d[i]'h).toNat == 0x4f || decide ((d[i]'h).toNat ≥ 0x50)) = true
        · simp only [hSimple, ↓reduceIte]
          exact ih (i + 1) (by omega)
        · simp only [Bool.eq_false_iff.mpr hSimple, Bool.false_eq_true, ↓reduceIte]
          by_cases hDir : (decide (1 ≤ (d[i]'h).toNat) && decide ((d[i]'h).toNat ≤ 0x4b)) = true
          · simp only [hDir, ↓reduceIte, array_toList_drop_length]
            by_cases hShort : d.size - (i + 1) < (d[i]'h).toNat
            · simp only [hShort, ↓reduceIte]
            · simp only [hShort, ↓reduceIte]
              by_cases hOne : ((d[i]'h).toNat == 1) = true
              · simp only [hOne, ↓reduceIte]
                have hN1 : (d[i]'h).toNat = 1 := beq_iff_eq.mp hOne
                have h1 : i + 1 < d.size := by omega
                rw [dif_pos h1, array_toList_drop_cons d (i + 1) h1]
                dsimp only
                rw [ih (i + 2) (by omega)]
                cases (!(decide (1 ≤ (d[i + 1]'h1).toNat) &&
                    decide ((d[i + 1]'h1).toNat ≤ 16)) &&
                    (d[i + 1]'h1 != 0x81)) <;> simp
              · simp only [Bool.eq_false_iff.mpr hOne, Bool.false_eq_true, ↓reduceIte,
                  array_toList_drop_drop]
                exact ih (i + 1 + (d[i]'h).toNat) (by omega)
          · simp only [Bool.eq_false_iff.mpr hDir, Bool.false_eq_true, ↓reduceIte]
            by_cases h4c : ((d[i]'h).toNat == 0x4c) = true
            · simp only [h4c, ↓reduceIte]
              by_cases h1 : i + 1 < d.size
              · rw [dif_pos h1, array_toList_drop_cons d (i + 1) h1]
                dsimp only
                rw [array_toList_drop_length]
                by_cases hBad : (decide ((d[i + 1]'h1).toNat ≤ 75) ||
                    decide (d.size - (i + 2) < (d[i + 1]'h1).toNat)) = true
                · simp only [hBad, ↓reduceIte]
                · simp only [Bool.eq_false_iff.mpr hBad, Bool.false_eq_true, ↓reduceIte,
                    array_toList_drop_drop]
                  exact ih (i + 2 + (d[i + 1]'h1).toNat) (by omega)
              · rw [dif_neg h1, array_toList_drop_nil d (i + 1) h1]
            · simp only [Bool.eq_false_iff.mpr h4c, Bool.false_eq_true, ↓reduceIte]
              by_cases h4d : ((d[i]'h).toNat == 0x4d) = true
              · simp only [h4d, ↓reduceIte]
                by_cases h2 : i + 2 < d.size
                · have h1 : i + 1 < d.size := by omega
                  rw [dif_pos h2, array_toList_drop_cons d (i + 1) h1,
                    array_toList_drop_cons d (i + 2) h2]
                  dsimp only
                  rw [array_toList_drop_length]
                  by_cases hBad : (decide ((d[i + 1]'h1).toNat + 256 * (d[i + 2]'h2).toNat ≤ 255) ||
                      decide (d.size - (i + 3) < (d[i + 1]'h1).toNat + 256 * (d[i + 2]'h2).toNat)) = true
                  · simp only [hBad, ↓reduceIte]
                  · simp only [Bool.eq_false_iff.mpr hBad, Bool.false_eq_true, ↓reduceIte,
                      array_toList_drop_drop]
                    exact ih (i + 3 + ((d[i + 1]'h1).toNat + 256 * (d[i + 2]'h2).toNat)) (by omega)
                · rw [dif_neg h2]
                  by_cases h1 : i + 1 < d.size
                  · rw [array_toList_drop_cons d (i + 1) h1,
                      array_toList_drop_nil d (i + 2) h2]
                  · rw [array_toList_drop_nil d (i + 1) h1]
              · simp only [Bool.eq_false_iff.mpr h4d, Bool.false_eq_true, ↓reduceIte]
                by_cases h4 : i + 4 < d.size
                · have h1 : i + 1 < d.size := by omega
                  have h2 : i + 2 < d.size := by omega
                  have h3 : i + 3 < d.size := by omega
                  rw [dif_pos h4,
                    array_toList_drop_cons d (i + 1) h1,
                    array_toList_drop_cons d (i + 2) h2,
                    array_toList_drop_cons d (i + 3) h3,
                    array_toList_drop_cons d (i + 4) h4]
                  dsimp only
                  rw [array_toList_drop_length]
                  by_cases hBad : (decide ((d[i + 1]'h1).toNat + 256 * (d[i + 2]'h2).toNat +
                      65536 * (d[i + 3]'h3).toNat + 16777216 * (d[i + 4]'h4).toNat ≤ 65535) ||
                      decide (d.size - (i + 5) < (d[i + 1]'h1).toNat + 256 * (d[i + 2]'h2).toNat +
                      65536 * (d[i + 3]'h3).toNat + 16777216 * (d[i + 4]'h4).toNat)) = true
                  · simp only [hBad, ↓reduceIte]
                  · simp only [Bool.eq_false_iff.mpr hBad, Bool.false_eq_true, ↓reduceIte,
                      array_toList_drop_drop]
                    exact ih (i + 5 + ((d[i + 1]'h1).toNat + 256 * (d[i + 2]'h2).toNat +
                      65536 * (d[i + 3]'h3).toNat + 16777216 * (d[i + 4]'h4).toNat)) (by omega)
                · rw [dif_neg h4]
                  by_cases h1 : i + 1 < d.size
                  · rw [array_toList_drop_cons d (i + 1) h1]
                    by_cases h2 : i + 2 < d.size
                    · rw [array_toList_drop_cons d (i + 2) h2]
                      by_cases h3 : i + 3 < d.size
                      · rw [array_toList_drop_cons d (i + 3) h3,
                          array_toList_drop_nil d (i + 4) h4]
                      · rw [array_toList_drop_nil d (i + 3) h3]
                    · rw [array_toList_drop_nil d (i + 2) h2]
                  · rw [array_toList_drop_nil d (i + 1) h1]
      · rw [checkMinimalDataBytesTR_aux, dif_neg h, array_toList_drop_nil d i h]
        simp [checkMinimalDataBytes]

private theorem byteArray_toList_loop_eq (bs : ByteArray) :
    ∀ (k i : Nat) (acc : List UInt8), bs.data.size - i ≤ k →
      ByteArray.toList.loop bs i acc = acc.reverse ++ bs.data.toList.drop i := by
  intro k
  induction k with
  | zero =>
      intro i acc hLe
      have hNot : ¬(i < bs.size) := by change ¬(i < bs.data.size); omega
      unfold ByteArray.toList.loop
      rw [if_neg hNot, array_toList_drop_nil bs.data i (by omega), List.append_nil]
  | succ k ih =>
      intro i acc hLe
      unfold ByteArray.toList.loop
      by_cases h : i < bs.size
      · have h' : i < bs.data.size := h
        have hGet : bs.get! i = bs.data[i]'h' := by
          unfold ByteArray.get!
          exact getElem!_pos bs.data i h'
        rw [if_pos h, hGet, ih (i + 1) (bs.data[i]'h' :: acc) (by omega),
          array_toList_drop_cons bs.data i h']
        simp [List.reverse_cons, List.append_assoc]
      · have h' : ¬(i < bs.data.size) := h
        rw [if_neg h, array_toList_drop_nil bs.data i h', List.append_nil]

private theorem byteArray_toList_eq_data_toList (bs : ByteArray) :
    bs.toList = bs.data.toList := by
  unfold ByteArray.toList
  have h := byteArray_toList_loop_eq bs bs.data.size 0 [] (by omega)
  simpa using h

/-- **Kernel-Proved Equivalence (`checkMinimalDataBytesTR_eq`):**
The O(N)-time, O(1)-stack `ByteArray` checker `checkMinimalDataBytesTR` agrees identically
with the formal specification `ConsensusHardening.checkMinimalDataBytes bs.toList`. -/
theorem checkMinimalDataBytesTR_eq (bs : ByteArray) :
    checkMinimalDataBytesTR bs = checkMinimalDataBytes bs.toList := by
  rw [byteArray_toList_eq_data_toList]
  have h := checkMinimalDataBytesTR_aux_eq bs.data bs.data.size 0 (by omega)
  simpa [checkMinimalDataBytesTR] using h

/-! ## Part 3: Kernel-Proved O(N), O(1)-Stack `codePrefixCleanForOpReturnTR` -/

/-- Index-based tail-recursive `codePrefixCleanForOpReturn` directly over `Array UInt8`.
Runs in O(N) time and O(1) stack with zero `List UInt8` allocation. -/
def codePrefixCleanForOpReturnTR_aux (d : Array UInt8) (i depth : Nat) : Bool :=
  if h : i < d.size then
    let b := d[i]'h
    let n := b.toNat
    if 1 ≤ n && n ≤ 0x4b then
      if d.size - (i + 1) ≥ n then
        codePrefixCleanForOpReturnTR_aux d (i + 1 + n) depth
      else false
    else if n == 0x4c then
      if h1 : i + 1 < d.size then
        let sz := (d[i + 1]'h1).toNat
        if d.size - (i + 2) ≥ sz then
          codePrefixCleanForOpReturnTR_aux d (i + 2 + sz) depth
        else false
      else false
    else if n == 0x4d then
      if h2 : i + 2 < d.size then
        let sz := (d[i + 1]'(by omega)).toNat + 256 * (d[i + 2]'h2).toNat
        if d.size - (i + 3) ≥ sz then
          codePrefixCleanForOpReturnTR_aux d (i + 3 + sz) depth
        else false
      else false
    else if n == 0x4e then
      if h4 : i + 4 < d.size then
        let sz := (d[i + 1]'(by omega)).toNat + 256 * (d[i + 2]'(by omega)).toNat +
          65536 * (d[i + 3]'(by omega)).toNat + 16777216 * (d[i + 4]'h4).toNat
        if d.size - (i + 5) ≥ sz then
          codePrefixCleanForOpReturnTR_aux d (i + 5 + sz) depth
        else false
      else false
    else if b == 0x6a && depth == 0 then
      false
    else if b == 0x63 || b == 0x64 then
      codePrefixCleanForOpReturnTR_aux d (i + 1) (depth + 1)
    else if b == 0x68 then
      codePrefixCleanForOpReturnTR_aux d (i + 1) (depth - 1)
    else
      codePrefixCleanForOpReturnTR_aux d (i + 1) depth
  else depth == 0
termination_by d.size - i
decreasing_by
  all_goals simp_wf
  all_goals omega

def codePrefixCleanForOpReturnTR (bs : ByteArray) : Bool :=
  codePrefixCleanForOpReturnTR_aux bs.data 0 0

private theorem codePrefixCleanForOpReturnTR_aux_eq (d : Array UInt8) :
    ∀ (k i depth : Nat), d.size - i ≤ k →
      codePrefixCleanForOpReturnTR_aux d i depth =
        codePrefixCleanForOpReturn (d.toList.drop i) depth := by
  intro k
  induction k with
  | zero =>
      intro i depth hLe
      have hNot : ¬(i < d.size) := by omega
      rw [codePrefixCleanForOpReturnTR_aux, dif_neg hNot, array_toList_drop_nil d i hNot]
      simp [codePrefixCleanForOpReturn]
  | succ k ih =>
      intro i depth hLe
      by_cases h : i < d.size
      · rw [codePrefixCleanForOpReturnTR_aux, dif_pos h, array_toList_drop_cons d i h]
        unfold codePrefixCleanForOpReturn
        dsimp only
        by_cases hDir : (decide (1 ≤ (d[i]'h).toNat) && decide ((d[i]'h).toNat ≤ 0x4b)) = true
        · simp only [hDir, ↓reduceIte, array_toList_drop_length]
          by_cases hGe : d.size - (i + 1) ≥ (d[i]'h).toNat
          · simp only [hGe, ↓reduceIte, array_toList_drop_drop]
            exact ih (i + 1 + (d[i]'h).toNat) depth (by omega)
          · simp only [hGe, ↓reduceIte]
        · simp only [Bool.eq_false_iff.mpr hDir, Bool.false_eq_true, ↓reduceIte]
          by_cases h4c : ((d[i]'h).toNat == 0x4c) = true
          · simp only [h4c, ↓reduceIte]
            by_cases h1 : i + 1 < d.size
            · rw [dif_pos h1, array_toList_drop_cons d (i + 1) h1]
              dsimp only
              rw [array_toList_drop_length]
              by_cases hGe : d.size - (i + 2) ≥ (d[i + 1]'h1).toNat
              · simp only [hGe, ↓reduceIte, array_toList_drop_drop]
                exact ih (i + 2 + (d[i + 1]'h1).toNat) depth (by omega)
              · simp only [hGe, ↓reduceIte]
            · rw [dif_neg h1, array_toList_drop_nil d (i + 1) h1]
          · simp only [Bool.eq_false_iff.mpr h4c, Bool.false_eq_true, ↓reduceIte]
            by_cases h4d : ((d[i]'h).toNat == 0x4d) = true
            · simp only [h4d, ↓reduceIte]
              by_cases h2 : i + 2 < d.size
              · have h1 : i + 1 < d.size := by omega
                rw [dif_pos h2, array_toList_drop_cons d (i + 1) h1,
                  array_toList_drop_cons d (i + 2) h2]
                dsimp only
                rw [array_toList_drop_length]
                by_cases hGe : d.size - (i + 3) ≥ (d[i + 1]'h1).toNat + 256 * (d[i + 2]'h2).toNat
                · simp only [hGe, ↓reduceIte, array_toList_drop_drop]
                  exact ih (i + 3 + ((d[i + 1]'h1).toNat + 256 * (d[i + 2]'h2).toNat)) depth (by omega)
                · simp only [hGe, ↓reduceIte]
              · rw [dif_neg h2]
                by_cases h1 : i + 1 < d.size
                · rw [array_toList_drop_cons d (i + 1) h1,
                    array_toList_drop_nil d (i + 2) h2]
                · rw [array_toList_drop_nil d (i + 1) h1]
            · simp only [Bool.eq_false_iff.mpr h4d, Bool.false_eq_true, ↓reduceIte]
              by_cases h4e : ((d[i]'h).toNat == 0x4e) = true
              · simp only [h4e, ↓reduceIte]
                by_cases h4 : i + 4 < d.size
                · have h1 : i + 1 < d.size := by omega
                  have h2 : i + 2 < d.size := by omega
                  have h3 : i + 3 < d.size := by omega
                  rw [dif_pos h4,
                    array_toList_drop_cons d (i + 1) h1,
                    array_toList_drop_cons d (i + 2) h2,
                    array_toList_drop_cons d (i + 3) h3,
                    array_toList_drop_cons d (i + 4) h4]
                  dsimp only
                  rw [array_toList_drop_length]
                  by_cases hGe : d.size - (i + 5) ≥ (d[i + 1]'h1).toNat + 256 * (d[i + 2]'h2).toNat +
                      65536 * (d[i + 3]'h3).toNat + 16777216 * (d[i + 4]'h4).toNat
                  · simp only [hGe, ↓reduceIte, array_toList_drop_drop]
                    exact ih (i + 5 + ((d[i + 1]'h1).toNat + 256 * (d[i + 2]'h2).toNat +
                      65536 * (d[i + 3]'h3).toNat + 16777216 * (d[i + 4]'h4).toNat)) depth (by omega)
                  · simp only [hGe, ↓reduceIte]
                · rw [dif_neg h4]
                  by_cases h1 : i + 1 < d.size
                  · rw [array_toList_drop_cons d (i + 1) h1]
                    by_cases h2 : i + 2 < d.size
                    · rw [array_toList_drop_cons d (i + 2) h2]
                      by_cases h3 : i + 3 < d.size
                      · rw [array_toList_drop_cons d (i + 3) h3,
                          array_toList_drop_nil d (i + 4) h4]
                      · rw [array_toList_drop_nil d (i + 3) h3]
                    · rw [array_toList_drop_nil d (i + 2) h2]
                  · rw [array_toList_drop_nil d (i + 1) h1]
              · simp only [Bool.eq_false_iff.mpr h4e, Bool.false_eq_true, ↓reduceIte]
                by_cases hRet : (d[i]'h == 0x6a && depth == 0) = true
                · simp only [hRet, ↓reduceIte]
                · simp only [Bool.eq_false_iff.mpr hRet, Bool.false_eq_true, ↓reduceIte]
                  by_cases hIf : (d[i]'h == 0x63 || d[i]'h == 0x64) = true
                  · simp only [hIf, ↓reduceIte]
                    exact ih (i + 1) (depth + 1) (by omega)
                  · simp only [Bool.eq_false_iff.mpr hIf, Bool.false_eq_true, ↓reduceIte]
                    by_cases hEnd : (d[i]'h == 0x68) = true
                    · simp only [hEnd, ↓reduceIte]
                      exact ih (i + 1) (depth - 1) (by omega)
                    · simp only [Bool.eq_false_iff.mpr hEnd, Bool.false_eq_true, ↓reduceIte]
                      exact ih (i + 1) depth (by omega)
      · rw [codePrefixCleanForOpReturnTR_aux, dif_neg h, array_toList_drop_nil d i h]
        simp [codePrefixCleanForOpReturn]

theorem codePrefixCleanForOpReturnTR_eq (bs : ByteArray) :
    codePrefixCleanForOpReturnTR bs = codePrefixCleanForOpReturn bs.toList 0 := by
  rw [byteArray_toList_eq_data_toList]
  have h := codePrefixCleanForOpReturnTR_aux_eq bs.data bs.data.size 0 0 (by omega)
  simpa [codePrefixCleanForOpReturnTR] using h

/-! ## Part 4: Kernel-Proved O(N), O(1)-Stack `parseScriptTR` & `checkCleanStackBytesTR` -/

mutual
/-- Tail-recursive-sequence mirror of `Parse.parseStackOpFuel`. -/
def parseStackOpFuelTR : Nat → List UInt8 → Except Parse.ParseError (StackOp × List UInt8)
  | 0, _ => .error .outOfFuel
  | _ + 1, [] => .error .unexpectedEnd
  | fuel + 1, bytes@(b :: rest) =>
      match Parse.parsePushVal? bytes with
      | some result =>
          match result with
          | .error e => .error e
          | .ok (pv, tail) =>
              match pv, tail with
              | .bigint i, 0x7a :: tail' =>
                  if 0 ≤ i then .ok (.roll i.toNat, tail')
                  else .ok (.push (.bigint i), 0x7a :: tail')
              | .bigint i, 0x79 :: tail' =>
                  if 0 ≤ i then .ok (.pick i.toNat, tail')
                  else .ok (.push (.bigint i), 0x79 :: tail')
              | .bytes payload, 0x7a :: tail' =>
                  let depth := Parse.decodeScriptNumberL payload.toList
                  if 0 ≤ depth then .ok (.roll depth.toNat, tail')
                  else .ok (.push (.bytes payload), 0x7a :: tail')
              | .bytes payload, 0x79 :: tail' =>
                  let depth := Parse.decodeScriptNumberL payload.toList
                  if 0 ≤ depth then .ok (.pick depth.toNat, tail')
                  else .ok (.push (.bytes payload), 0x79 :: tail')
              | _, _ => .ok (.push pv, tail)
      | none =>
          if b = 0x63 then
            match parseOpsFuelTR fuel rest true [] with
            | .error e => .error e
            | .ok (thn, afterThn) =>
                match afterThn with
                | 0x67 :: rest' =>
                    match parseOpsFuelTR fuel rest' true [] with
                    | .error e => .error e
                    | .ok (els, afterEls) =>
                        match afterEls with
                        | 0x68 :: rest'' => .ok (.ifOp thn (some els), rest'')
                        | _ => .error .unmatchedIf
                | 0x68 :: rest' => .ok (.ifOp thn none, rest')
                | _ => .error .unmatchedIf
          else if b = 0x64 then
            match parseOpsFuelTR fuel rest true [] with
            | .error e => .error e
            | .ok (thn, afterThn) =>
                match afterThn with
                | 0x67 :: rest' =>
                    match parseOpsFuelTR fuel rest' true [] with
                    | .error e => .error e
                    | .ok (els, afterEls) =>
                        match afterEls with
                        | 0x68 :: rest'' => .ok (.ifOp els (some thn), rest'')
                        | _ => .error .unmatchedIf
                | 0x68 :: rest' => .ok (.ifOp [] (some thn), rest')
                | _ => .error .unmatchedIf
          else
            match Parse.parseStackOp1? b with
            | some op => .ok (op, rest)
            | none => .error (.unknownOpcode b)

/-- Accumulator-passing tail-recursive mirror of `Parse.parseOpsFuel`.
Processes arbitrarily long opcode sequences in O(1) stack. -/
def parseOpsFuelTR : Nat → List UInt8 → Bool → List StackOp →
    Except Parse.ParseError (List StackOp × List UInt8)
  | 0, _, _, _ => .error .outOfFuel
  | _ + 1, [], _, acc => .ok (acc.reverse, [])
  | fuel + 1, bytes@(b :: _), stopAtElse, acc =>
      if stopAtElse ∧ (b = 0x67 ∨ b = 0x68) then
        .ok (acc.reverse, bytes)
      else
        match parseStackOpFuelTR fuel bytes with
        | .error e => .error e
        | .ok (op, rest) => parseOpsFuelTR fuel rest stopAtElse (op :: acc)
end

private theorem parseFuelTR_eq :
    ∀ (fuel : Nat),
      (∀ bytes, parseStackOpFuelTR fuel bytes = Parse.parseStackOpFuel fuel bytes) ∧
      (∀ bytes stop acc,
        parseOpsFuelTR fuel bytes stop acc =
          match Parse.parseOpsFuel fuel bytes stop with
          | .error e => .error e
          | .ok (ops, tail) => .ok (acc.reverse ++ ops, tail)) := by
  intro fuel
  induction fuel with
  | zero =>
      constructor
      · intro bytes; rfl
      · intro bytes stop acc; rfl
  | succ fuel ih =>
      obtain ⟨ihOp, ihOps⟩ := ih
      constructor
      · intro bytes
        cases bytes with
        | nil => rfl
        | cons b rest =>
            simp only [parseStackOpFuelTR, Parse.parseStackOpFuel]
            cases Parse.parsePushVal? (b :: rest) with
            | some res => rfl
            | none =>
                dsimp only
                split
                · rw [ihOps rest true []]
                  cases Parse.parseOpsFuel fuel rest true with
                  | error _ => rfl
                  | ok p =>
                      rcases p with ⟨thn, afterThn⟩
                      simp only [List.reverse_nil, List.nil_append]
                      cases afterThn with
                      | nil => rfl
                      | cons a ar =>
                          by_cases h67 : a = 0x67
                          · subst h67
                            simp only [ihOps ar true []]
                            cases Parse.parseOpsFuel fuel ar true with
                            | error _ => rfl
                            | ok q =>
                                rcases q with ⟨els, afterEls⟩
                                simp only [List.reverse_nil, List.nil_append]; rfl
                          · by_cases h68 : a = 0x68
                            · subst h68; rfl
                            · simp [h67, h68]
                · split
                  · rw [ihOps rest true []]
                    cases Parse.parseOpsFuel fuel rest true with
                    | error _ => rfl
                    | ok p =>
                        rcases p with ⟨thn, afterThn⟩
                        simp only [List.reverse_nil, List.nil_append]
                        cases afterThn with
                        | nil => rfl
                        | cons a ar =>
                            by_cases h67 : a = 0x67
                            · subst h67
                              simp only [ihOps ar true []]
                              cases Parse.parseOpsFuel fuel ar true with
                              | error _ => rfl
                              | ok q =>
                                  rcases q with ⟨els, afterEls⟩
                                  simp only [List.reverse_nil, List.nil_append]; rfl
                            · by_cases h68 : a = 0x68
                              · subst h68; rfl
                              · simp [h67, h68]
                  · rfl
      · intro bytes stop acc
        cases bytes with
        | nil => simp [parseOpsFuelTR, Parse.parseOpsFuel]
        | cons b rest =>
            simp only [parseOpsFuelTR, Parse.parseOpsFuel]
            split
            · simp
            · rw [ihOp (b :: rest)]
              cases Parse.parseStackOpFuel fuel (b :: rest) with
              | error _ => rfl
              | ok p =>
                  rcases p with ⟨op, rest'⟩
                  dsimp only
                  rw [ihOps rest' stop (op :: acc)]
                  cases Parse.parseOpsFuel fuel rest' stop with
                  | error _ => rfl
                  | ok q =>
                      rcases q with ⟨ops, tail⟩
                      simp [List.reverse_cons, List.append_assoc]

def parseScriptTR (bs : ByteArray) : Except Parse.ParseError (List StackOp) :=
  let list := bs.toList
  match parseOpsFuelTR (list.length + 1) list false [] with
  | .error e => .error e
  | .ok (ops, tail) =>
      match tail with
      | [] => .ok ops
      | b :: _ => .error (.unknownOpcode b)

theorem parseScriptTR_eq (bs : ByteArray) :
    parseScriptTR bs = Parse.parseScript bs := by
  unfold parseScriptTR Parse.parseScript Parse.parseOps
  dsimp only
  rw [(parseFuelTR_eq (bs.toList.length + 1)).2 bs.toList false []]
  cases Parse.parseOpsFuel (bs.toList.length + 1) bs.toList false with
  | error _ => rfl
  | ok p =>
      rcases p with ⟨ops, tail⟩
      simp only [List.reverse_nil, List.nil_append]; rfl

/-- O(1)-stack `CLEANSTACK` checker directly on compiled Bitcoin Script bytes
(handles arbitrary scripts up to 2 MB, raw scripts, `OP_PUSH_TX`, and `OP_CHECKMULTISIG*`). -/
def checkCleanStackBytesTR (bs : ByteArray) (nParams : Nat) : Bool :=
  match parseScriptTR bs with
  | .ok ops => CleanStackParsed.checkCleanStackParsed ops nParams
  | .error _ => false

theorem checkCleanStackBytesTR_eq (bs : ByteArray) (nParams : Nat) :
    checkCleanStackBytesTR bs nParams = CleanStackParsed.checkCleanStackBytes bs nParams := by
  unfold checkCleanStackBytesTR CleanStackParsed.checkCleanStackBytes
  rw [parseScriptTR_eq]
  rfl

/-! ## Part 5: Kernel-Proved O(N), O(1)-Stack `parseScriptWithOffsetsTR` -/

/-- O(1) push-instruction byte length directly from the header bytes (avoids O(N) `List.length`
on the remaining suffix inside `parseStackOpSpannedFuel`). -/
private def pushHeadByteLen : List UInt8 → Nat
  | [] => 0
  | b :: rest =>
      let n := b.toNat
      if n == 0 || n == 0x4f || (0x51 ≤ n && n ≤ 0x60) then 1
      else if 1 ≤ n && n ≤ 0x4b then 1 + n
      else if n == 0x4c then
        match rest with
        | lenB :: _ => 2 + lenB.toNat
        | [] => 0
      else if n == 0x4d then
        match rest with
        | b0 :: b1 :: _ => 3 + (b0.toNat ||| (b1.toNat <<< 8))
        | _ => 0
      else if n == 0x4e then
        match rest with
        | b0 :: b1 :: b2 :: b3 :: _ =>
            5 + (b0.toNat ||| (b1.toNat <<< 8) ||| (b2.toNat <<< 16) ||| (b3.toNat <<< 24))
        | _ => 0
      else 0

private theorem takeBytes_len_eq :
    ∀ (n : Nat) (bs data tail : List UInt8),
      Parse.takeBytes n bs = .ok (data, tail) →
      bs.length = n + tail.length := by
  intro n
  induction n with
  | zero =>
      intro bs data tail h
      simp [Parse.takeBytes] at h
      obtain ⟨_, rfl⟩ := h
      omega
  | succ n ih =>
      intro bs data tail h
      cases bs with
      | nil => simp [Parse.takeBytes] at h
      | cons b rest =>
          simp only [Parse.takeBytes, Bind.bind, Except.bind] at h
          cases hRec : Parse.takeBytes n rest with
          | error _ => rw [hRec] at h; cases h
          | ok p =>
              rcases p with ⟨d', t'⟩
              rw [hRec] at h
              injection h with hP; injection hP with _ hT; subst hT
              have := ih rest d' t' hRec
              simp only [List.length_cons]; omega

private theorem parsePushVal_len_spec (bytes : List UInt8) (pv : PushVal) (tail : List UInt8)
    (h : Parse.parsePushVal? bytes = some (.ok (pv, tail))) :
    bytes.length = pushHeadByteLen bytes + tail.length := by
  cases bytes with
  | nil => simp [Parse.parsePushVal?] at h
  | cons b rest =>
      unfold Parse.parsePushVal? at h
      unfold pushHeadByteLen
      dsimp only at h ⊢
      by_cases h0 : b.toNat = 0
      · simp [h0] at h ⊢; obtain ⟨_, rfl⟩ := h; omega
      · by_cases h4f : b.toNat = 0x4f
        · simp [h4f] at h ⊢; obtain ⟨_, rfl⟩ := h; omega
        · by_cases hSmall : 0x51 ≤ b.toNat ∧ b.toNat ≤ 0x60
          · simp [h0, h4f, hSmall.1, hSmall.2] at h ⊢
            obtain ⟨_, rfl⟩ := h; omega
          · have hSmallB : (decide (0x51 ≤ b.toNat) && decide (b.toNat ≤ 0x60)) = false := by
              rw [Bool.and_eq_false_iff, decide_eq_false_iff_not, decide_eq_false_iff_not]; omega
            have h0B : (b.toNat == 0) = false := beq_false_of_ne h0
            have h4fB : (b.toNat == 0x4f) = false := beq_false_of_ne h4f
            simp only [h0, h4f, hSmall, h0B, h4fB, hSmallB, Bool.false_or, ↓reduceIte,
              Bool.false_eq_true] at h ⊢
            by_cases hDir : 1 ≤ b.toNat ∧ b.toNat ≤ 0x4b
            · simp only [hDir, decide_true, Bool.and_self, ↓reduceIte, Bind.bind, Except.bind] at h ⊢
              cases hT : Parse.takeBytes b.toNat rest with
              | error _ => rw [hT] at h; cases h
              | ok p =>
                  rcases p with ⟨data, t'⟩
                  rw [hT] at h
                  injection h with hOk; injection hOk with hP; injection hP with _ hTail; subst hTail
                  have hLen := takeBytes_len_eq b.toNat rest data t' hT
                  simp only [List.length_cons]; omega
            · have hDirB : (decide (1 ≤ b.toNat) && decide (b.toNat ≤ 0x4b)) = false := by
                rw [Bool.and_eq_false_iff, decide_eq_false_iff_not, decide_eq_false_iff_not]; omega
              simp only [hDir, hDirB, ↓reduceIte, Bool.false_eq_true] at h ⊢
              by_cases h4c : b.toNat = 0x4c
              · simp only [h4c, beq_self_eq_true, ↓reduceIte, Parse.parsePushdata1] at h ⊢
                cases rest with
                | nil => cases h
                | cons lenB r1 =>
                    simp only [Bind.bind, Except.bind] at h
                    cases hT : Parse.takeBytes lenB.toNat r1 with
                    | error _ => rw [hT] at h; cases h
                    | ok p =>
                        rcases p with ⟨data, t'⟩
                        rw [hT] at h
                        injection h with hOk; injection hOk with hP; injection hP with _ hTail; subst hTail
                        have hLen := takeBytes_len_eq lenB.toNat r1 data t' hT
                        simp only [List.length_cons]; omega
              · have h4cB : (b.toNat == 0x4c) = false := beq_false_of_ne h4c
                simp only [h4c, h4cB, ↓reduceIte, Bool.false_eq_true] at h ⊢
                by_cases h4d : b.toNat = 0x4d
                · simp only [h4d, beq_self_eq_true, ↓reduceIte, Parse.parsePushdata2] at h ⊢
                  cases rest with
                  | nil => cases h
                  | cons b0 r1 =>
                      cases r1 with
                      | nil => cases h
                      | cons b1 r2 =>
                          simp only [Bind.bind, Except.bind] at h
                          cases hT : Parse.takeBytes (b0.toNat ||| (b1.toNat <<< 8)) r2 with
                          | error _ => rw [hT] at h; cases h
                          | ok p =>
                              rcases p with ⟨data, t'⟩
                              rw [hT] at h
                              injection h with hOk; injection hOk with hP; injection hP with _ hTail; subst hTail
                              have hLen := takeBytes_len_eq _ r2 data t' hT
                              simp only [List.length_cons]; omega
                · have h4dB : (b.toNat == 0x4d) = false := beq_false_of_ne h4d
                  simp only [h4d, h4dB, ↓reduceIte, Bool.false_eq_true] at h ⊢
                  by_cases h4e : b.toNat = 0x4e
                  · simp only [h4e, beq_self_eq_true, ↓reduceIte, Parse.parsePushdata4] at h ⊢
                    cases rest with
                    | nil => cases h
                    | cons b0 r1 =>
                        cases r1 with
                        | nil => cases h
                        | cons b1 r2 =>
                            cases r2 with
                            | nil => cases h
                            | cons b2 r3 =>
                                cases r3 with
                                | nil => cases h
                                | cons b3 r4 =>
                                    simp only [Bind.bind, Except.bind] at h
                                    cases hT : Parse.takeBytes
                                      (b0.toNat ||| (b1.toNat <<< 8) ||| (b2.toNat <<< 16) ||| (b3.toNat <<< 24)) r4 with
                                    | error _ => rw [hT] at h; cases h
                                    | ok p =>
                                        rcases p with ⟨data, t'⟩
                                        rw [hT] at h
                                        injection h with hOk; injection hOk with hP; injection hP with _ hTail; subst hTail
                                        have hLen := takeBytes_len_eq _ r4 data t' hT
                                        simp only [List.length_cons]; omega
                  · simp [h4e] at h

mutual
/-- O(1)-per-op spanned instruction parser (uses `pushHeadByteLen` instead of O(N) `List.length`). -/
def parseStackOpSpannedFuelTR : Nat → Nat → List UInt8 →
    Except Parse.ParseError (SpannedOp × Nat × List UInt8)
  | 0, _, _ => .error .outOfFuel
  | _ + 1, _, [] => .error .unexpectedEnd
  | fuel + 1, pos, bytes@(b :: rest) =>
      match Parse.parsePushVal? bytes with
      | some result =>
          let nmPush := isNonMinimalPushHead bytes
          let plen := pushHeadByteLen bytes
          match result with
          | .error e => .error e
          | .ok (pv, tail) =>
              match pv, tail with
              | .bigint i, 0x7a :: tail' =>
                  if 0 ≤ i then
                    let endOff := pos + plen + 1
                    .ok (.leaf (.roll i.toNat) pos endOff false nmPush, endOff, tail')
                  else
                    let endOff := pos + plen
                    .ok (.leaf (.push (.bigint i)) pos endOff false nmPush, endOff, 0x7a :: tail')
              | .bigint i, 0x79 :: tail' =>
                  if 0 ≤ i then
                    let endOff := pos + plen + 1
                    .ok (.leaf (.pick i.toNat) pos endOff false nmPush, endOff, tail')
                  else
                    let endOff := pos + plen
                    .ok (.leaf (.push (.bigint i)) pos endOff false nmPush, endOff, 0x79 :: tail')
              | .bytes payload, 0x7a :: tail' =>
                  let depth := Parse.decodeScriptNumberL payload.toList
                  if 0 ≤ depth then
                    let endOff := pos + plen + 1
                    .ok (.leaf (.roll depth.toNat) pos endOff (!isMinimalScriptNum payload) nmPush, endOff, tail')
                  else
                    let endOff := pos + plen
                    .ok (.leaf (.push (.bytes payload)) pos endOff false nmPush, endOff, 0x7a :: tail')
              | .bytes payload, 0x79 :: tail' =>
                  let depth := Parse.decodeScriptNumberL payload.toList
                  if 0 ≤ depth then
                    let endOff := pos + plen + 1
                    .ok (.leaf (.pick depth.toNat) pos endOff (!isMinimalScriptNum payload) nmPush, endOff, tail')
                  else
                    let endOff := pos + plen
                    .ok (.leaf (.push (.bytes payload)) pos endOff false nmPush, endOff, 0x79 :: tail')
              | _, _ =>
                  let endOff := pos + plen
                  .ok (.leaf (.push pv) pos endOff false nmPush, endOff, tail)
      | none =>
          if b = 0x63 then
            match parseOpsSpannedFuelTR fuel (pos + 1) rest true [] with
            | .error e => .error e
            | .ok (thn, posThn, afterThn) =>
                match afterThn with
                | 0x67 :: rest' =>
                    match parseOpsSpannedFuelTR fuel (posThn + 1) rest' true [] with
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
            match parseOpsSpannedFuelTR fuel (pos + 1) rest true [] with
            | .error e => .error e
            | .ok (thn, posThn, afterThn) =>
                match afterThn with
                | 0x67 :: rest' =>
                    match parseOpsSpannedFuelTR fuel (posThn + 1) rest' true [] with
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

/-- O(N)-time, O(1)-stack tail-recursive accumulator mirror of `parseOpsSpannedFuel`. -/
def parseOpsSpannedFuelTR : Nat → Nat → List UInt8 → Bool → List SpannedOp →
    Except Parse.ParseError (List SpannedOp × Nat × List UInt8)
  | 0, _, _, _, _ => .error .outOfFuel
  | _ + 1, pos, [], _, acc => .ok (acc.reverse, pos, [])
  | fuel + 1, pos, bytes@(b :: _), stopAtElse, acc =>
      if stopAtElse ∧ (b = 0x67 ∨ b = 0x68) then
        .ok (acc.reverse, pos, bytes)
      else
        match parseStackOpSpannedFuelTR fuel pos bytes with
        | .error e => .error e
        | .ok (sop, pos', rest) => parseOpsSpannedFuelTR fuel pos' rest stopAtElse (sop :: acc)
end

private theorem parseSpannedFuelTR_eq :
    ∀ (fuel : Nat),
      (∀ pos bytes, parseStackOpSpannedFuelTR fuel pos bytes = parseStackOpSpannedFuel fuel pos bytes) ∧
      (∀ pos bytes stop acc,
        parseOpsSpannedFuelTR fuel pos bytes stop acc =
          match parseOpsSpannedFuel fuel pos bytes stop with
          | .error e => .error e
          | .ok (sops, p, t) => .ok (acc.reverse ++ sops, p, t)) := by
  intro fuel
  induction fuel with
  | zero =>
      constructor
      · intro pos bytes; rfl
      · intro pos bytes stop acc; rfl
  | succ fuel ih =>
      obtain ⟨ihOp, ihOps⟩ := ih
      constructor
      · intro pos bytes
        cases bytes with
        | nil => rfl
        | cons b rest =>
            simp only [parseStackOpSpannedFuelTR, parseStackOpSpannedFuel]
            cases hPV : Parse.parsePushVal? (b :: rest) with
            | some res =>
                cases res with
                | error _ => rfl
                | ok p =>
                    rcases p with ⟨pv, tail⟩
                    dsimp only
                    have hSpec := parsePushVal_len_spec (b :: rest) pv tail hPV
                    have hSame : pos + pushHeadByteLen (b :: rest) = pos + ((b :: rest).length - tail.length) := by omega
                    have hStep : ∀ (x : UInt8) (t' : List UInt8), tail = x :: t' →
                        pos + pushHeadByteLen (b :: rest) + 1 = pos + ((b :: rest).length - t'.length) := by
                      intro x t' hT
                      subst hT
                      simp only [List.length_cons] at hSpec ⊢
                      omega
                    cases pv with
                    | bigint i =>
                        cases tail with
                        | nil => simp only [hSame]
                        | cons x t' =>
                            by_cases hx7a : x = 0x7a
                            · subst hx7a
                              have hS := hStep 0x7a t' rfl
                              by_cases hi : 0 ≤ i
                              · simp only [hi, ↓reduceIte, hS]
                              · simp only [hi, ↓reduceIte, hSame]
                            · by_cases hx79 : x = 0x79
                              · subst hx79
                                have hS := hStep 0x79 t' rfl
                                by_cases hi : 0 ≤ i
                                · simp only [hi, ↓reduceIte, hS]
                                · simp only [hi, ↓reduceIte, hSame]
                              · rw [hSame]; simp [hx7a, hx79]
                    | bytes payload =>
                        cases tail with
                        | nil => simp only [hSame]
                        | cons x t' =>
                            by_cases hx7a : x = 0x7a
                            · subst hx7a
                              have hS := hStep 0x7a t' rfl
                              by_cases hd : 0 ≤ Parse.decodeScriptNumberL payload.toList
                              · simp only [hd, ↓reduceIte, hS]
                              · simp only [hd, ↓reduceIte, hSame]
                            · by_cases hx79 : x = 0x79
                              · subst hx79
                                have hS := hStep 0x79 t' rfl
                                by_cases hd : 0 ≤ Parse.decodeScriptNumberL payload.toList
                                · simp only [hd, ↓reduceIte, hS]
                                · simp only [hd, ↓reduceIte, hSame]
                              · rw [hSame]; simp [hx7a, hx79]
                    | bool bv =>
                        simp only [hSame]
            | none =>
                dsimp only
                split
                · rw [ihOps (pos + 1) rest true []]
                  cases parseOpsSpannedFuel fuel (pos + 1) rest true with
                  | error _ => rfl
                  | ok p =>
                      rcases p with ⟨thn, posThn, afterThn⟩
                      simp only [List.reverse_nil, List.nil_append]
                      cases afterThn with
                      | nil => rfl
                      | cons a ar =>
                          by_cases h67 : a = 0x67
                          · subst h67
                            simp only [ihOps (posThn + 1) ar true []]
                            cases parseOpsSpannedFuel fuel (posThn + 1) ar true with
                            | error _ => rfl
                            | ok q =>
                                rcases q with ⟨els, posEls, afterEls⟩
                                simp only [List.reverse_nil, List.nil_append]; rfl
                          · by_cases h68 : a = 0x68
                            · subst h68; rfl
                            · simp [h67, h68]
                · split
                  · rw [ihOps (pos + 1) rest true []]
                    cases parseOpsSpannedFuel fuel (pos + 1) rest true with
                    | error _ => rfl
                    | ok p =>
                        rcases p with ⟨thn, posThn, afterThn⟩
                        simp only [List.reverse_nil, List.nil_append]
                        cases afterThn with
                        | nil => rfl
                        | cons a ar =>
                            by_cases h67 : a = 0x67
                            · subst h67
                              simp only [ihOps (posThn + 1) ar true []]
                              cases parseOpsSpannedFuel fuel (posThn + 1) ar true with
                              | error _ => rfl
                              | ok q =>
                                  rcases q with ⟨els, posEls, afterEls⟩
                                  simp only [List.reverse_nil, List.nil_append]; rfl
                            · by_cases h68 : a = 0x68
                              · subst h68; rfl
                              · simp [h67, h68]
                  · rfl
      · intro pos bytes stop acc
        cases bytes with
        | nil => simp [parseOpsSpannedFuelTR, parseOpsSpannedFuel]
        | cons b rest =>
            simp only [parseOpsSpannedFuelTR, parseOpsSpannedFuel]
            split
            · simp
            · rw [ihOp pos (b :: rest)]
              cases parseStackOpSpannedFuel fuel pos (b :: rest) with
              | error _ => rfl
              | ok p =>
                  rcases p with ⟨sop, pos', rest'⟩
                  dsimp only
                  rw [ihOps pos' rest' stop (sop :: acc)]
                  cases parseOpsSpannedFuel fuel pos' rest' stop with
                  | error _ => rfl
                  | ok q =>
                      rcases q with ⟨sops, pos'', tail⟩
                      simp [List.reverse_cons, List.append_assoc]

def parseScriptWithOffsetsTR (bs : ByteArray) : Except Parse.ParseError (List SpannedOp) :=
  let list := bs.toList
  match parseOpsSpannedFuelTR (list.length + 1) 0 list false [] with
  | .error e => .error e
  | .ok (sops, _, tail) =>
      match tail with
      | [] => .ok sops
      | b :: _ => .error (.unknownOpcode b)

theorem parseScriptWithOffsetsTR_eq (bs : ByteArray) :
    parseScriptWithOffsetsTR bs = parseScriptWithOffsets bs := by
  unfold parseScriptWithOffsetsTR parseScriptWithOffsets parseOpsSpanned
  dsimp only
  rw [(parseSpannedFuelTR_eq (bs.toList.length + 1)).2 0 bs.toList false []]
  cases parseOpsSpannedFuel (bs.toList.length + 1) 0 bs.toList false with
  | error _ => rfl
  | ok p =>
      rcases p with ⟨sops, pos', tail⟩
      simp only [List.reverse_nil, List.nil_append]; rfl

/-! ## Part 6: Kernel-Proved O(N), O(1)-Stack `checkPathStaticSpannedOpsTR` & `checkPathStaticDeployedForIrTR` -/

/-- Accumulator-passing tail-recursive path-sensitive static BSV checker:
threads `revSig` through every sequential `.leaf` and `.ifOp` continuation so arbitrarily long
scripts (50 KB–2 MB) execute in O(N) time and O(if-depth) = O(1) call stack. -/
def checkPathStaticSpannedOpsAcc (requireMinNum requireMinPush : Bool) :
    List SpannedOp → List PathSlot → List PathSlot → Option Nat → List (String × Nat) →
    Except String (List PathSlot × List PathSlot × Option Nat × List (String × Nat))
  | [], stk, alt, curOff, revSig => .ok (stk, alt, curOff, revSig)
  | .leaf op startOff endOff nonMinDepth nonMinPush :: rest, stk, alt, curOff, revSig =>
      if requireMinNum && nonMinDepth then
        .error s!"offset {startOff}: non-minimal depth push ({stackOpDiagName op})"
      else if requireMinPush && nonMinPush then
        .error s!"offset {startOff}: non-minimal pushdata ({stackOpDiagName op})"
      else if stackOpIsOpReturn op then
        .error s!"offset {startOff}: unexpected OP_RETURN in code prefix"
      else
        let nextOff : Option Nat := stepCodeSepOff op endOff curOff
        let sigHere : Except String (List (String × Nat)) :=
          match op with
          | .opcode code =>
              if isSigCheckOpcode code then
                match curOff with
                | some off => .ok [(code, off)]
                | none => .error s!"offset {startOff}: ambiguous OP_CODESEPARATOR offset before {code}"
              else .ok []
          | _ => .ok []
        match sigHere with
        | .error e => .error e
        | .ok sHere =>
            let stepped : Option (List PathSlot × List PathSlot) :=
              if requireMinNum then checkPathStaticNonIf op stk alt
              else
                match checkPathStaticNonIf op stk alt with
                | some res => some res
                | none =>
                    checkPathStaticNonIf op (stk.map fun (s : PathSlot) => if s == PathSlot.any then PathSlot.minNum else s) alt
            match stepped with
            | none => .error s!"offset {startOff}: abstract step failed on {stackOpDiagName op} (stackHeight={stk.length})"
            | some (stk', alt') =>
                checkPathStaticSpannedOpsAcc requireMinNum requireMinPush rest stk' alt' nextOff
                  (sHere.reverse ++ revSig)
  | .ifOp thn els startOff _ :: rest, stk, alt, curOff, revSig =>
      match stk with
      | [] => .error s!"offset {startOff}: OP_IF stack underflow"
      | cond :: stk0 =>
          match cond.asKnownBool? with
          | some true =>
              match checkPathStaticSpannedOpsAcc requireMinNum requireMinPush thn stk0 alt curOff revSig with
              | .error e => .error e
              | .ok (stkT, altT, offT, revSigT) =>
                  checkPathStaticSpannedOpsAcc requireMinNum requireMinPush rest stkT altT offT revSigT
          | some false =>
              match els with
              | none => checkPathStaticSpannedOpsAcc requireMinNum requireMinPush rest stk0 alt curOff revSig
              | some elsB =>
                  match checkPathStaticSpannedOpsAcc requireMinNum requireMinPush elsB stk0 alt curOff revSig with
                  | .error e => .error e
                  | .ok (stkE, altE, offE, revSigE) =>
                      checkPathStaticSpannedOpsAcc requireMinNum requireMinPush rest stkE altE offE revSigE
          | none =>
              match checkPathStaticSpannedOpsAcc requireMinNum requireMinPush thn stk0 alt curOff revSig with
              | .error e => .error e
              | .ok (stkT, altT, offT, revSigT) =>
                  match els with
                  | none =>
                      match joinPathList? stkT stk0, joinPathList? altT alt with
                      | some stkM, some altM =>
                          let offM := if offT == curOff then curOff else none
                          checkPathStaticSpannedOpsAcc requireMinNum requireMinPush rest stkM altM offM revSigT
                      | _, _ => .error s!"offset {startOff}: OP_IF branch stack height mismatch (then={stkT.length}, skip={stk0.length})"
                  | some elsB =>
                      match checkPathStaticSpannedOpsAcc requireMinNum requireMinPush elsB stk0 alt curOff revSigT with
                      | .error e => .error e
                      | .ok (stkE, altE, offE, revSigE) =>
                          match joinPathList? stkT stkE, joinPathList? altT altE with
                          | some stkM, some altM =>
                              let offM := if offT == offE then offT else none
                              checkPathStaticSpannedOpsAcc requireMinNum requireMinPush rest stkM altM offM revSigE
                          | _, _ => .error s!"offset {startOff}: OP_IF/OP_ELSE stack height mismatch (then={stkT.length}, else={stkE.length})"
termination_by sops _ _ _ _ => sizeOf sops
decreasing_by
  all_goals
    simp_wf
    omega

private theorem checkPathStaticSpannedOpsAcc_eq (reqMin reqPush : Bool) :
    ∀ (n : Nat) (sops : List SpannedOp) (stk alt : List PathSlot)
      (curOff : Option Nat) (revSig : List (String × Nat)),
      sizeOf sops ≤ n →
      checkPathStaticSpannedOpsAcc reqMin reqPush sops stk alt curOff revSig =
        match checkPathStaticSpannedOps reqMin reqPush sops stk alt curOff with
        | .error e => .error e
        | .ok r => .ok (r.stk, r.alt, r.codeSepOffset, r.sigOps.reverse ++ revSig) := by
  intro n
  induction n with
  | zero =>
      intro sops stk alt curOff revSig hSz
      cases sops with
      | nil => simp [checkPathStaticSpannedOpsAcc, checkPathStaticSpannedOps]
      | cons _ _ => simp at hSz
  | succ n ih =>
      intro sops stk alt curOff revSig hSz
      cases sops with
      | nil =>
          simp [checkPathStaticSpannedOpsAcc, checkPathStaticSpannedOps]
      | cons sop rest =>
          have hRest : sizeOf rest ≤ n := by
            have : sizeOf rest < sizeOf (sop :: rest) := by simp_wf; omega
            omega
          cases sop with
          | leaf op startOff endOff nonMinDepth nonMinPush =>
              unfold checkPathStaticSpannedOpsAcc checkPathStaticSpannedOps
              dsimp only
              by_cases h1 : (reqMin && nonMinDepth) = true
              · simp only [h1, ↓reduceIte]
              · simp only [Bool.eq_false_iff.mpr h1, Bool.false_eq_true, ↓reduceIte]
                by_cases h2 : (reqPush && nonMinPush) = true
                · simp only [h2, ↓reduceIte]
                · simp only [Bool.eq_false_iff.mpr h2, Bool.false_eq_true, ↓reduceIte]
                  by_cases h3 : stackOpIsOpReturn op = true
                  · simp only [h3, ↓reduceIte]
                  · simp only [Bool.eq_false_iff.mpr h3, Bool.false_eq_true, ↓reduceIte]
                    have hStepCase : ∀ (sHere : List (String × Nat)),
                        (match
                          (if reqMin then checkPathStaticNonIf op stk alt
                           else match checkPathStaticNonIf op stk alt with
                             | some res => some res
                             | none => checkPathStaticNonIf op (stk.map fun (s : PathSlot) => if s == PathSlot.any then PathSlot.minNum else s) alt) with
                        | none => Except.error s!"offset {startOff}: abstract step failed on {stackOpDiagName op} (stackHeight={stk.length})"
                        | some (stk', alt') =>
                            checkPathStaticSpannedOpsAcc reqMin reqPush rest stk' alt' (stepCodeSepOff op endOff curOff)
                              (sHere.reverse ++ revSig)) =
                        (match
                          (match
                            (if reqMin then checkPathStaticNonIf op stk alt
                             else match checkPathStaticNonIf op stk alt with
                               | some res => some res
                               | none => checkPathStaticNonIf op (stk.map fun (s : PathSlot) => if s == PathSlot.any then PathSlot.minNum else s) alt) with
                          | none => Except.error s!"offset {startOff}: abstract step failed on {stackOpDiagName op} (stackHeight={stk.length})"
                          | some (stk', alt') =>
                              match checkPathStaticSpannedOps reqMin reqPush rest stk' alt' (stepCodeSepOff op endOff curOff) with
                              | .error e => .error e
                              | .ok r => .ok { r with sigOps := sHere ++ r.sigOps }) with
                        | .error e => .error e
                        | .ok r => .ok (r.stk, r.alt, r.codeSepOffset, r.sigOps.reverse ++ revSig)) := by
                      intro sHere
                      cases (if reqMin then checkPathStaticNonIf op stk alt
                        else match checkPathStaticNonIf op stk alt with
                          | some res => some res
                          | none => checkPathStaticNonIf op (stk.map fun (s : PathSlot) => if s == PathSlot.any then PathSlot.minNum else s) alt) with
                      | none => rfl
                      | some pair =>
                          rcases pair with ⟨stk', alt'⟩
                          dsimp only
                          rw [ih rest stk' alt' (stepCodeSepOff op endOff curOff) (sHere.reverse ++ revSig) hRest]
                          cases checkPathStaticSpannedOps reqMin reqPush rest stk' alt' (stepCodeSepOff op endOff curOff) with
                          | error _ => rfl
                          | ok r => simp [List.reverse_append, List.append_assoc]
                    cases op with
                    | opcode code =>
                        dsimp only
                        by_cases hSigOp : isSigCheckOpcode code = true
                        · simp only [hSigOp, ↓reduceIte]
                          cases curOff with
                          | none => rfl
                          | some off => exact hStepCase [(code, off)]
                        · simp only [Bool.eq_false_iff.mpr hSigOp, Bool.false_eq_true, ↓reduceIte]
                          exact hStepCase []
                    | _ => exact hStepCase []
          | ifOp thn els startOff endOff =>
              have hThn : sizeOf thn ≤ n := by
                have : sizeOf thn < sizeOf (SpannedOp.ifOp thn els startOff endOff :: rest) := by
                  simp_wf; omega
                omega
              unfold checkPathStaticSpannedOpsAcc checkPathStaticSpannedOps
              dsimp only
              cases stk with
              | nil => rfl
              | cons cond stk0 =>
                  dsimp only
                  cases cond.asKnownBool? with
                  | some b =>
                      cases b with
                      | true =>
                          dsimp only
                          rw [ih thn stk0 alt curOff revSig hThn]
                          cases checkPathStaticSpannedOps reqMin reqPush thn stk0 alt curOff with
                          | error _ => rfl
                          | ok rT =>
                              dsimp only
                              rw [ih rest rT.stk rT.alt rT.codeSepOffset (rT.sigOps.reverse ++ revSig) hRest]
                              cases checkPathStaticSpannedOps reqMin reqPush rest rT.stk rT.alt rT.codeSepOffset with
                              | error _ => rfl
                              | ok rR => simp [List.reverse_append, List.append_assoc]
                      | false =>
                          cases els with
                          | none =>
                              dsimp only
                              exact ih rest stk0 alt curOff revSig hRest
                          | some elsB =>
                              have hEls : sizeOf elsB ≤ n := by
                                have : sizeOf elsB < sizeOf (SpannedOp.ifOp thn (some elsB) startOff endOff :: rest) := by
                                  simp_wf; omega
                                omega
                              dsimp only
                              rw [ih elsB stk0 alt curOff revSig hEls]
                              cases checkPathStaticSpannedOps reqMin reqPush elsB stk0 alt curOff with
                              | error _ => rfl
                              | ok rE =>
                                  dsimp only
                                  rw [ih rest rE.stk rE.alt rE.codeSepOffset (rE.sigOps.reverse ++ revSig) hRest]
                                  cases checkPathStaticSpannedOps reqMin reqPush rest rE.stk rE.alt rE.codeSepOffset with
                                  | error _ => rfl
                                  | ok rR => simp [List.reverse_append, List.append_assoc]
                  | none =>
                      dsimp only
                      rw [ih thn stk0 alt curOff revSig hThn]
                      cases checkPathStaticSpannedOps reqMin reqPush thn stk0 alt curOff with
                      | error _ => rfl
                      | ok rT =>
                          cases els with
                          | none =>
                              dsimp only
                              cases joinPathList? rT.stk stk0 with
                              | none => rfl
                              | some stkM =>
                                  cases joinPathList? rT.alt alt with
                                  | none => rfl
                                  | some altM =>
                                      dsimp only
                                      rw [ih rest stkM altM (if rT.codeSepOffset == curOff then curOff else none)
                                        (rT.sigOps.reverse ++ revSig) hRest]
                                      cases checkPathStaticSpannedOps reqMin reqPush rest stkM altM
                                        (if rT.codeSepOffset == curOff then curOff else none) with
                                      | error _ => rfl
                                      | ok rR => simp [List.reverse_append, List.append_assoc]
                          | some elsB =>
                              have hEls : sizeOf elsB ≤ n := by
                                have : sizeOf elsB < sizeOf (SpannedOp.ifOp thn (some elsB) startOff endOff :: rest) := by
                                  simp_wf; omega
                                omega
                              dsimp only
                              rw [ih elsB stk0 alt curOff (rT.sigOps.reverse ++ revSig) hEls]
                              cases checkPathStaticSpannedOps reqMin reqPush elsB stk0 alt curOff with
                              | error _ => rfl
                              | ok rE =>
                                  dsimp only
                                  cases joinPathList? rT.stk rE.stk with
                                  | none => rfl
                                  | some stkM =>
                                      cases joinPathList? rT.alt rE.alt with
                                      | none => rfl
                                      | some altM =>
                                          dsimp only
                                          rw [ih rest stkM altM
                                            (if rT.codeSepOffset == rE.codeSepOffset then rT.codeSepOffset else none)
                                            (rE.sigOps.reverse ++ (rT.sigOps.reverse ++ revSig)) hRest]
                                          cases checkPathStaticSpannedOps reqMin reqPush rest stkM altM
                                            (if rT.codeSepOffset == rE.codeSepOffset then rT.codeSepOffset else none) with
                                          | error _ => rfl
                                          | ok rR => simp [List.reverse_append, List.append_assoc]

/-- Top-level tail-recursive path-sensitive static BSV checker. -/
def checkPathStaticSpannedOpsTR (requireMinNum requireMinPush : Bool)
    (sops : List SpannedOp) (stk alt : List PathSlot) (curOff : Option Nat) :
    Except String PathStaticResult :=
  match checkPathStaticSpannedOpsAcc requireMinNum requireMinPush sops stk alt curOff [] with
  | .error e => .error e
  | .ok (stk', alt', off', revSig) =>
      .ok { stk := stk', alt := alt', codeSepOffset := off', sigOps := revSig.reverse }

theorem checkPathStaticSpannedOpsTR_eq (reqMin reqPush : Bool)
    (sops : List SpannedOp) (stk alt : List PathSlot) (curOff : Option Nat) :
    checkPathStaticSpannedOpsTR reqMin reqPush sops stk alt curOff =
      checkPathStaticSpannedOps reqMin reqPush sops stk alt curOff := by
  unfold checkPathStaticSpannedOpsTR
  rw [checkPathStaticSpannedOpsAcc_eq reqMin reqPush (sizeOf sops) sops stk alt curOff [] (Nat.le_refl _)]
  cases checkPathStaticSpannedOps reqMin reqPush sops stk alt curOff with
  | error _ => rfl
  | ok r => simp

/-- Top-level O(N)-time, O(1)-stack deployed-script IR-guided static BSV checker
(handles arbitrarily large scripts up to 2 MB with zero stack overflow). -/
def checkPathStaticDeployedForIrTR (p : ANFProgram) (deployedBytes : ByteArray) :
    Bool × List MethodStaticBsvResult :=
  let (codeBytes, _) := splitTopLevelOpReturn deployedBytes
  if !codePrefixCleanForOpReturnTR codeBytes then
    (false, [{ methodName := "<codePrefix>", okV1 := false, okV2 := false, requiredOk := false,
               sigOpCount := 0, error := some "code prefix failed codePrefixCleanForOpReturn" }])
  else
    match parseScriptWithOffsetsTR codeBytes with
    | .error e =>
        (false, [{ methodName := "<parse>", okV1 := false, okV2 := false, requiredOk := false,
                   sigOpCount := 0, error := some s!"parseScriptWithOffsets failed: {reprStr e}" }])
    | .ok sops =>
        let pubs := p.methods.filter (·.isPublic)
        let isDispatch := pubs.length ≥ 2
        let results := (List.range pubs.length).zip pubs |>.map fun (idx, m) =>
          let initSlots := methodInitPathSlots p isDispatch idx m
          let isAllBinding : Bool :=
            match splitStatefulBody m.body with
            | some sp => match sp.bv with | .all => true | _ => false
            | none => false
          let resV1 := checkPathStaticSpannedOpsTR true true sops initSlots [] (some 0)
          let resV2 := checkPathStaticSpannedOpsTR false true sops initSlots [] (some 0)
          let okV1 := resV1.isOk
          let okV2 := resV2.isOk
          let reqOk := if isAllBinding then okV2 else okV1
          let sigCnt :=
            match resV1 with
            | .ok r => r.sigOps.length
            | .error _ =>
                match resV2 with
                | .ok r => r.sigOps.length
                | .error _ => 0
          let err? :=
            if reqOk then none
            else if isAllBinding then
              match resV2 with | .error e => some e | .ok _ => none
            else
              match resV1 with | .error e => some e | .ok _ => none
          { methodName := m.name, okV1, okV2, requiredOk := reqOk, sigOpCount := sigCnt, error := err? }
        (!results.isEmpty && results.all (·.requiredOk), results)

theorem checkPathStaticDeployedForIrTR_eq (p : ANFProgram) (deployedBytes : ByteArray) :
    checkPathStaticDeployedForIrTR p deployedBytes =
      checkPathStaticDeployedForIr p deployedBytes := by
  unfold checkPathStaticDeployedForIrTR checkPathStaticDeployedForIr
  cases splitTopLevelOpReturn deployedBytes with
  | mk codeBytes _ =>
      dsimp only
      rw [codePrefixCleanForOpReturnTR_eq, parseScriptWithOffsetsTR_eq]
      simp only [checkPathStaticSpannedOpsTR_eq]
      rfl

/-! ## Part 7: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms checkMinimalDataBytesTR_eq
#audit_axioms codePrefixCleanForOpReturnTR_eq
#audit_axioms parseScriptTR_eq
#audit_axioms checkCleanStackBytesTR_eq
#audit_axioms parseScriptWithOffsetsTR_eq
#audit_axioms checkPathStaticSpannedOpsTR_eq
#audit_axioms checkPathStaticDeployedForIrTR_eq

end LargeScriptCheckers
end CompSim
end RunarVerification.Stack
