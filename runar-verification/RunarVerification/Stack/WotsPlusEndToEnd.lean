import RunarVerification.Stack.WotsPlusProof
import RunarVerification.Script.EmitCorrect
import RunarVerification.Script.Parse
import RunarVerification.Pipeline

/-!
# End-to-End RFC 8391 WOTS+ Bytecode & `PostQuantumWOTSPlusWallet` Proofs

Connects `RunarVerification.Stack.WotsPlusProof` all the way to the emitted
Bitcoin Script wire bytes (`Script.Emit.emitOpsFast`), parsed wire bytecode
(`Script.Parse.parseScript` / `Pipeline.runParsedBytes`), and the full
`PostQuantumWOTSPlusWallet` contract (`conformance/tests/post-quantum-wots-plus`).

## What is proved (zero `sorry`, zero `native_decide`, zero new axioms)

1. **Minimal-LE Script-number injectivity on `Nat` (`decodeMinimalLE_encodeMinimalLE_nat`):**
   Proves `decodeMinimalLE (encodeMinimalLE (n : Int)) = (n : Int)` for all `n : Nat`,
   yielding exact invertibility at `32` (`#[0x20]`) and `2144` (`#[0x60, 0x08]`) for
   the two `OP_SIZE; int N; OP_EQUALVERIFY` length gates.

2. **Kernel-checked wire-bytecode emit → parse round-trip (`parseScript_emitOpsFast_wotsPlusBodyOps`):**
   Using a compositional `ParsesChunk` invariant over `Script.Parse.parseOpsFuel`,
   proves structurally (without expanding all 30,258 opcodes in WHNF and without
   `native_decide`) that:
   * `Parse.parseScript (Emit.emitOpsFast WotsPlus.wotsPlusBodyOps) = .ok wotsPlusBodyOpsParsed`
   * `Parse.parseScript (Emit.emitOpsFast wotsPlusBodyOpsTail) = .ok wotsPlusBodyOpsTailParsed`

3. **Unconditional wire-bytecode operational equivalence (`runParsedBytes_wotsPlusBodyOps_eq`):**
   For **every** `s : StackState` (valid, malformed, non-bytes, or underflowing):
   * `Pipeline.runParsedBytes (Emit.emitOpsFast WotsPlus.wotsPlusBodyOps) s = runOps WotsPlus.wotsPlusBodyOps s`
   * `Pipeline.runParsedBytes (Emit.emitOpsFast wotsPlusBodyOpsTail) s = runOps wotsPlusBodyOpsTail s`

4. **Deployed-bytecode total soundness, completeness, & underflow safety for `verifyWOTSPlus`:**
   * `runParsedBytes_wotsPlusBodyOps_scriptAccepts_eq`:
     `scriptAccepts (runParsedBytes (emitOpsFast wotsPlusBodyOps) { stack := [pk, sig, msg] ++ tail, altstack := alt }) = WotsPlusSpec.verifyWOTSPlus Crypto.sha256 msg sig pk`
   * `runParsedBytes_wotsPlusBodyOps_underflow_rejects`:
     any stack with `< 3` items is unconditionally rejected.

5. **Full `PostQuantumWOTSPlusWallet` deployed-bytecode E2E theorem (`postQuantumWOTSPlusWallet_deployed_iff`):**
   For the exact `PostQuantumWOTSPlusWallet` deployed locking script
   `walletDeployedBytes ecdsaPKH wotsPKH` (matching
   `conformance/tests/post-quantum-wots-plus/expected-script.hex` with constructor
   slots populated by `ecdsaPKH` and `wotsPKH` of length `2..75`), for ALL unlocking
   arguments `pubKey, sig, wotsPubKey, wotsSig : ByteArray`, ALL extra stack items
   `tail`, and ALL `alt`:
   ```
   scriptAccepts (runParsedBytes (walletDeployedBytes ecdsaPKH wotsPKH)
     { stack := .vBytes pubKey :: .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
     , altstack := alt }) = true
   ↔
     (Crypto.hash160 pubKey).toList = ecdsaPKH.toList ∧
     Crypto.checkSig sig pubKey = true ∧
     (Crypto.sha256 wotsPubKey).toList = wotsPKH.toList ∧
     WotsPlusSpec.verifyWOTSPlus Crypto.sha256 (Crypto.sha256 sig) wotsSig wotsPubKey = true
   ```
   plus unconditional stack-underflow rejection for `< 4` stack items
   (`postQuantumWOTSPlusWallet_deployed_underflow_rejects`).
-/

namespace RunarVerification.Stack
namespace WotsPlusEndToEnd

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.ANF.Eval.Crypto
open RunarVerification.Crypto
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.WotsPlus
open RunarVerification.Stack.WotsPlusProof
open RunarVerification.Script
open RunarVerification.Pipeline
open RunarVerification.Pipeline.Soundness

/-! ## Local `ByteArray` list-view helpers -/

private theorem byteArray_ext_toList {a b : ByteArray} (h : a.toList = b.toList) : a = b := by
  rw [WotsPlusSpec.toList_eq_data_toList, WotsPlusSpec.toList_eq_data_toList] at h
  exact ByteArray.ext (Array.ext' h)

private theorem toList_append (a b : ByteArray) : (a ++ b).toList = a.toList ++ b.toList := by
  rw [WotsPlusSpec.toList_eq_data_toList, WotsPlusSpec.toList_eq_data_toList,
      WotsPlusSpec.toList_eq_data_toList, ByteArray.toList_data_append]

private theorem toList_length (a : ByteArray) : a.toList.length = a.size := by
  rw [WotsPlusSpec.toList_eq_data_toList, Array.length_toList]; rfl

private theorem append_assoc_ba (a b c : ByteArray) : (a ++ b) ++ c = a ++ (b ++ c) := by
  apply byteArray_ext_toList; simp [toList_append, List.append_assoc]

private theorem empty_append_ba (a : ByteArray) : ByteArray.empty ++ a = a := by
  apply byteArray_ext_toList
  rw [toList_append, WotsPlusSpec.toList_eq_data_toList]; rfl

private theorem ba_mk_toList (xs : List UInt8) : (ByteArray.mk xs.toArray).toList = xs := by
  rw [WotsPlusSpec.toList_eq_data_toList]

/-! ## Section 1: Minimal-LE Script-number round-trip on `Nat` -/

private theorem decodeMagnitudeLE_append (xs ys : List UInt8) :
    decodeMagnitudeLE (xs ++ ys) = decodeMagnitudeLE xs + 256 ^ xs.length * decodeMagnitudeLE ys := by
  induction xs with
  | nil => simp [decodeMagnitudeLE]
  | cons x xs ih =>
      simp only [List.cons_append, decodeMagnitudeLE, List.length_cons, ih]
      rw [Nat.mul_add, ← Nat.mul_assoc, Nat.pow_succ, Nat.mul_comm (256 ^ xs.length) 256]
      omega

private theorem absToBytesLE_eq_zero : absToBytesLE 0 = [] := by
  rw [absToBytesLE.eq_1]; rfl

private theorem absToBytesLE_ne_nil {n : Nat} (h : n ≠ 0) : absToBytesLE n ≠ [] := by
  rw [absToBytesLE.eq_1, dif_neg h]
  intro hc; cases hc

private theorem uint8_toNat_ofNat_lt (m : Nat) (hm : m < 256) :
    (UInt8.ofNat m).toNat = m := by
  rw [UInt8.toNat_ofNat', Nat.mod_eq_of_lt hm]

private theorem uint8_and7f_of_hi0 (b : UInt8) (h : b &&& 0x80 = 0) : b &&& 0x7f = b := by
  apply UInt8.eq_of_toBitVec_eq
  rw [UInt8.toBitVec_and]
  have hbv : b.toBitVec &&& (0x80 : UInt8).toBitVec = (0 : UInt8).toBitVec := by
    rw [← UInt8.toBitVec_and]; exact congrArg UInt8.toBitVec h
  have h7 : b.toBitVec.getLsbD 7 = false := by
    have h7' := congrArg (fun v : BitVec 8 => v.getLsbD 7) hbv
    simpa using h7'
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_and]
  by_cases hhi : i = 7
  · rw [hhi, h7]; rfl
  · have hlt : i < 7 := by omega
    have hmask : (0x7f : UInt8).toBitVec.getLsbD i = true := by
      match i, hlt with
      | 0, _ => exact (by decide : (0x7f : UInt8).toBitVec.getLsbD 0 = true)
      | 1, _ => exact (by decide : (0x7f : UInt8).toBitVec.getLsbD 1 = true)
      | 2, _ => exact (by decide : (0x7f : UInt8).toBitVec.getLsbD 2 = true)
      | 3, _ => exact (by decide : (0x7f : UInt8).toBitVec.getLsbD 3 = true)
      | 4, _ => exact (by decide : (0x7f : UInt8).toBitVec.getLsbD 4 = true)
      | 5, _ => exact (by decide : (0x7f : UInt8).toBitVec.getLsbD 5 = true)
      | 6, _ => exact (by decide : (0x7f : UInt8).toBitVec.getLsbD 6 = true)
    rw [hmask, Bool.and_true]

private theorem decodeMagnitudeLE_absToBytesLE (n : Nat) :
    decodeMagnitudeLE (absToBytesLE n) = n := by
  induction n using Nat.strongRecOn with
  | ind n ih =>
      by_cases h0 : n = 0
      · subst h0; rw [absToBytesLE_eq_zero]; rfl
      · rw [absToBytesLE.eq_1, dif_neg h0]
        simp only [decodeMagnitudeLE]
        have hlt : n >>> 8 < n := by
          rw [Nat.shiftRight_eq_div_pow]; exact Nat.div_lt_self (Nat.pos_of_ne_zero h0) (by decide)
        rw [ih (n >>> 8) hlt]
        have hlow : (UInt8.ofNat (n &&& 0xff)).toNat = n % 256 := by
          have h1 : n &&& 0xff = n % 256 := by
            have : (0xff : Nat) = 2 ^ 8 - 1 := rfl
            rw [this, Nat.and_two_pow_sub_one_eq_mod]
          rw [h1]
          exact uint8_toNat_ofNat_lt (n % 256) (Nat.mod_lt n (by decide))
        have hhi : n >>> 8 = n / 256 := by rw [Nat.shiftRight_eq_div_pow]
        rw [hlow, hhi]
        omega

/-- `decodeMinimalLE` is a left inverse of `encodeMinimalLE` for every natural number. -/
theorem decodeMinimalLE_encodeMinimalLE_nat (n : Nat) :
    decodeMinimalLE (encodeMinimalLE (n : Int)) = (n : Int) := by
  by_cases h0 : n = 0
  · subst h0
    simp [encodeMinimalLE, decodeMinimalLE, WotsPlusSpec.toList_eq_data_toList]
  · unfold encodeMinimalLE
    have hn0 : (n : Int) ≠ 0 := by omega
    have hnn : ¬ ((n : Int) < 0) := by omega
    simp only [hn0, ↓reduceIte, hnn, Int.natAbs_natCast]
    have hne : absToBytesLE n ≠ [] := absToBytesLE_ne_nil h0
    have hrevNe : (absToBytesLE n).reverse ≠ [] := by simp [hne]
    cases hrev : (absToBytesLE n).reverse with
    | nil => exact absurd hrev hrevNe
    | cons last revBody =>
        have hbytes : absToBytesLE n = revBody.reverse ++ [last] := by
          have := congrArg List.reverse hrev
          simpa using this
        dsimp only
        split
        · rename_i hhi
          unfold decodeMinimalLE
          rw [WotsPlusSpec.toList_eq_data_toList]
          simp only [List.reverse_append, List.reverse_cons, List.reverse_nil,
            List.nil_append, List.cons_append]
          have hsign : ((0 : UInt8) &&& 0x80 ≠ 0) = false := by decide
          have htop : (0 : UInt8) &&& 0x7f = 0 := by decide
          simp only [hsign, htop, decide_false, Bool.false_eq_true, ↓reduceIte,
            List.reverse_reverse]
          have hmag : decodeMagnitudeLE ((revBody.reverse ++ [last]) ++ [0]) = n := by
            rw [decodeMagnitudeLE_append, ← hbytes, decodeMagnitudeLE_absToBytesLE]
            simp [decodeMagnitudeLE]
          simpa [List.append_assoc] using congrArg Int.ofNat hmag
        · rename_i hlo
          unfold decodeMinimalLE
          rw [WotsPlusSpec.toList_eq_data_toList]
          simp only [hrev]
          have hdecFalse : decide (last &&& 0x80 ≠ 0) = false := decide_eq_false hlo
          have hbit : last &&& 0x80 = 0 := Decidable.byContradiction (fun hc => hlo hc)
          have htop : last &&& 0x7f = last := uint8_and7f_of_hi0 last hbit
          simp only [hdecFalse, Bool.false_eq_true, ↓reduceIte, htop, ← hbytes,
            decodeMagnitudeLE_absToBytesLE]

private theorem absToBytesLE_eq_of_lt256 (n : Nat) (h1 : n ≠ 0) (h2 : n < 256) :
    absToBytesLE n = [UInt8.ofNat (n &&& 0xff)] := by
  rw [absToBytesLE.eq_1, dif_neg h1]
  have h0 : n >>> 8 = 0 := by rw [Nat.shiftRight_eq_div_pow]; omega
  calc UInt8.ofNat (n &&& 0xff) :: absToBytesLE (n >>> 8)
      = UInt8.ofNat (n &&& 0xff) :: absToBytesLE 0 :=
        congrArg (fun k => UInt8.ofNat (n &&& 0xff) :: absToBytesLE k) h0
    _ = [UInt8.ofNat (n &&& 0xff)] :=
        congrArg (UInt8.ofNat (n &&& 0xff) :: ·) absToBytesLE_eq_zero

private theorem absToBytesLE_2144 : absToBytesLE 2144 = [0x60, 0x08] := by
  rw [absToBytesLE.eq_1, dif_neg (by decide : (2144 : Nat) ≠ 0)]
  have h8 : (2144 : Nat) >>> 8 = 8 := by decide
  have hlo : UInt8.ofNat (2144 &&& 0xff) = (0x60 : UInt8) := by decide
  rw [hlo]
  calc (0x60 : UInt8) :: absToBytesLE (2144 >>> 8)
      = (0x60 : UInt8) :: absToBytesLE 8 := congrArg (fun k => (0x60 : UInt8) :: absToBytesLE k) h8
    _ = [0x60, 0x08] := by
        rw [absToBytesLE_eq_of_lt256 8 (by decide) (by decide)]; rfl

private theorem encodeMinimalLE_32 : encodeMinimalLE 32 = ByteArray.mk #[0x20] := by
  unfold encodeMinimalLE
  have h : absToBytesLE 32 = [0x20] := by
    rw [absToBytesLE_eq_of_lt256 32 (by decide) (by decide)]; rfl
  simp [h]; decide

private theorem encodeMinimalLE_2144 : encodeMinimalLE 2144 = ByteArray.mk #[0x60, 0x08] := by
  unfold encodeMinimalLE
  simp [absToBytesLE_2144]; decide

theorem encodeMinimalLE_nat_eq_32 (n : Nat) :
    (encodeMinimalLE (n : Int)).toList = [0x20] ↔ n = 32 := by
  constructor
  · intro h
    have hba : encodeMinimalLE (n : Int) = ByteArray.mk #[0x20] := by
      apply byteArray_ext_toList; rw [h]; exact (ba_mk_toList [0x20]).symm
    have hdec := decodeMinimalLE_encodeMinimalLE_nat n
    rw [hba] at hdec
    have h32 : decodeMinimalLE (ByteArray.mk #[0x20]) = 32 := by
      unfold decodeMinimalLE; rw [WotsPlusSpec.toList_eq_data_toList]; decide
    rw [h32] at hdec; omega
  · intro h; subst h
    rw [show ((32 : Nat) : Int) = 32 from rfl, encodeMinimalLE_32]
    exact ba_mk_toList [0x20]

theorem encodeMinimalLE_nat_eq_2144 (n : Nat) :
    (encodeMinimalLE (n : Int)).toList = [0x60, 0x08] ↔ n = 2144 := by
  constructor
  · intro h
    have hba : encodeMinimalLE (n : Int) = ByteArray.mk #[0x60, 0x08] := by
      apply byteArray_ext_toList; rw [h]; exact (ba_mk_toList [0x60, 0x08]).symm
    have hdec := decodeMinimalLE_encodeMinimalLE_nat n
    rw [hba] at hdec
    have h2144 : decodeMinimalLE (ByteArray.mk #[0x60, 0x08]) = 2144 := by
      unfold decodeMinimalLE; rw [WotsPlusSpec.toList_eq_data_toList]; decide
    rw [h2144] at hdec; omega
  · intro h; subst h
    rw [show ((2144 : Nat) : Int) = 2144 from rfl, encodeMinimalLE_2144]
    exact ba_mk_toList [0x60, 0x08]

/-! ## Section 2: `Emit.emitOps` list-level byte decomposition -/

private theorem emitOps_append (a b : List StackOp) :
    Emit.emitOps (a ++ b) = Emit.emitOps a ++ Emit.emitOps b := by
  induction a with
  | nil => simp [Emit.emitOps]
  | cons x xs ih =>
      simp only [List.cons_append, Emit.emitOps, ih, append_assoc_ba]

private theorem emitOps_toList_nil : (Emit.emitOps []).toList = [] := by
  rw [Emit.emitOps, WotsPlusSpec.toList_eq_data_toList]; rfl

private theorem emitOps_toList_cons (op : StackOp) (rest : List StackOp) :
    (Emit.emitOps (op :: rest)).toList = (Emit.emitStackOp op).toList ++ (Emit.emitOps rest).toList := by
  simp only [Emit.emitOps, toList_append]

private theorem emitOps_toList_append (a b : List StackOp) :
    (Emit.emitOps (a ++ b)).toList = (Emit.emitOps a).toList ++ (Emit.emitOps b).toList := by
  rw [emitOps_append, toList_append]

private theorem emitStackOp_toList_ifNone (thn : List StackOp) :
    (Emit.emitStackOp (.ifOp thn none)).toList =
      [0x63] ++ (Emit.emitOps thn).toList ++ [0x68] := by
  unfold Emit.emitStackOp
  dsimp only
  rw [toList_append, toList_append, toList_append, ba_mk_toList [0x63], ba_mk_toList [0x68],
      WotsPlusSpec.toList_eq_data_toList]
  simp

private theorem emitStackOp_toList_pushBytes_short (bs : ByteArray)
    (h2 : 2 ≤ bs.size) (h75 : bs.size ≤ 75) :
    (Emit.emitStackOp (.push (.bytes bs))).toList = UInt8.ofNat bs.size :: bs.toList := by
  unfold Emit.emitStackOp Emit.encodePushVal Emit.encodePushBytes Emit.encodePushData
  have hne0 : bs.size ≠ 0 := by omega
  have hne1 : bs.size ≠ 1 := by omega
  simp only [hne0, hne1, ↓reduceIte, h75]
  rw [toList_append, ba_mk_toList [UInt8.ofNat bs.size]]; rfl

/-! ## Section 3: Compositional `ParsesChunk` framework for `Script.Parse.parseOpsFuel` -/

/-- A byte chunk `bs` parses cleanly to `parsed` iff:
1. `parsed.length ≤ bs.length`,
2. `bs` (if non-empty) does not begin with `0x79` (`OP_PICK`) or `0x7a` (`OP_ROLL`),
3. for any trailing bytes `tail` not beginning with `0x79`/`0x7a`, any `stopAtElse`,
   and any `fuel > bs.length`, `parseOpsFuel fuel (bs ++ tail) stopAtElse` parses `bs`
   to `parsed` and hands the remainder to `parseOpsFuel (fuel - parsed.length) tail stopAtElse`. -/
def ParsesChunk (bs : List UInt8) (parsed : List StackOp) : Prop :=
  parsed.length ≤ bs.length ∧
  (match bs with | b :: _ => b ≠ 0x79 ∧ b ≠ 0x7a | [] => True) ∧
  ∀ (tail : List UInt8) (stopAtElse : Bool) (fuel : Nat),
    (match tail with | b :: _ => b ≠ 0x79 ∧ b ≠ 0x7a | [] => True) →
    bs.length < fuel →
    ∀ (opsTail : List StackOp) (rem : List UInt8),
      Parse.parseOpsFuel (fuel - parsed.length) tail stopAtElse = .ok (opsTail, rem) →
      Parse.parseOpsFuel fuel (bs ++ tail) stopAtElse = .ok (parsed ++ opsTail, rem)

private theorem parsesChunk_nil : ParsesChunk [] [] := by
  refine ⟨Nat.le_refl 0, trivial, ?_⟩
  intro tail stopAtElse fuel _ _ opsTail rem hTail
  simpa using hTail

private theorem parsesChunk_append {bs1 bs2 : List UInt8} {p1 p2 : List StackOp}
    (h1 : ParsesChunk bs1 p1) (h2 : ParsesChunk bs2 p2) :
    ParsesChunk (bs1 ++ bs2) (p1 ++ p2) := by
  rcases h1 with ⟨hlen1, hhd1, hparse1⟩
  rcases h2 with ⟨hlen2, hhd2, hparse2⟩
  refine ⟨by simp; omega, ?_, ?_⟩
  · cases bs1 with
    | nil => exact hhd2
    | cons b _ => exact hhd1
  · intro tail stopAtElse fuel hTailHd hFuel opsTail rem hRem
    have hLen : (bs1 ++ bs2).length = bs1.length + bs2.length := List.length_append
    have hFuel1 : bs1.length < fuel := by omega
    have hFuel2 : bs2.length < fuel - p1.length := by omega
    have hSub : fuel - p1.length - p2.length = fuel - (p1 ++ p2).length := by
      simp [List.length_append]; omega
    rw [← hSub] at hRem
    have h2' := hparse2 tail stopAtElse (fuel - p1.length) hTailHd hFuel2 opsTail rem hRem
    have hMidHd : match bs2 ++ tail with | b :: _ => b ≠ 0x79 ∧ b ≠ 0x7a | [] => True := by
      cases bs2 with
      | nil => exact hTailHd
      | cons b _ => exact hhd2
    have h1' := hparse1 (bs2 ++ tail) stopAtElse fuel hMidHd hFuel1 (p2 ++ opsTail) rem h2'
    simpa [List.append_assoc] using h1'

private theorem parsesChunk_single {b : UInt8} {bsTail : List UInt8} {op : StackOp}
    (hbNotPick : b ≠ 0x79 ∧ b ≠ 0x7a)
    (hbNotElse : b ≠ 0x67 ∧ b ≠ 0x68)
    (hstep : ∀ (tail : List UInt8) (k : Nat),
      (match tail with | t :: _ => t ≠ 0x79 ∧ t ≠ 0x7a | [] => True) →
      bsTail.length < k →
      Parse.parseStackOpFuel k ((b :: bsTail) ++ tail) = .ok (op, tail)) :
    ParsesChunk (b :: bsTail) [op] := by
  refine ⟨by simp, hbNotPick, ?_⟩
  intro tail stopAtElse fuel hTailHd hFuel opsTail rem hTail
  cases fuel with
  | zero => simp at hFuel
  | succ k =>
      have hk : bsTail.length < k := by simp at hFuel; omega
      simp only [List.cons_append, Parse.parseOpsFuel]
      have hNotStop : ¬ (stopAtElse = true ∧ (b = 0x67 ∨ b = 0x68)) := by
        intro ⟨_, h⟩; rcases h with rfl | rfl
        · exact hbNotElse.1 rfl
        · exact hbNotElse.2 rfl
      rw [if_neg hNotStop]
      have hs := hstep tail k hTailHd hk
      simp only [List.cons_append] at hs
      rw [hs]
      dsimp only
      have hsub : k + 1 - [op].length = k := by simp
      rw [hsub] at hTail
      rw [hTail]
      rfl

/-- Single-byte non-push, non-control opcode (`parsePushVal? = none`, `parseStackOp1? b = some op`). -/
private theorem parsesChunk_op1 (b : UInt8) (op : StackOp)
    (hNotPush : ∀ rest, Parse.parsePushVal? (b :: rest) = none)
    (hNotIf : b ≠ 0x63)
    (hNotElse : b ≠ 0x67 ∧ b ≠ 0x68)
    (hNotPick : b ≠ 0x79 ∧ b ≠ 0x7a)
    (h1 : Parse.parseStackOp1? b = some op) :
    ParsesChunk [b] [op] := by
  apply parsesChunk_single hNotPick hNotElse
  intro tail k _ hk
  cases k with
  | zero => omega
  | succ k' =>
      have hNotNotIf : b ≠ 0x64 := by
        intro h; subst h; simp [Parse.parseStackOp1?, opcodeName?] at h1
      simp only [List.cons_append, List.nil_append, Parse.parseStackOpFuel, hNotPush tail,
        hNotIf, hNotNotIf, ↓reduceIte, h1]

/-- Small-int push byte (`OP_0` or `OP_1..OP_16`) not followed by `0x79`/`0x7a`. -/
private theorem parsesChunk_pushSmall (b : UInt8) (v : Int)
    (hbNotPick : b ≠ 0x79 ∧ b ≠ 0x7a)
    (hbNotElse : b ≠ 0x67 ∧ b ≠ 0x68)
    (hPush : ∀ rest, Parse.parsePushVal? (b :: rest) = some (.ok (.bigint v, rest))) :
    ParsesChunk [b] [.push (.bigint v)] := by
  apply parsesChunk_single hbNotPick hbNotElse
  intro tail k hTailHd hk
  cases k with
  | zero => omega
  | succ k' =>
      simp only [List.cons_append, List.nil_append, Parse.parseStackOpFuel, hPush tail]
      cases tail with
      | nil => rfl
      | cons t ts =>
          rcases hTailHd with ⟨ht79, ht7a⟩
          by_cases h7a : t = 0x7a
          · exact absurd h7a ht7a
          · by_cases h79 : t = 0x79
            · exact absurd h79 ht79
            · simp [h7a, h79]

/-- 2-byte pair `[smallIntPushByte d, 0x79]` parses to `[.pick d]`. -/
private theorem parsesChunk_pickSmall (b : UInt8) (d : Nat)
    (hbNotPick : b ≠ 0x79 ∧ b ≠ 0x7a)
    (hbNotElse : b ≠ 0x67 ∧ b ≠ 0x68)
    (hPush : ∀ rest, Parse.parsePushVal? (b :: rest) = some (.ok (.bigint d, rest))) :
    ParsesChunk [b, 0x79] [.pick d] := by
  apply parsesChunk_single hbNotPick hbNotElse
  intro tail k _ hk
  cases k with
  | zero => omega
  | succ k' =>
      simp only [List.cons_append, List.nil_append, Parse.parseStackOpFuel, hPush (0x79 :: tail)]
      have hnn : (0 : Int) ≤ (d : Int) := Int.natCast_nonneg d
      simp [hnn]

/-- 2-byte pair `[smallIntPushByte d, 0x7a]` parses to `[.roll d]`. -/
private theorem parsesChunk_rollSmall (b : UInt8) (d : Nat)
    (hbNotPick : b ≠ 0x79 ∧ b ≠ 0x7a)
    (hbNotElse : b ≠ 0x67 ∧ b ≠ 0x68)
    (hPush : ∀ rest, Parse.parsePushVal? (b :: rest) = some (.ok (.bigint d, rest))) :
    ParsesChunk [b, 0x7a] [.roll d] := by
  apply parsesChunk_single hbNotPick hbNotElse
  intro tail k _ hk
  cases k with
  | zero => omega
  | succ k' =>
      simp only [List.cons_append, List.nil_append, Parse.parseStackOpFuel, hPush (0x7a :: tail)]
      have hnn : (0 : Int) ≤ (d : Int) := Int.natCast_nonneg d
      simp [hnn]

/-- Direct-length push `[len] ++ data` (`1 ≤ data.length ≤ 75`) parses to `[.push (.bytes ⟨data.toArray⟩)]`. -/
private theorem takeBytes_exact (data tail : List UInt8) :
    Parse.takeBytes data.length (data ++ tail) = .ok (data, tail) := by
  induction data with
  | nil => rfl
  | cons x xs ih =>
      simp only [List.length_cons, List.cons_append, Parse.takeBytes, ih, Bind.bind, Except.bind]

private theorem parsesChunk_pushDataDirect (data : List UInt8)
    (h1 : 1 ≤ data.length) (h75 : data.length ≤ 75) :
    ParsesChunk (UInt8.ofNat data.length :: data) [.push (.bytes (ByteArray.mk data.toArray))] := by
  have hLenNat : (UInt8.ofNat data.length).toNat = data.length :=
    uint8_toNat_ofNat_lt data.length (by omega)
  have hbNotPick : UInt8.ofNat data.length ≠ 0x79 ∧ UInt8.ofNat data.length ≠ 0x7a := by
    constructor <;> (intro h; have := congrArg UInt8.toNat h; rw [hLenNat] at this; simp at this; omega)
  have hbNotElse : UInt8.ofNat data.length ≠ 0x67 ∧ UInt8.ofNat data.length ≠ 0x68 := by
    constructor <;> (intro h; have := congrArg UInt8.toNat h; rw [hLenNat] at this; simp at this; omega)
  apply parsesChunk_single hbNotPick hbNotElse
  intro tail k hTailHd hk
  cases k with
  | zero => omega
  | succ k' =>
      have hPush : Parse.parsePushVal? (UInt8.ofNat data.length :: (data ++ tail)) =
          some (.ok (.bytes (ByteArray.mk data.toArray), tail)) := by
        simp only [Parse.parsePushVal?, hLenNat]
        have hc0 : ¬ (data.length = 0) := by omega
        have hc4f : ¬ (data.length = 0x4f) := by omega
        have hc51 : ¬ (0x51 ≤ data.length ∧ data.length ≤ 0x60) := by omega
        have hc1 : 1 ≤ data.length ∧ data.length ≤ 0x4b := by omega
        simp only [hc0, hc4f, hc51, hc1, and_self, ↓reduceIte, takeBytes_exact,
          Parse.decodeLiteralPush, Bind.bind, Except.bind]
      simp only [List.cons_append, Parse.parseStackOpFuel, hPush]
      cases tail with
      | nil => rfl
      | cons t ts =>
          rcases hTailHd with ⟨ht79, ht7a⟩
          by_cases h7a : t = 0x7a
          · exact absurd h7a ht7a
          · by_cases h79 : t = 0x79
            · exact absurd h79 ht79
            · simp [h7a, h79]

/-- `OP_IF thn OP_ENDIF` frame parses to `[.ifOp thnParsed none]`. -/
private theorem parsesChunk_ifNone {thnBytes : List UInt8} {thnParsed : List StackOp}
    (hThn : ParsesChunk thnBytes thnParsed) :
    ParsesChunk ([0x63] ++ thnBytes ++ [0x68]) [.ifOp thnParsed none] := by
  rcases hThn with ⟨hlen, _, hparse⟩
  have hframe : [0x63] ++ thnBytes ++ [0x68] = 0x63 :: (thnBytes ++ [0x68]) := by simp
  rw [hframe]
  apply parsesChunk_single (by decide) (by decide)
  intro tail k _ hk
  cases k with
  | zero => omega
  | succ k' =>
      have hk' : thnBytes.length < k' := by simp at hk; omega
      have hsubPos : 0 < k' - thnParsed.length := by omega
      have hStop : Parse.parseOpsFuel (k' - thnParsed.length) (0x68 :: tail) true = .ok ([], 0x68 :: tail) := by
        cases hrem : k' - thnParsed.length with
        | zero => omega
        | succ m => simp [Parse.parseOpsFuel]
      have hBody := hparse (0x68 :: tail) true k' ⟨by decide, by decide⟩ hk' [] (0x68 :: tail) hStop
      have hNotPush63 : Parse.parsePushVal? (0x63 :: (thnBytes ++ 0x68 :: tail)) = none := by
        simp [Parse.parsePushVal?]
      simp only [List.cons_append, List.append_assoc, List.nil_append, List.append_nil] at hBody ⊢
      simp only [Parse.parseStackOpFuel, hNotPush63, ↓reduceIte, hBody]

/-- Top-level `parseScript` corollary from `ParsesChunk`. -/
theorem parseScript_of_parsesChunk (bs : ByteArray) (parsed : List StackOp)
    (h : ParsesChunk bs.toList parsed) :
    Parse.parseScript bs = .ok parsed := by
  rcases h with ⟨hlen, _, hparse⟩
  unfold Parse.parseScript Parse.parseOps
  have hremPos : 0 < (bs.toList.length + 1) - parsed.length := by omega
  have hNil : Parse.parseOpsFuel ((bs.toList.length + 1) - parsed.length) [] false = .ok ([], []) := by
    cases hrem : (bs.toList.length + 1) - parsed.length with
    | zero => omega
    | succ m => rfl
  have hFull := hparse [] false (bs.toList.length + 1) trivial (Nat.lt_succ_self _) [] [] hNil
  simp only [List.append_nil] at hFull
  rw [hFull]

/-! ## Section 4: Exact parsed AST of `WotsPlus.wotsPlusBodyOps` & `wotsPlusBodyOpsTail` -/

/-- `WotsPlus.wotsPlusBodyOps` without its leading `.rot` (the exact suffix emitted
in `PostQuantumWOTSPlusWallet.spend` after `ROT³` cancellation). -/
def wotsPlusBodyOpsTail : List StackOp :=
  [ op "OP_SIZE", int N, op "OP_EQUALVERIFY"
  , op "OP_ROT", op "OP_ROT"
  , int N, op "OP_SPLIT"
  , int ADDRESS_BYTES, op "OP_SPLIT"
  , int ADDRESS_BYTES, op "OP_SPLIT"
  , op "OP_TOALTSTACK"
  , int 0, int 32, op "OP_NUM2BIN", int 3, op "OP_ROLL"
  , int 0, int 31, op "OP_NUM2BIN", int 3, op "OP_CAT"
  , .swap, op "OP_CAT"
  , op "OP_ROT", op "OP_OVER", .swap, op "OP_CAT", op "OP_TOALTSTACK"
  , op "OP_ROT", op "OP_CAT"
  , op "OP_2SWAP"
  , op "OP_SIZE", int SIG_BYTES, op "OP_EQUALVERIFY"
  , int 0, op "OP_0", int 3, op "OP_ROLL" ] ++
  (List.range N).flatMap msgByte ++
  [ .swap
  , op "OP_DUP", int 16, op "OP_MOD", op "OP_TOALTSTACK"
  , op "OP_DUP", int 16, op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK"
  , int 256, op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK" ] ++
  (List.range 3).flatMap checksumChain ++
  [ .swap, .drop
  , op "OP_ROT", op "OP_ROT", op "OP_2DROP"
  , op "OP_FROMALTSTACK", .swap, op "OP_0", .swap ] ++
  ltree ++
  [ op "OP_FROMALTSTACK", op "OP_EQUAL", op "OP_NIP", op "OP_NIP" ]

theorem wotsPlusBodyOps_eq_rot_cons_tail :
    WotsPlus.wotsPlusBodyOps = .rot :: wotsPlusBodyOpsTail := rfl

-- Parsed mirror of the 6 WOTS+ codegen helpers (exact output of `Script.Parse.parseScript`)

def chainStepParsed (step : Nat) : List StackOp :=
  [.pick 2] ++
  (if step = 0 then [op "OP_NOT"] else [int step, op "OP_LESSTHANOREQUAL"]) ++
  [ .ifOp
      [ .over, bytes (be4 step ++ [0, 0, 0]), op "OP_CAT"
      , .dup, bytes [0], op "OP_CAT", op "OP_SHA256"
      , .swap, int 1, op "OP_CAT", op "OP_SHA256"
      , .rot, op "OP_XOR", op "OP_CAT"
      , .pick 4, .swap, op "OP_CAT", op "OP_SHA256" ]
      none ]

def chainParsed (chainIndex : Nat) : List StackOp :=
  [ .dup, int 15, .swap, op "OP_SUB", op "OP_TOALTSTACK"
  , .swap, op "OP_TOALTSTACK"
  , .swap, op "OP_TOALTSTACK"
  , .swap, bytes [0x20], op "OP_SPLIT", op "OP_TOALTSTACK"
  , .pick 2, bytes (be4 chainIndex), op "OP_CAT", .swap ] ++
  (List.range 15).flatMap chainStepParsed ++
  [ .nip, .nip
  , op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", op "OP_FROMALTSTACK"
  , .rot, op "OP_ADD"
  , .swap, .roll 3, op "OP_CAT" ]

def ltreeNodeParsed (height index : Nat) : List StackOp :=
  [ bytes [0x40], op "OP_SPLIT", op "OP_TOALTSTACK"
  , .pick 2, bytes (be4 height ++ be4 index ++ [0, 0, 0]), op "OP_CAT"
  , .dup, int 1, op "OP_CAT", op "OP_SHA256"
  , .swap, .dup, int 2, op "OP_CAT", op "OP_SHA256"
  , .swap, bytes [0], op "OP_CAT", op "OP_SHA256"
  , op "OP_TOALTSTACK"
  , op "OP_CAT", op "OP_XOR"
  , op "OP_FROMALTSTACK", .swap, op "OP_CAT"
  , int 0, bytes [0x1f], op "OP_NUM2BIN", int 1, op "OP_CAT"
  , .swap, op "OP_CAT", op "OP_SHA256"
  , op "OP_CAT", op "OP_FROMALTSTACK" ]

def ltreeLevelParsed (height len : Nat) : List StackOp :=
  (List.range (len / 2)).flatMap (ltreeNodeParsed height) ++
  (if len % 2 = 1 then [op "OP_CAT"] else [.drop]) ++
  [int 0, .swap]

def ltreeParsed : List StackOp :=
  let rec go (height len fuel : Nat) : List StackOp :=
    match fuel with
    | 0 => []
    | fuel + 1 =>
        if len ≤ 1 then []
        else ltreeLevelParsed height len ++ go (height + 1) ((len + 1) / 2) fuel
  go 0 LEN 8

def msgByteParsed (b : Nat) : List StackOp :=
  let last := b = N - 1
  (if last then [] else [int 1, op "OP_SPLIT", .swap]) ++
  [ int 0, int 1, op "OP_NUM2BIN", op "OP_CAT", op "OP_BIN2NUM"
  , .dup, int 16, op "OP_DIV", .swap, int 16, op "OP_MOD" ] ++
  (if last then [op "OP_TOALTSTACK"] else [op "OP_TOALTSTACK", .swap, op "OP_TOALTSTACK"]) ++
  chainParsed (2 * b) ++
  (if last then [op "OP_FROMALTSTACK"]
   else [op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", .swap, op "OP_TOALTSTACK"]) ++
  chainParsed (2 * b + 1) ++
  (if last then [] else [op "OP_FROMALTSTACK"])

def checksumChainParsed (c : Nat) : List StackOp :=
  [op "OP_TOALTSTACK", int 0, op "OP_FROMALTSTACK", op "OP_FROMALTSTACK"] ++
  chainParsed (LEN1 + c) ++ [.swap, .drop]

def wotsPlusBodyOpsTailParsed : List StackOp :=
  [ op "OP_SIZE", bytes [0x20], op "OP_EQUALVERIFY"
  , .rot, .rot
  , bytes [0x20], op "OP_SPLIT"
  , bytes [0x14], op "OP_SPLIT"
  , bytes [0x14], op "OP_SPLIT"
  , op "OP_TOALTSTACK"
  , int 0, bytes [0x20], op "OP_NUM2BIN", .roll 3
  , int 0, bytes [0x1f], op "OP_NUM2BIN", int 3, op "OP_CAT"
  , .swap, op "OP_CAT"
  , .rot, .over, .swap, op "OP_CAT", op "OP_TOALTSTACK"
  , .rot, op "OP_CAT"
  , op "OP_2SWAP"
  , op "OP_SIZE", bytes [0x60, 0x08], op "OP_EQUALVERIFY"
  , int 0, int 0, .roll 3 ] ++
  (List.range N).flatMap msgByteParsed ++
  [ .swap
  , .dup, int 16, op "OP_MOD", op "OP_TOALTSTACK"
  , .dup, int 16, op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK"
  , bytes [0x00, 0x01], op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK" ] ++
  (List.range 3).flatMap checksumChainParsed ++
  [ .swap, .drop
  , .rot, .rot, op "OP_2DROP"
  , op "OP_FROMALTSTACK", .swap, int 0, .swap ] ++
  ltreeParsed ++
  [ op "OP_FROMALTSTACK", op "OP_EQUAL", .nip, .nip ]

def wotsPlusBodyOpsParsed : List StackOp :=
  .rot :: wotsPlusBodyOpsTailParsed

/-! ## Section 5: Per-opcode `ParsesChunk` atomic lemmas -/

private theorem parsesChunk_emit_append {a b pa pb : List StackOp}
    (ha : ParsesChunk (Emit.emitOps a).toList pa)
    (hb : ParsesChunk (Emit.emitOps b).toList pb) :
    ParsesChunk (Emit.emitOps (a ++ b)).toList (pa ++ pb) := by
  rw [emitOps_toList_append]
  exact parsesChunk_append ha hb

private theorem parsesChunk_emit_flatMap {α : Type} (xs : List α)
    (f g : α → List StackOp)
    (hf : ∀ x ∈ xs, ParsesChunk (Emit.emitOps (f x)).toList (g x)) :
    ParsesChunk (Emit.emitOps (xs.flatMap f)).toList (xs.flatMap g) := by
  induction xs with
  | nil => simp only [List.flatMap_nil, emitOps_toList_nil]; exact parsesChunk_nil
  | cons x xs ih =>
      simp only [List.flatMap_cons]
      exact parsesChunk_emit_append (hf x (by simp)) (ih (fun y hy => hf y (by simp [hy])))

-- Helper for concrete 1-byte opcodes emitted via `Emit.emitOps [src]`
private theorem parsesChunk_emit_op1 (src dst : StackOp) (b : UInt8)
    (hemit : Emit.emitStackOp src = ByteArray.mk #[b])
    (hNotPush : ∀ rest, Parse.parsePushVal? (b :: rest) = none)
    (hNotIf : b ≠ 0x63)
    (hNotElse : b ≠ 0x67 ∧ b ≠ 0x68)
    (hNotPick : b ≠ 0x79 ∧ b ≠ 0x7a)
    (h1 : Parse.parseStackOp1? b = some dst) :
    ParsesChunk (Emit.emitOps [src]).toList [dst] := by
  have h : (Emit.emitOps [src]).toList = [b] := by
    rw [emitOps_toList_cons, emitOps_toList_nil, List.append_nil, hemit]
    exact ba_mk_toList [b]
  rw [h]
  exact parsesChunk_op1 b dst hNotPush hNotIf hNotElse hNotPick h1

private theorem pc_dup_t : ParsesChunk (Emit.emitOps [.dup]).toList [.dup] :=
  parsesChunk_emit_op1 .dup .dup 0x76 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_dup_s : ParsesChunk (Emit.emitOps [op "OP_DUP"]).toList [.dup] :=
  parsesChunk_emit_op1 (op "OP_DUP") .dup 0x76 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_swap_t : ParsesChunk (Emit.emitOps [.swap]).toList [.swap] :=
  parsesChunk_emit_op1 .swap .swap 0x7c rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_drop_t : ParsesChunk (Emit.emitOps [.drop]).toList [.drop] :=
  parsesChunk_emit_op1 .drop .drop 0x75 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_over_t : ParsesChunk (Emit.emitOps [.over]).toList [.over] :=
  parsesChunk_emit_op1 .over .over 0x78 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_over_s : ParsesChunk (Emit.emitOps [op "OP_OVER"]).toList [.over] :=
  parsesChunk_emit_op1 (op "OP_OVER") .over 0x78 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_rot_t : ParsesChunk (Emit.emitOps [.rot]).toList [.rot] :=
  parsesChunk_emit_op1 .rot .rot 0x7b rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_rot_s : ParsesChunk (Emit.emitOps [op "OP_ROT"]).toList [.rot] :=
  parsesChunk_emit_op1 (op "OP_ROT") .rot 0x7b rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_nip_s : ParsesChunk (Emit.emitOps [op "OP_NIP"]).toList [.nip] :=
  parsesChunk_emit_op1 (op "OP_NIP") .nip 0x77 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_2swap : ParsesChunk (Emit.emitOps [op "OP_2SWAP"]).toList [op "OP_2SWAP"] :=
  parsesChunk_emit_op1 (op "OP_2SWAP") (op "OP_2SWAP") 0x72 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_2drop : ParsesChunk (Emit.emitOps [op "OP_2DROP"]).toList [op "OP_2DROP"] :=
  parsesChunk_emit_op1 (op "OP_2DROP") (op "OP_2DROP") 0x6d rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_toalt : ParsesChunk (Emit.emitOps [op "OP_TOALTSTACK"]).toList [op "OP_TOALTSTACK"] :=
  parsesChunk_emit_op1 (op "OP_TOALTSTACK") (op "OP_TOALTSTACK") 0x6b rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_fromalt : ParsesChunk (Emit.emitOps [op "OP_FROMALTSTACK"]).toList [op "OP_FROMALTSTACK"] :=
  parsesChunk_emit_op1 (op "OP_FROMALTSTACK") (op "OP_FROMALTSTACK") 0x6c rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_cat : ParsesChunk (Emit.emitOps [op "OP_CAT"]).toList [op "OP_CAT"] :=
  parsesChunk_emit_op1 (op "OP_CAT") (op "OP_CAT") 0x7e rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_split : ParsesChunk (Emit.emitOps [op "OP_SPLIT"]).toList [op "OP_SPLIT"] :=
  parsesChunk_emit_op1 (op "OP_SPLIT") (op "OP_SPLIT") 0x7f rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_num2bin : ParsesChunk (Emit.emitOps [op "OP_NUM2BIN"]).toList [op "OP_NUM2BIN"] :=
  parsesChunk_emit_op1 (op "OP_NUM2BIN") (op "OP_NUM2BIN") 0x80 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_bin2num : ParsesChunk (Emit.emitOps [op "OP_BIN2NUM"]).toList [op "OP_BIN2NUM"] :=
  parsesChunk_emit_op1 (op "OP_BIN2NUM") (op "OP_BIN2NUM") 0x81 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_size : ParsesChunk (Emit.emitOps [op "OP_SIZE"]).toList [op "OP_SIZE"] :=
  parsesChunk_emit_op1 (op "OP_SIZE") (op "OP_SIZE") 0x82 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_xor : ParsesChunk (Emit.emitOps [op "OP_XOR"]).toList [op "OP_XOR"] :=
  parsesChunk_emit_op1 (op "OP_XOR") (op "OP_XOR") 0x86 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_equal : ParsesChunk (Emit.emitOps [op "OP_EQUAL"]).toList [op "OP_EQUAL"] :=
  parsesChunk_emit_op1 (op "OP_EQUAL") (op "OP_EQUAL") 0x87 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_equalverify : ParsesChunk (Emit.emitOps [op "OP_EQUALVERIFY"]).toList [op "OP_EQUALVERIFY"] :=
  parsesChunk_emit_op1 (op "OP_EQUALVERIFY") (op "OP_EQUALVERIFY") 0x88 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_not : ParsesChunk (Emit.emitOps [op "OP_NOT"]).toList [op "OP_NOT"] :=
  parsesChunk_emit_op1 (op "OP_NOT") (op "OP_NOT") 0x91 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_add : ParsesChunk (Emit.emitOps [op "OP_ADD"]).toList [op "OP_ADD"] :=
  parsesChunk_emit_op1 (op "OP_ADD") (op "OP_ADD") 0x93 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_sub : ParsesChunk (Emit.emitOps [op "OP_SUB"]).toList [op "OP_SUB"] :=
  parsesChunk_emit_op1 (op "OP_SUB") (op "OP_SUB") 0x94 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_div : ParsesChunk (Emit.emitOps [op "OP_DIV"]).toList [op "OP_DIV"] :=
  parsesChunk_emit_op1 (op "OP_DIV") (op "OP_DIV") 0x96 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_mod : ParsesChunk (Emit.emitOps [op "OP_MOD"]).toList [op "OP_MOD"] :=
  parsesChunk_emit_op1 (op "OP_MOD") (op "OP_MOD") 0x97 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_lte : ParsesChunk (Emit.emitOps [op "OP_LESSTHANOREQUAL"]).toList [op "OP_LESSTHANOREQUAL"] :=
  parsesChunk_emit_op1 (op "OP_LESSTHANOREQUAL") (op "OP_LESSTHANOREQUAL") 0xa1 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_sha256 : ParsesChunk (Emit.emitOps [op "OP_SHA256"]).toList [op "OP_SHA256"] :=
  parsesChunk_emit_op1 (op "OP_SHA256") (op "OP_SHA256") 0xa8 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_hash160 : ParsesChunk (Emit.emitOps [op "OP_HASH160"]).toList [op "OP_HASH160"] :=
  parsesChunk_emit_op1 (op "OP_HASH160") (op "OP_HASH160") 0xa9 rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl
private theorem pc_checksigverify : ParsesChunk (Emit.emitOps [op "OP_CHECKSIGVERIFY"]).toList [op "OP_CHECKSIGVERIFY"] :=
  parsesChunk_emit_op1 (op "OP_CHECKSIGVERIFY") (op "OP_CHECKSIGVERIFY") 0xad rfl (fun _ => by simp [Parse.parsePushVal?])
    (by decide) (by decide) (by decide) rfl

-- Small-int pushes, OP_0, bytes [0]/[1]/[2], large ints, and pick/roll pairs
private theorem pc_op0 : ParsesChunk (Emit.emitOps [op "OP_0"]).toList [int 0] := by
  have h : (Emit.emitOps [op "OP_0"]).toList = [0x00] := by
    rw [emitOps_toList_cons, emitOps_toList_nil, List.append_nil]
    exact ba_mk_toList [0x00]
  rw [h]; exact parsesChunk_pushSmall 0x00 0 (by decide) (by decide) (fun _ => by simp [Parse.parsePushVal?])

private theorem pc_int0 : ParsesChunk (Emit.emitOps [int 0]).toList [int 0] := by
  have h : (Emit.emitOps [int 0]).toList = [0x00] := by
    rw [emitOps_toList_cons, emitOps_toList_nil, List.append_nil]
    exact ba_mk_toList [0x00]
  rw [h]; exact parsesChunk_pushSmall 0x00 0 (by decide) (by decide) (fun _ => by simp [Parse.parsePushVal?])

private theorem pc_int_small (n : Nat) (h1 : 1 ≤ n) (h16 : n ≤ 16) :
    ParsesChunk (Emit.emitOps [int n]).toList [int n] := by
  have hemit : (Emit.emitOps [int n]).toList = [UInt8.ofNat (0x50 + n)] := by
    rw [emitOps_toList_cons, emitOps_toList_nil, List.append_nil]
    unfold int Emit.emitStackOp Emit.encodePushVal Emit.encodePushBigInt
    have hne0 : (n : Int) ≠ 0 := by omega
    have hneM1 : (n : Int) ≠ -1 := by omega
    have hrange : (1 : Int) ≤ (n : Int) ∧ (n : Int) ≤ 16 := by omega
    simp only [hne0, hneM1, hrange, and_self, ↓reduceIte, Int.natAbs_natCast]
    exact ba_mk_toList [UInt8.ofNat (0x50 + n)]
  rw [hemit]
  have hVal : (UInt8.ofNat (0x50 + n)).toNat = 0x50 + n :=
    uint8_toNat_ofNat_lt (0x50 + n) (by omega)
  apply parsesChunk_pushSmall (UInt8.ofNat (0x50 + n)) (n : Int)
  · constructor <;> (intro h; have := congrArg UInt8.toNat h; rw [hVal] at this; simp at this; omega)
  · constructor <;> (intro h; have := congrArg UInt8.toNat h; rw [hVal] at this; simp at this; omega)
  · intro rest
    simp only [Parse.parsePushVal?, hVal]
    have hc0 : ¬ (0x50 + n = 0) := by omega
    have hc4f : ¬ (0x50 + n = 0x4f) := by omega
    have hc51 : 0x51 ≤ 0x50 + n ∧ 0x50 + n ≤ 0x60 := by omega
    simp only [hc0, hc4f, hc51, and_self, ↓reduceIte, Nat.add_sub_cancel_left]
    rfl

private theorem pc_bytes0 : ParsesChunk (Emit.emitOps [bytes [0]]).toList [bytes [0]] := by
  have h : (Emit.emitOps [bytes [0]]).toList = [0x01, 0x00] := by
    rw [emitOps_toList_cons, emitOps_toList_nil, List.append_nil]
    have h1 : Emit.emitStackOp (bytes [0]) = ByteArray.mk #[0x01, 0x00] := by decide
    rw [h1]; exact ba_mk_toList [0x01, 0x00]
  rw [h]; exact parsesChunk_pushDataDirect [0x00] (by decide) (by decide)

private theorem pc_bytes1 : ParsesChunk (Emit.emitOps [bytes [1]]).toList [int 1] := by
  have h : (Emit.emitOps [bytes [1]]).toList = [0x51] := by
    rw [emitOps_toList_cons, emitOps_toList_nil, List.append_nil]
    have h1 : Emit.emitStackOp (bytes [1]) = ByteArray.mk #[0x51] := by decide
    rw [h1]; exact ba_mk_toList [0x51]
  rw [h]; exact parsesChunk_pushSmall 0x51 1 (by decide) (by decide) (fun _ => by simp [Parse.parsePushVal?])

private theorem pc_bytes2 : ParsesChunk (Emit.emitOps [bytes [2]]).toList [int 2] := by
  have h : (Emit.emitOps [bytes [2]]).toList = [0x52] := by
    rw [emitOps_toList_cons, emitOps_toList_nil, List.append_nil]
    have h1 : Emit.emitStackOp (bytes [2]) = ByteArray.mk #[0x52] := by decide
    rw [h1]; exact ba_mk_toList [0x52]
  rw [h]; exact parsesChunk_pushSmall 0x52 2 (by decide) (by decide) (fun _ => by simp [Parse.parsePushVal?])

private theorem emitOps_int_via_encode (n : Int) (bs : ByteArray)
    (hNe0 : n ≠ 0) (hNeM1 : n ≠ -1) (hNotSmall : ¬ (1 ≤ n ∧ n ≤ 16))
    (hEnc : Emit.encodeScriptNumber n = bs) :
    (Emit.emitOps [int n]).toList = (Emit.encodePushData bs).toList := by
  rw [emitOps_toList_cons, emitOps_toList_nil, List.append_nil]
  unfold int Emit.emitStackOp Emit.encodePushVal Emit.encodePushBigInt
  simp only [hNe0, hNeM1, hNotSmall, ↓reduceIte, hEnc]

private theorem pc_int20 : ParsesChunk (Emit.emitOps [int 20]).toList [bytes [0x14]] := by
  have h : (Emit.emitOps [int 20]).toList = [0x01, 0x14] := by
    rw [emitOps_int_via_encode 20 _ (by decide) (by decide) (by decide) Emit.encodeScriptNumber_20]
    have h1 : Emit.encodePushData (ByteArray.mk #[0x14]) = ByteArray.mk #[0x01, 0x14] := by decide
    rw [h1]; exact ba_mk_toList [0x01, 0x14]
  rw [h]; exact parsesChunk_pushDataDirect [0x14] (by decide) (by decide)

private theorem pc_int31 : ParsesChunk (Emit.emitOps [int 31]).toList [bytes [0x1f]] := by
  have h : (Emit.emitOps [int 31]).toList = [0x01, 0x1f] := by
    rw [emitOps_int_via_encode 31 _ (by decide) (by decide) (by decide) Emit.encodeScriptNumber_31]
    have h1 : Emit.encodePushData (ByteArray.mk #[0x1f]) = ByteArray.mk #[0x01, 0x1f] := by decide
    rw [h1]; exact ba_mk_toList [0x01, 0x1f]
  rw [h]; exact parsesChunk_pushDataDirect [0x1f] (by decide) (by decide)

private theorem pc_int32 : ParsesChunk (Emit.emitOps [int 32]).toList [bytes [0x20]] := by
  have h : (Emit.emitOps [int 32]).toList = [0x01, 0x20] := by
    rw [emitOps_int_via_encode 32 _ (by decide) (by decide) (by decide) Emit.encodeScriptNumber_32]
    have h1 : Emit.encodePushData (ByteArray.mk #[0x20]) = ByteArray.mk #[0x01, 0x20] := by decide
    rw [h1]; exact ba_mk_toList [0x01, 0x20]
  rw [h]; exact parsesChunk_pushDataDirect [0x20] (by decide) (by decide)

private theorem pc_int64 : ParsesChunk (Emit.emitOps [int 64]).toList [bytes [0x40]] := by
  have h : (Emit.emitOps [int 64]).toList = [0x01, 0x40] := by
    rw [emitOps_int_via_encode 64 _ (by decide) (by decide) (by decide) Emit.encodeScriptNumber_64]
    have h1 : Emit.encodePushData (ByteArray.mk #[0x40]) = ByteArray.mk #[0x01, 0x40] := by decide
    rw [h1]; exact ba_mk_toList [0x01, 0x40]
  rw [h]; exact parsesChunk_pushDataDirect [0x40] (by decide) (by decide)

private theorem pc_int256 : ParsesChunk (Emit.emitOps [int 256]).toList [bytes [0x00, 0x01]] := by
  have h : (Emit.emitOps [int 256]).toList = [0x02, 0x00, 0x01] := by
    rw [emitOps_int_via_encode 256 _ (by decide) (by decide) (by decide) Emit.encodeScriptNumber_256]
    have h1 : Emit.encodePushData (ByteArray.mk #[0x00, 0x01]) = ByteArray.mk #[0x02, 0x00, 0x01] := by decide
    rw [h1]; exact ba_mk_toList [0x02, 0x00, 0x01]
  rw [h]; exact parsesChunk_pushDataDirect [0x00, 0x01] (by decide) (by decide)

private theorem pc_int2144 : ParsesChunk (Emit.emitOps [int 2144]).toList [bytes [0x60, 0x08]] := by
  have h : (Emit.emitOps [int 2144]).toList = [0x02, 0x60, 0x08] := by
    rw [emitOps_int_via_encode 2144 _ (by decide) (by decide) (by decide) Emit.encodeScriptNumber_2144]
    have h1 : Emit.encodePushData (ByteArray.mk #[0x60, 0x08]) = ByteArray.mk #[0x02, 0x60, 0x08] := by decide
    rw [h1]; exact ba_mk_toList [0x02, 0x60, 0x08]
  rw [h]; exact parsesChunk_pushDataDirect [0x60, 0x08] (by decide) (by decide)

private theorem pc_pick2 : ParsesChunk (Emit.emitOps [int 2, op "OP_PICK"]).toList [.pick 2] := by
  have h : (Emit.emitOps [int 2, op "OP_PICK"]).toList = [0x52, 0x79] := by
    rw [emitOps_toList_cons, emitOps_toList_cons, emitOps_toList_nil, List.append_nil]
    have h1 : Emit.emitStackOp (int 2) = ByteArray.mk #[0x52] := rfl
    have h2 : Emit.emitStackOp (op "OP_PICK") = ByteArray.mk #[0x79] := rfl
    rw [h1, h2, ba_mk_toList [0x52], ba_mk_toList [0x79]]; rfl
  rw [h]; exact parsesChunk_pickSmall 0x52 2 (by decide) (by decide) (fun _ => by simp [Parse.parsePushVal?])

private theorem pc_pick4 : ParsesChunk (Emit.emitOps [int 4, op "OP_PICK"]).toList [.pick 4] := by
  have h : (Emit.emitOps [int 4, op "OP_PICK"]).toList = [0x54, 0x79] := by
    rw [emitOps_toList_cons, emitOps_toList_cons, emitOps_toList_nil, List.append_nil]
    have h1 : Emit.emitStackOp (int 4) = ByteArray.mk #[0x54] := rfl
    have h2 : Emit.emitStackOp (op "OP_PICK") = ByteArray.mk #[0x79] := rfl
    rw [h1, h2, ba_mk_toList [0x54], ba_mk_toList [0x79]]; rfl
  rw [h]; exact parsesChunk_pickSmall 0x54 4 (by decide) (by decide) (fun _ => by simp [Parse.parsePushVal?])

private theorem pc_roll3 : ParsesChunk (Emit.emitOps [int 3, op "OP_ROLL"]).toList [.roll 3] := by
  have h : (Emit.emitOps [int 3, op "OP_ROLL"]).toList = [0x53, 0x7a] := by
    rw [emitOps_toList_cons, emitOps_toList_cons, emitOps_toList_nil, List.append_nil]
    have h1 : Emit.emitStackOp (int 3) = ByteArray.mk #[0x53] := rfl
    have h2 : Emit.emitStackOp (op "OP_ROLL") = ByteArray.mk #[0x7a] := rfl
    rw [h1, h2, ba_mk_toList [0x53], ba_mk_toList [0x7a]]; rfl
  rw [h]; exact parsesChunk_rollSmall 0x53 3 (by decide) (by decide) (fun _ => by simp [Parse.parsePushVal?])

private theorem pc_bytes_short (bs : ByteArray) (h2 : 2 ≤ bs.size) (h75 : bs.size ≤ 75) :
    ParsesChunk (Emit.emitOps [.push (.bytes bs)]).toList [.push (.bytes bs)] := by
  have h : (Emit.emitOps [.push (.bytes bs)]).toList = UInt8.ofNat bs.size :: bs.toList := by
    rw [emitOps_toList_cons, emitOps_toList_nil, List.append_nil]
    exact emitStackOp_toList_pushBytes_short bs h2 h75
  rw [h]
  have hlen : bs.toList.length = bs.size := toList_length bs
  have hmk : ByteArray.mk bs.toList.toArray = bs := by
    apply byteArray_ext_toList; rw [WotsPlusSpec.toList_eq_data_toList]
  have hpd := parsesChunk_pushDataDirect bs.toList (by omega) (by omega)
  rwa [hlen, hmk] at hpd

private theorem pc_bytes_list_short (xs : List UInt8) (h2 : 2 ≤ xs.length) (h75 : xs.length ≤ 75) :
    ParsesChunk (Emit.emitOps [bytes xs]).toList [bytes xs] := by
  unfold bytes
  exact pc_bytes_short (ByteArray.mk xs.toArray) (by simp [ByteArray.size]; omega) (by simp [ByteArray.size]; omega)

/-! ## Section 6: Compositional `ParsesChunk` proofs for WOTS+ helpers -/

private theorem pc_chainStep (step : Nat) (hStep : step ≤ 15) :
    ParsesChunk (Emit.emitOps (chainStep step)).toList (chainStepParsed step) := by
  unfold chainStep chainStepParsed
  apply parsesChunk_emit_append
  · apply parsesChunk_emit_append
    · exact pc_pick2
    · by_cases h0 : step = 0
      · subst h0; simp only [↓reduceIte]; exact pc_not
      · simp only [h0, ↓reduceIte]
        exact parsesChunk_emit_append (pc_int_small step (by omega) (by omega)) pc_lte
  · have hBody :
        ParsesChunk
          (Emit.emitOps
            [ op "OP_OVER", bytes (be4 step ++ [0, 0, 0]), op "OP_CAT"
            , op "OP_DUP", bytes [0], op "OP_CAT", op "OP_SHA256"
            , .swap, bytes [1], op "OP_CAT", op "OP_SHA256"
            , op "OP_ROT", op "OP_XOR", op "OP_CAT"
            , int 4, op "OP_PICK", .swap, op "OP_CAT", op "OP_SHA256" ]).toList
          [ .over, bytes (be4 step ++ [0, 0, 0]), op "OP_CAT"
          , .dup, bytes [0], op "OP_CAT", op "OP_SHA256"
          , .swap, int 1, op "OP_CAT", op "OP_SHA256"
          , .rot, op "OP_XOR", op "OP_CAT"
          , .pick 4, .swap, op "OP_CAT", op "OP_SHA256" ] := by
      have h7 : (be4 step ++ [0, 0, 0]).length = 7 := by simp [be4]
      exact parsesChunk_emit_append pc_over_s <|
        parsesChunk_emit_append (pc_bytes_list_short _ (by omega) (by omega)) <|
        parsesChunk_emit_append pc_cat <|
        parsesChunk_emit_append pc_dup_s <|
        parsesChunk_emit_append pc_bytes0 <|
        parsesChunk_emit_append pc_cat <|
        parsesChunk_emit_append pc_sha256 <|
        parsesChunk_emit_append pc_swap_t <|
        parsesChunk_emit_append pc_bytes1 <|
        parsesChunk_emit_append pc_cat <|
        parsesChunk_emit_append pc_sha256 <|
        parsesChunk_emit_append pc_rot_s <|
        parsesChunk_emit_append pc_xor <|
        parsesChunk_emit_append pc_cat <|
        parsesChunk_emit_append pc_pick4 <|
        parsesChunk_emit_append pc_swap_t <|
        parsesChunk_emit_append pc_cat pc_sha256
    rw [emitOps_toList_cons, emitOps_toList_nil, List.append_nil, emitStackOp_toList_ifNone]
    exact parsesChunk_ifNone hBody

private theorem pc_chain (chainIndex : Nat) :
    ParsesChunk (Emit.emitOps (chain chainIndex)).toList (chainParsed chainIndex) := by
  unfold chain chainParsed
  have h4 : (be4 chainIndex).length = 4 := by simp [be4]
  have hPre :
      ParsesChunk
        (Emit.emitOps
          [ op "OP_DUP", int 15, .swap, op "OP_SUB", op "OP_TOALTSTACK"
          , .swap, op "OP_TOALTSTACK"
          , .swap, op "OP_TOALTSTACK"
          , .swap, int N, op "OP_SPLIT", op "OP_TOALTSTACK"
          , int 2, op "OP_PICK", bytes (be4 chainIndex), op "OP_CAT", .swap ]).toList
        [ .dup, int 15, .swap, op "OP_SUB", op "OP_TOALTSTACK"
        , .swap, op "OP_TOALTSTACK"
        , .swap, op "OP_TOALTSTACK"
        , .swap, bytes [0x20], op "OP_SPLIT", op "OP_TOALTSTACK"
        , .pick 2, bytes (be4 chainIndex), op "OP_CAT", .swap ] := by
    exact parsesChunk_emit_append pc_dup_s <|
      parsesChunk_emit_append (pc_int_small 15 (by decide) (by decide)) <|
      parsesChunk_emit_append pc_swap_t <|
      parsesChunk_emit_append pc_sub <|
      parsesChunk_emit_append pc_toalt <|
      parsesChunk_emit_append pc_swap_t <|
      parsesChunk_emit_append pc_toalt <|
      parsesChunk_emit_append pc_swap_t <|
      parsesChunk_emit_append pc_toalt <|
      parsesChunk_emit_append pc_swap_t <|
      parsesChunk_emit_append pc_int32 <|
      parsesChunk_emit_append pc_split <|
      parsesChunk_emit_append pc_toalt <|
      parsesChunk_emit_append pc_pick2 <|
      parsesChunk_emit_append (pc_bytes_list_short _ (by omega) (by omega)) <|
      parsesChunk_emit_append pc_cat pc_swap_t
  have hLoop :
      ParsesChunk (Emit.emitOps ((List.range 15).flatMap chainStep)).toList
        ((List.range 15).flatMap chainStepParsed) :=
    parsesChunk_emit_flatMap (List.range 15) chainStep chainStepParsed (fun s hs => by
      simp only [List.mem_range] at hs; exact pc_chainStep s (by omega))
  have hPost :
      ParsesChunk
        (Emit.emitOps
          [ op "OP_NIP", op "OP_NIP"
          , op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", op "OP_FROMALTSTACK"
          , op "OP_ROT", op "OP_ADD"
          , .swap, int 3, op "OP_ROLL", op "OP_CAT" ]).toList
        [ .nip, .nip
        , op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", op "OP_FROMALTSTACK"
        , .rot, op "OP_ADD"
        , .swap, .roll 3, op "OP_CAT" ] := by
    exact parsesChunk_emit_append pc_nip_s <|
      parsesChunk_emit_append pc_nip_s <|
      parsesChunk_emit_append pc_fromalt <|
      parsesChunk_emit_append pc_fromalt <|
      parsesChunk_emit_append pc_fromalt <|
      parsesChunk_emit_append pc_fromalt <|
      parsesChunk_emit_append pc_rot_s <|
      parsesChunk_emit_append pc_add <|
      parsesChunk_emit_append pc_swap_t <|
      parsesChunk_emit_append pc_roll3 pc_cat
  exact parsesChunk_emit_append (parsesChunk_emit_append hPre hLoop) hPost

private theorem pc_ltreeNode (height index : Nat) :
    ParsesChunk (Emit.emitOps (ltreeNode height index)).toList (ltreeNodeParsed height index) := by
  unfold ltreeNode ltreeNodeParsed
  have h11 : (be4 height ++ be4 index ++ [0, 0, 0]).length = 11 := by simp [be4]
  exact parsesChunk_emit_append pc_int64 <|
    parsesChunk_emit_append pc_split <|
    parsesChunk_emit_append pc_toalt <|
    parsesChunk_emit_append pc_pick2 <|
    parsesChunk_emit_append (pc_bytes_list_short _ (by omega) (by omega)) <|
    parsesChunk_emit_append pc_cat <|
    parsesChunk_emit_append pc_dup_s <|
    parsesChunk_emit_append pc_bytes1 <|
    parsesChunk_emit_append pc_cat <|
    parsesChunk_emit_append pc_sha256 <|
    parsesChunk_emit_append pc_swap_t <|
    parsesChunk_emit_append pc_dup_s <|
    parsesChunk_emit_append pc_bytes2 <|
    parsesChunk_emit_append pc_cat <|
    parsesChunk_emit_append pc_sha256 <|
    parsesChunk_emit_append pc_swap_t <|
    parsesChunk_emit_append pc_bytes0 <|
    parsesChunk_emit_append pc_cat <|
    parsesChunk_emit_append pc_sha256 <|
    parsesChunk_emit_append pc_toalt <|
    parsesChunk_emit_append pc_cat <|
    parsesChunk_emit_append pc_xor <|
    parsesChunk_emit_append pc_fromalt <|
    parsesChunk_emit_append pc_swap_t <|
    parsesChunk_emit_append pc_cat <|
    parsesChunk_emit_append pc_int0 <|
    parsesChunk_emit_append pc_int31 <|
    parsesChunk_emit_append pc_num2bin <|
    parsesChunk_emit_append (pc_int_small 1 (by decide) (by decide)) <|
    parsesChunk_emit_append pc_cat <|
    parsesChunk_emit_append pc_swap_t <|
    parsesChunk_emit_append pc_cat <|
    parsesChunk_emit_append pc_sha256 <|
    parsesChunk_emit_append pc_cat pc_fromalt

private theorem pc_ltreeLevel (height len : Nat) :
    ParsesChunk (Emit.emitOps (ltreeLevel height len)).toList (ltreeLevelParsed height len) := by
  unfold ltreeLevel ltreeLevelParsed
  apply parsesChunk_emit_append
  · apply parsesChunk_emit_append
    · exact parsesChunk_emit_flatMap (List.range (len / 2)) (ltreeNode height) (ltreeNodeParsed height)
        (fun i _ => pc_ltreeNode height i)
    · by_cases hodd : len % 2 = 1
      · simp only [hodd, ↓reduceIte]; exact pc_cat
      · simp only [hodd, ↓reduceIte]; exact pc_drop_t
  · exact parsesChunk_emit_append pc_op0 pc_swap_t

private theorem pc_ltree_go (height len fuel : Nat) :
    ParsesChunk (Emit.emitOps (ltree.go height len fuel)).toList (ltreeParsed.go height len fuel) := by
  induction fuel generalizing height len with
  | zero =>
      unfold ltree.go ltreeParsed.go
      rw [emitOps_toList_nil]
      exact parsesChunk_nil
  | succ f ih =>
      unfold ltree.go ltreeParsed.go
      by_cases hle : len ≤ 1
      · simp only [hle, ↓reduceIte, emitOps_toList_nil]; exact parsesChunk_nil
      · simp only [hle, ↓reduceIte]
        exact parsesChunk_emit_append (pc_ltreeLevel height len) (ih (height + 1) ((len + 1) / 2))

private theorem pc_ltree : ParsesChunk (Emit.emitOps ltree).toList ltreeParsed :=
  pc_ltree_go 0 LEN 8

private theorem pc_msgByte (b : Nat) :
    ParsesChunk (Emit.emitOps (msgByte b)).toList (msgByteParsed b) := by
  unfold msgByte msgByteParsed
  dsimp only
  have hNib :
      ParsesChunk
        (Emit.emitOps
          [ int 0, int 1, op "OP_NUM2BIN", op "OP_CAT", op "OP_BIN2NUM"
          , op "OP_DUP", int 16, op "OP_DIV", .swap, int 16, op "OP_MOD" ]).toList
        [ int 0, int 1, op "OP_NUM2BIN", op "OP_CAT", op "OP_BIN2NUM"
        , .dup, int 16, op "OP_DIV", .swap, int 16, op "OP_MOD" ] := by
    exact parsesChunk_emit_append pc_int0 <|
      parsesChunk_emit_append (pc_int_small 1 (by decide) (by decide)) <|
      parsesChunk_emit_append pc_num2bin <|
      parsesChunk_emit_append pc_cat <|
      parsesChunk_emit_append pc_bin2num <|
      parsesChunk_emit_append pc_dup_s <|
      parsesChunk_emit_append (pc_int_small 16 (by decide) (by decide)) <|
      parsesChunk_emit_append pc_div <|
      parsesChunk_emit_append pc_swap_t <|
      parsesChunk_emit_append (pc_int_small 16 (by decide) (by decide)) pc_mod
  by_cases hlast : b = N - 1
  · simp only [hlast, ↓reduceIte]
    have hNil : ParsesChunk (Emit.emitOps []).toList [] := by
      rw [emitOps_toList_nil]; exact parsesChunk_nil
    exact parsesChunk_emit_append
      (parsesChunk_emit_append
        (parsesChunk_emit_append
          (parsesChunk_emit_append
            (parsesChunk_emit_append
              (parsesChunk_emit_append hNil hNib)
              pc_toalt)
            (pc_chain (2 * (N - 1))))
          pc_fromalt)
        (pc_chain (2 * (N - 1) + 1)))
      hNil
  · simp only [hlast, ↓reduceIte]
    have hPre :
        ParsesChunk (Emit.emitOps [int 1, op "OP_SPLIT", .swap]).toList
          [int 1, op "OP_SPLIT", .swap] :=
      parsesChunk_emit_append (pc_int_small 1 (by decide) (by decide)) <|
        parsesChunk_emit_append pc_split pc_swap_t
    have hSave :
        ParsesChunk (Emit.emitOps [op "OP_TOALTSTACK", .swap, op "OP_TOALTSTACK"]).toList
          [op "OP_TOALTSTACK", .swap, op "OP_TOALTSTACK"] :=
      parsesChunk_emit_append pc_toalt <| parsesChunk_emit_append pc_swap_t pc_toalt
    have hMid :
        ParsesChunk (Emit.emitOps [op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", .swap, op "OP_TOALTSTACK"]).toList
          [op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", .swap, op "OP_TOALTSTACK"] :=
      parsesChunk_emit_append pc_fromalt <|
        parsesChunk_emit_append pc_fromalt <|
        parsesChunk_emit_append pc_swap_t pc_toalt
    exact parsesChunk_emit_append
      (parsesChunk_emit_append
        (parsesChunk_emit_append
          (parsesChunk_emit_append
            (parsesChunk_emit_append
              (parsesChunk_emit_append hPre hNib)
              hSave)
            (pc_chain (2 * b)))
          hMid)
        (pc_chain (2 * b + 1)))
      pc_fromalt

private theorem pc_checksumChain (c : Nat) :
    ParsesChunk (Emit.emitOps (checksumChain c)).toList (checksumChainParsed c) := by
  unfold checksumChain checksumChainParsed
  have hPre :
      ParsesChunk (Emit.emitOps [op "OP_TOALTSTACK", int 0, op "OP_FROMALTSTACK", op "OP_FROMALTSTACK"]).toList
        [op "OP_TOALTSTACK", int 0, op "OP_FROMALTSTACK", op "OP_FROMALTSTACK"] :=
    parsesChunk_emit_append pc_toalt <|
      parsesChunk_emit_append pc_int0 <|
      parsesChunk_emit_append pc_fromalt pc_fromalt
  exact parsesChunk_emit_append (parsesChunk_emit_append hPre (pc_chain (LEN1 + c)))
    (parsesChunk_emit_append pc_swap_t pc_drop_t)

private theorem pc_wotsPlusBodyOpsTail :
    ParsesChunk (Emit.emitOps wotsPlusBodyOpsTail).toList wotsPlusBodyOpsTailParsed := by
  unfold wotsPlusBodyOpsTail wotsPlusBodyOpsTailParsed
  have hPre :
      ParsesChunk
        (Emit.emitOps
          [ op "OP_SIZE", int N, op "OP_EQUALVERIFY"
          , op "OP_ROT", op "OP_ROT"
          , int N, op "OP_SPLIT"
          , int ADDRESS_BYTES, op "OP_SPLIT"
          , int ADDRESS_BYTES, op "OP_SPLIT"
          , op "OP_TOALTSTACK"
          , int 0, int 32, op "OP_NUM2BIN", int 3, op "OP_ROLL"
          , int 0, int 31, op "OP_NUM2BIN", int 3, op "OP_CAT"
          , .swap, op "OP_CAT"
          , op "OP_ROT", op "OP_OVER", .swap, op "OP_CAT", op "OP_TOALTSTACK"
          , op "OP_ROT", op "OP_CAT"
          , op "OP_2SWAP"
          , op "OP_SIZE", int SIG_BYTES, op "OP_EQUALVERIFY"
          , int 0, op "OP_0", int 3, op "OP_ROLL" ]).toList
        [ op "OP_SIZE", bytes [0x20], op "OP_EQUALVERIFY"
        , .rot, .rot
        , bytes [0x20], op "OP_SPLIT"
        , bytes [0x14], op "OP_SPLIT"
        , bytes [0x14], op "OP_SPLIT"
        , op "OP_TOALTSTACK"
        , int 0, bytes [0x20], op "OP_NUM2BIN", .roll 3
        , int 0, bytes [0x1f], op "OP_NUM2BIN", int 3, op "OP_CAT"
        , .swap, op "OP_CAT"
        , .rot, .over, .swap, op "OP_CAT", op "OP_TOALTSTACK"
        , .rot, op "OP_CAT"
        , op "OP_2SWAP"
        , op "OP_SIZE", bytes [0x60, 0x08], op "OP_EQUALVERIFY"
        , int 0, int 0, .roll 3 ] := by
    exact parsesChunk_emit_append pc_size <|
      parsesChunk_emit_append pc_int32 <|
      parsesChunk_emit_append pc_equalverify <|
      parsesChunk_emit_append pc_rot_s <|
      parsesChunk_emit_append pc_rot_s <|
      parsesChunk_emit_append pc_int32 <|
      parsesChunk_emit_append pc_split <|
      parsesChunk_emit_append pc_int20 <|
      parsesChunk_emit_append pc_split <|
      parsesChunk_emit_append pc_int20 <|
      parsesChunk_emit_append pc_split <|
      parsesChunk_emit_append pc_toalt <|
      parsesChunk_emit_append pc_int0 <|
      parsesChunk_emit_append pc_int32 <|
      parsesChunk_emit_append pc_num2bin <|
      parsesChunk_emit_append pc_roll3 <|
      parsesChunk_emit_append pc_int0 <|
      parsesChunk_emit_append pc_int31 <|
      parsesChunk_emit_append pc_num2bin <|
      parsesChunk_emit_append (pc_int_small 3 (by decide) (by decide)) <|
      parsesChunk_emit_append pc_cat <|
      parsesChunk_emit_append pc_swap_t <|
      parsesChunk_emit_append pc_cat <|
      parsesChunk_emit_append pc_rot_s <|
      parsesChunk_emit_append pc_over_s <|
      parsesChunk_emit_append pc_swap_t <|
      parsesChunk_emit_append pc_cat <|
      parsesChunk_emit_append pc_toalt <|
      parsesChunk_emit_append pc_rot_s <|
      parsesChunk_emit_append pc_cat <|
      parsesChunk_emit_append pc_2swap <|
      parsesChunk_emit_append pc_size <|
      parsesChunk_emit_append pc_int2144 <|
      parsesChunk_emit_append pc_equalverify <|
      parsesChunk_emit_append pc_int0 <|
      parsesChunk_emit_append pc_op0 pc_roll3
  have hMsg := parsesChunk_emit_flatMap (List.range N) msgByte msgByteParsed (fun b _ => pc_msgByte b)
  have hCsumExt :
      ParsesChunk
        (Emit.emitOps
          [ .swap
          , op "OP_DUP", int 16, op "OP_MOD", op "OP_TOALTSTACK"
          , op "OP_DUP", int 16, op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK"
          , int 256, op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK" ]).toList
        [ .swap
        , .dup, int 16, op "OP_MOD", op "OP_TOALTSTACK"
        , .dup, int 16, op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK"
        , bytes [0x00, 0x01], op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK" ] := by
    exact parsesChunk_emit_append pc_swap_t <|
      parsesChunk_emit_append pc_dup_s <|
      parsesChunk_emit_append (pc_int_small 16 (by decide) (by decide)) <|
      parsesChunk_emit_append pc_mod <|
      parsesChunk_emit_append pc_toalt <|
      parsesChunk_emit_append pc_dup_s <|
      parsesChunk_emit_append (pc_int_small 16 (by decide) (by decide)) <|
      parsesChunk_emit_append pc_div <|
      parsesChunk_emit_append (pc_int_small 16 (by decide) (by decide)) <|
      parsesChunk_emit_append pc_mod <|
      parsesChunk_emit_append pc_toalt <|
      parsesChunk_emit_append pc_int256 <|
      parsesChunk_emit_append pc_div <|
      parsesChunk_emit_append (pc_int_small 16 (by decide) (by decide)) <|
      parsesChunk_emit_append pc_mod pc_toalt
  have hCsum := parsesChunk_emit_flatMap (List.range 3) checksumChain checksumChainParsed
    (fun c _ => pc_checksumChain c)
  have hToLtree :
      ParsesChunk
        (Emit.emitOps
          [ .swap, .drop
          , op "OP_ROT", op "OP_ROT", op "OP_2DROP"
          , op "OP_FROMALTSTACK", .swap, op "OP_0", .swap ]).toList
        [ .swap, .drop
        , .rot, .rot, op "OP_2DROP"
        , op "OP_FROMALTSTACK", .swap, int 0, .swap ] := by
    exact parsesChunk_emit_append pc_swap_t <|
      parsesChunk_emit_append pc_drop_t <|
      parsesChunk_emit_append pc_rot_s <|
      parsesChunk_emit_append pc_rot_s <|
      parsesChunk_emit_append pc_2drop <|
      parsesChunk_emit_append pc_fromalt <|
      parsesChunk_emit_append pc_swap_t <|
      parsesChunk_emit_append pc_op0 pc_swap_t
  have hFinal :
      ParsesChunk
        (Emit.emitOps [op "OP_FROMALTSTACK", op "OP_EQUAL", op "OP_NIP", op "OP_NIP"]).toList
        [op "OP_FROMALTSTACK", op "OP_EQUAL", .nip, .nip] := by
    exact parsesChunk_emit_append pc_fromalt <|
      parsesChunk_emit_append pc_equal <|
      parsesChunk_emit_append pc_nip_s pc_nip_s
  exact parsesChunk_emit_append
    (parsesChunk_emit_append
      (parsesChunk_emit_append
        (parsesChunk_emit_append
          (parsesChunk_emit_append
            (parsesChunk_emit_append hPre hMsg)
            hCsumExt)
          hCsum)
        hToLtree)
      pc_ltree)
    hFinal

private theorem pc_wotsPlusBodyOps :
    ParsesChunk (Emit.emitOps WotsPlus.wotsPlusBodyOps).toList wotsPlusBodyOpsParsed := by
  rw [wotsPlusBodyOps_eq_rot_cons_tail]
  exact parsesChunk_emit_append pc_rot_t pc_wotsPlusBodyOpsTail

/-- **Kernel-checked emit→parse round-trip for `WotsPlus.wotsPlusBodyOps`** (zero `native_decide`). -/
theorem parseScript_emitOpsFast_wotsPlusBodyOps :
    Parse.parseScript (Emit.emitOpsFast WotsPlus.wotsPlusBodyOps) = .ok wotsPlusBodyOpsParsed := by
  rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
  exact parseScript_of_parsesChunk _ _ pc_wotsPlusBodyOps

/-- **Kernel-checked emit→parse round-trip for `wotsPlusBodyOpsTail`** (zero `native_decide`). -/
theorem parseScript_emitOpsFast_wotsPlusBodyOpsTail :
    Parse.parseScript (Emit.emitOpsFast wotsPlusBodyOpsTail) = .ok wotsPlusBodyOpsTailParsed := by
  rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
  exact parseScript_of_parsesChunk _ _ pc_wotsPlusBodyOpsTail

/-! ## Section 7: Unconditional operational equivalence (`OpsEquiv`) between parsed and source ops -/

/-- Two op sequences are unconditionally operationally equivalent if `runOps` returns
the exact same `EvalResult StackState` on every `StackState`. -/
def OpsEquiv (a b : List StackOp) : Prop :=
  ∀ s : StackState, runOps a s = runOps b s

private theorem opsEquiv_refl (a : List StackOp) : OpsEquiv a a := fun _ => rfl

private theorem opsEquiv_append {a1 a2 b1 b2 : List StackOp}
    (h1 : OpsEquiv a1 b1) (h2 : OpsEquiv a2 b2) :
    OpsEquiv (a1 ++ a2) (b1 ++ b2) := by
  intro s
  rw [runOps_append, runOps_append, h1 s]
  cases runOps b1 s with
  | error e => rfl
  | ok s' => exact h2 s'

private theorem opsEquiv_flatMap {α : Type} (xs : List α)
    (f g : α → List StackOp) (hf : ∀ x ∈ xs, OpsEquiv (f x) (g x)) :
    OpsEquiv (xs.flatMap f) (xs.flatMap g) := by
  induction xs with
  | nil => exact opsEquiv_refl []
  | cons x xs ih =>
      simp only [List.flatMap_cons]
      exact opsEquiv_append (hf x (by simp)) (ih (fun y hy => hf y (by simp [hy])))

private theorem opsEquiv_ifNone {t1 t2 : List StackOp} (h : OpsEquiv t1 t2) :
    OpsEquiv [.ifOp t1 none] [.ifOp t2 none] := by
  intro s
  rw [runOps.eq_2, runOps.eq_2]
  cases hpop : s.pop? with
  | none => rfl
  | some p =>
      dsimp only
      cases hasb : asBool? p.1 with
      | none => rfl
      | some b =>
          cases b with
          | false => rfl
          | true =>
              dsimp only
              rw [h p.2]

private theorem opsEquiv_stepNonIf (a b : StackOp)
    (ha : ∀ t e, a = .ifOp t e → False) (hb : ∀ t e, b = .ifOp t e → False)
    (hstep : ∀ s, stepNonIf a s = stepNonIf b s) :
    OpsEquiv [a] [b] := by
  intro s
  rw [runOps_cons_nonIf_eq a [] s ha, runOps_cons_nonIf_eq b [] s hb, hstep s]

private theorem oe_dup : OpsEquiv [.dup] [op "OP_DUP"] :=
  opsEquiv_stepNonIf .dup (op "OP_DUP") (by intro _ _ h; cases h) (by intro _ _ h; cases h) (fun _ => rfl)
private theorem oe_over : OpsEquiv [.over] [op "OP_OVER"] :=
  opsEquiv_stepNonIf .over (op "OP_OVER") (by intro _ _ h; cases h) (by intro _ _ h; cases h) (fun _ => rfl)
private theorem oe_rot : OpsEquiv [.rot] [op "OP_ROT"] :=
  opsEquiv_stepNonIf .rot (op "OP_ROT") (by intro _ _ h; cases h) (by intro _ _ h; cases h) (fun _ => rfl)
private theorem oe_nip : OpsEquiv [.nip] [op "OP_NIP"] :=
  opsEquiv_stepNonIf .nip (op "OP_NIP") (by intro _ _ h; cases h) (by intro _ _ h; cases h) (fun _ => rfl)
private theorem oe_op0 : OpsEquiv [int 0] [op "OP_0"] :=
  opsEquiv_stepNonIf (int 0) (op "OP_0") (by intro _ _ h; cases h) (by intro _ _ h; cases h) (fun _ => rfl)

private theorem oe_pick (d : Nat) : OpsEquiv [.pick d] [int d, op "OP_PICK"] := by
  intro s
  rw [runOps_cons_nonIf_eq (.pick d) [] s (by intro _ _ h; cases h)]
  rw [runOps_cons_nonIf_eq (int d) [op "OP_PICK"] s (by intro _ _ h; cases h)]
  change (match applyPick s d with | Except.error e => Except.error e | Except.ok s' => runOps [] s') =
         runOps [op "OP_PICK"] (s.push (.vBigint d))
  rw [runOps_cons_nonIf_eq (op "OP_PICK") [] _ (by intro _ _ h; cases h)]
  have hnn : asNonNegativeNat? (.vBigint d) = some d := by
    simp [asNonNegativeNat?, asInt?, show ¬ ((d : Int) < 0) by omega]
  change _ = (match (match asNonNegativeNat? (.vBigint d) with
                     | some d' => applyPick s d'
                     | none => Except.error (EvalError.typeError "OP_PICK expects non-negative depth")) with
              | Except.error e => Except.error e | Except.ok s' => runOps [] s')
  rw [hnn]

private theorem oe_roll (d : Nat) : OpsEquiv [.roll d] [int d, op "OP_ROLL"] := by
  intro s
  rw [runOps_cons_nonIf_eq (.roll d) [] s (by intro _ _ h; cases h)]
  rw [runOps_cons_nonIf_eq (int d) [op "OP_ROLL"] s (by intro _ _ h; cases h)]
  change (match applyRoll s d with | Except.error e => Except.error e | Except.ok s' => runOps [] s') =
         runOps [op "OP_ROLL"] (s.push (.vBigint d))
  rw [runOps_cons_nonIf_eq (op "OP_ROLL") [] _ (by intro _ _ h; cases h)]
  have hnn : asNonNegativeNat? (.vBigint d) = some d := by
    simp [asNonNegativeNat?, asInt?, show ¬ ((d : Int) < 0) by omega]
  change _ = (match (match asNonNegativeNat? (.vBigint d) with
                     | some d' => applyRoll s d'
                     | none => Except.error (EvalError.typeError "OP_ROLL expects non-negative depth")) with
              | Except.error e => Except.error e | Except.ok s' => runOps [] s')
  rw [hnn]

private def pvToVal : PushVal → Value
  | .bigint i => .vBigint i
  | .bool b   => .vBool b
  | .bytes b  => .vBytes b

private theorem stepNonIf_push_eq (v : PushVal) (s : StackState) :
    stepNonIf (.push v) s = .ok (s.push (pvToVal v)) := by
  cases v <;> rfl

private theorem oe_push_cat (a b : PushVal) (ba : ByteArray)
    (ha : asBytesNum? (pvToVal a) = some ba)
    (hb : asBytesNum? (pvToVal b) = some ba) :
    OpsEquiv [.push a, op "OP_CAT"] [.push b, op "OP_CAT"] := by
  intro s
  rw [runOps_cons_nonIf_eq (.push a) [op "OP_CAT"] s (by intro _ _ h; cases h), stepNonIf_push_eq]
  rw [runOps_cons_nonIf_eq (.push b) [op "OP_CAT"] s (by intro _ _ h; cases h), stepNonIf_push_eq]
  change runOps [op "OP_CAT"] (s.push (pvToVal a)) = runOps [op "OP_CAT"] (s.push (pvToVal b))
  rw [runOps_cons_nonIf_eq (op "OP_CAT") [] _ (by intro _ _ h; cases h)]
  rw [runOps_cons_nonIf_eq (op "OP_CAT") [] _ (by intro _ _ h; cases h)]
  cases s with
  | mk stk alt outs props pre =>
      cases stk with
      | nil =>
          change Except.error (EvalError.unsupported "stack underflow") =
                 Except.error (EvalError.unsupported "stack underflow")
          rfl
      | cons x xs =>
          change (match (match asBytesNum? x, asBytesNum? (pvToVal a) with
                         | some ab, some bb => Except.ok ({ stack := .vBytes (ab ++ bb) :: xs, altstack := alt, outputs := outs, props := props, preimage := pre } : StackState)
                         | _, _ => Except.error (EvalError.typeError "binary bytes op expects two byte values")) with
                  | Except.error e => Except.error e | Except.ok s' => runOps [] s') =
                 (match (match asBytesNum? x, asBytesNum? (pvToVal b) with
                         | some ab, some bb => Except.ok ({ stack := .vBytes (ab ++ bb) :: xs, altstack := alt, outputs := outs, props := props, preimage := pre } : StackState)
                         | _, _ => Except.error (EvalError.typeError "binary bytes op expects two byte values")) with
                  | Except.error e => Except.error e | Except.ok s' => runOps [] s')
          rw [ha, hb]

private theorem oe_cat_byte1 : OpsEquiv [int 1, op "OP_CAT"] [bytes [1], op "OP_CAT"] := by
  apply oe_push_cat (.bigint 1) (.bytes (ByteArray.mk #[1])) (ByteArray.mk #[1])
  · have h1 : encodeMinimalLE 1 = ByteArray.mk #[1] := by
      unfold encodeMinimalLE; dsimp only
      rw [show Int.natAbs 1 = 1 from rfl, absToBytesLE_eq_of_lt256 1 (by decide) (by decide)]; decide
    simp [pvToVal, asBytesNum?, asBytes?, h1]
  · rfl

private theorem oe_cat_byte2 : OpsEquiv [int 2, op "OP_CAT"] [bytes [2], op "OP_CAT"] := by
  apply oe_push_cat (.bigint 2) (.bytes (ByteArray.mk #[2])) (ByteArray.mk #[2])
  · have h2 : encodeMinimalLE 2 = ByteArray.mk #[2] := by
      unfold encodeMinimalLE; dsimp only
      rw [show Int.natAbs 2 = 2 from rfl, absToBytesLE_eq_of_lt256 2 (by decide) (by decide)]; decide
    simp [pvToVal, asBytesNum?, asBytes?, h2]
  · rfl

private theorem oe_push_split (bs : ByteArray) (n : Nat)
    (hdec : decodeMinimalLE bs = (n : Int)) :
    OpsEquiv [.push (.bytes bs), op "OP_SPLIT"] [int n, op "OP_SPLIT"] := by
  intro s
  rw [runOps_cons_nonIf_eq (.push (.bytes bs)) [op "OP_SPLIT"] s (by intro _ _ h; cases h)]
  rw [runOps_cons_nonIf_eq (int n) [op "OP_SPLIT"] s (by intro _ _ h; cases h)]
  change runOps [op "OP_SPLIT"] (s.push (.vBytes bs)) = runOps [op "OP_SPLIT"] (s.push (.vBigint n))
  rw [runOps_cons_nonIf_eq (op "OP_SPLIT") [] _ (by intro _ _ h; cases h)]
  rw [runOps_cons_nonIf_eq (op "OP_SPLIT") [] _ (by intro _ _ h; cases h)]
  cases s with
  | mk stk alt outs props pre =>
      cases stk with
      | nil =>
          change Except.error (EvalError.unsupported "stack underflow") =
                 Except.error (EvalError.unsupported "stack underflow")
          rfl
      | cons x xs =>
          have ha : asNonNegativeNatNum? (.vBytes bs) = some n := by
            simp [asNonNegativeNatNum?, asNum?, hdec, show ¬ ((n : Int) < 0) by omega]
          have hb : asNonNegativeNatNum? (.vBigint n) = some n := by
            simp [asNonNegativeNatNum?, asNum?, asInt?, show ¬ ((n : Int) < 0) by omega]
          change (match (match asBytesNum? x, asNonNegativeNatNum? (.vBytes bs) with
                         | some bs', some i =>
                             if i > bs'.size then Except.error (EvalError.unsupported "OP_SPLIT: index past end")
                             else Except.ok ({ stack := .vBytes (bs'.extract i bs'.size) :: .vBytes (bs'.extract 0 i) :: xs, altstack := alt, outputs := outs, props := props, preimage := pre } : StackState)
                         | _, _ => Except.error (EvalError.typeError "OP_SPLIT expects bytes and non-negative index")) with
                  | Except.error e => Except.error e | Except.ok s' => runOps [] s') =
                 (match (match asBytesNum? x, asNonNegativeNatNum? (.vBigint n) with
                         | some bs', some i =>
                             if i > bs'.size then Except.error (EvalError.unsupported "OP_SPLIT: index past end")
                             else Except.ok ({ stack := .vBytes (bs'.extract i bs'.size) :: .vBytes (bs'.extract 0 i) :: xs, altstack := alt, outputs := outs, props := props, preimage := pre } : StackState)
                         | _, _ => Except.error (EvalError.typeError "OP_SPLIT expects bytes and non-negative index")) with
                  | Except.error e => Except.error e | Except.ok s' => runOps [] s')
          rw [ha, hb]

private theorem oe_push_num2bin (bs : ByteArray) (n : Nat)
    (hdec : decodeMinimalLE bs = (n : Int)) :
    OpsEquiv [.push (.bytes bs), op "OP_NUM2BIN"] [int n, op "OP_NUM2BIN"] := by
  intro s
  rw [runOps_cons_nonIf_eq (.push (.bytes bs)) [op "OP_NUM2BIN"] s (by intro _ _ h; cases h)]
  rw [runOps_cons_nonIf_eq (int n) [op "OP_NUM2BIN"] s (by intro _ _ h; cases h)]
  change runOps [op "OP_NUM2BIN"] (s.push (.vBytes bs)) = runOps [op "OP_NUM2BIN"] (s.push (.vBigint n))
  rw [runOps_cons_nonIf_eq (op "OP_NUM2BIN") [] _ (by intro _ _ h; cases h)]
  rw [runOps_cons_nonIf_eq (op "OP_NUM2BIN") [] _ (by intro _ _ h; cases h)]
  cases s with
  | mk stk alt outs props pre =>
      cases stk with
      | nil =>
          change Except.error (EvalError.unsupported "stack underflow") =
                 Except.error (EvalError.unsupported "stack underflow")
          rfl
      | cons x xs =>
          have ha : asNum? (.vBytes bs) = some (n : Int) := by simp [asNum?, hdec]
          have hb : asNum? (.vBigint n) = some (n : Int) := rfl
          let s' : StackState := { stack := xs, altstack := alt, outputs := outs, props := props, preimage := pre }
          have hstep :
              stepNonIf (op "OP_NUM2BIN")
                (({ stack := x :: xs, altstack := alt, outputs := outs, props := props, preimage := pre } : StackState).push (.vBytes bs)) =
              stepNonIf (op "OP_NUM2BIN")
                (({ stack := x :: xs, altstack := alt, outputs := outs, props := props, preimage := pre } : StackState).push (.vBigint n)) := by
            change
              (match asNum? x, asNum? (.vBytes bs) with
               | some v, some target =>
                   if target < 0 then Except.error (EvalError.typeError "OP_NUM2BIN expects non-negative size")
                   else match num2binEncode? v target.toNat with
                        | some encoded => Except.ok (s'.push (.vBytes encoded))
                        | none => Except.error (EvalError.unsupported "OP_NUM2BIN: value does not fit target size")
               | _, _ => Except.error (EvalError.typeError "OP_NUM2BIN expects int value and size")) =
              (match asNum? x, asNum? (.vBigint n) with
               | some v, some target =>
                   if target < 0 then Except.error (EvalError.typeError "OP_NUM2BIN expects non-negative size")
                   else match num2binEncode? v target.toNat with
                        | some encoded => Except.ok (s'.push (.vBytes encoded))
                        | none => Except.error (EvalError.unsupported "OP_NUM2BIN: value does not fit target size")
               | _, _ => Except.error (EvalError.typeError "OP_NUM2BIN expects int value and size"))
            rw [ha, hb]
          rw [hstep]

private theorem oe_push_div (bs : ByteArray) (n : Int)
    (hdec : decodeMinimalLE bs = n) :
    OpsEquiv [.push (.bytes bs), op "OP_DIV"] [int n, op "OP_DIV"] := by
  intro s
  rw [runOps_cons_nonIf_eq (.push (.bytes bs)) [op "OP_DIV"] s (by intro _ _ h; cases h)]
  rw [runOps_cons_nonIf_eq (int n) [op "OP_DIV"] s (by intro _ _ h; cases h)]
  change runOps [op "OP_DIV"] (s.push (.vBytes bs)) = runOps [op "OP_DIV"] (s.push (.vBigint n))
  rw [runOps_cons_nonIf_eq (op "OP_DIV") [] _ (by intro _ _ h; cases h)]
  rw [runOps_cons_nonIf_eq (op "OP_DIV") [] _ (by intro _ _ h; cases h)]
  cases s with
  | mk stk alt outs props pre =>
      cases stk with
      | nil =>
          change Except.error (EvalError.unsupported "stack underflow") =
                 Except.error (EvalError.unsupported "stack underflow")
          rfl
      | cons x xs =>
          have ha : asNum? (.vBytes bs) = some n := by simp [asNum?, hdec]
          have hb : asNum? (.vBigint n) = some n := rfl
          change (match (match asNum? x, asNum? (.vBytes bs) with
                         | some ai, some bi =>
                             if bi == 0 then Except.error EvalError.divByZero
                             else Except.ok ({ stack := .vBigint (Int.tdiv ai bi) :: xs, altstack := alt, outputs := outs, props := props, preimage := pre } : StackState)
                         | _, _ => Except.error (EvalError.typeError "OP_DIV expects ints")) with
                  | Except.error e => Except.error e | Except.ok s' => runOps [] s') =
                 (match (match asNum? x, asNum? (.vBigint n) with
                         | some ai, some bi =>
                             if bi == 0 then Except.error EvalError.divByZero
                             else Except.ok ({ stack := .vBigint (Int.tdiv ai bi) :: xs, altstack := alt, outputs := outs, props := props, preimage := pre } : StackState)
                         | _, _ => Except.error (EvalError.typeError "OP_DIV expects ints")) with
                  | Except.error e => Except.error e | Except.ok s' => runOps [] s')
          rw [ha, hb]

private theorem oe_size_equalverify (bs : ByteArray) (target : Nat)
    (hNe0 : bs.toList ≠ [])
    (hTarget : target ≠ 0)
    (hIff : ∀ n : Nat, (encodeMinimalLE (n : Int)).toList = bs.toList ↔ n = target) :
    OpsEquiv [op "OP_SIZE", .push (.bytes bs), op "OP_EQUALVERIFY"]
             [op "OP_SIZE", int target, op "OP_EQUALVERIFY"] := by
  intro s
  have hAfterSize : ∀ (n : Nat) (s' : StackState),
      runOps [.push (.bytes bs), op "OP_EQUALVERIFY"] (s'.push (.vBigint n)) =
      runOps [int target, op "OP_EQUALVERIFY"] (s'.push (.vBigint n)) := by
    intro n s'
    rw [runOps_cons_nonIf_eq (.push (.bytes bs)) [op "OP_EQUALVERIFY"] _ (by intro _ _ h; cases h)]
    rw [runOps_cons_nonIf_eq (int target) [op "OP_EQUALVERIFY"] _ (by intro _ _ h; cases h)]
    change runOps [op "OP_EQUALVERIFY"] ((s'.push (.vBigint n)).push (.vBytes bs)) =
           runOps [op "OP_EQUALVERIFY"] ((s'.push (.vBigint n)).push (.vBigint target))
    rw [runOps_cons_nonIf_eq (op "OP_EQUALVERIFY") [] _ (by intro _ _ h; cases h)]
    rw [runOps_cons_nonIf_eq (op "OP_EQUALVERIFY") [] _ (by intro _ _ h; cases h)]
    have hstep : stepNonIf (op "OP_EQUALVERIFY") ((s'.push (.vBigint n)).push (.vBytes bs)) =
                 stepNonIf (op "OP_EQUALVERIFY") ((s'.push (.vBigint n)).push (.vBigint target)) := by
      by_cases hn0 : n = 0
      · subst hn0
        rw [show ((0 : Nat) : Int) = 0 from rfl]
        have hEmp : ByteArray.empty.toList = [] := by
          rw [WotsPlusSpec.toList_eq_data_toList]; rfl
        have hL : stepNonIf (op "OP_EQUALVERIFY") ((s'.push (.vBigint 0)).push (.vBytes bs)) =
            .error .assertFailed := by
          change (if decide (ByteArray.empty.toList = bs.toList) then Except.ok s'
                  else Except.error EvalError.assertFailed) = _
          rw [hEmp]
          have hne : ¬ ([] = bs.toList) := fun hc => hNe0 hc.symm
          simp [hne]
        have hR : stepNonIf (op "OP_EQUALVERIFY") ((s'.push (.vBigint 0)).push (.vBigint target)) =
            .error .assertFailed := by
          change (if (match asBytes? (.vBigint 0), asBytes? (.vBigint target) with
                      | some ab, some bb => decide (ab.toList = bb.toList)
                      | _, _ => decide ((0 : Int) = (target : Int))) then Except.ok s'
                  else Except.error EvalError.assertFailed) = _
          have htn0 : ((target : Nat) : Int) ≠ 0 := by omega
          rw [asBytes?_vBigint_ne_zero htn0]
          simp [show ¬ ((0 : Int) = (target : Int)) by omega]
        rw [hL, hR]
      · have hL : stepNonIf (op "OP_EQUALVERIFY") ((s'.push (.vBigint n)).push (.vBytes bs)) =
            if decide ((encodeMinimalLE (n : Int)).toList = bs.toList) then .ok s' else .error .assertFailed := by
          change (if (match asBytes? (.vBigint n), asBytes? (.vBytes bs) with
                      | some ab, some bb => decide (ab.toList = bb.toList)
                      | _, _ =>
                          match asInt? (.vBigint n), asInt? (.vBytes bs) with
                          | some ai, some bi => decide (ai = bi)
                          | _, _ =>
                              match asInt? (.vBigint n), asBytes? (.vBytes bs) with
                              | some ai, some bb => decide ((encodeMinimalLE ai).toList = bb.toList)
                              | _, _ => false) then Except.ok s'
                  else Except.error EvalError.assertFailed) = _
          rw [asBytes?_vBigint_ne_zero (by omega)]
          rfl
        have hR : stepNonIf (op "OP_EQUALVERIFY") ((s'.push (.vBigint n)).push (.vBigint target)) =
            if decide ((n : Int) = (target : Int)) then .ok s' else .error .assertFailed := by
          change (if (match asBytes? (.vBigint n), asBytes? (.vBigint target) with
                      | some ab, some bb => decide (ab.toList = bb.toList)
                      | _, _ => decide ((n : Int) = (target : Int))) then Except.ok s'
                  else Except.error EvalError.assertFailed) = _
          rw [asBytes?_vBigint_ne_zero (by omega)]
        rw [hL, hR]
        have hEqBool : decide ((encodeMinimalLE (n : Int)).toList = bs.toList) =
                       decide ((n : Int) = (target : Int)) := by
          by_cases hnt : n = target
          · subst hnt
            have h1 := (hIff n).mpr rfl
            simp [h1]
          · have h1 : (encodeMinimalLE (n : Int)).toList ≠ bs.toList := fun hc => hnt ((hIff n).mp hc)
            have h2 : (n : Int) ≠ (target : Int) := by omega
            simp [h1, h2]
        rw [hEqBool]
    rw [hstep]
  rw [runOps_cons_nonIf_eq (op "OP_SIZE") _ s (by intro _ _ h; cases h)]
  rw [runOps_cons_nonIf_eq (op "OP_SIZE") _ s (by intro _ _ h; cases h)]
  cases s with
  | mk stk alt outs props pre =>
      cases stk with
      | nil => rfl
      | cons v vs =>
          cases v with
          | vBytes b => exact hAfterSize b.size _
          | vOpaque b => exact hAfterSize b.size _
          | vBigint i =>
              let s0 : StackState := { stack := .vBigint i :: vs, altstack := alt, outputs := outs, props := props, preimage := pre }
              have hsz : stepNonIf (op "OP_SIZE") s0 =
                  .ok (s0.push (.vBigint (encodeMinimalLE i).size)) := by
                by_cases hi0 : i = 0
                · subst hi0; rfl
                · change (match asBytesNum? (.vBigint i) with
                          | some bs => Except.ok (s0.push (.vBigint bs.size))
                          | none => Except.error (EvalError.typeError "OP_SIZE: not bytes")) = _
                  simp [asBytesNum?, asBytes?_vBigint_ne_zero hi0]
              rw [hsz]
              exact hAfterSize (encodeMinimalLE i).size s0
          | vBool b => cases b <;> exact hAfterSize _ _
          | vThis => rfl

private theorem oe_chainStep (step : Nat) :
    OpsEquiv (chainStepParsed step) (chainStep step) := by
  unfold chainStepParsed chainStep
  apply opsEquiv_append
  · apply opsEquiv_append (oe_pick 2) (opsEquiv_refl _)
  · apply opsEquiv_ifNone
    exact opsEquiv_append oe_over <|
      opsEquiv_append (opsEquiv_refl [bytes (be4 step ++ [0, 0, 0]), op "OP_CAT"]) <|
      opsEquiv_append oe_dup <|
      opsEquiv_append (opsEquiv_refl [bytes [0], op "OP_CAT", op "OP_SHA256", .swap]) <|
      opsEquiv_append oe_cat_byte1 <|
      opsEquiv_append (opsEquiv_refl [op "OP_SHA256"]) <|
      opsEquiv_append oe_rot <|
      opsEquiv_append (opsEquiv_refl [op "OP_XOR", op "OP_CAT"]) <|
      opsEquiv_append (oe_pick 4) (opsEquiv_refl [.swap, op "OP_CAT", op "OP_SHA256"])

private theorem oe_chain (chainIndex : Nat) :
    OpsEquiv (chainParsed chainIndex) (chain chainIndex) := by
  unfold chainParsed chain
  have hPre :
      OpsEquiv
        [ .dup, int 15, .swap, op "OP_SUB", op "OP_TOALTSTACK"
        , .swap, op "OP_TOALTSTACK"
        , .swap, op "OP_TOALTSTACK"
        , .swap, bytes [0x20], op "OP_SPLIT", op "OP_TOALTSTACK"
        , .pick 2, bytes (be4 chainIndex), op "OP_CAT", .swap ]
        [ op "OP_DUP", int 15, .swap, op "OP_SUB", op "OP_TOALTSTACK"
        , .swap, op "OP_TOALTSTACK"
        , .swap, op "OP_TOALTSTACK"
        , .swap, int N, op "OP_SPLIT", op "OP_TOALTSTACK"
        , int 2, op "OP_PICK", bytes (be4 chainIndex), op "OP_CAT", .swap ] :=
    opsEquiv_append oe_dup <|
      opsEquiv_append (opsEquiv_refl [int 15, .swap, op "OP_SUB", op "OP_TOALTSTACK", .swap, op "OP_TOALTSTACK", .swap, op "OP_TOALTSTACK", .swap]) <|
      opsEquiv_append (oe_push_split (ByteArray.mk #[0x20]) 32 (by unfold decodeMinimalLE; rw [WotsPlusSpec.toList_eq_data_toList]; decide)) <|
      opsEquiv_append (opsEquiv_refl [op "OP_TOALTSTACK"]) <|
      opsEquiv_append (oe_pick 2) (opsEquiv_refl [bytes (be4 chainIndex), op "OP_CAT", .swap])
  have hLoop := opsEquiv_flatMap (List.range 15) chainStepParsed chainStep (fun s _ => oe_chainStep s)
  have hPost :
      OpsEquiv
        [ .nip, .nip
        , op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", op "OP_FROMALTSTACK"
        , .rot, op "OP_ADD"
        , .swap, .roll 3, op "OP_CAT" ]
        [ op "OP_NIP", op "OP_NIP"
        , op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", op "OP_FROMALTSTACK"
        , op "OP_ROT", op "OP_ADD"
        , .swap, int 3, op "OP_ROLL", op "OP_CAT" ] :=
    opsEquiv_append oe_nip <|
      opsEquiv_append oe_nip <|
      opsEquiv_append (opsEquiv_refl [op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", op "OP_FROMALTSTACK"]) <|
      opsEquiv_append oe_rot <|
      opsEquiv_append (opsEquiv_refl [op "OP_ADD", .swap]) <|
      opsEquiv_append (oe_roll 3) (opsEquiv_refl [op "OP_CAT"])
  exact opsEquiv_append (opsEquiv_append hPre hLoop) hPost

private theorem oe_ltreeNode (height index : Nat) :
    OpsEquiv (ltreeNodeParsed height index) (ltreeNode height index) := by
  unfold ltreeNodeParsed ltreeNode
  exact opsEquiv_append (oe_push_split (ByteArray.mk #[0x40]) 64 (by unfold decodeMinimalLE; rw [WotsPlusSpec.toList_eq_data_toList]; decide)) <|
    opsEquiv_append (opsEquiv_refl [op "OP_TOALTSTACK"]) <|
    opsEquiv_append (oe_pick 2) <|
    opsEquiv_append (opsEquiv_refl [bytes (be4 height ++ be4 index ++ [0, 0, 0]), op "OP_CAT"]) <|
    opsEquiv_append oe_dup <|
    opsEquiv_append oe_cat_byte1 <|
    opsEquiv_append (opsEquiv_refl [op "OP_SHA256", .swap]) <|
    opsEquiv_append oe_dup <|
    opsEquiv_append oe_cat_byte2 <|
    opsEquiv_append (opsEquiv_refl [op "OP_SHA256", .swap, bytes [0], op "OP_CAT", op "OP_SHA256",
      op "OP_TOALTSTACK", op "OP_CAT", op "OP_XOR", op "OP_FROMALTSTACK", .swap, op "OP_CAT", int 0]) <|
    opsEquiv_append (oe_push_num2bin (ByteArray.mk #[0x1f]) 31 (by unfold decodeMinimalLE; rw [WotsPlusSpec.toList_eq_data_toList]; decide))
      (opsEquiv_refl [int 1, op "OP_CAT", .swap, op "OP_CAT", op "OP_SHA256", op "OP_CAT", op "OP_FROMALTSTACK"])

private theorem oe_ltreeLevel (height len : Nat) :
    OpsEquiv (ltreeLevelParsed height len) (ltreeLevel height len) := by
  unfold ltreeLevelParsed ltreeLevel
  exact opsEquiv_append
    (opsEquiv_append
      (opsEquiv_flatMap (List.range (len / 2)) (ltreeNodeParsed height) (ltreeNode height)
        (fun i _ => oe_ltreeNode height i))
      (opsEquiv_refl _))
    (opsEquiv_append oe_op0 (opsEquiv_refl [.swap]))

private theorem oe_ltree_go (height len fuel : Nat) :
    OpsEquiv (ltreeParsed.go height len fuel) (ltree.go height len fuel) := by
  induction fuel generalizing height len with
  | zero => exact opsEquiv_refl []
  | succ f ih =>
      unfold ltreeParsed.go ltree.go
      split
      · exact opsEquiv_refl []
      · exact opsEquiv_append (oe_ltreeLevel height len) (ih (height + 1) ((len + 1) / 2))

private theorem oe_ltree : OpsEquiv ltreeParsed ltree := oe_ltree_go 0 LEN 8

private theorem oe_msgByte (b : Nat) : OpsEquiv (msgByteParsed b) (msgByte b) := by
  unfold msgByteParsed msgByte
  dsimp only
  have hNib :
      OpsEquiv
        [ int 0, int 1, op "OP_NUM2BIN", op "OP_CAT", op "OP_BIN2NUM"
        , .dup, int 16, op "OP_DIV", .swap, int 16, op "OP_MOD" ]
        [ int 0, int 1, op "OP_NUM2BIN", op "OP_CAT", op "OP_BIN2NUM"
        , op "OP_DUP", int 16, op "OP_DIV", .swap, int 16, op "OP_MOD" ] :=
    opsEquiv_append (opsEquiv_refl [int 0, int 1, op "OP_NUM2BIN", op "OP_CAT", op "OP_BIN2NUM"]) <|
      opsEquiv_append oe_dup (opsEquiv_refl [int 16, op "OP_DIV", .swap, int 16, op "OP_MOD"])
  exact opsEquiv_append
    (opsEquiv_append
      (opsEquiv_append
        (opsEquiv_append
          (opsEquiv_append
            (opsEquiv_append (opsEquiv_refl _) hNib)
            (opsEquiv_refl _))
          (oe_chain (2 * b)))
        (opsEquiv_refl _))
      (oe_chain (2 * b + 1)))
    (opsEquiv_refl _)

private theorem oe_checksumChain (c : Nat) : OpsEquiv (checksumChainParsed c) (checksumChain c) := by
  unfold checksumChainParsed checksumChain
  exact opsEquiv_append
    (opsEquiv_append (opsEquiv_refl _) (oe_chain (LEN1 + c)))
    (opsEquiv_refl _)

theorem oe_wotsPlusBodyOpsTail : OpsEquiv wotsPlusBodyOpsTailParsed wotsPlusBodyOpsTail := by
  unfold wotsPlusBodyOpsTailParsed wotsPlusBodyOpsTail
  have hPre :
      OpsEquiv
        [ op "OP_SIZE", bytes [0x20], op "OP_EQUALVERIFY"
        , .rot, .rot
        , bytes [0x20], op "OP_SPLIT"
        , bytes [0x14], op "OP_SPLIT"
        , bytes [0x14], op "OP_SPLIT"
        , op "OP_TOALTSTACK"
        , int 0, bytes [0x20], op "OP_NUM2BIN", .roll 3
        , int 0, bytes [0x1f], op "OP_NUM2BIN", int 3, op "OP_CAT"
        , .swap, op "OP_CAT"
        , .rot, .over, .swap, op "OP_CAT", op "OP_TOALTSTACK"
        , .rot, op "OP_CAT"
        , op "OP_2SWAP"
        , op "OP_SIZE", bytes [0x60, 0x08], op "OP_EQUALVERIFY"
        , int 0, int 0, .roll 3 ]
        [ op "OP_SIZE", int N, op "OP_EQUALVERIFY"
        , op "OP_ROT", op "OP_ROT"
        , int N, op "OP_SPLIT"
        , int ADDRESS_BYTES, op "OP_SPLIT"
        , int ADDRESS_BYTES, op "OP_SPLIT"
        , op "OP_TOALTSTACK"
        , int 0, int 32, op "OP_NUM2BIN", int 3, op "OP_ROLL"
        , int 0, int 31, op "OP_NUM2BIN", int 3, op "OP_CAT"
        , .swap, op "OP_CAT"
        , op "OP_ROT", op "OP_OVER", .swap, op "OP_CAT", op "OP_TOALTSTACK"
        , op "OP_ROT", op "OP_CAT"
        , op "OP_2SWAP"
        , op "OP_SIZE", int SIG_BYTES, op "OP_EQUALVERIFY"
        , int 0, op "OP_0", int 3, op "OP_ROLL" ] :=
    opsEquiv_append (oe_size_equalverify (ByteArray.mk #[0x20]) 32 (by rw [ba_mk_toList [0x20]]; decide) (by decide)
        (fun n => by rw [ba_mk_toList [0x20]]; exact encodeMinimalLE_nat_eq_32 n)) <|
      opsEquiv_append oe_rot <|
      opsEquiv_append oe_rot <|
      opsEquiv_append (oe_push_split (ByteArray.mk #[0x20]) 32 (by unfold decodeMinimalLE; rw [WotsPlusSpec.toList_eq_data_toList]; decide)) <|
      opsEquiv_append (oe_push_split (ByteArray.mk #[0x14]) 20 (by unfold decodeMinimalLE; rw [WotsPlusSpec.toList_eq_data_toList]; decide)) <|
      opsEquiv_append (oe_push_split (ByteArray.mk #[0x14]) 20 (by unfold decodeMinimalLE; rw [WotsPlusSpec.toList_eq_data_toList]; decide)) <|
      opsEquiv_append (opsEquiv_refl [op "OP_TOALTSTACK", int 0]) <|
      opsEquiv_append (oe_push_num2bin (ByteArray.mk #[0x20]) 32 (by unfold decodeMinimalLE; rw [WotsPlusSpec.toList_eq_data_toList]; decide)) <|
      opsEquiv_append (oe_roll 3) <|
      opsEquiv_append (opsEquiv_refl [int 0]) <|
      opsEquiv_append (oe_push_num2bin (ByteArray.mk #[0x1f]) 31 (by unfold decodeMinimalLE; rw [WotsPlusSpec.toList_eq_data_toList]; decide)) <|
      opsEquiv_append (opsEquiv_refl [int 3, op "OP_CAT", .swap, op "OP_CAT"]) <|
      opsEquiv_append oe_rot <|
      opsEquiv_append oe_over <|
      opsEquiv_append (opsEquiv_refl [.swap, op "OP_CAT", op "OP_TOALTSTACK"]) <|
      opsEquiv_append oe_rot <|
      opsEquiv_append (opsEquiv_refl [op "OP_CAT", op "OP_2SWAP"]) <|
      opsEquiv_append (oe_size_equalverify (ByteArray.mk #[0x60, 0x08]) 2144 (by rw [ba_mk_toList [0x60, 0x08]]; decide) (by decide)
        (fun n => by rw [ba_mk_toList [0x60, 0x08]]; exact encodeMinimalLE_nat_eq_2144 n)) <|
      opsEquiv_append (opsEquiv_refl [int 0]) <|
      opsEquiv_append oe_op0 (oe_roll 3)
  have hMsg := opsEquiv_flatMap (List.range N) msgByteParsed msgByte (fun b _ => oe_msgByte b)
  have hCsumExt :
      OpsEquiv
        [ .swap
        , .dup, int 16, op "OP_MOD", op "OP_TOALTSTACK"
        , .dup, int 16, op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK"
        , bytes [0x00, 0x01], op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK" ]
        [ .swap
        , op "OP_DUP", int 16, op "OP_MOD", op "OP_TOALTSTACK"
        , op "OP_DUP", int 16, op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK"
        , int 256, op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK" ] :=
    opsEquiv_append (opsEquiv_refl [.swap]) <|
      opsEquiv_append oe_dup <|
      opsEquiv_append (opsEquiv_refl [int 16, op "OP_MOD", op "OP_TOALTSTACK"]) <|
      opsEquiv_append oe_dup <|
      opsEquiv_append (opsEquiv_refl [int 16, op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK"]) <|
      opsEquiv_append (oe_push_div (ByteArray.mk #[0x00, 0x01]) 256 (by unfold decodeMinimalLE; rw [WotsPlusSpec.toList_eq_data_toList]; decide))
        (opsEquiv_refl [int 16, op "OP_MOD", op "OP_TOALTSTACK"])
  have hCsum := opsEquiv_flatMap (List.range 3) checksumChainParsed checksumChain (fun c _ => oe_checksumChain c)
  have hToLtree :
      OpsEquiv
        [ .swap, .drop
        , .rot, .rot, op "OP_2DROP"
        , op "OP_FROMALTSTACK", .swap, int 0, .swap ]
        [ .swap, .drop
        , op "OP_ROT", op "OP_ROT", op "OP_2DROP"
        , op "OP_FROMALTSTACK", .swap, op "OP_0", .swap ] :=
    opsEquiv_append (opsEquiv_refl [.swap, .drop]) <|
      opsEquiv_append oe_rot <|
      opsEquiv_append oe_rot <|
      opsEquiv_append (opsEquiv_refl [op "OP_2DROP", op "OP_FROMALTSTACK", .swap]) <|
      opsEquiv_append oe_op0 (opsEquiv_refl [.swap])
  have hFinal :
      OpsEquiv [op "OP_FROMALTSTACK", op "OP_EQUAL", .nip, .nip]
               [op "OP_FROMALTSTACK", op "OP_EQUAL", op "OP_NIP", op "OP_NIP"] :=
    opsEquiv_append (opsEquiv_refl [op "OP_FROMALTSTACK", op "OP_EQUAL"]) <|
      opsEquiv_append oe_nip oe_nip
  exact opsEquiv_append
    (opsEquiv_append
      (opsEquiv_append
        (opsEquiv_append
          (opsEquiv_append
            (opsEquiv_append hPre hMsg)
            hCsumExt)
          hCsum)
        hToLtree)
      oe_ltree)
    hFinal

theorem oe_wotsPlusBodyOps : OpsEquiv wotsPlusBodyOpsParsed WotsPlus.wotsPlusBodyOps := by
  rw [wotsPlusBodyOps_eq_rot_cons_tail]
  exact opsEquiv_append (opsEquiv_refl [.rot]) oe_wotsPlusBodyOpsTail

/-! ## Section 8: Wire-bytecode theorems for `WotsPlus.wotsPlusBodyOps` -/

/-- **Unconditional wire-bytecode equivalence for `WotsPlus.wotsPlusBodyOps`:**
Parsing and executing the emitted wire bytes of `wotsPlusBodyOps` produces the
exact same `EvalResult StackState` as executing `wotsPlusBodyOps` directly, for
**every** `StackState` (valid, malformed, non-bytes, or underflowing). -/
theorem runParsedBytes_wotsPlusBodyOps_eq (s : StackState) :
    runParsedBytes (Emit.emitOpsFast WotsPlus.wotsPlusBodyOps) s =
      runOps WotsPlus.wotsPlusBodyOps s := by
  unfold runParsedBytes
  rw [parseScript_emitOpsFast_wotsPlusBodyOps]
  exact oe_wotsPlusBodyOps s

/-- **Unconditional wire-bytecode equivalence for `wotsPlusBodyOpsTail`.** -/
theorem runParsedBytes_wotsPlusBodyOpsTail_eq (s : StackState) :
    runParsedBytes (Emit.emitOpsFast wotsPlusBodyOpsTail) s =
      runOps wotsPlusBodyOpsTail s := by
  unfold runParsedBytes
  rw [parseScript_emitOpsFast_wotsPlusBodyOpsTail]
  exact oe_wotsPlusBodyOpsTail s

/-- **Deployed-bytecode total soundness & completeness of `verifyWOTSPlus`:**
For ALL `msg`, `sig`, `pubkey : ByteArray`, ALL extra stack items `tail`, and ALL `alt`:
consensus acceptance of the emitted+parsed wire bytes equals `WotsPlusSpec.verifyWOTSPlus`. -/
theorem runParsedBytes_wotsPlusBodyOps_scriptAccepts_eq
    (hSha32 : ∀ b, (sha256 b).size = 32)
    (msg sig pubkey : ByteArray) (tail alt : List Value) :
    scriptAccepts
      (runParsedBytes (Emit.emitOpsFast WotsPlus.wotsPlusBodyOps)
        { stack := .vBytes pubkey :: .vBytes sig :: .vBytes msg :: tail
        , altstack := alt }) =
      WotsPlusSpec.verifyWOTSPlus sha256 msg sig pubkey := by
  rw [runParsedBytes_wotsPlusBodyOps_eq]
  exact wotsPlusBodyOps_scriptAccepts_eq hSha32 msg sig pubkey tail alt

/-- **Deployed-bytecode stack-underflow safety for `verifyWOTSPlus`:**
Any stack with fewer than 3 elements is unconditionally rejected by the wire bytes. -/
theorem runParsedBytes_wotsPlusBodyOps_underflow_rejects
    (stk alt : List Value) (hShort : stk.length < 3) :
    scriptAccepts
      (runParsedBytes (Emit.emitOpsFast WotsPlus.wotsPlusBodyOps)
        { stack := stk, altstack := alt }) = false := by
  rw [runParsedBytes_wotsPlusBodyOps_eq]
  exact wotsPlusBodyOps_underflow_rejects stk alt hShort

/-! ## Section 9: Full `PostQuantumWOTSPlusWallet` deployed-bytecode E2E theorem

Matches `conformance/tests/post-quantum-wots-plus/expected-ir.json` and
`expected-script.hex` with constructor properties `ecdsaPubKeyHash` (20-byte `Addr`)
and `wotsPubKeyHash` (32-byte `Sha256`) deployed into the locking script. -/

/-- Exact `PostQuantumWOTSPlusWallet` ANF program with constructor arguments
baked into `initialValue` (identical to `expected-ir.json` with deploy-time
constructor substitution applied). -/
def postQuantumWOTSPlusWalletProg (ecdsaPubKeyHash wotsPubKeyHash : ByteArray) : ANFProgram :=
  { contractName := "PostQuantumWOTSPlusWallet"
  , properties :=
      [ { name := "ecdsaPubKeyHash", type := .addr, readonly := true
        , initialValue := some (.bytes ecdsaPubKeyHash) }
      , { name := "wotsPubKeyHash", type := .byteString, readonly := true
        , initialValue := some (.bytes wotsPubKeyHash) } ]
  , methods :=
      [ { name := "constructor"
        , params :=
            [ { name := "ecdsaPubKeyHash", type := .addr }
            , { name := "wotsPubKeyHash", type := .byteString } ]
        , body :=
            [ ANFBinding.mk "t0" (.loadProp "ecdsaPubKeyHash")
            , ANFBinding.mk "t1" (.loadProp "wotsPubKeyHash")
            , ANFBinding.mk "t2" (.call "super" ["t0", "t1"])
            , ANFBinding.mk "t3" (.loadProp "ecdsaPubKeyHash")
            , ANFBinding.mk "t4" (.updateProp "ecdsaPubKeyHash" "t3")
            , ANFBinding.mk "t5" (.loadProp "wotsPubKeyHash")
            , ANFBinding.mk "t6" (.updateProp "wotsPubKeyHash" "t5") ]
        , isPublic := false }
      , { name := "spend"
        , params :=
            [ { name := "wotsSig", type := .byteString }
            , { name := "wotsPubKey", type := .byteString }
            , { name := "sig", type := .sig }
            , { name := "pubKey", type := .pubKey } ]
        , body :=
            [ ANFBinding.mk "t0" (.loadParam "pubKey")
            , ANFBinding.mk "t1" (.call "hash160" ["t0"])
            , ANFBinding.mk "t2" (.loadProp "ecdsaPubKeyHash")
            , ANFBinding.mk "t3" (.binOp "===" "t1" "t2" (some "bytes"))
            , ANFBinding.mk "t4" (.assert "t3")
            , ANFBinding.mk "t5" (.loadParam "sig")
            , ANFBinding.mk "t6" (.loadParam "pubKey")
            , ANFBinding.mk "t7" (.call "checkSig" ["t5", "t6"])
            , ANFBinding.mk "t8" (.assert "t7")
            , ANFBinding.mk "t9" (.loadParam "wotsPubKey")
            , ANFBinding.mk "t10" (.call "sha256" ["t9"])
            , ANFBinding.mk "t11" (.loadProp "wotsPubKeyHash")
            , ANFBinding.mk "t12" (.binOp "===" "t10" "t11" (some "bytes"))
            , ANFBinding.mk "t13" (.assert "t12")
            , ANFBinding.mk "t14" (.loadParam "sig")
            , ANFBinding.mk "t15" (.call "sha256" ["t14"])
            , ANFBinding.mk "t16" (.loadParam "wotsSig")
            , ANFBinding.mk "t17" (.loadParam "wotsPubKey")
            , ANFBinding.mk "t18" (.call "verifyWOTSPlus" ["t15", "t16", "t17"])
            , ANFBinding.mk "t19" (.assert "t18") ]
        , isPublic := true } ] }

/-- The 12-op deployed prefix of `PostQuantumWOTSPlusWallet.spend` preceding
`wotsPlusBodyOpsTail` (after `[OP_EQUAL, OP_VERIFY] → OP_EQUALVERIFY`,
`[OP_CHECKSIG, OP_VERIFY] → OP_CHECKSIGVERIFY`, and `ROT⁶ → []`). -/
def walletPrefix (ecdsaPKH wotsPKH : ByteArray) : List StackOp :=
  [ .dup, op "OP_HASH160", .push (.bytes ecdsaPKH), op "OP_EQUALVERIFY"
  , .over, .swap, op "OP_CHECKSIGVERIFY"
  , .over, op "OP_SHA256", .push (.bytes wotsPKH), op "OP_EQUALVERIFY"
  , op "OP_SHA256" ]

/-- The complete deployed op sequence of `PostQuantumWOTSPlusWallet.spend`. -/
def walletDeployedOps (ecdsaPKH wotsPKH : ByteArray) : List StackOp :=
  walletPrefix ecdsaPKH wotsPKH ++ wotsPlusBodyOpsTail

/-- The complete deployed wire bytecode of `PostQuantumWOTSPlusWallet`. -/
def walletDeployedBytes (ecdsaPKH wotsPKH : ByteArray) : ByteArray :=
  Emit.emitOpsFast (walletDeployedOps ecdsaPKH wotsPKH)

private theorem pc_walletPrefix (ecdsaPKH wotsPKH : ByteArray)
    (hE1 : 2 ≤ ecdsaPKH.size) (hE2 : ecdsaPKH.size ≤ 75)
    (hW1 : 2 ≤ wotsPKH.size) (hW2 : wotsPKH.size ≤ 75) :
    ParsesChunk (Emit.emitOps (walletPrefix ecdsaPKH wotsPKH)).toList
      (walletPrefix ecdsaPKH wotsPKH) := by
  unfold walletPrefix
  exact parsesChunk_emit_append pc_dup_t <|
    parsesChunk_emit_append pc_hash160 <|
    parsesChunk_emit_append (pc_bytes_short ecdsaPKH hE1 hE2) <|
    parsesChunk_emit_append pc_equalverify <|
    parsesChunk_emit_append pc_over_t <|
    parsesChunk_emit_append pc_swap_t <|
    parsesChunk_emit_append pc_checksigverify <|
    parsesChunk_emit_append pc_over_t <|
    parsesChunk_emit_append pc_sha256 <|
    parsesChunk_emit_append (pc_bytes_short wotsPKH hW1 hW2) <|
    parsesChunk_emit_append pc_equalverify pc_sha256

/-- **Kernel-checked emit→parse round-trip for `PostQuantumWOTSPlusWallet` deployed bytes.** -/
theorem parseScript_walletDeployedBytes (ecdsaPKH wotsPKH : ByteArray)
    (hE1 : 2 ≤ ecdsaPKH.size) (hE2 : ecdsaPKH.size ≤ 75)
    (hW1 : 2 ≤ wotsPKH.size) (hW2 : wotsPKH.size ≤ 75) :
    Parse.parseScript (walletDeployedBytes ecdsaPKH wotsPKH) =
      .ok (walletPrefix ecdsaPKH wotsPKH ++ wotsPlusBodyOpsTailParsed) := by
  unfold walletDeployedBytes walletDeployedOps
  rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
  exact parseScript_of_parsesChunk _ _
    (parsesChunk_emit_append (pc_walletPrefix ecdsaPKH wotsPKH hE1 hE2 hW1 hW2) pc_wotsPlusBodyOpsTail)

/-- **Unconditional wire-bytecode equivalence for `PostQuantumWOTSPlusWallet` deployed bytes.** -/
theorem runParsedBytes_walletDeployedBytes_eq (ecdsaPKH wotsPKH : ByteArray)
    (hE1 : 2 ≤ ecdsaPKH.size) (hE2 : ecdsaPKH.size ≤ 75)
    (hW1 : 2 ≤ wotsPKH.size) (hW2 : wotsPKH.size ≤ 75)
    (s : StackState) :
    runParsedBytes (walletDeployedBytes ecdsaPKH wotsPKH) s =
      runOps (walletDeployedOps ecdsaPKH wotsPKH) s := by
  unfold runParsedBytes walletDeployedOps
  rw [parseScript_walletDeployedBytes ecdsaPKH wotsPKH hE1 hE2 hW1 hW2]
  exact opsEquiv_append (opsEquiv_refl _) oe_wotsPlusBodyOpsTail s

/-- Executing `wotsPlusBodyOpsTail` on `[msg, pubkey, sig] ++ tail` is identical to
executing `WotsPlus.wotsPlusBodyOps` on `[pubkey, sig, msg] ++ tail`. -/
theorem runOps_wotsPlusBodyOpsTail_eq_body
    (msg sig pubkey : ByteArray) (tail alt : List Value) :
    runOps wotsPlusBodyOpsTail
      { stack := .vBytes msg :: .vBytes pubkey :: .vBytes sig :: tail, altstack := alt } =
    runOps WotsPlus.wotsPlusBodyOps
      { stack := .vBytes pubkey :: .vBytes sig :: .vBytes msg :: tail, altstack := alt } := by
  rw [wotsPlusBodyOps_eq_rot_cons_tail,
      runOps_cons_nonIf_eq .rot wotsPlusBodyOpsTail _ (by intro _ _ h; cases h)]
  rfl

/-- **Headline E2E Theorem — `PostQuantumWOTSPlusWallet` deployed locking script
total soundness & completeness:**

For EVERY 20-byte `ecdsaPKH` and 32-byte `wotsPKH` (in fact any lengths in `[2, 75]`),
EVERY unlocking script inputs `pubKey`, `sig`, `wotsPubKey`, `wotsSig : ByteArray`,
EVERY extra stack elements `tail`, and EVERY initial altstack `alt`:

The deployed Bitcoin Script bytes accept **if and only if** ALL FOUR security checks hold:
1. `hash160(pubKey) = ecdsaPKH` (ECDSA key matches committed address),
2. `checkSig(sig, pubKey) = true` (valid ECDSA signature over the transaction),
3. `sha256(wotsPubKey) = wotsPKH` (WOTS+ public key matches committed hash),
4. `WotsPlusSpec.verifyWOTSPlus sha256 (sha256 sig) wotsSig wotsPubKey = true`
   (valid RFC 8391 WOTS+ + XMSS L-tree signature binding the ECDSA signature). -/
theorem postQuantumWOTSPlusWallet_deployed_iff
    (hSha32 : ∀ b, (sha256 b).size = 32)
    (ecdsaPKH wotsPKH : ByteArray)
    (hE1 : 2 ≤ ecdsaPKH.size) (hE2 : ecdsaPKH.size ≤ 75)
    (hW1 : 2 ≤ wotsPKH.size) (hW2 : wotsPKH.size ≤ 75)
    (pubKey sig wotsPubKey wotsSig : ByteArray)
    (tail alt : List Value) :
    scriptAccepts
      (runParsedBytes (walletDeployedBytes ecdsaPKH wotsPKH)
        { stack := .vBytes pubKey :: .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
        , altstack := alt }) = true
    ↔
      (hash160 pubKey).toList = ecdsaPKH.toList ∧
      checkSig sig pubKey = true ∧
      (sha256 wotsPubKey).toList = wotsPKH.toList ∧
      WotsPlusSpec.verifyWOTSPlus sha256 (sha256 sig) wotsSig wotsPubKey = true := by
  rw [runParsedBytes_walletDeployedBytes_eq ecdsaPKH wotsPKH hE1 hE2 hW1 hW2]
  unfold walletDeployedOps walletPrefix
  simp only [List.cons_append, List.nil_append]
  -- Step 1: DUP, HASH160, push ecdsaPKH, EQUALVERIFY
  rw [runOps_cons_nonIf_eq .dup _ _ (by intro _ _ h; cases h)]
  change scriptAccepts (runOps (op "OP_HASH160" :: _)
           { stack := .vBytes pubKey :: .vBytes pubKey :: .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
           , altstack := alt }) = true ↔ _
  rw [runOps_cons_nonIf_eq (op "OP_HASH160") _ _ (by intro _ _ h; cases h)]
  change scriptAccepts (runOps (.push (.bytes ecdsaPKH) :: _)
           { stack := .vBytes (hash160 pubKey) :: .vBytes pubKey :: .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
           , altstack := alt }) = true ↔ _
  rw [runOps_cons_nonIf_eq (.push (.bytes ecdsaPKH)) _ _ (by intro _ _ h; cases h)]
  change scriptAccepts (runOps (op "OP_EQUALVERIFY" :: _)
           { stack := .vBytes ecdsaPKH :: .vBytes (hash160 pubKey) :: .vBytes pubKey :: .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
           , altstack := alt }) = true ↔ _
  rw [runOps_cons_nonIf_eq (op "OP_EQUALVERIFY") _ _ (by intro _ _ h; cases h)]
  by_cases h1 : (hash160 pubKey).toList = ecdsaPKH.toList
  · have hEq1 : stepNonIf (op "OP_EQUALVERIFY")
        { stack := .vBytes ecdsaPKH :: .vBytes (hash160 pubKey) :: .vBytes pubKey :: .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
        , altstack := alt } =
        .ok { stack := .vBytes pubKey :: .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
            , altstack := alt } := by
      change (if decide ((hash160 pubKey).toList = ecdsaPKH.toList) then Except.ok _ else Except.error EvalError.assertFailed) = _
      simp [h1]
    rw [hEq1]; dsimp only
    -- Step 2: OVER, SWAP, CHECKSIGVERIFY
    rw [runOps_cons_nonIf_eq .over _ _ (by intro _ _ h; cases h)]
    change scriptAccepts (runOps (.swap :: _)
             { stack := .vBytes sig :: .vBytes pubKey :: .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
             , altstack := alt }) = true ↔ _
    rw [runOps_cons_nonIf_eq .swap _ _ (by intro _ _ h; cases h)]
    change scriptAccepts (runOps (op "OP_CHECKSIGVERIFY" :: _)
             { stack := .vBytes pubKey :: .vBytes sig :: .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
             , altstack := alt }) = true ↔ _
    rw [runOps_cons_nonIf_eq (op "OP_CHECKSIGVERIFY") _ _ (by intro _ _ h; cases h)]
    by_cases h2 : checkSig sig pubKey = true
    · have hCs : stepNonIf (op "OP_CHECKSIGVERIFY")
          { stack := .vBytes pubKey :: .vBytes sig :: .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
          , altstack := alt } =
          .ok { stack := .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
              , altstack := alt } := by
        change (if checkSig sig pubKey then Except.ok _ else Except.error EvalError.assertFailed) = _
        simp [h2]
      rw [hCs]; dsimp only
      -- Step 3: OVER, SHA256, push wotsPKH, EQUALVERIFY
      rw [runOps_cons_nonIf_eq .over _ _ (by intro _ _ h; cases h)]
      change scriptAccepts (runOps (op "OP_SHA256" :: _)
               { stack := .vBytes wotsPubKey :: .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
               , altstack := alt }) = true ↔ _
      rw [runOps_cons_nonIf_eq (op "OP_SHA256") _ _ (by intro _ _ h; cases h)]
      change scriptAccepts (runOps (.push (.bytes wotsPKH) :: _)
               { stack := .vBytes (sha256 wotsPubKey) :: .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
               , altstack := alt }) = true ↔ _
      rw [runOps_cons_nonIf_eq (.push (.bytes wotsPKH)) _ _ (by intro _ _ h; cases h)]
      change scriptAccepts (runOps (op "OP_EQUALVERIFY" :: _)
               { stack := .vBytes wotsPKH :: .vBytes (sha256 wotsPubKey) :: .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
               , altstack := alt }) = true ↔ _
      rw [runOps_cons_nonIf_eq (op "OP_EQUALVERIFY") _ _ (by intro _ _ h; cases h)]
      by_cases h3 : (sha256 wotsPubKey).toList = wotsPKH.toList
      · have hEq3 : stepNonIf (op "OP_EQUALVERIFY")
            { stack := .vBytes wotsPKH :: .vBytes (sha256 wotsPubKey) :: .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
            , altstack := alt } =
            .ok { stack := .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
                , altstack := alt } := by
          change (if decide ((sha256 wotsPubKey).toList = wotsPKH.toList) then Except.ok _ else Except.error EvalError.assertFailed) = _
          simp [h3]
        rw [hEq3]; dsimp only
        -- Step 4: SHA256(sig), then wotsPlusBodyOpsTail
        rw [runOps_cons_nonIf_eq (op "OP_SHA256") _ _ (by intro _ _ h; cases h)]
        change scriptAccepts (runOps wotsPlusBodyOpsTail
                 { stack := .vBytes (sha256 sig) :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
                 , altstack := alt }) = true ↔ _
        rw [runOps_wotsPlusBodyOpsTail_eq_body,
            wotsPlusBodyOps_scriptAccepts_eq hSha32 (sha256 sig) wotsSig wotsPubKey tail alt]
        simp [h1, h2, h3]
      · have hEq3 : stepNonIf (op "OP_EQUALVERIFY")
            { stack := .vBytes wotsPKH :: .vBytes (sha256 wotsPubKey) :: .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
            , altstack := alt } = .error .assertFailed := by
          change (if decide ((sha256 wotsPubKey).toList = wotsPKH.toList) then Except.ok _ else Except.error EvalError.assertFailed) = _
          simp [h3]
        rw [hEq3]
        simp [scriptAccepts, h3]
    · have hCs : stepNonIf (op "OP_CHECKSIGVERIFY")
          { stack := .vBytes pubKey :: .vBytes sig :: .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
          , altstack := alt } = .error .assertFailed := by
        change (if checkSig sig pubKey then Except.ok _ else Except.error EvalError.assertFailed) = _
        simp [h2]
      rw [hCs]
      simp [scriptAccepts, h2]
  · have hEq1 : stepNonIf (op "OP_EQUALVERIFY")
        { stack := .vBytes ecdsaPKH :: .vBytes (hash160 pubKey) :: .vBytes pubKey :: .vBytes sig :: .vBytes wotsPubKey :: .vBytes wotsSig :: tail
        , altstack := alt } = .error .assertFailed := by
      change (if decide ((hash160 pubKey).toList = ecdsaPKH.toList) then Except.ok _ else Except.error EvalError.assertFailed) = _
      simp [h1]
    rw [hEq1]
    simp [scriptAccepts, h1]

private theorem stepNonIf_hash160_ok {v : Value} {stk alt : List Value} {s' : StackState}
    (h : stepNonIf (op "OP_HASH160") { stack := v :: stk, altstack := alt } = .ok s') :
    ∃ bs : ByteArray, s' = { stack := .vBytes bs :: stk, altstack := alt } := by
  change (match asBytesNum? v with
          | some b => Except.ok ({ stack := .vBytes (hash160 b) :: stk, altstack := alt } : StackState)
          | none => Except.error (EvalError.typeError "unary bytes op expects bytes")) = .ok s' at h
  cases hb : asBytesNum? v with
  | none => rw [hb] at h; cases h
  | some b => rw [hb] at h; cases h; exact ⟨hash160 b, rfl⟩

private theorem stepNonIf_sha256_ok {v : Value} {stk alt : List Value} {s' : StackState}
    (h : stepNonIf (op "OP_SHA256") { stack := v :: stk, altstack := alt } = .ok s') :
    ∃ bs : ByteArray, s' = { stack := .vBytes bs :: stk, altstack := alt } := by
  change (match asBytesNum? v with
          | some b => Except.ok ({ stack := .vBytes (sha256 b) :: stk, altstack := alt } : StackState)
          | none => Except.error (EvalError.typeError "unary bytes op expects bytes")) = .ok s' at h
  cases hb : asBytesNum? v with
  | none => rw [hb] at h; cases h
  | some b => rw [hb] at h; cases h; exact ⟨sha256 b, rfl⟩

private theorem stepNonIf_equalverify_ok {v1 v2 : Value} {stk alt : List Value} {s' : StackState}
    (h : stepNonIf (op "OP_EQUALVERIFY") { stack := v2 :: v1 :: stk, altstack := alt } = .ok s') :
    s' = { stack := stk, altstack := alt } := by
  let eq : Bool := match asBytes? v1, asBytes? v2 with
    | some ab, some bb => decide (ab.toList = bb.toList)
    | _, _ =>
        match asInt? v1, asInt? v2 with
        | some ai, some bi => decide (ai = bi)
        | _, _ =>
            match asInt? v1, asBytes? v2 with
            | some ai, some bb => decide ((encodeMinimalLE ai).toList = bb.toList)
            | _, _ =>
                match asBytes? v1, asInt? v2 with
                | some ab, some bi => decide (ab.toList = (encodeMinimalLE bi).toList)
                | _, _ => false
  have h' : (if eq = true then Except.ok ({ stack := stk, altstack := alt } : StackState)
             else Except.error EvalError.assertFailed) = .ok s' := h
  cases heq : eq with
  | false => simp [heq] at h'
  | true => simp [heq] at h'; exact h'.symm

private theorem stepNonIf_checksigverify_ok {v1 v2 : Value} {stk alt : List Value} {s' : StackState}
    (h : stepNonIf (op "OP_CHECKSIGVERIFY") { stack := v2 :: v1 :: stk, altstack := alt } = .ok s') :
    s' = { stack := stk, altstack := alt } := by
  change (match asBytes? v1, asBytes? v2 with
          | some sb, some pb =>
              if checkSig sb pb then Except.ok ({ stack := stk, altstack := alt } : StackState)
              else Except.error EvalError.assertFailed
          | _, _ => Except.error (EvalError.typeError "OP_CHECKSIGVERIFY expects bytes")) = .ok s' at h
  cases hb1 : asBytes? v1 with
  | none => rw [hb1] at h; cases h
  | some sb =>
      cases hb2 : asBytes? v2 with
      | none => rw [hb1, hb2] at h; cases h
      | some pb =>
          rw [hb1, hb2] at h
          dsimp only at h
          cases hcs : checkSig sb pb with
          | false => simp [hcs] at h
          | true => simp [hcs] at h; exact h.symm

/-- **Stack-underflow safety for `PostQuantumWOTSPlusWallet`:**
Any unlocking script providing fewer than 4 stack items is unconditionally rejected
by the deployed wire bytecode. -/
theorem postQuantumWOTSPlusWallet_deployed_underflow_rejects
    (ecdsaPKH wotsPKH : ByteArray)
    (hE1 : 2 ≤ ecdsaPKH.size) (hE2 : ecdsaPKH.size ≤ 75)
    (hW1 : 2 ≤ wotsPKH.size) (hW2 : wotsPKH.size ≤ 75)
    (stk alt : List Value) (hShort : stk.length < 4) :
    scriptAccepts
      (runParsedBytes (walletDeployedBytes ecdsaPKH wotsPKH)
        { stack := stk, altstack := alt }) = false := by
  rw [runParsedBytes_walletDeployedBytes_eq ecdsaPKH wotsPKH hE1 hE2 hW1 hW2]
  unfold walletDeployedOps walletPrefix
  simp only [List.cons_append, List.nil_append]
  match stk, hShort with
  | [], _ =>
      rw [runOps_cons_nonIf_eq .dup _ _ (by intro _ _ h; cases h)]
      rfl
  | [a], _ =>
      rw [runOps_cons_nonIf_eq .dup _ _ (by intro _ _ h; cases h)]
      change scriptAccepts (runOps (op "OP_HASH160" :: _) { stack := a :: [a], altstack := alt }) = false
      rw [runOps_cons_nonIf_eq (op "OP_HASH160") _ _ (by intro _ _ h; cases h)]
      cases h160 : stepNonIf (op "OP_HASH160") { stack := a :: [a], altstack := alt } with
      | error e => rfl
      | ok s1 =>
          rcases stepNonIf_hash160_ok h160 with ⟨v1, rfl⟩; dsimp only
          rw [runOps_cons_nonIf_eq (.push (.bytes ecdsaPKH)) _ _ (by intro _ _ h; cases h)]
          change scriptAccepts (runOps (op "OP_EQUALVERIFY" :: _)
                   { stack := .vBytes ecdsaPKH :: .vBytes v1 :: [a], altstack := alt }) = false
          rw [runOps_cons_nonIf_eq (op "OP_EQUALVERIFY") _ _ (by intro _ _ h; cases h)]
          cases heq : stepNonIf (op "OP_EQUALVERIFY") { stack := .vBytes ecdsaPKH :: .vBytes v1 :: [a], altstack := alt } with
          | error e => rfl
          | ok s2 =>
              have hs2 := stepNonIf_equalverify_ok heq; subst hs2; dsimp only
              rw [runOps_cons_nonIf_eq .over _ _ (by intro _ _ h; cases h)]
              rfl
  | [a, b], _ =>
      rw [runOps_cons_nonIf_eq .dup _ _ (by intro _ _ h; cases h)]
      change scriptAccepts (runOps (op "OP_HASH160" :: _) { stack := a :: [a, b], altstack := alt }) = false
      rw [runOps_cons_nonIf_eq (op "OP_HASH160") _ _ (by intro _ _ h; cases h)]
      cases h160 : stepNonIf (op "OP_HASH160") { stack := a :: [a, b], altstack := alt } with
      | error e => rfl
      | ok s1 =>
          rcases stepNonIf_hash160_ok h160 with ⟨v1, rfl⟩; dsimp only
          rw [runOps_cons_nonIf_eq (.push (.bytes ecdsaPKH)) _ _ (by intro _ _ h; cases h)]
          change scriptAccepts (runOps (op "OP_EQUALVERIFY" :: _)
                   { stack := .vBytes ecdsaPKH :: .vBytes v1 :: [a, b], altstack := alt }) = false
          rw [runOps_cons_nonIf_eq (op "OP_EQUALVERIFY") _ _ (by intro _ _ h; cases h)]
          cases heq : stepNonIf (op "OP_EQUALVERIFY") { stack := .vBytes ecdsaPKH :: .vBytes v1 :: [a, b], altstack := alt } with
          | error e => rfl
          | ok s2 =>
              have hs2 := stepNonIf_equalverify_ok heq; subst hs2; dsimp only
              rw [runOps_cons_nonIf_eq .over _ _ (by intro _ _ h; cases h)]
              change scriptAccepts (runOps (.swap :: _) { stack := b :: a :: [b], altstack := alt }) = false
              rw [runOps_cons_nonIf_eq .swap _ _ (by intro _ _ h; cases h)]
              change scriptAccepts (runOps (op "OP_CHECKSIGVERIFY" :: _) { stack := a :: b :: [b], altstack := alt }) = false
              rw [runOps_cons_nonIf_eq (op "OP_CHECKSIGVERIFY") _ _ (by intro _ _ h; cases h)]
              cases hcs : stepNonIf (op "OP_CHECKSIGVERIFY") { stack := a :: b :: [b], altstack := alt } with
              | error e => rfl
              | ok s3 =>
                  have hs3 := stepNonIf_checksigverify_ok hcs; subst hs3; dsimp only
                  rw [runOps_cons_nonIf_eq .over _ _ (by intro _ _ h; cases h)]
                  rfl
  | [a, b, c], _ =>
      rw [runOps_cons_nonIf_eq .dup _ _ (by intro _ _ h; cases h)]
      change scriptAccepts (runOps (op "OP_HASH160" :: _) { stack := a :: [a, b, c], altstack := alt }) = false
      rw [runOps_cons_nonIf_eq (op "OP_HASH160") _ _ (by intro _ _ h; cases h)]
      cases h160 : stepNonIf (op "OP_HASH160") { stack := a :: [a, b, c], altstack := alt } with
      | error e => rfl
      | ok s1 =>
          rcases stepNonIf_hash160_ok h160 with ⟨v1, rfl⟩; dsimp only
          rw [runOps_cons_nonIf_eq (.push (.bytes ecdsaPKH)) _ _ (by intro _ _ h; cases h)]
          change scriptAccepts (runOps (op "OP_EQUALVERIFY" :: _)
                   { stack := .vBytes ecdsaPKH :: .vBytes v1 :: [a, b, c], altstack := alt }) = false
          rw [runOps_cons_nonIf_eq (op "OP_EQUALVERIFY") _ _ (by intro _ _ h; cases h)]
          cases heq : stepNonIf (op "OP_EQUALVERIFY") { stack := .vBytes ecdsaPKH :: .vBytes v1 :: [a, b, c], altstack := alt } with
          | error e => rfl
          | ok s2 =>
              have hs2 := stepNonIf_equalverify_ok heq; subst hs2; dsimp only
              rw [runOps_cons_nonIf_eq .over _ _ (by intro _ _ h; cases h)]
              change scriptAccepts (runOps (.swap :: _) { stack := b :: a :: [b, c], altstack := alt }) = false
              rw [runOps_cons_nonIf_eq .swap _ _ (by intro _ _ h; cases h)]
              change scriptAccepts (runOps (op "OP_CHECKSIGVERIFY" :: _) { stack := a :: b :: [b, c], altstack := alt }) = false
              rw [runOps_cons_nonIf_eq (op "OP_CHECKSIGVERIFY") _ _ (by intro _ _ h; cases h)]
              cases hcs : stepNonIf (op "OP_CHECKSIGVERIFY") { stack := a :: b :: [b, c], altstack := alt } with
              | error e => rfl
              | ok s3 =>
                  have hs3 := stepNonIf_checksigverify_ok hcs; subst hs3; dsimp only
                  rw [runOps_cons_nonIf_eq .over _ _ (by intro _ _ h; cases h)]
                  change scriptAccepts (runOps (op "OP_SHA256" :: _) { stack := c :: [b, c], altstack := alt }) = false
                  rw [runOps_cons_nonIf_eq (op "OP_SHA256") _ _ (by intro _ _ h; cases h)]
                  cases hsha1 : stepNonIf (op "OP_SHA256") { stack := c :: [b, c], altstack := alt } with
                  | error e => rfl
                  | ok s4 =>
                      rcases stepNonIf_sha256_ok hsha1 with ⟨v4, rfl⟩; dsimp only
                      rw [runOps_cons_nonIf_eq (.push (.bytes wotsPKH)) _ _ (by intro _ _ h; cases h)]
                      change scriptAccepts (runOps (op "OP_EQUALVERIFY" :: _)
                               { stack := .vBytes wotsPKH :: .vBytes v4 :: [b, c], altstack := alt }) = false
                      rw [runOps_cons_nonIf_eq (op "OP_EQUALVERIFY") _ _ (by intro _ _ h; cases h)]
                      cases heq2 : stepNonIf (op "OP_EQUALVERIFY") { stack := .vBytes wotsPKH :: .vBytes v4 :: [b, c], altstack := alt } with
                      | error e => rfl
                      | ok s5 =>
                          have hs5 := stepNonIf_equalverify_ok heq2; subst hs5; dsimp only
                          rw [runOps_cons_nonIf_eq (op "OP_SHA256") _ _ (by intro _ _ h; cases h)]
                          cases hsha2 : stepNonIf (op "OP_SHA256") { stack := [b, c], altstack := alt } with
                          | error e => rfl
                          | ok s6 =>
                              rcases stepNonIf_sha256_ok hsha2 with ⟨m, rfl⟩; dsimp only
                              unfold wotsPlusBodyOpsTail
                              simp only [List.cons_append, op, int, N]
                              rw [runOps_cons_nonIf_eq (.opcode "OP_SIZE") _ _ (by intro _ _ h; cases h)]
                              change scriptAccepts (runOps (.push (.bigint (32 : Nat)) :: _)
                                       { stack := .vBigint m.size :: .vBytes m :: [c], altstack := alt }) = false
                              rw [runOps_cons_nonIf_eq (.push (.bigint (32 : Nat))) _ _ (by intro _ _ h; cases h)]
                              change scriptAccepts (runOps (.opcode "OP_EQUALVERIFY" :: _)
                                       { stack := .vBigint (32 : Nat) :: .vBigint m.size :: .vBytes m :: [c], altstack := alt }) = false
                              rw [runOps_cons_nonIf_eq (.opcode "OP_EQUALVERIFY") _ _ (by intro _ _ h; cases h)]
                              cases heq3 : stepNonIf (.opcode "OP_EQUALVERIFY")
                                  { stack := .vBigint (32 : Nat) :: .vBigint m.size :: .vBytes m :: [c], altstack := alt } with
                              | error e => rfl
                              | ok s7 =>
                                  have hs7 := stepNonIf_equalverify_ok heq3; subst hs7; dsimp only
                                  rw [runOps_cons_nonIf_eq (.opcode "OP_ROT") _ _ (by intro _ _ h; cases h)]
                                  rfl

end WotsPlusEndToEnd
end RunarVerification.Stack
