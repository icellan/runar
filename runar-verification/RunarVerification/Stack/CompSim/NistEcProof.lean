import RunarVerification.Stack.P256P384
import RunarVerification.Stack.Lower
import RunarVerification.Stack.CompSim.TrackerSim
import RunarVerification.Stack.CompSim.Word32Sim
import RunarVerification.Stack.CompSim.EcProof
import RunarVerification.Crypto.NistEC

/-!
# Compositional Simulation — NIST P-256 & P-384 EC / ECDSA Operational Proof (`NistEcProof`)

Zero-axiom, zero-`sorry`, zero-`native_decide` parametric operational simulation
of all 14 NIST P-256 and P-384 builtins in `Stack.P256P384`:
* `emitP256Add`, `emitP256Mul`, `emitP256MulGen`, `emitP256Negate`,
  `emitP256OnCurve`, `emitP256EncodeCompressed`, `emitVerifyECDSA_P256`
* `emitP384Add`, `emitP384Mul`, `emitP384MulGen`, `emitP384Negate`,
  `emitP384OnCurve`, `emitP384EncodeCompressed`, `emitVerifyECDSA_P384`

Discharges and replaces all 14 retired `Stack.P256P384` codegen axioms and
provides polymorphic `CompSim`-ready simulation theorems + `noFlatIfTokens`
proofs for `CryptoDispatch`.
-/

namespace RunarVerification.Stack
namespace CompSim
namespace NistEcProof

open RunarVerification.ANF.Eval (Value EvalError)
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.Ec (Tracker)
open RunarVerification.Stack.P256P384
open RunarVerification.Stack.CompSim.TrackerSim
open RunarVerification.Stack.CompSim.Word32Sim
open RunarVerification.Stack.CompSim.EcProof
open RunarVerification.Crypto
open RunarVerification.Crypto.NistEC

/-! ## 1. Altstack-Aware `TrackerRunS` & `Tracker` Primitives -/

/-- Execution invariant for `Stack.Ec.Tracker` with explicit `altstack`:
running `t.ops.toList` on `s0` succeeds with
`{ s0 with stack := vals ++ rest, altstack := alt }` where `vals.length = t.nm.size`. -/
def TrackerRunS (t : Tracker) (s0 : StackState) (vals rest alt : List Value) : Prop :=
  vals.length = t.nm.size ∧
  runOps t.ops.toList s0 = .ok { s0 with stack := vals ++ rest, altstack := alt }

theorem trackerRunS_init (nms : List (Option String)) (s0 : StackState) (vals rest : List Value)
    (hLen : vals.length = nms.length) (hStk : s0.stack = vals ++ rest) :
    TrackerRunS (Tracker.init nms) s0 vals rest s0.altstack := by
  refine ⟨by simpa [Tracker.init] using hLen, ?_⟩
  simp only [Tracker.init, Array.toList_empty, Stack.Eval.runOps_nil]
  cases s0; simp only at hStk; subst hStk; rfl

theorem trackerRunS_emit_nonIf {t : Tracker} {s0 : StackState} {vals rest alt vals' alt' : List Value}
    {op : StackOp} (hRun : TrackerRunS t s0 vals rest alt)
    (hNonIf : ∀ a b, op ≠ .ifOp a b)
    (hStep : stepNonIf op { s0 with stack := vals ++ rest, altstack := alt } =
             .ok { s0 with stack := vals' ++ rest, altstack := alt' }) :
    runOps (t.emit op).ops.toList s0 = .ok { s0 with stack := vals' ++ rest, altstack := alt' } := by
  simp only [Tracker.emit, Array.toList_push]
  rw [Stack.Eval.runOps_append, hRun.2]
  dsimp only
  rw [Stack.Eval.runOps_cons_nonIf_eq op [] _ hNonIf, hStep]
  exact Stack.Eval.runOps_nil _

theorem trackerRunS_pushInt {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    (n : String) (v : Int) (hRun : TrackerRunS t s0 vals rest alt) :
    TrackerRunS (t.pushInt n v) s0 (.vBigint v :: vals) rest alt :=
  ⟨by simp [Tracker.pushInt, Tracker.emit, hRun.1],
   trackerRunS_emit_nonIf hRun (by intro _ _ h; cases h) rfl⟩

theorem trackerRunS_pushBytes {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    (n : String) (bs : ByteArray) (hRun : TrackerRunS t s0 vals rest alt) :
    TrackerRunS (t.pushBytes n bs) s0 (.vBytes bs :: vals) rest alt :=
  ⟨by simp [Tracker.pushBytes, Tracker.emit, hRun.1],
   trackerRunS_emit_nonIf hRun (by intro _ _ h; cases h) rfl⟩

theorem trackerRunS_dup {t : Tracker} {s0 : StackState} {v : Value} {vs rest alt : List Value}
    (n : String) (hRun : TrackerRunS t s0 (v :: vs) rest alt) :
    TrackerRunS (t.dup n) s0 (v :: v :: vs) rest alt :=
  ⟨by simp [Tracker.dup, Tracker.emit, ← hRun.1],
   trackerRunS_emit_nonIf hRun (by intro _ _ h; cases h) rfl⟩

theorem trackerRunS_drop {t : Tracker} {s0 : StackState} {v : Value} {vs rest alt : List Value}
    (hRun : TrackerRunS t s0 (v :: vs) rest alt) :
    TrackerRunS t.drop s0 vs rest alt :=
  ⟨by have := hRun.1; simp [Tracker.drop, Tracker.emit] at this ⊢; omega,
   trackerRunS_emit_nonIf hRun (by intro _ _ h; cases h) rfl⟩

theorem trackerRunS_over {t : Tracker} {s0 : StackState} {v0 v1 : Value} {vs rest alt : List Value}
    (n : String) (hRun : TrackerRunS t s0 (v0 :: v1 :: vs) rest alt) :
    TrackerRunS (t.over n) s0 (v1 :: v0 :: v1 :: vs) rest alt :=
  ⟨by simp [Tracker.over, Tracker.emit, ← hRun.1],
   trackerRunS_emit_nonIf hRun (by intro _ _ h; cases h) rfl⟩

theorem trackerRunS_swap {t : Tracker} {s0 : StackState} {v0 v1 : Value} {vs rest alt : List Value}
    (hRun : TrackerRunS t s0 (v0 :: v1 :: vs) rest alt) :
    TrackerRunS t.swap s0 (v1 :: v0 :: vs) rest alt := by
  refine ⟨by simp [Tracker.swap, Tracker.emit, ← hRun.1], ?_⟩
  rw [tracker_swap_ops]
  exact trackerRunS_emit_nonIf hRun (by intro _ _ h; cases h) rfl

theorem trackerRunS_rot {t : Tracker} {s0 : StackState} {v0 v1 v2 : Value} {vs rest alt : List Value}
    (hRun : TrackerRunS t s0 (v0 :: v1 :: v2 :: vs) rest alt) :
    TrackerRunS t.rot s0 (v2 :: v0 :: v1 :: vs) rest alt := by
  have hGe : t.nm.size ≥ 3 := by have := hRun.1; simp at this; omega
  have hErase : (t.nm.eraseIdxIfInBounds (t.nm.size - 3)).size = t.nm.size - 1 := by
    rw [← Array.length_toList, Array.toList_eraseIdxIfInBounds,
        List.length_eraseIdx_of_lt (by rw [Array.length_toList]; omega), Array.length_toList]
  refine ⟨?_, ?_⟩
  · simp only [Tracker.rot, Tracker.emit, hGe, ↓reduceIte, Array.size_push, hErase]
    have := hRun.1; simp at this ⊢; omega
  · rw [tracker_rot_ops]
    exact trackerRunS_emit_nonIf hRun (by intro _ _ h; cases h) rfl

theorem trackerRunS_rename {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    (n : String) (hRun : TrackerRunS t s0 vals rest alt) :
    TrackerRunS (t.rename n) s0 vals rest alt := by
  unfold Tracker.rename; dsimp only; split
  · exact ⟨by simp [hRun.1], hRun.2⟩
  · exact hRun

theorem trackerRunS_toAlt {t : Tracker} {s0 : StackState} {v : Value} {vs rest alt : List Value}
    (hRun : TrackerRunS t s0 (v :: vs) rest alt) :
    TrackerRunS t.toAlt s0 vs rest (v :: alt) := by
  refine ⟨by have := hRun.1; simp [Tracker.toAlt, Tracker.emit] at this ⊢; omega, ?_⟩
  exact trackerRunS_emit_nonIf hRun (by intro _ _ h; cases h)
    (by simp [stepNonIf, runOpcode, StackState.pop?])

theorem trackerRunS_fromAlt {t : Tracker} {s0 : StackState} {v : Value} {vs rest alt : List Value}
    (n : String) (hRun : TrackerRunS t s0 vs rest (v :: alt)) :
    TrackerRunS (t.fromAlt n) s0 (v :: vs) rest alt := by
  refine ⟨by simp [Tracker.fromAlt, Tracker.emit, hRun.1], ?_⟩
  exact trackerRunS_emit_nonIf hRun (by intro _ _ h; cases h)
    (by simp [stepNonIf, runOpcode, StackState.push])

theorem trackerRunS_pick {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    (d : Nat) (n : String) (v : Value)
    (hRun : TrackerRunS t s0 vals rest alt) (hGet : vals[d]? = some v) :
    TrackerRunS (t.pick d n) s0 (v :: vals) rest alt := by
  have hLt : d < vals.length := by
    cases Nat.lt_or_ge d vals.length with
    | inl h => exact h
    | inr h => rw [List.getElem?_eq_none h] at hGet; cases hGet
  cases d with
  | zero =>
      cases vals with
      | nil => simp at hLt
      | cons v0 vs =>
          simp only [List.getElem?_cons_zero, Option.some.injEq] at hGet; subst hGet
          exact trackerRunS_dup n hRun
  | succ d1 =>
      cases d1 with
      | zero =>
          cases vals with
          | nil => simp at hLt
          | cons v0 vr =>
              cases vr with
              | nil => simp at hLt
              | cons v1 vs =>
                  simp only [List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGet; subst hGet
                  exact trackerRunS_over n hRun
      | succ k =>
          have hOps : (t.pick (k + 2) n).ops = (t.emit (.pickStruct (k + 2))).ops := rfl
          refine ⟨by simp [Tracker.pick, Tracker.emit, hRun.1], ?_⟩
          rw [hOps]
          apply trackerRunS_emit_nonIf hRun (by intro _ _ h; cases h)
          have hNotGe : ¬ (k + 2 ≥ (vals ++ rest).length) := by simp; omega
          have hBang : (vals ++ rest)[k + 2]! = v := by
            rw [getElem!_pos (vals ++ rest) (k + 2) (by simp; omega), List.getElem_append_left hLt]
            have := List.getElem?_eq_getElem hLt
            rw [this] at hGet; exact Option.some.inj hGet
          simp only [stepNonIf, Stack.Eval.applyPickStruct, hNotGe, ↓reduceIte, hBang, StackState.push, List.cons_append]

theorem trackerRunS_roll {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    (d : Nat) (v : Value)
    (hRun : TrackerRunS t s0 vals rest alt) (hGet : vals[d]? = some v) :
    TrackerRunS (t.roll d) s0 (v :: vals.eraseIdx d) rest alt := by
  have hLt : d < vals.length := by
    cases Nat.lt_or_ge d vals.length with
    | inl h => exact h
    | inr h => rw [List.getElem?_eq_none h] at hGet; cases hGet
  cases d with
  | zero =>
      cases vals with
      | nil => simp at hLt
      | cons v0 vs =>
          simp only [List.getElem?_cons_zero, Option.some.injEq] at hGet; subst hGet
          simpa [Tracker.roll] using hRun
  | succ d1 =>
      cases d1 with
      | zero =>
          cases vals with
          | nil => simp at hLt
          | cons v0 vr =>
              cases vr with
              | nil => simp at hLt
              | cons v1 vs =>
                  simp only [List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGet; subst hGet
                  simpa [Tracker.roll] using trackerRunS_swap hRun
      | succ d2 =>
          cases d2 with
          | zero =>
              cases vals with
              | nil => simp at hLt
              | cons v0 vr =>
                  cases vr with
                  | nil => simp at hLt
                  | cons v1 vr2 =>
                      cases vr2 with
                      | nil => simp at hLt
                      | cons v2 vs =>
                          simp only [List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGet; subst hGet
                          simpa [Tracker.roll] using trackerRunS_rot hRun
          | succ k =>
              have hGe : t.nm.size ≥ k + 3 + 1 := by have := hRun.1; omega
              have hErase : (t.nm.eraseIdxIfInBounds (t.nm.size - 1 - (k + 3))).size = t.nm.size - 1 := by
                rw [← Array.length_toList, Array.toList_eraseIdxIfInBounds,
                    List.length_eraseIdx_of_lt (by rw [Array.length_toList]; omega), Array.length_toList]
              have hOps : (t.roll (k + 3)).ops = (t.emit (.roll (k + 3))).ops := by
                unfold Tracker.roll; dsimp only; split <;> rfl
              refine ⟨?_, ?_⟩
              · simp only [Tracker.roll, Tracker.emit, hGe, ↓reduceIte, Array.size_push, hErase,
                  List.length_cons, List.length_eraseIdx_of_lt hLt]
                have := hRun.1; omega
              · rw [hOps]
                apply trackerRunS_emit_nonIf hRun (by intro _ _ h; cases h)
                have hNotGe : ¬ (k + 3 ≥ (vals ++ rest).length) := by simp; omega
                have hBang : (vals ++ rest)[k + 3]! = v := by
                  rw [getElem!_pos (vals ++ rest) (k + 3) (by simp; omega), List.getElem_append_left hLt]
                  have := List.getElem?_eq_getElem hLt
                  rw [this] at hGet; exact Option.some.inj hGet
                simp only [stepNonIf, Stack.Eval.applyRoll, hNotGe, ↓reduceIte, hBang,
                  List.eraseIdx_append_of_lt_length hLt, List.cons_append]

theorem trackerRunS_copyToTop {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {name newName : String} {v : Value}
    (hRun : TrackerRunS t s0 vals rest alt)
    (hLk : lookupSlot t.nm.toList.reverse vals name = some v) :
    TrackerRunS (t.copyToTop name newName) s0 (v :: vals) rest alt ∧
    (t.copyToTop name newName).nm.toList.reverse = some newName :: t.nm.toList.reverse := by
  unfold lookupSlot at hLk
  cases hF : Tracker.findDepthAux name t.nm.toList.reverse with
  | none => rw [hF] at hLk; cases hLk
  | some d =>
      rw [hF] at hLk
      have hFD : t.findDepth name = d := by simp [Tracker.findDepth, hF]
      refine ⟨?_, ?_⟩
      · unfold Tracker.copyToTop; rw [hFD]; exact trackerRunS_pick d newName v hRun hLk
      · unfold Tracker.copyToTop; rw [hFD]; exact tracker_nm_pick t d newName

theorem trackerRunS_copyToTop_at {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {name newName : String} {d : Nat} {v : Value}
    (hRun : TrackerRunS t s0 vals rest alt)
    (hF : Tracker.findDepthAux name t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some v) :
    TrackerRunS (t.copyToTop name newName) s0 (v :: vals) rest alt ∧
    (t.copyToTop name newName).nm.toList.reverse = some newName :: t.nm.toList.reverse :=
  trackerRunS_copyToTop hRun (by unfold lookupSlot; rw [hF]; exact hGet)

theorem trackerRunS_toTop {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {name : String} {d : Nat} {v : Value}
    (hRun : TrackerRunS t s0 vals rest alt)
    (hF : Tracker.findDepthAux name t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some v) :
    TrackerRunS (t.toTop name) s0 (v :: vals.eraseIdx d) rest alt ∧
    (t.toTop name).nm.toList.reverse = some name :: t.nm.toList.reverse.eraseIdx d := by
  have hFD : t.findDepth name = d := by simp [Tracker.findDepth, hF]
  have ⟨hLt, hAt⟩ := findDepthAux_some_lt name t.nm.toList.reverse d hF
  have hLtSz : d < t.nm.size := by simpa using hLt
  refine ⟨?_, ?_⟩
  · unfold Tracker.toTop; rw [hFD]; exact trackerRunS_roll d v hRun hGet
  · unfold Tracker.toTop; rw [hFD]
    rw [tracker_nm_roll t d hLtSz]
    have hBang : t.nm.toList.reverse[d]! = some name := by
      rw [getElem!_pos t.nm.toList.reverse d hLt]
      have := List.getElem?_eq_getElem hLt
      rw [this] at hAt; exact Option.some.inj hAt
    rw [hBang]

theorem trackerRunS_rawBlock {t : Tracker} {s0 : StackState} {vals rest alt vals' : List Value}
    {k : Nat} {prod : Option String} {extras : List StackOp}
    (hRun : TrackerRunS t s0 vals rest alt)
    (hLen' : vals'.length = (match prod with | some _ => 1 | none => 0) + (t.nm.size - k))
    (hExec : runOps extras { s0 with stack := vals ++ rest, altstack := alt } =
             .ok { s0 with stack := vals' ++ rest, altstack := alt }) :
    TrackerRunS (t.rawBlock k prod extras) s0 vals' rest alt := by
  refine ⟨?_, ?_⟩
  · have hRev := rawBlock_nm_reverse t k prod extras
    have hLenRev := congrArg List.length hRev
    cases prod with
    | none =>
        simp only [List.length_reverse, Array.length_toList, List.length_drop] at hLenRev
        simp only at hLen'; omega
    | some n =>
        simp only [List.length_reverse, Array.length_toList, List.length_cons, List.length_drop] at hLenRev
        simp only at hLen'; omega
  · rw [rawBlock_ops_toList, Stack.Eval.runOps_append, hRun.2]
    exact hExec

theorem tracker_nm_drop {t : Tracker} {x : Option String} {xs : List (Option String)}
    (hNm : t.nm.toList.reverse = x :: xs) :
    t.drop.nm.toList.reverse = xs := by
  unfold Tracker.drop Tracker.emit
  rw [toList_reverse_pop, hNm]; rfl

theorem tracker_nm_toAlt {t : Tracker} {x : Option String} {xs : List (Option String)}
    (hNm : t.nm.toList.reverse = x :: xs) :
    t.toAlt.nm.toList.reverse = xs := by
  unfold Tracker.toAlt Tracker.emit
  rw [toList_reverse_pop, hNm]; rfl

theorem tracker_nm_fromAlt {t : Tracker} {xs : List (Option String)} (n : String)
    (hNm : t.nm.toList.reverse = xs) :
    (t.fromAlt n).nm.toList.reverse = some n :: xs := by
  simp [Tracker.fromAlt, Tracker.emit, hNm]

theorem tracker_nm_rename {t : Tracker} {x : Option String} {xs : List (Option String)} (n : String)
    (hNm : t.nm.toList.reverse = x :: xs) :
    (t.rename n).nm.toList.reverse = some n :: xs := by
  have hSzPos : t.nm.size > 0 := by
    have hL := congrArg List.length hNm; simp at hL; omega
  unfold Tracker.rename
  simp only [hSzPos, ↓reduceIte, Array.set!_eq_setIfInBounds, Array.toList_setIfInBounds]
  have hEqL : t.nm.toList = xs.reverse ++ [x] := by
    have := congrArg List.reverse hNm; simpa using this
  have hSzE : t.nm.size - 1 = xs.length := by
    have := congrArg List.length hNm; simp at this; omega
  rw [hSzE, hEqL, List.set_append, if_neg (by simp)]
  simp

theorem tracker_nm_pushInt {t : Tracker} {xs : List (Option String)} (n : String) (v : Int)
    (hNm : t.nm.toList.reverse = xs) :
    (t.pushInt n v).nm.toList.reverse = some n :: xs := by
  simp [Tracker.pushInt, Tracker.emit, hNm]

theorem tracker_nm_pushBytes {t : Tracker} {xs : List (Option String)} (n : String) (bs : ByteArray)
    (hNm : t.nm.toList.reverse = xs) :
    (t.pushBytes n bs).nm.toList.reverse = some n :: xs := by
  simp [Tracker.pushBytes, Tracker.emit, hNm]

theorem tracker_nm_swap {t : Tracker} {x0 x1 : Option String} {xs : List (Option String)}
    (hNm : t.nm.toList.reverse = x0 :: x1 :: xs) :
    t.swap.nm.toList.reverse = x1 :: x0 :: xs := by
  have hSz : t.nm.size = xs.length + 2 := by
    have hL := congrArg List.length hNm; simp at hL; omega
  have h2 : t.nm.size ≥ 2 := by omega
  have hRoll := tracker_nm_roll t 1 (by omega)
  have hEq : t.swap.nm = (t.roll 1).nm := rfl
  rw [hEq, hRoll, hNm]
  rfl

theorem noFlatIfTokens_toAlt {t : Tracker} (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens t.toAlt.ops.toList = true :=
  noFlatIfTokens_emit hT (by simp [noFlatIfTokens])

theorem noFlatIfTokens_fromAlt {t : Tracker} (n : String) (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (t.fromAlt n).ops.toList = true :=
  noFlatIfTokens_emit hT (by simp [noFlatIfTokens])

/-! ## 2. Parametric Byte Reversal & BE ↔ Int Bridges -/

theorem reverseLoop_eq_emitReverse32Loop : ∀ n, P256P384.reverseLoop n = Ec.emitReverse32Loop n
  | 0 => rfl
  | n + 1 => by
      unfold P256P384.reverseLoop Ec.emitReverse32Loop
      rw [reverseLoop_eq_emitReverse32Loop n]; rfl

private theorem ba_append_empty_local (b : ByteArray) : b ++ ByteArray.empty = b := by
  apply byteArray_eq_of_toList_eq
  have hE : ByteArray.empty.toList = [] := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; rfl
  rw [ba_toList_append, hE, List.append_nil]

private theorem extract_1_extract_local (v : ByteArray) (n : Nat) (h : n + 1 ≤ v.size) :
    (v.extract 1 v.size).extract 0 n = v.extract 1 (n + 1) := by
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_extract, ba_toList_extract, ba_toList_extract]
  rw [Nat.sub_zero, List.drop_zero, List.take_take, Nat.add_sub_cancel_right]
  have hMin : min n (v.size - 1) = n := by omega
  rw [hMin]

private theorem revBytes_extract_step_local (v acc : ByteArray) (n : Nat) (h : n + 1 ≤ v.size) :
    revBytes ((v.extract 1 v.size).extract 0 n) ++ (v.extract 0 1 ++ acc) =
    revBytes (v.extract 0 (n + 1)) ++ acc := by
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_append, ba_toList_append, ba_toList_append, revBytes_toList, revBytes_toList,
      extract_1_extract_local v n h, ba_toList_extract, ba_toList_extract, ba_toList_extract]
  simp only [Nat.sub_zero, List.drop_zero, ← List.append_assoc]
  have hSplit : v.toList.take (n + 1) = v.toList.take 1 ++ (v.toList.drop 1).take n := by
    cases hL : v.toList with
    | nil =>
        have h0 := ba_toList_length v
        rw [hL] at h0; simp at h0; omega
    | cons b bs => simp
  rw [hSplit, List.reverse_append, show (v.toList.take 1).reverse = v.toList.take 1 by
    cases hL : v.toList with | nil => rfl | cons b bs => rfl]
  simp

/-- Parametric byte reversal for any positive width `k` (covers `k = 32` and `k = 48`). -/
theorem runOps_reverseOps_valid (k : Nat) (hk : 0 < k) (s : StackState) (v : ByteArray)
    (rest : List Value) (hSz : k ≤ v.size) (hStk : s.stack = .vBytes v :: rest) :
    runOps ([.opcode "OP_0", .swap] ++ P256P384.reverseLoop k ++ [.drop]) s =
      .ok { s with stack := .vBytes (revBytes (v.extract 0 k)) :: rest } := by
  cases k with
  | zero => omega
  | succ m =>
      cases s with | mk stk alt o p pre =>
      simp only at hStk; subst hStk
      rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
      have hInit :
          runOps [.opcode "OP_0", .swap]
            { stack := .vBytes v :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
          .ok { stack := .vBytes v :: .vBigint 0 :: rest, altstack := alt, outputs := o, props := p, preimage := pre } := by
        simp [runOps, stepNonIf, runOpcode, StackState.push, applySwap]
      rw [hInit]; simp only []
      rw [reverseLoop_eq_emitReverse32Loop (m + 1)]
      unfold Ec.emitReverse32Loop
      rw [Stack.Eval.runOps_append]
      have hStep0 :
          runOps Ec.emitReverse32Step
            { stack := .vBytes v :: .vBigint 0 :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
          .ok { stack := .vBytes (v.extract 1 v.size) :: .vBytes (v.extract 0 1) :: rest,
                altstack := alt, outputs := o, props := p, preimage := pre } := by
        have h1NN : ¬ ((1 : Int) < 0) := by decide
        have h1TN : (1 : Int).toNat = 1 := rfl
        have hNotGt : ¬ (1 > v.size) := by omega
        have hCat : v.extract 0 1 ++ ByteArray.empty = v.extract 0 1 := ba_append_empty_local _
        simp [Ec.emitReverse32Step, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
          applyRot, applySwap, asNum?, asInt?, asBytes?, asBytesNum?, asNonNegativeNatNum?,
          liftBytesBin, h1NN, h1TN, hNotGt, hCat]
      rw [hStep0]; simp only []
      have hSz1 : m ≤ (v.extract 1 v.size).size := by
        rw [ba_size_extract v 1 v.size (Nat.le_refl _) (by omega)]; omega
      rw [runOps_emitReverse32Loop_valid m _ (v.extract 1 v.size) (v.extract 0 1) rest hSz1 rfl]
      simp only []
      have hDrop :
          runOps [.drop]
            { stack := .vBytes ((v.extract 1 v.size).extract m (v.extract 1 v.size).size) ::
                       .vBytes (revBytes ((v.extract 1 v.size).extract 0 m) ++ v.extract 0 1) :: rest,
              altstack := alt, outputs := o, props := p, preimage := pre } =
          .ok { stack := .vBytes (revBytes ((v.extract 1 v.size).extract 0 m) ++ v.extract 0 1) :: rest,
                altstack := alt, outputs := o, props := p, preimage := pre } := by
        simp [runOps, stepNonIf, applyDrop]
      rw [hDrop]
      have hRevEq : revBytes ((v.extract 1 v.size).extract 0 m) ++ v.extract 0 1 =
          revBytes (v.extract 0 (m + 1)) := by
        have h := revBytes_extract_step_local v ByteArray.empty m hSz
        simpa [ba_append_empty_local] using h
      rw [hRevEq]

theorem runOps_emitReverse32Ops_p256_valid (s : StackState) (v : ByteArray) (rest : List Value)
    (hSz : 32 ≤ v.size) (hStk : s.stack = .vBytes v :: rest) :
    runOps P256P384.emitReverse32Ops s =
      .ok { s with stack := .vBytes (revBytes (v.extract 0 32)) :: rest } :=
  runOps_reverseOps_valid 32 (by omega) s v rest hSz hStk

theorem runOps_emitReverse32Ops_p256_abort (s : StackState) (v : ByteArray) (rest : List Value)
    (hLt : v.size < 32) (hStk : s.stack = .vBytes v :: rest) :
    ∃ e, runOps P256P384.emitReverse32Ops s = .error e := by
  have hEq : P256P384.emitReverse32Ops = Ec.emitReverse32Ops := by
    unfold P256P384.emitReverse32Ops Ec.emitReverse32Ops
    rw [reverseLoop_eq_emitReverse32Loop]
  rw [hEq]
  exact runOps_emitReverse32Ops_abort s v rest hLt hStk

/-! ### Structural `beToInt` ↔ `decodeMinimalLE` (parametric in `len`) -/

private theorem decodeMagnitudeLE_append_local (xs ys : List UInt8) :
    decodeMagnitudeLE (xs ++ ys) = decodeMagnitudeLE xs + 256 ^ xs.length * decodeMagnitudeLE ys := by
  induction xs with
  | nil => simp [decodeMagnitudeLE]
  | cons b rest ih =>
      simp only [List.cons_append, decodeMagnitudeLE, List.length_cons, ih]
      have hPow : 256 ^ (rest.length + 1) = 256 * 256 ^ rest.length := by
        rw [Nat.pow_succ, Nat.mul_comm]
      rw [hPow, Nat.mul_add, ← Nat.mul_assoc]; omega

private theorem decodeMinimalLE_append_zero_local (bs : ByteArray) :
    decodeMinimalLE (bs ++ ByteArray.mk #[0x00]) = Int.ofNat (decodeMagnitudeLE bs.toList) := by
  unfold decodeMinimalLE
  have hToList : (bs ++ ByteArray.mk #[0x00]).toList = bs.toList ++ [(0 : UInt8)] := by
    have h0 : (ByteArray.mk #[0x00]).toList = [(0 : UInt8)] := by
      rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
    rw [ba_toList_append, h0]
  have hRev : (bs ++ ByteArray.mk #[0x00]).toList.reverse = (0 : UInt8) :: bs.toList.reverse := by
    rw [hToList, List.reverse_append, List.reverse_singleton, List.singleton_append]
  have hNe : (bs ++ ByteArray.mk #[0x00]).size ≠ 0 := by
    rw [ByteArray.size_append]; simp [ba_size_mk]
  have hEmp : (bs ++ ByteArray.mk #[0x00]).isEmpty = false := by
    unfold ByteArray.isEmpty; exact decide_eq_false hNe
  simp only [hRev]
  simp only [show ((0 : UInt8) &&& 0x80) = 0 by decide,
    show ((0 : UInt8) &&& 0x7f) = 0 by decide, List.reverse_reverse]
  rw [decodeMagnitudeLE_append_local]; simp [decodeMagnitudeLE]

private theorem decodeMagnitudeLE_reverse_eq_decodeBEAux_local :
    ∀ (xs : List UInt8) (acc : Nat),
      decodeBEAux acc xs = acc * 256 ^ xs.length + decodeMagnitudeLE xs.reverse
  | [], acc => by simp [decodeBEAux, decodeMagnitudeLE]
  | b :: rest, acc => by
      simp only [decodeBEAux, List.length_cons, List.reverse_cons]
      rw [decodeMagnitudeLE_reverse_eq_decodeBEAux_local rest (acc * 256 + b.toNat)]
      rw [decodeMagnitudeLE_append_local]
      simp only [decodeMagnitudeLE, List.length_reverse, Nat.mul_zero, Nat.add_zero]
      have hPow : 256 ^ (rest.length + 1) = 256 * 256 ^ rest.length := by
        rw [Nat.pow_succ, Nat.mul_comm]
      rw [hPow]
      have hDist : (acc * 256 + b.toNat) * 256 ^ rest.length =
          acc * (256 * 256 ^ rest.length) + b.toNat * 256 ^ rest.length := by
        rw [Nat.add_mul, Nat.mul_assoc]
      rw [hDist, Nat.mul_comm (256 ^ rest.length) b.toNat]; omega

private theorem ba_extract_toList_cons (b : ByteArray) (off k : Nat) (hSz : off + (k + 1) ≤ b.size) :
    (b.extract off (off + (k + 1))).toList =
      b.get off (by omega) :: (b.extract (off + 1) (off + 1 + k)).toList := by
  apply List.ext_getElem
  · rw [ba_toList_length, ba_size_extract b off (off + (k + 1)) hSz (by omega),
        List.length_cons, ba_toList_length, ba_size_extract b (off + 1) (off + 1 + k) (by omega) (by omega)]
    omega
  · intro i hi1 hi2
    have hL1 : (b.extract off (off + (k + 1))).toList = (b.toList.drop off).take (k + 1) := by
      rw [ba_toList_extract]; simp [Nat.add_sub_cancel_left]
    have hL2 : (b.extract (off + 1) (off + 1 + k)).toList = (b.toList.drop (off + 1)).take k := by
      rw [ba_toList_extract]; simp [Nat.add_sub_cancel_left]
    have hG1 : (b.extract off (off + (k + 1))).toList[i]'hi1 =
        b.toList[off + i]'(by rw [ba_toList_length]; rw [ba_toList_length, ba_size_extract b off (off + (k + 1)) hSz (by omega)] at hi1; omega) := by
      have hiD : i < ((b.toList.drop off).take (k + 1)).length := by rwa [← hL1]
      have hS : (b.extract off (off + (k + 1))).toList[i]'hi1 = ((b.toList.drop off).take (k + 1))[i]'hiD := by congr 1
      rw [hS, List.getElem_take, List.getElem_drop]
    rw [hG1]
    cases i with
    | zero =>
        simp only [Nat.add_zero, List.getElem_cons_zero]
        have hData : b.toList[off]'(by rw [ba_toList_length]; omega) = b.data[off]'(by change off < b.size; omega) := by
          simp [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
        exact hData
    | succ j =>
        simp only [List.getElem_cons_succ]
        have hiD : j < ((b.toList.drop (off + 1)).take k).length := by
          rw [← hL2]; simp at hi2; omega
        have hS : (b.extract (off + 1) (off + 1 + k)).toList[j]'(by simp at hi2; omega) =
            ((b.toList.drop (off + 1)).take k)[j]'hiD := by congr 1
        rw [hS, List.getElem_take, List.getElem_drop]
        congr 1; omega

private theorem decodeBEAux_eq_beToIntAux :
    ∀ (k : Nat) (b : ByteArray) (off : Nat) (acc : Nat),
      off + k ≤ b.size →
      Int.ofNat (decodeBEAux acc (b.extract off (off + k)).toList) =
        NistEC.beToIntAux b off k (Int.ofNat acc)
  | 0, b, off, acc, _ => by
      have hE : (b.extract off (off + 0)).toList = [] := by
        rw [ba_toList_extract]; simp
      rw [hE]; rfl
  | k + 1, b, off, acc, hSz => by
      rw [ba_extract_toList_cons b off k hSz]
      simp only [decodeBEAux, NistEC.beToIntAux, NistEC.readByte,
        show off < b.size by omega, ↓reduceDIte]
      have hRec := decodeBEAux_eq_beToIntAux k b (off + 1) (acc * 256 + (b.get off (by omega)).toNat) (by omega)
      rw [hRec]
      simp only [Int.ofNat_eq_natCast, Int.natCast_add, Int.natCast_mul]
      rfl

/-- Parametric `OP_BIN2NUM` of reversed `len` bytes + `0x00` equals `NistEC.beToInt b off len`. -/
theorem decodeMinimalLE_rev_zero_eq_beToInt (b : ByteArray) (off len : Nat)
    (hSz : off + len ≤ b.size) :
    decodeMinimalLE (revBytes (b.extract off (off + len)) ++ ByteArray.mk #[0x00]) =
      NistEC.beToInt b off len := by
  rw [decodeMinimalLE_append_zero_local, revBytes_toList]
  have hBE := decodeMagnitudeLE_reverse_eq_decodeBEAux_local (b.extract off (off + len)).toList 0
  simp only [Nat.zero_mul, Nat.zero_add] at hBE
  rw [← hBE]
  exact decodeBEAux_eq_beToIntAux len b off 0 hSz

theorem beToIntAux_bounds :
    ∀ (len : Nat) (b : ByteArray) (off : Nat) (acc : Int),
      0 ≤ acc →
      0 ≤ NistEC.beToIntAux b off len acc ∧
      NistEC.beToIntAux b off len acc < (acc + 1) * (256 : Int) ^ len
  | 0, _, _, acc, hAcc => by
      simp [NistEC.beToIntAux]; omega
  | k + 1, b, off, acc, hAcc => by
      unfold NistEC.beToIntAux
      have hByteLt : (NistEC.readByte b off : Int) < 256 := by
        unfold NistEC.readByte; split
        · exact Int.ofNat_lt.mpr (UInt8.toNat_lt _)
        · omega
      have hAcc' : 0 ≤ acc * 256 + Int.ofNat (NistEC.readByte b off) := by
        rw [Int.ofNat_eq_natCast]; omega
      have ⟨hLo, hHi⟩ := beToIntAux_bounds k b (off + 1) (acc * 256 + Int.ofNat (NistEC.readByte b off)) hAcc'
      refine ⟨hLo, ?_⟩
      have hPowPos : (0 : Int) < (256 : Int) ^ k := Int.pow_pos (by omega : (0 : Int) < 256)
      have hLe : acc * 256 + Int.ofNat (NistEC.readByte b off) + 1 ≤ (acc + 1) * 256 := by
        rw [Int.ofNat_eq_natCast]; omega
      have hMul : (acc * 256 + Int.ofNat (NistEC.readByte b off) + 1) * (256 : Int) ^ k ≤
          ((acc + 1) * 256) * (256 : Int) ^ k := Int.mul_le_mul_of_nonneg_right hLe (by omega)
      have hPow : (256 : Int) ^ (k + 1) = 256 * (256 : Int) ^ k := by
        rw [Int.pow_succ, Int.mul_comm]
      rw [hPow, ← Int.mul_assoc]; omega

theorem beToInt_nonneg (b : ByteArray) (off len : Nat) : 0 ≤ NistEC.beToInt b off len :=
  (beToIntAux_bounds len b off 0 (by omega)).1

theorem beToInt_lt (b : ByteArray) (off len : Nat) : NistEC.beToInt b off len < (2 : Int) ^ (8 * len) := by
  have h := (beToIntAux_bounds len b off 0 (by omega)).2
  have hPow : (256 : Int) ^ len = (2 : Int) ^ (8 * len) := by
    rw [show (256 : Int) = (2 : Int) ^ 8 by decide, ← Int.pow_mul]
  simpa [hPow] using h

/-! ### Structural `intToBE` ↔ `revBytes (encodeLEList k n)` -/

theorem beOfNatAux_eq_reverse_encodeLEList :
    ∀ (k n : Nat) (acc : List UInt8),
      NistEC.beOfNatAux k n acc = (encodeLEList k n).reverse ++ acc
  | 0, _, acc => by simp [NistEC.beOfNatAux, encodeLEList]
  | k + 1, n, acc => by
      simp only [NistEC.beOfNatAux, encodeLEList, List.reverse_cons, List.append_assoc,
        List.singleton_append]
      exact beOfNatAux_eq_reverse_encodeLEList k (n / 256) (UInt8.ofNat (n % 256) :: acc)

theorem revBytes_encodeLEList_eq_intToBE (k : Nat) (x : Int) (hNN : 0 ≤ x) :
    revBytes (ByteArray.mk (encodeLEList k x.natAbs).toArray) = NistEC.intToBE x k := by
  apply byteArray_eq_of_toList_eq
  rw [revBytes_toList, ba_toList_mk]
  unfold NistEC.intToBE
  rw [ba_toList_mk, beOfNatAux_eq_reverse_encodeLEList, List.append_nil]
  have hNat : x.toNat = x.natAbs := by omega
  rw [hNat]

theorem intToBE_size (x : Int) (k : Nat) : (NistEC.intToBE x k).size = k := by
  unfold NistEC.intToBE
  rw [ba_size_mk, beOfNatAux_eq_reverse_encodeLEList, List.append_nil, List.length_reverse,
      encodeLEList_length]

theorem beToInt_intToBE_of_lt (k : Nat) (x : Int) (hLo : 0 ≤ x) (hHi : x < (2 : Int) ^ (8 * k)) :
    NistEC.beToInt (NistEC.intToBE x k) 0 k = x := by
  have hSz : 0 + k ≤ (NistEC.intToBE x k).size := by rw [intToBE_size]; omega
  rw [← decodeMinimalLE_rev_zero_eq_beToInt (NistEC.intToBE x k) 0 k hSz]
  have hExt : (NistEC.intToBE x k).extract 0 (0 + k) = NistEC.intToBE x k := by
    apply byteArray_eq_of_toList_eq
    rw [ba_toList_extract]; simp only [Nat.zero_add, Nat.sub_zero, List.drop_zero]
    exact List.take_of_length_le (by rw [ba_toList_length, intToBE_size]; exact Nat.le_refl _)
  rw [hExt, decodeMinimalLE_append_zero_local, revBytes_toList]
  unfold NistEC.intToBE
  rw [ba_toList_mk, beOfNatAux_eq_reverse_encodeLEList, List.append_nil, List.reverse_reverse]
  have hDec : ∀ (m n : Nat), n < 256 ^ m → decodeMagnitudeLE (encodeLEList m n) = n := by
    intro m
    induction m with
    | zero => intro n hn; simp at hn; simp [encodeLEList, decodeMagnitudeLE, hn]
    | succ m' ih =>
        intro n hn
        simp only [encodeLEList, decodeMagnitudeLE]
        have hPow : 256 ^ (m' + 1) = 256 * 256 ^ m' := by rw [Nat.pow_succ, Nat.mul_comm]
        have hDivLt : n / 256 < 256 ^ m' := by omega
        rw [ih (n / 256) hDivLt]
        have hMod : (UInt8.ofNat (n % 256)).toNat = n % 256 := by
          simp
        rw [hMod]; omega
  have hPow256 : (256 : Nat) ^ k = 2 ^ (8 * k) := by
    rw [show (256 : Nat) = 2 ^ 8 by decide, ← Nat.pow_mul]
  have hToNatLt : x.toNat < 256 ^ k := by
    rw [hPow256]
    have hPowInt : ((2 ^ (8 * k) : Nat) : Int) = (2 : Int) ^ (8 * k) := by simp
    omega
  rw [hDec k x.toNat hToNatLt, Int.ofNat_eq_natCast]
  omega

theorem beToInt_append_left (a b : ByteArray) (k : Nat) (hA : a.size = k) :
    NistEC.beToInt (a ++ b) 0 k = NistEC.beToInt a 0 k := by
  have hSz1 : 0 + k ≤ (a ++ b).size := by rw [ByteArray.size_append, hA]; omega
  have hSz2 : 0 + k ≤ a.size := by omega
  rw [← decodeMinimalLE_rev_zero_eq_beToInt (a ++ b) 0 k hSz1,
      ← decodeMinimalLE_rev_zero_eq_beToInt a 0 k hSz2]
  have hExt : (a ++ b).extract 0 (0 + k) = a.extract 0 (0 + k) := by
    apply byteArray_eq_of_toList_eq
    rw [ba_toList_extract, ba_toList_extract, ba_toList_append]
    simp only [Nat.zero_add, Nat.sub_zero, List.drop_zero]
    rw [List.take_append_of_le_length (by rw [ba_toList_length]; omega)]
  rw [hExt]

theorem beToInt_append_right (a b : ByteArray) (k : Nat) (hA : a.size = k) (hB : b.size = k) :
    NistEC.beToInt (a ++ b) k k = NistEC.beToInt b 0 k := by
  have hSz1 : k + k ≤ (a ++ b).size := by rw [ByteArray.size_append, hA, hB]; omega
  have hSz2 : 0 + k ≤ b.size := by omega
  rw [← decodeMinimalLE_rev_zero_eq_beToInt (a ++ b) k k hSz1,
      ← decodeMinimalLE_rev_zero_eq_beToInt b 0 k hSz2]
  have hExt : (a ++ b).extract k (k + k) = b.extract 0 (0 + k) := by
    apply byteArray_eq_of_toList_eq
    rw [ba_toList_extract, ba_toList_extract, ba_toList_append]
    simp only [Nat.add_sub_cancel_left, Nat.zero_add, Nat.sub_zero, List.drop_zero]
    have hALen : a.toList.length = k := by rw [ba_toList_length]; exact hA
    rw [List.drop_append_of_le_length (by omega), show k = a.toList.length from hALen.symm,
        List.drop_length, List.nil_append]
  rw [hExt]

/-- Single-byte `decodeMinimalLE` mod 2 equals `b.toNat % 2` for every byte `b : UInt8`. -/
private theorem nist_tmod2_ne_zero_iff (q : Int) :
    Int.tmod q 2 ≠ 0 ↔ q % 2 ≠ 0 := by
  cases q with
  | ofNat n =>
      simp only [Int.ofNat_eq_natCast, Int.tmod_eq_emod_of_nonneg (Int.natCast_nonneg n)]
  | negSucc n =>
      rw [Int.negSucc_eq]
      have hT : Int.tmod (-((n : Int) + 1)) 2 = -(((n : Int) + 1) % 2) := by
        rw [Int.neg_tmod, Int.tmod_eq_emod_of_nonneg (by omega)]
      rw [hT]
      omega

theorem decodeMinimalLE_byte_mod2 (b : UInt8) :
    decodeMinimalLE (ByteArray.mk #[b]) % 2 = Int.ofNat (b.toNat % 2) := by
  unfold decodeMinimalLE
  have hEmp : (ByteArray.mk #[b]).isEmpty = false := by
    unfold ByteArray.isEmpty; simp [ba_size_mk]
  have hRev : (ByteArray.mk #[b]).toList.reverse = [b] := by
    rw [ba_toList_mk]; rfl
  simp only [hRev]
  by_cases hHigh : (b &&& 0x80) = 0
  · simp only [hHigh, List.reverse_nil, List.nil_append]
    have hLt128 : b.toNat < 128 := by
      have hTB : (b &&& 0x80).toNat.testBit 7 = (0 : UInt8).toNat.testBit 7 :=
        congrArg (fun x : UInt8 => x.toNat.testBit 7) hHigh
      have hNat : (b &&& 0x80).toNat = b.toNat &&& 128 := by
        change (b.toBitVec &&& (0x80 : BitVec 8)).toNat = b.toNat &&& 128
        simp [BitVec.toNat_and]
      rw [hNat, Nat.testBit_and] at hTB
      have h128 : (128 : Nat).testBit 7 = true := by decide
      have h0 : (0 : UInt8).toNat.testBit 7 = false := by decide
      rw [h128, h0, Bool.and_true, Nat.testBit_eq_decide_div_mod_eq] at hTB
      have hBLt := UInt8.toNat_lt b
      have hMod : b.toNat / 2 ^ 7 % 2 ≠ 1 := by simpa using hTB
      omega
    have hAnd7f : b &&& 0x7f = b := by
      apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change (b.toBitVec &&& (0x7f : BitVec 8)).toNat = b.toNat
      rw [BitVec.toNat_and]
      have h7f : (0x7f : BitVec 8).toNat = 2 ^ 7 - 1 := by decide
      rw [h7f, Nat.and_two_pow_sub_one_eq_mod]
      exact Nat.mod_eq_of_lt hLt128
    simp [hAnd7f, decodeMagnitudeLE]
  · have hBeq : ((b &&& 0x80) == 0) = false := beq_eq_false_iff_ne.mpr hHigh
    simp only [List.reverse_nil,
      List.nil_append, decodeMagnitudeLE, Nat.mul_zero, Nat.add_zero]
    have h7f : (b &&& 0x7f).toNat = b.toNat % 128 := by
      change (b.toBitVec &&& (0x7f : BitVec 8)).toNat = b.toNat % 128
      rw [BitVec.toNat_and]
      have hC : (0x7f : BitVec 8).toNat = 2 ^ 7 - 1 := by decide
      rw [hC, Nat.and_two_pow_sub_one_eq_mod]; rfl
    rw [h7f, Int.ofNat_eq_natCast]; omega

theorem clampBytes_size (v : ByteArray) (want : Nat) : (NistEC.clampBytes v want).size = want := by
  unfold NistEC.clampBytes
  have hLe : want ≤ (v ++ ByteArray.mk (Array.replicate want (0 : UInt8))).size := by
    have hR : (ByteArray.mk (Array.replicate want (0 : UInt8))).size = want := by
      rw [ba_size_mk]; simp
    rw [ByteArray.size_append, hR]; omega
  rw [ba_size_extract _ 0 want hLe (by omega)]; omega

/-- Parametric encoding of a single non-negative `x < 2^(8*k)` into `k`-byte BE. -/
theorem runOps_intToBEOps_valid (k : Nat) (hk : 0 < k) (s : StackState) (x : Int) (rest : List Value)
    (hLo : 0 ≤ x) (hHi : x < (2 : Int) ^ (8 * k))
    (hStk : s.stack = .vBigint x :: rest) :
    runOps ([.push (.bigint (Int.ofNat (k + 1))), .opcode "OP_NUM2BIN",
             .push (.bigint (Int.ofNat k)), .opcode "OP_SPLIT", .drop]
            ++ ([.opcode "OP_0", .swap] ++ P256P384.reverseLoop k ++ [.drop])) s =
      .ok { s with stack := .vBytes (NistEC.intToBE x k) :: rest } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  rw [Stack.Eval.runOps_append]
  have hPow : 256 ^ k = 2 ^ (8 * k) := by
    rw [show (256 : Nat) = 2 ^ 8 by decide, ← Nat.pow_mul]
  have hLt : x.natAbs < 128 * 256 ^ k := by
    have hX : (x.natAbs : Int) = x := by omega
    have hPowInt : ((2 ^ (8 * k) : Nat) : Int) = (2 : Int) ^ (8 * k) := by simp
    rw [hPow]; omega
  obtain ⟨enc, hEnc, hEncSz, hExtK⟩ := num2binEncode?_signed_ok k x hLt
  have hK1NN : ¬ ((k : Int) + 1 < 0) := by omega
  have hK1TN : ((k : Int) + 1).toNat = k + 1 := by omega
  have hKNN : ¬ ((k : Int) < 0) := by omega
  have hKTN : (k : Int).toNat = k := by omega
  have hNotGt : ¬ (k > enc.size) := by omega
  have hPre :
      runOps [.push (.bigint (Int.ofNat (k + 1))), .opcode "OP_NUM2BIN",
              .push (.bigint (Int.ofNat k)), .opcode "OP_SPLIT", .drop]
        { stack := .vBigint x :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (enc.extract 0 k) :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, applyDrop,
      asNum?, asInt?, asBytes?, asBytesNum?, asNonNegativeNatNum?,
      hK1NN, hK1TN, hKNN, hKTN, hEnc, hNotGt]
  rw [hPre]; simp only []
  have hExtSz : (enc.extract 0 k).size = k := by
    rw [ba_size_extract enc 0 k (by omega) (by omega)]; omega
  rw [runOps_reverseOps_valid k hk _ (enc.extract 0 k) rest (by omega) rfl]
  have hExtAll : (enc.extract 0 k).extract 0 k = enc.extract 0 k := by
    apply byteArray_eq_of_toList_eq
    rw [ba_toList_extract]; simp only [Nat.sub_zero, List.drop_zero]
    exact List.take_of_length_le (by rw [ba_toList_length, hExtSz]; exact Nat.le_refl _)
  rw [hExtAll]
  have hExtEq : enc.extract 0 k = ByteArray.mk (encodeLEList k x.natAbs).toArray := by
    apply byteArray_eq_of_toList_eq; rw [hExtK, ba_toList_mk]
  rw [hExtEq, revBytes_encodeLEList_eq_intToBE k x hLo]

/-! ## 3. Curve Bridge & Parametric Field / Group / Point-Codec Proofs -/

/-- Bridges `Stack.P256P384.{CurveParams, GroupParams}` with `Crypto.NistEC.Params`
for both NIST P-256 and NIST P-384. -/
structure CurveBridge (c : P256P384.CurveParams) (g : P256P384.GroupParams)
    (nc : NistEC.Params) : Prop where
  fieldP_eq        : c.fieldP = nc.p
  fieldP_pos       : 0 < nc.p
  fieldP_lt        : nc.p < (2 : Int) ^ (8 * nc.coordBytes)
  fieldPMinus2_eq  : c.fieldPMinus2 = nc.p - 2
  coordBytes_eq    : c.coordBytes = nc.coordBytes
  coordBytes_pos   : 0 < nc.coordBytes
  rev_eq           : c.reverseBytes =
      [.opcode "OP_0", .swap] ++ P256P384.reverseLoop nc.coordBytes ++ [.drop]
  invIter_eq       :
      (if P256P384.bitLengthInt c.fieldPMinus2 ≥ 2
       then P256P384.bitLengthInt c.fieldPMinus2 - 1 else 0) = nc.invIterCount
  invIter_pos      : 0 < nc.invIterCount
  groupN_eq        : g.n = nc.n
  groupN_pos       : 0 < nc.n
  groupNMinus2_eq  : g.nMinus2 = nc.n - 2
  groupInvIter_eq  :
      (if P256P384.bitLengthInt g.nMinus2 ≥ 2
       then P256P384.bitLengthInt g.nMinus2 - 1 else 0) = nc.groupInvIterCount
  groupInvIter_pos : 0 < nc.groupInvIterCount
  sqrtIter_eq      :
      (if P256P384.bitLengthInt nc.sqrtExp ≥ 2
       then P256P384.bitLengthInt nc.sqrtExp - 1 else 0) = nc.sqrtIterCount
  sqrtIter_pos     : 0 < nc.sqrtIterCount
  startBit_eq      : P256P384.computeStartBit g = nc.mulStartBit
  gPoint_size      :
      (P256P384.bigintToBytes nc.gx nc.coordBytes ++
       P256P384.bigintToBytes nc.gy nc.coordBytes).size = 2 * nc.coordBytes
  gPoint_x         :
      NistEC.beToInt
        (P256P384.bigintToBytes nc.gx nc.coordBytes ++
         P256P384.bigintToBytes nc.gy nc.coordBytes) 0 nc.coordBytes = nc.gx
  gPoint_y         :
      NistEC.beToInt
        (P256P384.bigintToBytes nc.gx nc.coordBytes ++
         P256P384.bigintToBytes nc.gy nc.coordBytes) nc.coordBytes nc.coordBytes = nc.gy
  gx_lt            : nc.gx < nc.p
  gy_lt            : nc.gy < nc.p
  g_onCurve_eq     :
      NistEC.fMul nc nc.gy nc.gy =
        NistEC.fAdd nc
          (NistEC.fSub nc (NistEC.fMul nc (NistEC.fMul nc nc.gx nc.gx) nc.gx) (NistEC.fMul nc nc.gx 3))
          nc.b

section BridgeInstances
set_option maxRecDepth 4096

theorem p256Bridge : CurveBridge P256P384.p256Params P256P384.p256Group NistEC.p256Params :=
  { fieldP_eq        := rfl
  , fieldP_pos       := by decide
  , fieldP_lt        := by decide
  , fieldPMinus2_eq  := rfl
  , coordBytes_eq    := rfl
  , coordBytes_pos   := by decide
  , rev_eq           := rfl
  , invIter_eq       := rfl
  , invIter_pos      := by decide
  , groupN_eq        := rfl
  , groupN_pos       := by decide
  , groupNMinus2_eq  := rfl
  , groupInvIter_eq  := rfl
  , groupInvIter_pos := by decide
  , sqrtIter_eq      := rfl
  , sqrtIter_pos     := by decide
  , startBit_eq      := rfl
  , gPoint_size      := by rw [ByteArray.size_append]; rfl
  , gPoint_x         := by
      change NistEC.beToInt (P256P384.bigintToBytes NistEC.p256Params.gx 32 ++
                             P256P384.bigintToBytes NistEC.p256Params.gy 32) 0 32 = _
      rw [beToInt_append_left _ _ 32 rfl]; rfl
  , gPoint_y         := by
      change NistEC.beToInt (P256P384.bigintToBytes NistEC.p256Params.gx 32 ++
                             P256P384.bigintToBytes NistEC.p256Params.gy 32) 32 32 = _
      rw [beToInt_append_right _ _ 32 rfl rfl]; rfl
  , gx_lt            := by decide
  , gy_lt            := by decide
  , g_onCurve_eq     := by decide }

set_option exponentiation.threshold 512 in
theorem p384Bridge : CurveBridge P256P384.p384Params P256P384.p384Group NistEC.p384Params :=
  { fieldP_eq        := rfl
  , fieldP_pos       := by decide
  , fieldP_lt        := by decide
  , fieldPMinus2_eq  := rfl
  , coordBytes_eq    := rfl
  , coordBytes_pos   := by decide
  , rev_eq           := rfl
  , invIter_eq       := rfl
  , invIter_pos      := by decide
  , groupN_eq        := rfl
  , groupN_pos       := by decide
  , groupNMinus2_eq  := rfl
  , groupInvIter_eq  := rfl
  , groupInvIter_pos := by decide
  , sqrtIter_eq      := rfl
  , sqrtIter_pos     := by decide
  , startBit_eq      := rfl
  , gPoint_size      := by rw [ByteArray.size_append]; rfl
  , gPoint_x         := by
      change NistEC.beToInt (P256P384.bigintToBytes NistEC.p384Params.gx 48 ++
                             P256P384.bigintToBytes NistEC.p384Params.gy 48) 0 48 = _
      rw [beToInt_append_left _ _ 48 rfl]; rfl
  , gPoint_y         := by
      change NistEC.beToInt (P256P384.bigintToBytes NistEC.p384Params.gx 48 ++
                             P256P384.bigintToBytes NistEC.p384Params.gy 48) 48 48 = _
      rw [beToInt_append_right _ _ 48 rfl rfl]; rfl
  , gx_lt            := by decide
  , gy_lt            := by decide
  , g_onCurve_eq     := by decide }

end BridgeInstances

theorem modP_bounds {m : Int} (hm : 0 < m) (a : Int) : 0 ≤ NistEC.modP m a ∧ NistEC.modP m a < m := by
  unfold NistEC.modP
  exact ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ hm⟩

theorem powBitsLoop_bounds {m : Int} (hm : 0 < m) (base exp : Int) :
    ∀ (k : Nat) (acc : Int), 0 < k → 0 ≤ NistEC.powBitsLoop m base exp k acc ∧ NistEC.powBitsLoop m base exp k acc < m
  | 0, _, hk => by omega
  | 1, acc, _ => by
      unfold NistEC.powBitsLoop
      dsimp only
      split
      · exact modP_bounds hm _
      · exact modP_bounds hm _
  | k + 2, acc, _ => by
      unfold NistEC.powBitsLoop
      exact powBitsLoop_bounds hm base exp (k + 1) _ (by omega)

/-! ### Field & Group Arithmetic Tracker Lemmas -/

theorem fieldModOpsP_eq : P256P384.fieldModOpsP = Ec.fieldModOps := rfl
theorem groupModOpsP_eq : P256P384.groupModOpsP = Ec.fieldModOps := rfl

theorem trackerRunS_cFieldMod {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {aName resultName : String} {c : P256P384.CurveParams} {d : Nat} {a : Int}
    (hP : 0 < c.fieldP)
    (hRun : TrackerRunS t s0 vals rest alt)
    (hF : Tracker.findDepthAux aName t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some (.vBigint a)) :
    TrackerRunS (cFieldMod t aName resultName c) s0
      (.vBigint (NistEC.modP c.fieldP a) :: vals.eraseIdx d) rest alt ∧
    (cFieldMod t aName resultName c).nm.toList.reverse =
      some resultName :: t.nm.toList.reverse.eraseIdx d := by
  unfold cFieldMod cPushFieldP
  have ⟨hTop, hNmTop⟩ := trackerRunS_toTop hRun hF hGet
  have hPush := trackerRunS_pushInt "_fmod_p" c.fieldP hTop
  have hNmPush : ((t.toTop aName).pushInt "_fmod_p" c.fieldP).nm.toList.reverse =
      some "_fmod_p" :: some aName :: t.nm.toList.reverse.eraseIdx d := by
    simp [Tracker.pushInt, Tracker.emit, hNmTop]
  have hLt : d < vals.length := by
    have ⟨hLtNm, _⟩ := findDepthAux_some_lt aName t.nm.toList.reverse d hF
    rw [hRun.1]; simpa using hLtNm
  have hLen' : (.vBigint (NistEC.modP c.fieldP a) :: vals.eraseIdx d).length =
      1 + (((t.toTop aName).pushInt "_fmod_p" c.fieldP).nm.size - 2) := by
    have hSz := congrArg List.length hNmPush
    simp only [List.length_reverse, Array.length_toList, List.length_cons] at hSz
    have hL1 : (vals.eraseIdx d).length = vals.length - 1 := List.length_eraseIdx_of_lt hLt
    have hL2 : (t.nm.toList.reverse.eraseIdx d).length = t.nm.size - 1 := by
      rw [List.length_eraseIdx_of_lt (by simp [← hRun.1]; exact hLt)]; simp
    simp only [List.length_cons, hL1, hSz, hL2, hRun.1]; omega
  refine ⟨trackerRunS_rawBlock hPush hLen' ?_, ?_⟩
  · rw [fieldModOpsP_eq]
    simpa [NistEC.modP] using runOps_fieldModOps _ a c.fieldP (vals.eraseIdx d ++ rest) hP rfl
  · rw [rawBlock_nm_reverse, hNmPush]; rfl

/-- Generic binary field op accepting any `v1 v2` with `asNum? v1 = some a ∧ asNum? v2 = some b`
(handles both `.vBigint` and `.vBool` flags such as `_cond` in `cAffineAdd` / `cSelectCoord`). -/
theorem trackerRunS_cFieldBinOp {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {aName bName resultName tmpName op : String} {c : P256P384.CurveParams}
    {da db : Nat} {va vb : Value} {a b : Int} {f : Int → Int → Int}
    (hP : 0 < c.fieldP)
    (hOp : ∀ (s : StackState) (r : List Value),
        s.stack = vb :: va :: r →
        runOps [.opcode op] s = .ok { s with stack := .vBigint (f a b) :: r })
    (hRun : TrackerRunS t s0 vals rest alt)
    (hFa : Tracker.findDepthAux aName t.nm.toList.reverse = some da)
    (hGa : vals[da]? = some va)
    (hFb : Tracker.findDepthAux bName (some aName :: t.nm.toList.reverse.eraseIdx da) = some db)
    (hGb : (va :: vals.eraseIdx da)[db]? = some vb)
    (hDbPos : db ≥ 1) :
    let t1 := t.toTop aName
    let t2 := t1.toTop bName
    let t3 := t2.rawBlock 2 (some tmpName) [.opcode op]
    let t4 := cFieldMod t3 tmpName resultName c
    TrackerRunS t4 s0
      (.vBigint (NistEC.modP c.fieldP (f a b)) :: (vals.eraseIdx da).eraseIdx (db - 1)) rest alt ∧
    t4.nm.toList.reverse =
      some resultName :: (t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1) := by
  have ⟨hTop1, hNm1⟩ := trackerRunS_toTop hRun hFa hGa
  rw [← hNm1] at hFb
  have ⟨hTop2, hNm2⟩ := trackerRunS_toTop hTop1 hFb hGb
  have hErVals : (va :: vals.eraseIdx da).eraseIdx db = va :: (vals.eraseIdx da).eraseIdx (db - 1) := by
    cases db with
    | zero => omega
    | succ k => simp
  have hErNm : (some aName :: t.nm.toList.reverse.eraseIdx da).eraseIdx db =
      some aName :: (t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1) := by
    cases db with
    | zero => omega
    | succ k => simp
  rw [hErVals] at hTop2
  rw [hNm1, hErNm] at hNm2
  have hLta : da < vals.length := by
    have ⟨hLtNm, _⟩ := findDepthAux_some_lt aName t.nm.toList.reverse da hFa
    rw [hRun.1]; simpa using hLtNm
  have hLtb : db - 1 < (vals.eraseIdx da).length := by
    have ⟨hLtNm, _⟩ := findDepthAux_some_lt bName (t.toTop aName).nm.toList.reverse db hFb
    rw [hNm1] at hLtNm
    rw [List.length_eraseIdx_of_lt hLta]
    have hT : (t.nm.toList.reverse.eraseIdx da).length = t.nm.size - 1 := by
      rw [List.length_eraseIdx_of_lt (by simp [← hRun.1]; exact hLta)]; simp
    simp only [List.length_cons, hT] at hLtNm; rw [hRun.1]; omega
  have hLen3 : (.vBigint (f a b) :: (vals.eraseIdx da).eraseIdx (db - 1)).length =
      1 + (((t.toTop aName).toTop bName).nm.size - 2) := by
    have hSz := congrArg List.length hNm2
    simp only [List.length_reverse, Array.length_toList, List.length_cons] at hSz
    have hL1 : ((vals.eraseIdx da).eraseIdx (db - 1)).length = (vals.eraseIdx da).length - 1 :=
      List.length_eraseIdx_of_lt hLtb
    have hL2 : ((t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1)).length =
        (t.nm.toList.reverse.eraseIdx da).length - 1 := by
      apply List.length_eraseIdx_of_lt
      rw [List.length_eraseIdx_of_lt (by simp [← hRun.1]; exact hLta)]
      rw [List.length_eraseIdx_of_lt hLta] at hLtb
      simp [← hRun.1]; exact hLtb
    rw [List.length_eraseIdx_of_lt hLta] at hL1
    have hT : (t.nm.toList.reverse.eraseIdx da).length = t.nm.size - 1 := by
      rw [List.length_eraseIdx_of_lt (by simp [← hRun.1]; exact hLta)]; simp
    simp only [List.length_cons, hL1, hSz, hL2, hT, hRun.1]; omega
  have hRaw : TrackerRunS (((t.toTop aName).toTop bName).rawBlock 2 (some tmpName) [.opcode op]) s0
      (.vBigint (f a b) :: (vals.eraseIdx da).eraseIdx (db - 1)) rest alt := by
    apply trackerRunS_rawBlock hTop2 hLen3
    exact hOp _ ((vals.eraseIdx da).eraseIdx (db - 1) ++ rest) rfl
  have hNm3 : (((t.toTop aName).toTop bName).rawBlock 2 (some tmpName) [.opcode op]).nm.toList.reverse =
      some tmpName :: (t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1) := by
    rw [rawBlock_nm_reverse, hNm2]; rfl
  have hMod := trackerRunS_cFieldMod (resultName := resultName) (d := 0) (a := f a b) hP hRaw
    (by rw [hNm3]; exact findDepthAux_cons_eq _ _) rfl
  simpa [hNm3] using hMod

theorem trackerRunS_cFieldAdd {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {aName bName resultName : String} {c : P256P384.CurveParams}
    {da db : Nat} {a b : Int}
    (hP : 0 < c.fieldP)
    (hRun : TrackerRunS t s0 vals rest alt)
    (hFa : Tracker.findDepthAux aName t.nm.toList.reverse = some da)
    (hGa : vals[da]? = some (.vBigint a))
    (hFb : Tracker.findDepthAux bName (some aName :: t.nm.toList.reverse.eraseIdx da) = some db)
    (hGb : (.vBigint a :: vals.eraseIdx da)[db]? = some (.vBigint b))
    (hDbPos : db ≥ 1) :
    TrackerRunS (cFieldAdd t aName bName resultName c) s0
      (.vBigint (NistEC.addP c.fieldP a b) :: (vals.eraseIdx da).eraseIdx (db - 1)) rest alt ∧
    (cFieldAdd t aName bName resultName c).nm.toList.reverse =
      some resultName :: (t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1) :=
  trackerRunS_cFieldBinOp (f := (· + ·)) hP
    (fun s r h => by
      cases s; simp only at h; subst h
      simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
    hRun hFa hGa hFb hGb hDbPos

theorem trackerRunS_cFieldSub {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {aName bName resultName : String} {c : P256P384.CurveParams}
    {da db : Nat} {a b : Int}
    (hP : 0 < c.fieldP)
    (hRun : TrackerRunS t s0 vals rest alt)
    (hFa : Tracker.findDepthAux aName t.nm.toList.reverse = some da)
    (hGa : vals[da]? = some (.vBigint a))
    (hFb : Tracker.findDepthAux bName (some aName :: t.nm.toList.reverse.eraseIdx da) = some db)
    (hGb : (.vBigint a :: vals.eraseIdx da)[db]? = some (.vBigint b))
    (hDbPos : db ≥ 1) :
    TrackerRunS (cFieldSub t aName bName resultName c) s0
      (.vBigint (NistEC.subP c.fieldP a b) :: (vals.eraseIdx da).eraseIdx (db - 1)) rest alt ∧
    (cFieldSub t aName bName resultName c).nm.toList.reverse =
      some resultName :: (t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1) :=
  trackerRunS_cFieldBinOp (f := (· - ·)) hP
    (fun s r h => by
      cases s; simp only at h; subst h
      simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
    hRun hFa hGa hFb hGb hDbPos

theorem trackerRunS_cFieldMul {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {aName bName resultName : String} {c : P256P384.CurveParams}
    {da db : Nat} {va vb : Value} {a b : Int}
    (hP : 0 < c.fieldP)
    (hNa : asNum? va = some a) (hNb : asNum? vb = some b)
    (hRun : TrackerRunS t s0 vals rest alt)
    (hFa : Tracker.findDepthAux aName t.nm.toList.reverse = some da)
    (hGa : vals[da]? = some va)
    (hFb : Tracker.findDepthAux bName (some aName :: t.nm.toList.reverse.eraseIdx da) = some db)
    (hGb : (va :: vals.eraseIdx da)[db]? = some vb)
    (hDbPos : db ≥ 1) :
    TrackerRunS (cFieldMul t aName bName resultName c) s0
      (.vBigint (NistEC.mulP c.fieldP a b) :: (vals.eraseIdx da).eraseIdx (db - 1)) rest alt ∧
    (cFieldMul t aName bName resultName c).nm.toList.reverse =
      some resultName :: (t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1) :=
  trackerRunS_cFieldBinOp (f := (· * ·)) hP
    (fun s r h => by cases s; simp only at h; subst h; simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, hNa, hNb])
    hRun hFa hGa hFb hGb hDbPos

theorem trackerRunS_cFieldMulConst2 {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {aName resultName : String} {c : P256P384.CurveParams} {d : Nat} {a : Int}
    (hP : 0 < c.fieldP)
    (hRun : TrackerRunS t s0 vals rest alt)
    (hF : Tracker.findDepthAux aName t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some (.vBigint a)) :
    TrackerRunS (cFieldMulConst t aName 2 resultName c) s0
      (.vBigint (NistEC.modP c.fieldP (2 * a)) :: vals.eraseIdx d) rest alt ∧
    (cFieldMulConst t aName 2 resultName c).nm.toList.reverse =
      some resultName :: t.nm.toList.reverse.eraseIdx d := by
  unfold cFieldMulConst
  simp only [↓reduceIte]
  have ⟨hTop, hNmTop⟩ := trackerRunS_toTop hRun hF hGet
  have hLt : d < vals.length := by
    have ⟨hLtNm, _⟩ := findDepthAux_some_lt aName t.nm.toList.reverse d hF
    rw [hRun.1]; simpa using hLtNm
  have hLen' : (.vBigint (2 * a) :: vals.eraseIdx d).length = 1 + ((t.toTop aName).nm.size - 1) := by
    have hSz := congrArg List.length hNmTop
    simp only [List.length_reverse, Array.length_toList, List.length_cons] at hSz
    have hL1 : (vals.eraseIdx d).length = vals.length - 1 := List.length_eraseIdx_of_lt hLt
    have hL2 : (t.nm.toList.reverse.eraseIdx d).length = t.nm.size - 1 := by
      rw [List.length_eraseIdx_of_lt (by simp [← hRun.1]; exact hLt)]; simp
    simp only [List.length_cons, hL1, hSz, hL2, hRun.1]; omega
  have hRaw : TrackerRunS ((t.toTop aName).rawBlock 1 (some "_fmc_prod") [.opcode "OP_2MUL"]) s0
      (.vBigint (2 * a) :: vals.eraseIdx d) rest alt := by
    apply trackerRunS_rawBlock hTop hLen'
    simp [runOps, stepNonIf, runOpcode, liftIntUnary, StackState.pop?, StackState.push]
  have hNmRaw : ((t.toTop aName).rawBlock 1 (some "_fmc_prod") [.opcode "OP_2MUL"]).nm.toList.reverse =
      some "_fmc_prod" :: t.nm.toList.reverse.eraseIdx d := by
    rw [rawBlock_nm_reverse, hNmTop]; rfl
  have hMod := trackerRunS_cFieldMod (resultName := resultName) (d := 0) (a := 2 * a) hP hRaw
    (by rw [hNmRaw]; exact findDepthAux_cons_eq _ _) rfl
  simpa [hNmRaw] using hMod

theorem trackerRunS_cFieldMulConstNe2 {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {aName resultName : String} {cv : Int} {c : P256P384.CurveParams} {d : Nat} {a : Int}
    (hP : 0 < c.fieldP) (hNe2 : cv ≠ 2)
    (hRun : TrackerRunS t s0 vals rest alt)
    (hF : Tracker.findDepthAux aName t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some (.vBigint a)) :
    TrackerRunS (cFieldMulConst t aName cv resultName c) s0
      (.vBigint (NistEC.mulP c.fieldP a cv) :: vals.eraseIdx d) rest alt ∧
    (cFieldMulConst t aName cv resultName c).nm.toList.reverse =
      some resultName :: t.nm.toList.reverse.eraseIdx d := by
  unfold cFieldMulConst
  simp only [hNe2, ↓reduceIte]
  have ⟨hTop, hNmTop⟩ := trackerRunS_toTop hRun hF hGet
  have hLt : d < vals.length := by
    have ⟨hLtNm, _⟩ := findDepthAux_some_lt aName t.nm.toList.reverse d hF
    rw [hRun.1]; simpa using hLtNm
  have hLen' : (.vBigint (a * cv) :: vals.eraseIdx d).length = 1 + ((t.toTop aName).nm.size - 1) := by
    have hSz := congrArg List.length hNmTop
    simp only [List.length_reverse, Array.length_toList, List.length_cons] at hSz
    have hL1 : (vals.eraseIdx d).length = vals.length - 1 := List.length_eraseIdx_of_lt hLt
    have hL2 : (t.nm.toList.reverse.eraseIdx d).length = t.nm.size - 1 := by
      rw [List.length_eraseIdx_of_lt (by simp [← hRun.1]; exact hLt)]; simp
    simp only [List.length_cons, hL1, hSz, hL2, hRun.1]; omega
  have hRaw : TrackerRunS ((t.toTop aName).rawBlock 1 (some "_fmc_prod") [.push (.bigint cv), .opcode "OP_MUL"]) s0
      (.vBigint (a * cv) :: vals.eraseIdx d) rest alt := by
    apply trackerRunS_rawBlock hTop hLen'
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]
  have hNmRaw : ((t.toTop aName).rawBlock 1 (some "_fmc_prod") [.push (.bigint cv), .opcode "OP_MUL"]).nm.toList.reverse =
      some "_fmc_prod" :: t.nm.toList.reverse.eraseIdx d := by
    rw [rawBlock_nm_reverse, hNmTop]; rfl
  have hMod := trackerRunS_cFieldMod (resultName := resultName) (d := 0) (a := a * cv) hP hRaw
    (by rw [hNmRaw]; exact findDepthAux_cons_eq _ _) rfl
  simpa [hNmRaw, NistEC.mulP] using hMod

theorem trackerRunS_cFieldSqr {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {aName resultName : String} {c : P256P384.CurveParams} {d : Nat} {a : Int}
    (hP : 0 < c.fieldP)
    (hRun : TrackerRunS t s0 vals rest alt)
    (hF : Tracker.findDepthAux aName t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some (.vBigint a))
    (hNe : aName ≠ "_fsqr_copy") :
    TrackerRunS (cFieldSqr t aName resultName c) s0
      (.vBigint (NistEC.mulP c.fieldP a a) :: vals.eraseIdx d) rest alt ∧
    (cFieldSqr t aName resultName c).nm.toList.reverse =
      some resultName :: t.nm.toList.reverse.eraseIdx d := by
  unfold cFieldSqr
  have ⟨hCopy, hNmCopy⟩ := trackerRunS_copyToTop_at (newName := "_fsqr_copy") hRun hF hGet
  have hFa : Tracker.findDepthAux aName (t.copyToTop aName "_fsqr_copy").nm.toList.reverse = some (d + 1) := by
    rw [hNmCopy, findDepthAux_cons_ne _ (by intro h; exact hNe (Option.some.inj h).symm), hF]; rfl
  have hGa : (.vBigint a :: vals)[d + 1]? = some (.vBigint a) := by simpa using hGet
  have hFb : Tracker.findDepthAux "_fsqr_copy"
      (some aName :: (t.copyToTop aName "_fsqr_copy").nm.toList.reverse.eraseIdx (d + 1)) = some 1 := by
    rw [hNmCopy, List.eraseIdx_cons_succ, findDepthAux_cons_ne _ (by intro h; exact hNe (Option.some.inj h)),
        findDepthAux_cons_eq]; rfl
  have hGb : (.vBigint a :: (.vBigint a :: vals).eraseIdx (d + 1))[1]? = some (.vBigint a) := by simp
  have hMul := trackerRunS_cFieldMul (resultName := resultName) hP rfl rfl hCopy hFa hGa hFb hGb (by omega)
  simpa [hNmCopy] using hMul

/-! ### Group-Order Arithmetic Tracker Lemmas (`cGroupMod`, `cEmitScalarReduce`, `cGroupMul`) -/

theorem trackerRunS_cGroupMod {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {aName resultName : String} {g : P256P384.GroupParams} {d : Nat} {a : Int}
    (hN : 0 < g.n)
    (hRun : TrackerRunS t s0 vals rest alt)
    (hF : Tracker.findDepthAux aName t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some (.vBigint a)) :
    TrackerRunS (cGroupMod t aName resultName g) s0
      (.vBigint (NistEC.modP g.n a) :: vals.eraseIdx d) rest alt ∧
    (cGroupMod t aName resultName g).nm.toList.reverse =
      some resultName :: t.nm.toList.reverse.eraseIdx d := by
  unfold cGroupMod cPushGroupN
  have ⟨hTop, hNmTop⟩ := trackerRunS_toTop hRun hF hGet
  have hPush := trackerRunS_pushInt "_gmod_n" g.n hTop
  have hNmPush : ((t.toTop aName).pushInt "_gmod_n" g.n).nm.toList.reverse =
      some "_gmod_n" :: some aName :: t.nm.toList.reverse.eraseIdx d := by
    simp [Tracker.pushInt, Tracker.emit, hNmTop]
  have hLt : d < vals.length := by
    have ⟨hLtNm, _⟩ := findDepthAux_some_lt aName t.nm.toList.reverse d hF
    rw [hRun.1]; simpa using hLtNm
  have hLen' : (.vBigint (NistEC.modP g.n a) :: vals.eraseIdx d).length =
      1 + (((t.toTop aName).pushInt "_gmod_n" g.n).nm.size - 2) := by
    have hSz := congrArg List.length hNmPush
    simp only [List.length_reverse, Array.length_toList, List.length_cons] at hSz
    have hL1 : (vals.eraseIdx d).length = vals.length - 1 := List.length_eraseIdx_of_lt hLt
    have hL2 : (t.nm.toList.reverse.eraseIdx d).length = t.nm.size - 1 := by
      rw [List.length_eraseIdx_of_lt (by simp [← hRun.1]; exact hLt)]; simp
    simp only [List.length_cons, hL1, hSz, hL2, hRun.1]; omega
  refine ⟨trackerRunS_rawBlock hPush hLen' ?_, ?_⟩
  · rw [groupModOpsP_eq]
    simpa [NistEC.modP] using runOps_fieldModOps _ a g.n (vals.eraseIdx d ++ rest) hN rfl
  · rw [rawBlock_nm_reverse, hNmPush]; rfl

theorem trackerRunS_cEmitScalarReduce {t : Tracker} {s0 : StackState} {vs rest alt : List Value}
    {x : Option String} {xs : List (Option String)}
    {resultName : String} {g : P256P384.GroupParams} {a : Int}
    (hN : 0 < g.n)
    (hRun : TrackerRunS t s0 (.vBigint a :: vs) rest alt)
    (hNm : t.nm.toList.reverse = x :: xs) :
    TrackerRunS (cEmitScalarReduce t resultName g) s0
      (.vBigint (NistEC.modP g.n a) :: vs) rest alt ∧
    (cEmitScalarReduce t resultName g).nm.toList.reverse = some resultName :: xs := by
  unfold cEmitScalarReduce cPushGroupN
  have hPush := trackerRunS_pushInt "_n_red" g.n hRun
  have hNmPush : (t.pushInt "_n_red" g.n).nm.toList.reverse = some "_n_red" :: x :: xs :=
    tracker_nm_pushInt "_n_red" g.n hNm
  have hLen' : (.vBigint (NistEC.modP g.n a) :: vs).length =
      1 + ((t.pushInt "_n_red" g.n).nm.size - 2) := by
    have hSz := congrArg List.length hNmPush
    simp only [List.length_reverse, Array.length_toList, List.length_cons] at hSz
    have hVs : vs.length = xs.length := by
      have h1 := hRun.1
      have h2 := congrArg List.length hNm
      simp only [List.length_reverse, Array.length_toList, List.length_cons] at h1 h2
      omega
    simp only [List.length_cons, hVs, hSz]; omega
  refine ⟨trackerRunS_rawBlock hPush hLen' ?_, ?_⟩
  · rw [groupModOpsP_eq]
    simpa [NistEC.modP] using runOps_fieldModOps _ a g.n (vs ++ rest) hN rfl
  · rw [rawBlock_nm_reverse, hNmPush]; rfl

theorem trackerRunS_cGroupMul {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {aName bName resultName : String} {g : P256P384.GroupParams}
    {da db : Nat} {a b : Int}
    (hN : 0 < g.n)
    (hRun : TrackerRunS t s0 vals rest alt)
    (hFa : Tracker.findDepthAux aName t.nm.toList.reverse = some da)
    (hGa : vals[da]? = some (.vBigint a))
    (hFb : Tracker.findDepthAux bName (some aName :: t.nm.toList.reverse.eraseIdx da) = some db)
    (hGb : (.vBigint a :: vals.eraseIdx da)[db]? = some (.vBigint b))
    (hDbPos : db ≥ 1) :
    TrackerRunS (cGroupMul t aName bName resultName g) s0
      (.vBigint (NistEC.mulP g.n a b) :: (vals.eraseIdx da).eraseIdx (db - 1)) rest alt ∧
    (cGroupMul t aName bName resultName g).nm.toList.reverse =
      some resultName :: (t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1) := by
  unfold cGroupMul
  have ⟨hTop1, hNm1⟩ := trackerRunS_toTop hRun hFa hGa
  rw [← hNm1] at hFb
  have ⟨hTop2, hNm2⟩ := trackerRunS_toTop hTop1 hFb hGb
  have hErVals : (.vBigint a :: vals.eraseIdx da).eraseIdx db =
      .vBigint a :: (vals.eraseIdx da).eraseIdx (db - 1) := by
    cases db with | zero => omega | succ k => simp
  have hErNm : (some aName :: t.nm.toList.reverse.eraseIdx da).eraseIdx db =
      some aName :: (t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1) := by
    cases db with | zero => omega | succ k => simp
  rw [hErVals] at hTop2; rw [hNm1, hErNm] at hNm2
  have hLta : da < vals.length := by
    have ⟨hLtNm, _⟩ := findDepthAux_some_lt aName t.nm.toList.reverse da hFa
    rw [hRun.1]; simpa using hLtNm
  have hLtb : db - 1 < (vals.eraseIdx da).length := by
    have ⟨hLtNm, _⟩ := findDepthAux_some_lt bName (t.toTop aName).nm.toList.reverse db hFb
    rw [hNm1] at hLtNm; rw [List.length_eraseIdx_of_lt hLta]
    have hT : (t.nm.toList.reverse.eraseIdx da).length = t.nm.size - 1 := by
      rw [List.length_eraseIdx_of_lt (by simp [← hRun.1]; exact hLta)]; simp
    simp only [List.length_cons, hT] at hLtNm; rw [hRun.1]; omega
  have hLen3 : (.vBigint (a * b) :: (vals.eraseIdx da).eraseIdx (db - 1)).length =
      1 + (((t.toTop aName).toTop bName).nm.size - 2) := by
    have hSz := congrArg List.length hNm2
    simp only [List.length_reverse, Array.length_toList, List.length_cons] at hSz
    have hL1 : ((vals.eraseIdx da).eraseIdx (db - 1)).length = (vals.eraseIdx da).length - 1 :=
      List.length_eraseIdx_of_lt hLtb
    have hL2 : ((t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1)).length =
        (t.nm.toList.reverse.eraseIdx da).length - 1 := by
      apply List.length_eraseIdx_of_lt
      rw [List.length_eraseIdx_of_lt (by simp [← hRun.1]; exact hLta)]
      rw [List.length_eraseIdx_of_lt hLta] at hLtb
      simp [← hRun.1]; exact hLtb
    rw [List.length_eraseIdx_of_lt hLta] at hL1
    have hT : (t.nm.toList.reverse.eraseIdx da).length = t.nm.size - 1 := by
      rw [List.length_eraseIdx_of_lt (by simp [← hRun.1]; exact hLta)]; simp
    simp only [List.length_cons, hL1, hSz, hL2, hT, hRun.1]; omega
  have hRaw : TrackerRunS (((t.toTop aName).toTop bName).rawBlock 2 (some "_gmul_prod") [.opcode "OP_MUL"]) s0
      (.vBigint (a * b) :: (vals.eraseIdx da).eraseIdx (db - 1)) rest alt := by
    apply trackerRunS_rawBlock hTop2 hLen3
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]
  have hNm3 : (((t.toTop aName).toTop bName).rawBlock 2 (some "_gmul_prod") [.opcode "OP_MUL"]).nm.toList.reverse =
      some "_gmul_prod" :: (t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1) := by
    rw [rawBlock_nm_reverse, hNm2]; rfl
  have hMod := trackerRunS_cGroupMod (resultName := resultName) (d := 0) (a := a * b) hN hRaw
    (by rw [hNm3]; exact findDepthAux_cons_eq _ _) rfl
  simpa [hNm3, NistEC.mulP] using hMod

/-! ### Square-and-Multiply Loops (`cFieldInv`, `cGroupInv`, `cFieldPow`) -/

theorem bitAt_eq (exp : Int) (i : Nat) : P256P384.bitAt exp i = NistEC.bitAt exp i := rfl

theorem trackerRunS_cFieldInvLoop :
    ∀ (k : Nat) (exp : Int) (t : Tracker) (s0 : StackState) (rest alt tailVals : List Value)
      (tailNm : List (Option String)) (aName : String) (c : P256P384.CurveParams) (a acc : Int),
      0 < c.fieldP →
      aName ≠ "_inv_r" →
      lookupSlot tailNm tailVals aName = some (.vBigint a) →
      TrackerRunS t s0 (.vBigint acc :: tailVals) rest alt →
      t.nm.toList.reverse = some "_inv_r" :: tailNm →
      TrackerRunS (cFieldInvLoop k exp t aName c) s0
        (.vBigint (NistEC.powBitsLoop c.fieldP a exp k acc) :: tailVals) rest alt ∧
      (cFieldInvLoop k exp t aName c).nm.toList.reverse = some "_inv_r" :: tailNm
  | 0, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hRun, hNm => by
      simpa [cFieldInvLoop, NistEC.powBitsLoop] using And.intro hRun hNm
  | k + 1, exp, t, s0, rest, alt, tailVals, tailNm, aName, c, a, acc, hP, hNe, hLk, hRun, hNm => by
      unfold cFieldInvLoop NistEC.powBitsLoop
      have ⟨hSqr, hNmSqr⟩ := trackerRunS_cFieldSqr (aName := "_inv_r") (resultName := "_inv_r2")
        (d := 0) hP hRun (by rw [hNm]; exact findDepthAux_cons_eq _ _) rfl (by decide)
      rw [hNm] at hNmSqr; simp only [List.eraseIdx_zero, List.tail_cons] at hSqr hNmSqr
      have hRen1 := trackerRunS_rename "_inv_r" hSqr
      have hNm1 := tracker_nm_rename "_inv_r" hNmSqr
      rw [bitAt_eq]
      by_cases hb : NistEC.bitAt exp k = true
      · simp only [hb, ↓reduceIte]
        have hLkFull : lookupSlot ((cFieldSqr t "_inv_r" "_inv_r2" c).rename "_inv_r").nm.toList.reverse
            (.vBigint (NistEC.mulP c.fieldP acc acc) :: tailVals) aName = some (.vBigint a) := by
          rw [hNm1, lookupSlot_cons_ne _ _ _ (by intro h; exact hNe (Option.some.inj h).symm)]
          exact hLk
        have ⟨hCopy, hNmCopy⟩ := trackerRunS_copyToTop (newName := "_inv_a") hRen1 hLkFull
        rw [hNm1] at hNmCopy
        have hFa : Tracker.findDepthAux "_inv_r"
            (((cFieldSqr t "_inv_r" "_inv_r2" c).rename "_inv_r").copyToTop aName "_inv_a").nm.toList.reverse = some 1 := by
          rw [hNmCopy, findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl
        have hFb : Tracker.findDepthAux "_inv_a"
            (some "_inv_r" ::
              (((cFieldSqr t "_inv_r" "_inv_r2" c).rename "_inv_r").copyToTop aName "_inv_a").nm.toList.reverse.eraseIdx 1) = some 1 := by
          rw [hNmCopy, List.eraseIdx_cons_succ, List.eraseIdx_zero,
              findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl
        have ⟨hMul, hNmMul⟩ := trackerRunS_cFieldMul (resultName := "_inv_m") hP rfl rfl hCopy hFa rfl hFb rfl (by omega)
        rw [hNmCopy] at hNmMul
        simp only [List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons, Nat.sub_self] at hMul hNmMul
        have hRen2 := trackerRunS_rename "_inv_r" hMul
        have hNm2 := tracker_nm_rename "_inv_r" hNmMul
        exact trackerRunS_cFieldInvLoop k exp _ s0 rest alt tailVals tailNm aName c a _ hP hNe hLk hRen2 hNm2
      · simp only [hb, Bool.false_eq_true, ↓reduceIte]
        exact trackerRunS_cFieldInvLoop k exp _ s0 rest alt tailVals tailNm aName c a _ hP hNe hLk hRen1 hNm1

theorem trackerRunS_cFieldInv {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {aName resultName : String} {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} {d : Nat} {a : Int}
    (hB : CurveBridge c g nc)
    (hNe : aName ≠ "_inv_r")
    (hRun : TrackerRunS t s0 vals rest alt)
    (hF : Tracker.findDepthAux aName t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some (.vBigint a)) :
    TrackerRunS (cFieldInv t aName resultName c) s0
      (.vBigint (NistEC.fInv nc a) :: vals.eraseIdx d) rest alt ∧
    (cFieldInv t aName resultName c).nm.toList.reverse =
      some resultName :: t.nm.toList.reverse.eraseIdx d := by
  unfold cFieldInv
  dsimp only
  have hIter := hB.invIter_eq
  generalize (if bitLengthInt c.fieldPMinus2 ≥ 2 then bitLengthInt c.fieldPMinus2 - 1 else 0) = iterCount at hIter ⊢
  have hP : 0 < c.fieldP := by rw [hB.fieldP_eq]; have := hB.fieldP_pos; omega
  have ⟨hCopy, hNmCopy⟩ := trackerRunS_copyToTop_at (newName := "_inv_r") hRun hF hGet
  have hLk : lookupSlot t.nm.toList.reverse vals aName = some (.vBigint a) := by
    unfold lookupSlot; rw [hF]; exact hGet
  have ⟨hLoop, hNmLoop⟩ := trackerRunS_cFieldInvLoop
    iterCount c.fieldPMinus2 (t.copyToTop aName "_inv_r") s0 rest alt vals t.nm.toList.reverse aName c a a
    hP hNe hLk hCopy hNmCopy
  have hFa : Tracker.findDepthAux aName
      (cFieldInvLoop iterCount c.fieldPMinus2 (t.copyToTop aName "_inv_r") aName c).nm.toList.reverse = some (d + 1) := by
    rw [hNmLoop, findDepthAux_cons_ne _ (by intro h; exact hNe (Option.some.inj h).symm), hF]; rfl
  have hGetA : (.vBigint (NistEC.powBitsLoop c.fieldP a c.fieldPMinus2 iterCount a) :: vals)[d + 1]? =
      some (.vBigint a) := by simpa using hGet
  have ⟨hTopA, hNmTopA⟩ := trackerRunS_toTop hLoop hFa hGetA
  rw [hNmLoop, List.eraseIdx_cons_succ] at hNmTopA
  simp only [List.eraseIdx_cons_succ] at hTopA
  have hDrop := trackerRunS_drop hTopA
  have hNmDrop := tracker_nm_drop hNmTopA
  have ⟨hTopR, hNmTopR⟩ := trackerRunS_toTop (name := "_inv_r") (d := 0) hDrop
    (by rw [hNmDrop]; exact findDepthAux_cons_eq _ _) rfl
  rw [hNmDrop] at hNmTopR; simp only [List.eraseIdx_zero, List.tail_cons] at hTopR hNmTopR
  have hRen := trackerRunS_rename resultName hTopR
  have hNmRen := tracker_nm_rename resultName hNmTopR
  unfold NistEC.fInv
  rw [← hIter, ← hB.fieldPMinus2_eq, ← hB.fieldP_eq]
  exact ⟨hRen, hNmRen⟩

theorem trackerRunS_cFieldPowLoop :
    ∀ (k : Nat) (exp : Int) (t : Tracker) (s0 : StackState) (rest alt tailVals : List Value)
      (tailNm : List (Option String)) (baseName : String) (c : P256P384.CurveParams) (base acc : Int),
      0 < c.fieldP →
      baseName ≠ "_pow_r" →
      lookupSlot tailNm tailVals baseName = some (.vBigint base) →
      TrackerRunS t s0 (.vBigint acc :: tailVals) rest alt →
      t.nm.toList.reverse = some "_pow_r" :: tailNm →
      TrackerRunS (cFieldPowLoop k exp t baseName c) s0
        (.vBigint (NistEC.powBitsLoop c.fieldP base exp k acc) :: tailVals) rest alt ∧
      (cFieldPowLoop k exp t baseName c).nm.toList.reverse = some "_pow_r" :: tailNm
  | 0, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hRun, hNm => by
      simpa [cFieldPowLoop, NistEC.powBitsLoop] using And.intro hRun hNm
  | k + 1, exp, t, s0, rest, alt, tailVals, tailNm, baseName, c, base, acc, hP, hNe, hLk, hRun, hNm => by
      unfold cFieldPowLoop NistEC.powBitsLoop
      have ⟨hSqr, hNmSqr⟩ := trackerRunS_cFieldSqr (aName := "_pow_r") (resultName := "_pow_sq")
        (d := 0) hP hRun (by rw [hNm]; exact findDepthAux_cons_eq _ _) rfl (by decide)
      rw [hNm] at hNmSqr; simp only [List.eraseIdx_zero, List.tail_cons] at hSqr hNmSqr
      have hRen1 := trackerRunS_rename "_pow_r" hSqr
      have hNm1 := tracker_nm_rename "_pow_r" hNmSqr
      rw [bitAt_eq]
      by_cases hb : NistEC.bitAt exp k = true
      · simp only [hb, ↓reduceIte]
        have hLkFull : lookupSlot ((cFieldSqr t "_pow_r" "_pow_sq" c).rename "_pow_r").nm.toList.reverse
            (.vBigint (NistEC.mulP c.fieldP acc acc) :: tailVals) baseName = some (.vBigint base) := by
          rw [hNm1, lookupSlot_cons_ne _ _ _ (by intro h; exact hNe (Option.some.inj h).symm)]
          exact hLk
        have ⟨hCopy, hNmCopy⟩ := trackerRunS_copyToTop (newName := "_pow_b") hRen1 hLkFull
        rw [hNm1] at hNmCopy
        have hFa : Tracker.findDepthAux "_pow_r"
            (((cFieldSqr t "_pow_r" "_pow_sq" c).rename "_pow_r").copyToTop baseName "_pow_b").nm.toList.reverse = some 1 := by
          rw [hNmCopy, findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl
        have hFb : Tracker.findDepthAux "_pow_b"
            (some "_pow_r" ::
              (((cFieldSqr t "_pow_r" "_pow_sq" c).rename "_pow_r").copyToTop baseName "_pow_b").nm.toList.reverse.eraseIdx 1) = some 1 := by
          rw [hNmCopy, List.eraseIdx_cons_succ, List.eraseIdx_zero,
              findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl
        have ⟨hMul, hNmMul⟩ := trackerRunS_cFieldMul (resultName := "_pow_m") hP rfl rfl hCopy hFa rfl hFb rfl (by omega)
        rw [hNmCopy] at hNmMul
        simp only [List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons, Nat.sub_self] at hMul hNmMul
        have hRen2 := trackerRunS_rename "_pow_r" hMul
        have hNm2 := tracker_nm_rename "_pow_r" hNmMul
        exact trackerRunS_cFieldPowLoop k exp _ s0 rest alt tailVals tailNm baseName c base _ hP hNe hLk hRen2 hNm2
      · simp only [hb, Bool.false_eq_true, ↓reduceIte]
        exact trackerRunS_cFieldPowLoop k exp _ s0 rest alt tailVals tailNm baseName c base _ hP hNe hLk hRen1 hNm1

theorem trackerRunS_cFieldPowSqrt {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {baseName resultName : String} {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} {d : Nat} {base : Int}
    (hB : CurveBridge c g nc)
    (hNe : baseName ≠ "_pow_r")
    (hRun : TrackerRunS t s0 vals rest alt)
    (hF : Tracker.findDepthAux baseName t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some (.vBigint base)) :
    TrackerRunS (cFieldPow t baseName nc.sqrtExp resultName c) s0
      (.vBigint (NistEC.fSqrt nc base) :: vals.eraseIdx d) rest alt ∧
    (cFieldPow t baseName nc.sqrtExp resultName c).nm.toList.reverse =
      some resultName :: t.nm.toList.reverse.eraseIdx d := by
  unfold cFieldPow
  dsimp only
  have hIter := hB.sqrtIter_eq
  generalize (if bitLengthInt nc.sqrtExp ≥ 2 then bitLengthInt nc.sqrtExp - 1 else 0) = iterCount at hIter ⊢
  have hP : 0 < c.fieldP := by rw [hB.fieldP_eq]; have := hB.fieldP_pos; omega
  have ⟨hCopy, hNmCopy⟩ := trackerRunS_copyToTop_at (newName := "_pow_r") hRun hF hGet
  have hLk : lookupSlot t.nm.toList.reverse vals baseName = some (.vBigint base) := by
    unfold lookupSlot; rw [hF]; exact hGet
  have ⟨hLoop, hNmLoop⟩ := trackerRunS_cFieldPowLoop
    iterCount nc.sqrtExp (t.copyToTop baseName "_pow_r") s0 rest alt vals t.nm.toList.reverse baseName c base base
    hP hNe hLk hCopy hNmCopy
  have hFa : Tracker.findDepthAux baseName
      (cFieldPowLoop iterCount nc.sqrtExp (t.copyToTop baseName "_pow_r") baseName c).nm.toList.reverse = some (d + 1) := by
    rw [hNmLoop, findDepthAux_cons_ne _ (by intro h; exact hNe (Option.some.inj h).symm), hF]; rfl
  have hGetB : (.vBigint (NistEC.powBitsLoop c.fieldP base nc.sqrtExp iterCount base) :: vals)[d + 1]? =
      some (.vBigint base) := by simpa using hGet
  have ⟨hTopB, hNmTopB⟩ := trackerRunS_toTop hLoop hFa hGetB
  rw [hNmLoop, List.eraseIdx_cons_succ] at hNmTopB
  simp only [List.eraseIdx_cons_succ] at hTopB
  have hDrop := trackerRunS_drop hTopB
  have hNmDrop := tracker_nm_drop hNmTopB
  have ⟨hTopR, hNmTopR⟩ := trackerRunS_toTop (name := "_pow_r") (d := 0) hDrop
    (by rw [hNmDrop]; exact findDepthAux_cons_eq _ _) rfl
  rw [hNmDrop] at hNmTopR; simp only [List.eraseIdx_zero, List.tail_cons] at hTopR hNmTopR
  have hRen := trackerRunS_rename resultName hTopR
  have hNmRen := tracker_nm_rename resultName hNmTopR
  unfold NistEC.fSqrt
  rw [← hIter, ← hB.fieldP_eq]
  exact ⟨hRen, hNmRen⟩

theorem trackerRunS_cGroupInvLoop :
    ∀ (k : Nat) (exp : Int) (t : Tracker) (s0 : StackState) (rest alt tailVals : List Value)
      (tailNm : List (Option String)) (aName : String) (g : P256P384.GroupParams) (a acc : Int),
      0 < g.n →
      aName ≠ "_ginv_r" →
      lookupSlot tailNm tailVals aName = some (.vBigint a) →
      TrackerRunS t s0 (.vBigint acc :: tailVals) rest alt →
      t.nm.toList.reverse = some "_ginv_r" :: tailNm →
      TrackerRunS (cGroupInvLoop k exp t aName g) s0
        (.vBigint (NistEC.powBitsLoop g.n a exp k acc) :: tailVals) rest alt ∧
      (cGroupInvLoop k exp t aName g).nm.toList.reverse = some "_ginv_r" :: tailNm
  | 0, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hRun, hNm => by
      simpa [cGroupInvLoop, NistEC.powBitsLoop] using And.intro hRun hNm
  | k + 1, exp, t, s0, rest, alt, tailVals, tailNm, aName, g, a, acc, hN, hNe, hLk, hRun, hNm => by
      unfold cGroupInvLoop NistEC.powBitsLoop
      have ⟨hCopySq, hNmCopySq⟩ := trackerRunS_copyToTop_at (name := "_ginv_r") (newName := "_ginv_sq_copy")
        (d := 0) hRun (by rw [hNm]; exact findDepthAux_cons_eq _ _) rfl
      rw [hNm] at hNmCopySq
      have hFaSq : Tracker.findDepthAux "_ginv_r"
          (t.copyToTop "_ginv_r" "_ginv_sq_copy").nm.toList.reverse = some 1 := by
        rw [hNmCopySq, findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl
      have hFbSq : Tracker.findDepthAux "_ginv_sq_copy"
          (some "_ginv_r" :: (t.copyToTop "_ginv_r" "_ginv_sq_copy").nm.toList.reverse.eraseIdx 1) = some 1 := by
        rw [hNmCopySq, List.eraseIdx_cons_succ, List.eraseIdx_zero,
            findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl
      have ⟨hSq, hNmSq⟩ := trackerRunS_cGroupMul (resultName := "_ginv_sq") hN hCopySq hFaSq rfl hFbSq rfl (by omega)
      rw [hNmCopySq] at hNmSq
      simp only [List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons, Nat.sub_self] at hSq hNmSq
      have hRen1 := trackerRunS_rename "_ginv_r" hSq
      have hNm1 := tracker_nm_rename "_ginv_r" hNmSq
      rw [bitAt_eq]
      by_cases hb : NistEC.bitAt exp k = true
      · simp only [hb, ↓reduceIte]
        have hLkFull : lookupSlot ((cGroupMul (t.copyToTop "_ginv_r" "_ginv_sq_copy") "_ginv_r" "_ginv_sq_copy" "_ginv_sq" g).rename "_ginv_r").nm.toList.reverse
            (.vBigint (NistEC.mulP g.n acc acc) :: tailVals) aName = some (.vBigint a) := by
          rw [hNm1, lookupSlot_cons_ne _ _ _ (by intro h; exact hNe (Option.some.inj h).symm)]
          exact hLk
        have ⟨hCopy, hNmCopy⟩ := trackerRunS_copyToTop (newName := "_ginv_a") hRen1 hLkFull
        rw [hNm1] at hNmCopy
        have hFa : Tracker.findDepthAux "_ginv_r"
            (((cGroupMul (t.copyToTop "_ginv_r" "_ginv_sq_copy") "_ginv_r" "_ginv_sq_copy" "_ginv_sq" g).rename "_ginv_r").copyToTop aName "_ginv_a").nm.toList.reverse = some 1 := by
          rw [hNmCopy, findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl
        have hFb : Tracker.findDepthAux "_ginv_a"
            (some "_ginv_r" ::
              (((cGroupMul (t.copyToTop "_ginv_r" "_ginv_sq_copy") "_ginv_r" "_ginv_sq_copy" "_ginv_sq" g).rename "_ginv_r").copyToTop aName "_ginv_a").nm.toList.reverse.eraseIdx 1) = some 1 := by
          rw [hNmCopy, List.eraseIdx_cons_succ, List.eraseIdx_zero,
              findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl
        have ⟨hMul, hNmMul⟩ := trackerRunS_cGroupMul (resultName := "_ginv_m") hN hCopy hFa rfl hFb rfl (by omega)
        rw [hNmCopy] at hNmMul
        simp only [List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons, Nat.sub_self] at hMul hNmMul
        have hRen2 := trackerRunS_rename "_ginv_r" hMul
        have hNm2 := tracker_nm_rename "_ginv_r" hNmMul
        exact trackerRunS_cGroupInvLoop k exp _ s0 rest alt tailVals tailNm aName g a _ hN hNe hLk hRen2 hNm2
      · simp only [hb, Bool.false_eq_true, ↓reduceIte]
        exact trackerRunS_cGroupInvLoop k exp _ s0 rest alt tailVals tailNm aName g a _ hN hNe hLk hRen1 hNm1

theorem trackerRunS_cGroupInv {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {aName resultName : String} {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} {d : Nat} {a : Int}
    (hB : CurveBridge c g nc)
    (hNe : aName ≠ "_ginv_r")
    (hRun : TrackerRunS t s0 vals rest alt)
    (hF : Tracker.findDepthAux aName t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some (.vBigint a)) :
    TrackerRunS (cGroupInv t aName resultName g) s0
      (.vBigint (NistEC.gInv nc a) :: vals.eraseIdx d) rest alt ∧
    (cGroupInv t aName resultName g).nm.toList.reverse =
      some resultName :: t.nm.toList.reverse.eraseIdx d := by
  unfold cGroupInv
  dsimp only
  have hIter := hB.groupInvIter_eq
  generalize (if bitLengthInt g.nMinus2 ≥ 2 then bitLengthInt g.nMinus2 - 1 else 0) = iterCount at hIter ⊢
  have hN : 0 < g.n := by rw [hB.groupN_eq]; have := hB.groupN_pos; omega
  have ⟨hCopy, hNmCopy⟩ := trackerRunS_copyToTop_at (newName := "_ginv_r") hRun hF hGet
  have hLk : lookupSlot t.nm.toList.reverse vals aName = some (.vBigint a) := by
    unfold lookupSlot; rw [hF]; exact hGet
  have ⟨hLoop, hNmLoop⟩ := trackerRunS_cGroupInvLoop
    iterCount g.nMinus2 (t.copyToTop aName "_ginv_r") s0 rest alt vals t.nm.toList.reverse aName g a a
    hN hNe hLk hCopy hNmCopy
  have hFa : Tracker.findDepthAux aName
      (cGroupInvLoop iterCount g.nMinus2 (t.copyToTop aName "_ginv_r") aName g).nm.toList.reverse = some (d + 1) := by
    rw [hNmLoop, findDepthAux_cons_ne _ (by intro h; exact hNe (Option.some.inj h).symm), hF]; rfl
  have hGetA : (.vBigint (NistEC.powBitsLoop g.n a g.nMinus2 iterCount a) :: vals)[d + 1]? =
      some (.vBigint a) := by simpa using hGet
  have ⟨hTopA, hNmTopA⟩ := trackerRunS_toTop hLoop hFa hGetA
  rw [hNmLoop, List.eraseIdx_cons_succ] at hNmTopA
  simp only [List.eraseIdx_cons_succ] at hTopA
  have hDrop := trackerRunS_drop hTopA
  have hNmDrop := tracker_nm_drop hNmTopA
  have ⟨hTopR, hNmTopR⟩ := trackerRunS_toTop (name := "_ginv_r") (d := 0) hDrop
    (by rw [hNmDrop]; exact findDepthAux_cons_eq _ _) rfl
  rw [hNmDrop] at hNmTopR; simp only [List.eraseIdx_zero, List.tail_cons] at hTopR hNmTopR
  have hRen := trackerRunS_rename resultName hTopR
  have hNmRen := tracker_nm_rename resultName hNmTopR
  unfold NistEC.gInv
  rw [← hIter, ← hB.groupNMinus2_eq, ← hB.groupN_eq]
  exact ⟨hRen, hNmRen⟩

/-! ### `emitPointLenVerify`, `cDecomposePoint`, `cComposePoint`, Guards -/

theorem runOps_emitPointLenVerify_valid (want : Nat) (s : StackState) (bs : ByteArray)
    (rest : List Value) (hSz : bs.size = want) (hStk : s.stack = .vBytes bs :: rest) :
    runOps (emitPointLenVerify want) s = .ok s := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  simp [emitPointLenVerify, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
    asBytes?, asBytesNum?, asNum?, asInt?, hSz]

theorem runOps_emitPointLenVerify_abort (want : Nat) (s : StackState) (bs : ByteArray)
    (rest : List Value) (hNe : bs.size ≠ want) (hStk : s.stack = .vBytes bs :: rest) :
    ∃ e, runOps (emitPointLenVerify want) s = .error e := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have hIntNe : ¬ ((bs.size : Int) = (want : Int)) := by omega
  refine ⟨.assertFailed, ?_⟩
  simp [emitPointLenVerify, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
    asBytes?, asBytesNum?, asNum?, asInt?, hIntNe]

theorem trackerRunS_cDecomposePoint_valid {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {pointName xName yName : String} {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} {d : Nat} {pt : ByteArray}
    (hB : CurveBridge c g nc)
    (hSz : pt.size = 2 * nc.coordBytes)
    (hNe : yName ≠ "_dp_xb")
    (hRun : TrackerRunS t s0 vals rest alt)
    (hF : Tracker.findDepthAux pointName t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some (.vBytes pt)) :
    TrackerRunS (cDecomposePoint t pointName xName yName c) s0
      (.vBigint (NistEC.beToInt pt nc.coordBytes nc.coordBytes) ::
       .vBigint (NistEC.beToInt pt 0 nc.coordBytes) :: vals.eraseIdx d) rest alt ∧
    (cDecomposePoint t pointName xName yName c).nm.toList.reverse =
      some yName :: some xName :: t.nm.toList.reverse.eraseIdx d := by
  unfold cDecomposePoint
  have ⟨hTop, hNmTop⟩ := trackerRunS_toTop hRun hF hGet
  have hLt : d < vals.length := by
    have ⟨hLtNm, _⟩ := findDepthAux_some_lt pointName t.nm.toList.reverse d hF
    rw [hRun.1]; simpa using hLtNm
  -- Step 1: length verify + split at coordBytes
  let k := nc.coordBytes
  have hCK : c.coordBytes = k := hB.coordBytes_eq
  have hSplitExec :
      runOps (emitPointLenVerify (c.coordBytes * 2) ++
              [.push (.bigint (Int.ofNat c.coordBytes)), .opcode "OP_SPLIT"])
        { s0 with stack := (.vBytes pt :: vals.eraseIdx d) ++ rest, altstack := alt } =
      .ok { s0 with stack := (.vBytes (pt.extract k pt.size) :: .vBytes (pt.extract 0 k) ::
                              vals.eraseIdx d) ++ rest, altstack := alt } := by
    rw [Stack.Eval.runOps_append,
        runOps_emitPointLenVerify_valid (c.coordBytes * 2) _ pt (vals.eraseIdx d ++ rest) (by omega) rfl]
    simp only [hCK]
    have hKNN : ¬ ((k : Int) < 0) := by omega
    have hKTN : (k : Int).toNat = k := by omega
    have hNotGt : ¬ (k > pt.size) := by omega
    simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
      asBytes?, asBytesNum?, asNonNegativeNatNum?, asNum?, asInt?, hKNN, hKTN, hNotGt]
  let t1 := (t.toTop pointName).rawBlock 1 none
    (emitPointLenVerify (c.coordBytes * 2) ++ [.push (.bigint (Int.ofNat c.coordBytes)), .opcode "OP_SPLIT"])
  let t2 : Tracker := { t1 with nm := (t1.nm.push (some "_dp_xb")).push (some "_dp_yb") }
  have hNm1 : t1.nm.toList.reverse = t.nm.toList.reverse.eraseIdx d := by
    simp [t1, rawBlock_nm_reverse, hNmTop]
  have hNm2 : t2.nm.toList.reverse = some "_dp_yb" :: some "_dp_xb" :: t.nm.toList.reverse.eraseIdx d := by
    simp [t2, hNm1]
  have hRun2 : TrackerRunS t2 s0
      (.vBytes (pt.extract k pt.size) :: .vBytes (pt.extract 0 k) :: vals.eraseIdx d) rest alt := by
    refine ⟨?_, ?_⟩
    · have hSz2 := congrArg List.length hNm2
      simp only [List.length_reverse, Array.length_toList, List.length_cons] at hSz2
      have hL1 : (vals.eraseIdx d).length = vals.length - 1 := List.length_eraseIdx_of_lt hLt
      have hL2 : (t.nm.toList.reverse.eraseIdx d).length = t.nm.size - 1 := by
        rw [List.length_eraseIdx_of_lt (by simp [← hRun.1]; exact hLt)]; simp
      simp only [List.length_cons, hL1, hSz2, hRun.1]; omega
    · show runOps t1.ops.toList s0 = _
      rw [show t1.ops.toList = (t.toTop pointName).ops.toList ++
            (emitPointLenVerify (c.coordBytes * 2) ++ [.push (.bigint (Int.ofNat c.coordBytes)), .opcode "OP_SPLIT"])
          from rawBlock_ops_toList _ _ _ _,
          Stack.Eval.runOps_append, hTop.2]
      exact hSplitExec
  -- Step 2: convert y_bytes → num
  have hYSz : (pt.extract k pt.size).size = k := by
    rw [ba_size_extract pt k pt.size (by omega) (by omega)]; omega
  have hYConv :
      runOps (c.reverseBytes ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])
        { s0 with stack := (.vBytes (pt.extract k pt.size) :: .vBytes (pt.extract 0 k) :: vals.eraseIdx d) ++ rest,
                  altstack := alt } =
      .ok { s0 with stack := (.vBigint (NistEC.beToInt pt k k) :: .vBytes (pt.extract 0 k) :: vals.eraseIdx d) ++ rest,
                    altstack := alt } := by
    rw [Stack.Eval.runOps_append, hB.rev_eq,
        runOps_reverseOps_valid k hB.coordBytes_pos _ (pt.extract k pt.size)
          (.vBytes (pt.extract 0 k) :: vals.eraseIdx d ++ rest) (by omega) rfl]
    dsimp only
    have hRest : ∀ (st : StackState) (b : ByteArray) (r : List Value),
        st.stack = .vBytes b :: r →
        runOps [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"] st =
        .ok { st with stack := .vBigint (decodeMinimalLE (b ++ ByteArray.mk #[0x00])) :: r } := by
      intro st b r hS; cases st; simp only at hS; subst hS
      simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
        liftBytesBin, asBytesNum?, asBytes?]
    rw [hRest _ _ _ rfl]
    have hYExt : (pt.extract k pt.size).extract 0 k = pt.extract k (k + k) := by
      apply byteArray_eq_of_toList_eq
      rw [ba_toList_extract, ba_toList_extract, ba_toList_extract]
      simp only [Nat.sub_zero, List.drop_zero, List.take_take, Nat.add_sub_cancel_left]
      have hMin : min k (pt.size - k) = k := by omega
      rw [hMin]
    rw [hYExt, decodeMinimalLE_rev_zero_eq_beToInt pt k k (by omega)]
    rfl
  have hLen3 : (.vBigint (NistEC.beToInt pt k k) :: .vBytes (pt.extract 0 k) :: vals.eraseIdx d).length =
      1 + (t2.nm.size - 1) := by
    have := hRun2.1; simp at this ⊢; omega
  have hRun3 : TrackerRunS (t2.rawBlock 1 (some yName)
      (c.reverseBytes ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])) s0
      (.vBigint (NistEC.beToInt pt k k) :: .vBytes (pt.extract 0 k) :: vals.eraseIdx d) rest alt :=
    trackerRunS_rawBlock hRun2 hLen3 hYConv
  have hNm3 : (t2.rawBlock 1 (some yName)
      (c.reverseBytes ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])).nm.toList.reverse =
      some yName :: some "_dp_xb" :: t.nm.toList.reverse.eraseIdx d := by
    rw [rawBlock_nm_reverse, hNm2]; rfl
  -- Step 3: bring _dp_xb to top and convert x_bytes → num
  have hFxb : Tracker.findDepthAux "_dp_xb"
      (t2.rawBlock 1 (some yName)
        (c.reverseBytes ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])).nm.toList.reverse = some 1 := by
    rw [hNm3, findDepthAux_cons_ne _ (by intro h; exact hNe (Option.some.inj h)), findDepthAux_cons_eq]; rfl
  have ⟨hTopX, hNmTopX⟩ := trackerRunS_toTop hRun3 hFxb rfl
  rw [hNm3] at hNmTopX
  simp only [List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons] at hTopX hNmTopX
  have hXSz : (pt.extract 0 k).size = k := by
    rw [ba_size_extract pt 0 k (by omega) (by omega)]; omega
  have hXConv :
      runOps (c.reverseBytes ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])
        { s0 with stack := (.vBytes (pt.extract 0 k) :: .vBigint (NistEC.beToInt pt k k) :: vals.eraseIdx d) ++ rest,
                  altstack := alt } =
      .ok { s0 with stack := (.vBigint (NistEC.beToInt pt 0 k) :: .vBigint (NistEC.beToInt pt k k) :: vals.eraseIdx d) ++ rest,
                    altstack := alt } := by
    rw [Stack.Eval.runOps_append, hB.rev_eq,
        runOps_reverseOps_valid k hB.coordBytes_pos _ (pt.extract 0 k)
          (.vBigint (NistEC.beToInt pt k k) :: vals.eraseIdx d ++ rest) (by omega) rfl]
    dsimp only
    have hRest : ∀ (st : StackState) (b : ByteArray) (r : List Value),
        st.stack = .vBytes b :: r →
        runOps [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"] st =
        .ok { st with stack := .vBigint (decodeMinimalLE (b ++ ByteArray.mk #[0x00])) :: r } := by
      intro st b r hS; cases st; simp only at hS; subst hS
      simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
        liftBytesBin, asBytesNum?, asBytes?]
    rw [hRest _ _ _ rfl]
    have hXExt : (pt.extract 0 k).extract 0 k = pt.extract 0 (0 + k) := by
      apply byteArray_eq_of_toList_eq
      rw [ba_toList_extract, ba_toList_extract, ba_toList_extract]
      simp [List.take_take]
    rw [hXExt, decodeMinimalLE_rev_zero_eq_beToInt pt 0 k (by omega)]
    rfl
  have hLen4 : (.vBigint (NistEC.beToInt pt 0 k) :: .vBigint (NistEC.beToInt pt k k) :: vals.eraseIdx d).length =
      1 + (((t2.rawBlock 1 (some yName)
            (c.reverseBytes ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])).toTop "_dp_xb").nm.size - 1) := by
    have := hTopX.1; simp at this ⊢; omega
  have hRun4 : TrackerRunS (((t2.rawBlock 1 (some yName)
      (c.reverseBytes ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])).toTop "_dp_xb").rawBlock 1 (some xName)
      (c.reverseBytes ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])) s0
      (.vBigint (NistEC.beToInt pt 0 k) :: .vBigint (NistEC.beToInt pt k k) :: vals.eraseIdx d) rest alt :=
    trackerRunS_rawBlock hTopX hLen4 hXConv
  have hNm4 : (((t2.rawBlock 1 (some yName)
      (c.reverseBytes ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])).toTop "_dp_xb").rawBlock 1 (some xName)
      (c.reverseBytes ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])).nm.toList.reverse =
      some xName :: some yName :: t.nm.toList.reverse.eraseIdx d := by
    rw [rawBlock_nm_reverse, hNmTopX]; rfl
  -- Step 4: swap to put yName on top
  exact ⟨trackerRunS_swap hRun4, tracker_nm_swap hNm4⟩

theorem trackerRunS_cDecomposePoint_abort {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {pointName xName yName : String} {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} {d : Nat} {pt : ByteArray}
    (hB : CurveBridge c g nc)
    (hNe : pt.size ≠ 2 * nc.coordBytes)
    (hRun : TrackerRunS t s0 vals rest alt)
    (hF : Tracker.findDepthAux pointName t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some (.vBytes pt)) :
    ∃ e, runOps (cDecomposePoint t pointName xName yName c).ops.toList s0 = .error e := by
  unfold cDecomposePoint
  have ⟨hTop, _⟩ := trackerRunS_toTop hRun hF hGet
  have hCK : c.coordBytes = nc.coordBytes := hB.coordBytes_eq
  -- Show the first rawBlock fails at emitPointLenVerify, and everything after is appended.
  let t1 := (t.toTop pointName).rawBlock 1 none
    (emitPointLenVerify (c.coordBytes * 2) ++ [.push (.bigint (Int.ofNat c.coordBytes)), .opcode "OP_SPLIT"])
  have hErr1 : ∃ e, runOps t1.ops.toList s0 = .error e := by
    rw [show t1.ops.toList = (t.toTop pointName).ops.toList ++
          (emitPointLenVerify (c.coordBytes * 2) ++ [.push (.bigint (Int.ofNat c.coordBytes)), .opcode "OP_SPLIT"])
        from rawBlock_ops_toList _ _ _ _,
        Stack.Eval.runOps_append, hTop.2]
    dsimp only
    rw [Stack.Eval.runOps_append]
    obtain ⟨e, hE⟩ := runOps_emitPointLenVerify_abort (c.coordBytes * 2)
      { s0 with stack := (.vBytes pt :: vals.eraseIdx d) ++ rest, altstack := alt }
      pt (vals.eraseIdx d ++ rest) (by omega) rfl
    rw [hE]; exact ⟨e, rfl⟩
  -- Every subsequent tracker step only appends to ops.
  have hPref : ∃ suf, (cDecomposePoint t pointName xName yName c).ops.toList = t1.ops.toList ++ suf := by
    unfold cDecomposePoint; dsimp only
    have hSwapOps : ∀ (u : Tracker), ∃ s, u.swap.ops.toList = u.ops.toList ++ s := by
      intro u; unfold Tracker.swap Tracker.emit; dsimp only; split <;> exact ⟨[.swap], by simp⟩
    have hRawOps : ∀ (u : Tracker) k p e, ∃ s, (u.rawBlock k p e).ops.toList = u.ops.toList ++ s :=
      fun u k p e => ⟨e, rawBlock_ops_toList u k p e⟩
    have hToTopOps : ∀ (u : Tracker) n, ∃ s, (u.toTop n).ops.toList = u.ops.toList ++ s := by
      intro u n; unfold Tracker.toTop Tracker.roll Tracker.swap Tracker.rot Tracker.emit
      cases u.findDepth n with
      | zero => exact ⟨[], by simp⟩
      | succ d1 =>
          cases d1 with
          | zero => dsimp only; split <;> exact ⟨[.swap], by simp⟩
          | succ d2 =>
              cases d2 with
              | zero => dsimp only; split <;> exact ⟨[.rot], by simp⟩
              | succ k => dsimp only; split <;> exact ⟨[.roll (k + 3)], by simp⟩
    obtain ⟨s1, h1⟩ := hRawOps { t1 with nm := (t1.nm.push (some "_dp_xb")).push (some "_dp_yb") } 1 (some yName) _
    obtain ⟨s2, h2⟩ := hToTopOps _ "_dp_xb"
    obtain ⟨s3, h3⟩ := hRawOps _ 1 (some xName) _
    obtain ⟨s4, h4⟩ := hSwapOps _
    refine ⟨s1 ++ s2 ++ s3 ++ s4, ?_⟩
    rw [h4, h3, h2, h1]; simp [List.append_assoc]
  obtain ⟨suf, hSuf⟩ := hPref
  obtain ⟨e, hE⟩ := hErr1
  change ∃ e, runOps (cDecomposePoint t pointName xName yName c).ops.toList s0 = .error e
  rw [hSuf, Stack.Eval.runOps_append, hE]
  exact ⟨e, rfl⟩

theorem trackerRunS_cComposePoint {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {xName yName resultName : String} {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} {dx dy : Nat} {x y : Int}
    (hB : CurveBridge c g nc)
    (hXLo : 0 ≤ x) (hXHi : x < (2 : Int) ^ (8 * nc.coordBytes))
    (hYLo : 0 ≤ y) (hYHi : y < (2 : Int) ^ (8 * nc.coordBytes))
    (hRun : TrackerRunS t s0 vals rest alt)
    (hFx : Tracker.findDepthAux xName t.nm.toList.reverse = some dx)
    (hGx : vals[dx]? = some (.vBigint x))
    (hFy : Tracker.findDepthAux yName (some "_cp_xb" :: t.nm.toList.reverse.eraseIdx dx) = some dy)
    (hGy : (.vBytes (NistEC.intToBE x nc.coordBytes) :: vals.eraseIdx dx)[dy]? = some (.vBigint y))
    (hDyPos : dy ≥ 1) :
    TrackerRunS (cComposePoint t xName yName resultName c) s0
      (.vBytes (NistEC.intToBE x nc.coordBytes ++ NistEC.intToBE y nc.coordBytes) ::
       (vals.eraseIdx dx).eraseIdx (dy - 1)) rest alt ∧
    (cComposePoint t xName yName resultName c).nm.toList.reverse =
      some resultName :: (t.nm.toList.reverse.eraseIdx dx).eraseIdx (dy - 1) := by
  unfold cComposePoint
  let k := nc.coordBytes
  have hCK : c.coordBytes = k := hB.coordBytes_eq
  have ⟨hTopX, hNmTopX⟩ := trackerRunS_toTop hRun hFx hGx
  have hLtx : dx < vals.length := by
    have ⟨hLtNm, _⟩ := findDepthAux_some_lt xName t.nm.toList.reverse dx hFx
    rw [hRun.1]; simpa using hLtNm
  let xConvOps : List StackOp :=
    [ .push (.bigint (Int.ofNat (c.coordBytes + 1))), .opcode "OP_NUM2BIN"
    , .push (.bigint (Int.ofNat c.coordBytes)), .opcode "OP_SPLIT", .drop ] ++ c.reverseBytes
  have hLen1 : (.vBytes (NistEC.intToBE x k) :: vals.eraseIdx dx).length = 1 + ((t.toTop xName).nm.size - 1) := by
    have hSz := congrArg List.length hNmTopX
    simp only [List.length_reverse, Array.length_toList, List.length_cons] at hSz
    have hL1 : (vals.eraseIdx dx).length = vals.length - 1 := List.length_eraseIdx_of_lt hLtx
    have hL2 : (t.nm.toList.reverse.eraseIdx dx).length = t.nm.size - 1 := by
      rw [List.length_eraseIdx_of_lt (by simp [← hRun.1]; exact hLtx)]; simp
    simp only [List.length_cons, hL1, hSz, hL2, hRun.1]; omega
  let t1 := (t.toTop xName).rawBlock 1 (some "_cp_xb") xConvOps
  have hRawX : TrackerRunS t1 s0 (.vBytes (NistEC.intToBE x k) :: vals.eraseIdx dx) rest alt :=
    trackerRunS_rawBlock hTopX hLen1 (by
      show runOps xConvOps _ = _
      simp only [xConvOps, hCK, hB.rev_eq]
      exact runOps_intToBEOps_valid k hB.coordBytes_pos _ x (vals.eraseIdx dx ++ rest) hXLo hXHi rfl)
  have hNm1 : t1.nm.toList.reverse = some "_cp_xb" :: t.nm.toList.reverse.eraseIdx dx := by
    rw [rawBlock_nm_reverse, hNmTopX]; rfl
  rw [← hNm1] at hFy
  have ⟨hTopY, hNmTopY⟩ := trackerRunS_toTop hRawX hFy hGy
  have hErVals : (.vBytes (NistEC.intToBE x k) :: vals.eraseIdx dx).eraseIdx dy =
      .vBytes (NistEC.intToBE x k) :: (vals.eraseIdx dx).eraseIdx (dy - 1) := by
    cases dy with | zero => omega | succ m => simp
  have hErNm : (some "_cp_xb" :: t.nm.toList.reverse.eraseIdx dx).eraseIdx dy =
      some "_cp_xb" :: (t.nm.toList.reverse.eraseIdx dx).eraseIdx (dy - 1) := by
    cases dy with | zero => omega | succ m => simp
  rw [hErVals] at hTopY; rw [hNm1, hErNm] at hNmTopY
  have hLen2 : (.vBytes (NistEC.intToBE y k) :: .vBytes (NistEC.intToBE x k) ::
      (vals.eraseIdx dx).eraseIdx (dy - 1)).length = 1 + ((t1.toTop yName).nm.size - 1) := by
    have := hTopY.1; simp at this ⊢; omega
  let t2 := (t1.toTop yName).rawBlock 1 (some "_cp_yb") xConvOps
  have hRawY : TrackerRunS t2 s0
      (.vBytes (NistEC.intToBE y k) :: .vBytes (NistEC.intToBE x k) :: (vals.eraseIdx dx).eraseIdx (dy - 1)) rest alt :=
    trackerRunS_rawBlock hTopY hLen2 (by
      show runOps xConvOps _ = _
      simp only [xConvOps, hCK, hB.rev_eq]
      exact runOps_intToBEOps_valid k hB.coordBytes_pos _ y
        (.vBytes (NistEC.intToBE x k) :: (vals.eraseIdx dx).eraseIdx (dy - 1) ++ rest) hYLo hYHi rfl)
  have hNm2 : t2.nm.toList.reverse =
      some "_cp_yb" :: some "_cp_xb" :: (t.nm.toList.reverse.eraseIdx dx).eraseIdx (dy - 1) := by
    rw [rawBlock_nm_reverse, hNmTopY]; rfl
  have hFxb : Tracker.findDepthAux "_cp_xb" t2.nm.toList.reverse = some 1 := by
    rw [hNm2, findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl
  have ⟨hTopXb, hNmTopXb⟩ := trackerRunS_toTop hRawY hFxb rfl
  rw [hNm2] at hNmTopXb
  simp only [List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons] at hTopXb hNmTopXb
  have hFyb : Tracker.findDepthAux "_cp_yb" (t2.toTop "_cp_xb").nm.toList.reverse = some 1 := by
    rw [hNmTopXb, findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl
  have ⟨hTopYb, hNmTopYb⟩ := trackerRunS_toTop hTopXb hFyb rfl
  rw [hNmTopXb] at hNmTopYb
  simp only [List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons] at hTopYb hNmTopYb
  have hLen3 : (.vBytes (NistEC.intToBE x k ++ NistEC.intToBE y k) ::
      (vals.eraseIdx dx).eraseIdx (dy - 1)).length =
      1 + (((t2.toTop "_cp_xb").toTop "_cp_yb").nm.size - 2) := by
    have := hTopYb.1; simp at this ⊢; omega
  have hRawCat : TrackerRunS (((t2.toTop "_cp_xb").toTop "_cp_yb").rawBlock 2 (some resultName) [.opcode "OP_CAT"]) s0
      (.vBytes (NistEC.intToBE x k ++ NistEC.intToBE y k) :: (vals.eraseIdx dx).eraseIdx (dy - 1)) rest alt := by
    apply trackerRunS_rawBlock hTopYb hLen3
    simp [runOps, stepNonIf, runOpcode, liftBytesBin, popN, StackState.pop?, StackState.push, asBytes?, asBytesNum?]
  exact ⟨hRawCat, by rw [rawBlock_nm_reverse, hNmTopYb]; rfl⟩

theorem trackerRunS_cEmitCanonicityGuard {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {xName yName : String} {c : P256P384.CurveParams}
    {dx dy : Nat} {x y : Int}
    (hRun : TrackerRunS t s0 vals rest alt)
    (hFx : Tracker.findDepthAux xName t.nm.toList.reverse = some dx)
    (hGx : vals[dx]? = some (.vBigint x))
    (hFy : Tracker.findDepthAux yName t.nm.toList.reverse = some dy)
    (hGy : vals[dy]? = some (.vBigint y))
    (hNeY : yName ≠ "_x_canon") :
    TrackerRunS (cEmitCanonicityGuard t xName yName c) s0
      (.vBool (decide (x < c.fieldP) && decide (y < c.fieldP)) :: vals) rest alt ∧
    (cEmitCanonicityGuard t xName yName c).nm.toList.reverse =
      some "_canon" :: t.nm.toList.reverse := by
  unfold cEmitCanonicityGuard cPushFieldP
  have ⟨hCx, hNmCx⟩ := trackerRunS_copyToTop_at (newName := "_x_lt") hRun hFx hGx
  have hPx := trackerRunS_pushInt "_p_for_x" c.fieldP hCx
  have hNmPx := tracker_nm_pushInt "_p_for_x" c.fieldP hNmCx
  have hLenX : (.vBool (decide (x < c.fieldP)) :: vals).length =
      1 + (((t.copyToTop xName "_x_lt").pushInt "_p_for_x" c.fieldP).nm.size - 2) := by
    have := hPx.1; simp at this ⊢; omega
  let t1 := ((t.copyToTop xName "_x_lt").pushInt "_p_for_x" c.fieldP).rawBlock 2 (some "_x_canon") [.opcode "OP_LESSTHAN"]
  have hLtX : TrackerRunS t1 s0 (.vBool (decide (x < c.fieldP)) :: vals) rest alt := by
    apply trackerRunS_rawBlock hPx hLenX
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]
  have hNmLtX : t1.nm.toList.reverse = some "_x_canon" :: t.nm.toList.reverse := by
    rw [rawBlock_nm_reverse, hNmPx]; rfl
  have hFy2 : Tracker.findDepthAux yName t1.nm.toList.reverse = some (dy + 1) := by
    rw [hNmLtX, findDepthAux_cons_ne _ (by intro h; exact hNeY (Option.some.inj h).symm), hFy]; rfl
  have hGy2 : (.vBool (decide (x < c.fieldP)) :: vals)[dy + 1]? = some (.vBigint y) := by simpa using hGy
  have ⟨hCy, hNmCy⟩ := trackerRunS_copyToTop_at (newName := "_y_lt") hLtX hFy2 hGy2
  rw [hNmLtX] at hNmCy
  have hPy := trackerRunS_pushInt "_p_for_y" c.fieldP hCy
  have hNmPy := tracker_nm_pushInt "_p_for_y" c.fieldP hNmCy
  let t2 := ((t1.copyToTop yName "_y_lt").pushInt "_p_for_y" c.fieldP).rawBlock 2 (some "_y_canon") [.opcode "OP_LESSTHAN"]
  have hLenY : (.vBool (decide (y < c.fieldP)) :: .vBool (decide (x < c.fieldP)) :: vals).length =
      1 + (((t1.copyToTop yName "_y_lt").pushInt "_p_for_y" c.fieldP).nm.size - 2) := by
    have := hPy.1; simp at this ⊢; omega
  have hLtY : TrackerRunS t2 s0 (.vBool (decide (y < c.fieldP)) :: .vBool (decide (x < c.fieldP)) :: vals) rest alt := by
    apply trackerRunS_rawBlock hPy hLenY
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]
  have hNmLtY : t2.nm.toList.reverse = some "_y_canon" :: some "_x_canon" :: t.nm.toList.reverse := by
    rw [rawBlock_nm_reverse, hNmPy]; rfl
  have ⟨hTopX, hNmTopX⟩ := trackerRunS_toTop (name := "_x_canon") (d := 1) hLtY
    (by rw [hNmLtY, findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl) rfl
  rw [hNmLtY] at hNmTopX
  simp only [List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons] at hTopX hNmTopX
  have ⟨hTopY, hNmTopY⟩ := trackerRunS_toTop (name := "_y_canon") (d := 1) hTopX
    (by rw [hNmTopX, findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl) rfl
  rw [hNmTopX] at hNmTopY
  simp only [List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons] at hTopY hNmTopY
  have hLenA : (.vBool (decide (x < c.fieldP) && decide (y < c.fieldP)) :: vals).length =
      1 + (((t2.toTop "_x_canon").toTop "_y_canon").nm.size - 2) := by
    have := hTopY.1; simp at this ⊢; omega
  refine ⟨trackerRunS_rawBlock hTopY hLenA ?_, ?_⟩
  · have hBool : ∀ a b : Bool, decide ((if a then (1 : Int) else 0) ≠ 0 ∧ (if b then (1 : Int) else 0) ≠ 0) = (a && b) := by
      intro a b; cases a <;> cases b <;> decide
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]
  · rw [rawBlock_nm_reverse, hNmTopY]; rfl

theorem trackerRunS_cEmitCoordCanonVerify_valid {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {xName yName : String} {c : P256P384.CurveParams}
    {dx dy : Nat} {x y : Int}
    (hX : x < c.fieldP) (hY : y < c.fieldP)
    (hRun : TrackerRunS t s0 vals rest alt)
    (hFx : Tracker.findDepthAux xName t.nm.toList.reverse = some dx)
    (hGx : vals[dx]? = some (.vBigint x))
    (hFy : Tracker.findDepthAux yName t.nm.toList.reverse = some dy)
    (hGy : vals[dy]? = some (.vBigint y))
    (hNeY : yName ≠ "_cc_xok") :
    TrackerRunS (cEmitCoordCanonVerify t xName yName c) s0 vals rest alt ∧
    (cEmitCoordCanonVerify t xName yName c).nm.toList.reverse = t.nm.toList.reverse := by
  unfold cEmitCoordCanonVerify cPushFieldP
  have ⟨hCx, hNmCx⟩ := trackerRunS_copyToTop_at (newName := "_cc_x") hRun hFx hGx
  have hPx := trackerRunS_pushInt "_cc_px" c.fieldP hCx
  have hNmPx := tracker_nm_pushInt "_cc_px" c.fieldP hNmCx
  let t1 := ((t.copyToTop xName "_cc_x").pushInt "_cc_px" c.fieldP).rawBlock 2 (some "_cc_xok") [.opcode "OP_LESSTHAN"]
  have hLenX : (.vBool true :: vals).length =
      1 + (((t.copyToTop xName "_cc_x").pushInt "_cc_px" c.fieldP).nm.size - 2) := by
    have := hPx.1; simp at this ⊢; omega
  have hLtX : TrackerRunS t1 s0 (.vBool true :: vals) rest alt := by
    apply trackerRunS_rawBlock hPx hLenX
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, hX]
  have hNmLtX : t1.nm.toList.reverse = some "_cc_xok" :: t.nm.toList.reverse := by
    rw [rawBlock_nm_reverse, hNmPx]; rfl
  have hFy2 : Tracker.findDepthAux yName t1.nm.toList.reverse = some (dy + 1) := by
    rw [hNmLtX, findDepthAux_cons_ne _ (by intro h; exact hNeY (Option.some.inj h).symm), hFy]; rfl
  have hGy2 : (.vBool true :: vals)[dy + 1]? = some (.vBigint y) := by simpa using hGy
  have ⟨hCy, hNmCy⟩ := trackerRunS_copyToTop_at (newName := "_cc_y") hLtX hFy2 hGy2
  rw [hNmLtX] at hNmCy
  have hPy := trackerRunS_pushInt "_cc_py" c.fieldP hCy
  have hNmPy := tracker_nm_pushInt "_cc_py" c.fieldP hNmCy
  let t2 := ((t1.copyToTop yName "_cc_y").pushInt "_cc_py" c.fieldP).rawBlock 2 (some "_cc_yok") [.opcode "OP_LESSTHAN"]
  have hLenY : (.vBool true :: .vBool true :: vals).length =
      1 + (((t1.copyToTop yName "_cc_y").pushInt "_cc_py" c.fieldP).nm.size - 2) := by
    have := hPy.1; simp at this ⊢; omega
  have hLtY : TrackerRunS t2 s0 (.vBool true :: .vBool true :: vals) rest alt := by
    apply trackerRunS_rawBlock hPy hLenY
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, hY]
  have hNmLtY : t2.nm.toList.reverse = some "_cc_yok" :: some "_cc_xok" :: t.nm.toList.reverse := by
    rw [rawBlock_nm_reverse, hNmPy]; rfl
  have ⟨hTopX, hNmTopX⟩ := trackerRunS_toTop (name := "_cc_xok") (d := 1) hLtY
    (by rw [hNmLtY, findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl) rfl
  rw [hNmLtY] at hNmTopX
  simp only [List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons] at hTopX hNmTopX
  have ⟨hTopY, hNmTopY⟩ := trackerRunS_toTop (name := "_cc_yok") (d := 1) hTopX
    (by rw [hNmTopX, findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl) rfl
  rw [hNmTopX] at hNmTopY
  simp only [List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons] at hTopY hNmTopY
  have hLenV : vals.length = 0 + (((t2.toTop "_cc_xok").toTop "_cc_yok").nm.size - 2) := by
    have := hTopY.1; simp at this ⊢; omega
  refine ⟨trackerRunS_rawBlock hTopY hLenV ?_, ?_⟩
  · simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, asBool?]
  · rw [rawBlock_nm_reverse, hNmTopY]; rfl

theorem trackerRunS_cEmitCoordCanonVerify_abort {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {xName yName : String} {c : P256P384.CurveParams}
    {dx dy : Nat} {x y : Int}
    (hFail : ¬ (x < c.fieldP ∧ y < c.fieldP))
    (hRun : TrackerRunS t s0 vals rest alt)
    (hFx : Tracker.findDepthAux xName t.nm.toList.reverse = some dx)
    (hGx : vals[dx]? = some (.vBigint x))
    (hFy : Tracker.findDepthAux yName t.nm.toList.reverse = some dy)
    (hGy : vals[dy]? = some (.vBigint y))
    (hNeY : yName ≠ "_cc_xok") :
    ∃ e, runOps (cEmitCoordCanonVerify t xName yName c).ops.toList s0 = .error e := by
  unfold cEmitCoordCanonVerify cPushFieldP
  have ⟨hCx, hNmCx⟩ := trackerRunS_copyToTop_at (newName := "_cc_x") hRun hFx hGx
  have hPx := trackerRunS_pushInt "_cc_px" c.fieldP hCx
  have hNmPx := tracker_nm_pushInt "_cc_px" c.fieldP hNmCx
  let t1 := ((t.copyToTop xName "_cc_x").pushInt "_cc_px" c.fieldP).rawBlock 2 (some "_cc_xok") [.opcode "OP_LESSTHAN"]
  have hLenX : (.vBool (decide (x < c.fieldP)) :: vals).length =
      1 + (((t.copyToTop xName "_cc_x").pushInt "_cc_px" c.fieldP).nm.size - 2) := by
    have := hPx.1; simp at this ⊢; omega
  have hLtX : TrackerRunS t1 s0 (.vBool (decide (x < c.fieldP)) :: vals) rest alt := by
    apply trackerRunS_rawBlock hPx hLenX
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]
  have hNmLtX : t1.nm.toList.reverse = some "_cc_xok" :: t.nm.toList.reverse := by
    rw [rawBlock_nm_reverse, hNmPx]; rfl
  have hFy2 : Tracker.findDepthAux yName t1.nm.toList.reverse = some (dy + 1) := by
    rw [hNmLtX, findDepthAux_cons_ne _ (by intro h; exact hNeY (Option.some.inj h).symm), hFy]; rfl
  have hGy2 : (.vBool (decide (x < c.fieldP)) :: vals)[dy + 1]? = some (.vBigint y) := by simpa using hGy
  have ⟨hCy, hNmCy⟩ := trackerRunS_copyToTop_at (newName := "_cc_y") hLtX hFy2 hGy2
  rw [hNmLtX] at hNmCy
  have hPy := trackerRunS_pushInt "_cc_py" c.fieldP hCy
  have hNmPy := tracker_nm_pushInt "_cc_py" c.fieldP hNmCy
  let t2 := ((t1.copyToTop yName "_cc_y").pushInt "_cc_py" c.fieldP).rawBlock 2 (some "_cc_yok") [.opcode "OP_LESSTHAN"]
  have hLenY : (.vBool (decide (y < c.fieldP)) :: .vBool (decide (x < c.fieldP)) :: vals).length =
      1 + (((t1.copyToTop yName "_cc_y").pushInt "_cc_py" c.fieldP).nm.size - 2) := by
    have := hPy.1; simp at this ⊢; omega
  have hLtY : TrackerRunS t2 s0 (.vBool (decide (y < c.fieldP)) :: .vBool (decide (x < c.fieldP)) :: vals) rest alt := by
    apply trackerRunS_rawBlock hPy hLenY
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]
  have hNmLtY : t2.nm.toList.reverse = some "_cc_yok" :: some "_cc_xok" :: t.nm.toList.reverse := by
    rw [rawBlock_nm_reverse, hNmPy]; rfl
  have ⟨hTopX, hNmTopX⟩ := trackerRunS_toTop (name := "_cc_xok") (d := 1) hLtY
    (by rw [hNmLtY, findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl) rfl
  rw [hNmLtY] at hNmTopX
  simp only [List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons] at hTopX hNmTopX
  have ⟨hTopY, _⟩ := trackerRunS_toTop (name := "_cc_yok") (d := 1) hTopX
    (by rw [hNmTopX, findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl) rfl
  simp only [List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons] at hTopY
  change ∃ e, runOps (((t2.toTop "_cc_xok").toTop "_cc_yok").rawBlock 2 none [.opcode "OP_BOOLAND", .opcode "OP_VERIFY"]).ops.toList s0 = .error e
  rw [rawBlock_ops_toList, Stack.Eval.runOps_append, hTopY.2]
  dsimp only
  have hAndFalse : (decide (x < c.fieldP) && decide (y < c.fieldP)) = false := by
    by_cases hx : x < c.fieldP
    · have hy : ¬ (y < c.fieldP) := fun hy => hFail ⟨hx, hy⟩
      simp [hx, hy]
    · simp [hx]
  refine ⟨.assertFailed, ?_⟩
  simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push,
    asNum?, asInt?, asBool?, hAndFalse]

theorem trackerRunS_cEmitLengthGate {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {name flagName : String} {want d : Nat} {v : ByteArray}
    (hRun : TrackerRunS t s0 vals rest alt)
    (hF : Tracker.findDepthAux name t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some (.vBytes v)) :
    TrackerRunS (cEmitLengthGate t name want flagName) s0
      (.vBytes (NistEC.clampBytes v want) :: .vBool (decide (v.size = want)) :: vals.eraseIdx d) rest alt ∧
    (cEmitLengthGate t name want flagName).nm.toList.reverse =
      some name :: some flagName :: t.nm.toList.reverse.eraseIdx d := by
  unfold cEmitLengthGate
  have ⟨hTop, hNmTop⟩ := trackerRunS_toTop hRun hF hGet
  have hLt : d < vals.length := by
    have ⟨hLtNm, _⟩ := findDepthAux_some_lt name t.nm.toList.reverse d hF
    rw [hRun.1]; simpa using hLtNm
  let t1 := (t.toTop name).rawBlock 1 none
    [ .opcode "OP_SIZE", .push (.bigint (Int.ofNat want)), .opcode "OP_NUMEQUAL", .swap
    , .push (.bytes (ByteArray.mk (Array.replicate want (0 : UInt8)))), .opcode "OP_CAT"
    , .push (.bigint (Int.ofNat want)), .opcode "OP_SPLIT", .drop ]
  have hNm1 : t1.nm.toList.reverse = t.nm.toList.reverse.eraseIdx d := by
    simp [t1, rawBlock_nm_reverse, hNmTop]
  have hNm2 : ({ t1 with nm := (t1.nm.push (some flagName)).push (some name) } : Tracker).nm.toList.reverse =
      some name :: some flagName :: t.nm.toList.reverse.eraseIdx d := by
    simp [hNm1]
  refine ⟨⟨?_, ?_⟩, hNm2⟩
  · have hSz2 := congrArg List.length hNm2
    simp only [List.length_reverse, Array.length_toList, List.length_cons] at hSz2
    have hL1 : (vals.eraseIdx d).length = vals.length - 1 := List.length_eraseIdx_of_lt hLt
    have hL2 : (t.nm.toList.reverse.eraseIdx d).length = t.nm.size - 1 := by
      rw [List.length_eraseIdx_of_lt (by simp [← hRun.1]; exact hLt)]; simp
    rw [hL2] at hSz2
    change (.vBytes (NistEC.clampBytes v want) :: .vBool (decide (v.size = want)) :: vals.eraseIdx d).length =
      ((t1.nm.push (some flagName)).push (some name)).size
    simp only [List.length_cons, hL1, hRun.1]
    exact hSz2.symm
  · show runOps t1.ops.toList s0 = _
    rw [show t1.ops.toList = (t.toTop name).ops.toList ++ _ from rawBlock_ops_toList _ _ _ _,
        Stack.Eval.runOps_append, hTop.2]
    dsimp only
    have hWNN : ¬ ((want : Int) < 0) := by omega
    have hWTN : (want : Int).toNat = want := by omega
    have hRepSz : (ByteArray.mk (Array.replicate want (0 : UInt8))).size = want := by
      rw [ba_size_mk]; simp
    have hNotLt : ¬ (v.size + (ByteArray.mk (Array.replicate want (0 : UInt8))).size < want) := by
      rw [hRepSz]; omega
    simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, applySwap, applyDrop,
      liftIntBinNum, liftBytesBin, asBytes?, asBytesNum?, asNonNegativeNatNum?, asNum?, asInt?,
      hWNN, hWTN, hNotLt, NistEC.clampBytes, Int.ofNat_eq_natCast]
    omega

theorem trackerRunS_cEmitSigRangeGate {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {g : P256P384.GroupParams} {dr ds : Nat} {r s : Int}
    (hRun : TrackerRunS t s0 vals rest alt)
    (hFr : Tracker.findDepthAux "_r" t.nm.toList.reverse = some dr)
    (hGr : vals[dr]? = some (.vBigint r))
    (hFs : Tracker.findDepthAux "_s" t.nm.toList.reverse = some ds)
    (hGs : vals[ds]? = some (.vBigint s)) :
    TrackerRunS (cEmitSigRangeGate t g) s0
      (.vBool ((decide (r ≠ 0) && decide (r < g.n)) && (decide (s ≠ 0) && decide (s < g.n))) :: vals) rest alt ∧
    (cEmitSigRangeGate t g).nm.toList.reverse = some "_range_ok" :: t.nm.toList.reverse := by
  unfold cEmitSigRangeGate cPushGroupN
  have hBoolAnd : ∀ a b : Bool,
      decide ((if a then (1 : Int) else 0) ≠ 0 ∧ (if b then (1 : Int) else 0) ≠ 0) = (a && b) := by
    intro a b; cases a <;> cases b <;> decide
  let t1 := t.copyToTop "_r" "_r_nz_in"
  have ⟨hR1, hNm1⟩ := trackerRunS_copyToTop_at (newName := "_r_nz_in") hRun hFr hGr
  let t2 := t1.rawBlock 1 (some "_r_nz") [.opcode "OP_0NOTEQUAL"]
  have hR2 : TrackerRunS t2 s0 (.vBool (decide (r ≠ 0)) :: vals) rest alt := by
    apply trackerRunS_rawBlock hR1 (by have := hR1.1; simp at this ⊢; omega)
    simp [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push]
  have hNm2 : t2.nm.toList.reverse = some "_r_nz" :: t.nm.toList.reverse := by
    rw [rawBlock_nm_reverse, hNm1]; rfl
  let t3 := t2.copyToTop "_r" "_r_lt_in"
  have hGr2 : (.vBool (decide (r ≠ 0)) :: vals)[dr + 1]? = some (.vBigint r) := by simpa using hGr
  have ⟨hR3, hNm3⟩ := trackerRunS_copyToTop_at (name := "_r") (newName := "_r_lt_in") (d := dr + 1) hR2
    (by rw [hNm2, findDepthAux_cons_ne _ (by decide), hFr]; rfl) hGr2
  rw [hNm2] at hNm3
  let t4 := t3.pushInt "_n_for_r" g.n
  have hR4 := trackerRunS_pushInt "_n_for_r" g.n hR3
  have hNm4 := tracker_nm_pushInt "_n_for_r" g.n hNm3
  let t5 := t4.rawBlock 2 (some "_r_lt") [.opcode "OP_LESSTHAN"]
  have hR5 : TrackerRunS t5 s0 (.vBool (decide (r < g.n)) :: .vBool (decide (r ≠ 0)) :: vals) rest alt := by
    apply trackerRunS_rawBlock hR4 (by have := hR4.1; simp at this ⊢; omega)
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]
  have hNm5 : t5.nm.toList.reverse = some "_r_lt" :: some "_r_nz" :: t.nm.toList.reverse := by
    rw [rawBlock_nm_reverse, hNm4]; rfl
  let t6 := t5.rawBlock 2 (some "_r_ok") [.opcode "OP_BOOLAND"]
  have hR6 : TrackerRunS t6 s0 (.vBool (decide (r ≠ 0) && decide (r < g.n)) :: vals) rest alt := by
    apply trackerRunS_rawBlock hR5 (by have := hR5.1; simp at this ⊢; omega)
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]
  have hNm6 : t6.nm.toList.reverse = some "_r_ok" :: t.nm.toList.reverse := by
    rw [rawBlock_nm_reverse, hNm5]; rfl
  let t7 := t6.copyToTop "_s" "_s_nz_in"
  have hGs1 : (.vBool (decide (r ≠ 0) && decide (r < g.n)) :: vals)[ds + 1]? = some (.vBigint s) := by
    simpa using hGs
  have ⟨hS1, hNm7⟩ := trackerRunS_copyToTop_at (name := "_s") (newName := "_s_nz_in") (d := ds + 1) hR6
    (by rw [hNm6, findDepthAux_cons_ne _ (by decide), hFs]; rfl) hGs1
  rw [hNm6] at hNm7
  let t8 := t7.rawBlock 1 (some "_s_nz") [.opcode "OP_0NOTEQUAL"]
  have hS2 : TrackerRunS t8 s0 (.vBool (decide (s ≠ 0)) :: .vBool (decide (r ≠ 0) && decide (r < g.n)) :: vals) rest alt := by
    apply trackerRunS_rawBlock hS1 (by have := hS1.1; simp at this ⊢; omega)
    simp [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push]
  have hNm8 : t8.nm.toList.reverse = some "_s_nz" :: some "_r_ok" :: t.nm.toList.reverse := by
    rw [rawBlock_nm_reverse, hNm7]; rfl
  let t9 := t8.copyToTop "_s" "_s_lt_in"
  have hGs2 : (.vBool (decide (s ≠ 0)) :: .vBool (decide (r ≠ 0) && decide (r < g.n)) :: vals)[ds + 2]? = some (.vBigint s) := by
    simpa using hGs
  have ⟨hS3, hNm9⟩ := trackerRunS_copyToTop_at (name := "_s") (newName := "_s_lt_in") (d := ds + 2) hS2
    (by rw [hNm8, findDepthAux_cons_ne _ (by decide), findDepthAux_cons_ne _ (by decide), hFs]; rfl) hGs2
  rw [hNm8] at hNm9
  let t10 := t9.pushInt "_n_for_s" g.n
  have hS4 := trackerRunS_pushInt "_n_for_s" g.n hS3
  have hNm10 := tracker_nm_pushInt "_n_for_s" g.n hNm9
  let t11 := t10.rawBlock 2 (some "_s_lt") [.opcode "OP_LESSTHAN"]
  have hS5 : TrackerRunS t11 s0 (.vBool (decide (s < g.n)) :: .vBool (decide (s ≠ 0)) :: .vBool (decide (r ≠ 0) && decide (r < g.n)) :: vals) rest alt := by
    apply trackerRunS_rawBlock hS4 (by have := hS4.1; simp at this ⊢; omega)
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]
  have hNm11 : t11.nm.toList.reverse = some "_s_lt" :: some "_s_nz" :: some "_r_ok" :: t.nm.toList.reverse := by
    rw [rawBlock_nm_reverse, hNm10]; rfl
  let t12 := t11.rawBlock 2 (some "_s_ok") [.opcode "OP_BOOLAND"]
  have hS6 : TrackerRunS t12 s0 (.vBool (decide (s ≠ 0) && decide (s < g.n)) :: .vBool (decide (r ≠ 0) && decide (r < g.n)) :: vals) rest alt := by
    apply trackerRunS_rawBlock hS5 (by have := hS5.1; simp at this ⊢; omega)
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]
  have hNm12 : t12.nm.toList.reverse = some "_s_ok" :: some "_r_ok" :: t.nm.toList.reverse := by
    rw [rawBlock_nm_reverse, hNm11]; rfl
  have hS7 : TrackerRunS (t12.rawBlock 2 (some "_range_ok") [.opcode "OP_BOOLAND"]) s0
      (.vBool ((decide (r ≠ 0) && decide (r < g.n)) && (decide (s ≠ 0) && decide (s < g.n))) :: vals) rest alt := by
    apply trackerRunS_rawBlock hS6 (by have := hS6.1; simp at this ⊢; omega)
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]
  exact ⟨hS7, by rw [rawBlock_nm_reverse, hNm12]; rfl⟩

/-! ## 4. Parametric Elliptic Curve Operations (`cAffineAdd`, `cJacobianDouble`, `cEmitMulOps`) -/

private theorem op_numequal_ok (s : StackState) (a b : Int) (r : List Value)
    (hS : s.stack = .vBigint b :: .vBigint a :: r) :
    runOps [.opcode "OP_NUMEQUAL"] s = .ok { s with stack := .vBool (decide (a = b)) :: r } := by
  cases s; simp only at hS; subst hS
  simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]

private theorem op_booland_ok (s : StackState) (a b : Bool) (r : List Value)
    (hS : s.stack = .vBool b :: .vBool a :: r) :
    runOps [.opcode "OP_BOOLAND"] s = .ok { s with stack := .vBool (a && b) :: r } := by
  cases s; simp only at hS; subst hS
  simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]

private theorem op_sub_not_ok (s : StackState) (a b : Bool) (r : List Value)
    (hS : s.stack = .vBool b :: .vBool a :: r) :
    runOps [.opcode "OP_SUB", .opcode "OP_NOT"] s =
      .ok { s with stack := .vBool (decide (NistEC.boolToInt a = NistEC.boolToInt b)) :: r } := by
  cases s; simp only at hS; subst hS
  have hEq : (!decide (NistEC.boolToInt a - NistEC.boolToInt b ≠ 0)) =
      decide (NistEC.boolToInt a = NistEC.boolToInt b) := by
    cases a <;> cases b <;> decide
  simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push,
    asNum?, asInt?, asBool?, NistEC.boolToInt]
  cases a <;> cases b <;> decide

private theorem op_mul_int_bool_ok (s : StackState) (x : Int) (b : Bool) (r : List Value)
    (hS : s.stack = .vBool b :: .vBigint x :: r) :
    runOps [.opcode "OP_MUL"] s =
      .ok { s with stack := .vBigint (x * NistEC.boolToInt b) :: r } := by
  cases s; simp only at hS; subst hS
  simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push,
    asNum?, asInt?, NistEC.boolToInt]

private theorem trackerRunS_rawBlock_bin {t : Tracker} {s0 : StackState} {v0 v1 vOut : Value}
    {vs rest alt : List Value} {x0 x1 : Option String} {xs : List (Option String)}
    {prod : String} {extras : List StackOp}
    (hRun : TrackerRunS t s0 (v1 :: v0 :: vs) rest alt)
    (hNm : t.nm.toList.reverse = x1 :: x0 :: xs)
    (hExec : runOps extras { s0 with stack := (v1 :: v0 :: vs) ++ rest, altstack := alt } =
             .ok { s0 with stack := (vOut :: vs) ++ rest, altstack := alt }) :
    TrackerRunS (t.rawBlock 2 (some prod) extras) s0 (vOut :: vs) rest alt ∧
    (t.rawBlock 2 (some prod) extras).nm.toList.reverse = some prod :: xs :=
  ⟨trackerRunS_rawBlock hRun (by have := hRun.1; simp at this ⊢; omega) hExec,
   by rw [rawBlock_nm_reverse, hNm]; rfl⟩

private theorem trackerRunS_rawBlock_un {t : Tracker} {s0 : StackState} {v0 vOut : Value}
    {vs rest alt : List Value} {x0 : Option String} {xs : List (Option String)}
    {prod : String} {extras : List StackOp}
    (hRun : TrackerRunS t s0 (v0 :: vs) rest alt)
    (hNm : t.nm.toList.reverse = x0 :: xs)
    (hExec : runOps extras { s0 with stack := (v0 :: vs) ++ rest, altstack := alt } =
             .ok { s0 with stack := (vOut :: vs) ++ rest, altstack := alt }) :
    TrackerRunS (t.rawBlock 1 (some prod) extras) s0 (vOut :: vs) rest alt ∧
    (t.rawBlock 1 (some prod) extras).nm.toList.reverse = some prod :: xs :=
  ⟨trackerRunS_rawBlock hRun (by have := hRun.1; simp at this ⊢; omega) hExec,
   by rw [rawBlock_nm_reverse, hNm]; rfl⟩

private theorem op_add_ok (s : StackState) (a b : Int) (r : List Value)
    (hS : s.stack = .vBigint b :: .vBigint a :: r) :
    runOps [.opcode "OP_ADD"] s = .ok { s with stack := .vBigint (a + b) :: r } := by
  cases s; simp only at hS; subst hS
  simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]

private theorem op_boolor_ok (s : StackState) (a b : Bool) (r : List Value)
    (hS : s.stack = .vBool b :: .vBool a :: r) :
    runOps [.opcode "OP_BOOLOR"] s = .ok { s with stack := .vBool (a || b) :: r } := by
  cases s; simp only at hS; subst hS
  simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]

private theorem op_not_booland_ok (s : StackState) (a b : Bool) (r : List Value)
    (hS : s.stack = .vBool b :: .vBool a :: r) :
    runOps [.opcode "OP_NOT", .opcode "OP_BOOLAND"] s =
      .ok { s with stack := .vBool (a && !b) :: r } := by
  cases s; simp only at hS; subst hS
  cases a <;> cases b <;>
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, asBool?]

private theorem op_y0_tangent_guard_ok (s : StackState) (px py : Int) (cond : Bool) (r : List Value)
    (hOk : ¬ (cond = true ∧ px ≠ 0 ∧ py = 0))
    (hS : s.stack = .vBool cond :: .vBigint py :: .vBigint px :: r) :
    runOps [.swap, .opcode "OP_NOT", .opcode "OP_BOOLAND", .opcode "OP_BOOLAND",
            .opcode "OP_NOT", .opcode "OP_VERIFY"] s = .ok { s with stack := r } := by
  cases s; simp only at hS; subst hS
  have hPass : (!(decide (px ≠ 0) && (cond && decide (py = 0)))) = true := by
    cases cond with
    | false => simp
    | true =>
        by_cases hpx : px = 0 <;> by_cases hpy : py = 0 <;> simp_all
  simp [runOps, stepNonIf, runOpcode, applySwap, liftIntBinNum, popN, StackState.pop?, StackState.push,
    asNum?, asInt?, asBool?]
  cases cond <;> by_cases hpx : px = 0 <;> by_cases hpy : py = 0 <;> simp_all

private theorem op_y0_tangent_guard_err (s : StackState) (px py : Int) (cond : Bool) (r : List Value)
    (hBad : cond = true ∧ px ≠ 0 ∧ py = 0)
    (hS : s.stack = .vBool cond :: .vBigint py :: .vBigint px :: r) :
    runOps [.swap, .opcode "OP_NOT", .opcode "OP_BOOLAND", .opcode "OP_BOOLAND",
            .opcode "OP_NOT", .opcode "OP_VERIFY"] s = .error .assertFailed := by
  cases s; simp only at hS; subst hS
  obtain ⟨rfl, hpx, rfl⟩ := hBad
  simp [runOps, stepNonIf, runOpcode, applySwap, liftIntBinNum, popN, StackState.pop?, StackState.push,
    asNum?, asInt?, asBool?, hpx]

private theorem asNum_vBool (b : Bool) : asNum? (.vBool b) = some (NistEC.boolToInt b) := by
  cases b <;> rfl

theorem affineAddDirect_bounds {nc : NistEC.Params} (hP : 0 < nc.p) {px py qx qy : Int}
    (hPx0 : 0 ≤ px) (hPx : px < nc.p) (hPy0 : 0 ≤ py) (hPy : py < nc.p)
    (hQx0 : 0 ≤ qx) (hQx : qx < nc.p) (hQy0 : 0 ≤ qy) (hQy : qy < nc.p) :
    let (rx, ry) := NistEC.affineAddDirect nc px py qx qy
    0 ≤ rx ∧ rx < nc.p ∧ 0 ≤ ry ∧ ry < nc.p := by
  unfold NistEC.affineAddDirect NistEC.fSub NistEC.fAdd NistEC.fMul NistEC.fMod
  dsimp only
  have hSubB : ∀ a b : Int, 0 ≤ NistEC.subP nc.p a b ∧ NistEC.subP nc.p a b < nc.p :=
    fun a b => modP_bounds hP (a - b)
  cases (decide (px = 0) && decide (py = 0)) <;>
  cases (decide (qx = 0) && decide (qy = 0)) <;>
  cases (decide (NistEC.boolToInt (decide (px = qx)) = NistEC.boolToInt (decide (px = qx) && decide (py = qy)))) <;>
    (simp only [Bool.and_true, Bool.and_false,
       Bool.or_true, Bool.or_false,
       Bool.not_true, Bool.not_false, Bool.false_eq_true, NistEC.boolToInt, ↓reduceIte,
       Int.mul_zero, Int.mul_one, Int.add_zero, Int.zero_add];
     first
     | exact ⟨hPx0, hPx, hPy0, hPy⟩
     | exact ⟨hQx0, hQx, hQy0, hQy⟩
     | exact ⟨(hSubB _ _).1, (hSubB _ _).2, (hSubB _ _).1, (hSubB _ _).2⟩
     | omega)

/-- Operational simulation of `cEmitAffineInfinitySelect` on stack
`[ry0, rx0, _notinf, qy, qx, py, px]`. -/
theorem trackerRunS_cEmitAffineInfinitySelect {t : Tracker} {s0 : StackState} {rest alt : List Value}
    {px py qx qy rx0 ry0 : Int} {notinf : Bool}
    (hRun : TrackerRunS t s0
      [.vBigint ry0, .vBigint rx0, .vBool notinf, .vBigint qy, .vBigint qx, .vBigint py, .vBigint px] rest alt)
    (hNm : t.nm.toList.reverse =
      [some "ry", some "rx", some "_notinf", some "qy", some "qx", some "py", some "px"]) :
    let pinf := decide (px = 0) && decide (py = 0)
    let qinf := decide (qx = 0) && decide (qy = 0)
    let usep := qinf && !pinf
    let useq := pinf
    let user := notinf && !(pinf || qinf)
    let rx := px * NistEC.boolToInt usep + (qx * NistEC.boolToInt useq + rx0 * NistEC.boolToInt user)
    let ry := py * NistEC.boolToInt usep + (qy * NistEC.boolToInt useq + ry0 * NistEC.boolToInt user)
    TrackerRunS (cEmitAffineInfinitySelect t) s0 [.vBigint ry, .vBigint rx] rest alt ∧
    (cEmitAffineInfinitySelect t).nm.toList.reverse = [some "ry", some "rx"] := by
  unfold cEmitAffineInfinitySelect
  dsimp only
  -- pinf = (px == 0) AND (py == 0)
  have ⟨h1, n1⟩ := trackerRunS_copyToTop_at (name := "px") (newName := "_px_z") (d := 6) hRun (by rw [hNm]; rfl) rfl; rw [hNm] at n1
  have h2 := trackerRunS_pushInt "_zero_px" 0 h1; have n2 := tracker_nm_pushInt "_zero_px" 0 n1
  have ⟨h3, n3⟩ := trackerRunS_rawBlock_bin (prod := "_pxz") h2 n2 (op_numequal_ok _ px 0 _ rfl)
  have ⟨h4, n4⟩ := trackerRunS_copyToTop_at (name := "py") (newName := "_py_z") (d := 6) h3 (by rw [n3]; rfl) rfl; rw [n3] at n4
  have h5 := trackerRunS_pushInt "_zero_py" 0 h4; have n5 := tracker_nm_pushInt "_zero_py" 0 n4
  have ⟨h6, n6⟩ := trackerRunS_rawBlock_bin (prod := "_pyz") h5 n5 (op_numequal_ok _ py 0 _ rfl)
  have ⟨h7, n7⟩ := trackerRunS_rawBlock_bin (prod := "_pinf") h6 n6 (op_booland_ok _ _ _ _ rfl)
  -- qinf = (qx == 0) AND (qy == 0)
  have ⟨h8, n8⟩ := trackerRunS_copyToTop_at (name := "qx") (newName := "_qx_z") (d := 5) h7 (by rw [n7]; rfl) rfl; rw [n7] at n8
  have h9 := trackerRunS_pushInt "_zero_qx" 0 h8; have n9 := tracker_nm_pushInt "_zero_qx" 0 n8
  have ⟨h10, n10⟩ := trackerRunS_rawBlock_bin (prod := "_qxz") h9 n9 (op_numequal_ok _ qx 0 _ rfl)
  have ⟨h11, n11⟩ := trackerRunS_copyToTop_at (name := "qy") (newName := "_qy_z") (d := 5) h10 (by rw [n10]; rfl) rfl; rw [n10] at n11
  have h12 := trackerRunS_pushInt "_zero_qy" 0 h11; have n12 := tracker_nm_pushInt "_zero_qy" 0 n11
  have ⟨h13, n13⟩ := trackerRunS_rawBlock_bin (prod := "_qyz") h12 n12 (op_numequal_ok _ qy 0 _ rfl)
  have ⟨h14, n14⟩ := trackerRunS_rawBlock_bin (prod := "_qinf") h13 n13 (op_booland_ok _ _ _ _ rfl)
  -- usep = qinf AND NOT pinf
  have ⟨h15, n15⟩ := trackerRunS_copyToTop_at (name := "_qinf") (newName := "_usep_q") (d := 0) h14 (by rw [n14]; rfl) rfl; rw [n14] at n15
  have ⟨h16, n16⟩ := trackerRunS_copyToTop_at (name := "_pinf") (newName := "_usep_p") (d := 2) h15 (by rw [n15]; rfl) rfl; rw [n15] at n16
  have ⟨h17, n17⟩ := trackerRunS_rawBlock_bin (prod := "_usep") h16 n16 (op_not_booland_ok _ _ _ _ rfl)
  -- useq = pinf
  have ⟨h18, n18⟩ := trackerRunS_copyToTop_at (name := "_pinf") (newName := "_useq") (d := 2) h17 (by rw [n17]; rfl) rfl; rw [n17] at n18
  -- user = notinf AND NOT(pinf OR qinf)
  have ⟨h19, n19⟩ := trackerRunS_toTop (name := "_pinf") (d := 3) h18 (by rw [n18]; rfl) rfl; rw [n18] at n19; dsimp only [List.eraseIdx] at h19 n19
  have ⟨h20, n20⟩ := trackerRunS_toTop (name := "_qinf") (d := 3) h19 (by rw [n19]; rfl) rfl; rw [n19] at n20; dsimp only [List.eraseIdx] at h20 n20
  have ⟨h21, n21⟩ := trackerRunS_rawBlock_bin (prod := "_anyinf") h20 n20 (op_boolor_ok _ _ _ _ rfl)
  have ⟨h22, n22⟩ := trackerRunS_toTop (name := "_notinf") (d := 5) h21 (by rw [n21]; rfl) rfl; rw [n21] at n22; dsimp only [List.eraseIdx] at h22 n22
  have ⟨h23, n23⟩ := trackerRunS_toTop (name := "_anyinf") (d := 1) h22 (by rw [n22]; rfl) rfl; rw [n22] at n23; dsimp only [List.eraseIdx] at h23 n23
  have ⟨h24, n24⟩ := trackerRunS_rawBlock_bin (prod := "_user") h23 n23 (op_not_booland_ok _ _ _ _ rfl)
  -- rx = px*usep + qx*useq + rx0*user
  have ⟨h25, n25⟩ := trackerRunS_toTop (name := "px") (d := 8) h24 (by rw [n24]; rfl) rfl; rw [n24] at n25; dsimp only [List.eraseIdx] at h25 n25
  have ⟨h26, n26⟩ := trackerRunS_copyToTop_at (name := "_usep") (newName := "_usep_x") (d := 3) h25 (by rw [n25]; rfl) rfl; rw [n25] at n26
  have ⟨h27, n27⟩ := trackerRunS_rawBlock_bin (prod := "_selx_p") h26 n26 (op_mul_int_bool_ok _ _ _ _ rfl)
  have ⟨h28, n28⟩ := trackerRunS_toTop (name := "qx") (d := 7) h27 (by rw [n27]; rfl) rfl; rw [n27] at n28; dsimp only [List.eraseIdx] at h28 n28
  have ⟨h29, n29⟩ := trackerRunS_copyToTop_at (name := "_useq") (newName := "_useq_x") (d := 3) h28 (by rw [n28]; rfl) rfl; rw [n28] at n29
  have ⟨h30, n30⟩ := trackerRunS_rawBlock_bin (prod := "_selx_q") h29 n29 (op_mul_int_bool_ok _ _ _ _ rfl)
  have ⟨h31, n31⟩ := trackerRunS_toTop (name := "rx") (d := 6) h30 (by rw [n30]; rfl) rfl; rw [n30] at n31; dsimp only [List.eraseIdx] at h31 n31
  have ⟨h32, n32⟩ := trackerRunS_copyToTop_at (name := "_user") (newName := "_user_x") (d := 3) h31 (by rw [n31]; rfl) rfl; rw [n31] at n32
  have ⟨h33, n33⟩ := trackerRunS_rawBlock_bin (prod := "_selx_r") h32 n32 (op_mul_int_bool_ok _ _ _ _ rfl)
  have ⟨h34, n34⟩ := trackerRunS_rawBlock_bin (prod := "_selx_qr") h33 n33 (op_add_ok _ _ _ _ rfl)
  have ⟨h35, n35⟩ := trackerRunS_rawBlock_bin (prod := "rx") h34 n34 (op_add_ok _ _ _ _ rfl)
  -- ry = py*usep + qy*useq + ry0*user
  have ⟨h36, n36⟩ := trackerRunS_toTop (name := "py") (d := 6) h35 (by rw [n35]; rfl) rfl; rw [n35] at n36; dsimp only [List.eraseIdx] at h36 n36
  have ⟨h37, n37⟩ := trackerRunS_toTop (name := "_usep") (d := 4) h36 (by rw [n36]; rfl) rfl; rw [n36] at n37; dsimp only [List.eraseIdx] at h37 n37
  have ⟨h38, n38⟩ := trackerRunS_rawBlock_bin (prod := "_sely_p") h37 n37 (op_mul_int_bool_ok _ _ _ _ rfl)
  have ⟨h39, n39⟩ := trackerRunS_toTop (name := "qy") (d := 5) h38 (by rw [n38]; rfl) rfl; rw [n38] at n39; dsimp only [List.eraseIdx] at h39 n39
  have ⟨h40, n40⟩ := trackerRunS_toTop (name := "_useq") (d := 4) h39 (by rw [n39]; rfl) rfl; rw [n39] at n40; dsimp only [List.eraseIdx] at h40 n40
  have ⟨h41, n41⟩ := trackerRunS_rawBlock_bin (prod := "_sely_q") h40 n40 (op_mul_int_bool_ok _ _ _ _ rfl)
  have ⟨h42, n42⟩ := trackerRunS_toTop (name := "ry") (d := 4) h41 (by rw [n41]; rfl) rfl; rw [n41] at n42; dsimp only [List.eraseIdx] at h42 n42
  have ⟨h43, n43⟩ := trackerRunS_toTop (name := "_user") (d := 4) h42 (by rw [n42]; rfl) rfl; rw [n42] at n43; dsimp only [List.eraseIdx] at h43 n43
  have ⟨h44, n44⟩ := trackerRunS_rawBlock_bin (prod := "_sely_r") h43 n43 (op_mul_int_bool_ok _ _ _ _ rfl)
  have ⟨h45, n45⟩ := trackerRunS_rawBlock_bin (prod := "_sely_qr") h44 n44 (op_add_ok _ _ _ _ rfl)
  have ⟨h46, n46⟩ := trackerRunS_rawBlock_bin (prod := "ry") h45 n45 (op_add_ok _ _ _ _ rfl)
  exact ⟨h46, n46⟩

/-- Operational simulation of `cAffineAdd` on stack `[qy, qx, py, px]`. -/
theorem trackerRunS_cAffineAdd {t : Tracker} {s0 : StackState} {rest alt : List Value}
    {c : P256P384.CurveParams} {g : P256P384.GroupParams} {nc : NistEC.Params}
    {px py qx qy : Int} {abortOnY0 : Bool}
    (hB : CurveBridge c g nc)
    (hOk : abortOnY0 = true → ¬ (px = qx ∧ py = qy ∧ px ≠ 0 ∧ py = 0))
    (hRun : TrackerRunS t s0 [.vBigint qy, .vBigint qx, .vBigint py, .vBigint px] rest alt)
    (hNm : t.nm.toList.reverse = [some "qy", some "qx", some "py", some "px"]) :
    let (rx, ry) := NistEC.affineAddDirect nc px py qx qy
    TrackerRunS (cAffineAdd t c abortOnY0) s0 [.vBigint ry, .vBigint rx] rest alt ∧
    (cAffineAdd t c abortOnY0).nm.toList.reverse = [some "ry", some "rx"] := by
  unfold cAffineAdd NistEC.affineAddDirect NistEC.fAdd NistEC.fSub NistEC.fMul NistEC.fMod
  dsimp only
  have hP : 0 < c.fieldP := by rw [hB.fieldP_eq]; have := hB.fieldP_pos; omega
  have hPEq : c.fieldP = nc.p := hB.fieldP_eq
  -- 1. xeq = (px == qx)
  have ⟨h1, n1⟩ := trackerRunS_copyToTop_at (name := "px") (newName := "_px_eq") (d := 3) hRun (by rw [hNm]; rfl) rfl
  rw [hNm] at n1
  have ⟨h2, n2⟩ := trackerRunS_copyToTop_at (name := "qx") (newName := "_qx_eq") (d := 2) h1 (by rw [n1]; rfl) rfl
  rw [n1] at n2
  let xeq := decide (px = qx)
  have ⟨h3, n3⟩ := trackerRunS_rawBlock_bin (prod := "_xeq") h2 n2 (op_numequal_ok _ px qx _ rfl)
  -- 2. yeq = (py == qy)
  have ⟨h4, n4⟩ := trackerRunS_copyToTop_at (name := "py") (newName := "_py_eq") (d := 3) h3 (by rw [n3]; rfl) rfl
  rw [n3] at n4
  have ⟨h5, n5⟩ := trackerRunS_copyToTop_at (name := "qy") (newName := "_qy_eq") (d := 2) h4 (by rw [n4]; rfl) rfl
  rw [n4] at n5
  let yeq := decide (py = qy)
  have ⟨h6, n6⟩ := trackerRunS_rawBlock_bin (prod := "_yeq") h5 n5 (op_numequal_ok _ py qy _ rfl)
  -- 3. cond = xeq && yeq
  have ⟨h7, n7⟩ := trackerRunS_copyToTop_at (name := "_xeq") (newName := "_xeq_c") (d := 1) h6 (by rw [n6]; rfl) rfl
  rw [n6] at n7
  have ⟨h8, n8⟩ := trackerRunS_toTop (name := "_yeq") (d := 1) h7 (by rw [n7]; rfl) rfl
  rw [n7] at n8; dsimp only [List.eraseIdx] at h8 n8
  let cond := xeq && yeq
  have ⟨h9, n9⟩ := trackerRunS_rawBlock_bin (prod := "_cond") h8 n8 (op_booland_ok _ xeq yeq _ rfl)
  -- 4. notinf = NOT(xeq - cond)
  have ⟨h10, n10⟩ := trackerRunS_toTop (name := "_xeq") (d := 1) h9 (by rw [n9]; rfl) rfl
  rw [n9] at n10; dsimp only [List.eraseIdx] at h10 n10
  have ⟨h11, n11⟩ := trackerRunS_copyToTop_at (name := "_cond") (newName := "_cond_c") (d := 1) h10 (by rw [n10]; rfl) rfl
  rw [n10] at n11
  let notinf := decide (NistEC.boolToInt xeq = NistEC.boolToInt cond)
  have ⟨h12, n12⟩ := trackerRunS_rawBlock_bin (prod := "_notinf") h11 n11 (op_sub_not_ok _ xeq cond _ rfl)
  -- 4b. Optional N-252 vertical-tangent guard
  let t12 := t.copyToTop "px" "_px_eq" |>.copyToTop "qx" "_qx_eq" |>.rawBlock 2 (some "_xeq") [.opcode "OP_NUMEQUAL"]
    |>.copyToTop "py" "_py_eq" |>.copyToTop "qy" "_qy_eq" |>.rawBlock 2 (some "_yeq") [.opcode "OP_NUMEQUAL"]
    |>.copyToTop "_xeq" "_xeq_c" |>.toTop "_yeq" |>.rawBlock 2 (some "_cond") [.opcode "OP_BOOLAND"]
    |>.toTop "_xeq" |>.copyToTop "_cond" "_cond_c" |>.rawBlock 2 (some "_notinf") [.opcode "OP_SUB", .opcode "OP_NOT"]
  let t12g :=
    if abortOnY0 = true then
      let tg := (t12.copyToTop "px" "_px_g" |>.copyToTop "py" "_py_g" |>.copyToTop "_cond" "_cond_g")
      tg.rawBlock 3 none [.swap, .opcode "OP_NOT", .opcode "OP_BOOLAND", .opcode "OP_BOOLAND", .opcode "OP_NOT", .opcode "OP_VERIFY"]
    else t12
  have h12gPair :
      TrackerRunS t12g s0 [.vBool notinf, .vBool cond, .vBigint qy, .vBigint qx, .vBigint py, .vBigint px] rest alt ∧
      t12g.nm.toList.reverse = [some "_notinf", some "_cond", some "qy", some "qx", some "py", some "px"] := by
    cases abortOnY0 with
    | false => exact ⟨h12, n12⟩
    | true =>
        dsimp only [t12g, t12]
        simp only [↓reduceIte]
        have ⟨hg1, ng1⟩ := trackerRunS_copyToTop_at (name := "px") (newName := "_px_g") (d := 5) h12 (by rw [n12]; rfl) rfl; rw [n12] at ng1
        have ⟨hg2, ng2⟩ := trackerRunS_copyToTop_at (name := "py") (newName := "_py_g") (d := 5) hg1 (by rw [ng1]; rfl) rfl; rw [ng1] at ng2
        have ⟨hg3, ng3⟩ := trackerRunS_copyToTop_at (name := "_cond") (newName := "_cond_g") (d := 3) hg2 (by rw [ng2]; rfl) rfl; rw [ng2] at ng3
        have hNoTan : ¬ (cond = true ∧ px ≠ 0 ∧ py = 0) := by
          intro ⟨hC, hpx, hpy⟩
          have hC' : px = qx ∧ py = qy := by
            simp only [cond, xeq, yeq, Bool.and_eq_true, decide_eq_true_eq] at hC
            exact hC
          exact hOk rfl ⟨hC'.1, hC'.2, hpx, hpy⟩
        refine ⟨trackerRunS_rawBlock hg3 (by have := hg3.1; simp at this ⊢; omega)
          (op_y0_tangent_guard_ok _ px py cond _ hNoTan rfl), ?_⟩
        rw [rawBlock_nm_reverse, ng3]; rfl
  have h12g := h12gPair.1
  have n12g := h12gPair.2
  -- 5. num_chord = qy - py, den_chord = qx - px
  have ⟨h13, n13⟩ := trackerRunS_copyToTop_at (name := "qy") (newName := "_qy1") (d := 2) h12g (by rw [n12g]; rfl) rfl
  rw [n12g] at n13
  have ⟨h14, n14⟩ := trackerRunS_copyToTop_at (name := "py") (newName := "_py1") (d := 5) h13 (by rw [n13]; rfl) rfl
  rw [n13] at n14
  have ⟨h15, n15⟩ := trackerRunS_cFieldSub (aName := "_qy1") (bName := "_py1") (resultName := "_num_chord")
    (da := 1) (db := 1) hP h14 (by rw [n14]; rfl) rfl (by rw [n14]; rfl) rfl (by omega)
  rw [n14] at n15; simp only [List.eraseIdx, Nat.reduceSub] at h15 n15
  have ⟨h16, n16⟩ := trackerRunS_copyToTop_at (name := "qx") (newName := "_qx1") (d := 4) h15 (by rw [n15]; rfl) rfl
  rw [n15] at n16
  have ⟨h17, n17⟩ := trackerRunS_copyToTop_at (name := "px") (newName := "_px1") (d := 7) h16 (by rw [n16]; rfl) rfl
  rw [n16] at n17
  have ⟨h18, n18⟩ := trackerRunS_cFieldSub (aName := "_qx1") (bName := "_px1") (resultName := "_den_chord")
    (da := 1) (db := 1) hP h17 (by rw [n17]; rfl) rfl (by rw [n17]; rfl) rfl (by omega)
  rw [n17] at n18; simp only [List.eraseIdx, Nat.reduceSub] at h18 n18
  -- 6. num_tan = 3*px^2 - 3, den_tan = 2*py
  have ⟨h19, n19⟩ := trackerRunS_copyToTop_at (name := "px") (newName := "_px_t") (d := 7) h18 (by rw [n18]; rfl) rfl
  rw [n18] at n19
  have ⟨h20, n20⟩ := trackerRunS_cFieldSqr (aName := "_px_t") (resultName := "_px_sq") (d := 0)
    hP h19 (by rw [n19]; rfl) rfl (by decide)
  rw [n19] at n20; dsimp only [List.eraseIdx] at h20 n20
  have ⟨h21, n21⟩ := trackerRunS_cFieldMulConstNe2 (aName := "_px_sq") (resultName := "_3px_sq") (cv := 3) (d := 0)
    hP (by decide) h20 (by rw [n20]; rfl) rfl
  rw [n20] at n21; dsimp only [List.eraseIdx] at h21 n21
  have h22 := trackerRunS_pushInt "_a_neg" 3 h21
  have n22 := tracker_nm_pushInt "_a_neg" 3 n21
  have ⟨h23, n23⟩ := trackerRunS_cFieldSub (aName := "_3px_sq") (bName := "_a_neg") (resultName := "_num_tan")
    (da := 1) (db := 1) hP h22 (by rw [n22]; rfl) rfl (by rw [n22]; rfl) rfl (by omega)
  rw [n22] at n23; simp only [List.eraseIdx, Nat.reduceSub] at h23 n23
  have ⟨h24, n24⟩ := trackerRunS_copyToTop_at (name := "py") (newName := "_py_t") (d := 7) h23 (by rw [n23]; rfl) rfl
  rw [n23] at n24
  have ⟨h25, n25⟩ := trackerRunS_cFieldMulConst2 (aName := "_py_t") (resultName := "_den_tan") (d := 0)
    hP h24 (by rw [n24]; rfl) rfl
  rw [n24] at n25; dsimp only [List.eraseIdx] at h25 n25
  -- 7. s_num = num_chord + cond*(num_tan - num_chord)
  have ⟨h26, n26⟩ := trackerRunS_copyToTop_at (name := "_num_chord") (newName := "_num_chord_c") (d := 3)
    h25 (by rw [n25]; rfl) rfl
  rw [n25] at n26
  have ⟨h27, n27⟩ := trackerRunS_cFieldSub (aName := "_num_tan") (bName := "_num_chord_c") (resultName := "_num_diff")
    (da := 2) (db := 1) hP h26 (by rw [n26]; rfl) rfl (by rw [n26]; rfl) rfl (by omega)
  rw [n26] at n27; simp only [List.eraseIdx, Nat.reduceSub] at h27 n27
  have ⟨h28, n28⟩ := trackerRunS_copyToTop_at (name := "_cond") (newName := "_cond_n") (d := 5)
    h27 (by rw [n27]; rfl) rfl
  rw [n27] at n28
  have ⟨h29, n29⟩ := trackerRunS_cFieldMul (aName := "_num_diff") (bName := "_cond_n") (resultName := "_num_sel")
    (da := 1) (db := 1) hP rfl (asNum_vBool cond) h28 (by rw [n28]; rfl) rfl (by rw [n28]; rfl) rfl (by omega)
  rw [n28] at n29; simp only [List.eraseIdx, Nat.reduceSub] at h29 n29
  have ⟨h30, n30⟩ := trackerRunS_cFieldAdd (aName := "_num_chord") (bName := "_num_sel") (resultName := "_s_num")
    (da := 3) (db := 1) hP h29 (by rw [n29]; rfl) rfl (by rw [n29]; rfl) rfl (by omega)
  rw [n29] at n30; simp only [List.eraseIdx, Nat.reduceSub] at h30 n30
  -- 8. s_den = den_chord + cond*(den_tan - den_chord)
  have ⟨h31, n31⟩ := trackerRunS_copyToTop_at (name := "_den_chord") (newName := "_den_chord_c") (d := 2)
    h30 (by rw [n30]; rfl) rfl
  rw [n30] at n31
  have ⟨h32, n32⟩ := trackerRunS_cFieldSub (aName := "_den_tan") (bName := "_den_chord_c") (resultName := "_den_diff")
    (da := 2) (db := 1) hP h31 (by rw [n31]; rfl) rfl (by rw [n31]; rfl) rfl (by omega)
  rw [n31] at n32; simp only [List.eraseIdx, Nat.reduceSub] at h32 n32
  have ⟨h33, n33⟩ := trackerRunS_toTop (name := "_cond") (d := 4) h32 (by rw [n32]; rfl) rfl
  rw [n32] at n33; dsimp only [List.eraseIdx] at h33 n33
  have h34 := trackerRunS_rename "_cond_d" h33
  have n34 := tracker_nm_rename "_cond_d" n33
  have ⟨h35, n35⟩ := trackerRunS_cFieldMul (aName := "_den_diff") (bName := "_cond_d") (resultName := "_den_sel")
    (da := 1) (db := 1) hP rfl (asNum_vBool cond) h34 (by rw [n34]; rfl) rfl (by rw [n34]; rfl) rfl (by omega)
  rw [n34] at n35; simp only [List.eraseIdx, Nat.reduceSub] at h35 n35
  have ⟨h36, n36⟩ := trackerRunS_cFieldAdd (aName := "_den_chord") (bName := "_den_sel") (resultName := "_s_den")
    (da := 2) (db := 1) hP h35 (by rw [n35]; rfl) rfl (by rw [n35]; rfl) rfl (by omega)
  rw [n35] at n36; simp only [List.eraseIdx, Nat.reduceSub] at h36 n36
  -- 9. s = s_num * inv(s_den)
  have ⟨h37, n37⟩ := trackerRunS_cFieldInv (aName := "_s_den") (resultName := "_s_den_inv") (d := 0)
    hB (by decide) h36 (by rw [n36]; rfl) rfl
  rw [n36] at n37; dsimp only [List.eraseIdx] at h37 n37
  have ⟨h38, n38⟩ := trackerRunS_cFieldMul (aName := "_s_num") (bName := "_s_den_inv") (resultName := "_s")
    (da := 1) (db := 1) hP rfl rfl h37 (by rw [n37]; rfl) rfl (by rw [n37]; rfl) rfl (by omega)
  rw [n37] at n38; simp only [List.eraseIdx, Nat.reduceSub] at h38 n38
  -- 10. rx = s^2 - px - qx
  have ⟨h39, n39⟩ := trackerRunS_copyToTop_at (name := "_s") (newName := "_s_keep") (d := 0)
    h38 (by rw [n38]; rfl) rfl
  rw [n38] at n39
  have ⟨h40, n40⟩ := trackerRunS_cFieldSqr (aName := "_s") (resultName := "_s2") (d := 1)
    hP h39 (by rw [n39]; rfl) rfl (by decide)
  rw [n39] at n40; dsimp only [List.eraseIdx] at h40 n40
  have ⟨h41, n41⟩ := trackerRunS_copyToTop_at (name := "px") (newName := "_px2") (d := 6)
    h40 (by rw [n40]; rfl) rfl
  rw [n40] at n41
  have ⟨h42, n42⟩ := trackerRunS_cFieldSub (aName := "_s2") (bName := "_px2") (resultName := "_rx1")
    (da := 1) (db := 1) hP h41 (by rw [n41]; rfl) rfl (by rw [n41]; rfl) rfl (by omega)
  rw [n41] at n42; simp only [List.eraseIdx, Nat.reduceSub] at h42 n42
  have ⟨h43, n43⟩ := trackerRunS_copyToTop_at (name := "qx") (newName := "_qx2") (d := 4)
    h42 (by rw [n42]; rfl) rfl
  rw [n42] at n43
  have ⟨h44, n44⟩ := trackerRunS_cFieldSub (aName := "_rx1") (bName := "_qx2") (resultName := "rx")
    (da := 1) (db := 1) hP h43 (by rw [n43]; rfl) rfl (by rw [n43]; rfl) rfl (by omega)
  rw [n43] at n44; simp only [List.eraseIdx, Nat.reduceSub] at h44 n44
  -- 11. ry = s*(px - rx) - py
  have ⟨h45, n45⟩ := trackerRunS_copyToTop_at (name := "px") (newName := "_px3") (d := 6)
    h44 (by rw [n44]; rfl) rfl
  rw [n44] at n45
  have ⟨h46, n46⟩ := trackerRunS_copyToTop_at (name := "rx") (newName := "_rx2") (d := 1)
    h45 (by rw [n45]; rfl) rfl
  rw [n45] at n46
  have ⟨h47, n47⟩ := trackerRunS_cFieldSub (aName := "_px3") (bName := "_rx2") (resultName := "_px_rx")
    (da := 1) (db := 1) hP h46 (by rw [n46]; rfl) rfl (by rw [n46]; rfl) rfl (by omega)
  rw [n46] at n47; simp only [List.eraseIdx, Nat.reduceSub] at h47 n47
  have ⟨h48, n48⟩ := trackerRunS_cFieldMul (aName := "_s_keep") (bName := "_px_rx") (resultName := "_s_px_rx")
    (da := 2) (db := 1) hP rfl rfl h47 (by rw [n47]; rfl) rfl (by rw [n47]; rfl) rfl (by omega)
  rw [n47] at n48; simp only [List.eraseIdx, Nat.reduceSub] at h48 n48
  have ⟨h49, n49⟩ := trackerRunS_copyToTop_at (name := "py") (newName := "_py2") (d := 5)
    h48 (by rw [n48]; rfl) rfl
  rw [n48] at n49
  have ⟨h50, n50⟩ := trackerRunS_cFieldSub (aName := "_s_px_rx") (bName := "_py2") (resultName := "ry")
    (da := 1) (db := 1) hP h49 (by rw [n49]; rfl) rfl (by rw [n49]; rfl) rfl (by omega)
  rw [n49] at n50; simp only [List.eraseIdx, Nat.reduceSub] at h50 n50
  -- 12. CL-BUG-096: branch-free infinity-operand select
  have ⟨h51, n51⟩ := trackerRunS_cEmitAffineInfinitySelect h50 n50
  rw [hPEq] at h51
  exact ⟨h51, n51⟩

/-- Operational simulation of `cJacobianDouble` (`a = -3`), parametric over any tail stack. -/
theorem trackerRunS_cJacobianDouble {t : Tracker} {s0 : StackState} {tailVals rest alt : List Value}
    {tailNm : List (Option String)}
    {c : P256P384.CurveParams} {g : P256P384.GroupParams} {nc : NistEC.Params}
    {jx jy jz : Int}
    (hB : CurveBridge c g nc)
    (hRun : TrackerRunS t s0 (.vBigint jz :: .vBigint jy :: .vBigint jx :: tailVals) rest alt)
    (hNm : t.nm.toList.reverse = some "jz" :: some "jy" :: some "jx" :: tailNm) :
    let (x3, y3, z3) := NistEC.jacobianDouble nc jx jy jz
    TrackerRunS (cJacobianDouble t c) s0 (.vBigint z3 :: .vBigint y3 :: .vBigint x3 :: tailVals) rest alt ∧
    (cJacobianDouble t c).nm.toList.reverse = some "jz" :: some "jy" :: some "jx" :: tailNm := by
  unfold cJacobianDouble NistEC.jacobianDouble NistEC.fAdd NistEC.fSub NistEC.fMul NistEC.fMod
  dsimp only
  have hP : 0 < c.fieldP := by rw [hB.fieldP_eq]; have := hB.fieldP_pos; omega
  have hPEq : c.fieldP = nc.p := hB.fieldP_eq
  -- Z2 = jz^2
  have ⟨h1, n1⟩ := trackerRunS_copyToTop_at (name := "jz") (newName := "_jz_sq_tmp") (d := 0) hRun (by rw [hNm]; rfl) rfl
  rw [hNm] at n1
  have ⟨h2, n2⟩ := trackerRunS_cFieldSqr (aName := "_jz_sq_tmp") (resultName := "_Z2") (d := 0) hP h1 (by rw [n1]; rfl) rfl (by decide)
  rw [n1] at n2; dsimp only [List.eraseIdx] at h2 n2
  -- X - Z2, X + Z2
  have ⟨h3, n3⟩ := trackerRunS_copyToTop_at (name := "jx") (newName := "_jx_c1") (d := 3) h2 (by rw [n2]; rfl) rfl
  rw [n2] at n3
  have ⟨h4, n4⟩ := trackerRunS_copyToTop_at (name := "_Z2") (newName := "_Z2_c1") (d := 1) h3 (by rw [n3]; rfl) rfl
  rw [n3] at n4
  have ⟨h5, n5⟩ := trackerRunS_cFieldSub (aName := "_jx_c1") (bName := "_Z2_c1") (resultName := "_X_minus_Z2")
    (da := 1) (db := 1) hP h4 (by rw [n4]; rfl) rfl (by rw [n4]; rfl) rfl (by omega)
  rw [n4] at n5; simp only [List.eraseIdx, Nat.reduceSub] at h5 n5
  have ⟨h6, n6⟩ := trackerRunS_copyToTop_at (name := "jx") (newName := "_jx_c2") (d := 4) h5 (by rw [n5]; rfl) rfl
  rw [n5] at n6
  have ⟨h7, n7⟩ := trackerRunS_cFieldAdd (aName := "_jx_c2") (bName := "_Z2") (resultName := "_X_plus_Z2")
    (da := 0) (db := 2) hP h6 (by rw [n6]; rfl) rfl (by rw [n6]; rfl) rfl (by omega)
  rw [n6] at n7; simp only [List.eraseIdx, Nat.reduceSub] at h7 n7
  -- A = 3*(X-Z2)*(X+Z2)
  have ⟨h8, n8⟩ := trackerRunS_cFieldMul (aName := "_X_minus_Z2") (bName := "_X_plus_Z2") (resultName := "_prod")
    (da := 1) (db := 1) hP rfl rfl h7 (by rw [n7]; rfl) rfl (by rw [n7]; rfl) rfl (by omega)
  rw [n7] at n8; simp only [List.eraseIdx, Nat.reduceSub] at h8 n8
  have h9 := trackerRunS_pushInt "_three" 3 h8
  have n9 := tracker_nm_pushInt "_three" 3 n8
  have ⟨h10, n10⟩ := trackerRunS_cFieldMul (aName := "_prod") (bName := "_three") (resultName := "_A")
    (da := 1) (db := 1) hP rfl rfl h9 (by rw [n9]; rfl) rfl (by rw [n9]; rfl) rfl (by omega)
  rw [n9] at n10; simp only [List.eraseIdx, Nat.reduceSub] at h10 n10
  -- B = 4*X*Y^2
  have ⟨h11, n11⟩ := trackerRunS_copyToTop_at (name := "jy") (newName := "_jy_sq_tmp") (d := 2) h10 (by rw [n10]; rfl) rfl
  rw [n10] at n11
  have ⟨h12, n12⟩ := trackerRunS_cFieldSqr (aName := "_jy_sq_tmp") (resultName := "_Y2") (d := 0) hP h11 (by rw [n11]; rfl) rfl (by decide)
  rw [n11] at n12; dsimp only [List.eraseIdx] at h12 n12
  have ⟨h13, n13⟩ := trackerRunS_copyToTop_at (name := "_Y2") (newName := "_Y2_c1") (d := 0) h12 (by rw [n12]; rfl) rfl
  rw [n12] at n13
  have ⟨h14, n14⟩ := trackerRunS_copyToTop_at (name := "jx") (newName := "_jx_c3") (d := 5) h13 (by rw [n13]; rfl) rfl
  rw [n13] at n14
  have ⟨h15, n15⟩ := trackerRunS_cFieldMul (aName := "_jx_c3") (bName := "_Y2") (resultName := "_xY2")
    (da := 0) (db := 2) hP rfl rfl h14 (by rw [n14]; rfl) rfl (by rw [n14]; rfl) rfl (by omega)
  rw [n14] at n15; simp only [List.eraseIdx, Nat.reduceSub] at h15 n15
  have h16 := trackerRunS_pushInt "_four" 4 h15
  have n16 := tracker_nm_pushInt "_four" 4 n15
  have ⟨h17, n17⟩ := trackerRunS_cFieldMul (aName := "_xY2") (bName := "_four") (resultName := "_B")
    (da := 1) (db := 1) hP rfl rfl h16 (by rw [n16]; rfl) rfl (by rw [n16]; rfl) rfl (by omega)
  rw [n16] at n17; simp only [List.eraseIdx, Nat.reduceSub] at h17 n17
  -- C = 8*Y^4
  have ⟨h18, n18⟩ := trackerRunS_cFieldSqr (aName := "_Y2_c1") (resultName := "_Y4") (d := 1) hP h17 (by rw [n17]; rfl) rfl (by decide)
  rw [n17] at n18; dsimp only [List.eraseIdx] at h18 n18
  have h19 := trackerRunS_pushInt "_eight" 8 h18
  have n19 := tracker_nm_pushInt "_eight" 8 n18
  have ⟨h20, n20⟩ := trackerRunS_cFieldMul (aName := "_Y4") (bName := "_eight") (resultName := "_C")
    (da := 1) (db := 1) hP rfl rfl h19 (by rw [n19]; rfl) rfl (by rw [n19]; rfl) rfl (by omega)
  rw [n19] at n20; simp only [List.eraseIdx, Nat.reduceSub] at h20 n20
  -- X3 = A^2 - 2B
  have ⟨h21, n21⟩ := trackerRunS_copyToTop_at (name := "_A") (newName := "_A_save") (d := 2) h20 (by rw [n20]; rfl) rfl
  rw [n20] at n21
  have ⟨h22, n22⟩ := trackerRunS_copyToTop_at (name := "_B") (newName := "_B_save") (d := 2) h21 (by rw [n21]; rfl) rfl
  rw [n21] at n22
  have ⟨h23, n23⟩ := trackerRunS_cFieldSqr (aName := "_A") (resultName := "_A2") (d := 4) hP h22 (by rw [n22]; rfl) rfl (by decide)
  rw [n22] at n23; dsimp only [List.eraseIdx] at h23 n23
  have ⟨h24, n24⟩ := trackerRunS_copyToTop_at (name := "_B") (newName := "_B_c1") (d := 4) h23 (by rw [n23]; rfl) rfl
  rw [n23] at n24
  have ⟨h25, n25⟩ := trackerRunS_cFieldMulConst2 (aName := "_B_c1") (resultName := "_2B") (d := 0) hP h24 (by rw [n24]; rfl) rfl
  rw [n24] at n25; dsimp only [List.eraseIdx] at h25 n25
  have ⟨h26, n26⟩ := trackerRunS_cFieldSub (aName := "_A2") (bName := "_2B") (resultName := "_X3")
    (da := 1) (db := 1) hP h25 (by rw [n25]; rfl) rfl (by rw [n25]; rfl) rfl (by omega)
  rw [n25] at n26; simp only [List.eraseIdx, Nat.reduceSub] at h26 n26
  -- Y3 = A*(B - X3) - C
  have ⟨h27, n27⟩ := trackerRunS_copyToTop_at (name := "_X3") (newName := "_X3_c") (d := 0) h26 (by rw [n26]; rfl) rfl
  rw [n26] at n27
  have ⟨h28, n28⟩ := trackerRunS_cFieldSub (aName := "_B_save") (bName := "_X3_c") (resultName := "_B_minus_X3")
    (da := 2) (db := 1) hP h27 (by rw [n27]; rfl) rfl (by rw [n27]; rfl) rfl (by omega)
  rw [n27] at n28; simp only [List.eraseIdx, Nat.reduceSub] at h28 n28
  have ⟨h29, n29⟩ := trackerRunS_cFieldMul (aName := "_A_save") (bName := "_B_minus_X3") (resultName := "_A_tmp")
    (da := 2) (db := 1) hP rfl rfl h28 (by rw [n28]; rfl) rfl (by rw [n28]; rfl) rfl (by omega)
  rw [n28] at n29; simp only [List.eraseIdx, Nat.reduceSub] at h29 n29
  have ⟨h30, n30⟩ := trackerRunS_cFieldSub (aName := "_A_tmp") (bName := "_C") (resultName := "_Y3")
    (da := 0) (db := 2) hP h29 (by rw [n29]; rfl) rfl (by rw [n29]; rfl) rfl (by omega)
  rw [n29] at n30; simp only [List.eraseIdx, Nat.reduceSub] at h30 n30
  -- Z3 = 2*Y*Z
  have ⟨h31, n31⟩ := trackerRunS_copyToTop_at (name := "jy") (newName := "_jy_c") (d := 4) h30 (by rw [n30]; rfl) rfl
  rw [n30] at n31
  have ⟨h32, n32⟩ := trackerRunS_copyToTop_at (name := "jz") (newName := "_jz_c") (d := 4) h31 (by rw [n31]; rfl) rfl
  rw [n31] at n32
  have ⟨h33, n33⟩ := trackerRunS_cFieldMul (aName := "_jy_c") (bName := "_jz_c") (resultName := "_yz")
    (da := 1) (db := 1) hP rfl rfl h32 (by rw [n32]; rfl) rfl (by rw [n32]; rfl) rfl (by omega)
  rw [n32] at n33; simp only [List.eraseIdx, Nat.reduceSub] at h33 n33
  have ⟨h34, n34⟩ := trackerRunS_cFieldMulConst2 (aName := "_yz") (resultName := "_Z3") (d := 0) hP h33 (by rw [n33]; rfl) rfl
  rw [n33] at n34; dsimp only [List.eraseIdx] at h34 n34
  -- Cleanup _B, jz, jx, jy and rename _X3, _Y3, _Z3
  have ⟨h35, n35⟩ := trackerRunS_toTop (name := "_B") (d := 3) h34 (by rw [n34]; rfl) rfl
  rw [n34] at n35; dsimp only [List.eraseIdx] at h35 n35
  have h36 := trackerRunS_drop h35; have n36 := tracker_nm_drop n35
  have ⟨h37, n37⟩ := trackerRunS_toTop (name := "jz") (d := 3) h36 (by rw [n36]; rfl) rfl
  rw [n36] at n37; dsimp only [List.eraseIdx] at h37 n37
  have h38 := trackerRunS_drop h37; have n38 := tracker_nm_drop n37
  have ⟨h39, n39⟩ := trackerRunS_toTop (name := "jx") (d := 4) h38 (by rw [n38]; rfl) rfl
  rw [n38] at n39; dsimp only [List.eraseIdx] at h39 n39
  have h40 := trackerRunS_drop h39; have n40 := tracker_nm_drop n39
  have ⟨h41, n41⟩ := trackerRunS_toTop (name := "jy") (d := 3) h40 (by rw [n40]; rfl) rfl
  rw [n40] at n41; dsimp only [List.eraseIdx] at h41 n41
  have h42 := trackerRunS_drop h41; have n42 := tracker_nm_drop n41
  have ⟨h43, n43⟩ := trackerRunS_toTop (name := "_X3") (d := 2) h42 (by rw [n42]; rfl) rfl
  rw [n42] at n43; dsimp only [List.eraseIdx] at h43 n43
  have h44 := trackerRunS_rename "jx" h43; have n44 := tracker_nm_rename "jx" n43
  have ⟨h45, n45⟩ := trackerRunS_toTop (name := "_Y3") (d := 2) h44 (by rw [n44]; rfl) rfl
  rw [n44] at n45; dsimp only [List.eraseIdx] at h45 n45
  have h46 := trackerRunS_rename "jy" h45; have n46 := tracker_nm_rename "jy" n45
  have ⟨h47, n47⟩ := trackerRunS_toTop (name := "_Z3") (d := 2) h46 (by rw [n46]; rfl) rfl
  rw [n46] at n47; dsimp only [List.eraseIdx] at h47 n47
  have h48 := trackerRunS_rename "jz" h47; have n48 := tracker_nm_rename "jz" n47
  rw [hPEq] at h48
  exact ⟨h48, n48⟩

/-- Operational simulation of `cJacobianToAffine`, parametric over any tail stack. -/
theorem trackerRunS_cJacobianToAffine {t : Tracker} {s0 : StackState} {tailVals rest alt : List Value}
    {tailNm : List (Option String)} {rxName ryName : String}
    {c : P256P384.CurveParams} {g : P256P384.GroupParams} {nc : NistEC.Params}
    {jx jy jz : Int}
    (hB : CurveBridge c g nc)
    (hNeRxJy : rxName ≠ "jy") (hNeRxZ3 : rxName ≠ "_zinv3")
    (hRun : TrackerRunS t s0 (.vBigint jz :: .vBigint jy :: .vBigint jx :: tailVals) rest alt)
    (hNm : t.nm.toList.reverse = some "jz" :: some "jy" :: some "jx" :: tailNm) :
    let (rx, ry) := NistEC.jacobianToAffine nc jx jy jz
    TrackerRunS (cJacobianToAffine t rxName ryName c) s0 (.vBigint ry :: .vBigint rx :: tailVals) rest alt ∧
    (cJacobianToAffine t rxName ryName c).nm.toList.reverse = some ryName :: some rxName :: tailNm := by
  unfold cJacobianToAffine NistEC.jacobianToAffine NistEC.fMul
  dsimp only
  have hP : 0 < c.fieldP := by rw [hB.fieldP_eq]; have := hB.fieldP_pos; omega
  have hPEq : c.fieldP = nc.p := hB.fieldP_eq
  have ⟨h1, n1⟩ := trackerRunS_cFieldInv (aName := "jz") (resultName := "_zinv") (d := 0) hB (by decide) hRun (by rw [hNm]; rfl) rfl
  rw [hNm] at n1; dsimp only [List.eraseIdx] at h1 n1
  have ⟨h2, n2⟩ := trackerRunS_copyToTop_at (name := "_zinv") (newName := "_zinv_keep") (d := 0) h1 (by rw [n1]; rfl) rfl
  rw [n1] at n2
  have ⟨h3, n3⟩ := trackerRunS_cFieldSqr (aName := "_zinv") (resultName := "_zinv2") (d := 1) hP h2 (by rw [n2]; rfl) rfl (by decide)
  rw [n2] at n3; dsimp only [List.eraseIdx] at h3 n3
  have ⟨h4, n4⟩ := trackerRunS_copyToTop_at (name := "_zinv2") (newName := "_zinv2_keep") (d := 0) h3 (by rw [n3]; rfl) rfl
  rw [n3] at n4
  have ⟨h5, n5⟩ := trackerRunS_cFieldMul (aName := "_zinv_keep") (bName := "_zinv2") (resultName := "_zinv3")
    (da := 2) (db := 2) hP rfl rfl h4 (by rw [n4]; rfl) rfl (by rw [n4]; rfl) rfl (by omega)
  rw [n4] at n5; simp only [List.eraseIdx, Nat.reduceSub] at h5 n5
  have ⟨h6, n6⟩ := trackerRunS_cFieldMul (aName := "jx") (bName := "_zinv2_keep") (resultName := rxName)
    (da := 3) (db := 2) hP rfl rfl h5 (by rw [n5]; rfl) rfl (by rw [n5]; rfl) rfl (by omega)
  rw [n5] at n6; simp only [List.eraseIdx, Nat.reduceSub] at h6 n6
  have hFjy : Tracker.findDepthAux "jy" (some rxName :: some "_zinv3" :: some "jy" :: tailNm) = some 2 := by
    rw [findDepthAux_cons_ne _ (by intro h; exact hNeRxJy (Option.some.inj h)),
        findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl
  have hFz3 : Tracker.findDepthAux "_zinv3" (some "jy" :: some rxName :: some "_zinv3" :: tailNm) = some 2 := by
    rw [findDepthAux_cons_ne _ (by decide),
        findDepthAux_cons_ne _ (by intro h; exact hNeRxZ3 (Option.some.inj h)),
        findDepthAux_cons_eq]; rfl
  have ⟨h7, n7⟩ := trackerRunS_cFieldMul (aName := "jy") (bName := "_zinv3") (resultName := ryName)
    (da := 2) (db := 2) hP rfl rfl h6 (by rw [n6]; exact hFjy) rfl (by rw [n6]; exact hFz3) rfl (by omega)
  rw [n6] at n7; simp only [List.eraseIdx, Nat.reduceSub] at h7 n7
  rw [hPEq] at h7
  exact ⟨h7, n7⟩

/-- Operational simulation of `cSelectCoord` (`add + cond * (dbl - add) mod p`). -/
theorem trackerRunS_cSelectCoord {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    {addName dblName condName resultName : String}
    {c : P256P384.CurveParams} {g : P256P384.GroupParams} {nc : NistEC.Params}
    {dAdd dDbl dCond dAdd2 : Nat} {addV dblV : Int} {condB : Bool}
    (hB : CurveBridge c g nc)
    (hRun : TrackerRunS t s0 vals rest alt)
    (hFAdd : Tracker.findDepthAux addName t.nm.toList.reverse = some dAdd)
    (hGAdd : vals[dAdd]? = some (.vBigint addV))
    (hFDbl : Tracker.findDepthAux dblName (some "_sel_add_c" :: t.nm.toList.reverse) = some (dDbl + 1))
    (hGDbl : (.vBigint addV :: vals)[dDbl + 1]? = some (.vBigint dblV))
    (hFCond : Tracker.findDepthAux condName (some "_sel_diff" :: t.nm.toList.reverse.eraseIdx dDbl) = some (dCond + 1))
    (hGCond : (.vBigint (NistEC.subP c.fieldP dblV addV) :: vals.eraseIdx dDbl)[dCond + 1]? = some (.vBool condB))
    (hFAdd2 : Tracker.findDepthAux addName (some "_sel_scaled" :: (t.nm.toList.reverse.eraseIdx dDbl).eraseIdx dCond) = some (dAdd2 + 1))
    (hGAdd2 : (.vBigint (NistEC.mulP c.fieldP (NistEC.subP c.fieldP dblV addV) (NistEC.boolToInt condB)) ::
                (vals.eraseIdx dDbl).eraseIdx dCond)[dAdd2 + 1]? = some (.vBigint addV))
    (hNeDbl : dblName ≠ "_sel_add_c") (hNeAdd : addName ≠ "_sel_scaled") :
    TrackerRunS (cSelectCoord t addName dblName condName resultName c) s0
      (.vBigint (NistEC.selectCoord nc addV dblV (NistEC.boolToInt condB)) ::
       ((vals.eraseIdx dDbl).eraseIdx dCond).eraseIdx dAdd2) rest alt ∧
    (cSelectCoord t addName dblName condName resultName c).nm.toList.reverse =
      some resultName :: ((t.nm.toList.reverse.eraseIdx dDbl).eraseIdx dCond).eraseIdx dAdd2 := by
  unfold cSelectCoord NistEC.selectCoord NistEC.fAdd NistEC.fSub NistEC.fMul
  have hP : 0 < c.fieldP := by rw [hB.fieldP_eq]; have := hB.fieldP_pos; omega
  have ⟨h1, n1⟩ := trackerRunS_copyToTop_at (newName := "_sel_add_c") hRun hFAdd hGAdd
  have hFb1 : Tracker.findDepthAux "_sel_add_c"
      (some dblName :: (t.copyToTop addName "_sel_add_c").nm.toList.reverse.eraseIdx (dDbl + 1)) = some 1 := by
    rw [n1, List.eraseIdx_cons_succ, findDepthAux_cons_ne _ (by intro h; exact hNeDbl (Option.some.inj h)),
        findDepthAux_cons_eq]; rfl
  have ⟨h2, n2⟩ := trackerRunS_cFieldSub (resultName := "_sel_diff")
    (da := dDbl + 1) (db := 1) hP h1 (by rw [n1]; exact hFDbl) hGDbl hFb1 rfl (by omega)
  rw [n1] at n2; simp only [List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons, Nat.sub_self] at h2 n2
  have hFa2 : Tracker.findDepthAux "_sel_diff"
      ((t.copyToTop addName "_sel_add_c" |> fun u => cFieldSub u dblName "_sel_add_c" "_sel_diff" c)).nm.toList.reverse = some 0 := by
    rw [n2]; exact findDepthAux_cons_eq _ _
  have hFb2 : Tracker.findDepthAux condName
      (some "_sel_diff" :: ((t.copyToTop addName "_sel_add_c" |> fun u => cFieldSub u dblName "_sel_add_c" "_sel_diff" c)).nm.toList.reverse.eraseIdx 0) =
      some (dCond + 1) := by
    rw [n2, List.eraseIdx_zero, List.tail_cons]; exact hFCond
  have ⟨h3, n3⟩ := trackerRunS_cFieldMul (resultName := "_sel_scaled")
    (da := 0) (db := dCond + 1) hP rfl (asNum_vBool condB) h2 hFa2 rfl hFb2 (by simpa using hGCond) (by omega)
  rw [n2] at n3; simp only [List.eraseIdx_zero, List.tail_cons, Nat.add_sub_cancel] at h3 n3
  have hFb3 : Tracker.findDepthAux "_sel_scaled"
      (some addName :: (some "_sel_scaled" :: (t.nm.toList.reverse.eraseIdx dDbl).eraseIdx dCond).eraseIdx (dAdd2 + 1)) = some 1 := by
    rw [List.eraseIdx_cons_succ, findDepthAux_cons_ne _ (by intro h; exact hNeAdd (Option.some.inj h)),
        findDepthAux_cons_eq]; rfl
  have ⟨h4, n4⟩ := trackerRunS_cFieldAdd (aName := addName) (bName := "_sel_scaled") (resultName := resultName)
    (da := dAdd2 + 1) (db := 1) hP h3 (by rw [n3]; exact hFAdd2) hGAdd2 (by rw [n3]; exact hFb3) rfl (by omega)
  rw [n3] at n4; simp only [List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons, Nat.sub_self] at h4 n4
  rw [hB.fieldP_eq] at h4
  exact ⟨h4, n4⟩

/-- Operational simulation of `jacobianAddAffineOn` for `keepHR = false` on `[jz, jy, jx, _k, ay, ax]`. -/
theorem trackerRunS_jacobianAddAffineOn_false {t : Tracker} {s0 : StackState} {rest alt : List Value}
    {c : P256P384.CurveParams} {g : P256P384.GroupParams} {nc : NistEC.Params}
    {ax ay kVal jx jy jz : Int}
    (hB : CurveBridge c g nc)
    (hRun : TrackerRunS t s0 [.vBigint jz, .vBigint jy, .vBigint jx, .vBigint kVal, .vBigint ay, .vBigint ax] rest alt)
    (hNm : t.nm.toList.reverse = [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"]) :
    let (_, _, x3, y3, z3) := NistEC.jacobianAddAffineHR nc ax ay jx jy jz
    TrackerRunS (jacobianAddAffineOn t false c) s0
      [.vBigint z3, .vBigint y3, .vBigint x3, .vBigint kVal, .vBigint ay, .vBigint ax] rest alt ∧
    (jacobianAddAffineOn t false c).nm.toList.reverse =
      [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"] := by
  unfold jacobianAddAffineOn NistEC.jacobianAddAffineHR NistEC.fSub NistEC.fMul NistEC.fMod
  simp only [Bool.false_eq_true, ↓reduceIte]
  have hP : 0 < c.fieldP := by rw [hB.fieldP_eq]; have := hB.fieldP_pos; omega
  rw [← hB.fieldP_eq]
  generalize hEqZ1sq : NistEC.mulP c.fieldP jz jz = vZ1sq
  generalize hEqZ1cu : NistEC.mulP c.fieldP jz vZ1sq = vZ1cu
  generalize hEqU2 : NistEC.mulP c.fieldP ax vZ1sq = vU2
  generalize hEqS2 : NistEC.mulP c.fieldP ay vZ1cu = vS2
  generalize hEqH : NistEC.subP c.fieldP vU2 jx = vH
  generalize hEqR : NistEC.subP c.fieldP vS2 jy = vR
  generalize hEqH2 : NistEC.mulP c.fieldP vH vH = vH2
  generalize hEqH3 : NistEC.mulP c.fieldP vH vH2 = vH3
  generalize hEqU1H2 : NistEC.mulP c.fieldP jx vH2 = vU1H2
  generalize hEqX3 : NistEC.subP c.fieldP (NistEC.subP c.fieldP (NistEC.mulP c.fieldP vR vR) vH3) (NistEC.modP c.fieldP (2 * vU1H2)) = vX3
  have ⟨h1, n1⟩ := trackerRunS_copyToTop_at (name := "jz") (newName := "_jz_for_z1cu") (d := 0) hRun (by rw [hNm]; rfl) rfl
  rw [hNm] at n1
  have ⟨h2, n2⟩ := trackerRunS_copyToTop_at (name := "jz") (newName := "_jz_for_z3") (d := 1) h1 (by rw [n1]; rfl) rfl
  rw [n1] at n2
  have ⟨h3, n3⟩ := trackerRunS_copyToTop_at (name := "jy") (newName := "_jy_for_y3") (d := 3) h2 (by rw [n2]; rfl) rfl
  rw [n2] at n3
  have ⟨h4, n4⟩ := trackerRunS_copyToTop_at (name := "jx") (newName := "_jx_for_u1h2") (d := 5) h3 (by rw [n3]; rfl) rfl
  rw [n3] at n4
  have ⟨h5, n5⟩ := trackerRunS_cFieldSqr (aName := "jz") (resultName := "_Z1sq") (d := 4) hP h4 (by rw [n4]; rfl) rfl (by decide)
  rw [n4] at n5; dsimp only [List.eraseIdx] at h5 n5; rw [hEqZ1sq] at h5
  have ⟨h6, n6⟩ := trackerRunS_copyToTop_at (name := "_Z1sq") (newName := "_Z1sq_for_u2") (d := 0) h5 (by rw [n5]; rfl) rfl
  rw [n5] at n6
  have ⟨h7, n7⟩ := trackerRunS_cFieldMul (aName := "_jz_for_z1cu") (bName := "_Z1sq") (resultName := "_Z1cu")
    (da := 5) (db := 2) hP rfl rfl h6 (by rw [n6]; rfl) rfl (by rw [n6]; rfl) rfl (by omega)
  rw [n6] at n7; simp only [List.eraseIdx, Nat.reduceSub] at h7 n7; rw [hEqZ1cu] at h7
  have ⟨h8, n8⟩ := trackerRunS_copyToTop_at (name := "ax") (newName := "_ax_c") (d := 9) h7 (by rw [n7]; rfl) rfl
  rw [n7] at n8
  have ⟨h9, n9⟩ := trackerRunS_cFieldMul (aName := "_ax_c") (bName := "_Z1sq_for_u2") (resultName := "_U2")
    (da := 0) (db := 2) hP rfl rfl h8 (by rw [n8]; rfl) rfl (by rw [n8]; rfl) rfl (by omega)
  rw [n8] at n9; simp only [List.eraseIdx, Nat.reduceSub] at h9 n9; rw [hEqU2] at h9
  have ⟨h10, n10⟩ := trackerRunS_copyToTop_at (name := "ay") (newName := "_ay_c") (d := 8) h9 (by rw [n9]; rfl) rfl
  rw [n9] at n10
  have ⟨h11, n11⟩ := trackerRunS_cFieldMul (aName := "_ay_c") (bName := "_Z1cu") (resultName := "_S2")
    (da := 0) (db := 2) hP rfl rfl h10 (by rw [n10]; rfl) rfl (by rw [n10]; rfl) rfl (by omega)
  rw [n10] at n11; simp only [List.eraseIdx, Nat.reduceSub] at h11 n11; rw [hEqS2] at h11
  have ⟨h12, n12⟩ := trackerRunS_cFieldSub (aName := "_U2") (bName := "jx") (resultName := "_H")
    (da := 1) (db := 6) hP h11 (by rw [n11]; rfl) rfl (by rw [n11]; rfl) rfl (by omega)
  rw [n11] at n12; simp only [List.eraseIdx, Nat.reduceSub] at h12 n12; rw [hEqH] at h12
  have ⟨h13, n13⟩ := trackerRunS_cFieldSub (aName := "_S2") (bName := "jy") (resultName := "_R")
    (da := 1) (db := 5) hP h12 (by rw [n12]; rfl) rfl (by rw [n12]; rfl) rfl (by omega)
  rw [n12] at n13; simp only [List.eraseIdx, Nat.reduceSub] at h13 n13; rw [hEqR] at h13
  have ⟨h14, n14⟩ := trackerRunS_copyToTop_at (name := "_H") (newName := "_H_for_h3") (d := 1) h13 (by rw [n13]; rfl) rfl
  rw [n13] at n14
  have ⟨h15, n15⟩ := trackerRunS_copyToTop_at (name := "_H") (newName := "_H_for_z3") (d := 2) h14 (by rw [n14]; rfl) rfl
  rw [n14] at n15
  have ⟨h16, n16⟩ := trackerRunS_cFieldSqr (aName := "_H") (resultName := "_H2") (d := 3) hP h15 (by rw [n15]; rfl) rfl (by decide)
  rw [n15] at n16; dsimp only [List.eraseIdx] at h16 n16; rw [hEqH2] at h16
  have ⟨h17, n17⟩ := trackerRunS_copyToTop_at (name := "_H2") (newName := "_H2_for_u1h2") (d := 0) h16 (by rw [n16]; rfl) rfl
  rw [n16] at n17
  have ⟨h18, n18⟩ := trackerRunS_cFieldMul (aName := "_H_for_h3") (bName := "_H2") (resultName := "_H3")
    (da := 3) (db := 2) hP rfl rfl h17 (by rw [n17]; rfl) rfl (by rw [n17]; rfl) rfl (by omega)
  rw [n17] at n18; simp only [List.eraseIdx, Nat.reduceSub] at h18 n18; rw [hEqH3] at h18
  have ⟨h19, n19⟩ := trackerRunS_cFieldMul (aName := "_jx_for_u1h2") (bName := "_H2_for_u1h2") (resultName := "_U1H2")
    (da := 4) (db := 2) hP rfl rfl h18 (by rw [n18]; rfl) rfl (by rw [n18]; rfl) rfl (by omega)
  rw [n18] at n19; simp only [List.eraseIdx, Nat.reduceSub] at h19 n19; rw [hEqU1H2] at h19
  have ⟨h20, n20⟩ := trackerRunS_copyToTop_at (name := "_R") (newName := "_R_for_y3") (d := 3) h19 (by rw [n19]; rfl) rfl
  rw [n19] at n20
  have ⟨h21, n21⟩ := trackerRunS_copyToTop_at (name := "_U1H2") (newName := "_U1H2_for_y3") (d := 1) h20 (by rw [n20]; rfl) rfl
  rw [n20] at n21
  have ⟨h22, n22⟩ := trackerRunS_copyToTop_at (name := "_H3") (newName := "_H3_for_y3") (d := 3) h21 (by rw [n21]; rfl) rfl
  rw [n21] at n22
  have ⟨h23, n23⟩ := trackerRunS_cFieldSqr (aName := "_R") (resultName := "_R2") (d := 6) hP h22 (by rw [n22]; rfl) rfl (by decide)
  rw [n22] at n23; dsimp only [List.eraseIdx] at h23 n23
  have ⟨h24, n24⟩ := trackerRunS_cFieldSub (aName := "_R2") (bName := "_H3") (resultName := "_x3_tmp")
    (da := 0) (db := 5) hP h23 (by rw [n23]; rfl) rfl (by rw [n23]; rfl) rfl (by omega)
  rw [n23] at n24; simp only [List.eraseIdx, Nat.reduceSub] at h24 n24
  have ⟨h25, n25⟩ := trackerRunS_cFieldMulConst2 (aName := "_U1H2") (resultName := "_2U1H2") (d := 4) hP h24 (by rw [n24]; rfl) rfl
  rw [n24] at n25; dsimp only [List.eraseIdx] at h25 n25
  have ⟨h26, n26⟩ := trackerRunS_cFieldSub (aName := "_x3_tmp") (bName := "_2U1H2") (resultName := "_X3")
    (da := 1) (db := 1) hP h25 (by rw [n25]; rfl) rfl (by rw [n25]; rfl) rfl (by omega)
  rw [n25] at n26; simp only [List.eraseIdx, Nat.reduceSub] at h26 n26; rw [hEqX3] at h26
  have ⟨h27, n27⟩ := trackerRunS_copyToTop_at (name := "_X3") (newName := "_X3_c") (d := 0) h26 (by rw [n26]; rfl) rfl
  rw [n26] at n27
  have ⟨h28, n28⟩ := trackerRunS_cFieldSub (aName := "_U1H2_for_y3") (bName := "_X3_c") (resultName := "_u_minus_x")
    (da := 3) (db := 1) hP h27 (by rw [n27]; rfl) rfl (by rw [n27]; rfl) rfl (by omega)
  rw [n27] at n28; simp only [List.eraseIdx, Nat.reduceSub] at h28 n28
  have ⟨h29, n29⟩ := trackerRunS_cFieldMul (aName := "_R_for_y3") (bName := "_u_minus_x") (resultName := "_r_tmp")
    (da := 3) (db := 1) hP rfl rfl h28 (by rw [n28]; rfl) rfl (by rw [n28]; rfl) rfl (by omega)
  rw [n28] at n29; simp only [List.eraseIdx, Nat.reduceSub] at h29 n29
  have ⟨h30, n30⟩ := trackerRunS_cFieldMul (aName := "_jy_for_y3") (bName := "_H3_for_y3") (resultName := "_jy_h3")
    (da := 4) (db := 3) hP rfl rfl h29 (by rw [n29]; rfl) rfl (by rw [n29]; rfl) rfl (by omega)
  rw [n29] at n30; simp only [List.eraseIdx, Nat.reduceSub] at h30 n30
  have ⟨h31, n31⟩ := trackerRunS_cFieldSub (aName := "_r_tmp") (bName := "_jy_h3") (resultName := "_Y3")
    (da := 1) (db := 1) hP h30 (by rw [n30]; rfl) rfl (by rw [n30]; rfl) rfl (by omega)
  rw [n30] at n31; simp only [List.eraseIdx, Nat.reduceSub] at h31 n31
  have ⟨h32, n32⟩ := trackerRunS_cFieldMul (aName := "_jz_for_z3") (bName := "_H_for_z3") (resultName := "_Z3")
    (da := 3) (db := 3) hP rfl rfl h31 (by rw [n31]; rfl) rfl (by rw [n31]; rfl) rfl (by omega)
  rw [n31] at n32; simp only [List.eraseIdx, Nat.reduceSub] at h32 n32
  have ⟨h33, n33⟩ := trackerRunS_toTop (name := "_X3") (d := 2) h32 (by rw [n32]; rfl) rfl
  rw [n32] at n33; dsimp only [List.eraseIdx] at h33 n33
  have h34 := trackerRunS_rename "jx" h33; have n34 := tracker_nm_rename "jx" n33
  have ⟨h35, n35⟩ := trackerRunS_toTop (name := "_Y3") (d := 2) h34 (by rw [n34]; rfl) rfl
  rw [n34] at n35; dsimp only [List.eraseIdx] at h35 n35
  have h36 := trackerRunS_rename "jy" h35; have n36 := tracker_nm_rename "jy" n35
  have ⟨h37, n37⟩ := trackerRunS_toTop (name := "_Z3") (d := 2) h36 (by rw [n36]; rfl) rfl
  rw [n36] at n37; dsimp only [List.eraseIdx] at h37 n37
  have h38 := trackerRunS_rename "jz" h37; have n38 := tracker_nm_rename "jz" n37
  exact ⟨h38, n38⟩

theorem runOps_buildJacobianAddAffineBody {initNm : Array (Option String)}
    {c : P256P384.CurveParams} {g : P256P384.GroupParams} {nc : NistEC.Params}
    (s : StackState) (ax ay kVal jx jy jz : Int) (rest : List Value)
    (hB : CurveBridge c g nc)
    (hNm : initNm.toList.reverse = [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"])
    (hStk : s.stack = .vBigint jz :: .vBigint jy :: .vBigint jx :: .vBigint kVal :: .vBigint ay :: .vBigint ax :: rest) :
    let (_, _, x3, y3, z3) := NistEC.jacobianAddAffineHR nc ax ay jx jy jz
    runOps (buildJacobianAddAffineBody initNm c) s =
      .ok { s with stack := .vBigint z3 :: .vBigint y3 :: .vBigint x3 :: .vBigint kVal :: .vBigint ay :: .vBigint ax :: rest } := by
  unfold buildJacobianAddAffineBody
  have hLen : initNm.size = 6 := by
    have := congrArg List.length hNm; simp at this; exact this
  have hRun0 : TrackerRunS { nm := initNm, ops := #[] } s
      [.vBigint jz, .vBigint jy, .vBigint jx, .vBigint kVal, .vBigint ay, .vBigint ax] rest s.altstack := by
    refine ⟨by simp [hLen], ?_⟩
    cases s; simp only at hStk; subst hStk; simp [runOps]
  have hNm0 : ({ nm := initNm, ops := #[] } : Tracker).nm.toList.reverse =
      [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"] := hNm
  generalize ({ nm := initNm, ops := #[] } : Tracker) = it0 at hRun0 hNm0 ⊢
  have hRes := (trackerRunS_jacobianAddAffineOn_false hB hRun0 hNm0).1
  simpa using hRes.2

/-- Operational simulation of `jacobianAddAffineOn` for `keepHR = true` on
`[_sz, _sy, _sx, jz, jy, jx, _k, ay, ax]`. -/
theorem trackerRunS_jacobianAddAffineOn_true {t : Tracker} {s0 : StackState} {rest alt : List Value}
    {c : P256P384.CurveParams} {g : P256P384.GroupParams} {nc : NistEC.Params}
    {ax ay kVal jx jy jz sx sy sz : Int}
    (hB : CurveBridge c g nc)
    (hRun : TrackerRunS t s0
      [.vBigint sz, .vBigint sy, .vBigint sx, .vBigint jz, .vBigint jy, .vBigint jx,
       .vBigint kVal, .vBigint ay, .vBigint ax] rest alt)
    (hNm : t.nm.toList.reverse =
      [some "_sz", some "_sy", some "_sx", some "jz", some "jy", some "jx",
       some "_k", some "ay", some "ax"]) :
    let (h, r, x3, y3, z3) := NistEC.jacobianAddAffineHR nc ax ay jx jy jz
    TrackerRunS (jacobianAddAffineOn t true c) s0
      [.vBigint z3, .vBigint y3, .vBigint x3, .vBigint r, .vBigint h,
       .vBigint sz, .vBigint sy, .vBigint sx, .vBigint kVal, .vBigint ay, .vBigint ax] rest alt ∧
    (jacobianAddAffineOn t true c).nm.toList.reverse =
      [some "jz", some "jy", some "jx", some "_R_keep", some "_H_keep",
       some "_sz", some "_sy", some "_sx", some "_k", some "ay", some "ax"] := by
  unfold jacobianAddAffineOn NistEC.jacobianAddAffineHR NistEC.fSub NistEC.fMul NistEC.fMod
  simp only [↓reduceIte]
  have hP : 0 < c.fieldP := by rw [hB.fieldP_eq]; have := hB.fieldP_pos; omega
  rw [← hB.fieldP_eq]
  generalize hEqZ1sq : NistEC.mulP c.fieldP jz jz = vZ1sq
  generalize hEqZ1cu : NistEC.mulP c.fieldP jz vZ1sq = vZ1cu
  generalize hEqU2 : NistEC.mulP c.fieldP ax vZ1sq = vU2
  generalize hEqS2 : NistEC.mulP c.fieldP ay vZ1cu = vS2
  generalize hEqH : NistEC.subP c.fieldP vU2 jx = vH
  generalize hEqR : NistEC.subP c.fieldP vS2 jy = vR
  generalize hEqH2 : NistEC.mulP c.fieldP vH vH = vH2
  generalize hEqH3 : NistEC.mulP c.fieldP vH vH2 = vH3
  generalize hEqU1H2 : NistEC.mulP c.fieldP jx vH2 = vU1H2
  generalize hEqX3 : NistEC.subP c.fieldP (NistEC.subP c.fieldP (NistEC.mulP c.fieldP vR vR) vH3) (NistEC.modP c.fieldP (2 * vU1H2)) = vX3
  have ⟨h1, n1⟩ := trackerRunS_copyToTop_at (name := "jz") (newName := "_jz_for_z1cu") (d := 3) hRun (by rw [hNm]; rfl) rfl
  rw [hNm] at n1
  have ⟨h2, n2⟩ := trackerRunS_copyToTop_at (name := "jz") (newName := "_jz_for_z3") (d := 4) h1 (by rw [n1]; rfl) rfl
  rw [n1] at n2
  have ⟨h3, n3⟩ := trackerRunS_copyToTop_at (name := "jy") (newName := "_jy_for_y3") (d := 6) h2 (by rw [n2]; rfl) rfl
  rw [n2] at n3
  have ⟨h4, n4⟩ := trackerRunS_copyToTop_at (name := "jx") (newName := "_jx_for_u1h2") (d := 8) h3 (by rw [n3]; rfl) rfl
  rw [n3] at n4
  have ⟨h5, n5⟩ := trackerRunS_cFieldSqr (aName := "jz") (resultName := "_Z1sq") (d := 7) hP h4 (by rw [n4]; rfl) rfl (by decide)
  rw [n4] at n5; dsimp only [List.eraseIdx] at h5 n5; rw [hEqZ1sq] at h5
  have ⟨h6, n6⟩ := trackerRunS_copyToTop_at (name := "_Z1sq") (newName := "_Z1sq_for_u2") (d := 0) h5 (by rw [n5]; rfl) rfl
  rw [n5] at n6
  have ⟨h7, n7⟩ := trackerRunS_cFieldMul (aName := "_jz_for_z1cu") (bName := "_Z1sq") (resultName := "_Z1cu")
    (da := 5) (db := 2) hP rfl rfl h6 (by rw [n6]; rfl) rfl (by rw [n6]; rfl) rfl (by omega)
  rw [n6] at n7; simp only [List.eraseIdx, Nat.reduceSub] at h7 n7; rw [hEqZ1cu] at h7
  have ⟨h8, n8⟩ := trackerRunS_copyToTop_at (name := "ax") (newName := "_ax_c") (d := 12) h7 (by rw [n7]; rfl) rfl
  rw [n7] at n8
  have ⟨h9, n9⟩ := trackerRunS_cFieldMul (aName := "_ax_c") (bName := "_Z1sq_for_u2") (resultName := "_U2")
    (da := 0) (db := 2) hP rfl rfl h8 (by rw [n8]; rfl) rfl (by rw [n8]; rfl) rfl (by omega)
  rw [n8] at n9; simp only [List.eraseIdx, Nat.reduceSub] at h9 n9; rw [hEqU2] at h9
  have ⟨h10, n10⟩ := trackerRunS_copyToTop_at (name := "ay") (newName := "_ay_c") (d := 11) h9 (by rw [n9]; rfl) rfl
  rw [n9] at n10
  have ⟨h11, n11⟩ := trackerRunS_cFieldMul (aName := "_ay_c") (bName := "_Z1cu") (resultName := "_S2")
    (da := 0) (db := 2) hP rfl rfl h10 (by rw [n10]; rfl) rfl (by rw [n10]; rfl) rfl (by omega)
  rw [n10] at n11; simp only [List.eraseIdx, Nat.reduceSub] at h11 n11; rw [hEqS2] at h11
  have ⟨h12, n12⟩ := trackerRunS_cFieldSub (aName := "_U2") (bName := "jx") (resultName := "_H")
    (da := 1) (db := 9) hP h11 (by rw [n11]; rfl) rfl (by rw [n11]; rfl) rfl (by omega)
  rw [n11] at n12; simp only [List.eraseIdx, Nat.reduceSub] at h12 n12; rw [hEqH] at h12
  have ⟨h13, n13⟩ := trackerRunS_cFieldSub (aName := "_S2") (bName := "jy") (resultName := "_R")
    (da := 1) (db := 8) hP h12 (by rw [n12]; rfl) rfl (by rw [n12]; rfl) rfl (by omega)
  rw [n12] at n13; simp only [List.eraseIdx, Nat.reduceSub] at h13 n13; rw [hEqR] at h13
  -- keepHR = true: copy _H → _H_keep, _R → _R_keep
  have ⟨h13a, n13a⟩ := trackerRunS_copyToTop_at (name := "_H") (newName := "_H_keep") (d := 1) h13 (by rw [n13]; rfl) rfl
  rw [n13] at n13a
  have ⟨h13b, n13b⟩ := trackerRunS_copyToTop_at (name := "_R") (newName := "_R_keep") (d := 1) h13a (by rw [n13a]; rfl) rfl
  rw [n13a] at n13b
  have ⟨h14, n14⟩ := trackerRunS_copyToTop_at (name := "_H") (newName := "_H_for_h3") (d := 3) h13b (by rw [n13b]; rfl) rfl
  rw [n13b] at n14
  have ⟨h15, n15⟩ := trackerRunS_copyToTop_at (name := "_H") (newName := "_H_for_z3") (d := 4) h14 (by rw [n14]; rfl) rfl
  rw [n14] at n15
  have ⟨h16, n16⟩ := trackerRunS_cFieldSqr (aName := "_H") (resultName := "_H2") (d := 5) hP h15 (by rw [n15]; rfl) rfl (by decide)
  rw [n15] at n16; dsimp only [List.eraseIdx] at h16 n16; rw [hEqH2] at h16
  have ⟨h17, n17⟩ := trackerRunS_copyToTop_at (name := "_H2") (newName := "_H2_for_u1h2") (d := 0) h16 (by rw [n16]; rfl) rfl
  rw [n16] at n17
  have ⟨h18, n18⟩ := trackerRunS_cFieldMul (aName := "_H_for_h3") (bName := "_H2") (resultName := "_H3")
    (da := 3) (db := 2) hP rfl rfl h17 (by rw [n17]; rfl) rfl (by rw [n17]; rfl) rfl (by omega)
  rw [n17] at n18; simp only [List.eraseIdx, Nat.reduceSub] at h18 n18; rw [hEqH3] at h18
  have ⟨h19, n19⟩ := trackerRunS_cFieldMul (aName := "_jx_for_u1h2") (bName := "_H2_for_u1h2") (resultName := "_U1H2")
    (da := 6) (db := 2) hP rfl rfl h18 (by rw [n18]; rfl) rfl (by rw [n18]; rfl) rfl (by omega)
  rw [n18] at n19; simp only [List.eraseIdx, Nat.reduceSub] at h19 n19; rw [hEqU1H2] at h19
  have ⟨h20, n20⟩ := trackerRunS_copyToTop_at (name := "_R") (newName := "_R_for_y3") (d := 5) h19 (by rw [n19]; rfl) rfl
  rw [n19] at n20
  have ⟨h21, n21⟩ := trackerRunS_copyToTop_at (name := "_U1H2") (newName := "_U1H2_for_y3") (d := 1) h20 (by rw [n20]; rfl) rfl
  rw [n20] at n21
  have ⟨h22, n22⟩ := trackerRunS_copyToTop_at (name := "_H3") (newName := "_H3_for_y3") (d := 3) h21 (by rw [n21]; rfl) rfl
  rw [n21] at n22
  have ⟨h23, n23⟩ := trackerRunS_cFieldSqr (aName := "_R") (resultName := "_R2") (d := 8) hP h22 (by rw [n22]; rfl) rfl (by decide)
  rw [n22] at n23; dsimp only [List.eraseIdx] at h23 n23
  have ⟨h24, n24⟩ := trackerRunS_cFieldSub (aName := "_R2") (bName := "_H3") (resultName := "_x3_tmp")
    (da := 0) (db := 5) hP h23 (by rw [n23]; rfl) rfl (by rw [n23]; rfl) rfl (by omega)
  rw [n23] at n24; simp only [List.eraseIdx, Nat.reduceSub] at h24 n24
  have ⟨h25, n25⟩ := trackerRunS_cFieldMulConst2 (aName := "_U1H2") (resultName := "_2U1H2") (d := 4) hP h24 (by rw [n24]; rfl) rfl
  rw [n24] at n25; dsimp only [List.eraseIdx] at h25 n25
  have ⟨h26, n26⟩ := trackerRunS_cFieldSub (aName := "_x3_tmp") (bName := "_2U1H2") (resultName := "_X3")
    (da := 1) (db := 1) hP h25 (by rw [n25]; rfl) rfl (by rw [n25]; rfl) rfl (by omega)
  rw [n25] at n26; simp only [List.eraseIdx, Nat.reduceSub] at h26 n26; rw [hEqX3] at h26
  have ⟨h27, n27⟩ := trackerRunS_copyToTop_at (name := "_X3") (newName := "_X3_c") (d := 0) h26 (by rw [n26]; rfl) rfl
  rw [n26] at n27
  have ⟨h28, n28⟩ := trackerRunS_cFieldSub (aName := "_U1H2_for_y3") (bName := "_X3_c") (resultName := "_u_minus_x")
    (da := 3) (db := 1) hP h27 (by rw [n27]; rfl) rfl (by rw [n27]; rfl) rfl (by omega)
  rw [n27] at n28; simp only [List.eraseIdx, Nat.reduceSub] at h28 n28
  have ⟨h29, n29⟩ := trackerRunS_cFieldMul (aName := "_R_for_y3") (bName := "_u_minus_x") (resultName := "_r_tmp")
    (da := 3) (db := 1) hP rfl rfl h28 (by rw [n28]; rfl) rfl (by rw [n28]; rfl) rfl (by omega)
  rw [n28] at n29; simp only [List.eraseIdx, Nat.reduceSub] at h29 n29
  have ⟨h30, n30⟩ := trackerRunS_cFieldMul (aName := "_jy_for_y3") (bName := "_H3_for_y3") (resultName := "_jy_h3")
    (da := 6) (db := 3) hP rfl rfl h29 (by rw [n29]; rfl) rfl (by rw [n29]; rfl) rfl (by omega)
  rw [n29] at n30; simp only [List.eraseIdx, Nat.reduceSub] at h30 n30
  have ⟨h31, n31⟩ := trackerRunS_cFieldSub (aName := "_r_tmp") (bName := "_jy_h3") (resultName := "_Y3")
    (da := 1) (db := 1) hP h30 (by rw [n30]; rfl) rfl (by rw [n30]; rfl) rfl (by omega)
  rw [n30] at n31; simp only [List.eraseIdx, Nat.reduceSub] at h31 n31
  have ⟨h32, n32⟩ := trackerRunS_cFieldMul (aName := "_jz_for_z3") (bName := "_H_for_z3") (resultName := "_Z3")
    (da := 5) (db := 3) hP rfl rfl h31 (by rw [n31]; rfl) rfl (by rw [n31]; rfl) rfl (by omega)
  rw [n31] at n32; simp only [List.eraseIdx, Nat.reduceSub] at h32 n32
  have ⟨h33, n33⟩ := trackerRunS_toTop (name := "_X3") (d := 2) h32 (by rw [n32]; rfl) rfl
  rw [n32] at n33; dsimp only [List.eraseIdx] at h33 n33
  have h34 := trackerRunS_rename "jx" h33; have n34 := tracker_nm_rename "jx" n33
  have ⟨h35, n35⟩ := trackerRunS_toTop (name := "_Y3") (d := 2) h34 (by rw [n34]; rfl) rfl
  rw [n34] at n35; dsimp only [List.eraseIdx] at h35 n35
  have h36 := trackerRunS_rename "jy" h35; have n36 := tracker_nm_rename "jy" n35
  have ⟨h37, n37⟩ := trackerRunS_toTop (name := "_Z3") (d := 2) h36 (by rw [n36]; rfl) rfl
  rw [n36] at n37; dsimp only [List.eraseIdx] at h37 n37
  have h38 := trackerRunS_rename "jz" h37; have n38 := tracker_nm_rename "jz" n37
  exact ⟨h38, n38⟩

theorem runOps_buildJacobianAddOrDoubleBody {initNm : Array (Option String)}
    {c : P256P384.CurveParams} {g : P256P384.GroupParams} {nc : NistEC.Params}
    (s : StackState) (ax ay kVal jx jy jz : Int) (rest : List Value)
    (hB : CurveBridge c g nc)
    (hNm : initNm.toList.reverse = [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"])
    (hStk : s.stack = .vBigint jz :: .vBigint jy :: .vBigint jx :: .vBigint kVal :: .vBigint ay :: .vBigint ax :: rest) :
    let (rx, ry, rz) := NistEC.jacobianAddOrDouble nc ax ay jx jy jz
    runOps (buildJacobianAddOrDoubleBody initNm c) s =
      .ok { s with stack := .vBigint rz :: .vBigint ry :: .vBigint rx :: .vBigint kVal :: .vBigint ay :: .vBigint ax :: rest } := by
  unfold buildJacobianAddOrDoubleBody NistEC.jacobianAddOrDouble
  dsimp only
  have hLen : initNm.size = 6 := by
    have := congrArg List.length hNm; simp at this; exact this
  have hRun0 : TrackerRunS { nm := initNm, ops := #[] } s
      [.vBigint jz, .vBigint jy, .vBigint jx, .vBigint kVal, .vBigint ay, .vBigint ax] rest s.altstack := by
    refine ⟨by simp [hLen], ?_⟩
    cases s; simp only at hStk; subst hStk; simp [runOps]
  have hNm0 : ({ nm := initNm, ops := #[] } : Tracker).nm.toList.reverse =
      [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"] := hNm
  generalize ({ nm := initNm, ops := #[] } : Tracker) = it0 at hRun0 hNm0 ⊢
  -- Save jx, jy, jz into _sx, _sy, _sz
  have ⟨h1, n1⟩ := trackerRunS_copyToTop_at (name := "jx") (newName := "_sx") (d := 2) hRun0 (by rw [hNm0]; rfl) rfl
  rw [hNm0] at n1
  have ⟨h2, n2⟩ := trackerRunS_copyToTop_at (name := "jy") (newName := "_sy") (d := 2) h1 (by rw [n1]; rfl) rfl
  rw [n1] at n2
  have ⟨h3, n3⟩ := trackerRunS_copyToTop_at (name := "jz") (newName := "_sz") (d := 2) h2 (by rw [n2]; rfl) rfl
  rw [n2] at n3
  -- Run mixed add keeping H and R
  have ⟨h4, n4⟩ := trackerRunS_jacobianAddAffineOn_true hB h3 n3
  -- Compute cond = (H == 0) && (R == 0)
  have ⟨h5, n5⟩ := trackerRunS_toTop (name := "_H_keep") (d := 4) h4 (by rw [n4]; rfl) rfl
  rw [n4] at n5; dsimp only [List.eraseIdx] at h5 n5
  have h6 := trackerRunS_pushInt "_zero_h" 0 h5; have n6 := tracker_nm_pushInt "_zero_h" 0 n5
  have ⟨h7, n7⟩ := trackerRunS_rawBlock_bin (prod := "_h_is0") h6 n6 (op_numequal_ok _ _ 0 _ rfl)
  have ⟨h8, n8⟩ := trackerRunS_toTop (name := "_R_keep") (d := 4) h7 (by rw [n7]; rfl) rfl
  rw [n7] at n8; dsimp only [List.eraseIdx] at h8 n8
  have h9 := trackerRunS_pushInt "_zero_r" 0 h8; have n9 := tracker_nm_pushInt "_zero_r" 0 n8
  have ⟨h10, n10⟩ := trackerRunS_rawBlock_bin (prod := "_r_is0") h9 n9 (op_numequal_ok _ _ 0 _ rfl)
  have ⟨h11, n11⟩ := trackerRunS_toTop (name := "_h_is0") (d := 1) h10 (by rw [n10]; rfl) rfl
  rw [n10] at n11; dsimp only [List.eraseIdx] at h11 n11
  have ⟨h12, n12⟩ := trackerRunS_toTop (name := "_r_is0") (d := 1) h11 (by rw [n11]; rfl) rfl
  rw [n11] at n12; dsimp only [List.eraseIdx] at h12 n12
  have ⟨h13, n13⟩ := trackerRunS_rawBlock_bin (prod := "_cond") h12 n12 (op_booland_ok _ _ _ _ rfl)
  -- Move add result to _add_x/_add_y/_add_z and saved accumulator to jx/jy/jz
  have ⟨h14, n14⟩ := trackerRunS_toTop (name := "jx") (d := 3) h13 (by rw [n13]; rfl) rfl
  rw [n13] at n14; dsimp only [List.eraseIdx] at h14 n14
  have h15 := trackerRunS_rename "_add_x" h14; have n15 := tracker_nm_rename "_add_x" n14
  have ⟨h16, n16⟩ := trackerRunS_toTop (name := "jy") (d := 3) h15 (by rw [n15]; rfl) rfl
  rw [n15] at n16; dsimp only [List.eraseIdx] at h16 n16
  have h17 := trackerRunS_rename "_add_y" h16; have n17 := tracker_nm_rename "_add_y" n16
  have ⟨h18, n18⟩ := trackerRunS_toTop (name := "jz") (d := 3) h17 (by rw [n17]; rfl) rfl
  rw [n17] at n18; dsimp only [List.eraseIdx] at h18 n18
  have h19 := trackerRunS_rename "_add_z" h18; have n19 := tracker_nm_rename "_add_z" n18
  have ⟨h20, n20⟩ := trackerRunS_toTop (name := "_sx") (d := 6) h19 (by rw [n19]; rfl) rfl
  rw [n19] at n20; dsimp only [List.eraseIdx] at h20 n20
  have h21 := trackerRunS_rename "jx" h20; have n21 := tracker_nm_rename "jx" n20
  have ⟨h22, n22⟩ := trackerRunS_toTop (name := "_sy") (d := 6) h21 (by rw [n21]; rfl) rfl
  rw [n21] at n22; dsimp only [List.eraseIdx] at h22 n22
  have h23 := trackerRunS_rename "jy" h22; have n23 := tracker_nm_rename "jy" n22
  have ⟨h24, n24⟩ := trackerRunS_toTop (name := "_sz") (d := 6) h23 (by rw [n23]; rfl) rfl
  rw [n23] at n24; dsimp only [List.eraseIdx] at h24 n24
  have h25 := trackerRunS_rename "jz" h24; have n25 := tracker_nm_rename "jz" n24
  -- Double saved accumulator
  have ⟨h26, n26⟩ := trackerRunS_cJacobianDouble hB h25 n25
  -- Rename doubled result to _dbl_x/_dbl_y/_dbl_z
  have ⟨h27, n27⟩ := trackerRunS_toTop (name := "jx") (d := 2) h26 (by rw [n26]; rfl) rfl
  rw [n26] at n27; dsimp only [List.eraseIdx] at h27 n27
  have h28 := trackerRunS_rename "_dbl_x" h27; have n28 := tracker_nm_rename "_dbl_x" n27
  have ⟨h29, n29⟩ := trackerRunS_toTop (name := "jy") (d := 2) h28 (by rw [n28]; rfl) rfl
  rw [n28] at n29; dsimp only [List.eraseIdx] at h29 n29
  have h30 := trackerRunS_rename "_dbl_y" h29; have n30 := tracker_nm_rename "_dbl_y" n29
  have ⟨h31, n31⟩ := trackerRunS_toTop (name := "jz") (d := 2) h30 (by rw [n30]; rfl) rfl
  rw [n30] at n31; dsimp only [List.eraseIdx] at h31 n31
  have h32 := trackerRunS_rename "_dbl_z" h31; have n32 := tracker_nm_rename "_dbl_z" n31
  -- Select jx, jy, jz
  have ⟨h33, n33⟩ := trackerRunS_copyToTop_at (name := "_cond") (newName := "_cond_x") (d := 6) h32 (by rw [n32]; rfl) rfl
  rw [n32] at n33
  have ⟨h34, n34⟩ := trackerRunS_cSelectCoord (addName := "_add_x") (dblName := "_dbl_x") (condName := "_cond_x")
    (resultName := "jx") (dAdd := 6) (dDbl := 3) (dCond := 0) (dAdd2 := 4)
    hB h33 (by rw [n33]; rfl) rfl (by rw [n33]; rfl) rfl (by rw [n33]; rfl) rfl (by rw [n33]; rfl) rfl
    (by decide) (by decide)
  rw [n33] at n34; dsimp only [List.eraseIdx] at h34 n34
  have ⟨h35, n35⟩ := trackerRunS_copyToTop_at (name := "_cond") (newName := "_cond_y") (d := 5) h34 (by rw [n34]; rfl) rfl
  rw [n34] at n35
  have ⟨h36, n36⟩ := trackerRunS_cSelectCoord (addName := "_add_y") (dblName := "_dbl_y") (condName := "_cond_y")
    (resultName := "jy") (dAdd := 5) (dDbl := 3) (dCond := 0) (dAdd2 := 3)
    hB h35 (by rw [n35]; rfl) rfl (by rw [n35]; rfl) rfl (by rw [n35]; rfl) rfl (by rw [n35]; rfl) rfl
    (by decide) (by decide)
  rw [n35] at n36; dsimp only [List.eraseIdx] at h36 n36
  have ⟨h37, n37⟩ := trackerRunS_toTop (name := "_cond") (d := 4) h36 (by rw [n36]; rfl) rfl
  rw [n36] at n37; dsimp only [List.eraseIdx] at h37 n37
  have h38 := trackerRunS_rename "_cond_z" h37; have n38 := tracker_nm_rename "_cond_z" n37
  have ⟨h39, _⟩ := trackerRunS_cSelectCoord (addName := "_add_z") (dblName := "_dbl_z") (condName := "_cond_z")
    (resultName := "jz") (dAdd := 4) (dDbl := 3) (dCond := 0) (dAdd2 := 2)
    hB h38 (by rw [n38]; rfl) rfl (by rw [n38]; rfl) rfl (by rw [n38]; rfl) rfl (by rw [n38]; rfl) rfl
    (by decide) (by decide)
  dsimp only [List.eraseIdx] at h39
  simpa using h39.2

/-- Single MSB-first scalar-mul ladder iteration (`cMulIter`). -/
theorem trackerRunS_cMulIter {t : Tracker} {s0 : StackState} {rest alt : List Value}
    {c : P256P384.CurveParams} {g : P256P384.GroupParams} {nc : NistEC.Params}
    {bit : Nat} {ax ay kVal jx jy jz : Int}
    (hB : CurveBridge c g nc)
    (hk : 0 ≤ kVal)
    (hRun : TrackerRunS t s0 [.vBigint jz, .vBigint jy, .vBigint jx, .vBigint kVal, .vBigint ay, .vBigint ax] rest alt)
    (hNm : t.nm.toList.reverse = [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"]) :
    let (nx, ny, nz) := NistEC.mulStep nc ax ay kVal bit jx jy jz
    TrackerRunS (cMulIter t bit c) s0
      [.vBigint nz, .vBigint ny, .vBigint nx, .vBigint kVal, .vBigint ay, .vBigint ax] rest alt ∧
    (cMulIter t bit c).nm.toList.reverse =
      [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"] := by
  unfold cMulIter NistEC.mulStep
  dsimp only
  have ⟨hDbl, nDbl⟩ := trackerRunS_cJacobianDouble hB hRun hNm
  let dbl := NistEC.jacobianDouble nc jx jy jz
  have ⟨hKc, nKc⟩ := trackerRunS_copyToTop_at (name := "_k") (newName := "_k_copy") (d := 3)
    hDbl (by rw [nDbl]; rfl) rfl
  rw [nDbl] at nKc
  let shifted := if bit = 1 then kVal / 2 else if bit > 1 then kVal / (2 ^ bit) else kVal
  let tShift : Tracker :=
    if bit = 1 then ((cJacobianDouble t c).copyToTop "_k" "_k_copy").rawBlock 1 (some "_shifted") [.opcode "OP_2DIV"]
    else if bit > 1 then (((cJacobianDouble t c).copyToTop "_k" "_k_copy").pushInt "_shift" (Int.ofNat bit)).rawBlock 2 (some "_shifted") [.opcode "OP_RSHIFTNUM"]
    else ((cJacobianDouble t c).copyToTop "_k" "_k_copy").rename "_shifted"
  have hShift : TrackerRunS tShift s0
      [.vBigint shifted, .vBigint dbl.2.2, .vBigint dbl.2.1, .vBigint dbl.1, .vBigint kVal, .vBigint ay, .vBigint ax] rest alt ∧
      tShift.nm.toList.reverse = [some "_shifted", some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"] := by
    by_cases h1 : bit = 1
    · simp only [tShift, shifted, h1, ↓reduceIte]
      exact trackerRunS_rawBlock_un (prod := "_shifted") hKc nKc
        (by simp [runOps, stepNonIf, runOpcode, liftIntUnary, StackState.pop?, StackState.push,
                  Int.tdiv_eq_ediv_of_nonneg hk])
    · by_cases hgt : bit > 1
      · simp only [tShift, shifted, h1, hgt, ↓reduceIte]
        have hP := trackerRunS_pushInt "_shift" (Int.ofNat bit) hKc
        have nP := tracker_nm_pushInt "_shift" (Int.ofNat bit) nKc
        exact trackerRunS_rawBlock_bin (prod := "_shifted") hP nP
          (by have hTN : (bit : Int).toNat = bit := by omega
              have hNotNeg : ¬ ((bit : Int) < 0) := by omega
              simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
                asNum?, asInt?, hNotNeg, hTN, Int.tdiv_eq_ediv_of_nonneg hk])
      · simp only [tShift, shifted, h1, hgt, ↓reduceIte]
        exact ⟨trackerRunS_rename "_shifted" hKc, tracker_nm_rename "_shifted" nKc⟩
  have hTwo := trackerRunS_pushInt "_two" 2 hShift.1
  have nTwo := tracker_nm_pushInt "_two" 2 hShift.2
  have ⟨hMod, nMod⟩ := trackerRunS_rawBlock_bin (prod := "_bit") (extras := [.opcode "OP_MOD"])
    (vOut := .vBigint (Int.tmod shifted 2)) hTwo nTwo
    (by simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have ⟨hTopBit, nTopBit⟩ := trackerRunS_toTop (name := "_bit") (d := 0) hMod (by rw [nMod]; rfl) rfl
  rw [nMod] at nTopBit; dsimp only [List.eraseIdx] at hTopBit nTopBit
  have nPop : (((tShift.pushInt "_two" 2).rawBlock 2 (some "_bit") [.opcode "OP_MOD"]).toTop "_bit").nm.pop.toList.reverse =
      [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"] := by
    rw [toList_reverse_pop, nTopBit]; rfl
  have hPopSz : (((tShift.pushInt "_two" 2).rawBlock 2 (some "_bit") [.opcode "OP_MOD"]).toTop "_bit").nm.pop.size = 6 := by
    have := congrArg List.length nPop
    simp only [List.length_reverse, Array.length_toList, List.length_cons, List.length_nil] at this
    exact this
  refine ⟨⟨?_, ?_⟩, nPop⟩
  · exact hPopSz.symm
  · rw [Array.toList_push, Stack.Eval.runOps_append, hTopBit.2]
    dsimp only
    rw [Stack.Eval.runOps.eq_2]
    simp only [StackState.pop?, asBool?, List.cons_append]
    have hBitIff := nist_tmod2_ne_zero_iff shifted
    by_cases hBit : shifted % 2 ≠ 0
    · have hBit' : (if bit = 1 then kVal / 2 else if bit > 1 then kVal / 2 ^ bit else kVal) % 2 ≠ 0 := hBit
      have hDecT : decide (Int.tmod shifted 2 ≠ 0) = true := decide_eq_true (hBitIff.mpr hBit)
      rw [hDecT]
      dsimp only
      by_cases hb0 : bit = 0
      · rw [if_pos hb0, if_pos hb0]
        rw [runOps_buildJacobianAddOrDoubleBody _ ax ay kVal dbl.1 dbl.2.1 dbl.2.2 rest hB nPop rfl]
        dsimp only
        rw [Stack.Eval.runOps_nil]
        simp only [if_pos hBit', dbl, List.nil_append]
        rfl
      · rw [if_neg hb0, if_neg hb0]
        rw [runOps_buildJacobianAddAffineBody _ ax ay kVal dbl.1 dbl.2.1 dbl.2.2 rest hB nPop rfl]
        dsimp only
        rw [Stack.Eval.runOps_nil]
        simp only [if_pos hBit', dbl, List.nil_append, NistEC.jacobianAddAffineHR]
    · have hBit' : ¬ ((if bit = 1 then kVal / 2 else if bit > 1 then kVal / 2 ^ bit else kVal) % 2 ≠ 0) := hBit
      have hDecF : decide (Int.tmod shifted 2 ≠ 0) = false := decide_eq_false (fun h => hBit (hBitIff.mp h))
      rw [hDecF]
      simp only [hBit', ↓reduceIte, dbl, Stack.Eval.runOps_nil]

theorem trackerRunS_cMulIterLoop :
    ∀ (n : Nat) (t : Tracker) (s0 : StackState) (rest alt : List Value)
      (c : P256P384.CurveParams) (g : P256P384.GroupParams) (nc : NistEC.Params)
      (ax ay kVal jx jy jz : Int),
      CurveBridge c g nc →
      0 ≤ kVal →
      TrackerRunS t s0 [.vBigint jz, .vBigint jy, .vBigint jx, .vBigint kVal, .vBigint ay, .vBigint ax] rest alt →
      t.nm.toList.reverse = [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"] →
      let (fx, fy, fz) := NistEC.mulIterLoop nc ax ay kVal n (jx, jy, jz)
      TrackerRunS (cMulIterLoop n t c) s0
        [.vBigint fz, .vBigint fy, .vBigint fx, .vBigint kVal, .vBigint ay, .vBigint ax] rest alt ∧
      (cMulIterLoop n t c).nm.toList.reverse =
        [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"]
  | 0, t, s0, rest, alt, c, g, nc, ax, ay, kVal, jx, jy, jz, hB, hk, hRun, hNm =>
      trackerRunS_cMulIter hB hk hRun hNm
  | n + 1, t, s0, rest, alt, c, g, nc, ax, ay, kVal, jx, jy, jz, hB, hk, hRun, hNm => by
      unfold cMulIterLoop NistEC.mulIterLoop
      have ⟨hStep, nStep⟩ := trackerRunS_cMulIter (bit := n + 1) hB hk hRun hNm
      exact trackerRunS_cMulIterLoop n (cMulIter t (n + 1) c) s0 rest alt c g nc ax ay kVal _ _ _ hB hk hStep nStep

/-- Operational simulation of `cEmitMulOps` on valid `2 * coordBytes`-byte point + scalar. -/
theorem runOps_cEmitMulOps_valid {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (s : StackState) (pt : ByteArray) (k : Int) (rest : List Value)
    (hSz : pt.size = 2 * nc.coordBytes)
    (hStk : s.stack = .vBigint k :: .vBytes pt :: rest) :
    runOps (cEmitMulOps c g) s = .ok { s with stack := .vBytes (NistEC.cMul nc pt k) :: rest } := by
  unfold cEmitMulOps NistEC.cMul NistEC.cMulCoords
  dsimp only
  have hN : 0 < g.n := by rw [hB.groupN_eq]; have := hB.groupN_pos; omega
  have hInit := trackerRunS_init [some "_pt", some "_k"] s [.vBigint k, .vBytes pt] rest rfl hStk
  have nInit : (Tracker.init [some "_pt", some "_k"]).nm.toList.reverse = [some "_k", some "_pt"] := rfl
  have ⟨h1, n1⟩ := trackerRunS_cDecomposePoint_valid (pointName := "_pt") (xName := "ax") (yName := "ay") (d := 1)
    hB hSz (by decide) hInit (by rw [nInit]; rfl) rfl
  rw [nInit] at n1; dsimp only [List.eraseIdx] at h1 n1
  have ⟨h2, n2⟩ := trackerRunS_toTop (name := "_k") (d := 2) h1 (by rw [n1]; rfl) rfl
  rw [n1] at n2; dsimp only [List.eraseIdx] at h2 n2
  have ⟨h3, n3⟩ := trackerRunS_cEmitScalarReduce (resultName := "_kr") hN h2 n2
  -- k' = kr + n + n + n
  have h4 := trackerRunS_pushInt "_n" g.n h3; have n4 := tracker_nm_pushInt "_n" g.n n3
  have ⟨h5, n5⟩ := trackerRunS_rawBlock_bin (prod := "_kn") h4 n4 (op_add_ok _ _ g.n _ rfl)
  have h6 := trackerRunS_pushInt "_n2" g.n h5; have n6 := tracker_nm_pushInt "_n2" g.n n5
  have ⟨h7, n7⟩ := trackerRunS_rawBlock_bin (prod := "_kn2") h6 n6 (op_add_ok _ _ g.n _ rfl)
  have h8 := trackerRunS_pushInt "_n3" g.n h7; have n8 := tracker_nm_pushInt "_n3" g.n n7
  have ⟨h9, n9⟩ := trackerRunS_rawBlock_bin (prod := "_kn3") h8 n8 (op_add_ok _ _ g.n _ rfl)
  have h10 := trackerRunS_rename "_k" h9; have n10 := tracker_nm_rename "_k" n9
  -- Init Jacobian accumulator = (ax, ay, 1)
  have ⟨h11, n11⟩ := trackerRunS_copyToTop_at (name := "ax") (newName := "jx") (d := 2) h10 (by rw [n10]; rfl) rfl
  rw [n10] at n11
  have ⟨h12, n12⟩ := trackerRunS_copyToTop_at (name := "ay") (newName := "jy") (d := 2) h11 (by rw [n11]; rfl) rfl
  rw [n11] at n12
  have h13 := trackerRunS_pushInt "jz" 1 h12; have n13 := tracker_nm_pushInt "jz" 1 n12
  -- Generalize computeStartBit g so whnf does not unfold it
  have hSB := hB.startBit_eq
  generalize computeStartBit g = startBit at hSB ⊢
  -- Run loop
  have hKNonNeg : 0 ≤ NistEC.modP g.n k + g.n + g.n + g.n := by
    have hKr := (modP_bounds hN k).1
    omega
  have ⟨h14, n14⟩ := trackerRunS_cMulIterLoop startBit _ s rest s.altstack c g nc _ _ _ _ _ _ hB hKNonNeg h13 n13
  -- Jacobian to affine
  have ⟨h15, n15⟩ := trackerRunS_cJacobianToAffine (rxName := "_rx") (ryName := "_ry") hB (by decide) (by decide) h14 n14
  -- Drop ax, ay, _k
  have ⟨h16, n16⟩ := trackerRunS_toTop (name := "ax") (d := 4) h15 (by rw [n15]; rfl) rfl
  rw [n15] at n16; dsimp only [List.eraseIdx] at h16 n16
  have h17 := trackerRunS_drop h16; have n17 := tracker_nm_drop n16
  have ⟨h18, n18⟩ := trackerRunS_toTop (name := "ay") (d := 3) h17 (by rw [n17]; rfl) rfl
  rw [n17] at n18; dsimp only [List.eraseIdx] at h18 n18
  have h19 := trackerRunS_drop h18; have n19 := tracker_nm_drop n18
  have ⟨h20, n20⟩ := trackerRunS_toTop (name := "_k") (d := 2) h19 (by rw [n19]; rfl) rfl
  rw [n19] at n20; dsimp only [List.eraseIdx] at h20 n20
  have h21 := trackerRunS_drop h20; have n21 := tracker_nm_drop n20
  -- Compose result point
  have hBound : ∀ u v : Int, 0 ≤ NistEC.fMul nc u v ∧ NistEC.fMul nc u v < (2 : Int) ^ (8 * nc.coordBytes) := by
    intro u v
    have ⟨h0, h1⟩ := modP_bounds hB.fieldP_pos (u * v)
    exact ⟨h0, Int.lt_trans h1 hB.fieldP_lt⟩
  have ⟨h22, _⟩ := trackerRunS_cComposePoint (xName := "_rx") (yName := "_ry") (resultName := "_result")
    (dx := 1) (dy := 1) hB (hBound _ _).1 (hBound _ _).2 (hBound _ _).1 (hBound _ _).2
    h21 (by rw [n21]; rfl) rfl (by rw [n21]; rfl) rfl (by omega)
  have hFinal := h22.2
  rw [← hB.groupN_eq, ← hSB]
  simpa using hFinal

/-! ## Section 5: Pubkey Decompression & ECDSA Verification -/

private theorem array_eq_of_toList_reverse {α : Type} {a : Array α} {xs : List α}
    (h : a.toList.reverse = xs) : a = xs.reverse.toArray := by
  have h1 : a.toList = xs.reverse := by rw [← h, List.reverse_reverse]
  cases a
  simp at h1
  subst h1
  rfl

private theorem ba_toList_singleton (b : UInt8) : (ByteArray.mk #[b]).toList = [b] := by
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]

private theorem ba_extract_singleton (b : ByteArray) (i : Nat) (h : i < b.size) :
    b.extract i (i + 1) = ByteArray.mk #[b.get i h] := by
  have h1 := ba_extract_toList_cons b i 0 (by omega)
  have hEmpty : (b.extract (i + 1) (i + 1 + 0)).toList = [] := by
    have hSz : (b.extract (i + 1) (i + 1 + 0)).size = 0 := by
      rw [ba_size_extract b (i + 1) (i + 1 + 0) (by omega) (by omega)]; omega
    exact List.eq_nil_of_length_eq_zero (by rw [ba_toList_length]; exact hSz)
  rw [hEmpty] at h1
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_singleton]
  simpa using h1

private theorem op_cat_zero_bin2num_ok (st : StackState) (b : ByteArray) (r : List Value)
    (hS : st.stack = .vBytes b :: r) :
    runOps [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"] st =
      .ok { st with stack := .vBigint (decodeMinimalLE (b ++ ByteArray.mk #[0x00])) :: r } := by
  cases st; simp only at hS; subst hS
  simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
    liftBytesBin, asBytesNum?, asBytes?]

private theorem op_equal_int_ok (s : StackState) (a b : Int) (r : List Value)
    (hS : s.stack = .vBigint b :: .vBigint a :: r) :
    runOps [.opcode "OP_EQUAL"] s =
      .ok { s with stack := .vBool (decide (a = b)) :: r } := by
  by_cases ha : a = 0 <;> by_cases hb : b = 0 <;>
    simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, asBytes?, asInt?, hS, ha, hb]

private theorem op_lessthan_int_ok (s : StackState) (a b : Int) (r : List Value)
    (hS : s.stack = .vBigint b :: .vBigint a :: r) :
    runOps [.opcode "OP_LESSTHAN"] s =
      .ok { s with stack := .vBool (decide (a < b)) :: r } := by
  simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, hS]

private theorem op_sub_int_ok (s : StackState) (a b : Int) (r : List Value)
    (hS : s.stack = .vBigint b :: .vBigint a :: r) :
    runOps [.opcode "OP_SUB"] s =
      .ok { s with stack := .vBigint (a - b) :: r } := by
  simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, hS]

private theorem readByte_eq_of_lt (b : ByteArray) (i : Nat) (h : i < b.size) :
    NistEC.readByte b i = (b.get i h).toNat := by
  unfold NistEC.readByte; simp [h]

private theorem pfx_check_ok (s : StackState) (b0 : UInt8) (r : List Value)
    (hS : s.stack = .vBytes (ByteArray.mk #[b0]) :: r) :
    runOps [ .dup, .push (.bytes (ByteArray.mk #[0x02])), .opcode "OP_EQUAL"
           , .swap, .push (.bytes (ByteArray.mk #[0x03])), .opcode "OP_EQUAL"
           , .opcode "OP_BOOLOR" ] s =
      .ok { s with stack := .vBool (decide (b0.toNat = 2 ∨ b0.toNat = 3)) :: r } := by
  have hEq2 : (decide ([b0] = [(2 : UInt8)])) = decide (b0.toNat = 2) := by
    by_cases h : b0.toNat = 2
    · have hb : b0 = 2 := by
        have := congrArg UInt8.ofNat h
        simpa [UInt8.ofNat_toNat] using this
      simp [hb]
    · have hb : b0 ≠ 2 := fun hEq => h (by subst hEq; rfl)
      simp [hb, h]
  have hEq3 : (decide ([b0] = [(3 : UInt8)])) = decide (b0.toNat = 3) := by
    by_cases h : b0.toNat = 3
    · have hb : b0 = 3 := by
        have := congrArg UInt8.ofNat h
        simpa [UInt8.ofNat_toNat] using this
      simp [hb]
    · have hb : b0 ≠ 3 := fun hEq => h (by subst hEq; rfl)
      simp [hb, h]
  have hOr : (decide (b0.toNat = 2) || decide (b0.toNat = 3)) = decide (b0.toNat = 2 ∨ b0.toNat = 3) := by
    by_cases h2 : b0.toNat = 2 <;> by_cases h3 : b0.toNat = 3 <;> simp [h2, h3]
  cases s; simp only at hS; subst hS
  simp only [runOps, stepNonIf, runOpcode, applyDup, applySwap, liftIntBinNum, popN, StackState.pop?, StackState.push,
    asBytes?, asNum?, asInt?, ba_toList_singleton, hEq2, hEq3]
  by_cases h2 : b0.toNat = 2 <;> by_cases h3 : b0.toNat = 3 <;> simp [h2, h3]

theorem decompressPubKeySpec_bounds {nc : NistEC.Params}
    (hP : 0 < nc.p) (hPLt : nc.p < (2 : Int) ^ (8 * nc.coordBytes)) (hSqrtPos : 0 < nc.sqrtIterCount)
    (clampedPk : ByteArray) :
    let (qx, qy, _) := NistEC.decompressPubKeySpec nc clampedPk
    (0 ≤ qx ∧ qx < (2 : Int) ^ (8 * nc.coordBytes)) ∧
    (0 ≤ qy ∧ qy < (2 : Int) ^ (8 * nc.coordBytes)) := by
  unfold NistEC.decompressPubKeySpec NistEC.fSqrt
  dsimp only
  refine ⟨⟨beToInt_nonneg clampedPk 1 nc.coordBytes, beToInt_lt clampedPk 1 nc.coordBytes⟩, ?_⟩
  let qx := NistEC.beToInt clampedPk 1 nc.coordBytes
  let y2 := NistEC.fAdd nc (NistEC.fSub nc (NistEC.fMul nc (NistEC.fMul nc qx qx) qx) (NistEC.fMul nc qx 3)) nc.b
  have ⟨h0, h1⟩ := powBitsLoop_bounds hP y2 nc.sqrtExp nc.sqrtIterCount y2 hSqrtPos
  dsimp only [y2, qx] at h0 h1
  split
  · exact ⟨h0, Int.lt_trans h1 hPLt⟩
  · exact ⟨by omega, by omega⟩

private theorem trackerRunS_rawBlock_split2 {t : Tracker} {s0 : StackState}
    {v vL vR : Value} {vs rest alt : List Value} {x : Option String} {xs : List (Option String)}
    {nL nR : String} {ops : List StackOp}
    (hRun : TrackerRunS t s0 (v :: vs) rest alt)
    (hNm : t.nm.toList.reverse = x :: xs)
    (hStep : ∀ s' rest', s'.stack = v :: rest' →
      runOps ops s' = .ok { s' with stack := vR :: vL :: rest' }) :
    let t1 := t.rawBlock 1 none ops
    let t2 : Tracker := { t1 with nm := (t1.nm.push (some nL)).push (some nR) }
    TrackerRunS t2 s0 (vR :: vL :: vs) rest alt ∧
    t2.nm.toList.reverse = some nR :: some nL :: xs := by
  dsimp only
  have hNm1 : (t.rawBlock 1 none ops).nm.toList.reverse = xs := by
    rw [rawBlock_nm_reverse, hNm]; rfl
  have hNm2 : (((t.rawBlock 1 none ops).nm.push (some nL)).push (some nR)).toList.reverse =
      some nR :: some nL :: xs := by
    rw [Array.toList_push, List.reverse_append, Array.toList_push, List.reverse_append, hNm1]; rfl
  refine ⟨⟨?_, ?_⟩, hNm2⟩
  · have hL := congrArg List.length hNm2
    have hL0 := congrArg List.length hNm
    simp only [List.length_reverse, Array.length_toList, List.length_cons] at hL hL0
    have hSz := hRun.1
    simp only [List.length_cons] at hSz ⊢
    omega
  · rw [rawBlock_ops_toList, Stack.Eval.runOps_append, hRun.2]
    have h1 := hStep { s0 with stack := (v :: vs) ++ rest, altstack := alt } (vs ++ rest) (by simp)
    simpa using h1

private theorem trackerRunS_if_drop_nip_dk {t : Tracker} {s0 : StackState}
    {cond : Bool} {vNeg vCand vY2 vX vPfx vRange vS vR vE vLen : Value} {rest alt : List Value}
    (hRun : TrackerRunS t s0
      [.vBool cond, vNeg, vCand, vY2, vX, vPfx, vRange, vS, vR, vE, vLen] rest alt)
    (hNm : t.nm.toList.reverse =
      [some "_dk_match", some "_dk_neg_y", some "_dk_y_cand", some "_dk_y2_keep", some "_dk_x_save",
       some "_dk_pfx_ok", some "_range_ok", some "_s", some "_r", some "_e", some "_len_ok"]) :
    let nmAfterMatch := t.nm.pop
    let tIf : Tracker := { nm := nmAfterMatch, ops := t.ops.push (.ifOp [.drop] (some [.nip])) }
    let nm1 := eraseRight tIf.nm "_dk_neg_y"
    let nm2 := renameRight nm1 "_dk_y_cand" "_qy"
    let nm3 := renameRight nm2 "_dk_x_save" "_qx"
    let tOut : Tracker := { tIf with nm := nm3 }
    TrackerRunS tOut s0
      [(if cond then vCand else vNeg), vY2, vX, vPfx, vRange, vS, vR, vE, vLen] rest alt ∧
    tOut.nm.toList.reverse =
      [some "_qy", some "_dk_y2_keep", some "_qx", some "_dk_pfx_ok",
       some "_range_ok", some "_s", some "_r", some "_e", some "_len_ok"] := by
  dsimp only
  have nPop : t.nm.pop.toList.reverse =
      [some "_dk_neg_y", some "_dk_y_cand", some "_dk_y2_keep", some "_dk_x_save",
       some "_dk_pfx_ok", some "_range_ok", some "_s", some "_r", some "_e", some "_len_ok"] := by
    rw [toList_reverse_pop, hNm]; rfl
  have hPopArr := array_eq_of_toList_reverse nPop
  have nOut :
      (renameRight (renameRight (eraseRight t.nm.pop "_dk_neg_y") "_dk_y_cand" "_qy") "_dk_x_save" "_qx").toList.reverse =
      [some "_qy", some "_dk_y2_keep", some "_qx", some "_dk_pfx_ok",
       some "_range_ok", some "_s", some "_r", some "_e", some "_len_ok"] := by
    rw [hPopArr]
    simp [eraseRight, eraseRightAux, renameRight, renameRightAux]
  refine ⟨⟨?_, ?_⟩, nOut⟩
  · have := congrArg List.length nOut
    simp only [List.length_reverse, Array.length_toList, List.length_cons, List.length_nil] at this ⊢
    exact this.symm
  · rw [Array.toList_push, Stack.Eval.runOps_append, hRun.2]
    dsimp only
    rw [Stack.Eval.runOps.eq_2]
    simp only [StackState.pop?, asBool?, List.cons_append]
    cases cond
    · simp [runOps, stepNonIf, applyNip]
    · simp [runOps, stepNonIf, applyDrop]

private theorem trackerRunS_splice_mul {t : Tracker} {s0 : StackState} {rest alt : List Value}
    {c : P256P384.CurveParams} {g : P256P384.GroupParams} {nc : NistEC.Params}
    {pt : ByteArray} {k : Int} {n1 n2 : Option String} {resName : String}
    (hB : CurveBridge c g nc)
    (hSz : pt.size = 2 * nc.coordBytes)
    (hRun : TrackerRunS t s0 [.vBigint k, .vBytes pt] rest alt)
    (hNm : t.nm.toList.reverse = [n1, n2]) :
    let t1 : Tracker := { t with nm := t.nm.pop }
    let t2 : Tracker := { t1 with nm := t1.nm.pop }
    let tOut : Tracker := { nm := t2.nm.push (some resName), ops := t2.ops ++ (cEmitMulOps c g).toArray }
    TrackerRunS tOut s0 [.vBytes (NistEC.cMul nc pt k)] rest alt ∧
    tOut.nm.toList.reverse = [some resName] := by
  dsimp only
  have nOut : (t.nm.pop.pop.push (some resName)).toList.reverse = [some resName] := by
    rw [Array.toList_push, List.reverse_append, toList_reverse_pop, toList_reverse_pop, hNm]; rfl
  refine ⟨⟨?_, ?_⟩, nOut⟩
  · have := congrArg List.length nOut
    simp only [List.length_reverse, Array.length_toList, List.length_cons, List.length_nil] at this ⊢
    exact this.symm
  · rw [Array.toList_append, List.toList_toArray, Stack.Eval.runOps_append, hRun.2]
    dsimp only
    rw [runOps_cEmitMulOps_valid hB _ pt k rest hSz (by simp)]
    simp

private theorem trackerRunS_rename4_affine {t : Tracker} {s0 : StackState} {vals rest alt : List Value}
    (hRun : TrackerRunS t s0 vals rest alt)
    (hNm : t.nm.toList.reverse = [some "_rqy", some "_rqx", some "_rpy", some "_rpx"]) :
    let nm := renameRight (renameRight (renameRight (renameRight t.nm "_rpx" "px") "_rpy" "py") "_rqx" "qx") "_rqy" "qy"
    let tOut : Tracker := { t with nm := nm }
    TrackerRunS tOut s0 vals rest alt ∧
    tOut.nm.toList.reverse = [some "qy", some "qx", some "py", some "px"] := by
  dsimp only
  have hArr := array_eq_of_toList_reverse hNm
  have nOut : (renameRight (renameRight (renameRight (renameRight t.nm "_rpx" "px") "_rpy" "py") "_rqx" "qx") "_rqy" "qy").toList.reverse =
      [some "qy", some "qx", some "py", some "px"] := by
    rw [hArr]
    simp [renameRight, renameRightAux]
  refine ⟨⟨?_, hRun.2⟩, nOut⟩
  have hL1 := congrArg List.length nOut
  have hL2 := congrArg List.length hNm
  simp only [List.length_reverse, Array.length_toList, List.length_cons, List.length_nil] at hL1 hL2
  have := hRun.1
  dsimp only
  omega

private theorem tmod2_decode_2_or_3 (b : UInt8) (h : b.toNat = 2 ∨ b.toNat = 3) :
    Int.tmod (decodeMinimalLE (ByteArray.mk #[b])) 2 = Int.ofNat (b.toNat % 2) := by
  have hNN : 0 ≤ decodeMinimalLE (ByteArray.mk #[b]) := by
    unfold decodeMinimalLE
    have hRev : (ByteArray.mk #[b]).toList.reverse = [b] := by
      rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; rfl
    dsimp only
    rw [hRev]
    dsimp only
    have hSign : decide (b &&& 128 ≠ 0) = false := by
      rcases h with h2 | h3
      · have hb : b = 2 := UInt8.toNat_inj.mp h2; subst hb; decide
      · have hb : b = 3 := UInt8.toNat_inj.mp h3; subst hb; decide
    simp only [hSign, Bool.false_eq_true, ↓reduceIte]
    exact Int.natCast_nonneg _
  rw [Int.tmod_eq_emod_of_nonneg hNN]
  exact decodeMinimalLE_byte_mod2 b

set_option maxHeartbeats 400000 in
theorem trackerRunS_decompressPubKey {t : Tracker} {s0 : StackState} {rest alt : List Value}
    {c : P256P384.CurveParams} {g : P256P384.GroupParams} {nc : NistEC.Params}
    {vRange vS vR vE vLen : Value} {clampedPk : ByteArray}
    (hB : CurveBridge c g nc)
    (hSz : clampedPk.size = nc.coordBytes + 1)
    (hRun : TrackerRunS t s0 [vRange, vS, vR, vE, vLen, .vBytes clampedPk] rest alt)
    (hNm : t.nm.toList.reverse =
      [some "_range_ok", some "_s", some "_r", some "_e", some "_len_ok", some "_pk"]) :
    ∃ qy' : Int,
      (0 ≤ qy' ∧ qy' < (2 : Int) ^ (8 * nc.coordBytes)) ∧
      ((NistEC.decompressPubKeySpec nc clampedPk).2.2 = true →
        qy' = (NistEC.decompressPubKeySpec nc clampedPk).2.1) ∧
      TrackerRunS (decompressPubKey t "_pk" "_qx" "_qy" c nc.b nc.sqrtExp) s0
        [.vBool (NistEC.decompressPubKeySpec nc clampedPk).2.2,
         .vBigint qy',
         .vBigint (NistEC.decompressPubKeySpec nc clampedPk).1,
         vRange, vS, vR, vE, vLen] rest alt ∧
      (decompressPubKey t "_pk" "_qx" "_qy" c nc.b nc.sqrtExp).nm.toList.reverse =
        [some "_dk_valid", some "_qy", some "_qx", some "_range_ok", some "_s", some "_r", some "_e", some "_len_ok"] := by
  unfold decompressPubKey cPushFieldP NistEC.decompressPubKeySpec
  dsimp only
  have hP : 0 < c.fieldP := by rw [hB.fieldP_eq]; exact hB.fieldP_pos
  have h0Lt : 0 < clampedPk.size := by omega
  let b0 : UInt8 := clampedPk.get 0 h0Lt
  have hRead0 : NistEC.readByte clampedPk 0 = b0.toNat := readByte_eq_of_lt clampedPk 0 h0Lt
  have hPfxExt : clampedPk.extract 0 1 = ByteArray.mk #[b0] := ba_extract_singleton clampedPk 0 h0Lt
  let xBytes : ByteArray := clampedPk.extract 1 clampedPk.size
  have hXSz : xBytes.size = nc.coordBytes := by
    show (clampedPk.extract 1 clampedPk.size).size = nc.coordBytes
    rw [ba_size_extract clampedPk 1 clampedPk.size (Nat.le_refl _) (by omega)]
    omega
  -- 1. toTop "_pk" (d = 5)
  have ⟨h1, n1⟩ := trackerRunS_toTop (name := "_pk") (d := 5) hRun (by rw [hNm]; rfl) rfl
  rw [hNm] at n1; simp only [List.eraseIdx] at h1 n1
  -- 2. split at 1 → [_dk_xbytes, _dk_prefix]
  have ⟨hSplit, nSplit⟩ := trackerRunS_rawBlock_split2 (nL := "_dk_prefix") (nR := "_dk_xbytes")
    (vL := .vBytes (ByteArray.mk #[b0])) (vR := .vBytes xBytes)
    (ops := [.push (.bigint 1), .opcode "OP_SPLIT"]) h1 n1 (by
      intro s' rest' hS
      have hNotGt : ¬ ((1 : Nat) > clampedPk.size) := by omega
      simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
        asBytes?, asBytesNum?, asNonNegativeNatNum?, asNum?, asInt?, hS, hNotGt, hPfxExt, xBytes])
  -- 3. copyToTop "_dk_prefix" "_dk_pfx_in" (d = 1) + pfx check
  have ⟨h2, n2⟩ := trackerRunS_copyToTop_at (name := "_dk_prefix") (newName := "_dk_pfx_in") (d := 1)
    hSplit (by rw [nSplit]; rfl) rfl
  rw [nSplit] at n2
  have ⟨h3, n3⟩ := trackerRunS_rawBlock_un (prod := "_dk_pfx_ok") h2 n2 (pfx_check_ok _ b0 _ rfl)
  -- 4. toTop "_dk_prefix" (d = 2) + BIN2NUM, 2, MOD + toTop "_dk_parity" (d = 0) + toAlt
  have ⟨h4, n4⟩ := trackerRunS_toTop (name := "_dk_prefix") (d := 2) h3 (by rw [n3]; rfl) rfl
  rw [n3] at n4; simp only [List.eraseIdx] at h4 n4
  have ⟨h5, n5⟩ := trackerRunS_rawBlock_un (prod := "_dk_parity")
    (extras := [.opcode "OP_BIN2NUM", .push (.bigint 2), .opcode "OP_MOD"])
    (vOut := .vBigint (Int.tmod (decodeMinimalLE (ByteArray.mk #[b0])) 2)) h4 n4
    (by
      simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
        asBytes?, asNum?, asInt?])
  have ⟨h6, n6⟩ := trackerRunS_toTop (name := "_dk_parity") (d := 0) h5 (by rw [n5]; rfl) rfl
  rw [n5] at n6; simp only [List.eraseIdx] at h6 n6
  have h7 := trackerRunS_toAlt h6; have n7 := tracker_nm_toAlt n6
  -- 5. toTop "_dk_xbytes" (d = 1) + xConvOps → _dk_x = beToInt clampedPk 1 nc.coordBytes
  have ⟨h8, n8⟩ := trackerRunS_toTop (name := "_dk_xbytes") (d := 1) h7 (by rw [n7]; rfl) rfl
  rw [n7] at n8; simp only [List.eraseIdx] at h8 n8
  have hXConv : ∀ s rest', s.stack = .vBytes xBytes :: rest' →
      runOps (c.reverseBytes ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"]) s =
        .ok { s with stack := .vBigint (NistEC.beToInt clampedPk 1 nc.coordBytes) :: rest' } := by
    intro s rest' hS
    rw [hB.rev_eq, Stack.Eval.runOps_append,
        runOps_reverseOps_valid nc.coordBytes hB.coordBytes_pos s xBytes rest' (Nat.le_of_eq hXSz.symm) hS]
    dsimp only
    rw [op_cat_zero_bin2num_ok _ _ _ rfl]
    have hExtEq : xBytes.extract 0 nc.coordBytes = clampedPk.extract 1 (1 + nc.coordBytes) := by
      apply byteArray_eq_of_toList_eq
      show ((clampedPk.extract 1 clampedPk.size).extract 0 nc.coordBytes).toList = _
      rw [ba_toList_extract, ba_toList_extract, ba_toList_extract]
      simp only [Nat.sub_zero, List.drop_zero, List.take_take, Nat.add_sub_cancel_left]
      have hMin : min nc.coordBytes (clampedPk.size - 1) = nc.coordBytes := by omega
      rw [hMin]
    rw [hExtEq, decodeMinimalLE_rev_zero_eq_beToInt clampedPk 1 nc.coordBytes (by omega)]
  have ⟨h9, n9⟩ := trackerRunS_rawBlock_un (prod := "_dk_x") h8 n8 (hXConv _ _ rfl)
  -- 6. copyToTop "_dk_x" "_dk_x_save" (d = 0), copyToTop "_dk_x" "_dk_x_c1" (d = 1)
  have ⟨h10, n10⟩ := trackerRunS_copyToTop_at (name := "_dk_x") (newName := "_dk_x_save") (d := 0)
    h9 (by rw [n9]; rfl) rfl
  rw [n9] at n10
  have ⟨h11, n11⟩ := trackerRunS_copyToTop_at (name := "_dk_x") (newName := "_dk_x_c1") (d := 1)
    h10 (by rw [n10]; rfl) rfl
  rw [n10] at n11
  -- 7. y² = x³ - 3x + b mod p
  have ⟨h12, n12⟩ := trackerRunS_cFieldSqr (aName := "_dk_x") (resultName := "_dk_x2") (d := 2)
    hP h11 (by rw [n11]; rfl) rfl (by decide)
  rw [n11] at n12; simp only [List.eraseIdx] at h12 n12
  have ⟨h13, n13⟩ := trackerRunS_cFieldMul (aName := "_dk_x2") (bName := "_dk_x_c1") (resultName := "_dk_x3")
    (da := 0) (db := 1) hP rfl rfl h12 (by rw [n12]; rfl) rfl (by rw [n12]; rfl) rfl (by omega)
  rw [n12] at n13; simp only [List.eraseIdx, Nat.reduceSub] at h13 n13
  have ⟨h14, n14⟩ := trackerRunS_copyToTop_at (name := "_dk_x_save") (newName := "_dk_x_for_3") (d := 1)
    h13 (by rw [n13]; rfl) rfl
  rw [n13] at n14
  have ⟨h15, n15⟩ := trackerRunS_cFieldMulConstNe2 (aName := "_dk_x_for_3") (cv := 3) (resultName := "_dk_3x") (d := 0)
    hP (by decide) h14 (by rw [n14]; rfl) rfl
  rw [n14] at n15; simp only [List.eraseIdx] at h15 n15
  have ⟨h16, n16⟩ := trackerRunS_cFieldSub (aName := "_dk_x3") (bName := "_dk_3x") (resultName := "_dk_x3m3x")
    (da := 1) (db := 1) hP h15 (by rw [n15]; rfl) rfl (by rw [n15]; rfl) rfl (by omega)
  rw [n15] at n16; simp only [List.eraseIdx, Nat.reduceSub] at h16 n16
  have h17 := trackerRunS_pushInt "_dk_b" nc.b h16; have n17 := tracker_nm_pushInt "_dk_b" nc.b n16
  have ⟨h18, n18⟩ := trackerRunS_cFieldAdd (aName := "_dk_x3m3x") (bName := "_dk_b") (resultName := "_dk_y2")
    (da := 1) (db := 1) hP h17 (by rw [n17]; rfl) rfl (by rw [n17]; rfl) rfl (by omega)
  rw [n17] at n18; simp only [List.eraseIdx, Nat.reduceSub] at h18 n18
  -- 8. copyToTop "_dk_y2" "_dk_y2_keep" (d = 0), cFieldPow "_dk_y2" nc.sqrtExp "_dk_y_cand"
  have ⟨h19, n19⟩ := trackerRunS_copyToTop_at (name := "_dk_y2") (newName := "_dk_y2_keep") (d := 0)
    h18 (by rw [n18]; rfl) rfl
  rw [n18] at n19
  have ⟨h20, n20⟩ := trackerRunS_cFieldPowSqrt (baseName := "_dk_y2") (resultName := "_dk_y_cand") (d := 1)
    hB (by decide) h19 (by rw [n19]; rfl) rfl
  rw [n19] at n20; simp only [List.eraseIdx] at h20 n20
  -- 9. copyToTop "_dk_y_cand" "_dk_y_check" (d = 0), mod 2, fromAlt "_dk_parity"
  have ⟨h21, n21⟩ := trackerRunS_copyToTop_at (name := "_dk_y_cand") (newName := "_dk_y_check") (d := 0)
    h20 (by rw [n20]; rfl) rfl
  rw [n20] at n21
  have hSqrtBounds := powBitsLoop_bounds hB.fieldP_pos
    (NistEC.addP c.fieldP
      (NistEC.subP c.fieldP
        (NistEC.mulP c.fieldP (NistEC.mulP c.fieldP (NistEC.beToInt clampedPk 1 nc.coordBytes) (NistEC.beToInt clampedPk 1 nc.coordBytes)) (NistEC.beToInt clampedPk 1 nc.coordBytes))
        (NistEC.mulP c.fieldP (NistEC.beToInt clampedPk 1 nc.coordBytes) 3))
      nc.b)
    nc.sqrtExp nc.sqrtIterCount
    (NistEC.addP c.fieldP
      (NistEC.subP c.fieldP
        (NistEC.mulP c.fieldP (NistEC.mulP c.fieldP (NistEC.beToInt clampedPk 1 nc.coordBytes) (NistEC.beToInt clampedPk 1 nc.coordBytes)) (NistEC.beToInt clampedPk 1 nc.coordBytes))
        (NistEC.mulP c.fieldP (NistEC.beToInt clampedPk 1 nc.coordBytes) 3))
      nc.b)
    hB.sqrtIter_pos
  have hSqrtNN : 0 ≤ NistEC.fSqrt nc
      (NistEC.addP c.fieldP
        (NistEC.subP c.fieldP
          (NistEC.mulP c.fieldP (NistEC.mulP c.fieldP (NistEC.beToInt clampedPk 1 nc.coordBytes) (NistEC.beToInt clampedPk 1 nc.coordBytes)) (NistEC.beToInt clampedPk 1 nc.coordBytes))
          (NistEC.mulP c.fieldP (NistEC.beToInt clampedPk 1 nc.coordBytes) 3))
        nc.b) := hSqrtBounds.1
  have ⟨h22, n22⟩ := trackerRunS_rawBlock_un (prod := "_dk_y_par")
    (extras := [.push (.bigint 2), .opcode "OP_MOD"])
    (vOut := .vBigint (NistEC.fSqrt nc
      (NistEC.addP c.fieldP
        (NistEC.subP c.fieldP
          (NistEC.mulP c.fieldP (NistEC.mulP c.fieldP (NistEC.beToInt clampedPk 1 nc.coordBytes) (NistEC.beToInt clampedPk 1 nc.coordBytes)) (NistEC.beToInt clampedPk 1 nc.coordBytes))
          (NistEC.mulP c.fieldP (NistEC.beToInt clampedPk 1 nc.coordBytes) 3))
        nc.b) % 2)) h21 n21
    (by simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, asNum?, asInt?,
              Int.tmod_eq_emod_of_nonneg hSqrtNN])
  have h23 := trackerRunS_fromAlt "_dk_parity" h22; have n23 := tracker_nm_fromAlt "_dk_parity" n22
  -- 10. toTop "_dk_y_par" (d = 1), toTop "_dk_parity" (d = 1), OP_EQUAL → _dk_match
  have ⟨h24, n24⟩ := trackerRunS_toTop (name := "_dk_y_par") (d := 1) h23 (by rw [n23]; rfl) rfl
  rw [n23] at n24; simp only [List.eraseIdx] at h24 n24
  have ⟨h25, n25⟩ := trackerRunS_toTop (name := "_dk_parity") (d := 1) h24 (by rw [n24]; rfl) rfl
  rw [n24] at n25; simp only [List.eraseIdx] at h25 n25
  have ⟨h26, n26⟩ := trackerRunS_rawBlock_bin (prod := "_dk_match") h25 n25 (op_equal_int_ok _ _ _ _ rfl)
  -- 11. copyToTop "_dk_y_cand" "_dk_y_for_neg" (d = 1), cPushFieldP "_dk_pfn", toTop "_dk_y_for_neg" (d = 1), OP_SUB → _dk_neg_y
  have ⟨h27, n27⟩ := trackerRunS_copyToTop_at (name := "_dk_y_cand") (newName := "_dk_y_for_neg") (d := 1)
    h26 (by rw [n26]; rfl) rfl
  rw [n26] at n27
  have h28 := trackerRunS_pushInt "_dk_pfn" c.fieldP h27; have n28 := tracker_nm_pushInt "_dk_pfn" c.fieldP n27
  have ⟨h29, n29⟩ := trackerRunS_toTop (name := "_dk_y_for_neg") (d := 1) h28 (by rw [n28]; rfl) rfl
  rw [n28] at n29; simp only [List.eraseIdx] at h29 n29
  have ⟨h30, n30⟩ := trackerRunS_rawBlock_bin (prod := "_dk_neg_y") h29 n29 (op_sub_int_ok _ _ _ _ rfl)
  -- 12. toTop "_dk_match" (d = 1)
  have ⟨h31, n31⟩ := trackerRunS_toTop (name := "_dk_match") (d := 1) h30 (by rw [n30]; rfl) rfl
  rw [n30] at n31; simp only [List.eraseIdx] at h31 n31
  -- 13. OP_IF [OP_DROP] ELSE [OP_NIP] + eraseRight / renameRight
  have ⟨hIf, nIf⟩ := trackerRunS_if_drop_nip_dk h31 n31
  have hQyIf : ∀ (cond : Bool) (a b : Int),
      (if cond then Value.vBigint a else Value.vBigint b) = Value.vBigint (if cond then a else b) := by
    intro cond a b; cases cond <;> rfl
  rw [hQyIf] at hIf
  -- 14. valid = (qy² == y²) AND (qx < p) AND pfxOk
  have ⟨h32, n32⟩ := trackerRunS_copyToTop_at (name := "_qy") (newName := "_dk_y_sq_in") (d := 0)
    hIf (by rw [nIf]; rfl) rfl
  rw [nIf] at n32
  have ⟨h33, n33⟩ := trackerRunS_cFieldSqr (aName := "_dk_y_sq_in") (resultName := "_dk_y_sq") (d := 0)
    hP h32 (by rw [n32]; rfl) rfl (by decide)
  rw [n32] at n33; simp only [List.eraseIdx] at h33 n33
  have ⟨h34, n34⟩ := trackerRunS_toTop (name := "_dk_y_sq") (d := 0) h33 (by rw [n33]; rfl) rfl
  rw [n33] at n34; simp only [List.eraseIdx] at h34 n34
  have ⟨h35, n35⟩ := trackerRunS_toTop (name := "_dk_y2_keep") (d := 2) h34 (by rw [n34]; rfl) rfl
  rw [n34] at n35; simp only [List.eraseIdx] at h35 n35
  have ⟨h36, n36⟩ := trackerRunS_rawBlock_bin (prod := "_dk_res_ok") h35 n35 (op_numequal_ok _ _ _ _ rfl)
  have ⟨h37, n37⟩ := trackerRunS_copyToTop_at (name := "_qx") (newName := "_dk_x_lt") (d := 2)
    h36 (by rw [n36]; rfl) rfl
  rw [n36] at n37
  have h38 := trackerRunS_pushInt "_dk_p_lt" c.fieldP h37; have n38 := tracker_nm_pushInt "_dk_p_lt" c.fieldP n37
  have ⟨h39, n39⟩ := trackerRunS_rawBlock_bin (prod := "_dk_x_ok") h38 n38 (op_lessthan_int_ok _ _ _ _ rfl)
  have ⟨h40, n40⟩ := trackerRunS_toTop (name := "_dk_res_ok") (d := 1) h39 (by rw [n39]; rfl) rfl
  rw [n39] at n40; simp only [List.eraseIdx] at h40 n40
  have ⟨h41, n41⟩ := trackerRunS_toTop (name := "_dk_x_ok") (d := 1) h40 (by rw [n40]; rfl) rfl
  rw [n40] at n41; simp only [List.eraseIdx] at h41 n41
  have ⟨h42, n42⟩ := trackerRunS_rawBlock_bin (prod := "_dk_curve_ok") h41 n41 (op_booland_ok _ _ _ _ rfl)
  have ⟨h43, n43⟩ := trackerRunS_toTop (name := "_dk_pfx_ok") (d := 3) h42 (by rw [n42]; rfl) rfl
  rw [n42] at n43; simp only [List.eraseIdx] at h43 n43
  have ⟨h44, n44⟩ := trackerRunS_rawBlock_bin (prod := "_dk_valid") h43 n43 (op_booland_ok _ _ _ _ rfl)
  refine ⟨_, ?_, ?_, ⟨h44.1, ?_⟩, n44⟩
  · have hSL := hSqrtBounds.1
    have hSU := hSqrtBounds.2
    have hPLt := hB.fieldP_lt
    have hPEq := hB.fieldP_eq
    dsimp only [NistEC.fSqrt] at hSL hSU ⊢
    split
    · exact ⟨hSL, Int.lt_trans hSU hPLt⟩
    · exact ⟨by omega, by omega⟩
  · intro hVal
    simp only [hRead0, Bool.and_eq_true, decide_eq_true_eq] at hVal
    have hPar := tmod2_decode_2_or_3 b0 hVal.2
    simp only [NistEC.fAdd, NistEC.fSub, NistEC.fMul, addP, subP, mulP, hB.fieldP_eq, hRead0, hPar]
  · rw [h44.2]
    simp only [NistEC.fAdd, NistEC.fSub, NistEC.fMul, addP, subP, mulP, hB.fieldP_eq, hRead0]
    by_cases hPfx : b0.toNat = 2 ∨ b0.toNat = 3
    · have hPar := tmod2_decode_2_or_3 b0 hPfx
      simp only [hPfx, decide_true, Bool.and_true, hPar]
    · simp only [hPfx, decide_false, Bool.and_false]

set_option maxHeartbeats 400000 in
/-- Operational simulation of `cEmitVerifyECDSAOps` when `(ANF.Eval.Crypto.sha256 msg).size ≥ 32`. -/
theorem runOps_cEmitVerifyECDSAOps_valid {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (s : StackState) (msg sig pk : ByteArray) (rest : List Value)
    (hSha : (ANF.Eval.Crypto.sha256 msg).size ≥ 32)
    (hStk : s.stack = .vBytes pk :: .vBytes sig :: .vBytes msg :: rest) :
    runOps (cEmitVerifyECDSAOps c g nc.b nc.sqrtExp nc.gx nc.gy) s =
      .ok { s with stack := .vBool (NistEC.cVerifyECDSA nc ANF.Eval.Crypto.sha256 sig pk msg) :: rest } := by
  unfold cEmitVerifyECDSAOps NistEC.cVerifyECDSA
  dsimp only
  have hN : 0 < g.n := by rw [hB.groupN_eq]; have := hB.groupN_pos; omega
  have hInit := trackerRunS_init [some "_msg", some "_sig", some "_pk"] s
    [.vBytes pk, .vBytes sig, .vBytes msg] rest rfl hStk
  have nInit : (Tracker.init [some "_msg", some "_sig", some "_pk"]).nm.toList.reverse =
      [some "_pk", some "_sig", some "_msg"] := rfl
  -- Step 0: length gates
  have ⟨h1, n1⟩ := trackerRunS_cEmitLengthGate (name := "_pk") (want := c.coordBytes + 1)
    (flagName := "_pk_len_ok") (d := 0) hInit (by rw [nInit]; rfl) rfl
  rw [nInit] at n1; simp only [List.eraseIdx] at h1 n1
  have ⟨h2, n2⟩ := trackerRunS_cEmitLengthGate (name := "_sig") (want := c.coordBytes * 2)
    (flagName := "_sig_len_ok") (d := 2) h1 (by rw [n1]; rfl) rfl
  rw [n1] at n2; simp only [List.eraseIdx] at h2 n2
  have ⟨h3, n3⟩ := trackerRunS_toTop (name := "_pk_len_ok") (d := 3) h2 (by rw [n2]; rfl) rfl
  rw [n2] at n3; simp only [List.eraseIdx] at h3 n3
  have ⟨h4, n4⟩ := trackerRunS_toTop (name := "_sig_len_ok") (d := 2) h3 (by rw [n3]; rfl) rfl
  rw [n3] at n4; simp only [List.eraseIdx] at h4 n4
  have ⟨h5, n5⟩ := trackerRunS_rawBlock_bin (prod := "_len_ok") h4 n4 (op_booland_ok _ _ _ _ rfl)
  -- Step 1: e = SHA-256(msg) as BE integer
  have ⟨h6, n6⟩ := trackerRunS_toTop (name := "_msg") (d := 3) h5 (by rw [n5]; rfl) rfl
  rw [n5] at n6; simp only [List.eraseIdx] at h6 n6
  have hEOps : ∀ s' rest', s'.stack = .vBytes msg :: rest' →
      runOps ([.opcode "OP_SHA256"] ++ emitReverse32Ops ++
              [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"]) s' =
        .ok { s' with stack := .vBigint (NistEC.beToInt (ANF.Eval.Crypto.sha256 msg) 0 32) :: rest' } := by
    intro s' rest' hS
    rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
    have hStep1 : runOps [.opcode "OP_SHA256"] s' =
        .ok { s' with stack := .vBytes (ANF.Eval.Crypto.sha256 msg) :: rest' } := by
      simp [runOps, stepNonIf, runOpcode, liftBytesNumUnary, StackState.pop?, StackState.push, asBytes?, asBytesNum?, hS]
    rw [hStep1]
    dsimp only
    rw [runOps_emitReverse32Ops_p256_valid _ (ANF.Eval.Crypto.sha256 msg) rest' hSha rfl]
    dsimp only
    rw [op_cat_zero_bin2num_ok _ _ _ rfl]
    rw [decodeMinimalLE_rev_zero_eq_beToInt (ANF.Eval.Crypto.sha256 msg) 0 32 (by omega)]
  have ⟨h7, n7⟩ := trackerRunS_rawBlock_un (prod := "_e") h6 n6 (hEOps _ _ rfl)
  -- Step 2: parse clamped sig into (r, s)
  have ⟨h8, n8⟩ := trackerRunS_toTop (name := "_sig") (d := 2) h7 (by rw [n7]; rfl) rfl
  rw [n7] at n8; simp only [List.eraseIdx] at h8 n8
  let clampedSig := NistEC.clampBytes sig (c.coordBytes * 2)
  have hSigSz : clampedSig.size = nc.coordBytes * 2 := by
    show (NistEC.clampBytes sig (c.coordBytes * 2)).size = nc.coordBytes * 2
    rw [clampBytes_size, hB.coordBytes_eq]
  let rBytes := clampedSig.extract 0 nc.coordBytes
  let sBytes := clampedSig.extract nc.coordBytes clampedSig.size
  have hRSz : rBytes.size = nc.coordBytes := by
    show (clampedSig.extract 0 nc.coordBytes).size = nc.coordBytes
    rw [ba_size_extract clampedSig 0 nc.coordBytes (by omega) (by omega)]; omega
  have hSSz : sBytes.size = nc.coordBytes := by
    show (clampedSig.extract nc.coordBytes clampedSig.size).size = nc.coordBytes
    rw [ba_size_extract clampedSig nc.coordBytes clampedSig.size (Nat.le_refl _) (by omega)]; omega
  have ⟨hSplitSig, nSplitSig⟩ := trackerRunS_rawBlock_split2 (nL := "_r_bytes") (nR := "_s_bytes")
    (vL := .vBytes rBytes) (vR := .vBytes sBytes)
    (ops := [.push (.bigint (Int.ofNat c.coordBytes)), .opcode "OP_SPLIT"]) h8 n8 (by
      intro s' rest' hS
      rw [hB.coordBytes_eq] at hS ⊢
      have hNN : ¬ ((nc.coordBytes : Int) < 0) := by omega
      have hNotLt : ¬ ((NistEC.clampBytes sig (nc.coordBytes * 2)).size < nc.coordBytes) := by
        rw [clampBytes_size]; omega
      simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
        asBytes?, asBytesNum?, asNonNegativeNatNum?, asNum?, asInt?, hS, hNN, hNotLt,
        rBytes, sBytes, clampedSig, hB.coordBytes_eq])
  -- Convert _r_bytes → _r and _s_bytes → _s
  have hConvOk : ∀ (bs : ByteArray) (off : Nat),
      bs = clampedSig.extract off (off + nc.coordBytes) →
      off + nc.coordBytes ≤ clampedSig.size →
      bs.size = nc.coordBytes →
      ∀ s' rest', s'.stack = .vBytes bs :: rest' →
        runOps (c.reverseBytes ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"]) s' =
          .ok { s' with stack := .vBigint (NistEC.beToInt clampedSig off nc.coordBytes) :: rest' } := by
    intro bs off hEq hLe hBSz s' rest' hS
    rw [hB.rev_eq, Stack.Eval.runOps_append,
        runOps_reverseOps_valid nc.coordBytes hB.coordBytes_pos s' bs rest' (Nat.le_of_eq hBSz.symm) hS]
    dsimp only
    rw [op_cat_zero_bin2num_ok _ _ _ rfl]
    have hExtEq : bs.extract 0 nc.coordBytes = clampedSig.extract off (off + nc.coordBytes) := by
      rw [hEq]
      apply byteArray_eq_of_toList_eq
      simp only [ba_toList_extract, Nat.sub_zero, List.drop_zero, List.take_take]
      have hMin : min nc.coordBytes (off + nc.coordBytes - off) = nc.coordBytes := by omega
      rw [hMin]
      congr 1; omega
    rw [hExtEq, decodeMinimalLE_rev_zero_eq_beToInt clampedSig off nc.coordBytes hLe]
  have ⟨h9, n9⟩ := trackerRunS_toTop (name := "_r_bytes") (d := 1) hSplitSig (by rw [nSplitSig]; rfl) rfl
  rw [nSplitSig] at n9; simp only [List.eraseIdx] at h9 n9
  have ⟨h10, n10⟩ := trackerRunS_rawBlock_un (prod := "_r") h9 n9
    (hConvOk rBytes 0 (by simp [rBytes]) (by omega) hRSz _ _ rfl)
  have ⟨h11, n11⟩ := trackerRunS_toTop (name := "_s_bytes") (d := 1) h10 (by rw [n10]; rfl) rfl
  rw [n10] at n11; simp only [List.eraseIdx] at h11 n11
  have hSEq : sBytes = clampedSig.extract nc.coordBytes (nc.coordBytes + nc.coordBytes) := by
    show clampedSig.extract nc.coordBytes clampedSig.size = _
    congr 1; omega
  have ⟨h12, n12⟩ := trackerRunS_rawBlock_un (prod := "_s") h11 n11
    (hConvOk sBytes nc.coordBytes hSEq (by omega) hSSz _ _ rfl)
  -- Step 2b: cEmitSigRangeGate
  have ⟨h13, n13⟩ := trackerRunS_cEmitSigRangeGate (g := g) (dr := 1) (ds := 0)
    h12 (by rw [n12]; rfl) rfl (by rw [n12]; rfl) rfl
  rw [n12] at n13
  -- Step 3: decompressPubKey
  have hPkClampedSz : (NistEC.clampBytes pk (c.coordBytes + 1)).size = nc.coordBytes + 1 := by
    rw [clampBytes_size, hB.coordBytes_eq]
  have ⟨qy', ⟨hQyLo', hQyHi'⟩, hQyEq, h14, n14⟩ := trackerRunS_decompressPubKey hB hPkClampedSz h13 n13
  -- Collapse _len_ok, _range_ok, _dk_valid into _input_ok
  have ⟨h15, n15⟩ := trackerRunS_toTop (name := "_len_ok") (d := 7) h14 (by rw [n14]; rfl) rfl
  rw [n14] at n15; simp only [List.eraseIdx] at h15 n15
  have ⟨h16, n16⟩ := trackerRunS_toTop (name := "_range_ok") (d := 4) h15 (by rw [n15]; rfl) rfl
  rw [n15] at n16; simp only [List.eraseIdx] at h16 n16
  have ⟨h17, n17⟩ := trackerRunS_rawBlock_bin (prod := "_arg_ok") h16 n16 (op_booland_ok _ _ _ _ rfl)
  have ⟨h18, n18⟩ := trackerRunS_toTop (name := "_dk_valid") (d := 1) h17 (by rw [n17]; rfl) rfl
  rw [n17] at n18; simp only [List.eraseIdx] at h18 n18
  have ⟨h19, n19⟩ := trackerRunS_rawBlock_bin (prod := "_input_ok") h18 n18 (op_booland_ok _ _ _ _ rfl)
  -- Step 4: w = s^{-1} mod n
  have ⟨h20, n20⟩ := trackerRunS_cGroupInv (aName := "_s") (resultName := "_w") (d := 3)
    hB (by decide) h19 (by rw [n19]; rfl) rfl
  rw [n19] at n20; simp only [List.eraseIdx] at h20 n20
  -- Step 5: u1 = e * w mod n
  have ⟨h21, n21⟩ := trackerRunS_copyToTop_at (name := "_w") (newName := "_w_c1") (d := 0)
    h20 (by rw [n20]; rfl) rfl
  rw [n20] at n21
  have ⟨h22, n22⟩ := trackerRunS_cGroupMul (aName := "_e") (bName := "_w_c1") (resultName := "_u1")
    (da := 6) (db := 1) hN h21 (by rw [n21]; rfl) rfl (by rw [n21]; rfl) rfl (by omega)
  rw [n21] at n22; simp only [List.eraseIdx, Nat.reduceSub] at h22 n22
  -- Step 6: u2 = r * w mod n
  have ⟨h23, n23⟩ := trackerRunS_copyToTop_at (name := "_r") (newName := "_r_save") (d := 5)
    h22 (by rw [n22]; rfl) rfl
  rw [n22] at n23
  have ⟨h24, n24⟩ := trackerRunS_cGroupMul (aName := "_r") (bName := "_w") (resultName := "_u2")
    (da := 6) (db := 3) hN h23 (by rw [n23]; rfl) rfl (by rw [n23]; rfl) rfl (by omega)
  rw [n23] at n24; simp only [List.eraseIdx, Nat.reduceSub] at h24 n24
  -- Step 7: push _G, toTop _u1, stash _input_ok, _r_save, _u2, _qy, _qx on alt
  let gPoint : ByteArray := bigintToBytes nc.gx c.coordBytes ++ bigintToBytes nc.gy c.coordBytes
  have h25 := trackerRunS_pushBytes "_G" gPoint h24; have n25 := tracker_nm_pushBytes "_G" gPoint n24
  have ⟨h26, n26⟩ := trackerRunS_toTop (name := "_u1") (d := 3) h25 (by rw [n25]; rfl) rfl
  rw [n25] at n26; simp only [List.eraseIdx] at h26 n26
  have ⟨h27, n27⟩ := trackerRunS_toTop (name := "_input_ok") (d := 4) h26 (by rw [n26]; rfl) rfl
  rw [n26] at n27; simp only [List.eraseIdx] at h27 n27
  have h28 := trackerRunS_toAlt h27; have n28 := tracker_nm_toAlt n27
  have ⟨h29, n29⟩ := trackerRunS_toTop (name := "_r_save") (d := 3) h28 (by rw [n28]; rfl) rfl
  rw [n28] at n29; simp only [List.eraseIdx] at h29 n29
  have h30 := trackerRunS_toAlt h29; have n30 := tracker_nm_toAlt n29
  have ⟨h31, n31⟩ := trackerRunS_toTop (name := "_u2") (d := 2) h30 (by rw [n30]; rfl) rfl
  rw [n30] at n31; simp only [List.eraseIdx] at h31 n31
  have h32 := trackerRunS_toAlt h31; have n32 := tracker_nm_toAlt n31
  have ⟨h33, n33⟩ := trackerRunS_toTop (name := "_qy") (d := 2) h32 (by rw [n32]; rfl) rfl
  rw [n32] at n33; simp only [List.eraseIdx] at h33 n33
  have h34 := trackerRunS_toAlt h33; have n34 := tracker_nm_toAlt n33
  have ⟨h35, n35⟩ := trackerRunS_toTop (name := "_qx") (d := 2) h34 (by rw [n34]; rfl) rfl
  rw [n34] at n35; simp only [List.eraseIdx] at h35 n35
  have h36 := trackerRunS_toAlt h35; have n36 := tracker_nm_toAlt n35
  -- Splice mul1Ops on [u1, gPoint]
  have hGPtSz : gPoint.size = 2 * nc.coordBytes := by
    show (bigintToBytes nc.gx c.coordBytes ++ bigintToBytes nc.gy c.coordBytes).size = 2 * nc.coordBytes
    rw [hB.coordBytes_eq]; exact hB.gPoint_size
  have ⟨h37, n37⟩ := trackerRunS_splice_mul (resName := "_R1_point") hB hGPtSz h36 n36
  have hMul1Eq : NistEC.cMul nc gPoint (NistEC.mulP g.n (NistEC.beToInt (ANF.Eval.Crypto.sha256 msg) 0 32) (NistEC.gInv nc (NistEC.beToInt clampedSig nc.coordBytes nc.coordBytes))) =
      let (r1x, r1y) := NistEC.cMulCoords nc nc.gx nc.gy (NistEC.mulP nc.n (NistEC.beToInt (ANF.Eval.Crypto.sha256 msg) 0 32) (NistEC.gInv nc (NistEC.beToInt clampedSig nc.coordBytes nc.coordBytes)))
      NistEC.intToBE r1x nc.coordBytes ++ NistEC.intToBE r1y nc.coordBytes := by
    unfold NistEC.cMul
    have hGx : NistEC.beToInt gPoint 0 nc.coordBytes = nc.gx := by
      show NistEC.beToInt (bigintToBytes nc.gx c.coordBytes ++ bigintToBytes nc.gy c.coordBytes) 0 nc.coordBytes = nc.gx
      rw [hB.coordBytes_eq]; exact hB.gPoint_x
    have hGy : NistEC.beToInt gPoint nc.coordBytes nc.coordBytes = nc.gy := by
      show NistEC.beToInt (bigintToBytes nc.gx c.coordBytes ++ bigintToBytes nc.gy c.coordBytes) nc.coordBytes nc.coordBytes = nc.gy
      rw [hB.coordBytes_eq]; exact hB.gPoint_y
    rw [hGx, hGy, hB.groupN_eq]
  rw [hMul1Eq] at h37
  -- Restore qx, qy, u2; stash R1 on alt
  have h38 := trackerRunS_fromAlt "_qx" h37; have n38 := tracker_nm_fromAlt "_qx" n37
  have h39 := trackerRunS_fromAlt "_qy" h38; have n39 := tracker_nm_fromAlt "_qy" n38
  have h40 := trackerRunS_fromAlt "_u2" h39; have n40 := tracker_nm_fromAlt "_u2" n39
  have ⟨h41, n41⟩ := trackerRunS_toTop (name := "_R1_point") (d := 3) h40 (by rw [n40]; rfl) rfl
  rw [n40] at n41; simp only [List.eraseIdx] at h41 n41
  have h42 := trackerRunS_toAlt h41; have n42 := tracker_nm_toAlt n41
  -- Compose Q = (qx, qy')
  have ⟨⟨hQxLo, hQxHi⟩, _⟩ :=
    decompressPubKeySpec_bounds hB.fieldP_pos hB.fieldP_lt hB.sqrtIter_pos (NistEC.clampBytes pk (c.coordBytes + 1))
  have ⟨h43, n43⟩ := trackerRunS_cComposePoint (xName := "_qx") (yName := "_qy") (resultName := "_Q_point")
    (dx := 2) (dy := 2) hB hQxLo hQxHi hQyLo' hQyHi'
    h42 (by rw [n42]; rfl) rfl (by rw [n42]; rfl) rfl (by omega)
  rw [n42] at n43; simp only [List.eraseIdx, Nat.reduceSub] at h43 n43
  have ⟨h44, n44⟩ := trackerRunS_toTop (name := "_u2") (d := 1) h43 (by rw [n43]; rfl) rfl
  rw [n43] at n44; simp only [List.eraseIdx] at h44 n44
  -- Splice mul2Ops on [u2, Q_point]
  let dkRes := NistEC.decompressPubKeySpec nc (NistEC.clampBytes pk (c.coordBytes + 1))
  let qPt : ByteArray := NistEC.intToBE dkRes.1 nc.coordBytes ++ NistEC.intToBE qy' nc.coordBytes
  have hQPtSz : qPt.size = 2 * nc.coordBytes := by
    rw [ByteArray.size_append, intToBE_size, intToBE_size]; omega
  have ⟨h45, n45⟩ := trackerRunS_splice_mul (resName := "_R2_point") hB hQPtSz h44 n44
  have hMul2Eq : NistEC.cMul nc qPt (NistEC.mulP g.n (NistEC.beToInt clampedSig 0 nc.coordBytes) (NistEC.gInv nc (NistEC.beToInt clampedSig nc.coordBytes nc.coordBytes))) =
      let (r2x, r2y) := NistEC.cMulCoords nc dkRes.1 qy' (NistEC.mulP nc.n (NistEC.beToInt clampedSig 0 nc.coordBytes) (NistEC.gInv nc (NistEC.beToInt clampedSig nc.coordBytes nc.coordBytes)))
      NistEC.intToBE r2x nc.coordBytes ++ NistEC.intToBE r2y nc.coordBytes := by
    unfold NistEC.cMul
    have hQx : NistEC.beToInt qPt 0 nc.coordBytes = dkRes.1 := by
      rw [beToInt_append_left _ _ nc.coordBytes (intToBE_size _ _)]
      exact beToInt_intToBE_of_lt nc.coordBytes dkRes.1 hQxLo hQxHi
    have hQy : NistEC.beToInt qPt nc.coordBytes nc.coordBytes = qy' := by
      rw [beToInt_append_right _ _ nc.coordBytes (intToBE_size _ _) (intToBE_size _ _)]
      exact beToInt_intToBE_of_lt nc.coordBytes qy' hQyLo' hQyHi'
    rw [hQx, hQy, hB.groupN_eq]
  rw [hMul2Eq] at h45
  -- Restore R1, swap, decompose both, rename to (px, py, qx, qy)
  have h46 := trackerRunS_fromAlt "_R1_point" h45; have n46 := tracker_nm_fromAlt "_R1_point" n45
  have h47 := trackerRunS_swap h46; have n47 := tracker_nm_swap n46
  let r1Coords := NistEC.cMulCoords nc nc.gx nc.gy (NistEC.mulP nc.n (NistEC.beToInt (ANF.Eval.Crypto.sha256 msg) 0 32) (NistEC.gInv nc (NistEC.beToInt clampedSig nc.coordBytes nc.coordBytes)))
  let r1Pt : ByteArray := NistEC.intToBE r1Coords.1 nc.coordBytes ++ NistEC.intToBE r1Coords.2 nc.coordBytes
  let r2Coords := NistEC.cMulCoords nc dkRes.1 qy' (NistEC.mulP nc.n (NistEC.beToInt clampedSig 0 nc.coordBytes) (NistEC.gInv nc (NistEC.beToInt clampedSig nc.coordBytes nc.coordBytes)))
  let r2Pt : ByteArray := NistEC.intToBE r2Coords.1 nc.coordBytes ++ NistEC.intToBE r2Coords.2 nc.coordBytes
  have hR1Sz : r1Pt.size = 2 * nc.coordBytes := by
    rw [ByteArray.size_append, intToBE_size, intToBE_size]; omega
  have hR2Sz : r2Pt.size = 2 * nc.coordBytes := by
    rw [ByteArray.size_append, intToBE_size, intToBE_size]; omega
  have ⟨h48, n48⟩ := trackerRunS_cDecomposePoint_valid (pointName := "_R1_point") (xName := "_rpx") (yName := "_rpy")
    (d := 1) hB hR1Sz (by decide) h47 (by rw [n47]; rfl) rfl
  rw [n47] at n48; simp only [List.eraseIdx] at h48 n48
  have ⟨h49, n49⟩ := trackerRunS_cDecomposePoint_valid (pointName := "_R2_point") (xName := "_rqx") (yName := "_rqy")
    (d := 2) hB hR2Sz (by decide) h48 (by rw [n48]; rfl) rfl
  rw [n48] at n49; simp only [List.eraseIdx] at h49 n49
  -- Simplify beToInt on r1Pt and r2Pt back to r1Coords / r2Coords
  have hMulCoordBounds : ∀ ax ay k,
      let (rx, ry) := NistEC.cMulCoords nc ax ay k
      (0 ≤ rx ∧ rx < (2 : Int) ^ (8 * nc.coordBytes)) ∧
      (0 ≤ ry ∧ ry < (2 : Int) ^ (8 * nc.coordBytes)) := by
    intro ax ay k
    unfold NistEC.cMulCoords NistEC.jacobianToAffine NistEC.fMul mulP
    dsimp only
    exact ⟨⟨(modP_bounds hB.fieldP_pos _).1, Int.lt_trans (modP_bounds hB.fieldP_pos _).2 hB.fieldP_lt⟩,
           ⟨(modP_bounds hB.fieldP_pos _).1, Int.lt_trans (modP_bounds hB.fieldP_pos _).2 hB.fieldP_lt⟩⟩
  have ⟨⟨hR1xLo, hR1xHi⟩, ⟨hR1yLo, hR1yHi⟩⟩ :=
    hMulCoordBounds nc.gx nc.gy (NistEC.mulP nc.n (NistEC.beToInt (ANF.Eval.Crypto.sha256 msg) 0 32) (NistEC.gInv nc (NistEC.beToInt clampedSig nc.coordBytes nc.coordBytes)))
  have ⟨⟨hR2xLo, hR2xHi⟩, ⟨hR2yLo, hR2yHi⟩⟩ :=
    hMulCoordBounds dkRes.1 qy' (NistEC.mulP nc.n (NistEC.beToInt clampedSig 0 nc.coordBytes) (NistEC.gInv nc (NistEC.beToInt clampedSig nc.coordBytes nc.coordBytes)))
  have hR1x : NistEC.beToInt r1Pt 0 nc.coordBytes = r1Coords.1 := by
    rw [beToInt_append_left _ _ nc.coordBytes (intToBE_size _ _)]
    exact beToInt_intToBE_of_lt nc.coordBytes r1Coords.1 hR1xLo hR1xHi
  have hR1y : NistEC.beToInt r1Pt nc.coordBytes nc.coordBytes = r1Coords.2 := by
    rw [beToInt_append_right _ _ nc.coordBytes (intToBE_size _ _) (intToBE_size _ _)]
    exact beToInt_intToBE_of_lt nc.coordBytes r1Coords.2 hR1yLo hR1yHi
  have hR2x : NistEC.beToInt r2Pt 0 nc.coordBytes = r2Coords.1 := by
    rw [beToInt_append_left _ _ nc.coordBytes (intToBE_size _ _)]
    exact beToInt_intToBE_of_lt nc.coordBytes r2Coords.1 hR2xLo hR2xHi
  have hR2y : NistEC.beToInt r2Pt nc.coordBytes nc.coordBytes = r2Coords.2 := by
    rw [beToInt_append_right _ _ nc.coordBytes (intToBE_size _ _) (intToBE_size _ _)]
    exact beToInt_intToBE_of_lt nc.coordBytes r2Coords.2 hR2yLo hR2yHi
  rw [hR1x, hR1y, hR2x, hR2y] at h49
  have ⟨hRen, nRen⟩ := trackerRunS_rename4_affine h49 n49
  -- cAffineAdd
  have ⟨h50, n50⟩ := trackerRunS_cAffineAdd (abortOnY0 := false) hB (fun h => Bool.noConfusion h) hRen nRen
  -- Drop ry, cGroupMod rx _rx_mod_n, fromAlt _r_save, fromAlt _input_ok, compare, BOOLAND
  have ⟨h51, n51⟩ := trackerRunS_toTop (name := "ry") (d := 0) h50 (by rw [n50]; rfl) rfl
  rw [n50] at n51; simp only [List.eraseIdx] at h51 n51
  have h52 := trackerRunS_drop h51; have n52 := tracker_nm_drop n51
  have ⟨h53, n53⟩ := trackerRunS_cGroupMod (aName := "rx") (resultName := "_rx_mod_n") (d := 0)
    hN h52 (by rw [n52]; rfl) rfl
  rw [n52] at n53; simp only [List.eraseIdx] at h53 n53
  have h54 := trackerRunS_fromAlt "_r_save" h53; have n54 := tracker_nm_fromAlt "_r_save" n53
  have h55 := trackerRunS_fromAlt "_input_ok" h54; have n55 := tracker_nm_fromAlt "_input_ok" n54
  have ⟨h56, n56⟩ := trackerRunS_toTop (name := "_rx_mod_n") (d := 2) h55 (by rw [n55]; rfl) rfl
  rw [n55] at n56; simp only [List.eraseIdx] at h56 n56
  have ⟨h57, n57⟩ := trackerRunS_toTop (name := "_r_save") (d := 2) h56 (by rw [n56]; rfl) rfl
  rw [n56] at n57; simp only [List.eraseIdx] at h57 n57
  have ⟨h58, n58⟩ := trackerRunS_rawBlock_bin (prod := "_sig_ok") h57 n57 (op_equal_int_ok _ _ _ _ rfl)
  have ⟨h59, n59⟩ := trackerRunS_toTop (name := "_input_ok") (d := 1) h58 (by rw [n58]; rfl) rfl
  rw [n58] at n59; simp only [List.eraseIdx] at h59 n59
  have ⟨h60, n60⟩ := trackerRunS_toTop (name := "_sig_ok") (d := 1) h59 (by rw [n59]; rfl) rfl
  rw [n59] at n60; simp only [List.eraseIdx] at h60 n60
  have ⟨h61, _⟩ := trackerRunS_rawBlock_bin (prod := "_result") h60 n60 (op_booland_ok _ _ _ _ rfl)
  have hTwoK : nc.coordBytes * 2 = 2 * nc.coordBytes := by omega
  rw [h61.2]
  simp only [List.cons_append, List.nil_append, clampedSig, dkRes, r1Coords, r2Coords,
    hB.coordBytes_eq, hTwoK, hB.groupN_eq, NistEC.mulP]
  rcases hSpec : NistEC.decompressPubKeySpec nc (NistEC.clampBytes pk (nc.coordBytes + 1)) with ⟨qxS, qyS, dkS⟩
  dsimp only
  cases dkS
  · simp only [Bool.and_false, Bool.false_and]
  · have hEqQy : qy' = qyS := by
      rw [hB.coordBytes_eq, hSpec] at hQyEq
      exact hQyEq rfl
    rw [hEqQy]
    rfl

/-! ## Section 6: Monotonicity (`OpsPrefix`), Aborts, `noFlatIfTokens`, & All 14 Public Theorems -/

/-! ### Tracker `OpsPrefix` monotonicity -/

private def OpsPrefix (t1 t2 : Tracker) : Prop :=
  ∃ suf, t2.ops.toList = t1.ops.toList ++ suf

private theorem opsPrefix_refl (t : Tracker) : OpsPrefix t t :=
  ⟨[], by simp⟩

private theorem opsPrefix_trans {t1 t2 t3 : Tracker}
    (h1 : OpsPrefix t1 t2) (h2 : OpsPrefix t2 t3) : OpsPrefix t1 t3 := by
  obtain ⟨s1, hs1⟩ := h1
  obtain ⟨s2, hs2⟩ := h2
  exact ⟨s1 ++ s2, by rw [hs2, hs1, List.append_assoc]⟩

private theorem opsPrefix_abort {t1 t2 : Tracker} {s : StackState}
    (hP : OpsPrefix t1 t2) (hErr : ∃ e, runOps t1.ops.toList s = .error e) :
    ∃ e, runOps t2.ops.toList s = .error e := by
  obtain ⟨suf, hSuf⟩ := hP
  obtain ⟨e, hE⟩ := hErr
  exact ⟨e, by rw [hSuf, Stack.Eval.runOps_append, hE]⟩

private theorem opsPrefix_withNm {t0 t : Tracker} (nm' : Array (Option String))
    (h : OpsPrefix t0 t) : OpsPrefix t0 { t with nm := nm' } := h

private theorem opsPrefix_pushOp {t0 t : Tracker} {nm' : Array (Option String)} (op : StackOp)
    (h : OpsPrefix t0 t) : OpsPrefix t0 { nm := nm', ops := t.ops.push op } :=
  opsPrefix_trans h ⟨[op], by simp [Array.toList_push]⟩

private theorem opsPrefix_appendOps {t0 t : Tracker} {nm' : Array (Option String)} (xs : List StackOp)
    (h : OpsPrefix t0 t) : OpsPrefix t0 { nm := nm', ops := t.ops ++ xs.toArray } :=
  opsPrefix_trans h ⟨xs, by simp [Array.toList_append]⟩

private theorem opsPrefix_pushInt {t0 t : Tracker} (n : String) (v : Int)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (t.pushInt n v) :=
  opsPrefix_trans h ⟨[.push (.bigint v)], by simp [Tracker.pushInt, Tracker.emit, Array.toList_push]⟩

private theorem opsPrefix_pushBytes {t0 t : Tracker} (n : String) (bs : ByteArray)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (t.pushBytes n bs) :=
  opsPrefix_trans h ⟨[.push (.bytes bs)], by simp [Tracker.pushBytes, Tracker.emit, Array.toList_push]⟩

private theorem opsPrefix_dup {t0 t : Tracker} (n : String)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (t.dup n) :=
  opsPrefix_trans h ⟨[.dup], by simp [Tracker.dup, Tracker.emit, Array.toList_push]⟩

private theorem opsPrefix_drop {t0 t : Tracker}
    (h : OpsPrefix t0 t) : OpsPrefix t0 t.drop :=
  opsPrefix_trans h ⟨[.drop], by simp [Tracker.drop, Tracker.emit, Array.toList_push]⟩

private theorem opsPrefix_over {t0 t : Tracker} (n : String)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (t.over n) :=
  opsPrefix_trans h ⟨[.over], by simp [Tracker.over, Tracker.emit, Array.toList_push]⟩

private theorem opsPrefix_swap {t0 t : Tracker}
    (h : OpsPrefix t0 t) : OpsPrefix t0 t.swap :=
  opsPrefix_trans h (by by_cases hs : 2 ≤ t.nm.size <;> exact ⟨[.swap], by simp [Tracker.swap, Tracker.emit, hs, Array.toList_push]⟩)

private theorem opsPrefix_rot {t0 t : Tracker}
    (h : OpsPrefix t0 t) : OpsPrefix t0 t.rot :=
  opsPrefix_trans h (by by_cases hs : 3 ≤ t.nm.size <;> exact ⟨[.rot], by simp [Tracker.rot, Tracker.emit, hs, Array.toList_push]⟩)

private theorem opsPrefix_rename {t0 t : Tracker} (n : String)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (t.rename n) :=
  opsPrefix_trans h (by by_cases hs : 0 < t.nm.size <;> exact ⟨[], by simp [Tracker.rename, hs]⟩)

private theorem opsPrefix_toAlt {t0 t : Tracker}
    (h : OpsPrefix t0 t) : OpsPrefix t0 t.toAlt :=
  opsPrefix_trans h ⟨[.opcode "OP_TOALTSTACK"], by simp [Tracker.toAlt, Tracker.emit, Array.toList_push]⟩

private theorem opsPrefix_fromAlt {t0 t : Tracker} (n : String)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (t.fromAlt n) :=
  opsPrefix_trans h ⟨[.opcode "OP_FROMALTSTACK"], by simp [Tracker.fromAlt, Tracker.emit, Array.toList_push]⟩

private theorem opsPrefix_rawBlock {t0 t : Tracker} (k : Nat) (p : Option String) (ops : List StackOp)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (t.rawBlock k p ops) :=
  opsPrefix_trans h ⟨ops, rawBlock_ops_toList t k p ops⟩

private theorem opsPrefix_pick {t0 t : Tracker} (d : Nat) (n : String)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (t.pick d n) := by
  cases d with
  | zero => exact opsPrefix_dup n h
  | succ d =>
    cases d with
    | zero => exact opsPrefix_over n h
    | succ d =>
        unfold Tracker.pick
        exact opsPrefix_trans h ⟨[.pickStruct (d + 2)], by simp [Tracker.emit, Array.toList_push]⟩

private theorem opsPrefix_roll {t0 t : Tracker} (d : Nat)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (t.roll d) := by
  cases d with
  | zero => exact h
  | succ d =>
    cases d with
    | zero => exact opsPrefix_swap h
    | succ d =>
      cases d with
      | zero => exact opsPrefix_rot h
      | succ d =>
          unfold Tracker.roll
          exact opsPrefix_trans h (by
            by_cases hs : d + 1 + 1 + 1 + 1 ≤ t.nm.size <;>
              exact ⟨[.roll (d + 3)], by simp [Tracker.emit, hs, Array.toList_push]⟩)

private theorem opsPrefix_copyToTop {t0 t : Tracker} (name newName : String)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (t.copyToTop name newName) :=
  opsPrefix_pick (t.findDepth name) newName h

private theorem opsPrefix_toTop {t0 t : Tracker} (name : String)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (t.toTop name) :=
  opsPrefix_roll (t.findDepth name) h

private theorem opsPrefix_cPushFieldP {t0 t : Tracker} (n : String) (c : P256P384.CurveParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cPushFieldP t n c) := opsPrefix_pushInt n c.fieldP h

private theorem opsPrefix_cPushGroupN {t0 t : Tracker} (n : String) (g : P256P384.GroupParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cPushGroupN t n g) := opsPrefix_pushInt n g.n h

private theorem opsPrefix_cFieldMod {t0 t : Tracker} (a r : String) (c : P256P384.CurveParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cFieldMod t a r c) := by
  unfold cFieldMod; dsimp only
  apply opsPrefix_rawBlock _ _ _
  apply opsPrefix_cPushFieldP _ _
  exact opsPrefix_toTop _ h

private theorem opsPrefix_cFieldAdd {t0 t : Tracker} (a b r : String) (c : P256P384.CurveParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cFieldAdd t a b r c) := by
  unfold cFieldAdd; dsimp only
  apply opsPrefix_cFieldMod _ _ _
  apply opsPrefix_rawBlock _ _ _
  apply opsPrefix_toTop _
  exact opsPrefix_toTop _ h

private theorem opsPrefix_cFieldSub {t0 t : Tracker} (a b r : String) (c : P256P384.CurveParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cFieldSub t a b r c) := by
  unfold cFieldSub; dsimp only
  apply opsPrefix_cFieldMod _ _ _
  apply opsPrefix_rawBlock _ _ _
  apply opsPrefix_toTop _
  exact opsPrefix_toTop _ h

private theorem opsPrefix_cFieldMul {t0 t : Tracker} (a b r : String) (c : P256P384.CurveParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cFieldMul t a b r c) := by
  unfold cFieldMul; dsimp only
  apply opsPrefix_cFieldMod _ _ _
  apply opsPrefix_rawBlock _ _ _
  apply opsPrefix_toTop _
  exact opsPrefix_toTop _ h

private theorem opsPrefix_cFieldMulConst {t0 t : Tracker} (a : String) (k : Int) (r : String)
    (c : P256P384.CurveParams) (h : OpsPrefix t0 t) : OpsPrefix t0 (cFieldMulConst t a k r c) := by
  unfold cFieldMulConst; dsimp only
  split
  · apply opsPrefix_cFieldMod _ _ _; apply opsPrefix_rawBlock _ _ _; exact opsPrefix_toTop _ h
  · apply opsPrefix_cFieldMod _ _ _; apply opsPrefix_rawBlock _ _ _; exact opsPrefix_toTop _ h

private theorem opsPrefix_cFieldSqr {t0 t : Tracker} (a r : String) (c : P256P384.CurveParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cFieldSqr t a r c) := by
  unfold cFieldSqr; dsimp only
  apply opsPrefix_cFieldMul _ _ _ _
  exact opsPrefix_copyToTop _ _ h

private theorem opsPrefix_cFieldInvLoop : ∀ k exp {t0 t} a c, OpsPrefix t0 t → OpsPrefix t0 (cFieldInvLoop k exp t a c)
  | 0, _, _, _, _, _, h => h
  | k + 1, exp, _, _, a, c, h => by
      unfold cFieldInvLoop; dsimp only
      apply opsPrefix_cFieldInvLoop k exp a c
      split
      · apply opsPrefix_rename _; apply opsPrefix_cFieldMul _ _ _ _; apply opsPrefix_copyToTop _ _
        apply opsPrefix_rename _; exact opsPrefix_cFieldSqr _ _ _ h
      · apply opsPrefix_rename _; exact opsPrefix_cFieldSqr _ _ _ h

private theorem opsPrefix_cFieldInv {t0 t : Tracker} (a r : String) (c : P256P384.CurveParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cFieldInv t a r c) := by
  unfold cFieldInv; dsimp only
  apply opsPrefix_rename _; apply opsPrefix_toTop _; apply opsPrefix_drop; apply opsPrefix_toTop _
  apply opsPrefix_cFieldInvLoop; exact opsPrefix_copyToTop _ _ h

private theorem opsPrefix_cFieldPowLoop : ∀ k exp {t0 t} b c, OpsPrefix t0 t → OpsPrefix t0 (cFieldPowLoop k exp t b c)
  | 0, _, _, _, _, _, h => h
  | k + 1, exp, _, _, b, c, h => by
      unfold cFieldPowLoop; dsimp only
      apply opsPrefix_cFieldPowLoop k exp b c
      split
      · apply opsPrefix_rename _; apply opsPrefix_cFieldMul _ _ _ _; apply opsPrefix_copyToTop _ _
        apply opsPrefix_rename _; exact opsPrefix_cFieldSqr _ _ _ h
      · apply opsPrefix_rename _; exact opsPrefix_cFieldSqr _ _ _ h

private theorem opsPrefix_cFieldPow {t0 t : Tracker} (b : String) (exp : Int) (r : String)
    (c : P256P384.CurveParams) (h : OpsPrefix t0 t) : OpsPrefix t0 (cFieldPow t b exp r c) := by
  unfold cFieldPow; dsimp only
  apply opsPrefix_rename _; apply opsPrefix_toTop _; apply opsPrefix_drop; apply opsPrefix_toTop _
  apply opsPrefix_cFieldPowLoop; exact opsPrefix_copyToTop _ _ h

private theorem opsPrefix_cGroupMod {t0 t : Tracker} (a r : String) (g : P256P384.GroupParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cGroupMod t a r g) := by
  unfold cGroupMod; dsimp only
  apply opsPrefix_rawBlock _ _ _; apply opsPrefix_cPushGroupN _ _; exact opsPrefix_toTop _ h

private theorem opsPrefix_cEmitScalarReduce {t0 t : Tracker} (r : String) (g : P256P384.GroupParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cEmitScalarReduce t r g) := by
  unfold cEmitScalarReduce; dsimp only
  apply opsPrefix_rawBlock _ _ _; exact opsPrefix_cPushGroupN _ _ h

private theorem opsPrefix_cGroupMul {t0 t : Tracker} (a b r : String) (g : P256P384.GroupParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cGroupMul t a b r g) := by
  unfold cGroupMul; dsimp only
  apply opsPrefix_cGroupMod _ _ _; apply opsPrefix_rawBlock _ _ _
  apply opsPrefix_toTop _; exact opsPrefix_toTop _ h

private theorem opsPrefix_cGroupInvLoop : ∀ k exp {t0 t} a g, OpsPrefix t0 t → OpsPrefix t0 (cGroupInvLoop k exp t a g)
  | 0, _, _, _, _, _, h => h
  | k + 1, exp, _, _, a, g, h => by
      unfold cGroupInvLoop; dsimp only
      apply opsPrefix_cGroupInvLoop k exp a g
      split
      · apply opsPrefix_rename _; apply opsPrefix_cGroupMul _ _ _ _; apply opsPrefix_copyToTop _ _
        apply opsPrefix_rename _; apply opsPrefix_cGroupMul _ _ _ _; exact opsPrefix_copyToTop _ _ h
      · apply opsPrefix_rename _; apply opsPrefix_cGroupMul _ _ _ _; exact opsPrefix_copyToTop _ _ h

private theorem opsPrefix_cGroupInv {t0 t : Tracker} (a r : String) (g : P256P384.GroupParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cGroupInv t a r g) := by
  unfold cGroupInv; dsimp only
  apply opsPrefix_rename _; apply opsPrefix_toTop _; apply opsPrefix_drop; apply opsPrefix_toTop _
  apply opsPrefix_cGroupInvLoop; exact opsPrefix_copyToTop _ _ h

private theorem opsPrefix_cDecomposePoint {t0 t : Tracker} (pt x y : String) (c : P256P384.CurveParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cDecomposePoint t pt x y c) := by
  unfold cDecomposePoint; dsimp only
  apply opsPrefix_swap; apply opsPrefix_rawBlock _ _ _; apply opsPrefix_toTop _
  apply opsPrefix_rawBlock _ _ _; apply opsPrefix_withNm _
  apply opsPrefix_rawBlock _ _ _; exact opsPrefix_toTop _ h

private theorem opsPrefix_cComposePoint {t0 t : Tracker} (x y r : String) (c : P256P384.CurveParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cComposePoint t x y r c) := by
  unfold cComposePoint; dsimp only
  apply opsPrefix_rawBlock _ _ _; apply opsPrefix_toTop _; apply opsPrefix_toTop _
  apply opsPrefix_rawBlock _ _ _; apply opsPrefix_toTop _
  apply opsPrefix_rawBlock _ _ _; exact opsPrefix_toTop _ h

private theorem opsPrefix_cEmitCanonicityGuard {t0 t : Tracker} (x y : String) (c : P256P384.CurveParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cEmitCanonicityGuard t x y c) := by
  unfold cEmitCanonicityGuard; dsimp only
  apply opsPrefix_rawBlock _ _ _; apply opsPrefix_toTop _; apply opsPrefix_toTop _
  apply opsPrefix_rawBlock _ _ _; apply opsPrefix_cPushFieldP _ _; apply opsPrefix_copyToTop _ _
  apply opsPrefix_rawBlock _ _ _; apply opsPrefix_cPushFieldP _ _; exact opsPrefix_copyToTop _ _ h

private theorem opsPrefix_cEmitCoordCanonVerify {t0 t : Tracker} (x y : String) (c : P256P384.CurveParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cEmitCoordCanonVerify t x y c) := by
  unfold cEmitCoordCanonVerify; dsimp only
  apply opsPrefix_rawBlock _ _ _; apply opsPrefix_toTop _; apply opsPrefix_toTop _
  apply opsPrefix_rawBlock _ _ _; apply opsPrefix_cPushFieldP _ _; apply opsPrefix_copyToTop _ _
  apply opsPrefix_rawBlock _ _ _; apply opsPrefix_cPushFieldP _ _; exact opsPrefix_copyToTop _ _ h

private theorem opsPrefix_cEmitSigRangeGate {t0 t : Tracker} (g : P256P384.GroupParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cEmitSigRangeGate t g) := by
  unfold cEmitSigRangeGate; dsimp only
  apply opsPrefix_rawBlock _ _ _; apply opsPrefix_rawBlock _ _ _; apply opsPrefix_rawBlock _ _ _
  apply opsPrefix_cPushGroupN _ _; apply opsPrefix_copyToTop _ _; apply opsPrefix_rawBlock _ _ _
  apply opsPrefix_copyToTop _ _; apply opsPrefix_rawBlock _ _ _; apply opsPrefix_rawBlock _ _ _
  apply opsPrefix_cPushGroupN _ _; apply opsPrefix_copyToTop _ _; apply opsPrefix_rawBlock _ _ _
  exact opsPrefix_copyToTop _ _ h

local macro "peel_ops_prefix" : tactic => `(tactic|
  repeat first
    | with_reducible exact opsPrefix_refl _
    | with_reducible assumption
    | with_reducible apply opsPrefix_cFieldMod _ _ _
    | with_reducible apply opsPrefix_cFieldAdd _ _ _ _
    | with_reducible apply opsPrefix_cFieldSub _ _ _ _
    | with_reducible apply opsPrefix_cFieldMul _ _ _ _
    | with_reducible apply opsPrefix_cFieldMulConst _ _ _ _
    | with_reducible apply opsPrefix_cFieldSqr _ _ _
    | with_reducible apply opsPrefix_cFieldInv _ _ _
    | with_reducible apply opsPrefix_cFieldPow _ _ _ _
    | with_reducible apply opsPrefix_cPushFieldP _ _
    | with_reducible apply opsPrefix_cPushGroupN _ _
    | with_reducible apply opsPrefix_cGroupMod _ _ _
    | with_reducible apply opsPrefix_cEmitScalarReduce _ _
    | with_reducible apply opsPrefix_cGroupMul _ _ _ _
    | with_reducible apply opsPrefix_cGroupInv _ _ _
    | with_reducible apply opsPrefix_cDecomposePoint _ _ _ _
    | with_reducible apply opsPrefix_cComposePoint _ _ _ _
    | with_reducible apply opsPrefix_cEmitCanonicityGuard _ _ _
    | with_reducible apply opsPrefix_cEmitCoordCanonVerify _ _ _
    | with_reducible apply opsPrefix_cEmitSigRangeGate _
    | with_reducible apply opsPrefix_rawBlock _ _ _
    | with_reducible apply opsPrefix_toTop _
    | with_reducible apply opsPrefix_copyToTop _ _
    | with_reducible apply opsPrefix_pushInt _ _
    | with_reducible apply opsPrefix_pushBytes _ _
    | with_reducible apply opsPrefix_drop
    | with_reducible apply opsPrefix_swap
    | with_reducible apply opsPrefix_rename _
    | with_reducible apply opsPrefix_toAlt
    | with_reducible apply opsPrefix_fromAlt _)

private theorem opsPrefix_cEmitAffineInfinitySelect {t0 t : Tracker}
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cEmitAffineInfinitySelect t) := by
  unfold cEmitAffineInfinitySelect; dsimp only; peel_ops_prefix

private theorem opsPrefix_cAffineAdd {t0 t : Tracker} (c : P256P384.CurveParams)
    (abortOnY0 : Bool := false) (h : OpsPrefix t0 t) : OpsPrefix t0 (cAffineAdd t c abortOnY0) := by
  unfold cAffineAdd; dsimp only
  apply opsPrefix_cEmitAffineInfinitySelect
  peel_ops_prefix
  cases abortOnY0 <;> simp only [↓reduceIte, Bool.false_eq_true] <;> peel_ops_prefix

private theorem trackerRunS_cAffineAdd_abort {t : Tracker} {s0 : StackState} {rest alt : List Value}
    {c : P256P384.CurveParams} {px py qx qy : Int}
    (hBad : px = qx ∧ py = qy ∧ px ≠ 0 ∧ py = 0)
    (hRun : TrackerRunS t s0 [.vBigint qy, .vBigint qx, .vBigint py, .vBigint px] rest alt)
    (hNm : t.nm.toList.reverse = [some "qy", some "qx", some "py", some "px"]) :
    ∃ e, runOps (cAffineAdd t c true).ops.toList s0 = .error e := by
  unfold cAffineAdd
  dsimp only
  simp only [↓reduceIte]
  have ⟨h1, n1⟩ := trackerRunS_copyToTop_at (name := "px") (newName := "_px_eq") (d := 3) hRun (by rw [hNm]; rfl) rfl; rw [hNm] at n1
  have ⟨h2, n2⟩ := trackerRunS_copyToTop_at (name := "qx") (newName := "_qx_eq") (d := 2) h1 (by rw [n1]; rfl) rfl; rw [n1] at n2
  let xeq := decide (px = qx)
  have ⟨h3, n3⟩ := trackerRunS_rawBlock_bin (prod := "_xeq") h2 n2 (op_numequal_ok _ px qx _ rfl)
  have ⟨h4, n4⟩ := trackerRunS_copyToTop_at (name := "py") (newName := "_py_eq") (d := 3) h3 (by rw [n3]; rfl) rfl; rw [n3] at n4
  have ⟨h5, n5⟩ := trackerRunS_copyToTop_at (name := "qy") (newName := "_qy_eq") (d := 2) h4 (by rw [n4]; rfl) rfl; rw [n4] at n5
  let yeq := decide (py = qy)
  have ⟨h6, n6⟩ := trackerRunS_rawBlock_bin (prod := "_yeq") h5 n5 (op_numequal_ok _ py qy _ rfl)
  have ⟨h7, n7⟩ := trackerRunS_copyToTop_at (name := "_xeq") (newName := "_xeq_c") (d := 1) h6 (by rw [n6]; rfl) rfl; rw [n6] at n7
  have ⟨h8, n8⟩ := trackerRunS_toTop (name := "_yeq") (d := 1) h7 (by rw [n7]; rfl) rfl; rw [n7] at n8; dsimp only [List.eraseIdx] at h8 n8
  let cond := xeq && yeq
  have ⟨h9, n9⟩ := trackerRunS_rawBlock_bin (prod := "_cond") h8 n8 (op_booland_ok _ xeq yeq _ rfl)
  have ⟨h10, n10⟩ := trackerRunS_toTop (name := "_xeq") (d := 1) h9 (by rw [n9]; rfl) rfl; rw [n9] at n10; dsimp only [List.eraseIdx] at h10 n10
  have ⟨h11, n11⟩ := trackerRunS_copyToTop_at (name := "_cond") (newName := "_cond_c") (d := 1) h10 (by rw [n10]; rfl) rfl; rw [n10] at n11
  let notinf := decide (NistEC.boolToInt xeq = NistEC.boolToInt cond)
  have ⟨h12, n12⟩ := trackerRunS_rawBlock_bin (prod := "_notinf") h11 n11 (op_sub_not_ok _ xeq cond _ rfl)
  have ⟨hg1, ng1⟩ := trackerRunS_copyToTop_at (name := "px") (newName := "_px_g") (d := 5) h12 (by rw [n12]; rfl) rfl; rw [n12] at ng1
  have ⟨hg2, ng2⟩ := trackerRunS_copyToTop_at (name := "py") (newName := "_py_g") (d := 5) hg1 (by rw [ng1]; rfl) rfl; rw [ng1] at ng2
  have ⟨hg3, _⟩ := trackerRunS_copyToTop_at (name := "_cond") (newName := "_cond_g") (d := 3) hg2 (by rw [ng2]; rfl) rfl
  have hCondTrue : cond = true := by
    simp only [cond, xeq, yeq, Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨hBad.1, hBad.2.1⟩
  let t12 := t.copyToTop "px" "_px_eq" |>.copyToTop "qx" "_qx_eq" |>.rawBlock 2 (some "_xeq") [.opcode "OP_NUMEQUAL"]
    |>.copyToTop "py" "_py_eq" |>.copyToTop "qy" "_qy_eq" |>.rawBlock 2 (some "_yeq") [.opcode "OP_NUMEQUAL"]
    |>.copyToTop "_xeq" "_xeq_c" |>.toTop "_yeq" |>.rawBlock 2 (some "_cond") [.opcode "OP_BOOLAND"]
    |>.toTop "_xeq" |>.copyToTop "_cond" "_cond_c" |>.rawBlock 2 (some "_notinf") [.opcode "OP_SUB", .opcode "OP_NOT"]
  let tg := t12.copyToTop "px" "_px_g" |>.copyToTop "py" "_py_g" |>.copyToTop "_cond" "_cond_g"
  let tgDone := tg.rawBlock 3 none
    [.swap, .opcode "OP_NOT", .opcode "OP_BOOLAND", .opcode "OP_BOOLAND", .opcode "OP_NOT", .opcode "OP_VERIFY"]
  have hErr : runOps tgDone.ops.toList s0 = .error .assertFailed := by
    dsimp only [tgDone, tg, t12]
    rw [rawBlock_ops_toList, Stack.Eval.runOps_append, hg3.2]
    exact op_y0_tangent_guard_err _ px py cond _ ⟨hCondTrue, hBad.2.2.1, hBad.2.2.2⟩ rfl
  refine opsPrefix_abort ?_ ⟨.assertFailed, hErr⟩
  apply opsPrefix_cEmitAffineInfinitySelect
  peel_ops_prefix

private theorem opsPrefix_cJacobianDouble {t0 t : Tracker} (c : P256P384.CurveParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cJacobianDouble t c) := by
  unfold cJacobianDouble; dsimp only; peel_ops_prefix

private theorem opsPrefix_cJacobianToAffine {t0 t : Tracker} (rx ry : String) (c : P256P384.CurveParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cJacobianToAffine t rx ry c) := by
  unfold cJacobianToAffine; dsimp only; peel_ops_prefix

private theorem opsPrefix_cMulIter {t0 t : Tracker} (bit : Nat) (c : P256P384.CurveParams)
    (h : OpsPrefix t0 t) : OpsPrefix t0 (cMulIter t bit c) := by
  unfold cMulIter; dsimp only
  apply opsPrefix_pushOp _
  peel_ops_prefix
  split
  · peel_ops_prefix; exact opsPrefix_cJacobianDouble _ h
  · split
    · peel_ops_prefix; exact opsPrefix_cJacobianDouble _ h
    · peel_ops_prefix; exact opsPrefix_cJacobianDouble _ h

private theorem opsPrefix_cMulIterLoop : ∀ n {t0 t} c, OpsPrefix t0 t → OpsPrefix t0 (cMulIterLoop n t c)
  | 0, _, _, c, h => opsPrefix_cMulIter 0 c h
  | n + 1, _, _, c, h => opsPrefix_cMulIterLoop n c (opsPrefix_cMulIter (n + 1) c h)

private theorem opsPrefix_decompressPubKey {t0 t : Tracker} (pk qx qy : String)
    (c : P256P384.CurveParams) (b se : Int) (h : OpsPrefix t0 t) :
    OpsPrefix t0 (decompressPubKey t pk qx qy c b se) := by
  unfold decompressPubKey; dsimp only
  peel_ops_prefix
  with_reducible apply opsPrefix_pushOp _
  peel_ops_prefix
  with_reducible apply opsPrefix_withNm _
  peel_ops_prefix

/-! ### Abort theorems for `cEmitMulOps` and `cEmitVerifyECDSAOps` -/

theorem runOps_cEmitMulOps_abort {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (s : StackState) (pt : ByteArray) (k : Int) (rest : List Value)
    (hNe : pt.size ≠ 2 * nc.coordBytes)
    (hStk : s.stack = .vBigint k :: .vBytes pt :: rest) :
    ∃ e, runOps (cEmitMulOps c g) s = .error e := by
  unfold cEmitMulOps
  dsimp only
  have hInit := trackerRunS_init [some "_pt", some "_k"] s [.vBigint k, .vBytes pt] rest rfl hStk
  have nInit : (Tracker.init [some "_pt", some "_k"]).nm.toList.reverse = [some "_k", some "_pt"] := rfl
  have hErr := trackerRunS_cDecomposePoint_abort (pointName := "_pt") (xName := "ax") (yName := "ay") (d := 1)
    hB hNe hInit (by rw [nInit]; rfl) rfl
  refine opsPrefix_abort ?_ hErr
  peel_ops_prefix
  apply opsPrefix_cJacobianToAffine _ _ _
  apply opsPrefix_cMulIterLoop
  peel_ops_prefix

theorem runOps_cEmitVerifyECDSAOps_abort {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (_hB : CurveBridge c g nc)
    (s : StackState) (msg sig pk : ByteArray) (rest : List Value)
    (hSha : (ANF.Eval.Crypto.sha256 msg).size < 32)
    (hStk : s.stack = .vBytes pk :: .vBytes sig :: .vBytes msg :: rest) :
    ∃ e, runOps (cEmitVerifyECDSAOps c g nc.b nc.sqrtExp nc.gx nc.gy) s = .error e := by
  unfold cEmitVerifyECDSAOps
  dsimp only
  have hInit := trackerRunS_init [some "_msg", some "_sig", some "_pk"] s
    [.vBytes pk, .vBytes sig, .vBytes msg] rest rfl hStk
  have nInit : (Tracker.init [some "_msg", some "_sig", some "_pk"]).nm.toList.reverse =
      [some "_pk", some "_sig", some "_msg"] := rfl
  have ⟨h1, n1⟩ := trackerRunS_cEmitLengthGate (name := "_pk") (want := c.coordBytes + 1)
    (flagName := "_pk_len_ok") (d := 0) hInit (by rw [nInit]; rfl) rfl
  rw [nInit] at n1; simp only [List.eraseIdx] at h1 n1
  have ⟨h2, n2⟩ := trackerRunS_cEmitLengthGate (name := "_sig") (want := c.coordBytes * 2)
    (flagName := "_sig_len_ok") (d := 2) h1 (by rw [n1]; rfl) rfl
  rw [n1] at n2; simp only [List.eraseIdx] at h2 n2
  have ⟨h3, n3⟩ := trackerRunS_toTop (name := "_pk_len_ok") (d := 3) h2 (by rw [n2]; rfl) rfl
  rw [n2] at n3; simp only [List.eraseIdx] at h3 n3
  have ⟨h4, n4⟩ := trackerRunS_toTop (name := "_sig_len_ok") (d := 2) h3 (by rw [n3]; rfl) rfl
  rw [n3] at n4; simp only [List.eraseIdx] at h4 n4
  have ⟨h5, n5⟩ := trackerRunS_rawBlock_bin (prod := "_len_ok") h4 n4 (op_booland_ok _ _ _ _ rfl)
  have ⟨h6, _⟩ := trackerRunS_toTop (name := "_msg") (d := 3) h5 (by rw [n5]; rfl) rfl
  have hStep1Abort : ∀ {t : Tracker} {vs : List Value},
      TrackerRunS t s (.vBytes msg :: vs) rest s.altstack →
      ∃ e, runOps (t.rawBlock 1 (some "_e")
        ([.opcode "OP_SHA256"] ++ emitReverse32Ops ++
         [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])).ops.toList s = .error e := by
    intro t vs hT
    rw [rawBlock_ops_toList, Stack.Eval.runOps_append, hT.2]
    dsimp only
    rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
    have hStep1 : runOps [.opcode "OP_SHA256"] { s with stack := (.vBytes msg :: vs) ++ rest, altstack := s.altstack } =
        .ok { s with stack := .vBytes (ANF.Eval.Crypto.sha256 msg) :: (vs ++ rest), altstack := s.altstack } := by
      simp [runOps, stepNonIf, runOpcode, liftBytesNumUnary, StackState.pop?, StackState.push, asBytes?, asBytesNum?]
    rw [hStep1]
    dsimp only
    obtain ⟨e, hRevErr⟩ := runOps_emitReverse32Ops_p256_abort
      { s with stack := .vBytes (ANF.Eval.Crypto.sha256 msg) :: (vs ++ rest), altstack := s.altstack }
      (ANF.Eval.Crypto.sha256 msg) (vs ++ rest) hSha rfl
    exact ⟨e, by rw [hRevErr]⟩
  have hErrStep1 := hStep1Abort h6
  refine opsPrefix_abort ?_ hErrStep1
  peel_ops_prefix
  apply opsPrefix_cAffineAdd _
  with_reducible apply opsPrefix_withNm _
  peel_ops_prefix
  with_reducible apply opsPrefix_appendOps _
  peel_ops_prefix
  with_reducible apply opsPrefix_appendOps _
  peel_ops_prefix
  apply opsPrefix_decompressPubKey _ _ _ _ _ _
  peel_ops_prefix
  with_reducible apply opsPrefix_withNm _
  peel_ops_prefix

/-! ### Parametric public-API simulations -/

private def cAddOps (c : P256P384.CurveParams) : List StackOp :=
  let t : Tracker := Tracker.init [some "_pa", some "_pb"]
  let t := cDecomposePoint t "_pa" "px" "py" c
  let t := cDecomposePoint t "_pb" "qx" "qy" c
  let t := cEmitCoordCanonVerify t "px" "py" c
  let t := cEmitCoordCanonVerify t "qx" "qy" c
  let t := cAffineAdd t c true
  let t := cComposePoint t "rx" "ry" "_result" c
  t.ops.toList

private theorem runOps_cAddOps_valid {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (s : StackState) (a b : ByteArray) (rest : List Value)
    (hV : NistEC.cAddValid nc a b)
    (hStk : s.stack = .vBytes b :: .vBytes a :: rest) :
    runOps (cAddOps c) s = .ok { s with stack := .vBytes (NistEC.cAdd nc a b) :: rest } := by
  unfold cAddOps NistEC.cAdd
  dsimp only
  obtain ⟨hA, hBsz, hPxLt, hPyLt, hQxLt, hQyLt, hNoTan⟩ := hV
  have hInit := trackerRunS_init [some "_pa", some "_pb"] s [.vBytes b, .vBytes a] rest rfl hStk
  have nInit : (Tracker.init [some "_pa", some "_pb"]).nm.toList.reverse = [some "_pb", some "_pa"] := rfl
  have ⟨h1, n1⟩ := trackerRunS_cDecomposePoint_valid (pointName := "_pa") (xName := "px") (yName := "py")
    (d := 1) hB hA (by decide) hInit (by rw [nInit]; rfl) rfl
  rw [nInit] at n1; simp only [List.eraseIdx] at h1 n1
  have ⟨h2, n2⟩ := trackerRunS_cDecomposePoint_valid (pointName := "_pb") (xName := "qx") (yName := "qy")
    (d := 2) hB hBsz (by decide) h1 (by rw [n1]; rfl) rfl
  rw [n1] at n2; simp only [List.eraseIdx] at h2 n2
  have hPxLt' : NistEC.beToInt a 0 nc.coordBytes < c.fieldP := by rw [hB.fieldP_eq]; exact hPxLt
  have hPyLt' : NistEC.beToInt a nc.coordBytes nc.coordBytes < c.fieldP := by rw [hB.fieldP_eq]; exact hPyLt
  have hQxLt' : NistEC.beToInt b 0 nc.coordBytes < c.fieldP := by rw [hB.fieldP_eq]; exact hQxLt
  have hQyLt' : NistEC.beToInt b nc.coordBytes nc.coordBytes < c.fieldP := by rw [hB.fieldP_eq]; exact hQyLt
  have ⟨h2a, n2a⟩ := trackerRunS_cEmitCoordCanonVerify_valid (xName := "px") (yName := "py")
    (dx := 3) (dy := 2) hPxLt' hPyLt' h2 (by rw [n2]; rfl) rfl (by rw [n2]; rfl) rfl (by decide)
  rw [n2] at n2a
  have ⟨h2b, n2b⟩ := trackerRunS_cEmitCoordCanonVerify_valid (xName := "qx") (yName := "qy")
    (dx := 1) (dy := 0) hQxLt' hQyLt' h2a (by rw [n2a]; rfl) rfl (by rw [n2a]; rfl) rfl (by decide)
  rw [n2a] at n2b
  have ⟨h3, n3⟩ := trackerRunS_cAffineAdd (abortOnY0 := true) hB (fun _ => hNoTan) h2b n2b
  obtain ⟨hRxLo, hRxHi, hRyLo, hRyHi⟩ :=
    affineAddDirect_bounds hB.fieldP_pos
      (beToInt_nonneg a 0 nc.coordBytes) hPxLt
      (beToInt_nonneg a nc.coordBytes nc.coordBytes) hPyLt
      (beToInt_nonneg b 0 nc.coordBytes) hQxLt
      (beToInt_nonneg b nc.coordBytes nc.coordBytes) hQyLt
  have ⟨h4, _⟩ := trackerRunS_cComposePoint (xName := "rx") (yName := "ry") (resultName := "_result")
    (dx := 1) (dy := 1) hB hRxLo (Int.lt_trans hRxHi hB.fieldP_lt) hRyLo (Int.lt_trans hRyHi hB.fieldP_lt)
    h3 (by rw [n3]; rfl) rfl (by rw [n3]; rfl) rfl (by omega)
  have hFinal := h4.2
  simp only [List.eraseIdx, Nat.reduceSub, List.cons_append, List.nil_append] at hFinal
  exact hFinal

private theorem runOps_cAddOps_abort {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (s : StackState) (a b : ByteArray) (rest : List Value)
    (hBad : ¬ NistEC.cAddValid nc a b)
    (hStk : s.stack = .vBytes b :: .vBytes a :: rest) :
    ∃ e, runOps (cAddOps c) s = .error e := by
  unfold cAddOps
  dsimp only
  have hInit := trackerRunS_init [some "_pa", some "_pb"] s [.vBytes b, .vBytes a] rest rfl hStk
  have nInit : (Tracker.init [some "_pa", some "_pb"]).nm.toList.reverse = [some "_pb", some "_pa"] := rfl
  by_cases hA : a.size = 2 * nc.coordBytes
  · have ⟨h1, n1⟩ := trackerRunS_cDecomposePoint_valid (pointName := "_pa") (xName := "px") (yName := "py")
      (d := 1) hB hA (by decide) hInit (by rw [nInit]; rfl) rfl
    rw [nInit] at n1; simp only [List.eraseIdx] at h1 n1
    by_cases hBsz : b.size = 2 * nc.coordBytes
    · have ⟨h2, n2⟩ := trackerRunS_cDecomposePoint_valid (pointName := "_pb") (xName := "qx") (yName := "qy")
        (d := 2) hB hBsz (by decide) h1 (by rw [n1]; rfl) rfl
      rw [n1] at n2; simp only [List.eraseIdx] at h2 n2
      by_cases hP : NistEC.beToInt a 0 nc.coordBytes < nc.p ∧ NistEC.beToInt a nc.coordBytes nc.coordBytes < nc.p
      · have hPxLt' : NistEC.beToInt a 0 nc.coordBytes < c.fieldP := by rw [hB.fieldP_eq]; exact hP.1
        have hPyLt' : NistEC.beToInt a nc.coordBytes nc.coordBytes < c.fieldP := by rw [hB.fieldP_eq]; exact hP.2
        have ⟨h2a, n2a⟩ := trackerRunS_cEmitCoordCanonVerify_valid (xName := "px") (yName := "py")
          (dx := 3) (dy := 2) hPxLt' hPyLt' h2 (by rw [n2]; rfl) rfl (by rw [n2]; rfl) rfl (by decide)
        rw [n2] at n2a
        by_cases hQ : NistEC.beToInt b 0 nc.coordBytes < nc.p ∧ NistEC.beToInt b nc.coordBytes nc.coordBytes < nc.p
        · have hQxLt' : NistEC.beToInt b 0 nc.coordBytes < c.fieldP := by rw [hB.fieldP_eq]; exact hQ.1
          have hQyLt' : NistEC.beToInt b nc.coordBytes nc.coordBytes < c.fieldP := by rw [hB.fieldP_eq]; exact hQ.2
          have ⟨h2b, n2b⟩ := trackerRunS_cEmitCoordCanonVerify_valid (xName := "qx") (yName := "qy")
            (dx := 1) (dy := 0) hQxLt' hQyLt' h2a (by rw [n2a]; rfl) rfl (by rw [n2a]; rfl) rfl (by decide)
          rw [n2a] at n2b
          have hTan : NistEC.beToInt a 0 nc.coordBytes = NistEC.beToInt b 0 nc.coordBytes ∧
                      NistEC.beToInt a nc.coordBytes nc.coordBytes = NistEC.beToInt b nc.coordBytes nc.coordBytes ∧
                      NistEC.beToInt a 0 nc.coordBytes ≠ 0 ∧
                      NistEC.beToInt a nc.coordBytes nc.coordBytes = 0 :=
            Classical.byContradiction fun hNoTan => hBad ⟨hA, hBsz, hP.1, hP.2, hQ.1, hQ.2, hNoTan⟩
          have hErr := trackerRunS_cAffineAdd_abort (c := c) hTan h2b n2b
          refine opsPrefix_abort ?_ hErr
          exact opsPrefix_cComposePoint _ _ _ _ (opsPrefix_refl _)
        · have hNotQ : ¬ (NistEC.beToInt b 0 nc.coordBytes < c.fieldP ∧ NistEC.beToInt b nc.coordBytes nc.coordBytes < c.fieldP) := by
            rw [hB.fieldP_eq]; exact hQ
          have hErr := trackerRunS_cEmitCoordCanonVerify_abort (xName := "qx") (yName := "qy")
            (dx := 1) (dy := 0) hNotQ h2a (by rw [n2a]; rfl) rfl (by rw [n2a]; rfl) rfl (by decide)
          refine opsPrefix_abort ?_ hErr
          apply opsPrefix_cComposePoint _ _ _ _
          exact opsPrefix_cAffineAdd _ _ (opsPrefix_refl _)
      · have hNotP : ¬ (NistEC.beToInt a 0 nc.coordBytes < c.fieldP ∧ NistEC.beToInt a nc.coordBytes nc.coordBytes < c.fieldP) := by
          rw [hB.fieldP_eq]; exact hP
        have hErr := trackerRunS_cEmitCoordCanonVerify_abort (xName := "px") (yName := "py")
          (dx := 3) (dy := 2) hNotP h2 (by rw [n2]; rfl) rfl (by rw [n2]; rfl) rfl (by decide)
        refine opsPrefix_abort ?_ hErr
        apply opsPrefix_cComposePoint _ _ _ _
        apply opsPrefix_cAffineAdd _ _
        exact opsPrefix_cEmitCoordCanonVerify _ _ _ (opsPrefix_refl _)
    · have hErr := trackerRunS_cDecomposePoint_abort (pointName := "_pb") (xName := "qx") (yName := "qy")
        (d := 2) hB hBsz h1 (by rw [n1]; rfl) rfl
      refine opsPrefix_abort ?_ hErr
      apply opsPrefix_cComposePoint _ _ _ _
      apply opsPrefix_cAffineAdd _ _
      apply opsPrefix_cEmitCoordCanonVerify _ _ _
      exact opsPrefix_cEmitCoordCanonVerify _ _ _ (opsPrefix_refl _)
  · have hErr := trackerRunS_cDecomposePoint_abort (pointName := "_pa") (xName := "px") (yName := "py")
      (d := 1) hB hA hInit (by rw [nInit]; rfl) rfl
    refine opsPrefix_abort ?_ hErr
    apply opsPrefix_cComposePoint _ _ _ _
    apply opsPrefix_cAffineAdd _ _
    apply opsPrefix_cEmitCoordCanonVerify _ _ _
    apply opsPrefix_cEmitCoordCanonVerify _ _ _
    exact opsPrefix_cDecomposePoint _ _ _ _ (opsPrefix_refl _)

private def cNegateOps (c : P256P384.CurveParams) : List StackOp :=
  let t : Tracker := Tracker.init [some "_pt"]
  let t := cDecomposePoint t "_pt" "_nx" "_ny" c
  let t := cEmitCoordCanonVerify t "_nx" "_ny" c
  let t := cPushFieldP t "_fp" c
  let t := cFieldSub t "_fp" "_ny" "_neg_y" c
  let t := cComposePoint t "_nx" "_neg_y" "_result" c
  t.ops.toList

private theorem runOps_cNegateOps_valid {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (s : StackState) (pt : ByteArray) (rest : List Value)
    (hSz : pt.size = 2 * nc.coordBytes)
    (hXlt : NistEC.beToInt pt 0 nc.coordBytes < nc.p)
    (hYlt : NistEC.beToInt pt nc.coordBytes nc.coordBytes < nc.p)
    (hStk : s.stack = .vBytes pt :: rest) :
    runOps (cNegateOps c) s = .ok { s with stack := .vBytes (NistEC.cNegate nc pt) :: rest } := by
  unfold cNegateOps cPushFieldP NistEC.cNegate NistEC.fSub
  dsimp only
  have hP : 0 < c.fieldP := by rw [hB.fieldP_eq]; have := hB.fieldP_pos; omega
  have hInit := trackerRunS_init [some "_pt"] s [.vBytes pt] rest rfl hStk
  have nInit : (Tracker.init [some "_pt"]).nm.toList.reverse = [some "_pt"] := rfl
  have ⟨h1, n1⟩ := trackerRunS_cDecomposePoint_valid (pointName := "_pt") (xName := "_nx") (yName := "_ny")
    (d := 0) hB hSz (by decide) hInit (by rw [nInit]; rfl) rfl
  rw [nInit] at n1; simp only [List.eraseIdx] at h1 n1
  have hXlt' : NistEC.beToInt pt 0 nc.coordBytes < c.fieldP := by rw [hB.fieldP_eq]; exact hXlt
  have hYlt' : NistEC.beToInt pt nc.coordBytes nc.coordBytes < c.fieldP := by rw [hB.fieldP_eq]; exact hYlt
  have ⟨h2, n2⟩ := trackerRunS_cEmitCoordCanonVerify_valid (xName := "_nx") (yName := "_ny")
    (dx := 1) (dy := 0) hXlt' hYlt' h1 (by rw [n1]; rfl) rfl (by rw [n1]; rfl) rfl (by decide)
  rw [n1] at n2
  have h3 := trackerRunS_pushInt "_fp" c.fieldP h2; have n3 := tracker_nm_pushInt "_fp" c.fieldP n2
  have ⟨h4, n4⟩ := trackerRunS_cFieldSub (aName := "_fp") (bName := "_ny") (resultName := "_neg_y")
    (da := 0) (db := 1) hP h3 (by rw [n3]; rfl) rfl (by rw [n3]; rfl) rfl (by omega)
  rw [n3] at n4; simp only [List.eraseIdx, Nat.reduceSub] at h4 n4
  have hCPos : 0 < c.fieldP := by rw [hB.fieldP_eq]; exact hB.fieldP_pos
  have hCLt : c.fieldP < (2 : Int) ^ (8 * nc.coordBytes) := by rw [hB.fieldP_eq]; exact hB.fieldP_lt
  have hNegB := modP_bounds hCPos (c.fieldP - NistEC.beToInt pt nc.coordBytes nc.coordBytes)
  have ⟨h5, _⟩ := trackerRunS_cComposePoint (xName := "_nx") (yName := "_neg_y") (resultName := "_result")
    (dx := 1) (dy := 1) hB (beToInt_nonneg pt 0 nc.coordBytes) (beToInt_lt pt 0 nc.coordBytes)
    hNegB.1 (Int.lt_trans hNegB.2 hCLt) h4 (by rw [n4]; rfl) rfl (by rw [n4]; rfl) rfl (by omega)
  have hFinal := h5.2
  rw [hFinal]
  simp only [List.eraseIdx, Nat.reduceSub, List.cons_append, List.nil_append,
    hB.fieldP_eq, subP]

private theorem runOps_cNegateOps_abort {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (s : StackState) (pt : ByteArray) (rest : List Value)
    (hBad : ¬ (pt.size = 2 * nc.coordBytes ∧
               NistEC.beToInt pt 0 nc.coordBytes < nc.p ∧
               NistEC.beToInt pt nc.coordBytes nc.coordBytes < nc.p))
    (hStk : s.stack = .vBytes pt :: rest) :
    ∃ e, runOps (cNegateOps c) s = .error e := by
  unfold cNegateOps
  dsimp only
  have hInit := trackerRunS_init [some "_pt"] s [.vBytes pt] rest rfl hStk
  have nInit : (Tracker.init [some "_pt"]).nm.toList.reverse = [some "_pt"] := rfl
  by_cases hSz : pt.size = 2 * nc.coordBytes
  · have hNotCanon : ¬ (NistEC.beToInt pt 0 nc.coordBytes < c.fieldP ∧
                        NistEC.beToInt pt nc.coordBytes nc.coordBytes < c.fieldP) := by
      rw [hB.fieldP_eq]
      exact fun ⟨hx, hy⟩ => hBad ⟨hSz, hx, hy⟩
    have ⟨h1, n1⟩ := trackerRunS_cDecomposePoint_valid (pointName := "_pt") (xName := "_nx") (yName := "_ny")
      (d := 0) hB hSz (by decide) hInit (by rw [nInit]; rfl) rfl
    rw [nInit] at n1; simp only [List.eraseIdx] at h1 n1
    have hErr := trackerRunS_cEmitCoordCanonVerify_abort (xName := "_nx") (yName := "_ny")
      (dx := 1) (dy := 0) hNotCanon h1 (by rw [n1]; rfl) rfl (by rw [n1]; rfl) rfl (by decide)
    refine opsPrefix_abort ?_ hErr
    peel_ops_prefix
  · have hErr := trackerRunS_cDecomposePoint_abort (pointName := "_pt") (xName := "_nx") (yName := "_ny")
      (d := 0) hB hSz hInit (by rw [nInit]; rfl) rfl
    refine opsPrefix_abort ?_ hErr
    peel_ops_prefix

private def cOnCurveOps (c : P256P384.CurveParams) (curveB : Int) : List StackOp :=
  let t : Tracker := Tracker.init [some "_pt"]
  let t := cEmitLengthGate t "_pt" (c.coordBytes * 2) "_len_ok"
  let t := cDecomposePoint t "_pt" "_x" "_y" c
  let t := cEmitCanonicityGuard t "_x" "_y" c
  let t := cFieldSqr t "_y" "_y2" c
  let t := t.copyToTop "_x" "_x_copy"
  let t := t.copyToTop "_x" "_x_copy2"
  let t := cFieldSqr t "_x" "_x2" c
  let t := cFieldMul t "_x2" "_x_copy" "_x3" c
  let t := cFieldMulConst t "_x_copy2" 3 "_3x" c
  let t := cFieldSub t "_x3" "_3x" "_x3m3x" c
  let t := t.pushInt "_b" curveB
  let t := cFieldAdd t "_x3m3x" "_b" "_rhs" c
  let t := t.toTop "_y2"
  let t := t.toTop "_rhs"
  let t := t.rawBlock 2 (some "_curve_eq") [.opcode "OP_EQUAL"]
  let t := t.toTop "_canon"
  let t := t.toTop "_curve_eq"
  let t := t.rawBlock 2 (some "_eq_ok") [.opcode "OP_BOOLAND"]
  let t := t.toTop "_len_ok"
  let t := t.toTop "_eq_ok"
  let t := t.rawBlock 2 (some "_result") [.opcode "OP_BOOLAND"]
  t.ops.toList

private theorem runOps_cOnCurveOps_total {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (s : StackState) (pt : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes pt :: rest) :
    runOps (cOnCurveOps c nc.b) s = .ok { s with stack := .vBool (NistEC.cOnCurve nc pt) :: rest } := by
  unfold cOnCurveOps NistEC.cOnCurve NistEC.fAdd NistEC.fSub NistEC.fMul
  dsimp only
  have hP : 0 < c.fieldP := by rw [hB.fieldP_eq]; have := hB.fieldP_pos; omega
  have hW : c.coordBytes * 2 = 2 * nc.coordBytes := by rw [hB.coordBytes_eq]; omega
  have hInit := trackerRunS_init [some "_pt"] s [.vBytes pt] rest rfl hStk
  have nInit : (Tracker.init [some "_pt"]).nm.toList.reverse = [some "_pt"] := rfl
  have ⟨h0, n0⟩ := trackerRunS_cEmitLengthGate (name := "_pt") (want := c.coordBytes * 2)
    (flagName := "_len_ok") (d := 0) hInit (by rw [nInit]; rfl) rfl
  rw [nInit] at n0; simp only [List.eraseIdx] at h0 n0
  have hClampedSz : (NistEC.clampBytes pt (c.coordBytes * 2)).size = 2 * nc.coordBytes := by
    rw [clampBytes_size, hW]
  have ⟨h1, n1⟩ := trackerRunS_cDecomposePoint_valid (pointName := "_pt") (xName := "_x") (yName := "_y")
    (d := 0) hB hClampedSz (by decide) h0 (by rw [n0]; rfl) rfl
  rw [n0] at n1; simp only [List.eraseIdx] at h1 n1
  have ⟨h2, n2⟩ := trackerRunS_cEmitCanonicityGuard (xName := "_x") (yName := "_y") (c := c) (dx := 1) (dy := 0)
    h1 (by rw [n1]; rfl) rfl (by rw [n1]; rfl) rfl (by decide)
  rw [n1] at n2
  have ⟨h3, n3⟩ := trackerRunS_cFieldSqr (aName := "_y") (resultName := "_y2") (d := 1)
    hP h2 (by rw [n2]; rfl) rfl (by decide)
  rw [n2] at n3; simp only [List.eraseIdx] at h3 n3
  have ⟨h4, n4⟩ := trackerRunS_copyToTop_at (name := "_x") (newName := "_x_copy") (d := 2)
    h3 (by rw [n3]; rfl) rfl
  rw [n3] at n4
  have ⟨h5, n5⟩ := trackerRunS_copyToTop_at (name := "_x") (newName := "_x_copy2") (d := 3)
    h4 (by rw [n4]; rfl) rfl
  rw [n4] at n5
  have ⟨h6, n6⟩ := trackerRunS_cFieldSqr (aName := "_x") (resultName := "_x2") (d := 4)
    hP h5 (by rw [n5]; rfl) rfl (by decide)
  rw [n5] at n6; simp only [List.eraseIdx] at h6 n6
  have ⟨h7, n7⟩ := trackerRunS_cFieldMul (aName := "_x2") (bName := "_x_copy") (resultName := "_x3")
    (da := 0) (db := 2) hP rfl rfl h6 (by rw [n6]; rfl) rfl (by rw [n6]; rfl) rfl (by omega)
  rw [n6] at n7; simp only [List.eraseIdx, Nat.reduceSub] at h7 n7
  have ⟨h8, n8⟩ := trackerRunS_cFieldMulConstNe2 (aName := "_x_copy2") (cv := 3) (resultName := "_3x") (d := 1)
    hP (by decide) h7 (by rw [n7]; rfl) rfl
  rw [n7] at n8; simp only [List.eraseIdx] at h8 n8
  have ⟨h9, n9⟩ := trackerRunS_cFieldSub (aName := "_x3") (bName := "_3x") (resultName := "_x3m3x")
    (da := 1) (db := 1) hP h8 (by rw [n8]; rfl) rfl (by rw [n8]; rfl) rfl (by omega)
  rw [n8] at n9; simp only [List.eraseIdx, Nat.reduceSub] at h9 n9
  have h10 := trackerRunS_pushInt "_b" nc.b h9; have n10 := tracker_nm_pushInt "_b" nc.b n9
  have ⟨h11, n11⟩ := trackerRunS_cFieldAdd (aName := "_x3m3x") (bName := "_b") (resultName := "_rhs")
    (da := 1) (db := 1) hP h10 (by rw [n10]; rfl) rfl (by rw [n10]; rfl) rfl (by omega)
  rw [n10] at n11; simp only [List.eraseIdx, Nat.reduceSub] at h11 n11
  have ⟨h12, n12⟩ := trackerRunS_toTop (name := "_y2") (d := 1) h11 (by rw [n11]; rfl) rfl
  rw [n11] at n12; simp only [List.eraseIdx] at h12 n12
  have ⟨h13, n13⟩ := trackerRunS_toTop (name := "_rhs") (d := 1) h12 (by rw [n12]; rfl) rfl
  rw [n12] at n13; simp only [List.eraseIdx] at h13 n13
  have ⟨h14, n14⟩ := trackerRunS_rawBlock_bin (prod := "_curve_eq") h13 n13 (op_equal_int_ok _ _ _ _ rfl)
  have ⟨h15, n15⟩ := trackerRunS_toTop (name := "_canon") (d := 1) h14 (by rw [n14]; rfl) rfl
  rw [n14] at n15; simp only [List.eraseIdx] at h15 n15
  have ⟨h16, n16⟩ := trackerRunS_toTop (name := "_curve_eq") (d := 1) h15 (by rw [n15]; rfl) rfl
  rw [n15] at n16; simp only [List.eraseIdx] at h16 n16
  have ⟨h17, n17⟩ := trackerRunS_rawBlock_bin (prod := "_eq_ok") h16 n16 (op_booland_ok _ _ _ _ rfl)
  have ⟨h18, n18⟩ := trackerRunS_toTop (name := "_len_ok") (d := 1) h17 (by rw [n17]; rfl) rfl
  rw [n17] at n18; simp only [List.eraseIdx] at h18 n18
  have ⟨h19, n19⟩ := trackerRunS_toTop (name := "_eq_ok") (d := 1) h18 (by rw [n18]; rfl) rfl
  rw [n18] at n19; simp only [List.eraseIdx] at h19 n19
  have ⟨h20, _⟩ := trackerRunS_rawBlock_bin (prod := "_result") h19 n19 (op_booland_ok _ _ _ _ rfl)
  rw [h20.2]
  simp only [List.cons_append, List.nil_append, hB.fieldP_eq, hW]

private theorem clampBytes_of_size_eq (b : ByteArray) (n : Nat) (h : b.size = n) :
    NistEC.clampBytes b n = b := by
  unfold NistEC.clampBytes
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_extract, ba_toList_append]
  simp only [Nat.sub_zero, List.drop_zero]
  rw [List.take_append_of_le_length (by rw [ba_toList_length]; omega)]
  exact List.take_of_length_le (by rw [ba_toList_length]; omega)

private theorem cMulValid_size {nc : NistEC.Params} {pt : ByteArray}
    (hV : NistEC.cMulValid nc pt) : pt.size = 2 * nc.coordBytes := by
  rcases hV with rfl | hOn
  · rw [ba_size_mk]; simp
  · unfold NistEC.cOnCurve at hOn
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hOn
    exact hOn.1

private theorem gPoint_cOnCurve {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc) :
    NistEC.cOnCurve nc (bigintToBytes nc.gx nc.coordBytes ++ bigintToBytes nc.gy nc.coordBytes) = true := by
  unfold NistEC.cOnCurve
  dsimp only
  rw [hB.gPoint_size, clampBytes_of_size_eq _ _ hB.gPoint_size, hB.gPoint_x, hB.gPoint_y]
  simp only [decide_true, Bool.true_and, Bool.and_eq_true, decide_eq_true_eq]
  exact ⟨⟨hB.gx_lt, hB.gy_lt⟩, hB.g_onCurve_eq⟩

private theorem runOps_cEmitPointGate_valid {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (s : StackState) (pt : ByteArray) (k : Int) (rest : List Value)
    (hV : NistEC.cMulValid nc pt)
    (hStk : s.stack = .vBigint k :: .vBytes pt :: rest) :
    runOps (cEmitPointGate (cOnCurveOps c nc.b) c) s = .ok s := by
  unfold cEmitPointGate
  have hW : c.coordBytes * 2 = 2 * nc.coordBytes := by rw [hB.coordBytes_eq]; omega
  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  let zeroBlob := ByteArray.mk (Array.replicate (c.coordBytes * 2) (0 : UInt8))
  have hPre : runOps [.over, .push (.bytes zeroBlob), .opcode "OP_EQUAL", .pickStruct 2] s =
      .ok { s with stack := .vBytes pt :: .vBool (decide (pt.toList = zeroBlob.toList)) :: .vBigint k :: .vBytes pt :: rest } := by
    cases s; simp only at hStk; subst hStk
    simp [runOps, stepNonIf, runOpcode, applyOver, applyPickStruct, popN, StackState.pop?, StackState.push, asBytes?]
  rw [hPre]
  dsimp only
  rw [runOps_cOnCurveOps_total hB _ pt (.vBool (decide (pt.toList = zeroBlob.toList)) :: .vBigint k :: .vBytes pt :: rest) rfl]
  dsimp only
  have hOrTrue : (decide (pt.toList = zeroBlob.toList) || NistEC.cOnCurve nc pt) = true := by
    rcases hV with hEq | hOn
    · rw [Bool.or_eq_true]; left
      rw [decide_eq_true_eq]
      simp only [zeroBlob, hW, hEq]
    · rw [hOn, Bool.or_true]
  cases s; simp only at hStk; subst hStk
  simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, asBool?, hOrTrue]

private theorem runOps_cEmitPointGate_abort {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (s : StackState) (pt : ByteArray) (k : Int) (rest : List Value)
    (hBad : ¬ NistEC.cMulValid nc pt)
    (hStk : s.stack = .vBigint k :: .vBytes pt :: rest) :
    ∃ e, runOps (cEmitPointGate (cOnCurveOps c nc.b) c) s = .error e := by
  unfold cEmitPointGate
  have hW : c.coordBytes * 2 = 2 * nc.coordBytes := by rw [hB.coordBytes_eq]; omega
  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  let zeroBlob := ByteArray.mk (Array.replicate (c.coordBytes * 2) (0 : UInt8))
  have hPre : runOps [.over, .push (.bytes zeroBlob), .opcode "OP_EQUAL", .pickStruct 2] s =
      .ok { s with stack := .vBytes pt :: .vBool (decide (pt.toList = zeroBlob.toList)) :: .vBigint k :: .vBytes pt :: rest } := by
    cases s; simp only at hStk; subst hStk
    simp [runOps, stepNonIf, runOpcode, applyOver, applyPickStruct, popN, StackState.pop?, StackState.push, asBytes?]
  rw [hPre]
  dsimp only
  rw [runOps_cOnCurveOps_total hB _ pt (.vBool (decide (pt.toList = zeroBlob.toList)) :: .vBigint k :: .vBytes pt :: rest) rfl]
  dsimp only
  have hOrFalse : (decide (pt.toList = zeroBlob.toList) || NistEC.cOnCurve nc pt) = false := by
    have hNeList : pt.toList ≠ zeroBlob.toList := by
      intro hEqL
      have hEq : pt = zeroBlob := byteArray_eq_of_toList_eq hEqL
      exact hBad (Or.inl (by simp only [zeroBlob, hW] at hEq; exact hEq))
    have hOnFalse : NistEC.cOnCurve nc pt = false := by
      cases hC : NistEC.cOnCurve nc pt
      · rfl
      · exact False.elim (hBad (Or.inr hC))
    rw [decide_eq_false hNeList, hOnFalse]; rfl
  refine ⟨.assertFailed, ?_⟩
  cases s; simp only at hStk; subst hStk
  simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, asBool?, hOrFalse]

private theorem runOps_cMulOps_valid {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (s : StackState) (pt : ByteArray) (k : Int) (rest : List Value)
    (hV : NistEC.cMulValid nc pt)
    (hStk : s.stack = .vBigint k :: .vBytes pt :: rest) :
    runOps (cEmitPointGate (cOnCurveOps c nc.b) c ++ cEmitMulOps c g) s =
      .ok { s with stack := .vBytes (NistEC.cMul nc pt k) :: rest } := by
  rw [Stack.Eval.runOps_append, runOps_cEmitPointGate_valid hB s pt k rest hV hStk]
  exact runOps_cEmitMulOps_valid hB s pt k rest (cMulValid_size hV) hStk

private theorem runOps_cMulOps_abort {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (s : StackState) (pt : ByteArray) (k : Int) (rest : List Value)
    (hBad : ¬ NistEC.cMulValid nc pt)
    (hStk : s.stack = .vBigint k :: .vBytes pt :: rest) :
    ∃ e, runOps (cEmitPointGate (cOnCurveOps c nc.b) c ++ cEmitMulOps c g) s = .error e := by
  obtain ⟨e, he⟩ := runOps_cEmitPointGate_abort hB s pt k rest hBad hStk
  exact ⟨e, by rw [Stack.Eval.runOps_append, he]⟩

private theorem runOps_cMulGenOps_valid {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (s : StackState) (k : Int) (rest : List Value)
    (hStk : s.stack = .vBigint k :: rest) :
    let gPoint : ByteArray := bigintToBytes nc.gx nc.coordBytes ++ bigintToBytes nc.gy nc.coordBytes
    runOps ([.push (.bytes gPoint), .swap] ++ (cEmitPointGate (cOnCurveOps c nc.b) c ++ cEmitMulOps c g)) s =
      .ok { s with stack := .vBytes (NistEC.cMulGen nc k) :: rest } := by
  dsimp only
  let gPoint : ByteArray := bigintToBytes nc.gx nc.coordBytes ++ bigintToBytes nc.gy nc.coordBytes
  rw [Stack.Eval.runOps_append]
  have hPre : runOps [.push (.bytes gPoint), .swap] s =
      .ok { s with stack := .vBigint k :: .vBytes gPoint :: rest } := by
    simp [runOps, stepNonIf, applySwap, StackState.push, hStk]
  rw [hPre]
  dsimp only
  rw [runOps_cMulOps_valid hB _ gPoint k rest (Or.inr (gPoint_cOnCurve hB)) rfl]
  unfold NistEC.cMul NistEC.cMulGen
  rw [hB.gPoint_x, hB.gPoint_y]

private theorem runOps_cEmitPointCanonVerify_valid {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (s : StackState) (pt : ByteArray) (rest : List Value)
    (hSz : pt.size = 2 * nc.coordBytes)
    (hXlt : NistEC.beToInt pt 0 nc.coordBytes < nc.p)
    (hYlt : NistEC.beToInt pt nc.coordBytes nc.coordBytes < nc.p)
    (hStk : s.stack = .vBytes pt :: rest) :
    runOps (cEmitPointCanonVerify c) s = .ok s := by
  unfold cEmitPointCanonVerify
  dsimp only
  have hInit := trackerRunS_init [some "_pt"] s [.vBytes pt] rest rfl hStk
  have nInit : (Tracker.init [some "_pt"]).nm.toList.reverse = [some "_pt"] := rfl
  have ⟨hCopy, nCopy⟩ := trackerRunS_copyToTop_at (name := "_pt") (newName := "_pcv") (d := 0)
    hInit (by rw [nInit]; rfl) rfl
  rw [nInit] at nCopy
  have ⟨hDec, nDec⟩ := trackerRunS_cDecomposePoint_valid (pointName := "_pcv") (xName := "_pcv_x") (yName := "_pcv_y")
    (d := 0) hB hSz (by decide) hCopy (by rw [nCopy]; rfl) rfl
  rw [nCopy] at nDec; simp only [List.eraseIdx] at hDec nDec
  have hXlt' : NistEC.beToInt pt 0 nc.coordBytes < c.fieldP := by rw [hB.fieldP_eq]; exact hXlt
  have hYlt' : NistEC.beToInt pt nc.coordBytes nc.coordBytes < c.fieldP := by rw [hB.fieldP_eq]; exact hYlt
  have ⟨hCan, _⟩ := trackerRunS_cEmitCoordCanonVerify_valid (xName := "_pcv_x") (yName := "_pcv_y")
    (dx := 1) (dy := 0) hXlt' hYlt' hDec (by rw [nDec]; rfl) rfl (by rw [nDec]; rfl) rfl (by decide)
  have hD1 := trackerRunS_drop hCan
  have hD2 := trackerRunS_drop hD1
  cases s; simp only at hStk; subst hStk; exact hD2.2

private theorem runOps_cEmitPointCanonVerify_abort {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (s : StackState) (pt : ByteArray) (rest : List Value)
    (hBad : ¬ (pt.size = 2 * nc.coordBytes ∧
               NistEC.beToInt pt 0 nc.coordBytes < nc.p ∧
               NistEC.beToInt pt nc.coordBytes nc.coordBytes < nc.p))
    (hStk : s.stack = .vBytes pt :: rest) :
    ∃ e, runOps (cEmitPointCanonVerify c) s = .error e := by
  unfold cEmitPointCanonVerify
  dsimp only
  have hInit := trackerRunS_init [some "_pt"] s [.vBytes pt] rest rfl hStk
  have nInit : (Tracker.init [some "_pt"]).nm.toList.reverse = [some "_pt"] := rfl
  have ⟨hCopy, nCopy⟩ := trackerRunS_copyToTop_at (name := "_pt") (newName := "_pcv") (d := 0)
    hInit (by rw [nInit]; rfl) rfl
  rw [nInit] at nCopy
  by_cases hSz : pt.size = 2 * nc.coordBytes
  · have hNotCanon : ¬ (NistEC.beToInt pt 0 nc.coordBytes < c.fieldP ∧
                        NistEC.beToInt pt nc.coordBytes nc.coordBytes < c.fieldP) := by
      rw [hB.fieldP_eq]; exact fun ⟨hx, hy⟩ => hBad ⟨hSz, hx, hy⟩
    have ⟨hDec, nDec⟩ := trackerRunS_cDecomposePoint_valid (pointName := "_pcv") (xName := "_pcv_x") (yName := "_pcv_y")
      (d := 0) hB hSz (by decide) hCopy (by rw [nCopy]; rfl) rfl
    rw [nCopy] at nDec; simp only [List.eraseIdx] at hDec nDec
    have hErr := trackerRunS_cEmitCoordCanonVerify_abort (xName := "_pcv_x") (yName := "_pcv_y")
      (dx := 1) (dy := 0) hNotCanon hDec (by rw [nDec]; rfl) rfl (by rw [nDec]; rfl) rfl (by decide)
    refine opsPrefix_abort ?_ hErr
    peel_ops_prefix
  · have hErr := trackerRunS_cDecomposePoint_abort (pointName := "_pcv") (xName := "_pcv_x") (yName := "_pcv_y")
      (d := 0) hB hSz hCopy (by rw [nCopy]; rfl) rfl
    refine opsPrefix_abort ?_ hErr
    peel_ops_prefix

private def cEncodeCompressedOps (c : P256P384.CurveParams) : List StackOp :=
  let k := c.coordBytes
  cEmitPointCanonVerify c ++
  [ .push (.bigint (Int.ofNat k))
  , .opcode "OP_SPLIT"
  , .push (.bigint (Int.ofNat (k - 1)))
  , .opcode "OP_SPLIT"
  , .nip
  , .opcode "OP_BIN2NUM"
  , .push (.bigint 2)
  , .opcode "OP_MOD"
  , .ifOp [.push (.bytes (ByteArray.mk #[0x03]))]
          (some [.push (.bytes (ByteArray.mk #[0x02]))])
  , .swap
  , .opcode "OP_CAT" ]

private theorem runOps_cEncodeCompressedOps_valid {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (hk : 0 < nc.coordBytes)
    (s : StackState) (pt : ByteArray) (rest : List Value)
    (hSz : pt.size = 2 * nc.coordBytes)
    (hXlt : NistEC.beToInt pt 0 nc.coordBytes < nc.p)
    (hYlt : NistEC.beToInt pt nc.coordBytes nc.coordBytes < nc.p)
    (hStk : s.stack = .vBytes pt :: rest) :
    runOps (cEncodeCompressedOps c) s =
      .ok { s with stack := .vBytes (NistEC.cEncodeCompressed nc pt) :: rest } := by
  unfold cEncodeCompressedOps NistEC.cEncodeCompressed
  rw [Stack.Eval.runOps_append, runOps_cEmitPointCanonVerify_valid hB s pt rest hSz hXlt hYlt hStk]
  dsimp only
  rw [hB.coordBytes_eq]
  let k := nc.coordBytes
  let yBytes := pt.extract k pt.size
  have hYSz : yBytes.size = k := by
    show (pt.extract k pt.size).size = k
    rw [ba_size_extract pt k pt.size (Nat.le_refl _) (by omega)]; omega
  have hLastLt : 2 * k - 1 < pt.size := by omega
  have hLastEq : yBytes.extract (k - 1) yBytes.size = ByteArray.mk #[pt.get (2 * k - 1) hLastLt] := by
    have hYLt : k - 1 < yBytes.size := by omega
    have h1 : yBytes.extract (k - 1) yBytes.size = yBytes.extract (k - 1) ((k - 1) + 1) := by
      congr 1; omega
    rw [h1, ba_extract_singleton yBytes (k - 1) hYLt]
    have hGet : (yBytes.toList)[k - 1]'(by rw [ba_toList_length]; exact hYLt) =
        (pt.toList)[2 * k - 1]'(by rw [ba_toList_length]; exact hLastLt) := by
      have hL : yBytes.toList = (pt.toList.drop k).take (pt.size - k) := ba_toList_extract pt k pt.size
      have hIdx : k - 1 < ((pt.toList.drop k).take (pt.size - k)).length := by
        rw [← hL, ba_toList_length]; exact hYLt
      have hS : yBytes.toList[k - 1]'(by rw [ba_toList_length]; exact hYLt) =
          ((pt.toList.drop k).take (pt.size - k))[k - 1]'hIdx := by congr 1
      rw [hS, List.getElem_take, List.getElem_drop]
      congr 1; omega
    have hG1 : yBytes.get (k - 1) hYLt = yBytes.toList[k - 1]'(by rw [ba_toList_length]; exact hYLt) := by
      simp [ByteArray.get, RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; rfl
    have hG2 : pt.get (2 * k - 1) hLastLt = pt.toList[2 * k - 1]'(by rw [ba_toList_length]; exact hLastLt) := by
      simp [ByteArray.get, RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; rfl
    have hByteEq : yBytes.get (k - 1) hYLt = pt.get (2 * k - 1) hLastLt := by
      rw [hG1, hG2]; exact hGet
    rw [hByteEq]
  have hReadLast : NistEC.readByte pt (2 * k - 1) = (pt.get (2 * k - 1) hLastLt).toNat :=
    readByte_eq_of_lt pt (2 * k - 1) hLastLt
  have hMod := decodeMinimalLE_byte_mod2 (pt.get (2 * k - 1) hLastLt)
  have hStepPre :
      runOps [ .push (.bigint (Int.ofNat k)), .opcode "OP_SPLIT"
             , .push (.bigint (Int.ofNat (k - 1))), .opcode "OP_SPLIT"
             , .nip, .opcode "OP_BIN2NUM", .push (.bigint 2), .opcode "OP_MOD" ] s =
        .ok { s with stack := .vBigint (Int.tmod (decodeMinimalLE (ByteArray.mk #[pt.get (2 * k - 1) hLastLt])) 2) ::
                              .vBytes (pt.extract 0 k) :: rest } := by
    have hNN1 : ¬ ((k : Int) < 0) := by omega
    have hNN2 : ¬ (((k - 1 : Nat) : Int) < 0) := by omega
    have hNotLt1 : ¬ (pt.size < k) := by omega
    have hNotLt2 : ¬ (pt.size - k < k - 1) := by omega
    have hYEq : pt.size - k = yBytes.size := by omega
    simp [runOps, stepNonIf, runOpcode, applyNip, popN, StackState.pop?, StackState.push,
      asBytes?, asBytesNum?, asNonNegativeNatNum?, asNum?, asInt?, hStk, hNN1, hNN2, hNotLt1, hNotLt2]
    show Int.tmod (decodeMinimalLE ((pt.extract k pt.size).extract (k - 1) (pt.size - k))) 2 = _
    rw [hYEq]
    change Int.tmod (decodeMinimalLE (yBytes.extract (k - 1) yBytes.size)) 2 = _
    rw [hLastEq]
  have hSplitList :
      ([ .push (.bigint (Int.ofNat k)), .opcode "OP_SPLIT"
       , .push (.bigint (Int.ofNat (k - 1))), .opcode "OP_SPLIT"
       , .nip, .opcode "OP_BIN2NUM", .push (.bigint 2), .opcode "OP_MOD"
       , .ifOp [.push (.bytes (ByteArray.mk #[0x03]))] (some [.push (.bytes (ByteArray.mk #[0x02]))])
       , .swap, .opcode "OP_CAT" ] : List StackOp) =
      [ .push (.bigint (Int.ofNat k)), .opcode "OP_SPLIT"
      , .push (.bigint (Int.ofNat (k - 1))), .opcode "OP_SPLIT"
      , .nip, .opcode "OP_BIN2NUM", .push (.bigint 2), .opcode "OP_MOD" ] ++
      [ .ifOp [.push (.bytes (ByteArray.mk #[0x03]))] (some [.push (.bytes (ByteArray.mk #[0x02]))])
      , .swap, .opcode "OP_CAT" ] := rfl
  rw [hSplitList, Stack.Eval.runOps_append, hStepPre]
  dsimp only
  rw [Stack.Eval.runOps.eq_2]
  simp only [StackState.pop?, asBool?]
  dsimp only [k] at hReadLast
  rw [hReadLast]
  have hParIff : Int.tmod (decodeMinimalLE (ByteArray.mk #[pt.get (2 * k - 1) hLastLt])) 2 ≠ 0 ↔
      (pt.get (2 * k - 1) hLastLt).toNat % 2 = 1 := by
    rw [nist_tmod2_ne_zero_iff, hMod]
    simp only [Int.ofNat_eq_natCast]
    omega
  by_cases hOdd : (pt.get (2 * k - 1) hLastLt).toNat % 2 = 1
  · have hNe0 : decide (Int.tmod (decodeMinimalLE (ByteArray.mk #[pt.get (2 * k - 1) hLastLt])) 2 ≠ 0) = true :=
      decide_eq_true (hParIff.mpr hOdd)
    rw [hNe0, if_pos hOdd]
    simp [runOps, stepNonIf, runOpcode, applySwap, liftBytesBin, popN, StackState.pop?, StackState.push, asBytes?, asBytesNum?, k]
  · have hNe0F : decide (Int.tmod (decodeMinimalLE (ByteArray.mk #[pt.get (2 * k - 1) hLastLt])) 2 ≠ 0) = false :=
      decide_eq_false (fun h => hOdd (hParIff.mp h))
    rw [hNe0F, if_neg hOdd]
    simp [runOps, stepNonIf, runOpcode, applySwap, liftBytesBin, popN, StackState.pop?, StackState.push, asBytes?, asBytesNum?, k]

private theorem runOps_cEncodeCompressedOps_abort {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (s : StackState) (pt : ByteArray) (rest : List Value)
    (hBad : ¬ (pt.size = 2 * nc.coordBytes ∧
               NistEC.beToInt pt 0 nc.coordBytes < nc.p ∧
               NistEC.beToInt pt nc.coordBytes nc.coordBytes < nc.p))
    (hStk : s.stack = .vBytes pt :: rest) :
    ∃ e, runOps (cEncodeCompressedOps c) s = .error e := by
  unfold cEncodeCompressedOps
  rw [Stack.Eval.runOps_append]
  obtain ⟨e, hErr⟩ := runOps_cEmitPointCanonVerify_abort hB s pt rest hBad hStk
  exact ⟨e, by rw [hErr]⟩

/-! ### All 14 public `ANF.Eval.callBuiltin?` ↔ `Stack.Eval.runOps` simulation theorems -/

theorem runOps_emitP256Add_sim (s0 : StackState) (a b : ByteArray) (rest : List Value)
    (hStk : s0.stack = .vBytes b :: .vBytes a :: rest) :
    (∃ vRes, ANF.Eval.callBuiltin? "p256Add" [.vBytes a, .vBytes b] = .ok (some vRes) ∧
             runOps emitP256Add s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "p256Add" [.vBytes a, .vBytes b] = .error e1 ∧
              runOps emitP256Add s0 = .error e2) := by
  have hDef : emitP256Add = cAddOps p256Params := rfl
  rw [hDef]
  by_cases h : NistEC.cAddValid NistEC.p256Params a b
  · left
    refine ⟨.vBytes (ANF.Eval.Crypto.p256Add a b), ?_, ?_, trivial⟩
    · simp only [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, pure, Except.pure]; rw [if_pos h]
    · exact runOps_cAddOps_valid p256Bridge s0 a b rest h hStk
  · right
    obtain ⟨e2, he2⟩ := runOps_cAddOps_abort p256Bridge s0 a b rest h hStk
    exact ⟨.assertFailed, e2, by simp only [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?]; rw [if_neg h], he2⟩

theorem runOps_emitP256Mul_sim (s0 : StackState) (pt : ByteArray) (k : Int) (rest : List Value)
    (hStk : s0.stack = .vBigint k :: .vBytes pt :: rest) :
    (∃ vRes, ANF.Eval.callBuiltin? "p256Mul" [.vBytes pt, .vBigint k] = .ok (some vRes) ∧
             runOps emitP256Mul s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "p256Mul" [.vBytes pt, .vBigint k] = .error e1 ∧
              runOps emitP256Mul s0 = .error e2) := by
  have hDef : emitP256Mul = cEmitPointGate (cOnCurveOps p256Params NistEC.p256Params.b) p256Params ++ cEmitMulOps p256Params p256Group := rfl
  rw [hDef]
  by_cases h : NistEC.cMulValid NistEC.p256Params pt
  · left
    refine ⟨.vBytes (ANF.Eval.Crypto.p256Mul pt k), ?_, ?_, trivial⟩
    · simp only [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, pure, Except.pure]; rw [if_pos h]
    · exact runOps_cMulOps_valid p256Bridge s0 pt k rest h hStk
  · right
    obtain ⟨e2, he2⟩ := runOps_cMulOps_abort p256Bridge s0 pt k rest h hStk
    exact ⟨.assertFailed, e2, by simp only [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?]; rw [if_neg h], he2⟩

theorem runOps_emitP256MulGen_sim (s0 : StackState) (k : Int) (rest : List Value)
    (hStk : s0.stack = .vBigint k :: rest) :
    (∃ vRes, ANF.Eval.callBuiltin? "p256MulGen" [.vBigint k] = .ok (some vRes) ∧
             runOps emitP256MulGen s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "p256MulGen" [.vBigint k] = .error e1 ∧
              runOps emitP256MulGen s0 = .error e2) := by
  left
  refine ⟨.vBytes (ANF.Eval.Crypto.p256MulGen k), ?_, ?_, trivial⟩
  · simp [ANF.Eval.callBuiltin?, pure, Except.pure]
  · exact runOps_cMulGenOps_valid p256Bridge s0 k rest hStk

theorem runOps_emitP256Negate_sim (s0 : StackState) (pt : ByteArray) (rest : List Value)
    (hStk : s0.stack = .vBytes pt :: rest) :
    (∃ vRes, ANF.Eval.callBuiltin? "p256Negate" [.vBytes pt] = .ok (some vRes) ∧
             runOps emitP256Negate s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "p256Negate" [.vBytes pt] = .error e1 ∧
              runOps emitP256Negate s0 = .error e2) := by
  have hDef : emitP256Negate = cNegateOps p256Params := rfl
  rw [hDef]
  by_cases h : pt.size = 64 ∧
      NistEC.beToInt pt 0 32 < NistEC.p256Params.p ∧
      NistEC.beToInt pt 32 32 < NistEC.p256Params.p
  · left
    refine ⟨.vBytes (ANF.Eval.Crypto.p256Negate pt), ?_, ?_, trivial⟩
    · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, pure, Except.pure, h]
    · exact runOps_cNegateOps_valid p256Bridge s0 pt rest h.1 h.2.1 h.2.2 hStk
  · right
    obtain ⟨e2, he2⟩ := runOps_cNegateOps_abort p256Bridge s0 pt rest h hStk
    exact ⟨.assertFailed, e2, by simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, h], he2⟩

theorem runOps_emitP256OnCurve_sim (s0 : StackState) (pt : ByteArray) (rest : List Value)
    (hStk : s0.stack = .vBytes pt :: rest) :
    (∃ vRes, ANF.Eval.callBuiltin? "p256OnCurve" [.vBytes pt] = .ok (some vRes) ∧
             runOps emitP256OnCurve s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tBool) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "p256OnCurve" [.vBytes pt] = .error e1 ∧
              runOps emitP256OnCurve s0 = .error e2) := by
  have hDef : emitP256OnCurve = cOnCurveOps p256Params NistEC.p256Params.b := rfl
  rw [hDef]
  left
  refine ⟨.vBool (ANF.Eval.Crypto.p256OnCurve pt), ?_, ?_, trivial⟩
  · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, pure, Except.pure]
  · exact runOps_cOnCurveOps_total p256Bridge s0 pt rest hStk

theorem runOps_emitP256EncodeCompressed_sim (s0 : StackState) (pt : ByteArray) (rest : List Value)
    (hStk : s0.stack = .vBytes pt :: rest) :
    (∃ vRes, ANF.Eval.callBuiltin? "p256EncodeCompressed" [.vBytes pt] = .ok (some vRes) ∧
             runOps emitP256EncodeCompressed s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "p256EncodeCompressed" [.vBytes pt] = .error e1 ∧
              runOps emitP256EncodeCompressed s0 = .error e2) := by
  have hDef : emitP256EncodeCompressed = cEncodeCompressedOps p256Params := rfl
  rw [hDef]
  by_cases h : pt.size = 64 ∧
      NistEC.beToInt pt 0 32 < NistEC.p256Params.p ∧
      NistEC.beToInt pt 32 32 < NistEC.p256Params.p
  · left
    refine ⟨.vBytes (ANF.Eval.Crypto.p256EncodeCompressed pt), ?_, ?_, trivial⟩
    · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, pure, Except.pure, h]
    · exact runOps_cEncodeCompressedOps_valid p256Bridge (by decide) s0 pt rest h.1 h.2.1 h.2.2 hStk
  · right
    obtain ⟨e2, he2⟩ := runOps_cEncodeCompressedOps_abort p256Bridge s0 pt rest h hStk
    exact ⟨.assertFailed, e2, by simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, h], he2⟩

theorem runOps_emitVerifyECDSA_P256_sim (s0 : StackState) (msg sig pk : ByteArray) (rest : List Value)
    (hStk : s0.stack = .vBytes pk :: .vBytes sig :: .vBytes msg :: rest) :
    (∃ vRes, ANF.Eval.callBuiltin? "verifyECDSA_P256" [.vBytes msg, .vBytes sig, .vBytes pk] = .ok (some vRes) ∧
             runOps emitVerifyECDSA_P256 s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tBool) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "verifyECDSA_P256" [.vBytes msg, .vBytes sig, .vBytes pk] = .error e1 ∧
              runOps emitVerifyECDSA_P256 s0 = .error e2) := by
  by_cases h : (ANF.Eval.Crypto.sha256 msg).size ≥ 32
  · left
    refine ⟨.vBool (ANF.Eval.Crypto.verifyECDSA_P256 sig pk msg), ?_, ?_, trivial⟩
    · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, pure, Except.pure, h]
    · exact runOps_cEmitVerifyECDSAOps_valid p256Bridge s0 msg sig pk rest h hStk
  · right
    obtain ⟨e2, he2⟩ := runOps_cEmitVerifyECDSAOps_abort p256Bridge s0 msg sig pk rest (by omega) hStk
    exact ⟨.assertFailed, e2, by simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, h], he2⟩

theorem runOps_emitP384Add_sim (s0 : StackState) (a b : ByteArray) (rest : List Value)
    (hStk : s0.stack = .vBytes b :: .vBytes a :: rest) :
    (∃ vRes, ANF.Eval.callBuiltin? "p384Add" [.vBytes a, .vBytes b] = .ok (some vRes) ∧
             runOps emitP384Add s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "p384Add" [.vBytes a, .vBytes b] = .error e1 ∧
              runOps emitP384Add s0 = .error e2) := by
  have hDef : emitP384Add = cAddOps p384Params := rfl
  rw [hDef]
  by_cases h : NistEC.cAddValid NistEC.p384Params a b
  · left
    refine ⟨.vBytes (ANF.Eval.Crypto.p384Add a b), ?_, ?_, trivial⟩
    · simp only [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, pure, Except.pure]; rw [if_pos h]
    · exact runOps_cAddOps_valid p384Bridge s0 a b rest h hStk
  · right
    obtain ⟨e2, he2⟩ := runOps_cAddOps_abort p384Bridge s0 a b rest h hStk
    exact ⟨.assertFailed, e2, by simp only [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?]; rw [if_neg h], he2⟩

theorem runOps_emitP384Mul_sim (s0 : StackState) (pt : ByteArray) (k : Int) (rest : List Value)
    (hStk : s0.stack = .vBigint k :: .vBytes pt :: rest) :
    (∃ vRes, ANF.Eval.callBuiltin? "p384Mul" [.vBytes pt, .vBigint k] = .ok (some vRes) ∧
             runOps emitP384Mul s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "p384Mul" [.vBytes pt, .vBigint k] = .error e1 ∧
              runOps emitP384Mul s0 = .error e2) := by
  have hDef : emitP384Mul = cEmitPointGate (cOnCurveOps p384Params NistEC.p384Params.b) p384Params ++ cEmitMulOps p384Params p384Group := rfl
  rw [hDef]
  by_cases h : NistEC.cMulValid NistEC.p384Params pt
  · left
    refine ⟨.vBytes (ANF.Eval.Crypto.p384Mul pt k), ?_, ?_, trivial⟩
    · simp only [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, pure, Except.pure]; rw [if_pos h]
    · exact runOps_cMulOps_valid p384Bridge s0 pt k rest h hStk
  · right
    obtain ⟨e2, he2⟩ := runOps_cMulOps_abort p384Bridge s0 pt k rest h hStk
    exact ⟨.assertFailed, e2, by simp only [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?]; rw [if_neg h], he2⟩

theorem runOps_emitP384MulGen_sim (s0 : StackState) (k : Int) (rest : List Value)
    (hStk : s0.stack = .vBigint k :: rest) :
    (∃ vRes, ANF.Eval.callBuiltin? "p384MulGen" [.vBigint k] = .ok (some vRes) ∧
             runOps emitP384MulGen s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "p384MulGen" [.vBigint k] = .error e1 ∧
              runOps emitP384MulGen s0 = .error e2) := by
  left
  refine ⟨.vBytes (ANF.Eval.Crypto.p384MulGen k), ?_, ?_, trivial⟩
  · simp [ANF.Eval.callBuiltin?, pure, Except.pure]
  · exact runOps_cMulGenOps_valid p384Bridge s0 k rest hStk

theorem runOps_emitP384Negate_sim (s0 : StackState) (pt : ByteArray) (rest : List Value)
    (hStk : s0.stack = .vBytes pt :: rest) :
    (∃ vRes, ANF.Eval.callBuiltin? "p384Negate" [.vBytes pt] = .ok (some vRes) ∧
             runOps emitP384Negate s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "p384Negate" [.vBytes pt] = .error e1 ∧
              runOps emitP384Negate s0 = .error e2) := by
  have hDef : emitP384Negate = cNegateOps p384Params := rfl
  rw [hDef]
  by_cases h : pt.size = 96 ∧
      NistEC.beToInt pt 0 48 < NistEC.p384Params.p ∧
      NistEC.beToInt pt 48 48 < NistEC.p384Params.p
  · left
    refine ⟨.vBytes (ANF.Eval.Crypto.p384Negate pt), ?_, ?_, trivial⟩
    · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, pure, Except.pure, h]
    · exact runOps_cNegateOps_valid p384Bridge s0 pt rest h.1 h.2.1 h.2.2 hStk
  · right
    obtain ⟨e2, he2⟩ := runOps_cNegateOps_abort p384Bridge s0 pt rest h hStk
    exact ⟨.assertFailed, e2, by simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, h], he2⟩

theorem runOps_emitP384OnCurve_sim (s0 : StackState) (pt : ByteArray) (rest : List Value)
    (hStk : s0.stack = .vBytes pt :: rest) :
    (∃ vRes, ANF.Eval.callBuiltin? "p384OnCurve" [.vBytes pt] = .ok (some vRes) ∧
             runOps emitP384OnCurve s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tBool) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "p384OnCurve" [.vBytes pt] = .error e1 ∧
              runOps emitP384OnCurve s0 = .error e2) := by
  have hDef : emitP384OnCurve = cOnCurveOps p384Params NistEC.p384Params.b := rfl
  rw [hDef]
  left
  refine ⟨.vBool (ANF.Eval.Crypto.p384OnCurve pt), ?_, ?_, trivial⟩
  · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, pure, Except.pure]
  · exact runOps_cOnCurveOps_total p384Bridge s0 pt rest hStk

theorem runOps_emitP384EncodeCompressed_sim (s0 : StackState) (pt : ByteArray) (rest : List Value)
    (hStk : s0.stack = .vBytes pt :: rest) :
    (∃ vRes, ANF.Eval.callBuiltin? "p384EncodeCompressed" [.vBytes pt] = .ok (some vRes) ∧
             runOps emitP384EncodeCompressed s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "p384EncodeCompressed" [.vBytes pt] = .error e1 ∧
              runOps emitP384EncodeCompressed s0 = .error e2) := by
  have hDef : emitP384EncodeCompressed = cEncodeCompressedOps p384Params := rfl
  rw [hDef]
  by_cases h : pt.size = 96 ∧
      NistEC.beToInt pt 0 48 < NistEC.p384Params.p ∧
      NistEC.beToInt pt 48 48 < NistEC.p384Params.p
  · left
    refine ⟨.vBytes (ANF.Eval.Crypto.p384EncodeCompressed pt), ?_, ?_, trivial⟩
    · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, pure, Except.pure, h]
    · exact runOps_cEncodeCompressedOps_valid p384Bridge (by decide) s0 pt rest h.1 h.2.1 h.2.2 hStk
  · right
    obtain ⟨e2, he2⟩ := runOps_cEncodeCompressedOps_abort p384Bridge s0 pt rest h hStk
    exact ⟨.assertFailed, e2, by simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, h], he2⟩

theorem runOps_emitVerifyECDSA_P384_sim (s0 : StackState) (msg sig pk : ByteArray) (rest : List Value)
    (hStk : s0.stack = .vBytes pk :: .vBytes sig :: .vBytes msg :: rest) :
    (∃ vRes, ANF.Eval.callBuiltin? "verifyECDSA_P384" [.vBytes msg, .vBytes sig, .vBytes pk] = .ok (some vRes) ∧
             runOps emitVerifyECDSA_P384 s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tBool) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "verifyECDSA_P384" [.vBytes msg, .vBytes sig, .vBytes pk] = .error e1 ∧
              runOps emitVerifyECDSA_P384 s0 = .error e2) := by
  by_cases h : (ANF.Eval.Crypto.sha256 msg).size ≥ 32
  · left
    refine ⟨.vBool (ANF.Eval.Crypto.verifyECDSA_P384 sig pk msg), ?_, ?_, trivial⟩
    · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, pure, Except.pure, h]
    · exact runOps_cEmitVerifyECDSAOps_valid p384Bridge s0 msg sig pk rest h hStk
  · right
    obtain ⟨e2, he2⟩ := runOps_cEmitVerifyECDSAOps_abort p384Bridge s0 msg sig pk rest (by omega) hStk
    exact ⟨.assertFailed, e2, by simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, h], he2⟩

/-! ### `noFlatIfTokens` for all 14 P-256 and P-384 emitters -/

private theorem noFlatIfTokens_reverseLoop : ∀ n, noFlatIfTokens (P256P384.reverseLoop n) = true
  | 0 => by simp [P256P384.reverseLoop, noFlatIfTokens]
  | n + 1 => by
      unfold P256P384.reverseLoop
      rw [noFlatIfTokens_append, noFlatIfTokens_reverseLoop n]
      simp [P256P384.reverseStep, noFlatIfTokens]

private theorem noFlatIfTokens_cRev {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc) :
    noFlatIfTokens c.reverseBytes = true := by
  rw [hB.rev_eq, noFlatIfTokens_append, noFlatIfTokens_append, noFlatIfTokens_reverseLoop]
  simp [noFlatIfTokens]

private theorem noFlatIfTokens_init (nms : List (Option String)) :
    noFlatIfTokens (Tracker.init nms).ops.toList = true := by
  simp [Tracker.init, noFlatIfTokens]

private theorem noFlatIfTokens_withNm {t : Tracker} (nm' : Array (Option String))
    (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens ({ t with nm := nm' } : Tracker).ops.toList = true := h

private theorem noFlatIfTokens_pushOp {ops : Array StackOp} (op : StackOp)
    (hT : noFlatIfTokens ops.toList = true) (hO : noFlatIfTokens [op] = true) :
    noFlatIfTokens (ops.push op).toList = true := by
  simp [Array.toList_push, noFlatIfTokens_append, hT, hO]

private theorem noFlatIfTokens_appendOps {ops : Array StackOp} (xs : List StackOp)
    (hT : noFlatIfTokens ops.toList = true) (hX : noFlatIfTokens xs = true) :
    noFlatIfTokens (ops ++ xs.toArray).toList = true := by
  simp [Array.toList_append, noFlatIfTokens_append, hT, hX]

private theorem noFlatIfTokens_pushInt {t : Tracker} (n : String) (v : Int)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (t.pushInt n v).ops.toList = true := by
  simp [Tracker.pushInt, Tracker.emit, Array.toList_push, noFlatIfTokens_append, h, noFlatIfTokens]

private theorem noFlatIfTokens_pushBytes {t : Tracker} (n : String) (bs : ByteArray)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (t.pushBytes n bs).ops.toList = true := by
  simp [Tracker.pushBytes, Tracker.emit, Array.toList_push, noFlatIfTokens_append, h, noFlatIfTokens]

private theorem noFlatIfTokens_dup {t : Tracker} (n : String)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (t.dup n).ops.toList = true := by
  simp [Tracker.dup, Tracker.emit, Array.toList_push, noFlatIfTokens_append, h, noFlatIfTokens]

private theorem noFlatIfTokens_drop {t : Tracker}
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens t.drop.ops.toList = true := by
  simp [Tracker.drop, Tracker.emit, Array.toList_push, noFlatIfTokens_append, h, noFlatIfTokens]

private theorem noFlatIfTokens_over {t : Tracker} (n : String)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (t.over n).ops.toList = true := by
  simp [Tracker.over, Tracker.emit, Array.toList_push, noFlatIfTokens_append, h, noFlatIfTokens]

private theorem noFlatIfTokens_swap {t : Tracker}
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens t.swap.ops.toList = true := by
  by_cases hs : 2 ≤ t.nm.size <;>
    simp [Tracker.swap, Tracker.emit, hs, Array.toList_push, noFlatIfTokens_append, h, noFlatIfTokens]

private theorem noFlatIfTokens_rot {t : Tracker}
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens t.rot.ops.toList = true := by
  by_cases hs : 3 ≤ t.nm.size <;>
    simp [Tracker.rot, Tracker.emit, hs, Array.toList_push, noFlatIfTokens_append, h, noFlatIfTokens]

private theorem noFlatIfTokens_rename {t : Tracker} (n : String)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (t.rename n).ops.toList = true := by
  by_cases hs : 0 < t.nm.size <;> simp [Tracker.rename, hs, h]

private theorem noFlatIfTokens_pick {t : Tracker} (d : Nat) (n : String)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (t.pick d n).ops.toList = true := by
  cases d with
  | zero => exact noFlatIfTokens_dup n h
  | succ d =>
    cases d with
    | zero => exact noFlatIfTokens_over n h
    | succ d =>
        unfold Tracker.pick
        simp [Tracker.emit, Array.toList_push, noFlatIfTokens_append, h, noFlatIfTokens]

private theorem noFlatIfTokens_roll {t : Tracker} (d : Nat)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (t.roll d).ops.toList = true := by
  cases d with
  | zero => exact h
  | succ d =>
    cases d with
    | zero => exact noFlatIfTokens_swap h
    | succ d =>
      cases d with
      | zero => exact noFlatIfTokens_rot h
      | succ d =>
          unfold Tracker.roll
          by_cases hs : d + 1 + 1 + 1 + 1 ≤ t.nm.size <;>
            simp [Tracker.emit, hs, Array.toList_push, noFlatIfTokens_append, h, noFlatIfTokens]

private theorem noFlatIfTokens_copyToTop {t : Tracker} (a b : String)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (t.copyToTop a b).ops.toList = true :=
  noFlatIfTokens_pick (t.findDepth a) b h

private theorem noFlatIfTokens_toTop {t : Tracker} (a : String)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (t.toTop a).ops.toList = true :=
  noFlatIfTokens_roll (t.findDepth a) h

private theorem noFlatIfTokens_rawBlock {t : Tracker} (k : Nat) (p : Option String) (ops : List StackOp)
    (hT : noFlatIfTokens t.ops.toList = true) (hO : noFlatIfTokens ops = true) :
    noFlatIfTokens (t.rawBlock k p ops).ops.toList = true := by
  rw [rawBlock_ops_toList, noFlatIfTokens_append, hT, hO]; rfl

private theorem noFlatIfTokens_cPushFieldP {t : Tracker} (n : String) (c : P256P384.CurveParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cPushFieldP t n c).ops.toList = true :=
  noFlatIfTokens_pushInt n c.fieldP h

private theorem noFlatIfTokens_cPushGroupN {t : Tracker} (n : String) (g : P256P384.GroupParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cPushGroupN t n g).ops.toList = true :=
  noFlatIfTokens_pushInt n g.n h

private theorem noFlatIfTokens_cFieldMod {t : Tracker} (a r : String) (c : P256P384.CurveParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cFieldMod t a r c).ops.toList = true := by
  unfold cFieldMod; dsimp only
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [fieldModOpsP, noFlatIfTokens])
  apply noFlatIfTokens_cPushFieldP _ _
  exact noFlatIfTokens_toTop _ h

private theorem noFlatIfTokens_cFieldAdd {t : Tracker} (a b r : String) (c : P256P384.CurveParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cFieldAdd t a b r c).ops.toList = true := by
  unfold cFieldAdd; dsimp only
  apply noFlatIfTokens_cFieldMod _ _ _
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_toTop _
  exact noFlatIfTokens_toTop _ h

private theorem noFlatIfTokens_cFieldSub {t : Tracker} (a b r : String) (c : P256P384.CurveParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cFieldSub t a b r c).ops.toList = true := by
  unfold cFieldSub; dsimp only
  apply noFlatIfTokens_cFieldMod _ _ _
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_toTop _
  exact noFlatIfTokens_toTop _ h

private theorem noFlatIfTokens_cFieldMul {t : Tracker} (a b r : String) (c : P256P384.CurveParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cFieldMul t a b r c).ops.toList = true := by
  unfold cFieldMul; dsimp only
  apply noFlatIfTokens_cFieldMod _ _ _
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_toTop _
  exact noFlatIfTokens_toTop _ h

private theorem noFlatIfTokens_cFieldMulConst {t : Tracker} (a : String) (k : Int) (r : String)
    (c : P256P384.CurveParams) (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (cFieldMulConst t a k r c).ops.toList = true := by
  unfold cFieldMulConst; dsimp only
  split
  · apply noFlatIfTokens_cFieldMod _ _ _
    apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
    exact noFlatIfTokens_toTop _ h
  · apply noFlatIfTokens_cFieldMod _ _ _
    apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
    exact noFlatIfTokens_toTop _ h

private theorem noFlatIfTokens_cFieldSqr {t : Tracker} (a r : String) (c : P256P384.CurveParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cFieldSqr t a r c).ops.toList = true := by
  unfold cFieldSqr; dsimp only
  apply noFlatIfTokens_cFieldMul _ _ _ _
  exact noFlatIfTokens_copyToTop _ _ h

private theorem noFlatIfTokens_cFieldInvLoop : ∀ k exp t a c,
    noFlatIfTokens t.ops.toList = true → noFlatIfTokens (cFieldInvLoop k exp t a c).ops.toList = true
  | 0, _, _, _, _, h => h
  | k + 1, exp, t, a, c, h => by
      unfold cFieldInvLoop; dsimp only
      apply noFlatIfTokens_cFieldInvLoop k exp _ a c
      split
      · apply noFlatIfTokens_rename _
        apply noFlatIfTokens_cFieldMul _ _ _ _
        apply noFlatIfTokens_copyToTop _ _
        apply noFlatIfTokens_rename _
        exact noFlatIfTokens_cFieldSqr _ _ _ h
      · apply noFlatIfTokens_rename _
        exact noFlatIfTokens_cFieldSqr _ _ _ h

private theorem noFlatIfTokens_cFieldInv {t : Tracker} (a r : String) (c : P256P384.CurveParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cFieldInv t a r c).ops.toList = true := by
  unfold cFieldInv; dsimp only
  apply noFlatIfTokens_rename _
  apply noFlatIfTokens_toTop _
  apply noFlatIfTokens_drop
  apply noFlatIfTokens_toTop _
  apply noFlatIfTokens_cFieldInvLoop
  exact noFlatIfTokens_copyToTop _ _ h

private theorem noFlatIfTokens_cFieldPowLoop : ∀ k exp t b c,
    noFlatIfTokens t.ops.toList = true → noFlatIfTokens (cFieldPowLoop k exp t b c).ops.toList = true
  | 0, _, _, _, _, h => h
  | k + 1, exp, t, b, c, h => by
      unfold cFieldPowLoop; dsimp only
      apply noFlatIfTokens_cFieldPowLoop k exp _ b c
      split
      · apply noFlatIfTokens_rename _
        apply noFlatIfTokens_cFieldMul _ _ _ _
        apply noFlatIfTokens_copyToTop _ _
        apply noFlatIfTokens_rename _
        exact noFlatIfTokens_cFieldSqr _ _ _ h
      · apply noFlatIfTokens_rename _
        exact noFlatIfTokens_cFieldSqr _ _ _ h

private theorem noFlatIfTokens_cFieldPow {t : Tracker} (b : String) (exp : Int) (r : String)
    (c : P256P384.CurveParams) (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (cFieldPow t b exp r c).ops.toList = true := by
  unfold cFieldPow; dsimp only
  apply noFlatIfTokens_rename _
  apply noFlatIfTokens_toTop _
  apply noFlatIfTokens_drop
  apply noFlatIfTokens_toTop _
  apply noFlatIfTokens_cFieldPowLoop
  exact noFlatIfTokens_copyToTop _ _ h

private theorem noFlatIfTokens_cGroupMod {t : Tracker} (a r : String) (g : P256P384.GroupParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cGroupMod t a r g).ops.toList = true := by
  unfold cGroupMod; dsimp only
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [groupModOpsP, noFlatIfTokens])
  apply noFlatIfTokens_cPushGroupN _ _
  exact noFlatIfTokens_toTop _ h

private theorem noFlatIfTokens_cEmitScalarReduce {t : Tracker} (r : String) (g : P256P384.GroupParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cEmitScalarReduce t r g).ops.toList = true := by
  unfold cEmitScalarReduce; dsimp only
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [groupModOpsP, noFlatIfTokens])
  exact noFlatIfTokens_cPushGroupN _ _ h

private theorem noFlatIfTokens_cGroupMul {t : Tracker} (a b r : String) (g : P256P384.GroupParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cGroupMul t a b r g).ops.toList = true := by
  unfold cGroupMul; dsimp only
  apply noFlatIfTokens_cGroupMod _ _ _
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_toTop _
  exact noFlatIfTokens_toTop _ h

private theorem noFlatIfTokens_cGroupInvLoop : ∀ k exp t a g,
    noFlatIfTokens t.ops.toList = true → noFlatIfTokens (cGroupInvLoop k exp t a g).ops.toList = true
  | 0, _, _, _, _, h => h
  | k + 1, exp, t, a, g, h => by
      unfold cGroupInvLoop; dsimp only
      apply noFlatIfTokens_cGroupInvLoop k exp _ a g
      split
      · apply noFlatIfTokens_rename _
        apply noFlatIfTokens_cGroupMul _ _ _ _
        apply noFlatIfTokens_copyToTop _ _
        apply noFlatIfTokens_rename _
        apply noFlatIfTokens_cGroupMul _ _ _ _
        exact noFlatIfTokens_copyToTop _ _ h
      · apply noFlatIfTokens_rename _
        apply noFlatIfTokens_cGroupMul _ _ _ _
        exact noFlatIfTokens_copyToTop _ _ h

private theorem noFlatIfTokens_cGroupInv {t : Tracker} (a r : String) (g : P256P384.GroupParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cGroupInv t a r g).ops.toList = true := by
  unfold cGroupInv; dsimp only
  apply noFlatIfTokens_rename _
  apply noFlatIfTokens_toTop _
  apply noFlatIfTokens_drop
  apply noFlatIfTokens_toTop _
  apply noFlatIfTokens_cGroupInvLoop
  exact noFlatIfTokens_copyToTop _ _ h

private theorem noFlatIfTokens_cDecomposePoint {t : Tracker} {c : P256P384.CurveParams}
    {g : P256P384.GroupParams} {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (pt x y : String) (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (cDecomposePoint t pt x y c).ops.toList = true := by
  unfold cDecomposePoint; dsimp only
  have hConv : noFlatIfTokens (c.reverseBytes ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"]) = true := by
    rw [noFlatIfTokens_append, noFlatIfTokens_cRev hB]; simp [noFlatIfTokens]
  apply noFlatIfTokens_swap
  apply noFlatIfTokens_rawBlock _ _ _ _ hConv
  apply noFlatIfTokens_toTop _
  apply noFlatIfTokens_rawBlock _ _ _ _ hConv
  apply noFlatIfTokens_withNm _
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [emitPointLenVerify, noFlatIfTokens])
  exact noFlatIfTokens_toTop _ h

private theorem noFlatIfTokens_cComposePoint {t : Tracker} {c : P256P384.CurveParams}
    {g : P256P384.GroupParams} {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (x y r : String) (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (cComposePoint t x y r c).ops.toList = true := by
  unfold cComposePoint; dsimp only
  have hToBE : noFlatIfTokens ([.push (.bigint (Int.ofNat (c.coordBytes + 1))), .opcode "OP_NUM2BIN",
      .push (.bigint (Int.ofNat c.coordBytes)), .opcode "OP_SPLIT", .drop] ++ c.reverseBytes) = true := by
    rw [noFlatIfTokens_append, noFlatIfTokens_cRev hB]; simp [noFlatIfTokens]
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_toTop _
  apply noFlatIfTokens_toTop _
  apply noFlatIfTokens_rawBlock _ _ _ _ hToBE
  apply noFlatIfTokens_toTop _
  apply noFlatIfTokens_rawBlock _ _ _ _ hToBE
  exact noFlatIfTokens_toTop _ h

private theorem noFlatIfTokens_cEmitCanonicityGuard {t : Tracker} (x y : String) (c : P256P384.CurveParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cEmitCanonicityGuard t x y c).ops.toList = true := by
  unfold cEmitCanonicityGuard; dsimp only
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_toTop _; apply noFlatIfTokens_toTop _
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_cPushFieldP _ _; apply noFlatIfTokens_copyToTop _ _
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_cPushFieldP _ _
  exact noFlatIfTokens_copyToTop _ _ h

private theorem noFlatIfTokens_cEmitCoordCanonVerify {t : Tracker} (x y : String) (c : P256P384.CurveParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cEmitCoordCanonVerify t x y c).ops.toList = true := by
  unfold cEmitCoordCanonVerify; dsimp only
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_toTop _; apply noFlatIfTokens_toTop _
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_cPushFieldP _ _; apply noFlatIfTokens_copyToTop _ _
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_cPushFieldP _ _
  exact noFlatIfTokens_copyToTop _ _ h

private theorem noFlatIfTokens_cEmitLengthGate {t : Tracker} (name : String) (want : Nat) (flag : String)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cEmitLengthGate t name want flag).ops.toList = true := by
  unfold cEmitLengthGate; dsimp only
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  exact noFlatIfTokens_toTop _ h

private theorem noFlatIfTokens_cEmitSigRangeGate {t : Tracker} (g : P256P384.GroupParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cEmitSigRangeGate t g).ops.toList = true := by
  unfold cEmitSigRangeGate; dsimp only
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_cPushGroupN _ _; apply noFlatIfTokens_copyToTop _ _
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_copyToTop _ _
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_cPushGroupN _ _; apply noFlatIfTokens_copyToTop _ _
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  exact noFlatIfTokens_copyToTop _ _ h

private theorem noFlatIfTokens_cSelectCoord {t : Tracker} (a d co r : String) (c : P256P384.CurveParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cSelectCoord t a d co r c).ops.toList = true := by
  unfold cSelectCoord; dsimp only
  apply noFlatIfTokens_cFieldAdd _ _ _ _
  apply noFlatIfTokens_cFieldMul _ _ _ _
  apply noFlatIfTokens_cFieldSub _ _ _ _
  exact noFlatIfTokens_copyToTop _ _ h

local macro "peel_no_flat_if" : tactic => `(tactic|
  repeat first
    | with_reducible exact noFlatIfTokens_init _
    | with_reducible assumption
    | with_reducible apply noFlatIfTokens_cFieldMod _ _ _
    | with_reducible apply noFlatIfTokens_cFieldAdd _ _ _ _
    | with_reducible apply noFlatIfTokens_cFieldSub _ _ _ _
    | with_reducible apply noFlatIfTokens_cFieldMul _ _ _ _
    | with_reducible apply noFlatIfTokens_cFieldMulConst _ _ _ _
    | with_reducible apply noFlatIfTokens_cFieldSqr _ _ _
    | with_reducible apply noFlatIfTokens_cFieldInv _ _ _
    | with_reducible apply noFlatIfTokens_cFieldPow _ _ _ _
    | with_reducible apply noFlatIfTokens_cPushFieldP _ _
    | with_reducible apply noFlatIfTokens_cPushGroupN _ _
    | with_reducible apply noFlatIfTokens_cGroupMod _ _ _
    | with_reducible apply noFlatIfTokens_cEmitScalarReduce _ _
    | with_reducible apply noFlatIfTokens_cGroupMul _ _ _ _
    | with_reducible apply noFlatIfTokens_cGroupInv _ _ _
    | with_reducible apply noFlatIfTokens_cEmitCanonicityGuard _ _ _
    | with_reducible apply noFlatIfTokens_cEmitCoordCanonVerify _ _ _
    | with_reducible apply noFlatIfTokens_cEmitLengthGate _ _ _
    | with_reducible apply noFlatIfTokens_cEmitSigRangeGate _
    | with_reducible apply noFlatIfTokens_cSelectCoord _ _ _ _ _
    | (with_reducible apply noFlatIfTokens_rawBlock _ _ _ _ (by first | assumption | (simp [noFlatIfTokens]; done)))
    | with_reducible apply noFlatIfTokens_toTop _
    | with_reducible apply noFlatIfTokens_copyToTop _ _
    | with_reducible apply noFlatIfTokens_pushInt _ _
    | with_reducible apply noFlatIfTokens_pushBytes _ _
    | with_reducible apply noFlatIfTokens_drop
    | with_reducible apply noFlatIfTokens_swap
    | with_reducible apply noFlatIfTokens_rename _
    | with_reducible apply noFlatIfTokens_toAlt
    | with_reducible apply noFlatIfTokens_fromAlt _)

private theorem noFlatIfTokens_cEmitAffineInfinitySelect {t : Tracker}
    (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (cEmitAffineInfinitySelect t).ops.toList = true := by
  unfold cEmitAffineInfinitySelect; dsimp only; peel_no_flat_if

private theorem noFlatIfTokens_cAffineAdd {t : Tracker} (c : P256P384.CurveParams)
    (abortOnY0 : Bool := false)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cAffineAdd t c abortOnY0).ops.toList = true := by
  unfold cAffineAdd; dsimp only
  apply noFlatIfTokens_cEmitAffineInfinitySelect
  peel_no_flat_if
  cases abortOnY0 <;> simp only [↓reduceIte, Bool.false_eq_true] <;> peel_no_flat_if

private theorem noFlatIfTokens_cJacobianDouble {t : Tracker} (c : P256P384.CurveParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cJacobianDouble t c).ops.toList = true := by
  unfold cJacobianDouble; dsimp only; peel_no_flat_if

private theorem noFlatIfTokens_cJacobianToAffine {t : Tracker} (rx ry : String) (c : P256P384.CurveParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cJacobianToAffine t rx ry c).ops.toList = true := by
  unfold cJacobianToAffine; dsimp only; peel_no_flat_if

private theorem noFlatIfTokens_jacobianAddAffineOn {t : Tracker} (keepHR : Bool) (c : P256P384.CurveParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (jacobianAddAffineOn t keepHR c).ops.toList = true := by
  unfold jacobianAddAffineOn
  cases keepHR
  · simp only [Bool.false_eq_true, ↓reduceIte]; peel_no_flat_if
  · simp only [↓reduceIte]; peel_no_flat_if

private theorem noFlatIfTokens_buildJacobianAddAffineBody (initNm : Array (Option String))
    (c : P256P384.CurveParams) : noFlatIfTokens (buildJacobianAddAffineBody initNm c) = true :=
  noFlatIfTokens_jacobianAddAffineOn false c (by simp [noFlatIfTokens])

private theorem noFlatIfTokens_buildJacobianAddOrDoubleBody (initNm : Array (Option String))
    (c : P256P384.CurveParams) : noFlatIfTokens (buildJacobianAddOrDoubleBody initNm c) = true := by
  unfold buildJacobianAddOrDoubleBody; dsimp only
  peel_no_flat_if
  apply noFlatIfTokens_cJacobianDouble _
  peel_no_flat_if
  apply noFlatIfTokens_jacobianAddAffineOn true c
  peel_no_flat_if
  simp [noFlatIfTokens]

private theorem noFlatIfTokens_cMulIter {t : Tracker} (bit : Nat) (c : P256P384.CurveParams)
    (h : noFlatIfTokens t.ops.toList = true) : noFlatIfTokens (cMulIter t bit c).ops.toList = true := by
  unfold cMulIter; dsimp only
  apply noFlatIfTokens_pushOp _
  · peel_no_flat_if
    split
    · peel_no_flat_if; exact noFlatIfTokens_cJacobianDouble _ h
    · split
      · peel_no_flat_if; exact noFlatIfTokens_cJacobianDouble _ h
      · peel_no_flat_if; exact noFlatIfTokens_cJacobianDouble _ h
  · have hBody : ∀ nm, noFlatIfTokens (if bit = 0 then buildJacobianAddOrDoubleBody nm c else buildJacobianAddAffineBody nm c) = true := by
      intro nm; split
      · exact noFlatIfTokens_buildJacobianAddOrDoubleBody nm c
      · exact noFlatIfTokens_buildJacobianAddAffineBody nm c
    simp [noFlatIfTokens, hBody]

private theorem noFlatIfTokens_cMulIterLoop : ∀ n t c,
    noFlatIfTokens t.ops.toList = true → noFlatIfTokens (cMulIterLoop n t c).ops.toList = true
  | 0, _, c, h => noFlatIfTokens_cMulIter 0 c h
  | n + 1, _, c, h => noFlatIfTokens_cMulIterLoop n _ c (noFlatIfTokens_cMulIter (n + 1) c h)

private theorem noFlatIfTokens_cEmitMulOps {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc) :
    noFlatIfTokens (cEmitMulOps c g) = true := by
  unfold cEmitMulOps; dsimp only
  apply noFlatIfTokens_cComposePoint hB
  peel_no_flat_if
  apply noFlatIfTokens_cJacobianToAffine _ _ _
  apply noFlatIfTokens_cMulIterLoop
  peel_no_flat_if
  exact noFlatIfTokens_cDecomposePoint hB _ _ _ (noFlatIfTokens_init _)

private theorem noFlatIfTokens_decompressPubKey {t : Tracker} {c : P256P384.CurveParams}
    {g : P256P384.GroupParams} {nc : NistEC.Params} (hB : CurveBridge c g nc)
    (pk qx qy : String) (b se : Int) (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (decompressPubKey t pk qx qy c b se).ops.toList = true := by
  unfold decompressPubKey; dsimp only
  have hXConv : noFlatIfTokens (c.reverseBytes ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"]) = true := by
    rw [noFlatIfTokens_append, noFlatIfTokens_cRev hB]; simp [noFlatIfTokens]
  peel_no_flat_if
  dsimp only
  apply noFlatIfTokens_pushOp _ _ (by simp [noFlatIfTokens])
  peel_no_flat_if

private theorem noFlatIfTokens_cEmitVerifyECDSAOps {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc) (b se gx gy : Int) :
    noFlatIfTokens (cEmitVerifyECDSAOps c g b se gx gy) = true := by
  unfold cEmitVerifyECDSAOps; dsimp only
  have hEOps : noFlatIfTokens ([.opcode "OP_SHA256"] ++ emitReverse32Ops ++
      [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"]) = true := by
    unfold emitReverse32Ops
    rw [noFlatIfTokens_append, noFlatIfTokens_append, noFlatIfTokens_append, noFlatIfTokens_append,
        noFlatIfTokens_reverseLoop]
    simp [noFlatIfTokens]
  have hConv : noFlatIfTokens (c.reverseBytes ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"]) = true := by
    rw [noFlatIfTokens_append, noFlatIfTokens_cRev hB]; simp [noFlatIfTokens]
  peel_no_flat_if
  apply noFlatIfTokens_cAffineAdd _
  dsimp only
  apply noFlatIfTokens_cDecomposePoint hB
  apply noFlatIfTokens_cDecomposePoint hB
  peel_no_flat_if
  apply noFlatIfTokens_appendOps _ _ (noFlatIfTokens_cEmitMulOps hB)
  dsimp only
  peel_no_flat_if
  apply noFlatIfTokens_cComposePoint hB
  peel_no_flat_if
  apply noFlatIfTokens_appendOps _ _ (noFlatIfTokens_cEmitMulOps hB)
  dsimp only
  peel_no_flat_if
  apply noFlatIfTokens_decompressPubKey hB
  peel_no_flat_if

private theorem noFlatIfTokens_cAddOps {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc) : noFlatIfTokens (cAddOps c) = true := by
  unfold cAddOps; dsimp only
  apply noFlatIfTokens_cComposePoint hB
  apply noFlatIfTokens_cAffineAdd _ _
  peel_no_flat_if
  apply noFlatIfTokens_cDecomposePoint hB
  exact noFlatIfTokens_cDecomposePoint hB _ _ _ (noFlatIfTokens_init _)

private theorem noFlatIfTokens_cNegateOps {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc) : noFlatIfTokens (cNegateOps c) = true := by
  unfold cNegateOps; dsimp only
  apply noFlatIfTokens_cComposePoint hB
  peel_no_flat_if
  exact noFlatIfTokens_cDecomposePoint hB _ _ _ (noFlatIfTokens_init _)

private theorem noFlatIfTokens_cOnCurveOps {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc) (b : Int) : noFlatIfTokens (cOnCurveOps c b) = true := by
  unfold cOnCurveOps; dsimp only
  peel_no_flat_if
  apply noFlatIfTokens_cDecomposePoint hB
  peel_no_flat_if

private theorem noFlatIfTokens_cEmitPointGate (onCurveOps : List StackOp) (c : P256P384.CurveParams)
    (hOn : noFlatIfTokens onCurveOps = true) :
    noFlatIfTokens (cEmitPointGate onCurveOps c) = true := by
  unfold cEmitPointGate
  rw [noFlatIfTokens_append, noFlatIfTokens_append, hOn]
  simp [noFlatIfTokens]

private theorem noFlatIfTokens_cEmitPointCanonVerify {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc) :
    noFlatIfTokens (cEmitPointCanonVerify c) = true := by
  unfold cEmitPointCanonVerify; dsimp only
  peel_no_flat_if
  apply noFlatIfTokens_cDecomposePoint hB
  peel_no_flat_if

private theorem noFlatIfTokens_cEncodeCompressedOps {c : P256P384.CurveParams} {g : P256P384.GroupParams}
    {nc : NistEC.Params} (hB : CurveBridge c g nc) :
    noFlatIfTokens (cEncodeCompressedOps c) = true := by
  unfold cEncodeCompressedOps
  rw [noFlatIfTokens_append, noFlatIfTokens_cEmitPointCanonVerify hB]
  simp [noFlatIfTokens]

theorem noFlatIfTokens_emitP256Add : noFlatIfTokens emitP256Add = true :=
  noFlatIfTokens_cAddOps p256Bridge
theorem noFlatIfTokens_emitP256OnCurve : noFlatIfTokens emitP256OnCurve = true :=
  noFlatIfTokens_cOnCurveOps p256Bridge p256B
theorem noFlatIfTokens_emitP256Mul : noFlatIfTokens emitP256Mul = true := by
  unfold emitP256Mul
  rw [noFlatIfTokens_append, noFlatIfTokens_cEmitPointGate _ _ noFlatIfTokens_emitP256OnCurve,
      noFlatIfTokens_cEmitMulOps p256Bridge]; rfl
theorem noFlatIfTokens_emitP256MulGen : noFlatIfTokens emitP256MulGen = true := by
  unfold emitP256MulGen
  rw [noFlatIfTokens_append, noFlatIfTokens_emitP256Mul]; simp [noFlatIfTokens]
theorem noFlatIfTokens_emitP256Negate : noFlatIfTokens emitP256Negate = true :=
  noFlatIfTokens_cNegateOps p256Bridge
theorem noFlatIfTokens_emitP256EncodeCompressed : noFlatIfTokens emitP256EncodeCompressed = true :=
  noFlatIfTokens_cEncodeCompressedOps p256Bridge
theorem noFlatIfTokens_emitVerifyECDSA_P256 : noFlatIfTokens emitVerifyECDSA_P256 = true :=
  noFlatIfTokens_cEmitVerifyECDSAOps p256Bridge p256B p256SqrtExp p256GX p256GY

theorem noFlatIfTokens_emitP384Add : noFlatIfTokens emitP384Add = true :=
  noFlatIfTokens_cAddOps p384Bridge
theorem noFlatIfTokens_emitP384OnCurve : noFlatIfTokens emitP384OnCurve = true :=
  noFlatIfTokens_cOnCurveOps p384Bridge p384B
theorem noFlatIfTokens_emitP384Mul : noFlatIfTokens emitP384Mul = true := by
  unfold emitP384Mul
  rw [noFlatIfTokens_append, noFlatIfTokens_cEmitPointGate _ _ noFlatIfTokens_emitP384OnCurve,
      noFlatIfTokens_cEmitMulOps p384Bridge]; rfl
theorem noFlatIfTokens_emitP384MulGen : noFlatIfTokens emitP384MulGen = true := by
  unfold emitP384MulGen
  rw [noFlatIfTokens_append, noFlatIfTokens_emitP384Mul]; simp [noFlatIfTokens]
theorem noFlatIfTokens_emitP384Negate : noFlatIfTokens emitP384Negate = true :=
  noFlatIfTokens_cNegateOps p384Bridge
theorem noFlatIfTokens_emitP384EncodeCompressed : noFlatIfTokens emitP384EncodeCompressed = true :=
  noFlatIfTokens_cEncodeCompressedOps p384Bridge
theorem noFlatIfTokens_emitVerifyECDSA_P384 : noFlatIfTokens emitVerifyECDSA_P384 = true :=
  noFlatIfTokens_cEmitVerifyECDSAOps p384Bridge p384B p384SqrtExp p384GX p384GY

end NistEcProof
end CompSim
end RunarVerification.Stack
