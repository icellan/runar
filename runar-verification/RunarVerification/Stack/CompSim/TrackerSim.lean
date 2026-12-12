import RunarVerification.Stack.Ec
import RunarVerification.Stack.Eval
import RunarVerification.Stack.Sim
import RunarVerification.Stack.CompSim.StatefulHelpers

/-!
# Compositional Simulation — Reusable `Stack.Ec.Tracker` Execution Library (`TrackerSim`)

Provides a clean, zero-axiom, zero-`sorry`, zero-`native_decide` symbolic
execution framework for `RunarVerification.Stack.Ec.Tracker` (shared by
`Stack.BabyBear`, `Stack.Ec`, `Stack.P256P384`, `Stack.Blake3`, and
`Stack.SlhDsa`).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace TrackerSim

open RunarVerification.ANF.Eval (Value)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps stepNonIf)
open RunarVerification.Stack.Ec (Tracker)

/-! ## 1. Core Invariant & Slot Lookup -/

/-- Execution invariant for `Stack.Ec.Tracker`: running `t.ops.toList` on `s0`
succeeds with `{ s0 with stack := vals ++ rest }` where `vals.length = t.nm.size`
(top-first, matching `t.nm.toList.reverse`). -/
def TrackerRun (t : Tracker) (s0 : StackState) (vals rest : List Value) : Prop :=
  vals.length = t.nm.size ∧
  runOps t.ops.toList s0 = .ok { s0 with stack := vals ++ rest }

/-- Lookup the runtime `Value` at the topmost slot named `name` in `nmTop` (top-first). -/
def lookupSlot (nmTop : List (Option String)) (vals : List Value) (name : String) : Option Value :=
  match Tracker.findDepthAux name nmTop with
  | some d => vals[d]?
  | none   => none

theorem findDepthAux_some_lt : ∀ (name : String) (xs : List (Option String)) (d : Nat),
    Tracker.findDepthAux name xs = some d → d < xs.length ∧ xs[d]? = some (some name)
  | _, [], _, h => by simp [Tracker.findDepthAux] at h
  | name, x :: xs, d, h => by
      unfold Tracker.findDepthAux at h
      by_cases hx : (x == some name) = true
      · simp only [hx, ↓reduceIte, Option.some.injEq] at h
        subst h
        exact ⟨Nat.zero_lt_succ _, by simp [beq_iff_eq.mp hx]⟩
      · simp only [hx, Bool.false_eq_true, ↓reduceIte] at h
        cases hRec : Tracker.findDepthAux name xs with
        | none => rw [hRec] at h; cases h
        | some d' =>
            rw [hRec] at h
            simp only [Option.map_some, Option.some.injEq] at h
            subst h
            have ih := findDepthAux_some_lt name xs d' hRec
            exact ⟨Nat.succ_lt_succ ih.1, ih.2⟩

theorem findDepthAux_cons_eq (name : String) (xs : List (Option String)) :
    Tracker.findDepthAux name (some name :: xs) = some 0 := by
  simp [Tracker.findDepthAux]

theorem findDepthAux_cons_ne {name : String} {x : Option String} (xs : List (Option String))
    (hNe : x ≠ some name) :
    Tracker.findDepthAux name (x :: xs) = (Tracker.findDepthAux name xs).map (· + 1) := by
  have hB : (x == some name) = false := beq_eq_false_iff_ne.mpr hNe
  simp [Tracker.findDepthAux, hB]

theorem lookupSlot_cons_eq (name : String) (xs : List (Option String)) (v : Value) (vs : List Value) :
    lookupSlot (some name :: xs) (v :: vs) name = some v := by
  simp [lookupSlot, findDepthAux_cons_eq]

theorem lookupSlot_cons_ne {name : String} {x : Option String} (xs : List (Option String))
    (v : Value) (vs : List Value) (hNe : x ≠ some name) :
    lookupSlot (x :: xs) (v :: vs) name = lookupSlot xs vs name := by
  unfold lookupSlot
  rw [findDepthAux_cons_ne xs hNe]
  cases Tracker.findDepthAux name xs with
  | none => rfl
  | some d => rfl

theorem lookupSlot_eraseIdx_of_ne :
    ∀ (xs : List (Option String)) (vs : List Value) (d : Nat) (other : String),
      d < xs.length →
      vs.length = xs.length →
      xs[d]? ≠ some (some other) →
      lookupSlot (xs.eraseIdx d) (vs.eraseIdx d) other = lookupSlot xs vs other
  | [], _, _, _, hLt, _, _ => by simp at hLt
  | x :: xs, [], _, _, _, hLen, _ => by simp at hLen
  | x :: xs, v :: vs, 0, other, _, _, hNe => by
      simp only [List.getElem?_cons_zero, ne_eq] at hNe
      have hXNe : x ≠ some other := fun h => hNe (by rw [h])
      simp only [List.eraseIdx_zero, List.tail_cons]
      exact (lookupSlot_cons_ne xs v vs hXNe).symm
  | x :: xs, v :: vs, d + 1, other, hLt, hLen, hNe => by
      simp only [List.eraseIdx_cons_succ]
      by_cases hx : x = some other
      · subst hx
        simp [lookupSlot_cons_eq]
      · rw [lookupSlot_cons_ne _ v _ hx, lookupSlot_cons_ne _ v _ hx]
        simp only [List.length_cons] at hLt hLen
        simp only [List.getElem?_cons_succ] at hNe
        exact lookupSlot_eraseIdx_of_ne xs vs d other (by omega) (by omega) hNe

theorem lookupSlot_moveToTop_ne {xs : List (Option String)} {vs : List Value}
    {d : Nat} {nm other : String} (v : Value)
    (hLt : d < xs.length) (hLen : vs.length = xs.length)
    (hAt : xs[d]? = some (some nm)) (hNe : nm ≠ other) :
    lookupSlot (some nm :: xs.eraseIdx d) (v :: vs.eraseIdx d) other = lookupSlot xs vs other := by
  rw [lookupSlot_cons_ne _ v _ (fun h => hNe (Option.some.inj h))]
  exact lookupSlot_eraseIdx_of_ne xs vs d other hLt hLen
    (by rw [hAt]; intro h; exact hNe (Option.some.inj (Option.some.inj h)))

/-! ### Array ↔ Top-First List Equivalences -/

theorem toList_reverse_push (a : Array (Option String)) (x : Option String) :
    (a.push x).toList.reverse = x :: a.toList.reverse := by
  simp [Array.toList_push]

theorem toList_reverse_pop (a : Array (Option String)) :
    a.pop.toList.reverse = a.toList.reverse.drop 1 := by
  rw [Array.toList_pop]
  cases h : a.toList.reverse with
  | nil =>
      have hl : a.toList = [] := List.reverse_eq_nil_iff.mp h
      rw [hl]; rfl
  | cons x xs =>
      have hl : a.toList = xs.reverse ++ [x] := by
        have := congrArg List.reverse h; simpa using this
      rw [hl, List.dropLast_concat]
      simp

theorem toList_reverse_set!_top (a : Array (Option String)) (x : Option String) (hPos : 0 < a.size) :
    (a.set! (a.size - 1) x).toList.reverse = x :: a.toList.reverse.tail := by
  rw [Array.set!_eq_setIfInBounds, Array.toList_setIfInBounds]
  cases h : a.toList.reverse with
  | nil =>
      have hl : a.toList = [] := List.reverse_eq_nil_iff.mp h
      have : a.size = 0 := by rw [← Array.length_toList, hl]; rfl
      omega
  | cons y ys =>
      have hl : a.toList = ys.reverse ++ [y] := by
        have := congrArg List.reverse h; simpa using this
      have hSz : a.size - 1 = ys.length := by
        rw [← Array.length_toList, hl]; simp
      rw [hl, hSz, List.set_append]
      simp

theorem toList_reverse_eraseIdxIfInBounds (a : Array (Option String)) (d : Nat) (hd : d < a.size) :
    (a.eraseIdxIfInBounds (a.size - 1 - d)).toList.reverse = a.toList.reverse.eraseIdx d := by
  rw [Array.toList_eraseIdxIfInBounds]
  have h1 : ∀ (xs : List (Option String)) (k : Nat), k < xs.length →
      (xs.eraseIdx (xs.length - 1 - k)).reverse = xs.reverse.eraseIdx k := by
    intro xs k hk
    rw [List.eraseIdx_eq_take_drop_succ, List.reverse_append, List.reverse_drop, List.reverse_take]
    rw [List.eraseIdx_eq_take_drop_succ]
    congr 1
    · congr 1; omega
    · congr 1; omega
  have hLen : a.size = a.toList.length := (Array.length_toList).symm
  rw [hLen] at hd ⊢
  exact h1 a.toList d hd

theorem getElem!_rev_eq (a : Array (Option String)) (d : Nat) (hd : d < a.size) :
    a[a.size - 1 - d]! = a.toList.reverse[d]! := by
  have h1 : a.size - 1 - d < a.size := by omega
  have h2 : d < a.toList.reverse.length := by simp; exact hd
  rw [getElem!_pos a (a.size - 1 - d) h1, getElem!_pos a.toList.reverse d h2, List.getElem_reverse]
  simp

/-! ## 2. `rawBlock` Equational Characterization -/

private theorem forIn_pop_list : ∀ (xs : List Nat) (nm : Array (Option String)),
    (Id.run (forIn xs nm (fun _ r => pure (ForInStep.yield r.pop)))).toList.reverse =
    nm.toList.reverse.drop xs.length
  | [], nm => rfl
  | _ :: rest, nm => by
      have ih := forIn_pop_list rest nm.pop
      rw [toList_reverse_pop, List.drop_drop] at ih
      simp only [forIn, List.forIn'_cons, Pure.pure, Id.run, List.length_cons] at ih ⊢
      simpa only [Nat.add_comm] using ih

theorem rawBlock_nm_reverse (t : Tracker) (k : Nat) (prod : Option String) (extras : List StackOp) :
    (t.rawBlock k prod extras).nm.toList.reverse =
      match prod with
      | some n => some n :: t.nm.toList.reverse.drop k
      | none   => t.nm.toList.reverse.drop k := by
  unfold Tracker.rawBlock
  have hNm : (Id.run (ForIn.forIn [0:k] t.nm (fun _ r => pure (ForInStep.yield r.pop)))).toList.reverse =
      t.nm.toList.reverse.drop k := by
    rw [Std.Legacy.Range.forIn_eq_forIn_range']
    have hLen : (List.range' 0 ([0:k].size) 1).length = k := by
      simp [Std.Legacy.Range.size]
    simpa [hLen] using forIn_pop_list (List.range' 0 ([0:k].size) 1) t.nm
  cases prod with
  | none =>
      simpa only [Id.run, Bind.bind, Pure.pure] using hNm
  | some n =>
      simpa only [Id.run, Bind.bind, Pure.pure, toList_reverse_push] using congrArg (some n :: ·) hNm

private theorem forIn_push_list : ∀ (extras : List StackOp) (ops : Array StackOp),
    (Id.run (forIn extras ops (fun op r => pure (ForInStep.yield (r.push op))))).toList =
    ops.toList ++ extras
  | [], ops => by simp [Id.run, Pure.pure]
  | op :: rest, ops => by
      have ih := forIn_push_list rest (ops.push op)
      simp only [Array.toList_push, List.append_assoc, List.singleton_append] at ih
      simp only [forIn, List.forIn'_cons, Pure.pure, Id.run] at ih ⊢
      exact ih

theorem rawBlock_ops_toList (t : Tracker) (k : Nat) (prod : Option String) (extras : List StackOp) :
    (t.rawBlock k prod extras).ops.toList = t.ops.toList ++ extras := by
  unfold Tracker.rawBlock
  have hOps := forIn_push_list extras t.ops
  cases prod <;> simpa only [Id.run, Bind.bind, Pure.pure] using hOps

/-! ## 3. `TrackerRun` Transport Lemmas for Every `Tracker` Primitive -/

theorem trackerRun_init (nms : List (Option String)) (s0 : StackState) (vals rest : List Value)
    (hLen : vals.length = nms.length) (hStk : s0.stack = vals ++ rest) :
    TrackerRun (Tracker.init nms) s0 vals rest := by
  refine ⟨by simpa [Tracker.init] using hLen, ?_⟩
  simp only [Tracker.init, Array.toList_empty, Stack.Eval.runOps_nil]
  cases s0; simp only at hStk; subst hStk; rfl

theorem trackerRun_emit_nonIf {t : Tracker} {s0 : StackState} {vals rest vals' : List Value}
    {op : StackOp} (hRun : TrackerRun t s0 vals rest)
    (hNonIf : ∀ a b, op ≠ .ifOp a b)
    (hStep : stepNonIf op { s0 with stack := vals ++ rest } = .ok { s0 with stack := vals' ++ rest }) :
    runOps (t.emit op).ops.toList s0 = .ok { s0 with stack := vals' ++ rest } := by
  simp only [Tracker.emit, Array.toList_push]
  rw [Stack.Eval.runOps_append, hRun.2]
  dsimp only
  rw [Stack.Eval.runOps_cons_nonIf_eq op [] _ hNonIf, hStep]
  exact Stack.Eval.runOps_nil _

theorem trackerRun_pushInt {t : Tracker} {s0 : StackState} {vals rest : List Value}
    (n : String) (v : Int) (hRun : TrackerRun t s0 vals rest) :
    TrackerRun (t.pushInt n v) s0 (.vBigint v :: vals) rest := by
  refine ⟨by simp [Tracker.pushInt, Tracker.emit, hRun.1], ?_⟩
  exact trackerRun_emit_nonIf hRun (by intro _ _ h; cases h) rfl

theorem trackerRun_pushBytes {t : Tracker} {s0 : StackState} {vals rest : List Value}
    (n : String) (bs : ByteArray) (hRun : TrackerRun t s0 vals rest) :
    TrackerRun (t.pushBytes n bs) s0 (.vBytes bs :: vals) rest := by
  refine ⟨by simp [Tracker.pushBytes, Tracker.emit, hRun.1], ?_⟩
  exact trackerRun_emit_nonIf hRun (by intro _ _ h; cases h) rfl

theorem trackerRun_dup {t : Tracker} {s0 : StackState} {v : Value} {vs rest : List Value}
    (n : String) (hRun : TrackerRun t s0 (v :: vs) rest) :
    TrackerRun (t.dup n) s0 (v :: v :: vs) rest := by
  refine ⟨by simp [Tracker.dup, Tracker.emit, ← hRun.1], ?_⟩
  exact trackerRun_emit_nonIf hRun (by intro _ _ h; cases h) rfl

theorem trackerRun_drop {t : Tracker} {s0 : StackState} {v : Value} {vs rest : List Value}
    (hRun : TrackerRun t s0 (v :: vs) rest) :
    TrackerRun t.drop s0 vs rest := by
  refine ⟨by have := hRun.1; simp [Tracker.drop, Tracker.emit] at this ⊢; omega, ?_⟩
  exact trackerRun_emit_nonIf hRun (by intro _ _ h; cases h) rfl

theorem trackerRun_over {t : Tracker} {s0 : StackState} {v0 v1 : Value} {vs rest : List Value}
    (n : String) (hRun : TrackerRun t s0 (v0 :: v1 :: vs) rest) :
    TrackerRun (t.over n) s0 (v1 :: v0 :: v1 :: vs) rest := by
  refine ⟨by simp [Tracker.over, Tracker.emit, ← hRun.1], ?_⟩
  exact trackerRun_emit_nonIf hRun (by intro _ _ h; cases h) rfl

theorem tracker_swap_ops (t : Tracker) : t.swap.ops = (t.emit .swap).ops := by
  unfold Tracker.swap; dsimp only; split <;> rfl

theorem tracker_rot_ops (t : Tracker) : t.rot.ops = (t.emit .rot).ops := by
  unfold Tracker.rot; dsimp only; split <;> rfl

theorem trackerRun_swap {t : Tracker} {s0 : StackState} {v0 v1 : Value} {vs rest : List Value}
    (hRun : TrackerRun t s0 (v0 :: v1 :: vs) rest) :
    TrackerRun t.swap s0 (v1 :: v0 :: vs) rest := by
  refine ⟨by simp [Tracker.swap, Tracker.emit, ← hRun.1], ?_⟩
  rw [tracker_swap_ops]
  exact trackerRun_emit_nonIf hRun (by intro _ _ h; cases h) rfl

theorem trackerRun_rot {t : Tracker} {s0 : StackState} {v0 v1 v2 : Value} {vs rest : List Value}
    (hRun : TrackerRun t s0 (v0 :: v1 :: v2 :: vs) rest) :
    TrackerRun t.rot s0 (v2 :: v0 :: v1 :: vs) rest := by
  have hGe : t.nm.size ≥ 3 := by have := hRun.1; simp at this; omega
  have hErase : (t.nm.eraseIdxIfInBounds (t.nm.size - 3)).size = t.nm.size - 1 := by
    rw [← Array.length_toList, Array.toList_eraseIdxIfInBounds,
        List.length_eraseIdx_of_lt (by rw [Array.length_toList]; omega), Array.length_toList]
  refine ⟨?_, ?_⟩
  · simp only [Tracker.rot, Tracker.emit, hGe, ↓reduceIte, Array.size_push, hErase]
    have := hRun.1; simp at this ⊢; omega
  · rw [tracker_rot_ops]
    exact trackerRun_emit_nonIf hRun (by intro _ _ h; cases h) rfl

theorem trackerRun_rename {t : Tracker} {s0 : StackState} {vals rest : List Value}
    (n : String) (hRun : TrackerRun t s0 vals rest) :
    TrackerRun (t.rename n) s0 vals rest := by
  unfold Tracker.rename
  dsimp only
  split
  · exact ⟨by simp [hRun.1], hRun.2⟩
  · exact hRun

theorem trackerRun_pick {t : Tracker} {s0 : StackState} {vals rest : List Value}
    (d : Nat) (n : String) (v : Value)
    (hRun : TrackerRun t s0 vals rest) (hGet : vals[d]? = some v) :
    TrackerRun (t.pick d n) s0 (v :: vals) rest := by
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
          exact trackerRun_dup n hRun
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
                  exact trackerRun_over n hRun
      | succ k =>
          have hOps : (t.pick (k + 2) n).ops = (t.emit (.pickStruct (k + 2))).ops := rfl
          refine ⟨by simp [Tracker.pick, Tracker.emit, hRun.1], ?_⟩
          rw [hOps]
          apply trackerRun_emit_nonIf hRun (by intro _ _ h; cases h)
          have hNotGe : ¬ (k + 2 ≥ (vals ++ rest).length) := by simp; omega
          have hBang : (vals ++ rest)[k + 2]! = v := by
            rw [getElem!_pos (vals ++ rest) (k + 2) (by simp; omega), List.getElem_append_left hLt]
            have := List.getElem?_eq_getElem hLt
            rw [this] at hGet; exact Option.some.inj hGet
          simp only [stepNonIf, Stack.Eval.applyPickStruct, hNotGe, ↓reduceIte, hBang, StackState.push, List.cons_append]

theorem trackerRun_roll {t : Tracker} {s0 : StackState} {vals rest : List Value}
    (d : Nat) (v : Value)
    (hRun : TrackerRun t s0 vals rest) (hGet : vals[d]? = some v) :
    TrackerRun (t.roll d) s0 (v :: vals.eraseIdx d) rest := by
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
                  simpa [Tracker.roll] using trackerRun_swap hRun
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
                          simpa [Tracker.roll] using trackerRun_rot hRun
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
                apply trackerRun_emit_nonIf hRun (by intro _ _ h; cases h)
                have hNotGe : ¬ (k + 3 ≥ (vals ++ rest).length) := by simp; omega
                have hBang : (vals ++ rest)[k + 3]! = v := by
                  rw [getElem!_pos (vals ++ rest) (k + 3) (by simp; omega), List.getElem_append_left hLt]
                  have := List.getElem?_eq_getElem hLt
                  rw [this] at hGet; exact Option.some.inj hGet
                simp only [stepNonIf, Stack.Eval.applyRoll, hNotGe, ↓reduceIte, hBang,
                  List.eraseIdx_append_of_lt_length hLt, List.cons_append]

theorem tracker_nm_pick (t : Tracker) (d : Nat) (n : String) :
    (t.pick d n).nm.toList.reverse = some n :: t.nm.toList.reverse := by
  cases d with
  | zero => simp [Tracker.pick, Tracker.dup, Tracker.emit]
  | succ d1 =>
      cases d1 with
      | zero => simp [Tracker.pick, Tracker.over, Tracker.emit]
      | succ k => simp [Tracker.pick, Tracker.emit]

theorem tracker_nm_roll (t : Tracker) (d : Nat) (hd : d < t.nm.size) :
    (t.roll d).nm.toList.reverse = t.nm.toList.reverse[d]! :: t.nm.toList.reverse.eraseIdx d := by
  cases d with
  | zero =>
      cases h : t.nm.toList.reverse with
      | nil =>
          have hLen := congrArg List.length h
          simp only [List.length_reverse, Array.length_toList, List.length_nil] at hLen
          omega
      | cons x xs => simp [Tracker.roll, h]
  | succ d1 =>
      cases d1 with
      | zero =>
          have hGe : t.nm.size ≥ 2 := by omega
          cases h : t.nm.toList.reverse with
          | nil =>
              have hLen := congrArg List.length h
              simp only [List.length_reverse, Array.length_toList, List.length_nil] at hLen
              omega
          | cons x0 r0 =>
              cases r0 with
              | nil =>
                  have hLen := congrArg List.length h
                  simp only [List.length_reverse, Array.length_toList, List.length_cons, List.length_nil] at hLen
                  omega
              | cons x1 xs =>
                  have hl : t.nm.toList = xs.reverse ++ [x1, x0] := by
                    have := congrArg List.reverse h; simpa [List.append_assoc] using this
                  have hSz : t.nm.size = xs.length + 2 := by
                    rw [← Array.length_toList, hl]; simp
                  have hTop : t.nm.size - 1 = xs.length + 1 := by omega
                  have hSec : t.nm.size - 2 = xs.length := by omega
                  have hV1 : t.nm[t.nm.size - 1]! = x0 := by
                    have h0 : 0 < t.nm.size := by omega
                    have := getElem!_rev_eq t.nm 0 h0
                    simpa [h] using this
                  have hV2 : t.nm[t.nm.size - 2]! = x1 := by
                    have h1 : 1 < t.nm.size := by omega
                    have := getElem!_rev_eq t.nm 1 h1
                    have hSub : t.nm.size - 1 - 1 = t.nm.size - 2 := by omega
                    rw [hSub] at this
                    simpa [h] using this
                  simp only [Tracker.roll, Tracker.swap, Tracker.emit, hGe, ↓reduceIte]
                  rw [hV1, hV2]
                  simp only [Array.set!_eq_setIfInBounds, Array.toList_setIfInBounds, hl, hTop, hSec]
                  have hS1 : (xs.reverse ++ [x1, x0]).set (xs.length + 1) x1 = xs.reverse ++ [x1, x1] := by
                    rw [List.set_append, if_neg (by simp)]; simp
                  rw [hS1]
                  have hS2 : (xs.reverse ++ [x1, x1]).set xs.length x0 = xs.reverse ++ [x0, x1] := by
                    rw [List.set_append, if_neg (by simp)]; simp
                  rw [hS2]
                  simp
      | succ d2 =>
          cases d2 with
          | zero =>
              have hGe : t.nm.size ≥ 3 := by omega
              simp only [Tracker.roll, Tracker.rot, Tracker.emit, hGe, ↓reduceIte,
                toList_reverse_push]
              have hSub : t.nm.size - 3 = t.nm.size - 1 - 2 := by omega
              rw [hSub, toList_reverse_eraseIdxIfInBounds t.nm 2 hd, getElem!_rev_eq t.nm 2 hd]
          | succ k =>
              have hGe : t.nm.size ≥ k + 3 + 1 := by omega
              simp only [Tracker.roll, Tracker.emit, hGe, ↓reduceIte, toList_reverse_push]
              rw [toList_reverse_eraseIdxIfInBounds t.nm (k + 3) hd, getElem!_rev_eq t.nm (k + 3) hd]

theorem trackerRun_copyToTop {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {name newName : String} {v : Value}
    (hRun : TrackerRun t s0 vals rest)
    (hLk : lookupSlot t.nm.toList.reverse vals name = some v) :
    TrackerRun (t.copyToTop name newName) s0 (v :: vals) rest ∧
    (t.copyToTop name newName).nm.toList.reverse = some newName :: t.nm.toList.reverse := by
  unfold lookupSlot at hLk
  cases hF : Tracker.findDepthAux name t.nm.toList.reverse with
  | none => rw [hF] at hLk; cases hLk
  | some d =>
      rw [hF] at hLk
      have hFD : t.findDepth name = d := by simp [Tracker.findDepth, hF]
      refine ⟨?_, ?_⟩
      · unfold Tracker.copyToTop; rw [hFD]; exact trackerRun_pick d newName v hRun hLk
      · unfold Tracker.copyToTop; rw [hFD]; exact tracker_nm_pick t d newName

theorem trackerRun_toTop {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {name : String} {d : Nat} {v : Value}
    (hRun : TrackerRun t s0 vals rest)
    (hF : Tracker.findDepthAux name t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some v) :
    TrackerRun (t.toTop name) s0 (v :: vals.eraseIdx d) rest ∧
    (t.toTop name).nm.toList.reverse = some name :: t.nm.toList.reverse.eraseIdx d := by
  have hFD : t.findDepth name = d := by simp [Tracker.findDepth, hF]
  have ⟨hLt, hAt⟩ := findDepthAux_some_lt name t.nm.toList.reverse d hF
  have hLtSz : d < t.nm.size := by simpa using hLt
  refine ⟨?_, ?_⟩
  · unfold Tracker.toTop; rw [hFD]; exact trackerRun_roll d v hRun hGet
  · unfold Tracker.toTop; rw [hFD]
    rw [tracker_nm_roll t d hLtSz]
    have hBang : t.nm.toList.reverse[d]! = some name := by
      rw [getElem!_pos t.nm.toList.reverse d hLt]
      have := List.getElem?_eq_getElem hLt
      rw [this] at hAt; exact Option.some.inj hAt
    rw [hBang]

theorem trackerRun_rawBlock {t : Tracker} {s0 : StackState} {vals rest vals' : List Value}
    {k : Nat} {prod : Option String} {extras : List StackOp}
    (hRun : TrackerRun t s0 vals rest)
    (hLen' : vals'.length = (match prod with | some _ => 1 | none => 0) + (t.nm.size - k))
    (hExec : runOps extras { s0 with stack := vals ++ rest } = .ok { s0 with stack := vals' ++ rest }) :
    TrackerRun (t.rawBlock k prod extras) s0 vals' rest := by
  refine ⟨?_, ?_⟩
  · have hRev := rawBlock_nm_reverse t k prod extras
    have hLenRev := congrArg List.length hRev
    cases prod with
    | none =>
        simp only [List.length_reverse, Array.length_toList, List.length_drop] at hLenRev
        simp only at hLen'
        omega
    | some n =>
        simp only [List.length_reverse, Array.length_toList, List.length_cons, List.length_drop] at hLenRev
        simp only at hLen'
        omega
  · rw [rawBlock_ops_toList, Stack.Eval.runOps_append, hRun.2]
    exact hExec

/-! ## 4. `noFlatIfTokens` Preservation Across `Tracker` Primitives -/

theorem noFlatIfTokens_init (nms : List (Option String)) :
    noFlatIfTokens (Tracker.init nms).ops.toList = true := by
  simp [Tracker.init, noFlatIfTokens]

theorem noFlatIfTokens_emit {t : Tracker} {op : StackOp}
    (hT : noFlatIfTokens t.ops.toList = true) (hOp : noFlatIfTokens [op] = true) :
    noFlatIfTokens (t.emit op).ops.toList = true := by
  simp only [Tracker.emit, Array.toList_push, noFlatIfTokens_append, hT, hOp]; rfl

theorem noFlatIfTokens_pushInt {t : Tracker} (n : String) (v : Int)
    (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (t.pushInt n v).ops.toList = true :=
  noFlatIfTokens_emit hT (by simp [noFlatIfTokens])

theorem noFlatIfTokens_pushBytes {t : Tracker} (n : String) (bs : ByteArray)
    (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (t.pushBytes n bs).ops.toList = true :=
  noFlatIfTokens_emit hT (by simp [noFlatIfTokens])

theorem noFlatIfTokens_dup {t : Tracker} (n : String) (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (t.dup n).ops.toList = true :=
  noFlatIfTokens_emit hT (by simp [noFlatIfTokens])

theorem noFlatIfTokens_drop {t : Tracker} (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens t.drop.ops.toList = true :=
  noFlatIfTokens_emit hT (by simp [noFlatIfTokens])

theorem noFlatIfTokens_over {t : Tracker} (n : String) (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (t.over n).ops.toList = true :=
  noFlatIfTokens_emit hT (by simp [noFlatIfTokens])

theorem noFlatIfTokens_swap {t : Tracker} (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens t.swap.ops.toList = true := by
  unfold Tracker.swap; dsimp only; split <;> exact noFlatIfTokens_emit hT (by simp [noFlatIfTokens])

theorem noFlatIfTokens_rot {t : Tracker} (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens t.rot.ops.toList = true := by
  unfold Tracker.rot; dsimp only; split <;> exact noFlatIfTokens_emit hT (by simp [noFlatIfTokens])

theorem noFlatIfTokens_rename {t : Tracker} (n : String) (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (t.rename n).ops.toList = true := by
  unfold Tracker.rename; dsimp only; split <;> exact hT

theorem noFlatIfTokens_pick {t : Tracker} (d : Nat) (n : String)
    (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (t.pick d n).ops.toList = true := by
  cases d with
  | zero => exact noFlatIfTokens_dup n hT
  | succ d1 =>
      cases d1 with
      | zero => exact noFlatIfTokens_over n hT
      | succ k => exact noFlatIfTokens_emit hT (by simp [noFlatIfTokens])

theorem noFlatIfTokens_roll {t : Tracker} (d : Nat)
    (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (t.roll d).ops.toList = true := by
  cases d with
  | zero => exact hT
  | succ d1 =>
      cases d1 with
      | zero => exact noFlatIfTokens_swap hT
      | succ d2 =>
          cases d2 with
          | zero => exact noFlatIfTokens_rot hT
          | succ k => unfold Tracker.roll; dsimp only; split <;> exact noFlatIfTokens_emit hT (by simp [noFlatIfTokens])

theorem noFlatIfTokens_toTop {t : Tracker} (name : String)
    (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (t.toTop name).ops.toList = true :=
  noFlatIfTokens_roll _ hT

theorem noFlatIfTokens_copyToTop {t : Tracker} (name newName : String)
    (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (t.copyToTop name newName).ops.toList = true :=
  noFlatIfTokens_pick _ _ hT

theorem noFlatIfTokens_rawBlock {t : Tracker} (k : Nat) (prod : Option String) (extras : List StackOp)
    (hT : noFlatIfTokens t.ops.toList = true) (hE : noFlatIfTokens extras = true) :
    noFlatIfTokens (t.rawBlock k prod extras).ops.toList = true := by
  rw [rawBlock_ops_toList, noFlatIfTokens_append, hT, hE]; rfl

end TrackerSim
end CompSim
end RunarVerification.Stack
