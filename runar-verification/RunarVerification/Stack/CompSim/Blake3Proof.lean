import RunarVerification.Stack.Blake3
import RunarVerification.Stack.CompSim.Word32Sim

/-!
# Compositional Simulation — BLAKE3 Operational Proof (`Blake3Proof`)

Zero-axiom, zero-`sorry`, zero-`native_decide` operational simulation of
`Stack.Blake3.b3CompressOps` and `Stack.Blake3.b3HashOps` against
`Crypto.HashBackend.Blake3.blake3Compress` and `blake3Hash` (BUG-101 standard
little-endian BLAKE3, with F-114 operand length guards and real `block_len`).

Replaces the two legacy axioms `Stack.Blake3.runOps_b3CompressOps_eq` and
`Stack.Blake3.runOps_b3HashOps_eq` with kernel-checked theorems, and provides
the `CompSim` simulation lemmas (`runOps_b3CompressOps_sim`,
`runOps_b3HashOps_sim`) polymorphic over `StackState` metadata (`altstack`,
`outputs`, `props`, `preimage`).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace Blake3Proof

open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.Sim hiding runOps_append
open RunarVerification.Stack.Blake3
open RunarVerification.Stack.CompSim.Word32Sim
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Crypto.HashBackend (u32ToLE leU32At rotr32)
open RunarVerification.Crypto.HashBackend.Blake3 hiding u32ToLE leU32At rotr32

/-! ## Generic `b3Roll` and `b3Pick` operational lemmas -/

/-- Exact list transformation performed by `b3Roll d` on a stack of length `> d`. -/
def rollList {α : Type} (d : Nat) (l : List α) : List α :=
  match l[d]? with
  | some x => x :: l.eraseIdx d
  | none   => l

theorem rollList_append {α : Type} (d : Nat) (xs ys : List α) (hd : d < xs.length) :
    rollList d (xs ++ ys) = rollList d xs ++ ys := by
  unfold rollList
  rw [List.getElem?_append_left hd, List.eraseIdx_append_of_lt_length hd]
  cases h : xs[d]? with
  | none => exact absurd (List.getElem?_eq_none_iff.mp h) (by omega)
  | some x => rfl

private theorem list_eraseIdx_map {α β : Type} (f : α → β) :
    ∀ (xs : List α) (d : Nat), (xs.map f).eraseIdx d = (xs.eraseIdx d).map f
  | [], _ => rfl
  | _ :: _, 0 => rfl
  | x :: xs, d + 1 => by
      simp only [List.map_cons, List.eraseIdx_cons_succ, list_eraseIdx_map f xs d]

theorem rollList_map {α β : Type} (f : α → β) (d : Nat) (xs : List α) (hd : d < xs.length) :
    rollList d (xs.map f) = (rollList d xs).map f := by
  unfold rollList
  rw [List.getElem?_map, list_eraseIdx_map]
  cases h : xs[d]? with
  | none => exact absurd (List.getElem?_eq_none_iff.mp h) (by omega)
  | some x => rfl

theorem runOps_b3Roll (d : Nat) (s : StackState) (hd : d < s.stack.length) :
    runOps (b3Roll d) s = .ok { s with stack := rollList d s.stack } := by
  cases s with | mk st alt o p pre =>
  simp only at hd
  match d, st, hd with
  | 0, x :: xs, _ =>
      simp [b3Roll, runOps, rollList]
  | 1, x0 :: x1 :: xs, _ =>
      simp [b3Roll, runOps, stepNonIf, applySwap, rollList]
  | 2, x0 :: x1 :: x2 :: xs, _ =>
      simp [b3Roll, runOps, stepNonIf, applyRot, rollList]
  | n + 3, st, hd =>
      have hNotGe : ¬ (n + 3 ≥ st.length) := by omega
      have hSome : st[n + 3]? = some st[n + 3] := List.getElem?_eq_getElem hd
      simp only [b3Roll, runOps, stepNonIf, applyRoll, hNotGe, ↓reduceIte, rollList, hSome]
      rw [getElem!_pos st (n + 3) hd]

theorem runOps_b3Pick (d : Nat) (s : StackState) (v : Value) (hGet : s.stack[d]? = some v) :
    runOps (b3Pick d) s = .ok { s with stack := v :: s.stack } := by
  cases s with | mk st alt o p pre =>
  simp only at hGet
  match d, st, hGet with
  | 0, x :: xs, h =>
      simp only [List.getElem?_cons_zero, Option.some.injEq] at h; subst h
      simp [b3Pick, runOps, stepNonIf, applyDup, StackState.push]
  | 1, x0 :: x1 :: xs, h =>
      simp only [List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at h; subst h
      simp [b3Pick, runOps, stepNonIf, applyOver, StackState.push]
  | n + 2, st, h =>
      have hLt : n + 2 < st.length := (List.getElem?_eq_some_iff.mp h).1
      have hNotGe : ¬ (n + 2 ≥ st.length) := by omega
      have hVal : st[n + 2]! = v := by
        rw [getElem!_pos st (n + 2) hLt]
        exact Option.some.inj (by rw [← List.getElem?_eq_getElem hLt, h])
      simp only [b3Pick, runOps, stepNonIf, applyPickStruct, hNotGe, ↓reduceIte, hVal, StackState.push]

/-! ## Quarter-round `b3EmitHalfG` and `b3EmitG` -/

theorem runOps_b3EmitHalfG (s : StackState) (rotD rotB : Nat)
    (hD : rotD = 16 ∨ rotD = 8) (hB1 : 0 < rotB) (hB2 : rotB < 32)
    (a b c d m : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE m) :: .vBytes (u32ToLE d) ::
                      .vBytes (u32ToLE c) :: .vBytes (u32ToLE b) ::
                      .vBytes (u32ToLE a) :: rest) :
    let a' := a + b + m
    let d' := rotr32 (d ^^^ a') rotD
    let c' := c + d'
    let b' := rotr32 (b ^^^ c') rotB
    runOps (b3EmitHalfG rotD rotB) s =
      .ok { s with stack := .vBytes (u32ToLE d') :: .vBytes (u32ToLE c') ::
                            .vBytes (u32ToLE b') :: .vBytes (u32ToLE a') :: rest } := by
  cases s with | mk st alt o p pre =>
  simp only at hStk; subst hStk
  let a' : UInt32 := a + b + m
  let d' : UInt32 := rotr32 (d ^^^ a') rotD
  let c' : UInt32 := c + d'
  let b' : UInt32 := rotr32 (b ^^^ c') rotB
  have hDef : b3EmitHalfG rotD rotB =
      [.pickStruct 3, b3Opc "OP_TOALTSTACK", .roll 3, .roll 4] ++
      b3AddN 3 ++
      [.dup, .rot, b3Opc "OP_XOR"] ++
      (if rotD = 16 then b3Rotr16LE else if rotD = 8 then b3Rotr8LE else b3RotrLEGeneral rotD) ++
      [.dup, .roll 3] ++
      b3Add32 ++
      [b3Opc "OP_FROMALTSTACK", .over, b3Opc "OP_XOR"] ++
      b3RotrLEGeneral rotB ++
      [.swap, .rot] := by
    simp [b3EmitHalfG, b3Pick, b3Roll, List.append_assoc]
  rw [hDef]
  rw [runOps_append, runOps_append, runOps_append, runOps_append, runOps_append,
      runOps_append, runOps_append, runOps_append]
  -- Step 0: pick 3, TOALT, roll 3, roll 4
  have hStep0 : runOps [.pickStruct 3, b3Opc "OP_TOALTSTACK", .roll 3, .roll 4]
      { stack := .vBytes (u32ToLE m) :: .vBytes (u32ToLE d) ::
                 .vBytes (u32ToLE c) :: .vBytes (u32ToLE b) ::
                 .vBytes (u32ToLE a) :: rest,
        altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE a) :: .vBytes (u32ToLE b) ::
                     .vBytes (u32ToLE m) :: .vBytes (u32ToLE d) ::
                     .vBytes (u32ToLE c) :: rest,
            altstack := .vBytes (u32ToLE b) :: alt, outputs := o, props := p, preimage := pre } := by
    simp [b3Opc, runOps, stepNonIf, runOpcode, applyPickStruct, applyRoll, StackState.pop?, StackState.push]
  rw [hStep0]; dsimp only
  -- Step 1: addN 3 → a' = a + b + m
  rw [runOps_addN_3 _ a b m (.vBytes (u32ToLE d) :: .vBytes (u32ToLE c) :: rest) rfl]
  dsimp only
  -- Step 2a: dup, rot, OP_XOR
  have hStep2a : runOps [.dup, .rot, b3Opc "OP_XOR"]
      { stack := .vBytes (u32ToLE a') :: .vBytes (u32ToLE d) :: .vBytes (u32ToLE c) :: rest,
        altstack := .vBytes (u32ToLE b) :: alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE (d ^^^ a')) :: .vBytes (u32ToLE a') :: .vBytes (u32ToLE c) :: rest,
            altstack := .vBytes (u32ToLE b) :: alt, outputs := o, props := p, preimage := pre } := by
    simp only [b3Opc, runOps, stepNonIf, applyDup, applyRot, StackState.push]
    rw [runOpcode_XOR_u32LE _ a' d (.vBytes (u32ToLE a') :: .vBytes (u32ToLE c) :: rest) rfl]
    rw [uint32_xor_comm a' d]
  rw [hStep2a]; dsimp only
  -- Step 2b: rotate by rotD (16 or 8)
  have hStep2b : runOps
      (if rotD = 16 then b3Rotr16LE else if rotD = 8 then b3Rotr8LE else b3RotrLEGeneral rotD)
      { stack := .vBytes (u32ToLE (d ^^^ a')) :: .vBytes (u32ToLE a') :: .vBytes (u32ToLE c) :: rest,
        altstack := .vBytes (u32ToLE b) :: alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE d') :: .vBytes (u32ToLE a') :: .vBytes (u32ToLE c) :: rest,
            altstack := .vBytes (u32ToLE b) :: alt, outputs := o, props := p, preimage := pre } := by
    rcases hD with rfl | rfl
    · simp only [↓reduceIte]; exact runOps_rotr16LE _ (d ^^^ a') _ rfl
    · simp only [show (8 : Nat) ≠ 16 by omega, ↓reduceIte]; exact runOps_rotr8LE _ (d ^^^ a') _ rfl
  rw [hStep2b]; simp only [Bind.bind, Except.bind]
  -- Step 3a: dup, roll 3
  have hStep3a : runOps [.dup, .roll 3]
      { stack := .vBytes (u32ToLE d') :: .vBytes (u32ToLE a') :: .vBytes (u32ToLE c) :: rest,
        altstack := .vBytes (u32ToLE b) :: alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE c) :: .vBytes (u32ToLE d') ::
                     .vBytes (u32ToLE d') :: .vBytes (u32ToLE a') :: rest,
            altstack := .vBytes (u32ToLE b) :: alt, outputs := o, props := p, preimage := pre } := by
    simp [runOps, stepNonIf, applyDup, applyRoll, StackState.push]
  rw [hStep3a]; dsimp only
  -- Step 3b: add32 → c' = d' + c = c + d'
  rw [runOps_add32 _ d' c (.vBytes (u32ToLE d') :: .vBytes (u32ToLE a') :: rest) rfl]
  rw [uint32_add_comm d' c]
  dsimp only
  -- Step 4a: FROMALT, over, OP_XOR
  have hStep4a : runOps [b3Opc "OP_FROMALTSTACK", .over, b3Opc "OP_XOR"]
      { stack := .vBytes (u32ToLE c') :: .vBytes (u32ToLE d') :: .vBytes (u32ToLE a') :: rest,
        altstack := .vBytes (u32ToLE b) :: alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE (b ^^^ c')) :: .vBytes (u32ToLE c') ::
                     .vBytes (u32ToLE d') :: .vBytes (u32ToLE a') :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    have h4a1 : runOps [b3Opc "OP_FROMALTSTACK", .over]
        { stack := .vBytes (u32ToLE c') :: .vBytes (u32ToLE d') :: .vBytes (u32ToLE a') :: rest,
          altstack := .vBytes (u32ToLE b) :: alt, outputs := o, props := p, preimage := pre } =
        .ok { stack := .vBytes (u32ToLE c') :: .vBytes (u32ToLE b) :: .vBytes (u32ToLE c') ::
                       .vBytes (u32ToLE d') :: .vBytes (u32ToLE a') :: rest,
              altstack := alt, outputs := o, props := p, preimage := pre } := by
      simp [b3Opc, runOps, stepNonIf, runOpcode, applyOver, StackState.pop?, StackState.push]
    have hSplit4 : [b3Opc "OP_FROMALTSTACK", .over, b3Opc "OP_XOR"] =
        [b3Opc "OP_FROMALTSTACK", .over] ++ [b3Opc "OP_XOR"] := rfl
    rw [hSplit4, runOps_append, h4a1]
    simp only [Bind.bind, Except.bind, b3Opc, runOps, stepNonIf]
    rw [runOpcode_XOR_u32LE _ b c' (.vBytes (u32ToLE c') :: .vBytes (u32ToLE d') :: .vBytes (u32ToLE a') :: rest) rfl]
  rw [hStep4a]; dsimp only
  -- Step 4b: rotrLEGeneral rotB → b'
  rw [runOps_rotrLEGeneral _ (b ^^^ c') rotB hB1 hB2 _ rfl]
  dsimp only
  -- Step 4c: swap, rot
  simp [runOps, stepNonIf, applySwap, applyRot]
  exact ⟨rfl, rfl, rfl, rfl⟩

theorem runOps_b3EmitG (s : StackState) (a b c d mx my : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE my) :: .vBytes (u32ToLE mx) ::
                      .vBytes (u32ToLE d) :: .vBytes (u32ToLE c) ::
                      .vBytes (u32ToLE b) :: .vBytes (u32ToLE a) :: rest) :
    let a1 := a + b + mx
    let d1 := rotr32 (d ^^^ a1) 16
    let c1 := c + d1
    let b1 := rotr32 (b ^^^ c1) 12
    let a2 := a1 + b1 + my
    let d2 := rotr32 (d1 ^^^ a2) 8
    let c2 := c1 + d2
    let b2 := rotr32 (b1 ^^^ c2) 7
    runOps b3EmitG s =
      .ok { s with stack := .vBytes (u32ToLE d2) :: .vBytes (u32ToLE c2) ::
                            .vBytes (u32ToLE b2) :: .vBytes (u32ToLE a2) :: rest } := by
  cases s with | mk st alt o p pre =>
  simp only at hStk; subst hStk
  unfold b3EmitG
  rw [runOps_append, runOps_append, runOps_append]
  have hTo : runOps [b3Opc "OP_TOALTSTACK"]
      { stack := .vBytes (u32ToLE my) :: .vBytes (u32ToLE mx) ::
                 .vBytes (u32ToLE d) :: .vBytes (u32ToLE c) ::
                 .vBytes (u32ToLE b) :: .vBytes (u32ToLE a) :: rest,
        altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE mx) :: .vBytes (u32ToLE d) ::
                     .vBytes (u32ToLE c) :: .vBytes (u32ToLE b) ::
                     .vBytes (u32ToLE a) :: rest,
            altstack := .vBytes (u32ToLE my) :: alt, outputs := o, props := p, preimage := pre } := by
    simp [b3Opc, runOps, stepNonIf, runOpcode, StackState.pop?]
  rw [hTo]; dsimp only
  rw [runOps_b3EmitHalfG _ 16 12 (Or.inl rfl) (by omega) (by omega) a b c d mx rest rfl]
  dsimp only
  have hFrom : runOps [b3Opc "OP_FROMALTSTACK"]
      { stack := .vBytes (u32ToLE (rotr32 (d ^^^ (a + b + mx)) 16)) ::
                 .vBytes (u32ToLE (c + rotr32 (d ^^^ (a + b + mx)) 16)) ::
                 .vBytes (u32ToLE (rotr32 (b ^^^ (c + rotr32 (d ^^^ (a + b + mx)) 16)) 12)) ::
                 .vBytes (u32ToLE (a + b + mx)) :: rest,
        altstack := .vBytes (u32ToLE my) :: alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE my) ::
                     .vBytes (u32ToLE (rotr32 (d ^^^ (a + b + mx)) 16)) ::
                     .vBytes (u32ToLE (c + rotr32 (d ^^^ (a + b + mx)) 16)) ::
                     .vBytes (u32ToLE (rotr32 (b ^^^ (c + rotr32 (d ^^^ (a + b + mx)) 16)) 12)) ::
                     .vBytes (u32ToLE (a + b + mx)) :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp [b3Opc, runOps, stepNonIf, runOpcode, StackState.push]
  rw [hFrom]; simp only [Bind.bind, Except.bind]
  exact runOps_b3EmitHalfG _ 8 7 (Or.inr rfl) (by omega) (by omega) _ _ _ _ my rest rfl

/-! ## Permutation-tracked `b3EmitGCall`, `b3EmitRound`, `b3EmitAllRounds`, `b3CanonicalReorder` -/

/-- Map a state-word index list `perm` into stack values from `st`. -/
def stateStack (perm : List Nat) (st : Array UInt32) : List Value :=
  perm.map (fun i => .vBytes (u32ToLE (st.getD i 0)))

/-- The 16 message words on the stack: `m[15]` on top, `m[0]` deepest. -/
def msgStack (m : Array UInt32) : List Value :=
  (List.range 16).reverse.map (fun i => .vBytes (u32ToLE (m.getD i 0)))

theorem msgStack_length (m : Array UInt32) : (msgStack m).length = 16 := by
  simp [msgStack]

theorem msgStack_getElem? (m : Array UInt32) (idx : Nat) (hIdx : idx < 16) :
    (msgStack m)[15 - idx]? = some (.vBytes (u32ToLE (m.getD idx 0))) := by
  unfold msgStack
  rw [List.getElem?_map]
  have hR : (List.range 16).reverse[15 - idx]? = some idx := by
    rw [List.getElem?_eq_getElem (by simp; omega)]
    simp only [List.getElem_reverse, List.length_range, List.getElem_range, Option.some.injEq]
    omega
  rw [hR]; rfl

/-- `ValidTrackerPerm t perm` certifies that `t : StateTracker` accurately tracks
the depth-from-TOS of every state word `j < 16` in the stack permutation `perm`:
if `j ∈ perm`, `perm[d]? = some j` and `t[j]! = (d : Int)`; otherwise `t[j]! = -1`. -/
structure ValidTrackerPerm (t : StateTracker) (perm : List Nat) : Prop where
  nodup  : perm.Nodup
  lt16   : ∀ x ∈ perm, x < 16
  size   : t.size = 16
  inPerm : ∀ j < 16, j ∈ perm → ∃ d < perm.length, perm[d]? = some j ∧ t[j]! = (d : Int)
  notIn  : ∀ j < 16, j ∉ perm → t[j]! = -1

private theorem getElem?_eraseIdx_lt : ∀ (l : List Nat) (d k : Nat), k < d → (l.eraseIdx d)[k]? = l[k]?
  | [], _, _, _ => rfl
  | _ :: _, 0, _, h => by omega
  | _ :: _, _ + 1, 0, _ => rfl
  | _ :: xs, d + 1, k + 1, h => getElem?_eraseIdx_lt xs d k (by omega)

private theorem getElem?_eraseIdx_ge : ∀ (l : List Nat) (d k : Nat), d ≤ k → (l.eraseIdx d)[k]? = l[k + 1]?
  | [], _, _, _ => rfl
  | _ :: _, 0, _, _ => rfl
  | _ :: _, _ + 1, 0, h => by omega
  | _ :: xs, d + 1, k + 1, h => getElem?_eraseIdx_ge xs d k (by omega)

private theorem mem_of_mem_eraseIdx_nat : ∀ {l : List Nat} {d y : Nat}, y ∈ l.eraseIdx d → y ∈ l
  | [], _, _, h => by cases h
  | _ :: _, 0, _, h => List.mem_cons_of_mem _ h
  | _ :: _, _ + 1, _, h => by
      rcases List.mem_cons.mp h with rfl | h'
      · exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (mem_of_mem_eraseIdx_nat h')

private theorem nodup_eraseIdx_nat : ∀ {l : List Nat}, l.Nodup → ∀ d, (l.eraseIdx d).Nodup
  | [], _, _ => List.nodup_nil
  | _ :: _, hNd, 0 => (List.nodup_cons.mp hNd).2
  | _ :: _, hNd, d + 1 => by
      rw [List.nodup_cons] at hNd
      rw [List.eraseIdx_cons_succ, List.nodup_cons]
      exact ⟨fun h => hNd.1 (mem_of_mem_eraseIdx_nat h), nodup_eraseIdx_nat hNd.2 d⟩

private theorem mem_eraseIdx_iff_of_nodup : ∀ {l : List Nat}, l.Nodup → ∀ {d x : Nat},
    l[d]? = some x → ∀ y, y ∈ l.eraseIdx d ↔ y ∈ l ∧ y ≠ x
  | [], _, _, _, h, _ => by simp at h
  | _ :: _, hNd, 0, _, h, y => by
      simp only [List.getElem?_cons_zero, Option.some.injEq] at h; subst h
      rw [List.nodup_cons] at hNd
      simp only [List.eraseIdx_zero, List.tail_cons, List.mem_cons]
      exact ⟨fun hy => ⟨Or.inr hy, fun hEq => hNd.1 (hEq ▸ hy)⟩,
             fun ⟨hMem, hNe⟩ => hMem.resolve_left hNe⟩
  | _ :: _, hNd, d + 1, _, h, y => by
      rw [List.nodup_cons] at hNd
      simp only [List.eraseIdx_cons_succ, List.mem_cons]
      rw [mem_eraseIdx_iff_of_nodup hNd.2 h y]
      constructor
      · rintro (rfl | ⟨hy, hne⟩)
        · exact ⟨Or.inl rfl, fun hEq => hNd.1 (hEq ▸ List.mem_of_getElem? h)⟩
        · exact ⟨Or.inr hy, hne⟩
      · rintro ⟨rfl | hy, hne⟩
        · exact Or.inl rfl
        · exact Or.inr ⟨hy, hne⟩

private theorem b3OnRollToTop_size (t : StateTracker) (i : Nat) :
    (b3OnRollToTop t i).size = 16 := rfl

private theorem b3OnRollToTop_getElem! (t : StateTracker) (i j : Nat) (hj : j < 16) :
    (b3OnRollToTop t i)[j]! =
      if j == i then 0
      else let dj := t[j]!; if dj ≥ 0 ∧ dj < t[i]! then dj + 1 else dj := by
  have hCases :
      j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 3 ∨ j = 4 ∨ j = 5 ∨ j = 6 ∨ j = 7 ∨
      j = 8 ∨ j = 9 ∨ j = 10 ∨ j = 11 ∨ j = 12 ∨ j = 13 ∨ j = 14 ∨ j = 15 := by omega
  rcases hCases with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl

/-- Rolling an element `x ∈ perm` to TOS preserves `ValidTrackerPerm` with `rollList (stDepth t x) perm`. -/
private theorem validTrackerPerm_roll {t : StateTracker} {perm : List Nat}
    (h : ValidTrackerPerm t perm) {x : Nat} (hx : x ∈ perm) :
    let d := stDepth t x
    d < perm.length ∧
    perm[d]? = some x ∧
    rollList d perm = x :: perm.eraseIdx d ∧
    (rollList d perm).length = perm.length ∧
    (∀ y, y ∈ rollList d perm ↔ y ∈ perm) ∧
    ValidTrackerPerm (b3OnRollToTop t x) (rollList d perm) := by
  have hx16 : x < 16 := h.lt16 x hx
  obtain ⟨d, hdLt, hdEq, htX⟩ := h.inPerm x hx16 hx
  have hStD : stDepth t x = d := by
    unfold stDepth; rw [htX]; exact Int.toNat_natCast d
  have hRollEq : rollList d perm = x :: perm.eraseIdx d := by
    unfold rollList; rw [hdEq]
  have hMemErase := mem_eraseIdx_iff_of_nodup h.nodup hdEq
  have hMemRoll : ∀ y, y ∈ rollList d perm ↔ y ∈ perm := by
    intro y; rw [hRollEq, List.mem_cons, hMemErase]
    constructor
    · rintro (rfl | ⟨hy, _⟩); exact hx; exact hy
    · intro hy; by_cases hyx : y = x; exact Or.inl hyx; exact Or.inr ⟨hy, hyx⟩
  have hLenRoll : (rollList d perm).length = perm.length := by
    rw [hRollEq, List.length_cons, List.length_eraseIdx_of_lt hdLt]; omega
  refine ⟨by rw [hStD]; exact hdLt, by rw [hStD]; exact hdEq,
          by rw [hStD]; exact hRollEq, by rw [hStD]; exact hLenRoll,
          fun y => by rw [hStD]; exact hMemRoll y, ?_⟩
  rw [hStD]
  refine ⟨?_, ?_, b3OnRollToTop_size t x, ?_, ?_⟩
  · rw [hRollEq, List.nodup_cons]
    exact ⟨fun hIn => (hMemErase x).mp hIn |>.2 rfl, nodup_eraseIdx_nat h.nodup d⟩
  · intro y hy; exact h.lt16 y ((hMemRoll y).mp hy)
  · intro j hj16 hjMem
    rw [b3OnRollToTop_getElem! t x j hj16]
    by_cases hjx : j = x
    · subst hjx
      refine ⟨0, by rw [hLenRoll]; omega, ?_, ?_⟩
      · rw [hRollEq]; rfl
      · simp
    · have hjPerm : j ∈ perm := (hMemRoll j).mp hjMem
      obtain ⟨dj, hdjLt, hdjEq, htJ⟩ := h.inPerm j hj16 hjPerm
      have hNeIdx : dj ≠ d := fun hEq => hjx (Option.some.inj (hdjEq.symm.trans (hEq ▸ hdEq)))
      have hBeqF : (j == x) = false := beq_false_of_ne hjx
      simp only [hBeqF, Bool.false_eq_true, ↓reduceIte, htJ, htX]
      by_cases hLt : dj < d
      · have hCond : (dj : Int) ≥ 0 ∧ (dj : Int) < (d : Int) := by omega
        refine ⟨dj + 1, by rw [hLenRoll]; omega, ?_, ?_⟩
        · rw [hRollEq, List.getElem?_cons_succ, getElem?_eraseIdx_lt perm d dj hLt, hdjEq]
        · rw [if_pos hCond]; omega
      · have hGt : d < dj := by omega
        have hCond : ¬ ((dj : Int) ≥ 0 ∧ (dj : Int) < (d : Int)) := by omega
        refine ⟨dj, by rw [hLenRoll]; omega, ?_, ?_⟩
        · have hDjPos : dj = (dj - 1) + 1 := by omega
          rw [hRollEq, hDjPos, List.getElem?_cons_succ,
              getElem?_eraseIdx_ge perm d (dj - 1) (by omega), ← hDjPos, hdjEq]
        · rw [if_neg hCond]
  · intro j hj16 hjNot
    have hjNotPerm : j ∉ perm := fun hIn => hjNot ((hMemRoll j).mpr hIn)
    have hjx : j ≠ x := fun hEq => hjNotPerm (hEq ▸ hx)
    rw [b3OnRollToTop_getElem! t x j hj16]
    have hBeqF : (j == x) = false := beq_false_of_ne hjx
    simp only [hBeqF, Bool.false_eq_true, ↓reduceIte, h.notIn j hj16 hjNotPerm]
    have hNeg : ¬ ((-1 : Int) ≥ 0 ∧ (-1 : Int) < t[x]!) := by omega
    rw [if_neg hNeg]

private theorem array_getD_set!_eq (arr : Array UInt32) (i : Nat) (v : UInt32) (hi : i < arr.size) :
    (arr.set! i v).getD i 0 = v := by
  simp [Array.getD, Array.set!, Array.setIfInBounds, hi]

private theorem array_getD_set!_ne (arr : Array UInt32) (i j : Nat) (v : UInt32)
    (hi : i < arr.size) (hne : j ≠ i) :
    (arr.set! i v).getD j 0 = arr.getD j 0 := by
  simp [Array.getD, Array.set!, Array.setIfInBounds, hi, Array.getElem_set, hne.symm]

private theorem arrayInt_getElem!_set!_eq (arr : Array Int) (i : Nat) (v : Int) (hi : i < arr.size) :
    (arr.set! i v)[i]! = v := by
  simp [Array.getElem!_eq_getD, Array.getD, Array.set!, Array.setIfInBounds, hi]

private theorem arrayInt_getElem!_set!_ne (arr : Array Int) (i j : Nat) (v : Int)
    (hi : i < arr.size) (hne : j ≠ i) :
    (arr.set! i v)[j]! = arr[j]! := by
  simp [Array.getElem!_eq_getD, Array.getD, Array.set!, Array.setIfInBounds, hi, Array.getElem_set, hne.symm]

private theorem gMix_size (st : Array UInt32) (a b c d : Nat) (mx my : UInt32)
    (hSz : st.size = 16) : (gMix st a b c d mx my).size = 16 := by
  unfold gMix; simp [Array.set!, Array.size_setIfInBounds, hSz]

/-- Exact symbolic simulation of one `b3EmitGCall` under `ValidTrackerPerm`. -/
theorem runOps_b3EmitGCall (s : StackState) (t : StateTracker) (perm : List Nat)
    (ai bi ci di mxIdx myIdx : Nat)
    (st m : Array UInt32) (rest : List Value)
    (hStSz : st.size = 16)
    (hVTP : ValidTrackerPerm t perm)
    (hPermLen : perm.length = 16)
    (hFull : ∀ k < 16, k ∈ perm)
    (hai : ai < 16) (hbi : bi < 16) (hci : ci < 16) (hdi : di < 16)
    (hmx : mxIdx < 16) (hmy : myIdx < 16)
    (hab : ai ≠ bi) (hac : ai ≠ ci) (had : ai ≠ di)
    (hbc : bi ≠ ci) (hbd : bi ≠ di) (hcd : ci ≠ di)
    (hStk : s.stack = stateStack perm st ++ msgStack m ++ rest) :
    ∃ perm', perm'.length = 16 ∧ (∀ k < 16, k ∈ perm') ∧
      ValidTrackerPerm (b3EmitGCall t ai bi ci di mxIdx myIdx).2 perm' ∧
      runOps (b3EmitGCall t ai bi ci di mxIdx myIdx).1 s =
        .ok { s with stack := stateStack perm' (gMix st ai bi ci di (m.getD mxIdx 0) (m.getD myIdx 0)) ++
                              msgStack m ++ rest } := by
  let d0 := stDepth t ai
  let t1 := b3OnRollToTop t ai
  let d1 := stDepth t1 bi
  let t2 := b3OnRollToTop t1 bi
  let d2 := stDepth t2 ci
  let t3 := b3OnRollToTop t2 ci
  let d3 := stDepth t3 di
  let t4 := b3OnRollToTop t3 di
  let p1 := rollList d0 perm
  let p2 := rollList d1 p1
  let p3 := rollList d2 p2
  let p4 := rollList d3 p3
  obtain ⟨hd0, hP0d0, hp1Eq, hp1Len0, hp1Mem, hVTP1⟩ := validTrackerPerm_roll hVTP (hFull ai hai)
  have hd0' : d0 < 16 := by rw [← hPermLen]; exact hd0
  have hp1Len : p1.length = 16 := by rw [hp1Len0, hPermLen]
  have hp1Full : ∀ k < 16, k ∈ p1 := fun k hk => (hp1Mem k).mpr (hFull k hk)
  obtain ⟨hd1, hP1d1, hp2Eq, hp2Len0, hp2Mem, hVTP2⟩ := validTrackerPerm_roll hVTP1 (hp1Full bi hbi)
  have hd1' : d1 < 16 := by rw [← hp1Len]; exact hd1
  have hp2Len : p2.length = 16 := by rw [hp2Len0, hp1Len]
  have hp2Full : ∀ k < 16, k ∈ p2 := fun k hk => (hp2Mem k).mpr (hp1Full k hk)
  obtain ⟨hd2, hP2d2, hp3Eq, hp3Len0, hp3Mem, hVTP3⟩ := validTrackerPerm_roll hVTP2 (hp2Full ci hci)
  have hd2' : d2 < 16 := by rw [← hp2Len]; exact hd2
  have hp3Len : p3.length = 16 := by rw [hp3Len0, hp2Len]
  have hp3Full : ∀ k < 16, k ∈ p3 := fun k hk => (hp3Mem k).mpr (hp2Full k hk)
  obtain ⟨hd3, hP3d3, hp4Eq, hp4Len0, hp4Mem, hVTP4⟩ := validTrackerPerm_roll hVTP3 (hp3Full di hdi)
  have hd3' : d3 < 16 := by rw [← hp3Len]; exact hd3
  have hp4Len : p4.length = 16 := by rw [hp4Len0, hp3Len]
  have hp4Full : ∀ k < 16, k ∈ p4 := fun k hk => (hp4Mem k).mpr (hp3Full k hk)
  -- Show top 4 elements of p4 are [di, ci, bi, ai]
  have hp2Top : ∃ tail2, p2 = bi :: ai :: tail2 := by
    have hP1d1' : p1[d1]? = some bi := hP1d1
    have hp1Eq' : p1 = ai :: perm.eraseIdx d0 := hp1Eq
    have hp2Eq' : p2 = bi :: p1.eraseIdx d1 := hp2Eq
    have hd1Pos : d1 ≥ 1 := by
      cases hd1Z : d1 with
      | zero =>
        rw [hd1Z, hp1Eq', List.getElem?_cons_zero] at hP1d1'
        exact absurd (Option.some.inj hP1d1') hab
      | succ _ => omega
    refine ⟨(perm.eraseIdx d0).eraseIdx (d1 - 1), ?_⟩
    rw [hp2Eq', hp1Eq']
    have hD1 : d1 = (d1 - 1) + 1 := by omega
    conv => lhs; rw [hD1, List.eraseIdx_cons_succ]
  obtain ⟨tail2, hp2TopEq⟩ := hp2Top
  have hp3Top : ∃ tail3, p3 = ci :: bi :: ai :: tail3 := by
    have hP2d2' : p2[d2]? = some ci := hP2d2
    have hp3Eq' : p3 = ci :: p2.eraseIdx d2 := hp3Eq
    have hd2Ge2 : d2 ≥ 2 := by
      cases hd2Z : d2 with
      | zero =>
        rw [hd2Z, hp2TopEq, List.getElem?_cons_zero] at hP2d2'
        exact absurd (Option.some.inj hP2d2') hbc
      | succ k =>
        cases k with
        | zero =>
          rw [hd2Z, hp2TopEq, List.getElem?_cons_succ, List.getElem?_cons_zero] at hP2d2'
          exact absurd (Option.some.inj hP2d2') hac
        | succ _ => omega
    refine ⟨tail2.eraseIdx (d2 - 2), ?_⟩
    rw [hp3Eq', hp2TopEq]
    have hD2 : d2 = (d2 - 2) + 2 := by omega
    conv => lhs; rw [hD2, List.eraseIdx_cons_succ, List.eraseIdx_cons_succ]
  obtain ⟨tail3, hp3TopEq⟩ := hp3Top
  have hp4Top : ∃ tail4, p4 = di :: ci :: bi :: ai :: tail4 := by
    have hP3d3' : p3[d3]? = some di := hP3d3
    have hp4Eq' : p4 = di :: p3.eraseIdx d3 := hp4Eq
    have hd3Ge3 : d3 ≥ 3 := by
      cases hd3Z : d3 with
      | zero =>
        rw [hd3Z, hp3TopEq, List.getElem?_cons_zero] at hP3d3'
        exact absurd (Option.some.inj hP3d3') hcd
      | succ k =>
        cases k with
        | zero =>
          rw [hd3Z, hp3TopEq, List.getElem?_cons_succ, List.getElem?_cons_zero] at hP3d3'
          exact absurd (Option.some.inj hP3d3') hbd
        | succ m =>
          cases m with
          | zero =>
            rw [hd3Z, hp3TopEq, List.getElem?_cons_succ, List.getElem?_cons_succ, List.getElem?_cons_zero] at hP3d3'
            exact absurd (Option.some.inj hP3d3') had
          | succ _ => omega
    refine ⟨tail3.eraseIdx (d3 - 3), ?_⟩
    rw [hp4Eq', hp3TopEq]
    have hD3 : d3 = (d3 - 3) + 3 := by omega
    conv => lhs; rw [hD3, List.eraseIdx_cons_succ, List.eraseIdx_cons_succ, List.eraseIdx_cons_succ]
  obtain ⟨tail4, hP4Split⟩ := hp4Top
  -- Verify that snapping t4 positions for ai,bi,ci,di to 3,2,1,0 preserves ValidTrackerPerm
  have hVTP5 : ValidTrackerPerm (b3EmitGCall t ai bi ci di mxIdx myIdx).2 p4 := by
    have hT5Def : (b3EmitGCall t ai bi ci di mxIdx myIdx).2 =
        (((t4.set! ai 3).set! bi 2).set! ci 1).set! di 0 := rfl
    rw [hT5Def]
    have hSz0 : t4.size = 16 := b3OnRollToTop_size _ _
    have hSz1 : (t4.set! ai 3).size = 16 := by simp only [Array.set!, Array.size_setIfInBounds, hSz0]
    have hSz2 : ((t4.set! ai 3).set! bi 2).size = 16 := by simp only [Array.set!, Array.size_setIfInBounds, hSz0]
    have hSz3 : (((t4.set! ai 3).set! bi 2).set! ci 1).size = 16 := by simp only [Array.set!, Array.size_setIfInBounds, hSz0]
    have hSz4 : ((((t4.set! ai 3).set! bi 2).set! ci 1).set! di 0).size = 16 := by
      simp only [Array.set!, Array.size_setIfInBounds, hSz0]
    refine ⟨hVTP4.nodup, hVTP4.lt16, hSz4, ?_, ?_⟩
    · intro j hj16 hjMem
      by_cases hjd : j = di
      · subst j
        refine ⟨0, by rw [hp4Len]; omega, by rw [hP4Split]; rfl, ?_⟩
        rw [arrayInt_getElem!_set!_eq _ di 0 (by omega)]; rfl
      · by_cases hjc : j = ci
        · subst j
          refine ⟨1, by rw [hp4Len]; omega, by rw [hP4Split]; rfl, ?_⟩
          rw [arrayInt_getElem!_set!_ne _ di ci 0 (by omega) hcd,
              arrayInt_getElem!_set!_eq _ ci 1 (by omega)]; rfl
        · by_cases hjb : j = bi
          · subst j
            refine ⟨2, by rw [hp4Len]; omega, by rw [hP4Split]; rfl, ?_⟩
            rw [arrayInt_getElem!_set!_ne _ di bi 0 (by omega) hbd,
                arrayInt_getElem!_set!_ne _ ci bi 1 (by omega) hbc,
                arrayInt_getElem!_set!_eq _ bi 2 (by omega)]; rfl
          · by_cases hja : j = ai
            · subst j
              refine ⟨3, by rw [hp4Len]; omega, by rw [hP4Split]; rfl, ?_⟩
              rw [arrayInt_getElem!_set!_ne _ di ai 0 (by omega) had,
                  arrayInt_getElem!_set!_ne _ ci ai 1 (by omega) hac,
                  arrayInt_getElem!_set!_ne _ bi ai 2 (by omega) hab,
                  arrayInt_getElem!_set!_eq _ ai 3 (by omega)]; rfl
            · obtain ⟨dj, hdjLt, hdjEq, ht4J⟩ := hVTP4.inPerm j hj16 hjMem
              refine ⟨dj, hdjLt, hdjEq, ?_⟩
              rw [arrayInt_getElem!_set!_ne _ di j 0 (by omega) hjd,
                  arrayInt_getElem!_set!_ne _ ci j 1 (by omega) hjc,
                  arrayInt_getElem!_set!_ne _ bi j 2 (by omega) hjb,
                  arrayInt_getElem!_set!_ne _ ai j 3 (by omega) hja, ht4J]
    · intro j hj16 hjNot; exact absurd (hp4Full j hj16) hjNot
  refine ⟨p4, hp4Len, hp4Full, hVTP5, ?_⟩
  -- Unfold b3EmitGCall.1 definitionally
  have hOpsDef : (b3EmitGCall t ai bi ci di mxIdx myIdx).1 =
      b3Roll d0 ++ b3Roll d1 ++ b3Roll d2 ++ b3Roll d3 ++
      b3Pick (16 + (15 - mxIdx)) ++ b3Pick (16 + (15 - myIdx) + 1) ++ b3EmitG := rfl
  rw [hOpsDef]
  repeat rw [runOps_append]
  -- 4 rolls on stateStack
  have hRoll : ∀ (d : Nat) (l : List Nat) (s0 : StackState),
      l.length = 16 → d < 16 →
      s0.stack = stateStack l st ++ msgStack m ++ rest →
      runOps (b3Roll d) s0 =
        .ok { s0 with stack := stateStack (rollList d l) st ++ msgStack m ++ rest } := by
    intro d l s0 hL hd hS
    have hSL : (stateStack l st).length = 16 := by simp [stateStack, hL]
    rw [runOps_b3Roll d s0 (by rw [hS]; simp [hSL]; omega)]
    rw [hS, List.append_assoc, rollList_append d (stateStack l st) (msgStack m ++ rest) (by omega),
      ← List.append_assoc]
    unfold stateStack
    rw [rollList_map _ d l (by omega)]
  rw [hRoll d0 perm s hPermLen hd0' hStk]; simp only [Bind.bind, Except.bind]
  rw [hRoll d1 p1 _ hp1Len hd1' rfl]; simp only [Bind.bind, Except.bind]
  rw [hRoll d2 p2 _ hp2Len hd2' rfl]; simp only [Bind.bind, Except.bind]
  rw [hRoll d3 p3 _ hp3Len hd3' rfl]; simp only [Bind.bind, Except.bind]
  -- Pick mx at depth 16 + (15 - mxIdx)
  have hPickMx : (stateStack p4 st ++ msgStack m ++ rest)[16 + (15 - mxIdx)]? =
      some (.vBytes (u32ToLE (m.getD mxIdx 0))) := by
    have hL1 : (stateStack p4 st).length = 16 := by simp [stateStack, hp4Len]
    rw [List.append_assoc, List.getElem?_append_right (by omega : (stateStack p4 st).length ≤ 16 + (15 - mxIdx))]
    rw [hL1, Nat.add_sub_cancel_left]
    rw [List.getElem?_append_left (by rw [msgStack_length]; omega)]
    exact msgStack_getElem? m mxIdx hmx
  rw [runOps_b3Pick (16 + (15 - mxIdx)) _ _ hPickMx]; simp only [Bind.bind, Except.bind]
  -- Pick my at depth 16 + (15 - myIdx) + 1
  have hPickMy : (.vBytes (u32ToLE (m.getD mxIdx 0)) :: (stateStack p4 st ++ msgStack m ++ rest))[16 + (15 - myIdx) + 1]? =
      some (.vBytes (u32ToLE (m.getD myIdx 0))) := by
    rw [List.getElem?_cons_succ]
    have hL1 : (stateStack p4 st).length = 16 := by simp [stateStack, hp4Len]
    rw [List.append_assoc, List.getElem?_append_right (by omega : (stateStack p4 st).length ≤ 16 + (15 - myIdx))]
    rw [hL1, Nat.add_sub_cancel_left]
    rw [List.getElem?_append_left (by rw [msgStack_length]; omega)]
    exact msgStack_getElem? m myIdx hmy
  rw [runOps_b3Pick (16 + (15 - myIdx) + 1) _ _ hPickMy]; simp only [Bind.bind, Except.bind]
  have hStkSplit :
      .vBytes (u32ToLE (m.getD myIdx 0)) :: .vBytes (u32ToLE (m.getD mxIdx 0)) ::
        (stateStack p4 st ++ msgStack m ++ rest) =
      .vBytes (u32ToLE (m.getD myIdx 0)) :: .vBytes (u32ToLE (m.getD mxIdx 0)) ::
        .vBytes (u32ToLE (st.getD di 0)) :: .vBytes (u32ToLE (st.getD ci 0)) ::
        .vBytes (u32ToLE (st.getD bi 0)) :: .vBytes (u32ToLE (st.getD ai 0)) ::
        (stateStack tail4 st ++ msgStack m ++ rest) := by
    conv => lhs; rw [hP4Split]
    simp [stateStack]
  -- Run b3EmitG
  rw [runOps_b3EmitG _ (st.getD ai 0) (st.getD bi 0) (st.getD ci 0) (st.getD di 0)
        (m.getD mxIdx 0) (m.getD myIdx 0) (stateStack tail4 st ++ msgStack m ++ rest) hStkSplit]
  congr 1; congr 1
  -- Show updated stack matches stateStack p4 (gMix ...) ++ msgStack m ++ rest
  let st' := gMix st ai bi ci di (m.getD mxIdx 0) (m.getD myIdx 0)
  change _ = stateStack p4 st' ++ msgStack m ++ rest
  rw [hP4Split]
  simp only [stateStack, List.map_cons, List.cons_append]
  have hNd4 : p4.Nodup := hVTP4.nodup
  rw [hP4Split, List.nodup_cons, List.nodup_cons, List.nodup_cons, List.nodup_cons] at hNd4
  obtain ⟨hNotD, hNotC, hNotB, hNotA, _⟩ := hNd4
  have hGetD : st'.getD di 0 =
      rotr32 ((rotr32 (st.getD di 0 ^^^ (st.getD ai 0 + st.getD bi 0 + m.getD mxIdx 0)) 16) ^^^
        ((st.getD ai 0 + st.getD bi 0 + m.getD mxIdx 0) +
          rotr32 (st.getD bi 0 ^^^ (st.getD ci 0 + rotr32 (st.getD di 0 ^^^ (st.getD ai 0 + st.getD bi 0 + m.getD mxIdx 0)) 16)) 12 +
          m.getD myIdx 0)) 8 := by
    simp only [st', gMix]
    rw [array_getD_set!_eq _ di _ (by simp [Array.set!, Array.size_setIfInBounds, hStSz]; omega)]
  have hGetC : st'.getD ci 0 =
      (st.getD ci 0 + rotr32 (st.getD di 0 ^^^ (st.getD ai 0 + st.getD bi 0 + m.getD mxIdx 0)) 16) +
      rotr32 ((rotr32 (st.getD di 0 ^^^ (st.getD ai 0 + st.getD bi 0 + m.getD mxIdx 0)) 16) ^^^
        ((st.getD ai 0 + st.getD bi 0 + m.getD mxIdx 0) +
          rotr32 (st.getD bi 0 ^^^ (st.getD ci 0 + rotr32 (st.getD di 0 ^^^ (st.getD ai 0 + st.getD bi 0 + m.getD mxIdx 0)) 16)) 12 +
          m.getD myIdx 0)) 8 := by
    simp only [st', gMix]
    rw [array_getD_set!_ne _ di ci _ (by simp [Array.set!, Array.size_setIfInBounds, hStSz]; omega) hcd]
    rw [array_getD_set!_eq _ ci _ (by simp [Array.set!, Array.size_setIfInBounds, hStSz]; omega)]
  have hGetB : st'.getD bi 0 =
      rotr32 (rotr32 (st.getD bi 0 ^^^ (st.getD ci 0 + rotr32 (st.getD di 0 ^^^ (st.getD ai 0 + st.getD bi 0 + m.getD mxIdx 0)) 16)) 12 ^^^
        ((st.getD ci 0 + rotr32 (st.getD di 0 ^^^ (st.getD ai 0 + st.getD bi 0 + m.getD mxIdx 0)) 16) +
          rotr32 ((rotr32 (st.getD di 0 ^^^ (st.getD ai 0 + st.getD bi 0 + m.getD mxIdx 0)) 16) ^^^
            ((st.getD ai 0 + st.getD bi 0 + m.getD mxIdx 0) +
              rotr32 (st.getD bi 0 ^^^ (st.getD ci 0 + rotr32 (st.getD di 0 ^^^ (st.getD ai 0 + st.getD bi 0 + m.getD mxIdx 0)) 16)) 12 +
              m.getD myIdx 0)) 8)) 7 := by
    simp only [st', gMix]
    rw [array_getD_set!_ne _ di bi _ (by simp [Array.set!, Array.size_setIfInBounds, hStSz]; omega) hbd]
    rw [array_getD_set!_ne _ ci bi _ (by simp [Array.set!, Array.size_setIfInBounds, hStSz]; omega) hbc]
    rw [array_getD_set!_eq _ bi _ (by simp [Array.set!, Array.size_setIfInBounds, hStSz]; omega)]
  have hGetA : st'.getD ai 0 =
      (st.getD ai 0 + st.getD bi 0 + m.getD mxIdx 0) +
      rotr32 (st.getD bi 0 ^^^ (st.getD ci 0 + rotr32 (st.getD di 0 ^^^ (st.getD ai 0 + st.getD bi 0 + m.getD mxIdx 0)) 16)) 12 +
      m.getD myIdx 0 := by
    simp only [st', gMix]
    rw [array_getD_set!_ne _ di ai _ (by simp [Array.set!, Array.size_setIfInBounds, hStSz]; omega) had]
    rw [array_getD_set!_ne _ ci ai _ (by simp [Array.set!, Array.size_setIfInBounds, hStSz]; omega) hac]
    rw [array_getD_set!_ne _ bi ai _ (by simp [Array.set!, Array.size_setIfInBounds, hStSz]; omega) hab]
    rw [array_getD_set!_eq _ ai _ (by omega)]
  have hTail : tail4.map (fun i => Value.vBytes (u32ToLE (st.getD i 0))) =
      tail4.map (fun i => Value.vBytes (u32ToLE (st'.getD i 0))) := by
    apply List.map_congr_left
    intro k hk
    have hka : k ≠ ai := fun h => hNotA (h ▸ hk)
    have hkb : k ≠ bi := fun h => hNotB (List.mem_cons_of_mem _ (h ▸ hk))
    have hkc : k ≠ ci := fun h => hNotC (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ (h ▸ hk)))
    have hkd : k ≠ di := fun h => hNotD (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ (h ▸ hk))))
    simp only [st', gMix]
    rw [array_getD_set!_ne _ di k _ (by simp [Array.set!, Array.size_setIfInBounds, hStSz]; omega) hkd]
    rw [array_getD_set!_ne _ ci k _ (by simp [Array.set!, Array.size_setIfInBounds, hStSz]; omega) hkc]
    rw [array_getD_set!_ne _ bi k _ (by simp [Array.set!, Array.size_setIfInBounds, hStSz]; omega) hkb]
    rw [array_getD_set!_ne _ ai k _ (by omega) hka]
  rw [hGetD, hGetC, hGetB, hGetA, hTail]

/-- Symbolic simulation of one full BLAKE3 round (8 G-calls). -/
theorem runOps_b3EmitRound (s : StackState) (t : StateTracker) (sched : Array Nat)
    (perm : List Nat) (st m : Array UInt32) (rest : List Value)
    (hStSz : st.size = 16)
    (hSchedSz : sched.size = 16)
    (hSchedLt : ∀ i < 16, sched[i]! < 16)
    (hVTP : ValidTrackerPerm t perm)
    (hPermLen : perm.length = 16)
    (hFull : ∀ k < 16, k ∈ perm)
    (hStk : s.stack = stateStack perm st ++ msgStack m ++ rest) :
    ∃ perm', perm'.length = 16 ∧ (∀ k < 16, k ∈ perm') ∧
      ValidTrackerPerm (b3EmitRound t sched).2 perm' ∧
      runOps (b3EmitRound t sched).1 s =
        .ok { s with stack := stateStack perm' (Crypto.HashBackend.Blake3.round st m sched) ++
                              msgStack m ++ rest } := by
  have hGetD : ∀ i < 16, sched.getD i 0 = sched[i]! := fun i hi => by
    simp [Array.getD, Array.getElem!_eq_getD, hSchedSz, hi]
  unfold b3EmitRound
  dsimp only
  let st1 := gMix st  0 4  8 12 (m.getD sched[0]!  0) (m.getD sched[1]!  0)
  let st2 := gMix st1 1 5  9 13 (m.getD sched[2]!  0) (m.getD sched[3]!  0)
  let st3 := gMix st2 2 6 10 14 (m.getD sched[4]!  0) (m.getD sched[5]!  0)
  let st4 := gMix st3 3 7 11 15 (m.getD sched[6]!  0) (m.getD sched[7]!  0)
  let st5 := gMix st4 0 5 10 15 (m.getD sched[8]!  0) (m.getD sched[9]!  0)
  let st6 := gMix st5 1 6 11 12 (m.getD sched[10]! 0) (m.getD sched[11]! 0)
  let st7 := gMix st6 2 7  8 13 (m.getD sched[12]! 0) (m.getD sched[13]! 0)
  let st8 := gMix st7 3 4  9 14 (m.getD sched[14]! 0) (m.getD sched[15]! 0)
  have hSz1 : st1.size = 16 := gMix_size _ _ _ _ _ _ _ hStSz
  have hSz2 : st2.size = 16 := gMix_size _ _ _ _ _ _ _ hSz1
  have hSz3 : st3.size = 16 := gMix_size _ _ _ _ _ _ _ hSz2
  have hSz4 : st4.size = 16 := gMix_size _ _ _ _ _ _ _ hSz3
  have hSz5 : st5.size = 16 := gMix_size _ _ _ _ _ _ _ hSz4
  have hSz6 : st6.size = 16 := gMix_size _ _ _ _ _ _ _ hSz5
  have hSz7 : st7.size = 16 := gMix_size _ _ _ _ _ _ _ hSz6
  obtain ⟨p1, hp1Len, hp1Full, hV1, hR1⟩ :=
    runOps_b3EmitGCall s t perm 0 4 8 12 sched[0]! sched[1]! st m rest hStSz hVTP hPermLen hFull
      (by omega) (by omega) (by omega) (by omega) (hSchedLt 0 (by omega)) (hSchedLt 1 (by omega))
      (by omega) (by omega) (by omega) (by omega) (by omega) (by omega) hStk
  obtain ⟨p2, hp2Len, hp2Full, hV2, hR2⟩ :=
    runOps_b3EmitGCall { s with stack := stateStack p1 st1 ++ msgStack m ++ rest }
      _ p1 1 5 9 13 sched[2]! sched[3]! st1 m rest hSz1 hV1 hp1Len hp1Full
      (by omega) (by omega) (by omega) (by omega) (hSchedLt 2 (by omega)) (hSchedLt 3 (by omega))
      (by omega) (by omega) (by omega) (by omega) (by omega) (by omega) rfl
  obtain ⟨p3, hp3Len, hp3Full, hV3, hR3⟩ :=
    runOps_b3EmitGCall { s with stack := stateStack p2 st2 ++ msgStack m ++ rest }
      _ p2 2 6 10 14 sched[4]! sched[5]! st2 m rest hSz2 hV2 hp2Len hp2Full
      (by omega) (by omega) (by omega) (by omega) (hSchedLt 4 (by omega)) (hSchedLt 5 (by omega))
      (by omega) (by omega) (by omega) (by omega) (by omega) (by omega) rfl
  obtain ⟨p4, hp4Len, hp4Full, hV4, hR4⟩ :=
    runOps_b3EmitGCall { s with stack := stateStack p3 st3 ++ msgStack m ++ rest }
      _ p3 3 7 11 15 sched[6]! sched[7]! st3 m rest hSz3 hV3 hp3Len hp3Full
      (by omega) (by omega) (by omega) (by omega) (hSchedLt 6 (by omega)) (hSchedLt 7 (by omega))
      (by omega) (by omega) (by omega) (by omega) (by omega) (by omega) rfl
  obtain ⟨p5, hp5Len, hp5Full, hV5, hR5⟩ :=
    runOps_b3EmitGCall { s with stack := stateStack p4 st4 ++ msgStack m ++ rest }
      _ p4 0 5 10 15 sched[8]! sched[9]! st4 m rest hSz4 hV4 hp4Len hp4Full
      (by omega) (by omega) (by omega) (by omega) (hSchedLt 8 (by omega)) (hSchedLt 9 (by omega))
      (by omega) (by omega) (by omega) (by omega) (by omega) (by omega) rfl
  obtain ⟨p6, hp6Len, hp6Full, hV6, hR6⟩ :=
    runOps_b3EmitGCall { s with stack := stateStack p5 st5 ++ msgStack m ++ rest }
      _ p5 1 6 11 12 sched[10]! sched[11]! st5 m rest hSz5 hV5 hp5Len hp5Full
      (by omega) (by omega) (by omega) (by omega) (hSchedLt 10 (by omega)) (hSchedLt 11 (by omega))
      (by omega) (by omega) (by omega) (by omega) (by omega) (by omega) rfl
  obtain ⟨p7, hp7Len, hp7Full, hV7, hR7⟩ :=
    runOps_b3EmitGCall { s with stack := stateStack p6 st6 ++ msgStack m ++ rest }
      _ p6 2 7 8 13 sched[12]! sched[13]! st6 m rest hSz6 hV6 hp6Len hp6Full
      (by omega) (by omega) (by omega) (by omega) (hSchedLt 12 (by omega)) (hSchedLt 13 (by omega))
      (by omega) (by omega) (by omega) (by omega) (by omega) (by omega) rfl
  obtain ⟨p8, hp8Len, hp8Full, hV8, hR8⟩ :=
    runOps_b3EmitGCall { s with stack := stateStack p7 st7 ++ msgStack m ++ rest }
      _ p7 3 4 9 14 sched[14]! sched[15]! st7 m rest hSz7 hV7 hp7Len hp7Full
      (by omega) (by omega) (by omega) (by omega) (hSchedLt 14 (by omega)) (hSchedLt 15 (by omega))
      (by omega) (by omega) (by omega) (by omega) (by omega) (by omega) rfl
  refine ⟨p8, hp8Len, hp8Full, hV8, ?_⟩
  have hRoundEq : st8 = Crypto.HashBackend.Blake3.round st m sched := by
    unfold Crypto.HashBackend.Blake3.round
    simp only [st8, st7, st6, st5, st4, st3, st2, st1,
      hGetD 0 (by omega), hGetD 1 (by omega), hGetD 2 (by omega), hGetD 3 (by omega),
      hGetD 4 (by omega), hGetD 5 (by omega), hGetD 6 (by omega), hGetD 7 (by omega),
      hGetD 8 (by omega), hGetD 9 (by omega), hGetD 10 (by omega), hGetD 11 (by omega),
      hGetD 12 (by omega), hGetD 13 (by omega), hGetD 14 (by omega), hGetD 15 (by omega)]
  rw [← hRoundEq]
  repeat rw [runOps_append]
  rw [hR1]; simp only [Bind.bind, Except.bind]
  rw [hR2]; simp only [Bind.bind, Except.bind]
  rw [hR3]; simp only [Bind.bind, Except.bind]
  rw [hR4]; simp only [Bind.bind, Except.bind]
  rw [hR5]; simp only [Bind.bind, Except.bind]
  rw [hR6]; simp only [Bind.bind, Except.bind]
  rw [hR7]; simp only [Bind.bind, Except.bind]
  exact hR8

private theorem round_size (st m : Array UInt32) (sched : Array Nat) (hSz : st.size = 16) :
    (Crypto.HashBackend.Blake3.round st m sched).size = 16 := by
  unfold Crypto.HashBackend.Blake3.round
  dsimp only
  exact gMix_size _ _ _ _ _ _ _ (gMix_size _ _ _ _ _ _ _ (gMix_size _ _ _ _ _ _ _
    (gMix_size _ _ _ _ _ _ _ (gMix_size _ _ _ _ _ _ _ (gMix_size _ _ _ _ _ _ _
      (gMix_size _ _ _ _ _ _ _ (gMix_size _ _ _ _ _ _ _ hSz)))))))

/-- Initial stack order before round 0: `v[15]` on top, `v[0]` deepest. -/
def initPerm : List Nat := (List.range 16).reverse

private theorem initPerm_length : initPerm.length = 16 := rfl

private theorem initPerm_full : ∀ k < 16, k ∈ initPerm := by
  intro k hk
  have hCases :
      k = 0 ∨ k = 1 ∨ k = 2 ∨ k = 3 ∨ k = 4 ∨ k = 5 ∨ k = 6 ∨ k = 7 ∨
      k = 8 ∨ k = 9 ∨ k = 10 ∨ k = 11 ∨ k = 12 ∨ k = 13 ∨ k = 14 ∨ k = 15 := by omega
  rcases hCases with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

private theorem validTrackerPerm_init : ValidTrackerPerm b3InitTracker initPerm := by
  refine ⟨by decide, fun x hx => ?_, rfl, ?_, fun j hj hNot => absurd (initPerm_full j hj) hNot⟩
  · have hAll : ∀ y ∈ initPerm, y < 16 := by decide
    exact hAll x hx
  · intro j hj _
    refine ⟨15 - j, by rw [initPerm_length]; omega, ?_, ?_⟩
    · have hCases :
          j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 3 ∨ j = 4 ∨ j = 5 ∨ j = 6 ∨ j = 7 ∨
          j = 8 ∨ j = 9 ∨ j = 10 ∨ j = 11 ∨ j = 12 ∨ j = 13 ∨ j = 14 ∨ j = 15 := by omega
      rcases hCases with
        rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
        rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide
    · have hCases :
          j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 3 ∨ j = 4 ∨ j = 5 ∨ j = 6 ∨ j = 7 ∨
          j = 8 ∨ j = 9 ∨ j = 10 ∨ j = 11 ∨ j = 12 ∨ j = 13 ∨ j = 14 ∨ j = 15 := by omega
      rcases hCases with
        rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
        rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

private theorem iterPermute_size (r : Nat) (s : Array Nat) (hs : s.size = 16) :
    (iterPermute r s).size = 16 := by
  induction r generalizing s with
  | zero => exact hs
  | succ r ih =>
    unfold iterPermute; apply ih; simp [permuteSchedule]

private theorem scheduleAt_size (r : Nat) : (scheduleAt r).size = 16 :=
  iterPermute_size r initialSchedule rfl

private theorem scheduleAt_lt16 : ∀ r < 7, ∀ i < 16, (scheduleAt r)[i]! < 16 := by
  intro r hr i hi
  have hAll : (List.range 7).all (fun r => (List.range 16).all (fun i => (scheduleAt r)[i]! < 16)) = true := by
    decide
  simp only [List.all_eq_true, List.mem_range, decide_eq_true_eq] at hAll
  exact hAll r hr i hi

private theorem b3ComputeMsgSchedule_eq_scheduleAt :
    b3ComputeMsgSchedule =
      #[scheduleAt 0, scheduleAt 1, scheduleAt 2, scheduleAt 3,
        scheduleAt 4, scheduleAt 5, scheduleAt 6] := by decide

/-- Symbolic simulation of all 7 BLAKE3 rounds (`b3EmitAllRounds`). -/
theorem runOps_b3EmitAllRounds (s : StackState) (st m : Array UInt32) (rest : List Value)
    (hStSz : st.size = 16)
    (hStk : s.stack = stateStack initPerm st ++ msgStack m ++ rest) :
    ∃ permEnd, permEnd.length = 16 ∧ (∀ k < 16, k ∈ permEnd) ∧
      ValidTrackerPerm b3EmitAllRounds.2 permEnd ∧
      runOps b3EmitAllRounds.1 s =
        .ok { s with stack := stateStack permEnd (runRounds 0 st m) ++ msgStack m ++ rest } := by
  have hUnroll : b3EmitAllRounds =
      let r0 := b3EmitRound b3InitTracker (scheduleAt 0)
      let r1 := b3EmitRound r0.2 (scheduleAt 1)
      let r2 := b3EmitRound r1.2 (scheduleAt 2)
      let r3 := b3EmitRound r2.2 (scheduleAt 3)
      let r4 := b3EmitRound r3.2 (scheduleAt 4)
      let r5 := b3EmitRound r4.2 (scheduleAt 5)
      let r6 := b3EmitRound r5.2 (scheduleAt 6)
      (r0.1 ++ r1.1 ++ r2.1 ++ r3.1 ++ r4.1 ++ r5.1 ++ r6.1, r6.2) := by
    unfold b3EmitAllRounds
    rw [b3ComputeMsgSchedule_eq_scheduleAt]
    simp only [b3EmitAllRoundsAux, List.nil_append]
    rfl
  rw [hUnroll]
  dsimp only
  let rs1 := Crypto.HashBackend.Blake3.round st m (scheduleAt 0)
  let rs2 := Crypto.HashBackend.Blake3.round rs1 m (scheduleAt 1)
  let rs3 := Crypto.HashBackend.Blake3.round rs2 m (scheduleAt 2)
  let rs4 := Crypto.HashBackend.Blake3.round rs3 m (scheduleAt 3)
  let rs5 := Crypto.HashBackend.Blake3.round rs4 m (scheduleAt 4)
  let rs6 := Crypto.HashBackend.Blake3.round rs5 m (scheduleAt 5)
  let rs7 := Crypto.HashBackend.Blake3.round rs6 m (scheduleAt 6)
  have hRS1 : rs1.size = 16 := round_size _ _ _ hStSz
  have hRS2 : rs2.size = 16 := round_size _ _ _ hRS1
  have hRS3 : rs3.size = 16 := round_size _ _ _ hRS2
  have hRS4 : rs4.size = 16 := round_size _ _ _ hRS3
  have hRS5 : rs5.size = 16 := round_size _ _ _ hRS4
  have hRS6 : rs6.size = 16 := round_size _ _ _ hRS5
  obtain ⟨p1, hp1Len, hp1Full, hV1, hR1⟩ :=
    runOps_b3EmitRound s b3InitTracker (scheduleAt 0) initPerm st m rest
      hStSz (scheduleAt_size 0) (scheduleAt_lt16 0 (by omega))
      validTrackerPerm_init initPerm_length initPerm_full hStk
  obtain ⟨p2, hp2Len, hp2Full, hV2, hR2⟩ :=
    runOps_b3EmitRound { s with stack := stateStack p1 rs1 ++ msgStack m ++ rest }
      _ (scheduleAt 1) p1 rs1 m rest
      hRS1 (scheduleAt_size 1) (scheduleAt_lt16 1 (by omega))
      hV1 hp1Len hp1Full rfl
  obtain ⟨p3, hp3Len, hp3Full, hV3, hR3⟩ :=
    runOps_b3EmitRound { s with stack := stateStack p2 rs2 ++ msgStack m ++ rest }
      _ (scheduleAt 2) p2 rs2 m rest
      hRS2 (scheduleAt_size 2) (scheduleAt_lt16 2 (by omega))
      hV2 hp2Len hp2Full rfl
  obtain ⟨p4, hp4Len, hp4Full, hV4, hR4⟩ :=
    runOps_b3EmitRound { s with stack := stateStack p3 rs3 ++ msgStack m ++ rest }
      _ (scheduleAt 3) p3 rs3 m rest
      hRS3 (scheduleAt_size 3) (scheduleAt_lt16 3 (by omega))
      hV3 hp3Len hp3Full rfl
  obtain ⟨p5, hp5Len, hp5Full, hV5, hR5⟩ :=
    runOps_b3EmitRound { s with stack := stateStack p4 rs4 ++ msgStack m ++ rest }
      _ (scheduleAt 4) p4 rs4 m rest
      hRS4 (scheduleAt_size 4) (scheduleAt_lt16 4 (by omega))
      hV4 hp4Len hp4Full rfl
  obtain ⟨p6, hp6Len, hp6Full, hV6, hR6⟩ :=
    runOps_b3EmitRound { s with stack := stateStack p5 rs5 ++ msgStack m ++ rest }
      _ (scheduleAt 5) p5 rs5 m rest
      hRS5 (scheduleAt_size 5) (scheduleAt_lt16 5 (by omega))
      hV5 hp5Len hp5Full rfl
  obtain ⟨p7, hp7Len, hp7Full, hV7, hR7⟩ :=
    runOps_b3EmitRound { s with stack := stateStack p6 rs6 ++ msgStack m ++ rest }
      _ (scheduleAt 6) p6 rs6 m rest
      hRS6 (scheduleAt_size 6) (scheduleAt_lt16 6 (by omega))
      hV6 hp6Len hp6Full rfl
  refine ⟨p7, hp7Len, hp7Full, hV7, ?_⟩
  have hRun : runRounds 0 st m = rs7 := by simp [runRounds, rs7, rs6, rs5, rs4, rs3, rs2, rs1]
  rw [hRun]
  repeat rw [runOps_append]
  rw [hR1]; simp only [Bind.bind, Except.bind]
  rw [hR2]; simp only [Bind.bind, Except.bind]
  rw [hR3]; simp only [Bind.bind, Except.bind]
  rw [hR4]; simp only [Bind.bind, Except.bind]
  rw [hR5]; simp only [Bind.bind, Except.bind]
  rw [hR6]; simp only [Bind.bind, Except.bind]
  exact hR7

/-! ## Canonical reorder (`b3CanonicalReorder` + `b3FromAltN 16`) -/

private theorem b3CanonicalReorderStep_snd_size (t : StateTracker) (i : Nat) :
    (b3CanonicalReorderStep t i).2.size = 16 := rfl

private theorem b3CanonicalReorderStep_snd_getElem! (t : StateTracker) (i j : Nat) (hj : j < 16) :
    (b3CanonicalReorderStep t i).2[j]! =
      let t1 := b3OnRollToTop t i
      if j == i then -1
      else let dj := t1[j]!; if dj ≥ 0 then dj - 1 else dj := by
  have hCases :
      j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 3 ∨ j = 4 ∨ j = 5 ∨ j = 6 ∨ j = 7 ∨
      j = 8 ∨ j = 9 ∨ j = 10 ∨ j = 11 ∨ j = 12 ∨ j = 13 ∨ j = 14 ∨ j = 15 := by omega
  rcases hCases with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl

/-- One step of `b3CanonicalReorderStep t i`: rolls `i` to TOS, pushes it to alt,
and preserves `ValidTrackerPerm` on the remaining elements `perm.eraseIdx (stDepth t i)`. -/
private theorem runOps_b3CanonicalReorderStep (s : StackState) (t : StateTracker) (perm : List Nat)
    (i : Nat) (st : Array UInt32) (tail : List Value)
    (hVTP : ValidTrackerPerm t perm) (hiMem : i ∈ perm)
    (hStk : s.stack = stateStack perm st ++ tail) :
    let restPerm := perm.eraseIdx (stDepth t i)
    restPerm.length = perm.length - 1 ∧
    (∀ y, y ∈ restPerm ↔ y ∈ perm ∧ y ≠ i) ∧
    ValidTrackerPerm (b3CanonicalReorderStep t i).2 restPerm ∧
    runOps (b3CanonicalReorderStep t i).1 s =
      .ok { s with
            stack := stateStack restPerm st ++ tail
            altstack := .vBytes (u32ToLE (st.getD i 0)) :: s.altstack } := by
  obtain ⟨hdLt, hdEq, hRollEq, hLenRoll, hMemRoll, hVTP1⟩ := validTrackerPerm_roll hVTP hiMem
  let d := stDepth t i
  let restPerm := perm.eraseIdx d
  have hMemRest := mem_eraseIdx_iff_of_nodup hVTP.nodup hdEq
  have hLenRest : restPerm.length = perm.length - 1 := List.length_eraseIdx_of_lt hdLt
  have hVTP2 : ValidTrackerPerm (b3CanonicalReorderStep t i).2 restPerm := by
    refine ⟨nodup_eraseIdx_nat hVTP.nodup d,
            fun y hy => hVTP.lt16 y (mem_of_mem_eraseIdx_nat hy),
            b3CanonicalReorderStep_snd_size t i, ?_, ?_⟩
    · intro j hj16 hjRest
      rw [b3CanonicalReorderStep_snd_getElem! t i j hj16]
      have ⟨hjPerm, hji⟩ := (hMemRest j).mp hjRest
      have hBeqF : (j == i) = false := beq_false_of_ne hji
      simp only [hBeqF, Bool.false_eq_true, ↓reduceIte]
      obtain ⟨dj1, hdj1Lt, hdj1Eq, ht1J⟩ := hVTP1.inPerm j hj16 ((hMemRoll j).mpr hjPerm)
      rw [hRollEq] at hdj1Eq
      cases dj1 with
      | zero =>
        simp only [List.getElem?_cons_zero, Option.some.injEq] at hdj1Eq
        exact absurd hdj1Eq.symm hji
      | succ k =>
        simp only [List.getElem?_cons_succ] at hdj1Eq
        refine ⟨k, by rw [hLenRest]; rw [hLenRoll] at hdj1Lt; omega, hdj1Eq, ?_⟩
        rw [ht1J]
        have hGe0 : ((k + 1 : Nat) : Int) ≥ 0 := by omega
        rw [if_pos hGe0]; omega
    · intro j hj16 hjNotRest
      rw [b3CanonicalReorderStep_snd_getElem! t i j hj16]
      by_cases hji : j = i
      · subst hji; simp
      · have hBeqF : (j == i) = false := beq_false_of_ne hji
        simp only [hBeqF, Bool.false_eq_true, ↓reduceIte]
        have hjNotPerm : j ∉ perm := fun hIn => hjNotRest ((hMemRest j).mpr ⟨hIn, hji⟩)
        have hjNotRoll : j ∉ rollList d perm := fun hIn => hjNotPerm ((hMemRoll j).mp hIn)
        rw [hVTP1.notIn j hj16 hjNotRoll]; decide
  refine ⟨hLenRest, hMemRest, hVTP2, ?_⟩
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  change runOps (b3Roll d ++ [b3Opc "OP_TOALTSTACK"]) _ = _
  rw [runOps_append]
  have hSL : (stateStack perm st).length = perm.length := by simp [stateStack]
  rw [runOps_b3Roll d _ (by simp [hSL]; omega)]
  have hRolled : rollList d (stateStack perm st ++ tail) =
      .vBytes (u32ToLE (st.getD i 0)) :: (stateStack restPerm st ++ tail) := by
    rw [rollList_append d (stateStack perm st) tail (by omega)]
    unfold stateStack
    rw [rollList_map _ d perm hdLt, hRollEq, List.map_cons, List.cons_append]
  rw [hRolled]; simp only [Bind.bind, Except.bind]
  simp [b3Opc, runOps, stepNonIf, runOpcode, StackState.pop?]
  rfl

private theorem b3CanonicalReorderAux_acc (k n : Nat) (t : StateTracker) (acc : List StackOp) :
    (b3CanonicalReorderAux k n t acc).1 = acc ++ (b3CanonicalReorderAux k n t []).1 := by
  induction n generalizing k t acc with
  | zero => simp [b3CanonicalReorderAux]
  | succ n ih =>
      simp only [b3CanonicalReorderAux, List.nil_append]
      rw [ih (k + 1) _ (acc ++ _)]
      conv => rhs; rw [ih (k + 1) _ _]
      simp [List.append_assoc]

private theorem runOps_b3CanonicalReorderAux :
    ∀ (n k : Nat) (s : StackState) (t : StateTracker) (perm : List Nat)
      (st : Array UInt32) (tail : List Value),
      k + n = 16 →
      perm.length = n →
      (∀ y, y ∈ perm ↔ y < n) →
      ValidTrackerPerm t perm →
      s.stack = stateStack perm st ++ tail →
      runOps (b3CanonicalReorderAux k n t []).1 s =
        .ok { s with
              stack := tail
              altstack := stateStack (List.range n) st ++ s.altstack }
  | 0, k, s, t, perm, st, tail, _, hLen, _, _, hStk => by
      cases perm with
      | nil =>
        cases s; simp only at hStk; subst hStk
        simp [b3CanonicalReorderAux, runOps, stateStack]
      | cons _ _ => simp at hLen
  | n + 1, k, s, t, perm, st, tail, hKN, hLen, hMem, hVTP, hStk => by
      have hiEq : 15 - k = n := by omega
      have hiMem : n ∈ perm := (hMem n).mpr (by omega)
      simp only [b3CanonicalReorderAux, List.nil_append, hiEq]
      rw [b3CanonicalReorderAux_acc (k + 1) n _ _, runOps_append]
      obtain ⟨hLenR, hMemR, hVTPR, hStep⟩ :=
        runOps_b3CanonicalReorderStep s t perm n st tail hVTP hiMem hStk
      rw [hStep]; simp only [Bind.bind, Except.bind]
      have hMemNext : ∀ y, y ∈ perm.eraseIdx (stDepth t n) ↔ y < n := by
        intro y; rw [hMemR y, hMem y]; omega
      rw [runOps_b3CanonicalReorderAux n (k + 1) _ _ _ st tail (by omega) (by omega) hMemNext hVTPR rfl]
      simp only [stateStack, List.range_succ, List.map_append, List.map_singleton, List.append_assoc,
        List.singleton_append]

theorem runOps_b3CanonicalReorder (s : StackState) (t : StateTracker) (perm : List Nat)
    (st : Array UInt32) (tail : List Value)
    (hLen : perm.length = 16)
    (hFull : ∀ k < 16, k ∈ perm)
    (hVTP : ValidTrackerPerm t perm)
    (hStk : s.stack = stateStack perm st ++ tail) :
    runOps (b3CanonicalReorder t).1 s =
      .ok { s with
            stack := tail
            altstack := stateStack (List.range 16) st ++ s.altstack } :=
  runOps_b3CanonicalReorderAux 16 0 s t perm st tail rfl hLen
    (fun y => ⟨hVTP.lt16 y, hFull y⟩) hVTP hStk

theorem runOps_b3FromAltN :
    ∀ (n : Nat) (s : StackState) (xs altTail : List Value),
      xs.length = n →
      s.altstack = xs ++ altTail →
      runOps (b3FromAltN n) s =
        .ok { s with stack := xs.reverse ++ s.stack, altstack := altTail }
  | 0, s, [], altTail, _, hAlt => by
      cases s; simp only at hAlt; subst hAlt; simp [b3FromAltN, runOps]
  | n + 1, s, x :: xs, altTail, hLen, hAlt => by
      cases s with | mk stk alt o p pre =>
      simp only at hAlt; subst hAlt
      unfold b3FromAltN
      rw [runOps_append]
      simp only [List.cons_append]
      have hStep : runOps [b3Opc "OP_FROMALTSTACK"]
          { stack := stk, altstack := x :: (xs ++ altTail), outputs := o, props := p, preimage := pre } =
          .ok { stack := x :: stk, altstack := xs ++ altTail, outputs := o, props := p, preimage := pre } := by
        simp [b3Opc, runOps, stepNonIf, runOpcode, StackState.push]
      rw [hStep]; dsimp only
      rw [runOps_b3FromAltN n _ xs altTail (by simp at hLen; omega) rfl]
      simp [List.reverse_cons, List.append_assoc]

/-! ## Phase 5 & 6: `b3XorPairs`, `b3PackOutput`, `b3DropMessageWords` -/

theorem runOps_b3XorPairs (s : StackState) (st : Array UInt32) (rest : List Value)
    (hStk : s.stack = stateStack initPerm st ++ rest) :
    runOps b3XorPairs s =
      .ok { s with
            stack := rest
            altstack := (List.range 8).map (fun i => .vBytes (u32ToLE ((outputMix st).getD i 0))) ++ s.altstack } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have hInit : stateStack initPerm st =
      [ .vBytes (u32ToLE (st.getD 15 0)), .vBytes (u32ToLE (st.getD 14 0)),
        .vBytes (u32ToLE (st.getD 13 0)), .vBytes (u32ToLE (st.getD 12 0)),
        .vBytes (u32ToLE (st.getD 11 0)), .vBytes (u32ToLE (st.getD 10 0)),
        .vBytes (u32ToLE (st.getD 9 0)),  .vBytes (u32ToLE (st.getD 8 0)),
        .vBytes (u32ToLE (st.getD 7 0)),  .vBytes (u32ToLE (st.getD 6 0)),
        .vBytes (u32ToLE (st.getD 5 0)),  .vBytes (u32ToLE (st.getD 4 0)),
        .vBytes (u32ToLE (st.getD 3 0)),  .vBytes (u32ToLE (st.getD 2 0)),
        .vBytes (u32ToLE (st.getD 1 0)),  .vBytes (u32ToLE (st.getD 0 0)) ] := rfl
  rw [hInit]
  have hDef : b3XorPairs =
      (b3Roll 8 ++ [b3Opc "OP_XOR", b3Opc "OP_TOALTSTACK"]) ++
      (b3Roll 7 ++ [b3Opc "OP_XOR", b3Opc "OP_TOALTSTACK"]) ++
      (b3Roll 6 ++ [b3Opc "OP_XOR", b3Opc "OP_TOALTSTACK"]) ++
      (b3Roll 5 ++ [b3Opc "OP_XOR", b3Opc "OP_TOALTSTACK"]) ++
      (b3Roll 4 ++ [b3Opc "OP_XOR", b3Opc "OP_TOALTSTACK"]) ++
      (b3Roll 3 ++ [b3Opc "OP_XOR", b3Opc "OP_TOALTSTACK"]) ++
      (b3Roll 2 ++ [b3Opc "OP_XOR", b3Opc "OP_TOALTSTACK"]) ++
      (b3Roll 1 ++ [b3Opc "OP_XOR", b3Opc "OP_TOALTSTACK"]) := by
    simp [b3XorPairs, b3XorPairsAux, List.append_assoc]
  rw [hDef]
  rw [runOps_append, runOps_append, runOps_append, runOps_append,
      runOps_append, runOps_append, runOps_append]
  have hStep : ∀ (d : Nat) (s0 : StackState) (hi lo : UInt32) (mid tail : List Value),
      mid.length = d - 1 → d ≥ 1 →
      s0.stack = .vBytes (u32ToLE hi) :: (mid ++ .vBytes (u32ToLE lo) :: tail) →
      runOps (b3Roll d ++ [b3Opc "OP_XOR", b3Opc "OP_TOALTSTACK"]) s0 =
        .ok { s0 with
              stack := mid ++ tail
              altstack := .vBytes (u32ToLE (lo ^^^ hi)) :: s0.altstack } := by
    intro d s0 hi lo mid tail hML hd hS
    rw [runOps_append]
    rw [runOps_b3Roll d s0 (by rw [hS]; simp [hML]; omega)]
    have hRollEq : rollList d s0.stack = .vBytes (u32ToLE lo) :: .vBytes (u32ToLE hi) :: (mid ++ tail) := by
      rw [hS]; unfold rollList
      have hIdx : d = (d - 1) + 1 := by omega
      rw [hIdx]
      simp only [List.getElem?_cons_succ, List.eraseIdx_cons_succ]
      rw [List.getElem?_append_right (by omega : mid.length ≤ d - 1)]
      rw [hML, Nat.sub_self, List.getElem?_cons_zero]
      rw [List.eraseIdx_append_of_length_le (by omega : mid.length ≤ d - 1)]
      rw [hML, Nat.sub_self, List.eraseIdx_zero, List.tail_cons]
    rw [hRollEq]; dsimp only
    simp only [b3Opc, runOps, stepNonIf]
    rw [runOpcode_XOR_u32LE _ hi lo (mid ++ tail) rfl]
    rw [uint32_xor_comm hi lo]
    simp [runOpcode, StackState.pop?]
  rw [hStep 8 _ (st.getD 15 0) (st.getD 7 0)
        [.vBytes (u32ToLE (st.getD 14 0)), .vBytes (u32ToLE (st.getD 13 0)),
         .vBytes (u32ToLE (st.getD 12 0)), .vBytes (u32ToLE (st.getD 11 0)),
         .vBytes (u32ToLE (st.getD 10 0)), .vBytes (u32ToLE (st.getD 9 0)),
         .vBytes (u32ToLE (st.getD 8 0))]
        (.vBytes (u32ToLE (st.getD 6 0)) :: .vBytes (u32ToLE (st.getD 5 0)) ::
         .vBytes (u32ToLE (st.getD 4 0)) :: .vBytes (u32ToLE (st.getD 3 0)) ::
         .vBytes (u32ToLE (st.getD 2 0)) :: .vBytes (u32ToLE (st.getD 1 0)) ::
         .vBytes (u32ToLE (st.getD 0 0)) :: rest) rfl (by omega) rfl]
  simp only [Bind.bind, Except.bind, List.cons_append, List.nil_append]
  rw [hStep 7 _ (st.getD 14 0) (st.getD 6 0)
        [.vBytes (u32ToLE (st.getD 13 0)), .vBytes (u32ToLE (st.getD 12 0)),
         .vBytes (u32ToLE (st.getD 11 0)), .vBytes (u32ToLE (st.getD 10 0)),
         .vBytes (u32ToLE (st.getD 9 0)),  .vBytes (u32ToLE (st.getD 8 0))]
        (.vBytes (u32ToLE (st.getD 5 0)) :: .vBytes (u32ToLE (st.getD 4 0)) ::
         .vBytes (u32ToLE (st.getD 3 0)) :: .vBytes (u32ToLE (st.getD 2 0)) ::
         .vBytes (u32ToLE (st.getD 1 0)) :: .vBytes (u32ToLE (st.getD 0 0)) :: rest) rfl (by omega) rfl]
  simp only [Bind.bind, Except.bind, List.cons_append, List.nil_append]
  rw [hStep 6 _ (st.getD 13 0) (st.getD 5 0)
        [.vBytes (u32ToLE (st.getD 12 0)), .vBytes (u32ToLE (st.getD 11 0)),
         .vBytes (u32ToLE (st.getD 10 0)), .vBytes (u32ToLE (st.getD 9 0)),
         .vBytes (u32ToLE (st.getD 8 0))]
        (.vBytes (u32ToLE (st.getD 4 0)) :: .vBytes (u32ToLE (st.getD 3 0)) ::
         .vBytes (u32ToLE (st.getD 2 0)) :: .vBytes (u32ToLE (st.getD 1 0)) ::
         .vBytes (u32ToLE (st.getD 0 0)) :: rest) rfl (by omega) rfl]
  simp only [Bind.bind, Except.bind, List.cons_append, List.nil_append]
  rw [hStep 5 _ (st.getD 12 0) (st.getD 4 0)
        [.vBytes (u32ToLE (st.getD 11 0)), .vBytes (u32ToLE (st.getD 10 0)),
         .vBytes (u32ToLE (st.getD 9 0)),  .vBytes (u32ToLE (st.getD 8 0))]
        (.vBytes (u32ToLE (st.getD 3 0)) :: .vBytes (u32ToLE (st.getD 2 0)) ::
         .vBytes (u32ToLE (st.getD 1 0)) :: .vBytes (u32ToLE (st.getD 0 0)) :: rest) rfl (by omega) rfl]
  simp only [Bind.bind, Except.bind, List.cons_append, List.nil_append]
  rw [hStep 4 _ (st.getD 11 0) (st.getD 3 0)
        [.vBytes (u32ToLE (st.getD 10 0)), .vBytes (u32ToLE (st.getD 9 0)),
         .vBytes (u32ToLE (st.getD 8 0))]
        (.vBytes (u32ToLE (st.getD 2 0)) :: .vBytes (u32ToLE (st.getD 1 0)) ::
         .vBytes (u32ToLE (st.getD 0 0)) :: rest) rfl (by omega) rfl]
  simp only [Bind.bind, Except.bind, List.cons_append, List.nil_append]
  rw [hStep 3 _ (st.getD 10 0) (st.getD 2 0)
        [.vBytes (u32ToLE (st.getD 9 0)), .vBytes (u32ToLE (st.getD 8 0))]
        (.vBytes (u32ToLE (st.getD 1 0)) :: .vBytes (u32ToLE (st.getD 0 0)) :: rest) rfl (by omega) rfl]
  simp only [Bind.bind, Except.bind, List.cons_append, List.nil_append]
  rw [hStep 2 _ (st.getD 9 0) (st.getD 1 0)
        [.vBytes (u32ToLE (st.getD 8 0))]
        (.vBytes (u32ToLE (st.getD 0 0)) :: rest) rfl (by omega) rfl]
  simp only [Bind.bind, Except.bind, List.cons_append, List.nil_append]
  rw [hStep 1 _ (st.getD 8 0) (st.getD 0 0) [] rest rfl (by omega) rfl]
  simp only [List.nil_append]
  have hR8 : List.range 8 = [0, 1, 2, 3, 4, 5, 6, 7] := rfl
  have hOut : ∀ i < 8, (outputMix st).getD i 0 = st.getD i 0 ^^^ st.getD (i + 8) 0 := fun i hi => by
    simp [outputMix, Array.getD, hi]
  rw [hR8]
  simp only [List.map_cons, List.map_nil, List.cons_append, List.nil_append,
    hOut 0 (by omega), hOut 1 (by omega), hOut 2 (by omega), hOut 3 (by omega),
    hOut 4 (by omega), hOut 5 (by omega), hOut 6 (by omega), hOut 7 (by omega)]

theorem runOps_b3PackOutput (s : StackState) (ws : Array UInt32) (rest : List Value)
    (hStk : s.stack =
      .vBytes (u32ToLE (ws.getD 7 0)) :: .vBytes (u32ToLE (ws.getD 6 0)) ::
      .vBytes (u32ToLE (ws.getD 5 0)) :: .vBytes (u32ToLE (ws.getD 4 0)) ::
      .vBytes (u32ToLE (ws.getD 3 0)) :: .vBytes (u32ToLE (ws.getD 2 0)) ::
      .vBytes (u32ToLE (ws.getD 1 0)) :: .vBytes (u32ToLE (ws.getD 0 0)) :: rest) :
    runOps b3PackOutput s = .ok { s with stack := .vBytes (wordsToLE32 ws) :: rest } := by
  cases s; simp only at hStk; subst hStk
  simp only [b3PackOutput, b3PackOutputAux, b3Opc, List.cons_append, List.nil_append,
    runOps, stepNonIf, runOpcode, liftBytesBin, popN, StackState.pop?, StackState.push,
    asBytesNum?, asBytes?, wordsToLE32, Bind.bind, Except.bind]
  have hAssoc :
      u32ToLE (ws.getD 0 0) ++ (u32ToLE (ws.getD 1 0) ++ (u32ToLE (ws.getD 2 0) ++
        (u32ToLE (ws.getD 3 0) ++ (u32ToLE (ws.getD 4 0) ++ (u32ToLE (ws.getD 5 0) ++
          (u32ToLE (ws.getD 6 0) ++ u32ToLE (ws.getD 7 0))))))) =
      u32ToLE (ws.getD 0 0) ++ u32ToLE (ws.getD 1 0) ++ u32ToLE (ws.getD 2 0) ++
        u32ToLE (ws.getD 3 0) ++ u32ToLE (ws.getD 4 0) ++ u32ToLE (ws.getD 5 0) ++
        u32ToLE (ws.getD 6 0) ++ u32ToLE (ws.getD 7 0) := by
    simp only [ByteArray.append_assoc]
  rw [hAssoc]

theorem runOps_b3DropMessageWords :
    ∀ (n : Nat) (s : StackState) (top : Value) (xs rest : List Value),
      xs.length = n →
      s.stack = top :: (xs ++ rest) →
      runOps (b3DropMessageWords n) s = .ok { s with stack := top :: rest }
  | 0, s, top, [], rest, _, hStk => by
      cases s; simp only at hStk; subst hStk; simp [b3DropMessageWords, runOps]
  | n + 1, s, top, x :: xs, rest, hLen, hStk => by
      cases s with | mk stk alt o p pre =>
      simp only at hStk; subst hStk
      unfold b3DropMessageWords
      rw [runOps_append]
      simp only [List.cons_append]
      have hStep : runOps [.swap, .drop]
          { stack := top :: x :: (xs ++ rest), altstack := alt, outputs := o, props := p, preimage := pre } =
          .ok { stack := top :: (xs ++ rest), altstack := alt, outputs := o, props := p, preimage := pre } := by
        simp [runOps, stepNonIf, applySwap, applyDrop]
      rw [hStep]; dsimp only
      exact runOps_b3DropMessageWords n _ top xs rest (by simp at hLen; omega) rfl

/-! ## Full compression (`b3CompressOpsGen`) -/

/-- Full symbolic simulation of `b3CompressOpsGen` on valid 32B `cv` and 64B `block`.
When `blockLenFromAlt = false`, `blockLen = 64`; when `blockLenFromAlt = true`,
`u32ToLE blockLen` sits on top of `s.altstack` and is popped during Phase 2. -/
theorem runOps_b3CompressOpsGen_valid (blockLenFromAlt guardOperands : Bool)
    (s : StackState) (cv block : ByteArray) (blockLen : UInt32)
    (rest altTail : List Value)
    (hCv : cv.size = 32) (hBlk : block.size = 64)
    (hStk : s.stack = .vBytes block :: .vBytes cv :: rest)
    (hAlt : if blockLenFromAlt then s.altstack = .vBytes (u32ToLE blockLen) :: altTail
            else s.altstack = altTail)
    (hBL : blockLenFromAlt = false → blockLen = BLOCK_LEN) :
    runOps (b3CompressOpsGen blockLenFromAlt guardOperands) s =
      .ok { s with
            stack := .vBytes (wordsToLE32 (compressWords (cvToWords cv) (blockToWords block) blockLen FULL_FLAGS)) :: rest
            altstack := altTail } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk hAlt; subst hStk
  unfold b3CompressOpsGen
  repeat rw [runOps_append]
  -- Optional guard 1: block.size == 64
  have hG1 : runOps (if guardOperands then [b3Opc "OP_SIZE", b3PushI 64, b3Opc "OP_EQUALVERIFY"] else [])
      { stack := .vBytes block :: .vBytes cv :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes block :: .vBytes cv :: rest, altstack := alt, outputs := o, props := p, preimage := pre } := by
    cases guardOperands
    · simp [runOps]
    · simp [b3Opc, b3PushI, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
        asBytesNum?, asBytes?, asInt?, hBlk, Bind.bind, Except.bind]
  rw [hG1]; simp only [Bind.bind, Except.bind]
  -- Phase 1: split block into 16 LE words
  rw [runOps_split4N_le 15 _ block (.vBytes cv :: rest) hBlk rfl]
  simp only [Bind.bind, Except.bind]
  have hMsgEq : ((List.range 16).reverse.map (fun k => Value.vBytes (u32ToLE (leU32At block (4 * k))))) =
      msgStack (blockToWords block) := by
    unfold msgStack blockToWords
    apply List.map_congr_left
    intro k hk; simp only [List.mem_reverse, List.mem_range] at hk
    simp [Array.getD, hk]
  rw [hMsgEq]
  -- Phase 2: roll 16 (brings cv to TOS)
  have hRoll16 : runOps (b3Roll 16)
      { stack := msgStack (blockToWords block) ++ (.vBytes cv :: rest),
        altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes cv :: (msgStack (blockToWords block) ++ rest),
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    rw [runOps_b3Roll 16 _ (by simp [msgStack_length])]
    unfold rollList
    rw [List.getElem?_append_right (by rw [msgStack_length]; exact Nat.le_refl 16), msgStack_length, Nat.sub_self,
      List.getElem?_cons_zero]
    rw [List.eraseIdx_append_of_length_le (by rw [msgStack_length]; exact Nat.le_refl 16), msgStack_length, Nat.sub_self,
      List.eraseIdx_zero, List.tail_cons]
  rw [hRoll16]; simp only [Bind.bind, Except.bind]
  -- Optional guard 2: cv.size == 32
  have hG2 : runOps (if guardOperands then [b3Opc "OP_SIZE", b3PushI 32, b3Opc "OP_EQUALVERIFY"] else [])
      { stack := .vBytes cv :: (msgStack (blockToWords block) ++ rest),
        altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes cv :: (msgStack (blockToWords block) ++ rest),
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    cases guardOperands
    · simp [runOps]
    · simp [b3Opc, b3PushI, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
        asBytesNum?, asBytes?, asInt?, hCv, Bind.bind, Except.bind]
  rw [hG2]; simp only [Bind.bind, Except.bind]
  -- TOALT + FROMALT (round-trip cv through alt)
  have hAltTo : runOps [b3Opc "OP_TOALTSTACK"]
      { stack := .vBytes cv :: (msgStack (blockToWords block) ++ rest),
        altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := msgStack (blockToWords block) ++ rest,
            altstack := .vBytes cv :: alt, outputs := o, props := p, preimage := pre } := by
    simp [b3Opc, runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push]
  have hAltFrom : runOps [b3Opc "OP_FROMALTSTACK"]
      { stack := msgStack (blockToWords block) ++ rest,
        altstack := .vBytes cv :: alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes cv :: (msgStack (blockToWords block) ++ rest),
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp [b3Opc, runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push]
  rw [hAltTo]; simp only [Bind.bind, Except.bind]
  rw [hAltFrom]; simp only [Bind.bind, Except.bind]
  -- Split cv into 8 LE words
  rw [runOps_split4N_le 7 _ cv (msgStack (blockToWords block) ++ rest) hCv rfl]
  simp only [Bind.bind, Except.bind]
  -- Push IV[0..3], 0, 0, blockLen, flags
  let st0 := initState (cvToWords cv) blockLen FULL_FLAGS
  have hInitPushes : runOps (b3IVPushes ++ [b3PushU32LE 0] ++ [b3PushU32LE 0] ++
      (if blockLenFromAlt then [b3Opc "OP_FROMALTSTACK"] else [b3PushU32LE 64]) ++
      [b3PushU32LE b3FullFlags])
      { stack := ((List.range 8).reverse.map (fun k => Value.vBytes (u32ToLE (leU32At cv (4 * k))))) ++
                 (msgStack (blockToWords block) ++ rest),
        altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := stateStack initPerm st0 ++ msgStack (blockToWords block) ++ rest,
            altstack := altTail, outputs := o, props := p, preimage := pre } := by
    have hCvW : ∀ k < 8, (cvToWords cv).getD k 0 = leU32At cv (4 * k) := fun k hk => by
      simp [cvToWords, Array.getD, hk]
    cases blockLenFromAlt
    · simp only [Bool.false_eq_true, ↓reduceIte] at hAlt ⊢
      subst hAlt
      have hBL64 := hBL rfl
      subst hBL64
      simp only [b3IVPushes, b3PushU32LE_eq, b3FullFlags, FULL_FLAGS, BLOCK_LEN,
        runOps, stepNonIf, Bind.bind, Except.bind, List.append_assoc, List.cons_append,
        List.nil_append, stateStack, initPerm, st0, initState, IV, b3IV]
      simp only [List.range_succ, List.range_zero, List.reverse_append, List.reverse_singleton,
        List.reverse_nil, List.map_append, List.map_singleton, List.map_nil, List.nil_append,
        List.cons_append, Array.getD, hCvW 0 (by omega), hCvW 1 (by omega), hCvW 2 (by omega),
        hCvW 3 (by omega), hCvW 4 (by omega), hCvW 5 (by omega), hCvW 6 (by omega), hCvW 7 (by omega)]
      rfl
    · simp only [↓reduceIte] at hAlt ⊢
      subst hAlt
      simp only [b3IVPushes, b3PushU32LE_eq, b3FullFlags, FULL_FLAGS, b3Opc,
        runOps, stepNonIf, runOpcode, Bind.bind, Except.bind, List.append_assoc, List.cons_append,
        List.nil_append, stateStack, initPerm, st0, initState, IV, b3IV]
      simp only [List.range_succ, List.range_zero, List.reverse_append, List.reverse_singleton,
        List.reverse_nil, List.map_append, List.map_singleton, List.map_nil, List.nil_append,
        List.cons_append, Array.getD, hCvW 0 (by omega), hCvW 1 (by omega), hCvW 2 (by omega),
        hCvW 3 (by omega), hCvW 4 (by omega), hCvW 5 (by omega), hCvW 6 (by omega), hCvW 7 (by omega)]
      rfl
  rw [← runOps_append, ← runOps_append, ← runOps_append, ← runOps_append]
  rw [hInitPushes]; simp only [Bind.bind, Except.bind]
  -- Phase 3: 7 rounds + canonical reorder + 16×FROMALT
  have hSt0Sz : st0.size = 16 := rfl
  have hP3 : runOps (b3EmitAllRounds.1 ++ (b3CanonicalReorder b3EmitAllRounds.2).1 ++ b3FromAltN 16)
      { stack := stateStack initPerm st0 ++ msgStack (blockToWords block) ++ rest,
        altstack := altTail, outputs := o, props := p, preimage := pre } =
      .ok { stack := stateStack initPerm (runRounds 0 st0 (blockToWords block)) ++
                     msgStack (blockToWords block) ++ rest,
            altstack := altTail, outputs := o, props := p, preimage := pre } := by
    rw [runOps_append, runOps_append]
    obtain ⟨permEnd, hPermEndLen, hPermEndFull, hVEnd, hAllR⟩ :=
      runOps_b3EmitAllRounds
        { stack := stateStack initPerm st0 ++ msgStack (blockToWords block) ++ rest,
          altstack := altTail, outputs := o, props := p, preimage := pre }
        st0 (blockToWords block) rest hSt0Sz rfl
    rw [hAllR]; simp only [Bind.bind, Except.bind]
    rw [List.append_assoc]
    rw [runOps_b3CanonicalReorder _ b3EmitAllRounds.2 permEnd
          (runRounds 0 st0 (blockToWords block)) (msgStack (blockToWords block) ++ rest)
          hPermEndLen hPermEndFull hVEnd rfl]
    simp only [Bind.bind, Except.bind]
    rw [runOps_b3FromAltN 16 _
          (stateStack (List.range 16) (runRounds 0 st0 (blockToWords block))) altTail
          (by simp [stateStack]) rfl]
    simp only [stateStack, ← List.map_reverse, initPerm, List.append_assoc]
  rw [hP3]; simp only [Bind.bind, Except.bind]
  -- Phase 5: XOR pairs + 8×FROMALT
  let stF := runRounds 0 st0 (blockToWords block)
  rw [List.append_assoc]
  rw [runOps_b3XorPairs _ stF (msgStack (blockToWords block) ++ rest) rfl]
  simp only [Bind.bind, Except.bind]
  rw [runOps_b3FromAltN 8 _
        ((List.range 8).map (fun i => Value.vBytes (u32ToLE ((outputMix stF).getD i 0)))) altTail
        (by simp) rfl]
  simp only [Bind.bind, Except.bind]
  -- Phase 6: Pack output + drop 16 message words
  have hPackIn :
      ((List.range 8).map (fun i => Value.vBytes (u32ToLE ((outputMix stF).getD i 0)))).reverse ++
        (msgStack (blockToWords block) ++ rest) =
      .vBytes (u32ToLE ((outputMix stF).getD 7 0)) :: .vBytes (u32ToLE ((outputMix stF).getD 6 0)) ::
      .vBytes (u32ToLE ((outputMix stF).getD 5 0)) :: .vBytes (u32ToLE ((outputMix stF).getD 4 0)) ::
      .vBytes (u32ToLE ((outputMix stF).getD 3 0)) :: .vBytes (u32ToLE ((outputMix stF).getD 2 0)) ::
      .vBytes (u32ToLE ((outputMix stF).getD 1 0)) :: .vBytes (u32ToLE ((outputMix stF).getD 0 0)) ::
      (msgStack (blockToWords block) ++ rest) := rfl
  rw [runOps_b3PackOutput _ (outputMix stF) (msgStack (blockToWords block) ++ rest) hPackIn]
  simp only [Bind.bind, Except.bind]
  rw [runOps_b3DropMessageWords 16 _ _ (msgStack (blockToWords block)) rest (msgStack_length _) rfl]
  rfl

/-- Invalid operand sizes abort `b3CompressOps` (`cv.size ≠ 32 ∨ block.size ≠ 64`). -/
theorem runOps_b3CompressOps_abort (s : StackState) (cv block : ByteArray) (rest : List Value)
    (hBad : ¬ (cv.size = 32 ∧ block.size = 64))
    (hStk : s.stack = .vBytes block :: .vBytes cv :: rest) :
    ∃ e, runOps b3CompressOps s = .error e := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  unfold b3CompressOps b3CompressOpsGen
  by_cases hBlk : block.size = 64
  · have hCv : cv.size ≠ 32 := fun h => hBad ⟨h, hBlk⟩
    have hPre :
        runOps ([b3Opc "OP_SIZE", b3PushI 64, b3Opc "OP_EQUALVERIFY"] ++ b3Split4N 15 ++ b3Roll 16 ++
          [b3Opc "OP_SIZE", b3PushI 32, b3Opc "OP_EQUALVERIFY"])
          { stack := .vBytes block :: .vBytes cv :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
        .error .assertFailed := by
      rw [runOps_append, runOps_append, runOps_append]
      have hG1 : runOps [b3Opc "OP_SIZE", b3PushI 64, b3Opc "OP_EQUALVERIFY"]
          { stack := .vBytes block :: .vBytes cv :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
          .ok { stack := .vBytes block :: .vBytes cv :: rest, altstack := alt, outputs := o, props := p, preimage := pre } := by
        simp [b3Opc, b3PushI, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
          asBytesNum?, asBytes?, asInt?, hBlk, Bind.bind, Except.bind]
      rw [hG1]; simp only [Bind.bind, Except.bind]
      rw [runOps_split4N_le 15 _ block (.vBytes cv :: rest) hBlk rfl]
      simp only [Bind.bind, Except.bind]
      have hLen16 : ((List.range 16).reverse.map (fun k => Value.vBytes (u32ToLE (leU32At block (4 * k))))).length = 16 := by simp
      rw [runOps_b3Roll 16 _ (by simp [hLen16])]
      unfold rollList
      rw [List.getElem?_append_right (by rw [hLen16]; exact Nat.le_refl 16), hLen16, Nat.sub_self, List.getElem?_cons_zero]
      rw [List.eraseIdx_append_of_length_le (by rw [hLen16]; exact Nat.le_refl 16), hLen16, Nat.sub_self, List.eraseIdx_zero, List.tail_cons]
      simp only [b3Opc, b3PushI, runOps, stepNonIf, runOpcode, popN,
        StackState.pop?, StackState.push, asBytesNum?, asBytes?, asInt?]
      have hNe : ¬ ((cv.size : Int) = 32) := by omega
      simp [hNe]
    let suf1 : List StackOp :=
      [b3Opc "OP_TOALTSTACK"] ++
      [b3Opc "OP_FROMALTSTACK"] ++ b3Split4N 7 ++ b3IVPushes ++ [b3PushU32LE 0] ++
      [b3PushU32LE 0] ++ [b3PushU32LE 64] ++ [b3PushU32LE b3FullFlags] ++
      (let r := b3EmitAllRounds; let (rOps, tEnd) := r; let (reorderOps, _) := b3CanonicalReorder tEnd;
       rOps ++ reorderOps ++ b3FromAltN 16) ++
      b3XorPairs ++ b3FromAltN 8 ++ b3PackOutput ++ b3DropMessageWords 16
    have hSplit :
        ([b3Opc "OP_SIZE", b3PushI 64, b3Opc "OP_EQUALVERIFY"] ++ b3Split4N 15 ++ b3Roll 16 ++
          [b3Opc "OP_SIZE", b3PushI 32, b3Opc "OP_EQUALVERIFY"] ++ [b3Opc "OP_TOALTSTACK"] ++
          [b3Opc "OP_FROMALTSTACK"] ++ b3Split4N 7 ++ b3IVPushes ++ [b3PushU32LE 0] ++
          [b3PushU32LE 0] ++ [b3PushU32LE 64] ++ [b3PushU32LE b3FullFlags] ++
          (let r := b3EmitAllRounds; let (rOps, tEnd) := r; let (reorderOps, _) := b3CanonicalReorder tEnd;
           rOps ++ reorderOps ++ b3FromAltN 16) ++
          b3XorPairs ++ b3FromAltN 8 ++ b3PackOutput ++ b3DropMessageWords 16) =
        ([b3Opc "OP_SIZE", b3PushI 64, b3Opc "OP_EQUALVERIFY"] ++ b3Split4N 15 ++ b3Roll 16 ++
          [b3Opc "OP_SIZE", b3PushI 32, b3Opc "OP_EQUALVERIFY"]) ++ suf1 := by
      simp [suf1, List.append_assoc]
    simp only [↓reduceIte, Bool.false_eq_true]
    rw [hSplit, runOps_append, hPre]
    exact ⟨.assertFailed, rfl⟩
  · have hG1 : runOps [b3Opc "OP_SIZE", b3PushI 64, b3Opc "OP_EQUALVERIFY"]
        { stack := .vBytes block :: .vBytes cv :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
        .error .assertFailed := by
      simp only [b3Opc, b3PushI, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
        asBytesNum?, asBytes?, asInt?]
      have hNe : ¬ ((block.size : Int) = 64) := by omega
      simp [hNe]
    simp only [↓reduceIte, Bool.false_eq_true]
    let suf2 : List StackOp :=
      b3Split4N 15 ++ b3Roll 16 ++
      [b3Opc "OP_SIZE", b3PushI 32, b3Opc "OP_EQUALVERIFY"] ++ [b3Opc "OP_TOALTSTACK"] ++
      [b3Opc "OP_FROMALTSTACK"] ++ b3Split4N 7 ++ b3IVPushes ++ [b3PushU32LE 0] ++
      [b3PushU32LE 0] ++ [b3PushU32LE 64] ++ [b3PushU32LE b3FullFlags] ++
      (let r := b3EmitAllRounds; let (rOps, tEnd) := r; let (reorderOps, _) := b3CanonicalReorder tEnd;
       rOps ++ reorderOps ++ b3FromAltN 16) ++
      b3XorPairs ++ b3FromAltN 8 ++ b3PackOutput ++ b3DropMessageWords 16
    have hSplit :
        ([b3Opc "OP_SIZE", b3PushI 64, b3Opc "OP_EQUALVERIFY"] ++ b3Split4N 15 ++ b3Roll 16 ++
          [b3Opc "OP_SIZE", b3PushI 32, b3Opc "OP_EQUALVERIFY"] ++ [b3Opc "OP_TOALTSTACK"] ++
          [b3Opc "OP_FROMALTSTACK"] ++ b3Split4N 7 ++ b3IVPushes ++ [b3PushU32LE 0] ++
          [b3PushU32LE 0] ++ [b3PushU32LE 64] ++ [b3PushU32LE b3FullFlags] ++
          (let r := b3EmitAllRounds; let (rOps, tEnd) := r; let (reorderOps, _) := b3CanonicalReorder tEnd;
           rOps ++ reorderOps ++ b3FromAltN 16) ++
          b3XorPairs ++ b3FromAltN 8 ++ b3PackOutput ++ b3DropMessageWords 16) =
        [b3Opc "OP_SIZE", b3PushI 64, b3Opc "OP_EQUALVERIFY"] ++ suf2 := by
      simp [suf2, List.append_assoc]
    rw [hSplit, runOps_append, hG1]
    exact ⟨.assertFailed, rfl⟩

/-- Zero-axiom replacement for the former `Stack.Blake3.runOps_b3CompressOps_eq` axiom. -/
theorem runOps_b3CompressOps_eq (cv block : ByteArray) (rest : List Value)
    (hCv : cv.size = 32) (hBlock : block.size = 64)
    (s : StackState) (hStk : s.stack = .vBytes block :: .vBytes cv :: rest) :
    runOps b3CompressOps s = .ok { s with stack := .vBytes (ANF.Eval.Crypto.blake3Compress cv block) :: rest } :=
  runOps_b3CompressOpsGen_valid false true s cv block BLOCK_LEN rest s.altstack hCv hBlock hStk rfl (fun _ => rfl)

/-! ## Single-block hash (`b3HashOps`) -/

private theorem b3IVBytes32_size : b3IVBytes32.size = 32 := rfl

private theorem cvToWords_b3IVBytes32 : cvToWords b3IVBytes32 = IV := by decide

theorem runOps_b3HashOps_valid (s : StackState) (msg : ByteArray) (rest : List Value)
    (hMsg : msg.size ≤ 64)
    (hStk : s.stack = .vBytes msg :: rest) :
    runOps b3HashOps s = .ok { s with stack := .vBytes (ANF.Eval.Crypto.blake3Hash msg) :: rest } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  unfold b3HashOps
  rw [runOps_append]
  have hPadSize : (padTo64 msg).size = 64 := by
    unfold padTo64
    by_cases h64 : msg.size ≥ 64
    · simp only [h64, ↓reduceIte, ByteArray.size_extract]; omega
    · simp only [h64, ↓reduceIte, ByteArray.size_append]
      have hRepSz : (ByteArray.mk (Array.replicate (64 - msg.size) (0 : UInt8))).size = 64 - msg.size := by
        show (Array.replicate (64 - msg.size) (0 : UInt8)).size = 64 - msg.size
        exact Array.size_replicate
      omega
  have hPre :
      runOps
        [ b3Opc "OP_SIZE", b3Opc "OP_DUP", b3PushI 4, b3Opc "OP_NUM2BIN", b3Opc "OP_TOALTSTACK"
        , b3PushI 64, .swap, b3Opc "OP_SUB", b3PushI 0, .swap, b3Opc "OP_NUM2BIN", b3Opc "OP_CAT"
        , .push (.bytes b3IVBytes32), .swap ]
        { stack := .vBytes msg :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (padTo64 msg) :: .vBytes b3IVBytes32 :: rest,
            altstack := .vBytes (u32ToLE msg.size.toUInt32) :: alt,
            outputs := o, props := p, preimage := pre } := by
    have h4NotNeg : ¬ ((4 : Int) < 0) := by decide
    have h4ToNat : (4 : Int).toNat = 4 := rfl
    simp only [b3Opc, b3PushI, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
      asBytesNum?, asBytes?, asNum?, asInt?, liftIntBinNum, liftBytesBin, applyDup, applySwap,
      h4NotNeg, ↓reduceIte, h4ToNat]
    have hN2B4 : num2binEncode? (msg.size : Int) 4 = some (u32ToLE (UInt32.ofNat msg.size)) := by
      simpa [Int.ofNat_eq_natCast] using num2binEncode?_4_ofNat msg.size (by omega)
    rw [hN2B4]; dsimp only
    have hSub : (64 : Int) - (msg.size : Int) = Int.ofNat (64 - msg.size) := by
      rw [Int.ofNat_eq_natCast]; omega
    rw [hSub]
    have hNotNeg : ¬ (Int.ofNat (64 - msg.size) < 0) := Int.not_lt.mpr (Int.natCast_nonneg _)
    have hToNatSub : (Int.ofNat (64 - msg.size)).toNat = 64 - msg.size := rfl
    simp only [hNotNeg, ↓reduceIte, hToNatSub, num2binEncode?_zero_eq]
    have hPadEq : msg ++ ByteArray.mk (Array.replicate (64 - msg.size) (0 : UInt8)) = padTo64 msg := by
      unfold padTo64
      by_cases h64 : msg.size ≥ 64
      · rw [if_pos h64]
        have hEq64 : msg.size = 64 := by omega
        rw [hEq64, Nat.sub_self]
        have hEmp : ByteArray.mk (Array.replicate 0 (0 : UInt8)) = ByteArray.empty := by
          apply ByteArray.ext; rfl
        rw [hEmp, ByteArray.append_empty]
        apply ByteArray.ext
        apply Array.ext
        · change msg.size = (msg.extract 0 64).size
          rw [ByteArray.size_extract]; omega
        · intro i h1 h2
          change msg[i]'h1 = (msg.extract 0 64)[i]'h2
          rw [ByteArray.getElem_extract]; simp only [Nat.zero_add]; rfl
      · rw [if_neg h64]
    rw [hPadEq]
  rw [hPre]; dsimp only
  unfold b3CompressOpsHash
  rw [runOps_b3CompressOpsGen_valid true false _ b3IVBytes32 (padTo64 msg) msg.size.toUInt32
        rest alt b3IVBytes32_size hPadSize rfl (by simp) (fun h => by cases h)]
  rw [cvToWords_b3IVBytes32]
  rfl

/-- `msg.size > 64` aborts `b3HashOps`. -/
theorem runOps_b3HashOps_abort (s : StackState) (msg : ByteArray) (rest : List Value)
    (hBad : ¬ (msg.size ≤ 64))
    (hStk : s.stack = .vBytes msg :: rest) :
    ∃ e, runOps b3HashOps s = .error e := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  unfold b3HashOps
  rw [runOps_append]
  have hFail :
      ∃ e, runOps
        [ b3Opc "OP_SIZE", b3Opc "OP_DUP", b3PushI 4, b3Opc "OP_NUM2BIN", b3Opc "OP_TOALTSTACK"
        , b3PushI 64, .swap, b3Opc "OP_SUB", b3PushI 0, .swap, b3Opc "OP_NUM2BIN", b3Opc "OP_CAT"
        , .push (.bytes b3IVBytes32), .swap ]
        { stack := .vBytes msg :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
        .error e := by
    have h4NotNeg : ¬ ((4 : Int) < 0) := by decide
    have h4ToNat : (4 : Int).toNat = 4 := rfl
    simp only [b3Opc, b3PushI, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
      asBytesNum?, asBytes?, asNum?, asInt?, liftIntBinNum, liftBytesBin, applyDup, applySwap,
      h4NotNeg, ↓reduceIte, h4ToNat]
    cases hN2B : num2binEncode? (msg.size : Int) 4 with
    | none => exact ⟨_, rfl⟩
    | some _ =>
        have hNeg : (64 : Int) - (msg.size : Int) < 0 := by omega
        simp only [hNeg, ↓reduceIte]
        exact ⟨_, rfl⟩
  obtain ⟨e, hE⟩ := hFail
  rw [hE]
  exact ⟨e, rfl⟩

/-- Zero-axiom replacement for the former `Stack.Blake3.runOps_b3HashOps_eq` axiom. -/
theorem runOps_b3HashOps_eq (msg : ByteArray) (rest : List Value)
    (hLen : msg.size ≤ 64)
    (s : StackState) (hStk : s.stack = .vBytes msg :: rest) :
    runOps b3HashOps s = .ok { s with stack := .vBytes (ANF.Eval.Crypto.blake3Hash msg) :: rest } :=
  runOps_b3HashOps_valid s msg rest hLen hStk

/-! ## CompSim-ready simulation wrappers -/

theorem runOps_b3CompressOps_sim (s : StackState) (cv block : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes block :: .vBytes cv :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "blake3Compress" [.vBytes cv, .vBytes block] = .ok (some v) ∧
      runOps b3CompressOps s = .ok { s with stack := v :: rest } ∧
      (match v with | .vBytes _ => True | _ => False)) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "blake3Compress" [.vBytes cv, .vBytes block] = .error e1 ∧
      runOps b3CompressOps s = .error e2) := by
  by_cases hOk : cv.size = 32 ∧ block.size = 64
  · left
    refine ⟨.vBytes (ANF.Eval.Crypto.blake3Compress cv block), ?_,
            runOps_b3CompressOps_eq cv block rest hOk.1 hOk.2 s hStk, trivial⟩
    simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hOk, Pure.pure, Except.pure]
  · right
    obtain ⟨e2, hErr⟩ := runOps_b3CompressOps_abort s cv block rest hOk hStk
    refine ⟨.assertFailed, e2, ?_, hErr⟩
    simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hOk]

theorem runOps_b3HashOps_sim (s : StackState) (msg : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes msg :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "blake3Hash" [.vBytes msg] = .ok (some v) ∧
      runOps b3HashOps s = .ok { s with stack := v :: rest } ∧
      (match v with | .vBytes _ => True | _ => False)) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "blake3Hash" [.vBytes msg] = .error e1 ∧
      runOps b3HashOps s = .error e2) := by
  by_cases hOk : msg.size ≤ 64
  · left
    refine ⟨.vBytes (ANF.Eval.Crypto.blake3Hash msg), ?_,
            runOps_b3HashOps_eq msg rest hOk s hStk, trivial⟩
    simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hOk, Pure.pure, Except.pure]
  · right
    obtain ⟨e2, hErr⟩ := runOps_b3HashOps_abort s msg rest hOk hStk
    refine ⟨.assertFailed, e2, ?_, hErr⟩
    simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hOk]

end Blake3Proof
end CompSim
end RunarVerification.Stack
