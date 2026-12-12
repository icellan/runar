import RunarVerification.Stack.AgreesA3.Depth10

namespace RunarVerification.Stack
namespace Agrees

open RunarVerification.ANF
open RunarVerification.ANF.Eval (State)
open RunarVerification.Stack.Eval (StackState runOps)
open RunarVerification.Stack.Lower (StackMap bodyEndsInAssert bindingsUseCheckPreimage
                  bindingsUseCodePart bindingsUseDeserializeState)
open RunarVerification.Script

/-! ## A3 — Wave 14: binOp wrappers at depth pairs (d ≥ 3, 0) and (0, d ≥ 3)

Wave 13 landed the `d = 2` (`.rot` lowering) instances of the general
`d ≥ 2` binop depth-pair family. This wave lands the `d ≥ 3` (`.roll d`
lowering) instances, kept SEPARATE from the wave-13 `d = 2` wrappers so
their callers stay byte-stable.

### Crux — `applyRoll d` post-state on a generic-length stack

The depth-`d` consume path emits `[.roll d]` (`Stack.Lower.bringToTop`'s
`some d` arm for `d ≥ 3`). Its runtime effect (`Stack.Eval.applyRoll`,
when `d < stack.length`) is `stkSt.stack[d]! :: stkSt.stack.eraseIdx d`.
`runOps_roll_postState` packages that no-`if` reduction. Composed with
`eraseIdx_cons_pos` (`(x :: xs).eraseIdx d = x :: xs.eraseIdx (d-1)` for
`d ≥ 1`), the rolled stack at `d ≥ 2` is `a :: b :: (eraseIdx d).tail`
when `a` sits at depth `d` and `b` on top — so a following `.swap`
delivers the canonical `b :: a :: (eraseIdx d).tail` post-load shape, the
same one wave-13 produced with `.rot`.

### Generic-length lowerer reductions

The cap's params carry a generic middle block `m1 :: m2 :: midsRest`
(length `≥ 2`, so the depth-`d` operand is at `d = midsRest.length + 3
≥ 3`). The lowerer's `findIdx?` / `removeAtDepth` over that block are
discharged by the two list-induction helpers `findIdx_skip_pre` /
`removeAt_skip_pre`. The remaining steps mirror the wave-13 `dge2_d0` /
`d0_dge2` lowerer proofs verbatim, with `.rot` replaced by `.roll d`. -/

/-! ### Foundation helpers for Wave 14 -/

/-- `runOps [.roll d]` post-state when `d < stack.length`: the depth-`d`
element moves to the top, the rest shifts up (`eraseIdx d`). -/
private theorem runOps_roll_postState
    (stkSt : StackState) (d : Nat) (hLen : d < stkSt.stack.length) :
    Stack.Eval.runOps [.roll d] stkSt
      = .ok ({stkSt with stack := stkSt.stack[d]! :: stkSt.stack.eraseIdx d}) := by
  unfold Stack.Eval.runOps
  have hStep : Stack.Eval.stepNonIf (.roll d) stkSt
      = Stack.Eval.applyRoll stkSt d := rfl
  rw [hStep]
  unfold Stack.Eval.applyRoll
  rw [if_neg (Nat.not_le.mpr hLen)]
  simp [Stack.Sim.run_empty]

/-- `eraseIdx` at a positive index keeps the head. -/
private theorem eraseIdx_cons_pos {α} (x : α) (xs : List α) (d : Nat) (hd : 1 ≤ d) :
    (x :: xs).eraseIdx d = x :: xs.eraseIdx (d - 1) := by
  cases d with
  | zero => omega
  | succ k => simp [List.eraseIdx_cons_succ]

/-- `findIdx?` skips a target-free prefix: the index lands at the prefix
length. -/
private theorem findIdx_skip_pre (target : String) (pre suf : Stack.Lower.StackMap)
    (hPre : ∀ x ∈ pre, (x == some target) = false) :
    (pre ++ some target :: suf).findIdx? (· == some target) = some pre.length := by
  induction pre with
  | nil =>
      simp only [List.nil_append, List.length_nil]
      rw [List.findIdx?_cons]
      simp
  | cons h t ih =>
      have hh : (h == target) = false := hPre h (by simp)
      have ht : ∀ x ∈ t, (x == target) = false := fun x hx => hPre x (by simp [hx])
      simp only [List.cons_append, List.length_cons]
      rw [List.findIdx?_cons, hh]
      simp only [Bool.false_eq_true, if_false]
      rw [ih ht]
      simp [Option.map]

/-- `removeAtDepth` at a prefix length removes the element just past the
prefix. -/
private theorem removeAt_skip_pre (target : String) (pre suf : Stack.Lower.StackMap) :
    Stack.Lower.StackMap.removeAtDepth (pre ++ some target :: suf) pre.length = pre ++ suf := by
  induction pre with
  | nil => simp [Stack.Lower.StackMap.removeAtDepth]
  | cons h t ih =>
      simp only [List.cons_append, List.length_cons]
      rw [Stack.Lower.StackMap.removeAtDepth, ih]

/-! ### Cap predicate at depth pair (d ≥ 3, 0) -/

/-- Composite body shape for a single `binOp opName n1 n2 rt` binding at
depth pair (d, 0) with `d = midsRest.length + 3 ≥ 3`, followed by the
sentinel-true cap. The left operand `n1` sits at depth `d`, the right
operand `n2` at depth 0, with `d - 1 = midsRest.length + 2` stepped-over
middle slots `m1 :: m2 :: midsRest` at depths 1 .. d-1. Params reversed
is `n2 :: m1 :: m2 :: midsRest ++ n1 :: tail`. The `hPre` clause asserts
`n1` is distinct from `n2` and every middle slot (so the depth-`d`
lookup is unambiguous). -/
def singletonBinOpWithCap_dge3_d0 (m : ANFMethod)
    (opName : String) (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  m.body = [⟨bn, .binOp opName n1 n2 rt, src⟩,
            ⟨bcap, .loadConst (.bool true), srcCap⟩] ∧
  (m.params.map (fun p => some p.name)).reverse = some n2 :: some m1 :: some m2 :: midsRest ++ some n1 :: tail ∧
  n1 ≠ n2 ∧
  (∀ x ∈ (some n2 :: some m1 :: some m2 :: midsRest), (x == some n1) = false) ∧
  bn ≠ bcap ∧ bcap ≠ n1 ∧ bcap ≠ n2

/-! ### Lowering of `singletonBinOpWithCap_dge3_d0`:
   `[.roll (midsRest.length + 3), .swap, .opcode (binopOpcode opName rt),
     .push (.bool true)]`

The body's `computeLastUses` is `[(n2, 0), (n1, 0)]` (depends only on the
body). The binOp loads `n1` (left) first: at depth `d = midsRest.length
+ 3`, last-use → consume → `bringToTop`'s `some d` arm emits `[.roll d]`
and updates the stack map to `n1 :: n2 :: m1 :: m2 :: midsRest ++ tail`.
Then `n2` (right) is loaded: now at depth 1, last-use → consume →
`[.swap]`. -/

set_option maxHeartbeats 4000000 in
set_option linter.unusedSimpArgs false in
private theorem lowerMethodUserRawOps_singletonBinOpWithCap_dge3_d0
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (m : ANFMethod) (opName : String)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (hCap : singletonBinOpWithCap_dge3_d0 m opName n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hNotNeqBytes : (opName == "!==") = false) :
    lowerMethodUserRawOps progMethods props m
      = [.roll (midsRest.length + 3), .swap,
         .opcode (Stack.Lower.binopOpcode opName rt), .push (.bool true)] := by
  obtain ⟨hBody, hRev, hne12, hPre, _hBnCap, _hBcapN1, _hBcapN2⟩ := hCap
  unfold lowerMethodUserRawOps
  rw [hBody, hRev]
  rw [computeLastUses_singletonBinOpWithCap opName bn bcap n1 n2 rt src srcCap hne12]
  rw [collectConstInts_singletonBinOpWithCap opName bn bcap n1 n2 rt src srcCap]
  -- Load n1 at depth (midsRest.length + 3), consume-mode: `[.roll d]`.
  have hLoadN1 :
      Stack.Lower.loadRefLive
          (some n2 :: some m1 :: some m2 :: midsRest ++ some n1 :: tail) n1 0 [(n2, 0), (n1, 0)] []
        = ([.roll (midsRest.length + 3)],
           some n1 :: some n2 :: some m1 :: some m2 :: midsRest ++ tail) := by
    unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop
    rw [listContains_nil_local n1, isLastUse_two_first n1 n2 hne12]
    simp only [Bool.not_false, Bool.true_and]
    unfold Stack.Lower.StackMap.depth?
    have hFind :
        (some n2 :: some m1 :: some m2 :: midsRest ++ some n1 :: tail).findIdx? (· == some n1)
          = some (some n2 :: some m1 :: some m2 :: midsRest).length := by
      have := findIdx_skip_pre n1 (some n2 :: some m1 :: some m2 :: midsRest) tail hPre
      simpa using this
    rw [hFind]
    simp only [List.length_cons]
    have hRem :
        Stack.Lower.StackMap.removeAtDepth
            (some n2 :: some m1 :: some m2 :: midsRest ++ some n1 :: tail)
            (some n2 :: some m1 :: some m2 :: midsRest).length
          = some n2 :: some m1 :: some m2 :: midsRest ++ tail := by
      have := removeAt_skip_pre n1 (n2 :: m1 :: m2 :: midsRest) tail
      simpa using this
    simp only [List.length_cons] at hRem
    rw [hRem]
    rfl
  -- Load n2 at depth 1 of the rolled sm: `[.swap]`.
  have hLoadN2 :
      Stack.Lower.loadRefLive
          (some n1 :: some n2 :: some m1 :: some m2 :: midsRest ++ tail) n2 0 [(n2, 0), (n1, 0)] []
        = ([.swap], some n2 :: some n1 :: some m1 :: some m2 :: midsRest ++ tail) := by
    unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop
    rw [listContains_nil_local n2, isLastUse_two_second n1 n2]
    simp only [Bool.not_false, Bool.true_and]
    unfold Stack.Lower.StackMap.depth?
    have hFind2 :
        (some n1 :: some n2 :: some m1 :: some m2 :: midsRest ++ tail).findIdx? (· == some n2) = some 1 := by
      have h12 : (n1 == n2) = false := by simp [beq_iff_eq, hne12]
      unfold List.findIdx?
      simp [List.findIdx?.go, h12]
    rw [hFind2]
    simp
  unfold Stack.Lower.lowerBindingsP
  unfold Stack.Lower.lowerValueP
  -- Bridge the operand-gated loads (PRs #62/#67/#68) back to `loadRefLive`:
  -- the two operands are distinct, so `operandConsume` reduces to the old form.
  have hOperandL : ∀ sm : Stack.Lower.StackMap,
      Stack.Lower.loadRefOperand sm n1 [n1, n2] 0 [(n2, 0), (n1, 0)] []
        = Stack.Lower.loadRefLive sm n1 0 [(n2, 0), (n1, 0)] [] :=
    fun sm => Stack.Lower.loadRefOperand_pair_left sm n1 n2 0 [(n2, 0), (n1, 0)] [] hne12
  have hOperandR : ∀ sm : Stack.Lower.StackMap,
      Stack.Lower.loadRefOperand sm n2 [n1, n2] 0 [(n2, 0), (n1, 0)] []
        = Stack.Lower.loadRefLive sm n2 0 [(n2, 0), (n1, 0)] [] :=
    fun sm => Stack.Lower.loadRefOperand_pair_right sm n1 n2 0 [(n2, 0), (n1, 0)] [] hne12
  simp only [hOperandL, hOperandR]
  rw [hLoadN1]
  simp only [hLoadN2]
  rw [hNotNeqBytes]
  simp only [Bool.false_eq_true, if_false, reduceIte]
  unfold Stack.Lower.StackMap.popN
  unfold Stack.Lower.lowerBindingsP
  unfold Stack.Lower.lowerValueP Stack.Lower.emitConst
  simp [Stack.Lower.lowerBindingsP, Stack.Lower.StackMap.push]

-- Issue #116: `!==` peer of `lowerMethodUserRawOps_singletonBinOpWithCap_dge3_d0`.
set_option maxHeartbeats 4000000 in
set_option linter.unusedSimpArgs false in
private theorem lowerMethodUserRawOps_singletonBinNeqWithCap_dge3_d0
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (m : ANFMethod) (opName : String)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (hCap : singletonBinOpWithCap_dge3_d0 m opName n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hIsNeq : opName = "!==") :
    lowerMethodUserRawOps progMethods props m
      = [.roll (midsRest.length + 3), .swap,
         .opcode (Stack.Lower.binopOpcode opName rt), .opcode "OP_NOT",
         .push (.bool true)] := by
  obtain ⟨hBody, hRev, hne12, hPre, _hBnCap, _hBcapN1, _hBcapN2⟩ := hCap
  unfold lowerMethodUserRawOps
  rw [hBody, hRev]
  rw [computeLastUses_singletonBinOpWithCap opName bn bcap n1 n2 rt src srcCap hne12]
  rw [collectConstInts_singletonBinOpWithCap opName bn bcap n1 n2 rt src srcCap]
  have hLoadN1 :
      Stack.Lower.loadRefLive
          (some n2 :: some m1 :: some m2 :: midsRest ++ some n1 :: tail) n1 0 [(n2, 0), (n1, 0)] []
        = ([.roll (midsRest.length + 3)],
           some n1 :: some n2 :: some m1 :: some m2 :: midsRest ++ tail) := by
    unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop
    rw [listContains_nil_local n1, isLastUse_two_first n1 n2 hne12]
    simp only [Bool.not_false, Bool.true_and]
    unfold Stack.Lower.StackMap.depth?
    have hFind :
        (some n2 :: some m1 :: some m2 :: midsRest ++ some n1 :: tail).findIdx? (· == some n1)
          = some (some n2 :: some m1 :: some m2 :: midsRest).length := by
      have := findIdx_skip_pre n1 (some n2 :: some m1 :: some m2 :: midsRest) tail hPre
      simpa using this
    rw [hFind]
    simp only [List.length_cons]
    have hRem :
        Stack.Lower.StackMap.removeAtDepth
            (some n2 :: some m1 :: some m2 :: midsRest ++ some n1 :: tail)
            (some n2 :: some m1 :: some m2 :: midsRest).length
          = some n2 :: some m1 :: some m2 :: midsRest ++ tail := by
      have := removeAt_skip_pre n1 (n2 :: m1 :: m2 :: midsRest) tail
      simpa using this
    simp only [List.length_cons] at hRem
    rw [hRem]
    rfl
  have hLoadN2 :
      Stack.Lower.loadRefLive
          (some n1 :: some n2 :: some m1 :: some m2 :: midsRest ++ tail) n2 0 [(n2, 0), (n1, 0)] []
        = ([.swap], some n2 :: some n1 :: some m1 :: some m2 :: midsRest ++ tail) := by
    unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop
    rw [listContains_nil_local n2, isLastUse_two_second n1 n2]
    simp only [Bool.not_false, Bool.true_and]
    unfold Stack.Lower.StackMap.depth?
    have hFind2 :
        (some n1 :: some n2 :: some m1 :: some m2 :: midsRest ++ tail).findIdx? (· == some n2) = some 1 := by
      have h12 : (n1 == n2) = false := by simp [beq_iff_eq, hne12]
      unfold List.findIdx?
      simp [List.findIdx?.go, h12]
    rw [hFind2]
    simp
  unfold Stack.Lower.lowerBindingsP
  unfold Stack.Lower.lowerValueP
  have hOperandL : ∀ sm : Stack.Lower.StackMap,
      Stack.Lower.loadRefOperand sm n1 [n1, n2] 0 [(n2, 0), (n1, 0)] []
        = Stack.Lower.loadRefLive sm n1 0 [(n2, 0), (n1, 0)] [] :=
    fun sm => Stack.Lower.loadRefOperand_pair_left sm n1 n2 0 [(n2, 0), (n1, 0)] [] hne12
  have hOperandR : ∀ sm : Stack.Lower.StackMap,
      Stack.Lower.loadRefOperand sm n2 [n1, n2] 0 [(n2, 0), (n1, 0)] []
        = Stack.Lower.loadRefLive sm n2 0 [(n2, 0), (n1, 0)] [] :=
    fun sm => Stack.Lower.loadRefOperand_pair_right sm n1 n2 0 [(n2, 0), (n1, 0)] [] hne12
  simp only [hOperandL, hOperandR]
  rw [hLoadN1]
  simp only [hLoadN2]
  have hIsNeqB : (opName == "!==") = true := by simp [hIsNeq]
  rw [hIsNeqB]
  simp only [if_true, reduceIte]
  unfold Stack.Lower.StackMap.popN
  unfold Stack.Lower.lowerBindingsP
  unfold Stack.Lower.lowerValueP Stack.Lower.emitConst
  simp [Stack.Lower.lowerBindingsP, Stack.Lower.StackMap.push]

/-! ### `[.roll d, .swap]` post-load helper at depth pair (d ≥ 3, 0)

The runtime hypotheses carry the tagged middle block `midTags`
(`= (m1,.param) :: (m2,.param) :: midsRestTags`, length `≥ 2`) and the
tagged tail `tsm_rest`. From `agreesTagged` the right operand `b` sits on
top (depth 0) and the left operand `a` at depth `d = midTags.length + 1`.
`runOps [.roll d]` brings `a` to the top giving `a :: b :: (eraseIdx
d).tail`; `.swap` produces `b :: a :: (eraseIdx d).tail`. -/

private theorem runOps_rollSwap_post_state_dge3_d0
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    ∃ midTail,
      Stack.Eval.runOps [.roll (midTags.length + 1), .swap] initialStack
        = .ok ({initialStack with
                 stack := .vBigint b :: .vBigint a :: midTail}) := by
  -- Alignment of the full tagged map. `d := midTags.length + 1`.
  have hAlign :
      taggedStackAligned ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest)
                         anfSt initialStack.stack := hAgrees.1
  -- Head extraction: top of stack is `.vBigint b` (n2 at depth 0).
  have hHead : ∃ rest0, initialStack.stack = .vBigint b :: rest0 := by
    match hCases : initialStack.stack with
    | [] => rw [hCases] at hAlign; simp [taggedStackAligned] at hAlign
    | topV :: rest0 =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        obtain ⟨hHd, _⟩ := hAlign
        have hHd' : anfSt.lookupParam n2 = some topV := hHd
        have hEq : topV = .vBigint b := by
          have : some topV = some (.vBigint b) := hHd'.symm.trans hLookupR
          exact Option.some.inj this
        exact ⟨rest0, by rw [hEq]⟩
  obtain ⟨rest0, hStk0⟩ := hHead
  -- Depth-d extraction via `taggedStackAlignedAt_value`: `n1` is at index
  -- `((n2,.param) :: midTags).length = midTags.length + 1` of the tagged map.
  have hTsmShape :
      (n2, .param) :: midTags ++ (n1, .param) :: tsm_rest
        = ((n2, .param) :: midTags) ++ (n1, .param) :: tsm_rest := by
    simp
  have hAt :
      taggedStackAlignedAt (((n2, .param) :: midTags) ++ (n1, .param) :: tsm_rest)
        anfSt initialStack.stack n1 .param ((n2, .param) :: midTags).length := by
    apply taggedStackAlignedAt_of_taggedStackAligned
    rw [← hTsmShape]
    exact hAlign
  obtain ⟨v, hLkV, hLenV, hGetV⟩ := taggedStackAlignedAt_value _ anfSt _ n1 .param _ hAt
  -- v = .vBigint a.
  have hVeq : v = .vBigint a := by
    have hLkV' : anfSt.lookupParam n1 = some v := hLkV
    have : some v = some (.vBigint a) := hLkV'.symm.trans hLookupL
    exact Option.some.inj this
  -- `((n2,.param) :: midTags).length = midTags.length + 1`.
  have hPreLen : ((n2, .param) :: midTags).length = midTags.length + 1 := by
    simp [List.length_cons]
  -- Restate the length / get-at-d facts at depth `midTags.length + 1`.
  rw [hPreLen] at hLenV hGetV
  have hLenD : midTags.length + 1 < initialStack.stack.length := hLenV
  have hGetD : initialStack.stack[midTags.length + 1]! = .vBigint a := by
    rw [hGetV, hVeq]
  -- `d ≥ 1` so eraseIdx keeps the head.
  have hdpos : 1 ≤ midTags.length + 1 := Nat.le_add_left 1 midTags.length
  -- Roll post-state.
  have hRoll :
      Stack.Eval.runOps [.roll (midTags.length + 1)] initialStack
        = .ok ({initialStack with
                 stack := initialStack.stack[midTags.length + 1]!
                            :: initialStack.stack.eraseIdx (midTags.length + 1)}) :=
    runOps_roll_postState initialStack (midTags.length + 1) hLenD
  -- Rewrite the rolled stack into `a :: b :: (eraseIdx d).tail`.
  have hEraseHead :
      initialStack.stack.eraseIdx (midTags.length + 1)
        = .vBigint b :: rest0.eraseIdx (midTags.length + 1 - 1) := by
    rw [hStk0]
    exact eraseIdx_cons_pos (.vBigint b) rest0 (midTags.length + 1) hdpos
  have hRoll' :
      Stack.Eval.runOps [.roll (midTags.length + 1)] initialStack
        = .ok ({initialStack with
                 stack := .vBigint a :: .vBigint b
                            :: rest0.eraseIdx (midTags.length + 1 - 1)}) := by
    rw [hRoll, hGetD, hEraseHead]
  -- Append `.swap`.
  refine ⟨rest0.eraseIdx (midTags.length + 1 - 1), ?_⟩
  show Stack.Eval.runOps ([.roll (midTags.length + 1)] ++ [.swap]) initialStack = _
  rw [Stack.Sim.runOps_append, hRoll']
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Stack.Eval.applySwap,
        Stack.Sim.run_empty]

/-! ### Per-kind runtime-success helpers at depth pair (d ≥ 3, 0)

Each helper exposes the `[.roll d, .swap]` post-load state, applies the
matching `runOpcode_*_intInt` simulation lemma, chains via
`runOps_loadThenOpcode_unconditional`, and appends the unconditional cap
push. The lowered op list is `[.roll d, .swap, .opcode O, .push true]`
with `d = midTags.length + 1`. -/

/-- Runtime success of `[.roll d, .swap, .opcode "OP_ADD", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (d ≥ 3, 0). -/
private theorem runOps_rollSwap_add_pushTrue_of_agreesTagged_dge3_d0
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .swap, .opcode "OP_ADD", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_rollSwap_post_state_dge3_d0 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hAdd :
      Stack.Eval.runOpcode "OP_ADD" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a + b))) :=
    Stack.Sim.runOpcode_ADD_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .swap, .opcode "OP_ADD"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a + b))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1), .swap]
      "OP_ADD" initialStack stkLoad _ hLoad hAdd
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .swap, .opcode "OP_ADD"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-! ### Method-level wrapper for `+` at depth pair (d ≥ 3, 0) consume -/

/-- **Method-level runtime-success wrapper for `+` at depth pair (d ≥ 3, 0)
consume.** The left operand sits at depth `d = midsRest.length + 3` with
`d - 1` stepped-over middle slots `m1 :: m2 :: midsRest`. The lowerer
emits `[.roll d, .swap, .opcode, .push true]`. The `_hMidLen` and
`_hUntagSm` hypotheses bridge the lowering's untagged params to the
runtime's tagged middle/tail blocks (`d = midTags.length + 1`). -/
theorem runMethod_lower_public_unique_no_post_singletonBinAdd_dge3_d0_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_dge3_d0 m "+" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "+" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "+" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "+" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "+" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "+" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("+" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_dge3_d0
        methods props m "+" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  -- Bridge the lowering's `midsRest.length + 3` to the runtime's
  -- `midTags.length + 1` via `hMidLen`.
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .swap, .opcode "OP_ADD", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_rollSwap_add_pushTrue_of_agreesTagged_dge3_d0 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- Runtime success of `[.roll d, .swap, .opcode "OP_SUB", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (d ≥ 3, 0). -/
private theorem runOps_rollSwap_sub_pushTrue_of_agreesTagged_dge3_d0
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .swap, .opcode "OP_SUB", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_rollSwap_post_state_dge3_d0 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_SUB" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a - b))) :=
    Stack.Sim.runOpcode_SUB_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .swap, .opcode "OP_SUB"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a - b))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1), .swap]
      "OP_SUB" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .swap, .opcode "OP_SUB"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .swap, .opcode "OP_MUL", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (d ≥ 3, 0). -/
private theorem runOps_rollSwap_mul_pushTrue_of_agreesTagged_dge3_d0
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .swap, .opcode "OP_MUL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_rollSwap_post_state_dge3_d0 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_MUL" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a * b))) :=
    Stack.Sim.runOpcode_MUL_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .swap, .opcode "OP_MUL"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a * b))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1), .swap]
      "OP_MUL" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .swap, .opcode "OP_MUL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .swap, .opcode "OP_DIV", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (d ≥ 3, 0). -/
private theorem runOps_rollSwap_div_pushTrue_of_agreesTagged_dge3_d0
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (hNonzero : b ≠ 0) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .swap, .opcode "OP_DIV", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_rollSwap_post_state_dge3_d0 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_DIV" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a / b))) :=
    Stack.Sim.runOpcode_DIV_intInt_nonzero stkLoad a b midTail hStkLoad hNonzero
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .swap, .opcode "OP_DIV"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a / b))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1), .swap]
      "OP_DIV" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .swap, .opcode "OP_DIV"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .swap, .opcode "OP_MOD", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (d ≥ 3, 0). -/
private theorem runOps_rollSwap_mod_pushTrue_of_agreesTagged_dge3_d0
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (hNonzero : b ≠ 0) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .swap, .opcode "OP_MOD", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_rollSwap_post_state_dge3_d0 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_MOD" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a % b))) :=
    Stack.Sim.runOpcode_MOD_intInt_nonzero stkLoad a b midTail hStkLoad hNonzero
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .swap, .opcode "OP_MOD"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a % b))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1), .swap]
      "OP_MOD" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .swap, .opcode "OP_MOD"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .swap, .opcode "OP_LESSTHAN", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (d ≥ 3, 0). -/
private theorem runOps_rollSwap_lt_pushTrue_of_agreesTagged_dge3_d0
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .swap, .opcode "OP_LESSTHAN", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_rollSwap_post_state_dge3_d0 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_LESSTHAN" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a < b)))) :=
    Stack.Sim.runOpcode_LESSTHAN_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .swap, .opcode "OP_LESSTHAN"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a < b)))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1), .swap]
      "OP_LESSTHAN" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .swap, .opcode "OP_LESSTHAN"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .swap, .opcode "OP_LESSTHANOREQUAL", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (d ≥ 3, 0). -/
private theorem runOps_rollSwap_le_pushTrue_of_agreesTagged_dge3_d0
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .swap, .opcode "OP_LESSTHANOREQUAL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_rollSwap_post_state_dge3_d0 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_LESSTHANOREQUAL" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≤ b)))) :=
    Stack.Sim.runOpcode_LESSTHANOREQUAL_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .swap, .opcode "OP_LESSTHANOREQUAL"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≤ b)))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1), .swap]
      "OP_LESSTHANOREQUAL" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .swap, .opcode "OP_LESSTHANOREQUAL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .swap, .opcode "OP_GREATERTHAN", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (d ≥ 3, 0). -/
private theorem runOps_rollSwap_gt_pushTrue_of_agreesTagged_dge3_d0
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .swap, .opcode "OP_GREATERTHAN", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_rollSwap_post_state_dge3_d0 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_GREATERTHAN" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a > b)))) :=
    Stack.Sim.runOpcode_GREATERTHAN_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .swap, .opcode "OP_GREATERTHAN"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a > b)))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1), .swap]
      "OP_GREATERTHAN" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .swap, .opcode "OP_GREATERTHAN"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .swap, .opcode "OP_GREATERTHANOREQUAL", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (d ≥ 3, 0). -/
private theorem runOps_rollSwap_ge_pushTrue_of_agreesTagged_dge3_d0
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .swap, .opcode "OP_GREATERTHANOREQUAL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_rollSwap_post_state_dge3_d0 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_GREATERTHANOREQUAL" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≥ b)))) :=
    Stack.Sim.runOpcode_GREATERTHANOREQUAL_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .swap, .opcode "OP_GREATERTHANOREQUAL"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≥ b)))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1), .swap]
      "OP_GREATERTHANOREQUAL" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .swap, .opcode "OP_GREATERTHANOREQUAL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .swap, .opcode "OP_NUMEQUAL", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (d ≥ 3, 0). -/
private theorem runOps_rollSwap_eq_pushTrue_of_agreesTagged_dge3_d0
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .swap, .opcode "OP_NUMEQUAL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_rollSwap_post_state_dge3_d0 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_NUMEQUAL" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a = b)))) :=
    Stack.Sim.runOpcode_NUMEQUAL_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .swap, .opcode "OP_NUMEQUAL"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a = b)))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1), .swap]
      "OP_NUMEQUAL" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .swap, .opcode "OP_NUMEQUAL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Issue #116: `[.roll d, .swap, OP_NUMEQUAL, OP_NOT, .push true]` success (dge3_d0). -/
private theorem runOps_rollSwap_neqTail_pushTrue_of_agreesTagged_dge3_d0
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .swap, .opcode "OP_NUMEQUAL", .opcode "OP_NOT",
         .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_rollSwap_post_state_dge3_d0 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_NUMEQUAL" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a = b)))) :=
    Stack.Sim.runOpcode_NUMEQUAL_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .swap, .opcode "OP_NUMEQUAL"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a = b)))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1), .swap]
      "OP_NUMEQUAL" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .swap, .opcode "OP_NUMEQUAL"]
            ++ [.opcode "OP_NOT", .push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append, hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Stack.Eval.runOpcode,
    Except.toOption, Stack.Eval.StackState.pop?, Stack.Eval.asBool?,
    Stack.Eval.StackState.push]

/-- Runtime success of `[.roll d, .swap, .opcode "OP_NUMNOTEQUAL", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (d ≥ 3, 0). -/
private theorem runOps_rollSwap_neq_pushTrue_of_agreesTagged_dge3_d0
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .swap, .opcode "OP_NUMNOTEQUAL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_rollSwap_post_state_dge3_d0 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_NUMNOTEQUAL" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≠ b)))) :=
    Stack.Sim.runOpcode_NUMNOTEQUAL_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .swap, .opcode "OP_NUMNOTEQUAL"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≠ b)))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1), .swap]
      "OP_NUMNOTEQUAL" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .swap, .opcode "OP_NUMNOTEQUAL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .swap, .opcode "OP_BOOLAND", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (d ≥ 3, 0). -/
private theorem runOps_rollSwap_and_pushTrue_of_agreesTagged_dge3_d0
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .swap, .opcode "OP_BOOLAND", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_rollSwap_post_state_dge3_d0 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_BOOLAND" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≠ 0 ∧ b ≠ 0)))) :=
    Stack.Sim.runOpcode_BOOLAND_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .swap, .opcode "OP_BOOLAND"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≠ 0 ∧ b ≠ 0)))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1), .swap]
      "OP_BOOLAND" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .swap, .opcode "OP_BOOLAND"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .swap, .opcode "OP_BOOLOR", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (d ≥ 3, 0). -/
private theorem runOps_rollSwap_or_pushTrue_of_agreesTagged_dge3_d0
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .swap, .opcode "OP_BOOLOR", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_rollSwap_post_state_dge3_d0 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_BOOLOR" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≠ 0 ∨ b ≠ 0)))) :=
    Stack.Sim.runOpcode_BOOLOR_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .swap, .opcode "OP_BOOLOR"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≠ 0 ∨ b ≠ 0)))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1), .swap]
      "OP_BOOLOR" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .swap, .opcode "OP_BOOLOR"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .swap, .opcode "OP_LSHIFT", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (d ≥ 3, 0). -/
private theorem runOps_rollSwap_shl_pushTrue_of_agreesTagged_dge3_d0
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .swap, .opcode "OP_LSHIFT", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_rollSwap_post_state_dge3_d0 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_LSHIFT" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat))) :=
    Stack.Sim.runOpcode_LSHIFT_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .swap, .opcode "OP_LSHIFT"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1), .swap]
      "OP_LSHIFT" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .swap, .opcode "OP_LSHIFT"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .swap, .opcode "OP_RSHIFT", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (d ≥ 3, 0). -/
private theorem runOps_rollSwap_shr_pushTrue_of_agreesTagged_dge3_d0
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .swap, .opcode "OP_RSHIFT", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_rollSwap_post_state_dge3_d0 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_RSHIFT" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat))) :=
    Stack.Sim.runOpcode_RSHIFT_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .swap, .opcode "OP_RSHIFT"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1), .swap]
      "OP_RSHIFT" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .swap, .opcode "OP_RSHIFT"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-! ### Method-level wrappers at depth pair (d ≥ 3, 0) for the remaining binops -/

/-- **Method-level runtime-success wrapper for `-` at depth pair
(d ≥ 3, 0) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinSub_dge3_d0_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_dge3_d0 m "-" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "-" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "-" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "-" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "-" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "-" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("-" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_dge3_d0
        methods props m "-" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .swap, .opcode "OP_SUB", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_rollSwap_sub_pushTrue_of_agreesTagged_dge3_d0 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `*` at depth pair
(d ≥ 3, 0) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinMul_dge3_d0_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_dge3_d0 m "*" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "*" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "*" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "*" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "*" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "*" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("*" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_dge3_d0
        methods props m "*" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .swap, .opcode "OP_MUL", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_rollSwap_mul_pushTrue_of_agreesTagged_dge3_d0 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `/` at depth pair
(d ≥ 3, 0) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinDiv_dge3_d0_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_dge3_d0 m "/" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (hNonzero : b ≠ 0) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "/" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "/" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "/" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "/" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "/" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("/" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_dge3_d0
        methods props m "/" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .swap, .opcode "OP_DIV", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_rollSwap_div_pushTrue_of_agreesTagged_dge3_d0 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR hNonzero

/-- **Method-level runtime-success wrapper for `%` at depth pair
(d ≥ 3, 0) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinMod_dge3_d0_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_dge3_d0 m "%" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (hNonzero : b ≠ 0) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "%" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "%" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "%" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "%" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "%" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("%" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_dge3_d0
        methods props m "%" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .swap, .opcode "OP_MOD", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_rollSwap_mod_pushTrue_of_agreesTagged_dge3_d0 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR hNonzero

/-- **Method-level runtime-success wrapper for `<` at depth pair
(d ≥ 3, 0) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinLt_dge3_d0_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_dge3_d0 m "<" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "<" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "<" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "<" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "<" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "<" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("<" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_dge3_d0
        methods props m "<" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .swap, .opcode "OP_LESSTHAN", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_rollSwap_lt_pushTrue_of_agreesTagged_dge3_d0 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `<=` at depth pair
(d ≥ 3, 0) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinLe_dge3_d0_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_dge3_d0 m "<=" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "<=" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "<=" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "<=" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "<=" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "<=" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("<=" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_dge3_d0
        methods props m "<=" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .swap, .opcode "OP_LESSTHANOREQUAL", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_rollSwap_le_pushTrue_of_agreesTagged_dge3_d0 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `>` at depth pair
(d ≥ 3, 0) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinGt_dge3_d0_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_dge3_d0 m ">" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp ">" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap ">" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap ">" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap ">" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap ">" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : (">" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_dge3_d0
        methods props m ">" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .swap, .opcode "OP_GREATERTHAN", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_rollSwap_gt_pushTrue_of_agreesTagged_dge3_d0 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `>=` at depth pair
(d ≥ 3, 0) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinGe_dge3_d0_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_dge3_d0 m ">=" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp ">=" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap ">=" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap ">=" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap ">=" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap ">=" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : (">=" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_dge3_d0
        methods props m ">=" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .swap, .opcode "OP_GREATERTHANOREQUAL", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_rollSwap_ge_pushTrue_of_agreesTagged_dge3_d0 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `===` at depth pair
(d ≥ 3, 0) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinEq_dge3_d0_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_dge3_d0 m "===" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hRtNotBytes : rt ≠ some "bytes")
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "===" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "===" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "===" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "===" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "===" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("===" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_dge3_d0
        methods props m "===" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hOpcode : Stack.Lower.binopOpcode "===" rt = "OP_NUMEQUAL" := by
    unfold Stack.Lower.binopOpcode
    cases hRt : rt with
    | none => rfl
    | some s =>
        by_cases hBytes : s = "bytes"
        · exact absurd (by rw [hRt, hBytes]) hRtNotBytes
        · simp [hBytes]
  rw [hOpcode]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .swap, .opcode "OP_NUMEQUAL", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_rollSwap_eq_pushTrue_of_agreesTagged_dge3_d0 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `!==` at depth pair
(d ≥ 3, 0) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinNeq_dge3_d0_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_dge3_d0 m "!==" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hRtNotBytes : rt ≠ some "bytes")
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "!==" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "!==" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "!==" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "!==" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "!==" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  -- Issue #116: `!==` lowers to the 2-opcode tail `[OP_NUMEQUAL, OP_NOT]`.
  rw [lowerMethodUserRawOps_singletonBinNeqWithCap_dge3_d0
        methods props m "!==" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap rfl]
  have hOpcode : Stack.Lower.binopOpcode "!==" rt = "OP_NUMEQUAL" := by
    unfold Stack.Lower.binopOpcode
    cases hRt : rt with
    | none => rfl
    | some s =>
        by_cases hBytes : s = "bytes"
        · exact absurd (by rw [hRt, hBytes]) hRtNotBytes
        · simp [hBytes]
  rw [hOpcode]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .swap, .opcode "OP_NUMEQUAL", .opcode "OP_NOT",
           .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_rollSwap_neqTail_pushTrue_of_agreesTagged_dge3_d0 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `&&` at depth pair
(d ≥ 3, 0) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinAnd_dge3_d0_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_dge3_d0 m "&&" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "&&" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "&&" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "&&" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "&&" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "&&" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("&&" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_dge3_d0
        methods props m "&&" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .swap, .opcode "OP_BOOLAND", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_rollSwap_and_pushTrue_of_agreesTagged_dge3_d0 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `||` at depth pair
(d ≥ 3, 0) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinOr_dge3_d0_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_dge3_d0 m "||" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "||" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "||" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "||" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "||" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "||" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("||" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_dge3_d0
        methods props m "||" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .swap, .opcode "OP_BOOLOR", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_rollSwap_or_pushTrue_of_agreesTagged_dge3_d0 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `<<` at depth pair
(d ≥ 3, 0) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinShl_dge3_d0_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_dge3_d0 m "<<" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "<<" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "<<" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "<<" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "<<" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "<<" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("<<" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_dge3_d0
        methods props m "<<" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .swap, .opcode "OP_LSHIFT", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_rollSwap_shl_pushTrue_of_agreesTagged_dge3_d0 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `>>` at depth pair
(d ≥ 3, 0) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinShr_dge3_d0_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_dge3_d0 m ">>" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n2, .param) :: midTags ++ (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp ">>" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap ">>" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap ">>" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap ">>" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap ">>" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : (">>" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_dge3_d0
        methods props m ">>" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .swap, .opcode "OP_RSHIFT", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_rollSwap_shr_pushTrue_of_agreesTagged_dge3_d0 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-! ### Cap predicate at depth pair (0, d ≥ 3) -/

/-- Composite body shape for a single `binOp opName n1 n2 rt` binding at
depth pair (0, d) with `d = midsRest.length + 3 ≥ 3`. The left operand
`n1` sits at depth 0, the right operand `n2` at depth `d`, with the
stepped-over middle slots `m1 :: m2 :: midsRest` between them. Params
reversed is `n1 :: m1 :: m2 :: midsRest ++ n2 :: tail`. The `hPre`
clause asserts `n2` is distinct from `n1` and every middle slot. -/
def singletonBinOpWithCap_d0_dge3 (m : ANFMethod)
    (opName : String) (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  m.body = [⟨bn, .binOp opName n1 n2 rt, src⟩,
            ⟨bcap, .loadConst (.bool true), srcCap⟩] ∧
  (m.params.map (fun p => some p.name)).reverse = some n1 :: some m1 :: some m2 :: midsRest ++ some n2 :: tail ∧
  n1 ≠ n2 ∧
  (∀ x ∈ (some n1 :: some m1 :: some m2 :: midsRest), (x == some n2) = false) ∧
  bn ≠ bcap ∧ bcap ≠ n1 ∧ bcap ≠ n2

/-! ### Lowering of `singletonBinOpWithCap_d0_dge3`:
   `[.roll (midsRest.length + 3), .opcode (binopOpcode opName rt),
     .push (.bool true)]`

The binOp loads `n1` (left) first: at depth 0, last-use → consume →
`bringToTop` emits `[]` (no-op), the stack map is unchanged. Then `n2`
(right) is loaded: at depth `d = midsRest.length + 3` of the unchanged
map → consume → `[.roll d]`. -/

set_option maxHeartbeats 4000000 in
set_option linter.unusedSimpArgs false in
private theorem lowerMethodUserRawOps_singletonBinOpWithCap_d0_dge3
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (m : ANFMethod) (opName : String)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (hCap : singletonBinOpWithCap_d0_dge3 m opName n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hNotNeqBytes : (opName == "!==") = false) :
    lowerMethodUserRawOps progMethods props m
      = [.roll (midsRest.length + 3),
         .opcode (Stack.Lower.binopOpcode opName rt), .push (.bool true)] := by
  obtain ⟨hBody, hRev, hne12, hPre, _hBnCap, _hBcapN1, _hBcapN2⟩ := hCap
  unfold lowerMethodUserRawOps
  rw [hBody, hRev]
  rw [computeLastUses_singletonBinOpWithCap opName bn bcap n1 n2 rt src srcCap hne12]
  rw [collectConstInts_singletonBinOpWithCap opName bn bcap n1 n2 rt src srcCap]
  -- Load n1 at depth 0, consume-mode: no-op, sm unchanged.
  have hLoadN1 :
      Stack.Lower.loadRefLive
          (some n1 :: some m1 :: some m2 :: midsRest ++ some n2 :: tail) n1 0 [(n2, 0), (n1, 0)] []
        = ([], some n1 :: some m1 :: some m2 :: midsRest ++ some n2 :: tail) := by
    unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop
    rw [listContains_nil_local n1, isLastUse_two_first n1 n2 hne12]
    simp only [Bool.not_false, Bool.true_and]
    unfold Stack.Lower.StackMap.depth?
    have hFind1 : (some n1 :: some m1 :: some m2 :: midsRest ++ some n2 :: tail).findIdx? (· == some n1) = some 0 := by
      simp only [List.cons_append]
      rw [List.findIdx?_cons]
      simp
    rw [hFind1]
    simp
  -- Load n2 at depth d of the unchanged sm: `[.roll d]`.
  have hLoadN2 :
      Stack.Lower.loadRefLive
          (some n1 :: some m1 :: some m2 :: midsRest ++ some n2 :: tail) n2 0 [(n2, 0), (n1, 0)] []
        = ([.roll (midsRest.length + 3)],
           some n2 :: some n1 :: some m1 :: some m2 :: midsRest ++ tail) := by
    unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop
    rw [listContains_nil_local n2, isLastUse_two_second n1 n2]
    simp only [Bool.not_false, Bool.true_and]
    unfold Stack.Lower.StackMap.depth?
    have hFind2 :
        (some n1 :: some m1 :: some m2 :: midsRest ++ some n2 :: tail).findIdx? (· == some n2)
          = some (some n1 :: some m1 :: some m2 :: midsRest).length := by
      have := findIdx_skip_pre n2 (n1 :: m1 :: m2 :: midsRest) tail hPre
      simpa using this
    rw [hFind2]
    simp only [List.length_cons]
    have hRem :
        Stack.Lower.StackMap.removeAtDepth
            (some n1 :: some m1 :: some m2 :: midsRest ++ some n2 :: tail)
            (some n1 :: some m1 :: some m2 :: midsRest).length
          = some n1 :: some m1 :: some m2 :: midsRest ++ tail := by
      have := removeAt_skip_pre n2 (n1 :: m1 :: m2 :: midsRest) tail
      simpa using this
    simp only [List.length_cons] at hRem
    rw [hRem]
    rfl
  unfold Stack.Lower.lowerBindingsP
  unfold Stack.Lower.lowerValueP
  -- Bridge the operand-gated loads (PRs #62/#67/#68) back to `loadRefLive`:
  -- the two operands are distinct, so `operandConsume` reduces to the old form.
  have hOperandL : ∀ sm : Stack.Lower.StackMap,
      Stack.Lower.loadRefOperand sm n1 [n1, n2] 0 [(n2, 0), (n1, 0)] []
        = Stack.Lower.loadRefLive sm n1 0 [(n2, 0), (n1, 0)] [] :=
    fun sm => Stack.Lower.loadRefOperand_pair_left sm n1 n2 0 [(n2, 0), (n1, 0)] [] hne12
  have hOperandR : ∀ sm : Stack.Lower.StackMap,
      Stack.Lower.loadRefOperand sm n2 [n1, n2] 0 [(n2, 0), (n1, 0)] []
        = Stack.Lower.loadRefLive sm n2 0 [(n2, 0), (n1, 0)] [] :=
    fun sm => Stack.Lower.loadRefOperand_pair_right sm n1 n2 0 [(n2, 0), (n1, 0)] [] hne12
  simp only [hOperandL, hOperandR]
  rw [hLoadN1]
  simp only [hLoadN2]
  rw [hNotNeqBytes]
  simp only [Bool.false_eq_true, if_false, reduceIte]
  unfold Stack.Lower.StackMap.popN
  unfold Stack.Lower.lowerBindingsP
  unfold Stack.Lower.lowerValueP Stack.Lower.emitConst
  simp [Stack.Lower.lowerBindingsP, Stack.Lower.StackMap.push]

-- Issue #116: `!==` peer of `lowerMethodUserRawOps_singletonBinOpWithCap_d0_dge3`.
set_option maxHeartbeats 4000000 in
set_option linter.unusedSimpArgs false in
private theorem lowerMethodUserRawOps_singletonBinNeqWithCap_d0_dge3
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (m : ANFMethod) (opName : String)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (hCap : singletonBinOpWithCap_d0_dge3 m opName n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hIsNeq : opName = "!==") :
    lowerMethodUserRawOps progMethods props m
      = [.roll (midsRest.length + 3),
         .opcode (Stack.Lower.binopOpcode opName rt), .opcode "OP_NOT",
         .push (.bool true)] := by
  obtain ⟨hBody, hRev, hne12, hPre, _hBnCap, _hBcapN1, _hBcapN2⟩ := hCap
  unfold lowerMethodUserRawOps
  rw [hBody, hRev]
  rw [computeLastUses_singletonBinOpWithCap opName bn bcap n1 n2 rt src srcCap hne12]
  rw [collectConstInts_singletonBinOpWithCap opName bn bcap n1 n2 rt src srcCap]
  have hLoadN1 :
      Stack.Lower.loadRefLive
          (some n1 :: some m1 :: some m2 :: midsRest ++ some n2 :: tail) n1 0 [(n2, 0), (n1, 0)] []
        = ([], some n1 :: some m1 :: some m2 :: midsRest ++ some n2 :: tail) := by
    unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop
    rw [listContains_nil_local n1, isLastUse_two_first n1 n2 hne12]
    simp only [Bool.not_false, Bool.true_and]
    unfold Stack.Lower.StackMap.depth?
    have hFind1 : (some n1 :: some m1 :: some m2 :: midsRest ++ some n2 :: tail).findIdx? (· == some n1) = some 0 := by
      simp only [List.cons_append]
      rw [List.findIdx?_cons]
      simp
    rw [hFind1]
    simp
  have hLoadN2 :
      Stack.Lower.loadRefLive
          (some n1 :: some m1 :: some m2 :: midsRest ++ some n2 :: tail) n2 0 [(n2, 0), (n1, 0)] []
        = ([.roll (midsRest.length + 3)],
           some n2 :: some n1 :: some m1 :: some m2 :: midsRest ++ tail) := by
    unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop
    rw [listContains_nil_local n2, isLastUse_two_second n1 n2]
    simp only [Bool.not_false, Bool.true_and]
    unfold Stack.Lower.StackMap.depth?
    have hFind2 :
        (some n1 :: some m1 :: some m2 :: midsRest ++ some n2 :: tail).findIdx? (· == some n2)
          = some (some n1 :: some m1 :: some m2 :: midsRest).length := by
      have := findIdx_skip_pre n2 (n1 :: m1 :: m2 :: midsRest) tail hPre
      simpa using this
    rw [hFind2]
    simp only [List.length_cons]
    have hRem :
        Stack.Lower.StackMap.removeAtDepth
            (some n1 :: some m1 :: some m2 :: midsRest ++ some n2 :: tail)
            (some n1 :: some m1 :: some m2 :: midsRest).length
          = some n1 :: some m1 :: some m2 :: midsRest ++ tail := by
      have := removeAt_skip_pre n2 (n1 :: m1 :: m2 :: midsRest) tail
      simpa using this
    simp only [List.length_cons] at hRem
    rw [hRem]
    rfl
  unfold Stack.Lower.lowerBindingsP
  unfold Stack.Lower.lowerValueP
  have hOperandL : ∀ sm : Stack.Lower.StackMap,
      Stack.Lower.loadRefOperand sm n1 [n1, n2] 0 [(n2, 0), (n1, 0)] []
        = Stack.Lower.loadRefLive sm n1 0 [(n2, 0), (n1, 0)] [] :=
    fun sm => Stack.Lower.loadRefOperand_pair_left sm n1 n2 0 [(n2, 0), (n1, 0)] [] hne12
  have hOperandR : ∀ sm : Stack.Lower.StackMap,
      Stack.Lower.loadRefOperand sm n2 [n1, n2] 0 [(n2, 0), (n1, 0)] []
        = Stack.Lower.loadRefLive sm n2 0 [(n2, 0), (n1, 0)] [] :=
    fun sm => Stack.Lower.loadRefOperand_pair_right sm n1 n2 0 [(n2, 0), (n1, 0)] [] hne12
  simp only [hOperandL, hOperandR]
  rw [hLoadN1]
  simp only [hLoadN2]
  have hIsNeqB : (opName == "!==") = true := by simp [hIsNeq]
  rw [hIsNeqB]
  simp only [if_true, reduceIte]
  unfold Stack.Lower.StackMap.popN
  unfold Stack.Lower.lowerBindingsP
  unfold Stack.Lower.lowerValueP Stack.Lower.emitConst
  simp [Stack.Lower.lowerBindingsP, Stack.Lower.StackMap.push]

/-! ### `[.roll d]` post-load helper at depth pair (0, d ≥ 3)

From `agreesTagged` the left operand `a` sits on top (depth 0) and the
right operand `b` at depth `d = midTags.length + 1`. `runOps [.roll d]`
brings `b` to the top giving `b :: a :: (eraseIdx d).tail` — no swap
needed. -/

private theorem runOps_roll_post_state_d0_dge3
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    ∃ midTail,
      Stack.Eval.runOps [.roll (midTags.length + 1)] initialStack
        = .ok ({initialStack with
                 stack := .vBigint b :: .vBigint a :: midTail}) := by
  have hAlign :
      taggedStackAligned ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest)
                         anfSt initialStack.stack := hAgrees.1
  -- Head extraction: top of stack is `.vBigint a` (n1 at depth 0).
  have hHead : ∃ rest0, initialStack.stack = .vBigint a :: rest0 := by
    match hCases : initialStack.stack with
    | [] => rw [hCases] at hAlign; simp [taggedStackAligned] at hAlign
    | topV :: rest0 =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        obtain ⟨hHd, _⟩ := hAlign
        have hHd' : anfSt.lookupParam n1 = some topV := hHd
        have hEq : topV = .vBigint a := by
          have : some topV = some (.vBigint a) := hHd'.symm.trans hLookupL
          exact Option.some.inj this
        exact ⟨rest0, by rw [hEq]⟩
  obtain ⟨rest0, hStk0⟩ := hHead
  -- Depth-d extraction: `n2` is at index `((n1,.param) :: midTags).length`.
  have hTsmShape :
      (n1, .param) :: midTags ++ (n2, .param) :: tsm_rest
        = ((n1, .param) :: midTags) ++ (n2, .param) :: tsm_rest := by
    simp
  have hAt :
      taggedStackAlignedAt (((n1, .param) :: midTags) ++ (n2, .param) :: tsm_rest)
        anfSt initialStack.stack n2 .param ((n1, .param) :: midTags).length := by
    apply taggedStackAlignedAt_of_taggedStackAligned
    rw [← hTsmShape]
    exact hAlign
  obtain ⟨v, hLkV, hLenV, hGetV⟩ := taggedStackAlignedAt_value _ anfSt _ n2 .param _ hAt
  have hVeq : v = .vBigint b := by
    have hLkV' : anfSt.lookupParam n2 = some v := hLkV
    have : some v = some (.vBigint b) := hLkV'.symm.trans hLookupR
    exact Option.some.inj this
  have hPreLen : ((n1, .param) :: midTags).length = midTags.length + 1 := by
    simp [List.length_cons]
  rw [hPreLen] at hLenV hGetV
  have hLenD : midTags.length + 1 < initialStack.stack.length := hLenV
  have hGetD : initialStack.stack[midTags.length + 1]! = .vBigint b := by
    rw [hGetV, hVeq]
  have hdpos : 1 ≤ midTags.length + 1 := Nat.le_add_left 1 midTags.length
  have hRoll :
      Stack.Eval.runOps [.roll (midTags.length + 1)] initialStack
        = .ok ({initialStack with
                 stack := initialStack.stack[midTags.length + 1]!
                            :: initialStack.stack.eraseIdx (midTags.length + 1)}) :=
    runOps_roll_postState initialStack (midTags.length + 1) hLenD
  have hEraseHead :
      initialStack.stack.eraseIdx (midTags.length + 1)
        = .vBigint a :: rest0.eraseIdx (midTags.length + 1 - 1) := by
    rw [hStk0]
    exact eraseIdx_cons_pos (.vBigint a) rest0 (midTags.length + 1) hdpos
  refine ⟨rest0.eraseIdx (midTags.length + 1 - 1), ?_⟩
  rw [hRoll, hGetD, hEraseHead]

/-! ### Per-kind runtime-success helpers at depth pair (0, d ≥ 3) -/

/-- Runtime success of `[.roll d, .opcode "OP_ADD", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (0, d ≥ 3). -/
private theorem runOps_roll_add_pushTrue_of_agreesTagged_d0_dge3
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .opcode "OP_ADD", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_roll_post_state_d0_dge3 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_ADD" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a + b))) :=
    Stack.Sim.runOpcode_ADD_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .opcode "OP_ADD"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a + b))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1)]
      "OP_ADD" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .opcode "OP_ADD"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- **Method-level runtime-success wrapper for `+` at depth pair (0, d ≥ 3)
consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinAdd_d0_dge3_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0_dge3 m "+" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "+" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "+" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "+" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "+" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "+" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("+" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0_dge3
        methods props m "+" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .opcode "OP_ADD", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_roll_add_pushTrue_of_agreesTagged_d0_dge3 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- Runtime success of `[.roll d, .opcode "OP_SUB", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (0, d ≥ 3). -/
private theorem runOps_roll_sub_pushTrue_of_agreesTagged_d0_dge3
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .opcode "OP_SUB", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_roll_post_state_d0_dge3 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_SUB" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a - b))) :=
    Stack.Sim.runOpcode_SUB_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .opcode "OP_SUB"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a - b))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1)]
      "OP_SUB" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .opcode "OP_SUB"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .opcode "OP_MUL", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (0, d ≥ 3). -/
private theorem runOps_roll_mul_pushTrue_of_agreesTagged_d0_dge3
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .opcode "OP_MUL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_roll_post_state_d0_dge3 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_MUL" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a * b))) :=
    Stack.Sim.runOpcode_MUL_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .opcode "OP_MUL"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a * b))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1)]
      "OP_MUL" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .opcode "OP_MUL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .opcode "OP_DIV", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (0, d ≥ 3). -/
private theorem runOps_roll_div_pushTrue_of_agreesTagged_d0_dge3
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (hNonzero : b ≠ 0) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .opcode "OP_DIV", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_roll_post_state_d0_dge3 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_DIV" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a / b))) :=
    Stack.Sim.runOpcode_DIV_intInt_nonzero stkLoad a b midTail hStkLoad hNonzero
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .opcode "OP_DIV"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a / b))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1)]
      "OP_DIV" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .opcode "OP_DIV"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .opcode "OP_MOD", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (0, d ≥ 3). -/
private theorem runOps_roll_mod_pushTrue_of_agreesTagged_d0_dge3
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (hNonzero : b ≠ 0) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .opcode "OP_MOD", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_roll_post_state_d0_dge3 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_MOD" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a % b))) :=
    Stack.Sim.runOpcode_MOD_intInt_nonzero stkLoad a b midTail hStkLoad hNonzero
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .opcode "OP_MOD"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBigint (a % b))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1)]
      "OP_MOD" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .opcode "OP_MOD"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .opcode "OP_LESSTHAN", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (0, d ≥ 3). -/
private theorem runOps_roll_lt_pushTrue_of_agreesTagged_d0_dge3
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .opcode "OP_LESSTHAN", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_roll_post_state_d0_dge3 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_LESSTHAN" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a < b)))) :=
    Stack.Sim.runOpcode_LESSTHAN_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .opcode "OP_LESSTHAN"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a < b)))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1)]
      "OP_LESSTHAN" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .opcode "OP_LESSTHAN"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .opcode "OP_LESSTHANOREQUAL", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (0, d ≥ 3). -/
private theorem runOps_roll_le_pushTrue_of_agreesTagged_d0_dge3
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .opcode "OP_LESSTHANOREQUAL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_roll_post_state_d0_dge3 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_LESSTHANOREQUAL" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≤ b)))) :=
    Stack.Sim.runOpcode_LESSTHANOREQUAL_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .opcode "OP_LESSTHANOREQUAL"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≤ b)))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1)]
      "OP_LESSTHANOREQUAL" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .opcode "OP_LESSTHANOREQUAL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .opcode "OP_GREATERTHAN", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (0, d ≥ 3). -/
private theorem runOps_roll_gt_pushTrue_of_agreesTagged_d0_dge3
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .opcode "OP_GREATERTHAN", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_roll_post_state_d0_dge3 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_GREATERTHAN" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a > b)))) :=
    Stack.Sim.runOpcode_GREATERTHAN_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .opcode "OP_GREATERTHAN"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a > b)))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1)]
      "OP_GREATERTHAN" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .opcode "OP_GREATERTHAN"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .opcode "OP_GREATERTHANOREQUAL", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (0, d ≥ 3). -/
private theorem runOps_roll_ge_pushTrue_of_agreesTagged_d0_dge3
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .opcode "OP_GREATERTHANOREQUAL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_roll_post_state_d0_dge3 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_GREATERTHANOREQUAL" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≥ b)))) :=
    Stack.Sim.runOpcode_GREATERTHANOREQUAL_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .opcode "OP_GREATERTHANOREQUAL"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≥ b)))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1)]
      "OP_GREATERTHANOREQUAL" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .opcode "OP_GREATERTHANOREQUAL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .opcode "OP_NUMEQUAL", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (0, d ≥ 3). -/
private theorem runOps_roll_eq_pushTrue_of_agreesTagged_d0_dge3
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .opcode "OP_NUMEQUAL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_roll_post_state_d0_dge3 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_NUMEQUAL" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a = b)))) :=
    Stack.Sim.runOpcode_NUMEQUAL_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .opcode "OP_NUMEQUAL"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a = b)))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1)]
      "OP_NUMEQUAL" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .opcode "OP_NUMEQUAL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Issue #116: `[.roll d, OP_NUMEQUAL, OP_NOT, .push true]` success (d0_dge3). -/
private theorem runOps_roll_neqTail_pushTrue_of_agreesTagged_d0_dge3
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .opcode "OP_NUMEQUAL", .opcode "OP_NOT",
         .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_roll_post_state_d0_dge3 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_NUMEQUAL" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a = b)))) :=
    Stack.Sim.runOpcode_NUMEQUAL_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .opcode "OP_NUMEQUAL"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a = b)))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1)]
      "OP_NUMEQUAL" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .opcode "OP_NUMEQUAL"]
            ++ [.opcode "OP_NOT", .push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append, hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Stack.Eval.runOpcode,
    Except.toOption, Stack.Eval.StackState.pop?, Stack.Eval.asBool?,
    Stack.Eval.StackState.push]

/-- Runtime success of `[.roll d, .opcode "OP_NUMNOTEQUAL", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (0, d ≥ 3). -/
private theorem runOps_roll_neq_pushTrue_of_agreesTagged_d0_dge3
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .opcode "OP_NUMNOTEQUAL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_roll_post_state_d0_dge3 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_NUMNOTEQUAL" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≠ b)))) :=
    Stack.Sim.runOpcode_NUMNOTEQUAL_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .opcode "OP_NUMNOTEQUAL"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≠ b)))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1)]
      "OP_NUMNOTEQUAL" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .opcode "OP_NUMNOTEQUAL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .opcode "OP_BOOLAND", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (0, d ≥ 3). -/
private theorem runOps_roll_and_pushTrue_of_agreesTagged_d0_dge3
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .opcode "OP_BOOLAND", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_roll_post_state_d0_dge3 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_BOOLAND" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≠ 0 ∧ b ≠ 0)))) :=
    Stack.Sim.runOpcode_BOOLAND_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .opcode "OP_BOOLAND"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≠ 0 ∧ b ≠ 0)))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1)]
      "OP_BOOLAND" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .opcode "OP_BOOLAND"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .opcode "OP_BOOLOR", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (0, d ≥ 3). -/
private theorem runOps_roll_or_pushTrue_of_agreesTagged_d0_dge3
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .opcode "OP_BOOLOR", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_roll_post_state_d0_dge3 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_BOOLOR" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≠ 0 ∨ b ≠ 0)))) :=
    Stack.Sim.runOpcode_BOOLOR_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .opcode "OP_BOOLOR"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBool (decide (a ≠ 0 ∨ b ≠ 0)))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1)]
      "OP_BOOLOR" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .opcode "OP_BOOLOR"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .opcode "OP_LSHIFT", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (0, d ≥ 3). -/
private theorem runOps_roll_shl_pushTrue_of_agreesTagged_d0_dge3
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .opcode "OP_LSHIFT", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_roll_post_state_d0_dge3 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_LSHIFT" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat))) :=
    Stack.Sim.runOpcode_LSHIFT_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .opcode "OP_LSHIFT"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1)]
      "OP_LSHIFT" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .opcode "OP_LSHIFT"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.roll d, .opcode "OP_RSHIFT", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (0, d ≥ 3). -/
private theorem runOps_roll_shr_pushTrue_of_agreesTagged_d0_dge3
    (n1 n2 : String) (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.roll (midTags.length + 1), .opcode "OP_RSHIFT", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨midTail, hLoad⟩ :=
    runOps_roll_post_state_d0_dge3 n1 n2 midTags tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkLoad : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: midTail}
  have hStkLoad : stkLoad.stack = .vBigint b :: .vBigint a :: midTail := rfl
  have hOp :
      Stack.Eval.runOpcode "OP_RSHIFT" stkLoad
        = .ok ({stkLoad with stack := midTail}.push (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat))) :=
    Stack.Sim.runOpcode_RSHIFT_intInt stkLoad a b midTail hStkLoad
  have hChain :
      Stack.Eval.runOps [.roll (midTags.length + 1), .opcode "OP_RSHIFT"] initialStack
        = .ok ({stkLoad with stack := midTail}.push (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat))) :=
    runOps_loadThenOpcode_unconditional [.roll (midTags.length + 1)]
      "OP_RSHIFT" initialStack stkLoad _ hLoad hOp
  show (Stack.Eval.runOps
          ([.roll (midTags.length + 1), .opcode "OP_RSHIFT"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-! ### Method-level wrappers at depth pair (0, d ≥ 3) for the remaining binops -/

/-- **Method-level runtime-success wrapper for `-` at depth pair
(0, d ≥ 3) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinSub_d0_dge3_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0_dge3 m "-" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "-" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "-" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "-" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "-" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "-" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("-" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0_dge3
        methods props m "-" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .opcode "OP_SUB", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_roll_sub_pushTrue_of_agreesTagged_d0_dge3 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `*` at depth pair
(0, d ≥ 3) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinMul_d0_dge3_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0_dge3 m "*" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "*" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "*" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "*" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "*" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "*" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("*" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0_dge3
        methods props m "*" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .opcode "OP_MUL", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_roll_mul_pushTrue_of_agreesTagged_d0_dge3 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `/` at depth pair
(0, d ≥ 3) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinDiv_d0_dge3_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0_dge3 m "/" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (hNonzero : b ≠ 0) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "/" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "/" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "/" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "/" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "/" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("/" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0_dge3
        methods props m "/" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .opcode "OP_DIV", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_roll_div_pushTrue_of_agreesTagged_d0_dge3 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR hNonzero

/-- **Method-level runtime-success wrapper for `%` at depth pair
(0, d ≥ 3) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinMod_d0_dge3_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0_dge3 m "%" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (hNonzero : b ≠ 0) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "%" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "%" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "%" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "%" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "%" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("%" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0_dge3
        methods props m "%" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .opcode "OP_MOD", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_roll_mod_pushTrue_of_agreesTagged_d0_dge3 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR hNonzero

/-- **Method-level runtime-success wrapper for `<` at depth pair
(0, d ≥ 3) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinLt_d0_dge3_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0_dge3 m "<" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "<" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "<" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "<" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "<" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "<" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("<" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0_dge3
        methods props m "<" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .opcode "OP_LESSTHAN", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_roll_lt_pushTrue_of_agreesTagged_d0_dge3 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `<=` at depth pair
(0, d ≥ 3) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinLe_d0_dge3_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0_dge3 m "<=" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "<=" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "<=" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "<=" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "<=" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "<=" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("<=" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0_dge3
        methods props m "<=" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .opcode "OP_LESSTHANOREQUAL", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_roll_le_pushTrue_of_agreesTagged_d0_dge3 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `>` at depth pair
(0, d ≥ 3) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinGt_d0_dge3_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0_dge3 m ">" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp ">" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap ">" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap ">" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap ">" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap ">" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : (">" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0_dge3
        methods props m ">" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .opcode "OP_GREATERTHAN", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_roll_gt_pushTrue_of_agreesTagged_d0_dge3 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `>=` at depth pair
(0, d ≥ 3) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinGe_d0_dge3_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0_dge3 m ">=" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp ">=" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap ">=" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap ">=" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap ">=" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap ">=" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : (">=" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0_dge3
        methods props m ">=" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .opcode "OP_GREATERTHANOREQUAL", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_roll_ge_pushTrue_of_agreesTagged_d0_dge3 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `===` at depth pair
(0, d ≥ 3) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinEq_d0_dge3_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0_dge3 m "===" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hRtNotBytes : rt ≠ some "bytes")
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "===" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "===" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "===" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "===" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "===" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("===" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0_dge3
        methods props m "===" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hOpcode : Stack.Lower.binopOpcode "===" rt = "OP_NUMEQUAL" := by
    unfold Stack.Lower.binopOpcode
    cases hRt : rt with
    | none => rfl
    | some s =>
        by_cases hBytes : s = "bytes"
        · exact absurd (by rw [hRt, hBytes]) hRtNotBytes
        · simp [hBytes]
  rw [hOpcode]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .opcode "OP_NUMEQUAL", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_roll_eq_pushTrue_of_agreesTagged_d0_dge3 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `!==` at depth pair
(0, d ≥ 3) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinNeq_d0_dge3_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0_dge3 m "!==" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hRtNotBytes : rt ≠ some "bytes")
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "!==" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "!==" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "!==" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "!==" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "!==" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  -- Issue #116: `!==` lowers to the 2-opcode tail `[OP_NUMEQUAL, OP_NOT]`.
  rw [lowerMethodUserRawOps_singletonBinNeqWithCap_d0_dge3
        methods props m "!==" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap rfl]
  have hOpcode : Stack.Lower.binopOpcode "!==" rt = "OP_NUMEQUAL" := by
    unfold Stack.Lower.binopOpcode
    cases hRt : rt with
    | none => rfl
    | some s =>
        by_cases hBytes : s = "bytes"
        · exact absurd (by rw [hRt, hBytes]) hRtNotBytes
        · simp [hBytes]
  rw [hOpcode]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .opcode "OP_NUMEQUAL", .opcode "OP_NOT",
           .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_roll_neqTail_pushTrue_of_agreesTagged_d0_dge3 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `&&` at depth pair
(0, d ≥ 3) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinAnd_d0_dge3_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0_dge3 m "&&" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "&&" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "&&" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "&&" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "&&" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "&&" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("&&" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0_dge3
        methods props m "&&" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .opcode "OP_BOOLAND", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_roll_and_pushTrue_of_agreesTagged_d0_dge3 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `||` at depth pair
(0, d ≥ 3) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinOr_d0_dge3_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0_dge3 m "||" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "||" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "||" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "||" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "||" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "||" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("||" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0_dge3
        methods props m "||" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .opcode "OP_BOOLOR", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_roll_or_pushTrue_of_agreesTagged_d0_dge3 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `<<` at depth pair
(0, d ≥ 3) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinShl_d0_dge3_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0_dge3 m "<<" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp "<<" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap "<<" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap "<<" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap "<<" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap "<<" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : ("<<" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0_dge3
        methods props m "<<" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .opcode "OP_LSHIFT", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_roll_shl_pushTrue_of_agreesTagged_d0_dge3 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `>>` at depth pair
(0, d ≥ 3) consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinShr_d0_dge3_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 m1 m2 bn bcap : String) (midsRest tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (midTags : TaggedStackMap) (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0_dge3 m ">>" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap)
    (hMidLen : midTags.length = midsRest.length + 2)
    (hAgrees : agreesTagged
      ((n1, .param) :: midTags ++ (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  have hBody : m.body = [⟨bn, .binOp ">>" n1 n2 rt, src⟩,
                          ⟨bcap, .loadConst (.bool true), srcCap⟩] := hCap.1
  have hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false := by
    rw [hBody]
    exact bindingsUseCheckPreimage_singletonBinOpWithCap ">>" bn bcap n1 n2 rt src srcCap
  have hNoCode : Stack.Lower.bindingsUseCodePart m.body = false := by
    rw [hBody]
    exact bindingsUseCodePart_singletonBinOpWithCap ">>" bn bcap n1 n2 rt src srcCap
  have hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false := by
    rw [hBody]
    exact bodyEndsInAssert_singletonBinOpWithCap ">>" bn bcap n1 n2 rt src srcCap
  have hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false := by
    rw [hBody]
    exact bindingsUseDeserializeState_singletonBinOpWithCap ">>" bn bcap n1 n2 rt src srcCap
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  have hNotNeqBytes : (">>" == "!==") = false := by
    simp
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0_dge3
        methods props m ">>" n1 n2 m1 m2 bn bcap midsRest tail rt src srcCap hCap hNotNeqBytes]
  have hDepthEq : midsRest.length + 3 = midTags.length + 1 := by omega
  rw [hDepthEq]
  show (Stack.Eval.runOps
          [.roll (midTags.length + 1), .opcode "OP_RSHIFT", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_roll_shr_pushTrue_of_agreesTagged_d0_dge3 n1 n2 midTags tsm_rest
    anfSt initialStack a b hAgrees hLookupL hLookupR

/-! ### Wave 14 — non-vacuity smoke tests (consumability proofs)

The depth-`d` runtime helpers above must not be vacuously true. Each
smoke test below builds a CONCRETE `agreesTagged` witness at `d = 3`
(`midTags = [(m1,.param), (m2,.param)]`) over a real `State` / runtime
stack, discharges the helper's hypotheses, and shows the helper's
post-load conclusion goes through end-to-end with `n1 ↦ a`, `n2 ↦ b`. If
a smoke test failed to compile, the corresponding runtime helper would
carry contradictory hypotheses and be inconsumable. -/

/-- Concrete d=3 model: params `n2`(0) `m1`(1) `m2`(2) `n1`(3); the
runtime stack carries the matching values (`b = 7` on top, `a = 5` at
depth 3). -/
private theorem _smoke_agrees_dge3_d0 :
    agreesTagged
      (("n2", .param) :: [("m1", .param), ("m2", .param)] ++ ("n1", .param) :: [])
      ({ (default : State) with
          params := [("n2", .vBigint 7), ("m1", .vBigint 0),
                     ("m2", .vBigint 0), ("n1", .vBigint 5)] })
      ({ (default : StackState) with
          stack := [.vBigint 7, .vBigint 0, .vBigint 0, .vBigint 5] }) := by
  refine ⟨?_, rfl, rfl⟩
  unfold taggedStackAligned lookupAnfByKind State.lookupParam
  refine ⟨rfl, ?_⟩
  unfold taggedStackAligned lookupAnfByKind State.lookupParam
  refine ⟨rfl, ?_⟩
  unfold taggedStackAligned lookupAnfByKind State.lookupParam
  refine ⟨rfl, ?_⟩
  unfold taggedStackAligned lookupAnfByKind State.lookupParam
  exact ⟨rfl, trivial⟩

/-- Non-vacuity for `runOps_rollSwap_post_state_dge3_d0`: the helper fires
on the concrete `d = 3` model, yielding the `b :: a :: midTail` post-load
shape (`b = 7`, `a = 5`). -/
private theorem _smoke_postState_dge3_d0 :
    ∃ midTail,
      Stack.Eval.runOps
        [.roll (([("m1", SlotKind.param), ("m2", .param)] : TaggedStackMap).length + 1),
         .swap]
        ({ (default : StackState) with
            stack := [.vBigint 7, .vBigint 0, .vBigint 0, .vBigint 5] })
        = .ok ({ ({ (default : StackState) with
                    stack := [.vBigint 7, .vBigint 0, .vBigint 0, .vBigint 5] })
                  with stack := .vBigint 7 :: .vBigint 5 :: midTail }) :=
  runOps_rollSwap_post_state_dge3_d0 "n1" "n2" [("m1", .param), ("m2", .param)] []
    ({ (default : State) with
        params := [("n2", .vBigint 7), ("m1", .vBigint 0),
                   ("m2", .vBigint 0), ("n1", .vBigint 5)] })
    ({ (default : StackState) with
        stack := [.vBigint 7, .vBigint 0, .vBigint 0, .vBigint 5] })
    5 7 _smoke_agrees_dge3_d0 rfl rfl

/-- Concrete d=3 model for the (0, d) pair: params `n1`(0) `m1`(1)
`m2`(2) `n2`(3); the runtime stack carries the matching values (`a = 5`
on top, `b = 7` at depth 3). -/
private theorem _smoke_agrees_d0_dge3 :
    agreesTagged
      (("n1", .param) :: [("m1", .param), ("m2", .param)] ++ ("n2", .param) :: [])
      ({ (default : State) with
          params := [("n1", .vBigint 5), ("m1", .vBigint 0),
                     ("m2", .vBigint 0), ("n2", .vBigint 7)] })
      ({ (default : StackState) with
          stack := [.vBigint 5, .vBigint 0, .vBigint 0, .vBigint 7] }) := by
  refine ⟨?_, rfl, rfl⟩
  unfold taggedStackAligned lookupAnfByKind State.lookupParam
  refine ⟨rfl, ?_⟩
  unfold taggedStackAligned lookupAnfByKind State.lookupParam
  refine ⟨rfl, ?_⟩
  unfold taggedStackAligned lookupAnfByKind State.lookupParam
  refine ⟨rfl, ?_⟩
  unfold taggedStackAligned lookupAnfByKind State.lookupParam
  exact ⟨rfl, trivial⟩

/-- Non-vacuity for `runOps_roll_post_state_d0_dge3`: the helper fires on
the concrete `d = 3` model, yielding the `b :: a :: midTail` post-load
shape (`b = 7`, `a = 5`). -/
private theorem _smoke_postState_d0_dge3 :
    ∃ midTail,
      Stack.Eval.runOps
        [.roll (([("m1", SlotKind.param), ("m2", .param)] : TaggedStackMap).length + 1)]
        ({ (default : StackState) with
            stack := [.vBigint 5, .vBigint 0, .vBigint 0, .vBigint 7] })
        = .ok ({ ({ (default : StackState) with
                    stack := [.vBigint 5, .vBigint 0, .vBigint 0, .vBigint 7] })
                  with stack := .vBigint 7 :: .vBigint 5 :: midTail }) :=
  runOps_roll_post_state_d0_dge3 "n1" "n2" [("m1", .param), ("m2", .param)] []
    ({ (default : State) with
        params := [("n1", .vBigint 5), ("m1", .vBigint 0),
                   ("m2", .vBigint 0), ("n2", .vBigint 7)] })
    ({ (default : StackState) with
        stack := [.vBigint 5, .vBigint 0, .vBigint 0, .vBigint 7] })
    5 7 _smoke_agrees_d0_dge3 rfl rfl


end Agrees
end RunarVerification.Stack
