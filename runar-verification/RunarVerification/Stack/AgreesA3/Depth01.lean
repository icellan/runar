import RunarVerification.Stack.AgreesA3.Depth10

namespace RunarVerification.Stack
namespace Agrees

open RunarVerification.ANF
open RunarVerification.ANF.Eval (State)
open RunarVerification.Stack.Eval (StackState runOps)
open RunarVerification.Stack.Lower (StackMap bodyEndsInAssert bindingsUseCheckPreimage
                  bindingsUseCodePart bindingsUseDeserializeState)
open RunarVerification.Script

/-! ## Wave 12 — A3 binOp wrappers at depth pair (0, 1) consume mode

Wave 10 landed 15 method-level wrappers (Add/Sub/Mul/Div/Mod/Lt/Le/Gt/Ge/Eq/
Neq/And/Or/Shl/Shr) at depth pair (1, 0): params reversed `n2 :: n1 :: tail`,
lowerer emits `[.swap, .swap, .opcode opcode, .push (.bool true)]`.

This wave covers the mirror depth pair (0, 1): params reversed
`n1 :: n2 :: tail` (left at depth 0, right at depth 1), lowerer emits
`[.swap, .opcode opcode, .push (.bool true)]`. The single swap brings the right
operand to the top, after which the opcode sees `b=n2V` on top and `a=n1V` at
depth 1 — exactly the operand ordering `runOpcode_*_intInt` expects.

### History — wave-11 substrate defects, resolved in wave-11b/12/13

The original wave-11 substrates `stageC_simpleStep_binOp_d0d1_consume_core`,
`stageC_simpleStep_binOp_dge2_d0_consume_core`, and
`stageC_simpleStep_binOp_d0_dge2_consume_core` shipped with signature defects:

* `d0d1`: `hOpcode` was universally quantified over `stkPost` constrained only
  by metadata-equality and `stkPost.stack.tail.tail = stkSt.stack.tail.tail`,
  leaving the top two values of `stkPost.stack` arbitrary. For real opcodes
  the substrate's conclusion was then unprovable by any honest caller.

* `dge2_d0` and `d0_dge2`: the substrate's claimed post-state used a net `-2`
  element delta (`(eraseIdx d).tail.tail.push out`), whereas the actual
  runtime of `[.rot, .swap, .opcode]` (dge2_d0, d=2) / `[.rot, .opcode]`
  (d0_dge2, d=2) is a net `-1` delta — the stepped-over depth-1 element is
  preserved at runtime but was erased by the post-state.

These have since been fixed. Wave-12's `d0d1` wrappers (below) bypass the
`d0d1` substrate and prove runtime success directly via `runOps_append` +
`runOpcode_*_intInt`. Wave-11b corrected the `dge2_d0` / `d0_dge2` substrates
to the net `-1` post-state `(eraseIdx d).tail.push out` and added smoke tests
demonstrating consumability at d=2; wave-13 (end of this file) lands the
30 `dge2_d0` / `d0_dge2` binop wrappers (15 binops × 2 depth pairs) on top of
those corrected substrates, via per-pair lowerer reductions
(`lowerMethodUserRawOps_singletonBinOpWithCap_{dge2_d0,d0_dge2}`) plus direct
`[.rot(, .swap)]`-post-load runtime helpers. The wave-13 wrappers cover the
`d = 2` (`.rot`) instances; the `d ≥ 3` (`.roll d`) instances remain pending
the generic-`d` lowerer/runtime induction lemmas (see the wave-13 section
header for details).
-/

/-! ### Cap predicate at depth pair (0, 1) -/

/-- Generic composite body shape for a single `binOp opName n1 n2 rt`
binding at depth pair (0, 1) followed by the sentinel-true cap. Differs
from `singletonBinOpWithCap` only in `hRev`: params reversed is
`n1 :: n2 :: tail` rather than `n2 :: n1 :: tail`. -/
def singletonBinOpWithCap_d0d1 (m : ANFMethod)
    (opName : String) (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  m.body = [⟨bn, .binOp opName n1 n2 rt, src⟩,
            ⟨bcap, .loadConst (.bool true), srcCap⟩] ∧
  (m.params.map (fun p => some p.name)).reverse = some n1 :: some n2 :: tail ∧
  n1 ≠ n2 ∧ bn ≠ bcap ∧ bcap ≠ n1 ∧ bcap ≠ n2

/-! ### Lowering of `singletonBinOpWithCap_d0d1`:
   `[.swap, .opcode (binopOpcode opName rt), .push (.bool true)]`

Mirrors `lowerMethodUserRawOps_singletonBinOpWithCap`. The body's
`computeLastUses` reduction is unchanged (depends only on body, not on
params); only the two `loadRefLive` reductions differ — the first load
sees `n1` at depth 0 (no-op, sm unchanged) and the second sees `n2`
at depth 1 (swap). -/

set_option maxHeartbeats 4000000 in
set_option linter.unusedSimpArgs false in
private theorem lowerMethodUserRawOps_singletonBinOpWithCap_d0d1
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (m : ANFMethod) (opName : String)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (hCap : singletonBinOpWithCap_d0d1 m opName n1 n2 bn bcap tail rt src srcCap)
    (hNotNeqBytes : (opName == "!==") = false) :
    lowerMethodUserRawOps progMethods props m
      = [.swap, .opcode (Stack.Lower.binopOpcode opName rt),
         .push (.bool true)] := by
  obtain ⟨hBody, hRev, hne, _hBnCap, _hBcapN1, _hBcapN2⟩ := hCap
  unfold lowerMethodUserRawOps
  rw [hBody, hRev]
  rw [computeLastUses_singletonBinOpWithCap opName bn bcap n1 n2 rt src srcCap hne]
  rw [collectConstInts_singletonBinOpWithCap opName bn bcap n1 n2 rt src srcCap]
  -- Depth-0 lookup of n1 in [n1, n2, ...tail] is some 0.
  have hFind1 : (some n1 :: some n2 :: tail).findIdx? (· == some n1) = some 0 := by
    unfold List.findIdx?
    simp [List.findIdx?.go]
  -- Depth-1 lookup of n2 in [n1, n2, ...tail] (sm unchanged after the
  -- depth-0 consume) is some 1.
  have hFind2 : (some n1 :: some n2 :: tail).findIdx? (· == some n2) = some 1 := by
    have hne1 : (n1 == n2) = false := by
      have h : n1 ≠ n2 := hne
      simp [beq_iff_eq, h]
    unfold List.findIdx?
    simp [List.findIdx?.go, hne1]
  -- Load n1 at depth 0, consume — bringToTop returns ([], sm) unchanged.
  have hLoadN1 :
      Stack.Lower.loadRefLive (n1 :: n2 :: tail) n1 0 [(n2, 0), (n1, 0)] []
        = ([], some n1 :: some n2 :: tail) := by
    unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop
    rw [listContains_nil_local n1, isLastUse_two_first n1 n2 hne]
    simp only [Bool.not_false, Bool.true_and]
    unfold Stack.Lower.StackMap.depth?
    rw [hFind1]
    simp
  -- Load n2 at depth 1 of the unchanged sm, consume — bringToTop emits .swap.
  have hLoadN2 :
      Stack.Lower.loadRefLive (n1 :: n2 :: tail) n2 0 [(n2, 0), (n1, 0)] []
        = ([.swap], some n2 :: some n1 :: tail) := by
    unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop
    rw [listContains_nil_local n2, isLastUse_two_second n1 n2]
    simp only [Bool.not_false, Bool.true_and]
    unfold Stack.Lower.StackMap.depth?
    rw [hFind2]
    simp
  -- Step 1: unfold lowerBindingsP cons on the binOp head.
  unfold Stack.Lower.lowerBindingsP
  -- Step 2: reduce the binOp arm of lowerValueP. Use the two precomputed
  -- loadRefLive equalities to discharge both operand loads.
  unfold Stack.Lower.lowerValueP
  -- Bridge the operand-gated loads (PRs #62/#67/#68) back to `loadRefLive`:
  -- the two operands are distinct, so `operandConsume` reduces to the old form.
  have hOperandL : ∀ sm : Stack.Lower.StackMap,
      Stack.Lower.loadRefOperand sm n1 [n1, n2] 0 [(n2, 0), (n1, 0)] []
        = Stack.Lower.loadRefLive sm n1 0 [(n2, 0), (n1, 0)] [] :=
    fun sm => Stack.Lower.loadRefOperand_pair_left sm n1 n2 0 [(n2, 0), (n1, 0)] [] hne
  have hOperandR : ∀ sm : Stack.Lower.StackMap,
      Stack.Lower.loadRefOperand sm n2 [n1, n2] 0 [(n2, 0), (n1, 0)] []
        = Stack.Lower.loadRefLive sm n2 0 [(n2, 0), (n1, 0)] [] :=
    fun sm => Stack.Lower.loadRefOperand_pair_right sm n1 n2 0 [(n2, 0), (n1, 0)] [] hne
  simp only [hOperandL, hOperandR]
  rw [hLoadN1]
  simp only [hLoadN2]
  -- Discharge the `op == "!==" && rt == some "bytes"` guard.
  rw [hNotNeqBytes]
  -- After `rw [hNotNeqBytes]`, the if-guard is `false = true`. Reduce.
  simp only [Bool.false_eq_true, if_false, reduceIte]
  unfold Stack.Lower.StackMap.popN
  -- Continue with the cap binding.
  unfold Stack.Lower.lowerBindingsP
  unfold Stack.Lower.lowerValueP Stack.Lower.emitConst
  -- Tail of lowerBindingsP on [] reduces to ([], _).
  simp [Stack.Lower.lowerBindingsP, Stack.Lower.StackMap.push]

-- Issue #116: `!==` peer of `lowerMethodUserRawOps_singletonBinOpWithCap_d0d1`
-- (appends trailing `OP_NOT`; if-guard picks THEN).
set_option maxHeartbeats 4000000 in
set_option linter.unusedSimpArgs false in
private theorem lowerMethodUserRawOps_singletonBinNeqWithCap_d0d1
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (m : ANFMethod) (opName : String)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (hCap : singletonBinOpWithCap_d0d1 m opName n1 n2 bn bcap tail rt src srcCap)
    (hIsNeq : opName = "!==") :
    lowerMethodUserRawOps progMethods props m
      = [.swap, .opcode (Stack.Lower.binopOpcode opName rt),
         .opcode "OP_NOT", .push (.bool true)] := by
  obtain ⟨hBody, hRev, hne, _hBnCap, _hBcapN1, _hBcapN2⟩ := hCap
  unfold lowerMethodUserRawOps
  rw [hBody, hRev]
  rw [computeLastUses_singletonBinOpWithCap opName bn bcap n1 n2 rt src srcCap hne]
  rw [collectConstInts_singletonBinOpWithCap opName bn bcap n1 n2 rt src srcCap]
  have hFind1 : (some n1 :: some n2 :: tail).findIdx? (· == some n1) = some 0 := by
    unfold List.findIdx?
    simp [List.findIdx?.go]
  have hFind2 : (some n1 :: some n2 :: tail).findIdx? (· == some n2) = some 1 := by
    have hne1 : (n1 == n2) = false := by
      have h : n1 ≠ n2 := hne
      simp [beq_iff_eq, h]
    unfold List.findIdx?
    simp [List.findIdx?.go, hne1]
  have hLoadN1 :
      Stack.Lower.loadRefLive (n1 :: n2 :: tail) n1 0 [(n2, 0), (n1, 0)] []
        = ([], some n1 :: some n2 :: tail) := by
    unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop
    rw [listContains_nil_local n1, isLastUse_two_first n1 n2 hne]
    simp only [Bool.not_false, Bool.true_and]
    unfold Stack.Lower.StackMap.depth?
    rw [hFind1]
    simp
  have hLoadN2 :
      Stack.Lower.loadRefLive (n1 :: n2 :: tail) n2 0 [(n2, 0), (n1, 0)] []
        = ([.swap], some n2 :: some n1 :: tail) := by
    unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop
    rw [listContains_nil_local n2, isLastUse_two_second n1 n2]
    simp only [Bool.not_false, Bool.true_and]
    unfold Stack.Lower.StackMap.depth?
    rw [hFind2]
    simp
  unfold Stack.Lower.lowerBindingsP
  unfold Stack.Lower.lowerValueP
  have hOperandL : ∀ sm : Stack.Lower.StackMap,
      Stack.Lower.loadRefOperand sm n1 [n1, n2] 0 [(n2, 0), (n1, 0)] []
        = Stack.Lower.loadRefLive sm n1 0 [(n2, 0), (n1, 0)] [] :=
    fun sm => Stack.Lower.loadRefOperand_pair_left sm n1 n2 0 [(n2, 0), (n1, 0)] [] hne
  have hOperandR : ∀ sm : Stack.Lower.StackMap,
      Stack.Lower.loadRefOperand sm n2 [n1, n2] 0 [(n2, 0), (n1, 0)] []
        = Stack.Lower.loadRefLive sm n2 0 [(n2, 0), (n1, 0)] [] :=
    fun sm => Stack.Lower.loadRefOperand_pair_right sm n1 n2 0 [(n2, 0), (n1, 0)] [] hne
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

/-! ### Two-value top-of-stack extraction at depth pair (0, 1)

For binOp at depth pair (0, 1) we need both operand values as `.vBigint`
on top of the runtime stack. The lookups `(n1, .param) ↦ some (.vBigint a)`
and `(n2, .param) ↦ some (.vBigint b)` plus `agreesTagged` over the
prefix `[(n1, .param), (n2, .param)]` give us the two-value shape
`.vBigint a :: .vBigint b :: rest`. -/

private theorem initialStack_top_two_vBigint_of_agreesTagged_d0d1
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    ∃ rest, initialStack.stack = .vBigint a :: .vBigint b :: rest := by
  have hAlign :
      taggedStackAligned ((n1, .param) :: (n2, .param) :: tsm_rest)
                         anfSt initialStack.stack := hAgrees.1
  match hCases : initialStack.stack with
  | [] =>
      rw [hCases] at hAlign
      simp [taggedStackAligned] at hAlign
  | [_] =>
      rw [hCases] at hAlign
      unfold taggedStackAligned at hAlign
      obtain ⟨_, hTail⟩ := hAlign
      simp [taggedStackAligned] at hTail
  | topV :: midV :: rest =>
      rw [hCases] at hAlign
      unfold taggedStackAligned at hAlign
      obtain ⟨hHeadTop, hRestAlign⟩ := hAlign
      unfold taggedStackAligned at hRestAlign
      obtain ⟨hHeadMid, _⟩ := hRestAlign
      have hHeadTop' : anfSt.lookupParam n1 = some topV := hHeadTop
      have hHeadMid' : anfSt.lookupParam n2 = some midV := hHeadMid
      have hTopEq : topV = .vBigint a := by
        have hCombined : some topV = some (.vBigint a) := hHeadTop'.symm.trans hLookupL
        exact Option.some.inj hCombined
      have hMidEq : midV = .vBigint b := by
        have hCombined : some midV = some (.vBigint b) := hHeadMid'.symm.trans hLookupR
        exact Option.some.inj hCombined
      exact ⟨rest, by rw [hTopEq, hMidEq]⟩

/-! ### Single-swap post-state helper at depth pair (0, 1)

After `.swap` on `initialStack` with stack `.vBigint a :: .vBigint b :: rest`,
the runtime state is `{initialStack with stack := .vBigint b :: .vBigint a :: rest}`.
This is the canonical post-load state for the depth-pair (0, 1) opcode. -/

private theorem runOps_swap_post_state_d0d1
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    ∃ rest,
      initialStack.stack = .vBigint a :: .vBigint b :: rest ∧
      Stack.Eval.runOps [.swap] initialStack
        = .ok ({initialStack with
                 stack := .vBigint b :: .vBigint a :: rest}) := by
  obtain ⟨rest, hStk⟩ :=
    initialStack_top_two_vBigint_of_agreesTagged_d0d1 n1 n2 tsm_rest anfSt
      initialStack a b hAgrees hLookupL hLookupR
  refine ⟨rest, hStk, ?_⟩
  show Stack.Eval.runOps (.swap :: []) initialStack = _
  unfold Stack.Eval.runOps
  have hStep :
      Stack.Eval.stepNonIf .swap initialStack
        = Stack.Eval.applySwap initialStack := rfl
  rw [hStep]
  unfold Stack.Eval.applySwap
  rw [hStk]
  simp [Stack.Sim.run_empty]

/-! ### Per-kind 3-op runtime-success helpers at depth pair (0, 1)

Each helper mirrors `runOps_swap_swap_<op>_pushTrue_of_agreesTagged` from
the d1d0 wave. The lowered prefix is `[.swap, .opcode, .push true]`
instead of `[.swap, .swap, .opcode, .push true]`; the single swap is *not*
an identity, so we use `runOps_swap_post_state_d0d1` to expose the
post-swap runtime stack `.vBigint b :: .vBigint a :: rest`, then apply
the matching `runOpcode_*_intInt` simulation lemma.

Wave 11's `stageC_simpleStep_binOp_d0d1_consume_core` substrate is NOT
used: its `hOpcode` premise universally quantifies over `stkPost` whose
top two values are unconstrained Value's (only metadata equality and
`stack.tail.tail` agreement are enforced), and integer opcodes return
`.error` on non-`.vBigint` operands, so no caller can discharge that
universal `hOpcode` honestly. -/

/-- Runtime success of `[.swap, .opcode "OP_ADD", .push (.bool true)]`
under `agreesTagged + two-int lookups` at depth pair (0, 1). -/
private theorem runOps_swap_add_pushTrue_of_agreesTagged_d0d1
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .opcode "OP_ADD", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, _hStk, hSwap⟩ :=
    runOps_swap_post_state_d0d1 n1 n2 tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  -- Compose .swap with the opcode via runOps_loadThenOpcode_unconditional.
  let stkSwap : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: rest}
  have hStkSwap : stkSwap.stack = .vBigint b :: .vBigint a :: rest := rfl
  have hAdd :
      Stack.Eval.runOpcode "OP_ADD" stkSwap
        = .ok ({stkSwap with stack := rest}.push (.vBigint (a + b))) :=
    Stack.Sim.runOpcode_ADD_intInt stkSwap a b rest hStkSwap
  have hChain :
      Stack.Eval.runOps [.swap, .opcode "OP_ADD"] initialStack
        = .ok ({stkSwap with stack := rest}.push (.vBigint (a + b))) :=
    runOps_loadThenOpcode_unconditional [.swap] "OP_ADD" initialStack
      stkSwap _ hSwap hAdd
  -- Append the unconditional `.push`.
  show (Stack.Eval.runOps
          ([.swap, .opcode "OP_ADD"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .opcode "OP_SUB", .push (.bool true)]`. -/
private theorem runOps_swap_sub_pushTrue_of_agreesTagged_d0d1
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .opcode "OP_SUB", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, _hStk, hSwap⟩ :=
    runOps_swap_post_state_d0d1 n1 n2 tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkSwap : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: rest}
  have hStkSwap : stkSwap.stack = .vBigint b :: .vBigint a :: rest := rfl
  have hSub :
      Stack.Eval.runOpcode "OP_SUB" stkSwap
        = .ok ({stkSwap with stack := rest}.push (.vBigint (a - b))) :=
    Stack.Sim.runOpcode_SUB_intInt stkSwap a b rest hStkSwap
  have hChain :
      Stack.Eval.runOps [.swap, .opcode "OP_SUB"] initialStack
        = .ok ({stkSwap with stack := rest}.push (.vBigint (a - b))) :=
    runOps_loadThenOpcode_unconditional [.swap] "OP_SUB" initialStack
      stkSwap _ hSwap hSub
  show (Stack.Eval.runOps
          ([.swap, .opcode "OP_SUB"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .opcode "OP_MUL", .push (.bool true)]`. -/
private theorem runOps_swap_mul_pushTrue_of_agreesTagged_d0d1
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .opcode "OP_MUL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, _hStk, hSwap⟩ :=
    runOps_swap_post_state_d0d1 n1 n2 tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkSwap : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: rest}
  have hStkSwap : stkSwap.stack = .vBigint b :: .vBigint a :: rest := rfl
  have hMul :
      Stack.Eval.runOpcode "OP_MUL" stkSwap
        = .ok ({stkSwap with stack := rest}.push (.vBigint (a * b))) :=
    Stack.Sim.runOpcode_MUL_intInt stkSwap a b rest hStkSwap
  have hChain :
      Stack.Eval.runOps [.swap, .opcode "OP_MUL"] initialStack
        = .ok ({stkSwap with stack := rest}.push (.vBigint (a * b))) :=
    runOps_loadThenOpcode_unconditional [.swap] "OP_MUL" initialStack
      stkSwap _ hSwap hMul
  show (Stack.Eval.runOps
          ([.swap, .opcode "OP_MUL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .opcode "OP_DIV", .push (.bool true)]` —
requires `b ≠ 0`. -/
private theorem runOps_swap_div_pushTrue_of_agreesTagged_d0d1
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (hNonzero : b ≠ 0) :
    (Stack.Eval.runOps
        [.swap, .opcode "OP_DIV", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, _hStk, hSwap⟩ :=
    runOps_swap_post_state_d0d1 n1 n2 tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkSwap : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: rest}
  have hStkSwap : stkSwap.stack = .vBigint b :: .vBigint a :: rest := rfl
  have hDiv :
      Stack.Eval.runOpcode "OP_DIV" stkSwap
        = .ok ({stkSwap with stack := rest}.push (.vBigint (a / b))) :=
    Stack.Sim.runOpcode_DIV_intInt_nonzero stkSwap a b rest hStkSwap hNonzero
  have hChain :
      Stack.Eval.runOps [.swap, .opcode "OP_DIV"] initialStack
        = .ok ({stkSwap with stack := rest}.push (.vBigint (a / b))) :=
    runOps_loadThenOpcode_unconditional [.swap] "OP_DIV" initialStack
      stkSwap _ hSwap hDiv
  show (Stack.Eval.runOps
          ([.swap, .opcode "OP_DIV"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .opcode "OP_MOD", .push (.bool true)]` —
requires `b ≠ 0`. -/
private theorem runOps_swap_mod_pushTrue_of_agreesTagged_d0d1
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (hNonzero : b ≠ 0) :
    (Stack.Eval.runOps
        [.swap, .opcode "OP_MOD", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, _hStk, hSwap⟩ :=
    runOps_swap_post_state_d0d1 n1 n2 tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkSwap : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: rest}
  have hStkSwap : stkSwap.stack = .vBigint b :: .vBigint a :: rest := rfl
  have hMod :
      Stack.Eval.runOpcode "OP_MOD" stkSwap
        = .ok ({stkSwap with stack := rest}.push (.vBigint (a % b))) :=
    Stack.Sim.runOpcode_MOD_intInt_nonzero stkSwap a b rest hStkSwap hNonzero
  have hChain :
      Stack.Eval.runOps [.swap, .opcode "OP_MOD"] initialStack
        = .ok ({stkSwap with stack := rest}.push (.vBigint (a % b))) :=
    runOps_loadThenOpcode_unconditional [.swap] "OP_MOD" initialStack
      stkSwap _ hSwap hMod
  show (Stack.Eval.runOps
          ([.swap, .opcode "OP_MOD"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .opcode "OP_LESSTHAN", .push (.bool true)]`. -/
private theorem runOps_swap_lt_pushTrue_of_agreesTagged_d0d1
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .opcode "OP_LESSTHAN", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, _hStk, hSwap⟩ :=
    runOps_swap_post_state_d0d1 n1 n2 tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkSwap : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: rest}
  have hStkSwap : stkSwap.stack = .vBigint b :: .vBigint a :: rest := rfl
  have hLt :
      Stack.Eval.runOpcode "OP_LESSTHAN" stkSwap
        = .ok ({stkSwap with stack := rest}.push (.vBool (decide (a < b)))) :=
    Stack.Sim.runOpcode_LESSTHAN_intInt stkSwap a b rest hStkSwap
  have hChain :
      Stack.Eval.runOps [.swap, .opcode "OP_LESSTHAN"] initialStack
        = .ok ({stkSwap with stack := rest}.push (.vBool (decide (a < b)))) :=
    runOps_loadThenOpcode_unconditional [.swap] "OP_LESSTHAN" initialStack
      stkSwap _ hSwap hLt
  show (Stack.Eval.runOps
          ([.swap, .opcode "OP_LESSTHAN"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .opcode "OP_LESSTHANOREQUAL", .push (.bool true)]`. -/
private theorem runOps_swap_le_pushTrue_of_agreesTagged_d0d1
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .opcode "OP_LESSTHANOREQUAL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, _hStk, hSwap⟩ :=
    runOps_swap_post_state_d0d1 n1 n2 tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkSwap : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: rest}
  have hStkSwap : stkSwap.stack = .vBigint b :: .vBigint a :: rest := rfl
  have hLe :
      Stack.Eval.runOpcode "OP_LESSTHANOREQUAL" stkSwap
        = .ok ({stkSwap with stack := rest}.push (.vBool (decide (a ≤ b)))) :=
    Stack.Sim.runOpcode_LESSTHANOREQUAL_intInt stkSwap a b rest hStkSwap
  have hChain :
      Stack.Eval.runOps [.swap, .opcode "OP_LESSTHANOREQUAL"] initialStack
        = .ok ({stkSwap with stack := rest}.push (.vBool (decide (a ≤ b)))) :=
    runOps_loadThenOpcode_unconditional [.swap] "OP_LESSTHANOREQUAL" initialStack
      stkSwap _ hSwap hLe
  show (Stack.Eval.runOps
          ([.swap, .opcode "OP_LESSTHANOREQUAL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .opcode "OP_GREATERTHAN", .push (.bool true)]`. -/
private theorem runOps_swap_gt_pushTrue_of_agreesTagged_d0d1
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .opcode "OP_GREATERTHAN", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, _hStk, hSwap⟩ :=
    runOps_swap_post_state_d0d1 n1 n2 tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkSwap : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: rest}
  have hStkSwap : stkSwap.stack = .vBigint b :: .vBigint a :: rest := rfl
  have hGt :
      Stack.Eval.runOpcode "OP_GREATERTHAN" stkSwap
        = .ok ({stkSwap with stack := rest}.push (.vBool (decide (a > b)))) :=
    Stack.Sim.runOpcode_GREATERTHAN_intInt stkSwap a b rest hStkSwap
  have hChain :
      Stack.Eval.runOps [.swap, .opcode "OP_GREATERTHAN"] initialStack
        = .ok ({stkSwap with stack := rest}.push (.vBool (decide (a > b)))) :=
    runOps_loadThenOpcode_unconditional [.swap] "OP_GREATERTHAN" initialStack
      stkSwap _ hSwap hGt
  show (Stack.Eval.runOps
          ([.swap, .opcode "OP_GREATERTHAN"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .opcode "OP_GREATERTHANOREQUAL", .push (.bool true)]`. -/
private theorem runOps_swap_ge_pushTrue_of_agreesTagged_d0d1
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .opcode "OP_GREATERTHANOREQUAL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, _hStk, hSwap⟩ :=
    runOps_swap_post_state_d0d1 n1 n2 tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkSwap : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: rest}
  have hStkSwap : stkSwap.stack = .vBigint b :: .vBigint a :: rest := rfl
  have hGe :
      Stack.Eval.runOpcode "OP_GREATERTHANOREQUAL" stkSwap
        = .ok ({stkSwap with stack := rest}.push (.vBool (decide (a ≥ b)))) :=
    Stack.Sim.runOpcode_GREATERTHANOREQUAL_intInt stkSwap a b rest hStkSwap
  have hChain :
      Stack.Eval.runOps [.swap, .opcode "OP_GREATERTHANOREQUAL"] initialStack
        = .ok ({stkSwap with stack := rest}.push (.vBool (decide (a ≥ b)))) :=
    runOps_loadThenOpcode_unconditional [.swap] "OP_GREATERTHANOREQUAL" initialStack
      stkSwap _ hSwap hGe
  show (Stack.Eval.runOps
          ([.swap, .opcode "OP_GREATERTHANOREQUAL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .opcode "OP_NUMEQUAL", .push (.bool true)]`. -/
private theorem runOps_swap_eq_pushTrue_of_agreesTagged_d0d1
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .opcode "OP_NUMEQUAL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, _hStk, hSwap⟩ :=
    runOps_swap_post_state_d0d1 n1 n2 tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkSwap : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: rest}
  have hStkSwap : stkSwap.stack = .vBigint b :: .vBigint a :: rest := rfl
  have hEq :
      Stack.Eval.runOpcode "OP_NUMEQUAL" stkSwap
        = .ok ({stkSwap with stack := rest}.push (.vBool (decide (a = b)))) :=
    Stack.Sim.runOpcode_NUMEQUAL_intInt stkSwap a b rest hStkSwap
  have hChain :
      Stack.Eval.runOps [.swap, .opcode "OP_NUMEQUAL"] initialStack
        = .ok ({stkSwap with stack := rest}.push (.vBool (decide (a = b)))) :=
    runOps_loadThenOpcode_unconditional [.swap] "OP_NUMEQUAL" initialStack
      stkSwap _ hSwap hEq
  show (Stack.Eval.runOps
          ([.swap, .opcode "OP_NUMEQUAL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Issue #116: `[.swap, OP_NUMEQUAL, OP_NOT, .push true]` runtime success (d0d1). -/
private theorem runOps_swap_neqTail_pushTrue_of_agreesTagged_d0d1
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .opcode "OP_NUMEQUAL", .opcode "OP_NOT", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, _hStk, hSwap⟩ :=
    runOps_swap_post_state_d0d1 n1 n2 tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkSwap : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: rest}
  have hStkSwap : stkSwap.stack = .vBigint b :: .vBigint a :: rest := rfl
  have hEq :
      Stack.Eval.runOpcode "OP_NUMEQUAL" stkSwap
        = .ok ({stkSwap with stack := rest}.push (.vBool (decide (a = b)))) :=
    Stack.Sim.runOpcode_NUMEQUAL_intInt stkSwap a b rest hStkSwap
  have hChain :
      Stack.Eval.runOps [.swap, .opcode "OP_NUMEQUAL"] initialStack
        = .ok ({stkSwap with stack := rest}.push (.vBool (decide (a = b)))) :=
    runOps_loadThenOpcode_unconditional [.swap] "OP_NUMEQUAL" initialStack
      stkSwap _ hSwap hEq
  show (Stack.Eval.runOps
          ([.swap, .opcode "OP_NUMEQUAL"] ++ [.opcode "OP_NOT", .push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append, hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Stack.Eval.runOpcode,
    Except.toOption, Stack.Eval.StackState.pop?, Stack.Eval.asBool?,
    Stack.Eval.StackState.push]

/-- Runtime success of `[.swap, .opcode "OP_NUMNOTEQUAL", .push (.bool true)]`. -/
private theorem runOps_swap_neq_pushTrue_of_agreesTagged_d0d1
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .opcode "OP_NUMNOTEQUAL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, _hStk, hSwap⟩ :=
    runOps_swap_post_state_d0d1 n1 n2 tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkSwap : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: rest}
  have hStkSwap : stkSwap.stack = .vBigint b :: .vBigint a :: rest := rfl
  have hNeq :
      Stack.Eval.runOpcode "OP_NUMNOTEQUAL" stkSwap
        = .ok ({stkSwap with stack := rest}.push (.vBool (decide (a ≠ b)))) :=
    Stack.Sim.runOpcode_NUMNOTEQUAL_intInt stkSwap a b rest hStkSwap
  have hChain :
      Stack.Eval.runOps [.swap, .opcode "OP_NUMNOTEQUAL"] initialStack
        = .ok ({stkSwap with stack := rest}.push (.vBool (decide (a ≠ b)))) :=
    runOps_loadThenOpcode_unconditional [.swap] "OP_NUMNOTEQUAL" initialStack
      stkSwap _ hSwap hNeq
  show (Stack.Eval.runOps
          ([.swap, .opcode "OP_NUMNOTEQUAL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .opcode "OP_BOOLAND", .push (.bool true)]`. -/
private theorem runOps_swap_booland_pushTrue_of_agreesTagged_d0d1
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .opcode "OP_BOOLAND", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, _hStk, hSwap⟩ :=
    runOps_swap_post_state_d0d1 n1 n2 tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkSwap : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: rest}
  have hStkSwap : stkSwap.stack = .vBigint b :: .vBigint a :: rest := rfl
  have hAnd :
      Stack.Eval.runOpcode "OP_BOOLAND" stkSwap
        = .ok ({stkSwap with stack := rest}.push (.vBool (decide (a ≠ 0 ∧ b ≠ 0)))) :=
    Stack.Sim.runOpcode_BOOLAND_intInt stkSwap a b rest hStkSwap
  have hChain :
      Stack.Eval.runOps [.swap, .opcode "OP_BOOLAND"] initialStack
        = .ok ({stkSwap with stack := rest}.push (.vBool (decide (a ≠ 0 ∧ b ≠ 0)))) :=
    runOps_loadThenOpcode_unconditional [.swap] "OP_BOOLAND" initialStack
      stkSwap _ hSwap hAnd
  show (Stack.Eval.runOps
          ([.swap, .opcode "OP_BOOLAND"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .opcode "OP_BOOLOR", .push (.bool true)]`. -/
private theorem runOps_swap_boolor_pushTrue_of_agreesTagged_d0d1
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .opcode "OP_BOOLOR", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, _hStk, hSwap⟩ :=
    runOps_swap_post_state_d0d1 n1 n2 tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkSwap : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: rest}
  have hStkSwap : stkSwap.stack = .vBigint b :: .vBigint a :: rest := rfl
  have hOr :
      Stack.Eval.runOpcode "OP_BOOLOR" stkSwap
        = .ok ({stkSwap with stack := rest}.push (.vBool (decide (a ≠ 0 ∨ b ≠ 0)))) :=
    Stack.Sim.runOpcode_BOOLOR_intInt stkSwap a b rest hStkSwap
  have hChain :
      Stack.Eval.runOps [.swap, .opcode "OP_BOOLOR"] initialStack
        = .ok ({stkSwap with stack := rest}.push (.vBool (decide (a ≠ 0 ∨ b ≠ 0)))) :=
    runOps_loadThenOpcode_unconditional [.swap] "OP_BOOLOR" initialStack
      stkSwap _ hSwap hOr
  show (Stack.Eval.runOps
          ([.swap, .opcode "OP_BOOLOR"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .opcode "OP_LSHIFT", .push (.bool true)]`. -/
private theorem runOps_swap_shl_pushTrue_of_agreesTagged_d0d1
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .opcode "OP_LSHIFT", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, _hStk, hSwap⟩ :=
    runOps_swap_post_state_d0d1 n1 n2 tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkSwap : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: rest}
  have hStkSwap : stkSwap.stack = .vBigint b :: .vBigint a :: rest := rfl
  have hShl :
      Stack.Eval.runOpcode "OP_LSHIFT" stkSwap
        = .ok ({stkSwap with stack := rest}.push (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat))) :=
    Stack.Sim.runOpcode_LSHIFT_intInt stkSwap a b rest hStkSwap
  have hChain :
      Stack.Eval.runOps [.swap, .opcode "OP_LSHIFT"] initialStack
        = .ok ({stkSwap with stack := rest}.push (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat))) :=
    runOps_loadThenOpcode_unconditional [.swap] "OP_LSHIFT" initialStack
      stkSwap _ hSwap hShl
  show (Stack.Eval.runOps
          ([.swap, .opcode "OP_LSHIFT"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .opcode "OP_RSHIFT", .push (.bool true)]`. -/
private theorem runOps_swap_shr_pushTrue_of_agreesTagged_d0d1
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .opcode "OP_RSHIFT", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, _hStk, hSwap⟩ :=
    runOps_swap_post_state_d0d1 n1 n2 tsm_rest anfSt initialStack a b
      hAgrees hLookupL hLookupR
  let stkSwap : StackState :=
    {initialStack with stack := .vBigint b :: .vBigint a :: rest}
  have hStkSwap : stkSwap.stack = .vBigint b :: .vBigint a :: rest := rfl
  have hShr :
      Stack.Eval.runOpcode "OP_RSHIFT" stkSwap
        = .ok ({stkSwap with stack := rest}.push (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat))) :=
    Stack.Sim.runOpcode_RSHIFT_intInt stkSwap a b rest hStkSwap
  have hChain :
      Stack.Eval.runOps [.swap, .opcode "OP_RSHIFT"] initialStack
        = .ok ({stkSwap with stack := rest}.push (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat))) :=
    runOps_loadThenOpcode_unconditional [.swap] "OP_RSHIFT" initialStack
      stkSwap _ hSwap hShr
  show (Stack.Eval.runOps
          ([.swap, .opcode "OP_RSHIFT"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hChain]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-! ### Method-level wrapper for `singletonBinOpWithCap_d0d1 + "+"` -/

/-- **Method-level runtime-success wrapper for the `+` body at depth pair
(0, 1) consume.** Real-arith body whose runtime success is proved
structurally — no `hRunOk` / `hSimulates`. The two operand lookups plus
`agreesTagged` (with `n1` at depth 0, `n2` at depth 1) deliver the
runtime stack shape; the wave-12 d0d1 helper above discharges
`[.swap, .opcode, .push true]`. -/
theorem runMethod_lower_public_unique_no_post_singletonBinAdd_d0d1_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0d1 m "+" n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (_hUntagSm : untagSm tsm_rest = tail) :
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0d1
        methods props m "+" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  -- `binopOpcode "+" rt = "OP_ADD"` by definitional reduction.
  show (Stack.Eval.runOps
          [.swap, .opcode "OP_ADD", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_add_pushTrue_of_agreesTagged_d0d1 n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `-` at d0d1 consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinSub_d0d1_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0d1 m "-" n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (_hUntagSm : untagSm tsm_rest = tail) :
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0d1
        methods props m "-" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .opcode "OP_SUB", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_sub_pushTrue_of_agreesTagged_d0d1 n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `*` at d0d1 consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinMul_d0d1_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0d1 m "*" n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (_hUntagSm : untagSm tsm_rest = tail) :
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0d1
        methods props m "*" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .opcode "OP_MUL", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_mul_pushTrue_of_agreesTagged_d0d1 n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `/` at d0d1 consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinDiv_d0d1_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0d1 m "/" n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (hNonzero : b ≠ 0)
    (_hUntagSm : untagSm tsm_rest = tail) :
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0d1
        methods props m "/" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .opcode "OP_DIV", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_div_pushTrue_of_agreesTagged_d0d1 n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR hNonzero

/-- **Method-level runtime-success wrapper for `%` at d0d1 consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinMod_d0d1_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0d1 m "%" n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (hNonzero : b ≠ 0)
    (_hUntagSm : untagSm tsm_rest = tail) :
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0d1
        methods props m "%" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .opcode "OP_MOD", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_mod_pushTrue_of_agreesTagged_d0d1 n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR hNonzero

/-- **Method-level runtime-success wrapper for `<` at d0d1 consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinLt_d0d1_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0d1 m "<" n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (_hUntagSm : untagSm tsm_rest = tail) :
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0d1
        methods props m "<" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .opcode "OP_LESSTHAN", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_lt_pushTrue_of_agreesTagged_d0d1 n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `<=` at d0d1 consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinLe_d0d1_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0d1 m "<=" n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (_hUntagSm : untagSm tsm_rest = tail) :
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0d1
        methods props m "<=" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .opcode "OP_LESSTHANOREQUAL", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_le_pushTrue_of_agreesTagged_d0d1 n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `>` at d0d1 consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinGt_d0d1_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0d1 m ">" n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (_hUntagSm : untagSm tsm_rest = tail) :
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0d1
        methods props m ">" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .opcode "OP_GREATERTHAN", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_gt_pushTrue_of_agreesTagged_d0d1 n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `>=` at d0d1 consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinGe_d0d1_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0d1 m ">=" n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (_hUntagSm : untagSm tsm_rest = tail) :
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0d1
        methods props m ">=" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .opcode "OP_GREATERTHANOREQUAL", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_ge_pushTrue_of_agreesTagged_d0d1 n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `===` at d0d1 consume.**
Requires `rt ≠ some "bytes"` so the lowerer's `===` branch picks
`OP_NUMEQUAL`. -/
theorem runMethod_lower_public_unique_no_post_singletonBinEq_d0d1_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0d1 m "===" n1 n2 bn bcap tail rt src srcCap)
    (hRtNotBytes : rt ≠ some "bytes")
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (_hUntagSm : untagSm tsm_rest = tail) :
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0d1
        methods props m "===" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  -- Reduce `binopOpcode "===" rt` to "OP_NUMEQUAL" using hRtNotBytes.
  have hOpcode : Stack.Lower.binopOpcode "===" rt = "OP_NUMEQUAL" := by
    unfold Stack.Lower.binopOpcode
    cases hRt : rt with
    | none => rfl
    | some s =>
        by_cases hBytes : s = "bytes"
        · exact absurd (by rw [hRt, hBytes]) hRtNotBytes
        · simp [hBytes]
  rw [hOpcode]
  show (Stack.Eval.runOps
          [.swap, .opcode "OP_NUMEQUAL", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_eq_pushTrue_of_agreesTagged_d0d1 n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `!==` at d0d1 consume.**
Requires `rt ≠ some "bytes"` so the lowerer's `!==` branch picks
`OP_NUMNOTEQUAL` (without the trailing `OP_NOT` peephole). -/
theorem runMethod_lower_public_unique_no_post_singletonBinNeq_d0d1_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0d1 m "!==" n1 n2 bn bcap tail rt src srcCap)
    (hRtNotBytes : rt ≠ some "bytes")
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (_hUntagSm : untagSm tsm_rest = tail) :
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
  rw [lowerMethodUserRawOps_singletonBinNeqWithCap_d0d1
        methods props m "!==" n1 n2 bn bcap tail rt src srcCap hCap rfl]
  have hOpcode : Stack.Lower.binopOpcode "!==" rt = "OP_NUMEQUAL" := by
    unfold Stack.Lower.binopOpcode
    cases hRt : rt with
    | none => rfl
    | some s =>
        by_cases hBytes : s = "bytes"
        · exact absurd (by rw [hRt, hBytes]) hRtNotBytes
        · simp [hBytes]
  rw [hOpcode]
  show (Stack.Eval.runOps
          [.swap, .opcode "OP_NUMEQUAL", .opcode "OP_NOT", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_neqTail_pushTrue_of_agreesTagged_d0d1 n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `&&` at d0d1 consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinAnd_d0d1_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0d1 m "&&" n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (_hUntagSm : untagSm tsm_rest = tail) :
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0d1
        methods props m "&&" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .opcode "OP_BOOLAND", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_booland_pushTrue_of_agreesTagged_d0d1 n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `||` at d0d1 consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinOr_d0d1_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0d1 m "||" n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (_hUntagSm : untagSm tsm_rest = tail) :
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0d1
        methods props m "||" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .opcode "OP_BOOLOR", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_boolor_pushTrue_of_agreesTagged_d0d1 n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `<<` at d0d1 consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinShl_d0d1_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0d1 m "<<" n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (_hUntagSm : untagSm tsm_rest = tail) :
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0d1
        methods props m "<<" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .opcode "OP_LSHIFT", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_shl_pushTrue_of_agreesTagged_d0d1 n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `>>` at d0d1 consume.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinShr_d0d1_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (tsm_rest : TaggedStackMap) (anfSt : State) (a b : Int)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hCap : singletonBinOpWithCap_d0d1 m ">>" n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n1, .param) :: (n2, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (_hUntagSm : untagSm tsm_rest = tail) :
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap_d0d1
        methods props m ">>" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .opcode "OP_RSHIFT", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_shr_pushTrue_of_agreesTagged_d0d1 n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR


end Agrees
end RunarVerification.Stack
