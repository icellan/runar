import RunarVerification.Stack.AgreesA3.Core

namespace RunarVerification.Stack
namespace Agrees

open RunarVerification.ANF
open RunarVerification.ANF.Eval (State)
open RunarVerification.Stack.Eval (StackState runOps)
open RunarVerification.Stack.Lower (StackMap bodyEndsInAssert bindingsUseCheckPreimage
                  bindingsUseCodePart bindingsUseDeserializeState)
open RunarVerification.Script

/-! ## A3 — Tier-2 wave 3: singleton `binOp` at depth pair (1, 0) with sentinel cap

This block widens the Tier-2 unary wrappers to cover singleton `binOp`
bindings at the depth pair `(1, 0)`: the bottom operand at depth 1, the
top operand at depth 0. Both operands are at last-use, so consume-mode
fires for both; the program-aware lowerer emits
`[.swap, .swap, .opcode (binopOpcode op rt)]` as the head binding's ops,
followed by the cap binding's `[.push (.bool true)]`.

Runtime success of the two-swap composition is delivered by the wave-3
substrate `Stack.Agrees.stageC_simpleStep_binOp_d1d0_consume_core`
(in `Stack/Agrees.lean`), which takes `hAgrees + hOpcode` and proves the
3-op sequence post-state directly. We rebuild `hOpcode` from the
input-side `lookupAnfByKind` lookups for the two operands, then chain
the result with the cap binding's unconditional push.

### Body shape

`singletonBinOpWithCap m opName n1 n2 bn bcap tail rt src srcCap` means:

* `m.body = [⟨bn, .binOp opName n1 n2 rt, src⟩,
             ⟨bcap, .loadConst (.bool true), srcCap⟩]` — a binOp followed
   by the sentinel-true cap (keeping `bodyEndsInAssert = false`).
* `(m.params.map (·.name)).reverse = n2 :: n1 :: tail` — `n2` is on top
  of the runtime stack at depth 0, `n1` sits at depth 1.
* Distinct names: `n1 ≠ n2`, `bn ≠ bcap`, `bcap ≠ n1`, `bcap ≠ n2`.

The `opName` parameter is generic; each integer-arithmetic kind below
(`+`, `-`, `*`) instantiates it via a tier-local body-shape predicate
and discharges runtime success against the matching `runOpcode_*_intInt`
simulation lemma. -/

/-! ### Generic body shape and shared lowering reductions -/

/-- Generic composite body shape for a single `binOp opName n1 n2 rt`
binding at depth pair (1, 0) followed by the sentinel-true cap. The
`opName` parameter is the surface arithmetic operator (`"+"`, `"-"`,
`"*"`, …) that the lowerer translates via `binopOpcode`. -/
def singletonBinOpWithCap (m : ANFMethod)
    (opName : String) (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  m.body = [⟨bn, .binOp opName n1 n2 rt, src⟩,
            ⟨bcap, .loadConst (.bool true), srcCap⟩] ∧
  (m.params.map (fun p => some p.name)).reverse = some n2 :: some n1 :: tail ∧
  n1 ≠ n2 ∧ bn ≠ bcap ∧ bcap ≠ n1 ∧ bcap ≠ n2

/-- `collectRefs (.binOp opName n1 n2 rt) = [n1, n2]`. -/
private theorem collectRefs_binOp (opName n1 n2 : String) (rt : Option String) :
    Stack.Lower.collectRefs (.binOp opName n1 n2 rt) = [n1, n2] := by
  unfold Stack.Lower.collectRefs
  rfl

/-- `lastUsesUpdate (lastUsesUpdate [] n1 0) n2 0 = [(n2, 0), (n1, 0)]`
when `n1 ≠ n2`. -/
private theorem lastUsesUpdate_two_distinct
    (n1 n2 : String) (hne : n1 ≠ n2) :
    Stack.Lower.lastUsesUpdate (Stack.Lower.lastUsesUpdate [] n1 0) n2 0
      = [(n2, 0), (n1, 0)] := by
  unfold Stack.Lower.lastUsesUpdate
  -- First: lastUsesUpdate [] n1 0 = [(n1, 0)] (filtered list is empty).
  -- Second: prepend (n2, 0) to filter [(n1, 0)] keeping entries where
  -- p.1 != n2; (n1, 0)'s first component is n1 ≠ n2, so the filter keeps it.
  have hbne : (n1 != n2) = true := by
    simp [bne_iff_ne, hne]
  simp [List.filter, hbne]

/-- `computeLastUses` on `[binOpBinding, capBinding]` records
`[(n2, 0), (n1, 0)]` when `n1 ≠ n2`. -/
theorem computeLastUses_singletonBinOpWithCap
    (opName : String) (bn bcap n1 n2 : String)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (hne : n1 ≠ n2) :
    Stack.Lower.computeLastUses
        [⟨bn, .binOp opName n1 n2 rt, src⟩,
         ⟨bcap, .loadConst (.bool true), srcCap⟩]
      = [(n2, 0), (n1, 0)] := by
  unfold Stack.Lower.computeLastUses
  -- collectRefs of .binOp returns [n1, n2]; collectRefs of loadConst is [].
  -- foldl over [n1, n2] from [] gives lastUsesUpdate (lastUsesUpdate [] n1 0) n2 0.
  simp [Stack.Lower.computeLastUses.go, collectRefs_binOp opName n1 n2 rt,
        collectRefs_loadConst_bool_true,
        lastUsesUpdate_two_distinct n1 n2 hne]

/-- `collectConstInts` on `[binOpBinding, capBinding]` is `[]` (no
`.loadConst (.int _)` bindings). -/
theorem collectConstInts_singletonBinOpWithCap
    (opName : String) (bn bcap n1 n2 : String)
    (rt : Option String) (src srcCap : Option SourceLoc) :
    Stack.Lower.collectConstInts
        [⟨bn, .binOp opName n1 n2 rt, src⟩,
         ⟨bcap, .loadConst (.bool true), srcCap⟩]
      = [] := by
  unfold Stack.Lower.collectConstInts
  simp [Stack.Lower.collectConstInts]

/-- The four flag-free side conditions on a `singletonBinOpWithCap` body. -/
theorem bindingsUseCheckPreimage_singletonBinOpWithCap
    (opName : String) (bn bcap n1 n2 : String)
    (rt : Option String) (src srcCap : Option SourceLoc) :
    Stack.Lower.bindingsUseCheckPreimage
        [⟨bn, .binOp opName n1 n2 rt, src⟩,
         ⟨bcap, .loadConst (.bool true), srcCap⟩]
      = false := by
  unfold Stack.Lower.bindingsUseCheckPreimage
  simp [Stack.Lower.bindingsUseCheckPreimage]

theorem bindingsUseCodePart_singletonBinOpWithCap
    (opName : String) (bn bcap n1 n2 : String)
    (rt : Option String) (src srcCap : Option SourceLoc) :
    Stack.Lower.bindingsUseCodePart
        [⟨bn, .binOp opName n1 n2 rt, src⟩,
         ⟨bcap, .loadConst (.bool true), srcCap⟩]
      = false := by
  unfold Stack.Lower.bindingsUseCodePart
  simp [Stack.Lower.bindingsUseCodePart]

theorem bindingsUseDeserializeState_singletonBinOpWithCap
    (opName : String) (bn bcap n1 n2 : String)
    (rt : Option String) (src srcCap : Option SourceLoc) :
    Stack.Lower.bindingsUseDeserializeState
        [⟨bn, .binOp opName n1 n2 rt, src⟩,
         ⟨bcap, .loadConst (.bool true), srcCap⟩]
      = false := by
  unfold Stack.Lower.bindingsUseDeserializeState
  simp [Stack.Lower.bindingsUseDeserializeState]

theorem bodyEndsInAssert_singletonBinOpWithCap
    (opName : String) (bn bcap n1 n2 : String)
    (rt : Option String) (src srcCap : Option SourceLoc) :
    Stack.Lower.bodyEndsInAssert
        [⟨bn, .binOp opName n1 n2 rt, src⟩,
         ⟨bcap, .loadConst (.bool true), srcCap⟩]
      = false := by
  rfl

/-! ### `lastUsesLookup` / `isLastUse` reductions on `[(n2, 0), (n1, 0)]` -/

/-- `lastUsesLookup [(n2, 0), (n1, 0)] n1 = some 0` when `n1 ≠ n2`. -/
private theorem lastUsesLookup_two_first
    (n1 n2 : String) (hne : n1 ≠ n2) :
    Stack.Lower.lastUsesLookup [(n2, 0), (n1, 0)] n1 = some 0 := by
  unfold Stack.Lower.lastUsesLookup
  have hne2 : (n2 == n1) = false := by
    have : n2 ≠ n1 := fun h => hne h.symm
    simp [this]
  simp [hne2]

/-- `lastUsesLookup [(n2, 0), (n1, 0)] n2 = some 0`. -/
private theorem lastUsesLookup_two_second
    (n2 _n1 : String) :
    Stack.Lower.lastUsesLookup [(n2, 0), (_n1, 0)] n2 = some 0 := by
  unfold Stack.Lower.lastUsesLookup
  simp

/-- `isLastUse [(n2, 0), (n1, 0)] n1 0 = true`. -/
theorem isLastUse_two_first
    (n1 n2 : String) (hne : n1 ≠ n2) :
    Stack.Lower.isLastUse [(n2, 0), (n1, 0)] n1 0 = true := by
  unfold Stack.Lower.isLastUse
  rw [lastUsesLookup_two_first n1 n2 hne]
  simp

/-- `isLastUse [(n2, 0), (n1, 0)] n2 0 = true`. -/
theorem isLastUse_two_second
    (n1 n2 : String) :
    Stack.Lower.isLastUse [(n2, 0), (n1, 0)] n2 0 = true := by
  unfold Stack.Lower.isLastUse
  rw [lastUsesLookup_two_second n2 n1]
  simp

/-! ### Lowering of `singletonBinOpWithCap`:
   `[.swap, .swap, .opcode (binopOpcode opName rt), .push (.bool true)]`

For `opName ∈ {"+", "-", "*", "/", "%"}` and any `rt`, the
`binopOpcode opName rt` reduction is closed (the `!==` rebound only
fires on `opName = "!=="`). The wrapper below leaves the opcode in
`binopOpcode` form; per-kind callers rewrite it to `OP_ADD`/`OP_SUB`/
`OP_MUL`/etc. with a `decide`/`rfl` step.

Note: the body-shape predicate excludes `n1 = n2` (otherwise the depth
lookups would collide); the `n1 ≠ n2` hypothesis is part of `hCap`. -/

set_option maxHeartbeats 4000000 in
set_option linter.unusedSimpArgs false in
theorem lowerMethodUserRawOps_singletonBinOpWithCap
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (m : ANFMethod) (opName : String)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (hCap : singletonBinOpWithCap m opName n1 n2 bn bcap tail rt src srcCap)
    (hNotNeqBytes : (opName == "!==") = false) :
    lowerMethodUserRawOps progMethods props m
      = [.swap, .swap, .opcode (Stack.Lower.binopOpcode opName rt),
         .push (.bool true)] := by
  obtain ⟨hBody, hRev, hne, _hBnCap, _hBcapN1, _hBcapN2⟩ := hCap
  unfold lowerMethodUserRawOps
  rw [hBody, hRev]
  rw [computeLastUses_singletonBinOpWithCap opName bn bcap n1 n2 rt src srcCap hne]
  rw [collectConstInts_singletonBinOpWithCap opName bn bcap n1 n2 rt src srcCap]
  -- Depth-1 lookup of n1 in [n2, n1, ...tail] is some 1.
  have hFind1 : (some n2 :: some n1 :: tail).findIdx? (· == some n1) = some 1 := by
    have hne2 : (n2 == n1) = false := by
      have h : n2 ≠ n1 := fun h => hne h.symm
      simp [beq_iff_eq, h]
    unfold List.findIdx?
    simp [List.findIdx?.go, hne2]
  -- Depth-1 lookup of n2 in [n1, n2, ...tail] (after the first swap) is some 1.
  have hFind2 : (some n1 :: some n2 :: tail).findIdx? (· == some n2) = some 1 := by
    have hne1 : (n1 == n2) = false := by
      have h : n1 ≠ n2 := hne
      simp [beq_iff_eq, h]
    unfold List.findIdx?
    simp [List.findIdx?.go, hne1]
  -- Build a `loadRefLive`-result lemma for n1 at depth 1, consume-mode.
  have hLoadN1 :
      Stack.Lower.loadRefLive (n2 :: n1 :: tail) n1 0 [(n2, 0), (n1, 0)] []
        = ([.swap], some n1 :: some n2 :: tail) := by
    unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop
    rw [listContains_nil_local n1, isLastUse_two_first n1 n2 hne]
    simp only [Bool.not_false, Bool.true_and]
    unfold Stack.Lower.StackMap.depth?
    rw [hFind1]
    simp
  -- Same for n2 at depth 1 of the swapped sm.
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
  -- loadRefLive equalities to discharge both operand loads in one go.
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

-- Issue #116: `!==` peer of `lowerMethodUserRawOps_singletonBinOpWithCap`.
-- For `opName = "!=="` the binOp arm appends a trailing `OP_NOT` (mirroring the
-- TS `BINOP_OPCODES['!==']` pair), so the raw ops gain `.opcode "OP_NOT"` before
-- the cap push. Identical to the shared lemma except the if-guard picks the
-- THEN branch.
set_option maxHeartbeats 4000000 in
set_option linter.unusedSimpArgs false in
private theorem lowerMethodUserRawOps_singletonBinNeqWithCap
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (m : ANFMethod) (opName : String)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc)
    (hCap : singletonBinOpWithCap m opName n1 n2 bn bcap tail rt src srcCap)
    (hIsNeq : opName = "!==") :
    lowerMethodUserRawOps progMethods props m
      = [.swap, .swap, .opcode (Stack.Lower.binopOpcode opName rt),
         .opcode "OP_NOT", .push (.bool true)] := by
  obtain ⟨hBody, hRev, hne, _hBnCap, _hBcapN1, _hBcapN2⟩ := hCap
  unfold lowerMethodUserRawOps
  rw [hBody, hRev]
  rw [computeLastUses_singletonBinOpWithCap opName bn bcap n1 n2 rt src srcCap hne]
  rw [collectConstInts_singletonBinOpWithCap opName bn bcap n1 n2 rt src srcCap]
  have hFind1 : (some n2 :: some n1 :: tail).findIdx? (· == some n1) = some 1 := by
    have hne2 : (n2 == n1) = false := by
      have h : n2 ≠ n1 := fun h => hne h.symm
      simp [beq_iff_eq, h]
    unfold List.findIdx?
    simp [List.findIdx?.go, hne2]
  have hFind2 : (some n1 :: some n2 :: tail).findIdx? (· == some n2) = some 1 := by
    have hne1 : (n1 == n2) = false := by
      have h : n1 ≠ n2 := hne
      simp [beq_iff_eq, h]
    unfold List.findIdx?
    simp [List.findIdx?.go, hne1]
  have hLoadN1 :
      Stack.Lower.loadRefLive (n2 :: n1 :: tail) n1 0 [(n2, 0), (n1, 0)] []
        = ([.swap], some n1 :: some n2 :: tail) := by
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
  -- Issue #116: opName = "!==" so the guard is TRUE; pick the THEN branch.
  have hIsNeqB : (opName == "!==") = true := by simp [hIsNeq]
  rw [hIsNeqB]
  simp only [if_true, reduceIte]
  unfold Stack.Lower.StackMap.popN
  unfold Stack.Lower.lowerBindingsP
  unfold Stack.Lower.lowerValueP Stack.Lower.emitConst
  simp [Stack.Lower.lowerBindingsP, Stack.Lower.StackMap.push]

/-! ### Two-value top-of-stack extraction

For binOp at depth pair (1, 0) we need both operand values as `.vBigint`
on top of the runtime stack. The lookups `(n1, .param) ↦ some (.vBigint a)`
and `(n2, .param) ↦ some (.vBigint b)` plus `agreesTagged` over the
prefix `[(n2, .param), (n1, .param)]` give us the two-value shape
`.vBigint b :: .vBigint a :: rest`. -/

private theorem initialStack_top_two_vBigint_of_agreesTagged
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    ∃ rest, initialStack.stack = .vBigint b :: .vBigint a :: rest := by
  have hAlign :
      taggedStackAligned ((n2, .param) :: (n1, .param) :: tsm_rest)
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
      have hHeadTop' : anfSt.lookupParam n2 = some topV := hHeadTop
      have hHeadMid' : anfSt.lookupParam n1 = some midV := hHeadMid
      have hTopEq : topV = .vBigint b := by
        have hCombined : some topV = some (.vBigint b) := hHeadTop'.symm.trans hLookupR
        exact Option.some.inj hCombined
      have hMidEq : midV = .vBigint a := by
        have hCombined : some midV = some (.vBigint a) := hHeadMid'.symm.trans hLookupL
        exact Option.some.inj hCombined
      exact ⟨rest, by rw [hTopEq, hMidEq]⟩

/-! ### Per-kind method-level wrappers

Each per-kind wrapper instantiates `singletonBinOpWithCap` with a
specific `opName`, derives `hOpcode` for the matching `runOpcode_*_intInt`
simulation lemma, and composes against
`stageC_simpleStep_binOp_d1d0_consume_core` to discharge the runtime
success of `[.swap, .swap, .opcode]`. The cap binding's `.push` succeeds
unconditionally; the four-op sequence's success follows by
`runOps_append`. -/

/-- Singleton `+` body shape (alias of `singletonBinOpWithCap` with
`opName := "+"`). -/
def singletonBinAddWithCap (m : ANFMethod)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  singletonBinOpWithCap m "+" n1 n2 bn bcap tail rt src srcCap

/-- Singleton `-` body shape. -/
def singletonBinSubWithCap (m : ANFMethod)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  singletonBinOpWithCap m "-" n1 n2 bn bcap tail rt src srcCap

/-- Singleton `*` body shape. -/
def singletonBinMulWithCap (m : ANFMethod)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  singletonBinOpWithCap m "*" n1 n2 bn bcap tail rt src srcCap

/-! ### Runtime success for the four-op sequences

For each integer-arithmetic opcode `O ∈ {OP_ADD, OP_SUB, OP_MUL}`, the
sequence `[.swap, .swap, .opcode O, .push (.bool true)]` succeeds on a
stack whose top two values are `.vBigint b :: .vBigint a :: rest`.

The wave-3 substrate handles the `[.swap, .swap, .opcode]` prefix; the
trailing `.push` succeeds unconditionally on any stack via `runOps`'s
push semantics. -/

/-- Runtime success of `[.swap, .swap, .opcode "OP_ADD", .push (.bool true)]`
under `agreesTagged + two-int lookups`. -/
private theorem runOps_swap_swap_add_pushTrue_of_agreesTagged
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .swap, .opcode "OP_ADD", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, hStk⟩ :=
    initialStack_top_two_vBigint_of_agreesTagged n1 n2 tsm_rest anfSt
      initialStack a b hAgrees hLookupL hLookupR
  -- Build hOpcode for OP_ADD from the stack shape.
  have hAdd :
      Stack.Eval.runOpcode "OP_ADD" initialStack
        = .ok ({initialStack with stack := rest}.push (.vBigint (a + b))) :=
    Stack.Sim.runOpcode_ADD_intInt initialStack a b rest hStk
  -- Rewrite `{... with stack := rest}` as `{... with stack := initialStack.stack.tail.tail}`.
  have hTailTail : initialStack.stack.tail.tail = rest := by
    rw [hStk]; rfl
  have hAdd' :
      Stack.Eval.runOpcode "OP_ADD" initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBigint (a + b))) := by
    rw [hAdd, hTailTail]
  -- Apply the wave-3 substrate.
  have hSubstrate :
      Stack.Eval.runOps [.swap, .swap, .opcode "OP_ADD"] initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBigint (a + b))) :=
    stageC_simpleStep_binOp_d1d0_consume_core
      n2 n1 .param .param tsm_rest anfSt initialStack a b
      "OP_ADD" (.vBigint (a + b))
      [.swap, .swap, .opcode "OP_ADD"]
      hAgrees hLookupL hLookupR rfl hAdd'
  -- Append the unconditional `.push`.
  show (Stack.Eval.runOps
          ([.swap, .swap, .opcode "OP_ADD"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hSubstrate]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .swap, .opcode "OP_SUB", .push (.bool true)]`
under `agreesTagged + two-int lookups`. -/
private theorem runOps_swap_swap_sub_pushTrue_of_agreesTagged
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .swap, .opcode "OP_SUB", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, hStk⟩ :=
    initialStack_top_two_vBigint_of_agreesTagged n1 n2 tsm_rest anfSt
      initialStack a b hAgrees hLookupL hLookupR
  have hSub :
      Stack.Eval.runOpcode "OP_SUB" initialStack
        = .ok ({initialStack with stack := rest}.push (.vBigint (a - b))) :=
    Stack.Sim.runOpcode_SUB_intInt initialStack a b rest hStk
  have hTailTail : initialStack.stack.tail.tail = rest := by
    rw [hStk]; rfl
  have hSub' :
      Stack.Eval.runOpcode "OP_SUB" initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBigint (a - b))) := by
    rw [hSub, hTailTail]
  have hSubstrate :
      Stack.Eval.runOps [.swap, .swap, .opcode "OP_SUB"] initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBigint (a - b))) :=
    stageC_simpleStep_binOp_d1d0_consume_core
      n2 n1 .param .param tsm_rest anfSt initialStack a b
      "OP_SUB" (.vBigint (a - b))
      [.swap, .swap, .opcode "OP_SUB"]
      hAgrees hLookupL hLookupR rfl hSub'
  show (Stack.Eval.runOps
          ([.swap, .swap, .opcode "OP_SUB"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hSubstrate]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .swap, .opcode "OP_MUL", .push (.bool true)]`
under `agreesTagged + two-int lookups`. -/
private theorem runOps_swap_swap_mul_pushTrue_of_agreesTagged
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .swap, .opcode "OP_MUL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, hStk⟩ :=
    initialStack_top_two_vBigint_of_agreesTagged n1 n2 tsm_rest anfSt
      initialStack a b hAgrees hLookupL hLookupR
  have hMul :
      Stack.Eval.runOpcode "OP_MUL" initialStack
        = .ok ({initialStack with stack := rest}.push (.vBigint (a * b))) :=
    Stack.Sim.runOpcode_MUL_intInt initialStack a b rest hStk
  have hTailTail : initialStack.stack.tail.tail = rest := by
    rw [hStk]; rfl
  have hMul' :
      Stack.Eval.runOpcode "OP_MUL" initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBigint (a * b))) := by
    rw [hMul, hTailTail]
  have hSubstrate :
      Stack.Eval.runOps [.swap, .swap, .opcode "OP_MUL"] initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBigint (a * b))) :=
    stageC_simpleStep_binOp_d1d0_consume_core
      n2 n1 .param .param tsm_rest anfSt initialStack a b
      "OP_MUL" (.vBigint (a * b))
      [.swap, .swap, .opcode "OP_MUL"]
      hAgrees hLookupL hLookupR rfl hMul'
  show (Stack.Eval.runOps
          ([.swap, .swap, .opcode "OP_MUL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hSubstrate]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-! ### Method-level wrappers for `+`, `-`, `*` at depth pair (1, 0) -/

/-- **Method-level runtime-success wrapper for `singletonBinAddWithCap`.**

Real-arith body (binOp `+` at depth pair (1, 0)) whose runtime success is
proved structurally — no `hRunOk` / `hSimulates`. The two operand lookups
plus `agreesTagged` deliver the runtime stack shape; the wave-3 substrate
discharges the two-swap-plus-opcode prefix; the cap binding's `.push`
succeeds unconditionally. -/
theorem runMethod_lower_public_unique_no_post_singletonBinAdd_isSome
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
    (hCap : singletonBinAddWithCap m n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap
        methods props m "+" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  -- `binopOpcode "+" rt = "OP_ADD"` by definitional reduction.
  show (Stack.Eval.runOps
          [.swap, .swap, .opcode "OP_ADD", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_swap_add_pushTrue_of_agreesTagged n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `singletonBinSubWithCap`.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinSub_isSome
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
    (hCap : singletonBinSubWithCap m n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap
        methods props m "-" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .swap, .opcode "OP_SUB", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_swap_sub_pushTrue_of_agreesTagged n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `singletonBinMulWithCap`.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinMul_isSome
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
    (hCap : singletonBinMulWithCap m n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap
        methods props m "*" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .swap, .opcode "OP_MUL", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_swap_mul_pushTrue_of_agreesTagged n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-! ## A3 — Wave 10: widen wave-4 binOp d1d0 consume coverage

Wave-4 (`singletonBin{Add,Sub,Mul}WithCap`) covered the three integer-
arithmetic binops `+`, `-`, `*` at depth pair (1, 0) under consume mode.
This wave extends the same template to every other integer-input binOp
whose `runOpcode_*_intInt` simulation lemma is already available in
`Stack/Sim.lean`:

* Integer-arith with a `nonzero` side condition: `/`, `%`
* Comparators (int → bool result): `<`, `<=`, `>`, `>=`, `===` (int),
  `!==` (int)
* Integer logical: `&&`, `||`
* Integer shifts: `<<`, `>>`

Each wrapper has the same shape as wave-4 — a body-shape alias around
`singletonBinOpWithCap` and a per-kind method-level theorem.

**No new substrate** — every wrapper composes against the existing
`stageC_simpleStep_binOp_d1d0_consume_core` (which is opcode- and
return-type-polymorphic) plus the per-opcode `runOpcode_*_intInt` from
`Stack/Sim.lean`. -/

/-! ### Per-kind body shape aliases for the new opcodes -/

/-- Singleton `/` body shape. -/
def singletonBinDivWithCap (m : ANFMethod)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  singletonBinOpWithCap m "/" n1 n2 bn bcap tail rt src srcCap

/-- Singleton `%` body shape. -/
def singletonBinModWithCap (m : ANFMethod)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  singletonBinOpWithCap m "%" n1 n2 bn bcap tail rt src srcCap

/-- Singleton `<` body shape. -/
def singletonBinLtWithCap (m : ANFMethod)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  singletonBinOpWithCap m "<" n1 n2 bn bcap tail rt src srcCap

/-- Singleton `<=` body shape. -/
def singletonBinLeWithCap (m : ANFMethod)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  singletonBinOpWithCap m "<=" n1 n2 bn bcap tail rt src srcCap

/-- Singleton `>` body shape. -/
def singletonBinGtWithCap (m : ANFMethod)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  singletonBinOpWithCap m ">" n1 n2 bn bcap tail rt src srcCap

/-- Singleton `>=` body shape. -/
def singletonBinGeWithCap (m : ANFMethod)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  singletonBinOpWithCap m ">=" n1 n2 bn bcap tail rt src srcCap

/-- Singleton `===` body shape — integer return type (rt ≠ some "bytes"). -/
def singletonBinEqWithCap (m : ANFMethod)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  singletonBinOpWithCap m "===" n1 n2 bn bcap tail rt src srcCap

/-- Singleton `!==` body shape — integer return type (rt ≠ some "bytes"). -/
def singletonBinNeqWithCap (m : ANFMethod)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  singletonBinOpWithCap m "!==" n1 n2 bn bcap tail rt src srcCap

/-- Singleton `&&` body shape. -/
def singletonBinAndWithCap (m : ANFMethod)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  singletonBinOpWithCap m "&&" n1 n2 bn bcap tail rt src srcCap

/-- Singleton `||` body shape. -/
def singletonBinOrWithCap (m : ANFMethod)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  singletonBinOpWithCap m "||" n1 n2 bn bcap tail rt src srcCap

/-- Singleton `<<` body shape. -/
def singletonBinShlWithCap (m : ANFMethod)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  singletonBinOpWithCap m "<<" n1 n2 bn bcap tail rt src srcCap

/-- Singleton `>>` body shape. -/
def singletonBinShrWithCap (m : ANFMethod)
    (n1 n2 bn bcap : String) (tail : Stack.Lower.StackMap)
    (rt : Option String) (src srcCap : Option SourceLoc) : Prop :=
  singletonBinOpWithCap m ">>" n1 n2 bn bcap tail rt src srcCap

/-! ### Per-kind 4-op runtime-success helpers

Each helper mirrors `runOps_swap_swap_{add,sub,mul}_pushTrue_of_agreesTagged`
above — extract the two-int stack shape, build `hOpcode` via the
matching `runOpcode_*_intInt` simulation lemma, apply the wave-3
substrate, then append the unconditional `.push (.bool true)`. -/

/-- Runtime success of `[.swap, .swap, .opcode "OP_DIV", .push (.bool true)]`
under `agreesTagged + two-int lookups + b ≠ 0`. -/
private theorem runOps_swap_swap_div_pushTrue_of_agreesTagged
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (hNonzero : b ≠ 0) :
    (Stack.Eval.runOps
        [.swap, .swap, .opcode "OP_DIV", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, hStk⟩ :=
    initialStack_top_two_vBigint_of_agreesTagged n1 n2 tsm_rest anfSt
      initialStack a b hAgrees hLookupL hLookupR
  have hDiv :
      Stack.Eval.runOpcode "OP_DIV" initialStack
        = .ok ({initialStack with stack := rest}.push (.vBigint (a / b))) :=
    Stack.Sim.runOpcode_DIV_intInt_nonzero initialStack a b rest hStk hNonzero
  have hTailTail : initialStack.stack.tail.tail = rest := by
    rw [hStk]; rfl
  have hDiv' :
      Stack.Eval.runOpcode "OP_DIV" initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBigint (a / b))) := by
    rw [hDiv, hTailTail]
  have hSubstrate :
      Stack.Eval.runOps [.swap, .swap, .opcode "OP_DIV"] initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBigint (a / b))) :=
    stageC_simpleStep_binOp_d1d0_consume_core
      n2 n1 .param .param tsm_rest anfSt initialStack a b
      "OP_DIV" (.vBigint (a / b))
      [.swap, .swap, .opcode "OP_DIV"]
      hAgrees hLookupL hLookupR rfl hDiv'
  show (Stack.Eval.runOps
          ([.swap, .swap, .opcode "OP_DIV"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hSubstrate]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .swap, .opcode "OP_MOD", .push (.bool true)]`
under `agreesTagged + two-int lookups + b ≠ 0`. -/
private theorem runOps_swap_swap_mod_pushTrue_of_agreesTagged
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b))
    (hNonzero : b ≠ 0) :
    (Stack.Eval.runOps
        [.swap, .swap, .opcode "OP_MOD", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, hStk⟩ :=
    initialStack_top_two_vBigint_of_agreesTagged n1 n2 tsm_rest anfSt
      initialStack a b hAgrees hLookupL hLookupR
  have hMod :
      Stack.Eval.runOpcode "OP_MOD" initialStack
        = .ok ({initialStack with stack := rest}.push (.vBigint (a % b))) :=
    Stack.Sim.runOpcode_MOD_intInt_nonzero initialStack a b rest hStk hNonzero
  have hTailTail : initialStack.stack.tail.tail = rest := by
    rw [hStk]; rfl
  have hMod' :
      Stack.Eval.runOpcode "OP_MOD" initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBigint (a % b))) := by
    rw [hMod, hTailTail]
  have hSubstrate :
      Stack.Eval.runOps [.swap, .swap, .opcode "OP_MOD"] initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBigint (a % b))) :=
    stageC_simpleStep_binOp_d1d0_consume_core
      n2 n1 .param .param tsm_rest anfSt initialStack a b
      "OP_MOD" (.vBigint (a % b))
      [.swap, .swap, .opcode "OP_MOD"]
      hAgrees hLookupL hLookupR rfl hMod'
  show (Stack.Eval.runOps
          ([.swap, .swap, .opcode "OP_MOD"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hSubstrate]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .swap, .opcode "OP_LESSTHAN", .push (.bool true)]`. -/
private theorem runOps_swap_swap_lt_pushTrue_of_agreesTagged
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .swap, .opcode "OP_LESSTHAN", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, hStk⟩ :=
    initialStack_top_two_vBigint_of_agreesTagged n1 n2 tsm_rest anfSt
      initialStack a b hAgrees hLookupL hLookupR
  have hLt :
      Stack.Eval.runOpcode "OP_LESSTHAN" initialStack
        = .ok ({initialStack with stack := rest}.push (.vBool (decide (a < b)))) :=
    Stack.Sim.runOpcode_LESSTHAN_intInt initialStack a b rest hStk
  have hTailTail : initialStack.stack.tail.tail = rest := by
    rw [hStk]; rfl
  have hLt' :
      Stack.Eval.runOpcode "OP_LESSTHAN" initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBool (decide (a < b)))) := by
    rw [hLt, hTailTail]
  have hSubstrate :
      Stack.Eval.runOps [.swap, .swap, .opcode "OP_LESSTHAN"] initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBool (decide (a < b)))) :=
    stageC_simpleStep_binOp_d1d0_consume_core
      n2 n1 .param .param tsm_rest anfSt initialStack a b
      "OP_LESSTHAN" (.vBool (decide (a < b)))
      [.swap, .swap, .opcode "OP_LESSTHAN"]
      hAgrees hLookupL hLookupR rfl hLt'
  show (Stack.Eval.runOps
          ([.swap, .swap, .opcode "OP_LESSTHAN"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hSubstrate]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .swap, .opcode "OP_LESSTHANOREQUAL", .push (.bool true)]`. -/
private theorem runOps_swap_swap_le_pushTrue_of_agreesTagged
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .swap, .opcode "OP_LESSTHANOREQUAL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, hStk⟩ :=
    initialStack_top_two_vBigint_of_agreesTagged n1 n2 tsm_rest anfSt
      initialStack a b hAgrees hLookupL hLookupR
  have hLe :
      Stack.Eval.runOpcode "OP_LESSTHANOREQUAL" initialStack
        = .ok ({initialStack with stack := rest}.push (.vBool (decide (a ≤ b)))) :=
    Stack.Sim.runOpcode_LESSTHANOREQUAL_intInt initialStack a b rest hStk
  have hTailTail : initialStack.stack.tail.tail = rest := by
    rw [hStk]; rfl
  have hLe' :
      Stack.Eval.runOpcode "OP_LESSTHANOREQUAL" initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBool (decide (a ≤ b)))) := by
    rw [hLe, hTailTail]
  have hSubstrate :
      Stack.Eval.runOps [.swap, .swap, .opcode "OP_LESSTHANOREQUAL"] initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBool (decide (a ≤ b)))) :=
    stageC_simpleStep_binOp_d1d0_consume_core
      n2 n1 .param .param tsm_rest anfSt initialStack a b
      "OP_LESSTHANOREQUAL" (.vBool (decide (a ≤ b)))
      [.swap, .swap, .opcode "OP_LESSTHANOREQUAL"]
      hAgrees hLookupL hLookupR rfl hLe'
  show (Stack.Eval.runOps
          ([.swap, .swap, .opcode "OP_LESSTHANOREQUAL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hSubstrate]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .swap, .opcode "OP_GREATERTHAN", .push (.bool true)]`. -/
private theorem runOps_swap_swap_gt_pushTrue_of_agreesTagged
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .swap, .opcode "OP_GREATERTHAN", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, hStk⟩ :=
    initialStack_top_two_vBigint_of_agreesTagged n1 n2 tsm_rest anfSt
      initialStack a b hAgrees hLookupL hLookupR
  have hGt :
      Stack.Eval.runOpcode "OP_GREATERTHAN" initialStack
        = .ok ({initialStack with stack := rest}.push (.vBool (decide (a > b)))) :=
    Stack.Sim.runOpcode_GREATERTHAN_intInt initialStack a b rest hStk
  have hTailTail : initialStack.stack.tail.tail = rest := by
    rw [hStk]; rfl
  have hGt' :
      Stack.Eval.runOpcode "OP_GREATERTHAN" initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBool (decide (a > b)))) := by
    rw [hGt, hTailTail]
  have hSubstrate :
      Stack.Eval.runOps [.swap, .swap, .opcode "OP_GREATERTHAN"] initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBool (decide (a > b)))) :=
    stageC_simpleStep_binOp_d1d0_consume_core
      n2 n1 .param .param tsm_rest anfSt initialStack a b
      "OP_GREATERTHAN" (.vBool (decide (a > b)))
      [.swap, .swap, .opcode "OP_GREATERTHAN"]
      hAgrees hLookupL hLookupR rfl hGt'
  show (Stack.Eval.runOps
          ([.swap, .swap, .opcode "OP_GREATERTHAN"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hSubstrate]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .swap, .opcode "OP_GREATERTHANOREQUAL", .push (.bool true)]`. -/
private theorem runOps_swap_swap_ge_pushTrue_of_agreesTagged
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .swap, .opcode "OP_GREATERTHANOREQUAL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, hStk⟩ :=
    initialStack_top_two_vBigint_of_agreesTagged n1 n2 tsm_rest anfSt
      initialStack a b hAgrees hLookupL hLookupR
  have hGe :
      Stack.Eval.runOpcode "OP_GREATERTHANOREQUAL" initialStack
        = .ok ({initialStack with stack := rest}.push (.vBool (decide (a ≥ b)))) :=
    Stack.Sim.runOpcode_GREATERTHANOREQUAL_intInt initialStack a b rest hStk
  have hTailTail : initialStack.stack.tail.tail = rest := by
    rw [hStk]; rfl
  have hGe' :
      Stack.Eval.runOpcode "OP_GREATERTHANOREQUAL" initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBool (decide (a ≥ b)))) := by
    rw [hGe, hTailTail]
  have hSubstrate :
      Stack.Eval.runOps [.swap, .swap, .opcode "OP_GREATERTHANOREQUAL"] initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBool (decide (a ≥ b)))) :=
    stageC_simpleStep_binOp_d1d0_consume_core
      n2 n1 .param .param tsm_rest anfSt initialStack a b
      "OP_GREATERTHANOREQUAL" (.vBool (decide (a ≥ b)))
      [.swap, .swap, .opcode "OP_GREATERTHANOREQUAL"]
      hAgrees hLookupL hLookupR rfl hGe'
  show (Stack.Eval.runOps
          ([.swap, .swap, .opcode "OP_GREATERTHANOREQUAL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hSubstrate]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .swap, .opcode "OP_NUMEQUAL", .push (.bool true)]`. -/
private theorem runOps_swap_swap_eq_pushTrue_of_agreesTagged
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .swap, .opcode "OP_NUMEQUAL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, hStk⟩ :=
    initialStack_top_two_vBigint_of_agreesTagged n1 n2 tsm_rest anfSt
      initialStack a b hAgrees hLookupL hLookupR
  have hEq :
      Stack.Eval.runOpcode "OP_NUMEQUAL" initialStack
        = .ok ({initialStack with stack := rest}.push (.vBool (decide (a = b)))) :=
    Stack.Sim.runOpcode_NUMEQUAL_intInt initialStack a b rest hStk
  have hTailTail : initialStack.stack.tail.tail = rest := by
    rw [hStk]; rfl
  have hEq' :
      Stack.Eval.runOpcode "OP_NUMEQUAL" initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBool (decide (a = b)))) := by
    rw [hEq, hTailTail]
  have hSubstrate :
      Stack.Eval.runOps [.swap, .swap, .opcode "OP_NUMEQUAL"] initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBool (decide (a = b)))) :=
    stageC_simpleStep_binOp_d1d0_consume_core
      n2 n1 .param .param tsm_rest anfSt initialStack a b
      "OP_NUMEQUAL" (.vBool (decide (a = b)))
      [.swap, .swap, .opcode "OP_NUMEQUAL"]
      hAgrees hLookupL hLookupR rfl hEq'
  show (Stack.Eval.runOps
          ([.swap, .swap, .opcode "OP_NUMEQUAL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hSubstrate]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Issue #116: runtime success of the 2-opcode numeric `!==` tail
`[.swap, .swap, OP_NUMEQUAL, OP_NOT, .push true]`. Reuses the `OP_NUMEQUAL`
substrate (which lands a `.vBool` on top), then `OP_NOT` inverts it and the cap
push succeeds. -/
private theorem runOps_swap_swap_neqTail_pushTrue_of_agreesTagged
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .swap, .opcode "OP_NUMEQUAL", .opcode "OP_NOT", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, hStk⟩ :=
    initialStack_top_two_vBigint_of_agreesTagged n1 n2 tsm_rest anfSt
      initialStack a b hAgrees hLookupL hLookupR
  have hEq :
      Stack.Eval.runOpcode "OP_NUMEQUAL" initialStack
        = .ok ({initialStack with stack := rest}.push (.vBool (decide (a = b)))) :=
    Stack.Sim.runOpcode_NUMEQUAL_intInt initialStack a b rest hStk
  have hTailTail : initialStack.stack.tail.tail = rest := by
    rw [hStk]; rfl
  have hEq' :
      Stack.Eval.runOpcode "OP_NUMEQUAL" initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBool (decide (a = b)))) := by
    rw [hEq, hTailTail]
  have hSubstrate :
      Stack.Eval.runOps [.swap, .swap, .opcode "OP_NUMEQUAL"] initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBool (decide (a = b)))) :=
    stageC_simpleStep_binOp_d1d0_consume_core
      n2 n1 .param .param tsm_rest anfSt initialStack a b
      "OP_NUMEQUAL" (.vBool (decide (a = b)))
      [.swap, .swap, .opcode "OP_NUMEQUAL"]
      hAgrees hLookupL hLookupR rfl hEq'
  show (Stack.Eval.runOps
          ([.swap, .swap, .opcode "OP_NUMEQUAL"] ++ [.opcode "OP_NOT", .push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append, hSubstrate]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Stack.Eval.runOpcode,
    Except.toOption, Stack.Eval.StackState.pop?, Stack.Eval.asBool?,
    Stack.Eval.StackState.push]

/-- Runtime success of `[.swap, .swap, .opcode "OP_NUMNOTEQUAL", .push (.bool true)]`. -/
private theorem runOps_swap_swap_neq_pushTrue_of_agreesTagged
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .swap, .opcode "OP_NUMNOTEQUAL", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, hStk⟩ :=
    initialStack_top_two_vBigint_of_agreesTagged n1 n2 tsm_rest anfSt
      initialStack a b hAgrees hLookupL hLookupR
  have hNeq :
      Stack.Eval.runOpcode "OP_NUMNOTEQUAL" initialStack
        = .ok ({initialStack with stack := rest}.push (.vBool (decide (a ≠ b)))) :=
    Stack.Sim.runOpcode_NUMNOTEQUAL_intInt initialStack a b rest hStk
  have hTailTail : initialStack.stack.tail.tail = rest := by
    rw [hStk]; rfl
  have hNeq' :
      Stack.Eval.runOpcode "OP_NUMNOTEQUAL" initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBool (decide (a ≠ b)))) := by
    rw [hNeq, hTailTail]
  have hSubstrate :
      Stack.Eval.runOps [.swap, .swap, .opcode "OP_NUMNOTEQUAL"] initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBool (decide (a ≠ b)))) :=
    stageC_simpleStep_binOp_d1d0_consume_core
      n2 n1 .param .param tsm_rest anfSt initialStack a b
      "OP_NUMNOTEQUAL" (.vBool (decide (a ≠ b)))
      [.swap, .swap, .opcode "OP_NUMNOTEQUAL"]
      hAgrees hLookupL hLookupR rfl hNeq'
  show (Stack.Eval.runOps
          ([.swap, .swap, .opcode "OP_NUMNOTEQUAL"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hSubstrate]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .swap, .opcode "OP_BOOLAND", .push (.bool true)]`. -/
private theorem runOps_swap_swap_booland_pushTrue_of_agreesTagged
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .swap, .opcode "OP_BOOLAND", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, hStk⟩ :=
    initialStack_top_two_vBigint_of_agreesTagged n1 n2 tsm_rest anfSt
      initialStack a b hAgrees hLookupL hLookupR
  have hAnd :
      Stack.Eval.runOpcode "OP_BOOLAND" initialStack
        = .ok ({initialStack with stack := rest}.push
                 (.vBool (decide (a ≠ 0 ∧ b ≠ 0)))) :=
    Stack.Sim.runOpcode_BOOLAND_intInt initialStack a b rest hStk
  have hTailTail : initialStack.stack.tail.tail = rest := by
    rw [hStk]; rfl
  have hAnd' :
      Stack.Eval.runOpcode "OP_BOOLAND" initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBool (decide (a ≠ 0 ∧ b ≠ 0)))) := by
    rw [hAnd, hTailTail]
  have hSubstrate :
      Stack.Eval.runOps [.swap, .swap, .opcode "OP_BOOLAND"] initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBool (decide (a ≠ 0 ∧ b ≠ 0)))) :=
    stageC_simpleStep_binOp_d1d0_consume_core
      n2 n1 .param .param tsm_rest anfSt initialStack a b
      "OP_BOOLAND" (.vBool (decide (a ≠ 0 ∧ b ≠ 0)))
      [.swap, .swap, .opcode "OP_BOOLAND"]
      hAgrees hLookupL hLookupR rfl hAnd'
  show (Stack.Eval.runOps
          ([.swap, .swap, .opcode "OP_BOOLAND"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hSubstrate]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .swap, .opcode "OP_BOOLOR", .push (.bool true)]`. -/
private theorem runOps_swap_swap_boolor_pushTrue_of_agreesTagged
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .swap, .opcode "OP_BOOLOR", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, hStk⟩ :=
    initialStack_top_two_vBigint_of_agreesTagged n1 n2 tsm_rest anfSt
      initialStack a b hAgrees hLookupL hLookupR
  have hOr :
      Stack.Eval.runOpcode "OP_BOOLOR" initialStack
        = .ok ({initialStack with stack := rest}.push
                 (.vBool (decide (a ≠ 0 ∨ b ≠ 0)))) :=
    Stack.Sim.runOpcode_BOOLOR_intInt initialStack a b rest hStk
  have hTailTail : initialStack.stack.tail.tail = rest := by
    rw [hStk]; rfl
  have hOr' :
      Stack.Eval.runOpcode "OP_BOOLOR" initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBool (decide (a ≠ 0 ∨ b ≠ 0)))) := by
    rw [hOr, hTailTail]
  have hSubstrate :
      Stack.Eval.runOps [.swap, .swap, .opcode "OP_BOOLOR"] initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBool (decide (a ≠ 0 ∨ b ≠ 0)))) :=
    stageC_simpleStep_binOp_d1d0_consume_core
      n2 n1 .param .param tsm_rest anfSt initialStack a b
      "OP_BOOLOR" (.vBool (decide (a ≠ 0 ∨ b ≠ 0)))
      [.swap, .swap, .opcode "OP_BOOLOR"]
      hAgrees hLookupL hLookupR rfl hOr'
  show (Stack.Eval.runOps
          ([.swap, .swap, .opcode "OP_BOOLOR"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hSubstrate]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .swap, .opcode "OP_LSHIFT", .push (.bool true)]`. -/
private theorem runOps_swap_swap_shl_pushTrue_of_agreesTagged
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .swap, .opcode "OP_LSHIFT", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, hStk⟩ :=
    initialStack_top_two_vBigint_of_agreesTagged n1 n2 tsm_rest anfSt
      initialStack a b hAgrees hLookupL hLookupR
  have hShl :
      Stack.Eval.runOpcode "OP_LSHIFT" initialStack
        = .ok ({initialStack with stack := rest}.push
                 (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat))) :=
    Stack.Sim.runOpcode_LSHIFT_intInt initialStack a b rest hStk
  have hTailTail : initialStack.stack.tail.tail = rest := by
    rw [hStk]; rfl
  have hShl' :
      Stack.Eval.runOpcode "OP_LSHIFT" initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat))) := by
    rw [hShl, hTailTail]
  have hSubstrate :
      Stack.Eval.runOps [.swap, .swap, .opcode "OP_LSHIFT"] initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat))) :=
    stageC_simpleStep_binOp_d1d0_consume_core
      n2 n1 .param .param tsm_rest anfSt initialStack a b
      "OP_LSHIFT" (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat))
      [.swap, .swap, .opcode "OP_LSHIFT"]
      hAgrees hLookupL hLookupR rfl hShl'
  show (Stack.Eval.runOps
          ([.swap, .swap, .opcode "OP_LSHIFT"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hSubstrate]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-- Runtime success of `[.swap, .swap, .opcode "OP_RSHIFT", .push (.bool true)]`. -/
private theorem runOps_swap_swap_shr_pushTrue_of_agreesTagged
    (n1 n2 : String) (tsm_rest : TaggedStackMap)
    (anfSt : State) (initialStack : StackState) (a b : Int)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
    (hLookupL : anfSt.lookupParam n1 = some (.vBigint a))
    (hLookupR : anfSt.lookupParam n2 = some (.vBigint b)) :
    (Stack.Eval.runOps
        [.swap, .swap, .opcode "OP_RSHIFT", .push (.bool true)]
        initialStack).toOption.isSome := by
  obtain ⟨rest, hStk⟩ :=
    initialStack_top_two_vBigint_of_agreesTagged n1 n2 tsm_rest anfSt
      initialStack a b hAgrees hLookupL hLookupR
  have hShr :
      Stack.Eval.runOpcode "OP_RSHIFT" initialStack
        = .ok ({initialStack with stack := rest}.push
                 (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat))) :=
    Stack.Sim.runOpcode_RSHIFT_intInt initialStack a b rest hStk
  have hTailTail : initialStack.stack.tail.tail = rest := by
    rw [hStk]; rfl
  have hShr' :
      Stack.Eval.runOpcode "OP_RSHIFT" initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat))) := by
    rw [hShr, hTailTail]
  have hSubstrate :
      Stack.Eval.runOps [.swap, .swap, .opcode "OP_RSHIFT"] initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push
                 (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat))) :=
    stageC_simpleStep_binOp_d1d0_consume_core
      n2 n1 .param .param tsm_rest anfSt initialStack a b
      "OP_RSHIFT" (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat))
      [.swap, .swap, .opcode "OP_RSHIFT"]
      hAgrees hLookupL hLookupR rfl hShr'
  show (Stack.Eval.runOps
          ([.swap, .swap, .opcode "OP_RSHIFT"] ++ [.push (.bool true)])
          initialStack).toOption.isSome
  rw [Stack.Sim.runOps_append]
  rw [hSubstrate]
  simp [Stack.Eval.runOps, Stack.Eval.stepNonIf, Except.toOption]

/-! ### Method-level wrappers for the additional integer binops at d1d0 consume

Each wrapper mirrors `runMethod_lower_public_unique_no_post_singletonBinAdd_isSome`
exactly. The `hNotNeqBytes` discriminant fires only when both `opName = "!=="`
and `rt = some "bytes"`; for `"==="` integer (rt ≠ some "bytes") we discharge
a separate `binopOpcode` reduction. -/

/-- **Method-level runtime-success wrapper for `singletonBinDivWithCap`.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinDiv_isSome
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
    (hCap : singletonBinDivWithCap m n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap
        methods props m "/" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .swap, .opcode "OP_DIV", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_swap_div_pushTrue_of_agreesTagged n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR hNonzero

/-- **Method-level runtime-success wrapper for `singletonBinModWithCap`.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinMod_isSome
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
    (hCap : singletonBinModWithCap m n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap
        methods props m "%" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .swap, .opcode "OP_MOD", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_swap_mod_pushTrue_of_agreesTagged n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR hNonzero

/-- **Method-level runtime-success wrapper for `singletonBinLtWithCap`.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinLt_isSome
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
    (hCap : singletonBinLtWithCap m n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap
        methods props m "<" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .swap, .opcode "OP_LESSTHAN", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_swap_lt_pushTrue_of_agreesTagged n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `singletonBinLeWithCap`.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinLe_isSome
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
    (hCap : singletonBinLeWithCap m n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap
        methods props m "<=" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .swap, .opcode "OP_LESSTHANOREQUAL", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_swap_le_pushTrue_of_agreesTagged n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `singletonBinGtWithCap`.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinGt_isSome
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
    (hCap : singletonBinGtWithCap m n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap
        methods props m ">" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .swap, .opcode "OP_GREATERTHAN", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_swap_gt_pushTrue_of_agreesTagged n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `singletonBinGeWithCap`.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinGe_isSome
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
    (hCap : singletonBinGeWithCap m n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap
        methods props m ">=" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .swap, .opcode "OP_GREATERTHANOREQUAL", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_swap_ge_pushTrue_of_agreesTagged n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `singletonBinEqWithCap`.**

Requires `rt ≠ some "bytes"` so the lowerer's `===` branch picks
`OP_NUMEQUAL`. -/
theorem runMethod_lower_public_unique_no_post_singletonBinEq_isSome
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
    (hCap : singletonBinEqWithCap m n1 n2 bn bcap tail rt src srcCap)
    (hRtNotBytes : rt ≠ some "bytes")
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap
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
          [.swap, .swap, .opcode "OP_NUMEQUAL", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_swap_eq_pushTrue_of_agreesTagged n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `singletonBinNeqWithCap`.**

Requires `rt ≠ some "bytes"` so the lowerer's `!==` branch picks
`OP_NUMNOTEQUAL` (without the trailing `OP_NOT` peephole). -/
theorem runMethod_lower_public_unique_no_post_singletonBinNeq_isSome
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
    (hCap : singletonBinNeqWithCap m n1 n2 bn bcap tail rt src srcCap)
    (hRtNotBytes : rt ≠ some "bytes")
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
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
  rw [lowerMethodUserRawOps_singletonBinNeqWithCap
        methods props m "!==" n1 n2 bn bcap tail rt src srcCap hCap rfl]
  -- Reduce `binopOpcode "!==" rt` to "OP_NUMEQUAL" using hRtNotBytes.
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
          [.swap, .swap, .opcode "OP_NUMEQUAL", .opcode "OP_NOT", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_swap_neqTail_pushTrue_of_agreesTagged n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `singletonBinAndWithCap`.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinAnd_isSome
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
    (hCap : singletonBinAndWithCap m n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap
        methods props m "&&" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .swap, .opcode "OP_BOOLAND", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_swap_booland_pushTrue_of_agreesTagged n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `singletonBinOrWithCap`.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinOr_isSome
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
    (hCap : singletonBinOrWithCap m n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap
        methods props m "||" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .swap, .opcode "OP_BOOLOR", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_swap_boolor_pushTrue_of_agreesTagged n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `singletonBinShlWithCap`.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinShl_isSome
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
    (hCap : singletonBinShlWithCap m n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap
        methods props m "<<" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .swap, .opcode "OP_LSHIFT", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_swap_shl_pushTrue_of_agreesTagged n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR

/-- **Method-level runtime-success wrapper for `singletonBinShrWithCap`.** -/
theorem runMethod_lower_public_unique_no_post_singletonBinShr_isSome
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
    (hCap : singletonBinShrWithCap m n1 n2 bn bcap tail rt src srcCap)
    (hAgrees : agreesTagged
      ((n2, .param) :: (n1, .param) :: tsm_rest) anfSt initialStack)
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
  rw [lowerMethodUserRawOps_singletonBinOpWithCap
        methods props m ">>" n1 n2 bn bcap tail rt src srcCap hCap hNotNeqBytes]
  show (Stack.Eval.runOps
          [.swap, .swap, .opcode "OP_RSHIFT", .push (.bool true)]
          initialStack).toOption.isSome
  exact runOps_swap_swap_shr_pushTrue_of_agreesTagged n1 n2 tsm_rest anfSt
    initialStack a b hAgrees hLookupL hLookupR


end Agrees
end RunarVerification.Stack
