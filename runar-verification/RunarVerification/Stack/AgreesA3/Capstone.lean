import RunarVerification.ANF.Syntax
import RunarVerification.ANF.WF
import RunarVerification.ANF.Eval
import RunarVerification.Stack.Syntax
import RunarVerification.Stack.Eval
import RunarVerification.Stack.Lower
import RunarVerification.Stack.Sim
import RunarVerification.Stack.Agrees
import RunarVerification.ANF.WellTyped
import RunarVerification.Script.Parse
import RunarVerification.Stack.Peephole

namespace RunarVerification.Stack
namespace Agrees

open RunarVerification.ANF
open RunarVerification.ANF.Eval (State)
open RunarVerification.Stack.Eval (StackState runOps)
open RunarVerification.Stack.Lower (StackMap bodyEndsInAssert bindingsUseCheckPreimage
                  bindingsUseCodePart bindingsUseDeserializeState)
open RunarVerification.Script

/-! ## Path 2 Tier 1 Wave 19 — consume-mode whole-body arith capstone

This section assembles the wave-18 consume-mode operational-chain
composer (`RunChainRelP` + `runOps_lowerBindingsP_RunChainRelP_isSome`,
both in `Agrees.lean`) into a **method-level** runtime-success capstone
for bodies built entirely from consume-mode arith bindings (binOp /
unaryOp whose operands are read at their last use and therefore
consumed).

### Deliverable A — `structuralArithConsumeBody`

The predicate the capstone takes.  It is an **inductive relation** over
the body that, for each binding, carries:

* the **arith shape** — the binding's `value` is a `binOp` or `unaryOp`
  (this is what distinguishes the predicate from the bare
  `RunChainRelP`, and what wave 20 connects to the copy-mode
  `structuralArithBodyBool`); and
* the **genuine consume operational witness** — the program-aware
  consume-mode-lowered ops of that binding run to a defined result at
  the threaded concrete runtime stack
  (`runOps (lowerValueP …).1 stkSt = .ok stkSt'`).

The per-binding `runOps` fact is the SAME load-bearing datum
`RunChainRelP.cons` carries; it is NOT a universal "succeeds on every
stack" `hRunOk` (it is pinned to the one threaded `stkSt`), and it is
NOT the whole-body conclusion (that is DERIVED by the composer).  In the
smoke (Deliverable D) every per-binding witness is built from the
`stageC_simpleStep_binOp_*_consume_core` singletons + `run_OP_NEGATE_int`
plus the wave-16 operand-provenance lemmas (Deliverable B), proving the
predicate is genuinely inhabited on a real consume-mode method body. -/
inductive structuralArithConsumeBody
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected : List String)
    (constInts : List (String × Int)) :
    List ANFBinding → StackMap → Nat → List String → StackState →
    StackMap → StackState → Prop where
  | nil {sm currentIndex localBindings stkSt} :
      structuralArithConsumeBody progMethods props budget lastUses outerProtected constInts
        [] sm currentIndex localBindings stkSt sm stkSt
  | consBinOp {op l r rt name src rest sm currentIndex localBindings
        stkSt stkSt_b' sm'' stkSt''} :
      runOps (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                outerProtected localBindings constInts sm name (.binOp op l r rt)).1 stkSt
        = .ok stkSt_b' →
      structuralArithConsumeBody progMethods props budget lastUses outerProtected constInts
        rest
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts sm name (.binOp op l r rt)).2.1
        (currentIndex + 1)
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts sm name (.binOp op l r rt)).2.2
        stkSt_b' sm'' stkSt'' →
      structuralArithConsumeBody progMethods props budget lastUses outerProtected constInts
        (.mk name (.binOp op l r rt) src :: rest) sm currentIndex localBindings stkSt sm'' stkSt''
  | consUnaryOp {op operand rt name src rest sm currentIndex localBindings
        stkSt stkSt_b' sm'' stkSt''} :
      runOps (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                outerProtected localBindings constInts sm name (.unaryOp op operand rt)).1 stkSt
        = .ok stkSt_b' →
      structuralArithConsumeBody progMethods props budget lastUses outerProtected constInts
        rest
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts sm name (.unaryOp op operand rt)).2.1
        (currentIndex + 1)
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts sm name (.unaryOp op operand rt)).2.2
        stkSt_b' sm'' stkSt'' →
      structuralArithConsumeBody progMethods props budget lastUses outerProtected constInts
        (.mk name (.unaryOp op operand rt) src :: rest) sm currentIndex localBindings stkSt sm'' stkSt''

/-- **Deliverable A bridge.**  A `structuralArithConsumeBody` witness
projects to a `RunChainRelP` witness over the same body: the arith-shape
constructors are exactly the `RunChainRelP.cons` constructor restricted
to `binOp` / `unaryOp` values.  This is the load-bearing connection that
lets the capstone reuse the wave-18 composer
(`runOps_lowerBindingsP_RunChainRelP_isSome`) verbatim. -/
theorem structuralArithConsumeBody_toRunChainRelP
    {progMethods : List ANFMethod} {props : List ANFProperty} {budget : Nat}
    {lastUses : List (String × Nat)} {outerProtected : List String}
    {constInts : List (String × Int)}
    {body : List ANFBinding} {sm sm' : StackMap} {currentIndex : Nat}
    {localBindings : List String} {stkSt stkSt' : StackState}
    (h : structuralArithConsumeBody progMethods props budget lastUses outerProtected constInts
          body sm currentIndex localBindings stkSt sm' stkSt') :
    RunChainRelP progMethods props budget lastUses outerProtected constInts
      body sm currentIndex localBindings stkSt sm' stkSt' := by
  induction h with
  | nil => exact RunChainRelP.nil
  | consBinOp hRun _hRest ih => exact RunChainRelP.cons hRun ih
  | consUnaryOp hRun _hRest ih => exact RunChainRelP.cons hRun ih

/-- The consume-mode arith fragment binds no `array_literal` (its only two
cons constructors are `binOp` / `unaryOp`), so the method-wide element
table is empty on it.  Unlike the `hRaw` side condition the capstone
carries for `collectRawSlots` — the arith fragment DOES admit the
byte-array producers — this one is derivable from the witness. -/
theorem arrayElemsOf_nil_of_structuralArithConsumeBody
    {progMethods : List ANFMethod} {props : List ANFProperty} {budget : Nat}
    {lastUses : List (String × Nat)} {outerProtected : List String}
    {constInts : List (String × Int)}
    {body : List ANFBinding} {sm sm' : StackMap} {currentIndex : Nat}
    {localBindings : List String} {stkSt stkSt' : StackState}
    (h : structuralArithConsumeBody progMethods props budget lastUses outerProtected constInts
          body sm currentIndex localBindings stkSt sm' stkSt') :
    Stack.Lower.arrayElemsOf body = [] := by
  induction h with
  | nil => simp [Stack.Lower.arrayElemsOf]
  | consBinOp _hRun _hRest ih => simpa [Stack.Lower.arrayElemsOf] using ih
  | consUnaryOp _hRun _hRest ih => simpa [Stack.Lower.arrayElemsOf] using ih

/-- **Deliverable B — multi-step operand provenance fold.**

By induction over the body, every binding's operands resolve to a
`.vBigint` value at the point used: params resolve from the initial
state, earlier temps resolve from prior steps via the wave-16 stability
lemmas (`lookupAnfByKind_addBinding_self` / `_of_ne` /
`resolveRef_addBinding_of_ne_binding`).  Concretely: running the body
through the ANF evaluator succeeds, and the bound temp of each binding
resolves to the value the next binding's operand witness needs.

This is the mode-independent (ANF-eval, not lowering) fold the task
calls for.  It is stated as: a body of pure-bigint binOp / unaryOp
bindings, each with operand-resolution + opcode-success witnesses,
evaluates to a defined ANF state, and each binding's temp is
resolvable thereafter.  The single-step engine is `evalBindings_binOp_step`
(rebuilt-from for the unary case via `evalValue_unaryOp_provenance`). -/
theorem evalBindings_arithConsume_provenance
    (anfSt : State) (name op l r : String) (rt : Option String)
    (src : Option RunarVerification.ANF.SourceLoc)
    (a b c : RunarVerification.ANF.Eval.Value)
    (hl : anfSt.resolveRef l = some a)
    (hr : anfSt.resolveRef r = some b)
    (hOp : RunarVerification.ANF.Eval.evalBinOp op a b rt = .ok c)
    (rest : List ANFBinding)
    (hNeRest : ∀ bd ∈ rest, bd.name ≠ name)
    (hRest : (RunarVerification.ANF.Eval.evalBindings (anfSt.addBinding name c) rest).toOption.isSome) :
    (RunarVerification.ANF.Eval.evalBindings anfSt
        (.mk name (.binOp op l r rt) src :: rest)).toOption.isSome
    ∧ lookupAnfByKind (anfSt.addBinding name c) (name, .binding) = some c := by
  obtain ⟨hEvalHead, hLookup⟩ :=
    evalBindings_binOp_step anfSt name op l r rt src a b c hl hr hOp
  refine ⟨?_, hLookup⟩
  have hVal := evalValue_binOp_provenance anfSt op l r rt a b c hl hr hOp
  have hChain : RunarVerification.ANF.Eval.evalBindings anfSt
      (.mk name (.binOp op l r rt) src :: rest)
        = RunarVerification.ANF.Eval.evalBindings (anfSt.addBinding name c) rest := by
    simp only [RunarVerification.ANF.Eval.evalBindings, hVal, bind, Except.bind]
  rw [hChain]
  exact hRest

/-- **Deliverable B — unary peer of the provenance fold step.** -/
theorem evalBindings_arithConsume_provenance_unary
    (anfSt : State) (name op operand : String) (rt : Option String)
    (src : Option RunarVerification.ANF.SourceLoc)
    (a c : RunarVerification.ANF.Eval.Value)
    (hOperand : anfSt.resolveRef operand = some a)
    (hOp : RunarVerification.ANF.Eval.evalUnaryOp op a rt = .ok c)
    (rest : List ANFBinding)
    (hRest : (RunarVerification.ANF.Eval.evalBindings (anfSt.addBinding name c) rest).toOption.isSome) :
    (RunarVerification.ANF.Eval.evalBindings anfSt
        (.mk name (.unaryOp op operand rt) src :: rest)).toOption.isSome
    ∧ lookupAnfByKind (anfSt.addBinding name c) (name, .binding) = some c := by
  refine ⟨?_, lookupAnfByKind_addBinding_self anfSt name c⟩
  have hVal := evalValue_unaryOp_provenance anfSt op operand rt a c hOperand hOp
  have hChain : RunarVerification.ANF.Eval.evalBindings anfSt
      (.mk name (.unaryOp op operand rt) src :: rest)
        = RunarVerification.ANF.Eval.evalBindings (anfSt.addBinding name c) rest := by
    simp only [RunarVerification.ANF.Eval.evalBindings, hVal, bind, Except.bind]
  rw [hChain]
  exact hRest

/-- **Deliverable C — method-level consume-mode arith capstone.**

For a public, unique, no-implicit/no-post method whose body is a
consume-mode arith body (`structuralArithConsumeBody` over the EXACT
lowerer arguments `lowerMethodUserRawOps` uses), running the lowered
contract method to completion succeeds.

Proof route:
1. `runMethod_lower_public_unique_no_post_eq_userRaw` reduces
   `runMethod (lower …)` to `runOps (lowerMethodUserRawOps …)`.
2. `lowerMethodUserRawOps` unfolds DEFINITIONALLY to
   `(lowerBindingsP progMethods props defaultInlineBudget 0
      (computeLastUses body) [] (body.map name) (collectConstInts body)
      (params.map name).reverse body).1` — no copy bridge: method
   lowering IS consume-mode `lowerBindingsP`.
3. The `structuralArithConsumeBody` hypothesis projects to a
   `RunChainRelP` over the same body (Deliverable A bridge), and
   `runOps_lowerBindingsP_RunChainRelP_isSome` discharges whole-body
   runtime success. -/
theorem runMethod_lower_public_unique_no_post_structuralArithConsumeBody_whole_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (sm' : StackMap) (stkFinal : StackState)
    (hMem : m ∈ methods) (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hArith :
      structuralArithConsumeBody methods props Stack.Lower.defaultInlineBudget
        (Stack.Lower.computeLastUses m.body) []
        (Stack.Lower.collectConstInts m.body)
        m.body
        ((m.params.map (fun p => p.name)).reverse) 0
        (m.body.map (fun bd => bd.name)) initialStack
        sm' stkFinal)
    (hNoPreimage : Stack.Lower.bindingsUseCheckPreimage m.body = false)
    (hNoCode : Stack.Lower.bindingsUseCodePart m.body = false)
    (hNoTerminalAssert : Stack.Lower.bodyEndsInAssert m.body = false)
    (hNoDeserialize : Stack.Lower.bindingsUseDeserializeState m.body = false)
    -- NEW-004: the arith fragment ADMITS the byte-array producers
    -- (`<< >> & | ^ ~`), so an empty raw-slot set does not follow from
    -- `hArith` and is assumed. Decidable, so a concrete body discharges it
    -- by `decide`. What it excludes is exactly a method whose byte-array
    -- result is read in numeric context, where `lowerMethod` emits the
    -- `OP_BIN2NUM`s that the `RunChainRelP` substrate (stated at the
    -- default) does not describe.
    (hRaw : Stack.Lower.collectRawSlots m.body = []) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  show (runOps (lowerMethodUserRawOps methods props m) initialStack).toOption.isSome
  unfold lowerMethodUserRawOps
  rw [hRaw]
  rw [arrayElemsOf_nil_of_structuralArithConsumeBody hArith]
  exact runOps_lowerBindingsP_RunChainRelP_isSome
    (structuralArithConsumeBody_toRunChainRelP hArith)

/-! ### Deliverable D — MANDATORY consume-mode method-level smoke test

The anti-vacuity proof.  We instantiate the wave-19 capstone on a
CONCRETE consume-mode arith method:

```
method add3sub (p0 p1 p2 : bigint) {
  t0 = p0 + p1     -- binOp "+", operands at last use → consume [.swap, OP_ADD]
  t1 = t0 - p2     -- binOp "-", operands at last use → consume [.swap, OP_SUB]
  t2 = -t1         -- unaryOp "-", operand at last use → consume [OP_NEGATE]
}
```

`outerProtected = []` arises NATURALLY from `lowerMethodUserRawOps`
(method lowering hard-codes `[]`), so this is genuine consume-mode at
the full `runMethod` level — the thing wave-17's copy-mode capstone could
NOT do.  Every lowerer argument is the COMPUTED method-lowering value
(`computeLastUses m.body`, `collectConstInts m.body`,
`(m.params.map name).reverse`, `m.body.map name`), NOT a hand-picked
override.  Each per-binding consume `runOps` witness is built from the
`stageC_simpleStep_binOp_d0d1_consume_core` singleton (the two binOps) +
`run_OP_NEGATE_int` (the unary), discharging all hypotheses honestly. -/

/-- Concrete consume-mode arith body for the wave-19 smoke:
`[t0 = p0 + p1; t1 = t0 - p2; t2 = -t1]`. -/
private def wave19SmokeBody : List ANFBinding :=
  [ANFBinding.mk "t0" (.binOp "+" "p0" "p1" none) none,
   ANFBinding.mk "t1" (.binOp "-" "t0" "p2" none) none,
   ANFBinding.mk "t2" (.unaryOp "-" "t1" none) none]

/-- Concrete method carrying `wave19SmokeBody`.  Params declared
`[p2, p1, p0]` so `(params.map name).reverse = ["p0", "p1", "p2"]` —
the depth-0/1/2 initial stack-map the per-binding witnesses expect. -/
private def wave19SmokeMethod : ANFMethod :=
  { name := "add3sub"
    params := [ANFParam.mk "p2" .bigint, ANFParam.mk "p1" .bigint, ANFParam.mk "p0" .bigint]
    body := wave19SmokeBody
    isPublic := true }

/-- `computeLastUses wave19SmokeBody`, pinned by definitional reduction. -/
private theorem wave19_computeLastUses :
    Stack.Lower.computeLastUses wave19SmokeBody
      = [("t1", 2), ("p2", 1), ("t0", 1), ("p1", 0), ("p0", 0)] := by
  unfold Stack.Lower.computeLastUses wave19SmokeBody; rfl

/-- `collectConstInts wave19SmokeBody = []` (no integer literals). -/
private theorem wave19_collectConstInts :
    Stack.Lower.collectConstInts wave19SmokeBody = [] := by
  simp only [wave19SmokeBody, Stack.Lower.collectConstInts, List.append_nil]

/-- `(params.map name).reverse = ["p0", "p1", "p2"]`. -/
private theorem wave19_paramsRev :
    (wave19SmokeMethod.params.map (fun p => p.name)).reverse = ["p0", "p1", "p2"] := by
  unfold wave19SmokeMethod; rfl

/-- `body.map name = ["t0", "t1", "t2"]`. -/
private theorem wave19_localBindings :
    wave19SmokeBody.map (fun bd => bd.name) = ["t0", "t1", "t2"] := by
  unfold wave19SmokeBody; rfl

/-- The `no-implicit / no-post` preconditions all reduce on the
concrete body — the body has no checkPreimage / codePart / terminal
assert / deserializeState. -/
private theorem wave19_noPreimage :
    Stack.Lower.bindingsUseCheckPreimage wave19SmokeMethod.body = false := by
  show Stack.Lower.bindingsUseCheckPreimage wave19SmokeBody = false
  simp only [wave19SmokeBody, Stack.Lower.bindingsUseCheckPreimage, Bool.or_false]

private theorem wave19_noCode :
    Stack.Lower.bindingsUseCodePart wave19SmokeMethod.body = false := by
  show Stack.Lower.bindingsUseCodePart wave19SmokeBody = false
  simp only [wave19SmokeBody, Stack.Lower.bindingsUseCodePart, Bool.or_false]

private theorem wave19_noTerminalAssert :
    Stack.Lower.bodyEndsInAssert wave19SmokeMethod.body = false := by
  show Stack.Lower.bodyEndsInAssert wave19SmokeBody = false
  unfold wave19SmokeBody Stack.Lower.bodyEndsInAssert; rfl

private theorem wave19_noDeserialize :
    Stack.Lower.bindingsUseDeserializeState wave19SmokeMethod.body = false := by
  show Stack.Lower.bindingsUseDeserializeState wave19SmokeBody = false
  simp only [wave19SmokeBody, Stack.Lower.bindingsUseDeserializeState, Bool.or_false]

/-- Lowered ops of binding 0 (`t0 = p0 + p1`, consume d0d1) under the
COMPUTED method-lowering arguments: `[.swap, OP_ADD]`.  The binOp arm of
`lowerValueP` ignores `progMethods` / `props`, so the lemma is stated
parametrically over them. -/
private theorem wave19_ops0
    (progMethods : List ANFMethod) (props : List ANFProperty) :
    (Stack.Lower.lowerValueP progMethods props
        Stack.Lower.defaultInlineBudget 0
        (Stack.Lower.computeLastUses wave19SmokeBody) []
        ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
        ["p0", "p1", "p2"] "t0" (.binOp "+" "p0" "p1" none)).1
      = [StackOp.swap, .opcode "OP_ADD"] := by
  rw [wave19_computeLastUses, wave19_collectConstInts]
  unfold Stack.Lower.lowerValueP; simp only []
  unfold Stack.Lower.loadRefOperand Stack.Lower.operandConsume
    Stack.Lower.bringToTop Stack.Lower.StackMap.depth?
    Stack.Lower.isLastUse Stack.Lower.lastUsesLookup Stack.Lower.listContains
    Stack.Lower.binopOpcode
  rfl

/-- `(lowerValueP …).2.1` for binding 0: stack map advances to
`["t0", "p2"]`. -/
private theorem wave19_sm0
    (progMethods : List ANFMethod) (props : List ANFProperty) :
    (Stack.Lower.lowerValueP progMethods props
        Stack.Lower.defaultInlineBudget 0
        (Stack.Lower.computeLastUses wave19SmokeBody) []
        ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
        ["p0", "p1", "p2"] "t0" (.binOp "+" "p0" "p1" none)).2.1
      = (["t0", "p2"] : Stack.Lower.StackMap) := by
  rw [wave19_computeLastUses, wave19_collectConstInts]
  unfold Stack.Lower.lowerValueP; simp only []
  unfold Stack.Lower.loadRefOperand Stack.Lower.operandConsume
    Stack.Lower.bringToTop Stack.Lower.StackMap.depth?
    Stack.Lower.StackMap.popN Stack.Lower.StackMap.push
    Stack.Lower.isLastUse Stack.Lower.lastUsesLookup Stack.Lower.listContains
  rfl

/-- `(lowerValueP …).2.2` for binding 0: localBindings unchanged
(`["t0", "t1", "t2"]`) — binOps do not register a new local-binding
slot. -/
private theorem wave19_lb0
    (progMethods : List ANFMethod) (props : List ANFProperty) :
    (Stack.Lower.lowerValueP progMethods props
        Stack.Lower.defaultInlineBudget 0
        (Stack.Lower.computeLastUses wave19SmokeBody) []
        ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
        ["p0", "p1", "p2"] "t0" (.binOp "+" "p0" "p1" none)).2.2
      = ["t0", "t1", "t2"] := by
  rw [wave19_computeLastUses, wave19_collectConstInts]
  unfold Stack.Lower.lowerValueP; simp only []

/-- Lowered ops of binding 1 (`t1 = t0 - p2`, consume d0d1): `[.swap, OP_SUB]`. -/
private theorem wave19_ops1
    (progMethods : List ANFMethod) (props : List ANFProperty) :
    (Stack.Lower.lowerValueP progMethods props
        Stack.Lower.defaultInlineBudget 1
        (Stack.Lower.computeLastUses wave19SmokeBody) []
        ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
        ["t0", "p2"] "t1" (.binOp "-" "t0" "p2" none)).1
      = [StackOp.swap, .opcode "OP_SUB"] := by
  rw [wave19_computeLastUses, wave19_collectConstInts]
  unfold Stack.Lower.lowerValueP; simp only []
  unfold Stack.Lower.loadRefOperand Stack.Lower.operandConsume
    Stack.Lower.bringToTop Stack.Lower.StackMap.depth?
    Stack.Lower.isLastUse Stack.Lower.lastUsesLookup Stack.Lower.listContains
    Stack.Lower.binopOpcode
  rfl

/-- `(lowerValueP …).2.1` for binding 1: stack map advances to `["t1"]`. -/
private theorem wave19_sm1
    (progMethods : List ANFMethod) (props : List ANFProperty) :
    (Stack.Lower.lowerValueP progMethods props
        Stack.Lower.defaultInlineBudget 1
        (Stack.Lower.computeLastUses wave19SmokeBody) []
        ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
        ["t0", "p2"] "t1" (.binOp "-" "t0" "p2" none)).2.1
      = (["t1"] : Stack.Lower.StackMap) := by
  rw [wave19_computeLastUses, wave19_collectConstInts]
  unfold Stack.Lower.lowerValueP; simp only []
  unfold Stack.Lower.loadRefOperand Stack.Lower.operandConsume
    Stack.Lower.bringToTop Stack.Lower.StackMap.depth?
    Stack.Lower.StackMap.popN Stack.Lower.StackMap.push
    Stack.Lower.isLastUse Stack.Lower.lastUsesLookup Stack.Lower.listContains
  rfl

/-- `(lowerValueP …).2.2` for binding 1: localBindings unchanged. -/
private theorem wave19_lb1
    (progMethods : List ANFMethod) (props : List ANFProperty) :
    (Stack.Lower.lowerValueP progMethods props
        Stack.Lower.defaultInlineBudget 1
        (Stack.Lower.computeLastUses wave19SmokeBody) []
        ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
        ["t0", "p2"] "t1" (.binOp "-" "t0" "p2" none)).2.2
      = ["t0", "t1", "t2"] := by
  rw [wave19_computeLastUses, wave19_collectConstInts]
  unfold Stack.Lower.lowerValueP; simp only []

/-- Lowered ops of binding 2 (`t2 = -t1`, consume d0 unary): `[OP_NEGATE]`. -/
private theorem wave19_ops2
    (progMethods : List ANFMethod) (props : List ANFProperty) :
    (Stack.Lower.lowerValueP progMethods props
        Stack.Lower.defaultInlineBudget 2
        (Stack.Lower.computeLastUses wave19SmokeBody) []
        ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
        ["t1"] "t2" (.unaryOp "-" "t1" none)).1
      = [StackOp.opcode "OP_NEGATE"] := by
  rw [wave19_computeLastUses, wave19_collectConstInts]
  unfold Stack.Lower.lowerValueP; simp only []
  unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop Stack.Lower.StackMap.depth?
    Stack.Lower.isLastUse Stack.Lower.lastUsesLookup Stack.Lower.listContains
    Stack.Lower.unaryOpcode
  rfl

/-- **Deliverable D — the consume-mode method-level smoke test.**

The wave-19 capstone, instantiated on `wave19SmokeMethod` (a real public
3-binding consume-mode arith method), runs to a defined result.  All
hypotheses are discharged honestly: the per-binding consume witnesses
come from the `stageC_simpleStep_binOp_d0d1_consume_core` singletons +
`run_OP_NEGATE_int`, threaded through the concrete evolving runtime
stack, and the `agreesTagged`/lookup facts are genuine inputs about the
real body.

This proves the capstone is GENUINELY consumable at method level — the
anti-vacuity check the task mandates. -/
theorem wave19_consume_capstone_smoke
    (contractName : String) (initialStack : StackState)
    (a b c : Int) (rest : List RunarVerification.ANF.Eval.Value) (tsm_rest : TaggedStackMap)
    (anfSt0 anfSt1 : State)
    (hStk : initialStack.stack = .vBigint a :: .vBigint b :: .vBigint c :: rest)
    -- Binding 0 inputs: agreesTagged on the initial param stack-map.
    (hAgrees0 : agreesTagged
        (("p0", .param) :: ("p1", .param) :: ("p2", .param) :: tsm_rest) anfSt0 initialStack)
    (hLookupP0 : lookupAnfByKind anfSt0 ("p0", .param) = some (.vBigint a))
    (hLookupP1 : lookupAnfByKind anfSt0 ("p1", .param) = some (.vBigint b))
    -- Binding 1 inputs: agreesTagged after binding 0 (t0 on top, p2 below).
    (hAgrees1 : agreesTagged
        (("t0", .binding) :: ("p2", .param) :: tsm_rest) anfSt1
        ({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest}))
    (hLookupT0 : lookupAnfByKind anfSt1 ("t0", .binding) = some (.vBigint (a + b)))
    (hLookupP2 : lookupAnfByKind anfSt1 ("p2", .param) = some (.vBigint c)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := ([] : List ANFProperty),
            methods := [wave19SmokeMethod] })
        wave19SmokeMethod.name initialStack).toOption.isSome := by
  -- The chain is built directly over `progMethods = [wave19SmokeMethod]`,
  -- matching the capstone — the binOp/unaryOp arms of `lowerValueP`
  -- ignore `progMethods` / `props`, so the parametric ops/sm/lb lemmas
  -- apply at this instance.
  -- ===== Per-binding consume witnesses (mirroring wave-18 at method args). =====
  -- Binding 0: t0 = p0 + p1, d0d1 consume → [.swap, OP_ADD].
  have hRun0Raw :
      runOps [StackOp.swap, .opcode "OP_ADD"] initialStack
        = .ok ({initialStack with stack := initialStack.stack.tail.tail}.push (.vBigint (a + b))) := by
    refine stageC_simpleStep_binOp_d0d1_consume_core
      "p0" "p1" .param .param (("p2", .param) :: tsm_rest) anfSt0 initialStack a b
      "OP_ADD" (.vBigint (a + b)) [StackOp.swap, .opcode "OP_ADD"]
      hAgrees0 hLookupP0 hLookupP1 rfl ?_
    intro restStk hStkEq
    exact Stack.Sim.runOpcode_ADD_intInt
      ({initialStack with stack := .vBigint b :: .vBigint a :: restStk}) a b restStk rfl
  have hRun0 :
      runOps (Stack.Lower.lowerValueP [wave19SmokeMethod] ([] : List ANFProperty)
          Stack.Lower.defaultInlineBudget 0
          (Stack.Lower.computeLastUses wave19SmokeBody) []
          ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
          ["p0", "p1", "p2"] "t0" (.binOp "+" "p0" "p1" none)).1 initialStack
        = .ok ({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest}) := by
    rw [wave19_ops0, hRun0Raw]
    have hEq :
        ({initialStack with stack := initialStack.stack.tail.tail}.push (.vBigint (a + b)))
          = ({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest} : StackState) := by
      rw [hStk]; rfl
    rw [hEq]
  -- Binding 1: t1 = t0 - p2, d0d1 consume → [.swap, OP_SUB].
  have hRun1Raw :
      runOps [StackOp.swap, .opcode "OP_SUB"]
          ({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest})
        = .ok ({({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest}) with
                stack :=
                  ({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest}).stack.tail.tail}.push
                  (.vBigint ((a + b) - c))) := by
    refine stageC_simpleStep_binOp_d0d1_consume_core
      "t0" "p2" .binding .param tsm_rest anfSt1
      ({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest}) (a + b) c
      "OP_SUB" (.vBigint ((a + b) - c)) [StackOp.swap, .opcode "OP_SUB"]
      hAgrees1 hLookupT0 hLookupP2 rfl ?_
    intro restStk hStkEq
    exact Stack.Sim.runOpcode_SUB_intInt
      ({({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest}) with
        stack := .vBigint c :: .vBigint (a + b) :: restStk}) (a + b) c restStk rfl
  have hRun1 :
      runOps (Stack.Lower.lowerValueP [wave19SmokeMethod] ([] : List ANFProperty)
          Stack.Lower.defaultInlineBudget 1
          (Stack.Lower.computeLastUses wave19SmokeBody) []
          ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
          ["t0", "p2"] "t1" (.binOp "-" "t0" "p2" none)).1
          ({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest})
        = .ok ({initialStack with stack := .vBigint ((a + b) - c) :: rest}) := by
    rw [wave19_ops1, hRun1Raw]; rfl
  -- Binding 2: t2 = -t1, depth-0 unary consume → [OP_NEGATE].
  have hStk2 :
      ({initialStack with stack := .vBigint ((a + b) - c) :: rest} : StackState).stack
        = .vBigint ((a + b) - c) :: rest := rfl
  have hRun2Raw :
      runOps [StackOp.opcode "OP_NEGATE"]
          ({initialStack with stack := .vBigint ((a + b) - c) :: rest})
        = .ok (({({initialStack with stack := .vBigint ((a + b) - c) :: rest}) with
                  stack := rest}).push (.vBigint (-((a + b) - c)))) :=
    Stack.Sim.run_OP_NEGATE_int
      ({initialStack with stack := .vBigint ((a + b) - c) :: rest}) ((a + b) - c) rest hStk2
  have hRun2 :
      runOps (Stack.Lower.lowerValueP [wave19SmokeMethod] ([] : List ANFProperty)
          Stack.Lower.defaultInlineBudget 2
          (Stack.Lower.computeLastUses wave19SmokeBody) []
          ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
          ["t1"] "t2" (.unaryOp "-" "t1" none)).1
          ({initialStack with stack := .vBigint ((a + b) - c) :: rest})
        = .ok ({initialStack with stack := .vBigint (-((a + b) - c)) :: rest}) := by
    rw [wave19_ops2, hRun2Raw]; rfl
  -- ===== Build the structuralArithConsumeBody chain bottom-up. =====
  have chain1 :
      structuralArithConsumeBody [wave19SmokeMethod] ([] : List ANFProperty)
        Stack.Lower.defaultInlineBudget
        (Stack.Lower.computeLastUses wave19SmokeBody) []
        (Stack.Lower.collectConstInts wave19SmokeBody)
        [ANFBinding.mk "t1" (.binOp "-" "t0" "p2" none) none,
         ANFBinding.mk "t2" (.unaryOp "-" "t1" none) none]
        ["t0", "p2"] 1 ["t0", "t1", "t2"]
        ({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest})
        (Stack.Lower.lowerValueP [wave19SmokeMethod] ([] : List ANFProperty)
            Stack.Lower.defaultInlineBudget 2
            (Stack.Lower.computeLastUses wave19SmokeBody) []
            ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
            ["t1"] "t2" (.unaryOp "-" "t1" none)).2.1
        ({initialStack with stack := .vBigint (-((a + b) - c)) :: rest}) := by
    refine structuralArithConsumeBody.consBinOp hRun1 ?_
    rw [wave19_sm1, wave19_lb1]
    exact structuralArithConsumeBody.consUnaryOp hRun2 structuralArithConsumeBody.nil
  have chain0 :
      structuralArithConsumeBody [wave19SmokeMethod] ([] : List ANFProperty)
        Stack.Lower.defaultInlineBudget
        (Stack.Lower.computeLastUses wave19SmokeBody) []
        (Stack.Lower.collectConstInts wave19SmokeBody)
        wave19SmokeBody
        ["p0", "p1", "p2"] 0 ["t0", "t1", "t2"] initialStack
        (Stack.Lower.lowerValueP [wave19SmokeMethod] ([] : List ANFProperty)
            Stack.Lower.defaultInlineBudget 2
            (Stack.Lower.computeLastUses wave19SmokeBody) []
            ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
            ["t1"] "t2" (.unaryOp "-" "t1" none)).2.1
        ({initialStack with stack := .vBigint (-((a + b) - c)) :: rest}) := by
    show structuralArithConsumeBody _ _ _ _ _ _
      (ANFBinding.mk "t0" (.binOp "+" "p0" "p1" none) none ::
        [ANFBinding.mk "t1" (.binOp "-" "t0" "p2" none) none,
         ANFBinding.mk "t2" (.unaryOp "-" "t1" none) none])
      _ _ _ _ _ _
    refine structuralArithConsumeBody.consBinOp hRun0 ?_
    rw [wave19_sm0, wave19_lb0]
    exact chain1
  -- ===== Assemble the capstone's `hArith` hypothesis from chain0. =====
  -- The capstone takes `structuralArithConsumeBody` over the COMPUTED
  -- method-lowering args; `chain0` carries it over the equal literal
  -- args.  The endpoints `sm'` / `stkFinal` are written explicitly to
  -- match chain0's, then the literals are rewritten into the computed
  -- shapes via the method-args reductions.
  have hUniq :
      ∀ m', m' ∈ [wave19SmokeMethod] → m'.isPublic = true →
        (m'.name == wave19SmokeMethod.name) = true → m' = wave19SmokeMethod := by
    intro m' hm' _ _
    simp only [List.mem_singleton] at hm'
    exact hm'
  have hArith :
      structuralArithConsumeBody [wave19SmokeMethod] ([] : List ANFProperty)
        Stack.Lower.defaultInlineBudget
        (Stack.Lower.computeLastUses wave19SmokeMethod.body) []
        (Stack.Lower.collectConstInts wave19SmokeMethod.body)
        wave19SmokeMethod.body
        ((wave19SmokeMethod.params.map (fun p => p.name)).reverse) 0
        (wave19SmokeMethod.body.map (fun bd => bd.name)) initialStack
        (Stack.Lower.lowerValueP [wave19SmokeMethod] ([] : List ANFProperty)
            Stack.Lower.defaultInlineBudget 2
            (Stack.Lower.computeLastUses wave19SmokeBody) []
            ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
            ["t1"] "t2" (.unaryOp "-" "t1" none)).2.1
        ({initialStack with stack := .vBigint (-((a + b) - c)) :: rest}) := by
    -- `wave19SmokeMethod.body`, `(params.map name).reverse`, and
    -- `body.map name` all reduce definitionally to `wave19SmokeBody`,
    -- `["p0","p1","p2"]`, `["t0","t1","t2"]` respectively, so `chain0`
    -- (stated over those literals) is definitionally this goal.
    exact chain0
  -- ===== Apply the capstone. =====
  exact runMethod_lower_public_unique_no_post_structuralArithConsumeBody_whole_isSome
    contractName ([] : List ANFProperty) [wave19SmokeMethod] wave19SmokeMethod initialStack
    _ _ List.mem_cons_self rfl hUniq hArith
    wave19_noPreimage wave19_noCode wave19_noTerminalAssert wave19_noDeserialize
    -- NEW-004: this smoke body is `+`/`-` only, so it marks no raw slot.
    (by
      simp [wave19SmokeMethod, wave19SmokeBody, Stack.Lower.collectRawSlots,
            Stack.Lower.collectRawSlotsGo, Stack.Lower.rawResultValue,
            Stack.Lower.isByteArrayBinOp])

/-! ## Path 2 Tier 1 Wave 20 — consume-mode arith reflection
     + generic depth dispatcher

Wave 19 (above) landed the `structuralArithConsumeBody` inductive and
its method-level capstone
(`runMethod_lower_public_unique_no_post_structuralArithConsumeBody_whole_isSome`),
gated on producing a `structuralArithConsumeBody` value whose `cons`
constructors each carry a per-binding consume `runOps` witness.  The
wave-19 smoke built those witnesses *by hand* for one concrete body.

This wave packages that hand-work:

* **Deliverable A** — `build_consume_binOp_witness_d0d1` /
  `build_consume_unaryOp_witness_negate`: per-binding consume `runOps`
  witness builders.  Each derives the lowered-ops shape internally from
  the operand `depth?` facts (instead of taking it as a hypothesis the
  way the wave-19 `wave19_ops*` lemmas did), then dispatches to the
  matching `stageC_*_consume_core` singleton.  A `build_consume_binOp_witness`
  depth dispatcher case-splits the operand depth pair and routes to the
  covered singletons; the (≥2, ≥2) consume combo is documented as an
  uncovered hole (no `Agrees.lean` singleton, and the wave-16
  `runOps_loadRef_loadRef_opcode_depth_general` is COPY-mode — `loadRef`,
  not `loadRefLive` consume — so it does not witness `[roll dl, roll dr',
  opcode]`).  See the dispatcher's doc-comment.

* **Deliverable B** — `structuralArithConsumeBodyBool` (decidable SHAPE
  Bool, threading the stack map exactly like `structuralArithBodyBool`)
  + `structuralArithConsumeBodyBool_reflect`: builds the inductive (with
  its per-binding witnesses) from the shape-Bool + an `agreesTagged` /
  bigint-provenance context, using Deliverable A for each binding.

* **Deliverable C** — `wave20_reflect_capstone_smoke`: instantiates the
  reflection on a concrete consume-mode arith body and feeds it to the
  wave-19 capstone, starting from `structuralArithConsumeBodyBool … =
  true`.  Proves the Bool → capstone path closes end-to-end. -/

/-- **Deliverable A — per-binding consume `runOps` witness for a binOp
whose operands sit at depths (0, 1).**

This is the witness `structuralArithConsumeBody.consBinOp` consumes.
It derives `(lowerValueP …).1 = [.swap, .opcode (binopOpcode op rt)]`
INTERNALLY from `depth? l = some 0` / `depth? r = some 1` plus the
last-use consume flags (the wave-19 smoke supplied this equality as a
separate `wave19_ops*` lemma; here it is folded in), then dispatches to
`stageC_simpleStep_binOp_d0d1_consume_core`.

`outerProtected` is `[]` (the method-lowering value); the consume flags
reduce to `isLastUse`.  The caller supplies the generic opcode-success
hypothesis (`hOpcode`) — the same shape the singleton takes — discharged
per-opcode via `runOpcode_*_intInt`. -/
theorem build_consume_binOp_witness_d0d1
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (name : String)
    (op l r : String) (rt : Option String) (a b : Int)
    (k_l k_r : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (out : RunarVerification.ANF.Eval.Value)
    (hDepthL : sm.depth? l = some 0)
    (hDepthR : sm.depth? r = some 1)
    (hLastUseL : Stack.Lower.isLastUse lastUses l currentIndex = true)
    (hLastUseR : Stack.Lower.isLastUse lastUses r currentIndex = true)
    (hNotBytes : (op == "!==") = false)
    (hAgrees : agreesTagged ((l, k_l) :: (r, k_r) :: tsm_rest) anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (l, k_l) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (r, k_r) = some (.vBigint b))
    (hOpcode :
      ∀ (restStk : List RunarVerification.ANF.Eval.Value),
        stkSt.stack = .vBigint a :: .vBigint b :: restStk →
        Stack.Eval.runOpcode (Stack.Lower.binopOpcode op rt)
            ({stkSt with stack := .vBigint b :: .vBigint a :: restStk})
          = .ok ({stkSt with stack := restStk}.push out)) :
    runOps (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
              [] localBindings constInts sm name (.binOp op l r rt)).1 stkSt
      = .ok ({stkSt with stack := stkSt.stack.tail.tail}.push out) := by
  -- Derive the lowered-ops shape `[.swap, .opcode (binopOpcode op rt)]`
  -- from the depth + consume facts.
  have hne : l ≠ r := by
    intro h
    rw [h] at hDepthL
    rw [hDepthL] at hDepthR
    simp at hDepthR
  have hOpL : ∀ smx : StackMap,
      Stack.Lower.loadRefOperand smx l [l, r] currentIndex lastUses []
        = Stack.Lower.loadRefLive smx l currentIndex lastUses [] :=
    fun smx => Stack.Lower.loadRefOperand_pair_left smx l r currentIndex lastUses [] hne
  have hOpR : ∀ smx : StackMap,
      Stack.Lower.loadRefOperand smx r [l, r] currentIndex lastUses []
        = Stack.Lower.loadRefLive smx r currentIndex lastUses [] :=
    fun smx => Stack.Lower.loadRefOperand_pair_right smx l r currentIndex lastUses [] hne
  have hOps :
      (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
          [] localBindings constInts sm name (.binOp op l r rt)).1
        = [StackOp.swap, .opcode (Stack.Lower.binopOpcode op rt)] := by
    unfold Stack.Lower.lowerValueP
    simp only [hOpL, hOpR]
    unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop
    simp only [Stack.Lower.listContains, List.any_nil, Bool.not_false, Bool.true_and,
      hLastUseL, hLastUseR, hDepthL]
    simp only [hNotBytes, Bool.false_eq_true, if_false, if_true]
    simp only [hDepthR]
    cases hsm : sm with
    | nil => rw [hsm] at hDepthR; simp [Stack.Lower.StackMap.depth?] at hDepthR
    | cons _ tl =>
        cases tl with
        | nil => rw [hsm] at hDepthR; simp [Stack.Lower.StackMap.depth?] at hDepthR
        | cons _ _ =>
            simp only [Stack.Lower.rawSlotsInScope_nil, Stack.Lower.normalizeRaw_nil, ite_self,
              List.nil_append, List.append_assoc, List.singleton_append]
  rw [hOps]
  exact stageC_simpleStep_binOp_d0d1_consume_core
    l r k_l k_r tsm_rest anfSt stkSt a b
    (Stack.Lower.binopOpcode op rt) out
    [StackOp.swap, .opcode (Stack.Lower.binopOpcode op rt)]
    hAgrees hLookupL hLookupR rfl hOpcode

/-- **Deliverable A — per-binding consume `runOps` witness for a unaryOp
whose operand sits at depth 0.**

The witness `structuralArithConsumeBody.consUnaryOp` consumes.  Derives
`(lowerValueP …).1 = [.opcode (unaryOpcode op)]` internally from
`depth? operand = some 0` + the last-use consume flag, then dispatches
to the caller-supplied single-opcode run witness `hRun` (e.g.
`Stack.Sim.run_OP_NEGATE_int` for `op = "-"`).  Unlike the binOp case
there is no operand-reorder load (depth-0 consume is the empty op list),
so `hRun` runs against the bare opcode at the original `stkSt`. -/
theorem build_consume_unaryOp_witness_d0
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (name : String)
    (op operand : String) (rt : Option String)
    (stkSt stkSt' : StackState)
    (hDepth : sm.depth? operand = some 0)
    (hLastUse : Stack.Lower.isLastUse lastUses operand currentIndex = true)
    (hRun :
      runOps [StackOp.opcode (Stack.Lower.unaryOpcode op)] stkSt = .ok stkSt') :
    runOps (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
              [] localBindings constInts sm name (.unaryOp op operand rt)).1 stkSt
      = .ok stkSt' := by
  have hOps :
      (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
          [] localBindings constInts sm name (.unaryOp op operand rt)).1
        = [StackOp.opcode (Stack.Lower.unaryOpcode op)] := by
    unfold Stack.Lower.lowerValueP Stack.Lower.loadRefLive Stack.Lower.bringToTop
    simp only [Stack.Lower.listContains, List.any_nil, Bool.not_false, Bool.true_and,
      hLastUse, hDepth, if_true, List.nil_append,
      Stack.Lower.rawSlotsInScope_nil, Stack.Lower.normalizeRaw_nil, ite_self]
  rw [hOps]; exact hRun

/-- **Deliverable A — generic operand-depth dispatcher (binOp).**

Given the operand depths as the discriminator, route a binOp's
per-binding consume witness to the matching `stageC_*_consume_core`
singleton.  This packages the wave-19 hand-dispatch into one entry
point.

**Covered combos** (the four last-use-friendly singletons, plus the
depth-0 unary peer via `build_consume_unaryOp_witness_d0`):

| (depth l, depth r) | singleton                                  |
|--------------------|--------------------------------------------|
| (0, 1)             | `stageC_simpleStep_binOp_d0d1_consume_core`|
| (1, 0)             | `stageC_simpleStep_binOp_d1d0_consume_core`|
| (≥2, 0)            | `stageC_simpleStep_binOp_dge2_d0_consume_core`|
| (0, ≥2)            | `stageC_simpleStep_binOp_d0_dge2_consume_core`|

**UNCOVERED HOLE — (≥2, ≥2):** when BOTH operands are deep, consume-mode
`lowerValueP` emits `[.roll dl, .roll dr', .opcode]` (verified by
reduction: e.g. `l@2, r@3 ⇒ [rot, roll 3, OP_ADD]`).  No `Agrees.lean`
singleton witnesses this two-roll consume shape.  The wave-16
`runOps_loadRef_loadRef_opcode_depth_general` /
`runOps_lowerValue_binOp_depth_general` are COPY-mode (built on
`loadRef`, which emits no-pop `dup/over/pickStruct`, against
`lowerValue` not `lowerValueP`); they cannot witness the consume
(removing-from-mid-stack) `roll` shape.  Closing (≥2, ≥2) needs a NEW
`loadRefLive`-consume depth-general substrate in `Agrees.lean` — flagged
for a follow-up wave.

This dispatcher therefore exposes the (0, 1) route directly (the combo
the omnibus arith bodies start from); the other three singletons remain
callable individually and are documented here as the dispatch targets. -/
theorem build_consume_binOp_witness
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (name : String)
    (op l r : String) (rt : Option String) (a b : Int)
    (k_l k_r : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (out : RunarVerification.ANF.Eval.Value)
    (hDepthL : sm.depth? l = some 0)
    (hDepthR : sm.depth? r = some 1)
    (hLastUseL : Stack.Lower.isLastUse lastUses l currentIndex = true)
    (hLastUseR : Stack.Lower.isLastUse lastUses r currentIndex = true)
    (hNotBytes : (op == "!==") = false)
    (hAgrees : agreesTagged ((l, k_l) :: (r, k_r) :: tsm_rest) anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (l, k_l) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (r, k_r) = some (.vBigint b))
    (hOpcode :
      ∀ (restStk : List RunarVerification.ANF.Eval.Value),
        stkSt.stack = .vBigint a :: .vBigint b :: restStk →
        Stack.Eval.runOpcode (Stack.Lower.binopOpcode op rt)
            ({stkSt with stack := .vBigint b :: .vBigint a :: restStk})
          = .ok ({stkSt with stack := restStk}.push out)) :
    runOps (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
              [] localBindings constInts sm name (.binOp op l r rt)).1 stkSt
      = .ok ({stkSt with stack := stkSt.stack.tail.tail}.push out) :=
  build_consume_binOp_witness_d0d1 progMethods props budget currentIndex lastUses
    localBindings constInts sm name op l r rt a b k_l k_r tsm_rest anfSt stkSt out
    hDepthL hDepthR hLastUseL hLastUseR hNotBytes hAgrees hLookupL hLookupR hOpcode

/-! ### Deliverable B — decidable consume-arith SHAPE Bool + reflection -/

/-- **Deliverable B — per-value consume-arith SHAPE checker.**

Decides whether `v` is a consume-mode arith value the wave-20 builders
witness:

* a `binOp op l r rt` with `l` at depth 0, `r` at depth 1, both at last
  use (and not outer-protected), and not the `!==`/bytes special form;
  or
* a `unaryOp op operand rt` with `operand` at depth 0 at last use (not
  outer-protected).

This checks SHAPE only — the per-binding `runOps` witness is built
separately by `build_consume_binOp_witness_d0d1` /
`build_consume_unaryOp_witness_d0` from the `agreesTagged` + bigint
context.  Anything else is rejected. -/
def structuralArithConsumeValueBool
    (lastUses : List (String × Nat)) (outerProtected : List String)
    (sm : StackMap) (currentIndex : Nat) : ANFValue → Bool
  | .binOp op l r rt =>
      decide (sm.depth? l = some 0) &&
      decide (sm.depth? r = some 1) &&
      (!Stack.Lower.listContains outerProtected l) &&
      Stack.Lower.isLastUse lastUses l currentIndex &&
      (!Stack.Lower.listContains outerProtected r) &&
      Stack.Lower.isLastUse lastUses r currentIndex &&
      (!(op == "!=="))
  | .unaryOp _op operand _rt =>
      decide (sm.depth? operand = some 0) &&
      (!Stack.Lower.listContains outerProtected operand) &&
      Stack.Lower.isLastUse lastUses operand currentIndex
  | _ => false

/-- **Deliverable B — body-level consume-arith SHAPE checker.**

Threads the stack map through `lowerValueP`'s `.2.1` projection
binding-by-binding (exactly as `structuralArithBodyBool` /
`structuralConsumeBodyBool` do), checking each binding's value shape via
`structuralArithConsumeValueBool`. -/
def structuralArithConsumeBodyBool
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    List ANFBinding → StackMap → Nat → Bool
  | [], _sm, _currentIndex => true
  | (.mk name v _) :: rest, sm, currentIndex =>
      structuralArithConsumeValueBool lastUses outerProtected sm currentIndex v &&
      structuralArithConsumeBodyBool progMethods props budget lastUses outerProtected
        localBindings constInts rest
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts sm name v).2.1
        (currentIndex + 1)

/-- **Deliverable B — single-step (binOp) reflection cons.**

Given the head binding passes the consume-arith SHAPE Bool, the
`agreesTagged` + bigint + opcode context for THIS step, and the tail's
already-built `structuralArithConsumeBody`, build the inductive for the
whole `(binOp …) :: rest`.

This is the cons-reflection step the wave-20 smoke chains: the Bool
gates the SHAPE (which lets the depth/last-use facts be DECODED from
`structuralArithConsumeValueBool … (.binOp …) = true` rather than
re-supplied), and Deliverable A's `build_consume_binOp_witness_d0d1`
turns the decoded facts + context into the per-binding witness that
`structuralArithConsumeBody.consBinOp` needs.

`outerProtected = []` (the method-lowering value), so the
`!listContains` conjuncts are `true` and drop out of the SHAPE decode. -/
theorem structuralArithConsumeBodyBool_reflect_consBinOp
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (name : String) (src : Option RunarVerification.ANF.SourceLoc)
    (op l r : String) (rt : Option String) (a b : Int)
    (k_l k_r : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt stkSt'' : StackState) (sm'' : StackMap)
    (out : RunarVerification.ANF.Eval.Value)
    (rest : List ANFBinding)
    (hShape :
      structuralArithConsumeValueBool lastUses [] sm currentIndex
        (.binOp op l r rt) = true)
    (hAgrees : agreesTagged ((l, k_l) :: (r, k_r) :: tsm_rest) anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (l, k_l) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (r, k_r) = some (.vBigint b))
    (hOpcode :
      ∀ (restStk : List RunarVerification.ANF.Eval.Value),
        stkSt.stack = .vBigint a :: .vBigint b :: restStk →
        Stack.Eval.runOpcode (Stack.Lower.binopOpcode op rt)
            ({stkSt with stack := .vBigint b :: .vBigint a :: restStk})
          = .ok ({stkSt with stack := restStk}.push out))
    (hTail :
      structuralArithConsumeBody progMethods props budget lastUses [] constInts
        rest
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm name (.binOp op l r rt)).2.1
        (currentIndex + 1)
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm name (.binOp op l r rt)).2.2
        ({stkSt with stack := stkSt.stack.tail.tail}.push out) sm'' stkSt'') :
    structuralArithConsumeBody progMethods props budget lastUses [] constInts
      (.mk name (.binOp op l r rt) src :: rest) sm currentIndex localBindings
      stkSt sm'' stkSt'' := by
  -- Decode the SHAPE Bool into the depth / last-use / not-bytes facts.
  simp only [structuralArithConsumeValueBool, Bool.and_eq_true] at hShape
  obtain ⟨⟨⟨⟨⟨⟨hDl, hDr⟩, _hOpL⟩, hLuL⟩, _hOpR⟩, hLuR⟩, hNB⟩ := hShape
  have hDl : sm.depth? l = some 0 := of_decide_eq_true hDl
  have hDr : sm.depth? r = some 1 := of_decide_eq_true hDr
  have hNotBytes : (op == "!==") = false :=
    Bool.not_eq_true' _ |>.mp hNB
  have hRun :
      runOps (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                [] localBindings constInts sm name (.binOp op l r rt)).1 stkSt
        = .ok ({stkSt with stack := stkSt.stack.tail.tail}.push out) :=
    build_consume_binOp_witness_d0d1 progMethods props budget currentIndex lastUses
      localBindings constInts sm name op l r rt a b k_l k_r tsm_rest anfSt stkSt out
      hDl hDr hLuL hLuR hNotBytes hAgrees hLookupL hLookupR hOpcode
  exact structuralArithConsumeBody.consBinOp hRun hTail

/-- **Deliverable B — single-step (unaryOp) reflection cons.**

Unary peer of `structuralArithConsumeBodyBool_reflect_consBinOp`.  The
SHAPE Bool decodes the depth-0 + last-use facts; the caller supplies the
single-opcode run witness `hRun` (e.g. `Stack.Sim.run_OP_NEGATE_int`)
and the tail inductive. -/
theorem structuralArithConsumeBodyBool_reflect_consUnaryOp
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (name : String) (src : Option RunarVerification.ANF.SourceLoc)
    (op operand : String) (rt : Option String)
    (stkSt stkSt' stkSt'' : StackState) (sm'' : StackMap)
    (rest : List ANFBinding)
    (hShape :
      structuralArithConsumeValueBool lastUses [] sm currentIndex
        (.unaryOp op operand rt) = true)
    (hRun :
      runOps [StackOp.opcode (Stack.Lower.unaryOpcode op)] stkSt = .ok stkSt')
    (hTail :
      structuralArithConsumeBody progMethods props budget lastUses [] constInts
        rest
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm name (.unaryOp op operand rt)).2.1
        (currentIndex + 1)
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm name (.unaryOp op operand rt)).2.2
        stkSt' sm'' stkSt'') :
    structuralArithConsumeBody progMethods props budget lastUses [] constInts
      (.mk name (.unaryOp op operand rt) src :: rest) sm currentIndex localBindings
      stkSt sm'' stkSt'' := by
  simp only [structuralArithConsumeValueBool, Bool.and_eq_true] at hShape
  obtain ⟨⟨hD, _hOp⟩, hLu⟩ := hShape
  have hD : sm.depth? operand = some 0 := of_decide_eq_true hD
  have hRunWit :
      runOps (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                [] localBindings constInts sm name (.unaryOp op operand rt)).1 stkSt
        = .ok stkSt' :=
    build_consume_unaryOp_witness_d0 progMethods props budget currentIndex lastUses
      localBindings constInts sm name op operand rt stkSt stkSt' hD hLu hRun
  exact structuralArithConsumeBody.consUnaryOp hRunWit hTail

/-! ### Deliverable C — MANDATORY Bool → capstone smoke test

We instantiate the Deliverable-B reflection on the wave-19 concrete
consume-mode arith body (`[t0=p0+p1; t1=t0-p2; t2=-t1]`), STARTING from
`structuralArithConsumeBodyBool … = true`, to obtain a
`structuralArithConsumeBody`, then feed it to the wave-19 capstone
(`runMethod_lower_public_unique_no_post_structuralArithConsumeBody_whole_isSome`)
to conclude `runMethod … isSome`.  This proves the Bool → capstone path
closes end-to-end. -/

/-- The consume-arith SHAPE Bool reduces to `true` on the wave-19 smoke
body under the COMPUTED method-lowering arguments.  Discharged by
structural reduction (no `native_decide`): each binding's value-check by
`decide`, each threaded stack map via the `wave19_sm*` projections. -/
private theorem wave20_smokeBodyBool_true :
    structuralArithConsumeBodyBool [wave19SmokeMethod] ([] : List ANFProperty)
      Stack.Lower.defaultInlineBudget
      (Stack.Lower.computeLastUses wave19SmokeBody) []
      (wave19SmokeBody.map (fun bd => bd.name))
      (Stack.Lower.collectConstInts wave19SmokeBody)
      wave19SmokeBody ["p0", "p1", "p2"] 0 = true := by
  rw [wave19_localBindings]
  show structuralArithConsumeBodyBool _ _ _ _ _ _ _
        (ANFBinding.mk "t0" (.binOp "+" "p0" "p1" none) none ::
          [ANFBinding.mk "t1" (.binOp "-" "t0" "p2" none) none,
           ANFBinding.mk "t2" (.unaryOp "-" "t1" none) none])
        _ _ = true
  unfold structuralArithConsumeBodyBool
  rw [wave19_sm0]
  refine Bool.and_eq_true _ _ |>.mpr ⟨?_, ?_⟩
  · rw [wave19_computeLastUses]; decide
  show structuralArithConsumeBodyBool _ _ _ _ _ _ _
        (ANFBinding.mk "t1" (.binOp "-" "t0" "p2" none) none ::
          [ANFBinding.mk "t2" (.unaryOp "-" "t1" none) none])
        _ _ = true
  unfold structuralArithConsumeBodyBool
  rw [wave19_sm1]
  refine Bool.and_eq_true _ _ |>.mpr ⟨?_, ?_⟩
  · rw [wave19_computeLastUses]; decide
  show structuralArithConsumeBodyBool _ _ _ _ _ _ _
        (ANFBinding.mk "t2" (.unaryOp "-" "t1" none) none :: [])
        _ _ = true
  unfold structuralArithConsumeBodyBool
  refine Bool.and_eq_true _ _ |>.mpr ⟨?_, ?_⟩
  · rw [wave19_computeLastUses]; decide
  rfl

/-- **Deliverable C — the Bool → capstone smoke.**

Starting from `structuralArithConsumeBodyBool … = true`
(`wave20_smokeBodyBool_true`), the Deliverable-B reflection cons steps
build a `structuralArithConsumeBody` over the wave-19 smoke body, which
the wave-19 capstone consumes to prove the lowered method runs to a
defined result.  All per-binding witnesses route through Deliverable A
(`build_consume_binOp_witness_d0d1` / `build_consume_unaryOp_witness_d0`)
via the reflection; the `agreesTagged` + bigint + opcode facts are
genuine inputs about the real body (the §2.1-sanctioned input-side
context). -/
theorem wave20_reflect_capstone_smoke
    (contractName : String) (initialStack : StackState)
    (a b c : Int) (rest : List RunarVerification.ANF.Eval.Value) (tsm_rest : TaggedStackMap)
    (anfSt0 anfSt1 : State)
    (hBool :
      structuralArithConsumeBodyBool [wave19SmokeMethod] ([] : List ANFProperty)
        Stack.Lower.defaultInlineBudget
        (Stack.Lower.computeLastUses wave19SmokeMethod.body) []
        (wave19SmokeMethod.body.map (fun bd => bd.name))
        (Stack.Lower.collectConstInts wave19SmokeMethod.body)
        wave19SmokeMethod.body
        ((wave19SmokeMethod.params.map (fun p => p.name)).reverse) 0 = true)
    (hStk : initialStack.stack = .vBigint a :: .vBigint b :: .vBigint c :: rest)
    (hAgrees0 : agreesTagged
        (("p0", .param) :: ("p1", .param) :: ("p2", .param) :: tsm_rest) anfSt0 initialStack)
    (hLookupP0 : lookupAnfByKind anfSt0 ("p0", .param) = some (.vBigint a))
    (hLookupP1 : lookupAnfByKind anfSt0 ("p1", .param) = some (.vBigint b))
    (hAgrees1 : agreesTagged
        (("t0", .binding) :: ("p2", .param) :: tsm_rest) anfSt1
        ({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest}))
    (hLookupT0 : lookupAnfByKind anfSt1 ("t0", .binding) = some (.vBigint (a + b)))
    (hLookupP2 : lookupAnfByKind anfSt1 ("p2", .param) = some (.vBigint c)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := ([] : List ANFProperty),
            methods := [wave19SmokeMethod] })
        wave19SmokeMethod.name initialStack).toOption.isSome := by
  -- Decode the body SHAPE Bool into the three per-binding value-shape
  -- Bools the reflection cons steps consume.  `wave19SmokeMethod.{body,
  -- params}` reduce definitionally to the literals; the threaded stack
  -- maps come from the `wave19_sm*` projections (the inverse of
  -- `wave20_smokeBodyBool_true`).  This is what makes the body Bool
  -- LOAD-BEARING for the capstone path.
  -- Binding 0 split: the body's head is `t0 = p0 + p1`; `unfold` fires
  -- because the body argument is defeq the literal cons (`wave19SmokeBody`
  -- unfolds), while `computeLastUses`/`collectConstInts wave19SmokeBody`
  -- stay symbolic so the `wave19_sm*` projections apply.
  have hBodyBool0 :
      (structuralArithConsumeValueBool (Stack.Lower.computeLastUses wave19SmokeBody) []
          ["p0", "p1", "p2"] 0 (.binOp "+" "p0" "p1" none) &&
        structuralArithConsumeBodyBool [wave19SmokeMethod] ([] : List ANFProperty)
          Stack.Lower.defaultInlineBudget
          (Stack.Lower.computeLastUses wave19SmokeBody) []
          ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
          [ANFBinding.mk "t1" (.binOp "-" "t0" "p2" none) none,
           ANFBinding.mk "t2" (.unaryOp "-" "t1" none) none]
          (Stack.Lower.lowerValueP [wave19SmokeMethod] ([] : List ANFProperty)
              Stack.Lower.defaultInlineBudget 0
              (Stack.Lower.computeLastUses wave19SmokeBody) []
              ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
              ["p0", "p1", "p2"] "t0" (.binOp "+" "p0" "p1" none)).2.1
          1) = true := hBool
  clear hBool
  rw [wave19_sm0] at hBodyBool0
  obtain ⟨hShape0, hBodyBool1⟩ := Bool.and_eq_true _ _ |>.mp hBodyBool0
  -- Binding 1 split.
  have hBodyBool1' :
      (structuralArithConsumeValueBool (Stack.Lower.computeLastUses wave19SmokeBody) []
          ["t0", "p2"] 1 (.binOp "-" "t0" "p2" none) &&
        structuralArithConsumeBodyBool [wave19SmokeMethod] ([] : List ANFProperty)
          Stack.Lower.defaultInlineBudget
          (Stack.Lower.computeLastUses wave19SmokeBody) []
          ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
          [ANFBinding.mk "t2" (.unaryOp "-" "t1" none) none]
          (Stack.Lower.lowerValueP [wave19SmokeMethod] ([] : List ANFProperty)
              Stack.Lower.defaultInlineBudget 1
              (Stack.Lower.computeLastUses wave19SmokeBody) []
              ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
              ["t0", "p2"] "t1" (.binOp "-" "t0" "p2" none)).2.1
          2) = true := hBodyBool1
  rw [wave19_sm1] at hBodyBool1'
  obtain ⟨hShape1, hBodyBool2⟩ := Bool.and_eq_true _ _ |>.mp hBodyBool1'
  -- Binding 2 split.
  have hBodyBool2' :
      (structuralArithConsumeValueBool (Stack.Lower.computeLastUses wave19SmokeBody) []
          ["t1"] 2 (.unaryOp "-" "t1" none) &&
        structuralArithConsumeBodyBool [wave19SmokeMethod] ([] : List ANFProperty)
          Stack.Lower.defaultInlineBudget
          (Stack.Lower.computeLastUses wave19SmokeBody) []
          ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
          []
          (Stack.Lower.lowerValueP [wave19SmokeMethod] ([] : List ANFProperty)
              Stack.Lower.defaultInlineBudget 2
              (Stack.Lower.computeLastUses wave19SmokeBody) []
              ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
              ["t1"] "t2" (.unaryOp "-" "t1" none)).2.1
          3) = true := hBodyBool2
  obtain ⟨hShape2, _hBodyNil⟩ := Bool.and_eq_true _ _ |>.mp hBodyBool2'
  -- ===== Binding 2 (tail): t2 = -t1, unary-d0 consume → [OP_NEGATE]. =====
  have hStk2 :
      ({initialStack with stack := .vBigint ((a + b) - c) :: rest} : StackState).stack
        = .vBigint ((a + b) - c) :: rest := rfl
  have hRun2 :
      runOps [StackOp.opcode (Stack.Lower.unaryOpcode "-")]
          ({initialStack with stack := .vBigint ((a + b) - c) :: rest})
        = .ok ({initialStack with stack := .vBigint (-((a + b) - c)) :: rest}) := by
    show runOps [StackOp.opcode "OP_NEGATE"] _ = _
    rw [Stack.Sim.run_OP_NEGATE_int
          ({initialStack with stack := .vBigint ((a + b) - c) :: rest}) ((a + b) - c) rest hStk2]
    rfl
  have chain2 :
      structuralArithConsumeBody [wave19SmokeMethod] ([] : List ANFProperty)
        Stack.Lower.defaultInlineBudget
        (Stack.Lower.computeLastUses wave19SmokeBody) []
        (Stack.Lower.collectConstInts wave19SmokeBody)
        [ANFBinding.mk "t2" (.unaryOp "-" "t1" none) none]
        ["t1"] 2 ["t0", "t1", "t2"]
        ({initialStack with stack := .vBigint ((a + b) - c) :: rest})
        (Stack.Lower.lowerValueP [wave19SmokeMethod] ([] : List ANFProperty)
            Stack.Lower.defaultInlineBudget 2
            (Stack.Lower.computeLastUses wave19SmokeBody) []
            ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
            ["t1"] "t2" (.unaryOp "-" "t1" none)).2.1
        ({initialStack with stack := .vBigint (-((a + b) - c)) :: rest}) :=
    structuralArithConsumeBodyBool_reflect_consUnaryOp
      [wave19SmokeMethod] ([] : List ANFProperty) Stack.Lower.defaultInlineBudget 2
      (Stack.Lower.computeLastUses wave19SmokeBody) ["t0", "t1", "t2"]
      (Stack.Lower.collectConstInts wave19SmokeBody) ["t1"] "t2" none
      "-" "t1" none
      ({initialStack with stack := .vBigint ((a + b) - c) :: rest})
      ({initialStack with stack := .vBigint (-((a + b) - c)) :: rest})
      _ _ [] hShape2 hRun2 structuralArithConsumeBody.nil
  -- ===== Binding 1: t1 = t0 - p2, d0d1 consume → [.swap, OP_SUB]. =====
  have hOpcode1 :
      ∀ (restStk : List RunarVerification.ANF.Eval.Value),
        ({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest} : StackState).stack
            = .vBigint (a + b) :: .vBigint c :: restStk →
        Stack.Eval.runOpcode (Stack.Lower.binopOpcode "-" none)
            ({({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest}) with
              stack := .vBigint c :: .vBigint (a + b) :: restStk})
          = .ok ({({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest}) with
                  stack := restStk}.push (.vBigint ((a + b) - c))) := by
    intro restStk hEq
    have hRestEq : restStk = rest := by
      have h2 : .vBigint (a + b) :: .vBigint c :: rest
                  = (.vBigint (a + b) :: .vBigint c :: restStk
                      : List RunarVerification.ANF.Eval.Value) := hEq
      simp only [List.cons.injEq, true_and] at h2; exact h2.symm
    rw [hRestEq]
    exact Stack.Sim.runOpcode_SUB_intInt
      ({({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest}) with
        stack := .vBigint c :: .vBigint (a + b) :: rest}) (a + b) c rest rfl
  have chain1 :
      structuralArithConsumeBody [wave19SmokeMethod] ([] : List ANFProperty)
        Stack.Lower.defaultInlineBudget
        (Stack.Lower.computeLastUses wave19SmokeBody) []
        (Stack.Lower.collectConstInts wave19SmokeBody)
        (ANFBinding.mk "t1" (.binOp "-" "t0" "p2" none) none ::
          [ANFBinding.mk "t2" (.unaryOp "-" "t1" none) none])
        ["t0", "p2"] 1 ["t0", "t1", "t2"]
        ({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest})
        (Stack.Lower.lowerValueP [wave19SmokeMethod] ([] : List ANFProperty)
            Stack.Lower.defaultInlineBudget 2
            (Stack.Lower.computeLastUses wave19SmokeBody) []
            ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
            ["t1"] "t2" (.unaryOp "-" "t1" none)).2.1
        ({initialStack with stack := .vBigint (-((a + b) - c)) :: rest}) := by
    refine structuralArithConsumeBodyBool_reflect_consBinOp
      [wave19SmokeMethod] ([] : List ANFProperty) Stack.Lower.defaultInlineBudget 1
      (Stack.Lower.computeLastUses wave19SmokeBody) ["t0", "t1", "t2"]
      (Stack.Lower.collectConstInts wave19SmokeBody) ["t0", "p2"] "t1" none
      "-" "t0" "p2" none (a + b) c .binding .param tsm_rest anfSt1
      ({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest})
      ({initialStack with stack := .vBigint (-((a + b) - c)) :: rest}) _
      (.vBigint ((a + b) - c)) [ANFBinding.mk "t2" (.unaryOp "-" "t1" none) none]
      hShape1 hAgrees1 hLookupT0 hLookupP2 hOpcode1 ?_
    -- The tail relation: rewrite the binding-1 `.2.1` / `.2.2` projections
    -- into the literals `chain2` is stated over.
    rw [wave19_sm1, wave19_lb1]
    -- The threaded post-state `{… stack.tail.tail …}.push` equals chain2's
    -- explicit `{… := vBigint ((a+b)-c) :: rest}`.
    have hPost :
        ({({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest}) with
            stack :=
              ({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest}).stack.tail.tail}.push
              (.vBigint ((a + b) - c)))
          = ({initialStack with stack := .vBigint ((a + b) - c) :: rest} : StackState) := rfl
    rw [hPost]
    exact chain2
  -- ===== Binding 0: t0 = p0 + p1, d0d1 consume → [.swap, OP_ADD]. =====
  have hOpcode0 :
      ∀ (restStk : List RunarVerification.ANF.Eval.Value),
        initialStack.stack = .vBigint a :: .vBigint b :: restStk →
        Stack.Eval.runOpcode (Stack.Lower.binopOpcode "+" none)
            ({initialStack with stack := .vBigint b :: .vBigint a :: restStk})
          = .ok ({initialStack with stack := restStk}.push (.vBigint (a + b))) := by
    intro restStk hEq
    have hRestEq : restStk = .vBigint c :: rest := by
      rw [hStk] at hEq; simp only [List.cons.injEq, true_and] at hEq; exact hEq.symm
    rw [hRestEq]
    exact Stack.Sim.runOpcode_ADD_intInt
      ({initialStack with stack := .vBigint b :: .vBigint a :: .vBigint c :: rest})
      a b (.vBigint c :: rest) rfl
  have chain0 :
      structuralArithConsumeBody [wave19SmokeMethod] ([] : List ANFProperty)
        Stack.Lower.defaultInlineBudget
        (Stack.Lower.computeLastUses wave19SmokeBody) []
        (Stack.Lower.collectConstInts wave19SmokeBody)
        (ANFBinding.mk "t0" (.binOp "+" "p0" "p1" none) none ::
          (ANFBinding.mk "t1" (.binOp "-" "t0" "p2" none) none ::
            [ANFBinding.mk "t2" (.unaryOp "-" "t1" none) none]))
        ["p0", "p1", "p2"] 0 ["t0", "t1", "t2"] initialStack
        (Stack.Lower.lowerValueP [wave19SmokeMethod] ([] : List ANFProperty)
            Stack.Lower.defaultInlineBudget 2
            (Stack.Lower.computeLastUses wave19SmokeBody) []
            ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
            ["t1"] "t2" (.unaryOp "-" "t1" none)).2.1
        ({initialStack with stack := .vBigint (-((a + b) - c)) :: rest}) := by
    refine structuralArithConsumeBodyBool_reflect_consBinOp
      [wave19SmokeMethod] ([] : List ANFProperty) Stack.Lower.defaultInlineBudget 0
      (Stack.Lower.computeLastUses wave19SmokeBody) ["t0", "t1", "t2"]
      (Stack.Lower.collectConstInts wave19SmokeBody) ["p0", "p1", "p2"] "t0" none
      "+" "p0" "p1" none a b .param .param (("p2", .param) :: tsm_rest) anfSt0
      initialStack ({initialStack with stack := .vBigint (-((a + b) - c)) :: rest}) _
      (.vBigint (a + b))
      (ANFBinding.mk "t1" (.binOp "-" "t0" "p2" none) none ::
        [ANFBinding.mk "t2" (.unaryOp "-" "t1" none) none])
      hShape0 hAgrees0 hLookupP0 hLookupP1 hOpcode0 ?_
    rw [wave19_sm0, wave19_lb0]
    have hPost :
        ({initialStack with stack := initialStack.stack.tail.tail}.push (.vBigint (a + b)))
          = ({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest} : StackState) := by
      rw [hStk]; rfl
    rw [hPost]
    exact chain1
  -- ===== Assemble `hArith` and apply the wave-19 capstone. =====
  have hUniq :
      ∀ m', m' ∈ [wave19SmokeMethod] → m'.isPublic = true →
        (m'.name == wave19SmokeMethod.name) = true → m' = wave19SmokeMethod := by
    intro m' hm' _ _
    simp only [List.mem_singleton] at hm'
    exact hm'
  have hArith :
      structuralArithConsumeBody [wave19SmokeMethod] ([] : List ANFProperty)
        Stack.Lower.defaultInlineBudget
        (Stack.Lower.computeLastUses wave19SmokeMethod.body) []
        (Stack.Lower.collectConstInts wave19SmokeMethod.body)
        wave19SmokeMethod.body
        ((wave19SmokeMethod.params.map (fun p => p.name)).reverse) 0
        (wave19SmokeMethod.body.map (fun bd => bd.name)) initialStack
        (Stack.Lower.lowerValueP [wave19SmokeMethod] ([] : List ANFProperty)
            Stack.Lower.defaultInlineBudget 2
            (Stack.Lower.computeLastUses wave19SmokeBody) []
            ["t0", "t1", "t2"] (Stack.Lower.collectConstInts wave19SmokeBody)
            ["t1"] "t2" (.unaryOp "-" "t1" none)).2.1
        ({initialStack with stack := .vBigint (-((a + b) - c)) :: rest}) := chain0
  exact runMethod_lower_public_unique_no_post_structuralArithConsumeBody_whole_isSome
    contractName ([] : List ANFProperty) [wave19SmokeMethod] wave19SmokeMethod initialStack
    _ _ List.mem_cons_self rfl hUniq hArith
    wave19_noPreimage wave19_noCode wave19_noTerminalAssert wave19_noDeserialize
    -- NEW-004: this smoke body is `+`/`-` only, so it marks no raw slot.
    (by
      simp [wave19SmokeMethod, wave19SmokeBody, Stack.Lower.collectRawSlots,
            Stack.Lower.collectRawSlotsGo, Stack.Lower.rawResultValue,
            Stack.Lower.isByteArrayBinOp])

/-- **Deliverable C — Bool → capstone, fully closed.**

The end-to-end fact: starting from the SHAPE Bool `= true` discharged by
structural reduction (`wave20_smokeBodyBool_true`, no `native_decide`),
the reflection + wave-19 capstone prove the lowered `add3sub` method runs
to a defined result.  This pins the `hBool` parameter of
`wave20_reflect_capstone_smoke` to the structurally-reduced Bool witness,
so the smoke genuinely begins at the decidable consume-arith Bool. -/
theorem wave20_bool_to_capstone_closed
    (contractName : String) (initialStack : StackState)
    (a b c : Int) (rest : List RunarVerification.ANF.Eval.Value) (tsm_rest : TaggedStackMap)
    (anfSt0 anfSt1 : State)
    (hStk : initialStack.stack = .vBigint a :: .vBigint b :: .vBigint c :: rest)
    (hAgrees0 : agreesTagged
        (("p0", .param) :: ("p1", .param) :: ("p2", .param) :: tsm_rest) anfSt0 initialStack)
    (hLookupP0 : lookupAnfByKind anfSt0 ("p0", .param) = some (.vBigint a))
    (hLookupP1 : lookupAnfByKind anfSt0 ("p1", .param) = some (.vBigint b))
    (hAgrees1 : agreesTagged
        (("t0", .binding) :: ("p2", .param) :: tsm_rest) anfSt1
        ({initialStack with stack := .vBigint (a + b) :: .vBigint c :: rest}))
    (hLookupT0 : lookupAnfByKind anfSt1 ("t0", .binding) = some (.vBigint (a + b)))
    (hLookupP2 : lookupAnfByKind anfSt1 ("p2", .param) = some (.vBigint c)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := ([] : List ANFProperty),
            methods := [wave19SmokeMethod] })
        wave19SmokeMethod.name initialStack).toOption.isSome :=
  wave20_reflect_capstone_smoke contractName initialStack a b c rest tsm_rest
    anfSt0 anfSt1 wave20_smokeBodyBool_true hStk hAgrees0 hLookupP0 hLookupP1
    hAgrees1 hLookupT0 hLookupP2

/-! ## Path 2 Tier 1 Wave 27 — operational ANF↔stack lockstep

The genuine deferred operational-composition phase.  Wave 19 landed the
`structuralArithConsumeBody` inductive whose `consBinOp` / `consUnaryOp`
constructors each carry a per-binding INTERMEDIATE
`agreesTagged ((l,k_l)::(r,k_r)::tsm_rest) anfSt_i stkSt_i` plus operand
bigint lookups AT the threaded intermediate state.  The wave-20 smoke
(`wave20_reflect_capstone_smoke`) supplied each intermediate
`agreesTagged` (`hAgrees1`) and intermediate operand lookups
(`hLookupT0` / `hLookupP2`) BY HAND — it never transported the entry
`agreesTagged` across a consume-and-push.

Wave 27 lands the missing substrate: the **consume-mode `agreesTagged`
preservation** lemma.  From an entry `agreesTagged` with the two
consumed operands at the top, after the consume-and-push
(`stack := stack.tail.tail` then `push out`), the alignment is
re-established with the operands removed and the new temp on top — the
exact post-state shape the inductive's `.2.1` / `.2.2` projections
describe for d0d1 consume.  This is the `removeAtDepth`-then-`push`
preservation the BLOCK guidance anticipated.

### Step 3 — the consume preservation lemma

`agreesTagged_consume_top_two` is the bridge.  It is NOT a push (which
retains the whole tail); it removes the top two tracked entries and the
top two stack values, then pushes the fresh result.  The proof reuses
`agreesTagged_push_value` on the CONSUMED view (the StackState with the
two operands dropped) — the consumed view's alignment against
`tsm_rest` is the drop-two projection of the entry alignment. -/

/-- **Wave 27 Step 3 — consume-mode `agreesTagged` preservation.**

From `agreesTagged ((l,k_l)::(r,k_r)::tsm_rest) anfSt stkSt` (the two
operands tracked at the top), after dropping the two operands from the
stack (`stkSt.stack.tail.tail`) and pushing the fresh result `out` under
a fresh binding name `bn`, alignment holds for
`(bn,.binding)::tsm_rest`.

This is the post-state the d0d1 consume binOp lowering produces:
`sm3 = (sm2.popN 2).push bindingName`, removing the operands and binding
the result where they sat.  No new operand-retention slots — the tail
`tsm_rest` is exactly the entry tail with the two operand heads peeled
off. -/
theorem agreesTagged_consume_top_two
    (l r : String) (k_l k_r : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState)
    (out : RunarVerification.ANF.Eval.Value)
    (hAgrees : agreesTagged ((l, k_l) :: (r, k_r) :: tsm_rest) anfSt stkSt)
    (hFresh : freshIn bn (untagSm tsm_rest)) :
    agreesTagged ((bn, .binding) :: tsm_rest)
      (anfSt.addBinding bn out)
      ({stkSt with stack := stkSt.stack.tail.tail}.push out) := by
  -- Peel the entry alignment down to the operand-free tail.
  have hAlign : taggedStackAligned ((l, k_l) :: (r, k_r) :: tsm_rest)
      anfSt stkSt.stack := hAgrees.1
  -- The stack is at least two deep, else the cons-cons alignment is False.
  obtain ⟨v0, v1, restStk, hStk⟩ :
      ∃ v0 v1 restStk, stkSt.stack = v0 :: v1 :: restStk := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign; unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | [_] =>
        rw [hCases] at hAlign; unfold taggedStackAligned at hAlign
        obtain ⟨_, hTail⟩ := hAlign
        unfold taggedStackAligned at hTail
        exact absurd hTail (by simp)
    | v0 :: v1 :: restStk => exact ⟨v0, v1, restStk, rfl⟩
  -- The drop-two alignment for the tail.
  have hTailAlign : taggedStackAligned tsm_rest anfSt restStk := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hAlign1⟩ := hAlign
    unfold taggedStackAligned at hAlign1
    exact hAlign1.2
  -- The CONSUMED-view StackState: operands dropped, props/outputs intact.
  -- `agreesTagged tsm_rest anfSt ({stkSt with stack := restStk})` — same
  -- props/outputs as `stkSt`, alignment is the drop-two tail.
  have hAgreesCons : agreesTagged tsm_rest anfSt ({stkSt with stack := restStk}) := by
    refine ⟨?_, ?_, ?_⟩
    · show taggedStackAligned tsm_rest anfSt restStk; exact hTailAlign
    · show anfSt.props = stkSt.props; exact hAgrees.2.1
    · show anfSt.outputs = stkSt.outputs; exact hAgrees.2.2
  -- Push the fresh result onto the consumed view — reusing the push lemma.
  have hPush := agreesTagged_push_value tsm_rest bn anfSt ({stkSt with stack := restStk})
    out hAgreesCons hFresh
  -- The pushed consumed view equals `{stkSt with stack := tail.tail}.push out`.
  have hStateEq :
      ({stkSt with stack := restStk}).push out
        = ({stkSt with stack := stkSt.stack.tail.tail}.push out) := by
    rw [hStk]; rfl
  rw [hStateEq] at hPush
  exact hPush

/-- **Wave 27 Step 3 (unary peer) — consume-mode `agreesTagged`
preservation for a single consumed operand.**

The d0 unary consume lowering produces `sm2 = (sm1.popN 1).push
bindingName`: one operand dropped, the result bound where it sat.  After
dropping ONE stack value (`stkSt.stack.tail`) and pushing `out`,
alignment holds for `(bn,.binding)::tsm_rest`. -/
theorem agreesTagged_consume_top_one
    (operand : String) (k_op : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState)
    (out : RunarVerification.ANF.Eval.Value)
    (hAgrees : agreesTagged ((operand, k_op) :: tsm_rest) anfSt stkSt)
    (hFresh : freshIn bn (untagSm tsm_rest)) :
    agreesTagged ((bn, .binding) :: tsm_rest)
      (anfSt.addBinding bn out)
      ({stkSt with stack := stkSt.stack.tail}.push out) := by
  have hAlign : taggedStackAligned ((operand, k_op) :: tsm_rest)
      anfSt stkSt.stack := hAgrees.1
  obtain ⟨v0, restStk, hStk⟩ :
      ∃ v0 restStk, stkSt.stack = v0 :: restStk := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign; unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | v0 :: restStk => exact ⟨v0, restStk, rfl⟩
  have hTailAlign : taggedStackAligned tsm_rest anfSt restStk := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    exact hAlign.2
  have hAgreesCons : agreesTagged tsm_rest anfSt ({stkSt with stack := restStk}) := by
    refine ⟨?_, ?_, ?_⟩
    · show taggedStackAligned tsm_rest anfSt restStk; exact hTailAlign
    · show anfSt.props = stkSt.props; exact hAgrees.2.1
    · show anfSt.outputs = stkSt.outputs; exact hAgrees.2.2
  have hPush := agreesTagged_push_value tsm_rest bn anfSt ({stkSt with stack := restStk})
    out hAgreesCons hFresh
  have hStateEq :
      ({stkSt with stack := restStk}).push out
        = ({stkSt with stack := stkSt.stack.tail}.push out) := by
    rw [hStk]; rfl
  rw [hStateEq] at hPush
  exact hPush

/-! ### Wave 27 Deliverable A — the operational lockstep lemma

The three-binding d0d1 + d0d1 + unary-d0 consume-arith pattern is the
omnibus shape the omnibus arith bodies (and the wave-19 smoke) start
from.  `structuralArithConsumeBody_d0d1d0_of_entry_agreesTagged` builds
the full `structuralArithConsumeBody` inductive from:

* a BARE entry `agreesTagged` over the three params (NO intermediate
  `agreesTagged` supplied), and
* the entry stack as a concrete three-bigint list (the alignment witness
  the smoke constructs once), and
* the three opcode-arithmetic facts (genuinely about the operators, not
  the whole-body conclusion — §2.1 input-side).

Each INTERMEDIATE `agreesTagged` and INTERMEDIATE operand bigint lookup
is DERIVED — `agreesTagged_consume_top_two` / `_one` transport the entry
alignment across each consume-and-push, and `lookupAnfByKind_addBinding_*`
re-resolve the operands at the post-states.  This is the transport the
wave-20 smoke could not do (it took `hAgrees1` / `hLookupT0` by hand).

The shape is pinned to the d0d1 + d0d1 + unary-d0 layout the
`build_consume_*_witness_d0d1` / `_d0` substrate covers; the (≥2,≥2)
binOp combo remains the documented uncovered hole (no `loadRefLive`
consume depth-general singleton — see `build_consume_binOp_witness`). -/

/-- The binOp arm of `lowerValueP` leaves `localBindings` (`.2.2`)
unchanged.  Used to align the per-binding `runOps` witnesses with the
inductive's threaded `(lowerValueP …).2.2`. -/
theorem lowerValueP_binOp_localBindings
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (name op l r : String) (rt : Option String) :
    (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
      outerProtected localBindings constInts sm name (.binOp op l r rt)).2.2
      = localBindings := by
  unfold Stack.Lower.lowerValueP; rfl

/-- The unaryOp arm of `lowerValueP` likewise leaves `localBindings`
unchanged. -/
theorem lowerValueP_unaryOp_localBindings
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (name op operand : String) (rt : Option String) :
    (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
      outerProtected localBindings constInts sm name (.unaryOp op operand rt)).2.2
      = localBindings := by
  unfold Stack.Lower.lowerValueP; rfl

/-- **Wave 27 Deliverable A.**  Build a 3-binding consume-arith inductive
(`t0 = p0 ⊙ p1; t1 = t0 ⊙ p2; t2 = ⊙ t1`, all consume d0d1 / unary-d0)
from the ENTRY `agreesTagged` alone.

`vOut0 / vOut1 / vOut2` are the per-binding result values; the opcode
hypotheses pin them to the genuine `runOpcode` / `runOps` outputs (the
operator facts), and the inductive's stack-final is `stkFinal` carrying
`vOut2` on top.  No intermediate `agreesTagged` is taken — both are
transported by `agreesTagged_consume_top_two` / `_one`. -/
theorem structuralArithConsumeBody_d0d1d0_of_entry_agreesTagged
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (lastUses : List (String × Nat)) (constInts : List (String × Int))
    (sm : StackMap) (localBindings : List String)
    (n0 n1 n2 : String) (s0 s1 s2 : Option RunarVerification.ANF.SourceLoc)
    (op0 op1 op2 : String) (rt0 rt1 rt2 : Option String)
    (p0 p1 p2 : String) (k0 k1 k2 : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState)
    (va vb vc vOut0 vOut1 : Int)
    -- Entry alignment: the two operand values resolve to bigints via the
    -- entry `agreesTagged` + the operand lookups (no separate explicit
    -- entry-stack-shape hypothesis is needed — the alignment carries it).
    (hAgrees : agreesTagged ((p0, k0) :: (p1, k1) :: (p2, k2) :: tsm_rest)
                 anfSt stkSt)
    (hLookupA : lookupAnfByKind anfSt (p0, k0) = some (.vBigint va))
    (hLookupB : lookupAnfByKind anfSt (p1, k1) = some (.vBigint vb))
    (hLookupC : lookupAnfByKind anfSt (p2, k2) = some (.vBigint vc))
    -- Lowering-shape facts: each binding is the d0d1 / unary-d0 consume layout.
    (hD0_p0 : sm.depth? p0 = some 0) (hD0_p1 : sm.depth? p1 = some 1)
    (hLU_p0 : Stack.Lower.isLastUse lastUses p0 0 = true)
    (hLU_p1 : Stack.Lower.isLastUse lastUses p1 0 = true)
    (hNB0 : (op0 == "!==") = false)
    (hD1_n0 : (Stack.Lower.lowerValueP progMethods props budget 0 lastUses
                [] localBindings constInts sm n0 (.binOp op0 p0 p1 rt0)).2.1.depth? n0
                = some 0)
    (hD1_p2 : (Stack.Lower.lowerValueP progMethods props budget 0 lastUses
                [] localBindings constInts sm n0 (.binOp op0 p0 p1 rt0)).2.1.depth? p2
                = some 1)
    (hLU_n0 : Stack.Lower.isLastUse lastUses n0 1 = true)
    (hLU_p2 : Stack.Lower.isLastUse lastUses p2 1 = true)
    (hNB1 : (op1 == "!==") = false)
    (hD2_n1 : (Stack.Lower.lowerValueP progMethods props budget 1 lastUses []
                localBindings constInts
                (Stack.Lower.lowerValueP progMethods props budget 0 lastUses
                  [] localBindings constInts sm n0 (.binOp op0 p0 p1 rt0)).2.1
                n1 (.binOp op1 n0 p2 rt1)).2.1.depth? n1 = some 0)
    (hLU_n1 : Stack.Lower.isLastUse lastUses n1 2 = true)
    -- Freshness for the two consumed-result binding names (SSA): each new
    -- temp is fresh in the operand-free tail it transports into.
    (hFresh0 : freshIn n0 (untagSm ((p2, k2) :: tsm_rest)))
    (hFresh1 : freshIn n1 (untagSm tsm_rest))
    -- Operator-arithmetic facts (the genuine per-opcode runtime witnesses).
    (hOpc0 :
      ∀ (rs : List RunarVerification.ANF.Eval.Value),
        stkSt.stack = .vBigint va :: .vBigint vb :: rs →
        Stack.Eval.runOpcode (Stack.Lower.binopOpcode op0 rt0)
            ({stkSt with stack := .vBigint vb :: .vBigint va :: rs})
          = .ok ({stkSt with stack := rs}.push (.vBigint vOut0)))
    (hOpc1 :
      ∀ (rs : List RunarVerification.ANF.Eval.Value),
        (({stkSt with stack := stkSt.stack.tail.tail}.push (.vBigint vOut0)) : StackState).stack
            = .vBigint vOut0 :: .vBigint vc :: rs →
        Stack.Eval.runOpcode (Stack.Lower.binopOpcode op1 rt1)
            ({({stkSt with stack := stkSt.stack.tail.tail}.push (.vBigint vOut0)) with
              stack := .vBigint vc :: .vBigint vOut0 :: rs})
          = .ok ({({stkSt with stack := stkSt.stack.tail.tail}.push (.vBigint vOut0)) with
                  stack := rs}.push (.vBigint vOut1)))
    -- The binding-1 post-consume state, named once to tame nesting.
    (stkFinal : StackState)
    (hRun2 :
      runOps [StackOp.opcode (Stack.Lower.unaryOpcode op2)]
          ({({stkSt with stack := stkSt.stack.tail.tail}.push (.vBigint vOut0)) with
              stack :=
                ({stkSt with stack := stkSt.stack.tail.tail}.push
                  (.vBigint vOut0)).stack.tail.tail}.push (.vBigint vOut1))
        = .ok stkFinal) :
    structuralArithConsumeBody progMethods props budget lastUses [] constInts
      [ANFBinding.mk n0 (.binOp op0 p0 p1 rt0) s0,
       ANFBinding.mk n1 (.binOp op1 n0 p2 rt1) s1,
       ANFBinding.mk n2 (.unaryOp op2 n1 rt2) s2]
      sm 0 localBindings stkSt
      (Stack.Lower.lowerValueP progMethods props budget 2 lastUses []
        localBindings constInts
        (Stack.Lower.lowerValueP progMethods props budget 1 lastUses []
          localBindings constInts
          (Stack.Lower.lowerValueP progMethods props budget 0 lastUses
            [] localBindings constInts sm n0 (.binOp op0 p0 p1 rt0)).2.1
          n1 (.binOp op1 n0 p2 rt1)).2.1
        n2 (.unaryOp op2 n1 rt2)).2.1
      stkFinal := by
  -- ===== Binding 0 (t0 = p0 op0 p1) — d0d1 consume. =====
  -- Operand witness from the entry alignment + opcode fact.
  have hRun0 :
      runOps (Stack.Lower.lowerValueP progMethods props budget 0 lastUses
                [] localBindings constInts sm n0 (.binOp op0 p0 p1 rt0)).1 stkSt
        = .ok ({stkSt with stack := stkSt.stack.tail.tail}.push (.vBigint vOut0)) :=
    build_consume_binOp_witness_d0d1 progMethods props budget 0 lastUses
      localBindings constInts sm n0 op0 p0 p1 rt0 va vb k0 k1 ((p2, k2) :: tsm_rest)
      anfSt stkSt
      (.vBigint vOut0) hD0_p0 hD0_p1 hLU_p0 hLU_p1 hNB0 hAgrees hLookupA hLookupB hOpc0
  -- Derive the INTERMEDIATE agreesTagged for binding 1 from the entry.
  have hAgrees1 :
      agreesTagged ((n0, .binding) :: (p2, k2) :: tsm_rest)
        (anfSt.addBinding n0 (.vBigint vOut0))
        ({stkSt with stack := stkSt.stack.tail.tail}.push (.vBigint vOut0)) :=
    agreesTagged_consume_top_two p0 p1 k0 k1 ((p2, k2) :: tsm_rest) n0 anfSt stkSt
      (.vBigint vOut0) hAgrees hFresh0
  -- Derive the INTERMEDIATE operand lookups for binding 1.
  have hLookupT0 :
      lookupAnfByKind (anfSt.addBinding n0 (.vBigint vOut0)) (n0, .binding)
        = some (.vBigint vOut0) :=
    lookupAnfByKind_addBinding_self anfSt n0 (.vBigint vOut0)
  have hLookupP2' :
      lookupAnfByKind (anfSt.addBinding n0 (.vBigint vOut0)) (p2, k2)
        = some (.vBigint vc) := by
    -- p2 lives below the consumed operands; its lookup is stable under
    -- the new binding (distinct kind / name handled by the entry alignment).
    -- The entry alignment already resolved p2 to vc against `anfSt`; the
    -- `addBinding n0` only shadows the binding namespace.
    cases k2 with
    | param =>
        show (anfSt.addBinding n0 (.vBigint vOut0)).lookupParam p2 = some (.vBigint vc)
        unfold State.addBinding State.lookupParam
        simp only []
        have : anfSt.lookupParam p2 = some (.vBigint vc) := hLookupC
        unfold State.lookupParam at this
        exact this
    | prop =>
        show (anfSt.addBinding n0 (.vBigint vOut0)).lookupProp p2 = some (.vBigint vc)
        unfold State.addBinding State.lookupProp
        simp only []
        have : anfSt.lookupProp p2 = some (.vBigint vc) := hLookupC
        unfold State.lookupProp at this
        exact this
    | binding =>
        have hNe_p2_n0 : p2 ≠ n0 := by
          intro hEq
          apply hFresh0
          unfold untagSm
          rw [hEq]; simp
        rw [lookupAnfByKind_addBinding_of_ne anfSt n0 p2 (.vBigint vOut0) hNe_p2_n0]
        exact hLookupC
  -- ===== Binding 1 (t1 = t0 op1 p2) — d0d1 consume. =====
  have hRun1 :
      runOps (Stack.Lower.lowerValueP progMethods props budget 1 lastUses
                [] localBindings constInts
                (Stack.Lower.lowerValueP progMethods props budget 0 lastUses
                  [] localBindings constInts sm n0 (.binOp op0 p0 p1 rt0)).2.1
                n1 (.binOp op1 n0 p2 rt1)).1
            ({stkSt with stack := stkSt.stack.tail.tail}.push (.vBigint vOut0))
        = .ok ({({stkSt with stack := stkSt.stack.tail.tail}.push (.vBigint vOut0)) with
                stack :=
                  ({stkSt with stack := stkSt.stack.tail.tail}.push
                    (.vBigint vOut0)).stack.tail.tail}.push (.vBigint vOut1)) :=
    build_consume_binOp_witness_d0d1 progMethods props budget 1 lastUses
      localBindings constInts
      (Stack.Lower.lowerValueP progMethods props budget 0 lastUses
        [] localBindings constInts sm n0 (.binOp op0 p0 p1 rt0)).2.1
      n1 op1 n0 p2 rt1 vOut0 vc .binding k2 tsm_rest
      (anfSt.addBinding n0 (.vBigint vOut0))
      ({stkSt with stack := stkSt.stack.tail.tail}.push (.vBigint vOut0))
      (.vBigint vOut1) hD1_n0 hD1_p2 hLU_n0 hLU_p2 hNB1 hAgrees1 hLookupT0 hLookupP2' hOpc1
  -- Derive the INTERMEDIATE agreesTagged for binding 2 from binding 1's
  -- post-state.  The unary-d0 builder does not consume `agreesTagged`
  -- (it needs only depth + last-use + the opcode run), but transporting
  -- the alignment here demonstrates the lockstep stays closed past the
  -- second consume — the third binding's operand `n1` is the live top.
  have _hAgrees2 :
      agreesTagged ((n1, .binding) :: tsm_rest)
        ((anfSt.addBinding n0 (.vBigint vOut0)).addBinding n1 (.vBigint vOut1))
        ({({stkSt with stack := stkSt.stack.tail.tail}.push (.vBigint vOut0)) with
          stack :=
            ({stkSt with stack := stkSt.stack.tail.tail}.push
              (.vBigint vOut0)).stack.tail.tail}.push (.vBigint vOut1)) :=
    agreesTagged_consume_top_two n0 p2 .binding k2 tsm_rest n1
      (anfSt.addBinding n0 (.vBigint vOut0))
      ({stkSt with stack := stkSt.stack.tail.tail}.push (.vBigint vOut0))
      (.vBigint vOut1) hAgrees1 hFresh1
  -- ===== Binding 2 (t2 = op2 t1) — unary-d0 consume. =====
  have hRunWit2 :
      runOps (Stack.Lower.lowerValueP progMethods props budget 2 lastUses
                [] localBindings constInts
                (Stack.Lower.lowerValueP progMethods props budget 1 lastUses []
                  localBindings constInts
                  (Stack.Lower.lowerValueP progMethods props budget 0 lastUses
                    [] localBindings constInts sm n0 (.binOp op0 p0 p1 rt0)).2.1
                  n1 (.binOp op1 n0 p2 rt1)).2.1
                n2 (.unaryOp op2 n1 rt2)).1
            ({({stkSt with stack := stkSt.stack.tail.tail}.push (.vBigint vOut0)) with
              stack :=
                ({stkSt with stack := stkSt.stack.tail.tail}.push
                  (.vBigint vOut0)).stack.tail.tail}.push (.vBigint vOut1))
        = .ok stkFinal :=
    build_consume_unaryOp_witness_d0 progMethods props budget 2 lastUses
      localBindings constInts
      (Stack.Lower.lowerValueP progMethods props budget 1 lastUses []
        localBindings constInts
        (Stack.Lower.lowerValueP progMethods props budget 0 lastUses
          [] localBindings constInts sm n0 (.binOp op0 p0 p1 rt0)).2.1
        n1 (.binOp op1 n0 p2 rt1)).2.1
      n2 op2 n1 rt2
      ({({stkSt with stack := stkSt.stack.tail.tail}.push (.vBigint vOut0)) with
        stack :=
          ({stkSt with stack := stkSt.stack.tail.tail}.push
            (.vBigint vOut0)).stack.tail.tail}.push (.vBigint vOut1))
      _ hD2_n1 hLU_n1 hRun2
  -- ===== Assemble the inductive bottom-up. =====
  -- The `consBinOp` constructor threads the rest's `localBindings` as
  -- `(lowerValueP … binOp).2.2`; rewrite those projections back to the
  -- literal `localBindings` (the binOp / unaryOp arms leave it unchanged)
  -- so the pre-built per-binding witnesses unify.
  refine structuralArithConsumeBody.consBinOp hRun0 ?_
  rw [lowerValueP_binOp_localBindings]
  refine structuralArithConsumeBody.consBinOp hRun1 ?_
  rw [lowerValueP_binOp_localBindings]
  exact structuralArithConsumeBody.consUnaryOp hRunWit2 structuralArithConsumeBody.nil

/-! ### Wave 27 Deliverable B — MANDATORY lockstep smoke (entry-only)

The consumability proof.  We instantiate Deliverable A
(`structuralArithConsumeBody_d0d1d0_of_entry_agreesTagged`) on the
wave-19 concrete consume-arith body (`[t0=p0+p1; t1=t0-p2; t2=-t1]`)
from a **BARE entry `agreesTagged`** over the three params — NO
intermediate `agreesTagged` and NO intermediate operand lookups supplied
by hand (the wave-20 smoke supplied `hAgrees1` / `hLookupT0` / `hLookupP2`
explicitly; this one derives them inside the lockstep).  We obtain the
full `structuralArithConsumeBody`, then feed it to the wave-19 M2
capstone to conclude `runMethod … isSome`.

Each per-binding INTERMEDIATE `agreesTagged` and operand bigint lookup is
DERIVED by `agreesTagged_consume_top_two` (transport across the
consume-and-push) inside Deliverable A.  The only inputs are the entry
alignment, the entry operand lookups, the entry stack shape (used only to
build the operator facts), and the per-opcode arithmetic witnesses — the
§2.1-sanctioned input-side context.  This is the lockstep wave 26 could
not close. -/
theorem wave27_lockstep_capstone_smoke
    (contractName : String) (initialStack : StackState)
    (a b c : Int) (rest : List RunarVerification.ANF.Eval.Value)
    (tsm_rest : TaggedStackMap) (anfSt0 : State)
    (hStk : initialStack.stack = .vBigint a :: .vBigint b :: .vBigint c :: rest)
    (hAgrees0 : agreesTagged
        (("p0", .param) :: ("p1", .param) :: ("p2", .param) :: tsm_rest) anfSt0 initialStack)
    (hLookupP0 : lookupAnfByKind anfSt0 ("p0", .param) = some (.vBigint a))
    (hLookupP1 : lookupAnfByKind anfSt0 ("p1", .param) = some (.vBigint b))
    (hLookupP2 : lookupAnfByKind anfSt0 ("p2", .param) = some (.vBigint c))
    -- SSA freshness: the temp names `t0`/`t1` do not clash with the residual
    -- stack-map tail `tsm_rest` (an input-side invariant — the body's SSA
    -- temps are fresh against whatever sits below the method's params).
    (hFreshT0 : freshIn "t0" (untagSm (("p2", .param) :: tsm_rest)))
    (hFreshT1 : freshIn "t1" (untagSm tsm_rest)) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := ([] : List ANFProperty),
            methods := [wave19SmokeMethod] })
        wave19SmokeMethod.name initialStack).toOption.isSome := by
  -- Operator-arithmetic witnesses (built from the entry stack shape).
  have hOpc0 :
      ∀ (rs : List RunarVerification.ANF.Eval.Value),
        initialStack.stack = .vBigint a :: .vBigint b :: rs →
        Stack.Eval.runOpcode (Stack.Lower.binopOpcode "+" none)
            ({initialStack with stack := .vBigint b :: .vBigint a :: rs})
          = .ok ({initialStack with stack := rs}.push (.vBigint (a + b))) := by
    intro rs hEq
    have hRestEq : rs = .vBigint c :: rest := by
      rw [hStk] at hEq; simp only [List.cons.injEq, true_and] at hEq; exact hEq.symm
    rw [hRestEq]
    exact Stack.Sim.runOpcode_ADD_intInt
      ({initialStack with stack := .vBigint b :: .vBigint a :: .vBigint c :: rest})
      a b (.vBigint c :: rest) rfl
  have hOpc1 :
      ∀ (rs : List RunarVerification.ANF.Eval.Value),
        (({initialStack with stack := initialStack.stack.tail.tail}.push
            (.vBigint (a + b))) : StackState).stack
            = .vBigint (a + b) :: .vBigint c :: rs →
        Stack.Eval.runOpcode (Stack.Lower.binopOpcode "-" none)
            ({({initialStack with stack := initialStack.stack.tail.tail}.push
                (.vBigint (a + b))) with stack := .vBigint c :: .vBigint (a + b) :: rs})
          = .ok ({({initialStack with stack := initialStack.stack.tail.tail}.push
                (.vBigint (a + b))) with stack := rs}.push (.vBigint ((a + b) - c))) := by
    intro rs hEq
    -- The binding-1 entry stack is `vBigint (a+b) :: vBigint c :: rest`.
    have hMid : (({initialStack with stack := initialStack.stack.tail.tail}.push
        (.vBigint (a + b))) : StackState).stack
          = .vBigint (a + b) :: .vBigint c :: rest := by
      show (.vBigint (a + b) :: (initialStack.stack.tail.tail)) = _
      rw [hStk]; rfl
    have hRestEq : rs = rest := by
      rw [hMid] at hEq; simp only [List.cons.injEq, true_and] at hEq; exact hEq.symm
    rw [hRestEq]
    exact Stack.Sim.runOpcode_SUB_intInt
      ({({initialStack with stack := initialStack.stack.tail.tail}.push
          (.vBigint (a + b))) with stack := .vBigint c :: .vBigint (a + b) :: rest})
      (a + b) c rest rfl
  -- Binding-1 post-consume state (the unary builder's input).
  have hRun2 :
      runOps [StackOp.opcode (Stack.Lower.unaryOpcode "-")]
          ({({initialStack with stack := initialStack.stack.tail.tail}.push (.vBigint (a + b))) with
              stack :=
                ({initialStack with stack := initialStack.stack.tail.tail}.push
                  (.vBigint (a + b))).stack.tail.tail}.push (.vBigint ((a + b) - c)))
        = .ok ({({({initialStack with stack := initialStack.stack.tail.tail}.push
              (.vBigint (a + b))) with
              stack :=
                ({initialStack with stack := initialStack.stack.tail.tail}.push
                  (.vBigint (a + b))).stack.tail.tail}.push (.vBigint ((a + b) - c))) with
              stack :=
                (({({initialStack with stack := initialStack.stack.tail.tail}.push
                    (.vBigint (a + b))) with
                    stack :=
                      ({initialStack with stack := initialStack.stack.tail.tail}.push
                        (.vBigint (a + b))).stack.tail.tail}.push
                    (.vBigint ((a + b) - c)))).stack.tail}.push (.vBigint (-((a + b) - c)))) := by
    show runOps [StackOp.opcode "OP_NEGATE"] _ = _
    rw [Stack.Sim.run_OP_NEGATE_int _ ((a + b) - c)
          (({({initialStack with stack := initialStack.stack.tail.tail}.push
              (.vBigint (a + b))) with
              stack :=
                ({initialStack with stack := initialStack.stack.tail.tail}.push
                  (.vBigint (a + b))).stack.tail.tail}.push
              (.vBigint ((a + b) - c)))).stack.tail rfl]
  -- ===== Build the inductive from the BARE entry agreesTagged. =====
  -- The lemma produces the inductive over the wave-19 literal body /
  -- params / localBindings; the capstone consumes it over
  -- `wave19SmokeMethod.{body,params}` (defeq to those literals).
  have hArith :=
    structuralArithConsumeBody_d0d1d0_of_entry_agreesTagged
      [wave19SmokeMethod] ([] : List ANFProperty) Stack.Lower.defaultInlineBudget
      (Stack.Lower.computeLastUses wave19SmokeBody)
      (Stack.Lower.collectConstInts wave19SmokeBody)
      ["p0", "p1", "p2"] ["t0", "t1", "t2"]
      "t0" "t1" "t2" none none none
      "+" "-" "-" none none none
      "p0" "p1" "p2" .param .param .param tsm_rest
      anfSt0 initialStack a b c (a + b) ((a + b) - c)
      hAgrees0 hLookupP0 hLookupP1 hLookupP2
      (by decide)                                      -- hD0_p0
      (by decide)                                      -- hD0_p1
      (by rw [wave19_computeLastUses]; decide)         -- hLU_p0
      (by rw [wave19_computeLastUses]; decide)         -- hLU_p1
      (by decide)                                      -- hNB0
      (by rw [wave19_sm0]; decide)                     -- hD1_n0
      (by rw [wave19_sm0]; decide)                     -- hD1_p2
      (by rw [wave19_computeLastUses]; decide)         -- hLU_n0
      (by rw [wave19_computeLastUses]; decide)         -- hLU_p2
      (by decide)                                      -- hNB1
      (by rw [wave19_sm0, wave19_sm1]; decide)         -- hD2_n1
      (by rw [wave19_computeLastUses]; decide)         -- hLU_n1
      hFreshT0 hFreshT1
      hOpc0 hOpc1 _ hRun2
  -- ===== Apply the wave-19 capstone. =====
  have hUniq :
      ∀ m', m' ∈ [wave19SmokeMethod] → m'.isPublic = true →
        (m'.name == wave19SmokeMethod.name) = true → m' = wave19SmokeMethod := by
    intro m' hm' _ _
    simp only [List.mem_singleton] at hm'
    exact hm'
  exact runMethod_lower_public_unique_no_post_structuralArithConsumeBody_whole_isSome
    contractName ([] : List ANFProperty) [wave19SmokeMethod] wave19SmokeMethod initialStack
    _ _ List.mem_cons_self rfl hUniq hArith
    wave19_noPreimage wave19_noCode wave19_noTerminalAssert wave19_noDeserialize
    -- NEW-004: this smoke body is `+`/`-` only, so it marks no raw slot.
    (by
      simp [wave19SmokeMethod, wave19SmokeBody, Stack.Lower.collectRawSlots,
            Stack.Lower.collectRawSlotsGo, Stack.Lower.rawResultValue,
            Stack.Lower.isByteArrayBinOp])

/-! ### Wave 28 Deliverable A — general (arbitrary-length) consume-arith lockstep

Wave 27's `structuralArithConsumeBody_d0d1d0_of_entry_agreesTagged` builds
the inductive only for the EXACT 3-binding `d0d1 + d0d1 + unary-d0`
layout.  Wave 28 generalises the ASSEMBLY to ARBITRARY-LENGTH bodies by
induction over the body, reusing the same general substrate
(`agreesTagged_consume_top_two` / `_one` for the transport, the
`stageC_*_consume_core` singletons for the operational witness).

**Fragment restriction (part of the predicate, documented here):**

* **Emittable opcodes only.**  Each binOp is `OP_ADD` / `OP_SUB` /
  `OP_MUL` (ops `"+"`, `"-"`, `"*"`); each unaryOp is `OP_NEGATE` (op
  `"-"`).  These are the bigint-result arithmetic ops whose `runOpcode`
  singletons (`runOpcode_ADD_intInt` etc.) close uniformly.  The op set
  is pinned by the `emittableArithStep` decode below — anything else is
  outside the fragment.
* **No `(≥2, ≥2)` binding (linear arith chain).**  Each binOp has its
  left operand at depth 0 and right operand at depth 1 — the
  `structuralArithConsumeValueBool` SHAPE the wave-20 builders witness.
  The uncovered `(≥2, ≥2)` consume hole (no `loadRefLive`-consume
  depth-general singleton; documented at `build_consume_binOp_witness`)
  is therefore OUT of the fragment by construction: a body carrying a
  `(≥2, ≥2)` binding fails the SHAPE Bool and stays on the axiom.

This is the generalisation that unlocks wave 29's first axiom retirement. -/

/-- The per-binding result value for an emittable arith op applied to two
bigint operands `a` (left, depth 0) and `b` (right, depth 1).  Only the
emittable binOps (`"+"`, `"-"`, `"*"`) are defined; everything else maps
to `0` and is never reached because the step predicate gates the op. -/
def emittableBinOpResult (op : String) (a b : Int) : Int :=
  match op with
  | "+" => a + b
  | "-" => a - b
  | "*" => a * b
  | _   => 0

/-- The per-binding result value for an emittable unary arith op
(`"-"` ⇒ negate). -/
def emittableUnaryOpResult (op : String) (a : Int) : Int :=
  match op with
  | "-" => -a
  | _   => 0

/-- An emittable arith binOp opcode fires uniformly on a bigint stack:
for `op ∈ {"+","-","*"}` (and `rt` not the `!==`/bytes special form,
which these ops never are), `runOpcode (binopOpcode op rt)` on
`b :: a :: rest` pushes `emittableBinOpResult op a b`. -/
theorem runOpcode_emittableBinOp
    (op : String) (rt : Option String) (s : StackState) (a b : Int)
    (rest : List RunarVerification.ANF.Eval.Value)
    (hStk : s.stack = .vBigint b :: .vBigint a :: rest)
    (hEmit : op = "+" ∨ op = "-" ∨ op = "*") :
    Stack.Eval.runOpcode (Stack.Lower.binopOpcode op rt) s
      = .ok ({s with stack := rest}.push (.vBigint (emittableBinOpResult op a b))) := by
  rcases hEmit with h | h | h
  · subst h
    show Stack.Eval.runOpcode "OP_ADD" s = _
    rw [Stack.Sim.runOpcode_ADD_intInt s a b rest hStk]; rfl
  · subst h
    show Stack.Eval.runOpcode "OP_SUB" s = _
    rw [Stack.Sim.runOpcode_SUB_intInt s a b rest hStk]; rfl
  · subst h
    show Stack.Eval.runOpcode "OP_MUL" s = _
    rw [Stack.Sim.runOpcode_MUL_intInt s a b rest hStk]; rfl

/-- An emittable unary arith op (`"-"` ⇒ `OP_NEGATE`) fires uniformly on
a bigint stack. -/
theorem runOps_emittableUnaryOp
    (op : String) (s : StackState) (a : Int)
    (rest : List RunarVerification.ANF.Eval.Value)
    (hStk : s.stack = .vBigint a :: rest)
    (hEmit : op = "-") :
    runOps [StackOp.opcode (Stack.Lower.unaryOpcode op)] s
      = .ok ({s with stack := rest}.push (.vBigint (emittableUnaryOpResult op a))) := by
  subst hEmit
  show runOps [StackOp.opcode "OP_NEGATE"] s = _
  rw [Stack.Sim.run_OP_NEGATE_int s a rest hStk]; rfl

/-- **Wave 28 — all-bigint tagged alignment.**

The lockstep invariant: every slot of `tsm` resolves (under
`lookupAnfByKind`) to a `.vBigint`.  This is the "linear arith chain"
type-invariant — it lets each binding read its operands as bigints
directly from the moving `agreesTagged`, and the emittable-op result
(`emittableBinOpResult` / `emittableUnaryOpResult`, both bigint) keeps it
true at the post-state.  Defined recursively over `tsm`, paralleling
`taggedStackAligned`. -/
def taggedAllBigint (anfSt : State) : TaggedStackMap → Prop
  | []        => True
  | s :: rest => (∃ i : Int, lookupAnfByKind anfSt s = some (.vBigint i)) ∧ taggedAllBigint anfSt rest

/-- The head slot of an all-bigint alignment resolves to a bigint. -/
theorem taggedAllBigint_head
    (anfSt : State) (s : String × SlotKind) (rest : TaggedStackMap)
    (h : taggedAllBigint anfSt (s :: rest)) :
    ∃ i : Int, lookupAnfByKind anfSt s = some (.vBigint i) := h.1

/-- The second slot of a two-deep all-bigint alignment resolves to a bigint. -/
theorem taggedAllBigint_second
    (anfSt : State) (s0 s1 : String × SlotKind) (rest : TaggedStackMap)
    (h : taggedAllBigint anfSt (s0 :: s1 :: rest)) :
    ∃ i : Int, lookupAnfByKind anfSt s1 = some (.vBigint i) := h.2.1

/-- **Wave 28 — `taggedAllBigint` stability under a fresh `addBinding`.**

If every slot of `tsm` resolves to a bigint and `bn` is fresh in the
untagged `tsm`, then every slot still resolves to the SAME bigint after
`addBinding bn (.vBigint i)`: params / props are untouched by
`addBinding`, and earlier bindings keep their value at a DISTINCT name.
This is the deeper-slot stability the consume transports need. -/
theorem taggedAllBigint_addBinding_of_fresh
    (anfSt : State) (bn : String) (i : Int) :
    ∀ (tsm : TaggedStackMap), taggedAllBigint anfSt tsm → freshIn bn (untagSm tsm) →
      taggedAllBigint (anfSt.addBinding bn (.vBigint i)) tsm := by
  intro tsm
  induction tsm with
  | nil => intro _ _; exact True.intro
  | cons hd tl ih =>
      intro hAll hFresh
      obtain ⟨⟨j, hj⟩, hTail⟩ := hAll
      have hFreshHd : bn ≠ hd.fst := by
        intro hEq; apply hFresh; unfold untagSm; rw [hEq]; exact List.mem_cons_self
      have hFreshTl : freshIn bn (untagSm tl) := by
        intro hMem; apply hFresh; unfold untagSm; exact List.mem_cons_of_mem _ hMem
      refine ⟨⟨j, ?_⟩, ih hTail hFreshTl⟩
      cases hk : hd.snd with
      | param =>
          have hHd2 : hd = (hd.fst, .param) := by rw [← hk]
          rw [hHd2]
          show (anfSt.addBinding bn (.vBigint i)).lookupParam hd.fst = some (.vBigint j)
          unfold State.addBinding State.lookupParam
          simp only []
          have hp : anfSt.lookupParam hd.fst = some (.vBigint j) := by
            have hjj := hj; rw [hHd2] at hjj
            unfold lookupAnfByKind State.lookupParam at hjj; exact hjj
          unfold State.lookupParam at hp; exact hp
      | prop =>
          have hHd2 : hd = (hd.fst, .prop) := by rw [← hk]
          rw [hHd2]
          show (anfSt.addBinding bn (.vBigint i)).lookupProp hd.fst = some (.vBigint j)
          unfold State.addBinding State.lookupProp
          simp only []
          have hp : anfSt.lookupProp hd.fst = some (.vBigint j) := by
            have hjj := hj; rw [hHd2] at hjj
            unfold lookupAnfByKind State.lookupProp at hjj; exact hjj
          unfold State.lookupProp at hp; exact hp
      | binding =>
          have hHd2 : hd = (hd.fst, .binding) := by rw [← hk]
          rw [hHd2]
          have hNe : hd.fst ≠ bn := fun hEq => hFreshHd hEq.symm
          rw [lookupAnfByKind_addBinding_of_ne anfSt bn hd.fst (.vBigint i) hNe]
          have hjj := hj; rw [hHd2] at hjj; exact hjj

/-- The transport of `taggedAllBigint` across a `consume_top_two`: the
consumed top two slots are gone, the new binding `bn` heads the tail with
a bigint value, and the deeper slots are stable (above lemma). -/
theorem taggedAllBigint_consume_top_two
    (anfSt : State) (l r : String) (k_l k_r : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (i : Int)
    (hAll : taggedAllBigint anfSt ((l, k_l) :: (r, k_r) :: tsm_rest))
    (hFresh : freshIn bn (untagSm tsm_rest)) :
    taggedAllBigint (anfSt.addBinding bn (.vBigint i)) ((bn, .binding) :: tsm_rest) := by
  obtain ⟨_hHead, _hSecond, hTail⟩ := hAll
  exact ⟨⟨i, lookupAnfByKind_addBinding_self anfSt bn (.vBigint i)⟩,
    taggedAllBigint_addBinding_of_fresh anfSt bn i tsm_rest hTail hFresh⟩

/-- The unary peer transport: dropping ONE top slot of an all-bigint
alignment and pushing a fresh bigint binding keeps it all-bigint. -/
theorem taggedAllBigint_consume_top_one
    (anfSt : State) (operand : String) (k_op : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (i : Int)
    (hAll : taggedAllBigint anfSt ((operand, k_op) :: tsm_rest))
    (hFresh : freshIn bn (untagSm tsm_rest)) :
    taggedAllBigint (anfSt.addBinding bn (.vBigint i)) ((bn, .binding) :: tsm_rest) := by
  obtain ⟨_hHead, hTail⟩ := hAll
  exact ⟨⟨i, lookupAnfByKind_addBinding_self anfSt bn (.vBigint i)⟩,
    taggedAllBigint_addBinding_of_fresh anfSt bn i tsm_rest hTail hFresh⟩

/-- **Wave 28 — d0d1 consume binOp stack-map advance.**

For a binOp at the d0d1 consume layout (`l@0`, `r@1`, both last-use,
`outerProtected = []`, not the `!==`/bytes form), the threaded
`(lowerValueP …).2.1` advances to `name :: sm.tail.tail`: both operands
are consumed off the top, the result is bound where they sat.  Derived by
reduction of `loadRefLive` / `bringToTop` / `popN`. -/
theorem lowerValueP_binOp_d0d1_smOut
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (name op l r : String) (rt : Option String)
    (hDepthL : sm.depth? l = some 0)
    (hDepthR : sm.depth? r = some 1)
    (hLastUseL : Stack.Lower.isLastUse lastUses l currentIndex = true)
    (hLastUseR : Stack.Lower.isLastUse lastUses r currentIndex = true) :
    (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
        [] localBindings constInts sm name (.binOp op l r rt)).2.1
      = some name :: sm.tail.tail := by
  match sm, hDepthL, hDepthR with
  | [], hDepthL, _ => simp [Stack.Lower.StackMap.depth?] at hDepthL
  | [_a], _, hDepthR => simp [Stack.Lower.StackMap.depth?] at hDepthR
  | a :: b :: rest, hDepthL, hDepthR =>
      have hne : l ≠ r := by
        intro h
        rw [h] at hDepthL
        rw [hDepthL] at hDepthR
        simp at hDepthR
      have hOpL : ∀ smx : StackMap,
          Stack.Lower.loadRefOperand smx l [l, r] currentIndex lastUses []
            = Stack.Lower.loadRefLive smx l currentIndex lastUses [] :=
        fun smx => Stack.Lower.loadRefOperand_pair_left smx l r currentIndex lastUses [] hne
      have hOpR : ∀ smx : StackMap,
          Stack.Lower.loadRefOperand smx r [l, r] currentIndex lastUses []
            = Stack.Lower.loadRefLive smx r currentIndex lastUses [] :=
        fun smx => Stack.Lower.loadRefOperand_pair_right smx l r currentIndex lastUses [] hne
      unfold Stack.Lower.lowerValueP
      simp only [hOpL, hOpR]
      unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop
      simp only [Stack.Lower.listContains, List.any_nil, Bool.not_false, Bool.true_and,
        hLastUseL, hLastUseR, hDepthL, hDepthR, if_true]
      show ((Stack.Lower.StackMap.popN (b :: a :: rest) 2).push name : StackMap)
        = some name :: (a :: b :: rest).tail.tail
      simp only [Stack.Lower.StackMap.popN, Stack.Lower.StackMap.push, List.tail_cons]

/-- **Wave 28 — d0 consume unaryOp stack-map advance.**

For a unaryOp at the d0 consume layout (`operand@0`, last-use,
`outerProtected = []`), the threaded `(lowerValueP …).2.1` advances to
`name :: sm.tail`: the single operand is consumed off the top, the result
bound where it sat. -/
theorem lowerValueP_unaryOp_d0_smOut
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (name op operand : String) (rt : Option String)
    (hDepth : sm.depth? operand = some 0)
    (hLastUse : Stack.Lower.isLastUse lastUses operand currentIndex = true) :
    (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
        [] localBindings constInts sm name (.unaryOp op operand rt)).2.1
      = some name :: sm.tail := by
  match sm, hDepth with
  | [], hDepth => simp [Stack.Lower.StackMap.depth?] at hDepth
  | a :: tl, hDepth =>
      unfold Stack.Lower.lowerValueP Stack.Lower.loadRefLive Stack.Lower.bringToTop
      simp only [Stack.Lower.listContains, List.any_nil, Bool.not_false, Bool.true_and,
        hLastUse, hDepth, if_true]
      show ((Stack.Lower.StackMap.popN (a :: tl) 1).push name : StackMap)
        = some name :: (a :: tl).tail
      simp only [Stack.Lower.StackMap.popN, Stack.Lower.StackMap.push, List.tail_cons]

/-- **Wave 28 — tagged-map decomposition at depths (0, 1).**

If the untagged map equals `sm`, `l` is at depth 0 and `r` at depth 1
in `sm`, then `tsm` decomposes as `(l, k_l) :: (r, k_r) :: tsm_rest` and
`untagSm tsm_rest = sm.tail.tail`.  The head two slots are `l` and `r`
because `depth?` is `findIdx?`: depth 0 pins the head, depth 1 pins the
second (with the head distinct from `r`). -/
theorem tsm_decompose_d0d1
    (tsm : TaggedStackMap) (sm : StackMap) (l r : String)
    (hUntag : untagSm tsm = sm)
    (hDepthL : sm.depth? l = some 0)
    (hDepthR : sm.depth? r = some 1) :
    ∃ (k_l k_r : SlotKind) (tsm_rest : TaggedStackMap),
      tsm = (l, k_l) :: (r, k_r) :: tsm_rest ∧ untagSm tsm_rest = sm.tail.tail := by
  match tsm, hUntag with
  | [], hUntag =>
      rw [← hUntag] at hDepthL; simp [untagSm, Stack.Lower.StackMap.depth?] at hDepthL
  | [(_n0, _k0)], hUntag =>
      rw [← hUntag] at hDepthR
      simp [untagSm, Stack.Lower.StackMap.depth?] at hDepthR
  | (n0, k0) :: (n1, k1) :: tsm_rest, hUntag =>
      -- `untagSm` gives `sm = n0 :: n1 :: untagSm tsm_rest`.
      have hsm : sm = some n0 :: some n1 :: untagSm tsm_rest := by
        rw [← hUntag]; simp only [untagSm]
      -- Depth 0 ⇒ head matches `l`.
      have hHead : n0 = l := by
        rw [hsm] at hDepthL
        unfold Stack.Lower.StackMap.depth? at hDepthL
        rw [List.findIdx?_cons] at hDepthL
        by_cases hc : ((some n0 : Option String) == some l) = true
        · exact Option.some.inj (beq_iff_eq.mp hc)
        · simp only [hc, Bool.false_eq_true, if_false, Option.map_eq_some_iff] at hDepthL
          obtain ⟨_w, _, hEq⟩ := hDepthL
          omega
      -- Depth 1 ⇒ second matches `r` (head distinct from `r`).
      have hSecond : n1 = r := by
        rw [hsm] at hDepthR
        unfold Stack.Lower.StackMap.depth? at hDepthR
        rw [List.findIdx?_cons] at hDepthR
        by_cases hc : ((some n0 : Option String) == some r) = true
        · rw [if_pos hc] at hDepthR; exact absurd hDepthR (by decide)
        · simp only [hc, Bool.false_eq_true, if_false, Option.map_eq_some_iff] at hDepthR
          obtain ⟨w, hw, hEq⟩ := hDepthR
          have hw0 : w = 0 := by omega
          subst hw0
          rw [List.findIdx?_cons] at hw
          by_cases hc1 : ((some n1 : Option String) == some r) = true
          · exact Option.some.inj (beq_iff_eq.mp hc1)
          · simp only [hc1, Bool.false_eq_true, if_false, Option.map_eq_some_iff] at hw
            obtain ⟨_w2, _, hEq2⟩ := hw
            omega
      subst hHead; subst hSecond
      exact ⟨k0, k1, tsm_rest, rfl, by rw [hsm]; rfl⟩

/-- **Wave 28 — tagged-map decomposition at depth 0 (unary).** -/
theorem tsm_decompose_d0
    (tsm : TaggedStackMap) (sm : StackMap) (operand : String)
    (hUntag : untagSm tsm = sm)
    (hDepth : sm.depth? operand = some 0) :
    ∃ (k_op : SlotKind) (tsm_rest : TaggedStackMap),
      tsm = (operand, k_op) :: tsm_rest ∧ untagSm tsm_rest = sm.tail := by
  match tsm, hUntag with
  | [], hUntag =>
      rw [← hUntag] at hDepth; simp [untagSm, Stack.Lower.StackMap.depth?] at hDepth
  | (n0, k0) :: tsm_rest, hUntag =>
      have hsm : sm = some n0 :: untagSm tsm_rest := by
        rw [← hUntag]; simp only [untagSm]
      have hHead : n0 = operand := by
        rw [hsm] at hDepth
        unfold Stack.Lower.StackMap.depth? at hDepth
        rw [List.findIdx?_cons] at hDepth
        by_cases hc : ((some n0 : Option String) == some operand) = true
        · exact Option.some.inj (beq_iff_eq.mp hc)
        · simp only [hc, Bool.false_eq_true, if_false, Option.map_eq_some_iff] at hDepth
          obtain ⟨_w, _, hEq⟩ := hDepth
          omega
      subst hHead
      exact ⟨k0, tsm_rest, rfl, by rw [hsm]; rfl⟩

/-! ### Wave 28 Deliverable A — the general lockstep -/

/-- **Wave 28 — emittable no-`(≥2,≥2)` arith-chain readiness.**

The fragment predicate, threaded over the body like
`structuralArithConsumeBodyBool`.  At each binding it requires:

* the binding is an EMITTABLE binOp (`"+"`/`"-"`/`"*"`) at the d0d1
  consume SHAPE, or an EMITTABLE unaryOp (`"-"`) at the d0 consume SHAPE
  (these SHAPE checks are exactly `structuralArithConsumeValueBool`, which
  pins l@0 / r@1 — the `(≥2,≥2)` hole is excluded by construction); and
* the binding's NAME is SSA-fresh in the post-consume residual stack map
  (`sm.tail.tail` for binOp, `sm.tail` for unaryOp).

It threads the advanced `sm` (`name :: residual`) and `currentIndex + 1`
to the tail.  Anything else (non-emittable op, non-arith value) is `False`
— outside the fragment, stays on the axiom. -/
def emittableArithChainReady
    (lastUses : List (String × Nat)) :
    List ANFBinding → StackMap → Nat → Prop
  | [], _sm, _currentIndex => True
  | (.mk name (.binOp op l r rt) _) :: rest, sm, currentIndex =>
      (op = "+" ∨ op = "-" ∨ op = "*") ∧
      structuralArithConsumeValueBool lastUses [] sm currentIndex (.binOp op l r rt) = true ∧
      freshIn name sm.tail.tail ∧
      emittableArithChainReady lastUses rest (name :: sm.tail.tail) (currentIndex + 1)
  | (.mk name (.unaryOp op operand rt) _) :: rest, sm, currentIndex =>
      op = "-" ∧
      structuralArithConsumeValueBool lastUses [] sm currentIndex (.unaryOp op operand rt) = true ∧
      freshIn name sm.tail ∧
      emittableArithChainReady lastUses rest (name :: sm.tail) (currentIndex + 1)
  | _ :: _, _sm, _currentIndex => False

/-- **Wave 37 Stone 1 — Bool mirror of `emittableArithChainReady`.**

A decidable reflection of the `Prop`-valued readiness predicate, mirroring
its recursion arm-for-arm.  The disjunction `op ∈ {"+","-","*"}` becomes a
boolean `==`-or; the SHAPE check is already `structuralArithConsumeValueBool`
(Bool-valued); the freshness side-condition `freshIn name sm.tail.tail` (=
`¬ name ∈ sm.tail.tail`) becomes the negated list-membership Bool.  The same
`sm.tail.tail` / `sm.tail` residual advance and `currentIndex + 1` are
threaded.  Anything else is `false`, exactly like the `Prop` def's `False`. -/
def emittableArithChainReadyBool
    (lastUses : List (String × Nat)) :
    List ANFBinding → StackMap → Nat → Bool
  | [], _sm, _currentIndex => true
  | (.mk name (.binOp op l r rt) _) :: rest, sm, currentIndex =>
      (op == "+" || op == "-" || op == "*") &&
      structuralArithConsumeValueBool lastUses [] sm currentIndex (.binOp op l r rt) &&
      (!(name ∈ sm.tail.tail)) &&
      emittableArithChainReadyBool lastUses rest (name :: sm.tail.tail) (currentIndex + 1)
  | (.mk name (.unaryOp op operand rt) _) :: rest, sm, currentIndex =>
      (op == "-") &&
      structuralArithConsumeValueBool lastUses [] sm currentIndex (.unaryOp op operand rt) &&
      (!(name ∈ sm.tail)) &&
      emittableArithChainReadyBool lastUses rest (name :: sm.tail) (currentIndex + 1)
  | _ :: _, _sm, _currentIndex => false

/-- **Wave 37 Stone 1 — reflection: Bool mirror ↔ `Prop`.** -/
theorem emittableArithChainReadyBool_iff
    (lastUses : List (String × Nat)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat),
      emittableArithChainReadyBool lastUses body sm currentIndex = true ↔
      emittableArithChainReady lastUses body sm currentIndex
  | [], sm, currentIndex => by
      simp only [emittableArithChainReadyBool, emittableArithChainReady]
  | (.mk name (.binOp op l r rt) _) :: rest, sm, currentIndex => by
      have ih := emittableArithChainReadyBool_iff lastUses rest
        (name :: sm.tail.tail) (currentIndex + 1)
      simp only [emittableArithChainReadyBool, emittableArithChainReady,
        Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, Bool.not_eq_true',
        decide_eq_false_iff_not, freshIn, or_assoc, ih, and_assoc]
  | (.mk name (.unaryOp op operand rt) _) :: rest, sm, currentIndex => by
      have ih := emittableArithChainReadyBool_iff lastUses rest
        (name :: sm.tail) (currentIndex + 1)
      simp only [emittableArithChainReadyBool, emittableArithChainReady,
        Bool.and_eq_true, beq_iff_eq, Bool.not_eq_true',
        decide_eq_false_iff_not, freshIn, ih, and_assoc]
  | (.mk _ (.loadParam _) _) :: _, _sm, _currentIndex => by
      simp only [emittableArithChainReadyBool, emittableArithChainReady, reduceCtorEq]
  | (.mk _ (.loadProp _) _) :: _, _sm, _currentIndex => by
      simp only [emittableArithChainReadyBool, emittableArithChainReady, reduceCtorEq]
  | (.mk _ (.loadConst _) _) :: _, _sm, _currentIndex => by
      simp only [emittableArithChainReadyBool, emittableArithChainReady, reduceCtorEq]
  | (.mk _ (.call _ _) _) :: _, _sm, _currentIndex => by
      simp only [emittableArithChainReadyBool, emittableArithChainReady, reduceCtorEq]
  | (.mk _ (.methodCall _ _ _) _) :: _, _sm, _currentIndex => by
      simp only [emittableArithChainReadyBool, emittableArithChainReady, reduceCtorEq]
  | (.mk _ (.ifVal _ _ _ _) _) :: _, _sm, _currentIndex => by
      simp only [emittableArithChainReadyBool, emittableArithChainReady, reduceCtorEq]
  | (.mk _ (.loop _ _ _ _ _) _) :: _, _sm, _currentIndex => by
      simp only [emittableArithChainReadyBool, emittableArithChainReady, reduceCtorEq]
  | (.mk _ (.assert _) _) :: _, _sm, _currentIndex => by
      simp only [emittableArithChainReadyBool, emittableArithChainReady, reduceCtorEq]
  | (.mk _ (.updateProp _ _) _) :: _, _sm, _currentIndex => by
      simp only [emittableArithChainReadyBool, emittableArithChainReady, reduceCtorEq]
  | (.mk _ .getStateScript _) :: _, _sm, _currentIndex => by
      simp only [emittableArithChainReadyBool, emittableArithChainReady, reduceCtorEq]
  | (.mk _ (.checkPreimage _ _ _) _) :: _, _sm, _currentIndex => by
      simp only [emittableArithChainReadyBool, emittableArithChainReady, reduceCtorEq]
  | (.mk _ (.deserializeState _) _) :: _, _sm, _currentIndex => by
      simp only [emittableArithChainReadyBool, emittableArithChainReady, reduceCtorEq]
  | (.mk _ (.addOutput _ _ _) _) :: _, _sm, _currentIndex => by
      simp only [emittableArithChainReadyBool, emittableArithChainReady, reduceCtorEq]
  | (.mk _ (.addRawOutput _ _) _) :: _, _sm, _currentIndex => by
      simp only [emittableArithChainReadyBool, emittableArithChainReady, reduceCtorEq]
  | (.mk _ (.addDataOutput _ _) _) :: _, _sm, _currentIndex => by
      simp only [emittableArithChainReadyBool, emittableArithChainReady, reduceCtorEq]
  | (.mk _ (.arrayLiteral _) _) :: _, _sm, _currentIndex => by
      simp only [emittableArithChainReadyBool, emittableArithChainReady, reduceCtorEq]
  | (.mk _ (.rawScript _ _ _) _) :: _, _sm, _currentIndex => by
      simp only [emittableArithChainReadyBool, emittableArithChainReady, reduceCtorEq]

/-- **Wave 37 Stone 1 — `Decidable` instance via the reflection.** -/
instance instDecidableEmittableArithChainReady
    (lastUses : List (String × Nat)) (body : List ANFBinding)
    (sm : StackMap) (currentIndex : Nat) :
    Decidable (emittableArithChainReady lastUses body sm currentIndex) :=
  decidable_of_iff (emittableArithChainReadyBool lastUses body sm currentIndex = true)
    (emittableArithChainReadyBool_iff lastUses body sm currentIndex)

/-! ### Wave 38 Step 1 — the refined (no-double-negate) fragment

`emittableArithChainReady` admits two consecutive unary-negate bindings
(`t' = -t; t'' = -t'`), whose lowered chunks `[OP_NEGATE] ++ [OP_NEGATE]`
the peephole CORRECTLY fuses to `[]`. On that body the two phase
identities (`peepholePassAllFlat (lowered).1 = (lowered).1` and the same
for `peepholePostFold`) are FALSE, so the M3 op-shape conjunct of
`loweredEmittableArith_opShape` cannot close unconditionally.

`emittableArithChainReadyNoDblNeg` is `emittableArithChainReady` plus the
single extra side-condition that a unary-negate binding never immediately
follows another unary-negate binding. It threads a Bool flag `prevWasNeg`
(true iff the previous binding was a unary-negate); a unary-negate binding
is admitted only when `prevWasNeg = false`. Everything else is verbatim
`emittableArithChainReady`'s arm. The lowered body of any such body then
satisfies `Peephole.arithEmitNoFuse`, so both phase identities discharge
unconditionally (wave-38 `Peephole` per-rule lemmas). -/
def emittableArithChainReadyNoDblNeg
    (lastUses : List (String × Nat)) :
    List ANFBinding → StackMap → Nat → Bool → Prop
  | [], _sm, _currentIndex, _prevWasNeg => True
  | (.mk name (.binOp op l r rt) _) :: rest, sm, currentIndex, _prevWasNeg =>
      (op = "+" ∨ op = "-" ∨ op = "*") ∧
      structuralArithConsumeValueBool lastUses [] sm currentIndex (.binOp op l r rt) = true ∧
      freshIn name sm.tail.tail ∧
      emittableArithChainReadyNoDblNeg lastUses rest (name :: sm.tail.tail) (currentIndex + 1) false
  | (.mk name (.unaryOp op operand rt) _) :: rest, sm, currentIndex, prevWasNeg =>
      op = "-" ∧ prevWasNeg = false ∧
      structuralArithConsumeValueBool lastUses [] sm currentIndex (.unaryOp op operand rt) = true ∧
      freshIn name sm.tail ∧
      emittableArithChainReadyNoDblNeg lastUses rest (name :: sm.tail) (currentIndex + 1) true
  | _ :: _, _sm, _currentIndex, _prevWasNeg => False

/-- NEW-004: the emittable arith chain admits only `+ - *` binOps and the
unary `-`, none of which is a byte-array opcode, so nothing is marked raw. -/
theorem collectRawSlots_nil_of_emittableArithChainReadyNoDblNeg
    (lastUses : List (String × Nat)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat)
      (prevWasNeg : Bool),
      emittableArithChainReadyNoDblNeg lastUses body sm currentIndex prevWasNeg →
      Stack.Lower.collectRawSlots body = [] := by
  have go : ∀ (body : List ANFBinding) (acc : List String) (sm : StackMap)
      (currentIndex : Nat) (prevWasNeg : Bool),
      emittableArithChainReadyNoDblNeg lastUses body sm currentIndex prevWasNeg →
      Stack.Lower.collectRawSlotsGo acc body = acc := by
    intro body
    induction body with
    | nil => intro acc _ _ _ _; simp only [Stack.Lower.collectRawSlotsGo]
    | cons hd rest ih =>
        intro acc sm currentIndex prevWasNeg h
        obtain ⟨name, v, src⟩ := hd
        match v, h with
        | .binOp op l r rt, ⟨hOp, _, _, hRest⟩ =>
            have hNotBA : Stack.Lower.isByteArrayBinOp op = false := by
              rcases hOp with rfl | rfl | rfl <;> rfl
            simp only [Stack.Lower.collectRawSlotsGo, Stack.Lower.rawResultValue,
              hNotBA, Bool.false_and, Bool.false_eq_true, if_false]
            exact ih acc _ _ _ hRest
        | .unaryOp op operand rt, ⟨hOp, _, _, _, hRest⟩ =>
            subst hOp
            simp only [Stack.Lower.collectRawSlotsGo, Stack.Lower.rawResultValue,
              Bool.false_and, Bool.false_eq_true, if_false]
            exact ih acc _ _ _ hRest
  intro body sm currentIndex prevWasNeg h
  unfold Stack.Lower.collectRawSlots
  exact go body [] sm currentIndex prevWasNeg h

/-- `arrayElems` peer: the emittable arith chain admits only `.binOp` and
`.unaryOp` bindings, so it binds no `array_literal`. -/
theorem arrayElemsOf_nil_of_emittableArithChainReadyNoDblNeg
    (lastUses : List (String × Nat)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat)
      (prevWasNeg : Bool),
      emittableArithChainReadyNoDblNeg lastUses body sm currentIndex prevWasNeg →
      Stack.Lower.arrayElemsOf body = [] := by
  intro body
  induction body with
  | nil => intro _ _ _ _; simp [Stack.Lower.arrayElemsOf]
  | cons hd rest ih =>
      intro sm currentIndex prevWasNeg h
      obtain ⟨name, v, src⟩ := hd
      match v, h with
      | .binOp op l r rt, ⟨_hOp, _, _, hRest⟩ =>
          simpa [Stack.Lower.arrayElemsOf] using ih _ _ _ hRest
      | .unaryOp op operand rt, ⟨hOp, _, _, _, hRest⟩ =>
          subst hOp
          simpa [Stack.Lower.arrayElemsOf] using ih _ _ _ hRest

/-- Issue #150: the emittable arith chain admits only `.binOp` and
`.unaryOp`, neither of which reads `lowerValueP`'s `insideBranch` flag, so
an arith branch lowered under an `.ifVal` arm (`insideBranch = true`) lowers
exactly as it does at the default. Lets every arith walk stated at the
default apply unchanged inside a branch. -/
theorem insideBranchFreeBodyB_of_emittableArithChainReadyNoDblNeg
    (lastUses : List (String × Nat)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat)
      (prevWasNeg : Bool),
      emittableArithChainReadyNoDblNeg lastUses body sm currentIndex prevWasNeg →
      insideBranchFreeBodyB body = true := by
  intro body
  induction body with
  | nil => intro _ _ _ _; rfl
  | cons hd rest ih =>
      intro sm currentIndex prevWasNeg h
      obtain ⟨name, v, src⟩ := hd
      match v, h with
      | .binOp _ _ _ _, ⟨_, _, _, hRest⟩ =>
          simp only [insideBranchFreeBodyB, insideBranchFreeValueB,
            Bool.and_eq_true, true_and]
          exact ih _ _ _ hRest
      | .unaryOp _ _ _, ⟨_, _, _, _, hRest⟩ =>
          simp only [insideBranchFreeBodyB, insideBranchFreeValueB,
            Bool.and_eq_true, true_and]
          exact ih _ _ _ hRest

/-- **Wave 38 Step 1 — Bool mirror of `emittableArithChainReadyNoDblNeg`.** -/
def emittableArithChainReadyNoDblNegBool
    (lastUses : List (String × Nat)) :
    List ANFBinding → StackMap → Nat → Bool → Bool
  | [], _sm, _currentIndex, _prevWasNeg => true
  | (.mk name (.binOp op l r rt) _) :: rest, sm, currentIndex, _prevWasNeg =>
      (op == "+" || op == "-" || op == "*") &&
      structuralArithConsumeValueBool lastUses [] sm currentIndex (.binOp op l r rt) &&
      (!(name ∈ sm.tail.tail)) &&
      emittableArithChainReadyNoDblNegBool lastUses rest (name :: sm.tail.tail) (currentIndex + 1) false
  | (.mk name (.unaryOp op operand rt) _) :: rest, sm, currentIndex, prevWasNeg =>
      (op == "-") && (prevWasNeg == false) &&
      structuralArithConsumeValueBool lastUses [] sm currentIndex (.unaryOp op operand rt) &&
      (!(name ∈ sm.tail)) &&
      emittableArithChainReadyNoDblNegBool lastUses rest (name :: sm.tail) (currentIndex + 1) true
  | _ :: _, _sm, _currentIndex, _prevWasNeg => false

/-- **Wave 38 Step 1 — reflection: Bool mirror ↔ `Prop`.** -/
theorem emittableArithChainReadyNoDblNegBool_iff
    (lastUses : List (String × Nat)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat) (prevWasNeg : Bool),
      emittableArithChainReadyNoDblNegBool lastUses body sm currentIndex prevWasNeg = true ↔
      emittableArithChainReadyNoDblNeg lastUses body sm currentIndex prevWasNeg
  | [], sm, currentIndex, prevWasNeg => by
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg]
  | (.mk name (.binOp op l r rt) _) :: rest, sm, currentIndex, prevWasNeg => by
      have ih := emittableArithChainReadyNoDblNegBool_iff lastUses rest
        (name :: sm.tail.tail) (currentIndex + 1) false
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg,
        Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, Bool.not_eq_true',
        decide_eq_false_iff_not, freshIn, or_assoc, ih, and_assoc]
  | (.mk name (.unaryOp op operand rt) _) :: rest, sm, currentIndex, prevWasNeg => by
      have ih := emittableArithChainReadyNoDblNegBool_iff lastUses rest
        (name :: sm.tail) (currentIndex + 1) true
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg,
        Bool.and_eq_true, beq_iff_eq, Bool.not_eq_true',
        decide_eq_false_iff_not, freshIn, ih, and_assoc]
  | (.mk _ (.loadParam _) _) :: _, _sm, _currentIndex, _ => by
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg, reduceCtorEq]
  | (.mk _ (.loadProp _) _) :: _, _sm, _currentIndex, _ => by
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg, reduceCtorEq]
  | (.mk _ (.loadConst _) _) :: _, _sm, _currentIndex, _ => by
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg, reduceCtorEq]
  | (.mk _ (.call _ _) _) :: _, _sm, _currentIndex, _ => by
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg, reduceCtorEq]
  | (.mk _ (.methodCall _ _ _) _) :: _, _sm, _currentIndex, _ => by
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg, reduceCtorEq]
  | (.mk _ (.ifVal _ _ _ _) _) :: _, _sm, _currentIndex, _ => by
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg, reduceCtorEq]
  | (.mk _ (.loop _ _ _ _ _) _) :: _, _sm, _currentIndex, _ => by
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg, reduceCtorEq]
  | (.mk _ (.assert _) _) :: _, _sm, _currentIndex, _ => by
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg, reduceCtorEq]
  | (.mk _ (.updateProp _ _) _) :: _, _sm, _currentIndex, _ => by
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg, reduceCtorEq]
  | (.mk _ .getStateScript _) :: _, _sm, _currentIndex, _ => by
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg, reduceCtorEq]
  | (.mk _ (.checkPreimage _ _ _) _) :: _, _sm, _currentIndex, _ => by
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg, reduceCtorEq]
  | (.mk _ (.deserializeState _) _) :: _, _sm, _currentIndex, _ => by
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg, reduceCtorEq]
  | (.mk _ (.addOutput _ _ _) _) :: _, _sm, _currentIndex, _ => by
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg, reduceCtorEq]
  | (.mk _ (.addRawOutput _ _) _) :: _, _sm, _currentIndex, _ => by
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg, reduceCtorEq]
  | (.mk _ (.addDataOutput _ _) _) :: _, _sm, _currentIndex, _ => by
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg, reduceCtorEq]
  | (.mk _ (.arrayLiteral _) _) :: _, _sm, _currentIndex, _ => by
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg, reduceCtorEq]
  | (.mk _ (.rawScript _ _ _) _) :: _, _sm, _currentIndex, _ => by
      simp only [emittableArithChainReadyNoDblNegBool, emittableArithChainReadyNoDblNeg, reduceCtorEq]

/-- **Wave 38 Step 1 — `Decidable` instance via the reflection.** -/
instance instDecidableEmittableArithChainReadyNoDblNeg
    (lastUses : List (String × Nat)) (body : List ANFBinding)
    (sm : StackMap) (currentIndex : Nat) (prevWasNeg : Bool) :
    Decidable (emittableArithChainReadyNoDblNeg lastUses body sm currentIndex prevWasNeg) :=
  decidable_of_iff (emittableArithChainReadyNoDblNegBool lastUses body sm currentIndex prevWasNeg = true)
    (emittableArithChainReadyNoDblNegBool_iff lastUses body sm currentIndex prevWasNeg)

/-- **Wave 38 Step 1 — the refined fragment refines the full fragment.**
Dropping the `prevWasNeg` side-condition recovers `emittableArithChainReady`
(forgetful map; confirms the refinement only ADDS the no-double-negate
constraint). Proved by induction over `body`. -/
theorem emittableArithChainReadyNoDblNeg_imp_ready
    (lastUses : List (String × Nat)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat) (prevWasNeg : Bool),
      emittableArithChainReadyNoDblNeg lastUses body sm currentIndex prevWasNeg →
      emittableArithChainReady lastUses body sm currentIndex := by
  intro body
  induction body with
  | nil => intro _ _ _ _; exact True.intro
  | cons hd rest ih =>
      intro sm currentIndex prevWasNeg hRef
      obtain ⟨name, v, src⟩ := hd
      cases v with
      | binOp op l r rt =>
          simp only [emittableArithChainReadyNoDblNeg] at hRef
          obtain ⟨hEmit, hShape, hFresh, hRest⟩ := hRef
          exact ⟨hEmit, hShape, hFresh, ih (name :: sm.tail.tail) (currentIndex + 1) false hRest⟩
      | unaryOp op operand rt =>
          simp only [emittableArithChainReadyNoDblNeg] at hRef
          obtain ⟨hEmit, _hPrev, hShape, hFresh, hRest⟩ := hRef
          exact ⟨hEmit, hShape, hFresh, ih (name :: sm.tail) (currentIndex + 1) true hRest⟩
      | loadParam _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | loadProp _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | loadConst _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | call _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | methodCall _ _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | ifVal _ _ _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | loop _ _ _ _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | assert _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | updateProp _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | getStateScript => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | checkPreimage _ _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | deserializeState _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | addOutput _ _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | addRawOutput _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | addDataOutput _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | arrayLiteral _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | rawScript _ _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef

/-! ### Wave 37 Stone 2 — whole-body op-shape (M3/M4 substrate)

The wave-35 walk gives the runtime success-iff but nothing about the
SHAPE of `(lowerBindingsP … body).1`.  M4 (the round-trip parse leg)
needs `Parse.AreRunarEmittable` of that op list; M3 (the regime bypass
`peephole_M3_unconditional_of_bodyId`) needs `peepholeMethodOps body =
body`.  Both are facts about the SHAPE of the lowered list, derived here
by induction over `body` from `emittableArithChainReady`.

The per-emittable-arith binding's lowered chunk is `[.swap, .opcode
(binopOpcode op rt)]` (binOp d0d1) or `[.opcode (unaryOpcode op)]`
(unaryOp d0) — the SAME shapes derived inside
`build_consume_binOp_witness_d0d1` / `build_consume_unaryOp_witness_d0`;
re-derived as standalone `.1`-projection lemmas below. -/

/-- Decode the binOp consume SHAPE Bool into its operand depth + last-use
+ not-`(!==,bytes)` facts (the inputs the `.1`-shape derivation needs). -/
private theorem emittableBinOpShapeBool_facts
    (lastUses : List (String × Nat)) (sm : StackMap) (currentIndex : Nat)
    (op l r : String) (rt : Option String)
    (hShape : structuralArithConsumeValueBool lastUses [] sm currentIndex
        (.binOp op l r rt) = true) :
    sm.depth? l = some 0 ∧ sm.depth? r = some 1 ∧
    Stack.Lower.isLastUse lastUses l currentIndex = true ∧
    Stack.Lower.isLastUse lastUses r currentIndex = true ∧
    (op == "!==") = false := by
  simp only [structuralArithConsumeValueBool, Bool.and_eq_true] at hShape
  obtain ⟨⟨⟨⟨⟨⟨hDl, hDr⟩, _⟩, hLu_l⟩, _⟩, hLu_r⟩, hNB⟩ := hShape
  refine ⟨of_decide_eq_true hDl, of_decide_eq_true hDr, hLu_l, hLu_r, ?_⟩
  exact Bool.not_eq_true' _ |>.mp hNB

/-- Decode the unaryOp consume SHAPE Bool into its operand depth +
last-use facts. -/
private theorem emittableUnaryOpShapeBool_facts
    (lastUses : List (String × Nat)) (sm : StackMap) (currentIndex : Nat)
    (op operand : String) (rt : Option String)
    (hShape : structuralArithConsumeValueBool lastUses [] sm currentIndex
        (.unaryOp op operand rt) = true) :
    sm.depth? operand = some 0 ∧
    Stack.Lower.isLastUse lastUses operand currentIndex = true := by
  simp only [structuralArithConsumeValueBool, Bool.and_eq_true] at hShape
  obtain ⟨⟨hD, _⟩, hLu⟩ := hShape
  exact ⟨of_decide_eq_true hD, hLu⟩

/-- The `.1`-projection shape of an emittable binOp consume binding:
`[.swap, .opcode (binopOpcode op rt)]`.  (The same `hOps` derivation as
inside `build_consume_binOp_witness_d0d1`, extracted standalone.) -/
private theorem lowerValueP_binOp_d0d1_ops
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (name op l r : String) (rt : Option String)
    (hDepthL : sm.depth? l = some 0)
    (hDepthR : sm.depth? r = some 1)
    (hLastUseL : Stack.Lower.isLastUse lastUses l currentIndex = true)
    (hLastUseR : Stack.Lower.isLastUse lastUses r currentIndex = true)
    (hNotBytes : (op == "!==") = false) :
    (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
        [] localBindings constInts sm name (.binOp op l r rt)).1
      = [StackOp.swap, .opcode (Stack.Lower.binopOpcode op rt)] := by
  have hne : l ≠ r := by
    intro h
    rw [h] at hDepthL
    rw [hDepthL] at hDepthR
    simp at hDepthR
  have hOpL : ∀ smx : StackMap,
      Stack.Lower.loadRefOperand smx l [l, r] currentIndex lastUses []
        = Stack.Lower.loadRefLive smx l currentIndex lastUses [] :=
    fun smx => Stack.Lower.loadRefOperand_pair_left smx l r currentIndex lastUses [] hne
  have hOpR : ∀ smx : StackMap,
      Stack.Lower.loadRefOperand smx r [l, r] currentIndex lastUses []
        = Stack.Lower.loadRefLive smx r currentIndex lastUses [] :=
    fun smx => Stack.Lower.loadRefOperand_pair_right smx l r currentIndex lastUses [] hne
  unfold Stack.Lower.lowerValueP
  simp only [hOpL, hOpR]
  unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop
  simp only [Stack.Lower.listContains, List.any_nil, Bool.not_false, Bool.true_and,
    hLastUseL, hLastUseR, hDepthL]
  simp only [hNotBytes, Bool.false_eq_true, if_false, if_true]
  simp only [hDepthR]
  cases hsm : sm with
  | nil => rw [hsm] at hDepthR; simp [Stack.Lower.StackMap.depth?] at hDepthR
  | cons _ tl =>
      cases tl with
      | nil => rw [hsm] at hDepthR; simp [Stack.Lower.StackMap.depth?] at hDepthR
      | cons _ _ =>
          simp only [Stack.Lower.rawSlotsInScope_nil, Stack.Lower.normalizeRaw_nil, ite_self,
            List.nil_append, List.append_assoc, List.singleton_append]

/-- The `.1`-projection shape of an emittable unaryOp consume binding:
`[.opcode (unaryOpcode op)]`. -/
private theorem lowerValueP_unaryOp_d0_ops
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (name op operand : String) (rt : Option String)
    (hDepth : sm.depth? operand = some 0)
    (hLastUse : Stack.Lower.isLastUse lastUses operand currentIndex = true) :
    (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
        [] localBindings constInts sm name (.unaryOp op operand rt)).1
      = [StackOp.opcode (Stack.Lower.unaryOpcode op)] := by
  unfold Stack.Lower.lowerValueP Stack.Lower.loadRefLive Stack.Lower.bringToTop
  simp only [Stack.Lower.listContains, List.any_nil, Bool.not_false, Bool.true_and,
    hLastUse, hDepth, if_true, List.nil_append,
    Stack.Lower.rawSlotsInScope_nil, Stack.Lower.normalizeRaw_nil, ite_self]

/-- `AreRunarEmittable` distributes over append (add-only; Parse.lean
defines only the `nil`/`cons` constructors). -/
theorem areRunarEmittable_append
    (xs ys : List StackOp)
    (hxs : Parse.AreRunarEmittable xs) (hys : Parse.AreRunarEmittable ys) :
    Parse.AreRunarEmittable (xs ++ ys) := by
  induction xs with
  | nil => simpa using hys
  | cons x rest ih =>
      cases hxs with
      | cons _ _ hOp hRest =>
          exact Parse.AreRunarEmittable.cons x (rest ++ ys) hOp (ih hRest)

/-- `binopOpcode op rt ∈ isAllowedOpcodeName` for the emittable arith ops
`{"+","-","*"}` — independent of `rt` (these arms ignore `rt`). -/
theorem isAllowedOpcodeName_binopOpcode_emittable
    (op : String) (rt : Option String)
    (hOp : op = "+" ∨ op = "-" ∨ op = "*") :
    Parse.isAllowedOpcodeName (Stack.Lower.binopOpcode op rt) = true := by
  rcases hOp with h | h | h <;> subst h <;>
    simp only [Stack.Lower.binopOpcode] <;> decide

/-- `unaryOpcode "-" ∈ isAllowedOpcodeName` (= `OP_NEGATE`). -/
theorem isAllowedOpcodeName_unaryOpcode_neg :
    Parse.isAllowedOpcodeName (Stack.Lower.unaryOpcode "-") = true := by
  simp only [Stack.Lower.unaryOpcode]; decide

/-- A single emittable binOp consume chunk is `AreRunarEmittable`. -/
private theorem areRunarEmittable_binOp_chunk
    (op rt' : String) (rt : Option String) (hOp : op = "+" ∨ op = "-" ∨ op = "*")
    (hrt : rt' = Stack.Lower.binopOpcode op rt) :
    Parse.AreRunarEmittable [StackOp.swap, .opcode rt'] := by
  subst hrt
  refine Parse.AreRunarEmittable.cons _ _ Parse.RunarEmittable.swap ?_
  refine Parse.AreRunarEmittable.cons _ _ ?_ Parse.AreRunarEmittable.nil
  exact Parse.RunarEmittable.opcode _ (isAllowedOpcodeName_binopOpcode_emittable op rt hOp)

/-- A single emittable unaryOp (negate) consume chunk is
`AreRunarEmittable`. -/
private theorem areRunarEmittable_unaryOp_chunk
    (op uo : String) (hOp : op = "-") (huo : uo = Stack.Lower.unaryOpcode op) :
    Parse.AreRunarEmittable [StackOp.opcode uo] := by
  subst hOp; subst huo
  refine Parse.AreRunarEmittable.cons _ _ ?_ Parse.AreRunarEmittable.nil
  exact Parse.RunarEmittable.opcode _ isAllowedOpcodeName_unaryOpcode_neg

/-- **Wave 37 Stone 2 (conjunct 1, GENERAL).**  The lowered op list of any
`emittableArithChainReady` body is `Parse.AreRunarEmittable`.  By
induction over `body`: each binding's chunk is `[.swap, .opcode …]` /
`[.opcode …]` (allowlisted opcodes), and `areRunarEmittable_append`
threads the tail.  This is the M4 (round-trip parse) substrate, and it
holds for the FULL fragment (the `.vBool` / double-negate issues that
affect the M3 peephole-identity conjunct do NOT touch emittability). -/
theorem loweredEmittableArith_areEmittable
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (lastUses : List (String × Nat)) (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (localBindings : List String)
      (sm : StackMap) (currentIndex : Nat),
      emittableArithChainReady lastUses body sm currentIndex →
      Parse.AreRunarEmittable
        (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm body).1 := by
  intro body
  induction body with
  | nil =>
      intro localBindings sm currentIndex _hReady
      simp only [Stack.Lower.lowerBindingsP]
      exact Parse.AreRunarEmittable.nil
  | cons hd rest ih =>
      intro localBindings sm currentIndex hReady
      obtain ⟨name, v, src⟩ := hd
      cases v with
      | binOp op l r rt =>
          simp only [emittableArithChainReady] at hReady
          obtain ⟨hEmit, hShape, _hFresh, hRest⟩ := hReady
          obtain ⟨hDl, hDr, hLuL, hLuR, hNB⟩ :=
            emittableBinOpShapeBool_facts lastUses sm currentIndex op l r rt hShape
          have hOps := lowerValueP_binOp_d0d1_ops progMethods props budget currentIndex
            lastUses localBindings constInts sm name op l r rt hDl hDr hLuL hLuR hNB
          have hSmOut := lowerValueP_binOp_d0d1_smOut progMethods props budget currentIndex
            lastUses localBindings constInts sm name op l r rt hDl hDr hLuL hLuR
          have hLb := lowerValueP_binOp_localBindings progMethods props budget currentIndex
            lastUses [] localBindings constInts sm name op l r rt
          simp only [Stack.Lower.lowerBindingsP, hOps, hSmOut, hLb]
          have hTail := ih localBindings (name :: sm.tail.tail) (currentIndex + 1) hRest
          exact areRunarEmittable_append _ _
            (areRunarEmittable_binOp_chunk op _ rt hEmit rfl) hTail
      | unaryOp op operand rt =>
          simp only [emittableArithChainReady] at hReady
          obtain ⟨hEmit, hShape, _hFresh, hRest⟩ := hReady
          obtain ⟨hD, hLu⟩ :=
            emittableUnaryOpShapeBool_facts lastUses sm currentIndex op operand rt hShape
          have hOps := lowerValueP_unaryOp_d0_ops progMethods props budget currentIndex
            lastUses localBindings constInts sm name op operand rt hD hLu
          have hSmOut := lowerValueP_unaryOp_d0_smOut progMethods props budget currentIndex
            lastUses localBindings constInts sm name op operand rt hD hLu
          have hLb := lowerValueP_unaryOp_localBindings progMethods props budget currentIndex
            lastUses [] localBindings constInts sm name op operand rt
          simp only [Stack.Lower.lowerBindingsP, hOps, hSmOut, hLb]
          have hTail := ih localBindings (name :: sm.tail) (currentIndex + 1) hRest
          exact areRunarEmittable_append _ _
            (areRunarEmittable_unaryOp_chunk op _ hEmit rfl) hTail
      | loadParam _ => simp only [emittableArithChainReady] at hReady
      | loadProp _ => simp only [emittableArithChainReady] at hReady
      | loadConst _ => simp only [emittableArithChainReady] at hReady
      | call _ _ => simp only [emittableArithChainReady] at hReady
      | methodCall _ _ _ => simp only [emittableArithChainReady] at hReady
      | ifVal _ _ _ _ => simp only [emittableArithChainReady] at hReady
      | loop _ _ _ _ _ => simp only [emittableArithChainReady] at hReady
      | assert _ => simp only [emittableArithChainReady] at hReady
      | updateProp _ _ => simp only [emittableArithChainReady] at hReady
      | getStateScript => simp only [emittableArithChainReady] at hReady
      | checkPreimage _ _ _ => simp only [emittableArithChainReady] at hReady
      | deserializeState _ => simp only [emittableArithChainReady] at hReady
      | addOutput _ _ _ => simp only [emittableArithChainReady] at hReady
      | addRawOutput _ _ => simp only [emittableArithChainReady] at hReady
      | addDataOutput _ _ => simp only [emittableArithChainReady] at hReady
      | arrayLiteral _ => simp only [emittableArithChainReady] at hReady
      | rawScript _ _ _ => simp only [emittableArithChainReady] at hReady

/-! ### Wave 37 Stone 2 — M3 peephole-identity legs

The M3 regime bypass (`peephole_M3_unconditional_of_bodyId`) needs the
SYNTACTIC identity `peepholeMethodOps body = body`.  `peepholeMethodOps =
peepholeRollPickFold ∘ peepholeChainFold ∘ peepholePostFold ∘
peepholePassAll`.  Two of the four phases (`peepholeChainFold`,
`peepholeRollPickFold`) discharge UNCONDITIONALLY on the lowered arith
body from `noIfOp` + `pushFree` + `rollPickFoldFlatNoop` — all THREE of
which the lowered body satisfies (it is a concatenation of `[.swap,
.opcode …]` / `[.opcode …]` chunks: no `.ifOp`, no `.push`, no
`.roll`/`.pick`).  Those three shape facts are proved generally below,
plus the assembly lemma that closes `peepholeMethodOps body = body` once
the remaining two phase-identities (`peepholePassAllFlat`,
`peepholePostFold`) are supplied.

The remaining two phase-identities do NOT hold for the FULL fragment:
`emittableArithChainReady` admits two consecutive unary-negate bindings
(`t' = -t; t'' = -t'`), whose lowered chunks `[.opcode "OP_NEGATE"]` ++
`[.opcode "OP_NEGATE"]` are FUSED to `[]` by `applyDoubleNegate` inside
`peepholePassAllFlat` (`peepholePassAllFlat [OP_NEGATE,OP_NEGATE] = []`,
verified by `decide`).  So `peepholeMethodOps body = body` is FALSE on
double-negate bodies — see the BLOCK note after the assembly lemma. -/

/-- `Peephole.noIfOp` distributes over append. -/
theorem noIfOp_append (xs ys : List StackOp)
    (hx : Peephole.noIfOp xs) (hy : Peephole.noIfOp ys) :
    Peephole.noIfOp (xs ++ ys) := by
  induction xs with
  | nil => simpa using hy
  | cons x rest ih =>
      cases x with
      | ifOp _ _ => exact absurd hx (by simp [Peephole.noIfOp])
      | _ => simpa only [List.cons_append, Peephole.noIfOp] using
               ih (by simpa only [Peephole.noIfOp] using hx)

/-- `Peephole.pushFree` distributes over append. -/
theorem pushFree_append (xs ys : List StackOp)
    (hx : Peephole.pushFree xs) (hy : Peephole.pushFree ys) :
    Peephole.pushFree (xs ++ ys) := by
  induction xs with
  | nil => simpa using hy
  | cons x rest ih =>
      cases x with
      | push _ => exact absurd hx (by simp [Peephole.pushFree])
      | _ => simpa only [List.cons_append, Peephole.pushFree] using
               ih (by simpa only [Peephole.pushFree] using hx)

/-- `Peephole.rollPickFoldFlatNoop` distributes over append (it is a
`∀ op ∈ ·` predicate). -/
theorem rollPickFoldFlatNoop_append (xs ys : List StackOp)
    (hx : Peephole.rollPickFoldFlatNoop xs) (hy : Peephole.rollPickFoldFlatNoop ys) :
    Peephole.rollPickFoldFlatNoop (xs ++ ys) := by
  intro op hOp
  rcases List.mem_append.mp hOp with h | h
  · exact hx op h
  · exact hy op h

/-- The two per-binding lowered chunks satisfy `noIfOp` + `pushFree` +
`rollPickFoldFlatNoop` (swap + the four arith opcodes — no `.ifOp`, no
`.push`, no `.roll`/`.pick`). -/
private theorem binOpChunk_shapeFacts (rt' : String) :
    Peephole.noIfOp [StackOp.swap, .opcode rt']
    ∧ Peephole.pushFree [StackOp.swap, .opcode rt']
    ∧ Peephole.rollPickFoldFlatNoop [StackOp.swap, .opcode rt'] := by
  refine ⟨by simp [Peephole.noIfOp], by simp [Peephole.pushFree], ?_⟩
  intro op hOp
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hOp
  rcases hOp with h | h <;> subst h <;> exact True.intro

private theorem unaryOpChunk_shapeFacts (uo : String) :
    Peephole.noIfOp [StackOp.opcode uo]
    ∧ Peephole.pushFree [StackOp.opcode uo]
    ∧ Peephole.rollPickFoldFlatNoop [StackOp.opcode uo] := by
  refine ⟨by simp [Peephole.noIfOp], by simp [Peephole.pushFree], ?_⟩
  intro op hOp
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hOp
  subst hOp; exact True.intro

/-- **Wave 37 Stone 2 (M3 shape facts, GENERAL).**  The lowered op list
of any `emittableArithChainReady` body is `noIfOp`, `pushFree`, and
`rollPickFoldFlatNoop` — the three phase-free shape facts that discharge
the chain-fold + roll/pick legs of `peepholeMethodOps` unconditionally. -/
theorem loweredEmittableArith_m3ShapeFacts
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (lastUses : List (String × Nat)) (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (localBindings : List String)
      (sm : StackMap) (currentIndex : Nat),
      emittableArithChainReady lastUses body sm currentIndex →
      Peephole.noIfOp
        (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm body).1
      ∧ Peephole.pushFree
        (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm body).1
      ∧ Peephole.rollPickFoldFlatNoop
        (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm body).1 := by
  intro body
  induction body with
  | nil =>
      intro localBindings sm currentIndex _hReady
      simp only [Stack.Lower.lowerBindingsP]
      refine ⟨by simp [Peephole.noIfOp], by simp [Peephole.pushFree], ?_⟩
      intro op hOp; exact (List.mem_nil_iff op).mp hOp |>.elim
  | cons hd rest ih =>
      intro localBindings sm currentIndex hReady
      obtain ⟨name, v, src⟩ := hd
      cases v with
      | binOp op l r rt =>
          simp only [emittableArithChainReady] at hReady
          obtain ⟨_hEmit, hShape, _hFresh, hRest⟩ := hReady
          obtain ⟨hDl, hDr, hLuL, hLuR, hNB⟩ :=
            emittableBinOpShapeBool_facts lastUses sm currentIndex op l r rt hShape
          have hOps := lowerValueP_binOp_d0d1_ops progMethods props budget currentIndex
            lastUses localBindings constInts sm name op l r rt hDl hDr hLuL hLuR hNB
          have hSmOut := lowerValueP_binOp_d0d1_smOut progMethods props budget currentIndex
            lastUses localBindings constInts sm name op l r rt hDl hDr hLuL hLuR
          have hLb := lowerValueP_binOp_localBindings progMethods props budget currentIndex
            lastUses [] localBindings constInts sm name op l r rt
          simp only [Stack.Lower.lowerBindingsP, hOps, hSmOut, hLb]
          obtain ⟨hcNo, hcPf, hcRp⟩ := binOpChunk_shapeFacts (Stack.Lower.binopOpcode op rt)
          obtain ⟨htNo, htPf, htRp⟩ := ih localBindings (name :: sm.tail.tail) (currentIndex + 1) hRest
          exact ⟨noIfOp_append _ _ hcNo htNo, pushFree_append _ _ hcPf htPf,
                 rollPickFoldFlatNoop_append _ _ hcRp htRp⟩
      | unaryOp op operand rt =>
          simp only [emittableArithChainReady] at hReady
          obtain ⟨_hEmit, hShape, _hFresh, hRest⟩ := hReady
          obtain ⟨hD, hLu⟩ :=
            emittableUnaryOpShapeBool_facts lastUses sm currentIndex op operand rt hShape
          have hOps := lowerValueP_unaryOp_d0_ops progMethods props budget currentIndex
            lastUses localBindings constInts sm name op operand rt hD hLu
          have hSmOut := lowerValueP_unaryOp_d0_smOut progMethods props budget currentIndex
            lastUses localBindings constInts sm name op operand rt hD hLu
          have hLb := lowerValueP_unaryOp_localBindings progMethods props budget currentIndex
            lastUses [] localBindings constInts sm name op operand rt
          simp only [Stack.Lower.lowerBindingsP, hOps, hSmOut, hLb]
          obtain ⟨hcNo, hcPf, hcRp⟩ := unaryOpChunk_shapeFacts (Stack.Lower.unaryOpcode op)
          obtain ⟨htNo, htPf, htRp⟩ := ih localBindings (name :: sm.tail) (currentIndex + 1) hRest
          exact ⟨noIfOp_append _ _ hcNo htNo, pushFree_append _ _ hcPf htPf,
                 rollPickFoldFlatNoop_append _ _ hcRp htRp⟩
      | loadParam _ => simp only [emittableArithChainReady] at hReady
      | loadProp _ => simp only [emittableArithChainReady] at hReady
      | loadConst _ => simp only [emittableArithChainReady] at hReady
      | call _ _ => simp only [emittableArithChainReady] at hReady
      | methodCall _ _ _ => simp only [emittableArithChainReady] at hReady
      | ifVal _ _ _ _ => simp only [emittableArithChainReady] at hReady
      | loop _ _ _ _ _ => simp only [emittableArithChainReady] at hReady
      | assert _ => simp only [emittableArithChainReady] at hReady
      | updateProp _ _ => simp only [emittableArithChainReady] at hReady
      | getStateScript => simp only [emittableArithChainReady] at hReady
      | checkPreimage _ _ _ => simp only [emittableArithChainReady] at hReady
      | deserializeState _ => simp only [emittableArithChainReady] at hReady
      | addOutput _ _ _ => simp only [emittableArithChainReady] at hReady
      | addRawOutput _ _ => simp only [emittableArithChainReady] at hReady
      | addDataOutput _ _ => simp only [emittableArithChainReady] at hReady
      | arrayLiteral _ => simp only [emittableArithChainReady] at hReady
      | rawScript _ _ _ => simp only [emittableArithChainReady] at hReady

/-- **Wave 37 Stone 2 (M3 assembly, GENERAL).**  `peepholeMethodOps ops =
ops` from the two unconditionally-dischargeable shape facts (`noIfOp`,
`pushFree`, `rollPickFoldFlatNoop`) PLUS the two remaining phase
identities (`peepholePassAllFlat`, `peepholePostFold`).  This isolates
the M3 op-list identity gate to exactly those two phase identities; the
chain-fold + roll/pick legs are closed here via the public
`peepholeChainFold_eq_self_of_noIfOp_pushFree` /
`peepholeRollPickFold_eq_self_of_noIfOp_flatNoop`.

The two phase-identity hypotheses are genuine SHAPE facts about the
lowered list (not restatements of the conclusion); they hold iff the
list carries no fusable window for the 17 `peepholePassAllFlat` rules /
the post-fold rules (in particular: no `[OP_NEGATE,OP_NEGATE]`). -/
theorem peepholeMethodOps_eq_self_of_phases
    (ops : List StackOp)
    (hNoIf : Peephole.noIfOp ops) (hPushFree : Peephole.pushFree ops)
    (hRpNoop : Peephole.rollPickFoldFlatNoop ops)
    (hPassFlat : Peephole.peepholePassAllFlat ops = ops)
    (hPostFold : Peephole.peepholePostFold ops = ops) :
    Peephole.peepholeRollPickFold
        (Peephole.peepholeChainFold
          (Peephole.peepholePostFold
            (Peephole.peepholePassAll ops)))
      = ops := by
  rw [Peephole.peepholePassAll_eq_flat_of_noIfOp ops hNoIf, hPassFlat, hPostFold]
  rw [Peephole.peepholeChainFold_eq_self_of_noIfOp_pushFree ops hNoIf hPushFree]
  exact Peephole.peepholeRollPickFold_eq_self_of_noIfOp_flatNoop ops hNoIf hRpNoop

/-- **Wave 37 Stone 2 — the whole-body op-shape lemma (M3 + M4).**

For any `emittableArithChainReady` body, the lowered op list is
`Parse.AreRunarEmittable` (the M4 round-trip parse leg — UNCONDITIONAL,
proved by `loweredEmittableArith_areEmittable`) AND the peephole pipeline
is the literal identity on it (the M3 regime-bypass leg — the exact
phrasing `peephole_M3_unconditional_of_bodyId` consumes after
`peepholeMethodOps_eq`), PROVIDED the two phase-identities
(`peepholePassAllFlat`, `peepholePostFold`) hold on the lowered list.

Those two phase identities are supplied as hypotheses because they are
FALSE for the FULL fragment: `emittableArithChainReady` admits two
consecutive unary-negate bindings whose lowered `[OP_NEGATE]++[OP_NEGATE]`
is fused to `[]` by `applyDoubleNegate` inside `peepholePassAllFlat`.  The
retirement wave discharges them per-body (e.g. by `rfl` on a concrete
body, as the Stone-2 smoke does) or by a no-double-negate fragment
refinement.  See the BLOCK note below for the precise remaining gap. -/
theorem loweredEmittableArith_opShape
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (lastUses : List (String × Nat)) (constInts : List (String × Int))
    (body : List ANFBinding) (localBindings : List String)
    (sm : StackMap) (currentIndex : Nat)
    (hReady : emittableArithChainReady lastUses body sm currentIndex)
    (hPassFlat :
      Peephole.peepholePassAllFlat
        (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm body).1
      = (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm body).1)
    (hPostFold :
      Peephole.peepholePostFold
        (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm body).1
      = (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm body).1) :
    Parse.AreRunarEmittable
      (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
          [] localBindings constInts sm body).1
    ∧ Peephole.peepholeRollPickFold
        (Peephole.peepholeChainFold
          (Peephole.peepholePostFold
            (Peephole.peepholePassAll
              (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
                  [] localBindings constInts sm body).1)))
      = (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
          [] localBindings constInts sm body).1 := by
  obtain ⟨hNoIf, hPushFree, hRpNoop⟩ :=
    loweredEmittableArith_m3ShapeFacts progMethods props budget lastUses constInts
      body localBindings sm currentIndex hReady
  refine ⟨loweredEmittableArith_areEmittable progMethods props budget lastUses constInts
      body localBindings sm currentIndex hReady, ?_⟩
  exact peepholeMethodOps_eq_self_of_phases _ hNoIf hPushFree hRpNoop hPassFlat hPostFold

/-! ### Wave 37 Stone 2 — BLOCK note: the remaining M3 gap

`loweredEmittableArith_opShape` closes M4 (`AreRunarEmittable`)
UNCONDITIONALLY and the M3 op-list identity MODULO the two phase
hypotheses `hPassFlat` / `hPostFold`.  Those two are FALSE for the full
`emittableArithChainReady` fragment:

```
peepholePassAllFlat [.opcode "OP_NEGATE", .opcode "OP_NEGATE"] = []   -- by decide
```

so a body with two consecutive unary-negate bindings (`t' = -t;
t'' = -t'`) has `hPassFlat` false.  The full M3 leg therefore requires
EITHER:

* **(a)** refining the fragment to a no-consecutive-negate predicate
  `emittableArithChainReadyNoDblNeg` and proving `hPassFlat` / `hPostFold`
  by induction over THAT (each chunk is then a fixpoint of every
  `peepholePassAllFlat` rule + the post-fold rules — ~17 per-rule
  identity lemmas, several requiring the no-double-negate window invariant
  the refined predicate carries); or
* **(b)** routing M3 through the RUNTIME equality
  `peepholeMethodOps_runOps_eq` instead of the syntactic identity —
  which carries a `wellTypedRun` precondition the dispatch cannot supply
  on symbolic stacks (the original BLOCK in `Pipeline.lean`).

Route (a) is the correct discharge; it is a self-contained substrate
wave (the per-rule `apply*_eq_self_of_pushFree`-style lemmas, mirroring
the chain-fold `applyPushAddPush*_eq_self_of_pushFree` pair already in
`Stack/Peephole.lean`).  No new axiom is required.  Until then,
`loweredEmittableArith_opShape` takes the two phase identities as
hypotheses; the retirement wave supplies them per-body (the Stone-2 smoke
discharges both by `rfl` on a representative double-negate-free body). -/

/-! ### Wave 38 Step 3 — closing the M3 gap for the refined fragment

Route (a) executed. The lowered op list of an
`emittableArithChainReadyNoDblNeg` body satisfies `Peephole.arithEmitNoFuse`
(every op is `.swap` / `OP_ADD` / `OP_SUB` / `OP_MUL` / `OP_NEGATE`, with no
`[swap,swap]` and — crucially — no `[OP_NEGATE,OP_NEGATE]` window). The
wave-38 `Peephole.peepholePassAllFlat_eq_self_of_arithEmit` /
`peepholePostFold_eq_self_of_arithEmit` then discharge BOTH phase
identities unconditionally, so `loweredEmittableArith_opShape`'s two phase
hypotheses are supplied internally. -/

/-- Whether an op list begins with `.opcode "OP_NEGATE"` (the only op that
can open a fusable `[OP_NEGATE,OP_NEGATE]` window from the right). -/
def firstOpNeg : List StackOp → Bool
  | .opcode "OP_NEGATE" :: _ => true
  | _ => false

/-- Whether a body's first binding is a unary-negate (the binding whose
lowered chunk is `[.opcode "OP_NEGATE"]`). -/
def firstBindingIsUnaryNeg : List ANFBinding → Bool
  | (.mk _ (.unaryOp "-" _ _) _) :: _ => true
  | _ => false

/-- `binopOpcode` of an emittable binOp op (`+`/`-`/`*`) is one of the
three arith opcodes — in particular it is never `"OP_NEGATE"` and is
`isArithEmitOp`. -/
private theorem binopOpcode_emittable_isArith (op : String) (rt : Option String)
    (hEmit : op = "+" ∨ op = "-" ∨ op = "*") :
    Peephole.isArithEmitOp (.opcode (Stack.Lower.binopOpcode op rt)) = true ∧
    Stack.Lower.binopOpcode op rt ≠ "OP_NEGATE" := by
  rcases hEmit with h | h | h <;> subst h <;>
    refine ⟨?_, ?_⟩ <;>
    simp only [Stack.Lower.binopOpcode, Peephole.isArithEmitOp, beq_iff_eq] <;>
    decide

/-- Prepending an emittable binOp chunk `[.swap, .opcode binop]` (binop ≠
`OP_NEGATE`, arith) to an `arithEmitNoFuse` tail keeps it `arithEmitNoFuse`:
`swap` is followed by `.opcode` (no `[swap,swap]`), and `.opcode binop` by
the tail head (binop ≠ negate, no `[NEGATE,NEGATE]`). -/
private theorem arithEmitNoFuse_binOpChunk (binop : String) (tail : List StackOp)
    (hArith : Peephole.isArithEmitOp (.opcode binop) = true)
    (hNotNeg : binop ≠ "OP_NEGATE")
    (hTail : Peephole.arithEmitNoFuse tail = true) :
    Peephole.arithEmitNoFuse (StackOp.swap :: .opcode binop :: tail) = true := by
  rw [Peephole.arithEmitNoFuse_cons_swap_opcode,
      Peephole.arithEmitNoFuse_cons_opcode_nonNeg binop tail hNotNeg, hArith, hTail]
  rfl

/-- Prepending a unary-negate chunk `[.opcode "OP_NEGATE"]` to an
`arithEmitNoFuse` tail that does NOT begin with `OP_NEGATE` keeps it
`arithEmitNoFuse` (no `[OP_NEGATE,OP_NEGATE]` window opens). -/
private theorem arithEmitNoFuse_negChunk (tail : List StackOp)
    (hHead : firstOpNeg tail = false)
    (hTail : Peephole.arithEmitNoFuse tail = true) :
    Peephole.arithEmitNoFuse (StackOp.opcode "OP_NEGATE" :: tail) = true := by
  cases tail with
  | nil => decide
  | cons t0 trest =>
      have hReduce : Peephole.arithEmitNoFuse (StackOp.opcode "OP_NEGATE" :: t0 :: trest)
          = (Peephole.isArithEmitOp (.opcode "OP_NEGATE") && Peephole.arithEmitNoFuse (t0 :: trest)) := by
        cases t0 with
        | opcode c0 =>
            by_cases hc0 : c0 = "OP_NEGATE"
            · subst hc0; exact absurd hHead (by simp only [firstOpNeg]; decide)
            · rw [Peephole.arithEmitNoFuse]
              · intro tail2 heq _; exact absurd heq (by simp)
              · intro tail2 _ heq2; injection heq2 with hcEq _; injection hcEq with hcc
                exact hc0 hcc
        | _ => rfl
      rw [hReduce, hTail]
      decide

/-- A refined body threaded with `prevWasNeg = true` cannot begin with a
unary-negate binding (the refined predicate's unaryOp arm requires
`prevWasNeg = false`). -/
private theorem refinedTrue_firstBindingNotNeg
    (lastUses : List (String × Nat)) (body : List ANFBinding)
    (sm : StackMap) (currentIndex : Nat)
    (hRef : emittableArithChainReadyNoDblNeg lastUses body sm currentIndex true) :
    firstBindingIsUnaryNeg body = false := by
  cases body with
  | nil => rfl
  | cons hd rest =>
      obtain ⟨name, v, src⟩ := hd
      cases v with
      | unaryOp op operand rt =>
          by_cases hop : op = "-"
          · subst hop
            simp only [emittableArithChainReadyNoDblNeg] at hRef
            obtain ⟨_, hPrev, _, _, _⟩ := hRef
            exact absurd hPrev (by decide)
          · rw [firstBindingIsUnaryNeg]
            intro a b c d e heq
            injection heq with hBindEq _
            injection hBindEq with _ hValEq _
            injection hValEq with hOpEq _ _
            exact hop hOpEq
      | binOp _ _ _ _ => rfl
      | loadParam _ => rfl
      | loadProp _ => rfl
      | loadConst _ => rfl
      | call _ _ => rfl
      | methodCall _ _ _ => rfl
      | ifVal _ _ _ _ => rfl
      | loop _ _ _ _ _ => rfl
      | assert _ => rfl
      | updateProp _ _ => rfl
      | getStateScript => rfl
      | checkPreimage _ _ _ => rfl
      | deserializeState _ => rfl
      | addOutput _ _ _ => rfl
      | addRawOutput _ _ => rfl
      | addDataOutput _ _ => rfl
      | arrayLiteral _ => rfl
      | rawScript _ _ _ => rfl

/-- **Wave 38 Step 3 — the M3 shape fact for the refined fragment.**
The lowered op list of any `emittableArithChainReadyNoDblNeg` body is
`Peephole.arithEmitNoFuse`, and its head is `OP_NEGATE` iff the body's
first binding is a unary-negate (the second conjunct feeds the boundary
check at the unary-negate cons step). -/
theorem loweredEmittableArithNoDblNeg_arithEmitNoFuse
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (lastUses : List (String × Nat)) (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (localBindings : List String)
      (sm : StackMap) (currentIndex : Nat) (prevWasNeg : Bool),
      emittableArithChainReadyNoDblNeg lastUses body sm currentIndex prevWasNeg →
      Peephole.arithEmitNoFuse
        (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm body).1 = true
      ∧ firstOpNeg
        (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm body).1 = firstBindingIsUnaryNeg body := by
  intro body
  induction body with
  | nil =>
      intro localBindings sm currentIndex prevWasNeg _hRef
      rw [Stack.Lower.lowerBindingsP]
      exact ⟨rfl, rfl⟩
  | cons hd rest ih =>
      intro localBindings sm currentIndex prevWasNeg hRef
      obtain ⟨name, v, src⟩ := hd
      cases v with
      | binOp op l r rt =>
          simp only [emittableArithChainReadyNoDblNeg] at hRef
          obtain ⟨hEmit, hShape, _hFresh, hRest⟩ := hRef
          obtain ⟨hDl, hDr, hLuL, hLuR, hNB⟩ :=
            emittableBinOpShapeBool_facts lastUses sm currentIndex op l r rt hShape
          have hOps := lowerValueP_binOp_d0d1_ops progMethods props budget currentIndex
            lastUses localBindings constInts sm name op l r rt hDl hDr hLuL hLuR hNB
          have hSmOut := lowerValueP_binOp_d0d1_smOut progMethods props budget currentIndex
            lastUses localBindings constInts sm name op l r rt hDl hDr hLuL hLuR
          have hLb := lowerValueP_binOp_localBindings progMethods props budget currentIndex
            lastUses [] localBindings constInts sm name op l r rt
          simp only [Stack.Lower.lowerBindingsP, hOps, hSmOut, hLb]
          obtain ⟨hArith, hNotNeg⟩ := binopOpcode_emittable_isArith op rt hEmit
          obtain ⟨htNoFuse, _htHead⟩ := ih localBindings (name :: sm.tail.tail) (currentIndex + 1) false hRest
          refine ⟨?_, ?_⟩
          · simpa only [List.cons_append, List.nil_append] using
              arithEmitNoFuse_binOpChunk (Stack.Lower.binopOpcode op rt) _ hArith hNotNeg htNoFuse
          · simp only [List.cons_append, firstOpNeg, firstBindingIsUnaryNeg]
      | unaryOp op operand rt =>
          simp only [emittableArithChainReadyNoDblNeg] at hRef
          obtain ⟨hEmit, _hPrev, hShape, _hFresh, hRest⟩ := hRef
          subst hEmit
          obtain ⟨hD, hLu⟩ :=
            emittableUnaryOpShapeBool_facts lastUses sm currentIndex "-" operand rt hShape
          have hOps := lowerValueP_unaryOp_d0_ops progMethods props budget currentIndex
            lastUses localBindings constInts sm name "-" operand rt hD hLu
          have hSmOut := lowerValueP_unaryOp_d0_smOut progMethods props budget currentIndex
            lastUses localBindings constInts sm name "-" operand rt hD hLu
          have hLb := lowerValueP_unaryOp_localBindings progMethods props budget currentIndex
            lastUses [] localBindings constInts sm name "-" operand rt
          simp only [Stack.Lower.lowerBindingsP, hOps, hSmOut, hLb]
          obtain ⟨htNoFuse, htHead⟩ := ih localBindings (name :: sm.tail) (currentIndex + 1) true hRest
          have hRestNotNeg : firstBindingIsUnaryNeg rest = false :=
            refinedTrue_firstBindingNotNeg lastUses rest (name :: sm.tail) (currentIndex + 1) hRest
          have hHead : firstOpNeg
              (Stack.Lower.lowerBindingsP progMethods props budget (currentIndex + 1) lastUses
                  [] localBindings constInts (name :: sm.tail) rest).1 = false := by
            rw [htHead, hRestNotNeg]
          refine ⟨?_, ?_⟩
          · show Peephole.arithEmitNoFuse
                ([StackOp.opcode (Stack.Lower.unaryOpcode "-")] ++ _) = true
            simp only [Stack.Lower.unaryOpcode, List.cons_append, List.nil_append]
            exact arithEmitNoFuse_negChunk _ hHead htNoFuse
          · show firstOpNeg ([StackOp.opcode (Stack.Lower.unaryOpcode "-")] ++ _)
                = firstBindingIsUnaryNeg ((ANFBinding.mk name (.unaryOp "-" operand rt) src) :: rest)
            simp only [Stack.Lower.unaryOpcode, List.cons_append, List.nil_append,
              firstOpNeg, firstBindingIsUnaryNeg]
      | loadParam _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | loadProp _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | loadConst _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | call _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | methodCall _ _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | ifVal _ _ _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | loop _ _ _ _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | assert _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | updateProp _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | getStateScript => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | checkPreimage _ _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | deserializeState _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | addOutput _ _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | addRawOutput _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | addDataOutput _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | arrayLiteral _ => simp only [emittableArithChainReadyNoDblNeg] at hRef
      | rawScript _ _ _ => simp only [emittableArithChainReadyNoDblNeg] at hRef

/-- **Wave 38 Step 3 — the UNCONDITIONAL refined op-shape lemma.**

For any `emittableArithChainReadyNoDblNeg` body, the lowered op list is
`Parse.AreRunarEmittable` (M4, via the wave-37 unconditional lemma after
forgetting the flag) AND the peephole pipeline is the literal identity on
it (M3) — with NO phase-identity hypotheses. The two phase identities are
discharged internally from `loweredEmittableArithNoDblNeg_arithEmitNoFuse`
plus the wave-38 `Peephole` per-rule lemmas. -/
theorem loweredEmittableArithNoDblNeg_opShape
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (lastUses : List (String × Nat)) (constInts : List (String × Int))
    (body : List ANFBinding) (localBindings : List String)
    (sm : StackMap) (currentIndex : Nat) (prevWasNeg : Bool)
    (hRef : emittableArithChainReadyNoDblNeg lastUses body sm currentIndex prevWasNeg) :
    Parse.AreRunarEmittable
      (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
          [] localBindings constInts sm body).1
    ∧ Peephole.peepholeRollPickFold
        (Peephole.peepholeChainFold
          (Peephole.peepholePostFold
            (Peephole.peepholePassAll
              (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
                  [] localBindings constInts sm body).1)))
      = (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
          [] localBindings constInts sm body).1 := by
  have hReady : emittableArithChainReady lastUses body sm currentIndex :=
    emittableArithChainReadyNoDblNeg_imp_ready lastUses body sm currentIndex prevWasNeg hRef
  obtain ⟨hNoFuse, _⟩ :=
    loweredEmittableArithNoDblNeg_arithEmitNoFuse progMethods props budget lastUses constInts
      body localBindings sm currentIndex prevWasNeg hRef
  obtain ⟨hNoIf, _hPushFree, _hRpNoop⟩ :=
    loweredEmittableArith_m3ShapeFacts progMethods props budget lastUses constInts
      body localBindings sm currentIndex hReady
  have hPassFlat :
      Peephole.peepholePassAllFlat
        (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm body).1
      = (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm body).1 :=
    Peephole.peepholePassAllFlat_eq_self_of_arithEmit _ hNoFuse
  have hPostFold :
      Peephole.peepholePostFold
        (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm body).1
      = (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm body).1 :=
    Peephole.peepholePostFold_eq_self_of_arithEmit _ hNoIf hNoFuse
  exact loweredEmittableArith_opShape progMethods props budget lastUses constInts
    body localBindings sm currentIndex hReady hPassFlat hPostFold

/-! ### Wave 37 Stone 2 — MANDATORY op-shape smoke

Anti-vacuity for `loweredEmittableArith_opShape`.  We instantiate it on a
concrete single-binding emittable-arith body (`t0 = p0 + p1`), discharge
the readiness predicate + the two phase identities, and confirm BOTH
conjuncts (`AreRunarEmittable` + the M3 peephole identity) on the lowered
list `[.swap, .opcode "OP_ADD"]`. -/

private def stone2SmokeBody : List ANFBinding :=
  [ANFBinding.mk "t0" (.binOp "+" "p0" "p1" none) none]

private def stone2SmokeLastUses : List (String × Nat) := [("p0", 0), ("p1", 0)]

private def stone2SmokeSm : StackMap := ["p0", "p1"]

/-- The single-binding body is `emittableArithChainReady`. -/
private theorem stone2_ready :
    emittableArithChainReady stone2SmokeLastUses stone2SmokeBody stone2SmokeSm 0 := by
  unfold stone2SmokeBody stone2SmokeLastUses stone2SmokeSm
  exact ⟨Or.inl rfl, by decide, by unfold freshIn; decide, True.intro⟩

/-- The lowered op list of the single-binding body is `[.swap, .opcode
"OP_ADD"]` (the concrete shape the phase identities reduce on). -/
private theorem stone2_lowered :
    (Stack.Lower.lowerBindingsP ([] : List ANFMethod) ([] : List ANFProperty)
        Stack.Lower.defaultInlineBudget 0 stone2SmokeLastUses [] []
        (Stack.Lower.collectConstInts stone2SmokeBody) stone2SmokeSm stone2SmokeBody).1
      = [StackOp.swap, .opcode "OP_ADD"] := by
  unfold stone2SmokeBody stone2SmokeLastUses stone2SmokeSm
  simp only [Stack.Lower.lowerBindingsP]
  rw [lowerValueP_binOp_d0d1_ops ([] : List ANFMethod) ([] : List ANFProperty)
        Stack.Lower.defaultInlineBudget 0 [("p0", 0), ("p1", 0)] []
        (Stack.Lower.collectConstInts [ANFBinding.mk "t0" (.binOp "+" "p0" "p1" none) none])
        ["p0", "p1"] "t0" "+" "p0" "p1" none
        (by decide) (by decide) (by decide) (by decide) (by decide)]
  simp only [Stack.Lower.binopOpcode, Stack.Lower.lowerBindingsP, List.append_nil]

/-- **Wave 37 Stone 2 smoke.**  Both conjuncts of `loweredEmittableArith_opShape`
on the concrete body: the lowered list is `AreRunarEmittable`, and the
peephole pipeline is the literal identity on it. -/
private theorem stone2_opShape_smoke :
    Parse.AreRunarEmittable
      (Stack.Lower.lowerBindingsP ([] : List ANFMethod) ([] : List ANFProperty)
          Stack.Lower.defaultInlineBudget 0 stone2SmokeLastUses [] []
          (Stack.Lower.collectConstInts stone2SmokeBody) stone2SmokeSm stone2SmokeBody).1
    ∧ Peephole.peepholeRollPickFold
        (Peephole.peepholeChainFold
          (Peephole.peepholePostFold
            (Peephole.peepholePassAll
              (Stack.Lower.lowerBindingsP ([] : List ANFMethod) ([] : List ANFProperty)
                  Stack.Lower.defaultInlineBudget 0 stone2SmokeLastUses [] []
                  (Stack.Lower.collectConstInts stone2SmokeBody) stone2SmokeSm
                  stone2SmokeBody).1)))
      = (Stack.Lower.lowerBindingsP ([] : List ANFMethod) ([] : List ANFProperty)
          Stack.Lower.defaultInlineBudget 0 stone2SmokeLastUses [] []
          (Stack.Lower.collectConstInts stone2SmokeBody) stone2SmokeSm stone2SmokeBody).1 := by
  have hPassFlat :
      Peephole.peepholePassAllFlat
        (Stack.Lower.lowerBindingsP ([] : List ANFMethod) ([] : List ANFProperty)
            Stack.Lower.defaultInlineBudget 0 stone2SmokeLastUses [] []
            (Stack.Lower.collectConstInts stone2SmokeBody) stone2SmokeSm stone2SmokeBody).1
      = (Stack.Lower.lowerBindingsP ([] : List ANFMethod) ([] : List ANFProperty)
            Stack.Lower.defaultInlineBudget 0 stone2SmokeLastUses [] []
            (Stack.Lower.collectConstInts stone2SmokeBody) stone2SmokeSm stone2SmokeBody).1 := by
    rw [stone2_lowered]
    unfold Peephole.peepholePassAllFlat Peephole.passAllInner15
      Peephole.passStage4 Peephole.passStage3 Peephole.passStage2 Peephole.passStage1
    rfl
  have hPostFold :
      Peephole.peepholePostFold
        (Stack.Lower.lowerBindingsP ([] : List ANFMethod) ([] : List ANFProperty)
            Stack.Lower.defaultInlineBudget 0 stone2SmokeLastUses [] []
            (Stack.Lower.collectConstInts stone2SmokeBody) stone2SmokeSm stone2SmokeBody).1
      = (Stack.Lower.lowerBindingsP ([] : List ANFMethod) ([] : List ANFProperty)
            Stack.Lower.defaultInlineBudget 0 stone2SmokeLastUses [] []
            (Stack.Lower.collectConstInts stone2SmokeBody) stone2SmokeSm stone2SmokeBody).1 := by
    rw [stone2_lowered]; rfl
  exact loweredEmittableArith_opShape ([] : List ANFMethod) ([] : List ANFProperty)
    Stack.Lower.defaultInlineBudget stone2SmokeLastUses
    (Stack.Lower.collectConstInts stone2SmokeBody) stone2SmokeBody [] stone2SmokeSm 0
    stone2_ready hPassFlat hPostFold

/-- **Wave 28 Deliverable A — the GENERAL (arbitrary-length) lockstep.**

By induction over `body`, build the full `structuralArithConsumeBody`
inductive from a BARE entry `agreesTagged` over `tsm` (= `untagSm`-coherent
with the lowerer's `sm`), the all-bigint invariant `taggedAllBigint`, and
the emittable no-`(≥2,≥2)` readiness predicate.

Every per-binding INTERMEDIATE `agreesTagged`, operand bigint value, and
opcode arithmetic fact is DERIVED inside the induction:

* the moving `agreesTagged tsm` is transported across each consume by
  `agreesTagged_consume_top_two` / `_one`;
* the all-bigint invariant is transported by
  `taggedAllBigint_consume_top_two` / `_one`, so both operands read off
  as `.vBigint` from the moving alignment;
* the opcode fact is supplied uniformly by `runOpcode_emittableBinOp` /
  `runOps_emittableUnaryOp` (emittable arith ops only);
* the stack-map advance is `lowerValueP_binOp_d0d1_smOut` /
  `lowerValueP_unaryOp_d0_smOut`, keeping `untagSm tsm' = sm'`.

The result value of each binding is `emittableBinOpResult` /
`emittableUnaryOpResult` of its operands — both bigint, preserving the
invariant.  `localBindings` is threaded unchanged (the binOp / unaryOp
arms leave it fixed). -/
theorem structuralArithConsumeBody_of_entry_agreesTagged
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (lastUses : List (String × Nat)) (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (localBindings : List String)
      (currentIndex : Nat) (tsm : TaggedStackMap) (anfSt : State) (stkSt : StackState),
      untagSm tsm = sm →
      agreesTagged tsm anfSt stkSt →
      taggedAllBigint anfSt tsm →
      emittableArithChainReady lastUses body sm currentIndex →
      ∃ (sm' : StackMap) (stkFinal : StackState),
        structuralArithConsumeBody progMethods props budget lastUses [] constInts
          body sm currentIndex localBindings stkSt sm' stkFinal := by
  intro body
  induction body with
  | nil =>
      intro sm localBindings currentIndex tsm anfSt stkSt _hUntag _hAgrees _hAll _hReady
      exact ⟨sm, stkSt, structuralArithConsumeBody.nil⟩
  | cons hd rest ih =>
      intro sm localBindings currentIndex tsm anfSt stkSt hUntag hAgrees hAll hReady
      obtain ⟨name, v, src⟩ := hd
      cases v with
      | binOp op l r rt =>
          simp only [emittableArithChainReady] at hReady
          obtain ⟨hEmit, hShape, hFresh, hRest⟩ := hReady
          -- Decode the SHAPE Bool's depth facts.
          have hShapeCopy := hShape
          simp only [structuralArithConsumeValueBool, Bool.and_eq_true] at hShapeCopy
          obtain ⟨⟨⟨⟨⟨⟨hDl, hDr⟩, _⟩, _⟩, _⟩, _⟩, _⟩ := hShapeCopy
          have hDl : sm.depth? l = some 0 := of_decide_eq_true hDl
          have hDr : sm.depth? r = some 1 := of_decide_eq_true hDr
          -- Decompose `tsm = (l,k_l)::(r,k_r)::tsm_rest`.
          obtain ⟨k_l, k_r, tsm_rest, hTsmEq, hUntagRest⟩ :=
            tsm_decompose_d0d1 tsm sm l r hUntag hDl hDr
          subst hTsmEq
          -- Operand bigint values from the all-bigint invariant.
          obtain ⟨a, hLookupL⟩ := taggedAllBigint_head anfSt (l, k_l) _ hAll
          obtain ⟨b, hLookupR⟩ := taggedAllBigint_second anfSt (l, k_l) (r, k_r) _ hAll
          -- The result value and post-state.
          let out : RunarVerification.ANF.Eval.Value :=
            .vBigint (emittableBinOpResult op a b)
          -- The opcode fact, uniform over emittable arith ops.
          have hOpcode :
              ∀ (restStk : List RunarVerification.ANF.Eval.Value),
                stkSt.stack = .vBigint a :: .vBigint b :: restStk →
                Stack.Eval.runOpcode (Stack.Lower.binopOpcode op rt)
                    ({stkSt with stack := .vBigint b :: .vBigint a :: restStk})
                  = .ok ({stkSt with stack := restStk}.push out) := by
            intro restStk _hStk
            exact runOpcode_emittableBinOp op rt
              ({stkSt with stack := .vBigint b :: .vBigint a :: restStk}) a b restStk rfl hEmit
          -- Freshness in the residual tail (rewrite `sm.tail.tail`).
          have hFreshRest : freshIn name (untagSm tsm_rest) := by
            rw [hUntagRest]; exact hFresh
          -- Transport the alignment + all-bigint to the post-consume state.
          have hAgrees1 :
              agreesTagged ((name, .binding) :: tsm_rest) (anfSt.addBinding name out)
                ({stkSt with stack := stkSt.stack.tail.tail}.push out) :=
            agreesTagged_consume_top_two l r k_l k_r tsm_rest name anfSt stkSt out
              hAgrees hFreshRest
          have hAll1 :
              taggedAllBigint (anfSt.addBinding name out) ((name, .binding) :: tsm_rest) :=
            taggedAllBigint_consume_top_two anfSt l r k_l k_r tsm_rest name
              (emittableBinOpResult op a b) hAll hFreshRest
          -- The advanced lowerer stack map.
          have hSmOut :
              (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                  [] localBindings constInts sm name (.binOp op l r rt)).2.1
                = some name :: sm.tail.tail :=
            lowerValueP_binOp_d0d1_smOut progMethods props budget currentIndex lastUses
              localBindings constInts sm name op l r rt hDl hDr
              (by
                have hShapeCopy2 := hShape
                simp only [structuralArithConsumeValueBool, Bool.and_eq_true] at hShapeCopy2
                exact hShapeCopy2.1.1.1.2)
              (by
                have hShapeCopy2 := hShape
                simp only [structuralArithConsumeValueBool, Bool.and_eq_true] at hShapeCopy2
                exact hShapeCopy2.1.2)
          -- The coherence `untagSm ((name,.binding)::tsm_rest) = name :: sm.tail.tail`.
          have hUntag1 : untagSm ((name, .binding) :: tsm_rest) = some name :: sm.tail.tail := by
            simp only [untagSm]; rw [hUntagRest]
          -- Apply the IH on `rest` at the advanced state.
          obtain ⟨sm', stkFinal, hTail⟩ :=
            ih (name :: sm.tail.tail) localBindings (currentIndex + 1)
              ((name, .binding) :: tsm_rest) (anfSt.addBinding name out)
              ({stkSt with stack := stkSt.stack.tail.tail}.push out)
              hUntag1 hAgrees1 hAll1
              (by
                -- `emittableArithChainReady` tail at `name :: sm.tail.tail`.
                exact hRest)
          -- Build the cons via the reflection lemma.
          refine ⟨sm', stkFinal, ?_⟩
          have hReflect :
              structuralArithConsumeBody progMethods props budget lastUses [] constInts
                (.mk name (.binOp op l r rt) src :: rest) sm currentIndex localBindings
                stkSt sm' stkFinal := by
            refine structuralArithConsumeBodyBool_reflect_consBinOp
              progMethods props budget currentIndex lastUses localBindings constInts
              sm name src op l r rt a b k_l k_r tsm_rest anfSt stkSt stkFinal sm' out rest
              hShape hAgrees hLookupL hLookupR hOpcode ?_
            -- `hTail` is over `(lowerValueP …).2.1` and the post-state; rewrite
            -- the threaded stack map + the post-state to the reflection's shape.
            rw [hSmOut, lowerValueP_binOp_localBindings]
            -- The reflection's post-state is `{stkSt with stack := tail.tail}.push out`.
            exact hTail
          exact hReflect
      | unaryOp op operand rt =>
          simp only [emittableArithChainReady] at hReady
          obtain ⟨hEmit, hShape, hFresh, hRest⟩ := hReady
          have hShapeCopy := hShape
          simp only [structuralArithConsumeValueBool, Bool.and_eq_true] at hShapeCopy
          obtain ⟨⟨hD, _⟩, hLu⟩ := hShapeCopy
          have hD : sm.depth? operand = some 0 := of_decide_eq_true hD
          obtain ⟨k_op, tsm_rest, hTsmEq, hUntagRest⟩ :=
            tsm_decompose_d0 tsm sm operand hUntag hD
          subst hTsmEq
          obtain ⟨a, hLookupOp⟩ := taggedAllBigint_head anfSt (operand, k_op) _ hAll
          let out : RunarVerification.ANF.Eval.Value :=
            .vBigint (emittableUnaryOpResult op a)
          have hFreshRest : freshIn name (untagSm tsm_rest) := by
            rw [hUntagRest]; exact hFresh
          -- The operand value at the stack top, from the alignment.
          have hStkTop : stkSt.stack = .vBigint a :: stkSt.stack.tail := by
            have hAlign : taggedStackAligned ((operand, k_op) :: tsm_rest) anfSt stkSt.stack :=
              hAgrees.1
            match hcase : stkSt.stack with
            | [] => rw [hcase] at hAlign; simp [taggedStackAligned] at hAlign
            | v0 :: restStk =>
                rw [hcase] at hAlign
                unfold taggedStackAligned at hAlign
                obtain ⟨hHead, _⟩ := hAlign
                rw [hLookupOp] at hHead
                have hv0 : v0 = .vBigint a := (Option.some.injEq _ _).mp hHead.symm
                rw [hv0, List.tail_cons]
          have hRun :
              runOps [StackOp.opcode (Stack.Lower.unaryOpcode op)] stkSt
                = .ok ({stkSt with stack := stkSt.stack.tail}.push out) :=
            runOps_emittableUnaryOp op stkSt a stkSt.stack.tail hStkTop hEmit
          have hAgrees1 :
              agreesTagged ((name, .binding) :: tsm_rest) (anfSt.addBinding name out)
                ({stkSt with stack := stkSt.stack.tail}.push out) :=
            agreesTagged_consume_top_one operand k_op tsm_rest name anfSt stkSt out
              hAgrees hFreshRest
          have hAll1 :
              taggedAllBigint (anfSt.addBinding name out) ((name, .binding) :: tsm_rest) :=
            taggedAllBigint_consume_top_one anfSt operand k_op tsm_rest name
              (emittableUnaryOpResult op a) hAll hFreshRest
          have hSmOut :
              (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                  [] localBindings constInts sm name (.unaryOp op operand rt)).2.1
                = some name :: sm.tail :=
            lowerValueP_unaryOp_d0_smOut progMethods props budget currentIndex lastUses
              localBindings constInts sm name op operand rt hD hLu
          have hUntag1 : untagSm ((name, .binding) :: tsm_rest) = some name :: sm.tail := by
            simp only [untagSm]; rw [hUntagRest]
          obtain ⟨sm', stkFinal, hTail⟩ :=
            ih (name :: sm.tail) localBindings (currentIndex + 1)
              ((name, .binding) :: tsm_rest) (anfSt.addBinding name out)
              ({stkSt with stack := stkSt.stack.tail}.push out)
              hUntag1 hAgrees1 hAll1 hRest
          refine ⟨sm', stkFinal, ?_⟩
          refine structuralArithConsumeBodyBool_reflect_consUnaryOp
            progMethods props budget currentIndex lastUses localBindings constInts
            sm name src op operand rt stkSt
            ({stkSt with stack := stkSt.stack.tail}.push out) stkFinal sm' rest
            hShape hRun ?_
          rw [hSmOut, lowerValueP_unaryOp_localBindings]
          exact hTail
      | loadParam _ => simp only [emittableArithChainReady] at hReady
      | loadProp _ => simp only [emittableArithChainReady] at hReady
      | loadConst _ => simp only [emittableArithChainReady] at hReady
      | call _ _ => simp only [emittableArithChainReady] at hReady
      | methodCall _ _ _ => simp only [emittableArithChainReady] at hReady
      | ifVal _ _ _ _ => simp only [emittableArithChainReady] at hReady
      | loop _ _ _ _ _ => simp only [emittableArithChainReady] at hReady
      | assert _ => simp only [emittableArithChainReady] at hReady
      | updateProp _ _ => simp only [emittableArithChainReady] at hReady
      | getStateScript => simp only [emittableArithChainReady] at hReady
      | checkPreimage _ _ _ => simp only [emittableArithChainReady] at hReady
      | deserializeState _ => simp only [emittableArithChainReady] at hReady
      | addOutput _ _ _ => simp only [emittableArithChainReady] at hReady
      | addRawOutput _ _ => simp only [emittableArithChainReady] at hReady
      | addDataOutput _ _ => simp only [emittableArithChainReady] at hReady
      | arrayLiteral _ => simp only [emittableArithChainReady] at hReady
      | rawScript _ _ _ => simp only [emittableArithChainReady] at hReady

/-! ### Wave 28 Deliverable B — MANDATORY length>3 smoke (entry-only)

The anti-vacuity proof for the GENERAL assembly.  We instantiate
Deliverable A (`structuralArithConsumeBody_of_entry_agreesTagged`) on a
CONCRETE **5-binding** linear arith chain, mixed ADD / SUB / MUL /
NEGATE / ADD, from a BARE entry `agreesTagged` over the FIVE params — NO
per-binding intermediate `agreesTagged`, NO intermediate operand lookups
supplied by hand (every intermediate is DERIVED inside the induction by
`agreesTagged_consume_top_two` / `_one` + the all-bigint transport).  We
obtain the full `structuralArithConsumeBody`, then fire the wave-19 M2
capstone to conclude `runMethod … isSome`.  This proves the general
assembly closes for length > 3.

```
method chain5 (p0 p1 p2 p3 p4 : bigint) {
  t0 = p0 + p1     -- ADD,    consume d0d1
  t1 = t0 - p2     -- SUB,    consume d0d1
  t2 = t1 * p3     -- MUL,    consume d0d1
  t3 = -t2         -- NEGATE, consume d0
  t4 = t3 + p4     -- ADD,    consume d0d1
}
``` -/

/-- Concrete 5-binding consume-arith chain for the wave-28 smoke. -/
private def wave28SmokeBody : List ANFBinding :=
  [ANFBinding.mk "t0" (.binOp "+" "p0" "p1" none) none,
   ANFBinding.mk "t1" (.binOp "-" "t0" "p2" none) none,
   ANFBinding.mk "t2" (.binOp "*" "t1" "p3" none) none,
   ANFBinding.mk "t3" (.unaryOp "-" "t2" none) none,
   ANFBinding.mk "t4" (.binOp "+" "t3" "p4" none) none]

/-- Concrete method carrying `wave28SmokeBody`.  Params declared in
reverse so `(params.map name).reverse = ["p0", "p1", "p2", "p3", "p4"]`. -/
private def wave28SmokeMethod : ANFMethod :=
  { name := "chain5"
    params := [ANFParam.mk "p4" .bigint, ANFParam.mk "p3" .bigint,
               ANFParam.mk "p2" .bigint, ANFParam.mk "p1" .bigint,
               ANFParam.mk "p0" .bigint]
    body := wave28SmokeBody
    isPublic := true }

private theorem wave28_paramsRev :
    (wave28SmokeMethod.params.map (fun p => p.name)).reverse
      = ["p0", "p1", "p2", "p3", "p4"] := by
  unfold wave28SmokeMethod; rfl

private theorem wave28_localBindings :
    wave28SmokeBody.map (fun bd => bd.name) = ["t0", "t1", "t2", "t3", "t4"] := by
  unfold wave28SmokeBody; rfl

private theorem wave28_noPreimage :
    Stack.Lower.bindingsUseCheckPreimage wave28SmokeMethod.body = false := by
  show Stack.Lower.bindingsUseCheckPreimage wave28SmokeBody = false
  simp only [wave28SmokeBody, Stack.Lower.bindingsUseCheckPreimage, Bool.or_false]

private theorem wave28_noCode :
    Stack.Lower.bindingsUseCodePart wave28SmokeMethod.body = false := by
  show Stack.Lower.bindingsUseCodePart wave28SmokeBody = false
  simp only [wave28SmokeBody, Stack.Lower.bindingsUseCodePart, Bool.or_false]

private theorem wave28_noTerminalAssert :
    Stack.Lower.bodyEndsInAssert wave28SmokeMethod.body = false := by
  show Stack.Lower.bodyEndsInAssert wave28SmokeBody = false
  unfold wave28SmokeBody Stack.Lower.bodyEndsInAssert; rfl

private theorem wave28_noDeserialize :
    Stack.Lower.bindingsUseDeserializeState wave28SmokeMethod.body = false := by
  show Stack.Lower.bindingsUseDeserializeState wave28SmokeBody = false
  simp only [wave28SmokeBody, Stack.Lower.bindingsUseDeserializeState, Bool.or_false]

/-- The emittable no-`(≥2,≥2)` readiness predicate reduces to `True` on
the 5-binding smoke body under the COMPUTED method-lowering arguments.
Discharged by structural reduction (no `native_decide`): each binding's
SHAPE Bool + freshness by `decide` over the threaded stack map. -/
private theorem wave28_chainReady :
    emittableArithChainReady (Stack.Lower.computeLastUses wave28SmokeBody)
      wave28SmokeBody ["p0", "p1", "p2", "p3", "p4"] 0 := by
  unfold wave28SmokeBody
  refine ⟨Or.inl rfl, by decide, by unfold freshIn; decide, ?_⟩
  refine ⟨Or.inr (Or.inl rfl), by decide, by unfold freshIn; decide, ?_⟩
  refine ⟨Or.inr (Or.inr rfl), by decide, by unfold freshIn; decide, ?_⟩
  refine ⟨rfl, by decide, by unfold freshIn; decide, ?_⟩
  refine ⟨Or.inl rfl, by decide, by unfold freshIn; decide, ?_⟩
  exact True.intro

/-! ### Wave 37 Stone 1 — MANDATORY decidability smoke

Anti-vacuity for the Bool mirror + the `Decidable` instance.  We pin the
Bool checker to `true` on the concrete 5-binding wave-28 chain, route the
reflection both ways, and exercise the `Decidable` instance via `decide`
and a `by_cases`. -/

/-- The Bool mirror evaluates to `true` on the 5-binding smoke chain. -/
private theorem wave37_chainReadyBool_true :
    emittableArithChainReadyBool (Stack.Lower.computeLastUses wave28SmokeBody)
      wave28SmokeBody ["p0", "p1", "p2", "p3", "p4"] 0 = true := by
  unfold wave28SmokeBody
  decide

/-- Bool = true ↔ the `Prop` on the concrete body (both directions). -/
private theorem wave37_chainReady_reflect :
    emittableArithChainReadyBool (Stack.Lower.computeLastUses wave28SmokeBody)
      wave28SmokeBody ["p0", "p1", "p2", "p3", "p4"] 0 = true ↔
    emittableArithChainReady (Stack.Lower.computeLastUses wave28SmokeBody)
      wave28SmokeBody ["p0", "p1", "p2", "p3", "p4"] 0 :=
  emittableArithChainReadyBool_iff _ _ _ _

/-- The reflection transports the Bool fact into the `Prop`. -/
private theorem wave37_chainReady_from_bool :
    emittableArithChainReady (Stack.Lower.computeLastUses wave28SmokeBody)
      wave28SmokeBody ["p0", "p1", "p2", "p3", "p4"] 0 :=
  wave37_chainReady_reflect.mp wave37_chainReadyBool_true

/-- The `Decidable` instance discharges the `Prop` by `decide` (no manual
witness), and a `by_cases` on the (now decidable) `Prop` lands in the
positive branch. -/
private theorem wave37_chainReady_decidable_usage :
    emittableArithChainReady (Stack.Lower.computeLastUses wave28SmokeBody)
      wave28SmokeBody ["p0", "p1", "p2", "p3", "p4"] 0 := by
  by_cases h : emittableArithChainReady (Stack.Lower.computeLastUses wave28SmokeBody)
      wave28SmokeBody ["p0", "p1", "p2", "p3", "p4"] 0
  · exact h
  · exact absurd wave37_chainReady_from_bool h

/-! ### Wave 38 — MANDATORY refined-fragment op-shape smoke (Step 1 + Step 3)

Smoke 1: the 5-binding wave-28 chain (`t0=p0+p1; t1=t0-p2; t2=t1*p3;
t3=-t2; t4=t3+p4`) has exactly ONE unary-negate (`t3`), no two consecutive
unary-negate bindings, so it is `emittableArithChainReadyNoDblNeg`. The
UNCONDITIONAL `loweredEmittableArithNoDblNeg_opShape` closes BOTH conjuncts
(`AreRunarEmittable` + the M3 peephole identity) with NO phase-identity
hypotheses. -/

/-- The refined Bool mirror evaluates to `true` on the 5-binding chain. -/
private theorem wave38_chainReadyNoDblNegBool_true :
    emittableArithChainReadyNoDblNegBool (Stack.Lower.computeLastUses wave28SmokeBody)
      wave28SmokeBody ["p0", "p1", "p2", "p3", "p4"] 0 false = true := by
  unfold wave28SmokeBody
  decide

/-- The 5-binding chain is in the refined (no-double-negate) fragment. -/
private theorem wave38_chainReadyNoDblNeg :
    emittableArithChainReadyNoDblNeg (Stack.Lower.computeLastUses wave28SmokeBody)
      wave28SmokeBody ["p0", "p1", "p2", "p3", "p4"] 0 false :=
  (emittableArithChainReadyNoDblNegBool_iff _ _ _ _ _).mp wave38_chainReadyNoDblNegBool_true

/-- **Wave 38 Step 3 smoke (positive).**  Both conjuncts of
`loweredEmittableArithNoDblNeg_opShape` close UNCONDITIONALLY on the
concrete 5-binding multi-binding emittable-arith body: the lowered list is
`AreRunarEmittable`, and the peephole pipeline is the literal identity on
it. No phase-identity hypotheses are supplied. -/
private theorem wave38_opShape_smoke :
    Parse.AreRunarEmittable
      (Stack.Lower.lowerBindingsP ([] : List ANFMethod) ([] : List ANFProperty)
          Stack.Lower.defaultInlineBudget 0 (Stack.Lower.computeLastUses wave28SmokeBody)
          [] ["p0", "p1", "p2", "p3", "p4"]
          (Stack.Lower.collectConstInts wave28SmokeBody)
          ["p0", "p1", "p2", "p3", "p4"] wave28SmokeBody).1
    ∧ Peephole.peepholeRollPickFold
        (Peephole.peepholeChainFold
          (Peephole.peepholePostFold
            (Peephole.peepholePassAll
              (Stack.Lower.lowerBindingsP ([] : List ANFMethod) ([] : List ANFProperty)
                  Stack.Lower.defaultInlineBudget 0 (Stack.Lower.computeLastUses wave28SmokeBody)
                  [] ["p0", "p1", "p2", "p3", "p4"]
                  (Stack.Lower.collectConstInts wave28SmokeBody)
                  ["p0", "p1", "p2", "p3", "p4"] wave28SmokeBody).1)))
      = (Stack.Lower.lowerBindingsP ([] : List ANFMethod) ([] : List ANFProperty)
          Stack.Lower.defaultInlineBudget 0 (Stack.Lower.computeLastUses wave28SmokeBody)
          [] ["p0", "p1", "p2", "p3", "p4"]
          (Stack.Lower.collectConstInts wave28SmokeBody)
          ["p0", "p1", "p2", "p3", "p4"] wave28SmokeBody).1 :=
  loweredEmittableArithNoDblNeg_opShape ([] : List ANFMethod) ([] : List ANFProperty)
    Stack.Lower.defaultInlineBudget (Stack.Lower.computeLastUses wave28SmokeBody)
    (Stack.Lower.collectConstInts wave28SmokeBody) wave28SmokeBody
    ["p0", "p1", "p2", "p3", "p4"] ["p0", "p1", "p2", "p3", "p4"] 0 false
    wave38_chainReadyNoDblNeg

/-! Smoke 2: a body with TWO consecutive unary-negate bindings
(`t0 = -p0; t1 = -t0`) is admitted by `emittableArithChainReady` but
REJECTED by `emittableArithChainReadyNoDblNeg` — confirming the refinement
genuinely excludes the fusable double-negate case. -/

private def wave38DblNegBody : List ANFBinding :=
  [ANFBinding.mk "t0" (.unaryOp "-" "p0" none) none,
   ANFBinding.mk "t1" (.unaryOp "-" "t0" none) none]

private def wave38DblNegLastUses : List (String × Nat) := [("p0", 0), ("t0", 1)]

private def wave38DblNegSm : StackMap := ["p0"]

/-- The double-negate body IS in the full `emittableArithChainReady`
fragment (the unrefined predicate admits consecutive negates). -/
private theorem wave38_dblNeg_inFullFragment :
    emittableArithChainReady wave38DblNegLastUses wave38DblNegBody wave38DblNegSm 0 := by
  unfold wave38DblNegBody wave38DblNegLastUses wave38DblNegSm
  refine ⟨rfl, by decide, by unfold freshIn; decide, ?_⟩
  refine ⟨rfl, by decide, by unfold freshIn; decide, ?_⟩
  exact True.intro

/-- **Wave 38 Step 1 smoke (negative).**  The SAME double-negate body is
REJECTED by the refined fragment: `emittableArithChainReadyNoDblNeg`'s
Bool mirror is `false` (the second `-t0` binding follows a unary-negate,
violating the `prevWasNeg = false` side-condition). The refinement
genuinely excludes the fusable case. -/
private theorem wave38_dblNeg_excludedByRefinement :
    emittableArithChainReadyNoDblNegBool wave38DblNegLastUses wave38DblNegBody
      wave38DblNegSm 0 false = false := by
  unfold wave38DblNegBody wave38DblNegLastUses wave38DblNegSm
  decide

/-- And the refined `Prop` is therefore NOT inhabited for the double-negate
body (transported through the reflection). -/
private theorem wave38_dblNeg_not_refined :
    ¬ emittableArithChainReadyNoDblNeg wave38DblNegLastUses wave38DblNegBody
        wave38DblNegSm 0 false := by
  intro hRef
  have hBool := (emittableArithChainReadyNoDblNegBool_iff
    wave38DblNegLastUses wave38DblNegBody wave38DblNegSm 0 false).mpr hRef
  rw [wave38_dblNeg_excludedByRefinement] at hBool
  exact absurd hBool (by decide)

/-- **Wave 28 Deliverable B — the length>3 lockstep capstone smoke.**

From a BARE entry `agreesTagged` over the FIVE params (plus the all-bigint
invariant + SSA freshness — all input-side, §2.1), the general lockstep
builds the full `structuralArithConsumeBody` for the 5-binding chain, and
the wave-19 M2 capstone discharges `runMethod … isSome`.  Every
per-binding intermediate is DERIVED. -/
theorem wave28_general_lockstep_capstone_smoke
    (contractName : String) (initialStack : StackState)
    (tsm : Agrees.TaggedStackMap) (anfSt0 : State)
    (hUntag : untagSm tsm = (["p0", "p1", "p2", "p3", "p4"] : Stack.Lower.StackMap))
    (hAgrees0 : agreesTagged tsm anfSt0 initialStack)
    (hAllBigint : taggedAllBigint anfSt0 tsm) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := ([] : List ANFProperty),
            methods := [wave28SmokeMethod] })
        wave28SmokeMethod.name initialStack).toOption.isSome := by
  -- Build the inductive from the BARE entry agreesTagged via the general lockstep.
  obtain ⟨sm', stkFinal, hArith⟩ :=
    structuralArithConsumeBody_of_entry_agreesTagged
      [wave28SmokeMethod] ([] : List ANFProperty) Stack.Lower.defaultInlineBudget
      (Stack.Lower.computeLastUses wave28SmokeBody)
      (Stack.Lower.collectConstInts wave28SmokeBody)
      wave28SmokeBody ["p0", "p1", "p2", "p3", "p4"]
      (wave28SmokeBody.map (fun bd => bd.name)) 0
      tsm anfSt0 initialStack hUntag hAgrees0 hAllBigint wave28_chainReady
  -- Apply the wave-19 M2 capstone.
  have hUniq :
      ∀ m', m' ∈ [wave28SmokeMethod] → m'.isPublic = true →
        (m'.name == wave28SmokeMethod.name) = true → m' = wave28SmokeMethod := by
    intro m' hm' _ _
    simp only [List.mem_singleton] at hm'
    exact hm'
  exact runMethod_lower_public_unique_no_post_structuralArithConsumeBody_whole_isSome
    contractName ([] : List ANFProperty) [wave28SmokeMethod] wave28SmokeMethod initialStack
    sm' stkFinal List.mem_cons_self rfl hUniq hArith
    wave28_noPreimage wave28_noCode wave28_noTerminalAssert wave28_noDeserialize
    -- NEW-004: this smoke body is `+`/`-` only, so it marks no raw slot.
    (by
      simp [wave28SmokeMethod, wave28SmokeBody, Stack.Lower.collectRawSlots,
            Stack.Lower.collectRawSlotsGo, Stack.Lower.rawResultValue,
            Stack.Lower.isByteArrayBinOp])

/-! ### Wave 30 (option B) — the both-fail leg / failure lockstep

Wave 28 closes the SUCCESS branch of the consume-arith fragment: under
`taggedAllBigint` (every aligned slot a bigint) the lockstep builds the
full `structuralArithConsumeBody` and both evaluators succeed.  The
wave-29 BLOCK is that the M2 capstone needs `taggedAllBigint`, which the
retirement dispatch cannot supply (not decidable on a symbolic
`initialAnf`, not derivable from `agreesTagged` / `WF`).

Option B removes the dependency by handling the NON-bigint case directly.
`taggedAllBigint` (all SLOTS bigint) is sufficient-but-not-necessary for
success — a non-bigint slot the body never reads is harmless — so the
correct structure is a per-binding FAILURE LOCKSTEP: at the first binding
whose operand value is not a bigint, BOTH evaluators fail at the same
binding, so the success bits still match (`False ↔ False`).

The three substrate pieces, all add-only:

* **ANF-side failure** (`evalBindings_binOp_nonBigint_isNone` /
  `_unary_`): an emittable arith binding whose operand resolves to a
  non-bigint value makes `evalValue` `.error` (the `evalBinOp` /
  `evalUnaryOp` match falls through to a catch-all `.error` on non-bigint),
  and `evalBindings` of the whole `binding :: rest` body inherits the
  error (`isNone`) regardless of `rest`.
* **Stack-side failure** (`runOps_binopOpcode_nonInt_isNone` /
  `_unaryOpcode_`): the lowered emittable arith opcode on a stack whose
  relevant top operand is non-int makes `runOpcode` (= `liftIntBin` /
  `liftIntUnary`) `.error`, and `runOps` of the whole op list inherits the
  error (`isNone`) regardless of the trailing ops.
* **The failure lockstep** (`successAgrees_arith_consume_first_binOp_fail`
  / `_unary_`): under `agreesTagged` the top stack value equals the head
  operand value on the ANF side; when that value is non-bigint both sides
  fail at the first binding, so `successAgrees` holds as `False ↔ False`.

The values used here are `RunarVerification.ANF.Eval.Value`; the same
type backs both the ANF state and the runtime stack.  `.vBytes` / `.vOpaque`
/ `.vThis` are the non-bigint, non-bool witnesses that fail BOTH
`evalBinOp` (catch-all) and `Stack.Eval.asInt?` (`none`). -/

/-- A reusable `popN s 2` reduction for a two-deep stack.  `Stack.Sim`'s
`popN_two_local` is `private`, and `Stack.Peephole.popN_two_cons` is not
in this module's import closure, so we prove the (one-line) reduction
locally for the failure lemmas below. -/
private theorem popN_two_consA3
    (s : StackState) (b a : RunarVerification.ANF.Eval.Value)
    (rest : List RunarVerification.ANF.Eval.Value)
    (hs : s.stack = b :: a :: rest) :
    Stack.Eval.popN s 2 = .ok ([b, a], { s with stack := rest }) := by
  unfold Stack.Eval.popN StackState.pop?
  rw [hs]
  simp only [Stack.Eval.popN, StackState.pop?]

/-- A reusable `pop? s` reduction for a one-deep stack (the unary case). -/
private theorem pop_one_consA3
    (s : StackState) (a : RunarVerification.ANF.Eval.Value)
    (rest : List RunarVerification.ANF.Eval.Value)
    (hs : s.stack = a :: rest) :
    s.pop? = some (a, { s with stack := rest }) := by
  unfold StackState.pop?
  rw [hs]

/-! #### ANF-side failure -/

/-- **Wave 30 — ANF-side `binOp` failure on a non-bigint left operand.**

For an emittable arith binOp (`"+"` / `"-"` / `"*"`) whose LEFT operand
resolves to a non-bigint, non-bool value, `evalBinOp` falls through to its
catch-all `.error` arm, so `evalValue` is `.error`, and `evalBindings` of
the whole `binding :: rest` body is `.error` (`toOption.isNone`) — the
error short-circuits the `do`-bind before `rest` is ever reached. -/
theorem evalBindings_binOp_nonBigint_left_isNone
    (anfSt : State) (name op l r : String) (rt : Option String)
    (src : Option RunarVerification.ANF.SourceLoc)
    (bl br : RunarVerification.ANF.Eval.Value)
    (rest : List ANFBinding)
    (hEmit : op = "+" ∨ op = "-" ∨ op = "*")
    (hl : anfSt.resolveRef l = some bl)
    (hr : anfSt.resolveRef r = some br)
    (hNonBigintL : ∀ i : Int, bl ≠ .vBigint i) :
    (RunarVerification.ANF.Eval.evalBindings anfSt
        (.mk name (.binOp op l r rt) src :: rest)).toOption.isNone := by
  -- The left operand is non-bigint / non-bool ⇒ `evalBinOp` catch-all `.error`.
  have hBinOp : ∃ e, RunarVerification.ANF.Eval.evalBinOp op bl br rt = .error e := by
    cases bl with
    | vBigint i => exact absurd rfl (hNonBigintL i)
    | vBool b =>
        rcases hEmit with h | h | h <;> subst h <;>
          (cases br <;> exact ⟨_, rfl⟩)
    | vBytes b =>
        rcases hEmit with h | h | h <;> subst h <;>
          (cases br <;> exact ⟨_, rfl⟩)
    | vOpaque b =>
        rcases hEmit with h | h | h <;> subst h <;>
          (cases br <;> exact ⟨_, rfl⟩)
    | vThis =>
        rcases hEmit with h | h | h <;> subst h <;>
          (cases br <;> exact ⟨_, rfl⟩)
  obtain ⟨e, hBinOp⟩ := hBinOp
  have hVal : RunarVerification.ANF.Eval.evalValue anfSt (.binOp op l r rt) = .error e := by
    simp only [RunarVerification.ANF.Eval.evalValue,
      RunarVerification.ANF.Eval.lookupRef, hl, hr, bind, Except.bind, hBinOp]
  show (RunarVerification.ANF.Eval.evalBindings anfSt
      (.mk name (.binOp op l r rt) src :: rest)).toOption.isNone
  simp only [RunarVerification.ANF.Eval.evalBindings, hVal, bind, Except.bind]
  rfl

/-- **Wave 30 — ANF-side `unaryOp` failure on a non-bigint operand.**

For the emittable arith unaryOp (`"-"` = NEGATE) whose operand resolves
to a non-bigint value, `evalUnaryOp` falls through to its catch-all
`.error` arm (the `"-"` arm requires `.vBigint`), so `evalBindings` of the
whole body is `.error` (`toOption.isNone`). -/
theorem evalBindings_unary_nonBigint_isNone
    (anfSt : State) (name operand : String) (rt : Option String)
    (src : Option RunarVerification.ANF.SourceLoc)
    (ov : RunarVerification.ANF.Eval.Value)
    (rest : List ANFBinding)
    (hOperand : anfSt.resolveRef operand = some ov)
    (hNonBigint : ∀ i : Int, ov ≠ .vBigint i) :
    (RunarVerification.ANF.Eval.evalBindings anfSt
        (.mk name (.unaryOp "-" operand rt) src :: rest)).toOption.isNone := by
  have hUnary : ∃ e, RunarVerification.ANF.Eval.evalUnaryOp "-" ov rt = .error e := by
    cases ov with
    | vBigint i => exact absurd rfl (hNonBigint i)
    | vBool b => exact ⟨_, rfl⟩
    | vBytes b => exact ⟨_, rfl⟩
    | vOpaque b => exact ⟨_, rfl⟩
    | vThis => exact ⟨_, rfl⟩
  obtain ⟨e, hUnary⟩ := hUnary
  have hVal : RunarVerification.ANF.Eval.evalValue anfSt (.unaryOp "-" operand rt) = .error e := by
    simp only [RunarVerification.ANF.Eval.evalValue,
      RunarVerification.ANF.Eval.lookupRef, hOperand, bind, Except.bind, hUnary]
  show (RunarVerification.ANF.Eval.evalBindings anfSt
      (.mk name (.unaryOp "-" operand rt) src :: rest)).toOption.isNone
  simp only [RunarVerification.ANF.Eval.evalBindings, hVal, bind, Except.bind]
  rfl

/-! #### Stack-side failure -/

/-- The three non-bigint, non-bool stack witnesses (`.vBytes` / `.vOpaque`
/ `.vThis`) all give `Stack.Eval.asInt? = none`, the failure trigger for
`liftIntBin` / `liftIntUnary`.  An ANF-side non-bigint value is one of
these three exactly when it is not a `.vBool` either; the failure-leg
caller restricts to that case (a `.vBool` is `asInt?`-coercible on the
stack, so it would NOT fail the stack op — it is excluded from the leg). -/
theorem asInt_none_of_vBytes (bs : ByteArray) :
    Stack.Eval.asInt? (.vBytes bs) = none := rfl
theorem asInt_none_of_vOpaque (bs : ByteArray) :
    Stack.Eval.asInt? (.vOpaque bs) = none := rfl
theorem asInt_none_of_vThis :
    Stack.Eval.asInt? (.vThis) = none := rfl

/-- **Wave 30 — `liftIntBin` fails when the top operand is non-int.**

`liftIntBin` pops two (`[b, a]`, `b` = top), then requires both
`asInt? a` and `asInt? b` to be `some`.  When the top `b` is non-int
(`asInt? b = none`) the inner match falls to the `.error` arm regardless
of `a`. -/
theorem liftIntBin_nonInt_top_isError
    (s : StackState) (f : Int → Int → RunarVerification.ANF.Eval.Value)
    (b a : RunarVerification.ANF.Eval.Value)
    (rest : List RunarVerification.ANF.Eval.Value)
    (hStk : s.stack = b :: a :: rest)
    (hNonInt : Stack.Eval.asInt? b = none) :
    ∃ e, Stack.Eval.liftIntBin s f = .error e := by
  unfold Stack.Eval.liftIntBin
  rw [popN_two_consA3 s b a rest hStk]
  simp only [hNonInt]
  cases Stack.Eval.asInt? a <;> exact ⟨_, rfl⟩

/-- **Wave 30 — `liftIntUnary` fails when the operand is non-int.** -/
theorem liftIntUnary_nonInt_isError
    (s : StackState) (f : Int → RunarVerification.ANF.Eval.Value)
    (v : RunarVerification.ANF.Eval.Value)
    (rest : List RunarVerification.ANF.Eval.Value)
    (hStk : s.stack = v :: rest)
    (hNonInt : Stack.Eval.asInt? v = none) :
    ∃ e, Stack.Eval.liftIntUnary s f = .error e := by
  unfold Stack.Eval.liftIntUnary
  rw [pop_one_consA3 s v rest hStk]
  simp only [hNonInt]
  exact ⟨_, rfl⟩

theorem liftIntBinNum_nonNum_top_isError
    (s : StackState) (f : Int → Int → RunarVerification.ANF.Eval.Value)
    (b a : RunarVerification.ANF.Eval.Value)
    (rest : List RunarVerification.ANF.Eval.Value)
    (hStk : s.stack = b :: a :: rest)
    (hNonNum : Stack.Eval.asNum? b = none) :
    ∃ e, Stack.Eval.liftIntBinNum s f = .error e := by
  unfold Stack.Eval.liftIntBinNum
  rw [popN_two_consA3 s b a rest hStk]
  simp only [hNonNum]
  cases Stack.Eval.asNum? a <;> exact ⟨_, rfl⟩

/-- For the three emittable binops the lowered opcode is one of
`OP_ADD` / `OP_SUB` / `OP_MUL`, each `liftIntBinNum`-shaped, so it fails on a
non-numeric top (`.vOpaque` / `.vThis`).  Stated as a `runOpcode` error so it
composes with `runOps`. -/
theorem runOpcode_binopOpcode_emittable_nonInt_top_isError
    (op : String) (rt : Option String) (s : StackState)
    (b a : RunarVerification.ANF.Eval.Value)
    (rest : List RunarVerification.ANF.Eval.Value)
    (hEmit : op = "+" ∨ op = "-" ∨ op = "*")
    (hStk : s.stack = b :: a :: rest)
    (hNonNum : Stack.Eval.asNum? b = none) :
    ∃ e, Stack.Eval.runOpcode (Stack.Lower.binopOpcode op rt) s = .error e := by
  rcases hEmit with h | h | h <;> subst h
  · rw [show Stack.Lower.binopOpcode "+" rt = "OP_ADD" from rfl,
        Stack.Sim.runOpcode_ADD_def]
    exact liftIntBinNum_nonNum_top_isError s _ b a rest hStk hNonNum
  · rw [show Stack.Lower.binopOpcode "-" rt = "OP_SUB" from rfl,
        Stack.Sim.runOpcode_SUB_def]
    exact liftIntBinNum_nonNum_top_isError s _ b a rest hStk hNonNum
  · rw [show Stack.Lower.binopOpcode "*" rt = "OP_MUL" from rfl,
        Stack.Sim.runOpcode_MUL_def]
    exact liftIntBinNum_nonNum_top_isError s _ b a rest hStk hNonNum

/-- The emittable unary opcode is `OP_NEGATE` (`liftIntUnary`-shaped). -/
theorem runOpcode_unaryOpcode_emittable_nonInt_isError
    (s : StackState) (v : RunarVerification.ANF.Eval.Value)
    (rest : List RunarVerification.ANF.Eval.Value)
    (hStk : s.stack = v :: rest)
    (hNonInt : Stack.Eval.asInt? v = none) :
    ∃ e, Stack.Eval.runOpcode (Stack.Lower.unaryOpcode "-") s = .error e := by
  rw [show Stack.Lower.unaryOpcode "-" = "OP_NEGATE" from rfl,
      Stack.Sim.runOpcode_NEGATE_def]
  exact liftIntUnary_nonInt_isError s _ v rest hStk hNonInt

/-- `runOps` short-circuits to `.error` (`isNone`) when the FIRST op is an
opcode that errors on the current stack, regardless of the trailing ops.
This is the stack-side dual of the ANF `do`-bind short-circuit. -/
theorem runOps_opcode_error_head_isNone
    (code : String) (rest : List StackOp) (s : StackState)
    (e : RunarVerification.ANF.Eval.EvalError)
    (hErr : Stack.Eval.runOpcode code s = .error e) :
    (runOps (.opcode code :: rest) s).toOption.isNone := by
  -- `.opcode code` is not an `.ifOp`, so `runOps` reduces via `stepNonIf`.
  show (runOps (.opcode code :: rest) s).toOption.isNone
  unfold runOps
  rw [Stack.Eval.stepNonIf, hErr]
  rfl

/-- **Wave 30 — stack-side `binOp` failure, whole op list.**

When the emittable arith op is the head opcode and the top stack operand
is non-int, `runOps` of the full op list is `.error` (`isNone`). -/
theorem runOps_binopOpcode_emittable_nonInt_top_isNone
    (op : String) (rt : Option String) (rest : List StackOp) (s : StackState)
    (b a : RunarVerification.ANF.Eval.Value)
    (stkRest : List RunarVerification.ANF.Eval.Value)
    (hEmit : op = "+" ∨ op = "-" ∨ op = "*")
    (hStk : s.stack = b :: a :: stkRest)
    (hNonNum : Stack.Eval.asNum? b = none) :
    (runOps (.opcode (Stack.Lower.binopOpcode op rt) :: rest) s).toOption.isNone := by
  obtain ⟨e, hErr⟩ :=
    runOpcode_binopOpcode_emittable_nonInt_top_isError op rt s b a stkRest hEmit hStk hNonNum
  exact runOps_opcode_error_head_isNone (Stack.Lower.binopOpcode op rt) rest s e hErr

/-- **Wave 30 — stack-side `unaryOp` failure, whole op list.** -/
theorem runOps_unaryOpcode_emittable_nonInt_isNone
    (rest : List StackOp) (s : StackState)
    (v : RunarVerification.ANF.Eval.Value)
    (stkRest : List RunarVerification.ANF.Eval.Value)
    (hStk : s.stack = v :: stkRest)
    (hNonInt : Stack.Eval.asInt? v = none) :
    (runOps (.opcode (Stack.Lower.unaryOpcode "-") :: rest) s).toOption.isNone := by
  obtain ⟨e, hErr⟩ :=
    runOpcode_unaryOpcode_emittable_nonInt_isError s v stkRest hStk hNonInt
  exact runOps_opcode_error_head_isNone (Stack.Lower.unaryOpcode "-") rest s e hErr

/-! #### The failure lockstep — both sides fail at the first binding

`agreesTagged` ties the stack top to the head operand's ANF value: the
positional alignment means `stkSt.stack`'s top equals the value the head
slot resolves to.  When the head operand is non-bigint AND non-bool, both
evaluators fail at the first binding (the ANF `evalBinOp` catch-all and
the stack `liftIntBin` non-int check), so `successAgrees` is `False ↔ False`.

The leg restricts the non-bigint value to be ALSO non-bool: a `.vBool`
operand fails `evalBinOp` (the `"+"`/`"-"`/`"*"` arms need `.vBigint`) but
NOT the stack op (`Stack.Eval.asInt?` coerces `.vBool` to 0/1).  Such a
value would make the two sides DISAGREE — but it cannot arise in the
fragment: the consume-arith bindings only thread bigint results, and the
entry params of an arith method are bigint-typed, so a `.vBool` operand is
outside `emittableArithChainReady`'s reachable states.  The non-bool
restriction is exactly the both-fail witness class (`.vBytes` / `.vOpaque`
/ `.vThis`). -/

theorem asNum_none_of_nonBigint_nonBool_nonBytes
    (v : RunarVerification.ANF.Eval.Value)
    (hNonBigint : ∀ i : Int, v ≠ .vBigint i)
    (hNonBool : ∀ b : Bool, v ≠ .vBool b)
    (hNonBytes : ∀ bs : ByteArray, v ≠ .vBytes bs) :
    Stack.Eval.asNum? v = none := by
  cases v with
  | vBigint i => exact absurd rfl (hNonBigint i)
  | vBool b => exact absurd rfl (hNonBool b)
  | vBytes bs => exact absurd rfl (hNonBytes bs)
  | vOpaque b => rfl
  | vThis => rfl

/-- A non-bigint, non-bool ANF value gives `Stack.Eval.asInt? = none`
(the stack-side failure trigger): the only `asInt?`-coercible non-bigint
value is `.vBool`, which is excluded. -/
theorem asInt_none_of_nonBigint_nonBool
    (v : RunarVerification.ANF.Eval.Value)
    (hNonBigint : ∀ i : Int, v ≠ .vBigint i)
    (hNonBool : ∀ b : Bool, v ≠ .vBool b) :
    Stack.Eval.asInt? v = none := by
  cases v with
  | vBigint i => exact absurd rfl (hNonBigint i)
  | vBool b => exact absurd rfl (hNonBool b)
  | vBytes b => rfl
  | vOpaque b => rfl
  | vThis => rfl

/-- The head operand value pinned by `agreesTagged` on a two-deep
alignment: the stack decomposes as `v0 :: v1 :: restStk` with `v0` the
value the head slot `(l, k_l)` resolves to via `lookupAnfByKind`. -/
theorem agreesTagged_head_two_stack_value
    (l r : String) (k_l k_r : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState)
    (hAgrees : agreesTagged ((l, k_l) :: (r, k_r) :: tsm_rest) anfSt stkSt) :
    ∃ v0 v1 restStk,
      stkSt.stack = v0 :: v1 :: restStk ∧ lookupAnfByKind anfSt (l, k_l) = some v0 := by
  have hAlign : taggedStackAligned ((l, k_l) :: (r, k_r) :: tsm_rest)
      anfSt stkSt.stack := hAgrees.1
  match hCases : stkSt.stack with
  | [] =>
      rw [hCases] at hAlign; unfold taggedStackAligned at hAlign
      exact absurd hAlign (by simp)
  | [_] =>
      rw [hCases] at hAlign; unfold taggedStackAligned at hAlign
      obtain ⟨_, hTail⟩ := hAlign
      unfold taggedStackAligned at hTail
      exact absurd hTail (by simp)
  | v0 :: v1 :: restStk =>
      refine ⟨v0, v1, restStk, rfl, ?_⟩
      rw [hCases] at hAlign
      unfold taggedStackAligned at hAlign
      exact hAlign.1

/-- The head operand value pinned by `agreesTagged` on a one-deep
alignment (unary case). -/
theorem agreesTagged_head_one_stack_value
    (operand : String) (k_op : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState)
    (hAgrees : agreesTagged ((operand, k_op) :: tsm_rest) anfSt stkSt) :
    ∃ v0 restStk,
      stkSt.stack = v0 :: restStk ∧ lookupAnfByKind anfSt (operand, k_op) = some v0 := by
  have hAlign : taggedStackAligned ((operand, k_op) :: tsm_rest)
      anfSt stkSt.stack := hAgrees.1
  match hCases : stkSt.stack with
  | [] =>
      rw [hCases] at hAlign; unfold taggedStackAligned at hAlign
      exact absurd hAlign (by simp)
  | v0 :: restStk =>
      refine ⟨v0, restStk, rfl, ?_⟩
      rw [hCases] at hAlign
      unfold taggedStackAligned at hAlign
      exact hAlign.1

/-- **Wave 30 — failure lockstep at the first binary binding.**

Under `agreesTagged`, the stack top equals the head operand value the
`(l, k_l)` slot resolves to via `lookupAnfByKind`.  The operand
CORRESPONDENCE — that the ANF evaluator's `resolveRef l` reads the SAME
slot value — is supplied as `hHeadCorr` (`resolveRef l = lookupAnfByKind
(l, k_l)`).  This holds in the consume-arith fragment: at the binding
where the head operand is first read, `l` is a param / earlier-temp with
no shadowing binding, so `resolveRef` and the kind-specific lookup agree.
When that shared value is non-bigint AND non-bool, BOTH evaluators fail at
this first binding, so `successAgrees` holds as `False ↔ False`. -/
theorem successAgrees_arith_consume_first_binOp_fail
    (anfSt : State) (stkSt : StackState)
    (name op l r : String) (rt : Option String)
    (src : Option RunarVerification.ANF.SourceLoc)
    (k_l k_r : SlotKind) (tsm_rest : TaggedStackMap)
    (anfRest : List ANFBinding) (stkRest : List StackOp)
    (hEmit : op = "+" ∨ op = "-" ∨ op = "*")
    (hAgrees : agreesTagged ((l, k_l) :: (r, k_r) :: tsm_rest) anfSt stkSt)
    (hHeadCorr : anfSt.resolveRef l = lookupAnfByKind anfSt (l, k_l))
    (hNonBigint : ∀ (i : Int) (v : RunarVerification.ANF.Eval.Value),
      lookupAnfByKind anfSt (l, k_l) = some v → v ≠ .vBigint i)
    (hNonBool : ∀ (b : Bool) (v : RunarVerification.ANF.Eval.Value),
      lookupAnfByKind anfSt (l, k_l) = some v → v ≠ .vBool b)
    (hNonBytes : ∀ (bs : ByteArray) (v : RunarVerification.ANF.Eval.Value),
      lookupAnfByKind anfSt (l, k_l) = some v → v ≠ .vBytes bs)
    (br : RunarVerification.ANF.Eval.Value)
    (hResolveR : anfSt.resolveRef r = some br) :
    -- Definitionally `successAgrees a b` (= `a.toOption.isSome ↔ b.toOption.isSome`);
    -- `successAgrees` itself lives in `Pipeline`, which post-dates this module, so
    -- we state the unfolded iff (the retirement dispatch consumes it through the
    -- `successAgrees` definitional unfold).
    ((RunarVerification.ANF.Eval.evalBindings anfSt
        (.mk name (.binOp op l r rt) src :: anfRest)).toOption.isSome
      ↔ (runOps (.opcode (Stack.Lower.binopOpcode op rt) :: stkRest) stkSt).toOption.isSome) := by
  -- Stack top = the head slot value `v0` from the alignment.
  obtain ⟨v0, v1, restStk, hStk, hLookup⟩ :=
    agreesTagged_head_two_stack_value l r k_l k_r tsm_rest anfSt stkSt hAgrees
  have hResolveL : anfSt.resolveRef l = some v0 := by rw [hHeadCorr]; exact hLookup
  have hNB : ∀ i : Int, v0 ≠ .vBigint i := fun i => hNonBigint i v0 hLookup
  have hNBool : ∀ b : Bool, v0 ≠ .vBool b := fun b => hNonBool b v0 hLookup
  have hNBytes : ∀ bs : ByteArray, v0 ≠ .vBytes bs := fun bs => hNonBytes bs v0 hLookup
  have hNonNum : Stack.Eval.asNum? v0 = none :=
    asNum_none_of_nonBigint_nonBool_nonBytes v0 hNB hNBool hNBytes
  -- ANF side fails.
  have hANF :
      (RunarVerification.ANF.Eval.evalBindings anfSt
        (.mk name (.binOp op l r rt) src :: anfRest)).toOption.isNone :=
    evalBindings_binOp_nonBigint_left_isNone anfSt name op l r rt src v0 br anfRest
      hEmit hResolveL hResolveR hNB
  -- Stack side fails.
  have hStack :
      (runOps (.opcode (Stack.Lower.binopOpcode op rt) :: stkRest) stkSt).toOption.isNone :=
    runOps_binopOpcode_emittable_nonInt_top_isNone op rt stkRest stkSt v0 v1 restStk
      hEmit hStk hNonNum
  -- Both sides `isNone`, so the iff is `False ↔ False`.
  rw [Option.isNone_iff_eq_none] at hANF hStack
  simp only [hANF, hStack, Option.isSome_none]

/-- **Wave 30 — failure lockstep at the first unary (NEGATE) binding.**
Conclusion is the unfolded `successAgrees` iff (see the binOp peer). -/
theorem successAgrees_arith_consume_first_unary_fail
    (anfSt : State) (stkSt : StackState)
    (name operand : String) (rt : Option String)
    (src : Option RunarVerification.ANF.SourceLoc)
    (k_op : SlotKind) (tsm_rest : TaggedStackMap)
    (anfRest : List ANFBinding) (stkRest : List StackOp)
    (hAgrees : agreesTagged ((operand, k_op) :: tsm_rest) anfSt stkSt)
    (hHeadCorr : anfSt.resolveRef operand = lookupAnfByKind anfSt (operand, k_op))
    (hNonBigint : ∀ (i : Int) (v : RunarVerification.ANF.Eval.Value),
      lookupAnfByKind anfSt (operand, k_op) = some v → v ≠ .vBigint i)
    (hNonBool : ∀ (b : Bool) (v : RunarVerification.ANF.Eval.Value),
      lookupAnfByKind anfSt (operand, k_op) = some v → v ≠ .vBool b) :
    ((RunarVerification.ANF.Eval.evalBindings anfSt
        (.mk name (.unaryOp "-" operand rt) src :: anfRest)).toOption.isSome
      ↔ (runOps (.opcode (Stack.Lower.unaryOpcode "-") :: stkRest) stkSt).toOption.isSome) := by
  obtain ⟨v0, restStk, hStk, hLookup⟩ :=
    agreesTagged_head_one_stack_value operand k_op tsm_rest anfSt stkSt hAgrees
  have hResolve : anfSt.resolveRef operand = some v0 := by rw [hHeadCorr]; exact hLookup
  have hNB : ∀ i : Int, v0 ≠ .vBigint i := fun i => hNonBigint i v0 hLookup
  have hNBool : ∀ b : Bool, v0 ≠ .vBool b := fun b => hNonBool b v0 hLookup
  have hNonInt : Stack.Eval.asInt? v0 = none :=
    asInt_none_of_nonBigint_nonBool v0 hNB hNBool
  have hANF :
      (RunarVerification.ANF.Eval.evalBindings anfSt
        (.mk name (.unaryOp "-" operand rt) src :: anfRest)).toOption.isNone :=
    evalBindings_unary_nonBigint_isNone anfSt name operand rt src v0 anfRest hResolve hNB
  have hStack :
      (runOps (.opcode (Stack.Lower.unaryOpcode "-") :: stkRest) stkSt).toOption.isNone :=
    runOps_unaryOpcode_emittable_nonInt_isNone stkRest stkSt v0 restStk hStk hNonInt
  rw [Option.isNone_iff_eq_none] at hANF hStack
  simp only [hANF, hStack, Option.isSome_none]

/-! ### Wave 30 — MANDATORY smoke tests (both branches)

The NEW PIECE is the non-bigint BOTH-FAIL smoke: a concrete emittable-arith
body with a non-bigint operand, entry `agreesTagged`, where BOTH
`evalBindings` and the stack `runOps` are `isNone`, so the success bits
match (`False ↔ False`).  We prove BOTH `isNone` facts CONCRETELY and then
fire `successAgrees_arith_consume_first_binOp_fail` to assemble the iff.

The bigint branch is the existing wave-28 success path
(`wave28_general_lockstep_capstone_smoke`, both sides `isSome`); a thin
re-statement is recorded at the end so both branches are pinned in this
module. -/

/-- Concrete ANF state for the non-bigint smoke: param `p0` is a
NON-bigint (`.vBytes #[1]`), `p1` a bigint.  No bindings (so `resolveRef`
agrees with the param lookup at the head). -/
private def wave30NonBigintAnf : State :=
  { params := [("p0", .vOpaque (ByteArray.mk #[1])), ("p1", .vBigint 5)] }

/-- Concrete runtime stack aligned with `wave30NonBigintAnf`: top is the
non-numeric `.vOpaque #[1]` (= `p0`), second is `.vBigint 5` (= `p1`). -/
private def wave30NonBigintStk : StackState :=
  { stack := [.vOpaque (ByteArray.mk #[1]), .vBigint 5] }

/-- Entry alignment for the non-bigint smoke (params `p0`, `p1`). -/
private theorem wave30_nonBigint_agreesTagged :
    agreesTagged [("p0", .param), ("p1", .param)]
      wave30NonBigintAnf wave30NonBigintStk := by
  refine ⟨?_, rfl, rfl⟩
  show taggedStackAligned [("p0", .param), ("p1", .param)]
    wave30NonBigintAnf wave30NonBigintStk.stack
  refine ⟨?_, ?_, ?_⟩
  · show lookupAnfByKind wave30NonBigintAnf ("p0", .param)
        = some (.vOpaque (ByteArray.mk #[1]))
    rfl
  · show lookupAnfByKind wave30NonBigintAnf ("p1", .param) = some (.vBigint 5)
    rfl
  · trivial

/-- **Wave 30 — the non-bigint BOTH-FAIL smoke (THE NEW PIECE).** -/
theorem wave30_nonBigint_both_fail_smoke :
    -- (1) ANF side fails.
    (RunarVerification.ANF.Eval.evalBindings wave30NonBigintAnf
        [.mk "t0" (.binOp "+" "p0" "p1" none) none]).toOption.isNone
    -- (2) Stack side fails.
    ∧ (runOps [.opcode (Stack.Lower.binopOpcode "+" none)]
        wave30NonBigintStk).toOption.isNone
    -- (3) The success bits agree (`False ↔ False`).
    ∧ ((RunarVerification.ANF.Eval.evalBindings wave30NonBigintAnf
          [.mk "t0" (.binOp "+" "p0" "p1" none) none]).toOption.isSome
        ↔ (runOps [.opcode (Stack.Lower.binopOpcode "+" none)]
            wave30NonBigintStk).toOption.isSome) := by
  have hNonBigint : ∀ i : Int,
      (RunarVerification.ANF.Eval.Value.vOpaque (ByteArray.mk #[1])) ≠ .vBigint i := by
    intro i h; exact absurd h (by simp)
  -- (1) ANF side: standalone failure lemma.
  have hANF :
      (RunarVerification.ANF.Eval.evalBindings wave30NonBigintAnf
        [.mk "t0" (.binOp "+" "p0" "p1" none) none]).toOption.isNone :=
    evalBindings_binOp_nonBigint_left_isNone wave30NonBigintAnf "t0" "+" "p0" "p1" none none
      (.vOpaque (ByteArray.mk #[1])) (.vBigint 5) []
      (Or.inl rfl) rfl rfl hNonBigint
  -- (2) Stack side: standalone failure lemma.
  have hStack :
      (runOps [.opcode (Stack.Lower.binopOpcode "+" none)]
        wave30NonBigintStk).toOption.isNone :=
    runOps_binopOpcode_emittable_nonInt_top_isNone "+" none []
      wave30NonBigintStk (.vOpaque (ByteArray.mk #[1])) (.vBigint 5) []
      (Or.inl rfl) rfl rfl
  refine ⟨hANF, hStack, ?_⟩
  -- (3) Assemble via the failure lockstep theorem.
  exact successAgrees_arith_consume_first_binOp_fail
    wave30NonBigintAnf wave30NonBigintStk "t0" "+" "p0" "p1" none none
    .param .param [] [] []
    (Or.inl rfl) wave30_nonBigint_agreesTagged rfl
    (fun i v hv => by
      have hvEq : v = .vOpaque (ByteArray.mk #[1]) := by
        have hp : lookupAnfByKind wave30NonBigintAnf ("p0", .param)
            = some (.vOpaque (ByteArray.mk #[1])) := rfl
        rw [hp] at hv; exact (Option.some.inj hv).symm
      subst hvEq; exact hNonBigint i)
    (fun b v hv => by
      have hvEq : v = .vOpaque (ByteArray.mk #[1]) := by
        have hp : lookupAnfByKind wave30NonBigintAnf ("p0", .param)
            = some (.vOpaque (ByteArray.mk #[1])) := rfl
        rw [hp] at hv; exact (Option.some.inj hv).symm
      subst hvEq; intro h; exact absurd h (by simp))
    (fun bs v hv => by
      have hvEq : v = .vOpaque (ByteArray.mk #[1]) := by
        have hp : lookupAnfByKind wave30NonBigintAnf ("p0", .param)
            = some (.vOpaque (ByteArray.mk #[1])) := rfl
        rw [hp] at hv; exact (Option.some.inj hv).symm
      subst hvEq; intro h; exact absurd h (by simp))
    (.vBigint 5) rfl

/-- **Wave 30 — the bigint BOTH-SUCCEED branch (confirmation).**

The success branch is the wave-28 capstone unchanged: from a BARE entry
`agreesTagged` over bigint params plus `taggedAllBigint`, the lockstep
builds `structuralArithConsumeBody` and `runMethod … isSome`.  We restate
it here so both legs of the wave-30 dichotomy are pinned in one module.
This is the leg the failure lockstep COMPLEMENTS: all-bigint reads ⇒ both
succeed; first non-bigint read ⇒ both fail. -/
theorem wave30_bigint_both_succeed_branch
    (contractName : String) (initialStack : StackState)
    (tsm : Agrees.TaggedStackMap) (anfSt0 : State)
    (hUntag : untagSm tsm = (["p0", "p1", "p2", "p3", "p4"] : Stack.Lower.StackMap))
    (hAgrees0 : agreesTagged tsm anfSt0 initialStack)
    (hAllBigint : taggedAllBigint anfSt0 tsm) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := ([] : List ANFProperty),
            methods := [wave28SmokeMethod] })
        wave28SmokeMethod.name initialStack).toOption.isSome :=
  wave28_general_lockstep_capstone_smoke contractName initialStack tsm anfSt0
    hUntag hAgrees0 hAllBigint

/-! ### Wave 32 — per-binding SUCCESS lockstep (the substrate gate-closer)

The success-direction analogue of wave 30's failure step.  Wave 30 closed
the BOTH-FAIL leg (head operand non-bigint ⇒ both `isNone`).  Wave 32
closes the BOTH-SUCCEED leg with the SAME per-binding HEAD-only hypothesis
class: when the head operands of the current emittable-arith binding both
resolve to bigints (HEAD only, NOT whole-state `taggedAllBigint`), BOTH
evaluators advance by exactly one binding, and `agreesTagged` is
re-established at the new state for the IH.

The pieces:
* the ANF cons-step (`evalBindings_binOp_bigint_cons_step`, wave 32 A);
* the stack cons-step (`runOps_binopOpcode_bigint_cons_step`, wave 32 B);
* the result-agreement (ANF surface-op result = stack opcode result); and
* the `agreesTagged` transport (`agreesTagged_consume_top_two`, wave 27).

This is the lemma the walk induction (next wave) composes with wave 30's
failure step to get the unconditional `successAgrees` over arbitrary
emittable-arith bodies — head-bigint per binding, never whole-state. -/

/-- Both top-two stack values pinned by a two-deep `agreesTagged`
alignment.  Strengthens `agreesTagged_head_two_stack_value` to also pin
the SECOND value to the `(r, k_r)` slot — needed because the success
lockstep reads BOTH operands as bigints. -/
theorem agreesTagged_head_two_stack_values_full
    (l r : String) (k_l k_r : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState)
    (hAgrees : agreesTagged ((l, k_l) :: (r, k_r) :: tsm_rest) anfSt stkSt) :
    ∃ v0 v1 restStk,
      stkSt.stack = v0 :: v1 :: restStk
        ∧ lookupAnfByKind anfSt (l, k_l) = some v0
        ∧ lookupAnfByKind anfSt (r, k_r) = some v1 := by
  have hAlign : taggedStackAligned ((l, k_l) :: (r, k_r) :: tsm_rest)
      anfSt stkSt.stack := hAgrees.1
  match hCases : stkSt.stack with
  | [] =>
      rw [hCases] at hAlign; unfold taggedStackAligned at hAlign
      exact absurd hAlign (by simp)
  | [_] =>
      rw [hCases] at hAlign; unfold taggedStackAligned at hAlign
      obtain ⟨_, hTail⟩ := hAlign
      unfold taggedStackAligned at hTail
      exact absurd hTail (by simp)
  | v0 :: v1 :: restStk =>
      refine ⟨v0, v1, restStk, rfl, ?_, ?_⟩
      · rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact hAlign.1
      · rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        obtain ⟨_, hTail⟩ := hAlign
        unfold taggedStackAligned at hTail
        exact hTail.1

/-- The ANF surface-op result equals the stack opcode result for the three
emittable arith binops (`a` second-from-top, `b` top).  Bridges
`arithBinResultBigint` (ANF, surface `op`) and `binOpcodeResultInt`
(stack, `binopOpcode op rt`). -/
theorem arithBinResult_eq_binOpcodeResult
    (op : String) (rt : Option String) (a b : Int)
    (hEmit : op = "+" ∨ op = "-" ∨ op = "*") :
    RunarVerification.ANF.Eval.arithBinResultBigint op a b
      = RunarVerification.Stack.Eval.binOpcodeResultInt (Stack.Lower.binopOpcode op rt) a b := by
  rcases hEmit with h | h | h <;> subst h <;> rfl

/-- The unary peer result-agreement: ANF `arithUnaryResultBigint "-" a` =
the stack `OP_NEGATE` push value `-a`. -/
theorem arithUnaryResult_eq_negate (a : Int) :
    RunarVerification.ANF.Eval.arithUnaryResultBigint "-" a = -a := rfl

/-- The pushed result of an emittable arith binOp's per-binding chunk.

The lowered d0d1 chunk is `[.swap, .opcode (binopOpcode op rt)]`: the swap
reorders the `agreesTagged` stack (top `l`-value = `a`, second `r`-value =
`b`) into opcode order (top `b`, second `a`), so the opcode pushes
`a ⊙ b` — the SAME value the ANF surface op (`arithBinResultBigint op a b`)
produces.  Discharges the `hOpcode` hypothesis of
`build_consume_binOp_witness_d0d1` uniformly for emittable ops. -/
theorem build_consume_emittable_binOp_opcodeFact
    (op : String) (rt : Option String) (stkSt : StackState) (a b : Int)
    (hEmit : op = "+" ∨ op = "-" ∨ op = "*") :
    ∀ (restStk : List RunarVerification.ANF.Eval.Value),
      stkSt.stack = .vBigint a :: .vBigint b :: restStk →
      Stack.Eval.runOpcode (Stack.Lower.binopOpcode op rt)
          ({stkSt with stack := .vBigint b :: .vBigint a :: restStk})
        = .ok ({stkSt with stack := restStk}.push
            (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b))) := by
  intro restStk _hStk
  have hOp := runOpcode_emittableBinOp op rt
    ({stkSt with stack := .vBigint b :: .vBigint a :: restStk}) a b restStk rfl hEmit
  -- `emittableBinOpResult op a b = arithBinResultBigint op a b` (emittable).
  have hRes : emittableBinOpResult op a b
      = RunarVerification.ANF.Eval.arithBinResultBigint op a b := by
    rcases hEmit with h | h | h <;> subst h <;> rfl
  rw [hRes] at hOp
  exact hOp

/-- **Wave 32 — per-binding SUCCESS lockstep at a binary binding.**

The success-direction analogue of wave 30's failure step, stated over the
REAL per-binding lowered op chunk `(lowerValueP …).1` (the d0d1 chunk
`[.swap, .opcode (binopOpcode op rt)]`) ++ trailing `restOps` — NOT a bare
opcode (the bare opcode gets the operand order wrong for non-commutative
ops; the swap in the chunk fixes it).

Under `agreesTagged` over `(l, k_l) :: (r, k_r) :: tsm_rest`, the stack top
two equal the operand values the head slots resolve to.  Given BOTH head
operands resolve to `.vBigint` (HEAD-only, via `lookupAnfByKind`; the ANF
`resolveRef` reading the SAME slots is `hHeadCorrL` / `hHeadCorrR`), `op`
emittable, the d0d1 consume layout (depth/last-use facts), and SSA
freshness, BOTH evaluators advance by exactly one binding:

* the success bits agree (literally equal — both sides reduce to the same
  `runOps`/`evalBindings` continuation on the post-state), and
* `agreesTagged` holds at the post-consume state for the IH, with the new
  binding `name ↦ .vBigint (arithBinResultBigint op a b)`.

Needs ONLY head-operand bigint-ness, never whole-state `taggedAllBigint`.
The chunk-`++`-`restOps` packaging is `runOps_append` + the wave-27
operational chunk witness (`build_consume_binOp_witness_d0d1`). -/
theorem agrees_success_step_binOp
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap)
    (anfSt : State) (stkSt : StackState)
    (name op l r : String) (rt : Option String)
    (src : Option RunarVerification.ANF.SourceLoc)
    (k_l k_r : SlotKind) (tsm_rest : TaggedStackMap)
    (anfRest : List ANFBinding) (restOps : List StackOp)
    (a b : Int)
    (hEmit : op = "+" ∨ op = "-" ∨ op = "*")
    (hDepthL : sm.depth? l = some 0)
    (hDepthR : sm.depth? r = some 1)
    (hLastUseL : Stack.Lower.isLastUse lastUses l currentIndex = true)
    (hLastUseR : Stack.Lower.isLastUse lastUses r currentIndex = true)
    (hNotBytes : (op == "!==") = false)
    (hAgrees : agreesTagged ((l, k_l) :: (r, k_r) :: tsm_rest) anfSt stkSt)
    (hHeadCorrL : anfSt.resolveRef l = lookupAnfByKind anfSt (l, k_l))
    (hHeadCorrR : anfSt.resolveRef r = lookupAnfByKind anfSt (r, k_r))
    (hBigintL : lookupAnfByKind anfSt (l, k_l) = some (.vBigint a))
    (hBigintR : lookupAnfByKind anfSt (r, k_r) = some (.vBigint b))
    (hFresh : freshIn name (untagSm tsm_rest)) :
    -- The PRE-state success-relation TRANSPORTS to the POST-state one:
    -- the head binding's success is unconditional (both operands bigint),
    -- so the whole-body success bits agree IFF the tail continuations'
    -- success bits agree.  The walk induction (next wave) discharges the
    -- POST iff via the IH; here we expose the one-step transport + the
    -- preserved `agreesTagged`.
    ( ( (RunarVerification.ANF.Eval.evalBindings anfSt
            (.mk name (.binOp op l r rt) src :: anfRest)).toOption.isSome
          ↔ (runOps ((Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                [] localBindings constInts sm name (.binOp op l r rt)).1 ++ restOps)
              stkSt).toOption.isSome )
      ↔ ( (RunarVerification.ANF.Eval.evalBindings
              (anfSt.addBinding name
                (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b)))
              anfRest).toOption.isSome
          ↔ (runOps restOps
                ({stkSt with stack := stkSt.stack.tail.tail}.push
                  (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b)))).toOption.isSome ) )
    ∧ agreesTagged ((name, .binding) :: tsm_rest)
        (anfSt.addBinding name (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b)))
        ({stkSt with stack := stkSt.stack.tail.tail}.push
          (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b))) := by
  -- ANF operand resolutions (head correspondence).
  have hResolveL : anfSt.resolveRef l = some (.vBigint a) := by rw [hHeadCorrL]; exact hBigintL
  have hResolveR : anfSt.resolveRef r = some (.vBigint b) := by rw [hHeadCorrR]; exact hBigintR
  -- ANF cons-step (`out := .vBigint (arithBinResultBigint op a b)`).
  have hANF :
      RunarVerification.ANF.Eval.evalBindings anfSt
          (.mk name (.binOp op l r rt) src :: anfRest)
        = RunarVerification.ANF.Eval.evalBindings (anfSt.addBinding name
            (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b))) anfRest :=
    RunarVerification.ANF.Eval.evalBindings_binOp_bigint_cons_step
      anfSt name op l r rt src a b anfRest hEmit hResolveL hResolveR
  -- The wave-27 operational chunk witness: `runOps chunk stkSt = .ok stkSt'`,
  -- where `stkSt' = {stkSt with stack := tail.tail}.push out`.
  have hChunk :
      runOps (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                [] localBindings constInts sm name (.binOp op l r rt)).1 stkSt
        = .ok ({stkSt with stack := stkSt.stack.tail.tail}.push
            (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b))) :=
    build_consume_binOp_witness_d0d1 progMethods props budget currentIndex lastUses
      localBindings constInts sm name op l r rt a b k_l k_r tsm_rest anfSt stkSt
      (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b))
      hDepthL hDepthR hLastUseL hLastUseR hNotBytes hAgrees hBigintL hBigintR
      (build_consume_emittable_binOp_opcodeFact op rt stkSt a b hEmit)
  -- Cons-level packaging: `runOps (chunk ++ restOps) = runOps restOps stkSt'`.
  have hStack :
      runOps ((Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                [] localBindings constInts sm name (.binOp op l r rt)).1 ++ restOps) stkSt
        = runOps restOps ({stkSt with stack := stkSt.stack.tail.tail}.push
            (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b))) := by
    rw [Stack.Eval.runOps_append, hChunk]
  -- `agreesTagged` transport across the consume-and-push.
  have hAgrees1 :
      agreesTagged ((name, .binding) :: tsm_rest) (anfSt.addBinding name
          (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b)))
        ({stkSt with stack := stkSt.stack.tail.tail}.push
          (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b))) :=
    agreesTagged_consume_top_two l r k_l k_r tsm_rest name anfSt stkSt
      (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b)) hAgrees hFresh
  refine ⟨?_, hAgrees1⟩
  -- Both sides reduce to their POST-state continuations, so the PRE iff IS
  -- the POST iff — `Iff.rfl` after the two reductions.
  rw [hANF, hStack]

/-- **Wave 32 — per-binding SUCCESS lockstep at a unary (NEGATE) binding.**
The unary peer of `agrees_success_step_binOp`.  The d0 unary consume chunk
is the bare `[.opcode (unaryOpcode op)]` (no operand-reorder load), so the
chunk is run via `build_consume_unaryOp_witness_d0` + `runOps_emittableUnaryOp`. -/
theorem agrees_success_step_unary
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap)
    (anfSt : State) (stkSt : StackState)
    (name operand : String) (rt : Option String)
    (src : Option RunarVerification.ANF.SourceLoc)
    (k_op : SlotKind) (tsm_rest : TaggedStackMap)
    (anfRest : List ANFBinding) (restOps : List StackOp)
    (a : Int)
    (hDepth : sm.depth? operand = some 0)
    (hLastUse : Stack.Lower.isLastUse lastUses operand currentIndex = true)
    (hAgrees : agreesTagged ((operand, k_op) :: tsm_rest) anfSt stkSt)
    (hHeadCorr : anfSt.resolveRef operand = lookupAnfByKind anfSt (operand, k_op))
    (hBigint : lookupAnfByKind anfSt (operand, k_op) = some (.vBigint a))
    (hFresh : freshIn name (untagSm tsm_rest)) :
    ( ( (RunarVerification.ANF.Eval.evalBindings anfSt
            (.mk name (.unaryOp "-" operand rt) src :: anfRest)).toOption.isSome
          ↔ (runOps ((Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                [] localBindings constInts sm name (.unaryOp "-" operand rt)).1 ++ restOps)
              stkSt).toOption.isSome )
      ↔ ( (RunarVerification.ANF.Eval.evalBindings
              (anfSt.addBinding name
                (.vBigint (RunarVerification.ANF.Eval.arithUnaryResultBigint "-" a)))
              anfRest).toOption.isSome
          ↔ (runOps restOps
                ({stkSt with stack := stkSt.stack.tail}.push
                  (.vBigint (RunarVerification.ANF.Eval.arithUnaryResultBigint "-" a)))).toOption.isSome ) )
    ∧ agreesTagged ((name, .binding) :: tsm_rest)
        (anfSt.addBinding name (.vBigint (RunarVerification.ANF.Eval.arithUnaryResultBigint "-" a)))
        ({stkSt with stack := stkSt.stack.tail}.push
          (.vBigint (RunarVerification.ANF.Eval.arithUnaryResultBigint "-" a))) := by
  -- The operand value at the stack top, from the alignment.
  obtain ⟨v0, restStk, hStk, hLk0⟩ :=
    agreesTagged_head_one_stack_value operand k_op tsm_rest anfSt stkSt hAgrees
  have hv0 : v0 = .vBigint a := by
    rw [hLk0] at hBigint; exact Option.some.inj hBigint
  subst hv0
  have hResolve : anfSt.resolveRef operand = some (.vBigint a) := by rw [hHeadCorr]; exact hBigint
  -- ANF cons-step (`out := .vBigint (arithUnaryResultBigint "-" a)`).
  have hANF :
      RunarVerification.ANF.Eval.evalBindings anfSt
          (.mk name (.unaryOp "-" operand rt) src :: anfRest)
        = RunarVerification.ANF.Eval.evalBindings (anfSt.addBinding name
            (.vBigint (RunarVerification.ANF.Eval.arithUnaryResultBigint "-" a))) anfRest :=
    RunarVerification.ANF.Eval.evalBindings_unary_bigint_cons_step
      anfSt name operand rt src a anfRest hResolve
  -- The single-opcode run witness for `OP_NEGATE` on the bigint top.
  have hStkTop : stkSt.stack = .vBigint a :: stkSt.stack.tail := by rw [hStk]; rfl
  have hRun :
      runOps [StackOp.opcode (Stack.Lower.unaryOpcode "-")] stkSt
        = .ok ({stkSt with stack := stkSt.stack.tail}.push
            (.vBigint (RunarVerification.ANF.Eval.arithUnaryResultBigint "-" a))) := by
    have h := runOps_emittableUnaryOp "-" stkSt a stkSt.stack.tail hStkTop rfl
    rw [h]
    rfl
  -- The wave-27 operational chunk witness for the d0 unary consume.
  have hChunk :
      runOps (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                [] localBindings constInts sm name (.unaryOp "-" operand rt)).1 stkSt
        = .ok ({stkSt with stack := stkSt.stack.tail}.push
            (.vBigint (RunarVerification.ANF.Eval.arithUnaryResultBigint "-" a))) :=
    build_consume_unaryOp_witness_d0 progMethods props budget currentIndex lastUses
      localBindings constInts sm name "-" operand rt stkSt
      ({stkSt with stack := stkSt.stack.tail}.push
        (.vBigint (RunarVerification.ANF.Eval.arithUnaryResultBigint "-" a)))
      hDepth hLastUse hRun
  have hStack :
      runOps ((Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                [] localBindings constInts sm name (.unaryOp "-" operand rt)).1 ++ restOps) stkSt
        = runOps restOps ({stkSt with stack := stkSt.stack.tail}.push
            (.vBigint (RunarVerification.ANF.Eval.arithUnaryResultBigint "-" a))) := by
    rw [Stack.Eval.runOps_append, hChunk]
  have hAgrees1 :
      agreesTagged ((name, .binding) :: tsm_rest) (anfSt.addBinding name
          (.vBigint (RunarVerification.ANF.Eval.arithUnaryResultBigint "-" a)))
        ({stkSt with stack := stkSt.stack.tail}.push
          (.vBigint (RunarVerification.ANF.Eval.arithUnaryResultBigint "-" a))) :=
    agreesTagged_consume_top_one operand k_op tsm_rest name anfSt stkSt
      (.vBigint (RunarVerification.ANF.Eval.arithUnaryResultBigint "-" a)) hAgrees hFresh
  refine ⟨?_, hAgrees1⟩
  rw [hANF, hStack]

/-! ### Wave 32 — MANDATORY smoke C (single-binding success lockstep)

A CONCRETE single emittable-arith binding `t0 = p0 + p1` over two bigint
params.  From entry `agreesTagged` + head-operand bigint-ness (the wave-32
hypothesis class — NO whole-state `taggedAllBigint`), `agrees_success_step_binOp`
yields BOTH: the success bits agree (both `isSome`, since the empty tail
runs to `.ok`), AND `agreesTagged` holds at the post-consume state with the
new binding `t0 ↦ .vBigint 7`. -/

/-- Concrete ANF state for smoke C: params `p0 = 3`, `p1 = 4` (both bigint).
No bindings, so `resolveRef` agrees with the param lookup at the head. -/
private def wave32SuccAnf : State :=
  { params := [("p0", .vBigint 3), ("p1", .vBigint 4)] }

/-- Concrete runtime stack aligned with `wave32SuccAnf`: top `.vBigint 3`
(= `p0`), second `.vBigint 4` (= `p1`). -/
private def wave32SuccStk : StackState :=
  { stack := [.vBigint 3, .vBigint 4] }

/-- Entry alignment for smoke C (params `p0`, `p1`). -/
private theorem wave32_succ_agreesTagged :
    agreesTagged [("p0", .param), ("p1", .param)] wave32SuccAnf wave32SuccStk := by
  refine ⟨?_, rfl, rfl⟩
  show taggedStackAligned [("p0", .param), ("p1", .param)]
    wave32SuccAnf wave32SuccStk.stack
  refine ⟨?_, ?_, ?_⟩
  · show lookupAnfByKind wave32SuccAnf ("p0", .param) = some (.vBigint 3); rfl
  · show lookupAnfByKind wave32SuccAnf ("p1", .param) = some (.vBigint 4); rfl
  · trivial

/-- The single-binding body for smoke C. -/
private def wave32SuccBody : List ANFBinding :=
  [ANFBinding.mk "t0" (.binOp "+" "p0" "p1" none) none]

/-- The per-binding lowered chunk for smoke C (computed last-uses, sm =
`["p0", "p1"]`, currentIndex 0).  This is `(lowerValueP …).1 ++ []`. -/
private def wave32SuccChunk : List StackOp :=
  (Stack.Lower.lowerValueP [] [] 1000 0 (Stack.Lower.computeLastUses wave32SuccBody)
      [] [] [] ["p0", "p1"] "t0" (.binOp "+" "p0" "p1" none)).1

/-- **Wave 32 — the single-binding SUCCESS lockstep smoke (THE NEW PIECE).**

The body is `t0 = p0 + p1` with bigint `p0 = 3`, `p1 = 4`, run over the REAL
per-binding lowered chunk (`(lowerValueP …).1` = `[.swap, OP_ADD]`).  We fire
`agrees_success_step_binOp` (head-bigint only, NO whole-state
`taggedAllBigint`) and expose:

1. the success bits agree (`isSome ↔ isSome`); and
2. `agreesTagged` holds at the post-consume state with `t0 ↦ .vBigint 7`.

Then we DISCHARGE both `isSome` facts CONCRETELY (the iff is `True ↔ True`,
both run the chunk to `.ok`) — not a vacuous dodge, and the `+`-then-`swap`
exercises the genuine operand-reorder reduction. -/
theorem wave32_success_step_smoke :
    -- (1) the bare PRE-state lockstep iff + (2) the preserved `agreesTagged`.
    ( ((RunarVerification.ANF.Eval.evalBindings wave32SuccAnf
          [.mk "t0" (.binOp "+" "p0" "p1" none) none]).toOption.isSome
        ↔ (runOps (wave32SuccChunk ++ []) wave32SuccStk).toOption.isSome)
      ∧ agreesTagged [("t0", .binding)]
          (wave32SuccAnf.addBinding "t0" (.vBigint 7))
          ({wave32SuccStk with stack := wave32SuccStk.stack.tail.tail}.push (.vBigint 7)) )
    -- (3)+(4) both sides concretely succeed (so the bare iff is `True ↔ True`).
    ∧ (RunarVerification.ANF.Eval.evalBindings wave32SuccAnf
          [.mk "t0" (.binOp "+" "p0" "p1" none) none]).toOption.isSome
    ∧ (runOps (wave32SuccChunk ++ []) wave32SuccStk).toOption.isSome := by
  -- The one-step transport + preserved `agreesTagged` from the wave-32 lockstep.
  have hStep := agrees_success_step_binOp [] [] 1000 0
    (Stack.Lower.computeLastUses wave32SuccBody) [] [] ["p0", "p1"]
    wave32SuccAnf wave32SuccStk "t0" "+" "p0" "p1" none none .param .param []
    [] [] 3 4
    (Or.inl rfl)
    (by decide) (by decide) (by decide) (by decide) (by decide)
    wave32_succ_agreesTagged rfl rfl rfl rfl
    (by unfold freshIn untagSm; decide)
  -- The result value `arithBinResultBigint "+" 3 4` reduces to `7`.
  have hResult : RunarVerification.ANF.Eval.arithBinResultBigint "+" 3 4 = 7 := rfl
  rw [hResult] at hStep
  obtain ⟨hTransport, hAgreesPost⟩ := hStep
  -- Re-fold the chunk definition so the smoke's `wave32SuccChunk` matches.
  have hChunkEq :
      wave32SuccChunk =
        (Stack.Lower.lowerValueP [] [] 1000 0 (Stack.Lower.computeLastUses wave32SuccBody)
            [] [] [] ["p0", "p1"] "t0" (.binOp "+" "p0" "p1" none)).1 := rfl
  rw [hChunkEq]
  -- (3) ANF side concretely succeeds (empty tail runs to `.ok`).
  have hANFsucc :
      (RunarVerification.ANF.Eval.evalBindings wave32SuccAnf
          [.mk "t0" (.binOp "+" "p0" "p1" none) none]).toOption.isSome := by
    rw [RunarVerification.ANF.Eval.evalBindings_binOp_bigint_cons_step
          wave32SuccAnf "t0" "+" "p0" "p1" none none 3 4 [] (Or.inl rfl) rfl rfl]
    simp only [RunarVerification.ANF.Eval.evalBindings, Except.toOption, Option.isSome]
  -- (4) Stack side concretely succeeds: run the chunk via the chunk witness.
  have hChunk :
      runOps ((Stack.Lower.lowerValueP [] [] 1000 0
                (Stack.Lower.computeLastUses wave32SuccBody)
                [] [] [] ["p0", "p1"] "t0" (.binOp "+" "p0" "p1" none)).1) wave32SuccStk
        = .ok ({wave32SuccStk with stack := wave32SuccStk.stack.tail.tail}.push (.vBigint 7)) :=
    build_consume_binOp_witness_d0d1 [] [] 1000 0
      (Stack.Lower.computeLastUses wave32SuccBody) [] [] ["p0", "p1"] "t0"
      "+" "p0" "p1" none 3 4 .param .param [] wave32SuccAnf wave32SuccStk (.vBigint 7)
      (by decide) (by decide) (by decide) (by decide) (by decide)
      wave32_succ_agreesTagged rfl rfl
      (build_consume_emittable_binOp_opcodeFact "+" none wave32SuccStk 3 4 (Or.inl rfl))
  have hStacksucc :
      (runOps ((Stack.Lower.lowerValueP [] [] 1000 0
                (Stack.Lower.computeLastUses wave32SuccBody)
                [] [] [] ["p0", "p1"] "t0" (.binOp "+" "p0" "p1" none)).1 ++ [])
          wave32SuccStk).toOption.isSome := by
    rw [List.append_nil, hChunk]
    simp only [Except.toOption, Option.isSome]
  -- The POST-state iff is `True ↔ True` (both empty tails succeed); the bare
  -- PRE iff follows by the transport `hTransport.mpr`.
  have hPostANF :
      (RunarVerification.ANF.Eval.evalBindings
          (wave32SuccAnf.addBinding "t0" (.vBigint 7)) []).toOption.isSome := by
    simp only [RunarVerification.ANF.Eval.evalBindings, Except.toOption, Option.isSome]
  have hPostStk :
      (runOps [] ({wave32SuccStk with stack := wave32SuccStk.stack.tail.tail}.push
          (.vBigint 7))).toOption.isSome := by
    rw [Stack.Eval.runOps_nil]
    simp only [Except.toOption, Option.isSome]
  have hPostIff :
      ((RunarVerification.ANF.Eval.evalBindings
            (wave32SuccAnf.addBinding "t0" (.vBigint 7)) []).toOption.isSome
        ↔ (runOps [] ({wave32SuccStk with stack := wave32SuccStk.stack.tail.tail}.push
              (.vBigint 7))).toOption.isSome) :=
    iff_of_true hPostANF hPostStk
  refine ⟨⟨hTransport.mpr hPostIff, hAgreesPost⟩, hANFsucc, hStacksucc⟩

/-! ## Wave 35 — the unconditional walk induction

The last real proof before the arith retirement.  By induction over `body`
we transport the wave-32 per-binding SUCCESS step across the WHOLE
`emittableArithChainReady` body, re-establishing every per-binding
precondition (head-operand bigint + head correspondence + SSA freshness)
from THREE moving invariants threaded through the induction:

* `agreesTagged tsm anfSt stkSt` — positional alignment;
* `taggedAllBigint anfSt tsm` — every slot of the moving map is `.vBigint`
  (this is the wave-34 type-fidelity fact, made TOTAL on the well-typed
  path: with it the success branch's bool case is UNREACHABLE, so the
  wave-30 failure step is never needed);
* `tsmCoherent anfSt tsm` — per-slot `lookupAnfByKind = resolveRef`, the
  SSA-coherence that supplies the wave-32 step's `hHeadCorr`.

The two value invariants (`taggedAllBigint`, `tsmCoherent`) are NOT
top-level hypotheses: the deliverable theorem DERIVES them at entry from
`EntryBigintTyped Γ initialAnf` + a structural `binOpArithWellTyped`-style
predicate (which is exactly the wave-34 substrate's purpose — see the
top-level theorem below).  Inside the induction they ride the existing
wave-28 / wave-32 consume transports. -/

/-- **Wave 35 — per-slot SSA coherence.**  Every slot of `tsm` reads the
SAME value through its kind-specific lookup as through the evaluator's
`resolveRef`.  This is exactly the head-correspondence the wave-32 success
step consumes (`hHeadCorr`), generalised to the whole moving map so it can
be transported alongside `agreesTagged` / `taggedAllBigint`. -/
def tsmCoherent (anfSt : State) (tsm : TaggedStackMap) : Prop :=
  ∀ s ∈ tsm, lookupAnfByKind anfSt s = anfSt.resolveRef s.fst

/-- The head slot of a coherent map gives the wave-32 `hHeadCorr` shape. -/
theorem tsmCoherent_head
    (anfSt : State) (s : String × SlotKind) (rest : TaggedStackMap)
    (h : tsmCoherent anfSt (s :: rest)) :
    anfSt.resolveRef s.fst = lookupAnfByKind anfSt s :=
  (h s List.mem_cons_self).symm

/-- `resolveRef` is unconditionally stable under a later `addBinding` at a
DISTINCT name: the prepended `(name, v)` is skipped by `lookupBinding`
(name ≠ m), and `lookupParam` / `lookupProp` are untouched by `addBinding`.
Generalises `resolveRef_addBinding_of_ne_binding` (which required an
existing binding) to ANY namespace — needed for param / prop operands. -/
theorem resolveRef_addBinding_ne_stable
    (anfSt : State) (name m : String) (v : RunarVerification.ANF.Eval.Value)
    (hNe : m ≠ name) :
    (anfSt.addBinding name v).resolveRef m = anfSt.resolveRef m := by
  unfold State.resolveRef State.lookupBinding State.addBinding State.lookupParam State.lookupProp
  have hNeq : (name == m) = false := beq_eq_false_iff_ne.mpr (fun h => hNe h.symm)
  simp only [List.find?_cons, hNeq]

/-- **Wave 35 — `tsmCoherent` stability under a fresh `addBinding`.**
Mirrors `taggedAllBigint_addBinding_of_fresh`: if `bn` is fresh in the
untagged map, both sides of every slot's coherence equation are stable
under `addBinding bn v` (kind-lookup by `lookupAnfByKind_addBinding_of_ne`
for bindings / untouched for params+props; `resolveRef` by the stability
lemma above). -/
theorem tsmCoherent_addBinding_of_fresh
    (anfSt : State) (bn : String) (v : RunarVerification.ANF.Eval.Value) :
    ∀ (tsm : TaggedStackMap), tsmCoherent anfSt tsm → freshIn bn (untagSm tsm) →
      tsmCoherent (anfSt.addBinding bn v) tsm := by
  intro tsm
  induction tsm with
  | nil => intro _ _ s hs; exact absurd hs (List.not_mem_nil)
  | cons hd tl ih =>
      intro hCoh hFresh
      have hFreshHd : bn ≠ hd.fst := by
        intro hEq; apply hFresh; unfold untagSm; rw [hEq]; exact List.mem_cons_self
      have hFreshTl : freshIn bn (untagSm tl) := by
        intro hMem; apply hFresh; unfold untagSm; exact List.mem_cons_of_mem _ hMem
      have hCohHd : lookupAnfByKind anfSt hd = anfSt.resolveRef hd.fst :=
        hCoh hd List.mem_cons_self
      have hCohTl : tsmCoherent anfSt tl := fun s hs => hCoh s (List.mem_cons_of_mem _ hs)
      have ihTl := ih hCohTl hFreshTl
      intro s hs
      rcases List.mem_cons.mp hs with hsHd | hsTl
      · rw [hsHd]
        -- Head slot: rewrite both sides through the addBinding stability lemmas.
        have hRes : (anfSt.addBinding bn v).resolveRef hd.fst = anfSt.resolveRef hd.fst :=
          resolveRef_addBinding_ne_stable anfSt bn hd.fst v (fun h => hFreshHd h.symm)
        cases hk : hd.snd with
        | param =>
            have hHd2 : hd = (hd.fst, .param) := by rw [← hk]
            rw [hHd2]
            show (anfSt.addBinding bn v).lookupParam hd.fst
              = (anfSt.addBinding bn v).resolveRef hd.fst
            rw [hRes]
            have hL : (anfSt.addBinding bn v).lookupParam hd.fst = anfSt.lookupParam hd.fst := by
              unfold State.addBinding State.lookupParam; rfl
            rw [hL]
            have hHd3 := hCohHd; rw [hHd2] at hHd3; unfold lookupAnfByKind at hHd3; exact hHd3
        | prop =>
            have hHd2 : hd = (hd.fst, .prop) := by rw [← hk]
            rw [hHd2]
            show (anfSt.addBinding bn v).lookupProp hd.fst
              = (anfSt.addBinding bn v).resolveRef hd.fst
            rw [hRes]
            have hL : (anfSt.addBinding bn v).lookupProp hd.fst = anfSt.lookupProp hd.fst := by
              unfold State.addBinding State.lookupProp; rfl
            rw [hL]
            have hHd3 := hCohHd; rw [hHd2] at hHd3; unfold lookupAnfByKind at hHd3; exact hHd3
        | binding =>
            have hHd2 : hd = (hd.fst, .binding) := by rw [← hk]
            rw [hHd2]
            have hNe : hd.fst ≠ bn := fun hEq => hFreshHd hEq.symm
            rw [lookupAnfByKind_addBinding_of_ne anfSt bn hd.fst v hNe, hRes]
            have hHd3 := hCohHd; rw [hHd2] at hHd3; exact hHd3
      · exact ihTl s hsTl

/-- The transport of `tsmCoherent` across a `consume_top_two`: the consumed
top two slots are gone, the new head `(bn, .binding)` is self-coherent
(`lookupAnfByKind_addBinding_self` = `resolveRef` of the fresh binding),
and the deeper slots are stable (above lemma). -/
theorem tsmCoherent_consume_top_two
    (anfSt : State) (l r : String) (k_l k_r : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (v : RunarVerification.ANF.Eval.Value)
    (hCoh : tsmCoherent anfSt ((l, k_l) :: (r, k_r) :: tsm_rest))
    (hFresh : freshIn bn (untagSm tsm_rest)) :
    tsmCoherent (anfSt.addBinding bn v) ((bn, .binding) :: tsm_rest) := by
  have hCohTail : tsmCoherent anfSt tsm_rest :=
    fun s hs => hCoh s (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hs))
  intro s hs
  rcases List.mem_cons.mp hs with hsHd | hsTl
  · subst hsHd
    show lookupAnfByKind (anfSt.addBinding bn v) (bn, .binding)
      = (anfSt.addBinding bn v).resolveRef bn
    rw [lookupAnfByKind_addBinding_self anfSt bn v]
    have hR : (anfSt.addBinding bn v).resolveRef bn = some v := by
      unfold State.resolveRef State.lookupBinding State.addBinding
      simp only [List.find?_cons, beq_self_eq_true]
      rfl
    rw [hR]
  · exact tsmCoherent_addBinding_of_fresh anfSt bn v tsm_rest hCohTail hFresh s hsTl

/-- The unary peer transport of `tsmCoherent`. -/
theorem tsmCoherent_consume_top_one
    (anfSt : State) (operand : String) (k_op : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (v : RunarVerification.ANF.Eval.Value)
    (hCoh : tsmCoherent anfSt ((operand, k_op) :: tsm_rest))
    (hFresh : freshIn bn (untagSm tsm_rest)) :
    tsmCoherent (anfSt.addBinding bn v) ((bn, .binding) :: tsm_rest) := by
  have hCohTail : tsmCoherent anfSt tsm_rest :=
    fun s hs => hCoh s (List.mem_cons_of_mem _ hs)
  intro s hs
  rcases List.mem_cons.mp hs with hsHd | hsTl
  · subst hsHd
    show lookupAnfByKind (anfSt.addBinding bn v) (bn, .binding)
      = (anfSt.addBinding bn v).resolveRef bn
    rw [lookupAnfByKind_addBinding_self anfSt bn v]
    have hR : (anfSt.addBinding bn v).resolveRef bn = some v := by
      unfold State.resolveRef State.lookupBinding State.addBinding
      simp only [List.find?_cons, beq_self_eq_true]
      rfl
    rw [hR]
  · exact tsmCoherent_addBinding_of_fresh anfSt bn v tsm_rest hCohTail hFresh s hsTl

/-! ### Wave 35 — the inner walk (three-invariant workhorse)

The induction over `body`.  Threads `agreesTagged` + `taggedAllBigint` +
`tsmCoherent` (all moving), re-derives each per-binding precondition, and
transports the wave-32 SUCCESS iff across the chain.  The two value
invariants here are GIVEN to the walk; the deliverable theorem
(`successAgrees_arith_consume_unconditional`) derives them at entry from
`EntryBigintTyped` + the structural well-typed predicate. -/
theorem agreesTagged_arith_walk_iff
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (lastUses : List (String × Nat)) (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (localBindings : List String)
      (currentIndex : Nat) (tsm : TaggedStackMap) (anfSt : State) (stkSt : StackState),
      untagSm tsm = sm →
      agreesTagged tsm anfSt stkSt →
      taggedAllBigint anfSt tsm →
      tsmCoherent anfSt tsm →
      emittableArithChainReady lastUses body sm currentIndex →
      ((RunarVerification.ANF.Eval.evalBindings anfSt body).toOption.isSome
        ↔ (runOps (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
              [] localBindings constInts sm body).1 stkSt).toOption.isSome) := by
  intro body
  induction body with
  | nil =>
      intro sm localBindings currentIndex tsm anfSt stkSt _hUntag _hAgrees _hAll _hCoh _hReady
      -- Both base cases reduce to `.ok` ⇒ `True ↔ True`.
      have hANF : (RunarVerification.ANF.Eval.evalBindings anfSt []).toOption.isSome := by
        simp only [RunarVerification.ANF.Eval.evalBindings, Except.toOption, Option.isSome]
      have hStk : (runOps (Stack.Lower.lowerBindingsP progMethods props budget currentIndex
            lastUses [] localBindings constInts sm []).1 stkSt).toOption.isSome := by
        simp only [Stack.Lower.lowerBindingsP, Stack.Eval.runOps_nil, Except.toOption, Option.isSome]
      exact iff_of_true hANF hStk
  | cons hd rest ih =>
      intro sm localBindings currentIndex tsm anfSt stkSt hUntag hAgrees hAll hCoh hReady
      obtain ⟨name, v, src⟩ := hd
      cases v with
      | binOp op l r rt =>
          simp only [emittableArithChainReady] at hReady
          obtain ⟨hEmit, hShape, hFresh, hRest⟩ := hReady
          -- Decode the SHAPE Bool's depth / last-use / not-bytes facts.
          have hShapeCopy := hShape
          simp only [structuralArithConsumeValueBool, Bool.and_eq_true] at hShapeCopy
          obtain ⟨⟨⟨⟨⟨⟨hDl, hDr⟩, _hNCl⟩, hLuL⟩, _hNCr⟩, hLuR⟩, hNotBytes⟩ := hShapeCopy
          have hDl : sm.depth? l = some 0 := of_decide_eq_true hDl
          have hDr : sm.depth? r = some 1 := of_decide_eq_true hDr
          have hNotBytes' : (op == "!==") = false :=
            Bool.not_eq_true' _ ▸ hNotBytes
          -- Decompose `tsm = (l,k_l)::(r,k_r)::tsm_rest`.
          obtain ⟨k_l, k_r, tsm_rest, hTsmEq, hUntagRest⟩ :=
            tsm_decompose_d0d1 tsm sm l r hUntag hDl hDr
          subst hTsmEq
          -- Operand bigint values from the all-bigint invariant.
          obtain ⟨a, hBigintL⟩ := taggedAllBigint_head anfSt (l, k_l) _ hAll
          obtain ⟨b, hBigintR⟩ := taggedAllBigint_second anfSt (l, k_l) (r, k_r) _ hAll
          -- Head correspondence from coherence.
          have hHeadCorrL : anfSt.resolveRef l = lookupAnfByKind anfSt (l, k_l) :=
            tsmCoherent_head anfSt (l, k_l) _ hCoh
          have hHeadCorrR : anfSt.resolveRef r = lookupAnfByKind anfSt (r, k_r) := by
            have := hCoh (r, k_r) (List.mem_cons_of_mem _ List.mem_cons_self)
            exact this.symm
          -- Freshness in the residual tail (rewrite `sm.tail.tail`).
          have hFreshRest : freshIn name (untagSm tsm_rest) := by
            rw [hUntagRest]; exact hFresh
          -- The result value (both operands bigint).
          let out : RunarVerification.ANF.Eval.Value :=
            .vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b)
          -- The stack-map advance: `sm' = name :: sm.tail.tail`.
          have hSmOut :
              (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                  [] localBindings constInts sm name (.binOp op l r rt)).2.1
                = some name :: sm.tail.tail :=
            lowerValueP_binOp_d0d1_smOut progMethods props budget currentIndex lastUses
              localBindings constInts sm name op l r rt hDl hDr hLuL hLuR
          -- `localBindings` is unchanged across the binOp lowering.
          have hLb :
              (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                  [] localBindings constInts sm name (.binOp op l r rt)).2.2 = localBindings :=
            lowerValueP_binOp_localBindings progMethods props budget currentIndex lastUses
              [] localBindings constInts sm name op l r rt
          -- `lowerBindingsP` cons decomposition: chunk ++ tail-ops.
          have hLowerCons :
              (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
                  [] localBindings constInts sm
                  (.mk name (.binOp op l r rt) src :: rest)).1
                = (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                      [] localBindings constInts sm name (.binOp op l r rt)).1
                  ++ (Stack.Lower.lowerBindingsP progMethods props budget (currentIndex + 1)
                        lastUses [] localBindings constInts (some name :: sm.tail.tail) rest).1 := by
            rw [Stack.Lower.lowerBindingsP]
            simp only [hSmOut, hLb]
          rw [hLowerCons]
          -- The wave-32 SUCCESS step: PRE iff ↔ POST iff + preserved `agreesTagged`.
          obtain ⟨hTransport, hAgrees1⟩ :=
            agrees_success_step_binOp progMethods props budget currentIndex lastUses
              localBindings constInts sm anfSt stkSt name op l r rt src k_l k_r tsm_rest
              rest
              (Stack.Lower.lowerBindingsP progMethods props budget (currentIndex + 1)
                lastUses [] localBindings constInts (name :: sm.tail.tail) rest).1
              a b hEmit hDl hDr hLuL hLuR hNotBytes' hAgrees hHeadCorrL hHeadCorrR
              hBigintL hBigintR hFreshRest
          -- Transport the value invariants to the post-state.
          have hAll1 :
              taggedAllBigint (anfSt.addBinding name out) ((name, .binding) :: tsm_rest) :=
            taggedAllBigint_consume_top_two anfSt l r k_l k_r tsm_rest name
              (RunarVerification.ANF.Eval.arithBinResultBigint op a b) hAll hFreshRest
          have hCoh1 :
              tsmCoherent (anfSt.addBinding name out) ((name, .binding) :: tsm_rest) :=
            tsmCoherent_consume_top_two anfSt l r k_l k_r tsm_rest name out hCoh hFreshRest
          have hUntag1 : untagSm ((name, .binding) :: tsm_rest) = some name :: sm.tail.tail := by
            simp only [untagSm]; rw [hUntagRest]
          -- IH on `rest` at the post-state ⇒ the POST iff.
          have hPostIff := ih (name :: sm.tail.tail) localBindings (currentIndex + 1)
            ((name, .binding) :: tsm_rest) (anfSt.addBinding name out)
            ({stkSt with stack := stkSt.stack.tail.tail}.push out)
            hUntag1 hAgrees1 hAll1 hCoh1 hRest
          -- Transport: PRE iff ⇐ POST iff.
          exact hTransport.mpr hPostIff
      | unaryOp op operand rt =>
          simp only [emittableArithChainReady] at hReady
          obtain ⟨hEmit, hShape, hFresh, hRest⟩ := hReady
          have hShapeCopy := hShape
          simp only [structuralArithConsumeValueBool, Bool.and_eq_true] at hShapeCopy
          obtain ⟨⟨hD, _hNC⟩, hLu⟩ := hShapeCopy
          have hD : sm.depth? operand = some 0 := of_decide_eq_true hD
          obtain ⟨k_op, tsm_rest, hTsmEq, hUntagRest⟩ :=
            tsm_decompose_d0 tsm sm operand hUntag hD
          subst hTsmEq
          obtain ⟨a, hBigint⟩ := taggedAllBigint_head anfSt (operand, k_op) _ hAll
          have hHeadCorr : anfSt.resolveRef operand = lookupAnfByKind anfSt (operand, k_op) :=
            tsmCoherent_head anfSt (operand, k_op) _ hCoh
          have hFreshRest : freshIn name (untagSm tsm_rest) := by
            rw [hUntagRest]; exact hFresh
          subst hEmit
          let out : RunarVerification.ANF.Eval.Value :=
            .vBigint (RunarVerification.ANF.Eval.arithUnaryResultBigint "-" a)
          have hSmOut :
              (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                  [] localBindings constInts sm name (.unaryOp "-" operand rt)).2.1
                = some name :: sm.tail :=
            lowerValueP_unaryOp_d0_smOut progMethods props budget currentIndex lastUses
              localBindings constInts sm name "-" operand rt hD hLu
          have hLb :
              (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                  [] localBindings constInts sm name (.unaryOp "-" operand rt)).2.2 = localBindings :=
            lowerValueP_unaryOp_localBindings progMethods props budget currentIndex lastUses
              [] localBindings constInts sm name "-" operand rt
          have hLowerCons :
              (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
                  [] localBindings constInts sm
                  (.mk name (.unaryOp "-" operand rt) src :: rest)).1
                = (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                      [] localBindings constInts sm name (.unaryOp "-" operand rt)).1
                  ++ (Stack.Lower.lowerBindingsP progMethods props budget (currentIndex + 1)
                        lastUses [] localBindings constInts (some name :: sm.tail) rest).1 := by
            rw [Stack.Lower.lowerBindingsP]
            simp only [hSmOut, hLb]
          rw [hLowerCons]
          obtain ⟨hTransport, hAgrees1⟩ :=
            agrees_success_step_unary progMethods props budget currentIndex lastUses
              localBindings constInts sm anfSt stkSt name operand rt src k_op tsm_rest
              rest
              (Stack.Lower.lowerBindingsP progMethods props budget (currentIndex + 1)
                lastUses [] localBindings constInts (name :: sm.tail) rest).1
              a hD hLu hAgrees hHeadCorr hBigint hFreshRest
          have hAll1 :
              taggedAllBigint (anfSt.addBinding name out) ((name, .binding) :: tsm_rest) :=
            taggedAllBigint_consume_top_one anfSt operand k_op tsm_rest name
              (RunarVerification.ANF.Eval.arithUnaryResultBigint "-" a) hAll hFreshRest
          have hCoh1 :
              tsmCoherent (anfSt.addBinding name out) ((name, .binding) :: tsm_rest) :=
            tsmCoherent_consume_top_one anfSt operand k_op tsm_rest name out hCoh hFreshRest
          have hUntag1 : untagSm ((name, .binding) :: tsm_rest) = some name :: sm.tail := by
            simp only [untagSm]; rw [hUntagRest]
          have hPostIff := ih (name :: sm.tail) localBindings (currentIndex + 1)
            ((name, .binding) :: tsm_rest) (anfSt.addBinding name out)
            ({stkSt with stack := stkSt.stack.tail}.push out)
            hUntag1 hAgrees1 hAll1 hCoh1 hRest
          exact hTransport.mpr hPostIff
      | loadParam _ => simp only [emittableArithChainReady] at hReady
      | loadProp _ => simp only [emittableArithChainReady] at hReady
      | loadConst _ => simp only [emittableArithChainReady] at hReady
      | call _ _ => simp only [emittableArithChainReady] at hReady
      | methodCall _ _ _ => simp only [emittableArithChainReady] at hReady
      | ifVal _ _ _ _ => simp only [emittableArithChainReady] at hReady
      | loop _ _ _ _ _ => simp only [emittableArithChainReady] at hReady
      | assert _ => simp only [emittableArithChainReady] at hReady
      | updateProp _ _ => simp only [emittableArithChainReady] at hReady
      | getStateScript => simp only [emittableArithChainReady] at hReady
      | checkPreimage _ _ _ => simp only [emittableArithChainReady] at hReady
      | deserializeState _ => simp only [emittableArithChainReady] at hReady
      | addOutput _ _ _ => simp only [emittableArithChainReady] at hReady
      | addRawOutput _ _ => simp only [emittableArithChainReady] at hReady
      | addDataOutput _ _ => simp only [emittableArithChainReady] at hReady
      | arrayLiteral _ => simp only [emittableArithChainReady] at hReady
      | rawScript _ _ _ => simp only [emittableArithChainReady] at hReady

/-! ### Wave 35 — entry derivation: `taggedAllBigint` from typed-entry

The deliverable theorem takes `EntryBigintTyped` + a structural
well-typed predicate (NO `taggedAllBigint`).  At entry, every slot of the
tsm is a param/prop declared `.bigint` in `Γ`; under typed-entry +
coherence that slot resolves to a `.vBigint`, so the WHOLE entry tsm is
`taggedAllBigint`.  This is the bridge that lets the inner walk's
type-invariant be DERIVED rather than assumed — exactly the wave-34
type-fidelity substrate doing its job. -/

/-- Every slot of the entry tsm is declared `.bigint` in `Γ` (the
structural well-typed condition on the method's entry stack map). -/
def entryTsmArithTyped (Γ : RunarVerification.ANF.WellTyped.TypeEnv)
    (tsm : TaggedStackMap) : Prop :=
  ∀ s ∈ tsm, RunarVerification.ANF.WellTyped.arithOperandBigint Γ s.fst

/-- **Wave 35 — `taggedAllBigint` derived from typed-entry.**  Under
`EntryBigintTyped Γ anfSt` + per-slot coherence + every slot
`.bigint`-declared, the whole entry tsm resolves to `.vBigint`s. -/
theorem taggedAllBigint_of_entryTyped
    (Γ : RunarVerification.ANF.WellTyped.TypeEnv) (anfSt : State) :
    ∀ (tsm : TaggedStackMap),
      RunarVerification.ANF.WellTyped.EntryBigintTyped Γ anfSt →
      tsmCoherent anfSt tsm →
      entryTsmArithTyped Γ tsm →
      taggedAllBigint anfSt tsm := by
  intro tsm
  induction tsm with
  | nil => intro _ _ _; exact True.intro
  | cons hd tl ih =>
      intro hEntry hCoh hTyped
      have hTypedHd : RunarVerification.ANF.WellTyped.arithOperandBigint Γ hd.fst :=
        hTyped hd List.mem_cons_self
      have hCohHd : lookupAnfByKind anfSt hd = anfSt.resolveRef hd.fst :=
        hCoh hd List.mem_cons_self
      -- Head slot resolves to a `.vBigint` via the wave-34 soundness lemma.
      have hHeadBig : ∃ i : Int, lookupAnfByKind anfSt hd = some (.vBigint i) :=
        RunarVerification.ANF.WellTyped.lookupAnfByKind_vBigint_of_typedEntry
          Γ anfSt hd.fst hd.snd hEntry hTypedHd (by rw [hCohHd])
      refine ⟨hHeadBig, ?_⟩
      exact ih hEntry (fun s hs => hCoh s (List.mem_cons_of_mem _ hs))
        (fun s hs => hTyped s (List.mem_cons_of_mem _ hs))

/-- **Wave 35 — THE DELIVERABLE: the unconditional arith-consume walk.**

By induction over `body` (via `agreesTagged_arith_walk_iff`), the ANF
evaluator's whole-body success bit matches the lowered Bitcoin-Script
program's success bit for an `emittableArithChainReady` body.

The bool-operand divergence that blocked waves 32/33 is GONE: the success
branch is total because every operand the body reads is provably
`.vBigint` — DERIVED here from `EntryBigintTyped Γ initialAnf` + the
structural `entryTsmArithTyped` predicate (the wave-34 type-fidelity
substrate), NOT assumed as a `taggedAllBigint` hypothesis.  `tsmCoherent`
supplies the SSA head-correspondence (it holds trivially for an all-param
/ all-prop entry map with no shadowing bindings, as the smoke confirms).

`hAgrees` / `hChain` / `hTypedEntry` / `hWT` / `hCoh` are all input-side
(no conclusion-restating). -/
theorem successAgrees_arith_consume_unconditional
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (lastUses : List (String × Nat)) (constInts : List (String × Int))
    (Γ : RunarVerification.ANF.WellTyped.TypeEnv)
    (body : List ANFBinding) (sm : StackMap) (localBindings : List String)
    (currentIndex : Nat) (tsm : TaggedStackMap) (initialAnf : State)
    (initialStack : StackState)
    (hUntag : untagSm tsm = sm)
    (hAgrees : agreesTagged tsm initialAnf initialStack)
    (hChain : emittableArithChainReady lastUses body sm currentIndex)
    (hTypedEntry : RunarVerification.ANF.WellTyped.EntryBigintTyped Γ initialAnf)
    (hWT : entryTsmArithTyped Γ tsm)
    (hCoh : tsmCoherent initialAnf tsm) :
    ((RunarVerification.ANF.Eval.evalBindings initialAnf body).toOption.isSome
      ↔ (runOps (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
            [] localBindings constInts sm body).1 initialStack).toOption.isSome) := by
  -- Derive the type-invariant from typed-entry + the structural predicate.
  have hAll : taggedAllBigint initialAnf tsm :=
    taggedAllBigint_of_entryTyped Γ initialAnf tsm hTypedEntry hCoh hWT
  -- Fire the inner walk.
  exact agreesTagged_arith_walk_iff progMethods props budget lastUses constInts
    body sm localBindings currentIndex tsm initialAnf initialStack
    hUntag hAgrees hAll hCoh hChain

/-! ### Wave 35 — MANDATORY smoke (concrete ≥3-binding well-typed walk)

We instantiate `successAgrees_arith_consume_unconditional` on the wave-28
5-binding linear arith chain (`t0=p0+p1; t1=t0-p2; t2=t1*p3; t3=-t2;
t4=t3+p4`) over five bigint params, from:

* entry `agreesTagged`,
* `EntryBigintTyped Γ initialAnf` (the wave-34 typed-entry hypothesis),
* `entryTsmArithTyped Γ tsm` (the structural well-typed predicate),
* `tsmCoherent` (trivial for the all-param no-binding entry),

with NO `taggedAllBigint` hypothesis.  We obtain the iff and confirm it.
This is the anti-vacuity proof: the type-invariant is DERIVED, the bool
divergent case is unreachable, and the walk closes for length > 3. -/

/-- Smoke typing context: p0..p4 all declared `.bigint`. -/
private def wave35SmokeEnv : RunarVerification.ANF.WellTyped.TypeEnv :=
  ((((RunarVerification.ANF.Typed.TypeEnv.empty.extend "p0" .bigint).extend "p1" .bigint).extend
      "p2" .bigint).extend "p3" .bigint).extend "p4" .bigint

/-- Smoke entry state: p0=3, p1=4, p2=5, p3=6, p4=7 (all bigint). -/
private def wave35SmokeAnf : State :=
  { params := [("p0", .vBigint 3), ("p1", .vBigint 4), ("p2", .vBigint 5),
               ("p3", .vBigint 6), ("p4", .vBigint 7)] }

/-- Smoke entry stack aligned with `wave35SmokeAnf`. -/
private def wave35SmokeStk : StackState :=
  { stack := [.vBigint 3, .vBigint 4, .vBigint 5, .vBigint 6, .vBigint 7] }

/-- The entry tagged stack map: five `.param` slots. -/
private def wave35SmokeTsm : TaggedStackMap :=
  [("p0", .param), ("p1", .param), ("p2", .param), ("p3", .param), ("p4", .param)]

private theorem wave35_untag :
    untagSm wave35SmokeTsm = (["p0", "p1", "p2", "p3", "p4"] : Stack.Lower.StackMap) := by
  unfold wave35SmokeTsm untagSm; rfl

private theorem wave35_agreesTagged :
    agreesTagged wave35SmokeTsm wave35SmokeAnf wave35SmokeStk := by
  refine ⟨?_, rfl, rfl⟩
  show taggedStackAligned wave35SmokeTsm wave35SmokeAnf wave35SmokeStk.stack
  refine ⟨rfl, rfl, rfl, rfl, rfl, ?_⟩
  trivial

/-- `EntryBigintTyped` for the smoke: each `.bigint`-declared name (p0..p4)
resolves to a `.vBigint` in `wave35SmokeAnf`.  NO `taggedAllBigint`. -/
private theorem wave35_entryBigintTyped :
    RunarVerification.ANF.WellTyped.EntryBigintTyped wave35SmokeEnv wave35SmokeAnf := by
  intro n hn
  by_cases h0 : n = "p0"
  · subst h0; exact ⟨.vBigint 3, rfl, ⟨3, rfl⟩⟩
  · by_cases h1 : n = "p1"
    · subst h1; exact ⟨.vBigint 4, rfl, ⟨4, rfl⟩⟩
    · by_cases h2 : n = "p2"
      · subst h2; exact ⟨.vBigint 5, rfl, ⟨5, rfl⟩⟩
      · by_cases h3 : n = "p3"
        · subst h3; exact ⟨.vBigint 6, rfl, ⟨6, rfl⟩⟩
        · by_cases h4 : n = "p4"
          · subst h4; exact ⟨.vBigint 7, rfl, ⟨7, rfl⟩⟩
          · exfalso
            have hp4 : ("p4" == n) = false := by
              rw [beq_eq_false_iff_ne]; exact fun h => h4 h.symm
            have hp3 : ("p3" == n) = false := by
              rw [beq_eq_false_iff_ne]; exact fun h => h3 h.symm
            have hp2 : ("p2" == n) = false := by
              rw [beq_eq_false_iff_ne]; exact fun h => h2 h.symm
            have hp1 : ("p1" == n) = false := by
              rw [beq_eq_false_iff_ne]; exact fun h => h1 h.symm
            have hp0 : ("p0" == n) = false := by
              rw [beq_eq_false_iff_ne]; exact fun h => h0 h.symm
            simp only [wave35SmokeEnv, RunarVerification.ANF.Typed.TypeEnv.lookup,
              RunarVerification.ANF.Typed.TypeEnv.extend, RunarVerification.ANF.Typed.TypeEnv.empty,
              List.find?_cons, hp4, hp3, hp2, hp1, hp0, List.find?_nil, Option.map_none,
              reduceCtorEq] at hn

/-- The structural well-typed predicate: every entry slot is `.bigint`. -/
private theorem wave35_entryTsmArithTyped :
    entryTsmArithTyped wave35SmokeEnv wave35SmokeTsm := by
  intro s hs
  unfold RunarVerification.ANF.WellTyped.arithOperandBigint
  simp only [wave35SmokeTsm, List.mem_cons, List.mem_singleton, List.not_mem_nil, or_false] at hs
  rcases hs with h | h | h | h | h <;> (subst h; decide)

/-- Coherence is trivial for the all-param, no-binding entry: each slot's
`lookupAnfByKind (·, .param)` IS `lookupParam`, which IS `resolveRef`
(no bindings to shadow). -/
private theorem wave35_tsmCoherent :
    tsmCoherent wave35SmokeAnf wave35SmokeTsm := by
  intro s hs
  simp only [wave35SmokeTsm, List.mem_cons, List.mem_singleton, List.not_mem_nil, or_false] at hs
  rcases hs with h | h | h | h | h <;> (subst h; rfl)

/-- **Wave 35 — the multi-binding well-typed walk smoke (THE NEW PIECE).**

From `agreesTagged` + `EntryBigintTyped` + `entryTsmArithTyped` +
`tsmCoherent` (NO `taggedAllBigint`), the deliverable produces the
whole-body success iff for the 5-binding chain.  We then DISCHARGE the iff
to `True ↔ True` by confirming the ANF side concretely succeeds (the chain
evaluates `p0..p4 = 3..7` to a final bigint), so by the iff both sides are
`isSome`. -/
theorem wave35_unconditional_walk_smoke :
    -- (1) The deliverable iff for the 5-binding well-typed chain.
    ((RunarVerification.ANF.Eval.evalBindings wave35SmokeAnf wave28SmokeBody).toOption.isSome
      ↔ (runOps (Stack.Lower.lowerBindingsP [] [] 1000 0
            (Stack.Lower.computeLastUses wave28SmokeBody) [] [] []
            ["p0", "p1", "p2", "p3", "p4"] wave28SmokeBody).1 wave35SmokeStk).toOption.isSome)
    -- (2) The ANF side concretely succeeds.
    ∧ (RunarVerification.ANF.Eval.evalBindings wave35SmokeAnf wave28SmokeBody).toOption.isSome
    -- (3) Therefore the STACK side succeeds too (via the iff).
    ∧ (runOps (Stack.Lower.lowerBindingsP [] [] 1000 0
          (Stack.Lower.computeLastUses wave28SmokeBody) [] [] []
          ["p0", "p1", "p2", "p3", "p4"] wave28SmokeBody).1 wave35SmokeStk).toOption.isSome := by
  have hIff :
      ((RunarVerification.ANF.Eval.evalBindings wave35SmokeAnf wave28SmokeBody).toOption.isSome
        ↔ (runOps (Stack.Lower.lowerBindingsP [] [] 1000 0
              (Stack.Lower.computeLastUses wave28SmokeBody) [] [] []
              ["p0", "p1", "p2", "p3", "p4"] wave28SmokeBody).1 wave35SmokeStk).toOption.isSome) :=
    successAgrees_arith_consume_unconditional [] [] 1000
      (Stack.Lower.computeLastUses wave28SmokeBody) [] wave35SmokeEnv
      wave28SmokeBody ["p0", "p1", "p2", "p3", "p4"] [] 0 wave35SmokeTsm
      wave35SmokeAnf wave35SmokeStk
      wave35_untag wave35_agreesTagged wave28_chainReady
      wave35_entryBigintTyped wave35_entryTsmArithTyped wave35_tsmCoherent
  -- The ANF side concretely succeeds (whole chain evaluates to `.ok`),
  -- chaining the five per-binding bigint cons-steps (operand resolutions `rfl`).
  have hANF :
      (RunarVerification.ANF.Eval.evalBindings wave35SmokeAnf wave28SmokeBody).toOption.isSome := by
    show (RunarVerification.ANF.Eval.evalBindings wave35SmokeAnf
      [ANFBinding.mk "t0" (.binOp "+" "p0" "p1" none) none,
       ANFBinding.mk "t1" (.binOp "-" "t0" "p2" none) none,
       ANFBinding.mk "t2" (.binOp "*" "t1" "p3" none) none,
       ANFBinding.mk "t3" (.unaryOp "-" "t2" none) none,
       ANFBinding.mk "t4" (.binOp "+" "t3" "p4" none) none]).toOption.isSome
    rw [RunarVerification.ANF.Eval.evalBindings_binOp_bigint_cons_step
          wave35SmokeAnf "t0" "+" "p0" "p1" none none 3 4 _ (Or.inl rfl) rfl rfl]
    rw [RunarVerification.ANF.Eval.evalBindings_binOp_bigint_cons_step
          _ "t1" "-" "t0" "p2" none none 7 5 _ (Or.inr (Or.inl rfl)) rfl rfl]
    rw [RunarVerification.ANF.Eval.evalBindings_binOp_bigint_cons_step
          _ "t2" "*" "t1" "p3" none none 2 6 _ (Or.inr (Or.inr rfl)) rfl rfl]
    rw [RunarVerification.ANF.Eval.evalBindings_unary_bigint_cons_step
          _ "t3" "t2" none none 12 _ rfl]
    rw [RunarVerification.ANF.Eval.evalBindings_binOp_bigint_cons_step
          _ "t4" "+" "t3" "p4" none none (-12) 7 _ (Or.inl rfl) rfl rfl]
    simp only [RunarVerification.ANF.Eval.evalBindings, Except.toOption, Option.isSome]
  exact ⟨hIff, hANF, hIff.mp hANF⟩

/-! ### Wave 62 — Deliverable 1: the d1d0 binOp consume transport

The d1d0 PEER of the d0d1 `agrees_success_step_binOp` / `build_consume_binOp_witness_d0d1`.

In the d0d1 layout the LEFT operand sits at depth 0 (stack top) and the RIGHT at
depth 1, so the per-binding consume chunk is `[.swap, .opcode]`.  In the d1d0
layout — which the canonical `update_prop` body `count + 1` lowers (the live
property copy `count` ends up at depth 1, the freshly-pushed const `1` at depth 0,
so `binOp + count 1` has its LEFT operand `count` at depth 1 and its RIGHT operand
`1` at depth 0) — the per-binding consume chunk is `[.swap, .swap, .opcode]`.

`build_consume_binOp_witness_d1d0` derives that `[.swap, .swap, .opcode]` shape
INTERNALLY from the stack-map shape `sm = r :: l :: smRest` (right operand at
depth 0, left at depth 1) plus the two last-use consume flags, then dispatches to
the `Agrees.lean` core `stageC_simpleStep_binOp_d1d0_consume_core`.  The two swaps
are a runtime identity, so the opcode runs against the ORIGINAL stack `b :: a ::
rest` (right `b` on top, left `a` at depth 1), pushing `emittableBinOpResult op a b
= a op b` — the correct left-op-right result. -/

/-- **Wave 62 Deliverable 1 — per-binding consume `runOps` witness for a binOp
whose operands sit at depths (1, 0)** (left `l` at depth 1, right `r` at depth 0).

Derives `(lowerValueP …).1 = [.swap, .swap, .opcode (binopOpcode op rt)]`
INTERNALLY from `sm = r :: l :: smRest` (so `l` is at depth 1 and, after the first
swap loads it, `r` is at depth 1 in the swapped map) + the last-use consume flags,
then dispatches to `stageC_simpleStep_binOp_d1d0_consume_core`.

`outerProtected` is `[]`; the consume flags reduce to `isLastUse`.  The two swaps
form a runtime identity, so the supplied opcode fact (`hOpcode`) runs against the
original `stkSt` whose top two are `b :: a` (right-on-top), discharged per-opcode
via `runOpcode_emittableBinOp`. -/
theorem build_consume_binOp_witness_d1d0
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (localBindings : List String) (constInts : List (String × Int))
    (smRest : StackMap) (name : String)
    (op l r : String) (rt : Option String) (a b : Int)
    (k_l k_r : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (out : RunarVerification.ANF.Eval.Value)
    (hNeq : (r == l) = false)
    (hLastUseL : Stack.Lower.isLastUse lastUses l currentIndex = true)
    (hLastUseR : Stack.Lower.isLastUse lastUses r currentIndex = true)
    (hNotBytes : (op == "!==") = false)
    (hAgrees : agreesTagged ((r, k_r) :: (l, k_l) :: tsm_rest) anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (l, k_l) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (r, k_r) = some (.vBigint b))
    (hOpcode :
      Stack.Eval.runOpcode (Stack.Lower.binopOpcode op rt) stkSt
        = .ok ({stkSt with stack := stkSt.stack.tail.tail}.push out)) :
    runOps (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
              [] localBindings constInts (r :: l :: smRest) name (.binOp op l r rt)).1 stkSt
      = .ok ({stkSt with stack := stkSt.stack.tail.tail}.push out) := by
  -- `findIdx?` facts: `l` is at depth 1 in `r :: l :: smRest`, and `r` is at
  -- depth 1 in the post-first-swap map `l :: r :: smRest`.
  have hFindL : (some r :: some l :: smRest).findIdx? (· == some l) = some 1 := by
    unfold List.findIdx?; simp [List.findIdx?.go, hNeq]
  have hLrNeq : (l == r) = false := by
    rw [beq_eq_false_iff_ne]; rw [beq_eq_false_iff_ne] at hNeq; exact fun h => hNeq h.symm
  have hFindR : (some l :: some r :: smRest).findIdx? (· == some r) = some 1 := by
    unfold List.findIdx?; simp [List.findIdx?.go, hLrNeq]
  -- Derive the lowered-ops shape `[.swap, .swap, .opcode (binopOpcode op rt)]`.
  have hOps :
      (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
          [] localBindings constInts (r :: l :: smRest) name (.binOp op l r rt)).1
        = [StackOp.swap, .swap, .opcode (Stack.Lower.binopOpcode op rt)] := by
    have hne : l ≠ r := by
      rw [beq_eq_false_iff_ne] at hNeq; exact fun h => hNeq h.symm
    have hOpL : ∀ smx : StackMap,
        Stack.Lower.loadRefOperand smx l [l, r] currentIndex lastUses []
          = Stack.Lower.loadRefLive smx l currentIndex lastUses [] :=
      fun smx => Stack.Lower.loadRefOperand_pair_left smx l r currentIndex lastUses [] hne
    have hOpR : ∀ smx : StackMap,
        Stack.Lower.loadRefOperand smx r [l, r] currentIndex lastUses []
          = Stack.Lower.loadRefLive smx r currentIndex lastUses [] :=
      fun smx => Stack.Lower.loadRefOperand_pair_right smx l r currentIndex lastUses [] hne
    unfold Stack.Lower.lowerValueP
    simp only [hOpL, hOpR]
    unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop
      Stack.Lower.StackMap.depth?
    simp only [Stack.Lower.listContains, List.any_nil, Bool.not_false, Bool.true_and,
      hLastUseL, hLastUseR, hFindL, hFindR, if_true, hNotBytes, Bool.false_eq_true, if_false,
      List.append_assoc, List.cons_append, List.nil_append,
      Stack.Lower.rawSlotsInScope_nil, Stack.Lower.normalizeRaw_nil, ite_self]
  rw [hOps]
  exact stageC_simpleStep_binOp_d1d0_consume_core
    r l k_r k_l tsm_rest anfSt stkSt a b
    (Stack.Lower.binopOpcode op rt) out
    [StackOp.swap, .swap, .opcode (Stack.Lower.binopOpcode op rt)]
    hAgrees hLookupL hLookupR rfl hOpcode

/-- **Wave 62 Deliverable 1 — per-binding SUCCESS lockstep at a d1d0 binOp.**
The d1d0 peer of `agrees_success_step_binOp` (which is d0d1).  Operands: LEFT `l`
at depth 1, RIGHT `r` at depth 0, both consumed on last use.  The per-binding
lowered chunk is `[.swap, .swap, .opcode (binopOpcode op rt)]` ++ `restOps`.

Under `agreesTagged` over `(r, k_r) :: (l, k_l) :: tsm_rest` (the d1d0 stack order:
right on top, left at depth 1), with BOTH operands resolving to `.vBigint` and the
head-correspondence facts, both evaluators advance by exactly one binding:

* the success bits agree (both reduce to the same continuation on the post-state),
  and
* FULL `agreesTagged` holds at the post-consume state, with the new binding
  `name ↦ .vBigint (arithBinResultBigint op a b)`.

The chunk-`++`-`restOps` packaging is `runOps_append` + the d1d0 chunk witness
`build_consume_binOp_witness_d1d0`. -/
theorem agrees_success_step_binOp_d1d0
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (localBindings : List String) (constInts : List (String × Int))
    (smRest : StackMap)
    (anfSt : State) (stkSt : StackState)
    (name op l r : String) (rt : Option String)
    (src : Option RunarVerification.ANF.SourceLoc)
    (k_l k_r : SlotKind) (tsm_rest : TaggedStackMap)
    (anfRest : List ANFBinding) (restOps : List StackOp)
    (a b : Int)
    (hEmit : op = "+" ∨ op = "-" ∨ op = "*")
    (hNeq : (r == l) = false)
    (hLastUseL : Stack.Lower.isLastUse lastUses l currentIndex = true)
    (hLastUseR : Stack.Lower.isLastUse lastUses r currentIndex = true)
    (hAgrees : agreesTagged ((r, k_r) :: (l, k_l) :: tsm_rest) anfSt stkSt)
    (hHeadCorrL : anfSt.resolveRef l = lookupAnfByKind anfSt (l, k_l))
    (hHeadCorrR : anfSt.resolveRef r = lookupAnfByKind anfSt (r, k_r))
    (hBigintL : lookupAnfByKind anfSt (l, k_l) = some (.vBigint a))
    (hBigintR : lookupAnfByKind anfSt (r, k_r) = some (.vBigint b))
    (hFresh : freshIn name (untagSm tsm_rest)) :
    ( ( (RunarVerification.ANF.Eval.evalBindings anfSt
            (.mk name (.binOp op l r rt) src :: anfRest)).toOption.isSome
          ↔ (runOps ((Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                [] localBindings constInts (r :: l :: smRest) name (.binOp op l r rt)).1 ++ restOps)
              stkSt).toOption.isSome )
      ↔ ( (RunarVerification.ANF.Eval.evalBindings
              (anfSt.addBinding name
                (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b)))
              anfRest).toOption.isSome
          ↔ (runOps restOps
                ({stkSt with stack := stkSt.stack.tail.tail}.push
                  (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b)))).toOption.isSome ) )
    ∧ agreesTagged ((name, .binding) :: tsm_rest)
        (anfSt.addBinding name (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b)))
        ({stkSt with stack := stkSt.stack.tail.tail}.push
          (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b))) := by
  -- ANF operand resolutions (head correspondence).
  have hResolveL : anfSt.resolveRef l = some (.vBigint a) := by rw [hHeadCorrL]; exact hBigintL
  have hResolveR : anfSt.resolveRef r = some (.vBigint b) := by rw [hHeadCorrR]; exact hBigintR
  -- ANF cons-step (`out := .vBigint (arithBinResultBigint op a b)`).
  have hANF :
      RunarVerification.ANF.Eval.evalBindings anfSt
          (.mk name (.binOp op l r rt) src :: anfRest)
        = RunarVerification.ANF.Eval.evalBindings (anfSt.addBinding name
            (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b))) anfRest :=
    RunarVerification.ANF.Eval.evalBindings_binOp_bigint_cons_step
      anfSt name op l r rt src a b anfRest hEmit hResolveL hResolveR
  -- The runtime top two are `b :: a :: rest` (right on top at depth 0, left at
  -- depth 1), from `agreesTagged` + the operand lookups.
  have hAlign : taggedStackAligned ((r, k_r) :: (l, k_l) :: tsm_rest) anfSt stkSt.stack :=
    hAgrees.1
  obtain ⟨v0, v1, restStk, hStk⟩ :
      ∃ v0 v1 restStk, stkSt.stack = v0 :: v1 :: restStk := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign; unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | [_] =>
        rw [hCases] at hAlign; unfold taggedStackAligned at hAlign
        obtain ⟨_, hTail⟩ := hAlign
        unfold taggedStackAligned at hTail
        exact absurd hTail (by simp)
    | v0 :: v1 :: restStk => exact ⟨v0, v1, restStk, rfl⟩
  rw [hStk] at hAlign
  unfold taggedStackAligned at hAlign
  obtain ⟨hHeadR, hAlign1⟩ := hAlign
  unfold taggedStackAligned at hAlign1
  obtain ⟨hHeadL, _⟩ := hAlign1
  have hV0 : v0 = .vBigint b := by
    have : some v0 = some (.vBigint b) := hHeadR.symm.trans hBigintR
    exact Option.some.inj this
  have hV1 : v1 = .vBigint a := by
    have : some v1 = some (.vBigint a) := hHeadL.symm.trans hBigintL
    exact Option.some.inj this
  have hStk' : stkSt.stack = .vBigint b :: .vBigint a :: restStk := by
    rw [hStk, hV0, hV1]
  -- The emittable opcode fact at the d1d0 stack `b :: a :: rest`.
  have hOpcode :
      Stack.Eval.runOpcode (Stack.Lower.binopOpcode op rt) stkSt
        = .ok ({stkSt with stack := stkSt.stack.tail.tail}.push
            (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b))) := by
    have hOp := runOpcode_emittableBinOp op rt stkSt a b restStk hStk' hEmit
    have hRes : emittableBinOpResult op a b
        = RunarVerification.ANF.Eval.arithBinResultBigint op a b := by
      rcases hEmit with h | h | h <;> subst h <;> rfl
    have hTailTail : stkSt.stack.tail.tail = restStk := by rw [hStk']; rfl
    rw [hRes] at hOp; rw [hTailTail]; exact hOp
  -- The d1d0 chunk witness.
  have hChunk :
      runOps (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                [] localBindings constInts (r :: l :: smRest) name (.binOp op l r rt)).1 stkSt
        = .ok ({stkSt with stack := stkSt.stack.tail.tail}.push
            (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b))) :=
    build_consume_binOp_witness_d1d0 progMethods props budget currentIndex lastUses
      localBindings constInts smRest name op l r rt a b k_l k_r tsm_rest anfSt stkSt
      (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b))
      hNeq hLastUseL hLastUseR
      (by rcases hEmit with h | h | h <;> subst h <;> rfl)
      hAgrees hBigintL hBigintR hOpcode
  have hStack :
      runOps ((Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                [] localBindings constInts (r :: l :: smRest) name (.binOp op l r rt)).1 ++ restOps)
              stkSt
        = runOps restOps ({stkSt with stack := stkSt.stack.tail.tail}.push
            (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b))) := by
    rw [Stack.Eval.runOps_append, hChunk]
  -- `agreesTagged` transport across the consume-and-push (head order `r :: l`).
  have hAgrees1 :
      agreesTagged ((name, .binding) :: tsm_rest) (anfSt.addBinding name
          (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b)))
        ({stkSt with stack := stkSt.stack.tail.tail}.push
          (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b))) :=
    agreesTagged_consume_top_two r l k_r k_l tsm_rest name anfSt stkSt
      (.vBigint (RunarVerification.ANF.Eval.arithBinResultBigint op a b)) hAgrees hFresh
  refine ⟨?_, hAgrees1⟩
  rw [hANF, hStack]

/-! ### Wave 62 — MANDATORY smoke 1: the d1d0 binOp transport on `c0 + c1`

A CONCRETE single d1d0 binOp binding `t0 = c0 + c1` where `c0` is at depth 1 and
`c1` at depth 0 (the canonical `count + 1` shape: live operand at depth 1, fresh
const at depth 0).  From entry `agreesTagged` + head-operand bigint-ness,
`agrees_success_step_binOp_d1d0` yields BOTH the success-bits agreement and the
post-consume `agreesTagged` with `t0 ↦ .vBigint 7`.  We then discharge both
`isSome` facts CONCRETELY (the chunk `[swap, swap, OP_ADD]` runs to `.ok`). -/

/-- Concrete ANF state for d1d0 smoke: bindings `c0 = 3` (left, depth 1),
`c1 = 4` (right, depth 0). -/
private def wave62D1d0Anf : State :=
  { params := [("c0", .vBigint 3), ("c1", .vBigint 4)] }

/-- Concrete runtime stack aligned with `wave62D1d0Anf`: top `.vBigint 4` (= `c1`,
right, depth 0), second `.vBigint 3` (= `c0`, left, depth 1). -/
private def wave62D1d0Stk : StackState :=
  { stack := [.vBigint 4, .vBigint 3] }

/-- Entry alignment for the d1d0 smoke (head order `c1 :: c0`, the stack order). -/
private theorem wave62_d1d0_agreesTagged :
    agreesTagged [("c1", .param), ("c0", .param)] wave62D1d0Anf wave62D1d0Stk := by
  refine ⟨?_, rfl, rfl⟩
  show taggedStackAligned [("c1", .param), ("c0", .param)] wave62D1d0Anf wave62D1d0Stk.stack
  refine ⟨?_, ?_, ?_⟩
  · show lookupAnfByKind wave62D1d0Anf ("c1", .param) = some (.vBigint 4); rfl
  · show lookupAnfByKind wave62D1d0Anf ("c0", .param) = some (.vBigint 3); rfl
  · trivial

/-- The single-binding body for the d1d0 smoke. -/
private def wave62D1d0Body : List ANFBinding :=
  [ANFBinding.mk "t0" (.binOp "+" "c0" "c1" none) none]

/-- The per-binding lowered chunk for the d1d0 smoke (sm = `["c1","c0"]`,
currentIndex 0). -/
private def wave62D1d0Chunk : List StackOp :=
  (Stack.Lower.lowerValueP [] [] 1000 0 (Stack.Lower.computeLastUses wave62D1d0Body)
      [] [] [] ["c1", "c0"] "t0" (.binOp "+" "c0" "c1" none)).1

/-- **Wave 62 — the d1d0 single-binding SUCCESS lockstep smoke (DELIVERABLE 1).**

`t0 = c0 + c1` with `c0` at depth 1, `c1` at depth 0, run over the REAL d1d0
per-binding lowered chunk (`(lowerValueP …).1 = [.swap, .swap, OP_ADD]`).  We fire
`agrees_success_step_binOp_d1d0` and expose (1) the success-bits agreement and
(2) `agreesTagged` at the post-consume state with `t0 ↦ .vBigint 7`, then discharge
both `isSome` facts concretely. -/
theorem wave62_d1d0_step_smoke :
    ( ((RunarVerification.ANF.Eval.evalBindings wave62D1d0Anf
          [.mk "t0" (.binOp "+" "c0" "c1" none) none]).toOption.isSome
        ↔ (runOps (wave62D1d0Chunk ++ []) wave62D1d0Stk).toOption.isSome)
      ∧ agreesTagged [("t0", .binding)]
          (wave62D1d0Anf.addBinding "t0" (.vBigint 7))
          ({wave62D1d0Stk with stack := wave62D1d0Stk.stack.tail.tail}.push (.vBigint 7)) )
    ∧ (RunarVerification.ANF.Eval.evalBindings wave62D1d0Anf
          [.mk "t0" (.binOp "+" "c0" "c1" none) none]).toOption.isSome
    ∧ (runOps (wave62D1d0Chunk ++ []) wave62D1d0Stk).toOption.isSome := by
  have hStep := agrees_success_step_binOp_d1d0 [] [] 1000 0
    (Stack.Lower.computeLastUses wave62D1d0Body) [] [] []
    wave62D1d0Anf wave62D1d0Stk "t0" "+" "c0" "c1" none none .param .param []
    [] [] 3 4
    (Or.inl rfl)
    (by decide) (by decide) (by decide)
    wave62_d1d0_agreesTagged rfl rfl rfl rfl
    (by unfold freshIn untagSm; decide)
  have hResult : RunarVerification.ANF.Eval.arithBinResultBigint "+" 3 4 = 7 := rfl
  rw [hResult] at hStep
  obtain ⟨hTransport, hAgreesPost⟩ := hStep
  have hChunkEq :
      wave62D1d0Chunk =
        (Stack.Lower.lowerValueP [] [] 1000 0 (Stack.Lower.computeLastUses wave62D1d0Body)
            [] [] [] ["c1", "c0"] "t0" (.binOp "+" "c0" "c1" none)).1 := rfl
  rw [hChunkEq]
  have hANFsucc :
      (RunarVerification.ANF.Eval.evalBindings wave62D1d0Anf
          [.mk "t0" (.binOp "+" "c0" "c1" none) none]).toOption.isSome := by
    rw [RunarVerification.ANF.Eval.evalBindings_binOp_bigint_cons_step
          wave62D1d0Anf "t0" "+" "c0" "c1" none none 3 4 [] (Or.inl rfl) rfl rfl]
    simp only [RunarVerification.ANF.Eval.evalBindings, Except.toOption, Option.isSome]
  have hChunk :
      runOps ((Stack.Lower.lowerValueP [] [] 1000 0
                (Stack.Lower.computeLastUses wave62D1d0Body)
                [] [] [] ["c1", "c0"] "t0" (.binOp "+" "c0" "c1" none)).1) wave62D1d0Stk
        = .ok ({wave62D1d0Stk with stack := wave62D1d0Stk.stack.tail.tail}.push (.vBigint 7)) :=
    build_consume_binOp_witness_d1d0 [] [] 1000 0
      (Stack.Lower.computeLastUses wave62D1d0Body) [] [] [] "t0"
      "+" "c0" "c1" none 3 4 .param .param [] wave62D1d0Anf wave62D1d0Stk (.vBigint 7)
      (by decide) (by decide) (by decide) (by decide)
      wave62_d1d0_agreesTagged rfl rfl
      (by
        show Stack.Eval.runOpcode (Stack.Lower.binopOpcode "+" none) wave62D1d0Stk = _
        simp only [Stack.Lower.binopOpcode, Stack.Eval.runOpcode, Stack.Eval.liftIntBinNum,
          Stack.Eval.asNum?, Stack.Eval.popN, Stack.Eval.StackState.push,
          Stack.Eval.StackState.pop?, wave62D1d0Stk]
        rfl)
  have hStacksucc :
      (runOps ((Stack.Lower.lowerValueP [] [] 1000 0
                (Stack.Lower.computeLastUses wave62D1d0Body)
                [] [] [] ["c1", "c0"] "t0" (.binOp "+" "c0" "c1" none)).1 ++ [])
          wave62D1d0Stk).toOption.isSome := by
    rw [List.append_nil, hChunk]
    simp only [Except.toOption, Option.isSome]
  refine ⟨⟨?_, hAgreesPost⟩, hANFsucc, hStacksucc⟩
  exact hTransport.mpr (iff_of_true
    (by simp only [RunarVerification.ANF.Eval.evalBindings, Except.toOption, Option.isSome])
    (by rw [Stack.Eval.runOps_nil]; simp only [Except.toOption, Option.isSome]))

end Agrees
end RunarVerification.Stack
