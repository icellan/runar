import RunarVerification.Pipeline.Foundation

namespace RunarVerification
namespace Pipeline
namespace Soundness

open RunarVerification.ANF
open RunarVerification.Stack
open RunarVerification.Script
open RunarVerification.ANF.Eval (State EvalResult EvalError)
open RunarVerification.Stack.Eval (StackState runOps runMethod
  scriptAccepts topTruthy acceptAgrees)

/-! ## Path 2 Tier 1 Wave 21 — M3/M4/shape structural derivations

This section discharges the M3 `noIfOp`, the M4 `AreRunarEmittable`, and
the `hPublicSingleton` / `hStackBody` shape hypotheses of the
single-method capstone
(`compileSafe_single_public_observational_correct_unconditional`) FROM
`compileSafe p = .ok bytes` plus minimal structural facts about the
program (single public method; lowered body is the concrete consume-mode
arith op list).  These are the family-independent legs that a later flip
wave composes with the M2 lowering leg (wave 19/20) to retire a
sub-omnibus axiom.

Fragment scope: the **consume-mode arith** op shape that wave-19
lowering produces — `.swap` / allowlisted `.opcode` ops with NO `.push`.
This is the fragment for which `AreRunarEmittable` is genuinely TRUE:
`RunarEmittable` excludes `.push`, so the `structuralConstBody` (literal
load → `.push`) fragment's `AreRunarEmittable` hypothesis is
UNSATISFIABLE — derivation here therefore targets the arith op shape, not
the const op shape. -/

/-- **M3/M4 bridge — `noIfOp` from `AreRunarEmittable`.**

`RunarEmittable` does not include the `.ifOp` constructor, so every
`AreRunarEmittable` op list is `noIfOp`.  This is the family-independent
structural fact: any op shape that satisfies the M4 emit/parse round-trip
precondition automatically satisfies M3's no-conditional precondition. -/
theorem noIfOp_of_areRunarEmittable :
    ∀ (ops : List StackOp), Parse.AreRunarEmittable ops → Peephole.noIfOp ops
  | [], _ => True.intro
  | op :: rest, h => by
      cases h with
      | cons _ _ hOp hRest =>
          -- `hOp : RunarEmittable op` rules out `op = .ifOp _ _`; the
          -- tail follows by induction on the `AreRunarEmittable` witness.
          cases op with
          | ifOp _ _ => cases hOp
          | _ =>
              simp only [Peephole.noIfOp]
              exact noIfOp_of_areRunarEmittable rest hRest

/-- The concrete consume-mode arith op list produced by lowering the
wave-19 smoke method `add3sub` (`t0=p0+p1; t1=t0-p2; t2=-t1`):
`[.swap, OP_ADD, .swap, OP_SUB, OP_NEGATE]`.  Every op is `.swap` or an
allowlisted `.opcode`, so the list is the witness that the arith fragment
genuinely inhabits both `AreRunarEmittable` and `noIfOp`. -/
def wave21ArithOps : List StackOp :=
  [.swap, .opcode "OP_ADD", .swap, .opcode "OP_SUB", .opcode "OP_NEGATE"]

/-- **M4 derivation (smoke) — `AreRunarEmittable` of the arith op list.**

`OP_ADD`, `OP_SUB`, `OP_NEGATE` are all in `isAllowedOpcodeName`, and
`.swap` is unconditionally `RunarEmittable`.  Built by hand from the
`AreRunarEmittable.cons` constructors so the witness is genuine (not a
`decide` black box). -/
theorem wave21ArithOps_areRunarEmittable :
    Parse.AreRunarEmittable wave21ArithOps := by
  unfold wave21ArithOps
  refine Parse.AreRunarEmittable.cons _ _ Parse.RunarEmittable.swap ?_
  refine Parse.AreRunarEmittable.cons _ _ (Parse.RunarEmittable.opcode "OP_ADD" (by decide)) ?_
  refine Parse.AreRunarEmittable.cons _ _ Parse.RunarEmittable.swap ?_
  refine Parse.AreRunarEmittable.cons _ _ (Parse.RunarEmittable.opcode "OP_SUB" (by decide)) ?_
  refine Parse.AreRunarEmittable.cons _ _ (Parse.RunarEmittable.opcode "OP_NEGATE" (by decide)) ?_
  exact Parse.AreRunarEmittable.nil

/-- **M3 derivation (smoke) — `noIfOp` of the arith op list**, obtained
from the `AreRunarEmittable` witness via `noIfOp_of_areRunarEmittable`.
This is the composition the flip wave reuses: M4 ⟹ M3 for the arith
fragment, both from the same structural op shape. -/
theorem wave21ArithOps_noIfOp : Peephole.noIfOp wave21ArithOps :=
  noIfOp_of_areRunarEmittable wave21ArithOps wave21ArithOps_areRunarEmittable

/-! ### Shape derivation — `hPublicSingleton` / `hStackBody`

These two hypotheses of the single-method capstone are pure SHAPE facts
about the post-peephole program: that it has exactly one public method,
and that method's ops are the peephole-rewritten lowered body of the
selected ANF method.  Both are derivable from a single structural
premise — `p.methods.filter (·.isPublic) = [anfM]` with `anfM.name`
not the reserved `"constructor"` name — with NO appeal to `compileSafe`
or to runtime stack state.  The flip wave supplies that filter premise
(it follows from `compileSafe` succeeding on a single-public program) and
takes `stackM` to be the witness this lemma names. -/

/-- The post-peephole single public method named by `hPublicSingleton` /
`hStackBody`: the lowered ANF method `anfM`, with its ops rewritten by
`peepholeMethodOps`. -/
def peepholedLoweredMethod (p : ANFProgram) (anfM : ANFMethod) : StackMethod :=
  let loweredM := Lower.lowerMethod p.methods p.properties anfM
  { loweredM with ops := peepholeMethodOps loweredM.ops }

/-- `lowerMethod` preserves the method name. -/
theorem lowerMethod_name (progMethods : List ANFMethod)
    (props : List ANFProperty) (m : ANFMethod) :
    (Lower.lowerMethod progMethods props m).name = m.name :=
  -- N-007: the shadow-rename keeps the name, propositionally.
  Lower.lowerMethod_name progMethods props m

/-- **Shape derivation — both `hPublicSingleton` and `hStackBody`.**

Given that `anfM` is the unique public ANF method and its name is not the
reserved `"constructor"`, the post-peephole program has exactly one
public method (`peepholedLoweredMethod p anfM`) and that method's ops are
exactly the peephole-rewritten lowered body of `anfM`. -/
theorem peepholeProgram_single_public_shape
    (p : ANFProgram) (anfM : ANFMethod)
    (hFilter : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor") :
    Emit.publicMethodsOf (peepholeProgram (Lower.lower p))
        = [peepholedLoweredMethod p anfM]
      ∧ (peepholeProgram (Lower.lower p)).bodyOf anfM.name
          = (peepholedLoweredMethod p anfM).ops := by
  -- `(lower p).methods = (filter public).map (lowerMethod …)` reduces to a
  -- singleton list under `hFilter`.
  have hLowMethods :
      (Lower.lower p).methods
        = [Lower.lowerMethod p.methods p.properties anfM] := by
    show (p.methods.filter (·.isPublic)).map
        (Lower.lowerMethod p.methods p.properties) = _
    rw [hFilter]; rfl
  -- The peephole program maps `peepholeMethodOps` over the single method.
  have hPeepMethods :
      (peepholeProgram (Lower.lower p)).methods
        = [peepholedLoweredMethod p anfM] := by
    show (Lower.lower p).methods.map
        (fun mm => { mm with ops := peepholeMethodOps mm.ops }) = _
    rw [hLowMethods]; rfl
  -- The lowered method's name is `anfM.name`, which is not "constructor",
  -- so `isPublicStackMethod` holds on the post-peephole method.
  have hPubName : (peepholedLoweredMethod p anfM).name = anfM.name :=
    Lower.lowerMethod_name p.methods p.properties anfM
  have hIsPublic : Emit.isPublicStackMethod (peepholedLoweredMethod p anfM) = true := by
    unfold Emit.isPublicStackMethod
    rw [hPubName]
    exact bne_iff_ne.mpr hName
  refine ⟨?_, ?_⟩
  · -- `publicMethodsOf` filters the single-method list; the predicate holds.
    unfold Emit.publicMethodsOf
    rw [hPeepMethods]
    simp only [List.filter, hIsPublic]
  · -- `bodyOf` resolves through the single-method list to its ops.
    unfold StackProgram.bodyOf StackProgram.findMethod
    rw [hPeepMethods]
    simp only [List.find?, hPubName, beq_self_eq_true]

/-! ### Shape derivation smoke test

Instantiate `peepholeProgram_single_public_shape` on a concrete
single-public consume-mode arith program (`add3sub`, the wave-19 smoke
method).  This is the anti-vacuity check: the shape lemma is genuinely
inhabited on a real program. -/

/-- A concrete single-public arith program: one public method `add3sub`
(`t0=p0+p1; t1=t0-p2; t2=-t1`), no private methods, no properties. -/
private def wave21SmokeProgram : ANFProgram :=
  { contractName := "Add3Sub"
    properties := []
    methods :=
      [ { name := "add3sub"
          params := [ANFParam.mk "p2" .bigint, ANFParam.mk "p1" .bigint,
                     ANFParam.mk "p0" .bigint]
          body :=
            [ANFBinding.mk "t0" (.binOp "+" "p0" "p1" none) none,
             ANFBinding.mk "t1" (.binOp "-" "t0" "p2" none) none,
             ANFBinding.mk "t2" (.unaryOp "-" "t1" none) none]
          isPublic := true } ] }

/-- The single public method of `wave21SmokeProgram`. -/
private def wave21SmokeProgramMethod : ANFMethod :=
  { name := "add3sub"
    params := [ANFParam.mk "p2" .bigint, ANFParam.mk "p1" .bigint,
               ANFParam.mk "p0" .bigint]
    body :=
      [ANFBinding.mk "t0" (.binOp "+" "p0" "p1" none) none,
       ANFBinding.mk "t1" (.binOp "-" "t0" "p2" none) none,
       ANFBinding.mk "t2" (.unaryOp "-" "t1" none) none]
    isPublic := true }

/-- The public-method filter of the smoke program is the singleton
`[wave21SmokeProgramMethod]` — discharges the lemma's `hFilter` premise. -/
private theorem wave21SmokeProgram_filter :
    wave21SmokeProgram.methods.filter (·.isPublic) = [wave21SmokeProgramMethod] := by
  unfold wave21SmokeProgram wave21SmokeProgramMethod
  rfl

/-- **Shape smoke** — the shape lemma applies to the concrete arith
program, yielding both `hPublicSingleton` and `hStackBody` for it. -/
theorem wave21SmokeProgram_shape :
    Emit.publicMethodsOf (peepholeProgram (Lower.lower wave21SmokeProgram))
        = [peepholedLoweredMethod wave21SmokeProgram wave21SmokeProgramMethod]
      ∧ (peepholeProgram (Lower.lower wave21SmokeProgram)).bodyOf
            wave21SmokeProgramMethod.name
          = (peepholedLoweredMethod wave21SmokeProgram wave21SmokeProgramMethod).ops :=
  peepholeProgram_single_public_shape wave21SmokeProgram wave21SmokeProgramMethod
    wave21SmokeProgram_filter (by decide)

/-! ### Deliverable C — the runtime-precondition gate (regime bypass)

The capstone's three RUNTIME M3 preconditions — `hPre`
(`peepholePassAllFlat_preconditions`), `hPostWT` (`wellTypedRun` of the
post-fold phase), and `hChainDepth` (`rollPickDepthOK` of the chain-fold
phase) — all depend on `initialStack`.  They are NOT derivable from
`compileSafe = .ok` for ALL `initialStack` (a too-shallow stack fails
`rollPickDepthOK`).

The path that makes `successAgrees` hold across ALL `initialStack` for
the arith fragment is the **op-list identity** regime: the wave-19 arith
lowering produces a `.swap`/allowlisted-`.opcode` op list with NO `.push`
and NO `.roll`/`.pick`, so NONE of the 19 flat rules, the post-fold, the
chain-fold, or the roll/pick fold fire — `peepholeMethodOps body = body`
as a SYNTACTIC equality.  When the peephole rewrite is the literal
identity on the body, the M3 leg collapses to `runMethod (peephole p) m s
= runMethod p m s` by reflexivity, UNCONDITIONALLY on `initialStack`:
both the precondition-holds and precondition-fails regimes are subsumed
because the two op lists are EQUAL, so they fail/succeed together for
EVERY stack.

`peephole_M3_unconditional_of_bodyId` discharges the M3 `successAgrees`
leg from that single SYNTACTIC identity hypothesis — with NO appeal to
`wellTypedRun` / `rollPickDepthOK` / `peepholePassAllFlat_preconditions`.
The identity hypothesis is a genuine structural fact about the op shape
(it does NOT restate the `successAgrees` conclusion); the flip wave
supplies it from a substrate lemma (see the BLOCK note below). -/

/-- **M3 runtime-gate bypass.**  If the per-method peephole rewrite is the
literal identity on the lowered body (`peepholeMethodOps (p.bodyOf m) =
p.bodyOf m`), then `peepholeProgram` preserves the method's run result
EXACTLY — `runMethod (peepholeProgram p) m s = runMethod p m s` — and the
M3 `successAgrees` leg holds for EVERY `initialStack`, with no
`wellTypedRun` / `rollPickDepthOK` precondition. -/
theorem peephole_M3_unconditional_of_bodyId
    (p : StackProgram) (m : String) (initialStack : StackState)
    (hBodyId : peepholeMethodOps (p.bodyOf m) = p.bodyOf m) :
    successAgrees
      (runMethod p m initialStack)
      (runMethod (peepholeProgram p) m initialStack) := by
  have hEq :
      runMethod p m initialStack
        = runMethod (peepholeProgram p) m initialStack := by
    unfold runMethod
    rw [peepholeProgram_bodyOf p m, hBodyId]
  rw [hEq]
  exact successAgrees_refl _

/-! #### BLOCK — discharging `hBodyId` for the arith fragment

`peephole_M3_unconditional_of_bodyId` reduces the entire runtime gate to
ONE syntactic fact for the arith fragment:

```
peepholeMethodOps wave21ArithOps = wave21ArithOps
```

`peepholeMethodOps = peepholeRollPickFold ∘ peepholeChainFold ∘
peepholePostFold ∘ peepholePassAll`.  Three of the four phases discharge
in-file on the concrete arith op list:

* `peepholePassAll`  →  `peepholePassAll_eq_flat_of_noIfOp` +
  `peepholePassAllFlat _ = _` is `rfl` (verified: all 19 `applyXxx` rules
  are the identity, no `.push`/adjacent-`.swap`/fusable pattern fires).
* `peepholePostFold`  →  `rfl` (verified).
* `peepholeRollPickFold`  →  `peepholeRollPickFold_eq_self_of_noIfOp_flatNoop`
  (PUBLIC, applies: no `.roll`/`.pick` in the arith ops).

The ONE missing piece is the chain-fold phase:

```
peepholeChainFold ops = ops   for noIfOp, push-free `ops`
```

`peepholeChainFold` = `chainFoldFixpointFlat 64 (chainFoldListTRgo ops
[])`.  Both `chainFoldFixpointFlat` and the reduction lemma
`chainFoldListTRgo_nil_acc_of_noIfOp` are **`private`** in
`Stack/Peephole.lean`, and the only PUBLIC chain-fold reduction is
`peepholeChainFold_runOps_eq`, which carries a `wellTypedRun ops s`
precondition — i.e. it is a RUNTIME equality, not the syntactic op-list
identity the bypass needs.

**Exact lemma needed (in `Stack/Peephole.lean`, NOT this file):**

```
theorem peepholeChainFold_eq_self_of_noIfOp_pushFree
    (ops : List StackOp) (hNoIf : noIfOp ops)
    (hNoPush : ∀ op, op ∈ ops → ¬ ∃ v, op = .push v) :
    peepholeChainFold ops = ops
```

(or the weaker `peepholeChainFold_eq_self_of_chainFoldFlatNoop` mirroring
the existing roll/pick `_eq_self_of_noIfOp_flatNoop`).  Its proof is the
chain-fold analogue of `peepholeRollPickFold_eq_self_of_noIfOp_flatNoop`
(lines ~9353): rewrite via the private `chainFoldListTRgo_nil_acc_of_noIfOp`,
then show `applyPushAddPushSub (applyPushAddPushAdd ops) = ops` on
push-free lists (the chain rules fire only on `[push a, OP_ADD, …]`
prefixes), so `chainFoldFixpointFlat`'s first iteration's length check
stabilises immediately.

**Why it's hard / why it must be a substrate wave:** the load-bearing
defs (`chainFoldFixpointFlat`, `chainFoldListTRgo_nil_acc_of_noIfOp`,
`applyPushAddPushAdd`, `applyPushAddPushSub`) are all `private` to
`Stack/Peephole.lean`; this file (constraint 8) may not add lemmas there.
The proof itself is SHORT (~15 lines, structurally identical to the
roll/pick noop lemma already present), so the estimate is **~0.5 day** for
the substrate wave once it lands `peepholeChainFold_eq_self_of_…`.

**Feasibility verdict:** the regime argument is SOUND and the op-list
identity route is the correct discharge — when the rewrite is the literal
identity, the precondition-fails regime is subsumed (equal op lists fail
together).  It is BLOCKED ONLY on the one private-substrate chain-fold
identity lemma above; no new axiom is required, and the alternative
"arith ANF-eval failure ⟺ peephole-precondition failure" connection is
NOT needed (the op-list identity sidesteps it entirely). -/

/-- **Deliverable C smoke (partial).**  The three in-file-dischargeable
phases of `peepholeMethodOps` are the identity on the arith op list,
isolating the gate to the single private-substrate chain-fold lemma named
in the BLOCK note.  `peepholePassAll` and `peepholePostFold` reduce by
`rfl` after the `noIfOp`-flat rewrite; `peepholeRollPickFold` reduces via
the public `_eq_self_of_noIfOp_flatNoop`. -/
theorem wave21ArithOps_peephole_phases_id_modulo_chainFold :
    Peephole.peepholePostFold (Peephole.peepholePassAll wave21ArithOps)
        = wave21ArithOps
      ∧ (∀ (ops : List StackOp),
          Peephole.noIfOp ops → Peephole.rollPickFoldFlatNoop ops →
            Peephole.peepholeRollPickFold ops = ops) := by
  refine ⟨?_, ?_⟩
  · rw [Peephole.peepholePassAll_eq_flat_of_noIfOp wave21ArithOps wave21ArithOps_noIfOp,
        Peephole.peepholePassAllFlat_eq_outer_inner,
        Peephole.passAllInner15_def,
        Peephole.passStage4_def, Peephole.passStage3_def,
        Peephole.passStage2_def, Peephole.passStage1_def]
    unfold wave21ArithOps
    rfl
  · intro ops hNoIf hNoop
    exact Peephole.peepholeRollPickFold_eq_self_of_noIfOp_flatNoop ops hNoIf hNoop

/-! ### Path 2 Tier 1 Wave 39 — relocated omnibus + first axiom retirement

The harness-integration omnibus and its `_via_support` re-statement are
sited here (after the wave-21 M3/M4/shape derivations and the wave-39
consume-arith dispatch theorem) so the omnibus's arith branch can call
`compileSafe_observational_correct_arith_consume` without a forward
reference. -/

/-- Every binding in `body` is a `binOp` or a `unaryOp` (the only two
arms `emittableArithChainReadyNoDblNeg` admits). This is the structural
projection of the chain predicate that the no-implicit / no-postprocessing
facts factor through. -/
def arithOnlyBody : List ANFBinding → Prop
  | [] => True
  | (.mk _ (.binOp _ _ _ _) _) :: rest => arithOnlyBody rest
  | (.mk _ (.unaryOp _ _ _) _) :: rest => arithOnlyBody rest
  | _ :: _ => False

/-- An `emittableArithChainReadyNoDblNeg` body is `arithOnlyBody`: every
binding is a `binOp` or `unaryOp`. Induction on `body`, generalizing the
stack-map / index / flag the chain predicate threads. -/
theorem arithOnlyBody_of_emittableArithChainReadyNoDblNeg
    (lastUses : List (String × Nat)) :
    ∀ (body : List ANFBinding) (sm : Stack.Lower.StackMap)
      (currentIndex : Nat) (prevWasNeg : Bool),
      Agrees.emittableArithChainReadyNoDblNeg lastUses body sm currentIndex prevWasNeg →
      arithOnlyBody body := by
  intro body
  induction body with
  | nil => intro _ _ _ _; exact True.intro
  | cons hd rest ih =>
      intro sm currentIndex prevWasNeg hChain
      obtain ⟨name, v, src⟩ := hd
      cases v with
      | binOp op l r rt =>
          simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain
          obtain ⟨_, _, _, hRest⟩ := hChain
          exact ih (name :: sm.tail.tail) (currentIndex + 1) false hRest
      | unaryOp op operand rt =>
          simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain
          obtain ⟨_, _, _, _, hRest⟩ := hChain
          exact ih (name :: sm.tail) (currentIndex + 1) true hRest
      | loadParam _ => simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain
      | loadProp _ => simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain
      | loadConst _ => simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain
      | call _ _ => simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain
      | methodCall _ _ _ => simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain
      | ifVal _ _ _ _ => simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain
      | loop _ _ _ _ _ => simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain
      | assert _ => simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain
      | updateProp _ _ => simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain
      | getStateScript => simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain
      | checkPreimage _ _ _ => simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain
      | deserializeState _ => simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain
      | addOutput _ _ _ => simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain
      | addRawOutput _ _ => simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain
      | addDataOutput _ _ => simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain
      | arrayLiteral _ => simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain
      | rawScript _ _ _ => simp only [Agrees.emittableArithChainReadyNoDblNeg] at hChain

/-- `bindingsUseCheckPreimage` is `false` on an `arithOnlyBody` (no
`checkPreimage` / `ifVal` / `loop` arms exist). -/
theorem bindingsUseCheckPreimage_false_of_arithOnly :
    ∀ (body : List ANFBinding), arithOnlyBody body →
      Lower.bindingsUseCheckPreimage body = false
  | [], _ => by simp only [Lower.bindingsUseCheckPreimage]
  | (.mk _ (.binOp _ _ _ _) _) :: rest, h => by
      simp only [Lower.bindingsUseCheckPreimage, Bool.false_or]
      exact bindingsUseCheckPreimage_false_of_arithOnly rest h
  | (.mk _ (.unaryOp _ _ _) _) :: rest, h => by
      simp only [Lower.bindingsUseCheckPreimage, Bool.false_or]
      exact bindingsUseCheckPreimage_false_of_arithOnly rest h

/-- `bindingsUseCodePart` is `false` on an `arithOnlyBody`. -/
theorem bindingsUseCodePart_false_of_arithOnly :
    ∀ (body : List ANFBinding), arithOnlyBody body →
      Lower.bindingsUseCodePart body = false
  | [], _ => by simp only [Lower.bindingsUseCodePart]
  | (.mk _ (.binOp _ _ _ _) _) :: rest, h => by
      simp only [Lower.bindingsUseCodePart, Bool.false_or]
      exact bindingsUseCodePart_false_of_arithOnly rest h
  | (.mk _ (.unaryOp _ _ _) _) :: rest, h => by
      simp only [Lower.bindingsUseCodePart, Bool.false_or]
      exact bindingsUseCodePart_false_of_arithOnly rest h

/-- `bindingsUseDeserializeState` is `false` on an `arithOnlyBody`. -/
theorem bindingsUseDeserializeState_false_of_arithOnly :
    ∀ (body : List ANFBinding), arithOnlyBody body →
      Lower.bindingsUseDeserializeState body = false
  | [], _ => by simp only [Lower.bindingsUseDeserializeState]
  | (.mk _ (.binOp _ _ _ _) _) :: rest, h => by
      simp only [Lower.bindingsUseDeserializeState, Bool.false_or]
      exact bindingsUseDeserializeState_false_of_arithOnly rest h
  | (.mk _ (.unaryOp _ _ _) _) :: rest, h => by
      simp only [Lower.bindingsUseDeserializeState, Bool.false_or]
      exact bindingsUseDeserializeState_false_of_arithOnly rest h

/-- `bodyEndsInDirectAssert` is `false` on an `arithOnlyBody` (F-148: the
one-level arm check `bodyEndsInAssert` applies to a terminal `if`). -/
theorem bodyEndsInDirectAssert_false_of_arithOnly :
    ∀ (body : List ANFBinding), arithOnlyBody body →
      Lower.bodyEndsInDirectAssert body = false
  | [], _ => rfl
  | [.mk _ (.binOp _ _ _ _) _], _ => rfl
  | [.mk _ (.unaryOp _ _ _) _], _ => rfl
  | (.mk _ (.binOp _ _ _ _) _) :: (b2 :: rest), h => by
      have hTail : arithOnlyBody (b2 :: rest) := h
      have := bodyEndsInDirectAssert_false_of_arithOnly (b2 :: rest) hTail
      simpa only [Lower.bodyEndsInDirectAssert] using this
  | (.mk _ (.unaryOp _ _ _) _) :: (b2 :: rest), h => by
      have hTail : arithOnlyBody (b2 :: rest) := h
      have := bodyEndsInDirectAssert_false_of_arithOnly (b2 :: rest) hTail
      simpa only [Lower.bodyEndsInDirectAssert] using this

/-- `bodyEndsInAssert` is `false` on an `arithOnlyBody`: the last binding
is a `binOp` / `unaryOp`, never an `assert`. -/
theorem bodyEndsInAssert_false_of_arithOnly :
    ∀ (body : List ANFBinding), arithOnlyBody body →
      Lower.bodyEndsInAssert body = false
  | [], _ => rfl
  | [.mk _ (.binOp _ _ _ _) _], _ => rfl
  | [.mk _ (.unaryOp _ _ _) _], _ => rfl
  | (.mk _ (.binOp _ _ _ _) _) :: (b2 :: rest), h => by
      have hTail : arithOnlyBody (b2 :: rest) := h
      have := bodyEndsInAssert_false_of_arithOnly (b2 :: rest) hTail
      simpa only [Lower.bodyEndsInAssert] using this
  | (.mk _ (.unaryOp _ _ _) _) :: (b2 :: rest), h => by
      have hTail : arithOnlyBody (b2 :: rest) := h
      have := bodyEndsInAssert_false_of_arithOnly (b2 :: rest) hTail
      simpa only [Lower.bodyEndsInAssert] using this

/-- An `arithOnlyBody` is methodCall-free: every binding is a `binOp` /
`unaryOp`, neither of which is a `.methodCall` (so `noMethodCallValue`
hits its catch-all `true` arm at every binding).  This is the
`noMethodCallBindings = true` discharge the wave-54 omnibus re-statement
needs to transfer the arith family's `evalBindings` proof to
`evalBindingsP` via the wave-53 equality bridge. -/
theorem noMethodCallBindings_true_of_arithOnly :
    ∀ (body : List ANFBinding), arithOnlyBody body →
      RunarVerification.ANF.Eval.noMethodCallBindings body = true
  | [], _ => rfl
  | (.mk _ (.binOp _ _ _ _) _) :: rest, h => by
      simp only [RunarVerification.ANF.Eval.noMethodCallBindings,
        RunarVerification.ANF.Eval.noMethodCallValue, Bool.true_and]
      exact noMethodCallBindings_true_of_arithOnly rest h
  | (.mk _ (.unaryOp _ _ _) _) :: rest, h => by
      simp only [RunarVerification.ANF.Eval.noMethodCallBindings,
        RunarVerification.ANF.Eval.noMethodCallValue, Bool.true_and]
      exact noMethodCallBindings_true_of_arithOnly rest h

/-- A NO-LEN single-arg math_byte body is methodCall-free: the classifier
`mathByteSingleArgShapeNoLenBool` admits ONLY `.call func [arg]` bindings
(every other head — including `.methodCall` — hits its `false` arm), and a
`.call` value is not a `.methodCall`.  Mirrors the induction in
`AgreesA4.mathByteEmitNoNip_of_noLenFragment`.  This is the
`noMethodCallBindings = true` discharge for the math_byte family. -/
theorem noMethodCallBindings_true_of_mathByteNoLen :
    ∀ (body : List ANFBinding) (tsm : Agrees.TaggedStackMap),
      AgreesA4.mathByteSingleArgShapeNoLenBool body tsm = true →
      RunarVerification.ANF.Eval.noMethodCallBindings body = true := by
  intro body
  induction body with
  | nil => intro _ _; rfl
  | cons hd rest ih =>
      intro tsm hShape
      obtain ⟨bn, v, src⟩ := hd
      match hv : v with
      | .call func [arg] =>
          cases tsm with
          | nil => simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
          | cons s tsm_rest =>
              have hRest :
                  AgreesA4.mathByteSingleArgShapeNoLenBool rest
                    ((bn, .binding) :: s :: tsm_rest) = true := by
                have hShape' :
                    (AgreesA4.mathByteSingleFuncNoLen func && (s.fst == arg) &&
                      AgreesA4.mathByteSingleArgShapeNoLenBool rest
                        ((bn, .binding) :: s :: tsm_rest)) = true := by
                  simpa only [AgreesA4.mathByteSingleArgShapeNoLenBool] using hShape
                exact (Bool.and_eq_true_iff.mp hShape').2
              simp only [RunarVerification.ANF.Eval.noMethodCallBindings,
                RunarVerification.ANF.Eval.noMethodCallValue, Bool.true_and]
              exact ih ((bn, .binding) :: s :: tsm_rest) hRest
      | .call func [] =>
          cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .call func (a0 :: a1 :: aRest) =>
          cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .loadParam n => cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .loadProp n => cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .loadConst c => cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .binOp op l r rt => cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .unaryOp op o rt => cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .methodCall n a r => cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .ifVal c t e _ => cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .loop a b c _ _ => cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .assert r => cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .updateProp n r => cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .getStateScript => cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .checkPreimage pr _ _ => cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .deserializeState pr => cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .addOutput sa sv pre => cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .addRawOutput sa sb => cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .addDataOutput sa sb => cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .arrayLiteral es => cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape
      | .rawScript b ia oa => cases tsm <;> simp [AgreesA4.mathByteSingleArgShapeNoLenBool] at hShape

/-- From `p.methods.filter (·.isPublic) = [anfM]`, the public method
named `anfM.name` is unique: any public `m'` with that name equals `anfM`.
This is the `hUnique` premise of the M2 method bridge, derived from the
single-public filter fact. -/
theorem unique_public_of_filter_singleton
    (p : ANFProgram) (anfM : ANFMethod)
    (hFilter : p.methods.filter (·.isPublic) = [anfM]) :
    ∀ m', m' ∈ p.methods → m'.isPublic = true →
      (m'.name == anfM.name) = true → m' = anfM := by
  intro m' hMem' hPub' _hName'
  have hMemFilter : m' ∈ p.methods.filter (·.isPublic) :=
    List.mem_filter.mpr ⟨hMem', by simpa using hPub'⟩
  rw [hFilter] at hMemFilter
  simpa using hMemFilter

/-- **Wave 39 Step 1 — the dispatch-level consume-arith correctness
theorem.**

For a single-public, no-double-negate emittable consume-arith method body
under the wave-34 typed-entry premises, the deployed `compileSafe` bytes
are observationally correct: running the parsed Script agrees (on its
success bit) with evaluating the ANF body.

This is the 4-leg transitivity that retires
`compileSafe_observational_correct_modulo_arith_codegen`:

* **M2** — the wave-35 unconditional walk gives the body-level success iff
  between `evalBindings` and `runOps (lowerBindingsP …).1`, bridged to the
  method level via `runMethod_lower_public_unique_no_post_eq_userRaw`.
* **M3** — the wave-38 op-shape lemma's peephole-identity conjunct feeds
  `peephole_M3_unconditional_of_bodyId` (op-list-identity regime: the
  peephole rewrite is the literal identity on the lowered arith body).
* **M4** — the op-shape lemma's `AreRunarEmittable` conjunct feeds
  `compileSafe_single_public_runOps_eq`.
* **shape** — `peepholeProgram_single_public_shape` from `hSinglePublic` /
  `hName`.

Hypothesis audit (all input-side; none restate the conclusion): the chain
predicate `hChain`, the typed-entry bundle (`hTypedEntry` / `hTsmTyped` /
`hCoh` / `hUntag`), the single-public filter fact `hSinglePublic`, the
non-constructor name `hName`, and the standard `agreesTagged` alignment.

(2026-06-11 truthy-top repair: this is now the PRIVATE completion-bit
leg; the headline theorem is the `acceptAgrees` restatement
`compileSafe_observational_correct_arith_consume` below.) -/
private theorem arith_consume_completion
    (p : ANFProgram) (_hWF : WF.ANF p) (anfM : ANFMethod) (bytes : ByteArray)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (tsm : Agrees.TaggedStackMap)
    (hAgrees : Agrees.agreesTagged tsm initialAnf initialStack)
    (Γ : RunarVerification.ANF.WellTyped.TypeEnv)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hChain :
      Agrees.emittableArithChainReadyNoDblNeg
        (Stack.Lower.computeLastUses anfM.body)
        anfM.body
        (List.reverse (anfM.params.map (fun p => some p.name)))
        0 false)
    (hUntag :
      Agrees.untagSm tsm = List.reverse (anfM.params.map (fun p => some p.name)))
    (hTypedEntry : RunarVerification.ANF.WellTyped.EntryBigintTyped Γ initialAnf)
    (hTsmTyped : Agrees.entryTsmArithTyped Γ tsm)
    (hCoh : Agrees.tsmCoherent initialAnf tsm) :
    successAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  -- **Wave 54 equality bridge.** The conclusion is now stated against the
  -- program-aware `evalBindingsP`; an arith body is methodCall-free, so the
  -- wave-53 bridge rewrites it back to the core `evalBindings` and the
  -- existing 4-leg transitivity proof below discharges it unchanged.
  rw [RunarVerification.ANF.Eval.evalBindingsP_eq_evalBindings_of_noMethodCall
        p.methods initialAnf anfM.body
        (noMethodCallBindings_true_of_arithOnly anfM.body
          (arithOnlyBody_of_emittableArithChainReadyNoDblNeg
            (Stack.Lower.computeLastUses anfM.body) anfM.body
            (List.reverse (anfM.params.map (fun p => some p.name))) 0 false hChain))]
  -- Abbreviation: the raw lowered op list of the method body.
  let RAW :=
      (Stack.Lower.lowerBindingsP p.methods p.properties
        Stack.Lower.defaultInlineBudget 0
        (Stack.Lower.computeLastUses anfM.body) []
        (anfM.body.map (fun b => b.name))
        (Stack.Lower.collectConstInts anfM.body)
        (List.reverse (anfM.params.map (fun p => some p.name)))
        anfM.body).1
  have hRAW :
      RAW =
        (Stack.Lower.lowerBindingsP p.methods p.properties
          Stack.Lower.defaultInlineBudget 0
          (Stack.Lower.computeLastUses anfM.body) []
          (anfM.body.map (fun b => b.name))
          (Stack.Lower.collectConstInts anfM.body)
          (List.reverse (anfM.params.map (fun p => some p.name)))
          anfM.body).1 := rfl
  -- The body is arith-only, so it triggers no implicit params / post-pass.
  have hArithOnly : arithOnlyBody anfM.body :=
    arithOnlyBody_of_emittableArithChainReadyNoDblNeg
      (Stack.Lower.computeLastUses anfM.body) anfM.body
      (List.reverse (anfM.params.map (fun p => some p.name))) 0 false hChain
  have hNoPreimage : Lower.bindingsUseCheckPreimage anfM.body = false :=
    bindingsUseCheckPreimage_false_of_arithOnly anfM.body hArithOnly
  have hNoCode : Lower.bindingsUseCodePart anfM.body = false :=
    bindingsUseCodePart_false_of_arithOnly anfM.body hArithOnly
  have hNoDeserialize : Lower.bindingsUseDeserializeState anfM.body = false :=
    bindingsUseDeserializeState_false_of_arithOnly anfM.body hArithOnly
  have hNoTerminalAssert : Lower.bodyEndsInAssert anfM.body = false :=
    bodyEndsInAssert_false_of_arithOnly anfM.body hArithOnly
  have hUnique :
      ∀ m', m' ∈ p.methods → m'.isPublic = true →
        (m'.name == anfM.name) = true → m' = anfM :=
    unique_public_of_filter_singleton p anfM hSinglePublic
  -- `emittableArithChainReady` (forget the no-double-negate flag) for M2.
  have hReady :
      Agrees.emittableArithChainReady
        (Stack.Lower.computeLastUses anfM.body) anfM.body
        (List.reverse (anfM.params.map (fun p => some p.name))) 0 :=
    Agrees.emittableArithChainReadyNoDblNeg_imp_ready
      (Stack.Lower.computeLastUses anfM.body) anfM.body
      (List.reverse (anfM.params.map (fun p => some p.name))) 0 false hChain
  -- The wave-38 op-shape: `AreRunarEmittable RAW` and `peepholeMethodOps RAW = RAW`.
  have hShape :
      Parse.AreRunarEmittable RAW
      ∧ Peephole.peepholeRollPickFold
          (Peephole.peepholeChainFold
            (Peephole.peepholePostFold
              (Peephole.peepholePassAll RAW)))
        = RAW :=
    Agrees.loweredEmittableArithNoDblNeg_opShape
      p.methods p.properties Stack.Lower.defaultInlineBudget
      (Stack.Lower.computeLastUses anfM.body)
      (Stack.Lower.collectConstInts anfM.body)
      anfM.body (anfM.body.map (fun b => b.name))
      (List.reverse (anfM.params.map (fun p => some p.name))) 0 false hChain
  obtain ⟨hEmittable, hPeepId⟩ := hShape
  -- `peepholeMethodOps RAW = RAW`.
  have hMethodOpsId : peepholeMethodOps RAW = RAW := by
    rw [peepholeMethodOps_eq]; exact hPeepId
  -- The unique-public selection bridge: `findMethod (lower p) = some (lowerMethod …)`.
  have hP : p =
      { contractName := p.contractName,
        properties := p.properties,
        methods := p.methods } := rfl
  -- `(lower p).bodyOf anfM.name = (lowerMethod …).ops = RAW`.
  have hBodyOfRaw :
      (Lower.lower p).bodyOf anfM.name
        = (Lower.lowerMethod p.methods p.properties anfM).ops := by
    unfold StackProgram.bodyOf
    rw [hP, Agrees.findMethod_lower_public_unique
          p.contractName p.properties p.methods anfM hMem hPublic hUnique]
  have hMethodOpsRaw :
      (Lower.lowerMethod p.methods p.properties anfM).ops = RAW := by
    rw [Agrees.lowerMethod_ops_eq_userRaw_no_implicits_no_post
          p.methods p.properties anfM hNoPreimage hNoCode hNoTerminalAssert
          hNoDeserialize]
    -- NEW-004: the emittable arith chain (`+ - *`, unary `-`) marks no raw
    -- slot, so the method-wide set is empty.
    unfold Agrees.lowerMethodUserRawOps
    rw [Agrees.collectRawSlots_nil_of_emittableArithChainReadyNoDblNeg
          (Stack.Lower.computeLastUses anfM.body) anfM.body
          (List.reverse (anfM.params.map (fun p => some p.name))) 0 false hChain]
    rw [Agrees.arrayElemsOf_nil_of_emittableArithChainReadyNoDblNeg
          (Stack.Lower.computeLastUses anfM.body) anfM.body
          (List.reverse (anfM.params.map (fun p => some p.name))) 0 false hChain]
  have hBodyOfEqRaw : (Lower.lower p).bodyOf anfM.name = RAW := by
    rw [hBodyOfRaw, hMethodOpsRaw]
  -- Leg M2: ANF eval agrees with `runOps RAW`.
  have hM2 :
      successAgrees
        (RunarVerification.ANF.Eval.evalBindings initialAnf anfM.body)
        (runOps RAW initialStack) := by
    have hWalk :
        ((RunarVerification.ANF.Eval.evalBindings initialAnf anfM.body).toOption.isSome
          ↔ (runOps RAW initialStack).toOption.isSome) := by
      rw [hRAW]
      exact Agrees.successAgrees_arith_consume_unconditional
        p.methods p.properties Stack.Lower.defaultInlineBudget
        (Stack.Lower.computeLastUses anfM.body)
        (Stack.Lower.collectConstInts anfM.body) Γ
        anfM.body (List.reverse (anfM.params.map (fun p => some p.name)))
        (anfM.body.map (fun b => b.name)) 0 tsm initialAnf initialStack
        hUntag hAgrees hReady hTypedEntry hTsmTyped hCoh
    exact hWalk
  -- Leg M2→method: `runMethod (lower p) anfM.name = runOps RAW`.
  have hM2Method :
      successAgrees
        (RunarVerification.ANF.Eval.evalBindings initialAnf anfM.body)
        (runMethod (Lower.lower p) anfM.name initialStack) := by
    have hRunEq :
        runMethod (Lower.lower p) anfM.name initialStack = runOps RAW initialStack := by
      unfold runMethod
      rw [hBodyOfEqRaw]
    rw [hRunEq]; exact hM2
  -- Leg M3: peephole preserves the run result (op-list-identity regime).
  have hM3 :
      successAgrees
        (runMethod (Lower.lower p) anfM.name initialStack)
        (runMethod (peepholeProgram (Lower.lower p)) anfM.name initialStack) := by
    apply peephole_M3_unconditional_of_bodyId (Lower.lower p) anfM.name initialStack
    rw [hBodyOfEqRaw]; exact hMethodOpsId
  -- shape: the post-peephole program is single-public with body `RAW` (peepholed = RAW).
  obtain ⟨hPubSingleton, hStackBody⟩ :=
    peepholeProgram_single_public_shape p anfM hSinglePublic hName
  -- `(peepholedLoweredMethod p anfM).ops = RAW`.
  have hPeepedOpsRaw : (peepholedLoweredMethod p anfM).ops = RAW := by
    show peepholeMethodOps (Lower.lowerMethod p.methods p.properties anfM).ops = RAW
    rw [hMethodOpsRaw]; exact hMethodOpsId
  -- Leg shape: `(peepholeProgram (lower p)).bodyOf anfM.name = RAW`.
  have hPeepBodyRaw :
      (peepholeProgram (Lower.lower p)).bodyOf anfM.name = RAW := by
    rw [hStackBody, hPeepedOpsRaw]
  -- Leg M3→ops: bridge to `runOps RAW`.
  have hM3Ops :
      successAgrees
        (runMethod (Lower.lower p) anfM.name initialStack)
        (runOps RAW initialStack) := by
    have hRunEq :
        runMethod (peepholeProgram (Lower.lower p)) anfM.name initialStack
          = runOps RAW initialStack := by
      unfold runMethod
      rw [hPeepBodyRaw]
    rw [← hRunEq]; exact hM3
  -- Leg M4: `runParsedBytes bytes = runOps RAW`.
  have hM4 :
      runParsedBytes bytes initialStack = runOps RAW initialStack := by
    have hEq :
        runParsedBytes bytes initialStack
          = runOps (peepholedLoweredMethod p anfM).ops initialStack :=
      compileSafe_single_public_runOps_eq p bytes (peepholedLoweredMethod p anfM)
        initialStack hSafe hPubSingleton
        (by rw [hPeepedOpsRaw]; exact hEmittable)
    rw [hEq, hPeepedOpsRaw]
  -- Compose: M2 ∘ M3 ∘ M4.
  have hParsed :
      successAgrees
        (runMethod (Lower.lower p) anfM.name initialStack)
        (runParsedBytes bytes initialStack) := by
    rw [hM4]; exact hM3Ops
  exact successAgrees_trans _ _ _ hM2Method hParsed

/-- **Arith consume theorem (HEADLINE, acceptance bit).** The wave-39
discharge restated over `acceptAgrees` (2026-06-11 truthy-top
success-bit repair). The arith fragment is VALUE-terminated (the chain's
final integer is the script's top-of-stack; `bodyEndsInAssert = false`
by `bodyEndsInAssert_false_of_arithOnly`), so the acceptance bit equals
the completion bit exactly under the keyed truthiness premise
`hTopTruthy` — an explicit, input-side fact (FLAGGED: new hypothesis vs.
the completion-era statement; it is genuinely required, since an arith
chain evaluating to `0` completes but is NOT accepted). Discharged per
fixture by the harness from the concrete run; vacuous for
frontend-reachable programs (the TS validator forces assert-terminated
public methods, which this fragment is not). -/
theorem compileSafe_observational_correct_arith_consume
    (p : ANFProgram) (hWF : WF.ANF p) (anfM : ANFMethod) (bytes : ByteArray)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (tsm : Agrees.TaggedStackMap)
    (hAgrees : Agrees.agreesTagged tsm initialAnf initialStack)
    (Γ : RunarVerification.ANF.WellTyped.TypeEnv)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hChain :
      Agrees.emittableArithChainReadyNoDblNeg
        (Stack.Lower.computeLastUses anfM.body)
        anfM.body
        (List.reverse (anfM.params.map (fun p => some p.name)))
        0 false)
    (hUntag :
      Agrees.untagSm tsm = List.reverse (anfM.params.map (fun p => some p.name)))
    (hTypedEntry : RunarVerification.ANF.WellTyped.EntryBigintTyped Γ initialAnf)
    (hTsmTyped : Agrees.entryTsmArithTyped Γ tsm)
    (hCoh : Agrees.tsmCoherent initialAnf tsm)
    (hTopTruthy : Lower.bodyEndsInAssert anfM.body = false →
      ∀ s, runParsedBytes bytes initialStack = .ok s →
        topTruthy s.stack = true) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hOld := arith_consume_completion
    p hWF anfM bytes hMem hPublic hSafe initialAnf initialStack tsm hAgrees
    Γ hSinglePublic hName hChain hUntag hTypedEntry hTsmTyped hCoh
  have hNoTA : Lower.bodyEndsInAssert anfM.body = false :=
    bodyEndsInAssert_false_of_arithOnly anfM.body
      (arithOnlyBody_of_emittableArithChainReadyNoDblNeg
        (Stack.Lower.computeLastUses anfM.body) anfM.body
        (List.reverse (anfM.params.map (fun p => some p.name))) 0 false hChain)
  exact Stack.Eval.acceptAgrees_of_completion_of_truthy hOld (hTopTruthy hNoTA)

/-! ## Path 2 Tier 1 Wave 63 — update_prop consume M4 image emittability

The M4 leg of `compileSafe_observational_correct_updateProp_consume` needs the
post-peephole image of the update_prop consume RAW to be push-emittable
(`AreRunarEmittablePush`).  Unlike arith (where M3 is op-list-identity and the
RAW shape is push-free), the update_prop image carries one literal `.push c`,
so it must route through the wave-60 PUSH-aware round-trip rather than the flat
one.  The image is `[.dup, .push c, .opcode (OP_ADD/OP_SUB), .nip]` (the d1d0
`[swap, swap]` collapses under `peepholePassAll`; the chain/roll-pick folds are
identity since there is no foldable 4-op window).  These helpers reduce the
symbolic-`c` image and discharge its emittability from the classifier's
`[-1, 16]` constant range. -/

/-- **Wave 63 — the M4 image-emittability leg.**

`AreRunarEmittablePush (peepholeMethodOps RAW)` for the update_prop consume
fragment RAW = `(lowerBindingsP … (updatePropConsumeBody p op c)).1`, from the
admissibility classifier facts (op additive, `-1 ≤ c ≤ 16`).  The prop name `p`
DROPS OUT: RAW reduces (via `updatePropConsume_RAW_eq`) to the prop-name-free
shape `[dup, push c, swap, swap, opcode, nip]`, whose `peepholeMethodOps` image
is `[dup, push c, opcode, nip]`, push-emittable on the `[-1, 16]` window. -/
theorem updatePropConsume_image_emittable
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (constInts : List (String × Int)) (p op : String) (c : Int)
    (hOp : op = "+" ∨ op = "-") (hLo : -1 ≤ c) (hHi : c ≤ 16) :
    Script.Parse.areRunarEmittablePushBool
      (peepholeMethodOps
        (Stack.Lower.lowerBindingsP progMethods props budget 0
          (Stack.Lower.computeLastUses (Agrees.updatePropConsumeBody p op c)) []
          ((Agrees.updatePropConsumeBody p op c).map (·.name)) constInts [p]
          (Agrees.updatePropConsumeBody p op c)).1) = true := by
  rw [Agrees.updatePropConsume_RAW_eq progMethods props budget constInts p op c hOp]
  -- The image-emittability depends ONLY on `(op, c)`.  Case the additive opcode,
  -- then enumerate `c ∈ [-1, 16]` (each CONCRETE), so the chain-fold
  -- step-identity and the `decide` both see a closed term.  The chain-fold
  -- collapses (no foldable 4-op window) and the roll/pick-fold is structural, so
  -- `decide` evaluates the residual per concrete leaf.  `c = 0`/`c = 1` fold
  -- further (`[dup, nip]` / `[dup, OP_1ADD, nip]`) but every leaf stays
  -- push-emittable.
  have hEnum : c = -1 ∨ c = 0 ∨ c = 1 ∨ c = 2 ∨ c = 3 ∨ c = 4 ∨ c = 5 ∨ c = 6
      ∨ c = 7 ∨ c = 8 ∨ c = 9 ∨ c = 10 ∨ c = 11 ∨ c = 12 ∨ c = 13 ∨ c = 14
      ∨ c = 15 ∨ c = 16 := by omega
  rcases hOp with h | h <;> subst h
  · rw [show Stack.Lower.binopOpcode "+" none = "OP_ADD" from rfl]
    rcases hEnum
      with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
         | rfl | rfl | rfl | rfl | rfl | rfl <;>
      rw [peepholeMethodOps_eq,
          Peephole.peepholePassAll_eq_flat_of_noIfOp _ (by decide),
          Peephole.peepholePassAllFlat_eq_outer_inner,
          Peephole.passAllInner15_def,
          Peephole.passStage4_def, Peephole.passStage3_def,
          Peephole.passStage2_def, Peephole.passStage1_def,
          Peephole.peepholeChainFold_eq_self_of_noIfOp_stepId _ (by decide) (by rfl)] <;>
      decide
  · rw [show Stack.Lower.binopOpcode "-" none = "OP_SUB" from rfl]
    rcases hEnum
      with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
         | rfl | rfl | rfl | rfl | rfl | rfl <;>
      rw [peepholeMethodOps_eq,
          Peephole.peepholePassAll_eq_flat_of_noIfOp _ (by decide),
          Peephole.peepholePassAllFlat_eq_outer_inner,
          Peephole.passAllInner15_def,
          Peephole.passStage4_def, Peephole.passStage3_def,
          Peephole.passStage2_def, Peephole.passStage1_def,
          Peephole.peepholeChainFold_eq_self_of_noIfOp_stepId _ (by decide) (by rfl)] <;>
      decide

/-! ## Path 2 Tier 1 Wave 63 — the PUSH-aware emit/parse round-trip chain

The update_prop consume image carries a literal `.push c`, which the FLAT
`AreRunarEmittable` predicate rejects (`runarEmittableBool (.push _) = false`).
The wave-60 PUSH-aware round-trip (`parseScript_emit_round_trip_push`) accepts
the small-int push window, so the M4 leg routes through these push-aware peers
of `compileSafe_single_public_runOps_eq` / `emitFast_single_public_runOps_eq`.
Each is the verbatim flat proof with the flat round-trip swapped for the push
round-trip (which, like the flat one and unlike `_normalized`, returns the op
list unchanged). -/

/-- Push-aware peer of `Emit.parseScript_emitOpsFast_round_trip`. -/
theorem parseScript_emitOpsFast_round_trip_push (ops : List StackOp)
    (hOps : Parse.AreRunarEmittablePush ops) :
    Parse.parseScript (Emit.emitOpsFast ops) = .ok ops := by
  rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast ops]
  exact Parse.parseScript_emit_round_trip_push ops hOps

/-- Push-aware peer of `emitFast_single_public_parse_round_trip`. -/
theorem emitFast_single_public_parse_round_trip_push
    (p : StackProgram) (m : StackMethod)
    (hPublic : Emit.publicMethodsOf p = [m])
    (hOps : Parse.AreRunarEmittablePush m.ops) :
    Parse.parseScript (Emit.emitFast p) = .ok m.ops := by
  unfold Emit.emitFast
  rw [hPublic]
  simp only
  exact parseScript_emitOpsFast_round_trip_push m.ops hOps

/-- Push-aware peer of `emitFast_single_public_runOps_eq`. -/
theorem emitFast_single_public_runOps_eq_push
    (p : StackProgram) (m : StackMethod) (initialStack : StackState)
    (hPublic : Emit.publicMethodsOf p = [m])
    (hOps : Parse.AreRunarEmittablePush m.ops) :
    runParsedBytes (Emit.emitFast p) initialStack = runOps m.ops initialStack := by
  unfold runParsedBytes
  rw [emitFast_single_public_parse_round_trip_push p m hPublic hOps]

/-- Push-aware peer of `compileSafe_single_public_runOps_eq`. -/
theorem compileSafe_single_public_runOps_eq_push
    (p : ANFProgram) (bytes : ByteArray)
    (m : StackMethod) (initialStack : StackState)
    (hSafe : compileSafe p = .ok bytes)
    (hPublic : Emit.publicMethodsOf (peepholeProgram (Lower.lower p)) = [m])
    (hOps : Parse.AreRunarEmittablePush m.ops) :
    runParsedBytes bytes initialStack = runOps m.ops initialStack := by
  have hBytes := compileSafe_ok_implies_emitFast p bytes hSafe
  rw [hBytes]
  exact emitFast_single_public_runOps_eq_push
    (peepholeProgram (Lower.lower p)) m initialStack hPublic hOps

/-- **Wave 63 — the operational M3 run-equality for the update_prop consume
image.**  The post-peephole image `[dup, push c, opcode, nip]` drops the d1d0
`[swap, swap]` that RAW carries; on any entry stack the two swaps cancel (when
`dup` succeeds the depth is ≥ 2, so `swap ∘ swap` is the identity; when `dup`
fails both runs error identically).  Hence the two op lists `runOps`-agree on
every state — the OPERATIONAL M3 regime (NOT op-list identity). -/
theorem updateProp_M3_runEq (c : Int) (opc : String) (s : StackState) :
    runOps [.dup, .push (.bigint c), .opcode opc, .nip] s
      = runOps [.dup, .push (.bigint c), .swap, .swap, .opcode opc, .nip] s := by
  have hNotIfDup : ∀ thn els, (StackOp.dup) ≠ .ifOp thn els := by intro _ _ h; cases h
  have hNotIfPush : ∀ thn els, (StackOp.push (.bigint c)) ≠ .ifOp thn els := by
    intro _ _ h; cases h
  have hNotIfSwap : ∀ thn els, (StackOp.swap) ≠ .ifOp thn els := by intro _ _ h; cases h
  rw [Stack.Eval.runOps_cons_nonIf_eq .dup _ s hNotIfDup,
      Stack.Eval.runOps_cons_nonIf_eq .dup _ s hNotIfDup]
  cases hs : s.stack with
  | nil =>
    simp only [Stack.Eval.stepNonIf_dup, Stack.Eval.applyDup, hs]
  | cons v rest =>
    simp only [Stack.Eval.stepNonIf_dup, Stack.Eval.applyDup, hs]
    rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint c)) _ (s.push v) hNotIfPush,
        Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint c)) _ (s.push v) hNotIfPush]
    simp only [Stack.Eval.stepNonIf_push_bigint]
    have hStk : ((s.push v).push (.vBigint c)).stack = .vBigint c :: v :: v :: rest := by
      simp only [Stack.Eval.StackState.push, hs]
    rw [Stack.Eval.runOps_cons_nonIf_eq .swap _ ((s.push v).push (.vBigint c)) hNotIfSwap]
    simp only [Stack.Eval.stepNonIf_swap, Stack.Eval.applySwap, hStk]
    rw [Stack.Eval.runOps_cons_nonIf_eq .swap _
          { (s.push v).push (.vBigint c) with stack := v :: .vBigint c :: v :: rest } hNotIfSwap]
    simp only [Stack.Eval.stepNonIf_swap, Stack.Eval.applySwap]
    congr 1
    simp only [Stack.Eval.StackState.push, hs]

/-- **Wave 63 — the full operational M3 for the update_prop consume RAW.**

`runOps (peepholeMethodOps [dup, push c, swap, swap, opcode, nip]) s
   = runOps [dup, push c, swap, swap, opcode, nip] s` for the additive opcode and
`c ∈ [-1, 16]`, on a `bigint`-topped entry stack.  Enumerate `c` (concrete leaf):
for `c ∉ {0, 1}` the post-peephole image is `[dup, push c, opcode, nip]` (the
`[swap, swap]` collapses, no further fold), so the run-equality is the
unconditional swap-fold `updateProp_M3_runEq`; for the OP-folding leaves
`c = 0` (`OP_ADD`/`OP_SUB` vanishes ⇒ `[dup, nip]`) and `c = 1`
(`⇒ [dup, OP_1ADD/OP_1SUB, nip]`) the images differ structurally and the
run-equality holds only on the `bigint`-topped stack (`hs`), discharged by
stepping. -/
theorem updateProp_M3_full (c : Int) (opc : String)
    (hOpc : opc = "OP_ADD" ∨ opc = "OP_SUB") (hLo : -1 ≤ c) (hHi : c ≤ 16)
    (i : Int) (tail : List ANF.Eval.Value) (s : StackState)
    (hs : s.stack = .vBigint i :: tail) :
    runOps (peepholeMethodOps [.dup, .push (.bigint c), .swap, .swap, .opcode opc, .nip]) s
      = runOps [.dup, .push (.bigint c), .swap, .swap, .opcode opc, .nip] s := by
  -- The OP-folding leaves c ∈ {0,1}; everything else keeps `[dup, push c, opc, nip]`.
  have hc01 : c = 0 ∨ c = 1 ∨ (c ≠ 0 ∧ c ≠ 1) := by omega
  rcases hOpc with hopc | hopc <;> subst hopc <;>
  rcases hc01 with rfl | rfl | ⟨hcn0, hcn1⟩
  -- c = 0, OP_ADD  ⇒  image [dup, nip]
  · rw [show peepholeMethodOps [.dup, .push (.bigint 0), .swap, .swap, .opcode "OP_ADD", .nip]
          = [StackOp.dup, .nip] by
        rw [peepholeMethodOps_eq,
          Peephole.peepholePassAll_eq_flat_of_noIfOp _ (by decide),
          Peephole.peepholePassAllFlat_eq_outer_inner, Peephole.passAllInner15_def,
          Peephole.passStage4_def, Peephole.passStage3_def,
          Peephole.passStage2_def, Peephole.passStage1_def,
          Peephole.peepholeChainFold_eq_self_of_noIfOp_stepId _ (by decide) (by rfl)]; rfl]
    simp only [runOps, Stack.Eval.stepNonIf, Stack.Eval.applyDup, Stack.Eval.applySwap,
      Stack.Eval.applyNip, Stack.Eval.runOpcode, Stack.Eval.liftIntBinNum, Stack.Eval.asNum?, Stack.Eval.asInt?,
      Stack.Eval.popN, Stack.Eval.StackState.push, Stack.Eval.StackState.pop?, hs, Int.add_zero]
  -- c = 1, OP_ADD  ⇒  image [dup, OP_1ADD, nip]
  · rw [show peepholeMethodOps [.dup, .push (.bigint 1), .swap, .swap, .opcode "OP_ADD", .nip]
          = [StackOp.dup, .opcode "OP_1ADD", .nip] by
        rw [peepholeMethodOps_eq,
          Peephole.peepholePassAll_eq_flat_of_noIfOp _ (by decide),
          Peephole.peepholePassAllFlat_eq_outer_inner, Peephole.passAllInner15_def,
          Peephole.passStage4_def, Peephole.passStage3_def,
          Peephole.passStage2_def, Peephole.passStage1_def,
          Peephole.peepholeChainFold_eq_self_of_noIfOp_stepId _ (by decide) (by rfl)]; rfl]
    simp only [runOps, Stack.Eval.stepNonIf, Stack.Eval.applyDup, Stack.Eval.applySwap,
      Stack.Eval.applyNip, Stack.Eval.runOpcode, Stack.Eval.liftIntBinNum, Stack.Eval.liftIntUnary,
      Stack.Eval.asNum?, Stack.Eval.asInt?, Stack.Eval.popN, Stack.Eval.StackState.push, Stack.Eval.StackState.pop?, hs]
  -- c ∉ {0,1}, OP_ADD  ⇒  image [dup, push c, OP_ADD, nip] (swap-fold)
  · have hImg : peepholeMethodOps [.dup, .push (.bigint c), .swap, .swap, .opcode "OP_ADD", .nip]
          = [StackOp.dup, .push (.bigint c), .opcode "OP_ADD", .nip] := by
      rcases (by omega : c = -1 ∨ c = 2 ∨ c = 3 ∨ c = 4 ∨ c = 5 ∨ c = 6 ∨ c = 7 ∨ c = 8
                ∨ c = 9 ∨ c = 10 ∨ c = 11 ∨ c = 12 ∨ c = 13 ∨ c = 14 ∨ c = 15 ∨ c = 16)
        with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl <;>
      (rw [peepholeMethodOps_eq,
          Peephole.peepholePassAll_eq_flat_of_noIfOp _ (by decide),
          Peephole.peepholePassAllFlat_eq_outer_inner, Peephole.passAllInner15_def,
          Peephole.passStage4_def, Peephole.passStage3_def,
          Peephole.passStage2_def, Peephole.passStage1_def,
          Peephole.peepholeChainFold_eq_self_of_noIfOp_stepId _ (by decide) (by rfl)]; rfl)
    rw [hImg]
    exact updateProp_M3_runEq c "OP_ADD" s
  -- c = 0, OP_SUB  ⇒  image [dup, nip]
  · rw [show peepholeMethodOps [.dup, .push (.bigint 0), .swap, .swap, .opcode "OP_SUB", .nip]
          = [StackOp.dup, .nip] by
        rw [peepholeMethodOps_eq,
          Peephole.peepholePassAll_eq_flat_of_noIfOp _ (by decide),
          Peephole.peepholePassAllFlat_eq_outer_inner, Peephole.passAllInner15_def,
          Peephole.passStage4_def, Peephole.passStage3_def,
          Peephole.passStage2_def, Peephole.passStage1_def,
          Peephole.peepholeChainFold_eq_self_of_noIfOp_stepId _ (by decide) (by rfl)]; rfl]
    simp only [runOps, Stack.Eval.stepNonIf, Stack.Eval.applyDup, Stack.Eval.applySwap,
      Stack.Eval.applyNip, Stack.Eval.runOpcode, Stack.Eval.liftIntBinNum, Stack.Eval.asNum?, Stack.Eval.asInt?,
      Stack.Eval.popN, Stack.Eval.StackState.push, Stack.Eval.StackState.pop?, hs, Int.sub_zero]
  -- c = 1, OP_SUB  ⇒  image [dup, OP_1SUB, nip]
  · rw [show peepholeMethodOps [.dup, .push (.bigint 1), .swap, .swap, .opcode "OP_SUB", .nip]
          = [StackOp.dup, .opcode "OP_1SUB", .nip] by
        rw [peepholeMethodOps_eq,
          Peephole.peepholePassAll_eq_flat_of_noIfOp _ (by decide),
          Peephole.peepholePassAllFlat_eq_outer_inner, Peephole.passAllInner15_def,
          Peephole.passStage4_def, Peephole.passStage3_def,
          Peephole.passStage2_def, Peephole.passStage1_def,
          Peephole.peepholeChainFold_eq_self_of_noIfOp_stepId _ (by decide) (by rfl)]; rfl]
    simp only [runOps, Stack.Eval.stepNonIf, Stack.Eval.applyDup, Stack.Eval.applySwap,
      Stack.Eval.applyNip, Stack.Eval.runOpcode, Stack.Eval.liftIntBinNum, Stack.Eval.liftIntUnary,
      Stack.Eval.asNum?, Stack.Eval.asInt?, Stack.Eval.popN, Stack.Eval.StackState.push, Stack.Eval.StackState.pop?, hs]
  -- c ∉ {0,1}, OP_SUB  ⇒  image [dup, push c, OP_SUB, nip] (swap-fold)
  · have hImg : peepholeMethodOps [.dup, .push (.bigint c), .swap, .swap, .opcode "OP_SUB", .nip]
          = [StackOp.dup, .push (.bigint c), .opcode "OP_SUB", .nip] := by
      rcases (by omega : c = -1 ∨ c = 2 ∨ c = 3 ∨ c = 4 ∨ c = 5 ∨ c = 6 ∨ c = 7 ∨ c = 8
                ∨ c = 9 ∨ c = 10 ∨ c = 11 ∨ c = 12 ∨ c = 13 ∨ c = 14 ∨ c = 15 ∨ c = 16)
        with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl <;>
      (rw [peepholeMethodOps_eq,
          Peephole.peepholePassAll_eq_flat_of_noIfOp _ (by decide),
          Peephole.peepholePassAllFlat_eq_outer_inner, Peephole.passAllInner15_def,
          Peephole.passStage4_def, Peephole.passStage3_def,
          Peephole.passStage2_def, Peephole.passStage1_def,
          Peephole.peepholeChainFold_eq_self_of_noIfOp_stepId _ (by decide) (by rfl)]; rfl)
    rw [hImg]
    exact updateProp_M3_runEq c "OP_SUB" s

/-- **Path 2 Tier 1 Wave 63 — the dispatch-level consume-`update_prop`
correctness theorem (OPERATIONAL M3 regime).**

For a single-public stateful increment/decrement method whose body is exactly the
canonical `prop ± small-const ; update_prop prop` fragment
(`Agrees.updatePropConsumeBody prop op c`, op ∈ {+,-}, c ∈ [-1,16], classifier
`Agrees.updatePropConsumeAdmissible`), with the single SM-slot carrying the
property `prop` (`reverse (anfM.params.map name) = [prop]`), the deployed
`compileSafe` bytes are observationally correct.

This is the 4-leg transitivity the wave-64 dispatch surgery uses to retire
`compileSafe_observational_correct_modulo_update_prop_codegen`:

* **M2 (from-entry, wave 62)** — `successAgrees_updateProp_consume_unconditional`
  gives the body-level success iff between `evalBindings` and `runOps RAW` from
  ONLY the typed entry bundle + `agreesTagged [(prop,.prop)]` + the classifier.
* **M3 (OPERATIONAL, wave 63)** — unlike arith's op-list identity,
  `peepholeMethodOps RAW ≠ RAW` here.  `updatePropConsume_RAW_eq` reduces RAW to
  the prop-name-free shape `[dup, push c, swap, swap, opcode, nip]`; the full
  operational run-preservation `updateProp_M3_full` then proves
  `runOps (peepholeMethodOps RAW) = runOps RAW` on the `bigint`-topped entry
  stack (derived by `updatePropConsume_entry_stack_bigintTop`) — enumerating `c`
  (the OP-folding leaves `c ∈ {0,1}` use the bigint fact; the rest reduce to the
  unconditional swap-fold `updateProp_M3_runEq`).
* **M4 (push round-trip, wave 60)** — `updatePropConsume_image_emittable`
  (`AreRunarEmittablePush` of `peepholeMethodOps RAW`, c ∈ [-1,16], enumerated)
  feeds the PUSH-aware `compileSafe_single_public_runOps_eq_push`.
* **shape** — `peepholeProgram_single_public_shape` from `hSinglePublic` / `hName`.

The conclusion matches the axiom `…_modulo_update_prop_codegen` modulo the
fragment classifier.  `evalBindingsP_eq_evalBindings_of_noMethodCall` drops the
program-aware `evalBindingsP` (the fragment is methodCall-free). -/
private theorem updateProp_consume_completion
    (p : ANFProgram) (_hWF : WF.ANF p) (anfM : ANFMethod) (bytes : ByteArray)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (Γ : RunarVerification.ANF.WellTyped.TypeEnv)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (prop op : String) (c : Int)
    (hBodyEq : anfM.body = Agrees.updatePropConsumeBody prop op c)
    (hSM : List.reverse (anfM.params.map (fun p => some p.name)) = ([prop] : Lower.StackMap))
    (hAdmis : Agrees.updatePropConsumeAdmissible prop op c = true)
    (hAgrees : Agrees.agreesTagged [(prop, Agrees.SlotKind.prop)] initialAnf initialStack)
    (hUntag : Agrees.untagSm [(prop, Agrees.SlotKind.prop)] = ([prop] : Lower.StackMap))
    (hTypedEntry : RunarVerification.ANF.WellTyped.EntryBigintTyped Γ initialAnf)
    (hTsmTyped : Agrees.entryTsmArithTyped Γ [(prop, Agrees.SlotKind.prop)])
    (hCoh : Agrees.tsmCoherent initialAnf [(prop, Agrees.SlotKind.prop)]) :
    successAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  -- The admissibility classifier's atomic facts (op additive, c ∈ [-1,16]).
  have hAdmisFacts := hAdmis
  unfold Agrees.updatePropConsumeAdmissible at hAdmisFacts
  simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, decide_eq_true_eq,
    bne_iff_ne, ne_eq] at hAdmisFacts
  obtain ⟨⟨⟨⟨⟨⟨hOp, hCLo⟩, hCHi⟩, _hPc0⟩, _hPc1⟩, _hPt0⟩, _hPu0⟩ := hAdmisFacts
  have hOpc : Stack.Lower.binopOpcode op none = "OP_ADD" ∨ Stack.Lower.binopOpcode op none = "OP_SUB" := by
    rcases hOp with h | h <;> subst h
    · exact Or.inl rfl
    · exact Or.inr rfl
  -- The fragment is methodCall-free.
  have hNoMC : RunarVerification.ANF.Eval.noMethodCallBindings anfM.body = true := by
    rw [hBodyEq]; unfold Agrees.updatePropConsumeBody; rfl
  rw [RunarVerification.ANF.Eval.evalBindingsP_eq_evalBindings_of_noMethodCall
        p.methods initialAnf anfM.body hNoMC]
  -- No implicit params / post-pass.
  have hNoPreimage : Lower.bindingsUseCheckPreimage anfM.body = false := by
    rw [hBodyEq]; simp [Agrees.updatePropConsumeBody, Lower.bindingsUseCheckPreimage]
  have hNoCode : Lower.bindingsUseCodePart anfM.body = false := by
    rw [hBodyEq]; simp [Agrees.updatePropConsumeBody, Lower.bindingsUseCodePart]
  have hNoDeserialize : Lower.bindingsUseDeserializeState anfM.body = false := by
    rw [hBodyEq]; simp [Agrees.updatePropConsumeBody, Lower.bindingsUseDeserializeState]
  have hNoTerminalAssert : Lower.bodyEndsInAssert anfM.body = false := by
    rw [hBodyEq]; simp [Agrees.updatePropConsumeBody, Lower.bodyEndsInAssert]
  -- The raw lowered op list, keyed to the canonical body via the SM bridge.
  let RAW :=
      (Stack.Lower.lowerBindingsP p.methods p.properties
        Stack.Lower.defaultInlineBudget 0
        (Stack.Lower.computeLastUses (Agrees.updatePropConsumeBody prop op c)) []
        ((Agrees.updatePropConsumeBody prop op c).map (·.name))
        (Stack.Lower.collectConstInts (Agrees.updatePropConsumeBody prop op c))
        [prop]
        (Agrees.updatePropConsumeBody prop op c)).1
  have hRAW :
      RAW =
        (Stack.Lower.lowerBindingsP p.methods p.properties
          Stack.Lower.defaultInlineBudget 0
          (Stack.Lower.computeLastUses (Agrees.updatePropConsumeBody prop op c)) []
          ((Agrees.updatePropConsumeBody prop op c).map (·.name))
          (Stack.Lower.collectConstInts (Agrees.updatePropConsumeBody prop op c))
          [prop]
          (Agrees.updatePropConsumeBody prop op c)).1 := rfl
  have hUnique :
      ∀ m', m' ∈ p.methods → m'.isPublic = true →
        (m'.name == anfM.name) = true → m' = anfM :=
    unique_public_of_filter_singleton p anfM hSinglePublic
  have hP : p =
      { contractName := p.contractName,
        properties := p.properties,
        methods := p.methods } := rfl
  have hBodyOfRaw :
      (Lower.lower p).bodyOf anfM.name
        = (Lower.lowerMethod p.methods p.properties anfM).ops := by
    unfold StackProgram.bodyOf
    rw [hP, Agrees.findMethod_lower_public_unique
          p.contractName p.properties p.methods anfM hMem hPublic hUnique]
  have hMethodOpsRaw :
      (Lower.lowerMethod p.methods p.properties anfM).ops = RAW := by
    rw [Agrees.lowerMethod_ops_eq_userRaw_no_implicits_no_post
          p.methods p.properties anfM hNoPreimage hNoCode hNoTerminalAssert
          hNoDeserialize]
    show Agrees.lowerMethodUserRawOps p.methods p.properties anfM = RAW
    unfold Agrees.lowerMethodUserRawOps
    rw [hSM, hBodyEq]
    -- NEW-004: admissibility pins the op to `+`/`-`, so no raw slot.
    rw [Agrees.collectRawSlots_nil_updatePropConsumeBody prop op c hAdmis]
    rw [Agrees.arrayElemsOf_nil_updatePropConsumeBody prop op c]
  have hBodyOfEqRaw : (Lower.lower p).bodyOf anfM.name = RAW := by
    rw [hBodyOfRaw, hMethodOpsRaw]
  -- RAW reduces to the prop-name-free shape.
  have hRAWshape :
      RAW = [.dup, .push (.bigint c), .swap, .swap,
             .opcode (Stack.Lower.binopOpcode op none), .nip] := by
    rw [hRAW]
    exact Agrees.updatePropConsume_RAW_eq p.methods p.properties
      Stack.Lower.defaultInlineBudget
      (Stack.Lower.collectConstInts (Agrees.updatePropConsumeBody prop op c))
      prop op c hOp
  -- Entry runtime stack has a bigint on top (boundary fact for the M3 leaves).
  obtain ⟨i, tail, hStkTop⟩ :=
    Agrees.updatePropConsume_entry_stack_bigintTop Γ prop initialAnf initialStack
      hAgrees hTypedEntry hTsmTyped hCoh
  -- Leg M2: ANF eval agrees with `runOps RAW`.
  have hM2 :
      successAgrees
        (RunarVerification.ANF.Eval.evalBindings initialAnf anfM.body)
        (runOps RAW initialStack) := by
    rw [hBodyEq]
    show (RunarVerification.ANF.Eval.evalBindings initialAnf
            (Agrees.updatePropConsumeBody prop op c)).toOption.isSome
        ↔ (runOps RAW initialStack).toOption.isSome
    rw [hRAW]
    exact Agrees.successAgrees_updateProp_consume_unconditional
      p.methods p.properties Stack.Lower.defaultInlineBudget
      (Stack.Lower.collectConstInts (Agrees.updatePropConsumeBody prop op c)) Γ
      prop op c initialAnf initialStack hUntag hAgrees hAdmis hTypedEntry hTsmTyped hCoh
  -- Leg M2→method.
  have hM2Method :
      successAgrees
        (RunarVerification.ANF.Eval.evalBindings initialAnf anfM.body)
        (runMethod (Lower.lower p) anfM.name initialStack) := by
    have hRunEq :
        runMethod (Lower.lower p) anfM.name initialStack = runOps RAW initialStack := by
      unfold runMethod
      rw [hBodyOfEqRaw]
    rw [hRunEq]; exact hM2
  -- shape: post-peephole program is single-public with body `peepholeMethodOps RAW`.
  obtain ⟨hPubSingleton, hStackBody⟩ :=
    peepholeProgram_single_public_shape p anfM hSinglePublic hName
  have hPeepedOpsImg : (peepholedLoweredMethod p anfM).ops = peepholeMethodOps RAW := by
    show peepholeMethodOps (Lower.lowerMethod p.methods p.properties anfM).ops
      = peepholeMethodOps RAW
    rw [hMethodOpsRaw]
  -- M4: `runParsedBytes bytes = runOps (peepholeMethodOps RAW)` (push round-trip).
  have hEmitPush : Parse.AreRunarEmittablePush (peepholedLoweredMethod p anfM).ops := by
    show Parse.areRunarEmittablePushBool (peepholedLoweredMethod p anfM).ops = true
    rw [hPeepedOpsImg, hRAW]
    exact updatePropConsume_image_emittable p.methods p.properties
      Stack.Lower.defaultInlineBudget
      (Stack.Lower.collectConstInts (Agrees.updatePropConsumeBody prop op c))
      prop op c hOp hCLo hCHi
  have hM4 :
      runParsedBytes bytes initialStack = runOps (peepholeMethodOps RAW) initialStack := by
    have hEq :
        runParsedBytes bytes initialStack
          = runOps (peepholedLoweredMethod p anfM).ops initialStack :=
      compileSafe_single_public_runOps_eq_push p bytes (peepholedLoweredMethod p anfM)
        initialStack hSafe hPubSingleton hEmitPush
    rw [hEq, hPeepedOpsImg]
  -- M3 (operational): `runOps (peepholeMethodOps RAW) = runOps RAW`.
  have hM3 :
      runOps (peepholeMethodOps RAW) initialStack = runOps RAW initialStack := by
    rw [hRAWshape]
    exact updateProp_M3_full c (Stack.Lower.binopOpcode op none) hOpc hCLo hCHi
      i tail initialStack hStkTop
  -- Compose: M2 ∘ M3 ∘ M4.
  have hParsed :
      successAgrees
        (runMethod (Lower.lower p) anfM.name initialStack)
        (runParsedBytes bytes initialStack) := by
    rw [hM4, hM3]
    have hMethodEq :
        runMethod (Lower.lower p) anfM.name initialStack = runOps RAW initialStack := by
      unfold runMethod; rw [hBodyOfEqRaw]
    rw [hMethodEq]
    exact successAgrees_refl _
  exact successAgrees_trans _ _ _ hM2Method hParsed

/-- **update_prop consume theorem (HEADLINE, acceptance bit).** The wave-64
discharge restated over `acceptAgrees` (2026-06-11 truthy-top success-bit
repair). The fragment is VALUE-terminated (`prop ± c ; update_prop` — the
last binding is `update_prop`, not `assert`), so the restatement carries
the keyed truthiness premise `hTopTruthy` (FLAGGED: new hypothesis vs. the
completion-era statement; required — the updated value can be `0`). -/
theorem compileSafe_observational_correct_updateProp_consume
    (p : ANFProgram) (hWF : WF.ANF p) (anfM : ANFMethod) (bytes : ByteArray)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (Γ : RunarVerification.ANF.WellTyped.TypeEnv)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (prop op : String) (c : Int)
    (hBodyEq : anfM.body = Agrees.updatePropConsumeBody prop op c)
    (hSM : List.reverse (anfM.params.map (fun p => some p.name)) = ([prop] : Lower.StackMap))
    (hAdmis : Agrees.updatePropConsumeAdmissible prop op c = true)
    (hAgrees : Agrees.agreesTagged [(prop, Agrees.SlotKind.prop)] initialAnf initialStack)
    (hUntag : Agrees.untagSm [(prop, Agrees.SlotKind.prop)] = ([prop] : Lower.StackMap))
    (hTypedEntry : RunarVerification.ANF.WellTyped.EntryBigintTyped Γ initialAnf)
    (hTsmTyped : Agrees.entryTsmArithTyped Γ [(prop, Agrees.SlotKind.prop)])
    (hCoh : Agrees.tsmCoherent initialAnf [(prop, Agrees.SlotKind.prop)])
    (hTopTruthy : Lower.bodyEndsInAssert anfM.body = false →
      ∀ s, runParsedBytes bytes initialStack = .ok s →
        topTruthy s.stack = true) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hOld := updateProp_consume_completion
    p hWF anfM bytes hMem hPublic hSafe initialAnf initialStack Γ
    hSinglePublic hName prop op c hBodyEq hSM hAdmis hAgrees hUntag
    hTypedEntry hTsmTyped hCoh
  have hNoTA : Lower.bodyEndsInAssert anfM.body = false := by
    rw [hBodyEq]; simp [Agrees.updatePropConsumeBody, Lower.bodyEndsInAssert]
  exact Stack.Eval.acceptAgrees_of_completion_of_truthy hOld (hTopTruthy hNoTA)

/-! ### Wave 63 — MANDATORY smoke: the consume theorem fires end-to-end

The canonical single-public `count + 1 ; update_prop count` stateful-increment
program, fired through `compileSafe_observational_correct_updateProp_consume`.
Anti-vacuous: both the ANF eval and the deployed-bytes run succeed. -/

private def wave63SmokeProg : ANF.ANFProgram :=
  { contractName := "Counter"
    properties := [ANF.ANFProperty.mk "count" .bigint false none]
    methods :=
      [ { name := "inc"
          params := [ANF.ANFParam.mk "count" .bigint]
          body := Agrees.updatePropConsumeBody "count" "+" 1
          isPublic := true } ] }

private def wave63SmokeMethod : ANF.ANFMethod :=
  { name := "inc"
    params := [ANF.ANFParam.mk "count" .bigint]
    body := Agrees.updatePropConsumeBody "count" "+" 1
    isPublic := true }

private def wave63SmokeEnv : RunarVerification.ANF.WellTyped.TypeEnv :=
  RunarVerification.ANF.Typed.TypeEnv.empty.extend "count" .bigint
private def wave63SmokeAnf : State := { props := [("count", .vBigint 5)] }
private def wave63SmokeStk : StackState :=
  { stack := [.vBigint 5], props := [("count", .vBigint 5)] }
private def wave63SmokeBytes : ByteArray :=
  Emit.emitFast (peepholeProgram (Lower.lower wave63SmokeProg))

private theorem wave63Smoke_validate :
    validateStackProgram (peepholeProgram (Lower.lower wave63SmokeProg)) = .ok () := by
  have h : (validateStackProgram (peepholeProgram (Lower.lower wave63SmokeProg))).toOption.isSome
      = true := by native_decide
  cases hv : validateStackProgram (peepholeProgram (Lower.lower wave63SmokeProg)) with
  | ok u => cases u; rfl
  | error e => rw [hv] at h; simp [Except.toOption] at h

private theorem wave63Smoke_compileSafe :
    compileSafe wave63SmokeProg = .ok wave63SmokeBytes := by
  unfold compileSafe wave63SmokeBytes
  change
    (do
      validateStackProgram (peepholeProgram (Lower.lower wave63SmokeProg))
      Except.ok (Emit.emitFast (peepholeProgram (Lower.lower wave63SmokeProg))))
      = Except.ok (Emit.emitFast (peepholeProgram (Lower.lower wave63SmokeProg)))
  rw [wave63Smoke_validate]
  rfl

private theorem wave63Smoke_mem : wave63SmokeMethod ∈ wave63SmokeProg.methods := by
  unfold wave63SmokeProg wave63SmokeMethod; simp

private theorem wave63Smoke_filter :
    wave63SmokeProg.methods.filter (·.isPublic) = [wave63SmokeMethod] := by
  unfold wave63SmokeProg wave63SmokeMethod; rfl

private theorem wave63Smoke_entryBigintTyped :
    RunarVerification.ANF.WellTyped.EntryBigintTyped wave63SmokeEnv wave63SmokeAnf := by
  intro nm hnm
  by_cases h : nm = "count"
  · subst h; exact ⟨.vBigint 5, rfl, ⟨5, rfl⟩⟩
  · exfalso
    have hc : ("count" == nm) = false := by
      rw [beq_eq_false_iff_ne]; exact fun hh => h hh.symm
    simp only [wave63SmokeEnv, RunarVerification.ANF.Typed.TypeEnv.lookup,
      RunarVerification.ANF.Typed.TypeEnv.extend, RunarVerification.ANF.Typed.TypeEnv.empty,
      List.find?_cons, hc, List.find?_nil, Option.map_none, reduceCtorEq] at hnm

private theorem wave63Smoke_agreesTagged :
    Agrees.agreesTagged [("count", Agrees.SlotKind.prop)] wave63SmokeAnf wave63SmokeStk := by
  refine ⟨?_, rfl, rfl⟩
  show Agrees.taggedStackAligned [("count", Agrees.SlotKind.prop)] wave63SmokeAnf wave63SmokeStk.stack
  refine ⟨?_, ?_⟩
  · show Agrees.lookupAnfByKind wave63SmokeAnf ("count", Agrees.SlotKind.prop) = some (.vBigint 5); rfl
  · trivial

private theorem wave63Smoke_coh :
    Agrees.tsmCoherent wave63SmokeAnf [("count", Agrees.SlotKind.prop)] := by
  intro st hs
  simp only [List.mem_singleton] at hs
  subst hs
  show Agrees.lookupAnfByKind wave63SmokeAnf ("count", Agrees.SlotKind.prop)
    = wave63SmokeAnf.resolveRef "count"
  rfl

private theorem wave63Smoke_wt :
    Agrees.entryTsmArithTyped wave63SmokeEnv [("count", Agrees.SlotKind.prop)] := by
  intro st hs
  simp only [List.mem_singleton] at hs
  subst hs
  show wave63SmokeEnv.lookup "count" = some .bigint; decide

/-- **Wave 63 smoke** — the consume theorem instantiated on the concrete
`count + 1 ; update_prop count` program (RESTATED on the acceptance bit
2026-06-11; the keyed truthiness premise is discharged by `native_decide`
on the concrete run — the incremented `6` on top is truthy). -/
theorem wave63_updateProp_consume_smoke :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP wave63SmokeProg.methods wave63SmokeAnf
        wave63SmokeMethod.body)
      (runParsedBytes wave63SmokeBytes wave63SmokeStk) :=
  compileSafe_observational_correct_updateProp_consume
    wave63SmokeProg (by native_decide) wave63SmokeMethod wave63SmokeBytes
    wave63Smoke_mem rfl wave63Smoke_compileSafe wave63SmokeAnf wave63SmokeStk wave63SmokeEnv
    wave63Smoke_filter (by decide) "count" "+" 1 rfl rfl (by decide)
    wave63Smoke_agreesTagged rfl wave63Smoke_entryBigintTyped wave63Smoke_wt wave63Smoke_coh
    (fun _ => Stack.Eval.truthy_of_scriptAccepts (by native_decide))

/-- **Wave 63 smoke — anti-vacuity.**  Both the ANF eval and the deployed-bytes
run of the smoke program succeed (the latter is ACCEPTED, which implies
completion). -/
theorem wave63_updateProp_consume_smoke_anti_vacuous :
    (RunarVerification.ANF.Eval.evalBindingsP wave63SmokeProg.methods wave63SmokeAnf
        wave63SmokeMethod.body).toOption.isSome
    ∧ (runParsedBytes wave63SmokeBytes wave63SmokeStk).toOption.isSome := by
  have hAnf : (RunarVerification.ANF.Eval.evalBindingsP wave63SmokeProg.methods wave63SmokeAnf
      wave63SmokeMethod.body).toOption.isSome := by native_decide
  exact ⟨hAnf,
    Stack.Eval.isSome_of_scriptAccepts ((wave63_updateProp_consume_smoke).mp hAnf)⟩

/-! ### Wave 66 — the `method_call` consume theorem

The dispatch-level consume theorem that retires the `method_call`
sub-omnibus axiom `compileSafe_observational_correct_modulo_method_call_codegen`
(REMOVED in wave 66 step 2, 2026-05-24). The omnibus `by_cases` cascade
now classifies on `Agrees.methodCallConsumeShapeBool` and discharges the
TRUE case with this theorem; non-passthrough method_call bodies fall
through the unchanged else cascade to the sound crypto_call fallback.

The retirable fragment is the **param-passthrough** `method_call` shape
(`Agrees.methodCallConsumeShapeBool`): a single-public method whose body
is one `methodCall` of a one-param identity helper `helper(p){return p}`,
with the call-site arg at depth-0 last-use. The whole method lowers to
the EMPTY op list (`Agrees.lowerMethodUserRawOps_methodCall_passthrough`),
so the M3 / M4 legs are TRIVIAL (`peephole [] = []`,
`AreRunarEmittablePush []`).

Composition (same conclusion as the axiom):
* **M2** — the wave-65 from-entry passthrough walk
  `Agrees.successAgrees_methodCall_passthrough_unconditional` gives the
  body-level success iff between `evalBindingsP` and `runOps RAW`, with
  `RAW = lowerMethodUserRawOps p.methods p.properties anfM = []`.
* **M2→method** — `runMethod = runOps RAW` via
  `runMethod_lower_public_unique_no_post_eq_userRaw`.
* **M3 / M4** — `runParsedBytes bytes = runOps (peepholeMethodOps []) =
  runOps [] = .ok stk`, succeeding unconditionally.

The arg value `av` + the caller-frame arg resolution `hArg` are DERIVED
from the typed/agreement entry bundle (`agreesTagged [(a,.param)]` +
`tsmCoherent`), NOT hand-supplied — §2.1-compliant input-side
hypotheses only. -/
private theorem methodCall_consume_completion
    (p : ANFProgram) (_hWF : WF.ANF p) (anfM : ANFMethod) (bytes : ByteArray)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (a : String)
    (hShape : Agrees.methodCallConsumeShapeBool p.methods anfM = true)
    (hAgrees : Agrees.agreesTagged [(a, Agrees.SlotKind.param)] initialAnf initialStack)
    (hAName : (Agrees.methodCallConsumeShapeBool p.methods anfM = true) →
        (anfM.params.map (fun p => some p.name)).reverse = ([a] : Lower.StackMap))
    (hCoh : Agrees.tsmCoherent initialAnf [(a, Agrees.SlotKind.param)]) :
    successAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  -- Extract the passthrough witnesses + facts from the classifier.
  obtain ⟨a', bn, obj, method, pp, r', src, psrc, atype, ptype, m',
    hPa, hBd, hObjNe, hLast, hLk, hMP, hMB⟩ :=
    Agrees.methodCallConsumeShapeBool_extract p.methods anfM hShape
  -- The classifier's reversed param name is `a` (from the keyed premise),
  -- and the extraction's `a'` is the same param name; reconcile them.
  have hSm : (anfM.params.map (fun p => some p.name)).reverse = ([a] : Lower.StackMap) := hAName hShape
  have hAeq : a' = a := by
    rw [hPa] at hSm
    simp only [List.map_cons, List.map_nil, List.reverse_cons,
      List.reverse_nil, List.nil_append] at hSm
    exact Option.some.inj (List.cons.injEq .. ▸ hSm).1
  subst hAeq
  -- The ANF lookup of the callee (needed by the ANF half of the walk).
  have hLkAnf : RunarVerification.ANF.Eval.lookupMethod p.methods method = some m' := by
    rw [show (RunarVerification.ANF.Eval.lookupMethod p.methods method)
          = Stack.Lower.lookupMethod p.methods method from rfl]
    exact hLk
  -- DERIVE the caller-frame arg resolution `hArg` from the entry bundle.
  -- A non-empty tagged map forces a non-empty runtime stack; the head
  -- aligns the param `a'` (= `lookupParam a'`), and `tsmCoherent`
  -- equates it with `resolveRef a'`.
  have hAlign : Agrees.taggedStackAligned [(a', Agrees.SlotKind.param)]
      initialAnf initialStack.stack := hAgrees.1
  obtain ⟨topV, restStk, hStkCases⟩ :
      ∃ topV restStk, initialStack.stack = topV :: restStk := by
    match hCases : initialStack.stack with
    | [] => rw [hCases] at hAlign; unfold Agrees.taggedStackAligned at hAlign
            exact absurd hAlign (by simp)
    | topV :: restStk => exact ⟨topV, restStk, rfl⟩
  have hHead : Agrees.lookupAnfByKind initialAnf (a', Agrees.SlotKind.param) = some topV := by
    rw [hStkCases] at hAlign; unfold Agrees.taggedStackAligned at hAlign; exact hAlign.1
  have hArg : initialAnf.resolveRef a' = some topV := by
    have hC := hCoh (a', Agrees.SlotKind.param) (by simp)
    rw [← hC]; exact hHead
  -- The method's raw op list is EMPTY.
  have hRawNil : Agrees.lowerMethodUserRawOps p.methods p.properties anfM = [] :=
    Agrees.lowerMethodUserRawOps_methodCall_passthrough p.methods p.properties anfM hShape
  -- Unique-public selection fact for the runtime / shape bridges.
  have hUnique :
      ∀ m'', m'' ∈ p.methods → m''.isPublic = true →
        (m''.name == anfM.name) = true → m'' = anfM :=
    unique_public_of_filter_singleton p anfM hSinglePublic
  -- No implicit params / post-pass (the passthrough body is pure).
  have hNoPreimage : Lower.bindingsUseCheckPreimage anfM.body = false := by
    rw [hBd]; simp [Lower.bindingsUseCheckPreimage]
  have hNoCode : Lower.bindingsUseCodePart anfM.body = false := by
    rw [hBd]; simp [Lower.bindingsUseCodePart]
  have hNoDeserialize : Lower.bindingsUseDeserializeState anfM.body = false := by
    rw [hBd]; simp [Lower.bindingsUseDeserializeState]
  have hNoTerminalAssert : Lower.bodyEndsInAssert anfM.body = false := by
    rw [hBd]; simp [Lower.bodyEndsInAssert]
  -- M2: the from-entry passthrough walk, instantiated at the method-level
  -- lowering parameters so its RAW is `lowerMethodUserRawOps`.
  have hM2 :
      successAgrees
        (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
        (runOps (Agrees.lowerMethodUserRawOps p.methods p.properties anfM) initialStack) := by
    have hWalk :=
      Agrees.successAgrees_methodCall_passthrough_unconditional
        p.methods p.properties 7 0
        (Stack.Lower.computeLastUses anfM.body) []
        (anfM.body.map (·.name))
        (Stack.Lower.collectConstInts anfM.body)
        [] bn obj method a' pp r' src psrc ptype m'
        initialAnf initialStack topV
        hLk hLkAnf
        (by
          unfold Stack.Lower.StackMap.depth? List.findIdx?
          have hne : (a' == obj) = false :=
            beq_eq_false_iff_ne.mpr (fun hh => hObjNe hh.symm)
          simp [List.findIdx?.go, hne])
        hMP hMB hArg hLast
        rfl rfl
    -- Turn the walk's literal-singleton body back into `anfM.body` so it
    -- references the method's own body throughout.
    rw [← hBd] at hWalk
    -- `lowerMethodUserRawOps` IS the walk's RAW (budget 8 = 7+1, sm = [a']).
    have hRawEq :
        Agrees.lowerMethodUserRawOps p.methods p.properties anfM
          = (Stack.Lower.lowerBindingsP p.methods p.properties (7 + 1)
              0 (Stack.Lower.computeLastUses anfM.body) []
              (anfM.body.map (·.name))
              (Stack.Lower.collectConstInts anfM.body) ([a'] : Lower.StackMap)
              anfM.body).1 := by
      unfold Agrees.lowerMethodUserRawOps
      have hBudget : Stack.Lower.defaultInlineBudget = 7 + 1 := rfl
      have hSmRev : (anfM.params.map (fun pp' => some pp'.name)).reverse
          = ([a'] : Lower.StackMap) := by
        rw [hPa]; rfl
      -- NEW-004: a singleton `.methodCall` body marks no raw slot.
      rw [Agrees.collectRawSlots_nil_of_methodCallConsumeShapeBool
            p.methods anfM hShape]
      rw [Agrees.arrayElemsOf_nil_of_methodCallConsumeShapeBool
            p.methods anfM hShape]
      rw [hBudget, hSmRev]
    rw [hRawEq]
    exact hWalk
  -- M2→method: `runMethod = runOps RAW`.
  have hM2Method :
      successAgrees
        (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
        (runMethod (Lower.lower p) anfM.name initialStack) := by
    have hRunEq :
        runMethod (Lower.lower p) anfM.name initialStack
          = runOps (Agrees.lowerMethodUserRawOps p.methods p.properties anfM) initialStack := by
      have hP : p =
          { contractName := p.contractName,
            properties := p.properties,
            methods := p.methods } := rfl
      rw [hP]
      exact Agrees.runMethod_lower_public_unique_no_post_eq_userRaw
        p.contractName p.properties p.methods anfM initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize
    rw [hRunEq]; exact hM2
  -- `peepholeMethodOps [] = []` (each pass maps the empty op list to
  -- itself, via the `_nil` lemmas).
  have hPeepNil : peepholeMethodOps ([] : List StackOp) = [] := by
    unfold peepholeMethodOps
    have hNoIfNil : Peephole.noIfOp ([] : List StackOp) := by simp [Peephole.noIfOp]
    have h1 : Peephole.peepholePassAll [] = ([] : List StackOp) := by
      rw [Peephole.peepholePassAll_eq_flat_of_noIfOp [] hNoIfNil,
          Peephole.peepholePassAllFlat_eq_outer_inner, Peephole.passAllInner15_def,
          Peephole.passStage4_def, Peephole.passStage3_def,
          Peephole.passStage2_def, Peephole.passStage1_def]; rfl
    rw [h1, Peephole.peepholePostFold_nil, Peephole.peepholeChainFold_nil,
      Peephole.peepholeRollPickFold_nil]
  -- shape: the post-peephole program is single-public with body
  -- `peepholeMethodOps RAW = peepholeMethodOps [] = []`.
  obtain ⟨hPubSingleton, _hStackBody⟩ :=
    peepholeProgram_single_public_shape p anfM hSinglePublic hName
  have hPeepedOpsImg :
      (peepholedLoweredMethod p anfM).ops = [] := by
    show peepholeMethodOps (Lower.lowerMethod p.methods p.properties anfM).ops = []
    rw [Agrees.lowerMethod_ops_eq_userRaw_no_implicits_no_post
          p.methods p.properties anfM hNoPreimage hNoCode hNoTerminalAssert
          hNoDeserialize, hRawNil, hPeepNil]
  -- M4: `runParsedBytes bytes = runOps [] = .ok stk`.
  have hEmitPush : Parse.AreRunarEmittablePush (peepholedLoweredMethod p anfM).ops := by
    show Parse.areRunarEmittablePushBool (peepholedLoweredMethod p anfM).ops = true
    rw [hPeepedOpsImg]; rfl
  have hM4 :
      runParsedBytes bytes initialStack = runOps [] initialStack := by
    have hEq :
        runParsedBytes bytes initialStack
          = runOps (peepholedLoweredMethod p anfM).ops initialStack :=
      compileSafe_single_public_runOps_eq_push p bytes (peepholedLoweredMethod p anfM)
        initialStack hSafe hPubSingleton hEmitPush
    rw [hEq, hPeepedOpsImg]
  have hParsed :
      successAgrees
        (runMethod (Lower.lower p) anfM.name initialStack)
        (runParsedBytes bytes initialStack) := by
    rw [hM4]
    have hMethodEq :
        runMethod (Lower.lower p) anfM.name initialStack = runOps [] initialStack := by
      have hRunEq :
          runMethod (Lower.lower p) anfM.name initialStack
            = runOps (Agrees.lowerMethodUserRawOps p.methods p.properties anfM) initialStack := by
        have hP : p =
            { contractName := p.contractName,
              properties := p.properties,
              methods := p.methods } := rfl
        rw [hP]
        exact Agrees.runMethod_lower_public_unique_no_post_eq_userRaw
          p.contractName p.properties p.methods anfM initialStack hMem hPublic hUnique
          hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize
      rw [hRunEq, hRawNil]
    rw [hMethodEq]
    exact successAgrees_refl _
  exact successAgrees_trans _ _ _ hM2Method hParsed

/-- **method_call consume theorem (HEADLINE, acceptance bit).** The wave-66
discharge restated over `acceptAgrees` (2026-06-11 truthy-top success-bit
repair). The passthrough fragment is VALUE-terminated (the passed-through
param lands on top; the body's single binding is a `methodCall`), so the
restatement carries the keyed truthiness premise `hTopTruthy` (FLAGGED:
new hypothesis vs. the completion-era statement; required — a passthrough
of `0` completes but is NOT accepted). -/
theorem compileSafe_observational_correct_methodCall_consume
    (p : ANFProgram) (hWF : WF.ANF p) (anfM : ANFMethod) (bytes : ByteArray)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (a : String)
    (hShape : Agrees.methodCallConsumeShapeBool p.methods anfM = true)
    (hAgrees : Agrees.agreesTagged [(a, Agrees.SlotKind.param)] initialAnf initialStack)
    (hAName : (Agrees.methodCallConsumeShapeBool p.methods anfM = true) →
        (anfM.params.map (fun p => some p.name)).reverse = ([a] : Lower.StackMap))
    (hCoh : Agrees.tsmCoherent initialAnf [(a, Agrees.SlotKind.param)])
    (hTopTruthy : Lower.bodyEndsInAssert anfM.body = false →
      ∀ s, runParsedBytes bytes initialStack = .ok s →
        topTruthy s.stack = true) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hOld := methodCall_consume_completion
    p hWF anfM bytes hMem hPublic hSafe initialAnf initialStack
    hSinglePublic hName a hShape hAgrees hAName hCoh
  obtain ⟨a', bn, obj, method, pp, r', src, psrc, atype, ptype, m',
    hPa, hBd, _, _, _, _, _⟩ :=
    Agrees.methodCallConsumeShapeBool_extract p.methods anfM hShape
  have hNoTA : Lower.bodyEndsInAssert anfM.body = false := by
    rw [hBd]; simp [Lower.bodyEndsInAssert]
  exact Stack.Eval.acceptAgrees_of_completion_of_truthy hOld (hTopTruthy hNoTA)


end Soundness
end Pipeline
end RunarVerification
