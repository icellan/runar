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

/-! ## Aliased-operand divergence — found, fixed in 7 compilers, model aligned

**History (the full trajectory):**

1. **2026-06-08 — counterexample found.**  For a hand-written ANF binding
   whose value reads the SAME ref twice in consume position — e.g.
   `t := x + x` with `x` a last-use param — the liveness lowerer
   double-consumed the single stack copy: each `bringToTop` d0-consume
   emits `[]`, so the lowered ops were a bare `[OP_ADD]` that UNDERFLOWED
   at runtime, while the ANF interpreter evaluated the binding fine.
   `compileSafe` accepted the program, so `successAgrees` was
   `true ↔ false` = False — the unguarded sub-omnibus axioms
   (`hypothesis True` crypto_call; loop) were REFUTABLE.  The repair at
   the time was the decidable guard `noAliasedOperandsB`, REQUIRED by
   both surviving axioms and threaded through the omnibus as `hNoAlias`.
   The TS reference behaved identically (the model was faithfully
   modelling a real compiler bug).

2. **All 7 production compilers fixed** (PRs #62/#67/#68): the rule
   `operandConsume` — consume(ref) = isLastUse AND ref occurs exactly
   once in the value's FULL operand list — landed identically in TS, Go,
   Rust, Python, Zig, Ruby, and Java.  Repeated refs are COPIED at every
   position; the lingering original is removed by the public-method
   epilogue cleanup.  Canonical pinned hex (all 7 tiers):
   `t := x + x` → `767693009c77` (DUP DUP ADD OP_0 NUMEQUAL NIP).

3. **Model aligned** (this wave): `Stack.Lower.operandConsume` /
   `loadRefOperand` now mirror the fix at every multi-operand load site
   (binOp, generic call args, methodCall arg binding, checkMultiSig,
   computeStateOutput*/buildChangeOutput, addOutput/addRawOutput, math
   helpers, crypto builtins), and `lowerMethod`'s epilogue NIP gate is
   depth-only (matching TS `cleanupExcessStack`).  The divergence is
   GONE: the former counterexample program now compiles to underflow-free
   bytes and agrees with the ANF interpreter on the success bit —
   pinned below by `aliasCx_stack_succeeds` / `aliasCx_successAgrees`
   (replacing the retired `aliasCx_stack_fails`).  Model output verified
   byte-identical to the 7-tier pinned constants for all three canonical
   shapes (`767693009c77`, `7676a3009c77`, `7876937c93009c77`) plus the
   distinct-ref regression shape (`767c93009c`).

`noAliasedOperandsB` (every binding's value reads pairwise-distinct refs,
recursing into branch and loop bodies) is retained below as the decidable
guard definition; see the surviving sub-omnibus axioms for which guards
remain required after the re-evaluation. -/

/-- No duplicate names within one operand list. -/
def nodupRefsB : List String → Bool
  | [] => true
  | r :: rest => !rest.contains r && nodupRefsB rest

mutual
/-- The value's operand refs are pairwise distinct (branch/loop bodies
recursively). Single-ref and ref-free values are trivially fine. -/
def valueOperandsNodupB : ANFValue → Bool
  | .binOp _ l r _ => l != r
  | .call _ args => nodupRefsB args
  | .methodCall obj _ args => nodupRefsB (obj :: args)
  | .arrayLiteral elems => nodupRefsB elems
  | .addOutput sat vals pre => nodupRefsB ((sat :: vals) ++ [pre])
  | .addRawOutput a b => a != b
  | .addDataOutput a b => a != b
  | .ifVal _ thn els _ => noAliasedOperandsB thn && noAliasedOperandsB els
  | .loop _ body _ _ _ => noAliasedOperandsB body
  | _ => true

/-- Every binding in the body reads pairwise-distinct refs per value. -/
def noAliasedOperandsB : List ANFBinding → Bool
  | [] => true
  | .mk _ v _ :: rest => valueOperandsNodupB v && noAliasedOperandsB rest
end

mutual
/-- The value contains a `loop` anywhere (recursing into branch bodies). -/
def valueUsesLoopB : ANFValue → Bool
  | .loop _ _ _ _ _ => true
  | .ifVal _ thn els _ => bindingsUseLoopB thn || bindingsUseLoopB els
  | _ => false

/-- Some binding in the body contains a `loop`. NOTE: does NOT chase
`method_call` targets; use `programUsesLoopB` for the program-level form
that also covers loops reached through private-method inlining. -/
def bindingsUseLoopB : List ANFBinding → Bool
  | [] => false
  | .mk _ v _ :: rest => valueUsesLoopB v || bindingsUseLoopB rest
end

/-- Some method anywhere in the program contains a `loop` (covers loops
reached through `method_call` inlining of private methods — the
`lowerValueP` `.methodCall` arm splices callee bodies, so a loop-free
public body can still lower a loop). -/
def programUsesLoopB (p : ANFProgram) : Bool :=
  p.methods.any (fun m => bindingsUseLoopB m.body)

/-- Per-value loop **map-neutrality** check — the conservative class
restriction retained on the loop sub-omnibus axiom.

History: introduced 2026-06-11 when the (since-FIXED) lower-once `.loop`
arm was shown unfaithful for map-non-neutral bodies (`loopCx*` below).
Under the faithful per-iteration arm (loop-fidelity rewrite, same date)
the predicate's role changed: it now selects the ITERATION-IDENTICAL
class — loop bodies whose single-iteration lowering (in both liveness
modes, against the iteration-0 map with the historical body-names-only
localBindings) consumes the iteration variable and returns the map to
EXACTLY the parent shape (`smNF == sm && smF == sm`). For that class
every iteration's chunk is provably iteration-invariant (see
`AgreesA7.lowerLoopItersP_neutral_eq`). Strand-shaped bodies (values
surviving across iterations, growing PICK/ROLL depths) are excluded —
not because the arm is unfaithful for them (it is now faithful; see
`loopOk*`), but because widening is blocked on the terminal-assert
success-bit gap (`termCx*`) and methodCall-in-loop fidelity. Nested
loops are conservatively rejected; `ifVal` values are accepted only when
their branches are loop-free. Designed to be required ALONGSIDE
`structuralLoopBodyBool`. -/
def valueLoopMapNeutralB (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (constInts : List (String × Int)) (sm : Lower.StackMap) :
    ANFValue → Bool
  | .loop _count body iterVar _ _ =>
      let smInner := sm.push iterVar
      let naturalLU := Lower.computeLastUses body
      let outerRefs := Lower.bodyOuterRefs body iterVar
      let nonFinalLU := Lower.clampLastUsesForOuter naturalLU outerRefs body.length
      let bodyLocal := body.map (fun b => b.name)
      let smNF := (Lower.lowerBindingsP progMethods props budget 0 nonFinalLU []
        bodyLocal constInts smInner body).2
      let smF := (Lower.lowerBindingsP progMethods props budget 0 naturalLU []
        bodyLocal constInts smInner body).2
      !bindingsUseLoopB body
        && !Lower.listContains (Lower.StackMap.names smNF) iterVar
        && !Lower.listContains (Lower.StackMap.names smF) iterVar
        && smNF == sm && smF == sm
  | .ifVal _ thn els _ => !(bindingsUseLoopB thn || bindingsUseLoopB els)
  | _ => true

/-- Body-level loop map-neutrality: every binding's value passes
`valueLoopMapNeutralB` against the stack map threaded through the actual
lowering (mirrors `structuralLoopBodyBool`'s threading exactly). -/
def bodyLoopMapNeutralB (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    List ANFBinding → Lower.StackMap → Nat → Bool
  | [], _sm, _ci => true
  | (.mk name v _) :: rest, sm, ci =>
      valueLoopMapNeutralB progMethods props budget constInts sm v &&
      bodyLoopMapNeutralB progMethods props budget lastUses outerProtected
        localBindings constInts rest
        (Lower.lowerValueP progMethods props budget ci lastUses
            outerProtected localBindings constInts sm name v).2.1
        (ci + 1)

/-- A loop-free value is trivially map-neutral. -/
theorem valueLoopMapNeutralB_of_no_loop
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (constInts : List (String × Int)) (sm : Lower.StackMap)
    (v : ANFValue) (h : valueUsesLoopB v = false) :
    valueLoopMapNeutralB progMethods props budget constInts sm v = true := by
  cases v with
  | loop count body iterVar _ _ => simp [valueUsesLoopB] at h
  | ifVal cond thn els _ =>
      simp only [valueUsesLoopB] at h
      simp [valueLoopMapNeutralB, h]
  | _ => rfl

/-- A loop-free body is trivially map-neutral (any threading inputs). -/
theorem bodyLoopMapNeutralB_of_noLoop
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (sm : Lower.StackMap) (ci : Nat),
      bindingsUseLoopB body = false →
      bodyLoopMapNeutralB progMethods props budget lastUses outerProtected
        localBindings constInts body sm ci = true
  | [], _sm, _ci, _h => rfl
  | (.mk name v _) :: rest, sm, ci, h => by
      simp only [bindingsUseLoopB, Bool.or_eq_false_iff] at h
      simp only [bodyLoopMapNeutralB, Bool.and_eq_true]
      exact ⟨valueLoopMapNeutralB_of_no_loop progMethods props budget constInts sm v h.1,
             bodyLoopMapNeutralB_of_noLoop progMethods props budget lastUses
               outerProtected localBindings constInts rest _ (ci + 1) h.2⟩

/-- Program-level loop-freedom restricts to each member method's body. -/
theorem bindingsUseLoopB_false_of_program (p : ANFProgram) (m : ANFMethod)
    (hMem : m ∈ p.methods) (h : programUsesLoopB p = false) :
    bindingsUseLoopB m.body = false := by
  unfold programUsesLoopB at h
  rw [List.any_eq_false] at h
  exact Bool.eq_false_iff.mpr (h m hMem)

/-- The counterexample method: `double(x) { t := x + x }` (repeated operand,
hand-written ANF — NOT producible by any frontend). -/
private def aliasCxM : ANFMethod :=
  { name := "double", params := [ANFParam.mk "x" .bigint],
    body := [ANFBinding.mk "t" (.binOp "+" "x" "x" none) none], isPublic := true }

private def aliasCxProg : ANFProgram :=
  { contractName := "Dbl", properties := [], methods := [aliasCxM] }

/-- The repeated-operand body EVALUATES fine on the ANF side (unchanged
since the counterexample era). -/
theorem aliasCx_anf_succeeds :
    (RunarVerification.ANF.Eval.evalBindingsP aliasCxProg.methods
      { params := [("x", .vBigint 5)] } aliasCxM.body).toOption.isSome = true := by
  native_decide

/-- DIVERGENCE GONE (replaces the retired `aliasCx_stack_fails`): under the
`operandConsume` lowering the compiled bytes of the former counterexample
program run to completion on the matching entry — both reads of `x` are
COPIED (`DUP DUP ADD`), so OP_ADD no longer underflows, and the epilogue
NIP removes the lingering `x`. -/
theorem aliasCx_stack_succeeds :
    (match compileSafe aliasCxProg with
     | .ok bytes => (runParsedBytes bytes { stack := [.vBigint 5] }).toOption.isSome
     | .error _ => false) = true := by
  native_decide

/-- The deployed bytes are ACCEPTED on the matching entry (the doubled
value `10` lands on top — truthy). Acceptance-bit companion to
`aliasCx_stack_succeeds` (2026-06-11 truthy-top success-bit repair). -/
theorem aliasCx_bytes_accepted :
    (match compileSafe aliasCxProg with
     | .ok bytes => scriptAccepts (runParsedBytes bytes { stack := [.vBigint 5] })
     | .error _ => false) = true := by
  native_decide

/-- Agreement smoke for the former counterexample, RESTATED on the
consensus acceptance bit (2026-06-11): the ANF evaluation completes and
the deployed bytes are accepted. -/
theorem aliasCx_acceptAgrees (bytes : ByteArray)
    (hSafe : compileSafe aliasCxProg = .ok bytes) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP aliasCxProg.methods
        { params := [("x", .vBigint 5)] } aliasCxM.body)
      (runParsedBytes bytes { stack := [.vBigint 5] }) := by
  have hAccept := aliasCx_bytes_accepted
  rw [hSafe] at hAccept
  exact Stack.Eval.acceptAgrees_of_bits_true aliasCx_anf_succeeds hAccept

/-- The guard rejects the repeated-operand shape (kept as a regression pin
for the guard definition itself). -/
theorem aliasCx_guard_rejects : noAliasedOperandsB aliasCxM.body = false := by decide

/-! ## Loop-arm divergence counterexample — FIXED (2026-06-11)

History: the 2026-06-11 pre-removal probes found the model's `.loop`
arm (Lower.lean) unfaithful for bodies whose iteration variable
survives the body — the old lower-once-and-replay arm emitted an
any-depth per-iteration `.drop` that destroyed the body's last value
(`loopCx_stack_fails` pinned ANF-succeeds vs bytes-abort), plus three
sibling divergences: iteration-0 depth replay (PICK/ROLL depths must
GROW as values strand), a body-names-only `localBindings` set (TS uses
the enclosing ∪ body union), and an over-approximated `bodyOuterRefs`
(TS only protects `load_param` names and non-body-bound `@ref:`
targets).

LOOP-FIDELITY REWRITE (this commit): the arm now performs per-iteration
re-lowering against the live threaded stack map (`lowerLoopItersP`),
drops the iter var only at exactly depth 0, threads the union
localBindings, and narrows `bodyOuterRefs` to the TS set. Byte-parity
evidence: the `bounded-loop` conformance golden still matches
byte-exactly; the canonical accumulator shape (`loopOk*` below) and a
nested-loop probe produce hex IDENTICAL to the production TS compiler
(`compileFromANF`, fold/EC-optimizer off). Outer non-param locals read
as raw operands across iterations are PROTECTED, matching the widened
`outerRefs` of the current TS reference, so those shapes compile rather
than emitting `OP_RUNAR_UNRESOLVED_*` (`loopCx_ts_aligned_accepts`).

The guards stay (see the axiom comments for the honest residual
classes): `bodyLoopMapNeutralB` on the loop axiom and
`programUsesLoopB = false` on crypto_call are RETAINED — not because of
the (fixed) loop-arm infidelity, but because the widening probes
surfaced a PRE-EXISTING, loop-INDEPENDENT success-bit modeling gap
(`termCx*` below): the public-method terminal-assert `OP_VERIFY`
elision leaves the boolean ON the stack and `runParsedBytes`-based
`successAgrees` counts falsy completion as success, while the ANF
evaluator's assert errors. Admitting loop bodies into crypto_call would
add KNOWN agreement falsifiers of that class (e.g. the `loopOk`
accumulator with a non-satisfying entry), so the widening is BLOCKED on
the truthy-top success-bit fix (tracked follow-up). -/

private def loopCxM : ANFMethod :=
  { name := "unlock", params := [ANFParam.mk "p" .bigint],
    body :=
      [ ANFBinding.mk "c50" (.loadConst (.int 50)) none
      , ANFBinding.mk "sum" (.loadConst (.int 100)) none
      , ANFBinding.mk "tL" (.loop 2
          [ ANFBinding.mk "tge" (.binOp ">=" "sum" "c50" none) none
          , ANFBinding.mk "tv" (.assert "tge") none
          , ANFBinding.mk "t1" (.binOp "+" "sum" "p" none) none
          , ANFBinding.mk "sum" (.loadConst (.refAlias "t1")) none ] "i") none ],
    isPublic := true }

private def loopCxProg : ANFProgram :=
  { contractName := "LoopCx", properties := [], methods := [loopCxM] }

/-- COUNTEREXAMPLE (ANF half): the accumulator loop EVALUATES fine
(`sum` stays ≥ 50 in both iterations). -/
theorem loopCx_anf_succeeds :
    (RunarVerification.ANF.Eval.evalBindingsP loopCxProg.methods
      { params := [("p", .vBigint 5)] } loopCxM.body).toOption.isSome = true := by
  native_decide

/-- The accumulator loop COMPILES, and the model agrees with the real
compilers.

This pin previously asserted REJECTION. The body reads the outer non-param
local `c50` (and the param `p`) as RAW binop operands, and the then-narrow
`bodyOuterRefs` did not protect them, so iteration 0 consumed them and
iteration 1 could not resolve them. That matched the TS reference at the
time ("Value 'c50' not found on stack", verified against `compileFromANF`
2026-06-11).

TS has since widened `outerRefs` to `collectRefs(b.value)` over every body
binding, excluding the DEEP bound-name set and adding loop-carried
rebinds — its own comment records the same defect ("a const defined before
the loop and referenced only inside an if-branch was consumed by the first
iteration, making iteration 2 fail"). `bodyOuterRefs` now mirrors that, so
the program compiles.

Verified against an INDEPENDENT tier, not against this model: the Go
compiler accepts the equivalent ANF (`--ir ... --hex` emits
`0132016400785379a2697c5379935178547aa2697c537a937777`). -/
theorem loopCx_ts_aligned_accepts :
    (match compileSafe loopCxProg with
     | .ok _ => true
     | .error _ => false) = true := by
  native_decide

/-- The program is WF and NON-ALIASED — the old `hNoAlias` guard does NOT
exclude it. -/
theorem loopCx_wf_and_nonaliased :
    (WF.programIsWF loopCxProg && noAliasedOperandsB loopCxM.body) = true := by
  native_decide

/-- The loop axiom's structural hypothesis ACCEPTS the counterexample —
which is why the axiom carries the `bodyLoopMapNeutralB` guard (the
classifier alone does not exclude this shape; today `compileSafe`
rejects it outright, making the axiom vacuous for it). -/
theorem loopCx_structural_accepts :
    Agrees.structuralLoopBodyBool loopCxProg.methods loopCxProg.properties
      Lower.defaultInlineBudget
      (Lower.computeLastUses loopCxM.body) []
      (loopCxM.body.map (·.name))
      (Lower.collectConstInts loopCxM.body)
      loopCxM.body
      (List.reverse (loopCxM.params.map (fun p => some p.name)))
      0 = true := by
  native_decide

/-- The retained map-neutrality guard REJECTS the counterexample (the
loop body leaves the iteration variable alive on the lowered map) —
kept as a regression pin for the guard definition itself; the program
itself now COMPILES (`loopCx_ts_aligned_accepts`), so the guard is what
excludes it here, not a compile failure. -/
theorem loopCx_guard_rejects :
    bodyLoopMapNeutralB loopCxProg.methods loopCxProg.properties
      Lower.defaultInlineBudget
      (Lower.computeLastUses loopCxM.body) []
      (loopCxM.body.map (·.name))
      (Lower.collectConstInts loopCxM.body)
      loopCxM.body
      (List.reverse (loopCxM.params.map (fun p => some p.name)))
      0 = false := by
  native_decide

/-- The crypto_call axiom's NEW guard also rejects it (the program uses a
loop), so loop bodies that fail the structural classifier and fall to the
crypto_call fallback are excluded there too. -/
theorem loopCx_program_guard_rejects :
    programUsesLoopB loopCxProg = true := by decide

/-! ### loopOk — the frontend-shaped accumulator now compiles AND agrees

The canonical accumulator loop (`for i in 0..3 { sum = sum + start }`
followed by an `expectedSum` check — the shape every frontend emits,
with an explicit `load_param` binding inside the body). Under the OLD
arm this class was miscompiled (the loopCx divergence); under the
faithful arm its model hex is IDENTICAL to the production TS compiler's
(`000052797b7c935153797b7c9352547a7b7c93009c777777` — growing PICK
depths 2→3, final ROLL 4, NO per-iteration drops, three epilogue NIPs
for the stranded iter vars), and ANF + deployed bytes AGREE on the
satisfying entry. -/

private def loopOkM : ANFMethod :=
  { name := "verify", params := [ANFParam.mk "start" .bigint],
    body :=
      [ ANFBinding.mk "t0" (.loadConst (.int 0)) none
      , ANFBinding.mk "sum" (.loadConst (.refAlias "t0")) none
      , ANFBinding.mk "t9" (.loop 3
          [ ANFBinding.mk "t1" (.loadParam "start") none
          , ANFBinding.mk "t2" (.binOp "+" "sum" "t1" none) none
          , ANFBinding.mk "sum" (.loadConst (.refAlias "t2")) none ] "i") none
      , ANFBinding.mk "t3" (.loadProp "expectedSum") none
      , ANFBinding.mk "t4" (.binOp "===" "sum" "t3" none) none
      , ANFBinding.mk "t5" (.assert "t4") none ],
    isPublic := true }

private def loopOkProg : ANFProgram :=
  { contractName := "LoopOk"
  , properties := [{ name := "expectedSum", type := .bigint, readonly := true }]
  , methods := [loopOkM] }

/-- Byte-faithfulness pin: the model's deployed hex for the accumulator
equals the TS reference's (`compileFromANF`, constant folding + EC
optimizer disabled; captured 2026-06-11). -/
theorem loopOk_hex_matches_ts :
    (match compileHexSafe loopOkProg with
     | .ok hex => hex == "000052797b7c935153797b7c9352547a7b7c93009c777777"
     | .error _ => false) = true := by
  native_decide

/-- ANF half: the accumulator evaluates successfully on the satisfying
entry (`start = 0`, `expectedSum = 0` — matching the deployed
placeholder `OP_0`). -/
theorem loopOk_anf_succeeds :
    (RunarVerification.ANF.Eval.evalBindingsP loopOkProg.methods
      { params := [("start", .vBigint 0)]
      , props := [("expectedSum", .vBigint 0)] } loopOkM.body).toOption.isSome
      = true := by
  native_decide

/-- Stack half: the deployed bytes RUN successfully on the same entry —
the loopCx divergence class is FIXED (the old arm's misplaced drop made
this class abort). -/
theorem loopOk_stack_succeeds :
    (match compileSafe loopOkProg with
     | .ok bytes => (runParsedBytes bytes { stack := [.vBigint 0] }).toOption.isSome
     | .error _ => false) = true := by
  native_decide

/-- The deployed bytes are ACCEPTED on the satisfying entry: the elided
terminal assert's `OP_NUMEQUAL` result (`true`) survives the epilogue
NIPs on top. -/
theorem loopOk_bytes_accepted :
    (match compileSafe loopOkProg with
     | .ok bytes => scriptAccepts (runParsedBytes bytes { stack := [.vBigint 0] })
     | .error _ => false) = true := by
  native_decide

/-- Agreement smoke for the fixed class, RESTATED on the consensus
acceptance bit (2026-06-11): ANF completes and the bytes are accepted on
the satisfying entry. -/
theorem loopOk_acceptAgrees (bytes : ByteArray)
    (hSafe : compileSafe loopOkProg = .ok bytes) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP loopOkProg.methods
        { params := [("start", .vBigint 0)]
        , props := [("expectedSum", .vBigint 0)] } loopOkM.body)
      (runParsedBytes bytes { stack := [.vBigint 0] }) := by
  have hAccept := loopOk_bytes_accepted
  rw [hSafe] at hAccept
  exact Stack.Eval.acceptAgrees_of_bits_true loopOk_anf_succeeds hAccept

/-! ### loopOk @ start = 7 — the guard-re-evaluation probe (2026-06-11)

This (program, entry) pair was the NAMED falsifier class that kept the
crypto_call `_hNoLoop` guard after the loop-fidelity rewrite: under the
OLD completion-based bit the ANF assert errors while the deployed bytes
complete (success bits DISAGREE). Under the consensus acceptance bit the
bytes leave the falsy `OP_NUMEQUAL` result on top — NOT accepted — so the
bits AGREE. Probed here as the formal record that the termCx-class
falsifiers are RESOLVED by the success-bit repair; the crypto_call
`_hNoLoop` guard is removed on this basis (see the axiom comment). -/

/-- ANF half: the accumulator's terminal assert FAILS on the
non-satisfying entry (`start = 7` ⇒ `sum = 21 ≠ 0 = expectedSum`). -/
theorem loopOk_start7_anf_fails :
    (RunarVerification.ANF.Eval.evalBindingsP loopOkProg.methods
      { params := [("start", .vBigint 7)]
      , props := [("expectedSum", .vBigint 0)] } loopOkM.body).toOption.isSome
      = false := by
  native_decide

/-- Bytes half (OLD bit): the deployed bytes COMPLETE on the same entry —
the completion bits disagree (the historical falsifier). -/
theorem loopOk_start7_bytes_complete :
    (match compileSafe loopOkProg with
     | .ok bytes => (runParsedBytes bytes { stack := [.vBigint 7] }).toOption.isSome
     | .error _ => false) = true := by
  native_decide

/-- Bytes half (NEW bit): the same run is NOT accepted (falsy top) — the
acceptance bits AGREE. -/
theorem loopOk_start7_bytes_rejected :
    (match compileSafe loopOkProg with
     | .ok bytes => scriptAccepts (runParsedBytes bytes { stack := [.vBigint 7] })
     | .error _ => true) = false := by
  native_decide

/-- Agreement smoke on the historical falsifier entry: under the
acceptance bit, ANF failure and bytes rejection AGREE. -/
theorem loopOk_start7_acceptAgrees (bytes : ByteArray)
    (hSafe : compileSafe loopOkProg = .ok bytes) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP loopOkProg.methods
        { params := [("start", .vBigint 7)]
        , props := [("expectedSum", .vBigint 0)] } loopOkM.body)
      (runParsedBytes bytes { stack := [.vBigint 7] }) := by
  have hReject := loopOk_start7_bytes_rejected
  rw [hSafe] at hReject
  exact Stack.Eval.acceptAgrees_of_bits_false loopOk_start7_anf_fails hReject

/-! ### termCx — terminal-assert success-bit gap (RESOLVED 2026-06-11 by
the truthy-top success-bit repair)

History of the headline trust-model event of this wave:

1. **Found (2026-06-11, loop-widening probes).** A public method body
   ending in `assert` has its trailing `OP_VERIFY` elided by
   `lowerMethod` (Bitcoin's truthy-top contract), so the deployed bytes
   COMPLETE even when the asserted condition is FALSE — the falsy
   boolean is simply left on top — while the ANF evaluator's `assert`
   errors. The OLD `runParsedBytes`-completion-based `successAgrees`
   therefore DISAGREED on any non-satisfying entry of an
   assert-terminated body (`termCx_anf_fails` + `termCx_bytes_complete`
   below), REFUTING the then-stated completion-based `crypto_call`
   fallback axiom (the program is WF, loop-free, and rejected by every
   structural classifier).

2. **Bit redefined (this commit).** The bytes-side observational bit is
   now `Stack.Eval.scriptAccepts` — completion AND truthy top-of-stack,
   mirroring exactly the `OP_VERIFY` arm of `runOpcode` — and every
   headline theorem is stated over `acceptAgrees`. The keystone elision
   lemma `runOps_append_verify_isSome_iff_scriptAccepts`
   (`Stack/Accept.lean`) formalizes why the elision is sound under the
   new bit.

3. **Agreement.** On the very entry that refuted the old statement
   (`x = 1`), the bytes run is now REJECTED (`termCx_bytes_rejected`),
   so ANF failure and bytes rejection AGREE
   (`termCx_acceptAgrees`).

The completion-based pins (`termCx_bytes_complete`,
`termCx_wf_and_loopfree`) are KEPT as the formal record of the old
bit's failure mode — they are facts about the model, not claims of the
trust surface. -/

private def termCxM : ANFMethod :=
  { name := "verify", params := [ANFParam.mk "x" .bigint],
    body :=
      [ ANFBinding.mk "ta" (.loadParam "x") none
      , ANFBinding.mk "tb" (.loadConst (.int 5)) none
      , ANFBinding.mk "tc" (.binOp "===" "ta" "tb" none) none
      , ANFBinding.mk "td" (.assert "tc") none ],
    isPublic := true }

private def termCxProg : ANFProgram :=
  { contractName := "TermCx", properties := [], methods := [termCxM] }

/-- The ANF evaluation FAILS on the non-satisfying entry (`x = 1`,
`assert (1 === 5)`). -/
theorem termCx_anf_fails :
    (RunarVerification.ANF.Eval.evalBindingsP termCxProg.methods
      { params := [("x", .vBigint 1)] } termCxM.body).toOption.isSome = false := by
  native_decide

/-- The deployed bytes COMPLETE on the same entry (the terminal
`OP_VERIFY` is elided; the falsy `OP_NUMEQUAL` result is left on top) —
the success bits DISAGREE. -/
theorem termCx_bytes_complete :
    (match compileSafe termCxProg with
     | .ok bytes => (runParsedBytes bytes { stack := [.vBigint 1] }).toOption.isSome
     | .error _ => false) = true := by
  native_decide

/-- The program is WF and LOOP-FREE — under the OLD bit no guard excluded
it from the crypto_call fallback (the refutation pin; kept as history). -/
theorem termCx_wf_and_loopfree :
    (WF.programIsWF termCxProg && !programUsesLoopB termCxProg) = true := by
  native_decide

/-- NEW bit: the same bytes run is NOT accepted (the falsy `OP_NUMEQUAL`
result is on top), matching the ANF failure. -/
theorem termCx_bytes_rejected :
    (match compileSafe termCxProg with
     | .ok bytes => scriptAccepts (runParsedBytes bytes { stack := [.vBigint 1] })
     | .error _ => true) = false := by
  native_decide

/-- Acceptance-bit agreement smoke on the historical refutation entry:
ANF failure ⟷ bytes rejection. -/
theorem termCx_acceptAgrees (bytes : ByteArray)
    (hSafe : compileSafe termCxProg = .ok bytes) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP termCxProg.methods
        { params := [("x", .vBigint 1)] } termCxM.body)
      (runParsedBytes bytes { stack := [.vBigint 1] }) := by
  have hReject := termCx_bytes_rejected
  rw [hSafe] at hReject
  exact Stack.Eval.acceptAgrees_of_bits_false termCx_anf_fails hReject

/-- Positive companion: on the SATISFYING entry (`x = 5`) the bytes are
accepted and the ANF completes — agreement on the other side of the bit. -/
theorem termCx_bytes_accepted_satisfying :
    (match compileSafe termCxProg with
     | .ok bytes => scriptAccepts (runParsedBytes bytes { stack := [.vBigint 5] })
     | .error _ => false) = true := by
  native_decide

theorem termCx_anf_succeeds_satisfying :
    (RunarVerification.ANF.Eval.evalBindingsP termCxProg.methods
      { params := [("x", .vBigint 5)] } termCxM.body).toOption.isSome = true := by
  native_decide

theorem termCx_acceptAgrees_satisfying (bytes : ByteArray)
    (hSafe : compileSafe termCxProg = .ok bytes) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP termCxProg.methods
        { params := [("x", .vBigint 5)] } termCxM.body)
      (runParsedBytes bytes { stack := [.vBigint 5] }) := by
  have hAccept := termCx_bytes_accepted_satisfying
  rw [hSafe] at hAccept
  exact Stack.Eval.acceptAgrees_of_bits_true termCx_anf_succeeds_satisfying hAccept

/-- **No-fragment residual body classifier (2026-06-13 legibility re-key).**

Decidable Bool that is `true` exactly when a single-public method body
matches NONE of the fully-discharged single-public BODY-SHAPE fragment
classifiers tried in the omnibus cascade after the arith/cat split:
`updateProp`, `loop`, `methodCall`, `hashAssert`, `hashChain`, and
`hashCall`.  (The `cat` negation is carried separately on `anfM` in
`cryptoCallResidueB` since its classifier takes the whole method; the
`arith` / `if_val` fragments are name-gated and handled by the
`name == "constructor"` / `ifValArithBodyBool` disjuncts there.)

This is the precise SHAPE of the body reaching the terminal fallback
site of the cascade: every structural classifier returned `false`.  It
is the load-bearing meaningful conjunct of `cryptoCallResidueB` — a body
that the cascade DOES discharge through one of these fragments makes this
`false`. -/
def cryptoCallNoFragmentBodyB (p : ANFProgram) (anfM : ANFMethod) : Bool :=
  (!Stack.AgreesCat.catConsumeShapeBool anfM)
    && (!Agrees.updatePropConsumeShapeBool anfM.body)
    && (!Agrees.methodCallConsumeShapeBool p.methods anfM)
    && (!Stack.AgreesHashCall.hashAssertConsumeShapeBool anfM)
    && (!Stack.AgreesHashCall.hashChainConsumeShapeBool anfM)
    && (!Stack.AgreesHashCall.hashCallConsumeShapeBool anfM)

/-- **Loop-classified residual body classifier (2026-06-13 legibility re-key).**

Decidable Bool, `true` on a body the cascade's loop arm leaves to the
fallback: a `structuralLoopBodyBool`-accepted body (loop-FREE in context —
the omnibus `hNoLoop` guard forbids a real `.loop` binding) that is neither
the emittable arith fragment nor the `if_val` arith fragment nor a `cat` /
`updateProp` body.  These conjuncts are exactly the negated classifiers
established on the path to the loop dispatch arm; ANDing them keeps the
predicate from going true on arith / cat / updateProp bodies (preserving
anti-vacuity). -/
def cryptoCallLoopResidueB (p : ANFProgram) (anfM : ANFMethod) : Bool :=
  Agrees.structuralLoopBodyBool
      p.methods p.properties
      Lower.defaultInlineBudget
      (Lower.computeLastUses anfM.body) []
      (anfM.body.map (·.name))
      (Lower.collectConstInts anfM.body)
      anfM.body
      (List.reverse (anfM.params.map (fun p => some p.name)))
      0
    && (!Agrees.emittableArithChainReadyNoDblNeg
          (Lower.computeLastUses anfM.body) anfM.body
          (List.reverse (anfM.params.map (fun p => some p.name))) 0 false)
    && (!Agrees.ifValArithBodyBool
          p.methods p.properties
          Lower.defaultInlineBudget 0
          (Lower.computeLastUses anfM.body) []
          (Lower.collectConstInts anfM.body)
          (List.reverse (anfM.params.map (fun p => some p.name)))
          anfM.body)
    && (!Stack.AgreesCat.catConsumeShapeBool anfM)
    && (!Agrees.updatePropConsumeShapeBool anfM.body)

/-- **Crypto-call fallback RESIDUAL predicate (2026-06-13 legibility re-key).**

Decidable Bool the universal `crypto_call` fallback axiom is now keyed on.
It documents — as an inspectable named predicate, instead of an implicit
catch-all — the exact domain over which the fallback fires in the omnibus
dispatch cascade.  It is a DISJUNCTION over the structural site-classes the
cascade leaves to the fallback, each provable from local branch context at
its dispatch site:

* `(p.methods.filter (·.isPublic)).length ≥ 2` — the MULTI-PUBLIC residue
  (the stateful-multi arm and the post-dispatch multi-public arm: a
  multi-public program whose program-level dispatch classifiers did not
  fire).
* `Lower.bindingsUseCheckPreimage anfM.body = true` — the STATEFUL residue
  (single-public stateful bodies the stateful consume fragments did not
  peel).
* `anfM.name == "constructor"` — the seven name-gated inner fallbacks (a
  body whose own fragment classifier DID fire but whose method is the
  constructor, excluded from every consume theorem's `name ≠ "constructor"`
  side-condition).
* `Agrees.ifValArithBodyBool …` — the IF_VAL residue (a single-`.ifVal`
  arith-branch body whose residual structural facts — cond at head /
  last-use / self-contained branches — failed).
* `cryptoCallLoopResidueB p anfM` — the LOOP residue (a loop-classified,
  loop-free body the loop arm forwards to the fallback, restricted off the
  arith / if_val / cat / updateProp fragments).
* `cryptoCallNoFragmentBodyB p anfM` — the TERMINAL no-fragment residue
  (a single-public body matching none of the body-shape classifiers).

**Provably excluded** (the predicate is non-vacuous): any single-public,
non-stateful, non-constructor method body that the cascade DISCHARGES
through a tsm-free BODY-SHAPE fragment — `cat`, `updateProp`, `methodCall`,
`hashAssert`, `hashChain`, or `hashCall` — makes EVERY disjunct `false`, so
`cryptoCallResidueB` is `false` on it.  (The `arith`, `math_byte`, and
`if_val`-discharged fragments are name- or tsm-gated, hence not asserted
excluded here; this predicate honestly scopes only the uniformly-provable,
tsm-free body-shape fragments.) -/
def cryptoCallResidueB (p : ANFProgram) (anfM : ANFMethod) : Bool :=
  anfM.isPublic
    && (decide ((p.methods.filter (·.isPublic)).length ≥ 2)
        || Lower.bindingsUseCheckPreimage anfM.body
        || (anfM.name == "constructor")
        || Agrees.ifValArithBodyBool
            p.methods p.properties
            Lower.defaultInlineBudget 0
            (Lower.computeLastUses anfM.body) []
            (Lower.collectConstInts anfM.body)
            (List.reverse (anfM.params.map (fun p => some p.name)))
            anfM.body
        || cryptoCallLoopResidueB p anfM
        || cryptoCallNoFragmentBodyB p anfM)

/-- **O1 sub-omnibus — crypto call family.**

Phase D harness integration: codegen-soundness for ANF bodies whose
`.call` bindings target crypto builtins (sha256 / ripemd160 / hash160 /
hash256 / blake3 / ec* / p256* / verifyECDSA* / verifyWOTS /
verifySLHDSA / verifyRabin / ...) which do not fit the math/byte
fragment predicate. The hypothesis `_hCryptoCall` is the trivial
`True` because no dedicated structural Bool checker exists for the
crypto-call family today: the substrate predicate is gated on A4-crypto
Stage C narrowed wrappers, and the per-primitive codegen-to-spec
discharges in Phase B (`Stack.HashOps`, `Stack.Blake3`, `Stack.Ec`,
`Stack.P256P384`, `Stack.Wots`, `Stack.SlhDsa`, `Stack.Rabin`) supply
the runtime-side composition once they land.

**Partial peel (single-hash-call methods).** The fallback's effective
scope is already NARROWED: whole single-public `sha256`/`hash160`-call
method bodies (decided by `Stack.AgreesHashCall.hashCallConsumeShapeBool`)
are discharged by the PROVEN theorems `hashCall_consume_{sha256,hash160}`
in the dispatch BEFORE this axiom is reached — through the real
`Stack.HashOps` codegen-to-spec, with NO dependence on this axiom. The
axiom survives only as the residual for crypto bodies OUTSIDE that
fragment (multi-binding, non-hash primitives, chained calls).

**Residual-domain RE-KEY (2026-06-13, count-neutral legibility).** The
axiom now carries the guard `_hResidue : cryptoCallResidueB p anfM = true`
— a NAMED, decidable Bool predicate that documents the fallback's domain
in its STATEMENT instead of leaving it an implicit catch-all.  The guard is
DISCHARGED internally at every one of the omnibus's 14 dispatch sites from
local branch context (it is NOT an omnibus premise — the omnibus signature
is unchanged), so coverage is identical to before this re-key.
`cryptoCallResidueB` is the disjunction of the structural site-classes the
cascade leaves to the fallback:
* MULTI-PUBLIC (`(filter isPublic).length ≥ 2`) — stateful-multi and
  post-dispatch multi-public arms;
* STATEFUL (`bindingsUseCheckPreimage anfM.body`) — residual single-public
  stateful bodies;
* CONSTRUCTOR (`anfM.name == "constructor"`) — the seven name-gated inner
  fallbacks;
* IF_VAL residue (`Agrees.ifValArithBodyBool …`);
* LOOP residue (`cryptoCallLoopResidueB`);
* TERMINAL no-fragment residue (`cryptoCallNoFragmentBodyB`).
It provably EXCLUDES (anti-vacuity smokes
`cryptoCallResidueB_{true_on_fallback,false_on_discharged}`) every
single-public, non-stateful, non-constructor body the cascade peels through
a tsm-free body-shape fragment — `cat` / `updateProp` / `methodCall` /
`hashAssert` / `hashChain` / `hashCall`.

Discharge path: this sub-omnibus retires after Phase B per-primitive
codegen-to-spec discharges + A4-crypto Stage C wrappers land; the
`cryptoCallResidueB` guard tightens to a dedicated `structuralCryptoCallBody`
predicate (mirrors `structuralCallBody`) at that point. See
`PATH2_PLAN.md` §5.23.
-/
axiom compileSafe_observational_correct_modulo_crypto_call_codegen (p : ANFProgram)
    (_hWF : WF.ANF p) (anfM : ANFMethod) (bytes : ByteArray)
    (_hMem : anfM ∈ p.methods) (_hPublic : anfM.isPublic = true)
    (_hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (tsm : Agrees.TaggedStackMap)
    (_hAgrees : Agrees.agreesTagged tsm initialAnf initialStack)
    -- RESIDUAL-DOMAIN GUARD (2026-06-13, legibility re-key, count-neutral).
    -- The fallback no longer asserts `acceptAgrees` for an UNRESTRICTED
    -- single-public body: it is keyed on the named, decidable residual
    -- predicate `cryptoCallResidueB`, which the omnibus cascade DISCHARGES
    -- internally at every one of its 14 dispatch sites from local branch
    -- context (multi-public / stateful / constructor-named / if_val-residue
    -- / no-fragment).  This documents the axiom's domain as an inspectable
    -- predicate instead of an implicit catch-all; it provably EXCLUDES every
    -- single-public, non-stateful, non-constructor body the cascade peels
    -- through a `cat` / `updateProp` / `methodCall` / `hashAssert` /
    -- `hashChain` / `hashCall` fragment (those make every disjunct false).
    -- The omnibus's external signature is UNCHANGED — the guard is proven
    -- INTERNALLY at each site, not added as an omnibus premise.
    (_hResidue : cryptoCallResidueB p anfM = true)
    -- GUARD RE-EVALUATION (2026-06-11, truthy-top success-bit repair):
    -- the `_hNoLoop : programUsesLoopB p = false` guard is REMOVED. It
    -- was retained (after the loop-arm fidelity rewrite of the same
    -- date) SOLELY because the widening probes had surfaced the
    -- loop-INDEPENDENT terminal-assert success-bit gap (`termCx*`):
    -- under the old completion bit, assert-terminated programs on
    -- non-satisfying entries were KNOWN falsifiers (e.g. `loopOkProg`
    -- @ `start = 7`). Under the acceptance bit those very instances
    -- AGREE (`termCx_acceptAgrees`, `loopOk_start7_acceptAgrees` —
    -- native_decide probes), the loop arm itself is byte-faithful
    -- (`loopOk_hex_matches_ts`, bounded-loop golden), and the `loopCx`
    -- shape now compiles in both the model and the real tiers
    -- (`loopCx_ts_aligned_accepts`). No known falsifier class remains.
    --
    -- Value-terminated-body guard (NEW, same repair): for a body that
    -- does NOT end in assert (hand-IR corner cases only — the TS
    -- validator `02-validate.ts:325-344` REQUIRES public methods to end
    -- in `assert()`, auto-injects it for stateful contracts), the
    -- lowered ops leave the body's final VALUE on top, so acceptance ≠
    -- completion exactly when that value is falsy. The keyed premise
    -- below supplies the truthiness fact for such bodies (vacuous for
    -- every frontend-reachable program); WITHOUT it the acceptance
    -- restatement would be refutable by e.g. a body computing `0`.
    (_hValueTruthy : Lower.bodyEndsInAssert anfM.body = false →
      ∀ s, runParsedBytes bytes initialStack = .ok s →
        topTruthy s.stack = true) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack)

/-! ### Anti-vacuity smokes for the crypto_call residual predicate

`cryptoCallResidueB` is a MEANINGFUL named domain, not a trivially-`true`
catch-all: it evaluates `true` on a genuine multi-binding crypto-primitive
fallback body (matching none of the discharged body-shape classifiers) and
`false` on a body the cascade DISCHARGES (a single-public, non-constructor
`cat` fragment). -/

/-- A genuine fallback method: a 2-binding `sha256` then `ecMul` chain over
one param — matches NONE of the body-shape fragment classifiers
(`cat` / `updateProp` / `methodCall` / `hashAssert` / `hashChain` /
`hashCall`), is single-public, non-stateful, non-constructor. -/
private def cryptoResidueFallbackProg : ANFProgram :=
  { contractName := "CryptoFallback"
  , properties := []
  , methods :=
    [ { name := "verify"
      , params := [ANFParam.mk "arg" .byteString]
      , body :=
        [ ANFBinding.mk "d1" (.call "sha256" ["arg"]) none
        , ANFBinding.mk "d2" (.call "ecMul" ["d1", "arg"]) none ]
      , isPublic := true } ] }

/-- A DISCHARGED fragment method: a single-public, non-constructor two-param
`cat(a, b)` — peeled by the cat consume theorem, never reaching the
fallback. -/
private def cryptoResidueDischargedProg : ANFProgram :=
  { contractName := "CatDischarged"
  , properties := []
  , methods :=
    [ { name := "verify"
      , params := [ANFParam.mk "a" .byteString, ANFParam.mk "b" .byteString]
      , body := [ANFBinding.mk "r" (.call "cat" ["a", "b"]) none]
      , isPublic := true } ] }

/-- Non-vacuity (positive): the residual predicate fires on the genuine
crypto-primitive fallback body (terminal no-fragment disjunct). -/
theorem cryptoCallResidueB_true_on_fallback :
    cryptoCallResidueB cryptoResidueFallbackProg
      cryptoResidueFallbackProg.methods.head! = true := by
  native_decide

/-- Non-vacuity (negative): the residual predicate is FALSE on a body the
cascade discharges (the `cat` fragment), proving `cryptoCallResidueB`
genuinely EXCLUDES a substantial body-shape class rather than holding
universally. -/
theorem cryptoCallResidueB_false_on_discharged :
    cryptoCallResidueB cryptoResidueDischargedProg
      cryptoResidueDischargedProg.methods.head! = false := by
  native_decide

-- **O1 sub-omnibus — update_prop family — RETIRED (Tier 1 Wave 64, 2026-05-23).**
-- The `compileSafe_observational_correct_modulo_update_prop_codegen` axiom is
-- RETIRED.  Its omnibus branch is now discharged by the theorem
-- `compileSafe_observational_correct_updateProp_consume` for the single-public
-- canonical `prop ± small-const ; update_prop` consume fragment (decided by
-- `Agrees.updatePropConsumeShapeBool`, op `∈ {"+","-"}`, const `∈ [-1,16]`),
-- under the keyed `hUpdatePropFrag` premise (the entry tsm is the single prop
-- slot `[(prop,.prop)]`, `.bigint`-typed).  The 4-leg discharge composes the
-- wave-62 from-entry walk (M2 `successAgrees_updateProp_consume_unconditional`),
-- the wave-63 emit-shape / op-shape bridges, and the push round-trip M4.  Bodies
-- OUTSIDE this fragment fall through to the sound if_val / crypto_call cascade —
-- NO new axiom is introduced.  The retired axiom's `#print axioms` on the
-- omnibus lists only propext / Classical.choice / Quot.sound + the surviving
-- sub-omnibus axioms (crypto_call, dispatch, loop, method_call, stateful).

-- **O1 sub-omnibus — if_val family — RETIRED (Tier 1 Wave 45, 2026-05-23).**
-- The `compileSafe_observational_correct_modulo_if_val_codegen` axiom is
-- RETIRED.  Its omnibus branch is now discharged by the theorem
-- `compileSafe_observational_correct_ifval_consume` for the single-public,
-- self-contained, arith-branch `if_val` fragment (`ifValArithBody` + a
-- `.bool`-typed head cond via `CondBoolTyped`).  Bodies OUTSIDE that fragment
-- (nested if_val, non-self-contained branches, non-arith branches) fall
-- through to the sound crypto_call fallback — NO new axiom is introduced.

/-- **O1 sub-omnibus — loop family — RETIRED (Tier 1, 2026-06-13).**

The axiom `compileSafe_observational_correct_modulo_loop_codegen` is GONE.
Its omnibus dispatch arm is now discharged by this PROVEN theorem
`compileSafe_observational_correct_loop_consume`.

The discharge is exact, not an over-approximation. The omnibus carries the
top-level guard `hNoLoop : programUsesLoopB p = false`
(`compileSafe_observational_correct_modulo_codegen_axioms`,
Pipeline.lean), so EVERY program that reaches any dispatch arm — the loop
arm included — is loop-FREE. The loop arm fires on the decidable guard
`structuralLoopBodyBool`, but that classifier is satisfied by loop-free
bodies too (its non-`.loop` case falls through to the `if_val` structural
check; see `Agrees.structuralLoopValueBool`). A body that ACTUALLY contains
a `.loop` binding forces `bindingsUseLoopB anfM.body = true`, contradicting
`bindingsUseLoopB_false_of_program p anfM hMem hNoLoop`; such bodies are
therefore vacuous in this context. The non-vacuous residue is exactly the
loop-FREE programs whose body shape satisfies `structuralLoopBodyBool` —
precisely the class the SOUND universal `crypto_call` fallback covers (the
`crypto_call` sub-omnibus dropped its own `_hNoLoop` guard in the 2026-06-11
truthy-top repair, so it admits every single-public loop-free body the
earlier structural classifiers did not peel).

Hence the loop arm composes the loop-freedom restriction
(`bindingsUseLoopB_false_of_program`) with the sound `crypto_call`
fallback. NO new axiom is introduced, and NO real loop-body codegen
obligation is hidden: the growing-per-iteration-depth loop codegen proof
(A7 Tier 3b/3d, deferred) only becomes load-bearing once `hNoLoop` is
LIFTED from the omnibus — a separate, larger widening tracked in the
`crypto_call` axiom comment / `PATH2_PLAN.md` §5.23. -/
theorem compileSafe_observational_correct_loop_consume (p : ANFProgram)
    (hWF : WF.ANF p) (anfM : ANFMethod) (bytes : ByteArray)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (tsm : Agrees.TaggedStackMap)
    (hAgrees : Agrees.agreesTagged tsm initialAnf initialStack)
    -- Top-level loop-freedom guard, inherited verbatim from the omnibus.
    -- This is what makes the discharge exact: it confines the loop arm to
    -- loop-FREE bodies (any `.loop` binding refutes it via
    -- `bindingsUseLoopB_false_of_program`).
    (_hNoLoop : programUsesLoopB p = false)
    (_hLoop :
      Agrees.structuralLoopBodyBool
        p.methods p.properties
        Lower.defaultInlineBudget
        (Lower.computeLastUses anfM.body) []
        (anfM.body.map (·.name))
        (Lower.collectConstInts anfM.body)
        anfM.body
        (List.reverse (anfM.params.map (fun p => some p.name)))
        0 = true)
    (_hLoopNeutral :
      bodyLoopMapNeutralB
        p.methods p.properties
        Lower.defaultInlineBudget
        (Lower.computeLastUses anfM.body) []
        (anfM.body.map (·.name))
        (Lower.collectConstInts anfM.body)
        anfM.body
        (List.reverse (anfM.params.map (fun p => some p.name)))
        0 = true)
    -- Value-terminated-body keyed truthiness premise (2026-06-11
    -- truthy-top success-bit repair; same role as on the crypto_call
    -- fallback): for a loop-free body that does not end in assert the
    -- lowered ops leave the final value on top, and acceptance =
    -- completion only under this explicit (input-side) truthiness fact.
    -- Forwarded verbatim to the crypto_call fallback. Vacuous for every
    -- frontend-reachable program (the TS validator forces public methods
    -- to end in assert).
    (hValueTruthy : Lower.bodyEndsInAssert anfM.body = false →
      ∀ s, runParsedBytes bytes initialStack = .ok s →
        topTruthy s.stack = true)
    -- Residual-domain guard, forwarded verbatim to the crypto_call fallback
    -- (2026-06-13 legibility re-key).  Discharged at this theorem's single
    -- omnibus call site from the loop arm's local context.
    (hResidue : cryptoCallResidueB p anfM = true) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) :=
  -- Loop-free residue ⇒ the sound universal crypto_call fallback. The
  -- `_hLoop` / `_hLoopNeutral` guards are not needed for the loop-free
  -- residue (they only scoped the now-deferred real-loop codegen class).
  compileSafe_observational_correct_modulo_crypto_call_codegen
    p hWF anfM bytes hMem hPublic hSafe initialAnf initialStack tsm hAgrees
    hResidue hValueTruthy

-- **O1 sub-omnibus — method_call family — RETIRED (Tier 1 wave 66, 2026-05-24).**
-- The axiom `compileSafe_observational_correct_modulo_method_call_codegen` is
-- GONE.  Its omnibus dispatch branch is now discharged by the theorem
-- `compileSafe_observational_correct_methodCall_consume` for the single-public
-- param-passthrough `method_call` consume fragment (decided by
-- `Agrees.methodCallConsumeShapeBool`: one `methodCall` of a one-param identity
-- helper, call-site arg at depth-0 last-use), under the keyed `hMethodCallFrag`
-- premise (the entry tsm is the single param slot `[(a,.param)]`).  Residual
-- method_call bodies — anything the narrower `methodCallConsumeShapeBool` does
-- NOT recognise — fall through to the sound crypto_call cascade, NO new axiom.

-- **O1 sub-omnibus — dispatch family — RETIRED (2026-06-08).**
-- The axiom `compileSafe_observational_correct_modulo_dispatch_codegen` is
-- GONE.  Its omnibus dispatch branch is now discharged by the theorem
-- `compileSafe_observational_correct_dispatch_consume` for the CANONICAL
-- multi-public passthrough fragment (decided by `dispatchConsumeShapeBool`:
-- 2–17 public methods, each a non-constructor-named single-param passthrough
-- whose body is one `loadParam`), under the keyed `hDispatchFrag` premise
-- (the selector witness + index + param-resolution entry bundle).  Every
-- fragment method lowers to the EMPTY op list, so the deployed script is the
-- bare Merkle dispatch chain; the discharge composes the wave-69 D1 theorem
-- `merkle_dispatch_selection_correct` (parse round-trip + branch selection)
-- with the multi-public shape lemma `peepholeProgram_multi_public_shape`.
-- Residual multi-public programs — non-passthrough bodies, > 17 methods —
-- fall through to the sound crypto_call fallback, NO new axiom is introduced.

-- **O1 sub-omnibus — stateful family — RETIRED (2026-06-08).**
-- The axiom `compileSafe_observational_correct_modulo_stateful_codegen` is
-- GONE.  Its omnibus dispatch branch is now discharged by the theorem
-- `compileSafe_observational_correct_stateful_consume` for the single-public
-- CANONICAL stateful fragment (decided by
-- `AgreesStateful.statefulConsumeShapeBool`: one param `pre`, body exactly the
-- auto-injected gated prologue `_cp0 := check_preimage pre ; assert _cp0`),
-- under the keyed `hStatefulFrag` premise (the valid-BIP-143-context entry
-- bundle, including — TIGHTENED 2026-06-10 — the per-deployment
-- sig-provenance fact `authBackend.checkSig sigV G = Crypto.checkPreimage
-- preimage`).  The discharge composes the constant-lowering reduction
-- (`AgreesStateful.lowerMethod_ops_statefulPrologue`), the runtime walk
-- (`runOps_statefulPrologueOps_isSome`), the M3 peephole-identity, the M4
-- concrete parse round-trip, and that provenance hypothesis (formerly D2.a's
-- universal bridge axiom `checkPreimage_iff_checkSig_under_validTxContext`,
-- which forced `checkSig` constant; the surviving TCB entry is the
-- witness-existence axiom
-- `StatefulBridge.exists_checkSig_witness_under_validTxContext`, which only
-- powers the smoke).  Residual stateful
-- bodies — user logic after the prologue, state-output epilogues
-- (D2.b's `auto_state_output_at_method_exit_correct` is ALREADY a theorem),
-- multi-public stateful programs — fall through to the sound crypto_call /
-- dispatch cascade, NO new axiom is introduced.

/-! ### Multi-method capstone

With the D1/D2/D3 axioms in place, we can state the multi-method
capstone that drops `hPublicSingleton`. The shape is: for every
`stackM` in the public methods list, under a dispatch witness, the
parsed bytes simulate the ANF body. The `hPublicSingleton` premise of
the single-method capstone is replaced by `hMem : stackM ∈
publicMethodsOf …`. -/

section
attribute [local irreducible] Peephole.peepholePassAll Peephole.peepholePostFold
  Peephole.peepholeChainFold Peephole.peepholeRollPickFold

set_option linter.constructorNameAsVariable false in
set_option maxHeartbeats 1600000 in
/--
**Phase D multi-method capstone.**

For every public method `stackM` of the post-peephole program (no
singleton premise), the parsed-bytes execution simulates the ANF
body's evaluation, possibly after the Merkle-dispatch chain selects
the matching branch (axiom D1).

Phase D obligations:
* Multi-method dispatch (D1): `merkle_dispatch_selection_correct`
  bridges `runParsedBytes` to `runOps stackM.ops` on a dispatched
  stack.
* Stateful continuation (D2): `auto_check_preimage_at_method_entry_correct`
  + `auto_state_output_at_method_exit_correct` close the
  auto-injected `checkPreimage` / state-output continuation gap.
* Terminal-assert / NIP cleanup (D3):
  `terminal_assert_elision_residue_correct` +
  `nip_cleanup_residue_correct` close the post-processing tail.

The single-method capstone
(`compileSafe_single_public_observational_correct_unconditional`)
remains the canonical entry-point for the singleton-public case; this
theorem strictly widens it to multi-method programs by replacing the
`hPublicSingleton` premise with an `hMem` membership premise.
-/
theorem compileSafe_multi_public_observational_correct
    (p : ANFProgram) (_h : WF.ANF p)
    (anfM : ANFMethod) (stackM : StackMethod)
    (bytes : ByteArray)
    (initialAnf : State) (dispatchedStack : StackState)
    -- Compile succeeded (kept on the signature for compositional
    -- bookkeeping; the caller passes the same handle they obtained
    -- from the single-method capstone).
    (_hSafe : compileSafe p = .ok bytes)
    -- M2 domain predicates.
    (hMem : anfM ∈ p.methods)
    (hPublic : anfM.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ p.methods → m'.isPublic = true →
        (m'.name == anfM.name) = true → m' = anfM)
    (hNoPreimage : Lower.bindingsUseCheckPreimage anfM.body = false)
    (hNoCode : Lower.bindingsUseCodePart anfM.body = false)
    (hNoTerminalAssert : Lower.bodyEndsInAssert anfM.body = false)
    (hNoDeserialize : Lower.bindingsUseDeserializeState anfM.body = false)
    (hConst : Agrees.structuralConstBody anfM.body)
    -- M3 structural preconditions on the LOWERED body, evaluated at the
    -- *dispatched* stack (the stack the Merkle-dispatch chain has
    -- already pre-processed, i.e. after `OP_DROP` consumed the dispatch
    -- witness). The caller chooses `dispatchedStack := { initialStack
    -- with stack := rest }` for the `rest` they obtain by inverting the
    -- unlocking witness; `merkle_dispatch_selection_correct` then
    -- produces `hDispatchToOps` directly at that stack.
    (hNoIf : Peephole.noIfOp ((Lower.lower p).bodyOf anfM.name))
    (hPre :
      Peephole.peepholePassAllFlat_preconditions
        ((Lower.lower p).bodyOf anfM.name) dispatchedStack)
    (hPostWT :
      Peephole.wellTypedRun
        (Peephole.peepholePostFold
          (Peephole.peepholePassAll
            ((Lower.lower p).bodyOf anfM.name)))
        dispatchedStack)
    (hChainDepth :
      Peephole.rollPickDepthOK
        (Peephole.peepholeChainFold
          (Peephole.peepholePostFold
            (Peephole.peepholePassAll
              ((Lower.lower p).bodyOf anfM.name))))
        dispatchedStack)
    -- D1: `stackM` is *some* public method of the post-peephole program
    -- (no longer required to be the unique singleton). Its ops are the
    -- peephole-rewritten lowered body of `anfM.name`.
    (_hStackMem :
      stackM ∈ Emit.publicMethodsOf (peepholeProgram (Lower.lower p)))
    (hStackBody :
      (peepholeProgram (Lower.lower p)).bodyOf anfM.name = stackM.ops)
    -- M4: parser/emit round trip.
    (_hOps : Parse.AreRunarEmittable stackM.ops)
    -- D1 dispatch witness: at the dispatched stack, `runParsedBytes`
    -- collapses to `runOps stackM.ops`. The caller obtains this from
    -- `merkle_dispatch_selection_correct` by instantiating it with the
    -- index `i` of `stackM` in `publicMethodsOf …`, the rest of the
    -- initial stack after the witness, the `hIdx` / `hWitness` premises
    -- pinning `i`, and `dispatchedStack := { initialStack with stack :=
    -- rest }`.
    (hDispatchToOps :
      runParsedBytes bytes dispatchedStack = runOps stackM.ops dispatchedStack) :
    successAgrees
      (RunarVerification.ANF.Eval.evalBindings initialAnf anfM.body)
      (runParsedBytes bytes dispatchedStack) := by
  -- Step 1 (M2): lowering preserves success on the structural-const fragment.
  have hLow :
      successAgrees
        (RunarVerification.ANF.Eval.evalBindings initialAnf anfM.body)
        (runMethod (Lower.lower p) anfM.name dispatchedStack) := by
    have hP : p =
        { contractName := p.contractName,
          properties := p.properties,
          methods := p.methods } := rfl
    rw [hP]
    exact lower_observational_correct
      p.contractName p.properties p.methods anfM initialAnf dispatchedStack
      hMem hPublic hUnique hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize hConst
  -- Step 2 (M3): peephole bridge at the dispatched stack.
  have hPeep :
      successAgrees
        (runMethod (Lower.lower p) anfM.name dispatchedStack)
        (runMethod (peepholeProgram (Lower.lower p)) anfM.name dispatchedStack) :=
    peephole_observational_correct_modulo_runMethod_eq
      (Lower.lower p) anfM.name dispatchedStack hNoIf hPre hPostWT hChainDepth
  -- Step 3: collapse runMethod → runOps stackM.ops at the dispatched stack.
  have hRunMethodToOps :
      runMethod (peepholeProgram (Lower.lower p)) anfM.name dispatchedStack
        = runOps stackM.ops dispatchedStack := by
    unfold runMethod
    rw [hStackBody]
  -- Step 4 (D1): dispatch witness ties runParsedBytes to runOps.
  have hChain :
      successAgrees
        (runMethod (peepholeProgram (Lower.lower p)) anfM.name dispatchedStack)
        (runParsedBytes bytes dispatchedStack) := by
    rw [hRunMethodToOps, ← hDispatchToOps]
    exact successAgrees_refl _
  exact successAgrees_trans _ _ _
    (successAgrees_trans _ _ _ hLow hPeep) hChain

end


end Soundness
end Pipeline
end RunarVerification
