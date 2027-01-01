import RunarVerification.Frontend.LowerProof
import RunarVerification.Frontend.Stateful
import RunarVerification.Stack.CompSim.StatefulOutputCapstones
import RunarVerification.Stack.CompSim.BsvConsensusStatic
import RunarVerification.Stack.CompSim.ParametricCtorComplete
import RunarVerification.AxiomAuditCmd

/-!
# Wave 99: Universal Stateful Epilogue Theorem (`Deep-#3`) & Wire-Level `scriptSig` Converse (`F3`)

Closes both halves of Remaining Gap 2:

1. **Part 1 — Universal Compiler-Emitted Stateful Epilogue Theorem (`Deep-#3`):**
   - `lowerSExpr_preserves_locals_and_noLoop`: proves for **EVERY** `SExpr` that Pass-4
     expression lowering never alters `ctx.locals` and never emits a `.loop` binding.
   - `lowerStatefulMethodIn_continuation_hasHashOutputsEpilogue`: proves universally over
     **EVERY** public stateful continuation method (`autoWithChange`, `autoMultiOutput`,
     `autoSingleForkId`, `autoMultiOutputSingle`) whose lowered prefix neither shadows
     `"txPreimage"` as a local nor uses `"txPreimage"` as a loop iterator that
     `Frontend.lowerStatefulMethodIn` **ALWAYS** produces a binding list matched by
     `StatefulOutputCapstones.splitHashOutputsEpilogue` (upgrading the 5 concrete `#guard`s
     to a universal compiler theorem!).

2. **Part 2 — Universal Wire-Level `scriptSig` Push-Only & Extra-Item / Selector Converse (`F3`):**
   - `bsvWireSpendAccepts`: unified wire-level BSV spend acceptance predicate enforcing
     `checkSigPushOnlyBytes unlockBytes` (`SIGPUSHONLY`) + `runBsvConsensusBytes` on `unlockBytes`
     followed by `deployedBytes` + version-dependent `scriptAcceptsBsv`.
   - `bsvWireSpend_nonPushOnly_rejected`: EVERY non-push-only unlocking script is unconditionally
     rejected.
   - `bsvWireSpend_extraItems_rejected_of_pathStatic`: directly on `runBsvConsensusBytes` +
     `scriptAcceptsBsv`, ANY wire unlocking stack with strictly more items than the contract's
     method arity (`extraSlots.length ≥ 1`) whose path-static result leaves `1 + extraSlots.length`
     items is **GUARANTEED REJECTED** by strict v1 `CLEANSTACK` (`scriptAcceptsBsv true = false`
     AND `scriptAcceptsClean = false`).
   - `bsvWireSpend_dispatch_invalidSelector_rejected`: EVERY multi-method parametric dispatch
     contract rejects out-of-range integer selectors under `runBsvConsensusBytes` +
     `scriptAcceptsBsv` (for both v1 and Chronicle v2).

Zero compiler axioms, zero `sorry`, zero `native_decide` (`native_decide in TCB: false`).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace WireUnlockConverse

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Frontend
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.DeploymentSplicing
open RunarVerification.Stack.CompSim.ParametricPeephole
open RunarVerification.Stack.CompSim.BsvConsensusSemantics
open RunarVerification.Stack.CompSim.BsvConsensusLifting
open RunarVerification.Stack.CompSim.BsvConsensusStatic
open RunarVerification.Stack.CompSim.Bip143TxDerivation
open RunarVerification.Stack.CompSim.StatefulOutputCapstones
open RunarVerification.Stack.CompSim.CompileHexSafeComplete
open RunarVerification.Stack.CompSim.ParametricCtor
open RunarVerification.Stack.CompSim.ParametricCtorComplete

/-! ## Part 1: Universal `Frontend.Stateful` Epilogue Emission Theorem (`Deep-#3`) -/

/-- True iff `mode` is one of the 4 compiler-emitted stateful continuation modes that
append `statefulContinuationEpilogue`. -/
def isStatefulContinuationMode : ContinuationMode → Bool
  | .autoWithChange | .autoMultiOutput | .autoSingleForkId | .autoMultiOutputSingle => true
  | .manual | .autoTerminal | .autoTerminalSingle | .autoTerminalNoState => false

private theorem noLoopIterVarBindings_append (nm : String) (xs ys : List ANFBinding) :
    noLoopIterVarBindings nm (xs ++ ys) =
    (noLoopIterVarBindings nm xs && noLoopIterVarBindings nm ys) := by
  induction xs with
  | nil => simp [noLoopIterVarBindings]
  | cons b rest ih =>
      cases b with | mk bn bv bl =>
      simp only [List.cons_append, noLoopIterVarBindings, ih, Bool.and_assoc]

private theorem noLoopIterVarBindings_emitFresh
    (nm : String) (ctx : LowerCtx) (v : ANFValue)
    (hCtx : noLoopIterVarBindings nm ctx.bindings = true)
    (hVal : noLoopIterVarVal nm v = true) :
    noLoopIterVarBindings nm (ctx.emitFresh v).2.bindings = true := by
  simp only [LowerCtx.emitFresh, noLoopIterVarBindings_append, hCtx,
    noLoopIterVarBindings, hVal, Bool.and_true]

/-- **Universal Expression-Lowering Preservation (`lowerSExpr_preserves_locals_and_noLoop`):**
Since `SExpr` has neither `.forLoop` nor `.varDecl`, lowering **ANY** `SExpr` preserves
`ctx.locals` identically and preserves `noLoopIterVarBindings nm ctx.bindings`! -/
private theorem lowerSExpr_preserves_locals_and_noLoop (nm : String) :
    ∀ (sz : Nat),
      (∀ (e : SExpr) (ctx : LowerCtx), sizeOf e ≤ sz →
        (lowerSExpr ctx e).2.locals = ctx.locals ∧
        (noLoopIterVarBindings nm ctx.bindings = true →
         noLoopIterVarBindings nm (lowerSExpr ctx e).2.bindings = true)) ∧
      (∀ (es : List SExpr) (ctx : LowerCtx), sizeOf es ≤ sz →
        (lowerSExprs ctx es).2.locals = ctx.locals ∧
        (noLoopIterVarBindings nm ctx.bindings = true →
         noLoopIterVarBindings nm (lowerSExprs ctx es).2.bindings = true)) := by
  intro sz
  induction sz using Nat.strongRecOn with
  | ind n ih =>
      constructor
      · intro e ctx hSz
        cases e with
        | intLit _ | boolLit _ | bytesLit _ | prop _ | getStateScript =>
            exact ⟨rfl, fun h => noLoopIterVarBindings_emitFresh nm ctx _ h rfl⟩
        | var v =>
            simp only [lowerSExpr]
            split
            · exact ⟨rfl, fun h => h⟩
            · exact ⟨rfl, fun h => noLoopIterVarBindings_emitFresh nm ctx _ h rfl⟩
        | unaryOp op o rt =>
            have hSzO : sizeOf o < n := by simp at hSz; omega
            have ⟨hL, hN⟩ := (ih _ hSzO).1 o ctx (Nat.le_refl _)
            simp only [lowerSExpr]
            exact ⟨hL, fun h => noLoopIterVarBindings_emitFresh nm (lowerSExpr ctx o).2 _ (hN h) rfl⟩
        | binOp op l r rt =>
            have hSzL : sizeOf l < n := by simp at hSz; omega
            have hSzR : sizeOf r < n := by simp at hSz; omega
            have ⟨hL1, hN1⟩ := (ih _ hSzL).1 l ctx (Nat.le_refl _)
            have ⟨hL2, hN2⟩ := (ih _ hSzR).1 r (lowerSExpr ctx l).2 (Nat.le_refl _)
            simp only [lowerSExpr]
            exact ⟨hL2.trans hL1, fun h =>
              noLoopIterVarBindings_emitFresh nm (lowerSExpr (lowerSExpr ctx l).2 r).2 _ (hN2 (hN1 h)) rfl⟩
        | call fn args =>
            have hSzA : sizeOf args < n := by simp at hSz; omega
            have ⟨hLA, hNA⟩ := (ih _ hSzA).2 args ctx (Nat.le_refl _)
            simp only [lowerSExpr]
            exact ⟨hLA, fun h => noLoopIterVarBindings_emitFresh nm (lowerSExprs ctx args).2 _ (hNA h) rfl⟩
        | methodCall meth args =>
            have hSzA : sizeOf args < n := by simp at hSz; omega
            have ⟨hLA, hNA⟩ := (ih _ hSzA).2 args ctx (Nat.le_refl _)
            simp only [lowerSExpr]
            refine ⟨hLA, fun h => ?_⟩
            have h1 := noLoopIterVarBindings_emitFresh nm (lowerSExprs ctx args).2 (.loadConst .thisRef) (hNA h) rfl
            exact noLoopIterVarBindings_emitFresh nm _ _ h1 rfl
        | arrayLit elems =>
            have hSzE : sizeOf elems < n := by simp at hSz; omega
            have ⟨hLE, hNE⟩ := (ih _ hSzE).2 elems ctx (Nat.le_refl _)
            simp only [lowerSExpr]
            exact ⟨hLE, fun h => noLoopIterVarBindings_emitFresh nm (lowerSExprs ctx elems).2 _ (hNE h) rfl⟩
        | checkPreimage pre flag =>
            have hSzP : sizeOf pre < n := by simp at hSz; omega
            have ⟨hLP, hNP⟩ := (ih _ hSzP).1 pre ctx (Nat.le_refl _)
            simp only [lowerSExpr]
            exact ⟨hLP, fun h => noLoopIterVarBindings_emitFresh nm (lowerSExpr ctx pre).2 _ (hNP h) rfl⟩
        | ternary c t e =>
            have hSzC : sizeOf c < n := by simp at hSz; omega
            have hSzT : sizeOf t < n := by simp at hSz; omega
            have hSzE : sizeOf e < n := by simp at hSz; omega
            have ⟨hLC, hNC⟩ := (ih _ hSzC).1 c ctx (Nat.le_refl _)
            let ctx1 := (lowerSExpr ctx c).2
            let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
            have ⟨_, hNT⟩ := (ih _ hSzT).1 t tInit (Nat.le_refl _)
            have hT0 : noLoopIterVarBindings nm (lowerSExpr tInit t).2.bindings = true := hNT rfl
            let tCtx := (lowerSExpr tInit t).2
            let tCtx' :=
              if !needsRefMaterialize tCtx.bindings (lowerSExpr tInit t).1 then tCtx
              else (tCtx.emitFresh (.loadConst (.refAlias (lowerSExpr tInit t).1))).2
            have hT' : noLoopIterVarBindings nm tCtx'.bindings = true := by
              dsimp only [tCtx']
              split
              · exact hT0
              · exact noLoopIterVarBindings_emitFresh nm tCtx _ hT0 rfl
            let eInit : LowerCtx := { nextTemp := tCtx'.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
            have ⟨_, hNE⟩ := (ih _ hSzE).1 e eInit (Nat.le_refl _)
            have hE0 : noLoopIterVarBindings nm (lowerSExpr eInit e).2.bindings = true := hNE rfl
            let eCtx := (lowerSExpr eInit e).2
            let eCtx' :=
              if !needsRefMaterialize eCtx.bindings (lowerSExpr eInit e).1 then eCtx
              else (eCtx.emitFresh (.loadConst (.refAlias (lowerSExpr eInit e).1))).2
            have hE' : noLoopIterVarBindings nm eCtx'.bindings = true := by
              dsimp only [eCtx']
              split
              · exact hE0
              · exact noLoopIterVarBindings_emitFresh nm eCtx _ hE0 rfl
            simp only [lowerSExpr]
            refine ⟨hLC, fun h => ?_⟩
            have hIfVal : noLoopIterVarVal nm (.ifVal (lowerSExpr ctx c).1 tCtx'.bindings eCtx'.bindings []) = true := by
              simp only [noLoopIterVarVal, hT', hE', Bool.and_true]
            exact noLoopIterVarBindings_emitFresh nm { ctx1 with nextTemp := eCtx'.nextTemp } _ (hNC h) hIfVal
        | currentBlockHeight useProp =>
            simp only [lowerSExpr]
            have hPre :
                (if useProp = true then ctx.emitFresh (.loadProp "txPreimage")
                 else if ctx.locals.contains "txPreimage" = true then ("txPreimage", ctx)
                 else ctx.emitFresh (.loadParam "txPreimage")).2.locals = ctx.locals ∧
                (noLoopIterVarBindings nm ctx.bindings = true →
                 noLoopIterVarBindings nm
                   (if useProp = true then ctx.emitFresh (.loadProp "txPreimage")
                    else if ctx.locals.contains "txPreimage" = true then ("txPreimage", ctx)
                    else ctx.emitFresh (.loadParam "txPreimage")).2.bindings = true) := by
              split
              · exact ⟨rfl, fun h => noLoopIterVarBindings_emitFresh nm ctx _ h rfl⟩
              · split
                · exact ⟨rfl, fun h => h⟩
                · exact ⟨rfl, fun h => noLoopIterVarBindings_emitFresh nm ctx _ h rfl⟩
            refine ⟨hPre.1, fun h => ?_⟩
            have h1 := hPre.2 h
            apply noLoopIterVarBindings_emitFresh nm _ _ _ rfl
            apply noLoopIterVarBindings_emitFresh nm _ _ _ rfl
            apply noLoopIterVarBindings_emitFresh nm _ _ _ rfl
            apply noLoopIterVarBindings_emitFresh nm _ _ h1 rfl
      · intro es ctx hSz
        cases es with
        | nil => exact ⟨rfl, fun h => h⟩
        | cons e rest =>
            have hSzE : sizeOf e < n := by simp at hSz; omega
            have hSzR : sizeOf rest < n := by simp at hSz; omega
            have ⟨hLE, hNE⟩ := (ih _ hSzE).1 e ctx (Nat.le_refl _)
            have ⟨hLR, hNR⟩ := (ih _ hSzR).2 rest (lowerSExpr ctx e).2 (Nat.le_refl _)
            simp only [lowerSExprs]
            exact ⟨hLR.trans hLE, fun h => hNR (hNE h)⟩

private theorem liftUpdateChainsWithWritten_append_assert
    (propNames written : List String) (nextId : Nat) (pref : List SStmt) (e : SExpr) :
    liftUpdateChainsWithWritten propNames written nextId (pref ++ [.assert e]) =
    liftUpdateChainsWithWritten propNames written nextId pref ++ [.assert e] := by
  induction pref generalizing written nextId with
  | nil =>
      simp [liftUpdateChainsWithWritten, extractSafeUpdateChain, extractUpdateChain]
  | cons st rest ih =>
      simp only [List.cons_append, liftUpdateChainsWithWritten]
      cases hEx : extractSafeUpdateChain propNames written st with
      | none =>
          simp only [List.cons_append]
          exact congrArg (st :: ·) (ih (sStmtWrittenNames st ++ written) nextId)
      | some p =>
          rcases p with ⟨x, branches⟩
          simp only [List.append_assoc]
          exact congrArg ((liftUpdateChainToSStmts nextId x branches).1 ++ ·)
            (ih written (liftUpdateChainToSStmts nextId x branches).2)

private theorem sstmtsReads_append (xs ys : List SStmt) :
    sstmtsReads (xs ++ ys) = sstmtsReads xs ++ sstmtsReads ys := by
  induction xs with
  | nil => rfl
  | cons s rest ih => simp [sstmtsReads, ih, List.append_assoc]

private theorem lowerSStmts_append (propNames : List String) (ctx : LowerCtx) (xs ys : List SStmt)
    (ra : List String := []) :
    lowerSStmts propNames ctx (xs ++ ys) ra =
      lowerSStmts propNames (lowerSStmts propNames ctx xs (sstmtsReads ys ++ ra)) ys ra := by
  induction xs generalizing ctx with
  | nil => rfl
  | cons st rest ih =>
      simp only [List.cons_append, lowerSStmts, sstmtsReads_append, List.append_assoc]
      exact ih (lowerSStmt propNames ctx st (sstmtsReads rest ++ (sstmtsReads ys ++ ra)))

private theorem statefulContinuationEpilogue_ends_with_hashOutputs
    (includesChange : Bool) (outNames dataNames : List String) (hasReplayGuard : Bool) :
    ∃ pref allOut,
      statefulContinuationEpilogue includesChange outNames dataNames hasReplayGuard =
        pref ++ [.assert (.binOp "===" (.call "hash256" [allOut])
                          (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes"))] := by
  unfold statefulContinuationEpilogue
  cases outNames with
  | cons o0 oRest => exact ⟨_, _, rfl⟩
  | nil => exact ⟨_, _, rfl⟩

private theorem splitHashOutputsEpilogue_five_emit
    (pref : List ANFBinding) (outRef hName pName eName eqName aName : String)
    (hNoLoop : noLoopIterVarBindings "txPreimage" pref = true)
    (h1 : (hName != pName) = true) (h2 : (hName != eName) = true) (h3 : (pName != eName) = true) :
    splitHashOutputsEpilogue (pref ++ [
      ⟨hName, .call "hash256" [outRef], none⟩,
      ⟨pName, .loadParam "txPreimage", none⟩,
      ⟨eName, .call "extractOutputHash" [pName], none⟩,
      ⟨eqName, .binOp "===" hName eName (some "bytes"), none⟩,
      ⟨aName, .assert eqName, none⟩]) =
    some { prefixBindings := pref, outRef := outRef, hashVar := hName, hLoc := none,
           preLoad? := some (pName, none), preRef := pName, extFn := "extractOutputHash",
           extVar := eName, eLoc := none, eqVar := eqName, eqLoc := none,
           assertVar := aName, aLoc := none } := by
  unfold splitHashOutputsEpilogue
  simp [ANFBinding.value, ANFBinding.name, ANFBinding.sourceLoc,
    isOutputHashExtractor, hNoLoop, h1, h2, h3]

/-- Core lowering lemma: lowering the final `.assert (hash256(allOut) === extractOutputHash(txPreimage))`
statement from ANY `LowerCtx` where `"txPreimage"` is neither shadowed as a local nor used as a
loop iterator **ALWAYS** produces a binding list matched by `splitHashOutputsEpilogue`! -/
theorem splitHashOutputsEpilogue_lowerFinalAssert
    (propNames : List String) (ctx0 : LowerCtx) (allOut : SExpr)
    (hNoLoc : ctx0.locals.contains "txPreimage" = false)
    (hNoLoop : noLoopIterVarBindings "txPreimage" ctx0.bindings = true) :
    let finalCtx := lowerSStmt propNames ctx0
      (.assert (.binOp "===" (.call "hash256" [allOut])
                (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes")))
    ∃ ep, splitHashOutputsEpilogue finalCtx.bindings = some ep := by
  dsimp only
  simp only [lowerSStmt, lowerSExpr, lowerSExprs]
  have ⟨hLocA, hNoLoopA⟩ := (lowerSExpr_preserves_locals_and_noLoop "txPreimage" (sizeOf allOut)).1
    allOut ctx0 (Nat.le_refl _)
  have hNoLocA0 : (lowerSExpr ctx0 allOut).2.locals.contains "txPreimage" = false := by
    rw [hLocA]; exact hNoLoc
  have hNoLoopB0 : noLoopIterVarBindings "txPreimage" (lowerSExpr ctx0 allOut).2.bindings = true :=
    hNoLoopA hNoLoop
  generalize lowerSExpr ctx0 allOut = pA at hNoLocA0 hNoLoopB0 ⊢
  rcases pA with ⟨outRefA, ⟨nextA, paramsA, localsA, bindingsA⟩⟩
  dsimp only at hNoLocA0 hNoLoopB0 ⊢
  have hEmitLoc : (LowerCtx.emitFresh { nextTemp := nextA, params := paramsA, locals := localsA, bindings := bindingsA }
      (.call "hash256" [outRefA])).2.locals.contains "txPreimage" = false := by
    simpa [LowerCtx.emitFresh] using hNoLocA0
  simp only [hEmitLoc, Bool.false_eq_true, ↓reduceIte]
  have hNe01' : (tempName nextA != tempName (nextA + 1)) = true :=
    bne_iff_ne.mpr (fun h => by have := tempName_inj h; omega)
  have hNe02' : (tempName nextA != tempName (nextA + 2)) = true :=
    bne_iff_ne.mpr (fun h => by have := tempName_inj h; omega)
  have hNe12' : (tempName (nextA + 1) != tempName (nextA + 2)) = true :=
    bne_iff_ne.mpr (fun h => by have := tempName_inj h; omega)
  simp only [LowerCtx.emitFresh, List.append_assoc, Nat.add_assoc]
  exact ⟨_, splitHashOutputsEpilogue_five_emit bindingsA outRefA
    (tempName nextA) (tempName (nextA + 1)) (tempName (nextA + 2)) (tempName (nextA + 3)) (tempName (nextA + 4))
    hNoLoopB0 hNe01' hNe02' hNe12'⟩

/-- **Wave 99 Universal Compiler Epilogue Theorem (`lowerStatefulMethodIn_continuation_hasHashOutputsEpilogue`, Deep-#3):**
For **EVERY** public stateful continuation method (`autoWithChange`, `autoMultiOutput`,
`autoSingleForkId`, `autoMultiOutputSingle`) whose lowered prefix neither shadows `"txPreimage"`
as a local nor uses `"txPreimage"` as a loop iterator, `Frontend.lowerStatefulMethodIn`
**UNIVERSALLY** produces an ANF body accepted by `StatefulOutputCapstones.splitHashOutputsEpilogue`! -/
theorem lowerStatefulMethodIn_continuation_hasHashOutputsEpilogue
    (propNames : List String) (methods : List SMethodAST) (m : SMethodAST)
    (hPub : m.isPublic = true)
    (hCont : isStatefulContinuationMode m.continuation = true)
    (hNoLoc : ∀ pref e ra,
      liftUpdateChainsGo propNames 0 (expandStatefulBodyWith methods m) = pref ++ [.assert e] →
      let initCtx : LowerCtx :=
        { nextTemp := 0, params := (effectiveStatefulParams m).map (·.name), locals := [], bindings := [] }
      (lowerSStmts propNames initCtx pref ra).locals.contains "txPreimage" = false)
    (hNoLoop : ∀ pref e ra,
      liftUpdateChainsGo propNames 0 (expandStatefulBodyWith methods m) = pref ++ [.assert e] →
      let initCtx : LowerCtx :=
        { nextTemp := 0, params := (effectiveStatefulParams m).map (·.name), locals := [], bindings := [] }
      noLoopIterVarBindings "txPreimage" (lowerSStmts propNames initCtx pref ra).bindings = true) :
    ∃ ep, splitHashOutputsEpilogue (lowerStatefulMethodIn propNames methods m).body = some ep := by
  have hExp : ∃ pref0 allOut,
      expandStatefulBodyWith methods m =
        pref0 ++ [.assert (.binOp "===" (.call "hash256" [allOut])
                          (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes"))] := by
    unfold expandStatefulBodyWith
    simp only [hPub, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    cases hM : m.continuation with
    | manual | autoTerminal | autoTerminalSingle | autoTerminalNoState =>
        rw [hM] at hCont; cases hCont
    | autoWithChange | autoMultiOutput =>
        dsimp only
        obtain ⟨epPref, allOut, hEq⟩ :=
          statefulContinuationEpilogue_ends_with_hashOutputs true
            (tagOutputsStmtsGo 0 0 (inlineOutputHelpersGo methods 0 m.body)).2.1
            (tagOutputsStmtsGo 0 0 (inlineOutputHelpersGo methods 0 m.body)).2.2
            m.hasReplayGuard
        refine ⟨statefulPrologueStmts none 65 ++
                (tagOutputsStmtsGo 0 0 (inlineOutputHelpersGo methods 0 m.body)).1 ++ epPref, allOut, ?_⟩
        rw [hEq, ← List.append_assoc]
    | autoSingleForkId | autoMultiOutputSingle =>
        dsimp only
        obtain ⟨epPref, allOut, hEq⟩ :=
          statefulContinuationEpilogue_ends_with_hashOutputs false
            (tagOutputsStmtsGo 0 0 (inlineOutputHelpersGo methods 0 m.body)).2.1
            (tagOutputsStmtsGo 0 0 (inlineOutputHelpersGo methods 0 m.body)).2.2
            m.hasReplayGuard
        refine ⟨statefulPrologueStmts (some 67) 67 ++
                (tagOutputsStmtsGo 0 0 (inlineOutputHelpersGo methods 0 m.body)).1 ++ epPref, allOut, ?_⟩
        rw [hEq, ← List.append_assoc]
  obtain ⟨pref0, allOut, hExpEq⟩ := hExp
  let initCtx : LowerCtx :=
    { nextTemp := 0, params := (effectiveStatefulParams m).map (·.name), locals := [], bindings := [] }
  have hLiftEq :
      liftUpdateChainsGo propNames 0 (expandStatefulBodyWith methods m) =
      liftUpdateChainsGo propNames 0 pref0 ++
        [.assert (.binOp "===" (.call "hash256" [allOut])
                  (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes"))] := by
    rw [hExpEq]; exact liftUpdateChainsWithWritten_append_assert propNames [] 0 pref0 _
  let finalStmt : SStmt :=
    .assert (.binOp "===" (.call "hash256" [allOut])
              (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes"))
  let raPref := sstmtsReads [finalStmt] ++ []
  have hNoLoc' := hNoLoc (liftUpdateChainsGo propNames 0 pref0) _ raPref hLiftEq
  have hNoLoop' := hNoLoop (liftUpdateChainsGo propNames 0 pref0) _ raPref hLiftEq
  unfold lowerStatefulMethodIn
  simp only [hPub, ↓reduceIte, hLiftEq, lowerSStmts_append, lowerSStmts]
  exact splitHashOutputsEpilogue_lowerFinalAssert propNames
    (lowerSStmts propNames initCtx (liftUpdateChainsGo propNames 0 pref0) raPref)
    allOut hNoLoc' hNoLoop'

/-! ## Part 2: Universal Wire-Level `scriptSig` Push-Only & Extra-Item / Selector Converse (`F3`) -/

/-- Unified BSV wire-level spend acceptance predicate combining:
1. `SIGPUSHONLY` (`checkSigPushOnlyBytes unlockBytes = true`),
2. Executing `unlockBytes` from empty stack/altstack in `runBsvConsensusBytes`,
3. Executing `deployedBytes` from the resulting stack in `runBsvConsensusBytes`, and
4. Version-dependent BSV acceptance (`scriptAcceptsBsv enforceCleanStack`). -/
def bsvWireSpendAccepts (env : BsvConsensusEnv) (enforceCleanStack : Bool)
    (unlockBytes deployedBytes : ByteArray) : Bool :=
  if !checkSigPushOnlyBytes unlockBytes then false
  else
    let emptyState : StackState :=
      { stack := [], altstack := [], outputs := [], props := [], preimage := ByteArray.empty }
    match runBsvConsensusBytes env unlockBytes emptyState with
    | .error _ => false
    | .ok afterUnlock =>
        scriptAcceptsBsv enforceCleanStack (runBsvConsensusBytes env deployedBytes afterUnlock)

/-- **Wave 99 Wire Converse 1 (`bsvWireSpend_nonPushOnly_rejected`):**
ANY unlocking script containing a non-push opcode (`checkSigPushOnlyBytes unlockBytes = false`)
is unconditionally rejected by `bsvWireSpendAccepts`. -/
theorem bsvWireSpend_nonPushOnly_rejected
    (env : BsvConsensusEnv) (enforceCleanStack : Bool)
    (unlockBytes deployedBytes : ByteArray)
    (hNonPush : checkSigPushOnlyBytes unlockBytes = false) :
    bsvWireSpendAccepts env enforceCleanStack unlockBytes deployedBytes = false := by
  simp [bsvWireSpendAccepts, hNonPush]

/-- **Wave 99 Wire Converse 2 (`bsvWireSpend_extraItems_rejected_of_pathStatic`):**
Universal stack-frame extra-item rejection directly on `runBsvConsensusBytes` + `scriptAcceptsBsv`:
Whenever `deployedBytes` splits at post-Genesis `OP_RETURN`, parses to `sops`, and
`checkPathStaticSpannedOps true true sops (initSlots ++ extraSlots) [] (some 0) = .ok resExtra`
leaves `resExtra.stk.length = 1 + extraSlots.length` with `extraSlots.length ≥ 1`,
ANY concrete unlocking stack `sUnlock` matching `initSlots ++ extraSlots` (with empty altstack)
is **GUARANTEED REJECTED** under strict v1 BSV `CLEANSTACK` (`scriptAcceptsBsv true = false`
AND `scriptAcceptsClean = false`)! -/
theorem bsvWireSpend_extraItems_rejected_of_pathStatic
    (env : BsvConsensusEnv) (deployedBytes codeBytes : ByteArray) (stateTail? : Option ByteArray)
    (sops : List SpannedOp) (initSlots extraSlots : List PathSlot) (resExtra : PathStaticResult)
    (sUnlock : StackState)
    (hSplit : splitTopLevelOpReturn deployedBytes = (codeBytes, stateTail?))
    (hPG : env.flags.postGenesis = true)
    (hNoMinIf : env.flags.requireMinimalIf = false)
    (hParse : parseScriptWithOffsets codeBytes = .ok sops)
    (hExtraPos : extraSlots.length ≥ 1)
    (hChkExtra : checkPathStaticSpannedOps true true sops (initSlots ++ extraSlots) [] (some 0) = .ok resExtra)
    (hResLen : resExtra.stk.length = 1 + extraSlots.length)
    (hRelStk : PathStackRel (initSlots ++ extraSlots) sUnlock.stack)
    (hAlt0 : sUnlock.altstack = [])
    (hAuth : BsvAuthOnlySpannedTraceAligned { env with halted := false } sops sUnlock) :
    scriptAcceptsBsv true (runBsvConsensusBytes env deployedBytes sUnlock) = false ∧
    scriptAcceptsClean (runBsvConsensusBytes env deployedBytes sUnlock) = false := by
  have hRel : PathStateRel (initSlots ++ extraSlots) [] sUnlock :=
    ⟨hRelStk, by simp [hAlt0, PathStackRel]⟩
  have hSound := (bsvConsensusSpannedTraceAligned_of_pathStatic { env with halted := false } sops
    (initSlots ++ extraSlots) [] (some 0) resExtra sUnlock rfl hNoMinIf hChkExtra hRel hAuth).2
  have hRunDef : runBsvConsensusBytes env deployedBytes sUnlock =
      match runBsvConsensusSpannedOpsAux { env with halted := false } sops sUnlock with
      | .error e => .error e
      | .ok (s', _) => .ok s' := by
    unfold runBsvConsensusBytes runBsvConsensusSpannedOps
    simp only [hPG, ↓reduceIte, hSplit, hParse]
    cases runBsvConsensusSpannedOpsAux { env with halted := false } sops sUnlock <;> rfl
  rw [hRunDef]
  cases hExec : runBsvConsensusSpannedOpsAux { env with halted := false } sops sUnlock with
  | error e => simp [scriptAcceptsBsv, scriptAcceptsClean]
  | ok pair =>
      rcases pair with ⟨sFinal, envFinal⟩
      obtain ⟨hFinalRel, _, _⟩ := hSound sFinal envFinal hExec
      have hStkLenEq : sFinal.stack.length = resExtra.stk.length := by
        have hLen : ∀ (ps : List PathSlot) (vs : List Value), PathStackRel ps vs → vs.length = ps.length := by
          intro ps; induction ps with
          | nil => intro vs hr; cases vs with | nil => rfl | cons _ _ => exact False.elim hr
          | cons _ pr ih =>
              intro vs hr; cases vs with
              | nil => exact False.elim hr
              | cons _ vr => exact congrArg Nat.succ (ih vr hr.2)
        exact hLen resExtra.stk sFinal.stack hFinalRel.1
      rw [hResLen] at hStkLenEq
      have hGe2 : sFinal.stack.length ≥ 2 := by omega
      cases hS : sFinal.stack with
      | nil => simp [hS] at hGe2
      | cons v rest =>
          cases rest with
          | nil => simp [hS] at hGe2
          | cons _ _ =>
              simp [scriptAcceptsBsv, scriptAcceptsClean, hS]

/-- **Wave 99 Wire Converse 3 (`bsvWireSpend_dispatch_invalidSelector_rejected`):**
For ANY multi-method parametric dispatch contract (`parametricCtorDispatchFuelVerifiedB p = true`)
and EVERY valid constructor argument assignment `ctorArgs`, ANY push-only unlocking script
`unlockBytes` whose decoded stack has an out-of-range integer selector
(`badSel < 0 ∨ badSel ≥ numMethods`) is **GUARANTEED REJECTED** by `runBsvConsensusBytes`
under BOTH `scriptAcceptsBsv true` AND `scriptAcceptsBsv false` (both v1 and Chronicle v2)! -/
theorem bsvWireSpend_dispatch_invalidSelector_rejected
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (env : BsvConsensusEnv) (stateTail? : Option ByteArray) (enforceCleanStack : Bool)
    (badSel : Int) (st : StackState)
    (hVer : parametricCtorDispatchFuelVerifiedB p = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hBad : badSel < 0 ∨ badSel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length)
    (hPG : env.flags.postGenesis = true)
    (hClean :
      let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
        let sm := Lower.lowerMethod p.methods p.properties x
        { sm with ops := Pipeline.peepholeMethodOps sm.ops })
      let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree (dispatchOps 0 pubStack)) ctorArgs).toArray
      codePrefixCleanForOpReturn codeBytes.toList 0 = true)
    (hAlign :
      let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
        let sm := Lower.lowerMethod p.methods p.properties x
        { sm with ops := Pipeline.peepholeMethodOps sm.ops })
      let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree (dispatchOps 0 pubStack)) ctorArgs).toArray
      BsvConsensusBytesAligned env codeBytes { st with stack := .vBigint badSel :: st.stack }) :
    let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
      let sm := Lower.lowerMethod p.methods p.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree (dispatchOps 0 pubStack)) ctorArgs).toArray
    let deployedBytes := match stateTail? with
      | none => codeBytes
      | some stTail => codeBytes ++ ByteArray.mk #[0x6a] ++ stTail
    scriptAcceptsBsv enforceCleanStack
      (runBsvConsensusBytes env deployedBytes { st with stack := .vBigint badSel :: st.stack }) = false := by
  have hRunEq := runBsvConsensusBytes_eq_runParsedBytes_of_aligned env
    (ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree (dispatchOps 0
      ((p.methods.filter (·.isPublic)).map (fun x =>
        let sm := Lower.lowerMethod p.methods p.properties x
        { sm with ops := Pipeline.peepholeMethodOps sm.ops })))) ctorArgs).toArray)
    stateTail? { st with stack := .vBigint badSel :: st.stack } hPG hClean hAlign
  cases stateTail? with
  | none =>
      dsimp only at hRunEq ⊢
      rw [hRunEq]
      have hRej := parametricCtor_dispatch_splice_invalid_selector_rejects p ctorArgs badSel hBad st hVer hValid
      dsimp only at hRej
      cases hRes : Pipeline.Soundness.runParsedBytes
          (ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree (dispatchOps 0
            ((p.methods.filter (·.isPublic)).map (fun x =>
              let sm := Lower.lowerMethod p.methods p.properties x
              { sm with ops := Pipeline.peepholeMethodOps sm.ops })))) ctorArgs).toArray)
          { st with stack := .vBigint badSel :: st.stack } with
      | error _ => rfl
      | ok sFinal =>
          rw [hRes] at hRej
          cases hS : sFinal.stack with
          | nil => simp [scriptAcceptsBsv, hS]
          | cons v rest =>
              simp only [scriptAccepts, Stack.Eval.topTruthy, hS] at hRej
              simp only [scriptAcceptsBsv, hS]
              cases hB : asBool? v with
              | none => simp
              | some b =>
                  cases b with
                  | false => simp
                  | true => simp [hB] at hRej
  | some stTail =>
      dsimp only at hRunEq ⊢
      rw [hRunEq]
      have hRej := parametricCtor_dispatch_splice_invalid_selector_rejects p ctorArgs badSel hBad st hVer hValid
      dsimp only at hRej
      cases hRes : Pipeline.Soundness.runParsedBytes
          (ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree (dispatchOps 0
            ((p.methods.filter (·.isPublic)).map (fun x =>
              let sm := Lower.lowerMethod p.methods p.properties x
              { sm with ops := Pipeline.peepholeMethodOps sm.ops })))) ctorArgs).toArray)
          { st with stack := .vBigint badSel :: st.stack } with
      | error _ => rfl
      | ok sFinal =>
          rw [hRes] at hRej
          cases hS : sFinal.stack with
          | nil => simp [scriptAcceptsBsv, hS]
          | cons v rest =>
              simp only [scriptAccepts, Stack.Eval.topTruthy, hS] at hRej
              simp only [scriptAcceptsBsv, hS]
              cases hB : asBool? v with
              | none => simp
              | some b =>
                  cases b with
                  | false => simp
                  | true => simp [hB] at hRej

-- Concrete `#guard` verification of Part 2 extra-item path-static rejection on real 25-byte P2PKH:
private def sample25BP2pkh : ByteArray :=
  ByteArray.mk #[0x76, 0xa9, 0x14,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x88, 0xac]

#guard match parseScriptWithOffsets sample25BP2pkh with
  | .ok sops =>
      match checkPathStaticSpannedOps true true sops [.any, .any, .any] [] (some 0) with
      | .ok r => r.stk.length == 2 && r.alt.isEmpty
      | .error _ => false
  | .error _ => false

/-! ## Part 3: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms splitHashOutputsEpilogue_lowerFinalAssert
#audit_axioms lowerStatefulMethodIn_continuation_hasHashOutputsEpilogue
#audit_axioms bsvWireSpend_nonPushOnly_rejected
#audit_axioms bsvWireSpend_extraItems_rejected_of_pathStatic
#audit_axioms bsvWireSpend_dispatch_invalidSelector_rejected

end WireUnlockConverse
end CompSim
end RunarVerification.Stack
