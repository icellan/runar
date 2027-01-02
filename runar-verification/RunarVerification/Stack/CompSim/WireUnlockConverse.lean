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

/-! ## Part 3 (Wave 108, Audit F3): Wire-Level Representation Normalization, Forward Spendability,
and Arbitrary-Wire-Spend Authorization Converse Directly on `runBsvConsensusBytesStrict` -/

/-- Wave 108 (Audit F3): Exact wire representation & normalization lemma on `runBsvConsensusBytesStrict`.
Connects raw wire bytes (`OP_1` = `#[0x51]`, minimal push `17` = `#[0x01, 0x11]`, `OP_0` = `#[0x00]`)
through `parseScriptWithOffsets` + `runBsvConsensusBytesStrict` directly to `asBool?`, `asNum?`,
and `asBytesNum?`. -/
theorem wireStack_op1_push17_op0_normalization (env : BsvConsensusEnv)
    (hPG : env.flags.postGenesis = true) :
    let empty : StackState := {}
    (runBsvConsensusBytesStrict env (ByteArray.mk #[0x51]) empty =
      .ok { empty with stack := [.vBigint 1] } ∧
      asBool? (.vBigint 1) = some true ∧
      asNum? (.vBigint 1) = some 1 ∧
      asBytesNum? (.vBigint 1) = some (ByteArray.mk #[0x01])) ∧
    (runBsvConsensusBytesStrict env (ByteArray.mk #[0x01, 0x11]) empty =
      .ok { empty with stack := [.vBytes (ByteArray.mk #[0x11])] } ∧
      asBool? (.vBytes (ByteArray.mk #[0x11])) = some true ∧
      asNum? (.vBytes (ByteArray.mk #[0x11])) = some 17 ∧
      asBytesNum? (.vBytes (ByteArray.mk #[0x11])) = some (ByteArray.mk #[0x11])) ∧
    (runBsvConsensusBytesStrict env (ByteArray.mk #[0x00]) empty =
      .ok { empty with stack := [.vBigint 0] } ∧
      asBool? (.vBigint 0) = some false ∧
      asNum? (.vBigint 0) = some 0 ∧
      asBytesNum? (.vBigint 0) = some ByteArray.empty) := by
  have hS1 : splitTopLevelOpReturn (ByteArray.mk #[0x51]) = (ByteArray.mk #[0x51], none) := by decide +kernel
  have hP1 : parseScriptWithOffsets (ByteArray.mk #[0x51]) = .ok [.leaf (.push (.bigint 1)) 0 1 false false] := by
    unfold parseScriptWithOffsets parseOpsSpanned
    have hL : (ByteArray.mk #[0x51]).toList = [0x51] := by
      rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
    rw [hL]; simp [parseOpsSpannedFuel, parseStackOpSpannedFuel, Parse.parsePushVal?, isNonMinimalPushHead]
  have hS17 : splitTopLevelOpReturn (ByteArray.mk #[0x01, 0x11]) = (ByteArray.mk #[0x01, 0x11], none) := by decide +kernel
  have hP17 : parseScriptWithOffsets (ByteArray.mk #[0x01, 0x11]) = .ok [.leaf (.push (.bytes (ByteArray.mk #[0x11]))) 0 2 false false] := by
    unfold parseScriptWithOffsets parseOpsSpanned
    have hL : (ByteArray.mk #[0x01, 0x11]).toList = [0x01, 0x11] := by
      rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
    rw [hL]
    simp [parseOpsSpannedFuel, parseStackOpSpannedFuel, Parse.parsePushVal?, Parse.takeBytes,
      Parse.decodeLiteralPush, isNonMinimalPushHead, Bind.bind, Except.bind]
  have hS0 : splitTopLevelOpReturn (ByteArray.mk #[0x00]) = (ByteArray.mk #[0x00], none) := by decide +kernel
  have hP0 : parseScriptWithOffsets (ByteArray.mk #[0x00]) = .ok [.leaf (.push (.bigint 0)) 0 1 false false] := by
    unfold parseScriptWithOffsets parseOpsSpanned
    have hL : (ByteArray.mk #[0x00]).toList = [0x00] := by
      rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
    rw [hL]; simp [parseOpsSpannedFuel, parseStackOpSpannedFuel, Parse.parsePushVal?, isNonMinimalPushHead]
  refine ⟨⟨?_, rfl, rfl, by decide +kernel⟩, ⟨?_, by decide +kernel, by decide +kernel, rfl⟩, ⟨?_, rfl, rfl, by decide +kernel⟩⟩
  · unfold runBsvConsensusBytesStrict
    rw [if_pos hPG, hS1]; dsimp only; rw [hP1]
    simp [runBsvConsensusSpannedOpsStrictAux, isOpReturnOp, stepBsvConsensusNonIfStrict, stepNonIf, StackState.push]
  · unfold runBsvConsensusBytesStrict
    rw [if_pos hPG, hS17]; dsimp only; rw [hP17]
    simp [runBsvConsensusSpannedOpsStrictAux, isOpReturnOp, stepBsvConsensusNonIfStrict, stepNonIf, StackState.push]
  · unfold runBsvConsensusBytesStrict
    rw [if_pos hPG, hS0]; dsimp only; rw [hP0]
    simp [runBsvConsensusSpannedOpsStrictAux, isOpReturnOp, stepBsvConsensusNonIfStrict, stepNonIf, StackState.push]

/-- Standard 25-byte mainnet P2PKH locking script (`76 a9 14 <20B pkh> 88 ac`). -/
def p2pkhLock25 (pkh : ByteArray) : ByteArray :=
  ByteArray.mk #[0x76, 0xa9, 0x14] ++ pkh ++ ByteArray.mk #[0x88, 0xac]

/-- Direct minimal push encoding for wire payloads with `2 ≤ bs.size ≤ 75` (covering 33/65B
public keys and 70–73B DER+sighash signatures). -/
def emitDirectPush (bs : ByteArray) : ByteArray :=
  ByteArray.mk #[UInt8.ofNat bs.size] ++ bs

private theorem takeBytes_append_wuc : ∀ (n : Nat) (xs ys : List UInt8), xs.length = n →
    Parse.takeBytes n (xs ++ ys) = .ok (xs, ys)
  | 0, [], ys, _ => rfl
  | 0, _ :: _, _, h => by simp at h
  | k + 1, [], _, h => by simp at h
  | k + 1, x :: xs, ys, h => by
      simp only [List.length_cons, Nat.succ.injEq] at h
      simp only [List.cons_append, Parse.takeBytes, takeBytes_append_wuc k xs ys h, Bind.bind, Except.bind]

private theorem p2pkhLock25_toList_wuc (pkh : ByteArray) :
    (p2pkhLock25 pkh).toList = [0x76, 0xa9, 0x14] ++ pkh.toList ++ [0x88, 0xac] := by
  unfold p2pkhLock25
  rw [RunarVerification.Script.Parse.ByteArray.toList_append,
      RunarVerification.Script.Parse.ByteArray.toList_append]
  simp [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]

private theorem p2pkhLock25_cleanPrefix_wuc (pkh : ByteArray) (h20 : pkh.size = 20) :
    codePrefixCleanForOpReturn (p2pkhLock25 pkh).toList 0 = true := by
  rw [p2pkhLock25_toList_wuc]
  have hLen : pkh.toList.length = 20 := by
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]; exact h20
  have hDrop : (pkh.toList ++ [0x88, 0xac]).drop 20 = [0x88, 0xac] := by
    rw [List.drop_append_of_le_length (by omega), List.drop_eq_nil_of_le (by omega), List.nil_append]
  have hStep3 : codePrefixCleanForOpReturn (20 :: (pkh.toList ++ [0x88, 0xac])) 0 = true := by
    rw [codePrefixCleanForOpReturn.eq_def]
    simp [hLen, hDrop, codePrefixCleanForOpReturn]
  simp [codePrefixCleanForOpReturn, hStep3]

private theorem p2pkhLock25_parseSpanned_wuc (pkh : ByteArray) (h20 : pkh.size = 20) :
    parseScriptWithOffsets (p2pkhLock25 pkh) =
      .ok [ .leaf .dup 0 1 false false
          , .leaf (.opcode "OP_HASH160") 1 2 false false
          , .leaf (.push (.bytes pkh)) 2 23 false false
          , .leaf (.opcode "OP_EQUALVERIFY") 23 24 false false
          , .leaf (.opcode "OP_CHECKSIG") 24 25 false false ] := by
  unfold parseScriptWithOffsets parseOpsSpanned
  rw [p2pkhLock25_toList_wuc]
  have hLenL : pkh.toList.length = 20 := by
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]; exact h20
  have hTotLen : ([0x76, 0xa9, 0x14] ++ pkh.toList ++ [0x88, 0xac]).length = 25 := by
    simp [List.length_append, hLenL]
  rw [hTotLen]
  have hTake := takeBytes_append_wuc 20 pkh.toList [0x88, 0xac] hLenL
  have hBA : ByteArray.mk pkh.toList.toArray = pkh := by
    apply ByteArray.ext
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  have hOp169 : opcodeName? 169 = some "OP_HASH160" := by decide
  have hOp136 : opcodeName? 136 = some "OP_EQUALVERIFY" := by decide
  have hOp172 : opcodeName? 172 = some "OP_CHECKSIG" := by decide
  simp [List.cons_append, List.nil_append,
    parseOpsSpannedFuel, parseStackOpSpannedFuel, Parse.parsePushVal?, Parse.decodeLiteralPush,
    Parse.parseStackOp1?, isNonMinimalPushHead, hTake, hBA, hLenL,
    hOp169, hOp136, hOp172, Bind.bind, Except.bind]

private theorem runBsvConsensusSpannedOpsStrictAux_leaf_nonCS
    (env : BsvConsensusEnv) (op : StackOp) (a b : Nat) (rest : List SpannedOp) (s : StackState)
    (hH : env.halted = false) (hNotRet : isOpReturnOp op = false) (hNotCS : op ≠ .opcode "OP_CODESEPARATOR") :
    runBsvConsensusSpannedOpsStrictAux env (.leaf op a b false false :: rest) s =
      match stepBsvConsensusNonIfStrict env op s with
      | .error e => .error e
      | .ok s1 => runBsvConsensusSpannedOpsStrictAux env rest s1 := by
  rw [runBsvConsensusSpannedOpsStrictAux.eq_def]
  simp only [hH, hNotRet, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
  cases stepBsvConsensusNonIfStrict env op s with
  | error e => rfl
  | ok s1 =>
      cases op with
      | opcode c =>
          by_cases hc : c = "OP_CODESEPARATOR"
          · subst hc; exact absurd rfl hNotCS
          · simp
      | _ => rfl

private theorem byteArray_eq_of_toList_eq_wuc (a b : ByteArray) (h : a.toList = b.toList) : a = b := by
  cases a with | mk da => cases b with | mk db =>
  simp only [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList] at h
  exact congrArg ByteArray.mk (Array.ext' h)

/-- **Wave 108 Headline Converse (Audit F3 — Arbitrary-Wire-Spend Authorization Theorem):**
For **ANY** 20-byte `pkh`, **ANY** `BsvConsensusEnv` (`postGenesis = true`, `requireStrictEnc = true`,
`codeSepOffset = 0`), **ANY** `enforceCleanStack : Bool` (covering BOTH strict v1 `CLEANSTACK` AND
relaxed Chronicle v2!), and **ANY** raw unlocking script `unlockBytes : ByteArray` (whether push-only
OR an arbitrary computed stack!):

If executing `unlockBytes` from an empty stack produces `afterUnlock` and executing `p2pkhLock25 pkh`
from `{ afterUnlock with altstack := [] }` in `runBsvConsensusBytesStrict` is accepted by
`scriptAcceptsBsv enforceCleanStack`, THEN there exist wire stack values `vPk, vSig`, normalized byte
vectors `pk, sig`, residual stack `extraStack`, and sighash digest `sh` such that:
1. `afterUnlock.stack = vPk :: vSig :: extraStack`,
2. `asBytesNum? vPk = some pk ∧ asBytesNum? vSig = some sig`,
3. `ANF.Eval.Crypto.hash160 pk = pkh`,
4. `checkStrictSigAndPubKeyEnc sig pk = .ok true` (valid pubkey encoding, `FORKID` set, legal base
   sighash type `{1,2,3}`, no `SIGHASH_CHRONICLE`, strict DER minimal integers),
5. `env.computeSighash 0 (sig.get! (sig.size - 1)) = some sh ∧ env.ecdsaVerify (sig.extract 0 (sig.size - 1)) pk sh = true`, AND
6. `enforceCleanStack = true → extraStack = []` (proving both strict v1 clean stack AND that
   arbitrary residual `extraStack` under Chronicle v2 cannot bypass authorization)! -/
theorem p2pkh_lock_accept_implies_authorized
    (env : BsvConsensusEnv) (enforceCleanStack : Bool)
    (pkh : ByteArray) (afterUnlock : StackState)
    (h20 : pkh.size = 20)
    (hPG : env.flags.postGenesis = true)
    (hStrict : env.flags.requireStrictEnc = true)
    (hCS0 : env.codeSepOffset = 0)
    (hAccept : scriptAcceptsBsv enforceCleanStack
      (runBsvConsensusBytesStrict env (p2pkhLock25 pkh) { afterUnlock with altstack := [] }) = true) :
    ∃ (vPk vSig : Value) (pk sig sh : ByteArray) (extraStack : List Value),
      afterUnlock.stack = vPk :: vSig :: extraStack ∧
      asBytesNum? vPk = some pk ∧
      asBytesNum? vSig = some sig ∧
      ANF.Eval.Crypto.hash160 pk = pkh ∧
      checkStrictSigAndPubKeyEnc sig pk = .ok true ∧
      env.computeSighash 0 (sig.get! (sig.size - 1)) = some sh ∧
      env.ecdsaVerify (sig.extract 0 (sig.size - 1)) pk sh = true ∧
      (enforceCleanStack = true → extraStack = []) := by
  have hSplit := splitTopLevelOpReturn_clean_self (p2pkhLock25 pkh) (p2pkhLock25_cleanPrefix_wuc pkh h20)
  have hParse := p2pkhLock25_parseSpanned_wuc pkh h20
  unfold runBsvConsensusBytesStrict at hAccept
  rw [if_pos hPG, hSplit] at hAccept
  dsimp only at hAccept
  rw [hParse] at hAccept
  dsimp only at hAccept
  let env0 : BsvConsensusEnv := { env with halted := false }
  let s0 : StackState := { afterUnlock with altstack := [] }
  have hE0H : env0.halted = false := rfl
  rw [runBsvConsensusSpannedOpsStrictAux_leaf_nonCS env0 .dup 0 1 _ s0 hE0H rfl (fun h => by cases h)] at hAccept
  cases hAfter : afterUnlock with
  | mk stk0 alt0 outs0 props0 pre0 =>
  subst hAfter
  cases hStk0 : stk0 with
  | nil =>
      have hStep0 : stepBsvConsensusNonIfStrict env0 .dup s0 = .error (.unsupported "OP_DUP: empty stack") := by
        simp [s0, hStk0, stepBsvConsensusNonIfStrict, stepNonIf, applyDup]
      rw [hStep0] at hAccept; simp [scriptAcceptsBsv] at hAccept
  | cons vPk rest1 =>
      have hStep1 : stepBsvConsensusNonIfStrict env0 .dup s0 = .ok { s0 with stack := vPk :: vPk :: rest1 } := by
        simp [s0, hStk0, stepBsvConsensusNonIfStrict, stepNonIf, applyDup, StackState.push]
      rw [hStep1] at hAccept; dsimp only at hAccept
      rw [runBsvConsensusSpannedOpsStrictAux_leaf_nonCS env0 (.opcode "OP_HASH160") 1 2 _ _ hE0H rfl
        (fun h => by injection h with hc; exact absurd hc (by decide))] at hAccept
      cases hPkB : asBytesNum? vPk with
      | none =>
          have hStep2Err : ∃ e, stepBsvConsensusNonIfStrict env0 (.opcode "OP_HASH160")
              { s0 with stack := vPk :: vPk :: rest1 } = .error e := by
            unfold stepBsvConsensusNonIfStrict runBsvConsensusOpcodeStrict
            have hNum0 : numericOperandCount "OP_HASH160" = 0 := rfl
            simp only [hNum0, topNumericOperandsMinimal, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
            have hN1 : ("OP_HASH160" == "OP_2MUL" || "OP_HASH160" == "OP_2DIV") = false := by decide
            have hN2 : ("OP_HASH160" == "OP_CHECKSIG") = false := by decide
            have hN3 : ("OP_HASH160" == "OP_CHECKSIGVERIFY") = false := by decide
            have hN4 : ("OP_HASH160" == "OP_CHECKMULTISIG") = false := by decide
            have hN5 : ("OP_HASH160" == "OP_CHECKMULTISIGVERIFY") = false := by decide
            have hN6 : ("OP_HASH160" == "OP_NUM2BIN") = false := by decide
            simp only [hN1, hN2, hN3, hN4, hN5, hN6, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
            simp [runOpcode, liftBytesNumUnary, StackState.pop?, hPkB]
          obtain ⟨e, hE2⟩ := hStep2Err
          rw [hE2] at hAccept; simp [scriptAcceptsBsv] at hAccept
      | some pk =>
          have hStep2Ok : stepBsvConsensusNonIfStrict env0 (.opcode "OP_HASH160")
              { s0 with stack := vPk :: vPk :: rest1 } =
              .ok { s0 with stack := .vBytes (ANF.Eval.Crypto.hash160 pk) :: vPk :: rest1 } := by
            unfold stepBsvConsensusNonIfStrict runBsvConsensusOpcodeStrict
            have hNum0 : numericOperandCount "OP_HASH160" = 0 := rfl
            simp only [hNum0, topNumericOperandsMinimal, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
            have hN1 : ("OP_HASH160" == "OP_2MUL" || "OP_HASH160" == "OP_2DIV") = false := by decide
            have hN2 : ("OP_HASH160" == "OP_CHECKSIG") = false := by decide
            have hN3 : ("OP_HASH160" == "OP_CHECKSIGVERIFY") = false := by decide
            have hN4 : ("OP_HASH160" == "OP_CHECKMULTISIG") = false := by decide
            have hN5 : ("OP_HASH160" == "OP_CHECKMULTISIGVERIFY") = false := by decide
            have hN6 : ("OP_HASH160" == "OP_NUM2BIN") = false := by decide
            simp only [hN1, hN2, hN3, hN4, hN5, hN6, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
            simp [runOpcode, liftBytesNumUnary, StackState.pop?, StackState.push, hPkB]
          rw [hStep2Ok] at hAccept; dsimp only at hAccept
          rw [runBsvConsensusSpannedOpsStrictAux_leaf_nonCS env0 (.push (.bytes pkh)) 2 23 _ _ hE0H rfl (fun h => by cases h)] at hAccept
          have hStep3 : stepBsvConsensusNonIfStrict env0 (.push (.bytes pkh))
              { s0 with stack := .vBytes (ANF.Eval.Crypto.hash160 pk) :: vPk :: rest1 } =
              .ok { s0 with stack := .vBytes pkh :: .vBytes (ANF.Eval.Crypto.hash160 pk) :: vPk :: rest1 } := by
            simp [stepBsvConsensusNonIfStrict, stepNonIf, StackState.push]
          rw [hStep3] at hAccept; dsimp only at hAccept
          rw [runBsvConsensusSpannedOpsStrictAux_leaf_nonCS env0 (.opcode "OP_EQUALVERIFY") 23 24 _ _ hE0H rfl
            (fun h => by injection h with hc; exact absurd hc (by decide))] at hAccept
          have hStep4 : stepBsvConsensusNonIfStrict env0 (.opcode "OP_EQUALVERIFY")
              { s0 with stack := .vBytes pkh :: .vBytes (ANF.Eval.Crypto.hash160 pk) :: vPk :: rest1 } =
              if decide ((ANF.Eval.Crypto.hash160 pk).toList = pkh.toList) then
                .ok { s0 with stack := vPk :: rest1 }
              else .error .assertFailed := by
            unfold stepBsvConsensusNonIfStrict runBsvConsensusOpcodeStrict
            have hNum0 : numericOperandCount "OP_EQUALVERIFY" = 0 := rfl
            simp only [hNum0, topNumericOperandsMinimal, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
            have hN1 : ("OP_EQUALVERIFY" == "OP_2MUL" || "OP_EQUALVERIFY" == "OP_2DIV") = false := by decide
            have hN2 : ("OP_EQUALVERIFY" == "OP_CHECKSIG") = false := by decide
            have hN3 : ("OP_EQUALVERIFY" == "OP_CHECKSIGVERIFY") = false := by decide
            have hN4 : ("OP_EQUALVERIFY" == "OP_CHECKMULTISIG") = false := by decide
            have hN5 : ("OP_EQUALVERIFY" == "OP_CHECKMULTISIGVERIFY") = false := by decide
            have hN6 : ("OP_EQUALVERIFY" == "OP_NUM2BIN") = false := by decide
            simp only [hN1, hN2, hN3, hN4, hN5, hN6, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
            simp [runOpcode, popN, StackState.pop?, asBytes?]
          rw [hStep4] at hAccept
          by_cases hHashEq : decide ((ANF.Eval.Crypto.hash160 pk).toList = pkh.toList) = true
          · rw [if_pos hHashEq] at hAccept; dsimp only at hAccept
            have hHash : ANF.Eval.Crypto.hash160 pk = pkh :=
              byteArray_eq_of_toList_eq_wuc _ _ (of_decide_eq_true hHashEq)
            rw [runBsvConsensusSpannedOpsStrictAux_leaf_nonCS env0 (.opcode "OP_CHECKSIG") 24 25 [] _ hE0H rfl
              (fun h => by injection h with hc; exact absurd hc (by decide))] at hAccept
            cases hRest1 : rest1 with
            | nil =>
                rw [hRest1] at hAccept
                have hErr : stepBsvConsensusNonIfStrict env0 (.opcode "OP_CHECKSIG") { s0 with stack := [vPk] } =
                    .error (.unsupported "OP_CHECKSIG: stack underflow") := by
                  unfold stepBsvConsensusNonIfStrict runBsvConsensusOpcodeStrict
                  have hNum0 : numericOperandCount "OP_CHECKSIG" = 0 := rfl
                  simp [hNum0, topNumericOperandsMinimal]
                rw [hErr] at hAccept; simp [scriptAcceptsBsv] at hAccept
            | cons vSig extraStack =>
                rw [hRest1] at hAccept
                have hStep5 : stepBsvConsensusNonIfStrict env0 (.opcode "OP_CHECKSIG")
                    { s0 with stack := vPk :: vSig :: extraStack } =
                    match asBytesNum? vSig with
                    | some sig =>
                        txBoundCheckSigStrict env.ecdsaVerify env.computeSighash 0 env.flags sig pk extraStack
                          { s0 with stack := vPk :: vSig :: extraStack }
                    | none => .error (.typeError "OP_CHECKSIG expects byte-encodable operands") := by
                  unfold stepBsvConsensusNonIfStrict runBsvConsensusOpcodeStrict
                  have hNum0 : numericOperandCount "OP_CHECKSIG" = 0 := rfl
                  simp only [hNum0, topNumericOperandsMinimal, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
                  have hN1 : ("OP_CHECKSIG" == "OP_2MUL" || "OP_CHECKSIG" == "OP_2DIV") = false := by decide
                  simp only [hN1, Bool.and_false, Bool.false_eq_true, ↓reduceIte, hPkB]
                  cases asBytesNum? vSig with
                  | none => rfl
                  | some sig =>
                      simp only [env0, hStrict, hCS0, ↓reduceIte]
                      rfl
                rw [hStep5] at hAccept
                cases hSigB : asBytesNum? vSig with
                | none => rw [hSigB] at hAccept; simp [scriptAcceptsBsv] at hAccept
                | some sig =>
                    rw [hSigB] at hAccept; dsimp only at hAccept
                    unfold txBoundCheckSigStrict at hAccept
                    cases hEnc : checkStrictSigAndPubKeyEnc sig pk with
                    | error e => rw [hEnc] at hAccept; simp [scriptAcceptsBsv] at hAccept
                    | ok encOk =>
                        rw [hEnc] at hAccept
                        cases encOk with
                        | false =>
                            simp only [runBsvConsensusSpannedOpsStrictAux, StackState.push, scriptAcceptsBsv, asBool?] at hAccept
                            cases enforceCleanStack <;> cases extraStack <;> simp at hAccept
                        | true =>
                            dsimp only at hAccept
                            cases hSH : env.computeSighash 0 (sig.get! (sig.size - 1)) with
                            | none =>
                                simp only [hSH, Bool.false_eq_true, ↓reduceIte] at hAccept
                                by_cases hNF : env.flags.requireNullFail = true
                                · simp only [hNF, ↓reduceIte, scriptAcceptsBsv] at hAccept
                                  cases hAccept
                                · simp only [hNF, runBsvConsensusSpannedOpsStrictAux, StackState.push, scriptAcceptsBsv, asBool?] at hAccept
                                  cases enforceCleanStack <;> cases extraStack <;> simp at hAccept
                            | some sh =>
                                simp only [hSH] at hAccept
                                cases hVfy : env.ecdsaVerify (sig.extract 0 (sig.size - 1)) pk sh with
                                | false =>
                                    simp only [hVfy, Bool.false_eq_true, ↓reduceIte] at hAccept
                                    by_cases hNF : env.flags.requireNullFail = true
                                    · simp only [hNF, ↓reduceIte, scriptAcceptsBsv] at hAccept
                                      cases hAccept
                                    · simp only [hNF, runBsvConsensusSpannedOpsStrictAux, StackState.push, scriptAcceptsBsv, asBool?] at hAccept
                                      cases enforceCleanStack <;> cases extraStack <;> simp at hAccept
                                | true =>
                                    simp only [hVfy, ↓reduceIte, runBsvConsensusSpannedOpsStrictAux, StackState.push] at hAccept
                                    have hCleanImp : enforceCleanStack = true → extraStack = [] := by
                                      intro hCS
                                      rw [hCS] at hAccept
                                      cases extraStack with
                                      | nil => rfl
                                      | cons _ _ => simp [scriptAcceptsBsv] at hAccept
                                    exact ⟨vPk, vSig, pk, sig, sh, extraStack, rfl, hPkB, hSigB, hHash, hEnc, hSH, hVfy, hCleanImp⟩
          · rw [if_neg hHashEq] at hAccept; simp [scriptAcceptsBsv] at hAccept

theorem p2pkh_any_wire_spend_implies_authorized
    (env : BsvConsensusEnv) (enforceCleanStack : Bool)
    (pkh unlockBytes : ByteArray) (afterUnlock : StackState)
    (h20 : pkh.size = 20)
    (hPG : env.flags.postGenesis = true)
    (hStrict : env.flags.requireStrictEnc = true)
    (hCS0 : env.codeSepOffset = 0)
    (_hUnlock : runBsvConsensusBytesStrict env unlockBytes {} = .ok afterUnlock)
    (hAccept : scriptAcceptsBsv enforceCleanStack
      (runBsvConsensusBytesStrict env (p2pkhLock25 pkh) { afterUnlock with altstack := [] }) = true) :
    ∃ (vPk vSig : Value) (pk sig sh : ByteArray) (extraStack : List Value),
      afterUnlock.stack = vPk :: vSig :: extraStack ∧
      asBytesNum? vPk = some pk ∧
      asBytesNum? vSig = some sig ∧
      ANF.Eval.Crypto.hash160 pk = pkh ∧
      checkStrictSigAndPubKeyEnc sig pk = .ok true ∧
      env.computeSighash 0 (sig.get! (sig.size - 1)) = some sh ∧
      env.ecdsaVerify (sig.extract 0 (sig.size - 1)) pk sh = true ∧
      (enforceCleanStack = true → extraStack = []) :=
  p2pkh_lock_accept_implies_authorized env enforceCleanStack pkh afterUnlock h20 hPG hStrict hCS0 hAccept

private theorem checkSigPushOnlyFuel_directPush (fuel : Nat) (bs : ByteArray) (tail : List UInt8)
    (hLo : 2 ≤ bs.size) (hHi : bs.size ≤ 75)
    (hTail : checkSigPushOnlyFuel fuel tail = true) :
    checkSigPushOnlyFuel (fuel + 1) (UInt8.ofNat bs.size :: (bs.toList ++ tail)) = true := by
  have hLen : bs.toList.length = bs.size := by
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]; rfl
  have hN : (UInt8.ofNat bs.size).toNat = bs.size := by
    change bs.size % 256 = bs.size; omega
  have hDrop : (bs.toList ++ tail).drop bs.size = tail := by
    rw [List.drop_append_of_le_length (by omega), List.drop_eq_nil_of_le (by omega), List.nil_append]
  have hNot0 : (bs.size == 0) = false := beq_false_of_ne (by omega)
  have hNotLt : ¬((bs.toList ++ tail).length < bs.size) := by simp [List.length_append, hLen]
  unfold checkSigPushOnlyFuel
  simp only [hN, hNot0, Bool.false_eq_true, ↓reduceIte, hHi, hNotLt, hDrop, hTail]

private theorem cleanPrefix_directPush (bs : ByteArray) (tail : List UInt8)
    (hLo : 2 ≤ bs.size) (hHi : bs.size ≤ 75)
    (hTail : codePrefixCleanForOpReturn tail 0 = true) :
    codePrefixCleanForOpReturn (UInt8.ofNat bs.size :: (bs.toList ++ tail)) 0 = true := by
  have hLen : bs.toList.length = bs.size := by
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]; rfl
  have hN : (UInt8.ofNat bs.size).toNat = bs.size := by
    change bs.size % 256 = bs.size; omega
  have hDrop : (bs.toList ++ tail).drop bs.size = tail := by
    rw [List.drop_append_of_le_length (by omega), List.drop_eq_nil_of_le (by omega), List.nil_append]
  have hDirect : (decide (1 ≤ bs.size) && decide (bs.size ≤ 75)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]; omega
  have hGeLen : (bs.toList ++ tail).length ≥ bs.size := by simp [List.length_append, hLen]
  rw [codePrefixCleanForOpReturn.eq_def]
  simp only [hN, hDirect, ↓reduceIte, hGeLen, hDrop, hTail]

private theorem isNonMinimalPushHead_directPush (bs : ByteArray) (tail : List UInt8)
    (hLo : 2 ≤ bs.size) (hHi : bs.size ≤ 75) :
    isNonMinimalPushHead (UInt8.ofNat bs.size :: (bs.toList ++ tail)) = false := by
  have hN : (UInt8.ofNat bs.size).toNat = bs.size := by
    change bs.size % 256 = bs.size; omega
  have hNe1 : UInt8.ofNat bs.size ≠ 0x01 := by
    intro h; have := congrArg UInt8.toNat h; rw [hN] at this; change bs.size = 1 at this; omega
  have hNe4c : UInt8.ofNat bs.size ≠ 0x4c := by
    intro h; have := congrArg UInt8.toNat h; rw [hN] at this; change bs.size = 76 at this; omega
  have hNe4d : UInt8.ofNat bs.size ≠ 0x4d := by
    intro h; have := congrArg UInt8.toNat h; rw [hN] at this; change bs.size = 77 at this; omega
  have hNe4e : UInt8.ofNat bs.size ≠ 0x4e := by
    intro h; have := congrArg UInt8.toNat h; rw [hN] at this; change bs.size = 78 at this; omega
  unfold isNonMinimalPushHead
  split
  · rename_i b _ hEq; simp only [List.cons.injEq] at hEq; exact absurd hEq.1 hNe1
  · rename_i n _ hEq; simp only [List.cons.injEq] at hEq; exact absurd hEq.1 hNe4c
  · rename_i b0 b1 _ hEq; simp only [List.cons.injEq] at hEq; exact absurd hEq.1 hNe4d
  · rename_i b0 b1 b2 b3 _ hEq; simp only [List.cons.injEq] at hEq; exact absurd hEq.1 hNe4e
  · rfl

private theorem parsePushVal?_directPush (bs : ByteArray) (tail : List UInt8)
    (hLo : 2 ≤ bs.size) (hHi : bs.size ≤ 75) :
    Parse.parsePushVal? (UInt8.ofNat bs.size :: (bs.toList ++ tail)) = some (.ok (.bytes bs, tail)) := by
  have hLen : bs.toList.length = bs.size := by
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]; rfl
  have hN : (UInt8.ofNat bs.size).toNat = bs.size := by
    change bs.size % 256 = bs.size; omega
  have hTake := takeBytes_append_wuc bs.size bs.toList tail hLen
  have hNot0 : ¬(bs.size = 0) := by omega
  have hNot4f : ¬(bs.size = 0x4f) := by omega
  have hNotSmall : ¬(0x51 ≤ bs.size ∧ bs.size ≤ 0x60) := by omega
  have hBA : ByteArray.mk bs.toList.toArray = bs := by
    apply ByteArray.ext
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  unfold Parse.parsePushVal?
  simp only [hN, hNot0, hNot4f, hNotSmall, ↓reduceIte,
    show 1 ≤ bs.size ∧ bs.size ≤ 75 from ⟨by omega, hHi⟩, and_self, hTake, Bind.bind, Except.bind]
  have hDec : Parse.decodeLiteralPush bs.toList = .bytes bs := by
    cases hList : bs.toList with
    | nil => rw [hList] at hLen; simp at hLen; omega
    | cons b0 r0 =>
        cases r0 with
        | nil => rw [hList] at hLen; simp at hLen; omega
        | cons b1 r1 =>
            have hBA2 : ByteArray.mk (b0 :: b1 :: r1).toArray = bs := by rw [← hList, hBA]
            simp [Parse.decodeLiteralPush, hBA2]
  rw [hDec]

/-- **Wave 108 Forward Wire Spendability Theorem (Audit F3):**
For ANY 20-byte `pkh`, ANY compressed/uncompressed pubkey `pk` (`2 ≤ pk.size ≤ 75`), ANY strict DER
signature + sighash byte `sig` (`2 ≤ sig.size ≤ 75`), and ANY `env` (`postGenesis = true`,
`requireStrictEnc = true`, `codeSepOffset = 0`), serializing `unlockBytes := emitDirectPush sig ++ emitDirectPush pk`
satisfies:
1. `checkSigPushOnlyBytes unlockBytes = true` (`SIGPUSHONLY`),
2. `runBsvConsensusBytesStrict env unlockBytes {} = .ok { stack := [.vBytes pk, .vBytes sig], altstack := [] }`, AND
3. `scriptAcceptsBsv enforceCleanStack (runBsvConsensusBytesStrict env (p2pkhLock25 pkh) { stack := [.vBytes pk, .vBytes sig], altstack := [] }) = true`
   under BOTH `enforceCleanStack = true` (strict v1) AND `enforceCleanStack = false` (Chronicle v2)! -/
theorem p2pkh_wire_spend_accepts_of_authorized_sig
    (env : BsvConsensusEnv) (enforceCleanStack : Bool)
    (pkh pk sig sh : ByteArray)
    (h20 : pkh.size = 20)
    (hSigLo : 2 ≤ sig.size) (hSigHi : sig.size ≤ 75)
    (hPkLo : 2 ≤ pk.size) (hPkHi : pk.size ≤ 75)
    (hPG : env.flags.postGenesis = true)
    (hStrict : env.flags.requireStrictEnc = true)
    (hCS0 : env.codeSepOffset = 0)
    (hHash : ANF.Eval.Crypto.hash160 pk = pkh)
    (hEnc : checkStrictSigAndPubKeyEnc sig pk = .ok true)
    (hSH : env.computeSighash 0 (sig.get! (sig.size - 1)) = some sh)
    (hVfy : env.ecdsaVerify (sig.extract 0 (sig.size - 1)) pk sh = true) :
    let unlockBytes := emitDirectPush sig ++ emitDirectPush pk
    checkSigPushOnlyBytes unlockBytes = true ∧
    runBsvConsensusBytesStrict env unlockBytes {} =
      .ok { stack := [.vBytes pk, .vBytes sig], altstack := [] } ∧
    scriptAcceptsBsv enforceCleanStack
      (runBsvConsensusBytesStrict env (p2pkhLock25 pkh) { stack := [.vBytes pk, .vBytes sig], altstack := [] }) = true := by
  have hUnlockList : (emitDirectPush sig ++ emitDirectPush pk).toList =
      UInt8.ofNat sig.size :: (sig.toList ++ (UInt8.ofNat pk.size :: (pk.toList ++ []))) := by
    unfold emitDirectPush
    rw [RunarVerification.Script.Parse.ByteArray.toList_append,
        RunarVerification.Script.Parse.ByteArray.toList_append,
        RunarVerification.Script.Parse.ByteArray.toList_append]
    simp [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  have hSL : sig.toList.length = sig.size := by
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]; rfl
  have hPL : pk.toList.length = pk.size := by
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]; rfl
  have hPushOnly : checkSigPushOnlyBytes (emitDirectPush sig ++ emitDirectPush pk) = true := by
    unfold checkSigPushOnlyBytes checkSigPushOnlyList
    rw [hUnlockList]
    have hLenU : (UInt8.ofNat sig.size :: (sig.toList ++ UInt8.ofNat pk.size :: (pk.toList ++ []))).length + 1 =
        (sig.size + pk.size + 1) + 2 := by
      simp [List.length_append, hSL, hPL]; omega
    rw [hLenU]
    exact checkSigPushOnlyFuel_directPush (sig.size + pk.size + 2) sig _ hSigLo hSigHi
      (checkSigPushOnlyFuel_directPush (sig.size + pk.size + 1) pk [] hPkLo hPkHi rfl)
  have hUnlockClean : codePrefixCleanForOpReturn (emitDirectPush sig ++ emitDirectPush pk).toList 0 = true := by
    rw [hUnlockList]
    exact cleanPrefix_directPush sig _ hSigLo hSigHi
      (cleanPrefix_directPush pk [] hPkLo hPkHi (by simp [codePrefixCleanForOpReturn]))
  have hUnlockSplit := splitTopLevelOpReturn_clean_self _ hUnlockClean
  have hPkNotRP : UInt8.ofNat pk.size ≠ 0x7a ∧ UInt8.ofNat pk.size ≠ 0x79 := by
    have hN : (UInt8.ofNat pk.size).toNat = pk.size := by change pk.size % 256 = pk.size; omega
    constructor
    · intro h; have := congrArg UInt8.toNat h; rw [hN] at this; change pk.size = 122 at this; omega
    · intro h; have := congrArg UInt8.toNat h; rw [hN] at this; change pk.size = 121 at this; omega
  have hUnlockParse : parseScriptWithOffsets (emitDirectPush sig ++ emitDirectPush pk) =
      .ok [.leaf (.push (.bytes sig)) 0 (1 + sig.size) false false,
           .leaf (.push (.bytes pk)) (1 + sig.size) (1 + sig.size + (pk.size + 1)) false false] := by
    unfold parseScriptWithOffsets parseOpsSpanned
    rw [hUnlockList]
    have hTot : (UInt8.ofNat sig.size :: (sig.toList ++ (UInt8.ofNat pk.size :: (pk.toList ++ [])))).length =
        (sig.size + pk.size) + 2 := by
      simp [List.length_append, hSL, hPL]; omega
    rw [hTot]
    have hP1 := parsePushVal?_directPush sig (UInt8.ofNat pk.size :: (pk.toList ++ [])) hSigLo hSigHi
    have hNM1 := isNonMinimalPushHead_directPush sig (UInt8.ofNat pk.size :: (pk.toList ++ [])) hSigLo hSigHi
    have hP2 := parsePushVal?_directPush pk [] hPkLo hPkHi
    have hNM2 := isNonMinimalPushHead_directPush pk [] hPkLo hPkHi
    have hStep1' : parseStackOpSpannedFuel (sig.size + pk.size + 2) 0
        (UInt8.ofNat sig.size :: (sig.toList ++ (UInt8.ofNat pk.size :: (pk.toList ++ [])))) =
        .ok (.leaf (.push (.bytes sig)) 0 (1 + sig.size) false false,
             1 + sig.size, UInt8.ofNat pk.size :: (pk.toList ++ [])) := by
      rw [parseStackOpSpannedFuel.eq_def]
      simp only [hP1, hNM1]
      split
      · rename_i hEq; exact absurd (by injection hEq) hPkNotRP.1
      · rename_i hEq; exact absurd (by injection hEq) hPkNotRP.2
      · rename_i hEq; exact absurd (by injection hEq) hPkNotRP.1
      · rename_i hEq; exact absurd (by injection hEq) hPkNotRP.2
      · have hLenDiff : 0 + ((UInt8.ofNat sig.size :: (sig.toList ++ (UInt8.ofNat pk.size :: (pk.toList ++ [])))).length -
            (UInt8.ofNat pk.size :: (pk.toList ++ [])).length) = 1 + sig.size := by
          simp only [List.length_cons, List.length_append, List.length_nil, hSL, hPL]; omega
        rw [hLenDiff]
    have hStep2' : parseStackOpSpannedFuel (sig.size + pk.size + 1) (1 + sig.size)
        (UInt8.ofNat pk.size :: (pk.toList ++ [])) =
        .ok (.leaf (.push (.bytes pk)) (1 + sig.size) (1 + sig.size + (pk.size + 1)) false false,
             1 + sig.size + (pk.size + 1), []) := by
      rw [parseStackOpSpannedFuel.eq_def]
      simp only [hP2, hNM2, List.length_append, List.length_cons, List.length_nil, hPL, Nat.sub_zero, Nat.add_zero]
    simp only [parseOpsSpannedFuel, Bool.false_eq_true, false_and, ↓reduceIte, hStep1', hStep2']
  have hRunUnlock : runBsvConsensusBytesStrict env (emitDirectPush sig ++ emitDirectPush pk) {} =
      .ok { stack := [.vBytes pk, .vBytes sig], altstack := [] } := by
    unfold runBsvConsensusBytesStrict
    rw [if_pos hPG, hUnlockSplit]; dsimp only; rw [hUnlockParse]
    simp [runBsvConsensusSpannedOpsStrictAux, isOpReturnOp, stepBsvConsensusNonIfStrict, stepNonIf, StackState.push]
  have hRunLock :
      scriptAcceptsBsv enforceCleanStack
        (runBsvConsensusBytesStrict env (p2pkhLock25 pkh)
          { stack := [.vBytes pk, .vBytes sig], altstack := [] }) = true := by
    have hSplit := splitTopLevelOpReturn_clean_self (p2pkhLock25 pkh) (p2pkhLock25_cleanPrefix_wuc pkh h20)
    have hParse := p2pkhLock25_parseSpanned_wuc pkh h20
    unfold runBsvConsensusBytesStrict
    rw [if_pos hPG, hSplit]; dsimp only; rw [hParse]
    dsimp only
    let env0 : BsvConsensusEnv := { env with halted := false }
    have hE0H : env0.halted = false := rfl
    rw [runBsvConsensusSpannedOpsStrictAux_leaf_nonCS env0 .dup 0 1 _ _ hE0H rfl (fun h => by cases h)]
    have hS1 : stepBsvConsensusNonIfStrict env0 .dup { stack := [.vBytes pk, .vBytes sig], altstack := [] } =
        .ok { stack := [.vBytes pk, .vBytes pk, .vBytes sig], altstack := [] } := rfl
    rw [hS1]; dsimp only
    rw [runBsvConsensusSpannedOpsStrictAux_leaf_nonCS env0 (.opcode "OP_HASH160") 1 2 _ _ hE0H rfl
      (fun h => by injection h with hc; exact absurd hc (by decide))]
    have hS2 : stepBsvConsensusNonIfStrict env0 (.opcode "OP_HASH160")
        { stack := [.vBytes pk, .vBytes pk, .vBytes sig], altstack := [] } =
        .ok { stack := [.vBytes pkh, .vBytes pk, .vBytes sig], altstack := [] } := by
      unfold stepBsvConsensusNonIfStrict runBsvConsensusOpcodeStrict
      have hNum0 : numericOperandCount "OP_HASH160" = 0 := rfl
      simp only [hNum0, topNumericOperandsMinimal, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
      have hN1 : ("OP_HASH160" == "OP_2MUL" || "OP_HASH160" == "OP_2DIV") = false := by decide
      have hN2 : ("OP_HASH160" == "OP_CHECKSIG") = false := by decide
      have hN3 : ("OP_HASH160" == "OP_CHECKSIGVERIFY") = false := by decide
      have hN4 : ("OP_HASH160" == "OP_CHECKMULTISIG") = false := by decide
      have hN5 : ("OP_HASH160" == "OP_CHECKMULTISIGVERIFY") = false := by decide
      have hN6 : ("OP_HASH160" == "OP_NUM2BIN") = false := by decide
      simp only [hN1, hN2, hN3, hN4, hN5, hN6, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
      simp [runOpcode, liftBytesNumUnary, StackState.pop?, StackState.push, asBytesNum?, asBytes?, hHash]
    rw [hS2]; dsimp only
    rw [runBsvConsensusSpannedOpsStrictAux_leaf_nonCS env0 (.push (.bytes pkh)) 2 23 _ _ hE0H rfl (fun h => by cases h)]
    have hS3 : stepBsvConsensusNonIfStrict env0 (.push (.bytes pkh))
        { stack := [.vBytes pkh, .vBytes pk, .vBytes sig], altstack := [] } =
        .ok { stack := [.vBytes pkh, .vBytes pkh, .vBytes pk, .vBytes sig], altstack := [] } := rfl
    rw [hS3]; dsimp only
    rw [runBsvConsensusSpannedOpsStrictAux_leaf_nonCS env0 (.opcode "OP_EQUALVERIFY") 23 24 _ _ hE0H rfl
      (fun h => by injection h with hc; exact absurd hc (by decide))]
    have hS4 : stepBsvConsensusNonIfStrict env0 (.opcode "OP_EQUALVERIFY")
        { stack := [.vBytes pkh, .vBytes pkh, .vBytes pk, .vBytes sig], altstack := [] } =
        .ok { stack := [.vBytes pk, .vBytes sig], altstack := [] } := by
      unfold stepBsvConsensusNonIfStrict runBsvConsensusOpcodeStrict
      have hNum0 : numericOperandCount "OP_EQUALVERIFY" = 0 := rfl
      simp only [hNum0, topNumericOperandsMinimal, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
      have hN1 : ("OP_EQUALVERIFY" == "OP_2MUL" || "OP_EQUALVERIFY" == "OP_2DIV") = false := by decide
      have hN2 : ("OP_EQUALVERIFY" == "OP_CHECKSIG") = false := by decide
      have hN3 : ("OP_EQUALVERIFY" == "OP_CHECKSIGVERIFY") = false := by decide
      have hN4 : ("OP_EQUALVERIFY" == "OP_CHECKMULTISIG") = false := by decide
      have hN5 : ("OP_EQUALVERIFY" == "OP_CHECKMULTISIGVERIFY") = false := by decide
      have hN6 : ("OP_EQUALVERIFY" == "OP_NUM2BIN") = false := by decide
      simp only [hN1, hN2, hN3, hN4, hN5, hN6, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
      simp [runOpcode, popN, StackState.pop?, asBytes?]
    rw [hS4]; dsimp only
    rw [runBsvConsensusSpannedOpsStrictAux_leaf_nonCS env0 (.opcode "OP_CHECKSIG") 24 25 [] _ hE0H rfl
      (fun h => by injection h with hc; exact absurd hc (by decide))]
    have hS5 : stepBsvConsensusNonIfStrict env0 (.opcode "OP_CHECKSIG")
        { stack := [.vBytes pk, .vBytes sig], altstack := [] } =
        .ok { stack := [.vBool true], altstack := [] } := by
      unfold stepBsvConsensusNonIfStrict runBsvConsensusOpcodeStrict
      have hNum0 : numericOperandCount "OP_CHECKSIG" = 0 := rfl
      simp only [hNum0, topNumericOperandsMinimal, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
      have hN1 : ("OP_CHECKSIG" == "OP_2MUL" || "OP_CHECKSIG" == "OP_2DIV") = false := by decide
      simp only [hN1, Bool.and_false, Bool.false_eq_true, ↓reduceIte, asBytesNum?, asBytes?, env0, hStrict, hCS0]
      unfold txBoundCheckSigStrict
      simp [hEnc, hSH, hVfy, StackState.push]
    rw [hS5]; dsimp only
    simp only [runBsvConsensusSpannedOpsStrictAux, scriptAcceptsBsv, asBool?]
    cases enforceCleanStack <;> rfl
  exact ⟨hPushOnly, hRunUnlock, hRunLock⟩

/-! ## Part 3b (Wave 111B, Audit F3): Compiled `P2PKH` ANF Program → `compileSafe` / `compileHexSafe`
→ Concrete `bsvConsensusEnvOfSpendingTx` / `bsvConsensusEnvOfUnlockScript` Forward & Converse,
and General `compileHexSafe` → `runBsvConsensusBytesStrict` Transfer -/

/-- Exact `P2PKH` public `unlock(sig: Sig, pubKey: PubKey)` ANF method matching
`conformance/tests/basic-p2pkh/expected-ir.json`. -/
def compiledP2pkhUnlockMethod : ANFMethod := {
  name := "unlock"
  params := [{ name := "sig", type := .sig }, { name := "pubKey", type := .pubKey }]
  isPublic := true
  body :=
    [ .mk "t0" (.loadParam "pubKey")
    , .mk "t1" (.call "hash160" ["t0"])
    , .mk "t2" (.loadProp "pubKeyHash")
    , .mk "t3" (.binOp "===" "t1" "t2" (some "bytes"))
    , .mk "t4" (.assert "t3")
    , .mk "t5" (.loadParam "sig")
    , .mk "t6" (.loadParam "pubKey")
    , .mk "t7" (.call "checkSig" ["t5", "t6"])
    , .mk "t8" (.assert "t7") ]
}

/-- Unbound `P2PKH` template matching `conformance/tests/basic-p2pkh/expected-ir.json`. -/
def compiledP2pkhTemplate : ANFProgram := {
  contractName := "P2PKH"
  properties := [{ name := "pubKeyHash", type := .addr, readonly := true, initialValue := none }]
  methods :=
    [ { name := "constructor"
        params := [{ name := "pubKeyHash", type := .addr }]
        isPublic := false
        body :=
          [ .mk "t0" (.loadProp "pubKeyHash")
          , .mk "t1" (.call "super" ["t0"])
          , .mk "t2" (.loadProp "pubKeyHash")
          , .mk "t3" (.updateProp "pubKeyHash" "t2") ] }
    , compiledP2pkhUnlockMethod ]
}

/-- Bound `P2PKH` ANF program with `pubKeyHash` instantiated to `pkh : ByteArray`. -/
def compiledP2pkhProgram (pkh : ByteArray) : ANFProgram :=
  bindReadonlyCtorProgram compiledP2pkhTemplate (fun _ => .bytes pkh)

/-- **Wave 111B Compiler Exactness (`compileSafe_compiledP2pkh_eq_p2pkhLock25`, Audit F3):**
For **EVERY** 20-byte `pkh : ByteArray`, compiling `compiledP2pkhProgram pkh` through the real
executable compiler (`Pipeline.compileSafe`) produces **EXACTLY** the 25-byte mainnet P2PKH
locking script `p2pkhLock25 pkh` (`76 a9 14 <20B pkh> 88 ac`)! -/
theorem compileSafe_compiledP2pkh_eq_p2pkhLock25 (pkh : ByteArray) (h20 : pkh.size = 20) :
    Pipeline.compileSafe (compiledP2pkhProgram pkh) = .ok (p2pkhLock25 pkh) := by
  have hLowOps : (Lower.lowerMethod compiledP2pkhTemplate.methods
      (bindReadonlyCtorProps compiledP2pkhTemplate.properties (fun _ => .bytes pkh))
      compiledP2pkhUnlockMethod).ops =
      [.dup, .opcode "OP_HASH160", .push (.bytes pkh),
       .swap, .swap, .opcode "OP_EQUAL", .opcode "OP_VERIFY",
       .swap, .swap, .swap, .swap, .opcode "OP_CHECKSIG"] := by
    have hProps : bindReadonlyCtorProps compiledP2pkhTemplate.properties (fun _ => .bytes pkh) =
        [{ name := "pubKeyHash", type := .addr, readonly := true, initialValue := some (.bytes pkh) }] := rfl
    rw [hProps]
    let ps : List ANFProperty :=
      [{ name := "pubKeyHash", type := .addr, readonly := true, initialValue := some (.bytes pkh) }]
    let lu : List (String × Nat) :=
      [("t7", 8), ("t6", 7), ("t5", 7), ("pubKey", 6), ("sig", 5), ("t3", 4), ("t2", 3), ("t1", 3), ("t0", 1)]
    let tll : List String := ["t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8"]
    have h1 : Lower.bindingsUseDeserializeState compiledP2pkhUnlockMethod.body = false := by
      simp only [compiledP2pkhUnlockMethod, Lower.bindingsUseDeserializeState]; rfl
    have h2 : Lower.bindingsUseCheckPreimage compiledP2pkhUnlockMethod.body = false := by
      simp only [compiledP2pkhUnlockMethod, Lower.bindingsUseCheckPreimage]; rfl
    have h3 : Lower.bindingsUseCodePart compiledP2pkhUnlockMethod.body = false := by
      simp only [compiledP2pkhUnlockMethod, Lower.bindingsUseCodePart]; rfl
    have h4 : Lower.bindingsReadVarLenState compiledP2pkhTemplate.methods (Lower.varLenPropNames ps)
        compiledP2pkhTemplate.methods.length compiledP2pkhUnlockMethod.body = false := by
      simp only [compiledP2pkhTemplate, compiledP2pkhUnlockMethod, ps,
        Lower.varLenPropNames, Lower.bindingsReadVarLenState]; rfl
    have h5 : Lower.collectConstInts compiledP2pkhUnlockMethod.body = [] := by
      simp only [compiledP2pkhUnlockMethod, Lower.collectConstInts]; rfl
    have h6 : Lower.collectRawSlots compiledP2pkhUnlockMethod.body = [] := by
      simp only [compiledP2pkhUnlockMethod, Lower.collectRawSlots, Lower.collectRawSlotsGo]; rfl
    have h7 : Lower.arrayElemsOf compiledP2pkhUnlockMethod.body = [] := by
      simp [compiledP2pkhUnlockMethod, Lower.arrayElemsOf]
    have h9 : Lower.computeLastUses compiledP2pkhUnlockMethod.body = lu := by
      simp only [compiledP2pkhUnlockMethod, lu, Lower.computeLastUses,
        Lower.computeLastUses.go, Lower.collectRefs]; rfl
    have h10 : Lower.extendLastUsesForHelpers compiledP2pkhTemplate.methods ps
        compiledP2pkhUnlockMethod.body (Lower.computeLastUses compiledP2pkhUnlockMethod.body) = lu := by
      rw [h9]
      simp only [compiledP2pkhTemplate, compiledP2pkhUnlockMethod, ps, lu,
        Lower.extendLastUsesForHelpers, Lower.extendLastUsesForHelpers.go]; rfl
    have step1 : ∀ (i : Nat) (sm : Lower.StackMap) (bn : String) (v : ANFValue) (rest : List ANFBinding)
        (ops1 : List StackOp) (sm1 : Lower.StackMap),
        Lower.valueHasGetStateScript v = false →
        Lower.lowerValueP compiledP2pkhTemplate.methods ps Lower.defaultInlineBudget i lu [] tll [] sm bn v [] false [] [] =
          (ops1, sm1, tll) →
        Lower.lowerBindingsP compiledP2pkhTemplate.methods ps Lower.defaultInlineBudget i lu [] tll [] sm
          (ANFBinding.mk bn v :: rest) [] false [] =
          let (ops2, sm2) := Lower.lowerBindingsP compiledP2pkhTemplate.methods ps Lower.defaultInlineBudget
            (i + 1) lu [] tll [] sm1 rest [] false []
          (ops1 ++ ops2, sm2) := by
      intro i sm bn v rest ops1 sm1 hgs hv
      rw [Lower.lowerBindingsP]
      simp only [hgs, Bool.false_eq_true, ite_false]
      rw [hv]
    have hNotExtHash : ("hash160" : String).startsWith "extract" = false := by decide +kernel
    have hNotExtSig : ("checkSig" : String).startsWith "extract" = false := by decide +kernel
    have v0 : Lower.lowerValueP compiledP2pkhTemplate.methods ps Lower.defaultInlineBudget 0 lu [] tll []
        [some "pubKey", some "sig"] "t0" (.loadParam "pubKey") [] false [] [] =
        ([.dup], [some "t0", some "pubKey", some "sig"], tll) := by unfold Lower.lowerValueP; rfl
    have v1 : Lower.lowerValueP compiledP2pkhTemplate.methods ps Lower.defaultInlineBudget 1 lu [] tll []
        [some "t0", some "pubKey", some "sig"] "t1" (.call "hash160" ["t0"]) [] false [] [] =
        ([.opcode "OP_HASH160"], [some "t1", some "pubKey", some "sig"], tll) := by
      unfold Lower.lowerValueP; simp only [Lower.isExtractor, hNotExtHash]; simp; exact ⟨rfl, rfl⟩
    have v2 : Lower.lowerValueP compiledP2pkhTemplate.methods ps Lower.defaultInlineBudget 2 lu [] tll []
        [some "t1", some "pubKey", some "sig"] "t2" (.loadProp "pubKeyHash") [] false [] [] =
        ([.push (.bytes pkh)], [some "t2", some "t1", some "pubKey", some "sig"], tll) := by
      unfold Lower.lowerValueP; rfl
    have v3 : Lower.lowerValueP compiledP2pkhTemplate.methods ps Lower.defaultInlineBudget 3 lu [] tll []
        [some "t2", some "t1", some "pubKey", some "sig"] "t3" (.binOp "===" "t1" "t2" (some "bytes")) [] false [] [] =
        ([.swap, .swap, .opcode "OP_EQUAL"], [some "t3", some "pubKey", some "sig"], tll) := by
      unfold Lower.lowerValueP; rfl
    have v4 : Lower.lowerValueP compiledP2pkhTemplate.methods ps Lower.defaultInlineBudget 4 lu [] tll []
        [some "t3", some "pubKey", some "sig"] "t4" (.assert "t3") [] false [] [] =
        ([.opcode "OP_VERIFY"], [some "pubKey", some "sig"], tll) := by unfold Lower.lowerValueP; rfl
    have v5 : Lower.lowerValueP compiledP2pkhTemplate.methods ps Lower.defaultInlineBudget 5 lu [] tll []
        [some "pubKey", some "sig"] "t5" (.loadParam "sig") [] false [] [] =
        ([.swap], [some "t5", some "pubKey"], tll) := by unfold Lower.lowerValueP; rfl
    have v6 : Lower.lowerValueP compiledP2pkhTemplate.methods ps Lower.defaultInlineBudget 6 lu [] tll []
        [some "t5", some "pubKey"] "t6" (.loadParam "pubKey") [] false [] [] =
        ([.swap], [some "t6", some "t5"], tll) := by unfold Lower.lowerValueP; rfl
    have v7 : Lower.lowerValueP compiledP2pkhTemplate.methods ps Lower.defaultInlineBudget 7 lu [] tll []
        [some "t6", some "t5"] "t7" (.call "checkSig" ["t5", "t6"]) [] false [] [] =
        ([.swap, .swap, .opcode "OP_CHECKSIG"], [some "t7"], tll) := by
      unfold Lower.lowerValueP; simp only [Lower.isExtractor, hNotExtSig]; simp; exact ⟨rfl, rfl⟩
    have v8 : Lower.lowerValueP compiledP2pkhTemplate.methods ps Lower.defaultInlineBudget 8 lu [] tll []
        [some "t7"] "t8" (.assert "t7") [] false [] [] =
        ([.opcode "OP_VERIFY"], [], tll) := by unfold Lower.lowerValueP; rfl
    have hStep : Lower.lowerBindingsP compiledP2pkhTemplate.methods ps Lower.defaultInlineBudget 0 lu [] tll []
        [some "pubKey", some "sig"] compiledP2pkhUnlockMethod.body [] false [] =
        ([.dup, .opcode "OP_HASH160", .push (.bytes pkh),
          .swap, .swap, .opcode "OP_EQUAL", .opcode "OP_VERIFY",
          .swap, .swap, .swap, .swap, .opcode "OP_CHECKSIG", .opcode "OP_VERIFY"],
         []) := by
      dsimp only [compiledP2pkhUnlockMethod]
      rw [step1 _ _ _ _ _ _ _ rfl v0]
      rw [step1 _ _ _ _ _ _ _ rfl v1]
      rw [step1 _ _ _ _ _ _ _ rfl v2]
      rw [step1 _ _ _ _ _ _ _ rfl v3]
      rw [step1 _ _ _ _ _ _ _ rfl v4]
      rw [step1 _ _ _ _ _ _ _ rfl v5]
      rw [step1 _ _ _ _ _ _ _ rfl v6]
      rw [step1 _ _ _ _ _ _ _ rfl v7]
      rw [step1 _ _ _ _ _ _ _ rfl v8]
      rw [Lower.lowerBindingsP]
      rfl
    unfold Lower.lowerMethod Lower.lowerMethodCore Lower.shadowRenameMethod
    dsimp only
    rw [h1]
    simp only [Bool.false_and, Bool.false_eq_true, ite_false]
    rw [h2, h3, h4, h5, h6, h7, h10]
    have hEndA : Lower.bodyEndsInAssert compiledP2pkhUnlockMethod.body = true := rfl
    have hEndI : Lower.bodyEndsInIf compiledP2pkhUnlockMethod.body = false := rfl
    have hTll : List.map (fun b => b.name) compiledP2pkhUnlockMethod.body = tll := rfl
    have hInit : (List.map (fun x => some x.name) compiledP2pkhUnlockMethod.params).reverse =
        [some "pubKey", some "sig"] := rfl
    rw [hEndA, hEndI, hTll, hInit]
    simp only [Bool.and_false, Bool.false_or, Bool.false_eq_true, ite_false]
    change (let (rawOps, finalSm) := Lower.lowerBindingsP compiledP2pkhTemplate.methods ps
              Lower.defaultInlineBudget 0 lu [] tll [] [some "pubKey", some "sig"]
              compiledP2pkhUnlockMethod.body [] false []
            let endsInOpVerify := match rawOps.getLast? with | some (StackOp.opcode "OP_VERIFY") => true | _ => false
            let opsAfterAssert := if (true && endsInOpVerify) = true then rawOps.dropLast else rawOps
            let droppedTerminalVerify := true && endsInOpVerify
            let depthAfterBody := finalSm.length + if droppedTerminalVerify = true then 1 else 0
            let nipCount := if (true && decide (depthAfterBody > 1)) = true then depthAfterBody - 1 else 0
            opsAfterAssert ++ List.replicate nipCount StackOp.nip) = _
    rw [hStep]
    rfl
  have hLowName : (Lower.lowerMethod compiledP2pkhTemplate.methods
      (bindReadonlyCtorProps compiledP2pkhTemplate.properties (fun _ => .bytes pkh))
      compiledP2pkhUnlockMethod).name = "unlock" :=
    Lower.lowerMethod_name _ _ _
  have hPeepOps : Pipeline.peepholeMethodOps
      [.dup, .opcode "OP_HASH160", .push (.bytes pkh),
       .swap, .swap, .opcode "OP_EQUAL", .opcode "OP_VERIFY",
       .swap, .swap, .swap, .swap, .opcode "OP_CHECKSIG"] =
      [.dup, .opcode "OP_HASH160", .push (.bytes pkh),
       .opcode "OP_EQUALVERIFY", .opcode "OP_CHECKSIG"] := by
    unfold Pipeline.peepholeMethodOps
    have hp1 : Peephole.peepholePassAll
        [.dup, .opcode "OP_HASH160", .push (.bytes pkh),
         .swap, .swap, .opcode "OP_EQUAL", .opcode "OP_VERIFY",
         .swap, .swap, .swap, .swap, .opcode "OP_CHECKSIG"] =
        [.dup, .opcode "OP_HASH160", .push (.bytes pkh),
         .opcode "OP_EQUALVERIFY", .opcode "OP_CHECKSIG"] := by
      simp [Peephole.peepholePassAll, Peephole.peepholePassAllFlat, Peephole.passAllInner15_def,
        Peephole.passStage1_def, Peephole.passStage2_def, Peephole.passStage3_def, Peephole.passStage4_def,
        Peephole.preprocessIfOps, Peephole.preprocessOpListReversedAux, Peephole.preprocessOp,
        Peephole.applyDropAfterPush, Peephole.applyDupDrop, Peephole.applyDoubleSwap,
        Peephole.applyPushPushAdd, Peephole.applyPushPushSub, Peephole.applyPushPushMul,
        Peephole.applyOneAdd, Peephole.applyOneSub, Peephole.applyGuardedDoubleNot,
        Peephole.applyGuardedDoubleNotAux, Peephole.applyDoubleOver, Peephole.applyDoubleDrop,
        Peephole.applyDoubleSha256, Peephole.applyCheckMultiSigVerifyFuse, Peephole.applyZeroNumEqual,
        Peephole.applyNumEqualVerifyFuse, Peephole.applyCheckSigVerifyFuse, Peephole.applyEqualVerifyFuse]
    rw [hp1]
    have hp2 : Peephole.peepholePostFold
        [.dup, .opcode "OP_HASH160", .push (.bytes pkh),
         .opcode "OP_EQUALVERIFY", .opcode "OP_CHECKSIG"] =
        [.dup, .opcode "OP_HASH160", .push (.bytes pkh),
         .opcode "OP_EQUALVERIFY", .opcode "OP_CHECKSIG"] := by
      simp [Peephole.peepholePostFold, Peephole.postFoldList, Peephole.postFoldOp,
        Peephole.applyPushOneAdd, Peephole.applyPushOneSub]
    rw [hp2]
    have hp3 : Peephole.peepholeChainFold
        [.dup, .opcode "OP_HASH160", .push (.bytes pkh),
         .opcode "OP_EQUALVERIFY", .opcode "OP_CHECKSIG"] =
        [.dup, .opcode "OP_HASH160", .push (.bytes pkh),
         .opcode "OP_EQUALVERIFY", .opcode "OP_CHECKSIG"] := by
      simp [Peephole.peepholeChainFold, Peephole.chainFoldFixpointFlat, Peephole.chainFoldListTRgo,
        Peephole.chainFoldOp, Peephole.applyPushAddPushAdd, Peephole.applyPushAddPushSub]
    rw [hp3]
    simp [Peephole.peepholeRollPickFold, Peephole.rollPickFixpointFlat, Peephole.rollPickListTRgo,
      Peephole.rollPickOp, Peephole.applyRollPickFold, Peephole.rollPickRewriteOne,
      Peephole.applyRot3Elim]
  have hEncPkh : Script.Emit.encodePushVal (.bytes pkh) = ByteArray.mk #[0x14] ++ pkh := by
    unfold Script.Emit.encodePushVal Script.Emit.encodePushBytes Script.Emit.encodePushData
    simp only [h20]
    rfl
  have hEmit : Script.Emit.emitFast
      { contractName := "P2PKH"
        methods := [{ name := "unlock"
                      ops := [.dup, .opcode "OP_HASH160", .push (.bytes pkh),
                              .opcode "OP_EQUALVERIFY", .opcode "OP_CHECKSIG"]
                      maxStackDepth := (Lower.lowerMethod compiledP2pkhTemplate.methods
                        (bindReadonlyCtorProps compiledP2pkhTemplate.properties (fun _ => .bytes pkh))
                        compiledP2pkhUnlockMethod).maxStackDepth
                      needsCodeSeparator := (Lower.lowerMethod compiledP2pkhTemplate.methods
                        (bindReadonlyCtorProps compiledP2pkhTemplate.properties (fun _ => .bytes pkh))
                        compiledP2pkhUnlockMethod).needsCodeSeparator }] } = p2pkhLock25 pkh := by
    rw [← RunarVerification.Script.Emit.emit_eq_emitFast]
    have hOps : Emit.emitOps
        [.dup, .opcode "OP_HASH160", .push (.bytes pkh),
         .opcode "OP_EQUALVERIFY", .opcode "OP_CHECKSIG"] = p2pkhLock25 pkh := by
      rw [Emit.emitOps, Emit.emitOps, Emit.emitOps, Emit.emitOps, Emit.emitOps, Emit.emitOps]
      simp only [Emit.emitStackOp, hEncPkh, opcodeByName?]
      apply byteArray_eq_of_toList_eq_wuc
      rw [p2pkhLock25_toList_wuc]
      simp [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
    simpa [Emit.emit, Emit.publicMethodsOf, Emit.isPublicStackMethod, Emit.emitMethod] using hOps
  unfold Pipeline.compileSafe Pipeline.peepholeProgram Lower.lower compiledP2pkhProgram bindReadonlyCtorProgram
  simp only [compiledP2pkhTemplate, List.filter]
  change (do
    let stack : StackProgram :=
      { contractName := "P2PKH"
        methods := [{ (Lower.lowerMethod compiledP2pkhTemplate.methods
            (bindReadonlyCtorProps compiledP2pkhTemplate.properties (fun _ => .bytes pkh))
            compiledP2pkhUnlockMethod) with
          ops := Pipeline.peepholeMethodOps (Lower.lowerMethod compiledP2pkhTemplate.methods
            (bindReadonlyCtorProps compiledP2pkhTemplate.properties (fun _ => .bytes pkh))
            compiledP2pkhUnlockMethod).ops }] }
    Pipeline.validateStackProgram stack
    .ok (Script.Emit.emitFast stack)) = .ok (p2pkhLock25 pkh)
  rw [hLowOps, hPeepOps]
  have hNameEq : ∀ (m : StackMethod), m.name = "unlock" →
      { m with ops := [.dup, .opcode "OP_HASH160", .push (.bytes pkh), .opcode "OP_EQUALVERIFY", .opcode "OP_CHECKSIG"] } =
      { name := "unlock"
        ops := [.dup, .opcode "OP_HASH160", .push (.bytes pkh), .opcode "OP_EQUALVERIFY", .opcode "OP_CHECKSIG"]
        maxStackDepth := m.maxStackDepth
        needsCodeSeparator := m.needsCodeSeparator } := by
    intro m hm; cases m; simp only at hm; subst hm; rfl
  rw [hNameEq _ hLowName]
  have hVal : Pipeline.validateStackProgram
      { contractName := "P2PKH"
        methods := [{ name := "unlock"
                      ops := [.dup, .opcode "OP_HASH160", .push (.bytes pkh),
                              .opcode "OP_EQUALVERIFY", .opcode "OP_CHECKSIG"]
                      maxStackDepth := (Lower.lowerMethod compiledP2pkhTemplate.methods
                        (bindReadonlyCtorProps compiledP2pkhTemplate.properties (fun _ => .bytes pkh))
                        compiledP2pkhUnlockMethod).maxStackDepth
                      needsCodeSeparator := (Lower.lowerMethod compiledP2pkhTemplate.methods
                        (bindReadonlyCtorProps compiledP2pkhTemplate.properties (fun _ => .bytes pkh))
                        compiledP2pkhUnlockMethod).needsCodeSeparator }] } = .ok () := by
    have hns1 : ("OP_HASH160" : String).startsWith "OP_RUNAR_" = false := by decide +kernel
    have hns2 : ("OP_EQUALVERIFY" : String).startsWith "OP_RUNAR_" = false := by decide +kernel
    have hns3 : ("OP_CHECKSIG" : String).startsWith "OP_RUNAR_" = false := by decide +kernel
    unfold Pipeline.validateStackProgram Pipeline.validateStackMethod
    simp [Pipeline.validateStackOps, Pipeline.validateStackOp, Bind.bind, Except.bind,
      Pure.pure, Except.pure, forIn, hns1, hns2, hns3, opcodeByName?]
  simp only [Bind.bind, Except.bind, hVal, hEmit]

/-- **Wave 111B Headline Converse on Compiled `P2PKH` + Real `SpendingTx` (`compiled_p2pkh_txBound_any_wire_spend_implies_authorized`, Audit F3):**
Directly binds `Pipeline.compileSafe (compiledP2pkhProgram pkh) = .ok deployedBytes` to the concrete
transaction-bound BSV consensus environments `bsvConsensusEnvOfUnlockScript` and
`bsvConsensusEnvOfSpendingTx` (NO hand-written script, NO abstract `env`)!
For ANY 20-byte `pkh`, ANY `SpendingTx`, ANY `inputIdx`, ANY `ecdsaVerify`, ANY `flags` with
`postGenesis = true` and `requireStrictEnc = true`, ANY `enforceCleanStack : Bool` (strict v1 OR
Chronicle v2), and ANY raw wire `unlockBytes`:
If `runBsvConsensusBytesStrict unlockEnv unlockBytes {} = .ok afterUnlock` and
`scriptAcceptsBsv enforceCleanStack (runBsvConsensusBytesStrict lockEnv deployedBytes { afterUnlock with altstack := [] }) = true`,
THEN there exist wire stack values `vPk, vSig`, normalized bytes `pk, sig`, BIP-143 preimage `pre`,
and residual `extraStack` such that:
1. `deployedBytes = p2pkhLock25 pkh`,
2. `afterUnlock.stack = vPk :: vSig :: extraStack`,
3. `asBytesNum? vPk = some pk ∧ asBytesNum? vSig = some sig ∧ ANF.Eval.Crypto.hash160 pk = pkh`,
4. `checkStrictSigAndPubKeyEnc sig pk = .ok true`,
5. `serializeBip143Preimage tx inputIdx deployedBytes (sig.get! (sig.size - 1)) = some pre` AND
   `ecdsaVerify (sig.extract 0 (sig.size - 1)) pk (ANF.Eval.Crypto.hash256 pre) = true`, AND
6. `enforceCleanStack = true → extraStack = []`! -/
theorem compiled_p2pkh_txBound_any_wire_spend_implies_authorized
    (pkh unlockBytes deployedBytes : ByteArray)
    (tx : SpendingTx) (inputIdx : Nat)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (flags : BsvExecFlags) (enforceCleanStack : Bool)
    (afterUnlock : StackState)
    (h20 : pkh.size = 20)
    (hPG : flags.postGenesis = true)
    (hStrict : flags.requireStrictEnc = true)
    (hComp : Pipeline.compileSafe (compiledP2pkhProgram pkh) = .ok deployedBytes)
    (hUnlock : runBsvConsensusBytesStrict
      (bsvConsensusEnvOfUnlockScript tx inputIdx unlockBytes deployedBytes ecdsaVerify flags)
      unlockBytes {} = .ok afterUnlock)
    (hAccept : scriptAcceptsBsv enforceCleanStack
      (runBsvConsensusBytesStrict
        (bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags)
        deployedBytes { afterUnlock with altstack := [] }) = true) :
    deployedBytes = p2pkhLock25 pkh ∧
    ∃ (vPk vSig : Value) (pk sig pre : ByteArray) (extraStack : List Value),
      afterUnlock.stack = vPk :: vSig :: extraStack ∧
      asBytesNum? vPk = some pk ∧
      asBytesNum? vSig = some sig ∧
      ANF.Eval.Crypto.hash160 pk = pkh ∧
      checkStrictSigAndPubKeyEnc sig pk = .ok true ∧
      serializeBip143Preimage tx inputIdx deployedBytes (sig.get! (sig.size - 1)) = some pre ∧
      ecdsaVerify (sig.extract 0 (sig.size - 1)) pk (ANF.Eval.Crypto.hash256 pre) = true ∧
      (enforceCleanStack = true → extraStack = []) := by
  have hEq : deployedBytes = p2pkhLock25 pkh := by
    rw [compileSafe_compiledP2pkh_eq_p2pkhLock25 pkh h20] at hComp
    exact (Except.ok.inj hComp).symm
  subst hEq
  let lockEnv := bsvConsensusEnvOfSpendingTx tx inputIdx (p2pkhLock25 pkh) ecdsaVerify flags
  have _ := hUnlock
  have hAuth := p2pkh_lock_accept_implies_authorized lockEnv enforceCleanStack pkh afterUnlock
    h20 hPG hStrict rfl hAccept
  obtain ⟨vPk, vSig, pk, sig, sh, extraStack, hStk, hPkB, hSigB, hHash, hEnc, hSH, hVfy, hClean⟩ := hAuth
  -- Unfold `lockEnv.computeSighash 0 (sig.get! (sig.size - 1)) = some sh` to real BIP-143 preimage!
  have hExt0 : (p2pkhLock25 pkh).extract 0 (p2pkhLock25 pkh).size = p2pkhLock25 pkh := by
    apply ByteArray.ext; apply Array.ext
    · change ((p2pkhLock25 pkh).extract 0 (p2pkhLock25 pkh).size).size = (p2pkhLock25 pkh).size
      rw [ByteArray.size_extract]; omega
    · intro i hi1 hi2
      have hG : ((p2pkhLock25 pkh).extract 0 (p2pkhLock25 pkh).size)[i]'hi1 =
          (p2pkhLock25 pkh)[0 + i]'(by
            change i < ((p2pkhLock25 pkh).extract 0 (p2pkhLock25 pkh).size).size at hi1
            rw [ByteArray.size_extract] at hi1; omega) := ByteArray.getElem_extract ..
      simp only [Nat.zero_add] at hG
      exact hG
  unfold lockEnv bsvConsensusEnvOfSpendingTx at hSH hVfy
  dsimp only at hSH hVfy
  rw [hExt0] at hSH
  cases hCtx : txContextOfSpendingTx tx inputIdx (p2pkhLock25 pkh) (sig.get! (sig.size - 1)) with
  | none => rw [hCtx] at hSH; cases hSH
  | some ctx =>
      rw [hCtx] at hSH
      simp only [Option.map_some, Option.some.injEq] at hSH
      subst hSH
      have hPreEq : serializeBip143Preimage tx inputIdx (p2pkhLock25 pkh) (sig.get! (sig.size - 1)) =
          some (TxContext.buildPreimage ctx) := by
        unfold serializeBip143Preimage; rw [hCtx]; rfl
      exact ⟨rfl, vPk, vSig, pk, sig, TxContext.buildPreimage ctx, extraStack, hStk, hPkB, hSigB, hHash, hEnc, hPreEq, hVfy, hClean⟩

/-- **Wave 111B Headline Forward Spendability on Compiled `P2PKH` + Real `SpendingTx`
(`compiled_p2pkh_txBound_wire_spend_accepts_of_authorized_sig`, Audit F3):**
Directly on `Pipeline.compileSafe (compiledP2pkhProgram pkh) = .ok deployedBytes` and the concrete
BIP-143 transaction environments `bsvConsensusEnvOfUnlockScript` + `bsvConsensusEnvOfSpendingTx`! -/
theorem compiled_p2pkh_txBound_wire_spend_accepts_of_authorized_sig
    (pkh pk sig pre deployedBytes : ByteArray)
    (tx : SpendingTx) (inputIdx : Nat)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (flags : BsvExecFlags) (enforceCleanStack : Bool)
    (h20 : pkh.size = 20)
    (hSigLo : 2 ≤ sig.size) (hSigHi : sig.size ≤ 75)
    (hPkLo : 2 ≤ pk.size) (hPkHi : pk.size ≤ 75)
    (hPG : flags.postGenesis = true)
    (hStrict : flags.requireStrictEnc = true)
    (hComp : Pipeline.compileSafe (compiledP2pkhProgram pkh) = .ok deployedBytes)
    (hHash : ANF.Eval.Crypto.hash160 pk = pkh)
    (hEnc : checkStrictSigAndPubKeyEnc sig pk = .ok true)
    (hPre : serializeBip143Preimage tx inputIdx deployedBytes (sig.get! (sig.size - 1)) = some pre)
    (hVfy : ecdsaVerify (sig.extract 0 (sig.size - 1)) pk (ANF.Eval.Crypto.hash256 pre) = true) :
    let unlockBytes := emitDirectPush sig ++ emitDirectPush pk
    let unlockEnv := bsvConsensusEnvOfUnlockScript tx inputIdx unlockBytes deployedBytes ecdsaVerify flags
    let lockEnv := bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
    checkSigPushOnlyBytes unlockBytes = true ∧
    runBsvConsensusBytesStrict unlockEnv unlockBytes {} =
      .ok { stack := [.vBytes pk, .vBytes sig], altstack := [] } ∧
    scriptAcceptsBsv enforceCleanStack
      (runBsvConsensusBytesStrict lockEnv deployedBytes { stack := [.vBytes pk, .vBytes sig], altstack := [] }) = true := by
  have hEq : deployedBytes = p2pkhLock25 pkh := by
    rw [compileSafe_compiledP2pkh_eq_p2pkhLock25 pkh h20] at hComp
    exact (Except.ok.inj hComp).symm
  subst hEq
  let unlockBytes := emitDirectPush sig ++ emitDirectPush pk
  let unlockEnv := bsvConsensusEnvOfUnlockScript tx inputIdx unlockBytes (p2pkhLock25 pkh) ecdsaVerify flags
  let lockEnv := bsvConsensusEnvOfSpendingTx tx inputIdx (p2pkhLock25 pkh) ecdsaVerify flags
  have hExt0 : (p2pkhLock25 pkh).extract 0 (p2pkhLock25 pkh).size = p2pkhLock25 pkh := by
    apply ByteArray.ext; apply Array.ext
    · change ((p2pkhLock25 pkh).extract 0 (p2pkhLock25 pkh).size).size = (p2pkhLock25 pkh).size
      rw [ByteArray.size_extract]; omega
    · intro i hi1 hi2
      have hG : ((p2pkhLock25 pkh).extract 0 (p2pkhLock25 pkh).size)[i]'hi1 =
          (p2pkhLock25 pkh)[0 + i]'(by
            change i < ((p2pkhLock25 pkh).extract 0 (p2pkhLock25 pkh).size).size at hi1
            rw [ByteArray.size_extract] at hi1; omega) := ByteArray.getElem_extract ..
      simp only [Nat.zero_add] at hG
      exact hG
  have hSH : lockEnv.computeSighash 0 (sig.get! (sig.size - 1)) = some (ANF.Eval.Crypto.hash256 pre) := by
    unfold lockEnv bsvConsensusEnvOfSpendingTx
    dsimp only; rw [hExt0]
    unfold serializeBip143Preimage at hPre
    cases hCtx : txContextOfSpendingTx tx inputIdx (p2pkhLock25 pkh) (sig.get! (sig.size - 1)) with
    | none => rw [hCtx] at hPre; cases hPre
    | some ctx =>
        rw [hCtx] at hPre
        simp only [Option.map_some, Option.some.injEq] at hPre
        subst hPre; rfl
  have hFwdLock := p2pkh_wire_spend_accepts_of_authorized_sig lockEnv enforceCleanStack
    pkh pk sig (ANF.Eval.Crypto.hash256 pre) h20 hSigLo hSigHi hPkLo hPkHi hPG hStrict rfl hHash hEnc hSH hVfy
  -- Unlock script contains only direct pushes (never executes OP_CHECKSIG), so its result is
  -- identical under `unlockEnv` (independent of `computeSighash`).
  have hRunUnlock :
      runBsvConsensusBytesStrict unlockEnv unlockBytes {} =
        .ok { stack := [.vBytes pk, .vBytes sig], altstack := [] } := by
    have hUnlockList : unlockBytes.toList =
        UInt8.ofNat sig.size :: (sig.toList ++ (UInt8.ofNat pk.size :: (pk.toList ++ []))) := by
      unfold unlockBytes emitDirectPush
      rw [RunarVerification.Script.Parse.ByteArray.toList_append,
          RunarVerification.Script.Parse.ByteArray.toList_append,
          RunarVerification.Script.Parse.ByteArray.toList_append]
      simp [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
    have hSL : sig.toList.length = sig.size := by
      rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]; rfl
    have hPL : pk.toList.length = pk.size := by
      rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]; rfl
    have hUnlockClean : codePrefixCleanForOpReturn unlockBytes.toList 0 = true := by
      rw [hUnlockList]
      exact cleanPrefix_directPush sig _ hSigLo hSigHi
        (cleanPrefix_directPush pk [] hPkLo hPkHi (by simp [codePrefixCleanForOpReturn]))
    have hUnlockSplit := splitTopLevelOpReturn_clean_self _ hUnlockClean
    have hPkNotRP : UInt8.ofNat pk.size ≠ 0x7a ∧ UInt8.ofNat pk.size ≠ 0x79 := by
      have hN : (UInt8.ofNat pk.size).toNat = pk.size := by change pk.size % 256 = pk.size; omega
      constructor
      · intro h; have := congrArg UInt8.toNat h; rw [hN] at this; change pk.size = 122 at this; omega
      · intro h; have := congrArg UInt8.toNat h; rw [hN] at this; change pk.size = 121 at this; omega
    have hUnlockParse : parseScriptWithOffsets unlockBytes =
        .ok [.leaf (.push (.bytes sig)) 0 (1 + sig.size) false false,
             .leaf (.push (.bytes pk)) (1 + sig.size) (1 + sig.size + (pk.size + 1)) false false] := by
      unfold parseScriptWithOffsets parseOpsSpanned
      rw [hUnlockList]
      have hTot : (UInt8.ofNat sig.size :: (sig.toList ++ (UInt8.ofNat pk.size :: (pk.toList ++ [])))).length =
          (sig.size + pk.size) + 2 := by
        simp [List.length_append, hSL, hPL]; omega
      rw [hTot]
      have hP1 := parsePushVal?_directPush sig (UInt8.ofNat pk.size :: (pk.toList ++ [])) hSigLo hSigHi
      have hNM1 := isNonMinimalPushHead_directPush sig (UInt8.ofNat pk.size :: (pk.toList ++ [])) hSigLo hSigHi
      have hP2 := parsePushVal?_directPush pk [] hPkLo hPkHi
      have hNM2 := isNonMinimalPushHead_directPush pk [] hPkLo hPkHi
      have hStep1' : parseStackOpSpannedFuel (sig.size + pk.size + 2) 0
          (UInt8.ofNat sig.size :: (sig.toList ++ (UInt8.ofNat pk.size :: (pk.toList ++ [])))) =
          .ok (.leaf (.push (.bytes sig)) 0 (1 + sig.size) false false,
               1 + sig.size, UInt8.ofNat pk.size :: (pk.toList ++ [])) := by
        rw [parseStackOpSpannedFuel.eq_def]
        simp only [hP1, hNM1]
        split
        · rename_i hEq; exact absurd (by injection hEq) hPkNotRP.1
        · rename_i hEq; exact absurd (by injection hEq) hPkNotRP.2
        · rename_i hEq; exact absurd (by injection hEq) hPkNotRP.1
        · rename_i hEq; exact absurd (by injection hEq) hPkNotRP.2
        · have hLenDiff : 0 + ((UInt8.ofNat sig.size :: (sig.toList ++ (UInt8.ofNat pk.size :: (pk.toList ++ [])))).length -
              (UInt8.ofNat pk.size :: (pk.toList ++ [])).length) = 1 + sig.size := by
            simp only [List.length_cons, List.length_append, List.length_nil, hSL, hPL]; omega
          rw [hLenDiff]
      have hStep2' : parseStackOpSpannedFuel (sig.size + pk.size + 1) (1 + sig.size)
          (UInt8.ofNat pk.size :: (pk.toList ++ [])) =
          .ok (.leaf (.push (.bytes pk)) (1 + sig.size) (1 + sig.size + (pk.size + 1)) false false,
               1 + sig.size + (pk.size + 1), []) := by
        rw [parseStackOpSpannedFuel.eq_def]
        simp only [hP2, hNM2, List.length_append, List.length_cons, List.length_nil, hPL, Nat.sub_zero, Nat.add_zero]
      simp only [parseOpsSpannedFuel, Bool.false_eq_true, false_and, ↓reduceIte, hStep1', hStep2']
    unfold runBsvConsensusBytesStrict
    have hPGU : unlockEnv.flags.postGenesis = true := hPG
    rw [if_pos hPGU, hUnlockSplit]; dsimp only; rw [hUnlockParse]
    simp [runBsvConsensusSpannedOpsStrictAux, isOpReturnOp, stepBsvConsensusNonIfStrict, stepNonIf, StackState.push]
  exact ⟨hFwdLock.1, hRunUnlock, hFwdLock.2.2⟩

/-- **Wave 111B General Compiler-Class Strict-VM Transfer (`compileHexSafe_complete_stateless_strictBsv_acceptAgreesClean`, Audit F3 + F5):**
Transfers ANY stateless contract certified by `checkCompileHexCompleteCF` from `Pipeline.compileHexSafe`
directly to **`runBsvConsensusBytesStrict (bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags)`**
(combining `CompileHexSafeComplete.compileHexSafe_complete_cf_acceptAgreesClean` with Wave 111A's
`runBsvConsensusBytesStrict_eq_runParsedBytes_of_aligned`)! -/
theorem compileHexSafe_complete_stateless_strictBsv_acceptAgreesClean
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (hex : String)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (tx : SpendingTx) (inputIdx : Nat)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool) (flags : BsvExecFlags)
    (hPG : flags.postGenesis = true)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hCF : compSimCFVerifiedB p = true)
    (hVer : checkCompileHexCompleteCF p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hGates : CompileHexSafeWrappers.ParamsSatisfyGates p m initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      let env := bsvConsensusEnvOfSpendingTx tx inputIdx bytes ecdsaVerify flags
      (codePrefixCleanForOpReturn bytes.toList 0 = true →
       BsvConsensusBytesAligned env bytes initialStack →
       BsvStrictBytesAligned env bytes initialStack →
       acceptAgreesClean
         (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
         (runBsvConsensusBytesStrict env bytes initialStack)) := by
  obtain ⟨bytes, hHex, hMin, hAcc, _⟩ :=
    compileHexSafe_complete_cf_acceptAgreesClean p m Γ0 hex initialAnf initialStack
      hCompileHex hCF hVer hPub hΓ0 hInv hAlt0 hT hProps hParams hGates
  refine ⟨bytes, hHex, hMin, fun hClean hAlign hStrictAlign => ?_⟩
  have hStrictEq := runBsvConsensusBytesStrict_eq_runParsedBytes_of_aligned
    (bsvConsensusEnvOfSpendingTx tx inputIdx bytes ecdsaVerify flags)
    bytes none initialStack hPG hClean hAlign hStrictAlign
  dsimp only at hStrictEq
  rw [hStrictEq]
  exact hAcc

/-! ## Part 4: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms splitHashOutputsEpilogue_lowerFinalAssert
#audit_axioms lowerStatefulMethodIn_continuation_hasHashOutputsEpilogue
#audit_axioms bsvWireSpend_nonPushOnly_rejected
#audit_axioms bsvWireSpend_extraItems_rejected_of_pathStatic
#audit_axioms bsvWireSpend_dispatch_invalidSelector_rejected
#audit_axioms wireStack_op1_push17_op0_normalization
#audit_axioms p2pkh_any_wire_spend_implies_authorized
#audit_axioms p2pkh_wire_spend_accepts_of_authorized_sig
#audit_axioms compileSafe_compiledP2pkh_eq_p2pkhLock25
#audit_axioms compiled_p2pkh_txBound_any_wire_spend_implies_authorized
#audit_axioms compiled_p2pkh_txBound_wire_spend_accepts_of_authorized_sig
#audit_axioms compileHexSafe_complete_stateless_strictBsv_acceptAgreesClean

end WireUnlockConverse
end CompSim
end RunarVerification.Stack
