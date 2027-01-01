import RunarVerification.Stack.CompSim.StatefulSim
import RunarVerification.Stack.CompSim.Frame

/-!
# Compositional Simulation — Stateful Helpers (`StatefulHelpers`)

Modular helper shard imported by `StatefulBody`:
1. `SCheckState` & `SimResultS` (checker state with `localBindings` tracking for
   private `.methodCall` inlining).
2. **Pure Math Builtins** (`safediv`, `safemod`, `divmod`, `percentOf`, `mulDiv`,
   `clamp`, `sign`): checker, shape lemma, and full `SimResultS` simulation
   reusing `CompSim.PureBuiltins`.
3. **Bounded `.loop` Helpers**: `Lower.lowerValueP` / `Lower.lowerLoopItersP`
   unfolding and `SStateInv` push/strip lemmas for the loop induction variable.
4. **Private `.methodCall` Helpers**: `Lower.lowerValueP` unfolding, argument
   loading/binding (`checkSMethodCallArgs` / `runOps_loadAndBindArgsS`), and
   `Frame.runOps_frame_of_opsDepthSafe`-based caller-tail preservation
   (`splitMutPrefix`, `sStateInv_enterCallee`, `sStateInv_exitCalleeBase`).

Zero axioms, zero `sorry`, zero `native_decide`.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.Lower (StackMap)

/-! ## 1. Stateful Checker State & Simulation Result Relation -/

structure SCheckState where
  sm : StackMap
  tags : List STag
  untouched : List String
  γB : List (String × ValType)
  γProp : List (String × ValType)
  localBindings : List String := []

def SimResultS (props : List ANFProperty) (cp : ByteArray)
    (γP : List (String × ValType)) (st : SCheckState)
    (anfRes : EvalResult ANF.Eval.State) (stkRes : EvalResult StackState) : Prop :=
  (∃ anf' stk',
    anfRes = .ok anf' ∧ stkRes = .ok stk' ∧
    SStateInv props cp γP st.γProp st.sm st.tags st.untouched st.γB anf' stk') ∨
  (∃ e1 e2, anfRes = .error e1 ∧ stkRes = .error e2)

def distinctNamesH : List String → Bool
  | [] => true
  | x :: xs => !(xs.contains x) && distinctNamesH xs

theorem structureFlatIfs_ifOp_none_of_noFlat {thn : List StackOp}
    (hNo : noFlatIfTokens thn = true) :
    structureFlatIfs [.ifOp thn none] = some [.ifOp thn none] := by
  have hT := structureFlatIfs_of_noFlatIfTokens hNo
  unfold structureFlatIfs at hT ⊢
  cases hTA : structureFlatIfsAux (stackOpsNodeCount thn + 1) thn false with
  | none => simp [hTA] at hT
  | some p =>
      rcases p with ⟨t1, r1⟩
      cases r1 with
      | cons _ _ => simp [hTA] at hT
      | nil =>
          simp only [hTA, Option.some.injEq] at hT; subst t1
          have hCnt : stackOpsNodeCount [.ifOp thn none] + 1 = (1 + stackOpsNodeCount thn) + 1 := by
            simp [stackOpsNodeCount]
          rw [hCnt]
          unfold structureFlatIfsAux
          rw [structureFlatIfsAux_mono _ _ thn false (thn, []) (by omega) hTA]
          have hNil : structureFlatIfsAux (1 + stackOpsNodeCount thn) [] false = some ([], []) := by
            cases hN : 1 + stackOpsNodeCount thn with
            | zero => omega
            | succ _ => rfl
          simp [hNil]

@[local simp] private theorem callBuiltinStateful?_safediv_txCtx (cp : ByteArray) (args : List Value) (t : ByteArray) (hs : Bool) :
    ANF.Eval.callBuiltinStateful? cp "safediv" args t hs = ANF.Eval.callBuiltinStateful? cp "safediv" args ByteArray.empty := by
  rw [ANF.Eval.callBuiltinStateful?_of_not_override (by decide +kernel),
      ANF.Eval.callBuiltinStateful?_of_not_override (by decide +kernel)]; rfl
@[local simp] private theorem callBuiltinStateful?_safemod_txCtx (cp : ByteArray) (args : List Value) (t : ByteArray) (hs : Bool) :
    ANF.Eval.callBuiltinStateful? cp "safemod" args t hs = ANF.Eval.callBuiltinStateful? cp "safemod" args ByteArray.empty := by
  rw [ANF.Eval.callBuiltinStateful?_of_not_override (by decide +kernel),
      ANF.Eval.callBuiltinStateful?_of_not_override (by decide +kernel)]; rfl
@[local simp] private theorem callBuiltinStateful?_divmod_txCtx (cp : ByteArray) (args : List Value) (t : ByteArray) (hs : Bool) :
    ANF.Eval.callBuiltinStateful? cp "divmod" args t hs = ANF.Eval.callBuiltinStateful? cp "divmod" args ByteArray.empty := by
  rw [ANF.Eval.callBuiltinStateful?_of_not_override (by decide +kernel),
      ANF.Eval.callBuiltinStateful?_of_not_override (by decide +kernel)]; rfl
@[local simp] private theorem callBuiltinStateful?_percentOf_txCtx (cp : ByteArray) (args : List Value) (t : ByteArray) (hs : Bool) :
    ANF.Eval.callBuiltinStateful? cp "percentOf" args t hs = ANF.Eval.callBuiltinStateful? cp "percentOf" args ByteArray.empty := by
  rw [ANF.Eval.callBuiltinStateful?_of_not_override (by decide +kernel),
      ANF.Eval.callBuiltinStateful?_of_not_override (by decide +kernel)]; rfl
@[local simp] private theorem callBuiltinStateful?_mulDiv_txCtx (cp : ByteArray) (args : List Value) (t : ByteArray) (hs : Bool) :
    ANF.Eval.callBuiltinStateful? cp "mulDiv" args t hs = ANF.Eval.callBuiltinStateful? cp "mulDiv" args ByteArray.empty := by
  rw [ANF.Eval.callBuiltinStateful?_of_not_override (by decide +kernel),
      ANF.Eval.callBuiltinStateful?_of_not_override (by decide +kernel)]; rfl
@[local simp] private theorem callBuiltinStateful?_clamp_txCtx (cp : ByteArray) (args : List Value) (t : ByteArray) (hs : Bool) :
    ANF.Eval.callBuiltinStateful? cp "clamp" args t hs = ANF.Eval.callBuiltinStateful? cp "clamp" args ByteArray.empty := by
  rw [ANF.Eval.callBuiltinStateful?_of_not_override (by decide +kernel),
      ANF.Eval.callBuiltinStateful?_of_not_override (by decide +kernel)]; rfl
@[local simp] private theorem callBuiltinStateful?_sign_txCtx (cp : ByteArray) (args : List Value) (t : ByteArray) (hs : Bool) :
    ANF.Eval.callBuiltinStateful? cp "sign" args t hs = ANF.Eval.callBuiltinStateful? cp "sign" args ByteArray.empty := by
  rw [ANF.Eval.callBuiltinStateful?_of_not_override (by decide +kernel),
      ANF.Eval.callBuiltinStateful?_of_not_override (by decide +kernel)]; rfl

private theorem callBuiltinStateful_of_not_extract {cp : ByteArray} {func : String} {args : List Value}
    {txCtx : ByteArray} {hs : Bool}
    (h : ANF.Eval.isStatefulBuiltinOverride func = false) :
    ANF.Eval.callBuiltinStateful? cp func args txCtx hs = ANF.Eval.callBuiltin? func args txCtx :=
  ANF.Eval.callBuiltinStateful?_of_not_override h

theorem evalValuePS_call_helper (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) (s : ANF.Eval.State) (func : String) (args : List String) :
    ANF.Eval.evalValuePS props uc cp methods s (.call func args) =
      (do let argVals ← args.mapM (ANF.Eval.lookupRef s)
          match ← ANF.Eval.callBuiltinStateful? cp func argVals s.txCtx (props.any (fun p => !p.readonly)) with
          | some v => return (v, s)
          | none => .error (.unsupported s!"call {func}")) := by
  unfold ANF.Eval.evalValuePS; rfl

theorem typedBind_addBinding_cons_h {γB : List (String × ValType)} {anf : ANF.Eval.State}
    (hTB : TypedBind γB anf) (bn : String) (v : Value) (t : ValType) (hMatch : valMatchesType v t) :
    TypedBind ((bn, t) :: γB) (anf.addBinding bn v) :=
  typedBind_addBinding hTB bn v t hMatch

theorem sStateInv_push_bind_helper {props : List ANFProperty} {cp : ByteArray}
    {γP γProp : List (String × ValType)} {sm : StackMap} {tags : List STag}
    {untouched : List String} {γB : List (String × ValType)}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : SStateInv props cp γP γProp sm tags untouched γB anf stk)
    (bn : String) (v : Value) (t : ValType) (hMatch : valMatchesType v t) :
    SStateInv props cp γP γProp (sm.push bn) (.bind :: maskBindTags sm tags bn)
      untouched ((bn, t) :: γB) (anf.addBinding bn v) (stk.push v) :=
  ⟨statefulInv_push_bind hInv.stkInv bn v,
   hInv.altEmpty, hInv.propsInv,
   typedBind_addBinding_cons_h hInv.tBind bn v t hMatch,
   hInv.tParam, hInv.tProp⟩

theorem lookupRef_of_lookupBinding_h {s : ANF.Eval.State} {nm : String} {v : Value}
    (h : s.lookupBinding nm = some v) (hSh : s.shadowedIters.contains nm = false) :
    ANF.Eval.lookupRef s nm = .ok v :=
  lookupRef_of_lookupBinding h hSh

theorem runOps_loadTwoOperandsS {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    {a b : String} {allArgs : List String} {idx : Nat}
    {lu : List (String × Nat)} {outerProt : List String}
    {da db : Nat} {va vb : Value}
    (hInv : StatefulInv cp sm tags anf stk)
    (hDa : sm.depth? a = some da) (hTga : tags[da]? = some .bind)
    (hLa : anf.lookupBinding a = some va) (hLb : anf.lookupBinding b = some vb)
    (hCntEq : a = b → 2 ≤ (allArgs.filter (· == a)).length)
    (hDb : (Lower.loadRefOperand sm a allArgs idx lu outerProt).2.depth? b = some db)
    (hTgb : (bringToTopSTags tags da (Lower.operandConsume lu outerProt a allArgs idx))[db]? = some .bind) :
    let p1 := Lower.loadRefOperand sm a allArgs idx lu outerProt
    let c1 := Lower.operandConsume lu outerProt a allArgs idx
    let t1 := bringToTopSTags tags da c1
    let p2 := Lower.loadRefOperand p1.2 b allArgs idx lu outerProt
    let c2 := Lower.operandConsume lu outerProt b allArgs idx
    let t2 := bringToTopSTags t1 db c2
    ∃ (stk2 : StackState) (tail : List Value),
      runOps (p1.1 ++ p2.1) stk = .ok stk2 ∧
      stk2.stack = vb :: va :: tail ∧
      stk2.altstack = stk.altstack ∧
      StatefulInv cp (p2.2.popN 2) (t2.drop 2) anf { stk2 with stack := tail } := by
  intro p1 c1 t1 p2 c2 t2
  have hL1 := runOps_loadBind c1 hInv hDa hTga hLa
  let rest1 := if c1 then stk.stack.eraseIdx da else stk.stack
  let stk1 : StackState := { stk with stack := va :: rest1 }
  have hInv1 : StatefulInv cp p1.2 t1 anf stk1 := by
    simpa [p1, Lower.loadRefOperand, c1, t1, stk1, rest1] using hL1.2.2
  have hL2 := runOps_loadBind c2 hInv1 hDb hTgb hLb
  let rest2 := if c2 then stk1.stack.eraseIdx db else stk1.stack
  let stk2 : StackState := { stk1 with stack := vb :: rest2 }
  have hInv2 : StatefulInv cp p2.2 t2 anf stk2 := by
    simpa [p2, Lower.loadRefOperand, c2, t2, stk2, rest2] using hL2.2.2
  have hTop2 : ∃ tail, stk2.stack = vb :: va :: tail := by
    cases hDb0 : db with
    | zero =>
        have hP1Eq : p1.2 = some a :: (if c1 then sm.eraseIdx da else sm) := hL1.2.1
        have hP1Head : p1.2[0]? = some (some a) := by rw [hP1Eq]; rfl
        have hAt0 := (depth?_some_getElem? hDb).2
        rw [hDb0, hP1Head] at hAt0
        simp only [Option.some.injEq] at hAt0
        have hEqAB : a = b := hAt0
        have hC2F : c2 = false := by
          dsimp only [c2, Lower.operandConsume]
          have hGe2 := hCntEq hEqAB
          rw [← hEqAB]
          have hDec : decide ((allArgs.filter (· == a)).length ≤ 1) = false := decide_eq_false (by omega)
          simp [hDec]
        exact ⟨rest1, by dsimp only [stk2, rest2, stk1]; simp [hC2F]⟩
    | succ db' =>
        subst hDb0
        cases hC2 : c2 with
        | false => exact ⟨rest1, by dsimp only [stk2, rest2, stk1]; simp [hC2]⟩
        | true => exact ⟨rest1.eraseIdx db', by dsimp only [stk2, rest2, stk1]; simp [hC2, List.eraseIdx_cons_succ]⟩
  obtain ⟨tail, hStk2⟩ := hTop2
  have hDrop2 : stk2.stack.drop 2 = tail := by rw [hStk2]; rfl
  have hPop2 := statefulInv_popN hInv2 2
  rw [hDrop2] at hPop2
  refine ⟨stk2, tail, ?_, hStk2, rfl, hPop2⟩
  rw [runOps_append]
  have hOp1 : runOps p1.1 stk = .ok stk1 := by simpa [p1, Lower.loadRefOperand, c1, stk1, rest1] using hL1.1
  have hOp2 : runOps p2.1 stk1 = .ok stk2 := by simpa [p2, Lower.loadRefOperand, c2, stk2, rest2] using hL2.1
  rw [hOp1]; dsimp only; exact hOp2

/-! ## 2. Stateful Pure Math Builtins (`safediv`, `safemod`, `divmod`, `percentOf`, `mulDiv`, `clamp`, `sign`) -/

/-- Decidable checker for the 7 `PureBuiltins` math builtins inside stateful methods. -/
def checkStatefulPureMath (idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (st : SCheckState) (bn func : String) (args : List String) :
    Option SCheckState :=
  let sm := st.sm
  let tags := st.tags
  match func, args with
  | "safediv", [a, b] | "safemod", [a, b] | "divmod", [a, b] | "percentOf", [a, b] =>
      match sm.depth? a, lookupType st.γB a, lookupType st.γB b with
      | some da, some .tInt, some .tInt =>
          if tags[da]? == some .bind then
            let c1 := Lower.operandConsume lu outerProt a [a, b] idx
            let (_, sm1) := Lower.loadRefOperand sm a [a, b] idx lu outerProt
            let t1 := bringToTopSTags tags da c1
            match sm1.depth? b with
            | some db =>
                if t1[db]? == some .bind then
                  let c2 := Lower.operandConsume lu outerProt b [a, b] idx
                  let (_, sm2) := Lower.loadRefOperand sm1 b [a, b] idx lu outerProt
                  let t2 := bringToTopSTags t1 db c2
                  let smP := sm2.popN 2
                  let tP := t2.drop 2
                  some { st with
                    sm := smP.push bn
                    tags := .bind :: maskBindTags smP tP bn
                    γB := (bn, .tInt) :: st.γB }
                else none
            | none => none
          else none
      | _, _, _ => none
  | "mulDiv", [a, b, c] =>
      match sm.depth? a, lookupType st.γB a, lookupType st.γB b, lookupType st.γB c with
      | some da, some .tInt, some .tInt, some .tInt =>
          if tags[da]? == some .bind then
            let c1 := Lower.operandConsume lu outerProt a [a, b, c] idx
            let (_, sm1) := Lower.loadRefOperand sm a [a, b, c] idx lu outerProt
            let t1 := bringToTopSTags tags da c1
            match sm1.depth? b with
            | some db =>
                if t1[db]? == some .bind then
                  let c2 := Lower.operandConsume lu outerProt b [a, b, c] idx
                  let (_, sm2) := Lower.loadRefOperand sm1 b [a, b, c] idx lu outerProt
                  let t2 := bringToTopSTags t1 db c2
                  let smPostMul : StackMap := (sm2.popN 2).push "_mulDiv_intermediate"
                  let tPostMul : List STag := .dead :: t2.drop 2
                  match smPostMul.depth? c with
                  | some dc =>
                      if tPostMul[dc]? == some .bind then
                        let c3 := Lower.operandConsume lu outerProt c [a, b, c] idx
                        let (_, sm3) := Lower.loadRefOperand smPostMul c [a, b, c] idx lu outerProt
                        let t3 := bringToTopSTags tPostMul dc c3
                        let smP := sm3.popN 2
                        let tP := t3.drop 2
                        some { st with
                          sm := smP.push bn
                          tags := .bind :: maskBindTags smP tP bn
                          γB := (bn, .tInt) :: st.γB }
                      else none
                  | none => none
                else none
            | none => none
          else none
      | _, _, _, _ => none
  | "clamp", [val, lo, hi] =>
      match sm.depth? val, lookupType st.γB val, lookupType st.γB lo, lookupType st.γB hi with
      | some dv, some .tInt, some .tInt, some .tInt =>
          if tags[dv]? == some .bind then
            let c1 := Lower.operandConsume lu outerProt val [val, lo, hi] idx
            let (_, sm1) := Lower.loadRefOperand sm val [val, lo, hi] idx lu outerProt
            let t1 := bringToTopSTags tags dv c1
            match sm1.depth? lo with
            | some dl =>
                if t1[dl]? == some .bind then
                  let c2 := Lower.operandConsume lu outerProt lo [val, lo, hi] idx
                  let (_, sm2) := Lower.loadRefOperand sm1 lo [val, lo, hi] idx lu outerProt
                  let t2 := bringToTopSTags t1 dl c2
                  let smPostMax : StackMap := (sm2.popN 2).push "_clamp_intermediate"
                  let tPostMax : List STag := .dead :: t2.drop 2
                  match smPostMax.depth? hi with
                  | some dh =>
                      if tPostMax[dh]? == some .bind then
                        let c3 := Lower.operandConsume lu outerProt hi [val, lo, hi] idx
                        let (_, sm3) := Lower.loadRefOperand smPostMax hi [val, lo, hi] idx lu outerProt
                        let t3 := bringToTopSTags tPostMax dh c3
                        let smP := sm3.popN 2
                        let tP := t3.drop 2
                        some { st with
                          sm := smP.push bn
                          tags := .bind :: maskBindTags smP tP bn
                          γB := (bn, .tInt) :: st.γB }
                      else none
                  | none => none
                else none
            | none => none
          else none
      | _, _, _, _ => none
  | "sign", [x] =>
      match sm.depth? x, lookupType st.γB x with
      | some dx, some .tInt =>
          if tags[dx]? == some .bind then
            let c := !Lower.listContains outerProt x && Lower.isLastUse lu x idx
            let (_, sm1) := Lower.loadRefLive sm x idx lu outerProt
            let t1 := bringToTopSTags tags dx c
            let smP := sm1.popN 1
            let tP := t1.drop 1
            some { st with
              sm := smP.push bn
              tags := .bind :: maskBindTags smP tP bn
              γB := (bn, .tInt) :: st.γB }
          else none
      | _, _ => none
  | "__array_access", [data, idxRef] =>
      match sm.depth? data, lookupType st.γB data, lookupType st.γB idxRef with
      | some da, some .tBytes, some .tInt =>
          if tags[da]? == some .bind then
            let c1 := Lower.operandConsume lu outerProt data [data, idxRef] idx
            let (_, sm1) := Lower.loadRefOperand sm data [data, idxRef] idx lu outerProt
            let t1 := bringToTopSTags tags da c1
            match sm1.depth? idxRef with
            | some db =>
                if t1[db]? == some .bind then
                  let c2 := Lower.operandConsume lu outerProt idxRef [data, idxRef] idx
                  let (_, sm2) := Lower.loadRefOperand sm1 idxRef [data, idxRef] idx lu outerProt
                  let t2 := bringToTopSTags t1 db c2
                  let smP := sm2.popN 2
                  let tP := t2.drop 2
                  some { st with
                    sm := smP.push bn
                    tags := .bind :: maskBindTags smP tP bn
                    γB := (bn, .tInt) :: st.γB }
                else none
            | none => none
          else none
      | _, _, _ => none
  | _, _ => none

theorem lowerStateful_sm_struct_pureMath (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (constInts : List (String × Int))
    (insideBranch : Bool) (arrayElems : List (String × List String))
    (st st' : SCheckState) (bn func : String) (args : List String)
    (hChk : checkStatefulPureMath idx lu outerProt st bn func args = some st') :
    let res := Lower.lowerValueP progMethods props budget idx lu outerProt st.localBindings
      constInts st.sm bn (.call func args) [] insideBranch arrayElems
    res.2.1 = st'.sm ∧ res.2.2 = st'.localBindings ∧ ∃ opsS, structureFlatIfs res.1 = some opsS := by
  unfold checkStatefulPureMath at hChk
  split at hChk
  · -- safediv
    rename_i a b
    cases hDa : st.sm.depth? a with | none => simp [hDa] at hChk | some da =>
    cases hTa : lookupType st.γB a with | none => simp [hDa, hTa] at hChk | some ta => cases ta with | tBool | tBytes => simp [hDa, hTa] at hChk | tInt =>
    cases hTb : lookupType st.γB b with | none => simp [hDa, hTa, hTb] at hChk | some tb => cases tb with | tBool | tBytes => simp [hDa, hTa, hTb] at hChk | tInt =>
    simp only [hDa, hTa, hTb] at hChk
    split at hChk
    · cases hDb : (Lower.loadRefOperand st.sm a [a, b] idx lu outerProt).2.depth? b with
      | none => simp [hDb] at hChk
      | some db =>
          simp only [hDb] at hChk
          split at hChk
          · simp only [Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_call_safediv]
            have hNo : noFlatIfTokens ((Lower.loadRefOperand st.sm a [a, b] idx lu outerProt).1 ++
                (Lower.loadRefOperand (Lower.loadRefOperand st.sm a [a, b] idx lu outerProt).2 b [a, b] idx lu outerProt).1 ++
                [.opcode "OP_DUP", .opcode "OP_0NOTEQUAL", .opcode "OP_VERIFY", .opcode "OP_DIV"]) = true := by
              simp only [noFlatIfTokens_append, noFlatIfTokens_loadRefOperand]; simp [noFlatIfTokens]
            exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNo⟩
          · simp at hChk
    · simp at hChk
  · -- safemod
    rename_i a b
    cases hDa : st.sm.depth? a with | none => simp [hDa] at hChk | some da =>
    cases hTa : lookupType st.γB a with | none => simp [hDa, hTa] at hChk | some ta => cases ta with | tBool | tBytes => simp [hDa, hTa] at hChk | tInt =>
    cases hTb : lookupType st.γB b with | none => simp [hDa, hTa, hTb] at hChk | some tb => cases tb with | tBool | tBytes => simp [hDa, hTa, hTb] at hChk | tInt =>
    simp only [hDa, hTa, hTb] at hChk
    split at hChk
    · cases hDb : (Lower.loadRefOperand st.sm a [a, b] idx lu outerProt).2.depth? b with
      | none => simp [hDb] at hChk
      | some db =>
          simp only [hDb] at hChk
          split at hChk
          · simp only [Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_call_safemod]
            have hNo : noFlatIfTokens ((Lower.loadRefOperand st.sm a [a, b] idx lu outerProt).1 ++
                (Lower.loadRefOperand (Lower.loadRefOperand st.sm a [a, b] idx lu outerProt).2 b [a, b] idx lu outerProt).1 ++
                [.opcode "OP_DUP", .opcode "OP_0NOTEQUAL", .opcode "OP_VERIFY", .opcode "OP_MOD"]) = true := by
              simp only [noFlatIfTokens_append, noFlatIfTokens_loadRefOperand]; simp [noFlatIfTokens]
            exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNo⟩
          · simp at hChk
    · simp at hChk
  · -- divmod
    rename_i a b
    cases hDa : st.sm.depth? a with | none => simp [hDa] at hChk | some da =>
    cases hTa : lookupType st.γB a with | none => simp [hDa, hTa] at hChk | some ta => cases ta with | tBool | tBytes => simp [hDa, hTa] at hChk | tInt =>
    cases hTb : lookupType st.γB b with | none => simp [hDa, hTa, hTb] at hChk | some tb => cases tb with | tBool | tBytes => simp [hDa, hTa, hTb] at hChk | tInt =>
    simp only [hDa, hTa, hTb] at hChk
    split at hChk
    · cases hDb : (Lower.loadRefOperand st.sm a [a, b] idx lu outerProt).2.depth? b with
      | none => simp [hDb] at hChk
      | some db =>
          simp only [hDb] at hChk
          split at hChk
          · simp only [Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_call_divmod]
            have hNo : noFlatIfTokens ((Lower.loadRefOperand st.sm a [a, b] idx lu outerProt).1 ++
                (Lower.loadRefOperand (Lower.loadRefOperand st.sm a [a, b] idx lu outerProt).2 b [a, b] idx lu outerProt).1 ++
                [.opcode "OP_2DUP", .opcode "OP_DIV", .opcode "OP_ROT", .opcode "OP_ROT", .opcode "OP_MOD", .drop]) = true := by
              simp only [noFlatIfTokens_append, noFlatIfTokens_loadRefOperand]; simp [noFlatIfTokens]
            exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNo⟩
          · simp at hChk
    · simp at hChk
  · -- percentOf
    rename_i a b
    cases hDa : st.sm.depth? a with | none => simp [hDa] at hChk | some da =>
    cases hTa : lookupType st.γB a with | none => simp [hDa, hTa] at hChk | some ta => cases ta with | tBool | tBytes => simp [hDa, hTa] at hChk | tInt =>
    cases hTb : lookupType st.γB b with | none => simp [hDa, hTa, hTb] at hChk | some tb => cases tb with | tBool | tBytes => simp [hDa, hTa, hTb] at hChk | tInt =>
    simp only [hDa, hTa, hTb] at hChk
    split at hChk
    · cases hDb : (Lower.loadRefOperand st.sm a [a, b] idx lu outerProt).2.depth? b with
      | none => simp [hDb] at hChk
      | some db =>
          simp only [hDb] at hChk
          split at hChk
          · simp only [Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_call_percentOf]
            have hNo : noFlatIfTokens ((Lower.loadRefOperand st.sm a [a, b] idx lu outerProt).1 ++
                (Lower.loadRefOperand (Lower.loadRefOperand st.sm a [a, b] idx lu outerProt).2 b [a, b] idx lu outerProt).1 ++
                [.opcode "OP_MUL", .push (.bigint 10000), .opcode "OP_DIV"]) = true := by
              simp only [noFlatIfTokens_append, noFlatIfTokens_loadRefOperand]; simp [noFlatIfTokens]
            exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNo⟩
          · simp at hChk
    · simp at hChk
  · -- mulDiv
    rename_i a b c
    cases hDa : st.sm.depth? a with | none => simp [hDa] at hChk | some da =>
    cases hTa : lookupType st.γB a with | none => simp [hDa, hTa] at hChk | some ta => cases ta with | tBool | tBytes => simp [hDa, hTa] at hChk | tInt =>
    cases hTb : lookupType st.γB b with | none => simp [hDa, hTa, hTb] at hChk | some tb => cases tb with | tBool | tBytes => simp [hDa, hTa, hTb] at hChk | tInt =>
    cases hTc : lookupType st.γB c with | none => simp [hDa, hTa, hTb, hTc] at hChk | some tc => cases tc with | tBool | tBytes => simp [hDa, hTa, hTb, hTc] at hChk | tInt =>
    simp only [hDa, hTa, hTb, hTc] at hChk
    split at hChk
    · cases hDb : (Lower.loadRefOperand st.sm a [a, b, c] idx lu outerProt).2.depth? b with
      | none => simp [hDb] at hChk
      | some db =>
          simp only [hDb] at hChk
          split at hChk
          · cases hDc : (((Lower.loadRefOperand (Lower.loadRefOperand st.sm a [a, b, c] idx lu outerProt).2 b [a, b, c] idx lu outerProt).2.popN 2).push "_mulDiv_intermediate").depth? c with
            | none => simp [hDc] at hChk
            | some dc =>
                simp only [hDc] at hChk
                split at hChk
                · simp only [Option.some.injEq] at hChk; subst hChk
                  rw [lowerValueP_call_mulDiv]
                  have hNo : noFlatIfTokens ((Lower.loadRefOperand st.sm a [a, b, c] idx lu outerProt).1 ++
                      (Lower.loadRefOperand (Lower.loadRefOperand st.sm a [a, b, c] idx lu outerProt).2 b [a, b, c] idx lu outerProt).1 ++
                      [.opcode "OP_MUL"] ++
                      (Lower.loadRefOperand (((Lower.loadRefOperand (Lower.loadRefOperand st.sm a [a, b, c] idx lu outerProt).2 b [a, b, c] idx lu outerProt).2.popN 2).push "_mulDiv_intermediate") c [a, b, c] idx lu outerProt).1 ++
                      [.opcode "OP_DIV"]) = true := by
                    simp only [noFlatIfTokens_append, noFlatIfTokens_loadRefOperand]; simp [noFlatIfTokens]
                  exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNo⟩
                · simp at hChk
          · simp at hChk
    · simp at hChk
  · -- clamp
    rename_i val lo hi
    cases hDv : st.sm.depth? val with | none => simp [hDv] at hChk | some dv =>
    cases hTv : lookupType st.γB val with | none => simp [hDv, hTv] at hChk | some tv => cases tv with | tBool | tBytes => simp [hDv, hTv] at hChk | tInt =>
    cases hTl : lookupType st.γB lo with | none => simp [hDv, hTv, hTl] at hChk | some tl => cases tl with | tBool | tBytes => simp [hDv, hTv, hTl] at hChk | tInt =>
    cases hTh : lookupType st.γB hi with | none => simp [hDv, hTv, hTl, hTh] at hChk | some th => cases th with | tBool | tBytes => simp [hDv, hTv, hTl, hTh] at hChk | tInt =>
    simp only [hDv, hTv, hTl, hTh] at hChk
    split at hChk
    · cases hDl : (Lower.loadRefOperand st.sm val [val, lo, hi] idx lu outerProt).2.depth? lo with
      | none => simp [hDl] at hChk
      | some dl =>
          simp only [hDl] at hChk
          split at hChk
          · cases hDh : (((Lower.loadRefOperand (Lower.loadRefOperand st.sm val [val, lo, hi] idx lu outerProt).2 lo [val, lo, hi] idx lu outerProt).2.popN 2).push "_clamp_intermediate").depth? hi with
            | none => simp [hDh] at hChk
            | some dh =>
                simp only [hDh] at hChk
                split at hChk
                · simp only [Option.some.injEq] at hChk; subst hChk
                  rw [lowerValueP_call_clamp]
                  have hNo : noFlatIfTokens ((Lower.loadRefOperand st.sm val [val, lo, hi] idx lu outerProt).1 ++
                      (Lower.loadRefOperand (Lower.loadRefOperand st.sm val [val, lo, hi] idx lu outerProt).2 lo [val, lo, hi] idx lu outerProt).1 ++
                      [.opcode "OP_MAX"] ++
                      (Lower.loadRefOperand (((Lower.loadRefOperand (Lower.loadRefOperand st.sm val [val, lo, hi] idx lu outerProt).2 lo [val, lo, hi] idx lu outerProt).2.popN 2).push "_clamp_intermediate") hi [val, lo, hi] idx lu outerProt).1 ++
                      [.opcode "OP_MIN"]) = true := by
                    simp only [noFlatIfTokens_append, noFlatIfTokens_loadRefOperand]; simp [noFlatIfTokens]
                  exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNo⟩
                · simp at hChk
          · simp at hChk
    · simp at hChk
  · -- sign
    rename_i x
    cases hDx : st.sm.depth? x with | none => simp [hDx] at hChk | some dx =>
    cases hTx : lookupType st.γB x with | none => simp [hDx, hTx] at hChk | some tx => cases tx with | tBool | tBytes => simp [hDx, hTx] at hChk | tInt =>
    simp only [hDx, hTx] at hChk
    split at hChk
    · simp only [Option.some.injEq] at hChk; subst hChk
      rw [lowerValueP_call_sign]
      have hS1 := structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_loadRefLive st.sm x idx lu outerProt)
      have hS2 : structureFlatIfs [.opcode "OP_DUP", .ifOp [.opcode "OP_DUP", .opcode "OP_ABS", .swap, .opcode "OP_DIV"] none] =
          some [.opcode "OP_DUP", .ifOp [.opcode "OP_DUP", .opcode "OP_ABS", .swap, .opcode "OP_DIV"] none] := by
        have hA : structureFlatIfs [.opcode "OP_DUP"] = some [.opcode "OP_DUP"] :=
          structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
        have hB : structureFlatIfs [.ifOp [.opcode "OP_DUP", .opcode "OP_ABS", .swap, .opcode "OP_DIV"] none] =
            some [.ifOp [.opcode "OP_DUP", .opcode "OP_ABS", .swap, .opcode "OP_DIV"] none] :=
          structureFlatIfs_ifOp_none_of_noFlat (by simp [noFlatIfTokens])
        exact structureFlatIfs_append hA hB
      exact ⟨rfl, rfl, _, structureFlatIfs_append hS1 hS2⟩
    · simp at hChk
  · -- __array_access (F-1420 / F-0166)
    rename_i data idxRef
    cases hDa : st.sm.depth? data with | none => simp [hDa] at hChk | some da =>
    cases hTa : lookupType st.γB data with | none => simp [hDa, hTa] at hChk | some ta => cases ta with | tInt | tBool => simp [hDa, hTa] at hChk | tBytes =>
    cases hTb : lookupType st.γB idxRef with | none => simp [hDa, hTa, hTb] at hChk | some tb => cases tb with | tBool | tBytes => simp [hDa, hTa, hTb] at hChk | tInt =>
    simp only [hDa, hTa, hTb] at hChk
    split at hChk
    · cases hDb : (Lower.loadRefOperand st.sm data [data, idxRef] idx lu outerProt).2.depth? idxRef with
      | none => simp [hDb] at hChk
      | some db =>
          simp only [hDb] at hChk
          split at hChk
          · simp only [Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_call_arrayAccess]
            have hNo : noFlatIfTokens ((Lower.lowerArgsLive idx lu outerProt [data, idxRef] st.sm [data, idxRef]).1 ++
                [.opcode "OP_SPLIT", .nip, .push (.bigint 1), .opcode "OP_SPLIT", .drop,
                 .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"]) = true := by
              simp only [Lower.lowerArgsLive, List.append_nil, noFlatIfTokens_append, noFlatIfTokens_loadRefOperand]
              simp [noFlatIfTokens]
            exact ⟨by simp [Lower.lowerArgsLive], rfl, _, structureFlatIfs_of_noFlatIfTokens hNo⟩
          · simp at hChk
    · simp at hChk
  · simp at hChk

theorem sim_statefulBinding_pureMath (progMethods : List ANFMethod) (props : List ANFProperty)
    (uc : Bool) (cp : ByteArray) (γP : List (String × ValType))
    (budget idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (constInts : List (String × Int))
    (insideBranch : Bool) (arrayElems : List (String × List String))
    (st st' : SCheckState) (anf : ANF.Eval.State) (stk : StackState)
    (bn func : String) (args : List String)
    (hInv : SStateInv props cp γP st.γProp st.sm st.tags st.untouched st.γB anf stk)
    (hChk : checkStatefulPureMath idx lu outerProt st bn func args = some st') :
    let res := Lower.lowerValueP progMethods props budget idx lu outerProt st.localBindings
      constInts st.sm bn (.call func args) [] insideBranch arrayElems
    res.2.1 = st'.sm ∧
    res.2.2 = st'.localBindings ∧
    ∃ opsS, structureFlatIfs res.1 = some opsS ∧
      SimResultS props cp γP st'
        (do let (v, s') ← ANF.Eval.evalValuePS props uc cp progMethods anf (.call func args)
            return s'.addBinding bn v)
        (runOps opsS stk) := by
  unfold checkStatefulPureMath at hChk
  split at hChk
  · -- safediv
    rename_i a b
    cases hDa : st.sm.depth? a with | none => simp [hDa] at hChk | some da =>
    cases hTa : lookupType st.γB a with | none => simp [hDa, hTa] at hChk | some ta => cases ta with | tBool | tBytes => simp [hDa, hTa] at hChk | tInt =>
    cases hTb : lookupType st.γB b with | none => simp [hDa, hTa, hTb] at hChk | some tb => cases tb with | tBool | tBytes => simp [hDa, hTa, hTb] at hChk | tInt =>
    simp only [hDa, hTa, hTb] at hChk
    by_cases hTga : (st.tags[da]? == some .bind) = true
    · simp only [hTga, ↓reduceIte] at hChk
      let c1 := Lower.operandConsume lu outerProt a [a, b] idx
      let p1 := Lower.loadRefOperand st.sm a [a, b] idx lu outerProt
      let t1 := bringToTopSTags st.tags da c1
      cases hDb : p1.2.depth? b with
      | none => simp [p1, hDb] at hChk
      | some db =>
          simp only [p1, hDb] at hChk
          by_cases hTgb : (t1[db]? == some .bind) = true
          · simp only [t1, c1, hTgb, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_call_safediv]
            have hNo : noFlatIfTokens (p1.1 ++ (Lower.loadRefOperand p1.2 b [a, b] idx lu outerProt).1 ++
                [.opcode "OP_DUP", .opcode "OP_0NOTEQUAL", .opcode "OP_VERIFY", .opcode "OP_DIV"]) = true := by
              simp only [p1, noFlatIfTokens_append, noFlatIfTokens_loadRefOperand]; simp [noFlatIfTokens]
            refine ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNo, ?_⟩
            obtain ⟨va, hLa, hSha, hMa⟩ := hInv.tBind a .tInt hTa
            obtain ⟨vb, hLb, hShb, hMb⟩ := hInv.tBind b .tInt hTb
            cases va with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMa | vBigint ia =>
            cases vb with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMb | vBigint ib =>
            have hCntEq : a = b → 2 ≤ ([a, b].filter (· == a)).length := by
              intro h; subst h; simp [List.filter]
            obtain ⟨stk2, tail, hRun12, hStk2, hAlt2, hInvPop⟩ :=
              runOps_loadTwoOperandsS hInv.stkInv hDa (beq_iff_eq.mp hTga) hLa hLb hCntEq hDb (beq_iff_eq.mp hTgb)
            rw [runOps_append, hRun12]; dsimp only
            have hCBS : ANF.Eval.callBuiltinStateful? cp "safediv" [.vBigint ia, .vBigint ib] =
                ANF.Eval.callBuiltin? "safediv" [.vBigint ia, .vBigint ib] :=
              callBuiltinStateful_of_not_extract (by decide +kernel)
            rcases runOps_safediv_body ia ib stk2 tail hStk2 with
              ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
            · left
              have hSInvPop : SStateInv props cp γP st.γProp
                  ((Lower.loadRefOperand p1.2 b [a, b] idx lu outerProt).2.popN 2)
                  ((bringToTopSTags t1 db (Lower.operandConsume lu outerProt b [a, b] idx)).drop 2)
                  st.untouched st.γB anf { stk2 with stack := tail } :=
                ⟨hInvPop, by simp [hAlt2, hInv.altEmpty], hInv.propsInv, hInv.tBind, hInv.tParam, hInv.tProp⟩
              have hInvF := sStateInv_push_bind_helper hSInvPop bn vRes .tInt hMatchRes
              refine ⟨anf.addBinding bn vRes, { stk2 with stack := vRes :: tail },
                by rw [evalValuePS_call_helper]; simp [lookupRef_of_lookupBinding_h hLa hSha, lookupRef_of_lookupBinding_h hLb hShb, hCBS, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure],
                hStkB, by simpa [StackState.push, p1, c1, t1] using hInvF⟩
            · right
              refine ⟨e1, e2, ?_, hStkErr⟩
              rw [evalValuePS_call_helper]
              simp [lookupRef_of_lookupBinding_h hLa hSha, lookupRef_of_lookupBinding_h hLb hShb, hCBS, hAnfErr, Bind.bind, Except.bind, Pure.pure, Except.pure]
          · simp [t1, c1, hTgb] at hChk
    · simp [hTga] at hChk
  · -- safemod
    rename_i a b
    cases hDa : st.sm.depth? a with | none => simp [hDa] at hChk | some da =>
    cases hTa : lookupType st.γB a with | none => simp [hDa, hTa] at hChk | some ta => cases ta with | tBool | tBytes => simp [hDa, hTa] at hChk | tInt =>
    cases hTb : lookupType st.γB b with | none => simp [hDa, hTa, hTb] at hChk | some tb => cases tb with | tBool | tBytes => simp [hDa, hTa, hTb] at hChk | tInt =>
    simp only [hDa, hTa, hTb] at hChk
    by_cases hTga : (st.tags[da]? == some .bind) = true
    · simp only [hTga, ↓reduceIte] at hChk
      let c1 := Lower.operandConsume lu outerProt a [a, b] idx
      let p1 := Lower.loadRefOperand st.sm a [a, b] idx lu outerProt
      let t1 := bringToTopSTags st.tags da c1
      cases hDb : p1.2.depth? b with
      | none => simp [p1, hDb] at hChk
      | some db =>
          simp only [p1, hDb] at hChk
          by_cases hTgb : (t1[db]? == some .bind) = true
          · simp only [t1, c1, hTgb, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_call_safemod]
            have hNo : noFlatIfTokens (p1.1 ++ (Lower.loadRefOperand p1.2 b [a, b] idx lu outerProt).1 ++
                [.opcode "OP_DUP", .opcode "OP_0NOTEQUAL", .opcode "OP_VERIFY", .opcode "OP_MOD"]) = true := by
              simp only [p1, noFlatIfTokens_append, noFlatIfTokens_loadRefOperand]; simp [noFlatIfTokens]
            refine ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNo, ?_⟩
            obtain ⟨va, hLa, hSha, hMa⟩ := hInv.tBind a .tInt hTa
            obtain ⟨vb, hLb, hShb, hMb⟩ := hInv.tBind b .tInt hTb
            cases va with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMa | vBigint ia =>
            cases vb with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMb | vBigint ib =>
            have hCntEq : a = b → 2 ≤ ([a, b].filter (· == a)).length := by
              intro h; subst h; simp [List.filter]
            obtain ⟨stk2, tail, hRun12, hStk2, hAlt2, hInvPop⟩ :=
              runOps_loadTwoOperandsS hInv.stkInv hDa (beq_iff_eq.mp hTga) hLa hLb hCntEq hDb (beq_iff_eq.mp hTgb)
            rw [runOps_append, hRun12]; dsimp only
            have hCBS : ANF.Eval.callBuiltinStateful? cp "safemod" [.vBigint ia, .vBigint ib] =
                ANF.Eval.callBuiltin? "safemod" [.vBigint ia, .vBigint ib] :=
              callBuiltinStateful_of_not_extract (by decide +kernel)
            rcases runOps_safemod_body ia ib stk2 tail hStk2 with
              ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
            · left
              have hSInvPop : SStateInv props cp γP st.γProp
                  ((Lower.loadRefOperand p1.2 b [a, b] idx lu outerProt).2.popN 2)
                  ((bringToTopSTags t1 db (Lower.operandConsume lu outerProt b [a, b] idx)).drop 2)
                  st.untouched st.γB anf { stk2 with stack := tail } :=
                ⟨hInvPop, by simp [hAlt2, hInv.altEmpty], hInv.propsInv, hInv.tBind, hInv.tParam, hInv.tProp⟩
              have hInvF := sStateInv_push_bind_helper hSInvPop bn vRes .tInt hMatchRes
              refine ⟨anf.addBinding bn vRes, { stk2 with stack := vRes :: tail },
                by rw [evalValuePS_call_helper]; simp [lookupRef_of_lookupBinding_h hLa hSha, lookupRef_of_lookupBinding_h hLb hShb, hCBS, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure],
                hStkB, by simpa [StackState.push, p1, c1, t1] using hInvF⟩
            · right
              refine ⟨e1, e2, ?_, hStkErr⟩
              rw [evalValuePS_call_helper]
              simp [lookupRef_of_lookupBinding_h hLa hSha, lookupRef_of_lookupBinding_h hLb hShb, hCBS, hAnfErr, Bind.bind, Except.bind, Pure.pure, Except.pure]
          · simp [t1, c1, hTgb] at hChk
    · simp [hTga] at hChk
  · -- divmod
    rename_i a b
    cases hDa : st.sm.depth? a with | none => simp [hDa] at hChk | some da =>
    cases hTa : lookupType st.γB a with | none => simp [hDa, hTa] at hChk | some ta => cases ta with | tBool | tBytes => simp [hDa, hTa] at hChk | tInt =>
    cases hTb : lookupType st.γB b with | none => simp [hDa, hTa, hTb] at hChk | some tb => cases tb with | tBool | tBytes => simp [hDa, hTa, hTb] at hChk | tInt =>
    simp only [hDa, hTa, hTb] at hChk
    by_cases hTga : (st.tags[da]? == some .bind) = true
    · simp only [hTga, ↓reduceIte] at hChk
      let c1 := Lower.operandConsume lu outerProt a [a, b] idx
      let p1 := Lower.loadRefOperand st.sm a [a, b] idx lu outerProt
      let t1 := bringToTopSTags st.tags da c1
      cases hDb : p1.2.depth? b with
      | none => simp [p1, hDb] at hChk
      | some db =>
          simp only [p1, hDb] at hChk
          by_cases hTgb : (t1[db]? == some .bind) = true
          · simp only [t1, c1, hTgb, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_call_divmod]
            have hNo : noFlatIfTokens (p1.1 ++ (Lower.loadRefOperand p1.2 b [a, b] idx lu outerProt).1 ++
                [.opcode "OP_2DUP", .opcode "OP_DIV", .opcode "OP_ROT", .opcode "OP_ROT", .opcode "OP_MOD", .drop]) = true := by
              simp only [p1, noFlatIfTokens_append, noFlatIfTokens_loadRefOperand]; simp [noFlatIfTokens]
            refine ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNo, ?_⟩
            obtain ⟨va, hLa, hSha, hMa⟩ := hInv.tBind a .tInt hTa
            obtain ⟨vb, hLb, hShb, hMb⟩ := hInv.tBind b .tInt hTb
            cases va with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMa | vBigint ia =>
            cases vb with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMb | vBigint ib =>
            have hCntEq : a = b → 2 ≤ ([a, b].filter (· == a)).length := by
              intro h; subst h; simp [List.filter]
            obtain ⟨stk2, tail, hRun12, hStk2, hAlt2, hInvPop⟩ :=
              runOps_loadTwoOperandsS hInv.stkInv hDa (beq_iff_eq.mp hTga) hLa hLb hCntEq hDb (beq_iff_eq.mp hTgb)
            rw [runOps_append, hRun12]; dsimp only
            have hCBS : ANF.Eval.callBuiltinStateful? cp "divmod" [.vBigint ia, .vBigint ib] =
                ANF.Eval.callBuiltin? "divmod" [.vBigint ia, .vBigint ib] :=
              callBuiltinStateful_of_not_extract (by decide +kernel)
            rcases runOps_divmod_body ia ib stk2 tail hStk2 with
              ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
            · left
              have hSInvPop : SStateInv props cp γP st.γProp
                  ((Lower.loadRefOperand p1.2 b [a, b] idx lu outerProt).2.popN 2)
                  ((bringToTopSTags t1 db (Lower.operandConsume lu outerProt b [a, b] idx)).drop 2)
                  st.untouched st.γB anf { stk2 with stack := tail } :=
                ⟨hInvPop, by simp [hAlt2, hInv.altEmpty], hInv.propsInv, hInv.tBind, hInv.tParam, hInv.tProp⟩
              have hInvF := sStateInv_push_bind_helper hSInvPop bn vRes .tInt hMatchRes
              refine ⟨anf.addBinding bn vRes, { stk2 with stack := vRes :: tail },
                by rw [evalValuePS_call_helper]; simp [lookupRef_of_lookupBinding_h hLa hSha, lookupRef_of_lookupBinding_h hLb hShb, hCBS, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure],
                hStkB, by simpa [StackState.push, p1, c1, t1] using hInvF⟩
            · right
              refine ⟨e1, e2, ?_, hStkErr⟩
              rw [evalValuePS_call_helper]
              simp [lookupRef_of_lookupBinding_h hLa hSha, lookupRef_of_lookupBinding_h hLb hShb, hCBS, hAnfErr, Bind.bind, Except.bind, Pure.pure, Except.pure]
          · simp [t1, c1, hTgb] at hChk
    · simp [hTga] at hChk
  · -- percentOf
    rename_i a b
    cases hDa : st.sm.depth? a with | none => simp [hDa] at hChk | some da =>
    cases hTa : lookupType st.γB a with | none => simp [hDa, hTa] at hChk | some ta => cases ta with | tBool | tBytes => simp [hDa, hTa] at hChk | tInt =>
    cases hTb : lookupType st.γB b with | none => simp [hDa, hTa, hTb] at hChk | some tb => cases tb with | tBool | tBytes => simp [hDa, hTa, hTb] at hChk | tInt =>
    simp only [hDa, hTa, hTb] at hChk
    by_cases hTga : (st.tags[da]? == some .bind) = true
    · simp only [hTga, ↓reduceIte] at hChk
      let c1 := Lower.operandConsume lu outerProt a [a, b] idx
      let p1 := Lower.loadRefOperand st.sm a [a, b] idx lu outerProt
      let t1 := bringToTopSTags st.tags da c1
      cases hDb : p1.2.depth? b with
      | none => simp [p1, hDb] at hChk
      | some db =>
          simp only [p1, hDb] at hChk
          by_cases hTgb : (t1[db]? == some .bind) = true
          · simp only [t1, c1, hTgb, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_call_percentOf]
            have hNo : noFlatIfTokens (p1.1 ++ (Lower.loadRefOperand p1.2 b [a, b] idx lu outerProt).1 ++
                [.opcode "OP_MUL", .push (.bigint 10000), .opcode "OP_DIV"]) = true := by
              simp only [p1, noFlatIfTokens_append, noFlatIfTokens_loadRefOperand]; simp [noFlatIfTokens]
            refine ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNo, ?_⟩
            obtain ⟨va, hLa, hSha, hMa⟩ := hInv.tBind a .tInt hTa
            obtain ⟨vb, hLb, hShb, hMb⟩ := hInv.tBind b .tInt hTb
            cases va with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMa | vBigint ia =>
            cases vb with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMb | vBigint ib =>
            have hCntEq : a = b → 2 ≤ ([a, b].filter (· == a)).length := by
              intro h; subst h; simp [List.filter]
            obtain ⟨stk2, tail, hRun12, hStk2, hAlt2, hInvPop⟩ :=
              runOps_loadTwoOperandsS hInv.stkInv hDa (beq_iff_eq.mp hTga) hLa hLb hCntEq hDb (beq_iff_eq.mp hTgb)
            rw [runOps_append, hRun12]; dsimp only
            have hCBS : ANF.Eval.callBuiltinStateful? cp "percentOf" [.vBigint ia, .vBigint ib] =
                ANF.Eval.callBuiltin? "percentOf" [.vBigint ia, .vBigint ib] :=
              callBuiltinStateful_of_not_extract (by decide +kernel)
            have ⟨hAnfB, hStkB⟩ := runOps_percentOf_body ia ib stk2 tail hStk2
            left
            have hSInvPop : SStateInv props cp γP st.γProp
                ((Lower.loadRefOperand p1.2 b [a, b] idx lu outerProt).2.popN 2)
                ((bringToTopSTags t1 db (Lower.operandConsume lu outerProt b [a, b] idx)).drop 2)
                st.untouched st.γB anf { stk2 with stack := tail } :=
              ⟨hInvPop, by simp [hAlt2, hInv.altEmpty], hInv.propsInv, hInv.tBind, hInv.tParam, hInv.tProp⟩
            have hInvF := sStateInv_push_bind_helper hSInvPop bn (.vBigint ((ia * ib).tdiv 10000)) .tInt trivial
            refine ⟨anf.addBinding bn (.vBigint ((ia * ib).tdiv 10000)),
              { stk2 with stack := .vBigint ((ia * ib).tdiv 10000) :: tail },
              by rw [evalValuePS_call_helper]; simp [lookupRef_of_lookupBinding_h hLa hSha, lookupRef_of_lookupBinding_h hLb hShb, hCBS, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure],
              hStkB, by simpa [StackState.push, p1, c1, t1] using hInvF⟩
          · simp [t1, c1, hTgb] at hChk
    · simp [hTga] at hChk
  · -- mulDiv
    rename_i a b c
    cases hDa : st.sm.depth? a with | none => simp [hDa] at hChk | some da =>
    cases hTa : lookupType st.γB a with | none => simp [hDa, hTa] at hChk | some ta => cases ta with | tBool | tBytes => simp [hDa, hTa] at hChk | tInt =>
    cases hTb : lookupType st.γB b with | none => simp [hDa, hTa, hTb] at hChk | some tb => cases tb with | tBool | tBytes => simp [hDa, hTa, hTb] at hChk | tInt =>
    cases hTc : lookupType st.γB c with | none => simp [hDa, hTa, hTb, hTc] at hChk | some tc => cases tc with | tBool | tBytes => simp [hDa, hTa, hTb, hTc] at hChk | tInt =>
    simp only [hDa, hTa, hTb, hTc] at hChk
    by_cases hTga : (st.tags[da]? == some .bind) = true
    · simp only [hTga, ↓reduceIte] at hChk
      let c1 := Lower.operandConsume lu outerProt a [a, b, c] idx
      let p1 := Lower.loadRefOperand st.sm a [a, b, c] idx lu outerProt
      let t1 := bringToTopSTags st.tags da c1
      cases hDb : p1.2.depth? b with
      | none => simp [p1, hDb] at hChk
      | some db =>
          simp only [p1, hDb] at hChk
          by_cases hTgb : (t1[db]? == some .bind) = true
          · simp only [t1, c1, hTgb, ↓reduceIte] at hChk
            let c2 := Lower.operandConsume lu outerProt b [a, b, c] idx
            let p2 := Lower.loadRefOperand p1.2 b [a, b, c] idx lu outerProt
            let t2 := bringToTopSTags t1 db c2
            let smPostMul : StackMap := (p2.2.popN 2).push "_mulDiv_intermediate"
            let tPostMul : List STag := .dead :: t2.drop 2
            cases hDc : smPostMul.depth? c with
            | none => simp [smPostMul, p2, p1, hDc] at hChk
            | some dc =>
                simp only [smPostMul, p2, p1, hDc] at hChk
                by_cases hTgc : (tPostMul[dc]? == some .bind) = true
                · simp only [tPostMul, t2, c2, t1, c1, hTgc, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                  have hTgcEq : tPostMul[dc]? = some .bind := beq_iff_eq.mp hTgc
                  rw [lowerValueP_call_mulDiv]
                  have hNo : noFlatIfTokens (p1.1 ++ p2.1 ++ [.opcode "OP_MUL"] ++
                      (Lower.loadRefOperand smPostMul c [a, b, c] idx lu outerProt).1 ++ [.opcode "OP_DIV"]) = true := by
                    simp only [p1, p2, smPostMul, noFlatIfTokens_append, noFlatIfTokens_loadRefOperand]; simp [noFlatIfTokens]
                  refine ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNo, ?_⟩
                  obtain ⟨va, hLa, hSha, hMa⟩ := hInv.tBind a .tInt hTa
                  obtain ⟨vb, hLb, hShb, hMb⟩ := hInv.tBind b .tInt hTb
                  obtain ⟨vc, hLc, hShc, hMc⟩ := hInv.tBind c .tInt hTc
                  cases va with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMa | vBigint ia =>
                  cases vb with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMb | vBigint ib =>
                  cases vc with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMc | vBigint ic =>
                  have hCntEq : a = b → 2 ≤ ([a, b, c].filter (· == a)).length := by
                    intro h; subst h; simp only [List.filter_cons, beq_self_eq_true, ↓reduceIte, List.length_cons]; omega
                  obtain ⟨stk2, tail, hRun12, hStk2, hAlt2, hInvPop2⟩ :=
                    runOps_loadTwoOperandsS hInv.stkInv hDa (beq_iff_eq.mp hTga) hLa hLb hCntEq hDb (beq_iff_eq.mp hTgb)
                  have hMul := runOps_mul_step ia ib stk2 tail hStk2
                  let stkMul : StackState := { stk2 with stack := .vBigint (ia * ib) :: tail }
                  have hInvMul : StatefulInv cp smPostMul tPostMul anf stkMul := by
                    have := statefulInv_push_dead hInvPop2 "_mulDiv_intermediate" (.vBigint (ia * ib))
                    simpa [smPostMul, tPostMul, p2, c2, t2, stkMul, StackState.push] using this
                  let c3 := Lower.operandConsume lu outerProt c [a, b, c] idx
                  have hL3 := runOps_loadBind c3 hInvMul hDc hTgcEq hLc
                  let rest3 := if c3 then stkMul.stack.eraseIdx dc else stkMul.stack
                  let stk3 : StackState := { stkMul with stack := .vBigint ic :: rest3 }
                  have hDcNe0 : dc ≠ 0 := by intro h0; rw [h0] at hTgcEq; simp [tPostMul] at hTgcEq
                  have hTop3 : ∃ tail3, stk3.stack = .vBigint ic :: .vBigint (ia * ib) :: tail3 := by
                    cases hDc0 : dc with
                    | zero => exact absurd hDc0 hDcNe0
                    | succ dc' =>
                        subst hDc0
                        cases hC3 : c3 with
                        | false => exact ⟨tail, by dsimp only [stk3, rest3, stkMul]; simp [hC3]⟩
                        | true => exact ⟨tail.eraseIdx dc', by dsimp only [stk3, rest3, stkMul]; simp [hC3, List.eraseIdx_cons_succ]⟩
                  obtain ⟨tail3, hStk3⟩ := hTop3
                  have hDrop3 : stk3.stack.drop 2 = tail3 := by rw [hStk3]; rfl
                  have hOp3 : runOps (Lower.loadRefOperand smPostMul c [a, b, c] idx lu outerProt).1 stkMul = .ok stk3 := by
                    simpa [Lower.loadRefOperand, c3, stk3, rest3] using hL3.1
                  rw [runOps_append, runOps_append, runOps_append, hRun12]; dsimp only
                  rw [hMul]; dsimp only; rw [hOp3]; dsimp only
                  have hCBS : ANF.Eval.callBuiltinStateful? cp "mulDiv" [.vBigint ia, .vBigint ib, .vBigint ic] =
                      ANF.Eval.callBuiltin? "mulDiv" [.vBigint ia, .vBigint ib, .vBigint ic] :=
                    callBuiltinStateful_of_not_extract (by decide +kernel)
                  have hDiv := runOps_div_step (ia * ib) ic stk3 tail3 hStk3
                  by_cases hIc0 : ic = 0
                  · right
                    subst hIc0
                    refine ⟨.divByZero, .divByZero, ?_, hDiv.2 rfl⟩
                    rw [evalValuePS_call_helper]
                    simp [lookupRef_of_lookupBinding_h hLa hSha, lookupRef_of_lookupBinding_h hLb hShb, lookupRef_of_lookupBinding_h hLc hShc,
                      hCBS, ANF.Eval.callBuiltin?, Bind.bind, Except.bind, Pure.pure, Except.pure]
                  · left
                    have hAnfOk : ANF.Eval.callBuiltin? "mulDiv" [.vBigint ia, .vBigint ib, .vBigint ic] =
                        .ok (some (.vBigint ((ia * ib).tdiv ic))) := by
                      simp [ANF.Eval.callBuiltin?, beq_false_of_ne hIc0, Pure.pure, Except.pure]
                    have hPop3 := statefulInv_popN hL3.2.2 2
                    have hPop3' : StatefulInv cp
                        ((Lower.loadRefOperand smPostMul c [a, b, c] idx lu outerProt).2.popN 2)
                        ((bringToTopSTags tPostMul dc c3).drop 2) anf { stk3 with stack := tail3 } := by
                      simpa [Lower.loadRefOperand, c3, stk3, rest3, hDrop3] using hPop3
                    have hInvPop : SStateInv props cp γP st.γProp
                        ((Lower.loadRefOperand smPostMul c [a, b, c] idx lu outerProt).2.popN 2)
                        ((bringToTopSTags tPostMul dc c3).drop 2) st.untouched st.γB anf { stk3 with stack := tail3 } :=
                      ⟨hPop3', by simp [stk3, stkMul, hAlt2, hInv.altEmpty], hInv.propsInv, hInv.tBind, hInv.tParam, hInv.tProp⟩
                    have hInvF := sStateInv_push_bind_helper hInvPop bn (.vBigint ((ia * ib).tdiv ic)) .tInt trivial
                    refine ⟨anf.addBinding bn (.vBigint ((ia * ib).tdiv ic)),
                      { stk3 with stack := .vBigint ((ia * ib).tdiv ic) :: tail3 },
                      by rw [evalValuePS_call_helper]; simp [lookupRef_of_lookupBinding_h hLa hSha, lookupRef_of_lookupBinding_h hLb hShb, lookupRef_of_lookupBinding_h hLc hShc, hCBS, hAnfOk, Bind.bind, Except.bind, Pure.pure, Except.pure],
                      hDiv.1 hIc0, by simpa [StackState.push, p1, p2, smPostMul, tPostMul, c1, c2, c3, t1, t2] using hInvF⟩
                · simp [tPostMul, t2, c2, t1, c1, hTgc] at hChk
          · simp [t1, c1, hTgb] at hChk
    · simp [hTga] at hChk
  · -- clamp
    rename_i val lo hi
    cases hDv : st.sm.depth? val with | none => simp [hDv] at hChk | some dv =>
    cases hTv : lookupType st.γB val with | none => simp [hDv, hTv] at hChk | some tv => cases tv with | tBool | tBytes => simp [hDv, hTv] at hChk | tInt =>
    cases hTl : lookupType st.γB lo with | none => simp [hDv, hTv, hTl] at hChk | some tl => cases tl with | tBool | tBytes => simp [hDv, hTv, hTl] at hChk | tInt =>
    cases hTh : lookupType st.γB hi with | none => simp [hDv, hTv, hTl, hTh] at hChk | some th => cases th with | tBool | tBytes => simp [hDv, hTv, hTl, hTh] at hChk | tInt =>
    simp only [hDv, hTv, hTl, hTh] at hChk
    by_cases hTgv : (st.tags[dv]? == some .bind) = true
    · simp only [hTgv, ↓reduceIte] at hChk
      let c1 := Lower.operandConsume lu outerProt val [val, lo, hi] idx
      let p1 := Lower.loadRefOperand st.sm val [val, lo, hi] idx lu outerProt
      let t1 := bringToTopSTags st.tags dv c1
      cases hDl : p1.2.depth? lo with
      | none => simp [p1, hDl] at hChk
      | some dl =>
          simp only [p1, hDl] at hChk
          by_cases hTgl : (t1[dl]? == some .bind) = true
          · simp only [t1, c1, hTgl, ↓reduceIte] at hChk
            let c2 := Lower.operandConsume lu outerProt lo [val, lo, hi] idx
            let p2 := Lower.loadRefOperand p1.2 lo [val, lo, hi] idx lu outerProt
            let t2 := bringToTopSTags t1 dl c2
            let smPostMax : StackMap := (p2.2.popN 2).push "_clamp_intermediate"
            let tPostMax : List STag := .dead :: t2.drop 2
            cases hDh : smPostMax.depth? hi with
            | none => simp [smPostMax, p2, p1, hDh] at hChk
            | some dh =>
                simp only [smPostMax, p2, p1, hDh] at hChk
                by_cases hTgh : (tPostMax[dh]? == some .bind) = true
                · simp only [tPostMax, t2, c2, t1, c1, hTgh, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                  have hTghEq : tPostMax[dh]? = some .bind := beq_iff_eq.mp hTgh
                  rw [lowerValueP_call_clamp]
                  have hNo : noFlatIfTokens (p1.1 ++ p2.1 ++ [.opcode "OP_MAX"] ++
                      (Lower.loadRefOperand smPostMax hi [val, lo, hi] idx lu outerProt).1 ++ [.opcode "OP_MIN"]) = true := by
                    simp only [p1, p2, smPostMax, noFlatIfTokens_append, noFlatIfTokens_loadRefOperand]; simp [noFlatIfTokens]
                  refine ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNo, ?_⟩
                  obtain ⟨vv, hLv, hShv, hMv⟩ := hInv.tBind val .tInt hTv
                  obtain ⟨vl, hLl, hShl, hMl⟩ := hInv.tBind lo .tInt hTl
                  obtain ⟨vh, hLh, hShh, hMh⟩ := hInv.tBind hi .tInt hTh
                  cases vv with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMv | vBigint iv =>
                  cases vl with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMl | vBigint il =>
                  cases vh with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMh | vBigint ih =>
                  have hCntEq : val = lo → 2 ≤ ([val, lo, hi].filter (· == val)).length := by
                    intro h; subst h; simp only [List.filter_cons, beq_self_eq_true, ↓reduceIte, List.length_cons]; omega
                  obtain ⟨stk2, tail, hRun12, hStk2, hAlt2, hInvPop2⟩ :=
                    runOps_loadTwoOperandsS hInv.stkInv hDv (beq_iff_eq.mp hTgv) hLv hLl hCntEq hDl (beq_iff_eq.mp hTgl)
                  have hMax := runOps_max_step iv il stk2 tail hStk2
                  let stkMax : StackState := { stk2 with stack := .vBigint (max iv il) :: tail }
                  have hInvMax : StatefulInv cp smPostMax tPostMax anf stkMax := by
                    have := statefulInv_push_dead hInvPop2 "_clamp_intermediate" (.vBigint (max iv il))
                    simpa [smPostMax, tPostMax, p2, c2, t2, stkMax, StackState.push] using this
                  let c3 := Lower.operandConsume lu outerProt hi [val, lo, hi] idx
                  have hL3 := runOps_loadBind c3 hInvMax hDh hTghEq hLh
                  let rest3 := if c3 then stkMax.stack.eraseIdx dh else stkMax.stack
                  let stk3 : StackState := { stkMax with stack := .vBigint ih :: rest3 }
                  have hDhNe0 : dh ≠ 0 := by intro h0; rw [h0] at hTghEq; simp [tPostMax] at hTghEq
                  have hTop3 : ∃ tail3, stk3.stack = .vBigint ih :: .vBigint (max iv il) :: tail3 := by
                    cases hDh0 : dh with
                    | zero => exact absurd hDh0 hDhNe0
                    | succ dh' =>
                        subst hDh0
                        cases hC3 : c3 with
                        | false => exact ⟨tail, by dsimp only [stk3, rest3, stkMax]; simp [hC3]⟩
                        | true => exact ⟨tail.eraseIdx dh', by dsimp only [stk3, rest3, stkMax]; simp [hC3, List.eraseIdx_cons_succ]⟩
                  obtain ⟨tail3, hStk3⟩ := hTop3
                  have hDrop3 : stk3.stack.drop 2 = tail3 := by rw [hStk3]; rfl
                  have hOp3 : runOps (Lower.loadRefOperand smPostMax hi [val, lo, hi] idx lu outerProt).1 stkMax = .ok stk3 := by
                    simpa [Lower.loadRefOperand, c3, stk3, rest3] using hL3.1
                  rw [runOps_append, runOps_append, runOps_append, hRun12]; dsimp only
                  rw [hMax]; dsimp only; rw [hOp3]; dsimp only
                  have hMin := runOps_min_step (max iv il) ih stk3 tail3 hStk3
                  have hCBS : ANF.Eval.callBuiltinStateful? cp "clamp" [.vBigint iv, .vBigint il, .vBigint ih] =
                      ANF.Eval.callBuiltin? "clamp" [.vBigint iv, .vBigint il, .vBigint ih] :=
                    callBuiltinStateful_of_not_extract (by decide +kernel)
                  left
                  have hPop3 := statefulInv_popN hL3.2.2 2
                  have hPop3' : StatefulInv cp
                      ((Lower.loadRefOperand smPostMax hi [val, lo, hi] idx lu outerProt).2.popN 2)
                      ((bringToTopSTags tPostMax dh c3).drop 2) anf { stk3 with stack := tail3 } := by
                    simpa [Lower.loadRefOperand, c3, stk3, rest3, hDrop3] using hPop3
                  have hInvPop : SStateInv props cp γP st.γProp
                      ((Lower.loadRefOperand smPostMax hi [val, lo, hi] idx lu outerProt).2.popN 2)
                      ((bringToTopSTags tPostMax dh c3).drop 2) st.untouched st.γB anf { stk3 with stack := tail3 } :=
                    ⟨hPop3', by simp [stk3, stkMax, hAlt2, hInv.altEmpty], hInv.propsInv, hInv.tBind, hInv.tParam, hInv.tProp⟩
                  have hInvF := sStateInv_push_bind_helper hInvPop bn (.vBigint (min (max iv il) ih)) .tInt trivial
                  refine ⟨anf.addBinding bn (.vBigint (min (max iv il) ih)),
                    { stk3 with stack := .vBigint (min (max iv il) ih) :: tail3 },
                    by rw [evalValuePS_call_helper]; simp [lookupRef_of_lookupBinding_h hLv hShv, lookupRef_of_lookupBinding_h hLl hShl, lookupRef_of_lookupBinding_h hLh hShh, hCBS, ANF.Eval.callBuiltin?, Bind.bind, Except.bind, Pure.pure, Except.pure],
                    hMin, by simpa [StackState.push, p1, p2, smPostMax, tPostMax, c1, c2, c3, t1, t2] using hInvF⟩
                · simp [tPostMax, t2, c2, t1, c1, hTgh] at hChk
          · simp [t1, c1, hTgl] at hChk
    · simp [hTgv] at hChk
  · -- sign
    rename_i x
    cases hDx : st.sm.depth? x with | none => simp [hDx] at hChk | some dx =>
    cases hTx : lookupType st.γB x with | none => simp [hDx, hTx] at hChk | some tx => cases tx with | tBool | tBytes => simp [hDx, hTx] at hChk | tInt =>
    simp only [hDx, hTx] at hChk
    by_cases hTgx : (st.tags[dx]? == some .bind) = true
    · simp only [hTgx, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
      have hTgxEq : st.tags[dx]? = some .bind := beq_iff_eq.mp hTgx
      rw [lowerValueP_call_sign]
      have hS1 := structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_loadRefLive st.sm x idx lu outerProt)
      have hS2 : structureFlatIfs [.opcode "OP_DUP", .ifOp [.opcode "OP_DUP", .opcode "OP_ABS", .swap, .opcode "OP_DIV"] none] =
          some [.opcode "OP_DUP", .ifOp [.opcode "OP_DUP", .opcode "OP_ABS", .swap, .opcode "OP_DIV"] none] := by
        have hA : structureFlatIfs [.opcode "OP_DUP"] = some [.opcode "OP_DUP"] :=
          structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
        have hB : structureFlatIfs [.ifOp [.opcode "OP_DUP", .opcode "OP_ABS", .swap, .opcode "OP_DIV"] none] =
            some [.ifOp [.opcode "OP_DUP", .opcode "OP_ABS", .swap, .opcode "OP_DIV"] none] :=
          structureFlatIfs_ifOp_none_of_noFlat (by simp [noFlatIfTokens])
        exact structureFlatIfs_append hA hB
      refine ⟨rfl, rfl, _, structureFlatIfs_append hS1 hS2, ?_⟩
      obtain ⟨vx, hLx, hShx, hMx⟩ := hInv.tBind x .tInt hTx
      cases vx with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMx | vBigint ix =>
      let c := !Lower.listContains outerProt x && Lower.isLastUse lu x idx
      have hL1 := runOps_loadBind c hInv.stkInv hDx hTgxEq hLx
      let rest1 := if c then stk.stack.eraseIdx dx else stk.stack
      let stk1 : StackState := { stk with stack := .vBigint ix :: rest1 }
      have hOp1 : runOps (Lower.loadRefLive st.sm x idx lu outerProt).1 stk = .ok stk1 := by
        simpa [Lower.loadRefLive, c, stk1, rest1] using hL1.1
      rw [runOps_append, hOp1]; dsimp only
      have hCBS : ANF.Eval.callBuiltinStateful? cp "sign" [.vBigint ix] =
          ANF.Eval.callBuiltin? "sign" [.vBigint ix] :=
        callBuiltinStateful_of_not_extract (by decide +kernel)
      have ⟨hAnfB, hStkB⟩ := runOps_sign_body ix stk1 rest1 rfl
      left
      have hPop1 := statefulInv_popN hL1.2.2 1
      have hInvPop : SStateInv props cp γP st.γProp
          ((Lower.loadRefLive st.sm x idx lu outerProt).2.popN 1)
          ((bringToTopSTags st.tags dx c).drop 1) st.untouched st.γB anf { stk1 with stack := rest1 } :=
        ⟨by simpa [Lower.loadRefLive, c, stk1, rest1] using hPop1,
         hInv.altEmpty, hInv.propsInv, hInv.tBind, hInv.tParam, hInv.tProp⟩
      let sgn : Int := if ix = 0 then 0 else if ix > 0 then 1 else -1
      have hInvF := sStateInv_push_bind_helper hInvPop bn (.vBigint sgn) .tInt trivial
      refine ⟨anf.addBinding bn (.vBigint sgn), { stk1 with stack := .vBigint sgn :: rest1 },
        by rw [evalValuePS_call_helper]; simp [lookupRef_of_lookupBinding_h hLx hShx, hCBS, hAnfB, sgn, Bind.bind, Except.bind, Pure.pure, Except.pure],
        hStkB, by simpa [StackState.push, c] using hInvF⟩
    · simp [hTgx] at hChk
  · -- __array_access (F-1420 / F-0166)
    rename_i data idxRef
    cases hDa : st.sm.depth? data with | none => simp [hDa] at hChk | some da =>
    cases hTa : lookupType st.γB data with | none => simp [hDa, hTa] at hChk | some ta => cases ta with | tInt | tBool => simp [hDa, hTa] at hChk | tBytes =>
    cases hTb : lookupType st.γB idxRef with | none => simp [hDa, hTa, hTb] at hChk | some tb => cases tb with | tBool | tBytes => simp [hDa, hTa, hTb] at hChk | tInt =>
    simp only [hDa, hTa, hTb] at hChk
    by_cases hTga : (st.tags[da]? == some .bind) = true
    · simp only [hTga, ↓reduceIte] at hChk
      let c1 := Lower.operandConsume lu outerProt data [data, idxRef] idx
      let p1 := Lower.loadRefOperand st.sm data [data, idxRef] idx lu outerProt
      let t1 := bringToTopSTags st.tags da c1
      cases hDb : p1.2.depth? idxRef with
      | none => simp [p1, hDb] at hChk
      | some db =>
          simp only [p1, hDb] at hChk
          by_cases hTgb : (t1[db]? == some .bind) = true
          · simp only [t1, c1, hTgb, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_call_arrayAccess]
            have hNo : noFlatIfTokens ((Lower.lowerArgsLive idx lu outerProt [data, idxRef] st.sm [data, idxRef]).1 ++
                [.opcode "OP_SPLIT", .nip, .push (.bigint 1), .opcode "OP_SPLIT", .drop,
                 .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"]) = true := by
              simp only [Lower.lowerArgsLive, List.append_nil, noFlatIfTokens_append, noFlatIfTokens_loadRefOperand]
              simp [noFlatIfTokens]
            refine ⟨by simp [Lower.lowerArgsLive], rfl, _, structureFlatIfs_of_noFlatIfTokens hNo, ?_⟩
            obtain ⟨va, hLa, hSha, hMa⟩ := hInv.tBind data .tBytes hTa
            obtain ⟨vb, hLb, hShb, hMb⟩ := hInv.tBind idxRef .tInt hTb
            cases va with | vBigint _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMa | vBytes bs =>
            cases vb with | vBool _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMb | vBigint ib =>
            have hCntEq : data = idxRef → 2 ≤ ([data, idxRef].filter (· == data)).length := by
              intro h; subst h; simp [List.filter]
            obtain ⟨stk2, tail, hRun12, hStk2, hAlt2, hInvPop⟩ :=
              runOps_loadTwoOperandsS hInv.stkInv hDa (beq_iff_eq.mp hTga) hLa hLb hCntEq hDb (beq_iff_eq.mp hTgb)
            simp only [Lower.lowerArgsLive, List.append_nil]
            rw [runOps_append, hRun12]; dsimp only
            have hCBS : ANF.Eval.callBuiltinStateful? cp "__array_access" [.vBytes bs, .vBigint ib]
                anf.txCtx (props.any fun p => !p.readonly) =
                ANF.Eval.callBuiltin? "__array_access" [.vBytes bs, .vBigint ib] := by
              rw [callBuiltinStateful_of_not_extract (by decide +kernel)]; rfl
            rcases runOps_arrayAccess_body bs ib stk2 tail hStk2 with
              ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
            · left
              have hSInvPop : SStateInv props cp γP st.γProp
                  ((Lower.loadRefOperand p1.2 idxRef [data, idxRef] idx lu outerProt).2.popN 2)
                  ((bringToTopSTags t1 db (Lower.operandConsume lu outerProt idxRef [data, idxRef] idx)).drop 2)
                  st.untouched st.γB anf { stk2 with stack := tail } :=
                ⟨hInvPop, by simp [hAlt2, hInv.altEmpty], hInv.propsInv, hInv.tBind, hInv.tParam, hInv.tProp⟩
              have hInvF := sStateInv_push_bind_helper hSInvPop bn vRes .tInt hMatchRes
              refine ⟨anf.addBinding bn vRes, { stk2 with stack := vRes :: tail },
                by rw [evalValuePS_call_helper]; simp [lookupRef_of_lookupBinding_h hLa hSha, lookupRef_of_lookupBinding_h hLb hShb, hCBS, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure],
                hStkB, by simpa [StackState.push, p1, c1, t1] using hInvF⟩
            · right
              refine ⟨e1, e2, ?_, hStkErr⟩
              rw [evalValuePS_call_helper]
              simp [lookupRef_of_lookupBinding_h hLa hSha, lookupRef_of_lookupBinding_h hLb hShb, hCBS, hAnfErr,
                Bind.bind, Except.bind, Pure.pure, Except.pure]
          · simp [t1, c1, hTgb] at hChk
    · simp [hTga] at hChk
  · simp at hChk

/-! ## 3. Stateful Bounded Loop Helpers -/

theorem lowerValueP_nonCF_indep_stateful (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat))
    (outerProt localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn : String) (v : ANFValue)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) (stateProt : List String)
    (inInlinedHelper : Bool) (declaredArm : Option Lower.DeclaredArm)
    (hNonCF : match v with | .ifVal _ _ _ _ | .loop _ _ _ _ _ | .methodCall _ _ _ => False | _ => True) :
    Lower.lowerValueP progMethods props budget idx lu outerProt localBindings
      constInts sm bn v rawSlots insideBranch arrayElems stateProt inInlinedHelper declaredArm =
    Lower.lowerValueP progMethods props budget idx lu outerProt localBindings
      constInts sm bn v rawSlots insideBranch arrayElems stateProt false none := by
  cases v with
  | ifVal _ _ _ _ | loop _ _ _ _ _ | methodCall _ _ _ => exact False.elim hNonCF
  | loadConst c => cases c <;> (unfold Lower.lowerValueP; rfl)
  | _ => unfold Lower.lowerValueP; rfl

theorem lowerBindingsP_dropRebinds_none (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (lu : List (String × Nat))
    (outerProt : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) (stateProt : List String)
    (inInlinedHelper : Bool) :
    ∀ (bs : List ANFBinding) (idx : Nat) (localBindings : List String) (sm : StackMap),
      Lower.lowerBindingsP progMethods props budget idx lu outerProt localBindings constInts
        sm bs rawSlots insideBranch arrayElems stateProt inInlinedHelper none true =
      Lower.lowerBindingsP progMethods props budget idx lu outerProt localBindings constInts
        sm bs rawSlots insideBranch arrayElems stateProt inInlinedHelper none false
  | [], _, _, _ => by unfold Lower.lowerBindingsP; rfl
  | (.mk name v _) :: rest, idx, localBindings, sm => by
      conv => lhs; unfold Lower.lowerBindingsP
      conv => rhs; unfold Lower.lowerBindingsP
      simp only [Lower.dropRebindPredecessors, ↓reduceIte, Bool.false_eq_true, List.append_nil]
      rw [lowerBindingsP_dropRebinds_none progMethods props budget lu outerProt constInts
        rawSlots insideBranch arrayElems stateProt inInlinedHelper rest]

theorem lowerValueP_loop_stateful (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat))
    (outerProt localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn : String)
    (count : Nat) (body : List ANFBinding) (iterVar : String) (start step : Int)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) (stateProt : List String := [])
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none) :
    Lower.lowerValueP progMethods props budget idx lu outerProt localBindings
      constInts sm bn (.loop count body iterVar start step) rawSlots insideBranch arrayElems stateProt
      inInlinedHelper declaredArm =
    (let baseOuterRefs := Lower.bodyOuterRefs body iterVar
     let helperOuterRefs := Lower.bodyHelperOuterRefs progMethods props body iterVar
     let outerRefs :=
       match helperOuterRefs with
       | [] => baseOuterRefs
       | _ :: _ => baseOuterRefs ++ helperOuterRefs.filter (fun r => !Lower.listContains baseOuterRefs r)
     let naturalLU := Lower.extendLastUsesForHelpers progMethods props body (Lower.computeLastUses body)
     let nonFinalLU := Lower.clampLastUsesForOuter naturalLU outerRefs body.length
     let usedAfterLoop := outerRefs.filter fun r =>
       Lower.listContains outerProt r ||
       match Lower.lastUsesLookup lu r with
       | some idx' => decide (idx' > idx)
       | none      => false
     let finalLU :=
       match usedAfterLoop with
       | []     => naturalLU
       | _ :: _ => Lower.clampLastUsesForOuter naturalLU usedAfterLoop body.length
     let loopLocal := localBindings ++ body.map (fun b => b.name)
     let loopStateProt :=
       if Lower.bindingsHaveGetStateScript body then Lower.mutablePropNames props else []
     let (ops, smPostLoop) :=
       Lower.lowerLoopItersP progMethods props budget finalLU nonFinalLU
         loopLocal constInts body iterVar count sm count rawSlots insideBranch
         arrayElems start step loopStateProt inInlinedHelper declaredArm
     (ops, smPostLoop, localBindings)) := by
  unfold Lower.lowerValueP; rfl

theorem lowerLoopItersP_zero (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (finalLU nonFinalLU : List (String × Nat))
    (loopLocal : List String) (constInts : List (String × Int))
    (body : List ANFBinding) (iterVar : String) (totalCount : Nat) (sm : StackMap)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) (start step : Int)
    (stateProt : List String := [])
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none) :
    Lower.lowerLoopItersP progMethods props budget finalLU nonFinalLU
      loopLocal constInts body iterVar totalCount sm 0 rawSlots insideBranch
      arrayElems start step stateProt inInlinedHelper declaredArm = ([], sm) := by
  unfold Lower.lowerLoopItersP; rfl

theorem lowerLoopItersP_succ (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (finalLU nonFinalLU : List (String × Nat))
    (loopLocal : List String) (constInts : List (String × Int))
    (body : List ANFBinding) (iterVar : String) (totalCount : Nat) (sm : StackMap)
    (rem : Nat) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) (start step : Int)
    (stateProt : List String := [])
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none) :
    Lower.lowerLoopItersP progMethods props budget finalLU nonFinalLU
      loopLocal constInts body iterVar totalCount sm (rem + 1) rawSlots insideBranch
      arrayElems start step stateProt inInlinedHelper declaredArm =
    (let i : Nat := totalCount - (rem + 1)
     let iVal : Int :=
       if start == 0 && step == 1 then Int.ofNat i
       else start + Int.ofNat i * step
     let lu := if rem == 0 then finalLU else nonFinalLU
     let shadowed := sm.countName iterVar
     let smIter := sm.push iterVar
     let (iterBodyOps, smAfter) :=
       Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
         smIter body rawSlots insideBranch arrayElems stateProt inInlinedHelper declaredArm true
     let (dropOps, smClean) := Lower.iterVarCleanup smAfter iterVar inInlinedHelper shadowed
     let (restOps, smEnd) :=
       Lower.lowerLoopItersP progMethods props budget finalLU nonFinalLU
         loopLocal constInts body iterVar totalCount smClean rem rawSlots insideBranch
         arrayElems start step stateProt inInlinedHelper declaredArm
     ([StackOp.push (.bigint iVal)] ++ iterBodyOps ++ dropOps ++ restOps, smEnd)) := by
  conv => lhs; unfold Lower.lowerLoopItersP

theorem iterVal_eq (start step : Int) (i : Nat) :
    (if start == 0 && step == 1 then Int.ofNat i else start + Int.ofNat i * step) =
      start + Int.ofNat i * step := by
  by_cases h : (start == 0 && step == 1) = true
  · simp only [h, ↓reduceIte]
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    rcases h with ⟨rfl, rfl⟩; omega
  · simp [h]

def maskParamTags : StackMap → List STag → String → List STag
  | [], _, _ => []
  | _, [], _ => []
  | some m :: smRest, .param :: tRest, nm =>
      (if m == nm then .dead else .param) :: maskParamTags smRest tRest nm
  | _ :: smRest, t :: tRest, nm =>
      t :: maskParamTags smRest tRest nm

theorem length_maskParamTags : ∀ (sm : StackMap) (tags : List STag) (nm : String),
    tags.length = sm.length → (maskParamTags sm tags nm).length = sm.length
  | [], [], _, _ => rfl
  | _ :: _, [], _, h => by simp at h
  | [], _ :: _, _, h => by simp at h
  | none :: smR, _ :: tR, nm, h => by
      simp only [maskParamTags, List.length_cons] at h ⊢
      exact congrArg Nat.succ (length_maskParamTags smR tR nm (Nat.succ.inj h))
  | some m :: smR, t :: tR, nm, h => by
      cases t <;> simp only [maskParamTags, List.length_cons] at h ⊢ <;>
        exact congrArg Nat.succ (length_maskParamTags smR tR nm (Nat.succ.inj h))

private theorem getElem?_maskParamTags : ∀ (sm : StackMap) (tags : List STag) (nm : String) (i : Nat),
    tags.length = sm.length →
    (maskParamTags sm tags nm)[i]? =
      match sm[i]?, tags[i]? with
      | some (some m), some .param => some (if m == nm then .dead else .param)
      | some _, some t => some t
      | _, _ => none
  | [], [], _, _, _ => by simp [maskParamTags]
  | _ :: _, [], _, _, h => by simp at h
  | [], _ :: _, _, _, h => by simp at h
  | none :: smR, t :: tR, nm, i, h => by
      cases i with
      | zero => simp [maskParamTags]
      | succ i' =>
          simp only [maskParamTags, List.getElem?_cons_succ]
          exact getElem?_maskParamTags smR tR nm i' (Nat.succ.inj h)
  | some m :: smR, t :: tR, nm, i, h => by
      cases i with
      | zero => cases t <;> simp [maskParamTags]
      | succ i' =>
          cases t <;> simp only [maskParamTags, List.getElem?_cons_succ] <;>
            exact getElem?_maskParamTags smR tR nm i' (Nat.succ.inj h)

theorem sStateInv_push_iterParam {props : List ANFProperty} {cp : ByteArray}
    {γP γProp : List (String × ValType)} {sm : StackMap} {tags : List STag}
    {untouched : List String} {γB : List (String × ValType)}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : SStateInv props cp γP γProp sm tags untouched γB anf stk)
    (iterVar : String) (cur : Int) :
    SStateInv props cp ((iterVar, .tInt) :: γP) γProp
      (sm.push iterVar) (.param :: maskParamTags sm tags iterVar)
      untouched (γB.filter (fun p => p.1 != iterVar))
      (anf.enterLoopIter iterVar cur)
      (stk.push (.vBigint cur)) := by
  refine ⟨?_, hInv.altEmpty, hInv.propsInv, typedBind_enterLoopIter hInv.tBind iterVar cur, ?_, hInv.tProp⟩
  · refine ⟨by simp [StackState.push, Lower.StackMap.push, hInv.stkInv.lenEq],
            by simp [Lower.StackMap.push, length_maskParamTags _ _ _ hInv.stkInv.tagsLenEq], ?_, hInv.stkInv.txCtxEq⟩
    intro i nm hi
    cases i with
    | zero =>
        simp only [Lower.StackMap.push, List.getElem?_cons_zero, Option.some.injEq] at hi
        subst hi
        simp [StackState.push, ANF.Eval.State.lookupParam_enterLoopIter_self]
    | succ i' =>
        simp only [Lower.StackMap.push, List.getElem?_cons_succ] at hi ⊢
        rw [getElem?_maskParamTags sm tags iterVar i' hInv.stkInv.tagsLenEq, hi]
        have hSlot := hInv.stkInv.slotEq i' nm hi
        cases hT : tags[i']? with
        | none => simp
        | some t =>
            cases t with
            | bind => simpa [hT, StackState.push] using hSlot
            | prop => simpa [hT, StackState.push] using hSlot
            | codePart => simpa [hT, StackState.push] using hSlot
            | dead => simp
            | param =>
                by_cases hEq : nm = iterVar
                · simp [hEq]
                · have hBeq : (nm == iterVar) = false := beq_false_of_ne hEq
                  simp only [hBeq, Bool.false_eq_true, ↓reduceIte, StackState.push, List.getElem?_cons_succ,
                    ANF.Eval.State.lookupParam_enterLoopIter_ne anf iterVar nm cur hEq]
                  simpa [hT] using hSlot
  · intro nm t hTy
    unfold lookupType at hTy
    simp only [List.find?_cons] at hTy
    by_cases hEq : iterVar = nm
    · subst hEq
      simp only [beq_self_eq_true, Option.map_some, Option.some.injEq] at hTy
      subst hTy
      exact ⟨.vBigint cur, ANF.Eval.State.lookupParam_enterLoopIter_self anf iterVar cur, trivial⟩
    · have hBeq : (iterVar == nm) = false := beq_false_of_ne hEq
      simp only [hBeq] at hTy
      obtain ⟨v, hLv, hMv⟩ := hInv.tParam nm t hTy
      exact ⟨v, by rw [ANF.Eval.State.lookupParam_enterLoopIter_ne anf iterVar nm cur (Ne.symm hEq)]; exact hLv, hMv⟩

private theorem find?_filter_ne {α : Type} (p : α → Bool) (q : α → Bool) :
    ∀ (xs : List α), (∀ a ∈ xs, p a = true → q a = true) →
      (xs.filter q).find? p = xs.find? p
  | [], _ => rfl
  | a :: xs, h => by
      simp only [List.filter_cons, List.find?_cons]
      by_cases hq : q a = true
      · simp only [hq, ↓reduceIte, List.find?_cons]
        by_cases hp : p a = true
        · simp [hp]
        · simp only [hp]; exact find?_filter_ne p q xs (fun x hx => h x (List.mem_cons_of_mem a hx))
      · simp only [hq, Bool.false_eq_true, ↓reduceIte]
        have hp : p a = false := by
          cases hpa : p a with
          | false => rfl
          | true => exact absurd (h a (List.mem_cons_self ..) hpa) (by simp [hq])
        simp only [hp]
        exact find?_filter_ne p q xs (fun x hx => h x (List.mem_cons_of_mem a hx))

theorem sStateInv_strip_iterParam {props : List ANFProperty} {cp : ByteArray}
    {γP γProp : List (String × ValType)} {sm : StackMap} {tags : List STag}
    {untouched : List String} {γB : List (String × ValType)}
    {anf : ANF.Eval.State} {stk : StackState}
    {iterVar : String}
    (hNotIn : !(γP.any (fun kv => kv.1 == iterVar)) = true)
    (hInv : SStateInv props cp ((iterVar, .tInt) :: γP) γProp sm tags untouched γB anf stk) :
    SStateInv props cp γP γProp sm (maskParamTags sm tags iterVar) untouched
      (γB.filter (fun p => p.1 != iterVar))
      (anf.exitLoopIter iterVar) stk := by
  refine ⟨?_, hInv.altEmpty, hInv.propsInv, typedBind_exitLoopIter hInv.tBind iterVar, ?_, hInv.tProp⟩
  · refine ⟨hInv.stkInv.lenEq, length_maskParamTags _ _ _ hInv.stkInv.tagsLenEq, ?_, hInv.stkInv.txCtxEq⟩
    intro i nm hi
    rw [getElem?_maskParamTags sm tags iterVar i hInv.stkInv.tagsLenEq, hi]
    have hSlot := hInv.stkInv.slotEq i nm hi
    cases hT : tags[i]? with
    | none => simp
    | some t =>
        cases t with
        | bind => simpa [hT] using hSlot
        | prop => simpa [hT] using hSlot
        | codePart => simpa [hT] using hSlot
        | dead => simp
        | param =>
            by_cases hEq : nm = iterVar
            · simp [hEq]
            · have hBeq : (nm == iterVar) = false := beq_false_of_ne hEq
              simp only [hBeq, Bool.false_eq_true, ↓reduceIte,
                ANF.Eval.State.lookupParam_exitLoopIter_ne anf iterVar nm hEq]
              simpa [hT] using hSlot
  · intro nm t hTy
    have hNe : nm ≠ iterVar := by
      intro hEq; subst hEq
      unfold lookupType at hTy
      cases hF : γP.find? (fun kv => kv.1 == nm) with
      | none => simp [hF] at hTy
      | some kv =>
          have hMem := List.mem_of_find?_eq_some hF
          have hPred := List.find?_some hF
          have hAny : γP.any (fun x => x.1 == nm) = true := List.any_eq_true.mpr ⟨kv, hMem, hPred⟩
          simp [hAny] at hNotIn
    have hTy' : lookupType ((iterVar, .tInt) :: γP) nm = some t := by
      unfold lookupType
      simp only [List.find?_cons, beq_false_of_ne (Ne.symm hNe)]
      exact hTy
    obtain ⟨v, hLv, hMv⟩ := hInv.tParam nm t hTy'
    exact ⟨v, by rw [ANF.Eval.State.lookupParam_exitLoopIter_ne anf iterVar nm hNe]; exact hLv, hMv⟩

/-! ## 4. Stateful Private `.methodCall` Helpers -/

theorem lowerValueP_methodCall_some_stateful (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget' idx : Nat) (lu : List (String × Nat))
    (outerProt localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn obj method : String) (args : List String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) (m : ANFMethod)
    (hFind : Lower.lookupMethod progMethods method = some m)
    (hPriv : m.isPublic = false)
    (hNoSurplus : ¬(args.length > m.params.length))
    (stateProt : List String := [])
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none) :
    Lower.lowerValueP progMethods props (budget' + 1) idx lu outerProt localBindings
      constInts sm bn (.methodCall obj method args) rawSlots insideBranch arrayElems stateProt
      inInlinedHelper declaredArm =
    (let (objDropOps, smPostObj) : (List StackOp × StackMap) :=
       match sm.depth? obj with
       | some _ =>
           let (toTop, sm1) := Lower.bringToTop sm obj true
           (toTop ++ [StackOp.drop], sm1.popN 1)
       | none   => ([], sm)
     let paramNames := m.params.map (·.name)
     let placeholderNames := paramNames.map (· ++ "#@arg")
     let (argLoads, smArgsPlaceholder) :=
       Lower.loadAndBindArgsLive idx lu outerProt args smPostObj args placeholderNames
     let smArgs := Lower.renameTopPrefix (paramNames.take args.length).reverse smArgsPlaceholder
     let (smHidden, hiddenNames, hideSuffix) :=
       Lower.hideCallerSlots progMethods props m args.length smArgs
     let helperReads := Lower.helperOuterReads progMethods props m
     let helperProt :=
       helperReads.filter fun n =>
         match Lower.lastUsesLookup lu n with
         | some luIdx => luIdx > idx && (smHidden.depth? n).isSome
         | none       => false
     let bodyOuterProtected :=
       if helperProt.isEmpty then outerProt
       else outerProt ++ helperProt
     let innerLocalBindings := m.body.map (fun b => b.name)
     let bodyLastUses := Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body)
     let bodyConstInts := constInts ++ Lower.collectConstInts m.body
     let bodyRawSlots := rawSlots ++ Lower.collectRawSlots m.body
     let bodyArrayElems := arrayElems ++ Lower.arrayElemsOf m.body
     let bodyStateProt :=
       if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else []
     let (bodyOps, smAfterBody) :=
       Lower.lowerBindingsP progMethods props budget' 0 bodyLastUses bodyOuterProtected
         innerLocalBindings bodyConstInts smHidden m.body bodyRawSlots insideBranch
         bodyArrayElems bodyStateProt true none false
     let resultOnTop : Bool :=
       match m.body.reverse, smAfterBody with
       | (.mk lastName _ _) :: _, some top :: _ => top == lastName
       | _, _ => false
     let smRes := Lower.renameHelperResidue m.name hiddenNames resultOnTop smAfterBody
     let smBound : StackMap :=
       if resultOnTop then
         match smRes with
         | _ :: rest => some bn :: rest
         | [] => []
       else smRes
     let smFinal : StackMap := Lower.unhideCallerSlots hideSuffix smBound
     (objDropOps ++ argLoads ++ bodyOps, smFinal, localBindings)) := by
  unfold Lower.lowerValueP
  simp only [hFind, hPriv, hNoSurplus, Bool.false_eq_true, ↓reduceIte]
  rfl

/-- Decidable argument loader for stateful private `.methodCall` matching
`Lower.loadAndBindArgsLive`: tracks `pushedSm` (bound callee param names on top)
and the surviving outer `(smOuter, tagsOuter)` beneath them. -/
def checkSMethodCallArgs (idx : Nat) (lu : List (String × Nat))
    (outerProt allArgs : List String) (γB : List (String × ValType)) :
    List String → List (String × ValType) → StackMap → StackMap → List STag →
    Option (StackMap × StackMap × List STag)
  | [], [], pushedSm, smOuter, tagsOuter => some (pushedSm, smOuter, tagsOuter)
  | a :: as, (pn, pt) :: pts, pushedSm, smOuter, tagsOuter =>
      let smCur := pushedSm ++ smOuter
      match smCur.depth? a, lookupType γB a with
      | some d, some ta =>
          if d ≥ pushedSm.length && ta == pt then
            let dOuter := d - pushedSm.length
            if tagsOuter[dOuter]? == some .bind then
              let c := Lower.operandConsume lu outerProt a allArgs idx
              let smOuter' := if c then smOuter.eraseIdx dOuter else smOuter
              let tagsOuter' := if c then tagsOuter.eraseIdx dOuter else tagsOuter
              checkSMethodCallArgs idx lu outerProt allArgs γB as pts (some pn :: pushedSm) smOuter' tagsOuter'
            else none
          else none
      | _, _ => none
  | _, _, _, _, _ => none

theorem noFlatIfTokens_loadAndBindArgsLive (idx : Nat) (lu : List (String × Nat))
    (outerProt allArgs : List String) :
    ∀ (args : List String) (pns : List String) (sm : StackMap),
      noFlatIfTokens (Lower.loadAndBindArgsLive idx lu outerProt allArgs sm args pns).1 = true
  | [], _, _ => by simp [Lower.loadAndBindArgsLive, noFlatIfTokens]
  | _ :: _, [], _ => by simp [Lower.loadAndBindArgsLive, noFlatIfTokens]
  | a :: as, pn :: pns, sm => by
      unfold Lower.loadAndBindArgsLive
      dsimp only
      rw [noFlatIfTokens_append, noFlatIfTokens_loadRefOperand,
        noFlatIfTokens_loadAndBindArgsLive idx lu outerProt allArgs as pns]
      rfl

private theorem eraseIdx_append_ge {α : Type} {xs ys : List α} {d : Nat} (hGe : xs.length ≤ d) :
    (xs ++ ys).eraseIdx d = xs ++ ys.eraseIdx (d - xs.length) := by
  induction xs generalizing d with
  | nil => simp
  | cons x xs ih =>
      cases d with
      | zero => simp at hGe
      | succ d' =>
          simp only [List.cons_append, List.eraseIdx_cons_succ, List.length_cons] at hGe ⊢
          rw [ih (by omega)]
          have : d' + 1 - (xs.length + 1) = d' - xs.length := by omega
          rw [this]

theorem statefulInv_eraseIdx {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StatefulInv cp sm tags anf stk) (d : Nat) (hLt : d < sm.length) :
    StatefulInv cp (sm.eraseIdx d) (tags.eraseIdx d) anf
      { stk with stack := stk.stack.eraseIdx d } := by
  refine ⟨by rw [List.length_eraseIdx_of_lt (by rw [hInv.lenEq]; exact hLt),
                 List.length_eraseIdx_of_lt hLt, hInv.lenEq],
          by rw [List.length_eraseIdx_of_lt (by rw [hInv.tagsLenEq]; exact hLt),
                 List.length_eraseIdx_of_lt hLt, hInv.tagsLenEq],
          ?_, hInv.txCtxEq⟩
  intro i nm hi
  rw [getElem?_eraseIdx] at hi
  rw [getElem?_eraseIdx]
  by_cases h : i < d
  · simp only [h, ↓reduceIte] at hi ⊢
    have hSlot := hInv.slotEq i nm hi
    cases hTag : tags[i]? <;> rw [hTag] at hSlot <;>
      simp [getElem?_eraseIdx, h, hSlot]
  · simp only [h, ↓reduceIte] at hi ⊢
    have hSlot := hInv.slotEq (i + 1) nm hi
    cases hTag : tags[i + 1]? <;> rw [hTag] at hSlot <;>
      simp [getElem?_eraseIdx, h, hSlot]

theorem runOps_bringToTop_consume_drop {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState} {nm : String} {d : Nat}
    (hInv : StatefulInv cp sm tags anf stk)
    (hD : sm.depth? nm = some d) :
    (Lower.bringToTop sm nm true).2.popN 1 = sm.eraseIdx d ∧
    runOps ((Lower.bringToTop sm nm true).1 ++ [.drop]) stk =
      .ok { stk with stack := stk.stack.eraseIdx d } ∧
    StatefulInv cp (sm.eraseIdx d) (tags.eraseIdx d) anf
      { stk with stack := stk.stack.eraseIdx d } := by
  have hLt : d < sm.length := (depth?_some_getElem? hD).1
  have hStkLen : stk.stack.length = sm.length := hInv.lenEq
  refine ⟨?_, ?_, statefulInv_eraseIdx hInv d hLt⟩
  · unfold Lower.bringToTop
    rw [hD]
    rcases d with _ | _ | _ | d3
    · cases sm with | nil => simp at hLt | cons x xs => simp [Lower.StackMap.popN]
    · rcases sm with _ | ⟨x0, _ | ⟨x1, xs⟩⟩
      · simp at hLt
      · simp at hLt
      · simp [Lower.StackMap.popN]
    · simp [Lower.StackMap.push, Lower.StackMap.popN, removeAtDepth_eq_eraseIdx]
    · simp [Lower.StackMap.push, Lower.StackMap.popN, removeAtDepth_eq_eraseIdx]
  · unfold Lower.bringToTop
    rw [hD]
    rcases d with _ | _ | _ | d3
    · cases hS : stk.stack with
      | nil => rw [hS] at hStkLen; simp at hStkLen; omega
      | cons v0 r =>
          cases stk; simp only at hS; subst hS
          simp [runOps, stepNonIf, applyDrop]
    · rcases hS : stk.stack with _ | ⟨v0, _ | ⟨v1, r⟩⟩ <;>
        try (rw [hS] at hStkLen; simp at hStkLen; omega)
      cases sm with | nil => simp at hLt | cons x0 xs =>
      cases xs with | nil => simp at hLt | cons x1 xs' =>
      cases stk; simp only at hS; subst hS
      simp [runOps, stepNonIf, applySwap, applyDrop]
    · rcases hS : stk.stack with _ | ⟨v0, _ | ⟨v1, _ | ⟨v2, r⟩⟩⟩ <;>
        try (rw [hS] at hStkLen; simp at hStkLen; omega)
      cases stk; simp only at hS; subst hS
      simp [runOps, stepNonIf, applyRot, applyDrop]
    · have hLtS : d3 + 3 < stk.stack.length := by omega
      have hNotLe : ¬(stk.stack.length ≤ d3 + 3) := by omega
      simp [runOps, stepNonIf, applyRoll, applyDrop, hNotLe]

theorem runOps_loadAndBindArgsS (idx : Nat) (lu : List (String × Nat))
    (outerProt allArgs : List String) (cp : ByteArray) (γB : List (String × ValType))
    (anf : ANF.Eval.State) (hTB : TypedBind γB anf) :
    ∀ (args : List String) (ΓC : List (String × ValType))
      (pushedSm smOuter : StackMap) (tagsOuter : List STag)
      (pushedVals outerVals : List Value)
      (pushedSm' smOuter' : StackMap) (tagsOuter' : List STag)
      (stk : StackState),
      pushedVals.length = pushedSm.length →
      stk.stack = pushedVals ++ outerVals →
      StatefulInv cp smOuter tagsOuter anf { stk with stack := outerVals } →
      checkSMethodCallArgs idx lu outerProt allArgs γB args ΓC pushedSm smOuter tagsOuter =
        some (pushedSm', smOuter', tagsOuter') →
      let pns := ΓC.map Prod.fst
      let res := Lower.loadAndBindArgsLive idx lu outerProt allArgs (pushedSm ++ smOuter) args pns
      res.2 = pushedSm' ++ smOuter' ∧
      pushedSm' = (ΓC.map (fun kv => some kv.1)).reverse ++ pushedSm ∧
      ∃ argVals outerVals',
        ANF.Eval.bindCallArgs anf args pns = .ok (List.zip pns argVals) ∧
        argVals.length = args.length ∧
        (∀ (i : Nat) (pn : String) (pt : ValType) (v : Value),
          ΓC[i]? = some (pn, pt) → argVals[i]? = some v → valMatchesType v pt) ∧
        runOps res.1 stk = .ok { stk with stack := argVals.reverse ++ pushedVals ++ outerVals' } ∧
        StatefulInv cp smOuter' tagsOuter' anf { stk with stack := outerVals' }
  | [], [], pushedSm, smOuter, tagsOuter, pushedVals, outerVals, pushedSm', smOuter', tagsOuter', stk,
      _, hStk, hOutInv, hChk => by
      simp only [checkSMethodCallArgs, Option.some.injEq, Prod.mk.injEq] at hChk
      rcases hChk with ⟨rfl, rfl, rfl⟩
      refine ⟨rfl, by simp, [], outerVals, rfl, rfl, by intro i _ _ _ _ h; simp at h, ?_, hOutInv⟩
      cases stk; simp only at hStk; subst hStk; simp [Lower.loadAndBindArgsLive, runOps]
  | a :: as, (pn, pt) :: pts, pushedSm, smOuter, tagsOuter, pushedVals, outerVals, pushedSm', smOuter', tagsOuter', stk,
      hPLen, hStk, hOutInv, hChk => by
      unfold checkSMethodCallArgs at hChk
      dsimp only at hChk
      cases hDa : (pushedSm ++ smOuter).depth? a with
      | none => simp [hDa] at hChk
      | some d =>
          cases hTa : lookupType γB a with
          | none => simp [hDa, hTa] at hChk
          | some ta =>
              simp only [hDa, hTa] at hChk
              by_cases hCond1 : (decide (d ≥ pushedSm.length) && (ta == pt)) = true
              · simp only [hCond1, ↓reduceIte] at hChk
                simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hCond1
                obtain ⟨hGe, rfl⟩ := hCond1
                let dOuter := d - pushedSm.length
                by_cases hTagO : (tagsOuter[dOuter]? == some .bind) = true
                · simp only [dOuter, hTagO, ↓reduceIte] at hChk
                  have hTagOEq : tagsOuter[dOuter]? = some .bind := beq_iff_eq.mp hTagO
                  obtain ⟨va, hLa, hSha, hMa⟩ := hTB a ta hTa
                  let c := Lower.operandConsume lu outerProt a allArgs idx
                  have hFullInv : StatefulInv cp (pushedSm ++ smOuter)
                      (List.replicate pushedSm.length .dead ++ tagsOuter) anf stk := by
                    refine ⟨by simp [hStk, hPLen, hOutInv.lenEq],
                            by simp [hOutInv.tagsLenEq], ?_, hOutInv.txCtxEq⟩
                    intro i nm hi
                    by_cases hLt : i < pushedSm.length
                    · rw [List.getElem?_append_left (by simp [hLt]), List.getElem?_replicate]
                      simp [hLt]
                    · have hGeI : pushedSm.length ≤ i := by omega
                      have hAtSm : smOuter[i - pushedSm.length]? = some (some nm) := by
                        rwa [List.getElem?_append_right hGeI] at hi
                      have hAtTag : (List.replicate pushedSm.length STag.dead ++ tagsOuter)[i]? = tagsOuter[i - pushedSm.length]? := by
                        rw [List.getElem?_append_right (by simp; omega)]; simp
                      have hAtStk : stk.stack[i]? = outerVals[i - pushedSm.length]? := by
                        rw [hStk, List.getElem?_append_right (by omega), hPLen]
                      rw [hAtTag, hAtStk]
                      exact hOutInv.slotEq (i - pushedSm.length) nm hAtSm
                  have hTagFull : (List.replicate pushedSm.length STag.dead ++ tagsOuter)[d]? = some .bind := by
                    rw [List.getElem?_append_right (by simp; omega)]
                    simpa [dOuter] using hTagOEq
                  have hLoad := runOps_loadBind c hFullInv hDa hTagFull hLa
                  have hSmErase : (if c then (pushedSm ++ smOuter).eraseIdx d else pushedSm ++ smOuter) =
                      pushedSm ++ (if c then smOuter.eraseIdx dOuter else smOuter) := by
                    cases c <;> simp [eraseIdx_append_ge hGe, dOuter]
                  have hStkErase : (if c then stk.stack.eraseIdx d else stk.stack) =
                      pushedVals ++ (if c then outerVals.eraseIdx dOuter else outerVals) := by
                    rw [hStk]
                    cases c <;> simp [eraseIdx_append_ge (by omega : pushedVals.length ≤ d), hPLen, dOuter]
                  let smOuter1 := if c then smOuter.eraseIdx dOuter else smOuter
                  let tagsOuter1 := if c then tagsOuter.eraseIdx dOuter else tagsOuter
                  let outerVals1 := if c then outerVals.eraseIdx dOuter else outerVals
                  have hOutInv1 : StatefulInv cp smOuter1 tagsOuter1 anf { stk with stack := outerVals1 } := by
                    cases hc : c with
                    | false => simpa [smOuter1, tagsOuter1, outerVals1, hc] using hOutInv
                    | true =>
                        have hDLt : dOuter < smOuter.length := by
                          have h1 := (depth?_some_getElem? hDa).1
                          simp at h1; omega
                        simpa [smOuter1, tagsOuter1, outerVals1, hc] using
                          statefulInv_eraseIdx hOutInv dOuter hDLt
                  let stk1 : StackState := { stk with stack := (va :: pushedVals) ++ outerVals1 }
                  have hLoadRun : runOps (Lower.loadRefOperand (pushedSm ++ smOuter) a allArgs idx lu outerProt).1 stk = .ok stk1 := by
                    simpa [Lower.loadRefOperand, c, stk1, outerVals1, hStkErase] using hLoad.1
                  have hIH := runOps_loadAndBindArgsS idx lu outerProt allArgs cp γB anf hTB
                    as pts (some pn :: pushedSm) smOuter1 tagsOuter1 (va :: pushedVals) outerVals1
                    pushedSm' smOuter' tagsOuter' stk1
                    (by simp [hPLen]) rfl hOutInv1 hChk
                  obtain ⟨hSmEnd, hPushEq, moreVals, outerVals', hBindMore, hLenMore, hMatchMore, hRunMore, hOutInvEnd⟩ := hIH
                  unfold Lower.loadAndBindArgsLive
                  simp only [List.map_cons]
                  have hB2 : (Lower.loadRefOperand (pushedSm ++ smOuter) a allArgs idx lu outerProt).2 =
                      some a :: (if c then (pushedSm ++ smOuter).eraseIdx d else pushedSm ++ smOuter) := hLoad.2.1
                  simp only [hB2, hSmErase]
                  change (Lower.loadAndBindArgsLive idx lu outerProt allArgs ((some pn :: pushedSm) ++ smOuter1) as (pts.map Prod.fst)).2 = _ ∧ _
                  refine ⟨hSmEnd, by simpa [List.append_assoc] using hPushEq, va :: moreVals, outerVals', ?_, by simp [hLenMore], ?_, ?_, hOutInvEnd⟩
                  · unfold ANF.Eval.bindCallArgs
                    simp only [lookupRef_of_lookupBinding_h hLa hSha, Bind.bind, Except.bind, Pure.pure, Except.pure]
                    rw [hBindMore]; rfl
                  · intro i qn qt qv hG hA
                    cases i with
                    | zero =>
                        simp only [List.getElem?_cons_zero, Option.some.injEq, Prod.mk.injEq] at hG hA
                        obtain ⟨_, rfl⟩ := hG; subst hA; exact hMa
                    | succ i' =>
                        simp only [List.getElem?_cons_succ] at hG hA
                        exact hMatchMore i' qn qt qv hG hA
                  · rw [runOps_append, hLoadRun]; dsimp only
                    change runOps (Lower.loadAndBindArgsLive idx lu outerProt allArgs ((some pn :: pushedSm) ++ smOuter1) as (pts.map Prod.fst)).1 stk1 = _
                    rw [hRunMore]; simp [stk1, List.append_assoc]
                · simp [dOuter, hTagO] at hChk
              · simp [hCond1] at hChk
  | [], _ :: _, _, _, _, _, _, _, _, _, _, _, _, _, hChk => by simp [checkSMethodCallArgs] at hChk
  | _ :: _, [], _, _, _, _, _, _, _, _, _, _, _, _, hChk => by simp [checkSMethodCallArgs] at hChk

/-- Split `(sm, tags)` into the maximal leading prefix of `.prop`/`.dead` slots
(mutable state prefix that an inlined private helper may update via `update_prop`)
and the frozen caller tail beneath it. -/
def splitMutPrefix : StackMap → List STag → (StackMap × List STag) × (StackMap × List STag)
  | s :: ss, t :: ts =>
      match t with
      | .prop | .dead =>
          let ((smM, tM), tail) := splitMutPrefix ss ts
          ((s :: smM, t :: tM), tail)
      | _ => (([], []), (s :: ss, t :: ts))
  | ss, ts => (([], []), (ss, ts))

theorem splitMutPrefix_append : ∀ (sm : StackMap) (tags : List STag),
    let ((smM, tM), (smT, tT)) := splitMutPrefix sm tags
    smM ++ smT = sm ∧ tM ++ tT = tags ∧ smM.length = tM.length
  | [], ts => by simp [splitMutPrefix]
  | s :: ss, [] => by simp [splitMutPrefix]
  | s :: ss, t :: ts => by
      cases t <;> simp only [splitMutPrefix]
      · exact ⟨rfl, rfl, rfl⟩
      · exact ⟨rfl, rfl, rfl⟩
      · have ih := splitMutPrefix_append ss ts
        rcases h : splitMutPrefix ss ts with ⟨⟨smM, tM⟩, ⟨smT, tT⟩⟩
        rw [h] at ih; dsimp only at ih ⊢
        exact ⟨by simp [ih.1], by simp [ih.2.1], by simp [ih.2.2]⟩
      · exact ⟨rfl, rfl, rfl⟩
      · have ih := splitMutPrefix_append ss ts
        rcases h : splitMutPrefix ss ts with ⟨⟨smM, tM⟩, ⟨smT, tT⟩⟩
        rw [h] at ih; dsimp only at ih ⊢
        exact ⟨by simp [ih.1], by simp [ih.2.1], by simp [ih.2.2]⟩

/-- Map frozen caller-tail tags for callee execution: keep `.prop`/`.codePart`,
expose `"txPreimage"` `.param` as `.prop` when `exposePre = true`, and mask all
other caller `.bind`/`.param` slots to `.dead`. -/
def calleeTailTags (exposePre : Bool) : StackMap → List STag → List STag
  | [], _ => []
  | _, [] => []
  | s :: smR, t :: tR =>
      let t' : STag :=
        match t with
        | .prop => .prop
        | .codePart => .codePart
        | .param => if exposePre && (s == some "txPreimage") then .prop else .dead
        | .bind | .dead => .dead
      t' :: calleeTailTags exposePre smR tR

theorem length_calleeTailTags (exposePre : Bool) : ∀ (sm : StackMap) (tags : List STag),
    tags.length = sm.length → (calleeTailTags exposePre sm tags).length = sm.length
  | [], [], _ => rfl
  | _ :: _, [], h => by simp at h
  | [], _ :: _, h => by simp at h
  | _ :: smR, _ :: tR, h => by
      simp only [calleeTailTags, List.length_cons] at h ⊢
      exact congrArg Nat.succ (length_calleeTailTags exposePre smR tR (Nat.succ.inj h))

private theorem getElem?_calleeTailTags (exposePre : Bool) : ∀ (sm : StackMap) (tags : List STag) (i : Nat),
    tags.length = sm.length →
    (calleeTailTags exposePre sm tags)[i]? =
      match sm[i]?, tags[i]? with
      | some s, some .param => some (if exposePre && (s == some "txPreimage") then .prop else .dead)
      | some _, some .prop => some .prop
      | some _, some .codePart => some .codePart
      | some _, some _ => some .dead
      | _, _ => none
  | [], [], _, _ => by simp [calleeTailTags]
  | _ :: _, [], _, h => by simp at h
  | [], _ :: _, _, h => by simp at h
  | s :: smR, t :: tR, i, h => by
      cases i with
      | zero => cases t <;> simp [calleeTailTags]
      | succ i' =>
          simp only [calleeTailTags, List.getElem?_cons_succ]
          exact getElem?_calleeTailTags exposePre smR tR i' (Nat.succ.inj h)

/-- Map callee top-frame tags back to caller frame: callee `.bind`/`.param` become
`.dead`, while `.prop`/`.codePart`/`.dead` are preserved. -/
def calleeTopToCallerTags : List STag → List STag
  | [] => []
  | t :: ts =>
      (match t with | .prop => .prop | .codePart => .codePart | _ => .dead) ::
      calleeTopToCallerTags ts

theorem length_calleeTopToCallerTags : ∀ (ts : List STag),
    (calleeTopToCallerTags ts).length = ts.length
  | [] => rfl
  | _ :: ts => congrArg Nat.succ (length_calleeTopToCallerTags ts)

private theorem getElem?_calleeTopToCallerTags : ∀ (ts : List STag) (i : Nat),
    (calleeTopToCallerTags ts)[i]? =
      (ts[i]?).map (fun t => match t with | .prop => .prop | .codePart => .codePart | _ => .dead)
  | [], _ => by simp [calleeTopToCallerTags]
  | t :: ts, i => by
      cases i with
      | zero => cases t <;> simp [calleeTopToCallerTags]
      | succ i' =>
          simp only [calleeTopToCallerTags, List.getElem?_cons_succ]
          exact getElem?_calleeTopToCallerTags ts i'

theorem splitMutPrefix_only_prop_dead : ∀ (sm : StackMap) (tags : List STag) (i : Nat),
    let ((_, tM), _) := splitMutPrefix sm tags
    tM[i]? = some .prop ∨ tM[i]? = some .dead ∨ tM[i]? = none
  | [], _, _ => by simp [splitMutPrefix]
  | _ :: _, [], _ => by simp [splitMutPrefix]
  | s :: ss, t :: ts, i => by
      cases t with
      | bind | param | codePart => simp [splitMutPrefix]
      | prop =>
          dsimp only [splitMutPrefix]
          have ih := splitMutPrefix_only_prop_dead ss ts
          rcases h : splitMutPrefix ss ts with ⟨⟨smM, tM⟩, tail⟩
          rw [h] at ih
          cases i with
          | zero => left; rfl
          | succ i' => simpa using ih i'
      | dead =>
          dsimp only [splitMutPrefix]
          have ih := splitMutPrefix_only_prop_dead ss ts
          rcases h : splitMutPrefix ss ts with ⟨⟨smM, tM⟩, tail⟩
          rw [h] at ih
          cases i with
          | zero => right; left; rfl
          | succ i' => simpa using ih i'

/-- Enter a stateful private helper callee: builds `SStateInv` for `calleeState`
on `smArgs = (pushedSm ++ smMut) ++ smTail` with caller's `smTail` tagged via
`calleeTailTags exposePre`. -/
theorem sStateInv_enterCallee {props : List ANFProperty} {cp : ByteArray}
    {γP γProp : List (String × ValType)} {smOuter smMut smTail : StackMap}
    {tagsOuter tagsMut tagsTail : List STag}
    {untouched : List String}
    {anf : ANF.Eval.State} {stk : StackState}
    {ΓC : List (String × ValType)} {argVals : List Value} {outerVals : List Value}
    {exposePre : Bool}
    (hExDef : exposePre = (!(props.any (·.name == "txPreimage")) && (anf.lookupParam "txPreimage").isSome))
    (hPreTy : exposePre = true → lookupType γP "txPreimage" = some .tBytes)
    (hNoPreOuterProp : exposePre = true → ∀ (i : Nat), smOuter[i]? = some (some "txPreimage") → tagsOuter[i]? ≠ some STag.prop)
    (hSplit : splitMutPrefix smOuter tagsOuter = ((smMut, tagsMut), (smTail, tagsTail)))
    (hOutInv : StatefulInv cp smOuter tagsOuter anf { stk with stack := outerVals })
    (hPropsInv : PropsInv props untouched anf)
    (hTParam : TypedParam γP anf)
    (hTProp : TypedProp γProp anf)
    (hAlt : stk.altstack = [])
    (hDistC : distinctNamesH (ΓC.map Prod.fst) = true)
    (hLenArgs : argVals.length = ΓC.length)
    (hMatchArgs : ∀ (i : Nat) (pn : String) (pt : ValType) (v : Value),
      ΓC[i]? = some (pn, pt) → argVals[i]? = some v → valMatchesType v pt) :
    let pushedSm : StackMap := (ΓC.map (fun kv => some kv.1)).reverse
    let calleeProps : List (String × Value) :=
      if !(props.any (·.name == "txPreimage")) then
        match anf.lookupParam "txPreimage" with
        | some preV => ("txPreimage", preV) :: anf.props
        | none => anf.props
      else anf.props
    let calleeState : ANF.Eval.State :=
      { params := List.zip (ΓC.map Prod.fst) argVals, props := calleeProps, outputs := anf.outputs, txCtx := anf.txCtx }
    let γPropCallee := if exposePre then ("txPreimage", .tBytes) :: γProp else γProp
    SStateInv props cp ΓC γPropCallee
      ((pushedSm ++ smMut) ++ smTail)
      ((List.replicate pushedSm.length .param ++ tagsMut) ++ calleeTailTags exposePre smTail tagsTail)
      untouched [] calleeState { stk with stack := argVals.reverse ++ outerVals } := by
  have hSpA := splitMutPrefix_append smOuter tagsOuter
  rw [hSplit] at hSpA
  obtain ⟨hSmEq, hTagsEq, hMutLen⟩ := hSpA
  have hTailLen : tagsTail.length = smTail.length := by
    have := hOutInv.tagsLenEq
    rw [← hSmEq, ← hTagsEq] at this
    simp only [List.length_append] at this; omega
  have hCalleePropsEqOfFalse : exposePre = false →
      (if !(props.any (·.name == "txPreimage")) then
         match anf.lookupParam "txPreimage" with
         | some preV => ("txPreimage", preV) :: anf.props
         | none => anf.props
       else anf.props) = anf.props := by
    intro hExF
    have hAndF := hExDef.symm.trans hExF
    cases hA : !(props.any (·.name == "txPreimage")) <;> cases hL : anf.lookupParam "txPreimage" <;> simp_all
  have hPropsLookupNe : ∀ nm, nm ≠ "txPreimage" →
      (if !(props.any (·.name == "txPreimage")) then
         match anf.lookupParam "txPreimage" with
         | some preV => ("txPreimage", preV) :: anf.props
         | none => anf.props
       else anf.props).find? (·.fst == nm) = anf.props.find? (·.fst == nm) := by
    intro nm hNe
    cases !(props.any (·.name == "txPreimage")) <;> cases anf.lookupParam "txPreimage" <;>
      simp [beq_false_of_ne (Ne.symm hNe)]
  have hZipFind : ∀ (xs : List (String × ValType)) (vs : List Value) (k : Nat) (nm : String),
      distinctNamesH (xs.map Prod.fst) = true →
      vs.length = xs.length →
      (xs.map (fun kv => some kv.1)).reverse[k]? = some (some nm) →
      (List.zip (xs.map Prod.fst) vs).find? (·.fst == nm) = (vs.reverse[k]?).map (fun v => (nm, v)) := by
    intro xs vs k nm hD hL hAt
    have hK : k < xs.length := by
      have hKLt : k < (xs.map (fun kv => some kv.1)).reverse.length := by
        cases hLt : decide (k < (xs.map (fun kv => some kv.1)).reverse.length) with
        | true => exact of_decide_eq_true hLt
        | false =>
            have hGe : (xs.map (fun kv => some kv.1)).reverse.length ≤ k := by
              have := of_decide_eq_false hLt; omega
            have hN := List.getElem?_eq_none hGe
            rw [hN] at hAt; cases hAt
      simpa using hKLt
    let j := xs.length - 1 - k
    have hJ : j < xs.length := by omega
    have hRevAt : (xs.map (fun kv => some kv.1)).reverse[k]? = (xs.map (fun kv => some kv.1))[j]? := by
      rw [List.getElem?_reverse (by simpa using hK)]
      simp [j]
    rw [hRevAt] at hAt
    have hXsJ : (xs[j]'hJ).1 = nm := by
      simp [List.getElem?_eq_getElem (by simpa using hJ : j < (xs.map (fun kv => some kv.1)).length)] at hAt
      exact hAt
    have hRevVs : vs.reverse[k]? = some (vs[j]'(by omega)) := by
      rw [List.getElem?_reverse (by omega)]
      simp [hL, j]
    rw [hRevVs]; simp only [Option.map_some]
    have hFindZip : ∀ (ys : List (String × ValType)) (ws : List Value) (idx : Nat),
        distinctNamesH (ys.map Prod.fst) = true →
        (hLy : ws.length = ys.length) →
        (hI : idx < ys.length) →
        (List.zip (ys.map Prod.fst) ws).find? (·.fst == (ys[idx]'hI).1) = some ((ys[idx]'hI).1, ws[idx]'(by rw [hLy]; exact hI)) := by
      intro ys
      induction ys with
      | nil => intro _ _ _ _ hI; simp at hI
      | cons y ys ih =>
          intro ws idx hDy hLy hI
          cases ws with
          | nil => simp at hLy
          | cons w ws =>
              simp only [List.map_cons, distinctNamesH, Bool.and_eq_true, Bool.not_eq_true'] at hDy
              cases idx with
              | zero => simp [List.zip_cons_cons]
              | succ idx' =>
                  simp only [List.map_cons, List.zip_cons_cons, List.find?_cons]
                  have hI' : idx' < ys.length := by simp at hI; omega
                  have hNeHead : y.1 ≠ (ys[idx']'hI').1 := by
                    intro hEq
                    have hMem : y.1 ∈ ys.map Prod.fst :=
                      hEq ▸ List.mem_map.mpr ⟨ys[idx']'hI', List.getElem_mem hI', rfl⟩
                    have hCont : (ys.map Prod.fst).contains y.1 = true := List.contains_iff_mem.mpr hMem
                    rw [hCont] at hDy; cases hDy.1
                  simp only [List.getElem_cons_succ]
                  rw [beq_false_of_ne hNeHead]
                  exact ih ws idx' hDy.2 (by simpa using hLy) hI'
    simpa [hXsJ] using hFindZip xs vs j hD hL hJ
  refine ⟨?_, hAlt, ?_, ?_, ?_, ?_⟩
  · -- StatefulInv
    refine ⟨by simp [hLenArgs, ← hSmEq, hOutInv.lenEq],
            by simp [hMutLen, length_calleeTailTags _ _ _ hTailLen], ?_, hOutInv.txCtxEq⟩
    intro i nm hi
    have hPLenEq : (ΓC.map (fun kv => some kv.1)).reverse.length = ΓC.length := by simp
    have hRevArgsLen : argVals.reverse.length = ΓC.length := by simp [hLenArgs]
    by_cases hI1 : i < (ΓC.map (fun kv => some kv.1)).reverse.length
    · have hIG : i < ΓC.length := by omega
      have hAtSm : (ΓC.map (fun kv => some kv.1)).reverse[i]? = some (some nm) := by
        rw [List.append_assoc, List.getElem?_append_left hI1] at hi; exact hi
      have hAtTag : ((List.replicate (ΓC.map (fun kv => some kv.1)).reverse.length STag.param ++ tagsMut) ++
          calleeTailTags exposePre smTail tagsTail)[i]? = some .param := by
        rw [List.append_assoc, List.getElem?_append_left (by simp [hIG]), List.getElem?_replicate]
        simp [hIG]
      have hAtStk : (argVals.reverse ++ outerVals)[i]? = argVals.reverse[i]? :=
        List.getElem?_append_left (by omega)
      rw [hAtTag]; dsimp only
      rw [hAtStk]
      unfold ANF.Eval.State.lookupParam
      rw [hZipFind ΓC argVals i nm hDistC hLenArgs hAtSm]
      cases argVals.reverse[i]? <;> rfl
    · have hGe1 : (ΓC.map (fun kv => some kv.1)).reverse.length ≤ i := by omega
      let i' := i - (ΓC.map (fun kv => some kv.1)).reverse.length
      have hAtSmO : smOuter[i']? = some (some nm) := by
        rw [← hSmEq]
        rw [List.append_assoc, List.getElem?_append_right hGe1] at hi
        exact hi
      have hAtStkO : (argVals.reverse ++ outerVals)[i]? = outerVals[i']? := by
        rw [List.getElem?_append_right (by omega)]
        congr 1; omega
      have hSlotO := hOutInv.slotEq i' nm hAtSmO
      by_cases hI2 : i' < smMut.length
      · have hAtTagM : ((List.replicate (ΓC.map (fun kv => some kv.1)).reverse.length STag.param ++ tagsMut) ++
            calleeTailTags exposePre smTail tagsTail)[i]? = tagsMut[i']? := by
          rw [List.append_assoc, List.getElem?_append_right (by simp; omega)]
          simp only [List.length_replicate]
          rw [List.getElem?_append_left (by omega)]
        have hAtTagO : tagsOuter[i']? = tagsMut[i']? := by
          rw [← hTagsEq, List.getElem?_append_left (by omega)]
        rw [hAtTagM]; dsimp only
        rw [hAtTagO] at hSlotO
        have hOnly := splitMutPrefix_only_prop_dead smOuter tagsOuter i'
        rw [hSplit] at hOnly
        rcases hOnly with hP | hD | hN
        · rw [hP] at hSlotO ⊢
          rw [hAtStkO]
          by_cases hExT : exposePre = true
          · have hNe : nm ≠ "txPreimage" := by
              intro hEq; subst hEq
              exact hNoPreOuterProp hExT i' hAtSmO (by rw [hAtTagO, hP])
            dsimp only [ANF.Eval.State.lookupProp] at hSlotO ⊢
            rw [hPropsLookupNe nm hNe]; exact hSlotO
          · have hExF : exposePre = false := Bool.eq_false_iff.mpr hExT
            dsimp only [ANF.Eval.State.lookupProp] at hSlotO ⊢
            rw [hCalleePropsEqOfFalse hExF]; exact hSlotO
        · rw [hD]; trivial
        · rw [hN]; trivial
      · have hGe2 : smMut.length ≤ i' := by omega
        let j := i' - smMut.length
        have hAtSmT : smTail[j]? = some (some nm) := by
          rw [← hSmEq, List.getElem?_append_right hGe2] at hAtSmO; exact hAtSmO
        have hAtTagO : tagsOuter[i']? = tagsTail[j]? := by
          rw [← hTagsEq, List.getElem?_append_right (by omega)]; simp [hMutLen, j]
        have hAtTagT : ((List.replicate (ΓC.map (fun kv => some kv.1)).reverse.length STag.param ++ tagsMut) ++
            calleeTailTags exposePre smTail tagsTail)[i]? =
            (calleeTailTags exposePre smTail tagsTail)[j]? := by
          rw [List.getElem?_append_right (by simp; omega)]
          simp only [List.length_append, List.length_replicate]
          congr 1; omega
        rw [hAtTagT, getElem?_calleeTailTags exposePre smTail tagsTail j hTailLen, hAtSmT]
        rw [hAtTagO] at hSlotO
        cases hTT : tagsTail[j]? with
        | none => simp
        | some t =>
            cases t with
            | bind | dead => simp
            | codePart => dsimp only; rw [hAtStkO]; simpa [hTT] using hSlotO
            | prop =>
                dsimp only; rw [hAtStkO]
                simp only [hTT] at hSlotO
                by_cases hExT : exposePre = true
                · have hNe : nm ≠ "txPreimage" := by
                    intro hEq; subst hEq
                    exact hNoPreOuterProp hExT i' hAtSmO (by rw [hAtTagO, hTT])
                  dsimp only [ANF.Eval.State.lookupProp] at hSlotO ⊢
                  rw [hPropsLookupNe nm hNe]; exact hSlotO
                · have hExF : exposePre = false := Bool.eq_false_iff.mpr hExT
                  dsimp only [ANF.Eval.State.lookupProp] at hSlotO ⊢
                  rw [hCalleePropsEqOfFalse hExF]; exact hSlotO
            | param =>
                by_cases hExNm : (exposePre && (some nm == some "txPreimage")) = true
                · simp only [hExNm, ↓reduceIte]
                  rw [hAtStkO]
                  simp only [Bool.and_eq_true, beq_iff_eq, Option.some.injEq] at hExNm
                  obtain ⟨hExT, rfl⟩ := hExNm
                  have hNotAny : (!props.any (fun x => x.name == "txPreimage")) = true :=
                    (Bool.and_eq_true _ _).mp (hExDef.symm.trans hExT) |>.1
                  obtain ⟨preV, hPar, _⟩ := hTParam "txPreimage" .tBytes (hPreTy hExT)
                  simp only [hTT, hPar] at hSlotO
                  dsimp only [ANF.Eval.State.lookupProp]
                  rw [hNotAny, if_pos rfl, hPar]
                  simpa using hSlotO
                · dsimp only; rw [if_neg hExNm]; trivial
  · -- PropsInv
    intro p hp hCond
    have hP := hPropsInv p hp hCond
    by_cases hExT : exposePre = true
    · have hNotAny : (!props.any (fun x => x.name == "txPreimage")) = true :=
        (Bool.and_eq_true _ _).mp (hExDef.symm.trans hExT) |>.1
      have hAnyF : props.any (fun x => x.name == "txPreimage") = false := by
        cases h : props.any (fun x => x.name == "txPreimage") <;> simp_all
      have hNe : p.name ≠ "txPreimage" := by
        intro hEq
        have hAny : props.any (fun x => x.name == "txPreimage") = true :=
          List.any_eq_true.mpr ⟨p, hp, beq_iff_eq.mpr hEq⟩
        rw [hAnyF] at hAny; cases hAny
      dsimp only [ANF.Eval.State.lookupProp] at hP ⊢
      rw [hPropsLookupNe p.name hNe]; exact hP
    · have hExF : exposePre = false := Bool.eq_false_iff.mpr hExT
      dsimp only [ANF.Eval.State.lookupProp] at hP ⊢
      rw [hCalleePropsEqOfFalse hExF]; exact hP
  · -- TypedBind []
    intro nm t hTy; simp [lookupType] at hTy
  · -- TypedParam ΓC
    intro nm t hTy
    unfold lookupType at hTy
    cases hF : ΓC.find? (fun kv => kv.1 == nm) with
    | none => simp [hF] at hTy
    | some kv =>
        simp only [hF, Option.map_some, Option.some.injEq] at hTy
        have hPred : kv.1 = nm := beq_iff_eq.mp (List.find?_some (p := fun (kv : String × ValType) => kv.1 == nm) hF)
        have hMem := List.mem_of_find?_eq_some hF
        obtain ⟨j, hJ, hAtJ⟩ := List.getElem_of_mem hMem
        have hAtJ' : ΓC[j]? = some (nm, t) := by
          rw [List.getElem?_eq_getElem hJ, hAtJ]
          cases kv; simp only at hPred hTy; subst hPred; subst hTy; rfl
        let k := ΓC.length - 1 - j
        have hRevAt : (ΓC.map (fun kv => some kv.1)).reverse[k]? = some (some nm) := by
          rw [List.getElem?_reverse (by simp; omega)]
          have hIdx : (ΓC.map (fun kv => some kv.1)).length - 1 - k = j := by simp [k]; omega
          rw [hIdx, List.getElem?_eq_getElem (by simp; omega)]
          simp [hAtJ, hPred]
        have hRevV : argVals.reverse[k]? = some (argVals[j]'(by omega)) := by
          rw [List.getElem?_reverse (by omega)]
          have hIdx : argVals.length - 1 - k = j := by simp [k, hLenArgs]; omega
          rw [hIdx, List.getElem?_eq_getElem (by omega)]
        refine ⟨argVals[j]'(by omega), ?_, hMatchArgs j nm t _ hAtJ' (List.getElem?_eq_getElem (by omega))⟩
        unfold ANF.Eval.State.lookupParam
        rw [hZipFind ΓC argVals k nm hDistC hLenArgs hRevAt, hRevV]; rfl
  · -- TypedProp γPropCallee
    intro nm t hTy
    by_cases hExT : exposePre = true
    · simp only [hExT, ↓reduceIte] at hTy
      unfold lookupType at hTy
      simp only [List.find?_cons] at hTy
      by_cases hEq : nm = "txPreimage"
      · subst hEq
        simp only [beq_self_eq_true, Option.map_some, Option.some.injEq] at hTy; subst hTy
        have hNotAny : (!props.any (fun x => x.name == "txPreimage")) = true :=
          (Bool.and_eq_true _ _).mp (hExDef.symm.trans hExT) |>.1
        obtain ⟨preV, hLPre, hMPre⟩ := hTParam "txPreimage" .tBytes (hPreTy hExT)
        refine ⟨preV, ?_, hMPre⟩
        dsimp only [ANF.Eval.State.lookupProp]
        rw [hNotAny, if_pos rfl, hLPre]; rfl
      · have hBeq : ("txPreimage" == nm) = false := beq_false_of_ne (Ne.symm hEq)
        simp only [hBeq] at hTy
        obtain ⟨v, hLv, hMv⟩ := hTProp nm t hTy
        refine ⟨v, ?_, hMv⟩
        dsimp only [ANF.Eval.State.lookupProp] at hLv ⊢
        rw [hPropsLookupNe nm hEq]; exact hLv
    · have hExF : exposePre = false := Bool.eq_false_iff.mpr hExT
      simp only [hExF] at hTy
      obtain ⟨v, hLv, hMv⟩ := hTProp nm t hTy
      refine ⟨v, ?_, hMv⟩
      dsimp only [ANF.Eval.State.lookupProp] at hLv ⊢
      rw [hCalleePropsEqOfFalse hExF]; exact hLv

/-- Restores caller state `sRet` after callee finishes with `calleeOut` and
`Frame.runOps_frame_of_opsDepthSafe` gives `stkOut.stack = topVals ++ tailVals`. -/
theorem sStateInv_exitCalleeBase {props : List ANFProperty} {cp : ByteArray}
    {γP γPropCallee : List (String × ValType)}
    {smCalleeTop smTail : StackMap} {tagsCalleeTop tagsTail : List STag}
    {untouchedOut : List String} {γBCaller : List (String × ValType)}
    {anfCaller calleeOut : ANF.Eval.State} {stkOut : StackState}
    {topVals tailVals : List Value} {exposePre : Bool}
    (hNoPreInProps : exposePre = true → ∀ p ∈ props, p.name ≠ "txPreimage")
    (hTopLen : topVals.length = smCalleeTop.length)
    (hTopTagLen : tagsCalleeTop.length = smCalleeTop.length)
    (hStkOut : stkOut.stack = topVals ++ tailVals)
    (hTailInv : StatefulInv cp smTail tagsTail anfCaller { stkOut with stack := tailVals })
    (hCalleeInv : StatefulInv cp (smCalleeTop ++ smTail) (tagsCalleeTop ++ calleeTailTags exposePre smTail tagsTail) calleeOut stkOut)
    (hCalleePropsInv : PropsInv props untouchedOut calleeOut)
    (hCalleeTProp : TypedProp γPropCallee calleeOut)
    (hCallerAlt : stkOut.altstack = [])
    (hCallerTBind : TypedBind γBCaller anfCaller)
    (hCallerTParam : TypedParam γP anfCaller)
    (hNoPreTopProp : exposePre = true → ∀ (i : Nat), smCalleeTop[i]? = some (some "txPreimage") → tagsCalleeTop[i]? ≠ some STag.prop)
    (hNoPreTailProp : exposePre = true → ∀ (i : Nat), smTail[i]? = some (some "txPreimage") → tagsTail[i]? ≠ some STag.prop)
    (hTailPropsAgreed : ∀ (i : Nat) nm, smTail[i]? = some (some nm) → tagsTail[i]? = some STag.prop →
        calleeOut.lookupProp nm = anfCaller.lookupProp nm) :
    let addedPreProp : Bool := !(props.any (·.name == "txPreimage")) && (anfCaller.lookupParam "txPreimage").isSome
    let outProps := if addedPreProp then calleeOut.props.filter (·.fst != "txPreimage") else calleeOut.props
    let sRet : ANF.Eval.State := { anfCaller with props := outProps, outputs := calleeOut.outputs }
    let γPropOut := if exposePre then γPropCallee.filter (·.1 != "txPreimage") else γPropCallee
    (hAddedAgree : addedPreProp = exposePre) →
    SStateInv props cp γP γPropOut
      (smCalleeTop ++ smTail)
      (calleeTopToCallerTags tagsCalleeTop ++ tagsTail)
      untouchedOut γBCaller sRet stkOut := by
  intro addedPreProp outProps sRet γPropOut hAddedAgree
  have hFiltNe : ∀ nm, nm ≠ "txPreimage" → sRet.lookupProp nm = calleeOut.lookupProp nm := by
    intro nm hNe
    dsimp only [sRet, outProps, ANF.Eval.State.lookupProp]
    by_cases hAd : addedPreProp = true
    · simp only [hAd, ↓reduceIte]
      have hF := find?_filter_ne (·.fst == nm) (·.fst != "txPreimage") calleeOut.props (fun kv _ hkv => by
        have : kv.1 = nm := beq_iff_eq.mp hkv; simp [this, hNe])
      rw [hF]
    · simp [hAd]
  refine ⟨?_, hCallerAlt, ?_, hCallerTBind, hCallerTParam, ?_⟩
  · -- StatefulInv
    refine ⟨by simp [hStkOut, hTopLen, hTailInv.lenEq],
            by simp [length_calleeTopToCallerTags, hTopTagLen, hTailInv.tagsLenEq], ?_, hTailInv.txCtxEq⟩
    intro i nm hi
    by_cases hLt : i < smCalleeTop.length
    · have hSmAt : smCalleeTop[i]? = some (some nm) := by rwa [List.getElem?_append_left hLt] at hi
      have hTagAt : (calleeTopToCallerTags tagsCalleeTop ++ tagsTail)[i]? =
          (tagsCalleeTop[i]?).map (fun t => match t with | .prop => .prop | .codePart => .codePart | _ => .dead) := by
        rw [List.getElem?_append_left (by rw [length_calleeTopToCallerTags, hTopTagLen]; exact hLt),
          getElem?_calleeTopToCallerTags]
      have hCalSlot := hCalleeInv.slotEq i nm hi
      have hCalTag : (tagsCalleeTop ++ calleeTailTags exposePre smTail tagsTail)[i]? = tagsCalleeTop[i]? :=
        List.getElem?_append_left (by omega)
      rw [hCalTag] at hCalSlot
      rw [hTagAt]
      cases hT : tagsCalleeTop[i]? with
      | none => simp
      | some t =>
          cases t with
          | bind | param | dead => simp
          | codePart => simpa [hT] using hCalSlot
          | prop =>
              simp only [Option.map_some]
              rw [hT] at hCalSlot
              by_cases hEx : exposePre = true
              · have hNe : nm ≠ "txPreimage" := fun hEq => hNoPreTopProp hEx i (hEq ▸ hSmAt) hT
                rw [hFiltNe nm hNe]; exact hCalSlot
              · have hAdF : addedPreProp = false := by rw [hAddedAgree]; cases exposePre <;> simp_all
                simpa [sRet, outProps, hAdF, ANF.Eval.State.lookupProp] using hCalSlot
    · have hGe : smCalleeTop.length ≤ i := by omega
      let j := i - smCalleeTop.length
      have hSmAt : smTail[j]? = some (some nm) := by rwa [List.getElem?_append_right hGe] at hi
      have hTagAt : (calleeTopToCallerTags tagsCalleeTop ++ tagsTail)[i]? = tagsTail[j]? := by
        rw [List.getElem?_append_right (by rw [length_calleeTopToCallerTags, hTopTagLen]; omega)]
        simp [length_calleeTopToCallerTags, hTopTagLen, j]
      have hStkAt : stkOut.stack[i]? = tailVals[j]? := by
        rw [hStkOut, List.getElem?_append_right (by omega), hTopLen]
      have hSlotT := hTailInv.slotEq j nm hSmAt
      rw [hTagAt, hStkAt]
      cases hT : tagsTail[j]? with
      | none => simp
      | some t =>
          cases t with
          | bind => simpa [hT] using hSlotT
          | param => simpa [hT] using hSlotT
          | codePart => simpa [hT] using hSlotT
          | dead => simp
          | prop =>
              have hCalProp := hTailPropsAgreed j nm hSmAt hT
              simp only [hT] at hSlotT
              by_cases hEx : exposePre = true
              · have hNe : nm ≠ "txPreimage" := fun hEq => hNoPreTailProp hEx j (hEq ▸ hSmAt) hT
                rw [hFiltNe nm hNe, hCalProp]; exact hSlotT
              · have hAdF : addedPreProp = false := by rw [hAddedAgree]; cases exposePre <;> simp_all
                have hLookEq : sRet.lookupProp nm = calleeOut.lookupProp nm := by
                  simp [sRet, outProps, hAdF, ANF.Eval.State.lookupProp]
                rw [hLookEq, hCalProp]; exact hSlotT
  · -- PropsInv
    intro p hp hCond
    have hP := hCalleePropsInv p hp hCond
    by_cases hEx : exposePre = true
    · rw [hFiltNe p.name (hNoPreInProps hEx p hp)]; exact hP
    · have hAdF : addedPreProp = false := by rw [hAddedAgree]; cases exposePre <;> simp_all
      simpa [sRet, outProps, hAdF, ANF.Eval.State.lookupProp] using hP
  · -- TypedProp
    intro nm t hTy
    by_cases hEx : exposePre = true
    · simp only [γPropOut, hEx, ↓reduceIte] at hTy
      unfold lookupType at hTy
      cases hF : (γPropCallee.filter (·.1 != "txPreimage")).find? (fun kv => kv.1 == nm) with
      | none => simp [hF] at hTy
      | some kv =>
          simp only [hF, Option.map_some, Option.some.injEq] at hTy
          have hMem := List.mem_of_find?_eq_some hF
          have hPred := List.find?_some hF
          have hEqNm : kv.1 = nm := beq_iff_eq.mp hPred
          have hNe : nm ≠ "txPreimage" := by
            simp only [List.mem_filter, bne_iff_ne] at hMem
            rw [← hEqNm]; exact hMem.2
          have hF' : γPropCallee.find? (fun kv => kv.1 == nm) = some kv := by
            rw [← find?_filter_ne (fun kv => kv.1 == nm) (fun kv => kv.1 != "txPreimage") γPropCallee
              (fun x _ hx => by have : x.1 = nm := beq_iff_eq.mp hx; simp [this, hNe])]
            exact hF
          obtain ⟨v, hLv, hMv⟩ := hCalleeTProp nm t (by simp [lookupType, hF', hTy])
          exact ⟨v, by rw [hFiltNe nm hNe]; exact hLv, hMv⟩
    · simp only [γPropOut, hEx] at hTy
      obtain ⟨v, hLv, hMv⟩ := hCalleeTProp nm t hTy
      have hAdF : addedPreProp = false := by rw [hAddedAgree]; cases exposePre <;> simp_all
      exact ⟨v, by simpa [sRet, outProps, hAdF, ANF.Eval.State.lookupProp] using hLv, hMv⟩

mutual
/-- Returns `true` iff `v` contains no `updateProp` or `deserializeState` (nor nested `methodCall`). -/
def valueNoPropWrite : ANFValue → Bool
  | .updateProp _ _ | .deserializeState _ | .methodCall _ _ _ => false
  | .ifVal _ thn els _ => bindingsNoPropWrite thn && bindingsNoPropWrite els
  | .loop _ body _ _ _ => bindingsNoPropWrite body
  | _ => true
termination_by v => sizeOf v
decreasing_by all_goals (simp_wf; omega)

def bindingsNoPropWrite : List ANFBinding → Bool
  | [] => true
  | ⟨_, bv, _⟩ :: bs => valueNoPropWrite bv && bindingsNoPropWrite bs
termination_by bs => sizeOf bs
decreasing_by all_goals (simp_wf; omega)
end

mutual
theorem evalValuePSNoCall_props_eq (props : List ANFProperty) (uc : Bool) (cp : ByteArray) :
    ∀ (s s' : ANF.Eval.State) (v : ANFValue) (res : Value),
      valueNoPropWrite v = true →
      ANF.Eval.evalValuePSNoCall props uc cp s v = .ok (res, s') →
      s'.props = s.props
  | s, s', .loadParam nm, _, _, h => by
      unfold ANF.Eval.evalValuePSNoCall at h
      cases hL : s.lookupParam nm with
      | none => simp [hL] at h
      | some v => simp only [hL, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
  | s, s', .loadProp nm, _, _, h => by
      unfold ANF.Eval.evalValuePSNoCall at h
      cases hL : s.lookupProp nm with
      | none => simp [hL] at h
      | some v => simp only [hL, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
  | s, s', .loadConst c, _, _, h => by
      cases c with
      | int _ | bool _ | bytes _ | thisRef =>
          unfold ANF.Eval.evalValuePSNoCall at h
          simp only [Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
      | refAlias nm =>
          unfold ANF.Eval.evalValuePSNoCall at h
          cases hL : ANF.Eval.lookupRef s nm with
          | error _ => simp [hL, Bind.bind, Except.bind] at h
          | ok _ => simp only [hL, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
  | s, s', .binOp op l r rt, _, _, h => by
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : ANF.Eval.lookupRef s l with | error _ => simp [h1, Bind.bind, Except.bind] at h | ok lv =>
      cases h2 : ANF.Eval.lookupRef s r with | error _ => simp [h1, h2, Bind.bind, Except.bind] at h | ok rv =>
      cases h3 : ANF.Eval.evalBinOp op lv rv rt with
      | error _ => simp [h1, h2, h3, Bind.bind, Except.bind] at h
      | ok _ => simp only [h1, h2, h3, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
  | s, s', .unaryOp op operand rt, _, _, h => by
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : ANF.Eval.lookupRef s operand with | error _ => simp [h1, Bind.bind, Except.bind] at h | ok ov =>
      cases h2 : ANF.Eval.evalUnaryOpStateful op ov rt with
      | error _ => simp [h1, h2, Bind.bind, Except.bind] at h
      | ok _ => simp only [h1, h2, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
  | s, s', .call func args, _, _, h => by
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : args.mapM (ANF.Eval.lookupRef s) with | error _ => simp [h1, Bind.bind, Except.bind] at h | ok vs =>
      cases h2 : ANF.Eval.callBuiltinStateful? cp func vs s.txCtx (props.any (fun p => !p.readonly)) with
      | error _ => simp [h1, h2, Bind.bind, Except.bind] at h
      | ok opt =>
          cases opt with
          | none => simp [h1, h2, Bind.bind, Except.bind] at h
          | some _ => simp only [h1, h2, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
  | _, _, .methodCall _ _ _, _, hNo, _ => by simp [valueNoPropWrite] at hNo
  | _, _, .updateProp _ _, _, hNo, _ => by simp [valueNoPropWrite] at hNo
  | _, _, .deserializeState _, _, hNo, _ => by simp [valueNoPropWrite] at hNo
  | s, s', .ifVal c thn els _, _, hNo, h => by
      simp only [valueNoPropWrite, Bool.and_eq_true] at hNo
      unfold ANF.Eval.evalValuePSNoCall at h
      cases hC : ANF.Eval.lookupRef s c with
      | error _ => simp [hC, Bind.bind, Except.bind] at h
      | ok cv =>
          cases cv with
          | vBool b =>
              cases b
              · simp only [hC, Bind.bind, Except.bind] at h
                cases hB : ANF.Eval.evalBindingsPSNoCall props uc cp s els with
                | error _ => simp [hB] at h
                | ok s1 =>
                    have hEq := evalBindingsPSNoCall_props_eq props uc cp s s1 els hNo.2 hB
                    simp only [hB] at h
                    cases hGL : els.getLast? with
                    | none => simp only [hGL, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2, hEq]
                    | some lb =>
                        simp only [hGL] at h
                        cases hLB : s1.lookupBinding lb.name <;>
                          (simp only [hLB, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2, hEq])
              · simp only [hC, Bind.bind, Except.bind] at h
                cases hB : ANF.Eval.evalBindingsPSNoCall props uc cp s thn with
                | error _ => simp [hB] at h
                | ok s1 =>
                    have hEq := evalBindingsPSNoCall_props_eq props uc cp s s1 thn hNo.1 hB
                    simp only [hB] at h
                    cases hGL : thn.getLast? with
                    | none => simp only [hGL, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2, hEq]
                    | some lb =>
                        simp only [hGL] at h
                        cases hLB : s1.lookupBinding lb.name <;>
                          (simp only [hLB, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2, hEq])
          | _ => simp [hC, Bind.bind, Except.bind] at h
  | s, s', .loop cnt body iv start step, _, hNo, h => by
      simp only [valueNoPropWrite] at hNo
      unfold ANF.Eval.evalValuePSNoCall at h
      cases hL : ANF.Eval.runLoopPSNoCall props uc cp iv body cnt s start step with
      | error _ => simp [hL, Bind.bind, Except.bind] at h
      | ok s1 =>
          simp only [hL, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h
          rw [← h.2]
          exact runLoopPSNoCall_props_eq props uc cp iv body hNo cnt s s1 start step hL
  | s, s', .assert ref, _, _, h => by
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : ANF.Eval.lookupRef s ref with
      | error _ => simp [h1, Bind.bind, Except.bind] at h
      | ok v =>
          cases v with
          | vBool b =>
              cases b with
              | false => simp [h1, Bind.bind, Except.bind] at h
              | true => simp only [h1, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
          | _ => simp [h1, Bind.bind, Except.bind] at h
  | s, s', .getStateScript, _, _, h => by
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : ANF.Eval.serializeStatePropsChecked props s with
      | error _ => simp [h1, Bind.bind, Except.bind] at h
      | ok _ => simp only [h1, Bind.bind, Except.bind, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
  | s, s', .checkPreimage pre _ _, _, _, h => by
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : ANF.Eval.lookupRef s pre with
      | error _ => simp [h1, Bind.bind, Except.bind] at h
      | ok pv =>
          simp only [h1, Bind.bind, Except.bind] at h
          cases hB : pv.asBytes? with
          | none => simp [hB] at h
          | some bs =>
              simp only [hB] at h
              split at h
              · simp only [Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
              · split at h
                · cases hA : ANF.Eval.authCodePartChecked props bs cp with
                  | error _ => simp [hA] at h
                  | ok _ => simp only [hA, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
                · simp only [Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
  | s, s', .addOutput sat sv _, _, _, h => by
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : ANF.Eval.lookupRef s sat with | error _ => simp [h1, Bind.bind, Except.bind] at h | ok satV =>
      cases h2 : sv.mapM (ANF.Eval.lookupRef s) with | error _ => simp [h1, h2, Bind.bind, Except.bind] at h | ok svs =>
      simp only [h1, h2, Bind.bind, Except.bind] at h
      cases h3 : ANF.Eval.valueAsNum? satV with | none => simp [h3] at h | some satI =>
      simp only [h3] at h
      cases h4 : ANF.Eval.serializeAddOutputValsChecked svs (props.filter (fun p => !p.readonly)) ByteArray.empty with
      | error _ => simp [h4] at h
      | ok sb =>
          simp only [h4] at h
          cases h5 : ANF.Eval.computeStateOutputChecked cp sb satI (props.any (fun p => !p.readonly)) with
          | error _ => simp [h5] at h
          | ok _ => simp only [h5, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
  | s, s', .addRawOutput sat sb, _, _, h => by
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : ANF.Eval.lookupRef s sat with | error _ => simp [h1, Bind.bind, Except.bind] at h | ok satV =>
      cases h2 : ANF.Eval.lookupRef s sb with | error _ => simp [h1, h2, Bind.bind, Except.bind] at h | ok scrV =>
      simp only [h1, h2, Bind.bind, Except.bind] at h
      cases h3 : ANF.Eval.valueAsNum? satV with | none => simp [h3] at h | some satI =>
      cases h4 : ANF.Eval.valueAsBytesNum? scrV with | none => simp [h3, h4] at h | some scrB =>
      simp only [h3, h4] at h
      cases h5 : ANF.Eval.buildRawOutputChecked satI scrB with
      | error _ => simp [h5] at h
      | ok _ => simp only [h5, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
  | s, s', .addDataOutput sat sb, _, _, h => by
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : ANF.Eval.lookupRef s sat with | error _ => simp [h1, Bind.bind, Except.bind] at h | ok satV =>
      cases h2 : ANF.Eval.lookupRef s sb with | error _ => simp [h1, h2, Bind.bind, Except.bind] at h | ok scrV =>
      simp only [h1, h2, Bind.bind, Except.bind] at h
      cases h3 : ANF.Eval.valueAsNum? satV with | none => simp [h3] at h | some satI =>
      cases h4 : ANF.Eval.valueAsBytesNum? scrV with | none => simp [h3, h4] at h | some scrB =>
      simp only [h3, h4] at h
      cases h5 : ANF.Eval.buildRawOutputChecked satI scrB with
      | error _ => simp [h5] at h
      | ok _ => simp only [h5, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
  | s, s', .arrayLiteral elems, _, _, h => by
      unfold ANF.Eval.evalValuePSNoCall ANF.Eval.evalValueP at h
      cases h1 : elems.mapM (ANF.Eval.lookupRef s) with
      | error _ => simp [h1, Bind.bind, Except.bind] at h
      | ok vs =>
          simp only [h1, Bind.bind, Except.bind] at h
          split at h <;> (simp only [Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2])
  | s, s', .rawScript _ _ _, _, _, h => by
      unfold ANF.Eval.evalValuePSNoCall at h
      simp only [Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
termination_by _ _ v _ _ _ => (sizeOf v, 0)
decreasing_by all_goals (simp_wf; omega)

theorem evalBindingsPSNoCall_props_eq (props : List ANFProperty) (uc : Bool) (cp : ByteArray) :
    ∀ (s s' : ANF.Eval.State) (bs : List ANFBinding),
      bindingsNoPropWrite bs = true →
      ANF.Eval.evalBindingsPSNoCall props uc cp s bs = .ok s' →
      s'.props = s.props
  | s, s', [], _, h => by
      rw [ANF.Eval.evalBindingsPSNoCall.eq_1] at h
      simp only [Except.ok.injEq] at h; rw [← h]
  | s, s', ⟨bn, bv, bl⟩ :: rest, hNo, h => by
      simp only [bindingsNoPropWrite, Bool.and_eq_true] at hNo
      rw [ANF.Eval.evalBindingsPSNoCall.eq_2] at h
      cases hV : ANF.Eval.evalValuePSNoCall props uc cp s bv with
      | error _ => simp [hV, Bind.bind, Except.bind] at h
      | ok p =>
          rcases p with ⟨val, s1⟩
          simp only [hV, Bind.bind, Except.bind] at h
          have h1 := evalValuePSNoCall_props_eq props uc cp s s1 bv val hNo.1 hV
          have h2 := evalBindingsPSNoCall_props_eq props uc cp (s1.addBinding bn val) s' rest hNo.2 h
          rw [h2]; exact h1
termination_by _ _ bs _ _ => (sizeOf bs, 0)
decreasing_by all_goals (simp_wf; omega)

theorem runLoopPSNoCall_props_eq (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (iv : String) (body : List ANFBinding) (hNo : bindingsNoPropWrite body = true) :
    ∀ (rem : Nat) (s s' : ANF.Eval.State) (cur step : Int),
      ANF.Eval.runLoopPSNoCall props uc cp iv body rem s cur step = .ok s' →
      s'.props = s.props
  | 0, s, s', _, _, h => by
      unfold ANF.Eval.runLoopPSNoCall at h
      simp only [Except.ok.injEq] at h; rw [← h]
  | n + 1, s, s', cur, step, h => by
      unfold ANF.Eval.runLoopPSNoCall at h
      cases hB : ANF.Eval.evalBindingsPSNoCall props uc cp (s.enterLoopIter iv cur) body with
      | error _ => simp [hB, Bind.bind, Except.bind] at h
      | ok sNext =>
          simp only [hB, Bind.bind, Except.bind] at h
          have h1 := evalBindingsPSNoCall_props_eq props uc cp _ sNext body hNo hB
          have h2 := runLoopPSNoCall_props_eq props uc cp iv body hNo n _ s' (cur + step) step h
          rw [h2]; exact h1
termination_by rem _ _ _ _ _ => (sizeOf body, rem + 1)
decreasing_by all_goals (simp_wf; omega)
end

end CompSim
end RunarVerification.Stack
