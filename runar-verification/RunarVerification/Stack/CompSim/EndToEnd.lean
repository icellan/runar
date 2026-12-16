import RunarVerification.Stack.CompSim.Core
import RunarVerification.Stack.CompSim.Step
import RunarVerification.Stack.CompSim.PeepholeType
import RunarVerification.Stack.CompSim.EmitParse
import RunarVerification.Stack.CompSim.ControlFlow
import RunarVerification.Stack.CompSim.MethodExt
import RunarVerification.Stack.CompSim.PeepholeIf
import RunarVerification.Stack.CompSim.EmitParseExt
import RunarVerification.Stack.CompSim.Dispatch
import RunarVerification.Stack.CompSim.WotsHook
import RunarVerification.Stack.CompSim.StatefulEndToEnd
import RunarVerification.Stack.CompSim.PushTxProof
import RunarVerification.Stack.CompSim.StatefulDispatch
import RunarVerification.Pipeline.Defs
import RunarVerification.Pipeline.Foundation
import RunarVerification.Pipeline.ConsumeArithUpdate
import RunarVerification.ANF.WF
import RunarVerification.AxiomAuditCmd

/-!
# Compositional End-to-End Straight-Line Compiler Soundness (`CompSim.EndToEnd`)

Composes the four Wave 1a compositional layers into a single **zero-axiom**,
**zero-`sorry`**, **zero-`native_decide`** end-to-end compiler soundness theorem:

1. `CompSim.Step.sim_lowerMethod_straightLine` (ANF → lowered `StackMethod`,
   including terminal-assert `OP_VERIFY` elision and excess-stack `OP_NIP` cleanup)
2. `CompSim.PeepholeType.peepholeMethodOps_runOps_eq_of_typesOK` (full 4-phase
   peephole pipeline `peepholeRollPickFold ∘ peepholeChainFold ∘ peepholePostFold ∘ peepholePassAll`)
3. `Pipeline.Soundness.peepholeProgram_single_public_shape` + `Emit.emitFast`
4. `CompSim.EmitParse.runParsedBytes_emitOpsFast_eq_of_compEmittable` (full
   byte emission → `Script.Parse.parseScript` → `Stack.Eval.runOps` round-trip)

Any single-public-method contract accepted by the decidable static gate
`compSimStraightLineVerifiedB` enjoys universal `acceptAgrees` between
`ANF.Eval.evalBindingsP` and `Pipeline.runParsedBytes` on **every** symbolic
well-typed entry state — with **only** the 3 standard Lean logical axioms
(`propext`, `Classical.choice`, `Quot.sound`) plus the shared crypto backends
(`authBackend` / `hashBackend`), zero codegen axioms, and `native_decide in TCB: false`.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps scriptAccepts acceptAgrees)
open RunarVerification.Script

/-! ## Entry-State Type Alignment (`StackInv` + `TypedEnv` ⇒ `StackMatchesTypes`) -/

/-- Decidable duplicate-free check on a list of parameter names. -/
def distinctNames : List String → Bool
  | [] => true
  | x :: xs => !(xs.contains x) && distinctNames xs

private theorem stackMatchesTypes_of_forall_getElem? :
    ∀ (vs : List Value) (ts : List ValType),
      vs.length = ts.length →
      (∀ (i : Nat) (t : ValType), ts[i]? = some t → ∃ v, vs[i]? = some v ∧ valMatchesType v t) →
      StackMatchesTypes vs ts
  | [], [], _, _ => trivial
  | [], _ :: _, hLen, _ => by simp at hLen
  | _ :: _, [], hLen, _ => by simp at hLen
  | v :: vs, t :: ts, hLen, hAll => by
      have ⟨v0, hv0, hm0⟩ := hAll 0 t rfl
      simp only [List.getElem?_cons_zero, Option.some.injEq] at hv0
      subst hv0
      refine ⟨hm0, stackMatchesTypes_of_forall_getElem? vs ts (Nat.succ.inj hLen) ?_⟩
      intro i ti hti
      exact hAll (i + 1) ti hti

private theorem initialParamTypes?_spec :
    ∀ (params : List ANFParam) (Γ : List (String × ValType)),
      initialParamTypes? params = some Γ →
      distinctNames (params.map (·.name)) = true →
      Γ.length = params.length ∧
      (∀ (i : Nat) (q : ANFParam) (t : ValType),
        params[i]? = some q → (Γ.map Prod.snd)[i]? = some t → lookupType Γ q.name = some t)
  | [], Γ, hΓ, _ => by
      simp [initialParamTypes?] at hΓ
      subst hΓ
      exact ⟨rfl, fun _ _ _ hq _ => by cases hq⟩
  | p :: ps, Γ, hΓ, hDist => by
      unfold initialParamTypes? at hΓ
      simp only [List.mapM_cons, Bind.bind, Option.bind] at hΓ
      cases hTy : anfTypeToValType p.type with
      | none => simp [hTy] at hΓ
      | some t0 =>
          simp only [hTy, Option.map_some] at hΓ
          cases hRest : ps.mapM (fun q => (anfTypeToValType q.type).map (q.name, ·)) with
          | none => simp [hRest] at hΓ
          | some Γr =>
              simp only [hRest, pure, Option.some.injEq] at hΓ
              subst hΓ
              simp only [List.map_cons, distinctNames, Bool.and_eq_true, Bool.not_eq_true'] at hDist
              obtain ⟨hNotMem, hDistRest⟩ := hDist
              have ⟨hLenR, hAllR⟩ := initialParamTypes?_spec ps Γr hRest hDistRest
              refine ⟨by simp [hLenR], fun i q t hq ht => ?_⟩
              cases i with
              | zero =>
                  simp only [List.map_cons, List.getElem?_cons_zero, Option.some.injEq] at hq ht
                  subst hq; subst ht
                  simp [lookupType]
              | succ j =>
                  simp only [List.map_cons, List.getElem?_cons_succ] at hq ht
                  have hMemQ : q.name ∈ ps.map (·.name) := by
                    have hInPs : q ∈ ps := List.mem_of_getElem? hq
                    exact List.mem_map.mpr ⟨q, hInPs, rfl⟩
                  have hNe : p.name ≠ q.name := by
                    intro heq
                    rw [← heq] at hMemQ
                    have hC : (ps.map (·.name)).contains p.name = true := List.contains_iff_mem.mpr hMemQ
                    rw [hC] at hNotMem; cases hNotMem
                  have hbeq : (p.name == q.name) = false := beq_false_of_ne hNe
                  have hRec := hAllR j q t hq ht
                  unfold lookupType
                  simp only [List.find?_cons, hbeq]
                  exact hRec

/-- Entry-state bridge: `StackInv` + `TypedEnv Γ0` + `distinctNames` on the
declared parameters gives `StackMatchesTypes initialStack.stack (Γ0.map Prod.snd).reverse`. -/
theorem stackMatchesTypes_of_entry
    (params : List ANFParam) (Γ0 : List (String × ValType))
    (anf : ANF.Eval.State) (stk : StackState)
    (hΓ0 : initialParamTypes? params = some Γ0)
    (hDist : distinctNames (params.map (·.name)) = true)
    (hInv : StackInv (params.map (fun q => some q.name)).reverse anf stk)
    (hT : TypedEnv Γ0 anf) :
    StackMatchesTypes stk.stack (Γ0.map Prod.snd).reverse := by
  obtain ⟨hLenΓ, hLookup⟩ := initialParamTypes?_spec params Γ0 hΓ0 hDist
  have hLenStk : stk.stack.length = (Γ0.map Prod.snd).reverse.length := by
    rw [hInv.lenEq]; simp [hLenΓ]
  apply stackMatchesTypes_of_forall_getElem? stk.stack (Γ0.map Prod.snd).reverse hLenStk
  intro i t ht
  have hLtRev : i < (Γ0.map Prod.snd).reverse.length := by
    cases h : (Γ0.map Prod.snd).reverse[i]? with
    | none => rw [h] at ht; cases ht
    | some _ => exact (List.getElem?_eq_some_iff.mp h).1
  have hLtP : i < params.length := by simpa [hLenΓ] using hLtRev
  have hIdxLt : params.length - 1 - i < params.length := by omega
  have hIdxLtΓ : params.length - 1 - i < (Γ0.map Prod.snd).length := by simp [hLenΓ]; omega
  have hRevT : (Γ0.map Prod.snd).reverse[i]? = (Γ0.map Prod.snd)[params.length - 1 - i]? := by
    rw [List.getElem?_reverse (by simpa [hLenΓ] using hLtRev)]
    simp [hLenΓ]
  rw [hRevT] at ht
  let q := params[params.length - 1 - i]
  have hq : params[params.length - 1 - i]? = some q := List.getElem?_eq_getElem hIdxLt
  have hLook : lookupType Γ0 q.name = some t := hLookup (params.length - 1 - i) q t hq ht
  obtain ⟨v, hRes, hMatchV⟩ := hT q.name t hLook
  have hSmSlot : (params.map (fun x => some x.name)).reverse[i]? = some (some q.name) := by
    rw [List.getElem?_reverse (by simp; omega)]
    simp only [List.length_map, List.getElem?_map, hq, Option.map_some]
  have hStkSlot : stk.stack[i]? = some v := by
    rw [hInv.slotEq i q.name hSmSlot, hRes]
  exact ⟨v, hStkSlot, hMatchV⟩

/-! ## `stackResultEquiv` Preservation of `acceptAgrees` -/

theorem stackResultEquiv_scriptAccepts {r1 r2 : EvalResult StackState}
    (h : stackResultEquiv r1 r2) :
    scriptAccepts r1 = scriptAccepts r2 := by
  cases r1 <;> cases r2 <;> simp [stackResultEquiv, scriptAccepts] at h ⊢
  subst h; rfl

theorem stackResultEquiv_acceptAgrees {anfRes : EvalResult ANF.Eval.State}
    {r1 r2 : EvalResult StackState}
    (hEq : stackResultEquiv r1 r2)
    (hAcc : acceptAgrees anfRes r2) :
    acceptAgrees anfRes r1 := by
  unfold acceptAgrees at hAcc ⊢
  rw [stackResultEquiv_scriptAccepts hEq]
  exact hAcc

/-! ## Canonical Constructor-Slot Deployment Helper -/

/-- Canonical non-trivial constant value matching an `ANFType` for certifying
constructor-parameterized contract templates via `bindConstructorProps`. -/
def canonicalConstForType : ANFType → Option ConstValue
  | .bigint     => some (.int 1)
  | .bool       => some (.bool true)
  | .byteString => some (.bytes (ByteArray.mk #[0x01, 0x02]))
  | .addr       => some (.bytes (ByteArray.mk (Array.replicate 20 0x11)))
  | .ripemd160  => some (.bytes (ByteArray.mk (Array.replicate 20 0x11)))
  | .sha256     => some (.bytes (ByteArray.mk (Array.replicate 32 0x22)))
  | .pubKey     => some (.bytes (ByteArray.mk (Array.replicate 33 0x02)))
  | .sig        => some (.bytes (ByteArray.mk (Array.replicate 71 0x30)))
  | .point      => some (.bytes (ByteArray.mk (Array.replicate 64 0x44)))
  | .p256Point   => some (.bytes (ByteArray.mk (Array.replicate 64 0x44)))
  | .p384Point   => some (.bytes (ByteArray.mk (Array.replicate 96 0x55)))
  | .rabinPubKey => some (.bytes (ByteArray.mk (Array.replicate 128 0x55)))
  | .rabinSig    => some (.bytes (ByteArray.mk (Array.replicate 128 0x33)))
  | _            => none

/-- Populate every unbound constructor property (`initialValue = none`) with a
well-typed canonical value of its declared `ANFType`. -/
def bindCanonicalCtorProps (p : ANFProgram) : ANFProgram :=
  let ctorVals := p.properties.filterMap fun prop =>
    match prop.initialValue with
    | some _ => none
    | none => (canonicalConstForType prop.type).map (prop.name, ·)
  bindConstructorProps p ctorVals

/-! ## Structural Equality on `List StackOp` (for peephole no-op fast path) -/

private def pushValEq : PushVal → PushVal → Bool
  | .bigint a, .bigint b => a == b
  | .bool a, .bool b => a == b
  | .bytes a, .bytes b => a.data == b.data
  | _, _ => false

private theorem pushValEq_sound : ∀ {a b : PushVal}, pushValEq a b = true → a = b
  | .bigint a, .bigint b, h => by simp [pushValEq] at h; subst h; rfl
  | .bool a, .bool b, h => by simp [pushValEq] at h; subst h; rfl
  | .bytes ⟨a⟩, .bytes ⟨b⟩, h => by simp [pushValEq] at h; subst h; rfl

mutual
private def stackOpEq : StackOp → StackOp → Bool
  | .push a, .push b => pushValEq a b
  | .dup, .dup => true
  | .swap, .swap => true
  | .roll a, .roll b => a == b
  | .pick a, .pick b => a == b
  | .pickStruct a, .pickStruct b => a == b
  | .drop, .drop => true
  | .nip, .nip => true
  | .over, .over => true
  | .rot, .rot => true
  | .tuck, .tuck => true
  | .opcode a, .opcode b => a == b
  | .ifOp t1 none, .ifOp t2 none => stackOpsEq t1 t2
  | .ifOp t1 (some e1), .ifOp t2 (some e2) => stackOpsEq t1 t2 && stackOpsEq e1 e2
  | .placeholder i1 n1, .placeholder i2 n2 => (i1 == i2) && (n1 == n2)
  | .pushCodesepIndex, .pushCodesepIndex => true
  | .rawBytes a, .rawBytes b => a.data == b.data
  | _, _ => false

private def stackOpsEq : List StackOp → List StackOp → Bool
  | [], [] => true
  | a :: as, b :: bs => stackOpEq a b && stackOpsEq as bs
  | _, _ => false
end

mutual
private theorem stackOpEq_sound_aux :
    ∀ (a b : StackOp), stackOpEq a b = true → a = b
  | .push x, .push y, h => congrArg StackOp.push (pushValEq_sound h)
  | .dup, .dup, _ => rfl
  | .swap, .swap, _ => rfl
  | .roll x, .roll y, h => by simp [stackOpEq] at h; subst h; rfl
  | .pick x, .pick y, h => by simp [stackOpEq] at h; subst h; rfl
  | .pickStruct x, .pickStruct y, h => by simp [stackOpEq] at h; subst h; rfl
  | .drop, .drop, _ => rfl
  | .nip, .nip, _ => rfl
  | .over, .over, _ => rfl
  | .rot, .rot, _ => rfl
  | .tuck, .tuck, _ => rfl
  | .opcode x, .opcode y, h => by simp [stackOpEq] at h; subst h; rfl
  | .ifOp t1 none, .ifOp t2 none, h =>
      congrArg (StackOp.ifOp · none) (stackOpsEq_sound_aux t1 t2 h)
  | .ifOp t1 (some e1), .ifOp t2 (some e2), h => by
      simp only [stackOpEq, Bool.and_eq_true] at h
      rw [stackOpsEq_sound_aux t1 t2 h.1, stackOpsEq_sound_aux e1 e2 h.2]
  | .placeholder i1 n1, .placeholder i2 n2, h => by
      simp [stackOpEq] at h; obtain ⟨rfl, rfl⟩ := h; rfl
  | .pushCodesepIndex, .pushCodesepIndex, _ => rfl
  | .rawBytes ⟨x⟩, .rawBytes ⟨y⟩, h => by simp [stackOpEq] at h; subst h; rfl
termination_by a _ => sizeOf a
decreasing_by all_goals simp_wf; try omega

private theorem stackOpsEq_sound_aux :
    ∀ (xs ys : List StackOp), stackOpsEq xs ys = true → xs = ys
  | [], [], _ => rfl
  | a :: as, b :: bs, h => by
      simp only [stackOpsEq, Bool.and_eq_true] at h
      rw [stackOpEq_sound_aux a b h.1, stackOpsEq_sound_aux as bs h.2]
termination_by xs _ => sizeOf xs
decreasing_by all_goals simp_wf; try omega
end

/-! ## Decidable End-to-End Verification Gate & Headline Theorem -/

/-- **Decidable Wave 1a static verification gate.**

Returns `true` when `p` is a well-formed single-public-method straight-line
program whose lowering, 4-phase peephole pass, and byte emission/parsing all
satisfy the compositional soundness preconditions. -/
def compSimStraightLineVerifiedB (p : ANFProgram) : Bool :=
  if !(WF.programIsWF p) then false else
  match p.methods.filter (·.isPublic) with
  | [m] =>
      if m.name == "constructor" then false
      else if !(distinctNames (m.params.map (·.name))) then false
      else if !(checkStraightLineMethod p.properties m) then false
      else
        match initialParamTypes? m.params with
        | none => false
        | some Γ0 =>
            let loweredOps := (Lower.lowerMethod p.methods p.properties m).ops
            let ts0 := (Γ0.map Prod.snd).reverse
            let finalOps := Pipeline.peepholeMethodOps loweredOps
            let peepOK := stackOpsEq finalOps loweredOps || peepholeTypesOK loweredOps ts0
            peepOK && compEmittableOps finalOps
  | _ => false

/-- **Headline Wave 1a End-to-End Compiler Soundness Theorem.**

For ANY `ANFProgram` `p` passing the decidable static gate
`compSimStraightLineVerifiedB p = true`, whenever `Pipeline.compileSafe p = .ok bytes`,
executing the parsed compiled script bytes via `Pipeline.Soundness.runParsedBytes` agrees
with `ANF.Eval.evalBindingsP` under consensus-faithful `acceptAgrees` on
**every** symbolic well-typed entry state `(initialAnf, initialStack)`.

Zero `sorry`, zero `native_decide`, zero codegen axioms. -/
theorem compileSafe_compSim_straightLine_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimStraightLineVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  -- 1. Unpack the decidable static gate `hVer`.
  unfold compSimStraightLineVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hVer
      cases hCtor : (m.name == "constructor") with
      | true => simp [hCtor] at hVer
      | false =>
          have hNameNe : m.name ≠ "constructor" := by
            intro heq; rw [heq] at hCtor; cases hCtor
          simp only [hCtor, Bool.false_eq_true, ↓reduceIte] at hVer
          cases hDist : distinctNames (m.params.map (·.name)) with
          | false => simp [hDist] at hVer
          | true =>
              simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
              cases hSL : checkStraightLineMethod p.properties m with
              | false => simp [hSL] at hVer
              | true =>
                  simp only [hSL, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hΓ0,
                    Bool.and_eq_true, Bool.or_eq_true] at hVer
                  obtain ⟨hPeepOK, hEmitOK⟩ := hVer
                  -- 2. Extract exact emitted bytes from `compileSafe p = .ok bytes`.
                  have hBytesEq : bytes = Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) := by
                    unfold Pipeline.compileSafe at hComp
                    cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
                    | error e => simp [hVal, Bind.bind, Except.bind] at hComp
                    | ok u =>
                        simp [hVal, Bind.bind, Except.bind] at hComp
                        exact hComp.symm
                  -- 3. Single-public-method shape ⇒ `emitFast = emitOpsFast finalOps`.
                  have ⟨hPubShape, _⟩ :=
                    Pipeline.Soundness.peepholeProgram_single_public_shape p m hPub hNameNe
                  let loweredOps := (Lower.lowerMethod p.methods p.properties m).ops
                  let finalOps := Pipeline.peepholeMethodOps loweredOps
                  have hEmitSingle : bytes = Emit.emitOpsFast finalOps := by
                    rw [hBytesEq]
                    unfold Emit.emitFast
                    rw [hPubShape]
                    rfl
                  -- 4. Emit / Parse round-trip on `finalOps`.
                  have hParseEquiv :
                      stackResultEquiv (Pipeline.Soundness.runParsedBytes bytes initialStack)
                        (runOps finalOps initialStack) := by
                    rw [hEmitSingle]
                    have hRT := runParsedBytes_emitOpsFast_eq_of_compEmittable finalOps hEmitOK initialStack
                    unfold Pipeline.Soundness.runParsedBytes
                    cases hP : Parse.parseScript (Emit.emitOpsFast finalOps) with
                    | error e =>
                        rw [hP] at hRT
                        cases hR : runOps finalOps initialStack with
                        | error _ => trivial
                        | ok _ => rw [hR] at hRT; exact False.elim hRT
                    | ok parsed =>
                        rw [hP] at hRT
                        exact hRT
                  -- 5. Peephole soundness (`runOps finalOps = runOps loweredOps`).
                  have hPeepEq : runOps finalOps initialStack = runOps loweredOps initialStack := by
                    rcases hPeepOK with hNoop | hTyOK
                    · have hEqOps : finalOps = loweredOps := stackOpsEq_sound_aux finalOps loweredOps hNoop
                      rw [hEqOps]
                    · have hMatch0 := stackMatchesTypes_of_entry m.params Γ0 initialAnf initialStack
                        hΓ0 hDist hInv hT
                      exact peepholeMethodOps_runOps_eq_of_typesOK loweredOps (Γ0.map Prod.snd).reverse
                        initialStack hMatch0 hTyOK
                  -- 6. Straight-line ANF → Stack lowering simulation.
                  have hSim := sim_lowerMethod_straightLine p m initialAnf initialStack Γ0
                    hΓ0 hSL hInv hT hProps hParams
                  -- 7. Compose steps 4, 5, and 6!
                  rw [← hPeepEq] at hSim
                  exact stackResultEquiv_acceptAgrees hParseEquiv hSim

/-! ## Wave 1b: Control Flow (`ifVal`, `loop`, `.methodCall`, Pure Builtins) Gate & Theorem -/

private theorem topTruthy_eq_of_canonStateRel {tags altTags : List CanonTag} {sP sO : StackState}
    (h : CanonStateRel tags altTags sP sO) :
    Stack.Eval.topTruthy sP.stack = Stack.Eval.topTruthy sO.stack := by
  obtain ⟨hStk, _⟩ := h
  cases tags with
  | nil =>
      cases h1 : sP.stack <;> cases h2 : sO.stack <;> simp [CanonListRel, h1, h2] at hStk ⊢
  | cons t ts =>
      cases h1 : sP.stack with
      | nil => simp [CanonListRel, h1] at hStk
      | cons vP rP =>
          cases h2 : sO.stack with
          | nil => simp [CanonListRel, h1, h2] at hStk
          | cons vO rO =>
              simp only [CanonListRel, h1, h2] at hStk
              simp only [Stack.Eval.topTruthy_cons, asBool?_eq_of_canonValRel hStk.1]

/-- **Decidable Wave 1b + 2a static verification gate (control flow + private method
inlining + pure builtins + `arrayLiteral`/`checkMultiSig`/`merkleRoot*`).**

Returns `true` when `p` is a well-formed single-public-method program whose
lowering (`checkExtMethod`), 4-phase nested-`OP_IF` altstack-aware peephole pass
(`peepholeIfTypesOK` or no-op), and extended byte emission/canonical-parse
round-trip (`compEmittableOpsExt` + `checkCanonMethod`) all satisfy the
compositional soundness preconditions. -/
def compSimCFVerifiedB (p : ANFProgram) : Bool :=
  if !(WF.programIsWF p) then false else
  match p.methods.filter (·.isPublic) with
  | [m] =>
      if m.name == "constructor" then false
      else if !(distinctNames (m.params.map (·.name))) then false
      else if !(checkExtMethod p.methods p.properties m) then false
      else
        match initialParamTypes? m.params with
        | none => false
        | some Γ0 =>
            let loweredOps := (Lower.lowerMethod p.methods p.properties m).ops
            let ts0 := (Γ0.map Prod.snd).reverse
            let finalOps := Pipeline.peepholeMethodOps loweredOps
            let foldedOps := foldPushRollPick finalOps
            let peepOK := stackOpsEq finalOps loweredOps || peepholeIfTypesOK loweredOps ts0
            let canonOK := checkCanonMethod foldedOps m.params.length
            peepOK && compEmittableOpsExt foldedOps && canonOK
  | _ => false

/-- **Headline Wave 1b + 2a End-to-End Compiler Soundness Theorem (Control Flow +
Private Method Inlining + Pure Builtins + `checkMultiSig` + `merkleRoot*`).**

For ANY `ANFProgram` `p` accepted by `compSimCFVerifiedB p = true`, whenever
`Pipeline.compileSafe p = .ok bytes`, executing the parsed wire bytes via
`Pipeline.Soundness.runParsedBytes` agrees with `ANF.Eval.evalBindingsP` under
consensus-faithful `acceptAgrees` on **every** symbolic well-typed entry state
`(initialAnf, initialStack)` with empty initial altstack.

Zero `sorry`, zero `native_decide`, zero codegen axioms. -/
theorem compileSafe_compSim_cf_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimCFVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  unfold compSimCFVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hVer
      cases hCtor : (m.name == "constructor") with
      | true => simp [hCtor] at hVer
      | false =>
          have hNameNe : m.name ≠ "constructor" := by
            intro heq; rw [heq] at hCtor; cases hCtor
          simp only [hCtor, Bool.false_eq_true, ↓reduceIte] at hVer
          cases hDist : distinctNames (m.params.map (·.name)) with
          | false => simp [hDist] at hVer
          | true =>
              simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
              cases hExt : checkExtMethod p.methods p.properties m with
              | false => simp [hExt] at hVer
              | true =>
                  simp only [hExt, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hΓ0,
                    Bool.and_eq_true, Bool.or_eq_true] at hVer
                  obtain ⟨⟨hPeepOK, hEmitOK⟩, hCanonOK⟩ := hVer
                  -- 1. Extract emitted bytes and single-public-method shape.
                  have hBytesEq : bytes = Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) := by
                    unfold Pipeline.compileSafe at hComp
                    cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
                    | error e => simp [hVal, Bind.bind, Except.bind] at hComp
                    | ok _ => simp [hVal, Bind.bind, Except.bind] at hComp; exact hComp.symm
                  have ⟨hPubShape, _⟩ :=
                    Pipeline.Soundness.peepholeProgram_single_public_shape p m hPub hNameNe
                  let loweredOps := (Lower.lowerMethod p.methods p.properties m).ops
                  let finalOps := Pipeline.peepholeMethodOps loweredOps
                  have hEmitSingle : bytes = Emit.emitOpsFast finalOps := by
                    rw [hBytesEq]; unfold Emit.emitFast; rw [hPubShape]; rfl
                  -- 2. Extended Emit / Parse / Eval acceptance agreement on `finalOps` (via `foldPushRollPick`).
                  let foldedOps := foldPushRollPick finalOps
                  have hLen0 : initialStack.stack.length = m.params.length := by
                    rw [hInv.lenEq]; simp
                  have hScriptAccEq :
                      scriptAccepts (Pipeline.Soundness.runParsedBytes bytes initialStack) =
                      scriptAccepts (runOps finalOps initialStack) := by
                    rw [hEmitSingle, ← emitOpsFast_foldPushRollPick finalOps]
                    unfold Pipeline.Soundness.runParsedBytes
                    rw [parseScript_emitOpsFast_of_compEmittableExt foldedOps hEmitOK]
                    have hFoldRun : runOps foldedOps initialStack = runOps finalOps initialStack :=
                      runOps_foldPushRollPick finalOps initialStack
                    rw [← hFoldRun]
                    unfold checkCanonMethod at hCanonOK
                    rw [Bool.or_eq_true] at hCanonOK
                    rcases hCanonOK with hCanonSome | hFixed
                    · rw [Option.isSome_iff_exists] at hCanonSome
                      obtain ⟨⟨tags', altTags'⟩, hCanon⟩ := hCanonSome
                      have hCanonRel :=
                        runParsedBytes_emitOpsFast_canonResultRel_of_compEmittableExt
                          foldedOps m.params.length tags' altTags' hEmitOK hCanon initialStack hLen0 hAlt0
                      rw [parseScript_emitOpsFast_of_compEmittableExt foldedOps hEmitOK] at hCanonRel
                      cases hP : runOps (canonOpsExt foldedOps) initialStack <;>
                      cases hO : runOps foldedOps initialStack <;>
                      simp only [hP, hO, CanonResultRel, scriptAccepts] at hCanonRel ⊢
                      exact topTruthy_eq_of_canonStateRel hCanonRel
                    · rw [canonOpsExt_eq_self_of_fixed foldedOps hFixed]
                  -- 3. Nested-`OP_IF` 4-phase peephole soundness (`runOps finalOps = runOps loweredOps`).
                  have hPeepEq : runOps finalOps initialStack = runOps loweredOps initialStack := by
                    rcases hPeepOK with hNoop | hTyOK
                    · rw [stackOpsEq_sound_aux finalOps loweredOps hNoop]
                    · have hMatch0 := stackMatchesTypes_of_entry m.params Γ0 initialAnf initialStack
                        hΓ0 hDist hInv hT
                      exact peepholeMethodOps_runOps_eq_of_ifTypesOK loweredOps (Γ0.map Prod.snd).reverse
                        initialStack hMatch0 hAlt0 hTyOK
                  -- 4. Extended ANF → Stack lowering simulation.
                  have hSim := sim_lowerMethod_ext p m initialAnf initialStack Γ0
                    hΓ0 hExt hInv hT hProps hParams
                  -- 5. Compose all layers!
                  unfold acceptAgrees at hSim ⊢
                  rw [hScriptAccEq, hPeepEq]
                  exact hSim

/-! ## Machine-Checked Trust-Boundary Audits -/

#audit_axioms compileSafe_compSim_straightLine_acceptAgrees
#audit_axioms compileSafe_compSim_cf_acceptAgrees
#audit_axioms compileSafe_compSim_dispatch_acceptAgrees
#audit_axioms compileSafe_compSim_dispatch_invalid_selector_rejects
#audit_axioms compileSafe_compSim_wotsTail_acceptAgrees

/-! ## Concrete Zero-`sorry`, Zero-`native_decide` Parametric Anti-Vacuity Instantiations -/

/-- A realistic deployed P2PKH contract parametric in ANY 20-byte `pubKeyHash`
(representing arbitrary real on-chain deployments). -/
def deployedP2PKH (pkh : ByteArray) : ANFProgram :=
  { contractName := "P2PKH"
    properties := [{ name := "pubKeyHash", type := .addr, readonly := true, initialValue := some (.bytes pkh) }]
    methods :=
      [ { name := "unlock"
          params := [{ name := "sig", type := .sig }, { name := "pubKey", type := .pubKey }]
          body :=
            [ ⟨"t0", .loadParam "sig", none⟩
            , ⟨"t1", .loadParam "pubKey", none⟩
            , ⟨"t2", .call "hash160" ["t1"], none⟩
            , ⟨"t3", .loadProp "pubKeyHash", none⟩
            , ⟨"t4", .binOp "===" "t2" "t3" (some "bytes"), none⟩
            , ⟨"t5", .assert "t4", none⟩
            , ⟨"t6", .call "checkSig" ["t0", "t1"], none⟩
            , ⟨"t7", .assert "t6", none⟩ ]
          isPublic := true } ] }

/-- Anti-vacuity executable guards: `deployedP2PKH` on a 20-byte `pubKeyHash`
passes both `compSimStraightLineVerifiedB` and `Pipeline.compileSafe`. -/
private def p2pkh20 : ANFProgram :=
  deployedP2PKH (ByteArray.mk #[0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                                0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11])

#guard compSimStraightLineVerifiedB p2pkh20 == true
#guard (Pipeline.compileSafe p2pkh20).isOk == true

/-- Wave 1b anti-vacuity contract exercising bounded `.loop`. -/
private def cfLoopProg : ANFProgram :=
  { contractName := "CFLoopGuard"
    properties := []
    methods :=
      [ { name := "check"
          params := [{ name := "x", type := .bigint }]
          body :=
            [ ⟨"t0", .loadParam "x", none⟩
            , ⟨"t1", .loop 3
                [ ⟨"l0", .loadParam "i", none⟩
                , ⟨"l1", .loadConst (.int 0), none⟩
                , ⟨"l2", .binOp ">=" "l0" "l1" (some "bigint"), none⟩
                , ⟨"l3", .assert "l2", none⟩ ] "i", none⟩
            , ⟨"t2", .loadConst (.int 0), none⟩
            , ⟨"t3", .binOp ">" "t0" "t2" (some "bigint"), none⟩
            , ⟨"t4", .assert "t3", none⟩ ]
          isPublic := true } ] }

#guard compSimCFVerifiedB cfLoopProg == true
#guard (Pipeline.compileSafe cfLoopProg).isOk == true

/-- Wave 1b anti-vacuity contract exercising `.ifVal` with both branches. -/
private def cfIfValProg : ANFProgram :=
  { contractName := "CFIfValGuard"
    properties := []
    methods :=
      [ { name := "check"
          params := [{ name := "flag", type := .bool }, { name := "x", type := .bigint }]
          body :=
            [ ⟨"t0", .loadParam "flag", none⟩
            , ⟨"t1", .loadParam "x", none⟩
            , ⟨"t2", .ifVal "t0"
                [ ⟨"a0", .loadConst (.int 1), none⟩
                , ⟨"a1", .binOp "+" "t1" "a0" (some "bigint"), none⟩ ]
                [ ⟨"b0", .loadConst (.int 2), none⟩
                , ⟨"b1", .binOp "+" "t1" "b0" (some "bigint"), none⟩ ], none⟩
            , ⟨"t3", .loadConst (.int 0), none⟩
            , ⟨"t4", .binOp ">" "t2" "t3" (some "bigint"), none⟩
            , ⟨"t5", .assert "t4", none⟩ ]
          isPublic := true } ] }

#guard compSimCFVerifiedB cfIfValProg == true
#guard (Pipeline.compileSafe cfIfValProg).isOk == true

/-- Wave 1b anti-vacuity contract exercising private `.methodCall` inlining + pure builtins
(`safediv`, `mulDiv`, `clamp`, `sign`, `len`). -/
private def cfMethodCallBuiltinsProg : ANFProgram :=
  { contractName := "CFMethodCallBuiltinsGuard"
    properties := []
    methods :=
      [ { name := "helper"
          params := [{ name := "a", type := .bigint }, { name := "b", type := .bigint }]
          body :=
            [ ⟨"h0", .loadParam "a", none⟩
            , ⟨"h1", .loadParam "b", none⟩
            , ⟨"h2", .call "safediv" ["h0", "h1"], none⟩
            , ⟨"h3", .loadConst (.int 10), none⟩
            , ⟨"h4", .loadConst (.int 2), none⟩
            , ⟨"h5", .call "mulDiv" ["h2", "h3", "h4"], none⟩
            , ⟨"h6", .loadConst (.int 0), none⟩
            , ⟨"h7", .loadConst (.int 100), none⟩
            , ⟨"h8", .call "clamp" ["h5", "h6", "h7"], none⟩
            , ⟨"h9", .call "sign" ["h8"], none⟩ ]
          isPublic := false }
      , { name := "check"
          params := [{ name := "x", type := .bigint }, { name := "y", type := .bigint }, { name := "bs", type := .byteString }]
          body :=
            [ ⟨"t0", .loadConst .thisRef, none⟩
            , ⟨"t1", .loadParam "x", none⟩
            , ⟨"t2", .loadParam "y", none⟩
            , ⟨"t3", .methodCall "t0" "helper" ["t1", "t2"], none⟩
            , ⟨"t4", .loadParam "bs", none⟩
            , ⟨"t5", .call "len" ["t4"], none⟩
            , ⟨"t6", .binOp "+" "t3" "t5" (some "bigint"), none⟩
            , ⟨"t7", .loadConst (.int 0), none⟩
            , ⟨"t8", .binOp ">=" "t6" "t7" (some "bigint"), none⟩
            , ⟨"t9", .assert "t8", none⟩ ]
          isPublic := true } ] }

#guard compSimCFVerifiedB cfMethodCallBuiltinsProg == true
#guard (Pipeline.compileSafe cfMethodCallBuiltinsProg).isOk == true

/-- Wave 1b anti-vacuity guard for the O(1) modular `verifyWOTSPlus` crypto hook
on the full `PostQuantumWOTSPlusWallet` contract. -/
private def wotsWallet20 : ANFProgram :=
  WotsPlusEndToEnd.postQuantumWOTSPlusWalletProg
    (ByteArray.mk (Array.replicate 20 0x11))
    (ByteArray.mk (Array.replicate 20 0x22))

#guard compSimWotsTailVerifiedB wotsWallet20 == true
#guard (Pipeline.compileSafe wotsWallet20).isOk == true

/-- Wave 2a anti-vacuity guard for 2-of-3 multisig (`arrayLiteral` + `checkMultiSig`
+ `OP_CHECKMULTISIGVERIFY` peephole fusion). -/
private def multisig2of3Prog : ANFProgram :=
  { contractName := "MultiSig2of3Guard"
    properties :=
      [ { name := "pk1", type := .pubKey, readonly := true, initialValue := some (.bytes (ByteArray.mk (Array.replicate 33 0x02))) }
      , { name := "pk2", type := .pubKey, readonly := true, initialValue := some (.bytes (ByteArray.mk (Array.replicate 33 0x03))) }
      , { name := "pk3", type := .pubKey, readonly := true, initialValue := some (.bytes (ByteArray.mk (Array.replicate 33 0x04))) } ]
    methods :=
      [ { name := "unlock"
          params := [{ name := "sig1", type := .sig }, { name := "sig2", type := .sig }, { name := "amount", type := .bigint }]
          body :=
            [ ⟨"t0", .loadParam "sig1", none⟩
            , ⟨"t1", .loadParam "sig2", none⟩
            , ⟨"t2", .arrayLiteral ["t0", "t1"], none⟩
            , ⟨"t3", .loadProp "pk1", none⟩
            , ⟨"t4", .loadProp "pk2", none⟩
            , ⟨"t5", .loadProp "pk3", none⟩
            , ⟨"t6", .arrayLiteral ["t3", "t4", "t5"], none⟩
            , ⟨"t7", .call "checkMultiSig" ["t2", "t6"], none⟩
            , ⟨"t8", .assert "t7", none⟩
            , ⟨"t9", .loadParam "amount", none⟩
            , ⟨"t10", .loadConst (.int 0), none⟩
            , ⟨"t11", .binOp ">" "t9" "t10" (some "bigint"), none⟩
            , ⟨"t12", .assert "t11", none⟩ ]
          isPublic := true } ] }

#guard compSimCFVerifiedB multisig2of3Prog == true
#guard (Pipeline.compileSafe multisig2of3Prog).isOk == true

/-- Wave 2a anti-vacuity guard for multi-method dispatch combining
`merkleRootSha256` (depth 2) and `reverseBytes`/`split`. -/
private def dispatch2Prog : ANFProgram :=
  { contractName := "Dispatch2Guard"
    properties :=
      [ { name := "expectedRoot", type := .sha256, readonly := true, initialValue := some (.bytes (ByteArray.mk (Array.replicate 32 0xaa))) } ]
    methods :=
      [ { name := "verifyMerkle"
          params := [{ name := "leaf", type := .sha256 }, { name := "proof", type := .byteString }, { name := "idx", type := .bigint }]
          body :=
            [ ⟨"t0", .loadParam "leaf", none⟩
            , ⟨"t1", .loadParam "proof", none⟩
            , ⟨"t2", .loadParam "idx", none⟩
            , ⟨"t3", .loadConst (.int 2), none⟩
            , ⟨"t4", .call "merkleRootSha256" ["t0", "t1", "t2", "t3"], none⟩
            , ⟨"t5", .loadProp "expectedRoot", none⟩
            , ⟨"t6", .binOp "===" "t4" "t5" (some "bytes"), none⟩
            , ⟨"t7", .assert "t6", none⟩ ]
          isPublic := true }
      , { name := "verifyReverse"
          params := [{ name := "data", type := .byteString }, { name := "expected", type := .byteString }]
          body :=
            [ ⟨"r0", .loadParam "data", none⟩
            , ⟨"r1", .call "reverseBytes" ["r0"], none⟩
            , ⟨"r2", .loadParam "expected", none⟩
            , ⟨"r3", .binOp "===" "r1" "r2" (some "bytes"), none⟩
            , ⟨"r4", .assert "r3", none⟩ ]
          isPublic := true } ] }

#guard compSimDispatchVerifiedB dispatch2Prog == true
#guard (Pipeline.compileSafe dispatch2Prog).isOk == true

/-- Wave 2b anti-vacuity guard for empty-else multi-result `ifVal` (reconciling
multiple branch-local results when `els = []`). -/
private def emptyElseMultiTempProg : ANFProgram :=
  { contractName := "EmptyElseMultiTempGuard"
    properties := []
    methods :=
      [ { name := "check"
          params := [{ name := "flag", type := .bool }, { name := "x", type := .bigint }]
          body :=
            [ ⟨"t0", .loadConst (.int 1), none⟩
            , ⟨"a", .loadConst (.refAlias "t0"), none⟩
            , ⟨"t1", .loadConst (.int 2), none⟩
            , ⟨"b", .loadConst (.refAlias "t1"), none⟩
            , ⟨"t2", .loadParam "flag", none⟩
            , ⟨"t8", .ifVal "t2"
                [ ⟨"t3", .loadParam "x", none⟩
                , ⟨"t4", .binOp "+" "t3" "a" none, none⟩
                , ⟨"a", .loadConst (.refAlias "t4"), none⟩
                , ⟨"t5", .binOp "+" "a" "b" none, none⟩
                , ⟨"b", .loadConst (.refAlias "t5"), none⟩ ]
                [] [], none⟩
            , ⟨"t9", .binOp "+" "a" "b" none, none⟩
            , ⟨"t10", .loadConst (.int 0), none⟩
            , ⟨"t11", .binOp ">" "t9" "t10" none, none⟩
            , ⟨"t12", .assert "t11", none⟩ ]
          isPublic := true } ] }

#guard compSimCFVerifiedB emptyElseMultiTempProg == true
#guard (Pipeline.compileSafe emptyElseMultiTempProg).isOk == true

/-- Wave 2b anti-vacuity guard for bigint bitwise (`&`, `|`, `^`, `~`) and shift
(`<<`, `>>`) operations with mixed `tInt`/`tBytes` peephole fusion. -/
private def bitwiseShiftProg : ANFProgram :=
  { contractName := "BitwiseShiftGuard"
    properties :=
      [ { name := "a", type := .bigint, readonly := true, initialValue := some (.int 15) }
      , { name := "b", type := .bigint, readonly := true, initialValue := some (.int 6) } ]
    methods :=
      [ { name := "test"
          params := [{ name := "expected", type := .bigint }]
          body :=
            [ ⟨"t0", .loadProp "a", none⟩
            , ⟨"t1", .loadProp "b", none⟩
            , ⟨"t2", .binOp "&" "t0" "t1" none, none⟩
            , ⟨"t3", .loadProp "a", none⟩
            , ⟨"t4", .loadProp "b", none⟩
            , ⟨"t5", .binOp "|" "t3" "t4" none, none⟩
            , ⟨"t6", .binOp "^" "t2" "t5" none, none⟩
            , ⟨"t7", .unaryOp "~" "t6" none, none⟩
            , ⟨"t8", .loadProp "a", none⟩
            , ⟨"t9", .loadConst (.int 1), none⟩
            , ⟨"t10", .binOp "<<" "t8" "t9" none, none⟩
            , ⟨"t11", .loadConst (.int 1), none⟩
            , ⟨"t12", .binOp ">>" "t10" "t11" none, none⟩
            , ⟨"t13", .binOp "===" "t7" "t12" none, none⟩
            , ⟨"t14", .assert "t13", none⟩
            , ⟨"t15", .loadParam "expected", none⟩
            , ⟨"t16", .loadProp "a", none⟩
            , ⟨"t17", .binOp "===" "t15" "t16" none, none⟩
            , ⟨"t18", .assert "t17", none⟩ ]
          isPublic := true } ] }

#guard compSimCFVerifiedB bitwiseShiftProg == true
#guard (Pipeline.compileSafe bitwiseShiftProg).isOk == true

/-- Wave 2b anti-vacuity guard for zero-axiom `verifyRabinSig` + F-148 terminal
`if/else` dispatch (`oracle-price` + `price-bet` shape). -/
private def rabinTerminalIfDispatchProg : ANFProgram :=
  { contractName := "RabinTerminalIfDispatchGuard"
    properties :=
      [ { name := "oraclePk", type := .rabinPubKey, readonly := true,
          initialValue := some (.bytes (ByteArray.mk (Array.replicate 128 0x55))) }
      , { name := "alicePk", type := .pubKey, readonly := true,
          initialValue := some (.bytes (ByteArray.mk (Array.replicate 33 0x02))) }
      , { name := "bobPk", type := .pubKey, readonly := true,
          initialValue := some (.bytes (ByteArray.mk (Array.replicate 33 0x03))) }
      , { name := "strike", type := .bigint, readonly := true,
          initialValue := some (.int 100) } ]
    methods :=
      [ { name := "settle"
          params :=
            [ { name := "price", type := .bigint }
            , { name := "rabinSig", type := .rabinSig }
            , { name := "padding", type := .byteString }
            , { name := "aliceSig", type := .sig }
            , { name := "bobSig", type := .sig } ]
          body :=
            [ ⟨"t0", .loadParam "price", none⟩
            , ⟨"t1", .loadConst (.int 8), none⟩
            , ⟨"t2", .call "num2bin" ["t0", "t1"], none⟩
            , ⟨"t3", .loadParam "rabinSig", none⟩
            , ⟨"t4", .loadParam "padding", none⟩
            , ⟨"t5", .loadProp "oraclePk", none⟩
            , ⟨"t6", .call "verifyRabinSig" ["t2", "t3", "t4", "t5"], none⟩
            , ⟨"t7", .assert "t6", none⟩
            , ⟨"t8", .loadParam "price", none⟩
            , ⟨"t9", .loadProp "strike", none⟩
            , ⟨"t10", .binOp ">" "t8" "t9" (some "bigint"), none⟩
            , ⟨"t19", .ifVal "t10"
                [ ⟨"t11", .loadParam "aliceSig", none⟩
                , ⟨"t12", .loadProp "alicePk", none⟩
                , ⟨"t13", .call "checkSig" ["t11", "t12"], none⟩
                , ⟨"t14", .assert "t13", none⟩ ]
                [ ⟨"t15", .loadParam "bobSig", none⟩
                , ⟨"t16", .loadProp "bobPk", none⟩
                , ⟨"t17", .call "checkSig" ["t15", "t16"], none⟩
                , ⟨"t18", .assert "t17", none⟩ ]
                [], none⟩ ]
          isPublic := true }
      , { name := "cancel"
          params := [{ name := "aliceSig", type := .sig }]
          body :=
            [ ⟨"c0", .loadParam "aliceSig", none⟩
            , ⟨"c1", .loadProp "alicePk", none⟩
            , ⟨"c2", .call "checkSig" ["c0", "c1"], none⟩
            , ⟨"c3", .assert "c2", none⟩ ]
          isPublic := true } ] }

#guard compSimDispatchVerifiedB rabinTerminalIfDispatchProg == true
#guard (Pipeline.compileSafe rabinTerminalIfDispatchProg).isOk == true

/-! ## Wave 3a Stateful Compositional Soundness Audit & Anti-Vacuity Guards -/

#audit_axioms compileSafe_compSim_stateful_acceptAgrees

/-- Wave 3a anti-vacuity guard 1: readonly-preimage stateful contract
(`check_preimage` + `extractLocktime` + comparison + terminal `assert`). -/
private def statefulReadonlyPreimageProg : ANFProgram :=
  { contractName := "StatefulReadonlyPreimageGuard"
    properties :=
      [ { name := "minLocktime", type := .bigint, readonly := true, initialValue := some (.int 100) } ]
    methods :=
      [ { name := "unlock"
          params := [{ name := "txPreimage", type := .sigHashPreimage }]
          body :=
            [ ⟨"t0", .loadParam "txPreimage", none⟩
            , ⟨"t1", .checkPreimage "t0" none .lowS, none⟩
            , ⟨"t2", .assert "t1", none⟩
            , ⟨"t3", .loadParam "txPreimage", none⟩
            , ⟨"t4", .call "extractLocktime" ["t3"], none⟩
            , ⟨"t5", .loadProp "minLocktime", none⟩
            , ⟨"t6", .binOp ">=" "t4" "t5" (some "bigint"), none⟩
            , ⟨"t7", .assert "t6", none⟩ ]
          isPublic := true } ] }

#guard compSimStatefulVerifiedB statefulReadonlyPreimageProg == true
#guard (Pipeline.compileSafe statefulReadonlyPreimageProg).isOk == true

/-- Wave 3a anti-vacuity guard 2: fixed-width stateful counter (`check_preimage`,
`deserialize_state`, `load_prop`, `update_prop`, `get_state_script`,
`computeStateOutput`, `hash256`, `extractOutputHash`, terminal `assert`). -/
private def statefulCounterProg : ANFProgram :=
  { contractName := "StatefulCounterGuard"
    properties :=
      [ { name := "count", type := .bigint, readonly := false, initialValue := none } ]
    methods :=
      [ { name := "increment"
          params :=
            [ { name := "txPreimage", type := .sigHashPreimage }
            , { name := "_changePKH", type := .ripemd160 }
            , { name := "_changeAmount", type := .bigint } ]
          body :=
            [ ⟨"t0", .loadParam "txPreimage", none⟩
            , ⟨"t1", .checkPreimage "t0" none .lowS, none⟩
            , ⟨"t2", .assert "t1", none⟩
            , ⟨"t3", .loadParam "txPreimage", none⟩
            , ⟨"t4", .deserializeState "t3", none⟩
            , ⟨"t5", .loadProp "count", none⟩
            , ⟨"t6", .loadConst (.int 1), none⟩
            , ⟨"t7", .binOp "+" "t5" "t6" (some "bigint"), none⟩
            , ⟨"t8", .updateProp "count" "t7", none⟩
            , ⟨"t9", .getStateScript, none⟩
            , ⟨"t10", .loadParam "txPreimage", none⟩
            , ⟨"t11", .call "extractAmount" ["t10"], none⟩
            , ⟨"t12", .loadParam "txPreimage", none⟩
            , ⟨"t13", .call "computeStateOutput" ["t12", "t9", "t11"], none⟩
            , ⟨"t14", .loadParam "_changePKH", none⟩
            , ⟨"t15", .loadParam "_changeAmount", none⟩
            , ⟨"t16", .call "buildChangeOutput" ["t14", "t15"], none⟩
            , ⟨"t17", .call "cat" ["t13", "t16"], none⟩
            , ⟨"t18", .call "hash256" ["t17"], none⟩
            , ⟨"t19", .loadParam "txPreimage", none⟩
            , ⟨"t20", .call "extractOutputHash" ["t19"], none⟩
            , ⟨"t21", .binOp "===" "t18" "t20" (some "bytes"), none⟩
            , ⟨"t22", .assert "t21", none⟩ ]
          isPublic := true } ] }

#guard compSimStatefulVerifiedB statefulCounterProg == true
#guard (Pipeline.compileSafe statefulCounterProg).isOk == true

/-! ## Wave 3b Low-S OP_PUSH_TX, Multi-Method Stateful Dispatch & VarLen State Audits & Guards -/

#audit_axioms pushTxBindingSound_lowS
#audit_axioms compileSafe_compSim_stateful_acceptAgrees_lowS
#audit_axioms compileSafe_compSim_statefulDispatch_acceptAgrees_lowS
#audit_axioms compileSafe_compSim_statefulDispatch_statelessArm_acceptAgrees
#audit_axioms compileSafe_compSim_statefulDispatch_invalid_selector_rejects

-- Wave 3b anti-vacuity guard 1: default sighash flag byte and single-method low-S gates
#guard pushTxFlagByte none == 0x41
#guard validPushTxFlagByteB (pushTxFlagByte none) == true
#guard compSimStatefulLowSVerifiedB statefulReadonlyPreimageProg == true
#guard compSimStatefulLowSVerifiedB statefulCounterProg == true

/-- Wave 3b anti-vacuity guard 2: multi-method stateful dispatch contract
combining a state-mutating `increment` arm and a stateless `verify` arm
(exercises both `compileSafe_compSim_statefulDispatch_acceptAgrees_lowS` and
`compileSafe_compSim_statefulDispatch_statelessArm_acceptAgrees`). -/
private def statefulDispatch2Prog : ANFProgram :=
  { contractName := "StatefulDispatch2Guard"
    properties :=
      [ { name := "count", type := .bigint, readonly := false, initialValue := none }
      , { name := "minVal", type := .bigint, readonly := true, initialValue := some (.int 10) } ]
    methods :=
      [ { name := "increment"
          params :=
            [ { name := "txPreimage", type := .sigHashPreimage }
            , { name := "_changePKH", type := .ripemd160 }
            , { name := "_changeAmount", type := .bigint } ]
          body :=
            [ ⟨"t0", .loadParam "txPreimage", none⟩
            , ⟨"t1", .checkPreimage "t0" none .lowS, none⟩
            , ⟨"t2", .assert "t1", none⟩
            , ⟨"t3", .loadParam "txPreimage", none⟩
            , ⟨"t4", .deserializeState "t3", none⟩
            , ⟨"t5", .loadProp "count", none⟩
            , ⟨"t6", .loadConst (.int 1), none⟩
            , ⟨"t7", .binOp "+" "t5" "t6" (some "bigint"), none⟩
            , ⟨"t8", .updateProp "count" "t7", none⟩
            , ⟨"t9", .getStateScript, none⟩
            , ⟨"t10", .loadParam "txPreimage", none⟩
            , ⟨"t11", .call "extractAmount" ["t10"], none⟩
            , ⟨"t12", .loadParam "txPreimage", none⟩
            , ⟨"t13", .call "computeStateOutput" ["t12", "t9", "t11"], none⟩
            , ⟨"t14", .loadParam "_changePKH", none⟩
            , ⟨"t15", .loadParam "_changeAmount", none⟩
            , ⟨"t16", .call "buildChangeOutput" ["t14", "t15"], none⟩
            , ⟨"t17", .call "cat" ["t13", "t16"], none⟩
            , ⟨"t18", .call "hash256" ["t17"], none⟩
            , ⟨"t19", .loadParam "txPreimage", none⟩
            , ⟨"t20", .call "extractOutputHash" ["t19"], none⟩
            , ⟨"t21", .binOp "===" "t18" "t20" (some "bytes"), none⟩
            , ⟨"t22", .assert "t21", none⟩ ]
          isPublic := true }
      , { name := "verify"
          params := [{ name := "x", type := .bigint }]
          body :=
            [ ⟨"v0", .loadParam "x", none⟩
            , ⟨"v1", .loadProp "minVal", none⟩
            , ⟨"v2", .binOp ">=" "v0" "v1" (some "bigint"), none⟩
            , ⟨"v3", .assert "v2", none⟩ ]
          isPublic := true } ] }

#guard compSimStatefulDispatchVerifiedB statefulDispatch2Prog == true
#guard (Pipeline.compileSafe statefulDispatch2Prog).isOk == true

/-- Wave 3b anti-vacuity guard 3: variable-length `ByteString` mutable state
contract (exercises `deserialize_state` varint + push-data decoding and
`_codePart` reconstruction). -/
private def statefulVarLenByteStringProg : ANFProgram :=
  { contractName := "StatefulVarLenByteStringGuard"
    properties :=
      [ { name := "message", type := .byteString, readonly := false, initialValue := none } ]
    methods :=
      [ { name := "setMessage"
          params :=
            [ { name := "newMsg", type := .byteString }
            , { name := "txPreimage", type := .sigHashPreimage }
            , { name := "_changePKH", type := .ripemd160 }
            , { name := "_changeAmount", type := .bigint } ]
          body :=
            [ ⟨"t0", .loadParam "txPreimage", none⟩
            , ⟨"t1", .checkPreimage "t0" none .lowS, none⟩
            , ⟨"t2", .assert "t1", none⟩
            , ⟨"t3", .loadParam "txPreimage", none⟩
            , ⟨"t4", .deserializeState "t3", none⟩
            , ⟨"t5", .loadParam "newMsg", none⟩
            , ⟨"t6", .updateProp "message" "t5", none⟩
            , ⟨"t7", .getStateScript, none⟩
            , ⟨"t8", .loadParam "txPreimage", none⟩
            , ⟨"t9", .call "extractAmount" ["t8"], none⟩
            , ⟨"t10", .loadParam "txPreimage", none⟩
            , ⟨"t11", .call "computeStateOutput" ["t10", "t7", "t9"], none⟩
            , ⟨"t12", .loadParam "_changePKH", none⟩
            , ⟨"t13", .loadParam "_changeAmount", none⟩
            , ⟨"t14", .call "buildChangeOutput" ["t12", "t13"], none⟩
            , ⟨"t15", .call "cat" ["t11", "t14"], none⟩
            , ⟨"t16", .call "hash256" ["t15"], none⟩
            , ⟨"t17", .loadParam "txPreimage", none⟩
            , ⟨"t18", .call "extractOutputHash" ["t17"], none⟩
            , ⟨"t19", .binOp "===" "t16" "t18" (some "bytes"), none⟩
            , ⟨"t20", .assert "t19", none⟩ ]
          isPublic := true } ] }

#guard compSimStatefulLowSVerifiedB statefulVarLenByteStringProg == true
#guard (Pipeline.compileSafe statefulVarLenByteStringProg).isOk == true

/-! ## Wave 4a Stateful Control-Flow, Math Builtins & Param-Shadow Anti-Vacuity Guards -/

/-- Wave 4a anti-vacuity guard 1: stateful contract with multi-result `ifVal`
(`results = ["na", "nb"]`), branch-local `update_prop` inside an `if` arm,
and a readonly placeholder `load_prop` (`initialValue := none`). -/
private def statefulMergedLocalsBranchUpdProg : ANFProgram :=
  { contractName := "StatefulMergedLocalsBranchUpdGuard"
    properties :=
      [ { name := "count", type := .bigint, readonly := false, initialValue := none }
      , { name := "bonus", type := .bigint, readonly := true, initialValue := none } ]
    methods :=
      [ { name := "step"
          params :=
            [ { name := "flag", type := .bool }
            , { name := "txPreimage", type := .sigHashPreimage }
            , { name := "_changePKH", type := .ripemd160 }
            , { name := "_changeAmount", type := .bigint } ]
          body :=
            [ ⟨"t0", .loadParam "txPreimage", none⟩
            , ⟨"t1", .checkPreimage "t0" none .lowS, none⟩
            , ⟨"t2", .assert "t1", none⟩
            , ⟨"t3", .loadParam "txPreimage", none⟩
            , ⟨"t4", .deserializeState "t3", none⟩
            , ⟨"t5", .loadProp "count", none⟩
            , ⟨"t6", .loadProp "bonus", none⟩
            , ⟨"t7", .loadParam "flag", none⟩
            , ⟨"t8", .ifVal "t7"
                [ ⟨"ta0", .binOp "+" "t5" "t6" (some "bigint"), none⟩
                , ⟨"ta1", .updateProp "count" "ta0", none⟩
                , ⟨"na", .loadConst (.int 1), none⟩
                , ⟨"nb", .loadConst (.int 2), none⟩ ]
                [ ⟨"ea0", .loadConst (.int 3), none⟩
                , ⟨"ea1", .updateProp "count" "ea0", none⟩
                , ⟨"na", .loadConst (.int 4), none⟩
                , ⟨"nb", .loadConst (.int 5), none⟩ ]
                ["count", "na", "nb"], none⟩
            , ⟨"t9", .binOp "+" "na" "nb" (some "bigint"), none⟩
            , ⟨"t10", .loadProp "count", none⟩
            , ⟨"t11", .binOp "+" "t10" "t9" (some "bigint"), none⟩
            , ⟨"t12", .updateProp "count" "t11", none⟩
            , ⟨"t13", .getStateScript, none⟩
            , ⟨"t14", .loadParam "txPreimage", none⟩
            , ⟨"t15", .call "extractAmount" ["t14"], none⟩
            , ⟨"t16", .loadParam "txPreimage", none⟩
            , ⟨"t17", .call "computeStateOutput" ["t16", "t13", "t15"], none⟩
            , ⟨"t18", .loadParam "_changePKH", none⟩
            , ⟨"t19", .loadParam "_changeAmount", none⟩
            , ⟨"t20", .call "buildChangeOutput" ["t18", "t19"], none⟩
            , ⟨"t21", .call "cat" ["t17", "t20"], none⟩
            , ⟨"t22", .call "hash256" ["t21"], none⟩
            , ⟨"t23", .loadParam "txPreimage", none⟩
            , ⟨"t24", .call "extractOutputHash" ["t23"], none⟩
            , ⟨"t25", .binOp "===" "t22" "t24" (some "bytes"), none⟩
            , ⟨"t26", .assert "t25", none⟩ ]
          isPublic := true } ] }

#guard compSimStatefulLowSVerifiedB statefulMergedLocalsBranchUpdProg == true
#guard (Pipeline.compileSafe statefulMergedLocalsBranchUpdProg).isOk == true

/-- Wave 4a anti-vacuity guard 2: stateful math contract exercising `pow`,
`sqrt`, `gcd`, and `log2` inside a stateful `check_preimage` method. -/
private def statefulMathBuiltinsProg : ANFProgram :=
  { contractName := "StatefulMathBuiltinsGuard"
    properties :=
      [ { name := "val", type := .bigint, readonly := false, initialValue := none } ]
    methods :=
      [ { name := "compute"
          params :=
            [ { name := "exp", type := .bigint }
            , { name := "txPreimage", type := .sigHashPreimage }
            , { name := "_changePKH", type := .ripemd160 }
            , { name := "_changeAmount", type := .bigint } ]
          body :=
            [ ⟨"t0", .loadParam "txPreimage", none⟩
            , ⟨"t1", .checkPreimage "t0" none .lowS, none⟩
            , ⟨"t2", .assert "t1", none⟩
            , ⟨"t3", .loadParam "txPreimage", none⟩
            , ⟨"t4", .deserializeState "t3", none⟩
            , ⟨"t5", .loadProp "val", none⟩
            , ⟨"t6", .loadParam "exp", none⟩
            , ⟨"t7", .call "pow" ["t5", "t6"], none⟩
            , ⟨"t8", .call "sqrt" ["t7"], none⟩
            , ⟨"t9", .call "gcd" ["t8", "t6"], none⟩
            , ⟨"t10", .call "log2" ["t9"], none⟩
            , ⟨"t11", .updateProp "val" "t10", none⟩
            , ⟨"t12", .getStateScript, none⟩
            , ⟨"t13", .loadParam "txPreimage", none⟩
            , ⟨"t14", .call "extractAmount" ["t13"], none⟩
            , ⟨"t15", .loadParam "txPreimage", none⟩
            , ⟨"t16", .call "computeStateOutput" ["t15", "t12", "t14"], none⟩
            , ⟨"t17", .loadParam "_changePKH", none⟩
            , ⟨"t18", .loadParam "_changeAmount", none⟩
            , ⟨"t19", .call "buildChangeOutput" ["t17", "t18"], none⟩
            , ⟨"t20", .call "cat" ["t16", "t19"], none⟩
            , ⟨"t21", .call "hash256" ["t20"], none⟩
            , ⟨"t22", .loadParam "txPreimage", none⟩
            , ⟨"t23", .call "extractOutputHash" ["t22"], none⟩
            , ⟨"t24", .binOp "===" "t21" "t23" (some "bytes"), none⟩
            , ⟨"t25", .assert "t24", none⟩ ]
          isPublic := true } ] }

#guard compSimStatefulLowSVerifiedB statefulMathBuiltinsProg == true
#guard (Pipeline.compileSafe statefulMathBuiltinsProg).isOk == true

/-- Wave 4a anti-vacuity guard 3: stateful contract whose parameter `count`
shadows mutable property `count` (`shadowRenameMethod`) with an `if`-without-`else`
branch performing `update_prop`. -/
private def statefulParamShadowProg : ANFProgram :=
  { contractName := "StatefulParamShadowGuard"
    properties :=
      [ { name := "count", type := .bigint, readonly := false, initialValue := none } ]
    methods :=
      [ { name := "set"
          params :=
            [ { name := "flag", type := .bool }
            , { name := "count", type := .bigint }
            , { name := "txPreimage", type := .sigHashPreimage }
            , { name := "_changePKH", type := .ripemd160 }
            , { name := "_changeAmount", type := .bigint } ]
          body :=
            [ ⟨"t0", .loadParam "txPreimage", none⟩
            , ⟨"t1", .checkPreimage "t0" none .lowS, none⟩
            , ⟨"t2", .assert "t1", none⟩
            , ⟨"t3", .loadParam "txPreimage", none⟩
            , ⟨"t4", .deserializeState "t3", none⟩
            , ⟨"t5", .loadParam "flag", none⟩
            , ⟨"t6", .ifVal "t5"
                [ ⟨"t7", .loadParam "count", none⟩
                , ⟨"t8", .updateProp "count" "t7", none⟩ ]
                [] [], none⟩
            , ⟨"t9", .getStateScript, none⟩
            , ⟨"t10", .loadParam "txPreimage", none⟩
            , ⟨"t11", .call "extractAmount" ["t10"], none⟩
            , ⟨"t12", .loadParam "txPreimage", none⟩
            , ⟨"t13", .call "computeStateOutput" ["t12", "t9", "t11"], none⟩
            , ⟨"t14", .loadParam "_changePKH", none⟩
            , ⟨"t15", .loadParam "_changeAmount", none⟩
            , ⟨"t16", .call "buildChangeOutput" ["t14", "t15"], none⟩
            , ⟨"t17", .call "cat" ["t13", "t16"], none⟩
            , ⟨"t18", .call "hash256" ["t17"], none⟩
            , ⟨"t19", .loadParam "txPreimage", none⟩
            , ⟨"t20", .call "extractOutputHash" ["t19"], none⟩
            , ⟨"t21", .binOp "===" "t18" "t20" (some "bytes"), none⟩
            , ⟨"t22", .assert "t21", none⟩ ]
          isPublic := true } ] }

#guard compSimStatefulLowSVerifiedB statefulParamShadowProg == true
#guard (Pipeline.compileSafe statefulParamShadowProg).isOk == true

/-- Wave 4b anti-vacuity guard 1: BabyBear base field (`bbFieldAdd`, `bbFieldSub`,
`bbFieldMul`, `bbFieldInv`) single-method stateless contract verified by
`compSimCFVerifiedB`. -/
private def babyBearBaseGuardProg : ANFProgram :=
  { contractName := "BabyBearBaseGuard"
    properties := []
    methods :=
      [ { name := "check"
          params :=
            [ { name := "a", type := .bigint }
            , { name := "b", type := .bigint }
            , { name := "expected", type := .bigint } ]
          body :=
            [ ⟨"t0", .loadParam "a", none⟩
            , ⟨"t1", .loadParam "b", none⟩
            , ⟨"t2", .call "bbFieldAdd" ["t0", "t1"], none⟩
            , ⟨"t3", .call "bbFieldSub" ["t2", "t1"], none⟩
            , ⟨"t4", .call "bbFieldInv" ["t1"], none⟩
            , ⟨"t5", .call "bbFieldMul" ["t3", "t4"], none⟩
            , ⟨"t6", .loadParam "expected", none⟩
            , ⟨"t7", .binOp "===" "t5" "t6" none, none⟩
            , ⟨"t8", .assert "t7", none⟩ ]
          isPublic := true } ] }

#guard compSimCFVerifiedB babyBearBaseGuardProg == true
#guard (Pipeline.compileSafe babyBearBaseGuardProg).isOk == true

/-- Wave 4b anti-vacuity guard 2: BabyBear quartic extension (`bbExt4Mul0`, `bbExt4Inv0`)
multi-method dispatch contract verified by `compSimDispatchVerifiedB`. -/
private def babyBearExt4GuardProg : ANFProgram :=
  { contractName := "BabyBearExt4Guard"
    properties := []
    methods :=
      [ { name := "checkMul"
          params :=
            [ { name := "a0", type := .bigint }, { name := "a1", type := .bigint }
            , { name := "a2", type := .bigint }, { name := "a3", type := .bigint }
            , { name := "b0", type := .bigint }, { name := "b1", type := .bigint }
            , { name := "b2", type := .bigint }, { name := "b3", type := .bigint }
            , { name := "e0", type := .bigint } ]
          body :=
            [ ⟨"t0", .loadParam "a0", none⟩, ⟨"t1", .loadParam "a1", none⟩
            , ⟨"t2", .loadParam "a2", none⟩, ⟨"t3", .loadParam "a3", none⟩
            , ⟨"t4", .loadParam "b0", none⟩, ⟨"t5", .loadParam "b1", none⟩
            , ⟨"t6", .loadParam "b2", none⟩, ⟨"t7", .loadParam "b3", none⟩
            , ⟨"t8", .call "bbExt4Mul0" ["t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7"], none⟩
            , ⟨"t9", .loadParam "e0", none⟩
            , ⟨"t10", .binOp "===" "t8" "t9" none, none⟩
            , ⟨"t11", .assert "t10", none⟩ ]
          isPublic := true }
      , { name := "checkInv"
          params :=
            [ { name := "a0", type := .bigint }, { name := "a1", type := .bigint }
            , { name := "a2", type := .bigint }, { name := "a3", type := .bigint }
            , { name := "e0", type := .bigint } ]
          body :=
            [ ⟨"t0", .loadParam "a0", none⟩, ⟨"t1", .loadParam "a1", none⟩
            , ⟨"t2", .loadParam "a2", none⟩, ⟨"t3", .loadParam "a3", none⟩
            , ⟨"t4", .call "bbExt4Inv0" ["t0", "t1", "t2", "t3"], none⟩
            , ⟨"t5", .loadParam "e0", none⟩
            , ⟨"t6", .binOp "===" "t4" "t5" none, none⟩
            , ⟨"t7", .assert "t6", none⟩ ]
          isPublic := true } ] }

#guard compSimDispatchVerifiedB babyBearExt4GuardProg == true
#guard (Pipeline.compileSafe babyBearExt4GuardProg).isOk == true

/-- Wave 4b anti-vacuity guard 3: stateful contract combining `bbFieldMul` and
`merkleRootSha256` verified by `compSimStatefulLowSVerifiedB`. -/
private def statefulBabyBearMerkleGuardProg : ANFProgram :=
  { contractName := "StatefulBabyBearMerkleGuard"
    properties :=
      [ { name := "root", type := .sha256, readonly := false, initialValue := none } ]
    methods :=
      [ { name := "advance"
          params :=
            [ { name := "x", type := .bigint }
            , { name := "y", type := .bigint }
            , { name := "leaf", type := .sha256 }
            , { name := "proof", type := .byteString }
            , { name := "idx", type := .bigint }
            , { name := "txPreimage", type := .sigHashPreimage }
            , { name := "_changePKH", type := .ripemd160 }
            , { name := "_changeAmount", type := .bigint } ]
          body :=
            [ ⟨"t0", .loadParam "txPreimage", none⟩
            , ⟨"t1", .checkPreimage "t0" none .lowS, none⟩
            , ⟨"t2", .assert "t1", none⟩
            , ⟨"t3", .loadParam "txPreimage", none⟩
            , ⟨"t4", .deserializeState "t3", none⟩
            , ⟨"t5", .loadParam "x", none⟩
            , ⟨"t6", .loadParam "y", none⟩
            , ⟨"t7", .call "bbFieldMul" ["t5", "t6"], none⟩
            , ⟨"t8", .loadConst (.int 0), none⟩
            , ⟨"t9", .binOp ">=" "t7" "t8" none, none⟩
            , ⟨"t10", .assert "t9", none⟩
            , ⟨"t11", .loadParam "leaf", none⟩
            , ⟨"t12", .loadParam "proof", none⟩
            , ⟨"t13", .loadParam "idx", none⟩
            , ⟨"t14", .loadConst (.int 2), none⟩
            , ⟨"t15", .call "merkleRootSha256" ["t11", "t12", "t13", "t14"], none⟩
            , ⟨"t16", .updateProp "root" "t15", none⟩
            , ⟨"t17", .getStateScript, none⟩
            , ⟨"t18", .loadParam "txPreimage", none⟩
            , ⟨"t19", .call "extractAmount" ["t18"], none⟩
            , ⟨"t20", .loadParam "txPreimage", none⟩
            , ⟨"t21", .call "computeStateOutput" ["t20", "t17", "t19"], none⟩
            , ⟨"t22", .loadParam "_changePKH", none⟩
            , ⟨"t23", .loadParam "_changeAmount", none⟩
            , ⟨"t24", .call "buildChangeOutput" ["t22", "t23"], none⟩
            , ⟨"t25", .call "cat" ["t21", "t24"], none⟩
            , ⟨"t26", .call "hash256" ["t25"], none⟩
            , ⟨"t27", .loadParam "txPreimage", none⟩
            , ⟨"t28", .call "extractOutputHash" ["t27"], none⟩
            , ⟨"t29", .binOp "===" "t26" "t28" (some "bytes"), none⟩
            , ⟨"t30", .assert "t29", none⟩ ]
          isPublic := true } ] }

#guard compSimStatefulLowSVerifiedB statefulBabyBearMerkleGuardProg == true
#guard (Pipeline.compileSafe statefulBabyBearMerkleGuardProg).isOk == true

/-! ## Wave 4c Legacy WOTS+ Anti-Vacuity Guards -/

/-- Wave 4c anti-vacuity guard 1: stateless single-method `verifyWOTS` contract
verified end-to-end by `compSimCFVerifiedB`. -/
private def wotsStatelessGuardProg : ANFProgram :=
  { contractName := "WotsStatelessGuard"
    properties :=
      [ { name := "pubkey", type := .byteString, readonly := true
          initialValue := some (.bytes (ByteArray.mk (Array.replicate 64 0x42))) } ]
    methods :=
      [ { name := "spend"
          params :=
            [ { name := "msg", type := .byteString }
            , { name := "sig", type := .byteString } ]
          body :=
            [ ⟨"t0", .loadParam "msg", none⟩
            , ⟨"t1", .loadParam "sig", none⟩
            , ⟨"t2", .loadProp "pubkey", none⟩
            , ⟨"t3", .call "verifyWOTS" ["t0", "t1", "t2"], none⟩
            , ⟨"t4", .assert "t3", none⟩ ]
          isPublic := true } ] }

#guard compSimCFVerifiedB wotsStatelessGuardProg == true
#guard (Pipeline.compileSafe wotsStatelessGuardProg).isOk == true

/-- Wave 4c anti-vacuity guard 2: stateful `verifyWOTS` gate verified end-to-end
by `compSimStatefulLowSVerifiedB`. -/
private def wotsStatefulGuardProg : ANFProgram :=
  { contractName := "WotsStatefulGuard"
    properties :=
      [ { name := "count", type := .bigint, readonly := false, initialValue := none }
      , { name := "wotsPk", type := .byteString, readonly := true
          initialValue := some (.bytes (ByteArray.mk (Array.replicate 64 0x42))) } ]
    methods :=
      [ { name := "advance"
          params :=
            [ { name := "msg", type := .byteString }
            , { name := "sig", type := .byteString }
            , { name := "txPreimage", type := .sigHashPreimage }
            , { name := "_changePKH", type := .ripemd160 }
            , { name := "_changeAmount", type := .bigint } ]
          body :=
            [ ⟨"t0", .loadParam "txPreimage", none⟩
            , ⟨"t1", .checkPreimage "t0" none .lowS, none⟩
            , ⟨"t2", .assert "t1", none⟩
            , ⟨"t3", .loadParam "txPreimage", none⟩
            , ⟨"t4", .deserializeState "t3", none⟩
            , ⟨"t5", .loadParam "msg", none⟩
            , ⟨"t6", .loadParam "sig", none⟩
            , ⟨"t7", .loadProp "wotsPk", none⟩
            , ⟨"t8", .call "verifyWOTS" ["t5", "t6", "t7"], none⟩
            , ⟨"t9", .assert "t8", none⟩
            , ⟨"t10", .loadProp "count", none⟩
            , ⟨"t11", .loadConst (.int 1), none⟩
            , ⟨"t12", .binOp "+" "t10" "t11" (some "bigint"), none⟩
            , ⟨"t13", .updateProp "count" "t12", none⟩
            , ⟨"t14", .getStateScript, none⟩
            , ⟨"t15", .loadParam "txPreimage", none⟩
            , ⟨"t16", .call "extractAmount" ["t15"], none⟩
            , ⟨"t17", .loadParam "txPreimage", none⟩
            , ⟨"t18", .call "computeStateOutput" ["t17", "t14", "t16"], none⟩
            , ⟨"t19", .loadParam "_changePKH", none⟩
            , ⟨"t20", .loadParam "_changeAmount", none⟩
            , ⟨"t21", .call "buildChangeOutput" ["t19", "t20"], none⟩
            , ⟨"t22", .call "cat" ["t18", "t21"], none⟩
            , ⟨"t23", .call "hash256" ["t22"], none⟩
            , ⟨"t24", .loadParam "txPreimage", none⟩
            , ⟨"t25", .call "extractOutputHash" ["t24"], none⟩
            , ⟨"t26", .binOp "===" "t23" "t25" (some "bytes"), none⟩
            , ⟨"t27", .assert "t26", none⟩ ]
          isPublic := true } ] }

#guard compSimStatefulLowSVerifiedB wotsStatefulGuardProg == true
#guard (Pipeline.compileSafe wotsStatefulGuardProg).isOk == true

/-- Wave 4d anti-vacuity guard 1: `sha256Compress` verified end-to-end by
`compSimCFVerifiedB`. -/
private def sha256CompressGuardProg : ANFProgram :=
  { contractName := "Sha256CompressGuard"
    properties :=
      [ { name := "expected", type := .byteString, readonly := true
          initialValue := some (.bytes (ByteArray.mk (Array.replicate 32 0xaa))) } ]
    methods :=
      [ { name := "verify"
          params :=
            [ { name := "state", type := .byteString }
            , { name := "block", type := .byteString } ]
          body :=
            [ ⟨"t0", .loadParam "state", none⟩
            , ⟨"t1", .loadParam "block", none⟩
            , ⟨"t2", .call "sha256Compress" ["t0", "t1"], none⟩
            , ⟨"t3", .loadProp "expected", none⟩
            , ⟨"t4", .binOp "===" "t2" "t3" (some "bytes"), none⟩
            , ⟨"t5", .assert "t4", none⟩ ]
          isPublic := true } ] }

#guard compSimCFVerifiedB sha256CompressGuardProg == true
#guard (Pipeline.compileSafe sha256CompressGuardProg).isOk == true

/-- Wave 4d anti-vacuity guard 2: `sha256Finalize` verified end-to-end by
`compSimCFVerifiedB`. -/
private def sha256FinalizeGuardProg : ANFProgram :=
  { contractName := "Sha256FinalizeGuard"
    properties :=
      [ { name := "expected", type := .byteString, readonly := true
          initialValue := some (.bytes (ByteArray.mk (Array.replicate 32 0xbb))) } ]
    methods :=
      [ { name := "verify"
          params :=
            [ { name := "state", type := .byteString }
            , { name := "remaining", type := .byteString }
            , { name := "msgBitLen", type := .bigint } ]
          body :=
            [ ⟨"t0", .loadParam "state", none⟩
            , ⟨"t1", .loadParam "remaining", none⟩
            , ⟨"t2", .loadParam "msgBitLen", none⟩
            , ⟨"t3", .call "sha256Finalize" ["t0", "t1", "t2"], none⟩
            , ⟨"t4", .loadProp "expected", none⟩
            , ⟨"t5", .binOp "===" "t3" "t4" (some "bytes"), none⟩
            , ⟨"t6", .assert "t5", none⟩ ]
          isPublic := true } ] }

#guard compSimCFVerifiedB sha256FinalizeGuardProg == true
#guard (Pipeline.compileSafe sha256FinalizeGuardProg).isOk == true

/-- Wave 4d anti-vacuity guard 3: multi-method `blake3Compress` + `blake3Hash`
verified end-to-end by `compSimDispatchVerifiedB`. -/
private def blake3DispatchGuardProg : ANFProgram :=
  { contractName := "Blake3DispatchGuard"
    properties :=
      [ { name := "expected", type := .byteString, readonly := true
          initialValue := some (.bytes (ByteArray.mk (Array.replicate 32 0xcc))) } ]
    methods :=
      [ { name := "verifyCompress"
          params :=
            [ { name := "cv", type := .byteString }
            , { name := "block", type := .byteString } ]
          body :=
            [ ⟨"t0", .loadParam "cv", none⟩
            , ⟨"t1", .loadParam "block", none⟩
            , ⟨"t2", .call "blake3Compress" ["t0", "t1"], none⟩
            , ⟨"t3", .loadProp "expected", none⟩
            , ⟨"t4", .binOp "===" "t2" "t3" (some "bytes"), none⟩
            , ⟨"t5", .assert "t4", none⟩ ]
          isPublic := true }
      , { name := "verifyHash"
          params := [ { name := "msg", type := .byteString } ]
          body :=
            [ ⟨"h0", .loadParam "msg", none⟩
            , ⟨"h1", .call "blake3Hash" ["h0"], none⟩
            , ⟨"h2", .loadProp "expected", none⟩
            , ⟨"h3", .binOp "===" "h1" "h2" (some "bytes"), none⟩
            , ⟨"h4", .assert "h3", none⟩ ]
          isPublic := true } ] }

#guard compSimDispatchVerifiedB blake3DispatchGuardProg == true
#guard (Pipeline.compileSafe blake3DispatchGuardProg).isOk == true

/-- Wave 4e-1 anti-vacuity guard 1: secp256k1 EC builtins (`ecMakePoint`,
`ecPointX`, `ecPointY`, `ecModReduce`, `ecNegate`, `ecEncodeCompressed`,
`ecOnCurve`, `ecAdd`) verified end-to-end by `compSimCFVerifiedB`. -/
private def secp256k1EcGuardProg : ANFProgram :=
  { contractName := "Secp256k1EcGuard"
    properties :=
      [ { name := "expected", type := .byteString, readonly := true
          initialValue := some (.bytes (ByteArray.mk (Array.replicate 33 0x02))) } ]
    methods :=
      [ { name := "verify"
          params :=
            [ { name := "pt", type := .byteString }
            , { name := "x", type := .bigint }
            , { name := "y", type := .bigint } ]
          body :=
            [ ⟨"t0", .loadParam "x", none⟩
            , ⟨"t1", .loadParam "y", none⟩
            , ⟨"t2", .call "ecMakePoint" ["t0", "t1"], none⟩
            , ⟨"t3", .call "ecPointX" ["t2"], none⟩
            , ⟨"t4", .call "ecPointY" ["t2"], none⟩
            , ⟨"t5", .loadConst (.int 7), none⟩
            , ⟨"t6", .call "ecModReduce" ["t3", "t5"], none⟩
            , ⟨"t7", .binOp "===" "t6" "t4" (some "bigint"), none⟩
            , ⟨"t8", .assert "t7", none⟩
            , ⟨"t9", .loadParam "pt", none⟩
            , ⟨"t10", .call "ecOnCurve" ["t9"], none⟩
            , ⟨"t11", .assert "t10", none⟩
            , ⟨"t12", .call "ecNegate" ["t9"], none⟩
            , ⟨"t13", .call "ecAdd" ["t2", "t12"], none⟩
            , ⟨"t14", .call "ecEncodeCompressed" ["t13"], none⟩
            , ⟨"t15", .loadProp "expected", none⟩
            , ⟨"t16", .binOp "===" "t14" "t15" (some "bytes"), none⟩
            , ⟨"t17", .assert "t16", none⟩ ]
          isPublic := true } ] }

#guard compSimCFVerifiedB secp256k1EcGuardProg == true
#guard (Pipeline.compileSafe secp256k1EcGuardProg).isOk == true

/-- Wave 4e-1 anti-vacuity guard 2: `ecMul` and `ecMulGen` accepted by
`compSimCFVerifiedB` (compiled script emission is verified in `pipelineConformance`
on `ec-unit`, `ec-demo`, `ec-primitives`, `schnorr-zkp`, `convergence-proof`). -/
private def secp256k1EcMulGuardProg : ANFProgram :=
  { contractName := "Secp256k1EcMulGuard"
    properties :=
      [ { name := "pubPt", type := .byteString, readonly := true
          initialValue := some (.bytes (ByteArray.mk (Array.replicate 64 0x01))) } ]
    methods :=
      [ { name := "verify"
          params := [ { name := "k", type := .bigint } ]
          body :=
            [ ⟨"t0", .loadParam "k", none⟩
            , ⟨"t1", .call "ecMulGen" ["t0"], none⟩
            , ⟨"t2", .loadProp "pubPt", none⟩
            , ⟨"t3", .call "ecMul" ["t2", "t0"], none⟩
            , ⟨"t4", .binOp "===" "t1" "t3" (some "bytes"), none⟩
            , ⟨"t5", .assert "t4", none⟩ ]
          isPublic := true } ] }

#guard compSimCFVerifiedB secp256k1EcMulGuardProg == true

/-- Wave 4e-2 anti-vacuity guard 1: all 7 NIST P-256 builtins (`p256OnCurve`,
`p256Negate`, `p256Add`, `p256EncodeCompressed`, `p256MulGen`, `p256Mul`,
`verifyECDSA_P256`) verified end-to-end by `compSimCFVerifiedB`. -/
private def nistP256GuardProg : ANFProgram :=
  { contractName := "NistP256Guard"
    properties :=
      [ { name := "expected", type := .byteString, readonly := true
          initialValue := some (.bytes (ByteArray.mk (Array.replicate 33 0x02))) } ]
    methods :=
      [ { name := "verify"
          params :=
            [ { name := "pt", type := .p256Point }
            , { name := "k", type := .bigint }
            , { name := "msg", type := .byteString }
            , { name := "sig", type := .byteString }
            , { name := "pk", type := .byteString } ]
          body :=
            [ ⟨"t0", .loadParam "pt", none⟩
            , ⟨"t1", .call "p256OnCurve" ["t0"], none⟩
            , ⟨"t2", .assert "t1", none⟩
            , ⟨"t3", .call "p256Negate" ["t0"], none⟩
            , ⟨"t4", .loadParam "k", none⟩
            , ⟨"t5", .call "p256MulGen" ["t4"], none⟩
            , ⟨"t6", .call "p256Mul" ["t3", "t4"], none⟩
            , ⟨"t7", .call "p256Add" ["t5", "t6"], none⟩
            , ⟨"t8", .call "p256EncodeCompressed" ["t7"], none⟩
            , ⟨"t9", .loadProp "expected", none⟩
            , ⟨"t10", .binOp "===" "t8" "t9" (some "bytes"), none⟩
            , ⟨"t11", .assert "t10", none⟩
            , ⟨"t12", .loadParam "msg", none⟩
            , ⟨"t13", .loadParam "sig", none⟩
            , ⟨"t14", .loadParam "pk", none⟩
            , ⟨"t15", .call "verifyECDSA_P256" ["t12", "t13", "t14"], none⟩
            , ⟨"t16", .assert "t15", none⟩ ]
          isPublic := true } ] }

#guard compSimCFVerifiedB nistP256GuardProg == true

/-- Wave 4e-2 anti-vacuity guard 2: all 7 NIST P-384 builtins (`p384OnCurve`,
`p384Negate`, `p384Add`, `p384EncodeCompressed`, `p384MulGen`, `p384Mul`,
`verifyECDSA_P384`) verified end-to-end by `compSimCFVerifiedB`. -/
private def nistP384GuardProg : ANFProgram :=
  { contractName := "NistP384Guard"
    properties :=
      [ { name := "expected", type := .byteString, readonly := true
          initialValue := some (.bytes (ByteArray.mk (Array.replicate 49 0x02))) } ]
    methods :=
      [ { name := "verify"
          params :=
            [ { name := "pt", type := .p384Point }
            , { name := "k", type := .bigint }
            , { name := "msg", type := .byteString }
            , { name := "sig", type := .byteString }
            , { name := "pk", type := .byteString } ]
          body :=
            [ ⟨"t0", .loadParam "pt", none⟩
            , ⟨"t1", .call "p384OnCurve" ["t0"], none⟩
            , ⟨"t2", .assert "t1", none⟩
            , ⟨"t3", .call "p384Negate" ["t0"], none⟩
            , ⟨"t4", .loadParam "k", none⟩
            , ⟨"t5", .call "p384MulGen" ["t4"], none⟩
            , ⟨"t6", .call "p384Mul" ["t3", "t4"], none⟩
            , ⟨"t7", .call "p384Add" ["t5", "t6"], none⟩
            , ⟨"t8", .call "p384EncodeCompressed" ["t7"], none⟩
            , ⟨"t9", .loadProp "expected", none⟩
            , ⟨"t10", .binOp "===" "t8" "t9" (some "bytes"), none⟩
            , ⟨"t11", .assert "t10", none⟩
            , ⟨"t12", .loadParam "msg", none⟩
            , ⟨"t13", .loadParam "sig", none⟩
            , ⟨"t14", .loadParam "pk", none⟩
            , ⟨"t15", .call "verifyECDSA_P384" ["t12", "t13", "t14"], none⟩
            , ⟨"t16", .assert "t15", none⟩ ]
          isPublic := true } ] }

#guard compSimCFVerifiedB nistP384GuardProg == true

/-- Wave 4e-3 anti-vacuity guard: FIPS 205 SHA-2 SLH-DSA (`verifySLHDSA_SHA2_128s`)
verified end-to-end by `compSimCFVerifiedB` (full script emission for all 6
parameter sets is checked in `pipelineConformance` on `post-quantum-slhdsa`,
`post-quantum-slhdsa-{128f,192s,192f,256s,256f}`, and `sphincs-wallet`). -/
private def slhDsa128sGuardProg : ANFProgram :=
  { contractName := "SlhDsa128sGuard"
    properties :=
      [ { name := "pubkey", type := .byteString, readonly := true
          initialValue := some (.bytes (ByteArray.mk (Array.replicate 32 0x42))) } ]
    methods :=
      [ { name := "spend"
          params :=
            [ { name := "msg", type := .byteString }
            , { name := "sig", type := .byteString } ]
          body :=
            [ ⟨"t0", .loadParam "msg", none⟩
            , ⟨"t1", .loadParam "sig", none⟩
            , ⟨"t2", .loadProp "pubkey", none⟩
            , ⟨"t3", .call "verifySLHDSA_SHA2_128s" ["t0", "t1", "t2"], none⟩
            , ⟨"t4", .assert "t3", none⟩ ]
          isPublic := true } ] }

#guard compSimCFVerifiedB slhDsa128sGuardProg == true

/-! ## Wave 5b: Verbatim `raw_script` Method Verification Gate

Handles single-public-method contracts whose body is a verbatim inline
`.rawScript rawB _ _` node (such as `asm-raw-script`, which embeds `OP_1` /
`0x51`). Both sides are verified directly:
* ANF `evalBindingsP` evaluates `.rawScript rawB _ _` to `.ok (initialAnf.addBinding nm (.vBytes rawB))`
  (accepted).
* Stack lowering emits `[.rawBytes rawB]`, peephole preserves it, `emitOpsFast`
  emits `rawB` verbatim, and `parseScript rawB` parses to `[.push (.bigint k)]`
  with `k ≠ 0` (accepted under `scriptAccepts`).

Zero `sorry`, zero `native_decide`, zero codegen axioms. -/

/-- Decidable gate for single-public-method `.rawScript` contracts whose raw
bytes parse to a single truthy integer push (`k ≠ 0`). -/
def compSimRawScriptVerifiedB (p : ANFProgram) : Bool :=
  if !(WF.programIsWF p) then false else
  match p.methods.filter (·.isPublic) with
  | [m] =>
      if m.name == "constructor" then false
      else
        match m.body with
        | [⟨_, .rawScript rawB _ _, _⟩] =>
            let finalOps := Pipeline.peepholeMethodOps [.rawBytes rawB]
            if !(stackOpsEq finalOps [.rawBytes rawB]) then false
            else
              match Script.Parse.parseScript rawB with
              | .ok [.push (.bigint k)] => decide (k ≠ 0)
              | _ => false
        | _ => false
  | _ => false

/-- **Wave 5b End-to-End Compiler Soundness Theorem for Verbatim `raw_script`.**

For any `ANFProgram` `p` passing `compSimRawScriptVerifiedB p = true`, whenever
`Pipeline.compileSafe p = .ok bytes`, executing the parsed compiled script via
`Pipeline.Soundness.runParsedBytes` agrees with `ANF.Eval.evalBindingsP` under
consensus-faithful `acceptAgrees` on every entry state `(initialAnf, initialStack)`.

Zero `sorry`, zero `native_decide`, zero codegen axioms. -/
theorem compileSafe_compSim_rawScript_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimRawScriptVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hComp : Pipeline.compileSafe p = .ok bytes) :
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  unfold compSimRawScriptVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hVer
      cases hCtor : (m.name == "constructor") with
      | true => simp [hCtor] at hVer
      | false =>
          have hNameNe : m.name ≠ "constructor" := by
            intro heq; rw [heq] at hCtor; cases hCtor
          simp only [hCtor, Bool.false_eq_true, ↓reduceIte] at hVer
          cases hBody : m.body with
          | nil => simp [hBody] at hVer
          | cons b bs =>
              cases bs with
              | cons _ _ => simp [hBody] at hVer
              | nil =>
                  cases b with | mk nm val src =>
                  cases val with
                  | rawScript rawB inA outA =>
                      simp only [hBody] at hVer
                      cases hPeepB : stackOpsEq (Pipeline.peepholeMethodOps [.rawBytes rawB]) [.rawBytes rawB] with
                      | false => simp [hPeepB] at hVer
                      | true =>
                          have hPeepEq : Pipeline.peepholeMethodOps [.rawBytes rawB] = [.rawBytes rawB] :=
                            stackOpsEq_sound_aux _ _ hPeepB
                          simp only [hPeepB, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
                          cases hParse : Script.Parse.parseScript rawB with
                          | error _ => simp [hParse] at hVer
                          | ok ops =>
                              simp only [hParse] at hVer
                              cases ops with
                              | nil => simp at hVer
                              | cons op1 restOps =>
                                  cases restOps with
                                  | cons _ _ => simp at hVer
                                  | nil =>
                                      cases op1 with
                                      | push pv =>
                                          cases pv with
                                          | bigint k =>
                                              have hkNe : k ≠ 0 := by
                                                simpa [decide_eq_true_eq] using hVer
                                              -- 1. Extract emitted bytes from `compileSafe`.
                                              have hBytesEq : bytes = Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) := by
                                                unfold Pipeline.compileSafe at hComp
                                                cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
                                                | error e => simp [hVal, Bind.bind, Except.bind] at hComp
                                                | ok u =>
                                                    simp [hVal, Bind.bind, Except.bind] at hComp
                                                    exact hComp.symm
                                              have ⟨hPubShape, _⟩ :=
                                                Pipeline.Soundness.peepholeProgram_single_public_shape p m hPub hNameNe
                                              -- 2. Lowering `m` emits `[.rawBytes rawB]`.
                                              have hLowerOps : (Lower.lowerMethod p.methods p.properties m).ops = [.rawBytes rawB] := by
                                                rw [Lower.lowerMethod, Lower.shadowRenameMethod_of_noDeserialize p.properties m (by rw [hBody]; simp [Lower.bindingsUseDeserializeState])]
                                                unfold Lower.lowerMethodCore
                                                rw [hBody]
                                                have hNoPre : Lower.bindingsUseCheckPreimage [ANFBinding.mk nm (.rawScript rawB inA outA) src] = false := by
                                                  simp [Lower.bindingsUseCheckPreimage]
                                                have hNoAs : Lower.bodyEndsInAssert [ANFBinding.mk nm (.rawScript rawB inA outA) src] = false := rfl
                                                have hNoIf : Lower.bodyEndsInIf [ANFBinding.mk nm (.rawScript rawB inA outA) src] = false := rfl
                                                simp only [hNoPre, hNoAs, hNoIf, Bool.and_false, Bool.false_eq_true, ↓reduceIte,
                                                  Bool.false_and]
                                                rw [Lower.lowerBindingsP.eq_def]
                                                dsimp only
                                                rw [Lower.lowerValueP.eq_def]
                                                dsimp only
                                                rw [Lower.lowerBindingsP.eq_def]
                                                simp
                                              have hEmitRaw : Emit.emitOpsFast [.rawBytes rawB] = rawB := by
                                                rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
                                                simp [Emit.emitOps, Emit.emitStackOp, ByteArray.append_empty]
                                              have hBytesRaw : bytes = rawB := by
                                                rw [hBytesEq]
                                                unfold Emit.emitFast
                                                rw [hPubShape]
                                                simp only [Pipeline.Soundness.peepholedLoweredMethod, hLowerOps, hPeepEq, hEmitRaw]
                                              -- 3. Both sides accept.
                                              have hAnfAcc : (ANF.Eval.evalBindingsP p.methods initialAnf [ANFBinding.mk nm (.rawScript rawB inA outA) src]).toOption.isSome = true := by
                                                rw [ANF.Eval.evalBindingsP.eq_def]
                                                simp [ANF.Eval.evalValueP, Bind.bind, Except.bind,
                                                  ANF.Eval.evalBindingsP.eq_def, Except.toOption]
                                              have hStkAcc : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes initialStack) = true := by
                                                unfold Pipeline.Soundness.runParsedBytes
                                                rw [hBytesRaw, hParse]
                                                simp [runOps, Eval.stepNonIf, StackState.push,
                                                  scriptAccepts, Eval.topTruthy, Eval.asBool?, hkNe]
                                              unfold acceptAgrees
                                              rw [hAnfAcc, hStkAcc]
                                          | _ => simp at hVer
                                      | _ => simp at hVer
                  | _ => simp [hBody] at hVer

#audit_axioms compileSafe_compSim_rawScript_acceptAgrees

/-! ## Wave 8 Nested-Call Control-Flow End-to-End Gate, Theorem & Audits -/

/-- **Decidable Wave 8 static verification gate (control flow + arbitrary-depth
`≤ defaultInlineBudget` chained private helpers + void/assert helpers +
`restoreInheritedLayout` + `checkMultiSig` + `merkleRoot*`).** -/
def compSimCFFuelVerifiedB (p : ANFProgram) : Bool :=
  if !(WF.programIsWF p) then false else
  match p.methods.filter (·.isPublic) with
  | [m] =>
      if m.name == "constructor" then false
      else if !(distinctNames (m.params.map (·.name))) then false
      else if !(checkExtMethodFuel p.methods p.properties m) then false
      else
        match initialParamTypes? m.params with
        | none => false
        | some Γ0 =>
            let loweredOps := (Lower.lowerMethod p.methods p.properties m).ops
            let ts0 := (Γ0.map Prod.snd).reverse
            let finalOps := Pipeline.peepholeMethodOps loweredOps
            let foldedOps := foldPushRollPick finalOps
            let peepOK := stackOpsEq finalOps loweredOps || peepholeIfTypesOK loweredOps ts0
            let canonOK := checkCanonMethod foldedOps m.params.length
            peepOK && compEmittableOpsExt foldedOps && canonOK
  | _ => false

/-- **Wave 8 Headline Theorem: End-to-End Compiler Soundness for Complex Control Flow
& Arbitrary-Depth Chained Private Helpers (`evalBindingsPFuel Lower.defaultInlineBudget`).**

Zero `sorry`, zero `native_decide`, zero codegen axioms. -/
theorem compileSafe_compSim_cf_nestedCall_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimCFFuelVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  unfold compSimCFFuelVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hVer
      cases hCtor : (m.name == "constructor") with
      | true => simp [hCtor] at hVer
      | false =>
          have hNameNe : m.name ≠ "constructor" := by
            intro heq; rw [heq] at hCtor; cases hCtor
          simp only [hCtor, Bool.false_eq_true, ↓reduceIte] at hVer
          cases hDist : distinctNames (m.params.map (·.name)) with
          | false => simp [hDist] at hVer
          | true =>
              simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
              cases hExt : checkExtMethodFuel p.methods p.properties m with
              | false => simp [hExt] at hVer
              | true =>
                  simp only [hExt, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hΓ0,
                    Bool.and_eq_true, Bool.or_eq_true] at hVer
                  obtain ⟨⟨hPeepOK, hEmitOK⟩, hCanonOK⟩ := hVer
                  have hBytesEq : bytes = Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) := by
                    unfold Pipeline.compileSafe at hComp
                    cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
                    | error e => simp [hVal, Bind.bind, Except.bind] at hComp
                    | ok _ => simp [hVal, Bind.bind, Except.bind] at hComp; exact hComp.symm
                  have ⟨hPubShape, _⟩ :=
                    Pipeline.Soundness.peepholeProgram_single_public_shape p m hPub hNameNe
                  let loweredOps := (Lower.lowerMethod p.methods p.properties m).ops
                  let finalOps := Pipeline.peepholeMethodOps loweredOps
                  have hEmitSingle : bytes = Emit.emitOpsFast finalOps := by
                    rw [hBytesEq]; unfold Emit.emitFast; rw [hPubShape]; rfl
                  let foldedOps := foldPushRollPick finalOps
                  have hLen0 : initialStack.stack.length = m.params.length := by
                    rw [hInv.lenEq]; simp
                  have hScriptAccEq :
                      scriptAccepts (Pipeline.Soundness.runParsedBytes bytes initialStack) =
                      scriptAccepts (runOps finalOps initialStack) := by
                    rw [hEmitSingle, ← emitOpsFast_foldPushRollPick finalOps]
                    unfold Pipeline.Soundness.runParsedBytes
                    rw [parseScript_emitOpsFast_of_compEmittableExt foldedOps hEmitOK]
                    have hFoldRun : runOps foldedOps initialStack = runOps finalOps initialStack :=
                      runOps_foldPushRollPick finalOps initialStack
                    rw [← hFoldRun]
                    unfold checkCanonMethod at hCanonOK
                    rw [Bool.or_eq_true] at hCanonOK
                    rcases hCanonOK with hCanonSome | hFixed
                    · rw [Option.isSome_iff_exists] at hCanonSome
                      obtain ⟨⟨tags', altTags'⟩, hCanon⟩ := hCanonSome
                      have hCanonRel :=
                        runParsedBytes_emitOpsFast_canonResultRel_of_compEmittableExt
                          foldedOps m.params.length tags' altTags' hEmitOK hCanon initialStack hLen0 hAlt0
                      rw [parseScript_emitOpsFast_of_compEmittableExt foldedOps hEmitOK] at hCanonRel
                      cases hP : runOps (canonOpsExt foldedOps) initialStack <;>
                      cases hO : runOps foldedOps initialStack <;>
                      simp only [hP, hO, CanonResultRel, scriptAccepts] at hCanonRel ⊢
                      exact topTruthy_eq_of_canonStateRel hCanonRel
                    · rw [canonOpsExt_eq_self_of_fixed foldedOps hFixed]
                  have hPeepEq : runOps finalOps initialStack = runOps loweredOps initialStack := by
                    rcases hPeepOK with hNoop | hTyOK
                    · rw [stackOpsEq_sound_aux finalOps loweredOps hNoop]
                    · have hMatch0 := stackMatchesTypes_of_entry m.params Γ0 initialAnf initialStack
                        hΓ0 hDist hInv hT
                      exact peepholeMethodOps_runOps_eq_of_ifTypesOK loweredOps (Γ0.map Prod.snd).reverse
                        initialStack hMatch0 hAlt0 hTyOK
                  have hSim := sim_lowerMethod_ext_fuel p m initialAnf initialStack Γ0
                    hΓ0 hExt hInv hT hProps hParams
                  unfold acceptAgrees at hSim ⊢
                  rw [hScriptAccEq, hPeepEq]
                  exact hSim

#audit_axioms compileSafe_compSim_cf_nestedCall_acceptAgrees
#audit_axioms compileSafe_compSim_dispatch_nestedCall_acceptAgrees
#audit_axioms compileSafe_compSim_dispatch_nestedCall_invalid_selector_rejects
#audit_axioms compileSafe_compSim_stateful_nestedCall_acceptAgrees
#audit_axioms compileSafe_compSim_stateful_nestedCall_acceptAgrees_lowS
#audit_axioms compileSafe_compSim_statefulDispatch_nestedCall_acceptAgrees_lowS
#audit_axioms compileSafe_compSim_statefulDispatch_nestedCall_statelessArm_acceptAgrees
#audit_axioms compileSafe_compSim_statefulDispatch_nestedCall_invalid_selector_rejects

/-- Wave 5b anti-vacuity guard: `asm-raw-script` (`OP_1` = `0x51`) passes
`compSimRawScriptVerifiedB`. -/
private def asmRawScriptGuardProg : ANFProgram :=
  { contractName := "Anyone"
    properties := []
    methods :=
      [ { name := "constructor", params := [], body := [⟨"t0", .call "super" [], none⟩], isPublic := false }
      , { name := "unlock", params := [], body := [⟨"t0", .rawScript (ByteArray.mk #[0x51]) 0 1, none⟩], isPublic := true } ] }

#guard compSimRawScriptVerifiedB asmRawScriptGuardProg == true
#guard (Pipeline.compileSafe asmRawScriptGuardProg).isOk == true

end CompSim
end RunarVerification.Stack
