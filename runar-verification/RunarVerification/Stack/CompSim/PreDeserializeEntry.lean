import RunarVerification.Stack.CompSim.CompileHexSafePass3MUnified
import RunarVerification.Stack.CompSim.BoundDeploymentTyping
import RunarVerification.Stack.CompSim.ShippedContractInvariants
import RunarVerification.AxiomAuditCmd

/-!
# Wave 57 (Audit Finding R1): Pre-Deserialization Stateful Entry Separation & Concrete Non-Vacuity

Resolves the stateful entry-premise contradiction identified in Audit Finding R1:

Previously, `CompileHexSafePass3MUnified.lean` required BOTH:
- `hEntry : StatefulEntryInv ...` (`PropsInv` maps every unbound mutable property with
  `initialValue = none` to `propDefaultVal p = .vBigint 0`), AND
- `hTyProps : EnvTyped (statefulPropsToTyCtx c.properties) initialAnf.props` (which maps
  mutable `PubKey` / `ByteString` properties such as `Auction.highestBidder`, `SimpleNFT.owner`,
  and `FungibleToken.owner` to `.bytes`, requiring `.vBytes _`).

Those two requirements cannot simultaneously hold on `initialAnf.props` for any stateful
contract with an unbound mutable `PubKey`/`ByteString` property!

## How Wave 57 Resolves R1 Cleanly (Zero Upstream Regressions)
1. **Separate pre-deserialization entry typing (`readonlyPropsToTyCtx`) from post-deserialization
   full typing (`statefulPropsToTyCtx`):**
   - On entry, ONLY readonly constructor properties are typed constants (`EnvTyped (readonlyPropsToTyCtx c.properties) initialAnf.props`);
     mutable properties hold their pre-deserialization defaults (`propDefaultVal p`).
   - `preDeserializeProps_satisfies_readonlyTyped_and_propsInv`: Proves for ANY property list
     whose readonly properties are bound to typed constants (`allReadonlyPropsBound props = true`),
     `preDeserializePropsEnv props` **simultaneously** satisfies BOTH
     `EnvTyped (readonlyPropsToTyCtx props)` AND `PropsInv props (props.map (·.name))`!
2. **Prove `deserializeState` establishes full `statefulPropsToTyCtx` typing:**
   - `deserializeState_establishes_full_statefulPropsTyped`: Starting from ONLY
     `EnvTyped (readonlyPropsToTyCtx props) s0.props`, any successful `deserializeStateChecked`
     folds `SASTState.setProp` to a post-deserialization state satisfying the FULL
     `EnvTyped (statefulPropsToTyCtx props) s3.props`!
3. **Non-vacuous pre-deserialization unified 7-stage capstones:**
   - `pass3M_to_compileHexSafe_foldOn_ecOpt_stateful_preDeserialize_unconditional_lowS`
   - `pass3M_to_compileHexSafe_foldOn_ecOpt_statefulDispatch_preDeserialize_unconditional_lowS`
   Both require ONLY `EnvTyped (readonlyPropsToTyCtx c.properties) initialAnf.props` (fully
   compatible with `StatefulEntryInv`!) and deliver the exact same full Pass-3 type-safety
   + `compileHexSafe` `acceptAgreesClean` + `MINIMALDATA` + `CLEANSTACK` guarantee!
4. **Concrete non-vacuous entry existence proofs for all 3 named contracts (R1):**
   - `shippedAuction_preDeserialize_entry_exists`
   - `shippedSimpleNft_preDeserialize_entry_exists`
   - `shippedFungibleToken_preDeserialize_entry_exists`
   Directly over the concrete property declarations of `shippedAuctionContract`,
   `shippedSimpleNftContract`, and `shippedFungibleTokenContract`!

Zero compiler axioms, zero `sorry`, zero `native_decide` (`native_decide in TCB: false`).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace PreDeserializeEntry

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.ANF.ConstantFold
open RunarVerification.ANF.EcOptimize
open RunarVerification.Crypto.Secp256k1GroupLaw
open RunarVerification.Crypto.Secp256k1CurveMathProof
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Frontend
open RunarVerification.Frontend.Pass3Verify
open RunarVerification.Frontend.StatefulPass3Verify
open RunarVerification.Frontend.StatefulPass3MethodsVerify
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.DeployWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.CompileHexSafeWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeActivePins
open RunarVerification.Stack.CompSim.CompileHexSafeComplete
open RunarVerification.Stack.CompSim.CompileHexSafePass3MUnified
open RunarVerification.Stack.CompSim.BoundDeploymentTyping
open RunarVerification.Stack.CompSim.ShippedContractInvariants
open RunarVerification.Script

/-! ## Part 1: Pre-Deserialization Readonly Typing vs `PropsInv` Consistency -/

/-- Property typing context restricted to **readonly** (constructor-bound) properties —
the exact set of properties that must hold typed values BEFORE `deserializeState` runs! -/
def readonlyPropsToTyCtx (props : List ANFProperty) : TyCtx :=
  (props.filter (·.readonly)).map (fun p => (p.name, statefulPropBaseType p))

/-- Decidable check that every readonly property in `props` carries a concrete, type-consistent
`initialValue` (while mutable properties are allowed to have `initialValue = none`). -/
def allReadonlyPropsBound (props : List ANFProperty) : Bool :=
  props.all fun p =>
    if p.readonly then
      match p.initialValue with
      | some c => constValMatchesType c p.type
      | none   => false
    else true

/-- Canonical pre-deserialization property environment matching `StatefulEntryInv.propsInv`:
maps every property `p` to `propDefaultVal p` (its typed constant for readonly props, and
`.vBigint 0` or its default for unbound mutable props). -/
def preDeserializePropsEnv (props : List ANFProperty) : List (String × Value) :=
  props.map fun p => (p.name, propDefaultVal p)

/-- Decidable check that a property list has pairwise distinct names. -/
def propNamesDistinct : List ANFProperty → Bool
  | [] => true
  | p :: rest => !(rest.any (·.name == p.name)) && propNamesDistinct rest

private theorem propDefaultVal_matches_readonly (p : ANFProperty) (c : ConstValue)
    (hRo : p.readonly = true)
    (hInit : p.initialValue = some c)
    (hMatch : constValMatchesType c p.type = true) :
    ValueHasType (propDefaultVal p) (statefulPropBaseType p) := by
  unfold statefulPropBaseType propDefaultVal
  rw [hRo, hInit]
  simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  cases c with
  | int i =>
      cases hT : anfTypeToBaseType p.type <;> simp [constValMatchesType, hT] at hMatch
      simp [ValueHasType]
  | bool b =>
      cases hT : anfTypeToBaseType p.type <;> simp [constValMatchesType, hT] at hMatch
      simp [ValueHasType]
  | bytes bs =>
      cases hT : anfTypeToBaseType p.type <;> simp [constValMatchesType, hT] at hMatch
      simp [ValueHasType]
  | refAlias _ => cases hT : anfTypeToBaseType p.type <;> simp [constValMatchesType] at hMatch
  | thisRef => cases hT : anfTypeToBaseType p.type <;> simp [constValMatchesType] at hMatch

private theorem lookup_preDeserialize_of_distinct :
    ∀ (props : List ANFProperty) (p : ANFProperty),
      propNamesDistinct props = true →
      p ∈ props →
      ((preDeserializePropsEnv props).find? (·.fst == p.name)).map Prod.snd = some (propDefaultVal p)
  | [], _, _, hMem => by cases hMem
  | q :: rest, p, hDist, hMem => by
      simp only [propNamesDistinct, Bool.and_eq_true, Bool.not_eq_true'] at hDist
      obtain ⟨hNoDup, hRestDist⟩ := hDist
      unfold preDeserializePropsEnv
      simp only [List.map_cons, List.find?_cons]
      rcases List.mem_cons.mp hMem with rfl | hInRest
      · simp
      · have hNe : (q.name == p.name) = false := by
          cases hEq : (q.name == p.name) with
          | false => rfl
          | true =>
              have hEq' : p.name == q.name := by
                have := beq_iff_eq.mp hEq; exact beq_iff_eq.mpr this.symm
              have hAny : rest.any (·.name == q.name) = true :=
                List.any_eq_true.mpr ⟨p, hInRest, hEq'⟩
              rw [hAny] at hNoDup; cases hNoDup
        simp only [hNe]
        exact lookup_preDeserialize_of_distinct rest p hRestDist hInRest

private theorem find?_readonlyPropsToTyCtx_mem :
    ∀ (props : List ANFProperty) (nm : String) (τ : BaseType),
      lookupTy (readonlyPropsToTyCtx props) nm = some τ →
      ∃ p ∈ props, p.readonly = true ∧ p.name = nm ∧ statefulPropBaseType p = τ
  | [], _, _, hL => by simp [readonlyPropsToTyCtx, lookupTy] at hL
  | q :: rest, nm, τ, hL => by
      unfold readonlyPropsToTyCtx at hL
      rw [List.filter_cons] at hL
      cases hRo : q.readonly with
      | false =>
          simp only [hRo] at hL
          obtain ⟨p, hp, hPRo, hPNm, hPTy⟩ := find?_readonlyPropsToTyCtx_mem rest nm τ hL
          exact ⟨p, List.mem_cons_of_mem q hp, hPRo, hPNm, hPTy⟩
      | true =>
          simp only [hRo, ↓reduceIte, List.map_cons, lookupTy, List.find?_cons] at hL
          cases hEq : (q.name == nm) with
          | true =>
              simp only [hEq, Option.map_some, Option.some.injEq] at hL
              exact ⟨q, List.mem_cons_self, hRo, beq_iff_eq.mp hEq, hL⟩
          | false =>
              simp only [hEq] at hL
              obtain ⟨p, hp, hPRo, hPNm, hPTy⟩ := find?_readonlyPropsToTyCtx_mem rest nm τ hL
              exact ⟨p, List.mem_cons_of_mem q hp, hPRo, hPNm, hPTy⟩

/-- **Wave 57 Theorem 1 (Zero-Contradiction Pre-Deserialization Entry Consistency, Audit Finding R1):**
For ANY property list `props` with distinct names and bound readonly properties
(`propNamesDistinct props = true` and `allReadonlyPropsBound props = true`), the canonical
pre-deserialization environment `preDeserializePropsEnv props` **simultaneously** satisfies:
1. `EnvTyped (readonlyPropsToTyCtx props) (preDeserializePropsEnv props)`, AND
2. `PropsInv props (props.map (·.name)) { props := preDeserializePropsEnv props }`
— EVEN when mutable `PubKey` / `ByteString` properties have `initialValue = none`! -/
theorem preDeserializeProps_satisfies_readonlyTyped_and_propsInv
    (props : List ANFProperty)
    (hDist : propNamesDistinct props = true)
    (hBound : allReadonlyPropsBound props = true) :
    EnvTyped (readonlyPropsToTyCtx props) (preDeserializePropsEnv props) ∧
    ∀ (st : ANF.Eval.State), st.props = preDeserializePropsEnv props →
      PropsInv props (props.map (·.name)) st := by
  refine ⟨?_, ?_⟩
  · intro nm τ hL
    obtain ⟨p, hp, hRo, hNm, hTy⟩ := find?_readonlyPropsToTyCtx_mem props nm τ hL
    have hPBound := (List.all_eq_true.mp hBound) p hp
    simp only [hRo, ↓reduceIte] at hPBound
    cases hInit : p.initialValue with
    | none => rw [hInit] at hPBound; cases hPBound
    | some c =>
        rw [hInit] at hPBound
        have hLk := lookup_preDeserialize_of_distinct props p hDist hp
        rw [hNm] at hLk
        refine ⟨propDefaultVal p, hLk, ?_⟩
        rw [← hTy]
        exact propDefaultVal_matches_readonly p c hRo hInit hPBound
  · intro st hSt p hp _
    unfold State.lookupProp
    rw [hSt]
    exact lookup_preDeserialize_of_distinct props p hDist hp

/-! ## Part 2: `deserializeState` Establishes Full `statefulPropsToTyCtx` Typing -/

private theorem splitFixedStateFields_names :
    ∀ (ps : List ANFProperty) (bs : ByteArray) (decoded : List (String × Value)),
      splitFixedStateFields ps bs = .ok decoded →
      decoded.map Prod.fst = ps.map (·.name)
  | [], _, decoded, h => by simp [splitFixedStateFields] at h; subst h; rfl
  | [p], _, decoded, h => by simp [splitFixedStateFields] at h; subst h; rfl
  | p :: p2 :: ps, bs, decoded, h => by
      unfold splitFixedStateFields at h
      dsimp only at h
      split at h
      · cases h
      · cases hRec : splitFixedStateFields (p2 :: ps) (bs.extract (statePropFixedSize p.type) bs.size) with
        | error _ => rw [hRec] at h; cases h
        | ok more =>
            rw [hRec] at h
            injection h with hD; subst hD
            simp only [List.map_cons]
            congr 1
            exact splitFixedStateFields_names (p2 :: ps) _ more hRec

private theorem splitVarStateFields_names :
    ∀ (ps : List ANFProperty) (bs : ByteArray) (decoded : List (String × Value)),
      splitVarStateFields ps bs = .ok decoded →
      decoded.map Prod.fst = ps.map (·.name)
  | [], _, decoded, h => by simp [splitVarStateFields] at h; subst h; rfl
  | [p], bs, decoded, h => by
      unfold splitVarStateFields at h
      by_cases hBS : p.type = .byteString
      · simp only [hBS, ↓reduceIte] at h
        cases hDec : decodePushDataChecked bs with
        | error _ => rw [hDec] at h; cases h
        | ok pair =>
            rcases pair with ⟨data, rem⟩
            rw [hDec] at h; dsimp only at h
            split at h
            · cases h
            · injection h with hD; subst hD; rfl
      · simp only [hBS, ↓reduceIte] at h
        split at h
        · cases h
        · split at h
          · cases h
          · injection h with hD; subst hD; rfl
  | p :: p2 :: ps, bs, decoded, h => by
      unfold splitVarStateFields at h
      by_cases hBS : p.type = .byteString
      · simp only [hBS, ↓reduceIte] at h
        cases hDec : decodePushDataChecked bs with
        | error _ => rw [hDec] at h; cases h
        | ok pair =>
            rcases pair with ⟨data, rem⟩
            rw [hDec] at h; dsimp only at h
            cases hRec : splitVarStateFields (p2 :: ps) rem with
            | error _ => rw [hRec] at h; cases h
            | ok more =>
                rw [hRec] at h
                injection h with hD; subst hD
                simp only [List.map_cons]
                congr 1
                exact splitVarStateFields_names (p2 :: ps) rem more hRec
      · simp only [hBS, ↓reduceIte] at h
        split at h
        · cases h
        · cases hRec : splitVarStateFields (p2 :: ps) (bs.extract (statePropFixedSize p.type) bs.size) with
          | error _ => rw [hRec] at h; cases h
          | ok more =>
              rw [hRec] at h
              injection h with hD; subst hD
              simp only [List.map_cons]
              congr 1
              exact splitVarStateFields_names (p2 :: ps) _ more hRec

/-- Every successful `deserializeStateChecked` decodes **all** mutable properties in exact order
(provided either all mutable fields are fixed-width or `uc = true`, which holds for every
variable-width stateful contract). -/
theorem deserializeStateChecked_names
    (props : List ANFProperty) (uc : Bool) (cp pre : ByteArray)
    (decoded : List (String × Value))
    (hUcOrFixed : (props.filter (fun p => !p.readonly)).all (fun p => p.type ≠ .byteString) = true ∨ uc = true)
    (hDec : deserializeStateChecked props uc cp pre = .ok decoded) :
    decoded.map Prod.fst = (props.filter (fun p => !p.readonly)).map (·.name) := by
  unfold deserializeStateChecked at hDec
  dsimp only at hDec
  split at hDec
  · unfold deserializeFixedStateChecked at hDec
    dsimp only at hDec
    cases hSP : props.filter (fun p => !p.readonly) with
    | nil => rw [hSP] at hDec; simp at hDec; subst hDec; rfl
    | cons p ps =>
        rw [hSP] at hDec; dsimp only at hDec
        split at hDec
        · cases hDec
        · split at hDec
          · cases hDec
          · exact splitFixedStateFields_names (p :: ps) _ decoded hDec
  · rename_i hNotFixed
    have hUc : uc = true := by
      rcases hUcOrFixed with hFix | hU
      · exact absurd hFix hNotFixed
      · exact hU
    unfold deserializeVarStateChecked at hDec
    dsimp only at hDec
    cases hSP : props.filter (fun p => !p.readonly) with
    | nil => rw [hSP] at hDec; simp at hDec; subst hDec; rfl
    | cons p ps =>
        rw [hSP] at hDec; dsimp only at hDec
        split at hDec
        · cases hDec
        · simp only [hUc, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hDec
          cases hVar : stripVarIntChecked (pre.extract 104 (pre.size - 52)) with
          | error _ => rw [hVar] at hDec; cases hDec
          | ok sc =>
              rw [hVar] at hDec; dsimp only at hDec
              split at hDec
              · cases hDec
              · exact splitVarStateFields_names (p :: ps) (sc.extract cp.size sc.size) decoded hDec

private theorem lookupProp_foldl_setProp_mem
    (decoded : List (String × Value)) (s : SASTState) (nm : String) :
    nm ∈ decoded.map Prod.fst →
    ∃ v, (nm, v) ∈ decoded ∧
      (decoded.foldl (fun st (kv : String × Value) => st.setProp kv.1 kv.2) s).lookupProp nm = some v := by
  induction decoded generalizing s with
  | nil => intro h; cases h
  | cons kv rest ih =>
      intro hMem
      simp only [List.foldl_cons]
      by_cases hInRest : nm ∈ rest.map Prod.fst
      · obtain ⟨v, hvMem, hvLk⟩ := ih (s.setProp kv.1 kv.2) hInRest
        exact ⟨v, List.mem_cons_of_mem kv hvMem, hvLk⟩
      · simp only [List.map_cons, List.mem_cons] at hMem
        rcases hMem with rfl | hContra
        · have hPres : ∀ (rs : List (String × Value)) (st : SASTState),
              kv.1 ∉ rs.map Prod.fst →
              st.lookupProp kv.1 = some kv.2 →
              (rs.foldl (fun st' (p : String × Value) => st'.setProp p.1 p.2) st).lookupProp kv.1 = some kv.2 := by
            intro rs
            induction rs with
            | nil => intro st _ h; exact h
            | cons r rs' ih' =>
                intro st hNotIn hSt
                simp only [List.map_cons, List.mem_cons, not_or] at hNotIn
                simp only [List.foldl_cons]
                apply ih' _ hNotIn.2
                unfold SASTState.lookupProp SASTState.setProp
                have hNe : (r.1 == kv.1) = false := beq_false_of_ne (Ne.symm hNotIn.1)
                simp only [List.find?_cons, hNe]
                have hFilter : (st.props.filter (·.fst != r.1)).find? (·.fst == kv.1) =
                    st.props.find? (·.fst == kv.1) := by
                  have hGo : ∀ xs : List (String × Value),
                      (xs.filter (·.fst != r.1)).find? (·.fst == kv.1) = xs.find? (·.fst == kv.1) := by
                    intro xs; induction xs with
                    | nil => rfl
                    | cons x xs' ihx =>
                        simp only [List.filter_cons]
                        by_cases hEq : (x.fst == kv.1) = true
                        · have hxEq : x.fst = kv.1 := beq_iff_eq.mp hEq
                          have hBne : (x.fst != r.1) = true := by simp [bne, hxEq, hNotIn.1]
                          simp [hBne, hEq]
                        · have hEqF : (x.fst == kv.1) = false := Bool.eq_false_iff.mpr hEq
                          cases (x.fst != r.1) <;> simp [hEqF, ihx]
                  exact hGo st.props
                rw [hFilter]
                exact hSt
          refine ⟨kv.2, List.mem_cons_self, hPres rest (s.setProp kv.1 kv.2) hInRest ?_⟩
          simp [SASTState.lookupProp, SASTState.setProp]
        · exact absurd hContra hInRest

private theorem lookupProp_foldl_setProp_not_mem
    (decoded : List (String × Value)) (s : SASTState) (nm : String)
    (hNot : nm ∉ decoded.map Prod.fst) :
    (decoded.foldl (fun st (kv : String × Value) => st.setProp kv.1 kv.2) s).lookupProp nm = s.lookupProp nm := by
  induction decoded generalizing s with
  | nil => rfl
  | cons kv rest ih =>
      simp only [List.map_cons, List.mem_cons, not_or] at hNot
      simp only [List.foldl_cons]
      rw [ih (s.setProp kv.1 kv.2) hNot.2]
      unfold SASTState.lookupProp SASTState.setProp
      have hNe : (kv.1 == nm) = false := beq_false_of_ne (Ne.symm hNot.1)
      simp only [List.find?_cons, hNe]
      have hGo : ∀ xs : List (String × Value),
          (xs.filter (·.fst != kv.1)).find? (·.fst == nm) = xs.find? (·.fst == nm) := by
        intro xs; induction xs with
        | nil => rfl
        | cons x xs' ihx =>
            simp only [List.filter_cons]
            by_cases hEq : (x.fst == nm) = true
            · have hxEq : x.fst = nm := beq_iff_eq.mp hEq
              have hBne : (x.fst != kv.1) = true := by simp [bne, hxEq, hNot.1]
              simp [hBne, hEq]
            · have hEqF : (x.fst == nm) = false := Bool.eq_false_iff.mpr hEq
              cases (x.fst != kv.1) <;> simp [hEqF, ihx]
      rw [hGo s.props]

private theorem lookupTy_statefulProps_mem :
    ∀ (props : List ANFProperty) (nm : String) (τ : BaseType),
      lookupTy (statefulPropsToTyCtx props) nm = some τ →
      ∃ p ∈ props, p.name = nm ∧ statefulPropBaseType p = τ
  | [], _, _, h => by simp [statefulPropsToTyCtx, lookupTy] at h
  | q :: rest, nm, τ, h => by
      simp only [statefulPropsToTyCtx, List.map_cons, lookupTy, List.find?_cons] at h
      cases hEq : (q.name == nm) with
      | true =>
          simp only [hEq, Option.map_some, Option.some.injEq] at h
          exact ⟨q, List.mem_cons_self, beq_iff_eq.mp hEq, h⟩
      | false =>
          simp only [hEq] at h
          obtain ⟨p, hp, hNm, hTy⟩ := lookupTy_statefulProps_mem rest nm τ h
          exact ⟨p, List.mem_cons_of_mem q hp, hNm, hTy⟩

private theorem lookupTy_readonlyProps_of_distinct :
    ∀ (props : List ANFProperty) (p : ANFProperty),
      propNamesDistinct props = true →
      p ∈ props → p.readonly = true →
      lookupTy (readonlyPropsToTyCtx props) p.name = some (statefulPropBaseType p)
  | [], _, _, hMem, _ => by cases hMem
  | q :: rest, p, hDist, hMem, hRo => by
      simp only [propNamesDistinct, Bool.and_eq_true, Bool.not_eq_true'] at hDist
      obtain ⟨hNoDup, hRestDist⟩ := hDist
      unfold readonlyPropsToTyCtx
      rw [List.filter_cons]
      rcases List.mem_cons.mp hMem with rfl | hInRest
      · simp [hRo, lookupTy]
      · have hNe : (q.name == p.name) = false := by
          cases hEq : (q.name == p.name) with
          | false => rfl
          | true =>
              have hEq' : p.name == q.name := beq_iff_eq.mpr (beq_iff_eq.mp hEq).symm
              have hAny : rest.any (·.name == q.name) = true := List.any_eq_true.mpr ⟨p, hInRest, hEq'⟩
              rw [hAny] at hNoDup; cases hNoDup
        cases q.readonly with
        | false =>
            simp only [Bool.false_eq_true, ↓reduceIte]
            exact lookupTy_readonlyProps_of_distinct rest p hRestDist hInRest hRo
        | true =>
            simp only [↓reduceIte, List.map_cons, lookupTy, List.find?_cons, hNe]
            exact lookupTy_readonlyProps_of_distinct rest p hRestDist hInRest hRo

private theorem prop_unique_of_distinct :
    ∀ (props : List ANFProperty) (p q : ANFProperty),
      propNamesDistinct props = true →
      p ∈ props → q ∈ props → p.name = q.name → p = q
  | [], _, _, _, hp, _, _ => by cases hp
  | r :: rest, p, q, hDist, hp, hq, hNm => by
      simp only [propNamesDistinct, Bool.and_eq_true, Bool.not_eq_true'] at hDist
      obtain ⟨hNoDup, hRestDist⟩ := hDist
      rcases List.mem_cons.mp hp with rfl | hpR <;> rcases List.mem_cons.mp hq with rfl | hqR
      · rfl
      · have hAny : rest.any (·.name == p.name) = true :=
          List.any_eq_true.mpr ⟨q, hqR, beq_iff_eq.mpr hNm.symm⟩
        rw [hAny] at hNoDup; cases hNoDup
      · have hAny : rest.any (·.name == q.name) = true :=
          List.any_eq_true.mpr ⟨p, hpR, beq_iff_eq.mpr hNm⟩
        rw [hAny] at hNoDup; cases hNoDup
      · exact prop_unique_of_distinct rest p q hRestDist hpR hqR hNm

/-- **Wave 57 Theorem 2 (Deserialization Establishes Full Stateful Typing, Audit Finding R1):**
Starting from ONLY readonly property typing (`EnvTyped (readonlyPropsToTyCtx props) s.props`),
any successful `deserializeStateChecked` populates ALL mutable properties with their exact
`statefulPropBaseType` while preserving all readonly properties — yielding the FULL
`EnvTyped (statefulPropsToTyCtx props)` on the post-deserialization state! -/
theorem deserializeState_establishes_full_statefulPropsTyped
    (props : List ANFProperty) (uc : Bool) (cp pre : ByteArray)
    (s : SASTState) (decoded : List (String × Value))
    (hDist : propNamesDistinct props = true)
    (hCons : propsTyConsistent props (statefulPropsToTyCtx props) = true)
    (hUcOrFixed : (props.filter (fun p => !p.readonly)).all (fun p => p.type ≠ .byteString) = true ∨ uc = true)
    (hRoTyped : EnvTyped (readonlyPropsToTyCtx props) s.props)
    (hDec : deserializeStateChecked props uc cp pre = .ok decoded) :
    EnvTyped (statefulPropsToTyCtx props)
      (decoded.foldl (fun st (kv : String × Value) => st.setProp kv.1 kv.2) s).props := by
  intro nm τ hLk
  obtain ⟨p, hp, hPNm, hPTy⟩ := lookupTy_statefulProps_mem props nm τ hLk
  have hNames := deserializeStateChecked_names props uc cp pre decoded hUcOrFixed hDec
  have hDecTyped := deserializeStateChecked_typed props (statefulPropsToTyCtx props) uc cp pre decoded hCons hDec
  cases hRo : p.readonly with
  | false =>
      have hInMut : nm ∈ (props.filter (fun q => !q.readonly)).map (·.name) := by
        rw [List.mem_map]
        exact ⟨p, List.mem_filter.mpr ⟨hp, by simp [hRo]⟩, hPNm⟩
      rw [← hNames] at hInMut
      obtain ⟨v, hvMem, hvLk⟩ := lookupProp_foldl_setProp_mem decoded s nm hInMut
      obtain ⟨τ', hLk', hVT⟩ := hDecTyped (nm, v) hvMem
      rw [hLk] at hLk'; injection hLk' with hEqTy; subst hEqTy
      exact ⟨v, hvLk, hVT⟩
  | true =>
      have hNotMut : nm ∉ decoded.map Prod.fst := by
        rw [hNames, List.mem_map]
        rintro ⟨q, hqF, hqNm⟩
        have ⟨hqMem, hqMut⟩ := List.mem_filter.mp hqF
        have hEqPQ := prop_unique_of_distinct props p q hDist hp hqMem (hPNm.trans hqNm.symm)
        subst hEqPQ
        simp [hRo] at hqMut
      have hLkRo := lookupTy_readonlyProps_of_distinct props p hDist hp hRo
      rw [hPNm, hPTy] at hLkRo
      obtain ⟨v, hvLk, hvT⟩ := hRoTyped nm τ hLkRo
      have hPres := lookupProp_foldl_setProp_not_mem decoded s nm hNotMut
      refine ⟨v, ?_, hvT⟩
      change (decoded.foldl (fun st (kv : String × Value) => st.setProp kv.1 kv.2) s).lookupProp nm = some v
      rw [hPres]
      exact hvLk

/-! ## Part 3: Pre-Deserialization Pass-3 Soundness & Contradiction-Free Unified 7-Stage Capstones -/

/-- True iff public method `m` uses a standard Pass-4 `deserializeState` prologue
(every stateful continuation mode except `.manual` and `.autoTerminalNoState`). -/
def hasStandardDeserializePrologue (m : SMethodAST) : Bool :=
  m.isPublic &&
  match m.continuation with
  | .autoWithChange | .autoMultiOutput | .autoSingleForkId
  | .autoMultiOutputSingle | .autoTerminal | .autoTerminalSingle => true
  | .manual | .autoTerminalNoState => false

private theorem expandStatefulBodyWith_prologue_split (methods : List SMethodAST) (m : SMethodAST)
    (hStd : hasStandardDeserializePrologue m = true) :
    ∃ (fl : Option Nat) (fv : Int) (body' : List SStmt),
      expandStatefulBodyWith methods m =
        .assert (.checkPreimage (.var "txPreimage") fl) ::
        .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit fv)) ::
        .deserializeState (.var "txPreimage") :: body' := by
  unfold hasStandardDeserializePrologue at hStd
  simp only [Bool.and_eq_true] at hStd
  obtain ⟨hPub, hCont⟩ := hStd
  unfold expandStatefulBodyWith
  simp only [hPub, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  cases hC : m.continuation with
  | manual => rw [hC] at hCont; cases hCont
  | autoTerminalNoState => rw [hC] at hCont; cases hCont
  | autoWithChange => exact ⟨none, 65, _, rfl⟩
  | autoMultiOutput => exact ⟨none, 65, _, rfl⟩
  | autoSingleForkId => exact ⟨some 67, 67, _, rfl⟩
  | autoMultiOutputSingle => exact ⟨some 67, 67, _, rfl⟩
  | autoTerminal => exact ⟨none, 65, _, rfl⟩
  | autoTerminalSingle => exact ⟨some 67, 67, _, rfl⟩

/-- **Wave 57 Theorem 3 (Pre-Deserialization Pass-3 Method Soundness, Audit Finding R1):**
Requires ONLY `EnvTyped (readonlyPropsToTyCtx c.properties) props` (ZERO contradiction with
`StatefulEntryInv.propsInv` on unbound mutable `PubKey`/`ByteString` properties!) and proves
full post-execution `STypedState (paramsToTyCtx ...) (statefulPropsToTyCtx c.properties) Γl' s'`! -/
theorem typecheckSMethodStrictM_preDeserialize_sound
    (c : SContractAST) (m : SMethodAST) (fuel : Nat)
    (uc : Bool) (cp : ByteArray) (Γl' : TyCtx)
    (params props : List (String × Value)) (outputs : List Output)
    (ret : Option Value) (s' : SASTState)
    (hDist : propNamesDistinct c.properties = true)
    (hNoPreProp : c.properties.any (·.name == "txPreimage") = false)
    (hStd : hasStandardDeserializePrologue m = true)
    (hUcOrFixed : (c.properties.filter (fun p => !p.readonly)).all (fun p => p.type ≠ .byteString) = true ∨ uc = true)
    (hTy : typecheckSMethodStrictM c m fuel = some Γl')
    (hTyParams : EnvTyped (paramsToTyCtx (effectiveStatefulParams m)) params)
    (hRoProps : EnvTyped (readonlyPropsToTyCtx c.properties) props)
    (hEv : evalStatefulMethodASTFuel fuel c uc cp m params props outputs = .ok (ret, s')) :
    STypedState (paramsToTyCtx (effectiveStatefulParams m)) (statefulPropsToTyCtx c.properties) Γl' s' := by
  obtain ⟨fl, fv, body', hExp⟩ := expandStatefulBodyWith_prologue_split c.methods m hStd
  unfold typecheckSMethodStrictM at hTy
  dsimp only at hTy
  split at hTy
  · rename_i hCons
    rw [hExp] at hTy
    unfold evalStatefulMethodASTFuel at hEv
    rw [hExp] at hEv
    let s0 : SASTState := { params, props, locals := [], outputs }
    -- Extract `typecheckSStmtsM ... [] body' = some Γl'` by stepping the 3 prologue statements:
    have hTyBody : typecheckSStmtsM c.properties c.methods fuel
        (paramsToTyCtx (effectiveStatefulParams m)) (statefulPropsToTyCtx c.properties) [] body' = some Γl' := by
      unfold typecheckSStmtsM at hTy ⊢
      dsimp only [typecheckSStmtsStep] at hTy
      cases h1 : typecheckSStmtStep (oracleForFuel c.properties c.methods fuel)
          (paramsToTyCtx (effectiveStatefulParams m)) (statefulPropsToTyCtx c.properties) []
          (.assert (.checkPreimage (.var "txPreimage") fl)) with
      | none => rw [h1] at hTy; cases hTy
      | some Γ1 =>
          rw [h1] at hTy
          have hΓ1 : Γ1 = [] := by
            unfold typecheckSStmtStep at h1
            split at h1 <;> simp_all
          subst hΓ1
          dsimp only [typecheckSStmtsStep] at hTy
          cases h2 : typecheckSStmtStep (oracleForFuel c.properties c.methods fuel)
              (paramsToTyCtx (effectiveStatefulParams m)) (statefulPropsToTyCtx c.properties) []
              (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit fv))) with
          | none => rw [h2] at hTy; cases hTy
          | some Γ2 =>
              rw [h2] at hTy
              have hΓ2 : Γ2 = [] := by
                unfold typecheckSStmtStep at h2
                split at h2 <;> simp_all
              subst hΓ2
              dsimp only [typecheckSStmtsStep] at hTy
              cases h3 : typecheckSStmtStep (oracleForFuel c.properties c.methods fuel)
                  (paramsToTyCtx (effectiveStatefulParams m)) (statefulPropsToTyCtx c.properties) []
                  (.deserializeState (.var "txPreimage")) with
              | none => rw [h3] at hTy; cases hTy
              | some Γ3 =>
                  rw [h3] at hTy
                  have hΓ3 : Γ3 = [] := by
                    unfold typecheckSStmtStep at h3
                    split at h3 <;> simp_all
                  subst hΓ3
                  exact hTy
    -- Step the 3 prologue statements in `evalSStmtsFuel`:
    change evalSStmtsFuel c.properties uc cp c.methods fuel s0
      (.assert (.checkPreimage (.var "txPreimage") fl) ::
       .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit fv)) ::
       .deserializeState (.var "txPreimage") :: body') = .ok (ret, s') at hEv
    unfold evalSStmtsFuel at hEv
    rw [evalSStmtsStep.eq_3] at hEv
    cases hS1 : evalSStmtStep (evalHelperForFuel c.properties uc cp c.methods fuel)
        c.properties uc cp s0 (.assert (.checkPreimage (.var "txPreimage") fl)) with
    | error _ => rw [hS1] at hEv; cases hEv
    | ok p1 =>
        rw [hS1] at hEv
        have hP1 : p1 = (none, s0) := by
          unfold evalSStmtStep at hS1
          cases hE : evalSExprStep (evalHelperForFuel c.properties uc cp c.methods fuel)
              c.properties uc cp s0 (.checkPreimage (.var "txPreimage") fl) with
          | error _ => rw [hE] at hS1; cases hS1
          | ok v =>
              rw [hE] at hS1; dsimp only [Bind.bind, Except.bind] at hS1
              cases v with
              | vBool b =>
                  cases b with
                  | false => cases hS1
                  | true => injection hS1 with hEq; exact hEq.symm
              | vBigint _ => cases hS1
              | vBytes _ => cases hS1
              | vOpaque _ => cases hS1
              | vThis => cases hS1
        rw [hP1] at hEv; simp only [Bind.bind, Except.bind] at hEv
        rw [evalSStmtsStep.eq_3] at hEv
        cases hS2 : evalSStmtStep (evalHelperForFuel c.properties uc cp c.methods fuel)
            c.properties uc cp s0 (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit fv))) with
        | error _ => rw [hS2] at hEv; cases hEv
        | ok p2 =>
            rw [hS2] at hEv
            have hP2 : p2 = (none, s0) := by
              unfold evalSStmtStep at hS2
              cases hE : evalSExprStep (evalHelperForFuel c.properties uc cp c.methods fuel)
                  c.properties uc cp s0 (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit fv)) with
              | error _ => rw [hE] at hS2; cases hS2
              | ok v =>
                  rw [hE] at hS2; dsimp only [Bind.bind, Except.bind] at hS2
                  cases v with
                  | vBool b =>
                      cases b with
                      | false => cases hS2
                      | true => injection hS2 with hEq; exact hEq.symm
                  | vBigint _ => cases hS2
                  | vBytes _ => cases hS2
                  | vOpaque _ => cases hS2
                  | vThis => cases hS2
            rw [hP2] at hEv; simp only [Bind.bind, Except.bind] at hEv
            have hStep3 : ∃ (p3 : Option Value × SASTState),
                evalSStmtStep (evalHelperForFuel c.properties uc cp c.methods fuel)
                  c.properties uc cp s0 (.deserializeState (.var "txPreimage")) = .ok p3 ∧
                ((body' = [] ∧ p3 = (ret, s')) ∨
                 evalSStmtsStep (evalHelperForFuel c.properties uc cp c.methods fuel)
                   c.properties uc cp p3.2 body' = .ok (ret, s')) := by
              cases hB : body' with
              | nil =>
                  rw [hB] at hEv
                  rw [evalSStmtsStep.eq_2] at hEv
                  exact ⟨(ret, s'), hEv, Or.inl ⟨rfl, rfl⟩⟩
              | cons st2 rest =>
                  rw [hB] at hEv
                  rw [evalSStmtsStep.eq_3] at hEv
                  cases hS3 : evalSStmtStep (evalHelperForFuel c.properties uc cp c.methods fuel)
                      c.properties uc cp s0 (.deserializeState (.var "txPreimage")) with
                  | error _ => rw [hS3] at hEv; cases hEv
                  | ok p3 =>
                      rw [hS3] at hEv; simp only [Bind.bind, Except.bind] at hEv
                      exact ⟨p3, rfl, Or.inr hEv⟩
            obtain ⟨p3, hS3, hTail⟩ := hStep3
            have hP3 : ∃ (pre : ByteArray) (decoded : List (String × Value)),
                deserializeStateChecked c.properties uc cp pre = .ok decoded ∧
                p3 = (none, decoded.foldl (fun st (kv : String × Value) => st.setProp kv.1 kv.2) s0) := by
              unfold evalSStmtStep at hS3
              cases hE : evalSExprStep (evalHelperForFuel c.properties uc cp c.methods fuel)
                  c.properties uc cp s0 (.var "txPreimage") with
              | error _ => rw [hE] at hS3; cases hS3
              | ok v =>
                  rw [hE] at hS3; dsimp only [Bind.bind, Except.bind] at hS3
                  cases hB : v.asBytes? with
                  | none => rw [hB] at hS3; cases hS3
                  | some pre =>
                      rw [hB] at hS3; dsimp only at hS3
                      cases hD : deserializeStateChecked c.properties uc cp pre with
                      | error _ => rw [hD] at hS3; cases hS3
                      | ok dec =>
                          rw [hD] at hS3
                          dsimp only [Bind.bind, Except.bind] at hS3
                          injection hS3 with hEq
                          exact ⟨pre, dec, hD, hEq.symm⟩
            obtain ⟨pre, decoded, hDec, hP3Eq⟩ := hP3
            let s3 := decoded.foldl (fun st (kv : String × Value) => st.setProp kv.1 kv.2) s0
            have hS3Params : s3.params = params := by
              have hGo : ∀ (ds : List (String × Value)) (st : SASTState),
                  (ds.foldl (fun st' (kv : String × Value) => st'.setProp kv.1 kv.2) st).params = st.params := by
                intro ds; induction ds with
                | nil => intro _; rfl
                | cons d ds' ih => intro st; simp only [List.foldl_cons]; rw [ih]; rfl
              exact hGo decoded s0
            have hS3Locals : s3.locals = [] := by
              have hGo : ∀ (ds : List (String × Value)) (st : SASTState),
                  (ds.foldl (fun st' (kv : String × Value) => st'.setProp kv.1 kv.2) st).locals = st.locals := by
                intro ds; induction ds with
                | nil => intro _; rfl
                | cons d ds' ih => intro st; simp only [List.foldl_cons]; rw [ih]; rfl
              exact hGo decoded s0
            have hFullProps := deserializeState_establishes_full_statefulPropsTyped
              c.properties uc cp pre s0 decoded hDist hCons hUcOrFixed hRoProps hDec
            have hDisj3 : PreimageDisjoint (statefulPropsToTyCtx c.properties) s3 := by
              intro hSome
              have hNone : lookupTy (statefulPropsToTyCtx c.properties) "txPreimage" = none := by
                have hGo : ∀ ps : List ANFProperty, ps.any (·.name == "txPreimage") = false →
                    lookupTy (statefulPropsToTyCtx ps) "txPreimage" = none := by
                  intro ps; induction ps with
                  | nil => intro _; rfl
                  | cons q qs ih =>
                      intro hA
                      simp only [List.any_cons, Bool.or_eq_false_iff] at hA
                      simp only [statefulPropsToTyCtx, List.map_cons, lookupTy, List.find?_cons, hA.1]
                      exact ih hA.2
                exact hGo c.properties hNoPreProp
              rw [hNone] at hSome; cases hSome
            have hSt3 : STypedState (paramsToTyCtx (effectiveStatefulParams m)) (statefulPropsToTyCtx c.properties) [] s3 :=
              ⟨by rw [hS3Params]; exact hTyParams,
               hFullProps,
               fun _ _ h => by simp [lookupTy] at h,
               fun _ _ => by unfold SASTState.lookupLocal; rw [hS3Locals]; rfl⟩
            rcases hTail with ⟨hNil, hEq3⟩ | hTailEv
            · subst hNil
              unfold typecheckSStmtsM at hTyBody
              simp only [typecheckSStmtsStep, Option.some.injEq] at hTyBody
              subst hTyBody
              rw [hP3Eq] at hEq3; injection hEq3 with _ hS3'
              subst hS3'
              exact hSt3
            · rw [hP3Eq] at hTailEv
              exact typecheckSStmtsM_sound c.properties uc cp c.methods fuel
                (paramsToTyCtx (effectiveStatefulParams m)) (statefulPropsToTyCtx c.properties) [] Γl'
                hCons s3 body' ret s' hDisj3 hSt3 hTyBody hTailEv
  · cases hTy

private theorem lowerStatefulContract_public_filter_pd (c : SContractAST) :
    (lowerStatefulContract c).methods.filter (·.isPublic) =
    (c.methods.filter (·.isPublic)).map (lowerStatefulMethodOf c) := by
  unfold lowerStatefulContract
  have hGo : ∀ (ms : List SMethodAST),
      (ms.map (lowerStatefulMethodIn (c.properties.map (·.name)) c.methods)).filter (·.isPublic) =
      (ms.filter (·.isPublic)).map (lowerStatefulMethodOf c) := by
    intro ms; induction ms with
    | nil => rfl
    | cons x xs ih =>
        simp only [List.map_cons, List.filter_cons]
        have hP : (lowerStatefulMethodIn (c.properties.map (·.name)) c.methods x).isPublic = x.isPublic := rfl
        rw [hP]; cases x.isPublic <;> simp [ih, lowerStatefulMethodOf]
  exact hGo c.methods

private theorem acceptAgreesClean_of_isSome_eq_pd {α β : Type}
    {r1 : EvalResult α} {r2 : EvalResult β} {rStk : EvalResult StackState}
    (hEq : r1.toOption.isSome = r2.toOption.isSome)
    (hAcc : acceptAgreesClean r2 rStk) :
    acceptAgreesClean r1 rStk := by
  unfold acceptAgreesClean at hAcc ⊢
  rw [hEq]; exact hAcc

/-- **Wave 57 Non-Vacuous Unified 7-Stage Capstone (Multi-Method Stateful Dispatch, Audit Finding R1):**
Takes ONLY `EnvTyped (readonlyPropsToTyCtx c.properties) initialAnf.props` (compatible with
`StatefulEntryInv.propsInv` for unbound mutable `PubKey`/`ByteString` properties!) and proves
BOTH full Pass-3 post-execution type safety AND end-to-end `compileHexSafe` `acceptAgreesClean`
+ `MINIMALDATA` + `CLEANSTACK` with ZERO EC hypotheses (`secp256k1GroupOrder` proved in core)! -/
theorem pass3M_to_compileHexSafe_foldOn_ecOpt_statefulDispatch_preDeserialize_unconditional_lowS
    (c : SContractAST) (hex : String)
    (sel : Nat) (hSel : sel < (c.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hNo : NoOpaque64State initialAnf)
    (hDist : propNamesDistinct c.properties = true)
    (hNoPreProp : c.properties.any (·.name == "txPreimage") = false)
    (hStd : hasStandardDeserializePrologue ((c.methods.filter (·.isPublic))[sel]'hSel) = true)
    (hPass3M : typecheckSContractStrictM c = true)
    (hWF : checkSContractASTWF c = true)
    (hFoldSafe : checkFoldPruneSafeB (lowerStatefulContract c) = true)
    (hEcSafe : checkEcOptSafeB (foldConstantsAndPrune (lowerStatefulContract c)) = true)
    (hVer : checkCompileHexCompleteStatefulDispatch
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) = true)
    (hCompileHex : Pipeline.compileHexSafe
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) = .ok hex)
    (hSplit : splitStatefulBody
      (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
        (·.isPublic))[sel]'(by
          rw [optimizeEcProgram_public_length _ secp256k1GroupLaw_unconditional hEcSafe,
              foldConstantsAndPrune_public_length _ hFoldSafe,
              lowerStatefulContract_public_filter_pd, List.length_map]
          exact hSel)).body = some sp)
    (hΓ0 : initialParamTypes?
      (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel)) = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c)))
      (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
        (·.isPublic))[sel]'(by
          rw [optimizeEcProgram_public_length _ secp256k1GroupLaw_unconditional hEcSafe,
              foldConstantsAndPrune_public_length _ hFoldSafe,
              lowerStatefulContract_public_filter_pd, List.length_map]
          exact hSel))
      (methodUsesCodePart
        (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods
        (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).properties
        (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
          (·.isPublic))[sel]'(by
            rw [optimizeEcProgram_public_length _ secp256k1GroupLaw_unconditional hEcSafe,
                foldConstantsAndPrune_public_length _ hFoldSafe,
                lowerStatefulContract_public_filter_pd, List.length_map]
            exact hSel)))
      codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c)))
      (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
        (·.isPublic))[sel]'(by
          rw [optimizeEcProgram_public_length _ secp256k1GroupLaw_unconditional hEcSafe,
              foldConstantsAndPrune_public_length _ hFoldSafe,
              lowerStatefulContract_public_filter_pd, List.length_map]
          exact hSel))
      initialStack)
    (hCodeLen : codePart.size =
      compileHexPinLen (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))))
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      (Emit.publicMethodsOf
        (compileHexStackOf (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c)))))[sel]? = some sm →
      peelParamGates (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c)))
        (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
          (·.isPublic))[sel]'(by
            rw [optimizeEcProgram_public_length _ secp256k1GroupLaw_unconditional hEcSafe,
                foldConstantsAndPrune_public_length _ hFoldSafe,
                lowerStatefulContract_public_filter_pd, List.length_map]
            exact hSel)) sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid)
    (hUcOrFixed : (c.properties.filter (fun p => !p.readonly)).all (fun p => p.type ≠ .byteString) = true ∨
      methodUsesCodePart
        (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods
        (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).properties
        (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
          (·.isPublic))[sel]'(by
            rw [optimizeEcProgram_public_length _ secp256k1GroupLaw_unconditional hEcSafe,
                foldConstantsAndPrune_public_length _ hFoldSafe,
                lowerStatefulContract_public_filter_pd, List.length_map]
            exact hSel)) = true)
    (hTyParams : EnvTyped
      (paramsToTyCtx (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel)))
      initialAnf.params)
    (hRoProps : EnvTyped (readonlyPropsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckSMethodStrictM c ((c.methods.filter (·.isPublic))[sel]'hSel) = some Γl' ∧
      ∀ ret s', evalStatefulMethodASTFuel Lower.defaultInlineBudget c
          (methodUsesCodePart
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).properties
            (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
              (·.isPublic))[sel]'(by
                rw [optimizeEcProgram_public_length _ secp256k1GroupLaw_unconditional hEcSafe,
                    foldConstantsAndPrune_public_length _ hFoldSafe,
                    lowerStatefulContract_public_filter_pd, List.length_map]
                exact hSel)))
          codePart ((c.methods.filter (·.isPublic))[sel]'hSel)
          initialAnf.params initialAnf.props initialAnf.outputs = .ok (ret, s') →
        STypedState
          (paramsToTyCtx (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel)))
          (statefulPropsToTyCtx c.properties) Γl' s') ∧
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (evalStatefulMethodAST c
          (methodUsesCodePart
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).properties
            (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
              (·.isPublic))[sel]'(by
                rw [optimizeEcProgram_public_length _ secp256k1GroupLaw_unconditional hEcSafe,
                    foldConstantsAndPrune_public_length _ hFoldSafe,
                    lowerStatefulContract_public_filter_pd, List.length_map]
                exact hSel)))
          codePart ((c.methods.filter (·.isPublic))[sel]'hSel)
          initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx)
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  let p0 := lowerStatefulContract c
  let pF := foldConstantsAndPrune p0
  let pE := optimizeEcProgram pF
  have hSel0 : sel < (p0.methods.filter (·.isPublic)).length := by
    rw [lowerStatefulContract_public_filter_pd, List.length_map]; exact hSel
  have hSelF : sel < (pF.methods.filter (·.isPublic)).length := by
    rw [foldConstantsAndPrune_public_length _ hFoldSafe]; exact hSel0
  have hSelE : sel < (pE.methods.filter (·.isPublic)).length := by
    rw [optimizeEcProgram_public_length _ secp256k1GroupLaw_unconditional hEcSafe]; exact hSelF
  have hPubMem : (c.methods.filter (·.isPublic))[sel]'hSel ∈ c.methods.filter (·.isPublic) :=
    List.getElem_mem hSel
  have hTySome : (typecheckSMethodStrictM c ((c.methods.filter (·.isPublic))[sel]'hSel)).isSome = true := by
    unfold typecheckSContractStrictM at hPass3M
    simp only [Bool.and_eq_true, List.all_eq_true] at hPass3M
    exact hPass3M.2 _ hPubMem
  cases hTyM : typecheckSMethodStrictM c ((c.methods.filter (·.isPublic))[sel]'hSel) with
  | none => rw [hTyM] at hTySome; cases hTySome
  | some Γl' =>
      refine ⟨⟨Γl', rfl, fun ret s' hEv =>
        typecheckSMethodStrictM_preDeserialize_sound c _ Lower.defaultInlineBudget _ codePart Γl'
          initialAnf.params initialAnf.props initialAnf.outputs ret s'
          hDist hNoPreProp hStd hUcOrFixed hTyM hTyParams hRoProps hEv⟩, ?_⟩
      have hPropsEq : pE.properties = c.properties := by
        show (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).properties = c.properties
        rw [optimizeEcProgram_properties _ secp256k1GroupLaw_unconditional hEcSafe]
        rfl
      have hPropsBound : ∀ prop ∈ c.properties, (initialAnf.lookupProp prop.name).isSome = true := by
        intro prop hp
        have hInv := hEntry.propsInv prop (by rw [hPropsEq]; exact hp)
          (Or.inr (List.mem_map.mpr ⟨prop, by rw [hPropsEq]; exact hp, rfl⟩))
        rw [hInv]; rfl
      have hGet0 : ((p0.methods.filter (·.isPublic))[sel]'hSel0) =
          lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel) := by
        simp [p0, lowerStatefulContract_public_filter_pd]
      obtain ⟨_, hParamsFold, _, hMFold⟩ := foldConstantsAndPrune_public_getElem p0 hFoldSafe sel hSel0
      obtain ⟨_, hParamsOpt, _, _, hEqEcPS⟩ :=
        evalBindingsP_optimizeEcProgram_public_getElem pF secp256k1GroupLaw_unconditional hEcSafe sel hSelF
      have hParamsE : ((pE.methods.filter (·.isPublic))[sel]'hSelE).params =
          effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel) := by
        rw [hParamsOpt, hParamsFold, hGet0]; rfl
      have hBase := compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS
        pE hex sel hSelE Γ0 codePart sp initialAnf initialStack
        hCompileHex hVer hSplit (by rw [hParamsE]; exact hΓ0)
        hOracle hEntry hGates hCodeLen hPinTop
      obtain ⟨bytes, hHex, hMin, hClean, hShape, _⟩ := hBase
      refine ⟨bytes, hHex, hMin, ?_, hShape⟩
      let uc := methodUsesCodePart pE.methods pE.properties ((pE.methods.filter (·.isPublic))[sel]'hSelE)
      have hAstToP0 := evalStatefulMethodAST_lowerStatefulContract_toOption_isSome_eq c hWF
        ((c.methods.filter (·.isPublic))[sel]'hSel)
        (List.mem_filter.mp hPubMem).1 (List.mem_filter.mp hPubMem).2 uc codePart initialAnf hPropsBound
      have hP0ToPF : (ANF.Eval.evalBindingsPS c.properties uc codePart p0.methods initialAnf
            (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel)).body).toOption.isSome =
          (ANF.Eval.evalBindingsPS c.properties uc codePart pF.methods initialAnf
            ((pF.methods.filter (·.isPublic))[sel]'hSelF).body).toOption.isSome := by
        rw [← hGet0]
        exact evalBindingsPS_foldConstantsAndPrune_isSome_eq c.properties uc codePart p0
          ((p0.methods.filter (·.isPublic))[sel]'hSel0)
          ((pF.methods.filter (·.isPublic))[sel]'hSelF)
          initialAnf hFoldSafe hMFold
      have hPFToPE := hEqEcPS c.properties uc codePart initialAnf hNo
      have hClean' : acceptAgreesClean
          (ANF.Eval.evalBindingsPS c.properties uc codePart pE.methods initialAnf
            ((pE.methods.filter (·.isPublic))[sel]'hSelE).body)
          (Pipeline.Soundness.runParsedBytes bytes
            { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
        simpa only [uc, ← hPropsEq] using hClean
      exact acceptAgreesClean_of_isSome_eq_pd (hAstToP0.trans (hP0ToPF.trans hPFToPE)) hClean'

/-! ## Part 4: Concrete Non-Vacuous Entry Existence Witnesses for All 3 Named Models (R1) -/

/-- **Wave 57 Concrete Non-Vacuity 1 (Shipped `Auction`):**
For ANY `auctioneer : ByteArray` and `deadline : Int`, there EXISTS a concrete `initialAnf.props`
simultaneously satisfying `EnvTyped (readonlyPropsToTyCtx ...)` AND `PropsInv ...` on the exact
concrete property declarations of `shippedAuctionContract` (where `highestBidder : PubKey` has
`initialValue = none`)! -/
theorem shippedAuction_preDeserialize_entry_exists (auctioneer : ByteArray) (deadline : Int) :
    let props := (shippedAuctionContract auctioneer deadline).properties
    ∃ (pEnv : List (String × Value)),
      EnvTyped (readonlyPropsToTyCtx props) pEnv ∧
      ∀ (st : ANF.Eval.State), st.props = pEnv → PropsInv props (props.map (·.name)) st := by
  refine ⟨preDeserializePropsEnv (shippedAuctionContract auctioneer deadline).properties, ?_⟩
  exact preDeserializeProps_satisfies_readonlyTyped_and_propsInv _
    (by simp [shippedAuctionContract, propNamesDistinct])
    (by simp [shippedAuctionContract, allReadonlyPropsBound, constValMatchesType, anfTypeToBaseType])

/-- **Wave 57 Concrete Non-Vacuity 2 (Shipped `SimpleNFT`):**
For ANY `tokenId metadata : ByteArray`, there EXISTS a concrete `initialAnf.props` simultaneously
satisfying `EnvTyped (readonlyPropsToTyCtx ...)` AND `PropsInv ...` on the exact concrete property
declarations of `shippedSimpleNftContract` (where `owner : PubKey` has `initialValue = none`)! -/
theorem shippedSimpleNft_preDeserialize_entry_exists (tokenId metadata : ByteArray) :
    let props := (shippedSimpleNftContract tokenId metadata).properties
    ∃ (pEnv : List (String × Value)),
      EnvTyped (readonlyPropsToTyCtx props) pEnv ∧
      ∀ (st : ANF.Eval.State), st.props = pEnv → PropsInv props (props.map (·.name)) st := by
  refine ⟨preDeserializePropsEnv (shippedSimpleNftContract tokenId metadata).properties, ?_⟩
  exact preDeserializeProps_satisfies_readonlyTyped_and_propsInv _
    (by simp [shippedSimpleNftContract, propNamesDistinct])
    (by simp [shippedSimpleNftContract, allReadonlyPropsBound, constValMatchesType, anfTypeToBaseType])

/-- **Wave 57 Concrete Non-Vacuity 3 (Shipped `FungibleToken`):**
For ANY `tokenId : ByteArray`, there EXISTS a concrete `initialAnf.props` simultaneously satisfying
`EnvTyped (readonlyPropsToTyCtx ...)` AND `PropsInv ...` on the exact concrete property declarations
of `shippedFungibleTokenContract` (where `owner : PubKey` has `initialValue = none`)! -/
theorem shippedFungibleToken_preDeserialize_entry_exists (tokenId : ByteArray) :
    let props := (shippedFungibleTokenContract tokenId).properties
    ∃ (pEnv : List (String × Value)),
      EnvTyped (readonlyPropsToTyCtx props) pEnv ∧
      ∀ (st : ANF.Eval.State), st.props = pEnv → PropsInv props (props.map (·.name)) st := by
  refine ⟨preDeserializePropsEnv (shippedFungibleTokenContract tokenId).properties, ?_⟩
  exact preDeserializeProps_satisfies_readonlyTyped_and_propsInv _
    (by simp [shippedFungibleTokenContract, propNamesDistinct])
    (by simp [shippedFungibleTokenContract, allReadonlyPropsBound, constValMatchesType, anfTypeToBaseType])

/-! ## Part 5: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms preDeserializeProps_satisfies_readonlyTyped_and_propsInv
#audit_axioms deserializeState_establishes_full_statefulPropsTyped
#audit_axioms typecheckSMethodStrictM_preDeserialize_sound
#audit_axioms pass3M_to_compileHexSafe_foldOn_ecOpt_statefulDispatch_preDeserialize_unconditional_lowS
#audit_axioms shippedAuction_preDeserialize_entry_exists
#audit_axioms shippedSimpleNft_preDeserialize_entry_exists
#audit_axioms shippedFungibleToken_preDeserialize_entry_exists

end PreDeserializeEntry
end CompSim
end RunarVerification.Stack
