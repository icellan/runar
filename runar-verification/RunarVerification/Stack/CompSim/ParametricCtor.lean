import RunarVerification.Stack.CompSim.ParametricPeephole
import RunarVerification.Stack.CompSim.EndToEnd
import RunarVerification.Stack.CompSim.Dispatch
import RunarVerification.Stack.CompSim.DeploymentSplicing
import RunarVerification.Stack.CompSim.BoundDeploymentTyping
import RunarVerification.AxiomAuditCmd

/-!
# Wave 88: Universal Parametric Constructor-Template Certification (`CompSim.ParametricCtor`)

Upgrades constructor-parameterized contract templates from single-instance `canonical-ctor`
certification to **universal parametric certification over ALL well-typed deployed constructor
arguments** spliced into template `.placeholder` slots!

## Main Results (all 0 compiler axioms, 0 `sorry`, `native_decide in TCB: false`)

1. **Universal Lowering-Substitution Theorem (`lowerMethod_bindReadonlyCtor_eq_subst`):**
   Lowering a method with concrete readonly constructor arguments `ctorArgs` bound into
   `p.properties` produces the **exact** `StackOp` tree obtained by substituting `ctorArgs`
   into the template's `.placeholder` slots:
   ```
   (Lower.lowerMethod p.methods (bindReadonlyCtorProps p.properties ctorArgs) m).ops
     = substitutePlaceholdersTree ctorArgs (Lower.lowerMethod p.methods p.properties m).ops
   ```
   Works across arbitrary `ifVal`, `loop`, private `methodCall` inlining, and stateful
   intrinsics — without unfolding crypto codegen helpers in the kernel!

2. **Type-Invariance of Static Verification Checkers (`checkExtMethod_congr_bindReadonlyCtor`):**
   For ANY well-typed `ctorArgs`, binding readonly constructor props preserves
   `WF.programIsWF`, `checkExtMethodFuel`, and `checkExtMethod` identically relative to
   `bindReadonlyCanonicalCtorProgram p`.

3. **Universal Stateless Single-Method & Multi-Method Dispatch Capstones:**
   - `parametricCtor_cf_splice_acceptAgrees` / `parametricCtor_cf_nestedCall_splice_acceptAgrees`
   - `parametricCtor_dispatch_splice_acceptAgrees` / `parametricCtor_dispatch_nestedCall_splice_acceptAgrees`
   - `parametricCtor_dispatch_splice_invalid_selector_rejects`
   Every theorem quantifies universally over **ALL** `ctorArgs : Nat → PushVal` satisfying
   `ReadonlyCtorArgsValid p.properties ctorArgs` and proves BOTH consensus-faithful
   `acceptAgrees` on the SDK-spliced deployed bytes AND BIP-62 `MINIMALDATA`!
-/

namespace RunarVerification.Stack
namespace CompSim
namespace ParametricCtor

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Lower (StackMap)
open RunarVerification.Stack.Eval (StackState runOps stepNonIf runOpcode scriptAccepts acceptAgrees)
open RunarVerification.Script
open RunarVerification.Script.Parse
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.DeploymentSplicing
open RunarVerification.Stack.CompSim.ParametricPeephole

theorem nat_strong_ind {P : Nat → Prop}
    (step : ∀ n, (∀ m < n, P m) → P n) : ∀ n, P n :=
  fun n => Nat.strongRecOn n step

/-! ## 1. Readonly Constructor-Argument Binding & Property Algebra -/

/-- Convert a `PushVal` directly into its literal `ConstValue`. -/
def pushValToConst : PushVal → ConstValue
  | .bigint n => .int n
  | .bool b   => .bool b
  | .bytes bs => .bytes bs

theorem emitConst_pushValToConst (pv : PushVal) :
    Lower.emitConst (pushValToConst pv) = [.push pv] := by
  cases pv <;> rfl

theorem emitConst_noPH (c : ConstValue) :
    hasPlaceholderOps (Lower.emitConst c) = false := by
  cases c <;> rfl

theorem constIsLiteral_pushValToConst (pv : PushVal) :
    WF.constIsLiteral (pushValToConst pv) = true := by
  cases pv <;> rfl

theorem constVal?_pushValToConst (pv : PushVal) :
    constVal? (pushValToConst pv) = some (pushValToVal pv) := by
  cases pv <;> rfl

theorem constValType?_pushValToConst (pv : PushVal) (t : ValType)
    (h : pushValHasValType pv t) :
    constValType? (pushValToConst pv) = some t := by
  cases pv <;> cases t <;> simp [pushValHasValType, pushValToConst, constValType?] at h ⊢

/-- Exact list of unbound constructor properties (matches `Stack/Lower.lean:4885` identically). -/
def unboundCtorProps (props : List ANFProperty) : List ANFProperty :=
  props.filter (·.initialValue.isNone)

/-- Exact constructor parameter slot index for property `nm` (matches `Stack/Lower.lean:4886`). -/
def ctorParamIndexOf (props : List ANFProperty) (nm : String) : Nat :=
  (unboundCtorProps props).findIdx? (·.name = nm) |>.getD 0

/-- Declared `ValType` of constructor slot `i` (defaults to `.tInt` for out-of-range slots). -/
def ctorValTypeAt (props : List ANFProperty) (i : Nat) : ValType :=
  match (unboundCtorProps props)[i]? with
  | some pr => (anfTypeToValType pr.type).getD .tInt
  | none    => .tInt

/-- Canonical non-trivial `PushVal` matching an `ANFType` (for one-shot static checking). -/
def canonicalPushValForType : ANFType → PushVal
  | .bigint          => .bigint 1
  | .bool            => .bool true
  | .byteString      => .bytes (ByteArray.mk #[0x01, 0x02])
  | .addr            => .bytes (ByteArray.mk (Array.replicate 20 0x11))
  | .ripemd160       => .bytes (ByteArray.mk (Array.replicate 20 0x11))
  | .sha256          => .bytes (ByteArray.mk (Array.replicate 32 0x22))
  | .pubKey          => .bytes (ByteArray.mk (Array.replicate 33 0x02))
  | .sig             => .bytes (ByteArray.mk (Array.replicate 71 0x30))
  | .sigHashPreimage => .bytes (ByteArray.mk #[0x01, 0x02])
  | .point           => .bytes (ByteArray.mk (Array.replicate 64 0x44))
  | .p256Point       => .bytes (ByteArray.mk (Array.replicate 64 0x44))
  | .p384Point       => .bytes (ByteArray.mk (Array.replicate 96 0x55))
  | .rabinPubKey     => .bytes (ByteArray.mk (Array.replicate 128 0x55))
  | .rabinSig        => .bytes (ByteArray.mk (Array.replicate 128 0x33))
  | .array _         => .bigint 0

/-- Canonical constructor argument map for `props`. -/
def canonicalCtorArgs (props : List ANFProperty) (i : Nat) : PushVal :=
  match (unboundCtorProps props)[i]? with
  | some pr => canonicalPushValForType pr.type
  | none    => .bigint 0

/-- Bind every unbound **readonly** constructor property (`pr.readonly = true ∧ pr.initialValue = none`)
to `pushValToConst (ctorArgs (ctorParamIndexOf props pr.name))`, leaving mutable properties
and already-initialized properties completely untouched. -/
def bindReadonlyCtorProps (props : List ANFProperty) (ctorArgs : Nat → PushVal) : List ANFProperty :=
  props.map fun pr =>
    if pr.readonly && pr.initialValue.isNone then
      { pr with initialValue := some (pushValToConst (ctorArgs (ctorParamIndexOf props pr.name))) }
    else
      pr

def bindReadonlyCtorProgram (p : ANFProgram) (ctorArgs : Nat → PushVal) : ANFProgram :=
  { p with properties := bindReadonlyCtorProps p.properties ctorArgs }

def bindReadonlyCanonicalCtorProgram (p : ANFProgram) : ANFProgram :=
  bindReadonlyCtorProgram p (canonicalCtorArgs p.properties)

/-- Finite set of `CanonTag`s reachable by valid values of a given `ANFType`. -/
def allowedTagsForAnfType : ANFType → List CanonTag
  | .bool => [.boolAsInt]
  | .bigint => [.exact, .intAsBytes]
  | .byteString => [.exact, .bytes0AsInt, .bytes1AsInt]
  | .addr | .ripemd160 | .sha256 | .pubKey | .sig
    | .point | .p256Point | .p384Point | .rabinPubKey | .rabinSig => [.exact]
  | _ => [.exact]

/-- Wave 94 (F2): Exact width-aware typing predicate for deployed constructor arguments,
matching `Pipeline.fixedWidthBytes?` / `STATE_FIELD_WIDTHS` (rejects e.g. 2-byte `Addr`). -/
def pushValHasExactAnfType (pv : PushVal) (ty : ANFType) : Prop :=
  match ty, pv with
  | .bigint, .bigint _ => True
  | .bool, .bool _ => True
  | .addr, .bytes bs => bs.size = 20
  | .ripemd160, .bytes bs => bs.size = 20
  | .sha256, .bytes bs => bs.size = 32
  | .pubKey, .bytes bs => bs.size = 33
  | .point, .bytes bs => bs.size = 64
  | .p256Point, .bytes bs => bs.size = 64
  | .p384Point, .bytes bs => bs.size = 96
  | .sig, .bytes bs => 2 ≤ bs.size ∧ bs.size ≤ 255
  | .rabinPubKey, .bytes bs => 2 ≤ bs.size ∧ bs.size ≤ 255
  | .rabinSig, .bytes bs => 2 ≤ bs.size ∧ bs.size ≤ 255
  | .byteString, .bytes bs => bs.size ≤ 255
  | .sigHashPreimage, .bytes bs => bs.size ≤ 255
  | _, _ => False

/-- Universal validity predicate on deployed readonly constructor arguments `ctorArgs`
(Wave 94 / F2: enforces exact declared byte widths for `Addr`/`Ripemd160`/`Sha256`/
`PubKey`/`Point`/`P256Point`/`P384Point` alongside emittability, `MINIMALDATA`, and `CanonTag`). -/
def ReadonlyCtorArgsValid (props : List ANFProperty) (ctorArgs : Nat → PushVal) : Prop :=
  ∀ (i : Nat) (pr : ANFProperty),
    (unboundCtorProps props)[i]? = some pr →
    pr.readonly = true →
    pushValHasValType (ctorArgs i) (ctorValTypeAt props i) ∧
    compEmittablePushValExt (ctorArgs i) = true ∧
    pushValMinimalSafe (ctorArgs i) = true ∧
    (∃ t ∈ allowedTagsForAnfType pr.type, pushValCanonTag? (ctorArgs i) = some t) ∧
    pushValHasExactAnfType (ctorArgs i) pr.type

/-- Wave 94 (F2) negative witness: a 2-byte `Addr` (`0x1122`) is PROVABLY rejected by
`ReadonlyCtorArgsValid` (closing audit Appendix C). -/
theorem shortAddr_not_readonlyCtorArgsValid :
    ¬ ReadonlyCtorArgsValid
        [{ name := "pubKeyHash", type := .addr, readonly := true, initialValue := none }]
        (fun _ => .bytes (ByteArray.mk #[0x11, 0x22])) := by
  intro hValid
  have h0 := hValid 0 { name := "pubKeyHash", type := .addr, readonly := true, initialValue := none }
    rfl rfl
  have hW : (ByteArray.mk #[0x11, 0x22]).size = 20 := h0.2.2.2.2
  simp [ByteArray.size] at hW

/-- Check that every unbound readonly property has a supported `ValType`. -/
def allUnboundReadonlySupported (props : List ANFProperty) : Bool :=
  (unboundCtorProps props).all fun pr =>
    !pr.readonly || (anfTypeToValType pr.type).isSome

/-- Normalize `ctorArgs` outside unbound-readonly slots so global `∀ i` lemmas in
`ParametricPeephole` apply directly without imposing requirements on unused slot indices. -/
def normalizeReadonlyCtorArgs (props : List ANFProperty) (ctorArgs : Nat → PushVal) (i : Nat) : PushVal :=
  match (unboundCtorProps props)[i]? with
  | some pr => if pr.readonly then ctorArgs i else canonicalPushValForType pr.type
  | none    => .bigint 0

private theorem canonicalPushValForType_hasType (ty : ANFType) (t : ValType)
    (h : anfTypeToValType ty = some t) :
    pushValHasValType (canonicalPushValForType ty) t := by
  cases ty with
  | bigint => simp [anfTypeToValType] at h; subst h; simp [canonicalPushValForType, pushValHasValType]
  | bool => simp [anfTypeToValType] at h; subst h; simp [canonicalPushValForType, pushValHasValType]
  | byteString | addr | ripemd160 | sha256 | pubKey | sig | sigHashPreimage
    | point | p256Point | p384Point | rabinPubKey | rabinSig =>
      simp [anfTypeToValType] at h; subst h; simp [canonicalPushValForType, pushValHasValType]
  | array _ => simp [anfTypeToValType] at h

private theorem bytes_emittable_of_size {bs : ByteArray} (h : bs.size ≤ 255) :
    compEmittablePushValExt (.bytes bs) = true := by
  unfold compEmittablePushValExt
  simp [h]

private theorem bytes_minimalSafe_of_size {bs : ByteArray} (h : bs.size < 0x100000000) :
    pushValMinimalSafe (.bytes bs) = true := by
  unfold pushValMinimalSafe opMinimalSafe
  simp [h]

private theorem canonicalPushValForType_emittable (ty : ANFType) :
    compEmittablePushValExt (canonicalPushValForType ty) = true := by
  cases ty with
  | bigint => unfold canonicalPushValForType compEmittablePushValExt; decide
  | bool => unfold canonicalPushValForType compEmittablePushValExt; decide
  | array _ => unfold canonicalPushValForType compEmittablePushValExt; simp
  | byteString | sigHashPreimage =>
      unfold canonicalPushValForType
      exact bytes_emittable_of_size (by decide)
  | addr | ripemd160 | sha256 | pubKey | sig
    | point | p256Point | p384Point | rabinPubKey | rabinSig =>
      unfold canonicalPushValForType
      exact bytes_emittable_of_size (by simp [ByteArray.size])

private theorem encodeScriptNumber_nat_lt256_size (n : Nat) (h : n < 256) :
    (Emit.encodeScriptNumber (Int.ofNat n)).size < 2 ^ 32 := by
  by_cases h0 : n = 0
  · subst h0
    have hE : Emit.encodeScriptNumber (Int.ofNat 0) = ByteArray.empty := by
      unfold Emit.encodeScriptNumber; rfl
    rw [hE]; decide
  · have hEq : Emit.absToBytesLE n = [UInt8.ofNat (n &&& 0xff)] := by
      rw [Emit.absToBytesLE.eq_1, dif_neg h0]
      have hShift : n >>> 8 = 0 := by rw [Nat.shiftRight_eq_div_pow]; omega
      rw [hShift, Emit.absToBytesLE.eq_1, dif_pos rfl]
    have hNeZ : ¬((Int.ofNat n : Int) = 0) := fun hZ => h0 (Int.ofNat.inj hZ)
    have hAbs : Emit.absNat (Int.ofNat n) = n := rfl
    have hLt0 : ¬((Int.ofNat n : Int) < 0) := Int.not_lt.mpr (Int.natCast_nonneg n)
    unfold Emit.encodeScriptNumber
    rw [if_neg hNeZ]
    dsimp only
    rw [hAbs, hEq, if_neg hLt0]
    dsimp only [List.getLast!]
    split
    · show (ByteArray.mk #[UInt8.ofNat (n &&& 0xff), 0x00]).size < 2 ^ 32
      have : (ByteArray.mk #[UInt8.ofNat (n &&& 0xff), 0x00]).size = 2 := rfl
      omega
    · show (ByteArray.mk #[UInt8.ofNat (n &&& 0xff)]).size < 2 ^ 32
      have : (ByteArray.mk #[UInt8.ofNat (n &&& 0xff)]).size = 1 := rfl
      omega

private theorem pushValMinimalSafe_nat_lt256 (n : Nat) (h : n < 256) :
    pushValMinimalSafe (.bigint (Int.ofNat n)) = true := by
  unfold pushValMinimalSafe opMinimalSafe
  exact decide_eq_true (encodeScriptNumber_nat_lt256_size n h)

private theorem canonicalPushValForType_minimalSafe (ty : ANFType) :
    pushValMinimalSafe (canonicalPushValForType ty) = true := by
  cases ty with
  | bigint => exact pushValMinimalSafe_nat_lt256 1 (by omega)
  | bool => unfold canonicalPushValForType pushValMinimalSafe opMinimalSafe; decide
  | array _ => exact pushValMinimalSafe_nat_lt256 0 (by omega)
  | byteString | sigHashPreimage =>
      unfold canonicalPushValForType
      exact bytes_minimalSafe_of_size (by decide)
  | addr | ripemd160 | sha256 | pubKey | sig
    | point | p256Point | p384Point | rabinPubKey | rabinSig =>
      unfold canonicalPushValForType
      exact bytes_minimalSafe_of_size (by simp [ByteArray.size])

private theorem bytes_canonTag_exact {bs : ByteArray} (h : 2 ≤ bs.size) :
    pushValCanonTag? (.bytes bs) = some .exact := by
  unfold pushValCanonTag? checkCanonOp
  have hNeE : bs ≠ ByteArray.empty := fun hE => by
    rw [hE] at h; exact absurd h (by decide)
  have hNe1 : bs.size ≠ 1 := by omega
  simp [hNeE, hNe1]

private theorem canonicalPushValForType_tag_mem (ty : ANFType) :
    ∃ t ∈ allowedTagsForAnfType ty, pushValCanonTag? (canonicalPushValForType ty) = some t := by
  cases ty with
  | bigint =>
      refine ⟨.exact, by simp [allowedTagsForAnfType], ?_⟩
      unfold pushValCanonTag? checkCanonOp canonicalPushValForType; simp
  | array _ =>
      refine ⟨.exact, by simp [allowedTagsForAnfType], ?_⟩
      unfold pushValCanonTag? checkCanonOp canonicalPushValForType; simp
  | bool =>
      refine ⟨.boolAsInt, by simp [allowedTagsForAnfType], ?_⟩
      unfold pushValCanonTag? checkCanonOp canonicalPushValForType; rfl
  | byteString | sigHashPreimage =>
      unfold canonicalPushValForType
      exact ⟨.exact, by simp [allowedTagsForAnfType], bytes_canonTag_exact (by decide)⟩
  | addr | ripemd160 | sha256 | pubKey | sig
    | point | p256Point | p384Point | rabinPubKey | rabinSig =>
      unfold canonicalPushValForType
      exact ⟨.exact, by simp [allowedTagsForAnfType], bytes_canonTag_exact (by simp [ByteArray.size])⟩

private theorem canonicalPushValForType_exactType (ty : ANFType) (t : ValType)
    (h : anfTypeToValType ty = some t) :
    pushValHasExactAnfType (canonicalPushValForType ty) ty := by
  cases ty with
  | bigint | bool => trivial
  | byteString | sigHashPreimage =>
      simp [canonicalPushValForType, pushValHasExactAnfType, ByteArray.size]
  | addr | ripemd160 | sha256 | pubKey | sig
    | point | p256Point | p384Point | rabinPubKey | rabinSig =>
      simp [canonicalPushValForType, pushValHasExactAnfType, ByteArray.size]
  | array _ => simp [anfTypeToValType] at h

theorem canonicalCtorArgs_valid (props : List ANFProperty)
    (hSup : allUnboundReadonlySupported props = true) :
    ReadonlyCtorArgsValid props (canonicalCtorArgs props) := by
  intro i pr hGet hRo
  have hMem : pr ∈ unboundCtorProps props := List.mem_of_getElem? hGet
  unfold allUnboundReadonlySupported at hSup
  have hPr := List.all_eq_true.mp hSup pr hMem
  simp only [hRo, Bool.not_true, Bool.false_or] at hPr
  rw [Option.isSome_iff_exists] at hPr
  obtain ⟨t, ht⟩ := hPr
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · unfold canonicalCtorArgs ctorValTypeAt
    simp only [hGet, ht, Option.getD_some]
    exact canonicalPushValForType_hasType pr.type t ht
  · unfold canonicalCtorArgs; simp only [hGet]; exact canonicalPushValForType_emittable pr.type
  · unfold canonicalCtorArgs; simp only [hGet]; exact canonicalPushValForType_minimalSafe pr.type
  · unfold canonicalCtorArgs; simp only [hGet]; exact canonicalPushValForType_tag_mem pr.type
  · unfold canonicalCtorArgs
    simp only [hGet]
    exact canonicalPushValForType_exactType pr.type t ht

theorem normalizeReadonlyCtorArgs_hasType (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (hValid : ReadonlyCtorArgsValid props ctorArgs) (i : Nat) :
    pushValHasValType (normalizeReadonlyCtorArgs props ctorArgs i) (ctorValTypeAt props i) := by
  unfold normalizeReadonlyCtorArgs ctorValTypeAt
  cases hGet : (unboundCtorProps props)[i]? with
  | none => simp [pushValHasValType]
  | some pr =>
      dsimp only
      cases hRo : pr.readonly with
      | true =>
          simp only [↓reduceIte]
          have hV := (hValid i pr hGet hRo).1
          unfold ctorValTypeAt at hV; simp only [hGet] at hV; exact hV
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          cases hTy : anfTypeToValType pr.type with
          | none =>
              simp only [Option.getD_none]
              cases hPt : pr.type with
              | array _ => simp [canonicalPushValForType, pushValHasValType]
              | _ => rw [hPt] at hTy; simp [anfTypeToValType] at hTy
          | some t =>
              simp only [Option.getD_some]
              exact canonicalPushValForType_hasType pr.type t hTy

theorem normalizeReadonlyCtorArgs_emittable (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (hValid : ReadonlyCtorArgsValid props ctorArgs) (i : Nat) :
    compEmittablePushValExt (normalizeReadonlyCtorArgs props ctorArgs i) = true := by
  unfold normalizeReadonlyCtorArgs
  cases hGet : (unboundCtorProps props)[i]? with
  | none => unfold compEmittablePushValExt; simp
  | some pr =>
      dsimp only
      cases hRo : pr.readonly with
      | true => simp only [↓reduceIte]; exact (hValid i pr hGet hRo).2.1
      | false => simp only [Bool.false_eq_true, ↓reduceIte]; exact canonicalPushValForType_emittable pr.type

theorem normalizeReadonlyCtorArgs_minimalSafe (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (hValid : ReadonlyCtorArgsValid props ctorArgs) (i : Nat) :
    pushValMinimalSafe (normalizeReadonlyCtorArgs props ctorArgs i) = true := by
  unfold normalizeReadonlyCtorArgs
  cases hGet : (unboundCtorProps props)[i]? with
  | none => exact pushValMinimalSafe_nat_lt256 0 (by omega)
  | some pr =>
      dsimp only
      cases hRo : pr.readonly with
      | true => simp only [↓reduceIte]; exact (hValid i pr hGet hRo).2.2.1
      | false => simp only [Bool.false_eq_true, ↓reduceIte]; exact canonicalPushValForType_minimalSafe pr.type

theorem normalizeReadonlyCtorArgs_eq_on_readonly (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (i : Nat) (pr : ANFProperty)
    (hGet : (unboundCtorProps props)[i]? = some pr) (hRo : pr.readonly = true) :
    normalizeReadonlyCtorArgs props ctorArgs i = ctorArgs i := by
  unfold normalizeReadonlyCtorArgs
  simp [hGet, hRo]

/-- Check that every `.placeholder idx _` occurring in `ops` refers to a valid unbound
readonly slot `idx` of `props`. -/
def allPlaceholdersInReadonlySlots (props : List ANFProperty) : List StackOp → Bool
  | [] => true
  | .placeholder idx _ :: rest =>
      (match (unboundCtorProps props)[idx]? with | some pr => pr.readonly | none => false) &&
      allPlaceholdersInReadonlySlots props rest
  | .ifOp thn none :: rest =>
      allPlaceholdersInReadonlySlots props thn && allPlaceholdersInReadonlySlots props rest
  | .ifOp thn (some els) :: rest =>
      allPlaceholdersInReadonlySlots props thn &&
      allPlaceholdersInReadonlySlots props els &&
      allPlaceholdersInReadonlySlots props rest
  | _ :: rest => allPlaceholdersInReadonlySlots props rest
termination_by ops => sizeOf ops

theorem substitutePlaceholdersTree_congr_on_slots (props : List ANFProperty)
    (a1 a2 : Nat → PushVal)
    (hAgree : ∀ i pr, (unboundCtorProps props)[i]? = some pr → pr.readonly = true → a1 i = a2 i) :
    ∀ ops, allPlaceholdersInReadonlySlots props ops = true →
      substitutePlaceholdersTree a1 ops = substitutePlaceholdersTree a2 ops := by
  intro ops
  have hInd : ∀ sz, ∀ ops, sizeOf ops ≤ sz → allPlaceholdersInReadonlySlots props ops = true →
      substitutePlaceholdersTree a1 ops = substitutePlaceholdersTree a2 ops :=
    nat_strong_ind fun sz ih ops hSz hAll => by
      cases ops with
      | nil => rfl
      | cons op rest =>
          have hRestLt : sizeOf rest < sz := by simp at hSz; omega
          cases op with
          | placeholder idx nm =>
              rw [allPlaceholdersInReadonlySlots.eq_2, Bool.and_eq_true] at hAll
              cases hGet : (unboundCtorProps props)[idx]? with
              | none => simp [hGet] at hAll
              | some pr =>
                  simp only [hGet] at hAll
                  rw [substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_2]
                  have h1 : substitutePlaceholdersTreeOp a1 (.placeholder idx nm) = .push (a1 idx) := rfl
                  have h2 : substitutePlaceholdersTreeOp a2 (.placeholder idx nm) = .push (a2 idx) := rfl
                  rw [h1, h2, hAgree idx pr hGet hAll.1,
                      ih (sizeOf rest) hRestLt rest (Nat.le_refl _) hAll.2]
          | ifOp thn els =>
              have hThnLt : sizeOf thn < sz := by simp at hSz; omega
              rw [substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_2]
              cases els with
              | none =>
                  rw [allPlaceholdersInReadonlySlots.eq_3, Bool.and_eq_true] at hAll
                  have h1 : substitutePlaceholdersTreeOp a1 (.ifOp thn none) = .ifOp (substitutePlaceholdersTree a1 thn) none := by
                    unfold substitutePlaceholdersTreeOp; rfl
                  have h2 : substitutePlaceholdersTreeOp a2 (.ifOp thn none) = .ifOp (substitutePlaceholdersTree a2 thn) none := by
                    unfold substitutePlaceholdersTreeOp; rfl
                  rw [h1, h2, ih (sizeOf thn) hThnLt thn (Nat.le_refl _) hAll.1,
                      ih (sizeOf rest) hRestLt rest (Nat.le_refl _) hAll.2]
              | some eb =>
                  have hEbLt : sizeOf eb < sz := by simp at hSz; omega
                  rw [allPlaceholdersInReadonlySlots.eq_4, Bool.and_eq_true, Bool.and_eq_true] at hAll
                  have h1 : substitutePlaceholdersTreeOp a1 (.ifOp thn (some eb)) =
                      .ifOp (substitutePlaceholdersTree a1 thn) (some (substitutePlaceholdersTree a1 eb)) := by
                    unfold substitutePlaceholdersTreeOp; rfl
                  have h2 : substitutePlaceholdersTreeOp a2 (.ifOp thn (some eb)) =
                      .ifOp (substitutePlaceholdersTree a2 thn) (some (substitutePlaceholdersTree a2 eb)) := by
                    unfold substitutePlaceholdersTreeOp; rfl
                  rw [h1, h2, ih (sizeOf thn) hThnLt thn (Nat.le_refl _) hAll.1.1,
                      ih (sizeOf eb) hEbLt eb (Nat.le_refl _) hAll.1.2,
                      ih (sizeOf rest) hRestLt rest (Nat.le_refl _) hAll.2]
          | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
            | opcode _ | pushCodesepIndex | rawBytes _ =>
              unfold allPlaceholdersInReadonlySlots at hAll
              rw [substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_2]
              exact congrArg (_ :: ·) (ih (sizeOf rest) hRestLt rest (Nat.le_refl _) hAll)
  exact hInd (sizeOf ops) ops (Nat.le_refl _)

theorem spliceConstructorSlots_congr_on_slots (props : List ANFProperty)
    (a1 a2 : Nat → PushVal) (ops : List StackOp)
    (hAgree : ∀ i pr, (unboundCtorProps props)[i]? = some pr → pr.readonly = true → a1 i = a2 i)
    (hAll : allPlaceholdersInReadonlySlots props ops = true) :
    spliceConstructorSlots (opsToTemplatePartsTree ops) a1 =
    spliceConstructorSlots (opsToTemplatePartsTree ops) a2 := by
  rw [spliceConstructorSlots_tree_eq_directEmit, spliceConstructorSlots_tree_eq_directEmit,
      substitutePlaceholdersTree_congr_on_slots props a1 a2 hAgree ops hAll]

theorem unboundCtorProps_get_of_mem_nodup (props : List ANFProperty)
    (hDistinct : (props.map (·.name)).Nodup) (pr : ANFProperty)
    (hMem : pr ∈ props) (hInit : pr.initialValue = none) :
    (unboundCtorProps props)[ctorParamIndexOf props pr.name]? = some pr := by
  have hInU : pr ∈ unboundCtorProps props := by
    unfold unboundCtorProps
    exact List.mem_filter.mpr ⟨hMem, by simp [hInit]⟩
  have hNodupU : ((unboundCtorProps props).map (·.name)).Nodup := by
    unfold unboundCtorProps
    have hSub := List.filter_sublist (l := props) (p := (·.initialValue.isNone))
    exact hDistinct.sublist (hSub.map (·.name))
  unfold ctorParamIndexOf
  have hSome : ∃ k, (unboundCtorProps props).findIdx? (·.name = pr.name) = some k := by
    cases hF : (unboundCtorProps props).findIdx? (·.name = pr.name) with
    | some k => exact ⟨k, rfl⟩
    | none =>
        have := List.findIdx?_eq_none_iff.mp hF pr hInU
        simp at this
  rcases hSome with ⟨k, hk⟩
  rw [hk, Option.getD_some]
  have hLt : k < (unboundCtorProps props).length := (List.findIdx?_eq_some_iff_getElem.mp hk).1
  have hEqNm : ((unboundCtorProps props)[k]'hLt).name = pr.name := by
    have := (List.findIdx?_eq_some_iff_getElem.mp hk).2.1
    simpa using this
  have hUniq : ∀ (xs : List ANFProperty), (xs.map (·.name)).Nodup →
      ∀ a ∈ xs, ∀ b ∈ xs, a.name = b.name → a = b := by
    intro xs; induction xs with
    | nil => intro _ _ ha; cases ha
    | cons x rs ih =>
        intro hNd a ha b hb hNm
        simp only [List.map_cons, List.nodup_cons] at hNd
        rcases List.mem_cons.mp ha with rfl | ha' <;>
        rcases List.mem_cons.mp hb with rfl | hb'
        · rfl
        · exact absurd (List.mem_map.mpr ⟨b, hb', hNm.symm⟩) hNd.1
        · exact absurd (List.mem_map.mpr ⟨a, ha', hNm⟩) hNd.1
        · exact ih hNd.2 a ha' b hb' hNm
  have hElemEq : (unboundCtorProps props)[k]'hLt = pr :=
    hUniq (unboundCtorProps props) hNodupU _ (List.getElem_mem hLt) pr hInU hEqNm
  simp [List.getElem?_eq_getElem hLt, hElemEq]

theorem bindReadonlyCtorProps_congr_normalize (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (hDistinct : (props.map (·.name)).Nodup) :
    bindReadonlyCtorProps props (normalizeReadonlyCtorArgs props ctorArgs) =
    bindReadonlyCtorProps props ctorArgs := by
  unfold bindReadonlyCtorProps
  apply List.map_congr_left
  intro pr hMem
  cases hRo : pr.readonly with
  | false => rfl
  | true =>
      cases hInit : pr.initialValue with
      | some _ => rfl
      | none =>
          simp only [Option.isNone_none, Bool.and_true, ↓reduceIte]
          have hIdx := unboundCtorProps_get_of_mem_nodup props hDistinct pr hMem hInit
          rw [normalizeReadonlyCtorArgs_eq_on_readonly props ctorArgs _ pr hIdx hRo]

private theorem list_find?_map_same_name (f : ANFProperty → ANFProperty)
    (hNm : ∀ pr, (f pr).name = pr.name) (n : String) :
    ∀ ps : List ANFProperty, (ps.map f).find? (·.name = n) = (ps.find? (·.name = n)).map f
  | [] => rfl
  | pr :: rest => by
      simp only [List.map_cons, List.find?_cons, hNm pr]
      split
      · rfl
      · exact list_find?_map_same_name f hNm n rest

theorem bindReadonlyCtorProps_find? (props : List ANFProperty) (ctorArgs : Nat → PushVal) (n : String) :
    (bindReadonlyCtorProps props ctorArgs).find? (·.name = n) =
      (props.find? (·.name = n)).map fun pr =>
        if pr.readonly && pr.initialValue.isNone then
          { pr with initialValue := some (pushValToConst (ctorArgs (ctorParamIndexOf props pr.name))) }
        else pr := by
  unfold bindReadonlyCtorProps
  exact list_find?_map_same_name _ (fun pr => by split <;> rfl) n props

/-! ## 2. `Lower.*` Helper Invariance Under Readonly Constructor Binding -/

theorem bindReadonlyCtorProps_map_name (props : List ANFProperty) (ctorArgs : Nat → PushVal) :
    (bindReadonlyCtorProps props ctorArgs).map (·.name) = props.map (·.name) := by
  unfold bindReadonlyCtorProps
  rw [List.map_map]
  apply List.map_congr_left
  intro pr _; simp only [Function.comp_apply]
  split <;> rfl

theorem bindReadonlyCtorProps_filter_mutable (props : List ANFProperty) (ctorArgs : Nat → PushVal) :
    (bindReadonlyCtorProps props ctorArgs).filter (fun p => !p.readonly) =
    props.filter (fun p => !p.readonly) := by
  have hGen : ∀ (f : ANFProperty → ANFProperty),
      (∀ pr, pr.readonly = false → f pr = pr) →
      (∀ pr, pr.readonly = true → (f pr).readonly = true) →
      ∀ ps : List ANFProperty, (ps.map f).filter (fun p => !p.readonly) = ps.filter (fun p => !p.readonly) := by
    intro f hF hT ps
    induction ps with
    | nil => rfl
    | cons pr rest ih =>
        simp only [List.map_cons, List.filter_cons]
        cases hRo : pr.readonly with
        | false =>
            rw [hF pr hRo]
            simp only [hRo, Bool.not_false, ↓reduceIte]
            exact congrArg (pr :: ·) ih
        | true =>
            have hT' := hT pr hRo
            simp only [hT', Bool.not_true, Bool.false_eq_true, ↓reduceIte]
            exact ih
  unfold bindReadonlyCtorProps
  exact hGen _ (fun pr hF => by simp [hF]) (fun pr hT => by cases pr.initialValue.isNone <;> simp [hT]) props

theorem bindReadonlyCtorProps_any_name (props : List ANFProperty) (ctorArgs : Nat → PushVal) (n : String) :
    (bindReadonlyCtorProps props ctorArgs).any (·.name == n) = props.any (·.name == n) := by
  have h : ∀ ps : List ANFProperty, ps.any (·.name == n) = (ps.map (·.name)).any (· == n) := by
    intro ps; induction ps with | nil => rfl | cons x xs ih => simp [ih]
  rw [h, h, bindReadonlyCtorProps_map_name]

theorem bindReadonlyCtorProps_shadowsMutable (props : List ANFProperty) (ctorArgs : Nat → PushVal) (n : String) :
    Lower.shadowsMutableProp (bindReadonlyCtorProps props ctorArgs) n = Lower.shadowsMutableProp props n := by
  unfold Lower.shadowsMutableProp
  have h : ∀ ps : List ANFProperty, ps.any (fun q => !q.readonly && q.name == n) =
      (ps.filter (fun q => !q.readonly)).any (·.name == n) := by
    intro ps; induction ps with
    | nil => rfl
    | cons x xs ih =>
        simp only [List.any_cons, List.filter_cons]
        cases hx : x.readonly with
        | true => simp only [Bool.not_true, Bool.false_and, Bool.false_or, Bool.false_eq_true, ↓reduceIte, ih]
        | false => simp only [Bool.not_false, Bool.true_and, ↓reduceIte, List.any_cons, ih]
  rw [h, h, bindReadonlyCtorProps_filter_mutable]

theorem bindReadonlyCtorProps_shadowRenameMethod (props : List ANFProperty) (ctorArgs : Nat → PushVal) (m : ANFMethod) :
    Lower.shadowRenameMethod (bindReadonlyCtorProps props ctorArgs) m = Lower.shadowRenameMethod props m := by
  have hShParam : ∀ n, Lower.shadowParamSlot (bindReadonlyCtorProps props ctorArgs) n =
      Lower.shadowParamSlot props n := fun n => by
    unfold Lower.shadowParamSlot; rw [bindReadonlyCtorProps_shadowsMutable]
  have hRen : ∀ sz, ∀ v : ANFValue, sizeOf v ≤ sz → ∀ pns,
      Lower.renameShadowParamsValue (bindReadonlyCtorProps props ctorArgs) pns v =
      Lower.renameShadowParamsValue props pns v := by
    refine nat_strong_ind fun sz ih v hSz pns => ?_
    have hBs : ∀ bs : List ANFBinding, sizeOf bs < sz →
        Lower.renameShadowParamsBindings (bindReadonlyCtorProps props ctorArgs) pns bs =
        Lower.renameShadowParamsBindings props pns bs := by
      intro bs; induction bs with
      | nil => intro _; rfl
      | cons b rs ihB =>
          intro hBLt; rcases b with ⟨nm, bv, src⟩
          simp only [Lower.renameShadowParamsBindings]
          rw [ih (sizeOf bv) (by simp at hBLt; omega) bv (Nat.le_refl _) pns,
              ihB (by simp at hBLt; omega)]
    cases v with
    | loadParam n => simp only [Lower.renameShadowParamsValue, hShParam]
    | ifVal c t e rs =>
        simp only [Lower.renameShadowParamsValue]
        rw [hBs t (by simp at hSz; omega), hBs e (by simp at hSz; omega)]
    | loop cnt body iv st step =>
        simp only [Lower.renameShadowParamsValue]
        rw [hBs body (by simp at hSz; omega)]
    | _ => rfl
  have hRenBs : ∀ pns bs,
      Lower.renameShadowParamsBindings (bindReadonlyCtorProps props ctorArgs) pns bs =
      Lower.renameShadowParamsBindings props pns bs := by
    intro pns bs; induction bs with
    | nil => rfl
    | cons b rs ih =>
        rcases b with ⟨nm, bv, src⟩
        simp only [Lower.renameShadowParamsBindings, hRen (sizeOf bv) bv (Nat.le_refl _) pns, ih]
  unfold Lower.shadowRenameMethod
  simp only [bindReadonlyCtorProps_shadowsMutable, hShParam, hRenBs]

theorem bindReadonlyCtorProps_mutableProperties (props : List ANFProperty) (ctorArgs : Nat → PushVal) :
    Lower.mutableProperties (bindReadonlyCtorProps props ctorArgs) = Lower.mutableProperties props :=
  bindReadonlyCtorProps_filter_mutable props ctorArgs

theorem bindReadonlyCtorProps_hasStateSection (props : List ANFProperty) (ctorArgs : Nat → PushVal) :
    Lower.hasStateSection (bindReadonlyCtorProps props ctorArgs) = Lower.hasStateSection props := by
  unfold Lower.hasStateSection
  rw [bindReadonlyCtorProps_mutableProperties]

theorem bindReadonlyCtorProps_fixedStateSectionLength (props : List ANFProperty) (ctorArgs : Nat → PushVal) :
    Lower.fixedStateSectionLength? (bindReadonlyCtorProps props ctorArgs) = Lower.fixedStateSectionLength? props := by
  unfold Lower.fixedStateSectionLength?
  rw [bindReadonlyCtorProps_mutableProperties]

theorem bindReadonlyCtorProps_emitCodePartAuth (sm : StackMap) (props : List ANFProperty) (ctorArgs : Nat → PushVal) :
    Lower.emitCodePartAuthentication sm (bindReadonlyCtorProps props ctorArgs) =
    Lower.emitCodePartAuthentication sm props := by
  unfold Lower.emitCodePartAuthentication
  rw [bindReadonlyCtorProps_hasStateSection, bindReadonlyCtorProps_fixedStateSectionLength]

theorem bindReadonlyCtorProps_lowerCheckPreimage (sm : StackMap) (bn pre : String) (idx : Nat)
    (lu : List (String × Nat)) (prot : List String) (sl : Bool) (props : List ANFProperty)
    (ctorArgs : Nat → PushVal) (flag : Option Nat) (bv : BindingVariant) :
    Lower.lowerCheckPreimageOpsLive sm bn pre idx lu prot sl (bindReadonlyCtorProps props ctorArgs) flag bv =
    Lower.lowerCheckPreimageOpsLive sm bn pre idx lu prot sl props flag bv := by
  unfold Lower.lowerCheckPreimageOpsLive
  simp only [bindReadonlyCtorProps_emitCodePartAuth]

theorem bindReadonlyCtorProps_lowerGetStateScript (sm : StackMap) (bn : String)
    (props : List ANFProperty) (ctorArgs : Nat → PushVal) (idx : Nat)
    (lu : List (String × Nat)) (prot : List String) :
    Lower.lowerGetStateScriptOpsLive sm bn (bindReadonlyCtorProps props ctorArgs) idx lu prot =
    Lower.lowerGetStateScriptOpsLive sm bn props idx lu prot := by
  unfold Lower.lowerGetStateScriptOpsLive
  rw [bindReadonlyCtorProps_filter_mutable]

theorem bindReadonlyCtorProps_lowerDeserializeState (sm : StackMap) (pre : String)
    (props : List ANFProperty) (ctorArgs : Nat → PushVal) (idx : Nat)
    (lu : List (String × Nat)) (prot : List String) :
    Lower.lowerDeserializeStateOpsLive sm pre (bindReadonlyCtorProps props ctorArgs) idx lu prot =
    Lower.lowerDeserializeStateOpsLive sm pre props idx lu prot := by
  unfold Lower.lowerDeserializeStateOpsLive
  rw [bindReadonlyCtorProps_filter_mutable]

theorem bindReadonlyCtorProps_lowerAddOutput (sm : StackMap) (bn sat : String) (vs : List String)
    (props : List ANFProperty) (ctorArgs : Nat → PushVal) (idx : Nat)
    (lu : List (String × Nat)) (prot : List String) :
    Lower.lowerAddOutputOpsLive sm bn sat vs (bindReadonlyCtorProps props ctorArgs) idx lu prot =
    Lower.lowerAddOutputOpsLive sm bn sat vs props idx lu prot := by
  unfold Lower.lowerAddOutputOpsLive
  simp only [bindReadonlyCtorProps_filter_mutable, bindReadonlyCtorProps_hasStateSection]

theorem bindReadonlyCtorProps_mutablePropNames (props : List ANFProperty) (ctorArgs : Nat → PushVal) :
    Lower.mutablePropNames (bindReadonlyCtorProps props ctorArgs) = Lower.mutablePropNames props := by
  unfold Lower.mutablePropNames
  rw [bindReadonlyCtorProps_filter_mutable]

theorem bindReadonlyCtorProps_varLenPropNames (props : List ANFProperty) (ctorArgs : Nat → PushVal) :
    Lower.varLenPropNames (bindReadonlyCtorProps props ctorArgs) = Lower.varLenPropNames props := by
  unfold Lower.varLenPropNames
  rw [bindReadonlyCtorProps_filter_mutable]

theorem bindReadonlyCtorProps_programNeedsScriptLevelCS (progMethods : List ANFMethod)
    (props : List ANFProperty) (ctorArgs : Nat → PushVal) (m : ANFMethod) :
    Lower.programNeedsScriptLevelCodeSeparator progMethods (bindReadonlyCtorProps props ctorArgs) m =
    Lower.programNeedsScriptLevelCodeSeparator progMethods props m := by
  unfold Lower.programNeedsScriptLevelCodeSeparator Lower.methodNeedsCodePart
  simp only [bindReadonlyCtorProps_varLenPropNames]

theorem bindReadonlyCtorProps_helperOuterReads (progMethods : List ANFMethod)
    (props : List ANFProperty) (ctorArgs : Nat → PushVal) (m : ANFMethod) :
    Lower.helperOuterReads progMethods (bindReadonlyCtorProps props ctorArgs) m =
    Lower.helperOuterReads progMethods props m := by
  unfold Lower.helperOuterReads
  rw [bindReadonlyCtorProps_map_name]

theorem bindReadonlyCtorProps_hideCallerSlots (progMethods : List ANFMethod)
    (props : List ANFProperty) (ctorArgs : Nat → PushVal) (m : ANFMethod) (n : Nat) (sm : StackMap) :
    Lower.hideCallerSlots progMethods (bindReadonlyCtorProps props ctorArgs) m n sm =
    Lower.hideCallerSlots progMethods props m n sm := by
  unfold Lower.hideCallerSlots
  rw [bindReadonlyCtorProps_helperOuterReads, bindReadonlyCtorProps_map_name]

theorem bindReadonlyCtorProps_collectHelperReads (progMethods : List ANFMethod)
    (props : List ANFProperty) (ctorArgs : Nat → PushVal) :
    (∀ v, Lower.collectHelperReadsInVal progMethods (bindReadonlyCtorProps props ctorArgs) v =
          Lower.collectHelperReadsInVal progMethods props v) ∧
    (∀ bs, Lower.collectHelperReadsInBindings progMethods (bindReadonlyCtorProps props ctorArgs) bs =
           Lower.collectHelperReadsInBindings progMethods props bs) := by
  have hVal : ∀ sz, ∀ v : ANFValue, sizeOf v ≤ sz →
      Lower.collectHelperReadsInVal progMethods (bindReadonlyCtorProps props ctorArgs) v =
      Lower.collectHelperReadsInVal progMethods props v := by
    refine nat_strong_ind fun sz ih v hSz => ?_
    have hBs : ∀ bs : List ANFBinding, sizeOf bs < sz →
        Lower.collectHelperReadsInBindings progMethods (bindReadonlyCtorProps props ctorArgs) bs =
        Lower.collectHelperReadsInBindings progMethods props bs := by
      intro bs; induction bs with
      | nil => intro _; rfl
      | cons b rs ihB =>
          intro hBLt; rcases b with ⟨nm, bv, src⟩
          simp only [Lower.collectHelperReadsInBindings]
          rw [ih (sizeOf bv) (by simp at hBLt; omega) bv (Nat.le_refl _),
              ihB (by simp at hBLt; omega)]
    cases v with
    | methodCall _ cn _ =>
        simp only [Lower.collectHelperReadsInVal]
        cases hL : Lower.lookupMethod progMethods cn with
        | none => rfl
        | some m =>
            simp only [bindReadonlyCtorProps_helperOuterReads]
    | ifVal _ thn els _ =>
        simp only [Lower.collectHelperReadsInVal]
        rw [hBs thn (by simp at hSz; omega), hBs els (by simp at hSz; omega)]
    | loop _ body _ _ _ =>
        simp only [Lower.collectHelperReadsInVal]
        exact hBs body (by simp at hSz; omega)
    | _ => rfl
  refine ⟨fun v => hVal (sizeOf v) v (Nat.le_refl _), ?_⟩
  intro bs; induction bs with
  | nil => rfl
  | cons b rs ih =>
      rcases b with ⟨nm, bv, src⟩
      simp only [Lower.collectHelperReadsInBindings, hVal (sizeOf bv) bv (Nat.le_refl _), ih]

theorem bindReadonlyCtorProps_extendLastUses (progMethods : List ANFMethod)
    (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (bs : List ANFBinding) (lu : List (String × Nat)) :
    Lower.extendLastUsesForHelpers progMethods (bindReadonlyCtorProps props ctorArgs) bs lu =
    Lower.extendLastUsesForHelpers progMethods props bs lu := by
  unfold Lower.extendLastUsesForHelpers
  have hGo : ∀ idx l bs',
      Lower.extendLastUsesForHelpers.go progMethods (bindReadonlyCtorProps props ctorArgs) idx l bs' =
      Lower.extendLastUsesForHelpers.go progMethods props idx l bs' := by
    intro idx l bs'
    induction bs' generalizing idx l with
    | nil => rfl
    | cons b rs ih =>
        rcases b with ⟨nm, bv, src⟩
        simp only [Lower.extendLastUsesForHelpers.go,
          (bindReadonlyCtorProps_collectHelperReads progMethods props ctorArgs).1 bv]
        exact ih _ _
  exact hGo 0 lu bs

theorem bindReadonlyCtorProps_bodyHelperOuterRefs (progMethods : List ANFMethod)
    (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (body : List ANFBinding) (iv : String) :
    Lower.bodyHelperOuterRefs progMethods (bindReadonlyCtorProps props ctorArgs) body iv =
    Lower.bodyHelperOuterRefs progMethods props body iv := by
  unfold Lower.bodyHelperOuterRefs
  rw [(bindReadonlyCtorProps_collectHelperReads progMethods props ctorArgs).2 body]

theorem bindReadonlyCtorProps_hasStaleFallbackAdopt (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (bn : String) (prot : List String) (smP smT smE : StackMap) :
    Lower.hasStaleFallbackAdopt (bindReadonlyCtorProps props ctorArgs) bn prot smP smT smE =
    Lower.hasStaleFallbackAdopt props bn prot smP smT smE := by
  unfold Lower.hasStaleFallbackAdopt
  simp only [bindReadonlyCtorProps_any_name]

theorem bindReadonlyCtorProps_stateReads (progMethods : List ANFMethod)
    (props : List ANFProperty) (ctorArgs : Nat → PushVal) :
    ∀ fuel bs,
      Lower.stateReadsInBindings progMethods (bindReadonlyCtorProps props ctorArgs) fuel bs =
      Lower.stateReadsInBindings progMethods props fuel bs := by
  intro fuel
  induction fuel with
  | zero =>
      have hBs0 : ∀ sz, ∀ bs : List ANFBinding, sizeOf bs ≤ sz →
          Lower.stateReadsInBindings progMethods (bindReadonlyCtorProps props ctorArgs) 0 bs =
          Lower.stateReadsInBindings progMethods props 0 bs :=
        nat_strong_ind fun sz ih bs hSz => by
          cases bs with
          | nil => simp [Lower.stateReadsInBindings]
          | cons b rs =>
              rcases b with ⟨nm, bv, src⟩
              cases bv with
              | ifVal _ thn els _ =>
                  simp only [Lower.stateReadsInBindings,
                    ih (sizeOf rs) (by simp at hSz; omega) rs (Nat.le_refl _),
                    ih (sizeOf thn) (by simp at hSz; omega) thn (Nat.le_refl _),
                    ih (sizeOf els) (by simp at hSz; omega) els (Nat.le_refl _)]
              | loop _ body _ _ _ =>
                  simp only [Lower.stateReadsInBindings,
                    ih (sizeOf rs) (by simp at hSz; omega) rs (Nat.le_refl _),
                    ih (sizeOf body) (by simp at hSz; omega) body (Nat.le_refl _)]
              | _ =>
                  simp only [Lower.stateReadsInBindings, bindReadonlyCtorProps_mutablePropNames,
                    ih (sizeOf rs) (by simp at hSz; omega) rs (Nat.le_refl _)]
      exact fun bs => hBs0 (sizeOf bs) bs (Nat.le_refl _)
  | succ k ihK =>
      have hBsS : ∀ sz, ∀ bs : List ANFBinding, sizeOf bs ≤ sz →
          Lower.stateReadsInBindings progMethods (bindReadonlyCtorProps props ctorArgs) (k + 1) bs =
          Lower.stateReadsInBindings progMethods props (k + 1) bs :=
        nat_strong_ind fun sz ih bs hSz => by
          cases bs with
          | nil => simp [Lower.stateReadsInBindings]
          | cons b rs =>
              rcases b with ⟨nm, bv, src⟩
              cases bv with
              | ifVal _ thn els _ =>
                  simp only [Lower.stateReadsInBindings,
                    ih (sizeOf rs) (by simp at hSz; omega) rs (Nat.le_refl _),
                    ih (sizeOf thn) (by simp at hSz; omega) thn (Nat.le_refl _),
                    ih (sizeOf els) (by simp at hSz; omega) els (Nat.le_refl _)]
              | loop _ body _ _ _ =>
                  simp only [Lower.stateReadsInBindings,
                    ih (sizeOf rs) (by simp at hSz; omega) rs (Nat.le_refl _),
                    ih (sizeOf body) (by simp at hSz; omega) body (Nat.le_refl _)]
              | methodCall _ mn _ =>
                  simp only [Lower.stateReadsInBindings,
                    ih (sizeOf rs) (by simp at hSz; omega) rs (Nat.le_refl _)]
                  cases hL : Lower.lookupMethod progMethods mn with
                  | none => simp
                  | some tgt =>
                      simp only [ihK tgt.body]
              | _ =>
                  simp only [Lower.stateReadsInBindings, bindReadonlyCtorProps_mutablePropNames,
                    ih (sizeOf rs) (by simp at hSz; omega) rs (Nat.le_refl _)]
      exact fun bs => hBsS (sizeOf bs) bs (Nat.le_refl _)

/-! ## 3. Universal Lowering-Substitution Theorem (`lowerMethod_bindReadonlyCtor_eq_subst`) -/

private theorem substTree_length (args : Nat → PushVal) :
    ∀ ops, (substitutePlaceholdersTree args ops).length = ops.length
  | [] => rfl
  | _ :: r => by simp [substitutePlaceholdersTree, substTree_length args r]

private theorem substTree_isEmpty (args : Nat → PushVal) (ops : List StackOp) :
    (substitutePlaceholdersTree args ops).isEmpty = ops.isEmpty := by
  cases ops <;> rfl

private theorem substTree_ifOp_none (args : Nat → PushVal) (thn : List StackOp) :
    substitutePlaceholdersTreeOp args (.ifOp thn none) =
      .ifOp (substitutePlaceholdersTree args thn) none := by
  unfold substitutePlaceholdersTreeOp; rfl

private theorem substTree_ifOp_some (args : Nat → PushVal) (thn els : List StackOp) :
    substitutePlaceholdersTreeOp args (.ifOp thn (some els)) =
      .ifOp (substitutePlaceholdersTree args thn) (some (substitutePlaceholdersTree args els)) := by
  unfold substitutePlaceholdersTreeOp; rfl

private theorem substTree_getLast?_verify (args : Nat → PushVal) :
    ∀ ops : List StackOp,
      (match (substitutePlaceholdersTree args ops).getLast? with
       | some (.opcode "OP_VERIFY") => true | _ => false) =
      (match ops.getLast? with
       | some (.opcode "OP_VERIFY") => true | _ => false)
  | [] => rfl
  | [op] => by
      simp only [substitutePlaceholdersTree, List.getLast?_singleton]
      cases op with
      | placeholder _ _ => rfl
      | ifOp thn els =>
          cases els with
          | none => rw [substTree_ifOp_none]
          | some e => rw [substTree_ifOp_some]
      | opcode _ => rfl
      | _ => rfl
  | op :: op2 :: rest => by
      simp only [substitutePlaceholdersTree, List.getLast?_cons_cons]
      exact substTree_getLast?_verify args (op2 :: rest)

private theorem substTree_dropLast (args : Nat → PushVal) :
    ∀ ops : List StackOp,
      (substitutePlaceholdersTree args ops).dropLast =
      substitutePlaceholdersTree args ops.dropLast
  | [] => rfl
  | [_] => rfl
  | op :: op2 :: rest => by
      simp only [substitutePlaceholdersTree, List.dropLast]
      exact congrArg (substitutePlaceholdersTreeOp args op :: ·) (substTree_dropLast args (op2 :: rest))

private theorem substTree_replicate_nip (args : Nat → PushVal) (k : Nat) :
    substitutePlaceholdersTree args (List.replicate k StackOp.nip) = List.replicate k StackOp.nip := by
  induction k with
  | zero => rfl
  | succ k ih =>
      simp only [List.replicate_succ, substitutePlaceholdersTree, substitutePlaceholdersTreeOp, ih]

/-- Pure stack-reconciliation helpers in `Stack/Lower.lean` never emit `.placeholder`. -/
private theorem bringToTop_noPH (sm : StackMap) (n : String) (c : Bool) :
    hasPlaceholderOps (Lower.bringToTop sm n c).1 = false := by
  unfold Lower.bringToTop
  cases sm.depth? n with
  | none => rfl
  | some d =>
      cases d with
      | zero => cases c <;> rfl
      | succ d1 =>
          cases d1 with
          | zero =>
              cases c with
              | false => rfl
              | true => cases sm with | nil => rfl | cons _ r => cases r <;> rfl
          | succ d2 =>
              cases d2 <;> cases c <;> rfl

private theorem loadRefLive_noPH (sm : StackMap) (n : String) (idx : Nat)
    (lu : List (String × Nat)) (prot : List String) :
    hasPlaceholderOps (Lower.loadRefLive sm n idx lu prot).1 = false := by
  unfold Lower.loadRefLive
  exact bringToTop_noPH sm n _

private theorem loadRefOperand_noPH (sm : StackMap) (n : String) (allOps : List String)
    (idx : Nat) (lu : List (String × Nat)) (prot : List String) :
    hasPlaceholderOps (Lower.loadRefOperand sm n allOps idx lu prot).1 = false := by
  unfold Lower.loadRefOperand
  exact bringToTop_noPH sm n _

private theorem normalizeRaw_noPH (rs : List String) (n : String) (ops : List StackOp)
    (h : hasPlaceholderOps ops = false) :
    hasPlaceholderOps (Lower.normalizeRaw rs n ops) = false := by
  unfold Lower.normalizeRaw
  exact h

private theorem loadAndBindArgsLive_noPH (idx : Nat) (lu : List (String × Nat))
    (prot allArgs : List String) :
    ∀ sm args pns, hasPlaceholderOps (Lower.loadAndBindArgsLive idx lu prot allArgs sm args pns).1 = false
  | _, [], _ => rfl
  | _, _ :: _, [] => rfl
  | sm, a :: as, pn :: pns => by
      unfold Lower.loadAndBindArgsLive
      dsimp only
      rw [hasPlaceholderOps_append, loadRefOperand_noPH, Bool.false_or]
      exact loadAndBindArgsLive_noPH idx lu prot allArgs _ as pns

private theorem reconcileRoll_noPH (d : Nat) :
    hasPlaceholderOps (Lower.reconcileRoll d) = false := by
  unfold Lower.reconcileRoll
  cases d with | zero => rfl | succ d1 => cases d1 with | zero => rfl | succ d2 => cases d2 <;> rfl

private theorem dropSlotAtDepth_noPH (sm : StackMap) (d : Nat) :
    hasPlaceholderOps (Lower.dropSlotAtDepth sm d).1 = false := by
  unfold Lower.dropSlotAtDepth
  dsimp only
  split
  · rfl
  · split
    · rfl
    · split <;> rfl

private theorem removeConsumedAtDepthsGo_noPH :
    ∀ (ds : List Nat) (sm : StackMap),
      hasPlaceholderOps (Lower.removeConsumedAtDepths.go sm ds).1 = false
  | [], _ => rfl
  | d :: ds, sm => by
      unfold Lower.removeConsumedAtDepths.go
      dsimp only
      have hStep : hasPlaceholderOps (if d = 0 then [StackOp.drop] else if d = 1 then [StackOp.nip]
          else if d = 2 then [.opcode "OP_ROT", .drop] else [.push (.bigint (Int.ofNat d)), .opcode "OP_ROLL", .drop]) = false := by
        split; · rfl
        · split; · rfl
          · split <;> rfl
      rw [hasPlaceholderOps_append, hStep, Bool.false_or]
      exact removeConsumedAtDepthsGo_noPH ds _

private theorem drainBranchPrivateResidue_noPH (pre : List String) (sm : StackMap) :
    hasPlaceholderOps (Lower.drainBranchPrivateResidue pre sm).1 = false :=
  removeConsumedAtDepthsGo_noPH _ sm

private theorem padArm_noPH (b1 b2 : Bool) :
    ∀ k sm, hasPlaceholderOps (Lower.padArm b1 b2 k sm).1 = false
  | 0, _ => rfl
  | k + 1, sm => by
      unfold Lower.padArm
      dsimp only
      simp only [hasPlaceholderOps, hasPlaceholderOp, Bool.false_or, hasPlaceholderOps_append]
      split
      · simp only [hasPlaceholderOps, Bool.false_or]
        exact padArm_noPH b1 b2 k _
      · split
        · simp only [hasPlaceholderOps, hasPlaceholderOp, Bool.false_or]
          exact padArm_noPH b1 b2 k _
        · simp only [hasPlaceholderOps, Bool.false_or]
          exact padArm_noPH b1 b2 k _

private theorem trimArmToDepth_noPH (k target : Nat) :
    ∀ fuel sm, hasPlaceholderOps (Lower.trimArmToDepth k target fuel sm).1 = false
  | 0, _ => rfl
  | fuel + 1, sm => by
      unfold Lower.trimArmToDepth
      dsimp only
      split
      · rw [hasPlaceholderOps_append, dropSlotAtDepth_noPH, Bool.false_or]
        exact trimArmToDepth_noPH k target fuel _
      · rfl

private theorem applyAlignDepths_noPH :
    ∀ (ds : List Nat) (sm : StackMap),
      hasPlaceholderOps (Lower.applyAlignDepths ds sm).1 = false
  | [], _ => rfl
  | d :: ds, sm => by
      unfold Lower.applyAlignDepths
      dsimp only
      rw [hasPlaceholderOps_append, reconcileRoll_noPH, Bool.false_or]
      exact applyAlignDepths_noPH ds _

private theorem reconcileAndAlignArm_noPH (parent : StackMap) (order : List String)
    (arm : StackMap) (drops : List String) :
    hasPlaceholderOps (Lower.reconcileAndAlignArm parent order arm drops).1 = false := by
  unfold Lower.reconcileAndAlignArm Lower.removeConsumedAtDepths Lower.alignInheritedLayout
  dsimp only
  rw [hasPlaceholderOps_append, removeConsumedAtDepthsGo_noPH, applyAlignDepths_noPH]
  rfl

private theorem restoreRollsGo_noPH (target : List Nat) :
    ∀ (is : List Nat) (st : List Nat × List StackOp × StackMap),
      hasPlaceholderOps st.2.1 = false →
      hasPlaceholderOps (Lower.restoreRollsGo target is st).2.1 = false
  | [], _, h => h
  | i :: is, (ord, ops, sm), h => by
      unfold Lower.restoreRollsGo
      apply restoreRollsGo_noPH target is
      dsimp only
      split
      · exact h
      · split
        · exact h
        · exact h
        · simp [hasPlaceholderOps_append, h, hasPlaceholderOps, hasPlaceholderOp]

private theorem restoreInheritedLayout_noPH (pMap : StackMap) (sh : List String) (arm : StackMap) :
    hasPlaceholderOps (Lower.restoreInheritedLayout pMap sh arm).1 = false := by
  unfold Lower.restoreInheritedLayout
  dsimp only
  split
  · rfl
  · split
    · rfl
    · split
      · rfl
      · split
        · rfl
        · exact restoreRollsGo_noPH _ _ _ rfl

private theorem sinkResultBlock_noPH (n sinkBelow : Nat) (sm : StackMap) :
    hasPlaceholderOps (Lower.sinkResultBlock n sinkBelow sm).1 = false := by
  unfold Lower.sinkResultBlock
  split
  · rfl
  · have hFold : ∀ (xs : List Nat) (acc : List StackOp × StackMap),
        hasPlaceholderOps acc.1 = false →
        hasPlaceholderOps (xs.foldl (fun (a : List StackOp × StackMap) _ =>
          (a.1 ++ Lower.reconcileRoll (n + sinkBelow - 1), a.2.liftFromDepth (n + sinkBelow - 1))) acc).1 = false := by
      intro xs; induction xs with
      | nil => intro acc h; exact h
      | cons _ rest ih =>
          intro acc h; apply ih
          simp only [hasPlaceholderOps_append, h, reconcileRoll_noPH, Bool.false_or]
    exact hFold _ ([], sm) rfl

private theorem adoptDeclaredResults_noPH (sm : StackMap) (results : List String) :
    hasPlaceholderOps (Lower.adoptDeclaredResults sm results).1 = false := by
  unfold Lower.adoptDeclaredResults
  dsimp only
  have hFold : ∀ (xs : List String) (acc : List StackOp × StackMap × Nat),
      hasPlaceholderOps acc.1 = false →
      hasPlaceholderOps (xs.foldl (fun x name =>
        match x with
        | (ops, m, sink) =>
          match m.findFrom? results.length name with
          | some d =>
              (ops ++ Lower.reconcileRoll d ++ [.drop],
               m.removeAtDepth d,
               if d - results.length < sink then sink - 1 else d - results.length)
          | none => (ops, m, sink)) acc).1 = false := by
    intro xs; induction xs with
    | nil => intro acc h; exact h
    | cons nm rest ih =>
        intro acc h; apply ih
        rcases acc with ⟨ops, m, sink⟩
        dsimp only at h ⊢
        split
        · simp only [hasPlaceholderOps_append, h, reconcileRoll_noPH, hasPlaceholderOps, hasPlaceholderOp, Bool.false_or]
        · exact h
  rw [hasPlaceholderOps_append]
  refine Bool.or_eq_false_iff.mpr ⟨hFold results.reverse ([], results.foldl StackMap.push sm, 0) rfl, ?_⟩
  split
  · rfl
  · exact sinkResultBlock_noPH _ _ _

private theorem ifWithoutElseCopyPad_noPH (smThn : StackMap) :
    ∀ k smEls, hasPlaceholderOps (Lower.ifWithoutElseCopyPad smThn k smEls).1 = false
  | 0, _ => rfl
  | k + 1, smEls => by
      unfold Lower.ifWithoutElseCopyPad
      dsimp only
      rw [hasPlaceholderOps_append]
      split
      · split
        · simp only [hasPlaceholderOps, hasPlaceholderOp, Bool.false_or]; exact ifWithoutElseCopyPad_noPH smThn k _
        · simp only [hasPlaceholderOps, hasPlaceholderOp, Bool.false_or]; exact ifWithoutElseCopyPad_noPH smThn k _
        · simp only [hasPlaceholderOps, hasPlaceholderOp, Bool.false_or]; exact ifWithoutElseCopyPad_noPH smThn k _
        · simp only [hasPlaceholderOps, hasPlaceholderOp, Bool.false_or]; exact ifWithoutElseCopyPad_noPH smThn k _
      · simp only [hasPlaceholderOps, hasPlaceholderOp, Bool.false_or]; exact ifWithoutElseCopyPad_noPH smThn k _

private theorem iterVarCleanup_noPH (sm : StackMap) (iv : String) (inH : Bool) (sh : Nat) :
    hasPlaceholderOps (Lower.iterVarCleanup sm iv inH sh).1 = false := by
  unfold Lower.iterVarCleanup
  dsimp only
  by_cases hOwn : (if inH = true then decide (sm.countName iv > sh) else (sm.depth? iv).isSome) = true
  · simp only [hOwn, ↓reduceIte]
    cases sm.depth? iv with
    | none => rfl
    | some d => exact dropSlotAtDepth_noPH sm d
  · rw [if_neg hOwn]; rfl

private theorem dropRebindPredecessorsGo_noPH (nm : String) (held : Nat) :
    ∀ fuel s, hasPlaceholderOps (Lower.dropRebindPredecessorsGo nm held fuel s).1 = false
  | 0, _ => rfl
  | fuel + 1, s => by
      unfold Lower.dropRebindPredecessorsGo
      split
      · rfl
      · split
        · split
          · split
            · dsimp only
              rw [hasPlaceholderOps_append, dropSlotAtDepth_noPH, Bool.false_or]
              exact dropRebindPredecessorsGo_noPH nm held fuel _
            · rfl
          · rfl
        · rfl

private theorem dropRebindPredecessors_noPH (dA : Option Lower.DeclaredArm) (nm : String) (sm : StackMap) :
    hasPlaceholderOps (Lower.dropRebindPredecessors dA nm sm).1 = false := by
  unfold Lower.dropRebindPredecessors
  cases dA with
  | none => rfl
  | some da =>
      dsimp only
      split
      · rfl
      · split
        · rfl
        · split
          · split
            · exact dropRebindPredecessorsGo_noPH nm (da.parentSm.countName nm) _ _
            · rfl
          · rfl

/-- Decidable check ensuring `Lower.lowerValueP` / `lowerBindingsP` / `lowerTerminalBindingsP`
only emits `.placeholder` on unbound readonly `.loadProp`s (avoids unfolding crypto codegen!). -/
def checkNoForeignPHVal (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget currentIndex : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bindingName : String) (v : ANFValue)
    (rawSlots : List String := []) (insideBranch : Bool := false)
    (arrayElems : List (String × List String) := [])
    (stateProtected : List String := []) (inInlinedHelper : Bool := false)
    (declaredArm : Option Lower.DeclaredArm := none) : Bool :=
  match v with
  | .loadProp n =>
      match sm.depth? n with
      | some _ => !hasPlaceholderOps (Lower.lowerValueP progMethods props budget currentIndex
                    lastUses outerProtected localBindings constInts sm bindingName (.loadProp n)
                    rawSlots insideBranch arrayElems stateProtected inInlinedHelper declaredArm).1
      | none =>
          match props.find? (·.name = n) with
          | none => false
          | some prop =>
              match prop.initialValue with
              | some _ => true
              | none => prop.readonly
  | .methodCall obj method args =>
      match budget with
      | 0 => true
      | budget' + 1 =>
          match Lower.lookupMethod progMethods method with
          | none => true
          | some m =>
              if m.isPublic || args.length > m.params.length then true
              else
                let smPostObj : StackMap :=
                  match sm.depth? obj with
                  | some _ => (Lower.bringToTop sm obj true).2.popN 1
                  | none   => sm
                let paramNames := m.params.map (·.name)
                let placeholderNames := paramNames.map (· ++ "#@arg")
                let (_, smArgsPlaceholder) :=
                  Lower.loadAndBindArgsLive currentIndex lastUses outerProtected args smPostObj args placeholderNames
                let smArgs := Lower.renameTopPrefix (paramNames.take args.length).reverse smArgsPlaceholder
                let (smHidden, _, _) := Lower.hideCallerSlots progMethods props m args.length smArgs
                let helperReads := Lower.helperOuterReads progMethods props m
                let helperProt := helperReads.filter fun n =>
                  match Lower.lastUsesLookup lastUses n with
                  | some lu => lu > currentIndex && (smHidden.depth? n).isSome
                  | none    => false
                let bodyOuterProt :=
                  if helperProt.isEmpty then outerProtected else outerProtected ++ helperProt
                let innerLocal := m.body.map (·.name)
                let bodyLastUses := Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body)
                let bodyConstInts := constInts ++ Lower.collectConstInts m.body
                let bodyRawSlots := rawSlots ++ Lower.collectRawSlots m.body
                let bodyArrayElems := arrayElems ++ Lower.arrayElemsOf m.body
                let bodyStateProt := if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else []
                checkNoForeignPHBindings progMethods props budget' 0 bodyLastUses bodyOuterProt
                  innerLocal bodyConstInts smHidden m.body bodyRawSlots insideBranch bodyArrayElems
                  bodyStateProt true none false
  | .ifVal cond thn els results =>
      let (_, sm1) := Lower.loadRefLive sm cond currentIndex lastUses outerProtected
      let smBranch := sm1.popN 1
      let innerProt :=
        match results with
        | [] => Lower.computeBranchProtected smBranch lastUses currentIndex outerProtected
        | _ :: _ =>
            Lower.computeBranchProtected smBranch lastUses currentIndex outerProtected
              ++ results.filter (fun n => (smBranch.depth? n).isSome)
      let thnLastUses := Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn)
      let elsLastUses := Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els)
      let thnLocal := thn.map (·.name)
      let elsLocal := els.map (·.name)
      let enclosingResults : Option (List String) :=
        match results with
        | _ :: _ => some results
        | []     => declaredArm.map (·.results)
      let armDeclared : Option Lower.DeclaredArm :=
        if inInlinedHelper then none
        else
          match enclosingResults with
          | none => none
          | some res => some { parentSm := smBranch, results := res }
      checkNoForeignPHBindings progMethods props budget 0 thnLastUses innerProt thnLocal constInts
        smBranch thn rawSlots true arrayElems stateProtected inInlinedHelper armDeclared false &&
      checkNoForeignPHBindings progMethods props budget 0 elsLastUses innerProt elsLocal constInts
        smBranch els rawSlots true arrayElems stateProtected inInlinedHelper armDeclared false
  | .loop count body iterVar start step =>
      let baseOuterRefs := Lower.bodyOuterRefs body iterVar
      let helperOuterRefs := Lower.bodyHelperOuterRefs progMethods props body iterVar
      let outerRefs :=
        match helperOuterRefs with
        | [] => baseOuterRefs
        | _ :: _ => baseOuterRefs ++ helperOuterRefs.filter (fun r => !Lower.listContains baseOuterRefs r)
      let naturalLU := Lower.extendLastUsesForHelpers progMethods props body (Lower.computeLastUses body)
      let nonFinalLU := Lower.clampLastUsesForOuter naturalLU outerRefs body.length
      let usedAfterLoop := outerRefs.filter fun r =>
        Lower.listContains outerProtected r ||
        match Lower.lastUsesLookup lastUses r with
        | some idx => decide (idx > currentIndex)
        | none     => false
      let finalLU :=
        match usedAfterLoop with
        | []     => naturalLU
        | _ :: _ => Lower.clampLastUsesForOuter naturalLU usedAfterLoop body.length
      let loopLocal := localBindings ++ body.map (·.name)
      let loopStateProt := if Lower.bindingsHaveGetStateScript body then Lower.mutablePropNames props else []
      checkNoForeignPHLoop progMethods props budget finalLU nonFinalLU loopLocal constInts body
        iterVar count sm count rawSlots insideBranch arrayElems start step loopStateProt inInlinedHelper declaredArm
  | other =>
      !hasPlaceholderOps (Lower.lowerValueP progMethods props budget currentIndex lastUses
        outerProtected localBindings constInts sm bindingName other rawSlots insideBranch
        arrayElems stateProtected inInlinedHelper declaredArm).1
termination_by (budget, sizeOf v, 0)

where
  checkNoForeignPHLoop (progMethods : List ANFMethod) (props : List ANFProperty)
      (budget : Nat) (naturalLU nonFinalLU : List (String × Nat))
      (loopLocal : List String) (constInts : List (String × Int))
      (body : List ANFBinding) (iterVar : String) (count : Nat)
      (sm : StackMap) (n : Nat) (rawSlots : List String) (insideBranch : Bool)
      (arrayElems : List (String × List String)) (start step : Int)
      (stateProtected : List String) (inInlinedHelper : Bool)
      (declaredArm : Option Lower.DeclaredArm) : Bool :=
    match n with
    | 0 => true
    | remaining + 1 =>
        let lu := if remaining == 0 then naturalLU else nonFinalLU
        let shadowed := sm.countName iterVar
        let smInner := sm.push iterVar
        let (_, smBody) :=
          Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts smInner body
            rawSlots insideBranch arrayElems stateProtected inInlinedHelper declaredArm true
        let (_, smIter) := Lower.iterVarCleanup smBody iterVar inInlinedHelper shadowed
        checkNoForeignPHBindings progMethods props budget 0 lu [] loopLocal constInts smInner body
          rawSlots insideBranch arrayElems stateProtected inInlinedHelper declaredArm true &&
        checkNoForeignPHLoop progMethods props budget naturalLU nonFinalLU loopLocal constInts body
          iterVar count smIter remaining rawSlots insideBranch arrayElems start step stateProtected
          inInlinedHelper declaredArm
  termination_by (budget, sizeOf body, n)

  checkNoForeignPHBindings (progMethods : List ANFMethod) (props : List ANFProperty)
      (budget currentIndex : Nat) (lastUses : List (String × Nat))
      (outerProtected localBindings : List String) (constInts : List (String × Int))
      (sm : StackMap) (bs : List ANFBinding) (rawSlots : List String) (insideBranch : Bool)
      (arrayElems : List (String × List String)) (stateProtected : List String)
      (inInlinedHelper : Bool) (declaredArm : Option Lower.DeclaredArm) (dropRebinds : Bool) : Bool :=
    match bs with
    | [] => true
    | (.mk name v _) :: rest =>
        let stateProtHere :=
          if Lower.valueHasGetStateScript v then
            Lower.stateReadsInBindings progMethods props progMethods.length rest ++ stateProtected
          else []
        let (_, sm', localBindings') :=
          Lower.lowerValueP progMethods props budget currentIndex lastUses outerProtected
            localBindings constInts sm name v rawSlots insideBranch arrayElems
            stateProtHere inInlinedHelper declaredArm
        let smNext := if dropRebinds then (Lower.dropRebindPredecessors declaredArm name sm').2 else sm'
        checkNoForeignPHVal progMethods props budget currentIndex lastUses outerProtected
          localBindings constInts sm name v rawSlots insideBranch arrayElems
          stateProtHere inInlinedHelper declaredArm &&
        checkNoForeignPHBindings progMethods props budget (currentIndex + 1) lastUses outerProtected
          localBindings' constInts smNext rest rawSlots insideBranch arrayElems stateProtected
          inInlinedHelper declaredArm dropRebinds
  termination_by (budget, sizeOf bs, 0)

/-- Terminal-bindings companion to `checkNoForeignPHBindings`. -/
def checkNoForeignPHTerminal (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget currentIndex : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) (bs : List ANFBinding)
    (stateProtected : List String := []) : Bool :=
  match bs with
  | [] => true
  | [.mk _ (.assert _) _] => true
  | [.mk _ (.ifVal cond thn els []) _] =>
      let (_, sm1) := Lower.loadRefLive sm cond currentIndex lastUses outerProtected
      let smBranch := sm1.popN 1
      let innerProt := Lower.computeBranchProtected smBranch lastUses currentIndex outerProtected
      let thnLU := Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn)
      let elsLU := Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els)
      checkNoForeignPHTerminal progMethods props budget 0 thnLU innerProt (thn.map (·.name))
        constInts smBranch rawSlots true arrayElems thn stateProtected &&
      checkNoForeignPHTerminal progMethods props budget 0 elsLU innerProt (els.map (·.name))
        constInts smBranch rawSlots true arrayElems els stateProtected
  | (.mk name v _) :: rest =>
      let stateProtHere :=
        if Lower.valueHasGetStateScript v then
          Lower.stateReadsInBindings progMethods props progMethods.length rest ++ stateProtected
        else []
      let (_, sm', localBindings') :=
        Lower.lowerValueP progMethods props budget currentIndex lastUses outerProtected
          localBindings constInts sm name v rawSlots insideBranch arrayElems stateProtHere
      checkNoForeignPHVal progMethods props budget currentIndex lastUses outerProtected
        localBindings constInts sm name v rawSlots insideBranch arrayElems stateProtHere &&
      checkNoForeignPHTerminal progMethods props budget (currentIndex + 1) lastUses outerProtected
        localBindings' constInts sm' rawSlots insideBranch arrayElems rest stateProtected
termination_by sizeOf bs

/-- Method-level check that lowering `m` emits `.placeholder` ONLY on unbound readonly `.loadProp`s. -/
def checkNoForeignPHMethod (progMethods : List ANFMethod) (props : List ANFProperty)
    (m0 : ANFMethod) : Bool :=
  let m := Lower.shadowRenameMethod props m0
  let userMap : StackMap := m.params.map (·.name) |>.reverse
  let usesPreimage := Lower.bindingsUseCheckPreimage m.body
  let usesCode := Lower.bindingsUseCodePart m.body ||
    Lower.bindingsReadVarLenState progMethods (Lower.varLenPropNames props) progMethods.length m.body
  let initialMap : StackMap := if usesPreimage then (if usesCode then userMap ++ [some "_codePart"] else userMap) else userMap
  let bodyLastUses := Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body)
  let topLevelLocal := m.body.map (·.name)
  let bodyConstInts := Lower.collectConstInts m.body
  let bodyRawSlots := Lower.collectRawSlots m.body
  let bodyArrayElems := Lower.arrayElemsOf m.body
  if m.isPublic && Lower.bodyEndsInAssert m.body && Lower.bodyEndsInIf m.body then
    checkNoForeignPHTerminal progMethods props Lower.defaultInlineBudget 0 bodyLastUses []
      topLevelLocal bodyConstInts initialMap bodyRawSlots false bodyArrayElems m.body
  else
    checkNoForeignPHVal.checkNoForeignPHBindings progMethods props Lower.defaultInlineBudget 0
      bodyLastUses [] topLevelLocal bodyConstInts initialMap m.body bodyRawSlots false
      bodyArrayElems [] false none false

/-- Single inductive step over `sizeOf v` parameterized by a smaller-budget `methodCall` IH
(eliminates duplicating the proof for `budget = 0` and `budget = b + 1`). -/
private theorem substTree_drainBranch (args : Nat → PushVal) (pre : List String) (sm : StackMap) :
    substitutePlaceholdersTree args (Lower.drainBranchPrivateResidue pre sm).1 =
    (Lower.drainBranchPrivateResidue pre sm).1 :=
  substitutePlaceholdersTree_eq_self args _ (drainBranchPrivateResidue_noPH pre sm)

private theorem substTree_reconcileAndAlignArm (args : Nat → PushVal) (sm0 : StackMap) (ord : List String) (sm1 : StackMap) (dr : List String) :
    substitutePlaceholdersTree args (Lower.reconcileAndAlignArm sm0 ord sm1 dr).1 =
    (Lower.reconcileAndAlignArm sm0 ord sm1 dr).1 :=
  substitutePlaceholdersTree_eq_self args _ (reconcileAndAlignArm_noPH sm0 ord sm1 dr)

private theorem substTree_padArm (args : Nat → PushVal) (b1 b2 : Bool) (k : Nat) (sm : StackMap) :
    substitutePlaceholdersTree args (Lower.padArm b1 b2 k sm).1 =
    (Lower.padArm b1 b2 k sm).1 :=
  substitutePlaceholdersTree_eq_self args _ (padArm_noPH b1 b2 k sm)

private theorem substTree_trimArmToDepth (args : Nat → PushVal) (k t f : Nat) (sm : StackMap) :
    substitutePlaceholdersTree args (Lower.trimArmToDepth k t f sm).1 =
    (Lower.trimArmToDepth k t f sm).1 :=
  substitutePlaceholdersTree_eq_self args _ (trimArmToDepth_noPH k t f sm)

private theorem substTree_restoreInheritedLayout (args : Nat → PushVal) (p : StackMap) (h : List String) (sm : StackMap) :
    substitutePlaceholdersTree args (Lower.restoreInheritedLayout p h sm).1 =
    (Lower.restoreInheritedLayout p h sm).1 :=
  substitutePlaceholdersTree_eq_self args _ (restoreInheritedLayout_noPH p h sm)

private theorem substTree_adoptDeclaredResults (args : Nat → PushVal) (sm : StackMap) (res : List String) :
    substitutePlaceholdersTree args (Lower.adoptDeclaredResults sm res).1 =
    (Lower.adoptDeclaredResults sm res).1 :=
  substitutePlaceholdersTree_eq_self args _ (adoptDeclaredResults_noPH sm res)

private theorem substTree_ifWithoutElseCopyPad (args : Nat → PushVal) (smThn : StackMap) (k : Nat) (smEls : StackMap) :
    substitutePlaceholdersTree args (Lower.ifWithoutElseCopyPad smThn k smEls).1 =
    (Lower.ifWithoutElseCopyPad smThn k smEls).1 :=
  substitutePlaceholdersTree_eq_self args _ (ifWithoutElseCopyPad_noPH smThn k smEls)

private theorem list_isEmpty_append {α : Type} (xs ys : List α) :
    (xs ++ ys).isEmpty = (xs.isEmpty && ys.isEmpty) := by
  cases xs <;> rfl

private theorem lower_bindReadonlyCtor_ifVal_nil_none
    (progMethods : List ANFMethod) (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (budget idx : Nat) (lu : List (String × Nat)) (prot lb : List String)
    (ci : List (String × Int)) (sm : StackMap) (bn : String)
    (cond : TempRef) (thn els : List ANFBinding)
    (rs : List String) (inB : Bool) (ae : List (String × List String))
    (sp : List String) (inH : Bool)
    (hThn :
      let smBranch := (Lower.loadRefLive sm cond idx lu prot).2.popN 1
      let r1 := Lower.lowerBindingsP progMethods props budget 0
        (Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn))
        (Lower.computeBranchProtected smBranch lu idx prot) (thn.map (·.name)) ci smBranch thn rs true ae sp inH (if inH then none else none) false
      let r2 := Lower.lowerBindingsP progMethods (bindReadonlyCtorProps props ctorArgs) budget 0
        (Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn))
        (Lower.computeBranchProtected smBranch lu idx prot) (thn.map (·.name)) ci smBranch thn rs true ae sp inH (if inH then none else none) false
      r2.1 = substitutePlaceholdersTree ctorArgs r1.1 ∧ r2.2 = r1.2)
    (hEls :
      let smBranch := (Lower.loadRefLive sm cond idx lu prot).2.popN 1
      let r1 := Lower.lowerBindingsP progMethods props budget 0
        (Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els))
        (Lower.computeBranchProtected smBranch lu idx prot) (els.map (·.name)) ci smBranch els rs true ae sp inH (if inH then none else none) false
      let r2 := Lower.lowerBindingsP progMethods (bindReadonlyCtorProps props ctorArgs) budget 0
        (Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els))
        (Lower.computeBranchProtected smBranch lu idx prot) (els.map (·.name)) ci smBranch els rs true ae sp inH (if inH then none else none) false
      r2.1 = substitutePlaceholdersTree ctorArgs r1.1 ∧ r2.2 = r1.2) :
    let r1 := Lower.lowerValueP progMethods props budget idx lu prot lb ci sm bn (.ifVal cond thn els []) rs inB ae sp inH none
    let r2 := Lower.lowerValueP progMethods (bindReadonlyCtorProps props ctorArgs) budget idx lu prot lb ci sm bn (.ifVal cond thn els []) rs inB ae sp inH none
    r2.1 = substitutePlaceholdersTree ctorArgs r1.1 ∧ r2.2 = r1.2 := by
  dsimp only at hThn hEls ⊢
  unfold Lower.lowerValueP
  dsimp only
  simp only [bindReadonlyCtorProps_extendLastUses, bindReadonlyCtorProps_hasStaleFallbackAdopt, Option.map_none]
  let smBranch := (Lower.loadRefLive sm cond idx lu prot).2.popN 1
  have hCondSub : substitutePlaceholdersTree ctorArgs
      (Lower.normalizeRaw (Lower.rawSlotsInScope rs bn) cond (Lower.loadRefLive sm cond idx lu prot).1) =
      Lower.normalizeRaw (Lower.rawSlotsInScope rs bn) cond (Lower.loadRefLive sm cond idx lu prot).1 :=
    substitutePlaceholdersTree_eq_self ctorArgs _ (normalizeRaw_noPH _ _ _ (loadRefLive_noPH sm cond idx lu prot))
  rw [hThn.1, hThn.2, hEls.1, hEls.2]
  generalize (Lower.lowerBindingsP progMethods props budget 0 _ _ _ ci smBranch thn rs true ae sp inH _ false).1 = tOps
  generalize (Lower.lowerBindingsP progMethods props budget 0 _ _ _ ci smBranch els rs true ae sp inH _ false).1 = eOps
  generalize (Lower.lowerBindingsP progMethods props budget 0 _ _ _ ci smBranch thn rs true ae sp inH _ false).2 = smTB
  generalize (Lower.lowerBindingsP progMethods props budget 0 _ _ _ ci smBranch els rs true ae sp inH _ false).2 = smEB
  split
  · rename_i _smB d topName _
    have hElseSub : substitutePlaceholdersTree ctorArgs (if d == 0 then [.dup] else if d == 1 then [.over] else [.pickStruct d]) =
        (if d == 0 then [.dup] else if d == 1 then [.over] else [.pickStruct d]) := by
      apply substitutePlaceholdersTree_eq_self; split; · rfl
      · split <;> rfl
    have hClSub : substitutePlaceholdersTree ctorArgs (if d == 0 then [.nip] else Lower.reconcileRoll (d + 1) ++ [.drop]) =
        (if d == 0 then [.nip] else Lower.reconcileRoll (d + 1) ++ [.drop]) := by
      apply substitutePlaceholdersTree_eq_self; split; · rfl
      · simp [hasPlaceholderOps_append, reconcileRoll_noPH, hasPlaceholderOps, hasPlaceholderOp]
    refine ⟨?_, rfl⟩
    simp only [substitutePlaceholdersTree_append, hCondSub, hClSub, hElseSub, substTree_drainBranch,
      substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_1, substTree_ifOp_some]
  · cases els with
    | cons e0 es =>
        simp only [List.isEmpty_cons, Bool.not_false]
        split
        · exact ⟨rfl, rfl⟩
        · refine ⟨?_, rfl⟩
          simp only [list_isEmpty_append, substTree_isEmpty]
          split <;>
            simp only [substitutePlaceholdersTree_append, hCondSub, substTree_drainBranch,
              substTree_reconcileAndAlignArm, substTree_padArm,
              substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_1,
              substTree_ifOp_none, substTree_ifOp_some, List.append_nil]
    | nil =>
        simp only [List.isEmpty_nil, Bool.not_true]
        split
        · rename_i k _
          refine ⟨?_, rfl⟩
          simp only [substitutePlaceholdersTree_append, hCondSub, substTree_drainBranch,
            substTree_reconcileAndAlignArm, substTree_padArm,
            substTree_ifWithoutElseCopyPad, substTree_adoptDeclaredResults,
            substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_1,
            substTree_ifOp_some, List.append_nil]
        · split
          · rename_i vd staleD nm _
            have hCpSub : substitutePlaceholdersTree ctorArgs (if vd == 0 then [.dup] else if vd == 1 then [.over] else [.pickStruct vd]) =
                (if vd == 0 then [.dup] else if vd == 1 then [.over] else [.pickStruct vd]) := by
              apply substitutePlaceholdersTree_eq_self; split; · rfl
              · split <;> rfl
            have hClSub : substitutePlaceholdersTree ctorArgs (if staleD == 1 then [.nip] else Lower.reconcileRoll staleD ++ [.drop]) =
                (if staleD == 1 then [.nip] else Lower.reconcileRoll staleD ++ [.drop]) := by
              apply substitutePlaceholdersTree_eq_self; split; · rfl
              · simp [hasPlaceholderOps_append, reconcileRoll_noPH, hasPlaceholderOps, hasPlaceholderOp]
            refine ⟨?_, rfl⟩
            simp only [substitutePlaceholdersTree_append, hCondSub, substTree_drainBranch,
              substTree_reconcileAndAlignArm, substTree_padArm, hCpSub, hClSub,
              substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_1,
              substTree_ifOp_some, List.append_nil]
          · split
            · exact ⟨rfl, rfl⟩
            · refine ⟨?_, rfl⟩
              simp only [list_isEmpty_append, substTree_isEmpty]
              split <;>
                simp only [substitutePlaceholdersTree_append, hCondSub, substTree_drainBranch,
                  substTree_reconcileAndAlignArm, substTree_padArm,
                  substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_1,
                  substTree_ifOp_none, substTree_ifOp_some, List.append_nil]

private theorem lower_bindReadonlyCtor_ifVal_nil_some
    (progMethods : List ANFMethod) (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (budget idx : Nat) (lu : List (String × Nat)) (prot lb : List String)
    (ci : List (String × Int)) (sm : StackMap) (bn : String)
    (cond : TempRef) (thn els : List ANFBinding)
    (rs : List String) (inB : Bool) (ae : List (String × List String))
    (sp : List String) (inH : Bool) (da : Lower.DeclaredArm)
    (hThn :
      let smBranch := (Lower.loadRefLive sm cond idx lu prot).2.popN 1
      let armD := if inH then none else some { parentSm := smBranch, results := da.results }
      let r1 := Lower.lowerBindingsP progMethods props budget 0
        (Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn))
        (Lower.computeBranchProtected smBranch lu idx prot) (thn.map (·.name)) ci smBranch thn rs true ae sp inH armD false
      let r2 := Lower.lowerBindingsP progMethods (bindReadonlyCtorProps props ctorArgs) budget 0
        (Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn))
        (Lower.computeBranchProtected smBranch lu idx prot) (thn.map (·.name)) ci smBranch thn rs true ae sp inH armD false
      r2.1 = substitutePlaceholdersTree ctorArgs r1.1 ∧ r2.2 = r1.2)
    (hEls :
      let smBranch := (Lower.loadRefLive sm cond idx lu prot).2.popN 1
      let armD := if inH then none else some { parentSm := smBranch, results := da.results }
      let r1 := Lower.lowerBindingsP progMethods props budget 0
        (Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els))
        (Lower.computeBranchProtected smBranch lu idx prot) (els.map (·.name)) ci smBranch els rs true ae sp inH armD false
      let r2 := Lower.lowerBindingsP progMethods (bindReadonlyCtorProps props ctorArgs) budget 0
        (Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els))
        (Lower.computeBranchProtected smBranch lu idx prot) (els.map (·.name)) ci smBranch els rs true ae sp inH armD false
      r2.1 = substitutePlaceholdersTree ctorArgs r1.1 ∧ r2.2 = r1.2) :
    let r1 := Lower.lowerValueP progMethods props budget idx lu prot lb ci sm bn (.ifVal cond thn els []) rs inB ae sp inH (some da)
    let r2 := Lower.lowerValueP progMethods (bindReadonlyCtorProps props ctorArgs) budget idx lu prot lb ci sm bn (.ifVal cond thn els []) rs inB ae sp inH (some da)
    r2.1 = substitutePlaceholdersTree ctorArgs r1.1 ∧ r2.2 = r1.2 := by
  dsimp only at hThn hEls ⊢
  unfold Lower.lowerValueP
  dsimp only
  simp only [bindReadonlyCtorProps_extendLastUses, bindReadonlyCtorProps_hasStaleFallbackAdopt, Option.map_some]
  let smBranch := (Lower.loadRefLive sm cond idx lu prot).2.popN 1
  have hCondSub : substitutePlaceholdersTree ctorArgs
      (Lower.normalizeRaw (Lower.rawSlotsInScope rs bn) cond (Lower.loadRefLive sm cond idx lu prot).1) =
      Lower.normalizeRaw (Lower.rawSlotsInScope rs bn) cond (Lower.loadRefLive sm cond idx lu prot).1 :=
    substitutePlaceholdersTree_eq_self ctorArgs _ (normalizeRaw_noPH _ _ _ (loadRefLive_noPH sm cond idx lu prot))
  rw [hThn.1, hThn.2, hEls.1, hEls.2]
  generalize (Lower.lowerBindingsP progMethods props budget 0 _ _ _ ci smBranch thn rs true ae sp inH _ false).1 = tOps
  generalize (Lower.lowerBindingsP progMethods props budget 0 _ _ _ ci smBranch els rs true ae sp inH _ false).1 = eOps
  generalize (Lower.lowerBindingsP progMethods props budget 0 _ _ _ ci smBranch thn rs true ae sp inH _ false).2 = smTB
  generalize (Lower.lowerBindingsP progMethods props budget 0 _ _ _ ci smBranch els rs true ae sp inH _ false).2 = smEB
  split
  · rename_i _smB d topName _
    have hElseSub : substitutePlaceholdersTree ctorArgs (if d == 0 then [.dup] else if d == 1 then [.over] else [.pickStruct d]) =
        (if d == 0 then [.dup] else if d == 1 then [.over] else [.pickStruct d]) := by
      apply substitutePlaceholdersTree_eq_self; split; · rfl
      · split <;> rfl
    have hClSub : substitutePlaceholdersTree ctorArgs (if d == 0 then [.nip] else Lower.reconcileRoll (d + 1) ++ [.drop]) =
        (if d == 0 then [.nip] else Lower.reconcileRoll (d + 1) ++ [.drop]) := by
      apply substitutePlaceholdersTree_eq_self; split; · rfl
      · simp [hasPlaceholderOps_append, reconcileRoll_noPH, hasPlaceholderOps, hasPlaceholderOp]
    refine ⟨?_, rfl⟩
    simp only [substitutePlaceholdersTree_append, hCondSub, hClSub, hElseSub, substTree_drainBranch,
      substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_1, substTree_ifOp_some]
  · cases els with
    | cons e0 es =>
        simp only [List.isEmpty_cons, Bool.not_false]
        split
        · exact ⟨rfl, rfl⟩
        · refine ⟨?_, rfl⟩
          simp only [list_isEmpty_append, substTree_isEmpty]
          split <;>
            simp only [substitutePlaceholdersTree_append, hCondSub, substTree_drainBranch,
              substTree_reconcileAndAlignArm, substTree_padArm,
              substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_1,
              substTree_ifOp_none, substTree_ifOp_some, List.append_nil]
    | nil =>
        simp only [List.isEmpty_nil, Bool.not_true]
        split
        · rename_i k _
          refine ⟨?_, rfl⟩
          simp only [substitutePlaceholdersTree_append, hCondSub, substTree_drainBranch,
            substTree_reconcileAndAlignArm, substTree_padArm,
            substTree_ifWithoutElseCopyPad, substTree_adoptDeclaredResults,
            substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_1,
            substTree_ifOp_some, List.append_nil]
        · split
          · rename_i vd staleD nm _
            have hCpSub : substitutePlaceholdersTree ctorArgs (if vd == 0 then [.dup] else if vd == 1 then [.over] else [.pickStruct vd]) =
                (if vd == 0 then [.dup] else if vd == 1 then [.over] else [.pickStruct vd]) := by
              apply substitutePlaceholdersTree_eq_self; split; · rfl
              · split <;> rfl
            have hClSub : substitutePlaceholdersTree ctorArgs (if staleD == 1 then [.nip] else Lower.reconcileRoll staleD ++ [.drop]) =
                (if staleD == 1 then [.nip] else Lower.reconcileRoll staleD ++ [.drop]) := by
              apply substitutePlaceholdersTree_eq_self; split; · rfl
              · simp [hasPlaceholderOps_append, reconcileRoll_noPH, hasPlaceholderOps, hasPlaceholderOp]
            refine ⟨?_, rfl⟩
            simp only [substitutePlaceholdersTree_append, hCondSub, substTree_drainBranch,
              substTree_reconcileAndAlignArm, substTree_padArm, hCpSub, hClSub,
              substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_1,
              substTree_ifOp_some, List.append_nil]
          · split
            · exact ⟨rfl, rfl⟩
            · refine ⟨?_, rfl⟩
              simp only [list_isEmpty_append, substTree_isEmpty]
              split <;>
                simp only [substitutePlaceholdersTree_append, hCondSub, substTree_drainBranch,
                  substTree_reconcileAndAlignArm, substTree_padArm,
                  substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_1,
                  substTree_ifOp_none, substTree_ifOp_some, List.append_nil]

private theorem lowerValueP_nonRec_bindReadonlyCtor
    (progMethods : List ANFMethod) (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (budget idx : Nat) (lu : List (String × Nat)) (prot lb : List String)
    (ci : List (String × Int)) (sm : StackMap) (bn : String) (v : ANFValue)
    (rs : List String) (inB : Bool) (ae : List (String × List String)) (sp : List String)
    (inH : Bool) (dA : Option Lower.DeclaredArm)
    (hNR : match v with
      | .loadProp _ | .methodCall _ _ _ | .ifVal _ _ _ _ | .loop _ _ _ _ _ => False
      | _ => True) :
    Lower.lowerValueP progMethods (bindReadonlyCtorProps props ctorArgs) budget idx lu prot lb ci sm bn v rs inB ae sp inH dA =
    Lower.lowerValueP progMethods props budget idx lu prot lb ci sm bn v rs inB ae sp inH dA := by
  cases v with
  | loadProp _ | methodCall _ _ _ | ifVal _ _ _ _ | loop _ _ _ _ _ => exact False.elim hNR
  | call _ _ => unfold Lower.lowerValueP; simp only [bindReadonlyCtorProps_hasStateSection]
  | checkPreimage _ _ _ => unfold Lower.lowerValueP; simp only [bindReadonlyCtorProps_lowerCheckPreimage]
  | getStateScript => unfold Lower.lowerValueP; simp only [bindReadonlyCtorProps_lowerGetStateScript]
  | deserializeState _ => unfold Lower.lowerValueP; simp only [bindReadonlyCtorProps_lowerDeserializeState]
  | addOutput _ _ _ => unfold Lower.lowerValueP; simp only [bindReadonlyCtorProps_lowerAddOutput]
  | loadConst c => cases c <;> (unfold Lower.lowerValueP; rfl)
  | loadParam _ | binOp _ _ _ _ | unaryOp _ _ _ | assert _ | updateProp _ _
    | addRawOutput _ _ | addDataOutput _ _ | arrayLiteral _ | rawScript _ _ _ =>
      unfold Lower.lowerValueP; rfl

private theorem lower_bindReadonlyCtor_step
    (progMethods : List ANFMethod) (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (budget : Nat)
    (ihPrev : ∀ b', b' < budget →
      ∀ idx lu prot lb ci sm bs rs inB ae sp inH dA inL,
        checkNoForeignPHVal.checkNoForeignPHBindings progMethods props b' idx lu prot lb ci sm bs rs inB ae sp inH dA inL = true →
        let r1 := Lower.lowerBindingsP progMethods props b' idx lu prot lb ci sm bs rs inB ae sp inH dA inL
        let r2 := Lower.lowerBindingsP progMethods (bindReadonlyCtorProps props ctorArgs) b' idx lu prot lb ci sm bs rs inB ae sp inH dA inL
        r2.1 = substitutePlaceholdersTree ctorArgs r1.1 ∧ r2.2 = r1.2) :
    (∀ idx lu prot lb ci sm bn v rs inB ae sp inH dA,
      checkNoForeignPHVal progMethods props budget idx lu prot lb ci sm bn v rs inB ae sp inH dA = true →
      let r1 := Lower.lowerValueP progMethods props budget idx lu prot lb ci sm bn v rs inB ae sp inH dA
      let r2 := Lower.lowerValueP progMethods (bindReadonlyCtorProps props ctorArgs) budget idx lu prot lb ci sm bn v rs inB ae sp inH dA
      r2.1 = substitutePlaceholdersTree ctorArgs r1.1 ∧ r2.2 = r1.2) ∧
    (∀ idx lu prot lb ci sm bs rs inB ae sp inH dA inL,
      checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget idx lu prot lb ci sm bs rs inB ae sp inH dA inL = true →
      let r1 := Lower.lowerBindingsP progMethods props budget idx lu prot lb ci sm bs rs inB ae sp inH dA inL
      let r2 := Lower.lowerBindingsP progMethods (bindReadonlyCtorProps props ctorArgs) budget idx lu prot lb ci sm bs rs inB ae sp inH dA inL
      r2.1 = substitutePlaceholdersTree ctorArgs r1.1 ∧ r2.2 = r1.2) := by
  have hVal : ∀ sz, ∀ v : ANFValue, sizeOf v ≤ sz →
      ∀ idx lu prot lb ci sm bn rs inB ae sp inH dA,
        checkNoForeignPHVal progMethods props budget idx lu prot lb ci sm bn v rs inB ae sp inH dA = true →
        let r1 := Lower.lowerValueP progMethods props budget idx lu prot lb ci sm bn v rs inB ae sp inH dA
        let r2 := Lower.lowerValueP progMethods (bindReadonlyCtorProps props ctorArgs) budget idx lu prot lb ci sm bn v rs inB ae sp inH dA
        r2.1 = substitutePlaceholdersTree ctorArgs r1.1 ∧ r2.2 = r1.2 := by
    refine nat_strong_ind fun sz ihV v hSz idx lu prot lb ci sm bn rs inB ae sp inH dA hChk => ?_
    have hBs : ∀ bs : List ANFBinding, sizeOf bs < sz →
        ∀ idx' lu' prot' lb' ci' sm' inB' sp' inH' dA' inL',
          checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget idx' lu' prot' lb' ci' sm' bs rs inB' ae sp' inH' dA' inL' = true →
          let r1 := Lower.lowerBindingsP progMethods props budget idx' lu' prot' lb' ci' sm' bs rs inB' ae sp' inH' dA' inL'
          let r2 := Lower.lowerBindingsP progMethods (bindReadonlyCtorProps props ctorArgs) budget idx' lu' prot' lb' ci' sm' bs rs inB' ae sp' inH' dA' inL'
          r2.1 = substitutePlaceholdersTree ctorArgs r1.1 ∧ r2.2 = r1.2 := by
      intro bs; induction bs with
      | nil => intro _ _ _ _ _ _ _ _ _ _ _ _ _; simp [Lower.lowerBindingsP, substitutePlaceholdersTree]
      | cons b rest ihB =>
          intro hBLt idx' lu' prot' lb' ci' sm' inB' sp' inH' dA' inL' hC
          rcases b with ⟨nm, bv, src⟩
          unfold checkNoForeignPHVal.checkNoForeignPHBindings at hC
          simp only [Bool.and_eq_true] at hC
          have hV := ihV (sizeOf bv) (by simp at hBLt; omega) bv (Nat.le_refl _) idx' lu' prot' lb' ci' sm' nm rs inB' ae
            (if Lower.valueHasGetStateScript bv then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ sp' else []) inH' dA' hC.1
          dsimp only at hV ⊢
          unfold Lower.lowerBindingsP
          simp only [bindReadonlyCtorProps_stateReads]
          cases hR1 : Lower.lowerValueP progMethods props budget idx' lu' prot' lb' ci' sm' nm bv rs inB' ae
              (if Lower.valueHasGetStateScript bv then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ sp' else []) inH' dA' with
          | mk ops1 p1 =>
              rcases p1 with ⟨sm1, lb1⟩
              rw [hR1] at hV hC
              have hR2 : Lower.lowerValueP progMethods (bindReadonlyCtorProps props ctorArgs) budget idx' lu' prot' lb' ci' sm' nm bv rs inB' ae
                  (if Lower.valueHasGetStateScript bv then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ sp' else []) inH' dA' =
                  (substitutePlaceholdersTree ctorArgs ops1, sm1, lb1) := by
                cases hX : Lower.lowerValueP progMethods (bindReadonlyCtorProps props ctorArgs) budget idx' lu' prot' lb' ci' sm' nm bv rs inB' ae
                    (if Lower.valueHasGetStateScript bv then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ sp' else []) inH' dA' with
                | mk ops2 p2 =>
                    rw [hX] at hV; dsimp only at hV; rw [hV.1, hV.2]
              rw [hR2]; dsimp only
              cases inL' with
              | true =>
                  simp only [↓reduceIte] at hC ⊢
                  have hRest := ihB (by simp at hBLt; omega) (idx' + 1) lu' prot' lb1 ci' (Lower.dropRebindPredecessors dA' nm sm1).2 inB' sp' inH' dA' true hC.2
                  dsimp only at hRest
                  rw [hRest.1, hRest.2, substitutePlaceholdersTree_append, substitutePlaceholdersTree_append,
                      substitutePlaceholdersTree_eq_self ctorArgs _ (dropRebindPredecessors_noPH dA' nm sm1)]
                  exact ⟨rfl, rfl⟩
              | false =>
                  simp only [Bool.false_eq_true, ↓reduceIte] at hC ⊢
                  have hRest := ihB (by simp at hBLt; omega) (idx' + 1) lu' prot' lb1 ci' sm1 inB' sp' inH' dA' false hC.2
                  dsimp only at hRest
                  rw [hRest.1, hRest.2, substitutePlaceholdersTree_append]
                  exact ⟨rfl, rfl⟩
    cases v with
    | loadProp n =>
        unfold checkNoForeignPHVal at hChk
        dsimp only at hChk ⊢
        unfold Lower.lowerValueP
        dsimp only
        cases hDep : sm.depth? n with
        | some d =>
            simp only [hDep, Bool.not_eq_true'] at hChk
            have hSub := substitutePlaceholdersTree_eq_self ctorArgs _ hChk
            unfold Lower.lowerValueP at hSub
            simp only [hDep] at hSub
            exact ⟨hSub.symm, rfl⟩
        | none =>
            simp only [hDep] at hChk ⊢
            rw [bindReadonlyCtorProps_find?]
            cases hF : props.find? (·.name = n) with
            | none => simp [hF] at hChk
            | some prop =>
                simp only [hF, Option.map_some] at hChk ⊢
                have hPrNm : prop.name = n := by have := List.find?_some hF; simpa using this
                cases hIv : prop.initialValue with
                | some iv =>
                    simp only [hIv, Option.isNone_some, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
                    exact ⟨(substitutePlaceholdersTree_eq_self ctorArgs _ (emitConst_noPH iv)).symm, trivial⟩
                | none =>
                    simp only [hIv] at hChk
                    simp only [hChk, Option.isNone_none, Bool.and_true, ↓reduceIte,
                      emitConst_pushValToConst, hPrNm]
                    exact ⟨rfl, trivial⟩
    | methodCall obj method args =>
        unfold checkNoForeignPHVal at hChk
        dsimp only at hChk ⊢
        unfold Lower.lowerValueP
        dsimp only
        cases budget with
        | zero => exact ⟨rfl, rfl⟩
        | succ b' =>
            dsimp only
            cases hLook : Lower.lookupMethod progMethods method with
            | none => exact ⟨rfl, rfl⟩
            | some m =>
                simp only [hLook] at hChk
                dsimp only
                cases hPub : m.isPublic with
                | true =>
                    simp only [↓reduceIte]
                    exact ⟨rfl, trivial⟩
                | false =>
                    rw [hPub] at hChk
                    by_cases hSur : args.length > m.params.length
                    · simp only [hSur, ↓reduceIte]; exact ⟨rfl, trivial⟩
                    · simp only [hSur, Bool.false_or, Bool.false_eq_true, decide_false, ↓reduceIte] at hChk ⊢
                      simp only [bindReadonlyCtorProps_hideCallerSlots, bindReadonlyCtorProps_helperOuterReads,
                        bindReadonlyCtorProps_extendLastUses, bindReadonlyCtorProps_mutablePropNames]
                      have hRec := ihPrev b' (Nat.lt_succ_self b') 0
                        (Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body)) _
                        (m.body.map (·.name)) (ci ++ Lower.collectConstInts m.body) _ m.body
                        (rs ++ Lower.collectRawSlots m.body) inB (ae ++ Lower.arrayElemsOf m.body)
                        (if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else [])
                        true none false hChk
                      dsimp only at hRec
                      have hObjNoPH' : hasPlaceholderOps (match sm.depth? obj with
                          | some _ => (Lower.bringToTop sm obj true).1 ++ [StackOp.drop]
                          | none => []) = false := by
                        cases sm.depth? obj with
                        | none => rfl
                        | some _ => simp [hasPlaceholderOps_append, bringToTop_noPH, hasPlaceholderOps, hasPlaceholderOp]
                      have hArgsNoPH := loadAndBindArgsLive_noPH idx lu prot args
                        (match sm.depth? obj with | some _ => (Lower.bringToTop sm obj true).2.popN 1 | none => sm)
                        args ((m.params.map (·.name)).map (· ++ "#@arg"))
                      cases hObj : sm.depth? obj with
                      | none =>
                          simp only [hObj] at hRec hObjNoPH' hArgsNoPH ⊢
                          erw [hRec.1, hRec.2]
                          rw [substitutePlaceholdersTree_append, substitutePlaceholdersTree_append,
                              substitutePlaceholdersTree_eq_self ctorArgs _ hObjNoPH',
                              substitutePlaceholdersTree_eq_self ctorArgs _ hArgsNoPH]
                          exact ⟨rfl, rfl⟩
                      | some _ =>
                          simp only [hObj] at hRec hObjNoPH' hArgsNoPH ⊢
                          erw [hRec.1, hRec.2]
                          rw [substitutePlaceholdersTree_append, substitutePlaceholdersTree_append,
                              substitutePlaceholdersTree_eq_self ctorArgs _ hObjNoPH',
                              substitutePlaceholdersTree_eq_self ctorArgs _ hArgsNoPH]
                          exact ⟨rfl, rfl⟩
    | ifVal cond thn els results =>
        unfold checkNoForeignPHVal at hChk
        dsimp only at hChk ⊢
        simp only [Bool.and_eq_true] at hChk
        let smBranch := (Lower.loadRefLive sm cond idx lu prot).2.popN 1
        cases results with
        | nil =>
            cases dA with
            | none =>
                simp only [Option.map_none] at hChk
                have hThn := hBs thn (by simp at hSz; omega) 0
                  (Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn))
                  (Lower.computeBranchProtected smBranch lu idx prot) (thn.map (·.name)) ci smBranch true sp inH
                  (if inH then none else none) false hChk.1
                have hEls := hBs els (by simp at hSz; omega) 0
                  (Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els))
                  (Lower.computeBranchProtected smBranch lu idx prot) (els.map (·.name)) ci smBranch true sp inH
                  (if inH then none else none) false hChk.2
                exact lower_bindReadonlyCtor_ifVal_nil_none progMethods props ctorArgs budget idx lu prot lb ci sm bn
                  cond thn els rs inB ae sp inH hThn hEls
            | some da =>
                simp only [Option.map_some] at hChk
                have hThn := hBs thn (by simp at hSz; omega) 0
                  (Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn))
                  (Lower.computeBranchProtected smBranch lu idx prot) (thn.map (·.name)) ci smBranch true sp inH
                  (if inH then none else some { parentSm := smBranch, results := da.results }) false hChk.1
                have hEls := hBs els (by simp at hSz; omega) 0
                  (Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els))
                  (Lower.computeBranchProtected smBranch lu idx prot) (els.map (·.name)) ci smBranch true sp inH
                  (if inH then none else some { parentSm := smBranch, results := da.results }) false hChk.2
                exact lower_bindReadonlyCtor_ifVal_nil_some progMethods props ctorArgs budget idx lu prot lb ci sm bn
                  cond thn els rs inB ae sp inH da hThn hEls
        | cons r0 rs' =>
            unfold Lower.lowerValueP
            dsimp only
            simp only [bindReadonlyCtorProps_extendLastUses]
            have hCondSub : substitutePlaceholdersTree ctorArgs
                (Lower.normalizeRaw (Lower.rawSlotsInScope rs bn) cond (Lower.loadRefLive sm cond idx lu prot).1) =
                Lower.normalizeRaw (Lower.rawSlotsInScope rs bn) cond (Lower.loadRefLive sm cond idx lu prot).1 :=
              substitutePlaceholdersTree_eq_self ctorArgs _ (normalizeRaw_noPH _ _ _ (loadRefLive_noPH sm cond idx lu prot))
            dsimp only at hChk ⊢
            have hThn := hBs thn (by simp at hSz; omega) 0
              (Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn))
              (Lower.computeBranchProtected smBranch lu idx prot ++ (r0 :: rs').filter (fun n => (smBranch.depth? n).isSome))
              (thn.map (·.name)) ci smBranch true sp inH
              (if inH then none else some { parentSm := smBranch, results := r0 :: rs' })
              false hChk.1
            have hEls := hBs els (by simp at hSz; omega) 0
              (Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els))
              (Lower.computeBranchProtected smBranch lu idx prot ++ (r0 :: rs').filter (fun n => (smBranch.depth? n).isSome))
              (els.map (·.name)) ci smBranch true sp inH
              (if inH then none else some { parentSm := smBranch, results := r0 :: rs' })
              false hChk.2
            dsimp only [smBranch] at hThn hEls ⊢
            rw [hThn.1, hThn.2, hEls.1, hEls.2]
            generalize (Lower.lowerBindingsP progMethods props budget 0 _ _ _ ci smBranch thn rs true ae sp inH _ false).1 = tOps
            generalize (Lower.lowerBindingsP progMethods props budget 0 _ _ _ ci smBranch els rs true ae sp inH _ false).1 = eOps
            generalize (Lower.lowerBindingsP progMethods props budget 0 _ _ _ ci smBranch thn rs true ae sp inH _ false).2 = smTB
            generalize (Lower.lowerBindingsP progMethods props budget 0 _ _ _ ci smBranch els rs true ae sp inH _ false).2 = smEB
            split
            · rename_i _smB d topName hSh
              simp only [hSh]
              have hElseSub : substitutePlaceholdersTree ctorArgs (if d == 0 then [.dup] else if d == 1 then [.over] else [.pickStruct d]) =
                  (if d == 0 then [.dup] else if d == 1 then [.over] else [.pickStruct d]) := by
                apply substitutePlaceholdersTree_eq_self; split; · rfl
                · split <;> rfl
              have hClSub : substitutePlaceholdersTree ctorArgs (if d == 0 then [.nip] else Lower.reconcileRoll (d + 1) ++ [.drop]) =
                  (if d == 0 then [.nip] else Lower.reconcileRoll (d + 1) ++ [.drop]) := by
                apply substitutePlaceholdersTree_eq_self; split; · rfl
                · simp [hasPlaceholderOps_append, reconcileRoll_noPH, hasPlaceholderOps, hasPlaceholderOp]
              refine ⟨?_, trivial⟩
              simp only [substitutePlaceholdersTree_append, hCondSub, hClSub, hElseSub, substTree_drainBranch,
                substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_1, substTree_ifOp_some]
            · rename_i hSh
              simp only [hSh]
              split
              · exact ⟨rfl, rfl⟩
              · refine ⟨?_, rfl⟩
                simp only [list_isEmpty_append, substTree_isEmpty]
                split <;>
                  simp only [substitutePlaceholdersTree_append, hCondSub, substTree_drainBranch,
                    substTree_reconcileAndAlignArm, substTree_trimArmToDepth, substTree_padArm,
                    substTree_restoreInheritedLayout, substTree_adoptDeclaredResults,
                    substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_1,
                    substTree_ifOp_none, substTree_ifOp_some]
    | loop count body iterVar start step =>
        unfold checkNoForeignPHVal at hChk
        unfold Lower.lowerValueP
        simp only [bindReadonlyCtorProps_bodyHelperOuterRefs, bindReadonlyCtorProps_extendLastUses,
          bindReadonlyCtorProps_mutablePropNames]
        have hLoop : ∀ (fLU nfLU : List (String × Nat)) (lLoc lSP : List String) n smCur,
            checkNoForeignPHVal.checkNoForeignPHLoop progMethods props budget fLU nfLU lLoc ci body iterVar count smCur n rs inB ae start step lSP inH dA = true →
            let r1 := Lower.lowerLoopItersP progMethods props budget fLU nfLU lLoc ci body iterVar count smCur n rs inB ae start step lSP inH dA
            let r2 := Lower.lowerLoopItersP progMethods (bindReadonlyCtorProps props ctorArgs) budget fLU nfLU lLoc ci body iterVar count smCur n rs inB ae start step lSP inH dA
            r2.1 = substitutePlaceholdersTree ctorArgs r1.1 ∧ r2.2 = r1.2 := by
          intro fLU nfLU lLoc lSP n; induction n with
          | zero => intro _ _; simp [Lower.lowerLoopItersP, substitutePlaceholdersTree]
          | succ rem ihN =>
              intro smCur hLC
              unfold checkNoForeignPHVal.checkNoForeignPHLoop at hLC
              simp only [Bool.and_eq_true] at hLC
              unfold Lower.lowerLoopItersP
              dsimp only
              have hBody := hBs body (by simp at hSz; omega) 0 (if rem == 0 then fLU else nfLU) [] lLoc ci (smCur.push iterVar) inB lSP inH dA true hLC.1
              dsimp only at hBody
              rw [hBody.1, hBody.2]
              have hRest := ihN _ hLC.2
              dsimp only at hRest
              rw [hRest.1, hRest.2]
              have hDrop := iterVarCleanup_noPH
                (Lower.lowerBindingsP progMethods props budget 0 (if rem == 0 then fLU else nfLU) [] lLoc ci (smCur.push iterVar) body rs inB ae lSP inH dA true).2
                iterVar inH (smCur.countName iterVar)
              simp only [substitutePlaceholdersTree_append, substitutePlaceholdersTree_eq_self ctorArgs _ hDrop,
                substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_1, substitutePlaceholdersTreeOp]
              exact ⟨trivial, trivial⟩
        have hL := hLoop _ _ _ _ count sm hChk
        dsimp only at hL
        erw [hL.1, hL.2]; exact ⟨rfl, rfl⟩
    | call _ _ | checkPreimage _ _ _ | getStateScript | deserializeState _ | addOutput _ _ _
      | loadParam _ | loadConst _ | binOp _ _ _ _ | unaryOp _ _ _ | assert _ | updateProp _ _
      | addRawOutput _ _ | addDataOutput _ _ | arrayLiteral _ | rawScript _ _ _ =>
        unfold checkNoForeignPHVal at hChk; simp only [Bool.not_eq_true'] at hChk
        rw [lowerValueP_nonRec_bindReadonlyCtor progMethods props ctorArgs budget idx lu prot lb ci sm bn _ rs inB ae sp inH dA trivial]
        exact ⟨(substitutePlaceholdersTree_eq_self ctorArgs _ hChk).symm, rfl⟩
  refine ⟨fun idx lu prot lb ci sm bn v rs inB ae sp inH dA h =>
            hVal (sizeOf v) v (Nat.le_refl _) idx lu prot lb ci sm bn rs inB ae sp inH dA h, ?_⟩
  intro idx lu prot lb ci sm bs rs inB ae sp inH dA inL hC
  induction bs generalizing idx lb sm with
  | nil => simp [Lower.lowerBindingsP, substitutePlaceholdersTree]
  | cons b rest ih =>
      rcases b with ⟨nm, bv, src⟩
      unfold checkNoForeignPHVal.checkNoForeignPHBindings at hC
      simp only [Bool.and_eq_true] at hC
      have hV := hVal (sizeOf bv) bv (Nat.le_refl _) idx lu prot lb ci sm nm rs inB ae
        (if Lower.valueHasGetStateScript bv then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ sp else []) inH dA hC.1
      dsimp only at hV ⊢
      unfold Lower.lowerBindingsP
      simp only [bindReadonlyCtorProps_stateReads]
      cases hR1 : Lower.lowerValueP progMethods props budget idx lu prot lb ci sm nm bv rs inB ae
          (if Lower.valueHasGetStateScript bv then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ sp else []) inH dA with
      | mk ops1 p1 =>
          rcases p1 with ⟨sm1, lb1⟩
          rw [hR1] at hV hC
          have hR2 : Lower.lowerValueP progMethods (bindReadonlyCtorProps props ctorArgs) budget idx lu prot lb ci sm nm bv rs inB ae
              (if Lower.valueHasGetStateScript bv then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ sp else []) inH dA =
              (substitutePlaceholdersTree ctorArgs ops1, sm1, lb1) := by
            cases hX : Lower.lowerValueP progMethods (bindReadonlyCtorProps props ctorArgs) budget idx lu prot lb ci sm nm bv rs inB ae
                (if Lower.valueHasGetStateScript bv then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ sp else []) inH dA with
            | mk ops2 p2 => rw [hX] at hV; dsimp only at hV; rw [hV.1, hV.2]
          rw [hR2]; dsimp only
          cases inL with
          | true =>
              simp only [↓reduceIte] at hC ⊢
              have hRest := ih (idx + 1) lb1 (Lower.dropRebindPredecessors dA nm sm1).2 hC.2
              dsimp only at hRest
              rw [hRest.1, hRest.2, substitutePlaceholdersTree_append, substitutePlaceholdersTree_append,
                  substitutePlaceholdersTree_eq_self ctorArgs _ (dropRebindPredecessors_noPH dA nm sm1)]
              exact ⟨rfl, rfl⟩
          | false =>
              simp only [Bool.false_eq_true, ↓reduceIte] at hC ⊢
              have hRest := ih (idx + 1) lb1 sm1 hC.2
              dsimp only at hRest
              rw [hRest.1, hRest.2, substitutePlaceholdersTree_append]
              exact ⟨rfl, rfl⟩

theorem lowerBindingsP_bindReadonlyCtor_eq_subst
    (progMethods : List ANFMethod) (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (budget : Nat) :
    (∀ idx lu prot lb ci sm bn v rs inB ae sp inH dA,
      checkNoForeignPHVal progMethods props budget idx lu prot lb ci sm bn v rs inB ae sp inH dA = true →
      let r1 := Lower.lowerValueP progMethods props budget idx lu prot lb ci sm bn v rs inB ae sp inH dA
      let r2 := Lower.lowerValueP progMethods (bindReadonlyCtorProps props ctorArgs) budget idx lu prot lb ci sm bn v rs inB ae sp inH dA
      r2.1 = substitutePlaceholdersTree ctorArgs r1.1 ∧ r2.2 = r1.2) ∧
    (∀ idx lu prot lb ci sm bs rs inB ae sp inH dA inL,
      checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget idx lu prot lb ci sm bs rs inB ae sp inH dA inL = true →
      let r1 := Lower.lowerBindingsP progMethods props budget idx lu prot lb ci sm bs rs inB ae sp inH dA inL
      let r2 := Lower.lowerBindingsP progMethods (bindReadonlyCtorProps props ctorArgs) budget idx lu prot lb ci sm bs rs inB ae sp inH dA inL
      r2.1 = substitutePlaceholdersTree ctorArgs r1.1 ∧ r2.2 = r1.2) := by
  exact nat_strong_ind (fun b ih => lower_bindReadonlyCtor_step progMethods props ctorArgs b
    (fun b' hb' => (ih b' hb').2)) budget

theorem lowerTerminalBindingsP_bindReadonlyCtor_eq_subst
    (progMethods : List ANFMethod) (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (budget : Nat) :
    ∀ bs idx lu prot lb ci sm rs inB ae sp,
      checkNoForeignPHTerminal progMethods props budget idx lu prot lb ci sm rs inB ae bs sp = true →
      let r1 := Lower.lowerTerminalBindingsP progMethods props budget idx lu prot lb ci sm rs inB ae bs sp
      let r2 := Lower.lowerTerminalBindingsP progMethods (bindReadonlyCtorProps props ctorArgs) budget idx lu prot lb ci sm rs inB ae bs sp
      r2.1 = substitutePlaceholdersTree ctorArgs r1.1 ∧ r2.2 = r1.2 := by
  intro bs
  have hInd : ∀ sz, ∀ bs, sizeOf bs ≤ sz → ∀ idx lu prot lb ci sm rs inB ae sp,
      checkNoForeignPHTerminal progMethods props budget idx lu prot lb ci sm rs inB ae bs sp = true →
      let r1 := Lower.lowerTerminalBindingsP progMethods props budget idx lu prot lb ci sm rs inB ae bs sp
      let r2 := Lower.lowerTerminalBindingsP progMethods (bindReadonlyCtorProps props ctorArgs) budget idx lu prot lb ci sm rs inB ae bs sp
      r2.1 = substitutePlaceholdersTree ctorArgs r1.1 ∧ r2.2 = r1.2 :=
    nat_strong_ind fun sz ih bs hSz idx lu prot lb ci sm rs inB ae sp hC => by
      cases bs with
      | nil => simp [Lower.lowerTerminalBindingsP, substitutePlaceholdersTree]
      | cons b rest =>
          rcases b with ⟨nm, bv, src⟩
          cases rest with
          | nil =>
              cases bv with
              | assert ref =>
                  unfold Lower.lowerTerminalBindingsP
                  dsimp only
                  exact ⟨(substitutePlaceholdersTree_eq_self ctorArgs _ (normalizeRaw_noPH (Lower.rawSlotsInScope rs nm) ref (Lower.loadRefLive sm ref idx lu prot).1 (loadRefLive_noPH sm ref idx lu prot))).symm, rfl⟩
              | ifVal cond thn els results =>
                  cases results with
                  | nil =>
                      unfold checkNoForeignPHTerminal at hC
                      simp only [Bool.and_eq_true] at hC
                      unfold Lower.lowerTerminalBindingsP
                      simp only [bindReadonlyCtorProps_extendLastUses]
                      have hT := ih (sizeOf thn) (by simp at hSz; omega) thn (Nat.le_refl _) 0 _ _ (thn.map (·.name)) ci _ rs true ae sp hC.1
                      have hE := ih (sizeOf els) (by simp at hSz; omega) els (Nat.le_refl _) 0 _ _ (els.map (·.name)) ci _ rs true ae sp hC.2
                      dsimp only at hT hE
                      rw [hT.1, hT.2, hE.1, hE.2]
                      have hCondNoPH := normalizeRaw_noPH (Lower.rawSlotsInScope rs nm) cond _ (loadRefLive_noPH sm cond idx lu prot)
                      let smB := (Lower.loadRefLive sm cond idx lu prot).2.popN 1
                      let elsRes := Lower.lowerTerminalBindingsP progMethods props budget 0
                        (Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els))
                        (Lower.computeBranchProtected smB lu idx prot) (els.map (·.name)) ci smB rs true ae els sp
                      let thnRes := Lower.lowerTerminalBindingsP progMethods props budget 0
                        (Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn))
                        (Lower.computeBranchProtected smB lu idx prot) (thn.map (·.name)) ci smB rs true ae thn sp
                      have hDrT := drainBranchPrivateResidue_noPH smB.names thnRes.2
                      have hDrE := drainBranchPrivateResidue_noPH smB.names elsRes.2
                      have hSubE : substitutePlaceholdersTree ctorArgs elsRes.1 ++
                          (Lower.drainBranchPrivateResidue smB.names elsRes.2).1 ++
                          List.replicate ((Lower.drainBranchPrivateResidue smB.names elsRes.2).2.length - 1) StackOp.nip =
                          substitutePlaceholdersTree ctorArgs
                            (elsRes.1 ++ (Lower.drainBranchPrivateResidue smB.names elsRes.2).1 ++
                            List.replicate ((Lower.drainBranchPrivateResidue smB.names elsRes.2).2.length - 1) StackOp.nip) := by
                        simp only [substitutePlaceholdersTree_append, substitutePlaceholdersTree_eq_self ctorArgs _ hDrE,
                          substTree_replicate_nip]
                      dsimp only [smB, elsRes, thnRes] at hDrT hDrE hSubE ⊢
                      rw [hSubE, substTree_isEmpty]
                      refine ⟨?_, rfl⟩
                      split
                      · simp only [substitutePlaceholdersTree_append, substitutePlaceholdersTree_eq_self ctorArgs _ hCondNoPH,
                          substitutePlaceholdersTree_eq_self ctorArgs _ hDrT, substTree_replicate_nip,
                          substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_1, substTree_ifOp_none]
                      · simp only [substitutePlaceholdersTree_append, substitutePlaceholdersTree_eq_self ctorArgs _ hCondNoPH,
                          substitutePlaceholdersTree_eq_self ctorArgs _ hDrT, substTree_replicate_nip,
                          substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_1, substTree_ifOp_some]
                  | cons _ _ =>
                      unfold checkNoForeignPHTerminal at hC; simp only [Bool.and_eq_true] at hC
                      unfold Lower.lowerTerminalBindingsP
                      simp only [bindReadonlyCtorProps_stateReads, Lower.lowerTerminalBindingsP, List.append_nil]
                      have hV := (lowerBindingsP_bindReadonlyCtor_eq_subst progMethods props ctorArgs budget).1
                        idx lu prot lb ci sm nm (.ifVal cond thn els (_ :: _)) rs inB ae _ false none hC.1
                      dsimp only at hV
                      exact ⟨hV.1, congrArg Prod.fst hV.2⟩
              | _ =>
                  unfold checkNoForeignPHTerminal at hC; simp only [Bool.and_eq_true] at hC
                  unfold Lower.lowerTerminalBindingsP
                  simp only [bindReadonlyCtorProps_stateReads, Lower.lowerTerminalBindingsP, List.append_nil]
                  have hV := (lowerBindingsP_bindReadonlyCtor_eq_subst progMethods props ctorArgs budget).1
                    idx lu prot lb ci sm nm _ rs inB ae _ false none hC.1
                  dsimp only at hV
                  exact ⟨hV.1, congrArg Prod.fst hV.2⟩
          | cons b2 r2 =>
              unfold checkNoForeignPHTerminal at hC; simp only [Bool.and_eq_true] at hC
              unfold Lower.lowerTerminalBindingsP
              simp only [bindReadonlyCtorProps_stateReads]
              have hV := (lowerBindingsP_bindReadonlyCtor_eq_subst progMethods props ctorArgs budget).1
                idx lu prot lb ci sm nm bv rs inB ae _ false none hC.1
              dsimp only at hV
              cases hR1 : Lower.lowerValueP progMethods props budget idx lu prot lb ci sm nm bv rs inB ae
                  (if Lower.valueHasGetStateScript bv then Lower.stateReadsInBindings progMethods props progMethods.length (b2 :: r2) ++ sp else []) false none with
              | mk ops1 p1 =>
                  rcases p1 with ⟨sm1, lb1⟩
                  rw [hR1] at hV hC
                  have hR2 : Lower.lowerValueP progMethods (bindReadonlyCtorProps props ctorArgs) budget idx lu prot lb ci sm nm bv rs inB ae
                      (if Lower.valueHasGetStateScript bv then Lower.stateReadsInBindings progMethods props progMethods.length (b2 :: r2) ++ sp else []) false none =
                      (substitutePlaceholdersTree ctorArgs ops1, sm1, lb1) := by
                    cases hX : Lower.lowerValueP progMethods (bindReadonlyCtorProps props ctorArgs) budget idx lu prot lb ci sm nm bv rs inB ae
                        (if Lower.valueHasGetStateScript bv then Lower.stateReadsInBindings progMethods props progMethods.length (b2 :: r2) ++ sp else []) false none with
                    | mk ops2 p2 => rw [hX] at hV; dsimp only at hV; rw [hV.1, hV.2]
                  rw [hR2]; dsimp only
                  have hLt2 : sizeOf (b2 :: r2) < sz := by
                    have hStep : sizeOf (b2 :: r2) < sizeOf (ANFBinding.mk nm bv src :: b2 :: r2) := by simp; omega
                    omega
                  have hRest := ih (sizeOf (b2 :: r2)) hLt2 (b2 :: r2) (Nat.le_refl _) (idx + 1) lu prot lb1 ci sm1 rs inB ae sp hC.2
                  dsimp only at hRest
                  rw [hRest.1, hRest.2, substitutePlaceholdersTree_append]
                  exact ⟨rfl, rfl⟩
  exact hInd (sizeOf bs) bs (Nat.le_refl _)

/-- **Wave 88 Core Theorem 1 (`lowerMethod_bindReadonlyCtor_eq_subst`):**
For ANY program method `m` passing `checkNoForeignPHMethod p.methods p.properties m = true`
and ANY constructor arguments `ctorArgs : Nat → PushVal`, lowering `m` with readonly
constructor properties bound produces the **EXACT** `StackOp` tree obtained by substituting
`ctorArgs` into the template's `.placeholder` slots! -/
theorem lowerMethod_bindReadonlyCtor_eq_subst
    (progMethods : List ANFMethod) (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (m : ANFMethod)
    (hNoForeign : checkNoForeignPHMethod progMethods props m = true) :
    (Lower.lowerMethod progMethods (bindReadonlyCtorProps props ctorArgs) m).ops =
    substitutePlaceholdersTree ctorArgs (Lower.lowerMethod progMethods props m).ops := by
  unfold Lower.lowerMethod
  rw [bindReadonlyCtorProps_shadowRenameMethod]
  unfold checkNoForeignPHMethod at hNoForeign
  generalize Lower.shadowRenameMethod props m = m' at hNoForeign ⊢
  unfold Lower.lowerMethodCore
  simp only [bindReadonlyCtorProps_varLenPropNames, bindReadonlyCtorProps_extendLastUses]
  let userMap : StackMap := m'.params.map (·.name) |>.reverse
  let usesPreimage := Lower.bindingsUseCheckPreimage m'.body
  let usesCode := Lower.bindingsUseCodePart m'.body ||
    Lower.bindingsReadVarLenState progMethods (Lower.varLenPropNames props) progMethods.length m'.body
  let initialMap : StackMap := if usesPreimage then (if usesCode then userMap ++ [some "_codePart"] else userMap) else userMap
  let bodyLastUses := Lower.extendLastUsesForHelpers progMethods props m'.body (Lower.computeLastUses m'.body)
  let topLevelLocal := m'.body.map (·.name)
  let bodyConstInts := Lower.collectConstInts m'.body
  let bodyRawSlots := Lower.collectRawSlots m'.body
  let bodyArrayElems := Lower.arrayElemsOf m'.body
  have hBody :
      let r1 := if m'.isPublic && Lower.bodyEndsInAssert m'.body && Lower.bodyEndsInIf m'.body then
                  Lower.lowerTerminalBindingsP progMethods props Lower.defaultInlineBudget 0 bodyLastUses []
                    topLevelLocal bodyConstInts initialMap bodyRawSlots false bodyArrayElems m'.body
                else
                  Lower.lowerBindingsP progMethods props Lower.defaultInlineBudget 0 bodyLastUses []
                    topLevelLocal bodyConstInts initialMap m'.body bodyRawSlots false bodyArrayElems
      let r2 := if m'.isPublic && Lower.bodyEndsInAssert m'.body && Lower.bodyEndsInIf m'.body then
                  Lower.lowerTerminalBindingsP progMethods (bindReadonlyCtorProps props ctorArgs) Lower.defaultInlineBudget 0 bodyLastUses []
                    topLevelLocal bodyConstInts initialMap bodyRawSlots false bodyArrayElems m'.body
                else
                  Lower.lowerBindingsP progMethods (bindReadonlyCtorProps props ctorArgs) Lower.defaultInlineBudget 0 bodyLastUses []
                    topLevelLocal bodyConstInts initialMap m'.body bodyRawSlots false bodyArrayElems
      r2.1 = substitutePlaceholdersTree ctorArgs r1.1 ∧ r2.2 = r1.2 := by
    dsimp only [userMap, usesPreimage, usesCode, initialMap, bodyLastUses, topLevelLocal, bodyConstInts, bodyRawSlots, bodyArrayElems] at hNoForeign ⊢
    split at hNoForeign
    · rename_i hTerm; simp only [hTerm, ↓reduceIte]
      exact lowerTerminalBindingsP_bindReadonlyCtor_eq_subst progMethods props ctorArgs Lower.defaultInlineBudget
        m'.body 0 _ [] _ _ _ _ false _ [] hNoForeign
    · rename_i hTerm; simp only [hTerm]
      exact (lowerBindingsP_bindReadonlyCtor_eq_subst progMethods props ctorArgs Lower.defaultInlineBudget).2
        0 _ [] _ _ _ m'.body _ false _ [] false none false hNoForeign
  dsimp only [userMap, usesPreimage, usesCode, initialMap, bodyLastUses, topLevelLocal, bodyConstInts, bodyRawSlots, bodyArrayElems] at hBody ⊢
  rw [hBody.1, hBody.2]
  have hMapEq : ∀ ops : List StackOp, substitutePlaceholdersTree ctorArgs ops = ops.map (substitutePlaceholdersTreeOp ctorArgs) := by
    intro ops; induction ops with
    | nil => rfl
    | cons o os ih => simp only [substitutePlaceholdersTree, List.map_cons, ih]
  generalize (if m'.isPublic && Lower.bodyEndsInAssert m'.body && Lower.bodyEndsInIf m'.body then
    Lower.lowerTerminalBindingsP progMethods props Lower.defaultInlineBudget 0 bodyLastUses []
      topLevelLocal bodyConstInts initialMap bodyRawSlots false bodyArrayElems m'.body
  else
    Lower.lowerBindingsP progMethods props Lower.defaultInlineBudget 0 bodyLastUses []
      topLevelLocal bodyConstInts initialMap m'.body bodyRawSlots false bodyArrayElems).1 = rawOps1
  generalize (if m'.isPublic && Lower.bodyEndsInAssert m'.body && Lower.bodyEndsInIf m'.body then
    Lower.lowerTerminalBindingsP progMethods props Lower.defaultInlineBudget 0 bodyLastUses []
      topLevelLocal bodyConstInts initialMap bodyRawSlots false bodyArrayElems m'.body
  else
    Lower.lowerBindingsP progMethods props Lower.defaultInlineBudget 0 bodyLastUses []
      topLevelLocal bodyConstInts initialMap m'.body bodyRawSlots false bodyArrayElems).2 = finalSm1
  have hGoalClose : ∀ (b1 b2 : Bool), b1 = b2 →
      (let dropped := m'.isPublic && Lower.bodyEndsInAssert m'.body && b1
       let opsA := if dropped then (substitutePlaceholdersTree ctorArgs rawOps1).dropLast else substitutePlaceholdersTree ctorArgs rawOps1
       let effD := finalSm1.length + (if dropped then 1 else 0)
       let nipCnt := if m'.isPublic && Lower.bodyEndsInAssert m'.body && decide (effD > 1) then effD - 1 else 0
       opsA ++ List.replicate nipCnt StackOp.nip) =
      substitutePlaceholdersTree ctorArgs
      (let dropped := m'.isPublic && Lower.bodyEndsInAssert m'.body && b2
       let opsA := if dropped then rawOps1.dropLast else rawOps1
       let effD := finalSm1.length + (if dropped then 1 else 0)
       let nipCnt := if m'.isPublic && Lower.bodyEndsInAssert m'.body && decide (effD > 1) then effD - 1 else 0
       opsA ++ List.replicate nipCnt StackOp.nip) := by
    intro b1 b2 hEq; subst hEq; dsimp only
    rw [substitutePlaceholdersTree_append, substTree_replicate_nip]
    cases (m'.isPublic && Lower.bodyEndsInAssert m'.body && b1) with
    | false => rfl
    | true => simp only [↓reduceIte, substTree_dropLast]
  have hLastEq :
      (match (substitutePlaceholdersTree ctorArgs rawOps1).getLast? with | some (.opcode "OP_VERIFY") => true | _ => false) =
      (match rawOps1.getLast? with | some (.opcode "OP_VERIFY") => true | _ => false) := by
    rw [hMapEq, List.getLast?_map]
    cases rawOps1.getLast? with
    | none => rfl
    | some op =>
        simp only [Option.map_some]
        cases op with
        | placeholder _ _ => rfl
        | ifOp thn els =>
            cases els with
            | none => rw [substTree_ifOp_none]
            | some e => rw [substTree_ifOp_some]
        | opcode _ => rfl
        | _ => rfl
  exact hGoalClose _ _ hLastEq

/-! ## 4. Type-Invariance of `WF.programIsWF` and `checkExtMethodFuel` / `checkExtMethod` -/

theorem programIsWF_bindReadonlyCtor (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (hWF : WF.programIsWF p = true) :
    WF.programIsWF (bindReadonlyCtorProgram p ctorArgs) = true := by
  unfold WF.programIsWF at hWF ⊢
  unfold bindReadonlyCtorProgram
  simp only [Bool.and_eq_true, bindReadonlyCtorProps_map_name] at hWF ⊢
  have hPropsWF : (bindReadonlyCtorProps p.properties ctorArgs).all WF.propertyIsWF = true := by
    rw [List.all_eq_true]
    intro pr hMem
    unfold bindReadonlyCtorProps at hMem
    obtain ⟨pr0, hMem0, rfl⟩ := List.mem_map.mp hMem
    split
    · simp [WF.propertyIsWF, constIsLiteral_pushValToConst]
    · exact List.all_eq_true.mp hWF.1.2 pr0 hMem0
  have hRoMap : ((bindReadonlyCtorProps p.properties ctorArgs).filter (·.readonly)).map ANFProperty.name =
      (p.properties.filter (·.readonly)).map ANFProperty.name := by
    have hGen : ∀ (f : ANFProperty → ANFProperty),
        (∀ pr, (f pr).name = pr.name ∧ (f pr).readonly = pr.readonly) →
        ∀ ps : List ANFProperty, ((ps.map f).filter (·.readonly)).map ANFProperty.name =
          (ps.filter (·.readonly)).map ANFProperty.name := by
      intro f hf ps; induction ps with
      | nil => rfl
      | cons pr rs ih =>
          have ⟨hN, hR⟩ := hf pr
          simp only [List.map_cons, List.filter_cons, hR]
          cases pr.readonly with
          | true => simp [hN, ih]
          | false => simp [ih]
    unfold bindReadonlyCtorProps
    exact hGen _ (fun pr => by split <;> exact ⟨rfl, rfl⟩) p.properties
  refine ⟨⟨hWF.1.1, hPropsWF⟩, ?_⟩
  rw [List.all_eq_true]
  intro m hm
  have hM := List.all_eq_true.mp hWF.2 m hm
  simp only [Bool.and_eq_true] at hM ⊢
  refine ⟨?_, ?_⟩
  · have hEqM : WF.methodIsWF (bindReadonlyCtorProps p.properties ctorArgs) m
        (WF.privateImplicitParams { p with properties := bindReadonlyCtorProps p.properties ctorArgs } m)
        (p.methods.any fun q => q.isPublic && q.params.any (·.name == "txPreimage")) =
        WF.methodIsWF p.properties m (WF.privateImplicitParams p m)
        (p.methods.any fun q => q.isPublic && q.params.any (·.name == "txPreimage")) := by
      unfold WF.methodIsWF WF.privateImplicitParams
      simp only [bindReadonlyCtorProps_map_name, hRoMap]
    rw [hEqM]; exact hM.1
  · unfold WF.methodSighashUsageOK at hM ⊢
    exact hM.2

/-- `opsDepthSafe` is invariant under `substitutePlaceholdersTree` (since `.placeholder` and `.push`
both have stack depth effect `+1`). -/
theorem opsDepthSafe_subst (args : Nat → PushVal) :
    ∀ ops h, opsDepthSafe (substitutePlaceholdersTree args ops) h = opsDepthSafe ops h := by
  intro ops
  have hInd : ∀ sz, ∀ ops, sizeOf ops ≤ sz → ∀ h,
      opsDepthSafe (substitutePlaceholdersTree args ops) h = opsDepthSafe ops h :=
    nat_strong_ind fun sz ih ops hSz h => by
      cases ops with
      | nil => rfl
      | cons op rest =>
          have hRestLt : sizeOf rest < sz := by simp at hSz; omega
          rw [substitutePlaceholdersTree.eq_2, opsDepthSafe, opsDepthSafe]
          have hOpEq : opDepthSafe (substitutePlaceholdersTreeOp args op) h = opDepthSafe op h := by
            cases op with
            | placeholder _ _ => unfold substitutePlaceholdersTreeOp opDepthSafe; rfl
            | ifOp thn els =>
                have hThnLt : sizeOf thn < sz := by simp at hSz; omega
                cases els with
                | none =>
                    rw [substTree_ifOp_none]
                    unfold opDepthSafe
                    split
                    · rw [ih (sizeOf thn) hThnLt thn (Nat.le_refl _) (h - 1)]
                    · rfl
                | some eb =>
                    have hEbLt : sizeOf eb < sz := by simp at hSz; omega
                    rw [substTree_ifOp_some]
                    unfold opDepthSafe
                    split
                    · dsimp only
                      rw [ih (sizeOf thn) hThnLt thn (Nat.le_refl _) (h - 1)]
                      cases opsDepthSafe thn (h - 1) with
                      | none => rfl
                      | some hT =>
                          dsimp only
                          rw [ih (sizeOf eb) hEbLt eb (Nat.le_refl _) (h - 1)]
                    · rfl
            | _ => rfl
          rw [hOpEq]
          cases opDepthSafe op h with
          | none => rfl
          | some h' => exact ih (sizeOf rest) hRestLt rest (Nat.le_refl _) h'
  exact hInd (sizeOf ops) ops (Nat.le_refl _)

private theorem checkIfValPost_congr_bindReadonlyCtor
    (smBranch : StackMap) (tagsBranch : List SlotTag)
    (Γ ΓP : List (String × ValType)) (localBindings : List String)
    (bn : String) (thn els : List ANFBinding) (results : List String)
    (stThn stEls : CFAbstract) (props : List ANFProperty)
    (ctorArgs : Nat → PushVal) (innerProtected : List String) :
    checkIfValPost smBranch tagsBranch Γ ΓP localBindings bn thn els results stThn stEls
      (bindReadonlyCtorProps props ctorArgs) innerProtected =
    checkIfValPost smBranch tagsBranch Γ ΓP localBindings bn thn els results stThn stEls
      props innerProtected := by
  unfold checkIfValPost
  simp only [bindReadonlyCtorProps_hasStaleFallbackAdopt]

/-- `checkValueCF` / `checkLoopItersCF` / `checkBindingsCF` return the **exact same `Option CFAbstract`**
for ANY well-typed `ctorArgs` as for `canonicalCtorArgs`! -/
private theorem checkMethodCallArgs_length_pc (idx : Nat) (lastUses : List (String × Nat))
    (outerProtected allArgs : List String) (Γ : List (String × ValType)) :
    ∀ (xs : List String) (ys : List (String × ValType))
      (p s : StackMap) (t : List SlotTag) (p' s' : StackMap) (t' : List SlotTag),
      checkMethodCallArgs idx lastUses outerProtected allArgs Γ xs ys p s t = some (p', s', t') →
      xs.length = ys.length
  | [], [], _, _, _, _, _, _, _ => rfl
  | [], _ :: _, _, _, _, _, _, _, h => by simp [checkMethodCallArgs] at h
  | _ :: _, [], _, _, _, _, _, _, h => by simp [checkMethodCallArgs] at h
  | a :: ar, (pn, pt) :: yr, p, s, t, p', s', t', h => by
      unfold checkMethodCallArgs at h
      cases hd : (p ++ s).depth? a with
      | none => simp [hd] at h
      | some d =>
          cases ht : lookupType Γ a with
          | none => simp [hd, ht] at h
          | some ta =>
              simp only [hd, ht] at h
              split at h
              · simp [checkMethodCallArgs_length_pc idx lastUses outerProtected allArgs Γ ar yr _ _ _ p' s' t' h]
              · cases h

private theorem removeAtDepth_eq_eraseIdx (sm : StackMap) (d : Nat) :
    sm.removeAtDepth d = sm.eraseIdx d := by
  induction sm generalizing d with
  | nil => cases d <;> rfl
  | cons x xs ih =>
      cases d with
      | zero => rfl
      | succ d' => simp [StackMap.removeAtDepth, List.eraseIdx, ih d']

private theorem bringToTop_snd_eq_cons_pc (sm : StackMap) (nm : String) (d : Nat) (c : Bool)
    (hd : sm.depth? nm = some d) :
    (Lower.bringToTop sm nm c).2 = some nm :: (if c then sm.eraseIdx d else sm) := by
  unfold Lower.bringToTop
  rw [hd]
  cases c with
  | true =>
      cases d with
      | zero =>
          cases sm with
          | nil => simp [StackMap.depth?] at hd
          | cons s0 rest =>
              have hs0 : s0 = some nm := by
                simp only [StackMap.depth?, List.findIdx?_cons] at hd
                split at hd
                · rename_i hEq; cases s0 <;> simp at hEq; exact congrArg some hEq
                · cases List.findIdx? (· == some nm) rest <;> simp at hd
              subst hs0; rfl
      | succ d1 =>
          cases d1 with
          | zero =>
              cases sm with
              | nil => simp [StackMap.depth?] at hd
              | cons s0 r1 =>
                  cases r1 with
                  | nil => simp [StackMap.depth?, List.findIdx?_cons] at hd
                  | cons s1 r2 =>
                      have hs1 : s1 = some nm := by
                        simp only [StackMap.depth?, List.findIdx?_cons] at hd
                        split at hd
                        · simp at hd
                        · split at hd
                          · rename_i _ hEq; cases s1 <;> simp at hEq; exact congrArg some hEq
                          · cases List.findIdx? (· == some nm) r2 <;> simp at hd
                      subst hs1; rfl
          | succ d2 =>
              cases d2 with
              | zero => simp [StackMap.push, removeAtDepth_eq_eraseIdx]
              | succ d3 => simp [StackMap.push, removeAtDepth_eq_eraseIdx]
  | false =>
      cases d with
      | zero => rfl
      | succ d1 =>
          cases d1 with
          | zero => rfl
          | succ d2 => cases d2 <;> rfl

private theorem loadAndBindArgsLive_sm_eq_pc (idx : Nat) (lastUses : List (String × Nat))
    (outerProtected allArgs : List String) (Γ : List (String × ValType)) :
    ∀ (args : List String) (ps : List (String × ValType))
      (pushedSm smOuter : StackMap) (tagsOuter : List SlotTag)
      (pushedOut smOuterOut : StackMap) (tagsOuterOut : List SlotTag),
      checkMethodCallArgs idx lastUses outerProtected allArgs Γ args ps pushedSm smOuter tagsOuter =
        some (pushedOut, smOuterOut, tagsOuterOut) →
      (Lower.loadAndBindArgsLive idx lastUses outerProtected allArgs (pushedSm ++ smOuter) args (ps.map Prod.fst)).2 =
        pushedOut ++ smOuterOut ∧
      pushedOut.length = pushedSm.length + ps.length
  | [], [], pushedSm, smOuter, tagsOuter, pushedOut, smOuterOut, tagsOuterOut, hChk => by
      simp only [checkMethodCallArgs, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl, rfl⟩ := hChk
      exact ⟨rfl, by simp⟩
  | [], _ :: _, _, _, _, _, _, _, hChk => by cases hChk
  | _ :: _, [], _, _, _, _, _, _, hChk => by cases hChk
  | a :: ar, (pName, pTy) :: pr, pushedSm, smOuter, tagsOuter, pushedOut, smOuterOut, tagsOuterOut, hChk => by
      unfold checkMethodCallArgs at hChk
      cases hd : (pushedSm ++ smOuter).depth? a with
      | none => simp [hd] at hChk
      | some d =>
          cases ht : lookupType Γ a with
          | none => simp [hd, ht] at hChk
          | some ta =>
              simp only [hd, ht] at hChk
              cases hCond : ((ta == pTy) && ((List.replicate pushedSm.length SlotTag.dead ++ tagsOuter)[d]? == some .ref)) with
              | false => simp [hCond] at hChk
              | true =>
                  simp only [hCond, ↓reduceIte] at hChk
                  have hTagRef : (List.replicate pushedSm.length SlotTag.dead ++ tagsOuter)[d]? = some .ref :=
                    beq_iff_eq.mp (Bool.and_eq_true _ _ |>.mp hCond).2
                  have hGe : pushedSm.length ≤ d :=
                    Nat.le_of_not_lt fun hLt => by
                      have hLt' : d < (List.replicate pushedSm.length SlotTag.dead).length := by simp; omega
                      rw [List.getElem?_append_left hLt', List.getElem?_replicate] at hTagRef
                      simp [hLt] at hTagRef
                  have hStep := bringToTop_snd_eq_cons_pc (pushedSm ++ smOuter) a d
                    (Lower.operandConsume lastUses outerProtected a allArgs idx) hd
                  have hErase : (pushedSm ++ smOuter).eraseIdx d = pushedSm ++ smOuter.eraseIdx (d - pushedSm.length) := by
                    rw [List.eraseIdx_append_of_length_le hGe]
                  have hSm1Eq :
                      (Lower.loadRefOperand (pushedSm ++ smOuter) a allArgs idx lastUses outerProtected).2 =
                      some a :: (pushedSm ++
                        (if Lower.operandConsume lastUses outerProtected a allArgs idx
                         then smOuter.eraseIdx (d - pushedSm.length) else smOuter)) := by
                    unfold Lower.loadRefOperand
                    rw [hStep]
                    cases Lower.operandConsume lastUses outerProtected a allArgs idx
                    · rfl
                    · rw [hErase]; rfl
                  simp only [List.map_cons, Lower.loadAndBindArgsLive, hSm1Eq]
                  have ⟨hRecSm, hRecLen⟩ := loadAndBindArgsLive_sm_eq_pc idx lastUses outerProtected allArgs Γ
                    ar pr (some pName :: pushedSm) _ _ pushedOut smOuterOut tagsOuterOut hChk
                  exact ⟨hRecSm, by simp [hRecLen]; omega⟩

private theorem initialParamTypes?_map_fst_pc :
    ∀ (ps : List ANFParam) (Γc : List (String × ValType)),
      initialParamTypes? ps = some Γc → Γc.map Prod.fst = ps.map (·.name)
  | [], Γc, h => by simp [initialParamTypes?] at h; subst h; rfl
  | q :: qs, Γc, h => by
      unfold initialParamTypes? at h
      simp only [List.mapM_cons, Bind.bind, Option.bind] at h
      cases hq : anfTypeToValType q.type with
      | none => simp [hq] at h
      | some tq =>
          simp only [hq, Option.map_some] at h
          cases hqr : qs.mapM (fun p => (anfTypeToValType p.type).map (p.name, ·)) with
          | none => simp [hqr] at h
          | some Γr =>
              simp only [hqr, pure, Option.some.injEq] at h
              subst h
              simp [initialParamTypes?_map_fst_pc qs Γr hqr]

private theorem checkValueCF_nonRec_congr
    (progMethods : List ANFMethod) (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (pns : List String) (budget idx : Nat) (lu : List (String × Nat)) (prot lb : List String)
    (ci : List (String × Int)) (rs : List String) (inB : Bool) (ae : List (String × List String))
    (sm : StackMap) (tags : List SlotTag) (Γ ΓP : List (String × ValType)) (bn : String)
    (v : ANFValue) (inH : Bool) (dA : Option Lower.DeclaredArm)
    (hNR : match v with
      | .loadProp _ | .methodCall _ _ _ | .ifVal _ _ _ _ | .loop _ _ _ _ _ => False
      | _ => True) :
    checkValueCF progMethods (bindReadonlyCtorProps props ctorArgs) pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bn v inH dA =
    checkValueCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bn v inH dA := by
  cases v with
  | loadProp _ | methodCall _ _ _ | ifVal _ _ _ _ | loop _ _ _ _ _ => exact False.elim hNR
  | loadConst c => unfold checkValueCF; cases c <;> rfl
  | loadParam _ | binOp _ _ _ _ | unaryOp _ _ _ | assert _ | call _ _
    | updateProp _ _ | checkPreimage _ _ _ | getStateScript | deserializeState _
    | addOutput _ _ _ | addRawOutput _ _ | addDataOutput _ _ | arrayLiteral _ | rawScript _ _ _ =>
      unfold checkValueCF; rfl

private theorem checkMethodCallArgs_smArgs_eq
    (idx : Nat) (lu : List (String × Nat)) (prot : List String)
    (args : List String) (Γ : List (String × ValType))
    (m : ANFMethod) (ΓCallee : List (String × ValType))
    (smPostObj : StackMap) (tagsPostObj : List SlotTag)
    (pushedPh smOuter : StackMap) (tagsOuter : List SlotTag)
    (hΓC : initialParamTypes? m.params = some ΓCallee)
    (hArgs : checkMethodCallArgs idx lu prot args Γ args (ΓCallee.map (fun q => (q.1 ++ "#@arg", q.2))) [] smPostObj tagsPostObj = some (pushedPh, smOuter, tagsOuter)) :
    Lower.renameTopPrefix ((m.params.map (·.name)).take args.length).reverse
      (Lower.loadAndBindArgsLive idx lu prot args smPostObj args ((m.params.map (·.name)).map (· ++ "#@arg"))).2 =
    (ΓCallee.map (fun q => some q.1)).reverse ++ smOuter := by
  have hParamFst := initialParamTypes?_map_fst_pc m.params ΓCallee hΓC
  have hArgsLenEq := checkMethodCallArgs_length_pc idx lu prot args Γ args (ΓCallee.map (fun q => (q.1 ++ "#@arg", q.2))) [] smPostObj tagsPostObj pushedPh smOuter tagsOuter hArgs
  have hPhFst : (ΓCallee.map (fun q => (q.1 ++ "#@arg", q.2))).map Prod.fst = (m.params.map (·.name)).map (· ++ "#@arg") := by
    rw [← hParamFst]; simp only [List.map_map]; rfl
  have hLBA := loadAndBindArgsLive_sm_eq_pc idx lu prot args Γ args (ΓCallee.map (fun q => (q.1 ++ "#@arg", q.2))) [] smPostObj tagsPostObj pushedPh smOuter tagsOuter hArgs
  have hPushedLen : pushedPh.length = args.length := by
    have := hLBA.2; simp only [List.length_nil, Nat.zero_add] at this; omega
  have hSmArgsPhEq :
      (Lower.loadAndBindArgsLive idx lu prot args smPostObj args ((m.params.map (·.name)).map (· ++ "#@arg"))).2 =
      pushedPh ++ smOuter := by
    rw [← hPhFst]; exact hLBA.1
  have hTakeAll : (m.params.map (·.name)).take args.length = ΓCallee.map Prod.fst := by
    rw [← hParamFst, List.take_of_length_le (by simp at hArgsLenEq ⊢; omega)]
  rw [hSmArgsPhEq, hTakeAll, renameTopPrefix_append _ pushedPh smOuter (by simp at hArgsLenEq ⊢; omega)]
  simp [List.map_reverse]

theorem list_filter_ext_pc {α : Type} (xs : List α) (p q : α → Bool)
    (h : ∀ x, p x = q x) : xs.filter p = xs.filter q := by
  induction xs with
  | nil => rfl
  | cons x xs ih => simp [List.filter_cons, h x, ih]

private theorem checkValueCF_congr_methodCall_body
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (ctorArgs : Nat → PushVal)
    (b' : Nat)
    (ihB' :
      ∀ pns idx lu prot lb ci rs inB ae sm tags Γ ΓP bs sp inH dA inL,
        checkNoForeignPHVal.checkNoForeignPHBindings progMethods props b' idx lu prot lb ci sm bs rs inB ae sp inH dA inL = true →
        checkBindingsCF progMethods (bindReadonlyCtorProps props ctorArgs) pns b' idx lu prot lb ci rs inB ae sm tags Γ ΓP bs inH dA inL =
        checkBindingsCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns b' idx lu prot lb ci rs inB ae sm tags Γ ΓP bs inH dA inL)
    (idx : Nat) (lu : List (String × Nat)) (prot : List String)
    (ci : List (String × Int)) (rs : List String) (inB : Bool) (ae : List (String × List String))
    (m : ANFMethod) (ΓCallee : List (String × ValType))
    (smH : StackMap) (bLU : List (String × Nat)) (hReads : List String)
    (hC :
      let hpPred : String → Bool := fun n => (Lower.lastUsesLookup lu n).any (fun luIdx => decide (luIdx > idx) && (smH.depth? n).isSome)
      let helperProt := hReads.filter hpPred
      let bodyOuterProt := if helperProt.isEmpty then prot else prot ++ helperProt
      checkNoForeignPHVal.checkNoForeignPHBindings progMethods props b' 0 bLU bodyOuterProt
        (m.body.map (·.name)) (ci ++ Lower.collectConstInts m.body) smH m.body
        (rs ++ Lower.collectRawSlots m.body) inB (ae ++ Lower.arrayElemsOf m.body)
        (if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else []) true none false = true) :
    let pushedSm : StackMap := (ΓCallee.map (fun q => some q.1)).reverse
    let tagsArgs : List SlotTag := List.replicate pushedSm.length SlotTag.ref ++ List.replicate (smH.drop pushedSm.length).length SlotTag.dead
    let hpPred : String → Bool := fun n => (Lower.lastUsesLookup lu n).any (fun luIdx => decide (luIdx > idx) && (smH.depth? n).isSome)
    let helperProt := hReads.filter hpPred
    let bodyOuterProt := if helperProt.isEmpty then prot else prot ++ helperProt
    checkBindingsCF progMethods (bindReadonlyCtorProps props ctorArgs) (m.params.map (·.name)) b' 0
      bLU bodyOuterProt (m.body.map (·.name)) (ci ++ Lower.collectConstInts m.body)
      (rs ++ Lower.collectRawSlots m.body) inB (ae ++ Lower.arrayElemsOf m.body)
      smH tagsArgs ΓCallee ΓCallee m.body true none false =
    checkBindingsCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) (m.params.map (·.name)) b' 0
      bLU bodyOuterProt (m.body.map (·.name)) (ci ++ Lower.collectConstInts m.body)
      (rs ++ Lower.collectRawSlots m.body) inB (ae ++ Lower.arrayElemsOf m.body)
      smH tagsArgs ΓCallee ΓCallee m.body true none false ∧
    (∀ stCallee,
      checkBindingsCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) (m.params.map (·.name)) b' 0
        bLU bodyOuterProt (m.body.map (·.name)) (ci ++ Lower.collectConstInts m.body)
        (rs ++ Lower.collectRawSlots m.body) inB (ae ++ Lower.arrayElemsOf m.body)
        smH tagsArgs ΓCallee ΓCallee m.body true none false = some stCallee →
      opsDepthSafe (Lower.lowerBindingsP progMethods (bindReadonlyCtorProps props ctorArgs) b' 0
        bLU bodyOuterProt (m.body.map (·.name)) (ci ++ Lower.collectConstInts m.body) smH m.body
        (rs ++ Lower.collectRawSlots m.body) inB (ae ++ Lower.arrayElemsOf m.body) [] true none false).1 pushedSm.length =
      opsDepthSafe (Lower.lowerBindingsP progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) b' 0
        bLU bodyOuterProt (m.body.map (·.name)) (ci ++ Lower.collectConstInts m.body) smH m.body
        (rs ++ Lower.collectRawSlots m.body) inB (ae ++ Lower.arrayElemsOf m.body) [] true none false).1 pushedSm.length) := by
  dsimp only at hC ⊢
  let pushedSm : StackMap := (ΓCallee.map (fun q => some q.1)).reverse
  let tagsArgs : List SlotTag := List.replicate pushedSm.length SlotTag.ref ++ List.replicate (smH.drop pushedSm.length).length SlotTag.dead
  let hpPred : String → Bool := fun n => (Lower.lastUsesLookup lu n).any (fun luIdx => decide (luIdx > idx) && (smH.depth? n).isSome)
  let helperProt := hReads.filter hpPred
  let bodyOuterProt := if helperProt.isEmpty then prot else prot ++ helperProt
  refine ⟨ihB' (m.params.map (·.name)) 0 bLU bodyOuterProt (m.body.map (·.name))
    (ci ++ Lower.collectConstInts m.body) (rs ++ Lower.collectRawSlots m.body)
    inB (ae ++ Lower.arrayElemsOf m.body) smH tagsArgs ΓCallee ΓCallee m.body
    (if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else [])
    true none false hC, ?_⟩
  intro stCallee hBodyCan
  have hNoGssBody := bindingsHaveGetStateScript_eq_false_of_checkCF progMethods
    (bindReadonlyCtorProps props (canonicalCtorArgs props)) (m.params.map (·.name)) b' 0
    bLU bodyOuterProt (m.body.map (·.name)) (ci ++ Lower.collectConstInts m.body)
    (rs ++ Lower.collectRawSlots m.body) inB (ae ++ Lower.arrayElemsOf m.body)
    smH tagsArgs ΓCallee ΓCallee true none false m.body stCallee hBodyCan
  simp only [hNoGssBody, Bool.false_eq_true, ↓reduceIte] at hC
  have hOps1 := (lowerBindingsP_bindReadonlyCtor_eq_subst progMethods props ctorArgs b').2
    0 bLU bodyOuterProt (m.body.map (·.name)) (ci ++ Lower.collectConstInts m.body) smH m.body
    (rs ++ Lower.collectRawSlots m.body) inB (ae ++ Lower.arrayElemsOf m.body) [] true none false hC
  have hOps2 := (lowerBindingsP_bindReadonlyCtor_eq_subst progMethods props (canonicalCtorArgs props) b').2
    0 bLU bodyOuterProt (m.body.map (·.name)) (ci ++ Lower.collectConstInts m.body) smH m.body
    (rs ++ Lower.collectRawSlots m.body) inB (ae ++ Lower.arrayElemsOf m.body) [] true none false hC
  dsimp only [pushedSm, hpPred, helperProt, bodyOuterProt] at hOps1 hOps2 ⊢
  rw [hOps1.1, hOps2.1, opsDepthSafe_subst, opsDepthSafe_subst]

private theorem checkValueCF_methodCall_congr_abstract
    (pm : List ANFMethod) (p1 p2 p0 : List ANFProperty)
    (pns : List String) (b idx : Nat) (lu : List (String × Nat))
    (prot lb : List String) (ci : List (String × Int)) (rs : List String)
    (inB : Bool) (ae : List (String × List String))
    (sm : StackMap) (tags : List SlotTag) (G GP : List (String × ValType))
    (bn obj method : String) (args : List String) (inH : Bool) (dA : Option Lower.DeclaredArm)
    (hHide1 : ∀ m n s, Lower.hideCallerSlots pm p1 m n s = Lower.hideCallerSlots pm p0 m n s)
    (hHide2 : ∀ m n s, Lower.hideCallerSlots pm p2 m n s = Lower.hideCallerSlots pm p0 m n s)
    (hHR1 : ∀ m, Lower.helperOuterReads pm p1 m = Lower.helperOuterReads pm p0 m)
    (hHR2 : ∀ m, Lower.helperOuterReads pm p2 m = Lower.helperOuterReads pm p0 m)
    (hLU1 : ∀ bs l, Lower.extendLastUsesForHelpers pm p1 bs l = Lower.extendLastUsesForHelpers pm p0 bs l)
    (hLU2 : ∀ bs l, Lower.extendLastUsesForHelpers pm p2 bs l = Lower.extendLastUsesForHelpers pm p0 bs l)
    (hBody : ∀ m ΓCallee smPostObj tagsPostObj pushedPh smOuter tagsOuter,
      Lower.lookupMethod pm method = some m →
      m.isPublic = false →
      ¬(args.length > m.params.length) →
      initialParamTypes? m.params = some ΓCallee →
      (match sm.depth? obj with
       | some dObj => smPostObj = (Lower.bringToTop sm obj true).2.popN 1 ∧ tagsPostObj = tags.eraseIdx dObj
       | none => smPostObj = sm ∧ tagsPostObj = tags) →
      checkMethodCallArgs idx lu prot args G args (ΓCallee.map (fun q => (q.1 ++ "#@arg", q.2))) [] smPostObj tagsPostObj = some (pushedPh, smOuter, tagsOuter) →
      let pushedSm := (ΓCallee.map (fun q => some q.1)).reverse
      let smH := (Lower.hideCallerSlots pm p0 m args.length (pushedSm ++ smOuter)).1
      let tagsArgs := List.replicate pushedSm.length SlotTag.ref ++ List.replicate (smH.drop pushedSm.length).length SlotTag.dead
      let bLU := Lower.extendLastUsesForHelpers pm p0 m.body (Lower.computeLastUses m.body)
      let hpPred : String → Bool := fun n => (Lower.lastUsesLookup lu n).any (fun lu' => decide (lu' > idx) && (smH.depth? n).isSome)
      let hProt := (Lower.helperOuterReads pm p0 m).filter hpPred
      let bProt := if hProt.isEmpty then prot else prot ++ hProt
      checkBindingsCF pm p1 (m.params.map (·.name)) b 0 bLU bProt (m.body.map (·.name))
        (ci ++ Lower.collectConstInts m.body) (rs ++ Lower.collectRawSlots m.body) inB
        (ae ++ Lower.arrayElemsOf m.body) smH tagsArgs ΓCallee ΓCallee m.body true none false =
      checkBindingsCF pm p2 (m.params.map (·.name)) b 0 bLU bProt (m.body.map (·.name))
        (ci ++ Lower.collectConstInts m.body) (rs ++ Lower.collectRawSlots m.body) inB
        (ae ++ Lower.arrayElemsOf m.body) smH tagsArgs ΓCallee ΓCallee m.body true none false ∧
      (∀ stCallee,
        checkBindingsCF pm p2 (m.params.map (·.name)) b 0 bLU bProt (m.body.map (·.name))
          (ci ++ Lower.collectConstInts m.body) (rs ++ Lower.collectRawSlots m.body) inB
          (ae ++ Lower.arrayElemsOf m.body) smH tagsArgs ΓCallee ΓCallee m.body true none false = some stCallee →
        opsDepthSafe (Lower.lowerBindingsP pm p1 b 0 bLU bProt (m.body.map (·.name))
          (ci ++ Lower.collectConstInts m.body) smH m.body (rs ++ Lower.collectRawSlots m.body) inB
          (ae ++ Lower.arrayElemsOf m.body) [] true none false).1 pushedSm.length =
        opsDepthSafe (Lower.lowerBindingsP pm p2 b 0 bLU bProt (m.body.map (·.name))
          (ci ++ Lower.collectConstInts m.body) smH m.body (rs ++ Lower.collectRawSlots m.body) inB
          (ae ++ Lower.arrayElemsOf m.body) [] true none false).1 pushedSm.length)) :
    checkValueCF pm p1 pns (b + 1) idx lu prot lb ci rs inB ae sm tags G GP bn (.methodCall obj method args) inH dA =
    checkValueCF pm p2 pns (b + 1) idx lu prot lb ci rs inB ae sm tags G GP bn (.methodCall obj method args) inH dA := by
  rw [checkValueCF.eq_13, checkValueCF.eq_13]
  cases hNotP : pns.contains bn with
  | true => simp
  | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases hLook : Lower.lookupMethod pm method with
      | none => rfl
      | some m =>
          dsimp only
          cases hPub : m.isPublic with
          | true => simp
          | false =>
              simp only [Bool.false_eq_true, ↓reduceIte]
              by_cases hSur : args.length > m.params.length
              · simp only [hSur, ↓reduceIte]
              · simp only [hSur, ↓reduceIte]
                split
                · rfl
                · cases hΓC : initialParamTypes? m.params with
                  | none => simp
                  | some ΓCallee =>
                      cases hRev : m.body.reverse with
                      | nil => simp
                      | cons lastB revRest =>
                          rcases lastB with ⟨lastName, _, _⟩
                          dsimp only
                          cases hO : sm.depth? obj with
                          | none =>
                              cases hArgs : checkMethodCallArgs idx lu prot args G args (ΓCallee.map (fun q => (q.1 ++ "#@arg", q.2))) [] sm tags with
                              | none => rfl
                              | some tri =>
                                  rcases tri with ⟨pushedPh, smOuter, tagsOuter⟩
                                  dsimp only
                                  rw [hHide1, hHide2, hHR1, hHR2, hLU1, hLU2]
                                  have ⟨hB, hO'⟩ := hBody m ΓCallee sm tags pushedPh smOuter tagsOuter hLook hPub hSur hΓC (by simp [hO]) hArgs
                                  rw [list_filter_ext_pc (Lower.helperOuterReads pm p0 m) _ (fun n => (Lower.lastUsesLookup lu n).any (fun lu' => decide (lu' > idx) && ((Lower.hideCallerSlots pm p0 m args.length ((ΓCallee.map (fun q => some q.1)).reverse ++ smOuter)).1.depth? n).isSome)) (fun n => by cases hL : Lower.lastUsesLookup lu n <;> simp [hL])]
                                  rw [hB]
                                  cases hCan : checkBindingsCF pm p2 _ b 0 _ _ _ _ _ inB _ _ _ ΓCallee ΓCallee m.body true none false with
                                  | none => rfl
                                  | some stCallee => rw [hO' stCallee hCan]
                          | some dObj =>
                              cases hArgs : checkMethodCallArgs idx lu prot args G args (ΓCallee.map (fun q => (q.1 ++ "#@arg", q.2))) [] ((Lower.bringToTop sm obj true).2.popN 1) (tags.eraseIdx dObj) with
                              | none => rfl
                              | some tri =>
                                  rcases tri with ⟨pushedPh, smOuter, tagsOuter⟩
                                  dsimp only
                                  rw [hHide1, hHide2, hHR1, hHR2, hLU1, hLU2]
                                  have ⟨hB, hO'⟩ := hBody m ΓCallee ((Lower.bringToTop sm obj true).2.popN 1) (tags.eraseIdx dObj) pushedPh smOuter tagsOuter hLook hPub hSur hΓC (by simp [hO]) hArgs
                                  rw [list_filter_ext_pc (Lower.helperOuterReads pm p0 m) _ (fun n => (Lower.lastUsesLookup lu n).any (fun lu' => decide (lu' > idx) && ((Lower.hideCallerSlots pm p0 m args.length ((ΓCallee.map (fun q => some q.1)).reverse ++ smOuter)).1.depth? n).isSome)) (fun n => by cases hL : Lower.lastUsesLookup lu n <;> simp [hL])]
                                  rw [hB]
                                  cases hCan : checkBindingsCF pm p2 _ b 0 _ _ _ _ _ inB _ _ _ ΓCallee ΓCallee m.body true none false with
                                  | none => rfl
                                  | some stCallee => rw [hO' stCallee hCan]

private theorem checkValueCF_congr_methodCall
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (ctorArgs : Nat → PushVal)
    (budget : Nat)
    (ihPrev : ∀ b', b' < budget →
      ∀ pns idx lu prot lb ci rs inB ae sm tags Γ ΓP bs sp inH dA inL,
        checkNoForeignPHVal.checkNoForeignPHBindings progMethods props b' idx lu prot lb ci sm bs rs inB ae sp inH dA inL = true →
        checkBindingsCF progMethods (bindReadonlyCtorProps props ctorArgs) pns b' idx lu prot lb ci rs inB ae sm tags Γ ΓP bs inH dA inL =
        checkBindingsCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns b' idx lu prot lb ci rs inB ae sm tags Γ ΓP bs inH dA inL)
    (pns : List String) (idx : Nat) (lu : List (String × Nat)) (prot lb : List String)
    (ci : List (String × Int)) (rs : List String) (inB : Bool) (ae : List (String × List String))
    (sm : StackMap) (tags : List SlotTag) (Γ ΓP : List (String × ValType)) (bn : String)
    (obj method : String) (args : List String) (sp : List String) (inH : Bool) (dA : Option Lower.DeclaredArm)
    (hC : checkNoForeignPHVal progMethods props budget idx lu prot lb ci sm bn (.methodCall obj method args) rs inB ae sp inH dA = true) :
    checkValueCF progMethods (bindReadonlyCtorProps props ctorArgs) pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bn (.methodCall obj method args) inH dA =
    checkValueCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bn (.methodCall obj method args) inH dA := by
  cases budget with
  | zero => rw [checkValueCF.eq_12, checkValueCF.eq_12]
  | succ b' =>
      apply checkValueCF_methodCall_congr_abstract progMethods
        (bindReadonlyCtorProps props ctorArgs) (bindReadonlyCtorProps props (canonicalCtorArgs props)) props
        pns b' idx lu prot lb ci rs inB ae sm tags Γ ΓP bn obj method args inH dA
        (fun m n s => bindReadonlyCtorProps_hideCallerSlots progMethods props ctorArgs m n s)
        (fun m n s => bindReadonlyCtorProps_hideCallerSlots progMethods props (canonicalCtorArgs props) m n s)
        (fun m => bindReadonlyCtorProps_helperOuterReads progMethods props ctorArgs m)
        (fun m => bindReadonlyCtorProps_helperOuterReads progMethods props (canonicalCtorArgs props) m)
        (fun bs l => bindReadonlyCtorProps_extendLastUses progMethods props ctorArgs bs l)
        (fun bs l => bindReadonlyCtorProps_extendLastUses progMethods props (canonicalCtorArgs props) bs l)
      intro m ΓCallee smPostObj tagsPostObj pushedPh smOuter tagsOuter hLook hPub hSur hΓC hObjEq hArgs
      unfold checkNoForeignPHVal at hC
      simp only [hLook, hPub, hSur, Bool.false_or, Bool.false_eq_true, decide_false, ↓reduceIte] at hC
      have hPostSm : (match sm.depth? obj with | some _ => (Lower.bringToTop sm obj true).2.popN 1 | none => sm) = smPostObj := by
        cases hO : sm.depth? obj with
        | none => simp [hO] at hObjEq; exact hObjEq.1.symm
        | some dObj => simp [hO] at hObjEq; exact hObjEq.1.symm
      rw [hPostSm, checkMethodCallArgs_smArgs_eq idx lu prot args Γ m ΓCallee smPostObj tagsPostObj pushedPh smOuter tagsOuter hΓC hArgs] at hC
      let smH := (Lower.hideCallerSlots progMethods props m args.length ((ΓCallee.map (fun q => some q.1)).reverse ++ smOuter)).1
      let hpPred : String → Bool := fun n => (Lower.lastUsesLookup lu n).any (fun lu' => decide (lu' > idx) && (smH.depth? n).isSome)
      rw [list_filter_ext_pc (Lower.helperOuterReads progMethods props m) _ hpPred (fun n => by cases hL : Lower.lastUsesLookup lu n <;> simp [hpPred, smH, hL])] at hC
      exact checkValueCF_congr_methodCall_body progMethods props ctorArgs b' (ihPrev b' (Nat.lt_succ_self b'))
        idx lu prot ci rs inB ae m ΓCallee smH
        (Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body))
        (Lower.helperOuterReads progMethods props m) hC

private theorem checkValueCF_loop_congr_abstract
    (pm : List ANFMethod) (p1 p2 p0 : List ANFProperty)
    (pns : List String) (budget idx : Nat) (lu : List (String × Nat))
    (prot lb : List String) (ci : List (String × Int)) (rs : List String)
    (inB : Bool) (ae : List (String × List String))
    (sm : StackMap) (tags : List SlotTag) (Γ ΓP : List (String × ValType)) (bn : String)
    (count : Nat) (body : List ANFBinding) (iterVar : String) (start step : Int)
    (inH : Bool) (dA : Option Lower.DeclaredArm)
    (hH1 : Lower.bodyHelperOuterRefs pm p1 body iterVar = Lower.bodyHelperOuterRefs pm p0 body iterVar)
    (hH2 : Lower.bodyHelperOuterRefs pm p2 body iterVar = Lower.bodyHelperOuterRefs pm p0 body iterVar)
    (hLU1 : Lower.extendLastUsesForHelpers pm p1 body (Lower.computeLastUses body) = Lower.extendLastUsesForHelpers pm p0 body (Lower.computeLastUses body))
    (hLU2 : Lower.extendLastUsesForHelpers pm p2 body (Lower.computeLastUses body) = Lower.extendLastUsesForHelpers pm p0 body (Lower.computeLastUses body))
    (hLoopEq :
      Lower.bindingsHaveGetStateScript body = false →
      let baseOuterRefs := Lower.bodyOuterRefs body iterVar
      let helperOuterRefs := Lower.bodyHelperOuterRefs pm p0 body iterVar
      let outerRefs := match helperOuterRefs with | [] => baseOuterRefs | _ :: _ => baseOuterRefs ++ helperOuterRefs.filter (fun r => !Lower.listContains baseOuterRefs r)
      let naturalLU := Lower.extendLastUsesForHelpers pm p0 body (Lower.computeLastUses body)
      let nonFinalLU := Lower.clampLastUsesForOuter naturalLU outerRefs body.length
      let usedAfterLoop := outerRefs.filter fun r =>
        Lower.listContains prot r || (Lower.lastUsesLookup lu r).any (fun idx' => decide (idx' > idx))
      let finalLU := match usedAfterLoop with | [] => naturalLU | _ :: _ => Lower.clampLastUsesForOuter naturalLU usedAfterLoop body.length
      let loopLocal := lb ++ body.map (·.name)
      checkLoopItersCF pm p1 pns budget finalLU nonFinalLU loopLocal ci rs inB ae body iterVar count sm tags Γ ΓP count start step inH dA =
      checkLoopItersCF pm p2 pns budget finalLU nonFinalLU loopLocal ci rs inB ae body iterVar count sm tags Γ ΓP count start step inH dA) :
    checkValueCF pm p1 pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bn (.loop count body iterVar start step) inH dA =
    checkValueCF pm p2 pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bn (.loop count body iterVar start step) inH dA := by
  rw [checkValueCF.eq_14, checkValueCF.eq_14]
  cases hNotP : pns.contains bn with
  | true => simp
  | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases hIter : pns.contains iterVar with
      | true => simp
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          cases hGss : Lower.bindingsHaveGetStateScript body with
          | true => simp
          | false =>
              simp only [Bool.false_eq_true, ↓reduceIte]
              rw [hH1, hH2, hLU1, hLU2]
              have hEq := hLoopEq hGss
              dsimp only at hEq
              cases hHor : Lower.bodyHelperOuterRefs pm p0 body iterVar with
              | nil =>
                  simp only [hHor] at hEq ⊢
                  rw [list_filter_ext_pc (Lower.bodyOuterRefs body iterVar) _ (fun r => Lower.listContains prot r || (Lower.lastUsesLookup lu r).any (fun idx' => decide (idx' > idx))) (fun r => by cases hL : Lower.lastUsesLookup lu r <;> simp [hL])]
                  cases hU : List.filter (fun r => Lower.listContains prot r || (Lower.lastUsesLookup lu r).any (fun idx' => decide (idx' > idx))) (Lower.bodyOuterRefs body iterVar) <;>
                    (simp only [hU] at hEq ⊢; rw [hEq])
              | cons h0 hs =>
                  simp only [hHor] at hEq ⊢
                  rw [list_filter_ext_pc (Lower.bodyOuterRefs body iterVar ++ (h0 :: hs).filter (fun r => !Lower.listContains (Lower.bodyOuterRefs body iterVar) r)) _ (fun r => Lower.listContains prot r || (Lower.lastUsesLookup lu r).any (fun idx' => decide (idx' > idx))) (fun r => by cases hL : Lower.lastUsesLookup lu r <;> simp [hL])]
                  cases hU : List.filter (fun r => Lower.listContains prot r || (Lower.lastUsesLookup lu r).any (fun idx' => decide (idx' > idx))) (Lower.bodyOuterRefs body iterVar ++ (h0 :: hs).filter (fun r => !Lower.listContains (Lower.bodyOuterRefs body iterVar) r)) <;>
                    (simp only [hU] at hEq ⊢; rw [hEq])

private theorem checkValueCF_ifVal_congr_abstract
    (pm : List ANFMethod) (p1 p2 p0 : List ANFProperty)
    (pns : List String) (budget idx : Nat) (lu : List (String × Nat))
    (prot lb : List String) (ci : List (String × Int)) (rs : List String)
    (inB : Bool) (ae : List (String × List String))
    (sm : StackMap) (tags : List SlotTag) (Γ ΓP : List (String × ValType)) (bn : String)
    (cond : String) (thn els : List ANFBinding) (results : List String)
    (inH : Bool) (dA : Option Lower.DeclaredArm)
    (hLU1T : Lower.extendLastUsesForHelpers pm p1 thn (Lower.computeLastUses thn) = Lower.extendLastUsesForHelpers pm p0 thn (Lower.computeLastUses thn))
    (hLU2T : Lower.extendLastUsesForHelpers pm p2 thn (Lower.computeLastUses thn) = Lower.extendLastUsesForHelpers pm p0 thn (Lower.computeLastUses thn))
    (hLU1E : Lower.extendLastUsesForHelpers pm p1 els (Lower.computeLastUses els) = Lower.extendLastUsesForHelpers pm p0 els (Lower.computeLastUses els))
    (hLU2E : Lower.extendLastUsesForHelpers pm p2 els (Lower.computeLastUses els) = Lower.extendLastUsesForHelpers pm p0 els (Lower.computeLastUses els))
    (hPost : ∀ smB tB stT stE iP,
      checkIfValPost smB tB Γ ΓP lb bn thn els results stT stE p1 iP =
      checkIfValPost smB tB Γ ΓP lb bn thn els results stT stE p2 iP)
    (hArms : ∀ dCond,
      let cCond := !Lower.listContains prot cond && Lower.isLastUse lu cond idx
      let smBranch := (Lower.loadRefLive sm cond idx lu prot).2.popN 1
      let tagsBranch := (bringToTopTags tags dCond .ref cCond).drop 1
      let innerProt :=
        if results.isEmpty then Lower.computeBranchProtected smBranch lu idx prot
        else Lower.computeBranchProtected smBranch lu idx prot ++ results.filter (fun n => (smBranch.depth? n).isSome)
      let armDeclared := mkArmDeclared inH smBranch results dA
      checkBindingsCF pm p1 pns budget 0 (Lower.extendLastUsesForHelpers pm p0 thn (Lower.computeLastUses thn))
        innerProt (thn.map (·.name)) ci rs true ae smBranch tagsBranch Γ ΓP thn inH armDeclared false =
      checkBindingsCF pm p2 pns budget 0 (Lower.extendLastUsesForHelpers pm p0 thn (Lower.computeLastUses thn))
        innerProt (thn.map (·.name)) ci rs true ae smBranch tagsBranch Γ ΓP thn inH armDeclared false ∧
      checkBindingsCF pm p1 pns budget 0 (Lower.extendLastUsesForHelpers pm p0 els (Lower.computeLastUses els))
        innerProt (els.map (·.name)) ci rs true ae smBranch tagsBranch Γ ΓP els inH armDeclared false =
      checkBindingsCF pm p2 pns budget 0 (Lower.extendLastUsesForHelpers pm p0 els (Lower.computeLastUses els))
        innerProt (els.map (·.name)) ci rs true ae smBranch tagsBranch Γ ΓP els inH armDeclared false) :
    checkValueCF pm p1 pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bn (.ifVal cond thn els results) inH dA =
    checkValueCF pm p2 pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bn (.ifVal cond thn els results) inH dA := by
  rw [checkValueCF.eq_15, checkValueCF.eq_15]
  cases hNotP : pns.contains bn with
  | true => simp
  | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases hDC : sm.depth? cond with
      | none => rfl
      | some dCond =>
          cases hTC : lookupType Γ cond with
          | none => rfl
          | some tc =>
              cases tc with
              | tInt | tBytes => rfl
              | tBool =>
                  dsimp only
                  cases hTag : (tags[dCond]? == some SlotTag.ref) with
                  | false => simp
                  | true =>
                      simp only [↓reduceIte]
                      rw [hLU1T, hLU2T, hLU1E, hLU2E]
                      have ⟨hT, hE⟩ := hArms dCond
                      cases results with
                      | nil =>
                          simp only [List.isEmpty_nil, ↓reduceIte] at hT hE
                          rw [hT, hE]
                          generalize checkBindingsCF pm p2 pns budget 0 _ _ _ ci rs true ae _ _ Γ ΓP thn inH _ false = rThn
                          generalize checkBindingsCF pm p2 pns budget 0 _ _ _ ci rs true ae _ _ Γ ΓP els inH _ false = rEls
                          cases rThn with | none => rfl | some stThnBody =>
                          cases rEls with | none => rfl | some stElsBody =>
                          dsimp only
                          cases removeConsumedTagsGo stThnBody.sm stThnBody.tags (Lower.drainBranchPrivateResidueDepths ((Lower.loadRefLive sm cond idx lu prot).2.popN 1).names stThnBody.sm) with | none => rfl | some pT =>
                          cases removeConsumedTagsGo stElsBody.sm stElsBody.tags (Lower.drainBranchPrivateResidueDepths ((Lower.loadRefLive sm cond idx lu prot).2.popN 1).names stElsBody.sm) with | none => rfl | some pE =>
                          rcases pT with ⟨smThn, tagsThn⟩; rcases pE with ⟨smEls, tagsEls⟩
                          exact hPost _ _ _ _ _
                      | cons r0 rs' =>
                          simp only [List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte] at hT hE
                          rw [hT, hE]
                          generalize checkBindingsCF pm p2 pns budget 0 _ _ _ ci rs true ae _ _ Γ ΓP thn inH _ false = rThn
                          generalize checkBindingsCF pm p2 pns budget 0 _ _ _ ci rs true ae _ _ Γ ΓP els inH _ false = rEls
                          cases rThn with | none => rfl | some stThnBody =>
                          cases rEls with | none => rfl | some stElsBody =>
                          dsimp only
                          cases removeConsumedTagsGo stThnBody.sm stThnBody.tags (Lower.drainBranchPrivateResidueDepths ((Lower.loadRefLive sm cond idx lu prot).2.popN 1).names stThnBody.sm) with | none => rfl | some pT =>
                          cases removeConsumedTagsGo stElsBody.sm stElsBody.tags (Lower.drainBranchPrivateResidueDepths ((Lower.loadRefLive sm cond idx lu prot).2.popN 1).names stElsBody.sm) with | none => rfl | some pE =>
                          rcases pT with ⟨smThn, tagsThn⟩; rcases pE with ⟨smEls, tagsEls⟩
                          exact hPost _ _ _ _ _

theorem checkBindingsCF_congr_bindReadonlyCtor
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (ctorArgs : Nat → PushVal)
    (hSup : allUnboundReadonlySupported props = true)
    (hDistinct : (props.map (·.name)).Nodup)
    (hValid : ReadonlyCtorArgsValid props ctorArgs) :
    ∀ budget,
    (∀ pns idx lu prot lb ci rs inB ae sm tags Γ ΓP bn v sp inH dA,
      checkNoForeignPHVal progMethods props budget idx lu prot lb ci sm bn v rs inB ae sp inH dA = true →
      checkValueCF progMethods (bindReadonlyCtorProps props ctorArgs) pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bn v inH dA =
      checkValueCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bn v inH dA) ∧
    (∀ pns idx lu prot lb ci rs inB ae sm tags Γ ΓP bs sp inH dA inL,
      checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget idx lu prot lb ci sm bs rs inB ae sp inH dA inL = true →
      checkBindingsCF progMethods (bindReadonlyCtorProps props ctorArgs) pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bs inH dA inL =
      checkBindingsCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bs inH dA inL) := by
  have hCanValid := canonicalCtorArgs_valid props hSup
  have hSameType : ∀ (pr : ANFProperty), pr ∈ props → pr.readonly = true → pr.initialValue = none →
      constValType? (pushValToConst (ctorArgs (ctorParamIndexOf props pr.name))) =
      constValType? (pushValToConst (canonicalCtorArgs props (ctorParamIndexOf props pr.name))) := by
    intro pr hMem hRo hInit
    have hIdx := unboundCtorProps_get_of_mem_nodup props hDistinct pr hMem hInit
    have h1 := (hValid _ pr hIdx hRo).1
    have h2 := (hCanValid _ pr hIdx hRo).1
    rw [constValType?_pushValToConst _ _ h1, constValType?_pushValToConst _ _ h2]
  have hStep : ∀ budget,
      (∀ b', b' < budget →
        ∀ pns idx lu prot lb ci rs inB ae sm tags Γ ΓP bs sp inH dA inL,
          checkNoForeignPHVal.checkNoForeignPHBindings progMethods props b' idx lu prot lb ci sm bs rs inB ae sp inH dA inL = true →
          checkBindingsCF progMethods (bindReadonlyCtorProps props ctorArgs) pns b' idx lu prot lb ci rs inB ae sm tags Γ ΓP bs inH dA inL =
          checkBindingsCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns b' idx lu prot lb ci rs inB ae sm tags Γ ΓP bs inH dA inL) →
      (∀ pns idx lu prot lb ci rs inB ae sm tags Γ ΓP bn v sp inH dA,
        checkNoForeignPHVal progMethods props budget idx lu prot lb ci sm bn v rs inB ae sp inH dA = true →
        checkValueCF progMethods (bindReadonlyCtorProps props ctorArgs) pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bn v inH dA =
        checkValueCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bn v inH dA) ∧
      (∀ pns idx lu prot lb ci rs inB ae sm tags Γ ΓP bs sp inH dA inL,
        checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget idx lu prot lb ci sm bs rs inB ae sp inH dA inL = true →
        checkBindingsCF progMethods (bindReadonlyCtorProps props ctorArgs) pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bs inH dA inL =
        checkBindingsCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bs inH dA inL) := by
    intro budget ihPrev
    have hVal : ∀ sz, ∀ v : ANFValue, sizeOf v ≤ sz →
        ∀ pns idx lu prot lb ci rs inB ae sm tags Γ ΓP bn sp inH dA,
          checkNoForeignPHVal progMethods props budget idx lu prot lb ci sm bn v rs inB ae sp inH dA = true →
          checkValueCF progMethods (bindReadonlyCtorProps props ctorArgs) pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bn v inH dA =
          checkValueCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bn v inH dA := by
      refine nat_strong_ind fun sz ihV v hSz pns idx lu prot lb ci rs inB ae sm tags Γ ΓP bn sp inH dA hC => ?_
      have hBs : ∀ bs : List ANFBinding, sizeOf bs < sz →
          ∀ pns' idx' lu' prot' lb' ci' sm' tags' Γ' ΓP' inB' sp' inH' dA' inL',
            checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget idx' lu' prot' lb' ci' sm' bs rs inB' ae sp' inH' dA' inL' = true →
            checkBindingsCF progMethods (bindReadonlyCtorProps props ctorArgs) pns' budget idx' lu' prot' lb' ci' rs inB' ae sm' tags' Γ' ΓP' bs inH' dA' inL' =
            checkBindingsCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns' budget idx' lu' prot' lb' ci' rs inB' ae sm' tags' Γ' ΓP' bs inH' dA' inL' := by
        intro bs; induction bs with
        | nil => intro _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _; rw [checkBindingsCF.eq_1, checkBindingsCF.eq_1]
        | cons b rest ihB =>
            intro hBLt pns' idx' lu' prot' lb' ci' sm' tags' Γ' ΓP' inB' sp' inH' dA' inL' hBC
            rcases b with ⟨nm, bv, src⟩
            unfold checkNoForeignPHVal.checkNoForeignPHBindings at hBC
            simp only [Bool.and_eq_true] at hBC
            rw [checkBindingsCF.eq_2, checkBindingsCF.eq_2]
            have hValEq := ihV (sizeOf bv) (by simp at hBLt; omega) bv (Nat.le_refl _) pns' idx' lu' prot' lb' ci' rs inB' ae sm' tags' Γ' ΓP' nm
              (if Lower.valueHasGetStateScript bv then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ sp' else []) inH' dA' hBC.1
            rw [hValEq]
            cases hCan : checkValueCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns' budget idx' lu' prot' lb' ci' rs inB' ae sm' tags' Γ' ΓP' nm bv inH' dA' with
            | none => rfl
            | some st1 =>
                have hNoGss := valueHasGetStateScript_eq_false_of_checkCF progMethods
                  (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns' budget idx' lu' prot' lb' ci'
                  rs inB' ae sm' tags' Γ' ΓP' nm inH' dA' bv st1 hCan
                have hSmCan := lowerValueP_sm_eq_of_checkCF progMethods
                  (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns' budget idx' lu' prot' lb' ci'
                  rs inB' ae sm' tags' Γ' ΓP' nm bv st1 inH' dA' hCan
                simp only [hNoGss, Bool.false_eq_true, ↓reduceIte] at hBC
                have hLowEq := (lowerBindingsP_bindReadonlyCtor_eq_subst progMethods props (canonicalCtorArgs props) budget).1
                  idx' lu' prot' lb' ci' sm' nm bv rs inB' ae [] inH' dA' hBC.1
                dsimp only at hLowEq hSmCan
                have hSm0 : (Lower.lowerValueP progMethods props budget idx' lu' prot' lb' ci' sm' nm bv rs inB' ae [] inH' dA').2.1 = st1.sm := by
                  rw [← congrArg Prod.fst hLowEq.2]; exact hSmCan.1
                have hLb0 : (Lower.lowerValueP progMethods props budget idx' lu' prot' lb' ci' sm' nm bv rs inB' ae [] inH' dA').2.2 = st1.lb := by
                  rw [← congrArg Prod.snd hLowEq.2]; exact hSmCan.2
                rw [hSm0, hLb0] at hBC
                cases inL' with
                | true =>
                    simp only [↓reduceIte] at hBC ⊢
                    exact ihB (by simp at hBLt; omega) pns' (idx' + 1) lu' prot' st1.lb ci'
                      (Lower.dropRebindPredecessors dA' nm st1.sm).2
                      (dropRebindPredecessorsTags dA' nm st1.sm st1.tags) st1.Γ st1.ΓP inB' sp' inH' dA' true hBC.2
                | false =>
                    simp only [Bool.false_eq_true, ↓reduceIte] at hBC ⊢
                    exact ihB (by simp at hBLt; omega) pns' (idx' + 1) lu' prot' st1.lb ci'
                      st1.sm st1.tags st1.Γ st1.ΓP inB' sp' inH' dA' false hBC.2
      cases v with
      | loadProp n =>
          rw [checkValueCF.eq_2, checkValueCF.eq_2]
          cases hNotP : pns.contains bn with
          | true => rfl
          | false =>
              simp only [Bool.false_eq_true, ↓reduceIte]
              cases hDep : sm.depth? n with
              | some _ => rfl
              | none =>
                  simp only [bindReadonlyCtorProps_find?]
                  cases hF : props.find? (·.name = n) with
                  | none => rfl
                  | some pr =>
                      have hMem := List.mem_of_find?_eq_some hF
                      simp only [Option.map_some]
                      cases hRo : pr.readonly with
                      | false => simp
                      | true =>
                          cases hIv : pr.initialValue with
                          | some _ => simp
                          | none =>
                              simp only [Option.isNone_none, Bool.and_true, ↓reduceIte]
                              rw [constVal?_pushValToConst, constVal?_pushValToConst,
                                  hSameType pr hMem hRo hIv]
                              cases constValType? (pushValToConst (canonicalCtorArgs props (ctorParamIndexOf props pr.name))) <;> rfl
      | methodCall obj method args =>
          exact checkValueCF_congr_methodCall progMethods props ctorArgs budget ihPrev
            pns idx lu prot lb ci rs inB ae sm tags Γ ΓP bn obj method args sp inH dA hC
      | loop count body iterVar start step =>
          apply checkValueCF_loop_congr_abstract progMethods
            (bindReadonlyCtorProps props ctorArgs) (bindReadonlyCtorProps props (canonicalCtorArgs props)) props
            pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bn count body iterVar start step inH dA
            (bindReadonlyCtorProps_bodyHelperOuterRefs progMethods props ctorArgs body iterVar)
            (bindReadonlyCtorProps_bodyHelperOuterRefs progMethods props (canonicalCtorArgs props) body iterVar)
            (bindReadonlyCtorProps_extendLastUses progMethods props ctorArgs body _)
            (bindReadonlyCtorProps_extendLastUses progMethods props (canonicalCtorArgs props) body _)
          intro hNoGssL
          unfold checkNoForeignPHVal at hC
          simp only [hNoGssL, Bool.false_eq_true, ↓reduceIte] at hC
          let outerRefs := match Lower.bodyHelperOuterRefs progMethods props body iterVar with
            | [] => Lower.bodyOuterRefs body iterVar
            | _ :: _ => Lower.bodyOuterRefs body iterVar ++ (Lower.bodyHelperOuterRefs progMethods props body iterVar).filter (fun r => !Lower.listContains (Lower.bodyOuterRefs body iterVar) r)
          rw [list_filter_ext_pc outerRefs _ (fun r => Lower.listContains prot r || (Lower.lastUsesLookup lu r).any (fun idx' => decide (idx' > idx))) (fun r => by cases hL : Lower.lastUsesLookup lu r <;> simp [hL])] at hC
          have hLoop : ∀ (fLU nfLU : List (String × Nat)) (lLoc : List String) n smCur tagsCur ΓCur ΓPCur,
              checkNoForeignPHVal.checkNoForeignPHLoop progMethods props budget fLU nfLU lLoc ci body iterVar count smCur n rs inB ae start step [] inH dA = true →
              checkLoopItersCF progMethods (bindReadonlyCtorProps props ctorArgs) pns budget fLU nfLU lLoc ci rs inB ae body iterVar count smCur tagsCur ΓCur ΓPCur n start step inH dA =
              checkLoopItersCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns budget fLU nfLU lLoc ci rs inB ae body iterVar count smCur tagsCur ΓCur ΓPCur n start step inH dA := by
            intro fLU nfLU lLoc n; induction n with
            | zero => intro _ _ _ _ _; rw [checkLoopItersCF.eq_1, checkLoopItersCF.eq_1]
            | succ rem ihN =>
                intro smCur tagsCur ΓCur ΓPCur hLC
                unfold checkNoForeignPHVal.checkNoForeignPHLoop at hLC
                simp only [Bool.and_eq_true] at hLC
                rw [checkLoopItersCF.eq_2, checkLoopItersCF.eq_2]
                dsimp only
                have hBodyEq := hBs body (by simp at hSz; omega) pns 0 (if rem == 0 then fLU else nfLU) [] lLoc ci (smCur.push iterVar)
                  (.param :: maskParam smCur tagsCur iterVar) (ΓCur.filter (fun p => p.1 != iterVar))
                  ((iterVar, .tInt) :: ΓPCur) inB [] inH dA true hLC.1
                rw [hBodyEq]
                cases hBodyCan : checkBindingsCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props))
                    pns budget 0 (if rem == 0 then fLU else nfLU) [] lLoc ci rs inB ae (smCur.push iterVar)
                    (.param :: maskParam smCur tagsCur iterVar) (ΓCur.filter (fun p => p.1 != iterVar))
                    ((iterVar, .tInt) :: ΓPCur) body inH dA true with
                | none => rfl
                | some stBody =>
                    have hSmCan := lowerBindingsP_sm_eq_of_checkCF progMethods
                      (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns budget 0 (if rem == 0 then fLU else nfLU) [] lLoc ci
                      rs inB ae (smCur.push iterVar) (.param :: maskParam smCur tagsCur iterVar)
                      (ΓCur.filter (fun p => p.1 != iterVar)) ((iterVar, .tInt) :: ΓPCur) body stBody
                      inH dA true hBodyCan
                    have hLowEq := (lowerBindingsP_bindReadonlyCtor_eq_subst progMethods props (canonicalCtorArgs props) budget).2
                      0 (if rem == 0 then fLU else nfLU) [] lLoc ci (smCur.push iterVar) body rs inB ae [] inH dA true hLC.1
                    dsimp only at hLowEq
                    have hSm0 : (Lower.lowerBindingsP progMethods props budget 0 (if rem == 0 then fLU else nfLU) [] lLoc ci (smCur.push iterVar) body rs inB ae [] inH dA true).2 = stBody.sm := by
                      rw [← hLowEq.2, hSmCan]
                    rw [hSm0] at hLC
                    have hIterEq : (Lower.iterVarCleanup stBody.sm iterVar inH (smCur.countName iterVar)).2 =
                        (if (if inH then decide (stBody.sm.countName iterVar > smCur.countName iterVar) else (stBody.sm.depth? iterVar).isSome) = true then
                          match stBody.sm.depth? iterVar with | some d => (stBody.sm.removeAtDepth d, stBody.tags.eraseIdx d) | none => (stBody.sm, stBody.tags)
                        else (stBody.sm, stBody.tags)).1 := by
                      unfold Lower.iterVarCleanup
                      dsimp only
                      cases hOwn : (if inH then decide (stBody.sm.countName iterVar > smCur.countName iterVar) else (stBody.sm.depth? iterVar).isSome) with
                      | false => rfl
                      | true =>
                          simp only [↓reduceIte]
                          cases hD : stBody.sm.depth? iterVar with
                          | none => rfl
                          | some d => unfold Lower.dropSlotAtDepth; rfl
                    rw [hIterEq] at hLC
                    exact ihN _ _ _ _ hLC.2
          exact hLoop _ _ _ count sm tags Γ ΓP hC
      | ifVal cond thn els results =>
          apply checkValueCF_ifVal_congr_abstract progMethods
            (bindReadonlyCtorProps props ctorArgs) (bindReadonlyCtorProps props (canonicalCtorArgs props)) props
            pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bn cond thn els results inH dA
            (bindReadonlyCtorProps_extendLastUses progMethods props ctorArgs thn _)
            (bindReadonlyCtorProps_extendLastUses progMethods props (canonicalCtorArgs props) thn _)
            (bindReadonlyCtorProps_extendLastUses progMethods props ctorArgs els _)
            (bindReadonlyCtorProps_extendLastUses progMethods props (canonicalCtorArgs props) els _)
            (fun smB tB stT stE iP => by rw [checkIfValPost_congr_bindReadonlyCtor, checkIfValPost_congr_bindReadonlyCtor])
          intro dCond
          unfold checkNoForeignPHVal at hC; dsimp only at hC
          simp only [Bool.and_eq_true] at hC
          let cCond := !Lower.listContains prot cond && Lower.isLastUse lu cond idx
          let smBranch := (Lower.loadRefLive sm cond idx lu prot).2.popN 1
          let tagsBranch := (bringToTopTags tags dCond .ref cCond).drop 1
          cases results with
          | nil =>
              cases dA with
              | none =>
                  dsimp only [mkArmDeclared] at hC ⊢
                  simp only [List.isEmpty_nil, ↓reduceIte, Option.map_none] at hC ⊢
                  exact ⟨hBs thn (by simp at hSz; omega) pns 0 _ _ _ ci smBranch tagsBranch Γ ΓP true sp inH _ false hC.1,
                         hBs els (by simp at hSz; omega) pns 0 _ _ _ ci smBranch tagsBranch Γ ΓP true sp inH _ false hC.2⟩
              | some da =>
                  dsimp only [mkArmDeclared] at hC ⊢
                  simp only [List.isEmpty_nil, ↓reduceIte, Option.map_some] at hC ⊢
                  exact ⟨hBs thn (by simp at hSz; omega) pns 0 _ _ _ ci smBranch tagsBranch Γ ΓP true sp inH _ false hC.1,
                         hBs els (by simp at hSz; omega) pns 0 _ _ _ ci smBranch tagsBranch Γ ΓP true sp inH _ false hC.2⟩
          | cons r0 rs' =>
              dsimp only [mkArmDeclared] at hC ⊢
              simp only [List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte] at hC ⊢
              exact ⟨hBs thn (by simp at hSz; omega) pns 0 _ _ _ ci smBranch tagsBranch Γ ΓP true sp inH _ false hC.1,
                     hBs els (by simp at hSz; omega) pns 0 _ _ _ ci smBranch tagsBranch Γ ΓP true sp inH _ false hC.2⟩
      | loadConst _ | loadParam _ | binOp _ _ _ _ | unaryOp _ _ _ | assert _ | call _ _
        | updateProp _ _ | checkPreimage _ _ _ | getStateScript | deserializeState _
        | addOutput _ _ _ | addRawOutput _ _ | addDataOutput _ _ | arrayLiteral _ | rawScript _ _ _ =>
          exact checkValueCF_nonRec_congr progMethods props ctorArgs pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP bn _ inH dA trivial
    refine ⟨fun pns idx lu prot lb ci rs inB ae sm tags Γ ΓP bn v sp inH dA h =>
              hVal (sizeOf v) v (Nat.le_refl _) pns idx lu prot lb ci rs inB ae sm tags Γ ΓP bn sp inH dA h, ?_⟩
    intro pns idx lu prot lb ci rs inB ae sm tags Γ ΓP bs sp inH dA inL hBC
    induction bs generalizing idx lb sm tags Γ ΓP with
    | nil => rw [checkBindingsCF.eq_1, checkBindingsCF.eq_1]
    | cons b rest ih =>
        rcases b with ⟨nm, bv, src⟩
        unfold checkNoForeignPHVal.checkNoForeignPHBindings at hBC
        simp only [Bool.and_eq_true] at hBC
        rw [checkBindingsCF.eq_2, checkBindingsCF.eq_2]
        have hValEq := hVal (sizeOf bv) bv (Nat.le_refl _) pns idx lu prot lb ci rs inB ae sm tags Γ ΓP nm
          (if Lower.valueHasGetStateScript bv then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ sp else []) inH dA hBC.1
        rw [hValEq]
        cases hCan : checkValueCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns budget idx lu prot lb ci rs inB ae sm tags Γ ΓP nm bv inH dA with
        | none => rfl
        | some st1 =>
            have hNoGss := valueHasGetStateScript_eq_false_of_checkCF progMethods
              (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns budget idx lu prot lb ci
              rs inB ae sm tags Γ ΓP nm inH dA bv st1 hCan
            have hSmCan := lowerValueP_sm_eq_of_checkCF progMethods
              (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns budget idx lu prot lb ci
              rs inB ae sm tags Γ ΓP nm bv st1 inH dA hCan
            simp only [hNoGss, Bool.false_eq_true, ↓reduceIte] at hBC
            have hLowEq := (lowerBindingsP_bindReadonlyCtor_eq_subst progMethods props (canonicalCtorArgs props) budget).1
              idx lu prot lb ci sm nm bv rs inB ae [] inH dA hBC.1
            dsimp only at hLowEq hSmCan
            have hSm0 : (Lower.lowerValueP progMethods props budget idx lu prot lb ci sm nm bv rs inB ae [] inH dA).2.1 = st1.sm := by
              rw [← congrArg Prod.fst hLowEq.2]; exact hSmCan.1
            have hLb0 : (Lower.lowerValueP progMethods props budget idx lu prot lb ci sm nm bv rs inB ae [] inH dA).2.2 = st1.lb := by
              rw [← congrArg Prod.snd hLowEq.2]; exact hSmCan.2
            rw [hSm0, hLb0] at hBC
            cases inL with
            | true =>
                simp only [↓reduceIte] at hBC ⊢
                exact ih (idx + 1) st1.lb (Lower.dropRebindPredecessors dA nm st1.sm).2
                  (dropRebindPredecessorsTags dA nm st1.sm st1.tags) st1.Γ st1.ΓP hBC.2
            | false =>
                simp only [Bool.false_eq_true, ↓reduceIte] at hBC ⊢
                exact ih (idx + 1) st1.lb st1.sm st1.tags st1.Γ st1.ΓP hBC.2
  intro budget
  exact nat_strong_ind
    (P := fun b =>
      (∀ pns idx lu prot lb ci rs inB ae sm tags Γ ΓP bn v sp inH dA,
        checkNoForeignPHVal progMethods props b idx lu prot lb ci sm bn v rs inB ae sp inH dA = true →
        checkValueCF progMethods (bindReadonlyCtorProps props ctorArgs) pns b idx lu prot lb ci rs inB ae sm tags Γ ΓP bn v inH dA =
        checkValueCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns b idx lu prot lb ci rs inB ae sm tags Γ ΓP bn v inH dA) ∧
      (∀ pns idx lu prot lb ci rs inB ae sm tags Γ ΓP bs sp inH dA inL,
        checkNoForeignPHVal.checkNoForeignPHBindings progMethods props b idx lu prot lb ci sm bs rs inB ae sp inH dA inL = true →
        checkBindingsCF progMethods (bindReadonlyCtorProps props ctorArgs) pns b idx lu prot lb ci rs inB ae sm tags Γ ΓP bs inH dA inL =
        checkBindingsCF progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) pns b idx lu prot lb ci rs inB ae sm tags Γ ΓP bs inH dA inL))
    (fun b ih => hStep b (fun b' hb' => (ih b' hb').2)) budget

/-- Decidable check mirroring `checkBindingsExt` on `canonicalCtorArgs` and checking
`checkNoForeignPHVal` at every step that delegates to `checkValueCF`. -/
def checkBindingsExtNoPH (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool) (arrayElems : List (String × List String))
    (sm : StackMap) (tags : List SlotTag) (Γ ΓP : List (String × ValType))
    (constEnv : List (String × Int)) (arrayEnv : List (String × List String)) :
    List ANFBinding → Bool
  | [] => true
  | (.mk bn v _) :: rest =>
      match checkStepExt progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props))
              paramNames budget idx lastUses outerProtected localBindings constInts rawSlots
              insideBranch arrayElems sm tags Γ ΓP constEnv arrayEnv bn v with
      | none => false
      | some (st1, cEnv1, aEnv1) =>
          (match v with
           | .arrayLiteral _ => true
           | .call fn _ =>
               if fn == "checkMultiSig" || fn == "merkleRootSha256" || fn == "merkleRootHash256" ||
                  fn == "verifyRabinSig" || (CryptoDispatch.cryptoBuiltinSig fn).isSome then true
               else checkNoForeignPHVal progMethods props budget idx lastUses outerProtected
                      localBindings constInts sm bn v rawSlots insideBranch arrayElems [] false none
           | _ => checkNoForeignPHVal progMethods props budget idx lastUses outerProtected
                    localBindings constInts sm bn v rawSlots insideBranch arrayElems [] false none) &&
          checkBindingsExtNoPH progMethods props paramNames budget (idx + 1) lastUses
            outerProtected st1.lb constInts rawSlots insideBranch arrayElems
            st1.sm st1.tags st1.Γ st1.ΓP cEnv1 aEnv1 rest

theorem checkBindingsExt_congr_bindReadonlyCtor
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (ctorArgs : Nat → PushVal)
    (hSup : allUnboundReadonlySupported props = true)
    (hDistinct : (props.map (·.name)).Nodup)
    (hValid : ReadonlyCtorArgsValid props ctorArgs)
    (paramNames : List String) (budget : Nat) :
    ∀ bs idx lu prot lb ci rs inB ae sm tags Γ ΓP cEnv aEnv,
      checkBindingsExtNoPH progMethods props paramNames budget idx lu prot lb ci rs inB ae
        sm tags Γ ΓP cEnv aEnv bs = true →
      checkBindingsExt progMethods (bindReadonlyCtorProps props ctorArgs) paramNames budget idx lu prot lb ci rs inB ae
        sm tags Γ ΓP cEnv aEnv bs =
      checkBindingsExt progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) paramNames budget idx lu prot lb ci rs inB ae
        sm tags Γ ΓP cEnv aEnv bs := by
  intro bs
  induction bs with
  | nil => intro _ _ _ _ _ _ _ _ _ _ _ _ _ _ _; rfl
  | cons b rest ih =>
      intro idx lu prot lb ci rs inB ae sm tags Γ ΓP cEnv aEnv hNoPH
      rcases b with ⟨bn, v, src⟩
      unfold checkBindingsExtNoPH at hNoPH
      cases hCan : checkStepExt progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props))
          paramNames budget idx lu prot lb ci rs inB ae sm tags Γ ΓP cEnv aEnv bn v with
      | none => simp [hCan] at hNoPH
      | some tri =>
          rcases tri with ⟨st1, cEnv1, aEnv1⟩
          simp only [hCan, Bool.and_eq_true] at hNoPH
          have hStepEq :
              checkStepExt progMethods (bindReadonlyCtorProps props ctorArgs) paramNames budget idx lu prot lb ci rs inB ae
                sm tags Γ ΓP cEnv aEnv bn v =
              checkStepExt progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) paramNames budget idx lu prot lb ci rs inB ae
                sm tags Γ ΓP cEnv aEnv bn v := by
            cases v with
            | arrayLiteral _ => unfold checkStepExt; rfl
            | call fn args =>
                unfold checkStepExt
                dsimp only
                split
                · rfl
                · split
                  · rfl
                  · split
                    · rfl
                    · cases hCD : CryptoDispatch.cryptoBuiltinSig fn with
                      | some _ => rfl
                      | none =>
                          have hNoPHCall : checkNoForeignPHVal progMethods props budget idx lu prot lb ci sm bn (.call fn args) rs inB ae [] false none = true := by
                            have h1 := hNoPH.1
                            simp only [hCD, Option.isSome_none, Bool.or_false] at h1
                            split at h1
                            · rename_i hSpec
                              simp only [Bool.or_eq_true, beq_iff_eq] at hSpec
                              rcases hSpec with ((hA | hB) | hC) | hD <;> simp_all
                            · exact h1
                          rw [(checkBindingsCF_congr_bindReadonlyCtor progMethods props ctorArgs hSup hDistinct hValid budget).1
                                paramNames idx lu prot lb ci rs inB ae sm tags Γ ΓP bn (.call fn args) [] false none hNoPHCall]
            | loadParam _ | loadProp _ | loadConst _ | binOp _ _ _ _ | unaryOp _ _ _ | assert _
              | methodCall _ _ _ | loop _ _ _ _ _ | ifVal _ _ _ _ | updateProp _ _ | checkPreimage _ _ _
              | getStateScript | deserializeState _ | addOutput _ _ _ | addRawOutput _ _ | addDataOutput _ _
              | rawScript _ _ _ =>
                unfold checkStepExt
                rw [(checkBindingsCF_congr_bindReadonlyCtor progMethods props ctorArgs hSup hDistinct hValid budget).1
                      paramNames idx lu prot lb ci rs inB ae sm tags Γ ΓP bn _ [] false none hNoPH.1]
          rw [checkBindingsExt, checkBindingsExt, hStepEq, hCan]
          exact ih (idx + 1) lu prot st1.lb ci rs inB ae st1.sm st1.tags st1.Γ st1.ΓP cEnv1 aEnv1 hNoPH.2

/-- Mirror of `checkExtMethodFuel` checking `checkBindingsExtNoPH` on every `checkBindingsExt` call
and `checkNoForeignPHTerminal` on the terminal `else` arm. -/
def checkExtMethodFuelNoPH (progMethods : List ANFMethod) (props : List ANFProperty) (m : ANFMethod) : Bool :=
  if !m.isPublic then false
  else if m.params.any (fun q => Lower.shadowsMutableProp props q.name) then false
  else if Lower.bindingsUseCheckPreimage m.body then false
  else if Lower.bindingsUseCodePart m.body then false
  else
    match initialParamTypes? m.params with
    | none => false
    | some Γ0 =>
        let paramNames := m.params.map (·.name)
        let sm0 : StackMap := (m.params.map (fun p => some p.name)).reverse
        let tags0 : List SlotTag := List.replicate sm0.length .ref
        let lastUses := Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body)
        let localBindings := m.body.map (·.name)
        let constInts := Lower.collectConstInts m.body
        let rawSlots := Lower.collectRawSlots m.body
        let arrayElems := Lower.arrayElemsOf m.body
        let canonProps := bindReadonlyCtorProps props (canonicalCtorArgs props)
        if Lower.bodyEndsInIf m.body then
          if !(Lower.bodyEndsInAssert m.body) || !(rawSlots.isEmpty) then false
          else
            match m.body.reverse with
            | (.mk _ (.ifVal cond thn els []) _) :: revPref =>
                let prefixBs := revPref.reverse
                if !checkBindingsExtNoPH progMethods props paramNames Lower.defaultInlineBudget 0
                      lastUses [] localBindings constInts [] false arrayElems
                      sm0 tags0 Γ0 Γ0 [] [] prefixBs then false
                else
                  match checkBindingsExt progMethods canonProps paramNames Lower.defaultInlineBudget 0
                          lastUses [] localBindings constInts [] false arrayElems
                          sm0 tags0 Γ0 Γ0 [] [] prefixBs with
                  | none => false
                  | some stMid =>
                      match stMid.sm.depth? cond, lookupType stMid.Γ cond with
                      | some dC, some .tBool =>
                          if stMid.tags[dC]? != some .ref then false
                          else
                            let consumeC := !Lower.listContains [] cond && Lower.isLastUse lastUses cond prefixBs.length
                            let sm1 := (Lower.loadRefLive stMid.sm cond prefixBs.length lastUses []).2
                            let smBranch := sm1.popN 1
                            let tagsBranch := if consumeC then stMid.tags.eraseIdx dC else stMid.tags
                            let innerProt := Lower.computeBranchProtected smBranch lastUses prefixBs.length []
                            let armOK (arm : List ANFBinding) : Bool :=
                              match arm.reverse with
                              | (.mk _ (.assert _) _) :: rPref =>
                                  checkBindingsExtNoPH progMethods props paramNames Lower.defaultInlineBudget 0
                                    (Lower.extendLastUsesForHelpers progMethods props arm (Lower.computeLastUses arm))
                                    innerProt (arm.map (·.name)) constInts [] true arrayElems
                                    smBranch tagsBranch stMid.Γ stMid.ΓP [] [] rPref.reverse
                              | _ => false
                            armOK thn && armOK els &&
                            checkNoForeignPHTerminal progMethods props Lower.defaultInlineBudget 0
                              (Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els))
                              innerProt (els.map (·.name)) constInts smBranch [] true arrayElems els []
                      | _, _ => false
            | _ => false
        else
          match m.body.reverse with
          | (.mk _ (.assert _) _) :: revPref =>
              checkBindingsExtNoPH progMethods props paramNames Lower.defaultInlineBudget 0
                lastUses [] localBindings constInts rawSlots false arrayElems
                sm0 tags0 Γ0 Γ0 [] [] revPref.reverse
          | _ => false

theorem checkExtMethodFuel_congr_bindReadonlyCtor
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (ctorArgs : Nat → PushVal) (m : ANFMethod)
    (hSup : allUnboundReadonlySupported props = true)
    (hDistinct : (props.map (·.name)).Nodup)
    (hValid : ReadonlyCtorArgsValid props ctorArgs)
    (hNoPH : checkExtMethodFuelNoPH progMethods props m = true) :
    checkExtMethodFuel progMethods (bindReadonlyCtorProps props ctorArgs) m =
    checkExtMethodFuel progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) m := by
  unfold checkExtMethodFuelNoPH at hNoPH
  unfold checkExtMethodFuel
  simp only [bindReadonlyCtorProps_shadowsMutable, bindReadonlyCtorProps_extendLastUses]
  cases hPub : m.isPublic with
  | false => simp [hPub] at hNoPH
  | true =>
      simp only [hPub, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hNoPH ⊢
      cases hSh : m.params.any (fun q => Lower.shadowsMutableProp props q.name) with
      | true => simp [hSh] at hNoPH
      | false =>
          simp only [hSh, Bool.false_eq_true, ↓reduceIte] at hNoPH ⊢
          cases hCP : Lower.bindingsUseCheckPreimage m.body with
          | true => simp [hCP] at hNoPH
          | false =>
              simp only [hCP, Bool.false_eq_true, ↓reduceIte] at hNoPH ⊢
              cases hCode : Lower.bindingsUseCodePart m.body with
              | true => simp [hCode] at hNoPH
              | false =>
                  simp only [hCode, Bool.false_eq_true, ↓reduceIte] at hNoPH ⊢
                  cases hΓ0 : initialParamTypes? m.params with
                  | none => simp [hΓ0] at hNoPH
                  | some Γ0 =>
                      simp only [hΓ0] at hNoPH ⊢
                      cases hIf : Lower.bodyEndsInIf m.body with
                      | false =>
                          simp only [hIf, Bool.false_eq_true, ↓reduceIte] at hNoPH ⊢
                          cases hRev : m.body.reverse with
                          | nil => simp [hRev] at hNoPH
                          | cons bLast revPref =>
                              rcases bLast with ⟨bn, bv, src⟩
                              cases bv with
                              | assert ref =>
                                  simp only [hRev] at hNoPH ⊢
                                  rw [checkBindingsExt_congr_bindReadonlyCtor progMethods props ctorArgs hSup hDistinct hValid
                                        _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hNoPH]
                              | _ => simp [hRev] at hNoPH
                      | true =>
                          simp only [hIf, ↓reduceIte] at hNoPH ⊢
                          split at hNoPH
                          · cases hNoPH
                          · rename_i hAssOk
                            simp only [hAssOk]
                            cases hRev : m.body.reverse with
                            | nil => simp [hRev] at hNoPH
                            | cons bLast revPref =>
                                rcases bLast with ⟨bn, bv, src⟩
                                cases bv with
                                | ifVal cond thn els results =>
                                    cases results with
                                    | cons _ _ => simp [hRev] at hNoPH
                                    | nil =>
                                        simp only [hRev] at hNoPH ⊢
                                        split at hNoPH
                                        · cases hNoPH
                                        · rename_i hPrefNotFalse
                                          have hPrefNoPH : checkBindingsExtNoPH progMethods props (m.params.map (·.name)) Lower.defaultInlineBudget 0
                                              (Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body))
                                              [] (m.body.map (·.name)) (Lower.collectConstInts m.body) [] false (Lower.arrayElemsOf m.body)
                                              ((m.params.map (fun p => some p.name)).reverse)
                                              (List.replicate ((m.params.map (fun p => some p.name)).reverse).length SlotTag.ref)
                                              Γ0 Γ0 [] [] revPref.reverse = true := by
                                            revert hPrefNotFalse
                                            cases checkBindingsExtNoPH progMethods props (m.params.map (·.name)) Lower.defaultInlineBudget 0
                                                (Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body))
                                                [] (m.body.map (·.name)) (Lower.collectConstInts m.body) [] false (Lower.arrayElemsOf m.body)
                                                ((m.params.map (fun p => some p.name)).reverse)
                                                (List.replicate ((m.params.map (fun p => some p.name)).reverse).length SlotTag.ref)
                                                Γ0 Γ0 [] [] revPref.reverse <;> decide
                                          rw [checkBindingsExt_congr_bindReadonlyCtor progMethods props ctorArgs hSup hDistinct hValid
                                                _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hPrefNoPH]
                                          split at hNoPH
                                          · cases hNoPH
                                          · rename_i stMid hMid
                                            simp only [hMid]
                                            cases hDC : stMid.sm.depth? cond with
                                                | none => simp [hDC] at hNoPH
                                                | some dC =>
                                                    cases hTC : lookupType stMid.Γ cond with
                                                    | none => simp [hDC, hTC] at hNoPH
                                                    | some tc =>
                                                        cases tc with
                                                        | tInt | tBytes => simp [hDC, hTC] at hNoPH
                                                        | tBool =>
                                                            simp only [hDC, hTC] at hNoPH ⊢
                                                            split at hNoPH
                                                            · cases hNoPH
                                                            · rename_i hTagOk
                                                              simp only [hTagOk]
                                                              simp only [Bool.and_eq_true] at hNoPH
                                                              obtain ⟨⟨hThnNoPH, hElsNoPH⟩, hElsTermNoPH⟩ := hNoPH
                                                              let bodyLU := Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body)
                                                              let smBranch := (Lower.loadRefLive stMid.sm cond revPref.reverse.length bodyLU []).2.popN 1
                                                              let tagsBranch :=
                                                                if (!Lower.listContains [] cond) && Lower.isLastUse bodyLU cond revPref.reverse.length then
                                                                  stMid.tags.eraseIdx dC
                                                                else stMid.tags
                                                              let innerProt := Lower.computeBranchProtected smBranch bodyLU revPref.reverse.length []
                                                              have hArmCongr : ∀ arm : List ANFBinding,
                                                                  (match arm.reverse with
                                                                   | (.mk _ (.assert _) _) :: rPref =>
                                                                       checkBindingsExtNoPH progMethods props (m.params.map (·.name)) Lower.defaultInlineBudget 0
                                                                         (Lower.extendLastUsesForHelpers progMethods props arm (Lower.computeLastUses arm))
                                                                         innerProt (arm.map (·.name)) (Lower.collectConstInts m.body) [] true (Lower.arrayElemsOf m.body)
                                                                         smBranch tagsBranch stMid.Γ stMid.ΓP [] [] rPref.reverse
                                                                   | _ => false) = true →
                                                                  checkTerminalAssertArm progMethods (bindReadonlyCtorProps props ctorArgs)
                                                                    (m.params.map (·.name)) Lower.defaultInlineBudget innerProt (Lower.collectConstInts m.body)
                                                                    (Lower.arrayElemsOf m.body) smBranch tagsBranch stMid.Γ stMid.ΓP [] [] arm =
                                                                  checkTerminalAssertArm progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props))
                                                                    (m.params.map (·.name)) Lower.defaultInlineBudget innerProt (Lower.collectConstInts m.body)
                                                                    (Lower.arrayElemsOf m.body) smBranch tagsBranch stMid.Γ stMid.ΓP [] [] arm := by
                                                                intro arm hArmNoPH
                                                                unfold checkTerminalAssertArm
                                                                simp only [bindReadonlyCtorProps_extendLastUses]
                                                                cases hARev : arm.reverse with
                                                                | nil => simp [hARev] at hArmNoPH
                                                                | cons ab aPref =>
                                                                    rcases ab with ⟨abn, abv, asrc⟩
                                                                    cases abv with
                                                                    | assert aref =>
                                                                        simp only [hARev] at hArmNoPH ⊢
                                                                        rw [checkBindingsExt_congr_bindReadonlyCtor progMethods props ctorArgs hSup hDistinct hValid
                                                                              _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hArmNoPH]
                                                                    | _ => simp [hARev] at hArmNoPH
                                                              dsimp only [bodyLU, smBranch, tagsBranch, innerProt] at hArmCongr
                                                              erw [hArmCongr thn (by simpa only [Bool.and_eq_true] using hThnNoPH),
                                                                   hArmCongr els (by simpa only [Bool.and_eq_true] using hElsNoPH)]
                                                              cases checkTerminalAssertArm progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props))
                                                                  (m.params.map (·.name)) Lower.defaultInlineBudget innerProt (Lower.collectConstInts m.body)
                                                                  (Lower.arrayElemsOf m.body) smBranch tagsBranch stMid.Γ stMid.ΓP [] [] thn with
                                                              | none => rfl
                                                              | some smThn =>
                                                                  cases checkTerminalAssertArm progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props))
                                                                      (m.params.map (·.name)) Lower.defaultInlineBudget innerProt (Lower.collectConstInts m.body)
                                                                      (Lower.arrayElemsOf m.body) smBranch tagsBranch stMid.Γ stMid.ΓP [] [] els with
                                                                  | none => rfl
                                                                  | some smEls =>
                                                                      dsimp only
                                                                      have hEls1 := lowerTerminalBindingsP_bindReadonlyCtor_eq_subst progMethods props ctorArgs Lower.defaultInlineBudget
                                                                        els 0 _ _ (els.map (·.name)) (Lower.collectConstInts m.body) _ [] true (Lower.arrayElemsOf m.body) [] hElsTermNoPH
                                                                      have hEls2 := lowerTerminalBindingsP_bindReadonlyCtor_eq_subst progMethods props (canonicalCtorArgs props) Lower.defaultInlineBudget
                                                                        els 0 _ _ (els.map (·.name)) (Lower.collectConstInts m.body) _ [] true (Lower.arrayElemsOf m.body) [] hElsTermNoPH
                                                                      dsimp only at hEls1 hEls2
                                                                      rw [hEls1.1, hEls2.1]
                                                                      have hEmp : ∀ (a : Nat → PushVal) (xs ys : List StackOp),
                                                                          (substitutePlaceholdersTree a xs ++ ys).isEmpty = (xs ++ ys).isEmpty := by
                                                                        intro a xs ys; cases xs <;> simp [substitutePlaceholdersTree]
                                                                      rw [hEmp, hEmp]
                                | _ => simp [hRev] at hNoPH

theorem checkExtMethod_congr_bindReadonlyCtor
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (ctorArgs : Nat → PushVal) (m : ANFMethod)
    (hSup : allUnboundReadonlySupported props = true)
    (hDistinct : (props.map (·.name)).Nodup)
    (hValid : ReadonlyCtorArgsValid props ctorArgs)
    (hNoPH : checkExtMethodFuelNoPH progMethods props m = true) :
    checkExtMethod progMethods (bindReadonlyCtorProps props ctorArgs) m =
    checkExtMethod progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) m := by
  unfold checkExtMethod
  rw [checkExtMethodFuel_congr_bindReadonlyCtor progMethods props ctorArgs m hSup hDistinct hValid hNoPH]

/-! ## 5. Finite Cartesian Product Over Allowed `CanonTag`s (`checkCanonOpsAllTags`) -/

/-- Set slot `k` of a `CanonTag` assignment function. -/
def setTag (f : Nat → CanonTag) (k : Nat) (t : CanonTag) : Nat → CanonTag :=
  fun i => if i == k then t else f i

/-- Allowed `CanonTag` list for slot `i` of `normalizeReadonlyCtorArgs props ctorArgs`:
- If `pr.readonly = true`: all tags in `allowedTagsForAnfType pr.type`;
- If `pr.readonly = false`: the single tag of `canonicalPushValForType pr.type` (or `.exact`). -/
def slotAllowedTags (pr : ANFProperty) : List CanonTag :=
  if pr.readonly then allowedTagsForAnfType pr.type
  else match pushValCanonTag? (canonicalPushValForType pr.type) with
       | some t => [t]
       | none   => [.exact]

/-- Enumerate all tag assignments over `us` starting at slot index `idx` (capped at `maxCombos`
to guarantee fast O(1) evaluation). -/
def cartesianTagsGo : List ANFProperty → Nat → Nat → List (Nat → CanonTag) → Option (List (Nat → CanonTag))
  | [], _, _, acc => some acc
  | pr :: rest, idx, maxCombos, acc =>
      let tags := slotAllowedTags pr
      let next := acc.flatMap fun f => tags.map fun t => setTag f idx t
      if next.length > maxCombos then none
      else cartesianTagsGo rest (idx + 1) maxCombos next

/-- Check `checkCanonOpsParam` across EVERY reachable `CanonTag` combination of `props`'s
unbound readonly constructor slots. -/
def checkCanonOpsAllTags (props : List ANFProperty) (foldedOps : List StackOp) (nParams : Nat)
    (maxCombos : Nat := 64) : Bool :=
  match cartesianTagsGo (unboundCtorProps props) 0 maxCombos [fun _ => .exact] with
  | none => false
  | some tagFns =>
      tagFns.all fun tf =>
        (checkCanonOpsParam tf foldedOps (List.replicate nParams .exact) []).isSome

theorem cartesianTagsGo_mem_exists
    (target : Nat → CanonTag) :
    ∀ (us : List ANFProperty) (idx maxCombos : Nat) (acc res : List (Nat → CanonTag)),
      cartesianTagsGo us idx maxCombos acc = some res →
      (∃ f ∈ acc, ∀ i, (i < idx ∨ i ≥ idx + us.length) → f i = target i) →
      (∀ k (hk : k < us.length), target (idx + k) ∈ slotAllowedTags (us[k]'hk)) →
      ∃ g ∈ res, ∀ i, g i = target i
  | [], idx, _, acc, res, hEq, ⟨f, hfMem, hfAg⟩, _ => by
      simp only [cartesianTagsGo, Option.some.injEq] at hEq; subst hEq
      refine ⟨f, hfMem, fun i => hfAg i (by simp; omega)⟩
  | pr :: rest, idx, maxCombos, acc, res, hEq, ⟨f, hfMem, hfAg⟩, hTgt => by
      unfold cartesianTagsGo at hEq
      dsimp only at hEq
      split at hEq
      · cases hEq
      · have hTag0 : target idx ∈ slotAllowedTags pr := by
          have := hTgt 0 (by simp)
          simpa using this
        have hF'Mem : setTag f idx (target idx) ∈
            acc.flatMap (fun g => (slotAllowedTags pr).map (fun t => setTag g idx t)) := by
          rw [List.mem_flatMap]
          exact ⟨f, hfMem, List.mem_map.mpr ⟨target idx, hTag0, rfl⟩⟩
        have hF'Ag : ∀ i, (i < idx + 1 ∨ i ≥ idx + 1 + rest.length) → setTag f idx (target idx) i = target i := by
          intro i hi
          unfold setTag
          by_cases hEqI : i = idx
          · subst hEqI; simp
          · have hNeB : (i == idx) = false := beq_false_of_ne hEqI
            simp only [hNeB, Bool.false_eq_true, ↓reduceIte]
            apply hfAg i
            simp only [List.length_cons] at hi ⊢; omega
        have hTgtRest : ∀ k (hk : k < rest.length), target (idx + 1 + k) ∈ slotAllowedTags (rest[k]'hk) := by
          intro k hk
          have := hTgt (k + 1) (by simp; omega)
          have hIdx : idx + (k + 1) = idx + 1 + k := by omega
          simpa [hIdx] using this
        exact cartesianTagsGo_mem_exists target rest (idx + 1) maxCombos _ res hEq
          ⟨setTag f idx (target idx), hF'Mem, hF'Ag⟩ hTgtRest

theorem normalizeReadonlyCtorArgs_tag_in_slotAllowed (props : List ANFProperty)
    (ctorArgs : Nat → PushVal) (hValid : ReadonlyCtorArgsValid props ctorArgs) (i : Nat) :
    ∃ t, pushValCanonTag? (normalizeReadonlyCtorArgs props ctorArgs i) = some t ∧
      match (unboundCtorProps props)[i]? with
      | some pr => t ∈ slotAllowedTags pr
      | none    => t = .exact := by
  unfold normalizeReadonlyCtorArgs
  cases hGet : (unboundCtorProps props)[i]? with
  | none =>
      dsimp only
      refine ⟨.exact, ?_, rfl⟩
      unfold pushValCanonTag? checkCanonOp; simp
  | some pr =>
      dsimp only
      cases hRo : pr.readonly with
      | true =>
          simp only [↓reduceIte]
          obtain ⟨t, htMem, htEq⟩ := (hValid i pr hGet hRo).2.2.2.1
          exact ⟨t, htEq, by simp [slotAllowedTags, hRo, htMem]⟩
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          obtain ⟨t, _, htEq⟩ := canonicalPushValForType_tag_mem pr.type
          exact ⟨t, htEq, by simp [slotAllowedTags, hRo, htEq]⟩

/-- Soundness of `checkCanonOpsAllTags`: for ANY `ctorArgs` satisfying `ReadonlyCtorArgsValid`,
there exists a concrete `ctorTag : Nat → CanonTag` matching `normalizeReadonlyCtorArgs` on every
slot such that `(checkCanonOpsParam ctorTag foldedOps (List.replicate nParams .exact) []).isSome = true`! -/
theorem checkCanonOpsAllTags_sound (props : List ANFProperty) (foldedOps : List StackOp)
    (nParams : Nat) (maxCombos : Nat) (ctorArgs : Nat → PushVal)
    (hValid : ReadonlyCtorArgsValid props ctorArgs)
    (hAll : checkCanonOpsAllTags props foldedOps nParams maxCombos = true) :
    ∃ ctorTag : Nat → CanonTag,
      (∀ i, pushValCanonTag? (normalizeReadonlyCtorArgs props ctorArgs i) = some (ctorTag i)) ∧
      (checkCanonOpsParam ctorTag foldedOps (List.replicate nParams .exact) []).isSome = true := by
  unfold checkCanonOpsAllTags at hAll
  cases hCart : cartesianTagsGo (unboundCtorProps props) 0 maxCombos [fun _ => .exact] with
  | none => simp [hCart] at hAll
  | some tagFns =>
      simp only [hCart, List.all_eq_true] at hAll
      let target : Nat → CanonTag := fun i =>
        (pushValCanonTag? (normalizeReadonlyCtorArgs props ctorArgs i)).getD .exact
      have hTargetEq : ∀ i, pushValCanonTag? (normalizeReadonlyCtorArgs props ctorArgs i) = some (target i) := by
        intro i
        obtain ⟨t, htEq, _⟩ := normalizeReadonlyCtorArgs_tag_in_slotAllowed props ctorArgs hValid i
        simp [target, htEq]
      have hBase : ∃ f ∈ ([fun _ => .exact] : List (Nat → CanonTag)),
          ∀ i, (i < 0 ∨ i ≥ 0 + (unboundCtorProps props).length) → f i = target i := by
        refine ⟨fun _ => .exact, List.mem_cons_self, fun i hi => ?_⟩
        have hGe : (unboundCtorProps props).length ≤ i := by omega
        have hNone : (unboundCtorProps props)[i]? = none := List.getElem?_eq_none hGe
        obtain ⟨t, htEq, htEx⟩ := normalizeReadonlyCtorArgs_tag_in_slotAllowed props ctorArgs hValid i
        rw [hNone] at htEx; subst htEx
        have hT := hTargetEq i; rw [htEq] at hT; injection hT
      have hTgtIn : ∀ k (hk : k < (unboundCtorProps props).length),
          target (0 + k) ∈ slotAllowedTags ((unboundCtorProps props)[k]'hk) := by
        intro k hk
        obtain ⟨t, htEq, htIn⟩ := normalizeReadonlyCtorArgs_tag_in_slotAllowed props ctorArgs hValid k
        rw [List.getElem?_eq_getElem hk] at htIn
        have hT := hTargetEq k; rw [htEq] at hT; injection hT with hT'
        simpa [Nat.zero_add, ← hT'] using htIn
      obtain ⟨g, hgMem, hgEq⟩ := cartesianTagsGo_mem_exists target (unboundCtorProps props) 0 maxCombos
        [fun _ => .exact] tagFns hCart hBase hTgtIn
      have hgFn : g = target := funext hgEq
      subst hgFn
      exact ⟨target, hTargetEq, hAll target hgMem⟩

/-- Wave 90: True iff every valid `normalizeReadonlyCtorArgs` value for slot `idx` has
`CanonTag.exact` (so `canonOpExtFixed (.push pv) = true`, e.g., `pubKey`, `addr`, `sha256`). -/
def slotIsCanonFixed (props : List ANFProperty) (idx : Nat) : Bool :=
  match (unboundCtorProps props)[idx]? with
  | some pr => slotAllowedTags pr == [.exact]
  | none    => true

private theorem canonOpExtFixed_push_of_tag_exact {pv : PushVal}
    (hTag : pushValCanonTag? pv = some .exact) :
    canonOpExtFixed (.push pv) = true := by
  cases pv with
  | bool b =>
      unfold pushValCanonTag? checkCanonOp at hTag
      cases hTag
  | bigint i =>
      unfold pushValCanonTag? checkCanonOp at hTag
      by_cases hR : i = -1 ∨ 0 ≤ i ∧ i ≤ 16
      · simp only [canonOpExtFixed, decide_eq_true_eq]; exact hR
      · rw [if_neg hR] at hTag
        split at hTag
        · rename_i _ heq; split at heq <;> cases heq; cases hTag
        · cases hTag
  | bytes bs =>
      unfold pushValCanonTag? checkCanonOp at hTag
      by_cases h0 : bs.size = 0
      · rw [if_pos h0] at hTag; cases hTag
      · rw [if_neg h0] at hTag
        by_cases h1 : bs.size = 1
        · rw [if_pos h1] at hTag
          by_cases hSm : (1 ≤ (bs.get! 0).toNat ∧ (bs.get! 0).toNat ≤ 16) ∨ bs.get! 0 = 0x81
          · rw [if_pos hSm] at hTag; cases hTag
          · simp only [canonOpExtFixed, decide_eq_true_eq]
            exact ⟨h0, Or.inr (not_or.mp hSm)⟩
        · simp only [canonOpExtFixed, decide_eq_true_eq]
          exact ⟨h0, Or.inl h1⟩

mutual

def canonOpExtFixedParam (props : List ANFProperty) : StackOp → Bool
  | .placeholder idx _ => slotIsCanonFixed props idx
  | .ifOp thn none => canonOpsExtFixedParam props thn
  | .ifOp _ (some []) => false
  | .ifOp thn (some (e :: es)) => canonOpsExtFixedParam props thn && canonOpsExtFixedParam props (e :: es)
  | op => canonOpExtFixed op
termination_by op => sizeOf op

def canonOpsExtFixedParam (props : List ANFProperty) : List StackOp → Bool
  | [] => true
  | op :: rest => canonOpExtFixedParam props op && canonOpsExtFixedParam props rest
termination_by ops => sizeOf ops

end

mutual

theorem canonOpExtFixed_subst_of_param (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (hValid : ReadonlyCtorArgsValid props ctorArgs) :
    ∀ (op : StackOp), canonOpExtFixedParam props op = true →
      canonOpExtFixed (substitutePlaceholdersTreeOp (normalizeReadonlyCtorArgs props ctorArgs) op) = true
  | .placeholder idx _, h => by
      simp only [substitutePlaceholdersTreeOp, canonOpExtFixedParam, slotIsCanonFixed] at h ⊢
      obtain ⟨t, hTag, hIn⟩ := normalizeReadonlyCtorArgs_tag_in_slotAllowed props ctorArgs hValid idx
      cases hGet : (unboundCtorProps props)[idx]? with
      | none =>
          rw [hGet] at hIn; dsimp only at hIn; subst hIn
          exact canonOpExtFixed_push_of_tag_exact hTag
      | some pr =>
          rw [hGet] at h hIn; dsimp only at h hIn
          have hEqList : slotAllowedTags pr = [.exact] := beq_iff_eq.mp h
          rw [hEqList, List.mem_singleton] at hIn; subst hIn
          exact canonOpExtFixed_push_of_tag_exact hTag
  | .ifOp thn none, h => by
      rw [substTree_ifOp_none]
      simp only [canonOpExtFixed, canonOpExtFixedParam] at h ⊢
      exact canonOpsExtFixed_subst_of_param props ctorArgs hValid thn h
  | .ifOp _ (some []), h => by simp [canonOpExtFixedParam] at h
  | .ifOp thn (some (e :: es)), h => by
      rw [substTree_ifOp_some]
      simp only [substitutePlaceholdersTree, canonOpExtFixed, canonOpExtFixedParam,
        Bool.and_eq_true] at h ⊢
      have hRec := canonOpsExtFixed_subst_of_param props ctorArgs hValid (e :: es) h.2
      simp only [substitutePlaceholdersTree] at hRec
      exact ⟨canonOpsExtFixed_subst_of_param props ctorArgs hValid thn h.1, hRec⟩
  | .push _, h | .dup, h | .swap, h | .roll _, h | .pick _, h | .pickStruct _, h
    | .drop, h | .nip, h | .over, h | .rot, h | .tuck, h | .opcode _, h
    | .pushCodesepIndex, h | .rawBytes _, h => by
      simpa [substitutePlaceholdersTreeOp, canonOpExtFixedParam] using h

theorem canonOpsExtFixed_subst_of_param (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (hValid : ReadonlyCtorArgsValid props ctorArgs) :
    ∀ (ops : List StackOp), canonOpsExtFixedParam props ops = true →
      canonOpsExtFixed (substitutePlaceholdersTree (normalizeReadonlyCtorArgs props ctorArgs) ops) = true
  | [], _ => rfl
  | op :: rest, h => by
      simp only [substitutePlaceholdersTree, canonOpsExtFixed, canonOpsExtFixedParam, Bool.and_eq_true] at h ⊢
      exact ⟨canonOpExtFixed_subst_of_param props ctorArgs hValid op h.1,
             canonOpsExtFixed_subst_of_param props ctorArgs hValid rest h.2⟩

end

/-- Wave 90 combined parametric canonicalization gate (mirrors `checkCanonMethod`):
either `checkCanonOpsAllTags` passes across all reachable tag combinations, OR
`canonOpsExtFixedParam` guarantees `canonOpsExt` is the syntactic identity for every
valid constructor argument assignment (closing `multisig` & `multisig-verify-fused`). -/
def checkCanonMethodParam (props : List ANFProperty) (foldedOps : List StackOp) (nParams : Nat)
    (maxCombos : Nat := 64) : Bool :=
  checkCanonOpsAllTags props foldedOps nParams maxCombos || canonOpsExtFixedParam props foldedOps

theorem checkCanonMethod_subst_of_param (props : List ANFProperty) (foldedOps : List StackOp)
    (nParams : Nat) (maxCombos : Nat) (ctorArgs : Nat → PushVal)
    (hValid : ReadonlyCtorArgsValid props ctorArgs)
    (hParam : checkCanonMethodParam props foldedOps nParams maxCombos = true) :
    checkCanonMethod (substitutePlaceholdersTree (normalizeReadonlyCtorArgs props ctorArgs) foldedOps) nParams = true := by
  unfold checkCanonMethodParam at hParam
  unfold checkCanonMethod
  rcases Bool.or_eq_true_iff.mp hParam with hTags | hFix
  · obtain ⟨ctorTag, hTagEq, hCanonParam⟩ :=
      checkCanonOpsAllTags_sound props foldedOps nParams maxCombos ctorArgs hValid hTags
    rw [checkCanonOps_subst_eq_param ctorTag (normalizeReadonlyCtorArgs props ctorArgs) hTagEq]
    exact Bool.or_eq_true_iff.mpr (Or.inl hCanonParam)
  · exact Bool.or_eq_true_iff.mpr (Or.inr (canonOpsExtFixed_subst_of_param props ctorArgs hValid foldedOps hFix))

/-! ## 6. Universal Parametric Constructor-Template Gates & Capstones (Stateless Single & Dispatch) -/

/-- Decidable duplicate-free check on a list of names. -/
def distinctNamesPC : List String → Bool
  | [] => true
  | x :: xs => !xs.contains x && distinctNamesPC xs

theorem distinctNamesPC_nodup : ∀ xs, distinctNamesPC xs = true → xs.Nodup
  | [], _ => List.nodup_nil
  | x :: xs, h => by
      simp only [distinctNamesPC, Bool.and_eq_true, Bool.not_eq_true'] at h
      refine List.nodup_cons.mpr ⟨fun hMem => ?_, distinctNamesPC_nodup xs h.2⟩
      have hC : xs.contains x = true := List.contains_iff_mem.mpr hMem
      rw [hC] at h; cases h.1

private theorem stackMatchesTypes_of_entry_pc
    (params : List ANFParam) (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hΓ0 : initialParamTypes? params = some Γ0)
    (hDist : distinctNamesPC (params.map (·.name)) = true)
    (hInv : StackInv (params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hT : TypedEnv Γ0 initialAnf) :
    StackMatchesTypes initialStack.stack (Γ0.map Prod.snd).reverse := by
  have hDistE : ∀ xs, distinctNamesPC xs = true → distinctNames xs = true := by
    intro xs; induction xs with
    | nil => intro _; rfl
    | cons x rest ih =>
        intro h
        simp only [distinctNamesPC, distinctNames, Bool.and_eq_true] at h ⊢
        exact ⟨h.1, ih h.2⟩
  exact stackMatchesTypes_of_entry params Γ0 initialAnf initialStack hΓ0 (hDistE _ hDist) hInv hT

/-- Per-public-method parametric verification gate (arbitrary-depth private helpers). -/
def checkParametricPublicMethodFuel (p : ANFProgram) (m : ANFMethod) : Bool :=
  if m.name == "constructor" then false
  else if !distinctNamesPC (m.params.map (·.name)) then false
  else if !checkNoForeignPHMethod p.methods p.properties m then false
  else if !checkExtMethodFuelNoPH p.methods p.properties m then false
  else if !checkExtMethodFuel p.methods (bindReadonlyCtorProps p.properties (canonicalCtorArgs p.properties)) m then false
  else
    match initialParamTypes? m.params with
    | none => false
    | some Γ0 =>
        let loweredOps := (Lower.lowerMethod p.methods p.properties m).ops
        let finalOps := Pipeline.peepholeMethodOps loweredOps
        let foldedOps := foldPushRollPick finalOps
        let ts0 := (Γ0.map Prod.snd).reverse
        checkParametricPeephole (ctorValTypeAt p.properties) loweredOps ts0 &&
        allPlaceholdersInReadonlySlots p.properties finalOps &&
        noPlaceholderBeforeRollPick finalOps &&
        compEmittableOpsExt foldedOps &&
        opsMinimalSafe finalOps &&
        checkCanonMethodParam p.properties foldedOps m.params.length

/-- Per-public-method parametric verification gate (depth-1 `evalBindingsP`). -/
def checkParametricPublicMethod (p : ANFProgram) (m : ANFMethod) : Bool :=
  ANF.Eval.callDepth1Bindings p.methods m.body && checkParametricPublicMethodFuel p m

/-- **Single-method parametric constructor-template verification gate (arbitrary-depth private helpers).** -/
def parametricCtorCFFuelVerifiedB (p : ANFProgram) : Bool :=
  if !WF.programIsWF p then false
  else if !distinctNamesPC (p.properties.map (·.name)) then false
  else if !allUnboundReadonlySupported p.properties then false
  else
    match p.methods.filter (·.isPublic) with
    | [m] => checkParametricPublicMethodFuel p m
    | _   => false

/-- **Single-method parametric constructor-template verification gate (depth-1 `evalBindingsP`).** -/
def parametricCtorCFVerifiedB (p : ANFProgram) : Bool :=
  if !WF.programIsWF p then false
  else if !distinctNamesPC (p.properties.map (·.name)) then false
  else if !allUnboundReadonlySupported p.properties then false
  else
    match p.methods.filter (·.isPublic) with
    | [m] => checkParametricPublicMethod p m
    | _   => false

/-- **Multi-method dispatch parametric constructor-template verification gate (arbitrary-depth private helpers).** -/
def parametricCtorDispatchFuelVerifiedB (p : ANFProgram) : Bool :=
  if !WF.programIsWF p then false
  else if !distinctNamesPC (p.properties.map (·.name)) then false
  else if !allUnboundReadonlySupported p.properties then false
  else
    let pubMethods := p.methods.filter (·.isPublic)
    if pubMethods.length < 2 || pubMethods.length > 17 then false
    else pubMethods.all (checkParametricPublicMethodFuel p)

/-- **Multi-method dispatch parametric constructor-template verification gate (depth-1 `evalBindingsP`).** -/
def parametricCtorDispatchVerifiedB (p : ANFProgram) : Bool :=
  if !WF.programIsWF p then false
  else if !distinctNamesPC (p.properties.map (·.name)) then false
  else if !allUnboundReadonlySupported p.properties then false
  else
    let pubMethods := p.methods.filter (·.isPublic)
    if pubMethods.length < 2 || pubMethods.length > 17 then false
    else pubMethods.all (checkParametricPublicMethod p)

/-- Helper proving `substitutePlaceholdersTree` distributes cleanly over `dispatchOps`. -/
theorem substitutePlaceholdersTree_dispatchOps (args : Nat → PushVal) :
    ∀ (ms : List StackMethod) (i : Nat),
      substitutePlaceholdersTree args (dispatchOps i ms) =
      dispatchOps i (ms.map (fun m => { m with ops := substitutePlaceholdersTree args m.ops }))
  | [], _ => rfl
  | [m], i => by
      simp only [dispatchOps, List.map_cons, List.map_nil, substitutePlaceholdersTree_append]
      rfl
  | m :: m' :: rest, i => by
      simp only [dispatchOps, List.map_cons]
      rw [substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_2,
          substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_2,
          substitutePlaceholdersTree.eq_1, substTree_ifOp_some]
      have hDrop : substitutePlaceholdersTree args (.drop :: m.ops) =
          .drop :: substitutePlaceholdersTree args m.ops := rfl
      rw [hDrop, substitutePlaceholdersTree_dispatchOps args (m' :: rest) (i + 1)]
      rfl

theorem allPlaceholdersInReadonlySlots_dispatchOps (props : List ANFProperty) :
    ∀ (ms : List StackMethod) (i : Nat),
      (∀ m ∈ ms, allPlaceholdersInReadonlySlots props m.ops = true) →
      allPlaceholdersInReadonlySlots props (dispatchOps i ms) = true
  | [], _, _ => by simp [dispatchOps, allPlaceholdersInReadonlySlots]
  | [m], i, hAll => by
      have hm := hAll m List.mem_cons_self
      simp only [dispatchOps, List.cons_append, List.nil_append]
      unfold allPlaceholdersInReadonlySlots; unfold allPlaceholdersInReadonlySlots
      exact hm
  | m :: m' :: rest, i, hAll => by
      have hm := hAll m List.mem_cons_self
      have hRest := allPlaceholdersInReadonlySlots_dispatchOps props (m' :: rest) (i + 1)
        (fun x hx => hAll x (List.mem_cons_of_mem m hx))
      simp only [dispatchOps]
      unfold allPlaceholdersInReadonlySlots; unfold allPlaceholdersInReadonlySlots
      unfold allPlaceholdersInReadonlySlots; unfold allPlaceholdersInReadonlySlots
      have hDrop : allPlaceholdersInReadonlySlots props (.drop :: m.ops) = true := by
        unfold allPlaceholdersInReadonlySlots; exact hm
      simp [hDrop, hRest, allPlaceholdersInReadonlySlots]

theorem opsMinimalSafe_dispatchOps :
    ∀ (ms : List StackMethod) (i : Nat),
      i + ms.length ≤ 17 →
      (∀ m ∈ ms, opsMinimalSafe m.ops = true) →
      opsMinimalSafe (dispatchOps i ms) = true
  | [], _, _, _ => rfl
  | [m], i, hLe, hAll => by
      have hi : i < 256 := by simp at hLe; omega
      have hPush : opMinimalSafe (.push (.bigint (Int.ofNat i))) = true :=
        pushValMinimalSafe_nat_lt256 i hi
      have hOp : opMinimalSafe (.opcode "OP_NUMEQUALVERIFY") = true := by decide
      have hm := hAll m List.mem_cons_self
      simp only [dispatchOps, List.cons_append, List.nil_append, opsMinimalSafe,
        hPush, hOp, hm, Bool.and_true]
  | m :: m' :: rest, i, hLe, hAll => by
      have hi : i < 256 := by simp at hLe; omega
      have hPush : opMinimalSafe (.push (.bigint (Int.ofNat i))) = true :=
        pushValMinimalSafe_nat_lt256 i hi
      have hOp : opMinimalSafe (.opcode "OP_NUMEQUAL") = true := by decide
      have hDup : opMinimalSafe .dup = true := rfl
      have hDrop : opMinimalSafe .drop = true := rfl
      have hm := hAll m List.mem_cons_self
      have hRest := opsMinimalSafe_dispatchOps (m' :: rest) (i + 1) (by simp at hLe ⊢; omega)
        (fun x hx => hAll x (List.mem_cons_of_mem m hx))
      have hIf : opMinimalSafe (.ifOp (.drop :: m.ops) (some (dispatchOps (i + 1) (m' :: rest)))) = true := by
        simp only [opMinimalSafe, opsMinimalSafe, hm, hRest, Bool.and_true]
      simp only [dispatchOps, opsMinimalSafe, hDup, hPush, hOp, hIf, Bool.and_true]

/-- **Core per-method parametric soundness lemma (used by both single-method and dispatch capstones).** -/
theorem checkParametricPublicMethodFuel_sound
    (p : ANFProgram) (m : ANFMethod) (ctorArgs : Nat → PushVal)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hDistinctProps : (p.properties.map (·.name)).Nodup)
    (hSup : allUnboundReadonlySupported p.properties = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hChk : checkParametricPublicMethodFuel p m = true)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
    acceptAgrees
      (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf m.body)
      (runOps (canonOpsExt (foldPushRollPick (substitutePlaceholdersTree normArgs finalOps))) initialStack) ∧
    compEmittableOpsExt (foldPushRollPick (substitutePlaceholdersTree normArgs finalOps)) = true ∧
    allPlaceholdersInReadonlySlots p.properties finalOps = true ∧
    opsMinimalSafe finalOps = true := by
  unfold checkParametricPublicMethodFuel at hChk
  cases hCtor : (m.name == "constructor") with
  | true => simp [hCtor] at hChk
  | false =>
      simp only [hCtor, Bool.false_eq_true, ↓reduceIte] at hChk
      cases hDist : distinctNamesPC (m.params.map (·.name)) with
      | false => simp [hDist] at hChk
      | true =>
          simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
          cases hNoF : checkNoForeignPHMethod p.methods p.properties m with
          | false => simp [hNoF] at hChk
          | true =>
              simp only [hNoF, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
              cases hExtNoPH : checkExtMethodFuelNoPH p.methods p.properties m with
              | false => simp [hExtNoPH] at hChk
              | true =>
                  simp only [hExtNoPH, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
                  cases hExtCan : checkExtMethodFuel p.methods (bindReadonlyCtorProps p.properties (canonicalCtorArgs p.properties)) m with
                  | false => simp [hExtCan] at hChk
                  | true =>
                      simp only [hExtCan, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hΓ0,
                        Bool.and_eq_true] at hChk
                      obtain ⟨⟨⟨⟨⟨hPeepOK, hSlotsOK⟩, hNoRP⟩, hEmitOK⟩, hMinOK⟩, hCanonAll⟩ := hChk
                      let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
                      let loweredOps := (Lower.lowerMethod p.methods p.properties m).ops
                      let finalOps := Pipeline.peepholeMethodOps loweredOps
                      let foldedOps := foldPushRollPick finalOps
                      have hNormValid : ReadonlyCtorArgsValid p.properties normArgs := by
                        intro i pr hGet hRo
                        have hEq := normalizeReadonlyCtorArgs_eq_on_readonly p.properties ctorArgs i pr hGet hRo
                        simpa [normArgs, hEq] using hValid i pr hGet hRo
                      have hExtCtor : checkExtMethodFuel p.methods (bindReadonlyCtorProps p.properties normArgs) m = true := by
                        rw [checkExtMethodFuel_congr_bindReadonlyCtor p.methods p.properties normArgs m hSup hDistinctProps hNormValid hExtNoPH]
                        exact hExtCan
                      have hPropsNorm : PropsMatch (bindReadonlyCtorProps p.properties normArgs) initialAnf := by
                        rw [bindReadonlyCtorProps_congr_normalize p.properties ctorArgs hDistinctProps]
                        exact hProps
                      have hSim := sim_lowerMethod_ext_fuel (bindReadonlyCtorProgram p normArgs) m
                        initialAnf initialStack Γ0 hΓ0 hExtCtor hInv hT hPropsNorm hParams
                      have hLowSub := lowerMethod_bindReadonlyCtor_eq_subst p.methods p.properties normArgs m hNoF
                      have hMatch0 := stackMatchesTypes_of_entry_pc m.params Γ0 initialAnf initialStack hΓ0 hDist hInv hT
                      have hPeepEq := peepholeMethodOps_subst_runOps_eq_of_paramOK
                        (ctorValTypeAt p.properties) normArgs
                        loweredOps (Γ0.map Prod.snd).reverse initialStack
                        (normalizeReadonlyCtorArgs_hasType p.properties ctorArgs hValid)
                        hPeepOK hMatch0 hAlt0
                      have hFoldSub := foldPushRollPick_subst_comm normArgs finalOps hNoRP
                      have hEmitSub : compEmittableOpsExt (foldPushRollPick (substitutePlaceholdersTree normArgs finalOps)) = true := by
                        rw [hFoldSub]
                        exact compEmittableOpsExt_subst normArgs (normalizeReadonlyCtorArgs_emittable p.properties ctorArgs hValid) foldedOps hEmitOK
                      have hCanonSub : checkCanonMethod (foldPushRollPick (substitutePlaceholdersTree normArgs finalOps)) m.params.length = true := by
                        rw [hFoldSub]
                        exact checkCanonMethod_subst_of_param p.properties foldedOps m.params.length 64 ctorArgs hValid hCanonAll
                      have hLen0 : initialStack.stack.length = m.params.length := by
                        rw [hInv.lenEq]; simp
                      have hEqAcc : ∀ r : EvalResult StackState,
                          scriptAccepts r = (match r with | .ok s' => (match s'.stack with | [] => false | v :: _ => Stack.Eval.asBool? v == some true) | .error _ => false) := by
                        intro r; cases r with
                        | error _ => rfl
                        | ok st =>
                            unfold scriptAccepts Stack.Eval.topTruthy
                            cases hS : st.stack with
                            | nil => simp [hS]
                            | cons v _ =>
                                cases hB : Stack.Eval.asBool? v with
                                | none => simp [hS, hB]
                                | some b => cases b <;> simp [hS, hB]
                      have hCanonAcc :
                          scriptAccepts (runOps (canonOpsExt (foldPushRollPick (substitutePlaceholdersTree normArgs finalOps))) initialStack) =
                          scriptAccepts (runOps (foldPushRollPick (substitutePlaceholdersTree normArgs finalOps)) initialStack) := by
                        simpa [hEqAcc] using runOps_canonOpsExt_accepts_eq_of_checkCanonMethod
                          (foldPushRollPick (substitutePlaceholdersTree normArgs finalOps)) m.params.length
                          hCanonSub initialStack hLen0 hAlt0
                      have hFoldRun := runOps_foldPushRollPick (substitutePlaceholdersTree normArgs finalOps) initialStack
                      refine ⟨?_, hEmitSub, hSlotsOK, hMinOK⟩
                      unfold acceptAgrees at hSim ⊢
                      rw [hCanonAcc, hFoldRun, hPeepEq]
                      simpa [bindReadonlyCtorProgram, hLowSub] using hSim

/-- **Wave 88 Capstone 1 (Single-Method Nested-Call Parametric Constructor-Template Soundness):**
For ANY single-method contract template `p` passing `parametricCtorCFFuelVerifiedB p = true`,
and **EVERY** valid constructor-argument assignment `ctorArgs : Nat → PushVal` satisfying
`ReadonlyCtorArgsValid p.properties ctorArgs`, splicing `ctorArgs` into the template's
`.placeholder` slots produces deployed Bitcoin Script bytes that:
1. Have **exact `acceptAgrees` semantics** with `ANF.Eval.evalBindingsPFuel` under `ctorArgs`;
2. Satisfy **BIP-62 `MINIMALDATA`** unconditionally! -/
theorem parametricCtor_cf_nestedCall_splice_acceptAgrees
    (p : ANFProgram) (m : ANFMethod)
    (ctorArgs : Nat → PushVal)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : parametricCtorCFFuelVerifiedB p = true)
    (hSingle : p.methods.filter (·.isPublic) = [m])
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs) = true := by
  unfold parametricCtorCFFuelVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
      cases hDistP : distinctNamesPC (p.properties.map (·.name)) with
      | false => simp [hDistP] at hVer
      | true =>
          simp only [hDistP, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
          cases hSup : allUnboundReadonlySupported p.properties with
          | false => simp [hSup] at hVer
          | true =>
              simp only [hSup, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hSingle] at hVer
              have hDistinctProps := distinctNamesPC_nodup _ hDistP
              have ⟨hAcc, hEmitSub, hSlotsOK, hMinOK⟩ :=
                checkParametricPublicMethodFuel_sound p m ctorArgs Γ0 initialAnf initialStack
                  hDistinctProps hSup hValid hVer hΓ0 hInv hAlt0 hT hProps hParams
              dsimp only at hAcc hEmitSub hSlotsOK hMinOK ⊢
              let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
              let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
              have hSpliceEq :
                  spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs =
                  spliceConstructorSlots (opsToTemplatePartsTree finalOps) normArgs :=
                spliceConstructorSlots_congr_on_slots p.properties ctorArgs normArgs finalOps
                  (fun i pr hGet hRo => (normalizeReadonlyCtorArgs_eq_on_readonly p.properties ctorArgs i pr hGet hRo).symm)
                  hSlotsOK
              have hBytesEq :
                  ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray =
                  Emit.emitOpsFast (foldPushRollPick (substitutePlaceholdersTree normArgs finalOps)) := by
                rw [hSpliceEq, spliceConstructorSlots_tree_eq_directEmitFast]
                have hBA : ByteArray.mk (Emit.emitOpsFast (substitutePlaceholdersTree normArgs finalOps)).toList.toArray =
                    Emit.emitOpsFast (substitutePlaceholdersTree normArgs finalOps) := by
                  apply ByteArray.ext; simp [Parse.ByteArray.toList_eq_data_toList]
                rw [hBA, emitOpsFast_foldPushRollPick]
              refine ⟨?_, ?_⟩
              · unfold Pipeline.Soundness.runParsedBytes
                rw [hBytesEq, parseScript_emitOpsFast_of_compEmittableExt _ hEmitSub]
                exact hAcc
              · rw [hSpliceEq]
                exact spliceConstructorSlots_tree_minimalData finalOps normArgs hMinOK
                  (normalizeReadonlyCtorArgs_minimalSafe p.properties ctorArgs hValid)

/-- **Wave 88 Capstone 2 (Single-Method Depth-1 Parametric Constructor-Template Soundness).** -/
theorem parametricCtor_cf_splice_acceptAgrees
    (p : ANFProgram) (m : ANFMethod)
    (ctorArgs : Nat → PushVal)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : parametricCtorCFVerifiedB p = true)
    (hSingle : p.methods.filter (·.isPublic) = [m])
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs) = true := by
  have hD1 : ANF.Eval.callDepth1Bindings p.methods m.body = true := by
    unfold parametricCtorCFVerifiedB at hVer
    cases hWF : WF.programIsWF p <;> simp [hWF] at hVer
    cases hDist : distinctNamesPC (p.properties.map (·.name)) <;> simp [hDist] at hVer
    cases hSup : allUnboundReadonlySupported p.properties <;> simp [hSup] at hVer
    rw [hSingle] at hVer
    simp only [checkParametricPublicMethod, Bool.and_eq_true] at hVer
    exact hVer.1
  have hFuel : parametricCtorCFFuelVerifiedB p = true := by
    unfold parametricCtorCFVerifiedB at hVer
    unfold parametricCtorCFFuelVerifiedB
    cases hWF : WF.programIsWF p <;> simp [hWF] at hVer ⊢
    cases hDist : distinctNamesPC (p.properties.map (·.name)) <;> simp [hDist] at hVer ⊢
    cases hSup : allUnboundReadonlySupported p.properties <;> simp [hSup] at hVer ⊢
    rw [hSingle] at hVer ⊢
    simp only [checkParametricPublicMethod, Bool.and_eq_true] at hVer
    exact hVer.2
  have hRes := parametricCtor_cf_nestedCall_splice_acceptAgrees p m ctorArgs Γ0 initialAnf initialStack
    hFuel hSingle hValid hΓ0 hInv hAlt0 hT hProps hParams
  dsimp only at hRes ⊢
  rw [← ANF.Eval.evalBindingsPFuel_eq_evalBindingsP (Lower.defaultInlineBudget - 1) p.methods initialAnf m.body hD1]
  exact hRes

/-- **Wave 88 Capstone 3 (Multi-Method Dispatch Nested-Call Parametric Constructor-Template Soundness):**
For ANY `2 ≤ n ≤ 17` public-method contract template `p` passing
`parametricCtorDispatchFuelVerifiedB p = true`, and **EVERY** valid constructor-argument
assignment `ctorArgs : Nat → PushVal`, splicing `ctorArgs` into the dispatch template produces
deployed Bitcoin Script bytes that:
1. Route every valid selector `sel < n` with exact `acceptAgrees` to `ANF.Eval.evalBindingsPFuel`;
2. Satisfy BIP-62 `MINIMALDATA` unconditionally! -/
theorem parametricCtor_dispatch_nestedCall_splice_acceptAgrees
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : parametricCtorDispatchFuelVerifiedB p = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf) :
    let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
      let sm := Lower.lowerMethod p.methods p.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf
        ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes deployedBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs) = true := by
  let pubAnf := p.methods.filter (·.isPublic)
  let m := pubAnf[sel]'hSel
  unfold parametricCtorDispatchFuelVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
      cases hDistP : distinctNamesPC (p.properties.map (·.name)) with
      | false => simp [hDistP] at hVer
      | true =>
          simp only [hDistP, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
          cases hSup : allUnboundReadonlySupported p.properties with
          | false => simp [hSup] at hVer
          | true =>
              simp only [hSup, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
              cases hRng : (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) with
              | true =>
                  change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hVer
                  rw [hRng] at hVer; cases hVer
              | false =>
                  change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hVer
                  rw [hRng] at hVer
                  simp only [Bool.false_eq_true, ↓reduceIte, List.all_eq_true] at hVer
                  have hBounds : 2 ≤ pubAnf.length ∧ pubAnf.length ≤ 17 := by
                    simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not] at hRng; omega
                  have hDistinctProps := distinctNamesPC_nodup _ hDistP
                  let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
                  let pubStack := pubAnf.map (fun x =>
                    let sm := Lower.lowerMethod p.methods p.properties x
                    { sm with ops := Pipeline.peepholeMethodOps sm.ops })
                  let templateOps := dispatchOps 0 pubStack
                  have hPerMethod : ∀ x ∈ pubAnf,
                      let fOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties x).ops
                      allPlaceholdersInReadonlySlots p.properties fOps = true ∧
                      noPlaceholderBeforeRollPick fOps = true ∧
                      compEmittableOpsExt (foldPushRollPick fOps) = true ∧
                      opsMinimalSafe fOps = true := by
                    intro x hx
                    have hCx := hVer x hx
                    unfold checkParametricPublicMethodFuel at hCx
                    repeat (split at hCx; · cases hCx)
                    simp only [Bool.and_eq_true] at hCx
                    exact ⟨hCx.1.1.1.1.2, hCx.1.1.1.2, hCx.1.1.2, hCx.1.2⟩
                  have hAllSlots : allPlaceholdersInReadonlySlots p.properties templateOps = true :=
                    allPlaceholdersInReadonlySlots_dispatchOps p.properties pubStack 0 fun sm hsm => by
                      obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hsm; exact (hPerMethod x hx).1
                  have hAllMin : opsMinimalSafe templateOps = true :=
                    opsMinimalSafe_dispatchOps pubStack 0 (by simp [pubStack]; omega) fun sm hsm => by
                      obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hsm; exact (hPerMethod x hx).2.2.2
                  have hSpliceEq :
                      spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs =
                      spliceConstructorSlots (opsToTemplatePartsTree templateOps) normArgs :=
                    spliceConstructorSlots_congr_on_slots p.properties ctorArgs normArgs templateOps
                      (fun i pr hGet hRo => (normalizeReadonlyCtorArgs_eq_on_readonly p.properties ctorArgs i pr hGet hRo).symm)
                      hAllSlots
                  let substStack := pubStack.map (fun sm => { sm with ops := substitutePlaceholdersTree normArgs sm.ops })
                  let foldedStack := substStack.map (fun sm => { sm with ops := foldPushRollPick sm.ops })
                  let canonStack := foldedStack.map (fun sm => { sm with ops := canonOpsExt sm.ops })
                  have hEmitFolded : ∀ sm ∈ foldedStack, compEmittableOpsExt sm.ops = true := by
                    intro sm hsm
                    obtain ⟨sm1, hsm1, rfl⟩ := List.mem_map.mp hsm
                    obtain ⟨sm0, hsm0, rfl⟩ := List.mem_map.mp hsm1
                    obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hsm0
                    have ⟨_, hNoRP, hEmit, _⟩ := hPerMethod x hx
                    rw [foldPushRollPick_subst_comm normArgs _ hNoRP]
                    exact compEmittableOpsExt_subst normArgs (normalizeReadonlyCtorArgs_emittable p.properties ctorArgs hValid) _ hEmit
                  have hBytesEq :
                      ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray =
                      Emit.emitOpsFast (dispatchOps 0 foldedStack) := by
                    rw [hSpliceEq, spliceConstructorSlots_tree_eq_directEmitFast]
                    have hBA : ByteArray.mk (Emit.emitOpsFast (substitutePlaceholdersTree normArgs templateOps)).toList.toArray =
                        Emit.emitOpsFast (substitutePlaceholdersTree normArgs templateOps) := by
                      apply ByteArray.ext; simp [Parse.ByteArray.toList_eq_data_toList]
                    rw [hBA, substitutePlaceholdersTree_dispatchOps normArgs pubStack 0]
                    rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
                    exact (emitOps_dispatchOps_foldPushRollPick substStack 0).symm
                  have hCompDisp := compEmittableOpsExt_dispatchOps foldedStack 0
                    (by simp [foldedStack, substStack, pubStack]; omega) hEmitFolded
                  have hParse : parseScript (ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray) =
                      .ok (dispatchOps 0 canonStack) := by
                    rw [hBytesEq, parseScript_emitOpsFast_of_compEmittableExt _ hCompDisp,
                        canonOpsExt_dispatchOps foldedStack 0 (by simp [foldedStack, substStack, pubStack]; omega)]
                  have hSelCanon : sel < canonStack.length := by
                    simp [canonStack, foldedStack, substStack, pubStack]; exact hSel
                  have ⟨hAccM, _, _, _⟩ :=
                    checkParametricPublicMethodFuel_sound p m ctorArgs Γ0 initialAnf initialStack
                      hDistinctProps hSup hValid (hVer m (List.getElem_mem hSel)) hΓ0 hInv hAlt0 hT hProps hParams
                  refine ⟨?_, ?_⟩
                  · unfold Pipeline.Soundness.runParsedBytes
                    rw [hParse]; dsimp only
                    change acceptAgrees _ (runOps (dispatchOps 0 canonStack)
                      { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack })
                    have hR := runOps_dispatchOps_valid canonStack 0 sel hSelCanon initialStack.stack initialStack
                    simp only [Nat.zero_add] at hR
                    rw [hR]
                    have hOpsAt : canonStack[sel].ops =
                        canonOpsExt (foldPushRollPick (substitutePlaceholdersTree normArgs
                          (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops))) := by
                      simp [canonStack, foldedStack, substStack, pubStack, m]
                    rw [hOpsAt]
                    exact hAccM
                  · rw [hSpliceEq]
                    exact spliceConstructorSlots_tree_minimalData templateOps normArgs hAllMin
                      (normalizeReadonlyCtorArgs_minimalSafe p.properties ctorArgs hValid)

/-- **Wave 88 Capstone 4 (Multi-Method Dispatch Depth-1 Parametric Constructor-Template Soundness).** -/
theorem parametricCtor_dispatch_splice_acceptAgrees
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : parametricCtorDispatchVerifiedB p = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf) :
    let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
      let sm := Lower.lowerMethod p.methods p.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf
        ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes deployedBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs) = true := by
  have hD1 : ANF.Eval.callDepth1Bindings p.methods ((p.methods.filter (·.isPublic))[sel]'hSel).body = true := by
    unfold parametricCtorDispatchVerifiedB at hVer
    cases hWF : WF.programIsWF p <;> simp [hWF] at hVer
    cases hDist : distinctNamesPC (p.properties.map (·.name)) <;> simp [hDist] at hVer
    cases hSup : allUnboundReadonlySupported p.properties <;> simp [hSup] at hVer
    have ⟨hMemM, hPubM⟩ := List.mem_filter.mp (List.getElem_mem hSel)
    have hAll := hVer.2 _ hMemM
    rw [hPubM] at hAll
    simp only [Bool.true_eq_false, false_or, checkParametricPublicMethod, Bool.and_eq_true] at hAll
    exact hAll.1
  have hFuel : parametricCtorDispatchFuelVerifiedB p = true := by
    unfold parametricCtorDispatchVerifiedB at hVer
    unfold parametricCtorDispatchFuelVerifiedB
    cases hWF : WF.programIsWF p <;> simp [hWF] at hVer ⊢
    cases hDist : distinctNamesPC (p.properties.map (·.name)) <;> simp [hDist] at hVer ⊢
    cases hSup : allUnboundReadonlySupported p.properties <;> simp [hSup] at hVer ⊢
    rcases hVer with ⟨⟨hLo, hHi⟩, hAll⟩
    refine ⟨⟨hLo, hHi⟩, ?_⟩
    intro x hx
    rcases hAll x hx with hFalse | hOk
    · exact Or.inl hFalse
    · simp only [checkParametricPublicMethod, Bool.and_eq_true] at hOk
      exact Or.inr hOk.2
  have hRes := parametricCtor_dispatch_nestedCall_splice_acceptAgrees p ctorArgs sel hSel Γ0 initialAnf initialStack
    hFuel hValid hΓ0 hInv hAlt0 hT hProps hParams
  dsimp only at hRes ⊢
  rw [← ANF.Eval.evalBindingsPFuel_eq_evalBindingsP (Lower.defaultInlineBudget - 1) p.methods initialAnf _ hD1]
  exact hRes

/-- **Wave 88 Capstone 5 (Universal Out-of-Range Selector Rejection for Parametric Dispatch Templates):**
For EVERY valid constructor-argument assignment `ctorArgs`, any selector outside `[0, n)` is
rejected immediately (`scriptAccepts = false`). -/
theorem parametricCtor_dispatch_splice_invalid_selector_rejects
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (sel : Int) (hOut : sel < 0 ∨ sel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length)
    (initialStack : StackState)
    (hVer : parametricCtorDispatchFuelVerifiedB p = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs) :
    let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
      let sm := Lower.lowerMethod p.methods p.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    scriptAccepts
      (Pipeline.Soundness.runParsedBytes deployedBytes
        { initialStack with stack := .vBigint sel :: initialStack.stack }) = false := by
  let pubAnf := p.methods.filter (·.isPublic)
  unfold parametricCtorDispatchFuelVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
      cases hDistP : distinctNamesPC (p.properties.map (·.name)) with
      | false => simp [hDistP] at hVer
      | true =>
          simp only [hDistP, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
          cases hSup : allUnboundReadonlySupported p.properties with
          | false => simp [hSup] at hVer
          | true =>
              simp only [hSup, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
              cases hRng : (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) with
              | true =>
                  change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hVer
                  rw [hRng] at hVer; cases hVer
              | false =>
                  change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hVer
                  rw [hRng] at hVer
                  simp only [Bool.false_eq_true, ↓reduceIte, List.all_eq_true] at hVer
                  have hBounds : 2 ≤ pubAnf.length ∧ pubAnf.length ≤ 17 := by
                    simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not] at hRng; omega
                  let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
                  let pubStack := pubAnf.map (fun x =>
                    let sm := Lower.lowerMethod p.methods p.properties x
                    { sm with ops := Pipeline.peepholeMethodOps sm.ops })
                  let templateOps := dispatchOps 0 pubStack
                  have hPerMethod : ∀ x ∈ pubAnf,
                      let fOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties x).ops
                      allPlaceholdersInReadonlySlots p.properties fOps = true ∧
                      noPlaceholderBeforeRollPick fOps = true ∧
                      compEmittableOpsExt (foldPushRollPick fOps) = true := by
                    intro x hx
                    have hCx := hVer x hx
                    unfold checkParametricPublicMethodFuel at hCx
                    repeat (split at hCx; · cases hCx)
                    simp only [Bool.and_eq_true] at hCx
                    exact ⟨hCx.1.1.1.1.2, hCx.1.1.1.2, hCx.1.1.2⟩
                  have hAllSlots : allPlaceholdersInReadonlySlots p.properties templateOps = true :=
                    allPlaceholdersInReadonlySlots_dispatchOps p.properties pubStack 0 fun sm hsm => by
                      obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hsm; exact (hPerMethod x hx).1
                  have hSpliceEq :
                      spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs =
                      spliceConstructorSlots (opsToTemplatePartsTree templateOps) normArgs :=
                    spliceConstructorSlots_congr_on_slots p.properties ctorArgs normArgs templateOps
                      (fun i pr hGet hRo => (normalizeReadonlyCtorArgs_eq_on_readonly p.properties ctorArgs i pr hGet hRo).symm)
                      hAllSlots
                  let substStack := pubStack.map (fun sm => { sm with ops := substitutePlaceholdersTree normArgs sm.ops })
                  let foldedStack := substStack.map (fun sm => { sm with ops := foldPushRollPick sm.ops })
                  let canonStack := foldedStack.map (fun sm => { sm with ops := canonOpsExt sm.ops })
                  have hEmitFolded : ∀ sm ∈ foldedStack, compEmittableOpsExt sm.ops = true := by
                    intro sm hsm
                    obtain ⟨sm1, hsm1, rfl⟩ := List.mem_map.mp hsm
                    obtain ⟨sm0, hsm0, rfl⟩ := List.mem_map.mp hsm1
                    obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hsm0
                    have ⟨_, hNoRP, hEmit⟩ := hPerMethod x hx
                    rw [foldPushRollPick_subst_comm normArgs _ hNoRP]
                    exact compEmittableOpsExt_subst normArgs (normalizeReadonlyCtorArgs_emittable p.properties ctorArgs hValid) _ hEmit
                  have hBytesEq :
                      ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray =
                      Emit.emitOpsFast (dispatchOps 0 foldedStack) := by
                    rw [hSpliceEq, spliceConstructorSlots_tree_eq_directEmitFast]
                    have hBA : ByteArray.mk (Emit.emitOpsFast (substitutePlaceholdersTree normArgs templateOps)).toList.toArray =
                        Emit.emitOpsFast (substitutePlaceholdersTree normArgs templateOps) := by
                      apply ByteArray.ext; simp [Parse.ByteArray.toList_eq_data_toList]
                    rw [hBA, substitutePlaceholdersTree_dispatchOps normArgs pubStack 0]
                    rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
                    exact (emitOps_dispatchOps_foldPushRollPick substStack 0).symm
                  have hCompDisp := compEmittableOpsExt_dispatchOps foldedStack 0
                    (by simp [foldedStack, substStack, pubStack]; omega) hEmitFolded
                  have hParse : parseScript (ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray) =
                      .ok (dispatchOps 0 canonStack) := by
                    rw [hBytesEq, parseScript_emitOpsFast_of_compEmittableExt _ hCompDisp,
                        canonOpsExt_dispatchOps foldedStack 0 (by simp [foldedStack, substStack, pubStack]; omega)]
                  have hCanonNe : canonStack ≠ [] := by
                    intro h; have hL := congrArg List.length h
                    simp only [canonStack, foldedStack, substStack, pubStack, List.length_map, List.length_nil] at hL
                    have hGe2 := hBounds.1; omega
                  have hOutCanon : sel < Int.ofNat 0 ∨ sel ≥ Int.ofNat (0 + canonStack.length) := by
                    simp only [canonStack, foldedStack, substStack, pubStack, List.length_map, Nat.zero_add, Int.ofNat_eq_natCast]
                    simpa [Int.ofNat_eq_natCast] using hOut
                  dsimp only
                  unfold Pipeline.Soundness.runParsedBytes
                  rw [hParse]; dsimp only
                  change scriptAccepts (runOps (dispatchOps 0 canonStack)
                    { initialStack with stack := .vBigint sel :: initialStack.stack }) = false
                  rw [runOps_dispatchOps_invalid canonStack 0 hCanonNe sel hOutCanon initialStack.stack initialStack]
                  rfl

/-! ## 7. Anti-Vacuity `#guard` Witness & Axiom Audits -/

private def sampleUnboundP2PKH : ANFProgram :=
  { contractName := "P2PKH"
    properties := [{ name := "pubKeyHash", type := .addr, readonly := true, initialValue := none }]
    methods := [
      { name := "unlock"
        params := [{ name := "sig", type := .sig }, { name := "pubKey", type := .pubKey }]
        body := [
          ⟨"t0", .loadParam "pubKey", none⟩,
          ⟨"t1", .call "hash160" ["t0"], none⟩,
          ⟨"t2", .loadProp "pubKeyHash", none⟩,
          ⟨"t3", .binOp "===" "t1" "t2" (some "bytes"), none⟩,
          ⟨"t4", .assert "t3", none⟩,
          ⟨"t5", .loadParam "sig", none⟩,
          ⟨"t6", .loadParam "pubKey", none⟩,
          ⟨"t7", .call "checkSig" ["t5", "t6"], none⟩,
          ⟨"t8", .assert "t7", none⟩
        ]
        isPublic := true }
    ] }

#guard parametricCtorCFVerifiedB sampleUnboundP2PKH == true
#guard parametricCtorCFFuelVerifiedB sampleUnboundP2PKH == true

#audit_axioms lowerMethod_bindReadonlyCtor_eq_subst
#audit_axioms parametricCtor_cf_splice_acceptAgrees
#audit_axioms parametricCtor_cf_nestedCall_splice_acceptAgrees
#audit_axioms parametricCtor_dispatch_splice_acceptAgrees
#audit_axioms parametricCtor_dispatch_nestedCall_splice_acceptAgrees
#audit_axioms parametricCtor_dispatch_splice_invalid_selector_rejects

end ParametricCtor
end CompSim
end RunarVerification.Stack
