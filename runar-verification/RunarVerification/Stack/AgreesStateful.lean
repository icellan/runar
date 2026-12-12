import RunarVerification.Stack.StatefulBridge
import RunarVerification.Stack.Accept
import RunarVerification.Script.Parse
import RunarVerification.Script.Emit
import RunarVerification.Script.EmitCorrect
import RunarVerification.Stack.CompSim.PushTxProof
import RunarVerification.Stack.CompSim.StatefulCore

/-! # `Stack/AgreesStateful.lean` — canonical stateful-method consume substrate

**Path 2 — stateful sub-omnibus retirement substrate.** This file carries the
lowering, runtime, and parse-round-trip facts for the CANONICAL stateful
method — a single-param public method whose body is exactly the gated
stateful prologue

    `_cp0 := check_preimage pre ;  _v := assert _cp0`

(the auto-injected entry wrapper of `StatefulSmartContract` methods, with no
user logic and no state-output epilogue).  Together with the
`StatefulBridge` keystone (the `checkPreimage ⟷ checkSig` BIP-143 bridge)
these discharge the stateful family's omnibus branch for the canonical
fragment, replacing the `compileSafe_observational_correct_modulo_stateful_codegen`
axiom with a PROVEN consume theorem (sited in `Pipeline.lean`).

## The constant lowering

The whole method lowers to a CONSTANT op list: the preimage param is
consumed in place (depth-0 last-use ⇒ `bringToTop` emits `[]`), the implicit
`_opPushTxSig` swaps up, the synthetic key `G` is pushed, and the terminal
`assert`'s `OP_VERIFY` is elided (public method, body ends in assert):

    `[OP_CODESEPARATOR, .swap, .push G, OP_CHECKSIGVERIFY]`

Its success bit on the Stack side is exactly `authBackend.checkSig sig G`;
on the ANF side it is `Crypto.checkPreimage preimage`
(`StatefulBridge.gatedStatefulPrologue_isSome_eq`); the bridge axiom equates
the two under a valid BIP-143 context.

Side conditions `pre ≠ "_cp0"` / `pre ≠ "_opPushTxSig"` exclude the
name-collision corner where the lowering would shadow the auto-injected
binding or the implicit signature slot (the classifier checks both).

No `sorry`/`admit`. BUG-100 adds two opaque OP_PUSH_TX codegen→runtime
shims (`runOps_checkPreimageBindingRaw_eq`,
`runOps_statefulFullParsedOps_scriptAccepts`) that RETIRE the pre-BUG-100
`StatefulBridge.exists_checkSig_witness_under_validTxContext` witness axiom
(net +1: 70 → 71; see TRUST_MANIFEST.md). -/

namespace RunarVerification.Stack.AgreesStateful

open RunarVerification.ANF RunarVerification.Stack RunarVerification.Stack.Eval
open RunarVerification.ANF.Eval (Value)
open RunarVerification.ANF.Eval.Crypto

/-- The compiler's synthetic BIP-143 key: the secp256k1 generator point `G`
in compressed SEC form (33 bytes).  The byte literal now lives in
`StatefulBridge.stG` (the witness-existence axiom is stated over it); this
is a definitional alias, byte-identical to the local constant in
`Lower.lowerCheckPreimageOpsLive`. -/
def stG : ByteArray := StatefulBridge.stG

/-- The canonical stateful method's CONSTANT lowered op list (BUG-100).

The auto-injected `check_preimage` lowers to `OP_CODESEPARATOR` followed by
the fixed 422-byte on-chain OP_PUSH_TX binding blob (a single opaque
`.rawBytes` op — `Lower.checkPreimageBindingBytes`); the terminal `assert`'s
`OP_VERIFY` is elided (public method, body ends in assert). No
spender-supplied `_opPushTxSig` witness is loaded — the ECDSA signature is
derived on-chain from `hash256(preimage)`. -/
def statefulPrologueOps : List StackOp :=
  [.opcode "OP_CODESEPARATOR", .rawBytes Lower.checkPreimageBindingBytes]

/-! ### The opaque crypto-boundary shim for the OP_PUSH_TX binding blob

The `.rawBytes` binding blob is real executable Bitcoin Script (hash256 +
on-chain ECDSA derivation + `OP_CHECKSIGVERIFY`), but the Stack evaluator
models `.rawBytes` as an opaque data push (`Stack/Eval.lean`), so its abort
behaviour is invisible to `runOps`. The DEPLOYED bytes, once parsed, decode
into the blob's constituent opcodes; we characterise the runtime effect of
running THAT parsed op sequence with a single axiom — structurally the peer
of `Blake3.runOps_b3HashOps_eq`: a codegen→runtime bridge whose runtime
confidence is carried outside Lean by the TS reference
(`oppushtx-codegen.ts`, validated end-to-end against the BSV interpreter).

`statefulPrologueParsedOps` is the op sequence the DEPLOYED prologue bytes
parse back to (`OP_CODESEPARATOR` + the 522 decoded blob opcodes); it is what
`runParsedBytes` actually executes. -/

open RunarVerification.Script RunarVerification.Script.Parse in
/-- The parsed image of the deployed prologue bytes (what `runParsedBytes`
runs). Defined as the parse result so `parseScript_emitOpsFast_statefulPrologue`
holds by construction (parse-success is a decidable Bool). -/
noncomputable def statefulPrologueParsedOps : List StackOp :=
  (parseScript (Emit.emitOpsFast statefulPrologueOps)).toOption.getD []

/-- Generic: a `.ok`-valued `Except` is recovered from its `toOption.getD`. -/
theorem except_ok_of_toOption_isSome {ε α : Type} [Inhabited α]
    (e : Except ε α) (h : e.toOption.isSome = true) :
    e = .ok (e.toOption.getD default) := by
  cases e with
  | ok a => rfl
  | error _ => simp [Except.toOption] at h

private theorem emitOps_append_as : ∀ (xs ys : List StackOp),
    Script.Emit.emitOps (xs ++ ys) = Script.Emit.emitOps xs ++ Script.Emit.emitOps ys
  | [], ys => by simp [Script.Emit.emitOps, ByteArray.empty_append]
  | x :: xs, ys => by
      simp [Script.Emit.emitOps, emitOps_append_as xs ys, ByteArray.append_assoc]

open RunarVerification.Script RunarVerification.Script.Parse in
/-- The deployed prologue bytes equal emitting `OP_CODESEPARATOR :: pushTxLowSOps 0x41`. -/
theorem emitOpsFast_statefulPrologue_eq_decoded :
    Emit.emitOpsFast statefulPrologueOps =
      Emit.emitOpsFast (.opcode "OP_CODESEPARATOR" :: CompSim.pushTxLowSOps 0x41) := by
  rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast,
    ← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
  unfold statefulPrologueOps
  have hPush : Emit.emitOps (CompSim.pushTxLowSOps 0x41) = Lower.checkPreimageBindingBytes := by
    simpa [CompSim.pushTxFlagByte] using CompSim.emitOps_pushTxLowSOps_for none CompSim.validPushTxFlagByte_default
  change Emit.emitOps ([.opcode "OP_CODESEPARATOR"] ++ [.rawBytes Lower.checkPreimageBindingBytes]) =
    Emit.emitOps ([.opcode "OP_CODESEPARATOR"] ++ CompSim.pushTxLowSOps 0x41)
  rw [emitOps_append_as, emitOps_append_as, hPush]
  simp [Emit.emitOps, Emit.emitStackOp]

open RunarVerification.Script RunarVerification.Script.Parse in
/-- Exact parse image of the deployed prologue bytes (zero axioms, zero `native_decide`). -/
theorem parseScript_emitOpsFast_statefulPrologue_exact :
    parseScript (Emit.emitOpsFast statefulPrologueOps) =
      .ok (.opcode "OP_CODESEPARATOR" :: CompSim.pushTxLowSOps 0x41) := by
  rw [emitOpsFast_statefulPrologue_eq_decoded]
  have hEmit : CompSim.compEmittableOpsExt
      (.opcode "OP_CODESEPARATOR" :: CompSim.pushTxLowSOps 0x41) = true := by
    have hSub := CompSim.compEmittableOpsExt_pushTxLowSOps 0x41 CompSim.validPushTxFlagByte_default
    have hSep : CompSim.isEmittableOpcodeName "OP_CODESEPARATOR" = true := by decide
    simp [CompSim.compEmittableOpsExt, CompSim.compEmittableOpExt, hSep, hSub]
  rw [CompSim.parseScript_emitOpsFast_of_compEmittableExt _ hEmit]
  have hCan : CompSim.canonOpsExt
      (.opcode "OP_CODESEPARATOR" :: CompSim.pushTxLowSOps 0x41) =
      .opcode "OP_CODESEPARATOR" :: CompSim.pushTxLowSOps 0x41 := by
    have hSub := CompSim.canonOpsExt_pushTxLowSOps 0x41 CompSim.validPushTxFlagByte_default
    simpa [CompSim.canonOpsExt, CompSim.canonOpExt] using hSub
  rw [hCan]

open RunarVerification.Script RunarVerification.Script.Parse in
/-- The deployed prologue bytes parse successfully (zero `native_decide`). -/
theorem statefulPrologue_parse_isSome :
    (parseScript (Emit.emitOpsFast statefulPrologueOps)).toOption.isSome = true := by
  rw [parseScript_emitOpsFast_statefulPrologue_exact]
  rfl

open RunarVerification.Script RunarVerification.Script.Parse in
/-- `statefulPrologueParsedOps` is definitionally equal to `OP_CODESEPARATOR :: pushTxLowSOps 0x41`. -/
theorem statefulPrologueParsedOps_eq :
    statefulPrologueParsedOps = .opcode "OP_CODESEPARATOR" :: CompSim.pushTxLowSOps 0x41 := by
  unfold statefulPrologueParsedOps
  rw [parseScript_emitOpsFast_statefulPrologue_exact]
  rfl

open RunarVerification.Script RunarVerification.Script.Parse in
/-- **M4 round-trip (BUG-100 form).** The deployed prologue bytes parse to
`statefulPrologueParsedOps`. Holds by construction from parse-success. -/
theorem parseScript_emitOpsFast_statefulPrologue :
    parseScript (Emit.emitOpsFast statefulPrologueOps) = .ok statefulPrologueParsedOps := by
  unfold statefulPrologueParsedOps
  exact except_ok_of_toOption_isSome _ statefulPrologue_parse_isSome

/-- **Wave 5b discharge of the OP_PUSH_TX binding theorem (zero axioms, zero `native_decide`).**

Running the parsed deployed prologue (`OP_CODESEPARATOR` + the decoded 422-byte
low-S binding blob `CompSim.pushTxLowSOps 0x41`) on a stack topped by the preimage
bytes is a NET-ZERO preimage-binding check under `CompSim.PushTxOracleConsistent 0x41`:
it leaves the stack unchanged when `Crypto.checkPreimage pre` holds and ABORTS with
`.assertFailed` otherwise. Proved directly from `CompSim.runOps_pushTxLowSOps_eq`. -/
theorem runOps_checkPreimageBindingRaw_eq
    (hOracle : CompSim.PushTxOracleConsistent 0x41)
    (pre : ByteArray) (rest : List RunarVerification.ANF.Eval.Value)
    (s : StackState) (hStack : s.stack = .vBytes pre :: rest) :
    Eval.runOps statefulPrologueParsedOps s
      = if RunarVerification.ANF.Eval.Crypto.checkPreimage pre
        then .ok { s with stack := .vBytes pre :: rest }
        else .error .assertFailed := by
  rw [statefulPrologueParsedOps_eq]
  have hSep : Eval.runOps [.opcode "OP_CODESEPARATOR"] s = .ok s := by
    simp [Eval.runOps, Eval.stepNonIf, Eval.runOpcode]
  rw [show (.opcode "OP_CODESEPARATOR" :: CompSim.pushTxLowSOps 0x41) =
      [.opcode "OP_CODESEPARATOR"] ++ CompSim.pushTxLowSOps 0x41 from rfl,
    Eval.runOps_append, hSep]
  dsimp only
  rw [CompSim.runOps_pushTxLowSOps_eq 0x41 pre rest s (hOracle.hash256_size pre) hStack,
    hOracle.checkSig_anyS_eq_checkPreimage pre]
  have hEqS : ({ s with stack := .vBytes pre :: rest } : StackState) = s := by
    cases s; simp only at hStack; subst hStack; rfl
  rw [hEqS]

/-! ## Part 1 — the lowering reduction (method ops = the constant list) -/

/-- `computeLastUses` of the gated prologue body: the preimage's only read is
binding 0, `_cp0`'s only read is binding 1. -/
theorem computeLastUses_statefulPrologue (pre : String) (hne1 : pre ≠ "_cp0") :
    Lower.computeLastUses (StatefulBridge.gatedStatefulPrologueBody pre)
      = [("_cp0", 1), (pre, 0)] := by
  simp [StatefulBridge.gatedStatefulPrologueBody, AgreesD2.statefulPrologueBody,
    Lower.computeLastUses, Lower.computeLastUses.go, Lower.collectRefs,
    Lower.lastUsesUpdate, hne1]

/-- The `check_preimage` binding lowers to the 4-op prologue: preimage consumed
in place (d0 last-use), `_opPushTxSig` swapped up (d1 consume), `G` pushed,
`OP_CHECKSIGVERIFY`. -/
theorem lowerValueP_checkPreimage_statefulPrologue
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (localBindings : List String) (pre : String)
    (hne1 : pre ≠ "_cp0") (hneCode : pre ≠ "_codePart") :
    Lower.lowerValueP progMethods props budget 0 [("_cp0", 1), (pre, 0)]
        [] localBindings [] [pre] "_cp0" (.checkPreimage pre none .lowS)
      = (statefulPrologueOps, (["_cp0"] : Stack.Lower.StackMap), localBindings) := by
  unfold Lower.lowerValueP
  simp [Lower.lowerCheckPreimageOpsLive, Lower.loadRefLive, Lower.bringToTop,
    Lower.StackMap.depth?, Lower.isLastUse,
    Lower.lastUsesLookup, Lower.listContains, List.findIdx?, List.findIdx?.go,
    Ne.symm hne1, hneCode, statefulPrologueOps]

/-- The auto-injected `assert _cp0` lowers to the bare `OP_VERIFY` (the
`_cp0` slot is consumed in place at d0 last-use). -/
theorem lowerValueP_assert_statefulPrologue
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (localBindings : List String) (pre : String)
    (hne1 : pre ≠ "_cp0") :
    Lower.lowerValueP progMethods props budget 1 [("_cp0", 1), (pre, 0)]
        [] localBindings [] ["_cp0"] "_v" (.assert "_cp0")
      = ([.opcode "OP_VERIFY"], [], localBindings) := by
  unfold Lower.lowerValueP
  simp [Lower.loadRefLive, Lower.bringToTop, Lower.StackMap.depth?,
    Lower.StackMap.popN, Lower.isLastUse, Lower.lastUsesLookup,
    Lower.listContains, List.findIdx?, List.findIdx?.go, hne1, Ne.symm hne1]

/-- The gated prologue body lowers (program-aware, liveness-on) to the 4-op
prologue followed by the terminal `OP_VERIFY` (elided later by
`lowerMethod`'s terminal-assert pass). Stated on the FULL `(ops, sm)`
pair — the post-body stack map is EMPTY, which the depth-gated epilogue
in `lowerMethod` (TS `cleanupExcessStack` parity) now inspects. -/
theorem lowerBindingsP_statefulPrologue
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (localBindings : List String) (pre : String)
    (hne1 : pre ≠ "_cp0") (hneCode : pre ≠ "_codePart") :
    (Lower.lowerBindingsP progMethods props budget 0 [("_cp0", 1), (pre, 0)]
        [] localBindings [] [pre]
        (StatefulBridge.gatedStatefulPrologueBody pre))
      = (statefulPrologueOps ++ [.opcode "OP_VERIFY"], ([] : Stack.Lower.StackMap)) := by
  show (Lower.lowerBindingsP progMethods props budget 0 [("_cp0", 1), (pre, 0)]
        [] localBindings [] [pre]
        [⟨"_cp0", .checkPreimage pre none .lowS, none⟩, ⟨"_v", .assert "_cp0", none⟩])
      = (statefulPrologueOps ++ [.opcode "OP_VERIFY"], [])
  rw [Lower.lowerBindingsP.eq_def]
  simp only [lowerValueP_checkPreimage_statefulPrologue progMethods props budget
    localBindings pre hne1 hneCode]
  rw [Lower.lowerBindingsP.eq_def]
  simp only [lowerValueP_assert_statefulPrologue progMethods props budget
    localBindings pre hne1]
  rw [Lower.lowerBindingsP.eq_def]
  simp

/-- **The method-level lowering reduction.**  A public single-param method
whose body is the gated stateful prologue lowers to the CONSTANT
`statefulPrologueOps`: the implicit `_opPushTxSig` slot is appended to the
initial stack map (`bindingsUseCheckPreimage = true`, `bindingsUseCodePart =
false`), the body lowers per `lowerBindingsP_statefulPrologue`, and the
terminal-assert elision drops the trailing `OP_VERIFY`. -/
theorem lowerMethod_ops_statefulPrologue
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (anfM : ANFMethod) (pre : String) (ty : ANFType)
    (hParams : anfM.params = [ANFParam.mk pre ty])
    (hBody : anfM.body = StatefulBridge.gatedStatefulPrologueBody pre)
    (hPub : anfM.isPublic = true)
    (hne1 : pre ≠ "_cp0") (hneCode : pre ≠ "_codePart") :
    (Lower.lowerMethod progMethods props anfM).ops = statefulPrologueOps := by
  -- N-007: the body never deserializes state, so the parameter
  -- shadow-rename is the identity and `lowerMethod` is `lowerMethodCore`.
  rw [Lower.lowerMethod_of_noDeserialize progMethods props anfM (by
    rw [hBody]; simp [StatefulBridge.gatedStatefulPrologueBody, AgreesD2.statefulPrologueBody, Lower.bindingsUseDeserializeState])]
  unfold Lower.lowerMethodCore
  rw [hParams, hBody, hPub]
  simp only [List.map_cons, List.map_nil, List.reverse_cons, List.reverse_nil,
    List.nil_append]
  have hUsesPre : Lower.bindingsUseCheckPreimage
      (StatefulBridge.gatedStatefulPrologueBody pre) = true := by
    simp [StatefulBridge.gatedStatefulPrologueBody, AgreesD2.statefulPrologueBody,
      Lower.bindingsUseCheckPreimage]
  have hUsesCode : Lower.bindingsUseCodePart
      (StatefulBridge.gatedStatefulPrologueBody pre) = false := by
    simp [StatefulBridge.gatedStatefulPrologueBody, AgreesD2.statefulPrologueBody,
      Lower.bindingsUseCodePart]
  -- Issue #100: the `_codePart` gate is now `bindingsUseCodePart ||
  -- bindingsReadVarLenState`. The prologue body is preimage/codesep
  -- plumbing with no `load_prop` at all, so the new disjunct is `false`
  -- for ANY property set and the initial stack map is unchanged.
  have hReadsVarLen : Lower.bindingsReadVarLenState progMethods
      (Lower.varLenPropNames props) progMethods.length
      (StatefulBridge.gatedStatefulPrologueBody pre) = false := by
    simp [StatefulBridge.gatedStatefulPrologueBody, AgreesD2.statefulPrologueBody,
      Lower.bindingsReadVarLenState]
  have hConstInts : Lower.collectConstInts
      (StatefulBridge.gatedStatefulPrologueBody pre) = [] := by
    simp [StatefulBridge.gatedStatefulPrologueBody, AgreesD2.statefulPrologueBody,
      Lower.collectConstInts]
  have hEndsAssert : Lower.bodyEndsInAssert
      (StatefulBridge.gatedStatefulPrologueBody pre) = true := by
    simp [StatefulBridge.gatedStatefulPrologueBody, AgreesD2.statefulPrologueBody,
      Lower.bodyEndsInAssert]
  -- F-148: this body does not end in an `if`, so the terminal-`if` lowering
  -- path of `lowerMethodCore` is not taken.
  have hEndsIf : Lower.bodyEndsInIf
      (StatefulBridge.gatedStatefulPrologueBody pre) = false := by
    simp [StatefulBridge.gatedStatefulPrologueBody, AgreesD2.statefulPrologueBody, Lower.bodyEndsInIf]
  simp only [hEndsIf, Bool.and_false, Bool.false_eq_true, if_false]
  have hNoDeser : Lower.bindingsUseDeserializeState
      (StatefulBridge.gatedStatefulPrologueBody pre) = false := by
    simp [StatefulBridge.gatedStatefulPrologueBody, AgreesD2.statefulPrologueBody,
      Lower.bindingsUseDeserializeState]
  -- BUG-100: initial stack map is just `[pre]` (`usesPreimage=true` but
  -- `usesCode=false`, so the inner `if` gives `userMap`; no `_opPushTxSig`).
  rw [hUsesPre, hUsesCode, hReadsVarLen,
    computeLastUses_statefulPrologue pre hne1, hConstInts]
  simp only [Bool.or_self, if_true, if_false, List.cons_append, List.nil_append]
  rw [show ((StatefulBridge.gatedStatefulPrologueBody pre).map (·.name))
        = ["_cp0", "_v"] by
      simp [StatefulBridge.gatedStatefulPrologueBody, AgreesD2.statefulPrologueBody,
        ANFBinding.name]]
  simp only [Bool.false_eq_true, if_false, if_true]
  -- NEW-004: the stateful prologue is preimage/codesep plumbing with no
  -- byte-array producer, so the method-wide raw-slot set is empty.
  rw [show Lower.collectRawSlots (StatefulBridge.gatedStatefulPrologueBody pre) = [] from by
        simp [StatefulBridge.gatedStatefulPrologueBody, AgreesD2.statefulPrologueBody,
          Lower.collectRawSlots, Lower.collectRawSlotsGo, Lower.rawResultValue]]
  -- …and no `array_literal` binding either.
  rw [show Lower.arrayElemsOf (StatefulBridge.gatedStatefulPrologueBody pre) = [] from by
        simp [StatefulBridge.gatedStatefulPrologueBody, AgreesD2.statefulPrologueBody,
          Lower.arrayElemsOf]]
  simp only [lowerBindingsP_statefulPrologue progMethods props
    Lower.defaultInlineBudget ["_cp0", "_v"] pre hne1 hneCode]
  simp [hEndsAssert, hNoDeser, statefulPrologueOps]

/-! ## Part 2 — the runtime walk (Stack acceptance = the preimage verdict) -/

/-- **The Stack half of the prologue's ACCEPTANCE bit (BUG-100).**

Running the parsed deployed prologue (`statefulPrologueParsedOps`) on the
method-entry stack (preimage on top) is *accepted* iff the preimage binds to
the spending transaction — i.e. iff `Crypto.checkPreimage preV`. On success
the blob leaves the (nonempty) preimage bytes on top (truthy under `asBool?`);
on failure the on-chain `OP_CHECKSIGVERIFY` inside the blob aborts. Rides on
`runOps_checkPreimageBindingRaw_eq` (the opaque crypto-boundary shim). -/
theorem runOps_statefulPrologueOps_scriptAccepts
    (hOracle : CompSim.PushTxOracleConsistent 0x41)
    (stkSt : StackState) (preV : ByteArray) (rest : List Value)
    (hStk : stkSt.stack = .vBytes preV :: rest)
    (hPre : 0 < preV.size) :
    scriptAccepts (runOps statefulPrologueParsedOps stkSt)
      = RunarVerification.ANF.Eval.Crypto.checkPreimage preV := by
  rw [runOps_checkPreimageBindingRaw_eq hOracle preV rest stkSt hStk]
  rcases Bool.eq_false_or_eq_true
      (RunarVerification.ANF.Eval.Crypto.checkPreimage preV) with h | h <;>
    simp only [h] <;>
    simp [scriptAccepts, topTruthy, asBool?, hPre]

/-! ## Part 4 — the decidable fragment classifier -/

/-- Decides the canonical stateful consume fragment: one param `pre`, body
EXACTLY the gated stateful prologue on `pre`, with the two name-collision
exclusions. -/
def statefulConsumeShapeBool (m : ANFMethod) : Bool :=
  match m.params, m.body with
  | [p], [⟨bn1, .checkPreimage pre none .lowS, none⟩, ⟨bn2, .assert ref, none⟩] =>
      (bn1 == "_cp0") && (bn2 == "_v") && (ref == "_cp0") &&
      (p.name == pre) && !(pre == "_cp0") && !(pre == "_opPushTxSig") &&
      !(pre == "_codePart")
  | _, _ => false

/-! ## Part 5 — MANDATORY smokes (anti-vacuity) -/

/-- The canonical stateful method: `verify(pre) { _cp0 := check_preimage pre;
assert _cp0 }`. -/
def smokeMethod : ANFMethod :=
  { name := "verify"
    params := [ANFParam.mk "pre" .byteString]
    body := StatefulBridge.gatedStatefulPrologueBody "pre"
    isPublic := true }

/-- SMOKE — the classifier fires on the canonical method. -/
theorem smoke_classifier_fires : statefulConsumeShapeBool smokeMethod = true := by
  decide +kernel

/-- SMOKE — the method-level lowering reduction fires concretely. -/
theorem smoke_lowerMethod_ops :
    (Lower.lowerMethod [] [] smokeMethod).ops = statefulPrologueOps :=
  lowerMethod_ops_statefulPrologue [] [] smokeMethod "pre" .byteString
    rfl rfl rfl (by decide) (by decide)


/-! # Part 6 — the WIDENED fragment: prologue + state-output epilogue

**2026-06-11 stateful widening.**  The discharged stateful fragment grows
from the bare gated prologue to the REAL stateful-method shape: entry
prologue **plus** the canonical one-mutable-prop state-output epilogue

    `_cp0 := check_preimage pre ;  _v := assert _cp0 ;
     _so0 := add_output sats [stateVal] ""`

— the honest composition of the two proven substrates
(`StatefulBridge.gatedStatefulPrologueBody` and
`AgreesD2.statefulEpilogueBody`).  The empty preimage ref on the
`add_output` matches the REAL compiler's auto-injection
(`04-anf-lower.ts:1311` emits `{ kind: 'add_output', …, preimage: '' }`);
the full auto-injection additionally deserializes state and asserts a
`hashOutputs` commitment, which remains future widening work.

## The `_codePart` finding

The epilogue's `add_output` trips `Lower.bindingsUseCodePart`, so
`lowerMethod` prepends BOTH implicit params: the initial stack map becomes
`[pre, stateVal, sats, "_opPushTxSig", "_codePart"]` (vs the prologue-only
fragment's `… ++ ["_opPushTxSig"]`).  The prologue's `_opPushTxSig`
consume therefore lowers to `.roll 3` instead of `.swap`, and the
mid-body `assert`'s `OP_VERIFY` is NOT elided (the body no longer ends in
assert — the trailing value is the output bytes, accepted under the
consensus truthy-top rule).

## The constant lowering and its parse image

The whole method lowers to the CONSTANT 68-op `statefulFullOps`
(prologue + `OP_VERIFY` + `lowerAddOutputOpsLive`'s serialization
including the flat-`OP_IF` varint encoder).  The DEPLOYED bytes parse
back to the structurally distinct `statefulFullParsedOps`: flat
`OP_IF`/`OP_ELSE`/`OP_ENDIF` reconstruct as nested `.ifOp`, `pickStruct`
comes back as `.pick`, and int pushes above `OP_16` come back as their
minimal-LE BYTE pushes — which is why the runtime walk needed the
consensus CScriptNum coercion (`Eval.asNum?`) on `OP_LESSTHAN`.

No `sorry`/`admit`. BUG-100 adds two opaque OP_PUSH_TX codegen→runtime
shims (`runOps_checkPreimageBindingRaw_eq`,
`runOps_statefulFullParsedOps_scriptAccepts`) that RETIRE the pre-BUG-100
`StatefulBridge.exists_checkSig_witness_under_validTxContext` witness axiom
(net +1: 70 → 71; see TRUST_MANIFEST.md). -/

open RunarVerification.ANF.Eval

/-- **The composed full-consume body**: gated prologue + one-state-value
epilogue (empty preimage ref on the `add_output`, as the real compiler
emits). -/
def statefulFullBody (pre sats stateVal : String) : List ANFBinding :=
  StatefulBridge.gatedStatefulPrologueBody pre
    ++ AgreesD2.statefulEpilogueBody sats stateVal ""

/-- The constant lowered epilogue ops (`lowerAddOutputOpsLive` on the
post-prologue map `[stateVal, sats, "_codePart"]`): copy `_codePart`,
append `OP_RETURN`, serialize the one bigint state value (8-byte LE),
varint-prefix the script, prepend the 8-byte LE amount. -/
def statefulFullEpilogueOps : List StackOp :=
  [.pickStruct 2, .push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT",
   .swap, .push (.bigint 8), .opcode "OP_NUM2BIN", .opcode "OP_CAT",
   .opcode "OP_SIZE"]
  ++ Lower.varintEncodingOps
  ++ [.swap, .opcode "OP_CAT", .swap, .push (.bigint 8), .opcode "OP_NUM2BIN",
      .swap, .opcode "OP_CAT"]

/-- R-010 check_preimage on the widened fragment: `_codePart` is on the
stack, so the per-method CODESEPARATOR is skipped and the scriptCode pin
runs. Concrete names match `smokeFullMethod`. -/
def statefulFullCheckPreimageOps : List StackOp :=
  (Lower.lowerCheckPreimageOpsLive
      (["pre", "stateVal", "sats", "_codePart"] : Stack.Lower.StackMap)
      "_cp0" "pre" 0
      [("", 2), ("stateVal", 2), ("sats", 2), ("_cp0", 1), ("pre", 0)]
      [] true
      [{ name := "count", type := .bigint, readonly := false }]).1

/-- The composed method's CONSTANT lowered op list (BUG-100 + R-010): the
gated prologue (on-chain blob + `_codePart` pin, no per-method
CODESEPARATOR), the SURVIVING mid-body `OP_VERIFY`, then the state-output
epilogue. -/
def statefulFullOps : List StackOp :=
  statefulFullCheckPreimageOps ++ [.opcode "OP_VERIFY"] ++ statefulFullEpilogueOps

open RunarVerification.Script RunarVerification.Script.Parse in
/-- The composed method's parse image — what the DEPLOYED bytes run. Defined
as the parse result so `parseScript_emitOpsFast_statefulFull` holds by
construction (parse-success is a decidable Bool). -/
noncomputable def statefulFullParsedOps : List StackOp :=
  (parseScript (Emit.emitOpsFast statefulFullOps)).toOption.getD []

/-! ## Part 6.1 — the lowering reduction (staged) -/

theorem computeLastUses_statefulFull (pre sats stateVal : String)
    (hPC : pre ≠ "_cp0") (hPE : pre ≠ "")
    (hSE : sats ≠ "") (hVE : stateVal ≠ "")
    (hSC : sats ≠ "_cp0") (hVC : stateVal ≠ "_cp0")
    (hSP : sats ≠ pre) (hVP : stateVal ≠ pre) (hSV : sats ≠ stateVal) :
    Lower.computeLastUses (statefulFullBody pre sats stateVal)
      = [("", 2), (stateVal, 2), (sats, 2), ("_cp0", 1), (pre, 0)] := by
  simp [statefulFullBody, StatefulBridge.gatedStatefulPrologueBody,
    AgreesD2.statefulPrologueBody, AgreesD2.statefulEpilogueBody,
    Lower.computeLastUses, Lower.computeLastUses.go, Lower.collectRefs,
    Lower.lastUsesUpdate, hPC, hPE, hSE, hVE, hSC, hVC, hSP, hVP, hSV,
    Ne.symm hPC, Ne.symm hPE, Ne.symm hSE, Ne.symm hVE, Ne.symm hSC,
    Ne.symm hVC, Ne.symm hSP, Ne.symm hVP, Ne.symm hSV]

/-- The `check_preimage` binding on the FULL initial map (BUG-100 + R-010):
preimage consumed in place (d0 last-use), the 422-byte binding blob, then
the `_codePart` pin. `scriptLevelCodeSeparator = true` skips the
per-method CODESEPARATOR. -/
theorem lowerValueP_checkPreimage_statefulFull
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (localBindings : List String) (pre sats stateVal pn : String)
    (hProps : props.filter (fun pp => !pp.readonly)
        = [{ name := pn, type := .bigint, readonly := false }])
    (hPE : pre ≠ "") (hPS : pre ≠ sats) (hPV : pre ≠ stateVal) (hPC : pre ≠ "_cp0")
    (hPCp : pre ≠ "_codePart") (hSCp : sats ≠ "_codePart")
    (hVCp : stateVal ≠ "_codePart") :
    Lower.lowerValueP progMethods props budget 0
        [("", 2), (stateVal, 2), (sats, 2), ("_cp0", 1), (pre, 0)]
        [] localBindings [] [pre, stateVal, sats, "_codePart"]
        "_cp0" (.checkPreimage pre none .lowS)
      = ((Lower.lowerCheckPreimageOpsLive
            ([pre, stateVal, sats, "_codePart"] : Stack.Lower.StackMap)
            "_cp0" pre 0
            [("", 2), (stateVal, 2), (sats, 2), ("_cp0", 1), (pre, 0)]
            [] true props).1,
         (["_cp0", stateVal, sats, "_codePart"] : Stack.Lower.StackMap),
         localBindings) := by
  have e1 : ("" == pre) = false := beq_eq_false_iff_ne.mpr (Ne.symm hPE)
  have e2 : (stateVal == pre) = false := beq_eq_false_iff_ne.mpr (Ne.symm hPV)
  have e3 : (sats == pre) = false := beq_eq_false_iff_ne.mpr (Ne.symm hPS)
  have e4 : ("_cp0" == pre) = false := beq_eq_false_iff_ne.mpr (Ne.symm hPC)
  unfold Lower.lowerValueP
  simp [Lower.lowerCheckPreimageOpsLive, Lower.loadRefLive, Lower.bringToTop,
    Lower.StackMap.depth?, Lower.isLastUse,
    Lower.lastUsesLookup, Lower.listContains, List.find?, List.findIdx?,
    List.findIdx?.go, e1, e2, e3, e4, hPCp, hSCp, hVCp, hProps,
    Lower.emitCodePartAuthentication_snd]

/-- The mid-body `assert _cp0` lowers to a SURVIVING `OP_VERIFY` (no
terminal elision — the body continues into the epilogue). -/
theorem lowerValueP_assert_statefulFull
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (localBindings : List String) (pre sats stateVal : String)
    (hPC : pre ≠ "_cp0") (hSC : sats ≠ "_cp0") (hVC : stateVal ≠ "_cp0") :
    Lower.lowerValueP progMethods props budget 1
        [("", 2), (stateVal, 2), (sats, 2), ("_cp0", 1), (pre, 0)]
        [] localBindings [] ["_cp0", stateVal, sats, "_codePart"]
        "_v" (.assert "_cp0")
      = ([.opcode "OP_VERIFY"], ([stateVal, sats, "_codePart"] : Stack.Lower.StackMap), localBindings) := by
  unfold Lower.lowerValueP
  simp [Lower.loadRefLive, Lower.bringToTop, Lower.StackMap.depth?,
    Lower.StackMap.popN, Lower.isLastUse, Lower.lastUsesLookup,
    Lower.listContains, List.findIdx?, List.findIdx?.go,
    hPC, hSC, hVC, Ne.symm hPC, Ne.symm hSC, Ne.symm hVC]

/-- The `add_output` epilogue lowers to the constant
`statefulFullEpilogueOps` (one mutable bigint prop ⇒ one 8-byte
`OP_NUM2BIN` serialization step). -/
theorem lowerValueP_addOutput_statefulFull
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (localBindings : List String) (pre sats stateVal pn : String)
    (hProps : props.filter (fun pp => !pp.readonly)
        = [{ name := pn, type := .bigint, readonly := false }])
    (hSE : sats ≠ "") (hVE : stateVal ≠ "") (hSV : sats ≠ stateVal)
    (hVCp : stateVal ≠ "_codePart") (hSCp : sats ≠ "_codePart")
    (hVA : stateVal ≠ "_acc") (hSA : sats ≠ "_acc") :
    Lower.lowerValueP progMethods props budget 2
        [("", 2), (stateVal, 2), (sats, 2), ("_cp0", 1), (pre, 0)]
        [] localBindings [] [stateVal, sats, "_codePart"]
        "_so0" (.addOutput sats [stateVal] "")
      = (statefulFullEpilogueOps, (["_so0", "_codePart"] : Stack.Lower.StackMap), localBindings) := by
  unfold Lower.lowerValueP
  simp [Lower.lowerAddOutputOpsLive, Lower.addOutputStateValuesLive,
    Lower.loadRefOperand, Lower.operandConsume, Lower.bringToTop,
    Lower.StackMap.depth?, Lower.StackMap.popN, Lower.StackMap.push,
    Lower.StackMap.removeAtDepth, Lower.isLastUse, Lower.lastUsesLookup,
    Lower.listContains, List.findIdx?, List.findIdx?.go,
    hProps, Lower.propTypeIsNumeric, Lower.propTypeFixedSize,
    statefulFullEpilogueOps, Lower.varintEncodingOps,
    hSE, hVE, hSV, hVCp, hSCp, hVA, hSA,
    Ne.symm hSE, Ne.symm hVE, Ne.symm hSV, Ne.symm hVCp, Ne.symm hSCp,
    Ne.symm hVA, Ne.symm hSA]

theorem lowerBindingsP_statefulFull
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (localBindings : List String) (pre sats stateVal pn : String)
    (hProps : props.filter (fun pp => !pp.readonly)
        = [{ name := pn, type := .bigint, readonly := false }])
    (hPE : pre ≠ "") (hPS : pre ≠ sats) (hPV : pre ≠ stateVal) (hPC : pre ≠ "_cp0")
    (hSE : sats ≠ "") (hVE : stateVal ≠ "") (hSV : sats ≠ stateVal)
    (hSC : sats ≠ "_cp0") (hVC : stateVal ≠ "_cp0")
    (hVCp : stateVal ≠ "_codePart") (hSCp : sats ≠ "_codePart")
    (hPCp : pre ≠ "_codePart")
    (hVA : stateVal ≠ "_acc") (hSA : sats ≠ "_acc") :
    Lower.lowerBindingsP progMethods props budget 0
        [("", 2), (stateVal, 2), (sats, 2), ("_cp0", 1), (pre, 0)]
        [] localBindings [] [pre, stateVal, sats, "_codePart"]
        (statefulFullBody pre sats stateVal)
      = (statefulFullOps, (["_so0", "_codePart"] : Stack.Lower.StackMap)) := by
  show Lower.lowerBindingsP progMethods props budget 0
        [("", 2), (stateVal, 2), (sats, 2), ("_cp0", 1), (pre, 0)]
        [] localBindings [] [pre, stateVal, sats, "_codePart"]
        [⟨"_cp0", .checkPreimage pre none .lowS, none⟩, ⟨"_v", .assert "_cp0", none⟩,
         ⟨"_so0", .addOutput sats [stateVal] "", none⟩]
      = (statefulFullOps, (["_so0", "_codePart"] : Stack.Lower.StackMap))
  rw [Lower.lowerBindingsP.eq_def]
  simp only [lowerValueP_checkPreimage_statefulFull progMethods props budget
    localBindings pre sats stateVal pn hProps hPE hPS hPV hPC hPCp hSCp hVCp]
  rw [Lower.lowerBindingsP.eq_def]
  simp only [lowerValueP_assert_statefulFull progMethods props budget
    localBindings pre sats stateVal hPC hSC hVC]
  rw [Lower.lowerBindingsP.eq_def]
  simp only [lowerValueP_addOutput_statefulFull progMethods props budget
    localBindings pre sats stateVal pn hProps hSE hVE hSV hVCp hSCp hVA hSA]
  rw [Lower.lowerBindingsP.eq_def]
  have hCp :
      (Lower.lowerCheckPreimageOpsLive
          ([pre, stateVal, sats, "_codePart"] : Stack.Lower.StackMap)
          "_cp0" pre 0
          [("", 2), (stateVal, 2), (sats, 2), ("_cp0", 1), (pre, 0)]
          [] true props).1 = statefulFullCheckPreimageOps := by
    have e1 : ("" == pre) = false := beq_eq_false_iff_ne.mpr (Ne.symm hPE)
    have e2 : (stateVal == pre) = false := beq_eq_false_iff_ne.mpr (Ne.symm hPV)
    have e3 : (sats == pre) = false := beq_eq_false_iff_ne.mpr (Ne.symm hPS)
    have e4 : ("_cp0" == pre) = false := beq_eq_false_iff_ne.mpr (Ne.symm hPC)
    have e5 : ("pre" == pre) = decide ("pre" = pre) := rfl
    have hPreCp : (some pre == some "_codePart") = false := by simp [hPCp]
    have hSvCp : (some stateVal == some "_codePart") = false := by simp [hVCp]
    have hSatsCp : (some sats == some "_codePart") = false := by simp [hSCp]
    unfold statefulFullCheckPreimageOps Lower.lowerCheckPreimageOpsLive
      Lower.emitCodePartAuthentication
    simp [Lower.loadRefLive, Lower.bringToTop, Lower.StackMap.depth?,
      Lower.StackMap.pushAnon, Lower.isLastUse, Lower.lastUsesLookup,
      Lower.listContains, List.find?, List.findIdx?, List.findIdx?.go,
      Lower.hasStateSection, Lower.mutableProperties, hProps,
      Lower.fixedStateSectionLength?, Lower.fixedStateSectionLengthGo,
      Lower.fixedStateFieldSize?,
      Lower.codePartAuthAfterPick, Lower.varintStripOps,
      e1, e2, e3, e4, hPCp, hSCp, hVCp, hPreCp, hSvCp, hSatsCp]
  simp [hCp, statefulFullOps, statefulFullEpilogueOps]

/-- **The method-level lowering reduction (widened fragment).**  A public
3-param method whose body is the composed prologue+epilogue lowers to the
CONSTANT `statefulFullOps`: BOTH implicit params are appended to the
initial stack map (`bindingsUseCodePart = true` — the `_codePart`
finding), no terminal elision fires (`bodyEndsInAssert = false`), and no
NIP cleanup runs. -/
theorem lowerMethod_ops_statefulFull
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (anfM : ANFMethod) (pre sats stateVal pn : String) (tyS tyV tyP : ANFType)
    (hParams : anfM.params
        = [ANFParam.mk sats tyS, ANFParam.mk stateVal tyV, ANFParam.mk pre tyP])
    (hBody : anfM.body = statefulFullBody pre sats stateVal)
    (hPub : anfM.isPublic = true)
    (hProps : props.filter (fun pp => !pp.readonly)
        = [{ name := pn, type := .bigint, readonly := false }])
    (hPE : pre ≠ "") (hPS : pre ≠ sats) (hPV : pre ≠ stateVal)
    (hPC : pre ≠ "_cp0")
    (hSE : sats ≠ "") (hVE : stateVal ≠ "") (hSV : sats ≠ stateVal)
    (hSC : sats ≠ "_cp0") (hVC : stateVal ≠ "_cp0")
    (hVCp : stateVal ≠ "_codePart") (hSCp : sats ≠ "_codePart")
    (hPCp : pre ≠ "_codePart")
    (hVA : stateVal ≠ "_acc") (hSA : sats ≠ "_acc") :
    (Lower.lowerMethod progMethods props anfM).ops = statefulFullOps := by
  -- N-007: the body never deserializes state, so the parameter
  -- shadow-rename is the identity and `lowerMethod` is `lowerMethodCore`.
  rw [Lower.lowerMethod_of_noDeserialize progMethods props anfM (by
    rw [hBody]; simp [statefulFullBody, StatefulBridge.gatedStatefulPrologueBody, AgreesD2.statefulPrologueBody, AgreesD2.statefulEpilogueBody, Lower.bindingsUseDeserializeState])]
  unfold Lower.lowerMethodCore
  rw [hParams, hBody, hPub]
  simp only [List.map_cons, List.map_nil, List.reverse_cons, List.reverse_nil,
    List.nil_append, List.cons_append]
  have hUsesPre : Lower.bindingsUseCheckPreimage
      (statefulFullBody pre sats stateVal) = true := by
    simp [statefulFullBody, StatefulBridge.gatedStatefulPrologueBody,
      AgreesD2.statefulPrologueBody, AgreesD2.statefulEpilogueBody,
      Lower.bindingsUseCheckPreimage]
  have hUsesCode : Lower.bindingsUseCodePart
      (statefulFullBody pre sats stateVal) = true := by
    simp [statefulFullBody, StatefulBridge.gatedStatefulPrologueBody,
      AgreesD2.statefulPrologueBody, AgreesD2.statefulEpilogueBody,
      Lower.bindingsUseCodePart]
  have hConstInts : Lower.collectConstInts
      (statefulFullBody pre sats stateVal) = [] := by
    simp [statefulFullBody, StatefulBridge.gatedStatefulPrologueBody,
      AgreesD2.statefulPrologueBody, AgreesD2.statefulEpilogueBody,
      Lower.collectConstInts]
  have hEndsAssert : Lower.bodyEndsInAssert
      (statefulFullBody pre sats stateVal) = false := by
    simp [statefulFullBody, StatefulBridge.gatedStatefulPrologueBody,
      AgreesD2.statefulPrologueBody, AgreesD2.statefulEpilogueBody,
      Lower.bodyEndsInAssert]
  -- BUG-100: initial stack map is `[pre, stateVal, sats, _codePart]`
  -- (`usesPreimage=true` and `usesCode=true` → `userMap ++ ["_codePart"]`;
  -- no `_opPushTxSig`).
  rw [hUsesPre, hUsesCode,
    computeLastUses_statefulFull pre sats stateVal hPC hPE hSE hVE hSC hVC
      (Ne.symm hPS) (Ne.symm hPV) hSV, hConstInts]
  -- Issue #100: `usesCode` is now `bindingsUseCodePart || bindingsReadVarLenState`
  -- and this body's `add_output` already makes the first disjunct `true`.
  simp only [Bool.true_or, if_true, List.cons_append, List.nil_append]
  rw [show ((statefulFullBody pre sats stateVal).map (·.name))
        = ["_cp0", "_v", "_so0"] by
      simp [statefulFullBody, StatefulBridge.gatedStatefulPrologueBody,
        AgreesD2.statefulPrologueBody, AgreesD2.statefulEpilogueBody,
        ANFBinding.name]]
  -- NEW-004: see the prologue peer — no byte-array producer in the
  -- stateful full body either.
  rw [show Lower.collectRawSlots (statefulFullBody pre sats stateVal) = [] from by
        simp [statefulFullBody, StatefulBridge.gatedStatefulPrologueBody,
          AgreesD2.statefulPrologueBody, AgreesD2.statefulEpilogueBody,
          Lower.collectRawSlots, Lower.collectRawSlotsGo, Lower.rawResultValue]]
  -- …and no `array_literal` binding either.
  rw [show Lower.arrayElemsOf (statefulFullBody pre sats stateVal) = [] from by
        simp [statefulFullBody, StatefulBridge.gatedStatefulPrologueBody,
          AgreesD2.statefulPrologueBody, AgreesD2.statefulEpilogueBody,
          Lower.arrayElemsOf]]
  simp only [lowerBindingsP_statefulFull progMethods props
    Lower.defaultInlineBudget ["_cp0", "_v", "_so0"] pre sats stateVal pn hProps
    hPE hPS hPV hPC hSE hVE hSV hSC hVC hVCp hSCp hPCp hVA hSA]
  simp [hEndsAssert, statefulFullOps, statefulFullEpilogueOps,
    Lower.varintEncodingOps]

/-! ## Part 6.2 — the ANF composed reduction -/

theorem resolveRef_addBinding_ne (s : State) (n r : String) (v : Value)
    (h : r ≠ n) :
    (s.addBinding n v).resolveRef r = s.resolveRef r := by
  simp [State.addBinding, State.resolveRef, State.lookupBinding,
    State.lookupParam, State.lookupProp, List.find?, h, Ne.symm h]

/-- **The composed ANF success bit** = the preimage verdict: the prologue
gates (the `assert _cp0` aborts on a bad preimage), and the epilogue's
`add_output` never aborts (its value is the opaque output handle; the
output record is appended per `AgreesD2.evalValueP_statefulEpilogue_value`). -/
theorem evalBindingsP_statefulFull_isSome_eq
    (methods : List ANFMethod) (s : State) (pre sats stateVal : String)
    (b : ByteArray) (satsV : Int) (svV : Value)
    (hPre : s.resolveRef pre = some (.vBytes b))
    (hSats : s.resolveRef sats = some (.vBigint satsV))
    (hSv : s.resolveRef stateVal = some svV)
    (hS1 : sats ≠ "_cp0") (hS2 : sats ≠ "_v")
    (hV1 : stateVal ≠ "_cp0") (hV2 : stateVal ≠ "_v") :
    (evalBindingsP methods s (statefulFullBody pre sats stateVal)).toOption.isSome
      = Crypto.checkPreimage b := by
  unfold statefulFullBody StatefulBridge.gatedStatefulPrologueBody
    AgreesD2.statefulPrologueBody AgreesD2.statefulEpilogueBody
  show (evalBindingsP methods s
      [⟨"_cp0", .checkPreimage pre none .lowS, none⟩, ⟨"_v", .assert "_cp0", none⟩,
       ⟨"_so0", .addOutput sats [stateVal] "", none⟩]).toOption.isSome
    = Crypto.checkPreimage b
  have hLookup :
      (s.addBinding "_cp0" (.vBool (Crypto.checkPreimage b))).resolveRef "_cp0"
        = some (.vBool (Crypto.checkPreimage b)) := by
    simp [State.resolveRef, State.lookupBinding, State.addBinding]
  rw [evalBindingsP.eq_def]
  simp only [evalValueP, lookupRef, hPre, Value.asBytes?, bind, Except.bind]
  rw [evalBindingsP.eq_def]
  simp only [evalValueP, lookupRef, hLookup, bind, Except.bind]
  rcases Bool.eq_false_or_eq_true (Crypto.checkPreimage b) with h | h
  case _ =>
    -- verdict TRUE: assert passes, epilogue appends the output.
    simp only [h]
    have hSats2 : ((s.addBinding "_cp0" (Value.vBool true)).addBinding "_v"
        (Value.vBool true)).resolveRef sats = some (.vBigint satsV) := by
      rw [resolveRef_addBinding_ne _ _ _ _ hS2,
        resolveRef_addBinding_ne _ _ _ _ hS1]
      exact hSats
    have hSv2 : ((s.addBinding "_cp0" (Value.vBool true)).addBinding "_v"
        (Value.vBool true)).resolveRef stateVal = some svV := by
      rw [resolveRef_addBinding_ne _ _ _ _ hV2,
        resolveRef_addBinding_ne _ _ _ _ hV1]
      exact hSv
    show (evalBindingsP methods
        ((s.addBinding "_cp0" (Value.vBool true)).addBinding "_v" (Value.vBool true))
        [ANFBinding.mk "_so0" (ANFValue.addOutput sats [stateVal] "") none]).toOption.isSome
      = true
    rw [evalBindingsP.eq_def]
    simp only [AgreesD2.evalValueP_statefulEpilogue_value methods
      ((s.addBinding "_cp0" (Value.vBool true)).addBinding "_v" (Value.vBool true))
      sats stateVal "" satsV svV hSats2 hSv2, bind, Except.bind]
    simp [evalBindingsP, Except.toOption, Option.isSome]
  case _ =>
    -- verdict FALSE: the assert aborts.
    simp only [h]
    simp [Except.toOption, Option.isSome]

/-! ## Part 6.3 — the runtime acceptance (opaque crypto-boundary shim) -/

/-- Abbreviation for the accumulated state-script bytes:
`codePart ++ OP_RETURN ++ stateVal(8-byte LE)`. -/
def epiAcc (cpV sv8 : ByteArray) : ByteArray :=
  cpV ++ ByteArray.mk #[0x6a] ++ sv8

/-- The canonical 1-mutable-bigint property list of `statefulFullOps`. -/
def statefulFullProps1 : List ANFProperty :=
  [{ name := "count", type := .bigint, readonly := false }]

/-- The canonical 4-slot entry stack map of `statefulFullOps`. -/
def statefulFullSm0 : Lower.StackMap :=
  ["pre", "stateVal", "sats", "_codePart"]

/-- Structured `.ifOp` form of `statefulFullEpilogueOps` (replaces flat
`Lower.varintEncodingOps` with `CompSim.varintEncodingOpsStruct`). -/
def statefulFullEpilogueOpsStruct : List StackOp :=
  [.pickStruct 2, .push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT",
   .swap, .push (.bigint 8), .opcode "OP_NUM2BIN", .opcode "OP_CAT",
   .opcode "OP_SIZE"]
  ++ CompSim.varintEncodingOpsStruct
  ++ [.swap, .opcode "OP_CAT", .swap, .push (.bigint 8), .opcode "OP_NUM2BIN",
      .swap, .opcode "OP_CAT"]

/-- Structured `.ifOp` form of the post-`OP_PUSH_TX` tail of `statefulFullOps`. -/
def statefulFullPostStruct : List StackOp :=
  CompSim.emitCodePartAuthenticationStruct statefulFullSm0 statefulFullProps1
  ++ [.opcode "OP_VERIFY"]
  ++ statefulFullEpilogueOpsStruct

/-- Flat post-`OP_PUSH_TX` tail of `statefulFullOps`. -/
private def statefulFullPostFlat : List StackOp :=
  (Lower.emitCodePartAuthentication statefulFullSm0 statefulFullProps1).1
  ++ [.opcode "OP_VERIFY"]
  ++ statefulFullEpilogueOps

private theorem splitAtRawBytes_statefulFullOps :
    CompSim.splitAtRawBytes statefulFullOps =
      some ([], Lower.checkPreimageBindingBytes, statefulFullPostFlat) := by
  have hCheck : statefulFullCheckPreimageOps =
      [.rawBytes Lower.checkPreimageBindingBytes] ++
      (Lower.emitCodePartAuthentication statefulFullSm0 statefulFullProps1).1 := by
    rfl
  unfold statefulFullOps statefulFullPostFlat
  rw [hCheck]
  simp only [List.append_assoc, List.cons_append, List.nil_append]
  rfl

private theorem structureFlatIfs_statefulFullPost :
    CompSim.structureFlatIfs statefulFullPostFlat = some statefulFullPostStruct := by
  unfold statefulFullPostFlat statefulFullPostStruct
  have hAuth := CompSim.structureFlatIfs_emitCodePartAuthentication statefulFullSm0 statefulFullProps1
  have hVer : CompSim.structureFlatIfs [.opcode "OP_VERIFY"] = some [.opcode "OP_VERIFY"] :=
    CompSim.structureFlatIfs_of_noFlatIfTokens (by simp [CompSim.noFlatIfTokens])
  have hEpiPre : CompSim.structureFlatIfs
      [.pickStruct 2, .push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT",
       .swap, .push (.bigint 8), .opcode "OP_NUM2BIN", .opcode "OP_CAT",
       .opcode "OP_SIZE"] =
      some [.pickStruct 2, .push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT",
            .swap, .push (.bigint 8), .opcode "OP_NUM2BIN", .opcode "OP_CAT",
            .opcode "OP_SIZE"] :=
    CompSim.structureFlatIfs_of_noFlatIfTokens (by simp [CompSim.noFlatIfTokens])
  have hEpiPost : CompSim.structureFlatIfs
      [.swap, .opcode "OP_CAT", .swap, .push (.bigint 8), .opcode "OP_NUM2BIN",
       .swap, .opcode "OP_CAT"] =
      some [.swap, .opcode "OP_CAT", .swap, .push (.bigint 8), .opcode "OP_NUM2BIN",
            .swap, .opcode "OP_CAT"] :=
    CompSim.structureFlatIfs_of_noFlatIfTokens (by simp [CompSim.noFlatIfTokens])
  have hEpi : CompSim.structureFlatIfs statefulFullEpilogueOps =
      some statefulFullEpilogueOpsStruct := by
    unfold statefulFullEpilogueOps statefulFullEpilogueOpsStruct
    exact CompSim.structureFlatIfs_append
      (CompSim.structureFlatIfs_append hEpiPre CompSim.structureFlatIfs_varintEncodingOps)
      hEpiPost
  exact CompSim.structureFlatIfs_append (CompSim.structureFlatIfs_append hAuth hVer) hEpi

private theorem compEmittableOpsExt_append_as : ∀ (xs ys : List StackOp),
    CompSim.compEmittableOpsExt (xs ++ ys) =
      (CompSim.compEmittableOpsExt xs && CompSim.compEmittableOpsExt ys)
  | [], ys => by simp [CompSim.compEmittableOpsExt]
  | x :: xs, ys => by
      simp [CompSim.compEmittableOpsExt, compEmittableOpsExt_append_as xs ys, Bool.and_assoc]

private theorem statefulFullPost_compEmittable :
    CompSim.compEmittableOpsExt (CompSim.foldPushRollPick statefulFullPostStruct) = true := by
  decide +kernel

private theorem statefulFullPost_checkCanon :
    CompSim.checkCanonMethod (CompSim.foldPushRollPick statefulFullPostStruct) 4 = true := by
  decide +kernel

/-- **Wave 5b discharge of the widened stateful acceptance theorem (zero axioms, zero `native_decide`).**

Running the parsed deployed full-method script (`statefulFullParsedOps` = the
422-byte low-S `OP_PUSH_TX` blob + R-010 `_codePart` authentication + `OP_VERIFY`
+ the state-output epilogue) on the 4-slot method-entry stack
`[preV, svV, satsV, cpV]` with empty altstack is *accepted* iff
`Crypto.checkPreimage preV` holds, under:
* `hOracle` — OP_PUSH_TX oracle consistency (`hash256` 32-byte digest & Any-S `checkSig = checkPreimage`);
* `hAuth` — R-010 `_codePart` authentication (`authCodePartChecked` succeeds against `preV`'s `scriptCode`);
* `hSv`, `hSats`, `hVi` — 8-byte LE `num2bin` & varint encoding readiness for `svV`, `satsV`, and `cpV.size + 9`.

Proved directly from `CompSim.scriptAccepts_parseScript_emitOpsFast_splitRawPushTx`,
`CompSim.pushTxBindingSound_lowS`, `CompSim.runOps_emitCodePartAuthenticationStruct`,
`CompSim.runOps_varintPrefixScript`, and `CompSim.runOps_prependAmount8LE`. -/
theorem runOps_statefulFullParsedOps_scriptAccepts
    (hOracle : CompSim.PushTxOracleConsistent 0x41)
    (stkSt : StackState)
    (preV cpV : ByteArray) (svV satsV : Int)
    (sv8 sats8 vi : ByteArray)
    (hStk : stkSt.stack = [.vBytes preV, .vBigint svV, .vBigint satsV, .vBytes cpV])
    (hAlt : stkSt.altstack = [])
    (hPre : 0 < preV.size)
    (hAuth : ANF.Eval.authCodePartChecked statefulFullProps1 preV cpV = .ok ())
    (hSv : Stack.num2binEncode? svV 8 = some sv8)
    (hSats : Stack.num2binEncode? satsV 8 = some sats8)
    (hVi : ANF.Eval.encodeVarIntChecked (epiAcc cpV sv8).size = .ok vi) :
    scriptAccepts (runOps statefulFullParsedOps stkSt)
      = RunarVerification.ANF.Eval.Crypto.checkPreimage preV := by
  have hPushTx : CompSim.PushTxBindingSound Lower.checkPreimageBindingBytes (CompSim.pushTxLowSOps 0x41) := by
    simpa [CompSim.pushTxFlagByte] using CompSim.pushTxBindingSound_lowS none CompSim.validPushTxFlagByte_default hOracle
  have hLen0 : stkSt.stack.length = 4 := by simp [hStk]
  have hSplitEq := CompSim.scriptAccepts_parseScript_emitOpsFast_splitRawPushTx
    statefulFullOps [] statefulFullPostFlat [] statefulFullPostStruct
    (CompSim.pushTxLowSOps 0x41) Lower.checkPreimageBindingBytes 4 4
    splitAtRawBytes_statefulFullOps rfl structureFlatIfs_statefulFullPost
    hPushTx (by decide +kernel) statefulFullPost_compEmittable (by decide +kernel) statefulFullPost_checkCanon
    stkSt hLen0 hAlt
    (fun s1 s2 hPreRun hDecRun => by
      have hs1 : s1 = stkSt := by
        simp [runOps] at hPreRun
        exact hPreRun.symm
      rw [hs1] at hDecRun
      have hDec := hPushTx.runSpec preV [.vBigint svV, .vBigint satsV, .vBytes cpV] stkSt hStk
      rw [hDec] at hDecRun
      cases hCp : Crypto.checkPreimage preV with
      | false => simp [hCp] at hDecRun
      | true =>
          simp only [hCp, ↓reduceIte, Except.ok.injEq] at hDecRun
          rw [← hDecRun]
          exact ⟨hLen0, hAlt⟩)
  -- Connect `statefulFullParsedOps` to the `parseScript` match in `hSplitEq`.
  have hParseOk : Script.Parse.parseScript (Script.Emit.emitOpsFast statefulFullOps) =
      .ok statefulFullParsedOps := by
    unfold statefulFullParsedOps
    exact except_ok_of_toOption_isSome _ (by
      have hEmitEq : Script.Emit.emitOpsFast statefulFullOps =
          Script.Emit.emitOpsFast (CompSim.pushTxLowSOps 0x41 ++ CompSim.foldPushRollPick statefulFullPostStruct) := by
        rw [← Script.Emit.EmitFastProof.emitOps_eq_emitOpsFast,
          ← Script.Emit.EmitFastProof.emitOps_eq_emitOpsFast,
          CompSim.splitAtRawBytes_eq splitAtRawBytes_statefulFullOps]
        simp only [List.nil_append]
        rw [emitOps_append_as, emitOps_append_as]
        have hRaw : Script.Emit.emitOps [.rawBytes Lower.checkPreimageBindingBytes] =
            Lower.checkPreimageBindingBytes := by
          simp [Script.Emit.emitOps, Script.Emit.emitStackOp]
        rw [hRaw, ← CompSim.emitOps_structureFlatIfs structureFlatIfs_statefulFullPost,
          ← CompSim.emitOps_foldPushRollPick statefulFullPostStruct, hPushTx.emitEq]
      have hAllEmit : CompSim.compEmittableOpsExt
          (CompSim.pushTxLowSOps 0x41 ++ CompSim.foldPushRollPick statefulFullPostStruct) = true := by
        rw [compEmittableOpsExt_append_as, hPushTx.emittable, statefulFullPost_compEmittable]
        rfl
      rw [hEmitEq, CompSim.parseScript_emitOpsFast_of_compEmittableExt _ hAllEmit]
      rfl)
  rw [hParseOk] at hSplitEq
  dsimp only at hSplitEq
  rw [hSplitEq]
  simp only [List.nil_append]
  -- Now run `pushTxLowSOps 0x41 ++ statefulFullPostStruct` on `stkSt`.
  rw [runOps_append, hPushTx.runSpec preV [.vBigint svV, .vBigint satsV, .vBytes cpV] stkSt hStk]
  cases hCp : Crypto.checkPreimage preV with
  | false =>
      simp [scriptAccepts]
  | true =>
      simp only [↓reduceIte]
      unfold statefulFullPostStruct
      rw [runOps_append, runOps_append]
      -- Step 1: R-010 `_codePart` authentication leaves `stkSt` unchanged.
      have hPickCode : ∀ (sc : ByteArray),
          runOps (Lower.bringToTop (statefulFullSm0.pushAnon) "_codePart" false).1
            { stkSt with stack := .vBytes sc :: .vBytes preV :: [.vBigint svV, .vBigint satsV, .vBytes cpV] } =
            .ok { stkSt with stack := .vBytes cpV :: .vBytes sc :: .vBytes preV :: [.vBigint svV, .vBigint satsV, .vBytes cpV] } := by
        intro sc
        have hBring : (Lower.bringToTop (statefulFullSm0.pushAnon) "_codePart" false).1 =
            [.pickStruct 4] := rfl
        rw [hBring]
        simp [runOps, stepNonIf, applyPickStruct, StackState.push]
      have hAuthRun := CompSim.runOps_emitCodePartAuthenticationStruct
        statefulFullSm0 statefulFullProps1 preV cpV
        [.vBigint svV, .vBigint satsV, .vBytes cpV] stkSt hStk hPickCode
      rw [hAuth] at hAuthRun
      rw [hAuthRun]; dsimp only
      -- Step 2: `OP_VERIFY` pops the nonempty preimage.
      have hVerRun : runOps [.opcode "OP_VERIFY"] stkSt =
          .ok { stkSt with stack := [.vBigint svV, .vBigint satsV, .vBytes cpV] } := by
        cases stkSt with | mk st alt out pr pre =>
        simp only at hStk; subst hStk
        simp [runOps, stepNonIf, runOpcode, StackState.pop?, asBool?, hPre]
      rw [hVerRun]; dsimp only
      -- Step 3: state-output epilogue builds `sats8 ++ vi ++ (cpV ++ 0x6a ++ sv8)`.
      unfold statefulFullEpilogueOpsStruct
      let s1 : StackState := { stkSt with stack := [.vBigint svV, .vBigint satsV, .vBytes cpV] }
      have hSplitEpi :
          ([.pickStruct 2, .push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT",
            .swap, .push (.bigint 8), .opcode "OP_NUM2BIN", .opcode "OP_CAT",
            .opcode "OP_SIZE"]
           ++ CompSim.varintEncodingOpsStruct
           ++ [.swap, .opcode "OP_CAT", .swap, .push (.bigint 8), .opcode "OP_NUM2BIN",
               .swap, .opcode "OP_CAT"]) =
          [.pickStruct 2, .push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT",
           .swap, .push (.bigint 8), .opcode "OP_NUM2BIN", .opcode "OP_CAT"]
          ++ ([.opcode "OP_SIZE"] ++ CompSim.varintEncodingOpsStruct ++ [.swap, .opcode "OP_CAT"])
          ++ ([.swap] ++ [.push (.bigint 8), .opcode "OP_NUM2BIN", .swap, .opcode "OP_CAT"]) := by
        simp [List.append_assoc]
      rw [hSplitEpi, runOps_append, runOps_append]
      have hHeadEpi :
          runOps [.pickStruct 2, .push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT",
                  .swap, .push (.bigint 8), .opcode "OP_NUM2BIN", .opcode "OP_CAT"] s1 =
            .ok { s1 with stack := [.vBytes (epiAcc cpV sv8), .vBigint satsV, .vBytes cpV] } := by
        simp [s1, epiAcc, runOps, stepNonIf, applyPickStruct, applySwap, runOpcode,
          liftBytesBin, popN, StackState.push, StackState.pop?, asBytes?, asBytesNum?,
          asNum?, asInt?, hSv]
      rw [hHeadEpi]; dsimp only
      have hVarRun := CompSim.runOps_varintPrefixScript (.vBytes (epiAcc cpV sv8)) (epiAcc cpV sv8)
        [.vBigint satsV, .vBytes cpV]
        { s1 with stack := [.vBytes (epiAcc cpV sv8), .vBigint satsV, .vBytes cpV] }
        rfl rfl
      rw [hVi] at hVarRun
      rw [hVarRun]; dsimp only
      rw [runOps_append]
      have hSwapRun :
          runOps [.swap] { s1 with stack := [.vBytes (vi ++ epiAcc cpV sv8), .vBigint satsV, .vBytes cpV] } =
            .ok { s1 with stack := [.vBigint satsV, .vBytes (vi ++ epiAcc cpV sv8), .vBytes cpV] } := by
        simp [runOps, stepNonIf, applySwap]
      rw [hSwapRun]; dsimp only
      have hAmtRun := CompSim.runOps_prependAmount8LE (.vBigint satsV) satsV (vi ++ epiAcc cpV sv8)
        [.vBytes cpV]
        { s1 with stack := [.vBigint satsV, .vBytes (vi ++ epiAcc cpV sv8), .vBytes cpV] }
        rfl rfl
      rw [hSats] at hAmtRun
      rw [hAmtRun]
      have hPosSize : 0 < (sats8 ++ (vi ++ epiAcc cpV sv8)).size := by
        simp only [epiAcc, ByteArray.size_append]
        have h1 : (ByteArray.mk #[0x6a]).size = 1 := rfl
        omega
      simp only [scriptAccepts, topTruthy, asBool?, decide_eq_true_eq]
      exact hPosSize

/-! ## Part 6.4 — the parse round-trip (M4) -/

open RunarVerification.Script RunarVerification.Script.Parse in
/-- The deployed full-method bytes parse successfully (decidable Bool). -/
theorem statefulFull_parse_isSome :
    (parseScript (Emit.emitOpsFast statefulFullOps)).toOption.isSome = true := by
  native_decide

open RunarVerification.Script RunarVerification.Script.Parse in
/-- **M4 round-trip (BUG-100 form).** The deployed full-method bytes parse to
`statefulFullParsedOps`. Holds by construction from parse-success. -/
theorem parseScript_emitOpsFast_statefulFull :
    parseScript (Emit.emitOpsFast statefulFullOps) = .ok statefulFullParsedOps := by
  unfold statefulFullParsedOps
  exact except_ok_of_toOption_isSome _ statefulFull_parse_isSome

/-! ## Part 6.5 — the decidable fragment classifier -/

/-- Reserved names the widened fragment's user-visible identifiers must
avoid: the auto-injected binding names, the implicit stack params, and
the anonymous stack-map placeholders of the addOutput lowering. -/
def statefulFullReservedNames : List String :=
  ["", "_cp0", "_v", "_so0", "_opPushTxSig", "_codePart", "_acc", "_varint", "_conv"]

/-- All name-collision exclusions of the widened fragment, decidably. -/
def statefulFullNamesOk (pre sats stateVal : String) : Bool :=
  !(statefulFullReservedNames.contains pre) &&
  !(statefulFullReservedNames.contains sats) &&
  !(statefulFullReservedNames.contains stateVal) &&
  pre != sats && pre != stateVal && sats != stateVal

/-- One mutable property, `bigint`-typed, no initializer — the property
table shape whose `add_output` serialization the widened fragment pins. -/
def mutablePropsBigintOne (props : List ANFProperty) : Bool :=
  match props.filter (fun pp => !pp.readonly) with
  | [pp] => (match pp.type with | .bigint => true | _ => false)
              && pp.initialValue.isNone
  | _ => false

/-- Decides the WIDENED stateful consume fragment: three params
`(sats, stateVal, pre)`, body EXACTLY the composed prologue+epilogue,
one mutable bigint property, all name-collision exclusions. -/
def statefulFullConsumeShapeBool (props : List ANFProperty) (m : ANFMethod) : Bool :=
  match m.params, m.body with
  | [pS, pV, pP],
    [⟨bn1, .checkPreimage pre none .lowS, none⟩, ⟨bn2, .assert ref, none⟩,
     ⟨bn3, .addOutput sats [stateVal] epre, none⟩] =>
      (bn1 == "_cp0") && (bn2 == "_v") && (ref == "_cp0") && (bn3 == "_so0") &&
      (epre == "") &&
      (pS.name == sats) && (pV.name == stateVal) && (pP.name == pre) &&
      statefulFullNamesOk pre sats stateVal &&
      mutablePropsBigintOne props
  | _, _ => false

/-- **Extraction**: a classifier-true method has EXACTLY the composed
body, the matching 3-param list, the one-mutable-bigint-prop filter
shape (its `readonly` pinned `false` by the filter predicate), and the
name exclusions. -/
theorem statefulFullConsumeShapeBool_extract (props : List ANFProperty)
    (m : ANFMethod) (h : statefulFullConsumeShapeBool props m = true) :
    ∃ (pre sats stateVal pn : String) (tyS tyV tyP : ANFType),
      m.params = [ANFParam.mk sats tyS, ANFParam.mk stateVal tyV, ANFParam.mk pre tyP] ∧
      m.body = statefulFullBody pre sats stateVal ∧
      props.filter (fun pp => !pp.readonly)
        = [{ name := pn, type := .bigint, readonly := false }] ∧
      statefulFullNamesOk pre sats stateVal = true := by
  unfold statefulFullConsumeShapeBool at h
  split at h
  case _ =>
    rename_i pS pV pP bn1 pre bn2 ref bn3 sats stateVal epre hParamsEq hBodyEq
    -- peel the `&&`-conjuncts right-to-left
    rw [Bool.and_eq_true] at h; obtain ⟨h, hPropsB⟩ := h
    rw [Bool.and_eq_true] at h; obtain ⟨h, hNames⟩ := h
    rw [Bool.and_eq_true] at h; obtain ⟨h, hPP⟩ := h
    rw [Bool.and_eq_true] at h; obtain ⟨h, hPV⟩ := h
    rw [Bool.and_eq_true] at h; obtain ⟨h, hPS⟩ := h
    rw [Bool.and_eq_true] at h; obtain ⟨h, hEpre⟩ := h
    rw [Bool.and_eq_true] at h; obtain ⟨h, hBn3⟩ := h
    rw [Bool.and_eq_true] at h; obtain ⟨h, hRef⟩ := h
    rw [Bool.and_eq_true] at h; obtain ⟨hBn1, hBn2⟩ := h
    have hBn1' : bn1 = "_cp0" := beq_iff_eq.mp hBn1
    have hBn2' : bn2 = "_v" := beq_iff_eq.mp hBn2
    have hRef' : ref = "_cp0" := beq_iff_eq.mp hRef
    have hBn3' : bn3 = "_so0" := beq_iff_eq.mp hBn3
    have hEpre' : epre = "" := beq_iff_eq.mp hEpre
    have hPS' : pS.name = sats := beq_iff_eq.mp hPS
    have hPV' : pV.name = stateVal := beq_iff_eq.mp hPV
    have hPP' : pP.name = pre := beq_iff_eq.mp hPP
    subst hBn1'; subst hBn2'; subst hRef'; subst hBn3'; subst hEpre'
    refine ⟨pre, sats, stateVal, ?_⟩
    -- analyze the one-mutable-bigint-prop check
    unfold mutablePropsBigintOne at hPropsB
    rcases hF : props.filter (fun pq => !pq.readonly) with _ | ⟨pp, rest⟩
    case _ =>
      rw [hF] at hPropsB
      exact absurd hPropsB (by decide)
    case _ =>
      rcases rest with _ | ⟨pp2, rest2⟩
      case _ =>
        rw [hF] at hPropsB
        simp only [Bool.and_eq_true] at hPropsB
        obtain ⟨hTy, hIv⟩ := hPropsB
        have hMem : pp ∈ props.filter (fun pq => !pq.readonly) := by
          rw [hF]; exact List.mem_singleton.mpr rfl
        have hRo : pp.readonly = false := by
          have := (List.mem_filter.mp hMem).2
          simpa using this
        have hTy' : pp.type = .bigint := by
          revert hTy; cases pp.type <;> simp
        have hIv' : pp.initialValue = none := by
          cases hI : pp.initialValue
          · rfl
          · rw [hI] at hIv; simp [Option.isNone] at hIv
        have hpp : pp = ⟨pp.name, .bigint, false, none⟩ := by
          cases pp; simp_all
        refine ⟨pp.name, pS.type, pV.type, pP.type, ?_, ?_, ?_, hNames⟩
        · rw [hParamsEq, ← hPS', ← hPV', ← hPP']
        · rw [hBodyEq]; rfl
        · rw [hF, hpp]
      case _ =>
        rw [hF] at hPropsB
        simp at hPropsB
  case _ => exact absurd h (by decide)

/-- Unpack the decidable name-exclusion bundle into the 16 disequalities
the lowering/ANF reductions consume. -/
theorem statefulFullNamesOk_unpack (pre sats stateVal : String)
    (h : statefulFullNamesOk pre sats stateVal = true) :
    pre ≠ "" ∧ pre ≠ "_cp0" ∧ pre ≠ "_v" ∧ pre ≠ "_so0" ∧
    pre ≠ "_opPushTxSig" ∧ pre ≠ "_codePart" ∧
    sats ≠ "" ∧ sats ≠ "_cp0" ∧ sats ≠ "_v" ∧ sats ≠ "_so0" ∧
    sats ≠ "_opPushTxSig" ∧ sats ≠ "_codePart" ∧ sats ≠ "_acc" ∧
    stateVal ≠ "" ∧ stateVal ≠ "_cp0" ∧ stateVal ≠ "_v" ∧ stateVal ≠ "_so0" ∧
    stateVal ≠ "_opPushTxSig" ∧ stateVal ≠ "_codePart" ∧ stateVal ≠ "_acc" ∧
    pre ≠ sats ∧ pre ≠ stateVal ∧ sats ≠ stateVal := by
  simp only [statefulFullNamesOk, statefulFullReservedNames, List.contains_cons,
    List.contains_nil, Bool.or_false, Bool.not_or, Bool.and_eq_true,
    Bool.not_eq_true', beq_eq_false_iff_ne, bne_iff_ne] at h
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_,
    ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> simp_all

/-! ## Part 6.6 — MANDATORY smokes (anti-vacuity) -/

/-- The canonical widened stateful method:
`verify(sats, stateVal, pre) { _cp0 := check_preimage pre; assert _cp0;
_so0 := add_output(sats, [stateVal], "") }`. -/
def smokeFullMethod : ANFMethod :=
  { name := "verify"
    params := [ANFParam.mk "sats" .bigint, ANFParam.mk "stateVal" .bigint,
               ANFParam.mk "pre" .byteString]
    body := statefulFullBody "pre" "sats" "stateVal"
    isPublic := true }

/-- The one-mutable-prop property table the widened fragment serializes. -/
def smokeFullProps : List ANFProperty :=
  [{ name := "count", type := .bigint, readonly := false }]

/-- SMOKE — the widened classifier fires on the canonical method. -/
theorem smoke_full_classifier_fires :
    statefulFullConsumeShapeBool smokeFullProps smokeFullMethod = true := by
  native_decide

/-- SMOKE — the widened classifier REJECTS the prologue-only method
(the two fragments are disjoint). -/
theorem smoke_full_classifier_rejects_prologueOnly :
    statefulFullConsumeShapeBool smokeFullProps smokeMethod = false := by
  native_decide

/-- SMOKE — the prologue-only classifier rejects the widened body. -/
theorem smoke_prologue_classifier_rejects_full :
    statefulConsumeShapeBool smokeFullMethod = false := by
  native_decide

/-- SMOKE — the method-level lowering reduction fires concretely. -/
theorem smoke_full_lowerMethod_ops :
    (Lower.lowerMethod [] smokeFullProps smokeFullMethod).ops = statefulFullOps :=
  lowerMethod_ops_statefulFull [] smokeFullProps smokeFullMethod
    "pre" "sats" "stateVal" "count" .bigint .bigint .byteString rfl rfl rfl rfl
    (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)
    (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)
    (by decide) (by decide)

/-! # Part 7 — `@bindingVariant all` (#187, ports #170)

A `check_preimage` carrying `bindingVariant = .all` lowers to the 376-byte
`Lower.checkPreimageBindingAllBytes` instead of the 422-byte low-S blob. This
part carries, for the canonical gated prologue, every fact the lowS prologue
has EXCEPT the runtime one:

* the lowering reduction (`lowerMethod_ops_statefulPrologueV`, stated for
  both variants; `lowerMethod_ops_statefulPrologueAll` is the `.all`
  instance), and
* the deployed-byte facts: the emitted bytes are `OP_CODESEPARATOR` followed
  by the 376-byte blob verbatim, and they parse back
  (`parseScript_emitOpsFast_statefulPrologueAll`).

NOT stated: a runtime characterisation of `statefulPrologueAllParsedOps`,
the peer of `runOps_checkPreimageBindingRaw_eq`. That would be a new axiom,
and it could not be stated faithfully either: on chain the `all` blob aborts
on EVERY genuine spend when the spending tx has nVersion = 1 (`s = z + 1` is
high-S or the padded `z` is non-minimal, depending on one digest bit), and
the Lean model has no nVersion (nor the LOW_S / minimal-number rules it
gates). So the two binding axioms stay
stated over the lowS blob only, and both stateful classifiers REJECT an
`.all` body (`smoke_classifier_rejects_all`,
`smoke_full_classifier_rejects_all`): an `all` program never reaches the
discharged stateful consume theorems and is routed to the omnibus's
`crypto_call` fallback. -/

/-- The gated stateful prologue with an explicit binding variant. -/
def statefulPrologueBodyV (pre : String) (bv : BindingVariant) : List ANFBinding :=
  [⟨"_cp0", .checkPreimage pre none bv, none⟩, ⟨"_v", .assert "_cp0", none⟩]

/-- At `.lowS` this is exactly the existing gated prologue. -/
theorem statefulPrologueBodyV_lowS (pre : String) :
    statefulPrologueBodyV pre .lowS = StatefulBridge.gatedStatefulPrologueBody pre := rfl

/-- The prologue's constant lowered op list for a given variant. -/
def statefulPrologueOpsV (bv : BindingVariant) : List StackOp :=
  [.opcode "OP_CODESEPARATOR", .rawBytes (Lower.checkPreimageBindingBytesFor none bv)]

/-- At `.lowS` this is exactly `statefulPrologueOps`. -/
theorem statefulPrologueOpsV_lowS : statefulPrologueOpsV .lowS = statefulPrologueOps := rfl

/-- The `@bindingVariant all` prologue: `OP_CODESEPARATOR` + the 376-byte blob. -/
def statefulPrologueAllOps : List StackOp := statefulPrologueOpsV .all

theorem statefulPrologueAllOps_eq :
    statefulPrologueAllOps
      = [.opcode "OP_CODESEPARATOR", .rawBytes Lower.checkPreimageBindingAllBytes] := rfl

theorem computeLastUses_statefulPrologueV (pre : String) (bv : BindingVariant)
    (hne1 : pre ≠ "_cp0") :
    Lower.computeLastUses (statefulPrologueBodyV pre bv) = [("_cp0", 1), (pre, 0)] := by
  simp [statefulPrologueBodyV, Lower.computeLastUses, Lower.computeLastUses.go,
    Lower.collectRefs, Lower.lastUsesUpdate, hne1]

/-- The `check_preimage` binding lowers to `OP_CODESEPARATOR` + the variant's
blob, preimage consumed in place. -/
theorem lowerValueP_checkPreimage_statefulPrologueV
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (localBindings : List String) (pre : String) (bv : BindingVariant)
    (hne1 : pre ≠ "_cp0") (hneCode : pre ≠ "_codePart") :
    Lower.lowerValueP progMethods props budget 0 [("_cp0", 1), (pre, 0)]
        [] localBindings [] [pre] "_cp0" (.checkPreimage pre none bv)
      = (statefulPrologueOpsV bv, (["_cp0"] : Stack.Lower.StackMap), localBindings) := by
  unfold Lower.lowerValueP
  simp [Lower.lowerCheckPreimageOpsLive, Lower.loadRefLive, Lower.bringToTop,
    Lower.StackMap.depth?, Lower.isLastUse,
    Lower.lastUsesLookup, Lower.listContains, List.findIdx?, List.findIdx?.go,
    Ne.symm hne1, hneCode, statefulPrologueOpsV]

theorem lowerBindingsP_statefulPrologueV
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (localBindings : List String) (pre : String) (bv : BindingVariant)
    (hne1 : pre ≠ "_cp0") (hneCode : pre ≠ "_codePart") :
    (Lower.lowerBindingsP progMethods props budget 0 [("_cp0", 1), (pre, 0)]
        [] localBindings [] [pre] (statefulPrologueBodyV pre bv))
      = (statefulPrologueOpsV bv ++ [.opcode "OP_VERIFY"], ([] : Stack.Lower.StackMap)) := by
  show (Lower.lowerBindingsP progMethods props budget 0 [("_cp0", 1), (pre, 0)]
        [] localBindings [] [pre]
        [⟨"_cp0", .checkPreimage pre none bv, none⟩, ⟨"_v", .assert "_cp0", none⟩])
      = (statefulPrologueOpsV bv ++ [.opcode "OP_VERIFY"], [])
  rw [Lower.lowerBindingsP.eq_def]
  simp only [lowerValueP_checkPreimage_statefulPrologueV progMethods props budget
    localBindings pre bv hne1 hneCode]
  rw [Lower.lowerBindingsP.eq_def]
  simp only [lowerValueP_assert_statefulPrologue progMethods props budget
    localBindings pre hne1]
  rw [Lower.lowerBindingsP.eq_def]
  simp

/-- **The method-level lowering reduction, for either binding variant.**
A public single-param method whose body is the gated stateful prologue with
variant `bv` lowers to the CONSTANT `statefulPrologueOpsV bv`. At `.lowS`
this is `lowerMethod_ops_statefulPrologue`. -/
theorem lowerMethod_ops_statefulPrologueV
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (anfM : ANFMethod) (pre : String) (ty : ANFType) (bv : BindingVariant)
    (hParams : anfM.params = [ANFParam.mk pre ty])
    (hBody : anfM.body = statefulPrologueBodyV pre bv)
    (hPub : anfM.isPublic = true)
    (hne1 : pre ≠ "_cp0") (hneCode : pre ≠ "_codePart") :
    (Lower.lowerMethod progMethods props anfM).ops = statefulPrologueOpsV bv := by
  rw [Lower.lowerMethod_of_noDeserialize progMethods props anfM (by
    rw [hBody]; simp [statefulPrologueBodyV, Lower.bindingsUseDeserializeState])]
  unfold Lower.lowerMethodCore
  rw [hParams, hBody, hPub]
  simp only [List.map_cons, List.map_nil, List.reverse_cons, List.reverse_nil,
    List.nil_append]
  have hUsesPre : Lower.bindingsUseCheckPreimage (statefulPrologueBodyV pre bv) = true := by
    simp [statefulPrologueBodyV, Lower.bindingsUseCheckPreimage]
  have hUsesCode : Lower.bindingsUseCodePart (statefulPrologueBodyV pre bv) = false := by
    simp [statefulPrologueBodyV, Lower.bindingsUseCodePart]
  have hReadsVarLen : Lower.bindingsReadVarLenState progMethods
      (Lower.varLenPropNames props) progMethods.length
      (statefulPrologueBodyV pre bv) = false := by
    simp [statefulPrologueBodyV, Lower.bindingsReadVarLenState]
  have hConstInts : Lower.collectConstInts (statefulPrologueBodyV pre bv) = [] := by
    simp [statefulPrologueBodyV, Lower.collectConstInts]
  have hEndsAssert : Lower.bodyEndsInAssert (statefulPrologueBodyV pre bv) = true := by
    simp [statefulPrologueBodyV, Lower.bodyEndsInAssert]
  have hEndsIf : Lower.bodyEndsInIf (statefulPrologueBodyV pre bv) = false := by
    simp [statefulPrologueBodyV, Lower.bodyEndsInIf]
  simp only [hEndsIf, Bool.and_false, Bool.false_eq_true, if_false]
  rw [hUsesPre, hUsesCode, hReadsVarLen,
    computeLastUses_statefulPrologueV pre bv hne1, hConstInts]
  simp only [Bool.or_self, if_true, List.cons_append, List.nil_append]
  rw [show ((statefulPrologueBodyV pre bv).map (·.name)) = ["_cp0", "_v"] by
      simp [statefulPrologueBodyV, ANFBinding.name]]
  simp only [Bool.false_eq_true, if_false]
  rw [show Lower.collectRawSlots (statefulPrologueBodyV pre bv) = [] from by
        simp [statefulPrologueBodyV, Lower.collectRawSlots, Lower.collectRawSlotsGo,
          Lower.rawResultValue]]
  rw [show Lower.arrayElemsOf (statefulPrologueBodyV pre bv) = [] from by
        simp [statefulPrologueBodyV, Lower.arrayElemsOf]]
  simp only [lowerBindingsP_statefulPrologueV progMethods props
    Lower.defaultInlineBudget ["_cp0", "_v"] pre bv hne1 hneCode]
  simp [hEndsAssert, statefulPrologueOpsV]

/-- **`@bindingVariant all` lowering reduction.** The canonical stateful
method whose `check_preimage` carries `.all` lowers to `OP_CODESEPARATOR`
followed by the 376-byte `Lower.checkPreimageBindingAllBytes`. -/
theorem lowerMethod_ops_statefulPrologueAll
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (anfM : ANFMethod) (pre : String) (ty : ANFType)
    (hParams : anfM.params = [ANFParam.mk pre ty])
    (hBody : anfM.body = statefulPrologueBodyV pre .all)
    (hPub : anfM.isPublic = true)
    (hne1 : pre ≠ "_cp0") (hneCode : pre ≠ "_codePart") :
    (Lower.lowerMethod progMethods props anfM).ops = statefulPrologueAllOps :=
  lowerMethod_ops_statefulPrologueV progMethods props anfM pre ty .all
    hParams hBody hPub hne1 hneCode

open RunarVerification.Script in
/-- **Deployed bytes (byte-exact).** The `all` prologue emits `OP_CODESEPARATOR`
(`0xab`) followed by the 376-byte blob verbatim. -/
theorem emitOpsFast_statefulPrologueAll :
    (Emit.emitOpsFast statefulPrologueAllOps).toList
      = 0xab :: Lower.checkPreimageBindingAllBytes.toList := by
  native_decide

open RunarVerification.Script in
/-- The `all` and `lowS` prologues deploy different bytes, so the lowS binding
axioms (stated over the parsed lowS bytes) say nothing about `all`. -/
theorem emitOpsFast_statefulPrologueAll_ne_lowS :
    (Emit.emitOpsFast statefulPrologueAllOps).toList
      ≠ (Emit.emitOpsFast statefulPrologueOps).toList := by
  native_decide

open RunarVerification.Script RunarVerification.Script.Parse in
/-- The parsed image of the deployed `all` prologue bytes. -/
noncomputable def statefulPrologueAllParsedOps : List StackOp :=
  (parseScript (Emit.emitOpsFast statefulPrologueAllOps)).toOption.getD []

open RunarVerification.Script RunarVerification.Script.Parse in
theorem statefulPrologueAll_parse_isSome :
    (parseScript (Emit.emitOpsFast statefulPrologueAllOps)).toOption.isSome = true := by
  native_decide

open RunarVerification.Script RunarVerification.Script.Parse in
/-- **M4 round-trip (`all` form).** The deployed `all` prologue bytes parse to
`statefulPrologueAllParsedOps`. -/
theorem parseScript_emitOpsFast_statefulPrologueAll :
    parseScript (Emit.emitOpsFast statefulPrologueAllOps) = .ok statefulPrologueAllParsedOps := by
  unfold statefulPrologueAllParsedOps
  exact except_ok_of_toOption_isSome _ statefulPrologueAll_parse_isSome

/-! ### Smokes: the variant reaches the lowering, and the lowS-only
classifiers do not fire on `all` (soundness of the axiom scoping). -/

/-- The canonical stateful method with `@bindingVariant all`. -/
def smokeAllMethod : ANFMethod :=
  { name := "verify"
    params := [ANFParam.mk "pre" .byteString]
    body := statefulPrologueBodyV "pre" .all
    isPublic := true }

theorem smoke_all_lowerMethod_ops :
    (Lower.lowerMethod [] [] smokeAllMethod).ops = statefulPrologueAllOps :=
  lowerMethod_ops_statefulPrologueAll [] [] smokeAllMethod "pre" .byteString
    rfl rfl rfl (by decide) (by decide)

/-- SOUNDNESS — the prologue classifier (which gates the theorem resting on
`runOps_checkPreimageBindingRaw_eq`) rejects the `all` method. -/
theorem smoke_classifier_rejects_all : statefulConsumeShapeBool smokeAllMethod = false := by
  decide +kernel

/-- The widened method with `@bindingVariant all`. -/
def smokeFullAllMethod : ANFMethod :=
  { smokeFullMethod with
    body := (statefulFullBody "pre" "sats" "stateVal").map fun b =>
      match b with
      | ⟨n, .checkPreimage p f _, l⟩ => ⟨n, .checkPreimage p f .all, l⟩
      | b => b }

/-- SOUNDNESS — the widened classifier (which gates the theorem resting on
`runOps_statefulFullParsedOps_scriptAccepts`) rejects the `all` method, while
firing on its lowS twin (`smoke_full_classifier_fires`). -/
theorem smoke_full_classifier_rejects_all :
    statefulFullConsumeShapeBool smokeFullProps smokeFullAllMethod = false := by
  native_decide

end RunarVerification.Stack.AgreesStateful
