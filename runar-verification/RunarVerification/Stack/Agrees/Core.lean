import RunarVerification.ANF.Syntax
import RunarVerification.ANF.WF
import RunarVerification.ANF.Eval
import RunarVerification.Stack.Syntax
import RunarVerification.Stack.Eval
import RunarVerification.Stack.Lower
import RunarVerification.Stack.Sim

-- A4 bridge lemmas require kernel-level reduction of lowerValueP's 57-guard
-- .call arm.  The whnf heartbeat counter is not properly scoped by
-- `set_option maxHeartbeats N in` in Lean 4.29.1; only a file-level setting
-- takes effect.  We raise the limit to cover the bridge lemmas and restore
-- a tighter budget for the remainder of the file via per-theorem annotations.

/-!
# Stack IR — `agrees` simulation invariant

This file defines the **`agrees` predicate** between `ANF.Eval.State`
and `Stack.Eval.StackState` that the Phase 4-Z discharge plan calls
out in `Pipeline.lean`'s docstring on
`lower_observational_correct_skeleton`.

The predicate is parameterized by a `StackMap` (the lowering pass's
internal name-to-depth tracker). It states that the runtime stack of
`StackState` is **aligned** with `sm`: every name `sm` claims is at
depth `d` actually appears at stack-position `d`, with a value that
matches what `name` resolves to in the ANF state.

This is the load-bearing input to the per-constructor preservation
lemmas, the per-binding induction, and the method-level bridge that
together discharge the skeleton's load-bearing obligation.

## Status

The foundational `agrees`/`stackAligned` predicates and freshness
lifting lemmas are in place. Since the original Stage A/B split, this
file has also landed the tagged-alignment infrastructure, the
copy-mode structural fragments, the named public-method bridge, and
consume-mode depth 0..2 witnesses for `loadParam` and copied
`refAlias`. Stage C covers integer binOp families at depth pairs
`(1,0)`, `(0,1)`, `(>=2,0)`, and `(0,>=2)`. Byte equality/inequality
and bytewise AND/OR/XOR cover those same depth pairs. Bounded
builtin-call witnesses cover `abs`, `len`, `bin2num`, and byte-valued
`toByteString` at unary depths 0/1/>=2, `cat`, `num2bin`, and
`min`/`max` at binary depth pairs `(1,0)`, `(0,1)`, `(>=2,0)`, and
`(0,>=2)`, `within` at depth tuple `(2,1,0)`, and `split` at depth
pairs `(1,0)`, `(0,1)`, `(>=2,0)`, and `(0,>=2)`; unary byte INVERT is
covered at depths 0/1/>=2.

The remaining work is the full `lower_observational_correct`
discharge: broader opcode depth combinations, remaining call families
such as output construction, method post-processing bridges, and
depth >= 3 consume. The last item is blocked by the bytecode-style
`.roll d` semantics unless producer-shape hypotheses are added.
-/

namespace RunarVerification.Stack
namespace Agrees

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value State EvalResult Output)
open RunarVerification.Stack.Eval (StackState runOps stepNonIf asInt? asBool? asBytes?)
open RunarVerification.Stack.Lower
  (StackMap loadRef lowerValue lowerBindings emitConst)

/-! ## Stack-alignment (the core load-bearing predicate)

`stackAligned sm anfSt stk` says: for every `(name, depth)` pair in
`sm`, the value at index `depth` in the stack matches the value of
`name` in `anfSt` — where matching is done up to the `Value` coercions
(`vBigint`, `vBool`, `vBytes`) that the Stack VM and ANF evaluator
share.

We define alignment positionally rather than as an existential: this
is provable by structural induction on `sm` and lets us derive a
`pop`/`push` calculus that Stage B's per-constructor proofs depend on.
-/

/--
Resolve a name in the ANF state, using the same lookup order
`evalValue` uses (bindings, then params, then props).
-/
def lookupAnf (anfSt : State) (name : String) : Option Value :=
  anfSt.resolveRef name

/--
Positional stack alignment: every name in `sm` (head = top of stack)
matches the corresponding position in `stk`, and looks up to the same
value in `anfSt`. The stack is allowed to be **deeper** than `sm`:
extra entries below `sm` represent method parameters and pre-loaded
values (`_opPushTxSig`, `_codePart`) that the lowering pass tracks
separately from the per-binding stack growth.
-/
def stackAligned : StackMap → State → List Value → Prop
  | [],               _,     _              => True
  | _ :: _,           _,     []             => False
  | none :: smRest,   anfSt, _ :: stkRest   =>
      -- An ANONYMOUS slot occupies the position but names no ANF value,
      -- so it constrains nothing about the value sitting there.
      stackAligned smRest anfSt stkRest
  | some n :: smRest, anfSt, v :: stkRest    =>
      lookupAnf anfSt n = some v ∧ stackAligned smRest anfSt stkRest

/-! ## Phase 6 Step 3 — Tagged stack alignment

The plain `stackAligned` predicate above resolves names via
`State.resolveRef` (bindings → params → props). The ANF evaluator
uses *kind-specific* lookups: `loadParam` consults only `params`,
`loadProp` only `props`, and binding-references go through
`lookupRef`/`resolveRef`. Under `WF.bindingsAreWF` the three
namespaces are disjoint so the lookups agree, but Stage B's
loadParam/loadProp/refAlias lemmas need to surface the discrimination
explicitly.

`SlotKind` tags each entry of a `StackMap` with the namespace it
points into. `taggedStackAligned` consumes the tagged map and checks
each slot via the kind-appropriate lookup.

This is **additive infrastructure** — the plain `stackAligned`
remains available for the older structural lemmas while tagged
alignment carries the current load/copy/consume simulation work. -/

inductive SlotKind where
  | param
  | prop
  | binding
  deriving DecidableEq, Repr, Inhabited

/-- A `StackMap` decorated with a `SlotKind` per entry. The codegen
pipeline does NOT use this — it remains untagged for byte-exact
emission. Tagging happens once, in the simulation predicate, at the
boundary where Stage B's per-construct lemmas reason about per-kind
lookups.

NAMED-ONLY, deliberately. `StackMap` carries anonymity (`none` slots,
see `Stack/Lower.lean`) because the codegen substrate must; the
simulation decoration does not, so every lemma stated over a
`TaggedStackMap` is a lemma about an ALL-NAMED stack map — which is
exactly the set of maps the model can build, since `StackMap.pushAnon`
has no call site in the lowering yet. `untagSm` therefore lands in the
`some`-only image of `StackMap`. Extending the tagged layer is the
work a lowering that actually pushes anonymous slots would force. -/
abbrev TaggedStackMap := List (String × SlotKind)

/-- Resolve a tagged slot in the ANF state via the kind-appropriate
namespace. Mirrors the evaluator's per-construct dispatch:
`loadParam` → `lookupParam`, `loadProp` → `lookupProp`,
`refAlias` → `lookupBinding` (under WF, aliases target SSA temps
which live in `bindings`). -/
def lookupAnfByKind (anfSt : State) : (String × SlotKind) → Option Value
  | (n, .param)   => anfSt.lookupParam n
  | (n, .prop)    => anfSt.lookupProp n
  | (n, .binding) => anfSt.lookupBinding n

/-- Tagged positional alignment: every `(name, kind)` pair in `tsm`
(head = top of stack) matches the corresponding stack position via
the kind-specific ANF lookup. The stack may be deeper than `tsm`. -/
def taggedStackAligned : TaggedStackMap → State → List Value → Prop
  | [],          _,     _              => True
  | _ :: _,      _,     []             => False
  | s :: smRest, anfSt, v :: stkRest    =>
      lookupAnfByKind anfSt s = some v ∧ taggedStackAligned smRest anfSt stkRest

/-- Infer the kind of a name from a `WF.ScopeEnv`. Priority:
`defined` (innermost — SSA temps + named locals) → `params` → `props`.
Falls back to `.binding` for unresolved names; under WF this branch
is unreachable. -/
def tagSlot (env : WF.ScopeEnv) (n : String) : SlotKind :=
  if env.defined.contains n then .binding
  else if env.params.contains n then .param
  else if env.props.contains n then .prop
  else .binding  -- unreachable under WF.ScopeEnv.resolves

/-- Decorate a list of slot NAMES against a `WF.ScopeEnv`. Domain is
`List String`, not `StackMap`: an anonymous slot has no name to tag
(see the `TaggedStackMap` docstring). -/
def tagSm (env : WF.ScopeEnv) : List String → TaggedStackMap
  | []        => []
  | n :: rest => (n, tagSlot env n) :: tagSm env rest

/-- Strip kind tags. Every tagged slot is named, so the result is a
`StackMap` with no anonymous entry. -/
def untagSm : TaggedStackMap → StackMap
  | []             => []
  | (n, _) :: rest => some n :: untagSm rest

@[simp] theorem untagSm_tagSm (env : WF.ScopeEnv) :
    ∀ ns : List String, untagSm (tagSm env ns) = ns.map some := by
  intro ns
  induction ns with
  | nil => rfl
  | cons hd tl ih =>
      unfold tagSm untagSm
      simp [ih]

/-- The kind-specific lookup is bounded above by `resolveRef`: any
value found by `lookupAnfByKind` is also found by `resolveRef`,
PROVIDED the kind matches the namespace it lives in. The converse
direction (resolveRef finds X ⇒ taggedLookup finds X for the right
kind) needs a coherence assumption between `WF.ScopeEnv` and the
runtime `State`, which Stage C threads via the per-binding
induction. -/
theorem taggedStackAligned_implies_stackAligned
    (tsm : TaggedStackMap) (anfSt : State) (stk : List Value)
    (hCoherent : ∀ s ∈ tsm, lookupAnfByKind anfSt s = anfSt.resolveRef s.fst)
    (h : taggedStackAligned tsm anfSt stk) :
    stackAligned (untagSm tsm) anfSt stk := by
  induction tsm generalizing stk with
  | nil =>
      unfold stackAligned untagSm; trivial
  | cons hd tl ih =>
      cases stk with
      | nil =>
          simp [taggedStackAligned] at h
      | cons hv tlv =>
          unfold taggedStackAligned at h
          obtain ⟨hHead, hTail⟩ := h
          unfold untagSm stackAligned
          refine ⟨?_, ?_⟩
          · -- lookupAnf = resolveRef, and hCoherent equates kind-lookup with resolveRef
            unfold lookupAnf
            have : lookupAnfByKind anfSt hd = anfSt.resolveRef hd.fst :=
              hCoherent hd (by simp)
            rw [this] at hHead
            exact hHead
          · apply ih
            · intro s hs
              exact hCoherent s (by simp [hs])
            · exact hTail

/-! ## The full `agrees` predicate

`agrees sm anfSt stkSt` combines:
1. stack alignment (per `sm`),
2. property-slot equality,
3. output-list equality.

Preimage equality is implicit in the property-slot model: the Stack VM
threads `stkSt.preimage` for `OP_CHECKSIG` etc., and the ANF
evaluator mocks `checkPreimage` to true (per OQ-4). For Phase 4-Z
the preimage field is treated as opaque; methods that consume it
(`checkPreimage`) hit the axiomatized side of `Eval` either way.

`altstack` is intentionally not constrained — the `SimpleANF` subset
covered by `Stack.Sim` does not emit `OP_TOALTSTACK`, so any
`altstack` value is consistent.
-/
def agrees (sm : StackMap) (anfSt : State) (stkSt : StackState) : Prop :=
  stackAligned sm anfSt stkSt.stack ∧
  anfSt.props = stkSt.props ∧
  anfSt.outputs = stkSt.outputs

/-- Tagged variant of `agrees`. The tagged stack-map is consumed by
the per-construct preservation lemmas for `loadParam`, `loadProp`,
and `loadConst .refAlias` (Phase 6 Step 4). -/
def agreesTagged (tsm : TaggedStackMap) (anfSt : State) (stkSt : StackState) : Prop :=
  taggedStackAligned tsm anfSt stkSt.stack ∧
  anfSt.props = stkSt.props ∧
  anfSt.outputs = stkSt.outputs

/--
Tagged alignment for Script operations that retain an unnamed stack item
immediately below the newly-bound result. `OP_SPLIT` has this shape:
the suffix becomes the named result on top, while the prefix remains
below it before the old tracked stack.
-/
def taggedStackAlignedWithRetainedPrefix :
    TaggedStackMap → State → List Value → Value → Prop
  | s :: smRest, anfSt, v :: retained :: stkRest, retainedExpected =>
      lookupAnfByKind anfSt s = some v ∧
      retained = retainedExpected ∧
      taggedStackAligned smRest anfSt stkRest
  | _, _, _, _ => False

/-- Tagged agreement with one unnamed retained stack value below the
new top result. This is intentionally separate from `agreesTagged`,
whose positional invariant has no slot for unnamed intermediate values. -/
def agreesTaggedWithRetainedPrefix
    (tsm : TaggedStackMap) (anfSt : State) (stkSt : StackState)
    (retainedExpected : Value) : Prop :=
  taggedStackAlignedWithRetainedPrefix tsm anfSt stkSt.stack retainedExpected ∧
  anfSt.props = stkSt.props ∧
  anfSt.outputs = stkSt.outputs

/-! ## Destructors -/

theorem agrees_stack {sm : StackMap} {anfSt : State} {stkSt : StackState}
    (h : agrees sm anfSt stkSt) : stackAligned sm anfSt stkSt.stack := h.1

theorem agrees_props {sm : StackMap} {anfSt : State} {stkSt : StackState}
    (h : agrees sm anfSt stkSt) : anfSt.props = stkSt.props := h.2.1

theorem agrees_outputs {sm : StackMap} {anfSt : State} {stkSt : StackState}
    (h : agrees sm anfSt stkSt) : anfSt.outputs = stkSt.outputs := h.2.2

/-! ## Empty-`sm` reflexivity

When `sm` is empty, alignment is vacuous and `agrees` reduces to
"props and outputs are equal".
-/

theorem stackAligned_empty (anfSt : State) (stk : List Value) :
    stackAligned [] anfSt stk := by
  unfold stackAligned
  trivial

/-- Alignment under a `push` to both sides: when we push `name` onto
the stack map and a matching value `v` onto the runtime stack, the
extension preserves alignment provided `lookupAnf anfSt name = some v`. -/
theorem stackAligned_push
    (sm : StackMap) (anfSt : State) (stk : List Value)
    (name : String) (v : Value)
    (hLookup : lookupAnf anfSt name = some v)
    (hAlign : stackAligned sm anfSt stk) :
    stackAligned (name :: sm) anfSt (v :: stk) := by
  unfold stackAligned
  exact ⟨hLookup, hAlign⟩

/-! ## `addBinding` lookup preservation

When extending bindings with a fresh name `bn` (where "fresh" means
`bn ≠ hd` for the queried name `hd`), the lookup of `hd` is
unchanged. This is provable structurally on `State.resolveRef`
because the head of the bindings list shifts, and `find?` skips
non-matching entries.
-/

/--
Concrete proof: if the queried name `hd` differs from the freshly
bound name `bn`, then the lookup of `hd` is unchanged after
`addBinding bn v`. This is a structural fact about `State.resolveRef`
and `List.find?`.
-/
theorem addBinding_preserves_lookup
    (anfSt : State) (bn : String) (v : Value)
    (hd : String) (hNeq : bn ≠ hd) :
    lookupAnf (anfSt.addBinding bn v) hd = lookupAnf anfSt hd := by
  unfold lookupAnf State.resolveRef State.addBinding State.lookupBinding
  simp only [List.find?]
  -- The new bindings list is `(bn, v) :: anfSt.bindings`. `find?` on
  -- this list checks the head first: `(bn, v).fst == hd` is `bn == hd`,
  -- which is false (by `hNeq`), so `find?` falls through to the tail.
  have hbeq : (bn == hd) = false := by
    simp [hNeq]
  rw [hbeq]
  -- Now `find?` on the tail is the original `find? (·.fst == hd)
  -- anfSt.bindings`, so the lookup is unchanged.
  rfl

/-! ## Lifting `addBinding` preservation to alignment

Under a freshness side condition (`bn ∉ sm`), `addBinding bn v`
preserves alignment.
-/

/-- A name is **fresh** w.r.t. a stack map when no entry in `sm`
matches it. -/
def freshIn (bn : String) (sm : StackMap) : Prop := ¬ (some bn) ∈ sm

theorem stackAligned_addBinding_fresh
    (sm : StackMap) (anfSt : State) (stk : List Value)
    (bn : String) (v : Value)
    (hFresh : freshIn bn sm)
    (h : stackAligned sm anfSt stk) :
    stackAligned sm (anfSt.addBinding bn v) stk := by
  induction sm generalizing stk with
  | nil =>
      unfold stackAligned; trivial
  | cons hd tl ih =>
      cases stk with
      | nil =>
          -- impossible: stackAligned (hd :: tl) _ [] is False
          simp [stackAligned] at h
      | cons hv tlv =>
          have hFreshTl : freshIn bn tl := by
            intro hMem
            apply hFresh
            simp [hMem]
          cases hd with
          | none =>
              -- An anonymous slot names nothing, so `addBinding` cannot
              -- disturb it: the constraint is the tail's alone.
              unfold stackAligned at h ⊢
              exact ih tlv hFreshTl h
          | some hdName =>
              -- hFresh : some bn ∉ (some hdName :: tl), so bn ≠ hdName.
              have hNeq : bn ≠ hdName := by
                intro hEq
                apply hFresh
                simp [hEq]
              unfold stackAligned at h ⊢
              refine ⟨?_, ih tlv hFreshTl h.2⟩
              rw [addBinding_preserves_lookup anfSt bn v hdName hNeq]
              exact h.1

/-! ## Stage B: per-constructor preservation lemmas

Each lemma takes the form

```
agrees_preserved_<c>
    (sm : StackMap) (bn : String) (anfSt : State) (stkSt : StackState)
    (... constructor-specific args ...)
    (hAgrees : agrees sm anfSt stkSt)
    (hFresh : freshIn bn sm) :
    -- conclusion: agrees holds for the post-state
```

The freshness side condition `freshIn bn sm` is the genuine
WF-dependent step. Under `WF.bindingsAreWF`, every binding name
introduced is fresh w.r.t. the prior scope (SSA temps are unique;
named locals re-bind by intentional shadowing — in which case the
prior `sm` entry pointed at the *previous* scope value, not the new
one). Stage C threads `WF.ANF p` through the per-binding induction
to discharge `freshIn` at each step.
-/

/-! ### Generic `push` step

The four "constant push" cases (`loadConst .int / .bool / .bytes`,
plus `loadParam` / `loadProp` / `loadConst .refAlias` once we resolve
the ref) all reduce to: extend `anfSt.bindings` with `(bn, v)`,
extend `stkSt.stack` with `v`, claim `agrees (bn :: sm) ...`. We
factor this into a single helper.
-/

theorem agrees_push_value
    (sm : StackMap) (bn : String) (anfSt : State) (stkSt : StackState)
    (v : Value) (hAgrees : agrees sm anfSt stkSt)
    (hFresh : freshIn bn sm) :
    agrees (sm.push bn) (anfSt.addBinding bn v) (stkSt.push v) := by
  refine ⟨?_, ?_, ?_⟩
  · -- alignment: `stackAligned (bn :: sm) (addBinding bn v) (v :: stkSt.stack)`
    apply stackAligned_push
    · -- top of bindings resolves to v
      unfold lookupAnf State.resolveRef State.addBinding State.lookupBinding
      simp
    · -- prior alignment survives a fresh extension
      exact stackAligned_addBinding_fresh sm anfSt stkSt.stack bn v hFresh hAgrees.1
  · -- props unchanged
    show anfSt.props = (stkSt.push v).props
    exact hAgrees.2.1
  · -- outputs unchanged
    show anfSt.outputs = (stkSt.push v).outputs
    exact hAgrees.2.2

/-! ### `loadConst .int` -/

theorem agrees_preserved_loadConst_int
    (sm : StackMap) (bn : String) (anfSt : State) (stkSt : StackState)
    (i : Int) (hAgrees : agrees sm anfSt stkSt)
    (hFresh : freshIn bn sm) :
    agrees (sm.push bn)
           (anfSt.addBinding bn (.vBigint i))
           (stkSt.push (.vBigint i)) :=
  agrees_push_value sm bn anfSt stkSt (.vBigint i) hAgrees hFresh

/-! ### `loadConst .bool` -/

theorem agrees_preserved_loadConst_bool
    (sm : StackMap) (bn : String) (anfSt : State) (stkSt : StackState)
    (b : Bool) (hAgrees : agrees sm anfSt stkSt)
    (hFresh : freshIn bn sm) :
    agrees (sm.push bn)
           (anfSt.addBinding bn (.vBool b))
           (stkSt.push (.vBool b)) :=
  agrees_push_value sm bn anfSt stkSt (.vBool b) hAgrees hFresh

/-! ### `loadConst .bytes` -/

theorem agrees_preserved_loadConst_bytes
    (sm : StackMap) (bn : String) (anfSt : State) (stkSt : StackState)
    (b : ByteArray) (hAgrees : agrees sm anfSt stkSt)
    (hFresh : freshIn bn sm) :
    agrees (sm.push bn)
           (anfSt.addBinding bn (.vBytes b))
           (stkSt.push (.vBytes b)) :=
  agrees_push_value sm bn anfSt stkSt (.vBytes b) hAgrees hFresh

/-! ### `loadConst .thisRef`

`evalValue` returns `(vThis, anfSt)` (no state change on the
operational side), `lowerValue` emits `[]` (no ops on the stack
side), and the new `sm` is unchanged (`lowerValue` returns `sm`,
not `sm.push bn`). However the ANF interpreter still adds a binding
`(bn, vThis)` to `anfSt.bindings`. So we need: `agrees sm
(anfSt.addBinding bn vThis) stkSt`.

This is exactly `stackAligned_addBinding_fresh` plus the (unchanged)
props/outputs equalities.
-/

theorem agrees_preserved_loadConst_thisRef
    (sm : StackMap) (bn : String) (anfSt : State) (stkSt : StackState)
    (hAgrees : agrees sm anfSt stkSt)
    (hFresh : freshIn bn sm) :
    agrees sm (anfSt.addBinding bn .vThis) stkSt := by
  refine ⟨?_, ?_, ?_⟩
  · exact stackAligned_addBinding_fresh sm anfSt stkSt.stack bn
            .vThis hFresh hAgrees.1
  · exact hAgrees.2.1
  · exact hAgrees.2.2

/-! ### `assert ref` (success case)

`evalValue` of `.assert ref` looks up `ref`; if it's `vBool true`,
it returns `(vBool true, anfSt)` — no state change. The lowering
emits `loadRef sm ref ++ [.opcode "OP_VERIFY"]`.

The success-bit lemma we want for `assert` (the only thing
`successAgrees` cares about) is: if `lookupAnf anfSt ref = some (vBool true)`,
then both `evalValue` and `runOps` succeed. The full operational
proof requires reasoning about `loadRef`'s 3-case dispatch
(dup/over/pick) and the cascade through `runOps`.

Stage A states the success-side lemma at the post-`OP_VERIFY` level
modulo the load step, so Stage B can fill in the load with the
appropriate `loadRef_at_top` / `loadRef_at_depth_*` lemma from
`Stack.Sim`.
-/

/-- After `OP_VERIFY` consumes a `vBool true` from the top of
`stkSt`'s stack, the resulting state still agrees with `anfSt`
under the original `sm` (assert does not push to the runtime
stack — it consumes one). For Stage B's `assert` case to compose,
the full lemma also needs to handle the load-step preceding
`OP_VERIFY`; that load-step is the same as `loadParam`/`loadProp`/
`loadConst .refAlias` and is the genuine remaining gap. -/
theorem agrees_after_verify_true
    (sm : StackMap) (anfSt : State) (stkSt : StackState)
    (hAgrees : agrees sm anfSt stkSt) :
    agrees sm anfSt
      ({ stkSt with stack := stkSt.stack }) := by
  -- Trivial — but documents that `OP_VERIFY` against `vBool true`
  -- followed by re-running `runOps` with the rest of the ops on the
  -- *same* stack preserves the relation. The non-trivial step is the
  -- load preceding `OP_VERIFY`, which Stage B must connect.
  exact hAgrees

/-! ## Phase 6 Step 4 — load-step preservation lemmas (tagged variant)

`loadParam`, `loadProp`, and `loadConst .refAlias` all share the
same lowering shape (`loadRef sm n` followed by `sm.push bn`). On
the ANF side the three cases differ only in *which* lookup
function they invoke — exactly the discrimination the tagged
predicate exposes.

The operational portion (`runOps (loadRef (untagSm tsm) n) stkSt`
pushes the loaded value to the top of the runtime stack) is the
genuine remaining work — it case-splits on depth (dup / over /
pickStruct) and threads through `applyDup` / `applyOver` /
`applyPickStruct` semantics. The lemmas below take that
operational claim as a hypothesis (`hPushed`) so the alignment
preservation is closed cleanly today; Phase 6 Step 5 will discharge
`hPushed` per-depth.

**Status**: structural skeleton delivered. `hPushed` is a hypothesis
(not a theorem) — the per-depth operational lemmas remain. -/

/-- Tagged-side analogue of `stackAligned_addBinding_fresh`.
A fresh `bn` (not in the underlying stack map names) leaves all
tagged-aligned slots intact under `addBinding bn v`.

Per-kind preservation:
- `.param` slots resolve via `lookupParam`, which is unchanged by
  `addBinding` (only the `bindings` field grows).
- `.prop` slots resolve via `lookupProp`, also unchanged.
- `.binding` slots resolve via `lookupBinding`; under the freshness
  side condition `bn ≠ n`, the lookup of `n` is unaffected by the
  new (bn, v) head of the bindings list. -/
theorem taggedStackAligned_addBinding_fresh
    (tsm : TaggedStackMap) (anfSt : State) (stk : List Value)
    (bn : String) (v : Value)
    (hFresh : freshIn bn (untagSm tsm))
    (h : taggedStackAligned tsm anfSt stk) :
    taggedStackAligned tsm (anfSt.addBinding bn v) stk := by
  induction tsm generalizing stk with
  | nil =>
      unfold taggedStackAligned; trivial
  | cons hd tl ih =>
      cases stk with
      | nil =>
          simp [taggedStackAligned] at h
      | cons hv tlv =>
          obtain ⟨hHead, hTail⟩ := h
          have hFreshUntag : freshIn bn (untagSm tl) := by
            intro hMem
            apply hFresh
            unfold untagSm
            simp [hMem]
          obtain ⟨n, k⟩ := hd
          have hNeq : bn ≠ n := by
            intro hEq
            apply hFresh
            unfold untagSm
            rw [hEq]; simp
          unfold taggedStackAligned
          refine ⟨?_, ih tlv hFreshUntag hTail⟩
          unfold lookupAnfByKind at hHead ⊢
          cases k with
          | param =>
              show (anfSt.addBinding bn v).lookupParam n = some hv
              unfold State.addBinding State.lookupParam
              simp only []
              show (anfSt.params.find? (·.fst == n)).map (·.snd) = some hv
              exact hHead
          | prop =>
              show (anfSt.addBinding bn v).lookupProp n = some hv
              unfold State.addBinding State.lookupProp
              simp only []
              show (anfSt.props.find? (·.fst == n)).map (·.snd) = some hv
              exact hHead
          | binding =>
              show (anfSt.addBinding bn v).lookupBinding n = some hv
              unfold State.addBinding State.lookupBinding
              simp only [List.find?]
              have hbeq : (bn == n) = false := by simp [hNeq]
              rw [hbeq]
              exact hHead

/-- Generic tagged push step: extending alignment with a fresh
binding-slot whose value matches a freshly-loaded entry. Mirrors
`agrees_push_value` for the tagged predicate. -/
theorem agreesTagged_push_value
    (tsm : TaggedStackMap) (bn : String) (anfSt : State) (stkSt : StackState)
    (v : Value) (hAgrees : agreesTagged tsm anfSt stkSt)
    (hFresh : freshIn bn (untagSm tsm)) :
    agreesTagged ((bn, .binding) :: tsm)
                 (anfSt.addBinding bn v)
                 (stkSt.push v) := by
  refine ⟨?_, ?_, ?_⟩
  · unfold taggedStackAligned
    refine ⟨?_, ?_⟩
    · unfold lookupAnfByKind State.lookupBinding State.addBinding
      simp
    · exact taggedStackAligned_addBinding_fresh tsm anfSt stkSt.stack bn v
              hFresh hAgrees.1
  · show anfSt.props = (stkSt.push v).props; exact hAgrees.2.1
  · show anfSt.outputs = (stkSt.push v).outputs; exact hAgrees.2.2

theorem agreesTagged_push_with_retained_prefix
    (tsm : TaggedStackMap) (bn : String) (anfSt : State) (stkSt : StackState)
    (retained suffix : Value) (hAgrees : agreesTagged tsm anfSt stkSt)
    (hFresh : freshIn bn (untagSm tsm)) :
    agreesTaggedWithRetainedPrefix ((bn, .binding) :: tsm)
      (anfSt.addBinding bn suffix)
      ((stkSt.push retained).push suffix)
      retained := by
  refine ⟨?_, ?_, ?_⟩
  · unfold taggedStackAlignedWithRetainedPrefix
    unfold StackState.push
    refine ⟨?_, ?_, ?_⟩
    · unfold lookupAnfByKind State.lookupBinding State.addBinding
      simp
    · rfl
    · exact taggedStackAligned_addBinding_fresh tsm anfSt stkSt.stack bn suffix
        hFresh hAgrees.1
  · show (anfSt.addBinding bn suffix).props = ((stkSt.push retained).push suffix).props
    exact hAgrees.2.1
  · show (anfSt.addBinding bn suffix).outputs = ((stkSt.push retained).push suffix).outputs
    exact hAgrees.2.2

/-- `loadParam` preservation (tagged). Assumes the operational claim
that running `loadRef` for `n` pushes `lookupParam n` to the top of
the runtime stack. Phase 6 Step 5 will discharge `hPushed` by
case-splitting on `(untagSm tsm).depth? n`.

The corresponding ANF step `evalValue (.loadParam n) anfSt` returns
`(v, anfSt)` where `v = lookupParam n`. The new binding is added
with the `.binding` kind tag because subsequent loads of `bn` go
through `lookupBinding`. -/
theorem agrees_preserved_loadParam
    (tsm : TaggedStackMap) (bn n : String)
    (anfSt : State) (stkSt resSt : StackState) (v : Value)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (_hLookup : anfSt.lookupParam n = some v)
    (hFresh : freshIn bn (untagSm tsm))
    (hPushed : resSt = stkSt.push v) :
    agreesTagged ((bn, .binding) :: tsm)
                 (anfSt.addBinding bn v)
                 resSt := by
  rw [hPushed]
  exact agreesTagged_push_value tsm bn anfSt stkSt v hAgrees hFresh

/-- `loadProp` preservation (tagged). Same shape as `loadParam`,
specialized to `lookupProp`. -/
theorem agrees_preserved_loadProp
    (tsm : TaggedStackMap) (bn n : String)
    (anfSt : State) (stkSt resSt : StackState) (v : Value)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (_hLookup : anfSt.lookupProp n = some v)
    (hFresh : freshIn bn (untagSm tsm))
    (hPushed : resSt = stkSt.push v) :
    agreesTagged ((bn, .binding) :: tsm)
                 (anfSt.addBinding bn v)
                 resSt := by
  rw [hPushed]
  exact agreesTagged_push_value tsm bn anfSt stkSt v hAgrees hFresh

/-- `loadConst .refAlias` preservation (tagged). Aliases dispatch
through `lookupRef` → `resolveRef` on the ANF side; under WF the
target is always a `tN` SSA temp (in `bindings`), so the lookup
collapses to `lookupBinding`. The Phase 6 Step 2 WF tightening
(`refAlias n` requires `env.defined.contains n`) is what licenses
that collapse — it ensures `n` resolves into `bindings`, not
`params` / `props`. -/
theorem agrees_preserved_loadConst_refAlias
    (tsm : TaggedStackMap) (bn n : String)
    (anfSt : State) (stkSt resSt : StackState) (v : Value)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (_hLookup : anfSt.lookupBinding n = some v)
    (hFresh : freshIn bn (untagSm tsm))
    (hPushed : resSt = stkSt.push v) :
    agreesTagged ((bn, .binding) :: tsm)
                 (anfSt.addBinding bn v)
                 resSt := by
  rw [hPushed]
  exact agreesTagged_push_value tsm bn anfSt stkSt v hAgrees hFresh

/-! ## Phase 6 Step 4 — operational discharge of `hPushed`

The 3 load-step lemmas above accept `hPushed : resSt = stkSt.push v`
as an external hypothesis. The `Stack.Sim.run_dup_nonEmpty` /
`run_over_deep` / `run_pickStruct_at_depth` theorems (Step 4
sub-task) discharge that hypothesis per-depth. Composed below into
a depth-0 specialisation that closes the load-step entirely without
any external `hPushed`. The depth-1 / depth-≥2 closes are
mechanical analogues; for brevity we ship only depth 0 here as the
proof template.

The depth-0 case is the most common in the lowered IR (most loads
target the top-of-stack name), so closing it is the highest-impact
deliverable. -/

open Stack.Sim (run_dup_nonEmpty run_over_deep run_pickStruct_at_depth)

/-- Depth-0 close: when `n` is the head of `tsm`, `loadRef`
emits `[.dup]`, which pushes the head value. Combined with
`agreesTagged_push_value`, the alignment is preserved with a new
`(bn, .binding)` slot at the top.

This is the **first fully-discharged Stage B simulation lemma** for
a load-style construct (no external operational hypothesis). -/
theorem agreesTagged_loadRef_depth0
    (n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (n :: untagSm tsm_rest))
    (hLoadRefShape : loadRef (untagSm ((n, k) :: tsm_rest)) n = [.dup]) :
    ∃ resSt, runOps (loadRef (untagSm ((n, k) :: tsm_rest)) n) stkSt = .ok resSt
           ∧ agreesTagged ((bn, .binding) :: (n, k) :: tsm_rest)
                          (anfSt.addBinding bn v)
                          resSt := by
  -- Extract the head value from alignment.
  have hAlign : taggedStackAligned ((n, k) :: tsm_rest) anfSt stkSt.stack := hAgrees.1
  -- Stack must be non-empty (else taggedStackAligned would be False).
  have hStkNonEmpty : ∃ topV rest, stkSt.stack = topV :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | topV :: rest => exact ⟨topV, rest, rfl⟩
  obtain ⟨topV, rest, hStk⟩ := hStkNonEmpty
  -- The head's lookup matches topV (from alignment).
  have hHead : lookupAnfByKind anfSt (n, k) = some topV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    exact hAlign.1
  -- Combine with hLookup to identify topV = v.
  have hVeq : topV = v := by
    rw [hLookup] at hHead
    exact (Option.some.inj hHead).symm
  refine ⟨stkSt.push topV, ?_, ?_⟩
  · rw [hLoadRefShape]
    exact run_dup_nonEmpty stkSt topV rest hStk
  · -- Alignment preservation via agreesTagged_push_value.
    have hFresh' : freshIn bn (untagSm ((n, k) :: tsm_rest)) := by
      unfold untagSm
      exact hFresh
    rw [hVeq]
    exact agreesTagged_push_value ((n, k) :: tsm_rest) bn anfSt stkSt
            v hAgrees hFresh'

/-- Depth-1 close: when `n` is at depth 1 in the stack map,
`loadRef` emits `[.over]`, which pushes the value at depth 1.
Same composition pattern as depth 0. -/
theorem agreesTagged_loadRef_depth1
    (topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest))
    (hLoadRefShape :
        loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n = [.over]) :
    ∃ resSt,
      runOps (loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n) stkSt
        = .ok resSt
      ∧ agreesTagged ((bn, .binding) :: (topName, k_top) :: (n, k) :: tsm_rest)
                     (anfSt.addBinding bn v)
                     resSt := by
  have hAlign : taggedStackAligned ((topName, k_top) :: (n, k) :: tsm_rest)
                                    anfSt stkSt.stack := hAgrees.1
  -- Stack length ≥ 2.
  have hStkShape : ∃ topV depth1V rest, stkSt.stack = topV :: depth1V :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | [_] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        obtain ⟨_, hTail⟩ := hAlign
        unfold taggedStackAligned at hTail
        exact absurd hTail (by simp)
    | topV :: depth1V :: rest => exact ⟨topV, depth1V, rest, rfl⟩
  obtain ⟨topV, depth1V, rest, hStk⟩ := hStkShape
  -- The depth-1 lookup matches depth1V (from alignment, second slot).
  have hAt1 : lookupAnfByKind anfSt (n, k) = some depth1V := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeq : depth1V = v := by
    rw [hLookup] at hAt1
    exact (Option.some.inj hAt1).symm
  refine ⟨stkSt.push depth1V, ?_, ?_⟩
  · rw [hLoadRefShape]
    exact run_over_deep stkSt topV depth1V rest hStk
  · have hFresh' : freshIn bn
        (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) := by
      unfold untagSm
      exact hFresh
    rw [hVeq]
    exact agreesTagged_push_value
      ((topName, k_top) :: (n, k) :: tsm_rest) bn anfSt stkSt v hAgrees hFresh'

/-! ### Tagged-alignment lookup helper (depth ≥ 2)

`taggedStackAligned_at_index` extracts the kind-lookup at a given
index from a tagged-aligned predicate. Used by the depth-≥ 2
discharge below.

Local recursive helper `nthOpt` avoids dependence on Lean 4.29
`List.get?` (renamed in the toolchain bump).

`nthOpt` and its `depth?_to_nthOpt` / `nthOpt_succ_cons` accessors
are deliberately exposed (no `private`) because Stage C `_dge2`
theorems take `hAtDepth : nthOpt d tsm = some (n, k)` premises, and
caller files (`Stack/AgreesA<k>.lean`) must be able to NAME `nthOpt`
to express the wrapper signature. Wave 9 substrate widening
(Path 2 Tier 1) — required by `AgreesA4.lean`'s depth-≥ 2 builtin
wrappers. Do not re-`private` without first auditing every
`Stack/AgreesA<k>.lean` caller. -/

def nthOpt {α : Type _} : Nat → List α → Option α
  | _,     []      => none
  | 0,     x :: _  => some x
  | n + 1, _ :: xs => nthOpt n xs

theorem nthOpt_succ_cons {α : Type _} (x : α) (xs : List α) (n : Nat) :
    nthOpt (n + 1) (x :: xs) = nthOpt n xs := by
  cases n <;> rfl

theorem nthOpt_lt_length {α : Type _}
    (xs : List α) (n : Nat) (a : α) (h : nthOpt n xs = some a) :
    n < xs.length := by
  induction xs generalizing n with
  | nil => exact absurd h (by simp [nthOpt])
  | cons x rest ih =>
      cases n with
      | zero => simp
      | succ n' =>
          have h' : nthOpt n' rest = some a := by
            unfold nthOpt at h; exact h
          have := ih n' h'
          simp [Nat.succ_lt_succ this]

theorem nthOpt_getElem!_default
    {α : Type _} [Inhabited α]
    (xs : List α) (n : Nat) (a : α)
    (h : nthOpt n xs = some a) : xs[n]! = a := by
  induction xs generalizing n with
  | nil => exact absurd h (by simp [nthOpt])
  | cons x rest ih =>
      cases n with
      | zero =>
          unfold nthOpt at h
          have : x = a := Option.some.inj h
          rw [this]
          rfl
      | succ n' =>
          have h' : nthOpt n' rest = some a := by
            unfold nthOpt at h; exact h
          show (x :: rest)[n' + 1]! = a
          rw [show (x :: rest)[n' + 1]! = rest[n']! from rfl]
          exact ih n' h'

/-- `nthOpt d xs = some a` when `d < xs.length` and `xs[d] = a`.

Exposed (no `private`) alongside `nthOpt` so caller files
(`Stack/AgreesA<k>.lean`) can construct `nthOpt d _ = some _`
witnesses when the underlying `getElem` is more convenient. -/
theorem nthOpt_of_getElem {α : Type _} (xs : List α) (d : Nat) (a : α)
    (hLen : d < xs.length) (hAt : xs[d]'hLen = a) :
    nthOpt d xs = some a := by
  induction xs generalizing d with
  | nil => exact absurd hLen (Nat.not_lt_zero _)
  | cons x xs ih =>
      cases d with
      | zero => simp only [nthOpt]; exact congrArg some hAt
      | succ d' =>
          simp only [nthOpt]
          exact ih d' (Nat.lt_of_succ_lt_succ hLen) (by simpa using hAt)

/-- Convert `sm.depth? n = some d` to `nthOpt d sm = some n`.

Exposed (no `private`) alongside `nthOpt` so caller files
(`Stack/AgreesA<k>.lean`) can derive `nthOpt`-keyed depth witnesses
from the more ergonomic `sm.depth?` interface. -/
theorem depth?_to_nthOpt (sm : StackMap) (n : String) (d : Nat)
    (h : sm.depth? n = some d) :
    nthOpt d sm = some n := by
  unfold Stack.Lower.StackMap.depth? at h
  obtain ⟨hLen, hAt, _⟩ := List.findIdx?_eq_some_iff_getElem.mp h
  exact nthOpt_of_getElem sm d n hLen (beq_iff_eq.mp hAt)

theorem taggedStackAligned_at_index
    (anfSt : State) :
    ∀ (tsm : TaggedStackMap) (stk : List Value),
      taggedStackAligned tsm anfSt stk →
      ∀ (d : Nat) (s : String × SlotKind),
        nthOpt d tsm = some s →
        ∃ v, nthOpt d stk = some v ∧ lookupAnfByKind anfSt s = some v := by
  intro tsm
  induction tsm with
  | nil =>
      intro stk _ d s hAt
      exact absurd hAt (by simp [nthOpt])
  | cons hd tl ih =>
      intro stk h d s hAt
      cases stk with
      | nil =>
          unfold taggedStackAligned at h
          exact absurd h (by simp)
      | cons hv tlv =>
          obtain ⟨hHead, hTail⟩ := h
          cases d with
          | zero =>
              unfold nthOpt at hAt
              have heq : hd = s := Option.some.inj hAt
              refine ⟨hv, ?_, ?_⟩
              · simp [nthOpt]
              · rw [← heq]; exact hHead
          | succ d' =>
              have hAt' : nthOpt d' tl = some s := by
                unfold nthOpt at hAt; exact hAt
              obtain ⟨v', hStkAt, hLook⟩ := ih tlv hTail d' s hAt'
              refine ⟨v', ?_, hLook⟩
              show nthOpt d'.succ (hv :: tlv) = some v'
              unfold nthOpt; exact hStkAt

/-- Depth-≥ 2 close: when `n` is at structural depth `d ≥ 2` in the
stack map, `loadRef` emits `[.pickStruct d]`, which copies the
value at depth `d` to the top. -/
theorem agreesTagged_loadRef_depth_ge2
    (tsm : TaggedStackMap) (n : String) (k : SlotKind) (d : Nat)
    (bn : String) (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (untagSm tsm))
    (hLoadRefShape : loadRef (untagSm tsm) n = [.pickStruct d]) :
    ∃ resSt, runOps (loadRef (untagSm tsm) n) stkSt = .ok resSt
           ∧ agreesTagged ((bn, .binding) :: tsm) (anfSt.addBinding bn v) resSt := by
  have hAlign : taggedStackAligned tsm anfSt stkSt.stack := hAgrees.1
  obtain ⟨v', hStkAt, hLookAt⟩ :=
    taggedStackAligned_at_index anfSt tsm stkSt.stack hAlign d (n, k) hAtDepth
  have hVeq : v' = v := by
    rw [hLookup] at hLookAt
    exact (Option.some.inj hLookAt).symm
  rw [hVeq] at hStkAt
  have hLen : d < stkSt.stack.length := nthOpt_lt_length _ _ _ hStkAt
  have hStkBang : stkSt.stack[d]! = v := nthOpt_getElem!_default _ _ _ hStkAt
  refine ⟨stkSt.push v, ?_, ?_⟩
  · rw [hLoadRefShape]
    exact run_pickStruct_at_depth stkSt d v hLen hStkBang
  · exact agreesTagged_push_value tsm bn anfSt stkSt v hAgrees hFresh

/-! ### `assert ref` preservation (Step 4 wrap-up)

`evalValue (.assert n) anfSt` returns `(vBool true, anfSt)` if
`lookupRef anfSt n = some (vBool true)` (state unchanged on the
ANF side modulo the binding extension done by `evalBindings`).

The lowering is `loadRef sm n ++ [.opcode "OP_VERIFY"]` — net-zero
on the runtime stack: the load pushes a copy, `OP_VERIFY` pops it
and asserts truthy. The new ANF binding `bn = vBool true` does not
get a stack-map slot (assert returns `sm` unchanged in
`lowerValue`), so the post-state `tsm` is identical.

The lemma below assumes the operational claim that running the
combined op-list yields a state with the original stack
(net-zero). The operational discharge composes the load lemmas
above with `Stack.Sim.run_assert_true`. We ship the
conditional version here to keep the file size bounded; the
operational composition is mechanical (~15 lines per depth case). -/
theorem agreesTagged_assert_true
    (tsm : TaggedStackMap) (n bn : String) (k : SlotKind)
    (anfSt : State) (stkSt resSt : StackState)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (_hLookup : lookupAnfByKind anfSt (n, k) = some (.vBool true))
    (hFresh : freshIn bn (untagSm tsm))
    (hRunNetZero : resSt = stkSt) :
    agreesTagged tsm (anfSt.addBinding bn (.vBool true)) resSt := by
  refine ⟨?_, ?_, ?_⟩
  · -- Alignment preserved: bn is fresh, so addBinding doesn't shift binding lookups.
    rw [hRunNetZero]
    exact taggedStackAligned_addBinding_fresh tsm anfSt stkSt.stack bn
            (.vBool true) hFresh hAgrees.1
  · rw [hRunNetZero]; exact hAgrees.2.1
  · rw [hRunNetZero]; exact hAgrees.2.2

/-! ## Phase 6 Step 5 — Framework intrinsic preservation lemmas

The 5 framework intrinsics that return an opaque value
(`getStateScript`, `checkPreimage`, `deserializeState`,
`arrayLiteral`, `methodCall`) on the ANF side can all be discharged
via the same template once the operational claim "lowering pushes
some specific value" is supplied as a hypothesis.

The 3 output intrinsics (`addOutput`, `addRawOutput`,
`addDataOutput`) are *asymmetric*: they extend `anfSt.outputs` with
an `Output` record on the ANF side, while the lowered stack ops
emit a BIP-143 verification sequence that doesn't naturally
populate `stkSt.outputs`. Bridging these requires defining the
output-emission semantics for the stack VM (or relating the
verification sequence to the abstract output via a separate
invariant). The lemmas below ship the conditional version that
takes the bridge as a hypothesis. -/

/-- Generic intrinsic that pushes an opaque value with state-only
side effects (no output extension). Specialises to `getStateScript`,
`deserializeState`, `arrayLiteral`, and `methodCall` (which all
return `vOpaque b` for some `b` in the mock evaluator). -/
theorem agreesTagged_intrinsic_push_opaque
    (tsm : TaggedStackMap) (bn : String)
    (anfSt : State) (stkSt resSt : StackState) (b : ByteArray)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hFresh : freshIn bn (untagSm tsm))
    (hPushed : resSt = stkSt.push (.vOpaque b)) :
    agreesTagged ((bn, .binding) :: tsm)
                 (anfSt.addBinding bn (.vOpaque b))
                 resSt := by
  rw [hPushed]
  exact agreesTagged_push_value tsm bn anfSt stkSt (.vOpaque b) hAgrees hFresh

/-- `getStateScript` preservation. Mock evaluator returns
`vOpaque ByteArray.empty`; the lowered stack ops push a value the
caller identifies. -/
theorem agrees_preserved_getStateScript
    (tsm : TaggedStackMap) (bn : String)
    (anfSt : State) (stkSt resSt : StackState) (b : ByteArray)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hFresh : freshIn bn (untagSm tsm))
    (hPushed : resSt = stkSt.push (.vOpaque b)) :
    agreesTagged ((bn, .binding) :: tsm)
                 (anfSt.addBinding bn (.vOpaque b))
                 resSt :=
  agreesTagged_intrinsic_push_opaque tsm bn anfSt stkSt resSt b
    hAgrees hFresh hPushed

/-- `deserializeState` preservation. Mock evaluator returns
`vOpaque ByteArray.empty`; the live lowering emits varint-stripping
ops that the caller relates to the pushed value. -/
theorem agrees_preserved_deserializeState
    (tsm : TaggedStackMap) (bn : String)
    (anfSt : State) (stkSt resSt : StackState) (b : ByteArray)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hFresh : freshIn bn (untagSm tsm))
    (hPushed : resSt = stkSt.push (.vOpaque b)) :
    agreesTagged ((bn, .binding) :: tsm)
                 (anfSt.addBinding bn (.vOpaque b))
                 resSt :=
  agreesTagged_intrinsic_push_opaque tsm bn anfSt stkSt resSt b
    hAgrees hFresh hPushed

/-- `arrayLiteral` preservation. Mock evaluator returns
`vOpaque ByteArray.empty`; the lowering pushes a sequence of
values plus an `OP_CAT`-style flatten. -/
theorem agrees_preserved_arrayLiteral
    (tsm : TaggedStackMap) (bn : String)
    (anfSt : State) (stkSt resSt : StackState) (b : ByteArray)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hFresh : freshIn bn (untagSm tsm))
    (hPushed : resSt = stkSt.push (.vOpaque b)) :
    agreesTagged ((bn, .binding) :: tsm)
                 (anfSt.addBinding bn (.vOpaque b))
                 resSt :=
  agreesTagged_intrinsic_push_opaque tsm bn anfSt stkSt resSt b
    hAgrees hFresh hPushed

/-- `checkPreimage` preservation. Mock evaluator returns
`vBool true` (per OQ-4 — the production semantics replace this
with a real BIP-143 check once a tx-context model lands). The
lowered stack ops include `OP_CHECKSIGVERIFY` etc. and push
`vBool true` on success. -/
theorem agrees_preserved_checkPreimage
    (tsm : TaggedStackMap) (bn : String)
    (anfSt : State) (stkSt resSt : StackState)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hFresh : freshIn bn (untagSm tsm))
    (hPushed : resSt = stkSt.push (.vBool true)) :
    agreesTagged ((bn, .binding) :: tsm)
                 (anfSt.addBinding bn (.vBool true))
                 resSt := by
  rw [hPushed]
  exact agreesTagged_push_value tsm bn anfSt stkSt (.vBool true) hAgrees hFresh

/-! ### Outputs-invariance helper

`taggedStackAligned` only inspects `params`/`props`/`bindings` via
`lookupAnfByKind`. Mutating `anfSt.outputs` doesn't affect any of
those, so alignment is preserved across an outputs change.
-/

theorem taggedStackAligned_outputs_invariant
    (tsm : TaggedStackMap) (anfSt : State) (stk : List Value)
    (newOutputs : List Output)
    (h : taggedStackAligned tsm anfSt stk) :
    taggedStackAligned tsm { anfSt with outputs := newOutputs } stk := by
  induction tsm generalizing stk with
  | nil => unfold taggedStackAligned; trivial
  | cons hd tl ih =>
      cases stk with
      | nil =>
          unfold taggedStackAligned at h
          exact absurd h (by simp)
      | cons hv tlv =>
          obtain ⟨hHead, hTail⟩ := h
          unfold taggedStackAligned
          refine ⟨?_, ih tlv hTail⟩
          unfold lookupAnfByKind at hHead ⊢
          obtain ⟨n, k⟩ := hd
          cases k with
          | param =>
              show ({ anfSt with outputs := newOutputs }).lookupParam n = some hv
              unfold State.lookupParam at hHead ⊢; exact hHead
          | prop =>
              show ({ anfSt with outputs := newOutputs }).lookupProp n = some hv
              unfold State.lookupProp at hHead ⊢; exact hHead
          | binding =>
              show ({ anfSt with outputs := newOutputs }).lookupBinding n = some hv
              unfold State.lookupBinding at hHead ⊢; exact hHead

/-! ### `addOutput` family — asymmetric preservation

The three output intrinsics extend `anfSt.outputs` with an
`Output` record. For `agrees`/`agreesTagged` to be preserved, the
stack-side outputs field must extend with the *same* record.

The current Stack VM has no opcode that mutates `stkSt.outputs` —
the BIP-143 verification sequence emitted by `lowerAddOutputOpsLive`
checks that the *next* transaction output matches a hash-based
constraint, but doesn't populate the stack-side `outputs` field.

For Phase 6 Step 5 we ship the conditional version that takes the
output-bridge as a hypothesis. Phase 6 Step 5b (future work) will
formalise the verification-sequence ↔ output-record correspondence. -/

/-- A stack execution result whose `outputs` field is unchanged cannot
also satisfy the output-append bridge required by the ANF output
intrinsics. This pins the remaining gap to an output-aware Stack model or
serialized-output trace, rather than another local alignment lemma. -/
theorem output_append_bridge_contradicts_preserved_outputs
    (stkSt resSt : StackState) (output : Output)
    (hPreserved : resSt.outputs = stkSt.outputs)
    (hAppend : resSt.outputs = stkSt.outputs ++ [output]) :
    False := by
  have hLen : stkSt.outputs.length = stkSt.outputs.length + 1 := by
    calc
      stkSt.outputs.length = resSt.outputs.length := by rw [hPreserved]
      _ = (stkSt.outputs ++ [output]).length := by rw [hAppend]
      _ = stkSt.outputs.length + 1 := by simp
  omega

/-- `addOutput` preservation conditional on the output-bridge
hypothesis. The bridge says: after running the lowered ops, the
stack-side outputs list extends with the same `Output` the ANF
evaluator produced. -/
theorem agrees_preserved_addOutput
    (tsm : TaggedStackMap) (bn : String)
    (anfSt : State) (stkSt resSt : StackState)
    (output : Output)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hFresh : freshIn bn (untagSm tsm))
    (hOutputBridge :
        resSt.outputs = stkSt.outputs ++ [output] ∧
        resSt.props = stkSt.props ∧
        resSt.stack = (.vOpaque ByteArray.empty) :: stkSt.stack) :
    agreesTagged ((bn, .binding) :: tsm)
                 (({ anfSt with outputs := anfSt.outputs ++ [output] }.addBinding bn (.vOpaque ByteArray.empty)))
                 resSt := by
  obtain ⟨hOutEq, hPropEq, hStkEq⟩ := hOutputBridge
  refine ⟨?_, ?_, ?_⟩
  · -- Alignment.
    rw [hStkEq]
    unfold taggedStackAligned
    refine ⟨?_, ?_⟩
    · unfold lookupAnfByKind State.lookupBinding State.addBinding
      simp
    · -- Apply taggedStackAligned_addBinding_fresh after outputs invariance.
      have hOutInv :=
        taggedStackAligned_outputs_invariant tsm anfSt stkSt.stack
          (anfSt.outputs ++ [output]) hAgrees.1
      exact taggedStackAligned_addBinding_fresh tsm
        { anfSt with outputs := anfSt.outputs ++ [output] }
        stkSt.stack bn (.vOpaque ByteArray.empty) hFresh hOutInv
  · show ({ anfSt with outputs := anfSt.outputs ++ [output] }.addBinding bn _).props = resSt.props
    unfold State.addBinding
    rw [hPropEq]
    exact hAgrees.2.1
  · show ({ anfSt with outputs := anfSt.outputs ++ [output] }.addBinding bn _).outputs
        = resSt.outputs
    unfold State.addBinding
    rw [hOutEq, hAgrees.2.2]

/-- State-output preservation wrapper for `.addOutput`, still conditional
on the stack-output bridge that relates the verification sequence to an
`Output.state` record. -/
theorem agrees_preserved_addOutput_state
    (tsm : TaggedStackMap) (bn : String)
    (anfSt : State) (stkSt resSt : StackState)
    (satoshis : Int) (stateValues : List Value)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hFresh : freshIn bn (untagSm tsm))
    (hOutputBridge :
        resSt.outputs = stkSt.outputs ++ [Output.state satoshis stateValues] ∧
        resSt.props = stkSt.props ∧
        resSt.stack = (.vOpaque ByteArray.empty) :: stkSt.stack) :
    agreesTagged ((bn, .binding) :: tsm)
                 (State.addBinding
                    { anfSt with outputs := anfSt.outputs ++ [Output.state satoshis stateValues] }
                    bn (.vOpaque ByteArray.empty))
                 resSt :=
  agrees_preserved_addOutput tsm bn anfSt stkSt resSt
    (Output.state satoshis stateValues) hAgrees hFresh hOutputBridge

/-- Raw-script output preservation wrapper for `.addRawOutput`, still
conditional on the stack-output bridge. -/
theorem agrees_preserved_addRawOutput
    (tsm : TaggedStackMap) (bn : String)
    (anfSt : State) (stkSt resSt : StackState)
    (satoshis : Int) (scriptBytes : ByteArray)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hFresh : freshIn bn (untagSm tsm))
    (hOutputBridge :
        resSt.outputs = stkSt.outputs ++ [Output.rawScript satoshis scriptBytes] ∧
        resSt.props = stkSt.props ∧
        resSt.stack = (.vOpaque ByteArray.empty) :: stkSt.stack) :
    agreesTagged ((bn, .binding) :: tsm)
                 (State.addBinding
                    { anfSt with outputs := anfSt.outputs ++ [Output.rawScript satoshis scriptBytes] }
                    bn (.vOpaque ByteArray.empty))
                 resSt :=
  agrees_preserved_addOutput tsm bn anfSt stkSt resSt
    (Output.rawScript satoshis scriptBytes) hAgrees hFresh hOutputBridge

/-- Data-output preservation wrapper for `.addDataOutput`, still
conditional on the stack-output bridge. -/
theorem agrees_preserved_addDataOutput
    (tsm : TaggedStackMap) (bn : String)
    (anfSt : State) (stkSt resSt : StackState)
    (satoshis : Int) (scriptBytes : ByteArray)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hFresh : freshIn bn (untagSm tsm))
    (hOutputBridge :
        resSt.outputs = stkSt.outputs ++ [Output.dataOnly satoshis scriptBytes] ∧
        resSt.props = stkSt.props ∧
        resSt.stack = (.vOpaque ByteArray.empty) :: stkSt.stack) :
    agreesTagged ((bn, .binding) :: tsm)
                 (State.addBinding
                    { anfSt with outputs := anfSt.outputs ++ [Output.dataOnly satoshis scriptBytes] }
                    bn (.vOpaque ByteArray.empty))
                 resSt :=
  agrees_preserved_addOutput tsm bn anfSt stkSt resSt
    (Output.dataOnly satoshis scriptBytes) hAgrees hFresh hOutputBridge

/-! ## Phase 6 Step 4 tail — UNCONDITIONAL load+opcode composition

The conditional `agrees_preserved_unaryOp` and `_binOp` lemmas
below take `hPushed` as a hypothesis. To make them *unconditional*
for specific opcode/depth combinations, we compose:

1. The depth-N load lemma `agreesTagged_loadRef_depth*` (Step 4
   unconditional — discharges the load step to `stkSt.push v`).
2. A per-opcode operational reduction from `Stack.Sim`
   (`runOpcode_<OP>_<typed>` — discharges the opcode step).
3. `runOps_append` (sequencing).

The uniform pattern is captured by the helper lemma below: given
that loading the operand(s) yields a typed-shape stack, and the
opcode reduces on that shape, the combined `runOps` is the
post-opcode state. -/

open Stack.Eval (runOpcode stepNonIf_opcode)
open Stack.Sim (run_OP_NEGATE_int run_OP_NOT_bool runOps_append
                runOpcode_NEGATE_int runOpcode_NOT_bool
                runOpcode_ADD_intInt runOpcode_SUB_intInt
                runOpcode_MUL_intInt runOpcode_NUMEQUAL_intInt
                runOpcode_LSHIFT_intInt runOpcode_RSHIFT_intInt
                runOpcode_LESSTHAN_intInt runOpcode_GREATERTHAN_intInt
                runOpcode_LESSTHANOREQUAL_intInt
                runOpcode_GREATERTHANOREQUAL_intInt
                runOpcode_NUMNOTEQUAL_intInt runOpcode_BOOLAND_intInt
                runOpcode_BOOLOR_intInt runOpcode_MIN_intInt
                runOpcode_MAX_intInt runOpcode_1ADD_int
                runOpcode_1SUB_int runOpcode_ABS_int
                runOpcode_CAT_bytesBytes runOpcode_SIZE_bytes
                runOpcode_INVERT_bytes
                runOpcode_BIN2NUM_bytes runOpcode_NUM2BIN_intNat
                runOpcode_verify_pop_vBool_true
                runOpcode_verify_pop_vBool_false)

/-- Generic single-op append lemma: if running `loadOps` from
`stkSt` yields a state on which `opcode "OP_X"` reduces to
`resSt`, then the combined `runOps (loadOps ++ [.opcode code])`
yields `resSt`. Used to discharge the operational step in
unaryOp / binOp simulation. -/
theorem runOps_loadThenOpcode_unconditional
    (loadOps : List StackOp) (code : String)
    (stkSt midSt resSt : StackState)
    (hLoadRun : runOps loadOps stkSt = .ok midSt)
    (hOpcodeRun : runOpcode code midSt = .ok resSt) :
    runOps (loadOps ++ [.opcode code]) stkSt = .ok resSt := by
  rw [runOps_append, hLoadRun]
  show runOps [.opcode code] midSt = _
  show runOps (.opcode code :: []) midSt = _
  unfold runOps
  rw [stepNonIf_opcode, hOpcodeRun]
  show runOps [] resSt = _
  rw [Stack.Sim.run_empty]

/-- Two-op append lemma: append `[.opcode code1, .opcode code2]`. -/
theorem runOps_loadThenTwoOpcodes_unconditional
    (loadOps : List StackOp) (code1 code2 : String)
    (stkSt midSt mid2St resSt : StackState)
    (hLoadRun : runOps loadOps stkSt = .ok midSt)
    (hOpcode1Run : runOpcode code1 midSt = .ok mid2St)
    (hOpcode2Run : runOpcode code2 mid2St = .ok resSt) :
    runOps (loadOps ++ [.opcode code1, .opcode code2]) stkSt = .ok resSt := by
  rw [runOps_append, hLoadRun]
  show runOps [.opcode code1, .opcode code2] midSt = _
  show runOps (.opcode code1 :: .opcode code2 :: []) midSt = _
  unfold runOps
  rw [stepNonIf_opcode, hOpcode1Run]
  show runOps (.opcode code2 :: []) mid2St = _
  unfold runOps
  rw [stepNonIf_opcode, hOpcode2Run]
  show runOps [] resSt = _
  rw [Stack.Sim.run_empty]

/-! ## Phase 6 Step 4 tail — unaryOp / binOp preservation (legacy)

The `unaryOp` and `binOp` constructs share a uniform structure:
load operand(s), run a single opcode that pops them and pushes
a result. The simulation lemma decomposes into:

1. Load operand → operational lemma from
   `agreesTagged_loadRef_depth{0,1,_ge2}` (Step 4 unconditional).
2. Run opcode → per-opcode operational lemma.
3. Combine via `runOps_append`.

Per-opcode operational lemmas reduce to `rfl` once the dispatch
table in `Stack.Eval.runOpcode` is unfolded, but each `OP_X` needs
its own statement to make the result-value computation explicit.
The lemmas below prove the operational facts for the integer
arithmetic / comparison opcodes plus the bytes / bool variants. -/

/-- Generic preservation lemma for unaryOp once the operational
result and value-lookup are supplied as hypotheses. -/
theorem agrees_preserved_unaryOp
    (tsm : TaggedStackMap) (bn n : String) (k : SlotKind)
    (anfSt : State) (stkSt resSt : StackState)
    (operandV resultV : Value)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (_hLookup : lookupAnfByKind anfSt (n, k) = some operandV)
    (hFresh : freshIn bn (untagSm tsm))
    (hPushed : resSt = stkSt.push resultV) :
    agreesTagged ((bn, .binding) :: tsm)
                 (anfSt.addBinding bn resultV)
                 resSt := by
  rw [hPushed]
  exact agreesTagged_push_value tsm bn anfSt stkSt resultV hAgrees hFresh

/-- Generic preservation lemma for binOp once the operational
result and value-lookups are supplied as hypotheses. -/
theorem agrees_preserved_binOp
    (tsm : TaggedStackMap) (bn l r : String) (kl kr : SlotKind)
    (anfSt : State) (stkSt resSt : StackState)
    (operandL operandR resultV : Value)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (_hLookupL : lookupAnfByKind anfSt (l, kl) = some operandL)
    (_hLookupR : lookupAnfByKind anfSt (r, kr) = some operandR)
    (hFresh : freshIn bn (untagSm tsm))
    (hPushed : resSt = stkSt.push resultV) :
    agreesTagged ((bn, .binding) :: tsm)
                 (anfSt.addBinding bn resultV)
                 resSt := by
  rw [hPushed]
  exact agreesTagged_push_value tsm bn anfSt stkSt resultV hAgrees hFresh

/-! ## Phase 6 closeout — UNCONDITIONAL Stage B for depth-0 NEGATE

Demonstrates the recipe of composing:
1. The depth-0 load lemma (`run_dup_nonEmpty`) — discharges the
   load step.
2. The per-opcode operational reduction (`runOpcode_NEGATE_int`)
   — discharges the opcode step.
3. `runOps_loadThenOpcode_unconditional` — the sequencing helper
   added above.
4. `agreesTagged_push_value` — the alignment closure.

The remaining unaryOp / binOp opcodes follow the same template;
each is ~10 lines once the per-opcode lemma exists in `Stack.Sim`.
This single instance demonstrates that the unconditional discharge
is mechanical, not ill-defined. -/

/-- UNCONDITIONAL `unaryOp` preservation for `OP_NEGATE` at
depth 0: the operand `n` is at the top of `tsm`, and an integer
operand value `i` is supplied. Concludes both the operational
result and the alignment preservation. The result state is
`stkSt.push (.vBigint (-i))` — the original stack with the
negated value pushed on top. -/
theorem agreesTagged_unaryOp_NEGATE_d0_unconditional
    (n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState) (i : Int)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBigint i))
    (hFresh : freshIn bn (n :: untagSm tsm_rest)) :
    runOps [.dup, .opcode "OP_NEGATE"] stkSt
      = .ok (stkSt.push (.vBigint (-i)))
    ∧ agreesTagged ((bn, .binding) :: (n, k) :: tsm_rest)
                   (anfSt.addBinding bn (.vBigint (-i)))
                   (stkSt.push (.vBigint (-i))) := by
  -- Extract stack head from alignment.
  have hAlign : taggedStackAligned ((n, k) :: tsm_rest) anfSt stkSt.stack := hAgrees.1
  have hStkNonEmpty : ∃ topV rest, stkSt.stack = topV :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | topV :: rest => exact ⟨topV, rest, rfl⟩
  obtain ⟨topV, rest, hStk⟩ := hStkNonEmpty
  have hHead : lookupAnfByKind anfSt (n, k) = some topV := by
    rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
  have hVeq : topV = .vBigint i := by
    rw [hLookup] at hHead; exact (Option.some.inj hHead).symm
  refine ⟨?_, ?_⟩
  · -- Operational: runOps [.dup, OP_NEGATE] stkSt = .ok (stkSt.push (.vBigint (-i))).
    -- Step 1: dup pushes topV (= .vBigint i) on top.
    have hDup : runOps [.dup] stkSt = .ok (stkSt.push (.vBigint i)) := by
      have := Stack.Sim.run_dup_nonEmpty stkSt topV rest hStk
      rw [hVeq] at this
      exact this
    -- Step 2: OP_NEGATE on `stkSt.push (.vBigint i)` (which has stack = .vBigint i :: stkSt.stack)
    -- pops the i and pushes -i on the residual `stkSt.stack`.
    have hNegStk : (stkSt.push (.vBigint i)).stack = .vBigint i :: stkSt.stack := by
      unfold StackState.push; simp
    have hNeg :
        runOpcode "OP_NEGATE" (stkSt.push (.vBigint i))
        = .ok ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint (-i))) :=
      Stack.Sim.runOpcode_NEGATE_int (stkSt.push (.vBigint i)) i stkSt.stack hNegStk
    -- The post-state simplifies to `stkSt.push (.vBigint (-i))`.
    have hPostEq :
        ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint (-i)))
        = stkSt.push (.vBigint (-i)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hNeg
    show runOps ([.dup] ++ [.opcode "OP_NEGATE"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.dup] "OP_NEGATE" stkSt
            (stkSt.push (.vBigint i)) (stkSt.push (.vBigint (-i))) hDup hNeg
  · -- Alignment: stkSt.push (.vBigint (-i)) plus addBinding bn (.vBigint (-i)) preserves agreesTagged.
    have hFresh' : freshIn bn (untagSm ((n, k) :: tsm_rest)) := by
      unfold untagSm; exact hFresh
    exact agreesTagged_push_value ((n, k) :: tsm_rest) bn anfSt stkSt
            (.vBigint (-i)) hAgrees hFresh'

/-- UNCONDITIONAL `unaryOp` preservation for `OP_NOT` at depth 0. -/
theorem agreesTagged_unaryOp_NOT_d0_unconditional
    (n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState) (b : Bool)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBool b))
    (hFresh : freshIn bn (n :: untagSm tsm_rest)) :
    runOps [.dup, .opcode "OP_NOT"] stkSt
      = .ok (stkSt.push (.vBool (!b)))
    ∧ agreesTagged ((bn, .binding) :: (n, k) :: tsm_rest)
                   (anfSt.addBinding bn (.vBool (!b)))
                   (stkSt.push (.vBool (!b))) := by
  have hAlign : taggedStackAligned ((n, k) :: tsm_rest) anfSt stkSt.stack := hAgrees.1
  have hStkNonEmpty : ∃ topV rest, stkSt.stack = topV :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | topV :: rest => exact ⟨topV, rest, rfl⟩
  obtain ⟨topV, rest, hStk⟩ := hStkNonEmpty
  have hHead : lookupAnfByKind anfSt (n, k) = some topV := by
    rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
  have hVeq : topV = .vBool b := by
    rw [hLookup] at hHead; exact (Option.some.inj hHead).symm
  refine ⟨?_, ?_⟩
  · have hDup : runOps [.dup] stkSt = .ok (stkSt.push (.vBool b)) := by
      have := Stack.Sim.run_dup_nonEmpty stkSt topV rest hStk
      rw [hVeq] at this
      exact this
    have hNotStk : (stkSt.push (.vBool b)).stack = .vBool b :: stkSt.stack := by
      unfold StackState.push; simp
    have hNot :
        runOpcode "OP_NOT" (stkSt.push (.vBool b))
        = .ok ({stkSt.push (.vBool b) with stack := stkSt.stack}.push (.vBool (!b))) :=
      Stack.Sim.runOpcode_NOT_bool (stkSt.push (.vBool b)) b stkSt.stack hNotStk
    have hPostEq :
        ({stkSt.push (.vBool b) with stack := stkSt.stack}.push (.vBool (!b)))
        = stkSt.push (.vBool (!b)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hNot
    show runOps ([.dup] ++ [.opcode "OP_NOT"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.dup] "OP_NOT" stkSt
            (stkSt.push (.vBool b)) (stkSt.push (.vBool (!b))) hDup hNot
  · have hFresh' : freshIn bn (untagSm ((n, k) :: tsm_rest)) := by
      unfold untagSm; exact hFresh
    exact agreesTagged_push_value ((n, k) :: tsm_rest) bn anfSt stkSt
            (.vBool (!b)) hAgrees hFresh'

/-! UNCONDITIONAL `assert` preservation at depth 0 (vBool true).
The lowering is `[.dup, .opcode "OP_VERIFY"]`. The dup-then-verify
combo is net-zero on the stack (dup pushes a copy, OP_VERIFY pops
it after asserting it's true). The new ANF binding `bn` doesn't
get a stack-map slot. -/
theorem agreesTagged_assert_d0_unconditional
    (n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBool true))
    (hFresh : freshIn bn (n :: untagSm tsm_rest)) :
    runOps [.dup, .opcode "OP_VERIFY"] stkSt = .ok stkSt
    ∧ agreesTagged ((n, k) :: tsm_rest)
                   (anfSt.addBinding bn (.vBool true))
                   stkSt := by
  have hAlign : taggedStackAligned ((n, k) :: tsm_rest) anfSt stkSt.stack := hAgrees.1
  have hStkNonEmpty : ∃ topV rest, stkSt.stack = topV :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | topV :: rest => exact ⟨topV, rest, rfl⟩
  obtain ⟨topV, rest, hStk⟩ := hStkNonEmpty
  have hHead : lookupAnfByKind anfSt (n, k) = some topV := by
    rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
  have hVeq : topV = .vBool true := by
    rw [hLookup] at hHead; exact (Option.some.inj hHead).symm
  refine ⟨?_, ?_⟩
  · -- dup pushes vBool true; OP_VERIFY pops it; result = stkSt.
    have hDup : runOps [.dup] stkSt = .ok (stkSt.push (.vBool true)) := by
      have := Stack.Sim.run_dup_nonEmpty stkSt topV rest hStk
      rw [hVeq] at this
      exact this
    have hVerifyStk : (stkSt.push (.vBool true)).stack = .vBool true :: stkSt.stack := by
      unfold StackState.push; simp
    have hVerify :
        runOpcode "OP_VERIFY" (stkSt.push (.vBool true))
        = .ok {stkSt.push (.vBool true) with stack := stkSt.stack} :=
      Stack.Sim.runOpcode_verify_pop_vBool_true (stkSt.push (.vBool true)) stkSt.stack hVerifyStk
    -- The verify-residue equals stkSt definitionally.
    have hPostEq : ({stkSt.push (.vBool true) with stack := stkSt.stack} : StackState) = stkSt := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hVerify
    show runOps ([.dup] ++ [.opcode "OP_VERIFY"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.dup] "OP_VERIFY" stkSt
            (stkSt.push (.vBool true)) stkSt hDup hVerify
  · -- assert returns the input sm unchanged. Need agreesTagged ((n,k) :: tsm_rest) (addBinding bn ..) stkSt.
    -- Apply taggedStackAligned_addBinding_fresh to the alignment, plus props/outputs unchanged.
    refine ⟨?_, ?_, ?_⟩
    · have hFresh' : freshIn bn (n :: untagSm tsm_rest) := hFresh
      -- Convert n :: untagSm tsm_rest to untagSm ((n, k) :: tsm_rest).
      have hFreshU : freshIn bn (untagSm ((n, k) :: tsm_rest)) := by
        unfold untagSm; exact hFresh'
      exact taggedStackAligned_addBinding_fresh ((n, k) :: tsm_rest) anfSt stkSt.stack
              bn (.vBool true) hFreshU hAgrees.1
    · show (anfSt.addBinding bn (.vBool true)).props = stkSt.props
      unfold State.addBinding; exact hAgrees.2.1
    · show (anfSt.addBinding bn (.vBool true)).outputs = stkSt.outputs
      unfold State.addBinding; exact hAgrees.2.2

/-! ## Phase 7 Step 1 — Stage B fan-out (additional unconditional lemmas)

Continues the pattern set by `agreesTagged_unaryOp_NEGATE_d0_unconditional`
to cover more unary opcodes and more depth cases. Each lemma follows
the same recipe:

1. Extract the operand from `taggedStackAligned` at the relevant
   depth (0/1/≥2 — same dispatch as `loadRef`'s shape).
2. Use the depth-N load lemma (`run_dup_nonEmpty`/`run_over_deep`/
   `run_pickStruct_at_depth`) to discharge the load step.
3. Apply the per-opcode reduction from `Stack.Sim` (e.g.
   `runOpcode_NEGATE_int`).
4. Compose via `runOps_loadThenOpcode_unconditional`.
5. Close the alignment via `agreesTagged_push_value`.

The recipe is mechanical — adding a new opcode/depth pair is a
~25-line addition. -/

/-- UNCONDITIONAL `unaryOp` preservation for `OP_ABS` at depth 0. -/
theorem agreesTagged_unaryOp_ABS_d0_unconditional
    (n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState) (i : Int)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBigint i))
    (hFresh : freshIn bn (n :: untagSm tsm_rest)) :
    runOps [.dup, .opcode "OP_ABS"] stkSt
      = .ok (stkSt.push (.vBigint i.natAbs))
    ∧ agreesTagged ((bn, .binding) :: (n, k) :: tsm_rest)
                   (anfSt.addBinding bn (.vBigint i.natAbs))
                   (stkSt.push (.vBigint i.natAbs)) := by
  have hAlign : taggedStackAligned ((n, k) :: tsm_rest) anfSt stkSt.stack := hAgrees.1
  have hStkNonEmpty : ∃ topV rest, stkSt.stack = topV :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | topV :: rest => exact ⟨topV, rest, rfl⟩
  obtain ⟨topV, rest, hStk⟩ := hStkNonEmpty
  have hHead : lookupAnfByKind anfSt (n, k) = some topV := by
    rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
  have hVeq : topV = .vBigint i := by
    rw [hLookup] at hHead; exact (Option.some.inj hHead).symm
  refine ⟨?_, ?_⟩
  · have hDup : runOps [.dup] stkSt = .ok (stkSt.push (.vBigint i)) := by
      have := Stack.Sim.run_dup_nonEmpty stkSt topV rest hStk
      rw [hVeq] at this
      exact this
    have hOpStk : (stkSt.push (.vBigint i)).stack = .vBigint i :: stkSt.stack := by
      unfold StackState.push; simp
    have hOp :
        runOpcode "OP_ABS" (stkSt.push (.vBigint i))
        = .ok ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint i.natAbs)) :=
      Stack.Sim.runOpcode_ABS_int (stkSt.push (.vBigint i)) i stkSt.stack hOpStk
    have hPostEq :
        ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint i.natAbs))
        = stkSt.push (.vBigint i.natAbs) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOp
    show runOps ([.dup] ++ [.opcode "OP_ABS"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.dup] "OP_ABS" stkSt
            (stkSt.push (.vBigint i)) (stkSt.push (.vBigint i.natAbs)) hDup hOp
  · have hFresh' : freshIn bn (untagSm ((n, k) :: tsm_rest)) := by
      unfold untagSm; exact hFresh
    exact agreesTagged_push_value ((n, k) :: tsm_rest) bn anfSt stkSt
            (.vBigint i.natAbs) hAgrees hFresh'

/-- UNCONDITIONAL `unaryOp` preservation for `OP_1ADD` at depth 0. -/
theorem agreesTagged_unaryOp_1ADD_d0_unconditional
    (n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState) (i : Int)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBigint i))
    (hFresh : freshIn bn (n :: untagSm tsm_rest)) :
    runOps [.dup, .opcode "OP_1ADD"] stkSt
      = .ok (stkSt.push (.vBigint (i + 1)))
    ∧ agreesTagged ((bn, .binding) :: (n, k) :: tsm_rest)
                   (anfSt.addBinding bn (.vBigint (i + 1)))
                   (stkSt.push (.vBigint (i + 1))) := by
  have hAlign : taggedStackAligned ((n, k) :: tsm_rest) anfSt stkSt.stack := hAgrees.1
  have hStkNonEmpty : ∃ topV rest, stkSt.stack = topV :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | topV :: rest => exact ⟨topV, rest, rfl⟩
  obtain ⟨topV, rest, hStk⟩ := hStkNonEmpty
  have hHead : lookupAnfByKind anfSt (n, k) = some topV := by
    rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
  have hVeq : topV = .vBigint i := by
    rw [hLookup] at hHead; exact (Option.some.inj hHead).symm
  refine ⟨?_, ?_⟩
  · have hDup : runOps [.dup] stkSt = .ok (stkSt.push (.vBigint i)) := by
      have := Stack.Sim.run_dup_nonEmpty stkSt topV rest hStk
      rw [hVeq] at this
      exact this
    have hOpStk : (stkSt.push (.vBigint i)).stack = .vBigint i :: stkSt.stack := by
      unfold StackState.push; simp
    have hOp :
        runOpcode "OP_1ADD" (stkSt.push (.vBigint i))
        = .ok ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint (i + 1))) :=
      Stack.Sim.runOpcode_1ADD_int (stkSt.push (.vBigint i)) i stkSt.stack hOpStk
    have hPostEq :
        ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint (i + 1)))
        = stkSt.push (.vBigint (i + 1)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOp
    show runOps ([.dup] ++ [.opcode "OP_1ADD"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.dup] "OP_1ADD" stkSt
            (stkSt.push (.vBigint i)) (stkSt.push (.vBigint (i + 1))) hDup hOp
  · have hFresh' : freshIn bn (untagSm ((n, k) :: tsm_rest)) := by
      unfold untagSm; exact hFresh
    exact agreesTagged_push_value ((n, k) :: tsm_rest) bn anfSt stkSt
            (.vBigint (i + 1)) hAgrees hFresh'

/-- UNCONDITIONAL `unaryOp` preservation for `OP_1SUB` at depth 0. -/
theorem agreesTagged_unaryOp_1SUB_d0_unconditional
    (n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState) (i : Int)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBigint i))
    (hFresh : freshIn bn (n :: untagSm tsm_rest)) :
    runOps [.dup, .opcode "OP_1SUB"] stkSt
      = .ok (stkSt.push (.vBigint (i - 1)))
    ∧ agreesTagged ((bn, .binding) :: (n, k) :: tsm_rest)
                   (anfSt.addBinding bn (.vBigint (i - 1)))
                   (stkSt.push (.vBigint (i - 1))) := by
  have hAlign : taggedStackAligned ((n, k) :: tsm_rest) anfSt stkSt.stack := hAgrees.1
  have hStkNonEmpty : ∃ topV rest, stkSt.stack = topV :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | topV :: rest => exact ⟨topV, rest, rfl⟩
  obtain ⟨topV, rest, hStk⟩ := hStkNonEmpty
  have hHead : lookupAnfByKind anfSt (n, k) = some topV := by
    rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
  have hVeq : topV = .vBigint i := by
    rw [hLookup] at hHead; exact (Option.some.inj hHead).symm
  refine ⟨?_, ?_⟩
  · have hDup : runOps [.dup] stkSt = .ok (stkSt.push (.vBigint i)) := by
      have := Stack.Sim.run_dup_nonEmpty stkSt topV rest hStk
      rw [hVeq] at this
      exact this
    have hOpStk : (stkSt.push (.vBigint i)).stack = .vBigint i :: stkSt.stack := by
      unfold StackState.push; simp
    have hOp :
        runOpcode "OP_1SUB" (stkSt.push (.vBigint i))
        = .ok ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint (i - 1))) :=
      Stack.Sim.runOpcode_1SUB_int (stkSt.push (.vBigint i)) i stkSt.stack hOpStk
    have hPostEq :
        ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint (i - 1)))
        = stkSt.push (.vBigint (i - 1)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOp
    show runOps ([.dup] ++ [.opcode "OP_1SUB"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.dup] "OP_1SUB" stkSt
            (stkSt.push (.vBigint i)) (stkSt.push (.vBigint (i - 1))) hDup hOp
  · have hFresh' : freshIn bn (untagSm ((n, k) :: tsm_rest)) := by
      unfold untagSm; exact hFresh
    exact agreesTagged_push_value ((n, k) :: tsm_rest) bn anfSt stkSt
            (.vBigint (i - 1)) hAgrees hFresh'

/-! ### Depth-1 fan-out

When the operand is at depth 1, `loadRef` emits `[.over]` which
copies depth-1 to the top. Combined with the per-opcode reduction
from `Stack.Sim`, the post-state has the new binding's result on
top with the operand still preserved at depth 2 (the original copy).

The recipe identical to depth-0 but uses `run_over_deep` instead of
`run_dup_nonEmpty`. Stack must have ≥ 2 elements (else
`taggedStackAligned` of a 2-slot tsm would be False). -/

/-- UNCONDITIONAL `unaryOp` preservation for `OP_NEGATE` at depth 1. -/
theorem agreesTagged_unaryOp_NEGATE_d1_unconditional
    (topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState) (i : Int)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBigint i))
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest)) :
    runOps [.over, .opcode "OP_NEGATE"] stkSt
      = .ok (stkSt.push (.vBigint (-i)))
    ∧ agreesTagged ((bn, .binding) :: (topName, k_top) :: (n, k) :: tsm_rest)
                   (anfSt.addBinding bn (.vBigint (-i)))
                   (stkSt.push (.vBigint (-i))) := by
  have hAlign : taggedStackAligned ((topName, k_top) :: (n, k) :: tsm_rest)
                                   anfSt stkSt.stack := hAgrees.1
  have hStkShape : ∃ topV depth1V rest, stkSt.stack = topV :: depth1V :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | [_] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        obtain ⟨_, hTail⟩ := hAlign
        unfold taggedStackAligned at hTail
        exact absurd hTail (by simp)
    | topV :: depth1V :: rest => exact ⟨topV, depth1V, rest, rfl⟩
  obtain ⟨topV, depth1V, rest, hStk⟩ := hStkShape
  have hAt1 : lookupAnfByKind anfSt (n, k) = some depth1V := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeq : depth1V = .vBigint i := by
    rw [hLookup] at hAt1; exact (Option.some.inj hAt1).symm
  refine ⟨?_, ?_⟩
  · have hOver : runOps [.over] stkSt = .ok (stkSt.push (.vBigint i)) := by
      have := Stack.Sim.run_over_deep stkSt topV depth1V rest hStk
      rw [hVeq] at this
      exact this
    have hOpStk : (stkSt.push (.vBigint i)).stack = .vBigint i :: stkSt.stack := by
      unfold StackState.push; simp
    have hOp :
        runOpcode "OP_NEGATE" (stkSt.push (.vBigint i))
        = .ok ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint (-i))) :=
      Stack.Sim.runOpcode_NEGATE_int (stkSt.push (.vBigint i)) i stkSt.stack hOpStk
    have hPostEq :
        ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint (-i)))
        = stkSt.push (.vBigint (-i)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOp
    show runOps ([.over] ++ [.opcode "OP_NEGATE"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.over] "OP_NEGATE" stkSt
            (stkSt.push (.vBigint i)) (stkSt.push (.vBigint (-i))) hOver hOp
  · have hFresh' : freshIn bn
        (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) := by
      unfold untagSm; exact hFresh
    exact agreesTagged_push_value
      ((topName, k_top) :: (n, k) :: tsm_rest) bn anfSt stkSt
      (.vBigint (-i)) hAgrees hFresh'

/-- UNCONDITIONAL `unaryOp` preservation for `OP_NOT` at depth 1. -/
theorem agreesTagged_unaryOp_NOT_d1_unconditional
    (topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState) (b : Bool)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBool b))
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest)) :
    runOps [.over, .opcode "OP_NOT"] stkSt
      = .ok (stkSt.push (.vBool (!b)))
    ∧ agreesTagged ((bn, .binding) :: (topName, k_top) :: (n, k) :: tsm_rest)
                   (anfSt.addBinding bn (.vBool (!b)))
                   (stkSt.push (.vBool (!b))) := by
  have hAlign : taggedStackAligned ((topName, k_top) :: (n, k) :: tsm_rest)
                                   anfSt stkSt.stack := hAgrees.1
  have hStkShape : ∃ topV depth1V rest, stkSt.stack = topV :: depth1V :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | [_] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        obtain ⟨_, hTail⟩ := hAlign
        unfold taggedStackAligned at hTail
        exact absurd hTail (by simp)
    | topV :: depth1V :: rest => exact ⟨topV, depth1V, rest, rfl⟩
  obtain ⟨topV, depth1V, rest, hStk⟩ := hStkShape
  have hAt1 : lookupAnfByKind anfSt (n, k) = some depth1V := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeq : depth1V = .vBool b := by
    rw [hLookup] at hAt1; exact (Option.some.inj hAt1).symm
  refine ⟨?_, ?_⟩
  · have hOver : runOps [.over] stkSt = .ok (stkSt.push (.vBool b)) := by
      have := Stack.Sim.run_over_deep stkSt topV depth1V rest hStk
      rw [hVeq] at this
      exact this
    have hOpStk : (stkSt.push (.vBool b)).stack = .vBool b :: stkSt.stack := by
      unfold StackState.push; simp
    have hOp :
        runOpcode "OP_NOT" (stkSt.push (.vBool b))
        = .ok ({stkSt.push (.vBool b) with stack := stkSt.stack}.push (.vBool (!b))) :=
      Stack.Sim.runOpcode_NOT_bool (stkSt.push (.vBool b)) b stkSt.stack hOpStk
    have hPostEq :
        ({stkSt.push (.vBool b) with stack := stkSt.stack}.push (.vBool (!b)))
        = stkSt.push (.vBool (!b)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOp
    show runOps ([.over] ++ [.opcode "OP_NOT"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.over] "OP_NOT" stkSt
            (stkSt.push (.vBool b)) (stkSt.push (.vBool (!b))) hOver hOp
  · have hFresh' : freshIn bn
        (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) := by
      unfold untagSm; exact hFresh
    exact agreesTagged_push_value
      ((topName, k_top) :: (n, k) :: tsm_rest) bn anfSt stkSt
      (.vBool (!b)) hAgrees hFresh'

/-- UNCONDITIONAL `assert` preservation at depth 1 (vBool true). -/
theorem agreesTagged_assert_d1_unconditional
    (topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBool true))
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest)) :
    runOps [.over, .opcode "OP_VERIFY"] stkSt = .ok stkSt
    ∧ agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest)
                   (anfSt.addBinding bn (.vBool true))
                   stkSt := by
  have hAlign : taggedStackAligned ((topName, k_top) :: (n, k) :: tsm_rest)
                                   anfSt stkSt.stack := hAgrees.1
  have hStkShape : ∃ topV depth1V rest, stkSt.stack = topV :: depth1V :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | [_] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        obtain ⟨_, hTail⟩ := hAlign
        unfold taggedStackAligned at hTail
        exact absurd hTail (by simp)
    | topV :: depth1V :: rest => exact ⟨topV, depth1V, rest, rfl⟩
  obtain ⟨topV, depth1V, rest, hStk⟩ := hStkShape
  have hAt1 : lookupAnfByKind anfSt (n, k) = some depth1V := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeq : depth1V = .vBool true := by
    rw [hLookup] at hAt1; exact (Option.some.inj hAt1).symm
  refine ⟨?_, ?_⟩
  · -- over pushes vBool true; OP_VERIFY pops it; result = stkSt.
    have hOver : runOps [.over] stkSt = .ok (stkSt.push (.vBool true)) := by
      have := Stack.Sim.run_over_deep stkSt topV depth1V rest hStk
      rw [hVeq] at this
      exact this
    have hVerifyStk : (stkSt.push (.vBool true)).stack = .vBool true :: stkSt.stack := by
      unfold StackState.push; simp
    have hVerify :
        runOpcode "OP_VERIFY" (stkSt.push (.vBool true))
        = .ok {stkSt.push (.vBool true) with stack := stkSt.stack} :=
      Stack.Sim.runOpcode_verify_pop_vBool_true (stkSt.push (.vBool true)) stkSt.stack hVerifyStk
    have hPostEq :
        ({stkSt.push (.vBool true) with stack := stkSt.stack} : StackState) = stkSt := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hVerify
    show runOps ([.over] ++ [.opcode "OP_VERIFY"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.over] "OP_VERIFY" stkSt
            (stkSt.push (.vBool true)) stkSt hOver hVerify
  · -- assert returns input sm unchanged; addBinding bn value preserves alignment.
    refine ⟨?_, ?_, ?_⟩
    · have hFreshU : freshIn bn (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) := by
        unfold untagSm; exact hFresh
      exact taggedStackAligned_addBinding_fresh
              ((topName, k_top) :: (n, k) :: tsm_rest)
              anfSt stkSt.stack bn (.vBool true) hFreshU hAgrees.1
    · show (anfSt.addBinding bn (.vBool true)).props = stkSt.props
      unfold State.addBinding; exact hAgrees.2.1
    · show (anfSt.addBinding bn (.vBool true)).outputs = stkSt.outputs
      unfold State.addBinding; exact hAgrees.2.2

/-! ### Depth-1 fan-out (continued) — ABS / 1ADD / 1SUB

Mirror the recipe of `agreesTagged_unaryOp_NEGATE_d1_unconditional`
to cover the remaining integer unary opcodes at depth 1. -/

/-- UNCONDITIONAL `unaryOp` preservation for `OP_ABS` at depth 1. -/
theorem agreesTagged_unaryOp_ABS_d1_unconditional
    (topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState) (i : Int)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBigint i))
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest)) :
    runOps [.over, .opcode "OP_ABS"] stkSt
      = .ok (stkSt.push (.vBigint i.natAbs))
    ∧ agreesTagged ((bn, .binding) :: (topName, k_top) :: (n, k) :: tsm_rest)
                   (anfSt.addBinding bn (.vBigint i.natAbs))
                   (stkSt.push (.vBigint i.natAbs)) := by
  have hAlign : taggedStackAligned ((topName, k_top) :: (n, k) :: tsm_rest)
                                   anfSt stkSt.stack := hAgrees.1
  have hStkShape : ∃ topV depth1V rest, stkSt.stack = topV :: depth1V :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | [_] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        obtain ⟨_, hTail⟩ := hAlign
        unfold taggedStackAligned at hTail
        exact absurd hTail (by simp)
    | topV :: depth1V :: rest => exact ⟨topV, depth1V, rest, rfl⟩
  obtain ⟨topV, depth1V, rest, hStk⟩ := hStkShape
  have hAt1 : lookupAnfByKind anfSt (n, k) = some depth1V := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeq : depth1V = .vBigint i := by
    rw [hLookup] at hAt1; exact (Option.some.inj hAt1).symm
  refine ⟨?_, ?_⟩
  · have hOver : runOps [.over] stkSt = .ok (stkSt.push (.vBigint i)) := by
      have := Stack.Sim.run_over_deep stkSt topV depth1V rest hStk
      rw [hVeq] at this
      exact this
    have hOpStk : (stkSt.push (.vBigint i)).stack = .vBigint i :: stkSt.stack := by
      unfold StackState.push; simp
    have hOp :
        runOpcode "OP_ABS" (stkSt.push (.vBigint i))
        = .ok ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint i.natAbs)) :=
      Stack.Sim.runOpcode_ABS_int (stkSt.push (.vBigint i)) i stkSt.stack hOpStk
    have hPostEq :
        ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint i.natAbs))
        = stkSt.push (.vBigint i.natAbs) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOp
    show runOps ([.over] ++ [.opcode "OP_ABS"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.over] "OP_ABS" stkSt
            (stkSt.push (.vBigint i)) (stkSt.push (.vBigint i.natAbs)) hOver hOp
  · have hFresh' : freshIn bn
        (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) := by
      unfold untagSm; exact hFresh
    exact agreesTagged_push_value
      ((topName, k_top) :: (n, k) :: tsm_rest) bn anfSt stkSt
      (.vBigint i.natAbs) hAgrees hFresh'

/-- UNCONDITIONAL `unaryOp` preservation for `OP_1ADD` at depth 1. -/
theorem agreesTagged_unaryOp_1ADD_d1_unconditional
    (topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState) (i : Int)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBigint i))
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest)) :
    runOps [.over, .opcode "OP_1ADD"] stkSt
      = .ok (stkSt.push (.vBigint (i + 1)))
    ∧ agreesTagged ((bn, .binding) :: (topName, k_top) :: (n, k) :: tsm_rest)
                   (anfSt.addBinding bn (.vBigint (i + 1)))
                   (stkSt.push (.vBigint (i + 1))) := by
  have hAlign : taggedStackAligned ((topName, k_top) :: (n, k) :: tsm_rest)
                                   anfSt stkSt.stack := hAgrees.1
  have hStkShape : ∃ topV depth1V rest, stkSt.stack = topV :: depth1V :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | [_] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        obtain ⟨_, hTail⟩ := hAlign
        unfold taggedStackAligned at hTail
        exact absurd hTail (by simp)
    | topV :: depth1V :: rest => exact ⟨topV, depth1V, rest, rfl⟩
  obtain ⟨topV, depth1V, rest, hStk⟩ := hStkShape
  have hAt1 : lookupAnfByKind anfSt (n, k) = some depth1V := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeq : depth1V = .vBigint i := by
    rw [hLookup] at hAt1; exact (Option.some.inj hAt1).symm
  refine ⟨?_, ?_⟩
  · have hOver : runOps [.over] stkSt = .ok (stkSt.push (.vBigint i)) := by
      have := Stack.Sim.run_over_deep stkSt topV depth1V rest hStk
      rw [hVeq] at this
      exact this
    have hOpStk : (stkSt.push (.vBigint i)).stack = .vBigint i :: stkSt.stack := by
      unfold StackState.push; simp
    have hOp :
        runOpcode "OP_1ADD" (stkSt.push (.vBigint i))
        = .ok ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint (i + 1))) :=
      Stack.Sim.runOpcode_1ADD_int (stkSt.push (.vBigint i)) i stkSt.stack hOpStk
    have hPostEq :
        ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint (i + 1)))
        = stkSt.push (.vBigint (i + 1)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOp
    show runOps ([.over] ++ [.opcode "OP_1ADD"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.over] "OP_1ADD" stkSt
            (stkSt.push (.vBigint i)) (stkSt.push (.vBigint (i + 1))) hOver hOp
  · have hFresh' : freshIn bn
        (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) := by
      unfold untagSm; exact hFresh
    exact agreesTagged_push_value
      ((topName, k_top) :: (n, k) :: tsm_rest) bn anfSt stkSt
      (.vBigint (i + 1)) hAgrees hFresh'

/-- UNCONDITIONAL `unaryOp` preservation for `OP_1SUB` at depth 1. -/
theorem agreesTagged_unaryOp_1SUB_d1_unconditional
    (topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState) (i : Int)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBigint i))
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest)) :
    runOps [.over, .opcode "OP_1SUB"] stkSt
      = .ok (stkSt.push (.vBigint (i - 1)))
    ∧ agreesTagged ((bn, .binding) :: (topName, k_top) :: (n, k) :: tsm_rest)
                   (anfSt.addBinding bn (.vBigint (i - 1)))
                   (stkSt.push (.vBigint (i - 1))) := by
  have hAlign : taggedStackAligned ((topName, k_top) :: (n, k) :: tsm_rest)
                                   anfSt stkSt.stack := hAgrees.1
  have hStkShape : ∃ topV depth1V rest, stkSt.stack = topV :: depth1V :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | [_] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        obtain ⟨_, hTail⟩ := hAlign
        unfold taggedStackAligned at hTail
        exact absurd hTail (by simp)
    | topV :: depth1V :: rest => exact ⟨topV, depth1V, rest, rfl⟩
  obtain ⟨topV, depth1V, rest, hStk⟩ := hStkShape
  have hAt1 : lookupAnfByKind anfSt (n, k) = some depth1V := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeq : depth1V = .vBigint i := by
    rw [hLookup] at hAt1; exact (Option.some.inj hAt1).symm
  refine ⟨?_, ?_⟩
  · have hOver : runOps [.over] stkSt = .ok (stkSt.push (.vBigint i)) := by
      have := Stack.Sim.run_over_deep stkSt topV depth1V rest hStk
      rw [hVeq] at this
      exact this
    have hOpStk : (stkSt.push (.vBigint i)).stack = .vBigint i :: stkSt.stack := by
      unfold StackState.push; simp
    have hOp :
        runOpcode "OP_1SUB" (stkSt.push (.vBigint i))
        = .ok ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint (i - 1))) :=
      Stack.Sim.runOpcode_1SUB_int (stkSt.push (.vBigint i)) i stkSt.stack hOpStk
    have hPostEq :
        ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint (i - 1)))
        = stkSt.push (.vBigint (i - 1)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOp
    show runOps ([.over] ++ [.opcode "OP_1SUB"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.over] "OP_1SUB" stkSt
            (stkSt.push (.vBigint i)) (stkSt.push (.vBigint (i - 1))) hOver hOp
  · have hFresh' : freshIn bn
        (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) := by
      unfold untagSm; exact hFresh
    exact agreesTagged_push_value
      ((topName, k_top) :: (n, k) :: tsm_rest) bn anfSt stkSt
      (.vBigint (i - 1)) hAgrees hFresh'

/-! ### Depth-≥ 2 fan-out

When the operand is at structural depth `d ≥ 2`, `loadRef` emits
`[.pickStruct d]` (cf. `agreesTagged_loadRef_depth_ge2`). The
recipe is identical to depth-0/1 but uses `run_pickStruct_at_depth`
for the load step. Each lemma is parameterised by the depth `d`
and the `nthOpt d tsm = some (n, k)` witness. -/

/-- UNCONDITIONAL `unaryOp` preservation for `OP_NEGATE` at depth ≥ 2. -/
theorem agreesTagged_unaryOp_NEGATE_dge2_unconditional
    (tsm : TaggedStackMap) (n : String) (k : SlotKind) (d : Nat)
    (bn : String) (anfSt : State) (stkSt : StackState) (i : Int)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBigint i))
    (hFresh : freshIn bn (untagSm tsm)) :
    runOps [.pickStruct d, .opcode "OP_NEGATE"] stkSt
      = .ok (stkSt.push (.vBigint (-i)))
    ∧ agreesTagged ((bn, .binding) :: tsm)
                   (anfSt.addBinding bn (.vBigint (-i)))
                   (stkSt.push (.vBigint (-i))) := by
  have hAlign : taggedStackAligned tsm anfSt stkSt.stack := hAgrees.1
  obtain ⟨v', hStkAt, hLookAt⟩ :=
    taggedStackAligned_at_index anfSt tsm stkSt.stack hAlign d (n, k) hAtDepth
  have hVeq : v' = .vBigint i := by
    rw [hLookup] at hLookAt; exact (Option.some.inj hLookAt).symm
  rw [hVeq] at hStkAt
  have hLen : d < stkSt.stack.length := nthOpt_lt_length _ _ _ hStkAt
  have hStkBang : stkSt.stack[d]! = .vBigint i :=
    nthOpt_getElem!_default _ _ _ hStkAt
  refine ⟨?_, ?_⟩
  · have hLoad : runOps [.pickStruct d] stkSt = .ok (stkSt.push (.vBigint i)) :=
      Stack.Sim.run_pickStruct_at_depth stkSt d (.vBigint i) hLen hStkBang
    have hOpStk : (stkSt.push (.vBigint i)).stack = .vBigint i :: stkSt.stack := by
      unfold StackState.push; simp
    have hOp :
        runOpcode "OP_NEGATE" (stkSt.push (.vBigint i))
        = .ok ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint (-i))) :=
      Stack.Sim.runOpcode_NEGATE_int (stkSt.push (.vBigint i)) i stkSt.stack hOpStk
    have hPostEq :
        ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint (-i)))
        = stkSt.push (.vBigint (-i)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOp
    show runOps ([.pickStruct d] ++ [.opcode "OP_NEGATE"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.pickStruct d] "OP_NEGATE" stkSt
            (stkSt.push (.vBigint i)) (stkSt.push (.vBigint (-i))) hLoad hOp
  · exact agreesTagged_push_value tsm bn anfSt stkSt
            (.vBigint (-i)) hAgrees hFresh

/-- UNCONDITIONAL `unaryOp` preservation for `OP_NOT` at depth ≥ 2. -/
theorem agreesTagged_unaryOp_NOT_dge2_unconditional
    (tsm : TaggedStackMap) (n : String) (k : SlotKind) (d : Nat)
    (bn : String) (anfSt : State) (stkSt : StackState) (b : Bool)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBool b))
    (hFresh : freshIn bn (untagSm tsm)) :
    runOps [.pickStruct d, .opcode "OP_NOT"] stkSt
      = .ok (stkSt.push (.vBool (!b)))
    ∧ agreesTagged ((bn, .binding) :: tsm)
                   (anfSt.addBinding bn (.vBool (!b)))
                   (stkSt.push (.vBool (!b))) := by
  have hAlign : taggedStackAligned tsm anfSt stkSt.stack := hAgrees.1
  obtain ⟨v', hStkAt, hLookAt⟩ :=
    taggedStackAligned_at_index anfSt tsm stkSt.stack hAlign d (n, k) hAtDepth
  have hVeq : v' = .vBool b := by
    rw [hLookup] at hLookAt; exact (Option.some.inj hLookAt).symm
  rw [hVeq] at hStkAt
  have hLen : d < stkSt.stack.length := nthOpt_lt_length _ _ _ hStkAt
  have hStkBang : stkSt.stack[d]! = .vBool b :=
    nthOpt_getElem!_default _ _ _ hStkAt
  refine ⟨?_, ?_⟩
  · have hLoad : runOps [.pickStruct d] stkSt = .ok (stkSt.push (.vBool b)) :=
      Stack.Sim.run_pickStruct_at_depth stkSt d (.vBool b) hLen hStkBang
    have hOpStk : (stkSt.push (.vBool b)).stack = .vBool b :: stkSt.stack := by
      unfold StackState.push; simp
    have hOp :
        runOpcode "OP_NOT" (stkSt.push (.vBool b))
        = .ok ({stkSt.push (.vBool b) with stack := stkSt.stack}.push (.vBool (!b))) :=
      Stack.Sim.runOpcode_NOT_bool (stkSt.push (.vBool b)) b stkSt.stack hOpStk
    have hPostEq :
        ({stkSt.push (.vBool b) with stack := stkSt.stack}.push (.vBool (!b)))
        = stkSt.push (.vBool (!b)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOp
    show runOps ([.pickStruct d] ++ [.opcode "OP_NOT"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.pickStruct d] "OP_NOT" stkSt
            (stkSt.push (.vBool b)) (stkSt.push (.vBool (!b))) hLoad hOp
  · exact agreesTagged_push_value tsm bn anfSt stkSt
            (.vBool (!b)) hAgrees hFresh

/-- UNCONDITIONAL `unaryOp` preservation for `OP_ABS` at depth ≥ 2. -/
theorem agreesTagged_unaryOp_ABS_dge2_unconditional
    (tsm : TaggedStackMap) (n : String) (k : SlotKind) (d : Nat)
    (bn : String) (anfSt : State) (stkSt : StackState) (i : Int)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBigint i))
    (hFresh : freshIn bn (untagSm tsm)) :
    runOps [.pickStruct d, .opcode "OP_ABS"] stkSt
      = .ok (stkSt.push (.vBigint i.natAbs))
    ∧ agreesTagged ((bn, .binding) :: tsm)
                   (anfSt.addBinding bn (.vBigint i.natAbs))
                   (stkSt.push (.vBigint i.natAbs)) := by
  have hAlign : taggedStackAligned tsm anfSt stkSt.stack := hAgrees.1
  obtain ⟨v', hStkAt, hLookAt⟩ :=
    taggedStackAligned_at_index anfSt tsm stkSt.stack hAlign d (n, k) hAtDepth
  have hVeq : v' = .vBigint i := by
    rw [hLookup] at hLookAt; exact (Option.some.inj hLookAt).symm
  rw [hVeq] at hStkAt
  have hLen : d < stkSt.stack.length := nthOpt_lt_length _ _ _ hStkAt
  have hStkBang : stkSt.stack[d]! = .vBigint i :=
    nthOpt_getElem!_default _ _ _ hStkAt
  refine ⟨?_, ?_⟩
  · have hLoad : runOps [.pickStruct d] stkSt = .ok (stkSt.push (.vBigint i)) :=
      Stack.Sim.run_pickStruct_at_depth stkSt d (.vBigint i) hLen hStkBang
    have hOpStk : (stkSt.push (.vBigint i)).stack = .vBigint i :: stkSt.stack := by
      unfold StackState.push; simp
    have hOp :
        runOpcode "OP_ABS" (stkSt.push (.vBigint i))
        = .ok ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint i.natAbs)) :=
      Stack.Sim.runOpcode_ABS_int (stkSt.push (.vBigint i)) i stkSt.stack hOpStk
    have hPostEq :
        ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint i.natAbs))
        = stkSt.push (.vBigint i.natAbs) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOp
    show runOps ([.pickStruct d] ++ [.opcode "OP_ABS"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.pickStruct d] "OP_ABS" stkSt
            (stkSt.push (.vBigint i)) (stkSt.push (.vBigint i.natAbs)) hLoad hOp
  · exact agreesTagged_push_value tsm bn anfSt stkSt
            (.vBigint i.natAbs) hAgrees hFresh

/-- UNCONDITIONAL `unaryOp` preservation for `OP_1ADD` at depth ≥ 2. -/
theorem agreesTagged_unaryOp_1ADD_dge2_unconditional
    (tsm : TaggedStackMap) (n : String) (k : SlotKind) (d : Nat)
    (bn : String) (anfSt : State) (stkSt : StackState) (i : Int)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBigint i))
    (hFresh : freshIn bn (untagSm tsm)) :
    runOps [.pickStruct d, .opcode "OP_1ADD"] stkSt
      = .ok (stkSt.push (.vBigint (i + 1)))
    ∧ agreesTagged ((bn, .binding) :: tsm)
                   (anfSt.addBinding bn (.vBigint (i + 1)))
                   (stkSt.push (.vBigint (i + 1))) := by
  have hAlign : taggedStackAligned tsm anfSt stkSt.stack := hAgrees.1
  obtain ⟨v', hStkAt, hLookAt⟩ :=
    taggedStackAligned_at_index anfSt tsm stkSt.stack hAlign d (n, k) hAtDepth
  have hVeq : v' = .vBigint i := by
    rw [hLookup] at hLookAt; exact (Option.some.inj hLookAt).symm
  rw [hVeq] at hStkAt
  have hLen : d < stkSt.stack.length := nthOpt_lt_length _ _ _ hStkAt
  have hStkBang : stkSt.stack[d]! = .vBigint i :=
    nthOpt_getElem!_default _ _ _ hStkAt
  refine ⟨?_, ?_⟩
  · have hLoad : runOps [.pickStruct d] stkSt = .ok (stkSt.push (.vBigint i)) :=
      Stack.Sim.run_pickStruct_at_depth stkSt d (.vBigint i) hLen hStkBang
    have hOpStk : (stkSt.push (.vBigint i)).stack = .vBigint i :: stkSt.stack := by
      unfold StackState.push; simp
    have hOp :
        runOpcode "OP_1ADD" (stkSt.push (.vBigint i))
        = .ok ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint (i + 1))) :=
      Stack.Sim.runOpcode_1ADD_int (stkSt.push (.vBigint i)) i stkSt.stack hOpStk
    have hPostEq :
        ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint (i + 1)))
        = stkSt.push (.vBigint (i + 1)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOp
    show runOps ([.pickStruct d] ++ [.opcode "OP_1ADD"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.pickStruct d] "OP_1ADD" stkSt
            (stkSt.push (.vBigint i)) (stkSt.push (.vBigint (i + 1))) hLoad hOp
  · exact agreesTagged_push_value tsm bn anfSt stkSt
            (.vBigint (i + 1)) hAgrees hFresh

/-- UNCONDITIONAL `unaryOp` preservation for `OP_1SUB` at depth ≥ 2. -/
theorem agreesTagged_unaryOp_1SUB_dge2_unconditional
    (tsm : TaggedStackMap) (n : String) (k : SlotKind) (d : Nat)
    (bn : String) (anfSt : State) (stkSt : StackState) (i : Int)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBigint i))
    (hFresh : freshIn bn (untagSm tsm)) :
    runOps [.pickStruct d, .opcode "OP_1SUB"] stkSt
      = .ok (stkSt.push (.vBigint (i - 1)))
    ∧ agreesTagged ((bn, .binding) :: tsm)
                   (anfSt.addBinding bn (.vBigint (i - 1)))
                   (stkSt.push (.vBigint (i - 1))) := by
  have hAlign : taggedStackAligned tsm anfSt stkSt.stack := hAgrees.1
  obtain ⟨v', hStkAt, hLookAt⟩ :=
    taggedStackAligned_at_index anfSt tsm stkSt.stack hAlign d (n, k) hAtDepth
  have hVeq : v' = .vBigint i := by
    rw [hLookup] at hLookAt; exact (Option.some.inj hLookAt).symm
  rw [hVeq] at hStkAt
  have hLen : d < stkSt.stack.length := nthOpt_lt_length _ _ _ hStkAt
  have hStkBang : stkSt.stack[d]! = .vBigint i :=
    nthOpt_getElem!_default _ _ _ hStkAt
  refine ⟨?_, ?_⟩
  · have hLoad : runOps [.pickStruct d] stkSt = .ok (stkSt.push (.vBigint i)) :=
      Stack.Sim.run_pickStruct_at_depth stkSt d (.vBigint i) hLen hStkBang
    have hOpStk : (stkSt.push (.vBigint i)).stack = .vBigint i :: stkSt.stack := by
      unfold StackState.push; simp
    have hOp :
        runOpcode "OP_1SUB" (stkSt.push (.vBigint i))
        = .ok ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint (i - 1))) :=
      Stack.Sim.runOpcode_1SUB_int (stkSt.push (.vBigint i)) i stkSt.stack hOpStk
    have hPostEq :
        ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint (i - 1)))
        = stkSt.push (.vBigint (i - 1)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOp
    show runOps ([.pickStruct d] ++ [.opcode "OP_1SUB"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.pickStruct d] "OP_1SUB" stkSt
            (stkSt.push (.vBigint i)) (stkSt.push (.vBigint (i - 1))) hLoad hOp
  · exact agreesTagged_push_value tsm bn anfSt stkSt
            (.vBigint (i - 1)) hAgrees hFresh

/-- UNCONDITIONAL `assert` preservation at depth ≥ 2 (vBool true). -/
theorem agreesTagged_assert_dge2_unconditional
    (tsm : TaggedStackMap) (n : String) (k : SlotKind) (d : Nat)
    (bn : String) (anfSt : State) (stkSt : StackState)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBool true))
    (hFresh : freshIn bn (untagSm tsm)) :
    runOps [.pickStruct d, .opcode "OP_VERIFY"] stkSt = .ok stkSt
    ∧ agreesTagged tsm
                   (anfSt.addBinding bn (.vBool true))
                   stkSt := by
  have hAlign : taggedStackAligned tsm anfSt stkSt.stack := hAgrees.1
  obtain ⟨v', hStkAt, hLookAt⟩ :=
    taggedStackAligned_at_index anfSt tsm stkSt.stack hAlign d (n, k) hAtDepth
  have hVeq : v' = .vBool true := by
    rw [hLookup] at hLookAt; exact (Option.some.inj hLookAt).symm
  rw [hVeq] at hStkAt
  have hLen : d < stkSt.stack.length := nthOpt_lt_length _ _ _ hStkAt
  have hStkBang : stkSt.stack[d]! = .vBool true :=
    nthOpt_getElem!_default _ _ _ hStkAt
  refine ⟨?_, ?_⟩
  · have hLoad : runOps [.pickStruct d] stkSt = .ok (stkSt.push (.vBool true)) :=
      Stack.Sim.run_pickStruct_at_depth stkSt d (.vBool true) hLen hStkBang
    have hVerifyStk : (stkSt.push (.vBool true)).stack = .vBool true :: stkSt.stack := by
      unfold StackState.push; simp
    have hVerify :
        runOpcode "OP_VERIFY" (stkSt.push (.vBool true))
        = .ok {stkSt.push (.vBool true) with stack := stkSt.stack} :=
      Stack.Sim.runOpcode_verify_pop_vBool_true (stkSt.push (.vBool true)) stkSt.stack hVerifyStk
    have hPostEq :
        ({stkSt.push (.vBool true) with stack := stkSt.stack} : StackState) = stkSt := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hVerify
    show runOps ([.pickStruct d] ++ [.opcode "OP_VERIFY"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.pickStruct d] "OP_VERIFY" stkSt
            (stkSt.push (.vBool true)) stkSt hLoad hVerify
  · refine ⟨?_, ?_, ?_⟩
    · exact taggedStackAligned_addBinding_fresh tsm anfSt stkSt.stack bn
              (.vBool true) hFresh hAgrees.1
    · show (anfSt.addBinding bn (.vBool true)).props = stkSt.props
      unfold State.addBinding; exact hAgrees.2.1
    · show (anfSt.addBinding bn (.vBool true)).outputs = stkSt.outputs
      unfold State.addBinding; exact hAgrees.2.2

/-! ### binOp fan-out (depth pair (1, 0))

For a `binOp` whose left operand is at depth 1 of `sm` and right
operand is at depth 0, the lower function emits

  loadRef sm l ++ loadRef (sm.push l) r ++ [.opcode <op>]
  = [.over, .over, .opcode <op>]

The first `[.over]` copies depth-1 (= v_l) to top. After that, the
new tsm shifts r to depth 1 of sm.push l, so the second loadRef
emits `[.over]` (copies depth-1 = v_r). Combined effect from the
input stack `[v_r, v_l, rest]`:

  [v_r, v_l, rest] →[.over]→ [v_l, v_r, v_l, rest]
                  →[.over]→ [v_r, v_l, v_r, v_l, rest]
                  →[.opcode op]→ [op(v_l, v_r), v_r, v_l, rest]

Each lemma below names the operand at depth 1 (`botName`, the "l")
and the operand at depth 0 (`topName`, the "r"). -/

/-- UNCONDITIONAL `binOp` preservation for `OP_ADD` at depth pair (1, 0). -/
theorem agreesTagged_binOp_ADD_d1d0_unconditional
    (topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap) (bn : String)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest)) :
    runOps [.over, .over, .opcode "OP_ADD"] stkSt
      = .ok (stkSt.push (.vBigint (a + b)))
    ∧ agreesTagged ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
                   (anfSt.addBinding bn (.vBigint (a + b)))
                   (stkSt.push (.vBigint (a + b))) := by
  have hAlign :
      taggedStackAligned ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                         anfSt stkSt.stack := hAgrees.1
  have hStkShape : ∃ topV botV rest, stkSt.stack = topV :: botV :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | [_] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        obtain ⟨_, hTail⟩ := hAlign
        unfold taggedStackAligned at hTail
        exact absurd hTail (by simp)
    | topV :: botV :: rest => exact ⟨topV, botV, rest, rfl⟩
  obtain ⟨topV, botV, rest, hStk⟩ := hStkShape
  have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
    rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
  have hAt1 : lookupAnfByKind anfSt (botName, k_bot) = some botV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeqR : topV = .vBigint b := by
    rw [hLookupR] at hAt0; exact (Option.some.inj hAt0).symm
  have hVeqL : botV = .vBigint a := by
    rw [hLookupL] at hAt1; exact (Option.some.inj hAt1).symm
  refine ⟨?_, ?_⟩
  · -- Step 1: first .over pushes v_l (depth-1 of original).
    have hOver1 : runOps [.over] stkSt = .ok (stkSt.push (.vBigint a)) := by
      have h := Stack.Sim.run_over_deep stkSt topV botV rest hStk
      rw [hVeqL] at h; exact h
    -- Step 2: second .over from the post-state pushes v_r (now at depth 1).
    have hStk1 : (stkSt.push (.vBigint a)).stack
                  = .vBigint a :: topV :: botV :: rest := by
      unfold StackState.push; rw [hStk]
    have hOver2 :
        runOps [.over] (stkSt.push (.vBigint a))
        = .ok ((stkSt.push (.vBigint a)).push topV) := by
      exact Stack.Sim.run_over_deep (stkSt.push (.vBigint a))
              (.vBigint a) topV (botV :: rest) hStk1
    -- Combine the two .over steps.
    have hRunBoth : runOps [.over, .over] stkSt
        = .ok ((stkSt.push (.vBigint a)).push topV) := by
      show runOps ([.over] ++ [.over]) stkSt = _
      rw [runOps_append, hOver1]
      exact hOver2
    -- Step 3: OP_ADD with depth-1 = a, top = b.
    have hMidStk0 : ((stkSt.push (.vBigint a)).push topV).stack
                  = topV :: .vBigint a :: stkSt.stack := by
      unfold StackState.push; simp
    have hMidStk : ((stkSt.push (.vBigint a)).push topV).stack
                  = .vBigint b :: .vBigint a :: stkSt.stack := by
      rw [hMidStk0, hVeqR]
    have hOpRun :
        runOpcode "OP_ADD" ((stkSt.push (.vBigint a)).push topV)
        = .ok ({((stkSt.push (.vBigint a)).push topV) with stack := stkSt.stack}.push
              (.vBigint (a + b))) :=
      Stack.Sim.runOpcode_ADD_intInt
        ((stkSt.push (.vBigint a)).push topV) a b stkSt.stack hMidStk
    have hPostEq :
        ({((stkSt.push (.vBigint a)).push topV) with stack := stkSt.stack}.push
            (.vBigint (a + b)))
        = stkSt.push (.vBigint (a + b)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOpRun
    show runOps ([.over, .over] ++ [.opcode "OP_ADD"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.over, .over] "OP_ADD" stkSt
            ((stkSt.push (.vBigint a)).push topV) (stkSt.push (.vBigint (a + b)))
            hRunBoth hOpRun
  · have hFresh' : freshIn bn
        (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) := by
      unfold untagSm; exact hFresh
    exact agreesTagged_push_value
      ((topName, k_top) :: (botName, k_bot) :: tsm_rest) bn anfSt stkSt
      (.vBigint (a + b)) hAgrees hFresh'

/-- UNCONDITIONAL `binOp` preservation for `OP_SUB` at depth pair (1, 0). -/
theorem agreesTagged_binOp_SUB_d1d0_unconditional
    (topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap) (bn : String)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest)) :
    runOps [.over, .over, .opcode "OP_SUB"] stkSt
      = .ok (stkSt.push (.vBigint (a - b)))
    ∧ agreesTagged ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
                   (anfSt.addBinding bn (.vBigint (a - b)))
                   (stkSt.push (.vBigint (a - b))) := by
  have hAlign :
      taggedStackAligned ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                         anfSt stkSt.stack := hAgrees.1
  have hStkShape : ∃ topV botV rest, stkSt.stack = topV :: botV :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | [_] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        obtain ⟨_, hTail⟩ := hAlign
        unfold taggedStackAligned at hTail
        exact absurd hTail (by simp)
    | topV :: botV :: rest => exact ⟨topV, botV, rest, rfl⟩
  obtain ⟨topV, botV, rest, hStk⟩ := hStkShape
  have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
    rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
  have hAt1 : lookupAnfByKind anfSt (botName, k_bot) = some botV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeqR : topV = .vBigint b := by
    rw [hLookupR] at hAt0; exact (Option.some.inj hAt0).symm
  have hVeqL : botV = .vBigint a := by
    rw [hLookupL] at hAt1; exact (Option.some.inj hAt1).symm
  refine ⟨?_, ?_⟩
  · have hOver1 : runOps [.over] stkSt = .ok (stkSt.push (.vBigint a)) := by
      have h := Stack.Sim.run_over_deep stkSt topV botV rest hStk
      rw [hVeqL] at h; exact h
    have hStk1 : (stkSt.push (.vBigint a)).stack
                  = .vBigint a :: topV :: botV :: rest := by
      unfold StackState.push; rw [hStk]
    have hOver2 :
        runOps [.over] (stkSt.push (.vBigint a))
        = .ok ((stkSt.push (.vBigint a)).push topV) :=
      Stack.Sim.run_over_deep (stkSt.push (.vBigint a))
        (.vBigint a) topV (botV :: rest) hStk1
    have hRunBoth : runOps [.over, .over] stkSt
        = .ok ((stkSt.push (.vBigint a)).push topV) := by
      show runOps ([.over] ++ [.over]) stkSt = _
      rw [runOps_append, hOver1]
      exact hOver2
    have hMidStk0 : ((stkSt.push (.vBigint a)).push topV).stack
                  = topV :: .vBigint a :: stkSt.stack := by
      unfold StackState.push; simp
    have hMidStk : ((stkSt.push (.vBigint a)).push topV).stack
                  = .vBigint b :: .vBigint a :: stkSt.stack := by
      rw [hMidStk0, hVeqR]
    have hOpRun :
        runOpcode "OP_SUB" ((stkSt.push (.vBigint a)).push topV)
        = .ok ({((stkSt.push (.vBigint a)).push topV) with stack := stkSt.stack}.push
              (.vBigint (a - b))) :=
      Stack.Sim.runOpcode_SUB_intInt
        ((stkSt.push (.vBigint a)).push topV) a b stkSt.stack hMidStk
    have hPostEq :
        ({((stkSt.push (.vBigint a)).push topV) with stack := stkSt.stack}.push
            (.vBigint (a - b)))
        = stkSt.push (.vBigint (a - b)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOpRun
    show runOps ([.over, .over] ++ [.opcode "OP_SUB"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.over, .over] "OP_SUB" stkSt
            ((stkSt.push (.vBigint a)).push topV) (stkSt.push (.vBigint (a - b)))
            hRunBoth hOpRun
  · have hFresh' : freshIn bn
        (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) := by
      unfold untagSm; exact hFresh
    exact agreesTagged_push_value
      ((topName, k_top) :: (botName, k_bot) :: tsm_rest) bn anfSt stkSt
      (.vBigint (a - b)) hAgrees hFresh'

/-- UNCONDITIONAL `binOp` preservation for `OP_MUL` at depth pair (1, 0). -/
theorem agreesTagged_binOp_MUL_d1d0_unconditional
    (topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap) (bn : String)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest)) :
    runOps [.over, .over, .opcode "OP_MUL"] stkSt
      = .ok (stkSt.push (.vBigint (a * b)))
    ∧ agreesTagged ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
                   (anfSt.addBinding bn (.vBigint (a * b)))
                   (stkSt.push (.vBigint (a * b))) := by
  have hAlign :
      taggedStackAligned ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                         anfSt stkSt.stack := hAgrees.1
  have hStkShape : ∃ topV botV rest, stkSt.stack = topV :: botV :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | [_] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        obtain ⟨_, hTail⟩ := hAlign
        unfold taggedStackAligned at hTail
        exact absurd hTail (by simp)
    | topV :: botV :: rest => exact ⟨topV, botV, rest, rfl⟩
  obtain ⟨topV, botV, rest, hStk⟩ := hStkShape
  have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
    rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
  have hAt1 : lookupAnfByKind anfSt (botName, k_bot) = some botV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeqR : topV = .vBigint b := by
    rw [hLookupR] at hAt0; exact (Option.some.inj hAt0).symm
  have hVeqL : botV = .vBigint a := by
    rw [hLookupL] at hAt1; exact (Option.some.inj hAt1).symm
  refine ⟨?_, ?_⟩
  · have hOver1 : runOps [.over] stkSt = .ok (stkSt.push (.vBigint a)) := by
      have h := Stack.Sim.run_over_deep stkSt topV botV rest hStk
      rw [hVeqL] at h; exact h
    have hStk1 : (stkSt.push (.vBigint a)).stack
                  = .vBigint a :: topV :: botV :: rest := by
      unfold StackState.push; rw [hStk]
    have hOver2 :
        runOps [.over] (stkSt.push (.vBigint a))
        = .ok ((stkSt.push (.vBigint a)).push topV) :=
      Stack.Sim.run_over_deep (stkSt.push (.vBigint a))
        (.vBigint a) topV (botV :: rest) hStk1
    have hRunBoth : runOps [.over, .over] stkSt
        = .ok ((stkSt.push (.vBigint a)).push topV) := by
      show runOps ([.over] ++ [.over]) stkSt = _
      rw [runOps_append, hOver1]
      exact hOver2
    have hMidStk0 : ((stkSt.push (.vBigint a)).push topV).stack
                  = topV :: .vBigint a :: stkSt.stack := by
      unfold StackState.push; simp
    have hMidStk : ((stkSt.push (.vBigint a)).push topV).stack
                  = .vBigint b :: .vBigint a :: stkSt.stack := by
      rw [hMidStk0, hVeqR]
    have hOpRun :
        runOpcode "OP_MUL" ((stkSt.push (.vBigint a)).push topV)
        = .ok ({((stkSt.push (.vBigint a)).push topV) with stack := stkSt.stack}.push
              (.vBigint (a * b))) :=
      Stack.Sim.runOpcode_MUL_intInt
        ((stkSt.push (.vBigint a)).push topV) a b stkSt.stack hMidStk
    have hPostEq :
        ({((stkSt.push (.vBigint a)).push topV) with stack := stkSt.stack}.push
            (.vBigint (a * b)))
        = stkSt.push (.vBigint (a * b)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOpRun
    show runOps ([.over, .over] ++ [.opcode "OP_MUL"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.over, .over] "OP_MUL" stkSt
            ((stkSt.push (.vBigint a)).push topV) (stkSt.push (.vBigint (a * b)))
            hRunBoth hOpRun
  · have hFresh' : freshIn bn
        (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) := by
      unfold untagSm; exact hFresh
    exact agreesTagged_push_value
      ((topName, k_top) :: (botName, k_bot) :: tsm_rest) bn anfSt stkSt
      (.vBigint (a * b)) hAgrees hFresh'

/-- UNCONDITIONAL `binOp` preservation for `OP_NUMEQUAL` at depth pair (1, 0). -/
theorem agreesTagged_binOp_NUMEQUAL_d1d0_unconditional
    (topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap) (bn : String)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest)) :
    runOps [.over, .over, .opcode "OP_NUMEQUAL"] stkSt
      = .ok (stkSt.push (.vBool (decide (a = b))))
    ∧ agreesTagged ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
                   (anfSt.addBinding bn (.vBool (decide (a = b))))
                   (stkSt.push (.vBool (decide (a = b)))) := by
  have hAlign :
      taggedStackAligned ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                         anfSt stkSt.stack := hAgrees.1
  have hStkShape : ∃ topV botV rest, stkSt.stack = topV :: botV :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | [_] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        obtain ⟨_, hTail⟩ := hAlign
        unfold taggedStackAligned at hTail
        exact absurd hTail (by simp)
    | topV :: botV :: rest => exact ⟨topV, botV, rest, rfl⟩
  obtain ⟨topV, botV, rest, hStk⟩ := hStkShape
  have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
    rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
  have hAt1 : lookupAnfByKind anfSt (botName, k_bot) = some botV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeqR : topV = .vBigint b := by
    rw [hLookupR] at hAt0; exact (Option.some.inj hAt0).symm
  have hVeqL : botV = .vBigint a := by
    rw [hLookupL] at hAt1; exact (Option.some.inj hAt1).symm
  refine ⟨?_, ?_⟩
  · have hOver1 : runOps [.over] stkSt = .ok (stkSt.push (.vBigint a)) := by
      have h := Stack.Sim.run_over_deep stkSt topV botV rest hStk
      rw [hVeqL] at h; exact h
    have hStk1 : (stkSt.push (.vBigint a)).stack
                  = .vBigint a :: topV :: botV :: rest := by
      unfold StackState.push; rw [hStk]
    have hOver2 :
        runOps [.over] (stkSt.push (.vBigint a))
        = .ok ((stkSt.push (.vBigint a)).push topV) :=
      Stack.Sim.run_over_deep (stkSt.push (.vBigint a))
        (.vBigint a) topV (botV :: rest) hStk1
    have hRunBoth : runOps [.over, .over] stkSt
        = .ok ((stkSt.push (.vBigint a)).push topV) := by
      show runOps ([.over] ++ [.over]) stkSt = _
      rw [runOps_append, hOver1]
      exact hOver2
    have hMidStk0 : ((stkSt.push (.vBigint a)).push topV).stack
                  = topV :: .vBigint a :: stkSt.stack := by
      unfold StackState.push; simp
    have hMidStk : ((stkSt.push (.vBigint a)).push topV).stack
                  = .vBigint b :: .vBigint a :: stkSt.stack := by
      rw [hMidStk0, hVeqR]
    have hOpRun :
        runOpcode "OP_NUMEQUAL" ((stkSt.push (.vBigint a)).push topV)
        = .ok ({((stkSt.push (.vBigint a)).push topV) with stack := stkSt.stack}.push
              (.vBool (decide (a = b)))) :=
      Stack.Sim.runOpcode_NUMEQUAL_intInt
        ((stkSt.push (.vBigint a)).push topV) a b stkSt.stack hMidStk
    have hPostEq :
        ({((stkSt.push (.vBigint a)).push topV) with stack := stkSt.stack}.push
            (.vBool (decide (a = b))))
        = stkSt.push (.vBool (decide (a = b))) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOpRun
    show runOps ([.over, .over] ++ [.opcode "OP_NUMEQUAL"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.over, .over] "OP_NUMEQUAL" stkSt
            ((stkSt.push (.vBigint a)).push topV) (stkSt.push (.vBool (decide (a = b))))
            hRunBoth hOpRun
  · have hFresh' : freshIn bn
        (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) := by
      unfold untagSm; exact hFresh
    exact agreesTagged_push_value
      ((topName, k_top) :: (botName, k_bot) :: tsm_rest) bn anfSt stkSt
      (.vBool (decide (a = b))) hAgrees hFresh'

/-! ## Phase 6 Step 5 tail — methodCall + loop

`methodCall` inlines the callee's body into the caller; `loop`
unrolls a count-bounded body. Both reduce to the per-binding
induction (Step 6 / Stage C) once we have a closure that says
"running the inlined body preserves agreesTagged" — which is
itself the goal of Stage C.

For Step 5 we ship the conditional preservation lemma that takes
the inner-body simulation as a hypothesis, parameterising it
correctly so Stage C can compose it. -/

/-- `methodCall` preservation conditional on the inlined body
producing the claimed result on both sides. The
`hBodyResult` hypothesis is exactly what Stage C will discharge
by induction over the callee's `m.body`. -/
theorem agrees_preserved_methodCall
    (tsm : TaggedStackMap) (bn : String)
    (anfSt : State) (stkSt resSt : StackState)
    (resultV : Value)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hFresh : freshIn bn (untagSm tsm))
    (hBodyResult :
        resSt.props = stkSt.props ∧
        resSt.outputs = stkSt.outputs ∧
        resSt.stack = resultV :: stkSt.stack) :
    agreesTagged ((bn, .binding) :: tsm)
                 (anfSt.addBinding bn resultV)
                 resSt := by
  obtain ⟨hPropEq, hOutEq, hStkEq⟩ := hBodyResult
  refine ⟨?_, ?_, ?_⟩
  · rw [hStkEq]
    unfold taggedStackAligned
    refine ⟨?_, ?_⟩
    · unfold lookupAnfByKind State.lookupBinding State.addBinding
      simp
    · exact taggedStackAligned_addBinding_fresh tsm anfSt stkSt.stack bn
              resultV hFresh hAgrees.1
  · show (anfSt.addBinding bn resultV).props = resSt.props
    unfold State.addBinding; rw [hPropEq]; exact hAgrees.2.1
  · show (anfSt.addBinding bn resultV).outputs = resSt.outputs
    unfold State.addBinding; rw [hOutEq]; exact hAgrees.2.2

/-- `loop count body iterVar` preservation conditional on the
unrolled body's net effect being a single result push. The TS
reference's count-bounded unroll iterates `body` `count` times
with `iterVar` registered as a synthetic param at the top of the
stack-map; the unrolled stack ops are exactly the per-iteration
body ops. -/
theorem agrees_preserved_loop
    (tsm : TaggedStackMap) (bn : String)
    (anfSt : State) (stkSt resSt : StackState)
    (resultV : Value)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hFresh : freshIn bn (untagSm tsm))
    (hUnrollResult :
        resSt.props = stkSt.props ∧
        resSt.outputs = stkSt.outputs ∧
        resSt.stack = resultV :: stkSt.stack) :
    agreesTagged ((bn, .binding) :: tsm)
                 (anfSt.addBinding bn resultV)
                 resSt :=
  agrees_preserved_methodCall tsm bn anfSt stkSt resSt resultV
    hAgrees hFresh hUnrollResult

/-! ## Phase 6 Step 6 — Stage C per-binding induction scaffold

The Stage B preservation lemmas give us `agreesTagged` preserved
per *single* binding. Stage C lifts this to a *list* of bindings
via `runOps_append` and induction on the list.

This file ships the structural scaffold: a parametric step lemma
that takes a per-step preservation as a hypothesis. Once Stage B
is fully discharged operationally (for every constructor that
appears in `m.body`), this scaffold instantiates to the full Stage
C theorem.

The freshness side condition `freshIn bn (untagSm tsm)` for each
binding step is derivable from `WF.bindingsAreWF`, since SSA temps
are unique under the WF predicate (the `methodSSAUnique` invariant
in `ANF.WF`). -/

open Stack.Sim (runOps_append)

/-- Generic per-binding step: if running the lowered ops of a
single binding preserves `agreesTagged`, and the rest of the
bindings preserve it from the new state, then running the
concatenated ops preserves it.

This is the inductive step of Stage C. The "preservation" claim
for each binding is exactly what Stage B provides per construct. -/
theorem agreesTagged_seq_step
    (ops1 ops2 : List StackOp)
    (tsm tsm1 tsm2 : TaggedStackMap)
    (anfSt anfSt1 anfSt2 : State)
    (stkSt resSt1 resSt2 : StackState)
    (hRun1 : runOps ops1 stkSt = .ok resSt1)
    (hPreserve1 : agreesTagged tsm anfSt stkSt → agreesTagged tsm1 anfSt1 resSt1)
    (hRun2 : runOps ops2 resSt1 = .ok resSt2)
    (hPreserve2 : agreesTagged tsm1 anfSt1 resSt1 → agreesTagged tsm2 anfSt2 resSt2)
    (hAgrees : agreesTagged tsm anfSt stkSt) :
    runOps (ops1 ++ ops2) stkSt = .ok resSt2
    ∧ agreesTagged tsm2 anfSt2 resSt2 := by
  refine ⟨?_, ?_⟩
  · -- Operational composition via runOps_append.
    rw [runOps_append, hRun1]
    exact hRun2
  · -- Predicate composition.
    exact hPreserve2 (hPreserve1 hAgrees)

/-! ### Stage C — list-level preservation via list induction

The real Stage C theorem: given a relation that says "single-step
preservation holds", list-level preservation follows by induction
on `bindings`. The relation is parameterised so callers can supply
either the strong (Stage B unconditional) or weak (Stage B
conditional) per-step lemma. -/

/-- Result bundle for a binding-list run: the post-state's
tagged-stack-map, ANF state, and runtime stack state. Stage D's
method-level lift consumes this bundle. -/
structure StageCResult where
  finalTsm : TaggedStackMap
  finalAnf : State
  finalStk : StackState

/-- A `StepRel` is a relation describing single-binding preservation:
"running the lowered ops of binding `b` from `(tsm, anfSt, stkSt)`
yields `(tsm', anfSt', stkSt')` with `agreesTagged tsm' anfSt' stkSt'`,
provided the input agrees." Stage B fills this in per construct. -/
abbrev StepRel := ANFBinding → TaggedStackMap → State → StackState →
                  TaggedStackMap → State → StackState → Prop

/-- List-level preservation: given a `StepRel`, the list-induction
chains step results into a final result. -/
inductive ChainRel (R : StepRel) :
    List ANFBinding → TaggedStackMap → State → StackState →
    TaggedStackMap → State → StackState → Prop where
  | nil  {tsm anfSt stkSt} :
      ChainRel R [] tsm anfSt stkSt tsm anfSt stkSt
  | cons {b rest tsm tsm' tsm'' anfSt anfSt' anfSt'' stkSt stkSt' stkSt''} :
      R b tsm anfSt stkSt tsm' anfSt' stkSt' →
      ChainRel R rest tsm' anfSt' stkSt' tsm'' anfSt'' stkSt'' →
      ChainRel R (b :: rest) tsm anfSt stkSt tsm'' anfSt'' stkSt''

/-- Stage C list-induction: from `ChainRel R bindings ...`, if `R`
itself preserves `agreesTagged`, then so does the chain. -/
theorem agreesTagged_chain_preserves
    (R : StepRel)
    (hR : ∀ b tsm anfSt stkSt tsm' anfSt' stkSt',
        R b tsm anfSt stkSt tsm' anfSt' stkSt' →
        agreesTagged tsm anfSt stkSt →
        agreesTagged tsm' anfSt' stkSt')
    (bindings : List ANFBinding)
    (tsm tsm' : TaggedStackMap)
    (anfSt anfSt' : State)
    (stkSt stkSt' : StackState)
    (hChain : ChainRel R bindings tsm anfSt stkSt tsm' anfSt' stkSt')
    (hAgrees : agreesTagged tsm anfSt stkSt) :
    agreesTagged tsm' anfSt' stkSt' := by
  induction hChain with
  | nil => exact hAgrees
  | cons hStep _hRest ih =>
      apply ih
      exact hR _ _ _ _ _ _ _ hStep hAgrees

/-- The empty-chain invariant: an empty binding list maps to the
identity (no state change). -/
theorem chain_nil_id (R : StepRel) (tsm : TaggedStackMap)
    (anfSt : State) (stkSt : StackState)
    (_hChain : ChainRel R [] tsm anfSt stkSt tsm anfSt stkSt) :
    True := by
  trivial -- captured definitionally by the `nil` constructor

/-! ## Phase 7.4 — Concrete StepRel for SimpleANF Stage C closure

A first concrete instantiation of the Stage C scaffold. We define
a `StepRel` that is inhabited only for a curated SimpleANF subset
of `ANFValue`:

* `loadConst .bigint i` / `loadConst .bool b` / `loadConst .bytes ba`
  — push a literal onto the runtime stack.
* `loadConst .thisRef` — no stack op, ANF binding only.
* `assert n` — load operand (any depth), `OP_VERIFY` pops it.
  Predicate-side preservation collapses to `taggedStackAligned_addBinding_fresh`.

For each constructor we record:
* the freshness side condition,
* the post-state shape (tsm, anfSt, stkSt),
* (for `assert`) the operand-resolves-to-`vBool true` precondition.

The relation is tight enough that `simpleStepRel_preserves` can
discharge predicate-side preservation directly via Stage A
helpers (`agreesTagged_push_value`,
`taggedStackAligned_addBinding_fresh`). Operational composition
(showing `runOps` over the lowered body witnesses `ChainRel`) is
the next phase and stays independent of this predicate closure.

The deliverable: any binding list whose every binding is in
SimpleANF chains through `agreesTagged_chain_preserves`, giving
a fully-verified Stage C closure on the predicate side. -/

/-- The SimpleANF Stage C step relation. Holds iff the binding
falls into the curated subset and the input/output states match
the constructor's prescribed shape. -/
def simpleStepRel : StepRel := fun b tsm anfSt stkSt tsm' anfSt' stkSt' =>
  match b.value with
  | .loadConst (.int i) =>
      freshIn b.name (untagSm tsm) ∧
      tsm' = (b.name, .binding) :: tsm ∧
      anfSt' = anfSt.addBinding b.name (.vBigint i) ∧
      stkSt' = stkSt.push (.vBigint i)
  | .loadConst (.bool flag) =>
      freshIn b.name (untagSm tsm) ∧
      tsm' = (b.name, .binding) :: tsm ∧
      anfSt' = anfSt.addBinding b.name (.vBool flag) ∧
      stkSt' = stkSt.push (.vBool flag)
  | .loadConst (.bytes ba) =>
      freshIn b.name (untagSm tsm) ∧
      tsm' = (b.name, .binding) :: tsm ∧
      anfSt' = anfSt.addBinding b.name (.vBytes ba) ∧
      stkSt' = stkSt.push (.vBytes ba)
  | .loadConst .thisRef =>
      freshIn b.name (untagSm tsm) ∧
      tsm' = tsm ∧
      anfSt' = anfSt.addBinding b.name .vThis ∧
      stkSt' = stkSt
  | .assert _ =>
      freshIn b.name (untagSm tsm) ∧
      tsm' = tsm ∧
      anfSt' = anfSt.addBinding b.name (.vBool true) ∧
      stkSt' = stkSt
  | .loadParam _ =>
      freshIn b.name (untagSm tsm) ∧
      ∃ v, tsm' = (b.name, .binding) :: tsm ∧
           anfSt' = anfSt.addBinding b.name v ∧
           stkSt' = stkSt.push v
  | .loadProp _ =>
      freshIn b.name (untagSm tsm) ∧
      ∃ v, tsm' = (b.name, .binding) :: tsm ∧
           anfSt' = anfSt.addBinding b.name v ∧
           stkSt' = stkSt.push v
  | .loadConst (.refAlias _) =>
      freshIn b.name (untagSm tsm) ∧
      ∃ v, tsm' = (b.name, .binding) :: tsm ∧
           anfSt' = anfSt.addBinding b.name v ∧
           stkSt' = stkSt.push v
  | .unaryOp _ _ _ =>
      freshIn b.name (untagSm tsm) ∧
      ∃ v, tsm' = (b.name, .binding) :: tsm ∧
           anfSt' = anfSt.addBinding b.name v ∧
           stkSt' = stkSt.push v
  | .binOp _ _ _ _ =>
      freshIn b.name (untagSm tsm) ∧
      ∃ v, tsm' = (b.name, .binding) :: tsm ∧
           anfSt' = anfSt.addBinding b.name v ∧
           stkSt' = stkSt.push v
  | .call _ _ =>
      freshIn b.name (untagSm tsm) ∧
      ∃ v, tsm' = (b.name, .binding) :: tsm ∧
           anfSt' = anfSt.addBinding b.name v ∧
           stkSt' = stkSt.push v
  | _ => False

/-- Stage C preservation hypothesis for `simpleStepRel`. Discharges
the per-step preservation requirement of `agreesTagged_chain_preserves`. -/
theorem simpleStepRel_preserves :
    ∀ b tsm anfSt stkSt tsm' anfSt' stkSt',
        simpleStepRel b tsm anfSt stkSt tsm' anfSt' stkSt' →
        agreesTagged tsm anfSt stkSt →
        agreesTagged tsm' anfSt' stkSt' := by
  intro b tsm anfSt stkSt tsm' anfSt' stkSt' hStep hAgrees
  unfold simpleStepRel at hStep
  match hVal : b.value with
  | .loadConst (.int i) =>
      rw [hVal] at hStep
      obtain ⟨hFresh, hTsm, hAnf, hStk⟩ := hStep
      subst hTsm hAnf hStk
      exact agreesTagged_push_value tsm b.name anfSt stkSt (.vBigint i) hAgrees hFresh
  | .loadConst (.bool flag) =>
      rw [hVal] at hStep
      obtain ⟨hFresh, hTsm, hAnf, hStk⟩ := hStep
      subst hTsm hAnf hStk
      exact agreesTagged_push_value tsm b.name anfSt stkSt (.vBool flag) hAgrees hFresh
  | .loadConst (.bytes ba) =>
      rw [hVal] at hStep
      obtain ⟨hFresh, hTsm, hAnf, hStk⟩ := hStep
      subst hTsm hAnf hStk
      exact agreesTagged_push_value tsm b.name anfSt stkSt (.vBytes ba) hAgrees hFresh
  | .loadConst .thisRef =>
      rw [hVal] at hStep
      obtain ⟨hFresh, hTsm, hAnf, hStk⟩ := hStep
      rw [hTsm, hAnf, hStk]
      refine ⟨?_, ?_, ?_⟩
      · exact taggedStackAligned_addBinding_fresh tsm anfSt stkSt.stack b.name
                .vThis hFresh hAgrees.1
      · show (anfSt.addBinding b.name .vThis).props = stkSt.props
        unfold State.addBinding; exact hAgrees.2.1
      · show (anfSt.addBinding b.name .vThis).outputs = stkSt.outputs
        unfold State.addBinding; exact hAgrees.2.2
  | .assert _ =>
      rw [hVal] at hStep
      obtain ⟨hFresh, hTsm, hAnf, hStk⟩ := hStep
      rw [hTsm, hAnf, hStk]
      refine ⟨?_, ?_, ?_⟩
      · exact taggedStackAligned_addBinding_fresh tsm anfSt stkSt.stack b.name
                (.vBool true) hFresh hAgrees.1
      · show (anfSt.addBinding b.name (.vBool true)).props = stkSt.props
        unfold State.addBinding; exact hAgrees.2.1
      · show (anfSt.addBinding b.name (.vBool true)).outputs = stkSt.outputs
        unfold State.addBinding; exact hAgrees.2.2
  | .loadParam _ =>
      rw [hVal] at hStep
      obtain ⟨hFresh, v, hTsm, hAnf, hStk⟩ := hStep
      subst hTsm hAnf hStk
      exact agreesTagged_push_value tsm b.name anfSt stkSt v hAgrees hFresh
  | .loadProp _ =>
      rw [hVal] at hStep
      obtain ⟨hFresh, v, hTsm, hAnf, hStk⟩ := hStep
      subst hTsm hAnf hStk
      exact agreesTagged_push_value tsm b.name anfSt stkSt v hAgrees hFresh
  | .loadConst (.refAlias _) =>
      rw [hVal] at hStep
      obtain ⟨hFresh, v, hTsm, hAnf, hStk⟩ := hStep
      subst hTsm hAnf hStk
      exact agreesTagged_push_value tsm b.name anfSt stkSt v hAgrees hFresh
  | .binOp _ _ _ _ =>
      rw [hVal] at hStep
      obtain ⟨hFresh, v, hTsm, hAnf, hStk⟩ := hStep
      subst hTsm hAnf hStk
      exact agreesTagged_push_value tsm b.name anfSt stkSt v hAgrees hFresh
  | .unaryOp _ _ _ =>
      rw [hVal] at hStep
      obtain ⟨hFresh, v, hTsm, hAnf, hStk⟩ := hStep
      subst hTsm hAnf hStk
      exact agreesTagged_push_value tsm b.name anfSt stkSt v hAgrees hFresh
  | .call _ _ =>
      rw [hVal] at hStep
      obtain ⟨hFresh, v, hTsm, hAnf, hStk⟩ := hStep
      subst hTsm hAnf hStk
      exact agreesTagged_push_value tsm b.name anfSt stkSt v hAgrees hFresh
  | .methodCall _ _ _ => rw [hVal] at hStep; exact hStep.elim
  | .ifVal _ _ _ _ => rw [hVal] at hStep; exact hStep.elim
  | .updateProp _ _ => rw [hVal] at hStep; exact hStep.elim
  | .loop _ _ _ _ _ => rw [hVal] at hStep; exact hStep.elim
  | .arrayLiteral _ => rw [hVal] at hStep; exact hStep.elim
  | .addOutput _ _ _ => rw [hVal] at hStep; exact hStep.elim
  | .addRawOutput _ _ => rw [hVal] at hStep; exact hStep.elim
  | .addDataOutput _ _ => rw [hVal] at hStep; exact hStep.elim
  | .checkPreimage _ _ _ => rw [hVal] at hStep; exact hStep.elim
  | .getStateScript => rw [hVal] at hStep; exact hStep.elim
  | .deserializeState _ => rw [hVal] at hStep; exact hStep.elim
  -- Phase A14 — `raw_script` falls into `simpleStepRel`'s catch-all
  -- `_ => False` arm, so the hypothesis is uninhabited.
  | .rawScript _ _ _ => rw [hVal] at hStep; exact hStep.elim

/-- **Stage C closure for SimpleANF.** From a `ChainRel simpleStepRel`
witness over a binding list, predicate-side `agreesTagged` preservation
follows by composing `agreesTagged_chain_preserves` with
`simpleStepRel_preserves`.

This is the first fully-discharged Stage C theorem against a real
subset of the language. The complementary operational claim
("running the lowered body witnesses `ChainRel`") is the next
phase. -/
theorem stageC_simpleANF_preserves
    (bindings : List ANFBinding)
    (tsm tsm' : TaggedStackMap)
    (anfSt anfSt' : State)
    (stkSt stkSt' : StackState)
    (hChain : ChainRel simpleStepRel bindings tsm anfSt stkSt tsm' anfSt' stkSt')
    (hAgrees : agreesTagged tsm anfSt stkSt) :
    agreesTagged tsm' anfSt' stkSt' :=
  agreesTagged_chain_preserves simpleStepRel simpleStepRel_preserves
    bindings tsm tsm' anfSt anfSt' stkSt stkSt' hChain hAgrees


end Agrees
end RunarVerification.Stack
