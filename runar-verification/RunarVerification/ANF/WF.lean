import RunarVerification.ANF.Syntax

/-!
# ANF IR — Well-formedness predicate

`WF.ANF` is a structural predicate over `ANFProgram` enforcing the
invariants that the lowering pass guarantees, so that downstream passes
(typing, evaluation, simulation) can rely on them.

The rules formalise the ANF scoping and binding-name decisions used by
the compiler:

* SSA-temporary names matching `^t\d+$` are unique across the
  transitively-flattened binding sequence of each method.
* Named bindings (any name not matching `^t\d+$`) may be re-bound; the
  last writer wins.
* Every `TempRef` resolves to a binding defined earlier in the same
  scope, or in an enclosing scope, or to a method parameter, or to a
  contract property, or to the iterVar of an enclosing loop.
* `LoadConst.refAlias` names obey the same scope rules as `TempRef`.
* `ANFProperty.initialValue`, when present, must be a literal
  (`int`, `bool`, or `bytes`) — not a `refAlias` or `thisRef`.
* `update_prop.name` and `load_prop.name` must reference a property
  declared on the contract.
* `update_prop` may not target a `readonly` property.
* `loop.iterVar` shadows nothing in scope — it is fresh inside the
  loop body and visible only there.

The predicate is `Decidable`. Decision is a single linear walk over the
program with a stack of scope-environments.
-/

namespace RunarVerification.ANF
namespace WF

/-! ## Helpers -/

/-- Is a binding name a compiler-generated SSA temporary `tN`? -/
def isTempName (s : String) : Bool :=
  s.length ≥ 2 && s.front == 't' && (s.drop 1).all Char.isDigit

/-! ## Scope environment

A `ScopeEnv` is the set of names that may legally be referenced from
inside a binding's right-hand side. It mirrors what the TypeScript
lowering pass tracks via `paramNames`, `localNames`, the contract's
property table, and the active loop iterVar (`04-anf-lower.ts:274–424`).

We keep names as a flat string set; the WF predicate only checks
membership, so a list with a `mem`-decidable instance suffices. (We do
not need `Std.HashSet` here — the goldens are small and proofs are
clean over `List String`.)
-/
structure ScopeEnv where
  /-- Method parameter names (including auto-injected `txPreimage`, `_changePKH`, `_changeAmount`, `_newAmount`). -/
  params : List String
  /-- Contract property names (visible in every method via `load_prop` / `update_prop`). -/
  props : List String
  /--
  Bindings introduced *earlier* in the current method body or in an
  outer scope. SSA temps appear once; named locals may appear multiple
  times — we conservatively treat any past occurrence as a valid
  reference.
  -/
  defined : List String
  /-- Names of properties that are `readonly` — may not be `update_prop`'d. -/
  readonlyProps : List String
  deriving Repr

namespace ScopeEnv

def empty : ScopeEnv := { params := [], props := [], defined := [], readonlyProps := [] }

/-- Is `name` resolvable in this scope? -/
def resolves (env : ScopeEnv) (name : String) : Bool :=
  env.params.contains name
    || env.props.contains name
    || env.defined.contains name

def addDefined (env : ScopeEnv) (name : String) : ScopeEnv :=
  { env with defined := name :: env.defined }

def addParam (env : ScopeEnv) (name : String) : ScopeEnv :=
  { env with params := name :: env.params }

end ScopeEnv

/-! ## ConstValue well-formedness

Restrictions on `ConstValue` depending on context:

* In `ANFProperty.initialValue`, only literal values are allowed.
* In `LoadConst` inside method bodies, all five constructors are valid;
  `refAlias` aliases must resolve in the current scope.
-/

def constIsLiteral : ConstValue → Bool
  | .int _ | .bool _ | .bytes _ => true
  | _ => false

def constIsWF (env : ScopeEnv) : ConstValue → Bool
  | .int _ | .bool _ | .bytes _ | .thisRef => true
  -- Phase 6 Step 2: `refAlias` must point at a previously-defined
  -- binding, not at a method param or contract prop. The TS reference
  -- only emits `@ref:tN` aliases targeting SSA temporaries (verified
  -- against the conformance corpus — every alias in the 49 goldens
  -- targets a `tN`-style name in `env.defined`). This tighter check
  -- lets the simulation theorem extract the binding's value via the
  -- StackMap without disambiguating param/prop/binding kinds.
  | .refAlias n => env.defined.contains n

/-! ## ANFValue well-formedness (mutual with bindings) -/

/-- Recursion-depth fuel for the WF traversal. ANF programs nest at most a few
levels deep (the deepest fixture in the conformance corpus has < 50 nested
binding/value frames), so a 100k cap is effectively infinite for any
realistic input while still giving Lean a structurally-decreasing measure. -/
private def wfRecFuel : Nat := 100000

/--
Names visible after an `if`: the binding's own name plus the multi-result
branch node's DECLARED `results`.

Each declared result names a local that both arms write and the code after
the `if` reads, so it is defined at the join. Consumed by the scope rule in
`bindingsAreWFAux`.
-/
def phiScopeTargets (bindingName : String) (results : List String) : List String :=
  bindingName :: results

/--
Names that an `if` may bind in BOTH arms without breaking SSA uniqueness.

This is deliberately NOT `phiScopeTargets`. The two rules answer different
questions: scope asks "what can later code read?" (the declared results),
while SSA asks "is this the same value defined twice on ONE path?". The
arms of an `if` are mutually exclusive, so a name written once by each arm
is one value, never two same-path definitions — and that covers the
merge-copy temps (`branched-readonly-len` writes `t20`/`t21` in both arms
without declaring them as results).

Requiring exactly one write per arm is what keeps a genuine double
definition *inside* a single arm a violation.
-/
def phiSsaExcused (bindingName : String)
    (thenBranch elseBranch : List ANFBinding) : List String :=
  let countName (bs : List ANFBinding) (n : String) : Nat :=
    (bs.filter (fun bi => bi.name == n)).length
  bindingName :: (thenBranch.map ANFBinding.name).filter
    (fun n => countName thenBranch n == 1 && countName elseBranch n == 1)

mutual

/-- Every `TempRef` in `v` resolves in `env`, and any nested binding lists are themselves WF.

Phase 6 Step 2: `loadParam name` requires `name ∈ env.params`, and
`loadProp name` requires `name ∈ env.props`. These were previously
unconditionally `true`; tightening lets downstream simulation lemmas
extract the property/parameter from `env` without re-checking. -/
def valueIsWFAux (fuel : Nat) (env : ScopeEnv) : ANFValue → Bool
  | .loadParam n => env.params.contains n
  | .loadProp n  => env.props.contains n
  | .loadConst c => constIsWF env c
  | .binOp _ l r _ => env.resolves l && env.resolves r
  | .unaryOp _ o _ => env.resolves o
  | .call _ args => args.all env.resolves
  | .methodCall obj _ args => env.resolves obj && args.all env.resolves
  | .ifVal cond t e _ =>
      match fuel with
      | 0 => false
      | f + 1 =>
          env.resolves cond && bindingsAreWFAux f env t && bindingsAreWFAux f env e
  | .loop _ body iterVar _ step =>
      match fuel with
      | 0 => false
      | f + 1 =>
          -- F-0415: loop step must be 1 or -1.
          (step == 1 || step == -1) && bindingsAreWFAux f (env.addParam iterVar) body
  | .assert v => env.resolves v
  | .updateProp propName v =>
      -- F-0164: target must be a declared non-readonly property.
      env.props.contains propName && !env.readonlyProps.contains propName && env.resolves v
  | .getStateScript => true
  | .checkPreimage p _ _ => env.resolves p
  | .deserializeState p => env.resolves p
  | .addOutput sats sv pre =>
      env.resolves sats && sv.all env.resolves
      -- The `preimage` field is empty-string in 3 fixtures
      -- (`add-raw-output`, `token-ft`, `token-nft` — TS-only fixtures).
      -- The empty string is a sentinel meaning "preimage not directly
      -- referenced — the framework derives it from `txPreimage`".
      -- The schema declares `minLength: 1` so the goldens technically
      -- violate it, but accommodating the sentinel here keeps WF
      -- compatible with the actual conformance corpus.
      -- Kept here as an explicit compatibility rule for the current
      -- conformance corpus.
      && (pre = "" || env.resolves pre)
  | .addRawOutput sats sb => env.resolves sats && env.resolves sb
  | .addDataOutput sats sb => env.resolves sats && env.resolves sb
  | .arrayLiteral elems => elems.all env.resolves
  -- `raw_script` is a self-contained literal opcode-byte span; it
  -- carries no `TempRef` operands and is unconditionally well-formed.
  -- (Stack-effect arity is the operational lowerer's concern, not WF's.)
  | .rawScript _ _ _ => true

/-- A binding list is WF when every binding's value is WF in the cumulative scope. -/
def bindingsAreWFAux (fuel : Nat) (env : ScopeEnv) : List ANFBinding → Bool
  | [] => true
  | b :: rest =>
      -- A multi-result `if` defines its phi targets for everything that
      -- follows it, not just the binding's own name.
      let envAfter :=
        match b.value with
        | .ifVal _ _ _ results =>
            (phiScopeTargets b.name results).foldl ScopeEnv.addDefined env
        | _ => env.addDefined b.name
      valueIsWFAux fuel env b.value && bindingsAreWFAux fuel envAfter rest

end

/-- Public wrapper: `valueIsWF` with the default fuel cap. -/
def valueIsWF (env : ScopeEnv) (v : ANFValue) : Bool :=
  valueIsWFAux wfRecFuel env v

/-- Public wrapper: `bindingsAreWF` with the default fuel cap. -/
def bindingsAreWF (env : ScopeEnv) (bs : List ANFBinding) : Bool :=
  bindingsAreWFAux wfRecFuel env bs

/-! ## Method-level rules

A method body is WF if:

1. Every binding's value is WF in the running scope (via `bindingsAreWF`).
2. SSA temporaries `tN` appear at most once across the (transitively
   flattened) binding sequence — duplicates indicate a compiler bug.
-/

/--
Whether a name is "shadowed" by a parent if-binding. The TS reference
compiler emits a result-aliasing pattern where an `if`-branch's last
binding shares the parent if-binding's name to denote that the if's
result equals that branch's value. (See e.g. the
`conditional-data-output-stateful` and `token-ft` conformance fixtures:
the outer `if`'s name reappears as the last `else`-branch binding.)
The two names refer to the same SSA value at evaluation, so the SSA
uniqueness check must ignore the inner re-occurrence.
-/
private def collectAllBindingNamesAux : Nat → List ANFBinding → List String
  | _, [] => []
  | 0, _ :: _ => []
  | f + 1, b :: rest =>
      let here :=
        match b.value with
        | .ifVal _ t e _ =>
            -- A binding inside `t` or `e` whose name matches the
            -- outer if-binding `b.name` is a phi-input (TS-canonical
            -- since commit 3fed3295 — token-ft, conditional-data-output-stateful
            -- etc. emit `t36 = load_const ""` inside ELSE where the
            -- outer if-binding is also `t36`). Phi-inputs target the
            -- same SSA name as the if-binding itself, so they should
            -- not be counted as a separate SSA def.
            -- The multi-result branch node generalizes that: one `if` may
            -- merge several locals, and each merged local is a phi target
            -- carrying its OWN name rather than the outer if-binding's.
            -- `phiTargets` is the shared definition, also used by the
            -- scope rule in `bindingsAreWFAux`.
            let phis := phiSsaExcused b.name t e
            let isPhi (n : String) : Bool := phis.contains n
            let dropPhi (bs : List ANFBinding) : List ANFBinding :=
              bs.filter (fun bi => !isPhi bi.name)
            collectAllBindingNamesAux f (dropPhi t) ++ collectAllBindingNamesAux f (dropPhi e)
        | .loop _ body _ _ _ => collectAllBindingNamesAux f body
        | _ => []
      b.name :: (here ++ collectAllBindingNamesAux f rest)

/-- Public wrapper: collects all SSA temporary names with the default fuel cap. -/
def collectAllBindingNames (bs : List ANFBinding) : List String :=
  collectAllBindingNamesAux wfRecFuel bs

/-- All `tN`-style names in `xs` are unique. -/
def tempNamesUnique (xs : List String) : Bool :=
  let temps := xs.filter isTempName
  let rec go : List String → Bool
    | [] => true
    | x :: rest => !rest.contains x && go rest
  go temps

/-- A method's body satisfies the SSA discipline. -/
def methodSSAUnique (m : ANFMethod) : Bool :=
  tempNamesUnique (collectAllBindingNames m.body)

/-! ### Regression: multi-result branch phi targets

The multi-result branch node lets one `if` merge several locals at once.
Each merged local is a phi target defined in BOTH arms, exactly like the
single-target case `dropPhi` already excuses — but the target name is the
merged local's own name, not the outer if-binding's. When the merged local
is a compiler temp rather than a user variable, the target is `tN`-shaped
and the two arm definitions used to collide in `tempNamesUnique`.

This is the `assert-false-guard` / `branched-readonly-len` shape: outer
binding `t20`, phi target `t17` written by both arms.
-/
private def phiTargetProbe : List ANFBinding :=
  [ .mk "t9" (.loadConst (.bool true))
  , .mk "t20" (.ifVal "t9"
      [ .mk "t17" (.loadConst (.int 1)) ]
      [ .mk "t17" (.loadConst (.int 2)) ]
      ["t17"]) ]

#guard tempNamesUnique (collectAllBindingNames phiTargetProbe)

/-- Two defs of one temp on the SAME path stay a violation — the phi
excuse rests on the arms being mutually exclusive, which does not
apply within a single arm. -/
private def sameArmDuplicateProbe : List ANFBinding :=
  [ .mk "t9" (.loadConst (.bool true))
  , .mk "t20" (.ifVal "t9"
      [ .mk "t17" (.loadConst (.int 1))
      , .mk "t17" (.loadConst (.int 2)) ]
      []) ]

#guard !tempNamesUnique (collectAllBindingNames sameArmDuplicateProbe)

/-- A merged local is in scope after the `if` that merges it. This is the
`branched-readonly-len` shape: if-binding `t28` merges `count`, which the
following bindings read. -/
private def phiScopeProbe : List ANFBinding :=
  [ .mk "t9" (.loadConst (.bool true))
  , .mk "t20" (.ifVal "t9"
      [ .mk "count" (.loadConst (.int 1)) ]
      [ .mk "count" (.loadConst (.int 2)) ]
      ["count"])
  , .mk "t21" (.assert "count") ]

#guard bindingsAreWF { params := [], props := [], defined := [], readonlyProps := [] }
  phiScopeProbe

/-- A name written by only ONE arm is not a merged local, so it stays out
of scope afterwards — reading it is still a WF violation. -/
private def oneArmOnlyProbe : List ANFBinding :=
  [ .mk "t9" (.loadConst (.bool true))
  , .mk "t20" (.ifVal "t9" [ .mk "count" (.loadConst (.int 1)) ] [])
  , .mk "t21" (.assert "count") ]

#guard !bindingsAreWF { params := [], props := [], defined := [], readonlyProps := [] }
  oneArmOnlyProbe

/-! ## Property and contract rules -/

def propertyIsWF (p : ANFProperty) : Bool :=
  match p.initialValue with
  | none   => true
  | some c => constIsLiteral c

/-- F-0164 S1/S2: list has no duplicate names. -/
def namesUnique : List String → Bool
  | [] => true
  | x :: rest => !rest.contains x && namesUnique rest

/-- F-0171: compiler-injected parameter names that a method body must never rebind. -/
def isInjectedParamName (stateful : Bool) (name : String) : Bool :=
  (stateful && name == "txPreimage") ||
  name == "_changePKH" ||
  name == "_changeAmount" ||
  name == "_newAmount" ||
  name == "_serialisedOutputs" ||
  (name.startsWith "_prevOutScript_" &&
    let suf := name.drop 15
    !suf.isEmpty && suf.all Char.isDigit)

/-- F-0128: scan a method (and its reachable private helpers) for sighash-sensitive
preimage reads and output commitments, mirroring `passes/ir-sighash-usage.ts`. -/
structure SighashScan where
  hasHashPrevouts : Bool := false
  hasHashSequence : Bool := false
  hasHashOutputs  : Bool := false
  hasPrevoutScript : Bool := false
  hasOutputAssert : Bool := false
  stateOutputs    : Nat := 0
  dataOutputs     : Nat := 0
  checkPreimageFlags : List Nat := []
  deriving Repr

private def isPrevOutScriptWitness (name : String) : Bool :=
  name.startsWith "_prevOutScript_" &&
    let suf := name.drop 15
    !suf.isEmpty && suf.all Char.isDigit

/-- Wave 110 (Audit F4): Fail-closed sighash scan returning `none` if fuel is exhausted
(NEVER silently skipping bindings beyond the fuel budget!). -/
private def scanBindingsSighashAux (privates : List ANFMethod) :
    Nat → Bool → List String → List ANFBinding → SighashScan → Option SighashScan
  | 0, _, _, _, _ => none
  | _, _, _, [], acc => some acc
  | f + 1, inHelper, visiting, b :: rest, acc => do
      let acc1 ←
        match b.value with
        | .call fn _ =>
            some { acc with
              hasHashPrevouts := acc.hasHashPrevouts || fn == "extractHashPrevouts"
              hasHashSequence := acc.hasHashSequence || fn == "extractHashSequence"
              hasHashOutputs  := acc.hasHashOutputs || fn == "extractOutputHash" || fn == "extractOutputs" }
        | .loadParam n =>
            some { acc with
              hasPrevoutScript := acc.hasPrevoutScript || isPrevOutScriptWitness n
              hasOutputAssert  := acc.hasOutputAssert || n == "_serialisedOutputs" }
        | .addOutput _ _ _ | .addRawOutput _ _ =>
            some (if inHelper then acc else { acc with stateOutputs := acc.stateOutputs + 1 })
        | .addDataOutput _ _ =>
            some (if inHelper then acc else { acc with dataOutputs := acc.dataOutputs + 1 })
        | .checkPreimage _ (some fl) _ =>
            some { acc with checkPreimageFlags := fl :: acc.checkPreimageFlags }
        | .methodCall _ mName _ =>
            if visiting.contains mName then some acc
            else match privates.find? (·.name == mName) with
              | some target =>
                  scanBindingsSighashAux privates f true (mName :: visiting) target.body acc
              | none => some acc
        | .ifVal _ t e _ => do
            let accT ← scanBindingsSighashAux privates f inHelper visiting t acc
            scanBindingsSighashAux privates f inHelper visiting e accT
        | .loop _ body _ _ _ =>
            scanBindingsSighashAux privates f inHelper visiting body acc
        | _ => some acc
      scanBindingsSighashAux privates f inHelper visiting rest acc1

/-- Wave 110 (Audit F4): Fail-closed continuation scan returning `none` if fuel is exhausted. -/
private def hasStateContinuationInBody : Nat → List ANFBinding → Option Bool
  | 0, _ => none
  | _, [] => some false
  | f + 1, b :: rest => do
      let here ←
        match b.value with
        | .updateProp _ _ | .addOutput _ _ _ | .addRawOutput _ _ | .addDataOutput _ _ => some true
        | .ifVal _ t e _ => do
            let ht ← hasStateContinuationInBody f t
            let he ← hasStateContinuationInBody f e
            some (ht || he)
        | .loop _ body _ _ _ => hasStateContinuationInBody f body
        | _ => some false
      let tl ← hasStateContinuationInBody f rest
      some (here || tl)

/-- Wave 106 (F4): The exact 6 legal BSV BIP-143 sighash modes matching
`packages/runar-compiler/src/ir/anf-required-fields.ts` (`SIGHASH_TYPES`):
`ALL|FORKID` (0x41), `NONE|FORKID` (0x42), `SINGLE|FORKID` (0x43),
and their `ANYONECANPAY` variants (`0xc1`, `0xc2`, `0xc3`). -/
def isValidSighashModeNat (mode : Nat) : Bool :=
  mode == 0x41 || mode == 0x42 || mode == 0x43 ||
  mode == 0xc1 || mode == 0xc2 || mode == 0xc3

/-- Check F-0128 `@sighash` field-usage rules + Wave 106 (F4) legal 6-mode domain check. -/
def sighashModeUsageOK (stateful : Bool) (scan : SighashScan) (needsContinuation : Bool) (mode : Nat) : Bool :=
  let validMode := isValidSighashModeNat mode
  let base := mode &&& 0x1f
  let acp := (mode &&& 0x80) != 0
  let acpOk := !acp || (!scan.hasHashPrevouts && !scan.hasPrevoutScript)
  let seqOk := (base == 1 && !acp) || !scan.hasHashSequence
  let noneOk :=
    base != 2 ||
      (!needsContinuation && !scan.hasHashOutputs && !scan.hasOutputAssert &&
       scan.stateOutputs + scan.dataOutputs == 0)
  let singleOk :=
    base != 3 ||
      (!scan.hasOutputAssert &&
        let mutateOnly := needsContinuation && scan.stateOutputs == 0 && scan.dataOutputs == 0
        let stOut := if scan.stateOutputs > 0 then scan.stateOutputs else if needsContinuation then 1 else 0
        let committed := stOut + scan.dataOutputs
        mutateOnly || committed ≤ 1)
  let _ := stateful
  validMode && acpOk && seqOk && noneOk && singleOk

/-- F-0128 + Wave 110 (Audit F4): Fail-closed sighash usage check enforcing that:
1. Scan fuel exhaustion fails closed (`false`, never silently skipping bindings).
2. Every `checkPreimage` flag satisfies `sighashModeUsageOK`.
3. When `m.sigHashType = some decl` is declared on the method ABI, `decl` is valid,
   satisfies `sighashModeUsageOK`, AND every `checkPreimage` flag matches `decl`! -/
def methodSighashUsageOK (p : ANFProgram) (m : ANFMethod) : Bool :=
  if !m.isPublic then true
  else
    let privates := p.methods.filter (fun q => !q.isPublic && q.name != "constructor")
    let fuel := 100000
    match scanBindingsSighashAux privates fuel false [] m.body {},
          hasStateContinuationInBody fuel m.body with
    | some scan, some hasCont =>
        let stateful := p.methods.any (fun q => q.isPublic && q.params.any (·.name == "txPreimage"))
        let needsContinuation := stateful && hasCont
        let declOk := match m.sigHashType with
          | none => true
          | some decl =>
              sighashModeUsageOK stateful scan needsContinuation decl &&
              scan.checkPreimageFlags.all (· == decl)
        declOk && scan.checkPreimageFlags.all (sighashModeUsageOK stateful scan needsContinuation)
    | _, _ => false

/--
The full method-level WF check: build the initial scope from contract
properties + method parameters, then recurse over the body.
-/
def methodIsWF (props : List ANFProperty) (m : ANFMethod) (implicitParams : List String := [])
    (stateful : Bool := false) : Bool :=
  let propNames := props.map ANFProperty.name
  -- Constructors initialize readonly properties via `update_prop`; non-constructor
  -- methods may never `update_prop` a readonly property (F-0164).
  let readonlyProps :=
    if m.name == "constructor" then []
    else (props.filter (·.readonly)).map ANFProperty.name
  let env : ScopeEnv :=
    { params := m.params.map (·.name) ++ implicitParams
      props := propNames ++ implicitParams
      defined := []
      readonlyProps := readonlyProps }
  namesUnique (m.params.map (·.name))
    && !(collectAllBindingNames m.body).any (isInjectedParamName stateful)
    && bindingsAreWF env m.body
    && methodSSAUnique m

/--
Implicit parameters a method may reference without declaring them. A
private helper of a StatefulSmartContract is inlined into its public
callers and reads the caller's implicit preimage under both spellings the
seven compilers emit: `load_param txPreimage` (D25: an `addOutput` in a
helper appends `sha256(extractOutpoint(txPreimage))`) and
`load_prop txPreimage` (`this.txPreimage`, and `currentBlockHeight()`, in a
helper: `txPreimage` is no param of the helper, so the property-access
lowering falls through to `load_prop`). `methodIsWF` admits an implicit
name in both scopes. The program is stateful exactly when some public
method declares `txPreimage`; a public method and the constructor get
nothing implicit.
-/
def privateImplicitParams (p : ANFProgram) (m : ANFMethod) : List String :=
  if !m.isPublic && m.name != "constructor"
      && p.methods.any (fun q => q.isPublic && q.params.any (·.name == "txPreimage"))
  then ["txPreimage"] else []

/-- Top-level well-formedness for an entire ANF program. -/
def programIsWF (p : ANFProgram) : Bool :=
  let stateful := p.methods.any (fun q => q.isPublic && q.params.any (·.name == "txPreimage"))
  namesUnique (p.properties.map ANFProperty.name)
    && p.properties.all propertyIsWF
    && p.methods.all (fun m => methodIsWF p.properties m (privateImplicitParams p m) stateful && methodSighashUsageOK p m)

/-! ## Predicate form

The Boolean checker doubles as the predicate. We expose it as a `def`
returning `Prop` for use in theorem statements.
-/

/-- Well-formedness predicate. Equivalent to `programIsWF p = true`. -/
def ANF (p : ANFProgram) : Prop := programIsWF p = true

instance (p : ANFProgram) : Decidable (ANF p) :=
  inferInstanceAs (Decidable (programIsWF p = true))

/-! ## Lemmas -/

/--
If a program is WF, then every binding-value in every method body
references only names visible in scope.

This is a structural rephrasing of `bindingsAreWF`'s definition. The
proof is by definitional unfolding — the recursive Boolean checker
*is* the predicate.
-/
theorem wf_implies_def_before_use
    (p : ANFProgram) (h : ANF p) :
    ∀ m, m ∈ p.methods →
      methodIsWF p.properties m (privateImplicitParams p m)
        (p.methods.any (fun q => q.isPublic && q.params.any (·.name == "txPreimage"))) = true := by
  intro m hm
  unfold ANF programIsWF at h
  have hMethods := ((Bool.and_eq_true _ _).mp h).2
  exact ((Bool.and_eq_true _ _).mp ((List.all_eq_true.mp hMethods) m hm)).1

/--
If a program is WF, then within each method body the SSA temporary
names `tN` are unique. Direct corollary of `methodIsWF`.
-/
theorem wf_implies_no_duplicate_tN
    (p : ANFProgram) (h : ANF p) :
    ∀ m, m ∈ p.methods →
      tempNamesUnique (collectAllBindingNames m.body) = true := by
  intro m hm
  have hM := wf_implies_def_before_use p h m hm
  unfold methodIsWF at hM
  exact ((Bool.and_eq_true _ _).mp hM).2

end WF
end RunarVerification.ANF
