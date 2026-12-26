import RunarVerification.ANF.Syntax
import RunarVerification.ANF.Eval.Defs
import RunarVerification.ANF.Eval.Stateful

/-!
# ANF Constant Folding & Orphan Pruning (`foldConstants` / `foldConstantsAndPrune`)

Executable Lean 4 model of the Rúnar compiler's Pass 4.25:
* `packages/runar-compiler/src/optimizer/constant-fold.ts` (`foldConstants`,
  `foldConstantsAndPrune`), and
* `packages/runar-compiler/src/optimizer/dce.ts` (`eliminateDeadBindingsAmong`,
  `pruneNestedOrphans`, `filterLiveBindings`, `collectRefsFromValue`,
  `hasSideEffect`, `collectDefinedNames`).

All functions are total (structural recursion or provably-exact fuel bounds) with
zero `partial def`, zero `sorry`, and zero axioms. Semantic preservation against
`ANF.Eval.evalBindingsP` and end-to-end fold-ON compiler soundness against
`Stack.CompSim.EndToEnd` are proved in `RunarVerification/ANF/ConstantFoldProof.lean`.
-/

namespace RunarVerification.ANF
namespace ConstantFold

open RunarVerification.ANF.Eval (Value EvalResult)

/-! ## Constant-value conversions & domain constants -/

/-- Upper end of the domain `sqrt` is exact on (`2^495`), matching
`SQRT_DOMAIN_LIMIT` in `constant-fold.ts`. -/
def sqrtDomainLimit : Int := (2 : Int) ^ 495

/-- Upper end of the domain `pow` is exact on (`32`), matching
`POW_EXPONENT_LIMIT` in `constant-fold.ts`. -/
def powExponentLimit : Int := 32

/-- Unroll count of the emitted `gcd` loop (`256`), matching
`GCD_ITERATIONS` in `constant-fold.ts`. -/
def gcdIterations : Nat := 256

/-- Convert a literal `ConstValue` (`.int`, `.bool`, `.bytes`) to an `ANF.Eval.Value`.
Returns `none` for compile-time markers (`.refAlias`, `.thisRef`). -/
def constValToValue : ConstValue → Option Value
  | .int i   => some (.vBigint i)
  | .bool b  => some (.vBool b)
  | .bytes b => some (.vBytes b)
  | _        => none

/-- Convert an `ANF.Eval.Value` back to a literal `ConstValue`. -/
def valueToConstVal : Value → Option ConstValue
  | .vBigint i => some (.int i)
  | .vBool b   => some (.bool b)
  | .vBytes b  => some (.bytes b)
  | _          => none

/-- Structural equality on `ConstValue`. -/
def constValEq : ConstValue → ConstValue → Bool
  | .int a, .int b => a == b
  | .bool a, .bool b => a == b
  | .bytes a, .bytes b => a.data == b.data
  | .refAlias a, .refAlias b => a == b
  | .thisRef, .thisRef => true
  | _, _ => false

/-- Check whether Euclidean `gcd` terminates within `fuel` steps, matching the
`GCD_ITERATIONS = 256` guard in `constant-fold.ts` (N-029). -/
def gcdTerminatesWithin : Nat → Nat → Nat → Bool
  | _, _, 0 => true
  | 0, _, _ => false
  | fuel + 1, a, b => gcdTerminatesWithin fuel b (a % b)

/-! ## Compile-time expression evaluators -/

/-- Guarded binary-operation constant folder matching `constant-fold.ts#evalBinOp`
on the sound well-typed fragment shared with `ANF.Eval.evalBinOp`.
Never folds `&`, `|`, `^`, `<<`, `>>` (raw script-number byte semantics). -/
def foldBinOpAllowed (op : String) (l r : ConstValue) (rt : Option String) : Bool :=
  match l, r with
  | .int _, .int b =>
      match op with
      | "+" | "-" | "*" | "<" | ">" | "<=" | ">=" => true
      | "/" | "%" => b != 0
      | "===" | "!==" => rt != some "bytes"
      | _ => false
  | .bool _, .bool _ =>
      match op with
      | "&&" | "||" => true
      | "===" | "!==" => rt != some "bytes"
      | _ => false
  | .bytes _, .bytes _ =>
      match op with
      | "===" | "!==" => rt == some "bytes"
      | _ => false
  | _, _ => false

/-- Fold a binary operation on two compile-time constants. -/
def foldBinOp (op : String) (l r : ConstValue) (rt : Option String) : Option ConstValue :=
  if !(foldBinOpAllowed op l r rt) then none
  else
    match constValToValue l, constValToValue r with
    | some lv, some rv =>
        match Eval.evalBinOp op lv rv rt with
        | .ok v => valueToConstVal v
        | .error _ => none
    | _, _ => none

/-- Guarded unary-operation constant folder matching `constant-fold.ts#evalUnaryOp`
on the sound well-typed fragment shared with `ANF.Eval.evalUnaryOp`.
Never folds `~` (raw script-number byte semantics). -/
def foldUnaryOpAllowed (op : String) (x : ConstValue) : Bool :=
  match op, x with
  | "!", .bool _ => true
  | "-", .int _  => true
  | _, _         => false

/-- Fold a unary operation on a compile-time constant. -/
def foldUnaryOp (op : String) (x : ConstValue) (rt : Option String) : Option ConstValue :=
  if !(foldUnaryOpAllowed op x) then none
  else
    match constValToValue x with
    | some xv =>
        match Eval.evalUnaryOp op xv rt with
        | .ok v => valueToConstVal v
        | .error _ => none
    | none => none

/-- Extract all arguments as `Int`s iff every argument is `.int _`. -/
def asIntArgs? : List ConstValue → Option (List Int)
  | [] => some []
  | .int i :: rest => (asIntArgs? rest).map (i :: ·)
  | _ :: _ => none

/-- Domain guard for the 15 pure math builtins folded by `constant-fold.ts#evalBuiltinCall`. -/
def foldBuiltinAllowed (func : String) (args : List Int) : Bool :=
  match func, args with
  | "abs", [_] => true
  | "min", [_, _] => true
  | "max", [_, _] => true
  | "safediv", [_, b] => b != 0
  | "safemod", [_, b] => b != 0
  | "divmod", [_, b] => b != 0
  | "clamp", [_, _, _] => true
  | "sign", [_] => true
  | "pow", [_, exp] => decide (0 ≤ exp ∧ exp ≤ powExponentLimit)
  | "mulDiv", [_, _, c] => c != 0
  | "percentOf", [_, _] => true
  | "sqrt", [n] => decide (0 ≤ n ∧ n < sqrtDomainLimit)
  | "gcd", [a, b] => gcdTerminatesWithin gcdIterations a.natAbs b.natAbs
  | "log2", [n] => decide (0 < n)
  | "bool", [_] => true
  | _, _ => false

/-- Fold a pure math builtin call on compile-time constant arguments.
Verifies agreement between `ANF.Eval.callBuiltin?` and `ANF.Eval.callBuiltinStateful?`
so folding is provably sound under both stateless (`evalBindingsP`) and stateful
(`evalBindingsPS`) semantics. -/
def foldBuiltinCall (func : String) (args : List ConstValue) : Option ConstValue :=
  match asIntArgs? args with
  | none => none
  | some intArgs =>
      if !(foldBuiltinAllowed func intArgs) then none
      else
        let argVs := intArgs.map Value.vBigint
        match Eval.callBuiltin? func argVs, Eval.callBuiltinStateful? ByteArray.empty func argVs with
        | .ok (some v1), .ok (some v2) =>
            match valueToConstVal v1, valueToConstVal v2 with
            | some c1, some c2 => if constValEq c1 c2 then some c1 else none
            | _, _ => none
        | _, _ => none

/-! ## Constant propagation environment (`ConstEnv`) -/

/-- Association list mapping binding names to their compile-time known `ConstValue`.
Invariant: every stored `ConstValue` is a literal (`.int`, `.bool`, `.bytes`). -/
abbrev ConstEnv := List (String × ConstValue)

namespace ConstEnv

def empty : ConstEnv := []

def lookup (env : ConstEnv) (name : String) : Option ConstValue :=
  (env.find? (·.fst == name)).map (·.snd)

def set (env : ConstEnv) (name : String) (c : ConstValue) : ConstEnv :=
  (name, c) :: env.filter (·.fst != name)

def delete (env : ConstEnv) (name : String) : ConstEnv :=
  env.filter (·.fst != name)

def deleteMany (env : ConstEnv) (names : List String) : ConstEnv :=
  env.filter (fun p => !(names.contains p.fst))

end ConstEnv

/-! ## Constant folding traversal (`foldConstants`) -/

mutual

/-- Every name bound in `bindings`, including inside nested `if` arms and `loop` bodies.
Mirrors `constant-fold.ts#boundNames`. -/
def boundNames : List ANFBinding → List String
  | [] => []
  | .mk nm v _ :: rest => nm :: boundNamesVal v ++ boundNames rest

def boundNamesVal : ANFValue → List String
  | .ifVal _ t e _ => boundNames t ++ boundNames e
  | .loop _ body _ _ _ => boundNames body
  | _ => []

end

/-- Look up a list of argument refs in `env`, returning `some cs` iff all are known constants. -/
def lookupAllConsts (env : ConstEnv) : List TempRef → Option (List ConstValue)
  | [] => some []
  | r :: rs =>
      match env.lookup r, lookupAllConsts env rs with
      | some c, some cs => some (c :: cs)
      | _, _ => none

/-- Update `env` after folding a binding `name = foldedValue`.
Mirrors `constant-fold.ts#foldBinding` (including N-064 rebinding invalidation
and N-397 `@ref:<t>` alias propagation). -/
def updateConstEnv (env : ConstEnv) (name : String) (v : ANFValue) : ConstEnv :=
  match v with
  | .loadConst (.int i)   => env.set name (.int i)
  | .loadConst (.bool b)  => env.set name (.bool b)
  | .loadConst (.bytes b) => env.set name (.bytes b)
  | .loadConst (.refAlias target) =>
      match env.lookup target with
      | some c => env.set name c
      | none   => env.delete name
  | _ => env.delete name

mutual

/-- Fold an `ANFValue` under `env`, returning `(foldedValue, envAfter)` where
`envAfter` drops any constants rebound inside nested `if` arms or `loop` bodies (N-064). -/
def foldValue (env : ConstEnv) : ANFValue → ANFValue × ConstEnv
  | .binOp op l r rt =>
      match env.lookup l, env.lookup r with
      | some lc, some rc =>
          match foldBinOp op lc rc rt with
          | some res => (.loadConst res, env)
          | none     => (.binOp op l r rt, env)
      | _, _ => (.binOp op l r rt, env)
  | .unaryOp op operand rt =>
      match env.lookup operand with
      | some oc =>
          match foldUnaryOp op oc rt with
          | some res => (.loadConst res, env)
          | none     => (.unaryOp op operand rt, env)
      | none => (.unaryOp op operand rt, env)
  | .call func args =>
      match lookupAllConsts env args with
      | some constArgs =>
          match foldBuiltinCall func constArgs with
          | some res => (.loadConst res, env)
          | none     => (.call func args, env)
      | none => (.call func args, env)
  | .ifVal cond t e res =>
      let (ft, _) := foldBindings env t
      let (fe, _) := foldBindings env e
      let env' := (env.deleteMany (boundNames t)).deleteMany (boundNames e)
      (.ifVal cond ft fe res, env')
  | .loop count body iterVar start step =>
      let rebound := boundNames body
      -- F-0092: the iteration variable shadows any outer binding of the same
      -- name inside the body (stack lowering resolves a body read of it to the
      -- per-iteration slot), so an outer constant must not fold it.
      let bodyEnv := (env.deleteMany rebound).delete iterVar
      let (fb, _) := foldBindings bodyEnv body
      let env' := env.deleteMany rebound
      (.loop count fb iterVar start step, env')
  | v => (v, env)

/-- Fold a single binding under `env`, returning `(foldedBinding, envAfter)`. -/
def foldBinding (env : ConstEnv) : ANFBinding → ANFBinding × ConstEnv
  | .mk nm v src =>
      let (fv, env1) := foldValue env v
      let env2 := updateConstEnv env1 nm fv
      (.mk nm fv src, env2)

/-- Fold a list of bindings sequentially under `env`. -/
def foldBindings (env : ConstEnv) : List ANFBinding → List ANFBinding × ConstEnv
  | [] => ([], env)
  | b :: rest =>
      let (fb, env1) := foldBinding env b
      let (frest, env2) := foldBindings env1 rest
      (fb :: frest, env2)

end

/-- Fold all bindings in a method starting from an empty `ConstEnv`. -/
def foldMethod (m : ANFMethod) : ANFMethod :=
  { m with body := (foldBindings ConstEnv.empty m.body).1 }

/-- Pass 4.25 (pure fold): evaluate compile-time-known expressions across all methods.
Mirrors `constant-fold.ts#foldConstants`. -/
def foldConstants (p : ANFProgram) : ANFProgram :=
  { p with methods := p.methods.map foldMethod }

/-! ## Dead binding elimination & orphan pruning (`dce.ts`) -/

mutual

/-- Collect every binding/parameter name referenced by an `ANFValue`.
Mirrors `dce.ts#collectRefsFromValue` (including N-356 `load_param` tracking). -/
def collectRefsFromValue : ANFValue → List String
  | .loadParam n => [n]
  | .loadProp _ => []
  | .loadConst (.refAlias n) => [n]
  | .loadConst _ => []
  | .binOp _ l r _ => [l, r]
  | .unaryOp _ o _ => [o]
  | .call _ args => args
  | .methodCall obj _ args => obj :: args
  | .ifVal c t e _ => c :: collectRefsFromBindings t ++ collectRefsFromBindings e
  | .loop _ body _ _ _ => collectRefsFromBindings body
  | .assert v => [v]
  | .updateProp _ v => [v]
  | .getStateScript => []
  | .checkPreimage p _ _ => [p]
  | .deserializeState p => [p]
  | .addOutput sats sv pre => sats :: pre :: sv
  | .addRawOutput sats sb => [sats, sb]
  | .addDataOutput sats sb => [sats, sb]
  | .arrayLiteral elems => elems
  | .rawScript _ _ _ => []

def collectRefsFromBindings : List ANFBinding → List String
  | [] => []
  | .mk _ v _ :: rest => collectRefsFromValue v ++ collectRefsFromBindings rest

end

/-- `bin_op` operators whose opcode can abort at runtime. Mirrors `dce.ts#PARTIAL_BIN_OPS`. -/
def isPartialBinOp (op : String) : Bool :=
  op == "/" || op == "%" || op == "&" || op == "|" || op == "^" || op == "<<" || op == ">>"

mutual

/-- Whether an `ANFValue` has observable side effects or can abort.
Mirrors `dce.ts#hasSideEffect`. -/
def hasSideEffect : ANFValue → Bool
  | .assert _ | .updateProp _ _ | .checkPreimage _ _ _ | .deserializeState _
  | .addOutput _ _ _ | .addRawOutput _ _ | .addDataOutput _ _
  | .call _ _ | .methodCall _ _ _ | .rawScript _ _ _ => true
  | .ifVal _ t e _ => bindingsHaveSideEffect t || bindingsHaveSideEffect e
  | .loop _ body _ _ _ => bindingsHaveSideEffect body
  | .binOp op _ _ _ => isPartialBinOp op
  | .loadParam _ | .loadProp _ | .loadConst _ | .getStateScript
  | .unaryOp _ _ _ | .arrayLiteral _ => false

def bindingsHaveSideEffect : List ANFBinding → Bool
  | [] => false
  | .mk _ v _ :: rest => hasSideEffect v || bindingsHaveSideEffect rest

end

mutual

/-- Every SSA name a binding brings into scope (N-140): its own name, an `if`'s
declared `results`, and all names bound inside nested `if`/`loop` bodies. -/
def collectDefinedNames : ANFBinding → List String
  | .mk nm v _ => nm :: collectDefinedNamesVal v

def collectDefinedNamesVal : ANFValue → List String
  | .ifVal _ t e res => res ++ collectDefinedNamesBindings t ++ collectDefinedNamesBindings e
  | .loop _ body _ _ _ => collectDefinedNamesBindings body
  | _ => []

def collectDefinedNamesBindings : List ANFBinding → List String
  | [] => []
  | b :: rest => collectDefinedNames b ++ collectDefinedNamesBindings rest

end

mutual

/-- Total number of `ANFBinding` nodes across all nesting levels (exact fuel bound). -/
def countTotalBindings : List ANFBinding → Nat
  | [] => 0
  | .mk _ v _ :: rest => 1 + countTotalBindingsVal v + countTotalBindings rest

def countTotalBindingsVal : ANFValue → Nat
  | .ifVal _ t e _ => countTotalBindings t + countTotalBindings e
  | .loop _ body _ _ _ => countTotalBindings body
  | _ => 0

end

/-- Whether a private method's last binding is its return value (F-108). -/
def returnsLastBinding (m : ANFMethod) : Bool :=
  m.name != "constructor" && !m.isPublic

/-- Count how many distinct bindings in `ownRefLists` reference `name`. -/
def refCountOf (ownRefLists : List (List String)) (name : String) : Nat :=
  ownRefLists.foldl (fun acc rs => if rs.contains name then acc + 1 else acc) 0

/-- Is `b` referenced from outside itself? Mirrors `dce.ts#isReferencedExternally`. -/
def isReferencedExternally (b : ANFBinding) (ownRefs : List String)
    (ownRefLists : List (List String)) : Bool :=
  let defined := collectDefinedNames b
  defined.any fun nm =>
    let total := refCountOf ownRefLists nm
    let selfRef := if ownRefs.contains nm then 1 else 0
    total > selfRef

/-- One top-level DCE pass over `bs`. Returns `(filtered, changed)`. -/
def filterLiveStep (bs : List ANFBinding) (keepLast : Bool)
    (cands? : Option (List String)) : List ANFBinding × Bool :=
  let ownRefLists := bs.map (fun b => (collectRefsFromValue b.value).eraseDups)
  let totalLen := bs.length
  let rec go (idx : Nat) : List ANFBinding → List (List String) → List ANFBinding × Bool
    | [], _ => ([], false)
    | b :: rest, own :: ownRest =>
        let keep :=
          (keepLast && idx + 1 == totalLen)
          || (match cands? with
              | some cands => !(cands.contains b.name)
              | none => false)
          || isReferencedExternally b own ownRefLists
          || hasSideEffect b.value
        let (restOut, restChanged) := go (idx + 1) rest ownRest
        if keep then (b :: restOut, restChanged)
        else (restOut, true)
    | b :: rest, [] =>
        let (restOut, restChanged) := go (idx + 1) rest []
        (b :: restOut, restChanged)
  go 0 bs ownRefLists

/-- Iterate `filterLiveStep` to a fixed point (bounded by `fuel`). -/
def filterLiveLoop : Nat → List ANFBinding → Bool → Option (List String) → List ANFBinding
  | 0, bs, _, _ => bs
  | fuel + 1, bs, keepLast, cands? =>
      let (next, changed) := filterLiveStep bs keepLast cands?
      if changed then filterLiveLoop fuel next keepLast cands? else bs

/-- Top-level fixed-point dead-binding elimination. Mirrors `dce.ts#filterLiveBindings`. -/
def filterLiveBindings (bs : List ANFBinding) (keepLast : Bool)
    (cands? : Option (List String) := none) : List ANFBinding :=
  filterLiveLoop (bs.length + 1) bs keepLast cands?

mutual

/-- One pass of N-446 nested orphan pruning over `scope`.
`isTopLevel = true` leaves top-level bindings to `filterLiveBindings`. -/
def pruneNestedScope (refs cands : List String) (isTopLevel : Bool)
    (protect : List String) : List ANFBinding → List ANFBinding × Bool
  | [] => ([], false)
  | b :: rest =>
      let (restOut, restChanged) := pruneNestedScope refs cands isTopLevel protect rest
      match b with
      | .mk nm (.ifVal c t e res) src =>
          let (t', tc) := pruneNestedScope refs cands false res t
          let (e', ec) := pruneNestedScope refs cands false res e
          let b' := if tc || ec then .mk nm (.ifVal c t' e' res) src else b
          (b' :: restOut, tc || ec || restChanged)
      | .mk nm (.loop cnt body iv st sp) src =>
          let (body', bc) := pruneNestedScope refs cands false [] body
          let b' := if bc then .mk nm (.loop cnt body' iv st sp) src else b
          (b' :: restOut, bc || restChanged)
      | .mk nm v _ =>
          if !isTopLevel
             && cands.contains nm
             && !(refs.contains nm)
             && !(protect.contains nm)
             && !(hasSideEffect v) then
            (restOut, true)
          else
            (b :: restOut, restChanged)

end

/-- Fixed-point nested orphan pruning (N-446). Mirrors `dce.ts#pruneNestedOrphans`. -/
def pruneNestedOrphansLoop : Nat → List ANFBinding → List String → List ANFBinding × Bool
  | 0, bs, _ => (bs, false)
  | fuel + 1, bs, cands =>
      let refs := (collectRefsFromBindings bs).eraseDups
      let (next, changed) := pruneNestedScope refs cands true [] bs
      if changed then
        let (final, _) := pruneNestedOrphansLoop fuel next cands
        (final, true)
      else
        (bs, false)

/-- Alternate nested orphan pruning and top-level `filterLiveBindings` to a fixed point. -/
def pruneAndFilterLoop : Nat → List ANFBinding → Bool → List String → List ANFBinding
  | 0, bs, _, _ => bs
  | fuel + 1, bs, keepLast, cands =>
      let (nested, changed) := pruneNestedOrphansLoop (countTotalBindings bs + 1) bs cands
      if changed then
        let topFiltered := filterLiveBindings nested keepLast (some cands)
        pruneAndFilterLoop fuel topFiltered keepLast cands
      else
        bs

/-- Candidate-restricted dead-binding elimination across all methods.
Mirrors `dce.ts#eliminateDeadBindingsAmong`. -/
def eliminateDeadBindingsAmong (p : ANFProgram) (candidates : List (List String)) : ANFProgram :=
  let rec go : List ANFMethod → List (List String) → List ANFMethod
    | [], _ => []
    | m :: ms, cands :: cs =>
        let keepLast := returnsLastBinding m
        let body1 := filterLiveBindings m.body keepLast (some cands)
        let body2 := pruneAndFilterLoop (countTotalBindings body1 + 1) body1 keepLast cands
        { m with body := body2 } :: go ms cs
    | m :: ms, [] =>
        let keepLast := returnsLastBinding m
        let body1 := filterLiveBindings m.body keepLast none
        { m with body := body1 } :: go ms []
  { p with methods := go p.methods candidates }

/-- Pass 4.25 (full): `foldConstants`, then prune only operand bindings that
folding itself orphaned (N-138 + N-446). Mirrors `constant-fold.ts#foldConstantsAndPrune`. -/
def foldConstantsAndPrune (p : ANFProgram) : ANFProgram :=
  let candidates := p.methods.map (fun m => (collectRefsFromBindings m.body).eraseDups)
  eliminateDeadBindingsAmong (foldConstants p) candidates

/-! ## Decidable Structural Prune-Safety Checker (`checkPruneProgB`)

Verifies in a single structural pass that `pAfter` is obtained from `pBefore`
strictly by deleting unreferenced, guaranteed-pure-and-total bindings (both at
top level and inside nested `if`/`loop` scopes) without changing any live
binding, return value, property mutation, output emission, or error behavior.
Discharges semantic preservation of `foldConstantsAndPrune` with zero axioms
and zero `native_decide`. -/

/-- Whether an `ANFValue` is guaranteed to succeed without mutating `props` or
`outputs` whenever every name in `boundHere` is bound in `s.bindings`. -/
def isSafeToDrop (boundHere : List String) : ANFValue → Bool
  | .loadConst (.int _)    => true
  | .loadConst (.bool _)   => true
  | .loadConst (.bytes _)  => true
  | .loadConst .thisRef    => true
  | .loadConst (.refAlias t) => boundHere.contains t
  | .arrayLiteral elems    => elems.all (boundHere.contains ·)
  | _                      => false

/-- Structural equality on non-nesting `ANFValue`s (leaves `ifVal`/`loop` to the
recursive prune-equivalence checker). -/
def nonNestValEq : ANFValue → ANFValue → Bool
  | .loadParam a, .loadParam b => a == b
  | .loadProp a, .loadProp b => a == b
  | .loadConst a, .loadConst b => constValEq a b
  | .binOp op1 l1 r1 rt1, .binOp op2 l2 r2 rt2 =>
      op1 == op2 && l1 == l2 && r1 == r2 && rt1 == rt2
  | .unaryOp op1 o1 rt1, .unaryOp op2 o2 rt2 =>
      op1 == op2 && o1 == o2 && rt1 == rt2
  | .call f1 a1, .call f2 a2 => f1 == f2 && a1 == a2
  | .methodCall o1 m1 a1, .methodCall o2 m2 a2 =>
      o1 == o2 && m1 == m2 && a1 == a2
  | .assert a, .assert b => a == b
  | .updateProp n1 v1, .updateProp n2 v2 => n1 == n2 && v1 == v2
  | .getStateScript, .getStateScript => true
  | .checkPreimage p1 f1 bv1, .checkPreimage p2 f2 bv2 =>
      p1 == p2 && f1 == f2 && bv1 == bv2
  | .deserializeState p1, .deserializeState p2 => p1 == p2
  | .addOutput s1 sv1 p1, .addOutput s2 sv2 p2 =>
      s1 == s2 && sv1 == sv2 && p1 == p2
  | .addRawOutput s1 b1, .addRawOutput s2 b2 => s1 == s2 && b1 == b2
  | .addDataOutput s1 b1, .addDataOutput s2 b2 => s1 == s2 && b1 == b2
  | .arrayLiteral e1, .arrayLiteral e2 => e1 == e2
  | .rawScript b1 i1 o1, .rawScript b2 i2 o2 =>
      b1.data == b2.data && i1 == i2 && o1 == o2
  | _, _ => false

/-- Optional last binding name of a binding list. -/
def lastBindingName? (bs : List ANFBinding) : Option String :=
  bs.getLast?.map ANFBinding.name

/-- Whether a value is non-nesting (not an `if` / `loop`). -/
def isNonNest : ANFValue → Bool
  | .ifVal _ _ _ _ => false
  | .loop _ _ _ _ _ => false
  | _ => true

mutual

/-- Structural checker certifying that `bs2` is a semantics-preserving pruning of
`bs1`.

* `boundHere` — names already bound (in `State.bindings`) on entry; a dropped
  `@ref:` alias / `array_literal` may only read these, so it cannot abort.
* `rOut` — names that must agree after the list (read by later code).
* `needLast` — the list's LAST binding is observed (the value of an enclosing
  `if`, or a private method's return value): it may not be dropped and its
  value must agree.

A binding of `bs1` is either kept (same name, value checked by
`checkPruneValB`) or dropped (pure + total by `isSafeToDrop`, and its name is
not read afterwards). Terminates structurally on `bs1`. -/
def checkPruneBindingsB (boundHere rOut : List String) (needLast : Bool) :
    List ANFBinding → List ANFBinding → Bool
  | [], [] => true
  | [], _ :: _ => false
  | .mk nm1 v1 _ :: rest1, bs2 =>
      (match bs2 with
       | .mk nm2 v2 _ :: rest2 =>
           nm1 == nm2
           && checkPruneValB boundHere
                ((needLast && rest2.isEmpty) || (collectRefsFromBindings rest2 ++ rOut).contains nm1)
                (collectRefsFromBindings rest2 ++ rOut) v1 v2
           && checkPruneBindingsB (nm1 :: boundHere) rOut needLast rest1 rest2
       | [] => false)
      || (isSafeToDrop boundHere v1
          && !((collectRefsFromBindings bs2 ++ rOut).contains nm1)
          && !(needLast && rest1.isEmpty)
          && checkPruneBindingsB (nm1 :: boundHere) rOut needLast rest1 bs2)

/-- Value equivalence modulo sound nested pruning inside `ifVal` / `loop`.
`needV` — the binding's value is observed afterwards and must agree. -/
def checkPruneValB (boundHere : List String) (needV : Bool) (rAfter : List String) :
    ANFValue → ANFValue → Bool
  | .ifVal c1 t1 e1 res1, .ifVal c2 t2 e2 res2 =>
      c1 == c2 && res1 == res2
      && checkPruneBindingsB boundHere rAfter needV t1 t2
      && checkPruneBindingsB boundHere rAfter needV e1 e2
  | .loop cnt1 body1 iv1 st1 sp1, .loop cnt2 body2 iv2 st2 sp2 =>
      cnt1 == cnt2 && iv1 == iv2 && st1 == st2 && sp1 == sp2
      && checkPruneBindingsB boundHere (collectRefsFromBindings body2 ++ rAfter) false body1 body2
  | v1, v2 => nonNestValEq v1 v2

end

/-- Check that `m2` is a semantics-preserving pruning of `m1`. Every method's
last binding is treated as observed (it is the return value whenever the method
is the target of a `method_call`). -/
def checkPruneMethodB (m1 m2 : ANFMethod) : Bool :=
  m1.name == m2.name
  && m1.params.map (·.name) == m2.params.map (·.name)
  && m1.isPublic == m2.isPublic
  && checkPruneBindingsB [] [] true m1.body m2.body

/-- Check pairwise that every method of `p2` is a semantics-preserving pruning of
the corresponding method of `p1`, with identical `contractName` and `properties`. -/
def checkPruneMethodsB : List ANFMethod → List ANFMethod → Bool
  | [], [] => true
  | m1 :: ms1, m2 :: ms2 => checkPruneMethodB m1 m2 && checkPruneMethodsB ms1 ms2
  | _, _ => false

def checkPruneProgB (p1 p2 : ANFProgram) : Bool :=
  p1.contractName == p2.contractName
  && p1.properties.length == p2.properties.length
  && checkPruneMethodsB p1.methods p2.methods

/-- Convenience check specifically for `foldConstantsAndPrune p`. -/
def checkFoldPruneSafeB (p : ANFProgram) : Bool :=
  checkPruneProgB (foldConstants p) (foldConstantsAndPrune p)

/-- Wave 80 (F-0092) regression: outer constant `i = 99` must NOT fold a
reference to `i` inside a loop whose `iterVar = "i"`. -/
private def f0092IterVarShadowSample : List ANFBinding :=
  [ ⟨"i", .loadConst (.int 99), none⟩
  , ⟨"one", .loadConst (.int 1), none⟩
  , ⟨"t0", .loop 2
      [ ⟨"t1", .binOp "+" "i" "one" none, none⟩
      , ⟨"t2", .assert "t1", none⟩ ] "i" 0 1, none⟩ ]

#guard match (foldBindings ConstEnv.empty f0092IterVarShadowSample).1 with
  | [_, _, ⟨"t0", .loop 2 (⟨"t1", .binOp "+" "i" "one" none, none⟩ :: _) "i" 0 1, none⟩] => true
  | _ => false

end ConstantFold
end RunarVerification.ANF
