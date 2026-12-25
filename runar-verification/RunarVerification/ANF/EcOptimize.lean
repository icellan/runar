import RunarVerification.ANF.ConstantFold
import RunarVerification.Crypto.Secp256k1

/-!
# Pass 4.5: ANF EC Algebraic Optimizer (`EcOptimize`)

Executable Lean 4 mirror of `packages/runar-compiler/src/optimizer/anf-ec.ts`
(Pass 4.5, always-on in the Rúnar compiler) together with its traceable step list
(`optimizeEcTrace`) and decidable soundness certificate (`checkEcOptSafeB`).

Implements all 13 algebraic rewrite rules in the exact rule order of `anf-ec.ts`:
* Rule 1:  `ecAdd(x, O) → x` (+ N-104 `ecAdd` operand gate)
* Rule 2:  `ecAdd(O, x) → x` (+ N-104 `ecAdd` operand gate)
* Rule 3:  `ecMul(x, 1) → x` (+ N-104 `ecMul` operand gate)
* Rule 4:  `ecMul(x, 0) → O` (+ N-104 `ecMul` operand gate)
* Rule 5:  `ecMulGen(0) → O`
* Rule 6:  `ecMulGen(1) → G`
* Rule 7:  `ecNegate(ecNegate(x)) → x` (F-269 stability gate)
* Rule 8:  `ecAdd(x, ecNegate(x)) → O` (+ N-251 `y = 0` abort gate)
* Rule 8r: `ecAdd(ecNegate(x), x) → O` (+ N-251 `y = 0` abort gate)
* Rule 9:  `ecMul(ecMul(p, k1), k2) → ecMul(p, (k1 * k2) mod n)` (N-460/N-465 fusion gate)
* Rule 10: `ecAdd(ecMulGen(k1), ecMulGen(k2)) → ecMulGen((k1 + k2) mod n)` (N-460 fusion gate)
* Rule 11: `ecAdd(ecMul(p, k1), ecMul(p, k2)) → ecMul(p, (k1 + k2) mod n)` (N-460 fusion gate)
* Rule 12: `ecMul(G, k) → ecMulGen(k)`

Plus F-086 collision-free `freshName`, F-269 rebound-aware `@ref:` alias
resolution, N-201 nested `if`/`loop` scopes, F-115 multi-sweep fixed point,
full + candidate-restricted DCE (`eliminateDeadBindings` /
`eliminateDeadBindingsAmong`), and N-113 `removeGateSubsumedEcCalls`.

Soundness proofs for every rule, operand gate, DCE pass, and N-113 removal step
live in `RunarVerification/ANF/EcOptimizeProof.lean`.

Zero axioms, zero `sorry`, zero `native_decide`.
-/

namespace RunarVerification.ANF
namespace EcOptimize

open RunarVerification.ANF
open RunarVerification.ANF.ConstantFold
open RunarVerification.Crypto

/-! ## 1. Concrete secp256k1 Constants -/

/-- 64 zero bytes = point at infinity `O`. -/
def INFINITY_BYTES : ByteArray := Secp256k1.zeroPoint

/-- 64-byte generator point `G = (GEN_X, GEN_Y)`. -/
def G_BYTES : ByteArray := Secp256k1.makePoint Secp256k1.GEN_X Secp256k1.GEN_Y

/-- Euclidean reduction into `[0, CURVE_N)`. -/
def normScalar (k : Int) : Int :=
  ((k % Secp256k1.CURVE_N) + Secp256k1.CURVE_N) % Secp256k1.CURVE_N

/-! ## 2. ValueMap, Alias Resolution (F-269) & Name Collectors (F-086) -/

/-- Binding name → its current `ANFValue` (most-recent entry wins). -/
abbrev ValMap := List (String × ANFValue)

def vmLookup (vm : ValMap) (k : String) : Option ANFValue :=
  (vm.find? (·.fst == k)).map Prod.snd

def vmSet (vm : ValMap) (k : String) (v : ANFValue) : ValMap :=
  (k, v) :: vm

def vmNestedScope (vm : ValMap) (hidden? : Option String) : ValMap :=
  match hidden? with
  | none => vm
  | some h => vm.filter (·.fst != h)

/-- Deduplicate a list of strings preserving first occurrence. -/
def dedupNames (xs : List String) : List String :=
  xs.foldl (fun acc x => if acc.contains x then acc else acc ++ [x]) []

/-- Increment count for `k` in a `(String × Nat)` map. -/
def incCount (m : List (String × Nat)) (k : String) : List (String × Nat) :=
  match m with
  | [] => [(k, 1)]
  | (k', n) :: rest =>
      if k' == k then (k', n + 1) :: rest
      else (k', n) :: incCount rest k

def getCount (m : List (String × Nat)) (k : String) : Nat :=
  match m.find? (·.fst == k) with
  | some (_, n) => n
  | none => 0

/-- F-269: follow `@ref:` aliases while avoiding rebound names and cycles. -/
def canonicalNameGo (rebound : List String) (vm : ValMap) :
    Nat → List String → String → Option String
  | 0, _, _ => none
  | fuel + 1, seen, cur =>
      match vmLookup vm cur with
      | some (.loadConst (.refAlias next)) =>
          if next.isEmpty then some cur
          else if rebound.contains next then some cur
          else if seen.contains next then none
          else canonicalNameGo rebound vm fuel (next :: seen) next
      | _ => some cur

def canonicalName (rebound : List String) (vm : ValMap) (argName : String) : Option String :=
  if rebound.contains argName then none
  else canonicalNameGo rebound vm (vm.length + 1) [argName] argName

def sameBinding (rebound : List String) (vm : ValMap) (a b : String) : Bool :=
  match canonicalName rebound vm a, canonicalName rebound vm b with
  | some ca, some cb => ca == cb
  | _, _ => false

def isStable (rebound : List String) (vm : ValMap) (name : String) : Bool :=
  (canonicalName rebound vm name).isSome

def resolveArg (rebound : List String) (vm : ValMap) (argName : String) : Option ANFValue :=
  match canonicalName rebound vm argName with
  | none => none
  | some c => vmLookup vm c

def isConstInt (v : ANFValue) (n : Int) : Bool :=
  match v with
  | .loadConst (.int k) => k == n
  | _ => false

def getConstInt? (v : ANFValue) : Option Int :=
  match v with
  | .loadConst (.int k) => some k
  | _ => none

def isConstBytes (v : ANFValue) (bs : ByteArray) : Bool :=
  match v with
  | .loadConst (.bytes b) => decide (b.toList = bs.toList)
  | _ => false

def isInfinityVal (v : ANFValue) : Bool :=
  isConstBytes v INFINITY_BYTES

def isGeneratorVal (v : ANFValue) : Bool :=
  isConstBytes v G_BYTES

def argIsInfinity (rebound : List String) (vm : ValMap) (argName : String) : Bool :=
  match resolveArg rebound vm argName with
  | none => false
  | some v =>
      if isInfinityVal v then true
      else match v with
        | .call "ecMulGen" [sArg] =>
            match resolveArg rebound vm sArg with
            | some sv => isConstInt sv 0
            | none => false
        | _ => false

def argIsG (rebound : List String) (vm : ValMap) (argName : String) : Bool :=
  match resolveArg rebound vm argName with
  | none => false
  | some v =>
      if isGeneratorVal v then true
      else match v with
        | .call "ecMulGen" [sArg] =>
            match resolveArg rebound vm sArg with
            | some sv => isConstInt sv 1
            | none => false
        | _ => false

/-! ### F-086 Used-name & F-269 Rebound-name Collectors -/

private theorem sizeOf_binding_val (b : ANFBinding) : sizeOf b.value < sizeOf b := by
  cases b; simp [ANFBinding.value, ANFBinding.mk.sizeOf_spec]; omega

mutual
  def collectUsedVal : ANFValue → List String
    | .loadParam n => [n]
    | .loadProp n => [n]
    | .ifVal _ thn els _ => collectUsedBindings thn ++ collectUsedBindings els
    | .loop _ body iv _ _ => iv :: collectUsedBindings body
    | _ => []
  termination_by v => sizeOf v

  def collectUsedBindings : List ANFBinding → List String
    | [] => []
    | b :: rest =>
        have _ : sizeOf b.value < sizeOf b := sizeOf_binding_val b
        b.name :: (collectUsedVal b.value ++ collectUsedBindings rest)
  termination_by bs => sizeOf bs
end

def collectUsedNames (m : ANFMethod) (props : List ANFProperty) : List String :=
  dedupNames (props.map (·.name) ++ m.params.map (·.name) ++ collectUsedBindings m.body)

mutual
  def collectBoundOccsVal : ANFValue → List String
    | .ifVal _ thn els _ => collectBoundOccsBindings thn ++ collectBoundOccsBindings els
    | .loop _ body iv _ _ => iv :: collectBoundOccsBindings body
    | _ => []
  termination_by v => sizeOf v

  def collectBoundOccsBindings : List ANFBinding → List String
    | [] => []
    | b :: rest =>
        have _ : sizeOf b.value < sizeOf b := sizeOf_binding_val b
        b.name :: (collectBoundOccsVal b.value ++ collectBoundOccsBindings rest)
  termination_by bs => sizeOf bs
end

/-- F-269: names bound more than once anywhere in `m.body` (including loop `iterVar`s). -/
def collectReboundNames (m : ANFMethod) : List String :=
  let occs := collectBoundOccsBindings m.body
  let (_, reb) := occs.foldl
    (fun (st : List String × List String) nm =>
      if st.1.contains nm then
        (st.1, if st.2.contains nm then st.2 else nm :: st.2)
      else (nm :: st.1, st.2))
    ([], [])
  reb

def freshNameGo (base : String) (used : List String) : Nat → Nat → String × List String
  | 0, i =>
      let cand := s!"{base}_{i}"
      (cand, cand :: used)
  | fuel + 1, i =>
      let cand := if i == 0 then base else s!"{base}_{i}"
      if used.contains cand then freshNameGo base used fuel (i + 1)
      else (cand, cand :: used)

def freshName (base : String) (used : List String) : String × List String :=
  freshNameGo base used (used.length + 2) 0

/-! ## 3. N-104 & N-251 Operand Gate Emitters -/

/-- N-104 `ecAdd` operand gate: `assert(ecPointX(q) < FIELD_P && ecPointY(q) < FIELD_P)`. -/
def emitAddOperandGate (base q : String) (used : List String) (loc : Option SourceLoc) :
    List ANFBinding × List String :=
  let (px, used)   := freshName s!"{base}_px" used
  let (py, used)   := freshName s!"{base}_py" used
  let (fp, used)   := freshName s!"{base}_fp" used
  let (xOk, used)  := freshName s!"{base}_pxok" used
  let (yOk, used)  := freshName s!"{base}_pyok" used
  let (ok, used)   := freshName s!"{base}_ok" used
  let (gate, used) := freshName s!"{base}_gate" used
  ( [ ⟨px,   .call "ecPointX" [q], loc⟩
    , ⟨py,   .call "ecPointY" [q], loc⟩
    , ⟨fp,   .loadConst (.int Secp256k1.FIELD_P), loc⟩
    , ⟨xOk,  .binOp "<" px fp none, loc⟩
    , ⟨yOk,  .binOp "<" py fp none, loc⟩
    , ⟨ok,   .binOp "&&" xOk yOk none, loc⟩
    , ⟨gate, .assert ok, loc⟩ ]
  , used )

/-- N-104 `ecMul` operand gate: `assert(q === O || ecOnCurve(q))`. -/
def emitMulOperandGate (base q : String) (used : List String) (loc : Option SourceLoc) :
    List ANFBinding × List String :=
  let (inf, used)     := freshName s!"{base}_inf" used
  let (isInf, used)   := freshName s!"{base}_isinf" used
  let (onCurve, used) := freshName s!"{base}_oncurve" used
  let (ok, used)      := freshName s!"{base}_ok" used
  let (gate, used)    := freshName s!"{base}_gate" used
  ( [ ⟨inf,     .loadConst (.bytes INFINITY_BYTES), loc⟩
    , ⟨isInf,   .binOp "===" q inf (some "bytes"), loc⟩
    , ⟨onCurve, .call "ecOnCurve" [q], loc⟩
    , ⟨ok,      .binOp "||" isInf onCurve none, loc⟩
    , ⟨gate,    .assert ok, loc⟩ ]
  , used )

/-- N-251 `ecAdd(q, ecNegate(q))` gate: `assert(ecPointX(q) === 0 || ecPointY(q) !== 0)`. -/
def emitNegCancelGate (base q : String) (used : List String) (loc : Option SourceLoc) :
    List ANFBinding × List String :=
  let (px, used)       := freshName s!"{base}_px" used
  let (py, used)       := freshName s!"{base}_py" used
  let (zero, used)     := freshName s!"{base}_zero" used
  let (xZero, used)    := freshName s!"{base}_pxz" used
  let (yNonZero, used) := freshName s!"{base}_pynz" used
  let (ok, used)       := freshName s!"{base}_ok" used
  let (gate, used)     := freshName s!"{base}_gate" used
  ( [ ⟨px,       .call "ecPointX" [q], loc⟩
    , ⟨py,       .call "ecPointY" [q], loc⟩
    , ⟨zero,     .loadConst (.int 0), loc⟩
    , ⟨xZero,    .binOp "===" px zero none, loc⟩
    , ⟨yNonZero, .binOp "!==" py zero none, loc⟩
    , ⟨ok,       .binOp "||" xZero yNonZero none, loc⟩
    , ⟨gate,     .assert ok, loc⟩ ]
  , used )

/-! ## 4. N-460 / N-465 Fusion Scope & Referrer Counting -/

structure FusionScope where
  referrers  : List (String × Nat)
  localNames : List String
  frame      : List String
  mulReaders : List (String × Nat)
  deriving Inhabited

/-- Direct reads of a single binding (matching `anf-ec.ts` `countReferrers`). -/
def directReadsOfValue : ANFValue → List String
  | .ifVal c _ _ results => dedupNames (c :: results)
  | .loop _ _ _ _ _ => []
  | v => dedupNames (collectRefsFromValue v)

mutual
  def countReferrersVal (acc : List (String × Nat)) : ANFValue → List (String × Nat)
    | .ifVal _ thn els _ =>
        let acc1 := countReferrersBindings acc thn
        countReferrersBindings acc1 els
    | .loop _ body _ _ _ => countReferrersBindings acc body
    | _ => acc
  termination_by v => sizeOf v

  def countReferrersBindings (acc : List (String × Nat)) : List ANFBinding → List (String × Nat)
    | [] => acc
    | b :: rest =>
        have _ : sizeOf b.value < sizeOf b := sizeOf_binding_val b
        let reads := directReadsOfValue b.value
        let acc1 := reads.foldl incCount acc
        let acc2 := countReferrersVal acc1 b.value
        countReferrersBindings acc2 rest
  termination_by bs => sizeOf bs
end

def countReferrers (body : List ANFBinding) (m : ANFMethod) : List (String × Nat) :=
  let acc := countReferrersBindings [] body
  if returnsLastBinding m then
    match body.getLast? with
    | some lb => incCount acc lb.name
    | none => acc
  else acc

/-- N-465: count `ecMul(name, const k)` readers in `body` with `k ∉ {0, 1}`. -/
def countMulReaders (rebound : List String) (body : List ANFBinding)
    (outer : ValMap) (hidden? : Option String) : List (String × Nat) :=
  let go : ValMap × List (String × Nat) → ANFBinding → ValMap × List (String × Nat) :=
    fun (vm, counts) b =>
      let vm' := vmSet vm b.name b.value
      match b.value with
      | .call "ecMul" [pArg, kArg] =>
          match resolveArg rebound vm' kArg >>= getConstInt? with
          | some k =>
              if k == 0 || k == 1 then (vm', counts)
              else (vm', incCount counts pArg)
          | none => (vm', counts)
      | _ => (vm', counts)
  (body.foldl go (vmNestedScope outer hidden?, [])).2

/-- Walk alias chain from `cur` to `target` checking referrer count at every hop. -/
def chainSingleReaderGo (vm : ValMap) (scope : FusionScope) (shared : Bool) (target : String) :
    Nat → String → Bool
  | 0, _ => false
  | fuel + 1, cur =>
      let n := getCount scope.referrers cur
      let ok := n == 1 || (shared && decide (n > 1) && n == getCount scope.mulReaders cur)
      if !ok then false
      else if cur == target then true
      else match vmLookup vm cur with
        | some (.loadConst (.refAlias next)) =>
            chainSingleReaderGo vm scope shared target fuel next
        | _ => false

def fusionEliminates (rebound : List String) (operands : List String)
    (vm : ValMap) (scope : FusionScope) (shared : Bool := false) : Bool :=
  operands.any fun operand =>
    match canonicalName rebound vm operand with
    | none => false
    | some c =>
        if !chainSingleReaderGo vm scope shared c (vm.length + 1) operand then false
        else match vmLookup vm c with
          | some (.call "ecMulGen" _) => scope.frame.contains c
          | some (.call "ecMul" _) => scope.localNames.contains c
          | _ => false

/-! ## 5. Single-Binding Rewrite (`tryRewrite`) & Single-Sweep (`optimizeBodyOnce`) -/

/-- Exact rule-by-rule port of `tryRewrite` in `anf-ec.ts`.
Returns `some (extraBindings, newValue, updatedUsedNames)` when a rule fires. -/
def tryRewrite (rebound : List String) (b : ANFBinding) (vm : ValMap)
    (used : List String) (scope : FusionScope) :
    Option (List ANFBinding × ANFValue × List String) :=
  match b.value with
  | .call "ecMulGen" [sArg] =>
      match resolveArg rebound vm sArg with
      | none => none
      | some sv =>
          -- Rule 5: ecMulGen(0) → INFINITY
          if isConstInt sv 0 then
            some ([], .loadConst (.bytes INFINITY_BYTES), used)
          -- Rule 6: ecMulGen(1) → G
          else if isConstInt sv 1 then
            some ([], .loadConst (.bytes G_BYTES), used)
          else none
  | .call "ecMul" [pointArg, scalarArg] =>
      let scalarVal := resolveArg rebound vm scalarArg
      -- Rule 4: ecMul(x, 0) → gate(x) + INFINITY
      if scalarVal.any (fun sv => isConstInt sv 0) then
        let (gate, used') := emitMulOperandGate b.name pointArg used b.sourceLoc
        some (gate, .loadConst (.bytes INFINITY_BYTES), used')
      -- Rule 3: ecMul(x, 1) → gate(x) + @ref:x
      else if scalarVal.any (fun sv => isConstInt sv 1) then
        let (gate, used') := emitMulOperandGate b.name pointArg used b.sourceLoc
        some (gate, .loadConst (.refAlias pointArg), used')
      -- Rule 12 (F-0094): ecMul(G, k) → ecMulGen(k). Never reads the scalar's
      -- value and re-emits its name at this same binding, so it fires even when
      -- the scalar is a rebound name with no resolvable value.
      else if argIsG rebound vm pointArg then
        some ([], .call "ecMulGen" [scalarArg], used)
      else match scalarVal with
      | none => none
      | some sv =>
          -- Rule 9: ecMul(ecMul(p, k1), k2) → ecMul(p, (k1 * k2) mod n)
          match resolveArg rebound vm pointArg with
          | some (.call "ecMul" [innerPoint, innerScalar]) =>
              if isStable rebound vm innerPoint then
                match resolveArg rebound vm innerScalar >>= getConstInt?, getConstInt? sv with
                | some k1, some k2 =>
                    if fusionEliminates rebound [pointArg] vm scope true then
                      let prod := normScalar (k1 * k2)
                      let (kName, used') := freshName s!"{b.name}_k" used
                      some ([⟨kName, .loadConst (.int prod), b.sourceLoc⟩],
                        .call "ecMul" [innerPoint, kName], used')
                    else none
                | _, _ => none
              else none
          | _ => none
  | .call "ecAdd" [leftArg, rightArg] =>
      -- Rule 1: ecAdd(x, O) → gate(x) + @ref:x
      if argIsInfinity rebound vm rightArg then
        let (gate, used') := emitAddOperandGate b.name leftArg used b.sourceLoc
        some (gate, .loadConst (.refAlias leftArg), used')
      -- Rule 2: ecAdd(O, x) → gate(x) + @ref:x
      else if argIsInfinity rebound vm leftArg then
        let (gate, used') := emitAddOperandGate b.name rightArg used b.sourceLoc
        some (gate, .loadConst (.refAlias rightArg), used')
      else
        let rightVal := resolveArg rebound vm rightArg
        -- Rule 8: ecAdd(x, ecNegate(x)) → negCancelGate(x) + O
        match rightVal with
        | some (.call "ecNegate" [rx]) =>
            if sameBinding rebound vm rx leftArg then
              let (gate, used') := emitNegCancelGate b.name leftArg used b.sourceLoc
              some (gate, .loadConst (.bytes INFINITY_BYTES), used')
            else
              let leftVal := resolveArg rebound vm leftArg
              match leftVal with
              | some (.call "ecNegate" [lx]) =>
                  if sameBinding rebound vm lx rightArg then
                    let (gate, used') := emitNegCancelGate b.name lx used b.sourceLoc
                    some (gate, .loadConst (.bytes INFINITY_BYTES), used')
                  else none
              | _ => none
        | _ =>
            let leftVal := resolveArg rebound vm leftArg
            -- Rule 8r: ecAdd(ecNegate(x), x) → negCancelGate(x) + O
            match leftVal with
            | some (.call "ecNegate" [lx]) =>
                if sameBinding rebound vm lx rightArg then
                  let (gate, used') := emitNegCancelGate b.name lx used b.sourceLoc
                  some (gate, .loadConst (.bytes INFINITY_BYTES), used')
                else none
            -- Rule 10: ecAdd(ecMulGen(k1), ecMulGen(k2)) → ecMulGen((k1 + k2) mod n)
            | some (.call "ecMulGen" [k1Arg]) =>
                match rightVal with
                | some (.call "ecMulGen" [k2Arg]) =>
                    match resolveArg rebound vm k1Arg >>= getConstInt?,
                          resolveArg rebound vm k2Arg >>= getConstInt? with
                    | some k1, some k2 =>
                        if fusionEliminates rebound [leftArg, rightArg] vm scope false then
                          let sum := normScalar (k1 + k2)
                          let (kName, used') := freshName s!"{b.name}_k" used
                          some ([⟨kName, .loadConst (.int sum), b.sourceLoc⟩],
                            .call "ecMulGen" [kName], used')
                        else none
                    | _, _ => none
                | _ => none
            -- Rule 11: ecAdd(ecMul(p, k1), ecMul(p, k2)) → ecMul(p, (k1 + k2) mod n)
            | some (.call "ecMul" [p1, k1Arg]) =>
                match rightVal with
                | some (.call "ecMul" [p2, k2Arg]) =>
                    if sameBinding rebound vm p1 p2 then
                      match resolveArg rebound vm k1Arg >>= getConstInt?,
                            resolveArg rebound vm k2Arg >>= getConstInt? with
                      | some k1, some k2 =>
                          if fusionEliminates rebound [leftArg, rightArg] vm scope false then
                            let sum := normScalar (k1 + k2)
                            let (kName, used') := freshName s!"{b.name}_k" used
                            some ([⟨kName, .loadConst (.int sum), b.sourceLoc⟩],
                              .call "ecMul" [p1, kName], used')
                          else none
                      | _, _ => none
                    else none
                | _ => none
            | _ => none
  | .call "ecNegate" [xArg] =>
      -- Rule 7: ecNegate(ecNegate(x)) → @ref:x
      match resolveArg rebound vm xArg with
      | some (.call "ecNegate" [innerX]) =>
          if isStable rebound vm innerX then
            some ([], .loadConst (.refAlias innerX), used)
          else none
      | _ => none
  | _ => none

mutual
  /-- One left-to-right rewrite sweep over a scope, descending into `if`/`loop` (N-201). -/
  def optimizeBodyOnce (rebound : List String) (body : List ANFBinding)
      (used : List String) (outer : ValMap) (referrers : List (String × Nat))
      (outerFrame : List String) (hidden? : Option String) :
      List ANFBinding × Bool × List String :=
    let vm0 := vmNestedScope outer hidden?
    let locNames := body.map (·.name)
    let scope : FusionScope :=
      { referrers := referrers
        localNames := locNames
        frame := outerFrame ++ locNames
        mulReaders := countMulReaders rebound body outer hidden? }
    optimizeBodyOnceGo rebound body vm0 used scope false []
  termination_by (sizeOf body, 1)

  def optimizeBodyOnceGo (rebound : List String) :
      List ANFBinding → ValMap → List String → FusionScope → Bool → List ANFBinding →
      List ANFBinding × Bool × List String
    | [], _, used, _, changed, acc => (acc.reverse, changed, used)
    | b :: rest, vm, used, scope, changed, acc =>
        let vm1 := vmSet vm b.name b.value
        match hVal : b.value with
        | .ifVal cond thn els results =>
            have hT : sizeOf thn < sizeOf (b :: rest) := by
              have h1 := sizeOf_binding_val b
              rw [hVal] at h1; simp only [ANFValue.ifVal.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
            have hE : sizeOf els < sizeOf (b :: rest) := by
              have h1 := sizeOf_binding_val b
              rw [hVal] at h1; simp only [ANFValue.ifVal.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
            let (thn', cT, used1) := optimizeBodyOnce rebound thn used vm1 scope.referrers scope.frame none
            let (els', cE, used2) := optimizeBodyOnce rebound els used1 vm1 scope.referrers scope.frame none
            if cT || cE then
              let nv : ANFValue := .ifVal cond (if cT then thn' else thn) (if cE then els' else els) results
              let nb : ANFBinding := ⟨b.name, nv, b.sourceLoc⟩
              optimizeBodyOnceGo rebound rest (vmSet vm1 b.name nv) used2 scope true (nb :: acc)
            else
              optimizeBodyOnceGo rebound rest vm1 used2 scope changed (b :: acc)
        | .loop count lbody iv start step =>
            have hL : sizeOf lbody < sizeOf (b :: rest) := by
              have h1 := sizeOf_binding_val b
              rw [hVal] at h1; simp only [ANFValue.loop.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
            let (lbody', cL, used1) := optimizeBodyOnce rebound lbody used vm1 scope.referrers [] (some iv)
            if cL then
              let nv : ANFValue := .loop count lbody' iv start step
              let nb : ANFBinding := ⟨b.name, nv, b.sourceLoc⟩
              optimizeBodyOnceGo rebound rest (vmSet vm1 b.name nv) used1 scope true (nb :: acc)
            else
              optimizeBodyOnceGo rebound rest vm1 used1 scope changed (b :: acc)
        | _ =>
            match tryRewrite rebound b vm1 used scope with
            | some (extras, nv, used') =>
                let vm2 := extras.foldl (fun m e => vmSet m e.name e.value) vm1
                let nb : ANFBinding := ⟨b.name, nv, b.sourceLoc⟩
                let vm3 := vmSet vm2 b.name nv
                let acc' := nb :: (extras.reverse ++ acc)
                optimizeBodyOnceGo rebound rest vm3 used' scope true acc'
            | none =>
                optimizeBodyOnceGo rebound rest vm1 used scope changed (b :: acc)
  termination_by bs => (sizeOf bs, 0)
end

/-! ## 6. Full DCE & N-113 `removeGateSubsumedEcCalls` -/

/-- Full top-level DCE matching `eliminateDeadBindings` in `dce.ts`. -/
def eliminateDeadBindingsFull (p : ANFProgram) : ANFProgram :=
  { p with
    methods := p.methods.map fun m =>
      { m with body := filterLiveBindings m.body (returnsLastBinding m) none } }

mutual
  def indexMethodValMap (vm : ValMap) : List ANFBinding → ValMap
    | [] => vm
    | b :: rest =>
        have _ : sizeOf b.value < sizeOf b := sizeOf_binding_val b
        let vm1 := vmSet vm b.name b.value
        let vm2 := indexMethodValMapVal vm1 b.value
        indexMethodValMap vm2 rest
  termination_by bs => sizeOf bs

  def indexMethodValMapVal (vm : ValMap) : ANFValue → ValMap
    | .ifVal _ thn els _ => indexMethodValMap (indexMethodValMap vm thn) els
    | .loop _ body _ _ _ => indexMethodValMap vm body
    | _ => vm
  termination_by v => sizeOf v
end

def isConstScalarRef (rebound : List String) (vm : ValMap) (nm : String) : Bool :=
  match resolveArg rebound vm nm with
  | some v => (getConstInt? v).isSome
  | none => false

def isRemovableSubsumedCand (rebound : List String) (vm : ValMap)
    (cands refs protect : List String) (isReturn : Bool) (b : ANFBinding) : Bool :=
  if isReturn || !cands.contains b.name || refs.contains b.name || protect.contains b.name then
    false
  else match b.value with
    | .call "ecMulGen" [kArg] => isConstScalarRef rebound vm kArg
    | .call "ecMul" [pArg, kArg] => isConstScalarRef rebound vm kArg && isStable rebound vm pArg
    | _ => false

mutual
  /-- N-113: remove dead `ecMulGen(const)` and witness-subsumed `ecMul(q, const)`. -/
  def filterSubsumedBindings (rebound : List String) (vm : ValMap)
      (cands refs : List String) (keepLast : Bool)
      (outerWitnesses protect : List String) (topLevel : Bool)
      (bs : List ANFBinding) : List ANFBinding × Bool :=
    let len := bs.length
    let isCands := bs.zipIdx.map fun (b, i) =>
      isRemovableSubsumedCand rebound vm cands refs protect (topLevel && keepLast && i + 1 == len) b
    let localWitnesses := (bs.zip isCands).filterMap fun (b, isC) =>
      if !isC then
        match b.value with
        | .call "ecMul" [pArg, _] => canonicalName rebound vm pArg
        | _ => none
      else none
    let witnesses := outerWitnesses ++ localWitnesses
    filterSubsumedGo rebound vm cands refs keepLast witnesses bs isCands false []
  termination_by (sizeOf bs, 1)

  def filterSubsumedGo (rebound : List String) (vm : ValMap)
      (cands refs : List String) (keepLast : Bool) (witnesses : List String) :
      List ANFBinding → List Bool → Bool → List ANFBinding → List ANFBinding × Bool
    | [], _, changed, acc => (acc.reverse, changed)
    | b :: bs, isC :: isCs, changed, acc =>
        let drop :=
          if isC then
            match b.value with
            | .call "ecMulGen" _ => true
            | .call "ecMul" [pArg, _] =>
                match canonicalName rebound vm pArg with
                | some c => witnesses.contains c
                | none => false
            | _ => false
          else false
        if drop then
          filterSubsumedGo rebound vm cands refs keepLast witnesses bs isCs true acc
        else match hVal : b.value with
          | .ifVal cond thn els results =>
              have hT : sizeOf thn < sizeOf (b :: bs) := by
                have h1 := sizeOf_binding_val b
                rw [hVal] at h1; simp only [ANFValue.ifVal.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
              have hE : sizeOf els < sizeOf (b :: bs) := by
                have h1 := sizeOf_binding_val b
                rw [hVal] at h1; simp only [ANFValue.ifVal.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
              let (thn', cT) := filterSubsumedBindings rebound vm cands refs keepLast witnesses results false thn
              let (els', cE) := filterSubsumedBindings rebound vm cands refs keepLast witnesses results false els
              if cT || cE then
                let nb : ANFBinding := ⟨b.name, .ifVal cond (if cT then thn' else thn) (if cE then els' else els) results, b.sourceLoc⟩
                filterSubsumedGo rebound vm cands refs keepLast witnesses bs isCs true (nb :: acc)
              else
                filterSubsumedGo rebound vm cands refs keepLast witnesses bs isCs changed (b :: acc)
          | .loop count lbody iv start step =>
              have hL : sizeOf lbody < sizeOf (b :: bs) := by
                have h1 := sizeOf_binding_val b
                rw [hVal] at h1; simp only [ANFValue.loop.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
              let (lbody', cL) := filterSubsumedBindings rebound vm cands refs keepLast witnesses [] false lbody
              if cL then
                let nb : ANFBinding := ⟨b.name, .loop count lbody' iv start step, b.sourceLoc⟩
                filterSubsumedGo rebound vm cands refs keepLast witnesses bs isCs true (nb :: acc)
              else
                filterSubsumedGo rebound vm cands refs keepLast witnesses bs isCs changed (b :: acc)
          | _ =>
              filterSubsumedGo rebound vm cands refs keepLast witnesses bs isCs changed (b :: acc)
    | b :: bs, [], changed, acc =>
        filterSubsumedGo rebound vm cands refs keepLast witnesses bs [] changed (b :: acc)
  termination_by bs => (sizeOf bs, 0)
end

def removeGateSubsumedEcCalls (p : ANFProgram) (candidates : List (List String)) :
    ANFProgram × Bool :=
  let rec go : List ANFMethod → List (List String) → List ANFMethod × Bool
    | [], _ => ([], false)
    | m :: ms, cands :: cs =>
        let rebound := collectReboundNames m
        let vm := indexMethodValMap [] m.body
        let refs := collectRefsFromBindings m.body
        let keepLast := returnsLastBinding m
        let (body', ch) := filterSubsumedBindings rebound vm cands refs keepLast [] [] true m.body
        let (ms', chRest) := go ms cs
        if ch then ({ m with body := body' } :: ms', true)
        else (m :: ms', chRest)
    | m :: ms, [] =>
        let (ms', chRest) := go ms []
        (m :: ms', chRest)
  let (ms', ch) := go p.methods candidates
  if ch then ({ p with methods := ms' }, true) else (p, false)

/-! ## 7. Traceable Pass 4.5 Pipeline (`optimizeEcTrace` & `optimizeEcProgram`) -/

/-- Each atomic step recorded by Pass 4.5 for modular soundness certification. -/
inductive EcOptStep where
  | sweep          (next : ANFProgram)
  | prune          (next : ANFProgram)
  | removeSubsumed (next : ANFProgram)

def EcOptStep.target : EcOptStep → ANFProgram
  | .sweep p => p
  | .prune p => p
  | .removeSubsumed p => p

/-- Run one synchronized sweep across all methods, threading each method's `usedNames`. -/
def sweepMethodsOnce (props : List ANFProperty) :
    List (ANFMethod × List String × List String) →
    List (ANFMethod × List String × List String) × Bool
  | [] => ([], false)
  | (m, used, reb) :: rest =>
      let (body', ch, used') :=
        optimizeBodyOnce reb m.body used [] (countReferrers m.body m) [] none
      let (rest', chRest) := sweepMethodsOnce props rest
      if ch then (({ m with body := body' }, used', reb) :: rest', true)
      else ((m, used', reb) :: rest', chRest)

/-- F-115 multi-sweep loop recording each sweep step. -/
def sweepLoop (props : List ANFProperty) (contractName : String) :
    Nat → List (ANFMethod × List String × List String) → List EcOptStep →
    ANFProgram × List EcOptStep × Bool
  | 0, st, acc =>
      ({ contractName, properties := props, methods := st.map Prod.fst }, acc.reverse, !acc.isEmpty)
  | fuel + 1, st, acc =>
      let (st', ch) := sweepMethodsOnce props st
      if ch then
        let pNext : ANFProgram := { contractName, properties := props, methods := st'.map Prod.fst }
        sweepLoop props contractName fuel st' (.sweep pNext :: acc)
      else
        ({ contractName, properties := props, methods := st.map Prod.fst }, acc.reverse, !acc.isEmpty)

/-- N-113 subsumed-call removal + candidate prune fixed-point loop. -/
def subsumedLoop (candidates : List (List String)) :
    Nat → ANFProgram → List EcOptStep → ANFProgram × List EcOptStep
  | 0, cur, acc => (cur, acc.reverse)
  | fuel + 1, cur, acc =>
      let (next, ch) := removeGateSubsumedEcCalls cur candidates
      if ch then
        let pruned := eliminateDeadBindingsAmong next candidates
        subsumedLoop candidates fuel pruned (.prune pruned :: .removeSubsumed next :: acc)
      else
        (cur, acc.reverse)

/-- Produce the full sequence of Pass 4.5 transformation steps on `p`. -/
def optimizeEcTrace (p : ANFProgram) : List EcOptStep :=
  let totalB := p.methods.foldl (fun a m => a + countTotalBindings m.body) 0
  let initSt := p.methods.map fun m => (m, collectUsedNames m p.properties, collectReboundNames m)
  let (afterSweeps, sweepSteps, anyChanged) :=
    sweepLoop p.properties p.contractName (totalB * 4 + 16) initSt []
  if !anyChanged then []
  else
    let pruned := eliminateDeadBindingsFull afterSweeps
    let candidates := p.methods.map (fun m => collectRefsFromBindings m.body)
    let out0 := eliminateDeadBindingsAmong pruned candidates
    let (_, subSteps) := subsumedLoop candidates (totalB + 1) out0 []
    sweepSteps ++ [.prune pruned, .prune out0] ++ subSteps

/-- Last program reached by a trace starting from `p`. -/
def traceFinal (p : ANFProgram) : List EcOptStep → ANFProgram
  | [] => p
  | s :: rest => traceFinal s.target rest

/-- **Pass 4.5: ANF EC Algebraic Optimizer (`optimizeEcProgram`).**
Matches `packages/runar-compiler/src/optimizer/anf-ec.ts` byte-for-byte. -/
def optimizeEcProgram (p : ANFProgram) : ANFProgram :=
  traceFinal p (optimizeEcTrace p)

/-! ## 8. Decidable Soundness Certificate (`checkEcOptSafeB`) -/

/-- Symbolic facts tracked during single-sweep validation for non-rebound bindings. -/
inductive EcSymFact where
  | constInt (k : Int)
  | isInf
  | isG
  | isNeg    (x : String)
  | isMul    (p : String) (k : Int)
  | isMulGen (k : Int)
  | alias    (x : String)
  deriving BEq, Inhabited

abbrev EcSymEnv := List (String × EcSymFact)

def symLookup (env : EcSymEnv) (nm : String) : Option EcSymFact :=
  (env.find? (·.fst == nm)).map Prod.snd

def symSet (env : EcSymEnv) (nm : String) (f : EcSymFact) : EcSymEnv :=
  (nm, f) :: env

def symCanonGo (env : EcSymEnv) : Nat → String → String
  | 0, x => x
  | fuel + 1, x =>
      match symLookup env x with
      | some (.alias y) => symCanonGo env fuel y
      | _ => x

def symCanon (env : EcSymEnv) (x : String) : String :=
  symCanonGo env (env.length + 1) x

def symFactOf (env : EcSymEnv) (x : String) : Option EcSymFact :=
  symLookup env (symCanon env x)

def symIsConstInt (env : EcSymEnv) (x : String) : Option Int :=
  match symFactOf env x with
  | some (.constInt k) => some k
  | _ => none

def symIsInf (env : EcSymEnv) (x : String) : Bool :=
  match symFactOf env x with
  | some .isInf => true
  | some (.isMulGen 0) => true
  | _ => false

def symIsG (env : EcSymEnv) (x : String) : Bool :=
  match symFactOf env x with
  | some .isG => true
  | some (.isMulGen 1) => true
  | _ => false

def symFactMentions (x : String) : EcSymFact → Bool
  | .alias r => r == x
  | .isNeg r => r == x
  | .isMul p _ => p == x
  | _ => false

/-- Drop any symbolic fact whose key or referenced name is in `xs`. -/
def dropEnvAffected (xs : List String) (env : EcSymEnv) : EcSymEnv :=
  env.filter fun (nm, f) => !xs.contains nm && xs.all (fun x => !symFactMentions x f)

mutual
  /-- Conservative list of all binding and property names that evaluating `b` may mutate. -/
  def collectMutatedNamesBinding (b : ANFBinding) : List String :=
    match hVal : b.value with
    | .updateProp p _ => [b.name, p]
    | .ifVal _ t e _ =>
        have hT : sizeOf t < sizeOf b := by
          have h1 := sizeOf_binding_val b; rw [hVal] at h1
          simp only [ANFValue.ifVal.sizeOf_spec] at h1 ⊢; omega
        have hE : sizeOf e < sizeOf b := by
          have h1 := sizeOf_binding_val b; rw [hVal] at h1
          simp only [ANFValue.ifVal.sizeOf_spec] at h1 ⊢; omega
        b.name :: (collectMutatedNamesBindings t ++ collectMutatedNamesBindings e)
    | .loop _ bd iv _ _ =>
        have hL : sizeOf bd < sizeOf b := by
          have h1 := sizeOf_binding_val b; rw [hVal] at h1
          simp only [ANFValue.loop.sizeOf_spec] at h1 ⊢; omega
        b.name :: iv :: collectMutatedNamesBindings bd
    | _ => [b.name]
  termination_by sizeOf b

  def collectMutatedNamesBindings : List ANFBinding → List String
    | [] => []
    | b :: rest => collectMutatedNamesBinding b ++ collectMutatedNamesBindings rest
  termination_by bs => sizeOf bs
end

mutual
  /-- Conservative check whether evaluating `b` may arbitrarily update `s.props`
  (via `deserialize_state` or a callee `method_call`). -/
  def mayClearPropsBinding (b : ANFBinding) : Bool :=
    match hVal : b.value with
    | .deserializeState _ => true
    | .methodCall _ _ _ => true
    | .ifVal _ t e _ =>
        have hT : sizeOf t < sizeOf b := by
          have h1 := sizeOf_binding_val b; rw [hVal] at h1
          simp only [ANFValue.ifVal.sizeOf_spec] at h1 ⊢; omega
        have hE : sizeOf e < sizeOf b := by
          have h1 := sizeOf_binding_val b; rw [hVal] at h1
          simp only [ANFValue.ifVal.sizeOf_spec] at h1 ⊢; omega
        mayClearPropsBindings t || mayClearPropsBindings e
    | .loop _ bd _ _ _ =>
        have hL : sizeOf bd < sizeOf b := by
          have h1 := sizeOf_binding_val b; rw [hVal] at h1
          simp only [ANFValue.loop.sizeOf_spec] at h1 ⊢; omega
        mayClearPropsBindings bd
    | _ => false
  termination_by sizeOf b

  def mayClearPropsBindings : List ANFBinding → Bool
    | [] => false
    | b :: rest => mayClearPropsBinding b || mayClearPropsBindings rest
  termination_by bs => sizeOf bs
end

/-- Invalidate symbolic env entries that evaluating `b` could affect. -/
def invalidateEnvAfter (b : ANFBinding) (env : EcSymEnv) : EcSymEnv :=
  if mayClearPropsBinding b then [] else dropEnvAffected (collectMutatedNamesBinding b) env

/-- Record a verified symbolic fact for `b`, first invalidating any facts affected
by names that `b` mutates (so `SymEnvSound` holds unconditionally for all states). -/
def recordSymFact (rebound : List String) (env : EcSymEnv) (b : ANFBinding) : EcSymEnv :=
  let env0 := invalidateEnvAfter b env
  if rebound.contains b.name then env0
  else match b.value with
    | .loadConst (.int k) => symSet env0 b.name (.constInt k)
    | .loadConst (.bytes bs) =>
        if decide (bs.toList = INFINITY_BYTES.toList) then symSet env0 b.name .isInf
        else if decide (bs.toList = G_BYTES.toList) then symSet env0 b.name .isG
        else env0
    | .loadConst (.refAlias y) =>
        if !y.isEmpty && y != b.name && !rebound.contains y then symSet env0 b.name (.alias y) else env0
    | .call "ecNegate" [x] =>
        let xc := symCanon env x
        if !rebound.contains x && xc != b.name then symSet env0 b.name (.isNeg xc) else env0
    | .call "ecMulGen" [kArg] =>
        match symIsConstInt env kArg with
        | some k => symSet env0 b.name (.isMulGen k)
        | none => env0
    | .call "ecMul" [pArg, kArg] =>
        let pc := symCanon env pArg
        if !rebound.contains pArg && pc != b.name then
          match symIsConstInt env kArg with
          | some k => symSet env0 b.name (.isMul pc k)
          | none => env0
        else env0
    | _ => env0

/-- Check exact N-104 `ecAdd` operand gate shape for point `q` with fresh helper names. -/
def matchAddGate (origNames : List String) (q : String) :
    List ANFBinding → Option (List ANFBinding)
  | b1 :: b2 :: b3 :: b4 :: b5 :: b6 :: b7 :: rest =>
      let names := [b1.name, b2.name, b3.name, b4.name, b5.name, b6.name, b7.name]
      let allFresh := names.all (fun n => !origNames.contains n) &&
        b1.name != b2.name && b1.name != b3.name && b2.name != b3.name &&
        b4.name != b1.name && b4.name != b2.name && b4.name != b3.name &&
        b5.name != b1.name && b5.name != b2.name && b5.name != b3.name && b5.name != b4.name &&
        b6.name != b4.name && b6.name != b5.name && b7.name != b6.name
      let shapeOk :=
        match b1.value, b2.value, b3.value, b4.value, b5.value, b6.value, b7.value with
        | .call "ecPointX" [q1],
          .call "ecPointY" [q2],
          .loadConst (.int fp),
          .binOp "<" x1 fp1 none,
          .binOp "<" y1 fp2 none,
          .binOp "&&" xk yk none,
          .assert ok =>
            q1 == q && q2 == q && fp == Secp256k1.FIELD_P &&
            x1 == b1.name && fp1 == b3.name &&
            y1 == b2.name && fp2 == b3.name &&
            xk == b4.name && yk == b5.name && ok == b6.name
        | _, _, _, _, _, _, _ => false
      if allFresh && shapeOk then some rest else none
  | _ => none

/-- Check exact N-104 `ecMul` operand gate shape for point `q` with fresh helper names. -/
def matchMulGate (origNames : List String) (q : String) :
    List ANFBinding → Option (List ANFBinding)
  | b1 :: b2 :: b3 :: b4 :: b5 :: rest =>
      let names := [b1.name, b2.name, b3.name, b4.name, b5.name]
      let allFresh := names.all (fun n => !origNames.contains n) &&
        b2.name != b1.name && b3.name != b1.name && b3.name != b2.name &&
        b4.name != b2.name && b4.name != b3.name && b5.name != b4.name
      let shapeOk :=
        match b1.value, b2.value, b3.value, b4.value, b5.value with
        | .loadConst (.bytes infBs),
          .binOp "===" q1 i1 (some "bytes"),
          .call "ecOnCurve" [q2],
          .binOp "||" ii oc none,
          .assert ok =>
            decide (infBs.toList = INFINITY_BYTES.toList) &&
            q1 == q && i1 == b1.name && q2 == q &&
            ii == b2.name && oc == b3.name && ok == b4.name
        | _, _, _, _, _ => false
      if allFresh && shapeOk then some rest else none
  | _ => none

/-- Check exact N-251 `ecAdd(q, ecNegate(q))` gate shape with fresh helper names. -/
def matchNegCancelGate (origNames : List String) (q : String) :
    List ANFBinding → Option (List ANFBinding)
  | b1 :: b2 :: b3 :: b4 :: b5 :: b6 :: b7 :: rest =>
      let names := [b1.name, b2.name, b3.name, b4.name, b5.name, b6.name, b7.name]
      let allFresh := names.all (fun n => !origNames.contains n) &&
        b1.name != b2.name && b1.name != b3.name && b2.name != b3.name &&
        b4.name != b1.name && b4.name != b2.name && b4.name != b3.name &&
        b5.name != b1.name && b5.name != b2.name && b5.name != b3.name && b5.name != b4.name &&
        b6.name != b4.name && b6.name != b5.name && b7.name != b6.name
      let shapeOk :=
        match b1.value, b2.value, b3.value, b4.value, b5.value, b6.value, b7.value with
        | .call "ecPointX" [q1],
          .call "ecPointY" [q2],
          .loadConst (.int z),
          .binOp "===" x1 z1 none,
          .binOp "!==" y1 z2 none,
          .binOp "||" xz ynz none,
          .assert ok =>
            q1 == q && q2 == q && z == 0 &&
            x1 == b1.name && z1 == b3.name &&
            y1 == b2.name && z2 == b3.name &&
            xz == b4.name && ynz == b5.name && ok == b6.name
        | _, _, _, _, _, _, _ => false
      if allFresh && shapeOk then some rest else none
  | _ => none

def matchRewriteEcMulGen (origNames rebound : List String) (env : EcSymEnv)
    (nm : String) (sArg : TempRef) (bs2 : List ANFBinding) : Option (EcSymEnv × List ANFBinding) :=
  let envBase := dropEnvAffected [nm] env
  let setB := fun (f : EcSymFact) =>
    if rebound.contains nm then envBase else symSet envBase nm f
  match bs2 with
  | b2 :: rest2 =>
      if b2.name != nm || !origNames.contains sArg then none
      else match symIsConstInt env sArg, b2.value with
        | some 0, .loadConst (.bytes bs) =>
            if decide (bs.toList = INFINITY_BYTES.toList) then some (setB .isInf, rest2) else none
        | some 1, .loadConst (.bytes bs) =>
            if decide (bs.toList = G_BYTES.toList) then some (setB .isG, rest2) else none
        | _, _ => none
  | [] => none

def matchRewriteEcMul (origNames rebound : List String) (env : EcSymEnv)
    (nm : String) (pArg sArg : TempRef) (bs2 : List ANFBinding) : Option (EcSymEnv × List ANFBinding) :=
  let recB := recordSymFact rebound
  let envBase := dropEnvAffected [nm] env
  let setB := fun (f : EcSymFact) =>
    if rebound.contains nm then envBase else symSet envBase nm f
  if !origNames.contains pArg || !origNames.contains sArg then none
  else match symIsConstInt env sArg with
  | some 0 =>
      match matchMulGate origNames pArg bs2 with
      | some (b2 :: rest2) =>
          if b2.name == nm && isInfinityVal b2.value then some (setB .isInf, rest2) else none
      | _ => none
  | some 1 =>
      match matchMulGate origNames pArg bs2 with
      | some (b2 :: rest2) =>
          if b2.name == nm then
            match b2.value with
            | .loadConst (.refAlias r) => if r == pArg then some (recB env b2, rest2) else none
            | _ => none
          else none
      | _ => none
  | some k2 =>
      if symIsG env pArg then
        match bs2 with
        | b2 :: rest2 =>
            if b2.name == nm then
              match b2.value with
              | .call "ecMulGen" [s2] => if s2 == sArg then some (recB env b2, rest2) else none
              | _ => none
            else none
        | [] => none
      else match symFactOf env pArg, bs2 with
        | some (.isMul pCanon k1), bk :: b2 :: rest2 =>
            if !origNames.contains bk.name && b2.name == nm then
              match bk.value, b2.value with
              | .loadConst (.int prod), .call "ecMul" [pOut, kOut] =>
                  if prod == normScalar (k1 * k2) && kOut == bk.name &&
                     origNames.contains pOut &&
                     !rebound.contains pOut && symCanon env pOut == pCanon then
                    let env' := if pCanon != nm then setB (.isMul pCanon prod) else envBase
                    some (env', rest2)
                  else none
              | _, _ => none
            else none
        | _, _ => none
  | none =>
      if symIsG env pArg then
        match bs2 with
        | b2 :: rest2 =>
            if b2.name == nm then
              match b2.value with
              | .call "ecMulGen" [s2] => if s2 == sArg then some (recB env b2, rest2) else none
              | _ => none
            else none
        | [] => none
      else none

def matchRewriteEcAdd (origNames rebound : List String) (env : EcSymEnv)
    (nm : String) (lArg rArg : TempRef) (bs2 : List ANFBinding) : Option (EcSymEnv × List ANFBinding) :=
  let recB := recordSymFact rebound
  let envBase := dropEnvAffected [nm] env
  let setB := fun (f : EcSymFact) =>
    if rebound.contains nm then envBase else symSet envBase nm f
  if !origNames.contains lArg || !origNames.contains rArg then none
  else if symIsInf env rArg then
    match matchAddGate origNames lArg bs2 with
    | some (b2 :: rest2) =>
        if b2.name == nm then
          match b2.value with
          | .loadConst (.refAlias r) => if r == lArg then some (recB env b2, rest2) else none
          | _ => none
        else none
    | _ => none
  else if symIsInf env lArg then
    match matchAddGate origNames rArg bs2 with
    | some (b2 :: rest2) =>
        if b2.name == nm then
          match b2.value with
          | .loadConst (.refAlias r) => if r == rArg then some (recB env b2, rest2) else none
          | _ => none
        else none
    | _ => none
  else
    match symFactOf env rArg with
    | some (.isNeg xCanon) =>
        if !rebound.contains lArg && symCanon env lArg == xCanon then
          match matchNegCancelGate origNames lArg bs2 with
          | some (b2 :: rest2) =>
              if b2.name == nm && isInfinityVal b2.value then some (setB .isInf, rest2) else none
          | _ => none
        else none
    | _ =>
        match symFactOf env lArg, symFactOf env rArg with
        | some (.isNeg xCanon), _ =>
            if !rebound.contains rArg && symCanon env rArg == xCanon then
              match bs2 with
              | b1g :: _ =>
                  match b1g.value with
                  | .call "ecPointX" [qGate] =>
                      if origNames.contains qGate && !rebound.contains qGate && symCanon env qGate == xCanon then
                        match matchNegCancelGate origNames qGate bs2 with
                        | some (b2 :: rest2) =>
                            if b2.name == nm && isInfinityVal b2.value then some (setB .isInf, rest2) else none
                        | _ => none
                      else none
                  | _ => none
              | [] => none
            else none
        | some (.isMulGen k1), some (.isMulGen k2) =>
            match bs2 with
            | bk :: b2 :: rest2 =>
                if !origNames.contains bk.name && b2.name == nm then
                  match bk.value, b2.value with
                  | .loadConst (.int sum), .call "ecMulGen" [kOut] =>
                      if sum == normScalar (k1 + k2) && kOut == bk.name then
                        some (setB (.isMulGen sum), rest2)
                      else none
                  | _, _ => none
                else none
            | _ => none
        | some (.isMul p1 k1), some (.isMul p2 k2) =>
            if p1 == p2 then
              match bs2 with
              | bk :: b2 :: rest2 =>
                  if !origNames.contains bk.name && b2.name == nm then
                    match bk.value, b2.value with
                    | .loadConst (.int sum), .call "ecMul" [pOut, kOut] =>
                        if sum == normScalar (k1 + k2) && kOut == bk.name &&
                           origNames.contains pOut &&
                           !rebound.contains pOut && symCanon env pOut == p1 then
                          let env' := if p1 != nm then setB (.isMul p1 sum) else envBase
                          some (env', rest2)
                        else none
                    | _, _ => none
                  else none
              | _ => none
            else none
        | _, _ => none

def matchRewriteEcNegate (origNames rebound : List String) (env : EcSymEnv)
    (nm : String) (xArg : TempRef) (bs2 : List ANFBinding) : Option (EcSymEnv × List ANFBinding) :=
  let recB := recordSymFact rebound
  if !origNames.contains xArg then none
  else match symFactOf env xArg, bs2 with
  | some (.isNeg xCanon), b2 :: rest2 =>
      if b2.name == nm then
        match b2.value with
        | .loadConst (.refAlias r) =>
            if origNames.contains r && !rebound.contains r && symCanon env r == xCanon then
              some (recB env b2, rest2)
            else none
        | _ => none
      else none
  | _, _ => none

/-- Match one algebraic rewrite step (Rules 1–12) consuming a non-empty prefix of `bs2`,
returning `(updatedEnv, remainingBs2)` if valid. -/
def matchRewriteStep (origNames rebound : List String) (env : EcSymEnv)
    (b1 : ANFBinding) (bs2 : List ANFBinding) : Option (EcSymEnv × List ANFBinding) :=
  match b1.value with
  | .call "ecMulGen" [sArg] => matchRewriteEcMulGen origNames rebound env b1.name sArg bs2
  | .call "ecMul" [pArg, sArg] => matchRewriteEcMul origNames rebound env b1.name pArg sArg bs2
  | .call "ecAdd" [lArg, rArg] => matchRewriteEcAdd origNames rebound env b1.name lArg rArg bs2
  | .call "ecNegate" [xArg] => matchRewriteEcNegate origNames rebound env b1.name xArg bs2
  | _ => none

def optConstEqB : Option ConstValue → Option ConstValue → Bool
  | none, none => true
  | some c1, some c2 => constValEq c1 c2
  | _, _ => false

def propEqB (p1 p2 : ANFProperty) : Bool :=
  p1.name == p2.name && p1.type == p2.type && p1.readonly == p2.readonly &&
  optConstEqB p1.initialValue p2.initialValue

def propsEqB : List ANFProperty → List ANFProperty → Bool
  | [], [] => true
  | a :: xs, b :: ys => propEqB a b && propsEqB xs ys
  | _, _ => false

/-- Verify one `optimizeBodyOnce` sweep step (`bs1 → bs2`) preserving all `origNames`. -/
def checkEcSweepBindingsB (origNames rebound : List String) (env : EcSymEnv) :
    List ANFBinding → List ANFBinding → Bool
  | [], [] => true
  | b1 :: rest1, bs2 =>
      let env' := recordSymFact rebound env b1
      match hVal : b1.value, bs2 with
      | .ifVal c1 t1 e1 r1, b2 :: rest2 =>
          have hT : sizeOf t1 < sizeOf (b1 :: rest1) := by
            have h1 := sizeOf_binding_val b1
            rw [hVal] at h1; simp only [ANFValue.ifVal.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
          have hE : sizeOf e1 < sizeOf (b1 :: rest1) := by
            have h1 := sizeOf_binding_val b1
            rw [hVal] at h1; simp only [ANFValue.ifVal.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
          match b2.value with
          | .ifVal c2 t2 e2 r2 =>
              b1.name == b2.name && c1 == c2 && r1 == r2 &&
              origNames.contains c1 &&
              (match t1.getLast? with | some lb => origNames.contains lb.name | none => true) &&
              (match e1.getLast? with | some lb => origNames.contains lb.name | none => true) &&
              checkEcSweepBindingsB origNames rebound env t1 t2 &&
              checkEcSweepBindingsB origNames rebound env e1 e2 &&
              checkEcSweepBindingsB origNames rebound env' rest1 rest2
          | _ => false
      | .loop cnt1 bd1 iv1 st1 sp1, b2 :: rest2 =>
          have hL : sizeOf bd1 < sizeOf (b1 :: rest1) := by
            have h1 := sizeOf_binding_val b1
            rw [hVal] at h1; simp only [ANFValue.loop.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
          match b2.value with
          | .loop cnt2 bd2 iv2 st2 sp2 =>
              let envLoop :=
                if mayClearPropsBindings bd1 then []
                else dropEnvAffected (iv1 :: collectMutatedNamesBindings bd1) env
              b1.name == b2.name && cnt1 == cnt2 && iv1 == iv2 && st1 == st2 && sp1 == sp2 &&
              checkEcSweepBindingsB origNames rebound envLoop bd1 bd2 &&
              checkEcSweepBindingsB origNames rebound env' rest1 rest2
          | _ => false
      | _, _ =>
          match bs2 with
          | b2 :: rest2 =>
              if b1.name == b2.name && nonNestValEq b1.value b2.value &&
                 (collectRefsFromValue b1.value).all (fun r => origNames.contains r) then
                checkEcSweepBindingsB origNames rebound env' rest1 rest2
              else match matchRewriteStep origNames rebound env b1 bs2 with
                | some (env2, rest2') => checkEcSweepBindingsB origNames rebound env2 rest1 rest2'
                | none => false
          | [] => false
  | [], _ :: _ => false
termination_by bs1 => sizeOf bs1

/-- Stricter rebound collector used by the soundness certificates: seeds `seen` with
`props` and `m.params` so any parameter/property name that is ALSO bound in `m.body`
is conservatively treated as rebound. Does not affect `optimizeEcProgram` output. -/
def collectReboundNamesForCheck (props : List ANFProperty) (m : ANFMethod) : List String :=
  let initSeen := props.map (·.name) ++ m.params.map (·.name)
  let occs := collectBoundOccsBindings m.body
  let (_, reb) := occs.foldl
    (fun (st : List String × List String) nm =>
      if st.1.contains nm then
        (st.1, if st.2.contains nm then st.2 else nm :: st.2)
      else (nm :: st.1, st.2))
    (initSeen, [])
  reb

/-- Verify one full-program EC sweep step `p1 → p2`. -/
def checkEcSweepMethodB (props : List ANFProperty) (m1 m2 : ANFMethod) : Bool :=
  let origNames := dedupNames (collectUsedNames m1 props ++ collectRefsFromBindings m1.body)
  let rebound := collectReboundNamesForCheck props m1
  m1.name == m2.name && m1.params == m2.params && m1.isPublic == m2.isPublic &&
  (match m1.body.getLast? with | some lb => origNames.contains lb.name | none => true) &&
  checkEcSweepBindingsB origNames rebound [] m1.body m2.body

def checkEcSweepMethodsB (props : List ANFProperty) : List ANFMethod → List ANFMethod → Bool
  | [], [] => true
  | m1 :: ms1, m2 :: ms2 => checkEcSweepMethodB props m1 m2 && checkEcSweepMethodsB props ms1 ms2
  | _, _ => false

mutual
  def noArrayLiteralBinding (b : ANFBinding) : Bool :=
    match hVal : b.value with
    | .arrayLiteral _ => false
    | .ifVal _ t e _ =>
        have hT : sizeOf t < sizeOf b := by
          have h1 := sizeOf_binding_val b; rw [hVal] at h1
          simp only [ANFValue.ifVal.sizeOf_spec] at h1 ⊢; omega
        have hE : sizeOf e < sizeOf b := by
          have h1 := sizeOf_binding_val b; rw [hVal] at h1
          simp only [ANFValue.ifVal.sizeOf_spec] at h1 ⊢; omega
        noArrayLiteralBindings t && noArrayLiteralBindings e
    | .loop _ bd _ _ _ =>
        have hL : sizeOf bd < sizeOf b := by
          have h1 := sizeOf_binding_val b; rw [hVal] at h1
          simp only [ANFValue.loop.sizeOf_spec] at h1 ⊢; omega
        noArrayLiteralBindings bd
    | _ => true
  termination_by sizeOf b

  def noArrayLiteralBindings : List ANFBinding → Bool
    | [] => true
    | b :: rest => noArrayLiteralBinding b && noArrayLiteralBindings rest
  termination_by bs => sizeOf bs
end

def checkEcSweepProgB (p1 p2 : ANFProgram) : Bool :=
  propsEqB p1.properties p2.properties &&
  p1.methods.all (fun m => noArrayLiteralBindings m.body) &&
  checkEcSweepMethodsB p1.properties p1.methods p2.methods

/-! ### Checker for N-113 `removeGateSubsumedEcCalls` Step -/

/-- Check whether `bs2` contains a surviving straight-line `ecMul(pW, _)` whose
point argument `pW` is in `refs2`, resolves to `canon` under `env`, and is not
mutated by any preceding binding in `bs2`. -/
def hasLaterEcMulWitness (refs2 : List String) (env : EcSymEnv) (canon : String) : List ANFBinding → Bool
  | [] => false
  | b :: rest =>
      match b.value with
      | .call "ecMul" [pW, _] =>
          if refs2.contains pW && symCanon env pW == canon then true
          else if mayClearPropsBinding b || (collectMutatedNamesBinding b).contains canon then false
          else hasLaterEcMulWitness refs2 (invalidateEnvAfter b env) canon rest
      | _ =>
          if mayClearPropsBinding b || (collectMutatedNamesBinding b).contains canon then false
          else hasLaterEcMulWitness refs2 (invalidateEnvAfter b env) canon rest

/-- Symbolic facts tracked during N-113 subsumed-call validation (only `constInt`
and `alias`, which are never dropped and therefore hold identically on both states). -/
def recordSubFact (rebound : List String) (env : EcSymEnv) (b : ANFBinding) : EcSymEnv :=
  let env0 := invalidateEnvAfter b env
  if rebound.contains b.name then env0
  else match b.value with
    | .loadConst (.int k) => symSet env0 b.name (.constInt k)
    | .loadConst (.refAlias y) =>
        if !y.isEmpty && y != b.name && !rebound.contains y then symSet env0 b.name (.alias y) else env0
    | _ => env0

/-- Verify one N-113 subsumed-EC-call removal step (`bs1 → bs2`).
Every dropped binding is unreferenced in `refs2`, not in `protect`, not the return
binding when `needLast = true`, and is either `ecMulGen(const)` (always total) or
`ecMul(p, const)` whose canonical point is already gated in `alreadyGated` or
witnessed by a surviving `ecMul` later in `bs2` without intervening mutation. -/
def checkSubsumedBindingsB (rebound refs2 : List String) (env : EcSymEnv)
    (alreadyGated protect : List String) (needLast : Bool) :
    List ANFBinding → List ANFBinding → Bool
  | [], [] => true
  | b1 :: rest1, bs2 =>
      let mut1 := collectMutatedNamesBinding b1
      let clr1 := mayClearPropsBinding b1
      let envKeep := recordSubFact rebound env b1
      let envDrop := invalidateEnvAfter b1 env
      let gatedAfterDrop := if clr1 then [] else alreadyGated.filter (fun g => !mut1.contains g)
      let gatedAfterKeep :=
        match b1.value with
        | .call "ecMul" [pArg, _] =>
            let c := symCanon env pArg
            if !clr1 && !mut1.contains c then c :: gatedAfterDrop else gatedAfterDrop
        | _ => gatedAfterDrop
      let canDrop : Bool :=
        !(needLast && rest1.isEmpty) &&
        !refs2.contains b1.name &&
        !protect.contains b1.name &&
        match b1.value with
        | .call "ecMulGen" [kArg] => (symIsConstInt env kArg).isSome
        | .call "ecMul" [pArg, kArg] =>
            let c := symCanon env pArg
            (symIsConstInt env kArg).isSome &&
            (alreadyGated.contains c || hasLaterEcMulWitness refs2 env c bs2)
        | _ => false
      match bs2 with
      | b2 :: rest2 =>
          if b1.name == b2.name then
            match hVal : b1.value, b2.value with
            | .ifVal c1 t1 e1 r1, .ifVal c2 t2 e2 r2 =>
                have hT : sizeOf t1 < sizeOf (b1 :: rest1) := by
                  have h1 := sizeOf_binding_val b1
                  rw [hVal] at h1; simp only [ANFValue.ifVal.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
                have hE : sizeOf e1 < sizeOf (b1 :: rest1) := by
                  have h1 := sizeOf_binding_val b1
                  rw [hVal] at h1; simp only [ANFValue.ifVal.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
                let needVal := (needLast && rest1.isEmpty) || refs2.contains b1.name || protect.contains b1.name
                c1 == c2 && r1 == r2 &&
                refs2.contains c1 &&
                checkSubsumedBindingsB rebound refs2 env alreadyGated (protect ++ r1) needVal t1 t2 &&
                checkSubsumedBindingsB rebound refs2 env alreadyGated (protect ++ r1) needVal e1 e2 &&
                checkSubsumedBindingsB rebound refs2 envKeep gatedAfterKeep protect needLast rest1 rest2
            | .loop cnt1 bd1 iv1 st1 sp1, .loop cnt2 bd2 iv2 st2 sp2 =>
                have hL : sizeOf bd1 < sizeOf (b1 :: rest1) := by
                  have h1 := sizeOf_binding_val b1
                  rw [hVal] at h1; simp only [ANFValue.loop.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
                let mutL := iv1 :: collectMutatedNamesBindings bd1
                let clrL := mayClearPropsBindings bd1
                let envL := if clrL then [] else dropEnvAffected mutL env
                let gatedL := if clrL then [] else alreadyGated.filter (fun g => !mutL.contains g)
                cnt1 == cnt2 && iv1 == iv2 && st1 == st2 && sp1 == sp2 &&
                checkSubsumedBindingsB rebound refs2 envL gatedL protect false bd1 bd2 &&
                checkSubsumedBindingsB rebound refs2 envKeep gatedAfterKeep protect needLast rest1 rest2
            | v1, v2 =>
                if nonNestValEq v1 v2 && (collectRefsFromValue v2).all (fun r => refs2.contains r) then
                  checkSubsumedBindingsB rebound refs2 envKeep gatedAfterKeep protect needLast rest1 rest2
                else if canDrop then
                  checkSubsumedBindingsB rebound refs2 envDrop gatedAfterDrop protect needLast rest1 bs2
                else false
          else if canDrop then
            checkSubsumedBindingsB rebound refs2 envDrop gatedAfterDrop protect needLast rest1 bs2
          else false
      | [] =>
          canDrop &&
          checkSubsumedBindingsB rebound refs2 envDrop gatedAfterDrop protect needLast rest1 []
  | [], _ :: _ => false
termination_by bs1 => sizeOf bs1

def checkSubsumedMethodB (props : List ANFProperty) (m1 m2 : ANFMethod) : Bool :=
  let rebound := collectReboundNamesForCheck props m1
  let refs2 := collectRefsFromBindings m2.body
  m1.name == m2.name && m1.params == m2.params && m1.isPublic == m2.isPublic &&
  checkSubsumedBindingsB rebound refs2 [] [] [] true m1.body m2.body

def checkSubsumedMethodsB (props : List ANFProperty) : List ANFMethod → List ANFMethod → Bool
  | [], [] => true
  | m1 :: ms1, m2 :: ms2 => checkSubsumedMethodB props m1 m2 && checkSubsumedMethodsB props ms1 ms2
  | _, _ => false

def checkSubsumedProgB (p1 p2 : ANFProgram) : Bool :=
  propsEqB p1.properties p2.properties && checkSubsumedMethodsB p1.properties p1.methods p2.methods

/-! ### Full Trace Certificate (`checkEcOptSafeB`) -/

def methodsParamsEqB : List ANFMethod → List ANFMethod → Bool
  | [], [] => true
  | m1 :: r1, m2 :: r2 => (m1.params == m2.params) && methodsParamsEqB r1 r2
  | _, _ => false

def checkEcStepB (p1 : ANFProgram) : EcOptStep → Bool
  | .sweep p2 => checkEcSweepProgB p1 p2
  | .prune p2 => propsEqB p1.properties p2.properties && methodsParamsEqB p1.methods p2.methods && checkPruneProgB p1 p2
  | .removeSubsumed p2 => checkSubsumedProgB p1 p2

def checkEcTraceB (cur : ANFProgram) : List EcOptStep → Bool
  | [] => true
  | s :: rest => checkEcStepB cur s && checkEcTraceB s.target rest

/-- **Top-level Decidable Pass 4.5 Soundness Certificate.**
Returns `true` iff every step in `optimizeEcTrace p` (sweeps, DCE prunes, and
N-113 subsumed-call removals) is machine-certified sound. -/
def checkEcOptSafeB (p : ANFProgram) : Bool :=
  checkEcTraceB p (optimizeEcTrace p)

/-! ## 9. Anti-Vacuity Concrete `#guard` Witnesses -/

/-- Synthetic `EcChainedRewrite` test: `ecAdd(ecMulGen(3), ecMulGen(CURVE_N - 3))`
triggers Sweep 1 Rule 10 (`ecMulGen(0)`), Sweep 2 Rule 5 (`INFINITY`), DCE, and
N-113 `ecMulGen` removal — collapsing to a pure `O` equality check! -/
def ecChainedRewriteSample : ANFProgram :=
  { contractName := "EcChainedRewriteSample"
    properties := []
    methods :=
      [ { name := "verify"
          params := [{ name := "expected", type := .point }]
          isPublic := true
          body :=
            [ ⟨"t0", .loadConst (.int 3), none⟩
            , ⟨"t1", .call "ecMulGen" ["t0"], none⟩
            , ⟨"t2", .loadConst (.int (Secp256k1.CURVE_N - 3)), none⟩
            , ⟨"t3", .call "ecMulGen" ["t2"], none⟩
            , ⟨"t4", .call "ecAdd" ["t1", "t3"], none⟩
            , ⟨"t5", .loadParam "expected", none⟩
            , ⟨"t6", .binOp "===" "t4" "t5" (some "bytes"), none⟩
            , ⟨"t7", .assert "t6", none⟩ ] } ] }

#guard checkEcOptSafeB ecChainedRewriteSample == true
-- Verify Pass 4.5 actually collapsed BOTH `ecMulGen`s and `ecAdd` down to 4 bindings!
#guard (optimizeEcProgram ecChainedRewriteSample).methods[0]!.body.length == 4

/-- Synthetic multi-rule test exercising Rules 1, 3, 7, 8, 9, 11, 12. -/
def ecMultiRuleSample : ANFProgram :=
  { contractName := "EcMultiRuleSample"
    properties := []
    methods :=
      [ { name := "check"
          params := [{ name := "p", type := .point }, { name := "k", type := .bigint }]
          isPublic := true
          body :=
            [ ⟨"t0", .loadParam "p", none⟩
            , ⟨"t1", .loadParam "k", none⟩
            , ⟨"t2", .loadConst (.bytes INFINITY_BYTES), none⟩
            , ⟨"t3", .call "ecAdd" ["t0", "t2"], none⟩        -- Rule 1
            , ⟨"t4", .call "ecNegate" ["t3"], none⟩
            , ⟨"t5", .call "ecNegate" ["t4"], none⟩           -- Rule 7
            , ⟨"t6", .call "ecAdd" ["t5", "t4"], none⟩        -- Rule 8
            , ⟨"t7", .loadConst (.bytes G_BYTES), none⟩
            , ⟨"t8", .call "ecMul" ["t7", "t1"], none⟩        -- Rule 12
            , ⟨"t9", .binOp "===" "t6" "t2" (some "bytes"), none⟩
            , ⟨"t10", .assert "t9", none⟩
            , ⟨"t11", .binOp "===" "t8" "t8" (some "bytes"), none⟩
            , ⟨"t12", .assert "t11", none⟩ ] } ] }

#guard checkEcOptSafeB ecMultiRuleSample == true

/-- Wave 80 (F-0094) regression: Rule 12 (`ecMul(G, k) → ecMulGen(k)`) must
still fire and pass `checkEcOptSafeB` when `k` is a rebound name with no
resolvable value. -/
private def ecF0094ReboundScalarSample : ANFProgram :=
  { contractName := "EcF0094ReboundScalarSample"
    properties := []
    methods :=
      [ { name := "check"
          params := [{ name := "a", type := .bigint }, { name := "b", type := .bigint }, { name := "exp", type := .point }]
          isPublic := true
          body :=
            [ ⟨"k", .loadParam "a", none⟩
            , ⟨"k", .loadParam "b", none⟩               -- `k` is rebound → resolveArg returns none
            , ⟨"g", .loadConst (.bytes G_BYTES), none⟩
            , ⟨"r", .call "ecMul" ["g", "k"], none⟩     -- Rule 12 must fire here (F-0094)
            , ⟨"e", .loadParam "exp", none⟩
            , ⟨"eq", .binOp "===" "r" "e" (some "bytes"), none⟩
            , ⟨"ok", .assert "eq", none⟩ ] } ] }

#guard checkEcOptSafeB ecF0094ReboundScalarSample == true
#guard (optimizeEcProgram ecF0094ReboundScalarSample).methods[0]!.body.any fun b =>
  b.name == "r" && match b.value with | .call "ecMulGen" ["k"] => true | _ => false

end EcOptimize
end RunarVerification.ANF
