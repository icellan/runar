import RunarVerification.ANF.Syntax
import RunarVerification.ANF.WF
import RunarVerification.ANF.Typed
import RunarVerification.Stack.NumEncoding
import RunarVerification.Crypto.HashBackend
import RunarVerification.Crypto.Secp256k1
import RunarVerification.Crypto.NistEC
import RunarVerification.Crypto.WotsPlusSpec

/-!
# ANF IR — Big-step evaluation (skeleton)

A starter executable big-step semantics for ANF programs.

**Scope of this module (Phase 1 / Phase 2 only).** Per the spec, this
file lays down the dispatch shape and fills in the executable
non-cryptographic constructors. Hashes, EC primitives, and ECDSA /
Rabin / WOTS / SLH-DSA verifiers are introduced as explicit assumptions
or backend-parametric definitions in the dedicated `Crypto` namespace at
the bottom of this file. Each assumption is documented with its role and
where it sits in the larger Phase 3 plan.

**What is concrete here:**

* `loadParam`, `loadProp`, `loadConst` (`int`, `bool`, `bytes`,
  `refAlias`, `thisRef`)
* arithmetic / comparison `bin_op`s on `bigint`
* bytewise `&`, `|`, `^`, and `~` over equal-length byte strings
* byte-equality and short-circuit `&&` / `||`
* `unary_op` (`!`, `~`, `-`)
* `assert` (script aborts iff value is `false`)
* `update_prop` (writes the property slot)
* the four control-flow / framework intrinsics: `super` (no-op in eval),
  `cat` (byte concatenation), `len`, `bool` (coercion), `assert`.
* numeric helper intrinsics: `abs`, `min`, `max`, and `within`.
* byte-string conversion/slicing intrinsics: `bin2num`, `num2bin`,
  `int2str`, `substr`, `left`, `right`, `reverseBytes`,
  `toByteString`, `pack`, `unpack`.
* BIP-143 preimage field extractors over the concrete serialized layout.
* compound output-construction helpers (Tier B11): concrete `def`s for
  `extractOutputHash`, `buildChangeOutput`, `computeStateOutput`,
  and `super`, dispatched through `callBuiltin?`.

**What is axiomatized:**

* the external hash backend for `sha256` / `ripemd160`, plus
  `sha256Compress`, `sha256Finalize`, and `blake3*`
* every EC primitive (secp256k1, P-256, P-384, BN254-G1)
* every signature verifier (ECDSA, Rabin, WOTS+, SLH-DSA-SHA2-{128,192,256}{s,f})
* every field-arithmetic primitive (BabyBear, KoalaBear, BN254-Fp)
* the external preimage-validation backend for `checkPreimage`
* the external authentication backend for `checkSig` / `checkMultiSig`

The axioms are **not** proved sound here. Each is documented with the
property the verification lead should later refine into a proper
specification.

Run `lake exe goldenEval` once that executable is added to drive
this evaluator against the conformance fixtures. The compound
framework intrinsics `computeStateOutput`, `buildChangeOutput`,
`extractOutputHash`, and `super` are now concrete `def`s in
`Crypto` (Tier B11) and dispatched through `callBuiltin?`.
-/

namespace RunarVerification.ANF
namespace Eval

/-! ## Runtime values -/

/--
A concrete runtime value for the ANF interpreter.

Each constructor corresponds to one `ANFType`. Cryptographic values
(`Point`, `P256Point`, `P384Point`, `RabinPubKey`, `RabinSig`,
`SigHashPreimage`) are represented as opaque `ByteArray` payloads —
the Lean evaluator does not reach into their internals; only the
axiomatized primitives in `Crypto` do.
-/
inductive Value where
  | vBigint   : Int → Value
  | vBool     : Bool → Value
  | vBytes    : ByteArray → Value
  /-- Opaque crypto value (Point, signature, hash, preimage, …). -/
  | vOpaque   : ByteArray → Value
  /-- The contract-instance marker (corresponds to `@this`). -/
  | vThis     : Value
  deriving Inhabited

namespace Value
def asInt? : Value → Option Int
  | .vBigint i => some i
  | _ => none
def asBool? : Value → Option Bool
  | .vBool b => some b
  | _ => none
def asBytes? : Value → Option ByteArray
  | .vBytes b => some b
  | .vOpaque b => some b
  | _ => none
end Value

/-! ## Evaluation result -/

/-- Reasons evaluation may fail. -/
inductive EvalError where
  | unboundName        (name : String) : EvalError
  | unboundProperty    (name : String) : EvalError
  | typeError          (msg : String)  : EvalError
  | assertFailed                       : EvalError
  | unsupported        (msg : String)  : EvalError
  | divByZero                          : EvalError
  deriving Inhabited

/-- A standard outcome monad: success returns a value, failure carries an `EvalError`. -/
abbrev EvalResult α := Except EvalError α

/-! ## Outputs (canonical declaration order) -/

inductive Output where
  | state    (satoshis : Int) (stateValues : List Value) : Output
  | rawScript (satoshis : Int) (scriptBytes : ByteArray) : Output
  | dataOnly  (satoshis : Int) (scriptBytes : ByteArray) : Output
  deriving Inhabited

/-! ## Evaluation environment -/

/--
The evaluation state.

* `params` — method parameters (set once at method entry).
* `props`  — current contract-property slot values (mutated by `update_prop`).
* `bindings` — the most-recent `tN` and named binding values, in
  list-order (head = most recent), supporting the loop-carry
  shadowing semantics from `WF.lean`.
* `outputs` — the ordered list of emitted transaction outputs
  (`add_output`, `add_raw_output`, `add_data_output`).
-/
structure State where
  params   : List (String × Value) := []
  props    : List (String × Value) := []
  bindings : List (String × Value) := []
  outputs  : List Output := []
  /-- Transaction authentication context key (defaults to empty for legacy/tx-agnostic
  evaluation; set to `Bip143TxDerivation.encodeTxAuthKey tx inputIdx scriptCode flag`
  for multi-transaction-safe `checkSigTx` / `checkMultiSigTx` / `checkPreimageTx`). -/
  txCtx         : ByteArray := ByteArray.empty
  /-- Active enclosing loop iterator names (`F-0092` evaluator half). While
  `name ∈ shadowedIters`, `resolveRef` checks `lookupParam` before
  `lookupBinding` so a loop iterator shadows any outer binding of the same name
  without mutating or reordering `bindings`. -/
  shadowedIters : List String := []
  deriving Inhabited

namespace State

/-- Look up a binding name. Order matters: most-recent wins. -/
def lookupBinding (s : State) (name : String) : Option Value :=
  (s.bindings.find? (·.fst == name)).map (·.snd)

def lookupParam (s : State) (name : String) : Option Value :=
  (s.params.find? (·.fst == name)).map (·.snd)

def lookupProp (s : State) (name : String) : Option Value :=
  (s.props.find? (·.fst == name)).map (·.snd)

/-- Resolve a `TempRef` against bindings, then params, then props — except for
active loop iterators (`shadowedIters`), which shadow any outer binding of the
same name (`F-0092`). -/
def resolveRef (s : State) (name : String) : Option Value :=
  if s.shadowedIters.contains name then
    s.lookupParam name <|> s.lookupBinding name <|> s.lookupProp name
  else
    s.lookupBinding name <|> s.lookupParam name <|> s.lookupProp name

def addBinding (s : State) (name : String) (v : Value) : State :=
  { s with
    bindings := (name, v) :: s.bindings
    shadowedIters := s.shadowedIters.filter (· != name) }

/-- Set / overwrite a property slot. -/
def setProp (s : State) (name : String) (v : Value) : State :=
  let removed := s.props.filter (·.fst != name)
  { s with props := (name, v) :: removed }

/-- Enter a loop iteration: bind `iterVar` in `params` and record `iterVar` in
`shadowedIters` (`F-0092` evaluator half) so bare `resolveRef` reads inside the
loop body resolve to `cur` rather than a stale outer binding, while leaving
`bindings` untouched. -/
def enterLoopIter (s : State) (iterVar : String) (cur : Int) : State :=
  { s with
    params := (iterVar, .vBigint cur) :: s.params
    shadowedIters := iterVar :: s.shadowedIters }

/-- Exit a loop iteration: strip `iterVar` from `params` and remove one
shadowing layer from `shadowedIters`. -/
def exitLoopIter (sAfter : State) (iterVar : String) : State :=
  { sAfter with
    params := sAfter.params.filter (·.fst != iterVar)
    shadowedIters := sAfter.shadowedIters.erase iterVar }

private theorem find?_filter_fst_ne (xs : List (String × Value)) (iv x : String) (hne : x ≠ iv) :
    (xs.filter (·.fst != iv)).find? (·.fst == x) = xs.find? (·.fst == x) := by
  induction xs with
  | nil => rfl
  | cons p ps ih =>
      by_cases h1 : p.fst = iv
      · have hne1 : (p.fst != iv) = false := by simp [h1]
        have hne2 : (p.fst == x) = false := beq_false_of_ne (fun h => hne (h.symm.trans h1))
        simp [hne1, hne2, ih]
      · have hne1 : (p.fst != iv) = true := bne_iff_ne.mpr h1
        simp only [List.filter_cons, hne1, ↓reduceIte, List.find?_cons]
        cases h2 : (p.fst == x) <;> simp [ih]

private theorem find?_filter_fst_self_none (xs : List (String × Value)) (iv : String) :
    (xs.filter (·.fst != iv)).find? (·.fst == iv) = none := by
  induction xs with
  | nil => rfl
  | cons p ps ih =>
      by_cases h1 : p.fst = iv
      · have hne1 : (p.fst != iv) = false := by simp [h1]
        simp [hne1, ih]
      · have hne1 : (p.fst != iv) = true := bne_iff_ne.mpr h1
        have hne2 : (p.fst == iv) = false := beq_false_of_ne h1
        simp [hne1, hne2, ih]

private theorem contains_erase_ne (xs : List String) (iv x : String) (hne : x ≠ iv) :
    (xs.erase iv).contains x = xs.contains x := by
  induction xs with
  | nil => rfl
  | cons a as ih =>
      by_cases ha : a = iv
      · subst ha
        simp only [List.erase_cons_head, List.contains_cons]
        have hne' : (x == a) = false := beq_false_of_ne hne
        simp [hne']
      · have haB : (a == iv) = false := beq_false_of_ne ha
        simp only [List.erase_cons, haB, Bool.false_eq_true, ↓reduceIte, List.contains_cons]
        rw [ih]

theorem lookupBinding_enterLoopIter (s : State) (iv x : String) (cur : Int) :
    (s.enterLoopIter iv cur).lookupBinding x = s.lookupBinding x := rfl

theorem lookupBinding_exitLoopIter (sAfter : State) (iv x : String) :
    (sAfter.exitLoopIter iv).lookupBinding x = sAfter.lookupBinding x := rfl

theorem lookupParam_enterLoopIter_self (s : State) (iv : String) (cur : Int) :
    (s.enterLoopIter iv cur).lookupParam iv = some (.vBigint cur) := by
  simp [enterLoopIter, lookupParam]

theorem lookupParam_enterLoopIter_ne (s : State) (iv x : String) (cur : Int) (hne : x ≠ iv) :
    (s.enterLoopIter iv cur).lookupParam x = s.lookupParam x := by
  have hbeq : (iv == x) = false := beq_false_of_ne (Ne.symm hne)
  simp [enterLoopIter, lookupParam, hbeq]

theorem resolveRef_enterLoopIter_self (s : State) (iv : String) (cur : Int) :
    (s.enterLoopIter iv cur).resolveRef iv = some (.vBigint cur) := by
  simp [resolveRef, enterLoopIter, lookupParam]

theorem resolveRef_enterLoopIter_ne (s : State) (iv x : String) (cur : Int) (hne : x ≠ iv) :
    (s.enterLoopIter iv cur).resolveRef x = s.resolveRef x := by
  have hCont : (s.enterLoopIter iv cur).shadowedIters.contains x = s.shadowedIters.contains x := by
    apply Bool.eq_iff_iff.mpr; simp [enterLoopIter, hne]
  rw [resolveRef, resolveRef, hCont, lookupBinding_enterLoopIter,
    lookupParam_enterLoopIter_ne s iv x cur hne]
  rfl

theorem lookupParam_exitLoopIter_self (sAfter : State) (iv : String) :
    (sAfter.exitLoopIter iv).lookupParam iv = none := by
  unfold exitLoopIter lookupParam
  rw [find?_filter_fst_self_none]; rfl

theorem lookupParam_exitLoopIter_ne (sAfter : State) (iv x : String) (hne : x ≠ iv) :
    (sAfter.exitLoopIter iv).lookupParam x = sAfter.lookupParam x := by
  unfold exitLoopIter lookupParam
  rw [find?_filter_fst_ne sAfter.params iv x hne]

theorem resolveRef_exitLoopIter_ne (sAfter : State) (iv x : String) (hne : x ≠ iv) :
    (sAfter.exitLoopIter iv).resolveRef x = sAfter.resolveRef x := by
  have hCont : (sAfter.exitLoopIter iv).shadowedIters.contains x = sAfter.shadowedIters.contains x := by
    simpa [exitLoopIter] using contains_erase_ne sAfter.shadowedIters iv x hne
  rw [resolveRef, resolveRef, hCont, lookupBinding_exitLoopIter,
    lookupParam_exitLoopIter_ne sAfter iv x hne]
  rfl

theorem sublist_erase_of_sublist_cons {α : Type} [BEq α] [LawfulBEq α] :
    ∀ {a : α} {xs ys : List α}, xs.Sublist (a :: ys) → (xs.erase a).Sublist ys
  | _, _, _, .cons _ h => List.Sublist.trans List.erase_sublist h
  | _, _, _, .cons₂ _ h => by
      simp only [List.erase_cons_head]
      exact h

theorem contains_eq_false_of_sublist {xs ys : List String} {x : String}
    (hSub : xs.Sublist ys) (hFalse : ys.contains x = false) :
    xs.contains x = false := by
  cases hx : xs.contains x with
  | false => rfl
  | true =>
      have hMem : x ∈ xs := List.mem_of_elem_eq_true hx
      have hMemY : x ∈ ys := hSub.subset hMem
      have hTrue : ys.contains x = true := List.elem_eq_true_of_mem hMemY
      rw [hTrue] at hFalse; cases hFalse

theorem shadowedIters_contains_addBinding_self (s : State) (nm : String) (v : Value) :
    (s.addBinding nm v).shadowedIters.contains nm = false := by
  apply Bool.eq_false_iff.mpr
  intro hm
  simp [addBinding] at hm

theorem shadowedIters_contains_addBinding_ne (s : State) (nm x : String) (v : Value) (hne : x ≠ nm) :
    (s.addBinding nm v).shadowedIters.contains x = s.shadowedIters.contains x := by
  apply Bool.eq_iff_iff.mpr
  simp [addBinding, hne]

theorem shadowedIters_contains_enterLoopIter_ne (s : State) (iv x : String) (cur : Int) (hne : x ≠ iv) :
    (s.enterLoopIter iv cur).shadowedIters.contains x = s.shadowedIters.contains x := by
  apply Bool.eq_iff_iff.mpr; simp [enterLoopIter, hne]

theorem shadowedIters_contains_exitLoopIter_ne (s : State) (iv x : String) (hne : x ≠ iv) :
    (s.exitLoopIter iv).shadowedIters.contains x = s.shadowedIters.contains x := by
  simpa [exitLoopIter] using contains_erase_ne s.shadowedIters iv x hne

end State

/-! ## Concrete operator semantics -/

private def asBytesNum? (v : Value) : Option ByteArray :=
  match v.asBytes? with
  | some b => some b
  | none =>
      match v with
      | .vBigint i => some (RunarVerification.Stack.encodeMinimalLE i)
      | _ => none

private def bitwiseBytesBin (name : String) (f : UInt8 → UInt8 → UInt8)
    (l r : Value) : EvalResult Value :=
  match asBytesNum? l, asBytesNum? r with
  | some lb, some rb =>
      match RunarVerification.Stack.zipBytesWith? f lb rb with
      | some out => return .vBytes out
      | none => .error (.typeError s!"{name} expects equal-length byte values")
  | _, _ => .error (.typeError s!"{name} expects byte values")

private def invertBytesValue (operand : Value) : EvalResult Value :=
  match asBytesNum? operand with
  | some bs =>
      return .vBytes (ByteArray.mk ((bs.toList.map (fun b => ~~~ b)).toArray))
  | none => .error (.typeError "unary_op ~ expects byte value")

private def asNum? (v : Value) : Option Int :=
  match v with
  | .vBigint i => some i
  | .vBool b => some (if b then 1 else 0)
  | .vBytes b => some (RunarVerification.Stack.decodeMinimalLE b)
  | _ => none

private def shiftBytesBin (name : String) (f : ByteArray → Nat → ByteArray)
    (l r : Value) : EvalResult Value :=
  match asBytesNum? l, asNum? r with
  | some lb, some ri =>
      if ri < 0 then .error (.typeError s!"{name} negative shift")
      else return .vBytes (f lb ri.toNat)
  | _, _ => .error (.typeError s!"{name} expects bytes/int and int")

/-- Numeric / boolean / byte primitive bin-ops on `Value`. -/
def evalBinOp (op : String) (l r : Value) (resultType : Option String) :
    EvalResult Value := do
  match op, l, r with
  | "+",  .vBigint a, .vBigint b => return .vBigint (a + b)
  | "-",  .vBigint a, .vBigint b => return .vBigint (a - b)
  | "*",  .vBigint a, .vBigint b => return .vBigint (a * b)
  | "/",  .vBigint a, .vBigint b =>
      if b == 0 then .error .divByZero else return .vBigint (Int.tdiv a b)
  | "%",  .vBigint a, .vBigint b =>
      if b == 0 then .error .divByZero else return .vBigint (Int.tmod a b)
  | "<",  .vBigint a, .vBigint b => return .vBool (decide (a < b))
  | "<=", .vBigint a, .vBigint b => return .vBool (decide (a ≤ b))
  | ">",  .vBigint a, .vBigint b => return .vBool (decide (a > b))
  | ">=", .vBigint a, .vBigint b => return .vBool (decide (a ≥ b))
  | "&&", .vBool a, .vBool b     => return .vBool (a && b)
  | "||", .vBool a, .vBool b     => return .vBool (a || b)
  | "===", a, b =>
      -- byte equality vs numeric equality is disambiguated by
      -- `result_type: "bytes"` — see 04-anf-lower.ts:204.
      match resultType with
      | some "bytes" =>
          match a.asBytes?, b.asBytes? with
          | some ba, some bb => return .vBool (decide (ba.toList = bb.toList))
          | _, _ => .error (.typeError "===/bytes expects two byte values")
      | _ =>
          match a, b with
          | .vBigint x, .vBigint y => return .vBool (decide (x = y))
          | .vBigint x, .vBytes y  => return .vBool (decide (x = RunarVerification.Stack.decodeMinimalLE y))
          | .vBytes x,  .vBigint y => return .vBool (decide (RunarVerification.Stack.decodeMinimalLE x = y))
          | .vBytes x,  .vBytes y  => return .vBool (decide (RunarVerification.Stack.decodeMinimalLE x = RunarVerification.Stack.decodeMinimalLE y))
          | .vBool x, .vBool y => return .vBool (decide (x = y))
          | _, _ => .error (.typeError "===/numeric expects matching scalar values")
  | "!==", a, b =>
      match resultType with
      | some "bytes" =>
          match a.asBytes?, b.asBytes? with
          | some ba, some bb => return .vBool (!(decide (ba.toList = bb.toList)))
          | _, _ => .error (.typeError "!==/bytes expects two byte values")
      | _ =>
          match a, b with
          | .vBigint x, .vBigint y => return .vBool (!(decide (x = y)))
          | .vBigint x, .vBytes y  => return .vBool (!(decide (x = RunarVerification.Stack.decodeMinimalLE y)))
          | .vBytes x,  .vBigint y => return .vBool (!(decide (RunarVerification.Stack.decodeMinimalLE x = y)))
          | .vBytes x,  .vBytes y  => return .vBool (!(decide (RunarVerification.Stack.decodeMinimalLE x = RunarVerification.Stack.decodeMinimalLE y)))
          | .vBool x, .vBool y => return .vBool (!(decide (x = y)))
          | _, _ => .error (.typeError "!==/numeric expects matching scalar values")
  | "&", _, _ => bitwiseBytesBin "bin_op &" (· &&& ·) l r
  | "|", _, _ => bitwiseBytesBin "bin_op |" (· ||| ·) l r
  | "^", _, _ => bitwiseBytesBin "bin_op ^" (· ^^^ ·) l r
  | "<<", _, _ => shiftBytesBin "bin_op <<" RunarVerification.Stack.lshiftBytes l r
  | ">>", _, _ => shiftBytesBin "bin_op >>" RunarVerification.Stack.rshiftBytes l r
  | _, _, _ => .error (.unsupported s!"bin_op {op} on these operand types")

def evalUnaryOp (op : String) (operand : Value) (_resultType : Option String) :
    EvalResult Value := do
  match op, operand with
  | "!", .vBool b   => return .vBool (!b)
  | "-", .vBigint i => return .vBigint (-i)
  | "~", _ => invertBytesValue operand
  | _, _ => .error (.unsupported s!"unary_op {op}")

/-! ## Cryptographic primitives — assumptions

Each axiom takes opaque `ByteArray` payloads and returns a deterministic
`ByteArray` (or `Bool`). Determinism is implicit (axioms are total
functions). SHA-256 and RIPEMD-160 are external consensus primitives:
Lean proofs quantify over a hash backend, while the Runar implementations
are tested against independent reference algorithms outside Lean.
Soundness specifications for the remaining primitives are deferred to
Phase 3.
-/

namespace Crypto

-- Hashes
-- SHA-256 (FIPS 180-4) and RIPEMD-160 (ISO/IEC 10118-3) are concrete
-- executable Lean definitions in `Crypto/HashBackend.lean`. Wave 22 retired
-- the former `@[implemented_by executableHashBackend] axiom hashBackend`,
-- making the kernel definition identical to the runtime implementation.
-- `hashBackend` is marked `@[irreducible]` after proving `sha256_compose` so
-- downstream `CompSim` proofs treat hashes parametrically without kernel
-- unfolding overhead.
structure HashBackend where
  sha256 : ByteArray → ByteArray
  ripemd160 : ByteArray → ByteArray

private def executableHashBackend : HashBackend where
  sha256 := RunarVerification.Crypto.HashBackend.Sha256.sha256
  ripemd160 := RunarVerification.Crypto.HashBackend.Ripemd160.ripemd160

def hashBackend : HashBackend := executableHashBackend

def sha256 (b : ByteArray) : ByteArray := hashBackend.sha256 b
def ripemd160 (b : ByteArray) : ByteArray := hashBackend.ripemd160 b
/-- `OP_HASH160` consensus definition: RIPEMD-160 ∘ SHA-256.
Concrete `def` (Tier 5.3, 2026-05-10): composes the two backend hashes.
The linking lemma `hash160_eq_ripemd160_sha256` in `Crypto/Spec.lean`
is now provable by `rfl`. -/
def hash160 (b : ByteArray) : ByteArray := ripemd160 (sha256 b)
/-- `OP_HASH256` consensus definition: SHA-256 ∘ SHA-256.
Concrete `def` (Tier 5.3, 2026-05-10): composes the backend SHA-256
with itself. The linking lemma `hash256_eq_double_sha256` in
`Crypto/Spec.lean` is now provable by `rfl`. -/
def hash256 (b : ByteArray) : ByteArray := sha256 (sha256 b)
/-- SHA-256 single-block compression (concrete `def`, Wave 4d).
Delegates to `RunarVerification.Crypto.HashBackend.Sha256.sha256Compress`. -/
def sha256Compress (state block : ByteArray) : ByteArray :=
  RunarVerification.Crypto.HashBackend.Sha256.sha256Compress state block
/-- SHA-256 finalization (concrete `def`, Wave 4d).
Delegates to `RunarVerification.Crypto.HashBackend.Sha256.sha256Finalize`. -/
def sha256Finalize (state remaining : ByteArray) (msgBitLen : Int) : ByteArray :=
  RunarVerification.Crypto.HashBackend.Sha256.sha256Finalize state remaining msgBitLen

/-! ### SHA-256 partial-block scaffolding (B1 follow-up, 2026-05-17)

The codegen-to-spec link theorems for the partial-state SHA-256
builtins (`Stack.HashOps.runOps_sha256CompressOps_eq` /
`runOps_sha256FinalizeOps_eq`) compose against the FIPS 180-4 §6.2
Merkle-Damgård composition law. The substrate lands here so the
axiom is stated over the **real** `Crypto.sha256` /
`Crypto.sha256Compress` / `Crypto.sha256Finalize` symbols rather
than over a parallel set of local abstract operators in a leaf file
(which would inflate the TCB by 3 redundant axioms). -/

/-- 32-byte big-endian serialization of the 8-word SHA-256 chaining
state. The codegen carries the state in this shape on the Bitcoin
Script main stack; the TS surface (`sha256Compress(state, block)`
and `sha256Finalize(state, remaining, msgBitLen)`) accepts a 32-byte
`ByteString` for the `state` parameter, matching this type. -/
abbrev sha256State : Type := ByteArray

/-- SHA-256 IV per FIPS 180-4 §5.3.3, serialized as 32 big-endian
bytes (concatenation of `u32ToBE H[0..7]`).

```
H[0] = 0x6a09e667    H[1] = 0xbb67ae85
H[2] = 0x3c6ef372    H[3] = 0xa54ff53a
H[4] = 0x510e527f    H[5] = 0x9b05688c
H[6] = 0x1f83d9ab    H[7] = 0x5be0cd19
```

These are the standard "first 32 bits of the fractional parts of the
square roots of the first eight primes" constants. Matches the TS
reference compiler's initial-state push in
`packages/runar-compiler/src/passes/sha256-codegen.ts`. -/
def sha256Init : sha256State :=
  ByteArray.mk #[
    -- H[0] = 0x6a09e667
    0x6a, 0x09, 0xe6, 0x67,
    -- H[1] = 0xbb67ae85
    0xbb, 0x67, 0xae, 0x85,
    -- H[2] = 0x3c6ef372
    0x3c, 0x6e, 0xf3, 0x72,
    -- H[3] = 0xa54ff53a
    0xa5, 0x4f, 0xf5, 0x3a,
    -- H[4] = 0x510e527f
    0x51, 0x0e, 0x52, 0x7f,
    -- H[5] = 0x9b05688c
    0x9b, 0x05, 0x68, 0x8c,
    -- H[6] = 0x1f83d9ab
    0x1f, 0x83, 0xd9, 0xab,
    -- H[7] = 0x5be0cd19
    0x5b, 0xe0, 0xcd, 0x19
  ]

private theorem byteArray_data_extract (b : ByteArray) (lo hi : Nat) :
    (b.extract lo hi).data = b.data.extract lo (lo + (hi - lo)) := by
  unfold ByteArray.extract ByteArray.copySlice
  change #[].extract 0 0 ++ b.data.extract lo (lo + (hi - lo)) ++ #[].extract _ = _
  simp

private theorem byteArray_extract_append_left (a b : ByteArray) :
    (a ++ b).extract 0 a.size = a := by
  apply ByteArray.ext
  apply Array.toList_inj.mp
  rw [byteArray_data_extract, ByteArray.data_append, Array.toList_extract, Array.toList_append]
  unfold List.extract
  have ha : a.size = a.data.toList.length := by
    rw [ByteArray.size, Array.length_toList]
  rw [Nat.sub_zero, Nat.zero_add, Nat.sub_zero, List.drop_zero, ha, List.take_left]

private theorem byteArray_extract_append_right (a b : ByteArray) :
    (a ++ b).extract a.size (a.size + b.size) = b := by
  apply ByteArray.ext
  apply Array.toList_inj.mp
  rw [byteArray_data_extract, ByteArray.data_append, Array.toList_extract, Array.toList_append]
  unfold List.extract
  have ha : a.size = a.data.toList.length := by
    rw [ByteArray.size, Array.length_toList]
  have hb : b.size = b.data.toList.length := by
    rw [ByteArray.size, Array.length_toList]
  rw [Nat.add_sub_cancel_left, Nat.add_sub_cancel_left, ha, List.drop_left, hb, List.take_length]

private theorem sha256_IV_BE_eq_sha256Init :
    RunarVerification.Crypto.HashBackend.Sha256.IV_BE = sha256Init := by
  decide

/-- **FIPS 180-4 §6.2 — SHA-256 Merkle-Damgård composition theorem (Wave 22).**

Replaces the former (unsound!) `axiom sha256_compose` with a zero-axiom,
kernel-checked theorem directly over the concrete FIPS 180-4 implementation in
`Crypto/HashBackend.lean`.

For any 64-byte block `block` (`block.size = 64`) and final remainder `rem`
(`rem.size < 64`), the full SHA-256 hash of `block ++ rem` equals compressing
`block` into `sha256Init` and finalizing with `rem` and the total message bit
length `Int.ofNat ((block.size + rem.size) * 8)`.

(Note: the former retired axiom omitted `block.size = 64`, `rem.size < 64`, and
erroneously passed `8 * rem.size` instead of total bit length
`8 * (block.size + rem.size)` — making it provably false once `hashBackend` was
concretized.)

Reference: FIPS 180-4 §6.2 ("SHA-256 hash computation"),
<https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf>. -/
theorem sha256_compose (block rem : ByteArray)
    (hBlock : block.size = 64) (hRem : rem.size < 64) :
    sha256 (block ++ rem) =
      sha256Finalize (sha256Compress sha256Init block) rem
        (Int.ofNat ((block.size + rem.size) * 8)) := by
  have hSize : (block ++ rem).size = 64 + rem.size := by
    rw [ByteArray.size_append, hBlock]
  have hDiv : (block ++ rem).size / 64 = 1 := by
    rw [hSize]; omega
  have hLeft : (block ++ rem).extract 0 64 = block := by
    simpa [hBlock] using byteArray_extract_append_left block rem
  have hRight : (block ++ rem).extract 64 (64 + rem.size) = rem := by
    simpa [hBlock] using byteArray_extract_append_right block rem
  unfold sha256 hashBackend executableHashBackend sha256Compress sha256Finalize
  dsimp only
  unfold RunarVerification.Crypto.HashBackend.Sha256.sha256
  dsimp only
  rw [hDiv, Nat.one_mul, hSize, hRight, hBlock]
  simp only [RunarVerification.Crypto.HashBackend.Sha256.compressFullBlocks,
    Nat.zero_add, hLeft, sha256_IV_BE_eq_sha256Init]

attribute [irreducible] hashBackend

/-- BLAKE3 single-block compression (concrete `def`, Tier B3-a, 2026-05-17).
Delegates to `RunarVerification.Crypto.HashBackend.Blake3.blake3Compress`,
the closed-form spec mirroring BLAKE3 §2.1 and
`packages/runar-compiler/src/passes/blake3-codegen.ts`. -/
def blake3Compress (cv : ByteArray) (block : ByteArray) : ByteArray :=
  RunarVerification.Crypto.HashBackend.Blake3.blake3Compress cv block
/-- BLAKE3 single-block hash entry (concrete `def`, Tier B3-a, 2026-05-17).
Delegates to `RunarVerification.Crypto.HashBackend.Blake3.blake3Hash`,
which zero-pads the input to 64 bytes and runs the compression with the
BLAKE3 IV as chaining value and flags `CHUNK_START | CHUNK_END | ROOT`. -/
def blake3Hash (msg : ByteArray) : ByteArray :=
  RunarVerification.Crypto.HashBackend.Blake3.blake3Hash msg

-- secp256k1 EC primitives (operands are 64-byte uncompressed points,
-- byte layout `x[32] || y[32]` big-endian unsigned per
-- `packages/runar-lang/src/ec.ts`).
--
-- Phase B4-a (2026-05-17): the 10 bare `ec*` axioms have been replaced
-- by concrete `def`s delegating to
-- `RunarVerification.Crypto.Secp256k1`, the closed-form spec mirroring
-- SEC 2 v2 secp256k1 parameters and
-- `packages/runar-compiler/src/passes/ec-codegen.ts`. This unblocks
-- the §5.29 group-law audit (the 10 group-law axioms in
-- `Crypto/Spec.lean §1` become derivable once these defs land).
/-- secp256k1 point addition (concrete `def`, Tier B4-a, 2026-05-17). -/
def ecAdd (p q : ByteArray) : ByteArray :=
  RunarVerification.Crypto.Secp256k1.ecAdd p q
/-- secp256k1 scalar multiplication `k · P` (concrete `def`, Tier B4-a). -/
def ecMul (p : ByteArray) (k : Int) : ByteArray :=
  RunarVerification.Crypto.Secp256k1.ecMul p k
/-- secp256k1 scalar multiplication of the generator `G` by `k`
(concrete `def`, Tier B4-a). -/
def ecMulGen (k : Int) : ByteArray :=
  RunarVerification.Crypto.Secp256k1.ecMulGen k
/-- secp256k1 point negation `(x, p − y mod p)` (concrete `def`, Tier B4-a). -/
def ecNegate (p : ByteArray) : ByteArray :=
  RunarVerification.Crypto.Secp256k1.ecNegate p
/-- secp256k1 on-curve check `y² ≡ x³ + 7 (mod p)` (concrete `def`, Tier B4-a). -/
def ecOnCurve (p : ByteArray) : Bool :=
  RunarVerification.Crypto.Secp256k1.ecOnCurve p
/-- Signed-aware modular reduction `((a mod m) + m) mod m` (concrete `def`,
Tier B4-a). -/
def ecModReduce (a m : Int) : Int :=
  RunarVerification.Crypto.Secp256k1.ecModReduce a m
/-- secp256k1 SEC-compressed encoding (33-byte `parity ++ x_be32`)
(concrete `def`, Tier B4-a). -/
def ecEncodeCompressed (p : ByteArray) : ByteArray :=
  RunarVerification.Crypto.Secp256k1.ecEncodeCompressed p
/-- Pack `(x, y)` integers as a 64-byte big-endian point
(concrete `def`, Tier B4-a). -/
def ecMakePoint (x y : Int) : ByteArray :=
  RunarVerification.Crypto.Secp256k1.ecMakePoint x y
/-- Extract x-coordinate from a 64-byte point (concrete `def`, Tier B4-a). -/
def ecPointX (p : ByteArray) : Int :=
  RunarVerification.Crypto.Secp256k1.ecPointX p
/-- Extract y-coordinate from a 64-byte point (concrete `def`, Tier B4-a). -/
def ecPointY (p : ByteArray) : Int :=
  RunarVerification.Crypto.Secp256k1.ecPointY p

/-! ### NIST P-256 / P-384 (concrete `def`s, Tier B5-a, 2026-05-17)

The twelve P-256 / P-384 primitives — point addition, scalar
multiplication, generator multiplication, curve-membership test,
compressed encoding, and ECDSA verification — are concrete `def`s
delegating to `RunarVerification.Crypto.NistEC.{cAdd, cMul, cMulGen,
cOnCurve, cEncodeCompressed, cVerifyECDSA}`. The spec there mirrors
FIPS 186-5 §6.4 (ECDSA) and Appendix D.1.2.3 / D.1.2.4 (curve
parameters), composed against the SHA-256 backend defined just
above for `verifyECDSA_*`. The codegen-to-spec linking theorems
`emitP256*_runOps_eq` / `emitP384*_runOps_eq` in
`Stack/P256P384.lean` remain axioms at the B5-a tier; B5 (Phase 3
post-Tier 1) discharges them against the concrete spec defs landed
here. -/

-- NIST P-256
def p256Add (a b : ByteArray) : ByteArray :=
  RunarVerification.Crypto.NistEC.cAdd
    RunarVerification.Crypto.NistEC.p256Params a b
def p256Mul (a : ByteArray) (k : Int) : ByteArray :=
  RunarVerification.Crypto.NistEC.cMul
    RunarVerification.Crypto.NistEC.p256Params a k
def p256MulGen (k : Int) : ByteArray :=
  RunarVerification.Crypto.NistEC.cMulGen
    RunarVerification.Crypto.NistEC.p256Params k
def p256Negate (a : ByteArray) : ByteArray :=
  RunarVerification.Crypto.NistEC.cNegate
    RunarVerification.Crypto.NistEC.p256Params a
def p256OnCurve (a : ByteArray) : Bool :=
  RunarVerification.Crypto.NistEC.cOnCurve
    RunarVerification.Crypto.NistEC.p256Params a
def p256EncodeCompressed (a : ByteArray) : ByteArray :=
  RunarVerification.Crypto.NistEC.cEncodeCompressed
    RunarVerification.Crypto.NistEC.p256Params a
def verifyECDSA_P256 (sig pubkey preimage : ByteArray) : Bool :=
  RunarVerification.Crypto.NistEC.cVerifyECDSA
    RunarVerification.Crypto.NistEC.p256Params sha256 sig pubkey preimage

-- NIST P-384
def p384Add (a b : ByteArray) : ByteArray :=
  RunarVerification.Crypto.NistEC.cAdd
    RunarVerification.Crypto.NistEC.p384Params a b
def p384Mul (a : ByteArray) (k : Int) : ByteArray :=
  RunarVerification.Crypto.NistEC.cMul
    RunarVerification.Crypto.NistEC.p384Params a k
def p384MulGen (k : Int) : ByteArray :=
  RunarVerification.Crypto.NistEC.cMulGen
    RunarVerification.Crypto.NistEC.p384Params k
def p384Negate (a : ByteArray) : ByteArray :=
  RunarVerification.Crypto.NistEC.cNegate
    RunarVerification.Crypto.NistEC.p384Params a
def p384OnCurve (a : ByteArray) : Bool :=
  RunarVerification.Crypto.NistEC.cOnCurve
    RunarVerification.Crypto.NistEC.p384Params a
def p384EncodeCompressed (a : ByteArray) : ByteArray :=
  RunarVerification.Crypto.NistEC.cEncodeCompressed
    RunarVerification.Crypto.NistEC.p384Params a
def verifyECDSA_P384 (sig pubkey preimage : ByteArray) : Bool :=
  RunarVerification.Crypto.NistEC.cVerifyECDSA
    RunarVerification.Crypto.NistEC.p384Params sha256 sig pubkey preimage

-- BabyBear / KoalaBear field arithmetic.
--
-- Phase B6 (2026-05-17): the four bare axioms `bbFieldAdd / Sub / Mul / Inv`
-- have been replaced by concrete `def`s over the canonical BabyBear modulus
-- `p = 2^31 - 2^27 + 1 = 2013265921`. Per project policy (CLAUDE.md
-- "EVM/STARK proof-system primitives are Go-only"), BabyBear codegen ships
-- in the Go tier only, but the Lean ANF evaluator still needs a meaning for
-- these symbols so that downstream theorems quoting them ground in
-- closed-form computation rather than opaque assumptions.
--
-- The formulas mirror `Crypto/Spec.lean` §8 (`bbAdd / Sub / Mul / Inv`) and
-- the TS / Go reference (`compilers/go/codegen/babybear.go` →
-- `packages/runar-compiler/src/passes/babybear-codegen.ts`). The companion
-- theorems `bbFieldAdd_correct / Sub_correct / Mul_correct / Inv_correct`
-- in `Crypto/Spec.lean` §8.3 are now provable by reduction (was: axioms).
def bbFieldPrime : Int := 2013265921

def bbFieldMod (a : Int) : Int :=
  ((a % bbFieldPrime) + bbFieldPrime) % bbFieldPrime

def bbFieldAdd (a b : Int) : Int := bbFieldMod (a + b)
def bbFieldSub (a b : Int) : Int := bbFieldMod (a - b)
def bbFieldMul (a b : Int) : Int := bbFieldMod (a * b)

/-- Modular exponentiation by a non-negative `Nat` exponent. Used by the
Fermat-little-theorem inverse below. Recursive on the exponent. -/
def bbFieldPowNat (a : Int) : Nat → Int
  | 0     => 1
  | n + 1 => bbFieldMul a (bbFieldPowNat a n)

/-- `bbFieldInv a = a^(p-2) mod p`. Closed-form Fermat-little-theorem
expression. Note: `bbFieldInv 0 = 0^(p-2) = 0`, which matches the codegen
behaviour (`Stack/BabyBear.lean#fieldInv` does not special-case `a = 0`). -/
def bbFieldInv (a : Int) : Int :=
  bbFieldPowNat (bbFieldMod a) (bbFieldPrime - 2).toNat

/-- Quadratic non-residue `W = 11` for BabyBear degree-4 extension `F[X]/(X⁴ - W)`. -/
def bbFieldW : Int := 11

/-- Fast binary modular exponentiation matching `bbFieldPowNat` (31 steps for `p - 2`). -/
def bbFieldPowFast (fuel : Nat) (base : Int) (exp : Nat) : Int :=
  match fuel with
  | 0 => 1
  | fuel' + 1 =>
      if exp == 0 then 1
      else
        let half := bbFieldPowFast fuel' base (exp / 2)
        let sq := bbFieldMul half half
        if exp % 2 == 1 then bbFieldMul sq base else sq

/-- Executable BabyBear inverse matching `bbFieldInv` (31 squarings). -/
def bbFieldInvFast (a : Int) : Int :=
  bbFieldPowFast 32 (bbFieldMod a) (bbFieldPrime - 2).toNat

/-- BabyBear degree-4 extension multiplication components (`F[X]/(X⁴ - 11)`). -/
def bbExt4Mul0 (a0 a1 a2 a3 b0 b1 b2 b3 : Int) : Int :=
  bbFieldAdd (bbFieldMul a0 b0)
    (bbFieldMul bbFieldW (bbFieldAdd (bbFieldAdd (bbFieldMul a1 b3) (bbFieldMul a2 b2)) (bbFieldMul a3 b1)))

def bbExt4Mul1 (a0 a1 a2 a3 b0 b1 b2 b3 : Int) : Int :=
  bbFieldAdd (bbFieldAdd (bbFieldMul a0 b1) (bbFieldMul a1 b0))
    (bbFieldMul bbFieldW (bbFieldAdd (bbFieldMul a2 b3) (bbFieldMul a3 b2)))

def bbExt4Mul2 (a0 a1 a2 a3 b0 b1 b2 b3 : Int) : Int :=
  bbFieldAdd (bbFieldAdd (bbFieldAdd (bbFieldMul a0 b2) (bbFieldMul a1 b1)) (bbFieldMul a2 b0))
    (bbFieldMul bbFieldW (bbFieldMul a3 b3))

def bbExt4Mul3 (a0 a1 a2 a3 b0 b1 b2 b3 : Int) : Int :=
  bbFieldAdd (bbFieldAdd (bbFieldAdd (bbFieldMul a0 b3) (bbFieldMul a1 b2)) (bbFieldMul a2 b1))
    (bbFieldMul a3 b0)

/-- Shared tower-of-quadratics inverse prologue `(invN0, invN1)` for `bbExt4Inv0..3`. -/
def bbExt4InvNorms (a0 a1 a2 a3 : Int) : Int × Int :=
  let norm0 := bbFieldSub (bbFieldAdd (bbFieldMul a0 a0) (bbFieldMul bbFieldW (bbFieldMul a2 a2)))
                 (bbFieldMul 22 (bbFieldMul a1 a3))
  let norm1 := bbFieldSub (bbFieldSub (bbFieldMul 2 (bbFieldMul a0 a2)) (bbFieldMul a1 a1))
                 (bbFieldMul bbFieldW (bbFieldMul a3 a3))
  let det := bbFieldSub (bbFieldMul norm0 norm0) (bbFieldMul bbFieldW (bbFieldMul norm1 norm1))
  let scalar := bbFieldInvFast det
  let invN0 := bbFieldMul norm0 scalar
  let invN1 := bbFieldMul (bbFieldSub bbFieldPrime norm1) scalar
  (invN0, invN1)

def bbExt4Inv0 (a0 a1 a2 a3 : Int) : Int :=
  let (invN0, invN1) := bbExt4InvNorms a0 a1 a2 a3
  bbFieldAdd (bbFieldMul a0 invN0) (bbFieldMul bbFieldW (bbFieldMul a2 invN1))

def bbExt4Inv1 (a0 a1 a2 a3 : Int) : Int :=
  let (invN0, invN1) := bbExt4InvNorms a0 a1 a2 a3
  bbFieldSub 0 (bbFieldAdd (bbFieldMul a1 invN0) (bbFieldMul bbFieldW (bbFieldMul a3 invN1)))

def bbExt4Inv2 (a0 a1 a2 a3 : Int) : Int :=
  let (invN0, invN1) := bbExt4InvNorms a0 a1 a2 a3
  bbFieldAdd (bbFieldMul a0 invN1) (bbFieldMul a2 invN0)

def bbExt4Inv3 (a0 a1 a2 a3 : Int) : Int :=
  let (invN0, invN1) := bbExt4InvNorms a0 a1 a2 a3
  bbFieldSub 0 (bbFieldAdd (bbFieldMul a1 invN1) (bbFieldMul a3 invN0))

-- Merkle / Rabin / Post-quantum

/-! ### Merkle path verifier — concrete helpers (Path 2, 2026-05-17)

`merkleRootSha256` / `merkleRootHash256` are now concrete `def`s
delegating to the path-verifier kernel `merkleVerifyPath` defined
just below. The kernel is duplicated here (rather than imported
from `Crypto/Spec.lean`) because `Crypto/Spec.lean` already imports
`ANF/Eval.lean` — taking the opposite dependency would cycle. The
definitions are byte-identical to `Crypto.Spec.merkleVerifyStep` /
`Crypto.Spec.merkleVerifyPathFrom` / `Crypto.Spec.merkleVerifyPath`
(see `Crypto/Spec.lean` §7). -/

/-- One level of the Merkle path verifier. Given the running
`current` hash, the remaining `proof` bytes, the `index`, and the
current `level`, extract the next 32-byte sibling, compute the
direction bit `(index >> level) & 1`, concatenate sibling and
running hash in the right order, and hash via `h`. Returns the new
`current` and the rest of the proof. -/
def merkleVerifyStep (h : ByteArray → ByteArray)
    (current : ByteArray) (proof : ByteArray) (index : Int) (level : Nat) :
    ByteArray × ByteArray :=
  let sibling := proof.extract 0 32
  let rest    := proof.extract 32 proof.size
  let shifted : Nat := index.natAbs / (2 ^ level)
  let dir     : Nat := shifted % 2
  let combined : ByteArray :=
    if dir = 0 then current ++ sibling
              else sibling ++ current
  (h combined, rest)

/-- Climb `d` levels from `leaf` starting at `startLevel`, using
`proof` for sibling hashes and `index` for direction bits. -/
def merkleVerifyPathFrom (h : ByteArray → ByteArray)
    (leaf : ByteArray) (proof : ByteArray) (index : Int)
    (startLevel : Nat) : Nat → ByteArray
  | 0     => leaf
  | d + 1 =>
      let (current', proof') := merkleVerifyStep h leaf proof index startLevel
      merkleVerifyPathFrom h current' proof' index (startLevel + 1) d

/-- Top-level entry: climb the full `d`-level path starting from level 0. -/
def merkleVerifyPath (h : ByteArray → ByteArray)
    (leaf : ByteArray) (proof : ByteArray) (index : Int) (d : Nat) : ByteArray :=
  merkleVerifyPathFrom h leaf proof index 0 d

/-- `merkleRootSha256(leaf, proof, index, depth)` — Merkle root via
single-SHA-256 hash function, depth supplied as `Int` from the
compile-time integer literal. Negative depth is treated as zero
via `Int.toNat`. -/
def merkleRootSha256 (leaf proof : ByteArray) (index depth : Int) : ByteArray :=
  merkleVerifyPath sha256 leaf proof index depth.toNat

/-- `merkleRootHash256(leaf, proof, index, depth)` — same as
`merkleRootSha256` but with the double-SHA-256 (HASH256) hash
function. -/
def merkleRootHash256 (leaf proof : ByteArray) (index depth : Int) : ByteArray :=
  merkleVerifyPath hash256 leaf proof index depth.toNat

/-! ### Rabin signature verifier — concrete `def` (Path 2, 2026-05-17)

`verifyRabinSig` is converted from a bare 4-`ByteArray` axiom to a
concrete `def` that decodes the script-number operands (`sig`,
`padding`, `pubKey`) via `Stack.decodeMinimalLE` and forwards to
the closed-form modular identity used by `Crypto.Spec.verifyRabinSig_spec`:

  `(sig * sig + padding) mod pubKey  ==  decodeMinimalLE (sha256 msg)`

The same modular-identity body is duplicated here (instead of
imported from `Crypto/Spec.lean`) for the same reason as the
merkle helpers above. The two functions agree pointwise; codegen
soundness is proved via the Spec form in `Stack/Rabin.lean`. -/
def verifyRabinSig (msg sig padding pubKey : ByteArray) : Bool :=
  let sigI := RunarVerification.Stack.decodeMinimalLE (sig ++ ByteArray.mk #[0x00])
  let padI := RunarVerification.Stack.decodeMinimalLE (padding ++ ByteArray.mk #[0x00])
  let pubI := RunarVerification.Stack.decodeMinimalLE (pubKey ++ ByteArray.mk #[0x00])
  let lhs  := (sigI * sigI + padI) % pubI
  decide (lhs = RunarVerification.Stack.decodeMinimalLE
                  (sha256 msg ++ ByteArray.mk #[0x00]) % pubI)
/-! ### Legacy WOTS+ verifier (`verifyWOTS`, `w = 16`, `n = 32`, `len = 67`)

Concrete `def` over the shared `Crypto.sha256` backend and `Stack.decodeMinimalLE`,
retiring the former bare `axiom verifyWOTS` (Wave 4c). For well-formed inputs
(`pk.size = 64`, `sig.size = 2144`, `(sha256 msg).size = 32`), `WotsProof.verifyWOTS_eq_spec`
proves exact equality with `RunarVerification.Crypto.Spec.verifyWOTS`. -/

/-- One WOTS+ tweakable hash step `SHA256(pubSeed ‖ [chainIdx, j] ‖ x)`. -/
def wotsChainStep (pubSeed : ByteArray) (chainIdx j : Nat) (x : ByteArray) : ByteArray :=
  sha256 (pubSeed ++ ByteArray.mk #[chainIdx.toUInt8, j.toUInt8] ++ x)

/-- 15-step WOTS+ chain loop matching `Stack.Wots.wOneChainSteps`.
When `0 ≤ d < 16`, executes `15 - d` hash steps starting at step `d`. -/
def wotsRunChainSteps (pubSeed : ByteArray) (chainIdx : Nat) :
    Nat → Int → ByteArray → ByteArray
  | j, d, x =>
      if j ≥ 15 then x
      else if d ≠ 0 then wotsRunChainSteps pubSeed chainIdx (j + 1) (d - 1) x
      else wotsRunChainSteps pubSeed chainIdx (j + 1) 0 (wotsChainStep pubSeed chainIdx j x)
termination_by j _ _ => 15 - j

/-- Unsigned-byte to high/low nibble decomposition matching `Stack.Wots.wByteToNibbles`. -/
def wotsByteNibbles (b : ByteArray) : Int × Int :=
  let n := RunarVerification.Stack.decodeMinimalLE (b ++ ByteArray.mk #[0x00])
  (n / 16, n % 16)

/-- Process one WOTS+ chain on `(sigRest, csum, endptAcc)` with digit `d`. -/
def wotsOneChainState (pubSeed : ByteArray) (chainIdx : Nat)
    (sigRest : ByteArray) (csum : Int) (endptAcc : ByteArray) (d : Int) :
    ByteArray × Int × ByteArray :=
  let sigElem := sigRest.extract 0 32
  let sigNext := sigRest.extract 32 sigRest.size
  let ep := wotsRunChainSteps pubSeed chainIdx 0 d sigElem
  (sigNext, csum + (15 - d), endptAcc ++ ep)

/-- Process message bytes `byteIdx .. 31` (2 chains per byte), matching
`Stack.Wots.wAllMessageBytes`. -/
def wotsMsgBytesGo (pubSeed : ByteArray) :
    Nat → ByteArray → Int → ByteArray → ByteArray → ByteArray × Int × ByteArray
  | byteIdx, sigRest, csum, endptAcc, hashRem =>
      if byteIdx ≥ 32 then (sigRest, csum, endptAcc)
      else
        let (b, hashNext) :=
          if byteIdx < 31 then (hashRem.extract 0 1, hashRem.extract 1 hashRem.size)
          else (hashRem, ByteArray.empty)
        let (hi, lo) := wotsByteNibbles b
        let (sig1, csum1, endpt1) := wotsOneChainState pubSeed (byteIdx * 2) sigRest csum endptAcc hi
        let (sig2, csum2, endpt2) := wotsOneChainState pubSeed (byteIdx * 2 + 1) sig1 csum1 endpt1 lo
        wotsMsgBytesGo pubSeed (byteIdx + 1) sig2 csum2 endpt2 hashNext
termination_by byteIdx _ _ _ _ => 32 - byteIdx

/-- Concrete legacy WOTS+ verifier (`w = 16`, `n = 32`, `len = 67`) over `Crypto.sha256`. -/
def verifyWOTS (msg sig pk : ByteArray) : Bool :=
  let pubSeed := pk.extract 0 32
  let pkRoot  := pk.extract 32 pk.size
  let msgHash := sha256 msg
  let (sig1, totalCsum, endpt1) := wotsMsgBytesGo pubSeed 0 sig 0 ByteArray.empty msgHash
  let d66 := Int.tmod totalCsum 16
  let d65 := Int.tmod (Int.tdiv totalCsum 16) 16
  let d64 := Int.tmod (Int.tdiv totalCsum 256) 16
  let (sig2, _, endpt2) := wotsOneChainState pubSeed 64 sig1 0 endpt1 d64
  let (sig3, _, endpt3) := wotsOneChainState pubSeed 65 sig2 0 endpt2 d65
  let (_, _, endpt4)    := wotsOneChainState pubSeed 66 sig3 0 endpt3 d66
  decide ((sha256 endpt4).toList = pkRoot.toList)

/-- RFC 8391 WOTS+ (WOTSP-SHA2_256, n = 32, w = 16, len = 67) with XMSS L-tree.
Concrete `def` delegating to `RunarVerification.Crypto.WotsPlusSpec.verifyWOTSPlus`
over the shared `Crypto.sha256` backend — introduces zero new axioms. -/
def verifyWOTSPlus (msg sig pubkey : ByteArray) : Bool :=
  RunarVerification.Crypto.WotsPlusSpec.verifyWOTSPlus sha256 msg sig pubkey

/-! ### SLH-DSA-SHA2 verifier — concrete `def`s (Path 2 B9-a, 2026-05-17)

`verifySLHDSA_SHA2_<param>` for the 6 FIPS 205 SHA-2 parameter sets
(`128s`, `128f`, `192s`, `192f`, `256s`, `256f`) are converted from
bare 3-`ByteArray` axioms to concrete `def`s that compose SHA-256
(`Crypto.sha256`), an MGF1-style counter expansion (FIPS 205 §11.2.1),
the WOTS+ chain function, the FORS leaf-and-auth-path walk, and the
hypertree's `d` XMSS layers, exactly per FIPS 205 §10.2 `slh_verify`.

The algorithm is parametric in a `SlhDsaParams` record carrying the
8 FIPS 205 SHA-2 parameters (`n, h, d, hp, a, k, len`); each of the 6
top-level wrappers fixes its own parameter record and delegates to
the parametric implementation `slhDsaVerifyImpl`. Companion specs in
`Crypto/Spec.lean` §11 (`verifySlhDsa_SHA2_*`) are byte-identical and
contribute zero additional axioms.

The verifier is total: malformed inputs (short signatures, wrong
pubkey length) yield a `false` result via empty / zero defaults from
`ByteArray.extract` / `byteAt`, mirroring the on-chain behaviour of
the codegen, which would simply fail the final `OP_EQUAL` comparison.

Mirrors `EmitVerifySLHDSA` /  `emitSLHFors` / `emitSLHWotsAll` /
`emitSLHMerkle` /  `emitSLHHmsg` in
`compilers/go/codegen/slh_dsa.go` (the Go reference) and
`packages/runar-compiler/src/passes/slh-dsa-codegen.ts` (the TS
reference). The codegen-to-spec equivalence theorem
`runOps_slhDsaBodyOps_eq` is deferred to a future `Stack/SlhDsa.lean`
patch (currently this `def` grounds the meaning of "SLH-DSA verifies"
in closed-form computation; the on-chain Stack-IR equivalence is the
remaining Tier 3 obligation).
-/

/-- FIPS 205 SHA-2 SLH-DSA parameter record. -/
structure SlhDsaParams where
  /-- Security parameter (hash output bytes): 16, 24, or 32. -/
  n : Nat
  /-- Total hypertree height. -/
  h : Nat
  /-- Hypertree layer count. -/
  d : Nat
  /-- Single-XMSS subtree height (`h / d`). -/
  hp : Nat
  /-- FORS tree height. -/
  a : Nat
  /-- FORS tree count. -/
  k : Nat
  /-- WOTS+ chain count (`len1 + len2`). -/
  len : Nat
  /-- WOTS+ message-chain count (`2*n`). -/
  len1 : Nat
  /-- WOTS+ checksum-chain count (3 for all SHA-2 sets). -/
  len2 : Nat
  deriving Repr

namespace SlhDsa

/-- Build a `SlhDsaParams` record from the 5 free FIPS 205 SHA-2
parameters. `len1 = 2*n`, `len2 = 3` (for all six SHA-2 sets — the
Winternitz `w = 16` choice gives `len2 = ⌊log_16(len1 · 15)⌋ + 1 = 3`
for every `n ∈ {16, 24, 32}`), `hp = h / d`, `len = len1 + len2`. -/
def mkParams (n h d a k : Nat) : SlhDsaParams :=
  let len1 := 2 * n
  { n := n, h := h, d := d, hp := h / d, a := a, k := k,
    len := len1 + 3, len1 := len1, len2 := 3 }

/-- FIPS 205 Table 2 SHA-2 parameter sets. -/
def params128s : SlhDsaParams := mkParams 16 63 7  12 14
def params128f : SlhDsaParams := mkParams 16 66 22 6  33
def params192s : SlhDsaParams := mkParams 24 63 7  14 17
def params192f : SlhDsaParams := mkParams 24 66 22 8  33
def params256s : SlhDsaParams := mkParams 32 64 8  14 22
def params256f : SlhDsaParams := mkParams 32 68 17 9  35

/-- Read byte `i` of `b`, or `0` if out of bounds. -/
@[inline] def byteAt (b : ByteArray) (i : Nat) : Nat :=
  if i < b.size then (b.get! i).toNat else 0

/-- Extract `len` bytes from `b` starting at offset `off`. Returns
empty / zero-padded if out of range. -/
@[inline] def slice (b : ByteArray) (off len : Nat) : ByteArray :=
  b.extract off (off + len)

/-- A `Nat` written big-endian into `width` bytes. Excess high bits are
truncated. -/
def natToBE (v width : Nat) : ByteArray :=
  let rec go (acc : ByteArray) (v : Nat) : Nat → ByteArray
    | 0     => acc
    | k + 1 =>
        let b   : UInt8 := (v % 256).toUInt8
        let acc := ByteArray.mk #[b] ++ acc
        go acc (v / 256) k
  termination_by k => k
  go ByteArray.empty v width

/-- Decode a big-endian byte string into a `Nat`. -/
def beToNat (b : ByteArray) : Nat :=
  let rec go (i acc : Nat) : Nat :=
    if i ≥ b.size then acc
    else go (i + 1) (acc * 256 + (b.get! i).toNat)
  termination_by b.size - i
  go 0 0

/-- Modulus over `2 ^ k`. Used by digest splits (`treeIdx` /
`leafIdx`) and by `idx mod 2^a` in the FORS tree walk. -/
@[inline] def modPow2 (v k : Nat) : Nat := v % (Nat.pow 2 k)

/-- Integer division by `2 ^ k`. -/
@[inline] def divPow2 (v k : Nat) : Nat := v / (Nat.pow 2 k)

/-- 22-byte FIPS 205 compressed ADRS. Layout (per
`compilers/go/codegen/slh_dsa.go:slhADRS`):

  [0]     layer (1 byte)
  [1..8]  tree (8 bytes big-endian)
  [9]     type (1 byte)
  [10..13] keypair (4 bytes big-endian)
  [14..17] chain   (4 bytes big-endian, or treeHeight for tree types)
  [18..21] hash    (4 bytes big-endian, or treeIndex for tree types)

`tree` is a `Nat` (large-tree-index); the other fields are `Nat` ≤ 2³².
-/
def buildAdrs (layer : Nat) (tree : Nat) (adrsTyp : Nat)
    (keypair : Nat) (chain : Nat) (hash : Nat) : ByteArray :=
  let layerB := natToBE layer 1
  let treeB  := natToBE tree 8
  let typB   := natToBE adrsTyp 1
  let kpB    := natToBE keypair 4
  let chB    := natToBE chain 4
  let hsB    := natToBE hash 4
  layerB ++ treeB ++ typB ++ kpB ++ chB ++ hsB

/-- ADRS type constants (FIPS 205 §4). -/
def adrsWotsHash  : Nat := 0
def adrsWotsPk    : Nat := 1
def adrsTree      : Nat := 2
def adrsForsTree  : Nat := 3
def adrsForsRoots : Nat := 4

/-- `pkSeedPad pkSeed` = `pkSeed` right-padded to 64 bytes with zeros.
This is the SHA-2 ADRS-compression padding used by the tweakable hash
`T_ℓ`. -/
def pkSeedPad (pkSeed : ByteArray) (n : Nat) : ByteArray :=
  if n ≥ 64 then pkSeed.extract 0 64
  else pkSeed ++ ByteArray.mk (Array.replicate (64 - n) (0 : UInt8))

/-- FIPS 205 SHA-2 tweakable hash `T_ℓ(pkSeed, ADRS, M) = SHA-256(pkSeedPad
‖ ADRS_compressed ‖ M)` truncated to `n` bytes. The 22-byte
compressed ADRS is used (FIPS 205 §11.2.2). -/
def tHash (pkSeed adrs msg : ByteArray) (n : Nat) : ByteArray :=
  let psp := pkSeedPad pkSeed n
  (sha256 (psp ++ adrs ++ msg)).extract 0 n

/-- FIPS 205 SHA-2 chain function `F = T_1`. Same as `tHash` with the
chain-step's hashAddress-specific ADRS. -/
@[inline] def fHash (pkSeed adrs msg : ByteArray) (n : Nat) : ByteArray :=
  tHash pkSeed adrs msg n

/-- MGF1-SHA-256 counter-mode expansion of `seed` to `outLen` bytes
(FIPS 205 §11.2.1: `Hmsg` block-style expansion). Concatenates
`SHA-256(seed ‖ ctr)` for `ctr = 0, 1, ...` until `outLen` bytes are
produced, then truncates. -/
def mgf1Sha256 (seed : ByteArray) (outLen : Nat) : ByteArray :=
  let rec go (ctr : Nat) (acc : ByteArray) : Nat → ByteArray
    | 0     => acc
    | k + 1 =>
        let ctrBE := natToBE ctr 4
        let block := sha256 (seed ++ ctrBE)
        go (ctr + 1) (acc ++ block) k
  termination_by k => k
  let blocks := (outLen + 31) / 32
  (go 0 ByteArray.empty blocks).extract 0 outLen

/-- `Hmsg(R, pkSeed, pkRoot, msg)` for FIPS 205 SHA-2 (§11.2.1). The "seed" of
the MGF1 expansion is `R ‖ pkSeed ‖ SHA-256(R ‖ pkSeed ‖ pkRoot ‖ msg)`. Returns
exactly `outLen` bytes. -/
def hMsg (R pkSeed pkRoot msg : ByteArray) (outLen : Nat) : ByteArray :=
  let seed := R ++ pkSeed ++ sha256 (R ++ pkSeed ++ pkRoot ++ msg)
  mgf1Sha256 seed outLen

/-- WOTS+ chain step: `s` consecutive applications of the chain
function starting from chain index `startJ`. Each step uses
`adrs(chainIdx, j)` with `j` ranging over `[startJ, startJ + s)`. -/
def runChainFrom (pkSeed : ByteArray) (n layer chainIdx : Nat)
    (tree : Nat) (keypair : Nat) :
    (startJ : Nat) → (s : Nat) → (x : ByteArray) → ByteArray
  | _, 0,     x => x
  | startJ, s + 1, x =>
      let adrs := buildAdrs layer tree adrsWotsHash keypair chainIdx startJ
      let x'   := fHash pkSeed adrs x n
      runChainFrom pkSeed n layer chainIdx tree keypair (startJ + 1) s x'

/-- Decompose the i'th WOTS+ message digit from a length-`n` `msgHash`
(`len1 = 2*n` nibble digits). Index `i` is byte `i / 2`'s high nibble
if `i` is even, low nibble if `i` is odd. -/
@[inline] def wotsMsgNibble (msgHash : ByteArray) (i : Nat) : Nat :=
  let b := byteAt msgHash (i / 2)
  if i % 2 = 0 then b / 16 else b % 16

/-- Sum of `(15 - d_i)` over the `len1 = 2*n` message nibbles. -/
def wotsCsum (msgHash : ByteArray) (len1 : Nat) : Nat :=
  let rec go (i acc : Nat) : Nat :=
    if i ≥ len1 then acc
    else go (i + 1) (acc + (15 - wotsMsgNibble msgHash i))
  termination_by len1 - i
  go 0 0

/-- The full 67-or-equivalent WOTS+ digit sequence: `len1` message
nibbles followed by `len2 = 3` checksum digits (high-to-low base-16
digits of `csum`). -/
def wotsDigit (msgHash : ByteArray) (i len1 : Nat) : Nat :=
  if i < len1 then wotsMsgNibble msgHash i
  else
    let csum := wotsCsum msgHash len1
    match i - len1 with
    | 0 => (csum / 256) % 16
    | 1 => (csum / 16) % 16
    | _ => csum % 16

/-- Compute one WOTS+ chain endpoint at chain index `i`, taking
`sigChunk = sig[i·n .. (i+1)·n]` and running the chain function
through steps `[d_i, 15)`. -/
def wotsChainEndpoint (pkSeed sig msgHash : ByteArray)
    (n layer i len1 tree keypair : Nat) : ByteArray :=
  let sigChunk := slice sig (i * n) n
  let d := wotsDigit msgHash i len1
  runChainFrom pkSeed n layer i tree keypair d (15 - d) sigChunk

/-- Concatenate all `len` chain endpoints in order. -/
def wotsConcatEndpoints (pkSeed sig msgHash : ByteArray)
    (n layer len len1 tree keypair : Nat) : ByteArray :=
  let rec go (i : Nat) (acc : ByteArray) : ByteArray :=
    if i ≥ len then acc
    else go (i + 1) (acc ++ wotsChainEndpoint pkSeed sig msgHash
                              n layer i len1 tree keypair)
  termination_by len - i
  go 0 ByteArray.empty

/-- WOTS+ public-key-from-signature: recover the WOTS+ public key by
running each chain to its endpoint then compressing with `T_len`. -/
def wotsPkFromSig (pkSeed wotsSig msgHash : ByteArray)
    (n layer len len1 tree keypair : Nat) : ByteArray :=
  let endpts := wotsConcatEndpoints pkSeed wotsSig msgHash
                  n layer len len1 tree keypair
  let adrs   := buildAdrs layer tree adrsWotsPk keypair 0 0
  tHash pkSeed adrs endpts n

/-- One Merkle authentication-path level. Given the running `node`,
the remaining `auth` bytes, the leaf direction `leafIdx` shifted to
level `j`, the current `tree` index, and per-tree ADRS data, extract
the next `n`-byte sibling, decide left/right via `(leafIdx >> j) % 2`,
concatenate in the right order and tweakable-hash with the
appropriate tree-level ADRS. -/
def xmssAuthStep (pkSeed : ByteArray)
    (n layer : Nat) (tree : Nat) (leafIdx : Nat) (j : Nat)
    (node auth : ByteArray) : ByteArray × ByteArray :=
  let sibling := slice auth 0 n
  let rest    := auth.extract n auth.size
  let bit     : Nat := (leafIdx / (Nat.pow 2 j)) % 2
  let combined := if bit = 0 then node ++ sibling else sibling ++ node
  let hashIdx  := leafIdx / (Nat.pow 2 (j + 1))
  let adrs     := buildAdrs layer tree adrsTree 0 (j + 1) hashIdx
  (tHash pkSeed adrs combined n, rest)

/-- Climb the XMSS Merkle tree for `hp` levels. -/
def xmssAuthClimb (pkSeed : ByteArray)
    (n layer : Nat) (tree : Nat) (leafIdx : Nat) :
    (j : Nat) → (steps : Nat) → (node : ByteArray) → (auth : ByteArray) →
    ByteArray
  | _, 0,         node, _ => node
  | j, steps + 1, node, auth =>
      let (node', auth') := xmssAuthStep pkSeed n layer tree leafIdx j node auth
      xmssAuthClimb pkSeed n layer tree leafIdx (j + 1) steps node' auth'

/-- XMSS public-key-from-signature: recover the XMSS root by computing
the WOTS+ public key (the leaf), then climbing `hp` Merkle auth-path
levels. -/
def xmssPkFromSig (pkSeed wotsSig auth msgHash : ByteArray)
    (n layer hp len len1 tree leafIdx : Nat) : ByteArray :=
  let wpk := wotsPkFromSig pkSeed wotsSig msgHash n layer len len1 tree leafIdx
  xmssAuthClimb pkSeed n layer tree leafIdx 0 hp wpk auth

/-- Extract the i'th FORS index — `a` bits at bit-offset `i*a` from
`md` (big-endian). -/
def forsIndex (md : ByteArray) (i a : Nat) : Nat :=
  let bitStart  := i * a
  let bitsTotal := 8 * md.size
  -- Treat md as a big-endian Nat, shift right to align the requested
  -- `a` bits at the LSB position, then mask.
  let mdNat := beToNat md
  let rightShift := bitsTotal - bitStart - a
  (mdNat / Nat.pow 2 rightShift) % Nat.pow 2 a

/-- One FORS auth-path level. The combiner is structurally identical
to `xmssAuthStep`, but the ADRS uses `adrsForsTree` and the hash
index is `i · 2^(a - j - 1) + (idx >> (j + 1))`. -/
def forsAuthStep (pkSeed : ByteArray)
    (n : Nat) (tree keypair : Nat)
    (i idx j a : Nat)
    (node auth : ByteArray) : ByteArray × ByteArray :=
  let sibling := slice auth 0 n
  let rest    := auth.extract n auth.size
  let bit     : Nat := (idx / Nat.pow 2 j) % 2
  let combined := if bit = 0 then node ++ sibling else sibling ++ node
  let hashIdx  := i * Nat.pow 2 (a - j - 1) + (idx / Nat.pow 2 (j + 1))
  let adrs     := buildAdrs 0 tree adrsForsTree keypair (j + 1) hashIdx
  (tHash pkSeed adrs combined n, rest)

/-- Climb the FORS Merkle subtree for `steps` levels. -/
def forsAuthClimb (pkSeed : ByteArray)
    (n : Nat) (tree keypair : Nat)
    (i idx a : Nat) :
    (j : Nat) → (steps : Nat) → (node : ByteArray) → (auth : ByteArray) →
    ByteArray
  | _, 0,         node, _ => node
  | j, steps + 1, node, auth =>
      let (node', auth') :=
        forsAuthStep pkSeed n tree keypair i idx j a node auth
      forsAuthClimb pkSeed n tree keypair i idx a (j + 1) steps node' auth'

/-- Recover one FORS tree's root from its sub-signature `(sk, auth)`.
The FORS tree's leaf at position `idx` is `T(pkSeed, ADRS_FORS_TREE{
chain=0, hash=i·2^a + idx}, sk)`, then climb `a` levels. -/
def forsTreeRoot (pkSeed forsSubSig : ByteArray)
    (n : Nat) (tree keypair : Nat)
    (i idx a : Nat) : ByteArray :=
  let sk      := slice forsSubSig 0 n
  let auth    := forsSubSig.extract n forsSubSig.size
  let leafIdx := i * Nat.pow 2 a + idx
  let adrs    := buildAdrs 0 tree adrsForsTree keypair 0 leafIdx
  let leaf    := tHash pkSeed adrs sk n
  forsAuthClimb pkSeed n tree keypair i idx a 0 a leaf auth

/-- Concatenate the `k` FORS tree roots, indexing each by the
corresponding `a`-bit slice of `md`. The total FORS sub-signature
length is `k · (1 + a) · n`. -/
def forsRootsConcat (pkSeed forsSig md : ByteArray)
    (n : Nat) (tree keypair : Nat) (a k : Nat) : ByteArray :=
  let subLen := (1 + a) * n
  let rec go (i : Nat) (acc : ByteArray) : ByteArray :=
    if i ≥ k then acc
    else
      let sub := slice forsSig (i * subLen) subLen
      let idx := forsIndex md i a
      go (i + 1) (acc ++ forsTreeRoot pkSeed sub n tree keypair i idx a)
  termination_by k - i
  go 0 ByteArray.empty

/-- FORS public-key-from-signature: concatenate all `k` tree roots and
compress under `T_{k·n}` with ADRS = FORS_ROOTS. -/
def forsPkFromSig (pkSeed forsSig md : ByteArray)
    (n : Nat) (tree keypair : Nat) (a k : Nat) : ByteArray :=
  let rootsCat := forsRootsConcat pkSeed forsSig md n tree keypair a k
  let adrs     := buildAdrs 0 tree adrsForsRoots keypair 0 0
  tHash pkSeed adrs rootsCat n

/-- One hypertree XMSS layer. Recovers the layer's root from the
current `node`, the layer's XMSS signature `xmssSig` (WOTS+ sig
followed by Merkle auth path), the current `tree` and `leafIdx`.
Also updates `tree` and `leafIdx` for the next layer:
`leafIdx_next = treeIdx % 2^hp`, `treeIdx_next = treeIdx >> hp`,
keypair = leafIdx. -/
def htLayer (pkSeed xmssSig node : ByteArray)
    (n hp len len1 : Nat) (layer : Nat) (tree leafIdx : Nat) :
    ByteArray :=
  let wotsLen := len * n
  let wotsSig := slice xmssSig 0 wotsLen
  let auth    := xmssSig.extract wotsLen xmssSig.size
  xmssPkFromSig pkSeed wotsSig auth node n layer hp len len1 tree leafIdx

/-- Climb the hypertree for `d` XMSS layers. At each step, peel off
the next XMSS sub-signature from `htSig`, recover the layer's root,
then update `tree` (>> hp) and `leafIdx` (mod 2^hp) for the next
layer. -/
def htClimb (pkSeed : ByteArray)
    (n hp len len1 : Nat) :
    (layer : Nat) → (steps : Nat) → (tree leafIdx : Nat) →
    (node htSig : ByteArray) → ByteArray
  | _, 0,         _, _, node, _ => node
  | layer, steps + 1, tree, leafIdx, node, htSig =>
      let xmssLen := (len + hp) * n
      let xmssSig := slice htSig 0 xmssLen
      let rest    := htSig.extract xmssLen htSig.size
      let node'   := htLayer pkSeed xmssSig node n hp len len1 layer tree leafIdx
      let leafIdx' := tree % Nat.pow 2 hp
      let tree'    := tree / Nat.pow 2 hp
      htClimb pkSeed n hp len len1 (layer + 1) steps tree' leafIdx'
              node' rest

/-- FIPS 205 SHA-2 SLH-DSA full verification algorithm, parametric in
a `SlhDsaParams` record.

Inputs: `msg`, `sig`, `pk`. The verifier:

1. Parses `pk = pkSeed(n) ‖ pkRoot(n)`.
2. Parses `sig = R(n) ‖ forsSig(k·(1+a)·n) ‖ htSig(d·(len+hp)·n)`.
3. Computes `digest = Hmsg(R, pkSeed, pkRoot, msg) → md ‖ treeIdx ‖ leafIdx`.
4. Computes `forsPk = forsPkFromSig(forsSig, md, ...)`.
5. Climbs `d` hypertree layers via `htClimb` to recover `root`.
6. Returns `root == pkRoot`.

Returns `false` for malformed inputs (short pk / sig). -/
def slhDsaVerifyImpl (p : SlhDsaParams) (msg sig pk : ByteArray) : Bool :=
  let n        := p.n
  let mdLen    := (p.k * p.a + 7) / 8
  let treeLen  := (p.h - p.hp + 7) / 8
  let leafLen  := (p.hp + 7) / 8
  let digLen   := mdLen + treeLen + leafLen
  -- Step 1: parse pubkey.
  let pkSeed   := slice pk 0 n
  let pkRoot   := slice pk n n
  -- Step 2: parse signature.
  let R          := slice sig 0 n
  let forsLen    := p.k * (1 + p.a) * n
  let xmssLen    := (p.len + p.hp) * n
  let forsSig    := slice sig n forsLen
  let htSig      := slice sig (n + forsLen) (p.d * xmssLen)
  -- Step 3: compute Hmsg digest.
  let digest     := hMsg R pkSeed pkRoot msg digLen
  let md         := slice digest 0 mdLen
  let treeBytes  := slice digest mdLen treeLen
  let leafBytes  := slice digest (mdLen + treeLen) leafLen
  let treeIdx0   := beToNat treeBytes % Nat.pow 2 (p.h - p.hp)
  let leafIdx0   := beToNat leafBytes % Nat.pow 2 p.hp
  -- Step 4: recover FORS public key.
  let forsPk     := forsPkFromSig pkSeed forsSig md n treeIdx0 leafIdx0 p.a p.k
  -- Step 5: climb the hypertree d layers.
  let finalRoot  :=
    htClimb pkSeed n p.hp p.len p.len1 0 p.d treeIdx0 leafIdx0 forsPk htSig
  -- Step 6: compare to pkRoot.
  decide (finalRoot.toList = pkRoot.toList)

/-! ### Exact Operational SLH-DSA Evaluator (`slhDsaVerifyEval?`)

Mirrors `Stack.SlhDsa.emitVerifySLHDSABody` 1-to-1, returning `some b` on
normal completion and `none` on any script abort (wrong signature length,
short public key, or an abstract `Crypto.sha256` output shorter than a
truncation / split width). Under the standard FIPS 180-4 assumption
`∀ b, (sha256 b).size = 32` with canonical inputs (`sig.size = expectedSigLen p`,
`pk.size = 2 * p.n`), `SlhDsaProof.slhDsaVerifyEval?_eq_impl` proves
`slhDsaVerifyEval? p msg sig pk = some (slhDsaVerifyImpl p msg sig pk)`. -/

@[inline] def reverseBytes (b : ByteArray) : ByteArray :=
  ByteArray.mk b.toList.reverse.toArray

@[inline] def num2binBE? (v : Int) (k : Nat) : Option ByteArray :=
  (RunarVerification.Stack.num2binEncode? v k).map reverseBytes

@[inline] def num2bin8WideBE? (v : Int) : Option ByteArray :=
  (RunarVerification.Stack.num2binEncode? v 9).map (fun bs => reverseBytes (bs.extract 0 8))

@[inline] def buildAdrs18Bytes (layer : Nat) (ta8 : ByteArray) (typ : Nat)
    (kp4 : ByteArray) (chain : Nat) : ByteArray :=
  ByteArray.mk #[UInt8.ofNat (layer % 256)] ++ ta8 ++
  ByteArray.mk #[UInt8.ofNat (typ % 256)] ++ kp4 ++ natToBE chain 4

@[inline] def buildAdrsBytes (layer : Nat) (ta8 : ByteArray) (typ : Nat)
    (kp4 : ByteArray) (chain : Nat) (hash4 : ByteArray) : ByteArray :=
  buildAdrs18Bytes layer ta8 typ kp4 chain ++ hash4

@[inline] def tHash? (psp adrs m : ByteArray) (n : Nat) : Option ByteArray :=
  let h := sha256 (psp ++ adrs ++ m)
  if n < 32 then
    if n ≤ h.size then some (h.extract 0 n) else none
  else
    some h

def evalChainLoop? (psp prefix18 : ByteArray) (n : Nat) :
    Nat → ByteArray → Int → Int → Option (ByteArray × Int × Int)
  | 0, sigElem, steps, hashAddr => some (sigElem, steps, hashAddr)
  | k + 1, sigElem, steps, hashAddr =>
      if steps != 0 then
        match num2binBE? hashAddr 4 with
        | none => none
        | some h4 =>
            match tHash? psp (prefix18 ++ h4) sigElem n with
            | none => none
            | some sigElem' =>
                evalChainLoop? psp prefix18 n k sigElem' (steps - 1) (hashAddr + 1)
      else
        evalChainLoop? psp prefix18 n k sigElem steps hashAddr

def evalOneChain? (psp ta8 kp4 : ByteArray) (n layer chainIdx : Nat)
    (sig : ByteArray) (csum : Int) (endptAcc : ByteArray) (digit : Int) :
    Option (ByteArray × Int × ByteArray) :=
  let steps := 15 - digit
  if n ≤ sig.size then
    let sigElem := sig.extract 0 n
    let sigRest := sig.extract n sig.size
    let hashAddr := 15 - steps
    let prefix18 := buildAdrs18Bytes layer ta8 adrsWotsHash kp4 chainIdx
    match evalChainLoop? psp prefix18 n 15 sigElem steps hashAddr with
    | none => none
    | some (endpoint, _, _) => some (sigRest, csum + steps, endptAcc ++ endpoint)
  else
    none

def evalWotsByteBlock? (psp ta8 kp4 : ByteArray) (n layer byteIdx : Nat)
    (sig : ByteArray) (csum : Int) (endptAcc msgRem : ByteArray) :
    Option (ByteArray × Int × ByteArray × ByteArray) :=
  let isNotLast : Bool := byteIdx + 1 < n
  match (if isNotLast then
           if 1 ≤ msgRem.size then some (msgRem.extract 0 1, msgRem.extract 1 msgRem.size)
           else none
         else some (msgRem, ByteArray.empty)) with
  | none => none
  | some (b, msgNext) =>
      let val := RunarVerification.Stack.decodeMinimalLE (b ++ ByteArray.mk #[0])
      let hi  := Int.tdiv val 16
      let lo  := Int.tmod val 16
      match evalOneChain? psp ta8 kp4 n layer (byteIdx * 2) sig csum endptAcc hi with
      | none => none
      | some (sig1, csum1, acc1) =>
          match evalOneChain? psp ta8 kp4 n layer (byteIdx * 2 + 1) sig1 csum1 acc1 lo with
          | none => none
          | some (sig2, csum2, acc2) => some (sig2, csum2, acc2, msgNext)

def evalWotsAllBytes? (psp ta8 kp4 : ByteArray) (n layer : Nat) :
    (i : Nat) → ByteArray → Int → ByteArray → ByteArray →
    Option (ByteArray × Int × ByteArray)
  | i, sig, csum, acc, msgRem =>
      if i ≥ n then some (sig, csum, acc)
      else
        match evalWotsByteBlock? psp ta8 kp4 n layer i sig csum acc msgRem with
        | none => none
        | some (sig', csum', acc', msgRem') =>
            evalWotsAllBytes? psp ta8 kp4 n layer (i + 1) sig' csum' acc' msgRem'
termination_by i => n - i

def evalWotsChecksumChains? (psp ta8 kp4 : ByteArray) (n layer len1 len2 : Nat) :
    (ci : Nat) → ByteArray → ByteArray → List Int → Option (ByteArray × ByteArray)
  | ci, sig, acc, digits =>
      if ci ≥ len2 then some (sig, acc)
      else
        match digits with
        | [] => none
        | d :: ds =>
            match evalOneChain? psp ta8 kp4 n layer (len1 + ci) sig 0 acc d with
            | none => none
            | some (sig', _, acc') =>
                evalWotsChecksumChains? psp ta8 kp4 n layer len1 len2 (ci + 1) sig' acc' ds
termination_by ci => len2 - ci

def evalWotsAll? (p : SlhDsaParams) (layer : Nat) (psp ta8 kp4 wotsSig msg : ByteArray) :
    Option ByteArray :=
  match evalWotsAllBytes? psp ta8 kp4 p.n layer 0 wotsSig 0 ByteArray.empty msg with
  | none => none
  | some (sigRest, totalCsum, endptAcc) =>
      let d0 : Int := Int.tmod (Int.tdiv totalCsum 256) 16
      let d1 : Int := Int.tmod (Int.tdiv totalCsum 16) 16
      let d2 : Int := Int.tmod totalCsum 16
      match evalWotsChecksumChains? psp ta8 kp4 p.n layer p.len1 p.len2 0 sigRest endptAcc [d0, d1, d2] with
      | none => none
      | some (_, endptFinal) =>
          let adrs := buildAdrsBytes layer ta8 adrsWotsPk kp4 0 (natToBE 0 4)
          tHash? psp adrs endptFinal p.n

def evalMerkleStep? (psp ta8 : ByteArray) (n layer j : Nat) (leafIdx : Int)
    (authPath node : ByteArray) : Option (ByteArray × ByteArray) :=
  if n ≤ authPath.size then
    let authJ := authPath.extract 0 n
    let authRest := authPath.extract n authPath.size
    let bit := Int.tmod (if j > 0 then Int.tdiv leafIdx (1 <<< j) else leafIdx) 2
    let children := if bit ≠ 0 then authJ ++ node else node ++ authJ
    let hashVal := Int.tdiv leafIdx (1 <<< (j + 1))
    match num2binBE? hashVal 4 with
    | none => none
    | some h4 =>
        let adrs := buildAdrsBytes layer ta8 adrsTree (natToBE 0 4) (j + 1) h4
        match tHash? psp adrs children n with
        | none => none
        | some node' => some (authRest, node')
  else none

def evalMerkleClimb? (psp ta8 : ByteArray) (n layer hp : Nat) (leafIdx : Int) :
    (j : Nat) → ByteArray → ByteArray → Option (ByteArray × ByteArray)
  | j, authPath, node =>
      if j ≥ hp then some (authPath, node)
      else
        match evalMerkleStep? psp ta8 n layer j leafIdx authPath node with
        | none => none
        | some (authRest, node') =>
            evalMerkleClimb? psp ta8 n layer hp leafIdx (j + 1) authRest node'
termination_by j => hp - j

def evalMerkle? (p : SlhDsaParams) (layer : Nat) (psp ta8 : ByteArray) (leafIdx : Int)
    (authPath node : ByteArray) : Option ByteArray :=
  (evalMerkleClimb? psp ta8 p.n layer p.hp leafIdx 0 authPath node).map Prod.snd

def evalForsExtractIdx? (a i : Nat) (md : ByteArray) : Option Int :=
  let bitStart := i * a
  let byteStart := bitStart / 8
  let bitOffset := bitStart % 8
  let take := (bitOffset + a + 7) / 8
  match (if byteStart > 0 then
           if byteStart ≤ md.size then some (md.extract byteStart md.size) else none
         else some md) with
  | none => none
  | some md1 =>
      if take ≤ md1.size then
        let chunk := md1.extract 0 take
        let chunkRev := if take > 1 then reverseBytes chunk else chunk
        let raw := RunarVerification.Stack.decodeMinimalLE (chunkRev ++ ByteArray.mk #[0])
        let totalBits := take * 8
        let rightShift : Int := Int.ofNat totalBits - Int.ofNat bitOffset - Int.ofNat a
        let shifted := if rightShift > 0 then Int.tdiv raw (1 <<< rightShift.toNat) else raw
        some (Int.tmod shifted (1 <<< a))
      else none

def evalForsAuthStep? (psp ta8 kp4 : ByteArray) (n a i j : Nat) (idx : Int)
    (sigRem node : ByteArray) : Option (ByteArray × ByteArray) :=
  if n ≤ sigRem.size then
    let authJ := sigRem.extract 0 n
    let sigRest := sigRem.extract n sigRem.size
    let bit := Int.tmod (if j > 0 then Int.tdiv idx (1 <<< j) else idx) 2
    let children := if bit ≠ 0 then authJ ++ node else node ++ authJ
    let hashVal := Int.tdiv idx (1 <<< (j + 1))
    let base := i * (1 <<< (a - j - 1))
    let hashVal2 := if base > 0 then hashVal + Int.ofNat base else hashVal
    match num2binBE? hashVal2 4 with
    | none => none
    | some h4 =>
        let adrs := buildAdrsBytes 0 ta8 adrsForsTree kp4 (j + 1) h4
        match tHash? psp adrs children n with
        | none => none
        | some node' => some (sigRest, node')
  else none

def evalForsAuthClimb? (psp ta8 kp4 : ByteArray) (n a i : Nat) (idx : Int) :
    (j : Nat) → ByteArray → ByteArray → Option (ByteArray × ByteArray)
  | j, sigRem, node =>
      if j ≥ a then some (sigRem, node)
      else
        match evalForsAuthStep? psp ta8 kp4 n a i j idx sigRem node with
        | none => none
        | some (sigRest, node') =>
            evalForsAuthClimb? psp ta8 kp4 n a i idx (j + 1) sigRest node'
termination_by j => a - j

def evalForsTree? (psp ta8 kp4 : ByteArray) (n a i : Nat) (md forsSig rootAcc : ByteArray) :
    Option (ByteArray × ByteArray) :=
  match evalForsExtractIdx? a i md with
  | none => none
  | some idx =>
      if n ≤ forsSig.size then
        let sk := forsSig.extract 0 n
        let sig1 := forsSig.extract n forsSig.size
        let leafVal := if i > 0 then idx + Int.ofNat (i * (1 <<< a)) else idx
        match num2binBE? leafVal 4 with
        | none => none
        | some h4 =>
            let adrs := buildAdrsBytes 0 ta8 adrsForsTree kp4 0 h4
            match tHash? psp adrs sk n with
            | none => none
            | some leaf =>
                match evalForsAuthClimb? psp ta8 kp4 n a i idx 0 sig1 leaf with
                | none => none
                | some (sigRest, treeRoot) => some (sigRest, rootAcc ++ treeRoot)
      else none

def evalForsTrees? (psp ta8 kp4 : ByteArray) (n a k : Nat) (md : ByteArray) :
    (i : Nat) → ByteArray → ByteArray → Option (ByteArray × ByteArray)
  | i, forsSig, rootAcc =>
      if i ≥ k then some (forsSig, rootAcc)
      else
        match evalForsTree? psp ta8 kp4 n a i md forsSig rootAcc with
        | none => none
        | some (sigRest, rootAcc') =>
            evalForsTrees? psp ta8 kp4 n a k md (i + 1) sigRest rootAcc'
termination_by i => k - i

def evalFors? (p : SlhDsaParams) (psp ta8 kp4 forsSig md : ByteArray) : Option ByteArray :=
  match evalForsTrees? psp ta8 kp4 p.n p.a p.k md 0 forsSig ByteArray.empty with
  | none => none
  | some (_, rootAcc) =>
      let adrs := buildAdrsBytes 0 ta8 adrsForsRoots kp4 0 (natToBE 0 4)
      tHash? psp adrs rootAcc p.n

def evalHmsgMulti? (seed : ByteArray) (outLen blocks : Nat) :
    (ctr : Nat) → ByteArray → Option ByteArray
  | ctr, acc =>
      if ctr ≥ blocks then some acc
      else
        let blk := sha256 (seed ++ natToBE ctr 4)
        if ctr + 1 = blocks then
          let rem := outLen - ctr * 32
          if rem < 32 then
            if rem ≤ blk.size then some (acc ++ blk.extract 0 rem) else none
          else some (acc ++ blk)
        else
          evalHmsgMulti? seed outLen blocks (ctr + 1) (acc ++ blk)
termination_by ctr => blocks - ctr

def evalHmsg? (R pkSeed pkRoot msg : ByteArray) (outLen : Nat) : Option ByteArray :=
  let seed := R ++ pkSeed ++ sha256 (R ++ pkSeed ++ pkRoot ++ msg)
  let blocks := (outLen + 31) / 32
  if blocks = 1 then
    let blk := sha256 (seed ++ natToBE 0 4)
    if outLen < 32 then
      if outLen ≤ blk.size then some (blk.extract 0 outLen) else none
    else some blk
  else
    evalHmsgMulti? seed outLen blocks 0 ByteArray.empty

def evalHyper? (p : SlhDsaParams) (psp : ByteArray) :
    (layer : Nat) → Int → Int → ByteArray → ByteArray → ByteArray → ByteArray → Option ByteArray
  | layer, treeIdx, leafIdx, ta8, kp4, curNode, htSigRest =>
      if layer ≥ p.d then some curNode
      else
        let xmssSigLen := (p.len + p.hp) * p.n
        let wotsBytes := p.len * p.n
        if xmssSigLen ≤ htSigRest.size then
          let xsig := htSigRest.extract 0 xmssSigLen
          let htNext := htSigRest.extract xmssSigLen htSigRest.size
          if wotsBytes ≤ xsig.size then
            let wsig := xsig.extract 0 wotsBytes
            let auth := xsig.extract wotsBytes xsig.size
            match evalWotsAll? p layer psp ta8 kp4 wsig curNode with
            | none => none
            | some wpk =>
                match evalMerkle? p layer psp ta8 leafIdx auth wpk with
                | none => none
                | some root =>
                    if layer < p.d - 1 then
                      let leafIdx' := Int.tmod treeIdx (1 <<< p.hp)
                      let treeIdx' := Int.tdiv treeIdx (1 <<< p.hp)
                      match num2binBE? treeIdx' 8 with
                      | none => none
                      | some ta8' =>
                          match num2binBE? leafIdx' 4 with
                          | none => none
                          | some kp4' =>
                              evalHyper? p psp (layer + 1) treeIdx' leafIdx' ta8' kp4' root htNext
                    else
                      evalHyper? p psp (layer + 1) treeIdx leafIdx ta8 kp4 root htNext
          else none
        else none
termination_by layer => p.d - layer

def expectedSigLen (p : SlhDsaParams) : Nat :=
  p.n + p.k * (1 + p.a) * p.n + p.d * ((p.len + p.hp) * p.n)

def reverseNBytes? (n : Nat) (b : ByteArray) : Option ByteArray :=
  if n ≤ 1 then some b
  else if n - 1 ≤ b.size then
    some (b.extract (n - 1) b.size ++ reverseBytes (b.extract 0 (n - 1)))
  else none

def slhDsaVerifyEval? (p : SlhDsaParams) (msg sig pk : ByteArray) : Option Bool :=
  let n := p.n
  let forsSigLen := p.k * (1 + p.a) * n
  let mdLen := (p.k * p.a + 7) / 8
  let treeIdxLen := (p.h - p.hp + 7) / 8
  let leafIdxLen := (p.hp + 7) / 8
  let digestLen := mdLen + treeIdxLen + leafIdxLen
  if sig.size ≠ expectedSigLen p then none
  else if pk.size < n then none
  else
    let pkSeed := pk.extract 0 n
    let pkRoot := pk.extract n pk.size
    let psp := if 64 - n > 0 then pkSeed ++ ByteArray.mk (Array.replicate (64 - n) 0) else pkSeed
    if sig.size < n then none
    else
      let R := sig.extract 0 n
      let sigRest := sig.extract n sig.size
      match evalHmsg? R pkSeed pkRoot msg digestLen with
      | none => none
      | some digest =>
          if digest.size < mdLen then none
          else
            let md := digest.extract 0 mdLen
            let drest := digest.extract mdLen digest.size
            if drest.size < treeIdxLen then none
            else
              let treeBytes := drest.extract 0 treeIdxLen
              let leafBytes := drest.extract treeIdxLen drest.size
              let treeRev := if treeIdxLen > 1 then reverseBytes treeBytes else treeBytes
              let treeIdx0 :=
                Int.tmod (RunarVerification.Stack.decodeMinimalLE (treeRev ++ ByteArray.mk #[0]))
                  (1 <<< (p.h - p.hp))
              match reverseNBytes? leafIdxLen leafBytes with
              | none => none
              | some leafRev =>
                  let leafIdx0 :=
                    Int.tmod (RunarVerification.Stack.decodeMinimalLE (leafRev ++ ByteArray.mk #[0]))
                      (1 <<< p.hp)
                  match (if p.h - p.hp ≥ 64 then num2bin8WideBE? treeIdx0 else num2binBE? treeIdx0 8) with
                  | none => none
                  | some ta8 =>
                      match num2binBE? leafIdx0 4 with
                      | none => none
                      | some kp4 =>
                          if sigRest.size < forsSigLen then none
                          else
                            let forsSig := sigRest.extract 0 forsSigLen
                            let htSigRest := sigRest.extract forsSigLen sigRest.size
                            match evalFors? p psp ta8 kp4 forsSig md with
                            | none => none
                            | some forsPk =>
                                match evalHyper? p psp 0 treeIdx0 leafIdx0 ta8 kp4 forsPk htSigRest with
                                | none => none
                                | some finalRoot =>
                                    some (decide (finalRoot.toList = pkRoot.toList))

end SlhDsa

/-- FIPS 205 SLH-DSA-SHA2-128s verifier (n=16, h=63, d=7, a=12, k=14). -/
def verifySLHDSA_SHA2_128s (msg sig pk : ByteArray) : Bool :=
  SlhDsa.slhDsaVerifyImpl SlhDsa.params128s msg sig pk

/-- FIPS 205 SLH-DSA-SHA2-128f verifier (n=16, h=66, d=22, a=6, k=33). -/
def verifySLHDSA_SHA2_128f (msg sig pk : ByteArray) : Bool :=
  SlhDsa.slhDsaVerifyImpl SlhDsa.params128f msg sig pk

/-- FIPS 205 SLH-DSA-SHA2-192s verifier (n=24, h=63, d=7, a=14, k=17). -/
def verifySLHDSA_SHA2_192s (msg sig pk : ByteArray) : Bool :=
  SlhDsa.slhDsaVerifyImpl SlhDsa.params192s msg sig pk

/-- FIPS 205 SLH-DSA-SHA2-192f verifier (n=24, h=66, d=22, a=8, k=33). -/
def verifySLHDSA_SHA2_192f (msg sig pk : ByteArray) : Bool :=
  SlhDsa.slhDsaVerifyImpl SlhDsa.params192f msg sig pk

/-- FIPS 205 SLH-DSA-SHA2-256s verifier (n=32, h=64, d=8, a=14, k=22). -/
def verifySLHDSA_SHA2_256s (msg sig pk : ByteArray) : Bool :=
  SlhDsa.slhDsaVerifyImpl SlhDsa.params256s msg sig pk

/-- FIPS 205 SLH-DSA-SHA2-256f verifier (n=32, h=68, d=17, a=9, k=35). -/
def verifySLHDSA_SHA2_256f (msg sig pk : ByteArray) : Bool :=
  SlhDsa.slhDsaVerifyImpl SlhDsa.params256f msg sig pk

-- Bitcoin BIP-143 preimage projections (operate on opaque SigHashPreimage bytes).
--
-- These were `axiom`s in earlier tiers. Tier 4.3.b (2026-05-10) converts each
-- to a concrete `def` over the BIP-143 byte layout. The layout (per
-- `Stack/TxContext.lean#buildPreimage`) is:
--
--   [ 0..  3] version       (4 bytes LE Int)
--   [ 4.. 35] hashPrevouts  (32 bytes)
--   [36.. 67] hashSequence  (32 bytes)
--   [68..103] outpoint      (36 bytes)
--   [104..  ] VarInt(scriptCodeLen) and scriptCode (variable)
--   [..]      amount        (8 bytes LE Int)
--   [..]      sequence      (4 bytes LE Int)
--   [..]      hashOutputs   (32 bytes)
--   [..]      locktime      (4 bytes LE Int)
--   [..]      sigHashType   (4 bytes LE Int)
--
-- The trailing five fields together occupy exactly
-- 8 + 4 + 32 + 4 + 4 = 52 bytes, so they can be addressed by
-- `preimage.size - N` offsets without needing to decode the scriptCode
-- VarInt prefix.
--
-- `extractInputIndex` is not actually present in the BIP-143 preimage bytes
-- (the input index is the consumer of `OP_CHECKSIG`, not in the digest).
-- It is kept as a `def` returning 0 for backward compatibility with the
-- builtin table in `ANF/Typed.lean#builtinSig`.

/-- Read the byte at offset `i` of `preimage`, returning 0 if out of bounds.
Used by `decodeLE32` / `decodeLE64` to avoid carrying bounds proofs through
the let-bindings. -/
def readByte (preimage : ByteArray) (i : Nat) : Nat :=
  if h : i < preimage.size then (preimage.get i h).toNat else 0

/-- Decode 4 bytes at offset `i` of `preimage` as a little-endian `Int`.
Out-of-range bytes are treated as 0 (per `readByte`). -/
def decodeLE32 (preimage : ByteArray) (i : Nat) : Int :=
  let b0 := readByte preimage i
  let b1 := readByte preimage (i + 1)
  let b2 := readByte preimage (i + 2)
  let b3 := readByte preimage (i + 3)
  (Int.ofNat (b0 + (b1 <<< 8) + (b2 <<< 16) + (b3 <<< 24)))

/-- Decode 8 bytes at offset `i` of `preimage` as a little-endian `Int`.
Out-of-range bytes are treated as 0 (per `readByte`). -/
def decodeLE64 (preimage : ByteArray) (i : Nat) : Int :=
  let b0 := readByte preimage i
  let b1 := readByte preimage (i + 1)
  let b2 := readByte preimage (i + 2)
  let b3 := readByte preimage (i + 3)
  let b4 := readByte preimage (i + 4)
  let b5 := readByte preimage (i + 5)
  let b6 := readByte preimage (i + 6)
  let b7 := readByte preimage (i + 7)
  (Int.ofNat (b0 + (b1 <<< 8) + (b2 <<< 16) + (b3 <<< 24)
            + (b4 <<< 32) + (b5 <<< 40) + (b6 <<< 48) + (b7 <<< 56)))

def decodeLE16Nat (preimage : ByteArray) (i : Nat) : Nat :=
  let b0 := readByte preimage i
  let b1 := readByte preimage (i + 1)
  b0 + (b1 <<< 8)

def decodeLE32Nat (preimage : ByteArray) (i : Nat) : Nat :=
  let b0 := readByte preimage i
  let b1 := readByte preimage (i + 1)
  let b2 := readByte preimage (i + 2)
  let b3 := readByte preimage (i + 3)
  b0 + (b1 <<< 8) + (b2 <<< 16) + (b3 <<< 24)

def decodeLE64Nat (preimage : ByteArray) (i : Nat) : Nat :=
  let b0 := readByte preimage i
  let b1 := readByte preimage (i + 1)
  let b2 := readByte preimage (i + 2)
  let b3 := readByte preimage (i + 3)
  let b4 := readByte preimage (i + 4)
  let b5 := readByte preimage (i + 5)
  let b6 := readByte preimage (i + 6)
  let b7 := readByte preimage (i + 7)
  b0 + (b1 <<< 8) + (b2 <<< 16) + (b3 <<< 24)
    + (b4 <<< 32) + (b5 <<< 40) + (b6 <<< 48) + (b7 <<< 56)

/--
Decode the Bitcoin CompactSize prefix at `offset`, returning
`(payloadStart, payloadLength)`. Out-of-range bytes decode as zero via
`readByte`, matching the total extractor convention above.
-/
def decodeCompactSizeAt (preimage : ByteArray) (offset : Nat) : Nat × Nat :=
  let tag := readByte preimage offset
  if tag < 0xfd then
    (offset + 1, tag)
  else if tag = 0xfd then
    (offset + 3, decodeLE16Nat preimage (offset + 1))
  else if tag = 0xfe then
    (offset + 5, decodeLE32Nat preimage (offset + 1))
  else
    (offset + 9, decodeLE64Nat preimage (offset + 1))

def extractVersion      (preimage : ByteArray) : Int       := decodeLE32 preimage 0
def extractHashPrevouts (preimage : ByteArray) : ByteArray := preimage.extract 4 36
def extractHashSequence (preimage : ByteArray) : ByteArray := preimage.extract 36 68
def extractOutpoint     (preimage : ByteArray) : ByteArray := preimage.extract 68 104
def extractInputIndex   (_preimage : ByteArray) : Int      := 0
def extractScriptCode   (preimage : ByteArray) : ByteArray :=
  let (start, len) := decodeCompactSizeAt preimage 104
  preimage.extract start (start + len)
def extractAmount       (preimage : ByteArray) : Int       := decodeLE64 preimage (preimage.size - 52)
def extractSequence     (preimage : ByteArray) : Int       := decodeLE32 preimage (preimage.size - 44)
def extractOutputHash   (preimage : ByteArray) : ByteArray := preimage.extract (preimage.size - 40) (preimage.size - 8)
def extractLocktime     (preimage : ByteArray) : Int       := decodeLE32 preimage (preimage.size - 8)
def extractSigHashType  (preimage : ByteArray) : Int       := decodeLE32 preimage (preimage.size - 4)

-- Signature verifiers are supplied by the execution environment and indexed by
-- a transaction-context key `txCtx` (so distinct transactions `txA ≠ txB` can be
-- authenticated simultaneously without conflicting on a single global predicate).
-- The `checkMultiSigStack` field preserves the Stack VM's legacy single-byte
-- fallback adapter for `OP_CHECKMULTISIG`.
structure AuthBackend where
  checkSigTx : ByteArray → ByteArray → ByteArray → Bool
  checkMultiSigTx : ByteArray → List ByteArray → List ByteArray → Bool
  checkMultiSigStack : ByteArray → Bool

private def missingAuthBackend (name : String) : Bool :=
  panic! s!"external {name} auth backend required for Lean execution"

private def executableAuthBackend : AuthBackend where
  checkSigTx := fun _ _ _ => missingAuthBackend "checkSig"
  checkMultiSigTx := fun _ _ _ => missingAuthBackend "checkMultiSig"
  checkMultiSigStack := fun _ => missingAuthBackend "checkMultiSigStack"

@[implemented_by executableAuthBackend]
axiom authBackend : AuthBackend

def checkSigTx (txCtx sig pubkey : ByteArray) : Bool :=
  authBackend.checkSigTx txCtx sig pubkey

def checkMultiSigTx (txCtx : ByteArray) (sigs pubkeys : List ByteArray) : Bool :=
  authBackend.checkMultiSigTx txCtx sigs pubkeys

def checkSig (sig pubkey : ByteArray) : Bool :=
  checkSigTx ByteArray.empty sig pubkey

def checkMultiSig (sigs pubkeys : List ByteArray) : Bool :=
  checkMultiSigTx ByteArray.empty sigs pubkeys

def checkMultiSigStack (payload : ByteArray) : Bool :=
  authBackend.checkMultiSigStack payload
-- Preimage validation is supplied by the execution environment and indexed by
-- the same transaction-context key `txCtx` as `AuthBackend`.
structure PreimageBackend where
  checkPreimageTx : ByteArray → ByteArray → Bool

private def missingPreimageBackend (name : String) : Bool :=
  panic! s!"external {name} preimage backend required for Lean execution"

private def executablePreimageBackend : PreimageBackend where
  checkPreimageTx := fun _ _ => missingPreimageBackend "checkPreimage"

@[implemented_by executablePreimageBackend]
axiom preimageBackend : PreimageBackend

def checkPreimageTx (txCtx preimage : ByteArray) : Bool :=
  preimageBackend.checkPreimageTx txCtx preimage

def checkPreimage (preimage : ByteArray) : Bool :=
  checkPreimageTx ByteArray.empty preimage

-- Output construction.
--
-- These are not crypto primitives but compound, deterministic byte-layout
-- helpers used by the stateful-continuation lowering. The TypeScript
-- reference is `packages/runar-compiler/src/passes/05-stack-lower.ts`:
-- `lowerBuildChangeOutput` (≈ line 2426) and `lowerComputeStateOutput`
-- (≈ line 2336). Earlier tiers axiomatized both; Tier B11 (2026-05-16)
-- converts them to concrete `def`s over the same byte layout the stack
-- lowering emits at runtime.

/--
Local VarInt (Bitcoin CompactSize) encoder, scoped to the output-builders.

* `n < 0xfd`              → 1 byte: `n`
* `n ≤ 0xffff`            → 3 bytes: `0xfd` ++ LE(n, 2)
* `n ≤ 0xffffffff`        → 5 bytes: `0xfe` ++ LE(n, 4)
* otherwise               → 9 bytes: `0xff` ++ LE(n, 8)

Mirrors `Stack.encodeVarInt` in `Stack/TxContext.lean`; duplicated here to
avoid an import cycle (the Stack module imports this `Eval` module).
-/
def encodeVarIntLocal (n : Nat) : ByteArray :=
  if n < 0xfd then
    ByteArray.mk #[n.toUInt8]
  else if n ≤ 0xffff then
    ByteArray.mk #[
      0xfd,
      (n &&& 0xff).toUInt8,
      ((n >>> 8) &&& 0xff).toUInt8
    ]
  else if n ≤ 0xffffffff then
    ByteArray.mk #[
      0xfe,
      (n &&& 0xff).toUInt8,
      ((n >>> 8) &&& 0xff).toUInt8,
      ((n >>> 16) &&& 0xff).toUInt8,
      ((n >>> 24) &&& 0xff).toUInt8
    ]
  else
    ByteArray.mk #[
      0xff,
      (n &&& 0xff).toUInt8,
      ((n >>> 8) &&& 0xff).toUInt8,
      ((n >>> 16) &&& 0xff).toUInt8,
      ((n >>> 24) &&& 0xff).toUInt8,
      ((n >>> 32) &&& 0xff).toUInt8,
      ((n >>> 40) &&& 0xff).toUInt8,
      ((n >>> 48) &&& 0xff).toUInt8,
      ((n >>> 56) &&& 0xff).toUInt8
    ]

/--
Encode a script-number into exactly `width` bytes (matches `OP_NUM2BIN`).

Returns `ByteArray.empty` on overflow — this matches the spec convention
elsewhere in `Eval` (out-of-range bytes treated as 0 / empty). The stack
lowering of `buildChangeOutput` / `computeStateOutput` pushes `width = 8`
right before `OP_NUM2BIN`, so the satoshi amounts are always 8 bytes for
in-range values and the BIP-143 layout is preserved.
-/
def numToBinFixed (n : Int) (width : Nat) : ByteArray :=
  (RunarVerification.Stack.num2binEncode? n width).getD ByteArray.empty

/--
`buildChangeOutput pkh amount` — P2PKH change output bytes.

Mirrors `lowerBuildChangeOutput` in `05-stack-lower.ts`. The on-chain
layout is:

```
  amount(8LE script-number)  ++  0x19 76 a9 14  ++  pkh(20)  ++  0x88 ac
```

Total: `8 + 1 + 3 + 20 + 2 = 34` bytes when `pkh.size = 20`. The leading
`0x19` is the varint length of the P2PKH locking script (25 bytes).
This `def` does not enforce `pkh.size = 20`; it concatenates whatever
`pkh` bytes the caller supplies, exactly matching what `OP_CAT` does at
runtime.
-/
def buildChangeOutput (pkh : ByteArray) (amount : Int) : ByteArray :=
  numToBinFixed amount 8
    ++ ByteArray.mk #[0x19, 0x76, 0xa9, 0x14]
    ++ pkh
    ++ ByteArray.mk #[0x88, 0xac]

/--
`computeStateOutput preimage stateBytes newAmount` — single-output
stateful-continuation locking-script bytes (without the trailing
`OP_HASH256`).

Mirrors `lowerComputeStateOutput` in `05-stack-lower.ts`. The on-chain
layout is:

```
  amount(8LE script-number)
    ++ VarInt(codePart.size + 1 + stateBytes.size)
    ++ codePart
    ++ 0x6a             -- OP_RETURN
    ++ stateBytes
```

Where `amount` is the second-output continuation amount (i.e.
`newAmount`, **not** the spent input's `extractAmount preimage`), and
`codePart` is the post-`OP_CODESEPARATOR` script suffix — supplied
implicitly by the SDK at runtime via the `_codePart` stack-implicit
parameter the stack lowering picks from the alt-stack.

The ANF interpreter does not currently carry `codePart`: the
`get_state_script` ANF intrinsic returns the empty byte payload (see
`evalValue` for `.getStateScript`). Consequently, when the executable
interpreter evaluates a `computeStateOutput` call, the bytes returned
are precisely the stripped layout

```
  amount(8LE)  ++  VarInt(1 + stateBytes.size)  ++  0x6a  ++  stateBytes
```

— i.e. the spec evaluated at `codePart := ByteArray.empty`. This is the
honest semantics for the Lean ANF level; carrying `codePart` is a
deferred Stack-VM follow-up tied to the artifact's compiled `codePart`
field.

The first argument (`preimage`) is unused in the bytes the function
returns: the stack lowering only consults `preimage` for the legacy
"extract amount from preimage" path; the modern path (and the one this
spec captures) uses the explicit `newAmount` argument instead. The
parameter is retained on the signature so the call-site arity in
`callBuiltin?` matches the ANF emit order in `04-anf-lower.ts:238`.
-/
def computeStateOutput
    (_preimage : ByteArray) (stateBytes : ByteArray) (newAmount : Int) : ByteArray :=
  let payload :=
    ByteArray.empty           -- codePart placeholder; see docstring
      ++ ByteArray.mk #[0x6a] -- OP_RETURN
      ++ stateBytes
  numToBinFixed newAmount 8
    ++ encodeVarIntLocal payload.size
    ++ payload

end Crypto

/-! ## Built-in dispatch (concrete cases only)

A small table of pure built-ins handled directly in Lean. Anything not
in this table falls through to the `Crypto` axioms via
`callBuiltin?`, returning `none` for unsupported / framework-internal
calls (which a future iteration of `Eval` will flesh out).
-/

private def evalCat? : List Value → Option Value
  | [a, b] =>
      match a.asBytes?, b.asBytes? with
      | some ba, some bb => some (.vBytes (ba ++ bb))
      | _, _ => none
  | _ => none

private def evalLen? : List Value → Option Value
  | [v] => v.asBytes?.map (fun b => .vBigint b.size)
  | _ => none

private def nonNegativeNatArg (func argName : String) (i : Int) : EvalResult Nat :=
  if i < 0 then
    .error (.typeError s!"{func} expects non-negative {argName}")
  else
    return i.toNat

private def evalNum2bin? (func : String) : List Value → EvalResult (Option Value)
  | [.vBigint n, .vBigint target] => do
      let size ← nonNegativeNatArg func "byte length" target
      match RunarVerification.Stack.num2binEncode? n size with
      | some out => return some (.vBytes out)
      | none => .error (.typeError s!"{func} value does not fit byte length")
  | _ => return none

private def evalBin2num? : List Value → EvalResult (Option Value)
  | [v] =>
      match v.asBytes? with
      | some bytes => return some (.vBigint (RunarVerification.Stack.decodeMinimalLE bytes))
      | none => return none
  | _ => return none

private def sliceBytes (bs : ByteArray) (start len : Nat) : ByteArray :=
  bs.extract start (start + len)

private def evalSubstr? : List Value → EvalResult (Option Value)
  | [v, .vBigint start, .vBigint len] => do
      match v.asBytes? with
      | some bs =>
          let start' ← nonNegativeNatArg "substr" "start" start
          let len' ← nonNegativeNatArg "substr" "length" len
          if start' + len' > bs.size then
            .error (.typeError "substr out of bounds")
          else
            return some (.vBytes (sliceBytes bs start' len'))
      | none => return none
  | _ => return none

/-- F-0166: unsigned single-byte ByteString indexing (`data[i]` → `0..255`).
Mirrors `05-stack-lower.ts#lowerArrayAccess` (`OP_SPLIT OP_NIP <1> OP_SPLIT
OP_DROP <00> OP_CAT OP_BIN2NUM`) and the TS/Go/Rust/Python interpreters. -/
private def evalArrayAccess? : List Value → EvalResult (Option Value)
  | [v, .vBigint idx] => do
      match v.asBytes? with
      | some bs =>
          let idx' ← nonNegativeNatArg "__array_access" "index" idx
          if hLt : idx' < bs.size then
            return some (.vBigint (Int.ofNat (bs.data[idx']'hLt).toNat))
          else
            .error (.typeError "__array_access index out of bounds")
      | none => return none
  | _ => return none

private def evalLeft? : List Value → EvalResult (Option Value)
  | [v, .vBigint len] => do
      match v.asBytes? with
      | some bs =>
          let len' ← nonNegativeNatArg "left" "length" len
          return some (.vBytes (sliceBytes bs 0 len'))
      | none => return none
  | _ => return none

private def evalRight? : List Value → EvalResult (Option Value)
  | [v, .vBigint len] => do
      match v.asBytes? with
      | some bs =>
          let len' ← nonNegativeNatArg "right" "length" len
          let start := bs.size - len'
          return some (.vBytes (bs.extract start bs.size))
      | none => return none
  | _ => return none

private def evalSplit? : List Value → EvalResult (Option Value)
  | [v, .vBigint index] => do
      match v.asBytes? with
      | some bs =>
          let index' ← nonNegativeNatArg "split" "index" index
          if index' > bs.size then
            .error (.typeError "split index past end")
          else
            -- The compiler names the right/top OP_SPLIT result as the
            -- builtin call value; the left part remains unnamed on the stack.
            return some (.vBytes (bs.extract index' bs.size))
      | none => return none
  | _ => return none

private def evalReverseBytes? : List Value → EvalResult (Option Value)
  | [v] =>
      match v.asBytes? with
      | some bs =>
          -- D12 BM-F3: the lowering ends in `OP_0 OP_EQUALVERIFY` after its
          -- 520 unrolled iterations, so the script ABORTS past 520 bytes.
          if bs.size > 520 then
            .error (.typeError "reverseBytes input exceeds the 520-byte limit")
          else
            return some (.vBytes (ByteArray.mk (bs.toList.reverse.toArray)))
      | none => return none
  | _ => return none

private def evalToByteString? : List Value → EvalResult (Option Value)
  | [v] =>
      match v.asBytes? with
      | some bs => return some (.vBytes bs)
      | none => return none
  | _ => return none

private def evalPack? : List Value → EvalResult (Option Value)
  | [.vBigint i] => return some (.vBytes (RunarVerification.Stack.encodeMinimalLE i))
  | _ => return none

/-! ### Bounded pure-math helpers

Concrete `def`s for the math builtins listed in the A4 corpus (Tier B11
follow-up). Each helper mirrors the TypeScript reference in
`packages/runar-lang/src/runtime/builtins.ts` and is wired into
`callBuiltin?` below. No new axioms — looping helpers (`pow`, `sqrtInt`,
`gcdInt`, `log2Int`) terminate via either structural `Nat` recursion or
`Nat.log2`-bounded fuel.
-/

/-- Non-negative-integer exponentiation. Structurally recursive on the
exponent. The TS reference (`builtins.ts#pow`) throws on negative
exponents; the dispatch arm rejects them with `.typeError`. -/
private def powNat (base : Int) : Nat → Int
  | 0     => 1
  | n + 1 => base * powNat base n

/-- Newton-step iteration for `Nat.sqrt`. `fuel` is structurally
decreasing; in practice `Nat.log2 n + 2` iterations suffice but we
allocate a generous `+ 32` margin in the wrapper. -/
private def sqrtNewton : Nat → Nat → Nat → Nat
  | 0,        _, x => x
  | fuel + 1, n, x =>
      if x = 0 then 0
      else
        let y := (x + n / x) / 2
        if y < x then sqrtNewton fuel n y else x

/-- Integer square root. Matches the TS reference's seeded Newton's
method (`builtins.ts#sqrt`): start from `x = n`, iterate while the next
candidate decreases. Returns `0` on `n = 0`. The dispatch arm in
`callBuiltin?` rejects negative inputs with `.typeError`. -/
private def sqrtNat (n : Nat) : Nat :=
  if n = 0 then 0 else sqrtNewton (Nat.log2 n + 32) n n

/-- `gcd` on `Int` via `Nat.gcd` on the absolute values. The TS
reference (`builtins.ts#gcd`) takes `|a|` and `|b|` before iterating. -/
private def gcdInt (a b : Int) : Int :=
  Int.ofNat (Nat.gcd a.natAbs b.natAbs)

/-- Floor-`log2` on a positive integer, lifted to `Int`. Matches the TS
reference (`builtins.ts#log2`) which right-shifts until the value
becomes `≤ 1`. The dispatch arm rejects non-positive inputs with
`.typeError`. -/
private def log2Int (i : Int) : Int :=
  Int.ofNat (Nat.log2 i.toNat)

/-- Unconditional byte-stuffed serialization of a `List ByteArray` inside
`Value.vOpaque` (used to pass `array_literal` byte lists to `checkMultiSig`
without altering `Value` or `State`). `0x00` is the element terminator;
`0x01 0x00` / `0x01 0x01` escape literal `0x00` / `0x01`. -/
def escapeArrayElemBytes : List UInt8 → List UInt8
  | [] => []
  | b :: rest =>
      if b == 0x00 then 0x01 :: 0x00 :: escapeArrayElemBytes rest
      else if b == 0x01 then 0x01 :: 0x01 :: escapeArrayElemBytes rest
      else b :: escapeArrayElemBytes rest

def encodeByteListL : List ByteArray → List UInt8
  | [] => []
  | bs :: rest => escapeArrayElemBytes bs.toList ++ 0x00 :: encodeByteListL rest

def encodeByteList (xs : List ByteArray) : ByteArray :=
  ByteArray.mk (encodeByteListL xs).toArray

def unescapeArrayElemBytes : List UInt8 → Option (List UInt8 × List UInt8)
  | [] => none
  | b :: rest =>
      if b == 0x00 then some ([], rest)
      else if b == 0x01 then
        match rest with
        | c :: rest' =>
            if c == 0x00 || c == 0x01 then
              match unescapeArrayElemBytes rest' with
              | some (chunk, tail) => some (c :: chunk, tail)
              | none => none
            else none
        | [] => none
      else
        match unescapeArrayElemBytes rest with
        | some (chunk, tail) => some (b :: chunk, tail)
        | none => none

def decodeByteListAux : Nat → List UInt8 → Option (List ByteArray)
  | _, [] => some []
  | 0, _ => none
  | fuel + 1, bytes =>
      match unescapeArrayElemBytes bytes with
      | none => none
      | some (chunk, rest) =>
          match decodeByteListAux fuel rest with
          | none => none
          | some chunks => some (ByteArray.mk chunk.toArray :: chunks)

def decodeByteList? (b : ByteArray) : Option (List ByteArray) :=
  decodeByteListAux b.toList.length b.toList

private def allBytesOfValues : List Value → Option (List ByteArray)
  | [] => some []
  | v :: rest =>
      match v.asBytes?, allBytesOfValues rest with
      | some b, some bs => some (b :: bs)
      | _, _ => none

/--
Best-effort dispatch for the documented "concrete" built-ins. Returns
`none` for any built-in that is intentionally axiomatized at this stage;
the caller treats `none` as `EvalError.unsupported` for now.
-/
def callBuiltin? (func : String) (args : List Value) (txCtx : ByteArray := ByteArray.empty) :
    EvalResult (Option Value) :=
  match func with
  | "cat"  => return evalCat? args
  | "len"  => return evalLen? args
  | "substr" => evalSubstr? args
  | "__array_access" => evalArrayAccess? args
  | "num2bin" => evalNum2bin? "num2bin" args
  | "bin2num" => evalBin2num? args
  | "int2str" => evalNum2bin? "int2str" args
  | "unpack" => evalBin2num? args
  | "pack" => evalPack? args
  | "split" => evalSplit? args
  | "reverseBytes" => evalReverseBytes? args
  | "left" => evalLeft? args
  | "right" => evalRight? args
  | "toByteString" => evalToByteString? args
  | "abs" =>
      match args with
      | [.vBigint i] => return some (.vBigint i.natAbs)
      | _ => return none
  | "min" =>
      match args with
      | [.vBigint a, .vBigint b] => return some (.vBigint (min a b))
      | _ => return none
  | "max" =>
      match args with
      | [.vBigint a, .vBigint b] => return some (.vBigint (max a b))
      | _ => return none
  | "within" =>
      match args with
      | [.vBigint x, .vBigint lo, .vBigint hi] =>
          return some (.vBool (decide (lo ≤ x ∧ x < hi)))
      | _ => return none
  | "safediv" =>
      match args with
      | [.vBigint a, .vBigint b] =>
          if b == 0 then .error .divByZero else return some (.vBigint (Int.tdiv a b))
      | _ => return none
  | "safemod" =>
      match args with
      | [.vBigint a, .vBigint b] =>
          if b == 0 then .error .divByZero else return some (.vBigint (Int.tmod a b))
      | _ => return none
  | "divmod" =>
      -- TS reference: `divmod(a, b)` returns the quotient `Int.tdiv a b` (the
      -- compiler synthesises an OP_DIV after OP_2DUP / OP_MOD / OP_DROP
      -- — only the quotient is named). Zero divisor is rejected.
      match args with
      | [.vBigint a, .vBigint b] =>
          if b == 0 then .error .divByZero else return some (.vBigint (Int.tdiv a b))
      | _ => return none
  | "clamp" =>
      match args with
      | [.vBigint x, .vBigint lo, .vBigint hi] =>
          return some (.vBigint (min (max x lo) hi))
      | _ => return none
  | "sign" =>
      match args with
      | [.vBigint i] =>
          let s : Int := if i = 0 then 0 else if i > 0 then 1 else -1
          return some (.vBigint s)
      | _ => return none
  | "mulDiv" =>
      match args with
      | [.vBigint a, .vBigint b, .vBigint c] =>
          if c == 0 then .error .divByZero
          else return some (.vBigint (Int.tdiv (a * b) c))
      | _ => return none
  | "percentOf" =>
      match args with
      | [.vBigint amount, .vBigint bps] =>
          return some (.vBigint (Int.tdiv (amount * bps) 10000))
      | _ => return none
  | "pow" =>
      match args with
      | [.vBigint base, .vBigint exp] =>
          if exp < 0 || exp > 32 then
            .error (.typeError "pow: exponent out of domain [0, 32]")
          else
            return some (.vBigint (powNat base exp.toNat))
      | _ => return none
  | "sqrt" =>
      match args with
      | [.vBigint n] =>
          -- Exact R-169 domain bound: `0 ≤ n < 2^495` (minimal Script-number encoding < 63 bytes).
          let sqrtDomainLimit : Int :=
            0x8000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
          if n < 0 || n ≥ sqrtDomainLimit then
            .error (.typeError "sqrt: input out of domain")
          else
            return some (.vBigint (Int.ofNat (sqrtNat n.toNat)))
      | _ => return none
  | "gcd" =>
      match args with
      | [.vBigint a, .vBigint b] => return some (.vBigint (gcdInt a b))
      | _ => return none
  | "log2" =>
      match args with
      | [.vBigint n] =>
          if n ≤ 0 then
            .error (.typeError "log2 expects positive input")
          else
            return some (.vBigint (log2Int n))
      | _ => return none
  | "super" =>
      -- super(...) is a constructor-delegation marker with no
      -- runtime effect in eval; we return the @this marker.
      -- See `packages/runar-lang/src/index.ts` (SmartContract /
      -- StatefulSmartContract constructors) — `super(...)` in the
      -- source is a positional property-assignment delegation that
      -- the parser already lowers into PropertyNode initializers,
      -- so the residual ANF call has no remaining runtime effect.
      return some .vThis
  | "extractOutputHash" =>
      -- Compound BIP-143 projection: bytes [size-40, size-8) of the
      -- preimage (= the `hashOutputs` field). Already a concrete `def`
      -- in `Crypto.extractOutputHash` (line ~425); we expose it through
      -- the builtin dispatch so ANF `call extractOutputHash(preimage)`
      -- nodes resolve at evaluator time instead of falling through to
      -- `.unsupported`.
      match args with
      | [v] =>
          match v.asBytes? with
          | some bytes => return some (.vBytes (Crypto.extractOutputHash bytes))
          | none => return none
      | _ => return none
  | "buildChangeOutput" =>
      -- Compound P2PKH-change-output builder. Concrete spec lives in
      -- `Crypto.buildChangeOutput`.
      match args with
      | [pkhV, amountV] =>
          match pkhV.asBytes?, amountV.asInt? with
          | some pkh, some amount =>
              return some (.vBytes (Crypto.buildChangeOutput pkh amount))
          | _, _ => return none
      | _ => return none
  | "computeStateOutput" =>
      -- Compound stateful-continuation output builder. Concrete spec
      -- lives in `Crypto.computeStateOutput`.
      match args with
      | [preV, stateV, amountV] =>
          match preV.asBytes?, stateV.asBytes?, amountV.asInt? with
          | some pre, some state, some amount =>
              return some (.vBytes (Crypto.computeStateOutput pre state amount))
          | _, _, _ => return none
      | _ => return none
  | "bool" =>
      match args with
      | [.vBigint i] => return some (.vBool (decide (i ≠ 0)))
      | [.vBool b]   => return some (.vBool b)
      | _ => return none
  | "sha256" =>
      -- Single-arg hash, routed through the SHARED `Crypto.hashBackend`.
      -- Lowers to the single allowlisted opcode `OP_SHA256` (Stack-side
      -- transport `Stack.HashOps.runOps_sha256Ops_eq`, M4 allowlist
      -- `Script.Parse.isAllowedOpcodeName "OP_SHA256" = true`). Wiring this
      -- arm makes ANF `sha256` SUCCEED on a bytes argument, so both the ANF
      -- interpreter and the deployed Script bytes hit the same backend — the
      -- M2 agreement leg that peels a single-`sha256`-call fragment off the
      -- residual `crypto_call` fallback. Uses the pre-existing TCB axiom
      -- `Crypto.hashBackend`; introduces NO new axiom.
      match args with
      | [v] =>
          match v.asBytes? with
          | some b => return some (.vBytes (Crypto.sha256 b))
          | none => return none
      | _ => return none
  | "hash160" =>
      -- Single-arg hash → single allowlisted opcode `OP_HASH160`
      -- (`Stack.HashOps.runOps_hash160Ops_eq`; allowlisted in
      -- `isAllowedOpcodeName`). `Crypto.hash160 = ripemd160 ∘ sha256`, both
      -- legs of the shared backend. No new axiom.
      match args with
      | [v] =>
          match v.asBytes? with
          | some b => return some (.vBytes (Crypto.hash160 b))
          | none => return none
      | _ => return none
  | "ripemd160" =>
      -- Single-arg hash routed through the shared `Crypto.hashBackend`
      -- (`Crypto.ripemd160`). Stack transport exists
      -- (`Stack.HashOps.runOps_ripemd160Ops_eq`), but `OP_RIPEMD160` is NOT in
      -- `Script.Parse.isAllowedOpcodeName`, so this arm is NOT (yet) part of a
      -- round-trippable M4 fragment — it is included only for ANF-side model
      -- completeness (both sides compute the same backend digest). No new axiom.
      match args with
      | [v] =>
          match v.asBytes? with
          | some b => return some (.vBytes (Crypto.ripemd160 b))
          | none => return none
      | _ => return none
  | "hash256" =>
      -- Single-arg hash routed through the shared backend
      -- (`Crypto.hash256 = sha256 ∘ sha256`). Stack transport exists
      -- (`Stack.HashOps.runOps_hash256Ops_eq`), but `OP_HASH256` is NOT in the
      -- M4 allowlist, so — like `ripemd160` — this arm is ANF-side model
      -- completeness only, not a round-trippable fragment. No new axiom.
      match args with
      | [v] =>
          match v.asBytes? with
          | some b => return some (.vBytes (Crypto.hash256 b))
          | none => return none
      | _ => return none
  | "checkSig" =>
      -- Two-arg ECDSA signature check routed through the shared tx-indexed
      -- `Crypto.authBackend` (matching `Stack.Eval.runOpcode "OP_CHECKSIG"`).
      -- Introduces zero new axioms.
      match args with
      | [sigV, pkV] =>
          match sigV.asBytes?, pkV.asBytes? with
          | some sigB, some pkB => return some (.vBool (Crypto.checkSigTx txCtx sigB pkB))
          | _, _ => return none
      | _ => return none
  | "checkMultiSig" =>
      -- Multi-signature check routed through the shared tx-indexed `Crypto.authBackend`
      -- (matching `Stack.Eval.runCheckMultiSigFull`). Receives encoded byte
      -- lists produced by `.arrayLiteral`. Introduces zero new axioms.
      match args with
      | [.vOpaque sigsEnc, .vOpaque pksEnc] =>
          match decodeByteList? sigsEnc, decodeByteList? pksEnc with
          | some sigs, some pks =>
              if sigs.length > pks.length then
                .error (.typeError "checkMultiSig signature count exceeds pubkey count")
              else
                return some (.vBool (Crypto.checkMultiSigTx txCtx sigs pks))
          | _, _ => return none
      | _ => return none
  | "merkleRootSha256" =>
      -- Concrete Merkle-path root via `Crypto.merkleRootSha256` with R-120
      -- index and proof-length bounds matching `Stack.Merkle.merkleRootSha256Ops`.
      match args with
      | [leafV, proofV, idxV, depthV] =>
          match leafV.asBytes?, proofV.asBytes?, idxV.asInt?, depthV.asInt? with
          | some leaf, some proof, some idx, some depth =>
              if depth < 0 then
                .error (.typeError "merkleRootSha256 expects non-negative depth")
              else
                let d := depth.toNat
                if !(0 ≤ idx ∧ idx < Int.ofNat (2 ^ d)) then
                  .error .assertFailed
                else if proof.size ≠ 32 * d then
                  .error .assertFailed
                else
                  return some (.vBytes (Crypto.merkleRootSha256 leaf proof idx depth))
          | _, _, _, _ => return none
      | _ => return none
  | "merkleRootHash256" =>
      -- Concrete Merkle-path root via `Crypto.merkleRootHash256` with R-120
      -- index and proof-length bounds matching `Stack.Merkle.merkleRootHash256Ops`.
      match args with
      | [leafV, proofV, idxV, depthV] =>
          match leafV.asBytes?, proofV.asBytes?, idxV.asInt?, depthV.asInt? with
          | some leaf, some proof, some idx, some depth =>
              if depth < 0 then
                .error (.typeError "merkleRootHash256 expects non-negative depth")
              else
                let d := depth.toNat
                if !(0 ≤ idx ∧ idx < Int.ofNat (2 ^ d)) then
                  .error .assertFailed
                else if proof.size ≠ 32 * d then
                  .error .assertFailed
                else
                  return some (.vBytes (Crypto.merkleRootHash256 leaf proof idx depth))
          | _, _, _, _ => return none
      | _ => return none
  | "verifyRabinSig" =>
      -- Concrete Rabin signature verification (F-144 unsigned operands,
      -- BUG-010 0 ≤ padding < 65536 gate, F-368 sig < pubKey gate,
      -- BUG-011 numeric digest, F-047 digest mod pubKey) matching
      -- `Stack.Rabin.rabinBodyOps` on both success and error paths.
      match args with
      | [msgV, sigV, padV, pkV] =>
          match msgV.asBytes?, sigV.asBytes?, padV.asBytes?, pkV.asBytes? with
          | some msg, some sigB, some padB, some pkB =>
              let pkI  := RunarVerification.Stack.decodeMinimalLE (pkB ++ ByteArray.mk #[0x00])
              let padI := RunarVerification.Stack.decodeMinimalLE (padB ++ ByteArray.mk #[0x00])
              let sigI := RunarVerification.Stack.decodeMinimalLE (sigB ++ ByteArray.mk #[0x00])
              if !(0 ≤ padI ∧ padI < 65536) then
                .error .assertFailed
              else if !(sigI < pkI) then
                .error .assertFailed
              else if pkI == 0 then
                .error .divByZero
              else
                return some (.vBool (Crypto.verifyRabinSig msg sigB padB pkB))
          | _, _, _, _ => return none
      | _ => return none
  -- secp256k1 EC primitives (in-scope wave-71/72). Each arm routes through
  -- the concrete `Crypto.Secp256k1.*` backend defs already exposed at the top
  -- of this file (`ecAdd` … `ecPointY`, lines ~400-432). Wiring these makes
  -- ANF `call ec*(args)` SUCCEED instead of falling through to `.ok none` →
  -- `crypto_call`, exactly as the hash arms did in wave 68. Arities and return
  -- types match each op's spec def. Introduces NO new axiom — the backend defs
  -- are concrete `def`s. `ecMul` / `ecMulGen` are deliberately NOT wired: they
  -- are SCOPED OUT this wave (kept as named codegen-discharge axioms), so their
  -- ANF calls intentionally keep falling through to the `crypto_call` residual.
  -- Wave 4e-1: all 10 secp256k1 EC builtins wired with exact runtime guards
  -- matching `Stack.Ec.emitEc*` (zero axioms; proved operationally in
  -- `Stack/CompSim/EcProof.lean`).
  | "ecAdd" =>
      match args with
      | [pv, qv] =>
          match pv.asBytes?, qv.asBytes? with
          | some p, some q =>
              if RunarVerification.Crypto.Secp256k1.ecAddValid p q then
                return some (.vBytes (RunarVerification.Crypto.Secp256k1.ecAddDirect p q))
              else .error .assertFailed
          | _, _ => return none
      | _ => return none
  | "ecMul" =>
      match args with
      | [pv, .vBigint k] =>
          match pv.asBytes? with
          | some p =>
              if RunarVerification.Crypto.Secp256k1.ecMulValid p then
                return some (.vBytes (Crypto.ecMul p k))
              else .error .assertFailed
          | none => return none
      | _ => return none
  | "ecMulGen" =>
      match args with
      | [.vBigint k] => return some (.vBytes (Crypto.ecMulGen k))
      | _ => return none
  | "ecNegate" =>
      match args with
      | [v] =>
          match v.asBytes? with
          | some p =>
              if p.size = 64 ∧ RunarVerification.Crypto.Secp256k1.pointX p < RunarVerification.Crypto.Secp256k1.FIELD_P ∧
                 RunarVerification.Crypto.Secp256k1.pointY p < RunarVerification.Crypto.Secp256k1.FIELD_P then
                return some (.vBytes (RunarVerification.Crypto.Secp256k1.ecNegateRaw p))
              else .error .assertFailed
          | none => return none
      | _ => return none
  | "ecOnCurve" =>
      match args with
      | [v] =>
          match v.asBytes? with
          | some p => return some (.vBool (Crypto.ecOnCurve p))
          | none => return none
      | _ => return none
  | "ecModReduce" =>
      match args with
      | [.vBigint a, .vBigint m] =>
          if m ≠ 0 then return some (.vBigint (Crypto.ecModReduce a m))
          else .error .divByZero
      | _ => return none
  | "ecEncodeCompressed" =>
      match args with
      | [v] =>
          match v.asBytes? with
          | some p =>
              if p.size = 64 ∧
                 RunarVerification.Crypto.Secp256k1.pointX p < RunarVerification.Crypto.Secp256k1.FIELD_P ∧
                 RunarVerification.Crypto.Secp256k1.pointY p < RunarVerification.Crypto.Secp256k1.FIELD_P then
                return some (.vBytes (RunarVerification.Crypto.Secp256k1.ecEncodeCompressedRaw p))
              else .error .assertFailed
          | none => return none
      | _ => return none
  | "ecMakePoint" =>
      match args with
      | [.vBigint x, .vBigint y] =>
          if (0 ≤ x ∧ x < RunarVerification.Crypto.Secp256k1.FIELD_P) ∧
             (0 ≤ y ∧ y < RunarVerification.Crypto.Secp256k1.FIELD_P) then
            return some (.vBytes (RunarVerification.Crypto.Secp256k1.ecMakePointRaw x y))
          else .error .assertFailed
      | _ => return none
  | "ecPointX" =>
      match args with
      | [v] =>
          match v.asBytes? with
          | some p =>
              if p.size = 64 ∧
                 RunarVerification.Crypto.Secp256k1.pointX p < RunarVerification.Crypto.Secp256k1.FIELD_P ∧
                 RunarVerification.Crypto.Secp256k1.pointY p < RunarVerification.Crypto.Secp256k1.FIELD_P then
                return some (.vBigint (Crypto.ecPointX p))
              else .error .assertFailed
          | none => return none
      | _ => return none
  | "ecPointY" =>
      match args with
      | [v] =>
          match v.asBytes? with
          | some p =>
              if p.size = 64 ∧
                 RunarVerification.Crypto.Secp256k1.pointX p < RunarVerification.Crypto.Secp256k1.FIELD_P ∧
                 RunarVerification.Crypto.Secp256k1.pointY p < RunarVerification.Crypto.Secp256k1.FIELD_P then
                return some (.vBigint (Crypto.ecPointY p))
              else .error .assertFailed
          | none => return none
      | _ => return none
  | "p256Add" =>
      match args with
      | [av, bv] =>
          match av.asBytes?, bv.asBytes? with
          | some a, some b =>
              if RunarVerification.Crypto.NistEC.cAddValid RunarVerification.Crypto.NistEC.p256Params a b then
                return some (.vBytes (Crypto.p256Add a b))
              else .error .assertFailed
          | _, _ => return none
      | _ => return none
  | "p256Mul" =>
      match args with
      | [pv, .vBigint k] =>
          match pv.asBytes? with
          | some p =>
              if RunarVerification.Crypto.NistEC.cMulValid RunarVerification.Crypto.NistEC.p256Params p then
                return some (.vBytes (Crypto.p256Mul p k))
              else .error .assertFailed
          | none => return none
      | _ => return none
  | "p256MulGen" =>
      match args with
      | [.vBigint k] => return some (.vBytes (Crypto.p256MulGen k))
      | _ => return none
  | "p256Negate" =>
      match args with
      | [pv] =>
          match pv.asBytes? with
          | some p =>
              if p.size = 64 ∧
                 RunarVerification.Crypto.NistEC.beToInt p 0 32 <
                   RunarVerification.Crypto.NistEC.p256Params.p ∧
                 RunarVerification.Crypto.NistEC.beToInt p 32 32 <
                   RunarVerification.Crypto.NistEC.p256Params.p then
                return some (.vBytes (Crypto.p256Negate p))
              else .error .assertFailed
          | none => return none
      | _ => return none
  | "p256OnCurve" =>
      match args with
      | [pv] =>
          match pv.asBytes? with
          | some p => return some (.vBool (Crypto.p256OnCurve p))
          | none => return none
      | _ => return none
  | "p256EncodeCompressed" =>
      match args with
      | [pv] =>
          match pv.asBytes? with
          | some p =>
              if p.size = 64 ∧
                 RunarVerification.Crypto.NistEC.beToInt p 0 32 <
                   RunarVerification.Crypto.NistEC.p256Params.p ∧
                 RunarVerification.Crypto.NistEC.beToInt p 32 32 <
                   RunarVerification.Crypto.NistEC.p256Params.p then
                return some (.vBytes (Crypto.p256EncodeCompressed p))
              else .error .assertFailed
          | none => return none
      | _ => return none
  | "verifyECDSA_P256" =>
      match args with
      | [mv, sv, pv] =>
          match mv.asBytes?, sv.asBytes?, pv.asBytes? with
          | some msg, some sig, some pk =>
              if (Crypto.sha256 msg).size ≥ 32 then
                return some (.vBool (Crypto.verifyECDSA_P256 sig pk msg))
              else .error .assertFailed
          | _, _, _ => return none
      | _ => return none
  | "p384Add" =>
      match args with
      | [av, bv] =>
          match av.asBytes?, bv.asBytes? with
          | some a, some b =>
              if RunarVerification.Crypto.NistEC.cAddValid RunarVerification.Crypto.NistEC.p384Params a b then
                return some (.vBytes (Crypto.p384Add a b))
              else .error .assertFailed
          | _, _ => return none
      | _ => return none
  | "p384Mul" =>
      match args with
      | [pv, .vBigint k] =>
          match pv.asBytes? with
          | some p =>
              if RunarVerification.Crypto.NistEC.cMulValid RunarVerification.Crypto.NistEC.p384Params p then
                return some (.vBytes (Crypto.p384Mul p k))
              else .error .assertFailed
          | none => return none
      | _ => return none
  | "p384MulGen" =>
      match args with
      | [.vBigint k] => return some (.vBytes (Crypto.p384MulGen k))
      | _ => return none
  | "p384Negate" =>
      match args with
      | [pv] =>
          match pv.asBytes? with
          | some p =>
              if p.size = 96 ∧
                 RunarVerification.Crypto.NistEC.beToInt p 0 48 <
                   RunarVerification.Crypto.NistEC.p384Params.p ∧
                 RunarVerification.Crypto.NistEC.beToInt p 48 48 <
                   RunarVerification.Crypto.NistEC.p384Params.p then
                return some (.vBytes (Crypto.p384Negate p))
              else .error .assertFailed
          | none => return none
      | _ => return none
  | "p384OnCurve" =>
      match args with
      | [pv] =>
          match pv.asBytes? with
          | some p => return some (.vBool (Crypto.p384OnCurve p))
          | none => return none
      | _ => return none
  | "p384EncodeCompressed" =>
      match args with
      | [pv] =>
          match pv.asBytes? with
          | some p =>
              if p.size = 96 ∧
                 RunarVerification.Crypto.NistEC.beToInt p 0 48 <
                   RunarVerification.Crypto.NistEC.p384Params.p ∧
                 RunarVerification.Crypto.NistEC.beToInt p 48 48 <
                   RunarVerification.Crypto.NistEC.p384Params.p then
                return some (.vBytes (Crypto.p384EncodeCompressed p))
              else .error .assertFailed
          | none => return none
      | _ => return none
  | "verifyECDSA_P384" =>
      match args with
      | [mv, sv, pv] =>
          match mv.asBytes?, sv.asBytes?, pv.asBytes? with
          | some msg, some sig, some pk =>
              if (Crypto.sha256 msg).size ≥ 32 then
                return some (.vBool (Crypto.verifyECDSA_P384 sig pk msg))
              else .error .assertFailed
          | _, _, _ => return none
      | _ => return none
  | "verifyWOTS" =>
      -- Legacy WOTS+ (w = 16, n = 32, len = 67), routed through the concrete
      -- `Crypto.verifyWOTS` over `Crypto.sha256`, with R-135 exact-length checks
      -- matching `Stack.Wots.wotsBodyOps` (`pk.size ≥ 32`, `sig.size = 2144`,
      -- `(sha256 msg).size ≥ 31`). Introduces zero axioms.
      match args with
      | [mv, sv, pv] =>
          match mv.asBytes?, sv.asBytes?, pv.asBytes? with
          | some m, some s, some p =>
              if p.size ≥ 32 ∧ s.size = 2144 ∧ (Crypto.sha256 m).size ≥ 31 then
                return some (.vBool (Crypto.verifyWOTS m s p))
              else .error .assertFailed
          | _, _, _ => return none
      | _ => return none
  | "verifySLHDSA_SHA2_128s" =>
      match args with
      | [mv, sv, pv] =>
          match mv.asBytes?, sv.asBytes?, pv.asBytes? with
          | some m, some s, some pk =>
              match Crypto.SlhDsa.slhDsaVerifyEval? Crypto.SlhDsa.params128s m s pk with
              | some b => return some (.vBool b)
              | none   => .error .assertFailed
          | _, _, _ => return none
      | _ => return none
  | "verifySLHDSA_SHA2_128f" =>
      match args with
      | [mv, sv, pv] =>
          match mv.asBytes?, sv.asBytes?, pv.asBytes? with
          | some m, some s, some pk =>
              match Crypto.SlhDsa.slhDsaVerifyEval? Crypto.SlhDsa.params128f m s pk with
              | some b => return some (.vBool b)
              | none   => .error .assertFailed
          | _, _, _ => return none
      | _ => return none
  | "verifySLHDSA_SHA2_192s" =>
      match args with
      | [mv, sv, pv] =>
          match mv.asBytes?, sv.asBytes?, pv.asBytes? with
          | some m, some s, some pk =>
              match Crypto.SlhDsa.slhDsaVerifyEval? Crypto.SlhDsa.params192s m s pk with
              | some b => return some (.vBool b)
              | none   => .error .assertFailed
          | _, _, _ => return none
      | _ => return none
  | "verifySLHDSA_SHA2_192f" =>
      match args with
      | [mv, sv, pv] =>
          match mv.asBytes?, sv.asBytes?, pv.asBytes? with
          | some m, some s, some pk =>
              match Crypto.SlhDsa.slhDsaVerifyEval? Crypto.SlhDsa.params192f m s pk with
              | some b => return some (.vBool b)
              | none   => .error .assertFailed
          | _, _, _ => return none
      | _ => return none
  | "verifySLHDSA_SHA2_256s" =>
      match args with
      | [mv, sv, pv] =>
          match mv.asBytes?, sv.asBytes?, pv.asBytes? with
          | some m, some s, some pk =>
              match Crypto.SlhDsa.slhDsaVerifyEval? Crypto.SlhDsa.params256s m s pk with
              | some b => return some (.vBool b)
              | none   => .error .assertFailed
          | _, _, _ => return none
      | _ => return none
  | "verifySLHDSA_SHA2_256f" =>
      match args with
      | [mv, sv, pv] =>
          match mv.asBytes?, sv.asBytes?, pv.asBytes? with
          | some m, some s, some pk =>
              match Crypto.SlhDsa.slhDsaVerifyEval? Crypto.SlhDsa.params256f m s pk with
              | some b => return some (.vBool b)
              | none   => .error .assertFailed
          | _, _, _ => return none
      | _ => return none
  | "sha256Compress" =>
      -- FIPS 180-4 single-block compression with F-114 operand length guards
      -- (`state.size = 32`, `block.size = 64`), matching `Stack.Lower.shaEmitCompress`.
      match args with
      | [sv, bv] =>
          match sv.asBytes?, bv.asBytes? with
          | some st, some blk =>
              if st.size = 32 ∧ blk.size = 64 then
                return some (.vBytes (Crypto.sha256Compress st blk))
              else .error .assertFailed
          | _, _ => return none
      | _ => return none
  | "sha256Finalize" =>
      -- FIPS 180-4 finalization with GK-BUG-013 (`0 ≤ msgBitLen < 2^64`),
      -- F-0389 (`msgBitLen = 512*k + 8*len(remaining)`, `k ≥ 0`),
      -- F-114 (`state.size = 32`), and 2-block padding (`remaining.size ≤ 119`)
      -- guards matching `Stack.Lower.shaEmitFinalize`.
      match args with
      | [sv, rv, .vBigint bits] =>
          match sv.asBytes?, rv.asBytes? with
          | some st, some rem =>
              if st.size = 32 ∧ rem.size ≤ 119 ∧ 0 ≤ bits ∧ bits < 2 ^ 64 ∧
                 Int.ofNat (8 * rem.size) ≤ bits ∧
                 (bits - Int.ofNat (8 * rem.size)) % 512 = 0 then
                return some (.vBytes (Crypto.sha256Finalize st rem bits))
              else .error .assertFailed
          | _, _ => return none
      | _ => return none
  | "blake3Compress" =>
      -- BLAKE3 single-block compression (BUG-101 LE, `blockLen = 64`) with
      -- F-114 operand length guards (`cv.size = 32`, `block.size = 64`),
      -- matching `Stack.Blake3.b3CompressOps`.
      match args with
      | [cvv, bv] =>
          match cvv.asBytes?, bv.asBytes? with
          | some cv, some blk =>
              if cv.size = 32 ∧ blk.size = 64 then
                return some (.vBytes (Crypto.blake3Compress cv blk))
              else .error .assertFailed
          | _, _ => return none
      | _ => return none
  | "blake3Hash" =>
      -- BLAKE3 single-block hash (BUG-101 LE, `blockLen = msg.size`) with
      -- single-block guard (`msg.size ≤ 64`), matching `Stack.Blake3.b3HashOps`.
      match args with
      | [mv] =>
          match mv.asBytes? with
          | some m =>
              if m.size ≤ 64 then
                return some (.vBytes (Crypto.blake3Hash m))
              else .error .assertFailed
          | none => return none
      | _ => return none
  | "verifyWOTSPlus" =>
      -- RFC 8391 WOTS+ (WOTSP-SHA2_256 + XMSS L-tree), routed through the
      -- concrete `WotsPlusSpec.verifyWOTSPlus` over the shared `Crypto.sha256`
      -- backend. Introduces zero new axioms.
      match args with
      | [mv, sv, pv] =>
          match mv.asBytes?, sv.asBytes?, pv.asBytes? with
          | some m, some s, some p => return some (.vBool (Crypto.verifyWOTSPlus m s p))
          | _, _, _ => return none
      | _ => return none
  | "bbFieldAdd" =>
      match args with
      | [.vBigint a, .vBigint b] =>
          if 0 ≤ a ∧ a < Crypto.bbFieldPrime ∧ 0 ≤ b ∧ b < Crypto.bbFieldPrime then
            return some (.vBigint (Crypto.bbFieldAdd a b))
          else .error .assertFailed
      | _ => return none
  | "bbFieldSub" =>
      match args with
      | [.vBigint a, .vBigint b] =>
          if 0 ≤ a ∧ a < Crypto.bbFieldPrime ∧ 0 ≤ b ∧ b < Crypto.bbFieldPrime then
            return some (.vBigint (Crypto.bbFieldSub a b))
          else .error .assertFailed
      | _ => return none
  | "bbFieldMul" =>
      match args with
      | [.vBigint a, .vBigint b] =>
          if 0 ≤ a ∧ a < Crypto.bbFieldPrime ∧ 0 ≤ b ∧ b < Crypto.bbFieldPrime then
            return some (.vBigint (Crypto.bbFieldMul a b))
          else .error .assertFailed
      | _ => return none
  | "bbFieldInv" =>
      match args with
      | [.vBigint a] =>
          if 0 ≤ a ∧ a < Crypto.bbFieldPrime then
            return some (.vBigint (Crypto.bbFieldInvFast a))
          else .error .assertFailed
      | _ => return none
  | "bbExt4Mul0" =>
      match args with
      | [.vBigint a0, .vBigint a1, .vBigint a2, .vBigint a3,
         .vBigint b0, .vBigint b1, .vBigint b2, .vBigint b3] =>
          if 0 ≤ a0 ∧ a0 < Crypto.bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < Crypto.bbFieldPrime ∧
             0 ≤ a2 ∧ a2 < Crypto.bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < Crypto.bbFieldPrime ∧
             0 ≤ b0 ∧ b0 < Crypto.bbFieldPrime ∧ 0 ≤ b1 ∧ b1 < Crypto.bbFieldPrime ∧
             0 ≤ b2 ∧ b2 < Crypto.bbFieldPrime ∧ 0 ≤ b3 ∧ b3 < Crypto.bbFieldPrime then
            return some (.vBigint (Crypto.bbExt4Mul0 a0 a1 a2 a3 b0 b1 b2 b3))
          else .error .assertFailed
      | _ => return none
  | "bbExt4Mul1" =>
      match args with
      | [.vBigint a0, .vBigint a1, .vBigint a2, .vBigint a3,
         .vBigint b0, .vBigint b1, .vBigint b2, .vBigint b3] =>
          if 0 ≤ a0 ∧ a0 < Crypto.bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < Crypto.bbFieldPrime ∧
             0 ≤ a2 ∧ a2 < Crypto.bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < Crypto.bbFieldPrime ∧
             0 ≤ b0 ∧ b0 < Crypto.bbFieldPrime ∧ 0 ≤ b1 ∧ b1 < Crypto.bbFieldPrime ∧
             0 ≤ b2 ∧ b2 < Crypto.bbFieldPrime ∧ 0 ≤ b3 ∧ b3 < Crypto.bbFieldPrime then
            return some (.vBigint (Crypto.bbExt4Mul1 a0 a1 a2 a3 b0 b1 b2 b3))
          else .error .assertFailed
      | _ => return none
  | "bbExt4Mul2" =>
      match args with
      | [.vBigint a0, .vBigint a1, .vBigint a2, .vBigint a3,
         .vBigint b0, .vBigint b1, .vBigint b2, .vBigint b3] =>
          if 0 ≤ a0 ∧ a0 < Crypto.bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < Crypto.bbFieldPrime ∧
             0 ≤ a2 ∧ a2 < Crypto.bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < Crypto.bbFieldPrime ∧
             0 ≤ b0 ∧ b0 < Crypto.bbFieldPrime ∧ 0 ≤ b1 ∧ b1 < Crypto.bbFieldPrime ∧
             0 ≤ b2 ∧ b2 < Crypto.bbFieldPrime ∧ 0 ≤ b3 ∧ b3 < Crypto.bbFieldPrime then
            return some (.vBigint (Crypto.bbExt4Mul2 a0 a1 a2 a3 b0 b1 b2 b3))
          else .error .assertFailed
      | _ => return none
  | "bbExt4Mul3" =>
      match args with
      | [.vBigint a0, .vBigint a1, .vBigint a2, .vBigint a3,
         .vBigint b0, .vBigint b1, .vBigint b2, .vBigint b3] =>
          if 0 ≤ a0 ∧ a0 < Crypto.bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < Crypto.bbFieldPrime ∧
             0 ≤ a2 ∧ a2 < Crypto.bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < Crypto.bbFieldPrime ∧
             0 ≤ b0 ∧ b0 < Crypto.bbFieldPrime ∧ 0 ≤ b1 ∧ b1 < Crypto.bbFieldPrime ∧
             0 ≤ b2 ∧ b2 < Crypto.bbFieldPrime ∧ 0 ≤ b3 ∧ b3 < Crypto.bbFieldPrime then
            return some (.vBigint (Crypto.bbExt4Mul3 a0 a1 a2 a3 b0 b1 b2 b3))
          else .error .assertFailed
      | _ => return none
  | "bbExt4Inv0" =>
      match args with
      | [.vBigint a0, .vBigint a1, .vBigint a2, .vBigint a3] =>
          if 0 ≤ a0 ∧ a0 < Crypto.bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < Crypto.bbFieldPrime ∧
             0 ≤ a2 ∧ a2 < Crypto.bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < Crypto.bbFieldPrime then
            return some (.vBigint (Crypto.bbExt4Inv0 a0 a1 a2 a3))
          else .error .assertFailed
      | _ => return none
  | "bbExt4Inv1" =>
      match args with
      | [.vBigint a0, .vBigint a1, .vBigint a2, .vBigint a3] =>
          if 0 ≤ a0 ∧ a0 < Crypto.bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < Crypto.bbFieldPrime ∧
             0 ≤ a2 ∧ a2 < Crypto.bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < Crypto.bbFieldPrime then
            return some (.vBigint (Crypto.bbExt4Inv1 a0 a1 a2 a3))
          else .error .assertFailed
      | _ => return none
  | "bbExt4Inv2" =>
      match args with
      | [.vBigint a0, .vBigint a1, .vBigint a2, .vBigint a3] =>
          if 0 ≤ a0 ∧ a0 < Crypto.bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < Crypto.bbFieldPrime ∧
             0 ≤ a2 ∧ a2 < Crypto.bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < Crypto.bbFieldPrime then
            return some (.vBigint (Crypto.bbExt4Inv2 a0 a1 a2 a3))
          else .error .assertFailed
      | _ => return none
  | "bbExt4Inv3" =>
      match args with
      | [.vBigint a0, .vBigint a1, .vBigint a2, .vBigint a3] =>
          if 0 ≤ a0 ∧ a0 < Crypto.bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < Crypto.bbFieldPrime ∧
             0 ≤ a2 ∧ a2 < Crypto.bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < Crypto.bbFieldPrime then
            return some (.vBigint (Crypto.bbExt4Inv3 a0 a1 a2 a3))
          else .error .assertFailed
      | _ => return none
  | _ => return none

/-! ## The (skeleton) evaluator -/

/--
Look up a `TempRef` in the current evaluation state. The order is:

1. method-local bindings (most recent first; supports loop-carry shadowing),
2. method parameters,
3. contract properties.

This matches the resolution order the TS lowering pass uses
(`04-anf-lower.ts:332-405`).
-/
def lookupRef (s : State) (name : String) : EvalResult Value :=
  match s.resolveRef name with
  | some v => .ok v
  | none   => .error (.unboundName name)

/-- Resolve `ref` and require it to be `vBigint`. -/
private def lookupInt (s : State) (ref : String) : EvalResult Int := do
  let v ← lookupRef s ref
  match v.asInt? with
  | some i => return i
  | none   => .error (.typeError s!"expected bigint at {ref}")

/-- Resolve `ref` and require it to be byte-coercible (`vBytes` or `vOpaque`). -/
private def lookupBytes (s : State) (ref : String) : EvalResult ByteArray := do
  let v ← lookupRef s ref
  match v.asBytes? with
  | some b => return b
  | none   => .error (.typeError s!"expected bytes at {ref}")

mutual

/--
Big-step evaluation of a single `ANFValue` against the current state.

Concrete cases handled (all non-cryptographic constructors):

* `loadParam` / `loadProp` — direct slot lookups.
* `loadConst (.int / .bool / .bytes / .refAlias / .thisRef)`.
* `bin_op` / `unary_op` — arithmetic / comparison / logical / shifts;
  `&`, `|`, `^`, `~` are bytewise and match the Stack VM helpers.
* `if` — dispatches on `cond`, recurses into the active branch via
  `evalBindings`. The if-binding's "result" is the value of the last
  binding in the active branch (or `vBool true/false` if empty).
* `loop` — unrolls `count` times, registering `iterVar` as a synthetic
  param visible only inside the body.
* `assert` — fails with `.assertFailed` if the operand is `false`.
* `update_prop` — writes the property slot; returns the assigned value.
* `call` — dispatches the cheap built-ins (`cat`, `len`, `super`,
  `bool`), byte-string slicing, script-number conversions, numeric
  helpers (`abs`, `min`, `max`, `within`), and the single-arg hashes
  (`sha256`, `hash160`, `ripemd160`, `hash256`) routed through the shared
  `Crypto.hashBackend`; everything else returns `.error .unsupported` for
  the Phase 3 lead to wire to `Crypto`.
* `getStateScript`, `deserializeState` — opaque framework intrinsics
  returning `.vOpaque ByteArray.empty`.
* `addOutput`, `addRawOutput`, `addDataOutput` — append to
  `State.outputs` in canonical declaration order.
* `arrayLiteral` — evaluates each element ref but emits an opaque
  payload (full byte-layout deferred to Phase 3).
* `methodCall` — `.error .unsupported`; per-program method-resolution
  table is Phase 3 work.

The single-arg single-opcode hashes (`sha256`, `hash160`, `ripemd160`,
`hash256`) now evaluate through the shared `Crypto.hashBackend` (so both the
ANF interpreter and the deployed Script bytes hit the same backend digest).
The remaining cryptographic primitives (signature verification, partial-block
SHA-256, EC, …) still return `.error .unsupported` and are listed as axioms in
`Eval.Crypto`.
-/
def evalValue (s : State) : ANFValue → EvalResult (Value × State)
  | .loadParam name =>
      match s.lookupParam name with
      | some v => .ok (v, s)
      | none   => .error (.unboundName name)
  | .loadProp name =>
      match s.lookupProp name with
      | some v => .ok (v, s)
      | none   => .error (.unboundProperty name)
  | .loadConst (.int i)      => .ok (.vBigint i, s)
  | .loadConst (.bool b)     => .ok (.vBool b, s)
  | .loadConst (.bytes b)    => .ok (.vBytes b, s)
  | .loadConst (.refAlias n) => do
      let v ← lookupRef s n
      return (v, s)
  | .loadConst .thisRef       => .ok (.vThis, s)
  | .binOp op l r rt => do
      let lv ← lookupRef s l
      let rv ← lookupRef s r
      let res ← evalBinOp op lv rv rt
      return (res, s)
  | .unaryOp op operand rt => do
      let ov ← lookupRef s operand
      let res ← evalUnaryOp op ov rt
      return (res, s)
  | .call func args => do
      let argVs ← args.mapM (lookupRef s)
      match ← callBuiltin? func argVs s.txCtx with
      | some v => return (v, s)
      | none   => .error (.unsupported s!"builtin {func} (axiomatized — see Crypto)")
  | .methodCall _obj _method _args =>
      -- Private-method calls require a per-program method-resolution
      -- table that the verification lead will wire in Phase 3.
      .error (.unsupported "method_call: per-program method dispatch deferred to Phase 3")
  | .ifVal cond thenBs elseBs _ => do
      let cv ← lookupRef s cond
      match cv with
      | .vBool true  =>
          let s' ← evalBindings s thenBs
          -- Convention: the "value" of an if-binding is the value of
          -- the *last* binding in the active branch.
          match thenBs.getLast? with
          | some b =>
              match s'.lookupBinding b.name with
              | some v => return (v, s')
              | none   => .ok (.vBool true, s')
          | none => .ok (.vBool true, s')
      | .vBool false =>
          let s' ← evalBindings s elseBs
          match elseBs.getLast? with
          | some b =>
              match s'.lookupBinding b.name with
              | some v => return (v, s')
              | none   => .ok (.vBool false, s')
          | none => .ok (.vBool false, s')
      | _ => .error (.typeError "if expects boolean condition")
  | .loop count body iterVar start step => do
      -- Unroll exactly `count` iterations, registering iterVar as a
      -- synthetic param starting at `start` and advancing by `step` each
      -- iteration (matching `Stack.Lower.lowerLoopItersP` and TS/Go/Rust/Python).
      let s' ← runLoop count body iterVar s start step
      .ok (.vBool true, s')
  | .assert ref => do
      let v ← lookupRef s ref
      match v with
      | .vBool true  => return (.vBool true, s)
      | .vBool false => .error .assertFailed
      | _            => .error (.typeError "assert expects boolean")
  | .updateProp name ref => do
      let v ← lookupRef s ref
      return (v, s.setProp name v)
  | .getStateScript =>
      -- Framework intrinsic — the standalone ANF evaluator does not
      -- carry the compiled artifact's `codePart`, so it returns an
      -- opaque payload.
      .ok (.vOpaque ByteArray.empty, s)
  | .checkPreimage preimage _ _ => do
      let pv ← lookupRef s preimage
      match pv.asBytes? with
      | some bytes => .ok (.vBool (Crypto.checkPreimageTx s.txCtx bytes), s)
      | none => .error (.typeError "checkPreimage expects bytes")
  | .deserializeState _preimage =>
      -- Framework intrinsic: in production, parses the codePart bytes
      -- of the preimage into the contract's mutable property slots.
      -- The executable ANF evaluator keeps the parsed state payload
      -- opaque; stack-level state extraction is modelled in
      -- `Stack.Lower`.
      .ok (.vOpaque ByteArray.empty, s)
  | .addOutput sats sv pre => do
      let sv' ← lookupInt s sats
      let svs ← sv.mapM (lookupRef s)
      let _preimage := pre  -- empty-string sentinel accepted; preimage value is implicit
      let s' := { s with outputs := s.outputs ++ [.state sv' svs] }
      .ok (.vOpaque ByteArray.empty, s')
  | .addRawOutput sats sb => do
      let sv' ← lookupInt s sats
      let bytes ← lookupBytes s sb
      let s' := { s with outputs := s.outputs ++ [.rawScript sv' bytes] }
      .ok (.vOpaque ByteArray.empty, s')
  | .addDataOutput sats sb => do
      let sv' ← lookupInt s sats
      let bytes ← lookupBytes s sb
      let s' := { s with outputs := s.outputs ++ [.dataOnly sv' bytes] }
      .ok (.vOpaque ByteArray.empty, s')
  | .arrayLiteral elems => do
      let vs ← elems.mapM (lookupRef s)
      match allBytesOfValues vs with
      | some bs => .ok (.vOpaque (encodeByteList bs), s)
      | none    => .ok (.vOpaque ByteArray.empty, s)
  | .rawScript bytes _inArity _outArity =>
      -- A `raw_script` node embeds a verbatim opcode-byte span. The
      -- stack-lowering pass emits the bytes through a single
      -- `raw_bytes` StackOp without inspecting them; for the ANF
      -- evaluator we mirror that by binding the binding-name to the
      -- raw-byte payload itself. Stack-effect arity (`inArity` /
      -- `outArity`) is the operational lowerer's concern; the ANF
      -- interpreter exposes a single result value per binding by
      -- convention, matching the named slot the TS lowering pushes
      -- on the stackmap for the single-out case
      -- (`05-stack-lower.ts:1077-1080`).
      .ok (.vBytes bytes, s)

/--
Evaluate a sequence of bindings, threading state through. Each binding
adds its computed value to `state.bindings` so subsequent refs resolve.
-/
def evalBindings (s : State) : List ANFBinding → EvalResult State
  | [] => .ok s
  | .mk name v _ :: rest => do
      let (val, s') ← evalValue s v
      evalBindings (s'.addBinding name val) rest

/--
Run `count` iterations of a loop body, registering `iterVar` as a
synthetic parameter equal to the current iteration index (0-based).
After each iteration the synthetic param is stripped so subsequent
iterations bind a fresh value.

`count` is the remaining iteration budget — recursion decreases it by
one each step, giving a structural termination measure on `Nat`. The
outer `evalValue.loop` arm passes the original count from the ANFValue
so the iteration count exactly matches the source-level `loop` count.
-/
def runLoop (count : Nat) (body : List ANFBinding)
    (iterVar : String) (s : State) (cur : Int := 0) (step : Int := 1) : EvalResult State :=
  match count with
  | 0 => .ok s
  | n + 1 =>
      let withIter : State := s.enterLoopIter iterVar cur
      match evalBindings withIter body with
      | .error e => .error e
      | .ok s' =>
          let stripped : State := s'.exitLoopIter iterVar
          runLoop n body iterVar stripped (cur + step) step

end

/-! ### Additive `method_call` evaluator (Path 2 Tier 1 — A8 bridge)

`evalValue`'s `.methodCall` arm returns `.error .unsupported` because the
core mutual evaluator is parameterised by `State` alone — it has no
access to the program's method table, so it cannot resolve a callee body
to inline. Threading the method list through the whole mutual block
(`evalValue` / `evalBindings` / `runLoop`) would cascade to every one of
the 300+ `evalBindings` call sites and every `successAgrees` statement
that pattern-matches `evalBindings s body`; that is an out-of-scope
core-signature change.

`evalMethodCall` is the **additive** alternative: a standalone helper,
defined *after* the mutual block, that carries the method list as an
explicit argument and reuses the unchanged `evalBindings` to evaluate the
resolved callee body. It mirrors the Stack-side inlining performed by
`Stack.Lower.lowerValueP`'s `.methodCall` arm:

* resolve the argument refs against the caller `State`;
* look up the callee by name (`lookupMethod`, mirroring the resolver
  the Stack inliner `Stack.Lower.lookupMethod` uses);
* construct a fresh callee `State` whose `params` are the call-site args
  bound positionally to the callee's parameter names (extra args dropped,
  matching `loadAndBindArgs`), inheriting the caller's `props`;
* evaluate the callee body with `evalBindings`;
* return the value of the callee body's **last** binding — the Stack
  inliner renames the stack top to the call-site binding name exactly
  when the top IS the callee's last binding name (`Stack/Lower.lean`
  `inlineMethodCall`), so the ANF "return value" is that last binding.

`evalValue`'s `.methodCall` arm is deliberately left untouched: this
helper is a parallel entry point that the A8 substrate's ANF `.isSome`
half can call, never a modification of the core evaluator's signature.
-/

/-- Find a method by name in the program's method list. Mirrors
`Stack.Lower.lookupMethod` (we cannot import `Stack.Lower` here — it
imports the ANF layer, so the dependency would be circular). -/
def lookupMethod (methods : List ANFMethod) (name : String) : Option ANFMethod :=
  methods.find? (fun m => m.name == name)

/-- Resolve a call-site argument list against the caller `State`,
producing the positional `(paramName, value)` pairs for the callee's
`params`. Extra args without a matching param are dropped; missing args
leave the corresponding params unbound (mirrors `loadAndBindArgs`). -/
def bindCallArgs (s : State) :
    List String → List String → EvalResult (List (String × Value))
  | [], _ => .ok []
  | _ :: _, [] => .ok []
  | a :: rargs, p :: rparams => do
      let v ← lookupRef s a
      let rest ← bindCallArgs s rargs rparams
      return (p, v) :: rest

/-- Evaluate a `method_call` against an explicit program method table.

Returns the callee body's last-binding value paired with the caller
`State` (property mutations inside a private helper are not propagated
back here — the present helper mirrors the Stack inliner's value-return
contract, not its in-place property writes). Failure cases:
* `unsupported` when the method name does not resolve;
* `unsupported` when the callee body is empty (no return value);
* any error raised by evaluating the callee body. -/
def evalMethodCall (methods : List ANFMethod) (s : State)
    (_object : String) (method : String) (args : List String) :
    EvalResult (Value × State) := do
  match lookupMethod methods method with
  | none => .error (.unsupported s!"method_call: unresolved method {method}")
  | some m =>
      let paramNames := m.params.map (·.name)
      let boundParams ← bindCallArgs s args paramNames
      let calleeState : State := { params := boundParams, props := s.props, txCtx := s.txCtx }
      let calleeOut ← evalBindings calleeState m.body
      match m.body.getLast? with
      | some b =>
          match calleeOut.lookupBinding b.name with
          | some v => return (v, s)
          | none   => .error (.unsupported s!"method_call: last binding {b.name} not found in callee {method}")
      | none => .error (.unsupported s!"method_call: empty callee body {method}")

/-! ### Program-aware evaluator variant `evalBindingsP` (Path 2 Tier 1 — wave 53)

`evalValue`/`evalBindings`/`runLoop` form the **core** evaluator: their
signatures are parameterised by `State` alone, their `.methodCall` arm
returns `.error .unsupported`, and ~300 call sites (every `successAgrees`
statement, every retired-family theorem) pattern-match on
`evalBindings s body` literally. Threading a method table through that
mutual block would cascade to all of them — an out-of-scope core change.

`evalValueP` / `evalBindingsP` / `runLoopP` are the **additive**
program-aware counterparts. They are a SEPARATE mutual block, defined
after the core one, that carries an explicit `methods : List ANFMethod`
argument. Every arm is byte-for-byte identical to the core evaluator
EXCEPT `.methodCall`, which delegates to wave-52's `evalMethodCall`
(itself reusing the unchanged `evalBindings` to evaluate the resolved
callee body — so the callee is still scored by the core evaluator, never
recursively by `evalBindingsP`). This mirrors the Stack side, where
`Stack.Lower.lowerValueP` inlines `.methodCall` while `lowerBinding` does
not.

The core block is left UNTOUCHED. `evalBindingsP` is the program-aware
entry point that the A8 substrate's body-level walk and the next-wave
omnibus re-statement can target; the equality bridge
`evalBindingsP_eq_evalBindings_of_noMethodCall` below transfers every
already-retired (methodCall-free) family mechanically. -/

mutual

/-- Program-aware counterpart of `evalValue`. Identical to `evalValue`
in every arm EXCEPT `.methodCall`, which resolves + inlines the callee
via wave-52's `evalMethodCall` (carrying the explicit method table). -/
def evalValueP (methods : List ANFMethod) (s : State) : ANFValue → EvalResult (Value × State)
  | .loadParam name =>
      match s.lookupParam name with
      | some v => .ok (v, s)
      | none   => .error (.unboundName name)
  | .loadProp name =>
      match s.lookupProp name with
      | some v => .ok (v, s)
      | none   => .error (.unboundProperty name)
  | .loadConst (.int i)      => .ok (.vBigint i, s)
  | .loadConst (.bool b)     => .ok (.vBool b, s)
  | .loadConst (.bytes b)    => .ok (.vBytes b, s)
  | .loadConst (.refAlias n) => do
      let v ← lookupRef s n
      return (v, s)
  | .loadConst .thisRef       => .ok (.vThis, s)
  | .binOp op l r rt => do
      let lv ← lookupRef s l
      let rv ← lookupRef s r
      let res ← evalBinOp op lv rv rt
      return (res, s)
  | .unaryOp op operand rt => do
      let ov ← lookupRef s operand
      let res ← evalUnaryOp op ov rt
      return (res, s)
  | .call func args => do
      let argVs ← args.mapM (lookupRef s)
      match ← callBuiltin? func argVs s.txCtx with
      | some v => return (v, s)
      | none   => .error (.unsupported s!"builtin {func} (axiomatized — see Crypto)")
  | .methodCall obj method args =>
      -- The ONLY divergence from the core evaluator: resolve + inline the
      -- callee via wave-52's `evalMethodCall` instead of erroring.
      evalMethodCall methods s obj method args
  | .ifVal cond thenBs elseBs _ => do
      let cv ← lookupRef s cond
      match cv with
      | .vBool true  =>
          let s' ← evalBindingsP methods s thenBs
          match thenBs.getLast? with
          | some b =>
              match s'.lookupBinding b.name with
              | some v => return (v, s')
              | none   => .ok (.vBool true, s')
          | none => .ok (.vBool true, s')
      | .vBool false =>
          let s' ← evalBindingsP methods s elseBs
          match elseBs.getLast? with
          | some b =>
              match s'.lookupBinding b.name with
              | some v => return (v, s')
              | none   => .ok (.vBool false, s')
          | none => .ok (.vBool false, s')
      | _ => .error (.typeError "if expects boolean condition")
  | .loop count body iterVar start step => do
      let s' ← runLoopP methods count body iterVar s start step
      .ok (.vBool true, s')
  | .assert ref => do
      let v ← lookupRef s ref
      match v with
      | .vBool true  => return (.vBool true, s)
      | .vBool false => .error .assertFailed
      | _            => .error (.typeError "assert expects boolean")
  | .updateProp name ref => do
      let v ← lookupRef s ref
      return (v, s.setProp name v)
  | .getStateScript =>
      .ok (.vOpaque ByteArray.empty, s)
  | .checkPreimage preimage _ _ => do
      let pv ← lookupRef s preimage
      match pv.asBytes? with
      | some bytes => .ok (.vBool (Crypto.checkPreimageTx s.txCtx bytes), s)
      | none => .error (.typeError "checkPreimage expects bytes")
  | .deserializeState _preimage =>
      .ok (.vOpaque ByteArray.empty, s)
  | .addOutput sats sv pre => do
      let sv' ← lookupInt s sats
      let svs ← sv.mapM (lookupRef s)
      let _preimage := pre
      let s' := { s with outputs := s.outputs ++ [.state sv' svs] }
      .ok (.vOpaque ByteArray.empty, s')
  | .addRawOutput sats sb => do
      let sv' ← lookupInt s sats
      let bytes ← lookupBytes s sb
      let s' := { s with outputs := s.outputs ++ [.rawScript sv' bytes] }
      .ok (.vOpaque ByteArray.empty, s')
  | .addDataOutput sats sb => do
      let sv' ← lookupInt s sats
      let bytes ← lookupBytes s sb
      let s' := { s with outputs := s.outputs ++ [.dataOnly sv' bytes] }
      .ok (.vOpaque ByteArray.empty, s')
  | .arrayLiteral elems => do
      let vs ← elems.mapM (lookupRef s)
      match allBytesOfValues vs with
      | some bs => .ok (.vOpaque (encodeByteList bs), s)
      | none    => .ok (.vOpaque ByteArray.empty, s)
  | .rawScript bytes _inArity _outArity =>
      .ok (.vBytes bytes, s)

/-- Program-aware counterpart of `evalBindings`. Threads state through
the bindings exactly like `evalBindings`, dispatching each value through
`evalValueP` (so `.methodCall` bindings inline rather than error). -/
def evalBindingsP (methods : List ANFMethod) (s : State) : List ANFBinding → EvalResult State
  | [] => .ok s
  | .mk name v _ :: rest => do
      let (val, s') ← evalValueP methods s v
      evalBindingsP methods (s'.addBinding name val) rest

/-- Program-aware counterpart of `runLoop`. Identical to `runLoop`,
recursing through `evalBindingsP` so nested `.methodCall` bindings inside
a loop body inline. -/
def runLoopP (methods : List ANFMethod) (count : Nat) (body : List ANFBinding)
    (iterVar : String) (s : State) (cur : Int := 0) (step : Int := 1) : EvalResult State :=
  match count with
  | 0 => .ok s
  | n + 1 =>
      let withIter : State := s.enterLoopIter iterVar cur
      match evalBindingsP methods withIter body with
      | .error e => .error e
      | .ok s' =>
          let stripped : State := s'.exitLoopIter iterVar
          runLoopP methods n body iterVar stripped (cur + step) step

end

/-! ## Non-opaque return-value invariants for pure/builtin evaluators -/

private theorem pure_eq_ok_iff {α : Type} {x y : α} :
    (pure x : EvalResult α) = .ok y ↔ x = y :=
  iff_of_eq (Except.ok.injEq x y)

private theorem bitwiseBytesBin_not_vOpaque (name : String) (f : UInt8 → UInt8 → UInt8)
    (l r : Value) {v : Value} (h : bitwiseBytesBin name f l r = .ok v) : ∀ b, v ≠ .vOpaque b := by
  intro b hb; subst hb
  unfold bitwiseBytesBin at h
  repeat (any_goals split at h)
  all_goals simp only [pure_eq_ok_iff, reduceCtorEq] at h

private theorem shiftBytesBin_not_vOpaque (name : String) (f : ByteArray → Nat → ByteArray)
    (l r : Value) {v : Value} (h : shiftBytesBin name f l r = .ok v) : ∀ b, v ≠ .vOpaque b := by
  intro b hb; subst hb
  unfold shiftBytesBin at h
  repeat (any_goals split at h)
  all_goals simp only [pure_eq_ok_iff, reduceCtorEq] at h

private theorem invertBytesValue_not_vOpaque (a : Value) {v : Value}
    (h : invertBytesValue a = .ok v) : ∀ b, v ≠ .vOpaque b := by
  intro b hb; subst hb
  unfold invertBytesValue at h
  repeat (any_goals split at h)
  all_goals simp only [pure_eq_ok_iff, reduceCtorEq] at h

theorem evalBinOp_not_vOpaque (op : String) (l r : Value) (rt : Option String) {v : Value}
    (h : evalBinOp op l r rt = .ok v) : ∀ b, v ≠ .vOpaque b := by
  intro b hb; subst hb
  unfold evalBinOp at h
  split at h
  all_goals first
    | exact bitwiseBytesBin_not_vOpaque _ _ _ _ h b rfl
    | exact shiftBytesBin_not_vOpaque _ _ _ _ h b rfl
    | ((repeat (any_goals split at h)); all_goals simp only [pure_eq_ok_iff, reduceCtorEq] at h)

theorem evalUnaryOp_not_vOpaque (op : String) (a : Value) (rt : Option String) {v : Value}
    (h : evalUnaryOp op a rt = .ok v) : ∀ b, v ≠ .vOpaque b := by
  intro b hb; subst hb
  unfold evalUnaryOp at h
  split at h
  · simp only [pure_eq_ok_iff, reduceCtorEq] at h
  · simp only [pure_eq_ok_iff, reduceCtorEq] at h
  · exact invertBytesValue_not_vOpaque a h b rfl
  · cases h

private theorem evalCat?_not_vOpaque (args : List Value) {v : Value}
    (h : evalCat? args = some v) : ∀ b, v ≠ .vOpaque b := by
  intro b hb; subst hb; unfold evalCat? at h
  repeat (any_goals split at h)
  all_goals simp only [Option.some.injEq, reduceCtorEq] at h

private theorem evalLen?_not_vOpaque (args : List Value) {v : Value}
    (h : evalLen? args = some v) : ∀ b, v ≠ .vOpaque b := by
  intro b hb; subst hb; unfold evalLen? at h
  cases args with
  | nil => cases h
  | cons x rest =>
      cases rest with
      | cons _ _ => cases h
      | nil => cases x.asBytes? <;> simp at h

private theorem evalNum2bin?_not_vOpaque (fn : String) (args : List Value) {v : Value}
    (h : evalNum2bin? fn args = .ok (some v)) : ∀ b, v ≠ .vOpaque b := by
  intro b hb; subst hb; unfold evalNum2bin? at h
  split at h
  · cases hN : nonNegativeNatArg fn "byte length" _ with
    | error _ => rw [hN] at h; cases h
    | ok _ =>
        rw [hN] at h; simp only [Bind.bind, Except.bind] at h
        split at h <;> simp only [pure_eq_ok_iff, Option.some.injEq, reduceCtorEq] at h
  · simp only [pure_eq_ok_iff, reduceCtorEq] at h

private theorem evalBin2num?_not_vOpaque (args : List Value) {v : Value}
    (h : evalBin2num? args = .ok (some v)) : ∀ b, v ≠ .vOpaque b := by
  intro b hb; subst hb; unfold evalBin2num? at h
  repeat (any_goals split at h)
  all_goals simp only [pure_eq_ok_iff, Option.some.injEq, reduceCtorEq] at h

private theorem evalSubstr?_not_vOpaque (args : List Value) {v : Value}
    (h : evalSubstr? args = .ok (some v)) : ∀ b, v ≠ .vOpaque b := by
  intro b hb; subst hb; unfold evalSubstr? at h
  split at h
  · split at h
    · cases h1 : nonNegativeNatArg "substr" "start" _ with
      | error _ => rw [h1] at h; cases h
      | ok _ =>
          rw [h1] at h; dsimp only [Bind.bind, Except.bind] at h
          cases h2 : nonNegativeNatArg "substr" "length" _ with
          | error _ => rw [h2] at h; cases h
          | ok _ =>
              rw [h2] at h; dsimp only [Bind.bind, Except.bind] at h
              split at h <;> simp only [pure_eq_ok_iff, Option.some.injEq, reduceCtorEq] at h
    · simp only [pure_eq_ok_iff, reduceCtorEq] at h
  · simp only [pure_eq_ok_iff, reduceCtorEq] at h

private theorem evalArrayAccess?_not_vOpaque (args : List Value) {v : Value}
    (h : evalArrayAccess? args = .ok (some v)) : ∀ b, v ≠ .vOpaque b := by
  intro b hb; subst hb; unfold evalArrayAccess? at h
  split at h
  · split at h
    · cases h1 : nonNegativeNatArg "__array_access" "index" _ with
      | error _ => rw [h1] at h; cases h
      | ok _ =>
          rw [h1] at h; dsimp only [Bind.bind, Except.bind] at h
          split at h <;> simp only [pure_eq_ok_iff, Option.some.injEq, reduceCtorEq] at h
    · simp only [pure_eq_ok_iff, reduceCtorEq] at h
  · simp only [pure_eq_ok_iff, reduceCtorEq] at h

private theorem evalLeft?_not_vOpaque (args : List Value) {v : Value}
    (h : evalLeft? args = .ok (some v)) : ∀ b, v ≠ .vOpaque b := by
  intro b hb; subst hb; unfold evalLeft? at h
  split at h
  · split at h
    · cases h1 : nonNegativeNatArg "left" "length" _ with
      | error _ => rw [h1] at h; cases h
      | ok _ =>
          rw [h1] at h; simp only [Bind.bind, Except.bind, pure_eq_ok_iff, Option.some.injEq, reduceCtorEq] at h
    · simp only [pure_eq_ok_iff, reduceCtorEq] at h
  · simp only [pure_eq_ok_iff, reduceCtorEq] at h

private theorem evalRight?_not_vOpaque (args : List Value) {v : Value}
    (h : evalRight? args = .ok (some v)) : ∀ b, v ≠ .vOpaque b := by
  intro b hb; subst hb; unfold evalRight? at h
  split at h
  · split at h
    · cases h1 : nonNegativeNatArg "right" "length" _ with
      | error _ => rw [h1] at h; cases h
      | ok _ =>
          rw [h1] at h; simp only [Bind.bind, Except.bind, pure_eq_ok_iff, Option.some.injEq, reduceCtorEq] at h
    · simp only [pure_eq_ok_iff, reduceCtorEq] at h
  · simp only [pure_eq_ok_iff, reduceCtorEq] at h

private theorem evalSplit?_not_vOpaque (args : List Value) {v : Value}
    (h : evalSplit? args = .ok (some v)) : ∀ b, v ≠ .vOpaque b := by
  intro b hb; subst hb; unfold evalSplit? at h
  split at h
  · split at h
    · cases h1 : nonNegativeNatArg "split" "index" _ with
      | error _ => rw [h1] at h; cases h
      | ok _ =>
          rw [h1] at h; simp only [Bind.bind, Except.bind] at h
          split at h <;> simp only [pure_eq_ok_iff, Option.some.injEq, reduceCtorEq] at h
    · simp only [pure_eq_ok_iff, reduceCtorEq] at h
  · simp only [pure_eq_ok_iff, reduceCtorEq] at h

private theorem evalReverseBytes?_not_vOpaque (args : List Value) {v : Value}
    (h : evalReverseBytes? args = .ok (some v)) : ∀ b, v ≠ .vOpaque b := by
  intro b hb; subst hb; unfold evalReverseBytes? at h
  repeat (any_goals split at h)
  all_goals simp only [pure_eq_ok_iff, Option.some.injEq, reduceCtorEq] at h

private theorem evalToByteString?_not_vOpaque (args : List Value) {v : Value}
    (h : evalToByteString? args = .ok (some v)) : ∀ b, v ≠ .vOpaque b := by
  intro b hb; subst hb; unfold evalToByteString? at h
  repeat (any_goals split at h)
  all_goals simp only [pure_eq_ok_iff, Option.some.injEq, reduceCtorEq] at h

private theorem evalPack?_not_vOpaque (args : List Value) {v : Value}
    (h : evalPack? args = .ok (some v)) : ∀ b, v ≠ .vOpaque b := by
  intro b hb; subst hb; unfold evalPack? at h
  repeat (any_goals split at h)
  all_goals simp only [pure_eq_ok_iff, Option.some.injEq, reduceCtorEq] at h

theorem callBuiltin?_not_vOpaque (fn : String) (args : List Value)
    (txCtx : ByteArray := ByteArray.empty) {v : Value}
    (h : callBuiltin? fn args txCtx = .ok (some v)) : ∀ b, v ≠ .vOpaque b := by
  intro b hb; subst hb
  unfold callBuiltin? at h
  split at h
  · rw [pure_eq_ok_iff] at h; exact evalCat?_not_vOpaque args h b rfl
  · rw [pure_eq_ok_iff] at h; exact evalLen?_not_vOpaque args h b rfl
  · exact evalSubstr?_not_vOpaque args h b rfl
  · exact evalArrayAccess?_not_vOpaque args h b rfl
  · exact evalNum2bin?_not_vOpaque _ args h b rfl
  · exact evalBin2num?_not_vOpaque args h b rfl
  · exact evalNum2bin?_not_vOpaque _ args h b rfl
  · exact evalBin2num?_not_vOpaque args h b rfl
  · exact evalPack?_not_vOpaque args h b rfl
  · exact evalSplit?_not_vOpaque args h b rfl
  · exact evalReverseBytes?_not_vOpaque args h b rfl
  · exact evalLeft?_not_vOpaque args h b rfl
  · exact evalRight?_not_vOpaque args h b rfl
  · exact evalToByteString?_not_vOpaque args h b rfl
  all_goals (
    repeat (any_goals split at h)
    all_goals try (dsimp only at h; repeat (any_goals split at h))
    all_goals simp only [pure_eq_ok_iff, Option.some.injEq, reduceCtorEq] at h)


end Eval
end RunarVerification.ANF
