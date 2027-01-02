import RunarVerification.Stack.CompSim.BsvConsensusLifting
import RunarVerification.Stack.CompSim.PushTxProof
import RunarVerification.AxiomAuditCmd

/-!
# Wave 61a (Part 2): Static Discharge of Numeric `MINIMALDATA` & BIP-147 `NULLDUMMY`

Shrinks `BsvConsensusLifting.BsvConsensusSpannedTraceAligned` by statically proving:
1. **Strict Numeric `SCRIPT_VERIFY_MINIMALDATA`** (`topNumericOperandsMinimal (numericOperandCount op) s.stack = true`), AND
2. **BIP-147 `NULLDUMMY`** (`isNullDummyVal dummy = true` at every `OP_CHECKMULTISIG`/`OP_CHECKMULTISIGVERIFY`),

using a decidable 3-point abstract stack/altstack interpreter (`AbsSlot := exactNat Nat | minNum | any`):
- For **sig-using scripts** passing `checkBsvStaticSpannedOps`, `BsvConsensusSpannedTraceAligned`
  shrinks to `BsvAuthOnlySpannedTraceAligned` (pure ECDSA/sighash oracle alignment — ZERO numeric
  `MINIMALDATA` and ZERO `NULLDUMMY` premises!).
- For **sig-free scripts** (`sopsHaveNoSigOps sops = true`) passing `checkBsvStaticSpannedOps`,
  **100% of `BsvConsensusBytesAligned` is discharged statically with ZERO trace assumptions**,
  yielding `compileHexSafe_complete_cf_bsvConsensus_static_sigFree_acceptAgreesClean`!
- Concrete kernel proofs verify:
  1. Both 316-op `OP_PUSH_TX` blobs (`pushTxLowSOps 0x41` and `pushTxLowSOps 0x43`) statically
     satisfy strict numeric `MINIMALDATA` at every single opcode!
  2. Compiled 2-of-3 MultiSig statically satisfies BOTH strict numeric `MINIMALDATA` AND BIP-147 `NULLDUMMY`!
  3. Concrete sig-free arithmetic/hash scripts pass with zero runtime alignment assumptions!

Zero compiler axioms, zero `sorry`, zero `native_decide` (`native_decide in TCB: false`).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace BsvConsensusStatic

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.DeployWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.CompileHexSafeWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeActivePins
open RunarVerification.Stack.CompSim.CompileHexSafeComplete
open RunarVerification.Stack.CompSim.BsvConsensusSemantics
open RunarVerification.Stack.CompSim.BsvConsensusLifting

/-! ## Part 1: 3-Point Abstract Domain (`AbsSlot`) & Soundness Relation -/

/-- Abstract slot value for static numeric-`MINIMALDATA` & `NULLDUMMY` verification:
- `exactNat n`: concrete value is `.vBigint (Int.ofNat n)` (always minimal; `n = 0` ⇒ `NULLDUMMY`!)
- `minNum`: concrete value satisfies `valueIsMinimalNum v = true` (covers `.vBigint`, `.vBool`, minimal `.vBytes`)
- `any`: arbitrary concrete `Value`. -/
inductive AbsSlot where
  | exactNat (n : Nat)
  | minNum
  | any
  deriving Repr, BEq, DecidableEq

/-- Concrete satisfaction relation for `AbsSlot`. -/
def AbsSlot.satisfies : AbsSlot → Value → Prop
  | .exactNat n, v => v = .vBigint (Int.ofNat n)
  | .minNum, v => valueIsMinimalNum v = true
  | .any, _ => True

/-- Check whether an `AbsSlot` guarantees `valueIsMinimalNum`. -/
def AbsSlot.isMin : AbsSlot → Bool
  | .exactNat _ => true
  | .minNum => true
  | .any => false

/-- Lattice join of two `AbsSlot`s at `OP_IF`/`OP_ELSE` merge points. -/
def AbsSlot.join : AbsSlot → AbsSlot → AbsSlot
  | .exactNat n, .exactNat m => if n == m then .exactNat n else .minNum
  | .exactNat _, .minNum => .minNum
  | .minNum, .exactNat _ => .minNum
  | .minNum, .minNum => .minNum
  | _, _ => .any

theorem AbsSlot.satisfies_isMin {a : AbsSlot} {v : Value}
    (hSat : a.satisfies v) (hMin : a.isMin = true) :
    valueIsMinimalNum v = true := by
  cases a with
  | exactNat n => subst hSat; rfl
  | minNum => exact hSat
  | any => simp [AbsSlot.isMin] at hMin

theorem AbsSlot.satisfies_join_left {a b : AbsSlot} {v : Value} (h : a.satisfies v) :
    (a.join b).satisfies v := by
  cases a with
  | exactNat n =>
      cases b with
      | exactNat m =>
          unfold AbsSlot.join
          by_cases hEq : (n == m) = true
          · simp only [hEq, ↓reduceIte]; exact h
          · simp only [hEq, Bool.false_eq_true, ↓reduceIte]; subst h; rfl
      | minNum => subst h; rfl
      | any => trivial
  | minNum =>
      cases b <;> first | exact h | trivial
  | any =>
      cases b <;> trivial

theorem AbsSlot.satisfies_join_right {a b : AbsSlot} {v : Value} (h : b.satisfies v) :
    (a.join b).satisfies v := by
  cases a with
  | exactNat n =>
      cases b with
      | exactNat m =>
          unfold AbsSlot.join
          by_cases hEq : (n == m) = true
          · simp only [hEq, ↓reduceIte]
            have : n = m := eq_of_beq hEq
            subst this; exact h
          · simp only [hEq, Bool.false_eq_true, ↓reduceIte]
            subst h; rfl
      | minNum => exact h
      | any => trivial
  | minNum =>
      cases b with
      | exactNat _ => subst h; rfl
      | minNum => exact h
      | any => trivial
  | any =>
      cases b <;> trivial

/-- Pointwise abstract-to-concrete stack relation. -/
def AbsStackRel : List AbsSlot → List Value → Prop
  | [], [] => True
  | a :: as, v :: vs => a.satisfies v ∧ AbsStackRel as vs
  | _, _ => False

/-- Abstract-to-concrete state relation covering both main stack and altstack. -/
def AbsStateRel (absStk absAlt : List AbsSlot) (s : StackState) : Prop :=
  AbsStackRel absStk s.stack ∧ AbsStackRel absAlt s.altstack

theorem AbsStackRel.length_eq : ∀ {as : List AbsSlot} {vs : List Value},
    AbsStackRel as vs → as.length = vs.length
  | [], [], _ => rfl
  | _ :: _, _ :: _, ⟨_, h⟩ => congrArg Nat.succ (AbsStackRel.length_eq h)

/-- Join two equal-length abstract stacks pointwise. -/
def joinAbsList? : List AbsSlot → List AbsSlot → Option (List AbsSlot)
  | [], [] => some []
  | a :: as, b :: bs =>
      match joinAbsList? as bs with
      | some rest => some (a.join b :: rest)
      | none => none
  | _, _ => none

theorem AbsStackRel.join_left : ∀ {as bs rs : List AbsSlot} {vs : List Value},
    joinAbsList? as bs = some rs → AbsStackRel as vs → AbsStackRel rs vs
  | [], [], _, [], h, _ => by cases h; trivial
  | a :: as, b :: bs, rs, v :: vs, h, ⟨hHead, hTail⟩ => by
      unfold joinAbsList? at h
      cases hRec : joinAbsList? as bs with
      | none => rw [hRec] at h; cases h
      | some rest =>
          rw [hRec] at h; cases h
          exact ⟨AbsSlot.satisfies_join_left hHead, AbsStackRel.join_left hRec hTail⟩
  | [], _ :: _, _, _, h, _ => by simp [joinAbsList?] at h
  | _ :: _, [], _, _, h, _ => by simp [joinAbsList?] at h
  | [], [], _, _ :: _, _, hRel => False.elim hRel
  | _ :: _, _ :: _, _, [], _, hRel => False.elim hRel

theorem AbsStackRel.join_right : ∀ {as bs rs : List AbsSlot} {vs : List Value},
    joinAbsList? as bs = some rs → AbsStackRel bs vs → AbsStackRel rs vs
  | [], [], _, [], h, _ => by cases h; trivial
  | a :: as, b :: bs, rs, v :: vs, h, ⟨hHead, hTail⟩ => by
      unfold joinAbsList? at h
      cases hRec : joinAbsList? as bs with
      | none => rw [hRec] at h; cases h
      | some rest =>
          rw [hRec] at h; cases h
          exact ⟨AbsSlot.satisfies_join_right hHead, AbsStackRel.join_right hRec hTail⟩
  | [], _ :: _, _, _, h, _ => by simp [joinAbsList?] at h
  | _ :: _, [], _, _, h, _ => by simp [joinAbsList?] at h
  | [], [], _, _ :: _, _, hRel => False.elim hRel
  | _ :: _, _ :: _, _, [], _, hRel => False.elim hRel

/-- Check that the top `k` abstract stack slots guarantee `valueIsMinimalNum`. -/
def topAbsMinimal : Nat → List AbsSlot → Bool
  | 0, _ => true
  | _ + 1, [] => true
  | k + 1, a :: rest => a.isMin && topAbsMinimal k rest

theorem topAbsMinimal_sound : ∀ (k : Nat) (as : List AbsSlot) (vs : List Value),
    topAbsMinimal k as = true → AbsStackRel as vs → topNumericOperandsMinimal k vs = true
  | 0, _, _, _, _ => rfl
  | _ + 1, [], [], _, _ => rfl
  | _ + 1, [], _ :: _, _, hRel => False.elim hRel
  | _ + 1, _ :: _, [], _, hRel => False.elim hRel
  | k + 1, a :: as, v :: vs, hTop, ⟨hHead, hTail⟩ => by
      unfold topAbsMinimal at hTop
      simp only [Bool.and_eq_true] at hTop
      unfold topNumericOperandsMinimal
      simp only [Bool.and_eq_true]
      exact ⟨AbsSlot.satisfies_isMin hHead hTop.1, topAbsMinimal_sound k as vs hTop.2 hTail⟩

/-! ## Part 2: Abstract Stack/Opcode Transfer Function (`checkBsvStaticNonIf`) -/

private def absPick? : Nat → List AbsSlot → Option AbsSlot
  | _, [] => none
  | 0, a :: _ => some a
  | d + 1, _ :: rest => absPick? d rest

private def absRemoveAt? : Nat → List AbsSlot → Option (AbsSlot × List AbsSlot)
  | _, [] => none
  | 0, a :: rest => some (a, rest)
  | d + 1, a :: rest =>
      match absRemoveAt? d rest with
      | none => none
      | some (picked, rest') => some (picked, a :: rest')

private theorem absPick?_sound : ∀ (d : Nat) (as : List AbsSlot) (vs : List Value) (a : AbsSlot),
    absPick? d as = some a → AbsStackRel as vs → d < vs.length ∧ a.satisfies vs[d]!
  | d, [], _, _, hA, _ => by cases d <;> cases hA
  | _, _ :: _, [], _, _, hRel => False.elim hRel
  | 0, a :: _, v :: _, a', hA, ⟨hH, _⟩ => by
      cases hA; exact ⟨Nat.zero_lt_succ _, hH⟩
  | d + 1, _ :: as, _ :: vs, a', hA, ⟨_, hT⟩ => by
      obtain ⟨hLt, hS⟩ := absPick?_sound d as vs a' hA hT
      exact ⟨Nat.succ_lt_succ hLt, hS⟩

private theorem absRemoveAt?_sound :
    ∀ (d : Nat) (as : List AbsSlot) (vs : List Value) (a : AbsSlot) (as' : List AbsSlot),
      absRemoveAt? d as = some (a, as') →
      AbsStackRel as vs →
      d < vs.length ∧ a.satisfies vs[d]! ∧ AbsStackRel as' (vs.eraseIdx d)
  | d, [], _, _, _, hA, _ => by cases d <;> cases hA
  | _, _ :: _, [], _, _, _, hRel => False.elim hRel
  | 0, a :: as, v :: vs, a', as', hA, ⟨hH, hT⟩ => by
      cases hA; exact ⟨Nat.zero_lt_succ _, hH, hT⟩
  | d + 1, x :: as, y :: vs, a', as', hA, ⟨hH, hT⟩ => by
      unfold absRemoveAt? at hA
      cases hRA : absRemoveAt? d as with
      | none => rw [hRA] at hA; cases hA
      | some pA =>
          rcases pA with ⟨pa, ra⟩
          rw [hRA] at hA
          simp only [Option.some.injEq, Prod.mk.injEq] at hA
          rcases hA with ⟨rfl, rfl⟩
          obtain ⟨hLt, hS, hR⟩ := absRemoveAt?_sound d as vs pa ra hRA hT
          exact ⟨Nat.succ_lt_succ hLt, hS, hH, hR⟩

/-- Pop `k` slots from an abstract stack, returning the remaining tail if length ≥ k. -/
private def popAbsN : Nat → List AbsSlot → Option (List AbsSlot)
  | 0, stk => some stk
  | _ + 1, [] => none
  | k + 1, _ :: rest => popAbsN k rest

private theorem popBytesN_abs_sound : ∀ (msg : String) (k : Nat) (as as' : List AbsSlot)
    (s s' : StackState) (bs : List ByteArray),
    popAbsN k as = some as' →
    popBytesN msg k s = .ok (bs, s') →
    AbsStackRel as s.stack →
    AbsStackRel as' s'.stack ∧ s'.altstack = s.altstack
  | _, 0, as, as', s, s', _, hA, hV, hRel => by
      cases hA; cases hV; exact ⟨hRel, rfl⟩
  | _, _ + 1, [], _, _, _, _, hA, _, _ => by cases hA
  | msg, k + 1, _ :: as, as', s, s', bs, hA, hV, hRel => by
      unfold popBytesN at hV
      cases hS : s.stack with
      | nil => rw [hS] at hRel; exact False.elim hRel
      | cons v vs =>
          rw [hS] at hRel
          have hPop : s.pop? = some (v, { s with stack := vs }) := by
            cases s; simp only at hS; subst hS; rfl
          rw [hPop] at hV
          dsimp only at hV
          cases hB : asBytes? v with
          | none => rw [hB] at hV; cases hV
          | some b =>
              rw [hB] at hV
              cases hRec : popBytesN msg k { s with stack := vs } with
              | error e => rw [hRec] at hV; cases hV
              | ok pair =>
                  rcases pair with ⟨bs', sMid⟩
                  rw [hRec] at hV; cases hV
                  exact popBytesN_abs_sound msg k as as' { s with stack := vs } s' bs' hA hRec hRel.2

private theorem asNonNegativeNat?_ofNat (n : Nat) :
    asNonNegativeNat? (.vBigint (Int.ofNat n)) = some n := by
  simp [asNonNegativeNat?, asInt?]

private theorem asNonNegativeNatNum?_ofNat (n : Nat) :
    asNonNegativeNatNum? (.vBigint (Int.ofNat n)) = some n := by
  simp [asNonNegativeNatNum?, asNum?, asInt?]

/-- Parse an abstract `OP_CHECKMULTISIG*` frame and statically verify BIP-147 `NULLDUMMY` (`dummy = .exactNat 0`)! -/
private def checkAbsMultiSigFrame (stk : List AbsSlot) : Option (List AbsSlot) :=
  match stk with
  | .exactNat n :: rest1 =>
      match popAbsN n rest1 with
      | none => none
      | some (.exactNat m :: rest2) =>
          if m > n then none
          else
            match popAbsN m rest2 with
            | none => none
            | some (.exactNat 0 :: rest3) => some rest3
            | _ => none
      | _ => none
  | _ => none

private theorem checkAbsMultiSigFrame_sound (stk stk' : List AbsSlot) (s : StackState)
    (hCheck : checkAbsMultiSigFrame stk = some stk')
    (hRel : AbsStackRel stk s.stack) :
    ∀ (reqMin : Bool) sigs pubkeys dummy s',
      parseCheckMultiSigFrameWithDummy reqMin s = .ok (sigs, pubkeys, dummy, s') →
      isNullDummyVal dummy = true ∧ AbsStackRel stk' s'.stack ∧ s'.altstack = s.altstack := by
  intro reqMin sigs pubkeys dummy s' hParse
  unfold checkAbsMultiSigFrame at hCheck
  cases stk with
  | nil => cases hCheck
  | cons aN rest1 =>
      cases aN with
      | minNum | any => cases hCheck
      | exactNat n =>
          cases hS : s.stack with
          | nil => rw [hS] at hRel; exact False.elim hRel
          | cons vN vs1 =>
              rw [hS] at hRel
              have hVN : vN = .vBigint (Int.ofNat n) := hRel.1
              have hPop1 : s.pop? = some (.vBigint (Int.ofNat n), { s with stack := vs1 }) := by
                cases s; simp only at hS; subst hS; subst hVN; rfl
              unfold parseCheckMultiSigFrameWithDummy at hParse
              rw [hPop1] at hParse
              simp only [valueIsMinimalNum, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte] at hParse
              have hNatN : asNonNegativeNatNum? (.vBigint (Int.ofNat n)) = some n :=
                asNonNegativeNatNum?_ofNat n
              rw [hNatN] at hParse
              dsimp only at hParse hCheck
              cases hPopA1 : popAbsN n rest1 with
              | none => rw [hPopA1] at hCheck; cases hCheck
              | some afterPK =>
                  rw [hPopA1] at hCheck
                  cases hPK : popBytesN "OP_CHECKMULTISIG pubkeys" n { s with stack := vs1 } with
                  | error e => rw [hPK] at hParse; cases hParse
                  | ok pPK =>
                      rcases pPK with ⟨pks, s2⟩
                      rw [hPK] at hParse; dsimp only at hParse
                      obtain ⟨hRel2, hAlt2⟩ := popBytesN_abs_sound _ n rest1 afterPK { s with stack := vs1 } s2 pks hPopA1 hPK hRel.2
                      cases afterPK with
                      | nil => cases hCheck
                      | cons aM rest2 =>
                          cases aM with
                          | minNum | any => cases hCheck
                          | exactNat m =>
                              by_cases hGt : m > n
                              · simp only [hGt, ↓reduceIte] at hCheck; cases hCheck
                              · simp only [hGt, ↓reduceIte] at hCheck
                                cases hS2 : s2.stack with
                                | nil => rw [hS2] at hRel2; exact False.elim hRel2
                                | cons vM vs2 =>
                                    rw [hS2] at hRel2
                                    have hVM : vM = .vBigint (Int.ofNat m) := hRel2.1
                                    have hPop2 : s2.pop? = some (.vBigint (Int.ofNat m), { s2 with stack := vs2 }) := by
                                      cases s2; simp only at hS2; subst hS2; subst hVM; rfl
                                    rw [hPop2] at hParse
                                    simp only [Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte] at hParse
                                    have hNatM : asNonNegativeNatNum? (.vBigint (Int.ofNat m)) = some m :=
                                      asNonNegativeNatNum?_ofNat m
                                    rw [hNatM] at hParse
                                    simp only [hGt, ↓reduceIte] at hParse
                                    cases hPopA2 : popAbsN m rest2 with
                                    | none => rw [hPopA2] at hCheck; cases hCheck
                                    | some afterSig =>
                                        rw [hPopA2] at hCheck
                                        cases hSig : popBytesN "OP_CHECKMULTISIG signatures" m { s2 with stack := vs2 } with
                                        | error e => rw [hSig] at hParse; cases hParse
                                        | ok pSig =>
                                            rcases pSig with ⟨ss, s4⟩
                                            rw [hSig] at hParse; dsimp only at hParse
                                            obtain ⟨hRel4, hAlt4⟩ := popBytesN_abs_sound _ m rest2 afterSig { s2 with stack := vs2 } s4 ss hPopA2 hSig hRel2.2
                                            cases afterSig with
                                            | nil => cases hCheck
                                            | cons aD rest3 =>
                                                cases aD with
                                                | minNum | any => cases hCheck
                                                | exactNat d0 =>
                                                    cases d0 with
                                                    | succ _ => cases hCheck
                                                    | zero =>
                                                        cases hCheck
                                                        cases hS4 : s4.stack with
                                                        | nil => rw [hS4] at hRel4; exact False.elim hRel4
                                                        | cons vD vs4 =>
                                                            rw [hS4] at hRel4
                                                            have hVD : vD = .vBigint 0 := hRel4.1
                                                            have hPop3 : s4.pop? = some (.vBigint 0, { s4 with stack := vs4 }) := by
                                                              cases s4; simp only at hS4; subst hS4; subst hVD; rfl
                                                            rw [hPop3] at hParse
                                                            cases hParse
                                                            refine ⟨rfl, hRel4.2, ?_⟩
                                                            dsimp only at hAlt4 hAlt2 ⊢
                                                            rw [hAlt4, hAlt2]

/-- Single-opcode abstract transfer body (independent of numeric `MINIMALDATA` gate):
consumes only the exact operand slots of `code` and preserves every untouched lower slot! -/
def checkBsvStaticOpcodeBody (code : String) (stk alt : List AbsSlot) :
    Option (List AbsSlot × List AbsSlot) :=
    match code with
    | "OP_NOP" | "OP_CODESEPARATOR" => some (stk, alt)
    | "OP_0" => some (.exactNat 0 :: stk, alt)
    | "OP_1NEGATE" => some (.minNum :: stk, alt)
    | "OP_1" => some (.exactNat 1 :: stk, alt)
    | "OP_2" => some (.exactNat 2 :: stk, alt)
    | "OP_3" => some (.exactNat 3 :: stk, alt)
    | "OP_4" => some (.exactNat 4 :: stk, alt)
    | "OP_5" => some (.exactNat 5 :: stk, alt)
    | "OP_6" => some (.exactNat 6 :: stk, alt)
    | "OP_7" => some (.exactNat 7 :: stk, alt)
    | "OP_8" => some (.exactNat 8 :: stk, alt)
    | "OP_9" => some (.exactNat 9 :: stk, alt)
    | "OP_10" => some (.exactNat 10 :: stk, alt)
    | "OP_11" => some (.exactNat 11 :: stk, alt)
    | "OP_12" => some (.exactNat 12 :: stk, alt)
    | "OP_13" => some (.exactNat 13 :: stk, alt)
    | "OP_14" => some (.exactNat 14 :: stk, alt)
    | "OP_15" => some (.exactNat 15 :: stk, alt)
    | "OP_16" => some (.exactNat 16 :: stk, alt)
    | "OP_TOALTSTACK" =>
        match stk with | a :: r => some (r, a :: alt) | _ => none
    | "OP_FROMALTSTACK" =>
        match alt with | a :: r => some (a :: stk, r) | _ => none
    | "OP_2DROP" =>
        match stk with | _ :: _ :: r => some (r, alt) | _ => none
    | "OP_2DUP" =>
        match stk with | a :: b :: r => some (a :: b :: a :: b :: r, alt) | _ => none
    | "OP_2SWAP" =>
        match stk with | a :: b :: c :: d :: r => some (c :: d :: a :: b :: r, alt) | _ => none
    | "OP_DUP" =>
        match stk with | a :: r => some (a :: a :: r, alt) | _ => none
    | "OP_DROP" | "OP_VERIFY" =>
        match stk with | _ :: r => some (r, alt) | _ => none
    | "OP_SWAP" =>
        match stk with | a :: b :: r => some (b :: a :: r, alt) | _ => none
    | "OP_OVER" =>
        match stk with | a :: b :: r => some (b :: a :: b :: r, alt) | _ => none
    | "OP_ROT" =>
        match stk with | a :: b :: c :: r => some (c :: a :: b :: r, alt) | _ => none
    | "OP_NIP" =>
        match stk with | a :: _ :: r => some (a :: r, alt) | _ => none
    | "OP_TUCK" =>
        match stk with | a :: b :: r => some (a :: b :: a :: r, alt) | _ => none
    | "OP_SIZE" =>
        match stk with | a :: r => some (.minNum :: a :: r, alt) | _ => none
    | "OP_DEPTH" =>
        some (.exactNat stk.length :: stk, alt)
    | "OP_BIN2NUM" | "OP_0NOTEQUAL" | "OP_NOT" | "OP_1ADD" | "OP_1SUB"
    | "OP_NEGATE" | "OP_ABS" | "OP_2MUL" | "OP_2DIV" =>
        match stk with | _ :: r => some (.minNum :: r, alt) | _ => none
    | "OP_SHA256" | "OP_HASH160" | "OP_HASH256" | "OP_RIPEMD160" | "OP_INVERT" =>
        match stk with | _ :: r => some (.any :: r, alt) | _ => none
    | "OP_ADD" | "OP_SUB" | "OP_MUL" | "OP_DIV" | "OP_MOD"
    | "OP_LSHIFTNUM" | "OP_RSHIFTNUM"
    | "OP_BOOLAND" | "OP_BOOLOR" | "OP_NUMEQUAL" | "OP_NUMNOTEQUAL"
    | "OP_LESSTHAN" | "OP_GREATERTHAN" | "OP_LESSTHANOREQUAL" | "OP_GREATERTHANOREQUAL"
    | "OP_MIN" | "OP_MAX" | "OP_EQUAL" | "OP_CHECKSIG" =>
        match stk with | _ :: _ :: r => some (.minNum :: r, alt) | _ => none
    | "OP_EQUALVERIFY" | "OP_NUMEQUALVERIFY" | "OP_CHECKSIGVERIFY" =>
        match stk with | _ :: _ :: r => some (r, alt) | _ => none
    | "OP_CAT" | "OP_NUM2BIN" | "OP_AND" | "OP_OR" | "OP_XOR" | "OP_LSHIFT" | "OP_RSHIFT" =>
        match stk with | _ :: _ :: r => some (.any :: r, alt) | _ => none
    | "OP_SPLIT" =>
        match stk with | _ :: _ :: r => some (.any :: .any :: r, alt) | _ => none
    | "OP_WITHIN" =>
        match stk with | _ :: _ :: _ :: r => some (.minNum :: r, alt) | _ => none
    | "OP_CHECKMULTISIG" =>
        match checkAbsMultiSigFrame stk with
        | some rest => some (.minNum :: rest, alt)
        | none => none
    | "OP_CHECKMULTISIGVERIFY" =>
        match checkAbsMultiSigFrame stk with
        | some rest => some (rest, alt)
        | none => none
    | "OP_PICK" =>
        match stk with
        | .exactNat d :: r =>
            match absPick? d r with
            | some a => some (a :: r, alt)
            | none => none
        | _ => none
    | "OP_ROLL" =>
        match stk with
        | .exactNat d :: r =>
            match absRemoveAt? d r with
            | some (a, r') => some (a :: r', alt)
            | none => none
        | _ => none
    | _ => none

/-- Wave 105 (F5): Parameterized single-opcode abstract transfer function for both strict
`requireMinNum = true` (nVersion=1) AND relaxed `requireMinNum = false` (Chronicle nVersion=2).
In relaxed mode, only numeric operand minimality is waived; untouched lower stack slots are
NEVER modified (fixing the F5 whole-stack `.any → .minNum` over-approximation). -/
def checkBsvStaticOpcodeFor (requireMinNum : Bool) (code : String) (stk alt : List AbsSlot) :
    Option (List AbsSlot × List AbsSlot) :=
  if requireMinNum && !topAbsMinimal (numericOperandCount code) stk then none
  else checkBsvStaticOpcodeBody code stk alt

/-- Single-opcode abstract transfer function enforcing strict numeric `MINIMALDATA` and
BIP-147 `NULLDUMMY` at every opcode! -/
def checkBsvStaticOpcode (code : String) (stk alt : List AbsSlot) :
    Option (List AbsSlot × List AbsSlot) :=
  checkBsvStaticOpcodeFor true code stk alt

/-- Abstract transfer function for a non-`ifOp` `StackOp`. -/
def checkBsvStaticNonIf (op : StackOp) (stk alt : List AbsSlot) :
    Option (List AbsSlot × List AbsSlot) :=
  match op with
  | .push (.bigint i) => some ((if 0 ≤ i then .exactNat i.toNat else .minNum) :: stk, alt)
  | .push (.bool _) => some (.minNum :: stk, alt)
  | .push (.bytes bs) => some ((if isMinimalScriptNum bs then .minNum else .any) :: stk, alt)
  | .dup => match stk with | a :: r => some (a :: a :: r, alt) | _ => none
  | .drop => match stk with | _ :: r => some (r, alt) | _ => none
  | .swap => match stk with | a :: b :: r => some (b :: a :: r, alt) | _ => none
  | .nip => match stk with | a :: _ :: r => some (a :: r, alt) | _ => none
  | .over => match stk with | a :: b :: r => some (b :: a :: b :: r, alt) | _ => none
  | .rot => match stk with | a :: b :: c :: r => some (c :: a :: b :: r, alt) | _ => none
  | .tuck => match stk with | a :: b :: r => some (a :: b :: a :: r, alt) | _ => none
  | .pick d | .pickStruct d =>
      match absPick? d stk with | some a => some (a :: stk, alt) | none => none
  | .roll d =>
      match absRemoveAt? d stk with | some (a, r') => some (a :: r', alt) | none => none
  | .opcode code => checkBsvStaticOpcode code stk alt
  | .ifOp _ _ | .placeholder _ _ | .pushCodesepIndex | .rawBytes _ => none

/-- Abstract interpreter over `List SpannedOp` (joining `OP_IF`/`OP_ELSE` branches pointwise).
Wave 66 / Wave 78B: also rejects any `.leaf` with `nonMinimalDepth = true` (e.g. non-minimal
`OP_PICK`/`OP_ROLL` depth push like `02 01 00 79`) OR `nonMinimalPush = true` (e.g. `01 01` or `4c 01 42`). -/
def checkBsvStaticSpannedOps : List SpannedOp → List AbsSlot → List AbsSlot →
    Option (List AbsSlot × List AbsSlot)
  | [], stk, alt => some (stk, alt)
  | .leaf op _ _ nonMinDepth nonMinPush :: rest, stk, alt =>
      if nonMinDepth || nonMinPush then none
      else
        match checkBsvStaticNonIf op stk alt with
        | none => none
        | some (stk', alt') => checkBsvStaticSpannedOps rest stk' alt'
  | .ifOp thn els _ _ :: rest, stk, alt =>
      match stk with
      | [] => none
      | _ :: stk0 =>
          match checkBsvStaticSpannedOps thn stk0 alt with
          | none => none
          | some (stkT, altT) =>
              match els with
              | none =>
                  match joinAbsList? stkT stk0, joinAbsList? altT alt with
                  | some stkM, some altM => checkBsvStaticSpannedOps rest stkM altM
                  | _, _ => none
              | some elsB =>
                  match checkBsvStaticSpannedOps elsB stk0 alt with
                  | none => none
                  | some (stkE, altE) =>
                      match joinAbsList? stkT stkE, joinAbsList? altT altE with
                      | some stkM, some altM => checkBsvStaticSpannedOps rest stkM altM
                      | _, _ => none
termination_by sops _ _ => sizeOf sops
decreasing_by
  all_goals
    simp_wf
    omega

/-- Plain `List StackOp` wrapper for checking unspanned op lists (e.g. `pushTxLowSOps`). -/
def spanDummyOps : List StackOp → List SpannedOp
  | [] => []
  | .ifOp thn none :: rest =>
      .ifOp (spanDummyOps thn) none 0 0 :: spanDummyOps rest
  | .ifOp thn (some elsB) :: rest =>
      .ifOp (spanDummyOps thn) (some (spanDummyOps elsB)) 0 0 :: spanDummyOps rest
  | op :: rest => .leaf op 0 0 :: spanDummyOps rest
termination_by ops => sizeOf ops
decreasing_by
  all_goals
    simp_wf
    omega

def checkBsvStaticOps (ops : List StackOp) (stk alt : List AbsSlot) : Bool :=
  (checkBsvStaticSpannedOps (spanDummyOps ops) stk alt).isSome

/-! ## Part 3: Soundness of Static Checker & Minimal Auth-Only Residual -/

private theorem parseCheckMultiSigFrame_eq_withDummy (s : StackState) :
    match parseCheckMultiSigFrameWithDummy false s with
    | .error e => parseCheckMultiSigFrame s = .error e
    | .ok (sigs, pks, _dummy, s') => parseCheckMultiSigFrame s = .ok (sigs, pks, s') := by
  unfold parseCheckMultiSigFrameWithDummy parseCheckMultiSigFrame
  cases h1 : s.pop? with
  | none => rfl
  | some p1 =>
      rcases p1 with ⟨nVal, s1⟩
      simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte]
      cases h2 : asNonNegativeNatNum? nVal with
      | none => rfl
      | some n =>
          dsimp only
          cases h3 : popBytesN "OP_CHECKMULTISIG pubkeys" n s1 with
          | error e => rfl
          | ok p2 =>
              rcases p2 with ⟨pks, s2⟩
              dsimp only
              cases h4 : s2.pop? with
              | none => rfl
              | some p3 =>
                  rcases p3 with ⟨mVal, s3⟩
                  dsimp only
                  cases h5 : asNonNegativeNatNum? mVal with
                  | none => rfl
                  | some m =>
                      dsimp only
                      by_cases hGt : m > n
                      · simp only [hGt, ↓reduceIte]
                      · simp only [hGt, ↓reduceIte]
                        cases h6 : popBytesN "OP_CHECKMULTISIG signatures" m s3 with
                        | error e => rfl
                        | ok p4 =>
                            rcases p4 with ⟨ss, s4⟩
                            dsimp only
                            cases h7 : s4.pop? with
                            | none => rfl
                            | some p5 => rfl

private theorem parseCheckMultiSigFrameWithDummy_eq_false_of_frame (stk stk' : List AbsSlot) (s : StackState)
    (reqMin : Bool)
    (hCheck : checkAbsMultiSigFrame stk = some stk')
    (hRel : AbsStackRel stk s.stack) :
    parseCheckMultiSigFrameWithDummy reqMin s = parseCheckMultiSigFrameWithDummy false s := by
  unfold checkAbsMultiSigFrame at hCheck
  cases stk with
  | nil => cases hCheck
  | cons aN rest1 =>
      cases aN with
      | minNum | any => cases hCheck
      | exactNat n =>
          cases hS : s.stack with
          | nil => rw [hS] at hRel; exact False.elim hRel
          | cons vN vs1 =>
              rw [hS] at hRel
              have hVN : vN = .vBigint (Int.ofNat n) := hRel.1
              have hPop1 : s.pop? = some (.vBigint (Int.ofNat n), { s with stack := vs1 }) := by
                cases s; simp only at hS; subst hS; subst hVN; rfl
              unfold parseCheckMultiSigFrameWithDummy
              rw [hPop1]
              simp only [valueIsMinimalNum, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
              have hNatN : asNonNegativeNatNum? (.vBigint (Int.ofNat n)) = some n := asNonNegativeNatNum?_ofNat n
              rw [hNatN]; dsimp only at hCheck ⊢
              cases hPopA1 : popAbsN n rest1 with
              | none => rw [hPopA1] at hCheck; cases hCheck
              | some afterPK =>
                  rw [hPopA1] at hCheck
                  cases hPK : popBytesN "OP_CHECKMULTISIG pubkeys" n { s with stack := vs1 } with
                  | error e => rfl
                  | ok pPK =>
                      rcases pPK with ⟨pks, s2⟩
                      dsimp only
                      obtain ⟨hRel2, _⟩ := popBytesN_abs_sound _ n rest1 afterPK { s with stack := vs1 } s2 pks hPopA1 hPK hRel.2
                      cases afterPK with
                      | nil => cases hCheck
                      | cons aM rest2 =>
                          cases aM with
                          | minNum | any => cases hCheck
                          | exactNat m =>
                              by_cases hGt : m > n
                              · simp only [hGt, ↓reduceIte] at hCheck; cases hCheck
                              · cases hS2 : s2.stack with
                                | nil => rw [hS2] at hRel2; exact False.elim hRel2
                                | cons vM vs2 =>
                                    rw [hS2] at hRel2
                                    have hVM : vM = .vBigint (Int.ofNat m) := hRel2.1
                                    have hPop2 : s2.pop? = some (.vBigint (Int.ofNat m), { s2 with stack := vs2 }) := by
                                      cases s2; simp only at hS2; subst hS2; subst hVM; rfl
                                    rw [hPop2]
                                    simp only [Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]

/-- Minimal residual single-opcode alignment: **NO numeric `MINIMALDATA` and NO BIP-147 `NULLDUMMY`!**
Only requires ECDSA/sighash oracle agreement on `OP_CHECKSIG*` / `OP_CHECKMULTISIG*` and BIP-146
`NULLFAIL` on non-verify `OP_CHECKSIG` / `OP_CHECKMULTISIG`. -/
def BsvAuthOnlyOpcodeAligned (env : BsvConsensusEnv) (op : String) (s : StackState) : Prop :=
  (op = "OP_CHECKSIG" →
    ∀ pk sig rest, s.stack = .vBytes pk :: .vBytes sig :: rest →
      ANF.Eval.Crypto.checkSigTx s.preimage sig pk = txBoundVerifyOneSig env sig pk ∧
      (env.flags.requireNullFail = true → sig.size = 0 ∨ txBoundVerifyOneSig env sig pk = true)) ∧
  (op = "OP_CHECKSIGVERIFY" →
    ∀ pk sig rest, s.stack = .vBytes pk :: .vBytes sig :: rest →
      ANF.Eval.Crypto.checkSigTx s.preimage sig pk = txBoundVerifyOneSig env sig pk) ∧
  (op = "OP_CHECKMULTISIG" →
    ∀ sigs pubkeys dummy s', parseCheckMultiSigFrameWithDummy false s = .ok (sigs, pubkeys, dummy, s') →
      ANF.Eval.Crypto.checkMultiSigTx s.preimage sigs pubkeys = txBoundMatchMultiSig env sigs pubkeys ∧
      (env.flags.requireNullFail = true →
        sigs.all (fun sig => sig.size == 0) = true ∨ txBoundMatchMultiSig env sigs pubkeys = true)) ∧
  (op = "OP_CHECKMULTISIGVERIFY" →
    ∀ sigs pubkeys dummy s', parseCheckMultiSigFrameWithDummy false s = .ok (sigs, pubkeys, dummy, s') →
      ANF.Eval.Crypto.checkMultiSigTx s.preimage sigs pubkeys = txBoundMatchMultiSig env sigs pubkeys)

/-- Minimal trace-level auth-only alignment (zero numeric `MINIMALDATA` and zero `NULLDUMMY`!). -/
def BsvAuthOnlySpannedTraceAligned (env : BsvConsensusEnv) : List SpannedOp → StackState → Prop
  | [], _ => True
  | .ifOp thn els _ _ :: rest, s =>
      match s.pop? with
      | some (v, s') =>
          match asBool? v with
          | some true =>
              BsvAuthOnlySpannedTraceAligned env thn s' ∧
              match runBsvConsensusSpannedOpsAux env thn s' with
              | .ok (s'', env'') => BsvAuthOnlySpannedTraceAligned env'' rest s''
              | .error _ => True
          | some false =>
              match els with
              | none => BsvAuthOnlySpannedTraceAligned env rest s'
              | some elsB =>
                  BsvAuthOnlySpannedTraceAligned env elsB s' ∧
                  match runBsvConsensusSpannedOpsAux env elsB s' with
                  | .ok (s'', env'') => BsvAuthOnlySpannedTraceAligned env'' rest s''
                  | .error _ => True
          | none => True
      | none => True
  | .leaf op _ endOff _ _ :: rest, s =>
      (match op with
       | .opcode code => BsvAuthOnlyOpcodeAligned env code s
       | _ => True) ∧
      match stepNonIf op s with
      | .ok s' =>
          let env' :=
            match op with
            | .opcode "OP_CODESEPARATOR" => { env with codeSepOffset := endOff }
            | _ => env
          BsvAuthOnlySpannedTraceAligned env' rest s'
      | .error _ => True
termination_by sops _ => sizeOf sops
decreasing_by
  all_goals
    simp_wf
    omega

/-- Decidable check that a `List SpannedOp` contains NO `OP_CHECKSIG*` or `OP_CHECKMULTISIG*` opcodes. -/
def sopsHaveNoSigOps : List SpannedOp → Bool
  | [] => true
  | .leaf (.opcode code) _ _ _ _ :: rest =>
      (code != "OP_CHECKSIG" && code != "OP_CHECKSIGVERIFY" &&
       code != "OP_CHECKMULTISIG" && code != "OP_CHECKMULTISIGVERIFY") &&
      sopsHaveNoSigOps rest
  | .leaf _ _ _ _ _ :: rest => sopsHaveNoSigOps rest
  | .ifOp thn none _ _ :: rest => sopsHaveNoSigOps thn && sopsHaveNoSigOps rest
  | .ifOp thn (some elsB) _ _ :: rest =>
      sopsHaveNoSigOps thn && sopsHaveNoSigOps elsB && sopsHaveNoSigOps rest
termination_by sops => sizeOf sops
decreasing_by
  all_goals
    simp_wf
    omega

/-- Every sig-free script satisfies `BsvAuthOnlySpannedTraceAligned` AUTOMATICALLY (zero hypotheses!). -/
theorem bsvAuthOnly_of_noSigOps (env : BsvConsensusEnv) (sops : List SpannedOp) (s : StackState)
    (hNoSig : sopsHaveNoSigOps sops = true) :
    BsvAuthOnlySpannedTraceAligned env sops s := by
  suffices h : ∀ (n : Nat) (env : BsvConsensusEnv) (sops : List SpannedOp) (s : StackState),
      sizeOf sops ≤ n → sopsHaveNoSigOps sops = true → BsvAuthOnlySpannedTraceAligned env sops s by
    exact h (sizeOf sops) env sops s (Nat.le_refl _) hNoSig
  intro n
  refine Nat.strongRecOn n fun n ih => ?_
  intro env sops s hSz hNoSig
  cases sops with
  | nil => unfold BsvAuthOnlySpannedTraceAligned; trivial
  | cons sop rest =>
      have hRestLt : sizeOf rest < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
      cases sop with
      | ifOp thn els _ _ =>
          have hThnLt : sizeOf thn < n := by
            simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec] at hSz; omega
          unfold BsvAuthOnlySpannedTraceAligned
          cases s.pop? with
          | none => trivial
          | some p =>
              dsimp only
              cases asBool? p.1 with
              | none => trivial
              | some b =>
                  cases b with
                  | true =>
                      have hNoThn : sopsHaveNoSigOps thn = true ∧ sopsHaveNoSigOps rest = true := by
                        cases els with
                        | none => simp only [sopsHaveNoSigOps, Bool.and_eq_true] at hNoSig; exact hNoSig
                        | some elsB =>
                            simp only [sopsHaveNoSigOps, Bool.and_eq_true] at hNoSig
                            exact ⟨hNoSig.1.1, hNoSig.2⟩
                      refine ⟨ih _ hThnLt env thn p.2 (Nat.le_refl _) hNoThn.1, ?_⟩
                      cases runBsvConsensusSpannedOpsAux env thn p.2 with
                      | error _ => trivial
                      | ok p2 => exact ih _ hRestLt p2.2 rest p2.1 (Nat.le_refl _) hNoThn.2
                  | false =>
                      cases els with
                      | none =>
                          simp only [sopsHaveNoSigOps, Bool.and_eq_true] at hNoSig
                          exact ih _ hRestLt env rest p.2 (Nat.le_refl _) hNoSig.2
                      | some elsB =>
                          have hElsLt : sizeOf elsB < n := by
                            simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec, Option.some.sizeOf_spec] at hSz
                            omega
                          simp only [sopsHaveNoSigOps, Bool.and_eq_true] at hNoSig
                          refine ⟨ih _ hElsLt env elsB p.2 (Nat.le_refl _) hNoSig.1.2, ?_⟩
                          cases runBsvConsensusSpannedOpsAux env elsB p.2 with
                          | error _ => trivial
                          | ok p2 => exact ih _ hRestLt p2.2 rest p2.1 (Nat.le_refl _) hNoSig.2
      | leaf op _ endOff _ =>
          unfold BsvAuthOnlySpannedTraceAligned
          cases op with
          | opcode code =>
              simp only [sopsHaveNoSigOps, Bool.and_eq_true, bne_iff_ne] at hNoSig
              obtain ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, hR⟩ := hNoSig
              have hA : BsvAuthOnlyOpcodeAligned env code s :=
                ⟨fun h => absurd h h1, fun h => absurd h h2,
                 fun h => absurd h h3, fun h => absurd h h4⟩
              refine ⟨hA, ?_⟩
              cases stepNonIf (.opcode code) s with
              | error _ => trivial
              | ok s' => exact ih _ hRestLt _ rest s' (Nat.le_refl _) hR
          | push pv =>
              simp only [sopsHaveNoSigOps] at hNoSig
              refine ⟨trivial, ?_⟩
              cases stepNonIf (.push pv) s with
              | error _ => trivial
              | ok s' => exact ih _ hRestLt _ rest s' (Nat.le_refl _) hNoSig
          | dup =>
              simp only [sopsHaveNoSigOps] at hNoSig
              refine ⟨trivial, ?_⟩
              cases stepNonIf .dup s with
              | error _ => trivial
              | ok s' => exact ih _ hRestLt _ rest s' (Nat.le_refl _) hNoSig
          | swap =>
              simp only [sopsHaveNoSigOps] at hNoSig
              refine ⟨trivial, ?_⟩
              cases stepNonIf .swap s with
              | error _ => trivial
              | ok s' => exact ih _ hRestLt _ rest s' (Nat.le_refl _) hNoSig
          | roll d =>
              simp only [sopsHaveNoSigOps] at hNoSig
              refine ⟨trivial, ?_⟩
              cases stepNonIf (.roll d) s with
              | error _ => trivial
              | ok s' => exact ih _ hRestLt _ rest s' (Nat.le_refl _) hNoSig
          | pick d =>
              simp only [sopsHaveNoSigOps] at hNoSig
              refine ⟨trivial, ?_⟩
              cases stepNonIf (.pick d) s with
              | error _ => trivial
              | ok s' => exact ih _ hRestLt _ rest s' (Nat.le_refl _) hNoSig
          | pickStruct d =>
              simp only [sopsHaveNoSigOps] at hNoSig
              refine ⟨trivial, ?_⟩
              cases stepNonIf (.pickStruct d) s with
              | error _ => trivial
              | ok s' => exact ih _ hRestLt _ rest s' (Nat.le_refl _) hNoSig
          | drop =>
              simp only [sopsHaveNoSigOps] at hNoSig
              refine ⟨trivial, ?_⟩
              cases stepNonIf .drop s with
              | error _ => trivial
              | ok s' => exact ih _ hRestLt _ rest s' (Nat.le_refl _) hNoSig
          | nip =>
              simp only [sopsHaveNoSigOps] at hNoSig
              refine ⟨trivial, ?_⟩
              cases stepNonIf .nip s with
              | error _ => trivial
              | ok s' => exact ih _ hRestLt _ rest s' (Nat.le_refl _) hNoSig
          | over =>
              simp only [sopsHaveNoSigOps] at hNoSig
              refine ⟨trivial, ?_⟩
              cases stepNonIf .over s with
              | error _ => trivial
              | ok s' => exact ih _ hRestLt _ rest s' (Nat.le_refl _) hNoSig
          | rot =>
              simp only [sopsHaveNoSigOps] at hNoSig
              refine ⟨trivial, ?_⟩
              cases stepNonIf .rot s with
              | error _ => trivial
              | ok s' => exact ih _ hRestLt _ rest s' (Nat.le_refl _) hNoSig
          | tuck =>
              simp only [sopsHaveNoSigOps] at hNoSig
              refine ⟨trivial, ?_⟩
              cases stepNonIf .tuck s with
              | error _ => trivial
              | ok s' => exact ih _ hRestLt _ rest s' (Nat.le_refl _) hNoSig
          | ifOp thn els =>
              simp only [sopsHaveNoSigOps] at hNoSig
              refine ⟨trivial, ?_⟩
              cases stepNonIf (.ifOp thn els) s with
              | error _ => trivial
              | ok s' => exact ih _ hRestLt _ rest s' (Nat.le_refl _) hNoSig
          | placeholder idx name =>
              simp only [sopsHaveNoSigOps] at hNoSig
              refine ⟨trivial, ?_⟩
              cases stepNonIf (.placeholder idx name) s with
              | error _ => trivial
              | ok s' => exact ih _ hRestLt _ rest s' (Nat.le_refl _) hNoSig
          | pushCodesepIndex =>
              simp only [sopsHaveNoSigOps] at hNoSig
              refine ⟨trivial, ?_⟩
              cases stepNonIf .pushCodesepIndex s with
              | error _ => trivial
              | ok s' => exact ih _ hRestLt _ rest s' (Nat.le_refl _) hNoSig
          | rawBytes bs =>
              simp only [sopsHaveNoSigOps] at hNoSig
              refine ⟨trivial, ?_⟩
              cases stepNonIf (.rawBytes bs) s with
              | error _ => trivial
              | ok s' => exact ih _ hRestLt _ rest s' (Nat.le_refl _) hNoSig

private theorem any_list_all_false_of_all {sigs : List ByteArray}
    (hAll : sigs.all (fun sig => sig.size == 0) = true) :
    sigs.any (fun sig => sig.size != 0) = false := by
  induction sigs with
  | nil => rfl
  | cons x xs ih =>
      simp only [List.all_cons, Bool.and_eq_true] at hAll
      simp only [List.any_cons, Bool.or_eq_false_iff]
      exact ⟨by simp [bne, hAll.1], ih hAll.2⟩

/-- Helper lemma for unary numeric opcodes via `liftIntUnary` producing minimal numeric values. -/
private theorem liftIntUnary_abs_sound (f : Int → Value)
    (hfMin : ∀ i, valueIsMinimalNum (f i) = true)
    (r : List AbsSlot) (alt : List AbsSlot) (a : AbsSlot) (s s' : StackState)
    (hRel : AbsStateRel (a :: r) alt s)
    (hRun : liftIntUnary s f = .ok s') :
    AbsStateRel (.minNum :: r) alt s' := by
  cases s with | mk vs al =>
  cases vs with | nil => exact False.elim hRel.1 | cons v vs' =>
  unfold liftIntUnary StackState.pop? StackState.push at hRun
  dsimp only at hRun
  cases hN : asNum? v with
  | none => rw [hN] at hRun; cases hRun
  | some n => rw [hN] at hRun; cases hRun; exact ⟨⟨hfMin n, hRel.1.2⟩, hRel.2⟩

private theorem popN_two (s : StackState) (v1 v2 : Value) (vs : List Value)
    (h : s.stack = v1 :: v2 :: vs) :
    popN s 2 = .ok ([v1, v2], { s with stack := vs }) := by
  cases s; simp only at h; subst h; rfl

private theorem popN_three (s : StackState) (v1 v2 v3 : Value) (vs : List Value)
    (h : s.stack = v1 :: v2 :: v3 :: vs) :
    popN s 3 = .ok ([v1, v2, v3], { s with stack := vs }) := by
  cases s; simp only at h; subst h; rfl

/-- Helper lemma for binary numeric opcodes via `liftIntBinNum` producing minimal numeric values. -/
private theorem liftIntBinNum_abs_sound (f : Int → Int → Value)
    (hfMin : ∀ a b, valueIsMinimalNum (f a b) = true)
    (r : List AbsSlot) (alt : List AbsSlot) (a b : AbsSlot) (s s' : StackState)
    (hRel : AbsStateRel (a :: b :: r) alt s)
    (hRun : liftIntBinNum s f = .ok s') :
    AbsStateRel (.minNum :: r) alt s' := by
  unfold AbsStateRel at hRel
  cases hS : s.stack with | nil => rw [hS] at hRel; exact False.elim hRel.1 | cons v1 vs1 =>
  cases hS1 : vs1 with | nil => rw [hS, hS1] at hRel; exact False.elim hRel.1.2 | cons v2 vs2 =>
  subst hS1
  rw [hS] at hRel
  unfold liftIntBinNum at hRun
  rw [popN_two s v1 v2 vs2 hS] at hRun
  dsimp only [StackState.push] at hRun
  cases h2 : asNum? v2 with
  | none => rw [h2] at hRun; cases hRun
  | some n2 =>
      rw [h2] at hRun
      cases h1 : asNum? v1 with
      | none => rw [h1] at hRun; cases hRun
      | some n1 => rw [h1] at hRun; cases hRun; exact ⟨⟨hfMin n2 n1, hRel.1.2.2⟩, hRel.2⟩

/-- Helper lemma for unary bytes opcodes via `liftBytesNumUnary` returning `.any`. -/
private theorem liftBytesNumUnary_abs_sound (f : ByteArray → Value) (r : List AbsSlot) (alt : List AbsSlot)
    (a : AbsSlot) (s s' : StackState)
    (hRel : AbsStateRel (a :: r) alt s)
    (hRun : liftBytesNumUnary s f = .ok s') :
    AbsStateRel (.any :: r) alt s' := by
  cases s with | mk vs al =>
  cases vs with | nil => exact False.elim hRel.1 | cons v vs' =>
  unfold liftBytesNumUnary StackState.pop? StackState.push at hRun
  dsimp only at hRun
  cases hB : asBytesNum? v with
  | none => rw [hB] at hRun; cases hRun
  | some bs => rw [hB] at hRun; cases hRun; exact ⟨⟨trivial, hRel.1.2⟩, hRel.2⟩

/-- Helper lemma for binary bytes opcodes via `liftBytesBin` returning `.any`. -/
private theorem liftBytesBin_abs_sound (f : ByteArray → ByteArray → Value)
    (r : List AbsSlot) (alt : List AbsSlot) (a b : AbsSlot) (s s' : StackState)
    (hRel : AbsStateRel (a :: b :: r) alt s)
    (hRun : liftBytesBin s f = .ok s') :
    AbsStateRel (.any :: r) alt s' := by
  unfold AbsStateRel at hRel
  cases hS : s.stack with | nil => rw [hS] at hRel; exact False.elim hRel.1 | cons v1 vs1 =>
  cases hS1 : vs1 with | nil => rw [hS, hS1] at hRel; exact False.elim hRel.1.2 | cons v2 vs2 =>
  subst hS1
  rw [hS] at hRel
  unfold liftBytesBin at hRun
  rw [popN_two s v1 v2 vs2 hS] at hRun
  dsimp only [StackState.push] at hRun
  cases h2 : asBytesNum? v2 with
  | none => rw [h2] at hRun; cases hRun
  | some b2 =>
      rw [h2] at hRun
      cases h1 : asBytesNum? v1 with
      | none => rw [h1] at hRun; cases hRun
      | some b1 => rw [h1] at hRun; cases hRun; exact ⟨⟨trivial, hRel.1.2.2⟩, hRel.2⟩

/-- Helper lemma for checked binary bytes opcodes via `liftBytesNumBinChecked` returning `.any`. -/
private theorem liftBytesNumBinChecked_abs_sound (f : ByteArray → ByteArray → EvalResult Value)
    (r : List AbsSlot) (alt : List AbsSlot) (a b : AbsSlot) (s s' : StackState)
    (hRel : AbsStateRel (a :: b :: r) alt s)
    (hRun : liftBytesNumBinChecked s f = .ok s') :
    AbsStateRel (.any :: r) alt s' := by
  unfold AbsStateRel at hRel
  cases hS : s.stack with | nil => rw [hS] at hRel; exact False.elim hRel.1 | cons v1 vs1 =>
  cases hS1 : vs1 with | nil => rw [hS, hS1] at hRel; exact False.elim hRel.1.2 | cons v2 vs2 =>
  subst hS1
  rw [hS] at hRel
  unfold liftBytesNumBinChecked at hRun
  rw [popN_two s v1 v2 vs2 hS] at hRun
  dsimp only [StackState.push] at hRun
  cases h2 : asBytesNum? v2 with
  | none => rw [h2] at hRun; cases hRun
  | some b2 =>
      rw [h2] at hRun
      cases h1 : asBytesNum? v1 with
      | none => rw [h1] at hRun; cases hRun
      | some b1 =>
          rw [h1] at hRun
          dsimp only at hRun
          cases hf : f b2 b1 with
          | error _ => rw [hf] at hRun; cases hRun
          | ok res => rw [hf] at hRun; cases hRun; exact ⟨⟨trivial, hRel.1.2.2⟩, hRel.2⟩

private theorem runCheckMultiSig_eq_full_of_frame (verifyOnly : Bool)
    (stk rest : List AbsSlot) (s : StackState)
    (hFrm : checkAbsMultiSigFrame stk = some rest)
    (hRel : AbsStackRel stk s.stack) :
    runCheckMultiSig verifyOnly s = runCheckMultiSigFull verifyOnly s := by
  unfold checkAbsMultiSigFrame at hFrm
  cases stk with
  | nil => cases hFrm
  | cons aN rest1 =>
      cases aN with
      | minNum | any => cases hFrm
      | exactNat n =>
          cases hS : s.stack with
          | nil => rw [hS] at hRel; exact False.elim hRel
          | cons vN vs1 =>
              rw [hS] at hRel
              have hVN : vN = .vBigint (Int.ofNat n) := hRel.1
              unfold runCheckMultiSig
              rw [hS, hVN]
              dsimp only
              rw [asNonNegativeNat?_ofNat]

set_option maxHeartbeats 400000 in
/-- Part 3 of single-opcode soundness (byte ops, within, multisig, pick/roll). -/
private theorem checkBsvStaticOpcode_sound_part3
    (env : BsvConsensusEnv) (code : String) (stk alt stk' alt' : List AbsSlot) (s : StackState)
    (hMin : env.flags.requireMinimalNum = true → topNumericOperandsMinimal (numericOperandCount code) s.stack = true)
    (hChk : checkBsvStaticOpcodeBody code stk alt = some (stk', alt'))
    (hRel : AbsStateRel stk alt s)
    (hAuth : BsvAuthOnlyOpcodeAligned env code s)
    (hNotPart1 :
      code ≠ "OP_NOP" ∧ code ≠ "OP_CODESEPARATOR" ∧
      code ≠ "OP_0" ∧ code ≠ "OP_1" ∧ code ≠ "OP_2" ∧ code ≠ "OP_3" ∧ code ≠ "OP_4" ∧
      code ≠ "OP_5" ∧ code ≠ "OP_6" ∧ code ≠ "OP_7" ∧ code ≠ "OP_8" ∧ code ≠ "OP_9" ∧
      code ≠ "OP_10" ∧ code ≠ "OP_11" ∧ code ≠ "OP_12" ∧ code ≠ "OP_13" ∧ code ≠ "OP_14" ∧
      code ≠ "OP_15" ∧ code ≠ "OP_16" ∧ code ≠ "OP_1NEGATE" ∧
      code ≠ "OP_TOALTSTACK" ∧ code ≠ "OP_FROMALTSTACK" ∧ code ≠ "OP_DUP" ∧ code ≠ "OP_DROP" ∧
      code ≠ "OP_VERIFY" ∧ code ≠ "OP_SWAP" ∧ code ≠ "OP_OVER" ∧ code ≠ "OP_ROT" ∧
      code ≠ "OP_NIP" ∧ code ≠ "OP_TUCK" ∧ code ≠ "OP_2DROP" ∧ code ≠ "OP_2DUP" ∧
      code ≠ "OP_2SWAP" ∧ code ≠ "OP_SIZE" ∧ code ≠ "OP_DEPTH" ∧
      code ≠ "OP_1ADD" ∧ code ≠ "OP_1SUB" ∧ code ≠ "OP_NEGATE" ∧ code ≠ "OP_ABS" ∧
      code ≠ "OP_2MUL" ∧ code ≠ "OP_2DIV" ∧ code ≠ "OP_BIN2NUM" ∧ code ≠ "OP_0NOTEQUAL" ∧
      code ≠ "OP_NOT" ∧ code ≠ "OP_SHA256" ∧ code ≠ "OP_HASH160" ∧ code ≠ "OP_HASH256" ∧
      code ≠ "OP_RIPEMD160" ∧ code ≠ "OP_INVERT" ∧ code ≠ "OP_ADD" ∧ code ≠ "OP_SUB" ∧
      code ≠ "OP_MUL" ∧ code ≠ "OP_MIN" ∧ code ≠ "OP_MAX" ∧ code ≠ "OP_BOOLAND" ∧
      code ≠ "OP_BOOLOR" ∧ code ≠ "OP_NUMEQUAL" ∧ code ≠ "OP_NUMNOTEQUAL" ∧
      code ≠ "OP_LESSTHAN" ∧ code ≠ "OP_GREATERTHAN" ∧ code ≠ "OP_LESSTHANOREQUAL" ∧
      code ≠ "OP_GREATERTHANOREQUAL")
    (hNotPart2 :
      code ≠ "OP_DIV" ∧ code ≠ "OP_MOD" ∧ code ≠ "OP_LSHIFTNUM" ∧ code ≠ "OP_RSHIFTNUM" ∧
      code ≠ "OP_CHECKSIG" ∧ code ≠ "OP_EQUAL" ∧ code ≠ "OP_EQUALVERIFY" ∧
      code ≠ "OP_NUMEQUALVERIFY" ∧ code ≠ "OP_CHECKSIGVERIFY") :
    OpcodeConsensusAligned env code s ∧
    (∀ s', runOpcode code s = .ok s' → AbsStateRel stk' alt' s') := by
  unfold checkBsvStaticOpcodeBody at hChk
  have hMultiAlign :
          ∀ (verifyOnly : Bool) (rest : List AbsSlot),
            code = (if verifyOnly then "OP_CHECKMULTISIGVERIFY" else "OP_CHECKMULTISIG") →
            checkAbsMultiSigFrame stk = some rest →
            runBsvConsensusMultiSig env verifyOnly s = runOpcode code s := by
        intro verifyOnly rest hCode hFrm
        have hDummy := checkAbsMultiSigFrame_sound stk rest s hFrm hRel.1
        have hBase : runOpcode code s = runCheckMultiSigFull verifyOnly s := by
          cases verifyOnly <;> subst hCode <;>
            exact runCheckMultiSig_eq_full_of_frame _ stk rest s hFrm hRel.1
        rw [hBase]
        unfold runBsvConsensusMultiSig runCheckMultiSigFull
        have hPF := parseCheckMultiSigFrame_eq_withDummy s
        have hMinEq := parseCheckMultiSigFrameWithDummy_eq_false_of_frame stk rest s env.flags.requireMinimalNum hFrm hRel.1
        rw [hMinEq]
        cases hP : parseCheckMultiSigFrameWithDummy false s with
        | error e => rw [hP] at hPF; rw [hPF]
        | ok tup =>
            rcases tup with ⟨sigs, pubkeys, dummy, s'⟩
            rw [hP] at hPF; rw [hPF]
            obtain ⟨hIsNull, _, _⟩ := hDummy false sigs pubkeys dummy s' hP
            simp only [hIsNull, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
            cases verifyOnly with
            | false =>
                obtain ⟨hEq, hNF⟩ := hAuth.2.2.1 hCode sigs pubkeys dummy s' hP
                rw [hEq]
                cases hOk : txBoundMatchMultiSig env sigs pubkeys with
                | true => rfl
                | false =>
                    simp only [Bool.false_eq_true, ↓reduceIte]
                    cases hFlag : env.flags.requireNullFail with
                    | false => rfl
                    | true =>
                        rcases hNF hFlag with hAllZ | hT
                        · simp [any_list_all_false_of_all hAllZ]
                        · rw [hOk] at hT; cases hT
            | true =>
                have hEq := hAuth.2.2.2 hCode sigs pubkeys dummy s' hP
                rw [hEq]
                cases hOk : txBoundMatchMultiSig env sigs pubkeys with
                | true => rfl
                | false => simp
  have hAlignOfNotCMS : code ≠ "OP_CHECKMULTISIG" → code ≠ "OP_CHECKMULTISIGVERIFY" →
      OpcodeConsensusAligned env code s := fun hN1 hN2 =>
    ⟨hMin, hAuth.1, hAuth.2.1, fun h => h.elim (fun h1 => absurd h1 hN1) (fun h2 => absurd h2 hN2)⟩
  by_cases hc : code = "OP_CAT"
  · subst hc; cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    exact liftBytesBin_abs_sound _ r alt a b s s' hRel hRun
  by_cases hc : code = "OP_AND" ∨ code = "OP_OR" ∨ code = "OP_XOR"
  · rcases hc with rfl | rfl | rfl <;>
    (cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
     cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩;
     exact liftBytesNumBinChecked_abs_sound _ r alt a b s s' hRel hRun)
  by_cases hc : code = "OP_NUM2BIN"
  · subst hc; cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    unfold AbsStateRel at hRel
    cases hS : s.stack with | nil => rw [hS] at hRel; exact False.elim hRel.1 | cons va vs1 =>
    cases hS1 : vs1 with | nil => rw [hS, hS1] at hRel; exact False.elim hRel.1.2 | cons vb vs2 =>
    subst hS1; rw [hS] at hRel
    unfold runOpcode at hRun; rw [popN_two s va vb vs2 hS] at hRun; dsimp only [StackState.push] at hRun
    cases h2 : asNum? vb <;> cases h1 : asNum? va <;> simp [h2, h1] at hRun
    split at hRun
    · cases hRun
    · cases hEnc : num2binEncode? _ _ with
      | none => rw [hEnc] at hRun; cases hRun
      | some enc => rw [hEnc] at hRun; cases hRun; exact ⟨⟨trivial, hRel.1.2.2⟩, hRel.2⟩
  by_cases hc : code = "OP_LSHIFT" ∨ code = "OP_RSHIFT"
  · rcases hc with rfl | rfl <;>
    (cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
     cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩;
     unfold AbsStateRel at hRel;
     cases hS : s.stack with | nil => rw [hS] at hRel; exact False.elim hRel.1 | cons va vs1 =>
     cases hS1 : vs1 with | nil => rw [hS, hS1] at hRel; exact False.elim hRel.1.2 | cons vb vs2 =>
     subst hS1; rw [hS] at hRel;
     unfold runOpcode at hRun; rw [popN_two s va vb vs2 hS] at hRun; dsimp only [StackState.push] at hRun;
     cases h2 : asBytesNum? vb <;> cases h1 : asNum? va <;> simp [h2, h1] at hRun;
     split at hRun <;> cases hRun;
     exact ⟨⟨trivial, hRel.1.2.2⟩, hRel.2⟩)
  by_cases hc : code = "OP_SPLIT"
  · subst hc; cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    unfold AbsStateRel at hRel
    cases hS : s.stack with | nil => rw [hS] at hRel; exact False.elim hRel.1 | cons va vs1 =>
    cases hS1 : vs1 with | nil => rw [hS, hS1] at hRel; exact False.elim hRel.1.2 | cons vb vs2 =>
    subst hS1; rw [hS] at hRel
    unfold runOpcode at hRun; rw [popN_two s va vb vs2 hS] at hRun; dsimp only [StackState.push] at hRun
    cases h2 : asBytesNum? vb <;> cases h1 : asNonNegativeNatNum? va <;> simp [h2, h1] at hRun
    split at hRun <;> cases hRun; exact ⟨⟨trivial, trivial, hRel.1.2.2⟩, hRel.2⟩
  by_cases hc : code = "OP_WITHIN"
  · subst hc; cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r2 => cases r2 with | nil => cases hChk | cons c r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    unfold AbsStateRel at hRel
    cases hS : s.stack with | nil => rw [hS] at hRel; exact False.elim hRel.1 | cons va vs1 =>
    cases hS1 : vs1 with | nil => rw [hS, hS1] at hRel; exact False.elim hRel.1.2 | cons vb vs2 =>
    cases hS2 : vs2 with | nil => rw [hS, hS1, hS2] at hRel; exact False.elim hRel.1.2.2 | cons vc vs3 =>
    subst hS1; subst hS2; rw [hS] at hRel
    unfold runOpcode at hRun; rw [popN_three s va vb vc vs3 hS] at hRun; dsimp only [StackState.push] at hRun
    cases h3 : asNum? vc <;> cases h2 : asNum? vb <;> cases h1 : asNum? va <;> simp [h3, h2, h1] at hRun
    subst hRun; exact ⟨⟨rfl, hRel.1.2.2.2⟩, hRel.2⟩
  by_cases hc : code = "OP_CHECKMULTISIG"
  · subst hc
    cases hFrm : checkAbsMultiSigFrame stk with
    | none => rw [hFrm] at hChk; cases hChk
    | some rest =>
        rw [hFrm] at hChk; cases hChk
        have hCMS := hMultiAlign false rest rfl hFrm
        refine ⟨⟨hMin, hAuth.1, hAuth.2.1, fun _ => hCMS⟩, fun s' hRun => ?_⟩
        have hBase : runOpcode "OP_CHECKMULTISIG" s = runCheckMultiSigFull false s :=
          runCheckMultiSig_eq_full_of_frame false stk rest s hFrm hRel.1
        rw [hBase] at hRun; unfold runCheckMultiSigFull at hRun
        have hPF := parseCheckMultiSigFrame_eq_withDummy s
        cases hP : parseCheckMultiSigFrameWithDummy false s with
        | error e => rw [hP] at hPF; rw [hPF] at hRun; cases hRun
        | ok tup =>
            rcases tup with ⟨sigs, pubkeys, dummy, sMid⟩
            rw [hP] at hPF; rw [hPF] at hRun
            simp only [Bool.false_eq_true, ↓reduceIte] at hRun
            cases hRun
            obtain ⟨_, hRMid, hAMid⟩ := checkAbsMultiSigFrame_sound stk rest s hFrm hRel.1 false sigs pubkeys dummy sMid hP
            exact ⟨⟨rfl, hRMid⟩, by dsimp only [StackState.push]; rw [hAMid]; exact hRel.2⟩
  by_cases hc : code = "OP_CHECKMULTISIGVERIFY"
  · subst hc
    cases hFrm : checkAbsMultiSigFrame stk with
    | none => rw [hFrm] at hChk; cases hChk
    | some rest =>
        rw [hFrm] at hChk
        simp only [Option.some.injEq, Prod.mk.injEq] at hChk
        rcases hChk with ⟨rfl, rfl⟩
        have hCMS := hMultiAlign true rest rfl hFrm
        refine ⟨⟨hMin, hAuth.1, hAuth.2.1, fun _ => hCMS⟩, fun s' hRun => ?_⟩
        have hBase : runOpcode "OP_CHECKMULTISIGVERIFY" s = runCheckMultiSigFull true s :=
          runCheckMultiSig_eq_full_of_frame true stk rest s hFrm hRel.1
        rw [hBase] at hRun; unfold runCheckMultiSigFull at hRun
        have hPF := parseCheckMultiSigFrame_eq_withDummy s
        cases hP : parseCheckMultiSigFrameWithDummy false s with
        | error e => rw [hP] at hPF; rw [hPF] at hRun; cases hRun
        | ok tup =>
            rcases tup with ⟨sigs, pubkeys, dummy, sMid⟩
            rw [hP] at hPF; rw [hPF] at hRun
            simp only [↓reduceIte] at hRun
            split at hRun
            · simp only [Except.ok.injEq] at hRun; subst hRun
              obtain ⟨_, hRMid, hAMid⟩ := checkAbsMultiSigFrame_sound stk rest s hFrm hRel.1 false sigs pubkeys dummy sMid hP
              exact ⟨hRMid, by rw [hAMid]; exact hRel.2⟩
            · cases hRun
  by_cases hc : code = "OP_PICK"
  · subst hc; cases stk with | nil => cases hChk | cons aD r =>
    cases aD with | minNum | any => cases hChk | exactNat d =>
    dsimp only at hChk
    cases hP : absPick? d r with
    | none => rw [hP] at hChk; cases hChk
    | some a =>
        rw [hP] at hChk; cases hChk
        refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
        cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons vD vs1 =>
        have hVD : vD = .vBigint (Int.ofNat d) := hRel.1.1
        subst hVD
        obtain ⟨hLt, hSat⟩ := absPick?_sound d r vs1 a hP hRel.1.2
        unfold runOpcode StackState.pop? at hRun
        dsimp only at hRun
        rw [asNonNegativeNat?_ofNat] at hRun
        dsimp only at hRun
        unfold applyPick StackState.push at hRun
        have hNotGe : ¬(d ≥ vs1.length) := by omega
        simp only [hNotGe, ↓reduceIte] at hRun
        cases hRun
        exact ⟨⟨hSat, hRel.1.2⟩, hRel.2⟩
  by_cases hc : code = "OP_ROLL"
  · subst hc; cases stk with | nil => cases hChk | cons aD r =>
    cases aD with | minNum | any => cases hChk | exactNat d =>
    dsimp only at hChk
    cases hR : absRemoveAt? d r with
    | none => rw [hR] at hChk; cases hChk
    | some pair =>
        rcases pair with ⟨a, r'⟩
        rw [hR] at hChk; cases hChk
        refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
        cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons vD vs1 =>
        have hVD : vD = .vBigint (Int.ofNat d) := hRel.1.1
        subst hVD
        obtain ⟨hLt, hSat, hRest⟩ := absRemoveAt?_sound d r vs1 a r' hR hRel.1.2
        unfold runOpcode StackState.pop? at hRun
        dsimp only at hRun
        rw [asNonNegativeNat?_ofNat] at hRun
        dsimp only at hRun
        unfold applyRoll at hRun
        have hNotGe : ¬(d ≥ vs1.length) := by omega
        simp only [hNotGe, ↓reduceIte] at hRun
        cases hRun
        exact ⟨⟨hSat, hRest⟩, hRel.2⟩
  simp_all

set_option maxHeartbeats 400000 in
/-- Part 2 of single-opcode soundness (binary div/mod/shift/checksig/equal/verify). -/
private theorem checkBsvStaticOpcode_sound_part2
    (env : BsvConsensusEnv) (code : String) (stk alt stk' alt' : List AbsSlot) (s : StackState)
    (hMin : env.flags.requireMinimalNum = true → topNumericOperandsMinimal (numericOperandCount code) s.stack = true)
    (hChk : checkBsvStaticOpcodeBody code stk alt = some (stk', alt'))
    (hRel : AbsStateRel stk alt s)
    (hAuth : BsvAuthOnlyOpcodeAligned env code s)
    (hNotPart1 :
      code ≠ "OP_NOP" ∧ code ≠ "OP_CODESEPARATOR" ∧
      code ≠ "OP_0" ∧ code ≠ "OP_1" ∧ code ≠ "OP_2" ∧ code ≠ "OP_3" ∧ code ≠ "OP_4" ∧
      code ≠ "OP_5" ∧ code ≠ "OP_6" ∧ code ≠ "OP_7" ∧ code ≠ "OP_8" ∧ code ≠ "OP_9" ∧
      code ≠ "OP_10" ∧ code ≠ "OP_11" ∧ code ≠ "OP_12" ∧ code ≠ "OP_13" ∧ code ≠ "OP_14" ∧
      code ≠ "OP_15" ∧ code ≠ "OP_16" ∧ code ≠ "OP_1NEGATE" ∧
      code ≠ "OP_TOALTSTACK" ∧ code ≠ "OP_FROMALTSTACK" ∧ code ≠ "OP_DUP" ∧ code ≠ "OP_DROP" ∧
      code ≠ "OP_VERIFY" ∧ code ≠ "OP_SWAP" ∧ code ≠ "OP_OVER" ∧ code ≠ "OP_ROT" ∧
      code ≠ "OP_NIP" ∧ code ≠ "OP_TUCK" ∧ code ≠ "OP_2DROP" ∧ code ≠ "OP_2DUP" ∧
      code ≠ "OP_2SWAP" ∧ code ≠ "OP_SIZE" ∧ code ≠ "OP_DEPTH" ∧
      code ≠ "OP_1ADD" ∧ code ≠ "OP_1SUB" ∧ code ≠ "OP_NEGATE" ∧ code ≠ "OP_ABS" ∧
      code ≠ "OP_2MUL" ∧ code ≠ "OP_2DIV" ∧ code ≠ "OP_BIN2NUM" ∧ code ≠ "OP_0NOTEQUAL" ∧
      code ≠ "OP_NOT" ∧ code ≠ "OP_SHA256" ∧ code ≠ "OP_HASH160" ∧ code ≠ "OP_HASH256" ∧
      code ≠ "OP_RIPEMD160" ∧ code ≠ "OP_INVERT" ∧ code ≠ "OP_ADD" ∧ code ≠ "OP_SUB" ∧
      code ≠ "OP_MUL" ∧ code ≠ "OP_MIN" ∧ code ≠ "OP_MAX" ∧ code ≠ "OP_BOOLAND" ∧
      code ≠ "OP_BOOLOR" ∧ code ≠ "OP_NUMEQUAL" ∧ code ≠ "OP_NUMNOTEQUAL" ∧
      code ≠ "OP_LESSTHAN" ∧ code ≠ "OP_GREATERTHAN" ∧ code ≠ "OP_LESSTHANOREQUAL" ∧
      code ≠ "OP_GREATERTHANOREQUAL") :
    OpcodeConsensusAligned env code s ∧
    (∀ s', runOpcode code s = .ok s' → AbsStateRel stk' alt' s') := by
  have hAlignOfNotCMS : code ≠ "OP_CHECKMULTISIG" → code ≠ "OP_CHECKMULTISIGVERIFY" →
      OpcodeConsensusAligned env code s := fun hN1 hN2 =>
    ⟨hMin, hAuth.1, hAuth.2.1, fun h => h.elim (fun h1 => absurd h1 hN1) (fun h2 => absurd h2 hN2)⟩
  by_cases h1 : code = "OP_DIV" ∨ code = "OP_MOD"
  · unfold checkBsvStaticOpcodeBody at hChk
    rcases h1 with rfl | rfl <;>
    (cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
     cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩;
     unfold AbsStateRel at hRel;
     cases hS : s.stack with | nil => rw [hS] at hRel; exact False.elim hRel.1 | cons va vs1 =>
     cases hS1 : vs1 with | nil => rw [hS, hS1] at hRel; exact False.elim hRel.1.2 | cons vb vs2 =>
     subst hS1; rw [hS] at hRel;
     unfold runOpcode at hRun; rw [popN_two s va vb vs2 hS] at hRun; dsimp only [StackState.push] at hRun;
     cases h2 : asNum? vb <;> cases h1' : asNum? va <;> simp [h2, h1'] at hRun;
     split at hRun <;> cases hRun;
     exact ⟨⟨rfl, hRel.1.2.2⟩, hRel.2⟩)
  by_cases h2 : code = "OP_LSHIFTNUM" ∨ code = "OP_RSHIFTNUM"
  · unfold checkBsvStaticOpcodeBody at hChk
    rcases h2 with rfl | rfl <;>
    (cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
     cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩;
     unfold AbsStateRel at hRel;
     cases hS : s.stack with | nil => rw [hS] at hRel; exact False.elim hRel.1 | cons va vs1 =>
     cases hS1 : vs1 with | nil => rw [hS, hS1] at hRel; exact False.elim hRel.1.2 | cons vb vs2 =>
     subst hS1; rw [hS] at hRel;
     unfold runOpcode at hRun; rw [popN_two s va vb vs2 hS] at hRun; dsimp only [StackState.push] at hRun;
     cases h2' : asNum? vb <;> cases h1' : asNum? va <;> simp [h2', h1'] at hRun;
     split at hRun <;> cases hRun;
     exact ⟨⟨rfl, hRel.1.2.2⟩, hRel.2⟩)
  by_cases h3 : code = "OP_CHECKSIG"
  · subst h3; unfold checkBsvStaticOpcodeBody at hChk
    cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    unfold AbsStateRel at hRel
    cases hS : s.stack with | nil => rw [hS] at hRel; exact False.elim hRel.1 | cons va vs1 =>
    cases hS1 : vs1 with | nil => rw [hS, hS1] at hRel; exact False.elim hRel.1.2 | cons vb vs2 =>
    subst hS1; rw [hS] at hRel
    unfold runOpcode at hRun; rw [popN_two s va vb vs2 hS] at hRun; dsimp only [StackState.push] at hRun
    cases h2' : asBytes? vb <;> cases h1' : asBytes? va <;> simp [h2', h1'] at hRun
    subst hRun; exact ⟨⟨rfl, hRel.1.2.2⟩, hRel.2⟩
  by_cases h4 : code = "OP_EQUAL"
  · subst h4; unfold checkBsvStaticOpcodeBody at hChk
    cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    unfold AbsStateRel at hRel
    cases hS : s.stack with | nil => rw [hS] at hRel; exact False.elim hRel.1 | cons va vs1 =>
    cases hS1 : vs1 with | nil => rw [hS, hS1] at hRel; exact False.elim hRel.1.2 | cons vb vs2 =>
    subst hS1; rw [hS] at hRel
    unfold runOpcode at hRun; rw [popN_two s va vb vs2 hS] at hRun; dsimp only [StackState.push] at hRun
    cases hRun; exact ⟨⟨rfl, hRel.1.2.2⟩, hRel.2⟩
  by_cases h5 : code = "OP_EQUALVERIFY"
  · subst h5; unfold checkBsvStaticOpcodeBody at hChk
    cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    unfold AbsStateRel at hRel
    cases hS : s.stack with | nil => rw [hS] at hRel; exact False.elim hRel.1 | cons va vs1 =>
    cases hS1 : vs1 with | nil => rw [hS, hS1] at hRel; exact False.elim hRel.1.2 | cons vb vs2 =>
    subst hS1; rw [hS] at hRel
    unfold runOpcode at hRun; rw [popN_two s va vb vs2 hS] at hRun; dsimp only at hRun
    have hIte : ∀ (c : Bool) (a b : EvalResult StackState),
        (if c = true then a else b) = .ok s' → a = .ok s' ∨ b = .ok s' := by
      intro c a b h; cases c <;> simp at h
      · exact Or.inr h
      · exact Or.inl h
    rcases hIte _ _ _ hRun with hOk | hErr
    · cases hOk; exact ⟨hRel.1.2.2, hRel.2⟩
    · cases hErr
  by_cases h6 : code = "OP_NUMEQUALVERIFY"
  · subst h6; unfold checkBsvStaticOpcodeBody at hChk
    cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    unfold AbsStateRel at hRel
    cases hS : s.stack with | nil => rw [hS] at hRel; exact False.elim hRel.1 | cons va vs1 =>
    cases hS1 : vs1 with | nil => rw [hS, hS1] at hRel; exact False.elim hRel.1.2 | cons vb vs2 =>
    subst hS1; rw [hS] at hRel
    unfold runOpcode at hRun; rw [popN_two s va vb vs2 hS] at hRun; dsimp only at hRun
    cases h2' : asNum? vb <;> cases h1' : asNum? va <;> simp [h2', h1'] at hRun
    split at hRun <;> cases hRun; exact ⟨hRel.1.2.2, hRel.2⟩
  by_cases h7 : code = "OP_CHECKSIGVERIFY"
  · subst h7; unfold checkBsvStaticOpcodeBody at hChk
    cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    unfold AbsStateRel at hRel
    cases hS : s.stack with | nil => rw [hS] at hRel; exact False.elim hRel.1 | cons va vs1 =>
    cases hS1 : vs1 with | nil => rw [hS, hS1] at hRel; exact False.elim hRel.1.2 | cons vb vs2 =>
    subst hS1; rw [hS] at hRel
    unfold runOpcode at hRun; rw [popN_two s va vb vs2 hS] at hRun; dsimp only at hRun
    cases h2' : asBytes? vb <;> cases h1' : asBytes? va <;> simp [h2', h1'] at hRun
    split at hRun <;> cases hRun; exact ⟨hRel.1.2.2, hRel.2⟩
  exact checkBsvStaticOpcode_sound_part3 env code stk alt stk' alt' s hMin hChk hRel hAuth hNotPart1
    ⟨fun h => h1 (Or.inl h), fun h => h1 (Or.inr h),
     fun h => h2 (Or.inl h), fun h => h2 (Or.inr h),
     h3, h4, h5, h6, h7⟩

set_option maxHeartbeats 400000 in
/-- Core single-opcode soundness theorem (Wave 105 F5: parameterized over both strict
`requireMinNum = true` and Chronicle v2 relaxed `requireMinNum = false`):
1. Guarantees `env.flags.requireMinimalNum = true → topNumericOperandsMinimal (numericOperandCount code) s.stack = true`,
2. Combines with `BsvAuthOnlyOpcodeAligned` to prove full `OpcodeConsensusAligned` (discharging
   `NULLDUMMY` automatically for `OP_CHECKMULTISIG*`), AND
3. Preserves `AbsStateRel` across `runOpcode code s = .ok s'`! -/
private theorem checkBsvStaticOpcodeFor_sound
    (requireMinNum : Bool)
    (env : BsvConsensusEnv) (code : String) (stk alt stk' alt' : List AbsSlot) (s : StackState)
    (hReqMin : env.flags.requireMinimalNum = true → requireMinNum = true)
    (hChk : checkBsvStaticOpcodeFor requireMinNum code stk alt = some (stk', alt'))
    (hRel : AbsStateRel stk alt s)
    (hAuth : BsvAuthOnlyOpcodeAligned env code s) :
    OpcodeConsensusAligned env code s ∧
    (∀ s', runOpcode code s = .ok s' → AbsStateRel stk' alt' s') := by
  unfold checkBsvStaticOpcodeFor at hChk
  have hSplit :
      (env.flags.requireMinimalNum = true → topNumericOperandsMinimal (numericOperandCount code) s.stack = true) ∧
      checkBsvStaticOpcodeBody code stk alt = some (stk', alt') := by
    cases requireMinNum with
    | false =>
        simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte] at hChk
        exact ⟨fun h => absurd (hReqMin h) (by decide), hChk⟩
    | true =>
        cases hTop : topAbsMinimal (numericOperandCount code) stk with
        | false => simp [hTop] at hChk
        | true =>
            simp only [hTop, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte] at hChk
            exact ⟨fun _ => topAbsMinimal_sound (numericOperandCount code) stk s.stack hTop hRel.1, hChk⟩
  obtain ⟨hMin, hChk⟩ := hSplit
  have hChkOrig := hChk
  unfold checkBsvStaticOpcodeBody at hChk
  have hAlignOfNotCMS : code ≠ "OP_CHECKMULTISIG" → code ≠ "OP_CHECKMULTISIGVERIFY" →
      OpcodeConsensusAligned env code s := fun hN1 hN2 =>
    ⟨hMin, hAuth.1, hAuth.2.1, fun h => h.elim (fun h1 => absurd h1 hN1) (fun h2 => absurd h2 hN2)⟩
  -- Explicit dispatch on concrete `code` literals so `runOpcode` reduces in 1 step per case!
  by_cases hc1 : code = "OP_NOP" ∨ code = "OP_CODESEPARATOR"
  · rcases hc1 with rfl | rfl <;>
    (cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩;
     simp [runOpcode] at hRun; subst hRun; exact hRel)
  by_cases hc2 : code = "OP_0" ∨ code = "OP_1" ∨
      code = "OP_2" ∨ code = "OP_3" ∨ code = "OP_4" ∨ code = "OP_5" ∨ code = "OP_6" ∨
      code = "OP_7" ∨ code = "OP_8" ∨ code = "OP_9" ∨ code = "OP_10" ∨ code = "OP_11" ∨
      code = "OP_12" ∨ code = "OP_13" ∨ code = "OP_14" ∨ code = "OP_15" ∨ code = "OP_16" ∨
      code = "OP_1NEGATE"
  · rcases hc2 with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    (cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩;
     simp [runOpcode, StackState.push] at hRun; subst hRun; exact ⟨⟨rfl, hRel.1⟩, hRel.2⟩)
  by_cases hc3 : code = "OP_TOALTSTACK"
  · subst hc3; cases stk with | nil => cases hChk | cons a r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons v vs' =>
    simp [runOpcode, StackState.pop?] at hRun; subst hRun; exact ⟨hRel.1.2, ⟨hRel.1.1, hRel.2⟩⟩
  by_cases hc4 : code = "OP_FROMALTSTACK"
  · subst hc4; cases alt with | nil => cases hChk | cons a r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    cases s with | mk vs al => cases al with | nil => exact False.elim hRel.2 | cons v al' =>
    simp [runOpcode, StackState.push] at hRun; subst hRun; exact ⟨⟨hRel.2.1, hRel.1⟩, hRel.2.2⟩
  by_cases hc5 : code = "OP_DUP"
  · subst hc5; cases stk with | nil => cases hChk | cons a r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons v vs' =>
    simp [runOpcode, applyDup, StackState.push] at hRun; subst hRun; exact ⟨⟨hRel.1.1, hRel.1.1, hRel.1.2⟩, hRel.2⟩
  by_cases hc6 : code = "OP_DROP"
  · subst hc6; cases stk with | nil => cases hChk | cons _ r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons v vs' =>
    simp [runOpcode, applyDrop] at hRun; subst hRun; exact ⟨hRel.1.2, hRel.2⟩
  by_cases hc7 : code = "OP_VERIFY"
  · subst hc7; cases stk with | nil => cases hChk | cons _ r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons v vs' =>
    simp [runOpcode, StackState.pop?] at hRun
    cases hB : asBool? v with
    | none => rw [hB] at hRun; cases hRun
    | some b => rw [hB] at hRun; cases b with | false => cases hRun | true => cases hRun; exact ⟨hRel.1.2, hRel.2⟩
  by_cases hc8 : code = "OP_SWAP"
  · subst hc8; cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va vs1 =>
    cases vs1 with | nil => exact False.elim hRel.1.2 | cons vb vs2 =>
    simp [runOpcode, applySwap] at hRun; subst hRun; exact ⟨⟨hRel.1.2.1, hRel.1.1, hRel.1.2.2⟩, hRel.2⟩
  by_cases hc9 : code = "OP_OVER"
  · subst hc9; cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va vs1 =>
    cases vs1 with | nil => exact False.elim hRel.1.2 | cons vb vs2 =>
    simp [runOpcode, applyOver] at hRun; subst hRun; exact ⟨⟨hRel.1.2.1, hRel.1.1, hRel.1.2.1, hRel.1.2.2⟩, hRel.2⟩
  by_cases hc10 : code = "OP_ROT"
  · subst hc10; cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r2 => cases r2 with | nil => cases hChk | cons c r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va vs1 =>
    cases vs1 with | nil => exact False.elim hRel.1.2 | cons vb vs2 =>
    cases vs2 with | nil => exact False.elim hRel.1.2.2 | cons vc vs3 =>
    simp [runOpcode, applyRot] at hRun; subst hRun; exact ⟨⟨hRel.1.2.2.1, hRel.1.1, hRel.1.2.1, hRel.1.2.2.2⟩, hRel.2⟩
  by_cases hc11 : code = "OP_NIP"
  · subst hc11; cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons _ r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va vs1 =>
    cases vs1 with | nil => exact False.elim hRel.1.2 | cons vb vs2 =>
    simp [runOpcode, applyNip] at hRun; subst hRun; exact ⟨⟨hRel.1.1, hRel.1.2.2⟩, hRel.2⟩
  by_cases hc12 : code = "OP_TUCK"
  · subst hc12; cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va vs1 =>
    cases vs1 with | nil => exact False.elim hRel.1.2 | cons vb vs2 =>
    simp [runOpcode, applyTuck] at hRun; subst hRun; exact ⟨⟨hRel.1.1, hRel.1.2.1, hRel.1.1, hRel.1.2.2⟩, hRel.2⟩
  by_cases hc13 : code = "OP_2DROP"
  · subst hc13; cases stk with | nil => cases hChk | cons _ r1 => cases r1 with | nil => cases hChk | cons _ r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons _ vs1 =>
    cases vs1 with | nil => exact False.elim hRel.1.2 | cons _ vs2 =>
    simp [runOpcode, applyDrop] at hRun; subst hRun; exact ⟨hRel.1.2.2, hRel.2⟩
  by_cases hc14 : code = "OP_2DUP"
  · subst hc14; cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons _ vs1 =>
    cases vs1 with | nil => exact False.elim hRel.1.2 | cons _ vs2 =>
    simp [runOpcode, applyOver] at hRun; subst hRun; exact ⟨⟨hRel.1.1, hRel.1.2.1, hRel.1.1, hRel.1.2.1, hRel.1.2.2⟩, hRel.2⟩
  by_cases hc15 : code = "OP_2SWAP"
  · subst hc15; cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r2 => cases r2 with | nil => cases hChk | cons c r3 => cases r3 with | nil => cases hChk | cons d r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons _ vs1 =>
    cases vs1 with | nil => exact False.elim hRel.1.2 | cons _ vs2 =>
    cases vs2 with | nil => exact False.elim hRel.1.2.2 | cons _ vs3 =>
    cases vs3 with | nil => exact False.elim hRel.1.2.2.2 | cons _ vs4 =>
    simp [runOpcode, apply2Swap] at hRun; subst hRun; exact ⟨⟨hRel.1.2.2.1, hRel.1.2.2.2.1, hRel.1.1, hRel.1.2.1, hRel.1.2.2.2.2⟩, hRel.2⟩
  by_cases hc16 : code = "OP_SIZE"
  · subst hc16; cases stk with | nil => cases hChk | cons a r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va vs1 =>
    simp [runOpcode] at hRun
    cases hB : asBytesNum? va with
    | none => rw [hB] at hRun; cases hRun
    | some bs => rw [hB] at hRun; cases hRun; exact ⟨⟨rfl, hRel.1.1, hRel.1.2⟩, hRel.2⟩
  by_cases hc17 : code = "OP_DEPTH"
  · subst hc17; cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    simp [runOpcode, StackState.push] at hRun; subst hRun
    exact ⟨⟨congrArg (fun n => Value.vBigint (Int.ofNat n)) (AbsStackRel.length_eq hRel.1).symm, hRel.1⟩, hRel.2⟩
  by_cases hc18 : code = "OP_1ADD" ∨ code = "OP_1SUB" ∨ code = "OP_NEGATE" ∨ code = "OP_ABS" ∨ code = "OP_2MUL" ∨ code = "OP_2DIV"
  · rcases hc18 with rfl | rfl | rfl | rfl | rfl | rfl <;>
    (cases stk with | nil => cases hChk | cons a r =>
     cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩;
     exact liftIntUnary_abs_sound _ (fun _ => rfl) r alt a s s' hRel hRun)
  by_cases hc19 : code = "OP_BIN2NUM"
  · subst hc19; cases stk with | nil => cases hChk | cons a r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va vs1 =>
    unfold runOpcode StackState.pop? StackState.push at hRun; dsimp only at hRun
    cases hB : asBytes? va with
    | some b => rw [hB] at hRun; cases hRun; exact ⟨⟨rfl, hRel.1.2⟩, hRel.2⟩
    | none =>
        rw [hB] at hRun
        cases va with
        | vBigint i => cases hRun; exact ⟨⟨rfl, hRel.1.2⟩, hRel.2⟩
        | vBool b => cases hRun; exact ⟨⟨rfl, hRel.1.2⟩, hRel.2⟩
        | _ => cases hRun
  by_cases hc20 : code = "OP_0NOTEQUAL"
  · subst hc20; cases stk with | nil => cases hChk | cons a r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va vs1 =>
    unfold runOpcode StackState.pop? StackState.push at hRun; dsimp only at hRun
    cases hN : asNum? va with
    | none => rw [hN] at hRun; cases hRun
    | some i => rw [hN] at hRun; cases hRun; exact ⟨⟨rfl, hRel.1.2⟩, hRel.2⟩
  by_cases hc21 : code = "OP_NOT"
  · subst hc21; cases stk with | nil => cases hChk | cons a r =>
    cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩
    cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va vs1 =>
    unfold runOpcode StackState.pop? StackState.push at hRun; dsimp only at hRun
    cases hB : asBool? va with
    | none => rw [hB] at hRun; cases hRun
    | some b => rw [hB] at hRun; cases hRun; exact ⟨⟨rfl, hRel.1.2⟩, hRel.2⟩
  by_cases hc22 : code = "OP_SHA256" ∨ code = "OP_HASH160" ∨ code = "OP_HASH256" ∨ code = "OP_RIPEMD160" ∨ code = "OP_INVERT"
  · rcases hc22 with rfl | rfl | rfl | rfl | rfl <;>
    (cases stk with | nil => cases hChk | cons a r =>
     cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩;
     exact liftBytesNumUnary_abs_sound _ r alt a s s' hRel hRun)
  by_cases hc23 : code = "OP_ADD" ∨ code = "OP_SUB" ∨ code = "OP_MUL" ∨
      code = "OP_MIN" ∨ code = "OP_MAX" ∨ code = "OP_BOOLAND" ∨ code = "OP_BOOLOR" ∨
      code = "OP_NUMEQUAL" ∨ code = "OP_NUMNOTEQUAL" ∨ code = "OP_LESSTHAN" ∨
      code = "OP_GREATERTHAN" ∨ code = "OP_LESSTHANOREQUAL" ∨ code = "OP_GREATERTHANOREQUAL"
  · rcases hc23 with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    (cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
     cases hChk; refine ⟨hAlignOfNotCMS (by decide) (by decide), fun s' hRun => ?_⟩;
     exact liftIntBinNum_abs_sound _ (fun _ _ => rfl) r alt a b s s' hRel hRun)
  exact checkBsvStaticOpcode_sound_part2 env code stk alt stk' alt' s hMin hChkOrig hRel hAuth (by simp_all)

private theorem checkBsvStaticOpcode_sound
    (env : BsvConsensusEnv) (code : String) (stk alt stk' alt' : List AbsSlot) (s : StackState)
    (hChk : checkBsvStaticOpcode code stk alt = some (stk', alt'))
    (hRel : AbsStateRel stk alt s)
    (hAuth : BsvAuthOnlyOpcodeAligned env code s) :
    OpcodeConsensusAligned env code s ∧
    (∀ s', runOpcode code s = .ok s' → AbsStateRel stk' alt' s') :=
  checkBsvStaticOpcodeFor_sound true env code stk alt stk' alt' s (fun _ => rfl) hChk hRel hAuth

private def opAuthAlignedProp (env : BsvConsensusEnv) (op : StackOp) (s : StackState) : Prop :=
  match op with | .opcode code => BsvAuthOnlyOpcodeAligned env code s | _ => True

private def opConsensusAlignedProp (env : BsvConsensusEnv) (op : StackOp) (s : StackState) : Prop :=
  match op with | .opcode code => OpcodeConsensusAligned env code s | .ifOp _ _ => False | _ => True

private theorem checkBsvStaticNonIf_sound
    (env : BsvConsensusEnv) (op : StackOp) (stk alt stk' alt' : List AbsSlot) (s : StackState)
    (hChk : checkBsvStaticNonIf op stk alt = some (stk', alt'))
    (hRel : AbsStateRel stk alt s)
    (hAuth : opAuthAlignedProp env op s) :
    opConsensusAlignedProp env op s ∧
    (∀ s', stepNonIf op s = .ok s' → AbsStateRel stk' alt' s') := by
  cases op with
  | opcode code =>
      exact checkBsvStaticOpcode_sound env code stk alt stk' alt' s hChk hRel hAuth
  | push pv =>
      cases pv with
      | bigint i =>
          cases hChk
          refine ⟨trivial, fun s' hRun => ?_⟩
          simp [stepNonIf, StackState.push] at hRun; subst hRun
          refine ⟨⟨?_, hRel.1⟩, hRel.2⟩
          by_cases hi : 0 ≤ i
          · simp only [hi, ↓reduceIte, AbsSlot.satisfies]
            exact congrArg Value.vBigint (Int.toNat_of_nonneg hi).symm
          · simp only [hi, ↓reduceIte, AbsSlot.satisfies]; rfl
      | bool b =>
          cases hChk
          refine ⟨trivial, fun s' hRun => ?_⟩
          simp [stepNonIf, StackState.push] at hRun; subst hRun
          exact ⟨⟨rfl, hRel.1⟩, hRel.2⟩
      | bytes bs =>
          cases hChk
          refine ⟨trivial, fun s' hRun => ?_⟩
          simp [stepNonIf, StackState.push] at hRun; subst hRun
          refine ⟨⟨?_, hRel.1⟩, hRel.2⟩
          cases hM : isMinimalScriptNum bs with
          | true => simp [AbsSlot.satisfies, valueIsMinimalNum, hM]
          | false => simp [AbsSlot.satisfies]
  | dup =>
      cases stk with | nil => cases hChk | cons a r =>
      cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
      cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va vs1 =>
      simp [stepNonIf, applyDup, StackState.push] at hRun; subst hRun; exact ⟨⟨hRel.1.1, hRel.1.1, hRel.1.2⟩, hRel.2⟩
  | drop =>
      cases stk with | nil => cases hChk | cons _ r =>
      cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
      cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va vs1 =>
      simp [stepNonIf, applyDrop] at hRun; subst hRun; exact ⟨hRel.1.2, hRel.2⟩
  | swap =>
      cases stk with | nil => cases hChk | cons a r1 =>
      cases r1 with | nil => cases hChk | cons b r =>
      cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
      cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va vs1 =>
      cases vs1 with | nil => exact False.elim hRel.1.2 | cons vb vs2 =>
      simp [stepNonIf, applySwap] at hRun; subst hRun; exact ⟨⟨hRel.1.2.1, hRel.1.1, hRel.1.2.2⟩, hRel.2⟩
  | nip =>
      cases stk with | nil => cases hChk | cons a r1 =>
      cases r1 with | nil => cases hChk | cons _ r =>
      cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
      cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va vs1 =>
      cases vs1 with | nil => exact False.elim hRel.1.2 | cons vb vs2 =>
      simp [stepNonIf, applyNip] at hRun; subst hRun; exact ⟨⟨hRel.1.1, hRel.1.2.2⟩, hRel.2⟩
  | over =>
      cases stk with | nil => cases hChk | cons a r1 =>
      cases r1 with | nil => cases hChk | cons b r =>
      cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
      cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va vs1 =>
      cases vs1 with | nil => exact False.elim hRel.1.2 | cons vb vs2 =>
      simp [stepNonIf, applyOver] at hRun; subst hRun; exact ⟨⟨hRel.1.2.1, hRel.1.1, hRel.1.2.1, hRel.1.2.2⟩, hRel.2⟩
  | rot =>
      cases stk with | nil => cases hChk | cons a r1 =>
      cases r1 with | nil => cases hChk | cons b r2 =>
      cases r2 with | nil => cases hChk | cons c r =>
      cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
      cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va vs1 =>
      cases vs1 with | nil => exact False.elim hRel.1.2 | cons vb vs2 =>
      cases vs2 with | nil => exact False.elim hRel.1.2.2 | cons vc vs3 =>
      simp [stepNonIf, applyRot] at hRun; subst hRun; exact ⟨⟨hRel.1.2.2.1, hRel.1.1, hRel.1.2.1, hRel.1.2.2.2⟩, hRel.2⟩
  | tuck =>
      cases stk with | nil => cases hChk | cons a r1 =>
      cases r1 with | nil => cases hChk | cons b r =>
      cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
      cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va vs1 =>
      cases vs1 with | nil => exact False.elim hRel.1.2 | cons vb vs2 =>
      simp [stepNonIf, applyTuck] at hRun; subst hRun; exact ⟨⟨hRel.1.1, hRel.1.2.1, hRel.1.1, hRel.1.2.2⟩, hRel.2⟩
  | pick d | pickStruct d =>
      unfold checkBsvStaticNonIf at hChk; dsimp only at hChk
      cases hP : absPick? d stk with
      | none => rw [hP] at hChk; cases hChk
      | some a =>
          rw [hP] at hChk; cases hChk
          refine ⟨trivial, fun s' hRun => ?_⟩
          obtain ⟨hLt, hSat⟩ := absPick?_sound d stk s.stack a hP hRel.1
          unfold stepNonIf applyPick applyPickStruct StackState.push at hRun
          have hNotGe : ¬(d ≥ s.stack.length) := by omega
          simp only [hNotGe, ↓reduceIte] at hRun
          cases hRun
          exact ⟨⟨hSat, hRel.1⟩, hRel.2⟩
  | roll d =>
      unfold checkBsvStaticNonIf at hChk; dsimp only at hChk
      cases hR : absRemoveAt? d stk with
      | none => rw [hR] at hChk; cases hChk
      | some pair =>
          rcases pair with ⟨a, r'⟩
          rw [hR] at hChk; cases hChk
          refine ⟨trivial, fun s' hRun => ?_⟩
          obtain ⟨hLt, hSat, hRest⟩ := absRemoveAt?_sound d stk s.stack a r' hR hRel.1
          unfold stepNonIf applyRoll at hRun
          have hNotGe : ¬(d ≥ s.stack.length) := by omega
          simp only [hNotGe, ↓reduceIte] at hRun
          cases hRun
          exact ⟨⟨hSat, hRest⟩, hRel.2⟩
  | ifOp _ _ | placeholder _ _ | pushCodesepIndex | rawBytes _ => cases hChk

private theorem isOpReturnOp_eq_false_of_ne (op : StackOp) (h : op ≠ .opcode "OP_RETURN") :
    isOpReturnOp op = false := by
  cases hI : isOpReturnOp op with
  | false => rfl
  | true =>
      exfalso; apply h
      cases op with
      | opcode c =>
          unfold isOpReturnOp at hI
          split at hI
          · assumption
          · cases hI
      | _ => cases hI

/-- **Wave 61a Core Static Discharge Theorem (`bsvConsensusSpannedTraceAligned_of_static_and_auth`):**
Whenever `checkBsvStaticSpannedOps sops stk alt = some (stk', alt')` and `AbsStateRel stk alt s`,
numeric `MINIMALDATA` and BIP-147 `NULLDUMMY` are **100% statically discharged**, reducing
`BsvConsensusSpannedTraceAligned` purely to `BsvAuthOnlySpannedTraceAligned` (AND preserving
`AbsStateRel stk' alt'` and `envOut.halted = false` at exit)! -/
theorem bsvConsensusSpannedTraceAligned_of_static_and_auth
    (env : BsvConsensusEnv) (sops : List SpannedOp)
    (stk alt stk' alt' : List AbsSlot) (s : StackState)
    (hHalted : env.halted = false)
    (hNoMinIf : env.flags.requireMinimalIf = false)
    (hChk : checkBsvStaticSpannedOps sops stk alt = some (stk', alt'))
    (hRel : AbsStateRel stk alt s)
    (hAuth : BsvAuthOnlySpannedTraceAligned env sops s) :
    BsvConsensusSpannedTraceAligned env sops s ∧
    (∀ sOut envOut, runBsvConsensusSpannedOpsAux env sops s = .ok (sOut, envOut) →
      AbsStateRel stk' alt' sOut ∧ envOut.halted = false ∧ envOut.flags = env.flags) := by
  suffices h : ∀ (n : Nat) (env : BsvConsensusEnv) (sops : List SpannedOp)
      (stk alt stk' alt' : List AbsSlot) (s : StackState),
      sizeOf sops ≤ n →
      env.halted = false →
      env.flags.requireMinimalIf = false →
      checkBsvStaticSpannedOps sops stk alt = some (stk', alt') →
      AbsStateRel stk alt s →
      BsvAuthOnlySpannedTraceAligned env sops s →
      BsvConsensusSpannedTraceAligned env sops s ∧
      (∀ sOut envOut, runBsvConsensusSpannedOpsAux env sops s = .ok (sOut, envOut) →
        AbsStateRel stk' alt' sOut ∧ envOut.halted = false ∧ envOut.flags = env.flags) by
    exact h (sizeOf sops) env sops stk alt stk' alt' s (Nat.le_refl _) hHalted hNoMinIf hChk hRel hAuth
  intro n
  refine Nat.strongRecOn n fun n ih => ?_
  intro env sops stk alt stk' alt' s hSz hHalted hNoMinIf hChk hRel hAuth
  cases sops with
  | nil =>
      unfold checkBsvStaticSpannedOps at hChk
      simp only [Option.some.injEq, Prod.mk.injEq] at hChk
      rcases hChk with ⟨rfl, rfl⟩
      refine ⟨by unfold BsvConsensusSpannedTraceAligned; trivial, fun sOut envOut hRun => ?_⟩
      unfold runBsvConsensusSpannedOpsAux at hRun
      cases hRun; exact ⟨hRel, hHalted, rfl⟩
  | cons sop rest =>
      have hRestLt : sizeOf rest < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
      cases sop with
      | leaf op startOff endOff nonMinDepth nonMinPush =>
          unfold checkBsvStaticSpannedOps at hChk
          cases hNM : nonMinDepth with
          | true => rw [hNM] at hChk; simp at hChk
          | false =>
              cases hNMP : nonMinPush with
              | true => rw [hNM, hNMP] at hChk; simp at hChk
              | false =>
                  rw [hNM, hNMP] at hChk
                  simp only [Bool.or_self, Bool.false_eq_true, ↓reduceIte] at hChk
                  cases hStep : checkBsvStaticNonIf op stk alt with
                  | none => rw [hStep] at hChk; cases hChk
                  | some p1 =>
                      rcases p1 with ⟨stk1, alt1⟩
                      rw [hStep] at hChk
                      have hNotOpRet : op ≠ .opcode "OP_RETURN" := by
                        intro hEq; subst hEq
                        unfold checkBsvStaticNonIf checkBsvStaticOpcode checkBsvStaticOpcodeFor checkBsvStaticOpcodeBody at hStep
                        cases topAbsMinimal (numericOperandCount "OP_RETURN") stk <;> simp at hStep
                      have hOpRetBool : isOpReturnOp op = false :=
                        isOpReturnOp_eq_false_of_ne op hNotOpRet
                      unfold BsvAuthOnlySpannedTraceAligned at hAuth
                      obtain ⟨hAuthOp, hAuthRest⟩ := hAuth
                      obtain ⟨hAlignOp, hPres⟩ := checkBsvStaticNonIf_sound env op stk alt stk1 alt1 s hStep hRel hAuthOp
                      have hStepEq : stepBsvConsensusNonIf env op s = stepNonIf op s := by
                        cases op with
                        | opcode code => exact runBsvConsensusOpcode_eq_runOpcode env code s hAlignOp
                        | ifOp _ _ => exact False.elim hAlignOp
                        | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
                        | placeholder _ _ | pushCodesepIndex | rawBytes _ => rfl
                      have hEnv'Halted :
                          (match op with | .opcode "OP_CODESEPARATOR" => { env with codeSepOffset := endOff } | _ => env).halted = false := by
                        cases op with
                        | opcode c => by_cases hc : c = "OP_CODESEPARATOR" <;> simp [hc, hHalted]
                        | _ => exact hHalted
                      have hEnv'Flags :
                          (match op with | .opcode "OP_CODESEPARATOR" => { env with codeSepOffset := endOff } | _ => env).flags = env.flags := by
                        cases op with
                        | opcode c => by_cases hc : c = "OP_CODESEPARATOR" <;> simp [hc]
                        | _ => rfl
                      have hEnv'NoMinIf :
                          (match op with | .opcode "OP_CODESEPARATOR" => { env with codeSepOffset := endOff } | _ => env).flags.requireMinimalIf = false := by
                        rw [hEnv'Flags]; exact hNoMinIf
                      constructor
                      · unfold BsvConsensusSpannedTraceAligned
                        refine ⟨fun _ => hNotOpRet, fun _ => rfl, fun _ => rfl, hAlignOp, ?_⟩
                        cases hR : stepNonIf op s with
                        | error _ => trivial
                        | ok s1 =>
                            rw [hR] at hAuthRest
                            exact (ih _ hRestLt _ rest stk1 alt1 stk' alt' s1 (Nat.le_refl _) hEnv'Halted hEnv'NoMinIf hChk
                              (hPres s1 hR) hAuthRest).1
                      · intro sOut envOut hRun
                        rcases env with ⟨fl, ev, cs, cso, hlt⟩
                        dsimp only at hHalted hNoMinIf; subst hHalted
                        unfold runBsvConsensusSpannedOpsAux at hRun
                        simp only [hOpRetBool, Bool.and_false, Bool.false_eq_true, ↓reduceIte] at hRun
                        rw [hStepEq] at hRun
                        cases hR : stepNonIf op s with
                        | error e => rw [hR] at hRun; cases hRun
                        | ok s1 =>
                            rw [hR] at hRun hAuthRest
                            dsimp only at hRun
                            have hRes := (ih _ hRestLt _ rest stk1 alt1 stk' alt' s1 (Nat.le_refl _) hEnv'Halted hEnv'NoMinIf hChk
                              (hPres s1 hR) hAuthRest).2 sOut envOut hRun
                            exact ⟨hRes.1, hRes.2.1, hRes.2.2.trans hEnv'Flags⟩
      | ifOp thn els startOff endOff =>
          have hThnLt : sizeOf thn < n := by
            simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec] at hSz; omega
          unfold checkBsvStaticSpannedOps at hChk
          cases stk with
          | nil => cases hChk
          | cons aCond stk0 =>
              dsimp only at hChk
              cases hChkT : checkBsvStaticSpannedOps thn stk0 alt with
              | none => rw [hChkT] at hChk; cases hChk
              | some pT =>
                  rcases pT with ⟨stkT, altT⟩
                  rw [hChkT] at hChk
                  dsimp only at hChk
                  unfold AbsStateRel at hRel
                  cases hS : s.stack with
                  | nil => rw [hS] at hRel; exact False.elim hRel.1
                  | cons vCond vs0 =>
                      have hRel0 : AbsStateRel stk0 alt { s with stack := vs0 } := by
                        rw [hS] at hRel; exact ⟨hRel.1.2, hRel.2⟩
                      have hPop : s.pop? = some (vCond, { s with stack := vs0 }) := by
                        cases s; simp only at hS; subst hS; rfl
                      cases els with
                      | none =>
                          dsimp only at hChk
                          cases hJS : joinAbsList? stkT stk0 with
                          | none => rw [hJS] at hChk; cases hChk
                          | some stkM =>
                              rw [hJS] at hChk
                              cases hJA : joinAbsList? altT alt with
                              | none => rw [hJA] at hChk; cases hChk
                              | some altM =>
                                  rw [hJA] at hChk
                                  unfold BsvAuthOnlySpannedTraceAligned at hAuth
                                  rw [hPop] at hAuth; dsimp only at hAuth
                                  constructor
                                  · unfold BsvConsensusSpannedTraceAligned
                                    rw [hPop]; dsimp only
                                    refine ⟨fun hReq => (by rw [hNoMinIf] at hReq; cases hReq), ?_⟩
                                    cases hB : asBool? vCond with
                                    | none => trivial
                                    | some b =>
                                        rw [hB] at hAuth
                                        cases b with
                                        | true =>
                                            obtain ⟨hAT, hAR⟩ := hAuth
                                            have hIH := ih _ hThnLt env thn stk0 alt stkT altT
                                              { s with stack := vs0 } (Nat.le_refl _) hHalted hNoMinIf hChkT hRel0 hAT
                                            refine ⟨hIH.1, ?_⟩
                                            cases hRT : runBsvConsensusSpannedOpsAux env thn { s with stack := vs0 } with
                                            | error _ => trivial
                                            | ok p2 =>
                                                rcases p2 with ⟨s2, env2⟩
                                                rw [hRT] at hAR
                                                obtain ⟨hR2, hH2, hFl2⟩ := hIH.2 s2 env2 hRT
                                                have hRM : AbsStateRel stkM altM s2 :=
                                                  ⟨AbsStackRel.join_left hJS hR2.1, AbsStackRel.join_left hJA hR2.2⟩
                                                exact (ih _ hRestLt env2 rest stkM altM stk' alt' s2
                                                  (Nat.le_refl _) hH2 (by rw [hFl2]; exact hNoMinIf) hChk hRM hAR).1
                                        | false =>
                                            have hRM : AbsStateRel stkM altM { s with stack := vs0 } :=
                                              ⟨AbsStackRel.join_right hJS hRel0.1, AbsStackRel.join_right hJA hRel0.2⟩
                                            exact (ih _ hRestLt env rest stkM altM stk' alt' { s with stack := vs0 }
                                              (Nat.le_refl _) hHalted hNoMinIf hChk hRM hAuth).1
                                  · intro sOut envOut hRun
                                    unfold runBsvConsensusSpannedOpsAux at hRun
                                    simp only [hHalted, hNoMinIf, Bool.false_and, Bool.false_eq_true, ↓reduceIte] at hRun
                                    rw [hPop] at hRun; dsimp only at hRun
                                    cases hB : asBool? vCond with
                                    | none => rw [hB] at hRun; cases hRun
                                    | some b =>
                                        rw [hB] at hRun hAuth
                                        cases b with
                                        | true =>
                                            obtain ⟨hAT, hAR⟩ := hAuth
                                            have hIH := ih _ hThnLt env thn stk0 alt stkT altT
                                              { s with stack := vs0 } (Nat.le_refl _) hHalted hNoMinIf hChkT hRel0 hAT
                                            cases hRT : runBsvConsensusSpannedOpsAux env thn { s with stack := vs0 } with
                                            | error e => rw [hRT] at hRun; cases hRun
                                            | ok p2 =>
                                                rcases p2 with ⟨s2, env2⟩
                                                rw [hRT] at hRun hAR
                                                obtain ⟨hR2, hH2, hFl2⟩ := hIH.2 s2 env2 hRT
                                                simp only [hH2, Bool.false_eq_true, ↓reduceIte] at hRun
                                                have hRM : AbsStateRel stkM altM s2 :=
                                                  ⟨AbsStackRel.join_left hJS hR2.1, AbsStackRel.join_left hJA hR2.2⟩
                                                have hRes := (ih _ hRestLt env2 rest stkM altM stk' alt' s2
                                                  (Nat.le_refl _) hH2 (by rw [hFl2]; exact hNoMinIf) hChk hRM hAR).2 sOut envOut hRun
                                                exact ⟨hRes.1, hRes.2.1, hRes.2.2.trans hFl2⟩
                                        | false =>
                                            have hRM : AbsStateRel stkM altM { s with stack := vs0 } :=
                                              ⟨AbsStackRel.join_right hJS hRel0.1, AbsStackRel.join_right hJA hRel0.2⟩
                                            exact (ih _ hRestLt env rest stkM altM stk' alt' { s with stack := vs0 }
                                              (Nat.le_refl _) hHalted hNoMinIf hChk hRM hAuth).2 sOut envOut hRun
                      | some elsB =>
                          dsimp only at hChk
                          have hElsLt : sizeOf elsB < n := by
                            simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec, Option.some.sizeOf_spec] at hSz
                            omega
                          cases hChkE : checkBsvStaticSpannedOps elsB stk0 alt with
                          | none => rw [hChkE] at hChk; cases hChk
                          | some pE =>
                              rcases pE with ⟨stkE, altE⟩
                              rw [hChkE] at hChk; dsimp only at hChk
                              cases hJS : joinAbsList? stkT stkE with
                              | none => rw [hJS] at hChk; cases hChk
                              | some stkM =>
                                  rw [hJS] at hChk
                                  cases hJA : joinAbsList? altT altE with
                                  | none => rw [hJA] at hChk; cases hChk
                                  | some altM =>
                                      rw [hJA] at hChk
                                      unfold BsvAuthOnlySpannedTraceAligned at hAuth
                                      rw [hPop] at hAuth; dsimp only at hAuth
                                      constructor
                                      · unfold BsvConsensusSpannedTraceAligned
                                        rw [hPop]; dsimp only
                                        refine ⟨fun hReq => (by rw [hNoMinIf] at hReq; cases hReq), ?_⟩
                                        cases hB : asBool? vCond with
                                        | none => trivial
                                        | some b =>
                                            rw [hB] at hAuth
                                            cases b with
                                            | true =>
                                                obtain ⟨hAT, hAR⟩ := hAuth
                                                have hIH := ih _ hThnLt env thn stk0 alt stkT altT
                                                  { s with stack := vs0 } (Nat.le_refl _) hHalted hNoMinIf hChkT hRel0 hAT
                                                refine ⟨hIH.1, ?_⟩
                                                cases hRT : runBsvConsensusSpannedOpsAux env thn { s with stack := vs0 } with
                                                | error _ => trivial
                                                | ok p2 =>
                                                    rcases p2 with ⟨s2, env2⟩
                                                    rw [hRT] at hAR
                                                    obtain ⟨hR2, hH2, hFl2⟩ := hIH.2 s2 env2 hRT
                                                    have hRM : AbsStateRel stkM altM s2 :=
                                                      ⟨AbsStackRel.join_left hJS hR2.1, AbsStackRel.join_left hJA hR2.2⟩
                                                    exact (ih _ hRestLt env2 rest stkM altM stk' alt' s2
                                                      (Nat.le_refl _) hH2 (by rw [hFl2]; exact hNoMinIf) hChk hRM hAR).1
                                            | false =>
                                                obtain ⟨hAE, hAR⟩ := hAuth
                                                have hIH := ih _ hElsLt env elsB stk0 alt stkE altE
                                                  { s with stack := vs0 } (Nat.le_refl _) hHalted hNoMinIf hChkE hRel0 hAE
                                                refine ⟨hIH.1, ?_⟩
                                                cases hRE : runBsvConsensusSpannedOpsAux env elsB { s with stack := vs0 } with
                                                | error _ => trivial
                                                | ok p2 =>
                                                    rcases p2 with ⟨s2, env2⟩
                                                    rw [hRE] at hAR
                                                    obtain ⟨hR2, hH2, hFl2⟩ := hIH.2 s2 env2 hRE
                                                    have hRM : AbsStateRel stkM altM s2 :=
                                                      ⟨AbsStackRel.join_right hJS hR2.1, AbsStackRel.join_right hJA hR2.2⟩
                                                    exact (ih _ hRestLt env2 rest stkM altM stk' alt' s2
                                                      (Nat.le_refl _) hH2 (by rw [hFl2]; exact hNoMinIf) hChk hRM hAR).1
                                      · intro sOut envOut hRun
                                        unfold runBsvConsensusSpannedOpsAux at hRun
                                        simp only [hHalted, hNoMinIf, Bool.false_and, Bool.false_eq_true, ↓reduceIte] at hRun
                                        rw [hPop] at hRun; dsimp only at hRun
                                        cases hB : asBool? vCond with
                                        | none => rw [hB] at hRun; cases hRun
                                        | some b =>
                                            rw [hB] at hRun hAuth
                                            cases b with
                                            | true =>
                                                obtain ⟨hAT, hAR⟩ := hAuth
                                                have hIH := ih _ hThnLt env thn stk0 alt stkT altT
                                                  { s with stack := vs0 } (Nat.le_refl _) hHalted hNoMinIf hChkT hRel0 hAT
                                                cases hRT : runBsvConsensusSpannedOpsAux env thn { s with stack := vs0 } with
                                                | error e => rw [hRT] at hRun; cases hRun
                                                | ok p2 =>
                                                    rcases p2 with ⟨s2, env2⟩
                                                    rw [hRT] at hRun hAR
                                                    obtain ⟨hR2, hH2, hFl2⟩ := hIH.2 s2 env2 hRT
                                                    simp only [hH2, Bool.false_eq_true, ↓reduceIte] at hRun
                                                    have hRM : AbsStateRel stkM altM s2 :=
                                                      ⟨AbsStackRel.join_left hJS hR2.1, AbsStackRel.join_left hJA hR2.2⟩
                                                    have hRes := (ih _ hRestLt env2 rest stkM altM stk' alt' s2
                                                      (Nat.le_refl _) hH2 (by rw [hFl2]; exact hNoMinIf) hChk hRM hAR).2 sOut envOut hRun
                                                    exact ⟨hRes.1, hRes.2.1, hRes.2.2.trans hFl2⟩
                                            | false =>
                                                obtain ⟨hAE, hAR⟩ := hAuth
                                                have hIH := ih _ hElsLt env elsB stk0 alt stkE altE
                                                  { s with stack := vs0 } (Nat.le_refl _) hHalted hNoMinIf hChkE hRel0 hAE
                                                cases hRE : runBsvConsensusSpannedOpsAux env elsB { s with stack := vs0 } with
                                                | error e => rw [hRE] at hRun; cases hRun
                                                | ok p2 =>
                                                    rcases p2 with ⟨s2, env2⟩
                                                    rw [hRE] at hRun hAR
                                                    obtain ⟨hR2, hH2, hFl2⟩ := hIH.2 s2 env2 hRE
                                                    simp only [hH2, Bool.false_eq_true, ↓reduceIte] at hRun
                                                    have hRM : AbsStateRel stkM altM s2 :=
                                                      ⟨AbsStackRel.join_right hJS hR2.1, AbsStackRel.join_right hJA hR2.2⟩
                                                    have hRes := (ih _ hRestLt env2 rest stkM altM stk' alt' s2
                                                      (Nat.le_refl _) hH2 (by rw [hFl2]; exact hNoMinIf) hChk hRM hAR).2 sOut envOut hRun
                                                    exact ⟨hRes.1, hRes.2.1, hRes.2.2.trans hFl2⟩

/-- **Wave 61a Zero-Trace-Assumption Byte-Level Static Discharge (Sig-Free Scripts):**
For ANY sig-free script passing `checkBsvStaticSpannedOps` under standard BSV flags
(`env.flags.requireMinimalIf = false`), `BsvConsensusBytesAligned` holds **UNCONDITIONALLY**! -/
theorem bsvConsensusBytesAligned_of_static_sigFree
    (env : BsvConsensusEnv) (codeBytes : ByteArray) (stk alt : List AbsSlot) (s : StackState)
    (hNoMinIf : env.flags.requireMinimalIf = false)
    (hStatic : ∀ sops, parseScriptWithOffsets codeBytes = .ok sops →
      sopsHaveNoSigOps sops = true ∧ (checkBsvStaticSpannedOps sops stk alt).isSome = true)
    (hRel : AbsStateRel stk alt s) :
    BsvConsensusBytesAligned env codeBytes s := by
  intro sops hParse
  obtain ⟨hNoSig, hSome⟩ := hStatic sops hParse
  cases hC : checkBsvStaticSpannedOps sops stk alt with
  | none => rw [hC] at hSome; cases hSome
  | some p =>
      exact (bsvConsensusSpannedTraceAligned_of_static_and_auth { env with halted := false }
        sops stk alt p.1 p.2 s rfl hNoMinIf hC hRel
        (bsvAuthOnly_of_noSigOps { env with halted := false } sops s hNoSig)).1

/-- **Wave 61a Zero-Trace-Assumption Capstone (Sig-Free `CompileHexSafeComplete` → `runBsvConsensusBytes`):**
Lifts `CompileHexSafeComplete` directly into `runBsvConsensusBytes` with **NO `hAligned` hypothesis**! -/
theorem compileHexSafe_complete_cf_bsvConsensus_static_sigFree_acceptAgreesClean
    (env : BsvConsensusEnv)
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (hex : String) (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (initAbsStk : List AbsSlot)
    (hPG : env.flags.postGenesis = true)
    (hNoMinIf : env.flags.requireMinimalIf = false)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hCF : compSimCFVerifiedB p = true)
    (hVer : checkCompileHexCompleteCF p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p m initialStack)
    (hAbsRel : AbsStackRel initAbsStk initialStack.stack)
    (hCleanPrefix : ∀ bytes, hexToBytes hex = some bytes → codePrefixCleanForOpReturn bytes.toList 0 = true)
    (hStatic : ∀ bytes sops, hexToBytes hex = some bytes → parseScriptWithOffsets bytes = .ok sops →
      sopsHaveNoSigOps sops = true ∧ (checkBsvStaticSpannedOps sops initAbsStk []).isSome = true) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
        (runBsvConsensusBytes env bytes initialStack) ∧
      (∀ sFinal, runBsvConsensusBytes env bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) :=
  compileHexSafe_complete_cf_bsvConsensus_acceptAgreesClean env p m Γ0 hex initialAnf initialStack
    hPG hCompileHex hCF hVer hPub hΓ0 hInv hAlt0 hT hProps hParams hGates hCleanPrefix
    (fun bytes hHex => bsvConsensusBytesAligned_of_static_sigFree env bytes initAbsStk [] initialStack
      hNoMinIf (fun sops hP => hStatic bytes sops hHex hP) ⟨hAbsRel, by rw [hAlt0]; trivial⟩)

/-! ## Part 4: Concrete Kernel Proofs (`OP_PUSH_TX`, 2-of-3 MultiSig, Sig-Free Scripts) -/

/-- **Kernel Proof 1:** ALL 316 ops of `pushTxLowSOps 0x41` (`SIGHASH_ALL | FORKID`) statically
pass `checkBsvStaticOps` (guaranteeing strict numeric `MINIMALDATA` at every single opcode)! -/
theorem pushTxLowSOps_0x41_bsvStatic_ok :
    checkBsvStaticOps (pushTxLowSOps 0x41) [.any] [] = true := by
  decide +kernel

/-- **Kernel Proof 2:** ALL 316 ops of `pushTxLowSOps 0x43` (`SIGHASH_SINGLE | FORKID`) statically
pass `checkBsvStaticOps`! -/
theorem pushTxLowSOps_0x43_bsvStatic_ok :
    checkBsvStaticOps (pushTxLowSOps 0x43) [.any] [] = true := by
  decide +kernel

/-- **Kernel Proof 3:** Compiled 2-of-3 MultiSig (`OP_0 <sig1> <sig2> OP_2 <pk1> <pk2> <pk3> OP_3 OP_CHECKMULTISIG`)
statically passes BOTH strict numeric `MINIMALDATA` AND BIP-147 `NULLDUMMY` (`exactNat 0`)! -/
theorem multisig2of3_bsvStatic_ok :
    let script := ByteArray.mk #[0x00, 0x01, 0xaa, 0x01, 0xbb, 0x52, 0x01, 0x21, 0x01, 0x22, 0x01, 0x23, 0x53, 0xae]
    (match parseScriptWithOffsets script with
     | .ok sops => (checkBsvStaticSpannedOps sops [] []).isSome
     | .error _ => false) = true := by
  decide +kernel

/-- **Kernel Proof 4:** Sig-free arithmetic + SHA-256 script statically passes `checkBsvStaticSpannedOps`
and `sopsHaveNoSigOps` (discharging 100% of `BsvConsensusBytesAligned` with ZERO trace assumptions)! -/
theorem sigFree_arith_hash_bsvStatic_ok :
    let script := ByteArray.mk #[0x52, 0x93, 0x55, 0x9c, 0x69, 0xa8, 0x82, 0x77, 0x01, 0x20, 0x9c]
    (match parseScriptWithOffsets script with
     | .ok sops => sopsHaveNoSigOps sops && (checkBsvStaticSpannedOps sops [.minNum, .any] []).isSome
     | .error _ => false) = true := by
  decide +kernel

/-! ## Part 4b: Wave 67 Zero-`BsvConsensusBytesAligned` Discharge for Sig-Using Scripts via `AuthBackendTxBound` -/

/-- Decidable check that `code` is a signature-checking opcode. -/
def isSigCheckOpcode (code : String) : Bool :=
  code == "OP_CHECKSIG" || code == "OP_CHECKSIGVERIFY" ||
  code == "OP_CHECKMULTISIG" || code == "OP_CHECKMULTISIGVERIFY"

/-- Decidable check that `sops` contains NO non-verify `OP_CHECKSIG` or `OP_CHECKMULTISIG`
(every signature-checking opcode is `OP_CHECKSIGVERIFY` or `OP_CHECKMULTISIGVERIFY`, so
BIP-146 `NULLFAIL` cannot change accept/error behavior!). -/
def sopsOnlyVerifySigOps : List SpannedOp → Bool
  | [] => true
  | .leaf (.opcode code) _ _ _ _ :: rest =>
      (code != "OP_CHECKSIG" && code != "OP_CHECKMULTISIG") && sopsOnlyVerifySigOps rest
  | .leaf _ _ _ _ _ :: rest => sopsOnlyVerifySigOps rest
  | .ifOp thn none _ _ :: rest => sopsOnlyVerifySigOps thn && sopsOnlyVerifySigOps rest
  | .ifOp thn (some elsB) _ _ :: rest =>
      sopsOnlyVerifySigOps thn && sopsOnlyVerifySigOps elsB && sopsOnlyVerifySigOps rest
termination_by sops => sizeOf sops
decreasing_by
  all_goals
    simp_wf
    omega

/-- Decidable `OP_CODESEPARATOR` offset tracker: starting from `curOff` (`some off` = exact
known byte offset; `none` = divergent branch offsets), verifies that NO `OP_RETURN` occurs in
`sops` and that EVERY signature-checking opcode in `sops` executes at exact byte offset `targetOff`! -/
def sopsSigOpsAtOffsetAux (curOff : Option Nat) (targetOff : Nat) : List SpannedOp → Option (Option Nat)
  | [] => some curOff
  | .leaf (.opcode code) _ endOff _ _ :: rest =>
      if code == "OP_RETURN" then none
      else if code == "OP_CODESEPARATOR" then
        sopsSigOpsAtOffsetAux (some endOff) targetOff rest
      else if isSigCheckOpcode code then
        if curOff == some targetOff then
          sopsSigOpsAtOffsetAux curOff targetOff rest
        else none
      else
        sopsSigOpsAtOffsetAux curOff targetOff rest
  | .leaf _ _ _ _ _ :: rest => sopsSigOpsAtOffsetAux curOff targetOff rest
  | .ifOp thn none _ _ :: rest =>
      match sopsSigOpsAtOffsetAux curOff targetOff thn with
      | none => none
      | some oT =>
          let merged := if oT == curOff then curOff else none
          sopsSigOpsAtOffsetAux merged targetOff rest
  | .ifOp thn (some elsB) _ _ :: rest =>
      match sopsSigOpsAtOffsetAux curOff targetOff thn, sopsSigOpsAtOffsetAux curOff targetOff elsB with
      | some oT, some oE =>
          let merged := if oT == oE then oT else none
          sopsSigOpsAtOffsetAux merged targetOff rest
      | _, _ => none
termination_by sops => sizeOf sops
decreasing_by
  all_goals
    simp_wf
    omega

/-- Decidable check that every signature-checking opcode in `sops` executes at exact
`OP_CODESEPARATOR` byte offset `targetOff` (starting from initial offset `0`). -/
def sopsSigOpsAtOffset (targetOff : Nat) (sops : List SpannedOp) : Bool :=
  (sopsSigOpsAtOffsetAux (some 0) targetOff sops).isSome

/-- Minimal honest BIP-146 `NULLFAIL` witness predicate for scripts with non-verify
`OP_CHECKSIG`/`OP_CHECKMULTISIG`: ONLY requires that any failing non-verify signature check
passes empty signature byte vectors (zero ECDSA, sighash, `MINIMALDATA`, or `NULLDUMMY` premises!). -/
def NullFailCompliantWitness (env : BsvConsensusEnv) : List SpannedOp → StackState → Prop
  | [], _ => True
  | .ifOp thn els _ _ :: rest, s =>
      match s.pop? with
      | some (v, s') =>
          match asBool? v with
          | some true =>
              NullFailCompliantWitness env thn s' ∧
              match runBsvConsensusSpannedOpsAux env thn s' with
              | .ok (s'', env'') => NullFailCompliantWitness env'' rest s''
              | .error _ => True
          | some false =>
              match els with
              | none => NullFailCompliantWitness env rest s'
              | some elsB =>
                  NullFailCompliantWitness env elsB s' ∧
                  match runBsvConsensusSpannedOpsAux env elsB s' with
                  | .ok (s'', env'') => NullFailCompliantWitness env'' rest s''
                  | .error _ => True
          | none => True
      | none => True
  | .leaf op _ endOff _ _ :: rest, s =>
      (match op with
       | .opcode "OP_CHECKSIG" =>
           ∀ pk sig restStk, s.stack = .vBytes pk :: .vBytes sig :: restStk →
             sig.size = 0 ∨ txBoundVerifyOneSig env sig pk = true
       | .opcode "OP_CHECKMULTISIG" =>
           ∀ sigs pubkeys dummy s', parseCheckMultiSigFrameWithDummy false s = .ok (sigs, pubkeys, dummy, s') →
             sigs.all (fun sig => sig.size == 0) = true ∨ txBoundMatchMultiSig env sigs pubkeys = true
       | _ => True) ∧
      match stepNonIf op s with
      | .ok s' =>
          let env' :=
            match op with
            | .opcode "OP_CODESEPARATOR" => { env with codeSepOffset := endOff }
            | _ => env
          NullFailCompliantWitness env' rest s'
      | .error _ => True
termination_by sops _ => sizeOf sops
decreasing_by
  all_goals
    simp_wf
    omega

/-- Exact agreement between `Bip143TxDerivation.txBoundVerifySigAt` and `txBoundVerifyOneSig`
when `env` is derived from `(tx, inputIdx, fullLockingScript, ecdsaVerify)` at `codeSepOffset = targetOff`. -/
theorem txBoundVerifySigAt_eq_txBoundVerifyOneSig
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat) (fullLockingScript : ByteArray)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (env : BsvConsensusEnv) (targetOff : Nat) (sig pk : ByteArray)
    (hEv : env.ecdsaVerify = ecdsaVerify)
    (hCS : env.computeSighash =
      (bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify env.flags).computeSighash)
    (hOff : env.codeSepOffset = targetOff) :
    Bip143TxDerivation.txBoundVerifySigAt ecdsaVerify tx inputIdx
      (fullLockingScript.extract targetOff fullLockingScript.size) sig pk =
    txBoundVerifyOneSig env sig pk := by
  unfold Bip143TxDerivation.txBoundVerifySigAt txBoundVerifyOneSig
  rw [hEv, hCS, hOff]
  unfold bsvConsensusEnvOfSpendingTx Bip143TxDerivation.serializeBip143Preimage
  dsimp only
  split
  · rfl
  · split
    · rfl
    · cases hCtx : Bip143TxDerivation.txContextOfSpendingTx tx inputIdx
          (fullLockingScript.extract targetOff fullLockingScript.size) (sig.get! (sig.size - 1)) <;>
        simp [Option.map]

/-- Exact agreement between `Bip143TxDerivation.txBoundMatchMultiSigAt` and `txBoundMatchMultiSig`. -/
theorem txBoundMatchMultiSigAt_eq_txBoundMatchMultiSig
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat) (fullLockingScript : ByteArray)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (env : BsvConsensusEnv) (targetOff : Nat)
    (hEv : env.ecdsaVerify = ecdsaVerify)
    (hCS : env.computeSighash =
      (bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify env.flags).computeSighash)
    (hOff : env.codeSepOffset = targetOff) :
    ∀ sigs pks,
      Bip143TxDerivation.txBoundMatchMultiSigAt ecdsaVerify tx inputIdx
        (fullLockingScript.extract targetOff fullLockingScript.size) sigs pks =
      txBoundMatchMultiSig env sigs pks
  | [], _ => by unfold Bip143TxDerivation.txBoundMatchMultiSigAt txBoundMatchMultiSig; rfl
  | _ :: _, [] => by unfold Bip143TxDerivation.txBoundMatchMultiSigAt txBoundMatchMultiSig; rfl
  | sig :: restSigs, pk :: restPks => by
      unfold Bip143TxDerivation.txBoundMatchMultiSigAt txBoundMatchMultiSig
      by_cases hGt : restSigs.length + 1 > restPks.length + 1
      · simp [hGt]
      · simp only [hGt, ↓reduceIte]
        rw [txBoundVerifySigAt_eq_txBoundVerifyOneSig tx inputIdx fullLockingScript ecdsaVerify env targetOff sig pk hEv hCS hOff]
        split
        · exact txBoundMatchMultiSigAt_eq_txBoundMatchMultiSig tx inputIdx fullLockingScript ecdsaVerify env targetOff hEv hCS hOff restSigs restPks
        · exact txBoundMatchMultiSigAt_eq_txBoundMatchMultiSig tx inputIdx fullLockingScript ecdsaVerify env targetOff hEv hCS hOff (sig :: restSigs) restPks

private theorem env_preserved_runBsvConsensusSpannedOpsAux
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat) (fullLockingScript : ByteArray)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (env : BsvConsensusEnv) (sops : List SpannedOp) (s s' : StackState) (env' : BsvConsensusEnv)
    (hEv : env.ecdsaVerify = ecdsaVerify)
    (hCS : env.computeSighash =
      (bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify env.flags).computeSighash)
    (hRun : runBsvConsensusSpannedOpsAux env sops s = .ok (s', env')) :
    env'.flags = env.flags ∧ env'.ecdsaVerify = ecdsaVerify ∧
    env'.computeSighash =
      (bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify env'.flags).computeSighash := by
  suffices aux : ∀ (n : Nat) (env : BsvConsensusEnv) (sops : List SpannedOp)
      (s s' : StackState) (env' : BsvConsensusEnv),
      sizeOf sops ≤ n →
      env.ecdsaVerify = ecdsaVerify →
      env.computeSighash =
        (bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify env.flags).computeSighash →
      runBsvConsensusSpannedOpsAux env sops s = .ok (s', env') →
      env'.flags = env.flags ∧ env'.ecdsaVerify = ecdsaVerify ∧
      env'.computeSighash =
        (bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify env'.flags).computeSighash by
    exact aux (sizeOf sops) env sops s s' env' (Nat.le_refl _) hEv hCS hRun
  intro n
  refine Nat.strongRecOn n fun n ih => ?_
  intro env sops s s' env' hSz hEv hCS hRun
  cases sops with
  | nil => simp [runBsvConsensusSpannedOpsAux] at hRun; rcases hRun with ⟨_, rfl⟩; exact ⟨rfl, hEv, hCS⟩
  | cons sop rest =>
      have hRestLt : sizeOf rest < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
      cases sop with
      | ifOp thn els _ _ =>
          have hThnLt : sizeOf thn < n := by simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec] at hSz; omega
          unfold runBsvConsensusSpannedOpsAux at hRun
          by_cases hH : env.halted = true
          · simp [hH] at hRun; rcases hRun with ⟨_, rfl⟩; exact ⟨rfl, hEv, hCS⟩
          · simp only [hH, Bool.false_eq_true, ↓reduceIte] at hRun
            cases hP : s.pop? with | none => simp [hP] at hRun | some p =>
            rcases p with ⟨v, s1⟩; simp only [hP] at hRun
            by_cases hMI : (env.flags.requireMinimalIf && !isMinimalIfVal v) = true
            · simp [hMI] at hRun
            · simp only [hMI, Bool.false_eq_true, ↓reduceIte] at hRun
              cases hB : asBool? v with | none => simp [hB] at hRun | some b =>
              simp only [hB] at hRun
              cases b with
              | true =>
                  cases hT : runBsvConsensusSpannedOpsAux env thn s1 with
                  | error _ => simp [hT] at hRun
                  | ok p2 =>
                      rcases p2 with ⟨s2, env2⟩; simp only [hT] at hRun
                      have ⟨hFl2, hEv2, hCS2⟩ := ih _ hThnLt env thn s1 s2 env2 (Nat.le_refl _) hEv hCS hT
                      by_cases hH2 : env2.halted = true
                      · simp [hH2] at hRun; rcases hRun with ⟨_, rfl⟩; exact ⟨hFl2, hEv2, hCS2⟩
                      · simp only [hH2, Bool.false_eq_true, ↓reduceIte] at hRun
                        have ⟨hFl3, hEv3, hCS3⟩ := ih _ hRestLt env2 rest s2 s' env' (Nat.le_refl _) hEv2 hCS2 hRun
                        exact ⟨hFl3.trans hFl2, hEv3, hCS3⟩
              | false =>
                  cases els with
                  | none => exact ih _ hRestLt env rest s1 s' env' (Nat.le_refl _) hEv hCS hRun
                  | some elsB =>
                      have hElsLt : sizeOf elsB < n := by
                        simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec, Option.some.sizeOf_spec] at hSz; omega
                      cases hE : runBsvConsensusSpannedOpsAux env elsB s1 with
                      | error _ => simp [hE] at hRun
                      | ok p2 =>
                          rcases p2 with ⟨s2, env2⟩; simp only [hE] at hRun
                          have ⟨hFl2, hEv2, hCS2⟩ := ih _ hElsLt env elsB s1 s2 env2 (Nat.le_refl _) hEv hCS hE
                          by_cases hH2 : env2.halted = true
                          · simp [hH2] at hRun; rcases hRun with ⟨_, rfl⟩; exact ⟨hFl2, hEv2, hCS2⟩
                          · simp only [hH2, Bool.false_eq_true, ↓reduceIte] at hRun
                            have ⟨hFl3, hEv3, hCS3⟩ := ih _ hRestLt env2 rest s2 s' env' (Nat.le_refl _) hEv2 hCS2 hRun
                            exact ⟨hFl3.trans hFl2, hEv3, hCS3⟩
      | leaf op _ endOff nonMinDepth nonMinPush =>
          unfold runBsvConsensusSpannedOpsAux at hRun
          by_cases hH : env.halted = true
          · simp [hH] at hRun; rcases hRun with ⟨_, rfl⟩; exact ⟨rfl, hEv, hCS⟩
          · simp only [hH, Bool.false_eq_true, ↓reduceIte] at hRun
            by_cases hOR : (env.flags.postGenesis && isOpReturnOp op) = true
            · simp [hOR] at hRun; rcases hRun with ⟨_, rfl⟩; exact ⟨rfl, hEv, hCS⟩
            · simp only [hOR, Bool.false_eq_true, ↓reduceIte] at hRun
              by_cases hNM : (env.flags.requireMinimalNum && nonMinDepth) = true
              · simp [hNM] at hRun
              · simp only [hNM, Bool.false_eq_true, ↓reduceIte] at hRun
                by_cases hNMP : (env.flags.requireMinimalPush && nonMinPush) = true
                · simp [hNMP] at hRun
                · simp only [hNMP, Bool.false_eq_true, ↓reduceIte] at hRun
                  cases hStep : stepBsvConsensusNonIf env op s with
                  | error _ => simp [hStep] at hRun
                  | ok s1 =>
                      simp only [hStep] at hRun
                      split at hRun
                      · exact ih _ hRestLt { env with codeSepOffset := endOff, halted := false } rest s1 s' env'
                          (Nat.le_refl _) hEv hCS hRun
                      · exact ih _ hRestLt env rest s1 s' env' (Nat.le_refl _) hEv hCS hRun

/-- Pure offset-tracking soundness for `sopsSigOpsAtOffsetAux`: whenever `sopsSigOpsAtOffsetAux
curOff targetOff sops = some outOff` and `env.halted = false`, `runBsvConsensusSpannedOpsAux`
never halts via `OP_RETURN` and exits with `env'.codeSepOffset = o` whenever `outOff = some o`. -/
private theorem sopsSigOpsAtOffsetAux_tracks_offset
    (targetOff : Nat) :
    ∀ (n : Nat) (env : BsvConsensusEnv) (curOff outOff : Option Nat) (sops : List SpannedOp) (s : StackState),
      sizeOf sops ≤ n →
      env.halted = false →
      (∀ o, curOff = some o → env.codeSepOffset = o) →
      sopsSigOpsAtOffsetAux curOff targetOff sops = some outOff →
      ∀ s' env', runBsvConsensusSpannedOpsAux env sops s = .ok (s', env') →
        env'.halted = false ∧ (∀ o, outOff = some o → env'.codeSepOffset = o) := by
  intro n
  refine Nat.strongRecOn n fun n ih => ?_
  intro env curOff outOff sops s hSz hHalt hCur hOffChk s' env' hRun
  cases sops with
  | nil =>
      simp only [sopsSigOpsAtOffsetAux, Option.some.injEq] at hOffChk; subst hOffChk
      simp [runBsvConsensusSpannedOpsAux] at hRun; rcases hRun with ⟨_, rfl⟩
      exact ⟨hHalt, hCur⟩
  | cons sop rest =>
      have hRestLt : sizeOf rest < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
      cases sop with
      | ifOp thn els _ _ =>
          have hThnLt : sizeOf thn < n := by simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec] at hSz; omega
          unfold sopsSigOpsAtOffsetAux at hOffChk
          unfold runBsvConsensusSpannedOpsAux at hRun
          simp only [hHalt, Bool.false_eq_true, ↓reduceIte] at hRun
          cases hP : s.pop? with | none => simp [hP] at hRun | some p =>
          rcases p with ⟨v, s1⟩; simp only [hP] at hRun
          by_cases hMI : (env.flags.requireMinimalIf && !isMinimalIfVal v) = true
          · simp [hMI] at hRun
          · simp only [hMI, Bool.false_eq_true, ↓reduceIte] at hRun
            cases hB : asBool? v with | none => simp [hB] at hRun | some b =>
            simp only [hB] at hRun
            cases els with
            | none =>
                dsimp only at hOffChk
                cases hOT : sopsSigOpsAtOffsetAux curOff targetOff thn with
                | none => simp [hOT] at hOffChk
                | some oT =>
                    simp only [hOT] at hOffChk
                    cases b with
                    | true =>
                        cases hT : runBsvConsensusSpannedOpsAux env thn s1 with
                        | error _ => simp [hT] at hRun
                        | ok p2 =>
                            rcases p2 with ⟨s2, env2⟩; simp only [hT] at hRun
                            have ⟨hH2, hOff2⟩ := ih _ hThnLt env curOff oT thn s1 (Nat.le_refl _) hHalt hCur hOT s2 env2 hT
                            simp only [hH2, Bool.false_eq_true, ↓reduceIte] at hRun
                            exact ih _ hRestLt env2 (if oT == curOff then curOff else none) outOff rest s2 (Nat.le_refl _) hH2
                              (fun o hM => by
                                split at hM
                                · rename_i hEq; exact hOff2 o ((beq_iff_eq.mp hEq).trans hM)
                                · cases hM)
                              hOffChk s' env' hRun
                    | false =>
                        exact ih _ hRestLt env (if oT == curOff then curOff else none) outOff rest s1 (Nat.le_refl _) hHalt
                          (fun o hM => by split at hM; exact hCur o hM; cases hM)
                          hOffChk s' env' hRun
            | some elsB =>
                have hElsLt : sizeOf elsB < n := by
                  simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec, Option.some.sizeOf_spec] at hSz; omega
                dsimp only at hOffChk
                cases hOT : sopsSigOpsAtOffsetAux curOff targetOff thn with
                | none => simp [hOT] at hOffChk
                | some oT =>
                    cases hOE : sopsSigOpsAtOffsetAux curOff targetOff elsB with
                    | none => simp [hOT, hOE] at hOffChk
                    | some oE =>
                        simp only [hOT, hOE] at hOffChk
                        cases b with
                        | true =>
                            cases hT : runBsvConsensusSpannedOpsAux env thn s1 with
                            | error _ => simp [hT] at hRun
                            | ok p2 =>
                                rcases p2 with ⟨s2, env2⟩; simp only [hT] at hRun
                                have ⟨hH2, hOff2⟩ := ih _ hThnLt env curOff oT thn s1 (Nat.le_refl _) hHalt hCur hOT s2 env2 hT
                                simp only [hH2, Bool.false_eq_true, ↓reduceIte] at hRun
                                exact ih _ hRestLt env2 (if oT == oE then oT else none) outOff rest s2 (Nat.le_refl _) hH2
                                  (fun o hM => by split at hM; exact hOff2 o hM; cases hM)
                                  hOffChk s' env' hRun
                        | false =>
                            cases hE : runBsvConsensusSpannedOpsAux env elsB s1 with
                            | error _ => simp [hE] at hRun
                            | ok p2 =>
                                rcases p2 with ⟨s2, env2⟩; simp only [hE] at hRun
                                have ⟨hH2, hOff2⟩ := ih _ hElsLt env curOff oE elsB s1 (Nat.le_refl _) hHalt hCur hOE s2 env2 hE
                                simp only [hH2, Bool.false_eq_true, ↓reduceIte] at hRun
                                exact ih _ hRestLt env2 (if oT == oE then oT else none) outOff rest s2 (Nat.le_refl _) hH2
                                  (fun o hM => by
                                    split at hM
                                    · rename_i hEq; exact hOff2 o ((beq_iff_eq.mp hEq).symm.trans hM)
                                    · cases hM)
                                  hOffChk s' env' hRun
      | leaf op _ endOff nonMinDepth nonMinPush =>
          unfold sopsSigOpsAtOffsetAux at hOffChk
          have hNotOpRet : op ≠ .opcode "OP_RETURN" := by intro hEq; subst hEq; simp at hOffChk
          have hOpRetBool : isOpReturnOp op = false := isOpReturnOp_eq_false_of_ne op hNotOpRet
          let env1 := match op with
            | .opcode "OP_CODESEPARATOR" => { env with codeSepOffset := endOff }
            | _ => env
          let cur1 := match op with
            | .opcode "OP_CODESEPARATOR" => some endOff
            | _ => curOff
          have hHalt1 : env1.halted = false := by
            cases op with
            | opcode c => by_cases hc : c = "OP_CODESEPARATOR" <;> simp [env1, hc, hHalt]
            | _ => exact hHalt
          have hCur1 : ∀ o, cur1 = some o → env1.codeSepOffset = o := by
            intro o hO
            cases op with
            | opcode c =>
                by_cases hc : c = "OP_CODESEPARATOR"
                · subst hc; simp only [cur1, Option.some.injEq] at hO; subst hO; rfl
                · have hCurEq : cur1 = curOff := by
                    dsimp only [cur1]; split
                    · rename_i hEq; exact absurd (StackOp.opcode.inj hEq) hc
                    · rfl
                  have hEnvEq : env1 = env := by
                    dsimp only [env1]; split
                    · rename_i hEq; exact absurd (StackOp.opcode.inj hEq) hc
                    · rfl
                  rw [hCurEq] at hO; rw [hEnvEq]; exact hCur o hO
            | _ => exact hCur o hO
          have hRestOff : sopsSigOpsAtOffsetAux cur1 targetOff rest = some outOff := by
            cases op with
            | opcode code =>
                have hNeRet : (code == "OP_RETURN") = false := beq_false_of_ne (fun h => hNotOpRet (congrArg StackOp.opcode h))
                simp only [hNeRet, Bool.false_eq_true, ↓reduceIte] at hOffChk
                by_cases hc : code = "OP_CODESEPARATOR"
                · subst hc; simpa [cur1] using hOffChk
                · have hcb : (code == "OP_CODESEPARATOR") = false := beq_false_of_ne hc
                  simp only [hcb, Bool.false_eq_true, ↓reduceIte] at hOffChk
                  have hCurEq : cur1 = curOff := by
                    dsimp only [cur1]; split
                    · rename_i hEq; exact absurd (StackOp.opcode.inj hEq) hc
                    · rfl
                  rw [hCurEq]
                  by_cases hs : isSigCheckOpcode code = true
                  · simp only [hs, ↓reduceIte] at hOffChk
                    cases hC : (curOff == some targetOff) with
                    | false => simp [hC] at hOffChk
                    | true => simpa [hC] using hOffChk
                  · simp [hs] at hOffChk; exact hOffChk
            | _ => exact hOffChk
          unfold runBsvConsensusSpannedOpsAux at hRun
          simp only [hHalt, hOpRetBool, Bool.and_false, Bool.false_eq_true, ↓reduceIte] at hRun
          by_cases hNM : (env.flags.requireMinimalNum && nonMinDepth) = true
          · simp [hNM] at hRun
          · simp only [hNM, Bool.false_eq_true, ↓reduceIte] at hRun
            by_cases hNMP : (env.flags.requireMinimalPush && nonMinPush) = true
            · simp [hNMP] at hRun
            · simp only [hNMP, Bool.false_eq_true, ↓reduceIte] at hRun
              cases hStep : stepBsvConsensusNonIf env op s with
              | error _ => simp [hStep] at hRun
              | ok s1 =>
                  simp only [hStep] at hRun
                  split at hRun
                  · exact ih _ hRestLt { env with codeSepOffset := endOff, halted := false } (some endOff) outOff rest s1
                      (Nat.le_refl _) rfl (fun o h => by cases h; rfl) hRestOff s' env' hRun
                  · rename_i hNeCS
                    have hCurEq : cur1 = curOff := by
                      dsimp only [cur1]; split
                      · exfalso; exact hNeCS rfl
                      · rfl
                    rw [hCurEq] at hRestOff
                    exact ih _ hRestLt env curOff outOff rest s1
                      (Nat.le_refl _) hHalt hCur hRestOff s' env' hRun

/-- **Wave 67 Core Static Auth-Discharge Theorem (`bsvAuthOnly_of_txBound_aux`):**
Given `AuthBackendTxBound ecdsaVerify` and static `sopsSigOpsAtOffsetAux`, discharges
`BsvAuthOnlySpannedTraceAligned` automatically under ANY of:
1. `env.flags.requireNullFail = false` (`nVersion2`, ZERO runtime assumptions!),
2. `sopsOnlyVerifySigOps sops = true` (verify-only sig ops such as `OP_PUSH_TX`, ZERO runtime assumptions even under `requireNullFail = true`!), OR
3. `NullFailCompliantWitness env sops s` (BIP-146 empty-sig-on-fail witness only). -/
private theorem sopsSigOpsAtOffsetAux_auth_sound
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat) (fullLockingScript : ByteArray)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (pushTxFlag : UInt8) (targetOff : Nat)
    (hTxBound : Bip143TxDerivation.AuthBackendTxBound ecdsaVerify) :
    ∀ (n : Nat) (env : BsvConsensusEnv) (curOff outOff : Option Nat) (sops : List SpannedOp) (s : StackState),
      sizeOf sops ≤ n →
      env.halted = false →
      env.ecdsaVerify = ecdsaVerify →
      env.computeSighash =
        (bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify env.flags).computeSighash →
      (∀ o, curOff = some o → env.codeSepOffset = o) →
      s.preimage = Bip143TxDerivation.encodeTxAuthKey tx inputIdx
        (fullLockingScript.extract targetOff fullLockingScript.size) pushTxFlag →
      sopsSigOpsAtOffsetAux curOff targetOff sops = some outOff →
      (env.flags.requireNullFail = false ∨ sopsOnlyVerifySigOps sops = true ∨ NullFailCompliantWitness env sops s) →
      BsvAuthOnlySpannedTraceAligned env sops s := by
  intro n
  refine Nat.strongRecOn n fun n ih => ?_
  intro env curOff outOff sops s hSz hHalt hEv hCS hCur hPre hOffChk hNf
  cases sops with
  | nil => unfold BsvAuthOnlySpannedTraceAligned; trivial
  | cons sop rest =>
      have hRestLt : sizeOf rest < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
      cases sop with
      | ifOp thn els _ _ =>
          have hThnLt : sizeOf thn < n := by simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec] at hSz; omega
          unfold sopsSigOpsAtOffsetAux at hOffChk
          unfold BsvAuthOnlySpannedTraceAligned
          cases hP : s.pop? with
          | none => trivial
          | some p =>
              rcases p with ⟨v, s1⟩; dsimp only
              have hP' : s1.preimage = s.preimage := by
                cases s with | mk stk alt out pr pre =>
                cases stk with | nil => cases hP | cons x xs => cases hP; rfl
              have hPre1 := hP'.trans hPre
              cases hB : asBool? v with
              | none => trivial
              | some b =>
                  cases els with
                  | none =>
                      dsimp only at hOffChk
                      cases hOT : sopsSigOpsAtOffsetAux curOff targetOff thn with
                      | none => simp [hOT] at hOffChk
                      | some oT =>
                          simp only [hOT] at hOffChk
                          cases b with
                          | true =>
                              have hNfT : env.flags.requireNullFail = false ∨ sopsOnlyVerifySigOps thn = true ∨ NullFailCompliantWitness env thn s1 := by
                                rcases hNf with hF | hV | hW
                                · exact Or.inl hF
                                · simp only [sopsOnlyVerifySigOps, Bool.and_eq_true] at hV; exact Or.inr (Or.inl hV.1)
                                · unfold NullFailCompliantWitness at hW; rw [hP] at hW; dsimp only at hW; rw [hB] at hW; exact Or.inr (Or.inr hW.1)
                              refine ⟨ih _ hThnLt env curOff oT thn s1 (Nat.le_refl _) hHalt hEv hCS hCur hPre1 hOT hNfT, ?_⟩
                              cases hT : runBsvConsensusSpannedOpsAux env thn s1 with
                              | error _ => trivial
                              | ok p2 =>
                                  rcases p2 with ⟨s2, env2⟩; dsimp only
                                  have hPre2 := (runBsvConsensusSpannedOpsAux_preserves_preimage env thn s1 s2 env2 hT).trans hPre1
                                  have ⟨hFl2, hEv2, hCS2⟩ := env_preserved_runBsvConsensusSpannedOpsAux tx inputIdx fullLockingScript ecdsaVerify env thn s1 s2 env2 hEv hCS hT
                                  have ⟨hH2, hOff2⟩ := sopsSigOpsAtOffsetAux_tracks_offset targetOff (sizeOf thn) env curOff oT thn s1 (Nat.le_refl _) hHalt hCur hOT s2 env2 hT
                                  have hNfR : env2.flags.requireNullFail = false ∨ sopsOnlyVerifySigOps rest = true ∨ NullFailCompliantWitness env2 rest s2 := by
                                    rcases hNf with hF | hV | hW
                                    · exact Or.inl ((congrArg BsvExecFlags.requireNullFail hFl2).trans hF)
                                    · simp only [sopsOnlyVerifySigOps, Bool.and_eq_true] at hV; exact Or.inr (Or.inl hV.2)
                                    · unfold NullFailCompliantWitness at hW; rw [hP] at hW; dsimp only at hW; rw [hB, hT] at hW; exact Or.inr (Or.inr hW.2)
                                  exact ih _ hRestLt env2 (if oT == curOff then curOff else none) outOff rest s2 (Nat.le_refl _) hH2 hEv2 hCS2
                                    (fun o hM => by
                                      split at hM
                                      · rename_i hEq; exact hOff2 o ((beq_iff_eq.mp hEq).trans hM)
                                      · cases hM)
                                    hPre2 hOffChk hNfR
                          | false =>
                              have hNfR : env.flags.requireNullFail = false ∨ sopsOnlyVerifySigOps rest = true ∨ NullFailCompliantWitness env rest s1 := by
                                rcases hNf with hF | hV | hW
                                · exact Or.inl hF
                                · simp only [sopsOnlyVerifySigOps, Bool.and_eq_true] at hV; exact Or.inr (Or.inl hV.2)
                                · unfold NullFailCompliantWitness at hW; rw [hP] at hW; dsimp only at hW; rw [hB] at hW; exact Or.inr (Or.inr hW)
                              exact ih _ hRestLt env (if oT == curOff then curOff else none) outOff rest s1 (Nat.le_refl _) hHalt hEv hCS
                                (fun o hM => by split at hM; exact hCur o hM; cases hM)
                                hPre1 hOffChk hNfR
                  | some elsB =>
                      have hElsLt : sizeOf elsB < n := by
                        simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec, Option.some.sizeOf_spec] at hSz; omega
                      dsimp only at hOffChk
                      cases hOT : sopsSigOpsAtOffsetAux curOff targetOff thn with
                      | none => simp [hOT] at hOffChk
                      | some oT =>
                          cases hOE : sopsSigOpsAtOffsetAux curOff targetOff elsB with
                          | none => simp [hOT, hOE] at hOffChk
                          | some oE =>
                              simp only [hOT, hOE] at hOffChk
                              cases b with
                              | true =>
                                  have hNfT : env.flags.requireNullFail = false ∨ sopsOnlyVerifySigOps thn = true ∨ NullFailCompliantWitness env thn s1 := by
                                    rcases hNf with hF | hV | hW
                                    · exact Or.inl hF
                                    · simp only [sopsOnlyVerifySigOps, Bool.and_eq_true] at hV; exact Or.inr (Or.inl hV.1.1)
                                    · unfold NullFailCompliantWitness at hW; rw [hP] at hW; dsimp only at hW; rw [hB] at hW; exact Or.inr (Or.inr hW.1)
                                  refine ⟨ih _ hThnLt env curOff oT thn s1 (Nat.le_refl _) hHalt hEv hCS hCur hPre1 hOT hNfT, ?_⟩
                                  cases hT : runBsvConsensusSpannedOpsAux env thn s1 with
                                  | error _ => trivial
                                  | ok p2 =>
                                      rcases p2 with ⟨s2, env2⟩; dsimp only
                                      have hPre2 := (runBsvConsensusSpannedOpsAux_preserves_preimage env thn s1 s2 env2 hT).trans hPre1
                                      have ⟨hFl2, hEv2, hCS2⟩ := env_preserved_runBsvConsensusSpannedOpsAux tx inputIdx fullLockingScript ecdsaVerify env thn s1 s2 env2 hEv hCS hT
                                      have ⟨hH2, hOff2⟩ := sopsSigOpsAtOffsetAux_tracks_offset targetOff (sizeOf thn) env curOff oT thn s1 (Nat.le_refl _) hHalt hCur hOT s2 env2 hT
                                      have hNfR : env2.flags.requireNullFail = false ∨ sopsOnlyVerifySigOps rest = true ∨ NullFailCompliantWitness env2 rest s2 := by
                                        rcases hNf with hF | hV | hW
                                        · exact Or.inl ((congrArg BsvExecFlags.requireNullFail hFl2).trans hF)
                                        · simp only [sopsOnlyVerifySigOps, Bool.and_eq_true] at hV; exact Or.inr (Or.inl hV.2)
                                        · unfold NullFailCompliantWitness at hW; rw [hP] at hW; dsimp only at hW; rw [hB, hT] at hW; exact Or.inr (Or.inr hW.2)
                                      exact ih _ hRestLt env2 (if oT == oE then oT else none) outOff rest s2 (Nat.le_refl _) hH2 hEv2 hCS2
                                        (fun o hM => by split at hM; exact hOff2 o hM; cases hM)
                                        hPre2 hOffChk hNfR
                              | false =>
                                  have hNfE : env.flags.requireNullFail = false ∨ sopsOnlyVerifySigOps elsB = true ∨ NullFailCompliantWitness env elsB s1 := by
                                    rcases hNf with hF | hV | hW
                                    · exact Or.inl hF
                                    · simp only [sopsOnlyVerifySigOps, Bool.and_eq_true] at hV; exact Or.inr (Or.inl hV.1.2)
                                    · unfold NullFailCompliantWitness at hW; rw [hP] at hW; dsimp only at hW; rw [hB] at hW; exact Or.inr (Or.inr hW.1)
                                  refine ⟨ih _ hElsLt env curOff oE elsB s1 (Nat.le_refl _) hHalt hEv hCS hCur hPre1 hOE hNfE, ?_⟩
                                  cases hE : runBsvConsensusSpannedOpsAux env elsB s1 with
                                  | error _ => trivial
                                  | ok p2 =>
                                      rcases p2 with ⟨s2, env2⟩; dsimp only
                                      have hPre2 := (runBsvConsensusSpannedOpsAux_preserves_preimage env elsB s1 s2 env2 hE).trans hPre1
                                      have ⟨hFl2, hEv2, hCS2⟩ := env_preserved_runBsvConsensusSpannedOpsAux tx inputIdx fullLockingScript ecdsaVerify env elsB s1 s2 env2 hEv hCS hE
                                      have ⟨hH2, hOff2⟩ := sopsSigOpsAtOffsetAux_tracks_offset targetOff (sizeOf elsB) env curOff oE elsB s1 (Nat.le_refl _) hHalt hCur hOE s2 env2 hE
                                      have hNfR : env2.flags.requireNullFail = false ∨ sopsOnlyVerifySigOps rest = true ∨ NullFailCompliantWitness env2 rest s2 := by
                                        rcases hNf with hF | hV | hW
                                        · exact Or.inl ((congrArg BsvExecFlags.requireNullFail hFl2).trans hF)
                                        · simp only [sopsOnlyVerifySigOps, Bool.and_eq_true] at hV; exact Or.inr (Or.inl hV.2)
                                        · unfold NullFailCompliantWitness at hW; rw [hP] at hW; dsimp only at hW; rw [hB, hE] at hW; exact Or.inr (Or.inr hW.2)
                                      exact ih _ hRestLt env2 (if oT == oE then oT else none) outOff rest s2 (Nat.le_refl _) hH2 hEv2 hCS2
                                        (fun o hM => by
                                          split at hM
                                          · rename_i hEq; exact hOff2 o ((beq_iff_eq.mp hEq).symm.trans hM)
                                          · cases hM)
                                        hPre2 hOffChk hNfR
      | leaf op startOff endOff nonMinDepth _ =>
          unfold sopsSigOpsAtOffsetAux at hOffChk
          have hNotOpRet : op ≠ .opcode "OP_RETURN" := by intro hEq; subst hEq; simp at hOffChk
          let env1 := match op with
            | .opcode "OP_CODESEPARATOR" => { env with codeSepOffset := endOff }
            | _ => env
          let cur1 := match op with
            | .opcode "OP_CODESEPARATOR" => some endOff
            | _ => curOff
          have hHalt1 : env1.halted = false := by
            cases op with
            | opcode c => by_cases hc : c = "OP_CODESEPARATOR" <;> simp [env1, hc, hHalt]
            | _ => exact hHalt
          have hEv1 : env1.ecdsaVerify = ecdsaVerify := by
            cases op with
            | opcode c => by_cases hc : c = "OP_CODESEPARATOR" <;> simp [env1, hc, hEv]
            | _ => exact hEv
          have hCS1 : env1.computeSighash =
              (bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify env1.flags).computeSighash := by
            cases op with
            | opcode c => by_cases hc : c = "OP_CODESEPARATOR" <;> simp [env1, hc, hCS]
            | _ => exact hCS
          have hFl1 : env1.flags = env.flags := by
            cases op with
            | opcode c => by_cases hc : c = "OP_CODESEPARATOR" <;> simp [env1, hc]
            | _ => rfl
          have hCur1 : ∀ o, cur1 = some o → env1.codeSepOffset = o := by
            intro o hO
            cases op with
            | opcode c =>
                by_cases hc : c = "OP_CODESEPARATOR"
                · subst hc; simp only [cur1, Option.some.injEq] at hO; subst hO; rfl
                · have hCurEq : cur1 = curOff := by
                    dsimp only [cur1]; split
                    · rename_i hEq; exact absurd (StackOp.opcode.inj hEq) hc
                    · rfl
                  have hEnvEq : env1 = env := by
                    dsimp only [env1]; split
                    · rename_i hEq; exact absurd (StackOp.opcode.inj hEq) hc
                    · rfl
                  rw [hCurEq] at hO; rw [hEnvEq]; exact hCur o hO
            | _ => exact hCur o hO
          have hRestOff : sopsSigOpsAtOffsetAux cur1 targetOff rest = some outOff := by
            cases op with
            | opcode code =>
                have hNeRet : (code == "OP_RETURN") = false := beq_false_of_ne (fun h => hNotOpRet (congrArg StackOp.opcode h))
                simp only [hNeRet, Bool.false_eq_true, ↓reduceIte] at hOffChk
                by_cases hc : code = "OP_CODESEPARATOR"
                · subst hc; simpa [cur1] using hOffChk
                · have hcb : (code == "OP_CODESEPARATOR") = false := beq_false_of_ne hc
                  simp only [hcb, Bool.false_eq_true, ↓reduceIte] at hOffChk
                  have hCurEq : cur1 = curOff := by
                    dsimp only [cur1]; split
                    · rename_i hEq; exact absurd (StackOp.opcode.inj hEq) hc
                    · rfl
                  rw [hCurEq]
                  by_cases hs : isSigCheckOpcode code = true
                  · simp only [hs, ↓reduceIte] at hOffChk
                    cases hC : (curOff == some targetOff) with
                    | false => simp [hC] at hOffChk
                    | true => simpa [hC] using hOffChk
                  · simp [hs] at hOffChk; exact hOffChk
            | _ => exact hOffChk
          unfold BsvAuthOnlySpannedTraceAligned
          refine ⟨?_, ?_⟩
          · cases op with
            | opcode code =>
                have hNeRet : (code == "OP_RETURN") = false := beq_false_of_ne (fun h => hNotOpRet (congrArg StackOp.opcode h))
                simp only [hNeRet, Bool.false_eq_true, ↓reduceIte] at hOffChk
                have hOffOfSig : isSigCheckOpcode code = true → env.codeSepOffset = targetOff := by
                  intro hSig
                  have hNeCS : (code == "OP_CODESEPARATOR") = false := by
                    cases h : (code == "OP_CODESEPARATOR") with
                    | false => rfl
                    | true =>
                        have hEq := beq_iff_eq.mp h; subst hEq; simp [isSigCheckOpcode] at hSig
                  simp only [hNeCS, Bool.false_eq_true, ↓reduceIte, hSig, ↓reduceIte] at hOffChk
                  cases hC : (curOff == some targetOff) with
                  | false => simp [hC] at hOffChk
                  | true => exact hCur targetOff (beq_iff_eq.mp hC)
                have hCheckSigEq : isSigCheckOpcode code = true → ∀ sig pk,
                    ANF.Eval.Crypto.checkSigTx s.preimage sig pk = txBoundVerifyOneSig env sig pk := by
                  intro hSig sig pk
                  rw [hPre, hTxBound.checkSigTx_eq, Bip143TxDerivation.decodeTxAuthKey?_encodeTxAuthKey]
                  exact txBoundVerifySigAt_eq_txBoundVerifyOneSig tx inputIdx fullLockingScript ecdsaVerify env targetOff sig pk hEv hCS (hOffOfSig hSig)
                have hCheckMultiEq : isSigCheckOpcode code = true → ∀ sigs pks,
                    ANF.Eval.Crypto.checkMultiSigTx s.preimage sigs pks = txBoundMatchMultiSig env sigs pks := by
                  intro hSig sigs pks
                  rw [hPre, hTxBound.checkMultiSigTx_eq, Bip143TxDerivation.decodeTxAuthKey?_encodeTxAuthKey]
                  exact txBoundMatchMultiSigAt_eq_txBoundMatchMultiSig tx inputIdx fullLockingScript ecdsaVerify env targetOff hEv hCS (hOffOfSig hSig) sigs pks
                refine ⟨?_, ?_, ?_, ?_⟩
                · intro hEq pk sig restStk hStk; subst hEq
                  refine ⟨hCheckSigEq (by decide) sig pk, fun hReqNF => ?_⟩
                  rcases hNf with hF | hV | hW
                  · rw [hF] at hReqNF; cases hReqNF
                  · simp [sopsOnlyVerifySigOps] at hV
                  · unfold NullFailCompliantWitness at hW; exact hW.1 pk sig restStk hStk
                · intro hEq pk sig restStk _; subst hEq
                  exact hCheckSigEq (by decide) sig pk
                · intro hEq sigs pks dummy s' hFrm; subst hEq
                  refine ⟨hCheckMultiEq (by decide) sigs pks, fun hReqNF => ?_⟩
                  rcases hNf with hF | hV | hW
                  · rw [hF] at hReqNF; cases hReqNF
                  · simp [sopsOnlyVerifySigOps] at hV
                  · unfold NullFailCompliantWitness at hW; exact hW.1 sigs pks dummy s' hFrm
                · intro hEq sigs pks dummy s' _; subst hEq
                  exact hCheckMultiEq (by decide) sigs pks
            | _ => trivial
          · cases hStep : stepNonIf op s with
            | error _ => trivial
            | ok s1 =>
                have hPre1 := (stepNonIf_preserves_preimage op s s1 hStep).trans hPre
                have hNfRest : env1.flags.requireNullFail = false ∨ sopsOnlyVerifySigOps rest = true ∨ NullFailCompliantWitness env1 rest s1 := by
                  rcases hNf with hF | hV | hW
                  · exact Or.inl ((congrArg BsvExecFlags.requireNullFail hFl1).trans hF)
                  · cases op with
                    | opcode c => simp only [sopsOnlyVerifySigOps, Bool.and_eq_true] at hV; exact Or.inr (Or.inl hV.2)
                    | _ => simp only [sopsOnlyVerifySigOps] at hV; exact Or.inr (Or.inl hV)
                  · unfold NullFailCompliantWitness at hW; rw [hStep] at hW; exact Or.inr (Or.inr hW.2)
                exact ih _ hRestLt env1 cur1 outOff rest s1 (Nat.le_refl _) hHalt1 hEv1 hCS1 hCur1 hPre1 hRestOff hNfRest

/-- **Wave 67 Zero-`BsvConsensusBytesAligned` Discharge for Sig-Using Scripts (Verify-Only, FULL Strict BSV Flags):**
For ANY sig-using script whose sig ops are verify-only (`OP_CHECKSIGVERIFY`/`OP_CHECKMULTISIGVERIFY`,
e.g. `OP_PUSH_TX` and peepholed `assert(checkSig(...))` contracts) passing static `checkBsvStaticSpannedOps`
and `sopsSigOpsAtOffset targetOff`, **`BsvConsensusBytesAligned` holds with ZERO runtime alignment hypotheses**
even under FULL strict BSV flags (`requireNullFail = true, requireMinimalNum = true, requireNullDummy = true, postGenesis = true`)! -/
theorem bsvConsensusBytesAligned_of_static_txBound_verifyOnly
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat) (fullLockingScript : ByteArray)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (flags : BsvExecFlags) (pushTxFlag : UInt8) (targetOff : Nat)
    (codeBytes : ByteArray) (stk alt : List AbsSlot) (s : StackState)
    (hNoMinIf : flags.requireMinimalIf = false)
    (hTxBound : Bip143TxDerivation.AuthBackendTxBound ecdsaVerify)
    (hPre : s.preimage = Bip143TxDerivation.encodeTxAuthKey tx inputIdx
      (fullLockingScript.extract targetOff fullLockingScript.size) pushTxFlag)
    (hStatic : ∀ sops, parseScriptWithOffsets codeBytes = .ok sops →
      sopsSigOpsAtOffset targetOff sops = true ∧
      sopsOnlyVerifySigOps sops = true ∧
      (checkBsvStaticSpannedOps sops stk alt).isSome = true)
    (hRel : AbsStateRel stk alt s) :
    BsvConsensusBytesAligned
      (bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify flags)
      codeBytes s := by
  intro sops hParse
  obtain ⟨hOffB, hVerOnly, hSome⟩ := hStatic sops hParse
  unfold sopsSigOpsAtOffset at hOffB
  cases hOff : sopsSigOpsAtOffsetAux (some 0) targetOff sops with
  | none => simp [hOff] at hOffB
  | some outOff =>
      cases hC : checkBsvStaticSpannedOps sops stk alt with
      | none => rw [hC] at hSome; cases hSome
      | some p =>
          have hAuth := sopsSigOpsAtOffsetAux_auth_sound tx inputIdx fullLockingScript ecdsaVerify pushTxFlag targetOff hTxBound
            (sizeOf sops) { bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify flags with halted := false }
            (some 0) outOff sops s (Nat.le_refl _) rfl rfl rfl (fun o h => by cases h; rfl) hPre hOff (Or.inr (Or.inl hVerOnly))
          exact (bsvConsensusSpannedTraceAligned_of_static_and_auth _ sops stk alt p.1 p.2 s rfl hNoMinIf hC hRel hAuth).1

/-- **Wave 67 / Wave 78B Zero-`BsvConsensusBytesAligned` Discharge for Arbitrary Sig-Using Scripts (`requireNullFail = false`):**
For ANY sig-using script (including non-verify `OP_CHECKSIG` / `OP_CHECKMULTISIG`) under
`flags.requireNullFail = false` (instantiated by `BsvExecFlags.noNullFail` — explicitly distinct
from BSV Chronicle `BsvExecFlags.nVersion2`, which retains `requireNullFail = true`!), passing
static `checkBsvStaticSpannedOps` and `sopsSigOpsAtOffset targetOff` discharges
**`BsvConsensusBytesAligned` with ZERO runtime alignment hypotheses**! -/
theorem bsvConsensusBytesAligned_of_static_txBound_noNullFail
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat) (fullLockingScript : ByteArray)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (flags : BsvExecFlags) (pushTxFlag : UInt8) (targetOff : Nat)
    (codeBytes : ByteArray) (stk alt : List AbsSlot) (s : StackState)
    (hNoNF : flags.requireNullFail = false)
    (hNoMinIf : flags.requireMinimalIf = false)
    (hTxBound : Bip143TxDerivation.AuthBackendTxBound ecdsaVerify)
    (hPre : s.preimage = Bip143TxDerivation.encodeTxAuthKey tx inputIdx
      (fullLockingScript.extract targetOff fullLockingScript.size) pushTxFlag)
    (hStatic : ∀ sops, parseScriptWithOffsets codeBytes = .ok sops →
      sopsSigOpsAtOffset targetOff sops = true ∧
      (checkBsvStaticSpannedOps sops stk alt).isSome = true)
    (hRel : AbsStateRel stk alt s) :
    BsvConsensusBytesAligned
      (bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify flags)
      codeBytes s := by
  intro sops hParse
  obtain ⟨hOffB, hSome⟩ := hStatic sops hParse
  unfold sopsSigOpsAtOffset at hOffB
  cases hOff : sopsSigOpsAtOffsetAux (some 0) targetOff sops with
  | none => simp [hOff] at hOffB
  | some outOff =>
      cases hC : checkBsvStaticSpannedOps sops stk alt with
      | none => rw [hC] at hSome; cases hSome
      | some p =>
          have hAuth := sopsSigOpsAtOffsetAux_auth_sound tx inputIdx fullLockingScript ecdsaVerify pushTxFlag targetOff hTxBound
            (sizeOf sops) { bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify flags with halted := false }
            (some 0) outOff sops s (Nat.le_refl _) rfl rfl rfl (fun o h => by cases h; rfl) hPre hOff (Or.inl hNoNF)
          exact (bsvConsensusSpannedTraceAligned_of_static_and_auth _ sops stk alt p.1 p.2 s rfl hNoMinIf hC hRel hAuth).1

/-- Concrete preset-instantiation check: `BsvExecFlags.noNullFail` satisfies EVERY flag premise of
`bsvConsensusBytesAligned_of_static_txBound_noNullFail` & `compileHexSafe_complete_cf_bsvConsensus_txBound_noNullFail_acceptAgreesClean`! -/
theorem bsvExecFlags_noNullFail_satisfies_hyp :
    BsvExecFlags.noNullFail.postGenesis = true ∧
    BsvExecFlags.noNullFail.requireNullFail = false ∧
    BsvExecFlags.noNullFail.requireMinimalIf = false :=
  ⟨rfl, rfl, rfl⟩

/-- **Wave 67 Zero-`BsvConsensusBytesAligned` Discharge for Arbitrary Sig-Using Scripts (FULL Strict BSV Flags + BIP-146 Witness Only):** -/
theorem bsvConsensusBytesAligned_of_static_txBound_strict
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat) (fullLockingScript : ByteArray)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (flags : BsvExecFlags) (pushTxFlag : UInt8) (targetOff : Nat)
    (codeBytes : ByteArray) (stk alt : List AbsSlot) (s : StackState)
    (hNoMinIf : flags.requireMinimalIf = false)
    (hTxBound : Bip143TxDerivation.AuthBackendTxBound ecdsaVerify)
    (hPre : s.preimage = Bip143TxDerivation.encodeTxAuthKey tx inputIdx
      (fullLockingScript.extract targetOff fullLockingScript.size) pushTxFlag)
    (hStatic : ∀ sops, parseScriptWithOffsets codeBytes = .ok sops →
      sopsSigOpsAtOffset targetOff sops = true ∧
      (checkBsvStaticSpannedOps sops stk alt).isSome = true)
    (hRel : AbsStateRel stk alt s)
    (hNFWitness : ∀ sops, parseScriptWithOffsets codeBytes = .ok sops →
      NullFailCompliantWitness
        { bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify flags with halted := false }
        sops s) :
    BsvConsensusBytesAligned
      (bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify flags)
      codeBytes s := by
  intro sops hParse
  obtain ⟨hOffB, hSome⟩ := hStatic sops hParse
  unfold sopsSigOpsAtOffset at hOffB
  cases hOff : sopsSigOpsAtOffsetAux (some 0) targetOff sops with
  | none => simp [hOff] at hOffB
  | some outOff =>
      cases hC : checkBsvStaticSpannedOps sops stk alt with
      | none => rw [hC] at hSome; cases hSome
      | some p =>
          have hAuth := sopsSigOpsAtOffsetAux_auth_sound tx inputIdx fullLockingScript ecdsaVerify pushTxFlag targetOff hTxBound
            (sizeOf sops) { bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify flags with halted := false }
            (some 0) outOff sops s (Nat.le_refl _) rfl rfl rfl (fun o h => by cases h; rfl) hPre hOff
            (Or.inr (Or.inr (hNFWitness sops hParse)))
          exact (bsvConsensusSpannedTraceAligned_of_static_and_auth _ sops stk alt p.1 p.2 s rfl hNoMinIf hC hRel hAuth).1

/-- **Wave 67 Zero-`BsvConsensusBytesAligned` Sig-Using Capstone 1 (Stateless CF, Verify-Only, FULL Strict BSV Flags):** -/
theorem compileHexSafe_complete_cf_bsvConsensus_txBound_verifyOnly_acceptAgreesClean
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat) (fullLockingScript : ByteArray)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (flags : BsvExecFlags) (pushTxFlag : UInt8) (targetOff : Nat)
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (hex : String) (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (initAbsStk : List AbsSlot)
    (hPG : flags.postGenesis = true)
    (hNoMinIf : flags.requireMinimalIf = false)
    (hTxBound : Bip143TxDerivation.AuthBackendTxBound ecdsaVerify)
    (hPre : initialStack.preimage = Bip143TxDerivation.encodeTxAuthKey tx inputIdx
      (fullLockingScript.extract targetOff fullLockingScript.size) pushTxFlag)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hCF : compSimCFVerifiedB p = true)
    (hVer : checkCompileHexCompleteCF p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p m initialStack)
    (hAbsRel : AbsStackRel initAbsStk initialStack.stack)
    (hCleanPrefix : ∀ bytes, hexToBytes hex = some bytes → codePrefixCleanForOpReturn bytes.toList 0 = true)
    (hStatic : ∀ bytes sops, hexToBytes hex = some bytes → parseScriptWithOffsets bytes = .ok sops →
      sopsSigOpsAtOffset targetOff sops = true ∧
      sopsOnlyVerifySigOps sops = true ∧
      (checkBsvStaticSpannedOps sops initAbsStk []).isSome = true) :
    let env := bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify flags
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
        (runBsvConsensusBytes env bytes initialStack) ∧
      (∀ sFinal, runBsvConsensusBytes env bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) :=
  compileHexSafe_complete_cf_bsvConsensus_acceptAgreesClean
    (bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify flags)
    p m Γ0 hex initialAnf initialStack hPG hCompileHex hCF hVer hPub hΓ0 hInv hAlt0 hT hProps hParams hGates hCleanPrefix
    (fun bytes hHex => bsvConsensusBytesAligned_of_static_txBound_verifyOnly
      tx inputIdx fullLockingScript ecdsaVerify flags pushTxFlag targetOff bytes initAbsStk [] initialStack
      hNoMinIf hTxBound hPre (fun sops hP => hStatic bytes sops hHex hP) ⟨hAbsRel, by rw [hAlt0]; trivial⟩)

/-- **Wave 67 Zero-`BsvConsensusBytesAligned`, Zero-`PushTxOracleConsistent` Stateful Capstone
(Single-Method Stateful + `OP_PUSH_TX` + Post-Genesis `OP_RETURN <stateTail>`, Verify-Only, FULL Strict BSV Flags):**
Discharges BOTH `BsvConsensusBytesAligned` AND `PushTxOracleConsistentFor` directly from
`AuthBackendTxBound ecdsaVerify` + `EcdsaVerifySoundForTxHash ecdsaVerify` + decidable static checks! -/
theorem compileHexSafe_complete_stateful_bsvConsensus_txBound_verifyOnly_acceptAgreesClean_lowS
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat) (fullLockingScript : ByteArray)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (flags : BsvExecFlags) (targetOff : Nat) (realPre : ByteArray)
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart stateTail : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (initAbsStk : List AbsSlot)
    (hPG : flags.postGenesis = true)
    (hNoMinIf : flags.requireMinimalIf = false)
    (hForkId : (pushTxFlagByte sp.flag &&& 0x40) ≠ 0)
    (hEcdsa : Bip143TxDerivation.EcdsaVerifySoundForTxHash ecdsaVerify (pushTxFlagByte sp.flag) (ANF.Eval.Crypto.hash256 realPre))
    (hTxBound : Bip143TxDerivation.AuthBackendTxBound ecdsaVerify)
    (hRealPre : Bip143TxDerivation.serializeBip143Preimage tx inputIdx
      (fullLockingScript.extract targetOff fullLockingScript.size) (pushTxFlagByte sp.flag) = some realPre)
    (hPre : initialStack.preimage = Bip143TxDerivation.encodeTxAuthKey tx inputIdx
      (fullLockingScript.extract targetOff fullLockingScript.size) (pushTxFlagByte sp.flag))
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hVer : checkCompileHexCompleteStateful p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m) codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates p m initialStack)
    (hCodeLen : codePart.size = compileHexPinLen p)
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      Emit.publicMethodsOf (compileHexStackOf p) = [sm] →
      peelParamGates p m sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid)
    (hAbsRel : AbsStackRel initAbsStk initialStack.stack)
    (hCleanPrefix : ∀ bytes, hexToBytes hex = some bytes → codePrefixCleanForOpReturn bytes.toList 0 = true)
    (hStatic : ∀ bytes sops, hexToBytes hex = some bytes → parseScriptWithOffsets bytes = .ok sops →
      sopsSigOpsAtOffset targetOff sops = true ∧
      sopsOnlyVerifySigOps sops = true ∧
      (checkBsvStaticSpannedOps sops initAbsStk []).isSome = true) :
    let env := bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify flags
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m) codePart p.methods initialAnf m.body)
        (runBsvConsensusBytes env (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) initialStack) ∧
      (∀ sFinal,
        runBsvConsensusBytes env (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag) := by
    rw [hPre]
    exact (Bip143TxDerivation.pushTxOracleConsistentFor_of_txBound ecdsaVerify tx inputIdx
      (fullLockingScript.extract targetOff fullLockingScript.size) (pushTxFlagByte sp.flag) realPre
      hForkId hEcdsa hTxBound hRealPre).1
  exact compileHexSafe_complete_stateful_bsvConsensus_acceptAgreesClean_lowS
    (bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify flags)
    p m Γ0 codePart stateTail hex sp initialAnf initialStack hPG hCompileHex hVer hPub hSplit hΓ0 hOracle
    hEntry hGates hCodeLen hPinTop hCleanPrefix
    (fun bytes hHex => bsvConsensusBytesAligned_of_static_txBound_verifyOnly
      tx inputIdx fullLockingScript ecdsaVerify flags (pushTxFlagByte sp.flag) targetOff bytes initAbsStk [] initialStack
      hNoMinIf hTxBound hPre (fun sops hP => hStatic bytes sops hHex hP) ⟨hAbsRel, by rw [hEntry.altEmpty]; trivial⟩)

/-- **Wave 67 / Wave 78B Zero-`BsvConsensusBytesAligned` Sig-Using Capstone 3 (Stateless CF, Arbitrary Sig Ops, `BsvExecFlags.noNullFail`):**
Requires `flags.requireNullFail = false` (instantiated by `BsvExecFlags.noNullFail`, distinct from BSV Chronicle `nVersion2`). -/
theorem compileHexSafe_complete_cf_bsvConsensus_txBound_noNullFail_acceptAgreesClean
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat) (fullLockingScript : ByteArray)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (flags : BsvExecFlags) (pushTxFlag : UInt8) (targetOff : Nat)
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (hex : String) (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (initAbsStk : List AbsSlot)
    (hPG : flags.postGenesis = true)
    (hNoNF : flags.requireNullFail = false)
    (hNoMinIf : flags.requireMinimalIf = false)
    (hTxBound : Bip143TxDerivation.AuthBackendTxBound ecdsaVerify)
    (hPre : initialStack.preimage = Bip143TxDerivation.encodeTxAuthKey tx inputIdx
      (fullLockingScript.extract targetOff fullLockingScript.size) pushTxFlag)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hCF : compSimCFVerifiedB p = true)
    (hVer : checkCompileHexCompleteCF p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p m initialStack)
    (hAbsRel : AbsStackRel initAbsStk initialStack.stack)
    (hCleanPrefix : ∀ bytes, hexToBytes hex = some bytes → codePrefixCleanForOpReturn bytes.toList 0 = true)
    (hStatic : ∀ bytes sops, hexToBytes hex = some bytes → parseScriptWithOffsets bytes = .ok sops →
      sopsSigOpsAtOffset targetOff sops = true ∧
      (checkBsvStaticSpannedOps sops initAbsStk []).isSome = true) :
    let env := bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify flags
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
        (runBsvConsensusBytes env bytes initialStack) ∧
      (∀ sFinal, runBsvConsensusBytes env bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) :=
  compileHexSafe_complete_cf_bsvConsensus_acceptAgreesClean
    (bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify flags)
    p m Γ0 hex initialAnf initialStack hPG hCompileHex hCF hVer hPub hΓ0 hInv hAlt0 hT hProps hParams hGates hCleanPrefix
    (fun bytes hHex => bsvConsensusBytesAligned_of_static_txBound_noNullFail
      tx inputIdx fullLockingScript ecdsaVerify flags pushTxFlag targetOff bytes initAbsStk [] initialStack
      hNoNF hNoMinIf hTxBound hPre (fun sops hP => hStatic bytes sops hHex hP) ⟨hAbsRel, by rw [hAlt0]; trivial⟩)

/-! ## Part 4c: Wave 96 (Audit F5) Path-Sensitive, Separator-Tracking, Plain-Sig-Aware Static BSV Checker -/

/-- Path-sensitive abstract stack slot refining `AbsSlot`:
tracks exact natural numbers (including `OP_0` = empty byte push `exactZeroBytes`) and exact
booleans (`OP_NUMEQUAL`, `OP_NOT`) so multi-method dispatch selectors prune dead arms instead of
merging incompatible arm stack shapes! -/
inductive PathSlot where
  | exactNat (n : Nat)
  | exactZeroBytes
  | exactBool (b : Bool)
  | minNum
  | any
  deriving DecidableEq, Repr

def PathSlot.toAbs : PathSlot → AbsSlot
  | .exactNat n => .exactNat n
  | .exactZeroBytes => .minNum
  | .exactBool _ => .minNum
  | .minNum => .minNum
  | .any => .any

def AbsSlot.toPath : AbsSlot → PathSlot
  | .exactNat n => .exactNat n
  | .minNum => .minNum
  | .any => .any

def PathSlot.satisfies : PathSlot → Value → Prop
  | .exactNat n, v => v = .vBigint (Int.ofNat n)
  | .exactZeroBytes, v => v = .vBytes ByteArray.empty
  | .exactBool b, v => v = .vBool b
  | .minNum, v => valueIsMinimalNum v = true
  | .any, _ => True

def PathSlot.asKnownNat? : PathSlot → Option Nat
  | .exactNat n => some n
  | .exactZeroBytes => some 0
  | _ => none

def PathSlot.asKnownBool? : PathSlot → Option Bool
  | .exactBool b => some b
  | .exactZeroBytes => some false
  | .exactNat 0 => some false
  | .exactNat (_ + 1) => some true
  | _ => none

def PathSlot.join : PathSlot → PathSlot → PathSlot
  | .exactNat n, .exactNat m => if n == m then .exactNat n else .minNum
  | .exactZeroBytes, .exactZeroBytes => .exactZeroBytes
  | .exactBool a, .exactBool b => if a == b then .exactBool a else .minNum
  | .exactNat _, .exactZeroBytes | .exactZeroBytes, .exactNat _
  | .exactNat _, .exactBool _ | .exactBool _, .exactNat _
  | .exactZeroBytes, .exactBool _ | .exactBool _, .exactZeroBytes
  | .exactNat _, .minNum | .minNum, .exactNat _
  | .exactZeroBytes, .minNum | .minNum, .exactZeroBytes
  | .exactBool _, .minNum | .minNum, .exactBool _
  | .minNum, .minNum => .minNum
  | _, _ => .any

/-- Exact concrete-value abstraction for initial `PathSlot` stack (used by concrete witness
applicability checks in `runarVerify --verify-concrete-witnesses`). -/
def pathSlotOfValue : Value → PathSlot
  | .vBigint i => if 0 ≤ i then .exactNat i.toNat else .minNum
  | .vBool b => .exactBool b
  | .vBytes bs =>
      if bs.size == 0 then .exactZeroBytes
      else if isMinimalScriptNum bs then .minNum
      else .any
  | _ => .any

theorem pathSlotOfValue_satisfies (v : Value) : (pathSlotOfValue v).satisfies v := by
  cases v with
  | vBigint i =>
      unfold pathSlotOfValue
      by_cases h : 0 ≤ i
      · simp only [h, ↓reduceIte, PathSlot.satisfies]
        exact congrArg Value.vBigint (Int.toNat_of_nonneg h).symm
      · simp only [h, ↓reduceIte, PathSlot.satisfies]; rfl
  | vBool b => rfl
  | vBytes bs =>
      unfold pathSlotOfValue
      by_cases h0 : (bs.size == 0) = true
      · simp only [h0, ↓reduceIte, PathSlot.satisfies]
        have hSz : bs.size = 0 := beq_iff_eq.mp h0
        cases bs with | mk d =>
        have hD : d = #[] := Array.eq_empty_of_size_eq_zero hSz
        subst hD; rfl
      · simp only [h0, Bool.false_eq_true, ↓reduceIte]
        cases hM : isMinimalScriptNum bs <;> simp [PathSlot.satisfies, valueIsMinimalNum, hM]
  | vOpaque _ => trivial
  | vThis => trivial

def PathStackRel : List PathSlot → List Value → Prop
  | [], [] => True
  | p :: ps, v :: vs => p.satisfies v ∧ PathStackRel ps vs
  | _, _ => False

def PathStateRel (stk alt : List PathSlot) (s : StackState) : Prop :=
  PathStackRel stk s.stack ∧ PathStackRel alt s.altstack

private theorem valueIsMinimalNum_empty_bytes :
    valueIsMinimalNum (.vBytes ByteArray.empty) = true := by
  decide +kernel

private theorem pathSlot_satisfies_toAbs {p : PathSlot} {v : Value} (h : p.satisfies v) :
    p.toAbs.satisfies v := by
  cases p with
  | exactNat n => exact h
  | exactZeroBytes => subst h; exact valueIsMinimalNum_empty_bytes
  | exactBool b => subst h; rfl
  | minNum => exact h
  | any => trivial

private theorem absSlot_satisfies_toPath {a : AbsSlot} {v : Value} (h : a.satisfies v) :
    a.toPath.satisfies v := by
  cases a <;> exact h

private theorem pathStackRel_toAbs : ∀ {ps : List PathSlot} {vs : List Value},
    PathStackRel ps vs → AbsStackRel (ps.map PathSlot.toAbs) vs
  | [], [], _ => trivial
  | _ :: _, _ :: _, ⟨h1, hr⟩ => ⟨pathSlot_satisfies_toAbs h1, pathStackRel_toAbs hr⟩

private theorem absStackRel_toPath : ∀ {as : List AbsSlot} {vs : List Value},
    AbsStackRel as vs → PathStackRel (as.map AbsSlot.toPath) vs
  | [], [], _ => trivial
  | _ :: _, _ :: _, ⟨h1, hr⟩ => ⟨absSlot_satisfies_toPath h1, absStackRel_toPath hr⟩

private theorem pathSlot_satisfies_join_left {a b : PathSlot} {v : Value} (h : a.satisfies v) :
    (a.join b).satisfies v := by
  have hMin : ∀ {x : PathSlot}, x.satisfies v → x ≠ .any → valueIsMinimalNum v = true := by
    intro x hx hne
    cases x with
    | exactNat _ => subst hx; rfl
    | exactZeroBytes => subst hx; exact valueIsMinimalNum_empty_bytes
    | exactBool _ => subst hx; rfl
    | minNum => exact hx
    | any => exact absurd rfl hne
  cases a with
  | exactNat n =>
      cases b with
      | exactNat m =>
          unfold PathSlot.join
          by_cases hEq : (n == m) = true
          · simp only [hEq, ↓reduceIte]; exact h
          · simp only [hEq, Bool.false_eq_true, ↓reduceIte]; exact hMin h (fun hc => by cases hc)
      | exactZeroBytes | exactBool _ | minNum => exact hMin h (fun hc => by cases hc)
      | any => trivial
  | exactZeroBytes =>
      cases b with
      | exactZeroBytes => exact h
      | exactNat _ | exactBool _ | minNum => exact hMin h (fun hc => by cases hc)
      | any => trivial
  | exactBool ba =>
      cases b with
      | exactBool bb =>
          unfold PathSlot.join
          by_cases hEq : (ba == bb) = true
          · simp only [hEq, ↓reduceIte]; exact h
          · simp only [hEq, Bool.false_eq_true, ↓reduceIte]; exact hMin h (fun hc => by cases hc)
      | exactNat _ | exactZeroBytes | minNum => exact hMin h (fun hc => by cases hc)
      | any => trivial
  | minNum =>
      cases b <;> first | exact h | trivial
  | any => cases b <;> trivial

private theorem pathSlot_satisfies_join_right {a b : PathSlot} {v : Value} (h : b.satisfies v) :
    (a.join b).satisfies v := by
  have hMin : ∀ {x : PathSlot}, x.satisfies v → x ≠ .any → valueIsMinimalNum v = true := by
    intro x hx hne
    cases x with
    | exactNat _ => subst hx; rfl
    | exactZeroBytes => subst hx; exact valueIsMinimalNum_empty_bytes
    | exactBool _ => subst hx; rfl
    | minNum => exact hx
    | any => exact absurd rfl hne
  cases a with
  | exactNat n =>
      cases b with
      | exactNat m =>
          unfold PathSlot.join
          by_cases hEq : (n == m) = true
          · simp only [hEq, ↓reduceIte]; rw [beq_iff_eq.mp hEq]; exact h
          · simp only [hEq, Bool.false_eq_true, ↓reduceIte]; exact hMin h (fun hc => by cases hc)
      | exactZeroBytes | exactBool _ | minNum => exact hMin h (fun hc => by cases hc)
      | any => trivial
  | exactZeroBytes =>
      cases b with
      | exactZeroBytes => exact h
      | exactNat _ | exactBool _ | minNum => exact hMin h (fun hc => by cases hc)
      | any => trivial
  | exactBool ba =>
      cases b with
      | exactBool bb =>
          unfold PathSlot.join
          by_cases hEq : (ba == bb) = true
          · simp only [hEq, ↓reduceIte]; rw [beq_iff_eq.mp hEq]; exact h
          · simp only [hEq, Bool.false_eq_true, ↓reduceIte]; exact hMin h (fun hc => by cases hc)
      | exactNat _ | exactZeroBytes | minNum => exact hMin h (fun hc => by cases hc)
      | any => trivial
  | minNum =>
      cases b with
      | any => trivial
      | _ => exact hMin h (fun hc => by cases hc)
  | any => cases b <;> trivial

def joinPathList? : List PathSlot → List PathSlot → Option (List PathSlot)
  | [], [] => some []
  | a :: ra, b :: rb =>
      match joinPathList? ra rb with
      | some r => some (a.join b :: r)
      | none => none
  | _, _ => none

private theorem joinPathList?_sound_left : ∀ {xs ys zs : List PathSlot} {vs : List Value},
    joinPathList? xs ys = some zs → PathStackRel xs vs → PathStackRel zs vs
  | [], [], zs, [], hJ, _ => by cases hJ; trivial
  | a :: ra, b :: rb, zs, v :: vs, hJ, ⟨hv, hr⟩ => by
      unfold joinPathList? at hJ
      cases hR : joinPathList? ra rb with
      | none => simp [hR] at hJ
      | some r =>
          simp only [hR, Option.some.injEq] at hJ; subst hJ
          exact ⟨pathSlot_satisfies_join_left hv, joinPathList?_sound_left hR hr⟩
  | [], _ :: _, _, _, hJ, _ => by simp [joinPathList?] at hJ
  | _ :: _, [], _, _, hJ, _ => by simp [joinPathList?] at hJ
  | [], [], _, _ :: _, _, hRel => False.elim hRel
  | _ :: _, _ :: _, _, [], _, hRel => False.elim hRel

private theorem joinPathList?_sound_right : ∀ {xs ys zs : List PathSlot} {vs : List Value},
    joinPathList? xs ys = some zs → PathStackRel ys vs → PathStackRel zs vs
  | [], [], zs, [], hJ, _ => by cases hJ; trivial
  | a :: ra, b :: rb, zs, v :: vs, hJ, ⟨hv, hr⟩ => by
      unfold joinPathList? at hJ
      cases hR : joinPathList? ra rb with
      | none => simp [hR] at hJ
      | some r =>
          simp only [hR, Option.some.injEq] at hJ; subst hJ
          exact ⟨pathSlot_satisfies_join_right hv, joinPathList?_sound_right hR hr⟩
  | [], _ :: _, _, _, hJ, _ => by simp [joinPathList?] at hJ
  | _ :: _, [], _, _, hJ, _ => by simp [joinPathList?] at hJ
  | [], [], _, _ :: _, _, hRel => False.elim hRel
  | _ :: _, _ :: _, _, [], _, hRel => False.elim hRel

private def pathPick? : Nat → List PathSlot → Option PathSlot
  | _, [] => none
  | 0, a :: _ => some a
  | d + 1, _ :: r => pathPick? d r

private def pathRemoveAt? : Nat → List PathSlot → Option (PathSlot × List PathSlot)
  | _, [] => none
  | 0, a :: r => some (a, r)
  | d + 1, b :: r =>
      match pathRemoveAt? d r with
      | some (a, r') => some (a, b :: r')
      | none => none

private theorem pathPick?_sound : ∀ (d : Nat) (ps : List PathSlot) (vs : List Value) (a : PathSlot),
    pathPick? d ps = some a → PathStackRel ps vs →
    d < vs.length ∧ a.satisfies vs[d]!
  | d, [], _, _, hP, _ => by cases d <;> cases hP
  | _, _ :: _, [], _, _, hRel => False.elim hRel
  | 0, a :: _, v :: _, a', hP, ⟨hv, _⟩ => by cases hP; exact ⟨Nat.zero_lt_succ _, hv⟩
  | d + 1, _ :: rp, _ :: rv, a, hP, ⟨_, hr⟩ => by
      obtain ⟨hLt, hS⟩ := pathPick?_sound d rp rv a hP hr
      exact ⟨Nat.succ_lt_succ hLt, hS⟩

private theorem pathRemoveAt?_sound : ∀ (d : Nat) (ps : List PathSlot) (vs : List Value)
    (a : PathSlot) (ps' : List PathSlot),
    pathRemoveAt? d ps = some (a, ps') → PathStackRel ps vs →
    d < vs.length ∧ a.satisfies vs[d]! ∧ PathStackRel ps' (vs.eraseIdx d)
  | d, [], _, _, _, hR, _ => by cases d <;> cases hR
  | _, _ :: _, [], _, _, _, hRel => False.elim hRel
  | 0, a :: _, v :: _, a', ps', hR, ⟨hv, hr⟩ => by
      cases hR; exact ⟨Nat.zero_lt_succ _, hv, hr⟩
  | d + 1, b :: rp, vb :: rv, a, ps', hR, ⟨hb, hr⟩ => by
      unfold pathRemoveAt? at hR
      cases hRec : pathRemoveAt? d rp with
      | none => rw [hRec] at hR; cases hR
      | some pair =>
          rcases pair with ⟨a0, r'⟩
          rw [hRec] at hR
          simp only [Option.some.injEq, Prod.mk.injEq] at hR
          obtain ⟨rfl, rfl⟩ := hR
          obtain ⟨hLt, hv, hr'⟩ := pathRemoveAt?_sound d rp rv a0 r' hRec hr
          exact ⟨Nat.succ_lt_succ hLt, hv, hb, hr'⟩

private theorem pathSlot_asKnownNat?_sound {p : PathSlot} {v : Value} {n : Nat}
    (hSat : p.satisfies v) (hN : p.asKnownNat? = some n) :
    asNum? v = some (Int.ofNat n) ∧ valueIsMinimalNum v = true := by
  cases p with
  | exactNat m =>
      simp only [PathSlot.asKnownNat?, Option.some.injEq] at hN; subst hN; subst hSat
      exact ⟨rfl, rfl⟩
  | exactZeroBytes =>
      simp only [PathSlot.asKnownNat?, Option.some.injEq] at hN; subst hN; subst hSat
      exact ⟨by decide +kernel, by decide +kernel⟩
  | exactBool _ | minNum | any => cases hN

private theorem pathSlot_asKnownBool?_sound {p : PathSlot} {v : Value} {b : Bool}
    (hSat : p.satisfies v) (hB : p.asKnownBool? = some b) :
    asBool? v = some b := by
  cases p with
  | exactBool b0 =>
      simp only [PathSlot.asKnownBool?, Option.some.injEq] at hB; subst hB; subst hSat; rfl
  | exactZeroBytes =>
      simp only [PathSlot.asKnownBool?, Option.some.injEq] at hB; subst hB; subst hSat; decide +kernel
  | exactNat n =>
      cases n with
      | zero =>
          simp only [PathSlot.asKnownBool?, Option.some.injEq] at hB; subst hB; subst hSat; rfl
      | succ k =>
          simp only [PathSlot.asKnownBool?, Option.some.injEq] at hB; subst hB; subst hSat
          simp only [asBool?, Option.some.injEq]
          exact decide_eq_true (Int.ofNat_ne_zero.mpr (Nat.succ_ne_zero k))
  | minNum | any => cases hB

/-- Wave 105 (F5): Path-sensitive single-opcode transfer function parameterized by
`requireMinNum` (strict v1 `true` vs Chronicle v2 relaxed `false`). Consumes only operand
slots and preserves every untouched lower stack slot! -/
def checkPathStaticOpcodeFor (requireMinNum : Bool) (code : String) (stk alt : List PathSlot) :
    Option (List PathSlot × List PathSlot) :=
  let fallback :=
    match checkBsvStaticOpcodeFor requireMinNum code (stk.map PathSlot.toAbs) (alt.map PathSlot.toAbs) with
    | some (s', a') => some (s'.map AbsSlot.toPath, a'.map AbsSlot.toPath)
    | none => none
  if code == "OP_NUMEQUAL" then
    match stk with
    | b :: a :: r =>
        match a.asKnownNat?, b.asKnownNat? with
        | some na, some nb => some (.exactBool (na == nb) :: r, alt)
        | _, _ => fallback
    | _ => none
  else if code == "OP_NOT" then
    match stk with
    | a :: r =>
        match a.asKnownBool? with
        | some ba => if !requireMinNum || (a.toAbs).isMin then some (.exactBool (!ba) :: r, alt) else none
        | none => fallback
    | _ => none
  else if code == "OP_DUP" then match stk with | a :: r => some (a :: a :: r, alt) | _ => none
  else if code == "OP_DROP" then match stk with | _ :: r => some (r, alt) | _ => none
  else if code == "OP_VERIFY" then match stk with | _ :: r => some (r, alt) | _ => none
  else if code == "OP_SWAP" then match stk with | a :: b :: r => some (b :: a :: r, alt) | _ => none
  else if code == "OP_OVER" then match stk with | a :: b :: r => some (b :: a :: b :: r, alt) | _ => none
  else if code == "OP_ROT" then match stk with | a :: b :: c :: r => some (c :: a :: b :: r, alt) | _ => none
  else if code == "OP_NIP" then match stk with | a :: _ :: r => some (a :: r, alt) | _ => none
  else if code == "OP_TUCK" then match stk with | a :: b :: r => some (a :: b :: a :: r, alt) | _ => none
  else if code == "OP_2DUP" then match stk with | a :: b :: r => some (a :: b :: a :: b :: r, alt) | _ => none
  else if code == "OP_2DROP" then match stk with | _ :: _ :: r => some (r, alt) | _ => none
  else if code == "OP_2SWAP" then match stk with | a :: b :: c :: d :: r => some (c :: d :: a :: b :: r, alt) | _ => none
  else if code == "OP_TOALTSTACK" then match stk with | a :: r => some (r, a :: alt) | _ => none
  else if code == "OP_FROMALTSTACK" then match alt with | a :: r => some (a :: stk, r) | _ => none
  else if code == "OP_NOP" then some (stk, alt)
  else if code == "OP_CODESEPARATOR" then some (stk, alt)
  else fallback

def checkPathStaticOpcode (code : String) (stk alt : List PathSlot) :
    Option (List PathSlot × List PathSlot) :=
  checkPathStaticOpcodeFor true code stk alt

/-- Path-sensitive single-op transfer function parameterized by `requireMinNum`, preserving
exact `PathSlot`s across shuffles, pushes, `OP_NUMEQUAL`, and `OP_NOT`, and delegating all
remaining opcodes to `checkBsvStaticOpcodeFor requireMinNum`! -/
def checkPathStaticNonIfFor (requireMinNum : Bool) (op : StackOp) (stk alt : List PathSlot) :
    Option (List PathSlot × List PathSlot) :=
  match op with
  | .push (.bigint i) => some ((if 0 ≤ i then .exactNat i.toNat else .minNum) :: stk, alt)
  | .push (.bool b) => some (.exactBool b :: stk, alt)
  | .push (.bytes bs) =>
      let sl := if bs.size == 0 then .exactZeroBytes
                else if isMinimalScriptNum bs then .minNum
                else .any
      some (sl :: stk, alt)
  | .dup => match stk with | a :: r => some (a :: a :: r, alt) | _ => none
  | .drop => match stk with | _ :: r => some (r, alt) | _ => none
  | .swap => match stk with | a :: b :: r => some (b :: a :: r, alt) | _ => none
  | .nip => match stk with | a :: _ :: r => some (a :: r, alt) | _ => none
  | .over => match stk with | a :: b :: r => some (b :: a :: b :: r, alt) | _ => none
  | .rot => match stk with | a :: b :: c :: r => some (c :: a :: b :: r, alt) | _ => none
  | .tuck => match stk with | a :: b :: r => some (a :: b :: a :: r, alt) | _ => none
  | .pick d | .pickStruct d =>
      match pathPick? d stk with | some a => some (a :: stk, alt) | none => none
  | .roll d =>
      match pathRemoveAt? d stk with | some (a, r') => some (a :: r', alt) | none => none
  | .opcode code => checkPathStaticOpcodeFor requireMinNum code stk alt
  | .ifOp _ _ | .placeholder _ _ | .pushCodesepIndex | .rawBytes _ => none

def checkPathStaticNonIf (op : StackOp) (stk alt : List PathSlot) :
    Option (List PathSlot × List PathSlot) :=
  checkPathStaticNonIfFor true op stk alt

/-- Wave 105 (F5) regression witness: in relaxed mode (`requireMinNum = false`), `OP_1ADD`
on `[.any, .any]` yields `[.minNum, .any]` — preserving the untouched lower `.any` slot! -/
theorem checkPathStaticNonIfFor_relaxed_preserves_untouched_any :
    checkPathStaticNonIfFor false (.opcode "OP_1ADD") [.any, .any] [] = some ([.minNum, .any], []) := by
  decide

private theorem checkPathStaticNonIfFor_sound
    (requireMinNum : Bool)
    (env : BsvConsensusEnv) (op : StackOp) (stk alt stk' alt' : List PathSlot) (s : StackState)
    (hReqMin : env.flags.requireMinimalNum = true → requireMinNum = true)
    (hChk : checkPathStaticNonIfFor requireMinNum op stk alt = some (stk', alt'))
    (hRel : PathStateRel stk alt s)
    (hAuth : opAuthAlignedProp env op s) :
    opConsensusAlignedProp env op s ∧
    (∀ s', stepNonIf op s = .ok s' → PathStateRel stk' alt' s') := by
  have hRunFallback (code : String)
      (hAuthC : BsvAuthOnlyOpcodeAligned env code s)
      (hC : (match checkBsvStaticOpcodeFor requireMinNum code (stk.map PathSlot.toAbs) (alt.map PathSlot.toAbs) with
             | some (s', a') => some (s'.map AbsSlot.toPath, a'.map AbsSlot.toPath)
             | none => none) = some (stk', alt')) :
      opConsensusAlignedProp env (.opcode code) s ∧
      (∀ s', stepNonIf (.opcode code) s = .ok s' → PathStateRel stk' alt' s') := by
    cases hB : checkBsvStaticOpcodeFor requireMinNum code (stk.map PathSlot.toAbs) (alt.map PathSlot.toAbs) with
    | none => simp [hB] at hC
    | some pair =>
        rcases pair with ⟨sa, aa⟩
        simp only [hB, Option.some.injEq, Prod.mk.injEq] at hC
        obtain ⟨rfl, rfl⟩ := hC
        have hAbs : AbsStateRel (stk.map PathSlot.toAbs) (alt.map PathSlot.toAbs) s :=
          ⟨pathStackRel_toAbs hRel.1, pathStackRel_toAbs hRel.2⟩
        have ⟨hAl, hPres⟩ := checkBsvStaticOpcodeFor_sound requireMinNum env code _ _ sa aa s hReqMin hB hAbs hAuthC
        exact ⟨hAl, fun s' hRun => ⟨absStackRel_toPath (hPres s' hRun).1, absStackRel_toPath (hPres s' hRun).2⟩⟩
  cases op with
  | ifOp _ _ | placeholder _ _ | pushCodesepIndex | rawBytes _ => cases hChk
  | push pv =>
      cases pv with
      | bigint i =>
          cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
          simp [stepNonIf, StackState.push] at hRun; subst hRun
          refine ⟨⟨?_, hRel.1⟩, hRel.2⟩
          by_cases hi : 0 ≤ i
          · simp only [hi, ↓reduceIte, PathSlot.satisfies]
            exact congrArg Value.vBigint (Int.toNat_of_nonneg hi).symm
          · simp only [hi, ↓reduceIte, PathSlot.satisfies]; rfl
      | bool b =>
          cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
          simp [stepNonIf, StackState.push] at hRun; subst hRun
          exact ⟨⟨rfl, hRel.1⟩, hRel.2⟩
      | bytes bs =>
          cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
          simp [stepNonIf, StackState.push] at hRun; subst hRun
          refine ⟨⟨?_, hRel.1⟩, hRel.2⟩
          by_cases h0 : (bs.size == 0) = true
          · simp only [h0, ↓reduceIte, PathSlot.satisfies]
            have hSz : bs.size = 0 := beq_iff_eq.mp h0
            cases bs with | mk d =>
            have hD : d = #[] := Array.eq_empty_of_size_eq_zero hSz
            subst hD; rfl
          · simp only [h0, Bool.false_eq_true, ↓reduceIte]
            cases hM : isMinimalScriptNum bs <;> simp [PathSlot.satisfies, valueIsMinimalNum, hM]
  | dup =>
      cases stk with | nil => cases hChk | cons a r =>
      cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
      cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons v rv =>
      simp [stepNonIf, applyDup, StackState.push] at hRun; subst hRun
      exact ⟨⟨hRel.1.1, hRel.1.1, hRel.1.2⟩, hRel.2⟩
  | drop =>
      cases stk with | nil => cases hChk | cons a r =>
      cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
      cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons v rv =>
      simp [stepNonIf, applyDrop] at hRun; subst hRun; exact ⟨hRel.1.2, hRel.2⟩
  | swap =>
      cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
      cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
      cases s with | mk vs al =>
      cases vs with | nil => exact False.elim hRel.1 | cons va r1v =>
      cases r1v with | nil => exact False.elim hRel.1.2 | cons vb rv =>
      simp [stepNonIf, applySwap] at hRun; subst hRun
      exact ⟨⟨hRel.1.2.1, hRel.1.1, hRel.1.2.2⟩, hRel.2⟩
  | nip =>
      cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
      cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
      cases s with | mk vs al =>
      cases vs with | nil => exact False.elim hRel.1 | cons va r1v =>
      cases r1v with | nil => exact False.elim hRel.1.2 | cons vb rv =>
      simp [stepNonIf, applyNip] at hRun; subst hRun
      exact ⟨⟨hRel.1.1, hRel.1.2.2⟩, hRel.2⟩
  | over =>
      cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
      cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
      cases s with | mk vs al =>
      cases vs with | nil => exact False.elim hRel.1 | cons va r1v =>
      cases r1v with | nil => exact False.elim hRel.1.2 | cons vb rv =>
      simp [stepNonIf, applyOver] at hRun; subst hRun
      exact ⟨⟨hRel.1.2.1, hRel.1.1, hRel.1.2.1, hRel.1.2.2⟩, hRel.2⟩
  | rot =>
      cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r2 =>
      cases r2 with | nil => cases hChk | cons c r =>
      cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
      cases s with | mk vs al =>
      cases vs with | nil => exact False.elim hRel.1 | cons va r1v =>
      cases r1v with | nil => exact False.elim hRel.1.2 | cons vb r2v =>
      cases r2v with | nil => exact False.elim hRel.1.2.2 | cons vc rv =>
      simp [stepNonIf, applyRot] at hRun; subst hRun
      exact ⟨⟨hRel.1.2.2.1, hRel.1.1, hRel.1.2.1, hRel.1.2.2.2⟩, hRel.2⟩
  | tuck =>
      cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
      cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
      cases s with | mk vs al =>
      cases vs with | nil => exact False.elim hRel.1 | cons va r1v =>
      cases r1v with | nil => exact False.elim hRel.1.2 | cons vb rv =>
      simp [stepNonIf, applyTuck] at hRun; subst hRun
      exact ⟨⟨hRel.1.1, hRel.1.2.1, hRel.1.1, hRel.1.2.2⟩, hRel.2⟩
  | pick d | pickStruct d =>
      unfold checkPathStaticNonIfFor at hChk; dsimp only at hChk
      cases hP : pathPick? d stk with
      | none => rw [hP] at hChk; cases hChk
      | some a =>
          rw [hP] at hChk; cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
          obtain ⟨hLt, hSat⟩ := pathPick?_sound d stk s.stack a hP hRel.1
          unfold stepNonIf applyPick applyPickStruct StackState.push at hRun
          have hNotGe : ¬(d ≥ s.stack.length) := by omega
          simp only [hNotGe, ↓reduceIte] at hRun
          cases hRun
          exact ⟨⟨hSat, hRel.1⟩, hRel.2⟩
  | roll d =>
      unfold checkPathStaticNonIfFor at hChk; dsimp only at hChk
      cases hR : pathRemoveAt? d stk with
      | none => rw [hR] at hChk; cases hChk
      | some pair =>
          rcases pair with ⟨a, r'⟩
          rw [hR] at hChk; cases hChk; refine ⟨trivial, fun s' hRun => ?_⟩
          obtain ⟨hLt, hSat, hRel'⟩ := pathRemoveAt?_sound d stk s.stack a r' hR hRel.1
          unfold stepNonIf applyRoll at hRun
          have hNotGe : ¬(d ≥ s.stack.length) := by omega
          simp only [hNotGe, ↓reduceIte] at hRun
          cases hRun
          exact ⟨⟨hSat, hRel'⟩, hRel.2⟩
  | opcode code =>
      have hAlign0 : numericOperandCount code = 0 → code ≠ "OP_CHECKMULTISIG" → code ≠ "OP_CHECKMULTISIGVERIFY" →
          opConsensusAlignedProp env (.opcode code) s := fun h0 hN1 hN2 =>
        ⟨fun _ => by rw [h0]; rfl, hAuth.1, hAuth.2.1, fun h => h.elim (fun h1 => absurd h1 hN1) (fun h2 => absurd h2 hN2)⟩
      unfold checkPathStaticNonIfFor checkPathStaticOpcodeFor at hChk
      dsimp only at hChk
      by_cases hNE : code = "OP_NUMEQUAL"
      · subst hNE
        simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases stk with
        | nil => cases hChk
        | cons b r1 =>
            cases r1 with
            | nil => cases hChk
            | cons a r =>
                dsimp only at hChk
                cases hNA : a.asKnownNat? with
                | some na =>
                    cases hNB : b.asKnownNat? with
                    | some nb =>
                        rw [hNA, hNB] at hChk; cases hChk
                        cases s with | mk vs al =>
                        cases vs with | nil => exact False.elim hRel.1 | cons vb r1v =>
                        cases r1v with | nil => exact False.elim hRel.1.2 | cons va rv =>
                        obtain ⟨hNumA, hMinA⟩ := pathSlot_asKnownNat?_sound hRel.1.2.1 hNA
                        obtain ⟨hNumB, hMinB⟩ := pathSlot_asKnownNat?_sound hRel.1.1 hNB
                        refine ⟨⟨fun _ => by simp [numericOperandCount, topNumericOperandsMinimal, hMinA, hMinB],
                                 hAuth.1, hAuth.2.1, fun h => h.elim (fun h1 => absurd h1 (by decide)) (fun h2 => absurd h2 (by decide))⟩,
                                fun s' hRun => ?_⟩
                        simp only [stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push,
                          hNumA, hNumB, Except.ok.injEq] at hRun
                        subst hRun
                        have hEqB : decide (Int.ofNat na = Int.ofNat nb) = (na == nb) := by
                          by_cases h : na = nb
                          · subst h; simp
                          · have hI : Int.ofNat na ≠ Int.ofNat nb := fun he => h (Int.ofNat.inj he)
                            rw [decide_eq_false hI, beq_false_of_ne h]
                        rw [hEqB]
                        exact ⟨⟨rfl, hRel.1.2.2⟩, hRel.2⟩
                    | none => rw [hNA, hNB] at hChk; exact hRunFallback "OP_NUMEQUAL" hAuth hChk
                | none => rw [hNA] at hChk; exact hRunFallback "OP_NUMEQUAL" hAuth hChk
      rw [if_neg (by simp [hNE])] at hChk
      by_cases hNot : code = "OP_NOT"
      · subst hNot
        simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases stk with
        | nil => cases hChk
        | cons a r =>
            dsimp only at hChk
            cases hBA : a.asKnownBool? with
            | some ba =>
                rw [hBA] at hChk
                cases hGuard : (!requireMinNum || (a.toAbs).isMin) with
                | false => simp [hGuard] at hChk
                | true =>
                    simp only [hGuard, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
                    obtain ⟨rfl, rfl⟩ := hChk
                    cases s with | mk vs al =>
                    cases vs with | nil => exact False.elim hRel.1 | cons va rv =>
                    have hMinV : env.flags.requireMinimalNum = true →
                        topNumericOperandsMinimal (numericOperandCount "OP_NOT") (va :: rv) = true := by
                      intro hEnvMin
                      have hRM := hReqMin hEnvMin
                      rw [hRM] at hGuard
                      simp only [Bool.not_true, Bool.false_or] at hGuard
                      have hMV : valueIsMinimalNum va = true :=
                        AbsSlot.satisfies_isMin (pathSlot_satisfies_toAbs hRel.1.1) hGuard
                      simp [numericOperandCount, topNumericOperandsMinimal, hMV]
                    have hBoolV : asBool? va = some ba := pathSlot_asKnownBool?_sound hRel.1.1 hBA
                    refine ⟨⟨hMinV,
                             hAuth.1, hAuth.2.1, fun h => h.elim (fun h1 => absurd h1 (by decide)) (fun h2 => absurd h2 (by decide))⟩,
                            fun s' hRun => ?_⟩
                    simp only [stepNonIf, runOpcode, StackState.pop?, hBoolV, Except.ok.injEq] at hRun
                    subst hRun
                    exact ⟨⟨rfl, hRel.1.2⟩, hRel.2⟩
            | none => rw [hBA] at hChk; exact hRunFallback "OP_NOT" hAuth hChk
      rw [if_neg (by simp [hNot])] at hChk
      by_cases hDup : code = "OP_DUP"
      · subst hDup; simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases stk with | nil => cases hChk | cons a r =>
        cases hChk; refine ⟨hAlign0 rfl (by decide) (by decide), fun s' hRun => ?_⟩
        cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va rv =>
        simp [stepNonIf, runOpcode, applyDup, StackState.push] at hRun; subst hRun
        exact ⟨⟨hRel.1.1, hRel.1.1, hRel.1.2⟩, hRel.2⟩
      rw [if_neg (by simp [hDup])] at hChk
      by_cases hDrp : code = "OP_DROP"
      · subst hDrp; simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases stk with | nil => cases hChk | cons a r =>
        cases hChk; refine ⟨hAlign0 rfl (by decide) (by decide), fun s' hRun => ?_⟩
        cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va rv =>
        simp [stepNonIf, runOpcode, applyDrop] at hRun; subst hRun; exact ⟨hRel.1.2, hRel.2⟩
      rw [if_neg (by simp [hDrp])] at hChk
      by_cases hVer : code = "OP_VERIFY"
      · subst hVer; simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases stk with | nil => cases hChk | cons a r =>
        cases hChk; refine ⟨hAlign0 rfl (by decide) (by decide), fun s' hRun => ?_⟩
        cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va rv =>
        simp only [stepNonIf, runOpcode, StackState.pop?] at hRun
        cases hB : asBool? va with
        | none => rw [hB] at hRun; cases hRun
        | some b =>
            cases b with
            | false => rw [hB] at hRun; cases hRun
            | true => rw [hB] at hRun; cases hRun; exact ⟨hRel.1.2, hRel.2⟩
      rw [if_neg (by simp [hVer])] at hChk
      by_cases hSwp : code = "OP_SWAP"
      · subst hSwp; simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
        cases hChk; refine ⟨hAlign0 rfl (by decide) (by decide), fun s' hRun => ?_⟩
        cases s with | mk vs al =>
        cases vs with | nil => exact False.elim hRel.1 | cons va r1v =>
        cases r1v with | nil => exact False.elim hRel.1.2 | cons vb rv =>
        simp [stepNonIf, runOpcode, applySwap] at hRun; subst hRun
        exact ⟨⟨hRel.1.2.1, hRel.1.1, hRel.1.2.2⟩, hRel.2⟩
      rw [if_neg (by simp [hSwp])] at hChk
      by_cases hOvr : code = "OP_OVER"
      · subst hOvr; simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
        cases hChk; refine ⟨hAlign0 rfl (by decide) (by decide), fun s' hRun => ?_⟩
        cases s with | mk vs al =>
        cases vs with | nil => exact False.elim hRel.1 | cons va r1v =>
        cases r1v with | nil => exact False.elim hRel.1.2 | cons vb rv =>
        simp [stepNonIf, runOpcode, applyOver] at hRun; subst hRun
        exact ⟨⟨hRel.1.2.1, hRel.1.1, hRel.1.2.1, hRel.1.2.2⟩, hRel.2⟩
      rw [if_neg (by simp [hOvr])] at hChk
      by_cases hRot : code = "OP_ROT"
      · subst hRot; simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r2 =>
        cases r2 with | nil => cases hChk | cons c r =>
        cases hChk; refine ⟨hAlign0 rfl (by decide) (by decide), fun s' hRun => ?_⟩
        cases s with | mk vs al =>
        cases vs with | nil => exact False.elim hRel.1 | cons va r1v =>
        cases r1v with | nil => exact False.elim hRel.1.2 | cons vb r2v =>
        cases r2v with | nil => exact False.elim hRel.1.2.2 | cons vc rv =>
        simp [stepNonIf, runOpcode, applyRot] at hRun; subst hRun
        exact ⟨⟨hRel.1.2.2.1, hRel.1.1, hRel.1.2.1, hRel.1.2.2.2⟩, hRel.2⟩
      rw [if_neg (by simp [hRot])] at hChk
      by_cases hNip : code = "OP_NIP"
      · subst hNip; simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
        cases hChk; refine ⟨hAlign0 rfl (by decide) (by decide), fun s' hRun => ?_⟩
        cases s with | mk vs al =>
        cases vs with | nil => exact False.elim hRel.1 | cons va r1v =>
        cases r1v with | nil => exact False.elim hRel.1.2 | cons vb rv =>
        simp [stepNonIf, runOpcode, applyNip] at hRun; subst hRun
        exact ⟨⟨hRel.1.1, hRel.1.2.2⟩, hRel.2⟩
      rw [if_neg (by simp [hNip])] at hChk
      by_cases hTck : code = "OP_TUCK"
      · subst hTck; simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
        cases hChk; refine ⟨hAlign0 rfl (by decide) (by decide), fun s' hRun => ?_⟩
        cases s with | mk vs al =>
        cases vs with | nil => exact False.elim hRel.1 | cons va r1v =>
        cases r1v with | nil => exact False.elim hRel.1.2 | cons vb rv =>
        simp [stepNonIf, runOpcode, applyTuck] at hRun; subst hRun
        exact ⟨⟨hRel.1.1, hRel.1.2.1, hRel.1.1, hRel.1.2.2⟩, hRel.2⟩
      rw [if_neg (by simp [hTck])] at hChk
      by_cases h2D : code = "OP_2DUP"
      · subst h2D; simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
        cases hChk; refine ⟨hAlign0 rfl (by decide) (by decide), fun s' hRun => ?_⟩
        cases s with | mk vs al =>
        cases vs with | nil => exact False.elim hRel.1 | cons va r1v =>
        cases r1v with | nil => exact False.elim hRel.1.2 | cons vb rv =>
        simp [stepNonIf, runOpcode, applyOver] at hRun; subst hRun
        exact ⟨⟨hRel.1.1, hRel.1.2.1, hRel.1.1, hRel.1.2.1, hRel.1.2.2⟩, hRel.2⟩
      rw [if_neg (by simp [h2D])] at hChk
      by_cases h2Dr : code = "OP_2DROP"
      · subst h2Dr; simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r =>
        cases hChk; refine ⟨hAlign0 rfl (by decide) (by decide), fun s' hRun => ?_⟩
        cases s with | mk vs al =>
        cases vs with | nil => exact False.elim hRel.1 | cons va r1v =>
        cases r1v with | nil => exact False.elim hRel.1.2 | cons vb rv =>
        simp [stepNonIf, runOpcode, applyDrop] at hRun; subst hRun
        exact ⟨hRel.1.2.2, hRel.2⟩
      rw [if_neg (by simp [h2Dr])] at hChk
      by_cases h2Sw : code = "OP_2SWAP"
      · subst h2Sw; simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases stk with | nil => cases hChk | cons a r1 => cases r1 with | nil => cases hChk | cons b r2 =>
        cases r2 with | nil => cases hChk | cons c r3 => cases r3 with | nil => cases hChk | cons d r =>
        cases hChk; refine ⟨hAlign0 rfl (by decide) (by decide), fun s' hRun => ?_⟩
        cases s with | mk vs al =>
        cases vs with | nil => exact False.elim hRel.1 | cons va r1v =>
        cases r1v with | nil => exact False.elim hRel.1.2 | cons vb r2v =>
        cases r2v with | nil => exact False.elim hRel.1.2.2 | cons vc r3v =>
        cases r3v with | nil => exact False.elim hRel.1.2.2.2 | cons vd rv =>
        simp [stepNonIf, runOpcode, apply2Swap] at hRun; subst hRun
        exact ⟨⟨hRel.1.2.2.1, hRel.1.2.2.2.1, hRel.1.1, hRel.1.2.1, hRel.1.2.2.2.2⟩, hRel.2⟩
      rw [if_neg (by simp [h2Sw])] at hChk
      by_cases hToA : code = "OP_TOALTSTACK"
      · subst hToA; simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases stk with | nil => cases hChk | cons a r =>
        cases hChk; refine ⟨hAlign0 rfl (by decide) (by decide), fun s' hRun => ?_⟩
        cases s with | mk vs al => cases vs with | nil => exact False.elim hRel.1 | cons va rv =>
        simp [stepNonIf, runOpcode, StackState.pop?] at hRun; subst hRun
        exact ⟨hRel.1.2, ⟨hRel.1.1, hRel.2⟩⟩
      rw [if_neg (by simp [hToA])] at hChk
      by_cases hFrA : code = "OP_FROMALTSTACK"
      · subst hFrA; simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases alt with | nil => cases hChk | cons a r =>
        cases hChk; refine ⟨hAlign0 rfl (by decide) (by decide), fun s' hRun => ?_⟩
        cases s with | mk vs al => cases al with | nil => exact False.elim hRel.2 | cons va rv =>
        simp [stepNonIf, runOpcode, StackState.push] at hRun; subst hRun
        exact ⟨⟨hRel.2.1, hRel.1⟩, hRel.2.2⟩
      rw [if_neg (by simp [hFrA])] at hChk
      by_cases hNop : code = "OP_NOP"
      · subst hNop; simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases hChk; refine ⟨hAlign0 rfl (by decide) (by decide), fun s' hRun => ?_⟩
        simp [stepNonIf, runOpcode] at hRun; subst hRun; exact hRel
      rw [if_neg (by simp [hNop])] at hChk
      by_cases hCS : code = "OP_CODESEPARATOR"
      · subst hCS; simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases hChk; refine ⟨hAlign0 rfl (by decide) (by decide), fun s' hRun => ?_⟩
        simp [stepNonIf, runOpcode] at hRun; subst hRun; exact hRel
      rw [if_neg (by simp [hCS])] at hChk
      exact hRunFallback code hAuth hChk

def stackOpDiagName : StackOp → String
  | .opcode c => c
  | .push _ => "PUSH"
  | .dup => "OP_DUP"
  | .drop => "OP_DROP"
  | .swap => "OP_SWAP"
  | .nip => "OP_NIP"
  | .over => "OP_OVER"
  | .rot => "OP_ROT"
  | .tuck => "OP_TUCK"
  | .pick d => s!"OP_PICK({d})"
  | .pickStruct d => s!"OP_PICK_STRUCT({d})"
  | .roll d => s!"OP_ROLL({d})"
  | .ifOp _ _ => "OP_IF"
  | .placeholder i n => s!"PLACEHOLDER({i},{n})"
  | .pushCodesepIndex => "PUSH_CODESEP_INDEX"
  | .rawBytes bs => s!"RAW_BYTES({bs.size}B)"

def stackOpIsOpReturn : StackOp → Bool
  | .opcode "OP_RETURN" => true
  | _ => false

/-- Result of path-sensitive static BSV consensus verification (Audit F5):
records the final abstract stacks, tracked `OP_CODESEPARATOR` offset, and every executed
`(sigOpcode, codeSepOffset)` pair along the checked path. -/
structure PathStaticResult where
  stk : List PathSlot
  alt : List PathSlot
  codeSepOffset : Option Nat
  sigOps : List (String × Nat)
  deriving Repr

def stepCodeSepOff (op : StackOp) (endOff : Nat) (curOff : Option Nat) : Option Nat :=
  match op with
  | .opcode "OP_CODESEPARATOR" => some endOff
  | _ => curOff

/-- Path-sensitive, separator-tracking static BSV consensus checker (Audit F5):
- Prunes dead `OP_IF`/`OP_ELSE` arms when the condition is statically known (e.g. method selector!).
- Tracks `OP_CODESEPARATOR` byte offsets per branch (supporting mid-script `OP_CODESEPARATOR` like `CovenantVault`!).
- Supports BOTH strict `nVersion = 1` (`requireMinNum = true`) AND Chronicle `nVersion = 2` (`requireMinNum = false`).
- Records every executed sig-op `(code, offset)` (supporting plain `OP_CHECKSIG` / `OP_CHECKMULTISIG`!).
- Returns exact first-failure diagnostics (`Except.error msg`) if any opcode/offset fails! -/
def checkPathStaticSpannedOps (requireMinNum requireMinPush : Bool) :
    List SpannedOp → List PathSlot → List PathSlot → Option Nat → Except String PathStaticResult
  | [], stk, alt, curOff => .ok { stk, alt, codeSepOffset := curOff, sigOps := [] }
  | .leaf op startOff endOff nonMinDepth nonMinPush :: rest, stk, alt, curOff =>
      if requireMinNum && nonMinDepth then
        .error s!"offset {startOff}: non-minimal depth push ({stackOpDiagName op})"
      else if requireMinPush && nonMinPush then
        .error s!"offset {startOff}: non-minimal pushdata ({stackOpDiagName op})"
      else if stackOpIsOpReturn op then
        .error s!"offset {startOff}: unexpected OP_RETURN in code prefix"
      else
        let nextOff : Option Nat := stepCodeSepOff op endOff curOff
        let sigHere : Except String (List (String × Nat)) :=
          match op with
          | .opcode code =>
              if isSigCheckOpcode code then
                match curOff with
                | some off => .ok [(code, off)]
                | none => .error s!"offset {startOff}: ambiguous OP_CODESEPARATOR offset before {code}"
              else .ok []
          | _ => .ok []
        match sigHere with
        | .error e => .error e
        | .ok sHere =>
            let stepped : Option (List PathSlot × List PathSlot) :=
              checkPathStaticNonIfFor requireMinNum op stk alt
            match stepped with
            | none => .error s!"offset {startOff}: abstract step failed on {stackOpDiagName op} (stackHeight={stk.length})"
            | some (stk', alt') =>
                match checkPathStaticSpannedOps requireMinNum requireMinPush rest stk' alt' nextOff with
                | .error e => .error e
                | .ok r => .ok { r with sigOps := sHere ++ r.sigOps }
  | .ifOp thn els startOff _ :: rest, stk, alt, curOff =>
      match stk with
      | [] => .error s!"offset {startOff}: OP_IF stack underflow"
      | cond :: stk0 =>
          match cond.asKnownBool? with
          | some true =>
              match checkPathStaticSpannedOps requireMinNum requireMinPush thn stk0 alt curOff with
              | .error e => .error e
              | .ok rT =>
                  match checkPathStaticSpannedOps requireMinNum requireMinPush rest rT.stk rT.alt rT.codeSepOffset with
                  | .error e => .error e
                  | .ok rR => .ok { rR with sigOps := rT.sigOps ++ rR.sigOps }
          | some false =>
              match els with
              | none => checkPathStaticSpannedOps requireMinNum requireMinPush rest stk0 alt curOff
              | some elsB =>
                  match checkPathStaticSpannedOps requireMinNum requireMinPush elsB stk0 alt curOff with
                  | .error e => .error e
                  | .ok rE =>
                      match checkPathStaticSpannedOps requireMinNum requireMinPush rest rE.stk rE.alt rE.codeSepOffset with
                      | .error e => .error e
                      | .ok rR => .ok { rR with sigOps := rE.sigOps ++ rR.sigOps }
          | none =>
              match checkPathStaticSpannedOps requireMinNum requireMinPush thn stk0 alt curOff with
              | .error e => .error e
              | .ok rT =>
                  match els with
                  | none =>
                      match joinPathList? rT.stk stk0, joinPathList? rT.alt alt with
                      | some stkM, some altM =>
                          let offM := if rT.codeSepOffset == curOff then curOff else none
                          match checkPathStaticSpannedOps requireMinNum requireMinPush rest stkM altM offM with
                          | .error e => .error e
                          | .ok rR => .ok { rR with sigOps := rT.sigOps ++ rR.sigOps }
                      | _, _ => .error s!"offset {startOff}: OP_IF branch stack height mismatch (then={rT.stk.length}, skip={stk0.length})"
                  | some elsB =>
                      match checkPathStaticSpannedOps requireMinNum requireMinPush elsB stk0 alt curOff with
                      | .error e => .error e
                      | .ok rE =>
                          match joinPathList? rT.stk rE.stk, joinPathList? rT.alt rE.alt with
                          | some stkM, some altM =>
                              let offM := if rT.codeSepOffset == rE.codeSepOffset then rT.codeSepOffset else none
                              match checkPathStaticSpannedOps requireMinNum requireMinPush rest stkM altM offM with
                              | .error e => .error e
                              | .ok rR => .ok { rR with sigOps := rT.sigOps ++ rE.sigOps ++ rR.sigOps }
                          | _, _ => .error s!"offset {startOff}: OP_IF/OP_ELSE stack height mismatch (then={rT.stk.length}, else={rE.stk.length})"
termination_by sops _ _ _ => sizeOf sops
decreasing_by
  all_goals
    simp_wf
    omega

/-- **Wave 96 + Wave 105 (Audit F5) Path-Sensitive Static BSV Trace-Alignment Theorem
(Strict v1 AND Relaxed Chronicle v2):**
For ANY profile `(reqMin, reqPush)` respecting `env.flags.requireMinimalNum → reqMin` and
`env.flags.requireMinimalPush → reqPush`, whenever
`checkPathStaticSpannedOps reqMin reqPush sops stk alt curOff = .ok res`, `PathStateRel stk alt s`,
`env.halted = false`, `env.flags.requireMinimalIf = false`, and `BsvAuthOnlySpannedTraceAligned env sops s`:
**`BsvConsensusSpannedTraceAligned env sops s`** holds! -/
theorem bsvConsensusSpannedTraceAligned_of_pathStaticFor
    (reqMin reqPush : Bool)
    (env : BsvConsensusEnv) (sops : List SpannedOp)
    (stk alt : List PathSlot) (curOff : Option Nat) (res : PathStaticResult) (s : StackState)
    (hHalted : env.halted = false)
    (hNoMinIf : env.flags.requireMinimalIf = false)
    (hReqMin : env.flags.requireMinimalNum = true → reqMin = true)
    (hReqPush : env.flags.requireMinimalPush = true → reqPush = true)
    (hChk : checkPathStaticSpannedOps reqMin reqPush sops stk alt curOff = .ok res)
    (hRel : PathStateRel stk alt s)
    (hAuth : BsvAuthOnlySpannedTraceAligned env sops s) :
    BsvConsensusSpannedTraceAligned env sops s ∧
    (∀ s' env', runBsvConsensusSpannedOpsAux env sops s = .ok (s', env') →
      PathStateRel res.stk res.alt s' ∧ env'.halted = false ∧ env'.flags = env.flags) := by
  suffices h : ∀ (n : Nat) (env : BsvConsensusEnv) (sops : List SpannedOp)
      (stk alt : List PathSlot) (curOff : Option Nat) (res : PathStaticResult) (s : StackState),
      sizeOf sops ≤ n →
      env.halted = false →
      env.flags.requireMinimalIf = false →
      (env.flags.requireMinimalNum = true → reqMin = true) →
      (env.flags.requireMinimalPush = true → reqPush = true) →
      checkPathStaticSpannedOps reqMin reqPush sops stk alt curOff = .ok res →
      PathStateRel stk alt s →
      BsvAuthOnlySpannedTraceAligned env sops s →
      BsvConsensusSpannedTraceAligned env sops s ∧
      (∀ s' env', runBsvConsensusSpannedOpsAux env sops s = .ok (s', env') →
        PathStateRel res.stk res.alt s' ∧ env'.halted = false ∧ env'.flags = env.flags) by
    exact h (sizeOf sops) env sops stk alt curOff res s (Nat.le_refl _) hHalted hNoMinIf hReqMin hReqPush hChk hRel hAuth
  intro n
  refine Nat.strongRecOn n fun n ih => ?_
  intro env sops stk alt curOff res s hSz hHalted hNoMinIf hReqMin hReqPush hChk hRel hAuth
  cases sops with
  | nil =>
      unfold checkPathStaticSpannedOps at hChk
      cases hChk
      refine ⟨by unfold BsvConsensusSpannedTraceAligned; trivial, fun s' env' hR => ?_⟩
      unfold runBsvConsensusSpannedOpsAux at hR; cases hR; exact ⟨hRel, hHalted, rfl⟩
  | cons sop rest =>
      have hRestLt : sizeOf rest < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
      cases sop with
      | leaf op startOff endOff nonMinDepth nonMinPush =>
          unfold checkPathStaticSpannedOps at hChk
          by_cases h1 : (reqMin && nonMinDepth) = true
          · simp [h1] at hChk
          · simp only [Bool.eq_false_iff.mpr h1, Bool.false_eq_true, ↓reduceIte] at hChk
            by_cases h2 : (reqPush && nonMinPush) = true
            · simp [h2] at hChk
            · simp only [Bool.eq_false_iff.mpr h2, Bool.false_eq_true, ↓reduceIte] at hChk
              cases hRet : stackOpIsOpReturn op with
              | true => simp [hRet] at hChk
              | false =>
                  simp only [hRet, Bool.false_eq_true, ↓reduceIte] at hChk
                  cases hSig : (match op with
                    | .opcode code =>
                        if isSigCheckOpcode code then
                          match curOff with
                          | some off => Except.ok [(code, off)]
                          | none => Except.error s!"offset {startOff}: ambiguous OP_CODESEPARATOR offset before {code}"
                        else Except.ok []
                    | _ => Except.ok []) with
                  | error _ => rw [hSig] at hChk; cases hChk
                  | ok sHere =>
                      rw [hSig] at hChk; dsimp only at hChk
                      cases hSt : checkPathStaticNonIfFor reqMin op stk alt with
                      | none => rw [hSt] at hChk; cases hChk
                      | some pair =>
                          rcases pair with ⟨stk', alt'⟩
                          rw [hSt] at hChk; dsimp only at hChk
                          cases hRest : checkPathStaticSpannedOps reqMin reqPush rest stk' alt' (stepCodeSepOff op endOff curOff) with
                          | error _ => rw [hRest] at hChk; cases hChk
                          | ok rR =>
                              rw [hRest] at hChk; cases hChk
                              have hNoRet : op ≠ .opcode "OP_RETURN" := by
                                intro hEq; subst hEq; simp [stackOpIsOpReturn] at hRet
                              have hOpRetBool : isOpReturnOp op = false :=
                                isOpReturnOp_eq_false_of_ne op hNoRet
                              have hDepthOk : env.flags.requireMinimalNum = true → nonMinDepth = false := by
                                intro hM; have hRM := hReqMin hM
                                cases hD : nonMinDepth
                                · rfl
                                · exfalso; exact h1 (by simp [hRM, hD])
                              have hPushOk : env.flags.requireMinimalPush = true → nonMinPush = false := by
                                intro hP; have hRP := hReqPush hP
                                cases hD : nonMinPush
                                · rfl
                                · exfalso; exact h2 (by simp [hRP, hD])
                              unfold BsvAuthOnlySpannedTraceAligned at hAuth
                              obtain ⟨hAuthHere, hAuthRest0⟩ := hAuth
                              obtain ⟨hAlignOp, hPres⟩ :=
                                checkPathStaticNonIfFor_sound reqMin env op stk alt stk' alt' s hReqMin hSt hRel hAuthHere
                              have hStepEq : stepBsvConsensusNonIf env op s = stepNonIf op s := by
                                cases op with
                                | opcode code => exact runBsvConsensusOpcode_eq_runOpcode env code s hAlignOp
                                | ifOp _ _ => exact False.elim hAlignOp
                                | _ => rfl
                              let envNext := match op with | .opcode "OP_CODESEPARATOR" => { env with codeSepOffset := endOff } | _ => env
                              have hEnvNextH : envNext.halted = false := by
                                dsimp only [envNext]; cases op with
                                | opcode c => by_cases hc : c = "OP_CODESEPARATOR" <;> simp [hc, hHalted]
                                | _ => exact hHalted
                              have hEnvNextF : envNext.flags = env.flags := by
                                dsimp only [envNext]; cases op with
                                | opcode c => by_cases hc : c = "OP_CODESEPARATOR" <;> simp [hc]
                                | _ => rfl
                              have hEnvNextMI : envNext.flags.requireMinimalIf = false := by
                                rw [hEnvNextF]; exact hNoMinIf
                              have hEnvNextRM : envNext.flags.requireMinimalNum = true → reqMin = true := by
                                rw [hEnvNextF]; exact hReqMin
                              have hEnvNextRP : envNext.flags.requireMinimalPush = true → reqPush = true := by
                                rw [hEnvNextF]; exact hReqPush
                              refine ⟨?_, ?_⟩
                              · unfold BsvConsensusSpannedTraceAligned
                                refine ⟨fun _ => hNoRet, hDepthOk, hPushOk, hAlignOp, ?_⟩
                                cases hStep : stepNonIf op s with
                                | error _ => trivial
                                | ok s1 =>
                                    have hAR : BsvAuthOnlySpannedTraceAligned envNext rest s1 := by
                                      rw [hStep] at hAuthRest0; exact hAuthRest0
                                    exact (ih _ hRestLt envNext rest stk' alt' _ rR s1 (Nat.le_refl _)
                                      hEnvNextH hEnvNextMI hEnvNextRM hEnvNextRP hRest (hPres s1 hStep) hAR).1
                              · intro s' env' hRun
                                unfold runBsvConsensusSpannedOpsAux at hRun
                                have hNoDepthFail : (env.flags.requireMinimalNum && nonMinDepth) = false := by
                                  cases hM : env.flags.requireMinimalNum
                                  · rfl
                                  · simp [hDepthOk hM]
                                have hNoPushFail : (env.flags.requireMinimalPush && nonMinPush) = false := by
                                  cases hP : env.flags.requireMinimalPush
                                  · rfl
                                  · simp [hPushOk hP]
                                simp only [hHalted, hOpRetBool, hNoDepthFail, hNoPushFail, Bool.and_false,
                                  Bool.false_eq_true, ↓reduceIte, hStepEq] at hRun
                                cases hStep : stepNonIf op s with
                                | error _ => rw [hStep] at hRun; cases hRun
                                | ok s1 =>
                                    rw [hStep] at hRun; dsimp only at hRun
                                    have hAR : BsvAuthOnlySpannedTraceAligned envNext rest s1 := by
                                      rw [hStep] at hAuthRest0; exact hAuthRest0
                                    split at hRun
                                    · have hE : { env with codeSepOffset := endOff, halted := false } = envNext := by
                                        cases env; simp [envNext] at hHalted ⊢; exact hHalted
                                      rw [hE] at hRun
                                      obtain ⟨hRelOut, hHOut, hFOut⟩ :=
                                        (ih _ hRestLt envNext rest stk' alt' _ rR s1 (Nat.le_refl _)
                                          hEnvNextH hEnvNextMI hEnvNextRM hEnvNextRP hRest (hPres s1 hStep) hAR).2 s' env' hRun
                                      exact ⟨hRelOut, hHOut, hFOut.trans hEnvNextF⟩
                                    · rename_i hNeCS
                                      have hE : env = envNext := by
                                        dsimp only [envNext]
                                        split
                                        · exfalso; exact hNeCS rfl
                                        · rfl
                                      rw [hE] at hRun
                                      obtain ⟨hRelOut, hHOut, hFOut⟩ :=
                                        (ih _ hRestLt envNext rest stk' alt' _ rR s1 (Nat.le_refl _)
                                          hEnvNextH hEnvNextMI hEnvNextRM hEnvNextRP hRest (hPres s1 hStep) hAR).2 s' env' hRun
                                      exact ⟨hRelOut, hHOut, hFOut.trans hEnvNextF⟩
      | ifOp thn els startOff endOff =>
          have hThnLt : sizeOf thn < n := by
            simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec] at hSz; omega
          unfold checkPathStaticSpannedOps at hChk
          cases stk with
          | nil => cases hChk
          | cons cond stk0 =>
              dsimp only at hChk
              cases s with | mk vs al outs prs pre =>
              cases vs with
              | nil => exact False.elim hRel.1
              | cons vCond vs0 =>
                  have hPop : ({ stack := vCond :: vs0, altstack := al, outputs := outs, props := prs, preimage := pre } : StackState).pop? =
                      some (vCond, { stack := vs0, altstack := al, outputs := outs, props := prs, preimage := pre }) := rfl
                  let s0 : StackState := { stack := vs0, altstack := al, outputs := outs, props := prs, preimage := pre }
                  have hRel0 : PathStateRel stk0 alt s0 := ⟨hRel.1.2, hRel.2⟩
                  unfold BsvAuthOnlySpannedTraceAligned at hAuth
                  rw [hPop] at hAuth; dsimp only at hAuth
                  cases hKB : cond.asKnownBool? with
                  | some b =>
                      have hBoolEq : asBool? vCond = some b := pathSlot_asKnownBool?_sound hRel.1.1 hKB
                      rw [hKB] at hChk
                      cases b with
                      | true =>
                          dsimp only at hChk
                          cases hThn : checkPathStaticSpannedOps reqMin reqPush thn stk0 alt curOff with
                          | error _ => rw [hThn] at hChk; cases hChk
                          | ok rT =>
                              rw [hThn] at hChk; dsimp only at hChk
                              cases hRest : checkPathStaticSpannedOps reqMin reqPush rest rT.stk rT.alt rT.codeSepOffset with
                              | error _ => rw [hRest] at hChk; cases hChk
                              | ok rR =>
                                  rw [hRest] at hChk; cases hChk
                                  rw [hBoolEq] at hAuth; dsimp only at hAuth
                                  have ihT := ih _ hThnLt env thn stk0 alt curOff rT s0 (Nat.le_refl _)
                                    hHalted hNoMinIf hReqMin hReqPush hThn hRel0 hAuth.1
                                  refine ⟨?_, ?_⟩
                                  · unfold BsvConsensusSpannedTraceAligned
                                    rw [hPop]; dsimp only
                                    refine ⟨(fun h => by rw [hNoMinIf] at h; cases h), ?_⟩
                                    rw [hBoolEq]; dsimp only
                                    refine ⟨ihT.1, ?_⟩
                                    cases hRunT : runBsvConsensusSpannedOpsAux env thn s0 with
                                    | error _ => trivial
                                    | ok pair =>
                                        rcases pair with ⟨s1, env1⟩
                                        have hAuthR := hAuth.2; rw [hRunT] at hAuthR
                                        obtain ⟨hRT, hH1, hF1⟩ := ihT.2 s1 env1 hRunT
                                        exact (ih _ hRestLt env1 rest rT.stk rT.alt rT.codeSepOffset rR s1 (Nat.le_refl _)
                                          hH1 (hF1 ▸ hNoMinIf) (hF1 ▸ hReqMin) (hF1 ▸ hReqPush) hRest hRT hAuthR).1
                                  · intro s' env' hRun
                                    unfold runBsvConsensusSpannedOpsAux at hRun
                                    simp only [hHalted, Bool.false_eq_true, ↓reduceIte, hPop] at hRun
                                    simp only [hNoMinIf, Bool.false_and, Bool.false_eq_true, ↓reduceIte, hBoolEq] at hRun
                                    cases hRunT : runBsvConsensusSpannedOpsAux env thn s0 with
                                    | error _ => rw [hRunT] at hRun; cases hRun
                                    | ok pair =>
                                        rcases pair with ⟨s1, env1⟩
                                        rw [hRunT] at hRun; dsimp only at hRun
                                        have hAuthR := hAuth.2; rw [hRunT] at hAuthR
                                        obtain ⟨hRT, hH1, hF1⟩ := ihT.2 s1 env1 hRunT
                                        simp only [hH1, Bool.false_eq_true, ↓reduceIte] at hRun
                                        obtain ⟨hRR, hH2, hF2⟩ :=
                                          (ih _ hRestLt env1 rest rT.stk rT.alt rT.codeSepOffset rR s1 (Nat.le_refl _)
                                            hH1 (hF1 ▸ hNoMinIf) (hF1 ▸ hReqMin) (hF1 ▸ hReqPush) hRest hRT hAuthR).2 s' env' hRun
                                        exact ⟨hRR, hH2, hF2.trans hF1⟩
                      | false =>
                          dsimp only at hChk
                          rw [hBoolEq] at hAuth; dsimp only at hAuth
                          cases els with
                          | none =>
                              dsimp only at hChk
                              have ihR := ih _ hRestLt env rest stk0 alt curOff res s0 (Nat.le_refl _)
                                hHalted hNoMinIf hReqMin hReqPush hChk hRel0 hAuth
                              refine ⟨?_, ?_⟩
                              · unfold BsvConsensusSpannedTraceAligned
                                rw [hPop]; dsimp only
                                refine ⟨(fun h => by rw [hNoMinIf] at h; cases h), ?_⟩
                                rw [hBoolEq]; dsimp only
                                exact ihR.1
                              · intro s' env' hRun
                                unfold runBsvConsensusSpannedOpsAux at hRun
                                simp only [hHalted, Bool.false_eq_true, ↓reduceIte, hPop] at hRun
                                simp only [hNoMinIf, Bool.false_and, Bool.false_eq_true, ↓reduceIte, hBoolEq] at hRun
                                exact ihR.2 s' env' hRun
                          | some elsB =>
                              have hElsLt : sizeOf elsB < n := by
                                simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec, Option.some.sizeOf_spec] at hSz; omega
                              dsimp only at hChk
                              cases hEls : checkPathStaticSpannedOps reqMin reqPush elsB stk0 alt curOff with
                              | error _ => rw [hEls] at hChk; cases hChk
                              | ok rE =>
                                  rw [hEls] at hChk; dsimp only at hChk
                                  cases hRest : checkPathStaticSpannedOps reqMin reqPush rest rE.stk rE.alt rE.codeSepOffset with
                                  | error _ => rw [hRest] at hChk; cases hChk
                                  | ok rR =>
                                      rw [hRest] at hChk; cases hChk
                                      have ihE := ih _ hElsLt env elsB stk0 alt curOff rE s0 (Nat.le_refl _)
                                        hHalted hNoMinIf hReqMin hReqPush hEls hRel0 hAuth.1
                                      refine ⟨?_, ?_⟩
                                      · unfold BsvConsensusSpannedTraceAligned
                                        rw [hPop]; dsimp only
                                        refine ⟨(fun h => by rw [hNoMinIf] at h; cases h), ?_⟩
                                        rw [hBoolEq]; dsimp only
                                        refine ⟨ihE.1, ?_⟩
                                        cases hRunE : runBsvConsensusSpannedOpsAux env elsB s0 with
                                        | error _ => trivial
                                        | ok pair =>
                                            rcases pair with ⟨s1, env1⟩
                                            have hAuthR := hAuth.2; rw [hRunE] at hAuthR
                                            obtain ⟨hRE, hH1, hF1⟩ := ihE.2 s1 env1 hRunE
                                            exact (ih _ hRestLt env1 rest rE.stk rE.alt rE.codeSepOffset rR s1 (Nat.le_refl _)
                                              hH1 (hF1 ▸ hNoMinIf) (hF1 ▸ hReqMin) (hF1 ▸ hReqPush) hRest hRE hAuthR).1
                                      · intro s' env' hRun
                                        unfold runBsvConsensusSpannedOpsAux at hRun
                                        simp only [hHalted, Bool.false_eq_true, ↓reduceIte, hPop] at hRun
                                        simp only [hNoMinIf, Bool.false_and, Bool.false_eq_true, ↓reduceIte, hBoolEq] at hRun
                                        cases hRunE : runBsvConsensusSpannedOpsAux env elsB s0 with
                                        | error _ => rw [hRunE] at hRun; cases hRun
                                        | ok pair =>
                                            rcases pair with ⟨s1, env1⟩
                                            rw [hRunE] at hRun; dsimp only at hRun
                                            have hAuthR := hAuth.2; rw [hRunE] at hAuthR
                                            obtain ⟨hRE, hH1, hF1⟩ := ihE.2 s1 env1 hRunE
                                            simp only [hH1, Bool.false_eq_true, ↓reduceIte] at hRun
                                            obtain ⟨hRR, hH2, hF2⟩ :=
                                              (ih _ hRestLt env1 rest rE.stk rE.alt rE.codeSepOffset rR s1 (Nat.le_refl _)
                                                hH1 (hF1 ▸ hNoMinIf) (hF1 ▸ hReqMin) (hF1 ▸ hReqPush) hRest hRE hAuthR).2 s' env' hRun
                                            exact ⟨hRR, hH2, hF2.trans hF1⟩
                  | none =>
                      rw [hKB] at hChk; dsimp only at hChk
                      cases hThn : checkPathStaticSpannedOps reqMin reqPush thn stk0 alt curOff with
                      | error _ => rw [hThn] at hChk; cases hChk
                      | ok rT =>
                          rw [hThn] at hChk; dsimp only at hChk
                          cases els with
                          | none =>
                              dsimp only at hChk
                              cases hJS : joinPathList? rT.stk stk0 with
                              | none => rw [hJS] at hChk; cases hChk
                              | some stkM =>
                                  cases hJA : joinPathList? rT.alt alt with
                                  | none => rw [hJS, hJA] at hChk; cases hChk
                                  | some altM =>
                                      rw [hJS, hJA] at hChk; dsimp only at hChk
                                      cases hRest : checkPathStaticSpannedOps reqMin reqPush rest stkM altM
                                          (if rT.codeSepOffset == curOff then curOff else none) with
                                      | error _ => rw [hRest] at hChk; cases hChk
                                      | ok rR =>
                                          rw [hRest] at hChk; cases hChk
                                          refine ⟨?_, ?_⟩
                                          · unfold BsvConsensusSpannedTraceAligned
                                            rw [hPop]; dsimp only
                                            refine ⟨(fun h => by rw [hNoMinIf] at h; cases h), ?_⟩
                                            cases hB : asBool? vCond with
                                            | none => trivial
                                            | some b =>
                                                rw [hB] at hAuth; dsimp only at hAuth
                                                cases b with
                                                | true =>
                                                    have ihT := ih _ hThnLt env thn stk0 alt curOff rT s0 (Nat.le_refl _)
                                                      hHalted hNoMinIf hReqMin hReqPush hThn hRel0 hAuth.1
                                                    refine ⟨ihT.1, ?_⟩
                                                    cases hRunT : runBsvConsensusSpannedOpsAux env thn s0 with
                                                    | error _ => trivial
                                                    | ok pair =>
                                                        rcases pair with ⟨s1, env1⟩
                                                        have hAuthR := hAuth.2; rw [hRunT] at hAuthR
                                                        obtain ⟨hRT, hH1, hF1⟩ := ihT.2 s1 env1 hRunT
                                                        have hRM : PathStateRel stkM altM s1 :=
                                                          ⟨joinPathList?_sound_left hJS hRT.1, joinPathList?_sound_left hJA hRT.2⟩
                                                        exact (ih _ hRestLt env1 rest stkM altM _ rR s1 (Nat.le_refl _)
                                                          hH1 (hF1 ▸ hNoMinIf) (hF1 ▸ hReqMin) (hF1 ▸ hReqPush) hRest hRM hAuthR).1
                                                | false =>
                                                    have hRM : PathStateRel stkM altM s0 :=
                                                      ⟨joinPathList?_sound_right hJS hRel0.1, joinPathList?_sound_right hJA hRel0.2⟩
                                                    exact (ih _ hRestLt env rest stkM altM _ rR s0 (Nat.le_refl _)
                                                      hHalted hNoMinIf hReqMin hReqPush hRest hRM hAuth).1
                                          · intro s' env' hRun
                                            unfold runBsvConsensusSpannedOpsAux at hRun
                                            simp only [hHalted, Bool.false_eq_true, ↓reduceIte, hPop] at hRun
                                            simp only [hNoMinIf, Bool.false_and, Bool.false_eq_true, ↓reduceIte] at hRun
                                            cases hB : asBool? vCond with
                                            | none => rw [hB] at hRun; cases hRun
                                            | some b =>
                                                rw [hB] at hRun hAuth; dsimp only at hRun hAuth
                                                cases b with
                                                | true =>
                                                    have ihT := ih _ hThnLt env thn stk0 alt curOff rT s0 (Nat.le_refl _)
                                                      hHalted hNoMinIf hReqMin hReqPush hThn hRel0 hAuth.1
                                                    cases hRunT : runBsvConsensusSpannedOpsAux env thn s0 with
                                                    | error _ => rw [hRunT] at hRun; cases hRun
                                                    | ok pair =>
                                                        rcases pair with ⟨s1, env1⟩
                                                        rw [hRunT] at hRun; dsimp only at hRun
                                                        have hAuthR := hAuth.2; rw [hRunT] at hAuthR
                                                        obtain ⟨hRT, hH1, hF1⟩ := ihT.2 s1 env1 hRunT
                                                        simp only [hH1, Bool.false_eq_true, ↓reduceIte] at hRun
                                                        have hRM : PathStateRel stkM altM s1 :=
                                                          ⟨joinPathList?_sound_left hJS hRT.1, joinPathList?_sound_left hJA hRT.2⟩
                                                        obtain ⟨hRR, hH2, hF2⟩ :=
                                                          (ih _ hRestLt env1 rest stkM altM _ rR s1 (Nat.le_refl _)
                                                            hH1 (hF1 ▸ hNoMinIf) (hF1 ▸ hReqMin) (hF1 ▸ hReqPush) hRest hRM hAuthR).2 s' env' hRun
                                                        exact ⟨hRR, hH2, hF2.trans hF1⟩
                                                | false =>
                                                    have hRM : PathStateRel stkM altM s0 :=
                                                      ⟨joinPathList?_sound_right hJS hRel0.1, joinPathList?_sound_right hJA hRel0.2⟩
                                                    exact (ih _ hRestLt env rest stkM altM _ rR s0 (Nat.le_refl _)
                                                      hHalted hNoMinIf hReqMin hReqPush hRest hRM hAuth).2 s' env' hRun
                          | some elsB =>
                              have hElsLt : sizeOf elsB < n := by
                                simp only [List.cons.sizeOf_spec, SpannedOp.ifOp.sizeOf_spec, Option.some.sizeOf_spec] at hSz; omega
                              dsimp only at hChk
                              cases hEls : checkPathStaticSpannedOps reqMin reqPush elsB stk0 alt curOff with
                              | error _ => rw [hEls] at hChk; cases hChk
                              | ok rE =>
                                  rw [hEls] at hChk; dsimp only at hChk
                                  cases hJS : joinPathList? rT.stk rE.stk with
                                  | none => rw [hJS] at hChk; cases hChk
                                  | some stkM =>
                                      cases hJA : joinPathList? rT.alt rE.alt with
                                      | none => rw [hJS, hJA] at hChk; cases hChk
                                      | some altM =>
                                          rw [hJS, hJA] at hChk; dsimp only at hChk
                                          cases hRest : checkPathStaticSpannedOps reqMin reqPush rest stkM altM
                                              (if rT.codeSepOffset == rE.codeSepOffset then rT.codeSepOffset else none) with
                                          | error _ => rw [hRest] at hChk; cases hChk
                                          | ok rR =>
                                              rw [hRest] at hChk; cases hChk
                                              refine ⟨?_, ?_⟩
                                              · unfold BsvConsensusSpannedTraceAligned
                                                rw [hPop]; dsimp only
                                                refine ⟨(fun h => by rw [hNoMinIf] at h; cases h), ?_⟩
                                                cases hB : asBool? vCond with
                                                | none => trivial
                                                | some b =>
                                                    rw [hB] at hAuth; dsimp only at hAuth
                                                    cases b with
                                                    | true =>
                                                        have ihT := ih _ hThnLt env thn stk0 alt curOff rT s0 (Nat.le_refl _)
                                                          hHalted hNoMinIf hReqMin hReqPush hThn hRel0 hAuth.1
                                                        refine ⟨ihT.1, ?_⟩
                                                        cases hRunT : runBsvConsensusSpannedOpsAux env thn s0 with
                                                        | error _ => trivial
                                                        | ok pair =>
                                                            rcases pair with ⟨s1, env1⟩
                                                            have hAuthR := hAuth.2; rw [hRunT] at hAuthR
                                                            obtain ⟨hRT, hH1, hF1⟩ := ihT.2 s1 env1 hRunT
                                                            have hRM : PathStateRel stkM altM s1 :=
                                                              ⟨joinPathList?_sound_left hJS hRT.1, joinPathList?_sound_left hJA hRT.2⟩
                                                            exact (ih _ hRestLt env1 rest stkM altM _ rR s1 (Nat.le_refl _)
                                                              hH1 (hF1 ▸ hNoMinIf) (hF1 ▸ hReqMin) (hF1 ▸ hReqPush) hRest hRM hAuthR).1
                                                    | false =>
                                                        have ihE := ih _ hElsLt env elsB stk0 alt curOff rE s0 (Nat.le_refl _)
                                                          hHalted hNoMinIf hReqMin hReqPush hEls hRel0 hAuth.1
                                                        refine ⟨ihE.1, ?_⟩
                                                        cases hRunE : runBsvConsensusSpannedOpsAux env elsB s0 with
                                                        | error _ => trivial
                                                        | ok pair =>
                                                            rcases pair with ⟨s1, env1⟩
                                                            have hAuthR := hAuth.2; rw [hRunE] at hAuthR
                                                            obtain ⟨hRE, hH1, hF1⟩ := ihE.2 s1 env1 hRunE
                                                            have hRM : PathStateRel stkM altM s1 :=
                                                              ⟨joinPathList?_sound_right hJS hRE.1, joinPathList?_sound_right hJA hRE.2⟩
                                                            exact (ih _ hRestLt env1 rest stkM altM _ rR s1 (Nat.le_refl _)
                                                              hH1 (hF1 ▸ hNoMinIf) (hF1 ▸ hReqMin) (hF1 ▸ hReqPush) hRest hRM hAuthR).1
                                              · intro s' env' hRun
                                                unfold runBsvConsensusSpannedOpsAux at hRun
                                                simp only [hHalted, Bool.false_eq_true, ↓reduceIte, hPop] at hRun
                                                simp only [hNoMinIf, Bool.false_and, Bool.false_eq_true, ↓reduceIte] at hRun
                                                cases hB : asBool? vCond with
                                                | none => rw [hB] at hRun; cases hRun
                                                | some b =>
                                                    rw [hB] at hRun hAuth; dsimp only at hRun hAuth
                                                    cases b with
                                                    | true =>
                                                        have ihT := ih _ hThnLt env thn stk0 alt curOff rT s0 (Nat.le_refl _)
                                                          hHalted hNoMinIf hReqMin hReqPush hThn hRel0 hAuth.1
                                                        cases hRunT : runBsvConsensusSpannedOpsAux env thn s0 with
                                                        | error _ => rw [hRunT] at hRun; cases hRun
                                                        | ok pair =>
                                                            rcases pair with ⟨s1, env1⟩
                                                            rw [hRunT] at hRun; dsimp only at hRun
                                                            have hAuthR := hAuth.2; rw [hRunT] at hAuthR
                                                            obtain ⟨hRT, hH1, hF1⟩ := ihT.2 s1 env1 hRunT
                                                            simp only [hH1, Bool.false_eq_true, ↓reduceIte] at hRun
                                                            have hRM : PathStateRel stkM altM s1 :=
                                                              ⟨joinPathList?_sound_left hJS hRT.1, joinPathList?_sound_left hJA hRT.2⟩
                                                            obtain ⟨hRR, hH2, hF2⟩ :=
                                                              (ih _ hRestLt env1 rest stkM altM _ rR s1 (Nat.le_refl _)
                                                                hH1 (hF1 ▸ hNoMinIf) (hF1 ▸ hReqMin) (hF1 ▸ hReqPush) hRest hRM hAuthR).2 s' env' hRun
                                                            exact ⟨hRR, hH2, hF2.trans hF1⟩
                                                    | false =>
                                                        have ihE := ih _ hElsLt env elsB stk0 alt curOff rE s0 (Nat.le_refl _)
                                                          hHalted hNoMinIf hReqMin hReqPush hEls hRel0 hAuth.1
                                                        cases hRunE : runBsvConsensusSpannedOpsAux env elsB s0 with
                                                        | error _ => rw [hRunE] at hRun; cases hRun
                                                        | ok pair =>
                                                            rcases pair with ⟨s1, env1⟩
                                                            rw [hRunE] at hRun; dsimp only at hRun
                                                            have hAuthR := hAuth.2; rw [hRunE] at hAuthR
                                                            obtain ⟨hRE, hH1, hF1⟩ := ihE.2 s1 env1 hRunE
                                                            simp only [hH1, Bool.false_eq_true, ↓reduceIte] at hRun
                                                            have hRM : PathStateRel stkM altM s1 :=
                                                              ⟨joinPathList?_sound_right hJS hRE.1, joinPathList?_sound_right hJA hRE.2⟩
                                                            obtain ⟨hRR, hH2, hF2⟩ :=
                                                              (ih _ hRestLt env1 rest stkM altM _ rR s1 (Nat.le_refl _)
                                                                hH1 (hF1 ▸ hNoMinIf) (hF1 ▸ hReqMin) (hF1 ▸ hReqPush) hRest hRM hAuthR).2 s' env' hRun
                                                            exact ⟨hRR, hH2, hF2.trans hF1⟩

theorem bsvConsensusSpannedTraceAligned_of_pathStatic
    (env : BsvConsensusEnv) (sops : List SpannedOp)
    (stk alt : List PathSlot) (curOff : Option Nat) (res : PathStaticResult) (s : StackState)
    (hHalted : env.halted = false)
    (hNoMinIf : env.flags.requireMinimalIf = false)
    (hChk : checkPathStaticSpannedOps true true sops stk alt curOff = .ok res)
    (hRel : PathStateRel stk alt s)
    (hAuth : BsvAuthOnlySpannedTraceAligned env sops s) :
    BsvConsensusSpannedTraceAligned env sops s ∧
    (∀ s' env', runBsvConsensusSpannedOpsAux env sops s = .ok (s', env') →
      PathStateRel res.stk res.alt s' ∧ env'.halted = false ∧ env'.flags = env.flags) :=
  bsvConsensusSpannedTraceAligned_of_pathStaticFor true true env sops stk alt curOff res s
    hHalted hNoMinIf (fun _ => rfl) (fun _ => rfl) hChk hRel hAuth

/-- Top-level single-call path-sensitive static BSV consensus checker on raw deployed locking
script bytes + initial concrete stack (used to gate concrete witness BSV-lifting applicability
in CI and `runarVerify --verify-concrete-witnesses`). -/
def checkPathStaticDeployedBytes (requireMinNum requireMinPush : Bool)
    (initStack : List Value) (deployedBytes : ByteArray) : Except String PathStaticResult :=
  let (codeBytes, _) := splitTopLevelOpReturn deployedBytes
  if !codePrefixCleanForOpReturn codeBytes.toList 0 then
    .error "code prefix failed codePrefixCleanForOpReturn"
  else
    match parseScriptWithOffsets codeBytes with
    | .error e => .error s!"parseScriptWithOffsets failed: {reprStr e}"
    | .ok sops =>
        checkPathStaticSpannedOps requireMinNum requireMinPush sops
          (initStack.map pathSlotOfValue) [] (some 0)

/-! ## Part 4d (Wave 98): Deployed-Script IR-Guided Path-Sensitive Static BSV Applicability -/

/-- Abstract `PathSlot` corresponding to a minimal-encoding SDK unlocking argument of type `ty`.
Numeric/boolean arguments satisfy `valueIsMinimalNum = true` (`.minNum`); byte/key/sig/preimage
arguments are represented conservatively as `.any`. -/
def pathSlotOfAnfType (ty : ANFType) : PathSlot :=
  match ty with
  | .bigint | .bool => .minNum
  | _ => .any

/-- Initial abstract `PathSlot` stack for public method `m` at dispatch index `methodIdx`
(`isDispatch = true` prepends the exact selector `.exactNat methodIdx` on top of the stack, and
`methodUsesCodePart p.methods p.properties m = true` appends the bottom `_codePart` `.any` slot
matching `statefulInitialTypes`). -/
def methodInitPathSlots (p : ANFProgram) (isDispatch : Bool) (methodIdx : Nat) (m : ANFMethod) :
    List PathSlot :=
  let baseSlots := m.params.reverse.map (fun pr => pathSlotOfAnfType pr.type)
  let withCode :=
    if methodUsesCodePart p.methods p.properties m then baseSlots ++ [.any] else baseSlots
  if isDispatch then .exactNat methodIdx :: withCode else withCode

/-- Per-method result of `checkPathStaticDeployedForIr`. -/
structure MethodStaticBsvResult where
  methodName : String
  okV1 : Bool
  okV2 : Bool
  requiredOk : Bool
  sigOpCount : Nat
  error : Option String
  deriving Repr

/-- **Wave 98 Deployed-Script Path-Sensitive Static BSV Checker (`checkPathStaticDeployedForIr`):**
Given a deployed locking script `deployedBytes` and its contract IR `p`, splits off any
post-Genesis `OP_RETURN` state tail, parses the code prefix with byte offsets, and checks
EVERY public method arm with its exact selector slot (for multi-method dispatch) and typed
parameter slots under strict v1 (`requireMinNum = true, requireMinPush = true`) and Chronicle v2
(`requireMinNum = false, requireMinPush = true`). Normal v1 methods must pass `okV1`;
`@bindingVariant all` methods must pass `okV2`. -/
def checkPathStaticDeployedForIr (p : ANFProgram) (deployedBytes : ByteArray) :
    Bool × List MethodStaticBsvResult :=
  let (codeBytes, _) := splitTopLevelOpReturn deployedBytes
  if !codePrefixCleanForOpReturn codeBytes.toList 0 then
    (false, [{ methodName := "<codePrefix>", okV1 := false, okV2 := false, requiredOk := false,
               sigOpCount := 0, error := some "code prefix failed codePrefixCleanForOpReturn" }])
  else
    match parseScriptWithOffsets codeBytes with
    | .error e =>
        (false, [{ methodName := "<parse>", okV1 := false, okV2 := false, requiredOk := false,
                   sigOpCount := 0, error := some s!"parseScriptWithOffsets failed: {reprStr e}" }])
    | .ok sops =>
        let pubs := p.methods.filter (·.isPublic)
        let isDispatch := pubs.length ≥ 2
        let results := (List.range pubs.length).zip pubs |>.map fun (idx, m) =>
          let initSlots := methodInitPathSlots p isDispatch idx m
          let isAllBinding : Bool :=
            match splitStatefulBody m.body with
            | some sp => match sp.bv with | .all => true | _ => false
            | none => false
          let resV1 := checkPathStaticSpannedOps true true sops initSlots [] (some 0)
          let resV2 := checkPathStaticSpannedOps false true sops initSlots [] (some 0)
          let okV1 := resV1.isOk
          let okV2 := resV2.isOk
          let reqOk := if isAllBinding then okV2 else okV1
          let sigCnt :=
            match resV1 with
            | .ok r => r.sigOps.length
            | .error _ =>
                match resV2 with
                | .ok r => r.sigOps.length
                | .error _ => 0
          let err? :=
            if reqOk then none
            else if isAllBinding then
              match resV2 with | .error e => some e | .ok _ => none
            else
              match resV1 with | .error e => some e | .ok _ => none
          { methodName := m.name, okV1, okV2, requiredOk := reqOk, sigOpCount := sigCnt, error := err? }
        (!results.isEmpty && results.all (·.requiredOk), results)

/-- **Wave 105 (F5) Deployed Path-Sensitive Static BSV Alignment Soundness Theorem
(Strict v1 AND Relaxed Chronicle v2):** -/
theorem bsvConsensusBytesAligned_of_pathStatic_deployed_for
    (reqMin reqPush : Bool)
    (env : BsvConsensusEnv) (codeBytes : ByteArray) (sops : List SpannedOp)
    (initSlots : List PathSlot) (res : PathStaticResult) (s : StackState)
    (hNoMinIf : env.flags.requireMinimalIf = false)
    (hReqMin : env.flags.requireMinimalNum = true → reqMin = true)
    (hReqPush : env.flags.requireMinimalPush = true → reqPush = true)
    (hParse : parseScriptWithOffsets codeBytes = .ok sops)
    (hChk : checkPathStaticSpannedOps reqMin reqPush sops initSlots [] (some 0) = .ok res)
    (hStk : PathStackRel initSlots s.stack)
    (hAlt : s.altstack = [])
    (hAuth : BsvAuthOnlySpannedTraceAligned { env with halted := false } sops s) :
    BsvConsensusBytesAligned env codeBytes s := by
  intro sops' hParse'
  rw [hParse] at hParse'; cases hParse'
  have hRel : PathStateRel initSlots [] s := ⟨hStk, by simp [hAlt, PathStackRel]⟩
  exact (bsvConsensusSpannedTraceAligned_of_pathStaticFor reqMin reqPush { env with halted := false } sops
    initSlots [] (some 0) res s rfl hNoMinIf hReqMin hReqPush hChk hRel hAuth).1

/-- **Wave 98 Deployed Path-Sensitive Static BSV Alignment Soundness Theorem (strict v1):** -/
theorem bsvConsensusBytesAligned_of_pathStatic_deployed
    (env : BsvConsensusEnv) (codeBytes : ByteArray) (sops : List SpannedOp)
    (initSlots : List PathSlot) (res : PathStaticResult) (s : StackState)
    (hNoMinIf : env.flags.requireMinimalIf = false)
    (hParse : parseScriptWithOffsets codeBytes = .ok sops)
    (hChk : checkPathStaticSpannedOps true true sops initSlots [] (some 0) = .ok res)
    (hStk : PathStackRel initSlots s.stack)
    (hAlt : s.altstack = [])
    (hAuth : BsvAuthOnlySpannedTraceAligned { env with halted := false } sops s) :
    BsvConsensusBytesAligned env codeBytes s :=
  bsvConsensusBytesAligned_of_pathStatic_deployed_for true true env codeBytes sops initSlots res s
    hNoMinIf (fun _ => rfl) (fun _ => rfl) hParse hChk hStk hAlt hAuth

/-! ## Part 5: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms checkPathStaticNonIfFor_relaxed_preserves_untouched_any
#audit_axioms bsvConsensusSpannedTraceAligned_of_pathStaticFor
#audit_axioms bsvConsensusBytesAligned_of_pathStatic_deployed_for

#audit_axioms bsvAuthOnly_of_noSigOps
#audit_axioms bsvConsensusSpannedTraceAligned_of_static_and_auth
#audit_axioms bsvConsensusBytesAligned_of_static_sigFree
#audit_axioms compileHexSafe_complete_cf_bsvConsensus_static_sigFree_acceptAgreesClean
#audit_axioms pushTxLowSOps_0x41_bsvStatic_ok
#audit_axioms pushTxLowSOps_0x43_bsvStatic_ok
#audit_axioms multisig2of3_bsvStatic_ok
#audit_axioms sigFree_arith_hash_bsvStatic_ok
#audit_axioms bsvConsensusBytesAligned_of_static_txBound_verifyOnly
#audit_axioms bsvConsensusBytesAligned_of_static_txBound_noNullFail
#audit_axioms bsvExecFlags_noNullFail_satisfies_hyp
#audit_axioms bsvConsensusBytesAligned_of_static_txBound_strict
#audit_axioms compileHexSafe_complete_cf_bsvConsensus_txBound_verifyOnly_acceptAgreesClean
#audit_axioms compileHexSafe_complete_stateful_bsvConsensus_txBound_verifyOnly_acceptAgreesClean_lowS
#audit_axioms compileHexSafe_complete_cf_bsvConsensus_txBound_noNullFail_acceptAgreesClean
#audit_axioms pathSlotOfValue_satisfies
#audit_axioms bsvConsensusSpannedTraceAligned_of_pathStatic
#audit_axioms bsvConsensusBytesAligned_of_pathStatic_deployed

end BsvConsensusStatic
end CompSim
end RunarVerification.Stack
