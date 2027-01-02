/-
  RunarVerification/Stack/CompSim/CleanStackParsed.lean

  Wave 42a: Parsed-Bytecode BIP-62 `CLEANSTACK` Certification with Static
  Constant-Arity `OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY` & Raw-Script Support.

  Extends `ConsensusHardening.checkCleanStackOps` to certify arbitrary parsed Bitcoin
  Script bytecode (`Script.Parse.parseScript bytes = .ok ops`) — closing the final
  3 conformance fixtures (`asm-raw-script`, `multisig`, `multisig-verify-fused`) to
  reach **102/102 = 100%** full-corpus BIP-62 `CLEANSTACK` certification!

  Tracks an abstract main stack `List (Option Nat)` (where `some k` denotes a statically
  known non-negative integer literal `.vBigint (Int.ofNat k)` pushed by `OP_0..OP_16` or
  `.push (.bigint i)`) together with exact `altDepth : Nat`. This discharges:
  - Raw-script contracts (`asm-raw-script`, `51` → `[.push (.bigint 1)]`)
  - Constant-arity `OP_CHECKMULTISIG` (`m`-of-`n`, pops `1 + n + 1 + m + 1` items, pushes 1 bool)
  - Constant-arity `OP_CHECKMULTISIGVERIFY` (`m`-of-`n`, pops `1 + n + 1 + m + 1` items, pushes 0)
  - Dynamic-depth `OP_ROLL` / `OP_PICK` in parsed bytecode when preceded by a constant push.

  All headline theorems are `#audit_axioms`-gated (`native_decide in TCB: false`).
  Zero axioms, zero `sorry`, zero `partial def`.
-/

import RunarVerification.Stack.CompSim.ConsensusHardening
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Stack
namespace CompSim
namespace CleanStackParsed

open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Script

/-! ## 1. Abstract Slot Domain & State Relation -/

/-- Abstract stack slot: `some k` means exact `.vBigint (Int.ofNat k)`; `none` is any value. -/
def SlotRel : Option Nat → Value → Prop
  | none, _ => True
  | some k, v => v = .vBigint (Int.ofNat k)

def StackSlotsRel : List (Option Nat) → List Value → Prop
  | [], [] => True
  | t :: ts, v :: vs => SlotRel t v ∧ StackSlotsRel ts vs
  | _, _ => False

def StateShapeRel (stk : List (Option Nat)) (altDepth : Nat) (s : StackState) : Prop :=
  StackSlotsRel stk s.stack ∧ s.altstack.length = altDepth

private theorem stackSlotsRel_length :
    ∀ {ts : List (Option Nat)} {vs : List Value},
      StackSlotsRel ts vs → vs.length = ts.length
  | [], [], _ => rfl
  | _ :: _, [], h => False.elim h
  | [], _ :: _, h => False.elim h
  | _ :: _, _ :: _, ⟨_, hR⟩ => by simp [stackSlotsRel_length hR]

private theorem stackSlotsRel_replicate_none :
    ∀ (vs : List Value), StackSlotsRel (List.replicate vs.length none) vs
  | [] => trivial
  | _ :: vs => ⟨trivial, stackSlotsRel_replicate_none vs⟩

private theorem stackSlotsRel_getElem {ts : List (Option Nat)} {vs : List Value}
    (hRel : StackSlotsRel ts vs) :
    ∀ (d : Nat) (hd : d < ts.length),
      ∃ v, vs[d]? = some v ∧ SlotRel (ts[d]'hd) v := by
  induction ts generalizing vs with
  | nil => intro d hd; simp at hd
  | cons t ts ih =>
      cases vs with
      | nil => exact False.elim hRel
      | cons v vs =>
          intro d hd
          cases d with
          | zero => exact ⟨v, rfl, hRel.1⟩
          | succ d' => exact ih hRel.2 d' (by simp at hd; omega)

private theorem stackSlotsRel_getElemBang {ts : List (Option Nat)} {vs : List Value}
    (hRel : StackSlotsRel ts vs) (d : Nat) (hd : d < ts.length) :
    SlotRel (ts[d]!) (vs[d]!) := by
  induction ts generalizing vs d with
  | nil => simp at hd
  | cons t ts ih =>
      cases vs with
      | nil => exact False.elim hRel
      | cons v vs =>
          cases d with
          | zero => exact hRel.1
          | succ d' => exact ih hRel.2 d' (by simp at hd; omega)

private theorem stackSlotsRel_eraseIdx :
    ∀ {ts : List (Option Nat)} {vs : List Value} (d : Nat),
      StackSlotsRel ts vs → StackSlotsRel (ts.eraseIdx d) (vs.eraseIdx d)
  | [], [], _, _ => trivial
  | _ :: _, [], _, h => False.elim h
  | [], _ :: _, _, h => False.elim h
  | _ :: _, _ :: _, 0, ⟨_, hR⟩ => hR
  | _ :: _, _ :: _, d + 1, ⟨h0, hR⟩ => ⟨h0, stackSlotsRel_eraseIdx d hR⟩

private theorem stackSlotsRel_drop :
    ∀ (n : Nat) {ts : List (Option Nat)} {vs : List Value},
      StackSlotsRel ts vs → StackSlotsRel (ts.drop n) (vs.drop n)
  | 0, _, _, h => h
  | _ + 1, [], [], _ => trivial
  | _ + 1, _ :: _, [], h => False.elim h
  | _ + 1, [], _ :: _, h => False.elim h
  | n + 1, _ :: _, _ :: _, ⟨_, hR⟩ => stackSlotsRel_drop n hR

private theorem popBytesN_shape (label : String) :
    ∀ (n : Nat) (ts : List (Option Nat)) (altDepth : Nat) (s s' : StackState) (bs : List ByteArray),
      n ≤ ts.length →
      StateShapeRel ts altDepth s →
      popBytesN label n s = .ok (bs, s') →
      StateShapeRel (ts.drop n) altDepth s'
  | 0, ts, altDepth, s, s', _, _, hRel, hPop => by
      simp [popBytesN] at hPop
      obtain ⟨_, rfl⟩ := hPop
      exact hRel
  | n + 1, [], _, _, _, _, hLe, _, _ => by simp at hLe
  | n + 1, _ :: ts, altDepth, s, s', bs, hLe, hRel, hPop => by
      cases hStk : s.stack with
      | nil => simp [StateShapeRel, StackSlotsRel, hStk] at hRel
      | cons v rest =>
          simp only [popBytesN, StackState.pop?, hStk] at hPop
          cases hB : asBytes? v with
          | none => rw [hB] at hPop; cases hPop
          | some b =>
              rw [hB] at hPop; dsimp only at hPop
              cases hRec : popBytesN label n { s with stack := rest } with
              | error _ => rw [hRec] at hPop; cases hPop
              | ok pair =>
                  rcases pair with ⟨bs', s''⟩
                  rw [hRec] at hPop
                  injection hPop with hP; injection hP with _ hEqS; subst hEqS
                  have hRel1 : StateShapeRel ts altDepth { s with stack := rest } := by
                    refine ⟨?_, hRel.2⟩
                    have hS := hRel.1; rw [hStk] at hS; exact hS.2
                  exact popBytesN_shape label n ts altDepth { s with stack := rest } s'' bs'
                    (by simp at hLe; omega) hRel1 hRec

/-! ## 2. Abstract Checker for Parsed Bitcoin Script (`checkCleanStackParsed`) -/

def joinSlot (a b : Option Nat) : Option Nat :=
  if a == b then a else none

def joinSlots : List (Option Nat) → List (Option Nat) → Option (List (Option Nat))
  | [], [] => some []
  | a :: as, b :: bs => (joinSlots as bs).map (fun rest => joinSlot a b :: rest)
  | _, _ => none

private theorem slotRel_join_left {a b : Option Nat} {v : Value} (h : SlotRel a v) :
    SlotRel (joinSlot a b) v := by
  unfold joinSlot
  split
  · exact h
  · trivial

private theorem slotRel_join_right {a b : Option Nat} {v : Value} (h : SlotRel b v) :
    SlotRel (joinSlot a b) v := by
  unfold joinSlot
  split
  · rename_i hEq
    have hAB : a = b := beq_iff_eq.mp hEq
    rw [hAB]; exact h
  · trivial

private theorem stackSlotsRel_join_left :
    ∀ {ts1 ts2 tsOut : List (Option Nat)} {vs : List Value},
      joinSlots ts1 ts2 = some tsOut →
      StackSlotsRel ts1 vs →
      StackSlotsRel tsOut vs
  | [], [], tsOut, vs, hJ, hR => by
      simp [joinSlots] at hJ; subst hJ; exact hR
  | a :: as, b :: bs, tsOut, vs, hJ, hR => by
      simp only [joinSlots] at hJ
      cases hRest : joinSlots as bs with
      | none => rw [hRest] at hJ; cases hJ
      | some rs =>
          rw [hRest] at hJ; injection hJ with hEq; subst hEq
          cases vs with
          | nil => exact False.elim hR
          | cons v vr => exact ⟨slotRel_join_left hR.1, stackSlotsRel_join_left hRest hR.2⟩
  | [], _ :: _, _, _, hJ, _ => by cases hJ
  | _ :: _, [], _, _, hJ, _ => by cases hJ

private theorem stackSlotsRel_join_right :
    ∀ {ts1 ts2 tsOut : List (Option Nat)} {vs : List Value},
      joinSlots ts1 ts2 = some tsOut →
      StackSlotsRel ts2 vs →
      StackSlotsRel tsOut vs
  | [], [], tsOut, vs, hJ, hR => by
      simp [joinSlots] at hJ; subst hJ; exact hR
  | a :: as, b :: bs, tsOut, vs, hJ, hR => by
      simp only [joinSlots] at hJ
      cases hRest : joinSlots as bs with
      | none => rw [hRest] at hJ; cases hJ
      | some rs =>
          rw [hRest] at hJ; injection hJ with hEq; subst hEq
          cases vs with
          | nil => exact False.elim hR
          | cons v vr => exact ⟨slotRel_join_right hR.1, stackSlotsRel_join_right hRest hR.2⟩
  | [], _ :: _, _, _, hJ, _ => by cases hJ
  | _ :: _, [], _, _, hJ, _ => by cases hJ

/-- Push-literal opcodes (`OP_0..OP_16`, `OP_1NEGATE`) mapped to their abstract slot. -/
def pushLitSlot? : String → Option (Option Nat)
  | "OP_0" => some (some 0)
  | "OP_1NEGATE" => some none
  | "OP_1" => some (some 1)
  | "OP_2" => some (some 2)
  | "OP_3" => some (some 3)
  | "OP_4" => some (some 4)
  | "OP_5" => some (some 5)
  | "OP_6" => some (some 6)
  | "OP_7" => some (some 7)
  | "OP_8" => some (some 8)
  | "OP_9" => some (some 9)
  | "OP_10" => some (some 10)
  | "OP_11" => some (some 11)
  | "OP_12" => some (some 12)
  | "OP_13" => some (some 13)
  | "OP_14" => some (some 14)
  | "OP_15" => some (some 15)
  | "OP_16" => some (some 16)
  | _ => none

/-- Unary `1 → 1` opcodes. -/
def isUnary11Op : String → Bool
  | "OP_NEGATE" | "OP_ABS" | "OP_1ADD" | "OP_1SUB" | "OP_2MUL" | "OP_2DIV"
  | "OP_NOT" | "OP_0NOTEQUAL" | "OP_INVERT" | "OP_BIN2NUM"
  | "OP_SHA256" | "OP_RIPEMD160" | "OP_HASH160" | "OP_HASH256" => true
  | _ => false

/-- Binary `2 → 1` opcodes. -/
def isBinary21Op : String → Bool
  | "OP_ADD" | "OP_SUB" | "OP_MUL" | "OP_DIV" | "OP_MOD"
  | "OP_LSHIFT" | "OP_RSHIFT" | "OP_LSHIFTNUM" | "OP_RSHIFTNUM"
  | "OP_LESSTHAN" | "OP_GREATERTHAN" | "OP_LESSTHANOREQUAL" | "OP_GREATERTHANOREQUAL"
  | "OP_NUMEQUAL" | "OP_NUMNOTEQUAL" | "OP_BOOLAND" | "OP_BOOLOR" | "OP_MIN" | "OP_MAX"
  | "OP_EQUAL" | "OP_CAT" | "OP_NUM2BIN" | "OP_AND" | "OP_OR" | "OP_XOR" | "OP_CHECKSIG" => true
  | _ => false

/-- Binary `2 → 0` verify opcodes. -/
def isVerify20Op : String → Bool
  | "OP_EQUALVERIFY" | "OP_NUMEQUALVERIFY" | "OP_CHECKSIGVERIFY" => true
  | _ => false

/-- Abstract step for `runOpcode`, tracking exact stack depth, altstack depth, and
statically known non-negative integer literals (for `OP_ROLL`, `OP_PICK`, `OP_CHECKMULTISIG`,
and `OP_CHECKMULTISIGVERIFY`). -/
def stepShapeOpcode (code : String) (stk : List (Option Nat)) (alt : Nat) :
    Option (List (Option Nat) × Nat) :=
  match pushLitSlot? code with
  | some slot => some (slot :: stk, alt)
  | none =>
    if isUnary11Op code then
      match stk with | _ :: r => some (none :: r, alt) | _ => none
    else if isBinary21Op code then
      match stk with | _ :: _ :: r => some (none :: r, alt) | _ => none
    else if isVerify20Op code then
      match stk with | _ :: _ :: r => some (r, alt) | _ => none
    else
      match code with
      | "OP_DUP" => match stk with | a :: r => some (a :: a :: r, alt) | _ => none
      | "OP_SWAP" => match stk with | a :: b :: r => some (b :: a :: r, alt) | _ => none
      | "OP_DROP" => match stk with | _ :: r => some (r, alt) | _ => none
      | "OP_NIP" => match stk with | a :: _ :: r => some (a :: r, alt) | _ => none
      | "OP_OVER" => match stk with | a :: b :: r => some (b :: a :: b :: r, alt) | _ => none
      | "OP_ROT" => match stk with | a :: b :: c :: r => some (c :: a :: b :: r, alt) | _ => none
      | "OP_TUCK" => match stk with | a :: b :: r => some (a :: b :: a :: r, alt) | _ => none
      | "OP_2DUP" => match stk with | a :: b :: r => some (a :: b :: a :: b :: r, alt) | _ => none
      | "OP_2DROP" => match stk with | _ :: _ :: r => some (r, alt) | _ => none
      | "OP_2SWAP" => match stk with | a :: b :: c :: d :: r => some (c :: d :: a :: b :: r, alt) | _ => none
      | "OP_ROLL" =>
          match stk with
          | some d :: r => if d < r.length then some (r[d]! :: r.eraseIdx d, alt) else none
          | _ => none
      | "OP_PICK" =>
          match stk with
          | some d :: r => if d < r.length then some (r[d]! :: r, alt) else none
          | _ => none
      | "OP_TOALTSTACK" => match stk with | _ :: r => some (r, alt + 1) | _ => none
      | "OP_FROMALTSTACK" => if alt > 0 then some (none :: stk, alt - 1) else none
      | "OP_DEPTH" => some (some stk.length :: stk, alt)
      | "OP_SIZE" => match stk with | a :: r => some (none :: a :: r, alt) | _ => none
      | "OP_SPLIT" => match stk with | _ :: _ :: r => some (none :: none :: r, alt) | _ => none
      | "OP_WITHIN" => match stk with | _ :: _ :: _ :: r => some (none :: r, alt) | _ => none
      | "OP_VERIFY" => match stk with | _ :: r => some (r, alt) | _ => none
      | "OP_CHECKMULTISIG" =>
          match stk with
          | some n :: r1 =>
              if n ≤ r1.length then
                match r1.drop n with
                | some m :: r3 =>
                    if m ≤ n && m + 1 ≤ r3.length then
                      some (none :: r3.drop (m + 1), alt)
                    else none
                | _ => none
              else none
          | _ => none
      | "OP_CHECKMULTISIGVERIFY" =>
          match stk with
          | some n :: r1 =>
              if n ≤ r1.length then
                match r1.drop n with
                | some m :: r3 =>
                    if m ≤ n && m + 1 ≤ r3.length then
                      some (r3.drop (m + 1), alt)
                    else none
                | _ => none
              else none
          | _ => none
      | "OP_NOP" => some (stk, alt)
      | "OP_CODESEPARATOR" => some (stk, alt)
      | _ => none

mutual
def stepShapeOp (op : StackOp) (stk : List (Option Nat)) (alt : Nat) :
    Option (List (Option Nat) × Nat) :=
  match op with
  | .push (.bigint i) => some ((if i ≥ 0 then some i.toNat else none) :: stk, alt)
  | .push (.bool _) => some (none :: stk, alt)
  | .push (.bytes _) => some (none :: stk, alt)
  | .placeholder _ _ | .pushCodesepIndex | .rawBytes _ => some (none :: stk, alt)
  | .dup => match stk with | a :: r => some (a :: a :: r, alt) | _ => none
  | .swap => match stk with | a :: b :: r => some (b :: a :: r, alt) | _ => none
  | .drop => match stk with | _ :: r => some (r, alt) | _ => none
  | .nip => match stk with | a :: _ :: r => some (a :: r, alt) | _ => none
  | .over => match stk with | a :: b :: r => some (b :: a :: b :: r, alt) | _ => none
  | .rot => match stk with | a :: b :: c :: r => some (c :: a :: b :: r, alt) | _ => none
  | .tuck => match stk with | a :: b :: r => some (a :: b :: a :: r, alt) | _ => none
  | .pick d | .pickStruct d =>
      if d < stk.length then some (stk[d]! :: stk, alt) else none
  | .roll d =>
      if d < stk.length then some (stk[d]! :: stk.eraseIdx d, alt) else none
  | .opcode code => stepShapeOpcode code stk alt
  | .ifOp thn els =>
      match stk with
      | [] => none
      | _ :: r =>
          match stepShapeOps thn r alt with
          | none => none
          | some (tThn, aThn) =>
              match els with
              | none =>
                  if aThn == alt then (joinSlots tThn r).map (fun sOut => (sOut, alt)) else none
              | some eOps =>
                  match stepShapeOps eOps r alt with
                  | none => none
                  | some (tEls, aEls) =>
                      if aThn == aEls then (joinSlots tThn tEls).map (fun sOut => (sOut, aThn)) else none
termination_by sizeOf op

def stepShapeOps : List StackOp → List (Option Nat) → Nat → Option (List (Option Nat) × Nat)
  | [], stk, alt => some (stk, alt)
  | op :: rest, stk, alt =>
      match stepShapeOp op stk alt with
      | none => none
      | some (stk', alt') => stepShapeOps rest stk' alt'
termination_by ops _ _ => sizeOf ops
end

/-- Decidable `CLEANSTACK` checker for an arbitrary op list (including parsed Bitcoin Script
with `OP_CHECKMULTISIG`, `OP_CHECKMULTISIGVERIFY`, `OP_ROLL`, `OP_PICK`, and raw scripts). -/
def checkCleanStackParsed (ops : List StackOp) (nParams : Nat) : Bool :=
  match stepShapeOps ops (List.replicate nParams none) 0 with
  | some (stk', alt') => stk'.length == 1 && alt' == 0
  | none => false

/-- Decidable `CLEANSTACK` checker directly on compiled Bitcoin Script bytes. -/
def checkCleanStackBytes (bytes : ByteArray) (nParams : Nat) : Bool :=
  match Parse.parseScript bytes with
  | .ok ops => checkCleanStackParsed ops nParams
  | .error _ => false

/-! ## 3. Soundness Proofs -/

private theorem liftIntBinNum_shape {a b : Option Nat} {r : List (Option Nat)} {alt : Nat}
    {s s' : StackState} {f : Int → Int → Value}
    (hRel : StateShapeRel (a :: b :: r) alt s)
    (hOk : liftIntBinNum s f = .ok s') :
    StateShapeRel (none :: r) alt s' := by
  cases hS : s.stack with
  | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
  | cons v1 r1 =>
      cases r1 with
      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
      | cons v2 r2 =>
          simp only [liftIntBinNum, popN, StackState.pop?, hS] at hOk
          cases h1 : asNum? v2 <;> cases h2 : asNum? v1 <;> simp [h1, h2] at hOk
          subst hOk
          have hR := hRel.1; rw [hS] at hR
          exact ⟨⟨trivial, hR.2.2⟩, hRel.2⟩

private theorem liftIntUnary_shape {a : Option Nat} {r : List (Option Nat)} {alt : Nat}
    {s s' : StackState} {f : Int → Value}
    (hRel : StateShapeRel (a :: r) alt s)
    (hOk : liftIntUnary s f = .ok s') :
    StateShapeRel (none :: r) alt s' := by
  cases hS : s.stack with
  | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
  | cons v1 r1 =>
      simp only [liftIntUnary, StackState.pop?, hS] at hOk
      cases h1 : asNum? v1 <;> simp [h1] at hOk
      subst hOk
      have hR := hRel.1; rw [hS] at hR
      exact ⟨⟨trivial, hR.2⟩, hRel.2⟩

private theorem liftBytesUnary_shape {a : Option Nat} {r : List (Option Nat)} {alt : Nat}
    {s s' : StackState} {f : ByteArray → Value}
    (hRel : StateShapeRel (a :: r) alt s)
    (hOk : liftBytesUnary s f = .ok s') :
    StateShapeRel (none :: r) alt s' := by
  cases hS : s.stack with
  | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
  | cons v1 r1 =>
      simp only [liftBytesUnary, StackState.pop?, hS] at hOk
      cases h1 : asBytes? v1 <;> simp [h1] at hOk
      subst hOk
      have hR := hRel.1; rw [hS] at hR
      exact ⟨⟨trivial, hR.2⟩, hRel.2⟩

private theorem liftBytesBin_shape {a b : Option Nat} {r : List (Option Nat)} {alt : Nat}
    {s s' : StackState} {f : ByteArray → ByteArray → Value}
    (hRel : StateShapeRel (a :: b :: r) alt s)
    (hOk : liftBytesBin s f = .ok s') :
    StateShapeRel (none :: r) alt s' := by
  cases hS : s.stack with
  | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
  | cons v1 r1 =>
      cases r1 with
      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
      | cons v2 r2 =>
          simp only [liftBytesBin, popN, StackState.pop?, hS] at hOk
          cases h1 : asBytesNum? v2 <;> cases h2 : asBytesNum? v1 <;> simp [h1, h2] at hOk
          subst hOk
          have hR := hRel.1; rw [hS] at hR
          exact ⟨⟨trivial, hR.2.2⟩, hRel.2⟩

private theorem liftBytesNumBinChecked_shape {a b : Option Nat} {r : List (Option Nat)} {alt : Nat}
    {s s' : StackState} {f : ByteArray → ByteArray → EvalResult Value}
    (hRel : StateShapeRel (a :: b :: r) alt s)
    (hOk : liftBytesNumBinChecked s f = .ok s') :
    StateShapeRel (none :: r) alt s' := by
  cases hS : s.stack with
  | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
  | cons v1 r1 =>
      cases r1 with
      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
      | cons v2 r2 =>
          simp only [liftBytesNumBinChecked, popN, StackState.pop?, hS] at hOk
          cases h1 : asBytesNum? v2 <;> cases h2 : asBytesNum? v1 <;> simp [h1, h2] at hOk
          cases hf : f _ _ with
          | error _ => rw [hf] at hOk; cases hOk
          | ok vOut =>
              rw [hf] at hOk; injection hOk with hEq; subst hEq
              have hR := hRel.1; rw [hS] at hR
              exact ⟨⟨trivial, hR.2.2⟩, hRel.2⟩

private theorem parseCheckMultiSigFrame_shape
    (n m : Nat) (r1 r3 : List (Option Nat)) (alt : Nat) (s sOut : StackState)
    (sigs pubkeys : List ByteArray)
    (hNLe : n ≤ r1.length) (hDropN : r1.drop n = some m :: r3)
    (hMLen : m + 1 ≤ r3.length)
    (hRel : StateShapeRel (some n :: r1) alt s)
    (hOk : parseCheckMultiSigFrame s = .ok (sigs, pubkeys, sOut)) :
    StateShapeRel (r3.drop (m + 1)) alt sOut := by
  cases hS : s.stack with
  | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
  | cons vN rest1 =>
      have hR := hRel.1; rw [hS] at hR
      have hVN : vN = .vBigint (Int.ofNat n) := hR.1
      subst hVN
      have hNonNegN : asNonNegativeNatNum? (.vBigint (Int.ofNat n)) = some n := by
        simp [asNonNegativeNatNum?, asNum?, asInt?]
      simp only [parseCheckMultiSigFrame, StackState.pop?, hS, hNonNegN] at hOk
      cases hPks : popBytesN "OP_CHECKMULTISIG pubkeys" n { s with stack := rest1 } with
      | error _ => rw [hPks] at hOk; cases hOk
      | ok p1 =>
          rcases p1 with ⟨pubkeysPop, s2⟩
          rw [hPks] at hOk; dsimp only at hOk
          have hRel2 : StateShapeRel (some m :: r3) alt s2 := by
            have hD := popBytesN_shape "OP_CHECKMULTISIG pubkeys" n r1 alt { s with stack := rest1 } s2 pubkeysPop
              hNLe ⟨hR.2, hRel.2⟩ hPks
            rwa [hDropN] at hD
          cases hS2 : s2.stack with
          | nil => simp [StateShapeRel, StackSlotsRel, hS2] at hRel2
          | cons vM rest3 =>
              have hR2 := hRel2.1; rw [hS2] at hR2
              have hVM : vM = .vBigint (Int.ofNat m) := hR2.1
              subst hVM
              have hNonNegM : asNonNegativeNatNum? (.vBigint (Int.ofNat m)) = some m := by
                simp [asNonNegativeNatNum?, asNum?, asInt?]
              simp only [hS2, hNonNegM] at hOk
              split at hOk
              · cases hOk
              · cases hSigs : popBytesN "OP_CHECKMULTISIG signatures" m { s2 with stack := rest3 } with
                | error _ => rw [hSigs] at hOk; cases hOk
                | ok p2 =>
                    rcases p2 with ⟨sigsPop, s4⟩
                    rw [hSigs] at hOk; dsimp only at hOk
                    have hRel4 : StateShapeRel (r3.drop m) alt s4 :=
                      popBytesN_shape "OP_CHECKMULTISIG signatures" m r3 alt { s2 with stack := rest3 } s4 sigsPop
                        (by omega) ⟨hR2.2, hRel2.2⟩ hSigs
                    have hDropMNe : (r3.drop m).length ≥ 1 := by simp; omega
                    cases hDM : r3.drop m with
                    | nil => rw [hDM] at hDropMNe; simp at hDropMNe
                    | cons dum r5 =>
                        rw [hDM] at hRel4
                        cases hS4 : s4.stack with
                        | nil => simp [StateShapeRel, StackSlotsRel, hS4] at hRel4
                        | cons _ rest5 =>
                            simp only [hS4, Except.ok.injEq, Prod.mk.injEq] at hOk
                            obtain ⟨_, _, hEqOut⟩ := hOk
                            subst hEqOut
                            have hR4 := hRel4.1; rw [hS4] at hR4
                            have hDropM1 : r3.drop (m + 1) = r5 := by
                              have : r3.drop (m + 1) = (r3.drop m).drop 1 := by
                                rw [List.drop_drop, Nat.add_comm]
                              rw [this, hDM]; rfl
                            rw [hDropM1]
                            exact ⟨hR4.2, hRel4.2⟩

private theorem runCheckMultiSig_shape (verifyOnly : Bool)
    (n m : Nat) (r1 r3 : List (Option Nat)) (alt : Nat) (s s' : StackState)
    (hNLe : n ≤ r1.length) (hDropN : r1.drop n = some m :: r3)
    (hMLen : m + 1 ≤ r3.length)
    (hRel : StateShapeRel (some n :: r1) alt s)
    (hOk : runCheckMultiSig verifyOnly s = .ok s') :
    StateShapeRel (if verifyOnly then r3.drop (m + 1) else none :: r3.drop (m + 1)) alt s' := by
  cases hS : s.stack with
  | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
  | cons vN rest1 =>
      have hR := hRel.1; rw [hS] at hR
      have hVN : vN = .vBigint (Int.ofNat n) := hR.1
      subst hVN
      have hNonNegN : asNonNegativeNat? (.vBigint (Int.ofNat n)) = some n := by
        simp [asNonNegativeNat?, asInt?]
      simp only [runCheckMultiSig, hS, hNonNegN, runCheckMultiSigFull] at hOk
      cases hParse : parseCheckMultiSigFrame s with
      | error _ => rw [hParse] at hOk; cases hOk
      | ok triple =>
          rcases triple with ⟨sigs, pubkeys, s5⟩
          rw [hParse] at hOk; dsimp only at hOk
          have hRel5 := parseCheckMultiSigFrame_shape n m r1 r3 alt s s5 sigs pubkeys
            hNLe hDropN hMLen hRel hParse
          cases verifyOnly with
          | true =>
              simp only [↓reduceIte] at hOk ⊢
              split at hOk
              · injection hOk with hEq; subst hEq; exact hRel5
              · cases hOk
          | false =>
              simp only [Bool.false_eq_true, ↓reduceIte] at hOk ⊢
              injection hOk with hEq; subst hEq
              exact ⟨⟨trivial, hRel5.1⟩, hRel5.2⟩

private theorem runOpcode_pushLit_shape
    (code : String) (slot : Option Nat) (stk : List (Option Nat)) (alt : Nat) (s s' : StackState)
    (hLit : pushLitSlot? code = some slot)
    (hRel : StateShapeRel stk alt s)
    (hOk : runOpcode code s = .ok s') :
    StateShapeRel (slot :: stk) alt s' := by
  unfold pushLitSlot? at hLit
  split at hLit
  all_goals (
    cases hLit
    try (
      simp only [runOpcode, StackState.push, Except.ok.injEq] at hOk; subst hOk
      first | exact ⟨⟨rfl, hRel.1⟩, hRel.2⟩ | exact ⟨⟨trivial, hRel.1⟩, hRel.2⟩))

private theorem liftBytesNumUnary_shape {a : Option Nat} {r : List (Option Nat)} {alt : Nat}
    {s s' : StackState} {f : ByteArray → Value}
    (hRel : StateShapeRel (a :: r) alt s)
    (hOk : liftBytesNumUnary s f = .ok s') :
    StateShapeRel (none :: r) alt s' := by
  cases hS : s.stack with
  | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
  | cons v1 r1 =>
      simp only [liftBytesNumUnary, StackState.pop?, hS] at hOk
      cases h1 : asBytesNum? v1 <;> simp [h1] at hOk
      subst hOk
      have hR := hRel.1; rw [hS] at hR
      exact ⟨⟨trivial, hR.2⟩, hRel.2⟩

private theorem runOpcode_unary11_shape
    (code : String) (a : Option Nat) (r : List (Option Nat)) (alt : Nat) (s s' : StackState)
    (hUn : isUnary11Op code = true)
    (hRel : StateShapeRel (a :: r) alt s)
    (hOk : runOpcode code s = .ok s') :
    StateShapeRel (none :: r) alt s' := by
  unfold isUnary11Op at hUn
  split at hUn
  all_goals first
    | exact Bool.noConfusion hUn
    | exact liftIntUnary_shape hRel hOk
    | exact liftBytesUnary_shape hRel hOk
    | exact liftBytesNumUnary_shape hRel hOk
    | (cases hS : s.stack with
       | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
       | cons v1 r1 =>
           have hR := hRel.1; rw [hS] at hR;
           simp only [runOpcode, StackState.pop?, hS, StackState.push] at hOk;
           repeat (any_goals split at hOk);
           all_goals (cases hOk; try exact ⟨⟨trivial, hR.2⟩, hRel.2⟩))

private theorem runOpcode_binary21_shape
    (code : String) (a b : Option Nat) (r : List (Option Nat)) (alt : Nat) (s s' : StackState)
    (hBin : isBinary21Op code = true)
    (hRel : StateShapeRel (a :: b :: r) alt s)
    (hOk : runOpcode code s = .ok s') :
    StateShapeRel (none :: r) alt s' := by
  unfold isBinary21Op at hBin
  split at hBin
  all_goals first
    | exact Bool.noConfusion hBin
    | exact liftIntBinNum_shape hRel hOk
    | exact liftBytesBin_shape hRel hOk
    | exact liftBytesNumBinChecked_shape hRel hOk
    | (cases hS : s.stack with
       | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
       | cons v1 r1 => cases r1 with
         | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
         | cons v2 r2 =>
             have hR := hRel.1; rw [hS] at hR;
             simp only [runOpcode, popN, StackState.pop?, hS, StackState.push] at hOk;
             repeat (any_goals split at hOk);
             all_goals (cases hOk; try exact ⟨⟨trivial, hR.2.2⟩, hRel.2⟩))

private theorem runOpcode_verify20_shape
    (code : String) (a b : Option Nat) (r : List (Option Nat)) (alt : Nat) (s s' : StackState)
    (hVer : isVerify20Op code = true)
    (hRel : StateShapeRel (a :: b :: r) alt s)
    (hOk : runOpcode code s = .ok s') :
    StateShapeRel r alt s' := by
  unfold isVerify20Op at hVer
  split at hVer
  all_goals first
    | exact Bool.noConfusion hVer
    | (cases hS : s.stack with
       | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
       | cons v1 r1 => cases r1 with
         | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
         | cons v2 r2 =>
             have hR := hRel.1; rw [hS] at hR;
             simp only [runOpcode, popN, StackState.pop?, hS] at hOk;
             repeat (any_goals split at hOk);
             all_goals (cases hOk; try exact ⟨hR.2.2, hRel.2⟩))

private theorem stepShapeOpcode_sound
    (code : String) (stk stk' : List (Option Nat)) (alt alt' : Nat) (s s' : StackState)
    (hStep : stepShapeOpcode code stk alt = some (stk', alt'))
    (hRel : StateShapeRel stk alt s)
    (hOk : runOpcode code s = .ok s') :
    StateShapeRel stk' alt' s' := by
  unfold stepShapeOpcode at hStep
  cases hLit : pushLitSlot? code with
  | some slot =>
      rw [hLit] at hStep; injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
      exact runOpcode_pushLit_shape code slot stk alt s s' hLit hRel hOk
  | none =>
      rw [hLit] at hStep; dsimp only at hStep
      cases hUn : isUnary11Op code with
      | true =>
          rw [hUn] at hStep; simp only [↓reduceIte] at hStep
          cases stk with | nil => cases hStep | cons a r =>
          injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
          exact runOpcode_unary11_shape code a r alt s s' hUn hRel hOk
      | false =>
          rw [hUn] at hStep; simp only [Bool.false_eq_true, ↓reduceIte] at hStep
          cases hBin : isBinary21Op code with
          | true =>
              rw [hBin] at hStep; simp only [↓reduceIte] at hStep
              cases stk with | nil => cases hStep | cons a r1 => cases r1 with | nil => cases hStep | cons b r =>
              injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact runOpcode_binary21_shape code a b r alt s s' hBin hRel hOk
          | false =>
              rw [hBin] at hStep; simp only [Bool.false_eq_true, ↓reduceIte] at hStep
              cases hVer : isVerify20Op code with
              | true =>
                  rw [hVer] at hStep; simp only [↓reduceIte] at hStep
                  cases stk with | nil => cases hStep | cons a r1 => cases r1 with | nil => cases hStep | cons b r =>
                  injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                  exact runOpcode_verify20_shape code a b r alt s s' hVer hRel hOk
              | false =>
                  rw [hVer] at hStep; simp only [Bool.false_eq_true, ↓reduceIte] at hStep
                  split at hStep
                  · -- OP_DUP
                    cases stk with | nil => cases hStep | cons a r =>
                    dsimp only at hStep; injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                    cases hS : s.stack with
                    | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                    | cons v vr =>
                        simp only [runOpcode, applyDup, hS, StackState.push, Except.ok.injEq] at hOk; subst hOk
                        have hR := hRel.1; rw [hS] at hR; exact ⟨⟨hR.1, hR.1, hR.2⟩, hRel.2⟩
                  · -- OP_SWAP
                    cases stk with | nil => cases hStep | cons a r1 => cases r1 with | nil => cases hStep | cons b r =>
                    dsimp only at hStep; injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                    cases hS : s.stack with
                    | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                    | cons v1 r1 => cases r1 with
                      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                      | cons v2 r2 =>
                          simp only [runOpcode, applySwap, hS, Except.ok.injEq] at hOk; subst hOk
                          have hR := hRel.1; rw [hS] at hR; exact ⟨⟨hR.2.1, hR.1, hR.2.2⟩, hRel.2⟩
                  · -- OP_DROP
                    cases stk with | nil => cases hStep | cons a r =>
                    dsimp only at hStep; injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                    cases hS : s.stack with
                    | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                    | cons v vr =>
                        simp only [runOpcode, applyDrop, hS, Except.ok.injEq] at hOk; subst hOk
                        have hR := hRel.1; rw [hS] at hR; exact ⟨hR.2, hRel.2⟩
                  · -- OP_NIP
                    cases stk with | nil => cases hStep | cons a r1 => cases r1 with | nil => cases hStep | cons b r =>
                    dsimp only at hStep; injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                    cases hS : s.stack with
                    | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                    | cons v1 r1 => cases r1 with
                      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                      | cons v2 r2 =>
                          simp only [runOpcode, applyNip, hS, Except.ok.injEq] at hOk; subst hOk
                          have hR := hRel.1; rw [hS] at hR; exact ⟨⟨hR.1, hR.2.2⟩, hRel.2⟩
                  · -- OP_OVER
                    cases stk with | nil => cases hStep | cons a r1 => cases r1 with | nil => cases hStep | cons b r =>
                    dsimp only at hStep; injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                    cases hS : s.stack with
                    | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                    | cons v1 r1 => cases r1 with
                      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                      | cons v2 r2 =>
                          simp only [runOpcode, applyOver, hS, Except.ok.injEq] at hOk; subst hOk
                          have hR := hRel.1; rw [hS] at hR; exact ⟨⟨hR.2.1, hR.1, hR.2.1, hR.2.2⟩, hRel.2⟩
                  · -- OP_ROT
                    cases stk with | nil => cases hStep | cons a r1 => cases r1 with | nil => cases hStep | cons b r2 =>
                    cases r2 with | nil => cases hStep | cons c r =>
                    dsimp only at hStep; injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                    cases hS : s.stack with
                    | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                    | cons v1 r1 => cases r1 with
                      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                      | cons v2 r2 => cases r2 with
                        | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                        | cons v3 r3 =>
                            simp only [runOpcode, applyRot, hS, Except.ok.injEq] at hOk; subst hOk
                            have hR := hRel.1; rw [hS] at hR; exact ⟨⟨hR.2.2.1, hR.1, hR.2.1, hR.2.2.2⟩, hRel.2⟩
                  · -- OP_TUCK
                    cases stk with | nil => cases hStep | cons a r1 => cases r1 with | nil => cases hStep | cons b r =>
                    dsimp only at hStep; injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                    cases hS : s.stack with
                    | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                    | cons v1 r1 => cases r1 with
                      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                      | cons v2 r2 =>
                          simp only [runOpcode, applyTuck, hS, Except.ok.injEq] at hOk; subst hOk
                          have hR := hRel.1; rw [hS] at hR; exact ⟨⟨hR.1, hR.2.1, hR.1, hR.2.2⟩, hRel.2⟩
                  · -- OP_2DUP
                    cases stk with | nil => cases hStep | cons a r1 => cases r1 with | nil => cases hStep | cons b r =>
                    dsimp only at hStep; injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                    cases hS : s.stack with
                    | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                    | cons v1 r1 => cases r1 with
                      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                      | cons v2 r2 =>
                          simp only [runOpcode, applyOver, hS, Except.ok.injEq] at hOk; subst hOk
                          have hR := hRel.1; rw [hS] at hR; exact ⟨⟨hR.1, hR.2.1, hR.1, hR.2.1, hR.2.2⟩, hRel.2⟩
                  · -- OP_2DROP
                    cases stk with | nil => cases hStep | cons a r1 => cases r1 with | nil => cases hStep | cons b r =>
                    dsimp only at hStep; injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                    cases hS : s.stack with
                    | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                    | cons v1 r1 => cases r1 with
                      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                      | cons v2 r2 =>
                          simp only [runOpcode, applyDrop, hS, Except.ok.injEq] at hOk; subst hOk
                          have hR := hRel.1; rw [hS] at hR; exact ⟨hR.2.2, hRel.2⟩
                  · -- OP_2SWAP
                    cases stk with | nil => cases hStep | cons a r1 => cases r1 with | nil => cases hStep | cons b r2 =>
                    cases r2 with | nil => cases hStep | cons c r3 => cases r3 with | nil => cases hStep | cons d r =>
                    dsimp only at hStep; injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                    cases hS : s.stack with
                    | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                    | cons v1 r1 => cases r1 with
                      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                      | cons v2 r2 => cases r2 with
                        | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                        | cons v3 r3 => cases r3 with
                          | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                          | cons v4 r4 =>
                              simp only [runOpcode, apply2Swap, hS, Except.ok.injEq] at hOk; subst hOk
                              have hR := hRel.1; rw [hS] at hR
                              exact ⟨⟨hR.2.2.1, hR.2.2.2.1, hR.1, hR.2.1, hR.2.2.2.2⟩, hRel.2⟩
                  · -- OP_ROLL
                    cases stk with | nil => cases hStep | cons hd r =>
                    cases hd with | none => cases hStep | some d =>
                    dsimp only at hStep
                    by_cases hdLt : d < r.length
                    · simp only [hdLt, ↓reduceIte] at hStep
                      injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                      cases hS : s.stack with
                      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                      | cons vD rest =>
                          have hR := hRel.1; rw [hS] at hR
                          have hVD : vD = .vBigint (Int.ofNat d) := hR.1; subst hVD
                          have hNN : asNonNegativeNat? (.vBigint (Int.ofNat d)) = some d := by simp [asNonNegativeNat?, asInt?]
                          have hNotGe : ¬(d ≥ rest.length) := by rw [stackSlotsRel_length hR.2]; omega
                          simp only [runOpcode, StackState.pop?, hS, hNN, applyRoll, hNotGe, ↓reduceIte, Except.ok.injEq] at hOk
                          subst hOk
                          exact ⟨⟨stackSlotsRel_getElemBang hR.2 d hdLt, stackSlotsRel_eraseIdx d hR.2⟩, hRel.2⟩
                    · simp only [hdLt, ↓reduceIte] at hStep; cases hStep
                  · -- OP_PICK
                    cases stk with | nil => cases hStep | cons hd r =>
                    cases hd with | none => cases hStep | some d =>
                    dsimp only at hStep
                    by_cases hdLt : d < r.length
                    · simp only [hdLt, ↓reduceIte] at hStep
                      injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                      cases hS : s.stack with
                      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                      | cons vD rest =>
                          have hR := hRel.1; rw [hS] at hR
                          have hVD : vD = .vBigint (Int.ofNat d) := hR.1; subst hVD
                          have hNN : asNonNegativeNat? (.vBigint (Int.ofNat d)) = some d := by simp [asNonNegativeNat?, asInt?]
                          have hNotGe : ¬(d ≥ rest.length) := by rw [stackSlotsRel_length hR.2]; omega
                          simp only [runOpcode, StackState.pop?, hS, hNN, applyPick, hNotGe, ↓reduceIte, StackState.push, Except.ok.injEq] at hOk
                          subst hOk
                          exact ⟨⟨stackSlotsRel_getElemBang hR.2 d hdLt, hR.2⟩, hRel.2⟩
                    · simp only [hdLt, ↓reduceIte] at hStep; cases hStep
                  · -- OP_TOALTSTACK
                    cases stk with | nil => cases hStep | cons a r =>
                    dsimp only at hStep; injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                    cases hS : s.stack with
                    | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                    | cons v vr =>
                        simp only [runOpcode, StackState.pop?, hS, Except.ok.injEq] at hOk; subst hOk
                        have hR := hRel.1; rw [hS] at hR; exact ⟨hR.2, by simp [hRel.2]⟩
                  · -- OP_FROMALTSTACK
                    by_cases hAltPos : alt > 0
                    · simp only [hAltPos, ↓reduceIte] at hStep
                      injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                      cases hA : s.altstack with
                      | nil => simp [runOpcode, hA] at hOk
                      | cons v ar =>
                          simp only [runOpcode, hA, StackState.push, Except.ok.injEq] at hOk; subst hOk
                          have hAL := hRel.2; rw [hA] at hAL
                          exact ⟨⟨trivial, hRel.1⟩, by rw [← hAL]; simp⟩
                    · simp only [hAltPos, ↓reduceIte] at hStep; cases hStep
                  · -- OP_DEPTH
                    injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                    simp only [runOpcode, StackState.push, Except.ok.injEq] at hOk; subst hOk
                    exact ⟨⟨by change Value.vBigint (Int.ofNat s.stack.length) = Value.vBigint (Int.ofNat stk.length)
                               rw [stackSlotsRel_length hRel.1], hRel.1⟩, hRel.2⟩
                  · -- OP_SIZE
                    cases stk with | nil => cases hStep | cons a r =>
                    dsimp only at hStep; injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                    cases hS : s.stack with
                    | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                    | cons v1 r1 =>
                        have hR := hRel.1; rw [hS] at hR
                        simp only [runOpcode, hS, StackState.push] at hOk
                        split at hOk
                        · cases hOk; exact ⟨⟨trivial, hR.1, hR.2⟩, hRel.2⟩
                        · cases hOk
                  · -- OP_SPLIT
                    cases stk with | nil => cases hStep | cons a r1 => cases r1 with | nil => cases hStep | cons b r =>
                    dsimp only at hStep; injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                    cases hS : s.stack with
                    | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                    | cons v1 r1 => cases r1 with
                      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                      | cons v2 r2 =>
                          have hR := hRel.1; rw [hS] at hR
                          simp only [runOpcode, popN, StackState.pop?, hS, StackState.push] at hOk
                          repeat (any_goals split at hOk)
                          all_goals (cases hOk; try exact ⟨⟨trivial, trivial, hR.2.2⟩, hRel.2⟩)
                  · -- OP_WITHIN
                    cases stk with | nil => cases hStep | cons a r1 => cases r1 with | nil => cases hStep | cons b r2 =>
                    cases r2 with | nil => cases hStep | cons c r =>
                    dsimp only at hStep; injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                    cases hS : s.stack with
                    | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                    | cons v1 r1 => cases r1 with
                      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                      | cons v2 r2 => cases r2 with
                        | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                        | cons v3 r3 =>
                            have hR := hRel.1; rw [hS] at hR
                            simp only [runOpcode, popN, StackState.pop?, hS, StackState.push] at hOk
                            repeat (any_goals split at hOk)
                            all_goals (cases hOk; try exact ⟨⟨trivial, hR.2.2.2⟩, hRel.2⟩)
                  · -- OP_VERIFY
                    cases stk with | nil => cases hStep | cons a r =>
                    dsimp only at hStep; injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                    cases hS : s.stack with
                    | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                    | cons v1 r1 =>
                        have hR := hRel.1; rw [hS] at hR
                        simp only [runOpcode, StackState.pop?, hS] at hOk
                        repeat (any_goals split at hOk)
                        all_goals (cases hOk; try exact ⟨hR.2, hRel.2⟩)
                  · -- OP_CHECKMULTISIG
                    cases stk with | nil => cases hStep | cons hd r1 =>
                    cases hd with | none => cases hStep | some n =>
                    dsimp only at hStep
                    by_cases hNLe : n ≤ r1.length
                    · simp only [hNLe, ↓reduceIte] at hStep
                      cases hDrop : r1.drop n with
                      | nil => rw [hDrop] at hStep; cases hStep
                      | cons hm r3 =>
                          rw [hDrop] at hStep
                          cases hm with
                          | none => cases hStep
                          | some m =>
                              dsimp only at hStep
                              by_cases hMCond : (decide (m ≤ n) && decide (m + 1 ≤ r3.length)) = true
                              · simp only [hMCond, ↓reduceIte] at hStep
                                simp only [Bool.and_eq_true, decide_eq_true_eq] at hMCond
                                injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                                exact runCheckMultiSig_shape false n m r1 r3 alt s s' hNLe hDrop hMCond.2 hRel hOk
                              · simp only [hMCond] at hStep; cases hStep
                    · simp only [hNLe, ↓reduceIte] at hStep; cases hStep
                  · -- OP_CHECKMULTISIGVERIFY
                    cases stk with | nil => cases hStep | cons hd r1 =>
                    cases hd with | none => cases hStep | some n =>
                    dsimp only at hStep
                    by_cases hNLe : n ≤ r1.length
                    · simp only [hNLe, ↓reduceIte] at hStep
                      cases hDrop : r1.drop n with
                      | nil => rw [hDrop] at hStep; cases hStep
                      | cons hm r3 =>
                          rw [hDrop] at hStep
                          cases hm with
                          | none => cases hStep
                          | some m =>
                              dsimp only at hStep
                              by_cases hMCond : (decide (m ≤ n) && decide (m + 1 ≤ r3.length)) = true
                              · simp only [hMCond, ↓reduceIte] at hStep
                                simp only [Bool.and_eq_true, decide_eq_true_eq] at hMCond
                                injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                                exact runCheckMultiSig_shape true n m r1 r3 alt s s' hNLe hDrop hMCond.2 hRel hOk
                              · simp only [hMCond] at hStep; cases hStep
                    · simp only [hNLe, ↓reduceIte] at hStep; cases hStep
                  · -- OP_NOP
                    injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                    simp only [runOpcode, Except.ok.injEq] at hOk; subst hOk; exact hRel
                  · -- OP_CODESEPARATOR
                    injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
                    simp only [runOpcode, Except.ok.injEq] at hOk; subst hOk; exact hRel
                  · -- catch-all
                    cases hStep

private theorem stepNonIf_shape
    (op : StackOp) (stk stk' : List (Option Nat)) (alt alt' : Nat) (s s' : StackState)
    (hNotIf : ∀ t e, op ≠ .ifOp t e)
    (hStep : stepShapeOp op stk alt = some (stk', alt'))
    (hRel : StateShapeRel stk alt s)
    (hOk : stepNonIf op s = .ok s') :
    StateShapeRel stk' alt' s' := by
  rw [stepShapeOp.eq_def] at hStep
  cases op with
  | ifOp t e => exact absurd rfl (hNotIf t e)
  | push pv =>
      cases pv with
      | bigint i =>
          simp only [Option.some.injEq, Prod.mk.injEq] at hStep
          obtain ⟨rfl, rfl⟩ := hStep
          simp only [stepNonIf, Except.ok.injEq] at hOk; subst hOk
          refine ⟨⟨?_, hRel.1⟩, hRel.2⟩
          split
          · rename_i hGe
            change Value.vBigint i = Value.vBigint (Int.ofNat i.toNat)
            congr 1; exact (Int.toNat_of_nonneg hGe).symm
          · trivial
      | bool b =>
          simp only [Option.some.injEq, Prod.mk.injEq] at hStep
          obtain ⟨rfl, rfl⟩ := hStep
          simp only [stepNonIf, Except.ok.injEq] at hOk; subst hOk
          exact ⟨⟨trivial, hRel.1⟩, hRel.2⟩
      | bytes bs =>
          simp only [Option.some.injEq, Prod.mk.injEq] at hStep
          obtain ⟨rfl, rfl⟩ := hStep
          simp only [stepNonIf, Except.ok.injEq] at hOk; subst hOk
          exact ⟨⟨trivial, hRel.1⟩, hRel.2⟩
  | placeholder _ _ | pushCodesepIndex | rawBytes _ =>
      simp only [Option.some.injEq, Prod.mk.injEq] at hStep
      obtain ⟨rfl, rfl⟩ := hStep
      simp only [stepNonIf, Except.ok.injEq] at hOk; subst hOk
      exact ⟨⟨trivial, hRel.1⟩, hRel.2⟩
  | dup =>
      dsimp only at hStep
      cases stk with | nil => cases hStep | cons a r =>
      injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
      cases hS : s.stack with
      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
      | cons v vr =>
          simp only [stepNonIf, applyDup, hS, StackState.push, Except.ok.injEq] at hOk; subst hOk
          have hR := hRel.1; rw [hS] at hR; exact ⟨⟨hR.1, hR.1, hR.2⟩, hRel.2⟩
  | swap =>
      dsimp only at hStep
      cases stk with | nil => cases hStep | cons a r1 => cases r1 with | nil => cases hStep | cons b r =>
      injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
      cases hS : s.stack with
      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
      | cons v1 r1 => cases r1 with
        | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
        | cons v2 r2 =>
            simp only [stepNonIf, applySwap, hS, Except.ok.injEq] at hOk; subst hOk
            have hR := hRel.1; rw [hS] at hR; exact ⟨⟨hR.2.1, hR.1, hR.2.2⟩, hRel.2⟩
  | drop =>
      dsimp only at hStep
      cases stk with | nil => cases hStep | cons a r =>
      injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
      cases hS : s.stack with
      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
      | cons v vr =>
          simp only [stepNonIf, applyDrop, hS, Except.ok.injEq] at hOk; subst hOk
          have hR := hRel.1; rw [hS] at hR; exact ⟨hR.2, hRel.2⟩
  | nip =>
      dsimp only at hStep
      cases stk with | nil => cases hStep | cons a r1 => cases r1 with | nil => cases hStep | cons b r =>
      injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
      cases hS : s.stack with
      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
      | cons v1 r1 => cases r1 with
        | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
        | cons v2 r2 =>
            simp only [stepNonIf, applyNip, hS, Except.ok.injEq] at hOk; subst hOk
            have hR := hRel.1; rw [hS] at hR; exact ⟨⟨hR.1, hR.2.2⟩, hRel.2⟩
  | over =>
      dsimp only at hStep
      cases stk with | nil => cases hStep | cons a r1 => cases r1 with | nil => cases hStep | cons b r =>
      injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
      cases hS : s.stack with
      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
      | cons v1 r1 => cases r1 with
        | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
        | cons v2 r2 =>
            simp only [stepNonIf, applyOver, hS, Except.ok.injEq] at hOk; subst hOk
            have hR := hRel.1; rw [hS] at hR; exact ⟨⟨hR.2.1, hR.1, hR.2.1, hR.2.2⟩, hRel.2⟩
  | rot =>
      dsimp only at hStep
      cases stk with | nil => cases hStep | cons a r1 => cases r1 with | nil => cases hStep | cons b r2 =>
      cases r2 with | nil => cases hStep | cons c r =>
      injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
      cases hS : s.stack with
      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
      | cons v1 r1 => cases r1 with
        | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
        | cons v2 r2 => cases r2 with
          | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
          | cons v3 r3 =>
              simp only [stepNonIf, applyRot, hS, Except.ok.injEq] at hOk; subst hOk
              have hR := hRel.1; rw [hS] at hR; exact ⟨⟨hR.2.2.1, hR.1, hR.2.1, hR.2.2.2⟩, hRel.2⟩
  | tuck =>
      dsimp only at hStep
      cases stk with | nil => cases hStep | cons a r1 => cases r1 with | nil => cases hStep | cons b r =>
      injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
      cases hS : s.stack with
      | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
      | cons v1 r1 => cases r1 with
        | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
        | cons v2 r2 =>
            simp only [stepNonIf, applyTuck, hS, Except.ok.injEq] at hOk; subst hOk
            have hR := hRel.1; rw [hS] at hR; exact ⟨⟨hR.1, hR.2.1, hR.1, hR.2.2⟩, hRel.2⟩
  | pick d =>
      dsimp only at hStep
      by_cases hdLt : d < stk.length
      · simp only [hdLt, ↓reduceIte] at hStep
        injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
        have hNotGe : ¬(d ≥ s.stack.length) := by rw [stackSlotsRel_length hRel.1]; omega
        simp only [stepNonIf, applyPick, hNotGe, ↓reduceIte, StackState.push, Except.ok.injEq] at hOk
        subst hOk
        exact ⟨⟨stackSlotsRel_getElemBang hRel.1 d hdLt, hRel.1⟩, hRel.2⟩
      · simp only [hdLt, ↓reduceIte] at hStep; cases hStep
  | pickStruct d =>
      dsimp only at hStep
      by_cases hdLt : d < stk.length
      · simp only [hdLt, ↓reduceIte] at hStep
        injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
        have hNotGe : ¬(d ≥ s.stack.length) := by rw [stackSlotsRel_length hRel.1]; omega
        simp only [stepNonIf, applyPickStruct, hNotGe, ↓reduceIte, StackState.push, Except.ok.injEq] at hOk
        subst hOk
        exact ⟨⟨stackSlotsRel_getElemBang hRel.1 d hdLt, hRel.1⟩, hRel.2⟩
      · simp only [hdLt, ↓reduceIte] at hStep; cases hStep
  | roll d =>
      dsimp only at hStep
      by_cases hdLt : d < stk.length
      · simp only [hdLt, ↓reduceIte] at hStep
        injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
        have hNotGe : ¬(d ≥ s.stack.length) := by rw [stackSlotsRel_length hRel.1]; omega
        simp only [stepNonIf, applyRoll, hNotGe, ↓reduceIte, Except.ok.injEq] at hOk
        subst hOk
        exact ⟨⟨stackSlotsRel_getElemBang hRel.1 d hdLt, stackSlotsRel_eraseIdx d hRel.1⟩, hRel.2⟩
      · simp only [hdLt, ↓reduceIte] at hStep; cases hStep
  | opcode code =>
      dsimp only at hStep
      exact stepShapeOpcode_sound code stk stk' alt alt' s s' hStep hRel hOk

private theorem stepShapeOps_sound :
    ∀ (ops : List StackOp) (stk stk' : List (Option Nat)) (alt alt' : Nat) (s s' : StackState),
      stepShapeOps ops stk alt = some (stk', alt') →
      StateShapeRel stk alt s →
      runOps ops s = .ok s' →
      StateShapeRel stk' alt' s'
  | [], stk, stk', alt, alt', s, s', hStep, hRel, hOk => by
      simp [stepShapeOps] at hStep; obtain ⟨rfl, rfl⟩ := hStep
      simp [runOps] at hOk; subst hOk; exact hRel
  | .ifOp thn none :: rest, stk, stk', alt, alt', s, s', hStep, hRel, hOk => by
      rw [stepShapeOps.eq_def] at hStep; dsimp only at hStep
      cases hOp : stepShapeOp (.ifOp thn none) stk alt with
      | none => rw [hOp] at hStep; cases hStep
      | some mid =>
          rcases mid with ⟨stkMid, altMid⟩
          rw [hOp] at hStep; dsimp only at hStep
          rw [stepShapeOp.eq_def] at hOp; dsimp only at hOp
          cases stk with
          | nil => cases hOp
          | cons hd r =>
              dsimp only at hOp
              cases hThn : stepShapeOps thn r alt with
              | none => rw [hThn] at hOp; cases hOp
              | some pThn =>
                  rcases pThn with ⟨tThn, aThn⟩
                  rw [hThn] at hOp; dsimp only at hOp
                  rw [runOps.eq_2] at hOk
                  cases hS : s.stack with
                  | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                  | cons vC rC =>
                      have hR := hRel.1; rw [hS] at hR
                      have hRelR : StateShapeRel r alt { s with stack := rC } := ⟨hR.2, hRel.2⟩
                      simp only [StackState.pop?, hS] at hOk
                      cases hB : asBool? vC with
                      | none => rw [hB] at hOk; cases hOk
                      | some b =>
                          rw [hB] at hOk
                          by_cases hAEq : (aThn == alt) = true
                          · simp only [hAEq, ↓reduceIte] at hOp
                            have hAThn : aThn = alt := beq_iff_eq.mp hAEq
                            cases hJ : joinSlots tThn r with
                            | none => rw [hJ] at hOp; cases hOp
                            | some sOut =>
                                rw [hJ] at hOp; injection hOp with hP; injection hP with h1 h2; subst h1; subst h2
                                cases b with
                                | false =>
                                    dsimp only at hOk
                                    have hMidRel : StateShapeRel sOut alt { s with stack := rC } :=
                                      ⟨stackSlotsRel_join_right hJ hRelR.1, hRelR.2⟩
                                    exact stepShapeOps_sound rest sOut stk' alt alt' { s with stack := rC } s' hStep hMidRel hOk
                                | true =>
                                    dsimp only at hOk
                                    cases hRunT : runOps thn { s with stack := rC } with
                                    | error _ => rw [hRunT] at hOk; cases hOk
                                    | ok s1 =>
                                        rw [hRunT] at hOk
                                        have hT1 := stepShapeOps_sound thn r tThn alt aThn { s with stack := rC } s1 hThn hRelR hRunT
                                        have hMidRel : StateShapeRel sOut alt s1 :=
                                          ⟨stackSlotsRel_join_left hJ hT1.1, by rw [← hAThn]; exact hT1.2⟩
                                        exact stepShapeOps_sound rest sOut stk' alt alt' s1 s' hStep hMidRel hOk
                          · simp only [hAEq] at hOp; cases hOp
  | .ifOp thn (some eOps) :: rest, stk, stk', alt, alt', s, s', hStep, hRel, hOk => by
      rw [stepShapeOps.eq_def] at hStep; dsimp only at hStep
      cases hOp : stepShapeOp (.ifOp thn (some eOps)) stk alt with
      | none => rw [hOp] at hStep; cases hStep
      | some mid =>
          rcases mid with ⟨stkMid, altMid⟩
          rw [hOp] at hStep; dsimp only at hStep
          rw [stepShapeOp.eq_def] at hOp; dsimp only at hOp
          cases stk with
          | nil => cases hOp
          | cons hd r =>
              dsimp only at hOp
              cases hThn : stepShapeOps thn r alt with
              | none => rw [hThn] at hOp; cases hOp
              | some pThn =>
                  rcases pThn with ⟨tThn, aThn⟩
                  rw [hThn] at hOp; dsimp only at hOp
                  rw [runOps.eq_2] at hOk
                  cases hS : s.stack with
                  | nil => simp [StateShapeRel, StackSlotsRel, hS] at hRel
                  | cons vC rC =>
                      have hR := hRel.1; rw [hS] at hR
                      have hRelR : StateShapeRel r alt { s with stack := rC } := ⟨hR.2, hRel.2⟩
                      simp only [StackState.pop?, hS] at hOk
                      cases hB : asBool? vC with
                      | none => rw [hB] at hOk; cases hOk
                      | some b =>
                          rw [hB] at hOk
                          cases hEls : stepShapeOps eOps r alt with
                          | none => rw [hEls] at hOp; cases hOp
                          | some pEls =>
                              rcases pEls with ⟨tEls, aEls⟩
                              rw [hEls] at hOp; dsimp only at hOp
                              by_cases hAEq : (aThn == aEls) = true
                              · simp only [hAEq, ↓reduceIte] at hOp
                                have hA : aThn = aEls := beq_iff_eq.mp hAEq
                                cases hJ : joinSlots tThn tEls with
                                | none => rw [hJ] at hOp; cases hOp
                                | some sOut =>
                                    rw [hJ] at hOp; injection hOp with hP; injection hP with h1 h2; subst h1; subst h2
                                    cases b with
                                    | true =>
                                        dsimp only at hOk
                                        cases hRunT : runOps thn { s with stack := rC } with
                                        | error _ => rw [hRunT] at hOk; cases hOk
                                        | ok s1 =>
                                            rw [hRunT] at hOk
                                            have hT1 := stepShapeOps_sound thn r tThn alt aThn { s with stack := rC } s1 hThn hRelR hRunT
                                            have hMidRel : StateShapeRel sOut aThn s1 :=
                                              ⟨stackSlotsRel_join_left hJ hT1.1, hT1.2⟩
                                            exact stepShapeOps_sound rest sOut stk' aThn alt' s1 s' hStep hMidRel hOk
                                    | false =>
                                        dsimp only at hOk
                                        cases hRunE : runOps eOps { s with stack := rC } with
                                        | error _ => rw [hRunE] at hOk; cases hOk
                                        | ok s1 =>
                                            rw [hRunE] at hOk
                                            have hE1 := stepShapeOps_sound eOps r tEls alt aEls { s with stack := rC } s1 hEls hRelR hRunE
                                            have hMidRel : StateShapeRel sOut aThn s1 :=
                                              ⟨stackSlotsRel_join_right hJ hE1.1, by rw [hA]; exact hE1.2⟩
                                            exact stepShapeOps_sound rest sOut stk' aThn alt' s1 s' hStep hMidRel hOk
                              · simp only [hAEq] at hOp; cases hOp
  | .push _ :: rest, stk, stk', alt, alt', s, s', hStep, hRel, hOk
  | .dup :: rest, stk, stk', alt, alt', s, s', hStep, hRel, hOk
  | .swap :: rest, stk, stk', alt, alt', s, s', hStep, hRel, hOk
  | .drop :: rest, stk, stk', alt, alt', s, s', hStep, hRel, hOk
  | .nip :: rest, stk, stk', alt, alt', s, s', hStep, hRel, hOk
  | .over :: rest, stk, stk', alt, alt', s, s', hStep, hRel, hOk
  | .rot :: rest, stk, stk', alt, alt', s, s', hStep, hRel, hOk
  | .tuck :: rest, stk, stk', alt, alt', s, s', hStep, hRel, hOk
  | .pick _ :: rest, stk, stk', alt, alt', s, s', hStep, hRel, hOk
  | .pickStruct _ :: rest, stk, stk', alt, alt', s, s', hStep, hRel, hOk
  | .roll _ :: rest, stk, stk', alt, alt', s, s', hStep, hRel, hOk
  | .opcode _ :: rest, stk, stk', alt, alt', s, s', hStep, hRel, hOk
  | .placeholder _ _ :: rest, stk, stk', alt, alt', s, s', hStep, hRel, hOk
  | .pushCodesepIndex :: rest, stk, stk', alt, alt', s, s', hStep, hRel, hOk
  | .rawBytes _ :: rest, stk, stk', alt, alt', s, s', hStep, hRel, hOk => by
      rw [stepShapeOps.eq_def] at hStep; dsimp only at hStep
      cases hOp : stepShapeOp _ stk alt with
      | none => rw [hOp] at hStep; cases hStep
      | some mid =>
          rcases mid with ⟨stkMid, altMid⟩
          rw [hOp] at hStep; dsimp only at hStep
          rw [runOps_cons_nonIf_eq _ rest s (fun _ _ h => StackOp.noConfusion h)] at hOk
          cases hSt : stepNonIf _ s with
          | error _ => rw [hSt] at hOk; cases hOk
          | ok s1 =>
              rw [hSt] at hOk
              have hMid := stepNonIf_shape _ stk stkMid alt altMid s s1 (fun _ _ h => StackOp.noConfusion h) hOp hRel hSt
              exact stepShapeOps_sound rest stkMid stk' altMid alt' s1 s' hStep hMid hOk
termination_by ops _ _ _ _ _ _ => sizeOf ops

/-- **Wave 42 Headline Theorem 1 (Parsed-Bytecode BIP-62 `CLEANSTACK` Shape):**
Whenever `checkCleanStackParsed ops nParams = true`, every non-failing execution of `ops`
from any entry state with `nParams` items and empty altstack exits with exact stack height
`1` and empty altstack! -/
theorem runOps_checkCleanStackParsed_shape
    (ops : List StackOp) (nParams : Nat) (s sFinal : StackState)
    (hClean : checkCleanStackParsed ops nParams = true)
    (hLen : s.stack.length = nParams) (hAlt : s.altstack = [])
    (hOk : runOps ops s = .ok sFinal) :
    sFinal.stack.length = 1 ∧ sFinal.altstack = [] := by
  unfold checkCleanStackParsed at hClean
  cases hSt : stepShapeOps ops (List.replicate nParams none) 0 with
  | none => rw [hSt] at hClean; cases hClean
  | some p =>
      rcases p with ⟨stk', alt'⟩
      rw [hSt] at hClean
      simp only [Bool.and_eq_true, beq_iff_eq] at hClean
      obtain ⟨hSLen, hA0⟩ := hClean
      have hRel0 : StateShapeRel (List.replicate nParams none) 0 s :=
        ⟨by rw [← hLen]; exact stackSlotsRel_replicate_none s.stack, by simp [hAlt]⟩
      have hFinal := stepShapeOps_sound ops (List.replicate nParams none) stk' 0 alt' s sFinal hSt hRel0 hOk
      refine ⟨by rw [stackSlotsRel_length hFinal.1, hSLen], ?_⟩
      exact List.eq_nil_of_length_eq_zero (by rw [hFinal.2, hA0])

/-- **Wave 42 Headline Theorem 2 (Compiled-Byte BIP-62 `CLEANSTACK` Certification):**
Whenever `checkCleanStackBytes bytes nParams = true` (including raw scripts like
`asm-raw-script` AND constant-arity `OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY`
contracts like `multisig` and `multisig-verify-fused`), `Pipeline.Soundness.runParsedBytes bytes s`
from any `nParams`-item entry state with empty altstack:
1. exits with **`sFinal.stack.length = 1 ∧ sFinal.altstack = []`** on every accepting run, AND
2. agrees identically between `scriptAcceptsClean` and `scriptAccepts`! -/
theorem runParsedBytes_cleanStackParsed_shape
    (bytes : ByteArray) (nParams : Nat) (s : StackState)
    (hClean : checkCleanStackBytes bytes nParams = true)
    (hLen : s.stack.length = nParams) (hAlt : s.altstack = []) :
    (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes s = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
    scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes s) =
      scriptAccepts (Pipeline.Soundness.runParsedBytes bytes s) := by
  unfold checkCleanStackBytes at hClean
  cases hP : Parse.parseScript bytes with
  | error _ => rw [hP] at hClean; cases hClean
  | ok ops =>
      rw [hP] at hClean
      have hShape : ∀ sFinal, Pipeline.Soundness.runParsedBytes bytes s = .ok sFinal →
          sFinal.stack.length = 1 ∧ sFinal.altstack = [] := by
        intro sFinal hOk
        unfold Pipeline.Soundness.runParsedBytes at hOk
        rw [hP] at hOk; dsimp only at hOk
        exact runOps_checkCleanStackParsed_shape ops nParams s sFinal hClean hLen hAlt hOk
      refine ⟨hShape, ?_⟩
      cases hRun : Pipeline.Soundness.runParsedBytes bytes s with
      | error _ => rfl
      | ok sFinal =>
          obtain ⟨h1, h2⟩ := hShape sFinal hRun
          simp [scriptAcceptsClean, scriptAccepts, h1, h2]

/-! ## 4. Kernel `#guard` Witnesses on the Final 3 Conformance Fixtures & Axiom Audits -/

-- 1. `conformance/tests/asm-raw-script` (`51` = `OP_1`, 0 params):
#guard checkCleanStackBytes (ByteArray.mk #[0x51]) 0 == true

-- 2. `conformance/tests/multisig` (`00 00 00 00 55 7a 55 7a 52 56 7a 56 7a 56 7a 53 ae`, 2 params):
#guard checkCleanStackBytes
  (ByteArray.mk #[0x00, 0x00, 0x00, 0x00, 0x55, 0x7a, 0x55, 0x7a, 0x52, 0x56, 0x7a, 0x56, 0x7a, 0x56, 0x7a, 0x53, 0xae])
  2 == true

-- 3. `conformance/tests/multisig-verify-fused` (`7b 7b 00 00 00 00 55 7a 55 7a 52 56 7a 56 7a 56 7a 53 af 00 a0`, 3 params):
#guard checkCleanStackBytes
  (ByteArray.mk #[0x7b, 0x7b, 0x00, 0x00, 0x00, 0x00, 0x55, 0x7a, 0x55, 0x7a, 0x52, 0x56, 0x7a, 0x56, 0x7a, 0x56, 0x7a, 0x53, 0xaf, 0x00, 0xa0])
  3 == true

#audit_axioms runOps_checkCleanStackParsed_shape
#audit_axioms runParsedBytes_cleanStackParsed_shape

end CleanStackParsed
end CompSim
end RunarVerification.Stack
