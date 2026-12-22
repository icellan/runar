import RunarVerification.Stack.CompSim.Core
import RunarVerification.Stack.Peephole

/-!
# Compositional Simulation — Static Abstract Stack Typechecker for Peephole Soundness

The peephole soundness theorem (`Pipeline.Foundation.peepholeMethodOps_runOps_eq`)
requires three dynamic execution invariants across intermediate peephole stages:

1. `Peephole.wellTypedRun ops s`
2. `Peephole.equalVerifyFuse_eitherStrict ops s`
3. `Peephole.rollPickDepthOK ops s`

Checking these directly on concrete `StackState` values only certifies a single
input vector. This module defines a purely static, decidable abstract typechecker
`checkStackTypes : List StackOp → List ValType → Option (List ValType)` and proves
that whenever `checkStackTypes ops ts = some ts'`, ALL THREE invariants hold
simultaneously for **every** symbolic `StackState` `s` whose stack matches `ts`.

This discharges `peepholePassAllFlat_preconditions`, `wellTypedRun` on post-fold,
and `rollPickDepthOK` on chain-fold universally over all inputs — with zero
`sorry`, zero `native_decide`, and zero axioms.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF.Eval
open RunarVerification.Stack.Eval
open RunarVerification.Stack.Peephole

/-! ## Helper Lemma for `StackMatchesTypes` -/

theorem stackMatchesTypes_eraseIdx :
    ∀ {vs : List Value} {ts : List ValType} (d : Nat),
      StackMatchesTypes vs ts →
      StackMatchesTypes (vs.eraseIdx d) (ts.eraseIdx d)
  | [], [], _, _ => trivial
  | _ :: _, [], _, h => False.elim h
  | [], _ :: _, _, h => False.elim h
  | _ :: _, _ :: _, 0, ⟨_, hRest⟩ => hRest
  | _ :: _, _ :: _, d + 1, ⟨hV, hRest⟩ => ⟨hV, stackMatchesTypes_eraseIdx d hRest⟩

/-! ## Data-Driven Opcode Type Table (O(N) lookup & O(N) proof) -/

/-- Coarse stack-transition signature for named opcodes. -/
inductive OpcodeSig where
  | nop
  | dup | drop | swap | nip | over | rot | tuck | dup2 | drop2 | swap2 | depth
  | unBool | boolVerify | intToBool | binBoolOrIntToBool
  | unInt | addInt | binIntToInt | binIntToBool | binIntVerify | within
  | unBytes | unBytesOrInt | binBytesToBytes | binBytesOrIntToBytes | shift | bytesToInt | intIntToBytes | size | split
  | equal | equalVerify | checkSig | checkSigVerify
  deriving DecidableEq, Repr

/-- Apply a coarse opcode signature to an abstract stack type list. -/
def applyOpcodeSig (sig : OpcodeSig) (ts : List ValType) : Option (List ValType) :=
  match sig with
  | .nop => some ts
  | .dup => match ts with | t :: rest => some (t :: t :: rest) | _ => none
  | .drop => match ts with | _ :: rest => some rest | _ => none
  | .swap => match ts with | a :: b :: rest => some (b :: a :: rest) | _ => none
  | .nip => match ts with | a :: _ :: rest => some (a :: rest) | _ => none
  | .over => match ts with | a :: b :: rest => some (b :: a :: b :: rest) | _ => none
  | .rot => match ts with | a :: b :: c :: rest => some (c :: a :: b :: rest) | _ => none
  | .tuck => match ts with | a :: b :: rest => some (a :: b :: a :: rest) | _ => none
  | .dup2 => match ts with | a :: b :: rest => some (a :: b :: a :: b :: rest) | _ => none
  | .drop2 => match ts with | _ :: _ :: rest => some rest | _ => none
  | .swap2 => match ts with | a :: b :: c :: d :: rest => some (c :: d :: a :: b :: rest) | _ => none
  | .depth => some (.tInt :: ts)
  | .unBool => match ts with | .tBool :: rest => some (.tBool :: rest) | _ => none
  | .boolVerify => match ts with | .tBool :: rest => some rest | _ => none
  | .intToBool => match ts with | .tInt :: rest => some (.tBool :: rest) | _ => none
  | .binBoolOrIntToBool =>
      match ts with
      | .tInt :: .tInt :: rest => some (.tBool :: rest)
      | .tBool :: .tBool :: rest => some (.tBool :: rest)
      | .tInt :: .tBool :: rest => some (.tBool :: rest)
      | .tBool :: .tInt :: rest => some (.tBool :: rest)
      | _ => none
  | .unInt => match ts with | .tInt :: rest => some (.tInt :: rest) | _ => none
  | .addInt =>
      match ts with
      | .tInt :: .tInt :: rest => some (.tInt :: rest)
      | .tBool :: .tInt :: rest => some (.tInt :: rest)
      | .tBool :: .tBool :: rest => some (.tInt :: rest)
      | _ => none
  | .binIntToInt => match ts with | .tInt :: .tInt :: rest => some (.tInt :: rest) | _ => none
  | .binIntToBool => match ts with | .tInt :: .tInt :: rest => some (.tBool :: rest) | _ => none
  | .binIntVerify => match ts with | .tInt :: .tInt :: rest => some rest | _ => none
  | .within => match ts with | .tInt :: .tInt :: .tInt :: rest => some (.tBool :: rest) | _ => none
  | .unBytes => match ts with | .tBytes :: rest => some (.tBytes :: rest) | _ => none
  | .unBytesOrInt =>
      match ts with
      | .tBytes :: rest => some (.tBytes :: rest)
      | .tInt :: rest => some (.tBytes :: rest)
      | _ => none
  | .binBytesToBytes => match ts with | .tBytes :: .tBytes :: rest => some (.tBytes :: rest) | _ => none
  | .binBytesOrIntToBytes =>
      match ts with
      | .tBytes :: .tBytes :: rest => some (.tBytes :: rest)
      | .tBytes :: .tInt :: rest => some (.tBytes :: rest)
      | .tInt :: .tBytes :: rest => some (.tBytes :: rest)
      | .tInt :: .tInt :: rest => some (.tBytes :: rest)
      | _ => none
  | .shift =>
      match ts with
      | .tInt :: .tBytes :: rest => some (.tBytes :: rest)
      | .tInt :: .tInt :: rest => some (.tBytes :: rest)
      | _ => none
  | .bytesToInt =>
      match ts with
      | .tBytes :: rest => some (.tInt :: rest)
      | .tInt :: rest => some (.tInt :: rest)
      | _ => none
  | .intIntToBytes =>
      match ts with
      | .tInt :: .tInt :: rest => some (.tBytes :: rest)
      | .tInt :: .tBool :: rest => some (.tBytes :: rest)
      | .tInt :: .tBytes :: rest => some (.tBytes :: rest)
      | _ => none
  | .size =>
      match ts with
      | .tBytes :: rest => some (.tInt :: .tBytes :: rest)
      | .tInt :: rest => some (.tInt :: .tInt :: rest)
      | _ => none
  | .split =>
      match ts with
      | .tInt :: .tBytes :: rest => some (.tBytes :: .tBytes :: rest)
      | .tInt :: .tInt :: rest => some (.tBytes :: .tBytes :: rest)
      | _ => none
  | .equal =>
      match ts with
      | .tInt :: .tInt :: rest => some (.tBool :: rest)
      | .tBytes :: .tBytes :: rest => some (.tBool :: rest)
      | _ => none
  | .equalVerify =>
      match ts with
      | .tInt :: .tInt :: rest => some rest
      | .tInt :: .tBytes :: rest => some rest
      | .tBytes :: .tInt :: rest => some rest
      | .tBytes :: .tBytes :: rest => some rest
      | _ => none
  | .checkSig => match ts with | .tBytes :: .tBytes :: rest => some (.tBool :: rest) | _ => none
  | .checkSigVerify => match ts with | .tBytes :: .tBytes :: rest => some rest | _ => none

/-- Table mapping supported opcode names to their coarse `OpcodeSig`. -/
def opcodeSigTable : List (String × OpcodeSig) :=
  [ ("OP_NOP", .nop), ("OP_CODESEPARATOR", .nop), ("OP_DUP", .dup), ("OP_DROP", .drop), ("OP_SWAP", .swap),
    ("OP_NIP", .nip), ("OP_OVER", .over), ("OP_ROT", .rot), ("OP_TUCK", .tuck),
    ("OP_2DUP", .dup2), ("OP_2DROP", .drop2), ("OP_2SWAP", .swap2), ("OP_DEPTH", .depth), ("OP_0", .depth),
    ("OP_NOT", .unBool), ("OP_VERIFY", .boolVerify), ("OP_0NOTEQUAL", .intToBool),
    ("OP_BOOLAND", .binBoolOrIntToBool), ("OP_BOOLOR", .binBoolOrIntToBool),
    ("OP_NEGATE", .unInt), ("OP_ABS", .unInt), ("OP_1ADD", .unInt), ("OP_1SUB", .unInt),
    ("OP_2MUL", .unInt), ("OP_2DIV", .unInt),
    ("OP_ADD", .addInt), ("OP_SUB", .addInt), ("OP_MUL", .addInt),
    ("OP_DIV", .binIntToInt), ("OP_MOD", .binIntToInt), ("OP_LSHIFT", .shift),
    ("OP_RSHIFT", .shift), ("OP_LSHIFTNUM", .binIntToInt), ("OP_RSHIFTNUM", .binIntToInt),
    ("OP_MIN", .binIntToInt), ("OP_MAX", .binIntToInt),
    ("OP_NUMEQUAL", .binIntToBool), ("OP_NUMNOTEQUAL", .binIntToBool),
    ("OP_LESSTHAN", .binIntToBool), ("OP_GREATERTHAN", .binIntToBool),
    ("OP_LESSTHANOREQUAL", .binIntToBool), ("OP_GREATERTHANOREQUAL", .binIntToBool),
    ("OP_NUMEQUALVERIFY", .binIntVerify), ("OP_WITHIN", .within),
    ("OP_INVERT", .unBytesOrInt), ("OP_CAT", .binBytesOrIntToBytes), ("OP_AND", .binBytesToBytes),
    ("OP_OR", .binBytesToBytes), ("OP_XOR", .binBytesToBytes),
    ("OP_BIN2NUM", .bytesToInt), ("OP_NUM2BIN", .intIntToBytes),
    ("OP_SIZE", .size), ("OP_SPLIT", .split),
    ("OP_EQUAL", .equal), ("OP_EQUALVERIFY", .equalVerify),
    ("OP_SHA256", .unBytes), ("OP_HASH160", .unBytes),
    ("OP_HASH256", .unBytes), ("OP_RIPEMD160", .unBytes),
    ("OP_CHECKSIG", .checkSig), ("OP_CHECKSIGVERIFY", .checkSigVerify) ]

/-- Abstract single-opcode type transition for `StackOp`. -/
def checkStackOpType (op : StackOp) (ts : List ValType) : Option (List ValType) :=
  match op with
  | .push (.bigint _) => some (.tInt :: ts)
  | .push (.bool _)   => some (.tBool :: ts)
  | .push (.bytes _)  => some (.tBytes :: ts)
  | .placeholder _ _  => some (.tInt :: ts)
  | .pushCodesepIndex => some (.tInt :: ts)
  | .rawBytes _       => some (.tBytes :: ts)
  | .dup => match ts with | t :: rest => some (t :: t :: rest) | _ => none
  | .drop => match ts with | _ :: rest => some rest | _ => none
  | .swap => match ts with | a :: b :: rest => some (b :: a :: rest) | _ => none
  | .nip => match ts with | a :: _ :: rest => some (a :: rest) | _ => none
  | .over => match ts with | a :: b :: rest => some (b :: a :: b :: rest) | _ => none
  | .tuck => match ts with | a :: b :: rest => some (a :: b :: a :: rest) | _ => none
  | .rot => match ts with | a :: b :: c :: rest => some (c :: a :: b :: rest) | _ => none
  | .pick d | .pickStruct d => match ts[d]? with | some t => some (t :: ts) | none => none
  | .roll d => match ts[d]? with | some t => some (t :: ts.eraseIdx d) | none => none
  | .ifOp _ _ => none
  | .opcode code =>
      match opcodeSigTable.find? (fun e => e.1 == code) with
      | some (_, sig) => applyOpcodeSig sig ts
      | none => none

/-- Abstract typechecker over an entire flat `List StackOp`. -/
def checkStackTypes : List StackOp → List ValType → Option (List ValType)
  | [], ts => some ts
  | op :: rest, ts =>
      match checkStackOpType op ts with
      | some ts' => checkStackTypes rest ts'
      | none => none

/-! ## Single-Op Soundness (`checkStackOpType_sound`) -/

/-- Soundness property for a single `(code, sig)` table entry. -/
private def OpcodeEntrySound (code : String) (sig : OpcodeSig) : Prop :=
  ∀ (ts ts' : List ValType) (s : StackState),
    StackMatchesTypes s.stack ts →
    applyOpcodeSig sig ts = some ts' →
    precondMet (opPrecondition (.opcode code)) s ∧
    (if isOpEqual (.opcode code) then (precondMet .twoInts s ∨ precondMet .twoBytes s) else True) ∧
    (∀ s', stepNonIf (.opcode code) s = .ok s' → StackMatchesTypes s'.stack ts' ∧ s'.altstack = s.altstack)

private theorem find?_sound_of_all {α : Type} (P : α → Prop) :
    ∀ (xs : List α) (p : α → Bool) (x : α),
      (∀ y ∈ xs, P y) → xs.find? p = some x → P x ∧ p x = true
  | [], _, _, _, h => by simp at h
  | y :: ys, p, x, hAll, h => by
      simp only [List.find?] at h
      cases hp : p y with
      | true =>
          simp only [hp, Option.some.injEq] at h; subst h
          exact ⟨hAll y (List.mem_cons_self), hp⟩
      | false =>
          simp only [hp] at h
          exact find?_sound_of_all P ys p x (fun z hz => hAll z (List.mem_cons_of_mem y hz)) h

-- Tiny per-shape helpers so every table entry is a 1-liner!

private theorem sound_unInt_total (code : String) (f : Int → Int)
    (hPre : opPrecondition (.opcode code) = .bigint ∨ opPrecondition (.opcode code) = .none)
    (hNeEq : isOpEqual (.opcode code) = false)
    (hRun : ∀ a sr alt o p pre,
      runOpcode code { stack := .vBigint a :: sr, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBigint (f a) :: sr, altstack := alt, outputs := o, props := p, preimage := pre }) :
    OpcodeEntrySound code .unInt := by
  intro ts ts' s hMatch hSig
  rcases ts with _ | ⟨_ | _ | _, tr⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
  subst hSig
  cases s with | mk st alt o p pre =>
  rcases st with _ | ⟨v0, sr⟩ <;> try (simp [StackMatchesTypes] at hMatch)
  rcases v0 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.1
  refine ⟨by rcases hPre with h | h <;> rw [h] <;> trivial, by simp [hNeEq], fun s' h => ?_⟩
  change runOpcode code _ = _ at h; rw [hRun] at h
  injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2⟩, rfl⟩

private theorem sound_binIntToInt_total (code : String) (f : Int → Int → Int)
    (hPre : opPrecondition (.opcode code) = .twoInts ∨ opPrecondition (.opcode code) = .none)
    (hNeEq : isOpEqual (.opcode code) = false)
    (hRun : ∀ a b sr alt o p pre,
      runOpcode code { stack := .vBigint b :: .vBigint a :: sr, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBigint (f a b) :: sr, altstack := alt, outputs := o, props := p, preimage := pre }) :
    OpcodeEntrySound code .binIntToInt := by
  intro ts ts' s hMatch hSig
  rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
  subst hSig
  cases s with | mk st alt o p pre =>
  rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
  rcases v0 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.1
  rcases v1 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
  refine ⟨by rcases hPre with h | h <;> rw [h] <;> trivial, by simp [hNeEq], fun s' h => ?_⟩
  change runOpcode code _ = _ at h; rw [hRun] at h
  injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩

private theorem sound_binBoolOrIntToBool_total (code : String) (f : Int → Int → Bool)
    (hPre : opPrecondition (.opcode code) = .none)
    (hNeEq : isOpEqual (.opcode code) = false)
    (hRun : ∀ v0 v1 sr alt o p pre,
      runOpcode code { stack := v0 :: v1 :: sr, altstack := alt, outputs := o, props := p, preimage := pre } =
      match asNum? v1, asNum? v0 with
      | some a, some b => .ok { stack := .vBool (f a b) :: sr, altstack := alt, outputs := o, props := p, preimage := pre }
      | _, _ => .error (.typeError "binary numeric op expects two numbers")) :
    OpcodeEntrySound code .binBoolOrIntToBool := by
  intro ts ts' s hMatch hSig
  rcases ts with _ | ⟨t0, _ | ⟨t1, tr⟩⟩ <;> try (simp [applyOpcodeSig] at hSig)
  cases t0 <;> cases t1 <;> simp only [Option.some.injEq, reduceCtorEq] at hSig <;>
  (subst hSig; cases s with | mk st alt o p pre =>
   rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
   refine ⟨by rw [hPre]; trivial, by simp [hNeEq], fun s' h => ?_⟩
   change runOpcode code _ = _ at h; rw [hRun] at h
   cases h1 : asNum? v1 <;> cases h0 : asNum? v0 <;> simp only [h1, h0] at h <;> try cases h
   exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩)

private theorem sound_binIntToBool_total (code : String) (f : Int → Int → Bool)
    (hPre : opPrecondition (.opcode code) = .twoInts ∨ opPrecondition (.opcode code) = .none)
    (hNeEq : isOpEqual (.opcode code) = false)
    (hRun : ∀ a b sr alt o p pre,
      runOpcode code { stack := .vBigint b :: .vBigint a :: sr, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBool (f a b) :: sr, altstack := alt, outputs := o, props := p, preimage := pre }) :
    OpcodeEntrySound code .binIntToBool := by
  intro ts ts' s hMatch hSig
  rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
  subst hSig
  cases s with | mk st alt o p pre =>
  rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
  rcases v0 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.1
  rcases v1 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
  refine ⟨by rcases hPre with h | h <;> rw [h] <;> trivial, by simp [hNeEq], fun s' h => ?_⟩
  change runOpcode code _ = _ at h; rw [hRun] at h
  injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩

private theorem sound_unBytes_total (code : String) (f : ByteArray → ByteArray)
    (hPre : opPrecondition (.opcode code) = .bytes ∨ opPrecondition (.opcode code) = .none)
    (hNeEq : isOpEqual (.opcode code) = false)
    (hRun : ∀ bs sr alt o p pre,
      runOpcode code { stack := .vBytes bs :: sr, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (f bs) :: sr, altstack := alt, outputs := o, props := p, preimage := pre }) :
    OpcodeEntrySound code .unBytes := by
  intro ts ts' s hMatch hSig
  rcases ts with _ | ⟨_ | _ | _, tr⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
  subst hSig
  cases s with | mk st alt o p pre =>
  rcases st with _ | ⟨v0, sr⟩ <;> try (simp [StackMatchesTypes] at hMatch)
  rcases v0 with _ | _ | bs | _ | _ <;> try exact False.elim hMatch.1
  refine ⟨by rcases hPre with h | h <;> rw [h] <;> trivial, by simp [hNeEq], fun s' h => ?_⟩
  change runOpcode code _ = _ at h; rw [hRun] at h
  injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2⟩, rfl⟩

private theorem sound_OP_CAT : OpcodeEntrySound "OP_CAT" .binBytesOrIntToBytes := by
  intro ts ts' s hMatch hSig
  rcases ts with _ | ⟨t0, _ | ⟨t1, tr⟩⟩ <;> try (simp [applyOpcodeSig] at hSig)
  cases t0 <;> cases t1 <;> simp only [Option.some.injEq, reduceCtorEq] at hSig <;>
  (subst hSig; cases s with | mk st alt o p pre =>
   rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
   refine ⟨trivial, trivial, fun s' h => ?_⟩
   unfold stepNonIf runOpcode liftBytesBin at h
   simp only [popN, StackState.pop?, StackState.push] at h
   cases h1 : asBytesNum? v1 <;> cases h0 : asBytesNum? v0 <;> simp only [h1, h0] at h <;> try cases h
   exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩)

private theorem sound_OP_VERIFY : OpcodeEntrySound "OP_VERIFY" .boolVerify := by
  intro ts ts' s hMatch hSig
  rcases ts with _ | ⟨_ | _ | _, tr⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
  subst hSig; cases s with | mk st alt o p pre =>
  rcases st with _ | ⟨v0, sr⟩ <;> try (simp [StackMatchesTypes] at hMatch)
  rcases v0 with _ | b | _ | _ | _ <;> try exact False.elim hMatch.1
  refine ⟨trivial, trivial, fun s' h => ?_⟩
  cases b with
  | false => cases h
  | true => injection h with hEq; subst hEq; exact ⟨hMatch.2, rfl⟩

private theorem sound_OP_NUM2BIN : OpcodeEntrySound "OP_NUM2BIN" .intIntToBytes := by
  intro ts ts' s hMatch hSig
  rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
  · subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with target | _ | _ | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with n | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩
    change (if target < 0 then _ else _) = _ at h
    split at h
    · cases h
    · cases hEnc : Stack.num2binEncode? n target.toNat with
      | none => rw [hEnc] at h; cases h
      | some out => rw [hEnc] at h; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
  · subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with target | _ | _ | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with _ | b | _ | _ | _ <;> try exact False.elim hMatch.2.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩
    simp only [stepNonIf, runOpcode, popN, StackState.pop?, asNum?, asInt?, StackState.push] at h
    split at h
    · cases h
    · cases hEnc : Stack.num2binEncode? (if b = true then 1 else 0) target.toNat with
      | none => rw [hEnc] at h; cases h
      | some out => rw [hEnc] at h; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
  · subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with target | _ | _ | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with _ | _ | bs | _ | _ <;> try exact False.elim hMatch.2.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩
    simp only [stepNonIf, runOpcode, popN, StackState.pop?, asNum?, asInt?, StackState.push] at h
    split at h
    · cases h
    · cases hEnc : Stack.num2binEncode? (Stack.decodeMinimalLE bs) target.toNat with
      | none => rw [hEnc] at h; cases h
      | some out => rw [hEnc] at h; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩

private theorem sound_OP_SIZE : OpcodeEntrySound "OP_SIZE" .size := by
  intro ts ts' s hMatch hSig
  rcases ts with _ | ⟨_ | _ | _, tr⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
  · subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, sr⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with i | _ | _ | _ | _ <;> try exact False.elim hMatch.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩
    simp only [stepNonIf, runOpcode, StackState.push] at h
    rw [asBytesNum?_vBigint] at h
    injection h with hEq; subst hEq; exact ⟨⟨trivial, trivial, hMatch.2⟩, rfl⟩
  · subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, sr⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with _ | _ | bs | _ | _ <;> try exact False.elim hMatch.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨trivial, trivial, hMatch.2⟩, rfl⟩

private theorem sound_OP_LSHIFT : OpcodeEntrySound "OP_LSHIFT" .shift := by
  intro ts ts' s hMatch hSig
  rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
  · subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩
    simp only [stepNonIf, runOpcode, popN, StackState.pop?, asBytesNum?_vBigint, asNum?_vBigint,
      StackState.push] at h
    by_cases hNeg : b < 0
    · simp only [hNeg, ↓reduceIte] at h; cases h
    · simp only [hNeg, ↓reduceIte] at h
      injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
  · subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with _ | _ | a | _ | _ <;> try exact False.elim hMatch.2.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩
    simp only [stepNonIf, runOpcode, popN, StackState.pop?, asBytesNum?, asBytes?, asNum?_vBigint,
      StackState.push] at h
    by_cases hNeg : b < 0
    · simp only [hNeg, ↓reduceIte] at h; cases h
    · simp only [hNeg, ↓reduceIte] at h
      injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩

private theorem sound_OP_RSHIFT : OpcodeEntrySound "OP_RSHIFT" .shift := by
  intro ts ts' s hMatch hSig
  rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
  · subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩
    simp only [stepNonIf, runOpcode, popN, StackState.pop?, asBytesNum?_vBigint, asNum?_vBigint,
      StackState.push] at h
    by_cases hNeg : b < 0
    · simp only [hNeg, ↓reduceIte] at h; cases h
    · simp only [hNeg, ↓reduceIte] at h
      injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
  · subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with _ | _ | a | _ | _ <;> try exact False.elim hMatch.2.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩
    simp only [stepNonIf, runOpcode, popN, StackState.pop?, asBytesNum?, asBytes?, asNum?_vBigint,
      StackState.push] at h
    by_cases hNeg : b < 0
    · simp only [hNeg, ↓reduceIte] at h; cases h
    · simp only [hNeg, ↓reduceIte] at h
      injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩

private theorem sound_OP_LSHIFTNUM : OpcodeEntrySound "OP_LSHIFTNUM" .binIntToInt := by
  intro ts ts' s hMatch hSig
  rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
  subst hSig; cases s with | mk st alt o p pre =>
  rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
  rcases v0 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.1
  rcases v1 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
  refine ⟨trivial, trivial, fun s' h => ?_⟩
  simp only [stepNonIf, runOpcode, popN, StackState.pop?, asNum?_vBigint, StackState.push] at h
  by_cases hNeg : b < 0
  · simp only [hNeg, ↓reduceIte] at h; cases h
  · simp only [hNeg, ↓reduceIte] at h
    injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩

private theorem sound_OP_RSHIFTNUM : OpcodeEntrySound "OP_RSHIFTNUM" .binIntToInt := by
  intro ts ts' s hMatch hSig
  rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
  subst hSig; cases s with | mk st alt o p pre =>
  rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
  rcases v0 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.1
  rcases v1 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
  refine ⟨trivial, trivial, fun s' h => ?_⟩
  simp only [stepNonIf, runOpcode, popN, StackState.pop?, asNum?_vBigint, StackState.push] at h
  by_cases hNeg : b < 0
  · simp only [hNeg, ↓reduceIte] at h; cases h
  · simp only [hNeg, ↓reduceIte] at h
    injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩

private theorem opcodeSigTable_all_sound :
    ∀ e ∈ opcodeSigTable, OpcodeEntrySound e.1 e.2 := by
  intro e hMem
  simp only [opcodeSigTable, List.mem_cons, List.not_mem_nil, or_false] at hMem
  rcases hMem with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · -- OP_NOP
    intro ts ts' s hMatch hSig; simp only [applyOpcodeSig, Option.some.injEq] at hSig; subst hSig
    cases s with | mk st alt o p pre =>
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨hMatch, rfl⟩
  · -- OP_CODESEPARATOR
    intro ts ts' s hMatch hSig; simp only [applyOpcodeSig, Option.some.injEq] at hSig; subst hSig
    cases s with | mk st alt o p pre =>
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨hMatch, rfl⟩
  · -- OP_DUP
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨t0, tr⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, sr⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨hMatch.1, hMatch.1, hMatch.2⟩, rfl⟩
  · -- OP_DROP
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨t0, tr⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, sr⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨hMatch.2, rfl⟩
  · -- OP_SWAP
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨t0, _ | ⟨t1, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨hMatch.2.1, hMatch.1, hMatch.2.2⟩, rfl⟩
  · -- OP_NIP
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨t0, _ | ⟨t1, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨hMatch.1, hMatch.2.2⟩, rfl⟩
  · -- OP_OVER
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨t0, _ | ⟨t1, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨hMatch.2.1, hMatch.1, hMatch.2.1, hMatch.2.2⟩, rfl⟩
  · -- OP_ROT
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨t0, _ | ⟨t1, _ | ⟨t2, tr⟩⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, _ | ⟨v2, sr⟩⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨hMatch.2.2.1, hMatch.1, hMatch.2.1, hMatch.2.2.2⟩, rfl⟩
  · -- OP_TUCK
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨t0, _ | ⟨t1, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨hMatch.1, hMatch.2.1, hMatch.1, hMatch.2.2⟩, rfl⟩
  · -- OP_2DUP
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨t0, _ | ⟨t1, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq
    exact ⟨⟨hMatch.1, hMatch.2.1, hMatch.1, hMatch.2.1, hMatch.2.2⟩, rfl⟩
  · -- OP_2DROP
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨t0, _ | ⟨t1, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨hMatch.2.2, rfl⟩
  · -- OP_2SWAP
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨t0, _ | ⟨t1, _ | ⟨t2, _ | ⟨t3, tr⟩⟩⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, _ | ⟨v2, _ | ⟨v3, sr⟩⟩⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq
    exact ⟨⟨hMatch.2.2.1, hMatch.2.2.2.1, hMatch.1, hMatch.2.1, hMatch.2.2.2.2⟩, rfl⟩
  · -- OP_DEPTH
    intro ts ts' s hMatch hSig; simp only [applyOpcodeSig, Option.some.injEq] at hSig; subst hSig
    cases s with | mk st alt o p pre =>
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch⟩, rfl⟩
  · -- OP_0
    intro ts ts' s hMatch hSig; simp only [applyOpcodeSig, Option.some.injEq] at hSig; subst hSig
    cases s with | mk st alt o p pre =>
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch⟩, rfl⟩
  · -- OP_NOT
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, tr⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, sr⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with _ | b | _ | _ | _ <;> try exact False.elim hMatch.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2⟩, rfl⟩
  · exact sound_OP_VERIFY
  · -- OP_0NOTEQUAL
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, tr⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, sr⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2⟩, rfl⟩
  · exact sound_binBoolOrIntToBool_total "OP_BOOLAND" (fun a b => decide (a ≠ 0 ∧ b ≠ 0)) rfl rfl (fun _ _ _ _ _ _ _ => rfl)
  · exact sound_binBoolOrIntToBool_total "OP_BOOLOR" (fun a b => decide (a ≠ 0 ∨ b ≠ 0)) rfl rfl (fun _ _ _ _ _ _ _ => rfl)
  · exact sound_unInt_total "OP_NEGATE" (fun a => -a) (Or.inl rfl) rfl (fun _ _ _ _ _ _ => rfl)
  · exact sound_unInt_total "OP_ABS" (fun a => a.natAbs) (Or.inl rfl) rfl (fun _ _ _ _ _ _ => rfl)
  · exact sound_unInt_total "OP_1ADD" (fun a => a + 1) (Or.inl rfl) rfl (fun _ _ _ _ _ _ => rfl)
  · exact sound_unInt_total "OP_1SUB" (fun a => a - 1) (Or.inl rfl) rfl (fun _ _ _ _ _ _ => rfl)
  · exact sound_unInt_total "OP_2MUL" (fun a => 2 * a) (Or.inr rfl) rfl (fun _ _ _ _ _ _ => rfl)
  · exact sound_unInt_total "OP_2DIV" (fun a => Int.tdiv a 2) (Or.inr rfl) rfl (fun _ _ _ _ _ _ => rfl)
  · -- OP_ADD
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.1
      rcases v1 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with _ | b | _ | _ | _ <;> try exact False.elim hMatch.1
      rcases v1 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with _ | b | _ | _ | _ <;> try exact False.elim hMatch.1
      rcases v1 with _ | a | _ | _ | _ <;> try exact False.elim hMatch.2.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
  · -- OP_SUB
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.1
      rcases v1 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with _ | b | _ | _ | _ <;> try exact False.elim hMatch.1
      rcases v1 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with _ | b | _ | _ | _ <;> try exact False.elim hMatch.1
      rcases v1 with _ | a | _ | _ | _ <;> try exact False.elim hMatch.2.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
  · -- OP_MUL
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.1
      rcases v1 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with _ | b | _ | _ | _ <;> try exact False.elim hMatch.1
      rcases v1 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with _ | b | _ | _ | _ <;> try exact False.elim hMatch.1
      rcases v1 with _ | a | _ | _ | _ <;> try exact False.elim hMatch.2.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
  · -- OP_DIV
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩
    change (if b == 0 then _ else _) = _ at h
    split at h
    · cases h
    · injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
  · -- OP_MOD
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩
    change (if b == 0 then _ else _) = _ at h
    split at h
    · cases h
    · injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
  · exact sound_OP_LSHIFT
  · exact sound_OP_RSHIFT
  · exact sound_OP_LSHIFTNUM
  · exact sound_OP_RSHIFTNUM
  · exact sound_binIntToInt_total "OP_MIN" (fun a b => min a b) (Or.inl rfl) rfl (fun _ _ _ _ _ _ _ => rfl)
  · exact sound_binIntToInt_total "OP_MAX" (fun a b => max a b) (Or.inl rfl) rfl (fun _ _ _ _ _ _ _ => rfl)
  · exact sound_binIntToBool_total "OP_NUMEQUAL" (fun a b => decide (a = b)) (Or.inl rfl) rfl (fun _ _ _ _ _ _ _ => rfl)
  · exact sound_binIntToBool_total "OP_NUMNOTEQUAL" (fun a b => decide (a ≠ b)) (Or.inl rfl) rfl (fun _ _ _ _ _ _ _ => rfl)
  · exact sound_binIntToBool_total "OP_LESSTHAN" (fun a b => decide (a < b)) (Or.inl rfl) rfl (fun _ _ _ _ _ _ _ => rfl)
  · exact sound_binIntToBool_total "OP_GREATERTHAN" (fun a b => decide (a > b)) (Or.inl rfl) rfl (fun _ _ _ _ _ _ _ => rfl)
  · exact sound_binIntToBool_total "OP_LESSTHANOREQUAL" (fun a b => decide (a ≤ b)) (Or.inl rfl) rfl (fun _ _ _ _ _ _ _ => rfl)
  · exact sound_binIntToBool_total "OP_GREATERTHANOREQUAL" (fun a b => decide (a ≥ b)) (Or.inl rfl) rfl (fun _ _ _ _ _ _ _ => rfl)
  · -- OP_NUMEQUALVERIFY
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩
    change (if a == b then _ else _) = _ at h
    split at h
    · injection h with hEq; subst hEq; exact ⟨hMatch.2.2, rfl⟩
    · cases h
  · -- OP_WITHIN
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, _ | ⟨v2, sr⟩⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with hi | _ | _ | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with lo | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
    rcases v2 with x | _ | _ | _ | _ <;> try exact False.elim hMatch.2.2.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2.2⟩, rfl⟩
  · -- OP_INVERT
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, tr⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, sr⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with i | _ | _ | _ | _ <;> try exact False.elim hMatch.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩
      simp only [stepNonIf, runOpcode, liftBytesNumUnary, StackState.pop?, asBytesNum?_vBigint, StackState.push] at h
      injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2⟩, rfl⟩
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, sr⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with _ | _ | bs | _ | _ <;> try exact False.elim hMatch.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩
      injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2⟩, rfl⟩
  · exact sound_OP_CAT
  · -- OP_AND
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with _ | _ | b | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with _ | _ | a | _ | _ <;> try exact False.elim hMatch.2.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩
    unfold stepNonIf runOpcode liftBytesNumBinChecked bitwiseBytes at h
    simp only [popN, StackState.pop?, asBytesNum?, asBytes?, StackState.push] at h
    cases hz : Stack.zipBytesWith? (· &&& ·) a b with
    | none => rw [hz] at h; cases h
    | some out => rw [hz] at h; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
  · -- OP_OR
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with _ | _ | b | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with _ | _ | a | _ | _ <;> try exact False.elim hMatch.2.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩
    unfold stepNonIf runOpcode liftBytesNumBinChecked bitwiseBytes at h
    simp only [popN, StackState.pop?, asBytesNum?, asBytes?, StackState.push] at h
    cases hz : Stack.zipBytesWith? (· ||| ·) a b with
    | none => rw [hz] at h; cases h
    | some out => rw [hz] at h; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
  · -- OP_XOR
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with _ | _ | b | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with _ | _ | a | _ | _ <;> try exact False.elim hMatch.2.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩
    unfold stepNonIf runOpcode liftBytesNumBinChecked bitwiseBytes at h
    simp only [popN, StackState.pop?, asBytesNum?, asBytes?, StackState.push] at h
    cases hz : Stack.zipBytesWith? (· ^^^ ·) a b with
    | none => rw [hz] at h; cases h
    | some out => rw [hz] at h; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
  · -- OP_BIN2NUM
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, tr⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, sr⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with i | _ | _ | _ | _ <;> try exact False.elim hMatch.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩
      unfold stepNonIf runOpcode at h; simp only [StackState.pop?, asBytes?, StackState.push] at h
      split at h <;> (injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2⟩, rfl⟩)
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, sr⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with _ | _ | bs | _ | _ <;> try exact False.elim hMatch.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2⟩, rfl⟩
  · exact sound_OP_NUM2BIN
  · exact sound_OP_SIZE
  · -- OP_SPLIT
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with pos | _ | _ | _ | _ <;> try exact False.elim hMatch.1
      rcases v1 with n | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩
      unfold stepNonIf runOpcode at h
      simp only [popN, StackState.pop?, Stack.Eval.asBytesNum?_vBigint, asNonNegativeNatNum?, StackState.push] at h
      split at h
      · split at h
        · cases h
        · injection h with hEq; subst hEq; exact ⟨⟨trivial, trivial, hMatch.2.2⟩, rfl⟩
      · cases h
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with pos | _ | _ | _ | _ <;> try exact False.elim hMatch.1
      rcases v1 with _ | _ | bs | _ | _ <;> try exact False.elim hMatch.2.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩
      unfold stepNonIf runOpcode at h
      simp only [popN, StackState.pop?, asBytesNum?, asNonNegativeNatNum?, StackState.push] at h
      split at h
      · split at h
        · cases h
        · injection h with hEq; subst hEq; exact ⟨⟨trivial, trivial, hMatch.2.2⟩, rfl⟩
      · cases h
  · -- OP_EQUAL
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.1
      rcases v1 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
      refine ⟨trivial, Or.inl trivial, fun s' h => ?_⟩
      injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with _ | _ | b | _ | _ <;> try exact False.elim hMatch.1
      rcases v1 with _ | _ | a | _ | _ <;> try exact False.elim hMatch.2.1
      refine ⟨trivial, Or.inr trivial, fun s' h => ?_⟩
      injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
  · -- OP_EQUALVERIFY
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.1
      rcases v1 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩
      have hIf : ∀ (c : Bool),
          (if c = true then Except.ok { stack := sr, altstack := alt, outputs := o, props := p, preimage := pre }
           else Except.error EvalError.assertFailed) = Except.ok s' →
          s' = { stack := sr, altstack := alt, outputs := o, props := p, preimage := pre } := by
        intro c hc; cases c <;> simp at hc; exact hc.symm
      have hEq := hIf _ h
      subst hEq; exact ⟨hMatch.2.2, rfl⟩
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.1
      rcases v1 with _ | _ | a | _ | _ <;> try exact False.elim hMatch.2.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩
      have hIf : ∀ (c : Bool),
          (if c = true then Except.ok { stack := sr, altstack := alt, outputs := o, props := p, preimage := pre }
           else Except.error EvalError.assertFailed) = Except.ok s' →
          s' = { stack := sr, altstack := alt, outputs := o, props := p, preimage := pre } := by
        intro c hc; cases c <;> simp at hc; exact hc.symm
      have hEq := hIf _ h
      subst hEq; exact ⟨hMatch.2.2, rfl⟩
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with _ | _ | b | _ | _ <;> try exact False.elim hMatch.1
      rcases v1 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩
      have hIf : ∀ (c : Bool),
          (if c = true then Except.ok { stack := sr, altstack := alt, outputs := o, props := p, preimage := pre }
           else Except.error EvalError.assertFailed) = Except.ok s' →
          s' = { stack := sr, altstack := alt, outputs := o, props := p, preimage := pre } := by
        intro c hc; cases c <;> simp at hc; exact hc.symm
      have hEq := hIf _ h
      subst hEq; exact ⟨hMatch.2.2, rfl⟩
    · subst hSig; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      rcases v0 with _ | _ | b | _ | _ <;> try exact False.elim hMatch.1
      rcases v1 with _ | _ | a | _ | _ <;> try exact False.elim hMatch.2.1
      refine ⟨trivial, trivial, fun s' h => ?_⟩
      have hIf : ∀ (c : Bool),
          (if c = true then Except.ok { stack := sr, altstack := alt, outputs := o, props := p, preimage := pre }
           else Except.error EvalError.assertFailed) = Except.ok s' →
          s' = { stack := sr, altstack := alt, outputs := o, props := p, preimage := pre } := by
        intro c hc; cases c <;> simp at hc; exact hc.symm
      have hEq := hIf _ h
      subst hEq; exact ⟨hMatch.2.2, rfl⟩
  · exact sound_unBytes_total "OP_SHA256" Crypto.sha256 (Or.inl rfl) rfl (fun _ _ _ _ _ _ => rfl)
  · exact sound_unBytes_total "OP_HASH160" Crypto.hash160 (Or.inl rfl) rfl (fun _ _ _ _ _ _ => rfl)
  · exact sound_unBytes_total "OP_HASH256" Crypto.hash256 (Or.inl rfl) rfl (fun _ _ _ _ _ _ => rfl)
  · exact sound_unBytes_total "OP_RIPEMD160" Crypto.ripemd160 (Or.inl rfl) rfl (fun _ _ _ _ _ _ => rfl)
  · -- OP_CHECKSIG
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with _ | _ | pk | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with _ | _ | sig | _ | _ <;> try exact False.elim hMatch.2.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩; injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch.2.2⟩, rfl⟩
  · -- OP_CHECKSIGVERIFY
    intro ts ts' s hMatch hSig
    rcases ts with _ | ⟨_ | _ | _, _ | ⟨_ | _ | _, tr⟩⟩ <;> simp only [applyOpcodeSig, Option.some.injEq, reduceCtorEq] at hSig
    subst hSig; cases s with | mk st alt o p pre =>
    rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
    rcases v0 with _ | _ | pk | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with _ | _ | sig | _ | _ <;> try exact False.elim hMatch.2.1
    refine ⟨trivial, trivial, fun s' h => ?_⟩
    change (if Crypto.checkSigTx pre sig pk then _ else _) = _ at h
    split at h
    · injection h with hEq; subst hEq; exact ⟨hMatch.2.2, rfl⟩
    · cases h

private theorem checkStackOpType_opcode_sound (code : String)
    (ts ts' : List ValType) (s : StackState)
    (hMatch : StackMatchesTypes s.stack ts)
    (hChk : checkStackOpType (.opcode code) ts = some ts') :
    precondMet (opPrecondition (.opcode code)) s ∧
    (if isOpEqual (.opcode code) then (precondMet .twoInts s ∨ precondMet .twoBytes s) else True) ∧
    (∀ s', stepNonIf (.opcode code) s = .ok s' → StackMatchesTypes s'.stack ts' ∧ s'.altstack = s.altstack) := by
  unfold checkStackOpType at hChk
  cases hFind : opcodeSigTable.find? (fun e => e.1 == code) with
  | none => simp [hFind] at hChk
  | some pair =>
      rcases pair with ⟨name, sig⟩
      simp only [hFind] at hChk
      have ⟨hSound, hEqB⟩ := find?_sound_of_all (fun e => OpcodeEntrySound e.1 e.2)
        opcodeSigTable (fun e => e.1 == code) (name, sig) opcodeSigTable_all_sound hFind
      have hEq : name = code := beq_iff_eq.mp hEqB
      subst hEq
      exact hSound ts ts' s hMatch hChk

theorem checkStackOpType_sound_full (op : StackOp) (ts ts' : List ValType) (s : StackState)
    (hMatch : StackMatchesTypes s.stack ts)
    (hChk : checkStackOpType op ts = some ts') :
    precondMet (opPrecondition op) s ∧
    (if isOpEqual op then (precondMet .twoInts s ∨ precondMet .twoBytes s) else True) ∧
    (∀ d, (op = .roll d ∨ op = .pick d) → s.stack.length ≥ d + 1) ∧
    (op = .rot → s.stack.length ≥ 3) ∧
    (∀ s', stepNonIf op s = .ok s' → StackMatchesTypes s'.stack ts' ∧ s'.altstack = s.altstack) := by
  cases op with
  | push pv =>
      cases pv <;> cases hChk
      all_goals
        refine ⟨trivial, trivial, fun _ h => (by rcases h with h | h <;> cases h),
          fun h => (by cases h), fun s' h => ?_⟩
        injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch⟩, rfl⟩
  | placeholder _ _ =>
      cases hChk
      refine ⟨trivial, trivial, fun _ h => (by rcases h with h | h <;> cases h),
        fun h => (by cases h), fun s' h => ?_⟩
      injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch⟩, rfl⟩
  | pushCodesepIndex =>
      cases hChk
      refine ⟨trivial, trivial, fun _ h => (by rcases h with h | h <;> cases h),
        fun h => (by cases h), fun s' h => ?_⟩
      injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch⟩, rfl⟩
  | rawBytes _ =>
      cases hChk
      refine ⟨trivial, trivial, fun _ h => (by rcases h with h | h <;> cases h),
        fun h => (by cases h), fun s' h => ?_⟩
      injection h with hEq; subst hEq; exact ⟨⟨trivial, hMatch⟩, rfl⟩
  | dup =>
      rcases ts with _ | ⟨t0, tr⟩ <;> simp only [checkStackOpType, Option.some.injEq, reduceCtorEq] at hChk
      subst hChk; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, sr⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      refine ⟨trivial, trivial, fun _ h => (by rcases h with h | h <;> cases h),
        fun h => (by cases h), fun s' h => ?_⟩
      injection h with hEq; subst hEq; exact ⟨⟨hMatch.1, hMatch.1, hMatch.2⟩, rfl⟩
  | drop =>
      rcases ts with _ | ⟨t0, tr⟩ <;> simp only [checkStackOpType, Option.some.injEq, reduceCtorEq] at hChk
      subst hChk; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, sr⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      refine ⟨trivial, trivial, fun _ h => (by rcases h with h | h <;> cases h),
        fun h => (by cases h), fun s' h => ?_⟩
      injection h with hEq; subst hEq; exact ⟨hMatch.2, rfl⟩
  | swap =>
      rcases ts with _ | ⟨t0, _ | ⟨t1, tr⟩⟩ <;> simp only [checkStackOpType, Option.some.injEq, reduceCtorEq] at hChk
      subst hChk; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      refine ⟨trivial, trivial, fun _ h => (by rcases h with h | h <;> cases h),
        fun h => (by cases h), fun s' h => ?_⟩
      injection h with hEq; subst hEq; exact ⟨⟨hMatch.2.1, hMatch.1, hMatch.2.2⟩, rfl⟩
  | nip =>
      rcases ts with _ | ⟨t0, _ | ⟨t1, tr⟩⟩ <;> simp only [checkStackOpType, Option.some.injEq, reduceCtorEq] at hChk
      subst hChk; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      refine ⟨trivial, trivial, fun _ h => (by rcases h with h | h <;> cases h),
        fun h => (by cases h), fun s' h => ?_⟩
      injection h with hEq; subst hEq; exact ⟨⟨hMatch.1, hMatch.2.2⟩, rfl⟩
  | over =>
      rcases ts with _ | ⟨t0, _ | ⟨t1, tr⟩⟩ <;> simp only [checkStackOpType, Option.some.injEq, reduceCtorEq] at hChk
      subst hChk; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      refine ⟨trivial, trivial, fun _ h => (by rcases h with h | h <;> cases h),
        fun h => (by cases h), fun s' h => ?_⟩
      injection h with hEq; subst hEq; exact ⟨⟨hMatch.2.1, hMatch.1, hMatch.2.1, hMatch.2.2⟩, rfl⟩
  | tuck =>
      rcases ts with _ | ⟨t0, _ | ⟨t1, tr⟩⟩ <;> simp only [checkStackOpType, Option.some.injEq, reduceCtorEq] at hChk
      subst hChk; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      refine ⟨trivial, trivial, fun _ h => (by rcases h with h | h <;> cases h),
        fun h => (by cases h), fun s' h => ?_⟩
      injection h with hEq; subst hEq; exact ⟨⟨hMatch.1, hMatch.2.1, hMatch.1, hMatch.2.2⟩, rfl⟩
  | rot =>
      rcases ts with _ | ⟨t0, _ | ⟨t1, _ | ⟨t2, tr⟩⟩⟩ <;> simp only [checkStackOpType, Option.some.injEq, reduceCtorEq] at hChk
      subst hChk; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, _ | ⟨v2, sr⟩⟩⟩ <;> try (simp [StackMatchesTypes] at hMatch)
      refine ⟨trivial, trivial, fun _ h => (by rcases h with h | h <;> cases h),
        fun _ => (by simp), fun s' h => ?_⟩
      injection h with hEq; subst hEq; exact ⟨⟨hMatch.2.2.1, hMatch.1, hMatch.2.1, hMatch.2.2.2⟩, rfl⟩
  | pick d =>
      unfold checkStackOpType at hChk
      cases hAt : ts[d]? with
      | none => simp [hAt] at hChk
      | some t =>
          simp only [hAt, Option.some.injEq] at hChk; subst hChk
          obtain ⟨v, hvAt, hvMatch⟩ := stackMatchesTypes_getElem? hMatch d t hAt
          have hLt : d < s.stack.length := by
            have := List.getElem?_eq_some_iff.mp hvAt; exact this.1
          have hBang : s.stack[d]! = v := by
            rw [List.getElem!_eq_getElem?_getD, hvAt]; rfl
          refine ⟨trivial, trivial, ?_, fun h => (by cases h), fun s' h => ?_⟩
          · intro d' hOr
            rcases hOr with hE | hE
            · cases hE
            · injection hE with hEq; subst hEq; omega
          · unfold stepNonIf applyPick at h
            have hNotGe : ¬(d ≥ s.stack.length) := by omega
            simp only [hNotGe, ↓reduceIte, Except.ok.injEq] at h
            subst h
            exact ⟨⟨by simpa [StackState.push, hBang] using hvMatch, hMatch⟩, rfl⟩
  | pickStruct d =>
      unfold checkStackOpType at hChk
      cases hAt : ts[d]? with
      | none => simp [hAt] at hChk
      | some t =>
          simp only [hAt, Option.some.injEq] at hChk; subst hChk
          obtain ⟨v, hvAt, hvMatch⟩ := stackMatchesTypes_getElem? hMatch d t hAt
          have hLt : d < s.stack.length := by
            have := List.getElem?_eq_some_iff.mp hvAt; exact this.1
          have hBang : s.stack[d]! = v := by
            rw [List.getElem!_eq_getElem?_getD, hvAt]; rfl
          refine ⟨trivial, trivial, fun _ h => (by rcases h with h | h <;> cases h),
            fun h => (by cases h), fun s' h => ?_⟩
          unfold stepNonIf applyPickStruct at h
          have hNotGe : ¬(d ≥ s.stack.length) := by omega
          simp only [hNotGe, ↓reduceIte, Except.ok.injEq] at h
          subst h
          exact ⟨⟨by simpa [StackState.push, hBang] using hvMatch, hMatch⟩, rfl⟩
  | roll d =>
      unfold checkStackOpType at hChk
      cases hAt : ts[d]? with
      | none => simp [hAt] at hChk
      | some t =>
          simp only [hAt, Option.some.injEq] at hChk; subst hChk
          obtain ⟨v, hvAt, hvMatch⟩ := stackMatchesTypes_getElem? hMatch d t hAt
          have hLt : d < s.stack.length := by
            have := List.getElem?_eq_some_iff.mp hvAt; exact this.1
          have hBang : s.stack[d]! = v := by
            rw [List.getElem!_eq_getElem?_getD, hvAt]; rfl
          refine ⟨trivial, trivial, ?_, fun h => (by cases h), fun s' h => ?_⟩
          · intro d' hOr
            rcases hOr with hE | hE
            · injection hE with hEq; subst hEq; omega
            · cases hE
          · unfold stepNonIf applyRoll at h
            have hNotGe : ¬(d ≥ s.stack.length) := by omega
            simp only [hNotGe, ↓reduceIte, Except.ok.injEq] at h
            subst h
            exact ⟨⟨by simpa [hBang] using hvMatch, stackMatchesTypes_eraseIdx d hMatch⟩, rfl⟩
  | ifOp _ _ => cases hChk
  | opcode code =>
      obtain ⟨hPre, hEq, hPost⟩ := checkStackOpType_opcode_sound code ts ts' s hMatch hChk
      exact ⟨hPre, hEq, fun _ h => (by rcases h with h | h <;> cases h), fun h => (by cases h), hPost⟩

theorem checkStackOpType_sound (op : StackOp) (ts ts' : List ValType) (s : StackState)
    (hMatch : StackMatchesTypes s.stack ts)
    (hChk : checkStackOpType op ts = some ts') :
    precondMet (opPrecondition op) s ∧
    (if isOpEqual op then (precondMet .twoInts s ∨ precondMet .twoBytes s) else True) ∧
    (∀ d, (op = .roll d ∨ op = .pick d) → s.stack.length ≥ d + 1) ∧
    (op = .rot → s.stack.length ≥ 3) ∧
    (∀ s', stepNonIf op s = .ok s' → StackMatchesTypes s'.stack ts') := by
  obtain ⟨h1, h2, h3, h4, h5⟩ := checkStackOpType_sound_full op ts ts' s hMatch hChk
  exact ⟨h1, h2, h3, h4, fun s' h => (h5 s' h).1⟩

/-! ## Altstack-Aware Single-Op & Sequence Typechecker (`checkStackOpTypeAlt` / `checkStackTypesAlt`) -/

def checkStackOpTypeAlt (op : StackOp) (st : List ValType × List ValType) :
    Option (List ValType × List ValType) :=
  match op with
  | .opcode "OP_TOALTSTACK" =>
      match st.1 with
      | t :: rest => some (rest, t :: st.2)
      | [] => none
  | .opcode "OP_FROMALTSTACK" =>
      match st.2 with
      | t :: rest => some (t :: st.1, rest)
      | [] => none
  | _ => (checkStackOpType op st.1).map (fun ts' => (ts', st.2))

def checkStackTypesAlt : List StackOp → List ValType × List ValType → Option (List ValType × List ValType)
  | [], st => some st
  | .push (.bigint d) :: .opcode "OP_ROLL" :: rest, st =>
      if 0 ≤ d then
        match st.1[d.toNat]? with
        | some t => checkStackTypesAlt rest (t :: st.1.eraseIdx d.toNat, st.2)
        | none => none
      else none
  | .push (.bigint d) :: .opcode "OP_PICK" :: rest, st =>
      if 0 ≤ d then
        match st.1[d.toNat]? with
        | some t => checkStackTypesAlt rest (t :: st.1, st.2)
        | none => none
      else none
  | op :: rest, st =>
      match checkStackOpTypeAlt op st with
      | some st' => checkStackTypesAlt rest st'
      | none => none

theorem checkStackOpTypeAlt_sound (op : StackOp) (st st' : List ValType × List ValType) (s : StackState)
    (hMatch : StackMatchesTypes s.stack st.1 ∧ StackMatchesTypes s.altstack st.2)
    (hChk : checkStackOpTypeAlt op st = some st') :
    precondMet (opPrecondition op) s ∧
    (if isOpEqual op then (precondMet .twoInts s ∨ precondMet .twoBytes s) else True) ∧
    (∀ d, (op = .roll d ∨ op = .pick d) → s.stack.length ≥ d + 1) ∧
    (op = .rot → s.stack.length ≥ 3) ∧
    (∀ s', stepNonIf op s = .ok s' → StackMatchesTypes s'.stack st'.1 ∧ StackMatchesTypes s'.altstack st'.2) := by
  by_cases hTo : op = .opcode "OP_TOALTSTACK"
  · subst hTo
    rcases st with ⟨ts, alt⟩
    cases ts with
    | nil => simp [checkStackOpTypeAlt] at hChk
    | cons t tr =>
        simp only [checkStackOpTypeAlt, Option.some.injEq] at hChk; subst hChk
        cases s with | mk stk sAlt o p pre =>
        cases stk with
        | nil => simp [StackMatchesTypes] at hMatch
        | cons v sr =>
            refine ⟨trivial, trivial, fun _ h => (by rcases h with h | h <;> cases h),
              fun h => (by cases h), fun s' h => ?_⟩
            injection h with hEq; subst hEq
            exact ⟨hMatch.1.2, hMatch.1.1, hMatch.2⟩
  · by_cases hFrom : op = .opcode "OP_FROMALTSTACK"
    · subst hFrom
      rcases st with ⟨ts, alt⟩
      cases alt with
      | nil => simp [checkStackOpTypeAlt] at hChk
      | cons t ar =>
          simp only [checkStackOpTypeAlt, Option.some.injEq] at hChk; subst hChk
          cases s with | mk stk sAlt o p pre =>
          cases sAlt with
          | nil => simp [StackMatchesTypes] at hMatch
          | cons v aRest =>
              refine ⟨trivial, trivial, fun _ h => (by rcases h with h | h <;> cases h),
                fun h => (by cases h), fun s' h => ?_⟩
              injection h with hEq; subst hEq
              exact ⟨⟨hMatch.2.1, hMatch.1⟩, hMatch.2.2⟩
    · have hOther : checkStackOpTypeAlt op st = (checkStackOpType op st.1).map (fun ts' => (ts', st.2)) := by
        cases op with
        | opcode code =>
            have h1 : code ≠ "OP_TOALTSTACK" := fun h => hTo (by subst h; rfl)
            have h2 : code ≠ "OP_FROMALTSTACK" := fun h => hFrom (by subst h; rfl)
            unfold checkStackOpTypeAlt; split <;> simp_all
        | _ => rfl
      rw [hOther] at hChk
      cases hC : checkStackOpType op st.1 with
      | none => simp [hC] at hChk
      | some ts1 =>
          simp only [hC, Option.map_some, Option.some.injEq] at hChk; subst hChk
          obtain ⟨h1, h2, h3, h4, h5⟩ := checkStackOpType_sound_full op st.1 ts1 s hMatch.1 hC
          exact ⟨h1, h2, h3, h4, fun s' h =>
            let ⟨hStk, hAltEq⟩ := h5 s' h
            ⟨hStk, hAltEq ▸ hMatch.2⟩⟩

theorem stepNonIf_push_roll_matches (d : Int) (h0 : 0 ≤ d)
    (st : List ValType × List ValType) (t : ValType) (s : StackState)
    (hMatch : StackMatchesTypes s.stack st.1 ∧ StackMatchesTypes s.altstack st.2)
    (hGet : st.1[d.toNat]? = some t) :
    ∀ s1, stepNonIf (.push (.bigint d)) s = .ok s1 →
      ∀ s2, stepNonIf (.opcode "OP_ROLL") s1 = .ok s2 →
        StackMatchesTypes s2.stack (t :: st.1.eraseIdx d.toNat) ∧ StackMatchesTypes s2.altstack st.2 := by
  intro s1 hS1 s2 hS2
  simp only [stepNonIf, Except.ok.injEq] at hS1; subst hS1
  have hNotLt : ¬(d < 0) := by omega
  have hRollEq : stepNonIf (.opcode "OP_ROLL") (s.push (.vBigint d)) = applyRoll s d.toNat := by
    cases s; simp [stepNonIf, runOpcode, StackState.push, StackState.pop?, asNonNegativeNat?, asInt?, hNotLt]
  rw [hRollEq] at hS2
  have hChkRoll : checkStackOpType (.roll d.toNat) st.1 = some (t :: st.1.eraseIdx d.toNat) := by
    simp [checkStackOpType, hGet]
  have hStepRoll : stepNonIf (.roll d.toNat) s = .ok s2 := hS2
  have ⟨hStk, hAltEq⟩ := (checkStackOpType_sound_full (.roll d.toNat) st.1 _ s hMatch.1 hChkRoll).2.2.2.2 s2 hStepRoll
  exact ⟨hStk, hAltEq ▸ hMatch.2⟩

theorem stepNonIf_push_pick_matches (d : Int) (h0 : 0 ≤ d)
    (st : List ValType × List ValType) (t : ValType) (s : StackState)
    (hMatch : StackMatchesTypes s.stack st.1 ∧ StackMatchesTypes s.altstack st.2)
    (hGet : st.1[d.toNat]? = some t) :
    ∀ s1, stepNonIf (.push (.bigint d)) s = .ok s1 →
      ∀ s2, stepNonIf (.opcode "OP_PICK") s1 = .ok s2 →
        StackMatchesTypes s2.stack (t :: st.1) ∧ StackMatchesTypes s2.altstack st.2 := by
  intro s1 hS1 s2 hS2
  simp only [stepNonIf, Except.ok.injEq] at hS1; subst hS1
  have hNotLt : ¬(d < 0) := by omega
  have hPickEq : stepNonIf (.opcode "OP_PICK") (s.push (.vBigint d)) = applyPick s d.toNat := by
    cases s; simp [stepNonIf, runOpcode, StackState.push, StackState.pop?, asNonNegativeNat?, asInt?, hNotLt]
  rw [hPickEq] at hS2
  have hChkPick : checkStackOpType (.pick d.toNat) st.1 = some (t :: st.1) := by
    simp [checkStackOpType, hGet]
  have hStepPick : stepNonIf (.pick d.toNat) s = .ok s2 := hS2
  have ⟨hStk, hAltEq⟩ := (checkStackOpType_sound_full (.pick d.toNat) st.1 _ s hMatch.1 hChkPick).2.2.2.2 s2 hStepPick
  exact ⟨hStk, hAltEq ▸ hMatch.2⟩

theorem checkStackTypesAlt_sound :
    ∀ (ops : List StackOp) (st st' : List ValType × List ValType) (s : StackState),
      (StackMatchesTypes s.stack st.1 ∧ StackMatchesTypes s.altstack st.2) →
      checkStackTypesAlt ops st = some st' →
      wellTypedRun ops s ∧ equalVerifyFuse_eitherStrict ops s ∧ rollPickDepthOK ops s := by
  intro ops
  have hInd : ∀ n, ∀ ops, ops.length ≤ n → ∀ st st' s,
      (StackMatchesTypes s.stack st.1 ∧ StackMatchesTypes s.altstack st.2) →
      checkStackTypesAlt ops st = some st' →
      wellTypedRun ops s ∧ equalVerifyFuse_eitherStrict ops s ∧ rollPickDepthOK ops s := by
    intro n
    induction n with
    | zero =>
        intro ops hLen st st' s _ _
        cases ops with
        | nil => exact ⟨wellTypedRun_nil s, equalVerifyFuse_eitherStrict_nil s, rollPickDepthOK_nil s⟩
        | cons _ _ => simp at hLen
    | succ k ih =>
        intro ops hLen st st' s hMatch hChk
        cases ops with
        | nil => exact ⟨wellTypedRun_nil s, equalVerifyFuse_eitherStrict_nil s, rollPickDepthOK_nil s⟩
        | cons op rest =>
            by_cases hRoll : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_ROLL" :: rest2
            · rcases hRoll with ⟨d, rest2, rfl, rfl⟩
              rw [checkStackTypesAlt.eq_2] at hChk
              by_cases h0 : 0 ≤ d
              · rw [if_pos h0] at hChk
                cases hGet : st.1[d.toNat]? with
                | none => rw [hGet] at hChk; cases hChk
                | some t =>
                    rw [hGet] at hChk
                    have hLen2 : rest2.length ≤ k := by simp at hLen; omega
                    have hTail : ∀ s1, stepNonIf (.push (.bigint d)) s = .ok s1 →
                        ∀ s2, stepNonIf (.opcode "OP_ROLL") s1 = .ok s2 →
                          wellTypedRun rest2 s2 ∧ equalVerifyFuse_eitherStrict rest2 s2 ∧ rollPickDepthOK rest2 s2 :=
                      fun s1 hS1 s2 hS2 =>
                        ih rest2 hLen2 (t :: st.1.eraseIdx d.toNat, st.2) st' s2
                          (stepNonIf_push_roll_matches d h0 st t s hMatch hGet s1 hS1 s2 hS2) hChk
                    exact ⟨⟨trivial, fun s1 hS1 => ⟨trivial, fun s2 hS2 => (hTail s1 hS1 s2 hS2).1⟩⟩,
                           ⟨trivial, fun s1 hS1 => ⟨trivial, fun s2 hS2 => (hTail s1 hS1 s2 hS2).2.1⟩⟩,
                           ⟨fun _ h => (by rcases h with h | h <;> cases h), fun h => (by cases h),
                            fun s1 hS1 => ⟨fun _ h => (by rcases h with h | h <;> cases h), fun h => (by cases h),
                            fun s2 hS2 => (hTail s1 hS1 s2 hS2).2.2⟩⟩⟩
              · rw [if_neg h0] at hChk; cases hChk
            · by_cases hPick : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_PICK" :: rest2
              · rcases hPick with ⟨d, rest2, rfl, rfl⟩
                rw [checkStackTypesAlt.eq_3] at hChk
                by_cases h0 : 0 ≤ d
                · rw [if_pos h0] at hChk
                  cases hGet : st.1[d.toNat]? with
                  | none => rw [hGet] at hChk; cases hChk
                  | some t =>
                      rw [hGet] at hChk
                      have hLen2 : rest2.length ≤ k := by simp at hLen; omega
                      have hTail : ∀ s1, stepNonIf (.push (.bigint d)) s = .ok s1 →
                          ∀ s2, stepNonIf (.opcode "OP_PICK") s1 = .ok s2 →
                            wellTypedRun rest2 s2 ∧ equalVerifyFuse_eitherStrict rest2 s2 ∧ rollPickDepthOK rest2 s2 :=
                        fun s1 hS1 s2 hS2 =>
                          ih rest2 hLen2 (t :: st.1, st.2) st' s2
                            (stepNonIf_push_pick_matches d h0 st t s hMatch hGet s1 hS1 s2 hS2) hChk
                      exact ⟨⟨trivial, fun s1 hS1 => ⟨trivial, fun s2 hS2 => (hTail s1 hS1 s2 hS2).1⟩⟩,
                             ⟨trivial, fun s1 hS1 => ⟨trivial, fun s2 hS2 => (hTail s1 hS1 s2 hS2).2.1⟩⟩,
                             ⟨fun _ h => (by rcases h with h | h <;> cases h), fun h => (by cases h),
                              fun s1 hS1 => ⟨fun _ h => (by rcases h with h | h <;> cases h), fun h => (by cases h),
                              fun s2 hS2 => (hTail s1 hS1 s2 hS2).2.2⟩⟩⟩
                · rw [if_neg h0] at hChk; cases hChk
              · rw [checkStackTypesAlt.eq_4 st op rest
                      (fun d r h1 h2 => hRoll ⟨d, r, h1, h2⟩)
                      (fun d r h1 h2 => hPick ⟨d, r, h1, h2⟩)] at hChk
                cases h1 : checkStackOpTypeAlt op st with
                | none => rw [h1] at hChk; cases hChk
                | some st1 =>
                    rw [h1] at hChk
                    have hLen1 : rest.length ≤ k := by simp at hLen; omega
                    obtain ⟨hPre, hEq, hRP, hRot, hStep⟩ := checkStackOpTypeAlt_sound op st st1 s hMatch h1
                    have hTail : ∀ s', stepNonIf op s = .ok s' →
                        wellTypedRun rest s' ∧ equalVerifyFuse_eitherStrict rest s' ∧ rollPickDepthOK rest s' :=
                      fun s' hOk => ih rest hLen1 st1 st' s' (hStep s' hOk) hChk
                    exact ⟨⟨hPre, fun s' h => (hTail s' h).1⟩,
                           ⟨hEq, fun s' h => (hTail s' h).2.1⟩,
                           ⟨hRP, hRot, fun s' h => (hTail s' h).2.2⟩⟩
  exact hInd ops.length ops (Nat.le_refl _)

/-! ## Sequence-Level Soundness (`checkStackTypes_sound`) -/

/-- **Universal peephole precondition discharge:**
If `checkStackTypes ops ts = some ts'`, then for EVERY concrete `StackState` `s`
matching `ts`, ALL THREE peephole execution invariants (`wellTypedRun`,
`equalVerifyFuse_eitherStrict`, and `rollPickDepthOK`) hold simultaneously. -/
theorem checkStackTypes_sound :
    ∀ (ops : List StackOp) (ts ts' : List ValType) (s : StackState),
      StackMatchesTypes s.stack ts →
      checkStackTypes ops ts = some ts' →
      wellTypedRun ops s ∧ equalVerifyFuse_eitherStrict ops s ∧ rollPickDepthOK ops s
  | [], ts, ts', s, _, _ =>
      ⟨wellTypedRun_nil s, equalVerifyFuse_eitherStrict_nil s, rollPickDepthOK_nil s⟩
  | op :: rest, ts, ts', s, hMatch, hChk => by
      unfold checkStackTypes at hChk
      cases h1 : checkStackOpType op ts with
      | none => simp [h1] at hChk
      | some ts1 =>
          simp only [h1] at hChk
          obtain ⟨hPre, hEq, hRP, hRot, hStep⟩ := checkStackOpType_sound op ts ts1 s hMatch h1
          have hTail : ∀ s', stepNonIf op s = .ok s' →
              wellTypedRun rest s' ∧ equalVerifyFuse_eitherStrict rest s' ∧ rollPickDepthOK rest s' :=
            fun s' hOk => checkStackTypes_sound rest ts1 ts' s' (hStep s' hOk) hChk
          exact ⟨⟨hPre, fun s' h => (hTail s' h).1⟩,
                 ⟨hEq, fun s' h => (hTail s' h).2.1⟩,
                 ⟨hRP, hRot, fun s' h => (hTail s' h).2.2⟩⟩

/-! ## Multi-Stage Peephole Gate (`peepholeTypesOK`) -/

/-- Decidable static gate certifying that `ops` and all intermediate peephole
stages are `noIfOp` and abstractly well-typed starting from `ts`. -/
def peepholeTypesOK (ops : List StackOp) (ts : List ValType) : Bool :=
  let stage16 := applyZeroNumEqual (passAllInner15 ops)
  let stage18 := applyCheckSigVerifyFuse (applyNumEqualVerifyFuse stage16)
  let stagePost := peepholePostFold (peepholePassAll ops)
  let stageChain := peepholeChainFold stagePost
  noIfOpBool ops &&
  (checkStackTypes ops ts).isSome &&
  (checkStackTypes stage16 ts).isSome &&
  (checkStackTypes stage18 ts).isSome &&
  (checkStackTypes stagePost ts).isSome &&
  (checkStackTypes stageChain ts).isSome

/-- **Universal peephole soundness theorem (`peepholeMethodOps_runOps_eq_of_typesOK`).**

Whenever `peepholeTypesOK ops ts = true`, the full 4-phase peephole pipeline
(`peepholeRollPickFold ∘ peepholeChainFold ∘ peepholePostFold ∘ peepholePassAll`)
preserves `runOps` identically on EVERY symbolic `StackState` `s` matching `ts`. -/
theorem peepholeMethodOps_runOps_eq_of_typesOK
    (ops : List StackOp) (ts : List ValType) (s : StackState)
    (hMatch : StackMatchesTypes s.stack ts)
    (hOK : peepholeTypesOK ops ts = true) :
    runOps
      (peepholeRollPickFold
        (peepholeChainFold
          (peepholePostFold (peepholePassAll ops))))
      s = runOps ops s := by
  unfold peepholeTypesOK at hOK
  simp only [Bool.and_eq_true, Option.isSome_iff_exists] at hOK
  obtain ⟨⟨⟨⟨⟨hNoIfB, ⟨t1, hC1⟩⟩, ⟨t2, hC2⟩⟩, ⟨t3, hC3⟩⟩, ⟨t4, hC4⟩⟩, ⟨t5, hC5⟩⟩ := hOK
  have hNoIf : noIfOp ops := (noIfOpBool_iff ops).mp hNoIfB
  have h1 := checkStackTypes_sound ops ts t1 s hMatch hC1
  have h2 := checkStackTypes_sound _ ts t2 s hMatch hC2
  have h3 := checkStackTypes_sound _ ts t3 s hMatch hC3
  have h4 := checkStackTypes_sound _ ts t4 s hMatch hC4
  have h5 := checkStackTypes_sound _ ts t5 s hMatch hC5
  have hFlatFirstPass :=
    peepholePassAllFlat_sound ops hNoIf s h1.1 h2.1 h3.1 h3.2.1
  have hPassAllEq :=
    peepholePassAll_runOps_eq_of_flat_sound ops s hNoIf hFlatFirstPass
  have hPassAllNoIf := peepholePassAll_preserves_noIfOp ops hNoIf
  have hPostNoIf := peepholePostFold_preserves_noIfOp _ hPassAllNoIf
  have hChainNoIf := peepholeChainFold_preserves_noIfOp _ hPostNoIf
  calc
    runOps (peepholeRollPickFold (peepholeChainFold (peepholePostFold (peepholePassAll ops)))) s
        = runOps (peepholeChainFold (peepholePostFold (peepholePassAll ops))) s :=
          peepholeRollPickFold_runOps_eq _ s hChainNoIf h5.2.2
    _ = runOps (peepholePostFold (peepholePassAll ops)) s :=
          peepholeChainFold_runOps_eq _ s hPostNoIf h4.1
    _ = runOps (peepholePassAll ops) s :=
          peepholePostFold_runOps_eq _ s hPassAllNoIf
    _ = runOps ops s := hPassAllEq

end CompSim
end RunarVerification.Stack
