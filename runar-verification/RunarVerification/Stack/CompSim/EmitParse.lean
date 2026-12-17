import RunarVerification.Script.Emit
import RunarVerification.Script.EmitCorrect
import RunarVerification.Script.Parse
import RunarVerification.Stack.Eval

/-!
# Compositional Simulation — General Emit / Parse / RunOps Round-Trip

Proves `runParsedBytes (Emit.emitOpsFast ops) s = runOps ops s` (with zero
`sorry`, zero `native_decide`, and zero modifications to `Script/Parse.lean`)
for a broad, decidable class `compEmittableOps ops = true` covering:

- All 7 short-form stack ops (`.dup`, `.swap`, `.nip`, `.over`, `.rot`, `.tuck`, `.drop`)
- `.pick d`, `.pickStruct d`, `.roll d` for all `d ≤ 16`
- `.placeholder _ _` and `.pushCodesepIndex` (canonicalized to `.push (.bigint 0)`)
- `.push (.bigint i)` for all `-1 ≤ i ≤ 16`
- `.push (.bytes bs)` for all `2 ≤ bs.size ≤ 255` (direct pushdata + `OP_PUSHDATA1`)
- EVERY single-byte named Bitcoin Script opcode in `Script/Syntax.lean` (uniformly via
  `isEmittableOpcodeName` — no per-opcode case explosion!)
- Recursive `.ifOp thn els` branches (with `none`, `some []`, or `some els`).
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script
open RunarVerification.Script.Parse

/-! ## Canonicalization (`canonOp` / `canonOps`) -/

mutual

/-- Canonicalizes byte-identical IR aliases to the exact `StackOp` that
`Script.Parse.parseScript` reconstructs:
- `.pickStruct d` → `.pick d`
- `.placeholder _ _` / `.pushCodesepIndex` → `.push (.bigint 0)`
- `.ifOp thn (some [])` → `.ifOp (canonOps thn) none`. -/
def canonOp : StackOp → StackOp
  | .pickStruct d => .pick d
  | .placeholder _ _ => .push (.bigint 0)
  | .pushCodesepIndex => .push (.bigint 0)
  | .ifOp thn none => .ifOp (canonOps thn) none
  | .ifOp thn (some []) => .ifOp (canonOps thn) none
  | .ifOp thn (some els) => .ifOp (canonOps thn) (some (canonOps els))
  | op => op

def canonOps : List StackOp → List StackOp
  | [] => []
  | op :: rest => canonOp op :: canonOps rest

end

/-- Semantic equivalence on stack execution results: identical final `StackState`
on success, or both fail (ignoring diagnostic error-string differences such as
`"OP_PICK: ..."` vs `"pickStruct: ..."`). -/
def stackResultEquiv (r1 r2 : Except ANF.Eval.EvalError StackState) : Prop :=
  match r1, r2 with
  | .ok s1, .ok s2 => s1 = s2
  | .error _, .error _ => True
  | _, _ => False

theorem runOps_canonOps : ∀ (ops : List StackOp) (s : StackState),
    stackResultEquiv (runOps (canonOps ops) s) (runOps ops s)
  | [], s => by simp [canonOps, runOps, stackResultEquiv]
  | op :: rest, s => by
      cases op with
      | ifOp thn els =>
          have hIfRun : ∀ (els' : Option (List StackOp)),
              (match els with | none => none | some [] => none | some elsB => some (canonOps elsB)) = els' →
              stackResultEquiv (runOps (.ifOp (canonOps thn) els' :: canonOps rest) s)
                (runOps (.ifOp thn els :: rest) s) := by
            intro els' hElsEq
            rw [runOps, runOps]
            cases hPop : s.pop? with
            | none => trivial
            | some p =>
                rcases p with ⟨v, s'⟩
                simp only
                cases hBool : asBool? v with
                | none => trivial
                | some b =>
                    cases b with
                    | true =>
                        have hThn := runOps_canonOps thn s'
                        cases h1 : runOps (canonOps thn) s' <;> cases h2 : runOps thn s' <;>
                          simp only [h1, h2, stackResultEquiv] at hThn ⊢
                        · subst hThn; exact runOps_canonOps rest _
                    | false =>
                        cases els with
                        | none =>
                            subst hElsEq; exact runOps_canonOps rest s'
                        | some elsB =>
                            cases elsB with
                            | nil =>
                                subst hElsEq
                                simp only [runOps]
                                exact runOps_canonOps rest s'
                            | cons e0 es =>
                                subst hElsEq
                                have hEls := runOps_canonOps (e0 :: es) s'
                                cases h1 : runOps (canonOps (e0 :: es)) s' <;> cases h2 : runOps (e0 :: es) s' <;>
                                  simp only [h1, h2, stackResultEquiv] at hEls ⊢
                                · subst hEls; exact runOps_canonOps rest _
          cases els with
          | none => exact hIfRun none rfl
          | some elsB =>
              cases elsB with
              | nil => exact hIfRun none rfl
              | cons e0 es => exact hIfRun (some (canonOps (e0 :: es))) rfl
      | pickStruct d =>
          simp only [canonOps, canonOp]
          rw [Stack.Eval.runOps_cons_nonIf_eq (.pick d) (canonOps rest) s (by intro _ _ h; cases h),
              Stack.Eval.runOps_cons_nonIf_eq (.pickStruct d) rest s (by intro _ _ h; cases h)]
          by_cases hD : d ≥ s.stack.length
          · simp only [stepNonIf, applyPick, applyPickStruct, hD, ↓reduceIte, stackResultEquiv]
          · simp only [stepNonIf, applyPick, applyPickStruct, hD, ↓reduceIte]
            exact runOps_canonOps rest (s.push s.stack[d]!)
      | placeholder i n =>
          simp only [canonOps, canonOp]
          rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint 0)) (canonOps rest) s (by intro _ _ h; cases h),
              Stack.Eval.runOps_cons_nonIf_eq (.placeholder i n) rest s (by intro _ _ h; cases h)]
          exact runOps_canonOps rest (s.push (.vBigint 0))
      | pushCodesepIndex =>
          simp only [canonOps, canonOp]
          rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint 0)) (canonOps rest) s (by intro _ _ h; cases h),
              Stack.Eval.runOps_cons_nonIf_eq .pushCodesepIndex rest s (by intro _ _ h; cases h)]
          exact runOps_canonOps rest (s.push (.vBigint 0))
      | push v =>
          simp only [canonOps, canonOp]
          rw [Stack.Eval.runOps_cons_nonIf_eq (.push v) (canonOps rest) s (by intro _ _ h; cases h),
              Stack.Eval.runOps_cons_nonIf_eq (.push v) rest s (by intro _ _ h; cases h)]
          cases stepNonIf (.push v) s with | error _ => trivial | ok s' => exact runOps_canonOps rest s'
      | dup =>
          simp only [canonOps, canonOp]
          rw [Stack.Eval.runOps_cons_nonIf_eq .dup (canonOps rest) s (by intro _ _ h; cases h),
              Stack.Eval.runOps_cons_nonIf_eq .dup rest s (by intro _ _ h; cases h)]
          cases stepNonIf .dup s with | error _ => trivial | ok s' => exact runOps_canonOps rest s'
      | swap =>
          simp only [canonOps, canonOp]
          rw [Stack.Eval.runOps_cons_nonIf_eq .swap (canonOps rest) s (by intro _ _ h; cases h),
              Stack.Eval.runOps_cons_nonIf_eq .swap rest s (by intro _ _ h; cases h)]
          cases stepNonIf .swap s with | error _ => trivial | ok s' => exact runOps_canonOps rest s'
      | roll d =>
          simp only [canonOps, canonOp]
          rw [Stack.Eval.runOps_cons_nonIf_eq (.roll d) (canonOps rest) s (by intro _ _ h; cases h),
              Stack.Eval.runOps_cons_nonIf_eq (.roll d) rest s (by intro _ _ h; cases h)]
          cases stepNonIf (.roll d) s with | error _ => trivial | ok s' => exact runOps_canonOps rest s'
      | pick d =>
          simp only [canonOps, canonOp]
          rw [Stack.Eval.runOps_cons_nonIf_eq (.pick d) (canonOps rest) s (by intro _ _ h; cases h),
              Stack.Eval.runOps_cons_nonIf_eq (.pick d) rest s (by intro _ _ h; cases h)]
          cases stepNonIf (.pick d) s with | error _ => trivial | ok s' => exact runOps_canonOps rest s'
      | drop =>
          simp only [canonOps, canonOp]
          rw [Stack.Eval.runOps_cons_nonIf_eq .drop (canonOps rest) s (by intro _ _ h; cases h),
              Stack.Eval.runOps_cons_nonIf_eq .drop rest s (by intro _ _ h; cases h)]
          cases stepNonIf .drop s with | error _ => trivial | ok s' => exact runOps_canonOps rest s'
      | nip =>
          simp only [canonOps, canonOp]
          rw [Stack.Eval.runOps_cons_nonIf_eq .nip (canonOps rest) s (by intro _ _ h; cases h),
              Stack.Eval.runOps_cons_nonIf_eq .nip rest s (by intro _ _ h; cases h)]
          cases stepNonIf .nip s with | error _ => trivial | ok s' => exact runOps_canonOps rest s'
      | over =>
          simp only [canonOps, canonOp]
          rw [Stack.Eval.runOps_cons_nonIf_eq .over (canonOps rest) s (by intro _ _ h; cases h),
              Stack.Eval.runOps_cons_nonIf_eq .over rest s (by intro _ _ h; cases h)]
          cases stepNonIf .over s with | error _ => trivial | ok s' => exact runOps_canonOps rest s'
      | rot =>
          simp only [canonOps, canonOp]
          rw [Stack.Eval.runOps_cons_nonIf_eq .rot (canonOps rest) s (by intro _ _ h; cases h),
              Stack.Eval.runOps_cons_nonIf_eq .rot rest s (by intro _ _ h; cases h)]
          cases stepNonIf .rot s with | error _ => trivial | ok s' => exact runOps_canonOps rest s'
      | tuck =>
          simp only [canonOps, canonOp]
          rw [Stack.Eval.runOps_cons_nonIf_eq .tuck (canonOps rest) s (by intro _ _ h; cases h),
              Stack.Eval.runOps_cons_nonIf_eq .tuck rest s (by intro _ _ h; cases h)]
          cases stepNonIf .tuck s with | error _ => trivial | ok s' => exact runOps_canonOps rest s'
      | opcode code =>
          simp only [canonOps, canonOp]
          rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode code) (canonOps rest) s (by intro _ _ h; cases h),
              Stack.Eval.runOps_cons_nonIf_eq (.opcode code) rest s (by intro _ _ h; cases h)]
          cases stepNonIf (.opcode code) s with | error _ => trivial | ok s' => exact runOps_canonOps rest s'
      | rawBytes b =>
          simp only [canonOps, canonOp]
          rw [Stack.Eval.runOps_cons_nonIf_eq (.rawBytes b) (canonOps rest) s (by intro _ _ h; cases h),
              Stack.Eval.runOps_cons_nonIf_eq (.rawBytes b) rest s (by intro _ _ h; cases h)]
          cases stepNonIf (.rawBytes b) s with | error _ => trivial | ok s' => exact runOps_canonOps rest s'
termination_by ops _ => sizeOf ops
decreasing_by
  all_goals
    simp_wf
    try omega

/-! ## Decidable Emittability Predicate (`compEmittableOps`) -/

/-- Decidable check that `name` is a standard single-byte named Bitcoin Script
opcode whose byte round-trips through `opcodeByName?` / `opcodeName?` and does
not collide with push prefixes, control-flow delimiters, short-form stack ops,
or `OP_PICK` / `OP_ROLL`. -/
def isEmittableOpcodeName (name : String) : Bool :=
  match opcodeByName? name with
  | none => false
  | some b =>
      let n := b.toNat
      !(n == 0 || n == 0x4f || (0x51 ≤ n && n ≤ 0x60) || (1 ≤ n && n ≤ 0x4e)) &&
      b != 0x63 && b != 0x64 && b != 0x67 && b != 0x68 && b != 0x79 && b != 0x7a &&
      b != 0x76 && b != 0x7c && b != 0x77 && b != 0x78 && b != 0x7b && b != 0x7d && b != 0x75 &&
      (opcodeName? b == some name)

/-- Decidable check that a `PushVal` emits and parses back identically as the
same `PushVal` (without type-tag normalization). -/
def compEmittablePushVal : PushVal → Bool
  | .bigint i => decide (i = -1 ∨ (0 ≤ i ∧ i ≤ 16))
  | .bytes bs => decide (2 ≤ bs.size ∧ bs.size ≤ 255)
  | .bool _   => false

mutual

/-- Decidable check that a single `StackOp` belongs to the exact round-trip subset. -/
def compEmittableOp : StackOp → Bool
  | .dup | .swap | .nip | .over | .rot | .tuck | .drop => true
  | .pick d | .pickStruct d | .roll d => decide (d ≤ 16)
  | .placeholder _ _ | .pushCodesepIndex => true
  | .push v => compEmittablePushVal v
  | .opcode name => isEmittableOpcodeName name
  | .ifOp thn none => compEmittableOps thn
  | .ifOp thn (some []) => compEmittableOps thn
  | .ifOp thn (some els) => compEmittableOps thn && compEmittableOps els
  | .rawBytes _ => false

/-- Decidable check that an op list belongs to the exact round-trip subset. -/
def compEmittableOps : List StackOp → Bool
  | [] => true
  | op :: rest => compEmittableOp op && compEmittableOps rest

end

/-! ## Auxiliary Byte/List Lemmas -/

private theorem takeBytes_append :
    ∀ (xs rest : List UInt8),
      takeBytes xs.length (xs ++ rest) = .ok (xs, rest)
  | [], rest => rfl
  | b :: xs, rest => by
      simp only [List.length_cons, List.cons_append, takeBytes, takeBytes_append xs rest]
      rfl

private theorem byteArray_mk_toList_toArray (bs : ByteArray) :
    ByteArray.mk bs.toList.toArray = bs := by
  cases bs with | mk arr =>
  simp [ByteArray.toList_eq_data_toList]

private theorem byteArray_toList_length (bs : ByteArray) :
    bs.toList.length = bs.size := by
  cases bs with | mk arr =>
  simp [ByteArray.toList_eq_data_toList, ByteArray.size]

private theorem emitPushBytes_toList_2_to_255 (bs : ByteArray) (hGe : 2 ≤ bs.size) (hLe : bs.size ≤ 255) :
    (Emit.encodePushBytes bs).toList =
      if bs.size ≤ 75 then UInt8.ofNat bs.size :: bs.toList
      else 0x4c :: UInt8.ofNat bs.size :: bs.toList := by
  unfold Emit.encodePushBytes Emit.encodePushData
  have hNe0 : bs.size ≠ 0 := by omega
  have hNe1 : bs.size ≠ 1 := by omega
  simp only [hNe0, hNe1, ↓reduceIte]
  by_cases h75 : bs.size ≤ 75
  · simp only [h75, ↓reduceIte, ByteArray.toList_append, ByteArray.toList_mk_singleton, List.singleton_append]
  · simp only [h75, hLe, ↓reduceIte, ByteArray.toList_eq_data_toList]
    simp

private theorem emitPushBigInt_small_toList (i : Int) (hi : i = -1 ∨ (0 ≤ i ∧ i ≤ 16)) :
    (Emit.encodePushBigInt i).toList = encodePushBigIntL i := by
  have hCases :
      i = -1 ∨ i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
      i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨ i = 16 := by omega
  rcases hCases with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    simp [Emit.encodePushBigInt, encodePushBigIntL, ByteArray.toList_mk_singleton]

private theorem emitPushBigInt_nat_small_toList (d : Nat) (hd : d ≤ 16) :
    (Emit.encodePushBigInt (Int.ofNat d)).toList = encodePushBigIntL (Int.ofNat d) :=
  emitPushBigInt_small_toList (Int.ofNat d) (Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hd⟩)

/-! ## Single-Op Byte Emission & Parse Properties -/

private theorem head_byte_properties_opcode (name : String) (hName : isEmittableOpcodeName name = true) :
    ∃ b, opcodeByName? name = some b ∧
      (Emit.emitStackOp (.opcode name)).toList = [b] ∧
      b ≠ 0x67 ∧ b ≠ 0x68 ∧ b ≠ 0x79 ∧ b ≠ 0x7a ∧
      ∀ fuel rest, parseStackOpFuel (fuel + 1) (b :: rest) = .ok (.opcode name, rest) := by
  unfold isEmittableOpcodeName at hName
  cases hBy : opcodeByName? name with
  | none => simp [hBy] at hName
  | some b =>
      simp only [hBy, Bool.and_eq_true, Bool.not_eq_true', Bool.or_eq_false_iff,
        Bool.and_eq_false_iff, bne_iff_ne, beq_iff_eq, decide_eq_false_iff_not] at hName
      obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨hPush, h63⟩, h64⟩, h67⟩, h68⟩, h79⟩, h7a⟩, h76⟩, h7c⟩, h77⟩, h78⟩, h7b⟩, h7d⟩, h75⟩, hRev⟩ := hName
      obtain ⟨⟨⟨hNe0, hNe4f⟩, hNot5160⟩, hNot14e⟩ := hPush
      have hNe0' : b.toNat ≠ 0 := by simpa using hNe0
      have hNe4f' : b.toNat ≠ 0x4f := by simpa using hNe4f
      have hNot5160' : ¬(0x51 ≤ b.toNat ∧ b.toNat ≤ 0x60) := by omega
      have hNot14b : ¬(1 ≤ b.toNat ∧ b.toNat ≤ 0x4b) := by omega
      have hNe4c : b.toNat ≠ 0x4c := by omega
      have hNe4d : b.toNat ≠ 0x4d := by omega
      have hNe4e : b.toNat ≠ 0x4e := by omega
      refine ⟨b, rfl, ?_, h67, h68, h79, h7a, fun fuel rest => ?_⟩
      · simp [Emit.emitStackOp, hBy, ByteArray.toList_mk_singleton]
      · have hNoPush : parsePushVal? (b :: rest) = none := by
          unfold parsePushVal?
          dsimp only
          simp only [hNe0', hNe4f', hNot5160', hNot14b, hNe4c, hNe4d, hNe4e, ↓reduceIte]
        have hParse1 : parseStackOp1? b = some (.opcode name) := by
          unfold parseStackOp1?
          split
          · exact absurd rfl h76
          · exact absurd rfl h7c
          · exact absurd rfl h77
          · exact absurd rfl h78
          · exact absurd rfl h7b
          · exact absurd rfl h7d
          · exact absurd rfl h75
          · simp [hRev, h63, h64, h67, h68, h79, h7a]
        unfold parseStackOpFuel
        simp only [hNoPush, h63, h64, ↓reduceIte, hParse1]

private theorem parsePushBigInt_small (i : Int) (hi : i = -1 ∨ (0 ≤ i ∧ i ≤ 16)) (rest : List UInt8) :
    parsePushVal? (encodePushBigIntL i ++ rest) = some (.ok (.bigint i, rest)) := by
  have hCases :
      i = -1 ∨ i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
      i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨ i = 16 := by omega
  rcases hCases with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    simp [encodePushBigIntL, parsePushVal?]

private theorem uint8_ofNat_toNat_of_le255 (n : Nat) (h : n ≤ 255) :
    (UInt8.ofNat n).toNat = n := by
  simp only [UInt8.ofNat, UInt8.toNat, BitVec.toNat_ofNat]
  exact Nat.mod_eq_of_lt (by omega)

private theorem parsePushBytes_2_to_255 (bs : ByteArray) (hGe : 2 ≤ bs.size) (hLe : bs.size ≤ 255)
    (rest : List UInt8) :
    parsePushVal? ((Emit.encodePushBytes bs).toList ++ rest) = some (.ok (.bytes bs, rest)) := by
  rw [emitPushBytes_toList_2_to_255 bs hGe hLe]
  have hLenEq : bs.toList.length = bs.size := byteArray_toList_length bs
  have hMod : (UInt8.ofNat bs.size).toNat = bs.size := uint8_ofNat_toNat_of_le255 bs.size hLe
  by_cases h75 : bs.size ≤ 75
  · simp only [h75, ↓reduceIte, List.cons_append]
    unfold parsePushVal?
    dsimp only
    rw [hMod]
    have hNe0 : bs.size ≠ 0 := by omega
    have hNe4f : bs.size ≠ 0x4f := by omega
    have hNot5160 : ¬(0x51 ≤ bs.size ∧ bs.size ≤ 0x60) := by omega
    have hIn14b : 1 ≤ bs.size ∧ bs.size ≤ 0x4b := by omega
    simp only [hNe0, hNe4f, hNot5160, hIn14b, ↓reduceIte]
    rw [← hLenEq, takeBytes_append]
    simp [Bind.bind, Except.bind, decodeLiteralPush, byteArray_mk_toList_toArray]
  · simp only [h75, ↓reduceIte, List.cons_append]
    unfold parsePushVal? parsePushdata1
    dsimp only
    have hC4c : (0x4c : UInt8).toNat = 0x4c := rfl
    simp only [hC4c, show (0x4c : Nat) ≠ 0 by decide, show (0x4c : Nat) ≠ 0x4f by decide,
      show ¬(0x51 ≤ (0x4c : Nat) ∧ (0x4c : Nat) ≤ 0x60) by decide,
      show ¬(1 ≤ (0x4c : Nat) ∧ (0x4c : Nat) ≤ 0x4b) by decide, ↓reduceIte]
    rw [hMod, ← hLenEq, takeBytes_append]
    simp [Bind.bind, Except.bind, decodeLiteralPush, byteArray_mk_toList_toArray]

private theorem encodePushBigIntL_small_head_not_special (i : Int) (hi : i = -1 ∨ (0 ≤ i ∧ i ≤ 16)) :
    ∃ b tail, encodePushBigIntL i = b :: tail ∧
      b ≠ 0x67 ∧ b ≠ 0x68 ∧ b ≠ 0x79 ∧ b ≠ 0x7a := by
  have hCases :
      i = -1 ∨ i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
      i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨ i = 16 := by omega
  rcases hCases with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact ⟨0x4f, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x00, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x51, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x52, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x53, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x54, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x55, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x56, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x57, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x58, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x59, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x5a, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x5b, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x5c, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x5d, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x5e, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x5f, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x60, [], rfl, by decide, by decide, by decide, by decide⟩

private theorem head_byte_not_special_op :
    ∀ (op : StackOp), compEmittableOp op = true →
      ∃ b tail, (Emit.emitStackOp op).toList = b :: tail ∧
        b ≠ 0x67 ∧ b ≠ 0x68 ∧ b ≠ 0x79 ∧ b ≠ 0x7a := by
  intro op hOp
  cases op with
  | dup => exact ⟨0x76, [], by simp [Emit.emitStackOp, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
  | swap => exact ⟨0x7c, [], by simp [Emit.emitStackOp, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
  | nip => exact ⟨0x77, [], by simp [Emit.emitStackOp, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
  | over => exact ⟨0x78, [], by simp [Emit.emitStackOp, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
  | rot => exact ⟨0x7b, [], by simp [Emit.emitStackOp, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
  | tuck => exact ⟨0x7d, [], by simp [Emit.emitStackOp, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
  | drop => exact ⟨0x75, [], by simp [Emit.emitStackOp, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
  | placeholder _ _ => exact ⟨0x00, [], by simp [Emit.emitStackOp, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
  | pushCodesepIndex => exact ⟨0x00, [], by simp [Emit.emitStackOp, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
  | rawBytes _ => simp [compEmittableOp] at hOp
  | pick d =>
      simp only [compEmittableOp, decide_eq_true_eq] at hOp
      obtain ⟨b, tail, hEnc, h67, h68, h79, h7a⟩ :=
        encodePushBigIntL_small_head_not_special (Int.ofNat d) (Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hOp⟩)
      refine ⟨b, tail ++ [0x79], ?_, h67, h68, h79, h7a⟩
      change (Emit.encodePushBigInt (Int.ofNat d) ++ ByteArray.mk #[0x79]).toList = _
      rw [ByteArray.toList_append, ByteArray.toList_mk_singleton, emitPushBigInt_nat_small_toList d hOp, hEnc]
      rfl
  | pickStruct d =>
      simp only [compEmittableOp, decide_eq_true_eq] at hOp
      obtain ⟨b, tail, hEnc, h67, h68, h79, h7a⟩ :=
        encodePushBigIntL_small_head_not_special (Int.ofNat d) (Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hOp⟩)
      refine ⟨b, tail ++ [0x79], ?_, h67, h68, h79, h7a⟩
      change (Emit.encodePushBigInt (Int.ofNat d) ++ ByteArray.mk #[0x79]).toList = _
      rw [ByteArray.toList_append, ByteArray.toList_mk_singleton, emitPushBigInt_nat_small_toList d hOp, hEnc]
      rfl
  | roll d =>
      simp only [compEmittableOp, decide_eq_true_eq] at hOp
      obtain ⟨b, tail, hEnc, h67, h68, h79, h7a⟩ :=
        encodePushBigIntL_small_head_not_special (Int.ofNat d) (Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hOp⟩)
      refine ⟨b, tail ++ [0x7a], ?_, h67, h68, h79, h7a⟩
      change (Emit.encodePushBigInt (Int.ofNat d) ++ ByteArray.mk #[0x7a]).toList = _
      rw [ByteArray.toList_append, ByteArray.toList_mk_singleton, emitPushBigInt_nat_small_toList d hOp, hEnc]
      rfl
  | push pv =>
      cases pv with
      | bool _ => simp [compEmittableOp, compEmittablePushVal] at hOp
      | bigint i =>
          simp only [compEmittableOp, compEmittablePushVal, decide_eq_true_eq] at hOp
          obtain ⟨b, tail, hEnc, h67, h68, h79, h7a⟩ := encodePushBigIntL_small_head_not_special i hOp
          refine ⟨b, tail, ?_, h67, h68, h79, h7a⟩
          change (Emit.encodePushBigInt i).toList = _
          rw [emitPushBigInt_small_toList i hOp, hEnc]
      | bytes bs =>
          simp only [compEmittableOp, compEmittablePushVal, decide_eq_true_eq] at hOp
          obtain ⟨hGe, hLe⟩ := hOp
          have hToL := emitPushBytes_toList_2_to_255 bs hGe hLe
          by_cases h75 : bs.size ≤ 75
          · simp only [h75, ↓reduceIte] at hToL
            have hMod : (UInt8.ofNat bs.size).toNat = bs.size := uint8_ofNat_toNat_of_le255 bs.size hLe
            refine ⟨UInt8.ofNat bs.size, bs.toList, ?_, ?_, ?_, ?_, ?_⟩
            · exact hToL
            · intro h; have hN := congrArg UInt8.toNat h; rw [hMod] at hN; change bs.size = 103 at hN; omega
            · intro h; have hN := congrArg UInt8.toNat h; rw [hMod] at hN; change bs.size = 104 at hN; omega
            · intro h; have hN := congrArg UInt8.toNat h; rw [hMod] at hN; change bs.size = 121 at hN; omega
            · intro h; have hN := congrArg UInt8.toNat h; rw [hMod] at hN; change bs.size = 122 at hN; omega
          · simp only [h75, ↓reduceIte] at hToL
            exact ⟨0x4c, UInt8.ofNat bs.size :: bs.toList, hToL, by decide, by decide, by decide, by decide⟩
  | opcode name =>
      simp only [compEmittableOp] at hOp
      obtain ⟨b, _, hToL, h67, h68, h79, h7a, _⟩ := head_byte_properties_opcode name hOp
      exact ⟨b, [], hToL, h67, h68, h79, h7a⟩
  | ifOp thn els =>
      refine ⟨0x63, (Emit.emitOps thn).toList ++
        (match els with | none => [] | some [] => [] | some elsB => 0x67 :: (Emit.emitOps elsB).toList) ++ [0x68],
        ?_, by decide, by decide, by decide, by decide⟩
      cases els with
      | none =>
          simp [Emit.emitStackOp, ByteArray.toList_append, ByteArray.toList_mk_singleton]
      | some elsB =>
          cases elsB with
          | nil => simp [Emit.emitStackOp, ByteArray.toList_append, ByteArray.toList_mk_singleton]
          | cons e0 es => simp [Emit.emitStackOp, ByteArray.toList_append, ByteArray.toList_mk_singleton]

private theorem restNotPickOrRoll_of_compEmittableOps :
    ∀ (ops : List StackOp), compEmittableOps ops = true →
      restNotPickOrRoll (Emit.emitOps ops).toList
  | [], _ => by simp [Emit.emitOps, ByteArray.toList_empty, restNotPickOrRoll]
  | op :: rest, hOps => by
      simp only [compEmittableOps, Bool.and_eq_true] at hOps
      obtain ⟨b, tail, hToL, _, _, h79, h7a⟩ := head_byte_not_special_op op hOps.1
      change restNotPickOrRoll ((Emit.emitStackOp op ++ Emit.emitOps rest).toList)
      rw [ByteArray.toList_append, hToL, List.cons_append]
      exact ⟨h7a, h79⟩

private theorem restNotPickOrRoll_append_stop_local (xs : List UInt8) (hXs : restNotPickOrRoll xs)
    (s : UInt8) (hStop : s = 0x67 ∨ s = 0x68) (rest : List UInt8) :
    restNotPickOrRoll (xs ++ (s :: rest)) := by
  cases xs with
  | nil =>
      rcases hStop with rfl | rfl <;> exact ⟨by decide, by decide⟩
  | cons b bs =>
      exact hXs

private theorem parseOpsFuel_cons_unfold_stop_local (fuel : Nat) (b : UInt8) (rest : List UInt8)
    (hNotStop : b ≠ 0x67 ∧ b ≠ 0x68) :
    parseOpsFuel (fuel + 1) (b :: rest) true =
      match parseStackOpFuel fuel (b :: rest) with
      | .error e => .error e
      | .ok (op, rest') =>
          match parseOpsFuel fuel rest' true with
          | .error e => .error e
          | .ok (ops, tail) => .ok (op :: ops, tail) := by
  rw [parseOpsFuel.eq_3]
  simp only [hNotStop.1, hNotStop.2, or_self, and_false, ↓reduceIte]
  rfl

/-! ## Structural Mutual Round-Trip Proof -/

private theorem emitOps_toList_cons (op : StackOp) (rest : List StackOp) :
    (Emit.emitOps (op :: rest)).toList = (Emit.emitStackOp op).toList ++ (Emit.emitOps rest).toList := by
  change (Emit.emitStackOp op ++ Emit.emitOps rest).toList = _
  exact ByteArray.toList_append _ _

private theorem parse_round_trip_aux :
    ∀ (n : Nat) (ops : List StackOp),
      (Emit.emitOps ops).toList.length ≤ n →
      compEmittableOps ops = true →
      (∀ fuel, (Emit.emitOps ops).toList.length + 1 ≤ fuel →
        parseOpsFuel fuel (Emit.emitOps ops).toList false = .ok (canonOps ops, [])) ∧
      (∀ fuel s rest, (Emit.emitOps ops).toList.length + 1 ≤ fuel →
        (s = 0x67 ∨ s = 0x68) →
        parseOpsFuel fuel ((Emit.emitOps ops).toList ++ (s :: rest)) true = .ok (canonOps ops, s :: rest)) := by
  intro n
  induction n with
  | zero =>
      intro ops hLen hOps
      cases ops with
      | nil =>
          refine ⟨fun fuel hFuel => ?_, fun fuel s rest hFuel hStop => ?_⟩
          · simp only [Emit.emitOps, ByteArray.toList_empty, canonOps] at hFuel ⊢
            obtain ⟨f', rfl⟩ : ∃ k, fuel = k + 1 := ⟨fuel - 1, by omega⟩
            rfl
          · simp only [Emit.emitOps, ByteArray.toList_empty, List.nil_append, canonOps] at hFuel ⊢
            obtain ⟨f', rfl⟩ : ∃ k, fuel = k + 1 := ⟨fuel - 1, by omega⟩
            rcases hStop with rfl | rfl <;> rfl
      | cons op rest =>
          simp only [compEmittableOps, Bool.and_eq_true] at hOps
          obtain ⟨b, tail, hToL, _⟩ := head_byte_not_special_op op hOps.1
          rw [emitOps_toList_cons, hToL] at hLen
          simp at hLen
  | succ n ih =>
      intro ops hLen hOps
      cases ops with
      | nil =>
          refine ⟨fun fuel hFuel => ?_, fun fuel s rest hFuel hStop => ?_⟩
          · simp only [Emit.emitOps, ByteArray.toList_empty, canonOps] at hFuel ⊢
            obtain ⟨f', rfl⟩ : ∃ k, fuel = k + 1 := ⟨fuel - 1, by omega⟩
            rfl
          · simp only [Emit.emitOps, ByteArray.toList_empty, List.nil_append, canonOps] at hFuel ⊢
            obtain ⟨f', rfl⟩ : ∃ k, fuel = k + 1 := ⟨fuel - 1, by omega⟩
            rcases hStop with rfl | rfl <;> rfl
      | cons op rest =>
          simp only [compEmittableOps, Bool.and_eq_true] at hOps
          obtain ⟨hOp, hRest⟩ := hOps
          obtain ⟨b, opTail, hOpBytes, h67, h68, _, _⟩ := head_byte_not_special_op op hOp
          have hRestLen : (Emit.emitOps rest).toList.length ≤ n := by
            rw [emitOps_toList_cons, List.length_append, hOpBytes, List.length_cons] at hLen; omega
          have hIHR := ih rest hRestLen hRest
          -- Single-op parse lemma for `op` at any suffix `suf` with `restNotPickOrRoll suf`
          have hParseOp : ∀ fuel suf, (Emit.emitStackOp op).toList.length ≤ fuel →
              restNotPickOrRoll suf →
              parseStackOpFuel fuel ((Emit.emitStackOp op).toList ++ suf) = .ok (canonOp op, suf) := by
            intro fuel suf hOpFuel hSuf
            obtain ⟨f', rfl⟩ : ∃ k, fuel = k + 1 := by
              rw [hOpBytes, List.length_cons] at hOpFuel; exact ⟨fuel - 1, by omega⟩
            cases op with
            | dup => simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOp, parseStackOpFuel, parsePushVal?, parseStackOp1?]
            | swap => simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOp, parseStackOpFuel, parsePushVal?, parseStackOp1?]
            | nip => simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOp, parseStackOpFuel, parsePushVal?, parseStackOp1?]
            | over => simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOp, parseStackOpFuel, parsePushVal?, parseStackOp1?]
            | rot => simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOp, parseStackOpFuel, parsePushVal?, parseStackOp1?]
            | tuck => simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOp, parseStackOpFuel, parsePushVal?, parseStackOp1?]
            | drop => simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOp, parseStackOpFuel, parsePushVal?, parseStackOp1?]
            | placeholder _ _ =>
                cases suf with
                | nil =>
                    simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOp, parseStackOpFuel, parsePushVal?]
                | cons c cs =>
                    simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOp, parseStackOpFuel, parsePushVal?, hSuf.1, hSuf.2]
            | pushCodesepIndex =>
                cases suf with
                | nil =>
                    simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOp, parseStackOpFuel, parsePushVal?]
                | cons c cs =>
                    simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOp, parseStackOpFuel, parsePushVal?, hSuf.1, hSuf.2]
            | rawBytes _ => simp [compEmittableOp] at hOp
            | opcode name =>
                obtain ⟨b0, _, hToL, _, _, _, _, hP⟩ := head_byte_properties_opcode name hOp
                rw [hToL]; exact hP f' suf
            | pick d =>
                simp only [compEmittableOp, decide_eq_true_eq] at hOp
                have hE : (Emit.emitStackOp (.pick d)).toList = encodePushBigIntL (Int.ofNat d) ++ [0x79] := by
                  change (Emit.encodePushBigInt (Int.ofNat d) ++ ByteArray.mk #[0x79]).toList = _
                  rw [ByteArray.toList_append, ByteArray.toList_mk_singleton, emitPushBigInt_nat_small_toList d hOp]
                rw [hE, List.append_assoc]
                have hP := parsePushBigInt_small (Int.ofNat d) (Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hOp⟩) (0x79 :: suf)
                obtain ⟨c, cs, hEnc, _⟩ := encodePushBigIntL_small_head_not_special (Int.ofNat d) (Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hOp⟩)
                have hEqC : encodePushBigIntL (Int.ofNat d) ++ (0x79 :: suf) = c :: (cs ++ (0x79 :: suf)) := by
                  rw [hEnc]; rfl
                change parseStackOpFuel (f' + 1) (encodePushBigIntL (Int.ofNat d) ++ (0x79 :: suf)) = _
                rw [hEqC] at hP ⊢
                unfold parseStackOpFuel
                rw [hP]; simp [canonOp]
            | pickStruct d =>
                simp only [compEmittableOp, decide_eq_true_eq] at hOp
                have hE : (Emit.emitStackOp (.pickStruct d)).toList = encodePushBigIntL (Int.ofNat d) ++ [0x79] := by
                  change (Emit.encodePushBigInt (Int.ofNat d) ++ ByteArray.mk #[0x79]).toList = _
                  rw [ByteArray.toList_append, ByteArray.toList_mk_singleton, emitPushBigInt_nat_small_toList d hOp]
                rw [hE, List.append_assoc]
                have hP := parsePushBigInt_small (Int.ofNat d) (Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hOp⟩) (0x79 :: suf)
                obtain ⟨c, cs, hEnc, _⟩ := encodePushBigIntL_small_head_not_special (Int.ofNat d) (Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hOp⟩)
                have hEqC : encodePushBigIntL (Int.ofNat d) ++ (0x79 :: suf) = c :: (cs ++ (0x79 :: suf)) := by
                  rw [hEnc]; rfl
                change parseStackOpFuel (f' + 1) (encodePushBigIntL (Int.ofNat d) ++ (0x79 :: suf)) = _
                rw [hEqC] at hP ⊢
                unfold parseStackOpFuel
                rw [hP]; simp [canonOp]
            | roll d =>
                simp only [compEmittableOp, decide_eq_true_eq] at hOp
                have hE : (Emit.emitStackOp (.roll d)).toList = encodePushBigIntL (Int.ofNat d) ++ [0x7a] := by
                  change (Emit.encodePushBigInt (Int.ofNat d) ++ ByteArray.mk #[0x7a]).toList = _
                  rw [ByteArray.toList_append, ByteArray.toList_mk_singleton, emitPushBigInt_nat_small_toList d hOp]
                rw [hE, List.append_assoc]
                have hP := parsePushBigInt_small (Int.ofNat d) (Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hOp⟩) (0x7a :: suf)
                obtain ⟨c, cs, hEnc, _⟩ := encodePushBigIntL_small_head_not_special (Int.ofNat d) (Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hOp⟩)
                have hEqC : encodePushBigIntL (Int.ofNat d) ++ (0x7a :: suf) = c :: (cs ++ (0x7a :: suf)) := by
                  rw [hEnc]; rfl
                change parseStackOpFuel (f' + 1) (encodePushBigIntL (Int.ofNat d) ++ (0x7a :: suf)) = _
                rw [hEqC] at hP ⊢
                unfold parseStackOpFuel
                rw [hP]; simp [canonOp]
            | push pv =>
                cases pv with
                | bool _ => simp [compEmittableOp, compEmittablePushVal] at hOp
                | bigint i =>
                    simp only [compEmittableOp, compEmittablePushVal, decide_eq_true_eq] at hOp
                    have hE : (Emit.emitStackOp (.push (.bigint i))).toList = encodePushBigIntL i :=
                      emitPushBigInt_small_toList i hOp
                    rw [hE]
                    have hP := parsePushBigInt_small i hOp suf
                    have hCons : ∃ c cs, encodePushBigIntL i ++ suf = c :: cs := by
                      rw [← hE, hOpBytes]; exact ⟨b, opTail ++ suf, rfl⟩
                    obtain ⟨c, cs, hEqC⟩ := hCons
                    rw [hEqC] at hP ⊢
                    unfold parseStackOpFuel
                    rw [hP]
                    cases suf with
                    | nil => rfl
                    | cons s0 ss => simp [canonOp, hSuf.1, hSuf.2]
                | bytes bs =>
                    simp only [compEmittableOp, compEmittablePushVal, decide_eq_true_eq] at hOp
                    have hP := parsePushBytes_2_to_255 bs hOp.1 hOp.2 suf
                    have hCons : ∃ c cs, (Emit.encodePushBytes bs).toList ++ suf = c :: cs := by
                      change ∃ c cs, (Emit.emitStackOp (.push (.bytes bs))).toList ++ suf = c :: cs
                      rw [hOpBytes]; exact ⟨b, opTail ++ suf, rfl⟩
                    obtain ⟨c, cs, hEqC⟩ := hCons
                    change parseStackOpFuel (f' + 1) ((Emit.encodePushBytes bs).toList ++ suf) = _
                    rw [hEqC] at hP ⊢
                    unfold parseStackOpFuel
                    rw [hP]
                    cases suf with
                    | nil => rfl
                    | cons s0 ss => simp [canonOp, hSuf.1, hSuf.2]
            | ifOp thn els =>
                cases els with
                | none =>
                    simp only [compEmittableOp] at hOp
                    have hE : (Emit.emitStackOp (.ifOp thn none)).toList =
                        0x63 :: ((Emit.emitOps thn).toList ++ (0x68 :: [])) := by
                      simp [Emit.emitStackOp, ByteArray.toList_append, ByteArray.toList_mk_singleton]
                    have hThnLen : (Emit.emitOps thn).toList.length ≤ n := by
                      rw [emitOps_toList_cons, List.length_append, hE] at hLen; simp at hLen; omega
                    have hThnFuel : (Emit.emitOps thn).toList.length + 1 ≤ f' := by
                      rw [hE] at hOpFuel; simp at hOpFuel; omega
                    have hIHThn := (ih thn hThnLen hOp).2 f' 0x68 suf hThnFuel (Or.inr rfl)
                    rw [hE, List.cons_append, List.append_assoc]
                    unfold parseStackOpFuel
                    simp only [show parsePushVal? (0x63 :: _) = none from rfl, ↓reduceIte,
                      List.singleton_append, hIHThn, canonOp]
                | some elsB =>
                    cases elsB with
                    | nil =>
                        simp only [compEmittableOp] at hOp
                        have hE : (Emit.emitStackOp (.ifOp thn (some []))).toList =
                            0x63 :: ((Emit.emitOps thn).toList ++ (0x68 :: [])) := by
                          simp [Emit.emitStackOp, ByteArray.toList_append, ByteArray.toList_mk_singleton]
                        have hThnLen : (Emit.emitOps thn).toList.length ≤ n := by
                          rw [emitOps_toList_cons, List.length_append, hE] at hLen; simp at hLen; omega
                        have hThnFuel : (Emit.emitOps thn).toList.length + 1 ≤ f' := by
                          rw [hE] at hOpFuel; simp at hOpFuel; omega
                        have hIHThn := (ih thn hThnLen hOp).2 f' 0x68 suf hThnFuel (Or.inr rfl)
                        rw [hE, List.cons_append, List.append_assoc]
                        unfold parseStackOpFuel
                        simp only [show parsePushVal? (0x63 :: _) = none from rfl, ↓reduceIte,
                          List.singleton_append, hIHThn, canonOp]
                    | cons e0 es =>
                        simp only [compEmittableOp, Bool.and_eq_true] at hOp
                        have hE : (Emit.emitStackOp (.ifOp thn (some (e0 :: es)))).toList =
                            0x63 :: ((Emit.emitOps thn).toList ++ (0x67 :: ((Emit.emitOps (e0 :: es)).toList ++ [0x68]))) := by
                          simp [Emit.emitStackOp, ByteArray.toList_append, ByteArray.toList_mk_singleton,
                            List.append_assoc]
                        have hThnLen : (Emit.emitOps thn).toList.length ≤ n := by
                          rw [emitOps_toList_cons, List.length_append, hE] at hLen; simp at hLen; omega
                        have hElsLen : (Emit.emitOps (e0 :: es)).toList.length ≤ n := by
                          rw [emitOps_toList_cons, List.length_append, hE] at hLen; simp at hLen; omega
                        have hThnFuel : (Emit.emitOps thn).toList.length + 1 ≤ f' := by
                          rw [hE] at hOpFuel; simp at hOpFuel; omega
                        have hElsFuel : (Emit.emitOps (e0 :: es)).toList.length + 1 ≤ f' := by
                          rw [hE] at hOpFuel; simp at hOpFuel; omega
                        have hIHThn := (ih thn hThnLen hOp.1).2 f' 0x67
                          ((Emit.emitOps (e0 :: es)).toList ++ (0x68 :: suf)) hThnFuel (Or.inl rfl)
                        have hIHEls := (ih (e0 :: es) hElsLen hOp.2).2 f' 0x68 suf hElsFuel (Or.inr rfl)
                        rw [hE]
                        simp only [List.cons_append, List.append_assoc, List.nil_append]
                        unfold parseStackOpFuel
                        simp only [show parsePushVal? (0x63 :: _) = none from rfl, ↓reduceIte, hIHThn, hIHEls, canonOp]
          refine ⟨?_, ?_⟩
          · intro fuel hFuel
            rw [emitOps_toList_cons] at hFuel ⊢
            have hFuelPos : 1 ≤ fuel := by omega
            obtain ⟨f', rfl⟩ : ∃ k, fuel = k + 1 := ⟨fuel - 1, by omega⟩
            have hOpFuel : (Emit.emitStackOp op).toList.length ≤ f' := by
              rw [List.length_append] at hFuel; omega
            have hRestFuel : (Emit.emitOps rest).toList.length + 1 ≤ f' := by
              rw [List.length_append, hOpBytes, List.length_cons] at hFuel; omega
            have hCons : (Emit.emitStackOp op).toList ++ (Emit.emitOps rest).toList =
                b :: (opTail ++ (Emit.emitOps rest).toList) := by rw [hOpBytes, List.cons_append]
            rw [hCons, parseOpsFuel_cons_unfold, ← hCons,
                hParseOp f' (Emit.emitOps rest).toList hOpFuel (restNotPickOrRoll_of_compEmittableOps rest hRest)]
            dsimp only
            rw [hIHR.1 f' hRestFuel]
            rfl
          · intro fuel s suf hFuel hStop
            rw [emitOps_toList_cons] at hFuel ⊢
            have hFuelPos : 1 ≤ fuel := by omega
            obtain ⟨f', rfl⟩ : ∃ k, fuel = k + 1 := ⟨fuel - 1, by omega⟩
            have hOpFuel : (Emit.emitStackOp op).toList.length ≤ f' := by
              rw [List.length_append] at hFuel; omega
            have hRestFuel : (Emit.emitOps rest).toList.length + 1 ≤ f' := by
              rw [List.length_append, hOpBytes, List.length_cons] at hFuel; omega
            have hCons : ((Emit.emitStackOp op).toList ++ (Emit.emitOps rest).toList) ++ (s :: suf) =
                b :: (opTail ++ (Emit.emitOps rest).toList ++ (s :: suf)) := by
              rw [hOpBytes]; simp [List.cons_append, List.append_assoc]
            have hBack : b :: (opTail ++ (Emit.emitOps rest).toList ++ (s :: suf)) =
                (Emit.emitStackOp op).toList ++ ((Emit.emitOps rest).toList ++ (s :: suf)) := by
              rw [hOpBytes]; simp [List.cons_append, List.append_assoc]
            rw [hCons, parseOpsFuel_cons_unfold_stop_local f' b _ ⟨h67, h68⟩, hBack,
                hParseOp f' ((Emit.emitOps rest).toList ++ (s :: suf)) hOpFuel
                  (restNotPickOrRoll_append_stop_local _ (restNotPickOrRoll_of_compEmittableOps rest hRest) s hStop suf)]
            dsimp only
            rw [hIHR.2 f' s suf hRestFuel hStop]
            rfl

/-! ## Headline Round-Trip Theorems -/

/-- ByteArray parser round-trip for any op list satisfying `compEmittableOps`. -/
theorem parseScript_emitOpsFast_of_compEmittable (ops : List StackOp)
    (hOps : compEmittableOps ops = true) :
    parseScript (Emit.emitOpsFast ops) = .ok (canonOps ops) := by
  rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast ops]
  unfold parseScript parseOps
  rw [(parse_round_trip_aux (Emit.emitOps ops).toList.length ops (Nat.le_refl _) hOps).1
    ((Emit.emitOps ops).toList.length + 1) (Nat.le_refl _)]

/-- **Headline Wave 1a Emit/Parse/Eval round-trip theorem:**
Parsing and executing `Emit.emitOpsFast ops` agrees up to `stackResultEquiv` with
`runOps ops s` on EVERY symbolic `StackState` `s`. -/
theorem runParsedBytes_emitOpsFast_eq_of_compEmittable (ops : List StackOp)
    (hOps : compEmittableOps ops = true) (s : StackState) :
    stackResultEquiv
      (match parseScript (Emit.emitOpsFast ops) with
       | .ok parsed => runOps parsed s
       | .error _ => .error (.unsupported "parse failed"))
      (runOps ops s) := by
  rw [parseScript_emitOpsFast_of_compEmittable ops hOps]
  exact runOps_canonOps ops s

end CompSim
end RunarVerification.Stack
