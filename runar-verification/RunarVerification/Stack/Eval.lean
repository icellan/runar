import RunarVerification.Stack.Eval.Defs

/-!
# Stack IR — Evaluator Reduction Lemmas & Concrete Samples

Re-exports `RunarVerification.Stack.Eval.Defs` so all existing
`import RunarVerification.Stack.Eval` callers see the full surface.
-/

namespace RunarVerification.Stack
namespace Eval

open RunarVerification.ANF.Eval (Value EvalError EvalResult Output)
open RunarVerification.ANF.Eval.Crypto
open RunarVerification.Stack

/-! ### Operand-width regression guards (post-Genesis CScriptNum)

BSV removed the 4-byte CScriptNum operand limit at Genesis, and this
repo's own compiler relies on that: the `integer-boundary` fixture
(issue #162) emits 9- and 16-byte script numbers, and the seven tiers
agree those are the correct bytes. A model that rejects an operand
purely for being wider than 4 bytes is modelling PRE-Genesis Bitcoin,
not the chain this project targets.

These `#guard`s pin the widths that matter at the boundary: 4 bytes
(the old ceiling), 5 (the first width the old bound rejected), 9
(`2^64`, as `integer-boundary` pushes it) and 16 (`(2^63-1)^2`). -/

-- 4 bytes: 0x7fffffff — the largest value the pre-Genesis bound admitted.
#guard (asNum? (.vBytes ⟨#[0xff, 0xff, 0xff, 0x7f]⟩) == some 2147483647)

-- 5 bytes: one past the old ceiling. 0x00_ffffffff = 4294967295.
#guard (asNum? (.vBytes ⟨#[0xff, 0xff, 0xff, 0xff, 0x00]⟩) == some 4294967295)

-- 9 bytes: 2^64, exactly as integer-boundary pushes it.
#guard (asNum? (.vBytes ⟨#[0, 0, 0, 0, 0, 0, 0, 0, 1]⟩) == some 18446744073709551616)

-- 16 bytes: (2^63-1)^2, the widest constant integer-boundary carries.
#guard (asNum? (.vBytes ⟨#[1, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f]⟩)
          == some 85070591730234615847396907784232501249)

-- The sign bit still governs at every width: the 5-byte encoding of
-- -4294967295 differs from its positive twin only in the top bit.
#guard (asNum? (.vBytes ⟨#[0xff, 0xff, 0xff, 0xff, 0x80]⟩) == some (-4294967295))


/-! ### Concrete byte / number opcode samples

These executable sample theorems pin the Stack VM wiring to
`Stack.NumEncoding` and the bytewise helpers above. They avoid comparing
whole `StackState` values, whose payload types intentionally do not carry
global decidable equality instances.
-/

theorem runOpcode_BIN2NUM_sample :
    (match runOpcode "OP_BIN2NUM"
        { stack := [.vBytes (ByteArray.mk #[0x80, 0x80])] } with
     | .ok s =>
         match s.stack with
         | [.vBigint n] => n == -128
         | _ => false
     | .error _ => false) = true := by
  change (decodeMinimalLE (ByteArray.mk #[0x80, 0x80]) == -128) = true
  simp only [decodeMinimalLE, byteArray_toList_eq_data_toList]
  decide

theorem runOpcode_NUM2BIN_sample :
    (match runOpcode "OP_NUM2BIN"
        { stack := [.vBigint 4, .vBigint (-128)] } with
     | .ok s =>
         match s.stack with
         | [.vBytes out] => out.toList == [0x80, 0x00, 0x00, 0x80]
         | _ => false
     | .error _ => false) = true := by
  have h128 : absToBytesLE 128 = [128] := by
    unfold absToBytesLE; simp; unfold absToBytesLE; rfl
  have hn2b : num2binEncode? (-128) 4 = some (ByteArray.mk #[0x80, 0x00, 0x00, 0x80]) := by
    simp [num2binEncode?, encodeMinimalLE, h128, byteArray_toList_eq_data_toList]
    decide
  change (match (match num2binEncode? (-128) 4 with
                 | some encoded => (Except.ok { stack := [.vBytes encoded] } : EvalResult StackState)
                 | none => .error (.unsupported "OP_NUM2BIN: value does not fit target size")) with
          | .ok s =>
              match s.stack with
              | [.vBytes out] => out.toList == [0x80, 0x00, 0x00, 0x80]
              | _ => false
          | .error _ => false) = true
  rw [hn2b]
  simp only [byteArray_toList_eq_data_toList]
  decide

theorem runOpcode_XOR_sample :
    (match runOpcode "OP_XOR"
        { stack := [.vBytes (ByteArray.mk #[0x0f]),
                    .vBytes (ByteArray.mk #[0xf0])] } with
     | .ok s =>
         match s.stack with
         | [.vBytes out] => out.toList == [0xff]
         | _ => false
     | .error _ => false) = true := by
  change (match zipBytesWith? (· ^^^ ·) (ByteArray.mk #[0xf0]) (ByteArray.mk #[0x0f]) with
          | some out => out.toList == [0xff]
          | none => false) = true
  simp only [zipBytesWith?, byteArray_toList_eq_data_toList]
  decide

theorem runOpcode_SPLIT_sample :
    (match runOpcode "OP_SPLIT"
        { stack := [.vBigint 2,
                    .vBytes (ByteArray.mk #[0xaa, 0xbb, 0xcc])] } with
     | .ok s =>
         match s.stack with
         | [.vBytes suffix, .vBytes pref] =>
             suffix.toList == [0xcc] && pref.toList == [0xaa, 0xbb]
         | _ => false
     | .error _ => false) = true := by
  change (((ByteArray.mk #[0xaa, 0xbb, 0xcc]).extract 2 3).toList == [0xcc]
      && ((ByteArray.mk #[0xaa, 0xbb, 0xcc]).extract 0 2).toList == [0xaa, 0xbb]) = true
  simp only [byteArray_toList_eq_data_toList]
  decide

theorem runOpcode_ROLL_sample :
    (match runOpcode "OP_ROLL"
        { stack := [.vBigint 1,
                    .vBytes (ByteArray.mk #[0xaa]),
                    .vBytes (ByteArray.mk #[0xbb])] } with
     | .ok s =>
         match s.stack with
         | [.vBytes a, .vBytes b] => a.toList == [0xbb] && b.toList == [0xaa]
         | _ => false
     | .error _ => false) = true := by
  change ((ByteArray.mk #[0xbb]).toList == [0xbb]
      && (ByteArray.mk #[0xaa]).toList == [0xaa]) = true
  simp only [byteArray_toList_eq_data_toList]
  decide

theorem runOpcode_PICK_sample :
    (match runOpcode "OP_PICK"
        { stack := [.vBigint 1,
                    .vBytes (ByteArray.mk #[0xaa]),
                    .vBytes (ByteArray.mk #[0xbb])] } with
     | .ok s =>
         match s.stack with
         | [.vBytes a, .vBytes b, .vBytes c] =>
             a.toList == [0xbb] && b.toList == [0xaa] && c.toList == [0xbb]
         | _ => false
     | .error _ => false) = true := by
  change ((ByteArray.mk #[0xbb]).toList == [0xbb]
      && (ByteArray.mk #[0xaa]).toList == [0xaa]
      && (ByteArray.mk #[0xbb]).toList == [0xbb]) = true
  simp only [byteArray_toList_eq_data_toList]
  decide

theorem runOpcode_AND_length_mismatch_errors :
    (match runOpcode "OP_AND"
        { stack := [.vBytes (ByteArray.mk #[0x0f]),
                    .vBytes (ByteArray.mk #[0xf0, 0x00])] } with
     | .error (.typeError _) => true
     | _ => false) = true := by
  decide

theorem parseCheckMultiSigFrame_sample :
    (match parseCheckMultiSigFrame
        { stack := [
            .vBigint 2,
            .vBytes (ByteArray.mk #[0x02]),
            .vBytes (ByteArray.mk #[0x01]),
            .vBigint 1,
            .vBytes (ByteArray.mk #[0xaa]),
            .vBigint 0,
            .vBigint 99
          ] } with
     | .ok (sigs, pubkeys, s') =>
         sigs.map ByteArray.toList == [[0xaa]]
           && pubkeys.map ByteArray.toList == [[0x01], [0x02]]
           && (match s'.stack with
               | [.vBigint 99] => true
               | _ => false)
     | .error _ => false) = true := by
  change ([(ByteArray.mk #[0xaa])].map ByteArray.toList == [[0xaa]]
      && [ByteArray.mk #[0x01], ByteArray.mk #[0x02]].map ByteArray.toList == [[0x01], [0x02]]
      && true) = true
  simp only [List.map, byteArray_toList_eq_data_toList]
  decide


/-! ## Reduction lemmas (Phase 3c)

`rfl`-level identities that pin down the shape of `stepNonIf` and
`runOpcode` for the most common ops. These are referenced from the
operational soundness proofs in `Stack.Sim` and `Stack.Peephole`.
-/

theorem stepNonIf_push_bigint (s : StackState) (i : Int) :
    stepNonIf (.push (.bigint i)) s = .ok (s.push (.vBigint i)) := rfl

theorem stepNonIf_push_bool (s : StackState) (b : Bool) :
    stepNonIf (.push (.bool b)) s = .ok (s.push (.vBool b)) := rfl

theorem stepNonIf_push_bytes (s : StackState) (b : ByteArray) :
    stepNonIf (.push (.bytes b)) s = .ok (s.push (.vBytes b)) := rfl

theorem stepNonIf_dup (s : StackState) :
    stepNonIf .dup s = applyDup s := rfl

theorem stepNonIf_drop (s : StackState) :
    stepNonIf .drop s = applyDrop s := rfl

theorem stepNonIf_swap (s : StackState) :
    stepNonIf .swap s = applySwap s := rfl

theorem stepNonIf_opcode (code : String) (s : StackState) :
    stepNonIf (.opcode code) s = runOpcode code s := rfl

theorem stepNonIf_rawBytes (s : StackState) (b : ByteArray) :
    stepNonIf (.rawBytes b) s = .ok (s.push (.vBytes b)) := rfl

theorem runOps_nil (s : StackState) : runOps [] s = .ok s := by
  unfold runOps; rfl

/-! Match-on-`Except.ok` reduction helper.

`(match Except.ok x with | .error _ => f e | .ok s' => g s') = g x` is a
definitional reduction, but Lean's `rfl` doesn't always pull it through
when the surrounding term is already partially reduced. Exposing it as
a `@[simp]` lemma makes downstream proofs (esp. `_extends_<typed>`
lemmas in `Stack.Peephole`) one-line.
-/

@[simp]
theorem match_Except_ok_runOps (x : StackState) (rest : List StackOp) :
    (match (Except.ok x : EvalResult StackState) with
     | .error e => .error e
     | .ok s'  => runOps rest s') = runOps rest x := rfl

/-- A more general `match`-on-Except.ok reduction that doesn't constrain
the match body. Use this when the body involves `runOps` applied to a
concrete cons like `.drop :: rest_outer`. -/
@[simp]
theorem match_Except_ok_general (α β : Type) (x : α) (f : β) (g : α → β) :
    (match (Except.ok x : Except EvalError α) with
     | .error _ => f
     | .ok s'   => g s') = g x := rfl

/-! ## Sequencing: `runOps_append`

The fundamental compositional property: running concatenated op-lists
is the same as running the first then sequencing the result through
the second. Originally lived in `Stack.Sim` (where it was first
needed by Stage C's per-binding induction). It is hoisted here so
that downstream modules like `Stack.Merkle` — which sit **upstream**
of `Stack.Sim` in the import graph — can also use it for codegen-to-
spec proofs that decompose a primitive's emitted op-list into
per-step pieces.

`Stack.Sim` re-exports both lemmas under their original names so
existing call sites (`Stack.Sim.runOps_append`,
`Stack.Sim.runOps_cons_nonIf_eq`) keep compiling unchanged. -/

/-- Local copy of the non-`.ifOp` cons reduction (`runOps.eq_3`).
Re-derived from the auto-generated `runOps.eq_3` plus `StackOp.noConfusion`
on the side condition (importing the equivalent lemma from
`Stack.Peephole` would create an import cycle). -/
theorem runOps_cons_nonIf_eq
    (op : StackOp) (rest : List StackOp) (s : StackState)
    (hNotIf : ∀ thn els, op ≠ .ifOp thn els) :
    runOps (op :: rest) s
    = match stepNonIf op s with
      | .error e => .error e
      | .ok s'   => runOps rest s' := by
  apply runOps.eq_3
  intro thn els h
  exact (hNotIf thn els h).elim

/-- `runOps` distributes over list append. -/
theorem runOps_append : ∀ (ops1 ops2 : List StackOp) (s : StackState),
    runOps (ops1 ++ ops2) s
    = match runOps ops1 s with
      | .error e => .error e
      | .ok s'   => runOps ops2 s' := by
  intro ops1
  induction ops1 with
  | nil =>
      intro ops2 s
      show runOps ops2 s = _
      rw [runOps_nil]
  | cons op rest ih =>
      intro ops2 s
      -- Split on whether `op` is `.ifOp`.
      cases op with
      | ifOp thn els =>
          -- runOps (.ifOp thn els :: rest ++ ops2) s — branches on top-of-stack bool.
          show runOps (.ifOp thn els :: (rest ++ ops2)) s
              = match runOps (.ifOp thn els :: rest) s with
                | Except.error e => Except.error e
                | Except.ok s' => runOps ops2 s'
          rw [runOps.eq_2 s thn els (rest ++ ops2),
              runOps.eq_2 s thn els rest]
          cases hPop : s.pop? with
          | none => rfl
          | some popResult =>
              obtain ⟨v, s'⟩ := popResult
              simp only []
              cases hBool : asBool? v with
              | none => rfl
              | some condV =>
                  cases condV with
                  | true =>
                      simp only []
                      cases hThn : runOps thn s' with
                      | error e => rfl
                      | ok s'' =>
                          simp only []
                          exact ih ops2 s''
                  | false =>
                      simp only []
                      cases els with
                      | none =>
                          simp only []
                          exact ih ops2 s'
                      | some elsB =>
                          simp only []
                          cases hEls : runOps elsB s' with
                          | error e => rfl
                          | ok s'' =>
                              simp only []
                              exact ih ops2 s''
      | push v =>
          rw [List.cons_append,
              runOps_cons_nonIf_eq (.push v) (rest ++ ops2) s
                (fun _ _ h => StackOp.noConfusion h),
              runOps_cons_nonIf_eq (.push v) rest s
                (fun _ _ h => StackOp.noConfusion h)]
          cases stepNonIf (.push v) s with
          | error e => rfl
          | ok s' => exact ih ops2 s'
      | dup =>
          rw [List.cons_append,
              runOps_cons_nonIf_eq .dup (rest ++ ops2) s
                (fun _ _ h => StackOp.noConfusion h),
              runOps_cons_nonIf_eq .dup rest s
                (fun _ _ h => StackOp.noConfusion h)]
          cases stepNonIf .dup s with
          | error e => rfl
          | ok s' => exact ih ops2 s'
      | swap =>
          rw [List.cons_append,
              runOps_cons_nonIf_eq .swap (rest ++ ops2) s
                (fun _ _ h => StackOp.noConfusion h),
              runOps_cons_nonIf_eq .swap rest s
                (fun _ _ h => StackOp.noConfusion h)]
          cases stepNonIf .swap s with
          | error e => rfl
          | ok s' => exact ih ops2 s'
      | roll d =>
          rw [List.cons_append,
              runOps_cons_nonIf_eq (.roll d) (rest ++ ops2) s
                (fun _ _ h => StackOp.noConfusion h),
              runOps_cons_nonIf_eq (.roll d) rest s
                (fun _ _ h => StackOp.noConfusion h)]
          cases stepNonIf (.roll d) s with
          | error e => rfl
          | ok s' => exact ih ops2 s'
      | pick d =>
          rw [List.cons_append,
              runOps_cons_nonIf_eq (.pick d) (rest ++ ops2) s
                (fun _ _ h => StackOp.noConfusion h),
              runOps_cons_nonIf_eq (.pick d) rest s
                (fun _ _ h => StackOp.noConfusion h)]
          cases stepNonIf (.pick d) s with
          | error e => rfl
          | ok s' => exact ih ops2 s'
      | pickStruct d =>
          rw [List.cons_append,
              runOps_cons_nonIf_eq (.pickStruct d) (rest ++ ops2) s
                (fun _ _ h => StackOp.noConfusion h),
              runOps_cons_nonIf_eq (.pickStruct d) rest s
                (fun _ _ h => StackOp.noConfusion h)]
          cases stepNonIf (.pickStruct d) s with
          | error e => rfl
          | ok s' => exact ih ops2 s'
      | drop =>
          rw [List.cons_append,
              runOps_cons_nonIf_eq .drop (rest ++ ops2) s
                (fun _ _ h => StackOp.noConfusion h),
              runOps_cons_nonIf_eq .drop rest s
                (fun _ _ h => StackOp.noConfusion h)]
          cases stepNonIf .drop s with
          | error e => rfl
          | ok s' => exact ih ops2 s'
      | nip =>
          rw [List.cons_append,
              runOps_cons_nonIf_eq .nip (rest ++ ops2) s
                (fun _ _ h => StackOp.noConfusion h),
              runOps_cons_nonIf_eq .nip rest s
                (fun _ _ h => StackOp.noConfusion h)]
          cases stepNonIf .nip s with
          | error e => rfl
          | ok s' => exact ih ops2 s'
      | over =>
          rw [List.cons_append,
              runOps_cons_nonIf_eq .over (rest ++ ops2) s
                (fun _ _ h => StackOp.noConfusion h),
              runOps_cons_nonIf_eq .over rest s
                (fun _ _ h => StackOp.noConfusion h)]
          cases stepNonIf .over s with
          | error e => rfl
          | ok s' => exact ih ops2 s'
      | rot =>
          rw [List.cons_append,
              runOps_cons_nonIf_eq .rot (rest ++ ops2) s
                (fun _ _ h => StackOp.noConfusion h),
              runOps_cons_nonIf_eq .rot rest s
                (fun _ _ h => StackOp.noConfusion h)]
          cases stepNonIf .rot s with
          | error e => rfl
          | ok s' => exact ih ops2 s'
      | tuck =>
          rw [List.cons_append,
              runOps_cons_nonIf_eq .tuck (rest ++ ops2) s
                (fun _ _ h => StackOp.noConfusion h),
              runOps_cons_nonIf_eq .tuck rest s
                (fun _ _ h => StackOp.noConfusion h)]
          cases stepNonIf .tuck s with
          | error e => rfl
          | ok s' => exact ih ops2 s'
      | opcode code =>
          rw [List.cons_append,
              runOps_cons_nonIf_eq (.opcode code) (rest ++ ops2) s
                (fun _ _ h => StackOp.noConfusion h),
              runOps_cons_nonIf_eq (.opcode code) rest s
                (fun _ _ h => StackOp.noConfusion h)]
          cases stepNonIf (.opcode code) s with
          | error e => rfl
          | ok s' => exact ih ops2 s'
      | placeholder i n =>
          rw [List.cons_append,
              runOps_cons_nonIf_eq (.placeholder i n) (rest ++ ops2) s
                (fun _ _ h => StackOp.noConfusion h),
              runOps_cons_nonIf_eq (.placeholder i n) rest s
                (fun _ _ h => StackOp.noConfusion h)]
          cases stepNonIf (.placeholder i n) s with
          | error e => rfl
          | ok s' => exact ih ops2 s'
      | pushCodesepIndex =>
          rw [List.cons_append,
              runOps_cons_nonIf_eq .pushCodesepIndex (rest ++ ops2) s
                (fun _ _ h => StackOp.noConfusion h),
              runOps_cons_nonIf_eq .pushCodesepIndex rest s
                (fun _ _ h => StackOp.noConfusion h)]
          cases stepNonIf .pushCodesepIndex s with
          | error e => rfl
          | ok s' => exact ih ops2 s'
      | rawBytes b =>
          rw [List.cons_append,
              runOps_cons_nonIf_eq (.rawBytes b) (rest ++ ops2) s
                (fun _ _ h => StackOp.noConfusion h),
              runOps_cons_nonIf_eq (.rawBytes b) rest s
                (fun _ _ h => StackOp.noConfusion h)]
          cases stepNonIf (.rawBytes b) s with
          | error e => rfl
          | ok s' => exact ih ops2 s'

/-! ## Cons-step note

Lean's `rfl` doesn't reduce `runOps (op :: rest) s` to its
match-on-`stepNonIf` body for an abstract `op` (the inner
match-on-`rest, s'` makes the unfolding non-definitional). Proofs
that need the cons-step shape apply `unfold runOps` followed by
`rw [stepNonIf_<op>]` and `cases` on the match alternatives — see
the verify-fuse proofs in `Stack.Peephole` for the recipe.
-/

/-! ## Wave 32 Deliverable B — per-binding SUCCESS cons-step (stack side)

The success-direction stack cons-step, stated at the BARE-opcode layer
(`Stack.Lower.binopOpcode` post-dates this module — it does not import
`Stack.Eval` — so the cons-step is keyed on the concrete emittable opcode
strings `"OP_ADD"` / `"OP_SUB"` / `"OP_MUL"` / `"OP_NEGATE"`).  When the
top two stack values are `.vBigint`, the opcode reduces (via `liftIntBin`)
to a push of the result, so `runOps (.opcode code :: rest)` UNFOLDS to
`runOps rest` on the consumed-and-pushed stack.  The per-binding op chunk
is the swap/load prefix `++ [.opcode …]`; the chunk-level packaging
`runOps (chunk ++ restOps) = runOps restOps stkSt'` is assembled by the
caller via `runOps_append` (smoke B exercises that shape).

These need ONLY the top-two operands' bigint-ness, not whole-state typing. -/

/-- `popN _ 2` on a two-deep stack returns the top two in pop-order with
the residual stack underneath.  In-module reduction (no `Stack.Sim`). -/
theorem popN_two_bigint_local
    (s : StackState) (a b : Int) (rest : List Value)
    (hStk : s.stack = .vBigint b :: .vBigint a :: rest) :
    popN s 2 = .ok ([.vBigint b, .vBigint a], { s with stack := rest }) := by
  show (match s.pop? with
        | none => Except.error (.unsupported "stack underflow")
        | some (v, s') =>
            match popN s' 1 with
            | Except.error e => Except.error e
            | Except.ok (vs, s'') => Except.ok (v :: vs, s''))
      = Except.ok ([Value.vBigint b, Value.vBigint a], { s with stack := rest })
  unfold StackState.pop?
  rw [hStk]
  rfl

/-- `liftIntBin` on a bigint top-two reduces to a push of `f a b` (with `a`
the second-from-top, `b` the top).  In-module. -/
theorem liftIntBin_bigint_local
    (s : StackState) (f : Int → Int → Value) (a b : Int) (rest : List Value)
    (hStk : s.stack = .vBigint b :: .vBigint a :: rest) :
    liftIntBin s f = .ok ({ s with stack := rest }.push (f a b)) := by
  unfold liftIntBin
  rw [popN_two_bigint_local s a b rest hStk]
  simp only [asInt?]

/-- `liftIntBinNum` on a bigint top-two reduces to a push of `f a b`, exactly
like `liftIntBin_bigint_local`.  The consensus `asNum?` coercion agrees with
`asInt?` on `vBigint` operands (`asNum?_vBigint`), so the comparison /
numeric-select opcodes wired through `liftIntBinNum` keep their bigint-operand
success behaviour bit-for-bit.  In-module. -/
theorem liftIntBinNum_bigint_local
    (s : StackState) (f : Int → Int → Value) (a b : Int) (rest : List Value)
    (hStk : s.stack = .vBigint b :: .vBigint a :: rest) :
    liftIntBinNum s f = .ok ({ s with stack := rest }.push (f a b)) := by
  unfold liftIntBinNum
  rw [popN_two_bigint_local s a b rest hStk]
  simp only [asNum?, asInt?]

/-- `liftIntUnary` on a bigint top reduces to a push of `f a`.  In-module. -/
theorem liftIntUnary_bigint_local
    (s : StackState) (f : Int → Value) (a : Int) (rest : List Value)
    (hStk : s.stack = .vBigint a :: rest) :
    liftIntUnary s f = .ok ({ s with stack := rest }.push (f a)) := by
  unfold liftIntUnary StackState.pop?
  rw [hStk]
  simp only [asNum?_vBigint]

/-- The three emittable arith opcodes each reduce to a bigint push on a
bigint top-two (`a` second-from-top, `b` top).  The pushed result is the
op applied with the source operand order (`a ⊙ b`). -/
theorem runOpcode_ADD_bigint_local
    (s : StackState) (a b : Int) (rest : List Value)
    (hStk : s.stack = .vBigint b :: .vBigint a :: rest) :
    runOpcode "OP_ADD" s = .ok ({ s with stack := rest }.push (.vBigint (a + b))) := by
  show liftIntBinNum s (fun a b => .vBigint (a + b)) = _
  exact liftIntBinNum_bigint_local s _ a b rest hStk

theorem runOpcode_SUB_bigint_local
    (s : StackState) (a b : Int) (rest : List Value)
    (hStk : s.stack = .vBigint b :: .vBigint a :: rest) :
    runOpcode "OP_SUB" s = .ok ({ s with stack := rest }.push (.vBigint (a - b))) := by
  show liftIntBinNum s (fun a b => .vBigint (a - b)) = _
  exact liftIntBinNum_bigint_local s _ a b rest hStk

theorem runOpcode_MUL_bigint_local
    (s : StackState) (a b : Int) (rest : List Value)
    (hStk : s.stack = .vBigint b :: .vBigint a :: rest) :
    runOpcode "OP_MUL" s = .ok ({ s with stack := rest }.push (.vBigint (a * b))) := by
  show liftIntBinNum s (fun a b => .vBigint (a * b)) = _
  exact liftIntBinNum_bigint_local s _ a b rest hStk

theorem runOpcode_NEGATE_bigint_local
    (s : StackState) (a : Int) (rest : List Value)
    (hStk : s.stack = .vBigint a :: rest) :
    runOpcode "OP_NEGATE" s = .ok ({ s with stack := rest }.push (.vBigint (-a))) := by
  show liftIntUnary s (fun i => .vBigint (-i)) = _
  exact liftIntUnary_bigint_local s _ a rest hStk

/-- The result `Int` of an emittable arith binOpcode on a bigint top-two
(`a` second-from-top, `b` top).  Stated on the OPCODE string so it sits in
`Stack.Eval` (the surface-level `op` is mapped to the opcode by the caller
via `Stack.Lower.binopOpcode`). -/
def binOpcodeResultInt (code : String) (a b : Int) : Int :=
  match code with
  | "OP_ADD" => a + b
  | "OP_SUB" => a - b
  | "OP_MUL" => a * b
  | _        => 0

/-- An emittable arith binOpcode reduces to a push of `binOpcodeResultInt`
on a bigint top-two.  Folds the three opcode-specific reductions. -/
theorem runOpcode_binOpcode_bigint_local
    (code : String) (s : StackState) (a b : Int) (rest : List Value)
    (hCode : code = "OP_ADD" ∨ code = "OP_SUB" ∨ code = "OP_MUL")
    (hStk : s.stack = .vBigint b :: .vBigint a :: rest) :
    runOpcode code s
      = .ok ({ s with stack := rest }.push (.vBigint (binOpcodeResultInt code a b))) := by
  rcases hCode with h | h | h <;> subst h
  · exact runOpcode_ADD_bigint_local s a b rest hStk
  · exact runOpcode_SUB_bigint_local s a b rest hStk
  · exact runOpcode_MUL_bigint_local s a b rest hStk

/-- **Wave 32 Deliverable B — stack binOpcode SUCCESS cons-step.**

For an emittable arith opcode `code ∈ {OP_ADD, OP_SUB, OP_MUL}` whose top
two stack values are `.vBigint b` (top) and `.vBigint a`, `runOps` of the
opcode cons advances by exactly one binding: it equals `runOps` of `stkRest`
on the state with the two operands consumed and the bigint result pushed. -/
theorem runOps_binopOpcode_bigint_cons_step
    (code : String) (stkRest : List StackOp) (s : StackState)
    (a b : Int) (rest : List Value)
    (hCode : code = "OP_ADD" ∨ code = "OP_SUB" ∨ code = "OP_MUL")
    (hStk : s.stack = .vBigint b :: .vBigint a :: rest) :
    runOps (.opcode code :: stkRest) s
      = runOps stkRest
          ({ s with stack := rest }.push (.vBigint (binOpcodeResultInt code a b))) := by
  rw [runOps_cons_nonIf_eq (.opcode code) stkRest s
        (fun _ _ h => StackOp.noConfusion h), stepNonIf_opcode,
      runOpcode_binOpcode_bigint_local code s a b rest hCode hStk]

/-- **Wave 32 Deliverable B (unary peer) — stack unaryOpcode SUCCESS
cons-step (`OP_NEGATE`).** -/
theorem runOps_unaryOpcode_bigint_cons_step
    (stkRest : List StackOp) (s : StackState)
    (a : Int) (rest : List Value)
    (hStk : s.stack = .vBigint a :: rest) :
    runOps (.opcode "OP_NEGATE" :: stkRest) s
      = runOps stkRest ({ s with stack := rest }.push (.vBigint (-a))) := by
  rw [runOps_cons_nonIf_eq (.opcode "OP_NEGATE") stkRest s
        (fun _ _ h => StackOp.noConfusion h), stepNonIf_opcode,
      runOpcode_NEGATE_bigint_local s a rest hStk]

/-- **Wave 32 — MANDATORY smoke B.** A concrete per-binding op chunk
`[.swap, .opcode "OP_ADD"]` (a swap-prefix chunk in the wave-27/28 shape)
followed by trailing ops, on a bigint top-two, reduces by exactly one
binding via `runOps_append` + the cons-step.  Concretely: stack `[3, 4, 9]`
(top `3`), the swap yields `[4, 3, 9]`, `OP_ADD` consumes the top two and
pushes `4 + 3 = 7`, leaving `[7, 9]`; a trailing `OP_NEGATE` then negates
to `[-7, 9]`.  This exercises the chunk-`++`-rest packaging the glue uses. -/
theorem wave32_stack_cons_step_smoke :
    runOps
        ([StackOp.swap, StackOp.opcode "OP_ADD"] ++ [StackOp.opcode "OP_NEGATE"])
        ({ stack := [.vBigint 3, .vBigint 4, .vBigint 9] } : StackState)
      = .ok ({ stack := [.vBigint (-7), .vBigint 9] } : StackState) := by
  rw [runOps_append]
  -- Run the swap-prefix chunk: swap then OP_ADD.
  have hChunk :
      runOps [StackOp.swap, StackOp.opcode "OP_ADD"]
          ({ stack := [.vBigint 3, .vBigint 4, .vBigint 9] } : StackState)
        = .ok ({ stack := [.vBigint 7, .vBigint 9] } : StackState) := by
    rw [runOps_cons_nonIf_eq StackOp.swap [StackOp.opcode "OP_ADD"]
          ({ stack := [.vBigint 3, .vBigint 4, .vBigint 9] } : StackState)
          (fun _ _ h => StackOp.noConfusion h), stepNonIf_swap]
    show runOps [StackOp.opcode "OP_ADD"]
        ({ stack := [.vBigint 4, .vBigint 3, .vBigint 9] } : StackState) = _
    rw [runOps_binopOpcode_bigint_cons_step "OP_ADD" []
          ({ stack := [.vBigint 4, .vBigint 3, .vBigint 9] } : StackState) 3 4 [.vBigint 9]
          (Or.inl rfl) rfl]
    simp only [binOpcodeResultInt, runOps_nil, StackState.push]
    rfl
  rw [hChunk]
  -- Run the trailing OP_NEGATE via the unary cons-step.
  show runOps [StackOp.opcode "OP_NEGATE"]
      ({ stack := [.vBigint 7, .vBigint 9] } : StackState) = _
  rw [runOps_unaryOpcode_bigint_cons_step []
        ({ stack := [.vBigint 7, .vBigint 9] } : StackState)
        7 [.vBigint 9] rfl]
  simp only [runOps_nil, StackState.push]

/-- Convenience: run a program's named method against an initial state. -/
def runMethod (p : StackProgram) (methodName : String) (initial : StackState) :
    EvalResult StackState :=
  runOps (p.bodyOf methodName) initial

end Eval
end RunarVerification.Stack
