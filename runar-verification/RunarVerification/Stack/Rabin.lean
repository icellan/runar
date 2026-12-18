import RunarVerification.Stack.Syntax
import RunarVerification.Stack.Lower
import RunarVerification.Stack.Eval
import RunarVerification.Crypto.Spec

/-!
# Rabin signature verifier codegen — Phase B10 (port of
`packages/runar-compiler/src/passes/rabin-codegen.ts` ⇒ `emitVerifyRabinSig`)

Rabin signature verification checks the modular identity
`(sig² + padding) mod pubKey == SHA256(msg)` using a fixed 34-op
script body.

BUG-010 (see `_review/BUG-010-rfc.md`) added a 5-opcode `OP_WITHIN`
range check enforcing `0 ≤ padding < 65536` on-chain, closing the forgery
exploit documented in `_review/BUG-004-finding.md`. It is modelled here as
of 2026-08-16 — `rabinBodyOps` is the 34-op body (as of F-368), and
`runOps_rabinBodyOps_eq` carries the two bounds as hypotheses and consumes
them at the `OP_VERIFY` step (outside the range the gate evaluates FALSE
and the run is `.error .assertFailed`, which IS the intended behaviour).
That closed the `oracle-price` divergence in `PipelineGolden`'s
`lowerDivergencePending`.

Mirrors the TypeScript reference one-to-one. The dispatch arm in
`Stack.Lower` (`lowerVerifyRabinSigOpsLive`) brings the four args to the
top of the stack via `loadRefOperand` (consume on last use, modulo the
repeated-operand gate over `[msg, sig, padding, pubKey]`) — yielding the
layout `bottom→top: msg sig padding pubKey` — and then splices the body
defined here.

## Entry / exit shape

* On entry (after the four args have been loaded):
  `bottom→top: ..., msg, sig, padding, pubKey`  (`pubKey` = TOS)
* On exit: `bottom→top: ..., bool`  (`true` on a valid Rabin signature)

The body is the fixed 34-op sequence

  `<0x00> OP_CAT OP_BIN2NUM`                  (pubKey as unsigned, F-144)
  `OP_SWAP`
  `<0x00> OP_CAT OP_BIN2NUM`                  (padding as unsigned, F-144)
  `OP_DUP OP_0 <65536> OP_WITHIN OP_VERIFY`   (BUG-010 padding gate)
  `OP_ROT`
  `<0x00> OP_CAT OP_BIN2NUM`                  (sig as unsigned, F-144)
  `OP_DUP OP_3 OP_PICK OP_LESSTHAN OP_VERIFY` (sig < pubKey, F-368)
  `OP_DUP OP_MUL OP_ADD OP_OVER OP_MOD`
  `OP_ROT OP_SHA256 <0x00> OP_CAT OP_BIN2NUM`
  `OP_ROT OP_MOD OP_NUMEQUAL`                 (digest mod pubKey, F-047)

## Source of truth

* `emitVerifyRabinSig` at
  `packages/runar-compiler/src/passes/rabin-codegen.ts:37-48`
* `lowerVerifyRabinSig` at
  `packages/runar-compiler/src/passes/05-stack-lower.ts:3992` (dispatcher)
* Cross-validated against `compilers/go`, `compilers/rust`,
  `compilers/python`, `compilers/zig`, `compilers/ruby`, `compilers/java`
  via the conformance suite (`conformance/runner/runner.ts`).
* Lean lowering helper:
  `RunarVerification.Stack.lowerVerifyRabinSigOpsLive` at
  `RunarVerification/Stack/Lower.lean:1171-1198`.
-/

namespace RunarVerification.Stack
namespace Rabin

open RunarVerification.Stack
open RunarVerification.Stack.Lower
open RunarVerification.Stack.Eval
open RunarVerification.ANF.Eval (Value)

/-! ## Tiny aliases (mirroring `wOpc`/`wPushI` in `Stack.Wots`). -/

@[inline] def rOpc (s : String) : StackOp := .opcode s

/-! ## Body opcode sequence

Mirrors the TS `emitVerifyRabinSig` callback sequence exactly
(`rabin-codegen.ts:37-48`). The stack effect of each step (with the
top of the stack on the right) is:

```
entry: msg sig padding pubKey
  OP_SWAP   ⇒ msg sig pubKey padding
  OP_DUP    ⇒ msg sig pubKey padding padding
  OP_0      ⇒ msg sig pubKey padding padding 0
  <65536>   ⇒ msg sig pubKey padding padding 0 65536
  OP_WITHIN ⇒ msg sig pubKey padding (0 ≤ padding < 65536)
  OP_VERIFY ⇒ msg sig pubKey padding          (aborts if out of range)
  OP_ROT    ⇒ msg pubKey padding sig
  OP_DUP    ⇒ msg pubKey padding sig sig
  OP_MUL    ⇒ msg pubKey padding sig²
  OP_ADD    ⇒ msg pubKey (sig²+padding)
  OP_SWAP   ⇒ msg (sig²+padding) pubKey
  OP_MOD    ⇒ msg ((sig²+padding) mod pubKey)
  OP_SWAP   ⇒ ((sig²+padding) mod pubKey) msg
  OP_SHA256 ⇒ ((sig²+padding) mod pubKey) SHA256(msg)
  OP_EQUAL  ⇒ bool
```
-/

/-- The 34-op Rabin verification body emitted *after* the four args
have been loaded by `loadRefLive`. Mirrors the body section of
`Stack.lowerVerifyRabinSigOpsLive` one-to-one, which in turn mirrors
`emitVerifyRabinSig` (`packages/runar-compiler/src/passes/rabin-codegen.ts:53-70`).
-/
def rabinBodyOps : List StackOp :=
  -- F-144: read pubKey as an UNSIGNED little-endian integer (append a 0x00
  -- sign byte, collapse with OP_BIN2NUM). A raw unsigned push keeps its
  -- unsigned value; a non-negative Script number is unchanged.
  [ .push (.bytes (ByteArray.mk #[0x00]))
  , rOpc "OP_CAT"
  , rOpc "OP_BIN2NUM"
  , .swap
  -- F-144: padding as unsigned.
  , .push (.bytes (ByteArray.mk #[0x00]))
  , rOpc "OP_CAT"
  , rOpc "OP_BIN2NUM"
  -- BUG-010 padding range check: assert `0 ≤ padding < 65536`
  -- (`rabin-codegen.ts:54-60`). Without it a spender can supply a padding
  -- large enough to force `sig² + padding` past the modulus and forge a
  -- residue, so this is a consensus-relevant gate, not a sanity check.
  , .dup
  , .push (.bigint 0)
  , .push (.bigint Lower.rabinPaddingLimit)
  , rOpc "OP_WITHIN"
  , rOpc "OP_VERIFY"
  , .rot
  -- F-144: sig as unsigned.
  , .push (.bytes (ByteArray.mk #[0x00]))
  , rOpc "OP_CAT"
  , rOpc "OP_BIN2NUM"
  -- F-368: canonical-signature gate `sig < pubKey` (`rabin-codegen.ts`).
  -- `(sig + k·n)² ≡ sig² (mod n)`, so without it `sig + n` is a malleated
  -- re-encoding of an honest spend. `sig ≥ 0` already holds after the F-144
  -- normalization (the appended 0x00 clears the sign bit).
  , .dup
  , .push (.bigint 3)
  , rOpc "OP_PICK"
  , rOpc "OP_LESSTHAN"
  , rOpc "OP_VERIFY"
  , .dup
  , rOpc "OP_MUL"
  , rOpc "OP_ADD"
  -- F-047: `.over` (not `.swap`) keeps pubKey for the digest reduction.
  , .over
  , rOpc "OP_MOD"
  , .rot
  , rOpc "OP_SHA256"
  -- BUG-011 digest-encoding normalization (`rabin-codegen.ts`). `OP_MOD` leaves
  -- a MINIMAL Script number, which carries a trailing 0x00 sign byte whenever
  -- the digest's most-significant byte has its high bit set (~50% of messages),
  -- while `OP_SHA256` pushes exactly 32 raw bytes. The old `OP_EQUAL` was a
  -- BYTE compare and refused about half of all honest signatures on a real
  -- consensus VM. Append an explicit sign byte, collapse to minimal form, and
  -- compare NUMERICALLY.
  , .push (.bytes (ByteArray.mk #[0x00]))
  , rOpc "OP_CAT"
  , rOpc "OP_BIN2NUM"
  -- F-047: reduce the digest mod pubKey (`SHA256(msg) mod n`), matching every
  -- off-chain verifier.
  , .rot
  , rOpc "OP_MOD"
  , rOpc "OP_NUMEQUAL"
  ]

/-! ## Codegen bridge

The lowering helper `lowerVerifyRabinSigOpsLive` emits, in order:
the four `loadRefLive` blocks for `msg / sig / padding / pubKey`,
followed by the body defined above. The theorem below pins the
suffix of the emitted op-list to `rabinBodyOps`, which is the
load-bearing fact for any future `runOps`-level reasoning.
-/

/-- The 34-op body emitted by `lowerVerifyRabinSigOpsLive` is
byte-identical to `rabinBodyOps`. The four leading `loadRefOperand`
blocks (operand-gated over `[msg, sig, padding, pubKey]`) are
quotiented out by `arg loaders` — they are pure ref-loads that vary
only with the runtime stack map.

This is provable by `rfl` because both sides are constructed by
the same concrete `++` of literal op lists in `Stack/Lower.lean`. -/
theorem lowerVerifyRabinSigOpsLive_body
    (sm : StackMap) (bn : String) (msg sig padding pubKey : String)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (outerProtected : List String) :
    (lowerVerifyRabinSigOpsLive sm bn msg sig padding pubKey
        currentIndex lastUses outerProtected).fst
      = (loadRefOperand sm msg [msg, sig, padding, pubKey]
            currentIndex lastUses outerProtected).fst
        ++ (loadRefOperand
              (loadRefOperand sm msg [msg, sig, padding, pubKey]
                currentIndex lastUses outerProtected).snd
              sig [msg, sig, padding, pubKey]
              currentIndex lastUses outerProtected).fst
        ++ (loadRefOperand
              (loadRefOperand
                (loadRefOperand sm msg [msg, sig, padding, pubKey]
                  currentIndex lastUses outerProtected).snd
                sig [msg, sig, padding, pubKey]
                currentIndex lastUses outerProtected).snd
              padding [msg, sig, padding, pubKey]
              currentIndex lastUses outerProtected).fst
        ++ (loadRefOperand
              (loadRefOperand
                (loadRefOperand
                  (loadRefOperand sm msg [msg, sig, padding, pubKey]
                    currentIndex lastUses outerProtected).snd
                  sig [msg, sig, padding, pubKey]
                  currentIndex lastUses outerProtected).snd
                padding [msg, sig, padding, pubKey]
                currentIndex lastUses outerProtected).snd
              pubKey [msg, sig, padding, pubKey]
              currentIndex lastUses outerProtected).fst
        ++ rabinBodyOps := by
  rfl

/-- The body is exactly 34 opcodes long (10 + BUG-010's 5-opcode gate
+ BUG-011's 4-opcode digest normalization, less the `OP_EQUAL` that
`OP_NUMEQUAL` replaced, + F-047's 2-opcode digest reduction + F-144's
three 3-opcode operand normalizations + F-368's 5-opcode `sig < pubKey`
gate). -/
theorem rabinBodyOps_length : rabinBodyOps.length = 34 := rfl

/-! ## Codegen-to-spec equivalence (theorem, Phase B10)

Running `rabinBodyOps` on a stack whose top four elements are
`msg, sig, padding, pubKey` (bottom→top, `pubKey` = TOS) yields
`Crypto.Spec.verifyRabinSig_spec msg sig padding pubKey` on top of
the stack with the other state components untouched.

The theorem is discharged by a 15-step opcode-by-opcode reduction
against `Stack.Eval.runOps`. The terminal `OP_EQUAL` step lands in
the int↔bytes coercion arm widened in **B10-prep** (see
`Stack/Eval.lean#runOpcode "OP_EQUAL"`) — `(sig² + padding) mod
pubKey` lives as a `.vBigint`, the SHA-256 digest of `msg` lives as
a `.vBytes`, and the new arm compares the canonical `encodeMinimalLE`
encoding of the integer against the digest bytes. This matches
`verifyRabinSig_spec` exactly.

The proof takes `pubKey ≠ 0` and BUG-010's `0 ≤ padding < 65536` as
*input-side* domain facts (per `PATH2_PLAN.md §2.1` — input invariants
are allowed, conclusion-restating hypotheses are not). `OP_MOD` errors
on a zero divisor and the padding gate's `OP_VERIFY` errors outside the
range, so both side conditions keep the runtime reduction inside the
`.ok` branch. Real Rabin pubKeys are large RSA-like moduli, and the
padding bounds are exactly what the on-chain gate enforces, so neither
restriction weakens the claim: a padding outside `[0, 65536)` is
*supposed* to abort the script, and that is the behaviour BUG-010 added. -/

namespace Internal

/-! ### Local opcode-reduction helpers

Re-derived inline (rather than importing `Stack.Sim`) so the proof
stays self-contained inside `Stack/Rabin.lean`. Mirrors the
`HashOps.lean` idiom for Phase B primitives. -/

/-- `popN s 2` on a 2-element prefix. -/
private theorem popN_two_local
    (s : StackState) (b a : Value) (rest : List Value)
    (hStk : s.stack = b :: a :: rest) :
    popN s 2 = Except.ok ([b, a], { s with stack := rest }) := by
  unfold popN StackState.pop?
  rw [hStk]
  simp only [popN, StackState.pop?]

/-- `applySwap` on a 2-element prefix. -/
private theorem applySwap_cons
    (s : StackState) (b a : Value) (rest : List Value)
    (hStk : s.stack = b :: a :: rest) :
    applySwap s = Except.ok { s with stack := a :: b :: rest } := by
  unfold applySwap
  rw [hStk]

/-- `applyOver` on a 2-element prefix. -/
private theorem applyOver_cons
    (s : StackState) (a b : Value) (rest : List Value)
    (hStk : s.stack = a :: b :: rest) :
    applyOver s = Except.ok { s with stack := b :: a :: b :: rest } := by
  unfold applyOver
  rw [hStk]

/-- `applyRot` on a 3-element prefix. -/
private theorem applyRot_cons
    (s : StackState) (a b c : Value) (rest : List Value)
    (hStk : s.stack = a :: b :: c :: rest) :
    applyRot s = Except.ok { s with stack := c :: a :: b :: rest } := by
  unfold applyRot
  rw [hStk]

/-- `applyDup` on a 1-element prefix. -/
private theorem applyDup_cons
    (s : StackState) (v : Value) (rest : List Value)
    (hStk : s.stack = v :: rest) :
    applyDup s = Except.ok { s with stack := v :: v :: rest } := by
  unfold applyDup
  rw [hStk]
  -- After the match reduces, the body is `Except.ok (s.push v)`; unfold
  -- `push` and substitute `hStk` again so `s.stack` becomes `v :: rest`.
  show Except.ok (s.push v) = _
  unfold StackState.push
  rw [hStk]

/-- `OP_MUL` on a 2-int prefix: pushes `a * b`. -/
private theorem runOpcode_MUL_intInt
    (s : StackState) (a b : Int) (rest : List Value)
    (hStk : s.stack = .vBigint b :: .vBigint a :: rest) :
    runOpcode "OP_MUL" s
    = Except.ok ({ s with stack := rest }.push (.vBigint (a * b))) := by
  have h : runOpcode "OP_MUL" s
      = liftIntBinNum s (fun a b => .vBigint (a * b)) := rfl
  rw [h]
  unfold liftIntBinNum
  rw [popN_two_local s _ _ rest hStk]
  simp [asNum?, asInt?]

/-- `OP_ADD` on a 2-int prefix: pushes `a + b`. -/
private theorem runOpcode_ADD_intInt
    (s : StackState) (a b : Int) (rest : List Value)
    (hStk : s.stack = .vBigint b :: .vBigint a :: rest) :
    runOpcode "OP_ADD" s
    = Except.ok ({ s with stack := rest }.push (.vBigint (a + b))) := by
  have h : runOpcode "OP_ADD" s
      = liftIntBinNum s (fun a b => .vBigint (a + b)) := rfl
  rw [h]
  unfold liftIntBinNum
  rw [popN_two_local s _ _ rest hStk]
  simp [asNum?, asInt?]

/-- `OP_MOD` def-equation (local copy). -/
private theorem runOpcode_MOD_def_local (s : StackState) :
    runOpcode "OP_MOD" s =
      (match popN s 2 with
       | .error e => .error e
       | .ok (vs, s') =>
           match vs with
           | [b, a] =>
               match asNum? a, asNum? b with
               | some ai, some bi =>
                   if bi == 0 then .error .divByZero
                   else .ok (s'.push (.vBigint (Int.tmod ai bi)))
               | _, _ => .error (.typeError "OP_MOD expects ints")
           | _ => .error (.unsupported "OP_MOD popN bug")) := rfl

private theorem toList_loop_eq_local (bs : ByteArray) :
    ∀ (k i : Nat) (acc : List UInt8),
      bs.size - i = k →
      ByteArray.toList.loop bs i acc = acc.reverse ++ bs.data.toList.drop i := by
  intro k
  induction k with
  | zero =>
      intro i acc hk
      have hi : bs.size ≤ i := by omega
      unfold ByteArray.toList.loop
      rw [if_neg (Nat.not_lt.mpr hi)]
      have hlen : bs.data.toList.length ≤ i := hi
      rw [List.drop_eq_nil_of_le hlen, List.append_nil]
  | succ k ih =>
      intro i acc hk
      have hi : i < bs.size := by omega
      unfold ByteArray.toList.loop
      rw [if_pos hi, ih (i + 1) (bs.get! i :: acc) (by omega)]
      have hi' : i < bs.data.size := hi
      have hidx : i < bs.data.toList.length := hi
      have hgetEq : bs.get! i = bs.data.toList[i]'hidx := by
        show bs.data[i]! = _
        rw [getElem!_pos bs.data i hi', Array.getElem_toList hi']
      rw [List.drop_eq_getElem_cons hidx, ← hgetEq, List.reverse_cons, List.append_assoc]
      rfl

private theorem decodeMinimalLE_append_zero_nonneg (bs : ByteArray) :
    0 ≤ decodeMinimalLE (bs ++ ByteArray.mk #[0x00]) := by
  unfold decodeMinimalLE
  have hL : (bs ++ ByteArray.mk #[0x00]).toList = bs.toList ++ [0x00] := by
    have h1 : (bs ++ ByteArray.mk #[0x00]).toList = (bs ++ ByteArray.mk #[0x00]).data.toList := by
      unfold ByteArray.toList
      simpa using toList_loop_eq_local (bs ++ ByteArray.mk #[0x00]) (bs ++ ByteArray.mk #[0x00]).size 0 [] (by omega)
    have h2 : bs.toList = bs.data.toList := by
      unfold ByteArray.toList
      simpa using toList_loop_eq_local bs bs.size 0 [] (by omega)
    rw [h1, h2]
    exact ByteArray.toList_data_append
  rw [hL]
  dsimp only
  rw [List.reverse_append]
  simp only [List.reverse_cons, List.reverse_nil, List.nil_append, List.cons_append]
  have hSign : decide ((0 : UInt8) &&& 128 ≠ 0) = false := by decide
  simp only [hSign, Bool.false_eq_true, ↓reduceIte]
  exact Int.natCast_nonneg _

/-- `OP_MOD` on a 2-int non-negative prefix with non-zero divisor: pushes `a % b`. -/
private theorem runOpcode_MOD_intInt_nonzero
    (s : StackState) (a b : Int) (rest : List Value)
    (hStk : s.stack = .vBigint b :: .vBigint a :: rest)
    (hNonzero : b ≠ 0) (ha : 0 ≤ a) :
    runOpcode "OP_MOD" s
    = Except.ok ({ s with stack := rest }.push (.vBigint (a % b))) := by
  rw [runOpcode_MOD_def_local]
  rw [popN_two_local s _ _ rest hStk]
  simp [hNonzero, Int.tmod_eq_emod_of_nonneg ha]

/-- `popN s 3` on a 3-element prefix. -/
private theorem popN_three_local
    (s : StackState) (c b a : Value) (rest : List Value)
    (hStk : s.stack = c :: b :: a :: rest) :
    popN s 3 = Except.ok ([c, b, a], { s with stack := rest }) := by
  unfold popN StackState.pop?
  rw [hStk]
  simp only [popN, StackState.pop?]

/-- `OP_WITHIN` def-equation (local copy). -/
private theorem runOpcode_WITHIN_def_local (s : StackState) :
    runOpcode "OP_WITHIN" s =
      (match popN s 3 with
       | .error e => .error e
       | .ok (vs, s') =>
           match vs with
           | [hi, lo, x] =>
               match asNum? x, asNum? lo, asNum? hi with
               | some xi, some li, some hii =>
                   .ok (s'.push (.vBool (decide (li ≤ xi ∧ xi < hii))))
               | _, _, _ => .error (.typeError "OP_WITHIN expects ints")
           | _ => .error (.unsupported "OP_WITHIN popN bug")) := rfl

/-- `OP_WITHIN` on a 3-int prefix (`hi` = TOS, then `lo`, then `x`):
pushes `lo ≤ x < hi`. -/
private theorem runOpcode_WITHIN_ints
    (s : StackState) (x lo hi : Int) (rest : List Value)
    (hStk : s.stack = .vBigint hi :: .vBigint lo :: .vBigint x :: rest) :
    runOpcode "OP_WITHIN" s
    = Except.ok ({ s with stack := rest }.push
        (.vBool (decide (lo ≤ x ∧ x < hi)))) := by
  rw [runOpcode_WITHIN_def_local]
  rw [popN_three_local s _ _ _ rest hStk]
  simp [asNum?, asInt?]

/-- `OP_VERIFY` on a TRUE boolean: pops it and continues. The `.vBool false`
case is `.error .assertFailed`, which is exactly why the padding bounds have
to be hypotheses of `runOps_rabinBodyOps_eq`. -/
private theorem runOpcode_VERIFY_true
    (s : StackState) (rest : List Value)
    (hStk : s.stack = .vBool true :: rest) :
    runOpcode "OP_VERIFY" s = Except.ok { s with stack := rest } := by
  have h : runOpcode "OP_VERIFY" s =
      (match s.pop? with
       | none => .error (.unsupported "OP_VERIFY: empty stack")
       | some (v, s') =>
           match asBool? v with
           | some true  => .ok s'
           | some false => .error .assertFailed
           | none       => .error (.typeError "OP_VERIFY: non-bool")) := rfl
  rw [h]
  unfold StackState.pop?
  rw [hStk]
  simp only [asBool?]

/-- `OP_CAT` on a 2-bytes prefix: pushes `a ++ b`. Local mirror of
`Sim.runOpcode_CAT_bytesBytes` — `Stack.Sim` is not in this file's import
closure, which is why every opcode lemma in this module is restated locally. -/
private theorem runOpcode_CAT_bytes
    (s : StackState) (a b : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes b :: .vBytes a :: rest) :
    runOpcode "OP_CAT" s
    = Except.ok ({ s with stack := rest }.push (.vBytes (a ++ b))) := by
  have h : runOpcode "OP_CAT" s
      = liftBytesBin s (fun a b => .vBytes (a ++ b)) := rfl
  rw [h]
  unfold liftBytesBin
  rw [popN_two_local s _ _ rest hStk]
  simp [asBytes?]

/-- `OP_BIN2NUM` on a bytes top: pushes `decodeMinimalLE b`. This is the step
that makes the BUG-011 comparison NUMERIC — the digest bytes are read as a
minimal Script number, so the sign byte `encodeMinimalLE` may carry no longer
decides the result. -/
private theorem runOpcode_BIN2NUM_bytesLocal
    (s : StackState) (b : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes b :: rest) :
    runOpcode "OP_BIN2NUM" s
    = Except.ok ({ s with stack := rest }.push (.vBigint (decodeMinimalLE b))) := by
  -- OP_BIN2NUM is INLINED in `runOpcode` (Eval.lean:646) rather than routed
  -- through `liftBytesUnary`, so this unfolds the match directly.
  show (match s.pop? with
        | none => _
        | some (v, s') =>
            match asBytes? v with
            | some b => Except.ok (s'.push (.vBigint (decodeMinimalLE b)))
            | none => _) = _
  unfold StackState.pop?
  rw [hStk]
  rfl

/-- `OP_LESSTHAN` on a 2-int prefix: pushes `decide (a < b)` (`b` = TOS). -/
private theorem runOpcode_LESSTHAN_ints
    (s : StackState) (a b : Int) (rest : List Value)
    (hStk : s.stack = .vBigint b :: .vBigint a :: rest) :
    runOpcode "OP_LESSTHAN" s
    = Except.ok ({ s with stack := rest }.push (.vBool (decide (a < b)))) := by
  have h : runOpcode "OP_LESSTHAN" s
      = liftIntBinNum s (fun a b => .vBool (decide (a < b))) := rfl
  rw [h]
  unfold liftIntBinNum
  rw [popN_two_local s _ _ rest hStk]
  simp

/-- `<3> OP_PICK` (parsed-bytecode form): pops the depth 3 and copies the
element at depth 3 of the remaining stack to the top. -/
private theorem runOpcode_PICK_three
    (s : StackState) (a b c d : Value) (rest : List Value)
    (hStk : s.stack = .vBigint 3 :: a :: b :: c :: d :: rest) :
    runOpcode "OP_PICK" s
    = Except.ok { s with stack := d :: a :: b :: c :: d :: rest } := by
  show (match s.pop? with
        | none => _
        | some (v, s') =>
            match asNonNegativeNat? v with
            | some d => applyPick s' d
            | none => _) = _
  unfold StackState.pop?
  rw [hStk]
  simp only [asNonNegativeNat?, asInt?]
  unfold applyPick StackState.push
  simp

/-- `OP_NUMEQUAL` on a 2-int prefix: pushes `decide (a = b)`. -/
private theorem runOpcode_NUMEQUAL_ints
    (s : StackState) (a b : Int) (rest : List Value)
    (hStk : s.stack = .vBigint b :: .vBigint a :: rest) :
    runOpcode "OP_NUMEQUAL" s
    = Except.ok ({ s with stack := rest }.push (.vBool (decide (a = b)))) := by
  have h : runOpcode "OP_NUMEQUAL" s
      = liftIntBinNum s (fun a b => .vBool (decide (a = b))) := rfl
  rw [h]
  unfold liftIntBinNum
  rw [popN_two_local s _ _ rest hStk]
  simp [asInt?]

/-- `OP_SHA256` on a 1-bytes prefix. -/
private theorem runOpcode_SHA256_bytes
    (s : StackState) (bs : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes bs :: rest) :
    runOpcode "OP_SHA256" s
    = Except.ok ({ s with stack := rest }.push
              (.vBytes (RunarVerification.ANF.Eval.Crypto.sha256 bs))) := by
  have h : runOpcode "OP_SHA256" s
      = liftBytesNumUnary s
          (fun b => .vBytes (RunarVerification.ANF.Eval.Crypto.sha256 b)) := rfl
  rw [h]
  unfold liftBytesNumUnary StackState.pop?
  rw [hStk]
  rfl

/-- `OP_EQUAL` def-equation (local copy of the body widened in B10-prep). -/
private theorem runOpcode_EQUAL_def_local (s : StackState) :
    runOpcode "OP_EQUAL" s =
      (match popN s 2 with
       | .error e => .error e
       | .ok (vs, s') =>
           match vs with
           | [b, a] =>
               let eq := match asBytes? a, asBytes? b with
                 | some ab, some bb => decide (ab.toList = bb.toList)
                 | _, _ =>
                     match asInt? a, asInt? b with
                     | some ai, some bi => decide (ai = bi)
                     | _, _ =>
                         match asInt? a, asBytes? b with
                         | some ai, some bb =>
                             decide ((encodeMinimalLE ai).toList = bb.toList)
                         | _, _ =>
                             match asBytes? a, asInt? b with
                             | some ab, some bi =>
                                 decide (ab.toList = (encodeMinimalLE bi).toList)
                             | _, _ => false
               .ok (s'.push (.vBool eq))
           | _ => .error (.unsupported "OP_EQUAL popN bug")) := rfl

/-- The OP_EQUAL coercion cascade, specialized to operand `a = .vBigint x`
(the modular residue) and `b = .vBytes h` (the SHA-256 digest), still collapses
to `decide (encodeMinimalLE x = h)` under the Bitcoin-faithful
`asBytes? (vBigint 0) = some empty`.  For `x = 0` the leading bytes/bytes branch
fires (`empty = h`) and `encodeMinimalLE 0 = empty` makes it agree; for `x ≠ 0`
control falls through the (now-`none`) `asBytes? a` exactly as in B10-prep. -/
private theorem equal_intBytes_cascade (x : Int) (h : ByteArray) :
    (match asBytes? (.vBigint x), asBytes? (.vBytes h) with
     | some ab, some bb => decide (ab.toList = bb.toList)
     | _, _ =>
         match asInt? (.vBigint x), asInt? (.vBytes h) with
         | some ai, some bi => decide (ai = bi)
         | _, _ =>
             match asInt? (.vBigint x), asBytes? (.vBytes h) with
             | some ai, some bb =>
                 decide ((encodeMinimalLE ai).toList = bb.toList)
             | _, _ =>
                 match asBytes? (.vBigint x), asInt? (.vBytes h) with
                 | some ab, some bi =>
                     decide (ab.toList = (encodeMinimalLE bi).toList)
                 | _, _ => false)
    = decide ((encodeMinimalLE x).toList = h.toList) := by
  by_cases hx : x = 0
  · subst hx
    simp only [asBytes?, encodeMinimalLE_zero, ByteArray.toList_empty]
  · rw [asBytes?_vBigint_ne_zero hx]
    simp only [asBytes?, asInt?]

/-- The terminal `OP_EQUAL` step in the Rabin body: comparing
`.vBytes h` (TOS, the SHA-256 digest) against `.vBigint x` (the
modular residue) reduces to the int↔bytes coercion arm widened in
B10-prep — `encodeMinimalLE x` is compared bytewise against `h`. -/
private theorem runOpcode_EQUAL_intBytes
    (s : StackState) (x : Int) (h : ByteArray)
    (rest : List Value)
    (hStk : s.stack = .vBytes h :: .vBigint x :: rest) :
    runOpcode "OP_EQUAL" s
    = Except.ok ({ s with stack := rest }.push
              (.vBool (decide
                ((encodeMinimalLE x).toList = h.toList)))) := by
  rw [runOpcode_EQUAL_def_local]
  rw [popN_two_local s _ _ rest hStk]
  simp only []
  rw [equal_intBytes_cascade x h]

/-! ### `runOps` cons reduction for the Rabin body

Each Rabin opcode is non-`.ifOp`, so `runOps (op :: rest) s` reduces
via `runOps_cons_nonIf_eq` to `match stepNonIf op s with ...`. -/

private theorem notIfOp_swap : ∀ thn els, (StackOp.swap : StackOp) ≠ .ifOp thn els := by
  intro thn els h; cases h

private theorem notIfOp_rot : ∀ thn els, (StackOp.rot : StackOp) ≠ .ifOp thn els := by
  intro thn els h; cases h

private theorem notIfOp_dup : ∀ thn els, (StackOp.dup : StackOp) ≠ .ifOp thn els := by
  intro thn els h; cases h

private theorem notIfOp_over : ∀ thn els, (StackOp.over : StackOp) ≠ .ifOp thn els := by
  intro thn els h; cases h

private theorem notIfOp_opcode (code : String) :
    ∀ thn els, (StackOp.opcode code : StackOp) ≠ .ifOp thn els := by
  intro thn els h; cases h

private theorem notIfOp_push (v : PushVal) :
    ∀ thn els, (StackOp.push v : StackOp) ≠ .ifOp thn els := by
  intro thn els h; cases h

/-- `stepNonIf .rot s = applyRot s` (`stepNonIf` is defined by cases on the
constructor; the `.rot` arm immediately delegates to `applyRot`). -/
private theorem stepNonIf_rot (s : StackState) :
    stepNonIf .rot s = applyRot s := rfl

/-- `stepNonIf .over s = applyOver s` (same shape as `stepNonIf_rot`). -/
private theorem stepNonIf_over (s : StackState) :
    stepNonIf .over s = applyOver s := rfl

end Internal

open Internal

/-- F-144: the integer the body reads from an operand's stack bytes `b`:
`b ++ 0x00` decoded as a Script number, i.e. `b` read as an UNSIGNED
little-endian integer. For the minimal encoding of a non-negative Script
number this is that number; a raw unsigned push keeps its unsigned value. -/
def unsignedOperand (b : ByteArray) : Int := decodeMinimalLE (b ++ ByteArray.mk #[0x00])

/-- **B10 — Rabin codegen-to-spec.** Running the 34-opcode
`rabinBodyOps` on a stack whose top four elements are the byte vectors
`pkB, padB, sigB, msg` (TOS first) yields
`.vBool (verifyRabinSig_spec msg (unsignedOperand sigB) (unsignedOperand padB)
(unsignedOperand pkB))` on top with the rest of the state preserved.

F-144: the operands are stated as the BYTE VECTORS a spender or the
constructor pushes (on a real Script stack every element is one), and the
spec is applied to their unsigned reading — exactly what the three
`<0x00> OP_CAT OP_BIN2NUM` normalizations compute. The spec itself is
unchanged.

`unsignedOperand pkB ≠ 0` gates both `OP_MOD` steps (a zero divisor errors)
and BUG-010's `0 ≤ padding < 65536` is consumed at the `OP_VERIFY` step, as
is F-368's canonical-signature bound `sig < pubKey` at its own `OP_VERIFY`
(outside it the run is `.error .assertFailed`, the intended behaviour; `sig ≥ 0`
needs no hypothesis — the F-144 reading is non-negative by construction).
These are input-side domain facts per `PATH2_PLAN.md §2.1`, not
conclusion-restating hypotheses. -/
theorem runOps_rabinBodyOps_eq (msg sigB padB pkB : ByteArray) (s : StackState)
    (hPubKey : unsignedOperand pkB ≠ 0)
    (hPadLo : 0 ≤ unsignedOperand padB)
    (hPadHi : unsignedOperand padB < Lower.rabinPaddingLimit)
    (hSigLt : unsignedOperand sigB < unsignedOperand pkB) :
    runOps rabinBodyOps
        { s with stack :=
            .vBytes pkB
              :: .vBytes padB
              :: .vBytes sigB
              :: .vBytes msg
              :: s.stack }
      = .ok { s with stack :=
                .vBool (RunarVerification.Crypto.Spec.verifyRabinSig_spec
                          msg (unsignedOperand sigB) (unsignedOperand padB)
                          (unsignedOperand pkB)) :: s.stack } := by
  -- Step 0: push the 0x00 sign byte under pubKey (F-144).
  rw [show (rabinBodyOps : List StackOp)
        = .push (.bytes (ByteArray.mk #[0x00])) :: (rabinBodyOps.drop 1) from rfl,
      runOps_cons_nonIf_eq (.push _) _ _ (notIfOp_push _),
      stepNonIf_push_bytes]
  simp only [StackState.push]
  -- Step 1: OP_CAT — pubKey ++ 0x00.
  rw [show (rabinBodyOps.drop 1 : List StackOp)
        = .opcode "OP_CAT" :: (rabinBodyOps.drop 2) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_CAT") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_CAT_bytes _ pkB (ByteArray.mk #[0x00]) _ rfl]
  simp only [StackState.push]
  -- Step 2: OP_BIN2NUM — pubKey read as an unsigned integer.
  rw [show (rabinBodyOps.drop 2 : List StackOp)
        = .opcode "OP_BIN2NUM" :: (rabinBodyOps.drop 3) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_BIN2NUM") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_BIN2NUM_bytesLocal _ (pkB ++ ByteArray.mk #[0x00]) _ rfl]
  simp only [StackState.push]
  -- Step 3: OP_SWAP.
  rw [show (rabinBodyOps.drop 3 : List StackOp)
        = .swap :: (rabinBodyOps.drop 4) from rfl,
      runOps_cons_nonIf_eq .swap _ _ notIfOp_swap, stepNonIf_swap,
      applySwap_cons _ _ _ _ rfl]
  simp only []
  -- Step 4: push the 0x00 sign byte under padding (F-144).
  rw [show (rabinBodyOps.drop 4 : List StackOp)
        = .push (.bytes (ByteArray.mk #[0x00])) :: (rabinBodyOps.drop 5) from rfl,
      runOps_cons_nonIf_eq (.push _) _ _ (notIfOp_push _),
      stepNonIf_push_bytes]
  simp only [StackState.push]
  -- Step 5: OP_CAT — padding ++ 0x00.
  rw [show (rabinBodyOps.drop 5 : List StackOp)
        = .opcode "OP_CAT" :: (rabinBodyOps.drop 6) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_CAT") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_CAT_bytes _ padB (ByteArray.mk #[0x00]) _ rfl]
  simp only [StackState.push]
  -- Step 6: OP_BIN2NUM — padding read as an unsigned integer.
  rw [show (rabinBodyOps.drop 6 : List StackOp)
        = .opcode "OP_BIN2NUM" :: (rabinBodyOps.drop 7) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_BIN2NUM") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_BIN2NUM_bytesLocal _ (padB ++ ByteArray.mk #[0x00]) _ rfl]
  simp only [StackState.push]
  -- Steps 7-11: BUG-010's `0 ≤ padding < 65536` gate.
  -- Step 7: OP_DUP (copy the padding for the range test).
  rw [show (rabinBodyOps.drop 7 : List StackOp)
        = .dup :: (rabinBodyOps.drop 8) from rfl,
      runOps_cons_nonIf_eq .dup _ _ notIfOp_dup, stepNonIf_dup,
      applyDup_cons _ _ _ rfl]
  simp only []
  -- Step 8: push 0 (the inclusive lower bound).
  rw [show (rabinBodyOps.drop 8 : List StackOp)
        = .push (.bigint 0) :: (rabinBodyOps.drop 9) from rfl,
      runOps_cons_nonIf_eq (.push (.bigint 0)) _ _
        (notIfOp_push _),
      stepNonIf_push_bigint]
  simp only [StackState.push]
  -- Step 9: push 65536 (the exclusive upper bound).
  rw [show (rabinBodyOps.drop 9 : List StackOp)
        = .push (.bigint Lower.rabinPaddingLimit) :: (rabinBodyOps.drop 10) from rfl,
      runOps_cons_nonIf_eq (.push (.bigint Lower.rabinPaddingLimit)) _ _
        (notIfOp_push _),
      stepNonIf_push_bigint]
  simp only [StackState.push]
  -- Step 10: OP_WITHIN.
  rw [show (rabinBodyOps.drop 10 : List StackOp)
        = .opcode "OP_WITHIN" :: (rabinBodyOps.drop 11) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_WITHIN") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_WITHIN_ints _ (decodeMinimalLE (padB ++ ByteArray.mk #[0x00])) 0 Lower.rabinPaddingLimit _ rfl]
  simp only [StackState.push]
  -- Step 11: OP_VERIFY. The two padding bounds are consumed here — without
  -- them the gate evaluates FALSE and the run is `.error .assertFailed`.
  rw [show (decide (0 ≤ decodeMinimalLE (padB ++ ByteArray.mk #[0x00]) ∧ decodeMinimalLE (padB ++ ByteArray.mk #[0x00]) < Lower.rabinPaddingLimit)) = true from
        decide_eq_true ⟨hPadLo, hPadHi⟩]
  rw [show (rabinBodyOps.drop 11 : List StackOp)
        = .opcode "OP_VERIFY" :: (rabinBodyOps.drop 12) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_VERIFY") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_VERIFY_true _ _ rfl]
  simp only []
  -- Step 12: OP_ROT.
  rw [show (rabinBodyOps.drop 12 : List StackOp)
        = .rot :: (rabinBodyOps.drop 13) from rfl,
      runOps_cons_nonIf_eq .rot _ _ notIfOp_rot, stepNonIf_rot,
      applyRot_cons _ _ _ _ _ rfl]
  simp only []
  -- Step 13: push the 0x00 sign byte under sig (F-144).
  rw [show (rabinBodyOps.drop 13 : List StackOp)
        = .push (.bytes (ByteArray.mk #[0x00])) :: (rabinBodyOps.drop 14) from rfl,
      runOps_cons_nonIf_eq (.push _) _ _ (notIfOp_push _),
      stepNonIf_push_bytes]
  simp only [StackState.push]
  -- Step 14: OP_CAT — sig ++ 0x00.
  rw [show (rabinBodyOps.drop 14 : List StackOp)
        = .opcode "OP_CAT" :: (rabinBodyOps.drop 15) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_CAT") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_CAT_bytes _ sigB (ByteArray.mk #[0x00]) _ rfl]
  simp only [StackState.push]
  -- Step 15: OP_BIN2NUM — sig read as an unsigned integer.
  rw [show (rabinBodyOps.drop 15 : List StackOp)
        = .opcode "OP_BIN2NUM" :: (rabinBodyOps.drop 16) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_BIN2NUM") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_BIN2NUM_bytesLocal _ (sigB ++ ByteArray.mk #[0x00]) _ rfl]
  simp only [StackState.push]
  -- Steps 16-20: F-368's `sig < pubKey` gate.
  -- Step 16: OP_DUP (copy sig for the range test).
  rw [show (rabinBodyOps.drop 16 : List StackOp)
        = .dup :: (rabinBodyOps.drop 17) from rfl,
      runOps_cons_nonIf_eq .dup _ _ notIfOp_dup, stepNonIf_dup,
      applyDup_cons _ _ _ rfl]
  simp only []
  -- Step 17: push the pick depth 3.
  rw [show (rabinBodyOps.drop 17 : List StackOp)
        = .push (.bigint 3) :: (rabinBodyOps.drop 18) from rfl,
      runOps_cons_nonIf_eq (.push (.bigint 3)) _ _ (notIfOp_push _),
      stepNonIf_push_bigint]
  simp only [StackState.push]
  -- Step 18: OP_PICK — copy pubKey (depth 3) to the top.
  rw [show (rabinBodyOps.drop 18 : List StackOp)
        = .opcode "OP_PICK" :: (rabinBodyOps.drop 19) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_PICK") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_PICK_three _ _ _ _ _ _ rfl]
  simp only []
  -- Step 19: OP_LESSTHAN — sig < pubKey.
  rw [show (rabinBodyOps.drop 19 : List StackOp)
        = .opcode "OP_LESSTHAN" :: (rabinBodyOps.drop 20) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_LESSTHAN") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_LESSTHAN_ints _ (decodeMinimalLE (sigB ++ ByteArray.mk #[0x00])) (decodeMinimalLE (pkB ++ ByteArray.mk #[0x00])) _ rfl]
  simp only [StackState.push]
  -- Step 20: OP_VERIFY. `sig < pubKey` is consumed here — without it the gate
  -- evaluates FALSE and the run is `.error .assertFailed` (F-368).
  rw [show (decide (decodeMinimalLE (sigB ++ ByteArray.mk #[0x00]) < decodeMinimalLE (pkB ++ ByteArray.mk #[0x00]))) = true from decide_eq_true hSigLt]
  rw [show (rabinBodyOps.drop 20 : List StackOp)
        = .opcode "OP_VERIFY" :: (rabinBodyOps.drop 21) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_VERIFY") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_VERIFY_true _ _ rfl]
  simp only []
  -- Step 21: OP_DUP.
  rw [show (rabinBodyOps.drop 21 : List StackOp)
        = .dup :: (rabinBodyOps.drop 22) from rfl,
      runOps_cons_nonIf_eq .dup _ _ notIfOp_dup, stepNonIf_dup,
      applyDup_cons _ _ _ rfl]
  simp only []
  -- Step 22: OP_MUL.
  rw [show (rabinBodyOps.drop 22 : List StackOp)
        = .opcode "OP_MUL" :: (rabinBodyOps.drop 23) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_MUL") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_MUL_intInt _ (decodeMinimalLE (sigB ++ ByteArray.mk #[0x00])) (decodeMinimalLE (sigB ++ ByteArray.mk #[0x00])) _ rfl]
  simp only [StackState.push]
  -- Step 23: OP_ADD.
  rw [show (rabinBodyOps.drop 23 : List StackOp)
        = .opcode "OP_ADD" :: (rabinBodyOps.drop 24) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_ADD") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_ADD_intInt _ (decodeMinimalLE (padB ++ ByteArray.mk #[0x00])) (decodeMinimalLE (sigB ++ ByteArray.mk #[0x00]) * decodeMinimalLE (sigB ++ ByteArray.mk #[0x00])) _ rfl]
  simp only [StackState.push]
  -- Step 24: OP_OVER (F-047: keep pubKey for the digest reduction).
  rw [show (rabinBodyOps.drop 24 : List StackOp)
        = .over :: (rabinBodyOps.drop 25) from rfl,
      runOps_cons_nonIf_eq .over _ _ notIfOp_over, stepNonIf_over,
      applyOver_cons _ _ _ _ rfl]
  simp only []
  -- Step 25: OP_MOD (gated by `pubKey ≠ 0`).
  rw [show (rabinBodyOps.drop 25 : List StackOp)
        = .opcode "OP_MOD" :: (rabinBodyOps.drop 26) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_MOD") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_MOD_intInt_nonzero _ (decodeMinimalLE (padB ++ ByteArray.mk #[0x00]) + decodeMinimalLE (sigB ++ ByteArray.mk #[0x00]) * decodeMinimalLE (sigB ++ ByteArray.mk #[0x00])) (decodeMinimalLE (pkB ++ ByteArray.mk #[0x00])) _ rfl hPubKey
        (Int.add_nonneg (decodeMinimalLE_append_zero_nonneg padB) (Int.mul_nonneg (decodeMinimalLE_append_zero_nonneg sigB) (decodeMinimalLE_append_zero_nonneg sigB)))]
  simp only [StackState.push]
  -- Step 26: OP_ROT (brings msg up; pubKey stays below the residue).
  rw [show (rabinBodyOps.drop 26 : List StackOp)
        = .rot :: (rabinBodyOps.drop 27) from rfl,
      runOps_cons_nonIf_eq .rot _ _ notIfOp_rot, stepNonIf_rot,
      applyRot_cons _ _ _ _ _ rfl]
  simp only []
  -- Step 27: OP_SHA256.
  rw [show (rabinBodyOps.drop 27 : List StackOp)
        = .opcode "OP_SHA256" :: (rabinBodyOps.drop 28) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_SHA256") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_SHA256_bytes _ msg _ rfl]
  simp only [StackState.push]
  -- Step 28: push the BUG-011 digest sign byte.
  rw [show (rabinBodyOps.drop 28 : List StackOp)
        = .push (.bytes (ByteArray.mk #[0x00])) :: (rabinBodyOps.drop 29) from rfl,
      runOps_cons_nonIf_eq (.push _) _ _ (notIfOp_push _),
      stepNonIf_push_bytes]
  simp only [StackState.push]
  -- Step 29: OP_CAT — digest ++ 0x00.
  rw [show (rabinBodyOps.drop 29 : List StackOp)
        = .opcode "OP_CAT" :: (rabinBodyOps.drop 30) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_CAT") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_CAT_bytes _ (RunarVerification.ANF.Eval.Crypto.sha256 msg) (ByteArray.mk #[0x00]) _ rfl]
  simp only [StackState.push]
  -- Step 30: OP_BIN2NUM — the digest as a minimal Script number.
  rw [show (rabinBodyOps.drop 30 : List StackOp)
        = .opcode "OP_BIN2NUM" :: (rabinBodyOps.drop 31) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_BIN2NUM") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_BIN2NUM_bytesLocal _ ((RunarVerification.ANF.Eval.Crypto.sha256 msg) ++ ByteArray.mk #[0x00]) _ rfl]
  simp only [StackState.push]
  -- Step 31: OP_ROT (F-047) — bring pubKey up over the decoded digest.
  rw [show (rabinBodyOps.drop 31 : List StackOp)
        = .rot :: (rabinBodyOps.drop 32) from rfl,
      runOps_cons_nonIf_eq .rot _ _ notIfOp_rot, stepNonIf_rot,
      applyRot_cons _ _ _ _ _ rfl]
  simp only []
  -- Step 32: OP_MOD (F-047) — digest mod pubKey.
  rw [show (rabinBodyOps.drop 32 : List StackOp)
        = .opcode "OP_MOD" :: (rabinBodyOps.drop 33) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_MOD") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_MOD_intInt_nonzero _ (decodeMinimalLE (RunarVerification.ANF.Eval.Crypto.sha256 msg ++ ByteArray.mk #[0x00])) (decodeMinimalLE (pkB ++ ByteArray.mk #[0x00])) _ rfl hPubKey
        (decodeMinimalLE_append_zero_nonneg _)]
  simp only [StackState.push]
  -- Step 33: OP_NUMEQUAL — the numeric compare the spec states.
  rw [show (rabinBodyOps.drop 33 : List StackOp)
        = .opcode "OP_NUMEQUAL" :: (rabinBodyOps.drop 34) from rfl,
      runOps_cons_nonIf_eq (.opcode "OP_NUMEQUAL") _ _ (notIfOp_opcode _),
      stepNonIf_opcode,
      runOpcode_NUMEQUAL_ints _ ((decodeMinimalLE (padB ++ ByteArray.mk #[0x00]) + decodeMinimalLE (sigB ++ ByteArray.mk #[0x00]) * decodeMinimalLE (sigB ++ ByteArray.mk #[0x00])) % (decodeMinimalLE (pkB ++ ByteArray.mk #[0x00]))) (decodeMinimalLE (RunarVerification.ANF.Eval.Crypto.sha256 msg ++ ByteArray.mk #[0x00]) % (decodeMinimalLE (pkB ++ ByteArray.mk #[0x00]))) _ rfl]
  rw [show (rabinBodyOps.drop 34 : List StackOp) = [] from rfl]
  simp only []
  rw [runOps_nil]
  -- Reconcile algebraic form: `padding + sig*sig = sig*sig + padding`.
  have hAddComm : decodeMinimalLE (padB ++ ByteArray.mk #[0x00]) + decodeMinimalLE (sigB ++ ByteArray.mk #[0x00]) * decodeMinimalLE (sigB ++ ByteArray.mk #[0x00]) = decodeMinimalLE (sigB ++ ByteArray.mk #[0x00]) * decodeMinimalLE (sigB ++ ByteArray.mk #[0x00]) + decodeMinimalLE (padB ++ ByteArray.mk #[0x00]) :=
    Int.add_comm _ _
  simp [StackState.push, unsignedOperand,
        RunarVerification.Crypto.Spec.verifyRabinSig_spec,
        hAddComm]

end Rabin
end RunarVerification.Stack
