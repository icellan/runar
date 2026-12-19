import RunarVerification.Stack.CompSim.Step
import RunarVerification.Stack.CompSim.MethodExt
import RunarVerification.Stack.CompSim.PeepholeIf
import RunarVerification.Stack.CompSim.EmitParseExt
import RunarVerification.Pipeline.Defs
import RunarVerification.Pipeline.Soundness
import RunarVerification.ANF.WF

/-!
# Compositional Simulation — Multi-Method Dispatch Verification (`CompSim.Dispatch`)

Wave 2a multi-method dispatch soundness theorem: lifts per-method compositional
simulation (`MethodExt.sim_lowerMethod_ext`), recursive altstack-aware peephole
soundness (`PeepholeIf.peepholeMethodOps_runOps_eq_of_ifTypesOK`), and extended
emit/parse/canonicalize soundness (`EmitParseExt`) across arbitrary `n`-method
dispatch contracts (`2 ≤ n ≤ 17`).

## Key Structural Insight

Representing the multi-method dispatch table emitted by `Script.Emit.emitDispatch`
as a `List StackOp` (`dispatchOps 0 ms`) gives:

1. **Exact byte identity:** `Emit.emitOps (dispatchOps 0 ms) = Emit.emitDispatch ms`
   (15-line induction on `ms`).
2. **Free parse round-trip:** `Script.Emit.emit_eq_emitFast` +
   `EmitParseExt.parseScript_emitOpsFast_of_compEmittableExt` immediately yield
   `parseScript (Emit.emitFast stack) = .ok (canonOpsExt (dispatchOps 0 pubMethods))`
   with ZERO custom bytecode-parser proofs!
3. **Exact selector routing:**
   - Valid selector `sel ∈ [0, pubMethods.length)` pops the selector and executes
     `canonOpsExt pubMethods[sel].ops` on the method's argument stack.
   - Invalid selector (`sel < 0 ∨ sel ≥ pubMethods.length`) aborts with
     `.error .assertFailed`, so `scriptAccepts = false`.

Zero `sorry`, zero `native_decide`, zero new axioms.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script
open RunarVerification.Script.Parse

/-! ## Dispatch Table as a `List StackOp` (`dispatchOps`) -/

/-- The exact `List StackOp` whose emitted bytes match `Script.Emit.emitDispatchChain`
followed by `emitEndifs`. -/
def dispatchOps : Nat → List StackMethod → List StackOp
  | _, [] => []
  | i, [m] => [.push (.bigint (Int.ofNat i)), .opcode "OP_NUMEQUALVERIFY"] ++ m.ops
  | i, m :: m' :: rest =>
      [.dup, .push (.bigint (Int.ofNat i)), .opcode "OP_NUMEQUAL",
       .ifOp (.drop :: m.ops) (some (dispatchOps (i + 1) (m' :: rest)))]

private theorem dispatchOps_nonempty (i : Nat) (m : StackMethod) (rest : List StackMethod) :
    ∃ op ops', dispatchOps i (m :: rest) = op :: ops' := by
  cases rest with
  | nil => exact ⟨.push (.bigint (Int.ofNat i)), .opcode "OP_NUMEQUALVERIFY" :: m.ops, rfl⟩
  | cons m' rs =>
      exact ⟨.dup, [.push (.bigint (Int.ofNat i)), .opcode "OP_NUMEQUAL",
        .ifOp (.drop :: m.ops) (some (dispatchOps (i + 1) (m' :: rs)))], rfl⟩

/-! ## Byte-Exact Equivalence with `Script.Emit.emitDispatch` -/

private theorem emitEndifs_append_single (n : Nat) :
    Emit.emitEndifs n ++ ByteArray.mk #[0x68] = Emit.emitEndifs (n + 1) := by
  induction n with
  | zero =>
      simp only [Emit.emitEndifs, ByteArray.empty_append, ByteArray.append_empty]
  | succ k ih =>
      unfold Emit.emitEndifs
      rw [ByteArray.append_assoc, ih]

private theorem emitOps_append_eq : ∀ (xs ys : List StackOp),
    Emit.emitOps (xs ++ ys) = Emit.emitOps xs ++ Emit.emitOps ys
  | [], ys => by simp [Emit.emitOps, ByteArray.empty_append]
  | x :: xs, ys => by
      simp only [List.cons_append, Emit.emitOps, emitOps_append_eq xs ys, ByteArray.append_assoc]

private theorem emitHeadNonLast_eq (i : Nat) :
    Emit.emitStackOp .dup ++ Emit.emitStackOp (.push (.bigint (Int.ofNat i))) ++
      Emit.emitStackOp (.opcode "OP_NUMEQUAL") ++ ByteArray.mk #[0x63] ++ Emit.emitStackOp .drop =
    Emit.emitDispatchHeadNonLast i := by
  have h1 : Emit.emitStackOp .dup = ByteArray.mk #[0x76] := rfl
  have h2 : Emit.emitStackOp (.push (.bigint (Int.ofNat i))) = Emit.encodePushBigInt (Int.ofNat i) := rfl
  have h3 : Emit.emitStackOp (.opcode "OP_NUMEQUAL") = ByteArray.mk #[0x9c] := rfl
  have h4 : Emit.emitStackOp .drop = ByteArray.mk #[0x75] := rfl
  have hTail : ByteArray.mk #[0x9c] ++ (ByteArray.mk #[0x63] ++ ByteArray.mk #[0x75]) =
      ByteArray.mk #[0x9c, 0x63, 0x75] := by decide
  unfold Emit.emitDispatchHeadNonLast
  rw [h1, h2, h3, h4]
  simp only [ByteArray.append_assoc]
  rw [hTail]

private theorem emitHeadLast_eq (i : Nat) :
    Emit.emitStackOp (.push (.bigint (Int.ofNat i))) ++ Emit.emitStackOp (.opcode "OP_NUMEQUALVERIFY") =
    Emit.emitDispatchHeadLast i := rfl

/-- Core byte identity: `Emit.emitOps (dispatchOps i ms)` matches
`Emit.emitDispatchChain i ms ++ Emit.emitEndifs (ms.length - 1)` for every non-empty `ms`. -/
theorem emitOps_dispatchOps_eq_chain_endifs :
    ∀ (ms : List StackMethod) (i : Nat), ms ≠ [] →
      Emit.emitOps (dispatchOps i ms) =
      Emit.emitDispatchChain i ms ++ Emit.emitEndifs (ms.length - 1)
  | [], _, hNe => absurd rfl hNe
  | [m], i, _ => by
      simp only [dispatchOps, List.length_singleton, Nat.sub_self, Emit.emitEndifs,
        ByteArray.append_empty, Emit.emitDispatchChain]
      rw [emitOps_append_eq]
      simp only [Emit.emitOps, ByteArray.append_empty]
      rw [emitHeadLast_eq i]
  | m :: m' :: rest, i, _ => by
      have ih := emitOps_dispatchOps_eq_chain_endifs (m' :: rest) (i + 1) (by simp)
      obtain ⟨opH, opsT, hNe⟩ := dispatchOps_nonempty (i + 1) m' rest
      simp only [dispatchOps, Emit.emitOps, ByteArray.append_empty]
      have hIfBytes :
          Emit.emitStackOp (.ifOp (.drop :: m.ops) (some (dispatchOps (i + 1) (m' :: rest)))) =
          ByteArray.mk #[0x63] ++ (Emit.emitStackOp .drop ++ Emit.emitOps m.ops) ++
            (ByteArray.mk #[0x67] ++ Emit.emitOps (dispatchOps (i + 1) (m' :: rest))) ++
            ByteArray.mk #[0x68] := by
        rw [hNe]
        simp only [Emit.emitStackOp, Emit.emitOps]
      rw [hIfBytes, ih]
      simp only [Emit.emitDispatchChain, Emit.emitElse, List.length_cons, Nat.add_sub_cancel]
      have hLenSub : (m' :: rest).length - 1 + 1 = (m' :: rest).length := by
        simp [List.length_cons]
      calc
        Emit.emitStackOp .dup ++
          (Emit.emitStackOp (.push (.bigint (Int.ofNat i))) ++
            (Emit.emitStackOp (.opcode "OP_NUMEQUAL") ++
              (ByteArray.mk #[0x63] ++ (Emit.emitStackOp .drop ++ Emit.emitOps m.ops) ++
                (ByteArray.mk #[0x67] ++
                  (Emit.emitDispatchChain (i + 1) (m' :: rest) ++
                    Emit.emitEndifs ((m' :: rest).length - 1))) ++
                ByteArray.mk #[0x68])))
            = (Emit.emitStackOp .dup ++ Emit.emitStackOp (.push (.bigint (Int.ofNat i))) ++
                Emit.emitStackOp (.opcode "OP_NUMEQUAL") ++ ByteArray.mk #[0x63] ++ Emit.emitStackOp .drop) ++
              Emit.emitOps m.ops ++ ByteArray.mk #[0x67] ++
              Emit.emitDispatchChain (i + 1) (m' :: rest) ++
              (Emit.emitEndifs ((m' :: rest).length - 1) ++ ByteArray.mk #[0x68]) := by
                simp only [ByteArray.append_assoc]
        _ = Emit.emitDispatchHeadNonLast i ++ Emit.emitOps m.ops ++ ByteArray.mk #[0x67] ++
              Emit.emitDispatchChain (i + 1) (m' :: rest) ++
              Emit.emitEndifs ((m' :: rest).length) := by
                rw [emitHeadNonLast_eq i, emitEndifs_append_single, hLenSub]

theorem emitOps_dispatchOps_eq_emitDispatch (ms : List StackMethod) (hNe : ms ≠ []) :
    Emit.emitOps (dispatchOps 0 ms) = Emit.emitDispatch ms := by
  unfold Emit.emitDispatch
  exact emitOps_dispatchOps_eq_chain_endifs ms 0 hNe

/-- Folding `[.push (.bigint d), .opcode "OP_ROLL"/"OP_PICK"]` inside every method of a
dispatch table produces identical emitted bytes. -/
theorem emitOps_dispatchOps_foldPushRollPick :
    ∀ (ms : List StackMethod) (i : Nat),
      Emit.emitOps (dispatchOps i (ms.map (fun m => { m with ops := foldPushRollPick m.ops }))) =
      Emit.emitOps (dispatchOps i ms)
  | [], _ => rfl
  | [m], i => by
      simp only [List.map_cons, List.map_nil, dispatchOps, emitOps_append_eq,
        emitOps_foldPushRollPick]
  | m :: m' :: rest, i => by
      have ih := emitOps_dispatchOps_foldPushRollPick (m' :: rest) (i + 1)
      obtain ⟨op1, ops1, hNe1⟩ := dispatchOps_nonempty (i + 1)
        { m' with ops := foldPushRollPick m'.ops }
        (rest.map (fun x => { x with ops := foldPushRollPick x.ops }))
      obtain ⟨op2, ops2, hNe2⟩ := dispatchOps_nonempty (i + 1) m' rest
      simp only [List.map_cons, dispatchOps, Emit.emitOps, ByteArray.append_empty]
      have hIf1 :
          Emit.emitStackOp (.ifOp (.drop :: foldPushRollPick m.ops)
            (some (dispatchOps (i + 1) ({ m' with ops := foldPushRollPick m'.ops } ::
              rest.map (fun x => { x with ops := foldPushRollPick x.ops }))))) =
          ByteArray.mk #[0x63] ++ (Emit.emitStackOp .drop ++ Emit.emitOps (foldPushRollPick m.ops)) ++
            (ByteArray.mk #[0x67] ++ Emit.emitOps (dispatchOps (i + 1)
              ({ m' with ops := foldPushRollPick m'.ops } ::
                rest.map (fun x => { x with ops := foldPushRollPick x.ops })))) ++
            ByteArray.mk #[0x68] := by
        rw [hNe1]; simp only [Emit.emitStackOp, Emit.emitOps]
      have hIf2 :
          Emit.emitStackOp (.ifOp (.drop :: m.ops) (some (dispatchOps (i + 1) (m' :: rest)))) =
          ByteArray.mk #[0x63] ++ (Emit.emitStackOp .drop ++ Emit.emitOps m.ops) ++
            (ByteArray.mk #[0x67] ++ Emit.emitOps (dispatchOps (i + 1) (m' :: rest))) ++
            ByteArray.mk #[0x68] := by
        rw [hNe2]; simp only [Emit.emitStackOp, Emit.emitOps]
      rw [hIf1, hIf2, emitOps_foldPushRollPick]
      simp only [List.map_cons] at ih
      rw [ih]

/-! ## Extended Emittability & Canonicalization of `dispatchOps` -/

private theorem compEmittableOpsExt_append : ∀ (xs ys : List StackOp),
    compEmittableOpsExt (xs ++ ys) = (compEmittableOpsExt xs && compEmittableOpsExt ys)
  | [], ys => by simp [compEmittableOpsExt]
  | x :: xs, ys => by
      simp only [List.cons_append, compEmittableOpsExt, compEmittableOpsExt_append xs ys,
        Bool.and_assoc]

private theorem compEmittablePushValExt_nat_le16 (i : Nat) (hi : i ≤ 16) :
    compEmittablePushValExt (.bigint (Int.ofNat i)) = true := by
  simp only [compEmittablePushValExt, decide_eq_true_eq, Int.ofNat_eq_natCast]
  right; left; omega

/-- Every dispatch table of length ≤ 17 (indices `0..16`) whose methods are
`compEmittableOpsExt` is itself `compEmittableOpsExt`. -/
theorem compEmittableOpsExt_dispatchOps :
    ∀ (ms : List StackMethod) (i : Nat),
      i + ms.length ≤ 17 →
      (∀ m ∈ ms, compEmittableOpsExt m.ops = true) →
      compEmittableOpsExt (dispatchOps i ms) = true
  | [], _, _, _ => rfl
  | [m], i, hLe, hAll => by
      have hi : i ≤ 16 := by simp at hLe; omega
      have hm := hAll m List.mem_cons_self
      simp only [dispatchOps, compEmittableOpsExt_append, compEmittableOpsExt,
        compEmittableOpExt, compEmittablePushValExt_nat_le16 i hi, hm,
        Bool.and_true, Bool.true_and]
      rfl
  | m :: m' :: rest, i, hLe, hAll => by
      have hi : i ≤ 16 := by simp at hLe; omega
      have hm := hAll m List.mem_cons_self
      have hRest := compEmittableOpsExt_dispatchOps (m' :: rest) (i + 1)
        (by simp at hLe ⊢; omega)
        (fun x hx => hAll x (List.mem_cons_of_mem m hx))
      obtain ⟨opH, opsT, hNe⟩ := dispatchOps_nonempty (i + 1) m' rest
      simp only [dispatchOps]
      rw [hNe] at hRest ⊢
      simp only [compEmittableOpsExt] at hRest
      simp only [compEmittableOpsExt, compEmittableOpExt,
        compEmittablePushValExt_nat_le16 i hi, hm, hRest, Bool.and_true, Bool.true_and]
      rfl

private theorem canonOpsExt_append : ∀ (xs ys : List StackOp),
    canonOpsExt (xs ++ ys) = canonOpsExt xs ++ canonOpsExt ys
  | [], ys => rfl
  | x :: xs, ys => by simp only [List.cons_append, canonOpsExt, canonOpsExt_append xs ys]

private theorem canonOpExt_push_nat_le16 (i : Nat) (hi : i ≤ 16) :
    canonOpExt (.push (.bigint (Int.ofNat i))) = .push (.bigint (Int.ofNat i)) := by
  simp only [canonOpExt, Int.ofNat_eq_natCast]
  split
  · rfl
  · omega

/-- Canonicalization commutes with `dispatchOps` for all selector indices ≤ 16. -/
theorem canonOpsExt_dispatchOps :
    ∀ (ms : List StackMethod) (i : Nat),
      i + ms.length ≤ 17 →
      canonOpsExt (dispatchOps i ms) =
      dispatchOps i (ms.map (fun m => { m with ops := canonOpsExt m.ops }))
  | [], _, _ => rfl
  | [m], i, hLe => by
      have hi : i ≤ 16 := by simp at hLe; omega
      simp only [dispatchOps, List.map_cons, List.map_nil, canonOpsExt_append, canonOpsExt,
        canonOpExt_push_nat_le16 i hi]
      rfl
  | m :: m' :: rest, i, hLe => by
      have hi : i ≤ 16 := by simp at hLe; omega
      have ih := canonOpsExt_dispatchOps (m' :: rest) (i + 1) (by simp at hLe ⊢; omega)
      obtain ⟨opH, opsT, hNe⟩ := dispatchOps_nonempty (i + 1) m' rest
      simp only [dispatchOps, List.map_cons]
      have hIfCanon :
          canonOpExt (.ifOp (.drop :: m.ops) (some (dispatchOps (i + 1) (m' :: rest)))) =
          .ifOp (.drop :: canonOpsExt m.ops) (some (canonOpsExt (dispatchOps (i + 1) (m' :: rest)))) := by
        rw [hNe]
        simp only [canonOpExt, canonOpsExt]
      simp only [canonOpsExt, canonOpExt_push_nat_le16 i hi, hIfCanon, ih]
      rfl

/-- Exact parse round-trip for any emitted multi-method `StackProgram` with `2 ≤ n ≤ 17`
public methods (via byte-identical `foldPushRollPick` normalization). -/
theorem parseScript_emitFast_dispatch
    (sp : StackProgram) (ms : List StackMethod)
    (hPub : Emit.publicMethodsOf sp = ms)
    (hLenGe : 2 ≤ ms.length) (hLenLe : ms.length ≤ 17)
    (hEmitAll : ∀ m ∈ ms, compEmittableOpsExt (foldPushRollPick m.ops) = true) :
    parseScript (Emit.emitFast sp) =
      .ok (dispatchOps 0 (ms.map (fun m => { m with ops := canonOpsExt (foldPushRollPick m.ops) }))) := by
  let foldedMs := ms.map (fun m => { m with ops := foldPushRollPick m.ops })
  have hEmitEq : Emit.emitFast sp = Emit.emitOpsFast (dispatchOps 0 foldedMs) := by
    rw [← Emit.emit_eq_emitFast sp]
    unfold Emit.emit
    rw [hPub]
    rcases ms with _ | ⟨m0, _ | ⟨m1, rest⟩⟩
    · simp at hLenGe
    · simp at hLenGe
    · dsimp only
      rw [← emitOps_dispatchOps_eq_emitDispatch (m0 :: m1 :: rest) (by simp)]
      rw [← emitOps_dispatchOps_foldPushRollPick (m0 :: m1 :: rest) 0]
      exact Emit.EmitFastProof.emitOps_eq_emitOpsFast _
  rw [hEmitEq]
  have hEmitFolded : ∀ m ∈ foldedMs, compEmittableOpsExt m.ops = true := by
    intro m hm
    obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hm
    exact hEmitAll x hx
  have hComp := compEmittableOpsExt_dispatchOps foldedMs 0 (by simp [foldedMs]; omega) hEmitFolded
  rw [parseScript_emitOpsFast_of_compEmittableExt (dispatchOps 0 foldedMs) hComp]
  rw [canonOpsExt_dispatchOps foldedMs 0 (by simp [foldedMs]; omega)]
  simp [foldedMs, List.map_map, Function.comp_def]

/-! ## Operational Semantics of `dispatchOps` (Valid & Invalid Selectors) -/

private theorem runOps_cons_ifOp_dispatch (thn : List StackOp) (els : Option (List StackOp))
    (rest : List StackOp) (s : StackState) :
    runOps (.ifOp thn els :: rest) s =
      match s.pop? with
      | none => .error (.unsupported "OP_IF: empty stack")
      | some (condVal, s') =>
          match asBool? condVal with
          | some true =>
              match runOps thn s' with
              | .error e => .error e
              | .ok s'' => runOps rest s''
          | some false =>
              match els with
              | none => runOps rest s'
              | some eOps =>
                  match runOps eOps s' with
                  | .error e => .error e
                  | .ok s'' => runOps rest s''
          | none => .error (.typeError "OP_IF: non-bool condition") := by
  conv => lhs; unfold runOps
  rfl

private theorem runOps_dispatch_prefix_nonlast (i : Nat) (sel : Int) (argStk : List Value)
    (s : StackState) :
    runOps [.dup, .push (.bigint (Int.ofNat i)), .opcode "OP_NUMEQUAL"]
      { s with stack := .vBigint sel :: argStk } =
    .ok { s with stack := .vBool (decide (sel = Int.ofNat i)) :: .vBigint sel :: argStk } := by
  simp [runOps, stepNonIf, applyDup, runOpcode, liftIntBinNum, popN, asNum?, asInt?,
    StackState.push, StackState.pop?, Int.ofNat_eq_natCast]

private theorem runOps_dispatch_prefix_last (i : Nat) (sel : Int) (argStk : List Value)
    (s : StackState) :
    runOps [.push (.bigint (Int.ofNat i)), .opcode "OP_NUMEQUALVERIFY"]
      { s with stack := .vBigint sel :: argStk } =
    if sel = Int.ofNat i then .ok { s with stack := argStk } else .error .assertFailed := by
  by_cases h : sel = (i : Int)
  · simp [h, Int.ofNat_eq_natCast, runOps, stepNonIf, runOpcode, popN, StackState.push,
      StackState.pop?, asNum?, asInt?]
  · simp [h, Int.ofNat_eq_natCast, runOps, stepNonIf, runOpcode, popN, StackState.push,
      StackState.pop?, asNum?, asInt?]

/-- **Valid selector routing:** running `dispatchOps i ms` with selector `Int.ofNat (i + k)`
(for `k < ms.length`) on top of `argStk` pops the selector and executes `ms[k].ops` on `argStk`. -/
theorem runOps_dispatchOps_valid :
    ∀ (ms : List StackMethod) (i k : Nat) (hk : k < ms.length) (argStk : List Value) (s : StackState),
      runOps (dispatchOps i ms) { s with stack := .vBigint (Int.ofNat (i + k)) :: argStk } =
      runOps ms[k].ops { s with stack := argStk }
  | [], _, _, hk, _, _ => by simp at hk
  | [m], i, k, hk, argStk, s => by
      have hk0 : k = 0 := by simp at hk; omega
      subst hk0
      simp only [dispatchOps, Nat.add_zero, List.getElem_cons_zero]
      rw [Stack.Eval.runOps_append, runOps_dispatch_prefix_last]
      simp
  | m :: m' :: rest, i, k, hk, argStk, s => by
      simp only [dispatchOps]
      change runOps ([.dup, .push (.bigint (Int.ofNat i)), .opcode "OP_NUMEQUAL"] ++
        [.ifOp (.drop :: m.ops) (some (dispatchOps (i + 1) (m' :: rest)))])
        { s with stack := .vBigint (Int.ofNat (i + k)) :: argStk } = _
      rw [Stack.Eval.runOps_append, runOps_dispatch_prefix_nonlast]
      dsimp only
      rw [runOps_cons_ifOp_dispatch]
      cases k with
      | zero =>
          simp only [Nat.add_zero, decide_true, StackState.pop?, asBool?,
            List.getElem_cons_zero]
          have hDrop : runOps (.drop :: m.ops) { s with stack := .vBigint (Int.ofNat i) :: argStk } =
              runOps m.ops { s with stack := argStk } := by
            rw [Stack.Eval.runOps_cons_nonIf_eq .drop m.ops _ (by intro _ _ h; cases h)]
            simp [stepNonIf, applyDrop]
          rw [hDrop]
          cases runOps m.ops { s with stack := argStk } <;> simp [Stack.Eval.runOps_nil]
      | succ k' =>
          have hNe : Int.ofNat (i + (k' + 1)) ≠ Int.ofNat i := by
            simp only [Int.ofNat_eq_natCast]; omega
          have hDecF : decide (Int.ofNat (i + (k' + 1)) = Int.ofNat i) = false := decide_eq_false hNe
          have hk' : k' < (m' :: rest).length := by simp at hk ⊢; omega
          simp only [hDecF, StackState.pop?, asBool?, List.getElem_cons_succ]
          have hIdx : i + (k' + 1) = (i + 1) + k' := by omega
          rw [hIdx]
          have ih := runOps_dispatchOps_valid (m' :: rest) (i + 1) k' hk' argStk s
          rw [ih]
          cases runOps (m' :: rest)[k'].ops { s with stack := argStk } <;> simp [Stack.Eval.runOps_nil]

/-- **Invalid selector rejection:** running `dispatchOps i ms` on any selector outside
`[i, i + ms.length)` fails immediately with `.error .assertFailed`. -/
theorem runOps_dispatchOps_invalid :
    ∀ (ms : List StackMethod) (i : Nat) (_hNe : ms ≠ []) (sel : Int)
      (_hOut : sel < Int.ofNat i ∨ sel ≥ Int.ofNat (i + ms.length))
      (argStk : List Value) (s : StackState),
      runOps (dispatchOps i ms) { s with stack := .vBigint sel :: argStk } =
      .error .assertFailed
  | [], _, hNe, _, _, _, _ => absurd rfl hNe
  | [m], i, _, sel, hOut, argStk, s => by
      have hNeI : sel ≠ (i : Int) := by
        simp only [List.length_singleton, Int.ofNat_eq_natCast] at hOut ⊢; omega
      simp only [dispatchOps]
      rw [Stack.Eval.runOps_append, runOps_dispatch_prefix_last]
      simp [Int.ofNat_eq_natCast, hNeI]
  | m :: m' :: rest, i, _, sel, hOut, argStk, s => by
      have hNeI : sel ≠ Int.ofNat i := by
        simp only [List.length_cons, Int.ofNat_eq_natCast] at hOut ⊢; omega
      have hDecF : decide (sel = Int.ofNat i) = false := decide_eq_false hNeI
      simp only [dispatchOps]
      change runOps ([.dup, .push (.bigint (Int.ofNat i)), .opcode "OP_NUMEQUAL"] ++
        [.ifOp (.drop :: m.ops) (some (dispatchOps (i + 1) (m' :: rest)))])
        { s with stack := .vBigint sel :: argStk } = _
      rw [Stack.Eval.runOps_append, runOps_dispatch_prefix_nonlast]
      dsimp only
      rw [runOps_cons_ifOp_dispatch]
      simp only [hDecF, StackState.pop?, asBool?]
      have hOut' : sel < Int.ofNat (i + 1) ∨ sel ≥ Int.ofNat ((i + 1) + (m' :: rest).length) := by
        simp only [List.length_cons, Int.ofNat_eq_natCast] at hOut ⊢
        omega
      rw [runOps_dispatchOps_invalid (m' :: rest) (i + 1) (by simp) sel hOut' argStk s]

/-! ## Multi-Method Pipeline Shape Lemma -/

private theorem lowerMethod_name_eq (progMethods : List ANFMethod) (props : List ANFProperty)
    (m : ANFMethod) : (Lower.lowerMethod progMethods props m).name = m.name := by
  unfold Lower.lowerMethod Lower.lowerMethodCore Lower.shadowRenameMethod
  simp only
  split <;> rfl

/-- When no public ANF method is named `"constructor"`, `Emit.publicMethodsOf`
of the lowered+peepholed program equals the element-wise map of `peepholeMethodOps ∘ lowerMethod`. -/
theorem peepholeProgram_publicMethodsOf_eq (p : ANFProgram)
    (hNoCtor : ∀ m ∈ p.methods.filter (·.isPublic), m.name ≠ "constructor") :
    Emit.publicMethodsOf (Pipeline.peepholeProgram (Lower.lower p)) =
      (p.methods.filter (·.isPublic)).map (fun m =>
        let sm := Lower.lowerMethod p.methods p.properties m
        { sm with ops := Pipeline.peepholeMethodOps sm.ops }) := by
  unfold Emit.publicMethodsOf Pipeline.peepholeProgram Lower.lower Pipeline.peepholeMethodOps
  dsimp only
  rw [List.map_map]
  suffices hAll : ∀ (ms : List ANFMethod), (∀ m ∈ ms, m.name ≠ "constructor") →
      (ms.map (fun m =>
        let sm := Lower.lowerMethod p.methods p.properties m
        { sm with ops := Peephole.peepholeRollPickFold (Peephole.peepholeChainFold
            (Peephole.peepholePostFold (Peephole.peepholePassAll sm.ops))) })).filter
        Emit.isPublicStackMethod =
      ms.map (fun m =>
        let sm := Lower.lowerMethod p.methods p.properties m
        { sm with ops := Peephole.peepholeRollPickFold (Peephole.peepholeChainFold
            (Peephole.peepholePostFold (Peephole.peepholePassAll sm.ops))) }) by
    simpa [Function.comp_def] using hAll (p.methods.filter (·.isPublic)) hNoCtor
  intro ms hNC
  induction ms with
  | nil => rfl
  | cons m rest ih =>
      have hmNe : m.name ≠ "constructor" := hNC m List.mem_cons_self
      have hIsPub : Emit.isPublicStackMethod
          { Lower.lowerMethod p.methods p.properties m with
            ops := Peephole.peepholeRollPickFold (Peephole.peepholeChainFold
              (Peephole.peepholePostFold (Peephole.peepholePassAll
                (Lower.lowerMethod p.methods p.properties m).ops))) } = true := by
        unfold Emit.isPublicStackMethod
        simp only [lowerMethod_name_eq, bne_iff_ne]
        exact hmNe
      simp only [List.map_cons, List.filter_cons, hIsPub, ↓reduceIte]
      exact congrArg _ (ih (fun x hx => hNC x (List.mem_cons_of_mem m hx)))

/-! ## Local Entry-Type & Canonical-Acceptance Helpers -/

private theorem topTruthy_eq_of_canonStateRel_d {tags altTags : List CanonTag} {sP sO : StackState}
    (h : CanonStateRel tags altTags sP sO) :
    Stack.Eval.topTruthy sP.stack = Stack.Eval.topTruthy sO.stack := by
  obtain ⟨hStk, _⟩ := h
  cases tags with
  | nil =>
      cases h1 : sP.stack <;> cases h2 : sO.stack <;> simp [CanonListRel, h1, h2] at hStk ⊢
  | cons t ts =>
      cases h1 : sP.stack with
      | nil => simp [CanonListRel, h1] at hStk
      | cons vP rP =>
          cases h2 : sO.stack with
          | nil => simp [CanonListRel, h1, h2] at hStk
          | cons vO rO =>
              simp only [CanonListRel, h1, h2] at hStk
              simp only [Stack.Eval.topTruthy_cons, asBool?_eq_of_canonValRel hStk.1]

private theorem scriptAccepts_canonOpsExt_eq_of_checkCanonMethod
    (ops : List StackOp) (nParams : Nat)
    (hCanon : checkCanonMethod ops nParams = true)
    (s : StackState) (hLen : s.stack.length = nParams) (hAlt : s.altstack = []) :
    scriptAccepts (runOps (canonOpsExt ops) s) = scriptAccepts (runOps ops s) := by
  unfold checkCanonMethod at hCanon
  rw [Bool.or_eq_true] at hCanon
  rcases hCanon with hChk | hFixed
  · rw [Option.isSome_iff_exists] at hChk
    obtain ⟨⟨tags', altTags'⟩, hC⟩ := hChk
    have hRel0 : CanonStateRel (List.replicate nParams .exact) [] s s := by
      refine ⟨?_, ?_, rfl, rfl, rfl⟩
      · have hRep : ∀ (xs : List Value), CanonListRel (List.replicate xs.length .exact) xs xs := by
          intro xs; induction xs with | nil => trivial | cons x xr ih => exact ⟨rfl, ih⟩
        rw [← hLen]; exact hRep s.stack
      · simp [hAlt, CanonListRel]
    have hRes := runOps_canonOpsExt_of_checkCanonOps ops (List.replicate nParams .exact) []
      tags' altTags' s s hC hRel0
    cases h1 : runOps (canonOpsExt ops) s <;> cases h2 : runOps ops s <;>
      simp only [h1, h2, CanonResultRel, scriptAccepts] at hRes ⊢
    exact topTruthy_eq_of_canonStateRel_d hRes
  · rw [canonOpsExt_eq_self_of_fixed ops hFixed]

private theorem stackMatchesTypes_of_getElem?_d :
    ∀ (vs : List Value) (ts : List ValType),
      vs.length = ts.length →
      (∀ (i : Nat) (t : ValType), ts[i]? = some t → ∃ v, vs[i]? = some v ∧ valMatchesType v t) →
      StackMatchesTypes vs ts
  | [], [], _, _ => trivial
  | v :: vs, t :: ts, hLen, hAll => by
      obtain ⟨v0, hv0, hM0⟩ := hAll 0 t rfl
      simp only [List.getElem?_cons_zero, Option.some.injEq] at hv0
      subst hv0
      refine ⟨hM0, stackMatchesTypes_of_getElem?_d vs ts (by simp at hLen; omega) ?_⟩
      intro i ti hti
      exact hAll (i + 1) ti hti
  | [], _ :: _, hLen, _ => by simp at hLen
  | _ :: _, [], hLen, _ => by simp at hLen

def dispatchDistinctNames : List String → Bool
  | [] => true
  | x :: xs => !(xs.contains x) && dispatchDistinctNames xs

private theorem initialParamTypes?_len_d :
    ∀ (params : List ANFParam) (Γ0 : List (String × ValType)),
      initialParamTypes? params = some Γ0 → Γ0.length = params.length
  | [], Γ0, h => by simp [initialParamTypes?] at h; subst h; rfl
  | p :: ps, Γ0, h => by
      simp only [initialParamTypes?, List.mapM_cons] at h
      cases ht : anfTypeToValType p.type with
      | none => rw [ht] at h; cases h
      | some vt =>
          rw [ht] at h; simp only [Option.map_some, Bind.bind, Option.bind] at h
          cases hr : ps.mapM (fun q => (anfTypeToValType q.type).map (q.name, ·)) with
          | none => rw [hr] at h; cases h
          | some gr =>
              rw [hr] at h; simp only [Pure.pure, Option.some.injEq] at h
              subst h; simp [initialParamTypes?_len_d ps gr hr]

private theorem initialParamTypes?_lookup_d :
    ∀ (params : List ANFParam) (Γ0 : List (String × ValType)),
      initialParamTypes? params = some Γ0 →
      dispatchDistinctNames (params.map (·.name)) = true →
      ∀ (i : Nat) (q : ANFParam) (t : ValType),
        params[i]? = some q →
        (Γ0.map Prod.snd)[i]? = some t →
        lookupType Γ0 q.name = some t
  | [], Γ0, h, _, _, _, _, hq, _ => by simp at hq
  | p :: ps, Γ0, h, hDist, i, q, t, hq, ht => by
      simp only [initialParamTypes?, List.mapM_cons] at h
      cases hpt : anfTypeToValType p.type with
      | none => rw [hpt] at h; cases h
      | some vt =>
          rw [hpt] at h; simp only [Option.map_some, Bind.bind, Option.bind] at h
          cases hr : ps.mapM (fun q => (anfTypeToValType q.type).map (q.name, ·)) with
          | none => rw [hr] at h; cases h
          | some gr =>
              rw [hr] at h; simp only [Pure.pure, Option.some.injEq] at h
              subst h
              simp only [List.map_cons, dispatchDistinctNames, Bool.and_eq_true, Bool.not_eq_true'] at hDist
              obtain ⟨hNotIn, hDistRest⟩ := hDist
              cases i with
              | zero =>
                  simp only [List.map_cons, List.getElem?_cons_zero, Option.some.injEq] at hq ht
                  subst hq; subst ht
                  simp [lookupType]
              | succ j =>
                  simp only [List.map_cons, List.getElem?_cons_succ] at hq ht
                  have hMemName : q.name ∈ ps.map (·.name) :=
                    List.mem_map.mpr ⟨q, List.mem_of_getElem? hq, rfl⟩
                  have hNe : p.name ≠ q.name := by
                    intro heq
                    have hC : (ps.map (·.name)).contains q.name = true :=
                      List.contains_iff_mem.mpr hMemName
                    rw [heq, hC] at hNotIn; cases hNotIn
                  have hBeqF : (p.name == q.name) = false := beq_false_of_ne hNe
                  have hRec := initialParamTypes?_lookup_d ps gr hr hDistRest j q t hq ht
                  unfold lookupType at hRec ⊢
                  simp [hBeqF, hRec]

private theorem stackMatchesTypes_of_entry_d
    (params : List ANFParam) (Γ0 : List (String × ValType))
    (anf : ANF.Eval.State) (stk : StackState)
    (hΓ0 : initialParamTypes? params = some Γ0)
    (hDist : dispatchDistinctNames (params.map (·.name)) = true)
    (hInv : StackInv (params.map (fun q => some q.name)).reverse anf stk)
    (hT : TypedEnv Γ0 anf) :
    StackMatchesTypes stk.stack (Γ0.map Prod.snd).reverse := by
  have hLenΓ := initialParamTypes?_len_d params Γ0 hΓ0
  have hLookup := initialParamTypes?_lookup_d params Γ0 hΓ0 hDist
  apply stackMatchesTypes_of_getElem?_d
  · rw [hInv.lenEq]; simp [hLenΓ]
  · intro i t ht
    have hLtRev : i < (Γ0.map Prod.snd).reverse.length := (List.getElem?_eq_some_iff.mp ht).1
    have hIdxLt : params.length - 1 - i < params.length := by simp [hLenΓ] at hLtRev; omega
    have hRevT : (Γ0.map Prod.snd).reverse[i]? = (Γ0.map Prod.snd)[params.length - 1 - i]? := by
      rw [List.getElem?_reverse (by simpa [hLenΓ] using hLtRev)]
      simp [hLenΓ]
    rw [hRevT] at ht
    let q := params[params.length - 1 - i]
    have hq : params[params.length - 1 - i]? = some q := List.getElem?_eq_getElem hIdxLt
    have hLook : lookupType Γ0 q.name = some t := hLookup (params.length - 1 - i) q t hq ht
    obtain ⟨v, hRes, hMatchV⟩ := hT q.name t hLook
    have hSmSlot : (params.map (fun x => some x.name)).reverse[i]? = some (some q.name) := by
      rw [List.getElem?_reverse (by simp [hLenΓ] at hLtRev ⊢; omega)]
      simp only [List.length_map, List.getElem?_map, hq, Option.map_some]
    have hStkSlot : stk.stack[i]? = some v := by
      rw [hInv.slotEq i q.name hSmSlot, hRes]
    exact ⟨v, hStkSlot, hMatchV⟩

/-! ## Multi-Method Dispatch Verification Gate (`compSimDispatchVerifiedB`) -/

/-- Decidable static verification gate for one public method inside a multi-method
dispatch contract. -/
def checkDispatchPublicMethod (progMethods : List ANFMethod) (props : List ANFProperty)
    (m : ANFMethod) : Bool :=
  if m.name == "constructor" then false
  else if !dispatchDistinctNames (m.params.map (·.name)) then false
  else if !checkExtMethod progMethods props m then false
  else
    match initialParamTypes? m.params with
    | none => false
    | some Γ0 =>
        let loweredOps := (Lower.lowerMethod progMethods props m).ops
        let finalOps := Pipeline.peepholeMethodOps loweredOps
        let foldedOps := foldPushRollPick finalOps
        let ts0 := (Γ0.map Prod.snd).reverse
        peepholeIfTypesOK loweredOps ts0 &&
        compEmittableOpsExt foldedOps &&
        checkCanonMethod foldedOps m.params.length

/-- **Decidable Wave 2a multi-method dispatch verification gate.**

Returns `true` when `p` is a well-formed multi-method contract (`2 ≤ pubMethods.length ≤ 17`)
where EVERY public method passes extended lowering (`checkExtMethod`), recursive
altstack-aware 4-phase peephole (`peepholeIfTypesOK`), extended byte emission
(`compEmittableOpsExt`), and canonical parse/eval equivalence (`checkCanonMethod`). -/
def compSimDispatchVerifiedB (p : ANFProgram) : Bool :=
  if !WF.programIsWF p then false
  else
    let pubMethods := p.methods.filter (·.isPublic)
    if pubMethods.length < 2 || pubMethods.length > 17 then false
    else pubMethods.all (checkDispatchPublicMethod p.methods p.properties)

/-! ## Headline Multi-Method Dispatch Theorems -/

/-- **Wave 2a Headline Theorem: Universal End-to-End Multi-Method Dispatch Soundness
(`compileSafe_compSim_dispatch_acceptAgrees`).**

For ANY contract `p` accepted by `compSimDispatchVerifiedB`, compiled via
`Pipeline.compileSafe p = .ok bytes`, and ANY valid selector `sel < pubMethods.length`
selecting public method `m = pubMethods[sel]`, for EVERY symbolic well-typed entry state
`(initialAnf, initialStack)` matching `m.params` and `p.properties` (with empty altstack):
executing the compiled Bitcoin Script bytes with selector `sel` on top of `initialStack`
accepts if and only if `ANF.Eval.evalBindingsP p.methods initialAnf m.body` succeeds. -/
theorem compileSafe_compSim_dispatch_acceptAgrees
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimDispatchVerifiedB p = true)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  let pubAnf := p.methods.filter (·.isPublic)
  let m := pubAnf[sel]'hSel
  unfold compSimDispatchVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
      cases hRng : (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) with
      | true =>
          change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hVer
          rw [hRng] at hVer; cases hVer
      | false =>
          change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hVer
          rw [hRng] at hVer
          simp only [Bool.false_eq_true, ↓reduceIte, List.all_eq_true] at hVer
          have hBounds : 2 ≤ pubAnf.length ∧ pubAnf.length ≤ 17 := by
            simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not] at hRng
            omega
          -- Every public ANF method is non-constructor and emittable.
          have hNoCtor : ∀ x ∈ pubAnf, x.name ≠ "constructor" := by
            intro x hx heq
            have hCx := hVer x hx
            unfold checkDispatchPublicMethod at hCx
            simp [heq] at hCx
          -- Extract compiled bytes and public StackMethods list.
          have hBytesEq : bytes = Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) := by
            unfold Pipeline.compileSafe at hComp
            cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
            | error e => simp [hVal, Bind.bind, Except.bind] at hComp
            | ok _ => simp [hVal, Bind.bind, Except.bind] at hComp; exact hComp.symm
          let pubStack := pubAnf.map (fun x =>
            let sm := Lower.lowerMethod p.methods p.properties x
            { sm with ops := Pipeline.peepholeMethodOps sm.ops })
          have hPubStackEq : Emit.publicMethodsOf (Pipeline.peepholeProgram (Lower.lower p)) = pubStack :=
            peepholeProgram_publicMethodsOf_eq p hNoCtor
          have hEmitAll : ∀ sm ∈ pubStack, compEmittableOpsExt (foldPushRollPick sm.ops) = true := by
            intro sm hsm
            obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hsm
            have hCx := hVer x hx
            unfold checkDispatchPublicMethod at hCx
            cases hc : (x.name == "constructor") with
            | true => simp [hc] at hCx
            | false =>
                simp only [hc, Bool.false_eq_true, ↓reduceIte] at hCx
                cases hd : dispatchDistinctNames (x.params.map (·.name)) with
                | false => simp [hd] at hCx
                | true =>
                    simp only [hd, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hCx
                    cases he : checkExtMethod p.methods p.properties x with
                    | false => simp [he] at hCx
                    | true =>
                        simp only [he, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hCx
                        cases hg : initialParamTypes? x.params with
                        | none => simp [hg] at hCx
                        | some _ =>
                            simp only [hg, Bool.and_eq_true] at hCx
                            exact hCx.1.2
          -- 1. Parse emitted dispatch bytes into canonicalized `dispatchOps`.
          have hParse : parseScript bytes =
              .ok (dispatchOps 0 (pubStack.map (fun x => { x with ops := canonOpsExt (foldPushRollPick x.ops) }))) := by
            rw [hBytesEq]
            exact parseScript_emitFast_dispatch (Pipeline.peepholeProgram (Lower.lower p)) pubStack
              hPubStackEq (by simp [pubStack]; omega) (by simp [pubStack]; omega) hEmitAll
          -- 2. Extract checks for the selected method `m = pubAnf[sel]`.
          have hmMem : m ∈ pubAnf := List.getElem_mem hSel
          have hCm := hVer m hmMem
          unfold checkDispatchPublicMethod at hCm
          have hmNeCtor : (m.name == "constructor") = false := beq_false_of_ne (hNoCtor m hmMem)
          simp only [hmNeCtor, Bool.false_eq_true, ↓reduceIte] at hCm
          cases hDist : dispatchDistinctNames (m.params.map (·.name)) with
          | false => simp [hDist] at hCm
          | true =>
              simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hCm
              cases hExt : checkExtMethod p.methods p.properties m with
              | false => simp [hExt] at hCm
              | true =>
                  simp only [hExt, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hCm
                  have hΓ0' : initialParamTypes? m.params = some Γ0 := hΓ0
                  rw [hΓ0'] at hCm
                  simp only [Bool.and_eq_true] at hCm
                  obtain ⟨⟨hPeepOK, _⟩, hCanonOK⟩ := hCm
                  -- 3. Route selector `sel` through `dispatchOps`.
                  let canonStack := pubStack.map (fun x => { x with ops := canonOpsExt (foldPushRollPick x.ops) })
                  have hSelCanon : sel < canonStack.length := by simp [canonStack, pubStack]; exact hSel
                  let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
                  let foldedOps := foldPushRollPick finalOps
                  have hRoute :
                      Pipeline.Soundness.runParsedBytes bytes
                        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } =
                      runOps (canonOpsExt foldedOps) initialStack := by
                    unfold Pipeline.Soundness.runParsedBytes
                    rw [hParse]; dsimp only
                    change runOps (dispatchOps 0 canonStack)
                      { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = _
                    have hR := runOps_dispatchOps_valid canonStack 0 sel hSelCanon
                      initialStack.stack initialStack
                    simp only [Nat.zero_add] at hR
                    rw [hR]
                    have hOpsAt : canonStack[sel].ops = canonOpsExt foldedOps := by
                      simp [canonStack, pubStack, foldedOps, finalOps, m]
                    rw [hOpsAt]
                  -- 4. Compose canonical acceptance + push-roll/pick fold + peephole + MethodExt lowering!
                  have hLen0 : initialStack.stack.length = m.params.length := by
                    rw [hInv.lenEq]; simp [m, pubAnf]
                  have hCanonAcc :
                      scriptAccepts (runOps (canonOpsExt foldedOps) initialStack) =
                      scriptAccepts (runOps foldedOps initialStack) :=
                    scriptAccepts_canonOpsExt_eq_of_checkCanonMethod foldedOps m.params.length hCanonOK initialStack hLen0 hAlt0
                  have hFoldRun : runOps foldedOps initialStack = runOps finalOps initialStack :=
                    runOps_foldPushRollPick finalOps initialStack
                  have hMatch0 := stackMatchesTypes_of_entry_d m.params Γ0 initialAnf initialStack
                    hΓ0' hDist hInv hT
                  have hPeepEq :
                      runOps finalOps initialStack =
                      runOps (Lower.lowerMethod p.methods p.properties m).ops initialStack :=
                    peepholeMethodOps_runOps_eq_of_ifTypesOK
                      (Lower.lowerMethod p.methods p.properties m).ops (Γ0.map Prod.snd).reverse
                      initialStack hMatch0 hAlt0 hPeepOK
                  have hSim := sim_lowerMethod_ext p m initialAnf initialStack Γ0
                    hΓ0' hExt hInv hT hProps hParams
                  unfold acceptAgrees at hSim ⊢
                  rw [hRoute, hCanonAcc, hFoldRun, hPeepEq]
                  exact hSim

/-- **Companion Theorem: Out-of-Range Selector Rejection
(`compileSafe_compSim_dispatch_invalid_selector_rejects`).**

For ANY contract `p` accepted by `compSimDispatchVerifiedB`, compiled via
`Pipeline.compileSafe p = .ok bytes`, and ANY out-of-range selector
(`sel < 0 ∨ sel ≥ pubMethods.length`), executing the compiled Bitcoin Script bytes
with `sel` on top of any argument stack rejects (`scriptAccepts = false`). -/
theorem compileSafe_compSim_dispatch_invalid_selector_rejects
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Int) (hOut : sel < 0 ∨ sel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length)
    (initialStack : StackState)
    (hVer : compSimDispatchVerifiedB p = true)
    (hComp : Pipeline.compileSafe p = .ok bytes) :
    scriptAccepts
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint sel :: initialStack.stack }) = false := by
  let pubAnf := p.methods.filter (·.isPublic)
  unfold compSimDispatchVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
      cases hRng : (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) with
      | true =>
          change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hVer
          rw [hRng] at hVer; cases hVer
      | false =>
          change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hVer
          rw [hRng] at hVer
          simp only [Bool.false_eq_true, ↓reduceIte, List.all_eq_true] at hVer
          have hBounds : 2 ≤ pubAnf.length ∧ pubAnf.length ≤ 17 := by
            simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not] at hRng
            omega
          have hNoCtor : ∀ x ∈ pubAnf, x.name ≠ "constructor" := by
            intro x hx heq
            have hCx := hVer x hx
            unfold checkDispatchPublicMethod at hCx
            simp [heq] at hCx
          have hBytesEq : bytes = Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) := by
            unfold Pipeline.compileSafe at hComp
            cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
            | error e => simp [hVal, Bind.bind, Except.bind] at hComp
            | ok _ => simp [hVal, Bind.bind, Except.bind] at hComp; exact hComp.symm
          let pubStack := pubAnf.map (fun x =>
            let sm := Lower.lowerMethod p.methods p.properties x
            { sm with ops := Pipeline.peepholeMethodOps sm.ops })
          have hPubStackEq : Emit.publicMethodsOf (Pipeline.peepholeProgram (Lower.lower p)) = pubStack :=
            peepholeProgram_publicMethodsOf_eq p hNoCtor
          have hEmitAll : ∀ sm ∈ pubStack, compEmittableOpsExt (foldPushRollPick sm.ops) = true := by
            intro sm hsm
            obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hsm
            have hCx := hVer x hx
            unfold checkDispatchPublicMethod at hCx
            cases hc : (x.name == "constructor") with
            | true => simp [hc] at hCx
            | false =>
                simp only [hc, Bool.false_eq_true, ↓reduceIte] at hCx
                cases hd : dispatchDistinctNames (x.params.map (·.name)) with
                | false => simp [hd] at hCx
                | true =>
                    simp only [hd, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hCx
                    cases he : checkExtMethod p.methods p.properties x with
                    | false => simp [he] at hCx
                    | true =>
                        simp only [he, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hCx
                        cases hg : initialParamTypes? x.params with
                        | none => simp [hg] at hCx
                        | some _ =>
                            simp only [hg, Bool.and_eq_true] at hCx
                            exact hCx.1.2
          have hParse : parseScript bytes =
              .ok (dispatchOps 0 (pubStack.map (fun x => { x with ops := canonOpsExt (foldPushRollPick x.ops) }))) := by
            rw [hBytesEq]
            exact parseScript_emitFast_dispatch (Pipeline.peepholeProgram (Lower.lower p)) pubStack
              hPubStackEq (by simp [pubStack]; omega) (by simp [pubStack]; omega) hEmitAll
          let canonStack := pubStack.map (fun x => { x with ops := canonOpsExt (foldPushRollPick x.ops) })
          have hCanonNe : canonStack ≠ [] := by
            intro h
            have hL := congrArg List.length h
            simp only [canonStack, pubStack, List.length_map, List.length_nil] at hL
            have hGe2 := hBounds.1; omega
          have hOutCanon : sel < Int.ofNat 0 ∨ sel ≥ Int.ofNat (0 + canonStack.length) := by
            simp only [canonStack, pubStack, List.length_map, Nat.zero_add, Int.ofNat_eq_natCast]
            simp only [Int.ofNat_eq_natCast] at hOut
            exact hOut
          unfold Pipeline.Soundness.runParsedBytes
          rw [hParse]; dsimp only
          change scriptAccepts (runOps (dispatchOps 0 canonStack)
            { initialStack with stack := .vBigint sel :: initialStack.stack }) = false
          rw [runOps_dispatchOps_invalid canonStack 0 hCanonNe sel hOutCanon initialStack.stack initialStack]
          rfl

/-! ## Wave 8 Nested-Call Multi-Method Dispatch Gate & Theorems (`evalBindingsPFuel`) -/

/-- Decidable static verification gate for one public method inside a multi-method
dispatch contract with arbitrary-depth (`≤ defaultInlineBudget`) private helper chains. -/
def checkDispatchPublicMethodFuel (progMethods : List ANFMethod) (props : List ANFProperty)
    (m : ANFMethod) : Bool :=
  if m.name == "constructor" then false
  else if !dispatchDistinctNames (m.params.map (·.name)) then false
  else if !checkExtMethodFuel progMethods props m then false
  else
    match initialParamTypes? m.params with
    | none => false
    | some Γ0 =>
        let loweredOps := (Lower.lowerMethod progMethods props m).ops
        let finalOps := Pipeline.peepholeMethodOps loweredOps
        let foldedOps := foldPushRollPick finalOps
        let ts0 := (Γ0.map Prod.snd).reverse
        peepholeIfTypesOK loweredOps ts0 &&
        compEmittableOpsExt foldedOps &&
        checkCanonMethod foldedOps m.params.length

/-- **Decidable Wave 8 multi-method dispatch verification gate (arbitrary-depth private helpers).** -/
def compSimDispatchFuelVerifiedB (p : ANFProgram) : Bool :=
  if !WF.programIsWF p then false
  else
    let pubMethods := p.methods.filter (·.isPublic)
    if pubMethods.length < 2 || pubMethods.length > 17 then false
    else pubMethods.all (checkDispatchPublicMethodFuel p.methods p.properties)

/-- **Wave 8 Headline Theorem: Multi-Method Dispatch Soundness with Chained Private Helpers
(`compileSafe_compSim_dispatch_nestedCall_acceptAgrees`).** -/
theorem compileSafe_compSim_dispatch_nestedCall_acceptAgrees
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimDispatchFuelVerifiedB p = true)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf
        ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  let pubAnf := p.methods.filter (·.isPublic)
  let m := pubAnf[sel]'hSel
  unfold compSimDispatchFuelVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
      cases hRng : (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) with
      | true =>
          change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hVer
          rw [hRng] at hVer; cases hVer
      | false =>
          change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hVer
          rw [hRng] at hVer
          simp only [Bool.false_eq_true, ↓reduceIte, List.all_eq_true] at hVer
          have hBounds : 2 ≤ pubAnf.length ∧ pubAnf.length ≤ 17 := by
            simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not] at hRng
            omega
          have hNoCtor : ∀ x ∈ pubAnf, x.name ≠ "constructor" := by
            intro x hx heq
            have hCx := hVer x hx
            unfold checkDispatchPublicMethodFuel at hCx
            simp [heq] at hCx
          have hBytesEq : bytes = Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) := by
            unfold Pipeline.compileSafe at hComp
            cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
            | error e => simp [hVal, Bind.bind, Except.bind] at hComp
            | ok _ => simp [hVal, Bind.bind, Except.bind] at hComp; exact hComp.symm
          let pubStack := pubAnf.map (fun x =>
            let sm := Lower.lowerMethod p.methods p.properties x
            { sm with ops := Pipeline.peepholeMethodOps sm.ops })
          have hPubStackEq : Emit.publicMethodsOf (Pipeline.peepholeProgram (Lower.lower p)) = pubStack :=
            peepholeProgram_publicMethodsOf_eq p hNoCtor
          have hEmitAll : ∀ sm ∈ pubStack, compEmittableOpsExt (foldPushRollPick sm.ops) = true := by
            intro sm hsm
            obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hsm
            have hCx := hVer x hx
            unfold checkDispatchPublicMethodFuel at hCx
            cases hc : (x.name == "constructor") with
            | true => simp [hc] at hCx
            | false =>
                simp only [hc, Bool.false_eq_true, ↓reduceIte] at hCx
                cases hd : dispatchDistinctNames (x.params.map (·.name)) with
                | false => simp [hd] at hCx
                | true =>
                    simp only [hd, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hCx
                    cases he : checkExtMethodFuel p.methods p.properties x with
                    | false => simp [he] at hCx
                    | true =>
                        simp only [he, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hCx
                        cases hg : initialParamTypes? x.params with
                        | none => simp [hg] at hCx
                        | some _ =>
                            simp only [hg, Bool.and_eq_true] at hCx
                            exact hCx.1.2
          have hParse : parseScript bytes =
              .ok (dispatchOps 0 (pubStack.map (fun x => { x with ops := canonOpsExt (foldPushRollPick x.ops) }))) := by
            rw [hBytesEq]
            exact parseScript_emitFast_dispatch (Pipeline.peepholeProgram (Lower.lower p)) pubStack
              hPubStackEq (by simp [pubStack]; omega) (by simp [pubStack]; omega) hEmitAll
          have hmMem : m ∈ pubAnf := List.getElem_mem hSel
          have hCm := hVer m hmMem
          unfold checkDispatchPublicMethodFuel at hCm
          have hmNeCtor : (m.name == "constructor") = false := beq_false_of_ne (hNoCtor m hmMem)
          simp only [hmNeCtor, Bool.false_eq_true, ↓reduceIte] at hCm
          cases hDist : dispatchDistinctNames (m.params.map (·.name)) with
          | false => simp [hDist] at hCm
          | true =>
              simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hCm
              cases hExt : checkExtMethodFuel p.methods p.properties m with
              | false => simp [hExt] at hCm
              | true =>
                  simp only [hExt, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hCm
                  have hΓ0' : initialParamTypes? m.params = some Γ0 := hΓ0
                  rw [hΓ0'] at hCm
                  simp only [Bool.and_eq_true] at hCm
                  obtain ⟨⟨hPeepOK, _⟩, hCanonOK⟩ := hCm
                  let canonStack := pubStack.map (fun x => { x with ops := canonOpsExt (foldPushRollPick x.ops) })
                  have hSelCanon : sel < canonStack.length := by simp [canonStack, pubStack]; exact hSel
                  let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
                  let foldedOps := foldPushRollPick finalOps
                  have hRoute :
                      Pipeline.Soundness.runParsedBytes bytes
                        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } =
                      runOps (canonOpsExt foldedOps) initialStack := by
                    unfold Pipeline.Soundness.runParsedBytes
                    rw [hParse]; dsimp only
                    change runOps (dispatchOps 0 canonStack)
                      { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = _
                    have hR := runOps_dispatchOps_valid canonStack 0 sel hSelCanon
                      initialStack.stack initialStack
                    simp only [Nat.zero_add] at hR
                    rw [hR]
                    have hOpsAt : canonStack[sel].ops = canonOpsExt foldedOps := by
                      simp [canonStack, pubStack, foldedOps, finalOps, m]
                    rw [hOpsAt]
                  have hLen0 : initialStack.stack.length = m.params.length := by
                    rw [hInv.lenEq]; simp [m, pubAnf]
                  have hCanonAcc :
                      scriptAccepts (runOps (canonOpsExt foldedOps) initialStack) =
                      scriptAccepts (runOps foldedOps initialStack) :=
                    scriptAccepts_canonOpsExt_eq_of_checkCanonMethod foldedOps m.params.length hCanonOK initialStack hLen0 hAlt0
                  have hFoldRun : runOps foldedOps initialStack = runOps finalOps initialStack :=
                    runOps_foldPushRollPick finalOps initialStack
                  have hMatch0 := stackMatchesTypes_of_entry_d m.params Γ0 initialAnf initialStack
                    hΓ0' hDist hInv hT
                  have hPeepEq :
                      runOps finalOps initialStack =
                      runOps (Lower.lowerMethod p.methods p.properties m).ops initialStack :=
                    peepholeMethodOps_runOps_eq_of_ifTypesOK
                      (Lower.lowerMethod p.methods p.properties m).ops (Γ0.map Prod.snd).reverse
                      initialStack hMatch0 hAlt0 hPeepOK
                  have hSim := sim_lowerMethod_ext_fuel p m initialAnf initialStack Γ0
                    hΓ0' hExt hInv hT hProps hParams
                  unfold acceptAgrees at hSim ⊢
                  rw [hRoute, hCanonAcc, hFoldRun, hPeepEq]
                  exact hSim

/-- **Companion Theorem: Out-of-Range Selector Rejection for Nested-Call Dispatch.** -/
theorem compileSafe_compSim_dispatch_nestedCall_invalid_selector_rejects
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Int) (hOut : sel < 0 ∨ sel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length)
    (initialStack : StackState)
    (hVer : compSimDispatchFuelVerifiedB p = true)
    (hComp : Pipeline.compileSafe p = .ok bytes) :
    scriptAccepts
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint sel :: initialStack.stack }) = false := by
  let pubAnf := p.methods.filter (·.isPublic)
  unfold compSimDispatchFuelVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
      cases hRng : (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) with
      | true =>
          change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hVer
          rw [hRng] at hVer; cases hVer
      | false =>
          change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hVer
          rw [hRng] at hVer
          simp only [Bool.false_eq_true, ↓reduceIte, List.all_eq_true] at hVer
          have hBounds : 2 ≤ pubAnf.length ∧ pubAnf.length ≤ 17 := by
            simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not] at hRng
            omega
          have hNoCtor : ∀ x ∈ pubAnf, x.name ≠ "constructor" := by
            intro x hx heq
            have hCx := hVer x hx
            unfold checkDispatchPublicMethodFuel at hCx
            simp [heq] at hCx
          have hBytesEq : bytes = Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) := by
            unfold Pipeline.compileSafe at hComp
            cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
            | error e => simp [hVal, Bind.bind, Except.bind] at hComp
            | ok _ => simp [hVal, Bind.bind, Except.bind] at hComp; exact hComp.symm
          let pubStack := pubAnf.map (fun x =>
            let sm := Lower.lowerMethod p.methods p.properties x
            { sm with ops := Pipeline.peepholeMethodOps sm.ops })
          have hPubStackEq : Emit.publicMethodsOf (Pipeline.peepholeProgram (Lower.lower p)) = pubStack :=
            peepholeProgram_publicMethodsOf_eq p hNoCtor
          have hEmitAll : ∀ sm ∈ pubStack, compEmittableOpsExt (foldPushRollPick sm.ops) = true := by
            intro sm hsm
            obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hsm
            have hCx := hVer x hx
            unfold checkDispatchPublicMethodFuel at hCx
            cases hc : (x.name == "constructor") with
            | true => simp [hc] at hCx
            | false =>
                simp only [hc, Bool.false_eq_true, ↓reduceIte] at hCx
                cases hd : dispatchDistinctNames (x.params.map (·.name)) with
                | false => simp [hd] at hCx
                | true =>
                    simp only [hd, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hCx
                    cases he : checkExtMethodFuel p.methods p.properties x with
                    | false => simp [he] at hCx
                    | true =>
                        simp only [he, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hCx
                        cases hg : initialParamTypes? x.params with
                        | none => simp [hg] at hCx
                        | some _ =>
                            simp only [hg, Bool.and_eq_true] at hCx
                            exact hCx.1.2
          have hParse : parseScript bytes =
              .ok (dispatchOps 0 (pubStack.map (fun x => { x with ops := canonOpsExt (foldPushRollPick x.ops) }))) := by
            rw [hBytesEq]
            exact parseScript_emitFast_dispatch (Pipeline.peepholeProgram (Lower.lower p)) pubStack
              hPubStackEq (by simp [pubStack]; omega) (by simp [pubStack]; omega) hEmitAll
          let canonStack := pubStack.map (fun x => { x with ops := canonOpsExt (foldPushRollPick x.ops) })
          have hCanonNe : canonStack ≠ [] := by
            intro h
            have hL := congrArg List.length h
            simp only [canonStack, pubStack, List.length_map, List.length_nil] at hL
            have hGe2 := hBounds.1; omega
          have hOutCanon : sel < Int.ofNat 0 ∨ sel ≥ Int.ofNat (0 + canonStack.length) := by
            simp only [canonStack, pubStack, List.length_map, Nat.zero_add, Int.ofNat_eq_natCast]
            simp only [Int.ofNat_eq_natCast] at hOut
            exact hOut
          unfold Pipeline.Soundness.runParsedBytes
          rw [hParse]; dsimp only
          change scriptAccepts (runOps (dispatchOps 0 canonStack)
            { initialStack with stack := .vBigint sel :: initialStack.stack }) = false
          rw [runOps_dispatchOps_invalid canonStack 0 hCanonNe sel hOutCanon initialStack.stack initialStack]
          rfl

end CompSim
end RunarVerification.Stack
