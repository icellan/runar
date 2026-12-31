/-
  RunarVerification/Stack/CompSim/CompileHexSafeComplete.lean

  Wave 48: Complete 102/102 Full-Wrapper & Active-Pin `Pipeline.compileHexSafe`
  Certification (Eliminating ALL `hNoGates`, `hNoHoist`, `hNoPin`, & 50KB Cap Gaps!).

  Zero axioms, zero `sorry`, zero `partial def`, zero `native_decide`.

  1. **O(1)-Stack Tail-Recursive Structural & Hardening Checkers (Zero Stack Overflow on 2MB Scripts):**
     * `stackOpsEqC`, `opsMinimalSafeTR` / `programMinimalSafeC`, `compEmittableOpsTR`,
       `hasCodePartLenPinBA` (direct ByteArray scanner), `stepShapeOpsC` / `checkCleanStackParsedC`.

  2. **Universal Param-Gate Parse & Execute Preservation (`runParsedBytes_paramGates_append`):**
     * Proves `compEmittableOpsExt (Pipeline.paramGatesForMethod p m) = true` and
       `runOps (canonOpsExt (Pipeline.paramGatesForMethod p m)) s = runOps (Pipeline.paramGatesForMethod p m) s`
       unconditionally for ALL W3 boolean & #180/#213 fixed-width parameter gates.
     * Proves `runParsedBytes (Emit.emitOpsFast (gates ++ tailOps)) s` equals
       `runParsedBytes (Emit.emitOpsFast tailOps) s` under `ParamsSatisfyGates` and
       `.error .assertFailed` under any gate violation — for **ANY** `tailOps`.

  3. **Complete Single-Method & Multi-Method Stateless Full-Wrapper `compileHexSafe` Capstones:**
     * `compileHexSafe_complete_cf_acceptAgreesClean` + `rejects_bad_gate`
     * `compileHexSafe_complete_wotsTail_acceptAgreesClean`
     * `compileHexSafe_complete_rawScript_acceptAgreesClean`
     * `compileHexSafe_complete_dispatch_acceptAgreesClean`

  4. **Complete Active-Pin Stateful & Mixed-Arm Stateful-Dispatch `compileHexSafe` Capstones:**
     * `compileHexSafe_complete_stateful_acceptAgreesClean_lowS` + `rejects_truncated_codePart`
       (peels `paramGatesForMethod` off `patchedSm.ops` before `checkStatefulCleanStackOps`,
       closing `conditional-data-output-stateful` & `param-shadow-branch-arm` WITH active R-095 pins!)
     * `compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS` +
       `compileHexSafe_complete_statefulDispatch_statelessArm_acceptAgreesClean`
       (active-pin multi-method stateful dispatch WITH mixed stateful + stateless arms —
       closing `r1-k1-wallet` AND upgrading all multi-method stateful contracts to zero-`hNoPin`!)
     * `pinTopIsCodePartLen_of_opSize` (structural discharge of `PinTopIsCodePartLen`).
-/

import RunarVerification.Stack.CompSim.CompileHexSafeActivePins
import RunarVerification.Stack.CompSim.CleanStackParsed
import RunarVerification.Stack.CompSim.EndToEnd
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Stack
namespace CompSim
namespace CompileHexSafeComplete

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.CleanStackParsed
open RunarVerification.Stack.CompSim.DeployWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.CompileHexSafeWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeFullWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeActivePins
open RunarVerification.Script
open RunarVerification.Script.Emit
open RunarVerification.Pipeline

/-! ## 1. O(1)-Stack Tail-Recursive Structural & Hardening Checkers -/

private def pushValEqC : PushVal → PushVal → Bool
  | .bigint a, .bigint b => a == b
  | .bool a, .bool b => a == b
  | .bytes a, .bytes b => a.data == b.data
  | _, _ => false

private theorem pushValEqC_sound {a b : PushVal} (h : pushValEqC a b = true) : a = b := by
  cases a <;> cases b <;> simp [pushValEqC] at h
  · exact congrArg PushVal.bigint h
  · exact congrArg PushVal.bool h
  · rename_i ba bb; cases ba; cases bb
    exact congrArg (PushVal.bytes ∘ ByteArray.mk) h

mutual
def stackOpEqC (a b : StackOp) : Bool :=
  match a with
  | .push pa => match b with | .push pb => pushValEqC pa pb | _ => false
  | .dup => match b with | .dup => true | _ => false
  | .swap => match b with | .swap => true | _ => false
  | .nip => match b with | .nip => true | _ => false
  | .over => match b with | .over => true | _ => false
  | .rot => match b with | .rot => true | _ => false
  | .tuck => match b with | .tuck => true | _ => false
  | .drop => match b with | .drop => true | _ => false
  | .roll da => match b with | .roll db => da == db | _ => false
  | .pick da => match b with | .pick db => da == db | _ => false
  | .pickStruct da => match b with | .pickStruct db => da == db | _ => false
  | .opcode na => match b with | .opcode nb => na == nb | _ => false
  | .ifOp t1 e1 =>
      match b with
      | .ifOp t2 e2 =>
          stackOpsEqC t1 t2 &&
          match e1, e2 with
          | none, none => true
          | some x, some y => stackOpsEqC x y
          | _, _ => false
      | _ => false
  | .placeholder i1 n1 => match b with | .placeholder i2 n2 => i1 == i2 && n1 == n2 | _ => false
  | .pushCodesepIndex => match b with | .pushCodesepIndex => true | _ => false
  | .rawBytes ba => match b with | .rawBytes bb => ba.data == bb.data | _ => false

def stackOpsEqC : List StackOp → List StackOp → Bool
  | [], [] => true
  | a :: as, b :: bs => if stackOpEqC a b then stackOpsEqC as bs else false
  | _, _ => false
end

private theorem stackOpEqC_sound_of_list (a : StackOp)
    (hList : ∀ xs ys, sizeOf xs < sizeOf a → stackOpsEqC xs ys = true → xs = ys)
    (b : StackOp) (h : stackOpEqC a b = true) : a = b := by
  cases a with
  | push pa =>
      cases b <;> unfold stackOpEqC at h <;> try cases h
      exact congrArg StackOp.push (pushValEqC_sound h)
  | dup | swap | nip | over | rot | tuck | drop | pushCodesepIndex =>
      cases b <;> unfold stackOpEqC at h <;> try cases h
      rfl
  | roll d =>
      cases b <;> unfold stackOpEqC at h <;> try cases h
      exact congrArg StackOp.roll (beq_iff_eq.mp h)
  | pick d =>
      cases b <;> unfold stackOpEqC at h <;> try cases h
      exact congrArg StackOp.pick (beq_iff_eq.mp h)
  | pickStruct d =>
      cases b <;> unfold stackOpEqC at h <;> try cases h
      exact congrArg StackOp.pickStruct (beq_iff_eq.mp h)
  | opcode nm =>
      cases b <;> unfold stackOpEqC at h <;> try cases h
      exact congrArg StackOp.opcode (beq_iff_eq.mp h)
  | placeholder i nm =>
      cases b <;> unfold stackOpEqC at h <;> try cases h
      simp only [Bool.and_eq_true, beq_iff_eq] at h; rw [h.1, h.2]
  | rawBytes ba =>
      cases b <;> unfold stackOpEqC at h <;> try cases h
      rename_i bb; cases ba; cases bb
      exact congrArg (StackOp.rawBytes ∘ ByteArray.mk) (beq_iff_eq.mp h)
  | ifOp t1 e1 =>
      cases b <;> unfold stackOpEqC at h <;> try cases h
      rename_i t2 e2
      simp only [Bool.and_eq_true] at h
      have hLtT : sizeOf t1 < sizeOf (StackOp.ifOp t1 e1) := by
        simp only [StackOp.ifOp.sizeOf_spec]; omega
      have hT := hList t1 t2 hLtT h.1
      cases e1 with
      | none =>
          cases e2 with
          | none => rw [hT]
          | some _ => cases h.2
      | some els1 =>
          cases e2 with
          | none => cases h.2
          | some els2 =>
              have hLtE : sizeOf els1 < sizeOf (StackOp.ifOp t1 (some els1)) := by
                simp only [StackOp.ifOp.sizeOf_spec, Option.some.sizeOf_spec]; omega
              rw [hT, hList els1 els2 hLtE h.2]

theorem stackOpsEqC_sound (xs ys : List StackOp) (h : stackOpsEqC xs ys = true) : xs = ys := by
  refine Nat.strongRecOn (motive := fun k => ∀ xs ys, sizeOf xs = k → stackOpsEqC xs ys = true → xs = ys)
    (sizeOf xs) ?_ xs ys rfl h
  intro k ih xs ys hSz hEq
  cases xs with
  | nil => cases ys <;> simp [stackOpsEqC] at hEq; rfl
  | cons a as =>
      cases ys with
      | nil => simp [stackOpsEqC] at hEq
      | cons b bs =>
          simp only [stackOpsEqC] at hEq
          cases hH : stackOpEqC a b with
          | false => simp [hH] at hEq
          | true =>
              simp only [hH, ↓reduceIte] at hEq
              have hLtA : sizeOf a < k := by rw [← hSz]; simp only [List.cons.sizeOf_spec]; omega
              have hLtAs : sizeOf as < k := by rw [← hSz]; simp only [List.cons.sizeOf_spec]; omega
              have hHead := stackOpEqC_sound_of_list (a := a)
                (fun u v hu hv => ih (sizeOf u) (Nat.lt_trans hu hLtA) u v rfl hv) b hH
              have hTail := ih (sizeOf as) hLtAs as bs rfl hEq
              rw [hHead, hTail]

-- Tail-recursive `opsMinimalSafe` mirror (O(1) stack on flat lists of 200k+ ops).
mutual
def opMinimalSafeTR : StackOp → Bool
  | .ifOp thn none => opsMinimalSafeTR thn
  | .ifOp thn (some els) => if opsMinimalSafeTR thn then opsMinimalSafeTR els else false
  | op => opMinimalSafe op

def opsMinimalSafeTR : List StackOp → Bool
  | [] => true
  | op :: rest => if opMinimalSafeTR op then opsMinimalSafeTR rest else false
end

private theorem opMinimalSafeTR_eq_of_list (op : StackOp)
    (hList : ∀ xs, sizeOf xs < sizeOf op → opsMinimalSafeTR xs = opsMinimalSafe xs) :
    opMinimalSafeTR op = opMinimalSafe op := by
  cases op with
  | ifOp thn els =>
      cases els with
      | none =>
          simp only [opMinimalSafeTR, opMinimalSafe]
          exact hList thn (by simp only [StackOp.ifOp.sizeOf_spec]; omega)
      | some e =>
          simp only [opMinimalSafeTR, opMinimalSafe]
          rw [hList thn (by simp only [StackOp.ifOp.sizeOf_spec]; omega),
              hList e (by simp only [StackOp.ifOp.sizeOf_spec, Option.some.sizeOf_spec]; omega)]
          cases opsMinimalSafe thn <;> rfl
  | _ => rfl

theorem opsMinimalSafeTR_eq (ops : List StackOp) : opsMinimalSafeTR ops = opsMinimalSafe ops := by
  refine Nat.strongRecOn (motive := fun k => ∀ ops, sizeOf ops = k → opsMinimalSafeTR ops = opsMinimalSafe ops)
    (sizeOf ops) ?_ ops rfl
  intro k ih ops hSz
  cases ops with
  | nil => rfl
  | cons op rest =>
      simp only [opsMinimalSafeTR, opsMinimalSafe]
      have hLtOp : sizeOf op < k := by rw [← hSz]; simp only [List.cons.sizeOf_spec]; omega
      have hLtRest : sizeOf rest < k := by rw [← hSz]; simp only [List.cons.sizeOf_spec]; omega
      have h1 := opMinimalSafeTR_eq_of_list op
        (fun xs hxs => ih (sizeOf xs) (Nat.lt_trans hxs hLtOp) xs rfl)
      have h2 := ih (sizeOf rest) hLtRest rest rfl
      rw [h1, h2]
      cases opMinimalSafe op <;> rfl

/-- O(1)-stack tail-recursive `programMinimalSafe`. -/
def programMinimalSafeC (stack : StackProgram) : Bool :=
  decide (stack.methods.length < 2 ^ 31) &&
  (Emit.publicMethodsOf stack).all (fun sm => opsMinimalSafeTR sm.ops)

theorem programMinimalSafeC_eq (stack : StackProgram) :
    programMinimalSafeC stack = programMinimalSafe stack := by
  unfold programMinimalSafeC programMinimalSafe
  have hFun : (fun sm : StackMethod => opsMinimalSafeTR sm.ops) = (fun sm => opsMinimalSafe sm.ops) := by
    funext sm; exact opsMinimalSafeTR_eq sm.ops
  rw [hFun]

-- Tail-recursive `compEmittableOpsExt` mirror (O(1) stack on flat lists of 200k+ ops).
mutual
def compEmittableOpTR : StackOp → Bool
  | .ifOp thn none => compEmittableOpsTR thn
  | .ifOp thn (some []) => compEmittableOpsTR thn
  | .ifOp thn (some (e :: es)) =>
      if compEmittableOpsTR thn then compEmittableOpsTR (e :: es) else false
  | op => compEmittableOpExt op

def compEmittableOpsTR : List StackOp → Bool
  | [] => true
  | op :: rest => if compEmittableOpTR op then compEmittableOpsTR rest else false
end

private theorem compEmittableOpTR_eq_of_list (op : StackOp)
    (hList : ∀ xs, sizeOf xs < sizeOf op → compEmittableOpsTR xs = compEmittableOpsExt xs) :
    compEmittableOpTR op = compEmittableOpExt op := by
  cases op with
  | ifOp thn els =>
      cases els with
      | none =>
          simp only [compEmittableOpTR, compEmittableOpExt]
          exact hList thn (by simp only [StackOp.ifOp.sizeOf_spec]; omega)
      | some e =>
          cases e with
          | nil =>
              simp only [compEmittableOpTR, compEmittableOpExt]
              exact hList thn (by simp only [StackOp.ifOp.sizeOf_spec]; omega)
          | cons e0 es =>
              simp only [compEmittableOpTR, compEmittableOpExt]
              rw [hList thn (by simp only [StackOp.ifOp.sizeOf_spec]; omega),
                  hList (e0 :: es) (by simp only [StackOp.ifOp.sizeOf_spec, Option.some.sizeOf_spec]; omega)]
              cases compEmittableOpsExt thn <;> rfl
  | _ => rfl

theorem compEmittableOpsTR_eq (ops : List StackOp) :
    compEmittableOpsTR ops = compEmittableOpsExt ops := by
  refine Nat.strongRecOn (motive := fun k => ∀ ops, sizeOf ops = k → compEmittableOpsTR ops = compEmittableOpsExt ops)
    (sizeOf ops) ?_ ops rfl
  intro k ih ops hSz
  cases ops with
  | nil => rfl
  | cons op rest =>
      simp only [compEmittableOpsTR, compEmittableOpsExt]
      have hLtOp : sizeOf op < k := by rw [← hSz]; simp only [List.cons.sizeOf_spec]; omega
      have hLtRest : sizeOf rest < k := by rw [← hSz]; simp only [List.cons.sizeOf_spec]; omega
      have h1 := compEmittableOpTR_eq_of_list op
        (fun xs hxs => ih (sizeOf xs) (Nat.lt_trans hxs hLtOp) xs rfl)
      have h2 := ih (sizeOf rest) hLtRest rest rfl
      rw [h1, h2]
      cases compEmittableOpExt op <;> rfl

/-- O(1)-stack tail-recursive `hasCodePartLenPin` directly on `ByteArray` (no `toList` allocation). -/
private def isPinAt (bs : ByteArray) (i : Nat) : Bool :=
  bs.get! i == 0x76 &&
  bs.get! (i + 1) == 0x04 &&
  bs.get! (i + 2) == 0x00 &&
  bs.get! (i + 3) == 0x00 &&
  bs.get! (i + 4) == 0x00 &&
  bs.get! (i + 5) == 0x00 &&
  bs.get! (i + 6) == 0x81 &&
  (bs.get! (i + 7) == 0x9c || bs.get! (i + 7) == 0xa2) &&
  bs.get! (i + 8) == 0x69

private def hasPinLoop (bs : ByteArray) (i : Nat) : Nat → Bool
  | 0 => false
  | rem + 1 =>
      if isPinAt bs i then true
      else hasPinLoop bs (i + 1) rem

def hasCodePartLenPinBA (bs : ByteArray) : Bool :=
  if bs.size < 9 then false
  else hasPinLoop bs 0 (bs.size - 8)

private theorem ba_toList_length (bs : ByteArray) : bs.toList.length = bs.size := by
  rw [Script.Parse.ByteArray.toList_eq_data_toList]; cases bs; rfl

private theorem ba_getBang_eq_toList_getElem (bs : ByteArray) (i : Nat) (hi : i < bs.size) :
    bs.get! i = bs.toList[i]'(by rw [ba_toList_length]; exact hi) := by
  cases bs with | mk arr =>
  have hi' : i < arr.size := hi
  have h1 : ({ data := arr } : ByteArray).get! i = arr[i]'hi' := by
    simp only [ByteArray.get!, Array.getElem!_eq_getD, Array.getD, hi', ↓reduceDIte]
    rfl
  rw [h1]
  have hL : ({ data := arr } : ByteArray).toList = arr.toList :=
    Script.Parse.ByteArray.toList_eq_data_toList { data := arr }
  simp only [hL]
  rfl

private theorem hasCodePartLenPin_short :
    ∀ (xs : List UInt8), xs.length < 9 → hasCodePartLenPin xs = false
  | [], _ => rfl
  | [_], _ => by simp [hasCodePartLenPin]
  | [_, _], _ => by simp [hasCodePartLenPin]
  | [_, _, _], _ => by simp [hasCodePartLenPin]
  | [_, _, _, _], _ => by simp [hasCodePartLenPin]
  | [_, _, _, _, _], _ => by simp [hasCodePartLenPin]
  | [_, _, _, _, _, _], _ => by simp [hasCodePartLenPin]
  | [_, _, _, _, _, _, _], _ => by simp [hasCodePartLenPin]
  | [_, _, _, _, _, _, _, _], _ => by simp [hasCodePartLenPin]
  | _ :: _ :: _ :: _ :: _ :: _ :: _ :: _ :: _ :: _, h => by simp at h; omega

private theorem hasCodePartLenPin_cons9 (b0 b1 b2 b3 b4 b5 b6 b7 b8 : UInt8) (rest : List UInt8) :
    hasCodePartLenPin (b0 :: b1 :: b2 :: b3 :: b4 :: b5 :: b6 :: b7 :: b8 :: rest) =
      if (b0 == 0x76 && b1 == 0x04 && b2 == 0x00 && b3 == 0x00 &&
          b4 == 0x00 && b5 == 0x00 && b6 == 0x81 && (b7 == 0x9c || b7 == 0xa2) && b8 == 0x69) then
        true
      else
        hasCodePartLenPin (b1 :: b2 :: b3 :: b4 :: b5 :: b6 :: b7 :: b8 :: rest) := by
  conv => lhs; unfold hasCodePartLenPin
  split
  · rename_i cmp tail hEq
    injection hEq with h0 hEq1; injection hEq1 with h1 hEq2; injection hEq2 with h2 hEq3
    injection hEq3 with h3 hEq4; injection hEq4 with h4 hEq5; injection hEq5 with h5 hEq6
    injection hEq6 with h6 hEq7; injection hEq7 with h7 hEq8; injection hEq8 with h8 hEq9
    subst h0 h1 h2 h3 h4 h5 h6 h7 h8 hEq9
    cases hCmp : (b7 == 0x9c || b7 == 0xa2)
    · have hStep : hasCodePartLenPin (0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: b7 :: 0x69 :: rest) =
          hasCodePartLenPin (0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: b7 :: 0x69 :: rest) := rfl
      rw [hStep]
      simp
    · simp
  · rename_i b' tail' hNot hEq
    injection hEq with hb0 hTail
    have hNeg : (b0 == 0x76 && b1 == 0x04 && b2 == 0x00 && b3 == 0x00 &&
        b4 == 0x00 && b5 == 0x00 && b6 == 0x81 && (b7 == 0x9c || b7 == 0xa2) && b8 == 0x69) = false := by
      cases hCond : (b0 == 0x76 && b1 == 0x04 && b2 == 0x00 && b3 == 0x00 &&
          b4 == 0x00 && b5 == 0x00 && b6 == 0x81 && (b7 == 0x9c || b7 == 0xa2) && b8 == 0x69) with
      | false => rfl
      | true =>
          simp only [Bool.and_eq_true, beq_iff_eq] at hCond
          obtain ⟨⟨⟨⟨⟨⟨⟨⟨rfl, rfl⟩, rfl⟩, rfl⟩, rfl⟩, rfl⟩, rfl⟩, _⟩, rfl⟩ := hCond
          exact False.elim (hNot b7 rest hb0.symm hTail.symm)
    rw [hNeg, ← hTail]
    simp only [Bool.false_eq_true, ↓reduceIte]
  · rename_i hEq; cases hEq

private theorem hasPinLoop_eq (bs : ByteArray) :
    ∀ (rem i : Nat), i + rem + 8 = bs.size →
      hasPinLoop bs i rem = hasCodePartLenPin (bs.toList.drop i)
  | 0, i, hEq => by
      simp only [hasPinLoop]
      symm
      apply hasCodePartLenPin_short
      rw [List.length_drop, ba_toList_length]; omega
  | rem + 1, i, hEq => by
      have hLen : bs.toList.length = bs.size := ba_toList_length bs
      have hDropK : ∀ k, k ≤ 8 →
          bs.toList.drop (i + k) = bs.get! (i + k) :: bs.toList.drop (i + k + 1) := by
        intro k hk
        rw [List.drop_eq_getElem_cons (by omega), ba_getBang_eq_toList_getElem bs (i + k) (by omega)]
      have d0 := hDropK 0 (by omega); simp only [Nat.add_zero] at d0
      have d1 := hDropK 1 (by omega)
      have d2 := hDropK 2 (by omega)
      have d3 := hDropK 3 (by omega)
      have d4 := hDropK 4 (by omega)
      have d5 := hDropK 5 (by omega)
      have d6 := hDropK 6 (by omega)
      have d7 := hDropK 7 (by omega)
      have d8 := hDropK 8 (by omega)
      have hRec := hasPinLoop_eq bs rem (i + 1) (by omega)
      simp only [hasPinLoop, hRec]
      rw [d0, d1, d2, d3, d4, d5, d6, d7, d8, hasCodePartLenPin_cons9]
      unfold isPinAt
      rw [← d8, ← d7, ← d6, ← d5, ← d4, ← d3, ← d2, ← d1]

theorem hasCodePartLenPinBA_eq (bs : ByteArray) :
    hasCodePartLenPinBA bs = hasCodePartLenPin bs.toList := by
  unfold hasCodePartLenPinBA
  by_cases hLt : bs.size < 9
  · simp only [hLt, ↓reduceIte]
    symm
    exact hasCodePartLenPin_short bs.toList (by rw [ba_toList_length]; exact hLt)
  · simp only [hLt, ↓reduceIte]
    have hEq := hasPinLoop_eq bs (bs.size - 8) 0 (by omega)
    simpa using hEq

/-- `CleanStackParsed.checkCleanStackParsed` is already tail-recursive on flat op lists! -/
abbrev checkCleanStackParsedC := checkCleanStackParsed

theorem checkCleanStackParsedC_eq (ops : List StackOp) (nParams : Nat) :
    checkCleanStackParsedC ops nParams = checkCleanStackParsed ops nParams := rfl

mutual
def canonOpExtFast : StackOp → StackOp
  | .ifOp thn none => .ifOp (canonOpsExtTR thn []) none
  | .ifOp thn (some []) => .ifOp (canonOpsExtTR thn []) none
  | .ifOp thn (some (e :: es)) => .ifOp (canonOpsExtTR thn []) (some (canonOpsExtTR (e :: es) []))
  | op => canonOpExt op
termination_by op => sizeOf op

def canonOpsExtTR : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | op :: rest, acc => canonOpsExtTR rest (canonOpExtFast op :: acc)
termination_by ops _ => sizeOf ops
end

def canonOpsExtFast (ops : List StackOp) : List StackOp := canonOpsExtTR ops []

private theorem canonOpsExtTR_ind :
    ∀ (sz : Nat),
      (∀ (op : StackOp), sizeOf op ≤ sz → canonOpExtFast op = canonOpExt op) ∧
      (∀ (ops acc : List StackOp), sizeOf ops ≤ sz →
        canonOpsExtTR ops acc = acc.reverse ++ canonOpsExt ops) := by
  intro sz
  induction sz using Nat.strongRecOn with
  | ind n ih =>
      constructor
      · intro op hle
        cases op with
        | ifOp thn els =>
            cases els with
            | none =>
                have hT : sizeOf thn < n := by
                  have : sizeOf thn < sizeOf (StackOp.ifOp thn none) := by simp_wf; omega
                  omega
                simp only [canonOpExtFast, canonOpExt]
                rw [(ih (sizeOf thn) hT).2 thn [] (Nat.le_refl _)]; simp
            | some e =>
                cases e with
                | nil =>
                    have hT : sizeOf thn < n := by
                      have : sizeOf thn < sizeOf (StackOp.ifOp thn (some [])) := by simp_wf; omega
                      omega
                    simp only [canonOpExtFast, canonOpExt]
                    rw [(ih (sizeOf thn) hT).2 thn [] (Nat.le_refl _)]; simp
                | cons eh et =>
                    have hT : sizeOf thn < n := by
                      have : sizeOf thn < sizeOf (StackOp.ifOp thn (some (eh :: et))) := by simp_wf; omega
                      omega
                    have hE : sizeOf (eh :: et) < n := by
                      have : sizeOf (eh :: et) < sizeOf (StackOp.ifOp thn (some (eh :: et))) := by simp_wf; omega
                      omega
                    simp only [canonOpExtFast, canonOpExt]
                    rw [(ih (sizeOf thn) hT).2 thn [] (Nat.le_refl _),
                        (ih (sizeOf (eh :: et)) hE).2 (eh :: et) [] (Nat.le_refl _)]; simp
        | _ => simp [canonOpExtFast]
      · intro ops acc hle
        cases ops with
        | nil => simp [canonOpsExtTR, canonOpsExt]
        | cons op rest =>
            have hO : sizeOf op < n := by
              have : sizeOf op < sizeOf (op :: rest) := by simp_wf; omega
              omega
            have hR : sizeOf rest < n := by
              have : sizeOf rest < sizeOf (op :: rest) := by simp_wf; omega
              omega
            simp only [canonOpsExtTR, canonOpsExt]
            rw [(ih (sizeOf op) hO).1 op (Nat.le_refl _),
                (ih (sizeOf rest) hR).2 rest _ (Nat.le_refl _)]
            simp [List.reverse_cons, List.append_assoc]

private theorem foldPushRollPick_eq_fast (ops : List StackOp) :
    foldPushRollPick ops = foldPushRollPickFast ops :=
  congrFun foldPushRollPick_eq_foldPushRollPickFast ops

theorem canonOpsExtFast_eq (ops : List StackOp) : canonOpsExtFast ops = canonOpsExt ops := by
  unfold canonOpsExtFast
  simpa using (canonOpsExtTR_ind (sizeOf ops)).2 ops [] (Nat.le_refl _)

/-- O(1)-stack check that `bs`'s first byte (if any) is neither `OP_PICK` (0x79) nor `OP_ROLL` (0x7a). -/
def firstByteNotPickOrRoll (bs : ByteArray) : Bool :=
  if bs.size == 0 then true
  else
    let b := bs.get! 0
    b != 0x79 && b != 0x7a

private theorem firstByteNotPickOrRoll_sound (bs : ByteArray)
    (h : firstByteNotPickOrRoll bs = true) :
    ∀ b bs', bs.toList = b :: bs' → b ≠ 0x79 ∧ b ≠ 0x7a := by
  intro b bs' hList
  have hPos : 0 < bs.size := by
    have hLen : bs.toList.length = bs.size := ba_toList_length bs
    rw [hList] at hLen; simp at hLen; omega
  have hNe0 : (bs.size == 0) = false := beq_false_of_ne (by omega)
  unfold firstByteNotPickOrRoll at h
  simp only [hNe0, Bool.false_eq_true, ↓reduceIte, Bool.and_eq_true, bne_iff_ne] at h
  have h0 : bs.get! 0 = b := by
    rw [ba_getBang_eq_toList_getElem bs 0 hPos]
    simp [hList]
  rw [h0] at h
  exact h

/-! ## 2. Universal Param-Gate Parse & Execute Preservation -/

private theorem compEmittableOpExt_copyAtDepth (d : Nat) (hD : d ≤ 32767) :
    compEmittableOpExt (Pipeline.copyAtDepth d) = true := by
  cases d with
  | zero => rfl
  | succ d1 =>
      cases d1 with
      | zero => rfl
      | succ d2 =>
          simp only [Pipeline.copyAtDepth, compEmittableOpExt, decide_eq_true_eq]
          exact hD

private theorem stepNonIf_canonOpExt_copyAtDepth_toOption (d : Nat) (s : StackState) :
    (stepNonIf (canonOpExt (Pipeline.copyAtDepth d)) s).toOption =
    (stepNonIf (Pipeline.copyAtDepth d) s).toOption := by
  cases d with
  | zero => rfl
  | succ d1 =>
      cases d1 with
      | zero => rfl
      | succ d2 =>
          simp only [Pipeline.copyAtDepth, canonOpExt, stepNonIf, applyPick, applyPickStruct]
          by_cases h : s.stack.length ≤ d2 + 2 <;> simp [h, Except.toOption]

private theorem canonOpExt_copyAtDepth_not_ifOp (d : Nat) :
    ∀ t e, canonOpExt (Pipeline.copyAtDepth d) ≠ .ifOp t e := by
  intro t e
  cases d with
  | zero => simp [Pipeline.copyAtDepth, canonOpExt]
  | succ d1 =>
      cases d1 with
      | zero => simp [Pipeline.copyAtDepth, canonOpExt]
      | succ d2 => simp [Pipeline.copyAtDepth, canonOpExt]

private theorem copyAtDepth_not_ifOp (d : Nat) : ∀ t e, Pipeline.copyAtDepth d ≠ .ifOp t e := by
  intro t e
  cases d with
  | zero => simp [Pipeline.copyAtDepth]
  | succ d1 =>
      cases d1 with
      | zero => simp [Pipeline.copyAtDepth]
      | succ d2 => simp [Pipeline.copyAtDepth]

private theorem compEmittableOpsExt_append (xs ys : List StackOp) :
    compEmittableOpsExt (xs ++ ys) = (compEmittableOpsExt xs && compEmittableOpsExt ys) := by
  induction xs with
  | nil => simp [compEmittableOpsExt]
  | cons x xs ih => simp [compEmittableOpsExt, ih, Bool.and_assoc]

private theorem canonOpsExt_append (xs ys : List StackOp) :
    canonOpsExt (xs ++ ys) = canonOpsExt xs ++ canonOpsExt ys := by
  induction xs with
  | nil => rfl
  | cons x xs ih => simp [canonOpsExt, ih]

private theorem compEmittableOpsExt_booleanParamGateOps (d : Nat) (hD : d ≤ 32767) :
    compEmittableOpsExt (Pipeline.booleanParamGateOps d) = true := by
  unfold Pipeline.booleanParamGateOps
  simp only [compEmittableOpsExt, compEmittableOpExt_copyAtDepth d hD]
  decide

private theorem runOps_canonOpsExt_booleanParamGateOps_toOption (d : Nat) (s : StackState) :
    (runOps (canonOpsExt (Pipeline.booleanParamGateOps d)) s).toOption =
    (runOps (Pipeline.booleanParamGateOps d) s).toOption := by
  unfold Pipeline.booleanParamGateOps
  have hTail : canonOpsExt
      [ .dup, .push (.bigint 0), .opcode "OP_EQUAL",
        .swap, .push (.bigint 1), .opcode "OP_EQUAL",
        .opcode "OP_BOOLOR", .opcode "OP_VERIFY" ] =
      [ .dup, .push (.bigint 0), .opcode "OP_EQUAL",
        .swap, .push (.bigint 1), .opcode "OP_EQUAL",
        .opcode "OP_BOOLOR", .opcode "OP_VERIFY" ] := rfl
  change (runOps (canonOpExt (Pipeline.copyAtDepth d) :: canonOpsExt _) s).toOption = _
  rw [hTail]
  rw [Stack.Eval.runOps_cons_nonIf_eq _ _ s (canonOpExt_copyAtDepth_not_ifOp d)]
  rw [Stack.Eval.runOps_cons_nonIf_eq _ _ s (copyAtDepth_not_ifOp d)]
  have hStep := stepNonIf_canonOpExt_copyAtDepth_toOption d s
  cases hA : stepNonIf (canonOpExt (Pipeline.copyAtDepth d)) s <;>
    cases hB : stepNonIf (Pipeline.copyAtDepth d) s <;>
    simp [hA, hB, Except.toOption] at hStep ⊢
  subst hStep; rfl

private theorem fixedWidthBytes_bound {ty : ANFType} {w : Nat}
    (h : Pipeline.fixedWidthBytes? ty = some w) :
    w = 20 ∨ w = 32 ∨ w = 33 ∨ w = 64 ∨ w = 96 := by
  cases ty <;> simp [Pipeline.fixedWidthBytes?] at h <;> omega

private theorem paramWidthGate_bound {p : ANFProgram} {m : ANFMethod} {param : ANFParam} {w : Nat}
    (h : Pipeline.paramWidthGate? p m param = some w) :
    w = 20 ∨ w = 32 ∨ w = 33 ∨ w = 64 ∨ w = 96 := by
  unfold Pipeline.paramWidthGate? at h
  cases hF : Pipeline.fixedWidthBytes? param.type with
  | none => simp [hF] at h
  | some w0 =>
      simp only [hF] at h
      by_cases hPk : (param.type == .pubKey) = true
      · simp only [hPk, ↓reduceIte] at h
        split at h
        · cases h
        · injection h with hEq; subst hEq; exact fixedWidthBytes_bound hF
      · simp only [hPk, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at h
        subst h; exact fixedWidthBytes_bound hF

private theorem compEmittableOpsExt_widthParamGateOps (d w : Nat) (hD : d ≤ 32767)
    (hW : w = 20 ∨ w = 32 ∨ w = 33 ∨ w = 64 ∨ w = 96) :
    compEmittableOpsExt (Pipeline.widthParamGateOps d w) = true := by
  unfold Pipeline.widthParamGateOps
  simp only [compEmittableOpsExt, compEmittableOpExt_copyAtDepth d hD]
  rcases hW with rfl | rfl | rfl | rfl | rfl <;> decide +kernel

private theorem decodeMinimalLE_encodeScriptNumber_width (w : Nat)
    (hW : w = 20 ∨ w = 32 ∨ w = 33 ∨ w = 64 ∨ w = 96) :
    Stack.decodeMinimalLE (Emit.encodeScriptNumber (Int.ofNat w)) = Int.ofNat w := by
  rcases hW with rfl | rfl | rfl | rfl | rfl <;> decide +kernel

private theorem runOps_canonOpsExt_widthParamGateOps_toOption (d w : Nat)
    (hW : w = 20 ∨ w = 32 ∨ w = 33 ∨ w = 64 ∨ w = 96) (s : StackState) :
    (runOps (canonOpsExt (Pipeline.widthParamGateOps d w)) s).toOption =
    (runOps (Pipeline.widthParamGateOps d w) s).toOption := by
  have hDecW := decodeMinimalLE_encodeScriptNumber_width w hW
  have hCanonTail : canonOpsExt
      [ .opcode "OP_SIZE", .push (.bigint (Int.ofNat w)), .opcode "OP_NUMEQUALVERIFY", .drop ] =
      [ .opcode "OP_SIZE", .push (.bytes (Emit.encodeScriptNumber (Int.ofNat w))), .opcode "OP_NUMEQUALVERIFY", .drop ] := by
    rcases hW with rfl | rfl | rfl | rfl | rfl <;> rfl
  have hTailEq : ∀ s1,
      runOps [ .opcode "OP_SIZE", .push (.bytes (Emit.encodeScriptNumber (Int.ofNat w))), .opcode "OP_NUMEQUALVERIFY", .drop ] s1 =
      runOps [ .opcode "OP_SIZE", .push (.bigint (Int.ofNat w)), .opcode "OP_NUMEQUALVERIFY", .drop ] s1 := by
    intro s1
    rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_SIZE") _ s1 (by simp)]
    rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_SIZE") _ s1 (by simp)]
    cases stepNonIf (.opcode "OP_SIZE") s1 with
    | error e => rfl
    | ok s2 =>
        cases hStk2 : s2.stack with
        | nil => simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, hStk2]
        | cons v2 r2 =>
            simp only [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
              hStk2, asNum?, hDecW]
            cases asNum? v2 <;> rfl
  unfold Pipeline.widthParamGateOps
  change (runOps (canonOpExt (Pipeline.copyAtDepth d) :: canonOpsExt
      [ .opcode "OP_SIZE", .push (.bigint (Int.ofNat w)), .opcode "OP_NUMEQUALVERIFY", .drop ]) s).toOption = _
  rw [hCanonTail]
  rw [Stack.Eval.runOps_cons_nonIf_eq _ _ s (canonOpExt_copyAtDepth_not_ifOp d)]
  rw [Stack.Eval.runOps_cons_nonIf_eq _ _ s (copyAtDepth_not_ifOp d)]
  have hStep := stepNonIf_canonOpExt_copyAtDepth_toOption d s
  cases hA : stepNonIf (canonOpExt (Pipeline.copyAtDepth d)) s <;>
    cases hB : stepNonIf (Pipeline.copyAtDepth d) s <;>
    simp [hA, hB, Except.toOption] at hStep ⊢
  subst hStep
  exact congrArg Except.toOption (hTailEq _)

private theorem paramGates_foldl_emittable_canon
    (p : ANFProgram) (m : ANFMethod) (hLen : m.params.length ≤ 32767) :
    ∀ (idxs : List Nat) (acc : List StackOp),
      (∀ i ∈ idxs, i < m.params.length) →
      compEmittableOpsExt acc = true →
      (∀ s, (runOps (canonOpsExt acc) s).toOption = (runOps acc s).toOption) →
      let res := idxs.foldl (init := acc) fun a i =>
        match m.params[i]? with
        | some param =>
            if param.type == .bool then
              a ++ Pipeline.booleanParamGateOps (m.params.length - 1 - i)
            else match Pipeline.paramWidthGate? p m param with
              | some w => a ++ Pipeline.widthParamGateOps (m.params.length - 1 - i) w
              | none => a
        | none => a
      compEmittableOpsExt res = true ∧
      (∀ s, (runOps (canonOpsExt res) s).toOption = (runOps res s).toOption)
  | [], acc, _, hEm, hRun => ⟨hEm, hRun⟩
  | i :: rest, acc, hBnd, hEm, hRun => by
      simp only [List.foldl_cons]
      have hRestBnd : ∀ j ∈ rest, j < m.params.length := fun j hj => hBnd j (List.mem_cons_of_mem i hj)
      have hDLe : m.params.length - 1 - i ≤ 32767 := by omega
      cases hGet : m.params[i]? with
      | none => exact paramGates_foldl_emittable_canon p m hLen rest acc hRestBnd hEm hRun
      | some param =>
          by_cases hBool : (param.type == .bool) = true
          · simp only [hBool, ↓reduceIte]
            apply paramGates_foldl_emittable_canon p m hLen rest _ hRestBnd
            · rw [compEmittableOpsExt_append, hEm, compEmittableOpsExt_booleanParamGateOps _ hDLe]; rfl
            · intro s
              rw [canonOpsExt_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append]
              have hStep := hRun s
              cases hA : runOps (canonOpsExt acc) s <;> cases hB : runOps acc s <;>
                simp [hA, hB, Except.toOption] at hStep ⊢
              subst hStep
              exact runOps_canonOpsExt_booleanParamGateOps_toOption _ _
          · simp only [hBool, Bool.false_eq_true, ↓reduceIte]
            cases hW : Pipeline.paramWidthGate? p m param with
            | none => exact paramGates_foldl_emittable_canon p m hLen rest acc hRestBnd hEm hRun
            | some w =>
                have hWB := paramWidthGate_bound hW
                apply paramGates_foldl_emittable_canon p m hLen rest _ hRestBnd
                · rw [compEmittableOpsExt_append, hEm, compEmittableOpsExt_widthParamGateOps _ _ hDLe hWB]; rfl
                · intro s
                  rw [canonOpsExt_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append]
                  have hStep := hRun s
                  cases hA : runOps (canonOpsExt acc) s <;> cases hB : runOps acc s <;>
                    simp [hA, hB, Except.toOption] at hStep ⊢
                  subst hStep
                  exact runOps_canonOpsExt_widthParamGateOps_toOption _ _ hWB _

/-- **Universal Param-Gate Emittability & Canonical Parse-Execute Equivalence:**
For ANY method `m` (`m.params.length ≤ 32767`), `Pipeline.paramGatesForMethod p m` is
unconditionally emittable (`compEmittableOpsExt = true`), and executing its canonical
parsed form `canonOpsExt` has the **EXACT SAME** `toOption` result as direct execution
on every `StackState`! -/
theorem paramGatesForMethod_emittable_and_canonRun
    (p : ANFProgram) (m : ANFMethod) (hLen : m.params.length ≤ 32767) :
    compEmittableOpsExt (Pipeline.paramGatesForMethod p m) = true ∧
    ∀ s, (runOps (canonOpsExt (Pipeline.paramGatesForMethod p m)) s).toOption =
         (runOps (Pipeline.paramGatesForMethod p m) s).toOption := by
  unfold Pipeline.paramGatesForMethod
  by_cases hPub : m.isPublic = true
  · simp only [hPub, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    exact paramGates_foldl_emittable_canon p m hLen (List.range m.params.length) []
      (fun i hi => List.mem_range.mp hi) rfl (fun _ => rfl)
  · simp [hPub, compEmittableOpsExt, canonOpsExt]

/-- **Universal Split-Gate Parsed-Byte Execution Theorem:**
Whenever `tailOps` parses cleanly without a leading bare `OP_PICK`/`OP_ROLL` byte,
prepending `Pipeline.paramGatesForMethod p m` to `tailOps` in emitted bytecode executes
`paramGatesForMethod p m` first and then `runParsedBytes (Emit.emitOpsFast tailOps)`! -/
theorem runParsedBytes_paramGates_append
    (p : ANFProgram) (m : ANFMethod) (tailOps tailParsed : List StackOp) (s : StackState)
    (hLen : m.params.length ≤ 32767)
    (hTailNotPR : firstByteNotPickOrRoll (Emit.emitOpsFast tailOps) = true)
    (hTailParse : Parse.parseScript (Emit.emitOpsFast tailOps) = .ok tailParsed) :
    (Pipeline.Soundness.runParsedBytes
      (Emit.emitOpsFast (Pipeline.paramGatesForMethod p m ++ tailOps)) s).toOption =
    (match runOps (Pipeline.paramGatesForMethod p m) s with
     | .error _ => none
     | .ok s' => (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast tailOps) s').toOption) := by
  have ⟨hEm, hCanon⟩ := paramGatesForMethod_emittable_and_canonRun p m hLen
  have hParse := parseScript_emitOpsFast_append_of_compEmittableExt
    (Pipeline.paramGatesForMethod p m) tailOps tailParsed hEm
    (firstByteNotPickOrRoll_sound _ hTailNotPR) hTailParse
  unfold Pipeline.Soundness.runParsedBytes
  rw [hParse, hTailParse]; dsimp only
  rw [Stack.Eval.runOps_append]
  have hC := hCanon s
  cases hG1 : runOps (canonOpsExt (Pipeline.paramGatesForMethod p m)) s <;>
    cases hG2 : runOps (Pipeline.paramGatesForMethod p m) s <;>
    simp [hG1, hG2, Except.toOption] at hC ⊢
  subst hC; rfl

/-- Corollary: under valid parameter witnesses (`ParamsSatisfyGates`), prepended gates are
the exact operational identity on `runParsedBytes`! -/
theorem runParsedBytes_paramGates_append_ok
    (p : ANFProgram) (m : ANFMethod) (tailOps tailParsed : List StackOp) (s : StackState)
    (hLen : m.params.length ≤ 32767)
    (hTailNotPR : firstByteNotPickOrRoll (Emit.emitOpsFast tailOps) = true)
    (hTailParse : Parse.parseScript (Emit.emitOpsFast tailOps) = .ok tailParsed)
    (hGates : ParamsSatisfyGates p m s) :
    Pipeline.Soundness.runParsedBytes
      (Emit.emitOpsFast (Pipeline.paramGatesForMethod p m ++ tailOps)) s =
    Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast tailOps) s := by
  have ⟨hEm, hCanon⟩ := paramGatesForMethod_emittable_and_canonRun p m hLen
  have hParse := parseScript_emitOpsFast_append_of_compEmittableExt
    (Pipeline.paramGatesForMethod p m) tailOps tailParsed hEm
    (firstByteNotPickOrRoll_sound _ hTailNotPR) hTailParse
  have hOk := runOps_paramGatesForMethod_eq_ok p m s hGates
  have hCanonOk : runOps (canonOpsExt (Pipeline.paramGatesForMethod p m)) s = .ok s := by
    have hC := hCanon s
    rw [hOk] at hC
    cases h1 : runOps (canonOpsExt (Pipeline.paramGatesForMethod p m)) s with
    | error _ => simp [h1, Except.toOption] at hC
    | ok s' => simp [h1, Except.toOption] at hC; subst hC; rfl
  unfold Pipeline.Soundness.runParsedBytes
  rw [hParse, hTailParse]; dsimp only
  rw [Stack.Eval.runOps_append, hCanonOk]

/-- Corollary: under any gate violation, prepended gates reject fail-closed! -/
theorem runParsedBytes_paramGates_append_reject
    (p : ANFProgram) (m : ANFMethod) (tailOps tailParsed : List StackOp) (s : StackState)
    (hLen : m.params.length ≤ 32767)
    (hTailNotPR : firstByteNotPickOrRoll (Emit.emitOpsFast tailOps) = true)
    (hTailParse : Parse.parseScript (Emit.emitOpsFast tailOps) = .ok tailParsed)
    (k : Nat) (hk : k < m.params.length)
    (hPub : m.isPublic = true)
    (hPrev : ∀ i (hi : i < k),
      ∃ v, s.stack[m.params.length - 1 - i]? = some v ∧
        ParamSatisfiesGate p m (m.params[i]'(Nat.lt_trans hi hk)) v)
    (hViol : ParamViolatesGate p m k hk s) :
    ∃ e, Pipeline.Soundness.runParsedBytes
      (Emit.emitOpsFast (Pipeline.paramGatesForMethod p m ++ tailOps)) s = .error e := by
  have hEq := runParsedBytes_paramGates_append p m tailOps tailParsed s hLen hTailNotPR hTailParse
  have hRej := runOps_paramGatesForMethod_rejects_violation p m [] s hPub k hk hPrev hViol
  rw [List.append_nil] at hRej
  rw [hRej] at hEq
  cases hR : Pipeline.Soundness.runParsedBytes
      (Emit.emitOpsFast (Pipeline.paramGatesForMethod p m ++ tailOps)) s with
  | error e => exact ⟨e, rfl⟩
  | ok _ => simp [hR, Except.toOption] at hEq

/-! ## 3. Shared `compileHexSafe` Pin-Free Byte Extraction -/

private theorem compileHexSafe_extract_pinFree_bytes
    (p : ANFProgram) (hex : String)
    (hHex : Pipeline.compileHexSafe p = .ok hex)
    (hNoPin : hasCodePartLenPinBA
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
        (Emit.emitFast (compileHexStackOf p))) = false) :
    let stack := compileHexStackOf p
    let bytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
    hexToBytes hex = some bytes := by
  have hNoPinList :
      hasCodePartLenPin
        (Emit.appendBA
          (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
          (Emit.emitFast (compileHexStackOf p))).toList = false := by
    rw [← hasCodePartLenPinBA_eq]; exact hNoPin
  unfold Pipeline.compileHexSafe at hHex
  dsimp only [Bind.bind, Except.bind] at hHex
  cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
  | error e => rw [hVal] at hHex; cases hHex
  | ok _ =>
      rw [hVal] at hHex; dsimp only at hHex
      have hHoistEq : Pipeline.hoistStack p = compileHexStackOf p := by
        unfold Pipeline.hoistStack compileHexStackOf
        by_cases hGH : (!(p.methods.any fun m => !(Pipeline.paramGatesForMethod p m).isEmpty) &&
                        !(Lower.lower p).methods.any (·.needsCodeSeparator)) = true
        · simp only [hGH, ↓reduceIte]
          simp only [Bool.and_eq_true, Bool.not_eq_true', List.any_eq_false] at hGH
          have hNoG : Pipeline.applyParamGates p (Lower.lower p) = Lower.lower p := by
            unfold Pipeline.applyParamGates
            cases hL : Lower.lower p with | mk cname ms =>
            simp only [StackProgram.mk.injEq, true_and]
            conv => rhs; rw [← List.map_id ms]
            apply List.map_congr_left
            intro sm _
            cases hFind : p.methods.find? (fun m => m.name == sm.name) with
            | none => rfl
            | some m =>
                have hMem := List.mem_of_find?_eq_some hFind
                have h0 := hGH.1 m hMem
                have hNil : Pipeline.paramGatesForMethod p m = [] := by
                  cases hG : Pipeline.paramGatesForMethod p m with
                  | nil => rfl
                  | cons _ _ => simp [hG] at h0
                simp [hNil]
          have hNoH : Lower.applyHoistedCodeSeparator (Lower.lower p).methods = (Lower.lower p).methods := by
            unfold Lower.applyHoistedCodeSeparator
            have hAnyF : (Lower.lower p).methods.any (·.needsCodeSeparator) = false := by
              rw [List.any_eq_false]; exact fun x hx => by
                have h2 := hGH.2 x hx
                cases hN : x.needsCodeSeparator <;> simp [hN] at h2 ⊢
            simp [hAnyF]
          rw [hNoG, hNoH]
        · simp only [hGH, Bool.false_eq_true, ↓reduceIte]
      have hPinEq :
          Pipeline.patchCodePartLenPins
            (Emit.appendBA (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
              (Emit.emitFast (compileHexStackOf p)))
            (Pipeline.pinCodePartLength (compileHexStackOf p) p.properties).2
            (Pipeline.pinCodePartLength (compileHexStackOf p) p.properties).1 =
          Emit.appendBA (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
            (Emit.emitFast (compileHexStackOf p)) :=
        patchCodePartLenPins_eq_self_of_noPin _ _ _ hNoPinList
      have hHexEq : hex = Emit.bytesToHex
          (Emit.appendBA (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
            (Emit.emitFast (compileHexStackOf p))) := by
        change Except.ok
            (Emit.bytesToHex
              (Pipeline.patchCodePartLenPins
                (Emit.appendBA (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
                  (Emit.emitFast (compileHexStackOf p)))
                (Pipeline.pinCodePartLength (compileHexStackOf p) p.properties).2
                (Pipeline.pinCodePartLength (compileHexStackOf p) p.properties).1)) = Except.ok hex at hHex
        rw [hPinEq] at hHex
        injection hHex with hE; exact hE.symm
      rw [hHexEq, hexToBytes_bytesToHex]

/-! ## 4. Complete Single-Method Stateless Full-Wrapper `compileHexSafe` Capstones -/

/-- Decidable full-wrapper check for ANY single-method stateless CF contract (including
`boolean-logic`, `if-else`, `sha256-finalize`, `multisig`, `multisig-verify-fused`, and all
12 huge single-method crypto contracts up to 1.96 MB `p384-wallet`). -/
def checkCompileHexCompleteCF (p : ANFProgram) : Bool :=
  if !(compSimCFVerifiedB p || compSimCFFuelVerifiedB p) then false
  else
    match p.methods.filter (·.isPublic) with
    | [m] =>
        let stack := compileHexStackOf p
        match Emit.publicMethodsOf stack with
        | [sm] =>
            let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
            let folded := foldPushRollPickFast baseFinal
            let bytesBase := Emit.emitOpsFast baseFinal
            let preBytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
            let cleanBase :=
              checkCleanStackParsedC (canonOpsExtFast folded) m.params.length
            decide (m.params.length ≤ 32767) &&
            stackOpsEqC sm.ops (Pipeline.paramGatesForMethod p m ++ baseFinal) &&
            firstByteNotPickOrRoll bytesBase &&
            compEmittableOpsTR folded &&
            cleanBase &&
            programMinimalSafeC stack &&
            !(hasCodePartLenPinBA preBytes)
        | _ => false
    | _ => false

/-- **Wave 48 Headline Theorem 1a (Complete Single-Method Stateless Full-Wrapper `compileHexSafe`):** -/
theorem compileHexSafe_complete_cf_acceptAgreesClean
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (hex : String) (initialAnf : ANF.Eval.State) (initialStack : StackState)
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
    (hGates : ParamsSatisfyGates p m initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have hBaseComp : Pipeline.compileSafe p = .ok (Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p))) := by
    unfold Pipeline.compileHexSafe at hCompileHex
    dsimp only [Bind.bind, Except.bind] at hCompileHex
    cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
    | error _ => rw [hVal] at hCompileHex; cases hCompileHex
    | ok _ => unfold Pipeline.compileSafe; dsimp only; rw [hVal]; rfl
  have hBaseAcc := compileSafe_compSim_cf_acceptAgrees p m Γ0 _ initialAnf initialStack
    hCF hPub hΓ0 hBaseComp hInv hAlt0 hT hProps hParams
  have hNameNe : m.name ≠ "constructor" := by
    unfold compSimCFVerifiedB at hCF
    cases hWF : WF.programIsWF p with
    | false => simp [hWF] at hCF
    | true =>
        simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hCF
        cases hC : (m.name == "constructor") with
        | true => simp [hC] at hCF
        | false => intro heq; rw [heq] at hC; cases hC
  have ⟨hPubBase, _⟩ := Pipeline.Soundness.peepholeProgram_single_public_shape p m hPub hNameNe
  let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  have hEmitBase : Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) = Emit.emitOpsFast baseFinal := by
    unfold Emit.emitFast; rw [hPubBase]; rfl
  rw [hEmitBase] at hBaseAcc
  unfold checkCompileHexCompleteCF at hVer
  simp only [hCF, Bool.true_or, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hVer
  cases hPubS : Emit.publicMethodsOf (compileHexStackOf p) with
  | nil => rw [hPubS] at hVer; cases hVer
  | cons sm restS =>
      cases restS with
      | cons _ _ => rw [hPubS] at hVer; cases hVer
      | nil =>
          rw [hPubS] at hVer
          simp only [Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true'] at hVer
          obtain ⟨⟨⟨⟨⟨⟨hLen, hSmEqB⟩, hNotPR⟩, hEmTR⟩, hCleanC⟩, hMinC⟩, hNoPin⟩ := hVer
          have hSmEq : sm.ops = Pipeline.paramGatesForMethod p m ++ baseFinal :=
            stackOpsEqC_sound _ _ hSmEqB
          have hEmBase : compEmittableOpsExt (foldPushRollPick baseFinal) = true := by
            rw [← compEmittableOpsTR_eq, foldPushRollPick_eq_fast]; exact hEmTR
          have hBaseParse : Parse.parseScript (Emit.emitOpsFast baseFinal) =
              .ok (canonOpsExt (foldPushRollPick baseFinal)) := by
            rw [← emitOpsFast_foldPushRollPick baseFinal]
            exact parseScript_emitOpsFast_of_compEmittableExt _ hEmBase
          have hHexBytes := compileHexSafe_extract_pinFree_bytes p hex hCompileHex hNoPin
          let stack := compileHexStackOf p
          let bytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
          have hEmitHex : Emit.emitFast stack = Emit.emitOpsFast sm.ops := by
            unfold Emit.emitFast; rw [hPubS]
          have hMin : checkMinimalDataBytes bytes.toList = true := by
            have hMinStd : programMinimalSafe stack = true := by
              rw [← programMinimalSafeC_eq]; exact hMinC
            exact compileHexSafe_prePatch_minimalData stack hMinStd
          have hRunEq : Pipeline.Soundness.runParsedBytes bytes initialStack =
              Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast baseFinal) initialStack := by
            change Pipeline.Soundness.runParsedBytes
              (Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)) initialStack = _
            rw [r010CodeSeparatorPrologue_runParsedBytes_eq, hEmitHex, hSmEq]
            exact runParsedBytes_paramGates_append_ok p m baseFinal _ initialStack
              hLen hNotPR hBaseParse hGates
          have hLen0 : initialStack.stack.length = m.params.length := by
            rw [hInv.lenEq]; simp
          have hCleanBase : checkCleanStackParsed (canonOpsExt (foldPushRollPick baseFinal)) m.params.length = true := by
            rw [← checkCleanStackParsedC_eq, ← canonOpsExtFast_eq, foldPushRollPick_eq_fast]; exact hCleanC
          have hShape : ∀ sFinal,
              Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
              sFinal.stack.length = 1 ∧ sFinal.altstack = [] := by
            intro sFinal hOk
            rw [hRunEq] at hOk
            unfold Pipeline.Soundness.runParsedBytes at hOk
            rw [hBaseParse] at hOk; dsimp only at hOk
            exact runOps_checkCleanStackParsed_shape _ m.params.length initialStack sFinal
              hCleanBase hLen0 hAlt0 hOk
          refine ⟨bytes, hHexBytes, hMin, ?_, hShape⟩
          unfold acceptAgreesClean
          rw [hRunEq]
          have hCleanEq : scriptAcceptsClean (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast baseFinal) initialStack) =
              scriptAccepts (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast baseFinal) initialStack) := by
            cases hR : Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast baseFinal) initialStack with
            | error _ => rfl
            | ok sF =>
                have ⟨hS1, hS2⟩ := hShape sF (by rw [hRunEq, hR])
                simp [scriptAcceptsClean, scriptAccepts, hS1, hS2]
          rw [hCleanEq]; exact hBaseAcc

/-- **Wave 54 Headline Theorem 1a-fuel (Complete Single-Method Stateless Full-Wrapper `compileHexSafe`
with Arbitrary-Depth Private Helper Calls — Audit Finding F5):**
Matches the `compSimCFFuelVerifiedB p = true` branch of `checkCompileHexCompleteCF`, eliminating
the non-fuel/fuel prerequisite gap reported in F5. -/
theorem compileHexSafe_complete_cf_nestedCall_acceptAgreesClean
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (hex : String) (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hCF : compSimCFFuelVerifiedB p = true)
    (hVer : checkCompileHexCompleteCF p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p m initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf m.body)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have hBaseComp : Pipeline.compileSafe p = .ok (Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p))) := by
    unfold Pipeline.compileHexSafe at hCompileHex
    dsimp only [Bind.bind, Except.bind] at hCompileHex
    cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
    | error _ => rw [hVal] at hCompileHex; cases hCompileHex
    | ok _ => unfold Pipeline.compileSafe; dsimp only; rw [hVal]; rfl
  have hBaseAcc := compileSafe_compSim_cf_nestedCall_acceptAgrees p m Γ0 _ initialAnf initialStack
    hCF hPub hΓ0 hBaseComp hInv hAlt0 hT hProps hParams
  have hNameNe : m.name ≠ "constructor" := by
    unfold compSimCFFuelVerifiedB at hCF
    cases hWF : WF.programIsWF p with
    | false => simp [hWF] at hCF
    | true =>
        simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hCF
        cases hC : (m.name == "constructor") with
        | true => simp [hC] at hCF
        | false => intro heq; rw [heq] at hC; cases hC
  have ⟨hPubBase, _⟩ := Pipeline.Soundness.peepholeProgram_single_public_shape p m hPub hNameNe
  let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  have hEmitBase : Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) = Emit.emitOpsFast baseFinal := by
    unfold Emit.emitFast; rw [hPubBase]; rfl
  rw [hEmitBase] at hBaseAcc
  unfold checkCompileHexCompleteCF at hVer
  simp only [hCF, Bool.or_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hVer
  cases hPubS : Emit.publicMethodsOf (compileHexStackOf p) with
  | nil => rw [hPubS] at hVer; cases hVer
  | cons sm restS =>
      cases restS with
      | cons _ _ => rw [hPubS] at hVer; cases hVer
      | nil =>
          rw [hPubS] at hVer
          simp only [Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true'] at hVer
          obtain ⟨⟨⟨⟨⟨⟨hLen, hSmEqB⟩, hNotPR⟩, hEmTR⟩, hCleanC⟩, hMinC⟩, hNoPin⟩ := hVer
          have hSmEq : sm.ops = Pipeline.paramGatesForMethod p m ++ baseFinal :=
            stackOpsEqC_sound _ _ hSmEqB
          have hEmBase : compEmittableOpsExt (foldPushRollPick baseFinal) = true := by
            rw [← compEmittableOpsTR_eq, foldPushRollPick_eq_fast]; exact hEmTR
          have hBaseParse : Parse.parseScript (Emit.emitOpsFast baseFinal) =
              .ok (canonOpsExt (foldPushRollPick baseFinal)) := by
            rw [← emitOpsFast_foldPushRollPick baseFinal]
            exact parseScript_emitOpsFast_of_compEmittableExt _ hEmBase
          have hHexBytes := compileHexSafe_extract_pinFree_bytes p hex hCompileHex hNoPin
          let stack := compileHexStackOf p
          let bytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
          have hEmitHex : Emit.emitFast stack = Emit.emitOpsFast sm.ops := by
            unfold Emit.emitFast; rw [hPubS]
          have hMin : checkMinimalDataBytes bytes.toList = true := by
            have hMinStd : programMinimalSafe stack = true := by
              rw [← programMinimalSafeC_eq]; exact hMinC
            exact compileHexSafe_prePatch_minimalData stack hMinStd
          have hRunEq : Pipeline.Soundness.runParsedBytes bytes initialStack =
              Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast baseFinal) initialStack := by
            change Pipeline.Soundness.runParsedBytes
              (Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)) initialStack = _
            rw [r010CodeSeparatorPrologue_runParsedBytes_eq, hEmitHex, hSmEq]
            exact runParsedBytes_paramGates_append_ok p m baseFinal _ initialStack
              hLen hNotPR hBaseParse hGates
          have hLen0 : initialStack.stack.length = m.params.length := by
            rw [hInv.lenEq]; simp
          have hCleanBase : checkCleanStackParsed (canonOpsExt (foldPushRollPick baseFinal)) m.params.length = true := by
            rw [← checkCleanStackParsedC_eq, ← canonOpsExtFast_eq, foldPushRollPick_eq_fast]; exact hCleanC
          have hShape : ∀ sFinal,
              Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
              sFinal.stack.length = 1 ∧ sFinal.altstack = [] := by
            intro sFinal hOk
            rw [hRunEq] at hOk
            unfold Pipeline.Soundness.runParsedBytes at hOk
            rw [hBaseParse] at hOk; dsimp only at hOk
            exact runOps_checkCleanStackParsed_shape _ m.params.length initialStack sFinal
              hCleanBase hLen0 hAlt0 hOk
          refine ⟨bytes, hHexBytes, hMin, ?_, hShape⟩
          unfold acceptAgreesClean
          rw [hRunEq]
          have hCleanEq : scriptAcceptsClean (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast baseFinal) initialStack) =
              scriptAccepts (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast baseFinal) initialStack) := by
            cases hR : Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast baseFinal) initialStack with
            | error _ => rfl
            | ok sF =>
                have ⟨hS1, hS2⟩ := hShape sF (by rw [hRunEq, hR])
                simp [scriptAcceptsClean, scriptAccepts, hS1, hS2]
          rw [hCleanEq]; exact hBaseAcc

/-- **Wave 48 Headline Theorem 1b (Bad Parameter Gate Rejection on Complete Single-Method CF):** -/
theorem compileHexSafe_complete_cf_rejects_bad_gate
    (p : ANFProgram) (m : ANFMethod) (hex : String) (badStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hVer : checkCompileHexCompleteCF p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (k : Nat) (hk : k < m.params.length)
    (hPrev : ∀ i (hi : i < k),
      ∃ v, badStack.stack[m.params.length - 1 - i]? = some v ∧
        ParamSatisfiesGate p m (m.params[i]'(Nat.lt_trans hi hk)) v)
    (hViol : ParamViolatesGate p m k hk badStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes badStack) = false := by
  have hPubM : m.isPublic = true := by
    have hMem : m ∈ p.methods.filter (·.isPublic) := by rw [hPub]; simp
    exact (List.mem_filter.mp hMem).2
  unfold checkCompileHexCompleteCF at hVer
  cases hBase : (compSimCFVerifiedB p || compSimCFFuelVerifiedB p) with
  | false => simp [hBase] at hVer
  | true =>
      simp only [hBase, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hVer
      cases hPubS : Emit.publicMethodsOf (compileHexStackOf p) with
      | nil => rw [hPubS] at hVer; cases hVer
      | cons sm restS =>
          cases restS with
          | cons _ _ => rw [hPubS] at hVer; cases hVer
          | nil =>
              rw [hPubS] at hVer
              simp only [Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true'] at hVer
              obtain ⟨⟨⟨⟨⟨⟨hLen, hSmEqB⟩, hNotPR⟩, hEmTR⟩, _⟩, _⟩, hNoPin⟩ := hVer
              let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
              have hSmEq : sm.ops = Pipeline.paramGatesForMethod p m ++ baseFinal :=
                stackOpsEqC_sound _ _ hSmEqB
              have hEmBase : compEmittableOpsExt (foldPushRollPick baseFinal) = true := by
                rw [← compEmittableOpsTR_eq, foldPushRollPick_eq_fast]; exact hEmTR
              have hBaseParse : Parse.parseScript (Emit.emitOpsFast baseFinal) =
                  .ok (canonOpsExt (foldPushRollPick baseFinal)) := by
                rw [← emitOpsFast_foldPushRollPick baseFinal]
                exact parseScript_emitOpsFast_of_compEmittableExt _ hEmBase
              have hHexBytes := compileHexSafe_extract_pinFree_bytes p hex hCompileHex hNoPin
              let stack := compileHexStackOf p
              let bytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
              have hEmitHex : Emit.emitFast stack = Emit.emitOpsFast sm.ops := by
                unfold Emit.emitFast; rw [hPubS]
              refine ⟨bytes, hHexBytes, ?_⟩
              change scriptAcceptsClean (Pipeline.Soundness.runParsedBytes
                (Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)) badStack) = false
              rw [r010CodeSeparatorPrologue_runParsedBytes_eq, hEmitHex, hSmEq]
              obtain ⟨e, hErr⟩ := runParsedBytes_paramGates_append_reject p m baseFinal _ badStack
                hLen hNotPR hBaseParse k hk hPubM hPrev hViol
              rw [hErr]; rfl

/-- Decidable full-wrapper check for WOTS+-tail contracts (`post-quantum-wots-plus`). -/
def checkCompileHexCompleteWotsTail (p : ANFProgram) : Bool :=
  if !compSimWotsTailVerifiedB p then false
  else
    match p.methods.filter (·.isPublic) with
    | [m] =>
        let stack := compileHexStackOf p
        match Emit.publicMethodsOf stack with
        | [sm] =>
            let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
            let bytesBase := Emit.emitOpsFast baseFinal
            let preBytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
            decide (m.params.length ≤ 32767) &&
            stackOpsEqC sm.ops (Pipeline.paramGatesForMethod p m ++ baseFinal) &&
            firstByteNotPickOrRoll bytesBase &&
            checkCleanStackBytes bytesBase m.params.length &&
            programMinimalSafeC stack &&
            !(hasCodePartLenPinBA preBytes)
        | _ => false
    | _ => false

/-- **Wave 48 Headline Theorem 2 (Complete Full-Wrapper `compileHexSafe` for RFC 8391 WOTS+ Tail):** -/
theorem compileHexSafe_complete_wotsTail_acceptAgreesClean
    (hSha32 : ∀ b, (ANF.Eval.Crypto.sha256 b).size = 32)
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (hex : String) (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hVer : checkCompileHexCompleteWotsTail p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p m initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  unfold checkCompileHexCompleteWotsTail at hVer
  cases hWots : compSimWotsTailVerifiedB p with
  | false => simp [hWots] at hVer
  | true =>
      simp only [hWots, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hVer
      cases hPubS : Emit.publicMethodsOf (compileHexStackOf p) with
      | nil => rw [hPubS] at hVer; cases hVer
      | cons sm restS =>
          cases restS with
          | cons _ _ => rw [hPubS] at hVer; cases hVer
          | nil =>
              rw [hPubS] at hVer
              simp only [Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true'] at hVer
              obtain ⟨⟨⟨⟨⟨hLen, hSmEqB⟩, hNotPR⟩, hCleanBytes⟩, hMinC⟩, hNoPin⟩ := hVer
              have hBaseComp : Pipeline.compileSafe p = .ok (Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p))) := by
                unfold Pipeline.compileHexSafe at hCompileHex
                dsimp only [Bind.bind, Except.bind] at hCompileHex
                cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
                | error _ => rw [hVal] at hCompileHex; cases hCompileHex
                | ok _ => unfold Pipeline.compileSafe; dsimp only; rw [hVal]; rfl
              have hBaseAcc := compileSafe_compSim_wotsTail_acceptAgrees hSha32 p m Γ0 _
                initialAnf initialStack hWots hPub hΓ0 hBaseComp hInv hAlt0 hT hProps hParams
              have hNameNe : m.name ≠ "constructor" := by
                unfold compSimWotsTailVerifiedB at hWots
                cases hWF : WF.programIsWF p with
                | false => simp [hWF] at hWots
                | true =>
                    simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hWots
                    cases hC : (m.name == "constructor") with
                    | true => simp [hC] at hWots
                    | false => intro heq; rw [heq] at hC; cases hC
              have ⟨hPubBase, _⟩ := Pipeline.Soundness.peepholeProgram_single_public_shape p m hPub hNameNe
              let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
              have hEmitBase : Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) = Emit.emitOpsFast baseFinal := by
                unfold Emit.emitFast; rw [hPubBase]; rfl
              rw [hEmitBase] at hBaseAcc
              have hBaseParse : ∃ opsP, Parse.parseScript (Emit.emitOpsFast baseFinal) = .ok opsP := by
                unfold checkCleanStackBytes at hCleanBytes
                cases hP : Parse.parseScript (Emit.emitOpsFast baseFinal) with
                | error _ => rw [hP] at hCleanBytes; cases hCleanBytes
                | ok opsP => exact ⟨opsP, rfl⟩
              obtain ⟨opsP, hParseP⟩ := hBaseParse
              have hSmEq : sm.ops = Pipeline.paramGatesForMethod p m ++ baseFinal :=
                stackOpsEqC_sound _ _ hSmEqB
              have hHexBytes := compileHexSafe_extract_pinFree_bytes p hex hCompileHex hNoPin
              let stack := compileHexStackOf p
              let bytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
              have hEmitHex : Emit.emitFast stack = Emit.emitOpsFast sm.ops := by
                unfold Emit.emitFast; rw [hPubS]
              have hMin : checkMinimalDataBytes bytes.toList = true := by
                have hMinStd : programMinimalSafe stack = true := by
                  rw [← programMinimalSafeC_eq]; exact hMinC
                exact compileHexSafe_prePatch_minimalData stack hMinStd
              have hRunEq : Pipeline.Soundness.runParsedBytes bytes initialStack =
                  Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast baseFinal) initialStack := by
                change Pipeline.Soundness.runParsedBytes
                  (Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)) initialStack = _
                rw [r010CodeSeparatorPrologue_runParsedBytes_eq, hEmitHex, hSmEq]
                exact runParsedBytes_paramGates_append_ok p m baseFinal opsP initialStack
                  hLen hNotPR hParseP hGates
              have hLen0 : initialStack.stack.length = m.params.length := by
                rw [hInv.lenEq]; simp
              obtain ⟨hShapeBase, hCleanEqBase⟩ :=
                runParsedBytes_cleanStackParsed_shape (Emit.emitOpsFast baseFinal) m.params.length
                  initialStack hCleanBytes hLen0 hAlt0
              refine ⟨bytes, hHexBytes, hMin, ?_, fun sF hOk => hShapeBase sF (hRunEq ▸ hOk)⟩
              unfold acceptAgreesClean
              rw [hRunEq, hCleanEqBase]; exact hBaseAcc

/-- Decidable full-wrapper check for verbatim `rawScript` contracts (`asm-raw-script`). -/
def checkCompileHexCompleteRawScript (p : ANFProgram) : Bool :=
  if !compSimRawScriptVerifiedB p then false
  else
    match p.methods.filter (·.isPublic) with
    | [m] =>
        let stack := compileHexStackOf p
        match Emit.publicMethodsOf stack with
        | [sm] =>
            let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
            let bytesBase := Emit.emitOpsFast baseFinal
            let preBytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
            decide (m.params.length ≤ 32767) &&
            stackOpsEqC sm.ops (Pipeline.paramGatesForMethod p m ++ baseFinal) &&
            firstByteNotPickOrRoll bytesBase &&
            checkCleanStackBytes bytesBase m.params.length &&
            checkMinimalDataBytes preBytes.toList &&
            !(hasCodePartLenPinBA preBytes)
        | _ => false
    | _ => false

/-- **Wave 48 Headline Theorem 3 (Complete Full-Wrapper `compileHexSafe` for Verbatim `rawScript`):** -/
theorem compileHexSafe_complete_rawScript_acceptAgreesClean
    (p : ANFProgram) (m : ANFMethod) (hex : String)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hVer : checkCompileHexCompleteRawScript p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hLen0 : initialStack.stack.length = m.params.length)
    (hAlt0 : initialStack.altstack = [])
    (hGates : ParamsSatisfyGates p m initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  unfold checkCompileHexCompleteRawScript at hVer
  cases hRaw : compSimRawScriptVerifiedB p with
  | false => simp [hRaw] at hVer
  | true =>
      simp only [hRaw, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hVer
      cases hPubS : Emit.publicMethodsOf (compileHexStackOf p) with
      | nil => rw [hPubS] at hVer; cases hVer
      | cons sm restS =>
          cases restS with
          | cons _ _ => rw [hPubS] at hVer; cases hVer
          | nil =>
              rw [hPubS] at hVer
              simp only [Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true'] at hVer
              obtain ⟨⟨⟨⟨⟨hLen, hSmEqB⟩, hNotPR⟩, hCleanBytes⟩, hMin⟩, hNoPin⟩ := hVer
              have hBaseComp : Pipeline.compileSafe p = .ok (Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p))) := by
                unfold Pipeline.compileHexSafe at hCompileHex
                dsimp only [Bind.bind, Except.bind] at hCompileHex
                cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
                | error _ => rw [hVal] at hCompileHex; cases hCompileHex
                | ok _ => unfold Pipeline.compileSafe; dsimp only; rw [hVal]; rfl
              have hBaseAcc := compileSafe_compSim_rawScript_acceptAgrees p m _
                initialAnf initialStack hRaw hPub hBaseComp
              have hNameNe : m.name ≠ "constructor" := by
                unfold compSimRawScriptVerifiedB at hRaw
                cases hWF : WF.programIsWF p with
                | false => simp [hWF] at hRaw
                | true =>
                    simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hRaw
                    cases hC : (m.name == "constructor") with
                    | true => simp [hC] at hRaw
                    | false => intro heq; rw [heq] at hC; cases hC
              have ⟨hPubBase, _⟩ := Pipeline.Soundness.peepholeProgram_single_public_shape p m hPub hNameNe
              let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
              have hEmitBase : Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) = Emit.emitOpsFast baseFinal := by
                unfold Emit.emitFast; rw [hPubBase]; rfl
              rw [hEmitBase] at hBaseAcc
              have hBaseParse : ∃ opsP, Parse.parseScript (Emit.emitOpsFast baseFinal) = .ok opsP := by
                unfold checkCleanStackBytes at hCleanBytes
                cases hP : Parse.parseScript (Emit.emitOpsFast baseFinal) with
                | error _ => rw [hP] at hCleanBytes; cases hCleanBytes
                | ok opsP => exact ⟨opsP, rfl⟩
              obtain ⟨opsP, hParseP⟩ := hBaseParse
              have hSmEq : sm.ops = Pipeline.paramGatesForMethod p m ++ baseFinal :=
                stackOpsEqC_sound _ _ hSmEqB
              have hHexBytes := compileHexSafe_extract_pinFree_bytes p hex hCompileHex hNoPin
              let stack := compileHexStackOf p
              let bytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
              have hEmitHex : Emit.emitFast stack = Emit.emitOpsFast sm.ops := by
                unfold Emit.emitFast; rw [hPubS]
              have hRunEq : Pipeline.Soundness.runParsedBytes bytes initialStack =
                  Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast baseFinal) initialStack := by
                change Pipeline.Soundness.runParsedBytes
                  (Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)) initialStack = _
                rw [r010CodeSeparatorPrologue_runParsedBytes_eq, hEmitHex, hSmEq]
                exact runParsedBytes_paramGates_append_ok p m baseFinal opsP initialStack
                  hLen hNotPR hParseP hGates
              obtain ⟨hShapeBase, hCleanEqBase⟩ :=
                runParsedBytes_cleanStackParsed_shape (Emit.emitOpsFast baseFinal) m.params.length
                  initialStack hCleanBytes hLen0 hAlt0
              refine ⟨bytes, hHexBytes, hMin, ?_, fun sF hOk => hShapeBase sF (hRunEq ▸ hOk)⟩
              unfold acceptAgreesClean
              rw [hRunEq, hCleanEqBase]; exact hBaseAcc

/-! ## 5. Complete Multi-Method Stateless Dispatch Full-Wrapper `compileHexSafe` Capstone -/

/-- Per-arm split-gate verifier for multi-method stateless dispatch (works on 1.88 MB P-384 &
1.33 MB secp256k1 dispatch contracts in O(1) stack!). -/
def checkCompileHexCompleteStatelessArm (p : ANFProgram) (m : ANFMethod) (sm : StackMethod) : Bool :=
  let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  let foldedBase := foldPushRollPickFast baseFinal
  decide (m.params.length ≤ 32767) &&
  stackOpsEqC sm.ops (Pipeline.paramGatesForMethod p m ++ baseFinal) &&
  compEmittableOpsTR foldedBase &&
  checkCleanStackParsedC (canonOpsExtFast foldedBase) m.params.length

/-- Decidable full-wrapper check for multi-method stateless dispatch (covers `ec-demo`,
`ec-primitives`, `p256-primitives`, `p384-primitives`, AND nested-call dispatch!). -/
def checkCompileHexCompleteDispatch (p : ANFProgram) : Bool :=
  if !(compSimDispatchVerifiedB p || compSimDispatchFuelVerifiedB p) then false
  else
    let pubAnf := p.methods.filter (·.isPublic)
    let stack := compileHexStackOf p
    let pubStack := Emit.publicMethodsOf stack
    let preBytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
    decide (2 ≤ pubAnf.length) &&
    decide (pubAnf.length ≤ 17) &&
    decide (pubAnf.length = pubStack.length) &&
    (pubAnf.zip pubStack).all (fun pair => checkCompileHexCompleteStatelessArm p pair.1 pair.2) &&
    programMinimalSafeC stack &&
    !(hasCodePartLenPinBA preBytes)

private theorem zipAll_getElem_c {α β : Type} (f : α → β → Bool) :
    ∀ (xs : List α) (ys : List β) (k : Nat) (hk : k < xs.length) (hLen : xs.length = ys.length),
      (xs.zip ys).all (fun p => f p.1 p.2) = true →
      f (xs[k]'hk) (ys[k]'(hLen ▸ hk)) = true
  | [], _, k, hk, _, _ => by simp at hk
  | _ :: _, [], _, _, hLen, _ => by simp at hLen
  | x :: xs, y :: ys, 0, _, _, hAll => by
      simp only [List.zip_cons_cons, List.all_cons, Bool.and_eq_true] at hAll; exact hAll.1
  | _ :: xs, _ :: ys, k + 1, hk, hLen, hAll => by
      simp only [List.zip_cons_cons, List.all_cons, Bool.and_eq_true] at hAll
      exact zipAll_getElem_c f xs ys k (by simp at hk; omega) (by simp at hLen; omega) hAll.2

private theorem compEmittableOpsExt_foldPushRollPick_paramGates_append
    (p : ANFProgram) (m : ANFMethod) (baseFinal : List StackOp)
    (hLen : m.params.length ≤ 32767)
    (hEmBase : compEmittableOpsExt (foldPushRollPick baseFinal) = true) :
    let gates := Pipeline.paramGatesForMethod p m
    compEmittableOpsExt (gates ++ foldPushRollPick baseFinal) = true ∧
    Emit.emitOpsFast (gates ++ baseFinal) = Emit.emitOpsFast (gates ++ foldPushRollPick baseFinal) := by
  have ⟨hEmG, _⟩ := paramGatesForMethod_emittable_and_canonRun p m hLen
  refine ⟨by rw [compEmittableOpsExt_append, hEmG, hEmBase]; rfl, ?_⟩
  rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
  have hApp : ∀ xs ys : List StackOp, Emit.emitOps (xs ++ ys) = Emit.emitOps xs ++ Emit.emitOps ys := by
    intro xs ys; induction xs with
    | nil => simp [Emit.emitOps, ByteArray.empty_append]
    | cons x xs ih => simp [Emit.emitOps, ih, ByteArray.append_assoc]
  rw [hApp, hApp, emitOps_foldPushRollPick]

private theorem dispatchOps_emitFast_eq_of_arms_eq
    (ms1 ms2 : List StackMethod)
    (hLen : ms1.length = ms2.length)
    (hOps : ∀ k (hk : k < ms1.length),
      Emit.emitOpsFast (ms1[k]'hk).ops = Emit.emitOpsFast (ms2[k]'(hLen ▸ hk)).ops) :
    ∀ i, Emit.emitOpsFast (dispatchOps i ms1) = Emit.emitOpsFast (dispatchOps i ms2) := by
  have hApp : ∀ xs ys : List StackOp, Emit.emitOps (xs ++ ys) = Emit.emitOps xs ++ Emit.emitOps ys := by
    intro xs ys; induction xs with
    | nil => simp [Emit.emitOps, ByteArray.empty_append]
    | cons x xs ih' => simp [Emit.emitOps, ih', ByteArray.append_assoc]
  induction ms1 generalizing ms2 with
  | nil =>
      cases ms2 with
      | nil => intro i; rfl
      | cons _ _ => simp at hLen
  | cons a as ih =>
      cases ms2 with
      | nil => simp at hLen
      | cons b bs =>
          intro i
          have hAB : Emit.emitOpsFast a.ops = Emit.emitOpsFast b.ops := hOps 0 (by simp)
          cases as with
          | nil =>
              cases bs with
              | nil =>
                  simp only [dispatchOps]
                  rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
                  rw [hApp, hApp, Emit.EmitFastProof.emitOps_eq_emitOpsFast a.ops,
                      Emit.EmitFastProof.emitOps_eq_emitOpsFast b.ops, hAB]
              | cons _ _ => simp at hLen
          | cons a2 as' =>
              cases bs with
              | nil => simp at hLen
              | cons b2 bs' =>
                  have hLen' : (a2 :: as').length = (b2 :: bs').length := Nat.succ.inj hLen
                  have hTail := ih (b2 :: bs') hLen'
                    (fun k hk => hOps (k + 1) (by simp at hk ⊢; omega)) (i + 1)
                  simp only [dispatchOps]
                  rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
                  simp only [Emit.emitOps]
                  have hIf : Emit.emitStackOp (.ifOp (.drop :: a.ops) (some (dispatchOps (i + 1) (a2 :: as')))) =
                             Emit.emitStackOp (.ifOp (.drop :: b.ops) (some (dispatchOps (i + 1) (b2 :: bs')))) := by
                    have hA1 : Emit.emitOps (.drop :: a.ops) = Emit.emitOps (.drop :: b.ops) := by
                      simp only [Emit.emitOps]
                      rw [Emit.EmitFastProof.emitOps_eq_emitOpsFast, Emit.EmitFastProof.emitOps_eq_emitOpsFast, hAB]
                    have hT1 : Emit.emitOps (dispatchOps (i + 1) (a2 :: as')) =
                               Emit.emitOps (dispatchOps (i + 1) (b2 :: bs')) := by
                      rw [Emit.EmitFastProof.emitOps_eq_emitOpsFast, Emit.EmitFastProof.emitOps_eq_emitOpsFast]; exact hTail
                    have hNeA : dispatchOps (i + 1) (a2 :: as') ≠ [] := by
                      cases as' <;> simp [dispatchOps]
                    have hNeB : dispatchOps (i + 1) (b2 :: bs') ≠ [] := by
                      cases bs' <;> simp [dispatchOps]
                    cases hDA : dispatchOps (i + 1) (a2 :: as') with
                    | nil => exact absurd hDA hNeA
                    | cons da dar =>
                        cases hDB : dispatchOps (i + 1) (b2 :: bs') with
                        | nil => exact absurd hDB hNeB
                        | cons db dbr =>
                            rw [hDA, hDB] at hT1
                            simp only [Emit.emitStackOp, hA1, hT1]
                  rw [hIf]

/-- **Wave 48 Headline Theorem 4 (Complete Multi-Method Stateless Dispatch Full-Wrapper `compileHexSafe`):** -/
theorem compileHexSafe_complete_dispatch_acceptAgreesClean
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hDisp : compSimDispatchVerifiedB p = true)
    (hVer : checkCompileHexCompleteDispatch p = true)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p ((p.methods.filter (·.isPublic))[sel]'hSel) initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsP p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  let pubAnf := p.methods.filter (·.isPublic)
  let m := pubAnf[sel]'hSel
  let stack := compileHexStackOf p
  let pubStack := Emit.publicMethodsOf stack
  unfold checkCompileHexCompleteDispatch at hVer
  simp only [hDisp, Bool.true_or, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
  simp only [Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true'] at hVer
  obtain ⟨⟨⟨⟨⟨hGe2, hLe17⟩, hLenEq⟩, hAllArms⟩, hMinC⟩, hNoPin⟩ := hVer
  change 2 ≤ pubAnf.length at hGe2
  change pubAnf.length ≤ 17 at hLe17
  change pubAnf.length = pubStack.length at hLenEq
  have hPubAnfEq : pubAnf.length = (p.methods.filter (·.isPublic)).length := rfl
  have hHexBytes := compileHexSafe_extract_pinFree_bytes p hex hCompileHex hNoPin
  let bytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
  have hMin : checkMinimalDataBytes bytes.toList = true := by
    have hMinStd : programMinimalSafe stack = true := by
      rw [← programMinimalSafeC_eq]; exact hMinC
    exact compileHexSafe_prePatch_minimalData stack hMinStd
  let pubStackFolded : List StackMethod := (pubAnf.zip pubStack).map fun pair =>
    let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties pair.1).ops
    { pair.2 with ops := Pipeline.paramGatesForMethod p pair.1 ++ foldPushRollPick baseFinal }
  have hPubFoldLenA : pubStackFolded.length = pubAnf.length := by
    simp only [pubStackFolded, List.length_map, List.length_zip]
    omega
  have hFoldLen : pubStack.length = pubStackFolded.length := by omega
  have hArmsEmitEq : ∀ k (hk : k < pubStack.length),
      Emit.emitOpsFast (pubStack[k]'hk).ops = Emit.emitOpsFast (pubStackFolded[k]'(hFoldLen ▸ hk)).ops := by
    intro k hk
    have hkA : k < pubAnf.length := hLenEq ▸ hk
    have hArm := zipAll_getElem_c (checkCompileHexCompleteStatelessArm p) pubAnf pubStack k hkA hLenEq hAllArms
    unfold checkCompileHexCompleteStatelessArm at hArm
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hArm
    obtain ⟨⟨⟨hMLen, hSmEqB⟩, hEmTR⟩, _⟩ := hArm
    have hSmEq := stackOpsEqC_sound _ _ hSmEqB
    have hEmBase : compEmittableOpsExt (foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties (pubAnf[k]'hkA)).ops)) = true := by
      rw [← compEmittableOpsTR_eq, foldPushRollPick_eq_fast]; exact hEmTR
    have hPair := compEmittableOpsExt_foldPushRollPick_paramGates_append p (pubAnf[k]'hkA) _ hMLen hEmBase
    let smk := pubStack[k]'hk
    have hGetF : pubStackFolded[k]'(hFoldLen ▸ hk) =
        { smk with ops := Pipeline.paramGatesForMethod p (pubAnf[k]'hkA) ++
            foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties (pubAnf[k]'hkA)).ops) } := by
      simp [pubStackFolded, List.getElem_zip, smk]
    rw [hGetF]; dsimp only
    rw [hSmEq]; exact hPair.2
  have hAllEmF : ∀ sm ∈ pubStackFolded, compEmittableOpsExt sm.ops = true := by
    intro sm hMem
    rw [List.mem_iff_getElem] at hMem
    obtain ⟨k, hkF, rfl⟩ := hMem
    have hkA : k < pubAnf.length := hPubFoldLenA ▸ hkF
    have hArm := zipAll_getElem_c (checkCompileHexCompleteStatelessArm p) pubAnf pubStack k hkA hLenEq hAllArms
    unfold checkCompileHexCompleteStatelessArm at hArm
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hArm
    obtain ⟨⟨⟨hMLen, _⟩, hEmTR⟩, _⟩ := hArm
    have hEmBase : compEmittableOpsExt (foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties (pubAnf[k]'hkA)).ops)) = true := by
      rw [← compEmittableOpsTR_eq, foldPushRollPick_eq_fast]; exact hEmTR
    have hPair := compEmittableOpsExt_foldPushRollPick_paramGates_append p (pubAnf[k]'hkA) _ hMLen hEmBase
    simp only [pubStackFolded, List.getElem_map, List.getElem_zip]
    exact hPair.1
  have hEmitDisp : Emit.emitFast stack = Emit.emitOpsFast (dispatchOps 0 pubStackFolded) := by
    have hDispEq := dispatchOps_emitFast_eq_of_arms_eq pubStack pubStackFolded hFoldLen hArmsEmitEq 0
    have hEmitEq : Emit.emitFast stack = Emit.emitOpsFast (dispatchOps 0 pubStack) := by
      rw [← Emit.emit_eq_emitFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
      unfold Emit.emit
      cases hP : Emit.publicMethodsOf stack with
      | nil =>
          have hL : pubStack.length = 0 := congrArg List.length hP
          omega
      | cons a rest =>
          cases rest with
          | nil =>
              have hL : pubStack.length = 1 := congrArg List.length hP
              omega
          | cons b rest' =>
              dsimp only
              have hEqP : a :: b :: rest' = pubStack := hP.symm
              rw [hEqP]
              exact (emitOps_dispatchOps_eq_emitDispatch pubStack (by
                intro hN; have hL := congrArg List.length hN
                simp only [List.length_nil] at hL; omega)).symm
    rw [hEmitEq]; exact hDispEq
  have hEmDisp : compEmittableOpsExt (dispatchOps 0 pubStackFolded) = true :=
    compEmittableOpsExt_dispatchOps pubStackFolded 0 (by omega) hAllEmF
  have hParseDisp : Parse.parseScript (Emit.emitFast stack) =
      .ok (dispatchOps 0 (pubStackFolded.map fun sm => { sm with ops := canonOpsExt sm.ops })) := by
    rw [hEmitDisp, parseScript_emitOpsFast_of_compEmittableExt _ hEmDisp]
    rw [canonOpsExt_dispatchOps pubStackFolded 0 (by omega)]
  let sSel : StackState := { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }
  have hArmSel := zipAll_getElem_c (checkCompileHexCompleteStatelessArm p) pubAnf pubStack sel hSel hLenEq hAllArms
  unfold checkCompileHexCompleteStatelessArm at hArmSel
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hArmSel
  obtain ⟨⟨⟨hMLen, _⟩, hEmBaseTR⟩, hCleanC⟩ := hArmSel
  let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  let foldedBase := foldPushRollPick baseFinal
  have hRunDispSel :
      Pipeline.Soundness.runParsedBytes bytes sSel =
      runOps (canonOpsExt foldedBase) initialStack := by
    change Pipeline.Soundness.runParsedBytes
      (Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)) sSel = _
    rw [r010CodeSeparatorPrologue_runParsedBytes_eq]
    unfold Pipeline.Soundness.runParsedBytes
    rw [hParseDisp]; dsimp only
    have hSelMap : sel < (pubStackFolded.map fun sm => { sm with ops := canonOpsExt sm.ops }).length := by
      rw [List.length_map, hPubFoldLenA]; exact hSel
    have hValid := runOps_dispatchOps_valid
      (pubStackFolded.map fun sm => { sm with ops := canonOpsExt sm.ops })
      0 sel hSelMap initialStack.stack initialStack
    simp only [Nat.zero_add] at hValid
    rw [hValid]
    let sm0 := pubStack[sel]'(hLenEq ▸ hSel)
    have hGetM : (pubStackFolded.map fun sm => { sm with ops := canonOpsExt sm.ops })[sel]'hSelMap =
        { sm0 with ops := canonOpsExt (Pipeline.paramGatesForMethod p m ++ foldedBase) } := by
      simp [pubStackFolded, List.getElem_zip, sm0, m, foldedBase, baseFinal]
    rw [hGetM]; dsimp only
    rw [canonOpsExt_append, Stack.Eval.runOps_append]
    have ⟨_, hCanonG⟩ := paramGatesForMethod_emittable_and_canonRun p m hMLen
    have hOkG := runOps_paramGatesForMethod_eq_ok p m initialStack hGates
    have hCanonOk : runOps (canonOpsExt (Pipeline.paramGatesForMethod p m)) initialStack = .ok initialStack := by
      have hC := hCanonG initialStack
      rw [hOkG] at hC
      cases h1 : runOps (canonOpsExt (Pipeline.paramGatesForMethod p m)) initialStack with
      | error _ => simp [h1, Except.toOption] at hC
      | ok s' => simp [h1, Except.toOption] at hC; subst hC; rfl
    rw [hCanonOk]
  have hBaseComp : Pipeline.compileSafe p = .ok (Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p))) := by
    unfold Pipeline.compileHexSafe at hCompileHex
    dsimp only [Bind.bind, Except.bind] at hCompileHex
    cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
    | error _ => rw [hVal] at hCompileHex; cases hCompileHex
    | ok _ => unfold Pipeline.compileSafe; dsimp only; rw [hVal]; rfl
  have hBaseAcc := compileSafe_compSim_dispatch_acceptAgrees p _ sel hSel Γ0 initialAnf initialStack
    hDisp hBaseComp hΓ0 hInv hAlt0 hT hProps hParams
  have hBaseRunEq :
      Pipeline.Soundness.runParsedBytes (Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p))) sSel =
      runOps (canonOpsExt foldedBase) initialStack := by
    have hNoCtor : ∀ x ∈ pubAnf, x.name ≠ "constructor" := by
      unfold compSimDispatchVerifiedB at hDisp
      cases hWF : WF.programIsWF p with
      | false => simp [hWF] at hDisp
      | true =>
          simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hDisp
          have hRng : (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = false := by
            simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not]; omega
          change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hDisp
          rw [hRng] at hDisp
          simp only [Bool.false_eq_true, ↓reduceIte, List.all_eq_true] at hDisp
          intro x hx heq
          have hCx := hDisp x hx
          unfold checkDispatchPublicMethod at hCx
          simp [heq] at hCx
    let basePub := pubAnf.map fun x =>
      let sm := Lower.lowerMethod p.methods p.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops }
    let basePubF := pubAnf.map fun x =>
      let sm := Lower.lowerMethod p.methods p.properties x
      { sm with ops := foldPushRollPick (Pipeline.peepholeMethodOps sm.ops) }
    have hPubEq : Emit.publicMethodsOf (Pipeline.peepholeProgram (Lower.lower p)) = basePub :=
      peepholeProgram_publicMethodsOf_eq p hNoCtor
    have hBLen : basePub.length = basePubF.length := by simp [basePub, basePubF]
    have hBEmitEq : Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) =
        Emit.emitOpsFast (dispatchOps 0 basePubF) := by
      have hD := dispatchOps_emitFast_eq_of_arms_eq basePub basePubF hBLen (fun k hk => by
        simp only [basePub, basePubF, List.getElem_map]
        exact (emitOpsFast_foldPushRollPick _).symm) 0
      have hEmM : Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) = Emit.emitOpsFast (dispatchOps 0 basePub) := by
        rw [← Emit.emit_eq_emitFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
        unfold Emit.emit
        rw [hPubEq]
        cases hB : basePub with
        | nil =>
            have hL := congrArg List.length hB
            simp only [basePub, List.length_map, List.length_nil] at hL; omega
        | cons a rest =>
            cases rest with
            | nil =>
                have hL := congrArg List.length hB
                simp only [basePub, List.length_map, List.length_cons, List.length_nil] at hL; omega
            | cons b rest' =>
                dsimp only
                rw [← hB]
                exact (emitOps_dispatchOps_eq_emitDispatch basePub (by
                  intro hN; have hL := congrArg List.length hN
                  simp only [basePub, List.length_map, List.length_nil] at hL; omega)).symm
      rw [hEmM]; exact hD
    have hBAllEm : ∀ sm ∈ basePubF, compEmittableOpsExt sm.ops = true := by
      intro sm hMem
      rw [List.mem_iff_getElem] at hMem
      obtain ⟨k, hk, rfl⟩ := hMem
      have hkA : k < pubAnf.length := by simp [basePubF] at hk; exact hk
      have hArm := zipAll_getElem_c (checkCompileHexCompleteStatelessArm p) pubAnf pubStack k hkA hLenEq hAllArms
      unfold checkCompileHexCompleteStatelessArm at hArm
      simp only [Bool.and_eq_true] at hArm
      simp only [basePubF, List.getElem_map]
      rw [← compEmittableOpsTR_eq, foldPushRollPick_eq_fast]; exact hArm.1.2
    have hBEmDisp : compEmittableOpsExt (dispatchOps 0 basePubF) = true :=
      compEmittableOpsExt_dispatchOps basePubF 0 (by simp [basePubF]; omega) hBAllEm
    unfold Pipeline.Soundness.runParsedBytes
    rw [hBEmitEq, parseScript_emitOpsFast_of_compEmittableExt _ hBEmDisp,
        canonOpsExt_dispatchOps basePubF 0 (by simp [basePubF]; omega)]
    dsimp only
    have hSelBF : sel < (basePubF.map fun sm => { sm with ops := canonOpsExt sm.ops }).length := by
      rw [List.length_map]; simp only [basePubF, List.length_map]; exact hSel
    have hValB := runOps_dispatchOps_valid
      (basePubF.map fun sm => { sm with ops := canonOpsExt sm.ops })
      0 sel hSelBF initialStack.stack initialStack
    simp only [Nat.zero_add] at hValB
    rw [hValB]
    simp [basePubF, foldedBase, baseFinal, m]
  have hLen0 : initialStack.stack.length = m.params.length := by
    rw [hInv.lenEq]; simp [m, pubAnf]
  have hCleanBase : checkCleanStackParsed (canonOpsExt foldedBase) m.params.length = true := by
    rw [← checkCleanStackParsedC_eq, ← canonOpsExtFast_eq]; simp only [foldedBase, foldPushRollPick_eq_fast]; exact hCleanC
  have hShape : ∀ sFinal,
      Pipeline.Soundness.runParsedBytes bytes sSel = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = [] := by
    intro sFinal hOk
    rw [hRunDispSel] at hOk
    exact runOps_checkCleanStackParsed_shape _ m.params.length initialStack sFinal
      hCleanBase hLen0 hAlt0 hOk
  refine ⟨bytes, hHexBytes, hMin, ?_, hShape⟩
  unfold acceptAgreesClean
  have hCleanEq : scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes sSel) =
      scriptAccepts (Pipeline.Soundness.runParsedBytes bytes sSel) := by
    cases hR : Pipeline.Soundness.runParsedBytes bytes sSel with
    | error _ => rfl
    | ok sF =>
        have ⟨hS1, hS2⟩ := hShape sF hR
        simp [scriptAcceptsClean, scriptAccepts, hS1, hS2]
  rw [hCleanEq, hRunDispSel, ← hBaseRunEq]
  exact hBaseAcc

/-- **Wave 54 Headline Theorem 4-fuel (Complete Multi-Method Stateless Dispatch Full-Wrapper
`compileHexSafe` with Arbitrary-Depth Private Helper Calls — Audit Finding F5):**
Matches the `compSimDispatchFuelVerifiedB p = true` branch of `checkCompileHexCompleteDispatch`,
eliminating the non-fuel/fuel prerequisite gap reported in F5. -/
theorem compileHexSafe_complete_dispatch_nestedCall_acceptAgreesClean
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hDisp : compSimDispatchFuelVerifiedB p = true)
    (hVer : checkCompileHexCompleteDispatch p = true)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p ((p.methods.filter (·.isPublic))[sel]'hSel) initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf
          ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  let pubAnf := p.methods.filter (·.isPublic)
  let m := pubAnf[sel]'hSel
  let stack := compileHexStackOf p
  let pubStack := Emit.publicMethodsOf stack
  unfold checkCompileHexCompleteDispatch at hVer
  simp only [hDisp, Bool.or_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
  simp only [Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true'] at hVer
  obtain ⟨⟨⟨⟨⟨hGe2, hLe17⟩, hLenEq⟩, hAllArms⟩, hMinC⟩, hNoPin⟩ := hVer
  change 2 ≤ pubAnf.length at hGe2
  change pubAnf.length ≤ 17 at hLe17
  change pubAnf.length = pubStack.length at hLenEq
  have hHexBytes := compileHexSafe_extract_pinFree_bytes p hex hCompileHex hNoPin
  let bytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
  have hMin : checkMinimalDataBytes bytes.toList = true := by
    have hMinStd : programMinimalSafe stack = true := by
      rw [← programMinimalSafeC_eq]; exact hMinC
    exact compileHexSafe_prePatch_minimalData stack hMinStd
  let pubStackFolded : List StackMethod := (pubAnf.zip pubStack).map fun pair =>
    let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties pair.1).ops
    { pair.2 with ops := Pipeline.paramGatesForMethod p pair.1 ++ foldPushRollPick baseFinal }
  have hPubFoldLenA : pubStackFolded.length = pubAnf.length := by
    simp only [pubStackFolded, List.length_map, List.length_zip]; omega
  have hFoldLen : pubStack.length = pubStackFolded.length := by omega
  have hArmsEmitEq : ∀ k (hk : k < pubStack.length),
      Emit.emitOpsFast (pubStack[k]'hk).ops = Emit.emitOpsFast (pubStackFolded[k]'(hFoldLen ▸ hk)).ops := by
    intro k hk
    have hkA : k < pubAnf.length := hLenEq ▸ hk
    have hArm := zipAll_getElem_c (checkCompileHexCompleteStatelessArm p) pubAnf pubStack k hkA hLenEq hAllArms
    unfold checkCompileHexCompleteStatelessArm at hArm
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hArm
    obtain ⟨⟨⟨hMLen, hSmEqB⟩, hEmTR⟩, _⟩ := hArm
    have hSmEq := stackOpsEqC_sound _ _ hSmEqB
    have hEmBase : compEmittableOpsExt (foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties (pubAnf[k]'hkA)).ops)) = true := by
      rw [← compEmittableOpsTR_eq, foldPushRollPick_eq_fast]; exact hEmTR
    have hPair := compEmittableOpsExt_foldPushRollPick_paramGates_append p (pubAnf[k]'hkA) _ hMLen hEmBase
    let smk := pubStack[k]'hk
    have hGetF : pubStackFolded[k]'(hFoldLen ▸ hk) =
        { smk with ops := Pipeline.paramGatesForMethod p (pubAnf[k]'hkA) ++
            foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties (pubAnf[k]'hkA)).ops) } := by
      simp [pubStackFolded, List.getElem_zip, smk]
    rw [hGetF]; dsimp only
    rw [hSmEq]; exact hPair.2
  have hAllEmF : ∀ sm ∈ pubStackFolded, compEmittableOpsExt sm.ops = true := by
    intro sm hMem
    rw [List.mem_iff_getElem] at hMem
    obtain ⟨k, hkF, rfl⟩ := hMem
    have hkA : k < pubAnf.length := hPubFoldLenA ▸ hkF
    have hArm := zipAll_getElem_c (checkCompileHexCompleteStatelessArm p) pubAnf pubStack k hkA hLenEq hAllArms
    unfold checkCompileHexCompleteStatelessArm at hArm
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hArm
    obtain ⟨⟨⟨hMLen, _⟩, hEmTR⟩, _⟩ := hArm
    have hEmBase : compEmittableOpsExt (foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties (pubAnf[k]'hkA)).ops)) = true := by
      rw [← compEmittableOpsTR_eq, foldPushRollPick_eq_fast]; exact hEmTR
    have hPair := compEmittableOpsExt_foldPushRollPick_paramGates_append p (pubAnf[k]'hkA) _ hMLen hEmBase
    simp only [pubStackFolded, List.getElem_map, List.getElem_zip]
    exact hPair.1
  have hEmitDisp : Emit.emitFast stack = Emit.emitOpsFast (dispatchOps 0 pubStackFolded) := by
    have hDispEq := dispatchOps_emitFast_eq_of_arms_eq pubStack pubStackFolded hFoldLen hArmsEmitEq 0
    have hEmitEq : Emit.emitFast stack = Emit.emitOpsFast (dispatchOps 0 pubStack) := by
      rw [← Emit.emit_eq_emitFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
      unfold Emit.emit
      cases hP : Emit.publicMethodsOf stack with
      | nil => have hL : pubStack.length = 0 := congrArg List.length hP; omega
      | cons a rest =>
          cases rest with
          | nil => have hL : pubStack.length = 1 := congrArg List.length hP; omega
          | cons b rest' =>
              dsimp only
              have hEqP : a :: b :: rest' = pubStack := hP.symm
              rw [hEqP]
              exact (emitOps_dispatchOps_eq_emitDispatch pubStack (by
                intro hN; have hL := congrArg List.length hN
                simp only [List.length_nil] at hL; omega)).symm
    rw [hEmitEq]; exact hDispEq
  have hEmDisp : compEmittableOpsExt (dispatchOps 0 pubStackFolded) = true :=
    compEmittableOpsExt_dispatchOps pubStackFolded 0 (by omega) hAllEmF
  have hParseDisp : Parse.parseScript (Emit.emitFast stack) =
      .ok (dispatchOps 0 (pubStackFolded.map fun sm => { sm with ops := canonOpsExt sm.ops })) := by
    rw [hEmitDisp, parseScript_emitOpsFast_of_compEmittableExt _ hEmDisp]
    rw [canonOpsExt_dispatchOps pubStackFolded 0 (by omega)]
  let sSel : StackState := { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }
  have hArmSel := zipAll_getElem_c (checkCompileHexCompleteStatelessArm p) pubAnf pubStack sel hSel hLenEq hAllArms
  unfold checkCompileHexCompleteStatelessArm at hArmSel
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hArmSel
  obtain ⟨⟨⟨hMLen, _⟩, _⟩, hCleanC⟩ := hArmSel
  let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  let foldedBase := foldPushRollPick baseFinal
  have hRunDispSel :
      Pipeline.Soundness.runParsedBytes bytes sSel =
      runOps (canonOpsExt foldedBase) initialStack := by
    change Pipeline.Soundness.runParsedBytes
      (Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)) sSel = _
    rw [r010CodeSeparatorPrologue_runParsedBytes_eq]
    unfold Pipeline.Soundness.runParsedBytes
    rw [hParseDisp]; dsimp only
    have hSelMap : sel < (pubStackFolded.map fun sm => { sm with ops := canonOpsExt sm.ops }).length := by
      rw [List.length_map, hPubFoldLenA]; exact hSel
    have hValid := runOps_dispatchOps_valid
      (pubStackFolded.map fun sm => { sm with ops := canonOpsExt sm.ops })
      0 sel hSelMap initialStack.stack initialStack
    simp only [Nat.zero_add] at hValid
    rw [hValid]
    let sm0 := pubStack[sel]'(hLenEq ▸ hSel)
    have hGetM : (pubStackFolded.map fun sm => { sm with ops := canonOpsExt sm.ops })[sel]'hSelMap =
        { sm0 with ops := canonOpsExt (Pipeline.paramGatesForMethod p m ++ foldedBase) } := by
      simp [pubStackFolded, List.getElem_zip, sm0, m, foldedBase, baseFinal]
    rw [hGetM]; dsimp only
    rw [canonOpsExt_append, Stack.Eval.runOps_append]
    have ⟨_, hCanonG⟩ := paramGatesForMethod_emittable_and_canonRun p m hMLen
    have hOkG := runOps_paramGatesForMethod_eq_ok p m initialStack hGates
    have hCanonOk : runOps (canonOpsExt (Pipeline.paramGatesForMethod p m)) initialStack = .ok initialStack := by
      have hC := hCanonG initialStack
      rw [hOkG] at hC
      cases h1 : runOps (canonOpsExt (Pipeline.paramGatesForMethod p m)) initialStack with
      | error _ => simp [h1, Except.toOption] at hC
      | ok s' => simp [h1, Except.toOption] at hC; subst hC; rfl
    rw [hCanonOk]
  have hBaseComp : Pipeline.compileSafe p = .ok (Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p))) := by
    unfold Pipeline.compileHexSafe at hCompileHex
    dsimp only [Bind.bind, Except.bind] at hCompileHex
    cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
    | error _ => rw [hVal] at hCompileHex; cases hCompileHex
    | ok _ => unfold Pipeline.compileSafe; dsimp only; rw [hVal]; rfl
  have hBaseAcc := compileSafe_compSim_dispatch_nestedCall_acceptAgrees p _ sel hSel Γ0 initialAnf initialStack
    hDisp hBaseComp hΓ0 hInv hAlt0 hT hProps hParams
  have hBaseRunEq :
      Pipeline.Soundness.runParsedBytes (Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p))) sSel =
      runOps (canonOpsExt foldedBase) initialStack := by
    have hNoCtor : ∀ x ∈ pubAnf, x.name ≠ "constructor" := by
      unfold compSimDispatchFuelVerifiedB at hDisp
      cases hWF : WF.programIsWF p with
      | false => simp [hWF] at hDisp
      | true =>
          simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hDisp
          have hRng : (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = false := by
            simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not]; omega
          change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hDisp
          rw [hRng] at hDisp
          simp only [Bool.false_eq_true, ↓reduceIte, List.all_eq_true] at hDisp
          intro x hx heq
          have hCx := hDisp x hx
          unfold checkDispatchPublicMethodFuel at hCx
          simp [heq] at hCx
    let basePub := pubAnf.map fun x =>
      let sm := Lower.lowerMethod p.methods p.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops }
    let basePubF := pubAnf.map fun x =>
      let sm := Lower.lowerMethod p.methods p.properties x
      { sm with ops := foldPushRollPick (Pipeline.peepholeMethodOps sm.ops) }
    have hPubEq : Emit.publicMethodsOf (Pipeline.peepholeProgram (Lower.lower p)) = basePub :=
      peepholeProgram_publicMethodsOf_eq p hNoCtor
    have hBLen : basePub.length = basePubF.length := by simp [basePub, basePubF]
    have hBEmitEq : Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) =
        Emit.emitOpsFast (dispatchOps 0 basePubF) := by
      have hD := dispatchOps_emitFast_eq_of_arms_eq basePub basePubF hBLen (fun k hk => by
        simp only [basePub, basePubF, List.getElem_map]
        exact (emitOpsFast_foldPushRollPick _).symm) 0
      have hEmM : Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) = Emit.emitOpsFast (dispatchOps 0 basePub) := by
        rw [← Emit.emit_eq_emitFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
        unfold Emit.emit
        rw [hPubEq]
        cases hB : basePub with
        | nil =>
            have hL := congrArg List.length hB
            simp only [basePub, List.length_map, List.length_nil] at hL; omega
        | cons a rest =>
            cases rest with
            | nil =>
                have hL := congrArg List.length hB
                simp only [basePub, List.length_map, List.length_cons, List.length_nil] at hL; omega
            | cons b rest' =>
                dsimp only
                rw [← hB]
                exact (emitOps_dispatchOps_eq_emitDispatch basePub (by
                  intro hN; have hL := congrArg List.length hN
                  simp only [basePub, List.length_map, List.length_nil] at hL; omega)).symm
      rw [hEmM]; exact hD
    have hBAllEm : ∀ sm ∈ basePubF, compEmittableOpsExt sm.ops = true := by
      intro sm hMem
      rw [List.mem_iff_getElem] at hMem
      obtain ⟨k, hk, rfl⟩ := hMem
      have hkA : k < pubAnf.length := by simp [basePubF] at hk; exact hk
      have hArm := zipAll_getElem_c (checkCompileHexCompleteStatelessArm p) pubAnf pubStack k hkA hLenEq hAllArms
      unfold checkCompileHexCompleteStatelessArm at hArm
      simp only [Bool.and_eq_true] at hArm
      simp only [basePubF, List.getElem_map]
      rw [← compEmittableOpsTR_eq, foldPushRollPick_eq_fast]; exact hArm.1.2
    have hBEmDisp : compEmittableOpsExt (dispatchOps 0 basePubF) = true :=
      compEmittableOpsExt_dispatchOps basePubF 0 (by simp [basePubF]; omega) hBAllEm
    unfold Pipeline.Soundness.runParsedBytes
    rw [hBEmitEq, parseScript_emitOpsFast_of_compEmittableExt _ hBEmDisp,
        canonOpsExt_dispatchOps basePubF 0 (by simp [basePubF]; omega)]
    dsimp only
    have hSelBF : sel < (basePubF.map fun sm => { sm with ops := canonOpsExt sm.ops }).length := by
      rw [List.length_map]; simp only [basePubF, List.length_map]; exact hSel
    have hValB := runOps_dispatchOps_valid
      (basePubF.map fun sm => { sm with ops := canonOpsExt sm.ops })
      0 sel hSelBF initialStack.stack initialStack
    simp only [Nat.zero_add] at hValB
    rw [hValB]
    simp [basePubF, foldedBase, baseFinal, m]
  have hLen0 : initialStack.stack.length = m.params.length := by
    rw [hInv.lenEq]; simp [m, pubAnf]
  have hCleanBase : checkCleanStackParsed (canonOpsExt foldedBase) m.params.length = true := by
    rw [← checkCleanStackParsedC_eq, ← canonOpsExtFast_eq]; simp only [foldedBase, foldPushRollPick_eq_fast]; exact hCleanC
  have hShape : ∀ sFinal,
      Pipeline.Soundness.runParsedBytes bytes sSel = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = [] := by
    intro sFinal hOk
    rw [hRunDispSel] at hOk
    exact runOps_checkCleanStackParsed_shape _ m.params.length initialStack sFinal
      hCleanBase hLen0 hAlt0 hOk
  refine ⟨bytes, hHexBytes, hMin, ?_, hShape⟩
  unfold acceptAgreesClean
  have hCleanEq : scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes sSel) =
      scriptAccepts (Pipeline.Soundness.runParsedBytes bytes sSel) := by
    cases hR : Pipeline.Soundness.runParsedBytes bytes sSel with
    | error _ => rfl
    | ok sF =>
        have ⟨hS1, hS2⟩ := hShape sF hR
        simp [scriptAcceptsClean, scriptAccepts, hS1, hS2]
  rw [hCleanEq, hRunDispSel, ← hBaseRunEq]
  exact hBaseAcc

/-! ## 6. Complete Split-Gate Active-Pin Stateful & Mixed-Arm Stateful Dispatch -/

/-- Strip `Pipeline.paramGatesForMethod p m` from the front of `ops` via `List.drop`,
checking structural equality `ops = gates ++ bodyOps` (so `checkStatefulCleanStackOps`
runs on gate-free `bodyOps`, certifying stateful contracts with boolean or width param
gates like `conditional-data-output-stateful` and `param-shadow-branch-arm`!). -/
def peelParamGates (p : ANFProgram) (m : ANFMethod) (ops : List StackOp) : Option (List StackOp) :=
  let gates := Pipeline.paramGatesForMethod p m
  let body := ops.drop gates.length
  if stackOpsEqC ops (gates ++ body) then some body else none

private theorem peelParamGates_sound {p : ANFProgram} {m : ANFMethod} {ops body : List StackOp}
    (h : peelParamGates p m ops = some body) :
    ops = Pipeline.paramGatesForMethod p m ++ body := by
  unfold peelParamGates at h
  cases hEq : stackOpsEqC ops (Pipeline.paramGatesForMethod p m ++ ops.drop (Pipeline.paramGatesForMethod p m).length) with
  | false => simp [hEq] at h
  | true =>
      simp only [hEq, ↓reduceIte, Option.some.injEq] at h
      subst h
      exact stackOpsEqC_sound _ _ hEq

/-- Per-arm split-gate active-pin stateful verifier: peels `Pipeline.paramGatesForMethod p m`
from the front of `sm.ops` and `patchPinOps len sm.ops`, verifies the gate-free body via
`checkStatefulCleanStackOps` + `checkStatefulMethodLowS` + active R-095 pin check! -/
def checkCompileHexCompleteStatefulArm
    (p : ANFProgram) (m : ANFMethod) (sm : StackMethod) (flag : Option Nat) (len : Nat) : Bool :=
  if !checkStatefulMethodLowS p m then false
  else if !checkStatefulCleanStackMethod p m flag then false
  else if !(decide (m.params.length ≤ 32767)) then false
  else
    match initialParamTypes? m.params,
          peelParamGates p m sm.ops,
          peelParamGates p m (patchPinOps len sm.ops) with
    | some Γ0, some uBody, some pBody =>
        let usesCode := methodUsesCodePart p.methods p.properties m
        let initTypes := statefulInitialTypes Γ0 usesCode
        let baseFinalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
        let hasHoist := (Lower.lower p).methods.any (·.needsCodeSeparator)
        if !checkStatefulCleanStackOps uBody initTypes flag then false
        else if !checkStatefulCleanStackOps pBody initTypes flag then false
        else if !firstByteNotPickOrRoll (Emit.emitOpsFast pBody) then false
        else
          match splitAtRawBytes baseFinalOps, splitAtRawBytes uBody, splitAtRawBytes pBody with
          | some (basePreFin, baseBlob, basePostFin),
            some (uPre, uBlob, uPost),
            some (pPre, pBlob, pPost) =>
              match structureFlatIfs basePreFin, structureFlatIfs basePostFin,
                    structureFlatIfs uPre, structureFlatIfs uPost,
                    structureFlatIfs pPre, structureFlatIfs pPost with
              | some basePreS, some basePostS, some uPreS, some uPostS, some pPreS, some pPostS =>
                  let expectedPreS := if hasHoist then Lower.stripCodeSeparators basePreS else basePreS
                  let expectedPostS := if hasHoist then Lower.stripCodeSeparators basePostS else basePostS
                  let pinOK :=
                    if stackOpsEqC uPostS pPostS then true
                    else
                      match splitFlatAtActivePin uPostS with
                      | none => false
                      | some (beforePin, afterPin) =>
                          stackOpsEqC uPostS (beforePin ++ Lower.verifyCodePartLenOps ++ afterPin) &&
                          stackOpsEqC pPostS (beforePin ++ patchedCodePartLenOps len ++ afterPin)
                  (baseBlob.data == uBlob.data) &&
                  (uBlob.data == pBlob.data) &&
                  stackOpsEqC uPreS expectedPreS &&
                  stackOpsEqC pPreS uPreS &&
                  stackOpsEqC uPostS expectedPostS &&
                  pinOK
              | _, _, _, _, _, _ => false
          | _, _, _ => false
    | _, _, _ => false

/-- **Complete Single-Method Stateful Active-Pin Verifier (Zero `hNoPin`, Zero `hNoGates`, Zero `hNoHoist`):** -/
def checkCompileHexCompleteStateful (p : ANFProgram) : Bool :=
  if !WF.programIsWF p then false
  else if !checkCompileHexPinAligned p then false
  else
    match p.methods.filter (·.isPublic) with
    | [m] =>
        match splitStatefulBody m.body with
        | none => false
        | some sp =>
            let stack := compileHexStackOf p
            let pinLen := compileHexPinLen p
            match Emit.publicMethodsOf stack with
            | [sm] =>
                decide (pinLen < 2 ^ 31) &&
                checkCompileHexCompleteStatefulArm p m sm sp.flag pinLen &&
                programMinimalSafeC stack
            | _ => false
    | _ => false

/-- **Complete Multi-Method Stateful Dispatch Active-Pin Verifier (Supports Mixed Stateful + Stateless Arms!):**
Certifies ALL multi-method stateful contracts (`token-ft`, `token-nft`, `auction`,
`stateful-counter`, `state-covenant`, etc.) AND hybrid stateful+stateless contracts
(`r1-k1-wallet`!) with ZERO `hNoPin`, ZERO `hNoGates`, and ZERO `hNoHoist`! -/
def checkCompileHexCompleteStatefulDispatch (p : ANFProgram) : Bool :=
  if !WF.programIsWF p then false
  else if !checkCompileHexPinAligned p then false
  else
    let pubAnf := p.methods.filter (·.isPublic)
    let stack := compileHexStackOf p
    let pinLen := compileHexPinLen p
    let pubStack := Emit.publicMethodsOf stack
    decide (pinLen < 2 ^ 31) &&
    decide (2 ≤ pubAnf.length) &&
    decide (pubAnf.length ≤ 17) &&
    decide (pubAnf.length = pubStack.length) &&
    pubAnf.any (fun m => (splitStatefulBody m.body).isSome) &&
    (pubAnf.zip pubStack).all (fun pair =>
      match splitStatefulBody pair.1.body with
      | some sp => checkCompileHexCompleteStatefulArm p pair.1 pair.2 sp.flag pinLen
      | none =>
          checkDispatchPublicMethod p.methods p.properties pair.1 &&
          checkCompileHexCompleteStatelessArm p pair.1 pair.2 &&
          stackOpsEqC (patchPinOps pinLen pair.2.ops) pair.2.ops) &&
    programMinimalSafeC stack

private theorem completeStatefulArm_acceptAgreesClean_lowS
    (p : ANFProgram) (m : ANFMethod) (sm : StackMethod)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (pinLen : Nat) (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hArm : checkCompileHexCompleteStatefulArm p m sm sp.flag pinLen = true)
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m) codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates p m initialStack)
    (hCodeLen : codePart.size = pinLen)
    (hLenLt : pinLen < 2 ^ 31)
    (hPinTop : ∀ uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      peelParamGates p m sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid) :
    let patchedOps := patchPinOps pinLen sm.ops
    acceptAgreesClean
      (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m) codePart p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast patchedOps) initialStack) ∧
    (∀ sFinal,
      Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast patchedOps) initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  let usesCode := methodUsesCodePart p.methods p.properties m
  let initTypes := statefulInitialTypes Γ0 usesCode
  let baseFinalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  let patchedOps := patchPinOps pinLen sm.ops
  unfold checkCompileHexCompleteStatefulArm at hArm
  cases hLowS : checkStatefulMethodLowS p m with
  | false => simp [hLowS] at hArm
  | true =>
      cases hCleanM : checkStatefulCleanStackMethod p m sp.flag with
      | false => simp [hLowS, hCleanM] at hArm
      | true =>
          cases hMLenB : decide (m.params.length ≤ 32767) with
          | false => simp [hLowS, hCleanM, hMLenB] at hArm
          | true =>
              have hMLen : m.params.length ≤ 32767 := of_decide_eq_true hMLenB
              simp only [hLowS, hCleanM, hMLenB, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hΓ0] at hArm
              cases hPeelU : peelParamGates p m sm.ops with
              | none => simp [hPeelU] at hArm
              | some uBody =>
                  cases hPeelP : peelParamGates p m patchedOps with
                  | none =>
                      have hPeelP' : peelParamGates p m (patchPinOps pinLen sm.ops) = none := hPeelP
                      simp [hPeelU, hPeelP'] at hArm
                  | some pBody =>
                      have hPeelP' : peelParamGates p m (patchPinOps pinLen sm.ops) = some pBody := hPeelP
                      simp only [hPeelU, hPeelP'] at hArm
                      cases hCleanU : checkStatefulCleanStackOps uBody initTypes sp.flag with
                      | false =>
                          have hF : checkStatefulCleanStackOps uBody (statefulInitialTypes Γ0 (methodUsesCodePart p.methods p.properties m)) sp.flag = false := hCleanU
                          simp [hF] at hArm
                      | true =>
                          have hTU : checkStatefulCleanStackOps uBody (statefulInitialTypes Γ0 (methodUsesCodePart p.methods p.properties m)) sp.flag = true := hCleanU
                          cases hCleanP : checkStatefulCleanStackOps pBody initTypes sp.flag with
                          | false =>
                              have hF : checkStatefulCleanStackOps pBody (statefulInitialTypes Γ0 (methodUsesCodePart p.methods p.properties m)) sp.flag = false := hCleanP
                              simp [hTU, hF] at hArm
                          | true =>
                              have hTP : checkStatefulCleanStackOps pBody (statefulInitialTypes Γ0 (methodUsesCodePart p.methods p.properties m)) sp.flag = true := hCleanP
                              cases hNotPR : firstByteNotPickOrRoll (Emit.emitOpsFast pBody) with
                              | false => simp [hTU, hTP, hNotPR] at hArm
                              | true =>
                                  simp only [hTU, hTP, hNotPR, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hArm
                                  cases hSpB : splitAtRawBytes baseFinalOps with
                                  | none =>
                                      change (match splitAtRawBytes baseFinalOps, splitAtRawBytes uBody, splitAtRawBytes pBody with | _, _, _ => _) = true at hArm
                                      rw [hSpB] at hArm; cases hArm
                                  | some tB =>
                                      rcases tB with ⟨basePreFin, baseBlob, basePostFin⟩
                                      cases hSpU : splitAtRawBytes uBody with
                                      | none =>
                                          change (match splitAtRawBytes baseFinalOps, splitAtRawBytes uBody, splitAtRawBytes pBody with | _, _, _ => _) = true at hArm
                                          rw [hSpB, hSpU] at hArm; cases hArm
                                      | some tU =>
                                          rcases tU with ⟨uPre, uBlob, uPost⟩
                                          cases hSpP : splitAtRawBytes pBody with
                                          | none =>
                                              change (match splitAtRawBytes baseFinalOps, splitAtRawBytes uBody, splitAtRawBytes pBody with | _, _, _ => _) = true at hArm
                                              rw [hSpB, hSpU, hSpP] at hArm; cases hArm
                                          | some tP =>
                                              rcases tP with ⟨pPre, pBlob, pPost⟩
                                              change (match splitAtRawBytes baseFinalOps, splitAtRawBytes uBody, splitAtRawBytes pBody with | _, _, _ => _) = true at hArm
                                              rw [hSpB, hSpU, hSpP] at hArm; dsimp only at hArm
                                              cases hSBP : structureFlatIfs basePreFin with
                                              | none => rw [hSBP] at hArm; cases hArm
                                              | some basePreS =>
                                                  cases hSBQ : structureFlatIfs basePostFin with
                                                  | none => rw [hSBP, hSBQ] at hArm; cases hArm
                                                  | some basePostS =>
                                                      cases hSUP : structureFlatIfs uPre with
                                                      | none => rw [hSBP, hSBQ, hSUP] at hArm; cases hArm
                                                      | some uPreS =>
                                                          cases hSUQ : structureFlatIfs uPost with
                                                          | none => rw [hSBP, hSBQ, hSUP, hSUQ] at hArm; cases hArm
                                                          | some uPostS =>
                                                              cases hSPP : structureFlatIfs pPre with
                                                              | none => rw [hSBP, hSBQ, hSUP, hSUQ, hSPP] at hArm; cases hArm
                                                              | some pPreS =>
                                                                  cases hSPQ : structureFlatIfs pPost with
                                                                  | none => rw [hSBP, hSBQ, hSUP, hSUQ, hSPP, hSPQ] at hArm; cases hArm
                                                                  | some pPostS =>
                                                                      rw [hSBP, hSBQ, hSUP, hSUQ, hSPP, hSPQ] at hArm
                                                                      dsimp only at hArm
                                                                      simp only [Bool.and_eq_true, beq_iff_eq] at hArm
                                                                      obtain ⟨⟨⟨⟨⟨hBUEq, hUPEq⟩, hPreExpB⟩, hPreUEqB⟩, hPostExpB⟩, hPinOK⟩ := hArm
                                                                      have hPreUEq : pPreS = uPreS := stackOpsEqC_sound _ _ hPreUEqB
                                                                      have hPreExp := stackOpsEqC_sound _ _ hPreExpB
                                                                      have hPostExp := stackOpsEqC_sound _ _ hPostExpB
                                                                      have hDist : distinctNamesS (m.params.map (·.name)) = true := by
                                                                        unfold checkStatefulCleanStackMethod at hCleanM
                                                                        cases hD : distinctNamesS (m.params.map (·.name)) <;> simp [hD] at hCleanM; rfl
                                                                      have hMatch0 : StackAltMatch initialStack (initTypes, []) :=
                                                                        ⟨stackMatchesTypes_of_statefulEntry hΓ0 hDist hEntry,
                                                                         by simp [hEntry.altEmpty, StackMatchesTypes]⟩
                                                                      -- 1. Peel param gates off `patchedOps = gates ++ pBody`!
                                                                      have hPatchedSplit : patchedOps = Pipeline.paramGatesForMethod p m ++ pBody :=
                                                                        peelParamGates_sound hPeelP
                                                                      obtain ⟨hShapePBody, hCleanPBody⟩ :=
                                                                        runParsedBytes_statefulCleanStack_shape pBody initTypes sp.flag initialStack
                                                                          hCleanP hOracle hMatch0
                                                                      have hParsePBody : ∃ opsP, Parse.parseScript (Emit.emitOpsFast pBody) = .ok opsP := by
                                                                        have hExec := runParsedBytes_statefulCleanStack_exec_eq_ap pBody initTypes sp.flag
                                                                          pPre pPost pPreS pPostS pBlob initialStack
                                                                          hCleanP hSpP hSPP hSPQ hOracle hMatch0
                                                                        unfold checkStatefulCleanStackOps at hCleanP
                                                                        cases hVF : validPushTxFlagByteB (pushTxFlagByte sp.flag) with
                                                                        | false => simp [hVF] at hCleanP
                                                                        | true =>
                                                                            simp only [hVF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hSpP] at hCleanP
                                                                            cases hBl : (pBlob.data == (Lower.checkPreimageBindingBytesFor sp.flag .lowS).data) with
                                                                            | false => simp [hBl] at hCleanP
                                                                            | true =>
                                                                                simp only [hBl, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hSPP, hSPQ] at hCleanP
                                                                                cases hTy : checkStackTypesIf pPreS (initTypes, []) with
                                                                                | none => simp [hTy] at hCleanP
                                                                                | some pairM =>
                                                                                    rcases pairM with ⟨mt, am⟩
                                                                                    cases mt with
                                                                                    | nil => simp [hTy] at hCleanP
                                                                                    | cons t0 mr =>
                                                                                        cases t0 <;> simp [hTy] at hCleanP
                                                                                        cases am with
                                                                                        | cons _ _ => simp at hCleanP
                                                                                        | nil =>
                                                                                            simp only [Bool.and_eq_true] at hCleanP
                                                                                            have hFlagP : validPushTxFlagByte (pushTxFlagByte sp.flag) :=
                                                                                              validPushTxFlagByte_of_B hVF
                                                                                            have hPushTxP := pushTxBindingSoundFor_lowS initialStack.preimage sp.flag hFlagP hOracle
                                                                                            have hBlobEqP : pBlob = Lower.checkPreimageBindingBytesFor sp.flag .lowS := by
                                                                                              cases pBlob with | mk d1 =>
                                                                                              cases hB : Lower.checkPreimageBindingBytesFor sp.flag .lowS with | mk d2 =>
                                                                                              rw [hB] at hBl
                                                                                              exact congrArg ByteArray.mk (beq_iff_eq.mp hBl)
                                                                                            have hAppE : ∀ xs ys : List StackOp, Emit.emitOps (xs ++ ys) = Emit.emitOps xs ++ Emit.emitOps ys := by
                                                                                              intro xs ys; induction xs with
                                                                                              | nil => simp [Emit.emitOps, ByteArray.empty_append]
                                                                                              | cons x xs ih' => simp [Emit.emitOps, ih', ByteArray.append_assoc]
                                                                                            have hEmitP : Emit.emitOpsFast pBody =
                                                                                                Emit.emitOpsFast (foldPushRollPick pPreS ++ pushTxLowSOps (pushTxFlagByte sp.flag) ++ foldPushRollPick pPostS) := by
                                                                                              rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast,
                                                                                                  ← Emit.EmitFastProof.emitOps_eq_emitOpsFast,
                                                                                                  splitAtRawBytes_eq hSpP, hBlobEqP]
                                                                                              rw [hAppE, hAppE, hAppE, hAppE]
                                                                                              have hRaw : Emit.emitOps [.rawBytes (Lower.checkPreimageBindingBytesFor sp.flag .lowS)] =
                                                                                                  Lower.checkPreimageBindingBytesFor sp.flag .lowS := by
                                                                                                simp [Emit.emitOps, Emit.emitStackOp, ByteArray.append_empty]
                                                                                              rw [hRaw, ← emitOps_structureFlatIfs hSPP, ← emitOps_structureFlatIfs hSPQ,
                                                                                                  ← emitOps_foldPushRollPick pPreS, ← emitOps_foldPushRollPick pPostS,
                                                                                                  hPushTxP.emitEq]
                                                                                            have hAllEmP : compEmittableOpsExt (foldPushRollPick pPreS ++ pushTxLowSOps (pushTxFlagByte sp.flag) ++ foldPushRollPick pPostS) = true := by
                                                                                              rw [compEmittableOpsExt_append, compEmittableOpsExt_append,
                                                                                                  hCleanP.1.1.1, hPushTxP.emittable, hCleanP.1.1.2]; rfl
                                                                                            exact ⟨_, by rw [hEmitP]; exact parseScript_emitOpsFast_of_compEmittableExt _ hAllEmP⟩
                                                                      obtain ⟨opsP, hParseP⟩ := hParsePBody
                                                                      have hGateRunEq :
                                                                          Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast patchedOps) initialStack =
                                                                          Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast pBody) initialStack := by
                                                                        rw [hPatchedSplit]
                                                                        exact runParsedBytes_paramGates_append_ok p m pBody opsP initialStack
                                                                          hMLen hNotPR hParseP hGates
                                                                      -- 2. Compare `pBody` execution with `baseFinalOps` execution via `runParsedBytes_statefulCleanStack_exec_eq_ap`!
                                                                      have hExecP := runParsedBytes_statefulCleanStack_exec_eq_ap pBody initTypes sp.flag
                                                                        pPre pPost pPreS pPostS pBlob initialStack
                                                                        hCleanP hSpP hSPP hSPQ hOracle hMatch0
                                                                      have hCleanBase : checkStatefulCleanStackOps baseFinalOps initTypes sp.flag = true := by
                                                                        unfold checkStatefulCleanStackMethod at hCleanM
                                                                        simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hΓ0] at hCleanM
                                                                        exact hCleanM
                                                                      have hExecBase := runParsedBytes_statefulCleanStack_exec_eq_ap baseFinalOps initTypes sp.flag
                                                                        basePreFin basePostFin basePreS basePostS baseBlob initialStack
                                                                        hCleanBase hSpB hSBP hSBQ hOracle hMatch0
                                                                      have hPreRunEq : runOps pPreS initialStack = runOps basePreS initialStack := by
                                                                        rw [hPreUEq, hPreExp]
                                                                        split
                                                                        · exact runOps_stripCodeSeparators_eq basePreS initialStack
                                                                        · rfl
                                                                      have hPostRunEq :
                                                                          (runOps pPreS initialStack >>= fun s1 =>
                                                                            runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 >>= fun sMid =>
                                                                              runOps pPostS sMid) =
                                                                          (runOps basePreS initialStack >>= fun s1 =>
                                                                            runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 >>= fun sMid =>
                                                                              runOps basePostS sMid) := by
                                                                        rw [hPreRunEq]
                                                                        cases hR1 : runOps basePreS initialStack with
                                                                        | error _ => rfl
                                                                        | ok s1 =>
                                                                            dsimp only [Bind.bind, Except.bind]
                                                                            cases hR2 : runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 with
                                                                            | error _ => rfl
                                                                            | ok sMid =>
                                                                                dsimp only [Bind.bind, Except.bind]
                                                                                have hUPostEqBase : runOps uPostS sMid = runOps basePostS sMid := by
                                                                                  rw [hPostExp]
                                                                                  split
                                                                                  · exact runOps_stripCodeSeparators_eq basePostS sMid
                                                                                  · rfl
                                                                                cases hSame : stackOpsEqC uPostS pPostS with
                                                                                | true => rw [← stackOpsEqC_sound _ _ hSame, hUPostEqBase]
                                                                                | false =>
                                                                                    simp only [hSame, Bool.false_eq_true, ↓reduceIte] at hPinOK
                                                                                    cases hSpPin : splitFlatAtActivePin uPostS with
                                                                                    | none => simp [hSpPin] at hPinOK
                                                                                    | some pair =>
                                                                                        rcases pair with ⟨beforePin, afterPin⟩
                                                                                        simp only [hSpPin, Bool.and_eq_true] at hPinOK
                                                                                        have hU1 := stackOpsEqC_sound _ _ hPinOK.1
                                                                                        have hP1 := stackOpsEqC_sound _ _ hPinOK.2
                                                                                        have hR1U : runOps uPreS initialStack = .ok s1 := by
                                                                                          rw [← hPreUEq, hPreRunEq, hR1]
                                                                                        have hPinT := hPinTop uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid
                                                                                          hPeelU hSpU hSUP hSUQ hSpPin hR1U hR2
                                                                                        rw [hP1, ← hUPostEqBase, hU1]
                                                                                        exact runOps_activePin_post_eq beforePin afterPin pinLen codePart sMid hLenLt hCodeLen hPinT
                                                                      -- 3. Tie `baseFinalOps` to `ANF.Eval.evalBindingsPS` via `statefulMethod_core_acceptAgrees`!
                                                                      have hBvFlagFull : sp.bv = .lowS ∧ validPushTxFlagByte (pushTxFlagByte sp.flag) ∧
                                                                          checkStatefulMethodFull p m = true := by
                                                                        unfold checkStatefulMethodLowS at hLowS
                                                                        rw [hSplit] at hLowS
                                                                        simp only [Bool.and_eq_true] at hLowS
                                                                        have hBvEq : sp.bv = .lowS := by
                                                                          have hB := hLowS.1.1
                                                                          cases h : sp.bv <;> simp [h] at hB; rfl
                                                                        exact ⟨hBvEq, validPushTxFlagByte_of_B hLowS.1.2, hLowS.2⟩
                                                                      obtain ⟨hBvEq, hFlag, hFullM⟩ := hBvFlagFull
                                                                      have hPushTx := pushTxBindingSoundFor_lowS initialStack.preimage sp.flag hFlag hOracle
                                                                      have hPushTxFor : PushTxBindingSoundFor initialStack.preimage (Lower.checkPreimageBindingBytesFor sp.flag sp.bv)
                                                                          (pushTxLowSOps (pushTxFlagByte sp.flag)) := by
                                                                        rw [hBvEq]; exact hPushTx
                                                                      have hBaseAcc := statefulMethod_core_acceptAgrees p m Γ0 codePart sp
                                                                        (pushTxLowSOps (pushTxFlagByte sp.flag)) initialAnf initialStack
                                                                        hFullM hSplit hΓ0 hPushTxFor hEntry
                                                                      refine ⟨?_, fun sF hOk => hShapePBody sF (hGateRunEq ▸ hOk)⟩
                                                                      unfold acceptAgreesClean
                                                                      rw [hGateRunEq, hCleanPBody, hExecP]
                                                                      have hRunEqFull :
                                                                          runOps (pPreS ++ pushTxLowSOps (pushTxFlagByte sp.flag) ++ pPostS) initialStack =
                                                                          runOps (basePreS ++ pushTxLowSOps (pushTxFlagByte sp.flag) ++ basePostS) initialStack := by
                                                                        rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append,
                                                                            Stack.Eval.runOps_append, Stack.Eval.runOps_append, hPreRunEq]
                                                                        cases hR1 : runOps basePreS initialStack with
                                                                        | error _ => rfl
                                                                        | ok s1 =>
                                                                            dsimp only
                                                                            cases hR2 : runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 with
                                                                            | error _ => rfl
                                                                            | ok sMid =>
                                                                                dsimp only
                                                                                have hM := hPostRunEq
                                                                                rw [hPreRunEq, hR1] at hM
                                                                                dsimp only [Bind.bind, Except.bind] at hM
                                                                                rw [hR2] at hM
                                                                                exact hM
                                                                      rw [hRunEqFull, ← hExecBase]
                                                                      exact hBaseAcc

/-- **Wave 48 Headline Theorem 5 (Complete Single-Method Stateful Active-Pin `compileHexSafe`):** -/
theorem compileHexSafe_complete_stateful_acceptAgreesClean_lowS
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hVer : checkCompileHexCompleteStateful p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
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
      PinTopIsCodePartLen beforePin codePart sMid) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m) codePart p.methods initialAnf m.body)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  unfold checkCompileHexCompleteStateful at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      cases hAlign : checkCompileHexPinAligned p with
      | false => simp [hWF, hAlign] at hVer
      | true =>
          simp only [hWF, hAlign, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub, hSplit] at hVer
          cases hPubS : Emit.publicMethodsOf (compileHexStackOf p) with
          | nil => rw [hPubS] at hVer; cases hVer
          | cons sm restS =>
              cases restS with
              | cons _ _ => rw [hPubS] at hVer; cases hVer
              | nil =>
                  rw [hPubS] at hVer
                  simp only [Bool.and_eq_true, decide_eq_true_eq] at hVer
                  obtain ⟨⟨hLenLt, hArm⟩, hMinC⟩ := hVer
                  have hMinStd : programMinimalSafe (compileHexStackOf p) = true := by
                    rw [← programMinimalSafeC_eq]; exact hMinC
                  obtain ⟨bytes, hHex, hMin⟩ :=
                    compileHexSafe_activePin_minimalData p hex hCompileHex hMinStd hAlign
                  have hBytesEq :
                      bytes = Emit.appendBA (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
                                (Emit.emitOpsFast (patchPinOps (compileHexPinLen p) sm.ops)) := by
                    have hEq1 := compileHexSafe_extract_patched_bytes p hex hCompileHex hAlign
                    rw [hEq1] at hHex
                    injection hHex with hB; subst hB
                    unfold Emit.emitFast patchPinStackProgram
                    have hPubMap : Emit.publicMethodsOf
                        { compileHexStackOf p with
                          methods := (compileHexStackOf p).methods.map fun m' =>
                            { m' with ops := patchPinOps (compileHexPinLen p) m'.ops } } =
                        [{ sm with ops := patchPinOps (compileHexPinLen p) sm.ops }] := by
                      unfold Emit.publicMethodsOf at hPubS ⊢
                      rw [List.filter_map]
                      have hComp : Emit.isPublicStackMethod ∘
                          (fun m' : StackMethod => { m' with ops := patchPinOps (compileHexPinLen p) m'.ops }) =
                          Emit.isPublicStackMethod := rfl
                      rw [hComp, hPubS]; rfl
                    rw [hPubMap]
                  obtain ⟨hAcc, hShape⟩ :=
                    completeStatefulArm_acceptAgreesClean_lowS p m sm Γ0 codePart sp
                      (compileHexPinLen p) initialAnf initialStack hArm hSplit hΓ0 hOracle hEntry hGates
                      hCodeLen hLenLt (fun uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid =>
                        hPinTop sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid hPubS)
                  have hRunEq : Pipeline.Soundness.runParsedBytes bytes initialStack =
                      Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast (patchPinOps (compileHexPinLen p) sm.ops)) initialStack := by
                    rw [hBytesEq]
                    exact r010CodeSeparatorPrologue_runParsedBytes_eq _ _ _
                  refine ⟨bytes, hHex, hMin, ?_, fun sF hOk => hShape sF (hRunEq ▸ hOk)⟩
                  unfold acceptAgreesClean at hAcc ⊢
                  rw [hRunEq]; exact hAcc

/-- Wave 95 (F7): Binding-variant-parametric per-arm split-gate active-pin stateful verifier
(`bv = .lowS` or `bv = .all`). -/
def checkCompileHexCompleteStatefulArmFor (bv : BindingVariant)
    (p : ANFProgram) (m : ANFMethod) (sm : StackMethod) (flag : Option Nat) (len : Nat) : Bool :=
  if !checkStatefulMethodFor bv p m then false
  else if !checkStatefulCleanStackMethodFor bv p m flag then false
  else if !(decide (m.params.length ≤ 32767)) then false
  else
    match initialParamTypes? m.params,
          peelParamGates p m sm.ops,
          peelParamGates p m (patchPinOps len sm.ops) with
    | some Γ0, some uBody, some pBody =>
        let usesCode := methodUsesCodePart p.methods p.properties m
        let initTypes := statefulInitialTypes Γ0 usesCode
        let baseFinalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
        let hasHoist := (Lower.lower p).methods.any (·.needsCodeSeparator)
        if !checkStatefulCleanStackOpsFor bv uBody initTypes flag then false
        else if !checkStatefulCleanStackOpsFor bv pBody initTypes flag then false
        else if !firstByteNotPickOrRoll (Emit.emitOpsFast pBody) then false
        else
          match splitAtRawBytes baseFinalOps, splitAtRawBytes uBody, splitAtRawBytes pBody with
          | some (basePreFin, baseBlob, basePostFin),
            some (uPre, uBlob, uPost),
            some (pPre, pBlob, pPost) =>
              match structureFlatIfs basePreFin, structureFlatIfs basePostFin,
                    structureFlatIfs uPre, structureFlatIfs uPost,
                    structureFlatIfs pPre, structureFlatIfs pPost with
              | some basePreS, some basePostS, some uPreS, some uPostS, some pPreS, some pPostS =>
                  let expectedPreS := if hasHoist then Lower.stripCodeSeparators basePreS else basePreS
                  let expectedPostS := if hasHoist then Lower.stripCodeSeparators basePostS else basePostS
                  let pinOK :=
                    if stackOpsEqC uPostS pPostS then true
                    else
                      match splitFlatAtActivePin uPostS with
                      | none => false
                      | some (beforePin, afterPin) =>
                          stackOpsEqC uPostS (beforePin ++ Lower.verifyCodePartLenOps ++ afterPin) &&
                          stackOpsEqC pPostS (beforePin ++ patchedCodePartLenOps len ++ afterPin)
                  (baseBlob.data == uBlob.data) &&
                  (uBlob.data == pBlob.data) &&
                  stackOpsEqC uPreS expectedPreS &&
                  stackOpsEqC pPreS uPreS &&
                  stackOpsEqC uPostS expectedPostS &&
                  pinOK
              | _, _, _, _, _, _ => false
          | _, _, _ => false
    | _, _, _ => false

/-- Wave 95 (F7): Binding-variant-parametric complete single-method stateful active-pin verifier
(`bv = .lowS` or `bv = .all`). -/
def checkCompileHexCompleteStatefulFor (bv : BindingVariant) (p : ANFProgram) : Bool :=
  if !WF.programIsWF p then false
  else if !checkCompileHexPinAligned p then false
  else
    match p.methods.filter (·.isPublic) with
    | [m] =>
        match splitStatefulBody m.body with
        | none => false
        | some sp =>
            let stack := compileHexStackOf p
            let pinLen := compileHexPinLen p
            match Emit.publicMethodsOf stack with
            | [sm] =>
                decide (pinLen < 2 ^ 31) &&
                checkCompileHexCompleteStatefulArmFor bv p m sm sp.flag pinLen &&
                programMinimalSafeC stack
            | _ => false
    | _ => false

private theorem completeStatefulArm_acceptAgreesClean_for (bv : BindingVariant)
    (p : ANFProgram) (m : ANFMethod) (sm : StackMethod)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (decoded : List StackOp) (pinLen : Nat) (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hArm : checkCompileHexCompleteStatefulArmFor bv p m sm sp.flag pinLen = true)
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hPushTx : PushTxBindingSoundFor initialStack.preimage (Lower.checkPreimageBindingBytesFor sp.flag bv) decoded)
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m) codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates p m initialStack)
    (hCodeLen : codePart.size = pinLen)
    (hLenLt : pinLen < 2 ^ 31)
    (hPinTop : ∀ uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      peelParamGates p m sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps decoded s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid) :
    let patchedOps := patchPinOps pinLen sm.ops
    acceptAgreesClean
      (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m) codePart p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast patchedOps) initialStack) ∧
    (∀ sFinal,
      Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast patchedOps) initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  let usesCode := methodUsesCodePart p.methods p.properties m
  let initTypes := statefulInitialTypes Γ0 usesCode
  let baseFinalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  let patchedOps := patchPinOps pinLen sm.ops
  unfold checkCompileHexCompleteStatefulArmFor at hArm
  cases hLowS : checkStatefulMethodFor bv p m with
  | false => simp [hLowS] at hArm
  | true =>
      cases hCleanM : checkStatefulCleanStackMethodFor bv p m sp.flag with
      | false => simp [hLowS, hCleanM] at hArm
      | true =>
          cases hMLenB : decide (m.params.length ≤ 32767) with
          | false => simp [hLowS, hCleanM, hMLenB] at hArm
          | true =>
              have hMLen : m.params.length ≤ 32767 := of_decide_eq_true hMLenB
              simp only [hLowS, hCleanM, hMLenB, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hΓ0] at hArm
              cases hPeelU : peelParamGates p m sm.ops with
              | none => simp [hPeelU] at hArm
              | some uBody =>
                  cases hPeelP : peelParamGates p m patchedOps with
                  | none =>
                      have hPeelP' : peelParamGates p m (patchPinOps pinLen sm.ops) = none := hPeelP
                      simp [hPeelU, hPeelP'] at hArm
                  | some pBody =>
                      have hPeelP' : peelParamGates p m (patchPinOps pinLen sm.ops) = some pBody := hPeelP
                      simp only [hPeelU, hPeelP'] at hArm
                      cases hCleanU : checkStatefulCleanStackOpsFor bv uBody initTypes sp.flag with
                      | false =>
                          have hF : checkStatefulCleanStackOpsFor bv uBody (statefulInitialTypes Γ0 (methodUsesCodePart p.methods p.properties m)) sp.flag = false := hCleanU
                          simp [hF] at hArm
                      | true =>
                          have hTU : checkStatefulCleanStackOpsFor bv uBody (statefulInitialTypes Γ0 (methodUsesCodePart p.methods p.properties m)) sp.flag = true := hCleanU
                          cases hCleanP : checkStatefulCleanStackOpsFor bv pBody initTypes sp.flag with
                          | false =>
                              have hF : checkStatefulCleanStackOpsFor bv pBody (statefulInitialTypes Γ0 (methodUsesCodePart p.methods p.properties m)) sp.flag = false := hCleanP
                              simp [hTU, hF] at hArm
                          | true =>
                              have hTP : checkStatefulCleanStackOpsFor bv pBody (statefulInitialTypes Γ0 (methodUsesCodePart p.methods p.properties m)) sp.flag = true := hCleanP
                              cases hNotPR : firstByteNotPickOrRoll (Emit.emitOpsFast pBody) with
                              | false => simp [hTU, hTP, hNotPR] at hArm
                              | true =>
                                  simp only [hTU, hTP, hNotPR, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hArm
                                  cases hSpB : splitAtRawBytes baseFinalOps with
                                  | none =>
                                      change (match splitAtRawBytes baseFinalOps, splitAtRawBytes uBody, splitAtRawBytes pBody with | _, _, _ => _) = true at hArm
                                      rw [hSpB] at hArm; cases hArm
                                  | some tB =>
                                      rcases tB with ⟨basePreFin, baseBlob, basePostFin⟩
                                      cases hSpU : splitAtRawBytes uBody with
                                      | none =>
                                          change (match splitAtRawBytes baseFinalOps, splitAtRawBytes uBody, splitAtRawBytes pBody with | _, _, _ => _) = true at hArm
                                          rw [hSpB, hSpU] at hArm; cases hArm
                                      | some tU =>
                                          rcases tU with ⟨uPre, uBlob, uPost⟩
                                          cases hSpP : splitAtRawBytes pBody with
                                          | none =>
                                              change (match splitAtRawBytes baseFinalOps, splitAtRawBytes uBody, splitAtRawBytes pBody with | _, _, _ => _) = true at hArm
                                              rw [hSpB, hSpU, hSpP] at hArm; cases hArm
                                          | some tP =>
                                              rcases tP with ⟨pPre, pBlob, pPost⟩
                                              change (match splitAtRawBytes baseFinalOps, splitAtRawBytes uBody, splitAtRawBytes pBody with | _, _, _ => _) = true at hArm
                                              rw [hSpB, hSpU, hSpP] at hArm; dsimp only at hArm
                                              cases hSBP : structureFlatIfs basePreFin with
                                              | none => rw [hSBP] at hArm; cases hArm
                                              | some basePreS =>
                                                  cases hSBQ : structureFlatIfs basePostFin with
                                                  | none => rw [hSBP, hSBQ] at hArm; cases hArm
                                                  | some basePostS =>
                                                      cases hSUP : structureFlatIfs uPre with
                                                      | none => rw [hSBP, hSBQ, hSUP] at hArm; cases hArm
                                                      | some uPreS =>
                                                          cases hSUQ : structureFlatIfs uPost with
                                                          | none => rw [hSBP, hSBQ, hSUP, hSUQ] at hArm; cases hArm
                                                          | some uPostS =>
                                                              cases hSPP : structureFlatIfs pPre with
                                                              | none => rw [hSBP, hSBQ, hSUP, hSUQ, hSPP] at hArm; cases hArm
                                                              | some pPreS =>
                                                                  cases hSPQ : structureFlatIfs pPost with
                                                                  | none => rw [hSBP, hSBQ, hSUP, hSUQ, hSPP, hSPQ] at hArm; cases hArm
                                                                  | some pPostS =>
                                                                      rw [hSBP, hSBQ, hSUP, hSUQ, hSPP, hSPQ] at hArm
                                                                      dsimp only at hArm
                                                                      simp only [Bool.and_eq_true, beq_iff_eq] at hArm
                                                                      obtain ⟨⟨⟨⟨⟨hBUEq, hUPEq⟩, hPreExpB⟩, hPreUEqB⟩, hPostExpB⟩, hPinOK⟩ := hArm
                                                                      have hPreUEq : pPreS = uPreS := stackOpsEqC_sound _ _ hPreUEqB
                                                                      have hPreExp := stackOpsEqC_sound _ _ hPreExpB
                                                                      have hPostExp := stackOpsEqC_sound _ _ hPostExpB
                                                                      have hDist : distinctNamesS (m.params.map (·.name)) = true := by
                                                                        unfold checkStatefulCleanStackMethodFor at hCleanM
                                                                        cases hD : distinctNamesS (m.params.map (·.name)) <;> simp [hD] at hCleanM; rfl
                                                                      have hMatch0 : StackAltMatch initialStack (initTypes, []) :=
                                                                        ⟨stackMatchesTypes_of_statefulEntry hΓ0 hDist hEntry,
                                                                         by simp [hEntry.altEmpty, StackMatchesTypes]⟩
                                                                      have hPatchedSplit : patchedOps = Pipeline.paramGatesForMethod p m ++ pBody :=
                                                                        peelParamGates_sound hPeelP
                                                                      obtain ⟨hShapePBody, hCleanPBody⟩ :=
                                                                        runParsedBytes_statefulCleanStack_shape_for bv pBody initTypes sp.flag decoded initialStack
                                                                          hCleanP hPushTx hMatch0
                                                                      have hParsePBody : ∃ opsP, Parse.parseScript (Emit.emitOpsFast pBody) = .ok opsP := by
                                                                        unfold checkStatefulCleanStackOpsFor at hCleanP
                                                                        cases hVF : validPushTxFlagByteB (pushTxFlagByte sp.flag) with
                                                                        | false => simp [hVF] at hCleanP
                                                                        | true =>
                                                                            simp only [hVF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hSpP] at hCleanP
                                                                            cases hBl : (pBlob.data == (Lower.checkPreimageBindingBytesFor sp.flag bv).data) with
                                                                            | false => simp [hBl] at hCleanP
                                                                            | true =>
                                                                                simp only [hBl, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hSPP, hSPQ] at hCleanP
                                                                                cases hTy : checkStackTypesIf pPreS (initTypes, []) with
                                                                                | none => simp [hTy] at hCleanP
                                                                                | some pairM =>
                                                                                    rcases pairM with ⟨mt, am⟩
                                                                                    cases mt with
                                                                                    | nil => simp [hTy] at hCleanP
                                                                                    | cons t0 mr =>
                                                                                        cases t0 <;> simp [hTy] at hCleanP
                                                                                        cases am with
                                                                                        | cons _ _ => simp at hCleanP
                                                                                        | nil =>
                                                                                            simp only [Bool.and_eq_true] at hCleanP
                                                                                            have hBlobEqP : pBlob = Lower.checkPreimageBindingBytesFor sp.flag bv := by
                                                                                              cases pBlob with | mk d1 =>
                                                                                              cases hB : Lower.checkPreimageBindingBytesFor sp.flag bv with | mk d2 =>
                                                                                              rw [hB] at hBl
                                                                                              exact congrArg ByteArray.mk (beq_iff_eq.mp hBl)
                                                                                            have hAppE : ∀ xs ys : List StackOp, Emit.emitOps (xs ++ ys) = Emit.emitOps xs ++ Emit.emitOps ys := by
                                                                                              intro xs ys; induction xs with
                                                                                              | nil => simp [Emit.emitOps, ByteArray.empty_append]
                                                                                              | cons x xs ih' => simp [Emit.emitOps, ih', ByteArray.append_assoc]
                                                                                            have hEmitP : Emit.emitOpsFast pBody =
                                                                                                Emit.emitOpsFast (foldPushRollPick pPreS ++ decoded ++ foldPushRollPick pPostS) := by
                                                                                              rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast,
                                                                                                  ← Emit.EmitFastProof.emitOps_eq_emitOpsFast,
                                                                                                  splitAtRawBytes_eq hSpP, hBlobEqP]
                                                                                              rw [hAppE, hAppE, hAppE, hAppE]
                                                                                              have hRaw : Emit.emitOps [.rawBytes (Lower.checkPreimageBindingBytesFor sp.flag bv)] =
                                                                                                  Lower.checkPreimageBindingBytesFor sp.flag bv := by
                                                                                                simp [Emit.emitOps, Emit.emitStackOp, ByteArray.append_empty]
                                                                                              rw [hRaw, ← emitOps_structureFlatIfs hSPP, ← emitOps_structureFlatIfs hSPQ,
                                                                                                  ← emitOps_foldPushRollPick pPreS, ← emitOps_foldPushRollPick pPostS,
                                                                                                  hPushTx.emitEq]
                                                                                            have hAllEmP : compEmittableOpsExt (foldPushRollPick pPreS ++ decoded ++ foldPushRollPick pPostS) = true := by
                                                                                              rw [compEmittableOpsExt_append, compEmittableOpsExt_append,
                                                                                                  hCleanP.1.1.1, hPushTx.emittable, hCleanP.1.1.2]; rfl
                                                                                            exact ⟨_, by rw [hEmitP]; exact parseScript_emitOpsFast_of_compEmittableExt _ hAllEmP⟩
                                                                      obtain ⟨opsP, hParseP⟩ := hParsePBody
                                                                      have hGateRunEq :
                                                                          Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast patchedOps) initialStack =
                                                                          Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast pBody) initialStack := by
                                                                        rw [hPatchedSplit]
                                                                        exact runParsedBytes_paramGates_append_ok p m pBody opsP initialStack
                                                                          hMLen hNotPR hParseP hGates
                                                                      have hExecP := runParsedBytes_statefulCleanStack_exec_eq_ap_for bv pBody initTypes sp.flag
                                                                        pPre pPost pPreS pPostS decoded pBlob initialStack
                                                                        hCleanP hSpP hSPP hSPQ hPushTx hMatch0
                                                                      have hCleanBase : checkStatefulCleanStackOpsFor bv baseFinalOps initTypes sp.flag = true := by
                                                                        unfold checkStatefulCleanStackMethodFor at hCleanM
                                                                        simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hΓ0] at hCleanM
                                                                        exact hCleanM
                                                                      have hExecBase := runParsedBytes_statefulCleanStack_exec_eq_ap_for bv baseFinalOps initTypes sp.flag
                                                                        basePreFin basePostFin basePreS basePostS decoded baseBlob initialStack
                                                                        hCleanBase hSpB hSBP hSBQ hPushTx hMatch0
                                                                      have hPreRunEq : runOps pPreS initialStack = runOps basePreS initialStack := by
                                                                        rw [hPreUEq, hPreExp]
                                                                        split
                                                                        · exact runOps_stripCodeSeparators_eq basePreS initialStack
                                                                        · rfl
                                                                      have hPostRunEq :
                                                                          (runOps pPreS initialStack >>= fun s1 =>
                                                                            runOps decoded s1 >>= fun sMid =>
                                                                              runOps pPostS sMid) =
                                                                          (runOps basePreS initialStack >>= fun s1 =>
                                                                            runOps decoded s1 >>= fun sMid =>
                                                                              runOps basePostS sMid) := by
                                                                        rw [hPreRunEq]
                                                                        cases hR1 : runOps basePreS initialStack with
                                                                        | error _ => rfl
                                                                        | ok s1 =>
                                                                            dsimp only [Bind.bind, Except.bind]
                                                                            cases hR2 : runOps decoded s1 with
                                                                            | error _ => rfl
                                                                            | ok sMid =>
                                                                                dsimp only [Bind.bind, Except.bind]
                                                                                have hUPostEqBase : runOps uPostS sMid = runOps basePostS sMid := by
                                                                                  rw [hPostExp]
                                                                                  split
                                                                                  · exact runOps_stripCodeSeparators_eq basePostS sMid
                                                                                  · rfl
                                                                                cases hSame : stackOpsEqC uPostS pPostS with
                                                                                | true => rw [← stackOpsEqC_sound _ _ hSame, hUPostEqBase]
                                                                                | false =>
                                                                                    simp only [hSame, Bool.false_eq_true, ↓reduceIte] at hPinOK
                                                                                    cases hSpPin : splitFlatAtActivePin uPostS with
                                                                                    | none => simp [hSpPin] at hPinOK
                                                                                    | some pair =>
                                                                                        rcases pair with ⟨beforePin, afterPin⟩
                                                                                        simp only [hSpPin, Bool.and_eq_true] at hPinOK
                                                                                        have hU1 := stackOpsEqC_sound _ _ hPinOK.1
                                                                                        have hP1 := stackOpsEqC_sound _ _ hPinOK.2
                                                                                        have hR1U : runOps uPreS initialStack = .ok s1 := by
                                                                                          rw [← hPreUEq, hPreRunEq, hR1]
                                                                                        have hPinT := hPinTop uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid
                                                                                          hPeelU hSpU hSUP hSUQ hSpPin hR1U hR2
                                                                                        rw [hP1, ← hUPostEqBase, hU1]
                                                                                        exact runOps_activePin_post_eq beforePin afterPin pinLen codePart sMid hLenLt hCodeLen hPinT
                                                                      have hBvFlagFull : sp.bv = bv ∧ checkStatefulMethodFull p m = true := by
                                                                        unfold checkStatefulMethodFor at hLowS
                                                                        rw [hSplit] at hLowS
                                                                        simp only [Bool.and_eq_true] at hLowS
                                                                        have hBvEq : sp.bv = bv := by
                                                                          have hB := hLowS.1.1
                                                                          cases h1 : sp.bv <;> cases h2 : bv <;> simp [h1, h2] at hB <;> rfl
                                                                        exact ⟨hBvEq, hLowS.2⟩
                                                                      obtain ⟨hBvEq, hFullM⟩ := hBvFlagFull
                                                                      have hPushTxFor : PushTxBindingSoundFor initialStack.preimage (Lower.checkPreimageBindingBytesFor sp.flag sp.bv) decoded := by
                                                                        rw [hBvEq]; exact hPushTx
                                                                      have hBaseAcc := statefulMethod_core_acceptAgrees p m Γ0 codePart sp
                                                                        decoded initialAnf initialStack
                                                                        hFullM hSplit hΓ0 hPushTxFor hEntry
                                                                      refine ⟨?_, fun sF hOk => hShapePBody sF (hGateRunEq ▸ hOk)⟩
                                                                      unfold acceptAgreesClean
                                                                      rw [hGateRunEq, hCleanPBody, hExecP]
                                                                      have hRunEqFull :
                                                                          runOps (pPreS ++ decoded ++ pPostS) initialStack =
                                                                          runOps (basePreS ++ decoded ++ basePostS) initialStack := by
                                                                        rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append,
                                                                            Stack.Eval.runOps_append, Stack.Eval.runOps_append, hPreRunEq]
                                                                        cases hR1 : runOps basePreS initialStack with
                                                                        | error _ => rfl
                                                                        | ok s1 =>
                                                                            dsimp only
                                                                            cases hR2 : runOps decoded s1 with
                                                                            | error _ => rfl
                                                                            | ok sMid =>
                                                                                dsimp only
                                                                                have hM := hPostRunEq
                                                                                rw [hPreRunEq, hR1] at hM
                                                                                dsimp only [Bind.bind, Except.bind] at hM
                                                                                rw [hR2] at hM
                                                                                exact hM
                                                                      rw [hRunEqFull, ← hExecBase]
                                                                      exact hBaseAcc

/-- **Wave 95 (F7) Binding-Variant-Parametric Complete Single-Method Stateful Active-Pin `compileHexSafe`:**
Covers BOTH `.lowS` (422B blob) AND `.all` (376B Chronicle v2 blob) with zero compiler axioms! -/
theorem compileHexSafe_complete_stateful_acceptAgreesClean_for (bv : BindingVariant)
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (decoded : List StackOp) (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hVer : checkCompileHexCompleteStatefulFor bv p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hPushTx : PushTxBindingSoundFor initialStack.preimage (Lower.checkPreimageBindingBytesFor sp.flag bv) decoded)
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
      runOps decoded s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m) codePart p.methods initialAnf m.body)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  unfold checkCompileHexCompleteStatefulFor at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      cases hAlign : checkCompileHexPinAligned p with
      | false => simp [hWF, hAlign] at hVer
      | true =>
          simp only [hWF, hAlign, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub, hSplit] at hVer
          cases hPubS : Emit.publicMethodsOf (compileHexStackOf p) with
          | nil => rw [hPubS] at hVer; cases hVer
          | cons sm restS =>
              cases restS with
              | cons _ _ => rw [hPubS] at hVer; cases hVer
              | nil =>
                  rw [hPubS] at hVer
                  simp only [Bool.and_eq_true, decide_eq_true_eq] at hVer
                  obtain ⟨⟨hLenLt, hArm⟩, hMinC⟩ := hVer
                  have hMinStd : programMinimalSafe (compileHexStackOf p) = true := by
                    rw [← programMinimalSafeC_eq]; exact hMinC
                  obtain ⟨bytes, hHex, hMin⟩ :=
                    compileHexSafe_activePin_minimalData p hex hCompileHex hMinStd hAlign
                  have hBytesEq :
                      bytes = Emit.appendBA (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
                                (Emit.emitOpsFast (patchPinOps (compileHexPinLen p) sm.ops)) := by
                    have hEq1 := compileHexSafe_extract_patched_bytes p hex hCompileHex hAlign
                    rw [hEq1] at hHex
                    injection hHex with hB; subst hB
                    unfold Emit.emitFast patchPinStackProgram
                    have hPubMap : Emit.publicMethodsOf
                        { compileHexStackOf p with
                          methods := (compileHexStackOf p).methods.map fun m' =>
                            { m' with ops := patchPinOps (compileHexPinLen p) m'.ops } } =
                        [{ sm with ops := patchPinOps (compileHexPinLen p) sm.ops }] := by
                      unfold Emit.publicMethodsOf at hPubS ⊢
                      rw [List.filter_map]
                      have hComp : Emit.isPublicStackMethod ∘
                          (fun m' : StackMethod => { m' with ops := patchPinOps (compileHexPinLen p) m'.ops }) =
                          Emit.isPublicStackMethod := rfl
                      rw [hComp, hPubS]; rfl
                    rw [hPubMap]
                  obtain ⟨hAcc, hShape⟩ :=
                    completeStatefulArm_acceptAgreesClean_for bv p m sm Γ0 codePart sp decoded
                      (compileHexPinLen p) initialAnf initialStack hArm hSplit hΓ0 hPushTx hEntry hGates
                      hCodeLen hLenLt (fun uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid =>
                        hPinTop sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid hPubS)
                  have hRunEq : Pipeline.Soundness.runParsedBytes bytes initialStack =
                      Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast (patchPinOps (compileHexPinLen p) sm.ops)) initialStack := by
                    rw [hBytesEq]
                    exact r010CodeSeparatorPrologue_runParsedBytes_eq _ _ _
                  refine ⟨bytes, hHex, hMin, ?_, fun sF hOk => hShape sF (hRunEq ▸ hOk)⟩
                  unfold acceptAgreesClean at hAcc ⊢
                  rw [hRunEq]; exact hAcc

/-- **Wave 48 Headline Theorem 6 (Structural Discharge of `PinTopIsCodePartLen`):** -/
theorem pinTopIsCodePartLen_of_opSize
    (pre : List StackOp) (codePart : ByteArray) (sMid : StackState)
    (hTopCodePart : ∀ sPre, runOps pre sMid = .ok sPre →
      ∃ rest, sPre.stack = .vBytes codePart :: rest) :
    PinTopIsCodePartLen (pre ++ [.opcode "OP_SIZE"]) codePart sMid := by
  intro sPin hOk
  rw [Stack.Eval.runOps_append] at hOk
  cases hR : runOps pre sMid with
  | error _ => rw [hR] at hOk; cases hOk
  | ok sPre =>
      rw [hR] at hOk; dsimp only [Bind.bind, Except.bind] at hOk
      obtain ⟨rest, hStk⟩ := hTopCodePart sPre hR
      simp only [runOps, stepNonIf, runOpcode, StackState.push, hStk] at hOk
      injection hOk with hEq
      exact ⟨.vBytes codePart :: rest, by rw [← hEq]; rfl⟩

/-- Extract an equivalent `compEmittableOpsExt` op list for a verified stateful arm's
patched ops (`patchPinOps pinLen sm.ops`). -/
private theorem completeStatefulArm_emittable_equiv
    (p : ANFProgram) (m : ANFMethod) (sm : StackMethod) (flag : Option Nat) (pinLen : Nat)
    (hArm : checkCompileHexCompleteStatefulArm p m sm flag pinLen = true) :
    ∃ opsF : List StackOp,
      compEmittableOpsExt opsF = true ∧
      Emit.emitOpsFast (patchPinOps pinLen sm.ops) = Emit.emitOpsFast opsF := by
  unfold checkCompileHexCompleteStatefulArm at hArm
  cases hLowS : checkStatefulMethodLowS p m with
  | false => simp [hLowS] at hArm
  | true =>
      cases hCleanM : checkStatefulCleanStackMethod p m flag with
      | false => simp [hLowS, hCleanM] at hArm
      | true =>
          cases hMLenB : decide (m.params.length ≤ 32767) with
          | false => simp [hLowS, hCleanM, hMLenB] at hArm
          | true =>
              have hMLen : m.params.length ≤ 32767 := of_decide_eq_true hMLenB
              simp only [hLowS, hCleanM, hMLenB, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hArm
              cases hΓ0 : initialParamTypes? m.params with
              | none => simp [hΓ0] at hArm
              | some Γ0 =>
                  cases hPeelU : peelParamGates p m sm.ops with
                  | none => simp [hΓ0, hPeelU] at hArm
                  | some uBody =>
                      cases hPeelP : peelParamGates p m (patchPinOps pinLen sm.ops) with
                      | none => simp [hΓ0, hPeelU, hPeelP] at hArm
                      | some pBody =>
                          simp only [hΓ0, hPeelU, hPeelP] at hArm
                          let initTypes := statefulInitialTypes Γ0 (methodUsesCodePart p.methods p.properties m)
                          cases hCleanU : checkStatefulCleanStackOps uBody initTypes flag with
                          | false =>
                              change (if !checkStatefulCleanStackOps uBody initTypes flag then false else _) = true at hArm
                              simp [hCleanU] at hArm
                          | true =>
                              cases hCleanP : checkStatefulCleanStackOps pBody initTypes flag with
                              | false =>
                                  change (if !checkStatefulCleanStackOps uBody initTypes flag then false
                                          else if !checkStatefulCleanStackOps pBody initTypes flag then false else _) = true at hArm
                                  simp [hCleanU, hCleanP] at hArm
                              | true =>
                                  have hPatchedSplit := peelParamGates_sound hPeelP
                                  unfold checkStatefulCleanStackOps at hCleanP
                                  cases hVF : validPushTxFlagByteB (pushTxFlagByte flag) with
                                  | false => simp [hVF] at hCleanP
                                  | true =>
                                      simp only [hVF, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hCleanP
                                      cases hSpP : splitAtRawBytes pBody with
                                      | none => simp [hSpP] at hCleanP
                                      | some tP =>
                                          rcases tP with ⟨pPre, pBlob, pPost⟩
                                          simp only [hSpP] at hCleanP
                                          cases hBl : (pBlob.data == (Lower.checkPreimageBindingBytesFor flag .lowS).data) with
                                          | false => simp [hBl] at hCleanP
                                          | true =>
                                              simp only [hBl, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hCleanP
                                              cases hSPP : structureFlatIfs pPre with
                                              | none => simp [hSPP] at hCleanP
                                              | some pPreS =>
                                                  cases hSPQ : structureFlatIfs pPost with
                                                  | none => simp [hSPP, hSPQ] at hCleanP
                                                  | some pPostS =>
                                                      simp only [hSPP, hSPQ] at hCleanP
                                                      cases hTy : checkStackTypesIf pPreS (initTypes, []) with
                                                      | none => simp [hTy] at hCleanP
                                                      | some pairM =>
                                                          rcases pairM with ⟨mt, am⟩
                                                          cases mt with
                                                          | nil => simp [hTy] at hCleanP
                                                          | cons t0 mr =>
                                                              cases t0 <;> simp [hTy] at hCleanP
                                                              cases am with
                                                              | cons _ _ => simp at hCleanP
                                                              | nil =>
                                                                  simp only [Bool.and_eq_true] at hCleanP
                                                                  have hFlagP : validPushTxFlagByte (pushTxFlagByte flag) :=
                                                                    validPushTxFlagByte_of_B hVF
                                                                  have hPushTxEm : compEmittableOpsExt (pushTxLowSOps (pushTxFlagByte flag)) = true :=
                                                                    compEmittableOpsExt_pushTxLowSOps (pushTxFlagByte flag) hFlagP
                                                                  have hPushTxEmit : Emit.emitOps (pushTxLowSOps (pushTxFlagByte flag)) =
                                                                      Lower.checkPreimageBindingBytesFor flag .lowS :=
                                                                    emitOps_pushTxLowSOps_for flag hFlagP
                                                                  have hBlobEqP : pBlob = Lower.checkPreimageBindingBytesFor flag .lowS := by
                                                                    cases pBlob with | mk d1 =>
                                                                    cases hB : Lower.checkPreimageBindingBytesFor flag .lowS with | mk d2 =>
                                                                    rw [hB] at hBl
                                                                    exact congrArg ByteArray.mk (beq_iff_eq.mp hBl)
                                                                  have hAppE : ∀ xs ys : List StackOp, Emit.emitOps (xs ++ ys) = Emit.emitOps xs ++ Emit.emitOps ys := by
                                                                    intro xs ys; induction xs with
                                                                    | nil => simp [Emit.emitOps, ByteArray.empty_append]
                                                                    | cons x xs ih' => simp [Emit.emitOps, ih', ByteArray.append_assoc]
                                                                  have hEmG := (paramGatesForMethod_emittable_and_canonRun p m hMLen).1
                                                                  let opsF := Pipeline.paramGatesForMethod p m ++
                                                                    (foldPushRollPick pPreS ++ pushTxLowSOps (pushTxFlagByte flag) ++ foldPushRollPick pPostS)
                                                                  refine ⟨opsF, ?_, ?_⟩
                                                                  · simp only [opsF, compEmittableOpsExt_append, hEmG,
                                                                      hCleanP.1.1.1, hPushTxEm, hCleanP.1.1.2]; rfl
                                                                  · rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast,
                                                                        ← Emit.EmitFastProof.emitOps_eq_emitOpsFast,
                                                                        hPatchedSplit, splitAtRawBytes_eq hSpP, hBlobEqP]
                                                                    simp only [opsF, hAppE]
                                                                    have hRaw : Emit.emitOps [.rawBytes (Lower.checkPreimageBindingBytesFor flag .lowS)] =
                                                                        Lower.checkPreimageBindingBytesFor flag .lowS := by
                                                                      simp [Emit.emitOps, Emit.emitStackOp, ByteArray.append_empty]
                                                                    rw [hRaw, ← emitOps_structureFlatIfs hSPP, ← emitOps_structureFlatIfs hSPQ,
                                                                        ← emitOps_foldPushRollPick pPreS, ← emitOps_foldPushRollPick pPostS,
                                                                        hPushTxEmit]

/-- Build canonical `compEmittableOpsExt` arms for a verified multi-method stateful dispatch
program (supports mixed stateful + stateless arms like `r1-k1-wallet`!). -/
private theorem completeStatefulDispatch_arms_emittable
    (p : ANFProgram) (pubAnf : List ANFMethod) (pubStack : List StackMethod) (pinLen : Nat)
    (hLen : pubAnf.length = pubStack.length)
    (hAll : (pubAnf.zip pubStack).all (fun pair =>
      match splitStatefulBody pair.1.body with
      | some sp => checkCompileHexCompleteStatefulArm p pair.1 pair.2 sp.flag pinLen
      | none =>
          checkDispatchPublicMethod p.methods p.properties pair.1 &&
          checkCompileHexCompleteStatelessArm p pair.1 pair.2 &&
          stackOpsEqC (patchPinOps pinLen pair.2.ops) pair.2.ops) = true) :
    ∃ canonArms : List StackMethod,
      canonArms.length = pubStack.length ∧
      (∀ sm ∈ canonArms, compEmittableOpsExt sm.ops = true) ∧
      (∀ k (hk : k < pubStack.length) (hkC : k < canonArms.length),
        Emit.emitOpsFast (patchPinOps pinLen (pubStack[k]'hk).ops) =
        Emit.emitOpsFast (canonArms[k]'hkC).ops) := by
  induction pubAnf generalizing pubStack with
  | nil =>
      cases pubStack with
      | nil => exact ⟨[], rfl, by simp, fun _ hk => by simp at hk⟩
      | cons _ _ => simp at hLen
  | cons a as ih =>
      cases pubStack with
      | nil => simp at hLen
      | cons sm sms =>
          simp only [List.zip_cons_cons, List.all_cons, Bool.and_eq_true] at hAll
          obtain ⟨hHead, hTail⟩ := hAll
          obtain ⟨restArms, hRLen, hREm, hREq⟩ := ih sms (Nat.succ.inj hLen) hTail
          have hHeadEx : ∃ opsF, compEmittableOpsExt opsF = true ∧
              Emit.emitOpsFast (patchPinOps pinLen sm.ops) = Emit.emitOpsFast opsF := by
            cases hSp : splitStatefulBody a.body with
            | some sp =>
                rw [hSp] at hHead
                exact completeStatefulArm_emittable_equiv p a sm sp.flag pinLen hHead
            | none =>
                rw [hSp] at hHead
                simp only [Bool.and_eq_true] at hHead
                obtain ⟨⟨_, hStateless⟩, hPatchEq⟩ := hHead
                unfold checkCompileHexCompleteStatelessArm at hStateless
                simp only [Bool.and_eq_true, decide_eq_true_eq] at hStateless
                obtain ⟨⟨⟨hMLen, hSmEqB⟩, hEmTR⟩, _⟩ := hStateless
                have hSmEq := stackOpsEqC_sound _ _ hSmEqB
                have hPatchId := stackOpsEqC_sound _ _ hPatchEq
                have hEmBase : compEmittableOpsExt (foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties a).ops)) = true := by
                  rw [← compEmittableOpsTR_eq, foldPushRollPick_eq_fast]; exact hEmTR
                have hPair := compEmittableOpsExt_foldPushRollPick_paramGates_append p a _ hMLen hEmBase
                refine ⟨_, hPair.1, ?_⟩
                rw [hPatchId, hSmEq]; exact hPair.2
          obtain ⟨opsF, hEmF, hEqF⟩ := hHeadEx
          refine ⟨{ sm with ops := opsF } :: restArms, by simp [hRLen], ?_, ?_⟩
          · intro x hx
            rcases List.mem_cons.mp hx with rfl | hx'
            · exact hEmF
            · exact hREm x hx'
          · intro k hk hkC
            cases k with
            | zero => exact hEqF
            | succ k' => exact hREq k' (Nat.lt_of_succ_lt_succ hk) (Nat.lt_of_succ_lt_succ hkC)

/-- Shared patched-dispatch parse helper for `checkCompileHexCompleteStatefulDispatch`. -/
private theorem completeStatefulDispatch_parse_and_route
    (p : ANFProgram) (hex : String)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hVer : checkCompileHexCompleteStatefulDispatch p = true) :
    let pubAnf := p.methods.filter (·.isPublic)
    let stack := compileHexStackOf p
    let pinLen := compileHexPinLen p
    let pubStack := Emit.publicMethodsOf stack
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      (∀ (sel : Nat) (_ : sel < pubAnf.length) (hSelS : sel < pubStack.length) (st : StackState),
        Pipeline.Soundness.runParsedBytes bytes
          { st with stack := .vBigint (Int.ofNat sel) :: st.stack } =
        Pipeline.Soundness.runParsedBytes
          (Emit.emitOpsFast (patchPinOps pinLen (pubStack[sel]'hSelS).ops)) st) ∧
      (∀ (badSel : Int), badSel < 0 ∨ badSel ≥ Int.ofNat pubAnf.length →
        ∀ st : StackState,
          scriptAcceptsClean
            (Pipeline.Soundness.runParsedBytes bytes
              { st with stack := .vBigint badSel :: st.stack }) = false) := by
  let pubAnf := p.methods.filter (·.isPublic)
  let stack := compileHexStackOf p
  let pinLen := compileHexPinLen p
  let pubStack := Emit.publicMethodsOf stack
  unfold checkCompileHexCompleteStatefulDispatch at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      cases hAlign : checkCompileHexPinAligned p with
      | false => simp [hWF, hAlign] at hVer
      | true =>
          simp only [hWF, hAlign, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
            Bool.and_eq_true, decide_eq_true_eq] at hVer
          obtain ⟨⟨⟨⟨⟨⟨hPinLt, hGe2⟩, hLe17⟩, hLenEq⟩, _⟩, hAllArms⟩, hMinC⟩ := hVer
          change 2 ≤ pubAnf.length at hGe2
          change pubAnf.length ≤ 17 at hLe17
          change pubAnf.length = pubStack.length at hLenEq
          have hMinStd : programMinimalSafe stack = true := by
            rw [← programMinimalSafeC_eq]; exact hMinC
          obtain ⟨bytes, hHex, hMin⟩ :=
            compileHexSafe_activePin_minimalData p hex hCompileHex hMinStd hAlign
          let patchedPub : List StackMethod := pubStack.map fun sm => { sm with ops := patchPinOps pinLen sm.ops }
          have hBytesEq :
              bytes = Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack)
                        (Emit.emitFast { stack with methods := stack.methods.map fun m' =>
                          { m' with ops := patchPinOps pinLen m'.ops } }) := by
            have hEq1 := compileHexSafe_extract_patched_bytes p hex hCompileHex hAlign
            rw [hEq1] at hHex
            injection hHex with hB; exact hB.symm
          have hPubMap : Emit.publicMethodsOf
              { stack with methods := stack.methods.map fun m' => { m' with ops := patchPinOps pinLen m'.ops } } =
              patchedPub := by
            unfold Emit.publicMethodsOf patchedPub pubStack
            rw [List.filter_map]
            have hComp : Emit.isPublicStackMethod ∘
                (fun m' : StackMethod => { m' with ops := patchPinOps pinLen m'.ops }) =
                Emit.isPublicStackMethod := rfl
            rw [hComp]; rfl
          obtain ⟨canonArms, hCLen, hCEm, hCEq⟩ :=
            completeStatefulDispatch_arms_emittable p pubAnf pubStack pinLen hLenEq hAllArms
          have hPatLen : patchedPub.length = canonArms.length := by
            simp only [patchedPub, List.length_map, hCLen]
          have hEmitPatDisp :
              Emit.emitFast { stack with methods := stack.methods.map fun m' =>
                { m' with ops := patchPinOps pinLen m'.ops } } =
              Emit.emitOpsFast (dispatchOps 0 canonArms) := by
            have hArmsEq : ∀ k (hk : k < patchedPub.length),
                Emit.emitOpsFast (patchedPub[k]'hk).ops = Emit.emitOpsFast (canonArms[k]'(hPatLen ▸ hk)).ops := by
              intro k hk
              have hkS : k < pubStack.length := by simp only [patchedPub, List.length_map] at hk; exact hk
              simp only [patchedPub, List.getElem_map]
              exact hCEq k hkS (hPatLen ▸ hk)
            have hD := dispatchOps_emitFast_eq_of_arms_eq patchedPub canonArms hPatLen hArmsEq 0
            have hE : Emit.emitFast { stack with methods := stack.methods.map fun m' =>
                  { m' with ops := patchPinOps pinLen m'.ops } } =
                Emit.emitOpsFast (dispatchOps 0 patchedPub) := by
              rw [← Emit.emit_eq_emitFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
              unfold Emit.emit
              rw [hPubMap]
              cases hP : patchedPub with
              | nil =>
                  have hL := congrArg List.length hP
                  simp only [patchedPub, List.length_map, List.length_nil] at hL; omega
              | cons a rest =>
                  cases rest with
                  | nil =>
                      have hL := congrArg List.length hP
                      simp only [patchedPub, List.length_map, List.length_cons, List.length_nil] at hL; omega
                  | cons b rest' =>
                      dsimp only
                      rw [← hP]
                      exact (emitOps_dispatchOps_eq_emitDispatch patchedPub (by
                        intro hN; have hL := congrArg List.length hN
                        simp only [patchedPub, List.length_map, List.length_nil] at hL; omega)).symm
            rw [hE]; exact hD
          have hEmDisp : compEmittableOpsExt (dispatchOps 0 canonArms) = true :=
            compEmittableOpsExt_dispatchOps canonArms 0 (by omega) hCEm
          have hParseDisp : Parse.parseScript (Emit.emitFast { stack with methods := stack.methods.map fun m' =>
                { m' with ops := patchPinOps pinLen m'.ops } }) =
              .ok (dispatchOps 0 (canonArms.map fun sm => { sm with ops := canonOpsExt sm.ops })) := by
            rw [hEmitPatDisp, parseScript_emitOpsFast_of_compEmittableExt _ hEmDisp,
                canonOpsExt_dispatchOps canonArms 0 (by omega)]
          refine ⟨bytes, hHex, hMin, ?_, ?_⟩
          · intro sel hSel hSelS st
            rw [hBytesEq, r010CodeSeparatorPrologue_runParsedBytes_eq]
            unfold Pipeline.Soundness.runParsedBytes
            rw [hParseDisp]; dsimp only
            have hSelC : sel < (canonArms.map fun sm => { sm with ops := canonOpsExt sm.ops }).length := by
              rw [List.length_map, hCLen]; exact hSelS
            have hVal := runOps_dispatchOps_valid
              (canonArms.map fun sm => { sm with ops := canonOpsExt sm.ops })
              0 sel hSelC st.stack st
            simp only [Nat.zero_add] at hVal
            rw [hVal]
            have hSelCA : sel < canonArms.length := hCLen.symm ▸ hSelS
            have hArmEm : compEmittableOpsExt (canonArms[sel]'hSelCA).ops = true :=
              hCEm _ (List.getElem_mem _)
            rw [hCEq sel hSelS hSelCA, parseScript_emitOpsFast_of_compEmittableExt _ hArmEm]
            simp
          · intro badSel hBad st
            rw [hBytesEq, r010CodeSeparatorPrologue_runParsedBytes_eq]
            unfold Pipeline.Soundness.runParsedBytes
            rw [hParseDisp]; dsimp only
            have hMapLen : (canonArms.map fun sm => { sm with ops := canonOpsExt sm.ops }).length = pubAnf.length := by
              rw [List.length_map, hCLen, ← hLenEq]
            have hNeNil : (canonArms.map fun sm => { sm with ops := canonOpsExt sm.ops }) ≠ [] := by
              intro hN; have hL := congrArg List.length hN
              rw [hMapLen] at hL; simp only [List.length_nil] at hL; omega
            have hBad' : badSel < Int.ofNat 0 ∨
                badSel ≥ Int.ofNat (0 + (canonArms.map fun sm => { sm with ops := canonOpsExt sm.ops }).length) := by
              rw [Nat.zero_add, hMapLen]; exact hBad
            have hInv := runOps_dispatchOps_invalid
              (canonArms.map fun sm => { sm with ops := canonOpsExt sm.ops })
              0 hNeNil badSel hBad' st.stack st
            rw [hInv]; rfl

/-- **Wave 48 Headline Theorem 7 (Complete Multi-Method Stateful Dispatch Active-Pin `compileHexSafe`):**
Certifies EVERY stateful arm of EVERY multi-method stateful contract (including hybrid
stateful+stateless contracts like `r1-k1-wallet`, `token-ft`, `token-nft`, `auction`,
`state-covenant`, `stateful-counter`) under `Pipeline.compileHexSafe` with:
- ZERO `hNoPin` (full active R-095 `_codePart` length pin patching!),
- ZERO `hNoGates` (full W3 boolean + #180/#213 width gates!),
- ZERO `hNoHoist` (full hoisted `OP_CODESEPARATOR` + R-010 prologue!),
- BIP-62 `MINIMALDATA` + `CLEANSTACK` (`sFinal.stack.length = 1 ∧ sFinal.altstack = []`),
- `OP_PUSH_TX` low-S soundness + invalid-selector rejection! -/
theorem compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hVer : checkCompileHexCompleteStatefulDispatch p = true)
    (hSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSel).body = some sp)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p ((p.methods.filter (·.isPublic))[sel]'hSel)
      (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
      codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates p ((p.methods.filter (·.isPublic))[sel]'hSel) initialStack)
    (hCodeLen : codePart.size = compileHexPinLen p)
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      (Emit.publicMethodsOf (compileHexStackOf p))[sel]? = some sm →
      peelParamGates p ((p.methods.filter (·.isPublic))[sel]'hSel) sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties
          (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
          codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (∀ badSel : Int, badSel < 0 ∨ badSel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length →
        ∀ st : StackState,
          scriptAcceptsClean
            (Pipeline.Soundness.runParsedBytes bytes
              { st with stack := .vBigint badSel :: st.stack }) = false) := by
  obtain ⟨bytes, hHex, hMin, hRoute, hBadSel⟩ :=
    completeStatefulDispatch_parse_and_route p hex hCompileHex hVer
  let pubAnf := p.methods.filter (·.isPublic)
  let stack := compileHexStackOf p
  let pinLen := compileHexPinLen p
  let pubStack := Emit.publicMethodsOf stack
  unfold checkCompileHexCompleteStatefulDispatch at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      cases hAlign : checkCompileHexPinAligned p with
      | false => simp [hWF, hAlign] at hVer
      | true =>
          simp only [hWF, hAlign, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
            Bool.and_eq_true, decide_eq_true_eq] at hVer
          obtain ⟨⟨⟨⟨⟨⟨hPinLt, _⟩, _⟩, hLenEq⟩, _⟩, hAllArms⟩, _⟩ := hVer
          change pubAnf.length = pubStack.length at hLenEq
          have hSelS : sel < pubStack.length := hLenEq ▸ hSel
          have hArmRaw := zipAll_getElem_c (fun a sm =>
            match splitStatefulBody a.body with
            | some sp => checkCompileHexCompleteStatefulArm p a sm sp.flag pinLen
            | none =>
                checkDispatchPublicMethod p.methods p.properties a &&
                checkCompileHexCompleteStatelessArm p a sm &&
                stackOpsEqC (patchPinOps pinLen sm.ops) sm.ops)
            pubAnf pubStack sel hSel hLenEq hAllArms
          dsimp only at hArmRaw
          have hSplitM : splitStatefulBody (pubAnf[sel]'hSel).body = some sp := hSplit
          rw [hSplitM] at hArmRaw
          have hGetSm : (Emit.publicMethodsOf (compileHexStackOf p))[sel]? = some (pubStack[sel]'hSelS) := by
            simp [pubStack, stack, hSelS]
          obtain ⟨hAcc, hShape⟩ :=
            completeStatefulArm_acceptAgreesClean_lowS p (pubAnf[sel]'hSel) (pubStack[sel]'hSelS)
              Γ0 codePart sp pinLen initialAnf initialStack hArmRaw hSplit hΓ0 hOracle hEntry hGates
              hCodeLen hPinLt (fun uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid =>
                hPinTop (pubStack[sel]'hSelS) uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid hGetSm)
          have hRunEq := hRoute sel hSel hSelS initialStack
          refine ⟨bytes, hHex, hMin, ?_, fun sF hOk => hShape sF (hRunEq ▸ hOk), hBadSel⟩
          unfold acceptAgreesClean at hAcc ⊢
          rw [hRunEq]; exact hAcc

/-- **Wave 48 Headline Theorem 8 (Stateless Arm of Hybrid Multi-Method Active-Pin Stateful Dispatch):**
Certifies stateless arms inside hybrid stateful+stateless contracts (such as `recoverK1` in
`r1-k1-wallet`!) directly on `Pipeline.compileHexSafe` deployment bytes with ZERO `hNoPin`,
ZERO `hNoGates`, and ZERO `hNoHoist`! -/
theorem compileHexSafe_complete_statefulDispatch_statelessArm_acceptAgreesClean
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hVer : checkCompileHexCompleteStatefulDispatch p = true)
    (hNoSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSel).body = none)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p ((p.methods.filter (·.isPublic))[sel]'hSel) initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsP p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (∀ badSel : Int, badSel < 0 ∨ badSel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length →
        ∀ st : StackState,
          scriptAcceptsClean
            (Pipeline.Soundness.runParsedBytes bytes
              { st with stack := .vBigint badSel :: st.stack }) = false) := by
  obtain ⟨bytes, hHex, hMin, hRoute, hBadSel⟩ :=
    completeStatefulDispatch_parse_and_route p hex hCompileHex hVer
  let pubAnf := p.methods.filter (·.isPublic)
  let m := pubAnf[sel]'hSel
  let stack := compileHexStackOf p
  let pinLen := compileHexPinLen p
  let pubStack := Emit.publicMethodsOf stack
  have hVerOrig := hVer
  unfold checkCompileHexCompleteStatefulDispatch at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      cases hAlign : checkCompileHexPinAligned p with
      | false => simp [hWF, hAlign] at hVer
      | true =>
          simp only [hWF, hAlign, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
            Bool.and_eq_true, decide_eq_true_eq] at hVer
          obtain ⟨⟨⟨⟨⟨⟨_, hGe2⟩, hLe17⟩, hLenEq⟩, hHasState⟩, hAllArms⟩, _⟩ := hVer
          change 2 ≤ pubAnf.length at hGe2
          change pubAnf.length ≤ 17 at hLe17
          change pubAnf.length = pubStack.length at hLenEq
          have hSelS : sel < pubStack.length := hLenEq ▸ hSel
          -- Derive `compSimStatefulDispatchVerifiedB p = true` from `hVer`!
          have hDispVer : compSimStatefulDispatchVerifiedB p = true := by
            unfold compSimStatefulDispatchVerifiedB
            simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
            have hRng : (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = false := by
              simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not]; omega
            change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true
            rw [hRng]
            simp only [Bool.false_eq_true, ↓reduceIte, Bool.and_eq_true, List.all_eq_true]
            refine ⟨?_, ?_⟩
            · rw [List.any_eq_true] at hHasState ⊢
              obtain ⟨x, hx, hSpSome⟩ := hHasState
              rw [List.mem_iff_getElem] at hx
              obtain ⟨k, hk, rfl⟩ := hx
              have hAk := zipAll_getElem_c (fun a sm =>
                match splitStatefulBody a.body with
                | some sp => checkCompileHexCompleteStatefulArm p a sm sp.flag pinLen
                | none =>
                    checkDispatchPublicMethod p.methods p.properties a &&
                    checkCompileHexCompleteStatelessArm p a sm &&
                    stackOpsEqC (patchPinOps pinLen sm.ops) sm.ops)
                pubAnf pubStack k hk hLenEq hAllArms
              dsimp only at hAk
              cases hSpK : splitStatefulBody (pubAnf[k]'hk).body with
              | none =>
                  have hNone : splitStatefulBody (p.methods.filter (·.isPublic))[k].body = none := hSpK
                  rw [hNone] at hSpSome; cases hSpSome
              | some spK =>
                  rw [hSpK] at hAk
                  unfold checkCompileHexCompleteStatefulArm at hAk
                  cases hL : checkStatefulMethodLowS p (pubAnf[k]'hk) with
                  | false => simp [hL] at hAk
                  | true => exact ⟨pubAnf[k]'hk, List.getElem_mem hk, hL⟩
            · intro x hx
              rw [List.mem_iff_getElem] at hx
              obtain ⟨k, hk, rfl⟩ := hx
              have hAk := zipAll_getElem_c (fun a sm =>
                match splitStatefulBody a.body with
                | some sp => checkCompileHexCompleteStatefulArm p a sm sp.flag pinLen
                | none =>
                    checkDispatchPublicMethod p.methods p.properties a &&
                    checkCompileHexCompleteStatelessArm p a sm &&
                    stackOpsEqC (patchPinOps pinLen sm.ops) sm.ops)
                pubAnf pubStack k hk hLenEq hAllArms
              dsimp only at hAk
              unfold checkStatefulDispatchArm
              cases hSpK : splitStatefulBody (pubAnf[k]'hk).body with
              | some spK =>
                  dsimp only
                  rw [hSpK] at hAk
                  unfold checkCompileHexCompleteStatefulArm at hAk
                  cases hL : checkStatefulMethodLowS p (pubAnf[k]'hk) with
                  | false => simp [hL] at hAk
                  | true => rfl
              | none =>
                  rw [hSpK] at hAk
                  simp only [Bool.and_eq_true] at hAk
                  exact hAk.1.1
          have hBaseComp : Pipeline.compileSafe p = .ok (Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p))) := by
            unfold Pipeline.compileHexSafe at hCompileHex
            dsimp only [Bind.bind, Except.bind] at hCompileHex
            cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
            | error _ => rw [hVal] at hCompileHex; cases hCompileHex
            | ok _ => unfold Pipeline.compileSafe; dsimp only; rw [hVal]; rfl
          have hBaseAcc := compileSafe_compSim_statefulDispatch_statelessArm_acceptAgrees
            p _ sel hSel Γ0 initialAnf initialStack hDispVer hBaseComp hNoSplit
            hΓ0 hInv hAlt0 hT hProps hParams
          have hArmSel := zipAll_getElem_c (fun a sm =>
            match splitStatefulBody a.body with
            | some sp => checkCompileHexCompleteStatefulArm p a sm sp.flag pinLen
            | none =>
                checkDispatchPublicMethod p.methods p.properties a &&
                checkCompileHexCompleteStatelessArm p a sm &&
                stackOpsEqC (patchPinOps pinLen sm.ops) sm.ops)
            pubAnf pubStack sel hSel hLenEq hAllArms
          dsimp only at hArmSel
          have hNoSplitM : splitStatefulBody m.body = none := hNoSplit
          rw [hNoSplitM] at hArmSel
          simp only [Bool.and_eq_true] at hArmSel
          obtain ⟨⟨_, hStateless⟩, hPatchIdB⟩ := hArmSel
          have hPatchId := stackOpsEqC_sound _ _ hPatchIdB
          unfold checkCompileHexCompleteStatelessArm at hStateless
          simp only [Bool.and_eq_true, decide_eq_true_eq] at hStateless
          obtain ⟨⟨⟨hMLen, hSmEqB⟩, hEmTR⟩, hCleanC⟩ := hStateless
          have hSmEq := stackOpsEqC_sound _ _ hSmEqB
          let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
          let foldedBase := foldPushRollPick baseFinal
          have hEmBase : compEmittableOpsExt foldedBase = true := by
            rw [← compEmittableOpsTR_eq]; simp only [foldedBase, foldPushRollPick_eq_fast]; exact hEmTR
          have hPair := compEmittableOpsExt_foldPushRollPick_paramGates_append p m baseFinal hMLen hEmBase
          have hRunSel :
              Pipeline.Soundness.runParsedBytes bytes
                { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } =
              runOps (canonOpsExt foldedBase) initialStack := by
            rw [hRoute sel hSel hSelS initialStack, hPatchId, hSmEq, hPair.2]
            unfold Pipeline.Soundness.runParsedBytes
            rw [parseScript_emitOpsFast_of_compEmittableExt _ hPair.1, canonOpsExt_append]
            dsimp only
            rw [Stack.Eval.runOps_append]
            have ⟨_, hCanonG⟩ := paramGatesForMethod_emittable_and_canonRun p m hMLen
            have hOkG := runOps_paramGatesForMethod_eq_ok p m initialStack hGates
            have hCanonOk : runOps (canonOpsExt (Pipeline.paramGatesForMethod p m)) initialStack = .ok initialStack := by
              have hC := hCanonG initialStack
              rw [hOkG] at hC
              cases h1 : runOps (canonOpsExt (Pipeline.paramGatesForMethod p m)) initialStack with
              | error _ => simp [h1, Except.toOption] at hC
              | ok s' => simp [h1, Except.toOption] at hC; subst hC; rfl
            rw [hCanonOk]
          have hBaseRun :
              Pipeline.Soundness.runParsedBytes (Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)))
                { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } =
              runOps (canonOpsExt foldedBase) initialStack := by
            obtain ⟨_, _, hParseBase⟩ := parseScript_compileSafe_statefulDispatch p _ hDispVer hBaseComp
            unfold Pipeline.Soundness.runParsedBytes
            rw [hParseBase]; dsimp only
            let expandedMs := pubAnf.map (fun x =>
              { Lower.lowerMethod p.methods p.properties x with ops := expandDispatchArmOps p x })
            let canonMs := expandedMs.map (fun x => { x with ops := canonOpsExt x.ops })
            have hSelC : sel < canonMs.length := by simp [canonMs, expandedMs]; exact hSel
            have hR := runOps_dispatchOps_valid canonMs 0 sel hSelC initialStack.stack initialStack
            simp only [Nat.zero_add] at hR
            change runOps (dispatchOps 0 canonMs)
              { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = _
            rw [hR]
            have hOpsAt : (canonMs[sel]'hSelC).ops = canonOpsExt foldedBase := by
              simp [canonMs, expandedMs, expandDispatchArmOps, m, hNoSplitM, foldedBase, baseFinal]
            rw [hOpsAt]
          have hLen0 : initialStack.stack.length = m.params.length := by
            rw [hInv.lenEq]; simp [m, pubAnf]
          have hCleanBase : checkCleanStackParsed (canonOpsExt foldedBase) m.params.length = true := by
            rw [← checkCleanStackParsedC_eq, ← canonOpsExtFast_eq]
            simp only [foldedBase, foldPushRollPick_eq_fast]; exact hCleanC
          have hShape : ∀ sFinal,
              Pipeline.Soundness.runParsedBytes bytes
                { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
              sFinal.stack.length = 1 ∧ sFinal.altstack = [] := by
            intro sFinal hOk
            rw [hRunSel] at hOk
            exact runOps_checkCleanStackParsed_shape _ m.params.length initialStack sFinal
              hCleanBase hLen0 hAlt0 hOk
          refine ⟨bytes, hHex, hMin, ?_, hShape, hBadSel⟩
          unfold acceptAgreesClean
          have hCleanEq : scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes
                { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) =
              scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
                { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
            cases hR : Pipeline.Soundness.runParsedBytes bytes
                { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } with
            | error _ => rfl
            | ok sF =>
                have ⟨hS1, hS2⟩ := hShape sF hR
                simp [scriptAcceptsClean, scriptAccepts, hS1, hS2]
          rw [hCleanEq, hRunSel, ← hBaseRun]; exact hBaseAcc

/-! ## 6b. O(1)-Stack Tail-Recursive Stateful Checkers (Safe for 2 MB Contracts like `r1-k1-wallet`) -/

private def stackOpsNodeCountTRAux (acc : Nat) : List StackOp → Nat
  | [] => acc
  | .ifOp t none :: rest => stackOpsNodeCountTRAux (acc + 1 + stackOpsNodeCountTRAux 0 t) rest
  | .ifOp t (some e) :: rest =>
      stackOpsNodeCountTRAux (acc + 1 + stackOpsNodeCountTRAux 0 t + stackOpsNodeCountTRAux 0 e) rest
  | _ :: rest => stackOpsNodeCountTRAux (acc + 1) rest
termination_by ops => sizeOf ops

private def stackOpsNodeCountTR (ops : List StackOp) : Nat :=
  stackOpsNodeCountTRAux 0 ops

private theorem stackOpsNodeCountTRAux_eq :
    ∀ (ops : List StackOp) (acc : Nat),
      stackOpsNodeCountTRAux acc ops = acc + stackOpsNodeCount ops := by
  intro ops
  suffices h : ∀ (k : Nat) (ops : List StackOp) (acc : Nat), sizeOf ops = k →
      stackOpsNodeCountTRAux acc ops = acc + stackOpsNodeCount ops from
    fun acc => h (sizeOf ops) ops acc rfl
  intro k
  induction k using Nat.strongRecOn with
  | ind k ih =>
      intro ops acc hSz
      cases ops with
      | nil => simp [stackOpsNodeCountTRAux, stackOpsNodeCount]
      | cons op rest =>
          have hLtR : sizeOf rest < k := by rw [← hSz]; simp only [List.cons.sizeOf_spec]; omega
          cases op with
          | ifOp t els =>
              have hLtT : sizeOf t < k := by rw [← hSz]; simp; omega
              cases els with
              | none =>
                  simp only [stackOpsNodeCountTRAux, stackOpsNodeCount]
                  rw [ih (sizeOf t) hLtT t 0 rfl, ih (sizeOf rest) hLtR rest _ rfl]; omega
              | some e =>
                  have hLtE : sizeOf e < k := by rw [← hSz]; simp; omega
                  simp only [stackOpsNodeCountTRAux, stackOpsNodeCount]
                  rw [ih (sizeOf t) hLtT t 0 rfl, ih (sizeOf e) hLtE e 0 rfl,
                      ih (sizeOf rest) hLtR rest _ rfl]; omega
          | _ =>
              simp only [stackOpsNodeCountTRAux, stackOpsNodeCount]
              rw [ih (sizeOf rest) hLtR rest _ rfl]; omega

private theorem stackOpsNodeCountTR_eq (ops : List StackOp) :
    stackOpsNodeCountTR ops = stackOpsNodeCount ops := by
  unfold stackOpsNodeCountTR; rw [stackOpsNodeCountTRAux_eq, Nat.zero_add]

private def structureFlatIfsTRAux :
    Nat → List StackOp → Bool → List StackOp → Option (List StackOp × List StackOp)
  | 0, _, _, _ => none
  | _ + 1, [], false, acc => some (acc.reverse, [])
  | _ + 1, [], true, _ => none
  | fuel + 1, .opcode code :: rest, stop, acc =>
      if code == "OP_ELSE" then
        if stop then some (acc.reverse, .opcode "OP_ELSE" :: rest) else none
      else if code == "OP_ENDIF" then
        if stop then some (acc.reverse, .opcode "OP_ENDIF" :: rest) else none
      else if code == "OP_IF" then
        match structureFlatIfsTRAux fuel rest true [] with
        | some (thn, .opcode "OP_ENDIF" :: afterEnd) =>
            structureFlatIfsTRAux fuel afterEnd stop (.ifOp thn none :: acc)
        | some (thn, .opcode "OP_ELSE" :: afterElse) =>
            match structureFlatIfsTRAux fuel afterElse true [] with
            | some (els, .opcode "OP_ENDIF" :: afterEnd) =>
                if els.isEmpty then none
                else structureFlatIfsTRAux fuel afterEnd stop (.ifOp thn (some els) :: acc)
            | _ => none
        | _ => none
      else
        structureFlatIfsTRAux fuel rest stop (.opcode code :: acc)
  | fuel + 1, .ifOp t none :: rest, stop, acc =>
      match structureFlatIfsTRAux fuel t false [] with
      | some (t', []) => structureFlatIfsTRAux fuel rest stop (.ifOp t' none :: acc)
      | _ => none
  | fuel + 1, .ifOp t (some e) :: rest, stop, acc =>
      match structureFlatIfsTRAux fuel t false [], structureFlatIfsTRAux fuel e false [] with
      | some (t', []), some (e', []) =>
          if e.isEmpty != e'.isEmpty then none
          else structureFlatIfsTRAux fuel rest stop (.ifOp t' (some e') :: acc)
      | _, _ => none
  | fuel + 1, op :: rest, stop, acc =>
      structureFlatIfsTRAux fuel rest stop (op :: acc)

private def structureFlatIfsTR (ops : List StackOp) : Option (List StackOp) :=
  match structureFlatIfsTRAux (stackOpsNodeCountTR ops + 1) ops false [] with
  | some (out, []) => some out
  | _ => none

private theorem structureFlatIfsTRAux_eq :
    ∀ (fuel : Nat) (ops : List StackOp) (stop : Bool) (acc : List StackOp),
      structureFlatIfsTRAux fuel ops stop acc =
        (structureFlatIfsAux fuel ops stop).map (fun p => (acc.reverse ++ p.1, p.2))
  | 0, _, _, _ => rfl
  | fuel + 1, [], false, acc => by simp [structureFlatIfsTRAux, structureFlatIfsAux]
  | fuel + 1, [], true, _ => rfl
  | fuel + 1, op :: rest, stop, acc => by
      cases op with
      | opcode code =>
          unfold structureFlatIfsTRAux structureFlatIfsAux
          split
          · cases stop <;> simp
          · split
            · cases stop <;> simp
            · split
              · rw [structureFlatIfsTRAux_eq fuel rest true []]
                cases hT : structureFlatIfsAux fuel rest true with
                | none => rfl
                | some pT =>
                    rcases pT with ⟨thn, afterThn⟩
                    simp only [Option.map_some, List.reverse_nil, List.nil_append]
                    cases afterThn with
                    | nil => rfl
                    | cons hd tl =>
                        cases hd with
                        | opcode s =>
                            by_cases hEnd : s = "OP_ENDIF"
                            · subst hEnd
                              simp [structureFlatIfsTRAux_eq, List.reverse_cons, List.append_assoc]
                              cases structureFlatIfsAux fuel tl stop <;> simp
                            · by_cases hEls : s = "OP_ELSE"
                              · subst hEls
                                simp [structureFlatIfsTRAux_eq fuel tl true []]
                                cases hE : structureFlatIfsAux fuel tl true with
                                | none => simp
                                | some pE =>
                                    rcases pE with ⟨els, afterEls⟩
                                    cases afterEls with
                                    | nil => simp
                                    | cons hd2 tl2 =>
                                        cases hd2 with
                                        | opcode s2 =>
                                            by_cases hEnd2 : s2 = "OP_ENDIF"
                                            · subst hEnd2
                                              cases els with
                                              | nil => simp
                                              | cons e0 es =>
                                                  simp [structureFlatIfsTRAux_eq, List.reverse_cons, List.append_assoc]
                                                  cases structureFlatIfsAux fuel tl2 stop <;> simp
                                            · cases hB : s2 == "OP_ENDIF" with
                                              | true => exact absurd (beq_iff_eq.mp hB) hEnd2
                                              | false => simp [hEnd2]
                                        | _ => simp
                              · simp [hEnd, hEls]
                        | _ => rfl
              · rw [structureFlatIfsTRAux_eq fuel rest stop (.opcode code :: acc)]
                cases structureFlatIfsAux fuel rest stop <;> simp [List.reverse_cons, List.append_assoc]
      | ifOp t els =>
          cases els with
          | none =>
              unfold structureFlatIfsTRAux structureFlatIfsAux
              rw [structureFlatIfsTRAux_eq fuel t false []]
              cases structureFlatIfsAux fuel t false with
              | none => rfl
              | some pT =>
                  rcases pT with ⟨t', remT⟩
                  simp only [Option.map_some, List.reverse_nil, List.nil_append]
                  cases remT with
                  | cons _ _ => rfl
                  | nil =>
                      dsimp only
                      rw [structureFlatIfsTRAux_eq fuel rest stop (.ifOp t' none :: acc)]
                      cases structureFlatIfsAux fuel rest stop <;> simp [List.reverse_cons, List.append_assoc]
          | some e =>
              unfold structureFlatIfsTRAux structureFlatIfsAux
              rw [structureFlatIfsTRAux_eq fuel t false [], structureFlatIfsTRAux_eq fuel e false []]
              cases structureFlatIfsAux fuel t false with
              | none => rfl
              | some pT =>
                  rcases pT with ⟨t', remT⟩
                  cases structureFlatIfsAux fuel e false with
                  | none => cases remT <;> rfl
                  | some pE =>
                      rcases pE with ⟨e', remE⟩
                      simp only [Option.map_some, List.reverse_nil, List.nil_append]
                      cases remT with
                      | cons _ _ => rfl
                      | nil =>
                          cases remE with
                          | cons _ _ => rfl
                          | nil =>
                              dsimp only
                              by_cases hEmp : (e.isEmpty != e'.isEmpty) = true
                              · simp only [hEmp, ↓reduceIte]
                                cases structureFlatIfsAux fuel rest stop with
                                | none => rfl
                                | some pR => rcases pR with ⟨_, _⟩; simp [hEmp]
                              · have hEqE : e.isEmpty = e'.isEmpty := by
                                  cases h1 : e.isEmpty <;> cases h2 : e'.isEmpty <;> simp_all
                                simp only [hEmp]
                                rw [structureFlatIfsTRAux_eq fuel rest stop (.ifOp t' (some e') :: acc)]
                                cases structureFlatIfsAux fuel rest stop <;>
                                  simp [hEqE, List.reverse_cons, List.append_assoc]
      | push _ | dup | swap | nip | over | rot | tuck | drop | roll _ | pick _
      | pickStruct _ | placeholder _ _ | pushCodesepIndex | rawBytes _ =>
          unfold structureFlatIfsTRAux structureFlatIfsAux
          rw [structureFlatIfsTRAux_eq fuel rest stop (_ :: acc)]
          cases structureFlatIfsAux fuel rest stop <;> simp [List.reverse_cons, List.append_assoc]

private theorem structureFlatIfsTR_eq (ops : List StackOp) :
    structureFlatIfsTR ops = structureFlatIfs ops := by
  unfold structureFlatIfsTR structureFlatIfs
  rw [stackOpsNodeCountTR_eq, structureFlatIfsTRAux_eq]
  cases structureFlatIfsAux (stackOpsNodeCount ops + 1) ops false with
  | none => rfl
  | some p =>
      rcases p with ⟨out, rem⟩
      cases rem <;> simp

private def stripCodeSeparatorsTRAux (acc : List StackOp) : List StackOp → List StackOp
  | [] => acc.reverse
  | .opcode "OP_CODESEPARATOR" :: rest => stripCodeSeparatorsTRAux acc rest
  | .ifOp thn none :: rest =>
      stripCodeSeparatorsTRAux (.ifOp (stripCodeSeparatorsTRAux [] thn) none :: acc) rest
  | .ifOp thn (some els) :: rest =>
      stripCodeSeparatorsTRAux
        (.ifOp (stripCodeSeparatorsTRAux [] thn) (some (stripCodeSeparatorsTRAux [] els)) :: acc) rest
  | op :: rest => stripCodeSeparatorsTRAux (op :: acc) rest
termination_by ops => sizeOf ops

private def stripCodeSeparatorsTR (ops : List StackOp) : List StackOp :=
  stripCodeSeparatorsTRAux [] ops

private theorem stripCodeSeparatorsTRAux_eq :
    ∀ (ops acc : List StackOp),
      stripCodeSeparatorsTRAux acc ops = acc.reverse ++ Lower.stripCodeSeparators ops := by
  intro ops
  suffices h : ∀ (k : Nat) (ops acc : List StackOp), sizeOf ops = k →
      stripCodeSeparatorsTRAux acc ops = acc.reverse ++ Lower.stripCodeSeparators ops from
    fun acc => h (sizeOf ops) ops acc rfl
  intro k
  induction k using Nat.strongRecOn with
  | ind k ih =>
      intro ops acc hSz
      cases ops with
      | nil => simp [stripCodeSeparatorsTRAux, Lower.stripCodeSeparators]
      | cons op rest =>
          have hLtR : sizeOf rest < k := by rw [← hSz]; simp only [List.cons.sizeOf_spec]; omega
          cases op with
          | opcode s =>
              by_cases hCS : s = "OP_CODESEPARATOR"
              · subst hCS
                simp only [stripCodeSeparatorsTRAux, Lower.stripCodeSeparators]
                exact ih (sizeOf rest) hLtR rest acc rfl
              · simp [stripCodeSeparatorsTRAux, Lower.stripCodeSeparators, hCS]
                rw [ih (sizeOf rest) hLtR rest (.opcode s :: acc) rfl, List.reverse_cons, List.append_assoc]; rfl
          | ifOp thn els =>
              have hLtT : sizeOf thn < k := by rw [← hSz]; simp; omega
              cases els with
              | none =>
                  simp only [stripCodeSeparatorsTRAux, Lower.stripCodeSeparators]
                  have hT := ih (sizeOf thn) hLtT thn [] rfl; simp at hT
                  rw [hT, ih (sizeOf rest) hLtR rest _ rfl, List.reverse_cons, List.append_assoc]; rfl
              | some e =>
                  have hLtE : sizeOf e < k := by rw [← hSz]; simp; omega
                  simp only [stripCodeSeparatorsTRAux, Lower.stripCodeSeparators]
                  have hT := ih (sizeOf thn) hLtT thn [] rfl; simp at hT
                  have hE := ih (sizeOf e) hLtE e [] rfl; simp at hE
                  rw [hT, hE, ih (sizeOf rest) hLtR rest _ rfl, List.reverse_cons, List.append_assoc]; rfl
          | _ =>
              simp only [stripCodeSeparatorsTRAux, Lower.stripCodeSeparators]
              rw [ih (sizeOf rest) hLtR rest (_ :: acc) rfl, List.reverse_cons, List.append_assoc]; rfl

private theorem stripCodeSeparatorsTR_eq (ops : List StackOp) :
    stripCodeSeparatorsTR ops = Lower.stripCodeSeparators ops := by
  unfold stripCodeSeparatorsTR; rw [stripCodeSeparatorsTRAux_eq]; rfl

private def canonOpsExtRunEqTR : List StackOp → Bool
  | [] => true
  | .ifOp thn none :: rest =>
      if canonOpsExtRunEqTR thn then canonOpsExtRunEqTR rest else false
  | .ifOp _ (some []) :: _ => false
  | .ifOp thn (some els) :: rest =>
      if canonOpsExtRunEqTR thn then
        if canonOpsExtRunEqTR els then canonOpsExtRunEqTR rest else false
      else false
  | op :: rest =>
      if canonOpExtRunEq op then canonOpsExtRunEqTR rest else false
termination_by ops => sizeOf ops

private theorem canonOpsExtRunEqTR_eq :
    ∀ ops : List StackOp, canonOpsExtRunEqTR ops = canonOpsExtRunEq ops := by
  intro ops
  suffices h : ∀ (k : Nat) (ops : List StackOp), sizeOf ops = k →
      canonOpsExtRunEqTR ops = canonOpsExtRunEq ops from h (sizeOf ops) ops rfl
  intro k
  induction k using Nat.strongRecOn with
  | ind k ih =>
      intro ops hSz
      cases ops with
      | nil => unfold canonOpsExtRunEqTR canonOpsExtRunEq; rfl
      | cons op rest =>
          have hLtR : sizeOf rest < k := by rw [← hSz]; simp only [List.cons.sizeOf_spec]; omega
          cases op with
          | ifOp thn els =>
              have hLtT : sizeOf thn < k := by rw [← hSz]; simp; omega
              cases els with
              | none =>
                  simp only [canonOpsExtRunEqTR, canonOpsExtRunEq, canonOpExtRunEq]
                  rw [ih (sizeOf thn) hLtT thn rfl, ih (sizeOf rest) hLtR rest rfl]
                  cases canonOpsExtRunEq thn <;> simp
              | some e =>
                  cases e with
                  | nil =>
                      simp [canonOpsExtRunEqTR, canonOpsExtRunEq, canonOpExtRunEq]
                  | cons e0 es =>
                      have hLtE : sizeOf (e0 :: es) < k := by rw [← hSz]; simp; omega
                      have hT := ih (sizeOf thn) hLtT thn rfl
                      have hE := ih (sizeOf (e0 :: es)) hLtE (e0 :: es) rfl
                      have hR := ih (sizeOf rest) hLtR rest rfl
                      unfold canonOpsExtRunEqTR
                      simp only [hT, hE, hR]
                      simp only [canonOpsExtRunEq, canonOpExtRunEq]
                      cases canonOpsExtRunEq thn <;> simp
          | _ =>
              simp only [canonOpsExtRunEqTR, canonOpsExtRunEq]
              rw [ih (sizeOf rest) hLtR rest rfl]
              cases canonOpExtRunEq _ <;> simp

private def checkCanonPreC (ops : List StackOp) (dPre : Nat) : Bool :=
  canonOpsExtRunEqTR ops ||
  match checkCanonOps ops (List.replicate dPre .exact) [] with
  | some (outTags, []) => outTags.all (· == .exact)
  | _ => false

private theorem checkCanonPreC_eq (ops : List StackOp) (dPre : Nat) :
    checkCanonPreC ops dPre = checkCanonPre ops dPre := by
  unfold checkCanonPreC checkCanonPre; rw [canonOpsExtRunEqTR_eq]; rfl

private def checkStatefulCleanStackOpsC (finalOps : List StackOp) (initTypes : List ValType)
    (flag : Option Nat) : Bool :=
  if !validPushTxFlagByteB (pushTxFlagByte flag) then false
  else
    let blob := Lower.checkPreimageBindingBytesFor flag .lowS
    match splitAtRawBytes finalOps with
    | none => false
    | some (peepPre, blob', peepPost) =>
        if !(blob'.data == blob.data) then false
        else
          match structureFlatIfsTR peepPre, structureFlatIfsTR peepPost with
          | some preS, some postS =>
              match checkStackTypesIf preS (initTypes, []) with
              | some (.tBytes :: midTail, []) =>
                  let preFold := foldPushRollPickFast preS
                  let postFold := foldPushRollPickFast postS
                  compEmittableOpsTR preFold &&
                  compEmittableOpsTR postFold &&
                  checkCanonPreC preFold initTypes.length &&
                  checkCleanStackOps postFold (.tBytes :: midTail).length
              | _ => false
          | _, _ => false

private theorem checkStatefulCleanStackOpsC_eq (finalOps : List StackOp) (initTypes : List ValType)
    (flag : Option Nat) :
    checkStatefulCleanStackOpsC finalOps initTypes flag =
      checkStatefulCleanStackOps finalOps initTypes flag := by
  unfold checkStatefulCleanStackOpsC checkStatefulCleanStackOps
  simp only [structureFlatIfsTR_eq, ← foldPushRollPick_eq_fast, compEmittableOpsTR_eq, checkCanonPreC_eq]
  rfl

private def checkStatefulCleanStackMethodC (p : ANFProgram) (m : ANFMethod) (flag : Option Nat) : Bool :=
  if !distinctNamesS (m.params.map (·.name)) then false
  else
    match initialParamTypes? m.params with
    | none => false
    | some Γ0 =>
        let usesCode := methodUsesCodePart p.methods p.properties m
        let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
        checkStatefulCleanStackOpsC finalOps (statefulInitialTypes Γ0 usesCode) flag

private theorem checkStatefulCleanStackMethodC_eq (p : ANFProgram) (m : ANFMethod) (flag : Option Nat) :
    checkStatefulCleanStackMethodC p m flag = checkStatefulCleanStackMethod p m flag := by
  unfold checkStatefulCleanStackMethodC checkStatefulCleanStackMethod
  simp only [checkStatefulCleanStackOpsC_eq]
  rfl

/-- O(1)-stack tail-recursive twin of `checkCompileHexCompleteStatefulArm`. -/
def checkCompileHexCompleteStatefulArmTR
    (p : ANFProgram) (m : ANFMethod) (sm : StackMethod) (flag : Option Nat) (len : Nat) : Bool :=
  if !checkStatefulMethodLowS p m then false
  else if !checkStatefulCleanStackMethodC p m flag then false
  else if !(decide (m.params.length ≤ 32767)) then false
  else
    match initialParamTypes? m.params,
          peelParamGates p m sm.ops,
          peelParamGates p m (patchPinOpsTR len sm.ops) with
    | some Γ0, some uBody, some pBody =>
        let usesCode := methodUsesCodePart p.methods p.properties m
        let initTypes := statefulInitialTypes Γ0 usesCode
        let baseFinalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
        let hasHoist := (Lower.lower p).methods.any (·.needsCodeSeparator)
        if !checkStatefulCleanStackOpsC uBody initTypes flag then false
        else if !checkStatefulCleanStackOpsC pBody initTypes flag then false
        else if !firstByteNotPickOrRoll (Emit.emitOpsFast pBody) then false
        else
          match splitAtRawBytes baseFinalOps, splitAtRawBytes uBody, splitAtRawBytes pBody with
          | some (basePreFin, baseBlob, basePostFin),
            some (uPre, uBlob, uPost),
            some (pPre, pBlob, pPost) =>
              match structureFlatIfsTR basePreFin, structureFlatIfsTR basePostFin,
                    structureFlatIfsTR uPre, structureFlatIfsTR uPost,
                    structureFlatIfsTR pPre, structureFlatIfsTR pPost with
              | some basePreS, some basePostS, some uPreS, some uPostS, some pPreS, some pPostS =>
                  let expectedPreS := if hasHoist then stripCodeSeparatorsTR basePreS else basePreS
                  let expectedPostS := if hasHoist then stripCodeSeparatorsTR basePostS else basePostS
                  let pinOK :=
                    if stackOpsEqC uPostS pPostS then true
                    else
                      match splitFlatAtActivePin uPostS with
                      | none => false
                      | some (beforePin, afterPin) =>
                          stackOpsEqC uPostS (beforePin ++ Lower.verifyCodePartLenOps ++ afterPin) &&
                          stackOpsEqC pPostS (beforePin ++ patchedCodePartLenOps len ++ afterPin)
                  (baseBlob.data == uBlob.data) &&
                  (uBlob.data == pBlob.data) &&
                  stackOpsEqC uPreS expectedPreS &&
                  stackOpsEqC pPreS uPreS &&
                  stackOpsEqC uPostS expectedPostS &&
                  pinOK
              | _, _, _, _, _, _ => false
          | _, _, _ => false
    | _, _, _ => false

theorem checkCompileHexCompleteStatefulArmTR_eq
    (p : ANFProgram) (m : ANFMethod) (sm : StackMethod) (flag : Option Nat) (len : Nat) :
    checkCompileHexCompleteStatefulArmTR p m sm flag len =
      checkCompileHexCompleteStatefulArm p m sm flag len := by
  unfold checkCompileHexCompleteStatefulArmTR checkCompileHexCompleteStatefulArm
  simp only [checkStatefulCleanStackMethodC_eq, patchPinOpsTR_eq, checkStatefulCleanStackOpsC_eq,
    structureFlatIfsTR_eq, stripCodeSeparatorsTR_eq]

/-- O(1)-stack tail-recursive twin of `checkCompileHexCompleteStateful`. -/
def checkCompileHexCompleteStatefulTR (p : ANFProgram) : Bool :=
  if !WF.programIsWF p then false
  else if !checkCompileHexPinAlignedTR p then false
  else
    match p.methods.filter (·.isPublic) with
    | [m] =>
        match splitStatefulBody m.body with
        | none => false
        | some sp =>
            let stack := compileHexStackOf p
            let pinLen := compileHexPinLen p
            match Emit.publicMethodsOf stack with
            | [sm] =>
                decide (pinLen < 2 ^ 31) &&
                checkCompileHexCompleteStatefulArmTR p m sm sp.flag pinLen &&
                programMinimalSafeC stack
            | _ => false
    | _ => false

theorem checkCompileHexCompleteStatefulTR_eq (p : ANFProgram) :
    checkCompileHexCompleteStatefulTR p = checkCompileHexCompleteStateful p := by
  unfold checkCompileHexCompleteStatefulTR checkCompileHexCompleteStateful
  simp only [checkCompileHexPinAlignedTR_eq, checkCompileHexCompleteStatefulArmTR_eq]

/-- O(1)-stack tail-recursive twin of `checkCompileHexCompleteStatefulDispatch` (safe on
multi-MB hybrid stateful+stateless contracts such as `r1-k1-wallet`!). -/
def checkCompileHexCompleteStatefulDispatchTR (p : ANFProgram) : Bool :=
  if !WF.programIsWF p then false
  else if !checkCompileHexPinAlignedTR p then false
  else
    let pubAnf := p.methods.filter (·.isPublic)
    let stack := compileHexStackOf p
    let pinLen := compileHexPinLen p
    let pubStack := Emit.publicMethodsOf stack
    decide (pinLen < 2 ^ 31) &&
    decide (2 ≤ pubAnf.length) &&
    decide (pubAnf.length ≤ 17) &&
    decide (pubAnf.length = pubStack.length) &&
    pubAnf.any (fun m => (splitStatefulBody m.body).isSome) &&
    (pubAnf.zip pubStack).all (fun pair =>
      match splitStatefulBody pair.1.body with
      | some sp => checkCompileHexCompleteStatefulArmTR p pair.1 pair.2 sp.flag pinLen
      | none =>
          checkDispatchPublicMethod p.methods p.properties pair.1 &&
          checkCompileHexCompleteStatelessArm p pair.1 pair.2 &&
          stackOpsEqC (patchPinOpsTR pinLen pair.2.ops) pair.2.ops) &&
    programMinimalSafeC stack

theorem checkCompileHexCompleteStatefulDispatchTR_eq (p : ANFProgram) :
    checkCompileHexCompleteStatefulDispatchTR p = checkCompileHexCompleteStatefulDispatch p := by
  unfold checkCompileHexCompleteStatefulDispatchTR checkCompileHexCompleteStatefulDispatch
  simp only [checkCompileHexPinAlignedTR_eq, checkCompileHexCompleteStatefulArmTR_eq, patchPinOpsTR_eq]

/-! ## 7. Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms paramGatesForMethod_emittable_and_canonRun
#audit_axioms runParsedBytes_paramGates_append
#audit_axioms compileHexSafe_complete_cf_acceptAgreesClean
#audit_axioms compileHexSafe_complete_cf_nestedCall_acceptAgreesClean
#audit_axioms compileHexSafe_complete_cf_rejects_bad_gate
#audit_axioms compileHexSafe_complete_wotsTail_acceptAgreesClean
#audit_axioms compileHexSafe_complete_rawScript_acceptAgreesClean
#audit_axioms compileHexSafe_complete_dispatch_acceptAgreesClean
#audit_axioms compileHexSafe_complete_dispatch_nestedCall_acceptAgreesClean
#audit_axioms compileHexSafe_complete_stateful_acceptAgreesClean_lowS
#audit_axioms pinTopIsCodePartLen_of_opSize
#audit_axioms compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS
#audit_axioms compileHexSafe_complete_statefulDispatch_statelessArm_acceptAgreesClean
#audit_axioms checkCompileHexCompleteStatefulTR_eq
#audit_axioms checkCompileHexCompleteStatefulDispatchTR_eq

end CompileHexSafeComplete
end CompSim
end RunarVerification.Stack
